//! Self-registration: `POST /v1/auth/register` files an account request, and
//! `/v1/registrations` lets administrators approve or reject it.

use axum::Json;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use malbox_auth::{Permission, validate_password, validate_username};
use malbox_database::error::{AuthError, DatabaseError};
use malbox_database::repositories::registrations::{self, NewRegistration, RegistrationRequest};
use malbox_database::repositories::users::{self, NewUser};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::audit::{self, Actor};
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::auth::{AuthState, db_error, hash};
use super::users::{FieldErrors, UserDto, canonical_roles, normalized_display_name};
use super::{Result, error::Error};

/// Pending requests above which new ones are refused, so anonymous callers
/// cannot grow the table, the audit log or the hashing load without bound.
const MAX_PENDING: i64 = 100;
/// Longest display name a request may carry, in characters.
const MAX_DISPLAY_NAME_CHARS: usize = 64;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(register, list_registrations, approve, reject))]
pub(crate) struct ApiDoc;

pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    let manage = Access::Permission(Permission::UserManage);
    Routes::new()
        .post("/v1/auth/register", Access::Public, register)
        .get("/v1/registrations", manage, list_registrations)
        .post("/v1/registrations/{id}/approve", manage, approve)
        .delete("/v1/registrations/{id}", manage, reject)
}

/// A pending account request. Never contains the password or its hash.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RegistrationRequest)]
struct RegistrationDto {
    /// Request ID, used to approve or reject the request.
    id: Uuid,
    /// The requested username, lowercase.
    username: String,
    /// The requested display name; `null` when none was given.
    display_name: Option<String>,
    /// When the request was filed (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
}

impl From<RegistrationRequest> for RegistrationDto {
    fn from(r: RegistrationRequest) -> Self {
        Self {
            id: r.id,
            username: r.username,
            display_name: r.display_name,
            created_on: r.created_on,
        }
    }
}

fn username_taken() -> Error {
    Error::Conflict("username is already taken".to_string())
}

/// An account request.
#[derive(Deserialize, utoipa::ToSchema)]
struct RegisterRequest {
    /// The username you want. Surrounding whitespace is removed and it is
    /// lowercased, then it must be 2 to 32 characters of lowercase letters,
    /// digits, `.`, `_` and `-`, starting with a letter or digit.
    username: String,
    /// Display name of at most 64 characters, trimmed; omitted, `null` or blank
    /// means none.
    display_name: Option<String>,
    /// Your password, 12 to 128 characters. It becomes the account's password
    /// once an administrator approves the request.
    #[schema(format = Password, min_length = 12, max_length = 128)]
    password: String,
}

/// Request an account
///
/// Files a request for a new account, which an administrator approves or
/// rejects. No credential is needed. The request grants nothing until it is
/// approved: until then the username cannot sign in.
///
/// Registration is off unless `allow_registration = true` is set in the
/// `[auth]` section of `malbox.toml` (default `false`); while it is off this
/// endpoint answers `403`.
///
/// A username already used by an account or by another pending request answers
/// `409`, so this endpoint reveals which usernames exist. At most 100 requests
/// can be pending at once; further requests answer `503` until an
/// administrator approves or rejects some. Administrators list requests with
/// `GET /v1/registrations`.
#[utoipa::path(
    post,
    path = "/v1/auth/register",
    tag = "registrations",
    operation_id = "register",
    request_body = RegisterRequest,
    responses(
        (status = 202, description = "The request was filed and awaits approval."),
        (
            status = 403,
            description = "Registration is disabled (`[auth] allow_registration` is `false`).",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The username belongs to an account or to a pending request.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`username` does not match the username rules, `display_name` is \
                longer than 64 characters, or `password` is not 12 to 128 characters. Every \
                invalid field is reported.",
            body = crate::http::openapi::ValidationErrorBody
        ),
        (
            status = 503,
            description = "100 requests are already waiting for approval.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn register(
    State(auth): State<AuthState>,
    Json(body): Json<RegisterRequest>,
) -> Result<Response> {
    if !auth.settings.allow_registration {
        return Err(Error::Forbidden);
    }
    // Usernames are lowercase by construction, and login lowercases too.
    let username = body.username.trim().to_lowercase();
    let display_name = normalized_display_name(body.display_name.as_deref());
    let mut errors = FieldErrors::new();
    if let Err(e) = validate_username(&username) {
        errors.insert("username".into(), vec![e.to_string().into()]);
    }
    if display_name.is_some_and(|n| n.chars().count() > MAX_DISPLAY_NAME_CHARS) {
        errors.insert(
            "display_name".into(),
            vec![format!("must be at most {MAX_DISPLAY_NAME_CHARS} characters").into()],
        );
    }
    if let Err(e) = validate_password(&body.password) {
        errors.insert("password".into(), vec![e.to_string().into()]);
    }
    if !errors.is_empty() {
        return Err(Error::UnprocessableEntity { errors });
    }

    // Every refusal that needs no hash happens before hashing.
    if users::fetch_user_by_username(&auth.pool, &username)
        .await
        .map_err(db_error)?
        .is_some()
        || registrations::registration_exists(&auth.pool, &username)
            .await
            .map_err(db_error)?
    {
        return Err(username_taken());
    }
    let full = || {
        Error::ServiceUnavailable(
            "too many registration requests are waiting for approval".to_string(),
        )
    };
    if registrations::count_registrations(&auth.pool)
        .await
        .map_err(db_error)?
        >= MAX_PENDING
    {
        return Err(full());
    }

    let password_hash = hash(&auth, body.password).await?;
    let request = registrations::insert_registration(
        &auth.pool,
        &NewRegistration {
            username: &username,
            display_name,
            password_hash: &password_hash,
        },
        MAX_PENDING,
    )
    .await
    .map_err(|e| match e {
        DatabaseError::Auth(AuthError::UsernameTaken) => username_taken(),
        other => db_error(other),
    })?
    .ok_or_else(full)?;
    audit::record(
        &auth.pool,
        Actor::ANONYMOUS,
        "registration.requested",
        Some(&format!("registration:{}", request.id)),
        json!({ "username": request.username }),
    )
    .await;
    Ok(StatusCode::ACCEPTED.into_response())
}

/// List registration requests
///
/// Returns the pending account requests, oldest first. Approved and rejected
/// requests are removed, so every entry still awaits a decision. Requests
/// filed while `[auth] allow_registration` was on stay listed after it is
/// turned off, and can still be approved or rejected.
#[utoipa::path(
    get,
    path = "/v1/registrations",
    tag = "registrations",
    operation_id = "list_registrations",
    responses(
        (status = 200, description = "Pending requests, oldest first.", body = Vec<RegistrationDto>),
    )
)]
async fn list_registrations(State(auth): State<AuthState>) -> Result<Json<Vec<RegistrationDto>>> {
    let requests = registrations::fetch_registrations(&auth.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        requests.into_iter().map(RegistrationDto::from).collect(),
    ))
}

/// The roles of the account to create.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = ApproveRegistrationRequest)]
struct ApproveRequest {
    /// Roles to grant the new account. Duplicates are ignored; `[]` creates an
    /// account without role permissions.
    #[schema(value_type = Vec<malbox_auth::Role>)]
    roles: Vec<String>,
}

/// Approve a registration request
///
/// Creates the account from the request, with the requested username and
/// display name, the requester's own password, and the roles you send. The
/// requester signs in right away without a password change. The request is
/// removed.
///
/// When an administrator created an account with the same username after the
/// request was filed, this answers `409` and the request stays pending; reject
/// it instead.
#[utoipa::path(
    post,
    path = "/v1/registrations/{id}/approve",
    tag = "registrations",
    operation_id = "approve_registration",
    params(("id" = Uuid, Path, description = "ID of the registration request.")),
    request_body = ApproveRequest,
    responses(
        (status = 201, description = "The account was created.", body = UserDto),
        (
            status = 404,
            description = "No pending request has this ID.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The username was taken since the request was filed; the request \
                stays pending.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`roles` names an unknown role.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn approve(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ApproveRequest>,
) -> Result<Response> {
    let roles = canonical_roles(&body.roles)
        .map_err(|message| Error::unprocessable_entity([("roles", message)]))?;

    let mut tx = auth.pool.begin().await?;
    let request = registrations::take_registration(&mut tx, id)
        .await
        .map_err(db_error)?
        .ok_or(Error::NotFound)?;
    let user = users::insert_user(
        &mut tx,
        &NewUser {
            username: &request.username,
            display_name: request.display_name.as_deref(),
            password_hash: &request.password_hash,
            password_change_required: false,
            roles: &roles,
        },
    )
    .await
    .map_err(|e| match e {
        // An administrator created the username since; the request stays
        // pending (the transaction rolls back) until it is rejected.
        DatabaseError::Auth(AuthError::UsernameTaken) => username_taken(),
        other => db_error(other),
    })?;
    tx.commit().await?;
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "registration.approved",
        Some(&format!("user:{}", user.id)),
        json!({ "username": user.username, "roles": user.roles }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(UserDto::from(user))).into_response())
}

/// Reject a registration request
///
/// Deletes the request without creating an account. The username becomes
/// available again, and the requester can file a new request.
#[utoipa::path(
    delete,
    path = "/v1/registrations/{id}",
    tag = "registrations",
    operation_id = "reject_registration",
    params(("id" = Uuid, Path, description = "ID of the registration request.")),
    responses(
        (status = 204, description = "The request was rejected and deleted."),
        (
            status = 404,
            description = "No pending request has this ID.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn reject(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut conn = auth.pool.acquire().await?;
    let request = registrations::take_registration(&mut conn, id)
        .await
        .map_err(db_error)?
        .ok_or(Error::NotFound)?;
    drop(conn);
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "registration.rejected",
        Some(&format!("registration:{id}")),
        json!({ "username": request.username }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
