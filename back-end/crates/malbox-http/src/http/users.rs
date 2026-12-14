//! `/v1/users` and `/v1/roles`: account administration.

use std::borrow::Cow;
use std::collections::HashMap;

use axum::Json;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use malbox_auth::{Permission, Role, validate_password, validate_username};
use malbox_database::error::{AuthError, DatabaseError};
use malbox_database::repositories::users::{self, NewUser, NextLogin, User};
use malbox_database::repositories::{api_keys, sessions};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::audit::{self, Actor};
use super::auth::api_keys::ApiKeyDto;
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::auth::{AuthState, db_error, hash};
use super::{Result, error::Error};

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    list_users,
    create_user,
    get_user,
    update_user,
    reset_password,
    list_api_keys,
    revoke_api_key,
    revoke_sessions,
    list_roles,
))]
pub(crate) struct ApiDoc;

pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    let manage = Access::Permission(Permission::UserManage);
    Routes::new()
        .get("/v1/users", manage, list_users)
        .post("/v1/users", manage, create_user)
        .get("/v1/users/{id}", manage, get_user)
        .patch("/v1/users/{id}", manage, update_user)
        .post("/v1/users/{id}/password", manage, reset_password)
        .get("/v1/users/{id}/api-keys", manage, list_api_keys)
        .delete("/v1/users/{id}/api-keys/{key_id}", manage, revoke_api_key)
        .delete("/v1/users/{id}/sessions", manage, revoke_sessions)
        .get("/v1/roles", Access::Authenticated, list_roles)
}

/// A user account. Never contains the password or its hash.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = User)]
pub(super) struct UserDto {
    /// User ID, used in `/v1/users/{id}`.
    id: Uuid,
    /// Unique, lowercase username; it cannot be changed.
    username: String,
    /// Display name; `null` when unset.
    display_name: Option<String>,
    /// The account's built-in roles.
    #[schema(value_type = Vec<malbox_auth::Role>)]
    roles: Vec<String>,
    /// Whether the account is disabled: it cannot sign in, and its API keys do
    /// not work.
    disabled: bool,
    /// Whether the user must replace a temporary password at the next browser
    /// sign-in before using the API with a session.
    password_change_required: bool,
    /// When the account was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
}

impl From<User> for UserDto {
    fn from(u: User) -> Self {
        Self {
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            roles: u.roles,
            disabled: u.disabled_at.is_some(),
            password_change_required: u.password_change_required,
            created_on: u.created_on,
        }
    }
}

pub(super) type FieldErrors = HashMap<Cow<'static, str>, Vec<Cow<'static, str>>>;

/// The canonical, deduplicated names of `roles`, or the message for the
/// `roles` field when one is not a built-in role.
pub(super) fn canonical_roles(roles: &[String]) -> std::result::Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::with_capacity(roles.len());
    for role in roles {
        let parsed: Role = role.parse().map_err(|_| format!("unknown role `{role}`"))?;
        if !names.iter().any(|n| n == parsed.as_str()) {
            names.push(parsed.as_str().to_string());
        }
    }
    Ok(names)
}

/// A display name as stored: trimmed, and absent when empty.
pub(super) fn normalized_display_name(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|n| !n.is_empty())
}

async fn existing_user(auth: &AuthState, id: Uuid) -> Result<User> {
    users::fetch_user(&auth.pool, id)
        .await
        .map_err(db_error)?
        .ok_or(Error::NotFound)
}

/// List users
///
/// Returns every account, enabled or disabled, ordered by username.
#[utoipa::path(
    get,
    path = "/v1/users",
    tag = "users",
    operation_id = "list_users",
    responses(
        (status = 200, description = "Every user, ordered by username.", body = Vec<UserDto>),
    )
)]
async fn list_users(State(auth): State<AuthState>) -> Result<Json<Vec<UserDto>>> {
    let users = users::fetch_users(&auth.pool).await.map_err(db_error)?;
    Ok(Json(users.into_iter().map(UserDto::from).collect()))
}

/// Get a user
///
/// Returns one account by its ID.
#[utoipa::path(
    get,
    path = "/v1/users/{id}",
    tag = "users",
    operation_id = "get_user",
    params(("id" = Uuid, Path, description = "ID of the user.")),
    responses(
        (status = 200, description = "The user.", body = UserDto),
        (status = 404, description = "No user has this ID.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_user(State(auth): State<AuthState>, Path(id): Path<Uuid>) -> Result<Json<UserDto>> {
    existing_user(&auth, id).await.map(UserDto::from).map(Json)
}

/// A new account.
#[derive(Deserialize, utoipa::ToSchema)]
struct CreateUserRequest {
    /// Unique username: 2 to 32 characters of lowercase letters, digits, `.`,
    /// `_` and `-`, starting with a letter or digit. It cannot be changed later.
    #[schema(pattern = "^[a-z0-9][a-z0-9._-]{1,31}$")]
    username: String,
    /// Display name, trimmed; omitted, `null` or blank means none.
    display_name: Option<String>,
    /// Temporary password of 12 to 128 characters. The user must replace it at
    /// the first browser sign-in.
    #[schema(format = Password, min_length = 12, max_length = 128)]
    password: String,
    /// Roles to grant. Duplicates are ignored; `[]` grants no role permissions.
    #[schema(value_type = Vec<malbox_auth::Role>)]
    roles: Vec<String>,
}

/// Create a user
///
/// Creates an account with a temporary password that you choose and hand to
/// the user. The user must replace it at the first browser sign-in; until then
/// only login, logout, `GET /v1/auth/me` and `POST /v1/auth/password` work for
/// their sessions. To let people request accounts themselves, see
/// `POST /v1/auth/register`.
#[utoipa::path(
    post,
    path = "/v1/users",
    tag = "users",
    operation_id = "create_user",
    request_body = CreateUserRequest,
    responses(
        (status = 201, description = "The account was created.", body = UserDto),
        (
            status = 409,
            description = "The username is already taken.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`username` does not match the username rules, `password` is not \
                12 to 128 characters, or `roles` names an unknown role. Every invalid field is \
                reported.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn create_user(
    State(auth): State<AuthState>,
    principal: Principal,
    Json(body): Json<CreateUserRequest>,
) -> Result<Response> {
    let mut errors = FieldErrors::new();
    if let Err(e) = validate_username(&body.username) {
        errors.insert("username".into(), vec![e.to_string().into()]);
    }
    if let Err(e) = validate_password(&body.password) {
        errors.insert("password".into(), vec![e.to_string().into()]);
    }
    let roles = canonical_roles(&body.roles).unwrap_or_else(|message| {
        errors.insert("roles".into(), vec![message.into()]);
        Vec::new()
    });
    if !errors.is_empty() {
        return Err(Error::UnprocessableEntity { errors });
    }

    let password_hash = hash(&auth, body.password).await?;
    let mut tx = auth.pool.begin().await?;
    let user = users::insert_user(
        &mut tx,
        &NewUser {
            username: &body.username,
            display_name: normalized_display_name(body.display_name.as_deref()),
            password_hash: &password_hash,
            // The administrator chose the password, so the user replaces it.
            password_change_required: true,
            roles: &roles,
        },
    )
    .await
    .map_err(|e| match e {
        DatabaseError::Auth(AuthError::UsernameTaken) => {
            Error::Conflict("username is already taken".to_string())
        }
        other => db_error(other),
    })?;
    tx.commit().await?;
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "user.created",
        Some(&format!("user:{}", user.id)),
        json!({ "username": user.username, "roles": user.roles }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(UserDto::from(user))).into_response())
}

/// Changes to an account. Omitted fields and fields sent as `null` stay
/// unchanged.
#[derive(Deserialize, utoipa::ToSchema)]
struct UpdateUserRequest {
    /// New display name, trimmed. A blank string clears it; `null` leaves it
    /// unchanged.
    display_name: Option<String>,
    /// New role list, replacing the current one. Duplicates are ignored; `[]`
    /// removes every role.
    #[schema(value_type = Option<Vec<malbox_auth::Role>>)]
    roles: Option<Vec<String>>,
    /// `true` disables the account and ends its browser sessions; its API keys
    /// stop working while it is disabled. `false` enables it again.
    disabled: Option<bool>,
}

/// Update a user
///
/// Changes the display name, roles or disabled state of an account and returns
/// the result. All changes apply together or not at all. Role changes take
/// effect on the next request, including requests made with the user's
/// existing API keys.
///
/// The instance must keep at least one enabled `admin`: a change that would
/// leave none answers `409` and changes nothing. Usernames cannot be changed,
/// and accounts cannot be deleted, only disabled.
#[utoipa::path(
    patch,
    path = "/v1/users/{id}",
    tag = "users",
    operation_id = "update_user",
    params(("id" = Uuid, Path, description = "ID of the user.")),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "The updated user.", body = UserDto),
        (status = 404, description = "No user has this ID.", body = crate::http::openapi::ErrorBody),
        (
            status = 409,
            description = "The change would leave no enabled `admin`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`roles` names an unknown role.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn update_user(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<UserDto>> {
    let roles = body
        .roles
        .as_deref()
        .map(canonical_roles)
        .transpose()
        .map_err(|message| Error::unprocessable_entity([("roles", message)]))?;
    let before = existing_user(&auth, id).await?;

    let mut tx = auth.pool.begin().await?;
    // Locks the enabled admins before anything changes, so two requests
    // cannot each remove a different last-but-one admin.
    users::count_enabled_admins(&mut tx)
        .await
        .map_err(db_error)?;
    let mut changed = serde_json::Map::new();
    if let Some(name) = body.display_name.as_deref() {
        let name = normalized_display_name(Some(name));
        users::set_user_display_name(&mut tx, id, name)
            .await
            .map_err(db_error)?;
        changed.insert("display_name".into(), json!(name));
    }
    if let Some(roles) = &roles {
        users::set_user_roles(&mut tx, id, roles)
            .await
            .map_err(db_error)?;
        changed.insert("roles".into(), json!({ "from": before.roles, "to": roles }));
    }
    if let Some(disabled) = body.disabled {
        if disabled {
            users::disable_user(&mut tx, id).await.map_err(db_error)?;
        } else {
            users::enable_user(&mut tx, id).await.map_err(db_error)?;
        }
        changed.insert(
            "disabled".into(),
            json!({ "from": before.disabled_at.is_some(), "to": disabled }),
        );
    }
    if users::count_enabled_admins(&mut tx)
        .await
        .map_err(db_error)?
        == 0
    {
        // Dropping the transaction rolls the change back.
        return Err(Error::Conflict(
            "the instance must keep at least one enabled admin".to_string(),
        ));
    }
    tx.commit().await?;

    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "user.updated",
        Some(&format!("user:{id}")),
        serde_json::Value::Object(changed),
    )
    .await;
    existing_user(&auth, id).await.map(UserDto::from).map(Json)
}

/// A temporary password for an account.
#[derive(Deserialize, utoipa::ToSchema)]
struct ResetPasswordRequest {
    /// Temporary password of 12 to 128 characters, which the user must replace
    /// at the next browser sign-in.
    #[schema(format = Password, min_length = 12, max_length = 128)]
    password: String,
}

/// Reset a user's password
///
/// Sets a temporary password that the user must replace at the next browser
/// sign-in. It also ends all the user's browser sessions and revokes all their
/// API keys, so whoever held a credential under the old password loses it.
/// The user creates new keys after changing the password.
#[utoipa::path(
    post,
    path = "/v1/users/{id}/password",
    tag = "users",
    operation_id = "reset_user_password",
    params(("id" = Uuid, Path, description = "ID of the user.")),
    request_body = ResetPasswordRequest,
    responses(
        (
            status = 204,
            description = "The password was reset; the user's sessions ended and their API keys \
                were revoked."
        ),
        (status = 404, description = "No user has this ID.", body = crate::http::openapi::ErrorBody),
        (
            status = 422,
            description = "`password` is not 12 to 128 characters.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn reset_password(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<StatusCode> {
    validate_password(&body.password)
        .map_err(|e| Error::unprocessable_entity([("password", e.to_string())]))?;
    existing_user(&auth, id).await?;
    let password_hash = hash(&auth, body.password).await?;

    let mut tx = auth.pool.begin().await?;
    users::set_password(&mut tx, id, &password_hash, NextLogin::MustChangePassword)
        .await
        .map_err(db_error)?;
    // Whoever held a session or API key under the old password loses it.
    sessions::delete_sessions_for_user(&mut tx, id, None)
        .await
        .map_err(db_error)?;
    let revoked_api_keys = api_keys::delete_api_keys_for_user(&mut tx, id)
        .await
        .map_err(db_error)?;
    tx.commit().await?;
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "user.password_reset",
        Some(&format!("user:{id}")),
        json!({ "revoked_api_keys": revoked_api_keys }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// List a user's API keys
///
/// Returns the metadata of the user's keys, newest first, including expired
/// ones. Tokens are never returned.
#[utoipa::path(
    get,
    path = "/v1/users/{id}/api-keys",
    tag = "users",
    operation_id = "list_user_api_keys",
    params(("id" = Uuid, Path, description = "ID of the user.")),
    responses(
        (status = 200, description = "The user's API keys, newest first.", body = Vec<ApiKeyDto>),
        (status = 404, description = "No user has this ID.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_api_keys(
    State(auth): State<AuthState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ApiKeyDto>>> {
    existing_user(&auth, id).await?;
    let keys = api_keys::fetch_api_keys_for_user(&auth.pool, id)
        .await
        .map_err(db_error)?;
    Ok(Json(keys.into_iter().map(ApiKeyDto::from).collect()))
}

/// Revoke a user's API key
///
/// Deletes one key of the user; clients using it get `401` from then on. To
/// revoke all of a user's keys at once, reset their password.
#[utoipa::path(
    delete,
    path = "/v1/users/{id}/api-keys/{key_id}",
    tag = "users",
    operation_id = "revoke_user_api_key",
    params(
        ("id" = Uuid, Path, description = "ID of the user owning the key."),
        ("key_id" = Uuid, Path, description = "ID of the key to revoke."),
    ),
    responses(
        (status = 204, description = "The key was revoked."),
        (
            status = 404,
            description = "The user has no key with this ID, or no user has this ID.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn revoke_api_key(
    State(auth): State<AuthState>,
    principal: Principal,
    Path((id, key_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    if !api_keys::delete_api_key(&auth.pool, key_id, id)
        .await
        .map_err(db_error)?
    {
        return Err(Error::NotFound);
    }
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "api_key.revoked",
        Some(&format!("api_key:{key_id}")),
        json!({ "user_id": id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// End a user's sessions
///
/// Signs the user out of every browser session. Their API keys keep working;
/// revoke those separately or reset the password.
#[utoipa::path(
    delete,
    path = "/v1/users/{id}/sessions",
    tag = "users",
    operation_id = "revoke_user_sessions",
    params(("id" = Uuid, Path, description = "ID of the user.")),
    responses(
        (status = 204, description = "Every session of the user ended."),
        (status = 404, description = "No user has this ID.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn revoke_sessions(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    existing_user(&auth, id).await?;
    let mut conn = auth.pool.acquire().await?;
    let revoked = sessions::delete_sessions_for_user(&mut conn, id, None)
        .await
        .map_err(db_error)?;
    drop(conn);
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "session.revoked",
        Some(&format!("user:{id}")),
        json!({ "count": revoked }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// A built-in role and the permissions it grants.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RoleDefinition)]
struct RoleDto {
    /// Name of the role.
    #[schema(value_type = malbox_auth::Role)]
    name: &'static str,
    /// Every permission the role grants, including those of the roles below it.
    #[schema(value_type = Vec<malbox_auth::Permission>)]
    permissions: Vec<&'static str>,
}

/// List roles
///
/// Returns the built-in roles from least to most privileged, each with the
/// permissions it grants. Each role holds every permission of the one before
/// it. Use the names in the `roles` fields of the user and registration
/// endpoints.
#[utoipa::path(
    get,
    path = "/v1/roles",
    tag = "roles",
    operation_id = "list_roles",
    responses(
        (status = 200, description = "The built-in roles, least privileged first.", body = Vec<RoleDto>),
    )
)]
async fn list_roles() -> Json<Vec<RoleDto>> {
    Json(
        Role::ALL
            .into_iter()
            .map(|role| RoleDto {
                name: role.as_str(),
                permissions: role.permissions().iter().map(Permission::as_str).collect(),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_canonical_and_deduplicated() {
        let given = ["analyst", "viewer", "analyst"].map(String::from);
        assert_eq!(canonical_roles(&given).unwrap(), ["analyst", "viewer"]);
        assert_eq!(canonical_roles(&[]).unwrap(), Vec::<String>::new());
        assert!(
            canonical_roles(&["Admin".to_string()]).is_err(),
            "role names are case-sensitive"
        );
        assert!(canonical_roles(&["wizard".to_string()]).is_err());
    }

    #[test]
    fn display_name_is_trimmed_and_empty_clears_it() {
        assert_eq!(normalized_display_name(Some("  Ada  ")), Some("Ada"));
        assert_eq!(normalized_display_name(Some("   ")), None);
        assert_eq!(normalized_display_name(None), None);
    }
}
