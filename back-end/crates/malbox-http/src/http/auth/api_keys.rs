//! The caller's own API keys.

use axum::Json;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use malbox_auth::{ApiKeyToken, Permission, PermissionSet};
use malbox_database::error::{AuthError, DatabaseError};
use malbox_database::repositories::api_keys::{self, ApiKey, NewApiKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::principal::Principal;
use super::routes::{Access, Routes};
use super::{AuthState, db_error};
use crate::http::audit::{self, Actor};
use crate::http::{Result, error::Error};

/// Longest key name, in characters.
const MAX_NAME_CHARS: usize = 64;
/// Longest lifetime a key can be given, in days.
const MAX_EXPIRY_DAYS: u32 = 3650;

pub(super) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    Routes::new()
        .get("/v1/auth/api-keys", Access::Session, list)
        .post("/v1/auth/api-keys", Access::Session, create)
        .delete("/v1/auth/api-keys/{id}", Access::Session, revoke)
}

/// API key metadata. Never contains the token.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = ApiKey)]
pub(crate) struct ApiKeyDto {
    /// Key ID, used to revoke the key.
    id: Uuid,
    /// Name of the key, unique among its owner's keys.
    name: String,
    /// The first 12 characters of the token, to recognize the key. It cannot
    /// authenticate a request.
    prefix: String,
    /// The permissions the key is restricted to. `null` means unrestricted: the
    /// key holds every permission of its owner. Either way the key's effective
    /// permissions never exceed what its owner's current roles grant.
    #[schema(value_type = Option<Vec<malbox_auth::Permission>>)]
    permissions: Option<Vec<String>>,
    /// When the key was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
    /// When the key stops working (RFC 3339); `null` when it never expires.
    #[serde(with = "time::serde::rfc3339::option")]
    expires_on: Option<OffsetDateTime>,
    /// When the key last authenticated a request (RFC 3339), recorded at most
    /// about once a minute; `null` when it was never used.
    #[serde(with = "time::serde::rfc3339::option")]
    last_used_on: Option<OffsetDateTime>,
}

impl From<ApiKey> for ApiKeyDto {
    fn from(k: ApiKey) -> Self {
        Self {
            id: k.id,
            name: k.name,
            prefix: k.token_prefix,
            permissions: k.permissions,
            created_on: k.created_on,
            expires_on: k.expires_on,
            last_used_on: k.last_used_on,
        }
    }
}

/// List your API keys
///
/// Returns the metadata of your keys, newest first, including expired ones.
/// Tokens are never returned after creation.
///
/// Requires a browser session: an API key cannot list or manage keys.
#[utoipa::path(
    get,
    path = "/v1/auth/api-keys",
    tag = "api-keys",
    operation_id = "list_api_keys",
    responses(
        (status = 200, description = "Your API keys, newest first.", body = Vec<ApiKeyDto>),
    )
)]
async fn list(State(auth): State<AuthState>, principal: Principal) -> Result<Json<Vec<ApiKeyDto>>> {
    let keys = api_keys::fetch_api_keys_for_user(&auth.pool, principal.user_id)
        .await
        .map_err(db_error)?;
    Ok(Json(keys.into_iter().map(ApiKeyDto::from).collect()))
}

/// A new API key.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = CreateApiKeyRequest)]
struct CreateRequest {
    /// Name of 1 to 64 characters after trimming surrounding whitespace, unique
    /// among your keys.
    name: String,
    /// Restrict the key to these permissions, each of which you must currently
    /// hold. Omit or send `null` for an unrestricted key that holds all your
    /// permissions; `[]` grants none.
    #[schema(value_type = Option<Vec<malbox_auth::Permission>>)]
    permissions: Option<Vec<String>>,
    /// Days until the key expires, from 1 to 3650. Omit or send `null` for a key
    /// that never expires.
    #[schema(minimum = 1, maximum = 3650)]
    expires_in_days: Option<u32>,
}

/// A created API key and its token.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = CreatedApiKey)]
struct CreatedResponse {
    /// Metadata of the new key.
    key: ApiKeyDto,
    /// The secret token, sent as `Authorization: Bearer <token>`. It is returned
    /// only in this response and cannot be retrieved later.
    token: String,
}

/// The requested permission names in canonical form, checked to be known and
/// within `held`.
fn requested_permissions(names: &[String], held: PermissionSet) -> Result<Vec<String>> {
    let mut set = PermissionSet::empty();
    for name in names {
        let permission: Permission = name.parse().map_err(|_| {
            Error::unprocessable_entity([("permissions", format!("unknown permission `{name}`"))])
        })?;
        if !held.contains(permission) {
            return Err(Error::unprocessable_entity([(
                "permissions",
                format!("you do not hold `{permission}`"),
            )]));
        }
        set.insert(permission);
    }
    Ok(set.iter().map(|p| p.as_str().to_string()).collect())
}

/// Create an API key
///
/// Creates a key that acts as you, for scripts and the CLI. The response holds
/// the token, the only time it is returned: store it right away.
///
/// A key never holds more than you: its effective permissions are its
/// restriction intersected with your current roles, so removing a role from
/// you also removes it from your existing keys. A key stops working when it
/// expires, is revoked, or your account is disabled.
///
/// Requires a browser session: an API key cannot create keys.
#[utoipa::path(
    post,
    path = "/v1/auth/api-keys",
    tag = "api-keys",
    operation_id = "create_api_key",
    request_body = CreateRequest,
    responses(
        (status = 201, description = "The key was created.", body = CreatedResponse),
        (
            status = 409,
            description = "You already have a key with this name.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`name` is empty or longer than 64 characters, `permissions` names \
                an unknown permission or one you do not hold, or `expires_in_days` is outside \
                1 to 3650.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn create(
    State(auth): State<AuthState>,
    principal: Principal,
    Json(body): Json<CreateRequest>,
) -> Result<Response> {
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(Error::unprocessable_entity([(
            "name",
            format!("must be 1 to {MAX_NAME_CHARS} characters"),
        )]));
    }
    let permissions = body
        .permissions
        .as_deref()
        .map(|names| requested_permissions(names, principal.permissions))
        .transpose()?;
    let expires_on = match body.expires_in_days {
        None => None,
        Some(days) if (1..=MAX_EXPIRY_DAYS).contains(&days) => {
            Some(OffsetDateTime::now_utc() + Duration::days(i64::from(days)))
        }
        Some(_) => {
            return Err(Error::unprocessable_entity([(
                "expires_in_days",
                format!("must be between 1 and {MAX_EXPIRY_DAYS}"),
            )]));
        }
    };

    let token = ApiKeyToken::generate();
    let mut conn = auth.pool.acquire().await?;
    let key = api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: principal.user_id,
            name,
            token_hash: &token.digest(),
            token_prefix: token.display_prefix(),
            permissions: permissions.as_deref(),
            expires_on,
        },
    )
    .await
    .map_err(|e| match e {
        DatabaseError::Auth(AuthError::KeyNameTaken) => {
            Error::Conflict("an API key with this name already exists".to_string())
        }
        other => db_error(other),
    })?;
    drop(conn);
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "api_key.created",
        Some(&format!("api_key:{}", key.id)),
        json!({ "name": key.name, "permissions": key.permissions }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(CreatedResponse {
            key: ApiKeyDto::from(key),
            token: token.expose().to_string(),
        }),
    )
        .into_response())
}

/// Revoke an API key
///
/// Deletes one of your keys; clients using it get `401` from then on.
/// Administrators revoke other users' keys with
/// `DELETE /v1/users/{id}/api-keys/{key_id}`.
///
/// Requires a browser session: an API key cannot revoke keys, not even itself.
#[utoipa::path(
    delete,
    path = "/v1/auth/api-keys/{id}",
    tag = "api-keys",
    operation_id = "revoke_api_key",
    params(("id" = Uuid, Path, description = "ID of the key to revoke.")),
    responses(
        (status = 204, description = "The key was revoked."),
        (
            status = 404,
            description = "You have no key with this ID.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn revoke(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    if !api_keys::delete_api_key(&auth.pool, id, principal.user_id)
        .await
        .map_err(db_error)?
    {
        return Err(Error::NotFound);
    }
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "api_key.revoked",
        Some(&format!("api_key:{id}")),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
