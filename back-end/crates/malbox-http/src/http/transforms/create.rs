use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use malbox_auth::Permission;
use malbox_database::repositories::custom_transforms::{
    CustomTransform, NewCustomTransform, TransformKind, fetch_transform_by_transform_id,
    insert_transform,
};
use serde::Deserialize;

pub(crate) fn routes() -> Routes {
    Routes::new().post(
        "/v1/transforms",
        Access::Permission(Permission::TransformManage),
        create_transform,
    )
}

/// A new transform.
#[derive(Deserialize, utoipa::ToSchema)]
struct CreateTransformRequest {
    /// Stable identifier, unique across transforms; must not be blank.
    transform_id: String,
    /// Display name; must not be blank.
    name: String,
    /// Grouping category shown in the web UI; must not be blank.
    category: String,
    /// Language of `content`: `yaml`, `js` or `wasm` (case-insensitive).
    #[schema(example = "js")]
    kind: String,
    /// Transform source code or module payload. Not checked by the server.
    content: String,
    /// Whether the web UI loads the transform; defaults to `true`.
    enabled: Option<bool>,
}

/// Create a transform
///
/// Adds a custom report transform. Transforms created through the API are
/// never git-synced, so you can change and delete them later.
#[utoipa::path(
    post,
    path = "/v1/transforms",
    tag = "transforms",
    operation_id = "create_transform",
    request_body = CreateTransformRequest,
    responses(
        (status = 201, description = "The created transform.", body = CustomTransform),
        (status = 422, description = "`transform_id`, `name` or `category` is blank, `kind` is not `yaml`, `js` or `wasm`, or a transform with this `transform_id` already exists.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn create_transform(
    State(state): State<AppState>,
    Json(request): Json<CreateTransformRequest>,
) -> Result<impl IntoResponse> {
    if request.transform_id.trim().is_empty() {
        return Err(Error::unprocessable_entity([(
            "transform_id",
            "must not be empty",
        )]));
    }

    if request.name.trim().is_empty() {
        return Err(Error::unprocessable_entity([("name", "must not be empty")]));
    }

    if request.category.trim().is_empty() {
        return Err(Error::unprocessable_entity([(
            "category",
            "must not be empty",
        )]));
    }

    let kind = match request.kind.to_lowercase().as_str() {
        "yaml" => TransformKind::Yaml,
        "js" => TransformKind::Js,
        "wasm" => TransformKind::Wasm,
        _ => {
            return Err(Error::unprocessable_entity([(
                "kind",
                "must be 'yaml', 'js', or 'wasm'",
            )]));
        }
    };

    // Check for duplicate transform_id
    let existing = fetch_transform_by_transform_id(&state.pool, &request.transform_id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to check for existing transform: {e}")))?;

    if existing.is_some() {
        return Err(Error::unprocessable_entity([(
            "transform_id",
            "a transform with this ID already exists",
        )]));
    }

    let new_transform = NewCustomTransform {
        transform_id: request.transform_id,
        name: request.name,
        category: request.category,
        kind,
        content: request.content,
        enabled: request.enabled.unwrap_or(true),
        git_synced: false,
    };

    let transform = insert_transform(&state.pool, new_transform)
        .await
        .map_err(|e| Error::Internal(format!("Failed to insert transform: {e}")))?;

    Ok((StatusCode::CREATED, Json(transform)))
}
