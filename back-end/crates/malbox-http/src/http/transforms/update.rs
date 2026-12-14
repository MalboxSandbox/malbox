use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, State},
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_database::repositories::custom_transforms::{
    CustomTransform, CustomTransformUpdate, TransformKind, update_transform,
};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new().put(
        "/v1/transforms/{id}",
        Access::Permission(Permission::TransformManage),
        update_transform_handler,
    )
}

/// Changes to a transform. Omitted or `null` fields keep their current value;
/// `transform_id` cannot change.
#[derive(Deserialize, utoipa::ToSchema)]
struct UpdateTransformRequest {
    /// New display name. Not checked for blanks, unlike on create.
    name: Option<String>,
    /// New category. Not checked for blanks, unlike on create.
    category: Option<String>,
    /// New language: `yaml`, `js` or `wasm` (case-insensitive).
    #[schema(example = "yaml")]
    kind: Option<String>,
    /// New source code or module payload.
    content: Option<String>,
    /// Whether the web UI loads the transform.
    enabled: Option<bool>,
}

/// Update a transform
///
/// Changes the fields you send and keeps the others. Git-synced transforms
/// are read-only and answer `404`; change them in their git source instead.
#[utoipa::path(
    put,
    path = "/v1/transforms/{id}",
    tag = "transforms",
    operation_id = "update_transform",
    params(("id" = Uuid, Path, description = "Transform ID (the `id` field, not `transform_id`).")),
    request_body = UpdateTransformRequest,
    responses(
        (status = 200, description = "The updated transform.", body = CustomTransform),
        (status = 404, description = "No transform has this ID, or it is git-synced (`Transform not found or is git-synced`).", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`kind` is not `yaml`, `js` or `wasm`.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn update_transform_handler(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(request): Json<UpdateTransformRequest>,
) -> Result<impl IntoResponse> {
    let kind = match request.kind.as_deref().map(str::to_lowercase).as_deref() {
        Some("yaml") => Some(TransformKind::Yaml),
        Some("js") => Some(TransformKind::Js),
        Some("wasm") => Some(TransformKind::Wasm),
        Some(_) => {
            return Err(Error::unprocessable_entity([(
                "kind",
                "must be 'yaml', 'js', or 'wasm'",
            )]));
        }
        None => None,
    };

    let update = CustomTransformUpdate {
        name: request.name,
        category: request.category,
        kind,
        content: request.content,
        enabled: request.enabled,
    };

    let transform = update_transform(&state.pool, id, update)
        .await
        .map_err(|e| Error::Internal(format!("Failed to update transform: {e}")))?;

    transform
        .map(Json)
        .ok_or_else(|| Error::ResourceNotFound("Transform not found or is git-synced".to_owned()))
}
