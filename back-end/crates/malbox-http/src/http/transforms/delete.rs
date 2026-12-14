use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_database::repositories::custom_transforms::delete_transform;
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new().delete(
        "/v1/transforms/{id}",
        Access::Permission(Permission::TransformManage),
        delete_transform_handler,
    )
}

/// Delete a transform
///
/// Deletes the transform permanently. Git-synced transforms cannot be
/// deleted through the API and answer `404`.
#[utoipa::path(
    delete,
    path = "/v1/transforms/{id}",
    tag = "transforms",
    operation_id = "delete_transform",
    params(("id" = Uuid, Path, description = "Transform ID (the `id` field, not `transform_id`).")),
    responses(
        (status = 204, description = "The transform was deleted."),
        (status = 404, description = "No transform has this ID, or it is git-synced (`Transform not found or is git-synced`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn delete_transform_handler(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse> {
    let transform = delete_transform(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to delete transform: {e}")))?;

    transform
        .map(|_| StatusCode::NO_CONTENT)
        .ok_or_else(|| Error::ResourceNotFound("Transform not found or is git-synced".to_owned()))
}
