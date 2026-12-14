use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, State},
    response::IntoResponse,
};
use malbox_database::repositories::custom_transforms::{
    CustomTransform, fetch_all_transforms, fetch_transform,
};
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new()
        .get("/v1/transforms", Access::Authenticated, list_transforms)
        .get("/v1/transforms/{id}", Access::Authenticated, get_transform)
}

/// List transforms
///
/// Returns every custom transform, created through the API or synced from
/// git, newest first, including disabled ones. The list is not paginated.
#[utoipa::path(
    get,
    path = "/v1/transforms",
    tag = "transforms",
    operation_id = "list_transforms",
    responses(
        (status = 200, description = "Every transform, newest first.", body = Vec<CustomTransform>),
    )
)]
async fn list_transforms(State(state): State<AppState>) -> Result<impl IntoResponse> {
    let transforms = fetch_all_transforms(&state.pool)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch transforms: {e}")))?;

    Ok(Json(transforms))
}

/// Get a transform
///
/// Returns one custom transform, including its source.
#[utoipa::path(
    get,
    path = "/v1/transforms/{id}",
    tag = "transforms",
    operation_id = "get_transform",
    params(("id" = Uuid, Path, description = "Transform ID (the `id` field, not `transform_id`).")),
    responses(
        (status = 200, description = "The transform.", body = CustomTransform),
        (status = 404, description = "No transform has this ID (`Transform not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_transform(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse> {
    let transform = fetch_transform(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch transform: {e}")))?;

    transform
        .map(Json)
        .ok_or_else(|| Error::ResourceNotFound("Transform not found".to_owned()))
}
