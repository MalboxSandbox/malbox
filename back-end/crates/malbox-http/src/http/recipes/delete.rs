use super::{can_read, can_write};
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_database::repositories::recipes::{delete_recipe, fetch_recipe};
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new().delete(
        "/v1/recipes/{id}",
        Access::Permission(Permission::RecipeWrite),
        delete_recipe_handler,
    )
}

/// Delete a recipe
///
/// Deletes the recipe permanently. You can delete your own recipes; with
/// `recipe:manage` you can delete any recipe.
#[utoipa::path(
    delete,
    path = "/v1/recipes/{id}",
    tag = "recipes",
    operation_id = "delete_recipe",
    params(("id" = Uuid, Path, description = "Recipe ID.")),
    responses(
        (status = 204, description = "The recipe was deleted."),
        (status = 403, description = "The recipe is shared but not yours, and you lack `recipe:manage`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No recipe with this ID is visible to you (`Recipe not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn delete_recipe_handler(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse> {
    let not_found = || Error::ResourceNotFound("Recipe not found".to_owned());
    let existing = fetch_recipe(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch recipe: {e}")))?
        .filter(|r| can_read(&principal, r))
        .ok_or_else(not_found)?;
    if !can_write(&principal, &existing) {
        return Err(Error::Forbidden);
    }

    let recipe = delete_recipe(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to delete recipe: {e}")))?;

    recipe.map(|_| StatusCode::NO_CONTENT).ok_or_else(not_found)
}
