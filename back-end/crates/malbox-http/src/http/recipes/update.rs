use super::{can_read, can_write};
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, State},
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_database::repositories::recipes::{
    Recipe, RecipeScope, RecipeUpdate, fetch_recipe, update_recipe,
};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new().put(
        "/v1/recipes/{id}",
        Access::Permission(Permission::RecipeWrite),
        update_recipe_handler,
    )
}

/// Changes to a recipe. Omitted or `null` fields keep their current value.
#[derive(Deserialize, utoipa::ToSchema)]
struct UpdateRecipeRequest {
    /// New display name. Not checked for blanks, unlike on create.
    name: Option<String>,
    /// New description. A description cannot be removed, only replaced.
    description: Option<String>,
    /// New scope: `personal` or `shared` (case-insensitive).
    #[schema(example = "shared")]
    scope: Option<String>,
    /// New tags, replacing all current ones.
    tags: Option<Vec<String>>,
    /// New transform steps, replacing the current ones.
    steps: Option<serde_json::Value>,
}

/// Update a recipe
///
/// Changes the fields you send and keeps the others. You can change your own
/// recipes; with `recipe:manage` you can change any recipe, including those
/// created before accounts existed. The author never changes.
#[utoipa::path(
    put,
    path = "/v1/recipes/{id}",
    tag = "recipes",
    operation_id = "update_recipe",
    params(("id" = Uuid, Path, description = "Recipe ID.")),
    request_body = UpdateRecipeRequest,
    responses(
        (status = 200, description = "The updated recipe.", body = Recipe),
        (status = 403, description = "The recipe is shared but not yours, and you lack `recipe:manage`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No recipe with this ID is visible to you (`Recipe not found`).", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`scope` is not `personal` or `shared`.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn update_recipe_handler(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(request): Json<UpdateRecipeRequest>,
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

    let scope = match request.scope.as_deref().map(str::to_lowercase).as_deref() {
        Some("personal") => Some(RecipeScope::Personal),
        Some("shared") => Some(RecipeScope::Shared),
        Some(_) => {
            return Err(Error::unprocessable_entity([(
                "scope",
                "must be 'personal' or 'shared'",
            )]));
        }
        None => None,
    };

    let update = RecipeUpdate {
        name: request.name,
        description: request.description,
        scope,
        tags: request.tags,
        steps: request.steps,
    };

    let recipe = update_recipe(&state.pool, id, update)
        .await
        .map_err(|e| Error::Internal(format!("Failed to update recipe: {e}")))?;

    recipe.map(Json).ok_or_else(not_found)
}
