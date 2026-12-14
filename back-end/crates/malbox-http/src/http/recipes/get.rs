use super::can_read;
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, Query, State},
    response::IntoResponse,
};
use malbox_database::repositories::recipes::{
    Recipe, RecipeScope, fetch_all_recipes, fetch_recipe, fetch_recipes_by_author,
    fetch_recipes_by_scope, fetch_recipes_by_tag,
};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) fn routes() -> Routes {
    Routes::new()
        .get("/v1/recipes", Access::Authenticated, list_recipes)
        .get("/v1/recipes/{id}", Access::Authenticated, get_recipe)
}

// Only the first filter given applies, in the order author, scope, tag.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ListRecipesQuery {
    /// Only recipes whose `author` label is exactly this username.
    author: Option<String>,
    /// Only recipes with this scope: `personal` or `shared`
    /// (case-insensitive).
    scope: Option<String>,
    /// Only recipes carrying this tag (exact match).
    tag: Option<String>,
}

/// List recipes
///
/// Returns the recipes you can see, newest first: every shared recipe and
/// your own personal ones, or every recipe with `recipe:manage`. The list is
/// not paginated.
///
/// Filter with at most one of `author`, `scope` and `tag`: when you send
/// several, only the first of them in that order applies.
#[utoipa::path(
    get,
    path = "/v1/recipes",
    tag = "recipes",
    operation_id = "list_recipes",
    params(ListRecipesQuery),
    responses(
        (status = 200, description = "The visible recipes, newest first.", body = Vec<Recipe>),
        (status = 422, description = "`scope` is not `personal` or `shared`.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_recipes(
    State(state): State<AppState>,
    principal: Principal,
    Query(query): Query<ListRecipesQuery>,
) -> Result<impl IntoResponse> {
    let mut recipes = if let Some(author) = query.author {
        fetch_recipes_by_author(&state.pool, &author)
            .await
            .map_err(|e| Error::Internal(format!("Failed to fetch recipes: {e}")))?
    } else if let Some(scope_str) = query.scope {
        let scope = match scope_str.to_lowercase().as_str() {
            "personal" => RecipeScope::Personal,
            "shared" => RecipeScope::Shared,
            _ => {
                return Err(Error::unprocessable_entity([(
                    "scope",
                    "must be 'personal' or 'shared'",
                )]));
            }
        };
        fetch_recipes_by_scope(&state.pool, scope)
            .await
            .map_err(|e| Error::Internal(format!("Failed to fetch recipes: {e}")))?
    } else if let Some(tag) = query.tag {
        fetch_recipes_by_tag(&state.pool, &tag)
            .await
            .map_err(|e| Error::Internal(format!("Failed to fetch recipes: {e}")))?
    } else {
        fetch_all_recipes(&state.pool)
            .await
            .map_err(|e| Error::Internal(format!("Failed to fetch recipes: {e}")))?
    };
    recipes.retain(|r| can_read(&principal, r));

    Ok(Json(recipes))
}

/// Get a recipe
///
/// Returns one recipe. A personal recipe of another user answers `404`
/// unless you have `recipe:manage`, exactly as if it did not exist.
#[utoipa::path(
    get,
    path = "/v1/recipes/{id}",
    tag = "recipes",
    operation_id = "get_recipe",
    params(("id" = Uuid, Path, description = "Recipe ID.")),
    responses(
        (status = 200, description = "The recipe.", body = Recipe),
        (status = 404, description = "No recipe with this ID is visible to you (`Recipe not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_recipe(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse> {
    let recipe = fetch_recipe(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch recipe: {e}")))?;

    // A recipe the caller may not read answers like a missing one.
    recipe
        .filter(|r| can_read(&principal, r))
        .map(Json)
        .ok_or_else(|| Error::ResourceNotFound("Recipe not found".to_owned()))
}
