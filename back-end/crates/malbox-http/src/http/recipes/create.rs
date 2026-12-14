use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use malbox_auth::Permission;
use malbox_database::repositories::recipes::{NewRecipe, Recipe, RecipeScope, insert_recipe};
use serde::Deserialize;

pub(crate) fn routes() -> Routes {
    Routes::new().post(
        "/v1/recipes",
        Access::Permission(Permission::RecipeWrite),
        create_recipe,
    )
}

/// A new recipe.
#[derive(Deserialize, utoipa::ToSchema)]
struct CreateRecipeRequest {
    /// Display name; must not be blank.
    name: String,
    /// Free-form description.
    description: Option<String>,
    /// Who can see the recipe: `personal` or `shared` (case-insensitive).
    #[schema(example = "personal")]
    scope: String,
    /// Search tags; defaults to none.
    tags: Option<Vec<String>>,
    /// Transform steps, stored as sent. The web UI writes an array of
    /// `{"transform_id": string, "params": object}` objects.
    steps: serde_json::Value,
}

/// Create a recipe
///
/// Saves a chain of transform steps. You become the recipe's author: the
/// response's `author` is your username and `author_id` your user ID, and an
/// `author` field in the body is ignored.
///
/// A `personal` recipe is visible to you and to users with `recipe:manage`; a
/// `shared` recipe is visible to every signed-in user. Only you and users with
/// `recipe:manage` can change or delete it.
#[utoipa::path(
    post,
    path = "/v1/recipes",
    tag = "recipes",
    operation_id = "create_recipe",
    request_body = CreateRecipeRequest,
    responses(
        (status = 201, description = "The created recipe.", body = Recipe),
        (status = 422, description = "`name` is blank, or `scope` is not `personal` or `shared`.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn create_recipe(
    State(state): State<AppState>,
    principal: Principal,
    Json(request): Json<CreateRecipeRequest>,
) -> Result<impl IntoResponse> {
    if request.name.trim().is_empty() {
        return Err(Error::unprocessable_entity([("name", "must not be empty")]));
    }

    let scope = match request.scope.to_lowercase().as_str() {
        "personal" => RecipeScope::Personal,
        "shared" => RecipeScope::Shared,
        _ => {
            return Err(Error::unprocessable_entity([(
                "scope",
                "must be 'personal' or 'shared'",
            )]));
        }
    };

    let new_recipe = NewRecipe {
        name: request.name,
        description: request.description,
        author: principal.username,
        author_id: Some(principal.user_id),
        scope,
        tags: request.tags.unwrap_or_default(),
        steps: request.steps,
    };

    let recipe = insert_recipe(&state.pool, new_recipe)
        .await
        .map_err(|e| Error::Internal(format!("Failed to insert recipe: {e}")))?;

    Ok((StatusCode::CREATED, Json(recipe)))
}
