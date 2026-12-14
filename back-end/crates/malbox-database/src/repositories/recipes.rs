//! `recipes`: reusable provisioning step lists, personal or shared.

use crate::error::{RecipeError, Result};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use time::PrimitiveDateTime;
use uuid::Uuid;

// Mirrors the `recipe_scope` Postgres enum.
/// Who can see a recipe.
#[derive(sqlx::Type, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[sqlx(type_name = "recipe_scope", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the `recipe_scope` Postgres enum; the variant set is fixed by the schema"
)]
pub enum RecipeScope {
    /// Visible to its author and to users with `recipe:manage`.
    Personal,
    /// Visible to every signed-in user.
    Shared,
}

// A row of the `recipes` table.
/// A saved chain of transform steps.
#[derive(Debug, FromRow, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Recipe {
    /// Recipe ID.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Free-form description; `null` when none was given.
    pub description: Option<String>,
    /// Username of the creator when the recipe was created. A display label
    /// only: ownership follows `author_id`.
    pub author: String,
    /// ID of the user who owns the recipe; `null` for recipes created before
    /// accounts existed, which only users with `recipe:manage` can change.
    pub author_id: Option<Uuid>,
    /// Who can see the recipe.
    pub scope: RecipeScope,
    /// Search tags.
    pub tags: Vec<String>,
    /// Transform steps, stored as sent. The web UI writes an array of
    /// `{"transform_id": string, "params": object}` objects.
    pub steps: serde_json::Value,
    /// When the recipe was created, as an RFC 3339 timestamp in UTC.
    #[serde(with = "crate::utc_rfc3339")]
    #[schema(value_type = String, format = DateTime, example = "2026-12-14T14:03:07.123456Z")]
    pub created_on: PrimitiveDateTime,
    /// When the recipe was last changed, as an RFC 3339 timestamp in UTC;
    /// `null` if it never was.
    #[serde(with = "crate::utc_rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, example = "2026-12-14T15:20:41Z")]
    pub updated_at: Option<PrimitiveDateTime>,
}

/// Column values for inserting a [`Recipe`].
#[derive(Debug)]
pub struct NewRecipe {
    /// Display name.
    pub name: String,
    /// Free-form description.
    pub description: Option<String>,
    /// Username of the user creating the recipe.
    pub author: String,
    /// User creating the recipe.
    pub author_id: Option<Uuid>,
    /// Who can see the recipe.
    pub scope: RecipeScope,
    /// Search tags.
    pub tags: Vec<String>,
    /// Provisioning steps as a JSON array.
    pub steps: serde_json::Value,
}

/// Insert a new recipe.
///
/// # Errors
///
/// Returns [`RecipeError::InsertFailed`] when the insert fails.
pub async fn insert_recipe(pool: &PgPool, new_recipe: NewRecipe) -> Result<Recipe> {
    sqlx::query_as::<_, Recipe>(
        r#"
        INSERT INTO "recipes" (name, description, author, scope, tags, steps, author_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING *
        "#,
    )
    .bind(&new_recipe.name)
    .bind(&new_recipe.description)
    .bind(&new_recipe.author)
    .bind(&new_recipe.scope)
    .bind(&new_recipe.tags)
    .bind(&new_recipe.steps)
    .bind(new_recipe.author_id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        RecipeError::InsertFailed {
            name: new_recipe.name,
            message: "failed to insert recipe record".to_string(),
            source: e,
        }
        .into()
    })
}

/// Fetch a recipe by primary key, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`RecipeError::FetchFailed`] when the query fails.
pub async fn fetch_recipe(pool: &PgPool, id: Uuid) -> Result<Option<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        SELECT * FROM "recipes" WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| RecipeError::FetchFailed { source: e }.into())
}

/// Every recipe, newest first.
///
/// # Errors
///
/// Returns [`RecipeError::FetchFailed`] when the query fails.
pub async fn fetch_all_recipes(pool: &PgPool) -> Result<Vec<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        SELECT * FROM "recipes" ORDER BY created_on DESC
        "#,
    )
    .fetch_all(pool)
    .await
    .map_err(|e| RecipeError::FetchFailed { source: e }.into())
}

/// Recipes created by `author`, newest first.
///
/// # Errors
///
/// Returns [`RecipeError::FetchFailed`] when the query fails.
pub async fn fetch_recipes_by_author(pool: &PgPool, author: &str) -> Result<Vec<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        SELECT * FROM "recipes" WHERE author = $1 ORDER BY created_on DESC
        "#,
    )
    .bind(author)
    .fetch_all(pool)
    .await
    .map_err(|e| RecipeError::FetchFailed { source: e }.into())
}

/// Recipes with the given visibility, newest first.
///
/// # Errors
///
/// Returns [`RecipeError::FetchFailed`] when the query fails.
pub async fn fetch_recipes_by_scope(pool: &PgPool, scope: RecipeScope) -> Result<Vec<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        SELECT * FROM "recipes" WHERE scope = $1 ORDER BY created_on DESC
        "#,
    )
    .bind(scope)
    .fetch_all(pool)
    .await
    .map_err(|e| RecipeError::FetchFailed { source: e }.into())
}

/// Recipes carrying `tag`, newest first.
///
/// # Errors
///
/// Returns [`RecipeError::FetchFailed`] when the query fails.
pub async fn fetch_recipes_by_tag(pool: &PgPool, tag: &str) -> Result<Vec<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        SELECT * FROM "recipes" WHERE $1 = ANY(tags) ORDER BY created_on DESC
        "#,
    )
    .bind(tag)
    .fetch_all(pool)
    .await
    .map_err(|e| RecipeError::FetchFailed { source: e }.into())
}

/// Partial update of a recipe; `None` fields keep their stored value.
#[derive(Debug)]
pub struct RecipeUpdate {
    /// New display name.
    pub name: Option<String>,
    /// New description.
    pub description: Option<String>,
    /// New visibility.
    pub scope: Option<RecipeScope>,
    /// New search tags.
    pub tags: Option<Vec<String>>,
    /// New provisioning steps.
    pub steps: Option<serde_json::Value>,
}

/// Apply `update` to a recipe, returning the new row or `None` if it does not exist.
///
/// # Errors
///
/// Returns [`RecipeError::UpdateFailed`] when the update fails.
pub async fn update_recipe(
    pool: &PgPool,
    id: Uuid,
    update: RecipeUpdate,
) -> Result<Option<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        UPDATE "recipes"
        SET
            name        = COALESCE($1, name),
            description = COALESCE($2, description),
            scope       = COALESCE($3, scope),
            tags        = COALESCE($4, tags),
            steps       = COALESCE($5, steps)
        WHERE id = $6
        RETURNING *
        "#,
    )
    .bind(update.name)
    .bind(update.description)
    .bind(update.scope)
    .bind(update.tags)
    .bind(update.steps)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        RecipeError::UpdateFailed {
            message: "failed to update recipe record".to_string(),
            source: e,
        }
        .into()
    })
}

/// Delete a recipe, returning the removed row or `None` if it did not exist.
///
/// # Errors
///
/// Returns [`RecipeError::DeleteFailed`] when the delete fails.
pub async fn delete_recipe(pool: &PgPool, id: Uuid) -> Result<Option<Recipe>> {
    sqlx::query_as::<_, Recipe>(
        r#"
        DELETE FROM "recipes" WHERE id = $1 RETURNING *
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| RecipeError::DeleteFailed { source: e }.into())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn timestamps_serialize_as_utc_rfc3339() {
        let recipe = Recipe {
            id: Uuid::nil(),
            name: "r".into(),
            description: None,
            author: "a".into(),
            author_id: None,
            scope: RecipeScope::Shared,
            tags: vec![],
            steps: serde_json::json!([]),
            created_on: datetime!(2026-12-14 9:03:07.5),
            updated_at: None,
        };
        let json = serde_json::to_value(&recipe).unwrap();
        assert_eq!(json["created_on"], "2026-12-14T09:03:07.5Z");
        assert_eq!(json["updated_at"], serde_json::Value::Null);
        let back: Recipe = serde_json::from_value(json).unwrap();
        assert_eq!(back.created_on, recipe.created_on);
    }
}
