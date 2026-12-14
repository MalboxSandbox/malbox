pub(crate) mod create;
pub(crate) mod delete;
pub(crate) mod get;
pub(crate) mod update;

/// OpenAPI operations of `/v1/recipes/*` (all submodules).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    get::list_recipes,
    create::create_recipe,
    get::get_recipe,
    update::update_recipe_handler,
    delete::delete_recipe_handler,
))]
pub(crate) struct ApiDoc;

use malbox_auth::Permission;
use malbox_database::repositories::recipes::{Recipe, RecipeScope};

use super::auth::principal::Principal;

/// Whether `p` may see `r`: shared recipes, its own, or all with `recipe:manage`.
pub(super) fn can_read(p: &Principal, r: &Recipe) -> bool {
    r.scope == RecipeScope::Shared || can_write(p, r)
}

/// Whether `p` may change or delete `r`: its own, or any with `recipe:manage`.
pub(super) fn can_write(p: &Principal, r: &Recipe) -> bool {
    r.author_id == Some(p.user_id) || p.has(Permission::RecipeManage)
}

#[cfg(test)]
mod tests {
    use time::{OffsetDateTime, PrimitiveDateTime};
    use uuid::Uuid;

    use super::*;
    use crate::http::auth::principal::testing::session;

    fn recipe(author_id: Option<Uuid>, scope: RecipeScope) -> Recipe {
        let epoch = OffsetDateTime::UNIX_EPOCH;
        Recipe {
            id: Uuid::new_v4(),
            name: "r".to_string(),
            description: None,
            author: "someone".to_string(),
            author_id,
            scope,
            tags: Vec::new(),
            steps: serde_json::json!([]),
            created_on: PrimitiveDateTime::new(epoch.date(), epoch.time()),
            updated_at: None,
        }
    }

    #[test]
    fn personal_recipes_belong_to_their_author() {
        let (author, other) = (Uuid::new_v4(), Uuid::new_v4());
        let personal = recipe(Some(author), RecipeScope::Personal);
        assert!(can_read(&session(author, &["analyst"]), &personal));
        assert!(can_write(&session(author, &["analyst"]), &personal));
        assert!(!can_read(&session(other, &["analyst"]), &personal));
        assert!(!can_write(&session(other, &["analyst"]), &personal));
    }

    #[test]
    fn shared_recipes_are_readable_by_all_but_writable_by_author_or_manager() {
        let (author, other) = (Uuid::new_v4(), Uuid::new_v4());
        let shared = recipe(Some(author), RecipeScope::Shared);
        assert!(can_read(&session(other, &["viewer"]), &shared));
        assert!(!can_write(&session(other, &["analyst"]), &shared));
        assert!(can_write(&session(author, &["analyst"]), &shared));
        assert!(can_write(&session(other, &["operator"]), &shared));
    }

    #[test]
    fn manager_reaches_every_recipe_and_unowned_ones_have_no_author() {
        let other = Uuid::new_v4();
        let personal = recipe(Some(Uuid::new_v4()), RecipeScope::Personal);
        assert!(can_read(&session(other, &["operator"]), &personal));
        assert!(can_write(&session(other, &["operator"]), &personal));
        let unowned = recipe(None, RecipeScope::Shared);
        assert!(can_read(&session(other, &["analyst"]), &unowned));
        assert!(
            !can_write(&session(other, &["analyst"]), &unowned),
            "a recipe from before accounts existed is managed, not owned"
        );
    }
}
