pub(crate) mod create;
pub(crate) mod delete;
pub(crate) mod get;
pub(crate) mod update;

/// OpenAPI operations of `/v1/transforms/*` (all submodules).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    get::list_transforms,
    create::create_transform,
    get::get_transform,
    update::update_transform_handler,
    delete::delete_transform_handler,
))]
pub(crate) struct ApiDoc;
