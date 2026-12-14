use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_database::error::{DatabaseError, ImageError};
use malbox_database::repositories::images::{self, Image, NewImage};
use malbox_database::repositories::machinery::{MachineArch, MachinePlatform};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path as FsPath;
use tokio::fs;
use tracing::{info, warn};

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(register_image, list_images, get_image, delete_image))]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let manage = Access::Permission(Permission::MachineManage);
    Routes::new()
        .post("/v1/images", manage, register_image)
        .get("/v1/images", Access::Authenticated, list_images)
        .get("/v1/images/{name}", Access::Authenticated, get_image)
        .delete("/v1/images/{name}", manage, delete_image)
}

/// An image file to register.
#[derive(Deserialize, utoipa::ToSchema)]
struct RegisterImageRequest {
    /// Unique image name. Also names the stored file, `<name>.<format>`, so
    /// it must not be empty, `.` or `..`, or contain `/`, `\` or NUL.
    name: String,
    /// Guest operating system: `windows` or `linux`, case-insensitive.
    #[schema(example = "windows")]
    platform: String,
    /// Guest CPU architecture: `x64` or `x86`, case-insensitive.
    #[schema(example = "x64")]
    arch: String,
    /// Disk image format, such as `qcow2` or `vmdk`. Defaults to `qcow2`. It
    /// is recorded and sets the stored file's extension; the disk is not
    /// converted.
    format: Option<String>,
    /// Free-form description.
    description: Option<String>,
    /// Path of the image file on the daemon host, preferably absolute. The
    /// daemon moves this file into its image store.
    path: String,
}

/// The image registered by `POST /v1/images`.
#[derive(Serialize, utoipa::ToSchema)]
struct RegisteredImage {
    /// Image ID.
    id: uuid::Uuid,
    /// Image name.
    name: String,
    /// Absolute path of the stored image file.
    path: String,
    /// Whether the image file is present.
    available: bool,
}

/// Register an image
///
/// Registers a VM disk image that machines can be built from. The daemon does
/// not receive the file over HTTP: `path` names a file on the daemon host.
/// The daemon resolves it and **moves** the file into its managed image
/// store (`[images] store_path`, by default `/var/lib/malbox/images`) as
/// `<name>.<format>`, copying it when the store is on another filesystem.
/// The source file is removed only once the image is registered. Keep a
/// separate copy if you need the original.
///
/// A name that is already registered, or a store file that already exists
/// as `<name>.<format>`, answers `409`; the stored file is never replaced and
/// the source file stays in place.
// The file is placed without replacing anything (hard link, else a
// `create_new` copy) and removed again if the insert fails, so a lost race on
// the unique name cannot clobber or delete another image's file.
#[utoipa::path(
    post,
    path = "/v1/images",
    tag = "images",
    operation_id = "register_image",
    request_body = RegisterImageRequest,
    responses(
        (status = 201, description = "The image is registered.", body = RegisteredImage),
        (status = 400, description = "The body is not valid JSON.", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "An image with this name is already registered, or the image store already holds a file named `<name>.<format>`.", body = crate::http::openapi::ErrorBody),
        (status = 415, description = "The request lacks `Content-Type: application/json`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`platform` or `arch` is not an accepted value; `name` or `format` is empty, `.` or `..`, or contains `/`, `\\` or NUL; or `path` cannot be resolved on the daemon host or is not a regular file (keyed by field, `errors`). A body that lacks a required field or has a wrongly typed one answers with a single `error` message instead.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn register_image(
    State(state): State<AppState>,
    Json(request): Json<RegisterImageRequest>,
) -> Result<impl IntoResponse> {
    let platform = match request.platform.to_lowercase().as_str() {
        "windows" => MachinePlatform::Windows,
        "linux" => MachinePlatform::Linux,
        _ => {
            return Err(Error::unprocessable_entity([(
                "platform",
                "must be 'windows' or 'linux'",
            )]));
        }
    };

    let arch = match request.arch.to_lowercase().as_str() {
        "x64" => MachineArch::X64,
        "x86" => MachineArch::X86,
        _ => {
            return Err(Error::unprocessable_entity([(
                "arch",
                "must be 'x64' or 'x86'",
            )]));
        }
    };

    let format = request.format.unwrap_or_else(|| "qcow2".to_string());
    let mut invalid = Vec::new();
    if let Some(reason) = store_name_problem(&request.name) {
        invalid.push(("name", reason));
    }
    if let Some(reason) = store_name_problem(&format) {
        invalid.push(("format", reason));
    }
    if !invalid.is_empty() {
        return Err(Error::unprocessable_entity(invalid));
    }

    let src = FsPath::new(&request.path).canonicalize().map_err(|e| {
        Error::unprocessable_entity([("path", format!("cannot resolve path: {e}"))])
    })?;
    if !src.is_file() {
        return Err(Error::unprocessable_entity([(
            "path",
            "not a regular file",
        )]));
    }

    if images::fetch_image_by_name(&state.pool, &request.name)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch image: {e}")))?
        .is_some()
    {
        return Err(name_taken(&request.name));
    }

    let filename = format!("{}.{}", request.name, format);
    let dest = image_store_dir(&state).await?.join(&filename);
    let dest_str = dest
        .to_str()
        .ok_or_else(|| Error::Internal("Image destination path is not valid UTF-8".to_string()))?
        .to_string();

    info!(
        src = %src.display(),
        dest = %dest.display(),
        "Moving image to managed store"
    );

    // A source already at its store location is registered where it is.
    let in_place = src == dest;
    if !in_place {
        place_without_replacing(&src, &dest)
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => Error::Conflict(format!(
                    "the image store already holds a file named '{filename}'"
                )),
                _ => Error::Internal(format!("Failed to place image in store: {e}")),
            })?;
    }

    let new_image = NewImage {
        name: request.name,
        platform,
        arch,
        format,
        description: request.description,
        path: dest_str,
    };

    let image = match images::insert_image(&state.pool, new_image).await {
        Ok(image) => image,
        Err(e) => {
            // Unless it was already there, the file at `dest` was created by
            // this request: remove it so the store is left as it was.
            if !in_place && let Err(cleanup) = fs::remove_file(&dest).await {
                warn!(path = %dest.display(), error = %cleanup, "Failed to remove unregistered image file");
            }
            return Err(insert_error(e));
        }
    };

    // Registered: completing the move is best-effort, the image is usable.
    if !in_place && let Err(e) = fs::remove_file(&src).await {
        warn!(src = %src.display(), error = %e, "Image registered but its source file could not be removed");
    }

    Ok((
        StatusCode::CREATED,
        Json(RegisteredImage {
            id: image.id,
            name: image.name,
            path: image.path,
            available: image.available,
        }),
    ))
}

/// The canonical image store directory (`[images] store_path`), created if
/// missing.
async fn image_store_dir(state: &AppState) -> Result<std::path::PathBuf> {
    let dir = state.config.images.as_ref().map_or_else(
        || std::path::PathBuf::from("/var/lib/malbox/images"),
        |c| std::path::PathBuf::from(&c.store_path),
    );
    fs::create_dir_all(&dir)
        .await
        .map_err(|e| Error::Internal(format!("Failed to create images directory: {e}")))?;
    fs::canonicalize(&dir)
        .await
        .map_err(|e| Error::Internal(format!("Failed to resolve images directory: {e}")))
}

/// Why `value` cannot be part of a store file name, if it cannot. `name` and
/// `format` form `<name>.<format>` inside the image store, so a path
/// separator or a `..` component would place the file outside it.
fn store_name_problem(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        Some("must not be empty")
    } else if value == "." || value == ".." {
        Some("must not be '.' or '..'")
    } else if value.contains(['/', '\\', '\0']) {
        Some("must not contain '/', '\\' or NUL")
    } else {
        None
    }
}

/// The `409` of a registration whose image name is already taken.
fn name_taken(name: &str) -> Error {
    Error::Conflict(format!("an image named '{name}' already exists"))
}

/// Classify a failed image insert: the unique name taken by a concurrent
/// registration is a conflict, anything else an internal error.
fn insert_error(err: DatabaseError) -> Error {
    match err {
        DatabaseError::Image(ImageError::InsertFailed { name, source, .. })
            if source
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_unique_violation) =>
        {
            name_taken(&name)
        }
        e => Error::Internal(format!("Failed to insert image: {e}")),
    }
}

/// Make `src`'s contents available at `dest` without replacing an existing
/// file there, leaving `src` in place.
///
/// Hard-links when both are on one filesystem and otherwise copies into a
/// newly created file; a partial copy is removed.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when `dest` exists, or the I/O error of
/// the copy.
async fn place_without_replacing(src: &FsPath, dest: &FsPath) -> io::Result<()> {
    match fs::hard_link(src, dest).await {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
        // Another filesystem, or one without hard links: copy instead.
        Err(_) => {}
    }

    let mut target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .await?;
    let copied = async {
        let mut source = fs::File::open(src).await?;
        tokio::io::copy(&mut source, &mut target).await?;
        target.sync_all().await
    }
    .await;
    if copied.is_err() {
        drop(target);
        let _ = fs::remove_file(dest).await;
    }
    copied
}

/// List images
///
/// Returns every registered image, sorted by name. `available` tells whether
/// the image file was present at the last check.
#[utoipa::path(
    get,
    path = "/v1/images",
    tag = "images",
    operation_id = "list_images",
    responses(
        (status = 200, description = "The registered images.", body = Vec<Image>),
    )
)]
async fn list_images(State(state): State<AppState>) -> Result<impl IntoResponse> {
    let images = images::fetch_all_images(&state.pool)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch images: {e}")))?;

    Ok(Json(images))
}

/// Get an image
///
/// Returns the registered image named `name`.
#[utoipa::path(
    get,
    path = "/v1/images/{name}",
    tag = "images",
    operation_id = "get_image",
    params(("name" = String, Path, description = "Image name.")),
    responses(
        (status = 200, description = "The image.", body = Image),
        (status = 404, description = "No image has this name (`Image not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_image(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<impl IntoResponse> {
    let image = images::fetch_image_by_name(&state.pool, &name)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch image: {e}")))?;

    image.map(Json).ok_or_else(image_not_found)
}

fn image_not_found() -> Error {
    Error::ResourceNotFound("Image not found".to_owned())
}

/// Delete an image
///
/// Unregisters the image named `name` and deletes its file from the image
/// store. An image that a machine was built from cannot be deleted: remove
/// those machines first. A file that is already missing is not an error.
///
/// If the image is unregistered but its file cannot be deleted, the response
/// is `500` and the image stays unregistered.
// The file is removed only once the row is gone; a missing file is logged.
#[utoipa::path(
    delete,
    path = "/v1/images/{name}",
    tag = "images",
    operation_id = "delete_image",
    params(("name" = String, Path, description = "Image name.")),
    responses(
        (status = 204, description = "The image and its file are deleted."),
        (status = 404, description = "No image has this name (`Image not found`).", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "One or more machines use the image.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn delete_image(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<impl IntoResponse> {
    let image = match images::delete_image_by_name(&state.pool, &name).await {
        Ok(Some(image)) => image,
        Ok(None) => return Err(image_not_found()),
        Err(DatabaseError::Image(ImageError::DeleteFailed { source, .. }))
            if source
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation) =>
        {
            return Err(Error::Conflict(format!(
                "image '{name}' is used by one or more machines; remove them first"
            )));
        }
        Err(e) => return Err(Error::Internal(format!("Failed to delete image: {e}"))),
    };

    match tokio::fs::remove_file(&image.path).await {
        Ok(()) => info!(image = %image.name, path = %image.path, "Removed image file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warn!(image = %image.name, path = %image.path, "Image file already missing");
        }
        Err(e) => {
            return Err(Error::Internal(format!(
                "image '{}' was unregistered but its file {} could not be removed: {e}",
                image.name, image.path
            )));
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_names_cannot_leave_the_image_store() {
        for bad in ["", ".", "..", "../win10", "a/b", "a\\b", "a\0b"] {
            assert!(store_name_problem(bad).is_some(), "accepted {bad:?}");
        }
        for good in ["win10", "win10-x64.v2", "qcow2", "..hidden"] {
            assert_eq!(store_name_problem(good), None, "rejected {good:?}");
        }
    }

    #[tokio::test]
    async fn placing_onto_an_existing_file_keeps_both_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("upload.qcow2");
        let dest = dir.path().join("win10.qcow2");
        std::fs::write(&src, b"new").expect("write source");
        std::fs::write(&dest, b"registered").expect("write stored image");

        let err = place_without_replacing(&src, &dest)
            .await
            .expect_err("an existing store file must not be replaced");

        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&dest).expect("read stored"), b"registered");
        assert_eq!(std::fs::read(&src).expect("read source"), b"new");
    }

    #[tokio::test]
    async fn placing_copies_the_contents_and_keeps_the_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("upload.qcow2");
        let dest = dir.path().join("win10.qcow2");
        std::fs::write(&src, b"disk").expect("write source");

        place_without_replacing(&src, &dest).await.expect("placed");

        assert_eq!(std::fs::read(&dest).expect("read stored"), b"disk");
        assert!(
            src.exists(),
            "the source is removed only after registration"
        );
    }
}
