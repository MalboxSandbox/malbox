//! The variant store: `<dir>/<plugin>/<platform>/<build_preset>/<id>/`.

use crate::build::PresetError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Metadata file of a variant.
const META_FILE: &str = "variant.json";
/// Hex digits of the SHA-256 that name a variant.
const ID_LEN: usize = 16;

/// What a variant is deployed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum VariantKind {
    /// The guest agent, bound per snapshot.
    Agent,
    /// A launch helper, staged per task.
    Helper,
}

/// `variant.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantMeta {
    /// Plugin name.
    pub plugin: String,
    /// Plugin version from its manifest.
    pub plugin_version: String,
    /// Agent or helper.
    pub kind: VariantKind,
    /// `windows-x64` or `linux-x64`.
    pub platform: String,
    /// Build preset name.
    pub build_preset: String,
    /// Hex SHA-256 of the build preset file.
    pub build_preset_sha256: String,
    /// Absolute source directory.
    pub source: String,
    /// `git rev-parse HEAD` of the source, if it is a repository.
    pub source_commit: Option<String>,
    /// Compiler version line.
    pub toolchain: String,
    /// Compiler target triple.
    pub target: String,
    /// Seed of the build, 16 hex digits.
    pub seed: String,
    /// Embedded configuration marker, 64 hex digits; `None` for helpers.
    pub marker: Option<String>,
    /// `<stage>: <command>` of every hook that ran.
    pub hooks: Vec<String>,
    /// Hex SHA-256 of the artefact; set by [`VariantStore::add`].
    pub sha256: String,
    /// Plugin API, `MAJOR.MINOR`.
    pub api: String,
    /// Build time, RFC 3339.
    pub built_at: String,
    /// Artefact file name inside the variant directory.
    pub file: String,
}

/// A stored variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Its metadata.
    pub meta: VariantMeta,
    /// The artefact.
    pub path: PathBuf,
}

impl Variant {
    /// The variant id: the first 16 hex digits of the artefact's SHA-256.
    #[must_use]
    pub fn id(&self) -> &str {
        self.meta.sha256.get(..ID_LEN).unwrap_or(&self.meta.sha256)
    }
}

/// The id of a variant whose artefact is `bytes`: the first 16 hex digits
/// of their SHA-256, as [`Variant::id`].
#[must_use]
pub fn variant_id(bytes: &[u8]) -> String {
    let mut id = hex::encode(Sha256::digest(bytes));
    id.truncate(ID_LEN);
    id
}

/// Built guest variants under a directory.
#[derive(Debug, Clone)]
pub struct VariantStore {
    dir: PathBuf,
}

impl VariantStore {
    /// Store over `dir` (need not exist).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Directory of the store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Store `artifact` as a variant described by `meta` (whose `sha256` is
    /// set from the artefact) and return it. Storing the same artefact
    /// again replaces the metadata and keeps the artefact. Files are
    /// written under temporary names and renamed into place, so concurrent
    /// readers never see a partial entry.
    ///
    /// # Errors
    ///
    /// [`PresetError::Store`] when the artefact cannot be read or the entry
    /// cannot be written.
    pub fn add(&self, mut meta: VariantMeta, artifact: &Path) -> Result<Variant, PresetError> {
        let bytes = std::fs::read(artifact).map_err(|e| store_error(artifact, &e))?;
        meta.sha256 = hex::encode(Sha256::digest(&bytes));
        let dir = self
            .dir
            .join(&meta.plugin)
            .join(&meta.platform)
            .join(&meta.build_preset)
            .join(&meta.sha256[..ID_LEN]);
        std::fs::create_dir_all(&dir).map_err(|e| store_error(&dir, &e))?;
        let path = dir.join(&meta.file);
        // The directory is named by the artefact's hash: an artefact already
        // there under the same name has these bytes (barring a prefix
        // collision, which the store cannot tell apart anyway).
        if !path.is_file() {
            write_atomic(&path, &bytes, 0o755)?;
        }
        let json = serde_json::to_vec_pretty(&meta).map_err(|e| PresetError::Store {
            path: dir.clone(),
            message: e.to_string(),
        })?;
        write_atomic(&dir.join(META_FILE), &json, 0o644)?;
        Ok(Variant { meta, path })
    }

    /// Variants of `plugin` for `platform` built with build preset `build_preset`, of `kind`,
    /// ordered by id. Unreadable entries are skipped with a warning.
    #[must_use]
    pub fn list(
        &self,
        plugin: &str,
        platform: &str,
        build_preset: &str,
        kind: VariantKind,
    ) -> Vec<Variant> {
        let dir = self.dir.join(plugin).join(platform).join(build_preset);
        let mut variants: Vec<Variant> = subdirs(&dir)
            .filter_map(|entry| read_variant(&entry))
            .filter(|v| v.meta.kind == kind)
            .collect();
        variants.sort_by(|a, b| a.meta.sha256.cmp(&b.meta.sha256));
        variants
    }

    /// Every variant, of `plugin` only when given, ordered by plugin,
    /// platform, build preset and id. Unreadable entries are skipped with a
    /// warning.
    #[must_use]
    pub fn all(&self, plugin: Option<&str>) -> Vec<Variant> {
        let plugins: Vec<PathBuf> = match plugin {
            Some(p) => vec![self.dir.join(p)],
            // `.build` holds build trees, not variants.
            None => subdirs(&self.dir)
                .filter(|p| p.file_name().is_some_and(|n| n != ".build"))
                .collect(),
        };
        let mut variants: Vec<Variant> = plugins
            .iter()
            .flat_map(|p| subdirs(p))
            .flat_map(|p| subdirs(&p))
            .flat_map(|p| subdirs(&p))
            .filter_map(|p| read_variant(&p))
            .collect();
        variants.sort_by(|a, b| {
            let (a, b) = (&a.meta, &b.meta);
            (&a.plugin, &a.platform, &a.build_preset, &a.sha256).cmp(&(
                &b.plugin,
                &b.platform,
                &b.build_preset,
                &b.sha256,
            ))
        });
        variants
    }
}

fn store_error(path: &Path, e: &std::io::Error) -> PresetError {
    PresetError::Store {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

/// Write `bytes` to `path` through a temporary file in the same directory
/// and a rename; `mode` is the file mode on unix.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), PresetError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = std::fs::write(&tmp, bytes).and_then(|()| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        std::fs::rename(&tmp, path)
    });
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        store_error(path, &e)
    })
}

/// Subdirectories of `dir`; none when it cannot be read.
fn subdirs(dir: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
}

/// The variant in `dir`; `None`, with a warning, when it is unreadable.
fn read_variant(dir: &Path) -> Option<Variant> {
    let meta_path = dir.join(META_FILE);
    let meta: VariantMeta = match std::fs::read(&meta_path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(meta) => meta,
        Err(e) => {
            tracing::warn!(path = %meta_path.display(), error = %e, "skipping unreadable guest variant");
            return None;
        }
    };
    let path = dir.join(&meta.file);
    if !path.is_file() {
        tracing::warn!(path = %path.display(), "skipping guest variant without its file");
        return None;
    }
    Some(Variant { meta, path })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(preset: &str, kind: VariantKind) -> VariantMeta {
        VariantMeta {
            plugin: "p".into(),
            plugin_version: "1.0.0".into(),
            kind,
            platform: "linux-x64".into(),
            build_preset: preset.into(),
            build_preset_sha256: "00".into(),
            source: "/src".into(),
            source_commit: None,
            toolchain: "rustc".into(),
            target: "x86_64-unknown-linux-musl".into(),
            seed: "0000000000000001".into(),
            marker: None,
            hooks: Vec::new(),
            sha256: String::new(),
            api: "3.0".into(),
            built_at: "2026-01-01T00:00:00Z".into(),
            file: "p".into(),
        }
    }

    #[test]
    fn store_lists_by_recipe_and_kind() {
        let dir = tempfile::tempdir().unwrap();
        let store = VariantStore::new(dir.path());
        let artifact = dir.path().join("built");
        let mut added = Vec::new();
        for (i, (preset, kind)) in [
            ("hardened", VariantKind::Agent),
            ("hardened", VariantKind::Agent),
            ("hardened", VariantKind::Helper),
            ("default", VariantKind::Agent),
        ]
        .into_iter()
        .enumerate()
        {
            std::fs::write(&artifact, format!("bin {i}")).unwrap();
            added.push(store.add(meta(preset, kind), &artifact).unwrap());
        }
        assert_eq!(added[0].id().len(), 16);
        assert!(
            added[0]
                .path
                .ends_with(format!("p/linux-x64/hardened/{}/p", added[0].id()))
        );

        let agents = store.list("p", "linux-x64", "hardened", VariantKind::Agent);
        let mut expected = vec![added[0].clone(), added[1].clone()];
        expected.sort_by(|a, b| a.meta.sha256.cmp(&b.meta.sha256));
        assert_eq!(agents, expected);
        assert_eq!(
            store.list("p", "linux-x64", "hardened", VariantKind::Helper),
            [added[2].clone()]
        );
        assert_eq!(
            store.list("p", "windows-x64", "hardened", VariantKind::Agent),
            []
        );

        // A broken entry is skipped; `.build` is not a plugin.
        std::fs::create_dir_all(dir.path().join("p/linux-x64/hardened/broken")).unwrap();
        std::fs::create_dir_all(dir.path().join(".build/p/linux-x64/x/y")).unwrap();
        assert_eq!(
            store
                .list("p", "linux-x64", "hardened", VariantKind::Agent)
                .len(),
            2
        );
        assert_eq!(store.all(None).len(), 4);
        assert_eq!(store.all(Some("q")).len(), 0);
    }

    #[test]
    fn re_adding_an_artifact_replaces_its_metadata_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = VariantStore::new(dir.path().join("store"));
        let artifact = dir.path().join("built");
        std::fs::write(&artifact, b"bin").unwrap();
        let first = store
            .add(meta("default", VariantKind::Helper), &artifact)
            .unwrap();
        assert_eq!(first.id(), variant_id(b"bin"));
        #[cfg(unix)]
        let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap());
        #[cfg(unix)]
        let written = inode(&first.path);

        let mut again = meta("default", VariantKind::Helper);
        again.seed = "0000000000000002".into();
        let second = store.add(again, &artifact).unwrap();
        assert_eq!(second.path, first.path);
        // The artefact was not rewritten (a rewrite renames a new file in).
        #[cfg(unix)]
        assert_eq!(inode(&second.path), written);
        let listed = store.list("p", "linux-x64", "default", VariantKind::Helper);
        assert_eq!(listed, [second]);
        assert_eq!(listed[0].meta.seed, "0000000000000002");
        // No temporary files are left behind.
        let entry = first.path.parent().unwrap();
        assert_eq!(std::fs::read_dir(entry).unwrap().count(), 2);
    }
}
