//! Install-time datasets of host plugins: downloaded, checked against their
//! pinned hash and unpacked. What gets pinned is recorded in
//! `malbox-pins.json`.

use crate::error::{RegistryError, Result};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::data::{DatasetArchive, DatasetConfig};
use malbox_plugin_core::manifest::{PINS_FILE, Pins, PluginManifest};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Directory holding the installed datasets inside the plugin directory.
const DATA_DIR: &str = "malbox-data";

/// Download the plugin's datasets inside `staged`, then write
/// `malbox-pins.json` and return what was pinned.
///
/// # Errors
///
/// Returns network errors, [`RegistryError::DatasetChecksum`] and
/// [`RegistryError::StepFailed`] for datasets, and I/O errors.
pub async fn prepare(
    staged: &Path,
    manifest: &PluginManifest,
    observer: &dyn ProgressObserver,
) -> Result<Pins> {
    let mut pins = Pins::default();
    for (name, dataset) in &manifest.data {
        let label = format!("Downloading dataset {name}");
        observer.step_started(&label);
        let result = download_dataset(staged, name, dataset).await;
        match &result {
            Ok(()) => observer.step_completed(&label, ""),
            Err(e) => observer.step_failed(&label, &e.to_string()),
        }
        result?;
        pins.datasets.insert(name.clone(), dataset.sha256.clone());
    }
    write_pins(staged, &pins)?;
    Ok(pins)
}

/// Write `pins` into `plugin_dir` as pretty-printed JSON.
fn write_pins(plugin_dir: &Path, pins: &Pins) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(pins).map_err(std::io::Error::other)?;
    std::fs::write(plugin_dir.join(PINS_FILE), json)
}

async fn download_dataset(staged: &Path, name: &str, dataset: &DatasetConfig) -> Result<()> {
    let bytes = reqwest::get(&dataset.url)
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    install_dataset(staged, name, dataset, &bytes)
}

/// Check `bytes` against the dataset's hash and unpack it into
/// `staged/malbox-data/<name>/`, replacing anything there.
pub(crate) fn install_dataset(
    staged: &Path,
    name: &str,
    dataset: &DatasetConfig,
    bytes: &[u8],
) -> Result<()> {
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != dataset.sha256 {
        return Err(RegistryError::DatasetChecksum {
            name: name.to_string(),
            expected: dataset.sha256.clone(),
            actual,
        });
    }

    let data_dir = staged.join(DATA_DIR);
    std::fs::create_dir_all(&data_dir)?;
    let dest = data_dir.join(name);
    if dest.exists() {
        std::fs::remove_dir_all(&dest)?;
    }

    match dataset.archive {
        DatasetArchive::TarGz => {
            let unpacked = tempfile::tempdir_in(staged)?;
            tar::Archive::new(flate2::read::GzDecoder::new(bytes))
                .unpack(unpacked.path())
                .map_err(|e| {
                    RegistryError::StepFailed(format!("dataset '{name}': cannot unpack: {e}"))
                })?;
            let root = single_top_dir(unpacked.path())?;
            let multi_entry = root.is_none();
            let root = root.unwrap_or_else(|| unpacked.path().into());
            std::fs::rename(&root, &dest)?;
            if multi_entry {
                // The temporary directory was created 0700.
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        DatasetArchive::None => {
            let file = url_file_name(&dataset.url).ok_or_else(|| {
                RegistryError::StepFailed(format!(
                    "dataset '{name}': cannot derive a file name from {}",
                    dataset.url
                ))
            })?;
            std::fs::create_dir(&dest)?;
            std::fs::write(dest.join(file), bytes)?;
        }
    }
    Ok(())
}

/// The only entry of `dir` when it is a directory.
fn single_top_dir(dir: &Path) -> Result<Option<PathBuf>> {
    let mut entries = std::fs::read_dir(dir)?;
    let (Some(first), None) = (entries.next().transpose()?, entries.next()) else {
        return Ok(None);
    };
    Ok(first.file_type()?.is_dir().then(|| first.path()))
}

/// Last path segment of `url`, without query or fragment.
fn url_file_name(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty() && name != "." && name != "..").then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn written_pins_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut pins = Pins::default();
        pins.datasets.insert("rules".into(), "ab".repeat(32));
        write_pins(dir.path(), &pins).unwrap();
        let text = std::fs::read_to_string(dir.path().join(PINS_FILE)).unwrap();
        assert_eq!(serde_json::from_str::<Pins>(&text).unwrap(), pins);
    }

    fn dataset(bytes: &[u8], archive: DatasetArchive) -> DatasetConfig {
        DatasetConfig {
            url: "https://example.com/dl/rules.bin?x=1".into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            archive,
        }
    }

    fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(enc);
        for (path, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(data.len()).unwrap());
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn checksum_mismatch_is_rejected() {
        let staged = tempfile::tempdir().unwrap();
        let mut ds = dataset(b"good", DatasetArchive::None);
        ds.sha256 = "0".repeat(64);
        let err = install_dataset(staged.path(), "rules", &ds, b"good").unwrap_err();
        assert!(
            matches!(&err, RegistryError::DatasetChecksum { name, expected, actual }
                if name == "rules" && *expected == "0".repeat(64) && *actual == ds_hash(b"good")),
            "{err}"
        );
        assert!(!staged.path().join(DATA_DIR).join("rules").exists());
    }

    fn ds_hash(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn single_top_directory_is_flattened() {
        let staged = tempfile::tempdir().unwrap();
        let archive = tar_gz(&[
            ("capa-rules-9.3.1/a.yml", b"a"),
            ("capa-rules-9.3.1/sub/b.yml", b"b"),
        ]);
        let ds = dataset(&archive, DatasetArchive::TarGz);
        install_dataset(staged.path(), "rules", &ds, &archive).unwrap();
        let dest = staged.path().join(DATA_DIR).join("rules");
        assert_eq!(std::fs::read(dest.join("a.yml")).unwrap(), b"a");
        assert_eq!(std::fs::read(dest.join("sub/b.yml")).unwrap(), b"b");
        // Only the dataset itself is left behind in the staged directory.
        let names: Vec<_> = std::fs::read_dir(staged.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [DATA_DIR]);
    }

    #[test]
    fn several_top_entries_are_kept_as_is() {
        let staged = tempfile::tempdir().unwrap();
        let archive = tar_gz(&[("a.yml", b"a"), ("dir/b.yml", b"b")]);
        let ds = dataset(&archive, DatasetArchive::TarGz);
        install_dataset(staged.path(), "rules", &ds, &archive).unwrap();
        let dest = staged.path().join(DATA_DIR).join("rules");
        assert!(dest.join("a.yml").is_file());
        assert!(dest.join("dir/b.yml").is_file());
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "dataset dir is readable by the plugin");
    }

    #[test]
    fn plain_file_uses_url_name() {
        let staged = tempfile::tempdir().unwrap();
        let ds = dataset(b"blob", DatasetArchive::None);
        install_dataset(staged.path(), "db", &ds, b"blob").unwrap();
        let file = staged.path().join(DATA_DIR).join("db").join("rules.bin");
        assert_eq!(std::fs::read(file).unwrap(), b"blob");
    }
}
