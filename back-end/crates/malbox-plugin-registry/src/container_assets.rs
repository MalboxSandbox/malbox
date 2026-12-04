//! Install-time assets of host plugins beyond their files: datasets, the
//! digest-pinned image of `[package]` plugins (with optional cosign
//! verification) and the container-side Python environment (`.venv-oci`) of
//! Python plugins. What gets pinned is recorded in `malbox-pins.json`.

use crate::error::{RegistryError, Result};
use malbox_config::plugins::ContainersConfig;
use malbox_container::{Engine, RunSpec};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_manifest::{
    DatasetArchive, DatasetConfig, PYTHON_OCI_VENV_DIR, PackageConfig, Pins, PluginManifest,
    PythonConfig, RequiredIsolation, write_pins,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Overrides the `cosign` executable used to verify image signatures.
pub const COSIGN_ENV: &str = "MALBOX_COSIGN";

/// Directory holding the installed datasets inside the plugin directory.
const DATA_DIR: &str = "malbox-data";

const PIN_STEP: &str = "Pinning image";
const PYTHON_STEP: &str = "Creating container Python environment";

/// Time limit of each container run that builds `.venv-oci`.
const VENV_RUN_TIMEOUT: Duration = Duration::from_secs(300);

/// Download the plugin's datasets, pin (and verify) its image and create its
/// container Python environment inside `staged`, then write
/// `malbox-pins.json` and return what was pinned.
///
/// # Errors
///
/// Returns network errors and [`RegistryError::DatasetChecksum`] for
/// datasets; [`RegistryError::Engine`], [`RegistryError::SignatureRequired`],
/// [`RegistryError::SignatureInvalid`] or [`RegistryError::ToolNotFound`] for
/// the image; [`RegistryError::StepFailed`] when the container Python
/// environment cannot be built for a plugin that requires restricted
/// isolation; and I/O errors.
pub async fn prepare(
    staged: &Path,
    manifest: &PluginManifest,
    containers: &ContainersConfig,
    observer: &dyn ProgressObserver,
) -> Result<Pins> {
    let pins = collect_pins(
        staged,
        manifest,
        containers,
        observer,
        |reference| pin_with_engine(containers, reference),
        std::env::var_os(COSIGN_ENV).map(PathBuf::from),
    )
    .await?;
    if let Some(python) = &manifest.runtime.python {
        container_python_env(
            staged,
            &manifest.plugin.name,
            python,
            manifest.isolation.require,
            containers,
            observer,
        )
        .await?;
    }
    write_pins(staged, &pins)?;
    Ok(pins)
}

/// Datasets and image pinning, with the engine lookup (`pin`) and the cosign
/// override injected.
async fn collect_pins<P, F>(
    staged: &Path,
    manifest: &PluginManifest,
    containers: &ContainersConfig,
    observer: &dyn ProgressObserver,
    pin: P,
    cosign: Option<PathBuf>,
) -> Result<Pins>
where
    P: FnOnce(String) -> F,
    F: Future<Output = Result<String>>,
{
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

    if let Some(package) = &manifest.package {
        observer.step_started(PIN_STEP);
        let result = pin_image(staged, package, containers, pin, cosign).await;
        match &result {
            Ok(pinned) => observer.step_completed(PIN_STEP, pinned),
            Err(e) => observer.step_failed(PIN_STEP, &e.to_string()),
        }
        pins.image = Some(result?);
    }
    Ok(pins)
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

async fn pin_with_engine(containers: &ContainersConfig, reference: String) -> Result<String> {
    let uri = containers
        .socket_uri()
        .map_err(|e| RegistryError::Engine(format!("cannot locate the Podman socket: {e}")))?;
    let engine = Engine::connect(&uri)
        .await
        .map_err(|e| RegistryError::Engine(e.to_string()))?;
    engine
        .ensure_image(&reference)
        .await
        .map_err(|e| RegistryError::Engine(e.to_string()))
}

/// Pin `package.image` and, when a signature is declared or required, verify
/// it with cosign. Signature requirements are checked before the image is
/// looked up so a doomed install pulls nothing.
async fn pin_image<P, F>(
    staged: &Path,
    package: &PackageConfig,
    containers: &ContainersConfig,
    pin: P,
    cosign: Option<PathBuf>,
) -> Result<String>
where
    P: FnOnce(String) -> F,
    F: Future<Output = Result<String>>,
{
    let image = &package.image;
    let verify = package.signature.is_some() || containers.require_signatures;
    if verify && (package.signature.is_none() || image.starts_with("localhost/")) {
        return Err(RegistryError::SignatureRequired {
            image: image.clone(),
        });
    }

    let pinned = pin(image.clone()).await?;

    if let Some(signature) = &package.signature {
        let cosign = match cosign {
            Some(path) => path,
            None => which::which("cosign")
                .map_err(|_| RegistryError::ToolNotFound("cosign".to_string()))?,
        };
        let mut cmd = tokio::process::Command::new(cosign);
        cmd.arg("verify");
        match (&signature.key, &signature.identity, &signature.issuer) {
            (Some(key), _, _) => {
                if !key.components().all(|c| matches!(c, Component::Normal(_))) {
                    return Err(RegistryError::InvalidPlugin {
                        path: staged.to_path_buf(),
                        reason: format!(
                            "[package] signature key {} must be a relative path inside the plugin",
                            key.display()
                        ),
                    });
                }
                cmd.arg("--key").arg(staged.join(key));
            }
            (None, Some(identity), Some(issuer)) => {
                cmd.args([
                    "--certificate-identity",
                    identity,
                    "--certificate-oidc-issuer",
                    issuer,
                ]);
            }
            _ => {
                return Err(RegistryError::SignatureRequired {
                    image: image.clone(),
                });
            }
        }
        let out = cmd
            .arg(&pinned)
            .stdin(std::process::Stdio::null())
            .output()
            .await?;
        if !out.status.success() {
            return Err(RegistryError::SignatureInvalid {
                image: image.clone(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
    }
    Ok(pinned)
}

/// Create `.venv-oci` inside the base image, so the plugin can also run
/// restricted. Skipped (with a note) when rootless Podman or the base image
/// is unavailable, or when the build fails for a plugin that does not
/// require restricted isolation: it still runs privileged, and the scanner
/// reports the missing environment if an operator selects restricted.
async fn container_python_env(
    staged: &Path,
    plugin: &str,
    python: &PythonConfig,
    required: Option<RequiredIsolation>,
    containers: &ContainersConfig,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    observer.step_started(PYTHON_STEP);
    let connected = match containers.socket_uri() {
        Ok(uri) => Engine::connect(&uri).await.map_err(|e| e.to_string()),
        Err(e) => Err(format!("cannot locate the Podman socket: {e}")),
    };
    let engine = match connected {
        Ok(engine) => engine,
        Err(e) => {
            observer.step_completed(
                PYTHON_STEP,
                &format!(
                    "skipped: rootless Podman unavailable ({e}); the plugin can only run privileged"
                ),
            );
            return Ok(());
        }
    };
    if let Err(e) = engine.ensure_image(&containers.base_image).await {
        observer.step_completed(
            PYTHON_STEP,
            &format!("skipped: base image unavailable ({e}); the plugin can only run privileged"),
        );
        return Ok(());
    }
    match build_venv(&engine, staged, plugin, python, containers).await {
        Ok(()) => {
            observer.step_completed(PYTHON_STEP, PYTHON_OCI_VENV_DIR);
            Ok(())
        }
        Err(e) if required.is_none() => {
            // A half-built environment would pass the scanner's existence check.
            match std::fs::remove_dir_all(staged.join(PYTHON_OCI_VENV_DIR)) {
                Ok(()) => {}
                Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                Err(rm) => return Err(rm.into()),
            }
            observer.step_completed(
                PYTHON_STEP,
                &format!("skipped: {e}; the plugin can only run privileged"),
            );
            Ok(())
        }
        Err(e) => {
            observer.step_failed(PYTHON_STEP, &e.to_string());
            Err(e)
        }
    }
}

async fn build_venv(
    engine: &Engine,
    staged: &Path,
    plugin: &str,
    python: &PythonConfig,
    containers: &ContainersConfig,
) -> Result<()> {
    let wheel = crate::python_env::find_sdk_wheel(plugin)?;
    let (Some(wheel_dir), Some(wheel_file)) = (wheel.parent(), wheel.file_name()) else {
        return Err(RegistryError::StepFailed(format!(
            "container Python environment: bad SDK wheel path {}",
            wheel.display()
        )));
    };
    let staged = std::path::absolute(staged)?;
    let wheel_dir = std::path::absolute(wheel_dir)?;
    let venv = format!("/plugin/{PYTHON_OCI_VENV_DIR}");

    let mut install = vec![
        "uv".to_string(),
        "pip".into(),
        "install".into(),
        "--python".into(),
        format!("{venv}/bin/python"),
        format!("/wheels/{}", wheel_file.to_string_lossy()),
    ];
    if let Some(requirements) = &python.requirements {
        install.push("-r".into());
        install.push(format!("/plugin/{}", requirements.display()));
    }
    let create = vec![
        "uv".to_string(),
        "venv".into(),
        "--relocatable".into(),
        "--no-project".into(),
        "--python".into(),
        "/usr/bin/python3".into(),
        venv,
    ];

    for cmd in [create, install] {
        let spec = RunSpec {
            image: containers.base_image.clone(),
            cmd,
            binds: vec![
                format!("{}:/plugin:rw", staged.display()),
                format!("{}:/wheels:ro", wheel_dir.display()),
            ],
            env: Vec::new(),
            userns_keep_id: true,
            network: true,
        };
        let out = engine
            .run_to_completion(&spec, VENV_RUN_TIMEOUT)
            .await
            .map_err(|e| RegistryError::StepFailed(format!("container Python environment: {e}")))?;
        if out.exit_code != 0 {
            return Err(RegistryError::StepFailed(format!(
                "container Python environment: {}",
                out.output.trim()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_installer::progress::NullObserver;
    use std::os::unix::fs::PermissionsExt;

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

    /// Records the completed steps.
    #[derive(Default)]
    struct Steps(std::sync::Mutex<Vec<(String, String)>>);

    impl ProgressObserver for Steps {
        fn step_started(&self, _step: &str) {}
        fn step_completed(&self, step: &str, detail: &str) {
            self.0.lock().unwrap().push((step.into(), detail.into()));
        }
        fn step_failed(&self, step: &str, error: &str) {
            panic!("{step} failed: {error}");
        }
        fn build_progress(&self, _compiled: usize, _total: usize, _crate_name: &str) {}
        fn build_output(&self, _line: &str) {}
        fn download_progress(&self, _done: u64, _total: Option<u64>, _label: &str) {}
    }

    /// A Docker-API engine on `socket` that knows no images.
    fn serve_imageless_engine(socket: &Path) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = conn.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let line = String::from_utf8_lossy(&request);
                    let path = line.split(' ').nth(1).unwrap_or_default();
                    let (status, body) = if path.ends_with("/version") {
                        ("200 OK", r#"{"ApiVersion":"1.41","Version":"5.0.0"}"#)
                    } else {
                        ("404 Not Found", r#"{"message":"no such image"}"#)
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    conn.write_all(response.as_bytes()).await.unwrap();
                });
            }
        });
    }

    #[tokio::test]
    async fn missing_base_image_skips_the_container_python_env() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("engine.sock");
        serve_imageless_engine(&socket);
        let containers = ContainersConfig {
            socket: Some(format!("unix://{}", socket.display())),
            base_image: "localhost/missing-base:1".into(),
            ..ContainersConfig::default()
        };
        let steps = Steps::default();
        container_python_env(
            dir.path(),
            "p",
            &PythonConfig::default(),
            None,
            &containers,
            &steps,
        )
        .await
        .expect("a missing base image does not fail the install");
        let steps = steps.0.into_inner().unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].0, PYTHON_STEP);
        assert!(
            steps[0].1.starts_with("skipped: base image unavailable (")
                && steps[0].1.contains("localhost/missing-base:1"),
            "{}",
            steps[0].1
        );
    }

    #[test]
    fn plain_file_uses_url_name() {
        let staged = tempfile::tempdir().unwrap();
        let ds = dataset(b"blob", DatasetArchive::None);
        install_dataset(staged.path(), "db", &ds, b"blob").unwrap();
        let file = staged.path().join(DATA_DIR).join("db").join("rules.bin");
        assert_eq!(std::fs::read(file).unwrap(), b"blob");
    }

    fn manifest(package: &str) -> PluginManifest {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plugin.toml");
        std::fs::write(
            &path,
            format!(
                "[plugin]\nname = \"p\"\nversion = \"1.0.0\"\ntype = \"host\"\n\n\
                 [runtime]\nstate = \"persistent\"\nexecution = \"parallel\"\n\n\
                 [routing]\nstage = \"static\"\naccepts = \".*\"\n\n{package}"
            ),
        )
        .unwrap();
        malbox_plugin_manifest::parse_manifest_unchecked(&path).unwrap()
    }

    fn fake_cosign(dir: &Path, exit: u8) -> PathBuf {
        let path = dir.join(format!("cosign-{exit}"));
        std::fs::write(
            &path,
            format!("#!/bin/sh\necho \"cosign says no: $*\" >&2\nexit {exit}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    async fn pins_with(
        staged: &Path,
        manifest: &PluginManifest,
        containers: &ContainersConfig,
        cosign: Option<PathBuf>,
    ) -> Result<Pins> {
        collect_pins(
            staged,
            manifest,
            containers,
            &NullObserver,
            |r: String| async move { Ok(format!("{r}@sha256:abc")) },
            cosign,
        )
        .await
    }

    const SIGNED: &str =
        "[package]\nimage = \"ghcr.io/x/tool:1\"\nsignature = { key = \"cosign.pub\" }\n";

    #[tokio::test]
    async fn rejected_signature_fails_install() {
        let staged = tempfile::tempdir().unwrap();
        let cosign = fake_cosign(staged.path(), 1);
        let err = pins_with(
            staged.path(),
            &manifest(SIGNED),
            &ContainersConfig::default(),
            Some(cosign),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, RegistryError::SignatureInvalid { image, stderr }
                if image == "ghcr.io/x/tool:1" && stderr.contains("cosign says no")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn accepted_signature_pins_image() {
        let staged = tempfile::tempdir().unwrap();
        let cosign = fake_cosign(staged.path(), 0);
        let pins = pins_with(
            staged.path(),
            &manifest(SIGNED),
            &ContainersConfig::default(),
            Some(cosign),
        )
        .await
        .unwrap();
        assert_eq!(pins.image.as_deref(), Some("ghcr.io/x/tool:1@sha256:abc"));
    }

    #[tokio::test]
    async fn local_image_cannot_satisfy_required_signatures() {
        let staged = tempfile::tempdir().unwrap();
        let containers = ContainersConfig {
            require_signatures: true,
            ..ContainersConfig::default()
        };
        let err = pins_with(
            staged.path(),
            &manifest("[package]\nimage = \"localhost/tool:1\"\n"),
            &containers,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, RegistryError::SignatureRequired { image } if image == "localhost/tool:1"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn unsigned_image_is_pinned_without_cosign() {
        let staged = tempfile::tempdir().unwrap();
        let pins = pins_with(
            staged.path(),
            &manifest("[package]\nimage = \"localhost/tool:1\"\n"),
            &ContainersConfig::default(),
            Some(PathBuf::from("/nonexistent/cosign")),
        )
        .await
        .unwrap();
        assert_eq!(pins.image.as_deref(), Some("localhost/tool:1@sha256:abc"));
        assert!(pins.datasets.is_empty());
    }
}
