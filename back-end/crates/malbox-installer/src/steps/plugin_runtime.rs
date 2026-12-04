use crate::error::{Step, StepCtx};
use crate::progress::{ProgressObserver, step_label};
use malbox_config::plugins::ContainersConfig;

/// Containerfile of the base image restricted plugins without their own
/// image run in.
const BASE_CONTAINERFILE: &str = include_str!("../../../../../images/plugin-base/Containerfile");

/// Enables the rootless Podman API socket and builds the restricted plugin
/// base image. Skipped (not failed) when Podman is not installed: only
/// restricted plugins need it.
///
/// # Errors
///
/// Fails when enabling `podman.socket` or building the image fails.
pub async fn execute(observer: &dyn ProgressObserver) -> crate::Result<()> {
    let label = step_label(Step::PluginRuntime);
    observer.step_started(label);
    if super::container::detect_container_engine() != Some("podman") {
        observer.step_completed(
            label,
            "skipped: rootless Podman not found; restricted plugins will be unavailable",
        );
        return Ok(());
    }

    super::systemd::run_systemctl_for(
        Step::PluginRuntime,
        &["--user", "enable", "--now", "podman.socket"],
    )
    .await?;

    let context = tempfile::tempdir().step_ctx(Step::PluginRuntime, "creating build context")?;
    std::fs::write(context.path().join("Containerfile"), BASE_CONTAINERFILE)
        .step_ctx(Step::PluginRuntime, "writing Containerfile")?;
    let image = ContainersConfig::default().base_image;
    let context_arg = context.path().to_string_lossy();
    super::container::run_engine(
        "podman",
        &["build", "-t", &image, &context_arg],
        Step::PluginRuntime,
        "build of the plugin base image",
    )
    .await?;

    observer.step_completed(label, &image);
    Ok(())
}
