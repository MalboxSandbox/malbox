//! Guest build presets: how operator-controlled guest plugin builds are
//! compiled, post-processed and checked, plus the store of built variants.
//!
//! A [`Preset`] (`<build_presets_dir>/<name>.toml`, or the built-in `default`)
//! sets the cargo profile, features and path remapping, the `CMake` options,
//! the operator [hooks](run_hooks) and the [binary validation](validate()) deny list. Built
//! artefacts go into a [`VariantStore`].

mod hook;
mod preset;
mod store;
mod validate;

pub use hook::{HookVars, run_hooks};
pub use preset::{
    CargoSection, CmakeSection, DEFAULT_PRESET, Hook, HookStage, Lto, PLATFORMS, PanicMode, Preset,
    PresetStore, Profile, Strip, Validation,
};
pub use store::{Variant, VariantKind, VariantMeta, VariantStore, variant_id};
pub use validate::{Finding, validate};

use std::path::PathBuf;

/// Failure to load a build preset, run its hooks or use the variant store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PresetError {
    /// No build preset of that name.
    #[error("build preset '{name}' not found in {}", dir.display())]
    NotFound {
        /// Requested preset.
        name: String,
        /// Directory searched.
        dir: PathBuf,
    },
    /// The build preset file could not be read.
    #[error("build preset {preset}: cannot read {}: {source}", path.display())]
    Io {
        /// Build preset name.
        preset: String,
        /// File that failed.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Malformed build preset.
    #[error("build preset {preset}: {message}")]
    Invalid {
        /// Build preset name.
        preset: String,
        /// What is wrong.
        message: String,
    },
    /// A hook failed, timed out or wrote no output.
    #[error("build preset {preset}: hook `{hook}` failed: {message}")]
    Hook {
        /// Build preset name.
        preset: String,
        /// The hook's command line.
        hook: String,
        /// What went wrong, with the hook's stderr.
        message: String,
    },
    /// The variant store could not be read or written.
    #[error("variant store {}: {message}", path.display())]
    Store {
        /// Path that failed.
        path: PathBuf,
        /// What went wrong.
        message: String,
    },
}
