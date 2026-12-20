//! Value enums accepted as CLI arguments.

use clap::ValueEnum;
use malbox_config::Platform as InfraPlatformType;
use serde::{Deserialize, Serialize};

/// Guest operating system family selectable on the command line.
#[derive(Clone, ValueEnum, Debug, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub enum PlatformType {
    /// Microsoft Windows guests.
    Windows,
    /// Linux guests.
    Linux,
}

impl From<PlatformType> for InfraPlatformType {
    fn from(value: PlatformType) -> Self {
        match value {
            PlatformType::Linux => InfraPlatformType::Linux,
            PlatformType::Windows => InfraPlatformType::Windows,
        }
    }
}

/// How command results are rendered to stdout.
#[derive(Clone, ValueEnum, Debug, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub(crate) enum OutputFormat {
    /// Human-readable tables and styled text.
    #[default]
    Text,
    /// Machine-readable JSON.
    Json,
}

/// Who may see a task besides its owner.
#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum TaskVisibility {
    /// Only the owner (and holders of `task:all`).
    Private,
    /// Every user of the instance.
    Instance,
}

impl TaskVisibility {
    /// Wire name used by the daemon API.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Instance => "instance",
        }
    }
}

/// Built-in user role assignable on the command line.
#[derive(Clone, Copy, ValueEnum, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub(crate) enum Role {
    /// Read tasks.
    Viewer,
    /// Viewer, plus submit tasks.
    Submitter,
    /// Submitter, plus control tasks, download artifacts and write recipes.
    Analyst,
    /// Analyst, plus manage machines, recipes, transforms, identification and search.
    Operator,
    /// Every permission, including user management.
    Admin,
}
