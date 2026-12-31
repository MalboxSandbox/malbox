//! Why a plugin failed its task, as a fixed code next to the message.
//!
//! The code travels in the `result_name` of the plugin's error message and
//! decides whether the daemon runs the job again.

use serde::{Deserialize, Serialize};

enum_with_all! {
    /// Why a plugin failed its task.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum FailureCode {
        /// The plugin failed without saying which kind of failure it is.
        #[default]
        PluginError,
        /// A setting, secret or asset the plugin needs is missing or invalid.
        Configuration,
        /// The input is damaged or malformed.
        InvalidInput,
        /// The input is of a kind the plugin does not handle.
        UnsupportedInput,
        /// A tool the plugin runs failed.
        ToolFailed,
        /// A tool the plugin runs did not finish in the time it was given.
        ToolTimeout,
        /// The plugin ran out of memory, disk or another resource.
        ResourceLimit,
        /// A service the plugin depends on did not answer; the job is run again.
        Unavailable,
    }
}

impl FailureCode {
    /// The code as sent on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PluginError => "plugin_error",
            Self::Configuration => "configuration",
            Self::InvalidInput => "invalid_input",
            Self::UnsupportedInput => "unsupported_input",
            Self::ToolFailed => "tool_failed",
            Self::ToolTimeout => "tool_timeout",
            Self::ResourceLimit => "resource_limit",
            Self::Unavailable => "unavailable",
        }
    }

    /// The code a plugin sent. Plugins built before codes existed send
    /// something else, which is [`FailureCode::PluginError`].
    #[must_use]
    pub fn from_wire(code: &str) -> Self {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == code)
            .unwrap_or_default()
    }
}

impl std::fmt::Display for FailureCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_round_trip_and_match_serde() {
        for &code in FailureCode::ALL {
            assert_eq!(FailureCode::from_wire(code.as_str()), code);
            assert_eq!(
                serde_json::to_value(code).expect("serializes"),
                code.as_str()
            );
        }
    }

    #[test]
    fn a_name_without_a_code_is_a_plugin_error() {
        assert_eq!(FailureCode::from_wire(""), FailureCode::PluginError);
        assert_eq!(FailureCode::from_wire("report"), FailureCode::PluginError);
    }
}
