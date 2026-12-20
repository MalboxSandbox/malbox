//! Limits on what an rpc or wasm plugin may send back for one task, and
//! sanitisation of the output names it chooses.
//!
//! The plugin picks every size and name, so the daemon bounds them before
//! allocating or storing anything.

use malbox_plugin_wasm::OutputLimits;

use crate::discovery::types::PluginId;
use crate::manager::error::{ManagerError, Result};

/// Caps on the outputs of one rpc task.
#[derive(Debug)]
#[expect(
    clippy::struct_field_names,
    reason = "every field is a maximum; the prefix reads at the use sites"
)]
pub(crate) struct RpcLimits {
    /// Largest single output, inline or pulled.
    pub(crate) max_output_bytes: u64,
    /// Largest sum of all outputs of one task.
    pub(crate) max_task_bytes: u64,
    /// Most outputs one task may produce.
    pub(crate) max_outputs: usize,
    /// Largest progress payload.
    pub(crate) max_progress_bytes: usize,
}

/// Limits applied to every plugin task: the WASM runtime's daemon limits,
/// plus the progress cap of the rpc transport.
pub(crate) const RPC_LIMITS: RpcLimits = RpcLimits {
    max_output_bytes: OutputLimits::DAEMON.max_output_bytes,
    max_task_bytes: OutputLimits::DAEMON.max_task_bytes,
    max_outputs: OutputLimits::DAEMON.max_outputs,
    max_progress_bytes: 4096,
};

/// Longest output name kept, in bytes.
const MAX_NAME_BYTES: usize = 255;

/// Make a peer-chosen output name safe to store: drop path separators and
/// control characters, truncate to 255 bytes on a char boundary, and fall
/// back to `"output"` when nothing is left.
pub(crate) fn sanitize_name(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .filter(|c| !matches!(c, '/' | '\\') && !c.is_control())
        .collect();
    if clean.len() > MAX_NAME_BYTES {
        let mut end = MAX_NAME_BYTES;
        while !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean.truncate(end);
    }
    if clean.is_empty() {
        "output".to_owned()
    } else {
        clean
    }
}

/// Tracks what one task has sent so far against its [`RpcLimits`].
#[derive(Debug)]
pub(crate) struct OutputBudget<'a> {
    plugin_id: &'a PluginId,
    limits: &'a RpcLimits,
    task_bytes: u64,
    outputs: usize,
}

impl<'a> OutputBudget<'a> {
    /// A fresh budget for one task of `plugin_id`.
    pub(crate) fn new(plugin_id: &'a PluginId, limits: &'a RpcLimits) -> Self {
        Self {
            plugin_id,
            limits,
            task_bytes: 0,
            outputs: 0,
        }
    }

    /// The largest size one output may have.
    pub(crate) fn max_output_bytes(&self) -> u64 {
        self.limits.max_output_bytes
    }

    /// Count one more output.
    ///
    /// # Errors
    ///
    /// [`ManagerError::ProtocolViolation`] past `max_outputs`.
    pub(crate) fn count_output(&mut self) -> Result<()> {
        if self.outputs >= self.limits.max_outputs {
            return Err(self.violation(format!("more than {} outputs", self.limits.max_outputs)));
        }
        self.outputs += 1;
        Ok(())
    }

    /// Check an output's announced size before pulling it.
    ///
    /// # Errors
    ///
    /// [`ManagerError::ProtocolViolation`] when `size` exceeds `max_output_bytes`.
    pub(crate) fn check_announced(&self, name: &str, size: u64) -> Result<()> {
        if size > self.limits.max_output_bytes {
            return Err(self.output_too_large(name));
        }
        Ok(())
    }

    /// Charge `len` more bytes to output `name`, which already holds `held`
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`ManagerError::ProtocolViolation`] when the output would exceed
    /// `max_output_bytes` or the task `max_task_bytes`.
    pub(crate) fn charge(&mut self, name: &str, held: usize, len: usize) -> Result<()> {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        let output = u64::try_from(held).unwrap_or(u64::MAX).saturating_add(len);
        if output > self.limits.max_output_bytes {
            return Err(self.output_too_large(name));
        }
        let task = self.task_bytes.saturating_add(len);
        if task > self.limits.max_task_bytes {
            return Err(self.violation(format!(
                "task output exceeds {} bytes",
                self.limits.max_task_bytes
            )));
        }
        self.task_bytes = task;
        Ok(())
    }

    /// Check a progress payload's size.
    ///
    /// # Errors
    ///
    /// [`ManagerError::ProtocolViolation`] past `max_progress_bytes`.
    pub(crate) fn check_progress(&self, len: usize) -> Result<()> {
        if len > self.limits.max_progress_bytes {
            return Err(self.violation(format!(
                "progress message exceeds {} bytes",
                self.limits.max_progress_bytes
            )));
        }
        Ok(())
    }

    fn output_too_large(&self, name: &str) -> ManagerError {
        self.violation(format!(
            "output '{name}' exceeds {} bytes",
            self.limits.max_output_bytes
        ))
    }

    fn violation(&self, message: String) -> ManagerError {
        ManagerError::ProtocolViolation(self.plugin_id.clone(), message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_lose_separators_and_controls() {
        assert_eq!(sanitize_name("../etc/pass\nwd\\x"), "..etcpasswdx");
        assert_eq!(sanitize_name("/\u{7}/"), "output");
        assert_eq!(sanitize_name(""), "output");
    }

    #[test]
    fn long_names_truncate_on_a_char_boundary() {
        let name = "é".repeat(200);
        let clean = sanitize_name(&name);
        assert_eq!(clean.len(), 254);
        assert!(clean.chars().all(|c| c == 'é'));
    }

    #[test]
    fn budget_enforces_every_cap() {
        let id = PluginId::new("p");
        let limits = RpcLimits {
            max_output_bytes: 10,
            max_task_bytes: 15,
            max_outputs: 2,
            max_progress_bytes: 4,
        };
        let mut budget = OutputBudget::new(&id, &limits);
        budget.count_output().unwrap();
        budget.charge("a", 0, 10).unwrap();
        let err = budget.charge("a", 10, 1).unwrap_err().to_string();
        assert!(err.contains("output 'a' exceeds 10 bytes"), "{err}");
        budget.count_output().unwrap();
        let err = budget.charge("b", 0, 6).unwrap_err().to_string();
        assert!(err.contains("task output exceeds 15 bytes"), "{err}");
        let err = budget.count_output().unwrap_err().to_string();
        assert!(err.contains("more than 2 outputs"), "{err}");
        assert!(budget.check_announced("c", 11).is_err());
        assert!(budget.check_progress(4).is_ok());
        let err = budget.check_progress(5).unwrap_err().to_string();
        assert!(err.contains("progress message exceeds 4 bytes"), "{err}");
    }
}
