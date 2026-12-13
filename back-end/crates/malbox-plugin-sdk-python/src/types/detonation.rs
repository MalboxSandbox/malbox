use malbox_plugin_sdk::{Detonation, Event, LaunchSpec, SampleProcess, SdkError, SessionErrorCode};
use pyo3::exceptions::{PyNotImplementedError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::ThreadId;
use std::time::Duration;

use super::context::{json_to_py, py_to_json};
use super::event::PyEvent;

/// Map a session failure to the Python exception the SDK documents:
/// `NotImplementedError` for code `unsupported`, `RuntimeError` otherwise.
fn session_err(err: SdkError) -> PyErr {
    match err {
        SdkError::Session {
            code: SessionErrorCode::Unsupported,
            message,
        } => PyNotImplementedError::new_err(message),
        SdkError::Session { code, message } => {
            PyRuntimeError::new_err(format!("{code}: {message}"))
        }
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

/// Convert a Python timeout in seconds to a `Duration`.
fn seconds(timeout: f64) -> PyResult<Duration> {
    Duration::try_from_secs_f64(timeout)
        .map_err(|e| PyValueError::new_err(format!("invalid timeout: {e}")))
}

// ─── SampleProcess ─────────────────────────────────────────────────────────

/// A process launched in the guest.
#[pyclass(name = "SampleProcess", module = "malbox_plugin_sdk", frozen, get_all)]
#[derive(Debug)]
pub(crate) struct PySampleProcess {
    pid: u32,
    image: String,
    suspended: bool,
}

impl From<&SampleProcess> for PySampleProcess {
    fn from(process: &SampleProcess) -> Self {
        Self {
            pid: process.pid,
            image: process.image.clone(),
            suspended: process.suspended,
        }
    }
}

#[pymethods]
impl PySampleProcess {
    #[new]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python constructor argument `suspended`"
    )]
    fn new(pid: u32, image: String, suspended: bool) -> Self {
        Self {
            pid,
            image,
            suspended,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "SampleProcess(pid={}, image={:?}, suspended={})",
            self.pid,
            self.image,
            if self.suspended { "True" } else { "False" }
        )
    }
}

// ─── LaunchOutcome ─────────────────────────────────────────────────────────

/// A process `HostPlugin.create_process` started in the guest.
#[pyclass(name = "LaunchOutcome", module = "malbox_plugin_sdk", frozen, get_all)]
#[derive(Debug)]
pub(crate) struct PyLaunchOutcome {
    pub(crate) pid: u32,
    pub(crate) suspended: bool,
}

#[pymethods]
impl PyLaunchOutcome {
    #[new]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python constructor argument `suspended`"
    )]
    fn new(pid: u32, suspended: bool) -> Self {
        Self { pid, suspended }
    }

    fn __repr__(&self) -> String {
        format!(
            "LaunchOutcome(pid={}, suspended={})",
            self.pid,
            if self.suspended { "True" } else { "False" }
        )
    }
}

// ─── ExecOutput ────────────────────────────────────────────────────────────

/// Result of a command run in the guest.
#[pyclass(name = "ExecOutput", module = "malbox_plugin_sdk", frozen, get_all)]
#[derive(Debug)]
pub(crate) struct PyExecOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    truncated: bool,
}

#[pymethods]
impl PyExecOutput {
    #[new]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python constructor argument `truncated`"
    )]
    fn new(exit_code: Option<i32>, stdout: String, stderr: String, truncated: bool) -> Self {
        Self {
            exit_code,
            stdout,
            stderr,
            truncated,
        }
    }

    fn __repr__(&self) -> String {
        let exit_code = self
            .exit_code
            .map_or_else(|| "None".to_owned(), |code| code.to_string());
        format!(
            "ExecOutput(exit_code={exit_code}, truncated={})",
            if self.truncated { "True" } else { "False" }
        )
    }
}

// ─── Detonation ────────────────────────────────────────────────────────────

/// A `&Detonation` carried into `py.detach`.
struct DetachedRef<'a>(&'a Detonation<'a>);

// SAFETY: a `DetachedRef` is only moved into the closure of `py.detach`,
// which runs it on the calling thread, the one the `Detonation` lives on;
// no other thread ever reaches it.
unsafe impl Send for DetachedRef<'_> {}

impl<'a> DetachedRef<'a> {
    /// Taking `self` makes a closure capture the whole wrapper, not its
    /// non-`Send` field.
    fn get(self) -> &'a Detonation<'a> {
        self.0
    }
}

/// A host plugin's handle on the detonation it runs.
#[pyclass(name = "Detonation", module = "malbox_plugin_sdk", frozen)]
#[derive(Debug)]
pub(crate) struct PyDetonation {
    ptr: *const (),
    valid: Arc<AtomicBool>,
    /// Thread running `run_detonation`; a `Detonation` is not `Send`.
    thread: ThreadId,
}

// SAFETY: `ptr` is only dereferenced in `PyDetonation::detonation`, which
// refuses every thread but the one the wrapped `Detonation` lives on.
unsafe impl Send for PyDetonation {}
// SAFETY: as for `Send`; no other thread ever reaches the `Detonation`.
unsafe impl Sync for PyDetonation {}

impl PyDetonation {
    /// Create a `PyDetonation` from a reference to a Rust `Detonation`.
    ///
    /// Returns the wrapper and its validity flag, which the caller must
    /// clear when the underlying `Detonation` is no longer valid.
    ///
    /// # Safety
    /// The caller must clear the flag before the `Detonation` is dropped.
    pub(crate) unsafe fn from_ref(detonation: &Detonation<'_>) -> (Self, Arc<AtomicBool>) {
        let valid = Arc::new(AtomicBool::new(true));
        let py_detonation = Self {
            ptr: std::ptr::from_ref(detonation).cast::<()>(),
            valid: Arc::clone(&valid),
            thread: std::thread::current().id(),
        };
        (py_detonation, valid)
    }

    fn detonation(&self) -> PyResult<&Detonation<'_>> {
        if !self.valid.load(Ordering::Acquire) || self.ptr.is_null() {
            return Err(PyRuntimeError::new_err(
                "Detonation is no longer valid (used outside run_detonation)",
            ));
        }
        if std::thread::current().id() != self.thread {
            return Err(PyRuntimeError::new_err(
                "Detonation can only be used on the thread running run_detonation",
            ));
        }
        // SAFETY: `valid` is still set, so the `run_detonation` call that
        // borrowed the `Detonation` has not returned, and this is the thread
        // it lives on.
        Ok(unsafe { &*self.ptr.cast::<Detonation<'_>>() })
    }

    /// Run `op` on the detonation with the GIL released, so `on_event`
    /// handlers can run on the SDK's dispatcher thread while `op` blocks.
    fn blocking<'s, T: Send>(
        &'s self,
        py: Python<'_>,
        op: impl FnOnce(&'s Detonation<'s>) -> malbox_plugin_sdk::Result<T> + Send,
    ) -> PyResult<T> {
        let detonation = DetachedRef(self.detonation()?);
        py.detach(move || op(detonation.get())).map_err(session_err)
    }
}

#[pymethods]
impl PyDetonation {
    fn plan(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let (package, spec) = self.blocking(py, Detonation::plan)?;
        let spec = serde_json::to_value(spec).map_err(|e| PyValueError::new_err(e.to_string()))?;
        json_to_py(py, &serde_json::json!({ "package": package, "spec": spec }))
    }

    fn run_package(&self, py: Python<'_>) -> PyResult<()> {
        self.blocking(py, Detonation::run_package)
    }

    #[pyo3(signature = (argv=None, cwd=None, env=None))]
    fn launch(
        &self,
        py: Python<'_>,
        argv: Option<Vec<String>>,
        cwd: Option<String>,
        env: Option<BTreeMap<String, String>>,
    ) -> PyResult<PySampleProcess> {
        let spec = match argv {
            Some(argv) => {
                let mut spec = LaunchSpec::new(argv);
                spec.cwd = cwd;
                spec.env = env.unwrap_or_default();
                Some(spec)
            }
            None if cwd.is_some() || env.is_some() => {
                return Err(PyValueError::new_err("cwd and env require argv"));
            }
            None => None,
        };
        let process = self.blocking(py, |d| d.launch(spec.as_ref()))?;
        Ok(PySampleProcess::from(&process))
    }

    #[pyo3(signature = (argv, timeout=60.0))]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "pyo3 extracts an owned Vec from the Python argument"
    )]
    fn exec(&self, py: Python<'_>, argv: Vec<String>, timeout: f64) -> PyResult<PyExecOutput> {
        let timeout = seconds(timeout)?;
        let output = self.blocking(py, |d| d.exec(&argv, timeout))?;
        Ok(PyExecOutput {
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            truncated: output.truncated,
        })
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "pyo3 extracts an owned PathBuf from the Python argument"
    )]
    fn push_file(&self, py: Python<'_>, host_path: PathBuf, guest_name: &str) -> PyResult<()> {
        self.blocking(py, |d| d.push_file(&host_path, guest_name))
    }

    fn kill(&self, py: Python<'_>, pid: u32) -> PyResult<()> {
        self.blocking(py, |d| d.kill(pid))
    }

    fn reboot(&self, py: Python<'_>) -> PyResult<()> {
        self.blocking(py, Detonation::reboot)
    }

    /// The next event whose kind is in `kinds` (any kind when omitted), or
    /// `None` after `timeout` seconds. `DetonationStopped` is always returned.
    /// An unknown kind in `kinds` raises `ValueError`.
    #[pyo3(signature = (timeout=0.0, kinds=None))]
    fn wait(
        &self,
        py: Python<'_>,
        timeout: f64,
        kinds: Option<Vec<String>>,
    ) -> PyResult<Option<PyEvent>> {
        let timeout = seconds(timeout)?;
        let kinds = kinds.unwrap_or_default();
        if let Some(unknown) = unknown_kind(&kinds) {
            return Err(PyValueError::new_err(format!(
                "unknown event kind {unknown:?}; expected one of {:?}",
                Event::NAMES
            )));
        }
        let matches =
            move |event: &Event| kinds.is_empty() || kinds.iter().any(|k| k == event.name());
        let event = self.blocking(py, |d| d.wait(timeout, matches))?;
        Ok(event.map(PyEvent::from))
    }

    fn remaining(&self, py: Python<'_>) -> PyResult<f64> {
        Ok(self.blocking(py, Detonation::remaining)?.as_secs_f64())
    }

    fn stop(&self, py: Python<'_>) -> PyResult<()> {
        self.blocking(py, Detonation::stop)
    }

    fn input(&self, py: Python<'_>, action: &Bound<'_, PyAny>) -> PyResult<()> {
        let action = py_to_json(action)?;
        self.blocking(py, |d| d.input(action))
    }

    fn screenshot<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let image = self.blocking(py, Detonation::screenshot)?;
        Ok(PyBytes::new(py, &image))
    }
}

/// The first entry of `kinds` that names no event.
fn unknown_kind(kinds: &[String]) -> Option<&str> {
    kinds
        .iter()
        .map(String::as_str)
        .find(|k| !Event::NAMES.contains(k))
}

#[cfg(test)]
mod tests {
    use super::unknown_kind;

    #[test]
    fn unknown_kind_flags_a_misspelled_kind_only() {
        let kinds = vec!["SampleCreated".to_owned(), "DetonationStoped".to_owned()];
        assert_eq!(unknown_kind(&kinds), Some("DetonationStoped"));
        assert_eq!(unknown_kind(&kinds[..1]), None);
        assert_eq!(unknown_kind(&[]), None);
    }
}
