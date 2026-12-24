use malbox_plugin_sdk::context::Context;
use malbox_plugin_sdk::result::PluginResult;
use malbox_plugin_sdk::{ArtifactOpts, ArtifactRelation, ArtifactSource, SdkError};
use pyo3::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::result::PyPluginResult;

pyo3::create_exception!(
    malbox_plugin_sdk,
    ArtifactLimitError,
    pyo3::exceptions::PyRuntimeError,
    "Raised when a job has pushed as many analysed artifacts as it may."
);

/// Convert a JSON value into a Python object via the stdlib `json` module.
pub(crate) fn json_to_py(py: Python<'_>, value: &serde_json::Value) -> PyResult<Py<PyAny>> {
    let text = serde_json::to_string(value)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(py.import("json")?.call_method1("loads", (text,))?.unbind())
}

/// Convert a serializable value into a Python object through its JSON form.
fn to_py<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let value = serde_json::to_value(value)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    json_to_py(py, &value)
}

/// Convert a Python object into a JSON value via the stdlib `json` module.
pub(crate) fn py_to_json(value: &Bound<'_, PyAny>) -> PyResult<serde_json::Value> {
    let text: String = value
        .py()
        .import("json")?
        .call_method1("dumps", (value,))?
        .extract()?;
    serde_json::from_str(&text).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// Resolve an artifact relation label (`root` is reserved and rejected).
fn parse_relation(relation: &str) -> PyResult<ArtifactRelation> {
    relation
        .parse::<ArtifactRelation>()
        .ok()
        .filter(|r| r.is_emittable())
        .ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown artifact relation: {relation}"
            ))
        })
}

/// Check that exactly one artifact source is given and resolve the relation label.
fn check_artifact_args(
    data: Option<&[u8]>,
    path: Option<&Path>,
    relation: &str,
) -> PyResult<ArtifactRelation> {
    if data.is_some() == path.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "exactly one of data or path is required",
        ));
    }
    parse_relation(relation)
}

/// Validate `ResultSink.push_artifact` arguments without a live context.
#[pyfunction]
#[pyo3(name = "_validate_artifact_args", signature = (data, path, relation))]
#[expect(
    clippy::needless_pass_by_value,
    reason = "pyo3 extracts an owned PathBuf from the Python argument"
)]
pub(crate) fn validate_artifact_args(
    data: Option<&[u8]>,
    path: Option<PathBuf>,
    relation: &str,
) -> PyResult<()> {
    check_artifact_args(data, path.as_deref(), relation).map(drop)
}

fn ctx_from_ptr(ptr: *const (), valid: &AtomicBool) -> PyResult<&'static Context> {
    if !valid.load(Ordering::Acquire) || ptr.is_null() {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "Context is no longer valid (used outside handler scope)",
        ));
    }
    // SAFETY: The pointer is valid for the duration of the handler call,
    // and we verified `valid` is still true above.
    Ok(unsafe { &*ptr.cast::<Context>() })
}

// ─── TaskInfo ──────────────────────────────────────────────────────────────

#[pyclass(name = "TaskInfo", module = "malbox_plugin_sdk")]
#[derive(Debug)]
pub(crate) struct PyTaskInfo {
    ptr: *const (),
    valid: Arc<AtomicBool>,
}

// SAFETY: `ptr` points to a `Context` (which is `Send + Sync`) and is only
// dereferenced via `ctx_from_ptr` after `valid` confirms it is still alive.
unsafe impl Send for PyTaskInfo {}
// SAFETY: as for `Send`; all access through `ptr` is shared (`&Context`).
unsafe impl Sync for PyTaskInfo {}

#[pymethods]
impl PyTaskInfo {
    #[getter]
    fn id(&self) -> PyResult<i32> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?.task().id())
    }

    #[getter]
    fn sample_path(&self) -> PyResult<PathBuf> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?
            .task()
            .sample_path()
            .to_path_buf())
    }

    #[getter]
    fn config(&self) -> PyResult<std::collections::HashMap<String, String>> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?.task().config().clone())
    }

    fn sample_bytes(&self) -> PyResult<Vec<u8>> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .task()
            .sample_bytes()
            .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))
    }

    fn config_value(&self, key: &str) -> PyResult<Option<String>> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?
            .task()
            .config_value(key)
            .map(String::from))
    }

    #[getter]
    fn job_id(&self) -> PyResult<Option<i64>> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?.task().job_id())
    }

    #[getter]
    fn artifact(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let Some(a) = ctx_from_ptr(self.ptr, &self.valid)?.task().artifact() else {
            return Ok(None);
        };
        to_py(py, &a).map(Some)
    }

    #[getter]
    fn deep_scan(&self) -> PyResult<bool> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?.task().deep_scan())
    }

    #[getter]
    fn max_file_size(&self) -> PyResult<Option<u64>> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?.task().max_file_size())
    }

    #[getter]
    fn remaining_bytes(&self) -> PyResult<Option<u64>> {
        Ok(ctx_from_ptr(self.ptr, &self.valid)?
            .task()
            .remaining_bytes())
    }

    /// Every report of this task from the stages before `final`;
    /// final-stage plugins only.
    fn report_index(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let ctx = ctx_from_ptr(self.ptr, &self.valid)?.clone();
        let entries = py
            .detach(move || ctx.task().report_index())
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        to_py(py, &entries)
    }

    /// The full report `report_id` from `report_index()`.
    fn report(&self, py: Python<'_>, report_id: i32) -> PyResult<Py<PyAny>> {
        let ctx = ctx_from_ptr(self.ptr, &self.valid)?.clone();
        let report = py
            .detach(move || {
                let json = ctx.task().report_json(report_id)?;
                Ok::<serde_json::Value, SdkError>(serde_json::from_str(&json)?)
            })
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        to_py(py, &report)
    }

    #[getter]
    fn ancestry(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let ancestry = ctx_from_ptr(self.ptr, &self.valid)?.task().ancestry();
        to_py(py, &ancestry)
    }

    #[getter]
    fn shared(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let map = ctx_from_ptr(self.ptr, &self.valid)?.task().shared();
        json_to_py(py, &serde_json::Value::Object(map))
    }

    #[getter]
    fn params(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let map = ctx_from_ptr(self.ptr, &self.valid)?.task().params();
        json_to_py(py, &serde_json::Value::Object(map))
    }

    #[getter]
    fn indicators(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let indicators = ctx_from_ptr(self.ptr, &self.valid)?.task().indicators();
        to_py(py, &indicators)
    }

    fn __repr__(&self) -> PyResult<String> {
        let id = ctx_from_ptr(self.ptr, &self.valid)?.task().id();
        Ok(format!("TaskInfo(id={id})"))
    }
}

// ─── ResultSink ────────────────────────────────────────────────────────────

#[pyclass(name = "ResultSink", module = "malbox_plugin_sdk")]
#[derive(Debug)]
pub(crate) struct PyResultSink {
    ptr: *const (),
    valid: Arc<AtomicBool>,
}

// SAFETY: `ptr` points to a `Context` (which is `Send + Sync`) and is only
// dereferenced via `ctx_from_ptr` after `valid` confirms it is still alive.
unsafe impl Send for PyResultSink {}
// SAFETY: as for `Send`; all access through `ptr` is shared (`&Context`).
unsafe impl Sync for PyResultSink {}

#[pymethods]
impl PyResultSink {
    fn push(&self, result: &Bound<'_, PyPluginResult>) -> PyResult<()> {
        let inner = std::mem::replace(
            &mut result.borrow_mut().inner,
            PluginResult::bytes("", vec![]),
        );
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push(inner)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn push_log(&self, result: &Bound<'_, PyPluginResult>) -> PyResult<()> {
        let inner = std::mem::replace(
            &mut result.borrow_mut().inner,
            PluginResult::bytes("", vec![]),
        );
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_log(inner)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn push_json(&self, name: &str, data: &[u8]) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_json(name, data)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn push_bytes(&self, name: &str, data: &[u8]) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_bytes(name, data)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "pyo3 extracts an owned PathBuf from the Python argument"
    )]
    fn push_file(&self, name: &str, path: PathBuf) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_file(name, &path)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn push_all(&self, results: Vec<Bound<'_, PyPluginResult>>) -> PyResult<()> {
        let inner: Vec<PluginResult> = results
            .into_iter()
            .map(|r| std::mem::replace(&mut r.borrow_mut().inner, PluginResult::bytes("", vec![])))
            .collect();
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_all(inner)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    #[pyo3(signature = (name, data=None, path=None, relation="extracted", analyze=None, allow_dynamic_recursion=false))]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python keyword argument `allow_dynamic_recursion`"
    )]
    fn push_artifact(
        &self,
        name: &str,
        data: Option<Vec<u8>>,
        path: Option<PathBuf>,
        relation: &str,
        analyze: Option<bool>,
        allow_dynamic_recursion: bool,
    ) -> PyResult<()> {
        let relation = check_artifact_args(data.as_deref(), path.as_deref(), relation)?;
        let mut opts = ArtifactOpts::new(relation).allow_dynamic_recursion(allow_dynamic_recursion);
        if let Some(v) = analyze {
            opts = opts.analyze(v);
        }
        let source = match (data, path) {
            (Some(bytes), None) => ArtifactSource::Bytes(bytes),
            (None, Some(p)) => ArtifactSource::File(p),
            _ => unreachable!("validated by check_artifact_args"),
        };
        ctx_from_ptr(self.ptr, &self.valid)?
            .results()
            .push_artifact(name, source, opts)
            .map_err(|e| match e {
                SdkError::ArtifactLimit { .. } => ArtifactLimitError::new_err(e.to_string()),
                other => pyo3::exceptions::PyRuntimeError::new_err(other.to_string()),
            })
    }
}

// ─── Context ───────────────────────────────────────────────────────────────

#[pyclass(name = "Context", module = "malbox_plugin_sdk")]
#[derive(Debug)]
pub(crate) struct PyContext {
    ptr: *const (),
    valid: Arc<AtomicBool>,
}

// SAFETY: `ptr` points to a `Context` (which is `Send + Sync`) and is only
// dereferenced via `ctx_from_ptr` after `valid` confirms it is still alive.
unsafe impl Send for PyContext {}
// SAFETY: as for `Send`; all access through `ptr` is shared (`&Context`).
unsafe impl Sync for PyContext {}

impl PyContext {
    /// Create a `PyContext` from a reference to a Rust `Context`.
    ///
    /// Returns the context and a validity guard. The caller must call
    /// [`PyContext::invalidate`] (via the returned `Arc`) when the
    /// underlying `Context` is no longer valid.
    ///
    /// # Safety
    /// The caller must ensure the Context outlives this `PyContext`
    /// (i.e. `invalidate` is called before the Context is dropped).
    pub(crate) unsafe fn from_ref(ctx: &Context) -> (Self, Arc<AtomicBool>) {
        let valid = Arc::new(AtomicBool::new(true));
        let py_ctx = Self {
            ptr: std::ptr::from_ref(ctx).cast::<()>(),
            valid: Arc::clone(&valid),
        };
        (py_ctx, valid)
    }
}

#[pymethods]
impl PyContext {
    fn task(&self) -> PyTaskInfo {
        PyTaskInfo {
            ptr: self.ptr,
            valid: Arc::clone(&self.valid),
        }
    }

    fn results(&self) -> PyResultSink {
        PyResultSink {
            ptr: self.ptr,
            valid: Arc::clone(&self.valid),
        }
    }

    fn progress(&self, pct: f64, message: &str) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .progress(pct, message)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    /// Publish a custom event into the current detonation.
    fn emit(&self, kind: &str, data: &Bound<'_, PyAny>) -> PyResult<()> {
        let data = py_to_json(data)?;
        ctx_from_ptr(self.ptr, &self.valid)?
            .emit(kind, data)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    /// Add a line to the detonation timeline.
    fn note(&self, text: &str) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .note(text)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn warn(&self, message: &str) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .warn(message)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn mark_collected(&self, path: PathBuf) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?.mark_collected(path);
        Ok(())
    }

    fn shared_put(&self, key: &str, value: &Bound<'_, PyAny>) -> PyResult<()> {
        let parsed = py_to_json(value)?;
        ctx_from_ptr(self.ptr, &self.valid)?
            .shared_put(key, parsed)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    fn drop_artifact(&self) -> PyResult<()> {
        ctx_from_ptr(self.ptr, &self.valid)?
            .drop_artifact()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// `task.params` of a context whose `malbox.params` entry is `raw`, as
    /// sorted JSON, and whether it is refused after invalidation.
    fn python_params(raw: Option<&str>) -> (String, bool) {
        let config: HashMap<String, String> =
            raw.map_or_default(|p| HashMap::from([("malbox.params".to_owned(), p.to_owned())]));
        let ctx = Context::test_new_full(1, PathBuf::new(), config, Arc::new(()), None);
        // SAFETY: `valid` is cleared below, before `ctx` is dropped.
        let (py_ctx, valid) = unsafe { PyContext::from_ref(&ctx) };
        Python::initialize();
        let result = Python::attach(|py| {
            let py_ctx = Bound::new(py, py_ctx).expect("creating Context");
            let task = py_ctx.call_method0("task").expect("task()");
            let params = task.getattr("params").expect("task.params");
            let json = py.import("json").expect("json module");
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("sort_keys", true).unwrap();
            let dumped: String = json
                .call_method("dumps", (params,), Some(&kwargs))
                .and_then(|s| s.extract())
                .expect("dumps");
            valid.store(false, Ordering::Release);
            let stale = task.getattr("params").is_err();
            (dumped, stale)
        });
        drop(ctx);
        result
    }

    #[test]
    fn task_params_reach_python_as_a_dict() {
        let raw = r#"{"enabled":false,"items":["a","b\\c"],"label":"say \"hi\"","limit":-7}"#;
        let (dumped, stale) = python_params(Some(raw));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&dumped).unwrap(),
            serde_json::from_str::<serde_json::Value>(raw).unwrap()
        );
        assert!(stale, "params are refused once the context is invalidated");
        assert_eq!(python_params(None).0, "{}");
        assert_eq!(python_params(Some("{nope")).0, "{}");
    }
}
