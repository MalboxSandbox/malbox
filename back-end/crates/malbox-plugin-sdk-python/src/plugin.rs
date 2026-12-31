use malbox_plugin_sdk::context::Context;
use malbox_plugin_sdk::error::{FailureCode, Result, SdkError};
use malbox_plugin_sdk::health::HealthStatus;
use malbox_plugin_sdk::plugin::host::{
    AnalyzeArtifact, CreateProcess, HostJobs, HostPlugin, RunDetonation,
};
use malbox_plugin_sdk::{Detonation, Event, LaunchOutcome, LaunchSpec};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::types::context::{PyContext, json_to_py};
use crate::types::detonation::{PyDetonation, PyLaunchOutcome};
use crate::types::event::PyEvent;
use crate::types::health::PyHealthStatus;

/// Python base class for host plugins. Users subclass this.
///
/// `on_start`, `on_stop`, `on_event` and `health_check` have no-op defaults.
/// The job methods raise `NotImplementedError`; a subclass does a job by
/// overriding its method.
#[pyclass(name = "HostPlugin", module = "malbox_plugin_sdk", subclass)]
#[derive(Debug)]
pub(crate) struct PyPlugin;

/// The `NotImplementedError` a job method of the base class raises.
fn not_implemented(name: &str) -> PyErr {
    pyo3::exceptions::PyNotImplementedError::new_err(format!("{name} is not implemented"))
}

#[pymethods]
#[expect(
    clippy::unused_self,
    clippy::unnecessary_wraps,
    reason = "default Python handler methods: instance methods returning None/raising, overridden by subclasses"
)]
impl PyPlugin {
    #[new]
    fn new() -> Self {
        Self
    }

    fn on_start(&self, _config: &Bound<'_, PyDict>) -> PyResult<()> {
        Ok(())
    }

    fn on_stop(&self) -> PyResult<()> {
        Ok(())
    }

    fn on_event(&self, _ctx: &Bound<'_, PyAny>, _event: &Bound<'_, PyAny>) -> PyResult<()> {
        Ok(())
    }

    fn health_check(&self) -> PyHealthStatus {
        PyHealthStatus::default_healthy()
    }

    fn analyze_artifact(&self, _ctx: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_implemented("analyze_artifact"))
    }

    fn run_detonation(
        &self,
        _ctx: &Bound<'_, PyAny>,
        _detonation: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        Err(not_implemented("run_detonation"))
    }

    fn create_process(&self, _ctx: &Bound<'_, PyAny>, _spec: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_implemented("create_process"))
    }

    fn resume_process(&self, _ctx: &Bound<'_, PyAny>, _pid: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_implemented("resume_process"))
    }
}

/// Adapter that wraps a Python `HostPlugin` subclass and implements the Rust
/// host plugin traits.
pub(crate) struct PythonPlugin {
    py_plugin: Py<PyAny>,
}

impl PythonPlugin {
    /// Wrap `py_plugin`, rejecting a plugin that overrides `create_process`
    /// without `resume_process`: the stock resume cannot resume a process it
    /// did not create, so such a plugin would leave suspended samples stuck.
    pub(crate) fn new(py: Python<'_>, py_plugin: Py<PyAny>) -> PyResult<Self> {
        let plugin = Self { py_plugin };
        if plugin.overrides(py, "create_process")? && !plugin.overrides(py, "resume_process")? {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "a plugin that overrides create_process must also override resume_process",
            ));
        }
        Ok(plugin)
    }

    /// Whether the plugin's class overrides the base class method `name`.
    fn overrides(&self, py: Python<'_>, name: &str) -> PyResult<bool> {
        let own = self.py_plugin.bind(py).get_type().getattr(name)?;
        let base = py.get_type::<PyPlugin>().getattr(name)?;
        Ok(!own.is(&base))
    }

    /// Call method `name` with a `Context` for `ctx` followed by `args`,
    /// awaiting a returned coroutine, and pass the result to `finish`.
    ///
    /// The `Context` is invalidated once the call is done.
    fn call_with_ctx<T>(
        &self,
        ctx: &Context,
        name: &str,
        args: impl for<'py> FnOnce(Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>>,
        finish: impl for<'py> FnOnce(Bound<'py, PyAny>) -> PyResult<T>,
    ) -> Result<T> {
        Python::attach(|py| {
            // SAFETY: `valid` is cleared below once the handler (and the
            // coroutine it may have returned) has finished, while `ctx` is
            // still borrowed, so the PyContext never outlives `ctx`.
            let (py_ctx, valid) = unsafe { PyContext::from_ref(ctx) };
            let result = (|| {
                let mut call_args = vec![Bound::new(py, py_ctx)?.into_any()];
                call_args.extend(args(py)?);
                let args = pyo3::types::PyTuple::new(py, call_args)?;
                let result = self.py_plugin.bind(py).call_method1(name, args)?;
                finish(resolve(py, result)?)
            })();
            valid.store(false, Ordering::Release);
            result
        })
        .map_err(|e| py_err(&e))
    }
}

/// Run `result` to completion on a fresh event loop if the handler returned
/// a coroutine; the handler's value otherwise.
fn resolve<'py>(py: Python<'py>, result: Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let asyncio = py.import("asyncio")?;
    let is_coro: bool = asyncio.call_method1("iscoroutine", (&result,))?.extract()?;
    if !is_coro {
        return Ok(result);
    }
    let event_loop = asyncio.call_method0("new_event_loop")?;
    let run_result = event_loop.call_method1("run_until_complete", (result,));
    event_loop.call_method0("close")?;
    run_result
}

/// The error a Python exception fails the task with: the code and message of
/// a `malbox_plugin_sdk.TaskError`, a plugin error for any other exception.
fn py_err(e: &PyErr) -> SdkError {
    Python::attach(|py| task_error(py, e))
        .unwrap_or_else(|_| SdkError::Plugin(Box::new(PythonError(e.to_string()))))
}

/// `e` as the task failure it describes.
///
/// # Errors
///
/// When `e` is not a `TaskError` with a string code and message.
fn task_error(py: Python<'_>, e: &PyErr) -> PyResult<SdkError> {
    let class = py.import("malbox_plugin_sdk")?.getattr("TaskError")?;
    let value = e.value(py);
    if !value.is_instance(&class)? {
        return Err(pyo3::exceptions::PyTypeError::new_err("not a TaskError"));
    }
    let code: String = value.getattr("code")?.extract()?;
    let message = value.str()?.extract::<String>()?;
    Ok(SdkError::failed(FailureCode::from_wire(&code), message))
}

impl HostPlugin for PythonPlugin {
    fn on_start(&self, config: &HashMap<String, String>) -> Result<()> {
        Python::attach(|py| {
            let dict = PyDict::new(py);
            for (k, v) in config {
                dict.set_item(k, v)?;
            }
            let result = self.py_plugin.bind(py).call_method1("on_start", (dict,))?;
            resolve(py, result).map(drop)
        })
        .map_err(|e| py_err(&e))
    }

    fn on_stop(&self) -> Result<()> {
        Python::attach(|py| {
            let result = self.py_plugin.bind(py).call_method0("on_stop")?;
            resolve(py, result).map(drop)
        })
        .map_err(|e| py_err(&e))
    }

    fn on_event(&self, ctx: &Context, event: &Event) -> Result<()> {
        self.call_with_ctx(
            ctx,
            "on_event",
            |py| Ok(vec![Bound::new(py, PyEvent::from(event))?.into_any()]),
            |_| Ok(()),
        )
    }

    fn health_check(&self) -> HealthStatus {
        Python::attach(|py| {
            let result = self.py_plugin.call_method0(py, "health_check");
            match result {
                Ok(obj) => match obj.extract::<PyHealthStatus>(py) {
                    Ok(status) => status.inner,
                    Err(e) => {
                        tracing::warn!("health_check returned non-HealthStatus type: {e}");
                        HealthStatus::not_ready(format!("health_check type error: {e}"))
                    }
                },
                Err(e) => {
                    tracing::error!("health_check raised an exception: {e}");
                    HealthStatus::not_ready(format!("health_check exception: {e}"))
                }
            }
        })
    }

    fn jobs(&self) -> HostJobs<Self> {
        let (analyze, run, create) = Python::attach(|py| {
            let has = |name: &str| {
                self.overrides(py, name).unwrap_or_else(|e| {
                    tracing::warn!("cannot inspect {name}: {e}");
                    false
                })
            };
            (
                has("analyze_artifact"),
                has("run_detonation"),
                has("create_process"),
            )
        });
        let mut jobs = HostJobs::new();
        if analyze {
            jobs = jobs.analyze_artifact();
        }
        if run {
            jobs = jobs.run_detonation();
        }
        if create {
            jobs = jobs.create_process();
        }
        jobs
    }
}

impl AnalyzeArtifact for PythonPlugin {
    fn analyze_artifact(&self, ctx: &Context) -> Result<()> {
        self.call_with_ctx(ctx, "analyze_artifact", |_| Ok(Vec::new()), |_| Ok(()))
    }
}

impl RunDetonation for PythonPlugin {
    fn run_detonation(&self, ctx: &Context, detonation: &Detonation<'_>) -> Result<()> {
        // SAFETY: `valid` is cleared once the handler has returned, while
        // `detonation` is still borrowed, so the Python object never reaches
        // the `Detonation` after it is gone.
        let (py_detonation, valid) = unsafe { PyDetonation::from_ref(detonation) };
        let result = self.call_with_ctx(
            ctx,
            "run_detonation",
            |py| Ok(vec![Bound::new(py, py_detonation)?.into_any()]),
            |_| Ok(()),
        );
        valid.store(false, Ordering::Release);
        result
    }
}

impl CreateProcess for PythonPlugin {
    fn create_process(&self, ctx: &Context, spec: &LaunchSpec) -> Result<LaunchOutcome> {
        let spec = serde_json::to_value(spec)?;
        let outcome = self.call_with_ctx(
            ctx,
            "create_process",
            |py| Ok(vec![json_to_py(py, &spec)?.into_bound(py)]),
            |result| {
                Ok(result
                    .cast::<PyLaunchOutcome>()
                    .ok()
                    .map(|outcome| LaunchOutcome::new(outcome.get().pid, outcome.get().suspended)))
            },
        )?;
        outcome.ok_or_else(|| {
            SdkError::Plugin(Box::new(PythonError(
                "create_process must return LaunchOutcome".into(),
            )))
        })
    }

    fn resume_process(&self, ctx: &Context, pid: u32) -> Result<()> {
        self.call_with_ctx(
            ctx,
            "resume_process",
            |py| Ok(vec![pid.into_pyobject(py)?.into_any()]),
            |_| Ok(()),
        )
    }
}

/// Wraps a Python exception string for use as a `std::error::Error`.
#[derive(Debug)]
struct PythonError(String);

impl std::fmt::Display for PythonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Python plugin error: {}", self.0)
    }
}

impl std::error::Error for PythonError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Import the `malbox_plugin_sdk` package from the source tree, with this
    /// build of the extension module as its `_native`.
    fn import_package(py: Python<'_>) {
        let sys = py.import("sys").expect("sys");
        let native = pyo3::wrap_pymodule!(crate::native)(py);
        sys.getattr("modules")
            .and_then(|modules| modules.set_item("malbox_plugin_sdk._native", native))
            .expect("register _native");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/python");
        sys.getattr("path")
            .and_then(|path| path.call_method1("insert", (0, source)))
            .expect("extend sys.path");
        py.import("malbox_plugin_sdk").expect("import the package");
    }

    /// The task error that raising `raised` in a handler becomes.
    fn raise(py: Python<'_>, raised: &std::ffi::CStr) -> SdkError {
        let err = py
            .run(raised, None, None)
            .expect_err("the snippet raises an exception");
        py_err(&err)
    }

    #[test]
    fn a_task_error_keeps_its_code_and_other_exceptions_are_plugin_errors() {
        Python::initialize();
        Python::attach(|py| {
            import_package(py);
            let err = raise(
                py,
                c"import malbox_plugin_sdk as m; raise m.TaskError('unavailable', 'API is down')",
            );
            assert_eq!(err.failure_code(), FailureCode::Unavailable);
            assert_eq!(err.to_string(), "API is down");

            let err = raise(py, c"raise ValueError('empty sample')");
            assert_eq!(err.failure_code(), FailureCode::PluginError);
            assert!(
                err.to_string().ends_with("ValueError: empty sample"),
                "{err}"
            );
        });
    }
}
