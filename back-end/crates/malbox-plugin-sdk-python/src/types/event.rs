use malbox_plugin_sdk::{
    CustomEvent, DetonationStop, Event, ProcessExit, RebootPhase, SampleProcess,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::context::{json_to_py, py_to_json};
use super::detonation::PySampleProcess;

/// An event a plugin receives through `HostPlugin.on_event`.
#[pyclass(name = "Event", module = "malbox_plugin_sdk", frozen)]
#[derive(Debug)]
pub(crate) struct PyEvent {
    inner: Event,
}

impl From<Event> for PyEvent {
    fn from(event: Event) -> Self {
        Self { inner: event }
    }
}

impl From<&Event> for PyEvent {
    fn from(event: &Event) -> Self {
        Self {
            inner: event.clone(),
        }
    }
}

fn custom_of(event: &Event) -> Option<&CustomEvent> {
    match event {
        Event::Custom(custom) => Some(custom),
        _ => None,
    }
}

#[pymethods]
impl PyEvent {
    /// The variant name, e.g. `TaskCreated` or `SampleCreated`.
    #[getter]
    fn kind(&self) -> &'static str {
        self.inner.name()
    }

    /// Task id of task events, plugin id of plugin events.
    #[getter]
    fn id(&self) -> Option<i32> {
        match self.inner {
            Event::TaskCreated { task_id }
            | Event::TaskStarting { task_id }
            | Event::TaskCompleted { task_id }
            | Event::TaskFailed { task_id }
            | Event::TaskCanceled { task_id } => Some(task_id),
            Event::PluginStarted { plugin_id } | Event::PluginStopped { plugin_id } => {
                Some(plugin_id)
            }
            _ => None,
        }
    }

    #[getter]
    fn sample(&self) -> Option<PySampleProcess> {
        match &self.inner {
            Event::SampleCreated(sample) => Some(PySampleProcess::from(sample)),
            _ => None,
        }
    }

    /// Process id of `SampleCreated` and `ProcessExited`.
    #[getter]
    fn pid(&self) -> Option<u32> {
        match &self.inner {
            Event::SampleCreated(sample) => Some(sample.pid),
            Event::ProcessExited(exit) => Some(exit.pid),
            _ => None,
        }
    }

    #[getter]
    fn exit_code(&self) -> Option<i32> {
        match &self.inner {
            Event::ProcessExited(exit) => exit.exit_code,
            _ => None,
        }
    }

    #[getter]
    fn phase(&self) -> Option<&'static str> {
        match &self.inner {
            Event::Reboot(phase) => Some(phase.as_str()),
            _ => None,
        }
    }

    #[getter]
    fn reason(&self) -> Option<&str> {
        match &self.inner {
            Event::DetonationStopped(stop) => Some(&stop.reason),
            _ => None,
        }
    }

    /// Kind of a `Custom` event, e.g. `window.opened`.
    #[getter]
    fn name(&self) -> Option<&str> {
        custom_of(&self.inner).map(|custom| custom.kind.as_str())
    }

    #[getter]
    fn source(&self) -> Option<&str> {
        custom_of(&self.inner).map(|custom| custom.source.as_str())
    }

    #[getter]
    fn data(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        custom_of(&self.inner)
            .map(|custom| json_to_py(py, &custom.data))
            .transpose()
    }

    #[staticmethod]
    fn task_created(task_id: i32) -> Self {
        Event::TaskCreated { task_id }.into()
    }

    #[staticmethod]
    fn task_starting(task_id: i32) -> Self {
        Event::TaskStarting { task_id }.into()
    }

    #[staticmethod]
    fn task_completed(task_id: i32) -> Self {
        Event::TaskCompleted { task_id }.into()
    }

    #[staticmethod]
    fn task_failed(task_id: i32) -> Self {
        Event::TaskFailed { task_id }.into()
    }

    #[staticmethod]
    fn task_canceled(task_id: i32) -> Self {
        Event::TaskCanceled { task_id }.into()
    }

    #[staticmethod]
    fn plugin_started(plugin_id: i32) -> Self {
        Event::PluginStarted { plugin_id }.into()
    }

    #[staticmethod]
    fn plugin_stopped(plugin_id: i32) -> Self {
        Event::PluginStopped { plugin_id }.into()
    }

    #[staticmethod]
    fn config_reloaded() -> Self {
        Event::ConfigReloaded.into()
    }

    #[staticmethod]
    fn detonation_started() -> Self {
        Event::DetonationStarted.into()
    }

    #[staticmethod]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python argument `suspended`"
    )]
    fn sample_created(pid: u32, image: String, suspended: bool) -> Self {
        Event::SampleCreated(SampleProcess::new(pid, image, suspended)).into()
    }

    #[staticmethod]
    #[pyo3(signature = (pid, exit_code=None))]
    fn process_exited(pid: u32, exit_code: Option<i32>) -> Self {
        Event::ProcessExited(ProcessExit::new(pid, exit_code)).into()
    }

    #[staticmethod]
    fn reboot(phase: &str) -> PyResult<Self> {
        let phase = match phase {
            "begin" => RebootPhase::Begin,
            "done" => RebootPhase::Done,
            other => {
                return Err(PyValueError::new_err(format!(
                    "unknown reboot phase {other:?}; expected \"begin\" or \"done\""
                )));
            }
        };
        Ok(Event::Reboot(phase).into())
    }

    #[staticmethod]
    fn detonation_stopped(reason: String) -> Self {
        Event::DetonationStopped(DetonationStop::new(reason)).into()
    }

    #[staticmethod]
    fn custom(name: String, source: String, data: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Event::Custom(CustomEvent::new(name, source, py_to_json(data)?)).into())
    }

    fn __repr__(&self) -> String {
        match self.id() {
            Some(id) => format!("Event(kind='{}', id={id})", self.kind()),
            None => format!("Event(kind='{}')", self.kind()),
        }
    }
}
