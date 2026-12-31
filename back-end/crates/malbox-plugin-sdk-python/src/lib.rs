//! Native Python extension module (`malbox_plugin_sdk._native`) exposing the
//! malbox plugin SDK to plugins written in Python.

use malbox_plugin_sdk::FailureCode;
use pyo3::prelude::*;

mod log;
mod plugin;
mod runtime;
mod types;

/// The native extension module for the malbox plugin SDK.
///
/// `PLUGIN_API` is the plugin API (`"MAJOR.MINOR"`) this SDK implements; a
/// Python plugin declares it as `[plugin] api` in its `plugin.toml`.
#[pymodule(name = "_native")]
fn native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "PLUGIN_API",
        malbox_plugin_sdk::plugin_info::embedded_api().to_string(),
    )?;
    m.add(
        "_FAILURE_CODES",
        FailureCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect::<Vec<_>>(),
    )?;
    m.add_class::<plugin::PyPlugin>()?;
    m.add_function(wrap_pyfunction!(runtime::run, m)?)?;
    log::register(m)?;
    types::register(m)?;
    Ok(())
}
