use malbox_plugin_sdk::report::{
    Classification, Confidence, IntoPluginResult, Report, ReportBuilder, Section,
};
use malbox_plugin_sdk::result::PluginResult;
use pyo3::prelude::*;
use std::path::PathBuf;

use super::context::py_to_json;
use super::report::{
    PyArtifactRef, PyBlock, PyClassification, PyConfidence, PyGap, PyIndicator, PyReportSource,
    PyReportView, PySection, PyTtp,
};

// ─── PluginResult ───────────────────────────────────────────────────────────

#[pyclass(name = "PluginResult", module = "malbox_plugin_sdk", from_py_object)]
#[derive(Debug)]
pub(crate) struct PyPluginResult {
    pub(crate) inner: PluginResult,
}

impl Clone for PyPluginResult {
    fn clone(&self) -> Self {
        let inner = match &self.inner {
            PluginResult::Json { name, data } => PluginResult::Json {
                name: name.clone(),
                data: data.clone(),
            },
            PluginResult::Bytes { name, data } => PluginResult::Bytes {
                name: name.clone(),
                data: data.clone(),
            },
            PluginResult::File { name, path } => PluginResult::File {
                name: name.clone(),
                path: path.clone(),
            },
        };
        Self { inner }
    }
}

#[pymethods]
impl PyPluginResult {
    #[staticmethod]
    fn json(py: Python<'_>, name: String, data: &Bound<'_, PyAny>) -> PyResult<Self> {
        let json_str = py
            .import("json")?
            .call_method1("dumps", (data,))?
            .extract::<String>()?;
        let json_bytes: Vec<u8> = json_str.into_bytes();
        Ok(Self {
            inner: PluginResult::Json {
                name,
                data: json_bytes,
            },
        })
    }

    #[staticmethod]
    fn bytes(name: String, data: Vec<u8>) -> Self {
        Self {
            inner: PluginResult::bytes(name, data),
        }
    }

    #[staticmethod]
    fn file(name: String, path: PathBuf) -> Self {
        Self {
            inner: PluginResult::file(name, path),
        }
    }

    #[getter]
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn __repr__(&self) -> String {
        format!("PluginResult(name='{}')", self.inner.name())
    }
}

impl From<PyPluginResult> for PluginResult {
    fn from(py: PyPluginResult) -> Self {
        py.inner
    }
}

// ─── ReportBuilder ──────────────────────────────────────────────────────────

#[pyclass(name = "ReportBuilder", module = "malbox_plugin_sdk")]
#[derive(Debug)]
pub(crate) struct PyReportBuilder {
    inner: Report,
}

#[pymethods]
impl PyReportBuilder {
    #[new]
    fn new(plugin_id: String, plugin_version: String) -> Self {
        Self {
            inner: ReportBuilder::new(plugin_id, plugin_version).build(),
        }
    }

    fn display_name(mut slf: PyRefMut<'_, Self>, name: String) -> PyRefMut<'_, Self> {
        slf.inner.plugin.display_name = Some(name);
        slf
    }

    fn summary(mut slf: PyRefMut<'_, Self>, summary: String) -> PyRefMut<'_, Self> {
        slf.inner.summary = Some(summary);
        slf
    }

    #[pyo3(signature = (classification, score=None, confidence=None))]
    fn verdict(
        mut slf: PyRefMut<'_, Self>,
        classification: PyClassification,
        score: Option<u8>,
        confidence: Option<PyConfidence>,
    ) -> PyRefMut<'_, Self> {
        slf.inner.set_verdict(
            Classification::from(classification),
            score,
            confidence.map(Confidence::from),
        );
        slf
    }

    fn labels(mut slf: PyRefMut<'_, Self>, labels: Vec<String>) -> PyRefMut<'_, Self> {
        slf.inner.append_labels(labels);
        slf
    }

    fn indicator(mut slf: PyRefMut<'_, Self>, indicator: PyIndicator) -> PyRefMut<'_, Self> {
        slf.inner.indicators.push(indicator.inner);
        slf
    }

    fn ttp(mut slf: PyRefMut<'_, Self>, ttp: PyTtp) -> PyRefMut<'_, Self> {
        slf.inner.ttps.push(ttp.inner);
        slf
    }

    fn artifact(mut slf: PyRefMut<'_, Self>, artifact: PyArtifactRef) -> PyRefMut<'_, Self> {
        slf.inner.artifacts.push(artifact.inner);
        slf
    }

    fn source(mut slf: PyRefMut<'_, Self>, source: PyReportSource) -> PyRefMut<'_, Self> {
        slf.inner.sources.push(source.inner);
        slf
    }

    fn view(mut slf: PyRefMut<'_, Self>, view: PyReportView) -> PyRefMut<'_, Self> {
        slf.inner.views.push(view.inner);
        slf
    }

    fn gap(mut slf: PyRefMut<'_, Self>, gap: PyGap) -> PyRefMut<'_, Self> {
        slf.inner.gaps.push(gap.inner);
        slf
    }

    #[pyo3(signature = (id, title, blocks, source=None, collapsed=false, view=None, topic=None, children=None))]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the Python keyword argument `collapsed`"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the Python keyword arguments of `section`"
    )]
    fn section(
        mut slf: PyRefMut<'_, Self>,
        id: String,
        title: String,
        blocks: Vec<PyBlock>,
        source: Option<String>,
        collapsed: bool,
        view: Option<String>,
        topic: Option<String>,
        children: Option<Vec<PySection>>,
    ) -> PyRefMut<'_, Self> {
        slf.inner.sections.push(Section {
            id,
            title,
            blocks: blocks.into_iter().map(|b| b.inner).collect(),
            source,
            collapsed,
            view,
            topic,
            children: children
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.inner)
                .collect(),
        });
        slf
    }

    fn raw<'py>(
        mut slf: PyRefMut<'py, Self>,
        value: &Bound<'_, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let value = py_to_json(value)?;
        slf.inner.raw = Some(value);
        Ok(slf)
    }

    fn build(&self) -> PyResult<PyPluginResult> {
        let result = (&self.inner)
            .into_plugin_result()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyPluginResult { inner: result })
    }
}

// ─── SectionBuilder (Python convenience, not wrapping Rust SectionBuilder) ──

#[pyclass(name = "SectionBuilder", module = "malbox_plugin_sdk")]
#[derive(Debug)]
pub(crate) struct PySectionBuilder {
    pub(crate) blocks: Vec<PyBlock>,
}

#[pymethods]
impl PySectionBuilder {
    #[new]
    fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    fn block(mut slf: PyRefMut<'_, Self>, block: PyBlock) -> PyRefMut<'_, Self> {
        slf.blocks.push(block);
        slf
    }

    fn get_blocks(&self) -> Vec<PyBlock> {
        self.blocks.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_sdk::report::{Block, ReportView};
    use pyo3::types::{PyDict, PyList};

    /// `report-labels.json`, shared with the Rust and C++ builder tests.
    const LABELS_GOLDEN: &str =
        include_str!("../../../malbox-plugin-core/tests/fixtures/report-labels.json");

    /// A `ReportBuilder` for plugin `p` version `1`, as Python creates it.
    fn builder(py: Python<'_>) -> Bound<'_, PyReportBuilder> {
        Bound::new(py, PyReportBuilder::new("p".to_owned(), "1".to_owned()))
            .expect("creating ReportBuilder")
    }

    /// The bytes of the `report` result `build()` returns.
    fn build(builder: &Bound<'_, PyReportBuilder>) -> Vec<u8> {
        let result = builder.call_method0("build").expect("build succeeds");
        let result: PyRef<'_, PyPluginResult> = result.extract().expect("a PluginResult");
        match &result.inner {
            PluginResult::Json { name, data } => {
                assert_eq!(name, "report");
                data.clone()
            }
            other => panic!("expected a JSON result, got {other:?}"),
        }
    }

    fn json(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).expect("report is JSON")
    }

    fn section(id: &str, children: Vec<Section>) -> Section {
        Section {
            id: id.to_owned(),
            title: id.to_owned(),
            blocks: vec![Block::Markdown {
                text: id.to_owned(),
            }],
            source: None,
            collapsed: false,
            view: None,
            topic: None,
            children,
        }
    }

    #[test]
    fn labels_survive_verdict_replacement_in_order() {
        Python::initialize();
        Python::attach(|py| {
            let b = builder(py);
            b.call_method1("labels", (vec!["first"],)).unwrap();
            b.call_method1("verdict", (PyClassification::Suspicious, 150u8))
                .unwrap();
            b.call_method1("labels", (vec!["second", "first"],))
                .unwrap();
            let golden = LABELS_GOLDEN
                .strip_suffix('\n')
                .expect("fixture ends in one LF");
            assert_eq!(String::from_utf8(build(&b)).unwrap(), golden);
        });
    }

    #[test]
    fn verdict_edge_cases() {
        Python::initialize();
        Python::attach(|py| {
            let b = builder(py);
            b.call_method1("labels", (PyList::empty(py),)).unwrap();
            assert!(
                json(&build(&b)).get("verdict").is_none(),
                "empty labels add no verdict"
            );

            let b = builder(py);
            b.call_method1("labels", (vec!["x"],)).unwrap();
            assert_eq!(
                json(&build(&b))["verdict"],
                serde_json::json!({"classification": "unknown", "labels": ["x"]})
            );

            let b = builder(py);
            b.call_method1("verdict", (PyClassification::Clean, 0u8))
                .unwrap();
            assert_eq!(json(&build(&b))["verdict"]["score"], 0);
        });
    }

    #[test]
    fn build_is_repeatable_and_snapshots() {
        Python::initialize();
        Python::attach(|py| {
            let b = builder(py);
            b.call_method1("labels", (vec!["a"],)).unwrap();
            let first = build(&b);
            assert_eq!(build(&b), first);
            b.call_method1("labels", (vec!["b"],)).unwrap();
            let later = build(&b);
            assert_eq!(json(&first)["verdict"]["labels"], serde_json::json!(["a"]));
            assert_eq!(
                json(&later)["verdict"]["labels"],
                serde_json::json!(["a", "b"])
            );
        });
    }

    #[test]
    fn section_keeps_views_and_nested_children() {
        Python::initialize();
        Python::attach(|py| {
            let b = builder(py);
            let view = PyReportView {
                inner: ReportView {
                    id: "network".to_owned(),
                    title: "Network".to_owned(),
                    icon: Some("globe".to_owned()),
                },
            };
            b.call_method1("view", (view,)).unwrap();
            let mut dns = section("dns-queries", Vec::new());
            dns.collapsed = true;
            let child = PySection {
                inner: section("dns-a", vec![dns]),
            };
            let blocks = vec![PyBlock {
                inner: Block::Markdown {
                    text: "dns".to_owned(),
                },
            }];
            let kwargs = PyDict::new(py);
            kwargs.set_item("source", "pcap").unwrap();
            kwargs.set_item("view", "network").unwrap();
            kwargs.set_item("topic", "network").unwrap();
            kwargs.set_item("children", vec![child]).unwrap();
            b.call_method("section", ("dns", "dns", blocks), Some(&kwargs))
                .unwrap();

            let report = json(&build(&b));
            assert_eq!(
                report["views"],
                serde_json::json!([{"id": "network", "title": "Network", "icon": "globe"}])
            );
            let top = &report["sections"][0];
            assert_eq!(top["view"], "network");
            assert_eq!(top["topic"], "network");
            assert_eq!(top["source"], "pcap");
            let child = &top["children"][0];
            assert_eq!(child["id"], "dns-a");
            assert_eq!(child["blocks"][0]["text"], "dns-a");
            assert_eq!(
                child["children"],
                serde_json::json!([{
                    "id": "dns-queries",
                    "title": "dns-queries",
                    "blocks": [{"type": "markdown", "text": "dns-queries"}],
                    "collapsed": true,
                }])
            );
        });
    }
}
