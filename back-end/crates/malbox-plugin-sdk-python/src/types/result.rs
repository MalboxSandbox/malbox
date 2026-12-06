use malbox_plugin_sdk::report::{
    ArtifactRef, Classification, Confidence, Indicator, IntoPluginResult, Report, ReportBuilder,
    ReportSource, ReportView, Section, SectionBuilder, Ttp,
};
use malbox_plugin_sdk::result::PluginResult;
use pyo3::prelude::*;
use std::path::PathBuf;

use super::report::{
    PyArtifactRef, PyBlock, PyClassification, PyConfidence, PyIndicator, PyReportSource,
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
    plugin_id: String,
    plugin_version: String,
    display_name: Option<String>,
    summary: Option<String>,
    verdict: Option<(PyClassification, Option<u8>, Option<PyConfidence>)>,
    labels: Vec<String>,
    indicators: Vec<Indicator>,
    ttps: Vec<Ttp>,
    artifacts: Vec<ArtifactRef>,
    sources: Vec<ReportSource>,
    views: Vec<ReportView>,
    sections: Vec<Section>,
    raw: Option<serde_json::Value>,
}

#[pymethods]
impl PyReportBuilder {
    #[new]
    fn new(plugin_id: String, plugin_version: String) -> Self {
        Self {
            plugin_id,
            plugin_version,
            display_name: None,
            summary: None,
            verdict: None,
            labels: Vec::new(),
            indicators: Vec::new(),
            ttps: Vec::new(),
            artifacts: Vec::new(),
            sources: Vec::new(),
            views: Vec::new(),
            sections: Vec::new(),
            raw: None,
        }
    }

    fn display_name(mut slf: PyRefMut<'_, Self>, name: String) -> PyRefMut<'_, Self> {
        slf.display_name = Some(name);
        slf
    }

    fn summary(mut slf: PyRefMut<'_, Self>, summary: String) -> PyRefMut<'_, Self> {
        slf.summary = Some(summary);
        slf
    }

    #[pyo3(signature = (classification, score=None, confidence=None))]
    fn verdict(
        mut slf: PyRefMut<'_, Self>,
        classification: PyClassification,
        score: Option<u8>,
        confidence: Option<PyConfidence>,
    ) -> PyRefMut<'_, Self> {
        slf.verdict = Some((classification, score, confidence));
        slf
    }

    fn labels(mut slf: PyRefMut<'_, Self>, labels: Vec<String>) -> PyRefMut<'_, Self> {
        slf.labels = labels;
        slf
    }

    fn indicator(mut slf: PyRefMut<'_, Self>, indicator: PyIndicator) -> PyRefMut<'_, Self> {
        slf.indicators.push(indicator.inner);
        slf
    }

    fn ttp(mut slf: PyRefMut<'_, Self>, ttp: PyTtp) -> PyRefMut<'_, Self> {
        slf.ttps.push(ttp.inner);
        slf
    }

    fn artifact(mut slf: PyRefMut<'_, Self>, artifact: PyArtifactRef) -> PyRefMut<'_, Self> {
        slf.artifacts.push(artifact.inner);
        slf
    }

    fn source(mut slf: PyRefMut<'_, Self>, source: PyReportSource) -> PyRefMut<'_, Self> {
        slf.sources.push(source.inner);
        slf
    }

    fn view(mut slf: PyRefMut<'_, Self>, view: PyReportView) -> PyRefMut<'_, Self> {
        slf.views.push(view.inner);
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
        slf.sections.push(Section {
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
        let json_val: serde_json::Value = Python::attach(|py| {
            let json_str = py
                .import("json")?
                .call_method1("dumps", (value,))?
                .extract::<String>()?;
            serde_json::from_str(&json_str)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
        })?;
        slf.raw = Some(json_val);
        Ok(slf)
    }

    fn build(&self) -> PyResult<PyPluginResult> {
        let report = self.build_report();
        let result = report
            .into_plugin_result()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyPluginResult { inner: result })
    }
}

impl PyReportBuilder {
    fn build_report(&self) -> Report {
        let mut builder = ReportBuilder::new(&self.plugin_id, &self.plugin_version);

        if let Some(ref name) = self.display_name {
            builder = builder.display_name(name);
        }
        if let Some(ref s) = self.summary {
            builder = builder.summary(s);
        }
        if let Some((classification, score, confidence)) = self.verdict {
            builder = builder.verdict(
                Classification::from(classification),
                score,
                confidence.map(Confidence::from),
            );
        }
        if !self.labels.is_empty() {
            builder = builder.labels(self.labels.clone());
        }
        for ind in &self.indicators {
            builder = builder.indicator(ind.clone());
        }
        for ttp in &self.ttps {
            builder = builder.ttp(ttp.clone());
        }
        for art in &self.artifacts {
            builder = builder.artifact(art.clone());
        }
        for source in &self.sources {
            builder = builder.source(source.clone());
        }
        for view in &self.views {
            builder = builder.view(view.clone());
        }
        for section in &self.sections {
            builder = builder.section(&section.id, &section.title, |s| fill_section(s, section));
        }
        if let Some(ref raw) = self.raw {
            builder = builder.raw(raw);
        }

        builder.build()
    }
}

/// Replay `section`'s options and body onto `s`, recursing into its
/// sub-sections.
fn fill_section(mut s: SectionBuilder, section: &Section) -> SectionBuilder {
    if let Some(source) = &section.source {
        s = s.source(source);
    }
    if let Some(view) = &section.view {
        s = s.view(view);
    }
    if let Some(topic) = &section.topic {
        s = s.topic(topic);
    }
    if section.collapsed {
        s = s.collapsed();
    }
    s = section
        .blocks
        .iter()
        .cloned()
        .fold(s, SectionBuilder::block);
    section.children.iter().fold(s, |s, child| {
        s.subsection(&child.id, &child.title, |c| fill_section(c, child))
    })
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
    use malbox_plugin_sdk::report::Block;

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
    fn build_report_replays_views_and_nested_sections() {
        let mut builder = PyReportBuilder::new("net".to_owned(), "1.0.0".to_owned());
        builder.views.push(ReportView {
            id: "network".to_owned(),
            title: "Network".to_owned(),
            icon: Some("globe".to_owned()),
        });
        let mut dns = section("dns-queries", Vec::new());
        dns.collapsed = true;
        builder.sections.push(Section {
            view: Some("network".to_owned()),
            topic: Some("network".to_owned()),
            source: Some("pcap".to_owned()),
            ..section("dns", vec![section("dns-a", vec![dns])])
        });

        let json = serde_json::to_value(builder.build_report()).expect("report serializes");

        assert_eq!(
            json["views"],
            serde_json::json!([{"id": "network", "title": "Network", "icon": "globe"}])
        );
        let top = &json["sections"][0];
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
    }
}
