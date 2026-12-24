//! Serves a final-stage job's report requests over the IPC session channel.

use std::pin::Pin;
use std::sync::Arc;

use malbox_plugin_core::report::{ReportError, ReportReader};
use malbox_plugin_transport::session::{SessionRequest, SessionResponse};

use crate::discovery::types::PluginId;
use crate::manager::handle::SessionHandler;

/// Answers the report requests of a host plugin outside any detonation.
pub(crate) struct ReportSession(pub(crate) Arc<dyn ReportReader>);

impl SessionHandler for ReportSession {
    fn handle(
        &self,
        _plugin: PluginId,
        request: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send>> {
        let reader = Arc::clone(&self.0);
        Box::pin(async move {
            let response = answer(reader.as_ref(), &request).await;
            serde_json::to_vec(&response).expect("a session response always serializes")
        })
    }
}

async fn answer(reader: &dyn ReportReader, request: &[u8]) -> SessionResponse {
    let request = match serde_json::from_slice::<SessionRequest>(request) {
        Ok(request) => request,
        Err(e) => return refusal("invalid", format!("undecodable request: {e}")),
    };
    match request {
        SessionRequest::ReportIndex => match reader.index().await {
            Ok(entries) => SessionResponse::ReportIndex { entries },
            Err(e) => failure(&e),
        },
        SessionRequest::Report { id } => match reader.report(id).await {
            Ok(report) => SessionResponse::Report { report },
            Err(e) => failure(&e),
        },
        _ => refusal(
            "unsupported",
            "only report requests are served outside a detonation".to_owned(),
        ),
    }
}

fn failure(e: &ReportError) -> SessionResponse {
    let code = match e {
        ReportError::NotFound(_) => "invalid",
        _ => "failed",
    };
    refusal(code, e.to_string())
}

fn refusal(code: &str, message: String) -> SessionResponse {
    SessionResponse::Err {
        code: code.to_owned(),
        message,
    }
}
