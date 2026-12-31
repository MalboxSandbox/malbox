//! A plugin built against the world of plugin API 3.0, for the host's
//! compatibility test. It fails with the host's reason when it asks for a
//! secret that is not set, and with a message of its own when the parameters
//! contain `own`.

wit_bindgen::generate!({ path: "wit", world: "plugin" });

use malbox::plugin::host::{self, Header, HttpError, Request};

struct Legacy;

impl Guest for Legacy {
    fn run(job: Job) -> Result<Outcome, Failure> {
        if job.params.contains("own") {
            return Err(Failure::Failed("legacy failed".into()));
        }
        let request = Request {
            method: "GET".into(),
            url: "https://api.example/".into(),
            headers: vec![Header {
                name: "X-Key".into(),
                value: "{secret.unset}".into(),
            }],
            body: None,
        };
        match host::http(&request) {
            Err(HttpError::Denied(reason)) => Err(Failure::Failed(reason)),
            _ => Ok(Outcome::Nothing),
        }
    }
}

export!(Legacy);
