//! A WASM plugin for the host's integration tests. `run` does what
//! `params.mode` names; see `crates/malbox-plugin-wasm/tests/run.rs`.

use malbox_wasm_sdk::artifact::{self, Disposition, Relation};
use malbox_wasm_sdk::http::Request;
use malbox_wasm_sdk::report::ReportBuilder;
use malbox_wasm_sdk::{Failure, FailureCode, Job, Outcome, Plugin, kv, sample};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Params {
    mode: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Step {
    n: u32,
}

struct Probe;

/// A report whose summary is `summary`.
fn report(summary: &str) -> Result<Outcome, Failure> {
    Outcome::from_report(&ReportBuilder::new("probe", "0.1.0").summary(summary).build())
}

impl Plugin for Probe {
    fn run(job: Job) -> Result<Outcome, Failure> {
        let params: Params = job.params()?;
        match params.mode.as_str() {
            "report" => report(if cfg!(feature = "v2") { "ok-v2" } else { "ok" }),
            "nothing" => Ok(Outcome::Nothing),
            "defer" => {
                let previous = job.state::<Step>()?.map_or(0, |s| s.n);
                if previous == 2 {
                    report("done")
                } else {
                    Outcome::later(&Step { n: previous + 1 }, 1)
                }
            }
            "transient" => Err(Failure::retry(5, "probe asked to wait")),
            "fail" => Err(Failure::Failed("probe failed".into())),
            "fail-coded" => Err(Failure::failed(FailureCode::ToolFailed, "probe tool failed")),
            // A coded failure the plugin recovers from, then another one.
            "fail-after-recovery" => {
                let _ = Failure::failed(FailureCode::Unavailable, "mirror is down");
                Err(Failure::Failed("probe failed".into()))
            }
            "http-fail" => {
                Request::get(&params.url).header("X-Key", "{secret.unset}").send()?;
                Ok(Outcome::Nothing)
            }
            "loop" => {
                let mut n: u64 = 0;
                loop {
                    n = std::hint::black_box(n.wrapping_add(1));
                }
            }
            "alloc" => {
                let mut held: Vec<Vec<u8>> = Vec::new();
                loop {
                    held.push(vec![1; 1 << 20]);
                    std::hint::black_box(&held);
                }
            }
            "sample" => match sample::read_all() {
                Ok(data) => report(&format!("len={}", data.len())),
                Err(Failure::Failed(e)) => report(&e),
                Err(e) => Err(e),
            },
            "emit" => {
                artifact::emit("child.bin", b"hello", Relation::Extracted, Disposition::Analyze)?;
                Ok(Outcome::Nothing)
            }
            "drop" => {
                artifact::drop_current();
                Ok(Outcome::Nothing)
            }
            "http" => match Request::get(&params.url).header("X-Key", "{secret.key}").send() {
                Ok(response) => report(&format!(
                    "status={} body={}",
                    response.status(),
                    response.text()
                )),
                Err(Failure::Failed(reason)) => report(&reason),
                Err(e) => Err(e),
            },
            "kv" => {
                if let Some(value) = &params.value {
                    kv::put("k", value.as_bytes(), None)?;
                }
                let got = kv::get("k")?.map(|v| String::from_utf8_lossy(&v).into_owned());
                report(&got.unwrap_or_else(|| "<none>".into()))
            }
            "tcp" => match std::net::TcpStream::connect("1.1.1.1:443") {
                Ok(_) => report("connected"),
                Err(e) => report(&e.to_string()),
            },
            "fs" => match std::fs::read_to_string("/etc/passwd") {
                Ok(_) => report("read"),
                Err(e) => report(&e.to_string()),
            },
            "env" => report(&std::env::vars().count().to_string()),
            other => Err(Failure::Failed(format!("unknown mode {other}"))),
        }
    }
}

malbox_wasm_sdk::export_plugin!(Probe);
