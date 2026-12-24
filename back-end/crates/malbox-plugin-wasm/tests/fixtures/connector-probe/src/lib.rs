//! A connector answering every trigger, for the host tests.

use malbox_wasm_sdk::connector::{Connector, Context, Enrichment, Hash, Outcome};
use malbox_wasm_sdk::report::{Classification, Indicator, TaskSummary};
use malbox_wasm_sdk::{Artifact, Failure};

struct Probe;

impl Connector for Probe {
    fn artifact(ctx: &Context, artifact: &Artifact) -> Result<Outcome, Failure> {
        // `{"defer": true}`: defer twice, counting runs in the state.
        let params: serde_json::Value = ctx.params()?;
        if params["defer"] == true {
            let runs = ctx.state::<u32>()?.unwrap_or(0) + 1;
            if runs < 3 {
                return Outcome::later(&runs, 1);
            }
            return Ok(ctx.report().summary(format!("done:{runs}")).build().into());
        }
        Ok(ctx
            .report()
            .summary(format!("artifact:{}", artifact.sha256))
            .build()
            .into())
    }

    fn indicator(
        _ctx: &Context,
        _artifact: &Artifact,
        indicator: &Indicator,
    ) -> Result<Option<Enrichment>, Failure> {
        if indicator.value == "unknown.example" {
            return Ok(None);
        }
        Ok(Some(
            Enrichment::new()
                .verdict(Classification::Malicious, Some(80))
                .field("value", indicator.value.clone()),
        ))
    }

    fn task(ctx: &Context, task: &TaskSummary) -> Result<Outcome, Failure> {
        // `task:{id}:{reports}:{summary of the first report}`.
        let entries = malbox_wasm_sdk::reports::index()?;
        let first_summary = match entries.first() {
            Some(entry) => malbox_wasm_sdk::reports::get(entry.id)?
                .summary
                .unwrap_or_default(),
            None => String::new(),
        };
        Ok(ctx
            .report()
            .summary(format!(
                "task:{}:{}:{}",
                task.task_id,
                entries.len(),
                first_summary
            ))
            .verdict(Classification::Malicious, Some(100), None)
            .build()
            .into())
    }

    fn fetch(_ctx: &Context, hash: &Hash) -> Result<Option<Vec<u8>>, Failure> {
        Ok((!hash.hex.starts_with("00")).then(|| b"sample-bytes".to_vec()))
    }
}

// A path, to keep `export_connector!` accepting one.
malbox_wasm_sdk::export_connector!(crate::Probe);
