//! Example WASM plugin: the Shannon entropy of the sample, in bits per byte.
//! Needs only `[capabilities] sample = true`; it has no network access.

use malbox_wasm_sdk::report::{KvPair, ReportBuilder};
use malbox_wasm_sdk::{Failure, Job, Outcome, Plugin, sample};

/// Bytes read per host call.
const CHUNK: u32 = 4 << 20;

struct Entropy;

/// Shannon entropy of a byte histogram, in bits per byte.
fn shannon(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            p * (1.0 / p).log2()
        })
        .sum()
}

impl Plugin for Entropy {
    fn run(_job: Job) -> Result<Outcome, Failure> {
        let mut counts = [0u64; 256];
        let mut size: u64 = 0;
        loop {
            let chunk = sample::read(size, CHUNK)?;
            if chunk.is_empty() {
                break;
            }
            for &byte in &chunk {
                counts[usize::from(byte)] += 1;
            }
            size += chunk.len() as u64;
        }
        let entropy = shannon(&counts, size);
        let pair = |key: &str, value: String| KvPair {
            key: key.to_owned(),
            value,
            mono: true,
        };
        let report = ReportBuilder::new("wasm-entropy", env!("CARGO_PKG_VERSION"))
            .summary(format!("Entropy {entropy:.3} bits/byte over {size} bytes"))
            .section("entropy", "Entropy", |s| {
                s.kv([
                    pair("size", size.to_string()),
                    pair("entropy", format!("{entropy:.4}")),
                ])
            })
            .build();
        Outcome::from_report(&report)
    }
}

malbox_wasm_sdk::export_plugin!(Entropy);
