//! Checks a guest launch helper against the stock detonator, on the guest
//! platform it runs on.
//!
//! ```text
//! malbox-detonator-conformance --helper <path> [--packages-dir <dir>]
//! malbox-detonator-conformance --helper self   [--packages-dir <dir>]
//! ```
//!
//! Every detonation package (stock, plus the operator's in `--packages-dir`)
//! and a few unusual launches are started by the helper and by the stock
//! detonator; the report lists every case where the helper differs. `self`
//! checks the stock helper built into this binary, which shows that the
//! harness works on this machine. Exit code 0 when nothing differs, 1
//! otherwise, 2 for a usage error.

use std::io::Write;
use std::path::PathBuf;

use malbox_detonator_conformance::{Helper, cases, host_platform, run};
use malbox_scheduler::package::PackageSet;

const USAGE: &str =
    "usage: malbox-detonator-conformance --helper <path|self> [--packages-dir <dir>]";
/// Subcommand that makes this binary the stock launch helper.
const AS_HELPER: &str = "as-helper";

fn value(args: &[String], flag: &str) -> Option<String> {
    let at = args.iter().position(|a| a == flag)?;
    args.get(at + 1).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(AS_HELPER) {
        std::process::exit(malbox_launch::cli::run(
            args.into_iter().skip(1),
            malbox_launch::platform::create,
        ));
    }
    std::process::exit(match check(&args) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "{e}");
            2
        }
    });
}

/// Run the checks; whether every case matched.
fn check(args: &[String]) -> Result<bool, Box<dyn std::error::Error>> {
    let helper = value(args, "--helper").ok_or(USAGE)?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let probe = exe.with_file_name(format!(
        "malbox-detonator-probe{}",
        std::env::consts::EXE_SUFFIX
    ));
    if !probe.is_file() {
        return Err(format!("the probe is missing: {}", probe.display()).into());
    }
    let detonator = if helper == "self" {
        Helper::new(exe, vec![AS_HELPER.to_string()])
    } else {
        Helper::new(PathBuf::from(helper), Vec::new())
    }?;
    let packages = match value(args, "--packages-dir") {
        Some(dir) => PackageSet::load(std::path::Path::new(&dir))?,
        None => PackageSet::stock(),
    };
    let cases = cases(&host_platform(), &packages)?;
    let reports = run(&probe, &cases, &detonator)?;
    let mut out = std::io::stdout().lock();
    let mut all_match = true;
    for report in &reports {
        let verdict = if report.differences.is_empty() {
            "ok  "
        } else {
            all_match = false;
            "DIFF"
        };
        let _ = writeln!(out, "{verdict} {}", report.name);
        for difference in &report.differences {
            let _ = writeln!(out, "     - {difference}");
        }
    }
    Ok(all_match)
}
