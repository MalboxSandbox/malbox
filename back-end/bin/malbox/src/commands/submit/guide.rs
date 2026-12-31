//! Asking for a submission step by step.

use super::SubmitCommand;
use crate::commands::{machine, snapshot};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Brand, INDENT, malbox_theme};
use crate::output::text::{bytes, clean, plural};
use crate::types::Platform;
use dialoguer::{FuzzySelect, Input, Select};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Most files offered from the current directory.
const MAX_FILES: usize = 200;
const ARCHIVES: [&str; 8] = ["zip", "7z", "rar", "gz", "tgz", "tar", "iso", "cab"];

/// Fills in what is missing from `args`, then shows the command that does
/// the same without questions.
pub(super) async fn complete(ctx: &Context, args: &mut SubmitCommand) -> Result<()> {
    // The words that were typed, so the command shown repeats them.
    let mut words: Vec<String> = std::env::args().skip(1).collect();
    choose_sample(args, &mut words)?;
    let placed = args.platform.is_some()
        || args.machine.is_some()
        || args.snapshot.is_some()
        || args.no_detonate;
    if !placed {
        choose_machine(ctx, args, &mut words).await?;
    }
    let is_archive = args.files.first().is_some_and(|file| {
        file.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| ARCHIVES.contains(&e.to_ascii_lowercase().as_str()))
    });
    if is_archive && args.passwords.is_empty() {
        let password: String = Input::with_theme(&malbox_theme())
            .with_prompt("Archive password, empty for none")
            .allow_empty(true)
            .interact_text()?;
        if !password.is_empty() {
            words.extend(["--password".into(), password.clone()]);
            args.passwords.push(password);
        }
    }
    if !(args.watch || args.wait || args.fail_on.is_some()) {
        match choose("Ready", &["Submit and watch", "Submit", "Cancel"])? {
            0 => {
                args.watch = true;
                words.push("--watch".into());
            }
            1 => {}
            _ => return Err(CliError::Declined),
        }
    }
    eprintln!(
        "\n{INDENT}{}  malbox {}\n",
        Brand::dim().for_stderr().apply_to("Same as"),
        clean(&shell_words::join(&words))
    );
    Ok(())
}

/// The chosen item's index; leaving the list cancels.
fn choose(prompt: &str, items: &[impl ToString]) -> Result<usize> {
    Select::with_theme(&malbox_theme())
        .with_prompt(prompt)
        .items(items.iter().map(ToString::to_string))
        .default(0)
        .interact_opt()?
        .ok_or(CliError::Declined)
}

fn choose_sample(args: &mut SubmitCommand, words: &mut Vec<String>) -> Result<()> {
    let files = files();
    let mut items: Vec<String> = files
        .iter()
        .map(|(name, size)| format!("{}  {}", clean(name), bytes(*size)))
        .collect();
    items.push("Another file".into());
    items.push("A stored sample, by hash".into());
    let choice = FuzzySelect::with_theme(&malbox_theme())
        .with_prompt("Sample")
        .items(&items)
        .default(0)
        .max_length(10)
        .interact_opt()?
        .ok_or(CliError::Declined)?;
    if let Some((name, _)) = files.get(choice) {
        // A name starting with a dash would read as an option.
        let path = if name.starts_with('-') {
            format!("./{name}")
        } else {
            name.clone()
        };
        words.push(path.clone());
        args.files.push(path.into());
    } else if choice == files.len() {
        let path: String = Input::with_theme(&malbox_theme())
            .with_prompt("Path")
            .validate_with(|path: &String| {
                if expand(path).is_file() {
                    Ok(())
                } else {
                    Err("there is no such file")
                }
            })
            .interact_text()?;
        let path = expand(&path);
        words.push(path.display().to_string());
        args.files.push(path);
    } else {
        let hash: String = Input::with_theme(&malbox_theme())
            .with_prompt("MD5, SHA-1 or SHA-256")
            .validate_with(|hash: &String| {
                let hash = hash.trim();
                if matches!(hash.len(), 32 | 40 | 64) && hash.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    Ok(())
                } else {
                    Err("a hash has 32, 40 or 64 hexadecimal digits")
                }
            })
            .interact_text()?;
        let hash = hash.trim().to_owned();
        words.extend(["--hash".into(), hash.clone()]);
        args.hash = Some(hash);
    }
    Ok(())
}

/// `path` with a leading `~/` replaced, as a shell would.
fn expand(path: &str) -> PathBuf {
    let path = path.trim();
    match (path.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// Names and sizes of the files here, newest first.
fn files() -> Vec<(String, i64)> {
    let mut files: Vec<(SystemTime, String, i64)> = std::fs::read_dir(Path::new("."))
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            let info = std::fs::metadata(entry.path()).ok()?;
            let shown = info.is_file() && !name.starts_with('.');
            let size = i64::try_from(info.len()).unwrap_or(i64::MAX);
            shown.then(|| {
                (
                    info.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    name,
                    size,
                )
            })
        })
        .collect();
    files.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    files.truncate(MAX_FILES);
    files
        .into_iter()
        .map(|(_, name, size)| (name, size))
        .collect()
}

/// Where the sample may run.
enum Target {
    Profiles,
    Platform(Platform),
    Machine(String),
    Nowhere,
}

async fn choose_machine(
    ctx: &Context,
    args: &mut SubmitCommand,
    words: &mut Vec<String>,
) -> Result<()> {
    let lists = async {
        Ok((
            machine::machines(&ctx.api).await?,
            snapshot::all(ctx).await?,
        ))
    };
    let (machines, snapshots) = match lists.await {
        Ok(lists) => lists,
        // Whoever may submit need not be allowed to see the machines.
        Err(CliError::Forbidden(_)) => {
            format::note("Your account may not list machines, so detonation profiles decide.");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let mut targets = vec![(
        "Let detonation profiles decide".to_owned(),
        Target::Profiles,
    )];
    for platform in [Platform::Windows, Platform::Linux] {
        if machines.iter().any(|m| m.platform == platform.to_string()) {
            targets.push((
                format!("Any {platform} machine"),
                Target::Platform(platform),
            ));
        }
    }
    let width = machines.iter().map(|m| m.name.len()).max().unwrap_or(0);
    for m in &machines {
        let count = snapshots.iter().filter(|s| s.machine() == m.name).count();
        targets.push((
            format!(
                "{:<width$}  {}  {}  {}",
                m.name,
                m.platform,
                m.status,
                plural(count, "snapshot")
            ),
            Target::Machine(m.name.clone()),
        ));
    }
    targets.push(("No detonation, host plugins only".into(), Target::Nowhere));
    let items: Vec<&String> = targets.iter().map(|(item, _)| item).collect();
    match targets.get(choose("Run it on", &items)?).map(|(_, t)| t) {
        Some(Target::Platform(platform)) => {
            words.extend(["--platform".into(), platform.to_string()]);
            args.platform = Some(*platform);
        }
        Some(Target::Machine(name)) => {
            words.extend(["--machine".into(), name.clone()]);
            args.machine = Some(name.clone());
            let names: Vec<&str> = snapshots
                .iter()
                .filter(|s| s.machine() == *name)
                .map(|s| s.name.as_str())
                .collect();
            if names.len() > 1 {
                let mut items = vec!["Let the daemon choose"];
                items.extend(&names);
                let choice = choose("Snapshot", &items)?;
                if choice > 0 {
                    let name = names[choice - 1].to_owned();
                    words.extend(["--snapshot".into(), name.clone()]);
                    args.snapshot = Some(name);
                }
            }
        }
        Some(Target::Nowhere) => {
            words.push("--no-detonate".into());
            args.no_detonate = true;
        }
        Some(Target::Profiles) | None => {}
    }
    Ok(())
}
