//! Styled terminal output: brand colors, status words, messages and prompts.
//!
//! Data goes to stdout; hints, totals and notes go to stderr, so piping a
//! command passes on its data only.

use crate::error::{CliError, Result};
use chrono::Local;
use console::{Style, Term};
use std::io::IsTerminal;

/// Left margin of everything the CLI prints.
pub(crate) const INDENT: &str = "  ";

/// Malbox color palette used for all styled CLI output.
#[derive(Debug)]
pub(crate) struct Brand;

impl Brand {
    /// Highlight color for headers, prompts, and active items.
    pub(crate) fn accent() -> Style {
        Style::new().color256(63)
    }

    /// Color for successful outcomes.
    pub(crate) fn success() -> Style {
        Style::new().color256(77)
    }

    /// Color for errors and failures.
    pub(crate) fn error() -> Style {
        Style::new().color256(196)
    }

    /// Color for pending states and warnings.
    pub(crate) fn warning() -> Style {
        Style::new().color256(220)
    }

    /// Muted color for secondary information.
    pub(crate) fn dim() -> Style {
        Style::new().color256(245)
    }
}

/// What a state means for the reader; picks its symbol and color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// Finished as intended, or usable.
    Good,
    /// Failed or broken.
    Bad,
    /// Something is happening.
    Active,
    /// Not started yet.
    Waiting,
    /// Over without a result, or unknown.
    Muted,
}

impl Tone {
    /// Tone of a task, artifact, machine, image or operation state.
    pub(crate) fn of(state: &str) -> Self {
        match state.to_ascii_lowercase().as_str() {
            "completed" | "success" | "succeeded" | "done" | "cached" | "ready" | "available"
            | "active" | "found" => Self::Good,
            "failed" | "error" | "degraded" | "missing" => Self::Bad,
            "running" | "provisioning" | "assigned" | "creating" | "reverting" | "deleting"
            | "reindexing" => Self::Active,
            "pending" | "queued" | "blocked" | "waiting" => Self::Waiting,
            _ => Self::Muted,
        }
    }

    /// The symbol shown before the state.
    pub(crate) fn symbol(self) -> &'static str {
        match self {
            Self::Good => "\u{2713}",
            Self::Bad => "\u{2717}",
            Self::Active => "\u{25cf}",
            Self::Waiting => "\u{b7}",
            Self::Muted => "\u{2013}",
        }
    }

    /// The color the state is printed in.
    pub(crate) fn style(self) -> Style {
        match self {
            Self::Good => Brand::success(),
            Self::Bad => Brand::error(),
            Self::Active => Brand::accent(),
            Self::Waiting => Brand::warning(),
            Self::Muted => Brand::dim(),
        }
    }

    /// `text` with this tone's symbol and color.
    pub(crate) fn label(self, text: impl std::fmt::Display) -> String {
        self.style()
            .apply_to(format!("{} {text}", self.symbol()))
            .to_string()
    }
}

/// `state` with the symbol and color of its [`Tone`].
pub(crate) fn status(state: &str) -> String {
    Tone::of(state).label(state)
}

/// A job state in words: `ready` jobs wait for a free slot.
pub(crate) fn job_state(state: &str) -> &str {
    match state {
        "ready" => "queued",
        other => other,
    }
}

/// A verdict with its score, colored by severity; `-` without one.
pub(crate) fn verdict(classification: Option<&str>, score: Option<i64>) -> String {
    let Some(classification) = classification else {
        return Brand::dim().apply_to("-").to_string();
    };
    let style = match classification {
        "malicious" => Brand::error().bold(),
        "suspicious" => Brand::warning(),
        "clean" => Brand::success(),
        _ => Brand::dim(),
    };
    let text = match score {
        Some(score) => format!("{classification} {score}"),
        None => classification.to_owned(),
    };
    style.apply_to(text).to_string()
}

/// Shortens `s` to `max_width` visible columns, ending in `…`. ANSI styling is kept.
pub(crate) fn truncate(s: &str, max_width: usize) -> std::borrow::Cow<'_, str> {
    console::truncate_str(s, max_width, "\u{2026}")
}

/// Prints a section title to stdout, after an empty line.
pub(crate) fn section_header(title: &str) {
    println!("\n{INDENT}{}", Brand::accent().bold().apply_to(title));
}

/// Prints a section title to stderr, between empty lines.
///
/// Falls back to a timestamped plain line when stderr is not a terminal.
pub(crate) fn section_divider(title: &str) {
    if Term::stderr().is_term() {
        let title = Brand::accent().bold().for_stderr().apply_to(title);
        eprintln!("\n{INDENT}{title}\n");
    } else {
        eprintln!("[{}] {title}", timestamp_hms());
    }
}

/// Current local time as `HH:MM:SS`.
pub(crate) fn timestamp_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

/// Prints a check-marked success message to stdout.
pub(crate) fn success(msg: impl std::fmt::Display) {
    println!("{INDENT}{} {msg}", Brand::success().apply_to("\u{2713}"));
}

/// Prints a dimmed remark to stderr.
pub(crate) fn note(msg: impl std::fmt::Display) {
    eprintln!("{}", note_line(msg));
}

/// The line [`note`] prints.
pub(crate) fn note_line(msg: impl std::fmt::Display) -> String {
    let msg = Brand::dim().for_stderr().apply_to(msg.to_string());
    format!("{INDENT}{msg}")
}

/// Prints a warning to stderr.
pub(crate) fn warn(msg: impl std::fmt::Display) {
    eprintln!("{}", warn_line(msg));
}

/// The line [`warn`] prints.
pub(crate) fn warn_line(msg: impl std::fmt::Display) -> String {
    let mark = Brand::warning().for_stderr().apply_to("!");
    format!("{INDENT}{mark} {msg}")
}

/// Prints a next step to stderr.
pub(crate) fn hint(msg: impl std::fmt::Display) {
    eprintln!("{}", hint_line(msg));
}

/// The line [`hint`] prints.
pub(crate) fn hint_line(msg: impl std::fmt::Display) -> String {
    let arrow = Brand::accent().for_stderr().apply_to("\u{2192}");
    format!("{INDENT}{arrow} {msg}")
}

/// Prints an error to stderr, continuation lines indented, and its hints.
pub(crate) fn error(message: &str, hints: &[&str]) {
    let mark = Brand::error().for_stderr().apply_to("\u{2717}");
    let message = message.trim_end().replace('\n', "\n    ");
    eprintln!("{INDENT}{mark} {message}");
    for text in hints {
        hint(text);
    }
}

/// Prints a "nothing to show" remark followed by a next step, both to stderr.
pub(crate) fn empty_with_hint(msg: impl std::fmt::Display, next: impl std::fmt::Display) {
    note(msg);
    hint(next);
}

/// Dialoguer theme in the malbox palette, rendered on stderr.
pub(crate) fn malbox_theme() -> dialoguer::theme::ColorfulTheme {
    dialoguer::theme::ColorfulTheme {
        defaults_style: Style::new().for_stderr().color256(245),
        prompt_style: Style::new().for_stderr().bold(),
        prompt_prefix: console::style("  \u{203a}".to_string())
            .for_stderr()
            .color256(63),
        prompt_suffix: console::style("\u{2500}".to_string())
            .for_stderr()
            .color256(240),
        success_prefix: console::style("  \u{203a}".to_string())
            .for_stderr()
            .color256(245),
        success_suffix: console::style("\u{2500}".to_string())
            .for_stderr()
            .color256(240),
        error_prefix: console::style("  \u{2718}".to_string())
            .for_stderr()
            .color256(196),
        error_style: Style::new().for_stderr().color256(196),
        hint_style: Style::new().for_stderr().color256(245),
        values_style: Style::new().for_stderr().color256(63),
        active_item_style: Style::new().for_stderr().color256(63),
        inactive_item_style: Style::new().for_stderr().color256(245),
        active_item_prefix: console::style("    \u{276f}".to_string())
            .for_stderr()
            .color256(63),
        inactive_item_prefix: console::style("     ".to_string()).for_stderr(),
        checked_item_prefix: console::style("    \u{25cf}".to_string())
            .for_stderr()
            .color256(63),
        unchecked_item_prefix: console::style("    \u{25cb}".to_string())
            .for_stderr()
            .color256(240),
        picked_item_prefix: console::style("    \u{276f}".to_string())
            .for_stderr()
            .color256(63),
        unpicked_item_prefix: console::style("     ".to_string()).for_stderr(),
        fuzzy_cursor_style: Style::new().for_stderr().color256(231).on_color256(63),
        fuzzy_match_highlight_style: Style::new().for_stderr().bold().color256(63),
    }
}

/// Shows a fuzzy-searchable selection list and returns the chosen index.
///
/// Returns `None` when there is no terminal to ask on or nothing to choose from.
///
/// # Errors
///
/// Returns [`CliError::Declined`] when the user leaves the list.
pub(crate) fn fuzzy_select(prompt: &str, items: &[String]) -> Result<Option<usize>> {
    if items.is_empty() || !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Ok(None);
    }
    dialoguer::FuzzySelect::with_theme(&malbox_theme())
        .with_prompt(prompt)
        .items(items)
        .default(0)
        .interact_opt()?
        .map(Some)
        .ok_or(CliError::Declined)
}

#[cfg(test)]
mod tests {
    use super::truncate;

    #[test]
    fn truncate_counts_columns_and_keeps_styling() {
        assert_eq!(truncate("short", 60), "short");
        assert_eq!(
            truncate(&"\u{e9}".repeat(70), 60),
            format!("{}\u{2026}", "\u{e9}".repeat(59))
        );
        let wide = "\u{6f22}".repeat(50);
        assert!(console::measure_text_width(&truncate(&wide, 60)) <= 60);
        let styled = format!("\u{1b}[31m{}\u{1b}[0m", "x".repeat(80));
        let out = truncate(&styled, 20);
        assert!(
            out.starts_with("\u{1b}[31m") && out.contains("\u{1b}[0m"),
            "{out:?}"
        );
        assert_eq!(console::measure_text_width(&out), 20, "{out:?}");
    }
}
