//! Finished text that is either printed or scrolled through in a view.

use crate::output::format::{self, Brand, INDENT};
use crate::output::table::{Detail, Table};
use std::fmt::Display;

#[derive(Debug)]
enum Line {
    /// Goes to stdout.
    Data(String),
    /// A remark about the data; goes to stderr.
    Aside(String),
    /// A command to run next; goes to stderr and is left out of views, which
    /// have keys for it.
    Hint(String),
}

/// Lines in the order they are shown.
#[derive(Debug, Default)]
pub(crate) struct Page {
    lines: Vec<Line>,
}

impl Page {
    /// Creates an empty page.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Appends `text`, which carries its own margin and may span lines.
    pub(crate) fn line(&mut self, text: impl AsRef<str>) {
        let lines = text.as_ref().split('\n');
        self.lines
            .extend(lines.map(|line| Line::Data(line.to_owned())));
    }

    /// Appends an empty line.
    pub(crate) fn blank(&mut self) {
        self.lines.push(Line::Data(String::new()));
    }

    /// Appends a section title after an empty line.
    pub(crate) fn section(&mut self, title: &str) {
        self.blank();
        self.line(format!(
            "{INDENT}{}",
            Brand::accent().bold().apply_to(title)
        ));
    }

    /// Appends a table fitting the terminal.
    pub(crate) fn table(&mut self, table: &Table) {
        self.lines
            .extend(table.terminal_lines().into_iter().map(Line::Data));
    }

    /// Appends a label list.
    pub(crate) fn detail(&mut self, detail: &Detail) {
        for line in detail.lines() {
            self.line(line);
        }
    }

    /// Appends a dimmed remark.
    pub(crate) fn note(&mut self, msg: impl Display) {
        self.lines.push(Line::Aside(format::note_line(msg)));
    }

    /// Appends a warning.
    pub(crate) fn warn(&mut self, msg: impl Display) {
        self.lines.push(Line::Aside(format::warn_line(msg)));
    }

    /// Appends a next step.
    pub(crate) fn hint(&mut self, msg: impl Display) {
        self.lines.push(Line::Hint(format::hint_line(msg)));
    }

    /// Prints data to stdout and the rest to stderr.
    pub(crate) fn print(&self) {
        for line in &self.lines {
            match line {
                Line::Data(line) => println!("{line}"),
                Line::Aside(line) | Line::Hint(line) => eprintln!("{line}"),
            }
        }
    }

    /// The lines a view shows.
    #[cfg(test)]
    pub(crate) fn into_lines(self) -> Vec<String> {
        self.lines
            .into_iter()
            .filter_map(|line| match line {
                Line::Data(line) | Line::Aside(line) => Some(line),
                Line::Hint(_) => None,
            })
            .collect()
    }
}
