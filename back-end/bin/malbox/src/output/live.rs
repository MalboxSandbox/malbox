//! A block of lines on stderr redrawn in place.

use crate::output::format::truncate;
use console::Term;
use std::fmt::Write as _;

/// Lines at the bottom of the terminal that [`Live::draw`] replaces.
///
/// The last drawing stays in the scrollback.
#[derive(Debug)]
pub(crate) struct Live {
    term: Term,
    drawn: usize,
}

impl Live {
    /// `None` when stderr is not a terminal.
    pub(crate) fn new() -> Option<Self> {
        let term = Term::buffered_stderr();
        term.is_term().then_some(Self { term, drawn: 0 })
    }

    /// Replaces the previous lines with `lines`.
    ///
    /// Lines are cut to the terminal's width, and the block to its height:
    /// scrolled-off lines could not be replaced anymore.
    pub(crate) fn draw(&mut self, lines: &[String]) -> std::io::Result<()> {
        let (rows, columns) = self.term.size();
        let room = usize::from(rows).saturating_sub(2).max(1);
        let mut frame = String::new();
        if self.drawn > 0 {
            let _ = write!(frame, "\r\u{1b}[{}A", self.drawn);
        }
        let hidden = lines.len().saturating_sub(room);
        let shown = if hidden == 0 { lines.len() } else { room - 1 };
        for line in &lines[..shown] {
            let line = truncate(line, usize::from(columns).saturating_sub(1));
            let _ = writeln!(frame, "\u{1b}[2K{line}");
        }
        if hidden > 0 {
            let _ = writeln!(frame, "\u{1b}[2K  \u{2026} {} more lines", hidden + 1);
        }
        // Clears what a longer previous drawing left below.
        frame.push_str("\u{1b}[J");
        self.term.write_str(&frame)?;
        self.drawn = shown + usize::from(hidden > 0);
        self.term.flush()
    }

    /// Prints all of `lines` over the block, for the final state.
    pub(crate) fn finish(mut self, lines: &[String]) -> std::io::Result<()> {
        let mut frame = String::new();
        if self.drawn > 0 {
            let _ = write!(frame, "\r\u{1b}[{}A\u{1b}[J", self.drawn);
        }
        for line in lines {
            frame.push_str(line);
            frame.push('\n');
        }
        self.drawn = 0;
        self.term.write_str(&frame)?;
        self.term.flush()
    }
}
