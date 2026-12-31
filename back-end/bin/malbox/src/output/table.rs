//! Column-aligned tables and label lists.

use crate::output::format::{Brand, INDENT, truncate};
use console::Term;

/// Spaces between two columns.
const GAP: usize = 2;
/// Narrowest a column gets when a table is squeezed into the terminal.
const MIN_COLUMN: usize = 8;

/// Table printed to stdout, squeezed to fit a terminal and printed in full
/// when piped.
#[derive(Debug)]
pub(crate) struct Table {
    headers: Vec<&'static str>,
    rows: Vec<Vec<String>>,
    /// Columns never shortened (e.g. IDs users copy).
    pinned: Vec<usize>,
}

impl Table {
    /// Creates an empty table with the given column headers.
    pub(crate) fn new(headers: &[&'static str]) -> Self {
        Self {
            headers: headers.to_vec(),
            rows: Vec::new(),
            pinned: Vec::new(),
        }
    }

    /// Never shorten column `col`.
    pub(crate) fn pin(&mut self, col: usize) {
        self.pinned.push(col);
    }

    /// Appends a row with one cell per header.
    pub(crate) fn row(&mut self, cells: impl IntoIterator<Item = String>) {
        self.rows.push(
            cells
                .into_iter()
                .map(|cell| {
                    if cell.contains(['\n', '\t']) {
                        cell.replace(['\n', '\t'], " ")
                    } else {
                        cell
                    }
                })
                .collect(),
        );
        debug_assert_eq!(
            self.rows.last().map(Vec::len),
            Some(self.headers.len()),
            "one cell per header"
        );
    }

    /// Prints the header and all rows; nothing without rows.
    pub(crate) fn print(&self) {
        for line in self.terminal_lines() {
            println!("{line}");
        }
    }

    /// The header and all rows, fitting stdout when it is a terminal.
    pub(crate) fn terminal_lines(&self) -> Vec<String> {
        let stdout = Term::stdout();
        // One column less than there are, the width views draw in.
        let width = usize::from(stdout.size().1).saturating_sub(1);
        self.lines(stdout.is_term().then_some(width))
    }

    /// The header and all rows, at most `width` columns wide when given.
    pub(crate) fn lines(&self, width: Option<usize>) -> Vec<String> {
        if self.rows.is_empty() {
            return Vec::new();
        }
        let mut widths: Vec<usize> = self
            .headers
            .iter()
            .enumerate()
            .map(|(col, header)| {
                self.rows
                    .iter()
                    .filter_map(|row| row.get(col))
                    .map(|cell| console::measure_text_width(cell))
                    .max()
                    .unwrap_or(0)
                    .max(header.len())
            })
            .collect();
        if let Some(width) = width {
            let gaps = GAP * widths.len().saturating_sub(1) + INDENT.len();
            squeeze(&mut widths, width.saturating_sub(gaps), &self.pinned);
        }

        let line = |cells: &mut dyn Iterator<Item = &str>| {
            let mut line = String::from(INDENT);
            for (cell, &width) in cells.zip(&widths) {
                let cell = truncate(cell, width);
                let pad = width.saturating_sub(console::measure_text_width(&cell)) + GAP;
                line.push_str(&cell);
                line.extend(std::iter::repeat_n(' ', pad));
            }
            line.truncate(line.trim_end().len());
            line
        };
        let header = line(&mut self.headers.iter().copied());
        std::iter::once(Brand::dim().apply_to(header).to_string())
            .chain(
                self.rows
                    .iter()
                    .map(|row| line(&mut row.iter().map(String::as_str))),
            )
            .collect()
    }
}

/// Shortens the widest unpinned columns until the sum fits `budget` or every
/// one reached [`MIN_COLUMN`].
fn squeeze(widths: &mut [usize], budget: usize, pinned: &[usize]) {
    let mut excess = widths.iter().sum::<usize>().saturating_sub(budget);
    while excess > 0 {
        let widest = (0..widths.len())
            .filter(|col| !pinned.contains(col) && widths[*col] > MIN_COLUMN)
            .max_by_key(|&col| widths[col]);
        let Some(col) = widest else { return };
        widths[col] -= 1;
        excess -= 1;
    }
}

/// Aligned `label  value` list printed to stdout.
#[derive(Debug, Default)]
pub(crate) struct Detail {
    fields: Vec<(String, String)>,
}

impl Detail {
    /// Creates an empty detail list.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Appends a labeled value.
    pub(crate) fn field(&mut self, label: &str, value: impl std::fmt::Display) -> &mut Self {
        self.fields.push((label.to_string(), value.to_string()));
        self
    }

    /// Appends a labeled value only when `value` is `Some`.
    pub(crate) fn field_opt(
        &mut self,
        label: &str,
        value: Option<impl std::fmt::Display>,
    ) -> &mut Self {
        if let Some(value) = value {
            self.field(label, value);
        }
        self
    }

    /// Appends `items` joined by commas, unless there are none.
    pub(crate) fn field_list(&mut self, label: &str, items: &[String]) -> &mut Self {
        if !items.is_empty() {
            self.field(label, items.join(", "));
        }
        self
    }

    /// Prints all fields with values aligned; continuation lines are indented.
    pub(crate) fn print(&self) {
        for field in self.lines() {
            println!("{field}");
        }
    }

    /// The printed text of each field.
    pub(crate) fn lines(&self) -> impl Iterator<Item = String> {
        let width = self
            .fields
            .iter()
            .map(|(label, _)| console::measure_text_width(label))
            .max()
            .unwrap_or(0);
        let continuation = format!("\n{INDENT}{}", " ".repeat(width + GAP));
        self.fields.iter().map(move |(label, value)| {
            format!(
                "{INDENT}{}  {}",
                Brand::dim().apply_to(format!("{label:<width$}")),
                value.replace('\n', &continuation)
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Table {
        let mut table = Table::new(&["ID", "NAME", "NOTE"]);
        table.pin(0);
        table.row(["0123456789abcdef".into(), "a".into(), "word ".repeat(20)]);
        table.row(["1".into(), "two\nlines".into(), "short".into()]);
        table
    }

    #[test]
    fn terminals_get_fitting_lines_with_pinned_columns_whole() {
        for line in &table().lines(Some(50)) {
            assert!(console::measure_text_width(line) <= 50, "{line:?}");
        }
        assert!(table().lines(Some(50))[1].contains("0123456789abcdef"));
    }

    #[test]
    fn pipes_get_everything_on_one_line_per_row() {
        let lines = table().lines(None);
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains(&"word ".repeat(19)), "{}", lines[1]);
        assert!(lines[2].contains("two lines"), "{}", lines[2]);
    }
}
