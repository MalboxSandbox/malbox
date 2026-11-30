//! Small constructors that keep the section builders readable.

use malbox::prelude::*;
use serde_json::{Map, Value};

/// A text column.
pub(crate) fn col(key: &str, label: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: "string".into(),
    }
}

/// A right-aligned numeric column.
pub(crate) fn num(key: &str, label: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: "number".into(),
    }
}

/// How a table lets the reader find rows.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Find {
    /// A fixed table: no sorting, no search box.
    Fixed,
    /// Sortable by clicking a column header.
    Sort,
    /// Sortable, with a search box above it.
    SortSearch,
}

/// A table whose rows are given as cells in column order.
pub(crate) fn table(columns: Vec<Column>, rows: Vec<Vec<Value>>, find: Find) -> Block {
    let rows = rows
        .into_iter()
        .map(|cells| {
            let row: Map<String, Value> =
                columns.iter().map(|c| c.key.clone()).zip(cells).collect();
            Value::Object(row)
        })
        .collect();
    Block::Table {
        columns,
        rows,
        sortable: !matches!(find, Find::Fixed),
        searchable: matches!(find, Find::SortSearch),
    }
}

/// A label/value pair in plain text.
pub(crate) fn kv(key: &str, value: &str) -> KvPair {
    KvPair {
        key: key.into(),
        value: value.into(),
        mono: false,
    }
}

/// A label/value pair in a monospace font, for hashes, addresses and paths.
pub(crate) fn kv_mono(key: &str, value: &str) -> KvPair {
    KvPair {
        key: key.into(),
        value: value.into(),
        mono: true,
    }
}
