//! The search query language: parsing and typing.

mod ast;
mod lexer;
mod parser;
mod typed;

#[cfg(test)]
mod tests;

use std::fmt;

pub use ast::{Predicate, Query};
pub use parser::parse;
pub use typed::{Operator, TypedPredicate, TypedQuery, type_query};

/// A query string that does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError {
    /// What is wrong.
    pub message: String,
    /// Byte offset of the problem in the query string.
    pub position: usize,
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at position {}", self.message, self.position)
    }
}

impl std::error::Error for QueryError {}
