//! Recursive-descent parser over [`lexer`](super::lexer) tokens.

use std::ops::Bound;

use super::QueryError;
use super::ast::{Predicate, Query};
use super::lexer::{CmpOp, Tok, Token, lex};

/// Maximum query length in bytes.
pub(crate) const MAX_QUERY_BYTES: usize = 4096;
/// Maximum number of leaf predicates.
pub(crate) const MAX_LEAVES: usize = 256;
/// Maximum nesting depth (parentheses and negations).
pub(crate) const MAX_DEPTH: usize = 32;

struct Parser {
    tokens: Vec<Token>,
    i: usize,
    end: usize,
    leaves: usize,
}

fn err(message: impl Into<String>, position: usize) -> QueryError {
    QueryError {
        message: message.into(),
        position,
    }
}

fn describe(tok: &Tok) -> String {
    match tok {
        Tok::LParen => "`(`".into(),
        Tok::RParen => "`)`".into(),
        Tok::Colon => "`:`".into(),
        Tok::And => "`AND`".into(),
        Tok::Or => "`OR`".into(),
        Tok::Not => "`NOT`".into(),
        Tok::Minus => "`-`".into(),
        Tok::Cmp(_) => "comparison".into(),
        Tok::Term(t) => format!("`{}`", t.text),
        Tok::Phrase { .. } => "phrase".into(),
        Tok::Regex(_) => "regular expression".into(),
        Tok::Range { .. } => "range".into(),
    }
}

fn is_field_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.i).map(|t| &t.tok)
    }

    fn peek_at(&self, offset: usize) -> Option<&Tok> {
        self.tokens.get(self.i + offset).map(|t| &t.tok)
    }

    fn pos(&self) -> usize {
        self.tokens.get(self.i).map_or(self.end, |t| t.pos)
    }

    fn unexpected(&self) -> QueryError {
        match self.tokens.get(self.i) {
            Some(t) => err(format!("unexpected {}", describe(&t.tok)), t.pos),
            None => err("unexpected end of query", self.end),
        }
    }

    fn leaf(&mut self, pos: usize) -> Result<(), QueryError> {
        self.leaves += 1;
        if self.leaves > MAX_LEAVES {
            return Err(err(
                format!("query has more than {MAX_LEAVES} predicates"),
                pos,
            ));
        }
        Ok(())
    }

    fn starts_operand(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                Tok::LParen
                    | Tok::Not
                    | Tok::Minus
                    | Tok::Cmp(_)
                    | Tok::Term(_)
                    | Tok::Phrase { .. }
                    | Tok::Regex(_)
                    | Tok::Range { .. }
            )
        )
    }

    fn or_expr(&mut self, depth: usize) -> Result<Query, QueryError> {
        let mut items = vec![self.and_expr(depth)?];
        while self.peek() == Some(&Tok::Or) {
            self.i += 1;
            items.push(self.and_expr(depth)?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            Query::Or(items)
        })
    }

    fn and_expr(&mut self, depth: usize) -> Result<Query, QueryError> {
        let mut items = vec![self.not_expr(depth)?];
        loop {
            if self.peek() == Some(&Tok::And) {
                self.i += 1;
            } else if !self.starts_operand() {
                break;
            }
            items.push(self.not_expr(depth)?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            Query::And(items)
        })
    }

    fn not_expr(&mut self, depth: usize) -> Result<Query, QueryError> {
        if matches!(self.peek(), Some(Tok::Not | Tok::Minus)) {
            let pos = self.pos();
            if depth >= MAX_DEPTH {
                return Err(err(format!("query nests deeper than {MAX_DEPTH}"), pos));
            }
            self.i += 1;
            return Ok(Query::Not(Box::new(self.not_expr(depth + 1)?)));
        }
        self.primary(depth)
    }

    fn primary(&mut self, depth: usize) -> Result<Query, QueryError> {
        let pos = self.pos();
        match self.peek() {
            Some(Tok::LParen) => {
                if depth >= MAX_DEPTH {
                    return Err(err(format!("query nests deeper than {MAX_DEPTH}"), pos));
                }
                self.i += 1;
                let q = self.or_expr(depth + 1)?;
                if self.peek() != Some(&Tok::RParen) {
                    return Err(err("unbalanced parenthesis: missing `)`", pos));
                }
                self.i += 1;
                Ok(q)
            }
            Some(Tok::Term(t)) if self.peek_at(1) == Some(&Tok::Colon) => {
                let field = t.text.clone();
                if t.escaped || !is_field_name(&field) {
                    return Err(err(format!("invalid field name `{field}`"), pos));
                }
                self.i += 2;
                self.field(field, pos, depth)
            }
            _ => {
                let pred = self.value()?;
                self.leaf(pos)?;
                Ok(Query::Bare(pred))
            }
        }
    }

    fn field(&mut self, field: String, pos: usize, depth: usize) -> Result<Query, QueryError> {
        if field == "_exists_" {
            let at = self.pos();
            return match self.peek() {
                Some(Tok::Term(t)) if !t.escaped && is_field_name(&t.text) => {
                    let name = t.text.clone();
                    self.i += 1;
                    self.leaf(at)?;
                    Ok(Query::Exists(name))
                }
                _ => Err(err("`_exists_` needs a field name", at)),
            };
        }
        if self.peek() == Some(&Tok::LParen) {
            if depth >= MAX_DEPTH {
                return Err(err(
                    format!("query nests deeper than {MAX_DEPTH}"),
                    self.pos(),
                ));
            }
            let open = self.pos();
            self.i += 1;
            let mut items = Vec::new();
            loop {
                match self.peek() {
                    Some(Tok::RParen) if !items.is_empty() => {
                        self.i += 1;
                        break;
                    }
                    Some(Tok::Or) if !items.is_empty() => self.i += 1,
                    None => return Err(err("unbalanced parenthesis: missing `)`", open)),
                    _ => {}
                }
                let at = self.pos();
                let pred = self.value()?;
                self.leaf(at)?;
                items.push(Query::Field {
                    field: field.clone(),
                    pred,
                });
            }
            return Ok(if items.len() == 1 {
                items.remove(0)
            } else {
                Query::Or(items)
            });
        }
        if !self.starts_value() {
            return Err(err(
                format!("missing value for field `{field}`"),
                self.pos().max(pos),
            ));
        }
        let at = self.pos();
        let pred = self.value()?;
        self.leaf(at)?;
        Ok(Query::Field { field, pred })
    }

    fn starts_value(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                Tok::Cmp(_) | Tok::Term(_) | Tok::Phrase { .. } | Tok::Regex(_) | Tok::Range { .. }
            )
        )
    }

    fn value(&mut self) -> Result<Predicate, QueryError> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.unexpected());
        };
        let pred = match tok {
            Tok::Term(t) => {
                if let Some(distance) = t.fuzzy {
                    Predicate::Fuzzy {
                        term: t.text,
                        distance,
                    }
                } else if t.wildcard {
                    Predicate::Wildcard(t.pattern)
                } else {
                    Predicate::Term(t.text)
                }
            }
            Tok::Phrase { text, slop } => Predicate::Phrase { text, slop },
            Tok::Regex(re) => Predicate::Regex(re),
            Tok::Range { lower, upper } => Predicate::Range { lower, upper },
            Tok::Cmp(op) => {
                self.i += 1;
                let value = match self.peek() {
                    Some(Tok::Term(t)) if t.fuzzy.is_none() && !t.wildcard => t.text.clone(),
                    Some(Tok::Phrase { text, slop: None }) => text.clone(),
                    _ => return Err(err("expected a value after comparison", self.pos())),
                };
                let (lower, upper) = match op {
                    CmpOp::Gt => (Bound::Excluded(value), Bound::Unbounded),
                    CmpOp::Ge => (Bound::Included(value), Bound::Unbounded),
                    CmpOp::Lt => (Bound::Unbounded, Bound::Excluded(value)),
                    CmpOp::Le => (Bound::Unbounded, Bound::Included(value)),
                };
                Predicate::Range { lower, upper }
            }
            _ => return Err(self.unexpected()),
        };
        self.i += 1;
        Ok(pred)
    }
}

/// Parse a query string.
///
/// # Errors
///
/// Returns a [`QueryError`] with the byte offset of the problem when the
/// query is malformed or exceeds the size limits.
pub fn parse(input: &str) -> Result<Query, QueryError> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(err(
            format!("query is longer than {MAX_QUERY_BYTES} bytes"),
            MAX_QUERY_BYTES,
        ));
    }
    let tokens = lex(input)?;
    match tokens.as_slice() {
        [] => return Ok(Query::MatchAll),
        [
            Token {
                tok: Tok::Term(t), ..
            },
        ] if t.text == "*" && !t.escaped && t.fuzzy.is_none() => return Ok(Query::MatchAll),
        _ => {}
    }
    let mut parser = Parser {
        tokens,
        i: 0,
        end: input.len(),
        leaves: 0,
    };
    let q = parser.or_expr(0)?;
    if parser.i < parser.tokens.len() {
        return Err(parser.unexpected());
    }
    Ok(q)
}
