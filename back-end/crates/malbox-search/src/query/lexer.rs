//! Tokenizer for the query language.

use std::ops::Bound;

use super::QueryError;

/// A comparison operator (`>`, `>=`, `<`, `<=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Gt,
    Ge,
    Lt,
    Le,
}

/// A bare term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Term {
    /// Fully unescaped text.
    pub(crate) text: String,
    /// Wildcard pattern: escapes kept for `*`, `?` and `\`.
    pub(crate) pattern: String,
    /// Contains an unescaped `*` or `?`.
    pub(crate) wildcard: bool,
    /// Contains any escape.
    pub(crate) escaped: bool,
    /// `~` suffix: edit distance.
    pub(crate) fuzzy: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tok {
    LParen,
    RParen,
    Colon,
    And,
    Or,
    Not,
    Minus,
    Cmp(CmpOp),
    Term(Term),
    Phrase {
        text: String,
        slop: Option<u32>,
    },
    Regex(String),
    Range {
        lower: Bound<String>,
        upper: Bound<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) tok: Tok,
    pub(crate) pos: usize,
}

fn err(message: impl Into<String>, position: usize) -> QueryError {
    QueryError {
        message: message.into(),
        position,
    }
}

/// Characters that end a term.
fn is_term_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '(' | ')' | ':' | '"' | '[' | ']' | '{' | '}' | '~' | '/')
}

struct Lexer<'a> {
    src: &'a str,
    chars: Vec<(usize, char)>,
    i: usize,
    tokens: Vec<Token>,
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).map(|&(_, c)| c)
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.i + offset).map(|&(_, c)| c)
    }

    fn pos(&self) -> usize {
        self.chars.get(self.i).map_or(self.src.len(), |&(p, _)| p)
    }

    fn push(&mut self, tok: Tok, pos: usize) {
        self.tokens.push(Token { tok, pos });
    }

    fn after_colon(&self) -> bool {
        matches!(
            self.tokens.last(),
            Some(Token {
                tok: Tok::Colon | Tok::Cmp(_),
                ..
            })
        )
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.i += 1;
        }
    }

    fn run(&mut self) -> Result<(), QueryError> {
        while let Some(c) = self.peek() {
            let pos = self.pos();
            match c {
                c if c.is_whitespace() => self.i += 1,
                '(' => {
                    self.i += 1;
                    self.push(Tok::LParen, pos);
                }
                ')' => {
                    self.i += 1;
                    self.push(Tok::RParen, pos);
                }
                ':' => {
                    self.i += 1;
                    self.push(Tok::Colon, pos);
                }
                '"' => {
                    let (text, slop) = self.phrase()?;
                    self.push(Tok::Phrase { text, slop }, pos);
                }
                '/' => {
                    let re = self.regex()?;
                    self.push(Tok::Regex(re), pos);
                }
                '[' | '{' => {
                    let (lower, upper) = self.range()?;
                    self.push(Tok::Range { lower, upper }, pos);
                }
                '~' | ']' | '}' => return Err(err(format!("unexpected `{c}`"), pos)),
                '-' if !self.after_colon() => {
                    self.i += 1;
                    self.push(Tok::Minus, pos);
                }
                '>' | '<' if self.after_colon() => {
                    self.i += 1;
                    let eq = self.peek() == Some('=');
                    if eq {
                        self.i += 1;
                    }
                    let op = match (c, eq) {
                        ('>', false) => CmpOp::Gt,
                        ('>', true) => CmpOp::Ge,
                        ('<', false) => CmpOp::Lt,
                        _ => CmpOp::Le,
                    };
                    self.push(Tok::Cmp(op), pos);
                }
                _ => {
                    let term = self.term(pos)?;
                    let keyword =
                        if term.escaped || term.fuzzy.is_some() || self.peek() == Some(':') {
                            None
                        } else {
                            match term.text.as_str() {
                                "AND" => Some(Tok::And),
                                "OR" => Some(Tok::Or),
                                "NOT" => Some(Tok::Not),
                                _ => None,
                            }
                        };
                    self.push(keyword.unwrap_or(Tok::Term(term)), pos);
                }
            }
        }
        Ok(())
    }

    /// Read a term starting at the current position (not a terminator).
    fn term(&mut self, start: usize) -> Result<Term, QueryError> {
        let mut text = String::new();
        let mut pattern = String::new();
        let mut wildcard = false;
        let mut escaped = false;
        while let Some(c) = self.peek() {
            if is_term_end(c) {
                break;
            }
            self.i += 1;
            if c == '\\' {
                let pos = self.pos();
                let Some(n) = self.peek() else {
                    return Err(err("trailing backslash", pos));
                };
                self.i += 1;
                escaped = true;
                text.push(n);
                if matches!(n, '*' | '?' | '\\') {
                    pattern.push('\\');
                }
                pattern.push(n);
            } else {
                if matches!(c, '*' | '?') {
                    wildcard = true;
                }
                text.push(c);
                pattern.push(c);
            }
        }
        if text.is_empty() {
            return Err(err("expected a term", start));
        }
        let fuzzy = if self.peek() == Some('~') {
            let pos = self.pos();
            self.i += 1;
            let distance = match self.peek() {
                Some(d @ '0'..='9') => {
                    self.i += 1;
                    if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        return Err(err("fuzzy distance must be 0, 1 or 2", pos));
                    }
                    d.to_digit(10)
                        .and_then(|d| u8::try_from(d).ok())
                        .unwrap_or(u8::MAX)
                }
                _ => 2,
            };
            if distance > 2 {
                return Err(err("fuzzy distance must be 0, 1 or 2", pos));
            }
            if wildcard {
                return Err(err("fuzzy terms cannot contain wildcards", pos));
            }
            Some(distance)
        } else {
            None
        };
        Ok(Term {
            text,
            pattern,
            wildcard,
            escaped,
            fuzzy,
        })
    }

    fn phrase(&mut self) -> Result<(String, Option<u32>), QueryError> {
        let start = self.pos();
        self.i += 1;
        let mut text = String::new();
        loop {
            match self.peek() {
                None => return Err(err("unterminated phrase", start)),
                Some('"') => {
                    self.i += 1;
                    break;
                }
                Some('\\') => {
                    self.i += 1;
                    let pos = self.pos();
                    let Some(n) = self.peek() else {
                        return Err(err("trailing backslash", pos));
                    };
                    self.i += 1;
                    text.push(n);
                }
                Some(c) => {
                    self.i += 1;
                    text.push(c);
                }
            }
        }
        if self.peek() != Some('~') {
            return Ok((text, None));
        }
        let pos = self.pos();
        self.i += 1;
        let mut digits = String::new();
        while let Some(d) = self.peek().filter(char::is_ascii_digit) {
            self.i += 1;
            digits.push(d);
        }
        let slop = digits
            .parse::<u32>()
            .map_err(|_| err("expected a number after `~`", pos))?;
        Ok((text, Some(slop)))
    }

    fn regex(&mut self) -> Result<String, QueryError> {
        let start = self.pos();
        self.i += 1;
        let mut re = String::new();
        loop {
            match self.peek() {
                None => return Err(err("unterminated regular expression", start)),
                Some('/') => {
                    self.i += 1;
                    return Ok(re);
                }
                Some('\\') => {
                    self.i += 1;
                    let pos = self.pos();
                    let Some(n) = self.peek() else {
                        return Err(err("trailing backslash", pos));
                    };
                    self.i += 1;
                    if n != '/' {
                        re.push('\\');
                    }
                    re.push(n);
                }
                Some(c) => {
                    self.i += 1;
                    re.push(c);
                }
            }
        }
    }

    /// A range bound value; `None` for `*` (unbounded).
    fn bound(&mut self) -> Result<Option<String>, QueryError> {
        self.skip_ws();
        let pos = self.pos();
        match self.peek() {
            Some('"') => Ok(Some(self.phrase()?.0)),
            Some(c) if !is_term_end(c) => {
                let t = self.term(pos)?;
                if t.fuzzy.is_some() {
                    return Err(err("unexpected `~` in range", pos));
                }
                Ok((t.text != "*" || t.escaped).then_some(t.text))
            }
            _ => Err(err("expected a range bound", pos)),
        }
    }

    fn range(&mut self) -> Result<(Bound<String>, Bound<String>), QueryError> {
        let start = self.pos();
        let lower_inclusive = self.peek() == Some('[');
        self.i += 1;
        let lower = match self.bound()? {
            None => Bound::Unbounded,
            Some(v) if lower_inclusive => Bound::Included(v),
            Some(v) => Bound::Excluded(v),
        };
        self.skip_ws();
        let pos = self.pos();
        if !(self.peek() == Some('T')
            && self.peek_at(1) == Some('O')
            && self.peek_at(2).is_some_and(char::is_whitespace))
        {
            return Err(err("expected `TO` in range", pos));
        }
        self.i += 2;
        let upper = self.bound()?;
        self.skip_ws();
        let pos = self.pos();
        let upper = match (self.peek(), upper) {
            (Some(']' | '}'), None) => Bound::Unbounded,
            (Some(']'), Some(v)) => Bound::Included(v),
            (Some('}'), Some(v)) => Bound::Excluded(v),
            _ => {
                let at = if pos == self.src.len() { start } else { pos };
                return Err(err("unterminated range", at));
            }
        };
        self.i += 1;
        Ok((lower, upper))
    }
}

/// Split `src` into tokens.
pub(crate) fn lex(src: &str) -> Result<Vec<Token>, QueryError> {
    let mut lexer = Lexer {
        src,
        chars: src.char_indices().collect(),
        i: 0,
        tokens: Vec::new(),
    };
    lexer.run()?;
    Ok(lexer.tokens)
}
