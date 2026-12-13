//! `{variable}` substitution in detonation package strings.
//!
//! `{name}` inserts a variable, `{{` and `}}` are literal braces. A list
//! variable is only valid as a whole argv element, which it expands into
//! one element per item.

use std::collections::BTreeMap;

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Var {
    Text(String),
    List(Vec<String>),
}

/// Variables a package template may reference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars {
    vars: BTreeMap<String, Var>,
    /// Render unknown `event.*` variables as empty text (load-time checks,
    /// where no event exists yet).
    any_event: bool,
}

impl Vars {
    /// Set a text variable.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(name.into(), Var::Text(value.into()));
    }

    /// Set a variable from a JSON value: strings as they are, numbers and
    /// booleans as their text, an array as a list of its items' text.
    /// Objects and null are not template values and leave the variable unset.
    pub fn set_json(&mut self, name: impl Into<String>, value: &Value) {
        let var = match value {
            Value::Array(items) => Var::List(items.iter().filter_map(scalar_text).collect()),
            other => match scalar_text(other) {
                Some(text) => Var::Text(text),
                None => return,
            },
        };
        self.vars.insert(name.into(), var);
    }

    /// A copy that also carries `event.<field>` for every scalar top-level
    /// field of an event payload.
    #[must_use]
    pub fn with_event(&self, data: &Value) -> Self {
        let mut vars = self.clone();
        if let Value::Object(fields) = data {
            for (field, value) in fields {
                if let Some(text) = scalar_text(value) {
                    vars.set(format!("event.{field}"), text);
                }
            }
        }
        vars
    }

    /// A copy for load-time checks that accepts any `event.<field>`.
    pub(crate) fn with_any_event(&self) -> Self {
        Self {
            vars: self.vars.clone(),
            any_event: true,
        }
    }

    fn get(&self, name: &str) -> Option<&Var> {
        self.vars.get(name)
    }
}

/// Text of a string, number or boolean; `None` for anything else.
pub(crate) fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

enum Piece<'a> {
    Literal(String),
    Var(&'a str),
}

fn parse(template: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut rest = template;
    while let Some(at) = rest.find(['{', '}']) {
        literal.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("{{") {
            literal.push('{');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("}}") {
            literal.push('}');
            rest = after;
        } else if let Some(after) = tail.strip_prefix('{') {
            let name = after
                .find('}')
                .map(|end| &after[..end])
                .filter(|name| !name.is_empty() && !name.contains('{'))
                .ok_or_else(|| format!("malformed variable in {template:?}"))?;
            if !literal.is_empty() {
                pieces.push(Piece::Literal(std::mem::take(&mut literal)));
            }
            pieces.push(Piece::Var(name));
            rest = &after[name.len() + 1..];
        } else {
            return Err(format!(
                "unmatched }} in {template:?} (write }}}} for a literal brace)"
            ));
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        pieces.push(Piece::Literal(literal));
    }
    Ok(pieces)
}

fn render_pieces(pieces: &[Piece<'_>], vars: &Vars) -> Result<String, String> {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Literal(text) => out.push_str(text),
            Piece::Var(name) => match vars.get(name) {
                Some(Var::Text(text)) => out.push_str(text),
                Some(Var::List(_)) => {
                    return Err(format!(
                        "list parameter {name} must be a whole argument (\"{{{name}}}\")"
                    ));
                }
                None if vars.any_event && name.starts_with("event.") => {}
                None => return Err(format!("unknown variable {{{name}}}")),
            },
        }
    }
    Ok(out)
}

/// Substitute the variables of one string.
///
/// # Errors
///
/// A message naming the problem: a malformed template, an unknown variable,
/// or a list variable (lists are only valid in [`render_argv`]).
pub fn render(template: &str, vars: &Vars) -> Result<String, String> {
    render_pieces(&parse(template)?, vars)
}

/// Substitute the variables of an argv. An element that is exactly one list
/// variable becomes one element per item.
///
/// # Errors
///
/// As [`render`]; a list variable mixed with other text is an error.
pub fn render_argv(argv: &[String], vars: &Vars) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(argv.len());
    for element in argv {
        let pieces = parse(element)?;
        if let [Piece::Var(name)] = pieces.as_slice()
            && let Some(Var::List(items)) = vars.get(name)
        {
            out.extend(items.iter().cloned());
        } else {
            out.push(render_pieces(&pieces, vars)?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vars() -> Vars {
        let mut v = Vars::default();
        v.set("sample", "dir\\s.bin");
        v.set_json("n", &json!(3));
        v.set_json("flag", &json!(true));
        v.set_json("items", &json!(["a", "b"]));
        v
    }

    #[test]
    fn substitutes_text_numbers_and_booleans() {
        assert_eq!(
            render("{sample},{n},{flag}", &vars()).unwrap(),
            "dir\\s.bin,3,true"
        );
    }

    #[test]
    fn doubled_braces_are_literal() {
        assert_eq!(render("{{{n}}}", &vars()).unwrap(), "{3}");
        assert!(render("a}b", &vars()).is_err());
        assert!(render("{n", &vars()).is_err());
        assert!(render("{}", &vars()).is_err());
    }

    #[test]
    fn unknown_variable_is_an_error() {
        assert_eq!(
            render("{nope}", &vars()).unwrap_err(),
            "unknown variable {nope}"
        );
    }

    #[test]
    fn list_expands_only_as_a_whole_argument() {
        let argv = ["x".to_string(), "{items}".to_string()];
        assert_eq!(render_argv(&argv, &vars()).unwrap(), ["x", "a", "b"]);
        let mixed = ["--i={items}".to_string()];
        assert!(render_argv(&mixed, &vars()).unwrap_err().contains("items"));
        assert!(render("{items}", &vars()).is_err());
    }

    #[test]
    fn event_fields_render_and_are_checked_leniently() {
        let v = vars().with_event(&json!({"pid": 7, "title": "Setup", "nested": {}}));
        assert_eq!(render("{event.pid}:{event.title}", &v).unwrap(), "7:Setup");
        assert!(render("{event.nested}", &v).is_err());
        assert!(render("{event.pid}", &vars()).is_err());
        assert_eq!(render("{event.pid}", &vars().with_any_event()).unwrap(), "");
    }
}
