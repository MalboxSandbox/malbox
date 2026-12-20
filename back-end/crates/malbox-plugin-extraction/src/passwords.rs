//! Candidate passwords for encrypted containers.

use regex::Regex;
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// Most candidates [`candidates`] returns.
pub const MAX_CANDIDATES: usize = 256;
/// Most passwords to try on formats with slow key derivation (7z, RAR, 7-Zip CLI).
pub const MAX_SLOW_ATTEMPTS: usize = 32;
/// Most passwords [`harvest`] returns.
const MAX_HARVESTED: usize = 100;
/// Texts with more whitespace-separated tokens than this are not split into
/// token candidates.
const MAX_TOKEN_TEXT: usize = 200;
const TRIM: &[char] = &[
    '"', '\'', '«', '»', '“', '”', '‘', '’', '.', ',', ';', ':', '(', ')', '[', ']', '<', '>',
];

static KEYWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:password|passwort|passwd|pass|pwd|kennwort|mot de passe|contrase(?:ñ|n)a|senha|parola|wachtwoord|hasło|heslo|пароль|密码|パスワード)\b\s*(?:is\s*[:=]|is|:|=|-|：)?\s*(\S+)",
    )
    .expect("keyword regex is valid")
});
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["“«']([^"”»'\n]{3,64})["”»']"#).expect("quoted regex is valid")
});

/// Passwords to try, in order: `shared.passwords` (submission and harvested),
/// `params.passwords`, `params.default_passwords`, then each cumulative
/// `.`-separated prefix of the file's base name. Non-string and empty values
/// are dropped, duplicates keep their first position, and the list is capped
/// at [`MAX_CANDIDATES`].
pub fn candidates(
    params: &Map<String, Value>,
    shared: &Map<String, Value>,
    file_name: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let lists = [
        shared.get("passwords"),
        params.get("passwords"),
        params.get("default_passwords"),
    ];
    for item in lists
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
    {
        push_unique(&mut out, item);
    }
    if let Some(name) = file_name {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let mut end = 0;
        for part in base.split('.') {
            end += part.len();
            push_unique(&mut out, &base[..end]);
            end += 1;
        }
    }
    out.truncate(MAX_CANDIDATES);
    out
}

/// Password candidates found in a message body: keyword captures first, then
/// quoted strings, then (for short texts only) every token. Each candidate is
/// trimmed of quotes and punctuation and kept when 3 to 64 characters long.
pub fn harvest(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let add = |raw: &str, out: &mut Vec<String>| {
        let t = raw.trim_matches(TRIM);
        if (3..=64).contains(&t.chars().count()) {
            push_unique(out, t);
        }
    };
    for c in KEYWORD.captures_iter(text) {
        add(&c[1], &mut out);
    }
    for c in QUOTED.captures_iter(text) {
        add(&c[1], &mut out);
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() <= MAX_TOKEN_TEXT {
        for t in tokens {
            add(t, &mut out);
        }
    }
    out.truncate(MAX_HARVESTED);
    out
}

fn push_unique(out: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !out.iter().any(|p| p == value) {
        out.push(value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: &Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn candidates_follow_source_order() {
        let params = obj(&json!({"passwords": ["p1"], "default_passwords": ["infected", "p1"]}));
        let shared = obj(&json!({"passwords": ["s1"]}));
        assert_eq!(
            candidates(&params, &shared, Some("inv.pw9.zip")),
            ["s1", "p1", "infected", "inv", "inv.pw9", "inv.pw9.zip"]
        );
    }

    #[test]
    fn harvest_finds_keyword_password() {
        let found = harvest("Hello,\nThe password is: Secr3t!\nRegards");
        assert!(found.iter().any(|p| p == "Secr3t!"), "{found:?}");
    }

    #[test]
    fn harvest_skips_tokens_of_long_texts() {
        let mut text = vec!["word"; 299].join(" ");
        text.push_str(" pwd=abc123");
        assert_eq!(harvest(&text), ["abc123"]);
    }
}
