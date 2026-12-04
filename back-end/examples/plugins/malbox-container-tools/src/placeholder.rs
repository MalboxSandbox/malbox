//! `{…}` placeholders in tool arguments and their container paths.

/// A `{…}` placeholder in a tool argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placeholder {
    /// `{sample}`: the staged sample, `/in/<task_id>/<file>`.
    Sample,
    /// `{out}`: the task's output directory, `/out/<task_id>`.
    Out,
    /// `{data.<name>}`: a dataset, `/data/<name>`.
    Data(String),
}

/// Every placeholder in `arg`, in order of appearance.
///
/// Recognised forms are `{sample}`, `{out}` and `{data.<name>}`, with
/// `<name>` made of `[A-Za-z0-9_-]`.
pub(crate) fn placeholders(arg: &str) -> Result<Vec<Placeholder>, String> {
    let mut found = Vec::new();
    let mut rest = arg;
    loop {
        let open = rest.find('{');
        let close = rest.find('}');
        match (open, close) {
            (None, None) => return Ok(found),
            (Some(o), Some(c)) if o < c => {
                let inner = &rest[o + 1..c];
                found.push(
                    placeholder(inner)
                        .ok_or_else(|| format!("unknown placeholder '{{{inner}}}' in '{arg}'"))?,
                );
                rest = &rest[c + 1..];
            }
            (Some(_), None) => return Err(format!("unmatched '{{' in '{arg}'")),
            (_, Some(_)) => return Err(format!("unmatched '}}' in '{arg}'")),
        }
    }
}

fn placeholder(inner: &str) -> Option<Placeholder> {
    match inner {
        "sample" => Some(Placeholder::Sample),
        "out" => Some(Placeholder::Out),
        _ => {
            let name = inner.strip_prefix("data.")?;
            let valid = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            valid.then(|| Placeholder::Data(name.to_string()))
        }
    }
}

/// Container paths the placeholders of one run resolve to. `None` marks a
/// placeholder unavailable here (servers and readiness probes have no task).
pub(crate) struct Vars<'a> {
    /// `{sample}`.
    pub(crate) sample: Option<&'a str>,
    /// `{out}`.
    pub(crate) out: Option<&'a str>,
}

/// `arg` with every placeholder replaced by its container path. No shell is
/// involved: placeholders may sit inside a larger argument.
pub(crate) fn render(arg: &str, vars: &Vars<'_>) -> Result<String, String> {
    let mut rendered = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(open) = rest.find('{') {
        let close = rest[open..]
            .find('}')
            .map(|c| open + c)
            .ok_or_else(|| format!("unmatched '{{' in '{arg}'"))?;
        rendered.push_str(&rest[..open]);
        let token = &rest[open..=close];
        let [placeholder] = <[Placeholder; 1]>::try_from(placeholders(token)?)
            .map_err(|_| format!("invalid placeholder '{token}' in '{arg}'"))?;
        match placeholder {
            Placeholder::Sample => {
                rendered.push_str(vars.sample.ok_or("{sample} is not available here")?);
            }
            Placeholder::Out => rendered.push_str(vars.out.ok_or("{out} is not available here")?),
            Placeholder::Data(name) => {
                rendered.push_str("/data/");
                rendered.push_str(&name);
            }
        }
        rest = &rest[close + 1..];
    }
    if rest.contains('}') {
        return Err(format!("unmatched '}}' in '{arg}'"));
    }
    rendered.push_str(rest);
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_placeholders() {
        assert_eq!(placeholders("--json").unwrap(), vec![]);
        assert_eq!(
            placeholders("{out}/x-{data.rules}{sample}").unwrap(),
            vec![
                Placeholder::Out,
                Placeholder::Data("rules".into()),
                Placeholder::Sample,
            ]
        );
    }

    #[test]
    fn rejects_stray_braces_and_unknown_names() {
        for bad in [
            "{",
            "}",
            "a}{b",
            "{samples}",
            "{data.}",
            "{data.a b}",
            "{{out}}",
            "{param.a}",
        ] {
            assert!(placeholders(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn renders_every_placeholder_kind() {
        let vars = Vars {
            sample: Some("/in/7/sample.exe"),
            out: Some("/out/7"),
        };
        let cases = [
            ("{sample}", "/in/7/sample.exe"),
            ("--out={out}/r.json", "--out=/out/7/r.json"),
            ("{data.rules}", "/data/rules"),
            ("--rules={data.rules}", "--rules=/data/rules"),
            ("{out}:{sample}", "/out/7:/in/7/sample.exe"),
            ("plain", "plain"),
        ];
        for (arg, expected) in cases {
            assert_eq!(render(arg, &vars).expect(arg), expected, "{arg}");
        }
        let server = Vars {
            sample: None,
            out: None,
        };
        assert_eq!(render("--db={data.db}", &server).unwrap(), "--db=/data/db");
        assert!(render("{sample}", &server).is_err());
        assert!(render("{out}", &server).is_err());
        for bad in ["{", "}", "a}b", "{unknown}", "{out"] {
            assert!(render(bad, &vars).is_err(), "{bad}");
        }
    }
}
