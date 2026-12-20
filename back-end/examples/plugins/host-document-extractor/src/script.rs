//! Encoded scripts (`#@~^…^#~@`, VBE/JSE) and WSF script splitting.

use crate::Job;
use crate::vbe_tables::{COMBINATION, DECODE};
use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use regex::bytes::Regex;
use std::collections::BTreeSet;

const START: &[u8] = b"#@~^";
const END: &[u8] = b"^#~@";
/// Length/checksum prefix and checksum trailer around an encoded body.
const FRAME: usize = 8;

/// Decode one encoded body (`AssemblyLine`'s `decode_vbe`).
pub(crate) fn decode_vbe(body: &[u8]) -> Vec<u8> {
    let mut unescaped = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let esc = (body[i] == b'@')
            .then(|| body.get(i + 1))
            .flatten()
            .and_then(|next| match next {
                b'&' => Some(b'\n'),
                b'#' => Some(b'\r'),
                b'*' => Some(b'>'),
                b'!' => Some(b'<'),
                b'$' => Some(b'@'),
                _ => None,
            });
        if let Some(c) = esc {
            unescaped.push(c);
            i += 2;
        } else {
            unescaped.push(body[i]);
            i += 1;
        }
    }
    // Python's `index = -1`: a non-ASCII prefix decodes with slot 63.
    let mut index: usize = 63;
    unescaped
        .into_iter()
        .map(|b| {
            if b < 128 {
                index = (index + 1) % 64;
            }
            if (b == 9 || (32..128).contains(&b)) && !matches!(b, b'<' | b'>' | b'@') {
                DECODE[usize::from(b)][usize::from(COMBINATION[index])]
            } else {
                b
            }
        })
        .collect()
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Replace every encoded block in `data` with its decoding; returns the
/// script and the number of decoded blocks.
pub(crate) fn decode_script(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len());
    let mut blocks = 0;
    let mut pos = 0;
    while let Some(start) = find(data, START, pos) {
        let body_start = start + START.len() + FRAME;
        let Some(end) = find(data, END, body_start) else {
            break;
        };
        let Some(body_end) = end.checked_sub(FRAME).filter(|&e| e >= body_start) else {
            out.extend_from_slice(&data[pos..end + END.len()]);
            pos = end + END.len();
            continue;
        };
        out.extend_from_slice(&data[pos..start]);
        out.extend(decode_vbe(&data[body_start..body_end]));
        blocks += 1;
        pos = end + END.len();
    }
    out.extend_from_slice(&data[pos..]);
    (out, blocks)
}

/// Script language family: `vbs`, `js` or `txt`.
fn family(language: &str) -> &'static str {
    let l = language.to_ascii_lowercase();
    let l = l.trim_end_matches(".encode");
    match l {
        "jscript" | "javascript" | "js" => "js",
        "vbscript" | "vbs" => "vbs",
        _ => "txt",
    }
}

/// Decode `code/vbs|vbe|javascript|hta` scripts holding encoded blocks.
pub(crate) fn extract_encoded(job: &mut Job) -> Result<()> {
    let (decoded, blocks) = decode_script(&job.data);
    if blocks == 0 {
        return Ok(());
    }
    let jscript = Regex::new(r#"(?i)language\s*=\s*["']?jscript"#).expect("static regex");
    let ext = if job.kind == "code/javascript" || jscript.is_match(&job.data) {
        "js"
    } else {
        "vbs"
    };
    let name = format!("{}.decoded.{ext}", job.stem());
    if job
        .sink
        .push_bytes(&EntryMeta::named(name.clone()), decoded)?
        == Outcome::Extracted
    {
        job.sink.hit(
            catalog::ENCODED_SCRIPT,
            format!("{name}: {blocks} block(s)"),
        );
    }
    Ok(())
}

/// Split WSF `<script>` blocks into separate scripts, decoding encoded ones.
pub(crate) fn extract_wsf(job: &mut Job) -> Result<()> {
    let re = Regex::new(
        r#"(?is)<script\b[^>]*?\blanguage\s*=\s*["']?([^"'\s>]+)["']?[^>]*>(.*?)</script\s*>"#,
    )
    .expect("static regex");
    let data = std::mem::take(&mut job.data);
    let mut languages = BTreeSet::new();
    for (n, caps) in re.captures_iter(&data).enumerate() {
        let language = String::from_utf8_lossy(&caps[1]).into_owned();
        let fam = family(&language);
        languages.insert(
            language
                .to_ascii_lowercase()
                .trim_end_matches(".encode")
                .to_owned(),
        );
        let (body, blocks) = decode_script(&caps[2]);
        let name = format!("script_{n}.{fam}");
        let outcome = job.sink.push_bytes(&EntryMeta::named(name.clone()), body)?;
        if blocks > 0 && outcome == Outcome::Extracted {
            job.sink.hit(catalog::ENCODED_SCRIPT, name);
        }
        if outcome == Outcome::Stop {
            break;
        }
    }
    if languages.len() > 1 {
        let list: Vec<_> = languages.into_iter().collect();
        job.sink.hit(catalog::MULTI_LANGUAGE_WSF, list.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::run_on;

    /// Inverse of [`decode_vbe`] for plain ASCII without `<>@` or newlines.
    fn encode(plain: &[u8]) -> Vec<u8> {
        plain
            .iter()
            .enumerate()
            .map(|(index, &p)| {
                let slot = usize::from(COMBINATION[index % 64]);
                (9u8..128)
                    .filter(|&b| (b == 9 || b >= 32) && !matches!(b, b'<' | b'>' | b'@'))
                    .find(|&b| DECODE[usize::from(b)][slot] == p)
                    .expect("encodable")
            })
            .collect()
    }

    fn wrap(plain: &[u8]) -> Vec<u8> {
        let mut s = b"#@~^AAAAAA==".to_vec();
        s.extend(encode(plain));
        s.extend_from_slice(b"AAAAAA==^#~@");
        s
    }

    #[test]
    fn vbe_round_trip() {
        let plain = b"MsgBox \"hi\"";
        assert_eq!(decode_vbe(&encode(plain)), plain);
        let out = run_on("code/vbe", "x.vbe", &wrap(plain));
        assert_eq!(out.artifact("x.decoded.vbs"), Some(&plain[..]));
        assert!(out.labels().iter().any(|l| l == "encoded-script"));
    }

    #[test]
    fn plain_script_pushes_nothing() {
        let out = run_on("code/vbs", "x.vbs", b"MsgBox 1");
        assert!(out.messages.is_empty());
    }

    #[test]
    fn wsf_languages_are_split() {
        let wsf = b"<job><script language=\"VBScript\">MsgBox 1</script>\n<script language=\"JScript\">WScript.Echo(1)</script></job>";
        let out = run_on("code/wsf", "x.wsf", wsf);
        assert_eq!(out.artifact("script_0.vbs"), Some(&b"MsgBox 1"[..]));
        assert_eq!(out.artifact("script_1.js"), Some(&b"WScript.Echo(1)"[..]));
        assert!(out.labels().iter().any(|l| l == "multi-language-wsf"));
    }
}
