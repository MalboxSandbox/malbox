//! UUE and XXE encoded files.

use crate::Job;
use malbox::prelude::*;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};

const XX: &[u8; 64] = b"+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Character set of an encoded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alphabet {
    /// `uuencode`: `' '..='_'`, with `` ` `` for zero.
    Uu,
    /// `xxencode`: `+-0-9A-Za-z`.
    Xx,
}

impl Alphabet {
    fn value(self, c: u8) -> u8 {
        match self {
            Self::Uu => c.wrapping_sub(32) & 63,
            Self::Xx => XX
                .iter()
                .position(|&a| a == c)
                .and_then(|p| u8::try_from(p).ok())
                .unwrap_or(0),
        }
    }

    /// Character encoding the value zero, used to pad short groups.
    fn zero(self) -> u8 {
        match self {
            Self::Uu => b'`',
            Self::Xx => b'+',
        }
    }
}

/// Decode one encoded line.
fn decode_line(line: &[u8], alphabet: Alphabet, out: &mut Vec<u8>) {
    let Some((&len, rest)) = line.split_first() else {
        return;
    };
    let mut want = usize::from(alphabet.value(len));
    for group in rest.chunks(4) {
        if want == 0 {
            break;
        }
        let mut v = [0u8; 4];
        for (i, slot) in v.iter_mut().enumerate() {
            *slot = alphabet.value(group.get(i).copied().unwrap_or(alphabet.zero()));
        }
        let bytes = [
            (v[0] << 2) | (v[1] >> 4),
            (v[1] << 4) | (v[2] >> 2),
            (v[2] << 6) | v[3],
        ];
        let take = want.min(3);
        out.extend_from_slice(&bytes[..take]);
        want -= take;
    }
}

/// Every `begin <mode> <name>` … `end` block as (name, data). An
/// unterminated last block keeps what was decoded.
pub(crate) fn decode(data: &[u8], alphabet: Alphabet) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut current: Option<(String, Vec<u8>)> = None;
    for raw in data.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        match &mut current {
            None => {
                let text = String::from_utf8_lossy(line);
                let mut parts = text.splitn(3, ' ');
                if parts.next() == Some("begin")
                    && parts
                        .next()
                        .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
                {
                    let name = parts.next().unwrap_or_default().trim().to_owned();
                    current = Some((name, Vec::new()));
                }
            }
            Some((_, buf)) => {
                if line.trim_ascii_end() == b"end" {
                    files.extend(current.take());
                } else {
                    decode_line(line, alphabet, buf);
                }
            }
        }
    }
    files.extend(current);
    files
}

pub(crate) fn extract(job: &mut Job, alphabet: Alphabet) -> Result<()> {
    let data = std::mem::take(&mut job.data);
    for (n, (name, bytes)) in decode(&data, alphabet).into_iter().enumerate() {
        let name = if name.is_empty() {
            format!("decoded_{n}.bin")
        } else {
            name
        };
        if job.sink.push_bytes(&EntryMeta::named(name), bytes)? == Outcome::Stop {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;

    #[test]
    fn uue_block_is_decoded() {
        let out = run_on(
            "archive/uue",
            "c.uue",
            b"begin 644 cat.txt\n#0V%T\n`\nend\n",
        );
        assert_eq!(out.artifact("cat.txt"), Some(&b"Cat"[..]));
    }

    #[test]
    fn unterminated_block_and_padded_end_are_accepted() {
        let out = run_on("archive/uue", "c.uue", b"begin 644 cat.txt\n#0V%T\n");
        assert_eq!(out.artifact("cat.txt"), Some(&b"Cat"[..]));
        let out = run_on(
            "archive/uue",
            "c.uue",
            b"begin 644 a.txt\n#0V%T\nend  \r\nbegin 644 b.txt\n#0V%T\nend\n",
        );
        assert_eq!(out.artifact("a.txt"), Some(&b"Cat"[..]));
        assert_eq!(out.artifact("b.txt"), Some(&b"Cat"[..]));
    }
}
