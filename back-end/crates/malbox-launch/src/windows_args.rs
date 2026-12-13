//! Windows command lines and environment blocks, as UTF-16 code units.
//!
//! Kept free of Windows APIs so the encoding is tested on every platform.

use crate::LaunchError;

const QUOTE: u16 = 0x22; // "
const BACKSLASH: u16 = 0x5C; // \
const SPACE: u16 = 0x20;
const TAB: u16 = 0x09;
const EQUALS: u16 = 0x3D; // =

/// `argv` as one command line that `CommandLineToArgvW` and the C runtime
/// split back into the same arguments (the rules Rust's standard library
/// uses). `argv[0]` is always quoted and may not contain a quote.
///
/// # Errors
///
/// [`LaunchError::Invalid`] when `argv[0]` contains a quote.
pub(crate) fn command_line(argv: &[Vec<u16>]) -> Result<Vec<u16>, LaunchError> {
    let mut line = Vec::new();
    if let Some((program, args)) = argv.split_first() {
        if program.contains(&QUOTE) {
            return Err(LaunchError::Invalid(
                "the program name contains a quote".into(),
            ));
        }
        line.push(QUOTE);
        line.extend_from_slice(program);
        line.push(QUOTE);
        for arg in args {
            line.push(SPACE);
            append_arg(&mut line, arg);
        }
    }
    Ok(line)
}

/// Append `arg`, quoted when it is empty or holds a space or tab. A run of
/// backslashes is doubled where it precedes a quote (an escaped one inside
/// the argument, or the closing one).
fn append_arg(line: &mut Vec<u16>, arg: &[u16]) {
    let quote = arg.is_empty() || arg.iter().any(|&c| c == SPACE || c == TAB);
    if quote {
        line.push(QUOTE);
    }
    let mut backslashes = 0;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
        } else {
            if c == QUOTE {
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = 0;
        }
        line.push(c);
    }
    if quote {
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        line.push(QUOTE);
    }
}

/// `env` as a `CREATE_UNICODE_ENVIRONMENT` block: `NAME=VALUE` entries, each
/// NUL-terminated, then one more NUL.
pub(crate) fn environment_block(env: &[(Vec<u16>, Vec<u16>)]) -> Vec<u16> {
    let mut block = Vec::new();
    for (key, value) in env {
        block.extend_from_slice(key);
        block.push(EQUALS);
        block.extend_from_slice(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn line(argv: &[&str]) -> String {
        let argv: Vec<Vec<u16>> = argv.iter().map(|a| wide(a)).collect();
        String::from_utf16(&command_line(&argv).expect("encodes")).expect("UTF-16")
    }

    /// The arguments after `argv[0]` as the C runtime splits them (the
    /// 2008+ rules): `2n` backslashes and a quote are `n` backslashes and
    /// toggle quoting, `2n+1` are `n` and a literal quote, other backslashes
    /// are literal, and blanks outside quotes separate.
    fn split_args(line: &str) -> Vec<String> {
        let rest = line
            .strip_prefix('"')
            .and_then(|l| l.split_once('"'))
            .map_or("", |(_, rest)| rest);
        let chars: Vec<char> = rest.chars().collect();
        let mut args = Vec::new();
        let mut i = 0;
        loop {
            while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                i += 1;
            }
            if i == chars.len() {
                return args;
            }
            let (mut arg, mut quoted) = (String::new(), false);
            while i < chars.len() && (quoted || !matches!(chars[i], ' ' | '\t')) {
                let run = chars[i..].iter().take_while(|&&c| c == '\\').count();
                if run > 0 && chars.get(i + run) == Some(&'"') {
                    arg.extend(std::iter::repeat_n('\\', run / 2));
                    i += run;
                    if run % 2 == 1 {
                        arg.push('"');
                        i += 1;
                    }
                } else if run > 0 {
                    arg.extend(std::iter::repeat_n('\\', run));
                    i += run;
                } else if chars[i] == '"' {
                    quoted = !quoted;
                    i += 1;
                } else {
                    arg.push(chars[i]);
                    i += 1;
                }
            }
            args.push(arg);
        }
    }

    #[test]
    fn the_program_is_quoted_and_plain_arguments_are_not() {
        assert_eq!(
            line(&["C:\\Windows\\system32\\cmd.exe", "/c", "start", "", "a.exe"]),
            r#""C:\Windows\system32\cmd.exe" /c start "" a.exe"#
        );
        assert_eq!(
            line(&["rundll32.exe", "s.dll,Run"]),
            r#""rundll32.exe" s.dll,Run"#
        );
    }

    #[test]
    fn every_argument_round_trips_through_the_c_runtime_rules() {
        let args = [
            "",
            "plain",
            "two words",
            "tab\there",
            r#"say "hi""#,
            r"C:\dir\",
            r"C:\dir with space\",
            r#"a\\"b"#,
            r#"\""#,
            "ünïcödé ∑",
        ];
        let mut full = vec!["p.exe"];
        full.extend(args);
        assert_eq!(split_args(&line(&full)), args);
    }

    #[test]
    fn a_quote_in_the_program_name_is_refused() {
        let e = command_line(&[wide("a\"b.exe")]).expect_err("quote in argv[0]");
        assert!(matches!(e, LaunchError::Invalid(_)));
    }

    #[test]
    fn environment_blocks_end_with_an_extra_nul() {
        assert_eq!(environment_block(&[]), [0, 0]);
        assert_eq!(
            environment_block(&[(wide("A"), wide("1")), (wide("B"), wide(""))]),
            wide("A=1\0B=\0\0")
        );
    }
}
