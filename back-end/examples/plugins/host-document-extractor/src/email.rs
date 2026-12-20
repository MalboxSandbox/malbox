//! RFC 5322 email: attachments, nested messages and password harvesting.

use crate::{Job, Parse};
use mail_parser::MessageParser;
use malbox::prelude::*;
use malbox_plugin_extraction::sink::Outcome;
use regex::Regex;

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let Some(message) = MessageParser::default().parse(&data) else {
        return Ok(Err("not an email message".into()));
    };
    let addr = |list: Option<mail_parser::AddressList>| {
        list.and_then(|l| l.first())
            .and_then(|m| m.address().map(str::to_owned))
    };
    let facts = [
        ("From", addr(message.from())),
        ("To", addr(message.to())),
        ("Subject", message.subject().map(str::to_owned)),
        ("Date", message.date().map(|d| d.to_rfc3339())),
        ("Message-ID", message.message_id().map(str::to_owned)),
    ];
    job.kv.extend(
        facts
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v))),
    );

    for (n, part) in message.attachments().enumerate() {
        let (name, bytes) = if let Some(nested) = part.nested() {
            let stem = nested
                .subject()
                .filter(|s| !s.trim().is_empty())
                .map_or_else(
                    || format!("attachment_{n}"),
                    |s| s.replace(['/', '\\'], "_"),
                );
            (format!("{stem}.eml"), nested.raw().to_vec())
        } else {
            let name = part
                .attachment_name()
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!("attachment_{n}.bin"), str::to_owned);
            (name, part.decoded().into_owned())
        };
        if job.push_embedded(&name, bytes)? == Outcome::Stop {
            break;
        }
    }

    let mut text = message
        .body_text(0)
        .map_or_default(std::borrow::Cow::into_owned);
    if let Some(html) = message.body_html(0) {
        let tags = Regex::new("<[^>]+>").expect("static regex");
        text.push('\n');
        text.push_str(&tags.replace_all(&html, " "));
    }
    job.share_passwords(&text)?;
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;

    #[test]
    fn attachment_and_harvested_password() {
        let eml = "From: a@example.com\r\nTo: b@example.com\r\nSubject: invoice\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n\
--XX\r\nContent-Type: text/plain\r\n\r\npassword: abc123\r\n\
--XX\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"doc.zip\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nUEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==\r\n--XX--\r\n";
        let out = run_on("document/email", "m.eml", eml.as_bytes());
        assert!(out.artifact("doc.zip").is_some(), "{:?}", out.artifacts);
        let shared = out
            .messages
            .iter()
            .find(|m| m.result_name == "malbox.shared")
            .expect("shared message");
        let text = String::from_utf8_lossy(&shared.data);
        assert!(text.contains("\"passwords\""), "{text}");
        assert!(text.contains("abc123"), "{text}");
    }
}
