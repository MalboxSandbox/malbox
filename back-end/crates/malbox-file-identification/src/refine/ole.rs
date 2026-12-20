//! OLE compound file checks: the root storage CLSID names the application
//! of a generic OLE file, and per-format flags reveal encrypted Office
//! documents (AL4's CLSID lookup and msoffcrypto check).

use std::io::{Cursor, Read};

use super::Facts;

/// Root storage CLSIDs of known applications (AL4's
/// `OLE_CLSID_GUIDs`, types renamed to the Malbox taxonomy).
pub(crate) const CLSID_TYPES: [(&str, &str); 28] = [
    (
        "00020803-0000-0000-C000-000000000046",
        "document/office/word",
    ),
    (
        "00020900-0000-0000-C000-000000000046",
        "document/office/word",
    ),
    (
        "00020901-0000-0000-C000-000000000046",
        "document/office/word",
    ),
    (
        "00020906-0000-0000-C000-000000000046",
        "document/office/word",
    ),
    (
        "00020907-0000-0000-C000-000000000046",
        "document/office/word",
    ),
    (
        "00020C01-0000-0000-C000-000000000046",
        "document/office/excel",
    ),
    (
        "00020821-0000-0000-C000-000000000046",
        "document/office/excel",
    ),
    (
        "00020820-0000-0000-C000-000000000046",
        "document/office/excel",
    ),
    (
        "00020810-0000-0000-C000-000000000046",
        "document/office/excel",
    ),
    (
        "00021A14-0000-0000-C000-000000000046",
        "document/office/visio",
    ),
    (
        "0002CE02-0000-0000-C000-000000000046",
        "document/office/equation",
    ),
    (
        "0003000A-0000-0000-C000-000000000046",
        "document/office/paintbrush",
    ),
    (
        "0003000C-0000-0000-C000-000000000046",
        "document/office/package",
    ),
    (
        "000C1084-0000-0000-C000-000000000046",
        "installer/windows/msi",
    ),
    (
        "00020D0B-0000-0000-C000-000000000046",
        "document/office/email",
    ),
    (
        "29130400-2EED-1069-BF5D-00DD011186B7",
        "document/office/wordpro",
    ),
    (
        "46E31370-3F7A-11CE-BED6-00AA00611080",
        "document/office/word",
    ),
    (
        "5512D110-5CC6-11CF-8D67-00AA00BDCE1D",
        "document/office/word",
    ),
    (
        "5512D11A-5CC6-11CF-8D67-00AA00BDCE1D",
        "document/office/word",
    ),
    (
        "5512D11C-5CC6-11CF-8D67-00AA00BDCE1D",
        "document/office/word",
    ),
    (
        "64818D10-4F9B-11CF-86EA-00AA00B929E8",
        "document/office/powerpoint",
    ),
    (
        "64818D11-4F9B-11CF-86EA-00AA00B929E8",
        "document/office/powerpoint",
    ),
    (
        "11943940-36DE-11CF-953E-00C0A84029E9",
        "document/office/word",
    ),
    ("B801CA65-A1FC-11D0-85AD-444553540000", "document/pdf"),
    (
        "A25250C4-50C1-11D3-8EA3-0090271BECDD",
        "document/office/wordperfect",
    ),
    (
        "C62A69F0-16DC-11CE-9E98-00AA00574A4F",
        "document/office/word",
    ),
    (
        "F4754C9B-64F5-4B40-8AF4-679732AC0607",
        "document/office/word",
    ),
    (
        "BDD1F04B-858B-11D1-B16A-00C0F0283628",
        "document/office/word",
    ),
];

const PROTECTED: &str = "document/office/passwordprotected";

/// `fEncrypted` in the Word FIB flags at offset 0x0A.
const WORD_ENCRYPTED: u16 = 0x0100;
/// BIFF record types.
const BIFF_EOF: u16 = 0x000A;
const BIFF_FILEPASS: u16 = 0x002F;
/// `headerToken` of the `CurrentUserAtom` of an encrypted presentation.
const PPT_ENCRYPTED_TOKEN: u32 = 0xF3D1_C4DF;

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    matches!(
        facts.artifact_type,
        "document/office/ole"
            | "document/office/word"
            | "document/office/excel"
            | "document/office/powerpoint"
            | "installer/windows/msi"
    )
}

pub(super) fn refine(data: &[u8], facts: &Facts<'_>) -> Option<String> {
    let mut file = cfb::CompoundFile::open(Cursor::new(data)).ok()?;
    let mut current = facts.artifact_type;
    if current == "document/office/ole" {
        let clsid = file
            .root_entry()
            .clsid()
            .hyphenated()
            .to_string()
            .to_uppercase();
        if let Some((_, t)) = CLSID_TYPES.iter().find(|(id, _)| *id == clsid) {
            current = t;
        } else if clsid.bytes().all(|b| b == b'0' || b == b'-') && file.exists("/Details") {
            return Some("quarantine/mcafee".to_string());
        }
    }
    let encrypted = file.exists("/EncryptedPackage")
        || match current {
            "document/office/word" => word_encrypted(&mut file),
            "document/office/excel" => excel_encrypted(&mut file),
            "document/office/powerpoint" => ppt_encrypted(&mut file),
            _ => false,
        };
    let refined = if encrypted { PROTECTED } else { current };
    (refined != facts.artifact_type).then(|| refined.to_string())
}

type Ole<'a> = cfb::CompoundFile<Cursor<&'a [u8]>>;

/// The first `n` bytes of a stream, if it exists and is that long.
fn stream_prefix(file: &mut Ole<'_>, path: &str, n: usize) -> Option<Vec<u8>> {
    let mut stream = file.open_stream(path).ok()?;
    let mut buf = vec![0; n];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn word_encrypted(file: &mut Ole<'_>) -> bool {
    stream_prefix(file, "/WordDocument", 0x0C)
        .is_some_and(|b| u16::from_le_bytes([b[0x0A], b[0x0B]]) & WORD_ENCRYPTED != 0)
}

fn excel_encrypted(file: &mut Ole<'_>) -> bool {
    let Ok(mut stream) = file.open_stream("/Workbook") else {
        return false;
    };
    let mut header = [0u8; 4];
    while stream.read_exact(&mut header).is_ok() {
        let kind = u16::from_le_bytes([header[0], header[1]]);
        let len = u16::from_le_bytes([header[2], header[3]]);
        match kind {
            BIFF_FILEPASS => return true,
            BIFF_EOF => return false,
            _ => {}
        }
        if std::io::copy(
            &mut (&mut stream).take(u64::from(len)),
            &mut std::io::sink(),
        )
        .is_err()
        {
            return false;
        }
    }
    false
}

fn ppt_encrypted(file: &mut Ole<'_>) -> bool {
    stream_prefix(file, "/Current User", 16)
        .is_some_and(|b| u32::from_le_bytes([b[12], b[13], b[14], b[15]]) == PPT_ENCRYPTED_TOKEN)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn ole(clsid: Option<&str>, streams: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create cfb");
        if let Some(id) = clsid {
            file.set_storage_clsid("/", uuid::Uuid::parse_str(id).expect("uuid"))
                .expect("set clsid");
        }
        for (path, data) in streams {
            file.create_stream(path)
                .expect("create stream")
                .write_all(data)
                .expect("write stream");
        }
        file.flush().expect("flush");
        file.into_inner().into_inner()
    }

    fn run(data: &[u8], artifact_type: &str) -> Option<String> {
        let facts = Facts {
            artifact_type,
            mime: "application/x-ole-storage",
            description: "Composite Document File V2 Document",
        };
        assert!(applies(&facts), "{artifact_type}");
        refine(data, &facts)
    }

    #[test]
    fn encrypted_package_is_password_protected() {
        let data = ole(None, &[("/EncryptedPackage", b"x")]);
        assert_eq!(
            run(&data, "document/office/ole").as_deref(),
            Some(PROTECTED)
        );
    }

    #[test]
    fn clsid_names_the_application() {
        let data = ole(Some("00020906-0000-0000-C000-000000000046"), &[]);
        assert_eq!(
            run(&data, "document/office/ole").as_deref(),
            Some("document/office/word")
        );
        let plain = ole(None, &[("/Data", b"x")]);
        assert_eq!(run(&plain, "document/office/ole"), None);
        let mcafee = ole(None, &[("/Details", b"x")]);
        assert_eq!(
            run(&mcafee, "document/office/ole").as_deref(),
            Some("quarantine/mcafee")
        );
    }

    #[test]
    fn word_flag() {
        let mut fib = [0u8; 0x20];
        assert_eq!(
            run(
                &ole(None, &[("/WordDocument", &fib)]),
                "document/office/word"
            ),
            None
        );
        fib[0x0B] = 0x01;
        assert_eq!(
            run(
                &ole(None, &[("/WordDocument", &fib)]),
                "document/office/word"
            )
            .as_deref(),
            Some(PROTECTED)
        );
    }

    #[test]
    fn excel_filepass() {
        let record = |kind: u16, body: &[u8]| {
            let mut r = kind.to_le_bytes().to_vec();
            r.extend(u16::try_from(body.len()).expect("short").to_le_bytes());
            r.extend(body);
            r
        };
        let mut plain = record(0x0809, &[0; 16]);
        plain.extend(record(BIFF_EOF, &[]));
        assert_eq!(
            run(
                &ole(None, &[("/Workbook", &plain)]),
                "document/office/excel"
            ),
            None
        );
        let mut encrypted = record(0x0809, &[0; 16]);
        encrypted.extend(record(BIFF_FILEPASS, &[0; 6]));
        encrypted.extend(record(BIFF_EOF, &[]));
        assert_eq!(
            run(
                &ole(None, &[("/Workbook", &encrypted)]),
                "document/office/excel"
            )
            .as_deref(),
            Some(PROTECTED)
        );
    }

    #[test]
    fn powerpoint_token() {
        let mut atom = [0u8; 20];
        assert_eq!(
            run(
                &ole(None, &[("/Current User", &atom)]),
                "document/office/powerpoint"
            ),
            None
        );
        atom[12..16].copy_from_slice(&PPT_ENCRYPTED_TOKEN.to_le_bytes());
        assert_eq!(
            run(
                &ole(None, &[("/Current User", &atom)]),
                "document/office/powerpoint"
            )
            .as_deref(),
            Some(PROTECTED)
        );
    }
}
