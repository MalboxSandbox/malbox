//! DOS/PE header check (AL4's `dos_ident`): files libmagic calls an
//! MS-DOS executable are often PE files with an unusual stub.

use std::sync::LazyLock;

use regex::Regex;

use super::Facts;

static MS_DOS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?i)^ms-dos executable").expect("valid regex"));

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    facts.artifact_type == "executable/windows/dos"
        || (facts.artifact_type == "executable/windows/pe32" && MS_DOS.is_match(facts.description))
}

#[expect(clippy::unnecessary_wraps, reason = "shared refiner signature")]
pub(super) fn refine(data: &[u8], _: &Facts<'_>) -> Option<String> {
    Some(pe_type(data).unwrap_or_else(|| "executable/windows/dos".to_string()))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn pe_type(data: &[u8]) -> Option<String> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(data.get(0x3C..0x40)?.try_into().ok()?);
    let lfanew = usize::try_from(lfanew).ok()?;
    if data.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let width = match u16_at(data, lfanew + 4)? {
        0x014C => 32,
        0x8664 => 64,
        _ => return None,
    };
    let characteristics = u16_at(data, lfanew + 22)?;
    let kind = if characteristics & 0x2000 != 0 {
        "dll"
    } else if characteristics & 0x0002 != 0 {
        "pe"
    } else {
        return None;
    };
    Some(format!("executable/windows/{kind}{width}"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal MZ/PE header with the given machine and characteristics.
    pub(crate) fn pe(machine: u16, characteristics: u16) -> Vec<u8> {
        let mut data = vec![0u8; 0x80 + 24];
        data[..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        data[0x96..0x98].copy_from_slice(&characteristics.to_le_bytes());
        data
    }

    #[test]
    fn header_combinations() {
        let facts = Facts {
            artifact_type: "executable/windows/pe32",
            mime: "application/x-dosexec",
            description: "MS-DOS executable",
        };
        assert!(applies(&facts));
        let cases = [
            (0x014C, 0x0002, "executable/windows/pe32"),
            (0x8664, 0x0002, "executable/windows/pe64"),
            (0x014C, 0x2002, "executable/windows/dll32"),
            (0x8664, 0x2000, "executable/windows/dll64"),
            (0x014C, 0x0000, "executable/windows/dos"),
            (0x01C4, 0x0002, "executable/windows/dos"),
        ];
        for (machine, ch, want) in cases {
            assert_eq!(
                refine(&pe(machine, ch), &facts).as_deref(),
                Some(want),
                "{machine:#x} {ch:#x}"
            );
        }
        let mut not_pe = vec![0u8; 0x40];
        not_pe[..2].copy_from_slice(b"MZ");
        assert_eq!(
            refine(&not_pe, &facts).as_deref(),
            Some("executable/windows/dos")
        );
        let pe32 = Facts {
            description: "PE32 executable (GUI) Intel 80386",
            ..facts
        };
        assert!(!applies(&pe32));
    }
}
