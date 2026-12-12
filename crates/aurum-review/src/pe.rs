// SPDX-License-Identifier: GPL-3.0-only

//! Just enough of the PE/COFF format to list the DLLs a Windows executable
//! imports, from Microsoft's published PE format specification: the DOS
//! header's `e_lfanew`, the COFF header, the optional header's data
//! directories, the section table, and the import directory table.
//! Delay-loaded imports are listed too.

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk::<2>()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk::<4>()?) as usize)
}

/// Section table: (virtual address, virtual size, raw offset, raw size).
fn sections(b: &[u8], coff: usize) -> Option<Vec<(usize, usize, usize, usize)>> {
    let count = u16_at(b, coff + 2)?;
    let opt_size = u16_at(b, coff + 16)?;
    let table = coff + 20 + opt_size;
    (0..count)
        .map(|i| {
            let s = table + i * 40;
            Some((
                u32_at(b, s + 12)?,
                u32_at(b, s + 8)?,
                u32_at(b, s + 20)?,
                u32_at(b, s + 16)?,
            ))
        })
        .collect()
}

fn rva_to_offset(secs: &[(usize, usize, usize, usize)], rva: usize) -> Option<usize> {
    secs.iter().find_map(|&(va, vsize, raw, rsize)| {
        let size = vsize.max(rsize);
        (rva >= va && rva < va.checked_add(size)?).then(|| raw + (rva - va))
    })
}

fn c_string(b: &[u8], at: usize) -> Option<String> {
    let rest = b.get(at..)?;
    let end = rest.iter().take(260).position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(rest.get(..end)?).into_owned())
}

/// The names of every DLL in the import and delay-import tables, or `None`
/// if the file is not a PE image this reader understands.
pub fn imported_dlls(b: &[u8]) -> Option<Vec<String>> {
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(b, 0x3c)?;
    if b.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let opt = coff + 20;
    // Data directories start at 96 (PE32) or 112 (PE32+).
    let dirs = match u16_at(b, opt)? {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return None,
    };
    let secs = sections(b, coff)?;
    let mut out = Vec::new();
    // Directory 1 is imports (20-byte entries, name at +12); 13 is delay
    // imports (32-byte entries, name at +4).
    for (dir, entry, name_at) in [(1usize, 20usize, 12usize), (13, 32, 4)] {
        let rva = u32_at(b, dirs + dir * 8)?;
        if rva == 0 {
            continue;
        }
        let mut at = rva_to_offset(&secs, rva)?;
        for _ in 0..4096 {
            let name_rva = u32_at(b, at + name_at)?;
            if name_rva == 0 {
                break;
            }
            out.push(c_string(b, rva_to_offset(&secs, name_rva)?)?);
            at += entry;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// A hand-built PE32+ image: one section at RVA 0x1000, file offset
    /// 0x200, holding one import descriptor for "WS2_32.dll".
    fn image() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        let dirs = opt + 112;
        b[dirs + 8..dirs + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = opt + 240;
        b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // Descriptor at 0x200, name at RVA 0x1100 (offset 0x300).
        b[0x200 + 12..0x200 + 16].copy_from_slice(&0x1100u32.to_le_bytes());
        b[0x300..0x30a].copy_from_slice(b"WS2_32.dll");
        b
    }

    #[test]
    fn lists_imports() {
        assert_eq!(
            imported_dlls(&image()).unwrap(),
            vec!["WS2_32.dll".to_owned()]
        );
    }

    #[test]
    fn rejects_other_files() {
        assert!(imported_dlls(b"\x7fELF").is_none());
        let mut truncated = image();
        truncated.truncate(0x90);
        assert!(imported_dlls(&truncated).is_none());
    }
}
