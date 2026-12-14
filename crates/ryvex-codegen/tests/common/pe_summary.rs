//! What a Windows executable (PE32+) is made of, read from its headers, to
//! compare the images of two linkers: its machine, its sections, its
//! directories, its imports and the functions of its `.pdata`.

use std::collections::{BTreeMap, BTreeSet};

/// What an image is made of, as the two linkers are compared.
#[derive(Debug, PartialEq)]
pub struct Summary {
    pub machine: u16,
    pub sections: Vec<String>,
    /// The directories present (export, import, resources, exceptions...).
    pub directories: Vec<usize>,
    /// What each library gives, its name in lower case.
    pub imports: BTreeMap<String, BTreeSet<String>>,
    /// The functions of `.pdata`.
    pub functions: u32,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Reads an image; panics on what is not one.
pub fn summary(b: &[u8]) -> Summary {
    let pe = u32_at(b, 0x3c) as usize;
    assert_eq!(&b[pe..pe + 4], b"PE\0\0");
    let machine = u16_at(b, pe + 4);
    let n = u16_at(b, pe + 6) as usize;
    let opt = pe + 24;
    assert_eq!(u16_at(b, opt), 0x20b, "PE32+");
    let headers: Vec<(String, u32, u32, u32)> = (0..n)
        .map(|i| {
            let h = &b[opt + 240 + 40 * i..];
            let name = String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string();
            (name, u32_at(h, 12), u32_at(h, 8), u32_at(h, 20))
        })
        .collect();
    let at = |rva: u32| -> &[u8] {
        let h = headers.iter().find(|h| (h.1..h.1 + h.2).contains(&rva)).expect("an address in a section");
        &b[(h.3 + rva - h.1) as usize..]
    };
    let string = |rva: u32| -> String {
        let s = at(rva);
        String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).into_owned()
    };
    let directory = |i: usize| (u32_at(b, opt + 112 + 8 * i), u32_at(b, opt + 116 + 8 * i));
    let mut imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut d = directory(1).0;
    while u32_at(at(d), 16) != 0 {
        let (lookup, dll) = (u32_at(at(d), 0), string(u32_at(at(d), 12)).to_lowercase());
        for i in 0.. {
            let entry = u64::from_le_bytes(at(lookup + 8 * i)[..8].try_into().unwrap());
            if entry == 0 {
                break;
            }
            let name = if entry >> 63 == 1 { format!("#{}", entry & 0xffff) } else { string(entry as u32 + 2) };
            imports.entry(dll.clone()).or_default().insert(name);
        }
        d += 20;
    }
    Summary {
        machine,
        sections: headers.iter().map(|h| h.0.clone()).collect(),
        directories: (0..16).filter(|&i| directory(i).1 != 0).collect(),
        imports,
        functions: directory(3).1 / if machine == 0xaa64 { 8 } else { 12 },
    }
}
