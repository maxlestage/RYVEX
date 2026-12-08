//! Reads what the debugger needs from 64-bit little-endian ELF files (their
//! sections and function symbols), and adds sections to them.

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHF_MERGE: u64 = 0x10;
const SHF_STRINGS: u64 = 0x20;
const SHDR: usize = 64;

/// A section header, and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entsize: u64,
}

impl Section {
    fn bytes(&self, name: u32) -> [u8; SHDR] {
        let mut h = [0u8; SHDR];
        h[0..4].copy_from_slice(&name.to_le_bytes());
        h[4..8].copy_from_slice(&self.kind.to_le_bytes());
        h[8..16].copy_from_slice(&self.flags.to_le_bytes());
        h[16..24].copy_from_slice(&self.addr.to_le_bytes());
        h[24..32].copy_from_slice(&self.offset.to_le_bytes());
        h[32..40].copy_from_slice(&self.size.to_le_bytes());
        h[40..44].copy_from_slice(&self.link.to_le_bytes());
        h[44..48].copy_from_slice(&self.info.to_le_bytes());
        h[48..56].copy_from_slice(&self.align.to_le_bytes());
        h[56..64].copy_from_slice(&self.entsize.to_le_bytes());
        h
    }
}

/// A symbol of the symbol table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub is_func: bool,
    pub global: bool,
}

fn get<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], String> {
    b.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or_else(|| "the ELF file is cut short".to_string())
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, String> {
    get::<2>(b, at).map(u16::from_le_bytes)
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, String> {
    get::<4>(b, at).map(u32::from_le_bytes)
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, String> {
    get::<8>(b, at).map(u64::from_le_bytes)
}

fn c_str(b: &[u8], at: usize) -> String {
    let s = b.get(at..).unwrap_or(&[]);
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

struct Header {
    shoff: usize,
    shnum: usize,
    shstrndx: usize,
}

fn header(elf: &[u8]) -> Result<Header, String> {
    if elf.get(..4) != Some(b"\x7fELF") || elf.get(4) != Some(&2) || elf.get(5) != Some(&1) {
        return Err("not a 64-bit little-endian ELF file".into());
    }
    if u16_at(elf, 0x3a)? as usize != SHDR {
        return Err("unexpected size of section headers".into());
    }
    Ok(Header {
        shoff: u64_at(elf, 0x28)? as usize,
        shnum: u16_at(elf, 0x3c)? as usize,
        shstrndx: u16_at(elf, 0x3e)? as usize,
    })
}

/// The sections of an ELF file, the null section first.
pub fn sections(elf: &[u8]) -> Result<Vec<Section>, String> {
    let h = header(elf)?;
    let mut raw = vec![];
    for i in 0..h.shnum {
        let at = h.shoff + i * SHDR;
        raw.push((
            u32_at(elf, at)?,
            Section {
                name: String::new(),
                kind: u32_at(elf, at + 4)?,
                flags: u64_at(elf, at + 8)?,
                addr: u64_at(elf, at + 16)?,
                offset: u64_at(elf, at + 24)?,
                size: u64_at(elf, at + 32)?,
                link: u32_at(elf, at + 40)?,
                info: u32_at(elf, at + 44)?,
                align: u64_at(elf, at + 48)?,
                entsize: u64_at(elf, at + 56)?,
            },
        ));
    }
    let names = raw.get(h.shstrndx).map(|s| s.1.offset as usize).ok_or("no table of section names")?;
    Ok(raw
        .into_iter()
        .map(|(name, mut s)| {
            s.name = c_str(elf, names + name as usize);
            s
        })
        .collect())
}

/// The bytes of a section.
pub fn section_data<'a>(elf: &'a [u8], s: &Section) -> Result<&'a [u8], String> {
    elf.get(s.offset as usize..(s.offset + s.size) as usize).ok_or_else(|| format!("{} is out of the file", s.name))
}

/// The symbols of the symbol table.
pub fn symbols(elf: &[u8]) -> Result<Vec<Symbol>, String> {
    let secs = sections(elf)?;
    let Some(symtab) = secs.iter().find(|s| s.kind == SHT_SYMTAB) else { return Ok(vec![]) };
    let strtab = secs.get(symtab.link as usize).ok_or("the symbol table has no names")?;
    let data = section_data(elf, symtab)?;
    let mut out = vec![];
    for at in (24..data.len()).step_by(24) {
        let name = u32_at(data, at)?;
        let info = data[at + 4];
        out.push(Symbol {
            name: c_str(elf, strtab.offset as usize + name as usize),
            value: u64_at(data, at + 8)?,
            size: u64_at(data, at + 16)?,
            is_func: info & 0xf == 2,
            global: info >> 4 == 1,
        });
    }
    Ok(out)
}

/// Adds sections that are not loaded (debugging information) to an ELF file.
/// The table of section names and the table of sections are written again
/// at the end of the file.
pub fn add_sections(elf: &[u8], new: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let h = header(elf)?;
    let mut secs = sections(elf)?;
    // The table of sections is usually last: it is dropped and written again.
    let end = h.shoff + h.shnum * SHDR;
    let mut out = if end == elf.len() { elf[..h.shoff].to_vec() } else { elf.to_vec() };
    for &(name, data) in new {
        let strings = name == ".debug_str" || name == ".debug_line_str";
        secs.push(Section {
            name: name.into(),
            kind: SHT_PROGBITS,
            flags: if strings { SHF_MERGE | SHF_STRINGS } else { 0 },
            addr: 0,
            offset: out.len() as u64,
            size: data.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: strings as u64,
        });
        out.extend_from_slice(data);
    }
    let mut names = vec![0u8];
    let mut name_at = vec![];
    for s in &secs {
        if s.name.is_empty() {
            name_at.push(0);
            continue;
        }
        name_at.push(names.len() as u32);
        names.extend_from_slice(s.name.as_bytes());
        names.push(0);
    }
    let shstr = secs.get_mut(h.shstrndx).ok_or("no table of section names")?;
    shstr.offset = out.len() as u64;
    shstr.size = names.len() as u64;
    out.extend_from_slice(&names);
    out.resize(out.len().next_multiple_of(8), 0);
    let shoff = out.len() as u64;
    for (s, &name) in secs.iter().zip(&name_at) {
        out.extend_from_slice(&s.bytes(name));
    }
    out[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    let shnum = u16::try_from(secs.len()).map_err(|_| "too many sections")?;
    out[0x3c..0x3e].copy_from_slice(&shnum.to_le_bytes());
    Ok(out)
}
