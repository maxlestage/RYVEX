//! Reads what the debugger needs from ELF files (their class, byte order and
//! machine, their sections and function symbols), and adds sections to them.
//!
//! Both classes (32 and 64 bits) and both byte orders are read and written:
//! those of every ELF target of RYVEX.

use crate::dwarf::Format;

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHF_MERGE: u64 = 0x10;
const SHF_STRINGS: u64 = 0x20;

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

/// A symbol of the symbol table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub is_func: bool,
    pub global: bool,
}

/// The identity of an ELF file: its class, its byte order and its machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident {
    pub class64: bool,
    pub big_endian: bool,
    /// `e_machine`: 62 x86-64, 183 AArch64, 243 RISC-V, 258 LoongArch, 21
    /// PowerPC64, 8 MIPS, 22 s390x, 43 SPARC V9, 3 i386.
    pub machine: u16,
}

impl Ident {
    /// The shape of the DWARF numbers for this file.
    pub fn format(self) -> Format {
        Format { address_size: if self.class64 { 8 } else { 4 }, big_endian: self.big_endian }
    }

    fn shdr(self) -> usize {
        if self.class64 { 64 } else { 40 }
    }

    fn sym(self) -> usize {
        if self.class64 { 24 } else { 16 }
    }
}

/// Reads the numbers of one file.
#[derive(Clone, Copy)]
struct Get<'a> {
    b: &'a [u8],
    big: bool,
}

impl Get<'_> {
    fn n(self, at: usize, size: usize) -> Result<u64, String> {
        let s = self.b.get(at..at + size).ok_or_else(|| "the ELF file is cut short".to_string())?;
        let fold = |x: u64, &d: &u8| x << 8 | d as u64;
        Ok(if self.big { s.iter().fold(0, fold) } else { s.iter().rev().fold(0, fold) })
    }

    fn u16(self, at: usize) -> Result<u16, String> {
        self.n(at, 2).map(|x| x as u16)
    }

    fn u32(self, at: usize) -> Result<u32, String> {
        self.n(at, 4).map(|x| x as u32)
    }
}

/// Writes a number of `size` bytes at `at`.
fn put(out: &mut [u8], at: usize, size: usize, x: u64, big: bool) {
    for i in 0..size {
        let byte = (x >> (8 * i)) as u8;
        out[if big { at + size - 1 - i } else { at + i }] = byte;
    }
}

fn c_str(b: &[u8], at: usize) -> String {
    let s = b.get(at..).unwrap_or(&[]);
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

/// The class, byte order and machine of an ELF file.
pub fn ident(elf: &[u8]) -> Result<Ident, String> {
    if elf.get(..4) != Some(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let class64 = match elf.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err("an ELF file of unknown class".into()),
    };
    let big_endian = match elf.get(5) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err("an ELF file of unknown byte order".into()),
    };
    let machine = Get { b: elf, big: big_endian }.u16(18)?;
    Ok(Ident { class64, big_endian, machine })
}

struct Header {
    id: Ident,
    shoff: usize,
    shnum: usize,
    shstrndx: usize,
}

impl Header {
    /// Where the fields of the header that tell the sections are.
    fn places(&self) -> (usize, usize, usize) {
        // (e_shoff, e_shentsize, e_shnum); e_shstrndx follows e_shnum.
        if self.id.class64 { (0x28, 0x3a, 0x3c) } else { (0x20, 0x2e, 0x30) }
    }
}

fn header(elf: &[u8]) -> Result<Header, String> {
    let id = ident(elf)?;
    let g = Get { b: elf, big: id.big_endian };
    let mut h = Header { id, shoff: 0, shnum: 0, shstrndx: 0 };
    let (shoff, shentsize, shnum) = h.places();
    if g.u16(shentsize)? as usize != id.shdr() {
        return Err("unexpected size of section headers".into());
    }
    h.shoff = g.n(shoff, if id.class64 { 8 } else { 4 })? as usize;
    h.shnum = g.u16(shnum)? as usize;
    h.shstrndx = g.u16(shnum + 2)? as usize;
    Ok(h)
}

/// (offset, size) of each field of a section header, in order: name, type,
/// flags, addr, offset, size, link, info, addralign, entsize.
fn shdr_fields(class64: bool) -> [(usize, usize); 10] {
    if class64 {
        [(0, 4), (4, 4), (8, 8), (16, 8), (24, 8), (32, 8), (40, 4), (44, 4), (48, 8), (56, 8)]
    } else {
        [(0, 4), (4, 4), (8, 4), (12, 4), (16, 4), (20, 4), (24, 4), (28, 4), (32, 4), (36, 4)]
    }
}

impl Section {
    fn bytes(&self, name: u32, id: Ident) -> Vec<u8> {
        let mut h = vec![0u8; id.shdr()];
        let values = [
            name as u64,
            self.kind as u64,
            self.flags,
            self.addr,
            self.offset,
            self.size,
            self.link as u64,
            self.info as u64,
            self.align,
            self.entsize,
        ];
        for ((at, size), x) in shdr_fields(id.class64).into_iter().zip(values) {
            put(&mut h, at, size, x, id.big_endian);
        }
        h
    }
}

/// The sections of an ELF file, the null section first.
pub fn sections(elf: &[u8]) -> Result<Vec<Section>, String> {
    let h = header(elf)?;
    let g = Get { b: elf, big: h.id.big_endian };
    let mut raw = vec![];
    for i in 0..h.shnum {
        let at = h.shoff + i * h.id.shdr();
        let mut v = [0u64; 10];
        for (x, (off, size)) in v.iter_mut().zip(shdr_fields(h.id.class64)) {
            *x = g.n(at + off, size)?;
        }
        raw.push((
            v[0] as u32,
            Section {
                name: String::new(),
                kind: v[1] as u32,
                flags: v[2],
                addr: v[3],
                offset: v[4],
                size: v[5],
                link: v[6] as u32,
                info: v[7] as u32,
                align: v[8],
                entsize: v[9],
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
    let id = ident(elf)?;
    let secs = sections(elf)?;
    let Some(symtab) = secs.iter().find(|s| s.kind == SHT_SYMTAB) else { return Ok(vec![]) };
    let strtab = secs.get(symtab.link as usize).ok_or("the symbol table has no names")?;
    let data = section_data(elf, symtab)?;
    let g = Get { b: data, big: id.big_endian };
    let mut out = vec![];
    let n = id.sym();
    for at in (n..data.len().saturating_sub(n - 1)).step_by(n) {
        let name = g.u32(at)?;
        // ELF64: name, info, other, shndx, value, size; ELF32: name, value, size, info.
        let (info, value, size) = if id.class64 {
            (data[at + 4], g.n(at + 8, 8)?, g.n(at + 16, 8)?)
        } else {
            (data[at + 12], g.n(at + 4, 4)?, g.n(at + 8, 4)?)
        };
        out.push(Symbol {
            name: c_str(elf, strtab.offset as usize + name as usize),
            value,
            size,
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
    let id = h.id;
    let mut secs = sections(elf)?;
    // The table of sections is usually last: it is dropped and written again.
    let end = h.shoff + h.shnum * id.shdr();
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
        out.extend_from_slice(&s.bytes(name, id));
    }
    let (shoff_at, _, shnum_at) = h.places();
    put(&mut out, shoff_at, if id.class64 { 8 } else { 4 }, shoff, id.big_endian);
    let shnum = u16::try_from(secs.len()).map_err(|_| "too many sections")?;
    put(&mut out, shnum_at, 2, shnum as u64, id.big_endian);
    Ok(out)
}
