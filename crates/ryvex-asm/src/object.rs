//! An object of ELF to link: what an assembled file becomes, written,
//! read again and joined to the object of another part of its unit.

use crate::Machine;
use std::collections::HashMap;

pub const PROGBITS: u32 = 1;
const SYMTAB: u32 = 2;
const STRTAB: u32 = 3;
const RELA: u32 = 4;
pub const NOTE: u32 = 7;
pub const NOBITS: u32 = 8;
const REL: u32 = 9;
pub const INIT_ARRAY: u32 = 14;
pub const FINI_ARRAY: u32 = 15;
pub const PREINIT_ARRAY: u32 = 16;
const GROUP: u32 = 17;
const LARGE_SYMTAB: u32 = 18;
pub const X86_UNWIND: u32 = 0x7000_0001;

pub const WRITE: u64 = 1;
pub const ALLOC: u64 = 2;
pub const EXEC: u64 = 4;
pub const MERGE: u64 = 0x10;
pub const STRINGS: u64 = 0x20;
const INFO_LINK: u64 = 0x40;
pub const LINK_ORDER: u64 = 0x80;
const IN_GROUP: u64 = 0x200;
pub const TLS: u64 = 0x400;
pub const RETAIN: u64 = 0x20_0000;
pub const LARGE: u64 = 0x1000_0000;
pub const EXCLUDE: u64 = 0x8000_0000;

pub const LOCAL: u8 = 0;
pub const GLOBAL: u8 = 1;
pub const WEAK: u8 = 2;
pub const UNIQUE: u8 = 10;

/// The kinds of symbols.
pub const KIND_FUNC: u8 = 2;
pub const KIND_SECTION: u8 = 3;
pub const KIND_FILE: u8 = 4;
pub const KIND_TLS: u8 = 6;
pub const KIND_IFUNC: u8 = 10;

/// The name of the places that relocations of RISC-V are to and that the
/// text gives no name: there may be many of them.
pub const PLACE: &str = ".L0 ";

#[derive(Clone, Debug, PartialEq)]
pub struct Object {
    pub machine: Machine,
    /// The flags of the header, which some machines give a meaning.
    pub flags: u32,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub groups: Vec<Group>,
    /// The symbols and the names with a version `.symver` gives them, that
    /// [`Object::finish`] writes in the table.
    pub versions: Vec<(String, String)>,
    /// What it takes for symbols of the other parts of a unit.
    pub equal: Vec<Equal>,
    /// What directives say of symbols that it neither has nor uses: another
    /// part may.
    pub said: Vec<Symbol>,
}

/// The number of the machine in the header (`e_machine`).
pub fn elf_machine(machine: Machine) -> u16 {
    match machine {
        Machine::X86_64 => 62,
        Machine::I686 => 3,
        Machine::Aarch64 => 183,
        Machine::Riscv64 | Machine::Riscv32 => 243,
    }
}

/// Another name (`.set name, of + number`) of a symbol that is not in the
/// object: another part of the unit may define it.
#[derive(Clone, Debug, PartialEq)]
pub struct Equal {
    pub symbol: Symbol,
    pub of: String,
    pub number: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Section {
    pub name: String,
    /// `sh_type` and `sh_flags`, but for the flag of the groups.
    pub kind: u32,
    pub flags: u64,
    pub entry: u64,
    pub align: u64,
    /// Without bytes of its own for `.bss`, which `size` measures.
    pub bytes: Vec<u8>,
    pub size: u64,
    pub relocs: Vec<Reloc>,
    pub group: Option<usize>,
    /// The section whose place this one follows (the flag `o`).
    pub follows: Option<usize>,
}

/// Sections the linker keeps or leaves out together.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    /// The symbol that names it.
    pub symbol: usize,
    pub comdat: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Place {
    #[default]
    Undefined,
    Absolute,
    /// Given a place by the linker: the value is the alignment.
    Common,
    Section(usize),
    /// The name of a group that is no other symbol.
    Group(usize),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Symbol {
    pub name: String,
    pub place: Place,
    pub value: u64,
    pub size: u64,
    pub binding: u8,
    pub kind: u8,
    /// The visibility, and what a machine adds to it.
    pub other: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Reloc {
    pub offset: u64,
    pub kind: u32,
    pub symbol: Option<usize>,
    /// On i686, zero: the bytes hold it.
    pub addend: i64,
}

/// Bytes of ELF, whose words are of 8 or of 4 bytes.
struct Out {
    long: bool,
    bytes: Vec<u8>,
}

impl Out {
    fn half(&mut self, n: usize) {
        self.bytes.extend_from_slice(&(n as u16).to_le_bytes());
    }

    fn word(&mut self, n: u32) {
        self.bytes.extend_from_slice(&n.to_le_bytes());
    }

    /// An address or a size.
    fn wide(&mut self, n: u64) {
        let size = if self.long { 8 } else { 4 };
        self.bytes.extend_from_slice(&n.to_le_bytes()[..size]);
    }

    fn align(&mut self, to: usize) {
        self.bytes.resize(self.bytes.len().next_multiple_of(to.max(1)), 0);
    }
}

/// Names one after the other, each once.
#[derive(Default)]
struct Names {
    bytes: Vec<u8>,
    known: HashMap<String, u32>,
}

impl Names {
    fn add(&mut self, name: &str) -> u32 {
        if self.bytes.is_empty() {
            self.bytes.push(0);
        }
        if name.is_empty() {
            return 0;
        }
        *self.known.entry(name.to_string()).or_insert_with(|| {
            let at = self.bytes.len() as u32;
            self.bytes.extend_from_slice(name.as_bytes());
            self.bytes.push(0);
            at
        })
    }
}

/// A header of a section, written at the end.
struct Header {
    name: u32,
    kind: u32,
    flags: u64,
    at: usize,
    size: u64,
    link: usize,
    info: usize,
    align: u64,
    entry: u64,
}

impl Object {
    pub fn new(machine: Machine) -> Object {
        Object {
            machine,
            flags: 0,
            sections: vec![],
            symbols: vec![],
            groups: vec![],
            versions: vec![],
            equal: vec![],
            said: vec![],
        }
    }

    fn is_long(&self) -> bool {
        self.machine.word() == 8
    }

    /// The file.
    pub fn write(&self) -> Result<Vec<u8>, String> {
        let long = self.is_long();
        let mut out = Out { long, bytes: vec![0; if long { 64 } else { 52 }] };
        let mut names = Names::default();
        // The numbers of the sections: the groups, then each section and
        // its relocations.
        let mut numbers = vec![];
        let mut next = 1 + self.groups.len();
        for s in &self.sections {
            numbers.push(next);
            next += 1 + usize::from(!s.relocs.is_empty());
        }
        let (symtab, strtab) = (next, next + 1);
        if next >= 0xff00 - 3 {
            return Err("too many sections for an object of ELF".into());
        }
        // The local symbols come first.
        let mut order: Vec<usize> = (0..self.symbols.len()).collect();
        order.sort_by_key(|&i| self.symbols[i].binding != LOCAL);
        let mut symbol_number = vec![0; self.symbols.len()];
        for (n, &i) in order.iter().enumerate() {
            symbol_number[i] = n + 1;
        }
        let mut headers = vec![Header {
            name: names.add(""),
            kind: 0,
            flags: 0,
            at: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 0,
            entry: 0,
        }];
        for (g, group) in self.groups.iter().enumerate() {
            out.align(4);
            let at = out.bytes.len();
            out.word(u32::from(group.comdat));
            for (s, &n) in self.sections.iter().zip(&numbers).filter(|(s, _)| s.group == Some(g)) {
                out.word(n as u32);
                if !s.relocs.is_empty() {
                    out.word(n as u32 + 1);
                }
            }
            headers.push(Header {
                name: names.add(".group"),
                kind: GROUP,
                flags: 0,
                at,
                size: (out.bytes.len() - at) as u64,
                link: symtab,
                info: symbol_number[group.symbol],
                align: 4,
                entry: 4,
            });
        }
        let word = if long { 8 } else { 4 };
        // Whether a relocation has the number to add beside it.
        let added = self.machine != Machine::I686;
        for (s, &n) in self.sections.iter().zip(&numbers) {
            let grouped = if s.group.is_some() { IN_GROUP } else { 0 };
            if s.kind != NOBITS {
                out.align(s.align as usize);
            }
            let at = out.bytes.len();
            out.bytes.extend_from_slice(&s.bytes);
            headers.push(Header {
                name: names.add(&s.name),
                kind: s.kind,
                flags: s.flags | grouped,
                at,
                size: if s.kind == NOBITS { s.size } else { s.bytes.len() as u64 },
                link: s.follows.map_or(0, |f| numbers[f]),
                info: 0,
                align: s.align,
                entry: s.entry,
            });
            if s.relocs.is_empty() {
                continue;
            }
            out.align(word);
            let at = out.bytes.len();
            for r in &s.relocs {
                let symbol = r.symbol.map_or(0, |s| symbol_number[s]) as u64;
                out.wide(r.offset);
                if long {
                    out.wide(symbol << 32 | u64::from(r.kind));
                    out.wide(r.addend as u64);
                } else {
                    out.wide(symbol << 8 | u64::from(r.kind));
                    if added {
                        out.wide(r.addend as u64);
                    }
                }
            }
            headers.push(Header {
                name: names.add(&format!("{}{}", if added { ".rela" } else { ".rel" }, s.name)),
                kind: if added { RELA } else { REL },
                flags: INFO_LINK | grouped,
                at,
                size: (out.bytes.len() - at) as u64,
                link: symtab,
                info: n,
                align: word as u64,
                entry: if added { 3 * word } else { 2 * word } as u64,
            });
        }
        // The symbols.
        let mut strings = Names::default();
        strings.add("");
        out.align(word);
        let at = out.bytes.len();
        out.bytes.resize(at + if long { 24 } else { 16 }, 0);
        for &i in &order {
            let s = &self.symbols[i];
            let place = match s.place {
                Place::Undefined => 0,
                Place::Absolute => 0xfff1,
                Place::Common => 0xfff2,
                Place::Section(n) => numbers[n],
                Place::Group(g) => 1 + g,
            };
            out.word(strings.add(&s.name));
            if long {
                out.bytes.extend([s.binding << 4 | s.kind, s.other]);
                out.half(place);
                out.wide(s.value);
                out.wide(s.size);
            } else {
                out.wide(s.value);
                out.wide(s.size);
                out.bytes.extend([s.binding << 4 | s.kind, s.other]);
                out.half(place);
            }
        }
        headers.push(Header {
            name: names.add(".symtab"),
            kind: SYMTAB,
            flags: 0,
            at,
            size: (out.bytes.len() - at) as u64,
            link: strtab,
            info: 1 + self.symbols.iter().filter(|s| s.binding == LOCAL).count(),
            align: word as u64,
            entry: if long { 24 } else { 16 },
        });
        let last = names.add(".shstrtab");
        for (name, bytes) in [(names.add(".strtab"), &strings.bytes), (last, &names.bytes)] {
            let (at, size) = (out.bytes.len(), bytes.len() as u64);
            out.bytes.extend_from_slice(bytes);
            headers.push(Header { name, kind: STRTAB, flags: 0, at, size, link: 0, info: 0, align: 1, entry: 0 });
        }
        out.align(word);
        let table = out.bytes.len() as u64;
        for h in &headers {
            out.word(h.name);
            out.word(h.kind);
            out.wide(h.flags);
            out.wide(0);
            out.wide(h.at as u64);
            out.wide(h.size);
            out.word(h.link as u32);
            out.word(h.info as u32);
            out.wide(h.align);
            out.wide(h.entry);
        }
        // The header of the file.
        // What only the systems with the libraries of GNU know says so.
        let of_gnu = self.symbols.iter().any(|s| s.kind == KIND_IFUNC || s.binding == UNIQUE)
            || self.sections.iter().any(|s| s.flags & RETAIN != 0);
        let class = if long { 2 } else { 1 };
        let mut head = Out { long, bytes: vec![0x7f, b'E', b'L', b'F', class, 1, 1, if of_gnu { 3 } else { 0 }] };
        head.bytes.resize(16, 0);
        head.half(1);
        head.half(elf_machine(self.machine).into());
        head.word(1);
        head.wide(0);
        head.wide(0);
        head.wide(table);
        head.word(self.flags);
        head.half(if long { 64 } else { 52 });
        head.half(0);
        head.half(0);
        head.half(if long { 64 } else { 40 });
        head.half(headers.len());
        head.half(headers.len() - 1);
        out.bytes[..head.bytes.len()].copy_from_slice(&head.bytes);
        Ok(out.bytes)
    }

    /// The object of a file [`Object::write`] could have written.
    pub fn read(file: &[u8], machine: Machine) -> Result<Object, String> {
        let mut object = Object::new(machine);
        let long = object.is_long();
        let bad = || "an object of ELF that is not whole".to_string();
        let number = |at: usize, size: usize| -> Result<u64, String> {
            let bytes = file.get(at..at + size).ok_or_else(bad)?;
            Ok(bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
        };
        if file.get(..4) != Some(b"\x7fELF") {
            return Err("an object that is not of ELF".into());
        }
        let word = if long { 8 } else { 4 };
        let table = number(24 + 2 * word, word)? as usize;
        object.flags = number(24 + 3 * word, 4)? as u32;
        let (count, last) = if long { (60, 62) } else { (48, 50) };
        let (count, last) = (number(count, 2)? as usize, number(last, 2)? as usize);
        // name, kind, flags, place, size, link, info, alignment, entry
        let header = |i: usize| -> Result<[u64; 9], String> {
            let at = table + i * (16 + 6 * word);
            let w = |n: usize| number(at + 8 + n * word, word);
            let tail = at + 8 + 4 * word;
            Ok([
                number(at, 4)?,
                number(at + 4, 4)?,
                w(0)?,
                w(2)?,
                w(3)?,
                number(tail, 4)?,
                number(tail + 4, 4)?,
                number(tail + 8, word)?,
                number(tail + 8 + word, word)?,
            ])
        };
        let string = |table: usize, at: u64| -> Result<String, String> {
            let bytes = file.get(header(table)?[3] as usize + at as usize..).ok_or_else(bad)?;
            let end = bytes.iter().position(|b| *b == 0).ok_or_else(bad)?;
            Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
        };
        let mut groups = vec![];
        // Which of the sections of the object each one of the file is.
        let mut place = vec![None; count];
        for (i, place) in place.iter_mut().enumerate().skip(1) {
            let [name, kind, flags, at, size, _, _, align, entry] = header(i)?;
            let name = string(last, name)?;
            if kind as u32 == GROUP {
                groups.push(i as u64);
            }
            if matches!(kind as u32, SYMTAB | RELA | REL | GROUP) || kind as u32 == STRTAB && flags & ALLOC == 0 {
                continue;
            }
            if kind as u32 == LARGE_SYMTAB {
                return Err("too many sections".into());
            }
            let (at, len) = (at as usize, if kind as u32 == NOBITS { 0 } else { size as usize });
            *place = Some(object.sections.len());
            object.sections.push(Section {
                name,
                kind: kind as u32,
                flags: flags & !IN_GROUP,
                entry,
                align,
                bytes: file.get(at..at + len).ok_or_else(bad)?.to_vec(),
                size,
                ..Section::default()
            });
        }
        let section = |i: u64| place.get(i as usize).copied().flatten().ok_or_else(bad);
        for i in 1..count {
            let [_, kind, _, at, size, strings, ..] = header(i)?;
            if kind as u32 != SYMTAB {
                continue;
            }
            let step = if long { 24 } else { 16 };
            for n in 1..size as usize / step {
                let at = at as usize + n * step;
                let (info, value) = if long { (at + 4, at + 8) } else { (at + 12, at + 4) };
                let info_byte = number(info, 1)? as u8;
                object.symbols.push(Symbol {
                    name: string(strings as usize, number(at, 4)?)?,
                    place: match number(info + 2, 2)? {
                        0 => Place::Undefined,
                        0xfff1 => Place::Absolute,
                        0xfff2 => Place::Common,
                        n => match groups.iter().position(|g| *g == n) {
                            Some(g) => Place::Group(g),
                            None => Place::Section(section(n)?),
                        },
                    },
                    value: number(value, word)?,
                    size: number(value + word, word)?,
                    binding: info_byte >> 4,
                    kind: info_byte & 15,
                    other: number(info + 1, 1)? as u8,
                });
            }
        }
        for i in 1..count {
            let [_, kind, flags, at, size, link, info, ..] = header(i)?;
            let (at, size) = (at as usize, size as usize);
            match kind as u32 {
                GROUP => {
                    let g = object.groups.len();
                    let comdat = number(at, 4)? & 1 != 0;
                    object.groups.push(Group { symbol: info as usize - 1, comdat });
                    for n in 1..size / 4 {
                        // The relocations of its sections are listed too.
                        if let Some(Some(s)) = place.get(number(at + 4 * n, 4)? as usize) {
                            object.sections[*s].group = Some(g);
                        }
                    }
                }
                kind @ (REL | RELA) => {
                    let step = if kind == RELA { 3 * word } else { 2 * word };
                    let to = section(info)?;
                    for n in 0..size / step {
                        let at = at + n * step;
                        let info = number(at + word, word)?;
                        let (symbol, kind_) =
                            if long { (info >> 32, info as u32) } else { (info >> 8, info as u32 & 255) };
                        let addend = match number(at + 2 * word, word) {
                            Ok(n) if kind == RELA && long => n as i64,
                            // Of 32 bits, with their sign.
                            Ok(n) if kind == RELA => i64::from(n as i32),
                            _ => 0,
                        };
                        object.sections[to].relocs.push(Reloc {
                            offset: number(at, word)?,
                            kind: kind_,
                            symbol: (symbol as usize).checked_sub(1),
                            addend,
                        });
                    }
                }
                _ if flags & LINK_ORDER != 0 && link != 0 => {
                    let to = section(link)?;
                    object.sections[section(i as u64)?].follows = Some(to);
                }
                _ => {}
            }
        }
        Ok(object)
    }

    /// Adds the sections and the symbols of another object of the same
    /// unit: a name one of them defines, even for itself alone, is that the
    /// other one uses. A section that both have goes on with the bytes of
    /// the other.
    pub fn join(&mut self, other: Object) -> Result<(), String> {
        let mut known = self.names();
        self.join_with(other, &mut known, None)
    }

    /// The symbols by their names.
    pub(crate) fn names(&self) -> HashMap<String, usize> {
        let named = self.symbols.iter().enumerate().filter(|(_, s)| !s.name.is_empty() && s.kind != KIND_FILE);
        named.map(|(i, s)| (s.name.clone(), i)).collect()
    }

    /// [`Object::join`], `known` the names of the symbols so far. The bytes
    /// of the first section of the other may be in a section of this one
    /// already: `inside` says which one, where that section would start
    /// there, and how many of its first bytes are others.
    pub(crate) fn join_with(
        &mut self,
        other: Object,
        known: &mut HashMap<String, usize>,
        inside: Option<(usize, u64, u32)>,
    ) -> Result<(), String> {
        let groups = self.groups.len();
        // Where each section of the other goes: its number, and from where.
        let mut homes: Vec<(usize, u64)> = vec![];
        let mut next = self.sections.len();
        for (i, s) in other.sections.iter().enumerate() {
            if let Some((home, from, _)) = inside.filter(|_| i == 0) {
                homes.push((home, from));
                continue;
            }
            let alone = |o: &Section| o.group.is_none() && o.follows.is_none();
            let same = |o: &Section| {
                (&o.name, o.kind, o.flags, o.entry) == (&s.name, s.kind, s.flags, s.entry) && alone(o) && alone(s)
            };
            let own = &homes[usize::from(inside.is_some())..];
            let place = match inside {
                // The subsections of the code: after all of the section.
                Some((home, ..)) if s.name == crate::file::AFTER => Some(home),
                _ => self.sections.iter().position(same).filter(|i| !own.iter().any(|h| h.0 == *i)),
            };
            homes.push(match place {
                // Zeros between two entries of `.eh_frame` would end it: they
                // follow each other, on 4 bytes.
                Some(i) if s.name == ".eh_frame" => (i, self.sections[i].size.next_multiple_of(4)),
                Some(i) => (i, self.sections[i].size.next_multiple_of(s.align.max(1))),
                None => (next, 0),
            });
            next += usize::from(place.is_none());
        }
        let mut place = vec![];
        // The symbols of sections, and how far theirs is now from its start.
        let mut moved: HashMap<usize, u64> = HashMap::new();
        for mut s in other.symbols {
            if let Place::Group(g) = &mut s.place {
                *g += groups;
            }
            if let Place::Section(n) = &mut s.place {
                let (home, from) = homes[*n];
                *n = home;
                if s.kind == KIND_SECTION {
                    moved.insert(place.len(), from);
                } else {
                    s.value += from;
                }
            }
            // The labels of a statement are for it alone, as is a label of
            // each of two parts.
            let placed = |s: &Symbol| s.name.starts_with(".L") && matches!(s.place, Place::Section(_));
            let own = placed(&s) && (inside.is_some() || known.get(&s.name).is_some_and(|&i| placed(&self.symbols[i])));
            let special = s.name.is_empty() || s.kind == KIND_FILE || s.name.starts_with('$') || s.name == PLACE;
            let special = special || own;
            let same = known.get(&s.name).copied().filter(|_| !special);
            if s.kind == KIND_SECTION
                && let Some(i) = self.symbols.iter().position(|o| o.kind == KIND_SECTION && o.place == s.place)
            {
                place.push(i);
                continue;
            }
            let Some(i) = same else {
                place.push(self.symbols.len());
                if !special {
                    known.insert(s.name.clone(), self.symbols.len());
                }
                self.symbols.push(s);
                continue;
            };
            place.push(i);
            let own = &mut self.symbols[i];
            match (own.place, s.place) {
                (Place::Undefined, Place::Undefined) => {
                    own.kind = own.kind.max(s.kind);
                    own.binding = own.binding.max(s.binding);
                }
                (_, Place::Undefined) => {
                    // `.globl` or `.weak` of what the other part defines.
                    if s.binding == WEAK && own.binding == GLOBAL {
                        own.binding = WEAK;
                    }
                }
                (Place::Undefined, _) => {
                    let (kind, other, weak) = (own.kind, own.other, own.binding == WEAK);
                    *own = s;
                    if weak && own.binding == GLOBAL {
                        own.binding = WEAK;
                    }
                    if own.kind == 0 {
                        own.kind = kind;
                    }
                    own.other = own.other.max(other);
                }
                _ => return Err(format!("the symbol {} is defined twice", s.name)),
            }
        }
        for (n, (mut s, (home, from))) in other.sections.into_iter().zip(homes.iter().copied()).enumerate() {
            for r in &mut s.relocs {
                let Some(i) = r.symbol else { continue };
                r.symbol = Some(place[i]);
                let Some(&far) = moved.get(&i).filter(|far| **far != 0) else { continue };
                if self.machine != Machine::I686 {
                    r.addend += far as i64;
                    continue;
                }
                // The bytes hold it: 4 but for `R_386_16` to `R_386_PC8`.
                if (20..=23).contains(&r.kind) {
                    return Err(format!("a short address in the section {}", s.name));
                }
                let at = r.offset as usize;
                let held = s.bytes.get_mut(at..at + 4).ok_or("a relocation out of its section")?;
                let old = u32::from_le_bytes(held.try_into().expect("4 bytes"));
                held.copy_from_slice(&old.wrapping_add(far as u32).to_le_bytes());
            }
            if home >= self.sections.len() {
                s.group = s.group.map(|g| g + groups);
                s.follows = s.follows.map(|f| homes[f].0);
                self.sections.push(s);
                continue;
            }
            let own = &mut self.sections[home];
            if let Some((_, from, before)) = inside.filter(|_| n == 0) {
                let (at, before) = (from as usize, before as usize);
                let len = s.bytes.len();
                let there = own.bytes.get_mut(at + before..at + len).ok_or("code out of its function")?;
                there.copy_from_slice(&s.bytes[before..]);
                own.relocs.extend(s.relocs.into_iter().map(|r| Reloc { offset: r.offset + from, ..r }));
                continue;
            }
            if own.kind != NOBITS {
                let pad = (from - own.size) as usize;
                let code = own.flags & EXEC != 0;
                own.bytes.extend(if code {
                    crate::syntax_of(self.machine, false, true, true).nops(pad)
                } else {
                    vec![0; pad]
                });
            }
            own.bytes.extend(s.bytes);
            own.size = from + s.size;
            own.align = own.align.max(s.align);
            own.relocs.extend(s.relocs.into_iter().map(|r| Reloc { offset: r.offset + from, ..r }));
        }
        for g in other.groups {
            self.groups.push(Group { symbol: place[g.symbol], ..g });
        }
        if self.machine.is_riscv() {
            // That it has instructions of 16 bits is so of the whole.
            self.flags |= other.flags;
        }
        self.versions.extend(other.versions);
        self.equal.extend(other.equal);
        self.said.extend(other.said);
        Ok(())
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.symbols.iter().position(|s| s.name == name && s.kind != KIND_FILE)
    }

    /// Once all the parts are there: the other names of symbols, what is
    /// said of them, then their versions.
    pub fn finish(&mut self) -> Result<(), String> {
        for Equal { mut symbol, of, number } in std::mem::take(&mut self.equal) {
            let own = self.find(&symbol.name);
            if own.is_some_and(|i| self.symbols[i].place != Place::Undefined) {
                return Err(format!("the symbol {} is defined twice", symbol.name));
            }
            match (self.find(&of), own) {
                (Some(i), _) if !matches!(self.symbols[i].place, Place::Undefined | Place::Common) => {
                    let base = &self.symbols[i];
                    (symbol.place, symbol.value) = (base.place, base.value.wrapping_add(number as u64));
                    if symbol.kind == 0 {
                        symbol.kind = base.kind;
                    }
                    if symbol.size == 0 {
                        symbol.size = base.size;
                    }
                    match own {
                        Some(own) => {
                            symbol.other = symbol.other.max(self.symbols[own].other);
                            self.symbols[own] = symbol;
                        }
                        None => self.symbols.push(symbol),
                    }
                }
                (_, Some(_)) => {
                    return Err(format!("{} is another name of {of}, which the unit does not define", symbol.name));
                }
                // Nothing uses it.
                (_, None) => {}
            }
        }
        for said in std::mem::take(&mut self.said) {
            let Some(i) = self.find(&said.name) else { continue };
            let own = &mut self.symbols[i];
            own.binding = own.binding.max(said.binding);
            own.other = own.other.max(said.other);
            if own.kind == 0 {
                own.kind = said.kind;
            }
        }
        self.name_versions()
    }

    /// Gives the symbols the versions `.symver` says: another name for one
    /// that the object defines, its name for one that it only uses. It says
    /// nothing of a symbol that is not there.
    fn name_versions(&mut self) -> Result<(), String> {
        let versions = std::mem::take(&mut self.versions);
        let places: Vec<Option<usize>> = versions.iter().map(|(name, _)| self.find(name)).collect();
        for ((name, version), i) in versions.into_iter().zip(places) {
            let Some(i) = i else { continue };
            let undefined = self.symbols[i].place == Place::Undefined;
            // `@@@` is `@@` for what is defined here, `@` for what is not.
            let version = version.replace("@@@", if undefined { "@" } else { "@@" });
            if !undefined {
                self.symbols.push(Symbol { name: version, ..self.symbols[i].clone() });
            } else if version.contains("@@") {
                return Err(format!("the symbol {name} has the version {version} and is not defined"));
            } else if self.symbols[i].name != name && self.symbols[i].name != version {
                return Err(format!("the symbol {name} is not defined, and has two versions"));
            } else {
                self.symbols[i].name = version;
            }
        }
        Ok(())
    }
}
