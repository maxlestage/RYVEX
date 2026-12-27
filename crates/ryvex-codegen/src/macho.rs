//! Mach-O relocatable objects (`MH_OBJECT`), written by RYVEX itself for the
//! linker of macOS: arm64 (Apple Silicon) and x86-64.
//!
//! An object holds one unnamed segment: the code in `__TEXT,__text`, the
//! writable data in `__DATA,__data`, and the read-only data in
//! `__TEXT,__const`, or in `__DATA,__const` for the objects that hold
//! addresses (the loader writes them, which it cannot do in `__TEXT`); then
//! the sections that data objects name, written `segment,section` as the
//! tools of macOS do (`__DATA,__mine`); last, `__DATA,__bss` for the writable
//! objects made of zeros only, which take no room in the file. Every function
//! and every data object has a symbol, named as C compilers do with a leading
//! underscore; relocations always name a symbol.
//!
//! A 32-bit relative address in data (`rel32`) is the difference of two
//! symbols: a `SUBTRACTOR` relocation that names the object holding the
//! field, then an `UNSIGNED` one that names the target. The address of the
//! entry of the global offset table of a symbol (`gotrel`) is a relocation
//! of its own (`X86_64_RELOC_GOT`, `ARM64_RELOC_POINTER_TO_GOT`).
//!
//! The addresses of the constructors are data objects in
//! [`MOD_INIT_FUNC`], of the type `S_MOD_INIT_FUNC_POINTERS`, without
//! symbols, each address an `UNSIGNED` relocation that names its function,
//! as clang writes them.
//!
//! The definitions of which the linker takes one among those of several
//! modules ([`Linkage::is_weak`]) are symbols described as `N_WEAK_DEF`, and
//! the symbols that may be absent as `N_WEAK_REF`; the linker of macOS leaves
//! out the copies of the weak definitions it does not take, as each symbol
//! starts a piece of its section. An alias is a second symbol of a place.
//!
//! A thread-local variable ([`crate::tls`]) is three words of
//! `__DATA,__thread_vars`, which its symbol names: the function of the loader
//! that finds the copy of a thread (`__tlv_bootstrap` until the loader writes
//! its own), a word for the loader, and the address of the first value of
//! the variable, `_x$tlv$init`, which is in `__DATA,__thread_data`, or in
//! `__DATA,__thread_bss` for zeros. The linker keeps the offset of that value
//! among those of the image.
//!
//! The unwinding tables ([`crate::macho_unwind`]) are data objects in the
//! sections clang writes them to, with the types and attributes it gives
//! them. The linker reads `__LD,__compact_unwind` entry by entry: the object
//! that holds the entries has no symbol, and the addresses of the functions
//! and of their language-specific data are relocations relative to their
//! sections, as clang writes them.

use crate::tls::{self, Reloc as TlsReloc};
use crate::{Arch, Error, Object, RelocKind, Result};
use ryvex_ir::{Data, Linkage};
use std::borrow::Cow;
use std::collections::HashMap;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_OBJECT: u32 = 1;
/// Every symbol starts a piece of its section that the linker may move or
/// drop alone.
pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x2000;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
const CPU_SUBTYPE_ARM64_ALL: u32 = 0;

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_BUILD_VERSION: u32 = 0x32;
const PLATFORM_MACOS: u32 = 1;
/// macOS 11.0, the first on Apple Silicon: major, minor and patch as
/// `xxxx.yy.zz`.
pub const MIN_MACOS: u32 = 11 << 16;

/// A section of zeros that the file does not hold.
pub const S_ZEROFILL: u32 = 0x1;
/// A section the linker reads entry by entry (`__TEXT,__eh_frame`).
pub const S_COALESCED: u32 = 0xb;
/// A section of the addresses of the functions the loader calls before
/// `main` (`__DATA,__mod_init_func`).
pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
/// The first values of thread-local variables, copied for each thread.
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
/// The same for those that are zeros, which the file does not hold.
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
/// The three words that tell how to reach each thread-local variable.
pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
/// The section of the addresses of the constructors of a program, as clang
/// writes it: one address per function, called in their order. Its pieces
/// carry no symbol.
pub const MOD_INIT_FUNC: &str = "__DATA,__mod_init_func";
/// The attributes clang gives `__TEXT,__eh_frame`: no table of contents of
/// its symbols, which are dropped from an executable, and kept while what
/// it describes is (`S_ATTR_NO_TOC`, `S_ATTR_STRIP_STATIC_SYMS`,
/// `S_ATTR_LIVE_SUPPORT`).
pub const EH_FRAME_ATTRIBUTES: u32 = 0x4000_0000 | 0x2000_0000 | 0x0800_0000;
/// A section for the linker, not in the executable
/// (`__LD,__compact_unwind`).
pub const S_ATTR_DEBUG: u32 = 0x0200_0000;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

pub const N_EXT: u8 = 0x01;
/// With [`N_EXT`]: the other objects of the link see the symbol, the other
/// images do not. It is what a hidden symbol is here (`.private_extern`).
pub const N_PEXT: u8 = 0x10;
pub const N_UNDF: u8 = 0x00;
pub const N_SECT: u8 = 0x0e;
/// In the description of an undefined symbol: it may be absent, its address
/// is then 0.
pub const N_WEAK_REF: u16 = 0x40;
/// In the description of a symbol: the linker keeps it when it leaves out
/// what nothing reaches.
pub const N_NO_DEAD_STRIP: u16 = 0x20;
/// In the description of a symbol: the linker takes one of the definitions
/// of several objects, a strong one if there is one.
pub const N_WEAK_DEF: u16 = 0x80;
/// In the description of a symbol: it does not start a piece of its section,
/// it is a name inside one.
pub const N_ALT_ENTRY: u16 = 0x200;

pub const ARM64_RELOC_UNSIGNED: u8 = 0;
/// Subtracts the address of its symbol from what the `UNSIGNED` relocation
/// that follows writes.
pub const ARM64_RELOC_SUBTRACTOR: u8 = 1;
pub const ARM64_RELOC_BRANCH26: u8 = 2;
pub const ARM64_RELOC_PAGE21: u8 = 3;
pub const ARM64_RELOC_PAGEOFF12: u8 = 4;
pub const ARM64_RELOC_GOT_LOAD_PAGE21: u8 = 5;
pub const ARM64_RELOC_GOT_LOAD_PAGEOFF12: u8 = 6;
/// 4 bytes: the address of the entry of the global offset table of the
/// symbol, relative to the field, in data.
pub const ARM64_RELOC_POINTER_TO_GOT: u8 = 7;
/// `adrp` to the page of the words that tell how to reach a thread-local
/// variable, or of what holds their address.
pub const ARM64_RELOC_TLVP_LOAD_PAGE21: u8 = 8;
/// `ldr` of that address.
pub const ARM64_RELOC_TLVP_LOAD_PAGEOFF12: u8 = 9;
/// Carries, in the place of a symbol number, the addend of the relocation
/// that follows it.
pub const ARM64_RELOC_ADDEND: u8 = 10;

pub const X86_64_RELOC_UNSIGNED: u8 = 0;
pub const X86_64_RELOC_SIGNED: u8 = 1;
pub const X86_64_RELOC_BRANCH: u8 = 2;
pub const X86_64_RELOC_GOT_LOAD: u8 = 3;
/// As [`ARM64_RELOC_POINTER_TO_GOT`]; the field holds the addend, counted
/// from its end.
pub const X86_64_RELOC_GOT: u8 = 4;
/// As [`ARM64_RELOC_SUBTRACTOR`].
pub const X86_64_RELOC_SUBTRACTOR: u8 = 5;

/// `mov` of the address of the words that tell how to reach a thread-local
/// variable, relative.
pub const X86_64_RELOC_TLV: u8 = 9;

/// The name of a symbol of the IR in a Mach-O file: as C compilers write it,
/// with a leading underscore.
pub fn symbol_name(name: &str) -> String {
    format!("_{name}")
}

fn cpu(arch: Arch) -> Result<(u32, u32)> {
    match arch {
        Arch::X86_64 => Ok((CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)),
        Arch::Aarch64 => Ok((CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)),
        a => Err(Error(format!("no Mach-O objects for {}", a.name()))),
    }
}

/// A relocation as the file keeps it.
struct Entry {
    address: u32,
    /// The number of a symbol; for `ARM64_RELOC_ADDEND`, the addend.
    symbol: u32,
    pcrel: bool,
    /// log2 of the bytes written.
    length: u8,
    external: bool,
    kind: u8,
}

impl Entry {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.address.to_le_bytes());
        let info = (self.symbol & 0x00ff_ffff)
            | (self.pcrel as u32) << 24
            | (self.length as u32) << 25
            | (self.external as u32) << 27
            | (self.kind as u32) << 28;
        out.extend_from_slice(&info.to_le_bytes());
    }
}

/// How a relocation of RYVEX is written for an architecture: (type, relative
/// to the place, log2 of the size).
fn reloc_type(arch: Arch, kind: RelocKind) -> Result<(u8, bool, u8)> {
    Ok(match (arch, kind) {
        (Arch::Aarch64, RelocKind::Abs64) => (ARM64_RELOC_UNSIGNED, false, 3),
        (Arch::Aarch64, RelocKind::A64Call26) => (ARM64_RELOC_BRANCH26, true, 2),
        (Arch::Aarch64, RelocKind::A64AdrPage21) => (ARM64_RELOC_PAGE21, true, 2),
        (Arch::Aarch64, RelocKind::A64AddLo12) => (ARM64_RELOC_PAGEOFF12, false, 2),
        (Arch::Aarch64, RelocKind::A64GotPage21) => (ARM64_RELOC_GOT_LOAD_PAGE21, true, 2),
        (Arch::Aarch64, RelocKind::A64GotLo12) => (ARM64_RELOC_GOT_LOAD_PAGEOFF12, false, 2),
        (Arch::Aarch64, RelocKind::Tls(TlsReloc::MacPage21)) => (ARM64_RELOC_TLVP_LOAD_PAGE21, true, 2),
        (Arch::Aarch64, RelocKind::Tls(TlsReloc::MacPageOff12)) => (ARM64_RELOC_TLVP_LOAD_PAGEOFF12, false, 2),
        (Arch::X86_64, RelocKind::Tls(TlsReloc::MacTlv)) => (X86_64_RELOC_TLV, true, 2),
        (Arch::X86_64, RelocKind::Abs64) => (X86_64_RELOC_UNSIGNED, false, 3),
        (Arch::X86_64, RelocKind::PcRel32) => (X86_64_RELOC_SIGNED, true, 2),
        (Arch::X86_64, RelocKind::Call32) => (X86_64_RELOC_BRANCH, true, 2),
        (Arch::X86_64, RelocKind::GotPcRel32) => (X86_64_RELOC_GOT_LOAD, true, 2),
        (a, k) => return Err(Error(format!("no {k:?} relocation in a Mach-O object for {}", a.name()))),
    })
}

/// What is added to the address of the symbol, as the linker of macOS counts
/// it: RYVEX counts the relative addresses of x86-64 from the 4-byte field,
/// Mach-O from its end.
fn effective_addend(kind: RelocKind, addend: i64) -> i64 {
    match kind {
        RelocKind::PcRel32 | RelocKind::Call32 | RelocKind::GotPcRel32 | RelocKind::Tls(TlsReloc::MacTlv) => addend + 4,
        _ => addend,
    }
}

/// A relocation to write: where, in its section, and to what.
struct Pending<'a> {
    offset: u32,
    kind: RelocKind,
    symbol: &'a str,
    addend: i64,
    /// For a 32-bit relative address in data: the object that holds the
    /// field, and where in it.
    from: Option<(&'a str, u32)>,
    /// The address of the entry of the global offset table of the symbol,
    /// relative, in data.
    got: bool,
}

struct Section<'a> {
    name: &'a str,
    segment: &'a str,
    flags: u32,
    /// In bytes, a power of two.
    align: u32,
    data: Vec<u8>,
    /// Zeros after `data` that the file does not hold (`S_ZEROFILL`).
    zeros: u64,
    relocs: Vec<Pending<'a>>,
    addr: u64,
}

impl<'a> Section<'a> {
    fn new(name: &'a str, segment: &'a str, flags: u32) -> Section<'a> {
        Section { name, segment, flags, align: 1, data: vec![], zeros: 0, relocs: vec![], addr: 0 }
    }

    fn size(&self) -> u64 {
        self.data.len() as u64 + self.zeros
    }

    /// Appends an object aligned as it asks; gives its offset.
    fn place(&mut self, bytes: &[u8], align: u32, pad: &[u8]) -> u64 {
        let align = align.max(1).next_power_of_two();
        self.align = self.align.max(align);
        while !self.data.len().is_multiple_of(align as usize) {
            let at = self.data.len() % pad.len();
            self.data.push(pad[at]);
        }
        let at = self.data.len() as u64;
        self.data.extend_from_slice(bytes);
        at
    }
}

const TEXT: usize = 0;
const DATA: usize = 1;
const CONST: usize = 2;
const DATA_CONST: usize = 3;

/// The most bytes of zeros written out after the bytes of an object.
const MAX_ZEROS: u64 = 1 << 31;

/// The segment and the section a data object names: `__DATA,__mine`, each
/// name of 1 to 16 bytes.
fn named_section(d: &ryvex_ir::Data) -> Result<Option<(&str, &str)>> {
    d.section.as_deref().map(|name| split_section(&d.name, name)).transpose()
}

/// The segment and the section that `name`, the section `of` names, says.
fn split_section<'a>(of: &str, name: &'a str) -> Result<(&'a str, &'a str)> {
    let ok = |s: &str| (1..=16).contains(&s.len()) && !s.contains(',');
    match name.split_once(',') {
        Some((segment, section)) if ok(segment) && ok(section) => Ok((segment, section)),
        _ => Err(Error(format!(
            "@{}: a section of a Mach-O object is named \"segment,section\" (16 bytes each at most), not \"{name}\"",
            of
        ))),
    }
}

struct Defined<'a> {
    name: &'a str,
    linkage: Linkage,
    section: usize,
    offset: u64,
    size: u64,
    /// Whether the symbol table names it.
    named: bool,
    /// Whether it is a name inside another definition.
    inside: bool,
}

/// The type and attributes of a section a data object names: those clang
/// gives the sections of the unwinding tables and of the constructors,
/// none for the others.
fn section_flags(segment: &str, name: &str) -> u32 {
    match (segment, name) {
        ("__TEXT", "__eh_frame") => S_COALESCED | EH_FRAME_ATTRIBUTES,
        ("__LD", "__compact_unwind") => S_ATTR_DEBUG,
        ("__DATA", "__mod_init_func") => S_MOD_INIT_FUNC_POINTERS,
        ("__DATA", "__thread_data") => S_THREAD_LOCAL_REGULAR,
        ("__DATA", "__thread_bss") => S_THREAD_LOCAL_ZEROFILL,
        ("__DATA", "__thread_vars") => S_THREAD_LOCAL_VARIABLES,
        _ => 0,
    }
}

/// Whether the symbol table leaves out the data objects of a section, as
/// clang does: the table the linker reads entry by entry, and the addresses
/// of constructors.
fn without_symbols(segment: &str, name: &str) -> bool {
    read_by_entries(segment, name) || (segment, name) == ("__DATA", "__mod_init_func")
}

/// Whether the linker reads a section entry by entry, the addresses of the
/// symbols of the object it holds relative to their sections.
fn read_by_entries(segment: &str, name: &str) -> bool {
    (segment, name) == ("__LD", "__compact_unwind")
}

/// Whether the file holds no byte of a section of these flags.
fn only_zeros(flags: u32) -> bool {
    matches!(flags, S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL)
}

/// The function of the loader the words of a thread-local variable name.
const TLV_BOOTSTRAP: &str = "_tlv_bootstrap";

/// The data of a module, each thread-local variable made of its first value
/// and of the three words that tell how to reach it, which have its name.
fn with_thread_locals(data: &[Data]) -> Cow<'_, [Data]> {
    if !data.iter().any(tls::is_variable) {
        return Cow::Borrowed(data);
    }
    let mut out = vec![];
    for d in data {
        if !tls::is_variable(d) {
            out.push(d.clone());
            continue;
        }
        let first = format!("{}$tlv$init", d.name);
        let word = |offset, symbol: &str| ryvex_ir::Reloc {
            offset,
            symbol: symbol.into(),
            addend: 0,
            form: ryvex_ir::RelocForm::Abs64,
        };
        let words = Data {
            section: Some("__DATA,__thread_vars".into()),
            align: 8,
            bytes: vec![0; 24],
            zeros: 0,
            relocs: vec![word(0, TLV_BOOTSTRAP), word(16, &first)],
            ..d.clone()
        };
        let zeros = d.bytes.is_empty() && d.zeros > 0;
        let section = if zeros { "__DATA,__thread_bss" } else { "__DATA,__thread_data" };
        out.push(Data { name: first, linkage: Linkage::Local, section: Some(section.into()), ..d.clone() });
        out.push(words);
    }
    Cow::Owned(out)
}

fn name16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..s.len()].copy_from_slice(s.as_bytes());
    out
}

/// Writes a relocatable object for the linker of macOS.
pub fn write_object(obj: &Object) -> Result<Vec<u8>> {
    obj.no_ifuncs("the objects of macOS")?;
    let arch = obj.arch;
    let (cputype, cpusubtype) = cpu(arch)?;
    let data = with_thread_locals(&obj.data);
    let mut sections = vec![
        Section::new("__text", "__TEXT", S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS),
        Section::new("__data", "__DATA", 0),
        Section::new("__const", "__TEXT", 0),
        Section::new("__const", "__DATA", 0),
    ];
    // Between functions: `nop` on arm64, `int3` on x86-64.
    let pad: &[u8] = if arch == Arch::Aarch64 { &[0x1f, 0x20, 0x03, 0xd5] } else { &[0xcc] };
    let mut defined = vec![];
    let own: HashMap<&str, &str> = obj.symbols.sections.iter().map(|(f, s)| (f.as_str(), s.as_str())).collect();
    for f in &obj.functions {
        // The section it names, of code as `__text` is.
        let section = match own.get(f.name.as_str()) {
            Some(name) => {
                let (segment, name) = split_section(&f.name, name)?;
                sections.iter().position(|s| s.segment == segment && s.name == name).unwrap_or_else(|| {
                    sections.push(Section::new(name, segment, S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS));
                    sections.len() - 1
                })
            }
            None => TEXT,
        };
        let text = &mut sections[section];
        let offset = text.place(&f.code, f.align, pad);
        for r in &f.relocs {
            let (offset, addend) = (offset as u32 + r.offset, r.addend);
            text.relocs.push(Pending { offset, kind: r.kind, symbol: &r.symbol, addend, from: None, got: false });
        }
        let size = f.code.len() as u64;
        let (name, linkage) = (f.name.as_str(), f.linkage);
        defined.push(Defined { name, linkage, section, offset, size, named: true, inside: false });
    }
    // The sections objects name, in the order they first appear.
    for d in &*data {
        if let Some((segment, name)) = named_section(d)?
            && !only_zeros(section_flags(segment, name))
            && !sections.iter().any(|s| s.segment == segment && s.name == name)
        {
            sections.push(Section::new(name, segment, section_flags(segment, name)));
        }
    }
    // The zeros no file holds come last in the segment.
    let bss = sections.len();
    sections.push(Section::new("__bss", "__DATA", S_ZEROFILL));
    sections.push(Section::new("__thread_bss", "__DATA", S_THREAD_LOCAL_ZEROFILL));
    for d in &*data {
        let named = named_section(d)?;
        let thread = named.is_some_and(|(segment, name)| only_zeros(section_flags(segment, name)));
        if thread && !d.bytes.is_empty() {
            return Err(Error(format!("@{}: a value in the section of the zeros of the threads", d.name)));
        }
        if thread || (named.is_none() && d.writable && d.bytes.is_empty() && d.zeros > 0) {
            let bss = if thread { bss + 1 } else { bss };
            let sec = &mut sections[bss];
            let align = d.align.max(1).next_power_of_two();
            sec.align = sec.align.max(align);
            let offset = sec.zeros.next_multiple_of(align as u64);
            sec.zeros = offset + d.zeros;
            let size = d.zeros;
            let (name, linkage) = (d.name.as_str(), d.linkage);
            defined.push(Defined { name, linkage, section: bss, offset, size, named: true, inside: false });
            continue;
        }
        let section = match (named, d.writable, d.relocs.is_empty()) {
            (Some((segment, name)), ..) => {
                sections.iter().position(|s| s.segment == segment && s.name == name).expect("added above")
            }
            (None, true, _) => DATA,
            (None, false, true) => CONST,
            (None, false, false) => DATA_CONST,
        };
        let sec = &mut sections[section];
        // One of no size (an empty structure of C) has a byte, and so an
        // address of its own, in a section the file keeps.
        let bytes: &[u8] = if d.bytes.is_empty() && d.zeros == 0 { &[0] } else { &d.bytes };
        let offset = sec.place(bytes, d.align, &[0]);
        // The zeros after the bytes of an object are written out.
        if d.zeros > MAX_ZEROS {
            return Err(Error(format!(
                "@{}: {} zero bytes after its {} bytes do not fit in an object file",
                d.name,
                d.zeros,
                d.bytes.len()
            )));
        }
        sec.data.resize(sec.data.len() + d.zeros as usize, 0);
        for r in &d.relocs {
            if r.offset as usize + r.form.bytes() as usize > d.bytes.len() {
                return Err(Error(format!("{}: a relocation past the end of the object", d.name)));
            }
            let (kind, from) = match r.form {
                ryvex_ir::RelocForm::Abs64 => (RelocKind::Abs64, None),
                ryvex_ir::RelocForm::Rel32 => (RelocKind::PcRel32, Some((d.name.as_str(), r.offset))),
                ryvex_ir::RelocForm::GotRel32 => (RelocKind::PcRel32, None),
                ryvex_ir::RelocForm::Abs32 => {
                    return Err(Error(format!("{}: an address of 4 bytes, which a 64-bit target has not", d.name)));
                }
                ryvex_ir::RelocForm::Prel31 | ryvex_ir::RelocForm::Needs => {
                    return Err(Error(format!("{}: a relocation of the unwinding tables of ARM", d.name)));
                }
                ryvex_ir::RelocForm::ImageRel32 => {
                    return Err(Error(format!("{}: an address relative to the image, which only PE/COFF has", d.name)));
                }
            };
            let (offset, addend) = (offset as u32 + r.offset, r.addend);
            let got = r.form == ryvex_ir::RelocForm::GotRel32;
            sec.relocs.push(Pending { offset, kind, symbol: &r.symbol, addend, from, got });
        }
        let named = !without_symbols(sec.segment, sec.name);
        let (name, linkage, size) = (d.name.as_str(), d.linkage, d.size());
        defined.push(Defined { name, linkage, section, offset, size, named, inside: false });
    }
    // The other names, at the place of their targets.
    let places: HashMap<&str, usize> = defined.iter().enumerate().map(|(i, d)| (d.name, i)).collect();
    for a in &obj.symbols.aliases {
        let Some(&i) = places.get(a.target.as_str()) else {
            return Err(Error(format!("@{}: an alias of @{}, which the object does not define", a.name, a.target)));
        };
        let t = &defined[i];
        let (section, offset) = (t.section, t.offset + a.offset);
        let (size, inside) = (t.size.saturating_sub(a.offset), a.offset != 0);
        defined.push(Defined { name: &a.name, linkage: a.linkage, section, offset, size, named: true, inside });
    }

    // The sections of the file: the code always, the others when they hold
    // something. Their addresses follow one another from 0.
    let kept: Vec<usize> = (0..sections.len()).filter(|&i| i == TEXT || sections[i].size() > 0).collect();
    let mut addr = 0u64;
    // Where the bytes of the file end: before the zeros.
    let mut filesize = 0u64;
    for &i in &kept {
        let s = &mut sections[i];
        addr = addr.next_multiple_of(s.align as u64);
        s.addr = addr;
        addr += s.size();
        if !only_zeros(s.flags) {
            filesize = addr;
        }
    }
    let vmsize = addr;
    // Numbers from 1, as symbols name their sections.
    let number = |section: usize| kept.iter().position(|&i| i == section).expect("a kept section") as u8 + 1;

    // Symbols, in the order LC_DYSYMTAB tells: the local ones, the ones other
    // objects see, the undefined ones; the last two groups sorted by name.
    let by_name: HashMap<&str, &Defined> = defined.iter().map(|d| (d.name, d)).collect();
    if by_name.len() != defined.len() {
        let twice = defined.iter().find(|d| !std::ptr::eq(by_name[d.name], *d)).expect("a name defined twice");
        return Err(Error(format!("{} is defined twice", twice.name)));
    }
    let mut external: Vec<&Defined> = defined.iter().filter(|d| !d.linkage.is_local() && d.named).collect();
    external.sort_by_key(|d| d.name);
    let asked = obj.symbols.used.iter().map(|u| u.symbol.as_str());
    let named = sections.iter().flat_map(|s| &s.relocs).map(|r| r.symbol).chain(asked);
    let mut undefined: Vec<&str> = named.filter(|s| !by_name.contains_key(s)).collect();
    undefined.sort();
    undefined.dedup();
    let locals: Vec<&Defined> = defined.iter().filter(|d| d.linkage == Linkage::Local && d.named).collect();
    let mut strtab = vec![0u8];
    let mut symtab = vec![];
    let mut index: HashMap<&str, u32> = HashMap::new();
    let mut add = |name: &'_ str, kind: u8, sect: u8, desc: u16, value: u64| {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(symbol_name(name).as_bytes());
        strtab.push(0);
        symtab.extend_from_slice(&strx.to_le_bytes());
        symtab.push(kind);
        symtab.push(sect);
        symtab.extend_from_slice(&desc.to_le_bytes());
        symtab.extend_from_slice(&value.to_le_bytes());
    };
    let position = crate::pic::current();
    let seen = |d: &&Defined| N_SECT | N_EXT | if position.hidden.contains(d.name) { N_PEXT } else { 0 };
    for (d, kind) in locals.iter().map(|d| (d, N_SECT)).chain(external.iter().map(|d| (d, seen(d)))) {
        index.insert(d.name, index.len() as u32);
        let kept = obj.symbols.used.iter().any(|u| u.symbol == d.name);
        let desc = if d.linkage.is_weak() { N_WEAK_DEF } else { 0 }
            | if d.inside { N_ALT_ENTRY } else { 0 }
            | if kept { N_NO_DEAD_STRIP } else { 0 };
        add(d.name, kind, number(d.section), desc, sections[d.section].addr + d.offset);
    }
    for &u in &undefined {
        index.insert(u, index.len() as u32);
        add(u, N_UNDF | N_EXT, 0, if obj.may_be_absent(u) { N_WEAK_REF } else { 0 }, 0);
    }
    let nsyms = index.len() as u32;
    strtab.resize(strtab.len().next_multiple_of(8), 0);

    // Where each symbol of the object is: the number of its section and its
    // address, for the relocations relative to sections.
    let places: HashMap<&str, (u32, u64)> =
        defined.iter().map(|d| (d.name, (number(d.section) as u32, sections[d.section].addr + d.offset))).collect();
    let unsigned = if arch == Arch::Aarch64 { ARM64_RELOC_UNSIGNED } else { X86_64_RELOC_UNSIGNED };

    // Relocations: the addend goes where the address will be written, except
    // in the instructions of arm64, which have no room for it.
    let mut sound = true;
    let mut tables: Vec<Vec<u8>> = vec![];
    for &i in &kept {
        let s = &mut sections[i];
        // From the end of the section to its start, as other compilers do.
        s.relocs.sort_by_key(|r| std::cmp::Reverse(r.offset));
        let by_entries = read_by_entries(s.segment, s.name);
        let mut table = vec![];
        for r in &s.relocs {
            let at = r.offset as usize;
            // The address of the entry of the table, relative to the field.
            if r.got {
                let (kind, field) = match arch {
                    Arch::Aarch64 if r.addend == 0 => (ARM64_RELOC_POINTER_TO_GOT, 0),
                    Arch::Aarch64 => {
                        return Err(Error(format!("{}: an entry of the GOT is reached without addend", r.symbol)));
                    }
                    _ => {
                        let field = i32::try_from(r.addend + 4)
                            .map_err(|_| Error(format!("{}: addend too large", r.symbol)))?;
                        (X86_64_RELOC_GOT, field)
                    }
                };
                s.data[at..at + 4].copy_from_slice(&field.to_le_bytes());
                let symbol = index[r.symbol];
                Entry { address: r.offset, symbol, pcrel: true, length: 2, external: true, kind }.write(&mut table);
                continue;
            }
            // An address the linker reads entry by entry: relative to the
            // section of a symbol of the object.
            if let (true, RelocKind::Abs64, Some(&(section, place))) = (by_entries, r.kind, places.get(r.symbol)) {
                if let Some(d) = by_name.get(r.symbol) {
                    sound &= (0..=d.size as i64).contains(&r.addend);
                }
                s.data[at..at + 8].copy_from_slice(&place.wrapping_add(r.addend as u64).to_le_bytes());
                let entry = Entry {
                    address: r.offset,
                    symbol: section,
                    pcrel: false,
                    length: 3,
                    external: false,
                    kind: unsigned,
                };
                entry.write(&mut table);
                continue;
            }
            let symbol = *index
                .get(r.symbol)
                .ok_or_else(|| Error(format!("{}: no symbol names it, for a relocation", r.symbol)))?;
            // The difference of two symbols: the target, less the object
            // that holds the field; the field holds what is left to add.
            if let Some((holder, within)) = r.from {
                if let Some(d) = by_name.get(r.symbol) {
                    sound &= (0..=d.size as i64).contains(&r.addend);
                }
                let field = i32::try_from(r.addend - within as i64)
                    .map_err(|_| Error(format!("{}: addend too large", r.symbol)))?;
                s.data[at..at + 4].copy_from_slice(&field.to_le_bytes());
                let (subtractor, unsigned) = match arch {
                    Arch::Aarch64 => (ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED),
                    _ => (X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_UNSIGNED),
                };
                let entry =
                    |symbol, kind| Entry { address: r.offset, symbol, pcrel: false, length: 2, external: true, kind };
                entry(index[holder], subtractor).write(&mut table);
                entry(symbol, unsigned).write(&mut table);
                continue;
            }
            let (kind, pcrel, length) = reloc_type(arch, r.kind)?;
            let addend = effective_addend(r.kind, r.addend);
            // A piece of a section may move alone only if nothing reaches
            // beyond the object a relocation names.
            if let Some(d) = by_name.get(r.symbol) {
                sound &= (0..=d.size as i64).contains(&addend);
            }
            match r.kind {
                RelocKind::Abs64 => s.data[at..at + 8].copy_from_slice(&addend.to_le_bytes()),
                RelocKind::PcRel32 | RelocKind::Call32 => {
                    let field = i32::try_from(addend).map_err(|_| Error(format!("{}: addend too large", r.symbol)))?;
                    s.data[at..at + 4].copy_from_slice(&field.to_le_bytes())
                }
                RelocKind::A64GotPage21 | RelocKind::A64GotLo12 | RelocKind::GotPcRel32 | RelocKind::Tls(_) => {
                    if addend != 0 {
                        return Err(Error(format!("{}: an address the linker keeps takes no addend", r.symbol)));
                    }
                }
                _ => {
                    if addend != 0 {
                        if !(-(1 << 23)..1 << 23).contains(&addend) {
                            return Err(Error(format!("{}: addend too large", r.symbol)));
                        }
                        let symbol = addend as u32;
                        let kind = ARM64_RELOC_ADDEND;
                        Entry { address: r.offset, symbol, pcrel: false, length: 2, external: false, kind }
                            .write(&mut table);
                    }
                }
            }
            Entry { address: r.offset, symbol, pcrel, length, external: true, kind }.write(&mut table);
        }
        tables.push(table);
    }

    // The file: header, load commands, sections, relocations, symbols, names.
    let nsects = kept.len();
    let segment_size = 72 + 80 * nsects;
    let sizeofcmds = segment_size + 24 + 24 + 80;
    let contents = 32 + sizeofcmds as u64;
    let mut reloff = (contents + filesize).next_multiple_of(8);
    let mut reloffs = vec![];
    for t in &tables {
        reloffs.push(if t.is_empty() { 0 } else { reloff as u32 });
        reloff += t.len() as u64;
    }
    let symoff = reloff;
    let stroff = symoff + symtab.len() as u64;

    let mut out: Vec<u8> = vec![];
    let u32s = |out: &mut Vec<u8>, xs: &[u32]| xs.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
    let u64s = |out: &mut Vec<u8>, xs: &[u64]| xs.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
    let flags = if sound { MH_SUBSECTIONS_VIA_SYMBOLS } else { 0 };
    u32s(&mut out, &[MH_MAGIC_64, cputype, cpusubtype, MH_OBJECT, 4, sizeofcmds as u32, flags, 0]);
    // LC_SEGMENT_64: the only segment of an object has no name and every right.
    u32s(&mut out, &[LC_SEGMENT_64, segment_size as u32]);
    out.extend_from_slice(&name16(""));
    u64s(&mut out, &[0, vmsize, contents, filesize]);
    u32s(&mut out, &[7, 7, nsects as u32, 0]);
    for (k, &i) in kept.iter().enumerate() {
        let s = &sections[i];
        out.extend_from_slice(&name16(s.name));
        out.extend_from_slice(&name16(s.segment));
        u64s(&mut out, &[s.addr, s.size()]);
        let nreloc = tables[k].len() as u32 / 8;
        let offset = if only_zeros(s.flags) { 0 } else { (contents + s.addr) as u32 };
        u32s(&mut out, &[offset, s.align.trailing_zeros(), reloffs[k], nreloc, s.flags, 0, 0, 0]);
    }
    // LC_BUILD_VERSION: for macOS, no SDK named, no tool listed.
    u32s(&mut out, &[LC_BUILD_VERSION, 24, PLATFORM_MACOS, MIN_MACOS, 0, 0]);
    u32s(&mut out, &[LC_SYMTAB, 24, symoff as u32, nsyms, stroff as u32, strtab.len() as u32]);
    let (nlocal, next, nundef) = (locals.len() as u32, external.len() as u32, undefined.len() as u32);
    u32s(&mut out, &[LC_DYSYMTAB, 80, 0, nlocal, nlocal, next, nlocal + next, nundef]);
    u32s(&mut out, &[0; 12]);
    debug_assert_eq!(out.len() as u64, contents);
    for &i in &kept {
        let s = &sections[i];
        if !only_zeros(s.flags) {
            out.resize((contents + s.addr) as usize, 0);
            out.extend_from_slice(&s.data);
        }
    }
    out.resize(out.len().next_multiple_of(8), 0);
    for t in &tables {
        out.extend_from_slice(t);
    }
    debug_assert_eq!(out.len() as u64, symoff);
    out.extend_from_slice(&symtab);
    out.extend_from_slice(&strtab);
    if u32::try_from(out.len()).is_err() {
        return Err(Error("the object is larger than a Mach-O object can be".into()));
    }
    Ok(out)
}

/// A section of a Mach-O file, as [`read`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub segment: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    /// In bytes.
    pub align: u32,
    pub flags: u32,
    pub relocs: Vec<RelocInfo>,
}

/// A relocation of a Mach-O file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocInfo {
    /// From the start of the section.
    pub address: u32,
    /// The number of the symbol (of the section when `external` is false);
    /// the addend for `ARM64_RELOC_ADDEND`.
    pub symbol: u32,
    pub pcrel: bool,
    pub length: u8,
    pub external: bool,
    pub kind: u8,
}

/// A symbol of a Mach-O file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: u8,
    /// The number of its section, from 1; 0 when it is not defined.
    pub section: u8,
    /// Its description: [`N_WEAK_DEF`], [`N_WEAK_REF`]...
    pub desc: u16,
    pub value: u64,
}

impl SymbolInfo {
    pub fn is_external(&self) -> bool {
        self.kind & N_EXT != 0
    }

    pub fn is_defined(&self) -> bool {
        self.kind & 0x0e == N_SECT
    }
}

/// What a Mach-O file says of itself: enough to check an object and to know
/// what it needs from others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub cputype: u32,
    pub filetype: u32,
    pub flags: u32,
    /// The load commands, in order.
    pub commands: Vec<u32>,
    pub sections: Vec<SectionInfo>,
    pub symbols: Vec<SymbolInfo>,
    /// `ilocalsym`, `nlocalsym`, `iextdefsym`, `nextdefsym`, `iundefsym`,
    /// `nundefsym` of LC_DYSYMTAB.
    pub dysymtab: Option<[u32; 6]>,
    /// The platform and its lowest version, from LC_BUILD_VERSION.
    pub build_version: Option<(u32, u32)>,
}

impl Info {
    /// The symbols the file needs from others.
    pub fn undefined(&self) -> impl Iterator<Item = &str> {
        self.symbols.iter().filter(|s| s.is_external() && !s.is_defined()).map(|s| s.name.as_str())
    }

    /// The contents of a section.
    pub fn contents<'a>(&self, file: &'a [u8], section: &SectionInfo) -> &'a [u8] {
        &file[section.offset as usize..][..section.size as usize]
    }
}

/// Reads the structure of a 64-bit little-endian Mach-O file.
pub fn read(file: &[u8]) -> Result<Info> {
    let bad = || Error("not a Mach-O file RYVEX reads".into());
    let u32_at = |at: usize| -> Result<u32> {
        let b = file.get(at..at + 4).ok_or_else(bad)?;
        Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    };
    let u64_at = |at: usize| -> Result<u64> { Ok(u32_at(at)? as u64 | (u32_at(at + 4)? as u64) << 32) };
    let text = |at: usize, max: usize| -> Result<String> {
        let b = file.get(at..).ok_or_else(bad)?;
        let b = &b[..b.len().min(max)];
        Ok(String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned())
    };
    if u32_at(0)? != MH_MAGIC_64 {
        return Err(bad());
    }
    let mut info = Info {
        cputype: u32_at(4)?,
        filetype: u32_at(12)?,
        flags: u32_at(24)?,
        commands: vec![],
        sections: vec![],
        symbols: vec![],
        dysymtab: None,
        build_version: None,
    };
    let mut at = 32;
    for _ in 0..u32_at(16)? {
        let (cmd, size) = (u32_at(at)?, u32_at(at + 4)? as usize);
        info.commands.push(cmd);
        match cmd {
            LC_SEGMENT_64 => {
                for k in 0..u32_at(at + 64)? as usize {
                    let s = at + 72 + 80 * k;
                    let (reloff, nreloc) = (u32_at(s + 56)? as usize, u32_at(s + 60)? as usize);
                    let mut relocs = vec![];
                    for r in 0..nreloc {
                        let word = u32_at(reloff + 8 * r + 4)?;
                        relocs.push(RelocInfo {
                            address: u32_at(reloff + 8 * r)?,
                            symbol: word & 0x00ff_ffff,
                            pcrel: word >> 24 & 1 != 0,
                            length: (word >> 25 & 3) as u8,
                            external: word >> 27 & 1 != 0,
                            kind: (word >> 28) as u8,
                        });
                    }
                    info.sections.push(SectionInfo {
                        name: text(s, 16)?,
                        segment: text(s + 16, 16)?,
                        addr: u64_at(s + 32)?,
                        size: u64_at(s + 40)?,
                        offset: u32_at(s + 48)?,
                        align: 1 << u32_at(s + 52)?.min(31),
                        flags: u32_at(s + 64)?,
                        relocs,
                    });
                }
            }
            LC_SYMTAB => {
                let (symoff, nsyms, stroff) = (u32_at(at + 8)? as usize, u32_at(at + 12)?, u32_at(at + 16)? as usize);
                for k in 0..nsyms as usize {
                    let s = symoff + 16 * k;
                    let b = file.get(s + 4..s + 8).ok_or_else(bad)?;
                    info.symbols.push(SymbolInfo {
                        name: text(stroff + u32_at(s)? as usize, usize::MAX)?,
                        kind: b[0],
                        section: b[1],
                        desc: u16::from_le_bytes([b[2], b[3]]),
                        value: u64_at(s + 8)?,
                    });
                }
            }
            LC_DYSYMTAB => {
                let mut counts = [0; 6];
                for (k, c) in counts.iter_mut().enumerate() {
                    *c = u32_at(at + 8 + 4 * k)?;
                }
                info.dysymtab = Some(counts);
            }
            LC_BUILD_VERSION => info.build_version = Some((u32_at(at + 8)?, u32_at(at + 12)?)),
            _ => {}
        }
        at += size.max(8);
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CodeReloc, CompiledFunction, Os};
    use ryvex_ir::{Data, Reloc};

    fn function(name: &str, linkage: Linkage, code: Vec<u8>, relocs: Vec<CodeReloc>) -> CompiledFunction {
        CompiledFunction { name: name.into(), linkage, code, relocs, align: 16, thumb: false }
    }

    fn data(name: &str, linkage: Linkage, writable: bool, bytes: &[u8], relocs: Vec<Reloc>) -> Data {
        Data { name: name.into(), linkage, writable, align: 8, bytes: bytes.to_vec(), zeros: 0, section: None, relocs }
    }

    fn reloc(offset: u32, kind: RelocKind, symbol: &str, addend: i64) -> CodeReloc {
        CodeReloc { offset, kind, symbol: symbol.into(), addend }
    }

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    const RET: u32 = 0xd65f_03c0;
    const NOP: u32 = 0xd503_201f;

    /// An arm64 object with every kind of symbol and of relocation.
    fn arm64_object() -> Object {
        let helper = function("helper", Linkage::Local, words(&[RET]), vec![]);
        // bl helper; bl puts; adrp x0, counter; add x0, x0, counter;
        // adrp x1, stdout@GOT; ldr x1, [x1, stdout@GOT]; adrp x2, table + 8;
        // add x2, x2, table + 8; ret
        let code = words(&[
            0x9400_0000,
            0x9400_0000,
            0x9000_0000,
            0x9100_0000,
            0x9000_0001,
            0xf940_0021,
            0x9000_0002,
            0x9100_0042,
            RET,
        ]);
        let relocs = vec![
            reloc(0, RelocKind::A64Call26, "helper", 0),
            reloc(4, RelocKind::A64Call26, "puts", 0),
            reloc(8, RelocKind::A64AdrPage21, "counter", 0),
            reloc(12, RelocKind::A64AddLo12, "counter", 0),
            reloc(16, RelocKind::A64GotPage21, "stdout", 0),
            reloc(20, RelocKind::A64GotLo12, "stdout", 0),
            reloc(24, RelocKind::A64AdrPage21, "table", 8),
            reloc(28, RelocKind::A64AddLo12, "table", 8),
        ];
        let entry = function("main", Linkage::Export, code, relocs);
        let table_relocs = vec![
            Reloc { offset: 0, symbol: "counter".into(), addend: 0, form: ryvex_ir::RelocForm::Abs64 },
            Reloc { offset: 8, symbol: "environ".into(), addend: 4, form: ryvex_ir::RelocForm::Abs64 },
        ];
        Object {
            arch: Arch::Aarch64,
            os: Os::Macos,
            functions: vec![helper, entry],
            data: vec![
                data("counter", Linkage::Export, true, &[5, 0, 0, 0, 0, 0, 0, 0], vec![]),
                data("text", Linkage::Local, false, b"hello\0", vec![]),
                data("table", Linkage::Export, false, &[0xaa; 16], table_relocs),
            ],
            symbols: Default::default(),
        }
    }

    #[test]
    fn header_and_load_commands() {
        let file = write_object(&arm64_object()).unwrap();
        let info = read(&file).unwrap();
        assert_eq!(info.cputype, CPU_TYPE_ARM64);
        assert_eq!(info.filetype, MH_OBJECT);
        assert_eq!(info.flags, MH_SUBSECTIONS_VIA_SYMBOLS);
        assert_eq!(info.commands, [LC_SEGMENT_64, LC_BUILD_VERSION, LC_SYMTAB, LC_DYSYMTAB]);
        assert_eq!(info.build_version, Some((PLATFORM_MACOS, 0x000b_0000)));
        // sizeofcmds covers exactly the commands; the contents follow.
        let sizeofcmds = u32::from_le_bytes(file[20..24].try_into().unwrap());
        assert_eq!(sizeofcmds as usize, 72 + 80 * 4 + 24 + 24 + 80);
        assert_eq!(info.sections[0].offset, 32 + sizeofcmds);
        let x64 =
            Object { arch: Arch::X86_64, os: Os::Macos, functions: vec![], data: vec![], symbols: Default::default() };
        let info = read(&write_object(&x64).unwrap()).unwrap();
        assert_eq!(info.cputype, CPU_TYPE_X86_64);
        // The code section is there even when it is empty.
        assert_eq!(info.sections.len(), 1);
        assert_eq!((info.sections[0].name.as_str(), info.sections[0].size), ("__text", 0));
        let rv =
            Object { arch: Arch::Riscv64, os: Os::Macos, functions: vec![], data: vec![], symbols: Default::default() };
        assert!(write_object(&rv).is_err());
    }

    #[test]
    fn sections_hold_code_and_data_by_what_the_loader_may_write() {
        let file = write_object(&arm64_object()).unwrap();
        let info = read(&file).unwrap();
        let names: Vec<(&str, &str)> = info.sections.iter().map(|s| (s.segment.as_str(), s.name.as_str())).collect();
        assert_eq!(names, [("__TEXT", "__text"), ("__DATA", "__data"), ("__TEXT", "__const"), ("__DATA", "__const")]);
        let [text, data, constant, data_const] = &info.sections[..] else { panic!() };
        assert_eq!(text.flags, 0x8000_0400);
        assert_eq!((text.addr, text.align), (0, 16));
        // helper, padded to 16 bytes with nops, then main.
        assert_eq!(text.size, 16 + 36);
        assert_eq!(info.contents(&file, text)[..16], words(&[RET, NOP, NOP, NOP]));
        assert_eq!(info.contents(&file, data), [5, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(info.contents(&file, constant), b"hello\0");
        // The addends of the addresses are written in their places.
        let mut table = vec![0u8; 16];
        table[8] = 4;
        assert_eq!(info.contents(&file, data_const), table);
        // Addresses follow one another, each aligned; the file keeps them in
        // the same order.
        for pair in info.sections.windows(2) {
            assert!(pair[1].addr >= pair[0].addr + pair[0].size);
            assert_eq!(pair[1].addr % pair[1].align as u64, 0);
            assert_eq!(pair[1].offset as u64 - pair[0].offset as u64, pair[1].addr - pair[0].addr);
        }
    }

    #[test]
    fn symbols_are_grouped_as_dysymtab_tells() {
        let info = read(&write_object(&arm64_object()).unwrap()).unwrap();
        let names: Vec<&str> = info.symbols.iter().map(|s| s.name.as_str()).collect();
        // Local, then defined and seen by others, then undefined; the last
        // two sorted.
        assert_eq!(names, ["_helper", "_text", "_counter", "_main", "_table", "_environ", "_puts", "_stdout"]);
        assert_eq!(info.dysymtab, Some([0, 2, 2, 3, 5, 3]));
        let sym = |name: &str| info.symbols.iter().find(|s| s.name == name).unwrap();
        assert_eq!((sym("_helper").kind, sym("_helper").section, sym("_helper").value), (N_SECT, 1, 0));
        assert_eq!((sym("_main").kind, sym("_main").section, sym("_main").value), (N_SECT | N_EXT, 1, 16));
        assert_eq!((sym("_counter").kind, sym("_counter").section), (N_SECT | N_EXT, 2));
        assert_eq!(sym("_counter").value, info.sections[1].addr);
        assert_eq!((sym("_text").kind, sym("_text").section), (N_SECT, 3));
        assert_eq!(sym("_table").section, 4);
        assert_eq!((sym("_puts").kind, sym("_puts").section, sym("_puts").value), (N_UNDF | N_EXT, 0, 0));
        assert_eq!(info.undefined().collect::<Vec<_>>(), ["_environ", "_puts", "_stdout"]);
    }

    #[test]
    fn arm64_relocations() {
        let info = read(&write_object(&arm64_object()).unwrap()).unwrap();
        let name = |r: &RelocInfo| info.symbols[r.symbol as usize].name.clone();
        let text: Vec<(u32, u8, bool, u8, String)> = info.sections[0]
            .relocs
            .iter()
            .map(|r| {
                assert_eq!(r.external, r.kind != ARM64_RELOC_ADDEND);
                let what = if r.external { name(r) } else { format!("{}", r.symbol) };
                (r.address, r.kind, r.pcrel, r.length, what)
            })
            .collect();
        let s = |x: &str| x.to_string();
        // From the last to the first; main starts at 16. An addend comes
        // before the relocation it completes.
        assert_eq!(
            text,
            [
                (44, ARM64_RELOC_ADDEND, false, 2, s("8")),
                (44, ARM64_RELOC_PAGEOFF12, false, 2, s("_table")),
                (40, ARM64_RELOC_ADDEND, false, 2, s("8")),
                (40, ARM64_RELOC_PAGE21, true, 2, s("_table")),
                (36, ARM64_RELOC_GOT_LOAD_PAGEOFF12, false, 2, s("_stdout")),
                (32, ARM64_RELOC_GOT_LOAD_PAGE21, true, 2, s("_stdout")),
                (28, ARM64_RELOC_PAGEOFF12, false, 2, s("_counter")),
                (24, ARM64_RELOC_PAGE21, true, 2, s("_counter")),
                (20, ARM64_RELOC_BRANCH26, true, 2, s("_puts")),
                (16, ARM64_RELOC_BRANCH26, true, 2, s("_helper")),
            ]
        );
        let table: Vec<(u32, u8, bool, u8, String)> =
            info.sections[3].relocs.iter().map(|r| (r.address, r.kind, r.pcrel, r.length, name(r))).collect();
        assert_eq!(
            table,
            [(8, ARM64_RELOC_UNSIGNED, false, 3, s("_environ")), (0, ARM64_RELOC_UNSIGNED, false, 3, s("_counter"))]
        );
        assert!(info.sections[1].relocs.is_empty() && info.sections[2].relocs.is_empty());
    }

    #[test]
    fn arm64_addends_are_checked() {
        let with = |kind, addend| {
            let f = function("f", Linkage::Export, words(&[0x9000_0000, RET]), vec![reloc(0, kind, "far", addend)]);
            write_object(&Object {
                arch: Arch::Aarch64,
                os: Os::Macos,
                functions: vec![f],
                data: vec![],
                symbols: Default::default(),
            })
        };
        // A negative addend, in the 24 bits of the entry.
        let info = read(&with(RelocKind::A64AdrPage21, -8).unwrap()).unwrap();
        assert_eq!(info.sections[0].relocs[0].symbol, 0x00ff_fff8);
        assert!(with(RelocKind::A64AdrPage21, 1 << 23).is_err());
        assert!(with(RelocKind::A64GotPage21, 8).is_err());
        // Relocations of other architectures are refused.
        assert!(with(RelocKind::PcRel32, 0).is_err());
        assert!(with(RelocKind::RvCall, 0).is_err());
    }

    #[test]
    fn x86_64_relocations_count_from_the_end_of_the_field() {
        // call puts; lea rax, [rip + counter]; mov rax, [rip + stdout@GOT];
        // lea rax, [rip + counter + 4]; ret
        let mut code = vec![0xe8, 0, 0, 0, 0];
        code.extend_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0]);
        code.extend_from_slice(&[0x48, 0x8b, 0x05, 0, 0, 0, 0]);
        code.extend_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3]);
        let relocs = vec![
            reloc(1, RelocKind::Call32, "puts", -4),
            reloc(8, RelocKind::PcRel32, "counter", -4),
            reloc(15, RelocKind::GotPcRel32, "stdout", -4),
            reloc(22, RelocKind::PcRel32, "counter", 0),
        ];
        let counter = data(
            "counter",
            Linkage::Local,
            true,
            &[0; 8],
            vec![Reloc { offset: 0, symbol: "counter".into(), addend: 8, form: ryvex_ir::RelocForm::Abs64 }],
        );
        let obj = Object {
            arch: Arch::X86_64,
            os: Os::Macos,
            functions: vec![function("main", Linkage::Export, code, relocs)],
            data: vec![counter],
            symbols: Default::default(),
        };
        let file = write_object(&obj).unwrap();
        let info = read(&file).unwrap();
        let text: Vec<(u32, u8, bool, u8, &str)> = info.sections[0]
            .relocs
            .iter()
            .map(|r| {
                assert!(r.external);
                (r.address, r.kind, r.pcrel, r.length, info.symbols[r.symbol as usize].name.as_str())
            })
            .collect();
        assert_eq!(
            text,
            [
                (22, X86_64_RELOC_SIGNED, true, 2, "_counter"),
                (15, X86_64_RELOC_GOT_LOAD, true, 2, "_stdout"),
                (8, X86_64_RELOC_SIGNED, true, 2, "_counter"),
                (1, X86_64_RELOC_BRANCH, true, 2, "_puts"),
            ]
        );
        // The fields hold what is added to the symbol: 0, and 4 for the last.
        let code = info.contents(&file, &info.sections[0]);
        assert_eq!(code[1..5], [0; 4]);
        assert_eq!(code[8..12], [0; 4]);
        assert_eq!(code[22..26], [4, 0, 0, 0]);
        assert_eq!(info.contents(&file, &info.sections[1]), [8, 0, 0, 0, 0, 0, 0, 0]);
        let r = &info.sections[1].relocs[0];
        assert_eq!((r.address, r.kind, r.pcrel, r.length), (0, X86_64_RELOC_UNSIGNED, false, 3));
        assert_eq!(info.flags, MH_SUBSECTIONS_VIA_SYMBOLS);
        // An address read from the GOT takes no addend.
        let f = function(
            "f",
            Linkage::Export,
            vec![0x48, 0x8b, 0x05, 0, 0, 0, 0],
            vec![reloc(3, RelocKind::GotPcRel32, "stdout", 0)],
        );
        assert!(
            write_object(&Object {
                arch: Arch::X86_64,
                os: Os::Macos,
                functions: vec![f],
                data: vec![],
                symbols: Default::default()
            })
            .is_err()
        );
    }

    /// The linker may move every symbol alone only if no address is computed
    /// from a neighbour: an addend beyond the object it names clears the flag.
    #[test]
    fn subsections_via_symbols_only_when_sound() {
        let object = |addend: i64| {
            let first = data("first", Linkage::Local, true, &[0; 8], vec![]);
            let second = data(
                "second",
                Linkage::Export,
                true,
                &[0; 8],
                vec![Reloc { offset: 0, symbol: "first".into(), addend, form: ryvex_ir::RelocForm::Abs64 }],
            );
            let obj = Object {
                arch: Arch::Aarch64,
                os: Os::Macos,
                functions: vec![],
                data: vec![first, second],
                symbols: Default::default(),
            };
            read(&write_object(&obj).unwrap()).unwrap().flags
        };
        assert_eq!(object(0), MH_SUBSECTIONS_VIA_SYMBOLS);
        // One past the end is still an address of the object.
        assert_eq!(object(8), MH_SUBSECTIONS_VIA_SYMBOLS);
        assert_eq!(object(16), 0);
        assert_eq!(object(-8), 0);
    }

    #[test]
    fn a_name_defined_twice_is_refused() {
        let f = || function("twice", Linkage::Export, words(&[RET]), vec![]);
        let obj = Object {
            arch: Arch::Aarch64,
            os: Os::Macos,
            functions: vec![f(), f()],
            data: vec![],
            symbols: Default::default(),
        };
        assert!(write_object(&obj).unwrap_err().0.contains("twice"));
    }

    #[test]
    fn zeros_named_sections_and_relative_addresses() {
        let object = |name: &str, writable: bool, bytes: &[u8], zeros: u64, section: Option<&str>| Data {
            zeros,
            section: section.map(String::from),
            ..data(name, Linkage::Local, writable, bytes, vec![])
        };
        let relative = |offset: u32, symbol: &str, addend: i64| Reloc {
            offset,
            symbol: symbol.into(),
            addend,
            form: ryvex_ir::RelocForm::Rel32,
        };
        for arch in [Arch::Aarch64, Arch::X86_64] {
            let mut offsets = object("offsets", false, &[0; 12], 0, Some("__DATA,__relptr"));
            offsets.relocs = vec![relative(4, "tail", 2), relative(8, "pool", 0)];
            let data = vec![
                Data { align: 16, ..object("pool", true, &[], 1 << 20, None) },
                object("tail", true, &[1, 2, 3], 5, None),
                object("first", false, &[7; 4], 0, Some("__DATA,__relptr")),
                offsets,
                object("more", true, &[], 3, None),
            ];
            let file =
                write_object(&Object { arch, os: Os::Macos, functions: vec![], data, symbols: Default::default() })
                    .unwrap();
            let info = read(&file).unwrap();
            let names: Vec<(&str, &str)> =
                info.sections.iter().map(|s| (s.segment.as_str(), s.name.as_str())).collect();
            assert_eq!(
                names,
                [("__TEXT", "__text"), ("__DATA", "__data"), ("__DATA", "__relptr"), ("__DATA", "__bss")]
            );
            let [_, data, named, bss] = &info.sections[..] else { panic!() };
            // The zeros after bytes are written out.
            assert_eq!(info.contents(&file, data), [1, 2, 3, 0, 0, 0, 0, 0]);
            // The zeros alone are the end of the segment, and not in the file.
            assert_eq!((bss.flags, bss.offset, bss.align), (S_ZEROFILL, 0, 16));
            assert_eq!(bss.size, (1 << 20) + 3);
            assert_eq!(bss.addr % 16, 0);
            assert!(bss.addr >= named.addr + named.size);
            assert!(file.len() < 4096, "{} bytes", file.len());
            let segment = &file[32..32 + 72];
            let u64_at = |at: usize| u64::from_le_bytes(segment[at..at + 8].try_into().unwrap());
            assert_eq!((u64_at(32), u64_at(48)), (bss.addr + bss.size, named.addr + named.size));
            let sym = |name: &str| info.symbols.iter().find(|s| s.name == name).unwrap();
            assert_eq!((sym("_pool").section, sym("_pool").value), (4, bss.addr));
            assert_eq!((sym("_more").section, sym("_more").value), (4, bss.addr + (1 << 20)));
            assert_eq!((sym("_offsets").section, sym("_offsets").value), (3, named.addr + 8));
            // A relative address is the difference of two symbols: its target
            // less the object that holds it; the field has the rest, the
            // addend less where the field is in that object.
            let (subtractor, unsigned) = match arch {
                Arch::Aarch64 => (ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED),
                _ => (X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_UNSIGNED),
            };
            let relocs: Vec<(u32, u8, bool, u8, bool, &str)> = named
                .relocs
                .iter()
                .map(|r| {
                    (r.address, r.kind, r.pcrel, r.length, r.external, info.symbols[r.symbol as usize].name.as_str())
                })
                .collect();
            assert_eq!(
                relocs,
                [
                    (16, subtractor, false, 2, true, "_offsets"),
                    (16, unsigned, false, 2, true, "_pool"),
                    (12, subtractor, false, 2, true, "_offsets"),
                    (12, unsigned, false, 2, true, "_tail"),
                ]
            );
            let contents = info.contents(&file, named);
            assert_eq!(contents[..8], [7, 7, 7, 7, 0, 0, 0, 0]);
            assert_eq!(contents[12..16], (-2i32).to_le_bytes());
            assert_eq!(contents[16..20], (-8i32).to_le_bytes());
            assert_eq!(info.flags, MH_SUBSECTIONS_VIA_SYMBOLS);
        }
    }

    /// Objects of no size, those of the empty structures of C, alone in
    /// their sections: each has its address.
    #[test]
    fn objects_of_no_size() {
        for arch in [Arch::Aarch64, Arch::X86_64] {
            for writable in [true, false] {
                let empty = |name: &str| data(name, Linkage::Export, writable, &[], vec![]);
                let data = vec![empty("a"), empty("b")];
                let file =
                    write_object(&Object { arch, os: Os::Macos, functions: vec![], data, symbols: Default::default() })
                        .unwrap();
                let info = read(&file).unwrap();
                let held: Vec<u64> = info.sections.iter().map(|s| s.size).filter(|&size| size > 0).collect();
                assert!(held.len() == 1 && held[0] >= 2, "{}: {held:?}", arch.name());
            }
        }
    }

    #[test]
    fn section_names_are_a_segment_and_a_section() {
        let object = |section: &str, zeros: u64| Object {
            arch: Arch::Aarch64,
            os: Os::Macos,
            functions: vec![],
            data: vec![Data { zeros, section: Some(section.into()), ..data("x", Linkage::Local, true, &[1], vec![]) }],
            symbols: Default::default(),
        };
        for name in ["relative_pointers", "__DATA,", ",__mine", "__DATA,__a_name_too_long", "__DATA,__a,__b"] {
            let e = write_object(&object(name, 0)).unwrap_err();
            let expected = format!(
                "@x: a section of a Mach-O object is named \"segment,section\" (16 bytes each at most), not \"{name}\""
            );
            assert_eq!(e.0, expected);
        }
        let info = read(&write_object(&object("__DATA,__sixteen_bytes_", 0)).unwrap()).unwrap();
        assert_eq!(info.sections[1].name, "__sixteen_bytes_");
        // Zeros in a section the object names are written out.
        let info = read(&write_object(&object("__DATA,__mine", 15)).unwrap()).unwrap();
        assert_eq!((info.sections[1].size, info.sections[1].flags), (16, 0));
        let e = write_object(&object("__DATA,__mine", 1 << 40)).unwrap_err();
        assert_eq!(e.0, "@x: 1099511627776 zero bytes after its 1 bytes do not fit in an object file");
    }

    /// The unwinding tables as clang writes them: `__compact_unwind` with
    /// the attribute of debugging sections, its functions and data by
    /// relocations relative to their sections, its personality by its
    /// symbol; the types of `__gcc_except_tab` and the personality of
    /// `__eh_frame` through the global offset table.
    #[test]
    fn unwinding_tables() {
        use crate::macho_unwind;
        use crate::unwind::Cfi::{DefCfa, DefCfaOffset, Saved};
        use crate::unwind::{CallSite, Pad, Unwind};
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let (got, unsigned) = match arch {
                Arch::X86_64 => (X86_64_RELOC_GOT, X86_64_RELOC_UNSIGNED),
                _ => (ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_UNSIGNED),
            };
            let (frame, odd) = match arch {
                Arch::X86_64 => {
                    (vec![DefCfa(7, 16), Saved(6, 16), DefCfa(6, 16)], vec![DefCfaOffset(16), Saved(3, 16)])
                }
                _ => (vec![DefCfa(29, 16), Saved(29, 16), Saved(30, 8)], vec![DefCfaOffset(16), Saved(19, 16)]),
            };
            let guarded = |rules: Vec<crate::unwind::Cfi>| Unwind {
                cfi: rules.into_iter().map(|r| (4, r)).collect(),
                calls: vec![CallSite { start: 8, end: 12, pad: Some(0) }],
                pads: vec![Pad {
                    at: 12,
                    cleanup: false,
                    clauses: vec![ryvex_ir::Clause::Catch(Some("_ZTIi".into()))],
                }],
                personality: Some("__gxx_personality_v0".into()),
                types: vec![Some("_ZTIi".into())],
            };
            let functions = vec![
                function("main", Linkage::Export, vec![0; 16], vec![]),
                function("odd", Linkage::Local, vec![0; 16], vec![]),
            ];
            let data = macho_unwind::tables(arch, &functions, &[guarded(frame), guarded(odd)]).unwrap();
            let file =
                write_object(&Object { arch, os: Os::Macos, functions, data, symbols: Default::default() }).unwrap();
            let info = read(&file).unwrap();
            let section = |name: &str| info.sections.iter().position(|s| s.name == name).unwrap();
            let names: Vec<(&str, u32, u32)> =
                info.sections.iter().map(|s| (s.name.as_str(), s.flags, s.align)).collect();
            assert_eq!(
                names,
                [
                    ("__text", 0x8000_0400, 16),
                    ("__gcc_except_tab", 0, 4),
                    ("__compact_unwind", S_ATTR_DEBUG, 8),
                    ("__eh_frame", S_COALESCED | EH_FRAME_ATTRIBUTES, 8)
                ],
                "{}",
                arch.name()
            );
            assert!(info.symbols.iter().all(|s| !s.name.contains("compact_unwind")));
            // The entries: @main has its data, @odd only the DWARF mode.
            let compact = &info.sections[section("__compact_unwind")];
            let bytes = info.contents(&file, compact);
            let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let mut relocs: Vec<(u32, bool, u8, u8)> =
                compact.relocs.iter().map(|r| (r.address, r.external, r.kind, r.length)).collect();
            relocs.sort();
            assert_eq!(
                relocs,
                [(0, false, unsigned, 3), (16, true, unsigned, 3), (24, false, unsigned, 3), (32, false, unsigned, 3)]
            );
            let to = |at: u32| compact.relocs.iter().find(|r| r.address == at).unwrap();
            assert_eq!(to(0).symbol as usize, section("__text") + 1);
            assert_eq!(to(32).symbol as usize, section("__text") + 1);
            assert_eq!(info.symbols[to(16).symbol as usize].name, "___gxx_personality_v0");
            assert_eq!(to(24).symbol as usize, section("__gcc_except_tab") + 1);
            let text = &info.sections[section("__text")];
            assert_eq!([u64_at(0), u64_at(32)], [text.addr, text.addr + 16]);
            let table = &info.sections[section("__gcc_except_tab")];
            assert_eq!(u64_at(24), table.addr);
            assert_eq!(u64_at(56), 0, "the DWARF mode names no data");
            // The type and the personality through the GOT: pcrel, 4 bytes,
            // by symbol; the field holds 4 on x86-64 (the end of the field
            // is where the address counts from), 0 on arm64.
            let gots: Vec<(&str, &str, bool, u8, u32)> = info
                .sections
                .iter()
                .flat_map(|s| s.relocs.iter().filter(|r| r.kind == got).map(move |r| (s, r)))
                .map(|(s, r)| {
                    let at = r.address as usize;
                    let content = u32::from_le_bytes(info.contents(&file, s)[at..at + 4].try_into().unwrap());
                    (
                        s.name.as_str(),
                        info.symbols[r.symbol as usize].name.as_str(),
                        r.pcrel && r.external,
                        r.length,
                        content,
                    )
                })
                .collect();
            let field = if arch == Arch::X86_64 { 4 } else { 0 };
            assert_eq!(
                gots,
                [
                    ("__gcc_except_tab", "__ZTIi", true, 2, field),
                    ("__gcc_except_tab", "__ZTIi", true, 2, field),
                    ("__eh_frame", "___gxx_personality_v0", true, 2, field)
                ],
                "{}",
                arch.name()
            );
        }
    }

    /// The addresses of constructors: a section of the type of
    /// `__mod_init_func`, aligned to 8 bytes, without symbols, each address
    /// an external `UNSIGNED` relocation of 8 bytes that names its
    /// function, as clang writes them, on both architectures.
    #[test]
    fn constructors_in_mod_init_func() {
        for arch in [Arch::Aarch64, Arch::X86_64] {
            let ret = if arch == Arch::Aarch64 { words(&[RET]) } else { vec![0xc3] };
            let pointer = |name: &str, target: &str| {
                let reloc = Reloc { offset: 0, symbol: target.into(), addend: 0, form: ryvex_ir::RelocForm::Abs64 };
                Data { section: Some(MOD_INIT_FUNC.into()), ..data(name, Linkage::Local, true, &[0; 8], vec![reloc]) }
            };
            let object = Object {
                arch,
                os: Os::Macos,
                functions: vec![
                    function("first", Linkage::Local, ret.clone(), vec![]),
                    function("second", Linkage::Export, ret, vec![]),
                ],
                data: vec![pointer("init.0", "first"), pointer("init.1", "second")],
                symbols: Default::default(),
            };
            let info = read(&write_object(&object).unwrap()).unwrap();
            let s = info.sections.iter().find(|s| s.name == "__mod_init_func").unwrap();
            assert_eq!((s.segment.as_str(), s.size, s.align, s.flags), ("__DATA", 16, 8, S_MOD_INIT_FUNC_POINTERS));
            let names: Vec<&str> = info.symbols.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(names, ["_first", "_second"]);
            let unsigned = if arch == Arch::Aarch64 { ARM64_RELOC_UNSIGNED } else { X86_64_RELOC_UNSIGNED };
            let entry = |address, symbol| RelocInfo {
                address,
                symbol,
                pcrel: false,
                length: 3,
                external: true,
                kind: unsigned,
            };
            assert_eq!(s.relocs, [entry(8, 1), entry(0, 0)]);
            assert_eq!(info.flags, MH_SUBSECTIONS_VIA_SYMBOLS);
        }
    }
}
