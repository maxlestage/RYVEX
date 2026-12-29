//! ELF files, written by RYVEX itself: relocatable objects (`.o`) for a system
//! linker, and static executables, linked here without any other tool.
//!
//! The fields of a file are in the byte order of its architecture
//! ([`Arch::byte_order`]): the headers, the symbols, the relocation records,
//! the addresses written into data, and the instructions a relocation
//! patches.
//!
//! The files of i686, RISC-V 32 and ARMv7 are of class 32
//! ([`Arch::pointer_bits`]): headers, symbols and records of 32-bit fields.
//! Those of i686 and ARMv7 have relocations without addends (`.rel` sections
//! of `Elf32_Rel`, as the i386 ABI and the ARM ELF ABI have them): the
//! addend of each is written in what it patches, the bytes of data, the
//! field of an ARM instruction (the 24 bits of a `bl`, the 16 of a `movw` or
//! a `movt`). Those of RISC-V 32 keep the addends in the records (`.rela`
//! sections of `Elf32_Rela`), the relocations being those of RISC-V 64. An
//! address the IR writes in 8 bytes of data ([`ryvex_ir::RelocForm::Abs64`])
//! is an `R_386_32`, an `R_RISCV_32` or an `R_ARM_ABS32` on the first 4, the
//! 4 others left zero.
//!
//! An object of big-endian PowerPC64 that has a section [`OPD`] follows the
//! ELFv1 conventions (`e_flags` 1), not those of ELFv2: its data objects
//! there are the descriptors of its functions (symbols of functions), and
//! their addresses of [`TOC_BASE`] are `R_PPC64_TOC`, the TOC pointer of the
//! object. RYVEX does not link such objects itself. An object without code
//! is of both conventions (`e_flags` 0).

use crate::{Arch, CodeReloc, CompiledFunction, Error, Object, RelocKind, Result};
use ryvex_ir::{ByteOrder, Data, Linkage};
use std::collections::{HashMap, HashSet};

const SHT_PROGBITS: u32 = 1;
const SHT_INIT_ARRAY: u32 = 14;
const SHT_FINI_ARRAY: u32 = 15;
const SHT_PREINIT_ARRAY: u32 = 16;
const SHT_NOTE: u32 = 7;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_NOBITS: u32 = 8;
/// The section of the addresses of the instructions left at the start of the
/// functions ([`ryvex_ir::Entry`]).
const PATCHABLE: &str = "__patchable_function_entries";
/// The index of the unwinding tables of ARM.
const SHT_ARM_EXIDX: u32 = 0x7000_0001;
/// The build attributes of ARM.
const SHT_ARM_ATTRIBUTES: u32 = 0x7000_0003;
/// The section of the build attributes of ARM (`Tag_CPU_arch`,
/// `Tag_ABI_VFP_args`...): the object of data a backend of ARMv7 puts there
/// is the section of an object file, which the linkers merge and check,
/// with no symbol; the executables RYVEX links have none.
pub const ARM_ATTRIBUTES: &str = ".ARM.attributes";

/// Whether an object of data is the build attributes of ARM
/// ([`ARM_ATTRIBUTES`]).
pub fn is_attributes(d: &ryvex_ir::Data) -> bool {
    d.section.as_deref() == Some(ARM_ATTRIBUTES)
}

/// Whether an object of data is all the strings of the debugging information
/// of an object. GNU gold puts the strings of the objects of the C library
/// in a section of its own making, and those of a section without the flags
/// of strings at wrong places after them: it has these flags, as those of
/// other compilers. Its symbol is then that of the section, for a linker
/// that moves each string to find the one an offset names.
fn is_debug_strings(d: &ryvex_ir::Data) -> bool {
    d.linkage == Linkage::Local
        && match d.section.as_deref() {
            Some(".debug_str") => d.name == ".Ldebug_str",
            Some(".debug_line_str") => d.name == ".Ldebug_line_str",
            _ => false,
        }
}

/// The sections of the debugging information RYVEX writes, which are not
/// loaded with the program. Another whose name starts as theirs is one of
/// the program, and is loaded: rustc puts the names of the scripts of gdb
/// in `.debug_gdb_scripts`, and has `main` read them, so that they are kept.
const DEBUG_SECTIONS: [&str; 8] = [
    ".debug_abbrev",
    ".debug_frame",
    ".debug_info",
    ".debug_line",
    ".debug_line_str",
    ".debug_loclists",
    ".debug_rnglists",
    ".debug_str",
];

const SHF_MERGE: u64 = 0x10;
const SHF_STRINGS: u64 = 0x20;
const STT_SECTION: u8 = 3;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHF_INFO_LINK: u64 = 0x40;
const SHF_LINK_ORDER: u64 = 0x80;
/// The linker keeps the section when it leaves out what nothing reaches
/// (`--gc-sections`): an extension of GNU, which the header of the file
/// tells ([`ELFOSABI_GNU`]).
const SHF_GNU_RETAIN: u64 = 0x20_0000;
const ELFOSABI_GNU: u8 = 3;
/// What ends the name of the sections of [`SHF_GNU_RETAIN`] (`.text.retain`,
/// `.data.retain`): one of each kind is enough, as the linker keeps all it
/// holds. Clang has one for each definition.
const RETAINED: &str = "retain";
const SHF_GROUP: u64 = 0x200;
/// A group of sections, which the linker keeps or leaves out whole.
const SHT_GROUP: u32 = 17;
/// The first word of a group of which the linker keeps one among those of
/// the same signature.
const GRP_COMDAT: u32 = 1;
/// The most definitions of an object that have a group of their own: beyond,
/// the numbers of the sections would not fit in the 16 bits of a symbol, and
/// they are weak symbols of the common sections.
const MAX_GROUPS: usize = 16_000;
const SHF_TLS: u64 = 0x400;
const STT_TLS: u8 = 6;

/// The type of the symbol of a function the loader chooses, at the place of
/// the code of its resolver ([`ryvex_ir::Ifunc`]).
const STT_GNU_IFUNC: u8 = 10;
const STV_HIDDEN: u8 = 2;
const STV_PROTECTED: u8 = 3;
/// The section of the read-only data that holds addresses, in
/// position-independent code (see [`crate::pic`]).
const DATA_REL_RO: &str = ".data.rel.ro";

/// The name a data object of zeros has for its section when it is a common
/// symbol (`SHN_COMMON`, the `int x;` of C with `-fcommon`): it is in no
/// section of the object, and the linker makes one of those of the same name,
/// as large as the largest, unless an object defines it. Another name than
/// that of any section a program may ask for.
pub const COMMON: &str = "*COM*";
const SHN_COMMON: u16 = 0xfff2;

/// The section of the function descriptors of PowerPC64 ELFv1.
pub const OPD: &str = ".opd";
/// The symbol whose address a descriptor of [`OPD`] holds for the TOC
/// pointer of its function.
pub const TOC_BASE: &str = ".TOC.";

/// The section of the address of a constructor (`fini` false) or a
/// destructor of a priority, named as clang names it for Linux: the
/// priority in decimal after a dot (`.init_array.101`, `.fini_array.500`),
/// none for the default priority ([`crate::coff::DEFAULT_PRIORITY`]),
/// `.init_array` and `.fini_array`. GNU ld and `ld.lld` sort these sections
/// by priority, the lowest first, those without one last
/// (`SORT_BY_INIT_PRIORITY`); the C library calls the addresses of
/// `.init_array` in that order before `main`, those of `.fini_array` in
/// the other order after it: the destructors of the default priority
/// first, the lowest priority last.
pub fn structor_section(fini: bool, priority: u16) -> String {
    let base = if fini { ".fini_array" } else { ".init_array" };
    if priority == crate::coff::DEFAULT_PRIORITY { base.to_string() } else { format!("{base}.{priority}") }
}

/// What a section of [`structor_section`] holds: destructors (true) or
/// constructors, and their priority. GCC writes the priority on five digits
/// (`.init_array.00101`): the same priority.
pub fn structors_of_section(section: &str) -> Option<(bool, u16)> {
    let (fini, rest) = if let Some(rest) = section.strip_prefix(".init_array") {
        (false, rest)
    } else {
        (true, section.strip_prefix(".fini_array")?)
    };
    if rest.is_empty() {
        return Some((fini, crate::coff::DEFAULT_PRIORITY));
    }
    let digits = rest.strip_prefix('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((fini, digits.parse().ok()?))
}

/// Whether a section holds the addresses of constructors or destructors
/// for the C library of Linux ([`structor_section`]).
pub fn is_structor_section(section: &str) -> bool {
    structors_of_section(section).is_some()
}

/// The arrays of addresses of functions the startup code of a program calls:
/// before `main` those of `.preinit_array`, then those of `.init_array`, in
/// their order; after it those of `.fini_array`, in the other order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StartupArray {
    Preinit,
    Init,
    Fini,
}

impl StartupArray {
    /// The symbols of its first address and of the end of its last, which
    /// the linker defines.
    pub fn bounds(self) -> (&'static str, &'static str) {
        match self {
            StartupArray::Preinit => ("__preinit_array_start", "__preinit_array_end"),
            StartupArray::Init => ("__init_array_start", "__init_array_end"),
            StartupArray::Fini => ("__fini_array_start", "__fini_array_end"),
        }
    }
}

/// Where the addresses of a section go in the arrays of the startup code,
/// as the default script of GNU ld places them: the array; the place of the
/// section in it, by which the linker sorts the sections of all the objects
/// (`SORT_BY_INIT_PRIORITY`: those of a priority, the lowest first, then
/// those without one, each group in the order of the objects); and whether
/// its addresses are in the other order (`.ctors` and `.dtors`, whose
/// addresses GCC wrote for a loop that starts at their end: GNU ld copies
/// their words backwards into `.init_array` and `.fini_array`, and reads the
/// priority of `.ctors.N` as 65535 - N). `None` for any other section.
pub fn startup_array(section: &str) -> Option<(StartupArray, (bool, u16), bool)> {
    if section == ".preinit_array" {
        return Some((StartupArray::Preinit, (false, 0), false));
    }
    let plain = |s: &str| s == ".init_array" || s == ".fini_array";
    if let Some((fini, priority)) = structors_of_section(section) {
        let array = if fini { StartupArray::Fini } else { StartupArray::Init };
        return Some((array, (plain(section), priority), false));
    }
    let (array, rest) = if let Some(rest) = section.strip_prefix(".ctors") {
        (StartupArray::Init, rest)
    } else {
        (StartupArray::Fini, section.strip_prefix(".dtors")?)
    };
    if rest.is_empty() {
        return Some((array, (true, crate::coff::DEFAULT_PRIORITY), true));
    }
    let digits = rest.strip_prefix('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u16 = digits.parse().ok()?;
    Some((array, (false, u16::MAX - n), true))
}

/// The words of a data object of `.ctors` or `.dtors` in the other order,
/// with their relocations: as GNU ld copies them into `.init_array` and
/// `.fini_array`.
fn reversed_words(d: &Data, word: usize) -> Data {
    let mut out = d.clone();
    let size = d.size() as usize;
    let mut bytes = d.bytes.clone();
    bytes.resize(size, 0);
    let mut words: Vec<&[u8]> = bytes.chunks(word).collect();
    words.reverse();
    out.bytes = words.concat();
    out.zeros = 0;
    for r in &mut out.relocs {
        let at = r.offset as usize;
        r.offset = (size - word * (at / word + 1) + at % word) as u32;
    }
    out
}

/// Whether a data object is a function descriptor of PowerPC64 ELFv1.
fn descriptor(arch: Arch, d: &Data) -> bool {
    arch == Arch::Ppc64 && d.section.as_deref() == Some(OPD)
}

/// Whether an object of PowerPC64 follows ELFv1: it has function descriptors.
fn elfv1(arch: Arch, data: &[Data]) -> bool {
    data.iter().any(|d| descriptor(arch, d))
}

/// Whether a relocation of a data object is the TOC pointer of a descriptor.
fn toc_base(arch: Arch, d: &Data, r: &ryvex_ir::Reloc) -> bool {
    descriptor(arch, d) && r.symbol == TOC_BASE
}

/// The index of `.tdata` in an object that has thread-local variables: after
/// the sections every object has.
const TDATA: u16 = 7;

fn machine(arch: Arch) -> Result<(u16, u32)> {
    match arch {
        Arch::X86_64 => Ok((62, 0)),
        Arch::Aarch64 => Ok((183, 0)),
        // Double-precision float ABI: LP64D for a file of class 64, ILP32D
        // for one of class 32; EF_RISCV_RVC, for the instructions of 16
        // bits.
        Arch::Riscv64 | Arch::Riscv32 => Ok((243, 0x4 | u32::from(crate::cpu::compressed()))),
        // The LP64D ABI, objects of version 1 (relocations without a stack machine).
        Arch::Loongarch64 => Ok((258, 0x43)),
        // The ELFv2 ABI, in both byte orders.
        Arch::Ppc64le | Arch::Ppc64 => Ok((21, 2)),
        // EM_MIPS: MIPS64 release 2 (which the n64 ABI goes with, for a
        // file of class 64), code that follows the conventions of
        // position-independent code without being so (EF_MIPS_CPIC), the
        // legacy encoding of NaN (no EF_MIPS_NAN2008).
        Arch::Mips64el | Arch::Mips64 => Ok((8, 0x8000_0004)),
        // EM_S390.
        Arch::S390x => Ok((22, 0)),
        // EM_SPARCV9.
        Arch::Sparc64 => Ok((43, 0)),
        // EM_386.
        Arch::I686 => Ok((3, 0)),
        // EM_ARM: version 5 of the EABI, the hard-float conventions
        // (EF_ARM_ABI_FLOAT_HARD).
        Arch::Armv7 => Ok((40, 0x0500_0400)),
        Arch::Wasm32 => Err(Error("WebAssembly has no ELF files".into())),
    }
}

/// A table of names, as ELF keeps them.
#[derive(Default)]
struct Strtab {
    bytes: Vec<u8>,
    index: HashMap<String, u32>,
}

impl Strtab {
    fn new() -> Strtab {
        Strtab { bytes: vec![0], index: HashMap::new() }
    }

    fn add(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(&i) = self.index.get(s) {
            return i;
        }
        let i = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.index.insert(s.to_string(), i);
        i
    }
}

struct Section {
    name: String,
    kind: u32,
    flags: u64,
    addr: u64,
    data: Vec<u8>,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
    /// Where it goes in the file, when the layout is fixed by the caller.
    offset: Option<u64>,
    /// The size in memory of a section without bytes in the file (`.bss`).
    nobits: u64,
}

impl Section {
    fn new(name: &str, kind: u32, flags: u64, data: Vec<u8>, align: u64) -> Section {
        Section {
            name: name.into(),
            kind,
            flags,
            addr: 0,
            data,
            link: 0,
            info: 0,
            align,
            entsize: 0,
            offset: None,
            nobits: 0,
        }
    }
}

/// Integers as the files of an architecture hold them.
#[derive(Clone, Copy)]
struct Enc(ByteOrder);

/// Whether the files of an architecture are of class 64 (or 32).
fn wide(arch: Arch) -> bool {
    arch.pointer_bits() == 64
}

/// Whether the relocations of an architecture keep their addends in the
/// bytes they patch (`Elf32_Rel`): i686 and ARMv7; the others have records
/// with addends (`Elf64_Rela`, `Elf32_Rela`).
fn implicit_addends(arch: Arch) -> bool {
    matches!(arch, Arch::I686 | Arch::Armv7)
}

impl Enc {
    fn of(arch: Arch) -> Enc {
        Enc(arch.byte_order())
    }

    /// An address, a size or an offset: 8 bytes in a file of class 64, 4 in
    /// one of class 32.
    fn word(self, wide: bool, x: u64) -> Vec<u8> {
        if wide { self.u64(x).to_vec() } else { self.u32(x as u32).to_vec() }
    }

    fn u16(self, x: u16) -> [u8; 2] {
        match self.0 {
            ByteOrder::Little => x.to_le_bytes(),
            ByteOrder::Big => x.to_be_bytes(),
        }
    }

    fn u32(self, x: u32) -> [u8; 4] {
        match self.0 {
            ByteOrder::Little => x.to_le_bytes(),
            ByteOrder::Big => x.to_be_bytes(),
        }
    }

    fn u64(self, x: u64) -> [u8; 8] {
        match self.0 {
            ByteOrder::Little => x.to_le_bytes(),
            ByteOrder::Big => x.to_be_bytes(),
        }
    }
}

struct Sym {
    name: u32,
    info: u8,
    /// The visibility: 0 (default), 2 (`STV_HIDDEN`) or 3 (`STV_PROTECTED`).
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

/// The bytes of a symbol table (`Elf64_Sym` or `Elf32_Sym`).
fn sym_bytes(e: Enc, wide: bool, syms: &[Sym]) -> Vec<u8> {
    let mut out = vec![0u8; sym_size(wide) as usize]; // the null symbol
    for s in syms {
        out.extend_from_slice(&e.u32(s.name));
        if wide {
            out.push(s.info);
            out.push(s.other);
            out.extend_from_slice(&e.u16(s.shndx));
            out.extend_from_slice(&e.u64(s.value));
            out.extend_from_slice(&e.u64(s.size));
        } else {
            out.extend_from_slice(&e.u32(s.value as u32));
            out.extend_from_slice(&e.u32(s.size as u32));
            out.push(s.info);
            out.push(s.other);
            out.extend_from_slice(&e.u16(s.shndx));
        }
    }
    out
}

/// The bytes of a symbol.
fn sym_size(wide: bool) -> u64 {
    if wide { 24 } else { 16 }
}

/// A section of relocations, linked to the symbol table (section 4):
/// `.rela*` of `Elf64_Rela` for class 64; for class 32, `.rel*` of
/// `Elf32_Rel` (i686, ARMv7) or `.rela*` of `Elf32_Rela`.
fn reloc_section(arch: Arch, target: &str, info: u32, bytes: Vec<u8>) -> Section {
    let (name, kind, entsize, align) = if wide(arch) {
        (format!(".rela{target}"), SHT_RELA, 24, 8)
    } else if implicit_addends(arch) {
        (format!(".rel{target}"), SHT_REL, 8, 4)
    } else {
        (format!(".rela{target}"), SHT_RELA, 12, 4)
    };
    let mut s = Section::new(&name, kind, SHF_INFO_LINK, bytes, align);
    s.link = 4;
    s.info = info;
    s.entsize = entsize;
    s
}

/// Writes the header, the program headers, the sections and their table;
/// `osabi`, the system the header names (0 for System V and Linux, 9 for
/// FreeBSD: [`osabi`]).
fn write_elf(
    kind: u16,
    arch: Arch,
    osabi: u8,
    entry: u64,
    phdrs: &[[u64; 7]],
    phdr_flags: &[u32],
    sections: &[Section],
) -> Result<Vec<u8>> {
    let (mach, mut flags) = machine(arch)?;
    if arch == Arch::Ppc64 && sections.iter().any(|s| s.name == OPD) {
        // ELFv1.
        flags = 1;
    } else if arch == Arch::Ppc64 && kind == 1 {
        // An object without code is of both conventions, and says none: the
        // linker would refuse it among those of ELFv1.
        let code = |s: &Section| s.flags & SHF_EXECINSTR != 0 && !s.data.is_empty();
        if !sections.iter().any(code) {
            flags = 0;
        }
    }
    if arch == Arch::Armv7 && !crate::arm::current().hard_float {
        // The soft-float convention of ARM Linux (`gnueabi`, see
        // `crate::arm`): none said in an object, as clang has it (the
        // linker reads the build attributes), EF_ARM_ABI_FLOAT_SOFT in an
        // executable, as the linkers write it.
        flags = if kind == 1 { 0x0500_0000 } else { 0x0500_0200 };
    }
    if matches!(arch, Arch::Mips64el | Arch::Mips64) && kind == 1 && crate::pic::current().model.is_relocatable() {
        // Position-independent code (EF_MIPS_PIC), see `crate::pic`.
        flags |= 2;
    }
    let enc = Enc::of(arch);
    let w = wide(arch);
    // The sizes of the header, of a program header, of a section header.
    let (ehsize, phentsize, shentsize) = if w { (64, 56, 64) } else { (52, 32, 40) };
    let word = |x: u64| enc.word(w, x);
    let mut shstr = Strtab::new();
    let names: Vec<u32> = sections.iter().map(|s| shstr.add(&s.name)).collect();
    let shstr_name = shstr.add(".shstrtab");
    let mut out = vec![0u8; ehsize + phentsize * phdrs.len()];
    let mut offsets = vec![];
    for s in sections {
        let align = s.align.max(1) as usize;
        match s.offset {
            Some(at) => {
                assert!(out.len() as u64 <= at, "sections overlap in the file");
                out.resize(at as usize, 0);
            }
            None => out.resize(out.len().next_multiple_of(align), 0),
        }
        offsets.push(out.len() as u64);
        out.extend_from_slice(&s.data);
    }
    let shstr_off = out.len() as u64;
    out.extend_from_slice(&shstr.bytes);
    out.resize(out.len().next_multiple_of(8), 0);
    let shoff = out.len() as u64;
    let shnum = sections.len() + 2;
    out.extend_from_slice(&vec![0u8; shentsize]); // the null section
    let mut header = |name: u32, kind: u32, flags: u64, addr: u64, offset: u64, size: u64, s: Option<&Section>| {
        let mut h = vec![];
        h.extend_from_slice(&enc.u32(name));
        h.extend_from_slice(&enc.u32(kind));
        h.extend_from_slice(&word(flags));
        h.extend_from_slice(&word(addr));
        h.extend_from_slice(&word(offset));
        h.extend_from_slice(&word(size));
        h.extend_from_slice(&enc.u32(s.map_or(0, |s| s.link)));
        h.extend_from_slice(&enc.u32(s.map_or(0, |s| s.info)));
        h.extend_from_slice(&word(s.map_or(1, |s| s.align)));
        h.extend_from_slice(&word(s.map_or(0, |s| s.entsize)));
        debug_assert_eq!(h.len(), shentsize);
        out.extend_from_slice(&h);
    };
    for (i, s) in sections.iter().enumerate() {
        header(names[i], s.kind, s.flags, s.addr, offsets[i], s.data.len() as u64 + s.nobits, Some(s));
    }
    header(shstr_name, SHT_STRTAB, 0, 0, shstr_off, shstr.bytes.len() as u64, None);

    // The ELF header.
    let data = if enc.0 == ByteOrder::Big { 2 } else { 1 };
    let class = if w { 2 } else { 1 };
    let mut e = vec![0x7f, b'E', b'L', b'F', class, data, 1, osabi, 0, 0, 0, 0, 0, 0, 0, 0];
    e.extend_from_slice(&enc.u16(kind));
    e.extend_from_slice(&enc.u16(mach));
    e.extend_from_slice(&enc.u32(1u32));
    e.extend_from_slice(&word(entry));
    e.extend_from_slice(&word(if phdrs.is_empty() { 0 } else { ehsize as u64 }));
    e.extend_from_slice(&word(shoff));
    e.extend_from_slice(&enc.u32(flags));
    e.extend_from_slice(&enc.u16(ehsize as u16));
    e.extend_from_slice(&enc.u16(if phdrs.is_empty() { 0 } else { phentsize as u16 }));
    e.extend_from_slice(&enc.u16(phdrs.len() as u16));
    e.extend_from_slice(&enc.u16(shentsize as u16));
    e.extend_from_slice(&enc.u16(shnum as u16));
    e.extend_from_slice(&enc.u16((shnum - 1) as u16));
    out[..ehsize].copy_from_slice(&e);
    for (i, (p, &fl)) in phdrs.iter().zip(phdr_flags).enumerate() {
        let at = ehsize + phentsize * i;
        let [kind, off, vaddr, filesz, memsz, align, _] = *p;
        let mut h = vec![];
        h.extend_from_slice(&enc.u32(kind as u32));
        // The flags come second in a header of class 64, seventh in one of
        // class 32.
        if w {
            h.extend_from_slice(&enc.u32(fl));
        }
        for x in [off, vaddr, vaddr, filesz, memsz] {
            h.extend_from_slice(&word(x));
        }
        if !w {
            h.extend_from_slice(&enc.u32(fl));
        }
        h.extend_from_slice(&word(align));
        out[at..at + phentsize].copy_from_slice(&h);
    }
    Ok(out)
}

/// The ELF number of a relocation; for x86-64 relative addresses, whether
/// the symbol is a function.
fn reloc_type(arch: Arch, kind: RelocKind, to_function: bool) -> Result<u32> {
    Ok(match (arch, kind) {
        (Arch::X86_64, RelocKind::Abs64) => 1,
        // R_X86_64_32: the offsets of the debugging information in its
        // sections.
        (Arch::X86_64, RelocKind::Abs32) => 10,
        // R_X86_64_PLT32 for functions, R_X86_64_PC32 for data.
        (Arch::X86_64, RelocKind::Call32) => 4,
        // R_X86_64_REX_GOTPCRELX: the `mov` of position-independent code
        // that reads an address from the GOT, which the linker may turn
        // into a `lea` (see `crate::pic`).
        (Arch::X86_64, RelocKind::GotPcRel32) => 42,
        (Arch::X86_64, RelocKind::PcRel32) => {
            if to_function {
                4
            } else {
                2
            }
        }
        // R_AARCH64_PREL32, in data.
        (Arch::Aarch64, RelocKind::PcRel32) => 261,
        (Arch::Aarch64, RelocKind::Abs64) => 257,
        (Arch::Aarch64, RelocKind::Abs32) => 258,
        (Arch::Aarch64, RelocKind::A64Call26) => 283,
        (Arch::Aarch64, RelocKind::A64AdrPage21) => 275,
        (Arch::Aarch64, RelocKind::A64AddLo12) => 277,
        // R_AARCH64_ADR_GOT_PAGE and R_AARCH64_LD64_GOT_LO12_NC: an
        // address read from the GOT (see `crate::pic`).
        (Arch::Aarch64, RelocKind::A64GotPage21) => 311,
        (Arch::Aarch64, RelocKind::A64GotLo12) => 312,
        // R_AARCH64_TLSLE_ADD_TPREL_HI12, R_AARCH64_TLSLE_ADD_TPREL_LO12_NC.
        (Arch::Aarch64, RelocKind::A64TlsLeHi12) => 549,
        (Arch::Aarch64, RelocKind::A64TlsLeLo12) => 551,
        // R_RISCV_32_PCREL, in data.
        (Arch::Riscv64, RelocKind::PcRel32) => 57,
        (Arch::Riscv64, RelocKind::Abs64) => 2,
        // R_RISCV_32, R_LARCH_32, R_PPC64_ADDR32, R_MIPS_32, R_390_32,
        // R_SPARC_32: the offsets of the debugging information in its
        // sections, as on x86-64.
        (Arch::Riscv64, RelocKind::Abs32) => 1,
        (Arch::Riscv64, RelocKind::RvCall) => 19,
        (Arch::Riscv64, RelocKind::RvPcrelHi20) => 23,
        (Arch::Riscv64, RelocKind::RvPcrelLo12I) => 24,
        // Those of inline assembly.
        (Arch::Riscv64, RelocKind::RvJal) => 17,
        (Arch::Riscv64, RelocKind::RvHi20) => 26,
        (Arch::Riscv64, RelocKind::RvLo12I) => 27,
        (Arch::Riscv64, RelocKind::RvLo12S) => 28,
        (Arch::Riscv64, RelocKind::RvPcrelLo12S) => 25,
        // R_RISCV_GOT_HI20: an address read from the GOT (see `crate::pic`).
        (Arch::Riscv64, RelocKind::RvGotHi20) => 20,
        (Arch::Loongarch64, RelocKind::Abs64) => 2,
        (Arch::Loongarch64, RelocKind::Abs32) => 1,
        // R_LARCH_32_PCREL, in data.
        (Arch::Loongarch64, RelocKind::PcRel32) => 99,
        (Arch::Loongarch64, RelocKind::LaB26) => 66,
        (Arch::Loongarch64, RelocKind::LaPcalaHi20) => 71,
        // R_LARCH_GOT_PC_HI20 and R_LARCH_GOT_PC_LO12: an address read from
        // the GOT (see `crate::pic`).
        (Arch::Loongarch64, RelocKind::LaGotHi20) => 75,
        (Arch::Loongarch64, RelocKind::LaGotLo12) => 76,
        (Arch::Loongarch64, RelocKind::LaPcalaLo12) => 72,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::Abs64) => 38,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::Abs32) => 1,
        // R_PPC64_REL32, in data.
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PcRel32) => 26,
        // R_PPC64_REL24_NOTOC, R_PPC64_REL16_HA, R_PPC64_REL16_LO.
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcRel24) => 116,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcRel16Ha) => 252,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcRel16Lo) => 250,
        // R_PPC64_GOT16_HA, R_PPC64_GOT16_LO_DS: an address read from the
        // GOT (see `crate::pic`).
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcGot16Ha) => 17,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcGot16LoDs) => 59,
        // R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I.
        (Arch::Riscv64, RelocKind::RvTprelHi20) => 29,
        (Arch::Riscv64, RelocKind::RvTprelLo12I) => 30,
        // The other models of thread-local variables (see `crate::tls`):
        // R_X86_64_TPOFF32, R_X86_64_GOTTPOFF, R_X86_64_TLSGD,
        // R_X86_64_TLSLD, R_X86_64_DTPOFF32;
        // R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
        // R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, R_AARCH64_TLSDESC_ADR_PAGE21,
        // R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSDESC_ADD_LO12,
        // R_AARCH64_TLSDESC_CALL; R_RISCV_TLS_GOT_HI20, R_RISCV_TLS_GD_HI20,
        // R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12,
        // R_RISCV_TLSDESC_ADD_LO12, R_RISCV_TLSDESC_CALL.
        (Arch::X86_64, RelocKind::X64TpOff32) => 23,
        (Arch::X86_64, RelocKind::X64GotTpOff) => 22,
        (Arch::X86_64, RelocKind::X64TlsGd) => 19,
        (Arch::X86_64, RelocKind::X64TlsLd) => 20,
        (Arch::X86_64, RelocKind::X64DtpOff32) => 21,
        (Arch::Aarch64, RelocKind::A64TlsIePage21) => 541,
        (Arch::Aarch64, RelocKind::A64TlsIeLo12) => 542,
        (Arch::Aarch64, RelocKind::A64TlsDescPage21) => 562,
        (Arch::Aarch64, RelocKind::A64TlsDescLo12) => 563,
        (Arch::Aarch64, RelocKind::A64TlsDescAddLo12) => 564,
        (Arch::Aarch64, RelocKind::A64TlsDescCall) => 569,
        (Arch::Riscv64, RelocKind::RvTlsGotHi20) => 21,
        (Arch::Riscv64, RelocKind::RvTlsGdHi20) => 22,
        (Arch::Riscv64, RelocKind::RvTlsDescHi20) => 62,
        (Arch::Riscv64, RelocKind::RvTlsDescLoadLo12) => 63,
        (Arch::Riscv64, RelocKind::RvTlsDescAddLo12) => 64,
        (Arch::Riscv64, RelocKind::RvTlsDescCall) => 65,
        // R_ARM_TLS_LE32, R_ARM_TLS_IE32, R_ARM_TLS_GD32; R_386_TLS_LE,
        // R_386_TLS_GOTIE, R_386_TLS_GD, R_386_TLS_LDM, R_386_TLS_LDO_32.
        (Arch::Armv7, RelocKind::ArmTlsLe32) => 108,
        (Arch::Armv7, RelocKind::ArmTlsIe32) => 107,
        (Arch::Armv7, RelocKind::ArmTlsGd32) => 104,
        (Arch::I686, RelocKind::I386TlsLe) => 17,
        (Arch::I686, RelocKind::I386TlsGotIe) => 16,
        (Arch::I686, RelocKind::I386TlsGd) => 18,
        (Arch::I686, RelocKind::I386TlsLdm) => 19,
        (Arch::I686, RelocKind::I386TlsLdo32) => 32,
        // R_LARCH_TLS_LE_HI20, R_LARCH_TLS_LE_LO12.
        (Arch::Loongarch64, RelocKind::LaTlsLeHi20) => 83,
        (Arch::Loongarch64, RelocKind::LaTlsLeLo12) => 84,
        // R_PPC64_TPREL16_HA, R_PPC64_TPREL16_LO.
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcTprel16Ha) => 72,
        (Arch::Ppc64le | Arch::Ppc64, RelocKind::PpcTprel16Lo) => 70,
        // R_MIPS_64, R_MIPS_PC32, R_MIPS_26, R_MIPS_HIGHEST, R_MIPS_HIGHER,
        // R_MIPS_HI16, R_MIPS_LO16.
        (Arch::Mips64el | Arch::Mips64, RelocKind::Abs64) => 18,
        (Arch::Mips64el | Arch::Mips64, RelocKind::Abs32) => 2,
        (Arch::Mips64el | Arch::Mips64, RelocKind::PcRel32) => 248,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsCall26) => 4,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsHighest) => 29,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsHigher) => 28,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsHi16) => 5,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsLo16) => 6,
        // Position-independent code (see `crate::pic`): R_MIPS_GPREL16,
        // R_MIPS_SUB and R_MIPS_HI16 or R_MIPS_LO16 in one record of n64
        // (the first type in the low byte), R_MIPS_GOT_DISP,
        // R_MIPS_GOT_PAGE, R_MIPS_GOT_OFST, R_MIPS_CALL16.
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsGpHi16) => 7 | 24 << 8 | 5 << 16,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsGpLo16) => 7 | 24 << 8 | 6 << 16,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsGotDisp) => 19,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsGotPage) => 20,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsGotOfst) => 21,
        (Arch::Mips64el | Arch::Mips64, RelocKind::MipsCall16) => 11,
        // R_390_64, R_390_PC32, R_390_PC32DBL, R_390_PLT32DBL.
        (Arch::S390x, RelocKind::Abs64) => 22,
        (Arch::S390x, RelocKind::Abs32) => 4,
        (Arch::S390x, RelocKind::PcRel32) => 5,
        (Arch::S390x, RelocKind::S390Pc32Dbl) => 19,
        (Arch::S390x, RelocKind::S390Plt32Dbl) => 20,
        // R_390_GOTENT: an address read from the GOT (see `crate::pic`).
        (Arch::S390x, RelocKind::S390GotEnt) => 26,
        // R_SPARC_64, R_SPARC_DISP32, R_SPARC_WDISP30, R_SPARC_H44,
        // R_SPARC_M44, R_SPARC_L44.
        (Arch::Sparc64, RelocKind::Abs64) => 32,
        (Arch::Sparc64, RelocKind::Abs32) => 3,
        (Arch::Sparc64, RelocKind::PcRel32) => 6,
        (Arch::Sparc64, RelocKind::SparcCall30) => 7,
        (Arch::Sparc64, RelocKind::SparcH44) => 50,
        (Arch::Sparc64, RelocKind::SparcM44) => 51,
        (Arch::Sparc64, RelocKind::SparcL44) => 52,
        // R_SPARC_PC22, R_SPARC_PC10, R_SPARC_GOT22, R_SPARC_GOT10,
        // R_SPARC_WPLT30: those of position-independent code (see
        // `crate::pic`).
        (Arch::Sparc64, RelocKind::SparcPc22) => 17,
        (Arch::Sparc64, RelocKind::SparcPc10) => 16,
        (Arch::Sparc64, RelocKind::SparcGot22) => 15,
        (Arch::Sparc64, RelocKind::SparcGot10) => 13,
        (Arch::Sparc64, RelocKind::SparcWplt30) => 18,
        // R_386_32 (an address of 8 bytes in data is one of 4, the upper
        // half left zero), R_386_PC32 (calls included, but in
        // position-independent code).
        (Arch::I686, RelocKind::Abs32 | RelocKind::Abs64 | RelocKind::I386Own32) => 1,
        (Arch::I686, RelocKind::PcRel32 | RelocKind::Call32) => 2,
        // R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC, R_386_PLT32: those of
        // position-independent code (see `crate::pic`).
        (Arch::I686, RelocKind::I386Got32X) => 43,
        (Arch::I686, RelocKind::I386GotOff) => 9,
        (Arch::I686, RelocKind::I386GotPc) => 10,
        (Arch::I686, RelocKind::I386Plt32) => 4,
        // RISC-V 32: R_RISCV_32 (an address of 8 bytes in data is one of 4,
        // as on i686), R_RISCV_32_PCREL, and the relocations of the code of
        // RISC-V 64.
        (Arch::Riscv32, RelocKind::Abs32 | RelocKind::Abs64) => 1,
        (Arch::Riscv32, RelocKind::PcRel32) => 57,
        (Arch::Riscv32, RelocKind::RvCall) => 19,
        (Arch::Riscv32, RelocKind::RvPcrelHi20) => 23,
        (Arch::Riscv32, RelocKind::RvPcrelLo12I) => 24,
        (Arch::Riscv32, RelocKind::RvJal) => 17,
        (Arch::Riscv32, RelocKind::RvHi20) => 26,
        (Arch::Riscv32, RelocKind::RvLo12I) => 27,
        (Arch::Riscv32, RelocKind::RvLo12S) => 28,
        (Arch::Riscv32, RelocKind::RvPcrelLo12S) => 25,
        (Arch::Riscv32, RelocKind::RvTprelHi20) => 29,
        (Arch::Riscv32, RelocKind::RvTprelLo12I) => 30,
        (Arch::Riscv32, RelocKind::RvGotHi20) => 20,
        (Arch::Riscv32, RelocKind::RvTlsGotHi20) => 21,
        (Arch::Riscv32, RelocKind::RvTlsGdHi20) => 22,
        (Arch::Riscv32, RelocKind::RvTlsDescHi20) => 62,
        (Arch::Riscv32, RelocKind::RvTlsDescLoadLo12) => 63,
        (Arch::Riscv32, RelocKind::RvTlsDescAddLo12) => 64,
        (Arch::Riscv32, RelocKind::RvTlsDescCall) => 65,
        // ARMv7: R_ARM_ABS32 (an address of 8 bytes in data is one of 4),
        // R_ARM_REL32, R_ARM_CALL, R_ARM_MOVW_ABS_NC, R_ARM_MOVT_ABS.
        (Arch::Armv7, RelocKind::Abs32 | RelocKind::Abs64) => 2,
        (Arch::Armv7, RelocKind::PcRel32) => 3,
        (Arch::Armv7, RelocKind::ArmCall) => 28,
        (Arch::Armv7, RelocKind::ArmMovwAbs) => 43,
        (Arch::Armv7, RelocKind::ArmMovtAbs) => 44,
        // R_ARM_GOT_PREL, R_ARM_MOVW_PREL_NC, R_ARM_MOVT_PREL: those of
        // position-independent code (see `crate::pic`).
        (Arch::Armv7, RelocKind::ArmGotPrel) => 96,
        (Arch::Armv7, RelocKind::ArmMovwPrel) => 45,
        (Arch::Armv7, RelocKind::ArmMovtPrel) => 46,
        // The unwinding tables: R_ARM_PREL31, R_ARM_NONE.
        (Arch::Armv7, RelocKind::ArmPrel31) => 42,
        (Arch::Armv7, RelocKind::ArmNone) => 0,
        // Thumb-2 (see `crate::thumb`): R_ARM_THM_CALL,
        // R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVW_PREL_NC,
        // R_ARM_THM_MOVT_PREL.
        (Arch::Armv7, RelocKind::ThmCall) => 10,
        (Arch::Armv7, RelocKind::ThmMovwAbs) => 47,
        (Arch::Armv7, RelocKind::ThmMovtAbs) => 48,
        (Arch::Armv7, RelocKind::ThmMovwPrel) => 49,
        (Arch::Armv7, RelocKind::ThmMovtPrel) => 50,
        // The models of thread-local variables, by their own table.
        (a, RelocKind::Tls(r)) if r.elf_number(a).is_some() => r.elf_number(a).unwrap_or_default(),
        (a, k) => return Err(Error(format!("no {k:?} relocation on {}", a.name()))),
    })
}

/// The sections every object has, the null one included: what comes after
/// (`.tdata`, `.bss`, the sections objects name, the relocations) is
/// there only when the object needs it.
const FIXED_SECTIONS: u16 = 7;

/// The most bytes a section of an object file holds.
const MAX_OBJECT: usize = 1 << 31;

/// Whether a data object goes to `.bss` in a relocatable object: one that
/// is writable and made of zeros only. An object that names its section, or
/// that each thread has a copy of, is not placed there.
fn only_zeros(d: &ryvex_ir::Data) -> bool {
    d.writable && d.bytes.is_empty() && d.zeros > 0
}

/// A section a data object or a function names ([`ryvex_ir::Data::section`],
/// [`ryvex_ir::Function::section`]): those of the same name one after the
/// other. Or the section of one definition that every module that needs it
/// has ([`Linkage::Once`]), alone in a group that has its name, so that the
/// linker keeps that of one module.
#[derive(Default)]
struct NamedSection {
    name: String,
    bytes: Vec<u8>,
    /// The size of a section of zeros that the file does not hold.
    zeros: u64,
    writable: bool,
    code: bool,
    align: u64,
    rela: Vec<u8>,
    /// The number of its group, from 0.
    group: Option<usize>,
    /// The section whose order it follows (`SHF_LINK_ORDER`), 0 for none.
    follows: u16,
    /// It holds what the linker keeps ([`Object::retains`]), beside another
    /// section of the same name for the rest.
    retain: bool,
}

/// The index of the section `name` among `named`, added when it is not
/// there; one of a group is always a new one, of one definition. `retain`
/// tells whether the linker keeps what goes there though nothing reaches it.
fn named_section(named: &mut Vec<NamedSection>, name: &str, code: bool, group: Option<usize>, retain: bool) -> usize {
    let same = |s: &NamedSection| s.group.is_none() && s.code == code && s.retain == retain && s.name == name;
    let found = if group.is_none() { named.iter().position(same) } else { None };
    found.unwrap_or_else(|| {
        named.push(NamedSection { name: name.into(), code, group, retain, align: 1, ..Default::default() });
        named.len() - 1
    })
}

/// Whether the objects of a section are zeros the file does not hold, by its
/// name, as GCC and clang tell it: `.bss.mine`.
fn is_bss_name(name: &str) -> bool {
    [".bss", ".sbss"].iter().any(|p| name.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

/// The definitions of an object that each have a group: those that every
/// module that needs them has, and that have no other name. An alias is a
/// symbol of the section of its target, and another object may have a group
/// of the same signature without that name: the linker would then drop the
/// only definition of it. These stay in the common sections, as weak
/// symbols, and the copies the linker does not choose stay in the program,
/// where nothing reaches them.
pub(crate) fn groups_of(obj: &Object, is_tls: &dyn Fn(&str) -> bool) -> Vec<String> {
    if elfv1(obj.arch, &obj.data) {
        // The code and its descriptor are in two sections.
        return vec![];
    }
    let named: HashSet<&str> = obj.symbols.aliases.iter().map(|a| a.target.as_str()).collect();
    let functions = obj.functions.iter().filter(|f| f.linkage == Linkage::Once).map(|f| f.name.as_str());
    let data = obj.data.iter().filter(|d| d.linkage == Linkage::Once && !is_tls(&d.name)).map(|d| d.name.as_str());
    let groups: Vec<String> = functions.chain(data).filter(|n| !named.contains(n)).map(str::to_string).collect();
    if groups.len() > MAX_GROUPS { vec![] } else { groups }
}

/// The name the module gives a function: its code has another one than its
/// descriptor in ELFv1.
fn code_name(arch: Arch, f: &CompiledFunction) -> &str {
    f.name.strip_prefix(".L.").filter(|_| arch == Arch::Ppc64).unwrap_or(&f.name)
}

/// The index of the unwinding tables of ARM cut by the sections of the code:
/// the entries of the functions of `.text`, and, for each function of
/// another section, its entry in an object of its own, which follows the
/// order of that section (the linker sorts the indices by the code they are
/// about). `None` when all the code is in `.text`.
fn cut_index(data: &[Data], moved: &HashSet<&str>) -> Option<Vec<Data>> {
    let is_index = |d: &Data| d.section.as_deref() == Some(crate::unwind::ARM_EXIDX);
    if moved.is_empty() || !data.iter().any(is_index) {
        return None;
    }
    let mut out = vec![];
    for d in data {
        if !is_index(d) {
            out.push(d.clone());
            continue;
        }
        let mut common = Data { bytes: vec![], relocs: vec![], ..d.clone() };
        for (i, entry) in d.bytes.chunks(8).enumerate() {
            let at = 8 * i as u32;
            let relocs = d.relocs.iter().filter(|r| (at..at + 8).contains(&r.offset));
            let function = relocs.clone().find(|r| r.offset == at && r.form == ryvex_ir::RelocForm::Prel31);
            let own = function.filter(|r| moved.contains(r.symbol.as_str()));
            let mut one = Data { name: format!("{}.{i}", d.name), bytes: vec![], relocs: vec![], ..d.clone() };
            let to = if own.is_some() { &mut one } else { &mut common };
            let start = to.bytes.len() as u32;
            to.relocs.extend(relocs.map(|r| ryvex_ir::Reloc { offset: r.offset - at + start, ..r.clone() }));
            to.bytes.extend_from_slice(entry);
            if own.is_some() {
                out.push(one);
            }
        }
        out.push(common);
    }
    Some(out)
}

/// Whether the linkers define the symbols of [`table_name`] for a section:
/// its name is one of C.
fn is_table_section(section: &str) -> bool {
    !section.starts_with(|c: char| c.is_ascii_digit())
        && !section.is_empty()
        && section.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The section a symbol `__start_NAME` (false) or `__stop_NAME` (true) is a
/// bound of. The linkers define them for the sections whose name is one of
/// C, so that a program reads as one table what each of its files puts in
/// the section.
fn table_name(symbol: &str) -> Option<(&str, bool)> {
    let start = symbol.strip_prefix("__start_").map(|s| (s, false));
    start.or_else(|| symbol.strip_prefix("__stop_").map(|s| (s, true)))
}

/// Whether the linker defines `symbol` for a module: it is a bound of a
/// section ([`table_name`]) the module puts code or data in, not both.
pub fn is_bound_of_section(module: &ryvex_ir::Module, symbol: &str) -> bool {
    let Some((section, _)) = table_name(symbol).filter(|(s, _)| is_table_section(s)) else { return false };
    let code = module.functions.iter().any(|f| f.section.as_deref() == Some(section));
    code != module.data.iter().any(|d| d.section.as_deref() == Some(section))
}

/// The relocation that writes an address in a data object.
pub fn data_reloc_kind(form: ryvex_ir::RelocForm) -> RelocKind {
    match form {
        ryvex_ir::RelocForm::Abs64 => RelocKind::Abs64,
        ryvex_ir::RelocForm::Rel32 => RelocKind::PcRel32,
        ryvex_ir::RelocForm::Abs32 => RelocKind::Abs32,
        ryvex_ir::RelocForm::Prel31 => RelocKind::ArmPrel31,
        ryvex_ir::RelocForm::Needs => RelocKind::ArmNone,
        ryvex_ir::RelocForm::ImageRel32 => RelocKind::ImageRel32,
        // The unwinding tables of Mach-O, which an ELF file never holds.
        ryvex_ir::RelocForm::GotRel32 => RelocKind::GotPcRel32,
    }
}

/// The system the header of an ELF file of a system names (`EI_OSABI`):
/// `ELFOSABI_FREEBSD` for FreeBSD, as clang writes it, `ELFOSABI_NONE` (that
/// of System V, which Linux reads) for the others.
pub fn osabi(os: crate::Os) -> u8 {
    match os {
        crate::Os::Freebsd(_) => crate::freebsd::ELFOSABI_FREEBSD,
        _ => 0,
    }
}

/// Whether the C libraries and the linkers of an architecture have the
/// functions the loader chooses ([`ryvex_ir::Ifunc`]) as RYVEX writes them.
/// Not i686: its position-independent code calls a symbol the object keeps
/// for itself without the address of the GOT in ebx, which the entry of the
/// PLT of such a function reads.
pub fn has_ifuncs(arch: Arch) -> bool {
    matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Armv7 | Arch::Riscv64 | Arch::S390x)
}

/// Writes a relocatable object, for a system linker.
pub fn write_object(obj: &Object) -> Result<Vec<u8>> {
    write_object_with(obj, &HashSet::new())
}

/// Writes a relocatable object that has thread-local variables: the data
/// objects named in `thread_locals`, and those of the sections `.tdata` and
/// `.tbss` ([`crate::tls`]), go to `.tdata`, where each thread gets its own
/// copy of them, or to `.tbss` when they are only zeros (and do not name a
/// section, or name `.tbss`), and their symbols are thread-local, as are
/// the symbols of that set the object only refers to and those of the
/// relocations of thread-local variables
/// ([`RelocKind::is_thread_local`]). Their addresses are reached through
/// the thread pointer, with the relocations of the local-exec model
/// (`A64TlsLe*`, `RvTprel*`, `LaTlsLe*`, `PpcTprel16*`), or of the others
/// that [`crate::tls`] names.
///
/// For position-independent code ([`crate::pic`]), the read-only data that
/// holds absolute addresses goes to `.data.rel.ro`, the data's relative
/// addresses of symbols the object exports (those of its unwinding tables)
/// name local symbols at the same place, and the symbols hidden have the
/// visibility `STV_HIDDEN`, those protected `STV_PROTECTED`.
///
/// The definitions the linker takes one of ([`Linkage::is_weak`]) are weak
/// symbols, and those that every module that needs them has are in groups
/// ([`groups_of`]). The unwinding tables and the debugging information name
/// the code of such a function by a local symbol: it is about the code of
/// this object, whichever the linker chooses.
pub fn write_object_with(obj: &Object, thread_locals: &HashSet<String>) -> Result<Vec<u8>> {
    if crate::apart::is_in(obj) {
        let (rest, parts) = crate::apart::taken(obj);
        return crate::apart::join(&write_object_with(&rest, thread_locals)?, &parts);
    }
    // What the code protects itself from, said once for the object.
    if let Some(note) = crate::branch_protection::note(obj.arch).filter(|n| obj.data.iter().all(|d| d.name != n.name)) {
        let mut noted = obj.clone();
        noted.data.push(note);
        return write_object_with(&noted, thread_locals);
    }
    let arch = obj.arch;
    // The groups, and the section each function goes to besides `.text`.
    let tls_names: HashSet<String> = thread_locals
        .iter()
        .cloned()
        .chain(obj.data.iter().filter(|d| crate::tls::is_variable(d)).map(|d| d.name.clone()))
        .collect();
    let is_tls = |name: &str| tls_names.contains(name);
    let groups = groups_of(obj, &is_tls);
    let group_of: HashMap<&str, usize> = groups.iter().enumerate().map(|(i, g)| (g.as_str(), i)).collect();
    let sections: HashMap<&str, &str> =
        obj.symbols.sections.iter().map(|(f, s)| (f.as_str(), s.as_str())).filter(|&(_, s)| s != ".text").collect();
    // The number of a section is one of 16 bits in a symbol: that of a
    // section named, of its relocations, of its entries in the index of the
    // unwinding tables of ARM and of theirs, twice for those the linker keeps.
    let mut own: Vec<&str> = obj.data.iter().filter_map(|d| d.section.as_deref()).collect();
    own.extend(sections.values());
    own.sort_unstable();
    own.dedup();
    if own.len() * 8 + groups.len() * 3 > 0xfe00 {
        return Err(Error(format!("{} sections named in one object are not supported", own.len())));
    }
    let retained: HashSet<&str> = obj.symbols.used.iter().filter(|u| u.retain).map(|u| u.symbol.as_str()).collect();
    let code_section = |f: &CompiledFunction| {
        let name = code_name(arch, f);
        match (sections.get(name), group_of.get(f.name.as_str())) {
            (Some(s), group) => Some((s.to_string(), group.copied())),
            (None, Some(&g)) => Some((format!(".text.{}", f.name), Some(g))),
            // What the linker keeps is apart from what it may leave out.
            (None, None) => retained.contains(name).then(|| (format!(".text.{RETAINED}"), None)),
        }
    };
    let cut = if arch == Arch::Armv7 {
        let moved = obj.functions.iter().filter(|f| code_section(f).is_some()).map(|f| f.name.as_str()).collect();
        cut_index(&obj.data, &moved)
    } else {
        None
    };
    let cut = cut.map(|data| Object { data, ..obj.clone() });
    let obj = cut.as_ref().unwrap_or(obj);
    let enc = Enc::of(arch);
    let position = crate::pic::current();
    let relocatable = position.model.is_relocatable();
    let visibility = |name: &str| match name {
        _ if position.hidden.contains(name) => STV_HIDDEN,
        _ if position.protected.contains(name) => STV_PROTECTED,
        _ => 0,
    };
    let func_index: HashMap<&str, usize> =
        obj.functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
    // The sections that functions and data name, and those of the groups.
    let mut named: Vec<NamedSection> = vec![];
    // Code: the functions one after the other. The index in `named` of the
    // section of each, `None` for `.text`.
    let mut text = vec![];
    let mut func_at = vec![];
    let mut func_named: Vec<Option<usize>> = vec![];
    let patchable: HashMap<&str, u16> = obj.symbols.patchable.iter().map(|(f, n)| (f.as_str(), *n)).collect();
    let nop: &[u8] = if arch == Arch::Aarch64 { &[0x1f, 0x20, 0x03, 0xd5] } else { &[0x90] };
    for f in &obj.functions {
        let align = f.align.max(1) as usize;
        let pad = if matches!(arch, Arch::X86_64 | Arch::I686) { 0xcc } else { 0 };
        let own = code_section(f).map(|(name, group)| {
            let retain = retained.contains(code_name(arch, f));
            named_section(&mut named, &name, true, group, retain)
        });
        let code = match own {
            Some(k) => {
                named[k].align = named[k].align.max(align as u64);
                &mut named[k].bytes
            }
            None => &mut text,
        };
        code.resize(code.len().next_multiple_of(align), pad);
        for _ in 0..patchable.get(f.name.as_str()).copied().unwrap_or(0) {
            code.extend_from_slice(nop);
        }
        func_at.push(code.len() as u64);
        code.extend_from_slice(&f.code);
        func_named.push(own);
    }
    // Data: read-only, writable, and the writable objects that are only
    // zeros, which take no room in the file (`.bss`). The zeros after the
    // bytes of another object are written out: a relocatable object cannot
    // keep an object across two sections.
    let mut rodata = vec![];
    let mut data = vec![];
    let mut tdata = vec![];
    // The section a thread-local object names, `.tdata` or `.tbss`, is the
    // one of its kind.
    let section_of = |d: &ryvex_ir::Data| d.section.clone().filter(|s| !(is_tls(&d.name) && crate::tls::is_section(s)));
    let in_bss = |d: &ryvex_ir::Data| d.section.is_none() && !is_tls(&d.name) && only_zeros(d);
    let in_tbss = |d: &ryvex_ir::Data| {
        is_tls(&d.name) && only_zeros(d) && d.section.as_deref().is_none_or(|s| s.starts_with(".tbss"))
    };
    // The sections of zeros the file does not hold, by their names.
    let zeros_only = |d: &ryvex_ir::Data| d.writable && d.relocs.is_empty() && d.bytes.iter().all(|&b| b == 0);
    let nobits: HashSet<String> = {
        let all = || obj.data.iter().filter_map(|d| Some((section_of(d).filter(|s| is_bss_name(s))?, d)));
        let held: HashSet<String> = all().filter(|(_, d)| !zeros_only(d)).map(|(s, _)| s).collect();
        all().map(|(s, _)| s).filter(|s| !held.contains(s)).collect()
    };
    // The block of a thread is one section, kept or not.
    let keeps = |d: &ryvex_ir::Data| !is_tls(&d.name) && retained.contains(d.name.as_str());
    // The numbers of the sections after the fixed ones.
    let has_tls = obj.data.iter().any(|d| is_tls(&d.name) && !in_tbss(d));
    let has_bss = obj.data.iter().any(|d| in_bss(d) && !keeps(d));
    let has_tbss = obj.data.iter().any(in_tbss);
    debug_assert_eq!(TDATA, FIXED_SECTIONS);
    let bss_shndx = FIXED_SECTIONS + has_tls as u16;
    let tbss_shndx = bss_shndx + has_bss as u16;
    let first_group = tbss_shndx + has_tbss as u16;
    let first_named = first_group + groups.len() as u16;
    let func_shndx: Vec<u16> = func_named.iter().map(|k| k.map_or(1, |k| first_named + k as u16)).collect();
    let mut bss_len = 0u64;
    let mut tbss_len = 0u64;
    let mut data_at = vec![];
    // The sections that objects name come after `.bss`; the section of each
    // object.
    let mut data_shndx = vec![];
    for d in &obj.data {
        let align = data_align_of(arch, d);
        // The value of a common symbol is its alignment.
        if d.section.as_deref() == Some(COMMON) {
            data_at.push(align);
            data_shndx.push(SHN_COMMON);
            continue;
        }
        let group = group_of.get(d.name.as_str()).copied();
        // What follows the name of the usual section in that of a section
        // apart: of a group, or of what the linker keeps.
        let apart = group.map(|_| d.name.as_str()).or_else(|| keeps(d).then_some(RETAINED));
        // There zeros have a section of their own too, as those of a section
        // named as one of zeros.
        let zeros = section_of(d).filter(|s| nobits.contains(s));
        let zeros = zeros.or_else(|| apart.filter(|_| in_bss(d)).map(|end| format!(".bss.{end}")));
        if let Some(name) = zeros {
            let s = named_section(&mut named, &name, false, group, keeps(d));
            let at = named[s].zeros.next_multiple_of(align);
            (named[s].writable, named[s].align, named[s].zeros) = (true, named[s].align.max(align), at + d.size());
            data_at.push(at);
            data_shndx.push(first_named + s as u16);
            continue;
        }
        if in_bss(d) {
            bss_len = bss_len.next_multiple_of(align);
            data_at.push(bss_len);
            data_shndx.push(bss_shndx);
            bss_len += d.zeros;
            continue;
        }
        if in_tbss(d) {
            tbss_len = tbss_len.next_multiple_of(align);
            data_at.push(tbss_len);
            data_shndx.push(tbss_shndx);
            tbss_len += d.zeros;
            continue;
        }
        // Addresses the dynamic linker writes, in data that is read-only
        // once it has: no relocation of text. The address of a symbol that
        // may be absent is one everywhere: a shared library may have it.
        let absolute = |r: &ryvex_ir::Reloc| matches!(r.form, ryvex_ir::RelocForm::Abs64 | ryvex_ir::RelocForm::Abs32);
        let written = !d.writable
            && !is_tls(&d.name)
            && d.relocs.iter().any(|r| absolute(r) && (relocatable || obj.may_be_absent(&r.symbol)));
        let relro = written && section_of(d).is_none();
        let section = match apart {
            _ if section_of(d).is_some() => section_of(d),
            Some(end) if relro => Some(format!("{DATA_REL_RO}.{end}")),
            Some(end) if d.writable => Some(format!(".data.{end}")),
            Some(end) => Some(format!(".rodata.{end}")),
            None => relro.then(|| DATA_REL_RO.to_string()),
        };
        // The entry of a function of a section of its own in the index of
        // the unwinding tables of ARM.
        let index_of = (d.section.as_deref() == Some(crate::unwind::ARM_EXIDX))
            .then(|| d.relocs.first().and_then(|r| func_index.get(r.symbol.as_str()).copied()))
            .flatten()
            .filter(|&f| func_named[f].is_some());
        if let Some(f) = index_of {
            let code = &named[func_named[f].expect("a section of its own")];
            let (name, group) = (format!("{}{}", crate::unwind::ARM_EXIDX, code.name), code.group);
            let k = named_section(&mut named, &name, false, group, false);
            named[k].follows = func_shndx[f];
            named[k].align = align;
            data_shndx.push(first_named + k as u16);
            data_at.push(named[k].bytes.len() as u64);
            named[k].bytes.extend_from_slice(&d.bytes);
            continue;
        }
        let sec = match &section {
            // The block of a thread is one section: `.tdata`.
            Some(name) if is_tls(&d.name) => {
                return Err(Error(format!(
                    "@{}: a thread-local object cannot be placed in the section \"{name}\"",
                    d.name
                )));
            }
            Some(name) => {
                let k = named_section(&mut named, name, false, group, keeps(d));
                named[k].writable |= d.writable || written;
                named[k].align = named[k].align.max(align);
                data_shndx.push(first_named + k as u16);
                &mut named[k].bytes
            }
            None if is_tls(&d.name) => {
                data_shndx.push(TDATA);
                &mut tdata
            }
            None => {
                data_shndx.push(if d.writable { 3 } else { 2 });
                if d.writable { &mut data } else { &mut rodata }
            }
        };
        sec.resize(sec.len().next_multiple_of(align as usize), 0);
        data_at.push(sec.len() as u64);
        sec.extend_from_slice(&d.bytes);
        let zeros =
            usize::try_from(d.zeros).ok().filter(|z| sec.len().checked_add(*z).is_some_and(|n| n <= MAX_OBJECT));
        let Some(zeros) = zeros else {
            return Err(Error(format!(
                "@{}: {} zero bytes after its {} bytes do not fit in an object file",
                d.name,
                d.zeros,
                d.bytes.len()
            )));
        };
        sec.resize(sec.len() + zeros, 0);
    }
    // The addresses of the instructions left at the start of the functions,
    // a section for each section of code, which it follows.
    let mut entries = vec![];
    for (i, f) in obj.functions.iter().enumerate() {
        let Some(&before) = patchable.get(f.name.as_str()) else { continue };
        let group = func_named[i].and_then(|k| named[k].group);
        let same = |s: &NamedSection| s.follows == func_shndx[i] && s.name == PATCHABLE;
        let k = named.iter().position(same).unwrap_or_else(|| {
            let section = NamedSection {
                name: PATCHABLE.into(),
                writable: true,
                group,
                align: 8,
                follows: func_shndx[i],
                ..Default::default()
            };
            named.push(section);
            named.len() - 1
        });
        entries.push((i, k, named[k].bytes.len() as u64, func_at[i] - u64::from(before) * nop.len() as u64));
        named[k].bytes.extend_from_slice(&[0; 8]);
    }
    // Sections: 1 .text, 2 .rodata, 3 .data, 4 .symtab, 5 .strtab, then relocations.
    let mut strtab = Strtab::new();
    let mut locals = vec![];
    let mut globals = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    // `kind`: 1 for data, 2 for a function, `STT_TLS` for a thread-local.
    let mut add = |name: &str, linkage: Linkage, shndx: u16, value: u64, size: u64, kind: u8| {
        // STB_LOCAL, STB_GLOBAL or STB_WEAK.
        let bind = match linkage {
            _ if shndx == SHN_COMMON => 1,
            Linkage::Local => 0,
            Linkage::Export => 1,
            Linkage::Weak | Linkage::Once => 2,
        };
        let other = if linkage.is_local() { 0 } else { visibility(name) };
        let s = Sym { name: strtab.add(name), info: bind << 4 | kind, other, shndx, value, size };
        if linkage.is_local() { locals.push(s) } else { globals.push(s) }
    };
    // Section symbols first, to keep them local. The symbol of a function
    // of Thumb code has the bit of Thumb (see `crate::thumb`).
    for f in obj.functions.iter().enumerate() {
        let (i, f) = f;
        add(&f.name, f.linkage, func_shndx[i], func_at[i] | f.thumb as u64, f.code.len() as u64, 2);
    }
    // The mapping symbols of ARM: `$t` where the code of a Thumb function
    // starts, `$a` where that of an A32 one does, `$d` where a word of data
    // is among the instructions (an address of the GOT, of a thread-local
    // variable), as assemblers put them in every object of ARM code (clang
    // and GCC, A32 alone included). Disassemblers and debuggers read the set
    // of the code from them: in an executable where an object of A32 code
    // follows one of clang's, whose last mapping symbol may be `$d` (or
    // `$t`, bionic's libc.a being mostly Thumb-2), code without them would
    // read as data (or as Thumb).
    if arch == Arch::Armv7 {
        for (i, f) in obj.functions.iter().enumerate() {
            let code = if f.thumb { "$t" } else { "$a" };
            add(code, Linkage::Local, func_shndx[i], func_at[i], 0, 0);
            let mut words: Vec<u32> = f.relocs.iter().filter(|r| r.kind.is_word_in_code()).map(|r| r.offset).collect();
            words.sort_unstable();
            for at in words {
                add("$d", Linkage::Local, func_shndx[i], func_at[i] + at as u64, 0, 0);
                if (at as usize + 4) < f.code.len() {
                    add(code, Linkage::Local, func_shndx[i], func_at[i] + at as u64 + 4, 0, 0);
                }
            }
        }
    }
    for (i, d) in obj.data.iter().enumerate().filter(|(_, d)| !is_attributes(d)) {
        // In `.tdata`, the value is the offset in the block of a thread. A
        // descriptor of ELFv1 is the function.
        let kind = if is_tls(&d.name) {
            STT_TLS
        } else if descriptor(arch, d) {
            2
        } else if is_debug_strings(d) {
            add(&d.name, d.linkage, data_shndx[i], data_at[i], 0, STT_SECTION);
            continue;
        } else {
            1
        };
        add(&d.name, d.linkage, data_shndx[i], data_at[i], d.size(), kind);
    }
    // The other names, at the place of their targets: a descriptor of ELFv1
    // before the code of the same function.
    for a in &obj.symbols.aliases {
        if let Some(i) = obj.data.iter().position(|d| d.name == a.target) {
            let d = &obj.data[i];
            let kind = if is_tls(&d.name) { STT_TLS } else { 1 + descriptor(arch, d) as u8 };
            let size = d.size().saturating_sub(a.offset);
            add(&a.name, a.linkage, data_shndx[i], data_at[i] + a.offset, size, kind);
        } else if let Some(&i) = func_index.get(a.target.as_str()) {
            let f = &obj.functions[i];
            let value = (func_at[i] + a.offset) | f.thumb as u64;
            add(&a.name, a.linkage, func_shndx[i], value, f.code.len() as u64, 2);
        } else {
            return Err(Error(format!("@{}: an alias of @{}, which the object does not define", a.name, a.target)));
        }
    }
    for i in &obj.symbols.ifuncs {
        let Some(&r) = func_index.get(i.resolver.as_str()).filter(|_| has_ifuncs(arch)) else {
            return Err(Error(format!("@{}: a function the loader chooses (`ifunc`) is not supported here", i.name)));
        };
        let f = &obj.functions[r];
        add(&i.name, i.linkage, func_shndx[r], func_at[r] | f.thumb as u64, f.code.len() as u64, STT_GNU_IFUNC);
    }
    // Position-independent code: a local symbol at the place of each
    // exported one that data names by a relative address (the unwinding
    // tables name the code that way), which no other module can take the
    // place of, as an assembler names a local label.
    let mut local_alias: HashMap<String, String> = HashMap::new();
    if relocatable {
        let place: HashMap<&str, (u16, u64)> = obj
            .functions
            .iter()
            .enumerate()
            .filter(|(_, f)| f.linkage == Linkage::Export)
            .map(|(i, f)| (f.name.as_str(), (func_shndx[i], func_at[i])))
            .chain(
                obj.data
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.linkage == Linkage::Export && !is_tls(&d.name))
                    .map(|(i, d)| (d.name.as_str(), (data_shndx[i], data_at[i]))),
            )
            .collect();
        for r in obj.data.iter().flat_map(|d| &d.relocs) {
            let relative = matches!(r.form, ryvex_ir::RelocForm::Rel32 | ryvex_ir::RelocForm::Prel31);
            if let (true, Some(&(shndx, value))) = (relative, place.get(r.symbol.as_str()))
                && !local_alias.contains_key(&r.symbol)
            {
                let name = format!(".L{}$local", r.symbol);
                add(&name, Linkage::Local, shndx, value, 0, 0);
                local_alias.insert(r.symbol.clone(), name);
            }
        }
    }
    // The unwinding tables and the debugging information name the code of
    // a Thumb function, not the function to call: through a local symbol
    // at its place that is not a function, as assemblers name the section,
    // so that the linker adds no bit of Thumb to those addresses. The same
    // for a function the linker may take from another object, whose symbol
    // is then that of other code.
    let own_code: HashMap<&str, (u16, u64)> = obj
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.thumb || f.linkage.is_weak())
        .map(|(i, f)| (f.name.as_str(), (func_shndx[i], func_at[i])))
        .collect();
    let names_code = |d: &ryvex_ir::Data, r: &ryvex_ir::Reloc| {
        own_code.contains_key(r.symbol.as_str())
            && (crate::unwind::is_table(d) || d.section.as_deref().is_some_and(|s| s.starts_with(".debug_")))
    };
    for d in &obj.data {
        for r in d.relocs.iter().filter(|r| names_code(d, r)) {
            if !local_alias.contains_key(&r.symbol) {
                let name = format!(".L{}$local", r.symbol);
                let (shndx, value) = own_code[r.symbol.as_str()];
                add(&name, Linkage::Local, shndx, value, 0, 0);
                local_alias.insert(r.symbol.clone(), name);
            }
        }
    }
    // Labels for the RISC-V pairs `auipc` + `addi` (and the instructions
    // after the `auipc` of a descriptor of a thread-local variable).
    let mut pcrel_labels: HashMap<(usize, u32), String> = HashMap::new();
    for (i, f) in obj.functions.iter().enumerate() {
        for r in &f.relocs {
            if r.kind.names_auipc() && !pcrel_labels.contains_key(&(i, r.addend as u32)) {
                let at = r.addend as u32;
                let name = format!(".Lpcrel_{i}_{at}");
                add(&name, Linkage::Local, func_shndx[i], func_at[i] + at as u64, 0, 0);
                pcrel_labels.insert((i, at), name);
            }
        }
    }
    for &(i, _, _, at) in &entries {
        add(&format!(".Lentry_{i}"), Linkage::Local, func_shndx[i], at, 0, 0);
    }
    // Whether each symbol is a function: those of the object as they are
    // defined, the others when the object calls them. The address of a
    // variable of a shared library must not be that of a PLT entry: with
    // R_X86_64_PC32, the linker of an executable copies the variable into it.
    let defined: HashMap<&str, bool> = obj
        .functions
        .iter()
        .map(|f| (f.name.as_str(), true))
        .chain(obj.data.iter().map(|d| (d.name.as_str(), false)))
        .chain(obj.symbols.aliases.iter().map(|a| {
            // The descriptor of a function of ELFv1 is data here.
            (a.name.as_str(), func_index.contains_key(a.target.as_str()))
        }))
        .chain(obj.symbols.ifuncs.iter().map(|i| (i.name.as_str(), true)))
        .collect();
    let called: HashSet<&str> = obj
        .functions
        .iter()
        .flat_map(|f| &f.relocs)
        .filter(|r| r.kind == RelocKind::Call32)
        .map(|r| r.symbol.as_str())
        .collect();
    let is_function = |symbol: &str| defined.get(symbol).copied().unwrap_or_else(|| called.contains(&symbol));
    let mut undefined = vec![];
    for f in &obj.functions {
        for r in &f.relocs {
            if !r.kind.names_auipc() && !defined.contains_key(r.symbol.as_str()) {
                undefined.push(r.symbol.clone());
            }
            // The call a relocation of the variable stands for, which GNU ld
            // looks for among the symbols.
            use crate::tls::Reloc::{SparcGdCall, SparcLdmCall};
            if matches!(r.kind, RelocKind::Tls(SparcGdCall | SparcLdmCall)) {
                undefined.push("__tls_get_addr".into());
            }
        }
    }
    for d in &obj.data {
        for r in &d.relocs {
            if !defined.contains_key(r.symbol.as_str()) && !toc_base(arch, d, r) {
                undefined.push(r.symbol.clone());
            }
        }
    }
    let asked = obj.symbols.used.iter().map(|u| &u.symbol);
    undefined.extend(asked.filter(|s| !defined.contains_key(s.as_str())).cloned());
    undefined.sort();
    undefined.dedup();
    // The variables the object reaches as thread-local ones.
    let tls_reached: HashSet<&str> = obj
        .functions
        .iter()
        .flat_map(|f| &f.relocs)
        .filter(|r| r.kind.is_thread_local())
        .map(|r| r.symbol.as_str())
        .collect();
    for u in &undefined {
        let kind = if is_tls(u) || tls_reached.contains(u.as_str()) { STT_TLS } else { 0 };
        let other = visibility(u);
        let bind = if obj.may_be_absent(u) { 2 } else { 1 };
        globals.push(Sym { name: strtab.add(u), info: bind << 4 | kind, other, shndx: 0, value: 0, size: 0 });
    }
    let first_global = locals.len() as u32 + 1;
    let all: Vec<Sym> = locals.into_iter().chain(globals).collect();
    for (i, s) in all.iter().enumerate() {
        let name = &strtab.bytes[s.name as usize..];
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(0)];
        index.insert(String::from_utf8_lossy(name).into_owned(), i + 1);
    }
    let w = wide(arch);
    let v1 = elfv1(arch, &obj.data);
    // `exact`: the address of the function itself, never of a stub of the
    // linker: what the unwinding tables hold.
    let rela_as = |relocs: &mut Vec<u8>, offset: u64, kind: RelocKind, symbol: &str, addend: i64, exact: bool| {
        let sym = *index.get(symbol).ok_or_else(|| Error(format!("no symbol {symbol}")))?;
        let mut ty = reloc_type(arch, kind, is_function(symbol) && !exact)?;
        if kind == RelocKind::PpcRel24 && v1 {
            // R_PPC64_REL24: in ELFv1, r2 holds the TOC pointer of the
            // module at each call, which a stub of the linker saves and the
            // `nop` after the call gets back.
            ty = 10;
        }
        if arch == Arch::Sparc64 && kind == RelocKind::Abs64 && !offset.is_multiple_of(8) {
            // R_SPARC_UA64: the address is not on a multiple of 8 bytes.
            ty = 54;
        }
        if !w {
            // Elf32_Rel: the addend is in the bytes patched; Elf32_Rela: it
            // follows.
            relocs.extend_from_slice(&enc.u32(offset as u32));
            relocs.extend_from_slice(&enc.u32(((sym as u32) << 8) | ty));
            if !implicit_addends(arch) {
                relocs.extend_from_slice(&enc.u32(addend as u32));
            }
            return Ok::<(), Error>(());
        }
        relocs.extend_from_slice(&enc.u64(offset));
        if arch == Arch::Mips64el {
            // The 64-bit MIPS record: the symbol on 32 bits, then a special
            // symbol and three types of one byte each, the first type last.
            // Little-endian, that is not the order of the two halves of
            // `r_info` elsewhere; big-endian, it is.
            relocs.extend_from_slice(&enc.u32(sym as u32));
            relocs.extend_from_slice(&[0, (ty >> 16) as u8, (ty >> 8) as u8, ty as u8]);
        } else {
            relocs.extend_from_slice(&enc.u64(((sym as u64) << 32) | ty as u64));
        }
        relocs.extend_from_slice(&enc.u64(addend as u64));
        Ok::<(), Error>(())
    };
    let rela = |relocs: &mut Vec<u8>, offset: u64, kind: RelocKind, symbol: &str, addend: i64| {
        rela_as(relocs, offset, kind, symbol, addend, false)
    };
    let mut rela_text = vec![];
    for (i, f) in obj.functions.iter().enumerate() {
        let (rela_text, text) = match func_named[i] {
            Some(k) => {
                let s = &mut named[k];
                (&mut s.rela, &mut s.bytes)
            }
            None => (&mut rela_text, &mut text),
        };
        for r in &f.relocs {
            let at = func_at[i] + r.offset as u64;
            if r.kind.names_auipc() {
                rela(rela_text, at, r.kind, &pcrel_labels[&(i, r.addend as u32)], 0)?;
                continue;
            }
            // The 16 bits of a PowerPC instruction a linker fills are the
            // last two bytes of its word in a big-endian file: the record
            // names them, and the address they are relative to moves with it.
            let low_half = arch == Arch::Ppc64 && matches!(r.kind, RelocKind::PpcRel16Ha | RelocKind::PpcRel16Lo);
            let (at, addend) = if low_half { (at + 2, r.addend + 2) } else { (at, r.addend) };
            // Those of an entry of the GOT, from the TOC pointer.
            let got = arch == Arch::Ppc64 && matches!(r.kind, RelocKind::PpcGot16Ha | RelocKind::PpcGot16LoDs);
            let at = if got { at + 2 } else { at };
            // The same two bytes for an offset from the thread pointer,
            // which does not depend on where they are.
            let tprel = arch == Arch::Ppc64
                && match r.kind {
                    RelocKind::PpcTprel16Ha | RelocKind::PpcTprel16Lo => true,
                    RelocKind::Tls(t) => t.is_ppc_half(),
                    _ => false,
                };
            let at = if tprel { at + 2 } else { at };
            // No R_RISCV_RELAX: the branches inside a function are resolved
            // without relocations, so the linker must not move code.
            rela(rela_text, at, r.kind, &r.symbol, addend)?;
            if implicit_addends(arch) {
                implicit_addend(text, at as usize, r.kind, addend);
            }
        }
    }
    for &(i, k, at, _) in &entries {
        rela(&mut named[k].rela, at, data_reloc_kind(ryvex_ir::RelocForm::Abs64), &format!(".Lentry_{i}"), 0)?;
    }
    let mut rela_ro = vec![];
    let mut rela_data = vec![];
    let mut rela_tdata = vec![];
    // The fields of the addresses of a file of class 32, written in the data
    // after: the addend in the first 4 bytes, or zeros where the record
    // holds it; zeros in the 4 others of an address of 8 bytes.
    let mut patches = vec![];
    for (i, d) in obj.data.iter().enumerate() {
        for r in &d.relocs {
            let sec = match data_shndx[i] {
                n if n >= first_named => &mut named[(n - first_named) as usize].rela,
                TDATA if has_tls => &mut rela_tdata,
                3 => &mut rela_data,
                _ => &mut rela_ro,
            };
            let exact = crate::unwind::is_table(d);
            let at = data_at[i] + r.offset as u64;
            if toc_base(arch, d, r) {
                // R_PPC64_TOC, of no symbol.
                sec.extend_from_slice(&enc.u64(at));
                sec.extend_from_slice(&enc.u64(51));
                sec.extend_from_slice(&enc.u64(r.addend as u64));
                continue;
            }
            let symbol = match r.form {
                ryvex_ir::RelocForm::Rel32 | ryvex_ir::RelocForm::Prel31 => {
                    local_alias.get(&r.symbol).unwrap_or(&r.symbol)
                }
                _ if names_code(d, r) => &local_alias[&r.symbol],
                _ => &r.symbol,
            };
            rela_as(sec, at, data_reloc_kind(r.form), symbol, r.addend, exact)?;
            if !w {
                patches.push((data_shndx[i], at as usize, data_reloc_kind(r.form), r.addend));
            }
        }
    }
    for (shndx, at, kind, addend) in patches {
        let bytes = match shndx {
            n if n >= first_named => &mut named[(n - first_named) as usize].bytes,
            TDATA if has_tls => &mut tdata,
            3 => &mut data,
            _ => &mut rodata,
        };
        implicit_addend(bytes, at, kind, if implicit_addends(arch) { addend } else { 0 });
    }
    let code_align = obj.functions.iter().map(|f| f.align).max().unwrap_or(1).max(1) as u64;
    // The unwinding tables have sections of their own.
    let tables = crate::unwind::is_table;
    let data_align = obj.data.iter().filter(|d| !tables(d)).map(|d| data_align_of(arch, d)).max().unwrap_or(1);
    let mut sections = vec![
        Section::new(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text, code_align),
        Section::new(".rodata", SHT_PROGBITS, SHF_ALLOC, rodata, data_align),
        Section::new(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data, data_align),
    ];
    let mut symtab = Section::new(".symtab", SHT_SYMTAB, 0, sym_bytes(enc, w, &all), if w { 8 } else { 4 });
    symtab.link = 5;
    symtab.info = first_global;
    symtab.entsize = sym_size(w);
    sections.push(symtab);
    sections.push(Section::new(".strtab", SHT_STRTAB, 0, strtab.bytes.clone(), 1));
    // No executable stack.
    sections.push(Section::new(".note.GNU-stack", SHT_PROGBITS, 0, vec![], 1));
    debug_assert_eq!(sections.len() + 1, FIXED_SECTIONS as usize);
    if has_tls {
        let align =
            obj.data.iter().filter(|d| is_tls(&d.name) && !in_tbss(d)).map(|d| d.align).max().unwrap_or(1).max(1)
                as u64;
        sections.push(Section::new(".tdata", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS, tdata, align));
    }
    if has_bss {
        let align = obj.data.iter().filter(|d| in_bss(d)).map(|d| d.align).max().unwrap_or(1).max(1) as u64;
        let mut bss = Section::new(".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, vec![], align);
        bss.nobits = bss_len;
        sections.push(bss);
    }
    if has_tbss {
        let align = obj.data.iter().filter(|d| in_tbss(d)).map(|d| d.align).max().unwrap_or(1).max(1) as u64;
        let mut tbss = Section::new(".tbss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS, vec![], align);
        tbss.nobits = tbss_len;
        sections.push(tbss);
    }
    // The named sections, then the relocations of the sections that have
    // some, their groups before them. (A section of relocations without any
    // is not what the tools of the Linux kernel expect.)
    let own = named
        .iter_mut()
        .enumerate()
        .map(|(k, s)| (s.name.clone(), first_named as u32 + k as u32, std::mem::take(&mut s.rela), s.group));
    let fixed =
        [(".text", 1, rela_text), (".rodata", 2, rela_ro), (".data", 3, rela_data), (".tdata", TDATA, rela_tdata)];
    let fixed = fixed.into_iter().map(|(name, at, rela)| (name.to_string(), at as u32, rela, None));
    let relas: Vec<(String, u32, Vec<u8>, Option<usize>)> = fixed.chain(own).filter(|r| !r.2.is_empty()).collect();
    let mut members: Vec<Vec<u32>> = vec![vec![GRP_COMDAT]; groups.len()];
    let first_rela = first_named as u32 + named.len() as u32;
    let own = named.iter().enumerate().map(|(k, s)| (s.group, first_named as u32 + k as u32));
    for (group, shndx) in own.chain(relas.iter().enumerate().map(|(k, r)| (r.3, first_rela + k as u32))) {
        if let Some(g) = group {
            members[g].push(shndx);
        }
    }
    for (g, words) in groups.iter().zip(&members) {
        let bytes = words.iter().flat_map(|&w| enc.u32(w)).collect();
        let mut s = Section::new(".group", SHT_GROUP, 0, bytes, 4);
        s.link = 4;
        s.info = index[g] as u32;
        s.entsize = 4;
        sections.push(s);
    }
    debug_assert_eq!(sections.len() + 1, first_named as usize);
    let strings: Vec<&str> =
        obj.data.iter().filter(|d| is_debug_strings(d)).filter_map(|d| d.section.as_deref()).collect();
    for s in named {
        let loaded = !DEBUG_SECTIONS.contains(&s.name.as_str());
        let flags = if loaded { SHF_ALLOC | if s.writable { SHF_WRITE } else { 0 } } else { 0 };
        let flags = flags | if s.code { SHF_EXECINSTR } else { 0 } | if s.group.is_some() { SHF_GROUP } else { 0 };
        let flags = flags | if s.retain { SHF_GNU_RETAIN } else { 0 };
        if s.zeros > 0 {
            let mut bss = Section::new(&s.name, SHT_NOBITS, flags, vec![], s.align);
            bss.nobits = s.zeros;
            sections.push(bss);
            continue;
        }
        if s.follows != 0 && s.name == PATCHABLE {
            let mut entries = Section::new(&s.name, SHT_PROGBITS, flags | SHF_LINK_ORDER, s.bytes, s.align);
            entries.link = s.follows as u32;
            sections.push(entries);
            continue;
        }
        if s.follows != 0 {
            // The entries of the unwinding tables of ARM of one section of
            // code, as those of `.text` below.
            let mut exidx = Section::new(&s.name, SHT_ARM_EXIDX, flags | SHF_LINK_ORDER, s.bytes, s.align);
            exidx.link = s.follows as u32;
            sections.push(exidx);
            continue;
        }
        if arch == Arch::Armv7 && s.name == ARM_ATTRIBUTES {
            sections.push(Section::new(&s.name, SHT_ARM_ATTRIBUTES, 0, s.bytes, 1));
            continue;
        }
        if arch == Arch::Armv7 && s.name == crate::unwind::ARM_EXIDX {
            // The index of the unwinding tables of ARM: its entries follow
            // the order of the code of `.text`, which the linker keeps
            // when it sorts the indices of every object.
            let mut exidx = Section::new(&s.name, SHT_ARM_EXIDX, flags | SHF_LINK_ORDER, s.bytes, s.align);
            exidx.link = 1;
            sections.push(exidx);
            continue;
        }
        // The addresses of the functions the C library runs before `main`
        // and after it.
        let kind = match structors_of_section(&s.name) {
            Some((false, _)) => SHT_INIT_ARRAY,
            Some((true, _)) => SHT_FINI_ARRAY,
            None if s.name == ".preinit_array" => SHT_PREINIT_ARRAY,
            None if s.name.starts_with(".note") => SHT_NOTE,
            None => SHT_PROGBITS,
        };
        let mut section = Section::new(&s.name, kind, flags, s.bytes, s.align);
        if strings.contains(&s.name.as_str()) {
            section.flags |= SHF_MERGE | SHF_STRINGS;
            section.entsize = 1;
        }
        sections.push(section);
    }
    for (name, target, bytes, group) in relas {
        let mut s = reloc_section(arch, &name, target, bytes);
        s.flags |= if group.is_some() { SHF_GROUP } else { 0 };
        sections.push(s);
    }
    let gnu = obj.os == crate::Os::Linux
        && (sections.iter().any(|s| s.flags & SHF_GNU_RETAIN != 0) || !obj.symbols.ifuncs.is_empty());
    write_elf(1, arch, if gnu { ELFOSABI_GNU } else { osabi(obj.os) }, 0, &[], &[], &sections)
}

/// Writes the addend of a relocation of a file of class 32 in the bytes it
/// patches (little-endian: i686, RISC-V 32 and ARMv7). An address of 8 bytes
/// in data is one of 4 followed by 4 zeros. In an ARM instruction, the
/// addend is its field: the words of a `bl`, the 16 bits of a `movw` or a
/// `movt` (`imm4:imm12`); in a Thumb-2 one, the halfwords of a `bl`, the
/// 16 bits of a `movw` or a `movt` (`imm4:i:imm3:imm8`).
fn implicit_addend(bytes: &mut [u8], at: usize, kind: RelocKind, addend: i64) {
    if kind == RelocKind::ArmNone {
        return;
    }
    let word = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    let patched = match kind {
        RelocKind::ThmCall => thumb_branch(word, addend, true),
        RelocKind::ThmMovwAbs | RelocKind::ThmMovtAbs | RelocKind::ThmMovwPrel | RelocKind::ThmMovtPrel => {
            thumb_imm16(word, addend as u32)
        }
        RelocKind::ArmCall => (word & 0xff00_0000) | ((addend >> 2) as u32 & 0x00ff_ffff),
        RelocKind::ArmMovwAbs | RelocKind::ArmMovtAbs | RelocKind::ArmMovwPrel | RelocKind::ArmMovtPrel => {
            arm_imm16(word, addend as u32)
        }
        RelocKind::ArmPrel31 => (word & 0x8000_0000) | (addend as u32 & 0x7fff_ffff),
        _ => addend as u32,
    };
    bytes[at..at + 4].copy_from_slice(&patched.to_le_bytes());
    if kind == RelocKind::Abs64 {
        bytes[at + 4..at + 8].fill(0);
    }
}

/// An ARM `movw` or `movt` with the 16 bits `x` in its fields `imm4:imm12`.
fn arm_imm16(w: u32, x: u32) -> u32 {
    (w & 0xfff0_f000) | ((x & 0xf000) << 4) | (x & 0xfff)
}

/// A Thumb-2 `movw` or `movt`, read as a little-endian word (its first
/// halfword low), with the 16 bits `x` in its fields `imm4:i:imm3:imm8`.
fn thumb_imm16(w: u32, x: u32) -> u32 {
    let first = (w & 0xfbf0) | ((x >> 12) & 0xf) | (((x >> 11) & 1) << 10);
    let second = ((w >> 16) & 0x8f00) | (((x >> 8) & 7) << 12) | (x & 0xff);
    first | (second << 16)
}

/// A Thumb-2 `bl` (`link`) or `b.w`, read as a little-endian word, that
/// branches `rel` bytes from its address plus 4 (an even number, in 25
/// bits with its sign). A `bl` becomes a `blx` when `rel` is to A32 code:
/// [`apply_in`] clears the bit of the second halfword then.
fn thumb_branch(w: u32, rel: i64, link: bool) -> u32 {
    let s = ((rel >> 24) & 1) as u32;
    let i1 = ((rel >> 23) & 1) as u32;
    let i2 = ((rel >> 22) & 1) as u32;
    let (j1, j2) = (!(i1 ^ s) & 1, !(i2 ^ s) & 1);
    let first = (w & 0xf800) | (s << 10) | ((rel >> 12) as u32 & 0x3ff);
    let kind = if link { (w >> 16) & 0xd000 } else { 0x9000 };
    let second = kind | (j1 << 13) | (j2 << 11) | ((rel >> 1) as u32 & 0x7ff);
    first | (second << 16)
}

/// Writes a value computed for a relocation into little-endian code or
/// data.
pub fn apply(kind: RelocKind, buf: &mut [u8], at: usize, place: u64, target: u64) -> Result<()> {
    apply_in(ByteOrder::Little, kind, buf, at, place, target)
}

/// Writes a value computed for a relocation into code or data whose
/// addresses and instructions are in the byte order `order`.
pub fn apply_in(order: ByteOrder, kind: RelocKind, buf: &mut [u8], at: usize, place: u64, target: u64) -> Result<()> {
    let enc = Enc(order);
    let rel = target.wrapping_sub(place) as i64;
    let word = |buf: &mut [u8], f: &dyn Fn(u32) -> u32| {
        let w = order.read(&buf[at..at + 4]) as u32;
        buf[at..at + 4].copy_from_slice(&enc.u32(f(w)));
    };
    let range = |ok: bool| if ok { Ok(()) } else { Err(Error(format!("relocation {kind:?} out of range"))) };
    match kind {
        RelocKind::Abs64 => buf[at..at + 8].copy_from_slice(&enc.u64(target)),
        RelocKind::Abs32 | RelocKind::I386Own32 => {
            range(u32::try_from(target).is_ok())?;
            buf[at..at + 4].copy_from_slice(&enc.u32(target as u32))
        }
        RelocKind::PcRel32 | RelocKind::Call32 | RelocKind::I386GotPc | RelocKind::I386Plt32 => {
            range(i32::try_from(rel).is_ok())?;
            buf[at..at + 4].copy_from_slice(&enc.u32(rel as u32))
        }
        RelocKind::A64Call26 => {
            range(rel % 4 == 0 && (-(1 << 27)..(1 << 27)).contains(&rel))?;
            word(buf, &|w| (w & 0xfc00_0000) | ((rel >> 2) as u32 & 0x03ff_ffff))
        }
        RelocKind::A64AdrPage21 => {
            let pages = ((target & !0xfff) as i64 - (place & !0xfff) as i64) >> 12;
            range((-(1 << 20)..(1 << 20)).contains(&pages))?;
            let p = pages as u32;
            word(buf, &|w| (w & 0x9f00_001f) | ((p & 3) << 29) | (((p >> 2) & 0x7ffff) << 5))
        }
        RelocKind::A64AddLo12 => word(buf, &|w| (w & 0xffc0_03ff) | (((target & 0xfff) as u32) << 10)),
        // x86-64, `mov r, [rip + symbol@GOT]`: there is no global offset
        // table, and the symbol is near: `lea r, [rip + symbol]`, as a
        // system linker relaxes it.
        RelocKind::GotPcRel32 if at >= 2 && buf[at - 2] == 0x8b => {
            range(i32::try_from(rel).is_ok())?;
            buf[at - 2] = 0x8d;
            buf[at..at + 4].copy_from_slice(&enc.u32(rel as u32))
        }
        // i386: `target` is here the distance from the global offset table.
        RelocKind::I386GotOff => buf[at..at + 4].copy_from_slice(&enc.u32(target as u32)),
        // `mov r, [ebx + symbol@GOT]`: `lea r, [ebx + symbol@GOTOFF]`.
        RelocKind::I386Got32X if at >= 2 && buf[at - 2] == 0x8b && buf[at - 1] & 0xc0 == 0x80 => {
            buf[at - 2] = 0x8d;
            buf[at..at + 4].copy_from_slice(&enc.u32(target as u32))
        }
        // Addresses read from a global offset table: only the linker of
        // macOS builds one for RYVEX.
        RelocKind::GotPcRel32 | RelocKind::A64GotPage21 | RelocKind::A64GotLo12 => {
            return Err(Error(format!("relocation {kind:?} is only written to Mach-O objects")));
        }
        // Those of position-independent code, for a system linker.
        RelocKind::S390GotEnt
        | RelocKind::PpcGot16Ha
        | RelocKind::PpcGot16LoDs
        | RelocKind::I386Got32X
        | RelocKind::ArmGotPrel
        | RelocKind::ArmMovwPrel
        | RelocKind::ArmMovtPrel
        | RelocKind::ThmMovwPrel
        | RelocKind::ThmMovtPrel
        | RelocKind::MipsGpHi16
        | RelocKind::MipsGpLo16
        | RelocKind::MipsGotDisp
        | RelocKind::MipsGotPage
        | RelocKind::MipsGotOfst
        | RelocKind::MipsCall16
        | RelocKind::SparcPc22
        | RelocKind::SparcPc10
        | RelocKind::SparcGot22
        | RelocKind::SparcGot10
        | RelocKind::SparcWplt30 => {
            return Err(Error(format!("relocation {kind:?} is only written to objects for a system linker")));
        }
        // Thread-local variables need the thread pointer a C library sets
        // up: the linker here builds no block for them.
        RelocKind::A64TlsLeHi12
        | RelocKind::A64TlsLeLo12
        | RelocKind::RvTprelHi20
        | RelocKind::RvTprelLo12I
        | RelocKind::LaTlsLeHi20
        | RelocKind::LaTlsLeLo12
        | RelocKind::PpcTprel16Ha
        | RelocKind::PpcTprel16Lo
        | RelocKind::X64TpOff32
        | RelocKind::X64GotTpOff
        | RelocKind::X64TlsGd
        | RelocKind::X64TlsLd
        | RelocKind::X64DtpOff32
        | RelocKind::A64TlsIePage21
        | RelocKind::A64TlsIeLo12
        | RelocKind::A64TlsDescPage21
        | RelocKind::A64TlsDescLo12
        | RelocKind::A64TlsDescAddLo12
        | RelocKind::A64TlsDescCall
        | RelocKind::RvTlsGotHi20
        | RelocKind::RvTlsGdHi20
        | RelocKind::RvTlsDescHi20
        | RelocKind::RvTlsDescLoadLo12
        | RelocKind::RvTlsDescAddLo12
        | RelocKind::RvTlsDescCall
        | RelocKind::ArmTlsLe32
        | RelocKind::ArmTlsIe32
        | RelocKind::ArmTlsGd32
        | RelocKind::I386TlsLe
        | RelocKind::I386TlsGotIe
        | RelocKind::I386TlsGd
        | RelocKind::I386TlsLdm
        | RelocKind::I386TlsLdo32
        | RelocKind::Tls(_) => {
            return Err(Error(format!("relocation {kind:?} is only written to objects for a system linker")));
        }
        RelocKind::RvCall => {
            range(i32::try_from(rel).is_ok())?;
            let hi = ((rel + 0x800) >> 12) as u32;
            let lo = (rel - ((hi as i32 as i64) << 12)) as u32;
            word(buf, &|w| (w & 0xfff) | (hi << 12));
            let at = at + 4;
            let w = order.read(&buf[at..at + 4]) as u32;
            buf[at..at + 4].copy_from_slice(&enc.u32((w & 0xfffff) | (lo << 20)));
        }
        // A static program has no GOT: the code that loads an address from
        // it computes the address instead, its load an `addi`.
        RelocKind::RvPcrelHi20 | RelocKind::RvGotHi20 => {
            range(i32::try_from(rel).is_ok())?;
            let hi = ((rel + 0x800) >> 12) as u32;
            word(buf, &|w| (w & 0xfff) | (hi << 12))
        }
        // `target` is here the relative address computed for the `auipc`.
        RelocKind::RvPcrelLo12I => {
            let rel = target as i64;
            let hi = (rel + 0x800) >> 12;
            let lo = (rel - (hi << 12)) as u32;
            word(buf, &|w| (w & 0xfffff) | (lo << 20))
        }
        RelocKind::RvPcrelLo12S => {
            let lo = target as u32;
            word(buf, &|w| (w & 0x01ff_f07f) | (lo >> 5 & 0x7f) << 25 | (lo & 0x1f) << 7)
        }
        RelocKind::RvJal => {
            range(rel % 2 == 0 && (-(1 << 20)..(1 << 20)).contains(&rel))?;
            let o = rel as u32;
            let bits = (o >> 20 & 1) << 31 | (o >> 1 & 0x3ff) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xff) << 12;
            word(buf, &|w| (w & 0xfff) | bits)
        }
        RelocKind::RvHi20 => {
            range(i32::try_from(target as i64).is_ok_and(|t| t < 0x7fff_f800))?;
            word(buf, &|w| (w & 0xfff) | (target as u32).wrapping_add(0x800) & 0xffff_f000)
        }
        RelocKind::RvLo12I => word(buf, &|w| (w & 0xfffff) | (target as u32) << 20),
        RelocKind::RvLo12S => {
            let lo = target as u32;
            word(buf, &|w| (w & 0x01ff_f07f) | (lo >> 5 & 0x7f) << 25 | (lo & 0x1f) << 7)
        }
        RelocKind::LaB26 => {
            range(rel % 4 == 0 && (-(1 << 27)..(1 << 27)).contains(&rel))?;
            let o = (rel >> 2) as u32;
            word(buf, &|w| (w & 0xfc00_0000) | ((o & 0xffff) << 10) | ((o >> 16) & 0x3ff))
        }
        RelocKind::LaPcalaHi20 | RelocKind::LaGotHi20 => {
            let pages = ((target.wrapping_add(0x800) & !0xfff) as i64 - (place & !0xfff) as i64) >> 12;
            range((-(1 << 19)..(1 << 19)).contains(&pages))?;
            word(buf, &|w| (w & 0xfe00_001f) | ((pages as u32 & 0xfffff) << 5))
        }
        RelocKind::LaPcalaLo12 => word(buf, &|w| (w & 0xffc0_03ff) | (((target & 0xfff) as u32) << 10)),
        // A static program has no GOT: the code that loads an address from
        // it computes the address instead, its `ld.d` an `addi.d`.
        RelocKind::LaGotLo12 => word(buf, &|w| 0x02c0_0000 | (w & 0x3ff) | (((target & 0xfff) as u32) << 10)),
        RelocKind::PpcRel24 => {
            range(rel % 4 == 0 && (-(1 << 25)..(1 << 25)).contains(&rel))?;
            word(buf, &|w| (w & 0xfc00_0003) | (rel as u32 & 0x03ff_fffc))
        }
        RelocKind::PpcRel16Ha => {
            let high = (rel + 0x8000) >> 16;
            range(i16::try_from(high).is_ok())?;
            word(buf, &|w| (w & 0xffff_0000) | (high as u32 & 0xffff))
        }
        RelocKind::PpcRel16Lo => word(buf, &|w| (w & 0xffff_0000) | (rel as u32 & 0xffff)),
        RelocKind::MipsCall26 => {
            // The region of the instruction in the delay slot.
            range(target.is_multiple_of(4) && (target ^ place.wrapping_add(4)) >> 28 == 0)?;
            word(buf, &|w| (w & 0xfc00_0000) | ((target >> 2) as u32 & 0x03ff_ffff))
        }
        RelocKind::MipsHighest => {
            word(buf, &|w| (w & 0xffff_0000) | ((target.wrapping_add(0x8000_8000_8000) >> 48) as u32 & 0xffff))
        }
        RelocKind::MipsHigher => {
            word(buf, &|w| (w & 0xffff_0000) | ((target.wrapping_add(0x8000_8000) >> 32) as u32 & 0xffff))
        }
        RelocKind::MipsHi16 => {
            word(buf, &|w| (w & 0xffff_0000) | ((target.wrapping_add(0x8000) >> 16) as u32 & 0xffff))
        }
        RelocKind::MipsLo16 => word(buf, &|w| (w & 0xffff_0000) | (target as u32 & 0xffff)),
        RelocKind::S390Pc32Dbl | RelocKind::S390Plt32Dbl => {
            range(rel % 2 == 0 && i32::try_from(rel >> 1).is_ok())?;
            buf[at..at + 4].copy_from_slice(&enc.u32((rel >> 1) as u32))
        }
        RelocKind::SparcCall30 => {
            range(rel % 4 == 0 && i32::try_from(rel >> 2).is_ok())?;
            word(buf, &|w| (w & 0xc000_0000) | ((rel >> 2) as u32 & 0x3fff_ffff))
        }
        RelocKind::SparcH44 => {
            range(target >> 44 == 0)?;
            word(buf, &|w| (w & 0xffc0_0000) | (target >> 22) as u32)
        }
        RelocKind::SparcM44 => word(buf, &|w| (w & 0xffff_fc00) | ((target >> 12) as u32 & 0x3ff)),
        RelocKind::SparcL44 => word(buf, &|w| (w & 0xffff_e000) | (target as u32 & 0xfff)),
        // A `bl` of A32 code to Thumb code (the address odd): `blx`, which
        // has the bit 1 of the offset in the bit 24 of the word.
        RelocKind::ArmCall if target & 1 == 1 => {
            let rel = (target & !1).wrapping_sub(place) as i64;
            range(rel % 2 == 0 && (-(1 << 25)..(1 << 25)).contains(&rel))?;
            let h = ((rel >> 1) & 1) as u32;
            word(buf, &|_| 0xfa00_0000 | (h << 24) | ((rel >> 2) as u32 & 0x00ff_ffff))
        }
        // `target` holds the addend (-8: the processor reads the address
        // of the instruction plus 8).
        RelocKind::ArmCall => {
            range(rel % 4 == 0 && (-(1 << 25)..(1 << 25)).contains(&rel))?;
            word(buf, &|w| (w & 0xff00_0000) | ((rel >> 2) as u32 & 0x00ff_ffff))
        }
        // `target` holds the addend (-4: the processor reads the address of
        // the instruction plus 4) and the bit of Thumb: a `bl` to Thumb
        // code, a `blx` to A32 code, which is relative to that address
        // rounded down to 4 bytes (`target` minus 4 is a multiple of 4).
        RelocKind::ThmCall => {
            let (rel, blx) = if target & 1 == 1 {
                ((target & !1).wrapping_sub(place) as i64, false)
            } else {
                (target.wrapping_sub(place & !3) as i64, true)
            };
            range((-(1 << 24)..(1 << 24)).contains(&rel))?;
            word(buf, &|w| {
                let w = thumb_branch(w, rel, true);
                if blx { w & !(0x1000 << 16) } else { w | (0x1000 << 16) }
            })
        }
        RelocKind::ThmMovwAbs => word(buf, &|w| thumb_imm16(w, target as u32)),
        RelocKind::ThmMovtAbs => {
            range(u32::try_from(target).is_ok())?;
            word(buf, &|w| thumb_imm16(w, (target >> 16) as u32))
        }
        RelocKind::ArmMovwAbs => word(buf, &|w| arm_imm16(w, target as u32)),
        RelocKind::ArmMovtAbs => {
            range(u32::try_from(target).is_ok())?;
            word(buf, &|w| arm_imm16(w, (target >> 16) as u32))
        }
        RelocKind::ArmPrel31 => {
            range((-(1 << 30)..(1 << 30)).contains(&rel))?;
            word(buf, &|w| (w & 0x8000_0000) | (rel as u32 & 0x7fff_ffff))
        }
        RelocKind::ArmNone => {}
        RelocKind::WasmFunction
        | RelocKind::WasmImport
        | RelocKind::WasmType
        | RelocKind::WasmAddress
        | RelocKind::WasmStackBottom
        | RelocKind::WasmResultGlobal => {
            return Err(Error(format!("relocation {kind:?} is written by the WebAssembly backend only")));
        }
        RelocKind::Apart => return Err(Error("inline assembly that writes in other sections".into())),
        // Relative to the start of an image: the linker of Windows
        // executables places it itself.
        RelocKind::ImageRel32 => {
            return Err(Error(format!("relocation {kind:?} is only written to PE/COFF files")));
        }
    }
    Ok(())
}

/// The address where executables are loaded.
pub const BASE: u64 = 0x40_0000;

/// The alignment of the segments of an executable: the largest page the
/// usual kernels of the architecture have (64 KiB where they have pages of
/// 16 or 64 KiB, which refuse segments aligned for 4 KiB).
fn segment_align(arch: Arch) -> u64 {
    match arch {
        // MIPS kernels are built for pages of 4, 16 or 64 KiB (16 KiB on
        // Loongson machines), and the linkers of the architecture align for
        // 64 KiB.
        Arch::Aarch64 | Arch::Loongarch64 | Arch::Ppc64le | Arch::Ppc64 | Arch::Mips64el | Arch::Mips64 => 0x1_0000,
        // The pages of SPARC kernels are of 8 KiB; the linkers of the
        // architecture align for 1 MiB.
        Arch::Sparc64 => 0x10_0000,
        // x86-64 and RISC-V; s390x, whose kernels only have pages of 4 KiB
        // (the page of its ABI).
        _ => 4096,
    }
}

/// The least alignment of a data object: the instruction that computes the
/// address of a symbol on s390x (`larl`) counts in halfwords.
fn least_data_align(arch: Arch) -> u64 {
    if arch == Arch::S390x { 2 } else { 1 }
}

/// The alignment a data object is given.
fn data_align_of(arch: Arch, d: &Data) -> u64 {
    (d.align.max(1) as u64).max(least_data_align(arch))
}

/// The symbols of the objects of an executable, each with the definition
/// that has it in the program and the bytes from its start.
struct Names<'a> {
    /// Those that all the objects see.
    global: HashMap<&'a str, (crate::linkopt::Def, u64)>,
    /// Those of one object, by its number.
    local: HashMap<(usize, &'a str), (crate::linkopt::Def, u64)>,
}

impl<'a> Names<'a> {
    /// One definition is kept of each symbol that all see: the strong one
    /// ([`Linkage::Export`]), of which there is one, else the first of the
    /// weak ones, in the order of the objects. The functions of the first
    /// object are seen by the others, when nothing else has the name: it is
    /// the startup code.
    fn of(objs: &'a [Object], funcs: &[(usize, &'a CompiledFunction)], datas: &[(usize, &'a Data)]) -> Result<Self> {
        use crate::linkopt::Def;
        let mut names = Names { global: HashMap::new(), local: HashMap::new() };
        // What each name was taken by: a local function of the first object,
        // a weak definition, a strong one.
        let mut rank: HashMap<&str, u8> = HashMap::new();
        // Where the target of an alias is, by its object and its name.
        let mut own: HashMap<(usize, &str), Def> = HashMap::new();
        let mut add = |oi: usize, name: &'a str, linkage: Linkage, at: (Def, u64), function: bool| -> Result<()> {
            let new = match linkage {
                Linkage::Local => {
                    names.local.insert((oi, name), at);
                    if oi != 0 || !function {
                        return Ok(());
                    }
                    1
                }
                Linkage::Weak | Linkage::Once => 2,
                Linkage::Export => 3,
            };
            let old = rank.get(name).copied().unwrap_or(0);
            if old == 3 && new == 3 {
                return Err(Error(format!("{name} is defined twice")));
            }
            if new > old {
                rank.insert(name, new);
                names.global.insert(name, at);
            }
            Ok(())
        };
        for (i, &(oi, f)) in funcs.iter().enumerate() {
            own.insert((oi, &f.name), Def::Func(i));
            add(oi, &f.name, f.linkage, (Def::Func(i), 0), true)?;
        }
        for (i, &(oi, d)) in datas.iter().enumerate() {
            own.insert((oi, &d.name), Def::Data(i));
            add(oi, &d.name, d.linkage, (Def::Data(i), 0), false)?;
        }
        for (oi, o) in objs.iter().enumerate() {
            for a in &o.symbols.aliases {
                let Some(&def) = own.get(&(oi, a.target.as_str())) else {
                    return Err(Error(format!("@{}: an alias of @{}, not defined with it", a.name, a.target)));
                };
                add(oi, &a.name, a.linkage, (def, a.offset), matches!(def, Def::Func(_)))?;
            }
        }
        Ok(names)
    }

    /// What `name` is for the object `oi`.
    fn find(&self, oi: usize, name: &str) -> Option<(crate::linkopt::Def, u64)> {
        self.local.get(&(oi, name)).or_else(|| self.global.get(name)).copied()
    }
}

/// Links objects into a static executable that starts at `entry`.
///
/// Of a symbol several objects define, the strong definition is taken, else
/// the first of the weak ones ([`Linkage::is_weak`]); the others stay in the
/// executable where nothing reaches them, unless dead code is left out
/// ([`crate::linkopt`]). A symbol that may be absent
/// ([`crate::Symbols::weak_refs`]) and that no object defines is at 0.
///
/// The executable has no unwinder, so the unwinding tables of the objects
/// ([`crate::unwind`]) are left out. The addresses of the constructors and
/// destructors of the objects ([`startup_array`]) are put together, sorted
/// as GNU ld sorts them, at the end of the read-only data, between the
/// symbols the startup code reads them from (`__init_array_start` and the
/// others, [`StartupArray::bounds`]) and those of the sections whose name is
/// one of C (`__start_NAME`, `__stop_NAME`), which the linker defines for every
/// executable, as GNU ld does, if no object does: an entry that calls them
/// is the startup code of the program ([`crate::runtime::add_startup`]).
/// When options of [`crate::linkopt`] are installed on this thread, the
/// whole program is optimized as they say before it is laid out, and what
/// was done is recorded.
pub fn link_executable(objs: &[Object], entry: &str) -> Result<Vec<u8>> {
    let options = crate::linkopt::active();
    let (bytes, report) = link_executable_with(objs, entry, options.as_ref())?;
    if let Some(report) = report {
        crate::linkopt::record(report);
    }
    Ok(bytes)
}

/// [`link_executable`], with the optimizations of [`crate::linkopt`] that
/// `options` asks for, and what they did.
pub fn link_executable_with(
    objs: &[Object],
    entry: &str,
    options: Option<&crate::linkopt::Options>,
) -> Result<(Vec<u8>, Option<crate::linkopt::Report>)> {
    use crate::linkopt::{Def, Func, Obj, Plan};
    objs.iter().try_for_each(|o| o.no_ifuncs("the linker of RYVEX"))?;
    let kept: Vec<Object> = objs
        .iter()
        .map(|o| Object {
            arch: o.arch,
            os: o.os,
            functions: o.functions.clone(),
            data: o
                .data
                .iter()
                .filter(|d| !crate::unwind::is_table(d) && !is_attributes(d))
                .map(|d| {
                    let word = if wide(o.arch) { 8 } else { 4 };
                    let Some((_, _, backwards)) = d.section.as_deref().and_then(startup_array) else {
                        return d.clone();
                    };
                    // `.ctors` and `.dtors`, their words in the order of
                    // `.init_array` and `.fini_array`.
                    let mut d = if backwards { reversed_words(d, word) } else { d.clone() };
                    // The startup code calls every word of the arrays: no
                    // space before one a compiler aligned to more, as those
                    // of x86-64 do for an array of two addresses.
                    d.align = d.align.min(word as u32);
                    d
                })
                .collect(),
            symbols: o.symbols.clone(),
        })
        .collect();
    let objs = &kept[..];
    let arch = objs.first().ok_or_else(|| Error("nothing to link".into()))?.arch;
    if objs.iter().any(|o| elfv1(o.arch, &o.data)) {
        return Err(Error(
            "objects of PowerPC64 ELFv1 (function descriptors) are not linked by RYVEX: link them with GNU ld \
             (powerpc64-linux-gnu-ld, or the cc of a big-endian PowerPC64 glibc)"
                .into(),
        ));
    }
    if objs.iter().any(|o| o.arch != arch) {
        return Err(Error("objects of different architectures".into()));
    }
    let order = arch.byte_order();
    // Every function and data object, with the object it comes from.
    let funcs: Vec<(usize, &CompiledFunction)> =
        objs.iter().enumerate().flat_map(|(oi, o)| o.functions.iter().map(move |f| (oi, f))).collect();
    let datas: Vec<(usize, &Data)> =
        objs.iter().enumerate().flat_map(|(oi, o)| o.data.iter().map(move |d| (oi, d))).collect();
    // Read-only data in the order of the objects; writable data with the
    // objects without zeros after their bytes first, the objects that are
    // only zeros last, so that the zeros that end the segment are in memory
    // only (`.bss`).
    // The arrays of the startup code apart, by array and in the order GNU
    // ld gives their sections.
    let array_of = |i: usize| datas[i].1.section.as_deref().and_then(startup_array);
    let mut arrays: Vec<usize> = (0..datas.len()).filter(|&i| array_of(i).is_some()).collect();
    // The data of a section of `.ctors` of an object are backwards too, as
    // their words are.
    arrays.sort_by_key(|&i| {
        array_of(i)
            .map(|(array, place, backwards)| (array, place, datas[i].0, if backwards { datas.len() - i } else { i }))
    });
    // The data that name a section whose name is one of C, one section after
    // the other: the program finds the pieces of a section between two
    // symbols ([`table_name`]). Those of a section are writable if one is.
    let table_of = |i: usize| datas[i].1.section.as_deref().filter(|s| is_table_section(s));
    let written: HashSet<&str> = (0..datas.len()).filter(|&i| datas[i].1.writable).filter_map(table_of).collect();
    // The same for functions.
    let code_tables: Vec<Option<&str>> =
        funcs.iter().map(|&(oi, f)| objs[oi].section_of(&f.name).filter(|s| is_table_section(s))).collect();
    let is_written = |i: usize| datas[i].1.writable || table_of(i).is_some_and(|s| written.contains(s));
    let mut read_only: Vec<usize> = (0..datas.len()).filter(|&i| !is_written(i) && array_of(i).is_none()).collect();
    read_only.sort_by_key(|&i| table_of(i));
    let mut writable: Vec<usize> = (0..datas.len()).filter(|&i| is_written(i) && array_of(i).is_none()).collect();
    writable.sort_by_key(|&i| {
        let d = datas[i].1;
        match (d.zeros, d.bytes.is_empty()) {
            _ if table_of(i).is_some() => (0, 0, table_of(i)),
            (0, _) => (1, 0, None),
            (z, false) => (2, z, None),
            (_, true) => (3, 0, None),
        }
    });
    let names = Names::of(objs, &funcs, &datas)?;
    let resolve = |oi: usize, name: &str| names.find(oi, name).map(|(def, _)| def);
    let entry_def = resolve(0, entry).ok_or_else(|| Error(format!("undefined symbol: {entry}")))?;
    let (plan, mut report) = match options {
        Some(options) => {
            let fs: Vec<Func> = funcs
                .iter()
                .zip(&code_tables)
                .map(|(&(oi, f), table)| {
                    let targets = f.relocs.iter().map(|r| resolve(oi, &r.symbol)).collect();
                    Func { f, targets, retain: table.is_some() || objs[oi].retains(&f.name) }
                })
                .collect();
            let ds: Vec<Obj> = datas
                .iter()
                .map(|&(oi, d)| {
                    let targets = d.relocs.iter().map(|r| resolve(oi, &r.symbol)).collect();
                    Obj { d, targets, retain: d.section.is_some() || objs[oi].retains(&d.name) }
                })
                .collect();
            let (plan, report) = crate::linkopt::plan(&fs, &ds, entry_def, options);
            (plan, Some(report))
        }
        None => (Plan::keep_all(funcs.len(), datas.len()), None),
    };
    // Layout: headers and code in the first segment, read-only data in the
    // second, writable data in the third.
    let w = wide(arch);
    let headers = if w { 64 + 56 * 4 } else { 52 + 32 * 4 };
    let pad = if matches!(arch, Arch::X86_64 | Arch::I686) { 0xcc } else { 0 };
    // The bytes of the code of functions laid out in an order.
    let text_len = |order: &mut dyn Iterator<Item = usize>| {
        order.fold(0usize, |len, i| {
            let f = funcs[i].1;
            (headers + len).next_multiple_of(f.align.max(1) as usize) - headers + f.code.len()
        })
    };
    let mut text = vec![];
    let mut func_addr: Vec<u64> = vec![0; funcs.len()];
    let mut code_spans = vec![];
    // The functions of a section whose name is one of C together, after the
    // others.
    let mut order_of_code = plan.order.clone();
    order_of_code.sort_by_key(|&i| code_tables[i]);
    for &i in &order_of_code {
        let f = funcs[i].1;
        let align = f.align.max(1) as usize;
        text.resize((headers + text.len()).next_multiple_of(align) - headers, pad);
        func_addr[i] = BASE + headers as u64 + text.len() as u64;
        code_spans.push((i, text.len()));
        text.extend_from_slice(&f.code);
    }
    if let Some(report) = &mut report {
        report.text_before = text_len(&mut (0..funcs.len())) as u64;
        report.text_after = text.len() as u64;
    }
    if let Some((_, f)) = funcs.iter().find(|(_, f)| u64::from(f.align) > BASE) {
        return Err(Error(format!("@{}: an alignment of {} bytes is above that of the executable", f.name, f.align)));
    }
    let page = segment_align(arch);
    // Each segment starts where the one before ends, modulo the page: these
    // ends are aligned as the most aligned data object wants, so that no
    // byte is lost before the first; beyond a page, the bytes that align
    // an object come before it in its segment.
    let data_align = (0..datas.len())
        .filter(|&i| plan.data[i])
        .map(|i| data_align_of(arch, datas[i].1))
        .max()
        .unwrap_or(1)
        .clamp(1, 4096) as usize;
    text.resize((headers + text.len()).next_multiple_of(data_align) - headers, 0);
    // Where an object goes in a segment at `base` that has `len` bytes.
    let aligned = |base: u64, len: u64, d: &Data| (base + len).next_multiple_of(data_align_of(arch, d)) - base;
    let text_end = BASE + headers as u64 + text.len() as u64;
    let ro_base = text_end.next_multiple_of(page) + text_end % page;
    let mut ro = vec![];
    let mut rw = vec![];
    let mut data_addr: Vec<u64> = vec![0; datas.len()];
    let mut data_spans = vec![];
    for &i in read_only.iter().filter(|&&i| plan.data[i]) {
        let d = datas[i].1;
        ro.resize(aligned(ro_base, ro.len() as u64, d) as usize, 0);
        data_spans.push((i, false, ro.len()));
        data_addr[i] = ro_base + ro.len() as u64;
        ro.extend_from_slice(&d.bytes);
        ro.resize(ro.len() + d.zeros as usize, 0);
    }
    // The arrays of the startup code, read-only after the loader (nothing
    // relocates a static executable): each between its two symbols.
    let mut bounds: HashMap<&str, u64> = HashMap::new();
    for array in [StartupArray::Preinit, StartupArray::Init, StartupArray::Fini] {
        let (start, end) = array.bounds();
        let mut first = true;
        for &i in arrays.iter().filter(|&&i| plan.data[i] && array_of(i).is_some_and(|a| a.0 == array)) {
            let d = datas[i].1;
            ro.resize(aligned(ro_base, ro.len() as u64, d) as usize, 0);
            if std::mem::take(&mut first) {
                bounds.insert(start, ro_base + ro.len() as u64);
            }
            data_spans.push((i, false, ro.len()));
            data_addr[i] = ro_base + ro.len() as u64;
            ro.extend_from_slice(&d.bytes);
            ro.resize(ro.len() + d.zeros as usize, 0);
        }
        if first {
            bounds.insert(start, ro_base + ro.len() as u64);
        }
        bounds.insert(end, ro_base + ro.len() as u64);
    }
    ro.resize(ro.len().next_multiple_of(data_align), 0);
    let ro_end = ro_base + ro.len() as u64;
    let rw_base = ro_end.next_multiple_of(page) + ro_end % page;
    // Where the segment ends in memory; `rw` holds what the file has of it.
    let mut rw_len = 0u64;
    for &i in writable.iter().filter(|&&i| plan.data[i]) {
        let d = datas[i].1;
        rw_len = aligned(rw_base, rw_len, d);
        data_spans.push((i, true, rw_len as usize));
        data_addr[i] = rw_base + rw_len;
        if !d.bytes.is_empty() {
            rw.resize(rw_len as usize, 0);
            rw.extend_from_slice(&d.bytes);
        }
        rw_len += d.size();
    }
    // The address of a function of Thumb code has the bit of Thumb, which
    // calls and pointers keep (see `crate::thumb`).
    let thumb = |i: usize| funcs[i].1.thumb as u64;
    let address = |def: Def| match def {
        Def::Func(i) => plan.home[i].map(|h| func_addr[h] | thumb(h)),
        Def::Data(i) => plan.data[i].then_some(data_addr[i]),
    };
    // Where the pieces of each section of [`table_name`] start and end.
    let mut tables: HashMap<&str, (u64, u64)> = HashMap::new();
    for i in (0..datas.len()).filter(|&i| plan.data[i]) {
        if let Some(s) = table_of(i) {
            let (from, to) = (data_addr[i], data_addr[i] + datas[i].1.size());
            let t = tables.entry(s).or_insert((from, to));
            *t = (t.0.min(from), t.1.max(to));
        }
    }
    let mut tables_of_code: HashMap<&str, (u64, u64)> = HashMap::new();
    for &i in &order_of_code {
        if let Some(s) = code_tables[i] {
            let (from, to) = (func_addr[i], func_addr[i] + funcs[i].1.code.len() as u64);
            tables_of_code.entry(s).or_insert((from, to)).1 = to;
        }
    }
    let table = |name: &str| {
        let (section, end) = table_name(name)?;
        // One of code and of data is in two segments: no place is its start.
        let t = match (tables.get(section), tables_of_code.get(section)) {
            (Some(t), None) | (None, Some(t)) => t,
            _ => return None,
        };
        Some(if end { t.1 } else { t.0 })
    };
    let resolve = |oi: usize, name: &str| -> Result<u64> {
        let found = names.find(oi, name).and_then(|(def, offset)| Some(address(def)? + offset));
        // A symbol that may be absent, and is: its address is 0.
        let absent = || objs[oi].may_be_absent(name).then_some(0);
        found.or_else(|| bounds.get(name).copied()).or_else(|| table(name)).or_else(absent).ok_or_else(|| {
            if crate::threads::is_helper(name) {
                crate::threads::unsupported(name, arch.name())
            } else {
                Error(format!("undefined symbol: {name}"))
            }
        })
    };
    // The place `_GLOBAL_OFFSET_TABLE_` names in position-independent code of
    // i386: any would do, as there is no table and the code only takes
    // distances from it.
    let got = rw_base;
    let resolve = |oi: usize, name: &str| match name {
        "_GLOBAL_OFFSET_TABLE_" if arch == Arch::I686 => Ok(got),
        _ => resolve(oi, name),
    };
    for &(i, at) in &code_spans {
        let (oi, f) = funcs[i];
        let start = BASE + headers as u64 + at as u64;
        for r in &f.relocs {
            let place = start + r.offset as u64;
            let target = if matches!(r.kind, RelocKind::RvPcrelLo12I | RelocKind::RvPcrelLo12S) {
                // The relative address of the paired `auipc`.
                let hi: &CodeReloc = f
                    .relocs
                    .iter()
                    .find(|h| {
                        h.offset as i64 == r.addend && matches!(h.kind, RelocKind::RvPcrelHi20 | RelocKind::RvGotHi20)
                    })
                    .ok_or_else(|| Error(format!("{}: a pcrel_lo without its auipc", f.name)))?;
                if hi.kind == RelocKind::RvGotHi20 {
                    // `ld` or `lw` of the entry: `addi`.
                    let load = at + r.offset as usize;
                    let word = u16::from_le_bytes([text[load], text[load + 1]]);
                    if !matches!(word & 0x707f, 0x3003 | 0x2003) {
                        return Err(Error(format!("{}: an entry of the GOT that no ld or lw reads", f.name)));
                    }
                    text[load] = text[load] & 0x80 | 0x13;
                    text[load + 1] &= 0x8f;
                }
                let hi_place = start + hi.offset as u64;
                resolve(oi, &hi.symbol)?.wrapping_add(hi.addend as u64).wrapping_sub(hi_place)
            } else {
                resolve(oi, &r.symbol)?.wrapping_add(r.addend as u64)
            };
            // The call of a symbol that nothing defines, which the program
            // tests first and never makes: 0 may be out of its reach, the
            // call itself is not.
            let nothing =
                crate::linkopt::is_call(r.kind) && objs[oi].may_be_absent(&r.symbol) && resolve(oi, &r.symbol)? == 0;
            let target = match r.kind {
                _ if nothing => place,
                RelocKind::I386GotOff | RelocKind::I386Got32X => target.wrapping_sub(got),
                _ => target,
            };
            apply_in(order, r.kind, &mut text, at + r.offset as usize, place, target)?;
        }
    }
    for &(i, writable, at) in &data_spans {
        let (oi, d) = datas[i];
        for r in &d.relocs {
            let target = resolve(oi, &r.symbol)?.wrapping_add(r.addend as u64);
            let (buf, base) = if writable { (&mut rw, rw_base) } else { (&mut ro, ro_base) };
            let at = at + r.offset as usize;
            let mut kind = data_reloc_kind(r.form);
            if !w && kind == RelocKind::Abs64 {
                // 4 bytes of address, 4 of zeros.
                buf[at + 4..at + 8].fill(0);
                kind = RelocKind::Abs32;
            }
            apply_in(order, kind, buf, at, base + at as u64, target)
                .map_err(|e| Error(format!("@{}: {}", d.name, e.0)))?;
        }
    }
    let entry_addr = resolve(0, entry)?;
    // Symbols, for debuggers and disassemblers.
    let mut strtab = Strtab::new();
    let mut syms = vec![];
    // The mapping symbols of ARM when there is Thumb code: `$t` and `$a`
    // where the code of each function starts, `$d` at the words of data in
    // it; local, before the others.
    let mut maps = vec![];
    if funcs.iter().any(|(_, f)| f.thumb) {
        for &(i, at) in &code_spans {
            let f = funcs[i].1;
            let start = BASE + headers as u64 + at as u64;
            let code = strtab.add(if f.thumb { "$t" } else { "$a" });
            let data = strtab.add("$d");
            let map = |name, value| Sym { name, info: 0, other: 0, shndx: 1, value, size: 0 };
            maps.push(map(code, start));
            for r in f.relocs.iter().filter(|r| r.kind.is_word_in_code()) {
                maps.push(map(data, start + r.offset as u64));
                maps.push(map(code, start + r.offset as u64 + 4));
            }
        }
    }
    for &(i, at) in &code_spans {
        let f = funcs[i].1;
        let value = (BASE + headers as u64 + at as u64) | thumb(i);
        syms.push(Sym {
            name: strtab.add(&f.name),
            info: (1 << 4) | 2,
            other: 0,
            shndx: 1,
            value,
            size: f.code.len() as u64,
        });
    }
    // A function folded into another is at the address of that one.
    for (i, &(_, f)) in funcs.iter().enumerate() {
        if let Some(h) = plan.home[i].filter(|&h| h != i) {
            let (value, size) = (func_addr[h] | thumb(h), funcs[h].1.code.len() as u64);
            syms.push(Sym { name: strtab.add(&f.name), info: (1 << 4) | 2, other: 0, shndx: 1, value, size });
        }
    }
    for &(i, writable, at) in &data_spans {
        let d = datas[i].1;
        let (shndx, base) = if writable { (3, rw_base) } else { (2, ro_base) };
        syms.push(Sym {
            name: strtab.add(&d.name),
            info: (1 << 4) | 1,
            other: 0,
            shndx,
            value: base + at as u64,
            size: d.size(),
        });
    }
    // The other names of those.
    for (oi, a) in objs.iter().enumerate().flat_map(|(oi, o)| o.symbols.aliases.iter().map(move |a| (oi, a))) {
        let Some((def, offset)) = names.find(oi, &a.name) else { continue };
        let Some(value) = address(def) else { continue };
        let (kind, shndx, size) = match def {
            Def::Func(i) => (2, 1, funcs[i].1.code.len() as u64),
            Def::Data(i) => (1, if value >= rw_base { 3 } else { 2 }, datas[i].1.size() - offset),
        };
        let value = value + offset;
        syms.push(Sym { name: strtab.add(&a.name), info: (1 << 4) | kind, other: 0, shndx, value, size });
    }
    // The bounds of the arrays the linker defined, hidden as GNU ld makes
    // them.
    let mut defined_bounds: Vec<(&str, u64)> =
        bounds.iter().filter(|(name, _)| names.find(0, name).is_none()).map(|(&n, &a)| (n, a)).collect();
    defined_bounds.sort();
    for (name, value) in defined_bounds {
        syms.push(Sym { name: strtab.add(name), info: 1 << 4, other: STV_HIDDEN, shndx: 2, value, size: 0 });
    }
    // The file holds the segments one after the other; each address is equal
    // to its offset in the file modulo the page, as the loader wants.
    let text_off = headers as u64;
    let ro_off = text_off + text.len() as u64;
    let rw_off = ro_off + ro.len() as u64;
    let (text_len, ro_len, rw_len_file) = (text.len() as u64, ro.len() as u64, rw.len() as u64);
    let mut text_sec = Section::new(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text, 16);
    text_sec.addr = BASE + text_off;
    text_sec.offset = Some(text_off);
    let mut ro_sec = Section::new(".rodata", SHT_PROGBITS, SHF_ALLOC, ro, 8);
    ro_sec.addr = ro_base;
    ro_sec.offset = Some(ro_off);
    let mut rw_sec = Section::new(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, rw, 8);
    rw_sec.addr = rw_base;
    rw_sec.offset = Some(rw_off);
    let first_global = 1 + maps.len() as u32;
    let syms: Vec<Sym> = maps.into_iter().chain(syms).collect();
    let mut symtab = Section::new(".symtab", SHT_SYMTAB, 0, sym_bytes(Enc::of(arch), w, &syms), 8);
    symtab.link = 5;
    symtab.info = first_global;
    symtab.entsize = sym_size(w);
    let mut sections = vec![text_sec, ro_sec, rw_sec, symtab, Section::new(".strtab", SHT_STRTAB, 0, strtab.bytes, 1)];
    // The zeros after the bytes of the file, when there are some; a symbol
    // of `.data` may run into them.
    if rw_len > rw_len_file {
        let mut bss_sec = Section::new(".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, vec![], 1);
        bss_sec.addr = rw_base + rw_len_file;
        bss_sec.nobits = rw_len - rw_len_file;
        sections.push(bss_sec);
    }
    // What the linker got, not loaded, for a later optimization.
    if options.is_some_and(|o| o.emit_relocs) {
        // As they came: the next link puts the words of `.ctors` and
        // `.dtors` in the other order itself.
        let mut inputs = objs.to_vec();
        for o in &mut inputs {
            let word = if wide(o.arch) { 8 } else { 4 };
            for d in &mut o.data {
                if matches!(d.section.as_deref().and_then(startup_array), Some((_, _, true))) {
                    *d = reversed_words(d, word);
                }
            }
        }
        let kept = crate::linkopt::encode_inputs(&inputs, entry);
        sections.push(Section::new(crate::linkopt::LINK_SECTION, SHT_PROGBITS, 0, kept, 1));
    }
    // Program headers: [type, offset, vaddr, filesz, memsz, align, unused].
    let phdrs = [
        [1, 0, BASE, text_off + text_len, text_off + text_len, page, 0],
        [1, ro_off, ro_base, ro_len, ro_len, page, 0],
        [1, rw_off, rw_base, rw_len_file, rw_len, page, 0],
        [0x6474_e551, 0, 0, 0, 0, 16, 0], // PT_GNU_STACK: not executable
    ];
    let out = write_elf(2, arch, 0, entry_addr, &phdrs, &[5, 4, 6, 6], &sections)?;
    Ok((out, report))
}

/// The bytes of the section of an ELF file (of either class and byte
/// order) that has this name, if it has one.
pub fn section<'a>(elf: &'a [u8], name: &str) -> Result<Option<&'a [u8]>> {
    let bad = || Error("not an ELF file, or a damaged one".into());
    if elf.len() < 52 || elf[..4] != *b"\x7fELF" {
        return Err(bad());
    }
    let (wide, big) = (elf[4] == 2, elf[5] == 2);
    let int = |at: usize, n: usize| -> Result<u64> {
        let b = elf.get(at..at + n).ok_or_else(bad)?;
        Ok(if big {
            b.iter().fold(0u64, |x, &y| (x << 8) | y as u64)
        } else {
            b.iter().rev().fold(0u64, |x, &y| (x << 8) | y as u64)
        })
    };
    let word = if wide { 8 } else { 4 };
    let (shoff, shentsize, shnum, shstrndx) = if wide {
        (int(0x28, 8)?, int(0x3a, 2)?, int(0x3c, 2)?, int(0x3e, 2)?)
    } else {
        (int(0x20, 4)?, int(0x2e, 2)?, int(0x30, 2)?, int(0x32, 2)?)
    };
    // (name, offset, size) of the section header `i`.
    let header = |i: u64| -> Result<(u64, u64, u64)> {
        let at = (shoff + i * shentsize) as usize;
        Ok((int(at, 4)?, int(at + 8 + 2 * word, word)?, int(at + 8 + 3 * word, word)?))
    };
    let bytes = |off: u64, size: u64| elf.get(off as usize..(off + size) as usize).ok_or_else(bad);
    let (_, names_off, names_size) = header(shstrndx)?;
    let names = bytes(names_off, names_size)?;
    for i in 1..shnum {
        let (at, off, size) = header(i)?;
        let s = names.get(at as usize..).ok_or_else(bad)?;
        if s.split(|&b| b == 0).next() == Some(name.as_bytes()) {
            return bytes(off, size).map(Some);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::Data;

    /// The relocations of the `.rela.text` of an object: (offset, type, symbol name).
    fn text_relocs(obj: &[u8]) -> Vec<(u64, u32, String)> {
        relocs_of(obj, ".rela.text")
    }

    /// The relocations of one section of an object: (offset, type, symbol name).
    fn relocs_of(obj: &[u8], section: &str) -> Vec<(u64, u32, String)> {
        let u16_at = |o: usize| u16::from_le_bytes(obj[o..o + 2].try_into().unwrap()) as usize;
        let u32_at = |o: usize| u32::from_le_bytes(obj[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(obj[o..o + 8].try_into().unwrap());
        let (shoff, shnum, shstrndx) = (u64_at(0x28) as usize, u16_at(0x3c), u16_at(0x3e));
        let header = |i: usize| shoff + 64 * i;
        let offset = |i: usize| u64_at(header(i) + 24) as usize;
        let size = |i: usize| u64_at(header(i) + 32) as usize;
        let name = |table: usize, at: usize| {
            let s = &obj[offset(table) + at..];
            String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap()]).into_owned()
        };
        let rela = (0..shnum).find(|&i| name(shstrndx, u32_at(header(i)) as usize) == section).unwrap();
        let symtab = u32_at(header(rela) + 40) as usize;
        let strtab = u32_at(header(symtab) + 40) as usize;
        (0..size(rela) / 24)
            .map(|r| {
                let at = offset(rela) + 24 * r;
                let info = u64_at(at + 8);
                let sym = offset(symtab) + 24 * (info >> 32) as usize;
                (u64_at(at), info as u32, name(strtab, u32_at(sym) as usize))
            })
            .collect()
    }

    fn reloc(offset: u32, kind: RelocKind, symbol: &str) -> CodeReloc {
        CodeReloc { offset, kind, symbol: symbol.into(), addend: -4 }
    }

    /// Of big-endian PowerPC64, an object of data alone says no convention,
    /// so that a linker takes it with those of ELFv1 and of ELFv2.
    #[test]
    fn an_object_without_code_is_of_both_conventions_of_ppc64() {
        let data = Data {
            name: "x".into(),
            linkage: Linkage::Export,
            writable: true,
            align: 4,
            bytes: vec![1, 2, 3, 4],
            zeros: 0,
            section: None,
            relocs: vec![],
        };
        let function = CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Export,
            code: vec![0; 4],
            relocs: vec![],
            align: 4,
            thumb: false,
        };
        let e_flags = |arch: Arch, functions: Vec<CompiledFunction>| {
            let os = crate::Os::Linux;
            let obj = Object { arch, os, functions, data: vec![data.clone()], symbols: Default::default() };
            write_object(&obj).unwrap()[0x30..0x34].to_vec()
        };
        assert_eq!(e_flags(Arch::Ppc64, vec![]), [0, 0, 0, 0]);
        assert_eq!(e_flags(Arch::Ppc64, vec![function]), [0, 0, 0, 2]);
        assert_eq!(e_flags(Arch::Ppc64le, vec![]), [2, 0, 0, 0]);
    }

    /// The header names FreeBSD in its objects (`ELFOSABI_FREEBSD`), as
    /// clang writes them there, and no system in those of Linux.
    #[test]
    fn the_system_in_the_header() {
        for (os, want) in [(crate::Os::Linux, 0), (crate::Os::Freebsd(15), 9), (crate::Os::Freebsd(0), 9)] {
            let obj = Object { arch: Arch::Aarch64, os, functions: vec![], data: vec![], symbols: Default::default() };
            let bytes = write_object(&obj).unwrap();
            assert_eq!(bytes[7], want, "{os:?}");
            assert_eq!(osabi(os), want);
        }
    }

    /// x86-64: calls go through the PLT; the address of a symbol of another
    /// module that the object never calls is that of a variable
    /// (R_X86_64_PC32, which a linker resolves with a copy of the variable),
    /// not of a PLT entry.
    #[test]
    fn x86_64_addresses_of_variables_of_other_modules() {
        let code = vec![0x90; 40];
        let relocs = vec![
            reloc(1, RelocKind::Call32, "puts"),
            reloc(6, RelocKind::PcRel32, "stdout"),
            reloc(11, RelocKind::PcRel32, "puts"),
            reloc(16, RelocKind::PcRel32, "local_data"),
            reloc(21, RelocKind::PcRel32, "main"),
            reloc(26, RelocKind::Call32, "main"),
            reloc(31, RelocKind::PcRel32, "optind"),
        ];
        let obj = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![CompiledFunction {
                name: "main".into(),
                linkage: Linkage::Export,
                code,
                relocs,
                align: 16,
                thumb: false,
            }],
            data: vec![Data {
                name: "local_data".into(),
                linkage: Linkage::Local,
                writable: true,
                align: 8,
                bytes: vec![0; 8],
                zeros: 0,
                section: None,
                relocs: vec![],
            }],
            symbols: Default::default(),
        };
        let got = text_relocs(&write_object(&obj).unwrap());
        let want = [
            (1, 4, "puts"),
            (6, 2, "stdout"),
            (11, 4, "puts"),
            (16, 2, "local_data"),
            (21, 4, "main"),
            (26, 4, "main"),
            (31, 2, "optind"),
        ];
        let got: Vec<(u64, u32, &str)> = got.iter().map(|(o, t, s)| (*o, *t, s.as_str())).collect();
        assert_eq!(got, want);
    }

    /// The place of the header of a section in an object.
    fn section_header(obj: &[u8], wanted: &str) -> usize {
        let u16_at = |o: usize| u16::from_le_bytes(obj[o..o + 2].try_into().unwrap()) as usize;
        let u32_at = |o: usize| u32::from_le_bytes(obj[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(obj[o..o + 8].try_into().unwrap());
        let (shoff, shnum, shstrndx) = (u64_at(0x28) as usize, u16_at(0x3c), u16_at(0x3e));
        let header = |i: usize| shoff + 64 * i;
        let names = u64_at(header(shstrndx) + 24) as usize;
        let i = (0..shnum)
            .find(|&i| obj[names + u32_at(header(i)) as usize..].starts_with(format!("{wanted}\0").as_bytes()))
            .unwrap();
        header(i)
    }

    /// A section of an object: (type, size, offset in the file).
    fn section(obj: &[u8], wanted: &str) -> (u32, u64, u64) {
        let h = section_header(obj, wanted);
        let u64_at = |o: usize| u64::from_le_bytes(obj[o..o + 8].try_into().unwrap());
        (u32::from_le_bytes(obj[h + 4..h + 8].try_into().unwrap()), u64_at(h + 32), u64_at(h + 24))
    }

    fn section_flags(obj: &[u8], wanted: &str) -> u64 {
        let h = section_header(obj, wanted);
        u64::from_le_bytes(obj[h + 8..h + 16].try_into().unwrap())
    }

    fn data(name: &str, writable: bool, bytes: &[u8], zeros: u64, relocs: Vec<ryvex_ir::Reloc>) -> Data {
        Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable,
            align: 8,
            bytes: bytes.to_vec(),
            zeros,
            section: None,
            relocs,
        }
    }

    /// In an executable, every data object is at a multiple of its
    /// alignment, beyond the page of the segments too (`_Alignas(65536)`).
    #[test]
    fn data_aligned_beyond_a_page_in_an_executable() {
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::Sparc64, Arch::I686] {
            let mut objects = vec![];
            for (i, align) in [8, 65536, 4, 0x40_0000].into_iter().enumerate() {
                for (writable, bytes, zeros) in [(false, &[1u8, 2, 3][..], 0), (true, &[4], 0), (true, &[], 5)] {
                    let mut d = data(&format!("d{i}{writable}{zeros}"), writable, bytes, zeros, vec![]);
                    d.align = align;
                    objects.push(d);
                }
            }
            let start = CompiledFunction {
                name: "_start".into(),
                linkage: Linkage::Export,
                code: vec![0; 4],
                relocs: vec![],
                align: 16,
                thumb: false,
            };
            let aligns: HashMap<String, u64> = objects.iter().map(|d| (d.name.clone(), d.align as u64)).collect();
            let obj = Object {
                arch,
                os: crate::Os::Linux,
                functions: vec![start],
                data: objects,
                symbols: Default::default(),
            };
            let exe = link_executable(&[obj], "_start").unwrap();
            let (symtab, strtab) = (section_of(&exe, ".symtab"), section_of(&exe, ".strtab"));
            let (w, order) = (wide(arch), arch.byte_order());
            let mut seen = 0;
            for sym in symtab.chunks(sym_size(w) as usize) {
                let name = &strtab[order.read(&sym[..4]) as usize..];
                let name = String::from_utf8_lossy(name.split(|&b| b == 0).next().unwrap()).to_string();
                let value = order.read(if w { &sym[8..16] } else { &sym[4..8] });
                if let Some(align) = aligns.get(&name) {
                    assert_eq!(value % align, 0, "{name} at {value:#x} on {}", arch.name());
                    seen += 1;
                }
            }
            assert_eq!(seen, aligns.len());
        }
    }

    fn section_of(elf: &[u8], name: &str) -> Vec<u8> {
        super::section(elf, name).unwrap().unwrap().to_vec()
    }

    /// A writable object of zeros only is in `.bss` and takes no room in
    /// the file; the zeros after the bytes of another object are written.
    /// A 32-bit relative address in data has its own relocation on each
    /// architecture.
    #[test]
    fn reserved_zeros_and_relative_addresses_in_objects() {
        use ryvex_ir::{Reloc, RelocForm};
        let rel = |offset: u32, symbol: &str, form: RelocForm| Reloc { offset, symbol: symbol.into(), addend: 4, form };
        for (arch, pc32, abs64) in [(Arch::X86_64, 2, 1), (Arch::Aarch64, 261, 257), (Arch::Riscv64, 57, 2)] {
            let obj = Object {
                arch,
                os: crate::Os::Linux,
                functions: vec![],
                data: vec![
                    data("heap", true, &[], 1 << 30, vec![]),
                    data("mixed", true, b"abc", 100, vec![]),
                    data("more", true, &[], 24, vec![]),
                    data("fixed", false, &[], 16, vec![]),
                    data(
                        "table",
                        false,
                        &[0; 16],
                        0,
                        vec![
                            rel(0, "heap", RelocForm::Rel32),
                            rel(4, "elsewhere", RelocForm::Rel32),
                            rel(8, "mixed", RelocForm::Abs64),
                        ],
                    ),
                ],
                symbols: Default::default(),
            };
            let bytes = write_object(&obj).unwrap();
            assert!(bytes.len() < 4096, "{}: {} bytes", arch.name(), bytes.len());
            let (ty, size, _) = section(&bytes, ".bss");
            assert_eq!((ty, size), (SHT_NOBITS, (1 << 30) + 24), "{}", arch.name());
            assert_eq!(section(&bytes, ".data").1, 103, "{}", arch.name());
            // Read-only zeros stay in `.rodata`: 16 of them, then the table.
            assert_eq!(section(&bytes, ".rodata").1, 32, "{}", arch.name());
            let got = relocs_of(&bytes, ".rela.rodata");
            let got: Vec<(u64, u32, &str)> = got.iter().map(|(o, t, s)| (*o, *t, s.as_str())).collect();
            assert_eq!(got, [(16, pc32, "heap"), (20, pc32, "elsewhere"), (24, abs64, "mixed")], "{}", arch.name());
        }
        // Zeros after bytes that would not fit in a file are refused.
        let obj = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![],
            data: vec![data("mixed", true, b"abc", 1 << 32, vec![])],
            symbols: Default::default(),
        };
        assert!(write_object(&obj).unwrap_err().0.contains("do not fit in an object file"));
    }

    /// Objects that name their section go there, in order, with the
    /// relocations of the section beside it; the symbols follow.
    #[test]
    fn named_sections_in_objects() {
        use ryvex_ir::{Reloc, RelocForm};
        let named = |name: &str, section: &str, writable: bool, relocs: Vec<Reloc>| Data {
            section: Some(section.into()),
            align: 4,
            ..data(name, writable, &[0; 4], 0, relocs)
        };
        let rel = |symbol: &str| Reloc { offset: 0, symbol: symbol.into(), addend: 0, form: RelocForm::Rel32 };
        let obj = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![],
            data: vec![
                named("first", "swift5_types", false, vec![rel("plain")]),
                data("plain", false, b"abcd", 0, vec![]),
                named("second", "swift5_types", false, vec![rel("first")]),
                named("words", "swift5_reflstr", false, vec![]),
                named("counters", "my_counters", true, vec![]),
            ],
            symbols: Default::default(),
        };
        let bytes = write_object(&obj).unwrap();
        // Type 1 is SHT_PROGBITS, 4 SHT_RELA.
        assert_eq!((section(&bytes, "swift5_types").0, section(&bytes, "swift5_types").1), (1, 8));
        assert_eq!(section(&bytes, "swift5_reflstr").1, 4);
        assert_eq!(section(&bytes, "my_counters").1, 4);
        assert_eq!(section(&bytes, ".rodata").1, 4);
        assert_eq!(section(&bytes, ".relaswift5_types").0, 4);
        let got = relocs_of(&bytes, ".relaswift5_types");
        let got: Vec<(u64, u32, &str)> = got.iter().map(|(o, t, s)| (*o, *t, s.as_str())).collect();
        assert_eq!(got, [(0, 2, "plain"), (4, 2, "first")]);
    }

    /// The debugging information is not loaded; a section of the program
    /// named as if it were some is.
    #[test]
    fn the_debugging_information_is_not_loaded() {
        let named = |section: &str| Data { section: Some(section.into()), ..data(section, false, b"abcd", 0, vec![]) };
        let obj = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![],
            data: [".debug_info", ".debug_frame", ".debug_gdb_scripts", ".debugger"].map(named).to_vec(),
            symbols: Default::default(),
        };
        let bytes = write_object(&obj).unwrap();
        let loaded = |name: &str| section_flags(&bytes, name) & SHF_ALLOC != 0;
        assert!(!loaded(".debug_info") && !loaded(".debug_frame"));
        assert!(loaded(".debug_gdb_scripts") && loaded(".debugger"));
    }

    /// The sections of constructors and destructors, named as clang names
    /// them, of the types the linkers sort; in the executables RYVEX links
    /// itself, their addresses sorted as GNU ld sorts them, between the
    /// symbols of the startup code.
    #[test]
    fn sections_of_constructors_and_destructors() {
        use ryvex_ir::{Reloc, RelocForm};
        assert_eq!(structor_section(false, 101), ".init_array.101");
        assert_eq!(structor_section(true, 0), ".fini_array.0");
        assert_eq!(structor_section(false, crate::coff::DEFAULT_PRIORITY), ".init_array");
        assert_eq!(structor_section(true, crate::coff::DEFAULT_PRIORITY), ".fini_array");
        assert_eq!(structors_of_section(".init_array.00101"), Some((false, 101)));
        assert_eq!(structors_of_section(".fini_array.65534"), Some((true, 65534)));
        assert_eq!(structors_of_section(".fini_array"), Some((true, 65535)));
        for other in [".init_array.", ".init_arrayx", ".init_array.1a", ".init_array.70000", ".data"] {
            assert_eq!(structors_of_section(other), None, "{other}");
        }
        let address = |name: &str, section: String| Data {
            section: Some(section),
            ..data(
                name,
                true,
                &[0; 8],
                0,
                vec![Reloc { offset: 0, symbol: "f".into(), addend: 0, form: RelocForm::Abs64 }],
            )
        };
        let f = CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Export,
            code: vec![0xc3],
            relocs: vec![],
            align: 1,
            thumb: false,
        };
        let mut obj = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![f],
            data: vec![
                address("a", structor_section(false, 101)),
                address("b", structor_section(false, 101)),
                address("c", structor_section(false, crate::coff::DEFAULT_PRIORITY)),
                address("d", structor_section(true, 300)),
            ],
            symbols: Default::default(),
        };
        let bytes = write_object(&obj).unwrap();
        // Type 14 is SHT_INIT_ARRAY, 15 SHT_FINI_ARRAY: one section of each
        // priority, its addresses in their order.
        assert_eq!((section(&bytes, ".init_array.101").0, section(&bytes, ".init_array.101").1), (14, 16));
        assert_eq!((section(&bytes, ".init_array").0, section(&bytes, ".init_array").1), (14, 8));
        assert_eq!((section(&bytes, ".fini_array.300").0, section(&bytes, ".fini_array.300").1), (15, 8));
        // Each address to a function of its own, and a `.ctors` of GCC
        // (two words: GNU ld copies them backwards) and constructors of a
        // second object.
        for (d, function) in obj.data.iter_mut().zip(["g", "h", "i", "j"]) {
            d.relocs[0].symbol = function.into();
        }
        let mut ctors = address("e", ".ctors".into());
        ctors.bytes = vec![0; 16];
        ctors.relocs.push(Reloc { offset: 8, symbol: "m".into(), addend: 0, form: RelocForm::Abs64 });
        ctors.relocs[0].symbol = "l".into();
        obj.data.push(ctors);
        let mut second = Object {
            arch: Arch::X86_64,
            os: crate::Os::Linux,
            functions: vec![],
            data: vec![],
            symbols: Default::default(),
        };
        second.data.push(address("a", structor_section(false, 50)));
        second.data[0].relocs[0].symbol = "k".into();
        second.data.push(address("b", ".ctors.65434".into()));
        second.data[1].relocs[0].symbol = "n".into();
        second.data.push(address("c", structor_section(true, crate::coff::DEFAULT_PRIORITY)));
        second.data[2].relocs[0].symbol = "o".into();
        for name in ["g", "h", "i", "j", "k", "l", "m", "n", "o"] {
            second.functions.push(CompiledFunction {
                name: name.into(),
                linkage: Linkage::Export,
                code: vec![0xc3],
                relocs: vec![],
                align: 1,
                thumb: false,
            });
        }
        let exe = link_executable(&[obj, second], "f").unwrap();
        let symbols = symbols_of_executable(&exe);
        let words = |start: &str, end: &str| -> Vec<&str> {
            let (start, end) = (symbols[start], symbols[end]);
            let (addr, offset) = {
                let (_, _, offset) = section(&exe, ".rodata");
                (rodata_address(&exe), offset)
            };
            (start..end)
                .step_by(8)
                .map(|a| {
                    let at = (offset + a - addr) as usize;
                    let word = u64::from_le_bytes(exe[at..at + 8].try_into().unwrap());
                    symbols.iter().find(|(n, v)| **v == word && n.len() == 1).map(|(n, _)| n.as_str()).unwrap()
                })
                .collect()
        };
        // By priority (`.ctors.65434` is 101), the lowest first, those of
        // one in the order of the objects; then the others.
        assert_eq!(words("__init_array_start", "__init_array_end"), ["k", "g", "h", "n", "i", "m", "l"]);
        assert_eq!(words("__fini_array_start", "__fini_array_end"), ["j", "o"]);
        assert_eq!(symbols["__preinit_array_start"], symbols["__preinit_array_end"]);
        assert_eq!(symbols["__init_array_start"], symbols["__preinit_array_end"]);
    }

    /// The symbols of an executable of x86-64 and their values.
    fn symbols_of_executable(exe: &[u8]) -> HashMap<String, u64> {
        let (_, size, symtab) = section(exe, ".symtab");
        let (_, _, strtab) = section(exe, ".strtab");
        let u32_at = |o: usize| u32::from_le_bytes(exe[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(exe[o..o + 8].try_into().unwrap());
        (0..size as usize / 24)
            .map(|i| {
                let at = symtab as usize + 24 * i;
                let name = strtab as usize + u32_at(at) as usize;
                let end = exe[name..].iter().position(|&b| b == 0).unwrap();
                (String::from_utf8(exe[name..name + end].to_vec()).unwrap(), u64_at(at + 8))
            })
            .collect()
    }

    /// The address of `.rodata` in an executable of x86-64.
    fn rodata_address(exe: &[u8]) -> u64 {
        let u16_at = |o: usize| u16::from_le_bytes(exe[o..o + 2].try_into().unwrap()) as usize;
        let u32_at = |o: usize| u32::from_le_bytes(exe[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(exe[o..o + 8].try_into().unwrap());
        let (shoff, shnum, shstrndx) = (u64_at(0x28) as usize, u16_at(0x3c), u16_at(0x3e));
        let header = |i: usize| shoff + 64 * i;
        let names = u64_at(header(shstrndx) + 24) as usize;
        let i = (0..shnum).find(|&i| exe[names + u32_at(header(i)) as usize..].starts_with(b".rodata\0")).unwrap();
        u64_at(header(i) + 16)
    }

    /// The unwinding tables of ARM in an object: `.ARM.exidx` of its own
    /// type, linked to `.text` and kept in its order; the addends of
    /// `R_ARM_PREL31` in the 31 low bits of their words, nothing written for
    /// `R_ARM_NONE`.
    #[test]
    fn the_index_of_arm() {
        use crate::unwind::{CallSite, Cfi, Unwind};
        let rules = vec![
            (4, Cfi::DefCfaOffset(8)),
            (4, Cfi::Saved(14, 4)),
            (4, Cfi::Saved(11, 8)),
            (8, Cfi::DefCfaRegister(11)),
        ];
        let calls = vec![CallSite { start: 8, end: 12, pad: None }];
        let u = Unwind { cfi: rules, calls, ..Unwind::default() };
        let mut saving = u.clone();
        saving.cfi.push((4, Cfi::Saved(4, 16)));
        let f = |name: &str| CompiledFunction {
            name: name.into(),
            linkage: Linkage::Export,
            code: vec![0; 16],
            relocs: vec![],
            align: 4,
            thumb: false,
        };
        let functions = vec![f("f"), f("g"), f("h")];
        let data = crate::unwind::tables(Arch::Armv7, &functions, &[u.clone(), saving.clone(), saving]).unwrap();
        let obj = Object { arch: Arch::Armv7, os: crate::Os::Linux, functions, data, symbols: Default::default() };
        let bytes = write_object(&obj).unwrap();
        let u16_at = |o: usize| u16::from_le_bytes(bytes[o..o + 2].try_into().unwrap()) as usize;
        let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
        let (shoff, shnum, shstrndx) = (u32_at(0x20) as usize, u16_at(0x30), u16_at(0x32));
        let header = |i: usize| shoff + 40 * i;
        let names = u32_at(header(shstrndx) + 16) as usize;
        let named = |wanted: &str| {
            (0..shnum)
                .find(|&i| bytes[names + u32_at(header(i)) as usize..].starts_with(format!("{wanted}\0").as_bytes()))
                .unwrap()
        };
        let exidx = header(named(".ARM.exidx"));
        // SHT_ARM_EXIDX, SHF_ALLOC | SHF_LINK_ORDER, linked to `.text`.
        assert_eq!((u32_at(exidx + 4), u32_at(exidx + 8), u32_at(exidx + 24)), (SHT_ARM_EXIDX, 0x82, 1));
        assert_eq!(named(".text"), 1);
        let words: Vec<u32> = super::section(&bytes, ".ARM.exidx")
            .unwrap()
            .unwrap()
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        // f in the index; g and h in .ARM.extab, h 16 bytes after g (three
        // words and the zero word).
        assert_eq!(words, [0, 0x809b_8480, 0, 0, 0, 16]);
        assert_eq!(super::section(&bytes, ".ARM.extab").unwrap().unwrap().len(), 32);
        let rel = header(named(".rel.ARM.exidx"));
        let types: Vec<u32> =
            (0..u32_at(rel + 20) as usize / 8).map(|k| u32_at(u32_at(rel + 16) as usize + 8 * k + 4) & 0xff).collect();
        // R_ARM_PREL31 (42) and R_ARM_NONE (0).
        assert_eq!(types, [42, 0, 42, 42, 0, 42, 42, 0]);
    }

    /// Functions that ask for an alignment: their places in an object and
    /// the alignment of its `.text`, in an executable their addresses, those
    /// of Thumb code staying odd.
    #[test]
    fn functions_that_ask_for_an_alignment() {
        let text = "export fn @a() {\nb0:\n  ret\n}\n\nexport fn @b() align 256 {\nb0:\n  ret\n}\n\n\
                    export fn @c() align 1 {\nb0:\n  ret\n}\n";
        let module = ryvex_ir::parse::module(text).unwrap();
        for thumb in [false, true] {
            let align = if thumb { 2 } else { 4 };
            let f = |name: &str| CompiledFunction {
                name: name.into(),
                linkage: Linkage::Export,
                code: vec![0; 6 + align as usize],
                relocs: vec![],
                align,
                thumb,
            };
            let obj = Object::of(&module, Arch::Armv7, crate::Os::Linux, vec![f("a"), f("b"), f("c")], vec![]);
            assert_eq!(obj.functions.iter().map(|f| f.align).collect::<Vec<_>>(), [align, 256, align]);
            let bytes = write_object(&obj).unwrap();
            let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
            // The alignment of `.text`, the first section.
            assert_eq!(u32_at(u32_at(0x20) as usize + 40 + 32), 256);
            let size = super::section(&bytes, ".text").unwrap().unwrap().len();
            let len = 6 + align as usize;
            assert_eq!(size, 256 + len.next_multiple_of(align as usize) + len);
            let mut far = obj.clone();
            far.functions[1].align = 1 << 30;
            assert!(link_executable(&[far], "a").unwrap_err().0.contains("@b: an alignment of"));
            assert!(link_executable(&[obj], "a").is_ok());
        }
    }
}
