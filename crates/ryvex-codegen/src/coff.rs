//! PE/COFF relocatable objects (`.obj`), written by RYVEX itself, for the
//! linkers of Windows (`link.exe`, `lld-link`).
//!
//! An object has three sections: `.text` (the functions, one after the
//! other), `.data` (writable data) and `.rdata` (read-only data); then, when
//! data objects ask for them, `.bss` (the writable objects made of zeros
//! only, which take no room in the file) and the sections they name. Its symbol
//! table names the sections first, then what the object defines (`External`
//! for what other objects see, `Static` for the rest), then what it expects
//! of other objects. Names longer than 8 bytes are in the string table that
//! follows the symbols; a section with such a name is `/` and where its name
//! is in that table (a linker cuts it to 8 bytes in an image).
//!
//! Two more sections tell Windows how to walk the stack through the
//! functions of an object that come with their unwinding information (a
//! data object named [`UNWIND_PREFIX`] and the function): `.xdata` holds
//! that information, and `.pdata` one entry per function. On x86-64 an
//! entry has where the function starts, where it ends and where its
//! information is; on AArch64 where it starts and where its information is,
//! or, for a function whose prologue and epilogue have the canonical forms,
//! the 32 bits of its packed information (a data object named
//! [`PACKED_PREFIX`] and the function, 4 bytes), and nothing in `.xdata`.
//! The information of a function with landing pads names a handler and
//! carries its data (MinGW's `__gxx_personality_seh0` and the Itanium tables
//! of its exceptions): the relocations of that data object are written in
//! `.xdata`, the handler by its address relative to the image
//! (`IMAGE_REL_AMD64_ADDR32NB`, `IMAGE_REL_ARM64_ADDR32NB`), the types the
//! tables catch by theirs (`IMAGE_REL_AMD64_ADDR64`, `IMAGE_REL_ARM64_ADDR64`).
//!
//! A function with funclets ([`ryvex_ir::funclets`]) is one piece of code
//! with theirs after its own, and has an entry of `.pdata` for each
//! ([`unwind_in_parts`]).
//!
//! The definitions that every module that needs them has
//! ([`Linkage::Once`]) are COMDAT sections of one symbol, of which a linker
//! keeps any (`.text$f`, `.rdata$t`); the unwinding information of such a
//! function is in sections of its own that follow it (associative ones).
//! PE/COFF has no weak symbols, but symbols with a default (weak externals):
//! a definition that another module may replace ([`Linkage::Weak`]) is one
//! whose default is the definition of the object, `.weak.f.default.X` with
//! `X` a name of the object, as clang names it; a symbol that may be absent
//! is one whose default is the address 0. Of two modules that both have such
//! a definition of a name, the linkers of MinGW (`lld-link /lldmingw`) and
//! that of RYVEX take the first; `link.exe` refuses the second.
//!
//! A COFF relocation has no addend of its own: the addend is in the bytes
//! the relocation is applied to. `IMAGE_REL_AMD64_REL32` counts from the end
//! of its 4 bytes, so the usual addend of -4 becomes 0 there.
//!
//! The thread-local variables ([`crate::tls`]) are in the section `.tls$`,
//! which linkers put between the marks the C library keeps in `.tls` and
//! `.tls$ZZZ`; their zeros are written out. The code names them by their
//! offsets in the section of the image (`IMAGE_REL_AMD64_SECREL`,
//! `IMAGE_REL_ARM64_SECREL_HIGH12A` and `LOW12A`).
//!
//! 64-bit x86 symbols carry no prefix on Windows: the names of the IR are
//! written as they are.

use crate::tls::{self, Reloc as TlsReloc};
use crate::{Arch, Emit, Error, Object, RelocKind, Result};
use ryvex_ir::Linkage;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x20;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x40;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x80;
/// A section of which the linker keeps one among those of the same symbol.
pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x1000;
pub const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const IMAGE_REL_AMD64_ADDR64: u16 = 1;
/// 4 bytes: the address relative to the start of the image.
pub const IMAGE_REL_AMD64_ADDR32NB: u16 = 3;
pub const IMAGE_REL_AMD64_REL32: u16 = 4;
/// 4 bytes: the offset of the address in its section of the image.
pub const IMAGE_REL_AMD64_SECREL: u16 = 11;
/// 4 bytes: the address.
pub const IMAGE_REL_ARM64_ADDR32: u16 = 1;
/// 4 bytes: the address relative to the start of the image.
pub const IMAGE_REL_ARM64_ADDR32NB: u16 = 2;
/// `b` and `bl`: 26 bits of words, relative.
pub const IMAGE_REL_ARM64_BRANCH26: u16 = 3;
/// `adrp`: the page of the address, relative to the page of the instruction.
pub const IMAGE_REL_ARM64_PAGEBASE_REL21: u16 = 4;
/// `adr`: 21 bits, relative.
pub const IMAGE_REL_ARM64_REL21: u16 = 5;
/// `add` after `adrp`: the low 12 bits of the address.
pub const IMAGE_REL_ARM64_PAGEOFFSET_12A: u16 = 6;
/// A load or a store after `adrp`: the low 12 bits, scaled by its size.
pub const IMAGE_REL_ARM64_PAGEOFFSET_12L: u16 = 7;
/// 4 bytes: the offset of the address in its section (debug information,
/// thread-local variables).
pub const IMAGE_REL_ARM64_SECREL: u16 = 8;
/// `add`: the low 12 bits of that offset, and the 12 bits above.
pub const IMAGE_REL_ARM64_SECREL_LOW12A: u16 = 9;
pub const IMAGE_REL_ARM64_SECREL_HIGH12A: u16 = 10;
pub const IMAGE_REL_ARM64_ADDR64: u16 = 14;
/// 4 bytes: the address relative to the end of the field.
pub const IMAGE_REL_ARM64_REL32: u16 = 17;

/// The section of the thread-local variables of an object.
pub const TLS_SECTION: &str = ".tls$";

const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;
/// A symbol with a default, for when no object defines it.
const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
/// The default is another name of the symbol: archives are not searched.
const IMAGE_WEAK_EXTERN_SEARCH_ALIAS: u32 = 3;
/// The section of a symbol that is a number, not an address.
const IMAGE_SYM_ABSOLUTE: u16 = 0xffff;
/// The linker keeps any of the COMDAT sections of a symbol, or the section
/// follows another one.
const IMAGE_COMDAT_SELECT_ANY: u8 = 2;
const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
const IMAGE_COMDAT_SELECT_LARGEST: u8 = 6;
const IMAGE_SCN_LNK_INFO: u32 = 0x200;
const IMAGE_SCN_LNK_REMOVE: u32 = 0x800;
/// The type of a symbol that is a function.
const IMAGE_SYM_DTYPE_FUNCTION: u16 = 0x20;

/// What starts the name of a read-only data object that is not data of the
/// program but the unwinding information (`UNWIND_INFO`) of a function of
/// the object: `.xdata$main` for `main`. Linkers for Windows name sections
/// this way: what follows the `$` only orders the pieces of `.xdata`.
pub const UNWIND_PREFIX: &str = ".xdata$";

/// What starts the name of such an object when the function is made of
/// several parts, each with its information: the function and its funclets
/// ([`ryvex_ir::funclets`]), one after the other in its code. The name has
/// how many there are before the `$` (`.xdata*3$f`), and for each one the
/// object ends with three words of 32 bits: where it starts and ends in the
/// code of the function, and where its information is in the object, which
/// has the tables they share too. The object may name itself in its
/// relocations.
const PARTS_PREFIX: &str = ".xdata*";

/// The data object of a function in `parts`, from its bytes without them.
pub fn unwind_in_parts(
    function: &str,
    mut bytes: Vec<u8>,
    relocs: Vec<ryvex_ir::Reloc>,
    parts: &[[u32; 3]],
) -> ryvex_ir::Data {
    bytes.extend(parts.iter().flatten().flat_map(|x| x.to_le_bytes()));
    ryvex_ir::Data {
        name: parts_name(function, parts.len()),
        linkage: Linkage::Local,
        writable: false,
        align: 4,
        bytes,
        zeros: 0,
        section: None,
        relocs,
    }
}

/// The name of the unwinding information of a function in `n` parts.
pub fn parts_name(function: &str, n: usize) -> String {
    format!("{PARTS_PREFIX}{n}${function}")
}

/// What a data object says of how a function of `length` bytes is unwound:
/// its bytes that go in `.xdata`, and the parts of the function, each with
/// where it starts, where it ends and where its information is in them.
pub fn unwind_parts(d: &ryvex_ir::Data, length: u32) -> Result<(&[u8], Vec<[u32; 3]>)> {
    let Some(rest) = d.name.strip_prefix(PARTS_PREFIX) else { return Ok((&d.bytes, vec![[0, length, 0]])) };
    let n = rest.split_once('$').and_then(|(n, _)| n.parse::<usize>().ok());
    let at = n.and_then(|n| n.checked_mul(12)).and_then(|n| d.bytes.len().checked_sub(n));
    let bad = || Error(format!("@{}: not the unwinding information of a function in parts", d.name));
    let (bytes, words) = d.bytes.split_at(at.ok_or_else(bad)?);
    let word = |w: &[u8]| u32::from_le_bytes(w.try_into().expect("4 bytes"));
    let parts: Vec<[u32; 3]> = words.chunks(12).map(|p| [word(&p[..4]), word(&p[4..8]), word(&p[8..])]).collect();
    if parts.iter().any(|p| p[0] >= p[1] || p[1] > length || p[2] as usize >= bytes.len()) {
        return Err(bad());
    }
    Ok((bytes, parts))
}

/// What starts the name of a read-only data object of 4 bytes that is the
/// packed unwinding information of an AArch64 function: the second word of
/// its entry in `.pdata`, whose two low bits are not 0.
pub const PACKED_PREFIX: &str = ".pdata$";

/// What starts the name of a data object whose section follows that of
/// another definition ([`following`]).
const FOLLOWING_PREFIX: &str = ".follows$";

/// The name of the `n`th data object of a module that is in the program only
/// with the definition `symbol` of this module: the address of the
/// initializer of an inline variable, which must run once though every
/// module that names the variable has one. Its section is an associative
/// COMDAT section of that of the definition.
pub fn following(symbol: &str, n: usize) -> String {
    format!("{FOLLOWING_PREFIX}{n}${symbol}")
}

/// The definition a data object follows.
pub fn followed(d: &ryvex_ir::Data) -> Option<&str> {
    d.name.strip_prefix(FOLLOWING_PREFIX)?.split_once('$').map(|(_, symbol)| symbol)
}

/// The function a data object is the unwinding information of.
pub fn unwind_of(d: &ryvex_ir::Data) -> Option<&str> {
    d.name
        .strip_prefix(UNWIND_PREFIX)
        .or_else(|| d.name.strip_prefix(PARTS_PREFIX)?.split_once('$').map(|(_, function)| function))
}

/// The function a data object is the packed unwinding information of, and
/// that information.
pub fn packed_of(d: &ryvex_ir::Data) -> Option<(&str, u32)> {
    let function = d.name.strip_prefix(PACKED_PREFIX)?;
    let word = <[u8; 4]>::try_from(d.bytes.as_slice()).ok().map(u32::from_le_bytes)?;
    Some((function, word))
}

/// Whether a data object is no data of the program but the unwinding
/// information of a function.
pub fn is_unwind(d: &ryvex_ir::Data) -> bool {
    [UNWIND_PREFIX, PARTS_PREFIX, PACKED_PREFIX].iter().any(|p| d.name.starts_with(p))
}

/// The priority of a constructor or a destructor that says none: it runs
/// after those that say one.
pub const DEFAULT_PRIORITY: u16 = 65535;

/// The section of the address of a constructor (`fini` false) or a
/// destructor of a priority, named as clang names it for Windows: the
/// linker sorts the pieces of `.CRT` by what follows the `$`, and the C
/// library calls the functions whose addresses are between `.CRT$XCA` and
/// `.CRT$XCZ` before `main`, those between `.CRT$XTA` and `.CRT$XTZ` after
/// the functions `atexit` was given. The default priority is `.CRT$XCU`
/// (`.CRT$XTX`); the others sort before it, the lowest first: `A` and the
/// priority on five digits below 200, `C` up to 400 (200 alone, the
/// `init_seg(compiler)` of Microsoft, has no digits), `L` for 400 (its
/// `init_seg(lib)`), `T` with the digits above. The same order holds for
/// destructors, which run in that order too.
pub fn structor_section(fini: bool, priority: u16) -> String {
    let group = if fini { ".CRT$XT" } else { ".CRT$XC" };
    if priority == DEFAULT_PRIORITY {
        return format!("{group}{}", if fini { 'X' } else { 'U' });
    }
    let letter = match priority {
        0..200 => 'A',
        200..400 => 'C',
        400 => 'L',
        _ => 'T',
    };
    if priority == 200 || priority == 400 {
        format!("{group}{letter}")
    } else {
        format!("{group}{letter}{priority:05}")
    }
}

/// Whether a section holds the addresses of constructors or destructors
/// for the C library of Windows ([`structor_section`]).
pub fn is_structor_section(section: &str) -> bool {
    section.starts_with(".CRT$XC") || section.starts_with(".CRT$XT")
}

/// The largest alignment a section can ask for.
const MAX_ALIGN: u32 = 8192;

pub fn machine(arch: Arch) -> Result<u16> {
    match arch {
        Arch::X86_64 => Ok(IMAGE_FILE_MACHINE_AMD64),
        Arch::Aarch64 => Ok(IMAGE_FILE_MACHINE_ARM64),
        Arch::Riscv64
        | Arch::Wasm32
        | Arch::Loongarch64
        | Arch::Ppc64le
        | Arch::Mips64el
        | Arch::S390x
        | Arch::Mips64
        | Arch::Ppc64
        | Arch::Sparc64
        | Arch::I686
        | Arch::Riscv32
        | Arch::Armv7 => Err(Error(format!("no PE/COFF objects for {}", arch.name()))),
    }
}

/// `IMAGE_SCN_ALIGN_nBYTES`: the alignment of a section, in its flags.
fn align_flag(align: u32) -> u32 {
    (align.trailing_zeros() + 1) << 20
}

struct Reloc {
    offset: u32,
    symbol: u32,
    kind: u16,
}

struct Section<'a> {
    name: Cow<'a, str>,
    flags: u32,
    align: u32,
    data: Vec<u8>,
    /// The size of a section of zeros the file does not hold (`.bss`).
    zeros: u64,
    relocs: Vec<Reloc>,
    /// Of a COMDAT section, how the linker chooses it, and the section it
    /// follows (from 0) when it follows one.
    comdat: Option<(u8, usize)>,
}

impl<'a> Section<'a> {
    fn new(name: impl Into<Cow<'a, str>>, flags: u32) -> Section<'a> {
        Section { name: name.into(), flags, align: 1, data: vec![], zeros: 0, relocs: vec![], comdat: None }
    }

    /// A COMDAT section.
    fn comdat(name: String, flags: u32, selection: u8, follows: usize) -> Section<'a> {
        Section { comdat: Some((selection, follows)), ..Section::new(name, flags | IMAGE_SCN_LNK_COMDAT) }
    }

    fn size(&self) -> u64 {
        self.data.len() as u64 + self.zeros
    }

    /// Makes room for zeros the file does not hold; gives where they start.
    fn reserve(&mut self, align: u32, zeros: u64) -> Result<u32> {
        let align = align.max(1);
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(Error(format!("an alignment of {align} bytes does not fit a PE/COFF section")));
        }
        self.align = self.align.max(align);
        let at = self.zeros.next_multiple_of(align as u64);
        self.zeros = at + zeros;
        u32::try_from(at).map_err(|_| Error("a section of more than 4 GiB does not fit a PE/COFF object".into()))
    }

    /// Makes room for an object of an alignment; gives where it starts.
    fn place(&mut self, align: u32, pad: u8) -> Result<u32> {
        let align = align.max(1);
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(Error(format!("an alignment of {align} bytes does not fit a PE/COFF section")));
        }
        self.align = self.align.max(align);
        self.data.resize(self.data.len().next_multiple_of(align as usize), pad);
        Ok(self.data.len() as u32)
    }
}

/// Symbols, and the string table that follows the symbol table.
struct Symbols {
    records: Vec<u8>,
    /// The number of the next symbol.
    count: u32,
    /// The string table, with the 4 bytes of its length first.
    strings: Vec<u8>,
    index: HashMap<String, u32>,
}

impl Symbols {
    /// A table whose first symbol has the number `first`.
    fn new(first: u32) -> Symbols {
        Symbols { records: vec![], count: first, strings: vec![0; 4], index: HashMap::new() }
    }

    fn name(&mut self, name: &str) -> [u8; 8] {
        let mut field = [0u8; 8];
        if name.len() <= 8 {
            field[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let at = self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            field[4..].copy_from_slice(&at.to_le_bytes());
        }
        field
    }

    /// Adds a symbol; `section` is 0 for a symbol of another object.
    fn add(&mut self, name: &str, value: u32, section: u16, kind: u16, class: u8) -> u32 {
        let field = self.name(name);
        self.records.extend_from_slice(&field);
        self.records.u32(value);
        self.records.u16(section);
        self.records.u16(kind);
        self.records.u8(class);
        self.records.u8(0);
        self.count += 1;
        self.count - 1
    }

    /// Adds a symbol whose default is the symbol `default`.
    fn add_weak(&mut self, name: &str, kind: u16, default: u32) -> u32 {
        let n = self.add(name, 0, 0, kind, IMAGE_SYM_CLASS_WEAK_EXTERNAL);
        *self.records.last_mut().expect("a record") = 1;
        self.records.u32(default);
        self.records.u32(IMAGE_WEAK_EXTERN_SEARCH_ALIAS);
        self.records.extend_from_slice(&[0; 10]);
        self.count += 1;
        n
    }

    /// The symbol of a section, whose name is already a field, with the
    /// record that describes it.
    fn section(&mut self, field: [u8; 8], number: u16, s: &Section) {
        self.records.extend_from_slice(&field);
        self.records.u32(0);
        self.records.u16(number);
        self.records.u16(0);
        self.records.u8(IMAGE_SYM_CLASS_STATIC);
        self.records.u8(1);
        self.records.u32(s.size() as u32);
        self.records.u16(s.relocs.len().min(0xffff) as u16);
        self.records.u16(0);
        self.records.u32(0); // no checksum: no linker asks for it
        let (selection, follows) = s.comdat.unwrap_or((0, 0));
        self.records.u16(if selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE { follows as u16 + 1 } else { number });
        self.records.u8(selection);
        self.records.extend_from_slice(&[0; 3]);
        self.count += 2;
    }
}

/// The COFF relocation of a kind, and the addend to write in the field.
fn reloc_kind(arch: Arch, kind: RelocKind, addend: i64) -> Result<(u16, i64)> {
    Ok(match (arch, kind) {
        (Arch::X86_64, RelocKind::Abs64) => (IMAGE_REL_AMD64_ADDR64, addend),
        (Arch::X86_64, RelocKind::PcRel32 | RelocKind::Call32) => (IMAGE_REL_AMD64_REL32, addend + 4),
        (Arch::X86_64, RelocKind::ImageRel32) => (IMAGE_REL_AMD64_ADDR32NB, addend),
        (Arch::Aarch64, RelocKind::ImageRel32) => (IMAGE_REL_ARM64_ADDR32NB, addend),
        (Arch::Aarch64, RelocKind::Abs64) => (IMAGE_REL_ARM64_ADDR64, addend),
        (Arch::Aarch64, RelocKind::PcRel32) => (IMAGE_REL_ARM64_REL32, addend + 4),
        (Arch::Aarch64, RelocKind::A64Call26) => (IMAGE_REL_ARM64_BRANCH26, addend),
        (Arch::Aarch64, RelocKind::A64AdrPage21) => (IMAGE_REL_ARM64_PAGEBASE_REL21, addend),
        (Arch::Aarch64, RelocKind::A64AddLo12) => (IMAGE_REL_ARM64_PAGEOFFSET_12A, addend),
        (Arch::X86_64, RelocKind::Tls(TlsReloc::WinSecRel)) => (IMAGE_REL_AMD64_SECREL, addend),
        (Arch::Aarch64, RelocKind::Tls(TlsReloc::WinSecRelHi12)) => (IMAGE_REL_ARM64_SECREL_HIGH12A, addend),
        (Arch::Aarch64, RelocKind::Tls(TlsReloc::WinSecRelLo12)) => (IMAGE_REL_ARM64_SECREL_LOW12A, addend),
        (a, k) => return Err(Error(format!("no {k:?} relocation in the PE/COFF objects of {}", a.name()))),
    })
}

/// Writes an addend where its relocation applies.
fn write_addend(kind: RelocKind, buf: &mut [u8], at: usize, addend: i64) -> Result<()> {
    let range = |ok: bool| {
        if ok { Ok(()) } else { Err(Error(format!("the addend {addend} does not fit a {kind:?} relocation"))) }
    };
    let word = |buf: &mut [u8], f: &dyn Fn(u32) -> u32| {
        let w = u32::from_le_bytes(buf[at..at + 4].try_into().expect("4 bytes"));
        buf[at..at + 4].copy_from_slice(&f(w).to_le_bytes());
    };
    match kind {
        RelocKind::Abs64 => buf[at..at + 8].copy_from_slice(&addend.to_le_bytes()),
        RelocKind::PcRel32 | RelocKind::Call32 | RelocKind::ImageRel32 => {
            range(i32::try_from(addend).is_ok())?;
            buf[at..at + 4].copy_from_slice(&(addend as i32).to_le_bytes())
        }
        // The addend of a branch is in instructions, as its displacement is.
        RelocKind::A64Call26 => {
            range(addend % 4 == 0 && (-(1 << 27)..(1 << 27)).contains(&addend))?;
            word(buf, &|w| (w & 0xfc00_0000) | ((addend >> 2) as u32 & 0x03ff_ffff))
        }
        // `adrp` holds the addend in bytes, the `add` after it too.
        RelocKind::A64AdrPage21 => {
            range((-(1 << 20)..(1 << 20)).contains(&addend))?;
            let a = addend as u32;
            word(buf, &|w| (w & 0x9f00_001f) | ((a & 3) << 29) | (((a >> 2) & 0x7ffff) << 5))
        }
        RelocKind::A64AddLo12 => {
            range((0..4096).contains(&addend))?;
            word(buf, &|w| (w & 0xffc0_03ff) | ((addend as u32) << 10))
        }
        // The functions that reach thread-local variables name them alone.
        RelocKind::Tls(_) => range(addend == 0)?,
        _ => range(false)?,
    }
    Ok(())
}

/// The unwinding information of a function: a table in `.xdata`, or packed
/// in its entry of `.pdata` (AArch64).
enum Info<'a> {
    Table(&'a ryvex_ir::Data),
    Packed(u32),
}

/// Writes a relocatable object.
pub fn write_object(obj: &Object) -> Result<Vec<u8>> {
    obj.no_ifuncs("the objects of Windows")?;
    let arch = obj.arch;
    let machine = machine(arch)?;
    let read = IMAGE_SCN_MEM_READ;
    // The thread-local variables, with the names of their sections where
    // these are COMDAT ones: GNU ld looks for the symbol there.
    let thread = obj.data.iter().filter(|d| tls::is_variable(d));
    let thread: HashMap<&str, String> =
        thread.map(|d| (d.name.as_str(), format!("{TLS_SECTION}${}", d.name))).collect();
    let mut sections = vec![
        Section::new(".text", IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | read),
        Section::new(".data", IMAGE_SCN_CNT_INITIALIZED_DATA | read | IMAGE_SCN_MEM_WRITE),
        Section::new(".rdata", IMAGE_SCN_CNT_INITIALIZED_DATA | read),
    ];
    const TEXT: usize = 0;
    const XDATA: usize = 3;
    const PDATA: usize = 4;
    const DATA: usize = 1;
    const RDATA: usize = 2;
    let data: Vec<&ryvex_ir::Data> = obj.data.iter().filter(|d| !is_unwind(d)).collect();
    // The information of each function, in `.xdata` or packed.
    let mut unwind: Vec<(&str, Info)> = vec![];
    for d in obj.data.iter().filter(|d| is_unwind(d)) {
        match (unwind_of(d), packed_of(d)) {
            (Some(function), _) => unwind.push((function, Info::Table(d))),
            (_, Some((function, word))) if arch == Arch::Aarch64 && word & 3 != 0 => {
                unwind.push((function, Info::Packed(word)))
            }
            _ => return Err(Error(format!("@{}: not unwinding information of {}", d.name, arch.name()))),
        }
    }
    if !unwind.is_empty() {
        if !matches!(arch, Arch::X86_64 | Arch::Aarch64) {
            return Err(Error(format!("no unwinding information in the PE/COFF objects of {}", arch.name())));
        }
        sections.push(Section::new(".xdata", IMAGE_SCN_CNT_INITIALIZED_DATA | read));
        sections.push(Section::new(".pdata", IMAGE_SCN_CNT_INITIALIZED_DATA | read));
    }
    // The definitions with a COMDAT section of their own.
    let groups = crate::elf::groups_of(obj, &|_| false);
    let mut groups: HashSet<&str> = groups.iter().map(String::as_str).collect();
    // The data that only an alias names, a definition every module has: the
    // table of the virtual functions of a class, whose name comes after the
    // address of its RTTI. The alias leads the COMDAT section, of which the
    // linker takes the largest: a module without RTTI has the table alone.
    let mut led: HashMap<&str, &str> = HashMap::new();
    for a in obj.symbols.aliases.iter().filter(|a| a.linkage == Linkage::Once) {
        if data.iter().any(|d| d.name == a.target && d.linkage.is_local()) {
            led.entry(&a.target).or_insert(&a.name);
            groups.insert(&a.name);
        }
    }
    let named: HashMap<&str, &str> = obj.symbols.sections.iter().map(|(f, s)| (f.as_str(), s.as_str())).collect();
    // Code: the functions one after the other, `int3` between them on x86-64.
    let pad = if arch == Arch::X86_64 { 0xcc } else { 0 };
    let mut func_at = vec![];
    let mut func_section = vec![];
    for f in &obj.functions {
        let flags = sections[TEXT].flags;
        let own = named.get(f.name.as_str()).copied().filter(|&s| s != ".text");
        let k = if groups.contains(f.name.as_str()) {
            let name = own.map_or_else(|| format!(".text${}", f.name), str::to_string);
            sections.push(Section::comdat(name, flags, IMAGE_COMDAT_SELECT_ANY, 0));
            sections.len() - 1
        } else if let Some(name) = own {
            let same = |s: &Section| s.name == name && s.comdat.is_none();
            if name.is_empty() || sections.iter().any(|s| same(s) && s.flags & IMAGE_SCN_CNT_CODE == 0) {
                return Err(Error(format!("@{}: \"{name}\" is not a section of code", f.name)));
            }
            sections.iter().position(same).unwrap_or_else(|| {
                sections.push(Section::new(name, flags));
                sections.len() - 1
            })
        } else {
            TEXT
        };
        func_at.push(sections[k].place(f.align, pad)?);
        sections[k].data.extend_from_slice(&f.code);
        func_section.push(k);
    }
    // Data: `.data` or `.rdata`; `.bss` for the writable objects made of
    // zeros only; the section an object names. The zeros after the bytes of
    // another object are written out.
    let mut data_at = vec![];
    let mut data_section = vec![];
    for d in &data {
        let write = if d.writable { IMAGE_SCN_MEM_WRITE } else { 0 };
        let leader = led.get(d.name.as_str()).copied();
        let comdat = groups.contains(d.name.as_str()) || leader.is_some();
        let selection = if leader.is_some() { IMAGE_COMDAT_SELECT_LARGEST } else { IMAGE_COMDAT_SELECT_ANY };
        // That of a definition before it, as the initializers of variables
        // are after the variables.
        let follows: Option<usize> = followed(d).and_then(|s| {
            let of_data = data.iter().position(|d| d.name == s).and_then(|i| data_section.get(i).copied());
            let of_code = || obj.functions.iter().position(|f| f.name == s).map(|i| func_section[i]);
            of_data.or_else(of_code)
        });
        let follows = follows.filter(|&k| sections[k].comdat.is_some());
        if comdat && d.section.is_none() && d.writable && d.bytes.is_empty() && d.zeros > 0 {
            let flags = IMAGE_SCN_CNT_UNINITIALIZED_DATA | read | write;
            let mut s = Section::comdat(format!(".bss${}", d.name), flags, IMAGE_COMDAT_SELECT_ANY, 0);
            data_at.push(s.reserve(d.align, d.zeros)?);
            data_section.push(sections.len());
            sections.push(s);
            continue;
        }
        let named = match thread.get(d.name.as_str()) {
            Some(own) if comdat => Some(own.as_str()),
            Some(_) => Some(TLS_SECTION),
            None => d.section.as_deref(),
        };
        let section = match named {
            Some(name) if follows.is_some() => {
                let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | read | write;
                let k = follows.expect("checked");
                sections.push(Section::comdat(name.into(), flags, IMAGE_COMDAT_SELECT_ASSOCIATIVE, k));
                sections.len() - 1
            }
            Some(name) => {
                // What tells the types a `throw` of Microsoft gives is in
                // `.xdata`, with the unwinding information.
                let not_data = [".text", ".bss", ".pdata"].contains(&name) || (name == ".xdata" && d.writable);
                if name.is_empty() || not_data {
                    return Err(Error(format!(
                        "@{}: \"{name}\" is not a section a data object of a PE/COFF object can name",
                        d.name
                    )));
                }
                let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | read;
                let same = |s: &Section| s.name == name && s.comdat.is_none();
                let k = sections.iter().position(same).filter(|_| !comdat).unwrap_or_else(|| {
                    sections.push(if comdat {
                        Section::comdat(name.into(), flags, selection, 0)
                    } else {
                        Section::new(name, flags)
                    });
                    sections.len() - 1
                });
                if k > RDATA {
                    sections[k].flags |= write;
                }
                k
            }
            None if d.writable && d.bytes.is_empty() && d.zeros > 0 => {
                let k = sections.iter().position(|s| s.name == ".bss").unwrap_or_else(|| {
                    let flags = IMAGE_SCN_CNT_UNINITIALIZED_DATA | read | IMAGE_SCN_MEM_WRITE;
                    sections.push(Section::new(".bss", flags));
                    sections.len() - 1
                });
                data_at.push(sections[k].reserve(d.align, d.zeros)?);
                data_section.push(k);
                continue;
            }
            None if comdat => {
                let of = leader.unwrap_or(&d.name);
                let name = format!("{}${of}", if d.writable { ".data" } else { ".rdata" });
                let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | read | write;
                sections.push(Section::comdat(name, flags, selection, 0));
                sections.len() - 1
            }
            None if d.writable => DATA,
            None => RDATA,
        };
        let s = &mut sections[section];
        data_at.push(s.place(d.align, 0)?);
        data_section.push(section);
        s.data.extend_from_slice(&d.bytes);
        let zeros =
            usize::try_from(d.zeros).ok().filter(|z| s.data.len().checked_add(*z).is_some_and(|n| n <= 1 << 31));
        let Some(zeros) = zeros else {
            return Err(Error(format!(
                "@{}: {} zero bytes after its {} bytes do not fit in an object file",
                d.name,
                d.zeros,
                d.bytes.len()
            )));
        };
        s.data.resize(s.data.len() + zeros, 0);
    }
    // The sections of the unwinding information of the functions of COMDAT
    // sections, which follow them: (`.xdata`, `.pdata`) by function.
    let mut follow: HashMap<&str, (usize, usize)> = HashMap::new();
    for (function, info) in &unwind {
        let Some(i) = obj.functions.iter().position(|f| f.name == *function) else { continue };
        if sections[func_section[i]].comdat.is_none() {
            continue;
        }
        let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | read;
        let (selection, follows) = (IMAGE_COMDAT_SELECT_ASSOCIATIVE, func_section[i]);
        if matches!(info, Info::Table(_)) {
            sections.push(Section::comdat(format!(".xdata${function}"), flags, selection, follows));
        }
        sections.push(Section::comdat(format!(".pdata${function}"), flags, selection, follows));
        // Of a packed information, the first is not read.
        follow.insert(function, (sections.len() - 2, sections.len() - 1));
    }
    // The definitions of COMDAT sections that the linker must keep though
    // nothing names them (`llvm.used`), which lld-link and the linker of
    // Microsoft drop with what follows them. Those for MinGW drop none, and
    // GNU ld does not read this option: only the names of Microsoft are told.
    let kept = obj.symbols.used.iter().filter(|u| u.retain && u.symbol.starts_with('?'));
    let kept: String =
        kept.filter(|u| groups.contains(u.symbol.as_str())).map(|u| format!(" /INCLUDE:\"{}\"", u.symbol)).collect();
    if !kept.is_empty() {
        let mut s = Section::new(".drectve", IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE);
        s.data = kept.into_bytes();
        sections.push(s);
    }
    if sections.len() >= 0xff00 {
        return Err(Error("a PE/COFF object of more than 65279 sections".into()));
    }
    // The relocations name symbols by their number: the sections take two
    // records each, then come the symbols of the object, then the others.
    let section_symbol = |section: usize| 2 * section as u32;
    let mut body = Symbols::new(2 * sections.len() as u32);
    let mut defined = vec![];
    for (i, f) in obj.functions.iter().enumerate() {
        defined.push((f.name.as_str(), func_at[i], func_section[i], IMAGE_SYM_DTYPE_FUNCTION, f.linkage));
    }
    for (i, d) in data.iter().enumerate() {
        defined.push((d.name.as_str(), data_at[i], data_section[i], 0, d.linkage));
    }
    for a in &obj.symbols.aliases {
        let target = defined.iter().find(|d| d.0 == a.target).copied();
        let Some((_, at, section, kind, _)) = target else {
            return Err(Error(format!("@{}: an alias of @{}, which the object does not define", a.name, a.target)));
        };
        let at = u32::try_from(at as u64 + a.offset).map_err(|_| Error(format!("@{}: past 4 GiB", a.name)))?;
        defined.push((&a.name, at, section, kind, a.linkage));
    }
    // The name that leads a section comes before the data in it: the first
    // symbol of a COMDAT section is the one the linker chooses by.
    defined.sort_by_key(|d| led.get_key_value(d.0).is_some());
    // What ends the names of the defaults of the symbols that have one: a
    // name that no other object of the program defines.
    let own = defined.iter().find(|d| d.4 == Linkage::Export).or(defined.first()).map_or("", |d| d.0).to_string();
    // The definitions of the object that others may replace: the unwinding
    // information names those here.
    let mut here: HashMap<&str, u32> = HashMap::new();
    for (name, value, section, kind, linkage) in defined {
        let class = if linkage.is_local() { IMAGE_SYM_CLASS_STATIC } else { IMAGE_SYM_CLASS_EXTERNAL };
        let n = if linkage.is_weak() && !groups.contains(name) {
            let default = format!(".weak.{name}.default.{own}");
            let default = body.add(&default, value, section as u16 + 1, kind, class);
            here.insert(name, default);
            body.add_weak(name, kind, default)
        } else {
            body.add(name, value, section as u16 + 1, kind, class)
        };
        if body.index.insert(name.to_string(), n).is_some() {
            return Err(Error(format!("{name} is defined twice")));
        }
    }
    let code_relocs = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str());
    // The unwinding information names its handler and the types it catches.
    let data_relocs = obj.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str());
    let asked = obj.symbols.used.iter().map(|u| u.symbol.as_str());
    let named = code_relocs.chain(data_relocs).chain(asked);
    // The information of a function in parts names itself.
    let itself: HashSet<&str> = obj.data.iter().filter(|d| is_unwind(d)).map(|d| d.name.as_str()).collect();
    let mut undefined: Vec<&str> = named.filter(|s| !body.index.contains_key(*s) && !itself.contains(s)).collect();
    undefined.sort();
    undefined.dedup();
    for name in undefined {
        let n = if obj.may_be_absent(name) {
            let default = format!(".weak.{name}.default.{own}");
            let default = body.add(&default, 0, IMAGE_SYM_ABSOLUTE, 0, IMAGE_SYM_CLASS_EXTERNAL);
            body.add_weak(name, 0, default)
        } else {
            body.add(name, 0, 0, 0, IMAGE_SYM_CLASS_EXTERNAL)
        };
        body.index.insert(name.to_string(), n);
    }
    // The relocations, and their addends in the sections.
    let relocate =
        |sections: &mut [Section], section: usize, at: u32, kind: RelocKind, symbol: &str, addend: i64| -> Result<()> {
            let (coff_kind, addend) = reloc_kind(arch, kind, addend)?;
            let symbol = *body.index.get(symbol).ok_or_else(|| Error(format!("no symbol {symbol}")))?;
            let s = &mut sections[section];
            write_addend(kind, &mut s.data, at as usize, addend)?;
            s.relocs.push(Reloc { offset: at, symbol, kind: coff_kind });
            Ok(())
        };
    for (i, f) in obj.functions.iter().enumerate() {
        for r in &f.relocs {
            relocate(&mut sections, func_section[i], func_at[i] + r.offset, r.kind, &r.symbol, r.addend)?;
        }
    }
    for (i, d) in data.iter().enumerate() {
        for r in &d.relocs {
            let kind = crate::elf::data_reloc_kind(r.form);
            relocate(&mut sections, data_section[i], data_at[i] + r.offset, kind, &r.symbol, r.addend)?;
        }
    }
    // Unwinding: the information in `.xdata`; in `.pdata`, for each function,
    // its start, on x86-64 its end (the start plus its length), and its
    // information (the section plus where it is in it), relative to the
    // image; or on AArch64 the packed information itself.
    for (function, info) in unwind {
        let f = obj.functions.iter().find(|f| f.name == function);
        let f = f.ok_or_else(|| Error(format!("unwinding information for {function}, which is not a function")))?;
        let length = u32::try_from(f.code.len()).map_err(|_| Error(format!("{function} is larger than 4 GiB")))?;
        let (xdata, pdata) = follow.get(function).copied().unwrap_or((XDATA, PDATA));
        let symbol = here.get(function).copied().unwrap_or_else(|| body.index[function]);
        let mut entries: Vec<Vec<(u32, u32)>> = vec![];
        match info {
            Info::Table(d) => {
                let info_at = sections[xdata].place(4, 0)?;
                let (bytes, parts) = unwind_parts(d, length)?;
                sections[xdata].data.extend_from_slice(bytes);
                for r in &d.relocs {
                    let kind = crate::elf::data_reloc_kind(r.form);
                    let at = info_at + r.offset;
                    // Of itself, and of the function as this object has it.
                    let own = if r.symbol == d.name {
                        Some((section_symbol(xdata), r.addend + info_at as i64))
                    } else if r.symbol == function {
                        Some((symbol, r.addend))
                    } else {
                        None
                    };
                    let Some((symbol, addend)) = own else {
                        relocate(&mut sections, xdata, at, kind, &r.symbol, r.addend)?;
                        continue;
                    };
                    let (coff_kind, addend) = reloc_kind(arch, kind, addend)?;
                    let s = &mut sections[xdata];
                    write_addend(kind, &mut s.data, at as usize, addend)?;
                    s.relocs.push(Reloc { offset: at, symbol, kind: coff_kind });
                }
                for [start, end, at] in parts {
                    let mut fields = vec![(start, symbol)];
                    if arch == Arch::X86_64 {
                        fields.push((end, symbol));
                    }
                    fields.push((info_at + at, section_symbol(xdata)));
                    entries.push(fields);
                }
            }
            Info::Packed(word) => entries.push(vec![(0, symbol), (word, u32::MAX)]),
        }
        let kind = if arch == Arch::X86_64 { IMAGE_REL_AMD64_ADDR32NB } else { IMAGE_REL_ARM64_ADDR32NB };
        for fields in entries {
            let entry = sections[pdata].place(4, 0)?;
            for (i, (value, symbol)) in fields.into_iter().enumerate() {
                let offset = entry + 4 * i as u32;
                sections[pdata].data.u32(value);
                if symbol != u32::MAX {
                    sections[pdata].relocs.push(Reloc { offset, symbol, kind });
                }
            }
        }
    }
    if sections.iter().any(|s| s.size() > u32::MAX as u64) {
        return Err(Error("a section of more than 4 GiB does not fit a PE/COFF object".into()));
    }
    // The symbols of the sections, now that their relocations are counted.
    // The string table is the one of the other symbols: the names that do
    // not fit the 8 bytes of a record go there.
    let fields: Vec<[u8; 8]> = sections.iter().map(|s| body.name(&s.name)).collect();
    let mut symbols = Symbols::new(0);
    for (i, s) in sections.iter().enumerate() {
        symbols.section(fields[i], i as u16 + 1, s);
    }
    symbols.records.extend_from_slice(&body.records);
    symbols.count = body.count;
    symbols.strings = body.strings;
    let length = symbols.strings.len() as u32;
    symbols.strings[..4].copy_from_slice(&length.to_le_bytes());

    // The file: header, section headers, then for each section its bytes
    // and its relocations, then the symbols and their names.
    let mut out = vec![];
    let headers = 20 + 40 * sections.len();
    let mut at = headers;
    let mut places = vec![];
    for s in &sections {
        let data = if s.data.is_empty() { 0 } else { at };
        at += s.data.len();
        // Past 65535 relocations, their number is in one more record.
        let records = s.relocs.len() + usize::from(s.relocs.len() >= 0xffff);
        let relocs = if records == 0 { 0 } else { at };
        at += 10 * records;
        places.push((data, relocs));
    }
    let symbols_at = at;
    out.u16(machine);
    out.u16(sections.len() as u16);
    out.u32(0); // no date: the same module gives the same file
    out.u32(symbols_at as u32);
    out.u32(symbols.count);
    out.u16(0);
    out.u16(0);
    for (i, (s, &(data, relocs))) in sections.iter().zip(&places).enumerate() {
        let mut name = [0u8; 8];
        if s.name.len() <= 8 {
            name[..s.name.len()].copy_from_slice(s.name.as_bytes());
        } else {
            // `/` and, in decimal, where the name is in the string table.
            let at = u32::from_le_bytes(fields[i][4..].try_into().expect("4 bytes"));
            let text = format!("/{at}");
            if text.len() > 8 {
                return Err(Error(format!("the name of the section {} is too far in the string table", s.name)));
            }
            name[..text.len()].copy_from_slice(text.as_bytes());
        }
        let overflow = s.relocs.len() >= 0xffff;
        out.extend_from_slice(&name);
        out.u32(0);
        out.u32(0);
        out.u32(s.size() as u32);
        out.u32(data as u32);
        out.u32(relocs as u32);
        out.u32(0);
        out.u16(s.relocs.len().min(0xffff) as u16);
        out.u16(0);
        out.u32(s.flags | align_flag(s.align) | if overflow { IMAGE_SCN_LNK_NRELOC_OVFL } else { 0 });
    }
    debug_assert_eq!(out.len(), headers);
    for s in &sections {
        out.extend_from_slice(&s.data);
        if s.relocs.len() >= 0xffff {
            out.u32(s.relocs.len() as u32 + 1);
            out.u32(0);
            out.u16(0);
        }
        for r in &s.relocs {
            out.u32(r.offset);
            out.u32(r.symbol);
            out.u16(r.kind);
        }
    }
    debug_assert_eq!(out.len(), symbols_at);
    if out.len() > u32::MAX as usize {
        return Err(Error("an object of more than 4 GiB is not a PE/COFF object".into()));
    }
    out.extend_from_slice(&symbols.records);
    out.extend_from_slice(&symbols.strings);
    Ok(out)
}

/// What the tests read back from an object.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CodeReloc, CompiledFunction, Os};
    use ryvex_ir::Data;

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    /// The symbols of an object: (name, value, section, type, class), the
    /// records that describe sections left out.
    fn symbols(b: &[u8]) -> Vec<(String, u32, u16, u16, u8)> {
        let (at, count) = (u32_at(b, 8) as usize, u32_at(b, 12) as usize);
        let strings = at + 18 * count;
        assert_eq!(strings + u32_at(b, strings) as usize, b.len(), "the string table ends the file");
        let mut out = vec![];
        let mut i = 0;
        while i < count {
            let r = &b[at + 18 * i..at + 18 * (i + 1)];
            let name = if r[..4] == [0; 4] {
                let s = &b[strings + u32_at(r, 4) as usize..];
                String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).into_owned()
            } else {
                String::from_utf8_lossy(&r[..8]).trim_end_matches('\0').to_string()
            };
            out.push((name, u32_at(r, 8), u16_at(r, 12), u16_at(r, 14), r[16]));
            i += 1 + r[17] as usize;
        }
        out
    }

    /// The header of section `n` (from 1): (name, size, data, relocations, count, flags).
    fn section(b: &[u8], n: usize) -> (String, usize, usize, usize, usize, u32) {
        let h = &b[20 + 40 * (n - 1)..20 + 40 * n];
        let name = String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string();
        (
            name,
            u32_at(h, 16) as usize,
            u32_at(h, 20) as usize,
            u32_at(h, 24) as usize,
            u16_at(h, 32) as usize,
            u32_at(h, 36),
        )
    }

    fn sample() -> Object {
        let code = vec![0x90; 24];
        let reloc = |offset: u32, kind: RelocKind, symbol: &str, addend: i64| CodeReloc {
            offset,
            kind,
            symbol: symbol.into(),
            addend,
        };
        let relocs = vec![
            reloc(1, RelocKind::Call32, "ExitProcess", -4),
            reloc(6, RelocKind::PcRel32, "a_table_with_a_long_name", -4),
            reloc(11, RelocKind::PcRel32, "text", -2),
            reloc(16, RelocKind::Call32, "helper", -4),
        ];
        let function = |name: &str, linkage: Linkage, code: Vec<u8>, relocs: Vec<CodeReloc>| CompiledFunction {
            name: name.into(),
            linkage,
            code,
            relocs,
            align: 16,
            thumb: false,
        };
        Object {
            arch: Arch::X86_64,
            os: Os::Windows,
            functions: vec![
                function("main", Linkage::Export, code, relocs),
                function("helper", Linkage::Local, vec![0xc3], vec![]),
            ],
            data: vec![
                Data {
                    name: "text".into(),
                    linkage: Linkage::Local,
                    writable: false,
                    align: 1,
                    bytes: b"hello".to_vec(),
                    zeros: 0,
                    section: None,
                    relocs: vec![],
                },
                Data {
                    name: "a_table_with_a_long_name".into(),
                    linkage: Linkage::Export,
                    writable: true,
                    align: 8,
                    bytes: vec![0; 16],
                    zeros: 0,
                    section: None,
                    relocs: vec![
                        ryvex_ir::Reloc {
                            offset: 0,
                            symbol: "main".into(),
                            addend: 0,
                            form: ryvex_ir::RelocForm::Abs64,
                        },
                        ryvex_ir::Reloc {
                            offset: 8,
                            symbol: "text".into(),
                            addend: 3,
                            form: ryvex_ir::RelocForm::Abs64,
                        },
                    ],
                },
            ],
            symbols: Default::default(),
        }
    }

    #[test]
    fn sections_symbols_and_relocations() {
        let b = write_object(&sample()).unwrap();
        assert_eq!(u16_at(&b, 0), IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(u16_at(&b, 2), 3);
        assert_eq!((u16_at(&b, 16), u16_at(&b, 18)), (0, 0), "no optional header, no flags");
        let (name, size, data, relocs, count, flags) = section(&b, 1);
        assert_eq!((name.as_str(), size, count), (".text", 33, 4));
        // 16-byte alignment, code, executable, readable.
        assert_eq!(flags, 0x6050_0020);
        // `main`, 8 bytes of `int3` up to the alignment, `helper`.
        assert_eq!(&b[data + 23..data + 33], [0x90, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3]);
        let text: Vec<(u32, u32, u16)> = (0..count)
            .map(|i| relocs + 10 * i)
            .map(|r| (u32_at(&b, r), u32_at(&b, r + 4), u16_at(&b, r + 8)))
            .collect();
        let syms = symbols(&b);
        let names: Vec<&str> = syms.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(
            names,
            [".text", ".data", ".rdata", "main", "helper", "text", "a_table_with_a_long_name", "ExitProcess"]
        );
        // Symbol numbers count the records that describe the sections.
        let number = |name: &str| 3 + names.iter().position(|n| *n == name).unwrap() as u32;
        assert_eq!(
            text,
            [
                (1, number("ExitProcess"), IMAGE_REL_AMD64_REL32),
                (6, number("a_table_with_a_long_name"), IMAGE_REL_AMD64_REL32),
                (11, number("text"), IMAGE_REL_AMD64_REL32),
                (16, number("helper"), IMAGE_REL_AMD64_REL32),
            ]
        );
        // The addends: -4 is the end of the field, where COFF counts from.
        assert_eq!(&b[data + 1..data + 5], [0; 4]);
        assert_eq!(&b[data + 11..data + 15], 2i32.to_le_bytes());
        // (name, value, section, type, class)
        let sym = |name: &str| syms.iter().find(|s| s.0 == name).unwrap().clone();
        assert_eq!(sym("main"), ("main".into(), 0, 1, 0x20, 2));
        assert_eq!(sym("helper"), ("helper".into(), 32, 1, 0x20, 3));
        assert_eq!(sym("text"), ("text".into(), 0, 3, 0, 3));
        assert_eq!(sym("a_table_with_a_long_name"), ("a_table_with_a_long_name".into(), 0, 2, 0, 2));
        assert_eq!(sym("ExitProcess"), ("ExitProcess".into(), 0, 0, 0, 2));
        let (name, size, data, relocs, count, flags) = section(&b, 2);
        assert_eq!((name.as_str(), size, count, flags), (".data", 16, 2, 0xc040_0040));
        assert_eq!((u32_at(&b, relocs), u32_at(&b, relocs + 4), u16_at(&b, relocs + 8)), (0, number("main"), 1));
        assert_eq!((u32_at(&b, relocs + 10), u16_at(&b, relocs + 18)), (8, IMAGE_REL_AMD64_ADDR64));
        assert_eq!(&b[data + 8..data + 16], 3u64.to_le_bytes());
        let (name, size, _, _, count, flags) = section(&b, 3);
        assert_eq!((name.as_str(), size, count, flags), (".rdata", 5, 0, 0x4010_0040));
    }

    /// A data object that is the unwinding information of a function.
    fn unwind(function: &str, bytes: &[u8]) -> Data {
        Data {
            name: format!("{UNWIND_PREFIX}{function}"),
            linkage: Linkage::Local,
            writable: false,
            align: 4,
            bytes: bytes.to_vec(),
            zeros: 0,
            section: None,
            relocs: vec![],
        }
    }

    #[test]
    fn unwinding_information() {
        let mut obj = sample();
        // `helper` first: the tables follow the order of the information.
        obj.data.push(unwind("helper", &[1, 0, 0, 0]));
        obj.data.push(unwind("main", &[1, 4, 1, 0, 4, 0x42, 0, 0]));
        let b = write_object(&obj).unwrap();
        assert_eq!(u16_at(&b, 2), 5);
        // The information is no data of the program: `.rdata` is as it was,
        // and no symbol names it.
        assert_eq!(section(&b, 3).1, 5);
        let syms = symbols(&b);
        let names: Vec<&str> = syms.iter().map(|s| s.0.as_str()).collect();
        let defined = ["main", "helper", "text", "a_table_with_a_long_name", "ExitProcess"];
        assert_eq!(names, [&[".text", ".data", ".rdata", ".xdata", ".pdata"][..], &defined[..]].concat());
        let (name, size, data, _, count, flags) = section(&b, 4);
        assert_eq!((name.as_str(), size, count, flags), (".xdata", 12, 0, 0x4030_0040));
        assert_eq!(&b[data..data + 12], [1, 0, 0, 0, 1, 4, 1, 0, 4, 0x42, 0, 0]);
        // One entry per function: its start, its end, its information, all
        // relative to the image. The end is the start plus the length.
        let (name, size, data, relocs, count, flags) = section(&b, 5);
        assert_eq!((name.as_str(), size, count, flags), (".pdata", 24, 6, 0x4030_0040));
        let fields: Vec<u32> = (0..6).map(|i| u32_at(&b, data + 4 * i)).collect();
        assert_eq!(fields, [0, 1, 0, 0, 24, 4]);
        let number = |name: &str| 5 + names.iter().position(|n| *n == name).unwrap() as u32;
        let xdata = 6;
        for (i, symbol) in
            [number("helper"), number("helper"), xdata, number("main"), number("main"), xdata].into_iter().enumerate()
        {
            let r = relocs + 10 * i;
            assert_eq!((u32_at(&b, r), u32_at(&b, r + 4), u16_at(&b, r + 8)), (4 * i as u32, symbol, 3), "{i}");
        }
        // Information without its function, or for another processor.
        obj.data.push(unwind("nothing", &[1, 0, 0, 0]));
        assert!(write_object(&obj).is_err());
        obj.data.pop();
        obj.data.push(packed("helper", 0x0080_0021));
        assert!(write_object(&obj).is_err(), "packed information is for AArch64");
        obj.data.pop();
        obj.arch = Arch::Riscv64;
        obj.functions.iter_mut().for_each(|f| f.relocs.clear());
        assert!(write_object(&obj).is_err());
    }

    /// The information of a function with a handler (MinGW): the address
    /// of the handler relative to the image, then the language-specific
    /// data with the addresses of the types it catches. The handler and the
    /// types are symbols of other objects.
    #[test]
    fn unwinding_information_with_a_handler() {
        let mut obj = sample();
        obj.data.push(unwind("helper", &[1, 0, 0, 0]));
        let mut info = unwind("main", &[0x19, 4, 1, 0, 4, 0x42, 0, 0, 0, 0, 0, 0, 0xff, 0, 9, 1, 0, 0, 0, 0]);
        info.bytes.extend([0; 8]);
        let reloc = |offset, symbol: &str, form| ryvex_ir::Reloc { offset, symbol: symbol.into(), addend: 0, form };
        info.relocs = vec![
            reloc(8, "__gxx_personality_seh0", ryvex_ir::RelocForm::ImageRel32),
            reloc(20, "_ZTIi", ryvex_ir::RelocForm::Abs64),
        ];
        obj.data.push(info);
        let b = write_object(&obj).unwrap();
        let syms = symbols(&b);
        let names: Vec<&str> = syms.iter().map(|s| s.0.as_str()).collect();
        assert!(names.ends_with(&["ExitProcess", "_ZTIi", "__gxx_personality_seh0"]), "{names:?}");
        let number = |name: &str| 5 + names.iter().position(|n| *n == name).unwrap() as u32;
        // In `.xdata`, after the 4 bytes of `helper`.
        let (name, size, data, relocs, count, _) = section(&b, 4);
        assert_eq!((name.as_str(), size, count), (".xdata", 32, 2));
        assert_eq!(&b[data + 4..data + 6], [0x19, 4]);
        let reloc =
            |i: usize| (u32_at(&b, relocs + 10 * i), u32_at(&b, relocs + 10 * i + 4), u16_at(&b, relocs + 10 * i + 8));
        assert_eq!(reloc(0), (12, number("__gxx_personality_seh0"), IMAGE_REL_AMD64_ADDR32NB));
        assert_eq!(reloc(1), (24, number("_ZTIi"), IMAGE_REL_AMD64_ADDR64));
        // Elsewhere than in PE/COFF, an address relative to the image means
        // nothing.
        assert!(crate::elf::write_object(&obj).is_err());
    }

    /// A data object that is the packed unwinding information of a function.
    fn packed(function: &str, word: u32) -> Data {
        Data { name: format!("{PACKED_PREFIX}{function}"), ..unwind(function, &word.to_le_bytes()) }
    }

    #[test]
    fn aarch64_unwinding_information() {
        let mut obj = sample();
        obj.arch = Arch::Aarch64;
        obj.functions.iter_mut().for_each(|f| f.relocs.clear());
        // `main` with a table in `.xdata`, `helper` packed.
        obj.data.push(unwind("main", &[6, 0, 0, 0x08, 0xe1, 0x81, 0xe4, 0xe4]));
        obj.data.push(packed("helper", 0x0080_0005));
        let b = write_object(&obj).unwrap();
        let syms = symbols(&b);
        let names: Vec<&str> = syms.iter().map(|s| s.0.as_str()).collect();
        assert!(!names.iter().any(|n| n.starts_with(".pdata$") || n.starts_with(".xdata$")), "{names:?}");
        let (name, size, data, _, _, _) = section(&b, 4);
        assert_eq!((name.as_str(), size), (".xdata", 8));
        assert_eq!(&b[data..data + 8], [6, 0, 0, 0x08, 0xe1, 0x81, 0xe4, 0xe4]);
        // Two words an entry: the start, then where the information is or
        // the packed information, which no relocation touches.
        let (name, size, data, relocs, count, _) = section(&b, 5);
        assert_eq!((name.as_str(), size, count), (".pdata", 16, 3));
        let fields: Vec<u32> = (0..4).map(|i| u32_at(&b, data + 4 * i)).collect();
        assert_eq!(fields, [0, 0, 0, 0x0080_0005]);
        let number = |name: &str| 5 + names.iter().position(|n| *n == name).unwrap() as u32;
        let reloc =
            |i: usize| (u32_at(&b, relocs + 10 * i), u32_at(&b, relocs + 10 * i + 4), u16_at(&b, relocs + 10 * i + 8));
        assert_eq!(reloc(0), (0, number("main"), IMAGE_REL_ARM64_ADDR32NB));
        assert_eq!(reloc(1), (4, 6, IMAGE_REL_ARM64_ADDR32NB), "the symbol of `.xdata`");
        assert_eq!(reloc(2), (8, number("helper"), IMAGE_REL_ARM64_ADDR32NB));
        // Packed information has its two low bits set.
        obj.data.push(packed("text", 0x0080_0004));
        assert!(write_object(&obj).is_err());
    }

    #[test]
    fn more_relocations_than_a_header_counts() {
        let n = 70_000u32;
        let relocs = (0..n)
            .map(|i| CodeReloc { offset: 5 * i + 1, kind: RelocKind::Call32, symbol: "f".into(), addend: -4 })
            .collect();
        let f = CompiledFunction {
            name: "many".into(),
            linkage: Linkage::Export,
            code: vec![0xe8; 5 * n as usize],
            relocs,
            align: 16,
            thumb: false,
        };
        let obj = Object {
            arch: Arch::X86_64,
            os: Os::Windows,
            functions: vec![f],
            data: vec![],
            symbols: Default::default(),
        };
        let b = write_object(&obj).unwrap();
        let (_, size, data, relocs, count, flags) = section(&b, 1);
        assert_eq!(count, 0xffff);
        assert_ne!(flags & IMAGE_SCN_LNK_NRELOC_OVFL, 0);
        assert_eq!(relocs, data + size);
        assert_eq!(u32_at(&b, relocs), n + 1, "the first record holds the number of records");
        assert_eq!(u32_at(&b, relocs + 10), 1);
        assert_eq!(u32_at(&b, 8) as usize, relocs + 10 * (n as usize + 1));
    }

    #[test]
    fn aarch64_objects() {
        let reloc = |offset: u32, kind: RelocKind, addend: i64| CodeReloc { offset, kind, symbol: "x".into(), addend };
        let f = CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Export,
            // adrp x0, x; add x0, x0, 0; bl x
            code: [0x9000_0000u32, 0x9100_0000, 0x9400_0000].iter().flat_map(|w| w.to_le_bytes()).collect(),
            relocs: vec![
                reloc(0, RelocKind::A64AdrPage21, 9),
                reloc(4, RelocKind::A64AddLo12, 9),
                reloc(8, RelocKind::A64Call26, 0),
            ],
            align: 4,
            thumb: false,
        };
        let obj = Object {
            arch: Arch::Aarch64,
            os: Os::Windows,
            functions: vec![f],
            data: vec![],
            symbols: Default::default(),
        };
        let b = write_object(&obj).unwrap();
        assert_eq!(u16_at(&b, 0), IMAGE_FILE_MACHINE_ARM64);
        let (_, _, data, relocs, count, flags) = section(&b, 1);
        assert_eq!((count, flags), (3, 0x6030_0020));
        let kinds: Vec<u16> = (0..3).map(|i| u16_at(&b, relocs + 10 * i + 8)).collect();
        assert_eq!(kinds, [IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12A, IMAGE_REL_ARM64_BRANCH26]);
        // The addend 9: in `immlo` (1) and `immhi` (2) of the `adrp`, in the
        // immediate of the `add`.
        assert_eq!(u32_at(&b, data), 0x9000_0000 | (1 << 29) | (2 << 5));
        assert_eq!(u32_at(&b, data + 4), 0x9100_0000 | (9 << 10));
        let riscv = Object {
            arch: Arch::Riscv64,
            os: Os::Windows,
            functions: vec![],
            data: vec![],
            symbols: Default::default(),
        };
        assert!(write_object(&riscv).is_err());
    }

    /// A data object of the tests below.
    fn object(name: &str, writable: bool, bytes: &[u8], zeros: u64, section: Option<&str>) -> Data {
        Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable,
            align: 4,
            bytes: bytes.to_vec(),
            zeros,
            section: section.map(String::from),
            relocs: vec![],
        }
    }

    #[test]
    fn zeros_named_sections_and_relative_addresses() {
        let relative = |offset: u32, symbol: &str, addend: i64| ryvex_ir::Reloc {
            offset,
            symbol: symbol.into(),
            addend,
            form: ryvex_ir::RelocForm::Rel32,
        };
        let mut obj = sample();
        obj.data.push(Data { align: 16, ..object("pool", true, &[], 1 << 20, None) });
        obj.data.push(object("tail", true, &[1, 2, 3], 5, None));
        obj.data.push(Data {
            relocs: vec![relative(0, "text", 1), relative(4, "pool", 0)],
            ..object("offsets", false, &[0; 8], 0, Some("relative_pointers"))
        });
        obj.data.push(object("flag", true, &[7], 0, Some(".mine")));
        obj.data.push(object("more", true, &[], 3, None));
        let b = write_object(&obj).unwrap();
        assert_eq!(u16_at(&b, 2), 6);
        // The zeros after bytes are written out: 16 bytes, `tail` and its 5 zeros.
        let (name, size, data, _, _, _) = section(&b, 2);
        assert_eq!((name.as_str(), size), (".data", 24));
        assert_eq!(&b[data + 16..data + 24], [1, 2, 3, 0, 0, 0, 0, 0]);
        // `.bss` takes no room in the file: `pool`, then `more` at the next multiple of 4.
        let (name, size, data, relocs, count, flags) = section(&b, 4);
        assert_eq!((name.as_str(), size, data, relocs, count), (".bss", (1 << 20) + 3, 0, 0, 0));
        assert_eq!(flags, 0xc050_0080);
        let syms = symbols(&b);
        let names: Vec<&str> = syms.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names[..6], [".text", ".data", ".rdata", ".bss", "relative_pointers", ".mine"]);
        let sym = |name: &str| syms.iter().find(|s| s.0 == name).unwrap().clone();
        assert_eq!(sym("pool"), ("pool".into(), 0, 4, 0, 3));
        assert_eq!(sym("more"), ("more".into(), 1 << 20, 4, 0, 3));
        assert_eq!(sym("tail"), ("tail".into(), 16, 2, 0, 3));
        assert_eq!(sym("offsets"), ("offsets".into(), 0, 5, 0, 3));
        assert_eq!(sym("flag"), ("flag".into(), 0, 6, 0, 3));
        // A name of more than 8 bytes is in the string table; the header says where.
        let header = &b[20 + 40 * 4..20 + 40 * 5];
        let field = String::from_utf8_lossy(&header[..8]).trim_end_matches('\0').to_string();
        let strings = u32_at(&b, 8) as usize + 18 * u32_at(&b, 12) as usize;
        let at = strings + field.strip_prefix('/').unwrap().parse::<usize>().unwrap();
        assert_eq!(&b[at..at + 18], b"relative_pointers\0");
        // Relative addresses count from the end of their 4 bytes, as in code.
        let (_, size, data, relocs, count, flags) = section(&b, 5);
        assert_eq!((size, count, flags), (8, 2, 0x4030_0040));
        let number = |name: &str| 6 + names.iter().position(|n| *n == name).unwrap() as u32;
        let reloc =
            |i: usize| (u32_at(&b, relocs + 10 * i), u32_at(&b, relocs + 10 * i + 4), u16_at(&b, relocs + 10 * i + 8));
        assert_eq!(reloc(0), (0, number("text"), IMAGE_REL_AMD64_REL32));
        assert_eq!(reloc(1), (4, number("pool"), IMAGE_REL_AMD64_REL32));
        assert_eq!(&b[data..data + 8], [5, 0, 0, 0, 4, 0, 0, 0]);
        // A named section is writable when one of its objects is.
        let (name, size, _, _, _, flags) = section(&b, 6);
        assert_eq!((name.as_str(), size, flags), (".mine", 1, 0xc030_0040));

        // The same relative address in an AArch64 object.
        obj.arch = Arch::Aarch64;
        obj.functions.iter_mut().for_each(|f| f.relocs.clear());
        let b = write_object(&obj).unwrap();
        let (_, _, _, relocs, count, _) = section(&b, 5);
        assert_eq!((count, u16_at(&b, relocs + 8)), (2, IMAGE_REL_ARM64_REL32));
    }

    #[test]
    fn sections_a_data_object_cannot_name() {
        for name in ["", ".text", ".bss", ".xdata", ".pdata"] {
            let mut obj = sample();
            obj.data.push(object("x", true, &[1], 0, Some(name)));
            let e = write_object(&obj).unwrap_err();
            let expected = format!("@x: \"{name}\" is not a section a data object of a PE/COFF object can name");
            assert_eq!(e.0, expected);
        }
        // Zeros after bytes are written out, and an object file has an end.
        let mut obj = sample();
        obj.data.push(object("x", true, &[1], 1 << 40, None));
        let e = write_object(&obj).unwrap_err();
        assert_eq!(e.0, "@x: 1099511627776 zero bytes after its 1 bytes do not fit in an object file");
    }

    /// The sections of constructors and destructors are those clang names
    /// for Windows, and sort as their priorities do.
    #[test]
    fn sections_of_constructors_and_destructors() {
        let names: Vec<String> =
            [0, 100, 101, 200, 201, 399, 400, 401, 65534, 65535].map(|p| structor_section(false, p)).to_vec();
        assert_eq!(
            names,
            [
                ".CRT$XCA00000",
                ".CRT$XCA00100",
                ".CRT$XCA00101",
                ".CRT$XCC",
                ".CRT$XCC00201",
                ".CRT$XCC00399",
                ".CRT$XCL",
                ".CRT$XCT00401",
                ".CRT$XCT65534",
                ".CRT$XCU",
            ]
        );
        assert!(names.windows(2).all(|w| w[0] < w[1]) && names.iter().all(|n| is_structor_section(n)));
        assert!(names.iter().all(|n| (".CRT$XCA".to_string()..".CRT$XCZ".to_string()).contains(n)));
        let ends: Vec<String> = [101, 200, 400, 500, 65535].map(|p| structor_section(true, p)).to_vec();
        assert_eq!(ends, [".CRT$XTA00101", ".CRT$XTC", ".CRT$XTL", ".CRT$XTT00500", ".CRT$XTX"]);
        assert!(!is_structor_section(".CRT$XIA") && !is_structor_section(".rdata"));
    }
    /// Thread-local variables are in `.tls$`, their zeros written, and the
    /// code names their offsets there.
    #[test]
    fn thread_local_variables() {
        let variable = |name: &str, bytes: &[u8], zeros| tls::define(object(name, true, bytes, zeros, None)).unwrap();
        let mut obj = sample();
        obj.functions[0].code = vec![0; 8];
        let kind = RelocKind::Tls(TlsReloc::WinSecRel);
        obj.functions[0].relocs = vec![CodeReloc { offset: 0, kind, symbol: "zero".into(), addend: 0 }];
        obj.data = vec![variable("one", &[1], 0), variable("zero", &[], 24)];
        let b = write_object(&obj).unwrap();
        let count = u16_at(&b, 2) as usize;
        let s = (1..=count).map(|n| section(&b, n)).find(|s| s.0 == TLS_SECTION).unwrap();
        let write = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        assert_eq!(s.5 & !0x00f0_0000, write);
        assert!(s.1 >= 25, "{s:?}");
        let text = section(&b, 1);
        assert_eq!(u16_at(&b, text.3 + 8), IMAGE_REL_AMD64_SECREL);
    }
}
