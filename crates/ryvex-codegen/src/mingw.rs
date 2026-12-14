//! Windows executables linked from COFF objects and static libraries, as
//! the linkers of MinGW-w64 (GNU ld, and ld.lld in its MinGW mode) link
//! them: the objects of RYVEX ([`crate::write_object`]), of clang and of
//! GCC, with the archives of a MinGW toolchain (the C run-time `crt2.o`,
//! `libmingw32.a`, `libmingwex.a`, the C++ library and its unwinder, the
//! builtins of the compiler) and its import libraries (`libkernel32.a`,
//! `libmsvcrt.a`, `libc++.dll.a`), for x86-64 and ARM64.
//!
//! What [`link`] does:
//!
//! - the objects given are loaded; the members of the archives (see
//!   [`crate::archive`]) only when one of the symbols their table names is
//!   undefined, until no undefined symbol can be found in a member: the
//!   order of the archives does not matter, the first one that names a
//!   symbol gives it (as ld.lld);
//! - the members of import libraries are short import objects (those of
//!   LLVM and of Microsoft: a library, a name and a kind) or the objects of
//!   GNU dlltool, whose sections `.idata$2` to `.idata$7` are the tables
//!   themselves: those are sorted by the names of their libraries and
//!   members, as GNU ld sorts them, and the tables of the short ones come
//!   after them. A function `f` of a library is called through a jump to
//!   the address the loader writes, named `__imp_f`; a variable only has
//!   `__imp_v`, the address of its address;
//! - a variable of a library named without `__imp_` (MinGW's
//!   *auto-import*): the pointer of clang and GCC, `.refptr.v`, becomes the
//!   address the loader writes; any other address of `v` (64 or 32 bits,
//!   or 32 bits relative on x86-64) is given to the C run-time to write
//!   when the program starts, as `_pei386_runtime_relocator` reads them
//!   (the version 2 of its runtime pseudo relocations, between
//!   `__RUNTIME_PSEUDO_RELOC_LIST__` and `__RUNTIME_PSEUDO_RELOC_LIST_END__`,
//!   which the linker defines). The instructions of ARM64 that address it
//!   (`adrp`, `add`, `ldr`) cannot be relocated so, and are refused;
//! - `__imp_f` of a function the program itself defines is the address of
//!   a pointer to it;
//! - COMDAT sections (inline functions, templates, constants) are kept
//!   once; a section of unwinding information of COMDAT without a symbol
//!   of its own (`.pdata$f`, `.xdata$f`, as GCC and the assembler of clang
//!   write them) goes with the `.text$f` of its object. A COMDAT section
//!   nothing refers to is left out, as ld.lld leaves it (`/opt:ref`), and
//!   so are the sections of debugging information;
//! - weak symbols take their default when nothing defines them, and
//!   `-alternatename:` of `.drectve` is followed;
//! - the linker defines `__ImageBase` (and `__image_base__`), the lists
//!   `__CTOR_LIST__` and `__DTOR_LIST__` of the constructors and
//!   destructors in `.ctors` and `.dtors` (-1, the addresses, 0), the
//!   symbols of control flow guard the load configuration of MinGW names
//!   (`__guard_*`, no table), and the directories: imports, exceptions
//!   (`.pdata`, sorted), relocations, TLS (`_tls_used`), load configuration
//!   (`_load_config_used`), import addresses.
//!
//! The image has the sections of ld.lld: `.text`, `.rdata` (with `.xdata`,
//! the import tables, `.CRT`, `.ctors` and `.dtors`), `.data` (`.bss` at its
//! end, in memory only), `.pdata`, `.tls`, any other section of the objects
//! under its own name, and `.reloc`. The pieces of a section whose names
//! have a `$` are sorted by name (`.CRT$XCA` before `.CRT$XCU`), except
//! those of one function or variable (`.text$f`, `.rdata$f`, `.pdata$f`...),
//! which stay in the order of the objects. No export table, no resources,
//! no debugging information: an executable, not a DLL.
//!
//! [`sysroot`] finds the files of a toolchain of MinGW-w64 a program is
//! linked with, in the order of clang's driver.

pub mod sysroot;

use crate::pe::{self, Headers, Section as ImageSection};
use crate::{Arch, Error, Result, archive, coff};
use std::collections::{HashMap, HashSet};

/// A file given to the linker: an object or an archive.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Its name, for the messages and the order of GNU import tables.
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// How to link.
#[derive(Clone, Debug)]
pub struct Options {
    /// The symbol the program starts at: `mainCRTStartup` of MinGW's
    /// `crt2.o`.
    pub entry: String,
    /// The addresses kept for the stack of the first thread.
    pub stack_reserve: u64,
}

impl Default for Options {
    fn default() -> Options {
        Options { entry: "mainCRTStartup".into(), stack_reserve: 8 << 20 }
    }
}

/// An executable linked, and what went into it.
#[derive(Debug)]
pub struct Linked {
    pub image: Vec<u8>,
    /// The members of archives loaded, as `archive(member)`, in order.
    pub loaded: Vec<String>,
    /// The libraries of the short import objects and what the image takes
    /// from each (functions and variables), as its import table lists them.
    pub imports: Vec<(String, Vec<String>)>,
    /// The variables of libraries named without `__imp_` (auto-import).
    pub auto_imported: Vec<String>,
    /// The runtime pseudo relocations the C run-time applies.
    pub pseudo_relocations: usize,
    /// Where each section of an object is, in the order of the addresses:
    /// its address relative to the image, its size, its name and its file.
    pub map: Vec<(u32, u32, String, String)>,
}

const IMAGE_SCN_LNK_INFO: u32 = 0x200;
const IMAGE_SCN_LNK_REMOVE: u32 = 0x800;
const IMAGE_SCN_LNK_COMDAT: u32 = 0x1000;
const IMAGE_SCN_MEM_DISCARDABLE: u32 = coff::IMAGE_SCN_MEM_DISCARDABLE;
const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;
const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
const IMAGE_COMDAT_SELECT_NODUPLICATES: u8 = 1;
const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
const IMAGE_COMDAT_SELECT_LARGEST: u8 = 6;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;
/// `@feat.00`: the object was compiled for control flow guard.
const FEAT_GUARD_CF: u32 = 0x800;
/// The flags of control flow guard of an image some object of which was
/// compiled for it: instrumented (as ld.lld writes it without `/guard:cf`).
const IMAGE_GUARD_CF_INSTRUMENTED: u64 = 0x100;
/// The class of the objects with more than 65279 sections (`-mbig-obj`).
const BIGOBJ_CLASS: [u8; 16] =
    [0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8];

const AMD64_ADDR64: u16 = 1;
const AMD64_ADDR32: u16 = 2;
const AMD64_ADDR32NB: u16 = 3;
const AMD64_REL32: u16 = 4;
const AMD64_REL32_5: u16 = 9;
const AMD64_SECTION: u16 = 10;
const AMD64_SECREL: u16 = 11;
const ARM64_ADDR32: u16 = 1;
const ARM64_ADDR32NB: u16 = 2;
const ARM64_BRANCH26: u16 = 3;
const ARM64_PAGEBASE_REL21: u16 = 4;
const ARM64_REL21: u16 = 5;
const ARM64_PAGEOFFSET_12A: u16 = 6;
const ARM64_PAGEOFFSET_12L: u16 = 7;
const ARM64_SECREL: u16 = 8;
const ARM64_SECREL_LOW12A: u16 = 9;
const ARM64_SECREL_HIGH12A: u16 = 10;
const ARM64_SECREL_LOW12L: u16 = 11;
const ARM64_SECTION: u16 = 13;
const ARM64_ADDR64: u16 = 14;
const ARM64_BRANCH19: u16 = 15;
const ARM64_BRANCH14: u16 = 16;
const ARM64_REL32: u16 = 17;

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    let f = b.get(at..at + 2).ok_or_else(|| Error("the object is cut".into()))?;
    Ok(u16::from_le_bytes([f[0], f[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    let f = b.get(at..at + 4).ok_or_else(|| Error("the object is cut".into()))?;
    Ok(u32::from_le_bytes([f[0], f[1], f[2], f[3]]))
}

fn c_string(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
}

// --- Reading -----------------------------------------------------------------

struct Reloc {
    offset: u32,
    symbol: u32,
    kind: u16,
}

struct CoffSection<'a> {
    name: String,
    flags: u32,
    /// The bytes in the file; none for `.bss`.
    data: &'a [u8],
    size: u32,
    relocs: Vec<Reloc>,
}

impl CoffSection<'_> {
    fn align(&self) -> u32 {
        match (self.flags >> 20) & 0xf {
            0 => 16,
            n => 1 << (n - 1),
        }
    }

    fn uninitialized(&self) -> bool {
        self.flags & coff::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
    }
}

#[derive(Clone)]
struct Symbol {
    name: String,
    value: u32,
    /// 1 and up: a section; 0 undefined (or common); -1 absolute; -2 debug.
    section: i32,
    class: u8,
    /// The record after the symbol: a section's length, number and
    /// selection; a weak external's default.
    aux: Vec<u8>,
}

impl Symbol {
    fn external(&self) -> bool {
        matches!(self.class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL)
    }
}

struct Coff<'a> {
    machine: u16,
    sections: Vec<CoffSection<'a>>,
    /// By number: None for the auxiliary records.
    symbols: Vec<Option<Symbol>>,
}

/// A short import object: a symbol of a library.
struct ShortImport {
    machine: u16,
    symbol: String,
    dll: String,
    /// 0 code, 1 data, 2 constant.
    kind: u16,
    name: ImportName,
    hint: u16,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum ImportName {
    Name(String),
    Ordinal(u16),
}

fn short_import(b: &[u8]) -> Result<ShortImport> {
    let machine = u16_at(b, 6)?;
    let size = u32_at(b, 12)? as usize;
    let hint = u16_at(b, 16)?;
    let kind_word = u16_at(b, 18)?;
    let strings = b.get(20..20 + size).ok_or_else(|| Error("the import object is cut".into()))?;
    let mut parts = strings.split(|&c| c == 0);
    let symbol = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    let dll = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    let export_as = parts.next().map(|p| String::from_utf8_lossy(p).into_owned());
    let kind = kind_word & 3;
    // The name the library exports: as the symbol, without its prefix
    // (`?`, `@`, `_`), without the decoration after `@` too, or given.
    let strip = |s: &str| s.strip_prefix(['?', '@', '_']).unwrap_or(s).to_string();
    let name = match (kind_word >> 2) & 7 {
        0 => ImportName::Ordinal(hint),
        1 => ImportName::Name(symbol.clone()),
        2 => ImportName::Name(strip(&symbol)),
        3 => ImportName::Name(strip(&symbol).split('@').next().unwrap_or_default().to_string()),
        4 => ImportName::Name(export_as.filter(|e| !e.is_empty()).unwrap_or_else(|| symbol.clone())),
        n => return Err(Error(format!("{symbol}: an import name of type {n}"))),
    };
    Ok(ShortImport { machine, symbol, dll, kind, name, hint })
}

/// Whether a member is a short import object (`0, 0xffff`, version 0).
fn is_short_import(b: &[u8]) -> bool {
    b.len() >= 20 && b[..4] == [0, 0, 0xff, 0xff] && u16_at(b, 4).is_ok_and(|v| v == 0)
}

fn read_coff(b: &[u8]) -> Result<Coff<'_>> {
    let bigobj = b.len() >= 56 && b[..4] == [0, 0, 0xff, 0xff] && b[12..28] == BIGOBJ_CLASS;
    let (machine, nsections, symtab, nsymbols, sections_at, record) = if bigobj {
        (u16_at(b, 6)?, u32_at(b, 44)? as usize, u32_at(b, 48)? as usize, u32_at(b, 52)? as usize, 56, 20)
    } else {
        let optional = u16_at(b, 16)? as usize;
        (u16_at(b, 0)?, u16_at(b, 2)? as usize, u32_at(b, 8)? as usize, u32_at(b, 12)? as usize, 20 + optional, 18)
    };
    if ![0, coff::IMAGE_FILE_MACHINE_AMD64, coff::IMAGE_FILE_MACHINE_ARM64].contains(&machine) {
        return Err(Error(format!("an object for the machine {machine:#x}, not x86-64 nor ARM64")));
    }
    let strings_at = symtab + record * nsymbols;
    let strings = if symtab == 0 { &[][..] } else { b.get(strings_at..).unwrap_or_default() };
    let string = |offset: usize| -> String { c_string(strings.get(offset..).unwrap_or_default()) };
    let mut sections = Vec::with_capacity(nsections);
    for i in 0..nsections {
        let h =
            b.get(sections_at + 40 * i..sections_at + 40 * i + 40).ok_or_else(|| Error("the object is cut".into()))?;
        let raw_name = c_string(&h[..8]);
        let name = match raw_name.strip_prefix('/') {
            Some(n) if n.bytes().all(|c| c.is_ascii_digit()) && !n.is_empty() => string(n.parse().unwrap_or(0)),
            _ => raw_name,
        };
        let size = u32_at(h, 16)?;
        let data_at = u32_at(h, 20)? as usize;
        let relocs_at = u32_at(h, 24)? as usize;
        let mut nrelocs = u16_at(h, 32)? as usize;
        let flags = u32_at(h, 36)?;
        let data = if flags & coff::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 || data_at == 0 {
            &[][..]
        } else {
            b.get(data_at..data_at + size as usize).ok_or_else(|| Error(format!("{name}: the section is cut")))?
        };
        let mut first = 0;
        if flags & coff::IMAGE_SCN_LNK_NRELOC_OVFL != 0 {
            nrelocs = u32_at(b, relocs_at)? as usize;
            first = 1;
        }
        let mut relocs = Vec::with_capacity(nrelocs);
        for r in first..nrelocs {
            let at = relocs_at + 10 * r;
            relocs.push(Reloc { offset: u32_at(b, at)?, symbol: u32_at(b, at + 4)?, kind: u16_at(b, at + 8)? });
        }
        sections.push(CoffSection { name, flags, data, size, relocs });
    }
    let mut symbols = Vec::with_capacity(nsymbols);
    let mut i = 0;
    while i < nsymbols {
        let at = symtab + record * i;
        let r = b.get(at..at + record).ok_or_else(|| Error("the symbol table is cut".into()))?;
        let name = if r[..4] == [0; 4] { string(u32_at(r, 4)? as usize) } else { c_string(&r[..8]) };
        let (section, rest) =
            if bigobj { (u32_at(r, 12)? as i32, &r[16..]) } else { (u16_at(r, 12)? as i16 as i32, &r[14..]) };
        let (class, naux) = (rest[2], rest[3] as usize);
        let aux = b.get(at + record..at + record * (1 + naux)).unwrap_or_default().to_vec();
        symbols.push(Some(Symbol { name, value: u32_at(r, 8)?, section, class, aux }));
        symbols.extend(std::iter::repeat_n(None, naux));
        i += 1 + naux;
    }
    Ok(Coff { machine, sections, symbols })
}

// --- Symbols -----------------------------------------------------------------

/// What the linker itself defines.
#[derive(Clone, Debug, PartialEq)]
enum Special {
    ImageBase,
    CtorList,
    DtorList,
    PseudoList,
    PseudoEnd,
    Absolute(u64),
    /// `__imp_f` of a function of the program: the address of a pointer.
    LocalImport(String),
    /// A variable of a library named without `__imp_`: the symbol of its
    /// `__imp_`.
    AutoImport(String),
}

#[derive(Clone, Debug)]
enum Def {
    Undefined,
    /// In an archive, not loaded: (archive, member).
    Lazy(usize, usize),
    /// (file, symbol).
    Defined(usize, u32),
    /// (file, symbol, size).
    Common(usize, u32, u32),
    /// `__imp_name`: the address the loader writes.
    Import(usize),
    /// `name` of a function of a library: the jump through it.
    Thunk(usize),
    Linker(Special),
    /// Another symbol, by name (`-alternatename:`).
    Alias(String),
}

struct Global {
    def: Def,
    /// The default of a weak symbol: (file, symbol).
    weak: Option<(usize, u32)>,
}

/// Where a relocation goes.
#[derive(Clone, Debug, PartialEq)]
enum Target {
    /// (file, section, offset).
    Section(usize, usize, u32),
    Absolute(u64),
    /// A piece of the linker: (piece, offset).
    Piece(usize, u32),
    Common(String),
    Import(usize),
    Thunk(usize),
    Special(Special),
    Undefined(String),
}

struct File<'a> {
    name: String,
    /// `archive/member`, which sorts the tables of GNU import libraries.
    key: String,
    coff: Coff<'a>,
    /// Whether each section is in the image (COMDAT kept once, not removed).
    keep: Vec<bool>,
    /// The section an associative one follows.
    parent: Vec<Option<usize>>,
    comdat: Vec<bool>,
}

struct Import {
    dll: String,
    symbol: String,
    name: ImportName,
    hint: u16,
}

struct ArchiveIn<'a> {
    name: String,
    archive: archive::Archive<'a>,
    loaded: Vec<bool>,
}

struct Linker<'a> {
    machine: u16,
    archives: Vec<ArchiveIn<'a>>,
    files: Vec<File<'a>>,
    globals: HashMap<String, Global>,
    imports: Vec<Import>,
    comdats: HashMap<String, (usize, usize)>,
    queue: std::collections::VecDeque<(usize, usize)>,
    loaded: Vec<String>,
    alternates: Vec<(String, String)>,
    guard_cf: bool,
}

/// Whether a section goes into no image: debugging information, the
/// directives, what the compiler says for the linker only.
fn removed(s: &CoffSection) -> bool {
    s.flags & (IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE) != 0
        || s.name.starts_with(".debug")
        || s.name.starts_with(".llvm")
        || s.name.starts_with(".drectve")
        || (s.flags & IMAGE_SCN_MEM_DISCARDABLE != 0 && !s.name.starts_with(".reloc"))
        || [".gfids$", ".giats$", ".gljmp$", ".gehcont$"].iter().any(|p| s.name.starts_with(p))
}

impl<'a> Linker<'a> {
    fn global(&mut self, name: &str) -> &mut Global {
        self.globals.entry(name.to_string()).or_insert(Global { def: Def::Undefined, weak: None })
    }

    fn set_machine(&mut self, machine: u16, what: &str) -> Result<()> {
        if machine == 0 {
            return Ok(());
        }
        if self.machine == 0 {
            self.machine = machine;
        } else if self.machine != machine {
            return Err(Error(format!("{what}: for another machine ({machine:#x}, not {:#x})", self.machine)));
        }
        Ok(())
    }

    fn describe(&self, def: &Def) -> String {
        match def {
            Def::Defined(f, _) | Def::Common(f, ..) => self.files[*f].name.clone(),
            Def::Import(i) | Def::Thunk(i) => self.imports[*i].dll.clone(),
            _ => "the linker".into(),
        }
    }

    /// A definition; the first one of a symbol defined twice is an error.
    fn define(&mut self, name: &str, def: Def) -> Result<()> {
        let old = self.global(name).def.clone();
        match (&old, &def) {
            (Def::Undefined | Def::Lazy(..), _) | (Def::Common(..), Def::Defined(..)) => self.global(name).def = def,
            (Def::Common(f, s, a), Def::Common(_, _, b)) => {
                if b > a {
                    self.global(name).def = def;
                } else {
                    self.global(name).def = Def::Common(*f, *s, *a);
                }
            }
            (Def::Defined(..), Def::Common(..)) => {}
            // The linker's own: `__CTOR_LIST__` of libgcc's `_ctors.o`,
            // for linkers that do not make it, is not that list.
            (Def::Linker(_), _) => {}
            _ => {
                return Err(Error(format!(
                    "{name} is defined twice: in {} and in {}",
                    self.describe(&old),
                    self.describe(&def)
                )));
            }
        }
        Ok(())
    }

    /// A symbol an object needs: the member of an archive that defines it
    /// is loaded.
    fn reference(&mut self, name: &str) {
        if let Def::Lazy(a, m) = self.global(name).def {
            self.global(name).def = Def::Undefined;
            self.queue.push_back((a, m));
        }
    }

    fn add_archive(&mut self, name: &str, bytes: &'a [u8]) -> Result<()> {
        let archive = archive::read(bytes).map_err(|e| Error(format!("{name}: {}", e.0)))?;
        let index = self.archives.len();
        let mut table: Vec<(String, usize)> = vec![];
        match &archive.symbols {
            Some(symbols) => {
                for (symbol, offset) in symbols {
                    let m = archive.member_at(*offset);
                    let m = m.ok_or_else(|| Error(format!("{name}: {symbol} is in no member")))?;
                    table.push((symbol.clone(), m));
                }
            }
            // Without a table: the symbols each member defines.
            None => {
                for (m, member) in archive.members.iter().enumerate() {
                    if is_short_import(member.data) {
                        let i = short_import(member.data)?;
                        table.push((format!("__imp_{}", i.symbol), m));
                        if i.kind == 0 {
                            table.push((i.symbol, m));
                        }
                    } else if let Ok(c) = read_coff(member.data) {
                        for s in c.symbols.iter().flatten() {
                            if s.class == IMAGE_SYM_CLASS_EXTERNAL && (s.section > 0 || s.section == -1) {
                                table.push((s.name.clone(), m));
                            }
                        }
                    }
                }
            }
        }
        let loaded = vec![false; archive.members.len()];
        self.archives.push(ArchiveIn { name: name.to_string(), archive, loaded });
        // A symbol several members define (in COMDAT sections) is taken
        // from the first.
        let mut asked: HashSet<String> = HashSet::new();
        for (symbol, m) in table {
            let Some(g) = self.globals.get_mut(&symbol) else {
                self.globals.insert(symbol, Global { def: Def::Lazy(index, m), weak: None });
                continue;
            };
            match g.def {
                Def::Undefined if g.weak.is_none() => {
                    if asked.insert(symbol) {
                        self.queue.push_back((index, m));
                    }
                }
                Def::Undefined => g.def = Def::Lazy(index, m),
                Def::Lazy(..) | Def::Defined(..) | Def::Import(..) | Def::Thunk(..) | Def::Linker(..) => {}
                Def::Common(..) | Def::Alias(..) => {}
            }
        }
        self.drain()
    }

    /// Loads the members asked for, and those they ask for.
    fn drain(&mut self) -> Result<()> {
        while let Some((a, m)) = self.queue.pop_front() {
            if self.archives[a].loaded[m] {
                continue;
            }
            self.archives[a].loaded[m] = true;
            let member = &self.archives[a].archive.members[m];
            let (data, name) = (member.data, format!("{}({})", self.archives[a].name, member.name));
            let key = format!("{}/{}", self.archives[a].name, member.name);
            self.loaded.push(name.clone());
            self.add_member(&name, key, data)?;
        }
        Ok(())
    }

    fn add_member(&mut self, name: &str, key: String, data: &'a [u8]) -> Result<()> {
        if is_short_import(data) {
            let i = short_import(data).map_err(|e| Error(format!("{name}: {}", e.0)))?;
            self.set_machine(i.machine, name)?;
            let n = self.imports.len();
            let code = i.kind == 0;
            self.imports.push(Import { dll: i.dll, symbol: i.symbol.clone(), name: i.name, hint: i.hint });
            self.define(&format!("__imp_{}", i.symbol), Def::Import(n))?;
            if code {
                self.define(&i.symbol, Def::Thunk(n))?;
            }
            return Ok(());
        }
        if data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
            return Err(Error(format!("{name}: LLVM bitcode, which is not read (no LTO)")));
        }
        if data.starts_with(b"\x7fELF") {
            return Err(Error(format!("{name}: an ELF object, not COFF")));
        }
        let coff = read_coff(data).map_err(|e| Error(format!("{name}: {}", e.0)))?;
        self.add_object(name, key, coff)
    }

    fn add_object(&mut self, name: &str, key: String, coff: Coff<'a>) -> Result<()> {
        self.set_machine(coff.machine, name)?;
        let f = self.files.len();
        let n = coff.sections.len();
        let mut keep: Vec<bool> = coff.sections.iter().map(|s| !removed(s)).collect();
        let mut parent = vec![None; n];
        let comdat: Vec<bool> = coff.sections.iter().map(|s| s.flags & IMAGE_SCN_LNK_COMDAT != 0).collect();
        // The directives: `-alternatename:a=b`.
        for s in coff.sections.iter().filter(|s| s.name == ".drectve") {
            let text = String::from_utf8_lossy(s.data).into_owned();
            for word in text.split_whitespace() {
                let w = word.trim_start_matches(['-', '/']);
                if w.len() > 14
                    && w[..14].eq_ignore_ascii_case("alternatename:")
                    && let Some((a, b)) = w[14..].split_once('=')
                {
                    self.alternates.push((a.trim_matches('"').to_string(), b.trim_matches('"').to_string()));
                }
            }
        }
        // COMDAT: the record of each section, and its leader, the first
        // symbol after the section's own in it.
        let mut leaders: Vec<Option<(String, bool)>> = vec![None; n];
        let mut selection = vec![0u8; n];
        let mut section_symbol = vec![usize::MAX; n];
        for (k, s) in coff.symbols.iter().enumerate() {
            let Some(s) = s else { continue };
            if s.section < 1 || s.section as usize > n {
                continue;
            }
            let i = s.section as usize - 1;
            if !comdat[i] {
                continue;
            }
            if section_symbol[i] == usize::MAX && s.class == IMAGE_SYM_CLASS_STATIC && s.aux.len() >= 15 {
                section_symbol[i] = k;
                selection[i] = s.aux[14];
                let number = u16_at(&s.aux, 12)? as usize
                    | (s.aux.get(16..18).map_or(0, |h| (h[0] as usize) | (h[1] as usize) << 8) << 16);
                if selection[i] == IMAGE_COMDAT_SELECT_ASSOCIATIVE && number >= 1 && number <= n {
                    parent[i] = Some(number - 1);
                }
            } else if section_symbol[i] != usize::MAX && leaders[i].is_none() {
                leaders[i] = Some((s.name.clone(), s.external()));
            }
        }
        // The `.text$f` sections of the object, for the unwinding
        // information of COMDAT without a leader.
        let texts: HashMap<&str, usize> = coff
            .sections
            .iter()
            .enumerate()
            .filter(|(i, _)| comdat[*i] && leaders[*i].is_some())
            .filter_map(|(i, s)| s.name.strip_prefix(".text$").map(|suffix| (suffix, i)))
            .collect();
        let mut replaced = vec![];
        for i in 0..n {
            if !comdat[i] || parent[i].is_some() || !keep[i] {
                continue;
            }
            let s = &coff.sections[i];
            let key = match &leaders[i] {
                Some((_, false)) => continue,
                Some((leader, true)) => leader.clone(),
                None => {
                    let suffix = [".pdata$", ".xdata$"].iter().find_map(|p| s.name.strip_prefix(p));
                    if let Some(&text) = suffix.and_then(|x| texts.get(x)) {
                        parent[i] = Some(text);
                        continue;
                    }
                    format!("section {}", s.name)
                }
            };
            match self.comdats.get(&key) {
                None => {
                    self.comdats.insert(key, (f, i));
                }
                Some(&(of, oi)) => {
                    let size = |c: &CoffSection| c.size;
                    if selection[i] == IMAGE_COMDAT_SELECT_LARGEST && size(s) > size(&self.files[of].coff.sections[oi])
                    {
                        self.files[of].keep[oi] = false;
                        self.comdats.insert(key.clone(), (f, i));
                        replaced.push(key);
                    } else if selection[i] == IMAGE_COMDAT_SELECT_NODUPLICATES {
                        return Err(Error(format!("{key} is defined twice: in {} and in {name}", self.files[of].name)));
                    } else {
                        keep[i] = false;
                    }
                }
            }
        }
        // The symbols.
        let mut weak = vec![];
        let mut defined = vec![];
        let mut referenced = vec![];
        let mut commons = vec![];
        for (k, s) in coff.symbols.iter().enumerate() {
            let Some(s) = s else { continue };
            if s.name == "@feat.00" && s.value & FEAT_GUARD_CF != 0 {
                self.guard_cf = true;
            }
            if s.class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                let tag = u32_at(&s.aux, 0)
                    .map_err(|_| Error(format!("{name}: {}: a weak symbol without its default", s.name)))?;
                weak.push((s.name.clone(), tag));
                continue;
            }
            if s.class != IMAGE_SYM_CLASS_EXTERNAL {
                continue;
            }
            match s.section {
                0 if s.value > 0 => commons.push((s.name.clone(), k, s.value)),
                0 => referenced.push(s.name.clone()),
                -1 => defined.push((s.name.clone(), k)),
                i if i > 0 && (i as usize) <= n => {
                    if keep[i as usize - 1] {
                        defined.push((s.name.clone(), k));
                    } else if removed(&coff.sections[i as usize - 1]) {
                        // A symbol of debugging information: not linked.
                    }
                }
                _ => {}
            }
        }
        self.files.push(File { name: name.to_string(), key, coff, keep, parent, comdat });
        for (symbol, k) in defined {
            if replaced.contains(&symbol) {
                self.global(&symbol).def = Def::Defined(f, k as u32);
            } else {
                self.define(&symbol, Def::Defined(f, k as u32))?;
            }
        }
        for (symbol, k, size) in commons {
            self.define(&symbol, Def::Common(f, k as u32, size))?;
        }
        for symbol in referenced {
            self.reference(&symbol);
        }
        for (symbol, tag) in weak {
            let g = self.global(&symbol);
            if g.weak.is_none() {
                g.weak = Some((f, tag));
            }
        }
        Ok(())
    }

    /// The members a symbol still undefined can come from in MinGW: `f`
    /// for `__imp_f` (a local import), `__imp_v` for `v` (auto-import).
    fn mingw_lazies(&mut self) -> bool {
        let mut wanted = vec![];
        for (name, g) in &self.globals {
            if !matches!(g.def, Def::Undefined) || g.weak.is_some() {
                continue;
            }
            let other = match name.strip_prefix("__imp_") {
                Some(plain) => plain.to_string(),
                None => format!("__imp_{name}"),
            };
            if let Some(Global { def: Def::Lazy(a, m), .. }) = self.globals.get(&other) {
                wanted.push((other, *a, *m));
            }
        }
        for (other, a, m) in &wanted {
            self.global(other).def = Def::Undefined;
            self.queue.push_back((*a, *m));
        }
        !wanted.is_empty()
    }

    /// Where a symbol of a file goes.
    fn target(&self, f: usize, k: u32) -> Target {
        let file = &self.files[f];
        let Some(Some(s)) = file.coff.symbols.get(k as usize) else {
            return Target::Undefined(format!("symbol {k} of {}", file.name));
        };
        if !s.external() {
            return match s.section {
                i if i > 0 => Target::Section(f, i as usize - 1, s.value),
                -1 => Target::Absolute(s.value as u64),
                _ => Target::Undefined(s.name.clone()),
            };
        }
        self.resolve(&s.name, 0)
    }

    fn resolve(&self, name: &str, depth: usize) -> Target {
        let Some(g) = self.globals.get(name) else { return Target::Undefined(name.into()) };
        if depth > 32 {
            return Target::Undefined(name.into());
        }
        match &g.def {
            Def::Defined(f, k) => {
                let s = self.files[*f].coff.symbols[*k as usize].as_ref().expect("a symbol");
                match s.section {
                    -1 => Target::Absolute(s.value as u64),
                    i => Target::Section(*f, i as usize - 1, s.value),
                }
            }
            Def::Common(..) => Target::Common(name.into()),
            Def::Import(i) => Target::Import(*i),
            Def::Thunk(i) => Target::Thunk(*i),
            Def::Linker(s) => Target::Special(s.clone()),
            Def::Alias(other) => self.resolve(other, depth + 1),
            Def::Undefined | Def::Lazy(..) => match g.weak {
                Some((f, k)) => {
                    let s = self.files[f].coff.symbols[k as usize].as_ref();
                    match s {
                        Some(s) if s.external() => self.resolve(&s.name.clone(), depth + 1),
                        Some(_) => self.target(f, k),
                        None => Target::Undefined(name.into()),
                    }
                }
                None => Target::Undefined(name.into()),
            },
        }
    }
}

// --- Layout ------------------------------------------------------------------

/// The sections of the image, in their order.
const OUTPUTS: [&str; 5] = [".text", ".rdata", ".data", ".pdata", ".tls"];

/// The section of the image a section of an object goes to.
fn output_of(name: &str, flags: u32) -> String {
    let base = name.split('$').next().unwrap_or(name);
    let starts = |p: &str| base == p || base.starts_with(&format!("{p}."));
    if starts(".text") {
        ".text".into()
    } else if starts(".data") || starts(".bss") {
        ".data".into()
    } else if starts(".rdata")
        || starts(".rodata")
        || starts(".xdata")
        || [".idata", ".CRT", ".edata", ".00cfg", ".rdata_runtime_pseudo_reloc"].contains(&base)
        || starts(".ctors")
        || starts(".dtors")
    {
        ".rdata".into()
    } else if starts(".pdata") {
        // `.pdata.unlikely` too: GCC's cold parts of functions.
        ".pdata".into()
    } else if starts(".tls") {
        ".tls".into()
    } else if flags & coff::IMAGE_SCN_CNT_CODE != 0 {
        ".text".into()
    } else if flags & coff::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 || flags & coff::IMAGE_SCN_MEM_WRITE != 0 {
        ".data".into()
    } else if base.len() <= 8 && !base.is_empty() {
        base.into()
    } else {
        ".rdata".into()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SynthKind {
    /// The address relative to the image, in 4 bytes (8 with zeros above).
    Rva,
    /// A 64-bit address, which the loader moves.
    Abs64,
    /// `adrp x16, slot; ldr x16, [x16, lo12]` at the offset.
    A64Thunk,
    /// The displacement of `jmp [rip + slot]`, whose field ends 4 bytes on.
    X64Rel32,
}

enum Content {
    Input(usize, usize),
    Bytes(Vec<u8>),
    /// Uninitialized data, of an input section (file, section) or of a common symbol.
    Zeros(Option<(usize, usize)>),
}

struct Piece {
    out: String,
    /// Sorted by (group, sub, order).
    group: String,
    sub: String,
    order: usize,
    align: u32,
    size: u32,
    content: Content,
    relocs: Vec<(u32, SynthKind, Target)>,
}

/// The last place in an order of strings.
const LAST: &str = "\u{10ffff}";

/// The place of a section of an object among its section of the image.
fn group_of(name: &str, file_key: &str) -> (String, String) {
    for list in [".ctors", ".dtors"] {
        if name == list || name.starts_with(&format!("{list}.")) {
            return (list.into(), format!("1{name}"));
        }
    }
    if name.starts_with(".idata$") {
        return (name.into(), file_key.into());
    }
    // The sections of one function or variable of GCC and clang
    // (`.text$f`): in the order of the objects, as `.text`.
    for base in [".text", ".data", ".rdata", ".pdata", ".xdata", ".bss"] {
        if name.strip_prefix(base).is_some_and(|rest| rest.starts_with('$')) {
            return (base.into(), String::new());
        }
    }
    (name.into(), String::new())
}

fn word_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn put_word(b: &mut [u8], at: usize, w: u32) {
    b[at..at + 4].copy_from_slice(&w.to_le_bytes());
}

/// Links objects and archives into an executable.
pub fn link(inputs: &[Input], options: &Options) -> Result<Linked> {
    let mut l = Linker {
        machine: 0,
        archives: vec![],
        files: vec![],
        globals: HashMap::new(),
        imports: vec![],
        comdats: HashMap::new(),
        queue: Default::default(),
        loaded: vec![],
        alternates: vec![],
        guard_cf: false,
    };
    l.reference(&options.entry);
    for (name, special) in [
        ("__ImageBase", Special::ImageBase),
        ("__image_base__", Special::ImageBase),
        ("__CTOR_LIST__", Special::CtorList),
        ("__DTOR_LIST__", Special::DtorList),
        // libmingw32's pseudo-reloc-list.o has empty fallbacks of these: the
        // table is the linker's, as with ld.lld.
        ("__RUNTIME_PSEUDO_RELOC_LIST__", Special::PseudoList),
        ("__RUNTIME_PSEUDO_RELOC_LIST_END__", Special::PseudoEnd),
    ] {
        l.global(name).def = Def::Linker(special);
    }
    for input in inputs {
        if archive::is_archive(input.bytes) {
            l.add_archive(input.name, input.bytes)?;
        } else {
            l.add_member(input.name, input.name.to_string(), input.bytes)?;
            l.drain()?;
        }
    }
    // The load configuration of the C run-time, which no code names, is
    // linked when a library has it (as ld.lld links it).
    if matches!(l.globals.get("_load_config_used").map(|g| &g.def), Some(Def::Lazy(..))) {
        l.reference("_load_config_used");
    }
    loop {
        l.drain()?;
        if !l.mingw_lazies() {
            break;
        }
    }
    let arch = match l.machine {
        coff::IMAGE_FILE_MACHINE_AMD64 => Arch::X86_64,
        coff::IMAGE_FILE_MACHINE_ARM64 => Arch::Aarch64,
        _ => return Err(Error("nothing to link: no object names its machine".into())),
    };
    let x64 = arch == Arch::X86_64;
    // What is still undefined: the linker's own symbols, the alternate
    // names, the local imports and auto-imports.
    for (a, b) in l.alternates.clone() {
        if matches!(l.globals.get(&a).map(|g| &g.def), None | Some(Def::Undefined | Def::Lazy(..))) {
            l.global(&a).def = Def::Alias(b);
        }
    }
    let undefined: Vec<String> = l
        .globals
        .iter()
        .filter(|(_, g)| matches!(g.def, Def::Undefined) && g.weak.is_none())
        .map(|(n, _)| n.clone())
        .collect();
    for name in undefined {
        let special = match name.as_str() {
            "__guard_flags" => Some(Special::Absolute(if l.guard_cf { IMAGE_GUARD_CF_INSTRUMENTED } else { 0 })),
            n if n.starts_with("__guard_") && (n.ends_with("_table") || n.ends_with("_count")) => {
                Some(Special::Absolute(0))
            }
            n => match n.strip_prefix("__imp_") {
                Some(plain) if !matches!(l.resolve(plain, 0), Target::Undefined(_)) => {
                    Some(Special::LocalImport(plain.to_string()))
                }
                Some(_) => None,
                None => {
                    let imp = format!("__imp_{n}");
                    (!matches!(l.resolve(&imp, 0), Target::Undefined(_))).then_some(Special::AutoImport(imp))
                }
            },
        };
        if let Some(s) = special {
            l.global(&name).def = Def::Linker(s);
        }
    }

    // The sections in the image: those nothing removes, but the COMDAT ones
    // nothing reaches.
    let mut live: Vec<Vec<bool>> = l.files.iter().map(|f| vec![false; f.coff.sections.len()]).collect();
    let mut children: HashMap<(usize, usize), Vec<usize>> = HashMap::new();
    for (fi, f) in l.files.iter().enumerate() {
        for (i, p) in f.parent.iter().enumerate() {
            if let Some(p) = p {
                children.entry((fi, *p)).or_default().push(i);
            }
        }
    }
    let mut work: Vec<(usize, usize)> = vec![];
    let mut used_imports: HashSet<usize> = HashSet::new();
    let mut used_thunks: HashSet<usize> = HashSet::new();
    let mut commons: Vec<String> = vec![];
    let mut specials: Vec<Special> = vec![];
    let mut undefined: Vec<(String, String)> = vec![];
    let mark = |t: &Target,
                work: &mut Vec<(usize, usize)>,
                used_imports: &mut HashSet<usize>,
                used_thunks: &mut HashSet<usize>,
                commons: &mut Vec<String>,
                specials: &mut Vec<Special>| match t {
        Target::Section(f, s, _) => work.push((*f, *s)),
        Target::Import(i) => {
            used_imports.insert(*i);
        }
        Target::Thunk(i) => {
            used_imports.insert(*i);
            used_thunks.insert(*i);
        }
        Target::Common(n) if !commons.contains(n) => commons.push(n.clone()),
        Target::Special(s) if !specials.contains(s) => specials.push(s.clone()),
        _ => {}
    };
    for (fi, f) in l.files.iter().enumerate() {
        for (i, _) in f.coff.sections.iter().enumerate() {
            if f.keep[i] && !f.comdat[i] && f.parent[i].is_none() {
                work.push((fi, i));
            }
        }
    }
    let roots: Vec<Target> =
        [options.entry.as_str(), "_tls_used", "_load_config_used"].iter().map(|n| l.resolve(n, 0)).collect();
    if let Target::Undefined(_) = roots[0] {
        return Err(Error(format!("undefined symbol: {} (the entry)", options.entry)));
    }
    for t in &roots {
        mark(t, &mut work, &mut used_imports, &mut used_thunks, &mut commons, &mut specials);
    }
    // What a special symbol leads to, once it is marked.
    let mut followed: HashSet<String> = HashSet::new();
    loop {
        while let Some((f, s)) = work.pop() {
            if live[f][s] || !l.files[f].keep[s] {
                continue;
            }
            live[f][s] = true;
            for &c in children.get(&(f, s)).into_iter().flatten() {
                work.push((f, c));
            }
            for r in &l.files[f].coff.sections[s].relocs {
                let t = l.target(f, r.symbol);
                if let Target::Undefined(n) = &t {
                    undefined.push((n.clone(), l.files[f].name.clone()));
                }
                mark(&t, &mut work, &mut used_imports, &mut used_thunks, &mut commons, &mut specials);
            }
        }
        // A local import keeps what it points to; an auto-import its
        // `__imp_`.
        let mut more = false;
        for s in specials.clone() {
            let name = match &s {
                Special::LocalImport(n) | Special::AutoImport(n) => n.clone(),
                _ => continue,
            };
            if followed.insert(name.clone()) {
                let t = l.resolve(&name, 0);
                mark(&t, &mut work, &mut used_imports, &mut used_thunks, &mut commons, &mut specials);
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    if !undefined.is_empty() {
        undefined.sort();
        undefined.dedup_by(|a, b| a.0 == b.0);
        let list: Vec<String> = undefined.iter().take(20).map(|(n, by)| format!("{n} (referenced by {by})")).collect();
        let more =
            if undefined.len() > 20 { format!("\n... and {} more", undefined.len() - 20) } else { String::new() };
        return Err(Error(format!("undefined symbols:\n{}{more}", list.join("\n"))));
    }

    // Auto-imports: a `.refptr.v` of one address becomes the address the
    // loader writes; the others are relocated by the C run-time.
    let mut redirected: HashMap<(usize, usize), Target> = HashMap::new();
    let mut auto_imported: Vec<String> = vec![];
    for (f, file) in l.files.iter().enumerate() {
        for (s, section) in file.coff.sections.iter().enumerate() {
            if !live[f][s] {
                continue;
            }
            for r in &section.relocs {
                let Target::Special(Special::AutoImport(imp)) = l.target(f, r.symbol) else { continue };
                let name = imp.trim_start_matches("__imp_").to_string();
                if !auto_imported.contains(&name) {
                    auto_imported.push(name.clone());
                }
                let plain = section.name.trim_start_matches(".rdata$").trim_start_matches(".data$");
                let abs64 = r.kind == if x64 { AMD64_ADDR64 } else { ARM64_ADDR64 };
                if plain.starts_with(".refptr.")
                    && section.size == 8
                    && section.relocs.len() == 1
                    && r.offset == 0
                    && abs64
                {
                    redirected.insert((f, s), l.resolve(&imp, 0));
                    continue;
                }
                let data = x64 && [AMD64_ADDR64, AMD64_ADDR32, AMD64_REL32].contains(&r.kind)
                    || !x64 && [ARM64_ADDR64, ARM64_ADDR32].contains(&r.kind);
                if !data {
                    return Err(Error(format!(
                        "{}: {name} of a library is read by code (relocation {} in {}): it must be declared with \
                         __declspec(dllimport)",
                        file.name, r.kind, section.name
                    )));
                }
            }
        }
    }

    // The pieces of the image: the live sections, then what the linker adds.
    let mut pieces: Vec<Piece> = vec![];
    let mut piece_of: HashMap<(usize, usize), usize> = HashMap::new();
    let mut order = 0;
    for (f, file) in l.files.iter().enumerate() {
        for (s, section) in file.coff.sections.iter().enumerate() {
            if !live[f][s] || redirected.contains_key(&(f, s)) {
                continue;
            }
            let out = output_of(&section.name, section.flags);
            let (group, sub) = group_of(&section.name, &file.key);
            let (group, sub) =
                if section.uninitialized() && out == ".data" { (format!("{LAST}{group}"), sub) } else { (group, sub) };
            let content = if section.uninitialized() { Content::Zeros(Some((f, s))) } else { Content::Input(f, s) };
            piece_of.insert((f, s), pieces.len());
            pieces.push(Piece {
                out,
                group,
                sub,
                order,
                align: section.align(),
                size: section.size,
                content,
                relocs: vec![],
            });
            order += 1;
        }
    }
    let add = |pieces: &mut Vec<Piece>, out: &str, group: &str, sub: &str, align: u32, content: Content, size: u32| {
        pieces.push(Piece {
            out: out.into(),
            group: group.into(),
            sub: sub.into(),
            order: usize::MAX,
            align,
            size,
            content,
            relocs: vec![],
        });
        pieces.len() - 1
    };
    // The common symbols, at the end of `.data`.
    let mut common_piece: HashMap<String, usize> = HashMap::new();
    for name in &commons {
        let Some(Def::Common(_, _, size)) = l.globals.get(name).map(|g| &g.def) else { continue };
        let align = (*size).next_power_of_two().clamp(1, 32);
        let p = add(&mut pieces, ".data", &format!("{LAST}{LAST}"), name, align, Content::Zeros(None), *size);
        common_piece.insert(name.clone(), p);
    }
    // The lists of constructors and destructors: -1, the addresses, 0.
    let mut list_piece: HashMap<&str, (usize, usize)> = HashMap::new();
    for (list, special) in [(".ctors", Special::CtorList), (".dtors", Special::DtorList)] {
        if specials.contains(&special) {
            let head = add(&mut pieces, ".rdata", list, "0", 8, Content::Bytes(vec![0xff; 8]), 8);
            let tail = add(&mut pieces, ".rdata", list, "2", 8, Content::Bytes(vec![0; 8]), 8);
            list_piece.insert(list, (head, tail));
        }
    }
    // The local imports: a pointer to the function.
    let mut local_piece: HashMap<String, usize> = HashMap::new();
    for s in &specials {
        if let Special::LocalImport(name) = s {
            let p = add(&mut pieces, ".rdata", &format!(".rdata{LAST}"), name, 8, Content::Bytes(vec![0; 8]), 8);
            pieces[p].relocs.push((0, SynthKind::Abs64, l.resolve(name, 0)));
            local_piece.insert(name.clone(), p);
        }
    }
    // The import tables of the short import objects, after those of GNU:
    // for each library in the order of their first import, its symbols by
    // name.
    let mut dlls: Vec<(String, Vec<usize>)> = vec![];
    let mut used: Vec<usize> = used_imports.iter().copied().collect();
    used.sort();
    for i in used {
        let dll = &l.imports[i].dll;
        match dlls.iter_mut().find(|(d, _)| d.eq_ignore_ascii_case(dll)) {
            Some((_, list)) => list.push(i),
            None => dlls.push((dll.clone(), vec![i])),
        }
    }
    for (_, list) in &mut dlls {
        list.sort_by(|&a, &b| l.imports[a].symbol.cmp(&l.imports[b].symbol));
    }
    let mut slot_of: HashMap<usize, (usize, u32)> = HashMap::new();
    let mut thunk_of: HashMap<usize, (usize, u32)> = HashMap::new();
    let has_gnu_idata = pieces.iter().any(|p| p.group.starts_with(".idata$"));
    let mut import_pieces = None;
    if !dlls.is_empty() || has_gnu_idata {
        let entries: usize = dlls.iter().map(|(_, list)| list.len() + 1).sum();
        let dirs = add(&mut pieces, ".rdata", ".idata$2", LAST, 4, Content::Bytes(vec![0; 20 * (dlls.len() + 1)]), 0);
        let lookup = add(&mut pieces, ".rdata", ".idata$4", LAST, 8, Content::Bytes(vec![0; 8 * entries]), 0);
        let address = add(&mut pieces, ".rdata", ".idata$5", LAST, 8, Content::Bytes(vec![0; 8 * entries]), 0);
        let mut hints = vec![];
        let mut names = vec![];
        let mut hint_relocs = vec![];
        let mut slot = 0u32;
        let mut dir_relocs = vec![];
        for (d, (dll, list)) in dlls.iter().enumerate() {
            let first = slot;
            for &i in list {
                let imp = &l.imports[i];
                match &imp.name {
                    ImportName::Ordinal(n) => {
                        for p in [lookup, address] {
                            if let Content::Bytes(b) = &mut pieces[p].content {
                                b[8 * slot as usize..8 * slot as usize + 8]
                                    .copy_from_slice(&(1u64 << 63 | *n as u64).to_le_bytes());
                            }
                        }
                    }
                    ImportName::Name(name) => {
                        let at = hints.len() as u32;
                        hints.extend_from_slice(&imp.hint.to_le_bytes());
                        hints.extend_from_slice(name.as_bytes());
                        hints.push(0);
                        hints.resize(hints.len().next_multiple_of(2), 0);
                        hint_relocs.push((8 * slot, at));
                    }
                }
                slot_of.insert(i, (address, 8 * slot));
                slot += 1;
            }
            slot += 1;
            let name_at = names.len() as u32;
            names.extend_from_slice(dll.as_bytes());
            names.push(0);
            names.resize(names.len().next_multiple_of(2), 0);
            dir_relocs.push((20 * d as u32, lookup, 8 * first, name_at, address));
        }
        let hint_piece = add(&mut pieces, ".rdata", ".idata$6", LAST, 2, Content::Bytes(hints), 0);
        let name_piece = add(&mut pieces, ".rdata", ".idata$7", LAST, 2, Content::Bytes(names), 0);
        for (field, at) in hint_relocs {
            pieces[lookup].relocs.push((field, SynthKind::Rva, Target::Piece(hint_piece, at)));
            pieces[address].relocs.push((field, SynthKind::Rva, Target::Piece(hint_piece, at)));
        }
        for (entry, lookup, first, name_at, address) in dir_relocs {
            pieces[dirs].relocs.push((entry, SynthKind::Rva, Target::Piece(lookup, first)));
            pieces[dirs].relocs.push((entry + 12, SynthKind::Rva, Target::Piece(name_piece, name_at)));
            pieces[dirs].relocs.push((entry + 16, SynthKind::Rva, Target::Piece(address, first)));
        }
        import_pieces = Some(dirs);
        // The jumps of the functions.
        let mut thunks: Vec<usize> = used_thunks.iter().copied().collect();
        thunks.sort();
        if !thunks.is_empty() {
            let size = if x64 { 8 } else { 12 };
            let mut code = vec![];
            let mut relocs = vec![];
            for (n, &i) in thunks.iter().enumerate() {
                let at = (size * n) as u32;
                let (p, slot) = slot_of[&i];
                if x64 {
                    code.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0, 0xcc, 0xcc]);
                    relocs.push((at + 2, SynthKind::X64Rel32, Target::Piece(p, slot)));
                } else {
                    for word in [0x9000_0010u32, 0xf940_0210, 0xd61f_0200] {
                        code.extend_from_slice(&word.to_le_bytes());
                    }
                    relocs.push((at, SynthKind::A64Thunk, Target::Piece(p, slot)));
                }
                thunk_of.insert(i, (usize::MAX, at));
            }
            let p = add(&mut pieces, ".text", &format!(".text{LAST}"), "", 8, Content::Bytes(code), 0);
            pieces[p].relocs = relocs;
            for v in thunk_of.values_mut() {
                v.0 = p;
            }
        }
    }
    // The runtime pseudo relocations: found once the addresses are known,
    // but their table needs its room now.
    let mut pseudo: Vec<(usize, u32, u16, String)> = vec![];
    for (f, file) in l.files.iter().enumerate() {
        for (s, section) in file.coff.sections.iter().enumerate() {
            if !live[f][s] || redirected.contains_key(&(f, s)) {
                continue;
            }
            for r in &section.relocs {
                if let Target::Special(Special::AutoImport(imp)) = l.target(f, r.symbol) {
                    pseudo.push((piece_of[&(f, s)], r.offset, r.kind, imp));
                }
            }
        }
    }
    // The table of runtime pseudo relocations (version 2); empty when there
    // are none, so that both bounds name the same place.
    let pseudo_piece = {
        let mut table = vec![0u8; if pseudo.is_empty() { 0 } else { 12 + 12 * pseudo.len() }];
        if !pseudo.is_empty() {
            put_word(&mut table, 8, 1);
        }
        let p = add(&mut pieces, ".rdata", ".rdata_runtime_pseudo_reloc", "", 4, Content::Bytes(table), 0);
        for (n, (piece, offset, kind, imp)) in pseudo.iter().enumerate() {
            let at = 12 + 12 * n as u32;
            let bits = match *kind {
                k if x64 && k == AMD64_ADDR64 || !x64 && k == ARM64_ADDR64 => 64,
                _ => 32,
            };
            if let Content::Bytes(b) = &mut pieces[p].content {
                put_word(b, at as usize + 8, bits);
            }
            let slot = l.resolve(imp, 0);
            pieces[p].relocs.push((at, SynthKind::Rva, slot));
            pieces[p].relocs.push((at + 4, SynthKind::Rva, Target::Piece(*piece, *offset)));
        }
        p
    };
    for p in &mut pieces {
        if p.size == 0
            && let Content::Bytes(b) = &p.content
        {
            p.size = b.len() as u32;
        }
    }

    // The sections of the image and where each piece is.
    let mut outs: Vec<String> = OUTPUTS.iter().map(|s| s.to_string()).collect();
    for p in &pieces {
        if !outs.contains(&p.out) {
            outs.push(p.out.clone());
        }
    }
    let mut placed: Vec<(u32, u32)> = vec![(0, 0); pieces.len()]; // (section, offset)
    let mut sections: Vec<ImageSection> = vec![];
    let mut section_of_out: Vec<Option<usize>> = vec![None; outs.len()];
    let mut rva = 0x1000u32;
    let pad = if x64 { 0xcc } else { 0 };
    for (o, out) in outs.iter().enumerate() {
        let mut members: Vec<usize> = (0..pieces.len()).filter(|&p| &pieces[p].out == out).collect();
        if members.is_empty() {
            continue;
        }
        members.sort_by(|&a, &b| {
            let (pa, pb) = (&pieces[a], &pieces[b]);
            (&pa.group, &pa.sub, pa.order).cmp(&(&pb.group, &pb.sub, pb.order))
        });
        let mut data: Vec<u8> = vec![];
        let mut end = 0u64;
        let code = out == ".text";
        let mut flags = match out.as_str() {
            ".text" => coff::IMAGE_SCN_CNT_CODE | coff::IMAGE_SCN_MEM_EXECUTE | coff::IMAGE_SCN_MEM_READ,
            ".data" | ".tls" => {
                coff::IMAGE_SCN_CNT_INITIALIZED_DATA | coff::IMAGE_SCN_MEM_READ | coff::IMAGE_SCN_MEM_WRITE
            }
            _ => coff::IMAGE_SCN_CNT_INITIALIZED_DATA | coff::IMAGE_SCN_MEM_READ,
        };
        for &p in &members {
            let piece = &pieces[p];
            let at = end.next_multiple_of(piece.align.max(1) as u64);
            placed[p] = (sections.len() as u32, at as u32);
            end = at + piece.size as u64;
            match &piece.content {
                Content::Zeros(_) => {}
                Content::Bytes(b) => {
                    data.resize(at as usize, if code { pad } else { 0 });
                    data.extend_from_slice(b);
                }
                Content::Input(f, s) => {
                    let section = &l.files[*f].coff.sections[*s];
                    data.resize(at as usize, if code { pad } else { 0 });
                    data.extend_from_slice(section.data);
                    data.resize(end as usize, 0);
                    if !OUTPUTS.contains(&out.as_str()) {
                        flags |= section.flags
                            & (coff::IMAGE_SCN_MEM_WRITE | coff::IMAGE_SCN_MEM_EXECUTE | coff::IMAGE_SCN_CNT_CODE);
                    }
                }
            }
            if end > 1 << 31 {
                return Err(Error(format!("{out} is larger than 2 GiB")));
            }
        }
        let zeros = (end - data.len() as u64) as u32;
        section_of_out[o] = Some(sections.len());
        sections.push(ImageSection { name: out.clone(), flags, rva, data, zeros });
        rva = rva
            .checked_add((end as u32).next_multiple_of(0x1000).max(0x1000))
            .ok_or_else(|| Error("the image is larger than 4 GiB".into()))?;
    }
    let image_base = pe::IMAGE_BASE;
    let rvas: Vec<u32> = placed.iter().map(|&(s, at)| sections[s as usize].rva + at).collect();
    let spans: Vec<(u32, u32)> = sections.iter().map(|s| (s.rva, (s.data.len() as u32 + s.zeros).max(1))).collect();
    let piece_rva = |p: usize| rvas[p];
    // The address of a target, relative to the image, or absolute.
    enum Addr {
        Rva(u32),
        Absolute(u64),
    }
    let addr = |t: &Target| -> Result<Addr> {
        Ok(match t {
            Target::Section(f, s, off) => match redirected.get(&(*f, *s)) {
                Some(Target::Import(i)) => {
                    let (p, at) = slot_of[i];
                    Addr::Rva(piece_rva(p) + at + off)
                }
                Some(Target::Section(gf, gs, goff)) => Addr::Rva(piece_rva(piece_of[&(*gf, *gs)]) + goff + off),
                Some(other) => return Err(Error(format!("an import through {other:?}"))),
                None => {
                    let p = piece_of.get(&(*f, *s)).ok_or_else(|| {
                        Error(format!(
                            "{}: a symbol of a section left out ({})",
                            l.files[*f].name, l.files[*f].coff.sections[*s].name
                        ))
                    })?;
                    Addr::Rva(piece_rva(*p) + off)
                }
            },
            Target::Absolute(v) => Addr::Absolute(*v),
            Target::Piece(p, off) => Addr::Rva(piece_rva(*p) + off),
            Target::Common(n) => Addr::Rva(piece_rva(common_piece[n])),
            Target::Import(i) => {
                let (p, at) = slot_of[i];
                Addr::Rva(piece_rva(p) + at)
            }
            Target::Thunk(i) => {
                let (p, at) = thunk_of[i];
                Addr::Rva(piece_rva(p) + at)
            }
            Target::Special(s) => match s {
                Special::ImageBase => Addr::Rva(0),
                Special::CtorList => Addr::Rva(piece_rva(list_piece[".ctors"].0)),
                Special::DtorList => Addr::Rva(piece_rva(list_piece[".dtors"].0)),
                Special::PseudoList => Addr::Rva(piece_rva(pseudo_piece)),
                Special::PseudoEnd => Addr::Rva(piece_rva(pseudo_piece) + pieces[pseudo_piece].size),
                Special::Absolute(v) => Addr::Absolute(*v),
                Special::LocalImport(n) => Addr::Rva(piece_rva(local_piece[n])),
                Special::AutoImport(imp) => match l.resolve(imp, 0) {
                    Target::Import(i) => {
                        let (p, at) = slot_of[&i];
                        Addr::Rva(piece_rva(p) + at)
                    }
                    Target::Section(f, s, off) => Addr::Rva(piece_rva(piece_of[&(f, s)]) + off),
                    other => return Err(Error(format!("{imp}: an import through {other:?}"))),
                },
            },
            Target::Undefined(n) => return Err(Error(format!("undefined symbol: {n}"))),
        })
    };
    let section_index_of = |t: &Target| -> Option<(usize, u32)> {
        let rva = match addr(t).ok()? {
            Addr::Rva(r) => r,
            Addr::Absolute(_) => return None,
        };
        spans.iter().position(|&(start, size)| (start..start + size).contains(&rva)).map(|i| (i, spans[i].0))
    };
    let va = |a: &Addr| match a {
        Addr::Rva(r) => image_base + *r as u64,
        Addr::Absolute(v) => *v,
    };

    // Relocations.
    let mut based: Vec<(u32, u16)> = vec![];
    for (p, piece) in pieces.iter().enumerate() {
        let (si, at) = (placed[p].0 as usize, placed[p].1 as usize);
        let section_rva = sections[si].rva;
        match &piece.content {
            Content::Input(f, s) => {
                let section = &l.files[*f].coff.sections[*s];
                for r in &section.relocs {
                    let t = l.target(*f, r.symbol);
                    let a = addr(&t)?;
                    let relocatable = matches!(a, Addr::Rva(_));
                    let s_va = va(&a);
                    let field = at + r.offset as usize;
                    let place_rva = section_rva + field as u32;
                    let place = image_base + place_rva as u64;
                    let name = || {
                        let file = &l.files[*f];
                        let sym = file
                            .coff
                            .symbols
                            .get(r.symbol as usize)
                            .cloned()
                            .flatten()
                            .map(|s| s.name)
                            .unwrap_or_default();
                        format!("{} ({} of {})", sym, section.name, file.name)
                    };
                    let bytes = &mut sections[si].data;
                    let width = match (x64, r.kind) {
                        (true, AMD64_ADDR64) | (false, ARM64_ADDR64) => 8,
                        (true, AMD64_SECTION) | (false, ARM64_SECTION) => 2,
                        _ => 4,
                    };
                    if field + width > bytes.len() || r.offset as usize + width > section.size as usize {
                        return Err(Error(format!("{}: a relocation outside its section", name())));
                    }
                    let out_of_range = || Error(format!("{}: relocation {} out of range", name(), r.kind));
                    let sec = |t: &Target| section_index_of(t);
                    if x64 {
                        match r.kind {
                            0 => {}
                            AMD64_ADDR64 => {
                                let a = u64::from_le_bytes(bytes[field..field + 8].try_into().expect("8 bytes"));
                                bytes[field..field + 8].copy_from_slice(&s_va.wrapping_add(a).to_le_bytes());
                                if relocatable {
                                    based.push((place_rva, IMAGE_REL_BASED_DIR64));
                                }
                            }
                            AMD64_ADDR32 => {
                                let v = s_va.wrapping_add(word_at(bytes, field) as i32 as i64 as u64);
                                let v = u32::try_from(v).map_err(|_| out_of_range())?;
                                put_word(bytes, field, v);
                                if relocatable {
                                    based.push((place_rva, IMAGE_REL_BASED_HIGHLOW));
                                }
                            }
                            AMD64_ADDR32NB => {
                                let v = s_va
                                    .wrapping_sub(image_base)
                                    .wrapping_add(word_at(bytes, field) as i32 as i64 as u64);
                                put_word(bytes, field, v as u32);
                            }
                            AMD64_REL32..=AMD64_REL32_5 => {
                                let extra = (r.kind - AMD64_REL32) as i64;
                                let v = s_va as i64 + word_at(bytes, field) as i32 as i64 - (place as i64 + 4 + extra);
                                // A weak function nothing defines is at 0,
                                // out of reach: its call is not made (the
                                // code tests its address first), and the
                                // displacement wraps, as other linkers
                                // write it.
                                let v =
                                    if relocatable { i32::try_from(v).map_err(|_| out_of_range())? } else { v as i32 };
                                put_word(bytes, field, v as u32);
                            }
                            AMD64_SECTION => {
                                let (i, _) = sec(&t).ok_or_else(out_of_range)?;
                                bytes[field..field + 2].copy_from_slice(&(i as u16 + 1).to_le_bytes());
                            }
                            AMD64_SECREL => {
                                let (_, start) = sec(&t).ok_or_else(out_of_range)?;
                                let v = (s_va - image_base - start as u64) as u32;
                                let old = word_at(bytes, field);
                                put_word(bytes, field, v.wrapping_add(old));
                            }
                            k => return Err(Error(format!("{}: relocation {k} of x86-64 is not supported", name()))),
                        }
                    } else {
                        let w = word_at(bytes, field);
                        let imm12 = |w: u32| (w >> 10) & 0xfff;
                        let with12 = |w: u32, v: u32| (w & !(0xfff << 10)) | ((v & 0xfff) << 10);
                        // The scale of a load or store: its size, 16 for q.
                        let scale = |w: u32| if w & 0x0480_0000 == 0x0480_0000 { 4 } else { w >> 30 };
                        match r.kind {
                            0 => {}
                            ARM64_ADDR64 => {
                                let a = u64::from_le_bytes(bytes[field..field + 8].try_into().expect("8 bytes"));
                                bytes[field..field + 8].copy_from_slice(&s_va.wrapping_add(a).to_le_bytes());
                                if relocatable {
                                    based.push((place_rva, IMAGE_REL_BASED_DIR64));
                                }
                            }
                            ARM64_ADDR32 => {
                                let v = s_va.wrapping_add(w as i32 as i64 as u64);
                                put_word(bytes, field, u32::try_from(v).map_err(|_| out_of_range())?);
                                if relocatable {
                                    based.push((place_rva, IMAGE_REL_BASED_HIGHLOW));
                                }
                            }
                            ARM64_ADDR32NB => {
                                put_word(bytes, field, (s_va.wrapping_sub(image_base) as u32).wrapping_add(w));
                            }
                            ARM64_REL32 => {
                                let v = s_va as i64 + w as i32 as i64 - (place as i64 + 4);
                                put_word(bytes, field, i32::try_from(v).map_err(|_| out_of_range())? as u32);
                            }
                            ARM64_BRANCH26 | ARM64_BRANCH19 | ARM64_BRANCH14 => {
                                let (bits, shift) = match r.kind {
                                    ARM64_BRANCH26 => (26, 0),
                                    ARM64_BRANCH19 => (19, 5),
                                    _ => (14, 5),
                                };
                                let mask = ((1u32 << bits) - 1) << shift;
                                let old = (((w & mask) >> shift) as i32) << (32 - bits) >> (32 - bits);
                                let v = s_va as i64 + 4 * old as i64 - place as i64;
                                if v % 4 != 0 || v < -(1 << (bits + 1)) || v >= 1 << (bits + 1) {
                                    return Err(out_of_range());
                                }
                                put_word(bytes, field, (w & !mask) | ((((v >> 2) as u32) << shift) & mask));
                            }
                            ARM64_PAGEBASE_REL21 | ARM64_REL21 => {
                                let old = ((w >> 29) & 3) | ((w >> 3) & 0x1f_fffc);
                                let old = (old as i32) << 11 >> 11;
                                let target = s_va.wrapping_add(old as i64 as u64);
                                let v = if r.kind == ARM64_PAGEBASE_REL21 {
                                    ((target >> 12) as i64) - ((place >> 12) as i64)
                                } else {
                                    target as i64 - place as i64
                                };
                                if !(-(1 << 20)..1 << 20).contains(&v) {
                                    return Err(out_of_range());
                                }
                                let v = v as u32;
                                put_word(
                                    bytes,
                                    field,
                                    (w & 0x9f00_001f) | ((v & 3) << 29) | (((v >> 2) & 0x7_ffff) << 5),
                                );
                            }
                            ARM64_PAGEOFFSET_12A => {
                                put_word(bytes, field, with12(w, imm12(w) + (s_va & 0xfff) as u32));
                            }
                            ARM64_PAGEOFFSET_12L => {
                                let lo = (s_va & 0xfff) as u32;
                                let shift = scale(w);
                                if lo & ((1 << shift) - 1) != 0 {
                                    return Err(Error(format!(
                                        "{}: a load or store of an address not aligned",
                                        name()
                                    )));
                                }
                                put_word(bytes, field, with12(w, imm12(w) + (lo >> shift)));
                            }
                            ARM64_SECREL | ARM64_SECREL_LOW12A | ARM64_SECREL_HIGH12A | ARM64_SECREL_LOW12L => {
                                let (_, start) = sec(&t).ok_or_else(out_of_range)?;
                                let off = (s_va - image_base) as u32 - start;
                                match r.kind {
                                    ARM64_SECREL => put_word(bytes, field, off.wrapping_add(w)),
                                    ARM64_SECREL_LOW12A => put_word(bytes, field, with12(w, imm12(w) + (off & 0xfff))),
                                    ARM64_SECREL_HIGH12A => {
                                        put_word(bytes, field, with12(w, imm12(w) + ((off >> 12) & 0xfff)))
                                    }
                                    _ => {
                                        let shift = scale(w);
                                        put_word(bytes, field, with12(w, imm12(w) + ((off & 0xfff) >> shift)))
                                    }
                                }
                            }
                            ARM64_SECTION => {
                                let (i, _) = sec(&t).ok_or_else(out_of_range)?;
                                bytes[field..field + 2].copy_from_slice(&(i as u16 + 1).to_le_bytes());
                            }
                            k => return Err(Error(format!("{}: relocation {k} of ARM64 is not supported", name()))),
                        }
                    }
                }
            }
            Content::Bytes(_) => {
                for (offset, kind, t) in &piece.relocs {
                    let a = addr(t)?;
                    let field = at + *offset as usize;
                    let place_rva = section_rva + field as u32;
                    let bytes = &mut sections[si].data;
                    match kind {
                        SynthKind::Rva => {
                            let Addr::Rva(r) = a else { return Err(Error("an absolute address in a table".into())) };
                            put_word(bytes, field, r);
                        }
                        SynthKind::Abs64 => {
                            bytes[field..field + 8].copy_from_slice(&va(&a).to_le_bytes());
                            if matches!(a, Addr::Rva(_)) {
                                based.push((place_rva, IMAGE_REL_BASED_DIR64));
                            }
                        }
                        SynthKind::X64Rel32 => {
                            let v = va(&a) as i64 - (image_base as i64 + place_rva as i64 + 4);
                            put_word(bytes, field, v as i32 as u32);
                        }
                        SynthKind::A64Thunk => {
                            let target = va(&a);
                            let place = image_base + place_rva as u64;
                            let page = ((target >> 12) as i64 - (place >> 12) as i64) as u32;
                            let w = word_at(bytes, field);
                            put_word(
                                bytes,
                                field,
                                (w & 0x9f00_001f) | ((page & 3) << 29) | (((page >> 2) & 0x7_ffff) << 5),
                            );
                            let w = word_at(bytes, field + 4);
                            put_word(bytes, field + 4, w | ((((target & 0xfff) >> 3) as u32) << 10));
                        }
                    }
                }
            }
            Content::Zeros(_) => {}
        }
    }
    // `.pdata`, in the order of the functions.
    let mut directories = [(0u32, 0u32); 16];
    if let Some(i) = section_of_out[3] {
        let entry = if x64 { 12 } else { 8 };
        let s = &mut sections[i];
        let mut entries: Vec<Vec<u8>> = s.data.chunks(entry).map(|c| c.to_vec()).collect();
        entries.sort_by_key(|e| word_at(e, 0));
        s.data = entries.concat();
        directories[3] = (s.rva, s.data.len() as u32);
    }
    if let Some(dirs) = import_pieces {
        // From the first piece of `.idata$2` to the end of `.idata$3`, or
        // of `.idata$2`; the addresses, `.idata$5`.
        let span = |group: &str| -> Option<(u32, u32)> {
            let ps: Vec<usize> = (0..pieces.len()).filter(|&p| pieces[p].group == group).collect();
            let start = ps.iter().map(|&p| piece_rva(p)).min()?;
            let end = ps.iter().map(|&p| piece_rva(p) + pieces[p].size).max()?;
            Some((start, end))
        };
        let (start, end2) = span(".idata$2").unwrap_or((piece_rva(dirs), piece_rva(dirs) + pieces[dirs].size));
        let end = span(".idata$3").map_or(end2, |(_, e)| e.max(end2));
        directories[1] = (start, end - start);
        if let Some((s, e)) = span(".idata$5") {
            directories[12] = (s, e - s);
        }
    }
    let rva_of_symbol = |name: &str| match l.resolve(name, 0) {
        Target::Undefined(_) => None,
        t => match addr(&t) {
            Ok(Addr::Rva(r)) => Some(r),
            _ => None,
        },
    };
    if let Some(r) = rva_of_symbol("_tls_used") {
        // IMAGE_TLS_DIRECTORY64; its characteristics say the alignment of
        // the variables, the largest of the pieces of `.tls`.
        directories[9] = (r, 40);
        let align = pieces.iter().filter(|p| p.out == ".tls").map(|p| p.align).max().unwrap_or(1);
        if let Some(s) = sections.iter_mut().find(|s| (s.rva..s.rva + s.data.len() as u32).contains(&r)) {
            let at = (r - s.rva) as usize + 36;
            if at + 4 <= s.data.len() {
                let w = word_at(&s.data, at) & !0x00f0_0000;
                put_word(&mut s.data, at, w | (align.trailing_zeros() + 1) << 20);
            }
        }
    }
    if let Some(r) = rva_of_symbol("_load_config_used") {
        let size = sections
            .iter()
            .find(|s| (s.rva..s.rva + s.data.len() as u32).contains(&r))
            .map(|s| word_at(&s.data, (r - s.rva) as usize))
            .unwrap_or(0);
        directories[10] = (r, size);
    }
    let entry_rva = rva_of_symbol(&options.entry)
        .ok_or_else(|| Error(format!("{}: not an address of the image", options.entry)))?;
    let (reloc_dir, image_size) = pe::add_base_relocations(&mut sections, based, rva)?;
    directories[5] = reloc_dir;
    let headers = Headers { arch, entry_rva, image_size, directories, stack_reserve: options.stack_reserve };
    let image = pe::write_image(&headers, &sections)?;
    let imports = dlls
        .iter()
        .map(|(dll, list)| {
            let names = list
                .iter()
                .map(|&i| match &l.imports[i].name {
                    ImportName::Name(n) => n.clone(),
                    ImportName::Ordinal(n) => format!("#{n}"),
                })
                .collect();
            (dll.clone(), names)
        })
        .collect();
    auto_imported.sort();
    let mut map: Vec<(u32, u32, String, String)> = pieces
        .iter()
        .enumerate()
        .filter_map(|(p, piece)| match piece.content {
            Content::Input(f, s) | Content::Zeros(Some((f, s))) => {
                let file = &l.files[f];
                Some((rvas[p], piece.size, file.coff.sections[s].name.clone(), file.name.clone()))
            }
            _ => None,
        })
        .collect();
    map.sort();
    Ok(Linked { image, loaded: l.loaded, imports, auto_imported, pseudo_relocations: pseudo.len(), map })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: u32 = 0x6050_0020; // code, aligned on 16, executable, readable
    const DATA: u32 = 0xc040_0040; // initialized, aligned on 8, readable, writable
    const RDATA: u32 = 0x4040_0040; // initialized, aligned on 8, readable

    struct Sec<'s> {
        name: &'s str,
        flags: u32,
        data: Vec<u8>,
        /// (offset, symbol, type)
        relocs: Vec<(u32, u32, u16)>,
        /// The selection of a COMDAT section.
        comdat: Option<u8>,
    }

    fn sec<'s>(name: &'s str, flags: u32, data: &[u8], relocs: &[(u32, u32, u16)]) -> Sec<'s> {
        Sec { name, flags, data: data.to_vec(), relocs: relocs.to_vec(), comdat: None }
    }

    /// A COFF object: the symbols of its sections first (a symbol and its
    /// auxiliary record each: section `i` is symbol `2 * i`), then the
    /// symbols given, (name, value, section numbered from 1 or 0, class).
    fn object(machine: u16, sections: &[Sec], symbols: &[(&str, u32, i16, u8)]) -> Vec<u8> {
        let mut strings = vec![0u8; 4];
        let name = |n: &str, strings: &mut Vec<u8>| -> [u8; 8] {
            let mut out = [0u8; 8];
            if n.len() <= 8 {
                out[..n.len()].copy_from_slice(n.as_bytes());
            } else {
                out[4..].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend(n.as_bytes());
                strings.push(0);
            }
            out
        };
        let headers = 20 + 40 * sections.len();
        let mut body = vec![];
        let mut out = vec![];
        let mut places = vec![];
        for s in sections {
            let data_at = headers + body.len();
            body.extend(&s.data);
            let relocs_at = headers + body.len();
            for &(offset, symbol, kind) in &s.relocs {
                body.extend(offset.to_le_bytes());
                body.extend(symbol.to_le_bytes());
                body.extend(kind.to_le_bytes());
            }
            places.push((data_at, relocs_at));
        }
        let symtab = headers + body.len();
        out.extend(machine.to_le_bytes());
        out.extend((sections.len() as u16).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((symtab as u32).to_le_bytes());
        out.extend(((2 * sections.len() + symbols.len()) as u32).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        for (s, &(data_at, relocs_at)) in sections.iter().zip(&places) {
            // A long name of a section is `/` and its place in the strings.
            let mut header_name = [0u8; 8];
            let long = format!("/{}", strings.len());
            let n = if s.name.len() <= 8 { s.name } else { &long };
            header_name[..n.len()].copy_from_slice(n.as_bytes());
            if s.name.len() > 8 {
                strings.extend(s.name.as_bytes());
                strings.push(0);
            }
            out.extend(header_name);
            out.extend(0u32.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend((s.data.len() as u32).to_le_bytes());
            out.extend((data_at as u32).to_le_bytes());
            out.extend((if s.relocs.is_empty() { 0 } else { relocs_at as u32 }).to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend((s.relocs.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            let comdat = if s.comdat.is_some() { IMAGE_SCN_LNK_COMDAT } else { 0 };
            out.extend((s.flags | comdat).to_le_bytes());
        }
        out.extend(body);
        for (i, s) in sections.iter().enumerate() {
            out.extend(name(s.name, &mut strings));
            out.extend(0u32.to_le_bytes());
            out.extend((i as i16 + 1).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend([IMAGE_SYM_CLASS_STATIC, 1]);
            out.extend((s.data.len() as u32).to_le_bytes());
            out.extend((s.relocs.len() as u16).to_le_bytes());
            out.extend([0; 6]);
            out.extend((i as u16 + 1).to_le_bytes());
            out.extend([s.comdat.unwrap_or(0), 0, 0, 0]);
        }
        for &(n, value, section, class) in symbols {
            out.extend(name(n, &mut strings));
            out.extend(value.to_le_bytes());
            out.extend(section.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend([class, 0]);
        }
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        out.extend(strings);
        out
    }

    /// A short import object of `kernel32.dll`: code (0) or data (1),
    /// imported by its name.
    fn import(machine: u16, symbol: &str, kind: u16) -> Vec<u8> {
        let strings = format!("{symbol}\0kernel32.dll\0");
        let mut out = vec![0, 0, 0xff, 0xff, 0, 0];
        out.extend(machine.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((strings.len() as u32).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend((kind | 1 << 2).to_le_bytes());
        out.extend(strings.as_bytes());
        out
    }

    /// A GNU archive: its members (a short name, the bytes, the symbols its
    /// table gives them).
    fn archive(members: &[(&str, Vec<u8>, Vec<String>)]) -> Vec<u8> {
        let header = |name: &str, size: usize| -> Vec<u8> {
            format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
        };
        let count: usize = members.iter().map(|m| m.2.len()).sum();
        let names: usize = members.iter().flat_map(|m| &m.2).map(|s| s.len() + 1).sum();
        let table_size = 4 + 4 * count + names;
        let mut at = archive::MAGIC.len() + 60 + table_size.next_multiple_of(2);
        let mut offsets = vec![];
        for m in members {
            offsets.push(at);
            at += 60 + m.1.len().next_multiple_of(2);
        }
        let mut table = (count as u32).to_be_bytes().to_vec();
        for (m, &offset) in members.iter().zip(&offsets) {
            for _ in &m.2 {
                table.extend((offset as u32).to_be_bytes());
            }
        }
        for s in members.iter().flat_map(|m| &m.2) {
            table.extend(s.as_bytes());
            table.push(0);
        }
        let mut out = archive::MAGIC.to_vec();
        for (name, data) in std::iter::once(("/", &table)).chain(members.iter().map(|m| (m.0, &m.1))) {
            out.extend(header(name, data.len()));
            out.extend(data);
            if out.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    fn symbols(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// `kernel32.a`: the function `ExitProcess`, the variables `some_data`
    /// and `other_data`.
    fn kernel32(machine: u16) -> Vec<u8> {
        archive(&[
            ("exit.o/", import(machine, "ExitProcess", 0), symbols(&["ExitProcess", "__imp_ExitProcess"])),
            ("some.o/", import(machine, "some_data", 1), symbols(&["__imp_some_data"])),
            ("other.o/", import(machine, "other_data", 1), symbols(&["__imp_other_data"])),
        ])
    }

    struct Image<'b> {
        b: &'b [u8],
        sections: Vec<(u32, u32, u32)>,
        opt: usize,
    }

    impl<'b> Image<'b> {
        fn new(b: &'b [u8]) -> Image<'b> {
            let pe = word_at(b, 0x3c) as usize;
            assert_eq!(&b[pe..pe + 4], b"PE\0\0");
            let n = u16::from_le_bytes([b[pe + 6], b[pe + 7]]) as usize;
            let opt = pe + 24;
            let sections = (0..n)
                .map(|i| {
                    let h = opt + 240 + 40 * i;
                    (word_at(b, h + 12), word_at(b, h + 8), word_at(b, h + 20))
                })
                .collect();
            Image { b, sections, opt }
        }

        fn at(&self, rva: u32) -> &'b [u8] {
            let &(va, _, raw) = self.sections.iter().find(|s| (s.0..s.0 + s.1).contains(&rva)).expect("in a section");
            &self.b[(raw + rva - va) as usize..]
        }

        fn word(&self, rva: u32) -> u32 {
            word_at(self.at(rva), 0)
        }

        fn quad(&self, rva: u32) -> u64 {
            u64::from_le_bytes(self.at(rva)[..8].try_into().unwrap())
        }

        fn directory(&self, n: usize) -> (u32, u32) {
            (word_at(self.b, self.opt + 112 + 8 * n), word_at(self.b, self.opt + 116 + 8 * n))
        }

        fn base(&self) -> u64 {
            u64::from_le_bytes(self.b[self.opt + 24..self.opt + 32].try_into().unwrap())
        }

        /// The slot of each import, by its name.
        fn slots(&self) -> HashMap<String, u32> {
            let mut out = HashMap::new();
            let (mut d, _) = self.directory(1);
            while self.word(d + 16) != 0 {
                let (lookup, slots) = (self.word(d), self.word(d + 16));
                for i in 0.. {
                    let entry = self.quad(lookup + 8 * i);
                    if entry == 0 {
                        break;
                    }
                    assert_eq!(self.quad(slots + 8 * i), entry, "the slots are the lookup table on disk");
                    out.insert(c_string(&self.at(entry as u32)[2..]), slots + 8 * i);
                }
                d += 20;
            }
            out
        }

        /// Where the 32-bit relative address at `rva` of x86-64 leads.
        fn rel32(&self, rva: u32) -> u32 {
            (rva as i64 + 4 + self.word(rva) as i32 as i64) as u32
        }
    }

    fn place(linked: &Linked, file: &str, section: &str) -> u32 {
        linked.map.iter().find(|m| m.3 == file && m.2 == section).unwrap_or_else(|| panic!("{file} {section}")).0
    }

    /// The program of the x86-64 tests: it calls `f` (of `lib2.a`, which
    /// calls `g` of `lib1.a`, given before it), reads `other_data` through
    /// its `.refptr`, `some_data` and `g` through `__imp_`, holds the
    /// addresses of `other_data` and `some_data` in its data, and the
    /// bounds of the table of runtime pseudo relocations.
    fn x64_program() -> Vec<u8> {
        let m = coff::IMAGE_FILE_MACHINE_AMD64;
        let mut code = vec![0xe8, 0, 0, 0, 0];
        for _ in 0..3 {
            code.extend([0x48, 0x8b, 0x05, 0, 0, 0, 0]);
        }
        code.extend([0xe8, 0, 0, 0, 0, 0xc3]);
        let mut refptr = sec(".rdata$.refptr.other_data", RDATA, &[0; 8], &[(0, 9, AMD64_ADDR64)]);
        refptr.comdat = Some(2);
        object(
            m,
            &[
                sec(
                    ".text",
                    CODE,
                    &code,
                    &[
                        (1, 7, AMD64_REL32),
                        (8, 8, AMD64_REL32),
                        (15, 10, AMD64_REL32),
                        (22, 11, AMD64_REL32),
                        (27, 12, AMD64_REL32),
                    ],
                ),
                sec(
                    ".data",
                    DATA,
                    &[0; 24],
                    &[(0, 9, AMD64_ADDR64), (8, 10, AMD64_ADDR64), (16, 13, AMD64_ADDR32NB), (20, 14, AMD64_ADDR32NB)],
                ),
                refptr,
            ],
            &[
                ("mainCRTStartup", 0, 1, IMAGE_SYM_CLASS_EXTERNAL),
                ("f", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                (".refptr.other_data", 0, 3, IMAGE_SYM_CLASS_EXTERNAL),
                ("other_data", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                ("__imp_some_data", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                ("__imp_g", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                ("ExitProcess", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                ("__RUNTIME_PSEUDO_RELOC_LIST__", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
                ("__RUNTIME_PSEUDO_RELOC_LIST_END__", 0, 0, IMAGE_SYM_CLASS_EXTERNAL),
            ],
        )
    }

    /// `lib1.a` (`g`, and `unused`, which names what nothing defines) and
    /// `lib2.a` (`f`, which calls `g`).
    fn x64_libraries() -> (Vec<u8>, Vec<u8>) {
        let m = coff::IMAGE_FILE_MACHINE_AMD64;
        let ext = IMAGE_SYM_CLASS_EXTERNAL;
        let g = object(m, &[sec(".text", CODE, &[0xc3], &[])], &[("g", 0, 1, ext)]);
        let unused = object(
            m,
            &[sec(".text", CODE, &[0xe9, 0, 0, 0, 0], &[(1, 3, AMD64_REL32)])],
            &[("unused", 0, 1, ext), ("missing", 0, 0, ext)],
        );
        let f = object(
            m,
            &[sec(".text", CODE, &[0xe8, 0, 0, 0, 0, 0xc3], &[(1, 3, AMD64_REL32)])],
            &[("f", 0, 1, ext), ("g", 0, 0, ext)],
        );
        let lib1 = archive(&[("g.o/", g, symbols(&["g"])), ("unused.o/", unused, symbols(&["unused"]))]);
        let lib2 = archive(&[("f.o/", f, symbols(&["f"]))]);
        (lib1, lib2)
    }

    #[test]
    fn archives_data_imports_and_auto_imports_of_x86_64() {
        let main = x64_program();
        let (lib1, lib2) = x64_libraries();
        let kernel32 = kernel32(coff::IMAGE_FILE_MACHINE_AMD64);
        let inputs = [
            Input { name: "main.o", bytes: &main },
            Input { name: "lib1.a", bytes: &lib1 },
            Input { name: "lib2.a", bytes: &lib2 },
            Input { name: "kernel32.a", bytes: &kernel32 },
        ];
        let linked = link(&inputs, &Options::default()).unwrap();
        // Members only when they are needed, whatever the order of the
        // archives: `unused.o` would leave `missing` undefined.
        assert!(linked.loaded.contains(&"lib2.a(f.o)".to_string()), "{:?}", linked.loaded);
        assert!(linked.loaded.contains(&"lib1.a(g.o)".to_string()));
        assert!(!linked.loaded.iter().any(|l| l.contains("unused")));
        let mut imports = linked.imports.clone();
        imports[0].1.sort();
        assert_eq!(imports, [("kernel32.dll".to_string(), symbols(&["ExitProcess", "other_data", "some_data"]))]);
        assert_eq!(linked.auto_imported, ["other_data"]);
        assert_eq!(linked.pseudo_relocations, 1);

        let image = Image::new(&linked.image);
        let slots = image.slots();
        let text = place(&linked, "main.o", ".text");
        let data = place(&linked, "main.o", ".data");
        assert_eq!(word_at(&linked.image, image.opt + 16), text, "the entry");
        // f, then g.
        let f = image.rel32(text + 1);
        assert_eq!(f, place(&linked, "lib2.a(f.o)", ".text"));
        let g = image.rel32(f + 1);
        assert_eq!(image.at(g)[0], 0xc3);
        // `.refptr.other_data` is the slot of `other_data`.
        assert_eq!(image.rel32(text + 8), slots["other_data"]);
        assert_eq!(image.rel32(text + 15), slots["some_data"]);
        // `__imp_g`: a pointer to `g`.
        assert_eq!(image.quad(image.rel32(text + 22)), image.base() + g as u64);
        // ExitProcess: a jump through its slot.
        let thunk = image.rel32(text + 27);
        assert_eq!(image.at(thunk)[..2], [0xff, 0x25]);
        assert_eq!(image.rel32(thunk + 2), slots["ExitProcess"]);
        // The data: the address of the slot of `some_data`; the address of
        // `other_data` in the table, for the run-time to write.
        assert_eq!(image.quad(data + 8), image.base() + slots["some_data"] as u64);
        let (list, end) = (image.word(data + 16), image.word(data + 20));
        assert_eq!(end - list, 24);
        let table: Vec<u32> = (0..6).map(|i| image.word(list + 4 * i)).collect();
        assert_eq!(table, [0, 0, 1, slots["other_data"], data, 64]);
        // Base relocations: the two absolute addresses of the data, and
        // the pointer of `__imp_g`.
        let (reloc, size) = image.directory(5);
        let mut based = vec![];
        let mut block = reloc;
        while block < reloc + size {
            let (page, length) = (image.word(block), image.word(block + 4));
            for i in 0..(length - 8) / 2 {
                let e = u16::from_le_bytes(image.at(block + 8 + 2 * i)[..2].try_into().unwrap());
                if e != 0 {
                    assert_eq!(e >> 12, IMAGE_REL_BASED_DIR64);
                    based.push(page + (e & 0xfff) as u32);
                }
            }
            block += length;
        }
        assert!(based.contains(&data) && based.contains(&(data + 8)), "{based:x?}");
        assert!(based.contains(&image.rel32(text + 22)));
        assert!(!based.contains(&slots["some_data"]), "the loader writes the slots");
    }

    #[test]
    fn missing_symbols_are_named_with_who_needs_them() {
        let main = x64_program();
        let (lib1, _) = x64_libraries();
        let kernel32 = kernel32(coff::IMAGE_FILE_MACHINE_AMD64);
        let inputs = [
            Input { name: "main.o", bytes: &main },
            Input { name: "lib1.a", bytes: &lib1 },
            Input { name: "kernel32.a", bytes: &kernel32 },
        ];
        let e = link(&inputs, &Options::default()).unwrap_err().0;
        assert_eq!(e, "undefined symbols:\nf (referenced by main.o)");
    }

    #[test]
    fn imports_of_arm64_and_auto_imports_read_by_code() {
        let m = coff::IMAGE_FILE_MACHINE_ARM64;
        let ext = IMAGE_SYM_CLASS_EXTERNAL;
        // bl ExitProcess; adrp x0, __imp_some_data; ldr x0, [x0, :lo12:]; ret
        let code: Vec<u8> =
            [0x9400_0000u32, 0x9000_0000, 0xf940_0000, 0xd65f_03c0].iter().flat_map(|w| w.to_le_bytes()).collect();
        let relocs = [(0, 3, ARM64_BRANCH26), (4, 4, ARM64_PAGEBASE_REL21), (8, 4, ARM64_PAGEOFFSET_12L)];
        let main = object(
            m,
            &[sec(".text", CODE, &code, &relocs)],
            &[("mainCRTStartup", 0, 1, ext), ("ExitProcess", 0, 0, ext), ("__imp_some_data", 0, 0, ext)],
        );
        let kernel32 = kernel32(m);
        let inputs = [Input { name: "main.o", bytes: &main }, Input { name: "kernel32.a", bytes: &kernel32 }];
        let linked = link(&inputs, &Options::default()).unwrap();
        let image = Image::new(&linked.image);
        assert_eq!(u16::from_le_bytes(linked.image[image.opt - 20..image.opt - 18].try_into().unwrap()), m);
        let slots = image.slots();
        assert_eq!(slots.len(), 2);
        let text = place(&linked, "main.o", ".text");
        let page = |rva: u32| {
            let w = image.word(rva);
            let imm = ((w >> 29) & 3) | ((w >> 5) & 0x7ffff) << 2;
            ((rva & !0xfff) as i64 + (((imm << 11) as i32 >> 11) as i64) * 4096) as u32
        };
        let lo12 = |rva: u32, scale: u32| (image.word(rva) >> 10 & 0xfff) << scale;
        assert_eq!(page(text + 4) + lo12(text + 8, 3), slots["some_data"]);
        let bl = image.word(text);
        let thunk = (text as i64 + 4 * (((bl << 6) as i32 >> 6) as i64)) as u32;
        // adrp x16, slot; ldr x16, [x16, :lo12:slot]; br x16
        assert_eq!(image.word(thunk) & 0x9f00_001f, 0x9000_0010);
        assert_eq!(image.word(thunk + 4) & 0xffc0_03ff, 0xf940_0210);
        assert_eq!(image.word(thunk + 8), 0xd61f_0200);
        assert_eq!(page(thunk) + lo12(thunk + 4, 3), slots["ExitProcess"]);

        // A variable of a library that code reads without `__imp_`.
        let main = object(
            m,
            &[sec(".text", CODE, &code[4..], &[(0, 3, ARM64_PAGEBASE_REL21), (4, 3, ARM64_PAGEOFFSET_12L)])],
            &[("mainCRTStartup", 0, 1, ext), ("other_data", 0, 0, ext)],
        );
        let inputs = [Input { name: "main.o", bytes: &main }, Input { name: "kernel32.a", bytes: &kernel32 }];
        let e = link(&inputs, &Options::default()).unwrap_err().0;
        assert!(e.starts_with("main.o: other_data of a library is read by code"), "{e}");
        assert!(e.ends_with("it must be declared with __declspec(dllimport)"), "{e}");
    }
}
