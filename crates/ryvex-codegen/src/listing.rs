//! The assembly of an object of ELF: what `ryvex cc -S` writes.
//!
//! RYVEX writes machine code itself, without an assembler, and its
//! backends have no printer of their instructions: the listing of a unit is
//! its object, the one `ryvex cc -c` writes, in the directives of the GNU
//! assembler, which the integrated assembler of clang (`clang -c x.s`)
//! assembles into the same object (GNU as too, on x86-64):
//!
//! - each section by its name, its flags, its type and its alignment
//!   (`.section`, `.p2align`), the bytes of the code as instructions where
//!   the assembler has a directive for them (`.inst` on AArch64 and ARM,
//!   following the mapping symbols of ARM and Thumb), as bytes elsewhere,
//!   those of the data as bytes, strings (`.ascii`) and runs of zeros
//!   (`.zero`), `.bss` and `.tbss` as room (`.zero`), the unwinding tables
//!   and the debugging information with the rest;
//! - each symbol by a label where it is, its binding (`.globl`, `.weak`),
//!   its type (`.type`), its visibility (`.hidden`, `.protected`,
//!   `.internal`) and its size (`.size`); the common ones by `.comm`, the
//!   absolute ones by `.set`, those the object only names by `.globl` or
//!   `.weak`;
//! - each relocation by `.reloc` at its place, of its type, to its symbol
//!   and addend.
//!
//! The strings that the inline assembly of a function writes in its code are
//! kept apart ([`keep_strings`]), each by its `.ascii`: programs as Linux
//! read the sizes and the offsets of their structures there, for their
//! files of assembly.
//!
//! What an assembler adds of its own is the same in substance: the symbols
//! of the sections the relocations name, the mapping symbols of ARM,
//! AArch64 and RISC-V, the sections of the relocations. The temporary
//! labels of RYVEX (`.L...`) stay in the table of the assembler where a
//! relocation names them (clang 21); others (clang 18) relocate against the
//! section, at the same place.
//!
//! Where the relocations have no addend in their records (`Elf32_Rel`:
//! i686 and ARMv7), an assembler that names the section in place of a
//! local symbol (clang 18, for every relocation of i686 and the
//! `R_ARM_ABS32` and `R_ARM_PREL31` of ARM) would leave the addend in the
//! bytes without the place of the symbol: the listing names the section
//! itself there, and adds that place to the addend in the bytes, so that
//! every version writes the same address. GNU as assembles the listings of
//! x86-64 into the same object too; on i686 it writes in the bytes an
//! addend of its own for each `.reloc`, and the listings of i686 and ARMv7
//! are for clang.
//!
//! The strings of the debugging information (`.debug_str`,
//! `.debug_line_str`) are strings to merge for the assemblers, whatever the
//! object says ([`MERGED_STRINGS`]): the listing says so, and names their
//! places by the section and an offset.
//!
//! [`Elf`] reads an object of ELF (of either class and byte order); the
//! tests compare by it the object `-c` writes and the one assembled from
//! the listing.

use crate::{Arch, Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Mutex;

pub const EM_386: u16 = 3;
pub const EM_MIPS: u16 = 8;
pub const EM_PPC64: u16 = 21;
pub const EM_S390: u16 = 22;
pub const EM_ARM: u16 = 40;
pub const EM_SPARCV9: u16 = 43;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const EM_LOONGARCH: u16 = 258;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_PREINIT_ARRAY: u32 = 16;
pub const SHT_GROUP: u32 = 17;
pub const SHT_SYMTAB_SHNDX: u32 = 18;
/// `.eh_frame` of x86-64, as LLVM types it.
pub const SHT_X86_64_UNWIND: u32 = 0x7000_0001;
pub const SHT_ARM_ATTRIBUTES: u32 = 0x7000_0003;

pub const SHF_WRITE: u64 = 1;
pub const SHF_ALLOC: u64 = 2;
pub const SHF_EXECINSTR: u64 = 4;
pub const SHF_MERGE: u64 = 0x10;
pub const SHF_STRINGS: u64 = 0x20;
pub const SHF_LINK_ORDER: u64 = 0x80;
pub const SHF_GROUP: u64 = 0x200;
pub const SHF_TLS: u64 = 0x400;
pub const SHF_GNU_RETAIN: u64 = 0x20_0000;
pub const SHF_EXCLUDE: u64 = 0x8000_0000;

pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;
pub const STB_GNU_UNIQUE: u8 = 10;

pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;
pub const STT_COMMON: u8 = 5;
pub const STT_TLS: u8 = 6;
pub const STT_GNU_IFUNC: u8 = 10;

pub const SHN_UNDEF: u16 = 0;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;

/// An object of ELF, read.
#[derive(Clone, Debug)]
pub struct Elf {
    /// Of class 64 (or 32).
    pub wide: bool,
    /// Big-endian (or little-endian).
    pub big: bool,
    pub osabi: u8,
    /// `e_type`: 1 for a relocatable object.
    pub kind: u16,
    pub machine: u16,
    pub flags: u32,
    /// Every section, the null one first, in the order of the file.
    pub sections: Vec<Section>,
    /// The symbol table, the null symbol first.
    pub symbols: Vec<Symbol>,
}

/// A section of an [`Elf`].
#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub align: u64,
    pub entsize: u64,
    pub link: u32,
    pub info: u32,
    /// Its size in memory: that of its bytes, but for `SHT_NOBITS`.
    pub size: u64,
    /// Its bytes in the file (none for `SHT_NOBITS`).
    pub data: Vec<u8>,
    /// The relocations of the section, from the sections of relocations
    /// that name it.
    pub relocs: Vec<Reloc>,
}

/// A symbol of an [`Elf`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub bind: u8,
    pub kind: u8,
    /// `STV_*`: 0 default, 1 internal, 2 hidden, 3 protected.
    pub visibility: u8,
    pub shndx: u16,
}

/// A relocation of a section of an [`Elf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reloc {
    pub offset: u64,
    /// The type; on 64-bit MIPS, the three types of the record, the first
    /// in the low byte.
    pub kind: u32,
    /// The index of the symbol in [`Elf::symbols`] (0: none).
    pub symbol: u32,
    /// The addend of the record; none in an `Elf32_Rel`, whose addend is
    /// in the bytes it patches.
    pub addend: Option<i64>,
}

fn bad() -> Error {
    Error("not a relocatable object of ELF, or a damaged one".into())
}

impl Elf {
    /// Reads a relocatable object (or any ELF file with a table of
    /// sections).
    pub fn parse(file: &[u8]) -> Result<Elf> {
        if file.len() < 52 || file[..4] != *b"\x7fELF" || !matches!(file[4], 1 | 2) || !matches!(file[5], 1 | 2) {
            return Err(bad());
        }
        let (wide, big) = (file[4] == 2, file[5] == 2);
        let int = |at: u64, n: usize| -> Result<u64> {
            let at = usize::try_from(at).map_err(|_| bad())?;
            let b = file.get(at..at.checked_add(n).ok_or_else(bad)?).ok_or_else(bad)?;
            Ok(if big {
                b.iter().fold(0u64, |x, &y| (x << 8) | y as u64)
            } else {
                b.iter().rev().fold(0u64, |x, &y| (x << 8) | y as u64)
            })
        };
        let w = if wide { 8 } else { 4 };
        let kind = int(16, 2)? as u16;
        let machine = int(18, 2)? as u16;
        let (shoff, flags, shentsize, shnum, shstrndx) = if wide {
            (int(0x28, 8)?, int(0x30, 4)?, int(0x3a, 2)?, int(0x3c, 2)?, int(0x3e, 2)?)
        } else {
            (int(0x20, 4)?, int(0x24, 4)?, int(0x2e, 2)?, int(0x30, 2)?, int(0x32, 2)?)
        };
        struct Header {
            name: u64,
            kind: u32,
            flags: u64,
            offset: u64,
            size: u64,
            link: u32,
            info: u32,
            align: u64,
            entsize: u64,
        }
        let mut headers = vec![];
        for i in 0..shnum {
            let at = shoff + i * shentsize;
            let word = |k: u64| int(at + 8 + k * w as u64, w);
            headers.push(Header {
                name: int(at, 4)?,
                kind: int(at + 4, 4)? as u32,
                flags: word(0)?,
                offset: word(2)?,
                size: word(3)?,
                link: int(at + 8 + 4 * w as u64, 4)? as u32,
                info: int(at + 12 + 4 * w as u64, 4)? as u32,
                align: int(at + 16 + 4 * w as u64, w)?,
                entsize: int(at + 16 + 5 * w as u64, w)?,
            });
        }
        let bytes = |h: &Header| -> Result<Vec<u8>> {
            if h.kind == SHT_NOBITS || h.kind == 0 {
                return Ok(vec![]);
            }
            let (off, size) =
                (usize::try_from(h.offset).map_err(|_| bad())?, usize::try_from(h.size).map_err(|_| bad())?);
            Ok(file.get(off..off.checked_add(size).ok_or_else(bad)?).ok_or_else(bad)?.to_vec())
        };
        let string = |table: &[u8], at: u64| -> Result<String> {
            let s = table.get(at as usize..).ok_or_else(bad)?;
            let end = s.iter().position(|&b| b == 0).ok_or_else(bad)?;
            Ok(String::from_utf8_lossy(&s[..end]).into_owned())
        };
        let names = match headers.get(shstrndx as usize) {
            Some(h) => bytes(h)?,
            None => vec![0],
        };
        let mut sections = vec![];
        for h in &headers {
            sections.push(Section {
                name: string(&names, h.name)?,
                kind: h.kind,
                flags: h.flags,
                align: h.align,
                entsize: h.entsize,
                link: h.link,
                info: h.info,
                size: h.size,
                data: bytes(h)?,
                relocs: vec![],
            });
        }
        let get = |data: &[u8], at: usize, n: usize| -> Result<u64> {
            let b = data.get(at..at + n).ok_or_else(bad)?;
            Ok(if big {
                b.iter().fold(0u64, |x, &y| (x << 8) | y as u64)
            } else {
                b.iter().rev().fold(0u64, |x, &y| (x << 8) | y as u64)
            })
        };
        let mut symbols = vec![];
        if let Some(i) = headers.iter().position(|h| h.kind == SHT_SYMTAB) {
            let table = &sections[i].data;
            let strtab = sections.get(headers[i].link as usize).map(|s| s.data.clone()).unwrap_or_default();
            let size = if wide { 24 } else { 16 };
            for k in 0..table.len() / size {
                let at = k * size;
                let (name, info, other, shndx, value, sz) = if wide {
                    (
                        get(table, at, 4)?,
                        table[at + 4],
                        table[at + 5],
                        get(table, at + 6, 2)?,
                        get(table, at + 8, 8)?,
                        get(table, at + 16, 8)?,
                    )
                } else {
                    (
                        get(table, at, 4)?,
                        table[at + 12],
                        table[at + 13],
                        get(table, at + 14, 2)?,
                        get(table, at + 4, 4)?,
                        get(table, at + 8, 4)?,
                    )
                };
                symbols.push(Symbol {
                    name: string(&strtab, name)?,
                    value,
                    size: sz,
                    bind: info >> 4,
                    kind: info & 15,
                    visibility: other & 3,
                    shndx: shndx as u16,
                });
            }
        }
        for i in 0..sections.len() {
            let (kind, target) = (sections[i].kind, sections[i].info as usize);
            if !matches!(kind, SHT_REL | SHT_RELA) || target == 0 || target >= sections.len() {
                continue;
            }
            let rela = kind == SHT_RELA;
            let size = match (wide, rela) {
                (true, true) => 24,
                (true, false) => 16,
                (false, true) => 12,
                (false, false) => 8,
            };
            let data = &sections[i].data;
            let mut relocs = vec![];
            for k in 0..data.len() / size {
                let at = k * size;
                let offset = get(data, at, w)?;
                let (symbol, kind) = if !wide {
                    let info = get(data, at + 4, 4)?;
                    ((info >> 8) as u32, (info & 0xff) as u32)
                } else if machine == EM_MIPS {
                    // The symbol on 32 bits, then a special symbol and the
                    // three types, the first last.
                    let b = &data[at + 12..at + 16];
                    (get(data, at + 8, 4)? as u32, b[3] as u32 | (b[2] as u32) << 8 | (b[1] as u32) << 16)
                } else {
                    let info = get(data, at + 8, 8)?;
                    ((info >> 32) as u32, info as u32)
                };
                let addend = if rela { Some(get(data, at + size - w, w)? as i64) } else { None };
                // Of class 32, the addend is of 32 bits.
                let addend = addend.map(|a| if wide { a } else { a as i32 as i64 });
                relocs.push(Reloc { offset, kind, symbol, addend });
            }
            sections[target].relocs.extend(relocs);
        }
        Ok(Elf { wide, big, osabi: file[7], kind, machine, flags: flags as u32, sections, symbols })
    }

    /// The section of this name, if there is one.
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Where the symbol `i` is: the name of its section and its value, if
    /// it is defined in a section.
    pub fn place(&self, i: u32) -> Option<(&str, u64)> {
        let s = self.symbols.get(i as usize)?;
        let sec = self.sections.get(s.shndx as usize).filter(|_| s.shndx != SHN_UNDEF && s.shndx < 0xff00)?;
        Some((&sec.name, s.value))
    }
}

/// Whether `ryvex cc -S` writes the assembly of the objects of an
/// architecture of ELF: not for 64-bit MIPS, whose relocations of code the
/// `.reloc` of clang does not name, nor for WebAssembly, whose objects are
/// not ELF.
pub fn assembles(arch: Arch) -> bool {
    !matches!(arch, Arch::Mips64 | Arch::Mips64el | Arch::Wasm32)
}

/// The name of a relocation of an architecture, as `.reloc` takes it.
pub fn reloc_name(machine: u16, kind: u32) -> Option<&'static str> {
    let table: &[(u32, &str)] = match machine {
        EM_X86_64 => &[
            (0, "R_X86_64_NONE"),
            (1, "R_X86_64_64"),
            (2, "R_X86_64_PC32"),
            (3, "R_X86_64_GOT32"),
            (4, "R_X86_64_PLT32"),
            (9, "R_X86_64_GOTPCREL"),
            (10, "R_X86_64_32"),
            (11, "R_X86_64_32S"),
            (12, "R_X86_64_16"),
            (13, "R_X86_64_PC16"),
            (14, "R_X86_64_8"),
            (15, "R_X86_64_PC8"),
            (16, "R_X86_64_DTPMOD64"),
            (17, "R_X86_64_DTPOFF64"),
            (18, "R_X86_64_TPOFF64"),
            (19, "R_X86_64_TLSGD"),
            (20, "R_X86_64_TLSLD"),
            (21, "R_X86_64_DTPOFF32"),
            (22, "R_X86_64_GOTTPOFF"),
            (23, "R_X86_64_TPOFF32"),
            (24, "R_X86_64_PC64"),
            (25, "R_X86_64_GOTOFF64"),
            (26, "R_X86_64_GOTPC32"),
            (41, "R_X86_64_GOTPCRELX"),
            (42, "R_X86_64_REX_GOTPCRELX"),
        ],
        EM_386 => &[
            (0, "R_386_NONE"),
            (1, "R_386_32"),
            (2, "R_386_PC32"),
            (3, "R_386_GOT32"),
            (4, "R_386_PLT32"),
            (9, "R_386_GOTOFF"),
            (10, "R_386_GOTPC"),
            (14, "R_386_TLS_TPOFF"),
            (15, "R_386_TLS_IE"),
            (16, "R_386_TLS_GOTIE"),
            (17, "R_386_TLS_LE"),
            (18, "R_386_TLS_GD"),
            (19, "R_386_TLS_LDM"),
            (20, "R_386_16"),
            (21, "R_386_PC16"),
            (22, "R_386_8"),
            (23, "R_386_PC8"),
            (32, "R_386_TLS_LDO_32"),
            (43, "R_386_GOT32X"),
        ],
        EM_AARCH64 => &[
            (0, "R_AARCH64_NONE"),
            (257, "R_AARCH64_ABS64"),
            (258, "R_AARCH64_ABS32"),
            (259, "R_AARCH64_ABS16"),
            (260, "R_AARCH64_PREL64"),
            (261, "R_AARCH64_PREL32"),
            (262, "R_AARCH64_PREL16"),
            (274, "R_AARCH64_ADR_PREL_LO21"),
            (275, "R_AARCH64_ADR_PREL_PG_HI21"),
            (277, "R_AARCH64_ADD_ABS_LO12_NC"),
            (278, "R_AARCH64_LDST8_ABS_LO12_NC"),
            (279, "R_AARCH64_TSTBR14"),
            (280, "R_AARCH64_CONDBR19"),
            (282, "R_AARCH64_JUMP26"),
            (283, "R_AARCH64_CALL26"),
            (284, "R_AARCH64_LDST16_ABS_LO12_NC"),
            (285, "R_AARCH64_LDST32_ABS_LO12_NC"),
            (286, "R_AARCH64_LDST64_ABS_LO12_NC"),
            (299, "R_AARCH64_LDST128_ABS_LO12_NC"),
            (311, "R_AARCH64_ADR_GOT_PAGE"),
            (312, "R_AARCH64_LD64_GOT_LO12_NC"),
            (541, "R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21"),
            (542, "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC"),
            (549, "R_AARCH64_TLSLE_ADD_TPREL_HI12"),
            (550, "R_AARCH64_TLSLE_ADD_TPREL_LO12"),
            (551, "R_AARCH64_TLSLE_ADD_TPREL_LO12_NC"),
            (562, "R_AARCH64_TLSDESC_ADR_PAGE21"),
            (563, "R_AARCH64_TLSDESC_LD64_LO12"),
            (564, "R_AARCH64_TLSDESC_ADD_LO12"),
            (569, "R_AARCH64_TLSDESC_CALL"),
        ],
        EM_ARM => &[
            (0, "R_ARM_NONE"),
            (2, "R_ARM_ABS32"),
            (3, "R_ARM_REL32"),
            (10, "R_ARM_THM_CALL"),
            (24, "R_ARM_GOTOFF32"),
            (25, "R_ARM_BASE_PREL"),
            (26, "R_ARM_GOT_BREL"),
            (28, "R_ARM_CALL"),
            (29, "R_ARM_JUMP24"),
            (30, "R_ARM_THM_JUMP24"),
            (38, "R_ARM_TARGET1"),
            (40, "R_ARM_V4BX"),
            (41, "R_ARM_TARGET2"),
            (42, "R_ARM_PREL31"),
            (43, "R_ARM_MOVW_ABS_NC"),
            (44, "R_ARM_MOVT_ABS"),
            (45, "R_ARM_MOVW_PREL_NC"),
            (46, "R_ARM_MOVT_PREL"),
            (47, "R_ARM_THM_MOVW_ABS_NC"),
            (48, "R_ARM_THM_MOVT_ABS"),
            (49, "R_ARM_THM_MOVW_PREL_NC"),
            (50, "R_ARM_THM_MOVT_PREL"),
            (96, "R_ARM_GOT_PREL"),
            (104, "R_ARM_TLS_GD32"),
            (105, "R_ARM_TLS_LDM32"),
            (106, "R_ARM_TLS_LDO32"),
            (107, "R_ARM_TLS_IE32"),
            (108, "R_ARM_TLS_LE32"),
        ],
        EM_RISCV => &[
            (0, "R_RISCV_NONE"),
            (1, "R_RISCV_32"),
            (2, "R_RISCV_64"),
            (16, "R_RISCV_BRANCH"),
            (17, "R_RISCV_JAL"),
            (18, "R_RISCV_CALL"),
            (19, "R_RISCV_CALL_PLT"),
            (20, "R_RISCV_GOT_HI20"),
            (21, "R_RISCV_TLS_GOT_HI20"),
            (22, "R_RISCV_TLS_GD_HI20"),
            (23, "R_RISCV_PCREL_HI20"),
            (24, "R_RISCV_PCREL_LO12_I"),
            (25, "R_RISCV_PCREL_LO12_S"),
            (26, "R_RISCV_HI20"),
            (27, "R_RISCV_LO12_I"),
            (28, "R_RISCV_LO12_S"),
            (29, "R_RISCV_TPREL_HI20"),
            (30, "R_RISCV_TPREL_LO12_I"),
            (31, "R_RISCV_TPREL_LO12_S"),
            (32, "R_RISCV_TPREL_ADD"),
            (33, "R_RISCV_ADD8"),
            (34, "R_RISCV_ADD16"),
            (35, "R_RISCV_ADD32"),
            (36, "R_RISCV_ADD64"),
            (37, "R_RISCV_SUB8"),
            (38, "R_RISCV_SUB16"),
            (39, "R_RISCV_SUB32"),
            (40, "R_RISCV_SUB64"),
            (43, "R_RISCV_ALIGN"),
            (44, "R_RISCV_RVC_BRANCH"),
            (45, "R_RISCV_RVC_JUMP"),
            (51, "R_RISCV_RELAX"),
            (52, "R_RISCV_SUB6"),
            (53, "R_RISCV_SET6"),
            (54, "R_RISCV_SET8"),
            (55, "R_RISCV_SET16"),
            (56, "R_RISCV_SET32"),
            (57, "R_RISCV_32_PCREL"),
            (59, "R_RISCV_PLT32"),
            (60, "R_RISCV_SET_ULEB128"),
            (61, "R_RISCV_SUB_ULEB128"),
            (62, "R_RISCV_TLSDESC_HI20"),
            (63, "R_RISCV_TLSDESC_LOAD_LO12"),
            (64, "R_RISCV_TLSDESC_ADD_LO12"),
            (65, "R_RISCV_TLSDESC_CALL"),
        ],
        EM_LOONGARCH => &[
            (0, "R_LARCH_NONE"),
            (1, "R_LARCH_32"),
            (2, "R_LARCH_64"),
            (64, "R_LARCH_B16"),
            (65, "R_LARCH_B21"),
            (66, "R_LARCH_B26"),
            (67, "R_LARCH_ABS_HI20"),
            (68, "R_LARCH_ABS_LO12"),
            (69, "R_LARCH_ABS64_LO20"),
            (70, "R_LARCH_ABS64_HI12"),
            (71, "R_LARCH_PCALA_HI20"),
            (72, "R_LARCH_PCALA_LO12"),
            (75, "R_LARCH_GOT_PC_HI20"),
            (76, "R_LARCH_GOT_PC_LO12"),
            (83, "R_LARCH_TLS_LE_HI20"),
            (84, "R_LARCH_TLS_LE_LO12"),
            (99, "R_LARCH_32_PCREL"),
            (109, "R_LARCH_64_PCREL"),
        ],
        EM_PPC64 => &[
            (0, "R_PPC64_NONE"),
            (1, "R_PPC64_ADDR32"),
            (10, "R_PPC64_REL24"),
            (17, "R_PPC64_GOT16_HA"),
            (26, "R_PPC64_REL32"),
            (38, "R_PPC64_ADDR64"),
            (44, "R_PPC64_REL64"),
            (51, "R_PPC64_TOC"),
            (59, "R_PPC64_GOT16_LO_DS"),
            (70, "R_PPC64_TPREL16_LO"),
            (72, "R_PPC64_TPREL16_HA"),
            (116, "R_PPC64_REL24_NOTOC"),
            (250, "R_PPC64_REL16_LO"),
            (251, "R_PPC64_REL16_HI"),
            (252, "R_PPC64_REL16_HA"),
        ],
        EM_S390 => &[
            (0, "R_390_NONE"),
            (4, "R_390_32"),
            (5, "R_390_PC32"),
            (19, "R_390_PC32DBL"),
            (20, "R_390_PLT32DBL"),
            (22, "R_390_64"),
            (23, "R_390_PC64"),
            (26, "R_390_GOTENT"),
        ],
        EM_SPARCV9 => &[
            (0, "R_SPARC_NONE"),
            (3, "R_SPARC_32"),
            (6, "R_SPARC_DISP32"),
            (7, "R_SPARC_WDISP30"),
            (13, "R_SPARC_GOT10"),
            (15, "R_SPARC_GOT22"),
            (16, "R_SPARC_PC10"),
            (17, "R_SPARC_PC22"),
            (18, "R_SPARC_WPLT30"),
            (23, "R_SPARC_UA32"),
            (32, "R_SPARC_64"),
            (46, "R_SPARC_DISP64"),
            (50, "R_SPARC_H44"),
            (51, "R_SPARC_M44"),
            (52, "R_SPARC_L44"),
            (54, "R_SPARC_UA64"),
        ],
        _ => &[],
    };
    let found = table.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n);
    found.or_else(|| {
        // The models of thread-local variables, by their own table.
        let arch = match machine {
            EM_LOONGARCH => Arch::Loongarch64,
            EM_PPC64 => Arch::Ppc64,
            EM_S390 => Arch::S390x,
            EM_MIPS => Arch::Mips64,
            EM_SPARCV9 => Arch::Sparc64,
            _ => return None,
        };
        crate::tls::Reloc::ALL.iter().find(|r| r.elf_number(arch) == Some(kind)).map(|r| r.name())
    })
}

/// Whether some assembler relocates against the section, in place of a
/// local symbol, a relocation of this type without addend in its record
/// (clang 18: every type of i686, `R_ARM_ABS32` and `R_ARM_PREL31`; the
/// others of ARM keep their symbol): the listing names the section there
/// itself.
fn names_section_in_place(machine: u16, kind: u32) -> bool {
    match machine {
        // R_386_32, R_386_PC32, R_386_PLT32, R_386_GOTOFF: the address is
        // the same from the section; not those of the GOT, whose entry is
        // that of the symbol.
        EM_386 => matches!(kind, 1 | 2 | 4 | 9),
        EM_ARM => matches!(kind, 2 | 42),
        _ => false,
    }
}

/// How the bytes of code are written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// As bytes.
    Bytes,
    /// Words of AArch64 or of ARM (`.inst`).
    Words,
    /// Thumb-2 (`.inst.n`, `.inst.w`).
    Thumb,
}

/// What happens at a place of a section, in this order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Event {
    /// The code changes of set, by a mapping symbol of ARM: `$a`, `$t`,
    /// `$d` (0, 1, 2).
    Mode(u8),
    /// The symbol of this index is here.
    Label(usize),
    /// The relocation of this index applies here.
    Reloc(usize),
}

/// Whether a name is a mapping symbol (`$a`, `$t`, `$d`, `$x`, with or
/// without a suffix).
fn is_mapping(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() >= 2 && b[0] == b'$' && matches!(b[1], b'a' | b't' | b'd' | b'x') && (b.len() == 2 || b[2] == b'.')
}

/// A name as the assembler reads it: quoted unless it is made of the
/// characters of an identifier.
fn quoted(name: &str) -> String {
    let plain = !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    if plain {
        return name.to_string();
    }
    let mut s = String::from("\"");
    for c in name.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// The listing of a relocatable object of ELF (see the module), after a
/// comment of `title` (lines of text).
pub fn assembly(object: &[u8], title: &str) -> Result<String> {
    let elf = Elf::parse(object)?;
    if elf.kind != 1 {
        return Err(Error("the listing is that of a relocatable object".into()));
    }
    let machine = elf.machine;
    if !matches!(
        machine,
        EM_X86_64 | EM_386 | EM_AARCH64 | EM_ARM | EM_RISCV | EM_LOONGARCH | EM_PPC64 | EM_S390 | EM_SPARCV9
    ) {
        return Err(Error(format!("no listing of assembly for the objects of the machine {machine}")));
    }
    // `@` starts a comment on ARM: its types are written `%progbits`.
    let at = if machine == EM_ARM { '%' } else { '@' };
    let mut out = String::new();
    out.push_str("/*\n");
    for line in title.lines() {
        let _ = writeln!(out, " * {}", line.replace("*/", "* /"));
    }
    out.push_str(" */\n");
    match machine {
        EM_ARM => out.push_str("\t.syntax unified\n"),
        // The listing gives every byte: no relaxation by the linker.
        EM_RISCV => {
            out.push_str("\t.option norelax\n");
            out.push_str(if elf.flags & 1 != 0 { "\t.option rvc\n" } else { "\t.option norvc\n" });
        }
        EM_PPC64 if elf.flags & 3 != 0 => {
            let _ = writeln!(out, "\t.abiversion {}", elf.flags & 3);
        }
        _ => {}
    }
    let strings = STRINGS.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default();
    // The bytes of each section, those of i686 and ARMv7 with the places
    // of the local symbols that their relocations name by the section.
    let mut data: Vec<Vec<u8>> = elf.sections.iter().map(|s| s.data.clone()).collect();
    // The relocations of each section: (offset, name, target).
    let mut relocs: Vec<Vec<(u64, &str, String)>> = vec![vec![]; elf.sections.len()];
    for (i, sec) in elf.sections.iter().enumerate() {
        for r in &sec.relocs {
            let name = reloc_name(machine, r.kind).ok_or_else(|| {
                Error(format!("{}: the relocation of type {}, which `.reloc` does not name here", sec.name, r.kind))
            })?;
            let target = target(&elf, i, r, &mut data[i])?;
            relocs[i].push((r.offset, name, target));
        }
    }
    // The symbols of each section, by place; the others.
    let mut placed: Vec<Vec<usize>> = vec![vec![]; elf.sections.len()];
    let mut others = vec![];
    let mut mapping: Vec<Vec<(u64, u8)>> = vec![vec![]; elf.sections.len()];
    for (i, s) in elf.symbols.iter().enumerate().skip(1) {
        match s.kind {
            STT_SECTION => continue,
            STT_FILE => {
                let _ = writeln!(out, "\t.file\t{}", string_literal(s.name.as_bytes()));
                continue;
            }
            _ => {}
        }
        let defined = s.shndx != SHN_UNDEF && s.shndx < 0xff00;
        if is_mapping(&s.name) && s.bind == STB_LOCAL && defined {
            if machine == EM_ARM {
                let mode = match s.name.as_bytes()[1] {
                    b'a' => 0,
                    b't' => 1,
                    _ => 2,
                };
                mapping[s.shndx as usize].push((s.value, mode));
            }
            continue;
        }
        if defined {
            if s.shndx as usize >= elf.sections.len() {
                return Err(bad());
            }
            placed[s.shndx as usize].push(i);
        } else {
            others.push(i);
        }
    }
    let groups = groups(&elf)?;
    for (i, sec) in elf.sections.iter().enumerate().skip(1) {
        if matches!(sec.kind, SHT_SYMTAB | SHT_STRTAB | SHT_REL | SHT_RELA | SHT_GROUP | SHT_SYMTAB_SHNDX) {
            continue;
        }
        if machine == EM_ARM && sec.kind == SHT_ARM_ATTRIBUTES {
            arm_attributes(&mut out, &sec.data, elf.big)?;
            continue;
        }
        let _ = writeln!(out, "\n\t.section\t{}", section_line(&elf, i, at, &groups)?);
        if sec.align > 1 {
            if !sec.align.is_power_of_two() {
                return Err(Error(format!("{}: an alignment of {} bytes", sec.name, sec.align)));
            }
            let _ = writeln!(out, "\t.p2align\t{}", sec.align.trailing_zeros());
        }
        let mut events: BTreeMap<u64, Vec<Event>> = BTreeMap::new();
        for &(at, mode) in &mapping[i] {
            events.entry(at).or_default().push(Event::Mode(mode));
        }
        for &s in &placed[i] {
            let sym = &elf.symbols[s];
            let thumb = machine == EM_ARM && sym.kind == STT_FUNC && sym.value & 1 == 1;
            let place = if thumb { sym.value & !1 } else { sym.value };
            if place > sec.size {
                return Err(Error(format!("{}: the symbol {} is beyond its section", sec.name, sym.name)));
            }
            events.entry(place).or_default().push(Event::Label(s));
        }
        for (k, &(offset, _, _)) in relocs[i].iter().enumerate() {
            if offset >= sec.size.max(1) {
                return Err(Error(format!("{}: a relocation beyond its section", sec.name)));
            }
            events.entry(offset).or_default().push(Event::Reloc(k));
        }
        for list in events.values_mut() {
            list.sort();
        }
        let code = sec.flags & SHF_EXECINSTR != 0;
        let mut mode = match machine {
            EM_AARCH64 if code => Mode::Words,
            EM_ARM if code => Mode::Words,
            _ => Mode::Bytes,
        };
        let mut pos = 0u64;
        let mut places: Vec<u64> = events.keys().copied().collect();
        // The bytes after the last of them; a label may be at the end itself.
        if places.last() != Some(&sec.size) {
            places.push(sec.size);
        }
        let none = vec![];
        for place in places {
            // The bytes up to here.
            if place > pos {
                if sec.kind == SHT_NOBITS {
                    let _ = writeln!(out, "\t.zero\t{}", place - pos);
                } else {
                    let bytes = &data[i][pos as usize..place as usize];
                    if code {
                        write_code(&mut out, bytes, pos, mode, elf.big, &strings);
                    } else {
                        write_bytes(&mut out, bytes, pos, Mode::Bytes, false, elf.big);
                    }
                }
                pos = place;
            }
            for e in events.get(&place).unwrap_or(&none) {
                match *e {
                    Event::Mode(m) => {
                        mode = match m {
                            0 => {
                                out.push_str("\t.arm\n");
                                Mode::Words
                            }
                            1 => {
                                out.push_str("\t.thumb\n");
                                Mode::Thumb
                            }
                            _ => Mode::Bytes,
                        }
                    }
                    Event::Label(s) => label(&mut out, &elf.symbols[s], machine, at),
                    Event::Reloc(k) => {
                        let (_, name, target) = &relocs[i][k];
                        let _ = writeln!(out, "\t.reloc\t., {name}, {target}");
                    }
                }
            }
        }
    }
    if !others.is_empty() {
        out.push('\n');
    }
    for &s in &others {
        let sym = &elf.symbols[s];
        let name = quoted(&sym.name);
        match sym.shndx {
            SHN_COMMON => {
                declare(&mut out, sym, at, false);
                if sym.bind == STB_LOCAL {
                    let _ = writeln!(out, "\t.local\t{name}");
                }
                let _ = writeln!(out, "\t.comm\t{name},{},{}", sym.size, sym.value.max(1));
            }
            SHN_ABS => {
                declare(&mut out, sym, at, true);
                let _ = writeln!(out, "\t.set\t{name}, {:#x}", sym.value);
            }
            SHN_UNDEF => declare(&mut out, sym, at, false),
            n => return Err(Error(format!("the symbol {} of the section {n:#x}", sym.name))),
        }
    }
    Ok(out)
}

/// What a relocation of the section `sec` names, as `.reloc` writes it:
/// its symbol (or the section of a local one, see the module, whose place
/// is then added to the addend in `bytes`) and its addend.
fn target(elf: &Elf, sec: usize, r: &Reloc, bytes: &mut [u8]) -> Result<String> {
    let addend = r.addend.unwrap_or(0);
    let with = |base: String| match addend {
        0 => base,
        a if a < 0 => format!("{base}-{:#x}", a.unsigned_abs()),
        a => format!("{base}+{a:#x}"),
    };
    if r.symbol == 0 {
        return Ok(format!("{addend:#x}"));
    }
    let s = elf.symbols.get(r.symbol as usize).ok_or_else(bad)?;
    let defined = s.shndx != SHN_UNDEF && s.shndx < 0xff00;
    let home = elf.sections.get(s.shndx as usize).filter(|_| defined);
    if s.kind == STT_SECTION {
        let home = home.ok_or_else(bad)?;
        return Ok(with(quoted(&home.name)));
    }
    let local = s.bind == STB_LOCAL && s.kind != STT_TLS;
    if let Some(home) = home
        && local
        && r.addend.is_some()
        && listed_flags(home) & SHF_MERGE != 0
    {
        // A place in strings to merge: the section and its offset.
        let at = s.value as i64 + addend;
        return Ok(match at {
            0 => quoted(&home.name),
            a if a < 0 => format!("{}-{:#x}", quoted(&home.name), a.unsigned_abs()),
            a => format!("{}+{a:#x}", quoted(&home.name)),
        });
    }
    if let Some(home) = home
        && r.addend.is_none()
        && local
        && home.flags & SHF_TLS == 0
        && names_section_in_place(elf.machine, r.kind)
    {
        // The place of the symbol in the addend of the bytes.
        let at = r.offset as usize;
        let field = bytes
            .get_mut(at..at + 4)
            .ok_or_else(|| Error(format!("{}: a relocation beyond it", elf.sections[sec].name)))?;
        let word = if elf.big {
            u32::from_be_bytes(field.try_into().unwrap())
        } else {
            u32::from_le_bytes(field.try_into().unwrap())
        };
        let word = if elf.machine == EM_ARM && r.kind == 42 {
            // R_ARM_PREL31: the addend is the low 31 bits.
            let low = (((word << 1) as i32 >> 1) as i64 + s.value as i64) as u32 & 0x7fff_ffff;
            (word & 0x8000_0000) | low
        } else {
            word.wrapping_add(s.value as u32)
        };
        field.copy_from_slice(&if elf.big { word.to_be_bytes() } else { word.to_le_bytes() });
        return Ok(quoted(&home.name));
    }
    Ok(with(quoted(&s.name)))
}

/// The sections that assemblers make of strings to merge whatever the
/// listing says (clang refuses other flags for them): the listing writes
/// them so (`"MS"`, entries of one byte) where the object has no flags,
/// and names their places by the section and an offset, which linkers map
/// into merged strings, not by a local symbol and an addend, which they
/// do not.
pub const MERGED_STRINGS: &[&str] = &[".debug_str", ".debug_line_str", ".comment"];

/// The flags of a section in the listing ([`MERGED_STRINGS`]).
fn listed_flags(s: &Section) -> u64 {
    if s.flags == 0 && s.kind == SHT_PROGBITS && MERGED_STRINGS.contains(&s.name.as_str()) {
        SHF_MERGE | SHF_STRINGS
    } else {
        s.flags
    }
}

/// The sections of the groups: (signature, COMDAT) of each member.
fn groups(elf: &Elf) -> Result<HashMap<usize, (String, bool)>> {
    let mut out = HashMap::new();
    for g in elf.sections.iter().filter(|s| s.kind == SHT_GROUP) {
        let word = |at: usize| -> Result<u32> {
            let b: [u8; 4] = g.data.get(at..at + 4).ok_or_else(bad)?.try_into().unwrap();
            Ok(if elf.big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
        };
        let comdat = word(0)? & 1 == 1;
        let signature = elf.symbols.get(g.info as usize).ok_or_else(bad)?;
        let signature = if signature.kind == STT_SECTION {
            elf.sections.get(signature.shndx as usize).ok_or_else(bad)?.name.clone()
        } else {
            signature.name.clone()
        };
        for k in 1..g.data.len() / 4 {
            out.insert(word(4 * k)? as usize, (signature.clone(), comdat));
        }
    }
    Ok(out)
}

/// What follows `.section` for the section `i`: its name, its flags, its
/// type, the size of its entries, its group, the section it is linked to.
fn section_line(elf: &Elf, i: usize, at: char, groups: &HashMap<usize, (String, bool)>) -> Result<String> {
    let s = &elf.sections[i];
    let mut flags = String::new();
    let all = listed_flags(s);
    let mut rest = all;
    for (bit, c) in [
        (SHF_ALLOC, 'a'),
        (SHF_WRITE, 'w'),
        (SHF_EXECINSTR, 'x'),
        (SHF_MERGE, 'M'),
        (SHF_STRINGS, 'S'),
        (SHF_TLS, 'T'),
        (SHF_GROUP, 'G'),
        (SHF_LINK_ORDER, 'o'),
        (SHF_GNU_RETAIN, 'R'),
        (SHF_EXCLUDE, 'e'),
    ] {
        if all & bit != 0 {
            flags.push(c);
            rest &= !bit;
        }
    }
    if rest != 0 {
        return Err(Error(format!("{}: flags {rest:#x} without a letter of the assembler", s.name)));
    }
    let kind = match s.kind {
        SHT_PROGBITS => "progbits".to_string(),
        SHT_NOBITS => "nobits".to_string(),
        SHT_NOTE => "note".to_string(),
        SHT_INIT_ARRAY => "init_array".to_string(),
        SHT_FINI_ARRAY => "fini_array".to_string(),
        SHT_PREINIT_ARRAY => "preinit_array".to_string(),
        SHT_X86_64_UNWIND if elf.machine == EM_X86_64 => "unwind".to_string(),
        k => format!("{k:#x}"),
    };
    let mut line = format!("{},\"{flags}\",{at}{kind}", quoted(&s.name));
    if all & SHF_MERGE != 0 {
        let _ = write!(line, ",{}", s.entsize.max(1));
    }
    if s.flags & SHF_GROUP != 0 {
        let (signature, comdat) =
            groups.get(&i).ok_or_else(|| Error(format!("{}: in a group that no section lists", s.name)))?;
        let _ = write!(line, ",{}{}", quoted(signature), if *comdat { ",comdat" } else { "" });
    }
    if s.flags & SHF_LINK_ORDER != 0 {
        let linked = elf.sections.get(s.link as usize).filter(|_| s.link != 0).ok_or_else(bad)?;
        let _ = write!(line, ",{}", quoted(&linked.name));
    }
    Ok(line)
}

/// The directives of a symbol that say what it is: its binding, its type,
/// its visibility and its size (`sized`: of an absolute symbol, whose label
/// is `.set`).
fn declare(out: &mut String, s: &Symbol, at: char, sized: bool) {
    let name = quoted(&s.name);
    match s.bind {
        STB_GLOBAL => {
            let _ = writeln!(out, "\t.globl\t{name}");
        }
        STB_WEAK => {
            let _ = writeln!(out, "\t.weak\t{name}");
        }
        _ => {}
    }
    let kind = match (s.kind, s.bind) {
        (_, STB_GNU_UNIQUE) => Some("gnu_unique_object"),
        (STT_OBJECT, _) if s.shndx != SHN_COMMON => Some("object"),
        (STT_FUNC, _) => Some("function"),
        (STT_TLS, _) => Some("tls_object"),
        (STT_GNU_IFUNC, _) => Some("gnu_indirect_function"),
        (STT_COMMON, _) => Some("common"),
        _ => None,
    };
    if let Some(kind) = kind {
        let _ = writeln!(out, "\t.type\t{name},{at}{kind}");
    }
    match s.visibility {
        1 => {
            let _ = writeln!(out, "\t.internal\t{name}");
        }
        2 => {
            let _ = writeln!(out, "\t.hidden\t{name}");
        }
        3 => {
            let _ = writeln!(out, "\t.protected\t{name}");
        }
        _ => {}
    }
    if (s.size != 0 || sized) && s.shndx != SHN_COMMON && s.shndx != SHN_UNDEF {
        let _ = writeln!(out, "\t.size\t{name}, {}", s.size);
    }
}

/// A symbol defined in a section, at its place: what it is, then its label.
fn label(out: &mut String, s: &Symbol, machine: u16, at: char) {
    declare(out, s, at, false);
    if machine == EM_ARM && s.kind == STT_FUNC && s.value & 1 == 1 {
        out.push_str("\t.thumb_func\n");
    }
    let _ = writeln!(out, "{}:", quoted(&s.name));
}

/// A string of bytes as the assembler reads it in quotes.
fn string_literal(bytes: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(b as char),
            b => {
                let _ = write!(s, "\\{b:03o}");
            }
        }
    }
    s.push('"');
    s
}

/// The strings that inline assembly wrote since [`keep_strings`].
static STRINGS: Mutex<Option<BTreeSet<Vec<u8>>>> = Mutex::new(None);

/// Has the strings of inline assembly kept from now on, for the listing to
/// write them as they are.
pub fn keep_strings() {
    STRINGS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default();
}

/// Tells of a string that inline assembly writes. The listing writes the
/// same bytes with it or without.
pub fn string(bytes: &[u8]) {
    if bytes.len() < 2 {
        return;
    }
    if let Some(kept) = STRINGS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        kept.insert(bytes.to_vec());
    }
}

/// The bytes of a section of code: the strings of inline assembly
/// ([`string`]) by `.ascii`, the longest that is at each place, and what is
/// between them by [`write_bytes`].
fn write_code(out: &mut String, bytes: &[u8], offset: u64, mode: Mode, big: bool, strings: &BTreeSet<Vec<u8>>) {
    let (mut start, mut at) = (0, 0);
    while at < bytes.len() && !strings.is_empty() {
        // In their order, those that begin the bytes here come one after
        // the other among those that share their first two.
        let rest = &bytes[at..];
        let Some(first) = rest.get(..2) else { break };
        let same = strings.range(first.to_vec()..).take_while(|s| s.starts_with(first));
        let Some(n) = same.filter(|s| rest.starts_with(s)).map(Vec::len).max() else {
            at += 1;
            continue;
        };
        write_bytes(out, &bytes[start..at], offset + start as u64, mode, true, big);
        let _ = writeln!(out, "\t.ascii\t{}", string_literal(&bytes[at..at + n]));
        at += n;
        start = at;
    }
    write_bytes(out, &bytes[start..], offset + start as u64, mode, true, big);
}

/// Bytes between two events of a section, from `offset` in it:
/// instructions in `Mode::Words` or `Mode::Thumb` where they are whole and
/// in their place, else bytes; in data (`code` false), strings and runs of
/// zeros apart.
fn write_bytes(out: &mut String, bytes: &[u8], offset: u64, mode: Mode, code: bool, big: bool) {
    // The bytes before the first instruction in its place.
    let unit = match mode {
        Mode::Words => 4,
        Mode::Thumb => 2,
        Mode::Bytes => 1,
    };
    let mut at = ((unit - offset % unit) % unit) as usize;
    if at > 0 {
        byte_lines(out, &bytes[..at.min(bytes.len())]);
        if at >= bytes.len() {
            return;
        }
    }
    match mode {
        Mode::Words => {
            while at + 4 <= bytes.len() {
                let b: [u8; 4] = bytes[at..at + 4].try_into().unwrap();
                let w = if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
                let _ = writeln!(out, "\t.inst\t{w:#010x}");
                at += 4;
            }
        }
        Mode::Thumb => {
            while at + 2 <= bytes.len() {
                let half = |k: usize| u16::from_le_bytes([bytes[k], bytes[k + 1]]);
                let first = half(at);
                if first >> 11 >= 0b11101 {
                    if at + 4 > bytes.len() {
                        break;
                    }
                    let _ = writeln!(out, "\t.inst.w\t{:#010x}", (first as u32) << 16 | half(at + 2) as u32);
                    at += 4;
                } else {
                    let _ = writeln!(out, "\t.inst.n\t{first:#06x}");
                    at += 2;
                }
            }
        }
        Mode::Bytes => {}
    }
    let rest = &bytes[at..];
    if code {
        byte_lines(out, rest);
        return;
    }
    // Data: strings of 4 printable characters or more, runs of 16 zeros or
    // more, bytes between.
    let mut start = 0;
    let mut k = 0;
    while k < rest.len() {
        let printable = |b: u8| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t';
        let run = rest[k..].iter().take_while(|&&b| printable(b)).count();
        let zeros = rest[k..].iter().take_while(|&&b| b == 0).count();
        if run >= 4 || zeros >= 16 {
            byte_lines(out, &rest[start..k]);
            if run >= 4 {
                // With its NUL, as a C string.
                let n = run + (rest.get(k + run) == Some(&0)) as usize;
                let _ = writeln!(out, "\t.ascii\t{}", string_literal(&rest[k..k + n]));
                k += n;
            } else {
                let _ = writeln!(out, "\t.zero\t{zeros}");
                k += zeros;
            }
            start = k;
        } else {
            k += 1;
        }
    }
    byte_lines(out, &rest[start..]);
}

/// `.byte`, 16 to a line.
fn byte_lines(out: &mut String, bytes: &[u8]) {
    for line in bytes.chunks(16) {
        out.push_str("\t.byte\t");
        for (k, b) in line.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let _ = write!(out, "{b:#04x}");
        }
        out.push('\n');
    }
}

/// A build attribute of ARM.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Attribute {
    Int(u64),
    Text(Vec<u8>),
    /// `Tag_compatibility`: a flag and the name of a vendor.
    Compat(u64, Vec<u8>),
}

/// The build attributes of the file (`Tag_File`) in a section
/// `.ARM.attributes` of the AEABI, by tag, in their order.
pub fn build_attributes(bytes: &[u8], big: bool) -> Result<Vec<(u64, Attribute)>> {
    let wrong = || Error(".ARM.attributes: not build attributes of the AEABI".into());
    if bytes.first() != Some(&b'A') {
        return Err(wrong());
    }
    let u32_at = |at: usize| -> Result<usize> {
        let b: [u8; 4] = bytes.get(at..at + 4).ok_or_else(wrong)?.try_into().unwrap();
        Ok(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) } as usize)
    };
    let uleb = |at: &mut usize| -> Result<u64> {
        let mut x = 0u64;
        let mut shift = 0;
        loop {
            let b = *bytes.get(*at).ok_or_else(wrong)?;
            *at += 1;
            if shift < 64 {
                x |= ((b & 0x7f) as u64) << shift;
            }
            if b & 0x80 == 0 {
                return Ok(x);
            }
            shift += 7;
        }
    };
    let ntbs = |at: &mut usize| -> Result<Vec<u8>> {
        let s = bytes.get(*at..).ok_or_else(wrong)?;
        let end = s.iter().position(|&b| b == 0).ok_or_else(wrong)?;
        *at += end + 1;
        Ok(s[..end].to_vec())
    };
    let mut out = vec![];
    let mut at = 1;
    while at < bytes.len() {
        let len = u32_at(at)?;
        let end = at.checked_add(len).filter(|&e| e <= bytes.len() && len > 4).ok_or_else(wrong)?;
        let mut p = at + 4;
        if ntbs(&mut p)? != b"aeabi" {
            return Err(wrong());
        }
        while p < end {
            let tag = uleb(&mut p)?;
            let sub_end = (p - 1).checked_add(u32_at(p)?).filter(|&e| e <= end).ok_or_else(wrong)?;
            p += 4;
            if tag != 1 {
                return Err(Error(".ARM.attributes: attributes of a section or of a symbol".into()));
            }
            while p < sub_end {
                let tag = uleb(&mut p)?;
                let text = matches!(tag, 4 | 5 | 67) || (tag > 32 && tag % 2 == 1);
                let value = if tag == 32 {
                    Attribute::Compat(uleb(&mut p)?, ntbs(&mut p)?)
                } else if text {
                    Attribute::Text(ntbs(&mut p)?)
                } else {
                    Attribute::Int(uleb(&mut p)?)
                };
                out.push((tag, value));
            }
        }
        at = end;
    }
    Ok(out)
}

/// The build attributes of ARM (`.ARM.attributes`), as `.eabi_attribute`:
/// the assembler writes the section from them, with those of its own target
/// that the object does not give.
fn arm_attributes(out: &mut String, bytes: &[u8], big: bool) -> Result<()> {
    out.push('\n');
    let attributes = build_attributes(bytes, big)?;
    for (tag, value) in &attributes {
        let _ = match value {
            Attribute::Int(x) => writeln!(out, "\t.eabi_attribute\t{tag}, {x}"),
            Attribute::Text(s) => writeln!(out, "\t.eabi_attribute\t{tag}, {}", string_literal(s)),
            Attribute::Compat(flag, s) => writeln!(out, "\t.eabi_attribute\t{tag}, {flag}, {}", string_literal(s)),
        };
    }
    // Those the assemblers give of their own target (its architecture, its
    // profile, its units of floats and of vectors, its unaligned accesses,
    // its extensions) and the object does not: 0, which is to say none.
    for tag in [6, 7, 8, 9, 10, 12, 14, 34, 36, 42, 44, 68, 70] {
        if !attributes.iter().any(|(t, _)| *t == tag) {
            let _ = writeln!(out, "\t.eabi_attribute\t{tag}, 0");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_quoted_where_the_assembler_needs_it() {
        assert_eq!(quoted("main"), "main");
        assert_eq!(quoted(".L.str.3"), ".L.str.3");
        assert_eq!(quoted(".Lmain$local"), "\".Lmain$local\"");
        assert_eq!(quoted("a\"b"), "\"a\\\"b\"");
        assert!(is_mapping("$x") && is_mapping("$d.12") && !is_mapping("$xyz") && !is_mapping("x"));
    }

    #[test]
    fn data_as_strings_zeros_and_bytes() {
        let mut out = String::new();
        let mut bytes = b"hello %d\n\0".to_vec();
        bytes.extend([1, 2]);
        bytes.extend([0; 20]);
        write_bytes(&mut out, &bytes, 0, Mode::Bytes, false, false);
        assert_eq!(out, "\t.ascii\t\"hello %d\\n\\000\"\n\t.byte\t0x01,0x02\n\t.zero\t20\n");
        let mut out = String::new();
        write_bytes(&mut out, &[0x70, 0x47, 0x00, 0xf0, 0x00, 0xf8], 0, Mode::Thumb, true, false);
        assert_eq!(out, "\t.inst.n\t0x4770\n\t.inst.w\t0xf000f800\n");
    }
}
