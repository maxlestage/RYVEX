//! Unwinding tables: what the unwinder of the system (libgcc, libunwind)
//! reads to walk the stack through the functions RYVEX compiles, and what
//! the personality routine of a language reads to find their landing pads.
//!
//! A backend describes each function with an [`Unwind`]: the rules that find
//! the frame of the caller at each point of the code, the calls, the landing
//! blocks. [`tables`] turns them into data objects of an ELF object:
//!
//! - one in `.eh_frame`: DWARF call frame information. A common entry (CIE,
//!   augmentation `zR`; `zPLR` for the functions with landing pads, one per
//!   personality) and one entry per function (FDE) with the rules of its
//!   prologue and of its epilogues. Pointers are relative, on 4 bytes
//!   (`pcrel | sdata4`); numbers are in the byte order of the target.
//! - one per function with landing pads in `.gcc_except_table`: the
//!   language-specific data (LSDA) of the Itanium C++ ABI. The call-site
//!   table gives, for each call, its range, its landing pad and its first
//!   action; the action table chains the clauses of each landing pad; the
//!   type table holds the types caught, the lists of types of exception
//!   specifications after it.
//! - `DW.ref.<symbol>`: 8 writable bytes (4 on i686 and ARMv7) that hold
//!   the address of a type or of the personality. The tables point at them
//!   (`indirect | pcrel | sdata4`), so that the tables themselves need no
//!   dynamic relocation, whether the executable is position-independent or
//!   not.
//!
//! ARM does not read `.eh_frame`: its unwinder follows the exception
//! handling ABI of ARM (EHABI), and [`tables`] writes for it, from the same
//! description of each function:
//!
//! - one object in `.ARM.exidx`: the index, an entry of two words per
//!   function, in the order of the code: the function (`R_ARM_PREL31`), then
//!   either its unwinding instructions themselves (the compact model with
//!   the routine `__aeabi_unwind_cpp_pr0`, three bytes of instructions at
//!   most), or where its entry of `.ARM.extab` is (`R_ARM_PREL31`), or 1
//!   for a function that calls nothing (`EXIDX_CANTUNWIND`: nothing is
//!   unwound from it).
//! - one in `.ARM.extab`: the entries of the functions whose instructions
//!   do not fit in the index (`__aeabi_unwind_cpp_pr1`, the compact model
//!   with more words, then a zero word: no descriptors of handlers for that
//!   routine), and of those with landing pads: the personality
//!   (`R_ARM_PREL31`), the words of their instructions, then the
//!   language-specific data, as above but for the lists of the exception
//!   specifications, whose entries are words that point at the types as
//!   those of the type table do (`R_ARM_REL32` to the `DW.ref` objects of 4
//!   bytes: the `pcrel | indirect` the C++ libraries of ARM Linux read).
//!
//! The instructions of ARM are not rules at each address of the code: they
//! undo the prologue at once, so the rules must be the same at every call of
//! the function, which is what they unwind from. The routines of the compact
//! model are named in the index (`R_ARM_NONE`) so that a static link takes
//! them from the library of the unwinder (`libgcc_eh.a`).
//!
//! Windows on x86-64 and on ARM64 walks the stack with the unwinding
//! information of each function (see `ryvex-x64`, module `win64`, and
//! `ryvex-a64`, module `windows`), not with these tables. For exceptions,
//! it follows the model of GCC (MinGW): the information of a function with
//! landing pads names a handler ([`windows_handler`],
//! `__gxx_personality_seh0` for C++), which the system calls as the
//! exception goes through the function, and after it comes the
//! language-specific data of the Itanium ABI ([`windows_lsda`]), the same
//! but for its type table, which holds the addresses of the types (8 bytes,
//! `absptr`) as clang writes it for `x86_64-w64-mingw32` and
//! `aarch64-w64-mingw32`.
//!
//! macOS reads other tables, written by [`crate::macho_unwind`] from the
//! same description of each function: an entry of compact unwinding
//! information per function, with the language-specific data above where
//! the function has landing pads.
//!
//! The executables RYVEX links itself have no unwinder: [`is_table`] tells
//! its linker which objects to leave out.

use crate::{Arch, CompiledFunction, Error, Result};
use ryvex_ir::{ByteOrder, Clause, Data, Function, Linkage, Reloc, RelocForm};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// The section of the call frame information.
pub const EH_FRAME: &str = ".eh_frame";
/// The section of the tables of landing pads.
pub const EXCEPT_TABLE: &str = ".gcc_except_table";
/// The section of the index of the unwinding tables of ARM.
pub const ARM_EXIDX: &str = ".ARM.exidx";
/// The section of the entries of the unwinding tables of ARM.
pub const ARM_EXTAB: &str = ".ARM.extab";

/// A change of the rules that give the frame of the caller. Registers have
/// their DWARF numbers; the CFA is the value of the stack pointer before the
/// call of the function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cfi {
    /// The CFA is this register plus this offset.
    DefCfa(u8, u32),
    /// The CFA is this register plus the offset it had.
    DefCfaRegister(u8),
    /// The CFA is the register it was plus this offset.
    DefCfaOffset(u32),
    /// The value the register had in the caller is in memory, this many
    /// bytes below the CFA.
    Saved(u8, u32),
    /// The value the register had in the caller is in memory, this many
    /// bytes above the CFA: in the frame of the caller, where PowerPC saves
    /// the return address.
    SavedAbove(u8, u32),
    /// The register has again the value it had in the caller: an epilogue
    /// read it back.
    Restored(u8),
    /// Keeps the rules, for a later `Restore`: before an epilogue.
    Remember,
    /// Takes back the rules kept: after the `ret` of an epilogue.
    Restore,
    /// The registers of the caller are those of the window before: after
    /// the `save` of SPARC (`DW_CFA_GNU_window_save`). On AArch64, the
    /// same number says that the address the function returns to is signed
    /// from here, or no longer (`DW_CFA_AARCH64_negate_ra_state`).
    WindowSave,
    /// The value the first register had in the caller is in the second.
    InRegister(u8, u8),
    /// As [`Cfi::Saved`], for a register numbered beyond 255: the `d`
    /// registers of ARM (256 to 287).
    SavedHigh(u16, u32),
}

/// A call: the bytes of its instruction, `start..end` from the start of the
/// function, and the landing pad ([`Unwind::pads`]) it unwinds to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallSite {
    pub start: u32,
    pub end: u32,
    pub pad: Option<usize>,
}

/// A landing block: where its code starts, and what it stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pad {
    pub at: u32,
    pub cleanup: bool,
    pub clauses: Vec<Clause>,
}

/// What the unwinder needs to know of a compiled function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unwind {
    /// The rules, each with the offset in the code from which it holds, in
    /// order.
    pub cfi: Vec<(u32, Cfi)>,
    /// Every call, in the order of the code.
    pub calls: Vec<CallSite>,
    pub pads: Vec<Pad>,
    pub personality: Option<String>,
    /// The types of the function: [`Function::catch_types`].
    pub types: Vec<Option<String>>,
}

impl Unwind {
    /// What the IR says of the unwinding of a function; the backend adds
    /// the rules, the calls and where the landing blocks are.
    pub fn of(f: &Function) -> Unwind {
        Unwind { personality: f.personality.clone(), types: f.catch_types(), ..Unwind::default() }
    }

    /// Once the code is placed: the landing blocks of `f`, each at the
    /// place its block got (`block_at`, the blocks in the order `order`),
    /// and each call that unwinds to one (its block in [`CallSite::pad`])
    /// pointed at its entry of [`Unwind::pads`].
    pub fn place_pads(&mut self, f: &Function, order: &[ryvex_ir::Block], block_at: &[usize]) {
        for (bi, &b) in order.iter().enumerate() {
            let first = f.block(b).insts.first().map(|&v| f.inst(v));
            let Some(ryvex_ir::Inst::LandingPad { cleanup, clauses }) = first else {
                continue;
            };
            for c in self.calls.iter_mut().filter(|c| c.pad == Some(bi)) {
                c.pad = Some(self.pads.len());
            }
            self.pads.push(Pad { at: block_at[bi] as u32, cleanup: *cleanup, clauses: clauses.clone() });
        }
    }

    /// Drops a `Restore` that nothing follows (the function ends with an
    /// epilogue), with the `Remember` before it.
    pub fn finish(&mut self, code_len: usize) {
        if let Some(&(at, Cfi::Restore)) = self.cfi.last()
            && at as usize >= code_len
        {
            self.cfi.pop();
            if let Some(i) = self.cfi.iter().rposition(|c| c.1 == Cfi::Remember) {
                self.cfi.remove(i);
            }
        }
    }
}

/// Whether a data object is one of the tables of unwinding, of ELF or of
/// Mach-O.
pub fn is_table(d: &Data) -> bool {
    use crate::macho_unwind::{COMPACT_UNWIND, MACHO_EH_FRAME, MACHO_EXCEPT_TABLE};
    matches!(
        d.section.as_deref(),
        Some(EH_FRAME | EXCEPT_TABLE | ARM_EXIDX | ARM_EXTAB | COMPACT_UNWIND | MACHO_EH_FRAME | MACHO_EXCEPT_TABLE)
    )
}

/// The error of a backend that does not compile unwinding, for a function
/// that needs it.
pub fn refuse(f: &Function, target: &str) -> Result<()> {
    if f.uses_unwind() {
        return Err(Error(format!(
            "@{}: unwinding is compiled for Linux on x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64, MIPS64, \
             s390x, SPARC64, i686 and ARMv7, for Windows on x86-64 and ARM64 and for macOS, not for {target}",
            f.name
        )));
    }
    Ok(())
}

const DW_EH_PE_OMIT: u8 = 0xff;
const DW_EH_PE_ABSPTR: u8 = 0x00;
const DW_EH_PE_ULEB128: u8 = 0x01;
/// `pcrel | sdata4`.
pub(crate) const PCREL: u8 = 0x1b;
/// `indirect | pcrel | sdata4`.
pub(crate) const INDIRECT: u8 = 0x9b;
/// `indirect | pcrel`: the encoding of the type table on ARM Linux (that of
/// `R_ARM_TARGET2` there), which its C++ libraries expect.
const ARM_TTYPE: u8 = 0x90;

pub(crate) fn uleb(out: &mut Vec<u8>, mut x: u64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

pub(crate) fn sleb(out: &mut Vec<u8>, mut x: i64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if (x == 0 && b & 0x40 == 0) || (x == -1 && b & 0x40 != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn uleb_len(x: u64) -> usize {
    let mut v = vec![];
    uleb(&mut v, x);
    v.len()
}

/// What the rules of every function of an architecture start from: the
/// factor of the offsets of saved registers, the DWARF number of the
/// register of the return address, and the rules at the entry of a
/// function, before its first instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub factor: u32,
    pub return_register: u8,
    pub rules: Vec<Cfi>,
}

/// The [`Entry`] of every architecture with registers: none for
/// WebAssembly.
pub fn entry(arch: Arch) -> Option<Entry> {
    let (factor, return_register, rules) = match arch {
        // CFA = rsp + 8; the return address at CFA - 8.
        Arch::X86_64 => (8, 16, vec![Cfi::DefCfa(7, 8), Cfi::Saved(16, 8)]),
        // CFA = esp + 4; the return address (eip, 8) at CFA - 4.
        Arch::I686 => (4, 8, vec![Cfi::DefCfa(4, 4), Cfi::Saved(8, 4)]),
        // CFA = sp; the return address in x30.
        Arch::Aarch64 => (8, 30, vec![Cfi::DefCfa(31, 0)]),
        // CFA = sp; the return address in ra.
        Arch::Riscv64 => (8, 1, vec![Cfi::DefCfa(2, 0)]),
        Arch::Riscv32 => (4, 1, vec![Cfi::DefCfa(2, 0)]),
        // CFA = sp ($r3); the return address in ra ($r1).
        Arch::Loongarch64 => (8, 1, vec![Cfi::DefCfa(3, 0)]),
        // CFA = r1; the return address in the link register (65).
        Arch::Ppc64le | Arch::Ppc64 => (8, 65, vec![Cfi::DefCfa(1, 0)]),
        // CFA = $sp; the return address in $ra.
        Arch::Mips64el | Arch::Mips64 => (8, 31, vec![Cfi::DefCfa(29, 0)]),
        // CFA = %r15 + 160: the area of the caller where the function saves
        // its registers is part of its frame; the return address in %r14.
        Arch::S390x => (8, 14, vec![Cfi::DefCfa(15, 160)]),
        // CFA = %sp + the bias of the stack; the return address in %o7.
        Arch::Sparc64 => (8, 15, vec![Cfi::DefCfa(14, 2047)]),
        // CFA = sp; the return address in lr (r14).
        Arch::Armv7 => (4, 14, vec![Cfi::DefCfa(13, 0)]),
        Arch::Wasm32 => return None,
    };
    Some(Entry { factor, return_register, rules })
}

/// What the rules of every function of an architecture start from, for
/// the unwinder of the system: the factor of the offsets of saved
/// registers, the register of the return address, and the call frame
/// instructions for the entry of a function.
pub(crate) fn common(arch: Arch) -> Result<(u32, u8, Vec<u8>)> {
    let supported = matches!(
        arch,
        Arch::X86_64
            | Arch::Aarch64
            | Arch::Riscv64
            | Arch::Loongarch64
            | Arch::Ppc64le
            | Arch::Ppc64
            | Arch::Mips64el
            | Arch::Mips64
            | Arch::S390x
            | Arch::Sparc64
            | Arch::I686
    );
    let Some(e) = entry(arch).filter(|_| supported) else {
        return Err(Error(format!("no unwinding tables for {}", arch.name())));
    };
    let rules: Vec<(u32, Cfi)> = e.rules.iter().map(|&r| (0, r)).collect();
    let initial = instructions(arch.byte_order(), &rules, e.factor, "")?;
    Ok((e.factor, e.return_register, initial))
}

/// The name of the object that holds the address of `symbol`.
fn slot_name(symbol: &str) -> String {
    format!("DW.ref.{symbol}")
}

/// `x` on `N` bytes, in the byte order `order`.
fn bytes<const N: usize>(order: ByteOrder, x: u64) -> [u8; N] {
    let mut out = [0; N];
    order.write(x, &mut out);
    out
}

/// The call frame instructions of the rules of a function (`name`, for the
/// errors), each from its offset in the code: the same in `.eh_frame` and
/// in `.debug_frame`, with a code alignment factor of 1 and a data
/// alignment factor of `-factor`.
pub fn instructions(order: ByteOrder, rules: &[(u32, Cfi)], factor: u32, name: &str) -> Result<Vec<u8>> {
    let mut out = vec![];
    let mut at = 0u32;
    for &(offset, rule) in rules {
        let delta = offset.checked_sub(at).ok_or_else(|| Error(format!("@{name}: unwinding rules out of order")))?;
        at = offset;
        match delta {
            0 => {}
            1..=0x3f => out.push(0x40 | delta as u8),
            0x40..=0xff => out.extend([0x02, delta as u8]),
            0x100..=0xffff => {
                out.push(0x03);
                out.extend(bytes::<2>(order, delta as u64))
            }
            _ => {
                out.push(0x04);
                out.extend(bytes::<4>(order, delta as u64))
            }
        }
        match rule {
            Cfi::DefCfa(reg, offset) => {
                out.push(0x0c);
                uleb(&mut out, reg as u64);
                uleb(&mut out, offset as u64)
            }
            Cfi::DefCfaRegister(reg) => {
                out.push(0x0d);
                uleb(&mut out, reg as u64)
            }
            Cfi::DefCfaOffset(offset) => {
                out.push(0x0e);
                uleb(&mut out, offset as u64)
            }
            Cfi::Saved(reg, below) => {
                if below % factor != 0 {
                    return Err(Error(format!("@{name}: a register saved {below} bytes below the frame address")));
                }
                if reg < 0x40 {
                    out.push(0x80 | reg);
                } else {
                    out.push(0x05);
                    uleb(&mut out, reg as u64);
                }
                uleb(&mut out, (below / factor) as u64)
            }
            Cfi::SavedAbove(reg, above) => {
                if above % factor != 0 {
                    return Err(Error(format!("@{name}: a register saved {above} bytes above the frame address")));
                }
                // DW_CFA_offset_extended_sf: a factored offset with a sign.
                out.push(0x11);
                uleb(&mut out, reg as u64);
                sleb(&mut out, -((above / factor) as i64))
            }
            Cfi::Restored(reg) => {
                if reg < 0x40 {
                    out.push(0xc0 | reg);
                } else {
                    out.push(0x06);
                    uleb(&mut out, reg as u64);
                }
            }
            Cfi::Remember => out.push(0x0a),
            Cfi::Restore => out.push(0x0b),
            Cfi::WindowSave => out.push(0x2d),
            Cfi::InRegister(reg, other) => {
                out.push(0x09);
                uleb(&mut out, reg as u64);
                uleb(&mut out, other as u64)
            }
            Cfi::SavedHigh(reg, below) => {
                if below % factor != 0 {
                    return Err(Error(format!("@{name}: a register saved {below} bytes below the frame address")));
                }
                // DW_CFA_offset_extended.
                out.push(0x05);
                uleb(&mut out, reg as u64);
                uleb(&mut out, (below / factor) as u64)
            }
        }
    }
    Ok(out)
}

/// Ends an entry of `.eh_frame` started at `start`: pads it to 8 bytes with
/// `DW_CFA_nop` and writes its length.
pub(crate) fn close(order: ByteOrder, out: &mut Vec<u8>, start: usize) {
    while !(out.len() - start).is_multiple_of(8) {
        out.push(0);
    }
    let len = (out.len() - start - 4) as u64;
    order.write(len, &mut out[start..start + 4]);
}

/// How the type table of the language-specific data points at the types.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Types {
    /// 4 bytes relative to the entry, to the `DW.ref` object that holds
    /// the address of the type (`indirect | pcrel | sdata4`).
    Indirect,
    /// The same, `indirect | pcrel` (that of ARM Linux); the lists of the
    /// exception specifications are such words too.
    Arm,
    /// The address of the type itself, 8 bytes (`absptr`): Windows, whose
    /// loader moves such addresses (MinGW, as clang writes it).
    Absolute,
    /// 4 bytes relative to the entry, to the entry of the global offset
    /// table that holds the address of the type (`indirect | pcrel |
    /// sdata4`, [`RelocForm::GotRel32`]): Mach-O, as clang writes it.
    Got,
}

/// The language-specific data of a function with landing pads, and the
/// relocations of its type table. On ARM, the lists of the exception
/// specifications are words that point at the types, as the type table
/// does.
pub(crate) fn lsda(u: &Unwind, types: Types) -> (Vec<u8>, Vec<Reloc>) {
    let arm = types == Types::Arm;
    let type_index = |t: &Option<String>| u.types.iter().position(|x| x == t).expect("a type of the function") + 1;
    // The lists of exception specifications, after the type table: type
    // numbers, then 0. A filter is minus one, minus the offset of its list.
    // On ARM, the types themselves (`None` ends a list), a filter minus one
    // minus the number of words before its list.
    let mut specs: Vec<u8> = vec![];
    let mut spec_words: Vec<Option<&str>> = vec![];
    let mut spec_at: HashMap<&Vec<String>, i64> = HashMap::new();
    // The action table: (filter, displacement to the next record) records,
    // each chain written from its end. An action is one plus the offset of
    // its first record.
    let mut actions: Vec<u8> = vec![];
    let mut chains: HashMap<(&Vec<Clause>, bool), u64> = HashMap::new();
    let mut first_action = vec![];
    for pad in &u.pads {
        if pad.clauses.is_empty() {
            // Nothing to compare: a cleanup.
            first_action.push(0);
            continue;
        }
        if let Some(&a) = chains.get(&(&pad.clauses, pad.cleanup)) {
            first_action.push(a);
            continue;
        }
        let mut filters: Vec<i64> = pad
            .clauses
            .iter()
            .map(|c| match c {
                Clause::Catch(t) => type_index(t) as i64,
                Clause::Filter(list) => *spec_at.entry(list).or_insert_with(|| {
                    if arm {
                        let at = spec_words.len() as i64;
                        spec_words.extend(list.iter().map(|t| Some(t.as_str())));
                        spec_words.push(None);
                        return -(at + 1);
                    }
                    let at = specs.len() as i64;
                    for t in list {
                        uleb(&mut specs, type_index(&Some(t.clone())) as u64);
                    }
                    specs.push(0);
                    -(at + 1)
                }),
                // Refused with the function before ([`crate::asm::barriers`]).
                Clause::State(_) => 0,
            })
            .collect();
        if pad.cleanup {
            filters.push(0);
        }
        let mut next: Option<usize> = None;
        for &filter in filters.iter().rev() {
            let record = actions.len();
            sleb(&mut actions, filter);
            let field = actions.len() as i64;
            sleb(&mut actions, next.map_or(0, |n| n as i64 - field));
            next = Some(record);
        }
        let a = next.expect("at least one clause") as u64 + 1;
        chains.insert((&pad.clauses, pad.cleanup), a);
        first_action.push(a);
    }
    let mut sites = vec![];
    for c in &u.calls {
        uleb(&mut sites, c.start as u64);
        uleb(&mut sites, (c.end - c.start) as u64);
        uleb(&mut sites, c.pad.map_or(0, |p| u.pads[p].at as u64));
        uleb(&mut sites, c.pad.map_or(0, |p| first_action[p]));
    }
    let mut out = vec![DW_EH_PE_OMIT];
    let mut relocs = vec![];
    if u.types.is_empty() && specs.is_empty() && spec_words.is_empty() {
        out.extend([DW_EH_PE_OMIT, DW_EH_PE_ULEB128]);
        uleb(&mut out, sites.len() as u64);
        out.extend(sites);
        out.extend(actions);
        return (out, relocs);
    }
    // The type table ends at the base the header gives the distance to; its
    // entries are aligned, with zeros after the actions for that.
    let after = 1 + uleb_len(sites.len() as u64) + sites.len() + actions.len();
    let entry = if types == Types::Absolute { 8 } else { 4 };
    let types_len = entry * u.types.len();
    let pad = (0..8)
        .find(|&pad| (2 + uleb_len((after + pad + types_len) as u64) + after + pad).is_multiple_of(4))
        .unwrap_or(0);
    out.push(match types {
        Types::Indirect | Types::Got => INDIRECT,
        Types::Arm => ARM_TTYPE,
        Types::Absolute => DW_EH_PE_ABSPTR,
    });
    uleb(&mut out, (after + pad + types_len) as u64);
    out.push(DW_EH_PE_ULEB128);
    uleb(&mut out, sites.len() as u64);
    out.extend(sites);
    out.extend(actions);
    out.resize(out.len() + pad, 0);
    let mut word = |out: &mut Vec<u8>, t: Option<&str>| {
        if let Some(symbol) = t {
            let (symbol, form) = match types {
                Types::Absolute => (symbol.to_string(), RelocForm::Abs64),
                Types::Got => (symbol.to_string(), RelocForm::GotRel32),
                _ => (slot_name(symbol), RelocForm::Rel32),
            };
            relocs.push(Reloc { offset: out.len() as u32, symbol, addend: 0, form });
        }
        out.resize(out.len() + entry, 0);
    };
    // Type `n` is `4 n` bytes before the base: the last one first.
    for t in u.types.iter().rev() {
        word(&mut out, t.as_deref());
    }
    out.extend(specs);
    for t in spec_words {
        word(&mut out, t);
    }
    (out, relocs)
}

/// The language-specific data of a function with landing pads on Windows
/// (x86-64 and ARM64), that the unwinding information of the function
/// carries after its handler (MinGW: [`windows_handler`]): the type table
/// holds the addresses of the types themselves, 8 bytes each. The
/// relocations count from the start of the data.
pub fn windows_lsda(u: &Unwind) -> (Vec<u8>, Vec<Reloc>) {
    lsda(u, Types::Absolute)
}

/// Whether a personality is a handler of the exceptions of Windows of
/// GCC's model (MinGW), which the system calls with its own arguments and
/// which gives the Itanium data after it to the personality of the
/// language (`_GCC_specific_handler`): `__gxx_personality_seh0` of C++,
/// `__gcc_personality_seh0` of C, the personality of Rust for
/// `windows-gnu`.
pub fn windows_handler(personality: &str) -> bool {
    personality.ends_with("_seh0") || personality == "rust_eh_personality"
}

thread_local! {
    static ALL: Cell<bool> = const { Cell::new(true) };
    static LEFT_OUT: RefCell<Vec<Rules>> = const { RefCell::new(vec![]) };
}

/// A function, and the rules that find the frame of its caller, each from
/// an offset in its code.
pub type Rules = (String, Vec<(u32, Cfi)>);

/// What [`scoped`] says on this thread.
pub fn all() -> bool {
    ALL.with(Cell::get)
}

/// Whether every function compiled on this thread has its entry in
/// [`tables`], until the value returned is dropped, when the setting of
/// before comes back: not with `-fno-asynchronous-unwind-tables` of C.
#[must_use]
pub fn scoped(all: bool) -> Scope {
    Scope(ALL.with(|c| c.replace(all)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(bool);

impl Drop for Scope {
    fn drop(&mut self) {
        ALL.with(|c| c.set(self.0));
    }
}

/// The functions the last [`tables`] of this thread has no entry for: a
/// debugger is told of them apart (`.debug_frame`).
pub fn left_out() -> Vec<Rules> {
    LEFT_OUT.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

/// The data objects that hold the unwinding tables of the functions of an
/// object: `u[i]` describes `functions[i]`.
///
/// Within [`scoped`]`(false)`, only the functions that catch or clean up
/// have an entry; the rules of the others are for [`left_out`].
pub fn tables(arch: Arch, functions: &[CompiledFunction], u: &[Unwind]) -> Result<Vec<Data>> {
    if arch == Arch::Armv7 {
        return arm_tables(functions, u);
    }
    let all = ALL.with(Cell::get);
    LEFT_OUT.with(|l| l.borrow_mut().clear());
    let (factor, return_register, initial) = common(arch)?;
    let order = arch.byte_order();
    let mut frames: Vec<u8> = vec![];
    let mut frame_relocs = vec![];
    let mut out = vec![];
    // The symbols the tables read the address of, through an object each.
    let mut slots: Vec<&str> = vec![];
    // The common entries written: the personality of each and its offset.
    let mut cies: Vec<(Option<&str>, usize)> = vec![];
    for (i, (f, u)) in functions.iter().zip(u).enumerate() {
        if !all && u.pads.is_empty() {
            LEFT_OUT.with(|l| l.borrow_mut().push((f.name.clone(), u.cfi.clone())));
            continue;
        }
        // A function without landing pads needs no personality: the
        // unwinder goes through its frames with the rules alone.
        let personality = u.personality.as_deref().filter(|_| !u.pads.is_empty());
        let cie = match cies.iter().find(|c| c.0 == personality) {
            Some(c) => c.1,
            None => {
                let start = frames.len();
                frames.extend([0; 8]); // the length, and 0: a CIE
                frames.push(1); // the version
                frames.extend(if personality.is_some() { &b"zPLR\0"[..] } else { &b"zR\0"[..] });
                uleb(&mut frames, 1); // code alignment factor
                sleb(&mut frames, -(factor as i64)); // data alignment factor
                frames.push(return_register);
                match personality {
                    Some(p) => {
                        uleb(&mut frames, 7);
                        frames.push(INDIRECT);
                        frame_relocs.push(Reloc {
                            offset: frames.len() as u32,
                            symbol: slot_name(p),
                            addend: 0,
                            form: RelocForm::Rel32,
                        });
                        frames.extend([0; 4]);
                        frames.push(PCREL); // the pointers to the LSDA
                        if !slots.contains(&p) {
                            slots.push(p);
                        }
                    }
                    None => uleb(&mut frames, 1),
                }
                frames.push(PCREL); // the pointers to the functions
                frames.extend(&initial);
                close(order, &mut frames, start);
                cies.push((personality, start));
                start
            }
        };
        let start = frames.len();
        frames.extend([0; 4]);
        frames.extend(bytes::<4>(order, (start + 4 - cie) as u64));
        frame_relocs.push(Reloc {
            offset: frames.len() as u32,
            symbol: f.name.clone(),
            addend: 0,
            form: RelocForm::Rel32,
        });
        frames.extend([0; 4]);
        frames.extend(bytes::<4>(order, f.code.len() as u64));
        if personality.is_some() {
            let name = format!("GCC_except_table{i}");
            uleb(&mut frames, 4);
            frame_relocs.push(Reloc {
                offset: frames.len() as u32,
                symbol: name.clone(),
                addend: 0,
                form: RelocForm::Rel32,
            });
            frames.extend([0; 4]);
            let (bytes, relocs) = lsda(u, Types::Indirect);
            for t in u.types.iter().flatten() {
                if !slots.contains(&t.as_str()) {
                    slots.push(t);
                }
            }
            out.push(Data {
                name,
                linkage: Linkage::Local,
                writable: false,
                align: 4,
                bytes,
                zeros: 0,
                section: Some(EXCEPT_TABLE.into()),
                relocs,
            });
        } else {
            uleb(&mut frames, 0);
        }
        frames.extend(instructions(order, &u.cfi, factor, &f.name)?);
        close(order, &mut frames, start);
    }
    if !frames.is_empty() {
        out.insert(
            0,
            Data {
                name: "__ryvex_eh_frame".into(),
                linkage: Linkage::Local,
                writable: false,
                align: 8,
                bytes: frames,
                zeros: 0,
                section: Some(EH_FRAME.into()),
                relocs: frame_relocs,
            },
        );
    }
    out.extend(slot_objects(arch, &slots));
    Ok(out)
}

/// The objects that hold the addresses of `symbols`: 8 bytes, or 4 on the
/// targets of 32 bits.
fn slot_objects(arch: Arch, symbols: &[&str]) -> Vec<Data> {
    let (size, form) = if arch.pointer_bits() == 32 { (4, RelocForm::Abs32) } else { (8, RelocForm::Abs64) };
    symbols
        .iter()
        .map(|&symbol| Data {
            name: slot_name(symbol),
            linkage: Linkage::Local,
            writable: true,
            align: size,
            bytes: vec![0; size as usize],
            zeros: 0,
            section: None,
            relocs: vec![Reloc { offset: 0, symbol: symbol.into(), addend: 0, form }],
        })
        .collect()
}

/// The unwinding instruction of ARM that ends the others.
const ARM_FINISH: u8 = 0xb0;

/// The register (by its DWARF number) and the offset the frame address is
/// found from, and where each register saved is, in bytes below it.
type ArmFrame = (u16, u32, Vec<(u16, u32)>);

/// The frame of a function of ARM: the rules of `u` at each of its calls,
/// which must agree.
fn arm_frame(u: &Unwind, name: &str) -> Result<ArmFrame> {
    type State = ArmFrame;
    let entry = entry(Arch::Armv7).expect("ARM has registers");
    let mut state: State = (0, 0, vec![]);
    let apply = |state: &mut State, rule: Cfi, kept: &mut Vec<State>| -> Result<()> {
        let mut save = |reg: u16, below: u32| {
            state.2.retain(|s| s.0 != reg);
            state.2.push((reg, below));
        };
        match rule {
            Cfi::DefCfa(reg, off) => (state.0, state.1) = (reg as u16, off),
            Cfi::DefCfaRegister(reg) => state.0 = reg as u16,
            Cfi::DefCfaOffset(off) => state.1 = off,
            Cfi::Saved(reg, below) => save(reg as u16, below),
            Cfi::SavedHigh(reg, below) => save(reg, below),
            Cfi::Restored(reg) => state.2.retain(|s| s.0 != reg as u16),
            Cfi::Remember => kept.push(state.clone()),
            Cfi::Restore => *state = kept.pop().ok_or_else(|| Error(format!("@{name}: a restore of no rules")))?,
            Cfi::SavedAbove(..) | Cfi::WindowSave | Cfi::InRegister(..) => {
                return Err(Error(format!("@{name}: the rule {rule:?} has no unwinding instruction on ARM")));
            }
        }
        Ok(())
    };
    let mut kept = vec![];
    for &rule in &entry.rules {
        apply(&mut state, rule, &mut kept)?;
    }
    let mut rules = u.cfi.iter().peekable();
    let mut at_calls: Option<State> = None;
    for c in &u.calls {
        while let Some(&(_, rule)) = rules.next_if(|r| r.0 <= c.start) {
            apply(&mut state, rule, &mut kept)?;
        }
        match &at_calls {
            Some(s) if *s != state => {
                return Err(Error(format!("@{name}: the frame differs between two calls, which ARM cannot unwind")));
            }
            Some(_) => {}
            None => at_calls = Some(state.clone()),
        }
    }
    at_calls.ok_or_else(|| Error(format!("@{name}: no call to unwind from")))
}

/// Moves the virtual stack pointer of the unwinder of ARM by `delta` bytes.
fn arm_adjust(ops: &mut Vec<u8>, mut delta: i64) {
    while delta > 0 {
        // vsp = vsp + 4 + 4 x (0 to 63)
        let k = delta.min(0x100);
        ops.push(((k - 4) >> 2) as u8);
        delta -= k;
    }
    while delta < 0 {
        // vsp = vsp - 4 - 4 x (0 to 63)
        let k = (-delta).min(0x100);
        ops.push(0x40 | ((k - 4) >> 2) as u8);
        delta += k;
    }
}

/// The unwinding instructions of ARM that undo the frame of a function:
/// the virtual stack pointer of the unwinder from the register the frame
/// address is found from, then each register read back from where it was
/// saved, from the lowest address up (those that are next to each other in
/// one instruction), the stack pointer of the caller last. Without `pc`
/// among them, the return address is `lr`.
fn arm_opcodes(u: &Unwind, name: &str) -> Result<Vec<u8>> {
    let (reg, offset, mut saved) = arm_frame(u, name)?;
    let mut ops = vec![];
    match reg {
        13 => {}
        // vsp = r[reg]
        0..=12 | 14 => ops.push(0x90 | reg as u8),
        _ => return Err(Error(format!("@{name}: a frame address from the register {reg}"))),
    }
    // Where the virtual stack pointer is, from the frame address.
    let mut vsp = -(offset as i64);
    saved.sort_by_key(|&(reg, below)| (std::cmp::Reverse(below), reg));
    let mut i = 0;
    while i < saved.len() {
        let (first, below) = saved[i];
        let at = -(below as i64);
        let wide = (256..288).contains(&first);
        if !wide && first > 15 || first == 13 || first == 15 {
            return Err(Error(format!("@{name}: the register {first} has no unwinding instruction on ARM")));
        }
        let size = if wide { 8 } else { 4 };
        // The registers after it, each the next one up in memory: of the
        // same group for an integer one (r0-r3, r4-r15), the next `d` for a
        // `d` one (in the same half of the 32).
        let mut last = i;
        while let Some(&(next, b)) = saved.get(last + 1) {
            let (prev, pb) = saved[last];
            let follows = pb as i64 - b as i64 == size;
            let same = if wide {
                next == prev + 1 && (next - 256) / 16 == (first - 256) / 16
            } else {
                next > prev && next < 15 && next != 13 && (next >= 4) == (first >= 4)
            };
            if !(follows && same) {
                break;
            }
            last += 1;
        }
        arm_adjust(&mut ops, at - vsp);
        if wide {
            // Pop d[s]-d[s+c] saved by vpush (d16-d31: 0xc8).
            let s = (first - 256) % 16;
            let c = saved[last].0 - first;
            ops.extend([if first >= 272 { 0xc8 } else { 0xc9 }, (s << 4 | c) as u8]);
        } else if first < 4 {
            // Pop r0-r3 under a mask.
            let mask: u16 = saved[i..=last].iter().map(|s| 1 << s.0).sum();
            ops.extend([0xb1, mask as u8]);
        } else {
            // Pop r4-r15 under a mask.
            let mask: u16 = saved[i..=last].iter().map(|s| 1 << (s.0 - 4)).sum();
            ops.extend([0x80 | (mask >> 8) as u8, mask as u8]);
        }
        vsp = at + size * (last - i + 1) as i64;
        i = last + 1;
    }
    arm_adjust(&mut ops, -vsp);
    Ok(ops)
}

/// `bytes` in words of 4, the first byte the high one of its word, written
/// in the order of ARM (little-endian); the rest of the last word filled
/// with [`ARM_FINISH`].
fn arm_words(out: &mut Vec<u8>, bytes: &[u8]) {
    for chunk in bytes.chunks(4) {
        let mut w = [ARM_FINISH; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        out.extend(u32::from_be_bytes(w).to_le_bytes());
    }
}

/// The index and the entries of the unwinding tables of ARM (see the top of
/// this module), and the objects of the types the entries read.
fn arm_tables(functions: &[CompiledFunction], u: &[Unwind]) -> Result<Vec<Data>> {
    const EXTAB: &str = "__ryvex_arm_extab";
    let (mut index, mut index_relocs) = (vec![], vec![]);
    let (mut extab, mut extab_relocs) = (vec![], vec![]);
    let mut slots: Vec<&str> = vec![];
    let reloc = |offset: usize, symbol: &str, addend: i64, form: RelocForm| Reloc {
        offset: offset as u32,
        symbol: symbol.into(),
        addend,
        form,
    };
    for (f, u) in functions.iter().zip(u) {
        let at = index.len();
        index_relocs.push(reloc(at, &f.name, 0, RelocForm::Prel31));
        index.extend([0; 4]);
        if u.calls.is_empty() {
            // Nothing is unwound from a function that calls nothing: the
            // exceptions of ARM come from calls (EXIDX_CANTUNWIND).
            index.extend(1u32.to_le_bytes());
            continue;
        }
        let ops = arm_opcodes(u, &f.name)?;
        // A function without landing pads needs no personality.
        let personality = u.personality.as_deref().filter(|_| !u.pads.is_empty());
        if personality.is_none() && ops.len() <= 3 {
            // The compact model in the index: 0x80, then the instructions.
            index_relocs.push(reloc(at, "__aeabi_unwind_cpp_pr0", 0, RelocForm::Needs));
            let mut w = vec![0x80];
            w.extend(&ops);
            arm_words(&mut index, &w);
            continue;
        }
        let start = extab.len();
        index_relocs.push(reloc(at + 4, EXTAB, start as i64, RelocForm::Prel31));
        index.extend([0; 4]);
        let Some(p) = personality else {
            // The compact model with more words: 0x81, the number of words
            // after the first, the instructions; then the descriptors of the
            // routine, none here, which a zero word ends.
            index_relocs.push(reloc(at, "__aeabi_unwind_cpp_pr1", 0, RelocForm::Needs));
            let words = (ops.len() + 1) / 4;
            let mut w = vec![0x81, words as u8];
            w.extend(&ops);
            arm_words(&mut extab, &w);
            extab.extend([0; 4]);
            continue;
        };
        // The personality, then the number of words of the instructions
        // after the first and the instructions; then the data of the
        // language.
        extab_relocs.push(reloc(start, p, 0, RelocForm::Prel31));
        extab.extend([0; 4]);
        let words = (ops.len() + 1).div_ceil(4) - 1;
        if words > 255 {
            return Err(Error(format!("@{}: too many unwinding instructions", f.name)));
        }
        let mut w = vec![words as u8];
        w.extend(&ops);
        arm_words(&mut extab, &w);
        let (bytes, relocs) = lsda(u, Types::Arm);
        let base = extab.len();
        extab_relocs.extend(relocs.into_iter().map(|r| Reloc { offset: r.offset + base as u32, ..r }));
        extab.extend(bytes);
        extab.resize(extab.len().next_multiple_of(4), 0);
        for t in u.types.iter().flatten() {
            if !slots.contains(&t.as_str()) {
                slots.push(t);
            }
        }
    }
    let mut out = vec![];
    let table = |name: &str, section: &str, bytes: Vec<u8>, relocs: Vec<Reloc>| Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 4,
        bytes,
        zeros: 0,
        section: Some(section.into()),
        relocs,
    };
    if !index.is_empty() {
        out.push(table("__ryvex_arm_exidx", ARM_EXIDX, index, index_relocs));
    }
    if !extab.is_empty() {
        out.push(table(EXTAB, ARM_EXTAB, extab, extab_relocs));
    }
    out.extend(slot_objects(Arch::Armv7, &slots));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str, len: usize) -> CompiledFunction {
        CompiledFunction {
            name: name.into(),
            linkage: Linkage::Export,
            code: vec![0x90; len],
            relocs: vec![],
            align: 16,
            thumb: false,
        }
    }

    /// The prologue of x86-64 (`push rbp; mov rbp, rsp; sub rsp, 32;
    /// mov [rbp - 8], rbx`) and an epilogue in the middle of the code: the
    /// bytes of the CIE and of the FDE, as `llvm-dwarfdump --eh-frame` reads
    /// them.
    #[test]
    fn frame_entries_of_a_known_prologue() {
        let u = Unwind {
            cfi: vec![
                (1, Cfi::DefCfaOffset(16)),
                (1, Cfi::Saved(6, 16)),
                (4, Cfi::DefCfaRegister(6)),
                (12, Cfi::Saved(3, 24)),
                (30, Cfi::Remember),
                (30, Cfi::DefCfa(7, 8)),
                (30, Cfi::Restored(3)),
                (30, Cfi::Restored(6)),
                (31, Cfi::Restore),
            ],
            ..Unwind::default()
        };
        let data = tables(Arch::X86_64, &[function("f", 40)], &[u]).unwrap();
        assert_eq!(data.len(), 1);
        let d = &data[0];
        assert_eq!((d.section.as_deref(), d.align, d.writable), (Some(".eh_frame"), 8, false));
        #[rustfmt::skip]
        let want: &[u8] = &[
            // CIE: length 20, id 0, version 1, "zR", code 1, data -8, RA 16,
            // 1 byte of augmentation (pcrel sdata4), def_cfa r7+8,
            // offset r16 at cfa-8, nops.
            20, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
            // FDE: length 36, the CIE 28 bytes before this field, the
            // function (a relocation), its 40 bytes, no augmentation data.
            36, 0, 0, 0, 28, 0, 0, 0, 0, 0, 0, 0, 40, 0, 0, 0, 0,
            0x41, 0x0e, 16, 0x86, 2, // at 1: def_cfa_offset 16; rbp at cfa-16
            0x43, 0x0d, 6, // at 4: def_cfa_register rbp
            0x48, 0x83, 3, // at 12: rbx at cfa-24
            0x52, 0x0a, 0x0c, 7, 8, // at 30: remember; def_cfa rsp+8
            0xc3, 0xc6, // rbx and rbp are back
            0x41, 0x0b, // at 31: restore_state
            0, 0, 0,
        ];
        assert_eq!(d.bytes, want);
        assert_eq!(d.relocs, [Reloc { offset: 32, symbol: "f".into(), addend: 0, form: RelocForm::Rel32 }]);
    }

    /// A function with landing pads: the CIE names the personality, the FDE
    /// its LSDA; the LSDA has a call-site per call, the chains of actions
    /// and the type table; the addresses of the types and of the
    /// personality are read through objects of their own.
    #[test]
    fn landing_pads_and_their_types() {
        let catch = |t: &str| Clause::Catch(Some(t.into()));
        let u = Unwind {
            cfi: vec![],
            calls: vec![
                CallSite { start: 4, end: 9, pad: Some(0) },
                CallSite { start: 9, end: 14, pad: None },
                CallSite { start: 20, end: 25, pad: Some(1) },
                CallSite { start: 30, end: 35, pad: Some(2) },
            ],
            pads: vec![
                Pad { at: 40, cleanup: false, clauses: vec![catch("_ZTIi"), Clause::Catch(None)] },
                Pad { at: 50, cleanup: true, clauses: vec![] },
                Pad { at: 60, cleanup: true, clauses: vec![catch("_ZTId"), Clause::Filter(vec!["_ZTIi".into()])] },
            ],
            personality: Some("__gxx_personality_v0".into()),
            types: vec![Some("_ZTIi".into()), None, Some("_ZTId".into())],
        };
        let plain = Unwind { personality: Some("__gxx_personality_v0".into()), ..Unwind::default() };
        let data = tables(Arch::X86_64, &[function("f", 70), function("g", 8)], &[u, plain]).unwrap();
        let names: Vec<&str> = data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["__ryvex_eh_frame", "GCC_except_table0", "DW.ref.__gxx_personality_v0", "DW.ref._ZTIi", "DW.ref._ZTId"]
        );
        // Two CIEs: `g` has no landing pad, so no personality.
        let frames = &data[0];
        assert_eq!(&frames.bytes[9..14], b"zPLR\0");
        let targets: Vec<&str> = frames.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(targets, ["DW.ref.__gxx_personality_v0", "f", "GCC_except_table0", "g"]);
        let table = &data[1];
        assert_eq!((table.section.as_deref(), table.align), (Some(".gcc_except_table"), 4));
        #[rustfmt::skip]
        let want: &[u8] = &[
            0xff, 0x9b, 41, 0x01, 16,
            4, 5, 40, 3, // the first call: pad at 40, action 3
            9, 5, 0, 0, // no landing pad
            20, 5, 50, 0, // a cleanup
            30, 5, 60, 9, // pad at 60, action 9
            2, 0, // catch type 2 (every exception), the end
            1, 0x7d, // catch type 1, then the record 3 bytes before
            0, 0, // a cleanup, the end
            0x7f, 0x7d, // the filter, then the cleanup
            3, 0x7d, // catch type 3, then the filter
            0, // padding
            0, 0, 0, 0, // type 3: _ZTId
            0, 0, 0, 0, // type 2: every exception
            0, 0, 0, 0, // type 1: _ZTIi
            1, 0, // the filter: type 1
        ];
        assert_eq!(table.bytes, want);
        let relocs: Vec<(u32, &str)> = table.relocs.iter().map(|r| (r.offset, r.symbol.as_str())).collect();
        assert_eq!(relocs, [(32, "DW.ref._ZTId"), (40, "DW.ref._ZTIi")]);
        assert!(data[2..].iter().all(|d| d.writable && d.bytes.len() == 8 && d.relocs[0].form == RelocForm::Abs64));
    }

    /// The prologue of PowerPC64 (`mflr r0; std r0, 16(r1); std r31, -8(r1);
    /// mr r31, r1`) in a big-endian object: the return address (the link
    /// register, 65) above the frame address, the numbers of the entries in
    /// the byte order of the target.
    #[test]
    fn a_register_saved_above_the_frame_address_big_endian() {
        let u = Unwind {
            cfi: vec![(8, Cfi::SavedAbove(65, 16)), (12, Cfi::Saved(31, 8)), (16, Cfi::DefCfaRegister(31))],
            ..Unwind::default()
        };
        let data = tables(Arch::Ppc64, &[function("f", 0x140)], &[u]).unwrap();
        #[rustfmt::skip]
        let want: &[u8] = &[
            // CIE: length 20, id 0, version 1, "zR", code 1, data -8, RA 65,
            // pcrel sdata4, def_cfa r1+0, nops.
            0, 0, 0, 20, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 65, 1, 0x1b, 0x0c, 1, 0, 0, 0, 0, 0,
            // FDE: length 28, the CIE 28 bytes before, the function, 0x140
            // bytes, no augmentation data.
            0, 0, 0, 28, 0, 0, 0, 28, 0, 0, 0, 0, 0, 0, 1, 0x40, 0,
            0x48, 0x11, 65, 0x7e, // at 8: offset_extended_sf lr, cfa+16
            0x44, 0x9f, 1, // at 12: r31 at cfa-8
            0x44, 0x0d, 31, // at 16: def_cfa_register r31
            0, 0, 0, 0, 0,
        ];
        assert_eq!(data[0].bytes, want);
    }

    /// The rules of SPARC after its `save` (the frame address from %fp,
    /// the window of the caller, the return address in %i7), and the entry
    /// of the targets without tables of their own: `.debug_frame` only.
    #[test]
    fn register_windows_and_the_entries_of_every_target() {
        let rules = [Cfi::DefCfaRegister(30), Cfi::WindowSave, Cfi::InRegister(15, 31)].map(|r| (4, r));
        let bytes = instructions(ByteOrder::Big, &rules, 8, "f").unwrap();
        assert_eq!(bytes, [0x44, 0x0d, 30, 0x2d, 0x09, 15, 31]);
        let s390x = entry(Arch::S390x).unwrap();
        assert_eq!((s390x.factor, s390x.return_register, &s390x.rules[..]), (8, 14, &[Cfi::DefCfa(15, 160)][..]));
        let i686 = entry(Arch::I686).unwrap();
        let initial = instructions(ByteOrder::Little, &i686.rules.iter().map(|&r| (0, r)).collect::<Vec<_>>(), 4, "");
        assert_eq!(initial.unwrap(), [0x0c, 4, 4, 0x88, 1]);
        assert!(entry(Arch::Wasm32).is_none());
        // A d register of ARM: DW_CFA_offset_extended, its number on two
        // bytes of LEB128.
        let armv7 = entry(Arch::Armv7).unwrap();
        assert_eq!((armv7.factor, armv7.return_register), (4, 14));
        let saved = instructions(ByteOrder::Little, &[(8, Cfi::SavedHigh(264, 16))], 4, "f").unwrap();
        assert_eq!(saved, [0x48, 0x05, 0x88, 0x02, 4]);
        // The unwinder of the system gets tables only where the backends
        // compile unwinding.
        assert!(tables(Arch::Riscv32, &[function("f", 8)], &[Unwind::default()]).is_err());
    }

    /// The tables of SPARC64, big-endian: the frame address at %sp + 2047
    /// and the return address in %o7 for every function, then the rules
    /// after the `save` of the prologue.
    #[test]
    fn frame_entries_of_sparc64() {
        let rules = [Cfi::DefCfaRegister(30), Cfi::WindowSave, Cfi::InRegister(15, 31)].map(|r| (4, r));
        let u = Unwind { cfi: rules.to_vec(), ..Unwind::default() };
        let data = tables(Arch::Sparc64, &[function("f", 0x20)], &[u]).unwrap();
        #[rustfmt::skip]
        let want: &[u8] = &[
            // CIE: length 20, id 0, version 1, "zR", code 1, data -8, RA 15,
            // pcrel sdata4, def_cfa r14+2047, nops.
            0, 0, 0, 20, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 15, 1, 0x1b, 0x0c, 14, 0xff, 0x0f, 0, 0, 0,
            // FDE: length 20, the CIE 28 bytes before, the function, 0x20
            // bytes, no augmentation data.
            0, 0, 0, 20, 0, 0, 0, 28, 0, 0, 0, 0, 0, 0, 0, 0x20, 0,
            // at 4: def_cfa_register %fp; window_save; %o7 in %i7.
            0x44, 0x0d, 30, 0x2d, 0x09, 15, 31,
        ];
        assert_eq!(data[0].bytes, want);
    }

    /// The tables of ARM for four functions with the prologue of the
    /// backend (`push {fp, lr}; mov fp, sp`, the other registers stored
    /// below `fp`): one that saves nothing else (its three instructions in
    /// the index), one that saves r4 and d8 (in `.ARM.extab`, the second
    /// compact routine, a zero word after), one with a landing pad (the
    /// personality, its instructions, its data: the list of its exception
    /// specification in words), one that calls nothing.
    #[test]
    fn the_index_and_the_entries_of_arm() {
        let prologue = vec![
            (4, Cfi::DefCfaOffset(8)),
            (4, Cfi::Saved(14, 4)),
            (4, Cfi::Saved(11, 8)),
            (8, Cfi::DefCfaRegister(11)),
        ];
        let call = CallSite { start: 12, end: 16, pad: None };
        let plain = Unwind { cfi: prologue.clone(), calls: vec![call], ..Unwind::default() };
        let mut saving = plain.clone();
        saving.cfi.extend([(12, Cfi::Saved(4, 16)), (16, Cfi::SavedHigh(264, 24))]);
        saving.calls = vec![CallSite { start: 20, end: 24, pad: None }, CallSite { start: 28, end: 32, pad: None }];
        let int = || Some("_ZTIi".to_string());
        let guarded = Unwind {
            calls: vec![CallSite { pad: Some(0), ..call }],
            pads: vec![Pad {
                at: 20,
                cleanup: false,
                clauses: vec![Clause::Catch(int()), Clause::Filter(vec!["_ZTIi".into()])],
            }],
            personality: Some("__gxx_personality_v0".into()),
            types: vec![int()],
            ..plain.clone()
        };
        let leaf = Unwind { cfi: prologue, ..Unwind::default() };
        let functions = [function("f", 40), function("g", 40), function("h", 40), function("k", 16)];
        let data = tables(Arch::Armv7, &functions, &[plain, saving, guarded, leaf]).unwrap();
        let names: Vec<&str> = data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_arm_exidx", "__ryvex_arm_extab", "DW.ref._ZTIi"]);
        let (index, extab) = (&data[0], &data[1]);
        assert_eq!((index.section.as_deref(), extab.section.as_deref()), (Some(".ARM.exidx"), Some(".ARM.extab")));
        #[rustfmt::skip]
        let want: &[u8] = &[
            0, 0, 0, 0, 0x80, 0x84, 0x9b, 0x80, // f: vsp = fp; pop {fp, lr}
            0, 0, 0, 0, 0, 0, 0, 0, // g: in .ARM.extab
            0, 0, 0, 0, 0, 0, 0, 0, // h: in .ARM.extab
            0, 0, 0, 0, 1, 0, 0, 0, // k: EXIDX_CANTUNWIND
        ];
        assert_eq!(index.bytes, want);
        let relocs: Vec<(u32, &str, i64, RelocForm)> =
            index.relocs.iter().map(|r| (r.offset, r.symbol.as_str(), r.addend, r.form)).collect();
        assert_eq!(
            relocs,
            [
                (0, "f", 0, RelocForm::Prel31),
                (0, "__aeabi_unwind_cpp_pr0", 0, RelocForm::Needs),
                (8, "g", 0, RelocForm::Prel31),
                (12, "__ryvex_arm_extab", 0, RelocForm::Prel31),
                (8, "__aeabi_unwind_cpp_pr1", 0, RelocForm::Needs),
                (16, "h", 0, RelocForm::Prel31),
                (20, "__ryvex_arm_extab", 16, RelocForm::Prel31),
                (24, "k", 0, RelocForm::Prel31),
            ]
        );
        #[rustfmt::skip]
        let want: &[u8] = &[
            // g: 0x81, 2 more words; vsp = fp; vsp -= 16; pop d8; pop r4;
            // vsp += 4; pop {fp, lr}; finish; no descriptors.
            0x43, 0x9b, 0x02, 0x81, 0x01, 0x80, 0x80, 0xc9, 0xb0, 0x80, 0x84, 0x00, 0, 0, 0, 0,
            // h: the personality, no more words, its instructions.
            0, 0, 0, 0, 0x80, 0x84, 0x9b, 0x00,
            // The data: no landing pad base, the type table 17 bytes after
            // its offset, a call-site table of 4 bytes: the call at 12, 4
            // bytes, its pad at 20, action 3.
            0xff, 0x90, 17, 0x01, 4, 12, 4, 20, 3,
            0x7f, 0, // the filter: the list at word 0, the end
            1, 0x7d, // catch type 1, then the filter
            0, 0, 0, // padding
            0, 0, 0, 0, // type 1: _ZTIi
            0, 0, 0, 0, 0, 0, 0, 0, // the list: _ZTIi, then 0
        ];
        assert_eq!(extab.bytes, want);
        let relocs: Vec<(u32, &str)> = extab.relocs.iter().map(|r| (r.offset, r.symbol.as_str())).collect();
        assert_eq!(relocs, [(16, "__gxx_personality_v0"), (40, "DW.ref._ZTIi"), (44, "DW.ref._ZTIi")]);
        assert_eq!(extab.relocs[0].form, RelocForm::Prel31);
        assert!(extab.relocs[1..].iter().all(|r| r.form == RelocForm::Rel32));
        assert!(data[2].writable && data[2].bytes.len() == 4 && data[2].relocs[0].form == RelocForm::Abs32);
    }

    /// The instructions of ARM undo the frame at once: the rules must be
    /// the same at every call.
    #[test]
    fn the_frame_of_arm_is_the_same_at_every_call() {
        let calls = vec![CallSite { start: 8, end: 12, pad: None }, CallSite { start: 20, end: 24, pad: None }];
        let moved =
            Unwind { cfi: vec![(4, Cfi::DefCfaOffset(8)), (16, Cfi::DefCfaOffset(16))], calls, ..Unwind::default() };
        let e = tables(Arch::Armv7, &[function("f", 32)], &[moved]).unwrap_err();
        assert!(e.0.contains("differs between two calls"), "{}", e.0);
    }

    #[test]
    fn a_restore_at_the_end_of_the_code_is_dropped() {
        let mut u = Unwind {
            cfi: vec![(1, Cfi::DefCfaOffset(16)), (9, Cfi::Remember), (9, Cfi::DefCfa(7, 8)), (10, Cfi::Restore)],
            ..Unwind::default()
        };
        u.finish(10);
        assert_eq!(u.cfi, [(1, Cfi::DefCfaOffset(16)), (9, Cfi::DefCfa(7, 8))]);
    }
}
