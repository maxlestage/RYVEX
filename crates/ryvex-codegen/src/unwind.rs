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
//! - `DW.ref.<symbol>`: 8 writable bytes (4 on i686) that hold the address
//!   of a type or of the personality. The tables point at them (`indirect |
//!   pcrel | sdata4`), so that the tables themselves need no dynamic
//!   relocation, whether the executable is position-independent or not.
//!
//! The executables RYVEX links itself have no unwinder: [`is_table`] tells
//! its linker which objects to leave out.

use crate::{Arch, CompiledFunction, Error, Result};
use ryvex_ir::{ByteOrder, Clause, Data, Function, Linkage, Reloc, RelocForm};
use std::collections::HashMap;

/// The section of the call frame information.
pub const EH_FRAME: &str = ".eh_frame";
/// The section of the tables of landing pads.
pub const EXCEPT_TABLE: &str = ".gcc_except_table";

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
    /// the `save` of SPARC (`DW_CFA_GNU_window_save`).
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

/// Whether a data object is one of the tables of unwinding.
pub fn is_table(d: &Data) -> bool {
    matches!(d.section.as_deref(), Some(EH_FRAME | EXCEPT_TABLE))
}

/// The error of a backend that does not compile unwinding, for a function
/// that needs it.
pub fn refuse(f: &Function, target: &str) -> Result<()> {
    if f.uses_unwind() {
        return Err(Error(format!(
            "@{}: unwinding is compiled for Linux on x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64, MIPS64, \
             s390x, SPARC64 and i686, not for {target}",
            f.name
        )));
    }
    Ok(())
}

const DW_EH_PE_OMIT: u8 = 0xff;
const DW_EH_PE_ULEB128: u8 = 0x01;
/// `pcrel | sdata4`.
const PCREL: u8 = 0x1b;
/// `indirect | pcrel | sdata4`.
const INDIRECT: u8 = 0x9b;

fn uleb(out: &mut Vec<u8>, mut x: u64) {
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

fn sleb(out: &mut Vec<u8>, mut x: i64) {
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
fn common(arch: Arch) -> Result<(u32, u8, Vec<u8>)> {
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
fn close(order: ByteOrder, out: &mut Vec<u8>, start: usize) {
    while !(out.len() - start).is_multiple_of(8) {
        out.push(0);
    }
    let len = (out.len() - start - 4) as u64;
    order.write(len, &mut out[start..start + 4]);
}

/// The language-specific data of a function with landing pads, and the
/// relocations of its type table.
fn lsda(u: &Unwind) -> (Vec<u8>, Vec<Reloc>) {
    let type_index = |t: &Option<String>| u.types.iter().position(|x| x == t).expect("a type of the function") + 1;
    // The lists of exception specifications, after the type table: type
    // numbers, then 0. A filter is minus one, minus the offset of its list.
    let mut specs: Vec<u8> = vec![];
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
                    let at = specs.len() as i64;
                    for t in list {
                        uleb(&mut specs, type_index(&Some(t.clone())) as u64);
                    }
                    specs.push(0);
                    -(at + 1)
                }),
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
    if u.types.is_empty() && specs.is_empty() {
        out.extend([DW_EH_PE_OMIT, DW_EH_PE_ULEB128]);
        uleb(&mut out, sites.len() as u64);
        out.extend(sites);
        out.extend(actions);
        return (out, relocs);
    }
    // The type table ends at the base the header gives the distance to; its
    // entries are aligned, with zeros after the actions for that.
    let after = 1 + uleb_len(sites.len() as u64) + sites.len() + actions.len();
    let types_len = 4 * u.types.len();
    let pad = (0..8)
        .find(|&pad| (2 + uleb_len((after + pad + types_len) as u64) + after + pad).is_multiple_of(4))
        .unwrap_or(0);
    out.push(INDIRECT);
    uleb(&mut out, (after + pad + types_len) as u64);
    out.push(DW_EH_PE_ULEB128);
    uleb(&mut out, sites.len() as u64);
    out.extend(sites);
    out.extend(actions);
    out.resize(out.len() + pad, 0);
    // Type `n` is `4 n` bytes before the base: the last one first.
    for t in u.types.iter().rev() {
        if let Some(symbol) = t {
            relocs.push(Reloc {
                offset: out.len() as u32,
                symbol: slot_name(symbol),
                addend: 0,
                form: RelocForm::Rel32,
            });
        }
        out.extend([0; 4]);
    }
    out.extend(specs);
    (out, relocs)
}

/// The data objects that hold the unwinding tables of the functions of an
/// object: `u[i]` describes `functions[i]`.
pub fn tables(arch: Arch, functions: &[CompiledFunction], u: &[Unwind]) -> Result<Vec<Data>> {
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
            let (bytes, relocs) = lsda(u);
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
    // An address: 8 bytes, or 4 on the targets of 32 bits.
    let (size, form) = if arch.pointer_bits() == 32 { (4, RelocForm::Abs32) } else { (8, RelocForm::Abs64) };
    for symbol in slots {
        out.push(Data {
            name: slot_name(symbol),
            linkage: Linkage::Local,
            writable: true,
            align: size,
            bytes: vec![0; size as usize],
            zeros: 0,
            section: None,
            relocs: vec![Reloc { offset: 0, symbol: symbol.into(), addend: 0, form }],
        });
    }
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
