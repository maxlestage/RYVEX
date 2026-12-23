//! The unwinding tables of Mach-O, which the unwinder of macOS (libunwind,
//! in libSystem) reads to walk the stack through the functions RYVEX
//! compiles, and the personality routine of a language (`__gxx_personality_v0`
//! of C++, `rust_eh_personality` of Rust) to find their landing pads.
//!
//! An object holds them as clang writes them, from the same description of
//! each function as the tables of Linux ([`Unwind`]):
//!
//! - `__LD,__compact_unwind`: an entry of 32 bytes per function, in the
//!   order of the code: its address, its length, the 32 bits of its compact
//!   encoding, the address of its personality and that of its
//!   language-specific data (or zeros). The linker reads the section, which
//!   is not in the executable: it builds `__TEXT,__unwind_info` from it, the
//!   table the unwinder reads (pages of encodings, the personalities through
//!   the global offset table, an index of the language-specific data).
//! - `__TEXT,__gcc_except_tab`: the language-specific data of each function
//!   with landing pads, that of the Itanium C++ ABI as on Linux; its type
//!   table points at the entries of the global offset table that hold the
//!   addresses of the types (`indirect | pcrel | sdata4`, as clang writes
//!   `_ZTIi@GOTPCREL`).
//! - `__TEXT,__eh_frame`: DWARF call frame information, for a function whose
//!   frame no compact encoding describes, whose entry then says so (the
//!   `DWARF` mode): the linker puts the offset of its FDE in the encoding.
//!   The personality is reached through the global offset table
//!   (`.cfi_personality 155`), the functions and the language-specific data
//!   by pointers relative to the field, on 4 bytes (`pcrel | sdata4`).
//!
//! A compact encoding describes the frame of a function at its calls, where
//! the unwinder stops in it, not in its prologue and epilogues:
//!
//! - x86-64, `RBP_FRAME`: rbp pushed below the return address and the frame
//!   address rbp + 16; up to five registers among rbx and r12 to r15 saved
//!   in consecutive slots that start `8 × offset` bytes below rbp.
//!   `STACK_IMMD`, a frame without rbp of a size known at compile time,
//!   for a function that saves no register.
//! - arm64, `FRAME`: x29 and x30 saved at the frame address minus 16 and
//!   8, the frame address x29 + 16; below x29, from the highest address
//!   down, the pairs x19-x20, x21-x22 up to x27-x28, then d8-d9 up to
//!   d14-d15, each of which is saved whole or not at all. `FRAMELESS`, the
//!   return address in x30 and a frame of 16 × n bytes, for a function that
//!   saves no register.
//!
//! The backends of macOS lay out their frames so that every function they
//! compile has such an encoding (see `ryvex_x64::darwin` and
//! `ryvex_a64::darwin`); the DWARF fallback is there for any other.

use crate::unwind::{self, Cfi, Types, Unwind};
use crate::{Arch, CompiledFunction, Error, Result};
use ryvex_ir::{ByteOrder, Data, Linkage, Reloc, RelocForm};

/// The section of the entries of compact unwinding information, read by the
/// linker.
pub const COMPACT_UNWIND: &str = "__LD,__compact_unwind";
/// The section of the call frame information of the functions no compact
/// encoding describes.
pub const MACHO_EH_FRAME: &str = "__TEXT,__eh_frame";
/// The section of the language-specific data.
pub const MACHO_EXCEPT_TABLE: &str = "__TEXT,__gcc_except_tab";

/// The bits of an encoding that give its mode.
pub const MODE_MASK: u32 = 0x0f00_0000;
/// The function has language-specific data.
pub const HAS_LSDA: u32 = 0x4000_0000;
/// The number (from 1) of the personality in the table of the executable,
/// which the linker writes; 0 in an object.
pub const PERSONALITY_MASK: u32 = 0x3000_0000;

pub const X86_64_MODE_RBP_FRAME: u32 = 0x0100_0000;
pub const X86_64_MODE_STACK_IMMD: u32 = 0x0200_0000;
pub const X86_64_MODE_DWARF: u32 = 0x0400_0000;
pub const ARM64_MODE_FRAMELESS: u32 = 0x0200_0000;
pub const ARM64_MODE_DWARF: u32 = 0x0300_0000;
pub const ARM64_MODE_FRAME: u32 = 0x0400_0000;

/// The DWARF numbers of the registers of x86-64 that compact encodings save:
/// rbx, r12 to r15, by their number in an encoding (1 to 5).
const X86_64_SAVED: [u16; 5] = [3, 12, 13, 14, 15];
/// rbp, the return address (rip), rsp.
const X86_64_RBP: u16 = 6;
const X86_64_RIP: u16 = 16;
const X86_64_RSP: u16 = 7;

/// The pairs of registers of arm64 an encoding of the `FRAME` mode saves,
/// by their DWARF numbers, each with its bit: x19-x20 to x27-x28, then
/// d8-d9 to d14-d15.
const ARM64_PAIRS: [(u16, u16, u32); 9] = [
    (19, 20, 0x001),
    (21, 22, 0x002),
    (23, 24, 0x004),
    (25, 26, 0x008),
    (27, 28, 0x010),
    (72, 73, 0x100),
    (74, 75, 0x200),
    (76, 77, 0x400),
    (78, 79, 0x800),
];
const ARM64_FP: u16 = 29;
const ARM64_LR: u16 = 30;
const ARM64_SP: u16 = 31;

/// The frame of a function where the unwinder finds it: the frame address
/// (CFA, the stack pointer of the caller) is a register plus an offset, and
/// each register saved is in memory, this many bytes below it. Registers
/// have their DWARF numbers; the saved ones are sorted by number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cfa: (u16, u32),
    pub saved: Vec<(u16, u32)>,
}

/// The frame of a function at each of its calls, from its rules (the frame
/// before its first epilogue for a function that calls nothing). `None`
/// when two calls see different frames, or when a rule is not of those a
/// compact encoding can hold.
pub fn frame(arch: Arch, u: &Unwind) -> Option<Frame> {
    let entry = unwind::entry(arch)?;
    let mut state = Frame { cfa: (0, 0), saved: vec![] };
    let mut kept: Vec<Frame> = vec![];
    let apply = |state: &mut Frame, rule: Cfi, kept: &mut Vec<Frame>| -> Option<()> {
        let mut save = |reg: u16, below: u32| {
            state.saved.retain(|s| s.0 != reg);
            state.saved.push((reg, below));
        };
        match rule {
            Cfi::DefCfa(reg, off) => state.cfa = (reg as u16, off),
            Cfi::DefCfaRegister(reg) => state.cfa.0 = reg as u16,
            Cfi::DefCfaOffset(off) => state.cfa.1 = off,
            Cfi::Saved(reg, below) => save(reg as u16, below),
            Cfi::SavedHigh(reg, below) => save(reg, below),
            Cfi::Restored(reg) => state.saved.retain(|s| s.0 != reg as u16),
            Cfi::Remember => kept.push(state.clone()),
            Cfi::Restore => *state = kept.pop()?,
            Cfi::SavedAbove(..) | Cfi::WindowSave | Cfi::InRegister(..) => return None,
        }
        Some(())
    };
    for &rule in &entry.rules {
        apply(&mut state, rule, &mut kept)?;
    }
    let mut rules = u.cfi.iter().peekable();
    let mut found: Option<Frame> = None;
    for c in &u.calls {
        while let Some(&(_, rule)) = rules.next_if(|r| r.0 <= c.start) {
            apply(&mut state, rule, &mut kept)?;
        }
        state.saved.sort();
        match &found {
            Some(f) if *f != state => return None,
            Some(_) => {}
            None => found = Some(state.clone()),
        }
    }
    if found.is_none() {
        // No call: the frame of the body, before the first epilogue (the
        // first place where a register is back, or the rules are kept).
        let epilogue = u.cfi.iter().find(|r| matches!(r.1, Cfi::Remember | Cfi::Restored(_) | Cfi::Restore));
        let end = epilogue.map_or(u32::MAX, |r| r.0);
        for &(_, rule) in rules.take_while(|r| r.0 < end) {
            apply(&mut state, rule, &mut kept)?;
        }
        state.saved.sort();
        found = Some(state);
    }
    found
}

/// The compact encoding of a frame (without personality nor
/// language-specific data), if there is one.
pub fn encode(arch: Arch, frame: &Frame) -> Option<u32> {
    let others =
        |skip: &[u16]| -> Vec<(u16, u32)> { frame.saved.iter().copied().filter(|(r, _)| !skip.contains(r)).collect() };
    let has = |reg: u16, below: u32| frame.saved.contains(&(reg, below));
    match arch {
        Arch::X86_64 => {
            if frame.cfa == (X86_64_RBP, 16) && has(X86_64_RBP, 16) && has(X86_64_RIP, 8) {
                // Slot k (from 1) is at rbp - 8 k, CFA - 16 - 8 k.
                let mut slots = vec![];
                for (reg, below) in others(&[X86_64_RBP, X86_64_RIP]) {
                    let number = X86_64_SAVED.iter().position(|&r| r == reg)? as u32 + 1;
                    if below <= 16 || !(below - 16).is_multiple_of(8) {
                        return None;
                    }
                    slots.push(((below - 16) / 8, number));
                }
                let offset = slots.iter().map(|s| s.0).max().unwrap_or(0);
                let mut places: Vec<u32> = slots.iter().map(|s| s.0).collect();
                places.sort();
                places.dedup();
                if offset > 0xff || places.len() != slots.len() || slots.iter().any(|s| s.0 + 5 <= offset) {
                    return None;
                }
                // The registers from the lowest address up, 3 bits each.
                let registers = slots.iter().fold(0, |acc, &(k, number)| acc | number << (3 * (offset - k)));
                return Some(X86_64_MODE_RBP_FRAME | offset << 16 | registers);
            }
            let (reg, size) = frame.cfa;
            if reg == X86_64_RSP && frame.saved == [(X86_64_RIP, 8)] && size.is_multiple_of(8) && size / 8 <= 0xff {
                return Some(X86_64_MODE_STACK_IMMD | (size / 8) << 16);
            }
            None
        }
        Arch::Aarch64 => {
            if frame.cfa == (ARM64_FP, 16) && has(ARM64_FP, 16) && has(ARM64_LR, 8) {
                let rest = others(&[ARM64_FP, ARM64_LR]);
                let mut bits = 0;
                let mut below = 16;
                let mut expected = vec![];
                for &(first, second, bit) in &ARM64_PAIRS {
                    let saved = |r: u16| rest.iter().any(|s| s.0 == r);
                    match (saved(first), saved(second)) {
                        (true, true) => {
                            bits |= bit;
                            expected.extend([(first, below + 8), (second, below + 16)]);
                            below += 16;
                        }
                        (false, false) => {}
                        _ => return None,
                    }
                }
                expected.sort();
                return (expected == rest).then_some(ARM64_MODE_FRAME | bits);
            }
            let (reg, size) = frame.cfa;
            if reg == ARM64_SP && frame.saved.is_empty() && size.is_multiple_of(16) && size / 16 < 0x1000 {
                return Some(ARM64_MODE_FRAMELESS | (size / 16) << 12);
            }
            None
        }
        _ => None,
    }
}

/// The frame a compact encoding describes, as the unwinder of macOS reads
/// it; `None` for the `DWARF` mode and for what RYVEX does not write (a
/// frame without rbp that saves registers).
pub fn decode(arch: Arch, encoding: u32) -> Option<Frame> {
    let mode = encoding & MODE_MASK;
    let mut saved = vec![];
    let cfa = match (arch, mode) {
        (Arch::X86_64, X86_64_MODE_RBP_FRAME) => {
            let offset = encoding >> 16 & 0xff;
            for slot in 0..5 {
                let number = encoding >> (3 * slot) & 7;
                if number == 0 {
                    continue;
                }
                let reg = *X86_64_SAVED.get(number as usize - 1)?;
                let k = offset.checked_sub(slot)?;
                saved.push((reg, 16 + 8 * k));
            }
            saved.extend([(X86_64_RBP, 16), (X86_64_RIP, 8)]);
            (X86_64_RBP, 16)
        }
        (Arch::X86_64, X86_64_MODE_STACK_IMMD) => {
            if encoding & 0x0000_fc00 != 0 || encoding & 0x3ff != 0 {
                return None;
            }
            saved.push((X86_64_RIP, 8));
            (X86_64_RSP, 8 * (encoding >> 16 & 0xff))
        }
        (Arch::Aarch64, ARM64_MODE_FRAME) => {
            let mut below = 16;
            for &(first, second, bit) in &ARM64_PAIRS {
                if encoding & bit != 0 {
                    saved.extend([(first, below + 8), (second, below + 16)]);
                    below += 16;
                }
            }
            saved.extend([(ARM64_FP, 16), (ARM64_LR, 8)]);
            (ARM64_FP, 16)
        }
        (Arch::Aarch64, ARM64_MODE_FRAMELESS) => {
            if encoding & 0xfff != 0 {
                return None;
            }
            (ARM64_SP, 16 * (encoding >> 12 & 0xfff))
        }
        _ => return None,
    };
    saved.sort();
    Some(Frame { cfa, saved })
}

/// The encoding of the `DWARF` mode of an architecture.
pub fn dwarf_mode(arch: Arch) -> Result<u32> {
    match arch {
        Arch::X86_64 => Ok(X86_64_MODE_DWARF),
        Arch::Aarch64 => Ok(ARM64_MODE_DWARF),
        a => Err(Error(format!("no unwinding tables of Mach-O for {}", a.name()))),
    }
}

/// The compact encoding of a function, without personality nor
/// language-specific data: that of its frame, or the `DWARF` mode.
pub fn encoding(arch: Arch, u: &Unwind) -> Result<u32> {
    match frame(arch, u).and_then(|f| encode(arch, &f)) {
        Some(e) => Ok(e),
        None => dwarf_mode(arch),
    }
}

/// The data objects that hold the unwinding tables of the functions of a
/// Mach-O object: `u[i]` describes `functions[i]`. In the order clang
/// writes their sections: the language-specific data, the compact entries,
/// the call frame information.
pub fn tables(arch: Arch, functions: &[CompiledFunction], u: &[Unwind]) -> Result<Vec<Data>> {
    let dwarf = dwarf_mode(arch)?;
    let order = ByteOrder::Little;
    let mut out = vec![];
    let mut entries: Vec<u8> = vec![];
    let mut entry_relocs = vec![];
    let mut frames: Vec<u8> = vec![];
    let mut frame_relocs = vec![];
    // The common entries of `__eh_frame` written: the personality of each
    // and its offset.
    let mut cies: Vec<(Option<&str>, usize)> = vec![];
    let address = |relocs: &mut Vec<Reloc>, offset: usize, symbol: &str, form: RelocForm| {
        relocs.push(Reloc { offset: offset as u32, symbol: symbol.into(), addend: 0, form })
    };
    for (i, (f, u)) in functions.iter().zip(u).enumerate() {
        let length = u32::try_from(f.code.len()).map_err(|_| Error(format!("@{}: too long a function", f.name)))?;
        // A function without landing pads needs no personality.
        let personality = u.personality.as_deref().filter(|_| !u.pads.is_empty());
        let lsda = personality.map(|_| format!("GCC_except_table{i}"));
        if let Some(name) = &lsda {
            let (bytes, relocs) = unwind::lsda(u, Types::Got);
            out.push(Data {
                name: name.clone(),
                linkage: Linkage::Local,
                writable: false,
                align: 4,
                bytes,
                zeros: 0,
                section: Some(MACHO_EXCEPT_TABLE.into()),
                relocs,
            });
        }
        let encoding = encoding(arch, u)?;
        let at = entries.len();
        address(&mut entry_relocs, at, &f.name, RelocForm::Abs64);
        entries.extend([0; 8]);
        entries.extend(length.to_le_bytes());
        if encoding != dwarf {
            entries.extend((encoding | if lsda.is_some() { HAS_LSDA } else { 0 }).to_le_bytes());
            if let Some(p) = personality {
                address(&mut entry_relocs, at + 16, p, RelocForm::Abs64);
            }
            if let Some(l) = &lsda {
                address(&mut entry_relocs, at + 24, l, RelocForm::Abs64);
            }
            entries.extend([0; 16]);
            continue;
        }
        // The `DWARF` mode: the entry names neither the personality nor the
        // data, which the FDE does.
        entries.extend(dwarf.to_le_bytes());
        entries.extend([0; 16]);
        let (factor, return_register, initial) = unwind::common(arch)?;
        let cie = match cies.iter().find(|c| c.0 == personality) {
            Some(c) => c.1,
            None => {
                let start = frames.len();
                frames.extend([0; 8]); // the length, and 0: a CIE
                frames.push(1); // the version
                frames.extend(if personality.is_some() { &b"zPLR\0"[..] } else { &b"zR\0"[..] });
                unwind::uleb(&mut frames, 1); // code alignment factor
                unwind::sleb(&mut frames, -(factor as i64)); // data alignment factor
                frames.push(return_register);
                match personality {
                    Some(p) => {
                        unwind::uleb(&mut frames, 7);
                        frames.push(unwind::INDIRECT);
                        address(&mut frame_relocs, frames.len(), p, RelocForm::GotRel32);
                        frames.extend([0; 4]);
                        frames.push(unwind::PCREL); // the pointers to the LSDA
                    }
                    None => unwind::uleb(&mut frames, 1),
                }
                frames.push(unwind::PCREL); // the pointers to the functions
                frames.extend(&initial);
                unwind::close(order, &mut frames, start);
                cies.push((personality, start));
                start
            }
        };
        let start = frames.len();
        frames.extend([0; 4]);
        frames.extend(((start + 4 - cie) as u32).to_le_bytes());
        address(&mut frame_relocs, frames.len(), &f.name, RelocForm::Rel32);
        frames.extend([0; 4]);
        frames.extend(length.to_le_bytes());
        match &lsda {
            Some(l) => {
                unwind::uleb(&mut frames, 4);
                address(&mut frame_relocs, frames.len(), l, RelocForm::Rel32);
                frames.extend([0; 4]);
            }
            None => unwind::uleb(&mut frames, 0),
        }
        frames.extend(unwind::instructions(order, &u.cfi, factor, &f.name)?);
        unwind::close(order, &mut frames, start);
    }
    if !entries.is_empty() {
        out.push(Data {
            name: "__ryvex_compact_unwind".into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: entries,
            zeros: 0,
            section: Some(COMPACT_UNWIND.into()),
            relocs: entry_relocs,
        });
    }
    if !frames.is_empty() {
        out.push(Data {
            name: "__ryvex_eh_frame".into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: frames,
            zeros: 0,
            section: Some(MACHO_EH_FRAME.into()),
            relocs: frame_relocs,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unwind::{CallSite, Pad};
    use ryvex_ir::Clause;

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

    /// The rules of a prologue, all from its offset `at`, and a call after.
    fn unwind(at: u32, rules: &[Cfi]) -> Unwind {
        Unwind {
            cfi: rules.iter().map(|&r| (at, r)).collect(),
            calls: vec![CallSite { start: at + 8, end: at + 13, pad: None }],
            ..Unwind::default()
        }
    }

    /// What clang writes for the frames of x86-64: `push rbp; mov rbp, rsp`
    /// then pushes of the registers, which the encoding lists from the lowest
    /// address up. The unwinder reads back each register from its place.
    #[test]
    fn frames_of_x86_64_with_rbp() {
        let x = Arch::X86_64;
        let base = [Cfi::DefCfa(7, 16), Cfi::Saved(6, 16), Cfi::DefCfaRegister(6)];
        // No register saved: what clang writes for `push rbp; mov rbp, rsp`.
        assert_eq!(encoding(x, &unwind(0, &base)).unwrap(), 0x0100_0000);
        // push r12; push rbx: r12 at rbp - 8, rbx at rbp - 16 (CFA - 24 and
        // CFA - 32). The lowest slot first: rbx (1), then r12 (2).
        let pushed = [&base[..], &[Cfi::Saved(12, 24), Cfi::Saved(3, 32)]].concat();
        assert_eq!(encoding(x, &unwind(4, &pushed)).unwrap(), 0x0102_0000 | 1 | 2 << 3);
        // RYVEX: `sub rsp, 32`, then rbx at rbp - 8 and r15 at rbp - 16.
        let stored = [&base[..], &[Cfi::Saved(3, 24), Cfi::Saved(15, 32)]].concat();
        assert_eq!(encoding(x, &unwind(4, &stored)).unwrap(), 0x0102_0000 | 5 | 1 << 3);
        // Five registers, the most an encoding holds, with a hole above them.
        let five: Vec<Cfi> = base
            .iter()
            .copied()
            .chain([3, 12, 13, 14, 15].iter().zip(2..).map(|(&r, k)| Cfi::Saved(r, 16 + 8 * k)))
            .collect();
        let e = encoding(x, &unwind(4, &five)).unwrap();
        assert_eq!(e, 0x0106_0000 | 5 | 4 << 3 | 3 << 6 | 2 << 9 | 1 << 12);
        let frame = frame(x, &unwind(4, &five)).unwrap();
        assert_eq!(decode(x, e).unwrap(), frame);
        // Each encoding read back gives the frame it was made from.
        for e in [0x0100_0000, 0x0101_0001, 0x0102_000a, 0x0105_0000 | 1 | 2 << 3 | 3 << 6 | 4 << 9 | 5 << 12] {
            assert_eq!(encode(x, &decode(x, e).unwrap()), Some(e), "{e:#x}");
        }
    }

    /// Frames no compact encoding of RYVEX describes get the `DWARF` mode:
    /// a register too far from the others, one that is not of those an
    /// encoding names, a frame without rbp that saves a register.
    #[test]
    fn other_frames_of_x86_64_fall_back_to_dwarf() {
        let x = Arch::X86_64;
        let base = [Cfi::DefCfa(7, 16), Cfi::Saved(6, 16), Cfi::DefCfaRegister(6)];
        for odd in
            [vec![Cfi::Saved(3, 24), Cfi::Saved(12, 24 + 8 * 5)], vec![Cfi::Saved(5, 24)], vec![Cfi::Saved(3, 28)]]
        {
            let rules = [&base[..], &odd].concat();
            assert_eq!(encoding(x, &unwind(4, &rules)).unwrap(), X86_64_MODE_DWARF, "{odd:?}");
        }
        // push rbx; sub rsp, 16.
        let frameless = unwind(1, &[Cfi::DefCfaOffset(16), Cfi::Saved(3, 16), Cfi::DefCfaOffset(32)]);
        assert_eq!(encoding(x, &frameless).unwrap(), X86_64_MODE_DWARF);
        // sub rsp, 24: a leaf without frame pointer, STACK_IMMD of 32 bytes.
        assert_eq!(encoding(x, &unwind(0, &[Cfi::DefCfaOffset(32)])).unwrap(), 0x0204_0000);
        // Two calls that see different frames.
        let mut two = unwind(1, &[Cfi::DefCfaOffset(32)]);
        two.cfi.push((20, Cfi::DefCfaOffset(48)));
        two.calls.push(CallSite { start: 24, end: 29, pad: None });
        assert_eq!(encoding(x, &two).unwrap(), X86_64_MODE_DWARF);
    }

    /// arm64: x29 and x30 at the top of the frame, then the pairs from x19-x20
    /// down; a pair is saved whole or the frame takes the `DWARF` mode.
    #[test]
    fn frames_of_arm64() {
        let a = Arch::Aarch64;
        let base = [Cfi::DefCfa(29, 16), Cfi::Saved(29, 16), Cfi::Saved(30, 8)];
        assert_eq!(encoding(a, &unwind(8, &base)).unwrap(), 0x0400_0000);
        // x19 at fp - 8, x20 at fp - 16, d8 at fp - 24, d9 at fp - 32.
        let pairs =
            [&base[..], &[Cfi::Saved(19, 24), Cfi::Saved(20, 32), Cfi::Saved(72, 40), Cfi::Saved(73, 48)]].concat();
        let e = encoding(a, &unwind(8, &pairs)).unwrap();
        assert_eq!(e, 0x0400_0101);
        assert_eq!(decode(a, e).unwrap(), frame(a, &unwind(8, &pairs)).unwrap());
        // x21-x22 alone sit right below x29.
        let second = [&base[..], &[Cfi::Saved(21, 24), Cfi::Saved(22, 32)]].concat();
        assert_eq!(encoding(a, &unwind(8, &second)).unwrap(), 0x0400_0002);
        for odd in [
            // Half a pair.
            vec![Cfi::Saved(19, 24)],
            // A pair in the wrong order.
            vec![Cfi::Saved(19, 32), Cfi::Saved(20, 24)],
            // A pair not where the one before it ends.
            vec![Cfi::Saved(19, 40), Cfi::Saved(20, 48)],
        ] {
            let rules = [&base[..], &odd].concat();
            assert_eq!(encoding(a, &unwind(8, &rules)).unwrap(), ARM64_MODE_DWARF, "{odd:?}");
        }
        // sub sp, sp, #48 in a leaf: FRAMELESS, 3 × 16 bytes.
        assert_eq!(encoding(a, &unwind(0, &[Cfi::DefCfaOffset(48)])).unwrap(), 0x0200_3000);
        // stp x19, x30, [sp, #-16]!: no x29.
        let lr = unwind(4, &[Cfi::DefCfaOffset(16), Cfi::Saved(19, 16), Cfi::Saved(30, 8)]);
        assert_eq!(encoding(a, &lr).unwrap(), ARM64_MODE_DWARF);
        for e in [0x0400_0000, 0x0400_001f, 0x0400_0f1f, 0x0400_0811, 0x0200_1000] {
            assert_eq!(encode(a, &decode(a, e).unwrap()), Some(e), "{e:#x}");
        }
    }

    /// The tables of three functions: one without landing pads, one with
    /// (a personality and its data), one whose frame takes the `DWARF` mode
    /// (its FDE names the personality and the data, its entry neither).
    #[test]
    fn the_tables_of_a_module() {
        let a = Arch::Aarch64;
        let base = [Cfi::DefCfa(29, 16), Cfi::Saved(29, 16), Cfi::Saved(30, 8)];
        let pad = Pad { at: 20, cleanup: false, clauses: vec![Clause::Catch(Some("_ZTIi".into()))] };
        let guarded = |rules: &[Cfi]| {
            let mut u = unwind(8, rules);
            u.personality = Some("rust_eh_personality".into());
            u.types = vec![Some("_ZTIi".into())];
            u.calls[0].pad = Some(0);
            u.pads = vec![pad.clone()];
            u
        };
        let functions = [function("plain", 16), function("guarded", 24), function("odd", 24)];
        let u = [unwind(8, &base), guarded(&base), guarded(&[Cfi::DefCfaOffset(16), Cfi::Saved(30, 8)])];
        let data = tables(a, &functions, &u).unwrap();
        let names: Vec<(&str, &str)> = data.iter().map(|d| (d.name.as_str(), d.section.as_deref().unwrap())).collect();
        assert_eq!(
            names,
            [
                ("GCC_except_table1", MACHO_EXCEPT_TABLE),
                ("GCC_except_table2", MACHO_EXCEPT_TABLE),
                ("__ryvex_compact_unwind", COMPACT_UNWIND),
                ("__ryvex_eh_frame", MACHO_EH_FRAME)
            ]
        );
        // The types through the global offset table.
        assert!(data[0].relocs.iter().all(|r| r.form == RelocForm::GotRel32 && r.symbol == "_ZTIi"));
        assert_eq!(data[0].relocs.len(), 1);
        let entries = &data[2];
        assert_eq!((entries.bytes.len(), entries.align), (96, 8));
        let word = |at: usize| u32::from_le_bytes(entries.bytes[at..at + 4].try_into().unwrap());
        assert_eq!([word(8), word(12)], [16, ARM64_MODE_FRAME]);
        assert_eq!([word(40), word(44)], [24, ARM64_MODE_FRAME | HAS_LSDA]);
        assert_eq!([word(72), word(76)], [24, ARM64_MODE_DWARF]);
        let relocs: Vec<(u32, &str, RelocForm)> =
            entries.relocs.iter().map(|r| (r.offset, r.symbol.as_str(), r.form)).collect();
        use RelocForm::Abs64;
        assert_eq!(
            relocs,
            [
                (0, "plain", Abs64),
                (32, "guarded", Abs64),
                (48, "rust_eh_personality", Abs64),
                (56, "GCC_except_table1", Abs64),
                (64, "odd", Abs64)
            ]
        );
        // The CIE: "zPLR", the personality indirect through the GOT, then the
        // FDE of @odd with its data.
        let frames = &data[3];
        let cie_length = u32::from_le_bytes(frames.bytes[..4].try_into().unwrap()) as usize;
        assert_eq!(&frames.bytes[9..14], b"zPLR\0");
        let relocs: Vec<(&str, RelocForm)> = frames.relocs.iter().map(|r| (r.symbol.as_str(), r.form)).collect();
        assert_eq!(
            relocs,
            [
                ("rust_eh_personality", RelocForm::GotRel32),
                ("odd", RelocForm::Rel32),
                ("GCC_except_table2", RelocForm::Rel32)
            ]
        );
        let fde = 4 + cie_length;
        assert_eq!(u32::from_le_bytes(frames.bytes[fde + 4..fde + 8].try_into().unwrap()) as usize, fde + 4);
        assert_eq!(frames.relocs[1].offset as usize, fde + 8);
        assert_eq!(u32::from_le_bytes(frames.bytes[fde + 12..fde + 16].try_into().unwrap()), 24);
        // Other architectures have no such tables.
        assert!(tables(Arch::Riscv64, &functions, &u).is_err());
    }
}
