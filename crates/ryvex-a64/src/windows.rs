//! Windows on ARM64: its calling convention, the frames the system can walk,
//! and the entry of an executable.
//!
//! The convention is AAPCS64 with the changes Microsoft documents, as
//! [`crate::lower`] and this module follow them:
//!
//! - x18 belongs to the system (it points to the block of the thread): the
//!   backend never uses it, on any system;
//! - a function that takes variable arguments receives all of them, the
//!   named ones too, in x0 to x7 then on the stack, 8 bytes each, floats as
//!   the bits they are: no float register carries any argument of it, and
//!   `va_list` is a pointer that walks those 8-byte words. The IR does not
//!   say which callees are such functions: the backend is told the names of
//!   those of other modules ([`Variadic`], those of `msvcrt.dll` by
//!   default); the C front-end passes the arguments of the others as
//!   integers itself;
//! - `long` has 32 bits (LLP64): the IR says the size of every value, so
//!   that is the front-end's concern;
//! - a function whose frame reaches a page or more reads every page of it,
//!   from the top, before it takes it: the system gives a stack its memory
//!   only as the page right below the used ones is touched. The loop is in
//!   the function itself, as the `__chkstk` of the system would run it, so
//!   the code needs no library;
//! - `sys` operations call `kernel32.dll` (see [`ryvex_codegen::windows`]).
//!
//! Windows walks the stack with tables, not with x29: for exceptions, for
//! debuggers, for the profilers of the system. Each function comes with its
//! entry in `.pdata`, which the writers of PE/COFF files make from a data
//! object named after the function: either the packed form, 32 bits that
//! describe a prologue and an epilogue of the canonical shapes
//! ([`ryvex_codegen::coff::PACKED_PREFIX`]), or the `.xdata` record, with
//! one unwind code for each instruction of the prologue and of the epilogue
//! ([`ryvex_codegen::coff::UNWIND_PREFIX`]). The frame is laid out so that
//! most functions have the packed form. From the address the caller had in
//! sp, downwards:
//!
//! - the registers the function must keep and writes: x19 and the ones
//!   after it up to the last one written, then d8 and the ones after it
//!   (two at least), 16 bytes aligned;
//! - x29 and x30, where x29 points, then above them the spill slots and the
//!   slots of the IR (the "locals" of the packed form);
//! - at sp, the arguments the calls pass on the stack (a function with such
//!   calls has the `.xdata` form).
//!
//! The prologue saves the registers with `stp ..., [sp, #-n]!` and `stp`,
//! then `stp x29, x30, [sp, #-n]!` (or `sub sp`, then `stp x29, x30,
//! [sp]`), `mov x29, sp`, and `sub sp` for the outgoing arguments. Every
//! function has one epilogue, at its end, which every `ret` reaches: `mov
//! sp, x29`, the same steps undone in the other order, `ret`. That
//! epilogue ends the function, so its codes are named in the header of the
//! `.xdata` record (the `E` bit), as clang writes them for such a function.
//!
//! A function that takes memory of the stack while it runs (`alloca`, the
//! arrays of variable length of C) moves sp after the prologue, page by
//! page, and reaches its frame from x29: the codes already say that sp comes
//! back from it (`set_fp`). It always has the `.xdata` form.
//!
//! Exceptions follow the model of GCC, that of MinGW-w64, as on x86-64 (see
//! `ryvex-x64`, module `win64`): the IR clang writes for
//! `aarch64-w64-mingw32` (`invoke`, `landingpad`, the personality
//! `__gxx_personality_seh0`), and that of rustc for
//! `aarch64-pc-windows-gnullvm` (`rust_eh_personality`). A function with
//! landing pads has the `.xdata` form with the `X` bit: after its codes come
//! the address of that personality, which the system calls as its handler
//! while it looks for who stops an exception and while it unwinds the
//! frames, then the language-specific data of the Itanium ABI
//! ([`ryvex_codegen::unwind::windows_lsda`]), which the handler gives the
//! personality of the language. The packed form, which has no handler, is
//! only for the functions without landing pads. The landing block receives
//! the exception in x0 and the selector in x1, as on Linux; `_Unwind_Resume`
//! takes the exception in x0. A call right before the epilogue needs no
//! `nop` after it, unlike on x86-64: the system looks up the frame of a
//! caller at its return address less 4, the call itself. A personality of
//! DWARF (`__gxx_personality_v0`) is refused, as are the funclets of the
//! Microsoft convention (`aarch64-pc-windows-msvc`), by the importer.

use crate::inst::*;
use crate::lower::{self, Conv};
use crate::{Regs, pairs, results};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc;
use ryvex_codegen::windows as system;
use ryvex_codegen::{Arch, CompiledFunction, Error, Object, Os, Result, coff, msvcrt, pe};
use ryvex_ir::{Data, Function, Linkage, Module, Reloc, RelocForm, Type};
use std::collections::HashSet;

pub use crate::darwin::Variadic;

/// The size of a frame whose pages are read before it is taken.
pub const PROBED_FRAME: u32 = 4096;

/// The functions with variable arguments `msvcrt.dll` has besides those of C
/// and POSIX, with their number of named parameters.
const MSVCRT: &[(&str, usize)] = &[
    ("_snprintf", 3),
    ("_snwprintf", 3),
    ("_scprintf", 1),
    ("_scwprintf", 1),
    ("_swprintf", 2),
    ("_snscanf", 3),
    ("_cprintf", 1),
    ("_cscanf", 1),
    ("printf_s", 1),
    ("fprintf_s", 2),
    ("sprintf_s", 3),
    ("swprintf_s", 3),
    ("wprintf_s", 1),
    ("scanf_s", 1),
    ("fscanf_s", 2),
    ("sscanf_s", 2),
    ("_open", 2),
    ("_sopen", 3),
    ("_execl", 2),
    ("_execlp", 2),
    ("_execle", 2),
    ("_spawnl", 3),
    ("_spawnlp", 3),
    ("_spawnle", 3),
];

/// The functions with variable arguments of the C library of Windows.
pub fn variadic() -> Variadic {
    let mut v = Variadic::libc();
    for &(name, named) in MSVCRT {
        v.add(name, named);
    }
    v
}

/// One instruction of a prologue or of an epilogue, and the unwind code
/// that says what it does to the stack.
type Step = (u32, Vec<u8>);

/// Unwind codes of ARM64 (`.xdata`).
const SET_FP: u8 = 0xe1;
const NOP: u8 = 0xe3;
const END: u8 = 0xe4;

/// `alloc_s`, `alloc_m` or `alloc_l`: sp moves by `n` bytes, a multiple of
/// 16 below 256 MiB.
fn alloc(n: u32) -> Vec<u8> {
    let x = n / 16;
    match x {
        0..32 => vec![x as u8],
        32..2048 => vec![0xc0 | (x >> 8) as u8, x as u8],
        _ => vec![0xe0, (x >> 16) as u8, (x >> 8) as u8, x as u8],
    }
}

/// A code with a register number `x` of `bits` bits, then an offset `z` of
/// 6 bits, after the bits of `op` (the bits above them in the 16-bit word).
fn code_xz(op: u16, x: u32, z: u32, xbits: u32) -> Vec<u8> {
    let w = op | ((x as u16) << 6) | z as u16;
    debug_assert!(z < 64 && x < 1 << xbits);
    w.to_be_bytes().to_vec()
}

/// The words of `mov xd, #imm`.
fn mov_words(rd: u8, imm: u64) -> Vec<u32> {
    let mut a = Asm::new(0);
    a.mov_imm(rd as u32, imm);
    a.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().expect("4 bytes"))).collect()
}

/// `sub sp, sp, #n` (`add` with `!sub`) in as many instructions as `n`
/// needs, each with its code, in the order they run.
fn move_sp(sub: bool, n: u32) -> Result<Vec<Step>> {
    let sp = SP as u32;
    let mut steps = vec![];
    if n < 4096 {
        steps.push((add_imm(true, sub, sp, sp, n, false), alloc(n)));
    } else if n < 1 << 24 {
        let (hi, lo) = (n & !0xfff, n & 0xfff);
        steps.push((add_imm(true, sub, sp, sp, hi >> 12, true), alloc(hi)));
        if lo != 0 {
            steps.push((add_imm(true, sub, sp, sp, lo, false), alloc(lo)));
        }
        // The epilogue undoes the last one first.
        if !sub {
            steps.reverse();
        }
    } else if n < 1 << 28 {
        steps.extend(mov_words(AT, n as u64).into_iter().map(|w| (w, vec![NOP])));
        steps.push((add_ext(sub, sp, sp, AT as u32), alloc(n)));
    } else {
        return Err(Error(format!("a frame of {n} bytes: Windows describes none of 256 MiB or more")));
    }
    Ok(steps)
}

/// Reads the pages of a frame of `total` bytes from the top, as `__chkstk`
/// does: x16 counts the bytes, x17 walks down a page at a time.
fn probe(total: u32) -> Vec<Step> {
    let mut words = mov_words(IP0, total as u64);
    words.push(add_imm(true, false, IP1 as u32, SP as u32, 0, false)); // mov x17, sp
    words.push(add_imm(true, true, IP1 as u32, IP1 as u32, 1, true)); // sub x17, x17, #1, lsl #12
    words.push(add_imm(true, true, IP0 as u32, IP0 as u32, 1, true) | 0x2000_0000); // subs x16, x16, #1, lsl #12
    words.push(mem_scaled(Mem::X, true, ZR as u32, IP1 as u32, 0)); // ldr xzr, [x17]
    words.push(0x5400_0000 | ((-3i32 as u32) & 0x7_ffff) << 5 | Cond::Gt as u32); // b.gt the sub
    words.into_iter().map(|w| (w, vec![NOP])).collect()
}

/// A frame of Windows, once registers are allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// x19 and the registers after it that are saved.
    pub ints: u32,
    /// d8 and the registers after it that are saved: none, or two or more.
    pub floats: u32,
    /// The bytes of the saved registers, a multiple of 16.
    pub saved: u32,
    /// The bytes of x29, x30 and the slots above them, a multiple of 16.
    pub locals: u32,
    /// The bytes of the arguments of calls, at sp, a multiple of 16.
    pub outgoing: u32,
    /// The bytes at the top of the frame, right below the arguments on the
    /// stack, where a function with variable arguments saves x0 to x7
    /// ([`ryvex_ir::Inst::StackArgs`]): a multiple of 16, the first that
    /// the prologue takes and the last that the epilogue gives back.
    pub home: u32,
}

impl Shape {
    pub fn total(&self) -> u32 {
        self.home + self.saved + self.locals + self.outgoing
    }

    /// The prologue and the epilogue (with its `ret`), instruction by
    /// instruction, in the order they run.
    pub fn steps(&self) -> Result<(Vec<Step>, Vec<Step>)> {
        let (sp, saved) = (SP as u32, self.saved);
        let mut prologue = vec![];
        if self.total() >= PROBED_FRAME {
            prologue.extend(probe(self.total()));
        }
        // The epilogue, last instruction first.
        let mut back = vec![];
        if self.home > 0 {
            prologue.extend(move_sp(true, self.home)?);
            back.extend(move_sp(false, self.home)?.into_iter().rev());
        }
        let both = |prologue: &mut Vec<Step>, back: &mut Vec<Step>, (pro, epi, code): (u32, u32, Vec<u8>)| {
            prologue.push((pro, code.clone()));
            back.push((epi, code));
        };
        // `stp`/`ldp` of 64-bit registers, `str`/`ldr` of one; with
        // writeback before (prologue) or after (epilogue) the access.
        let pair = |float: bool, a: u32, at: i32, writeback: bool| -> (u32, u32) {
            let opc = if float { 0x6c00_0000 } else { 0xa800_0000 };
            let imm = ((at / 8) as u32 & 0x7f) << 15 | (a + 1) << 10 | sp << 5 | a;
            if writeback {
                let post = ((-at / 8) as u32 & 0x7f) << 15 | (a + 1) << 10 | sp << 5 | a;
                (opc | 0x0180_0000 | imm, opc | 0x00c0_0000 | post)
            } else {
                (opc | 0x0100_0000 | imm, opc | 0x0140_0000 | imm)
            }
        };
        let single = |float: bool, a: u32, at: i32, writeback: bool| -> (u32, u32) {
            let m = if float { Mem::D } else { Mem::X };
            if writeback {
                let base = if float { 0xfc00_0000 } else { 0xf800_0000 };
                let imm9 = |x: i32| (x as u32 & 0x1ff) << 12;
                (base | 0x0c00 | imm9(at) | sp << 5 | a, base | 0x0040_0400 | imm9(-at) | sp << 5 | a)
            } else {
                (mem_scaled(m, false, a, sp, at as u32 / 8), mem_scaled(m, true, a, sp, at as u32 / 8))
            }
        };
        // x19 to x28: the first with writeback; then d8 to d15.
        let z_x = |at: u32| at / 8 - 1;
        let mut first = true;
        for (float, count, base_reg, base) in [(false, self.ints, 19, 0), (true, self.floats, 8, 8 * self.ints)] {
            let mut i = 0;
            while i < count {
                let two = i + 1 < count;
                let reg = base_reg + i;
                let at = base + 8 * i;
                let x = i;
                let (words, code) = match (two, first, float) {
                    (true, true, false) => (pair(false, reg, -(saved as i32), true), code_xz(0xcc00, x, z_x(saved), 4)),
                    (false, true, false) => {
                        let w = 0xd400 | ((x as u16) << 5) | z_x(saved) as u16;
                        (single(false, reg, -(saved as i32), true), w.to_be_bytes().to_vec())
                    }
                    (true, true, true) => (pair(true, reg, -(saved as i32), true), code_xz(0xda00, x, z_x(saved), 3)),
                    (true, false, false) => (pair(false, reg, at as i32, false), code_xz(0xc800, x, at / 8, 4)),
                    (false, false, false) => (single(false, reg, at as i32, false), code_xz(0xd000, x, at / 8, 4)),
                    (true, false, true) => (pair(true, reg, at as i32, false), code_xz(0xd800, x, at / 8, 3)),
                    (false, false, true) => (single(true, reg, at as i32, false), code_xz(0xdc00, x, at / 8, 3)),
                    (false, true, true) => unreachable!("two float registers at least"),
                };
                both(&mut prologue, &mut back, (words.0, words.1, code));
                first = false;
                i += if two { 2 } else { 1 };
            }
        }
        // x29 and x30 below the slots, with the move of sp when the `ldp`
        // of the epilogue can give it back: its offset is 504 at most (the
        // `stp` of the prologue would reach -512, the `ldp` not +512).
        let locals = self.locals;
        if locals <= 504 {
            let (pro, epi) = pair(false, FP as u32, -(locals as i32), true);
            both(&mut prologue, &mut back, (pro, epi, vec![0x80 | (locals / 8 - 1) as u8]));
        } else {
            prologue.extend(move_sp(true, locals)?);
            back.extend(move_sp(false, locals)?.into_iter().rev());
            let (pro, epi) = pair(false, FP as u32, 0, false);
            both(&mut prologue, &mut back, (pro, epi, vec![0x40]));
        }
        let mov_fp = add_imm(true, false, FP as u32, sp, 0, false);
        let mov_sp = add_imm(true, false, sp, FP as u32, 0, false);
        both(&mut prologue, &mut back, (mov_fp, mov_sp, vec![SET_FP]));
        if self.outgoing > 0 {
            prologue.extend(move_sp(true, self.outgoing)?);
        }
        let mut epilogue: Vec<Step> = back.into_iter().rev().collect();
        epilogue.push((RET, vec![END]));
        Ok((prologue, epilogue))
    }

    /// The packed information of a function of `length` bytes with this
    /// frame, if the form can describe it: no pages read first, no
    /// arguments on the stack, 4080 bytes of locals at most, 8176 in all,
    /// 8188 bytes of code. Not 512 bytes of locals: the packed form saves
    /// x29 and x30 with the move of sp up to 512 bytes, which no `ldp` gives
    /// back (see [`Shape::steps`]).
    pub fn packed(&self, length: u32) -> Option<u32> {
        let fits = self.total() < PROBED_FRAME
            && self.outgoing == 0
            && self.home == 0
            && self.locals <= 4080
            && self.locals != 512
            && self.saved + self.locals <= 8176
            && self.floats != 1
            && self.ints <= 10
            && self.floats <= 8
            && length.is_multiple_of(4)
            && length / 4 < 2048;
        let reg_f = self.floats.saturating_sub(1);
        // Flag 1, CR 3: x29 and x30 saved as a frame record, x29 set.
        fits.then(|| 1 | (length / 4) << 2 | reg_f << 13 | self.ints << 16 | 3 << 21 | (self.total() / 16) << 23)
    }
}

/// The handler of the exceptions that go through a function, and the data
/// the system gives it: the language-specific data of the Itanium ABI, with
/// its relocations.
struct Handler<'a> {
    personality: &'a str,
    data: Vec<u8>,
    relocs: Vec<Reloc>,
}

/// The flag of the header of a `.xdata` record: a handler follows the codes.
const X: u32 = 1 << 20;
/// The flag of the header of a `.xdata` record: the function has one
/// epilogue, at its end, whose first code is named in the header.
const E: u32 = 1 << 21;

/// The `.xdata` record of a function: its length, one epilogue that starts
/// `epilogue_at` bytes in, the codes of the prologue (from its last
/// instruction), then those of the epilogue if they are not the end of
/// them; with a handler, its address (relative to the image) and its data.
/// The epilogue ends the function: the header names its first code when
/// that fits in its 5 bits, as clang does, and a scope says where it starts
/// otherwise. The relocations are those of the handler and of its data.
fn xdata(
    length: u32,
    epilogue_at: u32,
    prologue: &[Step],
    epilogue: &[Step],
    handler: Option<&Handler>,
) -> Result<(Vec<u8>, Vec<Reloc>)> {
    if length / 4 >= 1 << 18 {
        return Err(Error(format!("a function of {length} bytes: Windows describes none of 1 MiB or more")));
    }
    let mut codes: Vec<u8> = prologue.iter().rev().flat_map(|s| s.1.clone()).collect();
    codes.push(END);
    let tail: Vec<u8> = epilogue.iter().flat_map(|s| s.1.clone()).collect();
    let index = if codes.ends_with(&tail) {
        codes.len() - tail.len()
    } else {
        codes.extend_from_slice(&tail);
        codes.len() - tail.len()
    };
    // Whole words, filled with `end`.
    codes.resize(codes.len().next_multiple_of(4), END);
    let words = codes.len() / 4;
    if words > 31 || index >= 1 << 10 {
        return Err(Error("a prologue too long for its unwind codes".into()));
    }
    debug_assert_eq!(epilogue_at + 4 * epilogue.len() as u32, length, "the epilogue ends the function");
    let mut header = (length / 4) | ((words as u32) << 27);
    if handler.is_some() {
        header |= X;
    }
    let mut out = vec![];
    if index < 32 {
        out.extend_from_slice(&(header | E | (index as u32) << 22).to_le_bytes());
    } else {
        let scope = (epilogue_at / 4) | ((index as u32) << 22);
        out.extend_from_slice(&(header | 1 << 22).to_le_bytes());
        out.extend_from_slice(&scope.to_le_bytes());
    }
    out.extend_from_slice(&codes);
    let mut relocs = vec![];
    if let Some(h) = handler {
        let at = out.len() as u32;
        relocs.push(Reloc { offset: at, symbol: h.personality.into(), addend: 0, form: RelocForm::ImageRel32 });
        relocs.extend(h.relocs.iter().map(|r| Reloc { offset: at + 4 + r.offset, ..r.clone() }));
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&h.data);
    }
    Ok((out, relocs))
}

/// Compiles one function with the convention of Windows; gives with it the
/// data object of its unwinding information.
/// Refuses a vector of the IR passed to a function of another module that
/// takes variable arguments: those go in x0 to x7 and in words of the
/// stack ([`lower::classify_windows`]), which do not hold a vector whole.
/// Any other call passes vectors as AAPCS64 does, in v0 to v7.
fn refuse_variable_vectors(f: &Function, conv: Conv) -> Result<()> {
    let Conv::Windows { defined, variadic } = conv else { return Ok(()) };
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let ryvex_ir::Inst::Call(name, args, _) = f.inst(v)
            && !defined(name)
            && variadic(name).is_some()
            && (args.iter().any(|&a| f.value_type(a).is_vector()) || f.ty(v).is_some_and(|t| t.is_vector()))
        {
            return Err(Error(format!(
                "@{}: a vector of the IR passed to @{name}, which takes variable arguments, is not compiled \
                 for Windows on ARM64",
                f.name
            )));
        }
    }
    Ok(())
}

pub fn compile_function_unwind(f: &Function, conv: Conv) -> Result<(CompiledFunction, Data)> {
    ryvex_codegen::results::refuse_convs(f, "AArch64", &[])?;
    ryvex_codegen::results::refuse_entry(f, "Windows")?;
    // Exceptions follow the model of MinGW: a handler of the system that
    // reads the tables of the Itanium ABI.
    let personality = match f.personality.as_deref() {
        _ if !f.uses_unwind() => None,
        Some(p) if ryvex_codegen::unwind::windows_handler(p) => Some(p),
        Some(p) => {
            return Err(Error(format!(
                "@{}: the personality @{p} is not a handler of the exceptions of Windows: those of MinGW \
                 (`__gxx_personality_seh0`, as clang --target=aarch64-w64-mingw32 writes them) are compiled, \
                 not those of DWARF",
                f.name
            )));
        }
        None => return Err(Error(format!("@{}: landing pads without a personality", f.name))),
    };
    let f = &*ryvex_codegen::asm::barriers(f, "Windows on ARM64", true)?;
    let f = &*ryvex_codegen::atomics::inline(f, Arch::Aarch64);
    ryvex_codegen::results::refuse(f, "AArch64", |types, _| lower::result_regs(types).is_some())?;
    refuse_variable_vectors(f, conv)?;
    let f = &*ryvex_codegen::prepare::split_wide(f, "Windows on ARM64")?;
    let f = &*ryvex_codegen::prepare::expand_vectors(f, &lower::native);
    let prepared = Prepared::new(f);
    lower::check_asm(&prepared.func, false)?;
    let mut lowered = lower::lower(&prepared, conv);
    let alloc = regalloc::allocate(&Regs { own_slots: true, leaf: false }, &mut lowered.code);
    results::compared(&mut lowered.code.blocks);
    ryvex_codegen::flags::repeated_comparisons(&mut lowered.code.blocks);
    pairs::merge(&mut lowered.code.blocks);
    let written = |r: u8| alloc.written & (1 << r) != 0;
    let ints = (19..=28).rev().find(|&r| written(r)).map_or(0, |r| r as u32 - 18);
    let floats = match (8..=15).rev().find(|&d| written(V0 + d)).map_or(0, |d| d as u32 - 7) {
        1 => 2,
        n => n,
    };
    // From sp up: outgoing arguments, x29 and x30, spills, slots.
    let dynamic = f.uses_dynamic_stack();
    let outgoing = lowered.outgoing.next_multiple_of(16);
    let spill_base = outgoing + 16;
    // sp is aligned to 16: a slot aligned beyond has its address rounded in
    // the bytes it keeps.
    let mut off = spill_base as u64 + 8 * alloc.spill_slots as u64;
    let mut slot_offsets = vec![];
    let mut slot_places = vec![];
    for &(size, align) in &lowered.slots {
        let place = ryvex_codegen::overalign::place(size, align, 16);
        off = off.next_multiple_of(place.align as u64);
        slot_offsets.push(u32::try_from(off).map_err(|_| Error(format!("@{}: a frame of 4 GiB or more", f.name)))?);
        slot_places.push(place);
        off += place.bytes as u64;
    }
    let locals = u32::try_from((off - outgoing as u64).next_multiple_of(16))
        .map_err(|_| Error(format!("@{}: a frame of 4 GiB or more", f.name)))?;
    let home = f.stack_args().unwrap_or(0).next_multiple_of(16);
    let shape = Shape { ints, floats, saved: (8 * (ints + floats)).next_multiple_of(16), locals, outgoing, home };
    let blocks = lowered.code.blocks.len();
    let frame = Frame {
        slot_offsets,
        slot_places,
        spill_base,
        saved: vec![],
        save_base: 0,
        // A function that moves sp reaches its frame from x29, which is
        // above the outgoing arguments.
        size: if dynamic { outgoing } else { locals },
        args_at: shape.locals + shape.saved + shape.home,
        epilogue: Some(blocks),
        fp_based: dynamic,
        outgoing,
        layout: crate::inst::Layout::Top,
    };
    let (prologue, epilogue) = shape.steps().map_err(|e| Error(format!("@{}: {e}", f.name)))?;
    // The blocks laid out as on Linux (see [`crate::Placement`]), the
    // epilogue after the last one.
    let placement = crate::Placement::of(&mut lowered.code.blocks);
    let (mut asm, _) = crate::assemble(&lowered.code.blocks, &placement, &frame, Some(blocks), |asm| {
        asm.unwind = ryvex_codegen::unwind::Unwind::of(&prepared.func);
        for &(w, _) in &prologue {
            asm.w(w);
        }
    })
    .map_err(|far| far.error(&f.name))?;
    let epilogue_at = asm.code.len() as u32;
    for &(w, _) in &epilogue {
        asm.w(w);
    }
    let length = asm.code.len() as u32;
    // The calls and the landing blocks, for the handler: a function whose
    // landing pads are all gone needs none.
    let mut eh = std::mem::take(&mut asm.unwind);
    eh.place_pads(&prepared.func, &prepared.order, &asm.block_at);
    let handler = personality.filter(|_| !eh.pads.is_empty()).map(|personality| {
        let (data, relocs) = ryvex_codegen::unwind::windows_lsda(&eh);
        Handler { personality, data, relocs }
    });
    let (prefix, bytes, relocs) = match shape.packed(length).filter(|_| handler.is_none() && !dynamic) {
        Some(word) => (coff::PACKED_PREFIX, word.to_le_bytes().to_vec(), vec![]),
        None => {
            let (bytes, relocs) = xdata(length, epilogue_at, &prologue, &epilogue, handler.as_ref())
                .map_err(|e| Error(format!("@{}: {e}", f.name)))?;
            (coff::UNWIND_PREFIX, bytes, relocs)
        }
    };
    let info = Data {
        name: format!("{prefix}{}", f.name),
        linkage: Linkage::Local,
        writable: false,
        align: 4,
        bytes,
        zeros: 0,
        section: None,
        relocs,
    };
    let compiled = CompiledFunction {
        name: f.name.clone(),
        linkage: f.linkage,
        code: asm.code,
        relocs: asm.relocs,
        align: 16,
        thumb: false,
    };
    Ok((compiled, info))
}

/// Compiles a module for Windows: its requests to the system become calls
/// to `kernel32.dll` (see [`ryvex_codegen::windows`]), every function
/// follows the convention of Windows and comes with its unwinding
/// information. `variadic` names the functions with variable arguments of
/// other modules it calls.
pub fn compile(module: &Module, variadic: &Variadic) -> Result<Object> {
    let mut module = module.clone();
    system::lower_sys(&mut module);
    let module = ryvex_codegen::weak::addresses_in_memory(&module);
    let defined: HashSet<&str> = module.definitions().map(|(name, _)| name).collect();
    let conv = Conv::Windows { defined: &|name| defined.contains(name), variadic: &|name| variadic.named(name) };
    let mut functions = vec![];
    let mut data = module.data.clone();
    // The code of each function and its unwinding information are kept
    // between builds, under a key that includes the table of the functions
    // with variable arguments.
    let reuse = ryvex_codegen::reuse::Reuse::with_context(&module, "aarch64-windows", variadic.to_bytes());
    for f in &module.functions {
        let (compiled, info) = reuse.with_data(f, || compile_function_unwind(f, conv))?;
        functions.push(compiled);
        data.push(info);
    }
    // The atomic operations it calls, whose registers are those of AAPCS64;
    // they move no register of the stack, and need no unwinding information.
    functions.extend(crate::helpers::atomics(&module));
    functions.extend(crate::helpers::tls_functions_of(&module, crate::helpers::tls_access_windows));
    Ok(Object::of(&module, Arch::Aarch64, Os::Windows, functions, data))
}

/// The name of the entry of an executable.
pub const START: &str = "__ryvex_start";

/// The entry of an executable, in the IR: calls `main` with zeros for its
/// parameters, then leaves the process with what it returned
/// (`ExitProcess`, which also ends the other threads the system may have
/// started).
pub fn start(main: &Function) -> Result<Function> {
    let mut text = format!("fn @{START}() {{\nb0:\n");
    let mut args = vec![];
    for (i, t) in main.params.iter().enumerate() {
        let zero = match t {
            Type::Ptr => format!("  v{}:i64 = iconst 0\n  v{i}:ptr = bitcast v{}\n", 100 + i, 100 + i),
            Type::F32 | Type::F64 => format!("  v{i}:{t} = fconst 0.0\n"),
            _ => format!("  v{i}:{t} = iconst 0\n"),
        };
        text.push_str(&zero);
        args.push(format!("v{i}"));
    }
    let args = args.join(", ");
    match main.ret {
        Some(t @ (Type::I8 | Type::I16 | Type::I32 | Type::I64)) => {
            text.push_str(&format!("  v50:{t} = call @main({args})\n"));
            let code = match t {
                Type::I32 => "v50".to_string(),
                Type::I64 => {
                    text.push_str("  v51:i32 = trunc v50\n");
                    "v51".into()
                }
                _ => {
                    text.push_str("  v51:i32 = zext v50\n");
                    "v51".into()
                }
            };
            text.push_str(&format!("  call @{}({code})\n", system::EXIT_PROCESS));
        }
        Some(t) => {
            text.push_str(&format!("  v50:{t} = call @main({args})\n  v51:i32 = iconst 0\n"));
            text.push_str(&format!("  call @{}(v51)\n", system::EXIT_PROCESS));
        }
        None => {
            text.push_str(&format!("  call @main({args})\n  v51:i32 = iconst 0\n"));
            text.push_str(&format!("  call @{}(v51)\n", system::EXIT_PROCESS));
        }
    }
    text.push_str("  trap\n}\n");
    let mut f = ryvex_ir::parse::function(&text).map_err(|e| Error(format!("the entry of the program: {e}")))?;
    f.linkage = Linkage::Export;
    Ok(f)
}

/// Compiles a module that defines `main` for a Windows executable: the
/// module with the runtime it needs and the entry [`START`].
pub fn compile_program(module: &Module) -> Result<Object> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let entry = start(main)?;
    module.functions.insert(0, entry);
    compile(&module, &variadic())
}

/// Compiles a module that defines `main` into a Windows executable for
/// ARM64 (PE32+), linked here: it only needs `kernel32.dll`, and
/// `bcrypt.dll` when it asks for random bytes.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    pe::link_executable(&[compile_program(module)?], START)
}

/// Compiles a C program, a module that defines `main` and uses the C
/// library, into a Windows executable for ARM64 linked here, against
/// `msvcrt.dll` and `libraries` (see [`msvcrt::link_program`]).
pub fn compile_c_executable(module: &Module, libraries: &[pe::Dll]) -> Result<Vec<u8>> {
    let mut module = module.clone();
    msvcrt::add_start(&mut module)?;
    msvcrt::link_program(compile(&module, &variadic())?, libraries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(steps: &[Step]) -> Vec<u32> {
        steps.iter().map(|s| s.0).collect()
    }

    fn codes(steps: &[Step]) -> Vec<u8> {
        steps.iter().flat_map(|s| s.1.clone()).collect()
    }

    #[test]
    fn allocations_have_the_three_sizes_of_codes() {
        assert_eq!(alloc(16), [0x01]);
        assert_eq!(alloc(496), [0x1f]);
        assert_eq!(alloc(512), [0xc0, 0x20]);
        assert_eq!(alloc(8192), [0xc2, 0x00]);
        assert_eq!(alloc(1 << 20), [0xe0, 0x01, 0x00, 0x00]);
    }

    /// x19 and x20, 32 bytes of locals: the canonical frame, packed.
    #[test]
    fn a_small_frame_is_packed() {
        let shape = Shape { ints: 2, floats: 0, saved: 16, locals: 32, outgoing: 0, home: 0 };
        let (prologue, epilogue) = shape.steps().unwrap();
        // stp x19, x20, [sp, #-16]!; stp x29, x30, [sp, #-32]!; mov x29, sp
        assert_eq!(words(&prologue), [0xa9bf_53f3, 0xa9be_7bfd, 0x9100_03fd]);
        assert_eq!(codes(&prologue), [0xcc, 0x01, 0x83, SET_FP]);
        // mov sp, x29; ldp x29, x30, [sp], #32; ldp x19, x20, [sp], #16; ret
        assert_eq!(words(&epilogue), [0x9100_03bf, 0xa8c2_7bfd, 0xa8c1_53f3, RET]);
        assert_eq!(codes(&epilogue), [SET_FP, 0x83, 0xcc, 0x01, END]);
        // 10 instructions; RegI 2, CR 3, 48 bytes.
        assert_eq!(shape.packed(40), Some(1 | 10 << 2 | 2 << 16 | 3 << 21 | 3 << 23));
        // The epilogue codes are those of the prologue, reversed: shared,
        // the first one named in the header (`E`, index 0).
        let (x, relocs) = xdata(40, 24, &prologue, &epilogue, None).unwrap();
        assert_eq!(x[..4], [10, 0, 0x20, 0x10]);
        assert_eq!(x[4..], [SET_FP, 0x83, 0xcc, 0x01, END, END, END, END]);
        assert!(relocs.is_empty());
    }

    /// A function that saves x0 to x7 right below its arguments on the
    /// stack (`stackargs 64`): the prologue first takes those 64 bytes, the
    /// epilogue gives them back last, and the frame is not packed.
    #[test]
    fn the_room_below_the_arguments_comes_first() {
        let shape = Shape { ints: 2, floats: 0, saved: 16, locals: 32, outgoing: 0, home: 64 };
        assert_eq!(shape.total(), 112);
        assert_eq!(shape.packed(40), None);
        let (prologue, epilogue) = shape.steps().unwrap();
        // sub sp, sp, #64; stp x19, x20, [sp, #-16]!; stp x29, x30,
        // [sp, #-32]!; mov x29, sp
        assert_eq!(words(&prologue), [0xd101_03ff, 0xa9bf_53f3, 0xa9be_7bfd, 0x9100_03fd]);
        assert_eq!(codes(&prologue), [0x04, 0xcc, 0x01, 0x83, SET_FP]);
        // mov sp, x29; ldp x29, x30, [sp], #32; ldp x19, x20, [sp], #16;
        // add sp, sp, #64; ret
        assert_eq!(words(&epilogue), [0x9100_03bf, 0xa8c2_7bfd, 0xa8c1_53f3, 0x9101_03ff, RET]);
        assert_eq!(codes(&epilogue), [SET_FP, 0x83, 0xcc, 0x01, 0x04, END]);
    }

    /// 512 bytes of locals: the `stp` of x29 and x30 could move sp by -512,
    /// but the `ldp` of the epilogue cannot move it back by 512 (its offset
    /// would wrap to -512): sp moves apart, and the frame is not packed.
    #[test]
    fn locals_of_512_bytes_move_sp_apart() {
        let shape = Shape { ints: 2, floats: 0, saved: 16, locals: 512, outgoing: 0, home: 0 };
        assert_eq!(shape.packed(40), None);
        let (prologue, epilogue) = shape.steps().unwrap();
        // stp x19, x20, [sp, #-16]!; sub sp, sp, #512; stp x29, x30, [sp];
        // mov x29, sp
        assert_eq!(words(&prologue), [0xa9bf_53f3, 0xd108_03ff, 0xa900_7bfd, 0x9100_03fd]);
        assert_eq!(codes(&prologue), [0xcc, 0x01, 0xc0, 0x20, 0x40, SET_FP]);
        // mov sp, x29; ldp x29, x30, [sp]; add sp, sp, #512;
        // ldp x19, x20, [sp], #16; ret
        assert_eq!(words(&epilogue), [0x9100_03bf, 0xa940_7bfd, 0x9108_03ff, 0xa8c1_53f3, RET]);
        // 504 bytes still in one step.
        let (prologue, epilogue) = Shape { locals: 496, ..shape }.steps().unwrap();
        assert_eq!(words(&prologue)[1], 0xa9a1_7bfd); // stp x29, x30, [sp, #-496]!
        assert_eq!(words(&epilogue)[1], 0xa8df_7bfd); // ldp x29, x30, [sp], #496
    }

    /// An odd number of registers, floats, and arguments on the stack: not
    /// packed, each step with its code.
    #[test]
    fn a_frame_with_outgoing_arguments_has_xdata() {
        let shape = Shape { ints: 3, floats: 2, saved: 48, locals: 64, outgoing: 32, home: 0 };
        assert_eq!(shape.packed(100), None);
        let (prologue, epilogue) = shape.steps().unwrap();
        assert_eq!(
            codes(&prologue),
            [
                0xcc, 0x05, // stp x19, x20, [sp, #-48]!
                0xd0, 0x82, // str x21, [sp, #16]
                0xd8, 0x03, // stp d8, d9, [sp, #24]
                0x87, // stp x29, x30, [sp, #-64]!
                SET_FP, 0x02 // sub sp, sp, #32
            ]
        );
        assert_eq!(*words(&prologue).last().unwrap(), 0xd100_83ff);
        assert_eq!(codes(&epilogue), [SET_FP, 0x87, 0xd8, 0x03, 0xd0, 0x82, 0xcc, 0x05, END]);
        let (x, _) = xdata(84, 60, &prologue, &epilogue, None).unwrap();
        // The epilogue is the prologue without its `sub sp`: it starts one
        // code in. 21 instructions, 3 words of codes.
        assert_eq!(u32::from_le_bytes(x[..4].try_into().unwrap()), 21 | E | 1 << 22 | 3 << 27);
        assert_eq!(x[4..], [0x02, SET_FP, 0x87, 0xd8, 0x03, 0xd0, 0x82, 0xcc, 0x05, END, END, END]);
    }

    /// A function with landing pads: the `X` bit, then after the codes the
    /// address of the handler and the language-specific data, whose
    /// relocations follow it.
    #[test]
    fn a_handler_follows_the_codes() {
        let shape = Shape { ints: 2, floats: 0, saved: 16, locals: 32, outgoing: 0, home: 0 };
        let (prologue, epilogue) = shape.steps().unwrap();
        let reloc = Reloc { offset: 4, symbol: "_ZTIi".into(), addend: 0, form: RelocForm::Abs64 };
        let data = vec![0xff, 0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let handler = Handler { personality: "__gxx_personality_seh0", data: data.clone(), relocs: vec![reloc] };
        let (x, relocs) = xdata(40, 24, &prologue, &epilogue, Some(&handler)).unwrap();
        assert_eq!(x[..4], [10, 0, 0x30, 0x10]);
        assert_eq!(x[4..12], [SET_FP, 0x83, 0xcc, 0x01, END, END, END, END]);
        assert_eq!(x[12..16], [0; 4]);
        assert_eq!(x[16..], data);
        let at: Vec<(u32, &str, RelocForm)> = relocs.iter().map(|r| (r.offset, r.symbol.as_str(), r.form)).collect();
        assert_eq!(at, [(12, "__gxx_personality_seh0", RelocForm::ImageRel32), (20, "_ZTIi", RelocForm::Abs64)]);
    }

    /// An epilogue whose first code is too far for the 5 bits of the header
    /// has a scope: where it starts, and its first code.
    #[test]
    fn a_far_epilogue_has_a_scope() {
        // A probed frame of 16 MiB and many registers: the codes of the
        // prologue end with the `nop`s of the probe, which the epilogue
        // does not have.
        let shape = Shape { ints: 10, floats: 8, saved: 144, locals: 16 << 20, outgoing: 0, home: 0 };
        let (prologue, epilogue) = shape.steps().unwrap();
        let length = 4 * (prologue.len() + epilogue.len()) as u32;
        let epilogue_at = 4 * prologue.len() as u32;
        let (x, _) = xdata(length, epilogue_at, &prologue, &epilogue, None).unwrap();
        let header = u32::from_le_bytes(x[..4].try_into().unwrap());
        assert_eq!(header & (E | X), 0);
        assert_eq!(header >> 22 & 31, 1, "one epilogue scope");
        let scope = u32::from_le_bytes(x[4..8].try_into().unwrap());
        assert_eq!(scope & 0x3ffff, epilogue_at / 4);
        let index = (scope >> 22) as usize;
        assert!(index >= 32);
        let codes: Vec<u8> = epilogue.iter().flat_map(|s| s.1.clone()).collect();
        assert_eq!(x[8 + index..8 + index + codes.len()], codes);
    }

    /// A frame of a page or more reads its pages first; a large one moves
    /// sp through x15.
    #[test]
    fn large_frames_are_probed() {
        let shape = Shape { ints: 0, floats: 0, saved: 0, locals: 16 << 20, outgoing: 0, home: 0 };
        assert_eq!(shape.packed(64), None);
        let (prologue, epilogue) = shape.steps().unwrap();
        let w = words(&prologue);
        // mov w16, #0x1000000; mov x17, sp; sub x17, x17, #1, lsl #12;
        // subs x16, x16, #1, lsl #12; ldr xzr, [x17]; b.gt
        assert_eq!(w[..6], [0x52a0_2010, 0x9100_03f1, 0xd140_0631, 0xf140_0610, 0xf940_023f, 0x54ff_ffac]);
        // Then mov w15, #0x1000000; sub sp, sp, x15; stp x29, x30, [sp].
        assert_eq!(w[6..9], [0x52a0_200f, 0xcb2f_63ff, 0xa900_7bfd]);
        assert_eq!(codes(&prologue), [NOP, NOP, NOP, NOP, NOP, NOP, NOP, 0xe0, 0x10, 0x00, 0x00, 0x40, SET_FP]);
        assert_eq!(words(&epilogue)[1..4], [0xa940_7bfd, 0x52a0_200f, 0x8b2f_63ff]);
        // 256 MiB: none.
        let huge = Shape { locals: 1 << 28, ..shape };
        assert!(huge.steps().is_err());
        // A page less 16 bytes needs no probe.
        assert!(Shape { locals: 4080, ..shape }.packed(64).is_some());
    }

    /// Memory taken while a function runs: every page is read on the way
    /// down, then the address where sp ends, which may be almost a page below
    /// the last one read. Without it, a frame of a page less 16 bytes, not
    /// probed, could go past the page the system waits for.
    #[test]
    fn memory_taken_later_is_read_to_its_end() {
        let text = "fn @f(i64) -> ptr {\nb0:\n  v0:i64 = param 0\n  v1:ptr = alloca v0, 16\n  ret v1\n}\n";
        let m = ryvex_ir::parse::module(text).unwrap();
        let obj = ryvex_codegen::Backend::compile_for(&crate::A64, &m, ryvex_codegen::Os::Windows).unwrap();
        let f = &obj.functions[0];
        let w: Vec<u32> = f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        // sub sp, sp, xn
        let taken = w.iter().position(|w| w & 0xffe0_ffff == 0xcb20_63ff).unwrap();
        let read = 0xf940_03ff; // ldr xzr, [sp]
        assert_eq!((w[taken + 1], w[..taken].iter().filter(|&&w| w == read).count()), (read, 1), "{w:08x?}");
    }
}
