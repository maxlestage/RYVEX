//! The x86-64 backend of RYVEX: the System V calling convention, machine code
//! written byte by byte, ELF objects and executables without any other tool;
//! and what macOS changes to it (see [`darwin`]).

pub mod darwin;
pub mod helpers;
pub mod inst;
pub mod lower;
pub mod win64;

use inst::*;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Os, Result};
use ryvex_ir::{Function, Linkage, Module};
use std::collections::HashSet;

pub struct X64;

/// What the allocator may use: values that live across calls go to rbx and
/// r12 to r15, and to rbp last in a function without a frame pointer
/// (`rbp`); r10 and r11, xmm14 and xmm15 are kept for values in memory,
/// where there are any.
struct Regs {
    rbp: bool,
    /// Whether the function calls `setjmp`, whose second return finds the
    /// values in memory as they are then.
    twice: bool,
    /// The virtual registers whose high halves are zeros
    /// ([`inst::low_only`]).
    low: Vec<bool>,
}

const INT_REGS: [u8; 13] = [RAX, RCX, RDX, RSI, RDI, R8, R9, RBX, R12, R13, R14, R15, RBP];
const FLOAT_REGS: [u8; 14] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.rbp => &INT_REGS,
            Class::Int => &INT_REGS[..12],
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [R10, R11],
            Class::Float | Class::Vector | Class::Wide => [30, 31],
        }
    }

    fn lends(&self) -> bool {
        true
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Wide {
            return Inst::StoreFrameY { src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        if class == Class::Vector {
            return Inst::StoreFrameV { src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Wide {
            return Inst::LoadFrameY { dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        if class == Class::Vector {
            return Inst::LoadFrameV { dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn share_web_slots(&self) -> bool {
        !self.twice
    }

    fn kept(&self) -> u128 {
        1 << RBX | 1 << RBP | 1 << R12 | 1 << R13 | 1 << R14 | 1 << R15
    }

    fn in_slot(&self, inst: &Inst, reg: regalloc::Reg, slot: u32) -> Option<Inst> {
        in_slot(inst, reg, slot, self.low[reg.vindex()])
    }

    fn slot_named(&self, inst: &Inst) -> bool {
        names_slot(inst)
    }

    fn own_slot(&self, inst: &Inst) -> Option<u32> {
        own_slot(inst)
    }

    fn slot_changed(&self, inst: &Inst) -> Option<u32> {
        slot_changed(inst)
    }

    fn slot_move(&self, inst: &Inst) -> Option<regalloc::SlotMove> {
        let scalar = |float: bool| if float { Class::Float } else { Class::Int };
        let (spill, reg, at, class) = match *inst {
            Inst::StoreFrame { float, src, at } => (true, src, at, scalar(float)),
            Inst::LoadFrame { float, dst, at } => (false, dst, at, scalar(float)),
            Inst::StoreFrameV { src, at } => (true, src, at, Class::Vector),
            Inst::LoadFrameV { dst, at } => (false, dst, at, Class::Vector),
            Inst::StoreFrameY { src, at } => (true, src, at, Class::Wide),
            Inst::LoadFrameY { dst, at } => (false, dst, at, Class::Wide),
            _ => return None,
        };
        let FrameRef::Spill(slot) = at else { return None };
        Some(regalloc::SlotMove { spill, reg: reg.num(), class, slot })
    }
}

/// Compiles one function alone: every symbol but its own is taken to be
/// defined by another module (see [`compile_function_in`]).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_in(f, &|name| name == f.name)
}

/// Compiles one function of a module that defines the symbols for which
/// `defined` is true. Calls to the other symbols, which may take variable
/// arguments, set `al` as the System V convention wants.
pub fn compile_function_in(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<CompiledFunction> {
    compile_function_with(f, defined, &|_| {})
}

/// As [`compile_function_in`], the calls to the functions of `callees`
/// (those of the module that take or return a vector of 16 bytes, see
/// [`lower::Callees::of`]) placing it as they receive it.
pub fn compile_function_among(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    callees: &lower::Callees,
) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, defined, callees, &|_| {}, Os::Linux)?.0)
}

/// As [`compile_function_in`]; `rewrite` changes the instructions selected
/// before registers are allocated, for what another system wants.
fn compile_function_with(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    rewrite: &dyn Fn(&mut lower::Lowered),
) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, defined, &lower::Callees::default(), rewrite, Os::Linux)?.0)
}

/// As [`compile_function_with`]; also gives what the unwinder of Linux
/// (and the tables of macOS, [`ryvex_codegen::macho_unwind`]) needs to know
/// of the function: the rules that find the frame of its
/// caller at each instruction of the prologue and of the epilogues, its
/// calls and its landing blocks.
///
/// With a frame pointer, the frame address (CFA) is rsp + 8 on entry,
/// rsp + 16 after `push rbp`, then rbp + 16 until `leave`: the body may move
/// rsp as it likes. rbp is saved at CFA - 16, the other registers below it,
/// from the instruction after the one that writes each. Without one (see
/// [`Frame::pointer`]), the CFA is rsp plus 8 for each push and the bytes
/// rsp goes down by, each register saved where its push put it. `os`: the system the code is for
/// (Linux, FreeBSD, or macOS).
///
/// A function of the convention of Windows (`win64 fn`, on Linux and
/// FreeBSD) has the frame of the others, with what its convention wants: the
/// registers of [`win64`], rsi, rdi and xmm6 to xmm15 saved when it writes
/// them or calls a function of System V, which may; nothing below rsp. The
/// rules of the unwinder name rsi and rdi, not the XMM registers: the
/// unwinders of these systems give none back, and a landing block expects
/// none ([`lower`]).
fn compile_function_unwind(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    callees: &lower::Callees,
    rewrite: &dyn Fn(&mut lower::Lowered),
    os: Os,
) -> Result<(CompiledFunction, Unwind)> {
    let _cpu = ryvex_codegen::cpu::of_function(f)?;
    let f = &*ryvex_codegen::cpu::refuse_floats(f)?;
    let f = &*ryvex_codegen::asm::barriers(f, "x86-64", true)?;
    let f = &*ryvex_codegen::atomics::inline(f, Arch::X86_64);
    // The convention of the function, and what the one of Windows passes by
    // reference: once the vectors of 32 bytes are halves, or before one is
    // looked for on the stack.
    let own = lower::Conv::SysV.of(f.conv);
    let windows = own == lower::Conv::Win64;
    let of_windows = |conv| lower::Conv::SysV.of(conv) == lower::Conv::Win64;
    let converted;
    // The vectors of 32 bytes: in ymm registers with AVX, else by halves.
    let avx = ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX);
    let f = if avx {
        converted = ryvex_codegen::prepare::vectors_by_reference(f, &of_windows);
        lower::refuse_wide_on_stack(&converted)?;
        &*converted
    } else {
        converted = ryvex_codegen::prepare::split_wide(f, "x86-64 without AVX (-mavx, -mavx2)")?;
        &*ryvex_codegen::prepare::vectors_by_reference(&converted, &of_windows)
    };
    let f = &*ryvex_codegen::prepare::expand_vectors(f, &lower::native);
    let f = &*ryvex_codegen::rounding::expand(f, &lower::native_rounding);
    let f = &*ryvex_codegen::fma::expand(f, &lower::native_fma);
    // The choices of floats of branches without a jump.
    let converted = lower::if_convert(f);
    let f = converted.as_ref().unwrap_or(f);
    ryvex_codegen::results::refuse_convs(
        f,
        "x86-64",
        &[ryvex_ir::Conv::Swift, ryvex_ir::Conv::Win64, ryvex_ir::Conv::SysV],
    )?;
    ryvex_codegen::results::refuse(f, "x86-64", |types, conv| {
        lower::result_regs_for(conv, lower::Conv::SysV, types).is_some()
    })?;
    let (convention, below) = if windows { ("x86-64 (Windows)", 32) } else { ("x86-64 (System V)", 0) };
    ryvex_codegen::prepare::refuse_stack_args(f, convention, below)?;
    // rbp is the frame pointer on macOS, as clang keeps it there, where it
    // is asked for (-fno-omit-frame-pointer), in a function that moves rsp,
    // and in one that reaches the arguments of its caller
    // (`Inst::StackArgs`), which may read the address of its own frame,
    // where the frame pointer of the caller is expected; elsewhere one more
    // register.
    let kept = ryvex_codegen::frame_pointer::current() || f.stack_args().is_some();
    let pointer = os == Os::Macos || kept || f.uses_dynamic_stack();
    let prepared = Prepared::for_arch(f, Arch::X86_64);
    lower::check_asm(&prepared.func, lower::Conv::SysV, pointer, os != Os::Macos)?;
    let mut lowered = lower::lower_in(&prepared, defined, callees, os != Os::Macos);
    rewrite(&mut lowered);
    rip_operands(&mut lowered.code.blocks, os != Os::Macos);
    frame_operands(&mut lowered.code.blocks);
    let low = inst::low_only(&lowered.code.blocks, lowered.code.classes.len());
    let alloc = if windows {
        regalloc::allocate(&win64::Regs { rbp: !pointer, last: true, low }, &mut lowered.code)
    } else {
        regalloc::allocate(&Regs { rbp: !pointer, twice: f.calls_returns_twice(), low }, &mut lowered.code)
    };
    three_operand_adds(&mut lowered.code.blocks);
    tests_of_results(&mut lowered.code.blocks);
    ryvex_codegen::flags::repeated_comparisons(&mut lowered.code.blocks);
    zeros_by_xor(&mut lowered.code.blocks);
    if !windows {
        // Those of the convention but rsp and what a function gives back.
        let call_used = [RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11];
        let returns = |i: &Inst| matches!(i, Inst::Ret { .. });
        let zero = |dst| Inst::MovImm { dst, imm: 0 };
        ryvex_codegen::zero_regs::before_returns(&mut lowered.code.blocks, &call_used, &INT_ARGS, returns, zero);
    }
    if os == Os::Linux {
        addresses_by_got(&mut lowered.code.blocks, defined);
    }
    let wide = lowered.code.classes.contains(&Class::Wide);
    if wide || f.params.iter().any(|t| t.is_wide()) {
        vzeroupper(&mut lowered.code.blocks, f.params.iter().any(|t| t.is_wide()));
    }
    // The frame, below rbp: saved registers, slots, spills; the outgoing
    // arguments at the bottom.
    // A function of the Swift convention gives its error back in r12.
    let (general, floats) = if windows { WIN64_CALLEE_SAVED.split_at(7) } else { (&CALLEE_SAVED[..], &[][..]) };
    let saved: Vec<u8> = general
        .iter()
        .chain(&[RBP])
        .chain(floats)
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0 && !(f.conv == ryvex_ir::Conv::Swift && r == R12))
        .collect();
    // rbp is aligned to 16 (or where it would be): a slot aligned beyond has
    // its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the first below
    // them, above the other slots.
    overalign::check_frame(
        "x86-64",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -(Frame::saved_size_of(pointer, &saved) as i32);
    let top = off;
    // A function that moves rsp keeps its outgoing arguments at rsp, the
    // memory of its `alloca`s above them: 16 bytes of them at a time.
    let outgoing = if f.uses_dynamic_stack() { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let slot_places: Vec<_> =
        lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, overalign::stack())).collect();
    let mut slot_offsets = vec![0; slot_places.len()];
    // What the code names the most near the register the frame is reached
    // from, in a frame of more than an offset of one byte reaches; not where
    // the order of the slots protects the return address.
    let bytes = slot_places.iter().map(|p| u64::from(p.bytes)).sum::<u64>() + 8 * u64::from(alloc.spill_slots);
    let guarded = ryvex_codegen::stack_protector::guard_slot(&prepared.func).is_some();
    let room = 128u32.saturating_sub(if pointer { -off as u32 } else { outgoing } + 16);
    let (near_slots, near_spills) = match bytes + u64::from(outgoing) > 128 && !guarded {
        true => inst::near(&lowered.code.blocks, &slot_places, alloc.spill_slots, room),
        false => (vec![], vec![]),
    };
    let put = |off: &mut i32, i: usize, slot_offsets: &mut Vec<i32>| {
        let place = &slot_places[i];
        *off -= place.bytes as i32;
        *off &= !(place.align as i32 - 1);
        slot_offsets[i] = *off;
    };
    let mut spill_offsets = if near_spills.is_empty() { vec![] } else { vec![0; alloc.spill_slots as usize] };
    let put_near = |off: &mut i32, slot_offsets: &mut Vec<i32>, spill_offsets: &mut Vec<i32>| {
        near_slots.iter().for_each(|&i| put(off, i, slot_offsets));
        *off &= !7;
        for &k in &near_spills {
            *off -= 8;
            spill_offsets[k as usize] = *off;
        }
    };
    if pointer {
        put_near(&mut off, &mut slot_offsets, &mut spill_offsets);
    }
    for i in ryvex_codegen::stack_protector::slot_order(&prepared.func, &lowered.slot_values, false) {
        if !near_slots.contains(&i) {
            put(&mut off, i, &mut slot_offsets);
        }
    }
    off &= !7;
    // The spills of 32 bytes at a multiple of 16 (their first slot is even),
    // `vmovups`: rbp has no more, and an access across a line of the cache
    // costs less than to align the frame to 32, as clang does not either.
    if wide {
        off &= !15;
    }
    let spill_base = off;
    if spill_offsets.is_empty() {
        off -= 8 * alloc.spill_slots as i32;
    } else {
        for k in (0..alloc.spill_slots).filter(|k| near_spills.binary_search(k).is_err()) {
            off -= 8;
            spill_offsets[k as usize] = off;
        }
    }
    if !pointer {
        put_near(&mut off, &mut slot_offsets, &mut spill_offsets);
    }
    let size = ((-off) as u32 + outgoing).next_multiple_of(16);
    let pushed = if pointer { 0 } else { saved.iter().filter(|&&r| r < XMM0).count() as u32 };
    let leaf = !lowered.code.blocks.iter().flat_map(|b| &b.insts).any(Inst::needs_frame);
    // The convention of Windows keeps nothing below rsp, where the XMM
    // registers saved would be too.
    let leaf = leaf && !saved.iter().any(|&r| r >= XMM0);
    let adjust =
        without_pointer(size, pushed, (off < top).then_some(off), leaf, !windows && ryvex_codegen::red_zone::allowed());
    let bias = adjust as i32 + 8 * pushed as i32 - 8;
    let frame = Frame {
        slot_offsets,
        slot_places,
        spill_base,
        spill_offsets,
        saved,
        size,
        outgoing,
        pointer,
        bias,
        adjust,
        fixed: None,
    };

    let placement = Placement::of(&mut lowered.code.blocks);
    let (mut asm, mut map, ()) = assemble(&lowered.code.blocks, &placement, &frame, |asm| {
        asm.unwind = Unwind::of(&prepared.func);
        asm.probes = ryvex_codegen::stack_probes::current();
        asm.landing();
        asm.nops(prepared.func.entry.after.into());
        if prepared.func.entry.fentry {
            asm.fentry();
        }
        let probes = asm.probes;
        let probed = |size: u32| probes && size >= ryvex_codegen::stack_probes::PAGE;
        if !frame.pointer {
            // Prologue: push the registers to save; sub rsp, adjust.
            for (i, r) in frame.pushed().enumerate() {
                asm.push(false, r);
                let at = asm.code.len() as u32;
                let cfa = 16 + 8 * i as u32;
                asm.unwind.cfi.extend([(at, Cfi::DefCfaOffset(cfa)), (at, Cfi::Saved(dwarf(r), cfa))]);
            }
            if probed(frame.adjust) {
                asm.take_probed(frame.adjust, Some(8 + 8 * frame.pushed().count() as u32));
            } else if frame.adjust > 0 {
                let rsp = regalloc::Reg::phys(RSP);
                asm.emit(&Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: rsp, imm: frame.adjust as i32 }, &frame, None);
                let cfa = 8 + 8 * frame.pushed().count() as u32 + frame.adjust;
                asm.unwind.cfi.push((asm.code.len() as u32, Cfi::DefCfaOffset(cfa)));
            }
            for n in (0..frame.saved.len()).filter(|&n| frame.saved[n] >= XMM0) {
                asm.saved_reg(false, &frame, n);
            }
            return;
        }
        // Prologue: push rbp; mov rbp, rsp; sub rsp, size; save registers.
        let at = asm.code.len() as u32;
        asm.code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
        let rbp = dwarf(RBP);
        asm.unwind.cfi.extend([(at + 1, Cfi::DefCfaOffset(16)), (at + 1, Cfi::Saved(rbp, 16))]);
        asm.unwind.cfi.push((at + 4, Cfi::DefCfaRegister(rbp)));
        if probed(frame.size) {
            asm.take_probed(frame.size, None);
        } else if frame.size > 0 {
            asm.emit(
                &Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: regalloc::Reg::phys(RSP), imm: frame.size as i32 },
                &frame,
                None,
            );
        }
        for (i, &r) in frame.saved.iter().enumerate() {
            asm.saved_reg(false, &frame, i);
            if r < XMM0 {
                asm.unwind.cfi.push((asm.code.len() as u32, Cfi::Saved(dwarf(r), 16 + 8 * (i as u32 + 1))));
            }
        }
    });
    // The values are in their registers, or in their spill slots below rbp
    // (or above rsp).
    let place = |off: i32| {
        let (base, off) = frame.at(off);
        (dwarf(base.num()) as u16, off)
    };
    map.values(&lowered.values, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => {
            let (base, off) = place(frame.offset(FrameRef::Spill(k)));
            Some(Loc::Mem(base, off))
        }
    });
    map.frame(Arch::X86_64, &asm.unwind.cfi);
    // The slots, at their place, rounded for those aligned beyond the frame.
    map.slots(lowered.slot_values.iter().enumerate().map(|(k, &v)| {
        let (base, off) = place(frame.offset(FrameRef::Slot(k as u32)));
        Slot::new(v, base, off, &frame.slot_places[k])
    }));
    map.report(&f.name, asm.code.len());
    // The landing blocks, now that they have their place.
    let mut unwind = std::mem::take(&mut asm.unwind);
    unwind.finish(asm.code.len());
    for (bi, &b) in prepared.order.iter().enumerate() {
        let func = &prepared.func;
        let Some(ryvex_ir::Inst::LandingPad { cleanup, clauses }) = func.block(b).insts.first().map(|&v| func.inst(v))
        else {
            continue;
        };
        for c in unwind.calls.iter_mut().filter(|c| c.pad == Some(bi)) {
            c.pad = Some(unwind.pads.len());
        }
        unwind.pads.push(Pad { at: asm.block_at[bi] as u32, cleanup: *cleanup, clauses: clauses.clone() });
    }
    let (code, relocs, align) = (asm.code, asm.relocs, placement.align());
    let compiled = CompiledFunction { name: f.name.clone(), linkage: f.linkage, code, relocs, align, thumb: false };
    Ok((compiled, unwind))
}

/// The bytes rsp goes down by after the pushes of the `pushed` registers a
/// function without a frame pointer saves (see [`Frame::pointer`]): its
/// frame is `size` bytes below where rbp would be (a multiple of 16, the
/// outgoing arguments included), which leaves rsp at a multiple of 16 for
/// its calls. A function that calls nothing (`leaf`) needs only the bytes
/// down to `lowest` (from where rbp would be: the lowest of its slots and
/// spills, `None` without any), not a multiple of 16; on Linux
/// (`red_zone`), none for 128 bytes or less, which System V keeps for it
/// below rsp, as clang leaves them there ([`ryvex_codegen::red_zone`]).
fn without_pointer(size: u32, pushed: u32, lowest: Option<i32>, leaf: bool, red_zone: bool) -> u32 {
    if !leaf {
        return size + 8 - 8 * pushed;
    }
    // rsp after the pushes is 8 * pushed - 8 below where rbp would be.
    let need = lowest.map_or(0, |low| (8 - 8 * pushed as i32 - low).max(0) as u32);
    if red_zone && need <= 128 { 0 } else { need }
}

/// The layout of the code of a function, as this thread compiles it (see
/// [`ryvex_codegen::layout`]).
struct Placement {
    /// The blocks in the order of the code: the cold ones last, or as
    /// they come.
    order: Vec<usize>,
    /// The heads of loops, to be aligned to 16 bytes (not the cold ones).
    heads: Vec<bool>,
    /// The blocks that only jump, which nothing reaches any more: they
    /// write no code.
    skipped: Vec<bool>,
    /// The jumps keep off the boundaries of 32 bytes (the function then
    /// starts at a multiple of 32).
    branches: bool,
}

impl Placement {
    /// The layout of `blocks`, whose jumps to blocks that only jump it
    /// sends where those go (see [`ryvex_codegen::layout::skip_jumps`]),
    /// and whose last conditional jumps it turns around where the block
    /// after one in the new order is the one it goes to: `jcc a; jmp b`
    /// with `a` next becomes `jncc b; jmp a`, and the `jmp` to the next
    /// block writes nothing.
    fn of(blocks: &mut [regalloc::VBlock<Inst>]) -> Placement {
        use regalloc::MachInst;
        use ryvex_codegen::layout;
        let current = layout::current();
        let n = blocks.len();
        // The blocks that only jump, passed over: nothing reaches them.
        let mut skipped = vec![false; n];
        if current.cold {
            let to = layout::skip_jumps(n, |b| match &blocks[b].insts[..] {
                [moves @ .., Inst::Jmp { target }]
                    if moves.iter().all(|m| m.as_move().is_some_and(|(d, s)| d == s)) =>
                {
                    Some(*target)
                }
                _ => None,
            });
            for (b, block) in blocks.iter_mut().enumerate() {
                skipped[b] = to[b] != b;
                for inst in &mut block.insts {
                    match inst {
                        Inst::Jmp { target } | Inst::Jcc { target, .. } => *target = to[*target],
                        Inst::TableJmp { targets, .. } => *targets = targets.iter().map(|&t| to[t]).collect(),
                        Inst::Asm(a) => a.labels.iter_mut().for_each(|t| *t = to[*t]),
                        _ => {}
                    }
                }
                for s in &mut block.succs {
                    *s = to[*s];
                }
                block.succs.dedup();
                if skipped[b] {
                    block.succs.clear();
                }
            }
        }
        let mut heads = if current.loops { layout::loop_heads(n, |b| blocks[b].succs.clone()) } else { vec![false; n] };
        if current.cold && current.loops {
            copy_heads(blocks, &heads, &mut skipped);
        }
        let mut cold = if current.cold {
            let label = |b: usize| match &blocks[b].insts[..] {
                [.., Inst::Asm(a), Inst::Jmp { target }] if a.labels.len() == 1 && a.labels[0] != *target => {
                    Some(a.labels[0])
                }
                _ => None,
            };
            let seldom = layout::seldom(n, |b| blocks[b].succs.clone(), label);
            layout::cold_blocks(
                n,
                |b| blocks[b].succs.clone(),
                |b| matches!(blocks[b].insts.last(), Some(Inst::Ud2 | Inst::End)),
                |b| seldom[b] || blocks[b].insts.iter().any(|i| i.fails() || matches!(i, Inst::Landing)),
            )
        } else {
            vec![false; n]
        };
        for (cold, &skipped) in cold.iter_mut().zip(&skipped) {
            *cold |= skipped;
        }
        let order = layout::hot_first(&cold);
        for (head, cold) in heads.iter_mut().zip(&cold) {
            *head &= !cold;
        }
        for (k, &b) in order.iter().enumerate() {
            let next = order.get(k + 1).copied();
            if let [.., Inst::Jcc { cc, target }, Inst::Jmp { target: other }] = &mut blocks[b].insts[..]
                && next == Some(*target)
                && next != Some(*other)
            {
                *cc = cc.invert();
                std::mem::swap(target, other);
            }
        }
        Placement { order, heads, skipped, branches: current.branches }
    }

    /// The alignment of the function: 16 bytes, or 32 when its jumps keep
    /// off the boundaries of 32 bytes, which it counts from its start.
    fn align(&self) -> u32 {
        if self.branches { 32 } else { 16 }
    }
}

/// The heads of loops that end in a table of jumps, written again at the end
/// of each block that jumps to them ([`ryvex_codegen::switches`]). A head
/// that nothing reaches any more is `skipped`.
fn copy_heads(blocks: &mut [regalloc::VBlock<Inst>], heads: &[bool], skipped: &mut [bool]) {
    let copies = ryvex_codegen::switches::copied_heads(
        heads,
        |b| {
            matches!(blocks[b].insts.last(), Some(Inst::TableJmp { .. }))
                && !blocks[b].insts.iter().any(|i| {
                    matches!(
                        i,
                        Inst::CallSym { .. }
                            | Inst::CallReg { .. }
                            | Inst::Syscall { .. }
                            | Inst::Asm(_)
                            | Inst::SetJmp
                            | Inst::UnwindTo { .. }
                    )
                })
        },
        |b| blocks[b].insts.len(),
        |b| match blocks[b].insts.last() {
            Some(Inst::Jmp { target }) if !skipped[b] => Some(*target),
            _ => None,
        },
    );
    ryvex_codegen::switches::copy_heads(
        blocks,
        &copies,
        skipped,
        |i, b| matches!(i, Inst::Jcc { target, .. } | Inst::Jmp { target } if *target == b),
    );
}

/// Writes the code of a function: what `prologue` writes, then its blocks
/// in the order of `placement`; again, with longer jumps, while some short
/// jump does not reach (see [`Asm`]). Gives the assembler, the map of the
/// code (see [`ryvex_codegen::srcmap`]) and what `prologue` gave the last
/// time.
fn assemble<P>(
    blocks: &[regalloc::VBlock<Inst>],
    placement: &Placement,
    frame: &Frame,
    mut prologue: impl FnMut(&mut Asm) -> P,
) -> (Asm, Recorder, P) {
    let mut long = vec![];
    let mut gotos = ryvex_asm::gotos::Gotos::default();
    loop {
        let mut asm = Asm::new(blocks.len());
        asm.long = long;
        asm.gotos = gotos;
        asm.vex = ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX)
            || blocks.iter().flat_map(|b| &b.insts).any(Inst::uses_ymm);
        let p = prologue(&mut asm);
        let mut map = Recorder::new();
        map.order(&placement.order);
        for (k, &bi) in placement.order.iter().enumerate() {
            let block = &blocks[bi];
            asm.start_block(bi, placement.heads[bi]);
            let next = placement.order.get(k + 1).copied();
            for i in 0..block.insts.len() {
                map.at(block, i, asm.code.len());
                if !placement.skipped[bi] {
                    asm.emit_in_block(&block.insts, i, frame, next, placement.branches);
                }
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        let finished = asm.finish();
        let settled = asm.gotos.settled(&asm.block_at);
        match finished {
            Ok(()) if settled => return (asm, map, p),
            Ok(()) => long = asm.long,
            Err(longer) => long = longer,
        }
        gotos = asm.gotos;
    }
}

/// The symbols a module defines, functions, data and other names.
pub fn defined_symbols(module: &Module) -> HashSet<&str> {
    module.definitions().map(|(name, _)| name).collect()
}

/// Linux: the address of a symbol the module does not define, which is not
/// that of a load or a store but a value, read from the global offset table
/// at any position of the code. A function of a shared library has one
/// address in the whole program, which the library knows: that of its code.
/// `lea r, [rip + f]` gives another in an executable of a fixed address,
/// where GNU ld and gold put a stub of the executable in its place without
/// telling the library. Where the symbol is of the executable, the linker
/// makes a `lea` of the load again.
///
/// One that is hidden is in the same program or library as the code, which
/// may run before anything is where it was linked to be (the start of a
/// kernel): it is reached from the code itself. So is any in a program that
/// no shared library is linked with ([`ryvex_codegen::pic::Position::whole`]).
fn addresses_by_got(blocks: &mut [regalloc::VBlock<Inst>], defined: &dyn Fn(&str) -> bool) {
    let position = ryvex_codegen::pic::current();
    if position.whole {
        return;
    }
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && !defined(sym)
            && !position.hidden.contains(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
}

impl Backend for X64 {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]), and after its
    /// functions those of [`ryvex_codegen::x87`] it calls, for the `long
    /// double` of C.
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table: a `lea` of it becomes a `mov` from its entry.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let position = ryvex_codegen::pic::current();
        let (defined, local) = (ryvex_codegen::weak::defined(module), ryvex_codegen::weak::local(module));
        let through_got = |lowered: &mut lower::Lowered| {
            for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
                if let Inst::LeaSym { dst, sym } = inst
                    && position.through_got(sym, defined.contains(sym.as_str()), local.contains(sym.as_str()))
                {
                    *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
                }
            }
        };
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "x86_64-linux");
        let callees = lower::Callees::of(module);
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::X86_64)
            .map(|f| {
                reuse.unwinding(f, || {
                    compile_function_unwind(f, &|name| defined.contains(name), &callees, &through_got, Os::Linux)
                })
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::X86_64, &functions, &unwind)?);
        // The functions of the `long double` of x87 the module calls.
        let mut functions = functions;
        functions.extend(ryvex_codegen::x87::functions(module, true));
        functions.extend(ryvex_codegen::x86_insts::functions(module));
        functions.extend(helpers::sysv_calls(module));
        functions.extend(helpers::atomics(module));
        // The addresses of the thread-local variables it reaches.
        functions.extend(helpers::tls_functions(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(helpers::stack_guard());
        }
        functions.extend(ryvex_codegen::speculation::thunks(&functions, true));
        Ok(Object::of(module, Arch::X86_64, ryvex_codegen::Os::Linux, functions, data))
    }

    fn compile_for(&self, module: &Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
            Os::Freebsd(_) => ryvex_codegen::freebsd::compile(self, module, os),
            Os::Windows => win64::compile(module),
            Os::Macos => darwin::compile(module),
        }
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut code = vec![
        0x31, 0xed, // xor ebp, ebp
        0x48, 0x8b, 0x3c, 0x24, // mov rdi, [rsp]
        0x48, 0x8d, 0x74, 0x24, 0x08, // lea rsi, [rsp + 8]
        0x48, 0x83, 0xe4, 0xf0, // and rsp, -16
        0xe8, 0, 0, 0, 0, // call main
    ];
    let call_at = code.len() as u32 - 4;
    if main_returns {
        code.extend_from_slice(&[0x89, 0xc7]); // mov edi, eax
    } else {
        code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    }
    code.extend_from_slice(&[0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05]); // mov eax, 231; syscall (exit_group)
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code,
        relocs: vec![ryvex_codegen::CodeReloc {
            offset: call_at,
            kind: ryvex_codegen::RelocKind::Call32,
            symbol: "main".into(),
            addend: -4,
        }],
        align: 16,
        thumb: false,
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = X64.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::CallSite;

    const GUARDED: &str = "fn @guarded(i64, i64, i64) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = param 2
  v3:i64 = call @first(v0)
  invoke b1, b2
b1:
  v4:i64 = add v3, v1
  v5:i64 = add v4, v2
  ret v5
b2:
  v6:ptr = landingpad cleanup, catch null
  v7:i64 = call @second(v1, v2)
  v8:i8 = icmp eq v7, v1
  br v8, b3, b4
b3:
  ret v2
b4:
  resume v6
}";

    /// What the unwinder is told of a function, checked against its code:
    /// each rule holds from the instruction after the one it describes, each
    /// call has its bytes, the call that may unwind has its landing block.
    #[test]
    fn the_rules_follow_the_code() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = ryvex_codegen::frame_pointer::with(true, || {
            compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux)
        })
        .unwrap();
        let code = &compiled.code;
        // push rbp; mov rbp, rsp.
        assert_eq!(code[..4], [0x55, 0x48, 0x89, 0xe5]);
        assert_eq!(u.cfi[..3], [(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(6, 16)), (4, Cfi::DefCfaRegister(6))]);
        // v1 and v2 live across the calls: in registers the callee keeps
        // (rbx, r12 to r15), each saved by `mov [rbp - 8 n], reg` (REX.W 89
        // /r disp8) just before its rule.
        let saved: Vec<(u32, u8, u32)> = u.cfi[3..]
            .iter()
            .map_while(|&(at, c)| match c {
                Cfi::Saved(r, below) => Some((at, r, below)),
                _ => None,
            })
            .collect();
        assert!(saved.len() >= 2, "{:?}", u.cfi);
        for (n, &(at, r, below)) in saved.iter().enumerate() {
            assert!([3, 12, 13, 14, 15].contains(&r), "{r}");
            assert_eq!(below, 24 + 8 * n as u32);
            let at = at as usize;
            assert_eq!((code[at - 3], code[at - 1]), (0x89, (-8 * (n as i32 + 1)) as u8), "{:x?}", &code[..at]);
        }
        // The two epilogues: after `leave`, the frame address is rsp + 8
        // and every register is back; the rules of before come back after
        // `ret`, unless the function ends there.
        let mut rest = &u.cfi[3 + saved.len()..];
        let mut epilogues = 0;
        while !rest.is_empty() {
            let at = rest.iter().find(|c| c.1 != Cfi::Remember).unwrap().0;
            assert_eq!((code[at as usize - 1], code[at as usize]), (0xc9, 0xc3), "leave; ret");
            let last = at as usize + 1 == code.len();
            let mut want = if last { vec![] } else { vec![(at, Cfi::Remember)] };
            want.push((at, Cfi::DefCfa(7, 8)));
            want.extend(saved.iter().map(|s| (at, Cfi::Restored(s.1))));
            want.push((at, Cfi::Restored(6)));
            if !last {
                want.push((at + 1, Cfi::Restore));
            }
            assert_eq!(rest[..want.len()], want);
            rest = &rest[want.len()..];
            epilogues += 1;
        }
        assert_eq!(epilogues, 2);
        // The calls, in the order of the code: @first, which unwinds to the
        // landing block, then @second and _Unwind_Resume, which unwind out.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((code[c.start as usize], c.end), (0xe8, c.start + 5));
        }
        let symbols: Vec<&str> = compiled.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(symbols, ["first", "second", "_Unwind_Resume"]);
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        let pad = &u.pads[0];
        assert!(pad.cleanup && pad.clauses == [ryvex_ir::Clause::Catch(None)]);
        // The landing block starts between the two calls it separates.
        assert!(pad.at >= u.calls[0].end && pad.at < u.calls[1].start, "{pad:?}");
        assert_eq!(u.calls[0], CallSite { start: u.calls[0].start, end: u.calls[0].start + 5, pad: Some(0) });
        assert_eq!(u.personality.as_deref(), Some("__gxx_personality_v0"));
        assert_eq!(u.types, [None]);
    }

    /// Without a frame pointer (the default but on macOS): the registers to
    /// keep pushed, each rule right after its push, then `sub rsp`; each
    /// epilogue `add rsp`, the pops in the other order and `ret`, the frame
    /// address and the registers given back instruction by instruction; the
    /// rules of the body come back after a `ret` that does not end the
    /// function. On macOS, rbp stays the frame pointer.
    #[test]
    fn the_rules_follow_the_code_without_a_frame_pointer() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        let (compiled, u) =
            compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap();
        let code = &compiled.code;
        // push reg: 50+r, or 41 50+r for r8 to r15.
        let pushed = |at: usize, base: u8| match code[at - 1] {
            op @ 0x50..=0x5f if op & 0xf8 == base => {
                Some(if at >= 2 && code[at - 2] == 0x41 { 8 } else { 0 } + (op & 7))
            }
            _ => None,
        };
        let mut rules = u.cfi.iter().peekable();
        let mut regs = vec![];
        while let Some(&&(at, Cfi::DefCfaOffset(cfa))) = rules.peek() {
            let Some(r) = pushed(at as usize, 0x50) else { break };
            rules.next();
            assert_eq!(cfa, 16 + 8 * regs.len() as u32);
            assert_eq!(rules.next(), Some(&(at, Cfi::Saved(dwarf(r), cfa))));
            regs.push(r);
        }
        assert!(regs.len() >= 2 && regs.iter().all(|r| [RBX, RBP, R12, R13, R14, R15].contains(r)), "{regs:?}");
        // sub rsp, imm8, unless the pushes are enough: rsp a multiple of 16
        // at the calls.
        let mut cfa = 8 + 8 * regs.len() as u32;
        let mut adjust = 0;
        if let Some(&&(at, Cfi::DefCfaOffset(after))) = rules.peek() {
            rules.next();
            adjust = code[at as usize - 1] as u32;
            assert_eq!(code[at as usize - 4..at as usize - 1], [0x48, 0x83, 0xec]);
            assert_eq!(after, cfa + adjust);
            cfa = after;
        }
        assert_eq!(cfa % 16, 0, "{:?}", u.cfi);
        // The epilogues: the last one, which ends the function, keeps no
        // rules for after it.
        let mut epilogues = 0;
        while let Some(&(at, mut rule)) = rules.next() {
            if rule == Cfi::Remember {
                rule = rules.next().unwrap().1;
            }
            let mut end = at;
            let mut first = Some((at, rule));
            if adjust > 0 {
                // add rsp, adjust
                assert_eq!(code[at as usize - 4..at as usize], [0x48, 0x83, 0xc4, adjust as u8]);
                assert_eq!(rule, Cfi::DefCfaOffset(cfa - adjust));
                first = None;
            }
            for (k, &r) in regs.iter().enumerate().rev() {
                let (at, rule) = first.take().unwrap_or_else(|| *rules.next().unwrap());
                assert_eq!(pushed(at as usize, 0x58), Some(r), "pop");
                assert_eq!(rule, Cfi::DefCfaOffset(8 + 8 * k as u32));
                assert_eq!(rules.next(), Some(&(at, Cfi::Restored(dwarf(r)))));
                end = at;
            }
            assert_eq!(code[end as usize], 0xc3, "ret");
            if end as usize + 1 < code.len() {
                assert_eq!(rules.next(), Some(&(end + 1, Cfi::Restore)));
            }
            epilogues += 1;
        }
        assert_eq!(epilogues, 2, "{:?}", u.cfi);
        // The frame of macOS: push rbp; mov rbp, rsp.
        let (mac, _) = compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Macos).unwrap();
        assert_eq!(mac.code[..4], [0x55, 0x48, 0x89, 0xe5]);
    }

    /// A function that calls nothing keeps up to 128 bytes below rsp, which
    /// System V leaves it: no `sub rsp`, no instruction before its body.
    #[test]
    fn a_leaf_keeps_its_slots_below_rsp() {
        let f = ryvex_ir::parse::function(
            "fn @leaf(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 64, 8
  store v0, v1
  v2:i64 = load v1
  ret v2
}",
        )
        .unwrap();
        let (compiled, u) =
            compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap();
        assert!(u.cfi.is_empty(), "{:?}", u.cfi);
        // mov [rsp + disp8], r with a negative displacement, without the
        // address of the slot in a register.
        let code = &compiled.code;
        let store = code.windows(5).position(|w| w[0] & 0xfb == 0x48 && w[1] == 0x89 && w[3] == 0x24).unwrap();
        assert!((code[store + 4] as i8) < 0, "{code:x?}");
        assert!(!code.contains(&0x8d), "{code:x?}");
        assert_eq!(code.last(), Some(&0xc3));
        // Without the red zone, `sub rsp, 72` first.
        let (compiled, u) = ryvex_codegen::red_zone::with(false, || {
            compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap()
        });
        assert_eq!(compiled.code[..4], [0x48, 0x83, 0xec, 0x48], "{:x?}", compiled.code);
        assert!(!u.cfi.is_empty());
    }

    /// The atomic operations are the instructions themselves: no call, no
    /// frame, and a sum nobody reads is an addition in memory.
    #[test]
    fn atomic_operations_are_in_place() {
        let code = |call: &str, ret: &str| {
            let text = format!(
                "fn @f(ptr, i64, i64) -> i64 {{\nb0:\n  v0:ptr = param 0\n  v1:i64 = param 1\n  v2:i64 = param 2\n  \
                 v3:i64 = iconst -1\n  {call}\n  ret {ret}\n}}"
            );
            let f = ryvex_ir::parse::function(&text).unwrap();
            let (c, u) =
                compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap();
            assert!(c.relocs.is_empty() && u.cfi.is_empty(), "{call}: {c:x?}");
            c.code
        };
        let has = |code: &[u8], bytes: &[u8]| {
            assert!(code.windows(bytes.len()).any(|w| w == bytes), "{bytes:x?} in {code:x?}");
        };
        // lock add dword [rdi], -1; xchg [rdi], rsi; mov [rdi], si; mfence.
        has(&code("v4:i64 = call @__ryvex_atomic_add_4(v0, v3)", "v1"), &[0xf0, 0x83, 0x07, 0xff]);
        has(&code("call @__ryvex_atomic_store_8(v0, v1)", "v2"), &[0x48, 0x87]);
        has(&code("call @__ryvex_atomic_put_2(v0, v1)", "v2"), &[0x66, 0x89, 0x37]);
        has(&code("call @__ryvex_atomic_fence()", "v1"), &[0x0f, 0xae, 0xf0]);
        // lock xadd [rdi], al: the bits above the byte are cleared after.
        let add = code("v4:i64 = call @__ryvex_atomic_add_1(v0, v1)", "v4");
        has(&add, &[0xf0, 0x0f, 0xc0]);
        has(&add, &[0x0f, 0xb6]);
        has(&code("v4:i64 = call @__ryvex_atomic_cas_4(v0, v1, v2)", "v4"), &[0xf0, 0x0f, 0xb1]);
        // Nothing for an order the processor keeps by itself.
        assert_eq!(code("call @__ryvex_atomic_order()", "v1"), [0x48, 0x89, 0xf0, 0xc3]);
    }

    /// In a frame wider than an offset of one byte reaches, the slots read
    /// and written the most are where it does, whatever their order.
    #[test]
    fn the_slots_used_the_most_are_near() {
        // Four arrays of 200 bytes, given to a call; between them, a number
        // stored and read many times.
        for hot in 1..=4 {
            let mut text = String::from("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n");
            for n in 1..=4 {
                text += &format!("  v{n}:ptr = slot {}, 8\n", if n == hot { 8 } else { 200 });
            }
            text += "  call @fill(v1, v2, v3, v4)\n";
            for n in 0..12 {
                text += &format!("  v{}:i64 = load v{hot}\n  store v0, v{hot}\n", 5 + n);
            }
            text += "  ret v16\n}";
            let f = ryvex_ir::parse::function(&text).unwrap();
            let (c, _) =
                compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap();
            // mov r, [rsp + n], of one byte (0x44) and never of four (0x84);
            // from rbx at most, the register with no REX.R.
            let of = |modrm: u8| {
                let moved = |w: &&[u8]| w[0] & 0xf8 == 0x48 && matches!(w[1], 0x89 | 0x8b);
                c.code.windows(4).filter(moved).filter(|w| w[2] & 0xc7 == modrm && w[3] == 0x24).count()
            };
            assert_eq!((of(0x84), of(0x44) + of(0x04) >= 24), (0, true), "{hot}: {:x?}", c.code);
        }
    }

    /// A sum whose overflow a branch asks for: `add` and a jump on its flag,
    /// not a `lea`, which has none.
    #[test]
    fn the_overflow_of_a_sum_is_a_flag() {
        for (op, second, bytes) in
            [("add", "xor v1, v2", [0x48, 0x01, 0xf0]), ("sub", "xor v0, v1", [0x48, 0x29, 0xf0])]
        {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = {op} v0, v1
  v3:i64 = xor v0, v2
  v4:i64 = {second}
  v5:i64 = and v3, v4
  v6:i64 = iconst 0
  v7:i8 = icmp slt v5, v6
  br v7, b1, b2
b1:
  trap
b2:
  ret v2
}}"
            ))
            .unwrap();
            let (compiled, _) =
                compile_function_unwind(&f, &|_| false, &lower::Callees::default(), &|_| {}, Os::Linux).unwrap();
            let code = &compiled.code;
            // mov rax, rdi; add rax, rsi; jo or jno.
            assert_eq!(code[..3], [0x48, 0x89, 0xf8], "{code:x?}");
            assert_eq!(code[3..6], bytes, "{code:x?}");
            assert!(matches!(code[6..], [0x70 | 0x71, ..] | [0x0f, 0x80 | 0x81, ..]), "{code:x?}");
        }
    }

    /// The head of a loop, which its last block jumps back to, starts at a
    /// multiple of 16 bytes after NOPs, unless the layout is plain (-O0).
    #[test]
    fn heads_of_loops_are_aligned() {
        use ryvex_codegen::layout::{self, Layout};
        let f = ryvex_ir::parse::function(
            "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v5:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v1], [b2: v4]
  v3:i8 = icmp slt v2, v0
  br v3, b2, b3
b2:
  v4:i64 = add v2, v5
  jump b1
b3:
  ret v2
}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let compile = |l: Layout| layout::with(l, || compile_function(&f).unwrap().code);
        let loops = Layout { loops: true, aarch64_loops: false, branches: false, cold: false };
        let (plain, aligned) = (compile(Layout::PLAIN), compile(loops));
        assert!(aligned.len() > plain.len() && aligned.len() < plain.len() + 16);
        // The jump back, the last instruction: `jmp rel8` to a place before
        // it, a multiple of 16, after the NOPs.
        let back = |code: &[u8]| {
            let at = code.len() - 2;
            assert_eq!(code[at], 0xeb, "{code:x?}");
            Some((at as i64 + 2 + code[at + 1] as i8 as i64) as usize)
        };
        let head = back(&aligned).expect("a jump back");
        assert_eq!(head % 16, 0, "{aligned:x?}");
        let pad = aligned.len() - plain.len();
        assert!(matches!(aligned[head - pad..head], [0x90] | [0x66, ..] | [0x0f, 0x1f, ..]), "{aligned:x?}");
        assert_eq!(back(&plain), Some(head - pad));
    }

    /// A check in a loop that calls a function and traps when it fails:
    /// from -O1 on, its block is after the rest of the function, the loop
    /// is its blocks alone, the branch to the check turned around; at -O0
    /// the blocks stay in their order. The map of the code follows them.
    #[test]
    fn cold_blocks_after_the_others() {
        use ryvex_codegen::layout::{self, Layout};
        use ryvex_codegen::srcmap::{self, Origin};
        let f = ryvex_ir::parse::function(
            "fn @count(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 100
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b3: v6]
  v5:i8 = icmp slt v4, v0
  br v5, b2, b4
b2:
  v7:i8 = icmp sle v4, v3
  br v7, b3, b5
b5:
  call @fail(v4)
  trap
b3:
  v6:i64 = add v4, v2
  jump b1
b4:
  ret v4
}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let compile = |l: Layout| {
            let (code, maps) = srcmap::collect(|| layout::with(l, || compile_function(&f).unwrap()));
            (code, maps.into_iter().next().unwrap())
        };
        let ((plain, plain_map), (hot, map)) = (compile(Layout::PLAIN), compile(Layout::OPTIMIZED));
        let call = |c: &CompiledFunction| c.relocs.iter().find(|r| r.symbol == "fail").unwrap().offset as usize;
        let block = |m: &srcmap::FunctionMap, b: u32| {
            m.places.iter().find(|p| p.1 == Origin::Block(ryvex_ir::Block(b))).unwrap().0 as usize
        };
        // -O0: the check (b5) inside the loop, before its last block (b3),
        // as the reverse postorder has it.
        assert!(block(&plain_map, 5) < block(&plain_map, 3), "{:x?}", plain.code);
        assert!(call(&plain) < block(&plain_map, 3));
        // -O1 on: after every other block, the call and `ud2` the end of the
        // function; the loop goes on into b3 when the check passes.
        assert!((1..=4).all(|b| block(&map, 5) > block(&map, b)), "{:x?}", hot.code);
        assert_eq!(hot.code[call(&hot) + 4..], [0x0f, 0x0b], "{:x?}", hot.code);
        assert!(hot.code.len() < plain.code.len() + 16);
        // The map: the places in the order of the code, every range in it.
        assert!(map.places.windows(2).all(|w| w[0].0 <= w[1].0));
        for r in &map.values {
            assert!(r.from < r.to && r.to as usize <= hot.code.len(), "{r:?}");
        }
        // The counter, v4, lives in the loop and in the check: a range of
        // its covers the check, at the end.
        let v4: Vec<_> = map.values.iter().filter(|r| r.value == ryvex_ir::Value(4)).collect();
        assert!(v4.iter().any(|r| (r.from as usize..r.to as usize).contains(&block(&map, 5))), "{v4:?}");
    }

    /// A loop of one block, as the optimizer rotates them: its phi takes
    /// the register of the value of the next turn, the edge split for the
    /// copy comes to nothing and is passed over, and the loop ends with one
    /// conditional jump back to its head; at -O0, through a `jmp`.
    #[test]
    fn a_rotated_loop_jumps_back_once() {
        use ryvex_codegen::layout::{self, Layout};
        let f = ryvex_ir::parse::function(
            "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i8 = icmp slt v1, v0
  br v6, b1, b2
b1:
  v2:i64 = phi [b0: v1], [b1: v4]
  v4:i64 = add v2, v5
  v3:i8 = icmp slt v4, v0
  br v3, b1, b2
b2:
  v7:i64 = phi [b0: v1], [b1: v4]
  ret v7
}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let compile = |l: Layout| layout::with(l, || compile_function(&f).unwrap().code);
        let (plain, hot) = (compile(Layout::PLAIN), compile(Layout::OPTIMIZED));
        assert!(plain.contains(&0xeb), "{plain:x?}");
        // jl rel8 back to the head, at a multiple of 16; no jmp anywhere.
        let at = hot.windows(2).position(|w| w[0] == 0x7c && (w[1] as i8) < 0).expect("jl back");
        let head = (at as i64 + 2 + hot[at + 1] as i8 as i64) as usize;
        assert_eq!(head % 16, 0, "{hot:x?}");
        assert!(at - head < 12, "add, cmp: {hot:x?}");
        assert!(!hot[head..].contains(&0xeb), "{hot:x?}");
    }

    /// Wherever the code before puts a loop, its turn is the same bytes
    /// in the optimized layout: the NOPs that align its head are before
    /// it, none in it. With the jumps kept off the boundaries of 32 bytes
    /// (asked for), the function is aligned to 32 and some places of the
    /// loop put a NOP before its jump back, run on every turn.
    #[test]
    fn no_padding_in_a_loop() {
        use ryvex_codegen::layout::{self, Layout};
        let turn = |l: Layout, before: usize| {
            let xors: String = (0..before).map(|k| format!("  v{}:i64 = xor v{}, v0\n", 10 + k, 9 + k)).collect();
            let last = 9 + before;
            let f = ryvex_ir::parse::function(&format!(
                "fn @sum(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v9:i64 = iconst 0
  v5:i64 = iconst 1
{xors}  v6:i8 = icmp slt v{last}, v0
  br v6, b1, b2
b1:
  v2:i64 = phi [b0: v{last}], [b1: v4]
  v1:i64 = add v2, v5
  v8:i64 = add v1, v0
  v4:i64 = add v8, v5
  v3:i8 = icmp slt v4, v0
  br v3, b1, b2
b2:
  v7:i64 = phi [b0: v{last}], [b1: v4]
  ret v7
}}"
            ))
            .unwrap();
            ryvex_ir::verify::function(&f).unwrap();
            let c = layout::with(l, || compile_function(&f).unwrap());
            let code = &c.code;
            let at = code.windows(2).position(|w| w[0] == 0x7c && (w[1] as i8) < 0).expect("jl back");
            let head = (at as i64 + 2 + code[at + 1] as i8 as i64) as usize;
            assert_eq!(head % 16, 0, "{code:x?}");
            (code[head..at + 2].to_vec(), at, c.align)
        };
        let (first, _, align) = turn(Layout::OPTIMIZED, 0);
        assert_eq!(align, 16);
        for before in 1..24 {
            assert_eq!(turn(Layout::OPTIMIZED, before).0, first, "{before}");
        }
        let branches = Layout { branches: true, ..Layout::OPTIMIZED };
        let mut padded = 0;
        for before in 0..24 {
            let (bytes, at, align) = turn(branches, before);
            assert_eq!(align, 32);
            assert!(!layout::crosses(at, 2, 32), "{before}");
            padded += (bytes.len() > first.len()) as usize;
        }
        assert!(padded > 0);
    }

    /// Every function of an object for Linux has its entry in `.eh_frame`;
    /// only those with landing blocks have a table of them.
    /// The products of `i32` lanes, the lanes read and an `i64`
    /// comparison: with SSE2 alone by default (`pmuludq`, `pshufd`, the
    /// comparison lane by lane), with `pmulld`, `pextrd` and `pcmpgtq` for a
    /// processor of x86-64-v2, in the encodings of VEX for x86-64-v3; the
    /// code of the baseline has no instruction of the maps `0F 38` and `0F
    /// 3A`.
    #[test]
    fn the_extensions_of_the_processor() {
        use ryvex_codegen::cpu::{self, Features};
        let f = ryvex_ir::parse::function(
            "fn @f(i32x4, i32x4, i64x2, i64x2) -> i64 {
b0:
  v0:i32x4 = param 0
  v1:i32x4 = param 1
  v2:i64x2 = param 2
  v3:i64x2 = param 3
  v4:i32x4 = vmul v0, v1
  v5:i32 = vextract v4, 3
  v6:i64x2 = vicmp sgt v2, v3
  v7:i64 = vextract v6, 1
  v8:i64 = zext v5
  v9:i64 = add v7, v8
  ret v9
}",
        )
        .unwrap();
        let has = |code: &[u8], bytes: &[u8]| code.windows(bytes.len()).any(|w| w == bytes);
        let base = compile_function(&f).unwrap().code;
        assert!(has(&base, &[0x66, 0x0f, 0xf4]), "pmuludq");
        assert!(!has(&base, &[0x0f, 0x38]) && !has(&base, &[0x0f, 0x3a]));
        let v2 = cpu::with(Features::X86_64_V2, || compile_function(&f).unwrap().code);
        assert!(has(&v2, &[0x0f, 0x38, 0x40]), "pmulld");
        assert!(has(&v2, &[0x0f, 0x3a, 0x16]), "pextrd");
        assert!(has(&v2, &[0x0f, 0x38, 0x37]), "pcmpgtq");
        assert!(v2.len() < base.len());
        let v3 = cpu::with(Features::X86_64_V3, || compile_function(&f).unwrap().code);
        // vpmulld, vpcmpgtq: C4, then map 0F 38.
        assert!(v3.windows(4).any(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == 0x40), "vpmulld");
        assert!(v3.windows(4).any(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == 0x37), "vpcmpgtq");
        assert!(v3.len() <= v2.len());
    }

    /// The masks and the shifts of a processor with BMI are one instruction
    /// each, with no copy: `andn`, `shrx`, `blsr`.
    #[test]
    fn bits_with_bmi() {
        use ryvex_codegen::cpu::{self, Features};
        let f = ryvex_ir::parse::function(
            "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = not v1
  v3:i64 = and v0, v2
  v4:i64 = lshr v3, v1
  v5:i64 = iconst -1
  v6:i64 = add v4, v5
  v7:i64 = and v6, v4
  ret v7
}",
        )
        .unwrap();
        let code = cpu::with(Features::X86_64_V3, || compile_function(&f).unwrap().code);
        let vex: Vec<u8> = code.windows(4).filter(|w| w[0] == 0xc4 && w[1] & 0x1f == 2).map(|w| w[3]).collect();
        assert_eq!(vex, [0xf2, 0xf7, 0xf3], "{code:02x?}");
        assert!(!compile_function(&f).unwrap().code.contains(&0xc4));
        // `andn` alone is of BMI, not of BMI2.
        let bmi = cpu::with(Features::BASELINE.with(Features::BMI), || compile_function(&f).unwrap().code);
        assert!(bmi.windows(2).any(|w| w == [0xd3, 0xe8]) || bmi.windows(2).any(|w| w[0] == 0xd3), "{bmi:02x?}");
    }

    /// With AVX, the floats are computed in the encoding of VEX, of three
    /// operands: no copy before a subtraction, a square root or a
    /// conversion; without it, the code of SSE is as it was.
    #[test]
    fn floats_in_the_encoding_of_vex() {
        use ryvex_codegen::cpu::{self, Features};
        let f = ryvex_ir::parse::function(
            "fn @f(f64, f64, f32, i64) -> f32 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f32 = param 2
  v3:i64 = param 3
  v4:f64 = fsub v0, v1
  v5:f64 = fmul v4, v0
  v6:f64 = fsqrt v5
  v7:f64 = sitofp v3
  v8:f64 = fdiv v7, v6
  v9:f32 = fptrunc v8
  v10:f32 = fadd v9, v2
  v11:f64 = fpext v10
  v12:f64 = fsub v11, v1
  v13:f32 = fptrunc v12
  ret v13
}",
        )
        .unwrap();
        let has = |code: &[u8], bytes: &[u8]| code.windows(bytes.len()).any(|w| w == bytes);
        let base = compile_function(&f).unwrap().code;
        // subsd xmm0, xmm1; movaps
        assert!(has(&base, &[0xf2, 0x0f, 0x5c]) && has(&base, &[0x0f, 0x28]));
        let avx = cpu::with(Features::X86_64_V3, || compile_function(&f).unwrap().code);
        // vsubsd xmm?, xmm0, xmm1: C5, R and vvvv of xmm0, pp of F2.
        assert!(avx.windows(4).any(|w| w[0] == 0xc5 && w[1] & 0x7f == 0x7b && w[2] == 0x5c), "vsubsd from xmm0");
        assert!(avx.windows(3).any(|w| w[0] == 0xc5 && w[1] & 3 == 3 && w[2] == 0x51), "vsqrtsd");
        // No instruction of SSE: none of their mandatory prefixes before 0F,
        // no copy between XMM registers.
        assert!(!avx.windows(2).any(|w| matches!(w[0], 0x66 | 0xf2 | 0xf3) && w[1] == 0x0f), "{avx:02x?}");
        assert!(!avx.windows(2).any(|w| w == [0x0f, 0x28] || w == [0x0f, 0x29]));
        assert!(avx.len() < base.len());
    }

    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = X64.compile(&m).unwrap();
        let names: Vec<(&str, Option<&str>)> =
            obj.data.iter().map(|d| (d.name.as_str(), d.section.as_deref())).collect();
        assert_eq!(
            names,
            [
                ("__ryvex_eh_frame", Some(".eh_frame")),
                ("GCC_except_table1", Some(".gcc_except_table")),
                ("DW.ref.__gxx_personality_v0", None)
            ]
        );
        let frames = &obj.data[0];
        let targets: Vec<&str> = frames.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(targets, ["plain", "DW.ref.__gxx_personality_v0", "guarded", "GCC_except_table1"]);
        // macOS has its own tables; Windows has handlers of its own.
        let obj = darwin::compile(&m).unwrap();
        let names: Vec<(&str, Option<&str>)> =
            obj.data.iter().map(|d| (d.name.as_str(), d.section.as_deref())).collect();
        assert_eq!(
            names,
            [
                ("GCC_except_table1", Some("__TEXT,__gcc_except_tab")),
                ("__ryvex_compact_unwind", Some("__LD,__compact_unwind"))
            ]
        );
        let targets: Vec<&str> = obj.data[1].relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(targets, ["plain", "guarded", "__gxx_personality_v0", "GCC_except_table1"]);
        let f = &m.functions[1];
        let e = win64::compile_function(f, &|_| false).unwrap_err().0;
        assert!(e.contains("@guarded: the personality @__gxx_personality_v0 is not a handler"), "{e}");
    }

    /// A call that gives a function of the module with a vector of 16
    /// bytes its parameters puts the two halves in one register of SSE
    /// (`movlhps`), directly or through the address of the function (with
    /// words of the stack after them); without the module, each half in a
    /// register of its own.
    #[test]
    fn calls_put_the_halves_of_a_vector_in_one_register() {
        let m = ryvex_ir::parse::module(
            "fn @f(i64, quad f64, f64, f64) -> i64 {
b0:
  v0:i64 = param 0
  ret v0
}
fn @g(f64, f64, f64) -> i64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:i64 = iconst 1
  v4:i64 = call @f(v3, v0, v1, v2)
  v5:ptr = addr @f
  v6:i64 = call_ind v5(v3, v0, v1, v2, v3)
  v7:i64 = add v4, v6
  ret v7
}
",
        )
        .unwrap();
        let defined = defined_symbols(&m);
        let movlhps = |code: &[u8]| code.windows(2).filter(|w| w == &[0x0f, 0x16]).count();
        let callees = lower::Callees::of(&m);
        let g = compile_function_among(&m.functions[1], &|n| defined.contains(n), &callees).unwrap();
        assert_eq!(movlhps(&g.code), 2);
        let g = compile_function_in(&m.functions[1], &|n| defined.contains(n)).unwrap();
        assert_eq!(movlhps(&g.code), 0);
    }
}
