//! The AArch64 backend of RYVEX: the AAPCS64 calling convention, machine code
//! written word by word, ELF objects and executables without any other tool;
//! and the convention of macOS on Apple Silicon (see [`darwin`]). On Linux a
//! value of 128 bits (the `long double` of C), whose two halves the IR
//! marks (`Function::quads`, `Function::quad_ret`), is received and returned
//! whole in a vector register, and called through [`helpers::aapcs64_call`].

pub mod darwin;
pub mod helpers;
pub mod inst;
pub mod lower;
pub mod pairs;
pub mod results;
pub mod windows;

use inst::*;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, Os, RelocKind, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct A64;

/// The accesses of a build that wants each aligned on its size.
const UNALIGNED: ryvex_codegen::unaligned::Target = ryvex_codegen::unaligned::Target {
    order: ryvex_ir::ByteOrder::Little,
    ptr: 8,
    int_most: 8,
    float_most: 16,
    hints: true,
};

/// What the allocator may use: values that live across calls go to x19 to
/// x28 and d8 to d15. x16 and x17, v30 and v31 are kept for values in memory;
/// x15 for the assembler; x18 is the platform's.
///
/// `own_slots`: each value in memory has a slot of its own (a function that
/// calls `setjmp`, whose second return finds them as they are then).
pub(crate) struct Regs {
    pub own_slots: bool,
    /// The function calls nothing: it saves x30 only if a value takes it.
    pub leaf: bool,
}

/// x30 before the registers to save: the frame of a function that calls has
/// it already.
const INT_REGS: [u8; 26] =
    [9, 10, 11, 12, 13, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 30, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28];
/// Those of a function that calls nothing: x30, which costs it a frame,
/// comes last.
const LEAF_REGS: [u8; 26] =
    [9, 10, 11, 12, 13, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30];
/// Vectors: not v8 to v15, of which a call keeps only the low 64 bits.
const VECTOR_REGS: [u8; 22] = [32, 33, 34, 35, 36, 37, 38, 39, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61];
const FLOAT_REGS: [u8; 30] = [
    32, 33, 34, 35, 36, 37, 38, 39, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 40, 41, 42, 43, 44, 45, 46,
    47,
];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.leaf => &LEAF_REGS,
            Class::Int => &INT_REGS,
            Class::Float => &FLOAT_REGS,
            Class::Vector | Class::Wide => &VECTOR_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [IP0, IP1],
            Class::Float | Class::Vector | Class::Wide => [V0 + 30, V0 + 31],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Vector {
            return Inst::StoreFrameV { src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Vector {
            return Inst::LoadFrameV { dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn share_web_slots(&self) -> bool {
        !self.own_slots
    }

    /// x19 to x28 and v8 to v15, and x30 in a leaf; the others that have a
    /// frame saved it already.
    fn kept(&self) -> u128 {
        0x3ff << 19 | 0xff << (V0 + 8) | (self.leaf as u128) << LR
    }

    fn slot_move(&self, inst: &Inst) -> Option<regalloc::SlotMove> {
        let scalar = |float: bool| if float { Class::Float } else { Class::Int };
        let (spill, reg, at, class) = match *inst {
            Inst::StoreFrame { float, src, at } => (true, src, at, scalar(float)),
            Inst::LoadFrame { float, dst, at } => (false, dst, at, scalar(float)),
            Inst::StoreFrameV { src, at } => (true, src, at, Class::Vector),
            Inst::LoadFrameV { dst, at } => (false, dst, at, Class::Vector),
            _ => return None,
        };
        let FrameRef::Spill(slot) = at else { return None };
        Some(regalloc::SlotMove { spill, reg: reg.num(), class, slot })
    }
}

/// Compiles one function, for Linux.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_for(f, lower::Conv::Aapcs64)
}

/// Compiles one function with the calling convention of a system: its code
/// alone, without the unwinding tables of its module.
pub fn compile_function_for(f: &Function, conv: lower::Conv) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, conv, &|_| false)?.0)
}

/// As [`compile_function_for`]; also gives what the unwinder needs to know
/// of the function: the rules that find the frame of its caller at each
/// instruction of the prologue and of the epilogues, its calls and its
/// landing blocks.
///
/// The frame address (CFA) is sp on entry, then sp and the bytes the
/// prologue takes, then a constant above x29 until the epilogue: the body
/// may move sp as it likes. A function that calls nothing leaves x29 and
/// x30 as they are, but where a frame pointer is asked
/// ([`ryvex_codegen::frame_pointer`]). On macOS x29 and x30 are at CFA - 16
/// and CFA - 8 and the registers saved right below, as a compact encoding
/// of the `FRAME` mode describes them (see [`darwin::saved_registers`]).
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile_function_unwind(
    f: &Function,
    conv: lower::Conv,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    ryvex_codegen::results::refuse_convs(f, "AArch64", &[])?;
    if f.entry.fentry || matches!(conv, lower::Conv::Darwin { .. }) {
        ryvex_codegen::results::refuse_entry(f, "this target")?;
    }
    let f = &*ryvex_codegen::cpu::refuse_floats(f)?;
    let aligned = ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::ALIGNED);
    let f = &*if aligned { ryvex_codegen::unaligned::expand(f, UNALIGNED) } else { std::borrow::Cow::Borrowed(f) };
    let f = &*ryvex_codegen::asm::barriers(f, "AArch64", true)?;
    let f = &*ryvex_codegen::atomics::inline(f, Arch::Aarch64);
    ryvex_codegen::results::refuse(f, "AArch64", |types, _| lower::result_regs(types).is_some())?;
    ryvex_codegen::prepare::refuse_stack_args(f, "AArch64 (Linux and macOS)", 0)?;
    let f = &*ryvex_codegen::prepare::split_wide(f, "AArch64")?;
    let f = &*ryvex_codegen::prepare::expand_vectors(f, &lower::native);
    let prepared = Prepared::for_arch(f, Arch::Aarch64);
    lower::check_asm(&prepared.func, !matches!(conv, lower::Conv::Darwin { .. }))?;
    let mut lowered = lower::lower(&prepared, conv);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::AddrSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::AddrGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let has = |blocks: &[regalloc::VBlock<Inst>], p: fn(&Inst) -> bool| blocks.iter().flat_map(|b| &b.insts).any(p);
    // What makes x30 other than the return address, needs x29, or may.
    let leaf = !f.uses_dynamic_stack()
        && !ryvex_codegen::frame_pointer::current()
        && !has(&lowered.code.blocks, |i| {
            matches!(
                i,
                Inst::CallSym { .. }
                    | Inst::CallReg { .. }
                    | Inst::AddrArgs { .. }
                    | Inst::SetJmp
                    | Inst::LongJmp
                    | Inst::Landing
                    | Inst::UnwindTo { .. }
                    | Inst::StackAlloc { .. }
                    | Inst::ReadSp { .. }
                    | Inst::WriteSp { .. }
            ) || matches!(i, Inst::Asm(a) if !a.calm)
        });
    let alloc = regalloc::allocate(&Regs { own_slots: f.calls_returns_twice(), leaf }, &mut lowered.code);
    results::compared(&mut lowered.code.blocks);
    ryvex_codegen::flags::repeated_comparisons(&mut lowered.code.blocks);
    pairs::merge(&mut lowered.code.blocks);
    // x0 to x17: x18 is the register of the platform on some systems, x30
    // what `ret` reads.
    let call_used: Vec<u8> = (0..18).collect();
    let returns = |i: &Inst| matches!(i, Inst::Ret { .. });
    let zero = |dst| Inst::MovImm { dst, imm: 0 };
    ryvex_codegen::zero_regs::before_returns(&mut lowered.code.blocks, &call_used, &INT_ARGS, returns, zero);
    // The frame, from sp up: outgoing arguments, x29 and x30, saved
    // registers, spills, slots; or outgoing arguments, spills, slots, saved
    // registers, x29 and x30 (see [`Layout`]).
    let mut saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    let darwin = matches!(conv, lower::Conv::Darwin { .. });
    if darwin {
        saved = darwin::saved_registers(&saved);
    }
    // A function that moves sp keeps its outgoing arguments at sp, the
    // memory of its `alloca`s above them, and its frame from x29.
    let fp_based = f.uses_dynamic_stack();
    let leaf = leaf && alloc.written & 1 << LR == 0;
    // x29 and x30 right above the outgoing arguments: not where the address
    // of the arguments is read, from which the front-ends find the two
    // (`__builtin_return_address`) at the top of the frame, unless it is
    // only compared, with the end of the stack; nor in a
    // function with a canary that takes memory from the stack: that memory
    // is below them, and the canary is above.
    let guarded = ryvex_codegen::stack_protector::guard_slot(&prepared.func).is_some();
    let bottom = !darwin
        && !(fp_based && guarded)
        && (!has(&lowered.code.blocks, |i| matches!(i, Inst::AddrArgs { .. }))
            || ryvex_ir::analysis::only_an_address(&prepared.func));
    let outgoing = if fp_based || bottom { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    // sp is aligned to 16 (and x29, `size` bytes above it): a slot aligned
    // beyond has its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the last, nearest
    // to them.
    overalign::check_frame("AArch64", &f.name, &lowered.slots, alloc.spill_slots, lowered.outgoing, u32::MAX.into())?;
    let slot_places: Vec<_> = lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
    let values = ryvex_codegen::stack_protector::slot_values(&lowered.slot_values);
    let slot_order = ryvex_codegen::stack_protector::slot_order(&prepared.func, &values, true);
    let above = |spill_base: u32| {
        let mut off = spill_base + 8 * alloc.spill_slots;
        let mut slot_offsets = vec![0; slot_places.len()];
        for &i in &slot_order {
            let place = &slot_places[i];
            off = off.next_multiple_of(place.align);
            slot_offsets[i] = off;
            off += place.bytes;
        }
        (slot_offsets, off)
    };
    // The registers saved are at the bottom, where `stp` and `ldp` reach
    // them, when one instruction moves sp by the whole frame and one more
    // reaches x29 and x30: otherwise these are pushed first, and the
    // registers saved are at the top.
    let saved_bytes = 8 * saved.len() as u32;
    let low = [(leaf, Layout::Leaf, 0), (bottom, Layout::Bottom(0), 16)].into_iter().find(|l| l.0).and_then(|l| {
        let save_base = outgoing + l.2;
        let (slot_offsets, end) = above(save_base + saved_bytes);
        let total = end.next_multiple_of(16);
        // A leaf of macOS that has a frame has the one of every function.
        let fits = total < 4096 && outgoing <= 504 && !(darwin && total > 0);
        let layout = if l.1 == Layout::Leaf { l.1 } else { Layout::Bottom(total) };
        fits.then_some((layout, save_base, save_base + saved_bytes, slot_offsets, total))
    });
    let (layout, save_base, spill_base, slot_offsets, size) = low.unwrap_or_else(|| {
        let (slot_offsets, end) = above(outgoing);
        let save_base = end.next_multiple_of(8);
        let size = (save_base + saved_bytes).next_multiple_of(16);
        // On macOS the saved registers end at x29, whatever the padding.
        let save_base = if darwin { size - saved_bytes } else { save_base };
        (Layout::Top, save_base, outgoing, slot_offsets, size)
    });
    let args_at = if let Layout::Bottom(total) = layout { total - outgoing } else { 16 };
    let frame = Frame {
        slot_offsets,
        slot_places,
        spill_base,
        saved,
        save_base,
        size,
        args_at,
        epilogue: None,
        fp_based,
        outgoing,
        layout,
    };

    let placement = Placement::of(&mut lowered.code.blocks);
    let (mut asm, mut map) = assemble(&lowered.code.blocks, &placement, &frame, None, |asm| {
        asm.unwind = Unwind::of(&prepared.func);
        asm.prologue(&frame, prepared.func.entry.after);
    })
    .map_err(|far| far.error(&f.name))?;
    // The values are in their registers, or in their spill slots above sp.
    map.values(&lowered.values, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => {
            let (base, off) = frame.place(FrameRef::Spill(k));
            Some(Loc::Mem(dwarf(base) as u16, i32::try_from(off).ok()?))
        }
    });
    // The slots of the IR, at their place above sp (or x29), rounded for
    // those aligned beyond the frame.
    map.slots(lowered.slot_values.iter().filter_map(|&(k, v)| {
        let (base, off) = frame.place(FrameRef::Slot(k));
        Some(Slot::new(v, dwarf(base) as u16, i32::try_from(off).ok()?, &frame.slot_places[k as usize]))
    }));
    map.frame(Arch::Aarch64, &asm.unwind.cfi);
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
    let compiled = CompiledFunction {
        name: f.name.clone(),
        linkage: f.linkage,
        code: asm.code,
        relocs: asm.relocs,
        align: 16,
        thumb: false,
    };
    Ok((compiled, unwind))
}

/// The layout of the code of a function, as this thread compiles it (see
/// [`ryvex_codegen::layout`]): the cold blocks after the others, and the
/// heads of the other loops at a multiple of 16 bytes when `RYVEX_ALIGN`
/// asks for it.
pub(crate) struct Placement {
    /// The blocks in the order of the code: the cold ones last, or as
    /// they come.
    pub order: Vec<usize>,
    /// The heads of loops, to be aligned to 16 bytes (not the cold ones).
    pub heads: Vec<bool>,
    /// The blocks that only jump, which nothing reaches any more: they
    /// write no code.
    pub skipped: Vec<bool>,
}

impl Placement {
    /// The layout of `blocks`, whose branches to blocks that only jump it
    /// sends where those go (see [`ryvex_codegen::layout::skip_jumps`]),
    /// and whose last conditional branches it turns around where the block
    /// after one in the new order is the one it goes to: `b.cond a; b c`
    /// with `a` next becomes `b.!cond c; b a` (`cbz` and `cbnz` likewise),
    /// and the `b` to the next block writes nothing. The hot path falls
    /// through: a branch to a cold block is a forward one, not taken.
    pub(crate) fn of(blocks: &mut [regalloc::VBlock<Inst>]) -> Placement {
        use regalloc::MachInst;
        use ryvex_codegen::layout;
        let current = layout::current();
        let n = blocks.len();
        // The blocks that only jump, passed over: nothing reaches them.
        let mut skipped = vec![false; n];
        if current.cold {
            let to = layout::skip_jumps(n, |b| match &blocks[b].insts[..] {
                [moves @ .., Inst::B { target }] if moves.iter().all(|m| m.as_move().is_some_and(|(d, s)| d == s)) => {
                    Some(*target)
                }
                _ => None,
            });
            for (b, block) in blocks.iter_mut().enumerate() {
                skipped[b] = to[b] != b;
                for inst in &mut block.insts {
                    match inst {
                        Inst::B { target } | Inst::BCond { target, .. } | Inst::Cb { target, .. } => {
                            *target = to[*target]
                        }
                        Inst::TableBr { targets, .. } => *targets = targets.iter().map(|&t| to[t]).collect(),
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
        if current.cold {
            copy_heads(blocks, &mut skipped);
        }
        let mut cold = if current.cold {
            let label = |b: usize| match &blocks[b].insts[..] {
                [.., Inst::Asm(a), Inst::B { target }] if a.labels.len() == 1 && a.labels[0] != *target => {
                    Some(a.labels[0])
                }
                _ => None,
            };
            let seldom = layout::seldom(n, |b| blocks[b].succs.clone(), label);
            layout::cold_blocks(
                n,
                |b| blocks[b].succs.clone(),
                |b| matches!(blocks[b].insts.last(), Some(Inst::Brk | Inst::End | Inst::FastFail { .. })),
                |b| seldom[b] || blocks[b].insts.iter().any(|i| i.fails() || matches!(i, Inst::Landing)),
            )
        } else {
            vec![false; n]
        };
        for (cold, &skipped) in cold.iter_mut().zip(&skipped) {
            *cold |= skipped;
        }
        let order = layout::hot_first(&cold);
        let mut heads =
            if current.aarch64_loops { layout::loop_heads(n, |b| blocks[b].succs.clone()) } else { vec![false; n] };
        for (head, cold) in heads.iter_mut().zip(&cold) {
            *head &= !cold;
        }
        for (k, &b) in order.iter().enumerate() {
            let next = order.get(k + 1).copied();
            match &mut blocks[b].insts[..] {
                [.., Inst::BCond { cond, target }, Inst::B { target: other }]
                    if next == Some(*target) && next != Some(*other) =>
                {
                    *cond = cond.invert();
                    std::mem::swap(target, other);
                }
                [.., Inst::Cb { nonzero, target, .. }, Inst::B { target: other }]
                    if next == Some(*target) && next != Some(*other) =>
                {
                    *nonzero = !*nonzero;
                    std::mem::swap(target, other);
                }
                _ => {}
            }
        }
        Placement { order, heads, skipped }
    }
}

/// The heads of loops that end in a table of branches, written again at the
/// end of each block that jumps to them ([`ryvex_codegen::switches`]). A
/// head that nothing reaches any more is `skipped`.
fn copy_heads(blocks: &mut [regalloc::VBlock<Inst>], skipped: &mut [bool]) {
    let table = |b: usize| matches!(blocks[b].insts.last(), Some(Inst::TableBr { .. }));
    if !(0..blocks.len()).any(table) {
        return;
    }
    let heads = ryvex_codegen::layout::loop_heads(blocks.len(), |b| blocks[b].succs.clone());
    let once = |i: &Inst| {
        matches!(
            i,
            Inst::CallSym { .. }
                | Inst::CallReg { .. }
                | Inst::Svc { .. }
                | Inst::Asm(_)
                | Inst::SetJmp
                | Inst::UnwindTo { .. }
        )
    };
    let copies = ryvex_codegen::switches::copied_heads(
        &heads,
        |b| table(b) && !blocks[b].insts.iter().any(once),
        |b| blocks[b].insts.len(),
        |b| match blocks[b].insts.last() {
            Some(Inst::B { target }) if !skipped[b] => Some(*target),
            _ => None,
        },
    );
    ryvex_codegen::switches::copy_heads(
        blocks,
        &copies,
        skipped,
        |i, b| matches!(i, Inst::BCond { target, .. } | Inst::Cb { target, .. } | Inst::B { target } if *target == b),
    );
}

/// Writes the code of a function: what `prologue` writes, then its blocks
/// in the order of `placement`, the last one followed by the block `end`
/// if there is one (the epilogue of Windows, which its caller writes
/// after); again, with the conditional branches that do not reach their
/// block long, until all of them reach (see [`Asm`]). Gives the assembler,
/// its branches patched, and the map of the code (see
/// [`ryvex_codegen::srcmap`]).
pub(crate) fn assemble(
    blocks: &[regalloc::VBlock<Inst>],
    placement: &Placement,
    frame: &Frame,
    end: Option<usize>,
    mut prologue: impl FnMut(&mut Asm),
) -> std::result::Result<(Asm, Recorder), Far> {
    // The blocks of the tables of branches, which a jump by a register
    // goes to.
    let mut tabled = vec![false; blocks.len()];
    for inst in blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::TableBr { targets, .. } = inst {
            targets.iter().for_each(|&t| tabled[t] = true);
        }
    }
    let mut long = vec![];
    let mut gotos = ryvex_asm::gotos::Gotos::default();
    loop {
        let mut asm = Asm::new(blocks.len() + end.is_some() as usize);
        asm.long = long;
        asm.gotos = gotos;
        prologue(&mut asm);
        let mut map = Recorder::new();
        map.order(&placement.order);
        for (k, &bi) in placement.order.iter().enumerate() {
            let block = &blocks[bi];
            if placement.heads[bi] {
                asm.align(16);
            }
            asm.block_at[bi] = asm.code.len();
            if tabled[bi] {
                asm.landing();
            }
            let next = placement.order.get(k + 1).copied().or(end);
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                if !placement.skipped[bi] {
                    asm.emit(inst, frame, next);
                }
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        if let Some(end) = end {
            asm.block_at[end] = asm.code.len();
        }
        let finished = asm.finish();
        let settled = asm.gotos.settled(&asm.block_at);
        match finished {
            Ok(()) if settled => return Ok((asm, map)),
            Ok(()) => long = asm.long,
            Err(Far::Branches(longer)) => long = longer,
            Err(far) => return Err(far),
        }
        gotos = asm.gotos;
    }
}

impl Backend for A64 {
    fn arch(&self) -> Arch {
        Arch::Aarch64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table: an `adrp` and an `ldr` of its entry.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let position = ryvex_codegen::pic::current();
        let (defined, local) = (ryvex_codegen::weak::defined(module), ryvex_codegen::weak::local(module));
        let got = |sym: &str| position.through_got(sym, defined.contains(sym), local.contains(sym));
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "aarch64-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::Aarch64)
            .map(|f| reuse.unwinding(f, || compile_function_unwind(f, lower::Conv::Aapcs64, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::Aarch64, &functions, &unwind)?);
        let mut functions = functions;
        if helpers::needs_aapcs64_call(module) {
            functions.push(helpers::aapcs64_call());
        }
        functions.extend(helpers::atomics(module));
        // The addresses of the thread-local variables it reaches.
        functions.extend(helpers::tls_functions(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(helpers::stack_guard());
        }
        Ok(Object::of(module, Arch::Aarch64, Os::Linux, functions, data))
    }

    fn compile_for(&self, module: &Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
            Os::Freebsd(_) => ryvex_codegen::freebsd::compile(self, module, os),
            Os::Macos => darwin::compile(module, &darwin::Variadic::libc()),
            Os::Windows => windows::compile(module, &windows::variadic()),
        }
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut words = vec![
        0xd280_001d, // mov x29, #0: the end of the chain of frames
        0xd280_001e, // mov x30, #0
        0xf940_03e0, // ldr x0, [sp]: argc
        0x9100_23e1, // add x1, sp, #8: argv
        0x9400_0000, // bl main
    ];
    let call_at = 4 * (words.len() as u32 - 1);
    if !main_returns {
        words.push(0xd280_0000); // mov x0, #0
    }
    words.push(0xd280_0bc8); // mov x8, #94 (exit_group)
    words.push(SVC0);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: words.iter().flat_map(|w: &u32| w.to_le_bytes()).collect(),
        relocs: vec![CodeReloc { offset: call_at, kind: RelocKind::A64Call26, symbol: "main".into(), addend: 0 }],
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
    let mut obj = A64.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::Cfi;

    /// x18 is the platform's register (macOS forbids its use, Linux may give
    /// it a meaning): nothing is ever put in it. The frame pointer and the
    /// registers kept for memory operands and the assembler are not given to
    /// values either; the link register is, which the frame saves.
    #[test]
    fn the_register_of_the_platform_is_never_used() {
        let regs = Regs { own_slots: true, leaf: false };
        let scratch = regs.scratch(Class::Int);
        for reserved in [18, AT, IP0, IP1, FP, SP] {
            assert!(!regs.allocatable(Class::Int).contains(&reserved), "x{reserved}");
        }
        assert!(!scratch.contains(&18) && AT != 18);
        assert!(!INT_ARGS.contains(&18) && !CALLEE_SAVED.contains(&18));
        // A call may change it, as far as the allocator knows.
        assert_ne!(CALLER_SAVED & (1 << 18), 0);
    }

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

    /// The registers of a function and its stack while its prologue and its
    /// epilogues run: a value is the register (31: sp, a number) that held
    /// it on entry.
    #[derive(Clone)]
    struct Machine {
        sp: i64,
        /// x29, where it is not that of the caller.
        fp: Option<i64>,
        regs: std::collections::HashMap<u8, u8>,
        memory: std::collections::HashMap<i64, u8>,
    }

    impl Machine {
        /// Runs an instruction of a prologue or of an epilogue; false for
        /// any other. sp is 0 on entry.
        fn step(&mut self, w: u32) -> bool {
            let (rd, rn, rt2) = (w as u8 & 31, (w >> 5) as u8 & 31, (w >> 10) as u8 & 31);
            let base = if rn == 29 { self.fp } else { Some(self.sp) };
            let load = w >> 22 & 1 == 1;
            // The registers of the caller, with the numbers of DWARF.
            let float = w >> 26 & 1 == 1;
            let caller = |r: u8| if float { (8..16).contains(&r) } else { (19..31).contains(&r) };
            let names = |r: u8| if float { 64 + r } else { r };
            let (at, regs, writeback) = if w & 0xfb80_0000 == 0xa980_0000
                || w & 0xfb80_0000 == 0xa880_0000
                || w & 0xfb80_0000 == 0xa900_0000
                || (w & 0xfb80_0000) | 0x8000_0000 == 0xe900_0000
            {
                // stp / ldp of x, or of d (0x6d...), by the way sp moves.
                let by = (((w >> 15 & 0x7f) as i64) << 57 >> 57) * 8;
                let (before, moves) = (w >> 24 & 1 == 1, w >> 23 & 1 == 1);
                (if before { by } else { 0 }, vec![rd, rt2], moves.then_some(by))
            } else if w & 0xfb80_0000 == 0xf900_0000 {
                (8 * (w >> 10 & 0xfff) as i64, vec![rd], None)
            } else if w & 0xff00_0000 == 0x9100_0000 || w & 0xff00_0000 == 0xd100_0000 {
                // add / sub of an immediate, `mov` from and to sp.
                let imm = ((w >> 10 & 0xfff) << if w >> 22 & 1 == 1 { 12 } else { 0 }) as i64;
                let Some(v) = base.filter(|_| rn >= 29).map(|b| if w >> 30 & 1 == 1 { b - imm } else { b + imm })
                else {
                    return false;
                };
                match rd {
                    31 => self.sp = v,
                    29 => self.fp = Some(v),
                    _ => return false,
                }
                return true;
            } else {
                return false;
            };
            if rn < 29 || !regs.iter().all(|&r| caller(r)) {
                return false;
            }
            let Some(base) = base else { return false };
            for (k, &r) in regs.iter().enumerate() {
                let at = base + at + 8 * k as i64;
                let r = names(r);
                if load {
                    self.regs.insert(r, self.memory[&at]);
                    if r == 29 {
                        self.fp = None;
                    }
                } else {
                    assert_eq!(self.regs[&r], r, "x{r} saved after it changed");
                    assert!(at >= self.sp || writeback.is_some(), "x{r} saved below sp");
                    self.memory.insert(at, r);
                }
            }
            if let Some(by) = writeback {
                self.sp += by;
            }
            true
        }

        /// The rules find the frame of the caller: sp on entry, and each of
        /// its registers.
        fn check(&self, u: &Unwind, at: u32) {
            let (mut cfa, mut saved) = ((31, 0), std::collections::BTreeMap::new());
            let mut kept = vec![];
            for &(from, rule) in &u.cfi {
                if from > at {
                    break;
                }
                match rule {
                    Cfi::DefCfa(r, off) => cfa = (r, off as i64),
                    Cfi::DefCfaOffset(off) => cfa.1 = off as i64,
                    Cfi::DefCfaRegister(r) => cfa.0 = r,
                    Cfi::Saved(r, below) => {
                        saved.insert(r, below as i64);
                    }
                    Cfi::Restored(r) => {
                        saved.remove(&r);
                    }
                    Cfi::Remember => kept.push((cfa, saved.clone())),
                    Cfi::Restore => (cfa, saved) = kept.pop().unwrap(),
                    other => panic!("{other:?}"),
                }
            }
            let base = if cfa.0 == 29 { self.fp.expect("x29 is that of the caller") } else { self.sp };
            assert_eq!(base + cfa.1, 0, "the frame address at {at:#x}: {:?}", u.cfi);
            for (&r, &below) in &saved {
                assert_eq!(self.memory.get(&-below), Some(&r), "x{r} at {at:#x}: {:?}", u.cfi);
                assert!(-below >= self.sp, "x{r} is below sp at {at:#x}");
            }
            for (&r, &holds) in &self.regs {
                assert!(saved.contains_key(&r) || holds == r && (r != 29 || self.fp.is_none()), "x{r} at {at:#x}");
            }
        }
    }

    /// Runs the prologue of a function, then each of its epilogues, and
    /// checks the rules at each instruction ([`Machine::check`]), and that
    /// the caller has all its registers back at each `ret`. Gives the words
    /// of the prologue and of the last epilogue.
    fn check_rules(code: &[u8], u: &Unwind) -> (Vec<u32>, Vec<u32>) {
        let code = words(code);
        let regs = (19..=30).chain(72..80).map(|r| (r, r)).collect();
        let mut m = Machine { sp: 0, fp: None, regs, memory: Default::default() };
        m.check(u, 0);
        let mut at = 0;
        while m.clone().step(code[at]) {
            m.step(code[at]);
            at += 1;
            m.check(u, 4 * at as u32);
        }
        let prologue = code[..at].to_vec();
        // The body writes the registers the function saved.
        let written: Vec<u8> = m.memory.values().copied().collect();
        m.regs.extend(written.iter().filter(|&&r| r != 29).map(|&r| (r, 0)));
        let mut epilogue = vec![];
        for ret in (at..code.len()).filter(|&k| code[k] == RET) {
            // Back to the first instruction that reads from the frame what
            // the prologue saved, or that moves sp.
            let of_epilogue = |w: u32| {
                let restores = w >> 22 & 1 == 1 && w >> 27 & 7 == 5 || w & 0xffc0_0000 == 0xf940_0000;
                let sp = w & 0x1f == 31 && w >> 24 & 0xbf == 0x91;
                let reg = w as u8 & 31;
                let caller = if w >> 26 & 1 == 1 { (8..16).contains(&reg) } else { (19..31).contains(&reg) };
                sp || restores && caller && w >> 5 & 31 >= 29
            };
            let start = (at..ret).rev().take_while(|&k| of_epilogue(code[k])).last().unwrap_or(ret);
            let mut e = m.clone();
            for (k, &w) in code.iter().enumerate().take(ret).skip(start) {
                e.check(u, 4 * k as u32);
                assert!(e.step(w), "{w:08x}");
            }
            e.check(u, 4 * ret as u32);
            assert_eq!(e.sp, 0);
            assert!(e.fp.is_none() && e.regs.iter().all(|(r, held)| r == held), "{:?}", e.regs);
            epilogue = code[start..ret].to_vec();
        }
        (prologue, epilogue)
    }

    /// What the unwinder is told of the frames, checked against the code of
    /// functions of each kind: those that call nothing, with and without a
    /// frame, those that call, with small and with large frames, with
    /// arguments on the stack, and those that move sp.
    #[test]
    fn frames_and_their_rules() {
        let compile = |text: &str, conv: lower::Conv| {
            let f = ryvex_ir::parse::function(text).unwrap();
            ryvex_ir::verify::function(&f).unwrap();
            let (c, u) = compile_function_unwind(&f, conv, &|_| false).unwrap();
            let (prologue, epilogue) = check_rules(&c.code, &u);
            (prologue, epilogue, words(&c.code))
        };
        let linux = |text: &str| compile(text, lower::Conv::Aapcs64);
        // `n` values made of two arguments, all alive at once: `between`
        // two uses of them.
        let many = |n: usize, before: &str, between: &str| {
            let mut t = format!("fn @f(i64, i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n{before}");
            for k in 0..n {
                t += &format!("  v{}:i64 = {} v{}, v{}\n", k + 2, ["add", "mul"][k % 2], k + 1, k);
            }
            t += between;
            for k in 0..n {
                let sum = if k == 0 { 2 } else { 99 + k };
                t += &format!("  v{}:i64 = xor v{sum}, v{}\n", 100 + k, k + 2);
            }
            t + &format!("  ret v{}\n}}", 99 + n)
        };
        let call = "  v90:i64 = call @g(v0)\n";
        // A leaf, its values in registers of its own: no frame, on macOS
        // too.
        let darwin = lower::Conv::Darwin { defined: &|_| true, variadic: &|_| None };
        for conv in [lower::Conv::Aapcs64, darwin] {
            let (prologue, epilogue, code) = compile(&many(4, "", ""), conv);
            assert!(prologue.is_empty() && epilogue.is_empty() && *code.last().unwrap() == RET, "{code:08x?}");
        }
        // One that saves registers: `stp x19, x20, [sp, #-N]!` and `ldp x19,
        // x20, [sp], #N`, x29 and x30 left alone.
        let leaf = many(24, "", "");
        let (prologue, epilogue, _) = linux(&leaf);
        assert_eq!(prologue[0] & 0xffc0_7fff, 0xa980_53f3, "{prologue:08x?}");
        assert_eq!(epilogue.last().unwrap() & 0xffc0_7fff, 0xa8c0_53f3, "{epilogue:08x?}");
        assert!(!prologue.contains(&0x9100_03fd), "{prologue:08x?}");
        // One that takes x30 too has a frame.
        let (prologue, _, code) = linux(&many(40, "", ""));
        assert_eq!((prologue[0] & 0xffc0_7fff, prologue[1]), (0xa980_7bfd, 0x9100_03fd), "{prologue:08x?}");
        assert!(code.iter().any(|w| w & 0xffe0_001f == 0x8b00_001e || w & 0xffe0_7c1f == 0x9b00_7c1e), "{code:08x?}");
        // On macOS, and where a frame pointer is asked, the frame of every
        // function.
        let (mac, _, _) = compile(&leaf, darwin);
        assert_eq!(mac[..2], [PUSH_FP_LR, 0x9100_03fd]);
        let kept = ryvex_codegen::frame_pointer::with(true, || linux(&leaf));
        assert_eq!((kept.0[0] & 0xffc0_7fff, kept.0[1]), (0xa980_7bfd, 0x9100_03fd), "{:08x?}", kept.0);
        // One with a slot: `sub sp` and `add sp` alone.
        let slot = "  v80:ptr = slot 64, 16\n  store v0, v80\n  v81:i64 = load volatile v80\n";
        let (prologue, epilogue, _) = linux(&many(2, "", &slot.replace("volatile ", "")));
        assert_eq!((prologue, epilogue), (vec![0xd101_03ff], vec![0x9101_03ff]));
        // A function that calls: `stp x29, x30, [sp, #-N]!; mov x29, sp`,
        // one `ldp` at the end.
        let (prologue, epilogue, _) = linux(&many(6, "", call));
        assert_eq!((prologue[0] & 0xffc0_7fff, prologue[1]), (0xa980_7bfd, 0x9100_03fd), "{prologue:08x?}");
        assert_eq!(epilogue.last().unwrap() & 0xffc0_7fff, 0xa8c0_7bfd, "{epilogue:08x?}");
        assert!(!epilogue.contains(&0x9100_03bf), "{epilogue:08x?}");
        // With more than 504 bytes: `sub sp`, the registers by pairs at its
        // bottom. With more than a page: x29 and x30 pushed first.
        let big = |bytes: u32| many(16, "", &format!("  v80:ptr = slot {bytes}, 16\n  v90:i64 = call @h(v80)\n"));
        let (prologue, _, _) = linux(&big(2048));
        assert_eq!((prologue[0] & 0xffc0_03ff, prologue[1], prologue[2]), (0xd100_03ff, 0xa900_7bfd, 0x9100_03fd));
        assert!(prologue[3..].iter().filter(|w| *w >> 22 == 0xa900_0000 >> 22).count() >= 5, "{prologue:08x?}");
        let (prologue, _, _) = linux(&big(5000));
        assert_eq!(prologue[..2], [PUSH_FP_LR, 0x9100_03fd]);
        // Arguments on the stack are below x29 and x30.
        let args = ", v0".repeat(12);
        let (prologue, _, _) = linux(&many(6, "", &format!("  v90:i64 = call @g(v1{args})\n")));
        // sub sp, sp, #N; stp x29, x30, [sp, #48]; add x29, sp, #48
        assert_eq!((prologue[1], prologue[2]), (0xa903_7bfd, 0x9100_c3fd), "{prologue:08x?}");
        // A function that moves sp, and spills values: they are above x29.
        let taken = "  v80:ptr = alloca v0, 16\n  v90:i64 = call @h(v80)\n";
        let (prologue, epilogue, code) = linux(&many(60, "", taken));
        assert_eq!((prologue[0] & 0xffc0_7fff, prologue[1]), (0xa980_7bfd, 0x9100_03fd), "{prologue:08x?}");
        assert!(epilogue.contains(&0x9100_03bf), "mov sp, x29: {epilogue:08x?}");
        // ldr x, [x29, x15]: none.
        assert!(!code.iter().any(|w| w & 0xffff_ffe0 == 0xf86f_6ba0), "{code:08x?}");
        // The address of the arguments leads to x29 and x30, right below.
        let (prologue, _, _) = linux(&many(6, "  v80:ptr = stackargs 0\n", "  v90:i64 = call @h(v80)\n"));
        assert_eq!(prologue[..2], [PUSH_FP_LR, 0x9100_03fd]);
        // On macOS, all of them.
        for text in [many(6, "", call), big(2048), big(5000), many(60, "", taken)] {
            assert_eq!(compile(&text, darwin).0[..2], [PUSH_FP_LR, 0x9100_03fd]);
        }
    }

    /// The calls of a function that may unwind, each with its word, and the
    /// landing block of the one that has one; its rules, at its two
    /// epilogues.
    #[test]
    fn the_rules_follow_the_code() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile_function_unwind(&f, lower::Conv::Aapcs64, &|_| false).unwrap();
        let word = |at: u32| u32::from_le_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        check_rules(&compiled.code, &u);
        assert_eq!(words(&compiled.code).iter().filter(|&&w| w == RET).count(), 2);
        // The rules of before come back after the first `ret`: what the
        // landing block leads to alone, the other one, is the last.
        assert_eq!(u.cfi.iter().filter(|c| c.1 == Cfi::Restore).count(), 1);
        // The calls, in the order of the code.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((word(c.start), c.end), (0x9400_0000, c.start + 4));
        }
        let symbols: Vec<&str> = compiled.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(symbols, ["first", "second", "_Unwind_Resume"]);
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at < u.calls[1].start, "{:?}", u.pads);
        // d8 to d15 have the numbers 72 to 79.
        assert_eq!((dwarf(V0 + 8), dwarf(19), dwarf(SP)), (72, 19, 31));
    }

    fn words(code: &[u8]) -> Vec<u32> {
        code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    /// A sum whose overflow a branch asks for: `adds` and a branch on the
    /// flag, `subs` for a difference or a constant below zero.
    #[test]
    fn the_overflow_of_a_sum_is_a_flag() {
        for (op, second, y, first) in [
            ("add", "xor v1, v2", "param 1", 0xab01_0000),
            ("sub", "xor v0, v1", "param 1", 0xeb01_0000),
            ("add", "xor v1, v2", "iconst 5", 0xb100_1400),
            ("add", "xor v1, v2", "iconst -5", 0xf100_1400),
            ("sub", "xor v0, v1", "iconst 5", 0xf100_1400),
        ] {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = {y}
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
            let (compiled, _) = compile_function_unwind(&f, lower::Conv::Aapcs64, &|_| false).unwrap();
            let code = words(&compiled.code);
            assert_eq!(code[0], first, "{op} {y}: {code:x?}");
            // b.vs or b.vc.
            assert_eq!(code[1] & 0xff00_001e, 0x5400_0006, "{op} {y}: {code:x?}");
        }
    }

    /// A result compared with zero leaves its own flags: `subs` in place of
    /// `sub` and `cmp`. One that may overflow keeps the comparison where
    /// the choice reads more than its sign or that it is zero.
    #[test]
    fn a_result_compared_with_zero() {
        let compile = |op: &str, cond: &str| {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f(i32, i32) -> i32 {{
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = {op} v0, v1
  v3:i32 = iconst 0
  v4:i8 = icmp {cond} v2, v3
  v5:i32 = select v4, v0, v1
  ret v5
}}"
            ))
            .unwrap();
            // From the operation on.
            let code = words(&compile_function(&f).unwrap().code);
            let at = code.iter().position(|w| w & 0x1f00_0000 == 0x0b00_0000).expect("the operation");
            code[at..].to_vec()
        };
        // The condition of a `csel`, or that of its inverse.
        let cond = |w: u32| (w & 0x7fe0_0c00 == 0x1a80_0000).then_some(w >> 12 & 0xe);
        let (eq, mi, gt) = (0, 4, 12);
        for (op, first, conds) in [
            ("sub nsw", 0x6b01_0000, [("eq", eq), ("ne", eq), ("slt", mi), ("sge", mi), ("sgt", gt), ("sle", gt)]),
            ("add nsw", 0x2b01_0000, [("eq", eq), ("ne", eq), ("slt", mi), ("sge", mi), ("sgt", gt), ("sle", gt)]),
        ] {
            for (c, of) in conds {
                let code = compile(op, c);
                assert_eq!((code[0] & !31, cond(code[1])), (first, Some(of)), "{op} {c}: {code:x?}");
            }
        }
        for c in ["eq", "slt", "sge"] {
            assert_eq!(compile("sub", c)[0] & !31, 0x6b01_0000, "{c}");
        }
        for c in ["sgt", "sle"] {
            let code = compile("sub", c);
            // `sub`, then `cmp`.
            assert_eq!((code[0] & !31, code[1] & 0xffff_fc1f), (0x4b01_0000, 0x7100_001f), "{c}: {code:x?}");
        }
    }

    /// The index of a table of 32 bits is extended by the load of the
    /// distance, without an instruction for it.
    #[test]
    fn the_index_of_a_table() {
        let load = |t: &str| {
            let cases: String = (0..8).map(|k| format!("{k}: b{}, ", k + 2)).collect();
            let blocks: String =
                (0..8).map(|k| format!("b{}:\n  v{}:i32 = iconst {}\n  ret v{1}\n", k + 2, k + 3, k * k + 7)).collect();
            let text = format!(
                "fn @f({t}) -> i32 {{\nb0:\n  v0:{t} = param 0\n  switch v0, [{}], b1\nb1:\n  v2:i32 = iconst 0\n  ret v2\n{blocks}}}",
                cases.trim_end_matches(", ")
            );
            let f = ryvex_ir::parse::function(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            let code = words(&compile_function(&f).unwrap().code);
            // ldrsw x?, [x?, x0, sxtx #2] or [x?, w0, uxtw #2].
            let of = |w: &&u32| **w & 0xffff_0c00 == 0xb8a0_0800;
            code.iter().find(of).map(|w| w >> 13 & 7)
        };
        assert_eq!((load("i64"), load("i32")), (Some(3), Some(2)));
    }

    /// The address of a table that a loop jumps through is computed once,
    /// before the loop.
    #[test]
    fn a_table_of_a_loop_is_found_before_it() {
        let cases: String = (0..8).map(|k| format!("{k}: b{}, ", k + 3)).collect();
        let phis: String = (0..8).map(|k| format!(", [b{}: v{}]", k + 3, 10 + k)).collect();
        let blocks: String =
            (0..8).map(|k| format!("b{}:\n  v{}:i64 = mul v4, v{}\n  jump b1\n", k + 3, 10 + k, k % 4)).collect();
        let text = format!(
            "fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 7\n  v2:i64 = iconst 15\n  \
             v3:i64 = iconst 3\n  jump b1\nb1:\n  v4:i64 = phi [b0: v0]{phis}\n  v5:i64 = and v4, v2\n  \
             switch v5, [{}], b2\nb2:\n  ret v4\n{blocks}}}",
            cases.trim_end_matches(", ")
        );
        let f = ryvex_ir::parse::function(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let code = words(&compile_function(&f).unwrap().code);
        let adr: Vec<usize> = (0..code.len()).filter(|&k| code[k] & 0x1f00_0000 == 0x1000_0000).collect();
        // The jumps through the table, one at the end of each case.
        let jumps: Vec<usize> = (0..code.len()).filter(|&k| code[k] & 0xffff_fc1f == 0xd61f_0000).collect();
        assert!(jumps.len() > 1 && adr.len() == 1 && adr[0] < jumps[0], "{adr:?} {jumps:?}: {code:08x?}");
    }

    /// The head of a loop, which a block after it branches back to, starts
    /// at a multiple of 16 bytes after NOPs when the layout asks for it
    /// (`RYVEX_ALIGN=loops`), and not in the layout of the optimized code,
    /// as clang's generic tuning for AArch64 leaves it.
    #[test]
    fn heads_of_loops_are_aligned() {
        use ryvex_codegen::layout::{self, Layout};
        let f = ryvex_ir::parse::function(
            "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = add v0, v5
  v7:i64 = mul v6, v0
  jump b1
b1:
  v2:i64 = phi [b0: v1], [b2: v4]
  v3:i8 = icmp slt v2, v7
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
        let compile = |l: Layout| layout::with(l, || words(&compile_function(&f).unwrap().code));
        let loops = Layout { loops: true, aarch64_loops: true, branches: false, cold: false };
        let (plain, aligned) = (compile(Layout::PLAIN), compile(loops));
        let optimized = compile(Layout { cold: false, ..Layout::OPTIMIZED });
        assert_eq!(optimized, plain, "no NOPs before the loop");
        assert!(aligned.len() >= plain.len() && aligned.len() < plain.len() + 4);
        // The branch back: `b` to a place before it.
        let back = |code: &[u32]| {
            let (at, w) = code.iter().enumerate().find(|(_, w)| *w >> 26 == 5 && *w & 1 << 25 != 0).expect("b back");
            (at as i64 + ((w << 6) as i32 >> 6) as i64) as usize
        };
        let head = back(&aligned);
        assert_eq!(head % 4, 0, "{aligned:x?}");
        assert!(head > back(&plain), "the head moved: {plain:x?}");
        let pad = aligned.len() - plain.len();
        assert!(aligned[head - pad..head].iter().all(|&w| w == NOP), "{aligned:x?}");
        assert_eq!(back(&plain), head - pad);
        // The test: a `b.cond` after the comparison.
        assert_eq!(aligned[head + 1] >> 24, 0x54, "{aligned:x?}");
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
        // -O0: the check (b5) inside the loop, before its last block (b3).
        assert!(block(&plain_map, 5) < block(&plain_map, 3));
        assert!(call(&plain) < block(&plain_map, 3));
        // -O1 on: after every other block, the call and `brk` the end of
        // the function; the loop goes on into b3 when the check passes,
        // with `b.gt` to the check.
        assert!((1..=4).all(|b| block(&map, 5) > block(&map, b)), "{:x?}", words(&hot.code));
        assert_eq!(words(&hot.code[call(&hot) + 4..]), [BRK]);
        let code = words(&hot.code);
        let to_check = block(&map, 3) / 4 - 1;
        assert_eq!(code[to_check] & 0xff00_001f, 0x5400_0000 | Cond::Gt as u32, "{code:x?}");
        assert!(hot.code.len() <= plain.code.len() + 12);
        assert!(map.places.windows(2).all(|w| w[0].0 <= w[1].0));
        for r in &map.values {
            assert!(r.from < r.to && r.to as usize <= hot.code.len(), "{r:?}");
        }
    }

    /// A loop of one block, as the optimizer rotates them: its phi takes
    /// the register of the value of the next turn, the edge split for the
    /// copy comes to nothing and is passed over, and the loop ends with one
    /// conditional branch back to its head; at -O0, through a `b`.
    const ROTATED: &str = "fn @sum(i64) -> i64 {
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
}";

    #[test]
    fn a_rotated_loop_branches_back_once() {
        use ryvex_codegen::layout::{self, Layout};
        let f = ryvex_ir::parse::function(ROTATED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let compile = |l: Layout| layout::with(l, || words(&compile_function(&f).unwrap().code));
        let (plain, hot) = (compile(Layout::PLAIN), compile(Layout::OPTIMIZED));
        let b = |w: &u32| w >> 26 == 5;
        let back = |w: &u32| w >> 24 == 0x54 && w & 1 << 23 != 0;
        assert!(plain.iter().any(b), "{plain:x?}");
        assert!(!hot.iter().any(b), "{hot:x?}");
        let head = |code: &[u32]| {
            let at = code.iter().position(back).expect("b.cond back");
            (at, (at as i64 + ((code[at] << 8) as i32 >> 13) as i64) as usize)
        };
        // add, cmp, b.lt: the loop, right after the code before it, as
        // clang's generic tuning leaves it.
        let (at, start) = head(&hot);
        assert_eq!(at - start, 2, "{hot:x?}");
        assert!(!hot.contains(&NOP), "{hot:x?}");
        // At a multiple of 16 bytes when the layout asks for it.
        let aligned = compile(Layout { aarch64_loops: true, ..Layout::OPTIMIZED });
        let (at, start) = head(&aligned);
        assert_eq!((at - start, start % 4), (2, 0), "{aligned:x?}");
    }

    /// A block that the layout moves to the end, past 1 MiB of code, is
    /// out of the reach of a conditional branch: it becomes the inverse
    /// branch over a `b`. Where the block stays near (-O0), it does not.
    #[test]
    fn far_cold_blocks() {
        use ryvex_codegen::layout::{self, Layout};
        let x = regalloc::Reg::phys;
        let block = |insts: Vec<Inst>, succs: Vec<usize>| regalloc::VBlock { insts, succs, marks: vec![] };
        let mut big = vec![Inst::Mov { wide: true, dst: x(1), src: x(2) }; 1 << 18];
        big.push(Inst::Ret { rets: vec![], to: None });
        let blocks = || {
            vec![
                block(
                    vec![
                        Inst::Cb { nonzero: true, wide: true, src: x(0), bit: None, target: 1 },
                        Inst::B { target: 2 },
                    ],
                    vec![1, 2],
                ),
                block(vec![Inst::Brk], vec![]),
                block(big.clone(), vec![]),
            ]
        };
        let code = |l: Layout| {
            let mut blocks = blocks();
            let placement = layout::with(l, || Placement::of(&mut blocks));
            let (asm, _) = assemble(&blocks, &placement, &Frame::empty(), None, |_| {}).unwrap();
            (placement.order, words(&asm.code[..12]), asm.block_at[1])
        };
        let (order, plain, at) = code(Layout::PLAIN);
        assert_eq!((order, at), (vec![0, 1, 2], 4));
        // cbz x0, b2, turned around for b1 to come next; brk.
        assert_eq!(plain[..2], [0xb400_0000 | 2 << 5, BRK]);
        let (order, hot, at) = code(Layout::OPTIMIZED);
        assert_eq!(order, [0, 2, 1]);
        // cbz x0, over the b; b b1; then b2, which the jump to falls to.
        assert_eq!(hot[..2], [0xb400_0000 | 2 << 5, 0x1400_0000 | ((at as u32 - 4) / 4)]);
        assert_eq!(hot[2], 0xaa02_03e1, "mov x1, x2");
        assert!(at > 1 << 20);
    }

    /// The tables of Linux, and those of Mach-O for macOS: the
    /// language-specific data of the function with landing pads, then an
    /// entry of compact unwinding information per function, the second
    /// with its personality and its data.
    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = A64.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
        let obj = A64.compile_for(&m, Os::Macos).unwrap();
        let names: Vec<(&str, Option<&str>)> =
            obj.data.iter().map(|d| (d.name.as_str(), d.section.as_deref())).collect();
        assert_eq!(
            names,
            [
                ("GCC_except_table1", Some("__TEXT,__gcc_except_tab")),
                ("__ryvex_compact_unwind", Some("__LD,__compact_unwind"))
            ]
        );
        let entries = &obj.data[1];
        let targets: Vec<(u32, &str)> = entries.relocs.iter().map(|r| (r.offset, r.symbol.as_str())).collect();
        assert_eq!(targets, [(0, "plain"), (32, "guarded"), (48, "__gxx_personality_v0"), (56, "GCC_except_table1")]);
        let word = |at: usize| u32::from_le_bytes(entries.bytes[at..at + 4].try_into().unwrap());
        // No frame, the return address in x30; the second with its data.
        assert_eq!((word(8), word(12)), (obj.functions[0].code.len() as u32, 0x0200_0000));
        assert_eq!(word(44) & 0xff00_0000, 0x4400_0000);
        m.functions.pop();
        let obj = A64.compile_for(&m, Os::Macos).unwrap();
        assert_eq!(obj.data.len(), 1);
    }
}
