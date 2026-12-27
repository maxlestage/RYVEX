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
pub mod windows;

use inst::*;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, Os, RelocKind, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct A64;

/// What the allocator may use: values that live across calls go to x19 to
/// x28 and d8 to d15. x16 and x17, v30 and v31 are kept for values in memory;
/// x15 for the assembler; x18 is the platform's.
///
/// `own_slots`: each value in memory has a slot of its own (a function that
/// calls `setjmp`, whose second return finds them as they are then).
pub(crate) struct Regs {
    pub own_slots: bool,
}

const INT_REGS: [u8; 25] = [9, 10, 11, 12, 13, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28];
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

    /// x19 to x28 and v8 to v15.
    fn kept(&self) -> u128 {
        0x3ff << 19 | 0xff << (V0 + 8)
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
/// The frame address (CFA) is sp on entry, sp + 16 after `stp x29, x30`,
/// then x29 + 16 until the epilogue: the body may move sp as it likes. x29
/// and x30 are saved at CFA - 16 and CFA - 8, the other registers below,
/// from the instruction after the one that writes each. On macOS they are
/// right below x29, as a compact encoding of the `FRAME` mode describes
/// them (see [`darwin::saved_registers`]).
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile_function_unwind(
    f: &Function,
    conv: lower::Conv,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    ryvex_codegen::results::refuse_convs(f, "AArch64", &[])?;
    let f = &*ryvex_codegen::asm::barriers(f, "AArch64", true)?;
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
    let alloc = regalloc::allocate(&Regs { own_slots: f.calls_returns_twice() }, &mut lowered.code);
    pairs::merge(&mut lowered.code.blocks);
    // The frame, from sp up: outgoing arguments, spills, slots, saved
    // registers; then x29 and x30.
    let mut saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    let darwin = matches!(conv, lower::Conv::Darwin { .. });
    if darwin {
        saved = darwin::saved_registers(&saved);
    }
    // A function that moves sp keeps its outgoing arguments at sp, the
    // memory of its `alloca`s above them, and its frame from x29.
    let fp_based = f.uses_dynamic_stack();
    let outgoing = if fp_based { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let spill_base = outgoing;
    // sp is aligned to 16 (and x29, `size` bytes above it): a slot aligned
    // beyond has its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the last, nearest
    // to them.
    overalign::check_frame("AArch64", &f.name, &lowered.slots, alloc.spill_slots, lowered.outgoing, u32::MAX.into())?;
    let mut off = spill_base + 8 * alloc.spill_slots;
    let slot_places: Vec<_> = lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
    let mut slot_offsets = vec![0; slot_places.len()];
    let values = ryvex_codegen::stack_protector::slot_values(&lowered.slot_values);
    for i in ryvex_codegen::stack_protector::slot_order(&prepared.func, &values, true) {
        let place = &slot_places[i];
        off = off.next_multiple_of(place.align);
        slot_offsets[i] = off;
        off += place.bytes;
    }
    let save_base = off.next_multiple_of(8);
    let size = (save_base + 8 * saved.len() as u32).next_multiple_of(16);
    // On macOS the saved registers end at x29, whatever the padding.
    let save_base = if darwin { size - 8 * saved.len() as u32 } else { save_base };
    let frame = Frame {
        slot_offsets,
        slot_places,
        spill_base,
        saved,
        save_base,
        size,
        args_at: 16,
        epilogue: None,
        fp_based,
        outgoing,
    };

    let placement = Placement::of(&mut lowered.code.blocks);
    let (mut asm, mut map) = assemble(&lowered.code.blocks, &placement, &frame, None, |asm| {
        asm.unwind = Unwind::of(&prepared.func);
        // Prologue: stp x29, x30, [sp, #-16]!; mov x29, sp; sub sp, sp,
        // size; save registers.
        asm.w(PUSH_FP_LR);
        asm.unwind.cfi.extend([Cfi::DefCfaOffset(16), Cfi::Saved(FP, 16), Cfi::Saved(LR, 8)].map(|c| (4, c)));
        asm.w(add_imm(true, false, FP as u32, SP as u32, 0, false));
        asm.unwind.cfi.push((8, Cfi::DefCfaRegister(FP)));
        if frame.size > 0 {
            asm.add_any(true, SP as u32, SP as u32, frame.size as u64);
        }
        for (i, two) in frame.saved_pairs() {
            let regs = &frame.saved[i..i + 1 + two as usize];
            asm.save(regs, false, SP as u32, frame.save_base as i64 + 8 * i as i64);
            for (k, &r) in regs.iter().enumerate() {
                let below = 16 + frame.size - frame.save_base - 8 * (i + k) as u32;
                asm.unwind.cfi.push((asm.code.len() as u32, Cfi::Saved(dwarf(r), below)));
            }
        }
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
            layout::cold_blocks(
                n,
                |b| blocks[b].succs.clone(),
                |b| matches!(blocks[b].insts.last(), Some(Inst::Brk | Inst::FastFail { .. })),
                |b| blocks[b].insts.iter().any(|i| matches!(i, Inst::Landing)),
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
    let mut long = vec![];
    loop {
        let mut asm = Asm::new(blocks.len() + end.is_some() as usize);
        asm.long = long;
        prologue(&mut asm);
        let mut map = Recorder::new();
        map.order(&placement.order);
        for (k, &bi) in placement.order.iter().enumerate() {
            let block = &blocks[bi];
            if placement.heads[bi] {
                asm.align(16);
            }
            asm.block_at[bi] = asm.code.len();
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
        match asm.finish() {
            Ok(()) => return Ok((asm, map)),
            Err(Far::Branches(longer)) => long = longer,
            Err(far) => return Err(far),
        }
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
        let (functions, unwind): (Vec<_>, Vec<_>) = module
            .functions
            .iter()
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

    /// x18 is the platform's register (macOS forbids its use, Linux may give
    /// it a meaning): nothing is ever put in it. The frame pointer, the link
    /// register and the registers kept for memory operands and the assembler
    /// are not given to values either.
    #[test]
    fn the_register_of_the_platform_is_never_used() {
        let regs = Regs { own_slots: true };
        let scratch = regs.scratch(Class::Int);
        for reserved in [18, AT, IP0, IP1, FP, LR, SP] {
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

    /// What the unwinder is told of a function, checked against its code:
    /// each rule holds from the instruction after the one it describes, each
    /// call has its word, the call that may unwind has its landing block.
    #[test]
    fn the_rules_follow_the_code() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile_function_unwind(&f, lower::Conv::Aapcs64, &|_| false).unwrap();
        let word = |at: u32| u32::from_le_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        // stp x29, x30, [sp, #-16]!; mov x29, sp.
        assert_eq!((word(0), word(4)), (PUSH_FP_LR, 0x9100_03fd));
        let prologue =
            [(4, Cfi::DefCfaOffset(16)), (4, Cfi::Saved(29, 16)), (4, Cfi::Saved(30, 8)), (8, Cfi::DefCfaRegister(29))];
        assert_eq!(u.cfi[..4], prologue);
        // v1 and v2 live across the calls, in x19 to x28: saved by `stp
        // xA, xB, [sp, #offset]` (or `str xN` for one) just before their
        // rules, at an address that is this many bytes below the frame
        // address.
        let saved: Vec<(u32, u8, u32)> = u.cfi[4..]
            .iter()
            .map_while(|&(at, c)| match c {
                Cfi::Saved(r, below) => Some((at, r, below)),
                _ => None,
            })
            .collect();
        assert!(saved.len() >= 2, "{:?}", u.cfi);
        let size = (word(8) >> 10) & 0xfff;
        assert_eq!(word(8) & 0xffc0_03ff, 0xd100_03ff, "sub sp, sp, #size");
        let mut pairs = 0;
        for &(at, r, below) in &saved {
            let store = word(at - 4);
            assert!((19..=28).contains(&r));
            let off = if store & 0xffc0_03e0 == 0xa900_03e0 {
                let (a, b, k) = (store & 31, (store >> 10) & 31, (store >> 15) & 0x7f);
                assert!(r as u32 == a || r as u32 == b, "stp x{a}, x{b}, [sp, #offset] saves x{r}");
                pairs += 1;
                8 * k + if r as u32 == b { 8 } else { 0 }
            } else {
                assert_eq!(store & 0xffc0_03ff, 0xf900_03e0 | r as u32, "str x{r}, [sp, #offset]");
                8 * ((store >> 10) & 0xfff)
            };
            assert_eq!(below, 16 + size - off);
        }
        assert!(pairs >= 2, "{:?}", u.cfi);
        // The two epilogues: the registers are back before `mov sp, x29`,
        // the frame address is sp after `ldp x29, x30, [sp], #16`; the
        // rules of before come back after `ret`, unless the function ends
        // there.
        let mut rest = &u.cfi[4 + saved.len()..];
        let mut epilogues = 0;
        while !rest.is_empty() {
            let last = rest[0].1 != Cfi::Remember;
            let at = rest[0].0;
            assert_eq!((word(at), word(at + 4), word(at + 8)), (0x9100_03bf, POP_FP_LR, RET));
            assert_eq!(last, at as usize + 12 == compiled.code.len());
            let mut want = if last { vec![] } else { vec![(at, Cfi::Remember)] };
            want.extend(saved.iter().map(|s| (at, Cfi::Restored(s.1))));
            want.extend([Cfi::DefCfa(31, 0), Cfi::Restored(29), Cfi::Restored(30)].map(|c| (at + 8, c)));
            if !last {
                want.push((at + 12, Cfi::Restore));
            }
            assert_eq!(rest[..want.len()], want);
            rest = &rest[want.len()..];
            epilogues += 1;
        }
        assert_eq!(epilogues, 2);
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
        big.push(Inst::Ret { rets: vec![] });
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
        // A frame (x29 and x30) without registers saved; the second with
        // its data.
        assert_eq!((word(8), word(12)), (obj.functions[0].code.len() as u32, 0x0400_0000));
        assert_eq!(word(44) & 0xff00_0000, 0x4400_0000);
        m.functions.pop();
        let obj = A64.compile_for(&m, Os::Macos).unwrap();
        assert_eq!(obj.data.len(), 1);
    }
}
