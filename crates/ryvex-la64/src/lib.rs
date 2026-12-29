//! The LoongArch64 backend of RYVEX (LA64 with single and double floats):
//! the LP64D calling convention, machine code written word by word, ELF
//! objects and executables without any other tool.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, whose address is that of a `pcaddu12i` plus an offset.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Signatures;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct La64;

/// What the allocator may use: values that live across calls go to s0 to s8
/// and fs0 to fs7; t5 and t6, ft13 and ft14 are kept for values in memory,
/// t7, t8 and ft15 for pseudo-instructions and far addresses.
struct Regs;

const INT_REGS: [u8; 22] = {
    let mut r = [0u8; 22];
    let mut i = 0;
    // t0 to t4, a0 to a7, then s0 to s8: the saved ones last.
    while i < 5 {
        r[i] = T0 + i as u8;
        i += 1;
    }
    while i < 13 {
        r[i] = A0 + (i - 5) as u8;
        i += 1;
    }
    while i < 22 {
        r[i] = S0 + (i - 13) as u8;
        i += 1;
    }
    r
};

const FLOAT_REGS: [u8; 29] = {
    let mut r = [0u8; 29];
    let mut i = 0;
    // ft0 to ft12, fa0 to fa7, then fs0 to fs7: the saved ones last.
    while i < 13 {
        r[i] = FT0 + i as u8;
        i += 1;
    }
    while i < 21 {
        r[i] = FA0 + (i - 13) as u8;
        i += 1;
    }
    while i < 29 {
        r[i] = FS0 + (i - 21) as u8;
        i += 1;
    }
    r
};

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int => &INT_REGS,
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [T5, T6],
            Class::Float | Class::Vector | Class::Wide => [FT0 + 13, FT0 + 14],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::StoreFrame { w, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::LoadFrame { w, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles one function on its own: its calls read the results they name,
/// taken to be all those of the callee.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &Signatures::new(), 0, &|_| false)?.0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &signatures(module), 0, &|_| false)?.0)
}

fn signatures(module: &Module) -> Signatures<'_> {
    module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect()
}

/// Compiles one function, every jump between blocks starting in the form
/// `first_form` rather than in the shortest: 1 for an inverted branch over a
/// `b`, 2 for `pcaddu18i` + `jirl`, the form of functions beyond 128 MiB. For
/// tests of the long forms on functions of an ordinary size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    Ok(compile(f, &Signatures::new(), first_form, &|_| false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules that find the frame of its caller at each instruction of the
/// prologue and of the epilogues, its calls and its landing blocks.
///
/// The frame address (CFA) is sp on entry, sp + 16 after the first
/// instruction, then fp until the epilogue: the body may move sp as it
/// likes. ra and fp are saved at CFA - 8 and CFA - 16, the other registers
/// below, from the instruction after the one that writes each.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile(
    f: &Function,
    signatures: &Signatures,
    first_form: u8,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "LoongArch64", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The roundings of floats the processor has no instruction for (`frint`
    // rounds in the mode of the processor: `fnearest` in the default one).
    let f =
        &*ryvex_codegen::rounding::expand(f, &|op, _| matches!(op, ryvex_ir::UnOp::FNearest | ryvex_ir::UnOp::FRint));
    ryvex_codegen::results::refuse_convs(f, "LoongArch", &[])?;
    ryvex_codegen::results::refuse(f, "LoongArch64", |types, _| lower::result_regs(types).is_some())?;
    let prepared = Prepared::for_arch(f, Arch::Loongarch64);
    let mut lowered = lower::lower(&prepared, signatures);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The frame, below fp (the stack pointer at the entry): ra, the caller's
    // fp, saved registers, slots, spills; the outgoing arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    // fp is aligned to 16 (the stack pointer of the entry, less the home of
    // the variable arguments, a multiple of 16): a slot aligned beyond has
    // its address rounded in the bytes it keeps.
    overalign::check_frame(
        "LoongArch64",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -16 - 8 * saved.len() as i32;
    let mut slot_offsets = vec![];
    let mut slot_places = vec![];
    for &(size, align) in &lowered.slots {
        let place = overalign::place(size, slot_align(size, align), 16);
        off -= place.bytes as i32;
        off &= !(place.align as i32 - 1);
        slot_offsets.push(off);
        slot_places.push(place);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    // Memory taken from the stack is above the outgoing arguments, which
    // keep sp aligned to 16.
    let outgoing = if f.uses_dynamic_stack() { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let size = ((-off) as u32 + outgoing).next_multiple_of(16);
    let home = f.stack_args().unwrap_or(0).next_multiple_of(16);
    let bare = regalloc::bare(&lowered.code, f, Inst::framed) && saved.is_empty() && lowered.slots.is_empty();
    let frame = Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home, bare };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(lowered.code.blocks.len(), forms, first_form.min(2));
        asm.unwind = Unwind::of(&prepared.func);
        if !frame.bare {
            // Prologue.
            let (home, top) = (frame.home, 16 + frame.home);
            asm.addi(SP, SP, -(top as i32));
            asm.rule(Cfi::DefCfaOffset(top));
            asm.store_w(Width::X, RA, SP, 8);
            asm.rule(Cfi::Saved(RA, 8 + home));
            asm.store_w(Width::X, FP, SP, 0);
            asm.rule(Cfi::Saved(FP, top));
            asm.addi(FP, SP, 16);
            asm.rule(Cfi::DefCfa(FP, home));
            asm.sub_sp(frame.size as i64 - 16);
            for (i, &r) in frame.saved.iter().enumerate() {
                let w = if r >= F0 { Width::D } else { Width::X };
                asm.store_w(w, r, FP, Frame::saved_offset(i));
                asm.rule(Cfi::Saved(r, home + (-Frame::saved_offset(i)) as u32));
            }
        }
        let mut map = Recorder::new();
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1..skipped.len()).find(|&b| !skipped[b]);
            if skipped[bi] {
                continue;
            }
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        match asm.finish() {
            Ok(()) => {
                // The values are in their registers (the numbers of DWARF:
                // $r0 to $r31, then $f0 to $f31), or in their spill slots
                // below $fp.
                map.values(&lowered.values, &alloc, |_, at| match at {
                    regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                    regalloc::Location::Slot(k) => Some(Loc::Mem(FP as u16, frame.offset(FrameRef::Spill(k)))),
                });
                // The slots of the IR, at their place below fp, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, FP as u16, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                map.frame(Arch::Loongarch64, &asm.unwind.cfi);
                map.report(&f.name, asm.code.len());
                // The landing blocks, now that they have their place.
                let mut unwind = std::mem::take(&mut asm.unwind);
                unwind.finish(asm.code.len());
                for (bi, &b) in prepared.order.iter().enumerate() {
                    let func = &prepared.func;
                    let first = func.block(b).insts.first().map(|&v| func.inst(v));
                    let Some(ryvex_ir::Inst::LandingPad { cleanup, clauses }) = first else {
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
                    align: 4,
                    thumb: false,
                };
                return Ok((compiled, unwind));
            }
            Err(longer) => forms = longer,
        }
    }
}

impl Backend for La64 {
    fn arch(&self) -> Arch {
        Arch::Loongarch64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table: a `pcalau12i` to the page of its entry
    /// (`R_LARCH_GOT_PC_HI20`) and an `ld.d` (`R_LARCH_GOT_PC_LO12`); code
    /// for a fixed address does for what the module does not define
    /// ([`ryvex_codegen::pic::through_got_of_loongarch`]).
    /// Calls are `bl` (`R_LARCH_B26`), which the linker sends through the
    /// PLT where it must.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let signatures = signatures(module);
        let got = ryvex_codegen::pic::through_got_of_loongarch(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "loongarch64-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::Loongarch64)
            .map(|f| reuse.unwinding(f, || compile(f, &signatures, 0, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::Loongarch64, &functions, &unwind)?);
        // The atomic operations it calls.
        let mut functions = functions;
        functions.extend(helpers::atomics(module));
        // And the addresses of the thread-local variables it reaches.
        functions.extend(helpers::tls_functions(module));
        Ok(Object::of(module, Arch::Loongarch64, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    asm.load_w(Width::X, A0, SP, 0); // ld.d a0, sp, 0: argc
    asm.addi(A1, SP, 8); // argv
    // The stack pointer on a multiple of 16.
    asm.alu_imm(ImmOp::SrliD, SP, SP, 4);
    asm.alu_imm(ImmOp::SlliD, SP, SP, 4);
    asm.mv(FP, ZERO); // no caller frame
    asm.call("main");
    if !main_returns {
        asm.mv(A0, ZERO);
    }
    asm.alu_imm(ImmOp::Ori, A7, ZERO, 94); // exit_group
    asm.word(SYSCALL);
    asm.word(BREAK);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: asm.relocs,
        align: 4,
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
    let mut obj = La64.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::Clause;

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

    /// A variadic function: the 64 bytes at the bottom of its frame hold
    /// its register arguments, below those of the stack. Two of its values
    /// live across a call, in saved registers.
    const VARIADIC: &str = "fn @variadic(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = stackargs 64
  store v1, v2
  v3:i64 = call @first(v0)
  v4:i64 = add v3, v0
  v5:i64 = add v4, v1
  ret v5
}";

    /// The rule of each register the prologue of a variadic function saves
    /// is where its store puts it: the frame address (CFA) is 64 bytes above
    /// fp there.
    #[test]
    fn the_saved_registers_of_a_variadic_function() {
        let f = ryvex_ir::parse::function(VARIADIC).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, &Signatures::new(), 0, &|_| false).unwrap();
        assert_eq!(u.cfi[3], (16, Cfi::DefCfa(FP, 64)));
        let mut saved = 0;
        for &(at, rule) in &u.cfi[4..] {
            let Cfi::Saved(r, below) = rule else { break };
            // `st.d r, fp, si12`, just before the rule.
            let w = u32::from_le_bytes(compiled.code[at as usize - 4..at as usize].try_into().unwrap());
            assert_eq!((w >> 22, (w >> 5) & 31, w & 31), (0x0a7, FP as u32, r as u32));
            let offset = ((w >> 10) & 0xfff) as i32;
            assert_eq!((offset << 20) >> 20, 64 - below as i32, "register {r}");
            saved += 1;
        }
        assert!(saved >= 2, "{:?}", u.cfi);
    }

    /// What the unwinder is told of a function: the rules of the prologue
    /// after each of its instructions, every call (`bl`) in the order of the
    /// code, the one that may unwind with its landing block, which lies
    /// between it and the next call. `tests/unwind.rs` checks the rules of
    /// every instruction against the code.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, &Signatures::new(), 0, &|_| false).unwrap();
        let word = |at: u32| u32::from_le_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        let prologue =
            [(4, Cfi::DefCfaOffset(16)), (8, Cfi::Saved(RA, 8)), (12, Cfi::Saved(FP, 16)), (16, Cfi::DefCfa(FP, 0))];
        assert_eq!(u.cfi[..4], prologue);
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((word(c.start) & 0xfc00_0000, c.end), (0x5400_0000, c.start + 4));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert_eq!((u.pads[0].cleanup, &u.pads[0].clauses[..]), (true, &[Clause::Catch(None)][..]));
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at < u.calls[1].start, "{:?}", u.pads);
        assert_eq!(u.personality.as_deref(), Some("__gxx_personality_v0"));
    }

    /// The `i32` of C come extended, those of the others are extended here.
    #[test]
    fn words_of_c_are_extended_already() {
        use ryvex_codegen::cpu::{Features, with};
        let alone = "fn @f(i32) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:i64 = sext v0\n  ret v1\n}";
        let result = "fn @f() -> i64 {\nb0:\n  v0:i32 = call @g()\n  v1:i64 = sext v0\n  ret v1\n}";
        let apart = alone.replace("i64 {", "i64 cpu \"baseline\" {");
        let extended = |text: &str| {
            let code = compile_function(&ryvex_ir::parse::function(text).unwrap()).unwrap().code;
            let words = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
            // slli.w rd, rj, 0
            words.filter(|w| w >> 10 == 0x0040_8000 >> 10).count()
        };
        assert_eq!([alone, result, &apart].map(extended), [1, 1, 1]);
        with(Features::EXTENDED_WORDS, || assert_eq!([alone, result, &apart].map(extended), [0, 0, 1]));
    }

    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = La64.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
    }
}
