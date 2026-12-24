//! The RISC-V 64 backend of RYVEX (RV64IMAFD, without compressed
//! instructions): the LP64D calling convention, machine code written word by
//! word, ELF objects and executables without any other tool.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, whose address is that of an `auipc` plus an offset.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct Rv64;

/// What the allocator may use: values that live across calls go to s1 to
/// s11 and fs0 to fs11; t5 and t6, ft10 and ft11 are kept for values in
/// memory, t3 and t4 for pseudo-instructions and far addresses.
struct Regs;

/// What RISC-V wants of its accesses: each aligned on its size. One that
/// only hints its alignment (the `memarg` of WebAssembly) is taken whole:
/// Linux takes a misaligned access, slowly, and an aligned one is the
/// rule, as Cranelift has it.
const UNALIGNED: ryvex_codegen::unaligned::Target = ryvex_codegen::unaligned::Target {
    order: ryvex_ir::ByteOrder::Little,
    ptr: 8,
    int_most: 8,
    float_most: 8,
    hints: false,
};

const INT_REGS: [u8; 22] = [
    T0,
    T1,
    T2,
    A0,
    A0 + 1,
    A0 + 2,
    A0 + 3,
    A0 + 4,
    A0 + 5,
    A0 + 6,
    A0 + 7,
    S1,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
];

const FLOAT_REGS: [u8; 30] = {
    let mut r = [0u8; 30];
    let mut i = 0;
    while i < 30 {
        r[i] = F0 + i as u8;
        i += 1;
    }
    // ft0 to ft7, ft8, ft9, fa0 to fa7, then fs0 to fs11: the saved ones last.
    [
        r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[28], r[29], r[10], r[11], r[12], r[13], r[14], r[15], r[16],
        r[17], r[8], r[9], r[18], r[19], r[20], r[21], r[22], r[23], r[24], r[25], r[26], r[27],
    ]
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
            Class::Float | Class::Vector | Class::Wide => [F0 + 30, F0 + 31],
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

/// Compiles one function.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, &|_| false)?.0)
}

/// As [`compile_function`]; also gives what the unwinder needs to know of
/// the function: the rules that find the frame of its caller at each
/// instruction of the prologue and of the epilogues, its calls and its
/// landing blocks.
///
/// The frame address (CFA) is sp on entry, sp + 16 after the first
/// instruction, then s0 until the epilogue: the body may move sp as it
/// likes. ra and s0 are saved at CFA - 8 and CFA - 16, the other registers
/// below, from the instruction after the one that writes each.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile_function_unwind(f: &Function, got: &dyn Fn(&str) -> bool) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "RISC-V 64", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The accesses the IR knows to be misaligned, split as clang splits
    // them without `+unaligned-scalar-mem` (Linux emulates them, slowly).
    let f = &*ryvex_codegen::unaligned::expand(f, UNALIGNED);
    // The operations on bits, which the base processor has no instruction for.
    let f = &*ryvex_codegen::bits::expand(f, false, &|_, _| false);
    // The roundings of floats the processor has no instruction for (none).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| false);
    if f.uses_swift() {
        return Err(ryvex_codegen::Error(format!(
            "@{}: the Swift convention is compiled for x86-64 only, not for RISC-V",
            f.name
        )));
    }
    ryvex_codegen::results::refuse(f, "RISC-V 64", |types, _| lower::result_regs(types).is_some())?;
    let prepared = Prepared::for_arch(f, Arch::Riscv64);
    let mut lowered = lower::lower(&prepared);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The frame, below s0 (the stack pointer at the entry): ra, the caller's
    // s0, saved registers, slots, spills; the outgoing arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    // s0 is aligned to 16 (the stack pointer of the entry, less the home of
    // the variable arguments, a multiple of 16): a slot aligned beyond has
    // its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the first below
    // them, above the other slots.
    overalign::check_frame(
        "RISC-V 64",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -16 - 8 * saved.len() as i32;
    let slot_places: Vec<_> = lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
    let mut slot_offsets = vec![0; slot_places.len()];
    let values = ryvex_codegen::stack_protector::slot_values(&lowered.slot_values);
    for i in ryvex_codegen::stack_protector::slot_order(&prepared.func, &values, false) {
        let place = &slot_places[i];
        off -= place.bytes as i32;
        off &= !(place.align as i32 - 1);
        slot_offsets[i] = off;
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    // Memory taken from the stack is above the outgoing arguments, which
    // keep sp aligned to 16.
    let outgoing = if f.uses_dynamic_stack() { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let size = ((-off) as u32 + outgoing).next_multiple_of(16);
    let home = f.stack_args().unwrap_or(0).next_multiple_of(16);
    let frame = Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::new(lowered.code.blocks.len(), forms);
        asm.dynamic_rounding = f.strict_float;
        asm.unwind = Unwind::of(&prepared.func);
        // Prologue.
        asm.enter(frame.home);
        asm.sub_sp(frame.size as i64 - 16);
        for (i, &r) in frame.saved.iter().enumerate() {
            let w = if r >= F0 { Width::D } else { Width::X };
            asm.store_w(w, r, S0, Frame::saved_offset(i));
            asm.rule(Cfi::Saved(r, (-Frame::saved_offset(i)) as u32));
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
                // x0 to x31, then f0 to f31), or in their spill slots below s0.
                map.values(&lowered.values, &alloc, |_, at| match at {
                    regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                    regalloc::Location::Slot(k) => Some(Loc::Mem(S0 as u16, frame.offset(FrameRef::Spill(k)))),
                });
                // The slots of the IR, at their place below s0, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, S0 as u16, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                map.frame(Arch::Riscv64, &asm.unwind.cfi);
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

impl Backend for Rv64 {
    fn arch(&self) -> Arch {
        Arch::Riscv64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table: an `auipc` to its entry (`R_RISCV_GOT_HI20`) and an `ld`.
    /// Calls are `R_RISCV_CALL_PLT` in every model.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let got = ryvex_codegen::pic::through_got_of(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "riscv64-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = module
            .functions
            .iter()
            .map(|f| reuse.unwinding(f, || compile_function_unwind(f, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::Riscv64, &functions, &unwind)?);
        // The addresses of the thread-local variables it reaches.
        let mut functions = functions;
        functions.extend(helpers::tls_functions(module));
        // The atomic operations it calls.
        functions.extend(helpers::atomics(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(helpers::stack_guard());
        }
        Ok(Object::of(module, Arch::Riscv64, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    asm.load_w(Width::X, A0, SP, 0); // ld a0, 0(sp): argc
    asm.addi(A1, SP, 8); // argv
    asm.word(enc_i(0x13, SP, 7, SP, -16)); // andi sp, sp, -16
    asm.addi(S0, ZERO, 0); // no caller frame
    let call_at = asm.code.len() as u32;
    asm.word(enc_u(0x17, RA, 0)); // auipc ra, 0
    asm.word(enc_i(0x67, RA, 0, RA, 0)); // jalr ra, 0(ra)
    if !main_returns {
        asm.addi(A0, ZERO, 0);
    }
    asm.addi(A7, ZERO, 94); // exit_group
    asm.word(ECALL);
    asm.word(UNIMP);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: vec![ryvex_codegen::CodeReloc {
            offset: call_at,
            kind: ryvex_codegen::RelocKind::RvCall,
            symbol: "main".into(),
            addend: 0,
        }],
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
    let mut obj = Rv64.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    /// call has its instructions, the call that may unwind has its landing
    /// block.
    #[test]
    fn the_rules_follow_the_code() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile_function_unwind(&f, &|_| false).unwrap();
        let word = |at: u32| u32::from_le_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        // addi sp, sp, -16; sd ra, 8(sp); sd s0, 0(sp); addi s0, sp, 16.
        assert_eq!([word(0), word(4), word(8), word(12)], [0xff01_0113, 0x0011_3423, 0x0081_3023, 0x0101_0413]);
        let prologue =
            [(4, Cfi::DefCfaOffset(16)), (8, Cfi::Saved(1, 8)), (12, Cfi::Saved(8, 16)), (16, Cfi::DefCfa(8, 0))];
        assert_eq!(u.cfi[..4], prologue);
        // v1 and v2 live across the calls, in registers the callee keeps:
        // each saved by `sd reg, -below(s0)` just before its rule.
        let saved: Vec<(u32, u8, u32)> = u.cfi[4..]
            .iter()
            .map_while(|&(at, c)| match c {
                Cfi::Saved(r, below) => Some((at, r, below)),
                _ => None,
            })
            .collect();
        assert!(saved.len() >= 2, "{:?}", u.cfi);
        for (n, &(at, r, below)) in saved.iter().enumerate() {
            let store = word(at - 4);
            let offset = ((store as i32) >> 25 << 5) | ((store >> 7) & 31) as i32;
            assert_eq!(
                (store & 0x7f, (store >> 12) & 7, (store >> 15) & 31, (store >> 20) & 31),
                (0x23, 3, 8, r as u32)
            );
            assert_eq!((below, -offset), (24 + 8 * n as u32, 24 + 8 * n as i32));
        }
        // The two epilogues, rule by rule: ra back, the frame address in
        // t3 while s0 is read back, then in sp; the rules of before come
        // back after `ret`, unless the function ends there.
        let mut rest = &u.cfi[4 + saved.len()..];
        let mut epilogues = 0;
        while !rest.is_empty() {
            let at = rest[0].0;
            // ld ra, -8(s0); mv t3, s0; ld s0, -16(t3); mv sp, t3; ret.
            let code = [word(at), word(at + 4), word(at + 8), word(at + 12), word(at + 16)];
            assert_eq!(code, [0xff84_3083, 0x0004_0e13, 0xff0e_3403, 0x000e_0113, 0x0000_8067]);
            let last = at as usize + 20 == compiled.code.len();
            let mut want = vec![(at, Cfi::Remember)];
            want.extend(saved.iter().map(|s| (at, Cfi::Restored(s.1))));
            want.extend([
                (at + 4, Cfi::Restored(1)),
                (at + 8, Cfi::DefCfaRegister(28)),
                (at + 12, Cfi::Restored(8)),
                (at + 16, Cfi::DefCfa(2, 0)),
                (at + 20, Cfi::Restore),
            ]);
            if last {
                want.remove(0);
                want.pop();
            }
            assert_eq!(rest[..want.len()], want);
            rest = &rest[want.len()..];
            epilogues += 1;
        }
        assert_eq!(epilogues, 2);
        // The calls, in the order of the code: auipc ra; jalr ra.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((word(c.start), word(c.start + 4), c.end), (0x0000_0097, 0x0000_80e7, c.start + 8));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at < u.calls[1].start, "{:?}", u.pads);
    }

    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = Rv64.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
    }
}
