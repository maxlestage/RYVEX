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
pub mod windows;

use inst::*;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, Os, RelocKind, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct A64;

/// What the allocator may use: values that live across calls go to x19 to
/// x28 and d8 to d15. x16 and x17, v30 and v31 are kept for values in memory;
/// x15 for the assembler; x18 is the platform's.
pub(crate) struct Regs;

const INT_REGS: [u8; 25] = [9, 10, 11, 12, 13, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28];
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
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [IP0, IP1],
            Class::Float => [V0 + 30, V0 + 31],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles one function, for Linux.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_for(f, lower::Conv::Aapcs64)
}

/// Compiles one function with the calling convention of a system.
pub fn compile_function_for(f: &Function, conv: lower::Conv) -> Result<CompiledFunction> {
    if !matches!(conv, lower::Conv::Aapcs64) {
        ryvex_codegen::unwind::refuse(f, "macOS")?;
    }
    Ok(compile_function_unwind(f, conv, &|_| false)?.0)
}

/// As [`compile_function_for`]; also gives what the unwinder of Linux
/// needs to know of the function: the rules that find the frame of its
/// caller at each instruction of the prologue and of the epilogues, its
/// calls and its landing blocks.
///
/// The frame address (CFA) is sp on entry, sp + 16 after `stp x29, x30`,
/// then x29 + 16 until the epilogue: the body may move sp as it likes. x29
/// and x30 are saved at CFA - 16 and CFA - 8, the other registers below,
/// from the instruction after the one that writes each.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile_function_unwind(
    f: &Function,
    conv: lower::Conv,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    if f.uses_swift() {
        return Err(ryvex_codegen::Error(format!(
            "@{}: the Swift convention is compiled for x86-64 only, not for AArch64",
            f.name
        )));
    }
    ryvex_codegen::results::refuse(f, "AArch64", |types, _| lower::result_regs(types).is_some())?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, conv);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::AddrSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::AddrGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The frame, from sp up: outgoing arguments, spills, slots, saved
    // registers; then x29 and x30.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    // A function that moves sp keeps its outgoing arguments at sp, the
    // memory of its `alloca`s above them, and its frame from x29.
    let fp_based = f.uses_dynamic_stack();
    let outgoing = if fp_based { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let spill_base = outgoing;
    let mut off = spill_base + 8 * alloc.spill_slots;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off = off.next_multiple_of(align.clamp(1, 16));
        slot_offsets.push(off);
        off += size;
    }
    let save_base = off.next_multiple_of(8);
    let size = (save_base + 8 * saved.len() as u32).next_multiple_of(16);
    let frame =
        Frame { slot_offsets, spill_base, saved, save_base, size, args_at: 16, epilogue: None, fp_based, outgoing };

    let mut asm = Asm::new(lowered.code.blocks.len());
    asm.unwind = Unwind::of(&prepared.func);
    // Prologue: stp x29, x30, [sp, #-16]!; mov x29, sp; sub sp, sp, size;
    // save registers.
    asm.w(PUSH_FP_LR);
    asm.unwind.cfi.extend([Cfi::DefCfaOffset(16), Cfi::Saved(FP, 16), Cfi::Saved(LR, 8)].map(|c| (4, c)));
    asm.w(add_imm(true, false, FP as u32, SP as u32, 0, false));
    asm.unwind.cfi.push((8, Cfi::DefCfaRegister(FP)));
    if frame.size > 0 {
        asm.add_any(true, SP as u32, SP as u32, frame.size as u64);
    }
    for (i, &r) in frame.saved.iter().enumerate() {
        let (m, rt) = if r >= V0 { (Mem::D, (r - V0) as u32) } else { (Mem::X, r as u32) };
        asm.mem(m, false, rt, SP as u32, frame.save_base as i64 + 8 * i as i64);
        let below = 16 + frame.size - frame.save_base - 8 * i as u32;
        asm.unwind.cfi.push((asm.code.len() as u32, Cfi::Saved(dwarf(r), below)));
    }
    let mut map = Recorder::new();
    for (bi, block) in lowered.code.blocks.iter().enumerate() {
        asm.block_at[bi] = asm.code.len();
        let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
        for (i, inst) in block.insts.iter().enumerate() {
            map.at(block, i, asm.code.len());
            asm.emit(inst, &frame, next);
        }
        map.at(block, block.insts.len(), asm.code.len());
    }
    asm.finish().map_err(|e| ryvex_codegen::Error(format!("@{}: {e}", f.name)))?;
    // The values are in their registers, or in their spill slots above sp.
    map.values(&lowered.values, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => {
            let (base, off) = frame.place(FrameRef::Spill(k));
            Some(Loc::Mem(dwarf(base) as u16, i32::try_from(off).ok()?))
        }
    });
    // The slots of the IR, at their place above sp.
    map.slots(lowered.slot_values.iter().filter_map(|&(k, v)| {
        let (base, off) = frame.place(FrameRef::Slot(k));
        Some((v, Loc::Mem(dwarf(base) as u16, i32::try_from(off).ok()?)))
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
    let compiled =
        CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 };
    Ok((compiled, unwind))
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
        let position = ryvex_codegen::pic::current();
        let defined: std::collections::HashSet<&str> = module
            .functions
            .iter()
            .map(|f| f.name.as_str())
            .chain(module.data.iter().map(|d| d.name.as_str()))
            .collect();
        let local: std::collections::HashSet<&str> = module
            .functions
            .iter()
            .filter(|f| f.linkage == Linkage::Local)
            .map(|f| f.name.as_str())
            .chain(module.data.iter().filter(|d| d.linkage == Linkage::Local).map(|d| d.name.as_str()))
            .collect();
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
        Ok(Object { arch: Arch::Aarch64, os: Os::Linux, functions, data })
    }

    fn compile_for(&self, module: &Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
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
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = A64.compile(&module)?;
    obj.functions.insert(0, start(returns));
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
        let scratch = Regs.scratch(Class::Int);
        for reserved in [18, AT, IP0, IP1, FP, LR, SP] {
            assert!(!Regs.allocatable(Class::Int).contains(&reserved), "x{reserved}");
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
        // v1 and v2 live across the calls, in x19 to x28: each saved by
        // `str xN, [sp, #offset]` just before its rule, at an address that
        // is this many bytes below the frame address.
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
        for &(at, r, below) in &saved {
            let store = word(at - 4);
            assert!((19..=28).contains(&r));
            assert_eq!(store & 0xffc0_03ff, 0xf900_03e0 | r as u32, "str x{r}, [sp, #offset]");
            assert_eq!(below, 16 + size - 8 * ((store >> 10) & 0xfff));
        }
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

    /// The tables are for Linux: macOS has another format, which is not
    /// written, so a function that needs it is refused there.
    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = A64.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
        let err = A64.compile_for(&m, Os::Macos).unwrap_err().0;
        assert_eq!(
            err,
            "@guarded: unwinding is compiled for Linux on x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64, MIPS64, \
             s390x, SPARC64, i686 and ARMv7, and for Windows on x86-64, not for macOS"
        );
        m.functions.pop();
        assert!(A64.compile_for(&m, Os::Macos).unwrap().data.is_empty());
    }
}
