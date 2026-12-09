//! The LoongArch64 backend of RYVEX (LA64 with single and double floats):
//! the LP64D calling convention, machine code written word by word, ELF
//! objects and executables without any other tool.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Signatures;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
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
            Class::Float => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [T5, T6],
            Class::Float => [FT0 + 13, FT0 + 14],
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
    compile(f, &Signatures::new(), 0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile(f, &signatures(module), 0)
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
    compile(f, &Signatures::new(), first_form)
}

fn compile(f: &Function, signatures: &Signatures, first_form: u8) -> Result<CompiledFunction> {
    if f.uses_swift() {
        return Err(ryvex_codegen::Error(format!(
            "@{}: the Swift convention is compiled for x86-64 only, not for LoongArch",
            f.name
        )));
    }
    ryvex_codegen::unwind::refuse(f, "LoongArch")?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, signatures);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The frame, below fp (the stack pointer at the entry): ra, the caller's
    // fp, saved registers, slots, spills; the outgoing arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    let mut off = -16 - 8 * saved.len() as i32;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off -= size as i32;
        off &= !(slot_align(size, align) as i32 - 1);
        slot_offsets.push(off);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    let size = ((-off) as u32 + lowered.outgoing).next_multiple_of(16);
    let frame = Frame { slot_offsets, spill_base, saved, size };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(lowered.code.blocks.len(), forms, first_form.min(2));
        // Prologue.
        asm.addi(SP, SP, -16);
        asm.store_w(Width::X, RA, SP, 8);
        asm.store_w(Width::X, FP, SP, 0);
        asm.addi(FP, SP, 16);
        asm.sub_sp(frame.size as i64 - 16);
        for (i, &r) in frame.saved.iter().enumerate() {
            let w = if r >= F0 { Width::D } else { Width::X };
            asm.store_w(w, r, FP, Frame::saved_offset(i));
        }
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
            for inst in &block.insts {
                asm.emit(inst, &frame, next);
            }
        }
        match asm.finish() {
            Ok(()) => {
                return Ok(CompiledFunction {
                    name: f.name.clone(),
                    linkage: f.linkage,
                    code: asm.code,
                    relocs: asm.relocs,
                    align: 4,
                });
            }
            Err(longer) => forms = longer,
        }
    }
}

impl Backend for La64 {
    fn arch(&self) -> Arch {
        Arch::Loongarch64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        let signatures = signatures(module);
        let functions = module.functions.iter().map(|f| compile(f, &signatures, 0)).collect::<Result<Vec<_>>>()?;
        Ok(Object { arch: Arch::Loongarch64, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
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
    CompiledFunction { name: "_start".into(), linkage: Linkage::Export, code: asm.code, relocs: asm.relocs, align: 4 }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = La64.compile(&module)?;
    obj.functions.insert(0, start(returns));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
