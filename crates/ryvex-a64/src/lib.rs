//! The AArch64 backend of RYVEX: the AAPCS64 calling convention, machine code
//! written word by word, ELF objects and executables without any other tool.

pub mod inst;
pub mod lower;

use inst::*;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, RelocKind, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct A64;

/// What the allocator may use: values that live across calls go to x19 to
/// x28 and d8 to d15. x16 and x17, v30 and v31 are kept for values in memory;
/// x15 for the assembler; x18 is the platform's.
struct Regs;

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

/// Compiles one function.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The frame, from sp up: outgoing arguments, spills, slots, saved
    // registers; then x29 and x30.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    let spill_base = lowered.outgoing;
    let mut off = spill_base + 8 * alloc.spill_slots;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off = off.next_multiple_of(align.clamp(1, 16));
        slot_offsets.push(off);
        off += size;
    }
    let save_base = off.next_multiple_of(8);
    let size = (save_base + 8 * saved.len() as u32).next_multiple_of(16);
    let frame = Frame { slot_offsets, spill_base, saved, save_base, size };

    let mut asm = Asm::new(lowered.code.blocks.len());
    // Prologue: stp x29, x30, [sp, #-16]!; mov x29, sp; sub sp, sp, size;
    // save registers.
    asm.w(PUSH_FP_LR);
    asm.w(add_imm(true, false, FP as u32, SP as u32, 0, false));
    if frame.size > 0 {
        asm.add_any(true, SP as u32, SP as u32, frame.size as u64);
    }
    for (i, &r) in frame.saved.iter().enumerate() {
        let (m, rt) = if r >= V0 { (Mem::D, (r - V0) as u32) } else { (Mem::X, r as u32) };
        asm.mem(m, false, rt, SP as u32, frame.save_base as i64 + 8 * i as i64);
    }
    for (bi, block) in lowered.code.blocks.iter().enumerate() {
        asm.block_at[bi] = asm.code.len();
        let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
        for inst in &block.insts {
            asm.emit(inst, &frame, next);
        }
    }
    asm.finish().map_err(|e| ryvex_codegen::Error(format!("@{}: {e}", f.name)))?;
    Ok(CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 })
}

impl Backend for A64 {
    fn arch(&self) -> Arch {
        Arch::Aarch64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        let functions = module.functions.iter().map(compile_function).collect::<Result<Vec<_>>>()?;
        Ok(Object { arch: Arch::Aarch64, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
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
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
