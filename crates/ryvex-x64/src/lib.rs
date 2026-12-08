//! The x86-64 backend of RYVEX: the System V calling convention, machine code
//! written byte by byte, ELF objects and executables without any other tool;
//! and what macOS changes to it (see [`darwin`]).

pub mod darwin;
pub mod inst;
pub mod lower;
pub mod win64;

use inst::*;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Os, Result};
use ryvex_ir::{Function, Linkage, Module};
use std::collections::HashSet;

pub struct X64;

/// What the allocator may use: values that live across calls go to rbx and
/// r12 to r15; r10 and r11, xmm14 and xmm15 are kept for values in memory.
struct Regs;

const INT_REGS: [u8; 12] = [RAX, RCX, RDX, RSI, RDI, R8, R9, RBX, R12, R13, R14, R15];
const FLOAT_REGS: [u8; 14] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29];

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
            Class::Int => [R10, R11],
            Class::Float => [30, 31],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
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

/// As [`compile_function_in`]; `rewrite` changes the instructions selected
/// before registers are allocated, for what another system wants.
fn compile_function_with(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    rewrite: &dyn Fn(&mut lower::Lowered),
) -> Result<CompiledFunction> {
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, defined);
    rewrite(&mut lowered);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The frame, below rbp: saved registers, slots, spills; the outgoing
    // arguments at the bottom.
    // A function of the Swift convention gives its error back in r12.
    let saved: Vec<u8> = CALLEE_SAVED
        .iter()
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0 && !(f.conv == ryvex_ir::Conv::Swift && r == R12))
        .collect();
    let mut off = -8 * saved.len() as i32;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off -= size as i32;
        off &= !(align.clamp(1, 16) as i32 - 1);
        slot_offsets.push(off);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    let size = ((-off) as u32 + lowered.outgoing).next_multiple_of(16);
    let frame = Frame { slot_offsets, spill_base, saved, size };

    let mut asm = Asm::new(lowered.code.blocks.len());
    // Prologue: push rbp; mov rbp, rsp; sub rsp, size; save registers.
    asm.code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    if frame.size > 0 {
        asm.emit(
            &Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: regalloc::Reg::phys(RSP), imm: frame.size as i32 },
            &frame,
            None,
        );
    }
    for (i, &r) in frame.saved.iter().enumerate() {
        asm.emit(
            &Inst::Store {
                s: Size::Q,
                src: regalloc::Reg::phys(r),
                base: regalloc::Reg::phys(RBP),
                off: -8 * (i as i32 + 1),
            },
            &frame,
            None,
        );
    }
    for (bi, block) in lowered.code.blocks.iter().enumerate() {
        asm.block_at[bi] = asm.code.len();
        let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
        for inst in &block.insts {
            asm.emit(inst, &frame, next);
        }
    }
    asm.finish();
    Ok(CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 })
}

/// The symbols a module defines, functions and data.
pub fn defined_symbols(module: &Module) -> HashSet<&str> {
    module.functions.iter().map(|f| f.name.as_str()).chain(module.data.iter().map(|d| d.name.as_str())).collect()
}

impl Backend for X64 {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        let defined = defined_symbols(module);
        let functions = module
            .functions
            .iter()
            .map(|f| compile_function_in(f, &|name| defined.contains(name)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Object { arch: Arch::X86_64, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
    }

    fn compile_for(&self, module: &Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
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
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = X64.compile(&module)?;
    obj.functions.insert(0, start(returns));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
