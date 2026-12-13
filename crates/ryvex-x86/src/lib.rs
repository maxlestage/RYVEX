//! The i686 backend of RYVEX: 32-bit x86 (the P6 generation, with SSE2),
//! the System V i386 calling convention, machine code written byte by byte,
//! ELF32 objects and static Linux executables without any other tool.
//!
//! # Why a crate apart from x86-64
//!
//! The two instruction sets share opcodes, but little of what a backend
//! writes: every instruction of the x86-64 encoder carries a REX prefix
//! choice and reaches data relative to rip, which 32-bit code has neither of;
//! there are 8 general registers, not 16, and only 4 of them have a low byte;
//! arguments go on the stack, floats come back in the x87 unit; a 64-bit
//! integer takes two registers. Instruction selection, the frame and the
//! encoder are all different, so they live here.
//!
//! # Values
//!
//! A `ptr` is a 32-bit address ([`ryvex_codegen::Arch::data_layout`] says
//! so to the optimizer and the interpreter): 4 bytes in memory, operations
//! modulo 2^32, never negative. An `i64` is a pair of registers, its low
//! half and its high half, which the instruction selection ([`lower`])
//! computes with `adc`, `sbb`, `shld`, `mul`...; its division calls functions
//! written in the IR ([`helpers`]), added to the module that needs them.
//! Floats are computed with SSE2, in the XMM registers.
//!
//! # The convention
//!
//! cdecl, as GCC and Clang have it on Linux: arguments on the stack, the
//! first at the lowest address, in words of 4 bytes (8 for `i64` and `f64`);
//! the result in eax, edx:eax for an `i64`, st0 for a float. eax, ecx, edx
//! and the XMM registers are the caller's to keep; ebx, ebp, esi and edi the
//! callee's. A function that returns through an address (`sret`) takes that
//! argument off the stack itself (`ret 4`). The stack is aligned to 16 bytes
//! at every call. Further results (the IR's `result`), which C does not
//! have, follow in the registers eax, edx, ecx left free, and in xmm0 to
//! xmm5 for floats and the integers that find no general register (the
//! 64 bits of an `i64` in one). Never on the stack: a caller that reads only
//! the first results of a call could not leave room for the others, so a
//! function whose results do not fit is refused (see
//! [`ryvex_codegen::results`]).
//!
//! # The frame
//!
//! esp stays where the prologue puts it: the frame is addressed from it, and
//! ebp is a register like the others. From esp up: the arguments of the
//! calls the function makes, 16 bytes of temporary area (for the floats that
//! go through the x87 unit), the slots, the spill slots; then the registers
//! saved by `push`, the return address, the arguments.
//!
//! # System requests
//!
//! `int 0x80`: `write`, `read`, `exit_group`, and the 64-bit time calls
//! (`clock_gettime64`, `clock_nanosleep_time64`), whose structure is the two
//! `i64` the IR writes and reads; `getrandom`.
//!
//! Neither the Swift convention nor unwinding is compiled for i686.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct I686;

/// What the allocator may use: values that live across calls go to ebx and
/// ebp; esi and edi, xmm6 and xmm7 are kept for values in memory.
struct Regs;

const INT_REGS: [u8; 5] = [EAX, ECX, EDX, EBX, EBP];
const FLOAT_REGS: [u8; 6] = [XMM0, XMM0 + 1, XMM0 + 2, XMM0 + 3, XMM0 + 4, XMM0 + 5];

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
            Class::Int => [ESI, EDI],
            Class::Float => [XMM0 + 6, XMM0 + 7],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let kind = if class == Class::Float { Kind::F64 } else { Kind::Int };
        Inst::StoreFrame { kind, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let kind = if class == Class::Float { Kind::F64 } else { Kind::Int };
        Inst::LoadFrame { kind, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles one function. A division of `i64` calls a function of
/// [`helpers`], which [`I686`] adds to the object of the module (a function
/// compiled alone must find it elsewhere).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    if f.uses_swift() {
        return Err(Error(format!("@{}: the Swift convention is compiled for x86-64 only, not for i686", f.name)));
    }
    ryvex_codegen::unwind::refuse(f, "i686")?;
    ryvex_codegen::results::refuse(f, "i686", |types, _| lower::result_locs(types).is_some())?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    // From esp up: outgoing arguments, the temporary area, slots, spills.
    let tmp = lowered.outgoing.next_multiple_of(16);
    let mut off = tmp + 16;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off = off.next_multiple_of(align.clamp(1, 16));
        slot_offsets.push(off);
        off += size;
    }
    let spill_base = off.next_multiple_of(8);
    off = spill_base + 8 * alloc.spill_slots;
    // esp is aligned to 16 in the body: the return address and the saved
    // registers are above the frame.
    let above = 4 + 4 * saved.len() as u32;
    let size = (off + above).next_multiple_of(16) - above;
    let frame = Frame { slot_offsets, tmp, spill_base, size, saved };

    let mut asm = Asm::new(lowered.code.blocks.len());
    asm.prologue(&frame);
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
    asm.finish();
    // The values are in their registers, or in their spill slots above esp;
    // an `i64` in two of them.
    map.value_pairs(&lowered.values, &lowered.high, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => Some(Loc::Mem(ESP as u16, frame.offset(FrameRef::Spill(k)))),
    });
    map.frame(Arch::I686, &asm.cfi);
    map.report(&f.name, asm.code.len());
    Ok(CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 })
}

impl Backend for I686 {
    fn arch(&self) -> Arch {
        Arch::I686
    }

    /// The object has, after the functions of the module, the division
    /// functions of [`helpers`] when they divide 64-bit integers.
    /// The memory functions of the C library are called with the size of
    /// 32 bits it takes ([`ryvex_codegen::runtime::narrow_sizes`]).
    fn compile(&self, module: &Module) -> Result<Object> {
        let narrowed = ryvex_codegen::runtime::narrow_sizes(module);
        let module = narrowed.as_ref().unwrap_or(module);
        let with = helpers::with_helpers(module);
        let module = with.as_ref().unwrap_or(module);
        let functions = module.functions.iter().map(compile_function).collect::<Result<Vec<_>>>()?;
        Ok(Object { arch: Arch::I686, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
    }
}

/// The entry of an executable: calls `main(argc, argv)` with the stack
/// aligned to 16 bytes, then exits with what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut code = vec![
        0x31, 0xed, // xor ebp, ebp
        0x8b, 0x04, 0x24, // mov eax, [esp]
        0x8d, 0x4c, 0x24, 0x04, // lea ecx, [esp + 4]
        0x83, 0xe4, 0xf0, // and esp, -16
        0x83, 0xec, 0x08, // sub esp, 8
        0x51, // push ecx
        0x50, // push eax
        0xe8, 0, 0, 0, 0, // call main
    ];
    let call_at = code.len() as u32 - 4;
    if main_returns {
        code.extend_from_slice(&[0x89, 0xc3]); // mov ebx, eax
    } else {
        code.extend_from_slice(&[0x31, 0xdb]); // xor ebx, ebx
    }
    code.extend_from_slice(&[0xb8, 252, 0, 0, 0, 0xcd, 0x80]); // mov eax, 252; int 0x80 (exit_group)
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

/// Compiles a module that defines `main` into a static Linux executable
/// (ELF32, for i386).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = I686.compile(&module)?;
    obj.functions.insert(0, start(returns));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
