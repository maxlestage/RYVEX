//! The PowerPC64 backend of RYVEX (the instructions of POWER8): the ELFv2
//! calling convention, machine code written word by word, ELF objects and
//! executables without any other tool.
//!
//! Both byte orders of the architecture are targets: `ppc64le` ([`Ppc64`],
//! and every function here that takes no byte order) and `ppc64`
//! ([`Ppc64be`], the functions that end in `_in`). The big-endian target
//! follows the ELFv2 convention too, as the distributions built on musl do,
//! not the older one with function descriptors: the two targets share
//! everything but the order of the bytes of an instruction word and the
//! half of its doubleword where an `f32` passed on the stack lies.
//!
//! The code does not use a TOC: the address of a symbol is computed from
//! the address of the instruction that asks for it, so that a function has
//! one entry point and nothing to expect in `r2` or `r12`. It leaves `r2` as
//! it found it, as the convention asks of such functions, and its calls say
//! so to the linker (`R_PPC64_REL24_NOTOC`), which gives a callee that wants
//! a TOC pointer what it needs to compute its own.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Signatures;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, MachInst, RegInfo};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{ByteOrder, Function, Linkage, Module};

/// The backend for little-endian PowerPC64.
pub struct Ppc64;

/// The backend for big-endian PowerPC64.
pub struct Ppc64be;

/// What the allocator may use: values that live across calls go to r14 to
/// r30 and f14 to f29; r11 and r12, f30 and f31 are kept for values in
/// memory, r0 and f0 for pseudo-instructions.
struct Regs;

const INT_REGS: [u8; 25] = {
    let mut r = [0u8; 25];
    let mut i = 0;
    // r3 to r10, then r14 to r30: the saved ones last.
    while i < 8 {
        r[i] = R3 + i as u8;
        i += 1;
    }
    while i < 25 {
        r[i] = R14 + (i - 8) as u8;
        i += 1;
    }
    r
};

const FLOAT_REGS: [u8; 29] = {
    let mut r = [0u8; 29];
    let mut i = 0;
    // f1 to f13, then f14 to f29: the saved ones last.
    while i < 29 {
        r[i] = F1 + i as u8;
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
            Class::Int => [R11, R12],
            Class::Float => [F30, F31],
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
    compile_function_in(ByteOrder::Little, f)
}

/// [`compile_function`], for the target of the byte order given.
pub fn compile_function_in(order: ByteOrder, f: &Function) -> Result<CompiledFunction> {
    compile(f, &Signatures::new(), 0, order)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile_function_of_in(ByteOrder::Little, module, f)
}

/// [`compile_function_of`], for the target of the byte order given.
pub fn compile_function_of_in(order: ByteOrder, module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile(f, &signatures(module), 0, order)
}

fn signatures(module: &Module) -> Signatures<'_> {
    module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect()
}

/// Compiles one function, every jump between blocks starting in the form
/// `first_form` rather than in the shortest: 1 for an inverted branch over a
/// `b`, 2 for a jump through the count register, the form of functions
/// beyond 32 MiB. For tests of the long forms on functions of an ordinary
/// size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    compile_function_with_jumps_in(ByteOrder::Little, f, first_form)
}

/// [`compile_function_with_jumps`], for the target of the byte order given.
#[doc(hidden)]
pub fn compile_function_with_jumps_in(order: ByteOrder, f: &Function, first_form: u8) -> Result<CompiledFunction> {
    compile(f, &Signatures::new(), first_form, order)
}

fn compile(f: &Function, signatures: &Signatures, first_form: u8, order: ByteOrder) -> Result<CompiledFunction> {
    if f.uses_swift() {
        return Err(ryvex_codegen::Error(format!(
            "@{}: the Swift convention is compiled for x86-64 only, not for PowerPC",
            f.name
        )));
    }
    ryvex_codegen::unwind::refuse(f, "PowerPC")?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, signatures);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The registers the code names, read or written: among those to give
    // back, the two for values in memory are only read after a reload.
    let mut named = alloc.written;
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        inst.regs(&mut |r, _| named |= 1 << r.num());
    }
    // The frame, below r31 (the stack pointer at the entry): the caller's
    // r31, saved registers, slots, spills; at the bottom, the parameters of
    // the calls above the header.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| named & (1 << r) != 0).collect();
    let mut off = -8 - 8 * saved.len() as i32;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off -= size as i32;
        off &= !(slot_align(size, align) as i32 - 1);
        slot_offsets.push(off);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    let size = ((-off) as u32 + FRAME_HEADER + lowered.outgoing).next_multiple_of(16);
    let frame = Frame { slot_offsets, spill_base, saved, size, calls: lowered.outgoing != 0 };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(order, lowered.code.blocks.len(), forms, first_form.min(2));
        asm.prologue(&frame);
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

/// The object of a module for one of the two targets.
fn object(arch: Arch, module: &Module) -> Result<Object> {
    let signatures = signatures(module);
    let functions =
        module.functions.iter().map(|f| compile(f, &signatures, 0, arch.byte_order())).collect::<Result<Vec<_>>>()?;
    Ok(Object { arch, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
}

impl Backend for Ppc64 {
    fn arch(&self) -> Arch {
        Arch::Ppc64le
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Ppc64le, module)
    }
}

impl Backend for Ppc64be {
    fn arch(&self) -> Arch {
        Arch::Ppc64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Ppc64, module)
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    start_in(ByteOrder::Little, main_returns)
}

/// [`start`], for the target of the byte order given.
pub fn start_in(order: ByteOrder, main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(order, 0, vec![]);
    asm.load_w(Width::X, R3, SP, 0); // argc
    asm.addi(R4, SP, 8); // argv
    // The stack pointer on a multiple of 16, then a first frame, which no
    // other precedes.
    asm.word(rldicr(SP, SP, 0, 59));
    asm.push_frame(FRAME_HEADER + 8 * INT_ARGS.len() as u32);
    asm.li(R0, 0);
    asm.store_w(Width::X, R0, SP, 0);
    asm.call("main");
    if !main_returns {
        asm.li(R3, 0);
    }
    asm.li(R0, SYS_EXIT_GROUP as i64);
    asm.word(SC);
    asm.word(TRAP);
    CompiledFunction { name: "_start".into(), linkage: Linkage::Export, code: asm.code, relocs: asm.relocs, align: 4 }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    compile_executable_in(ByteOrder::Little, module)
}

/// [`compile_executable`], for the target of the byte order given.
pub fn compile_executable_in(order: ByteOrder, module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let arch = if order == ByteOrder::Big { Arch::Ppc64 } else { Arch::Ppc64le };
    let mut obj = object(arch, &module)?;
    obj.functions.insert(0, start_in(order, returns));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
