//! The SPARC64 backend of RYVEX (SPARC V9, 64 bits, big-endian): the
//! calling convention of its ELF ABI, machine code written byte by byte,
//! ELF objects and executables without any other tool.
//!
//! The instructions are those of SPARC V9 (see [`inst`]). The address of a
//! symbol is written in the code in 44 bits (`sethi`, `or`, `sllx`, `or`),
//! and a call reaches 2 GiB around it: the code and the data of a program
//! are below 16 TiB, and its objects link into executables, not into shared
//! libraries.
//!
//! The convention: every function opens a register window, where it finds
//! in `%i0` to `%i5` what its caller left in `%o0` to `%o5`, and has `%l0`
//! to `%l7` of its own. Each argument has a doubleword among the parameters,
//! which start 128 bytes above the stack pointer of the caller: those bytes
//! are where the system saves a window. The first six doublewords are those
//! of the integer registers; a float among the first sixteen is in the float
//! register of its position (`%d0`, `%d2`... for a double, `%f1`, `%f3`...
//! for a single), and the other arguments are in their doublewords, an `f32`
//! in the last four bytes. The result is in `%o0` (`%i0` for who returns
//! it) or `%d0` (`%f0` for a single); several results are each in the
//! register of their position, as C returns a structure of up to four
//! doublewords. No float register is kept by a call.
//! The stack and frame pointers are 2047 less than the addresses they stand
//! for, which are multiples of 16.
//!
//! This target is big-endian: a module must be optimized with
//! [`ryvex_opt::optimize_for`](../ryvex_opt/fn.optimize_for.html) and
//! `ByteOrder::Big`, and what it does is what
//! [`ryvex_ir::interp::run_in`] gives with that order.

pub mod inst;
pub mod lower;

use inst::*;
use lower::Known;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder};
use ryvex_codegen::unwind::Cfi;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

/// The backend for SPARC64.
pub struct Sparc64;

/// What the allocator may use: values that live across calls go to `%l0` to
/// `%l7` and `%i0` to `%i5`, which the window keeps; no float register
/// does. `%g4` and `%g5`, `%d28` and `%d30` are kept for values in memory,
/// `%g1` to `%g3`, `%d32` and `%d34` for the instructions themselves.
struct Regs;

const INT_REGS: [u8; 20] = [
    O5,
    O0 + 4,
    O0 + 3,
    O2,
    O1,
    O0,
    L0,
    L0 + 1,
    L0 + 2,
    L0 + 3,
    L0 + 4,
    L0 + 5,
    L0 + 6,
    L0 + 7,
    I5,
    I0 + 4,
    I0 + 3,
    I0 + 2,
    I1,
    I0,
];

const FLOAT_REGS: [u8; 14] =
    [D0, D0 + 1, D0 + 2, D0 + 3, D0 + 4, D0 + 5, D0 + 6, D0 + 7, D0 + 8, D0 + 9, D0 + 10, D0 + 11, D0 + 12, D0 + 13];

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
            Class::Int => [G4, G5],
            Class::Float => [D0 + LATE_FLOAT_ARG as u8, D0 + LATE_FLOAT_ARG as u8 + 1],
        }
    }

    // A float register is kept in memory whole, whatever its format.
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
    compile(f, &Known::default(), 0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile(f, &known(module), 0)
}

fn known(module: &Module) -> Known<'_> {
    Known {
        signatures: module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect(),
        data_align: module.data.iter().map(|d| (d.name.as_str(), d.align)).collect(),
    }
}

/// Compiles one function, every jump between blocks starting in the form
/// `first_form`: 1 for an inverted branch over a `ba`, the form of functions
/// beyond 1 MiB, 2 for a jump to an address computed from that of the
/// instruction, the form beyond 8 MiB. For tests of the long forms on
/// functions of an ordinary size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    compile(f, &Known::default(), first_form)
}

fn compile(f: &Function, known: &Known, first_form: u8) -> Result<CompiledFunction> {
    if f.uses_swift() {
        return Err(Error(format!("@{}: the Swift convention is compiled for x86-64 only, not for SPARC64", f.name)));
    }
    ryvex_codegen::unwind::refuse(f, "SPARC64")?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, known);
    if let Some(why) = lowered.refused {
        return Err(Error(format!("sparc64: @{}: {why}", f.name)));
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // The frame (see [`Frame`]). From the address of the frame, down: the
    // doubleword of the transfers, the spills, the slots. From the stack
    // pointer, up: the window, then the parameters of the callees.
    let spill_base = TRANSFER;
    let mut below = (-TRANSFER) as u64 + 8 * alloc.spill_slots as u64;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        below = (below + size as u64).next_multiple_of(slot_align(size, align) as u64);
        slot_offsets.push(-(below as i64));
    }
    let callees = WINDOW as u64 + 8 * (lowered.outgoing as u64).max(INT_ARGS.len() as u64);
    let size = i32::try_from((callees + below).next_multiple_of(16))
        .map_err(|_| Error(format!("sparc64: @{}: a frame of more than 2 GiB", f.name)))?;
    let slot_offsets = slot_offsets.into_iter().map(|o| o as i32).collect();
    let frame = Frame { slot_offsets, spill_base, size: size as u32 };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(lowered.code.blocks.len(), forms, first_form.min(2));
        asm.prologue(&frame);
        // After the `save`, the frame address (CFA) is %fp plus the bias,
        // the registers of the caller are those of the window before, and
        // the return address of %o7 is in %i7. `ret` and the `restore` of
        // its delay slot leave together: no other rule.
        let after = asm.code.len() as u32;
        let rules = [Cfi::DefCfaRegister(FP), Cfi::WindowSave, Cfi::InRegister(O7, I7)].map(|r| (after, r));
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
        match asm.finish() {
            Ok(()) => {
                // The integer values are in their registers (the numbers of
                // DWARF are those of the instructions), or in their spill
                // slots below %fp + the bias, 8 bytes each: a smaller one is
                // in the last bytes of its slot. A float is in a pair of
                // single registers: not described.
                map.values(&lowered.values, &alloc, |v, at| {
                    let ty = prepared.func.value_type(v);
                    match at {
                        _ if ty.is_float() => None,
                        regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                        regalloc::Location::Slot(k) => {
                            let off = BIAS + frame.offset(FrameRef::Spill(k)) + 8 - ty.bytes() as i32;
                            Some(Loc::Mem(FP as u16, off))
                        }
                    }
                });
                map.frame(Arch::Sparc64, &rules);
                map.report(&f.name, asm.code.len());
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

impl Backend for Sparc64 {
    fn arch(&self) -> Arch {
        Arch::Sparc64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        let known = known(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "sparc64-linux");
        let functions =
            module.functions.iter().map(|f| reuse.plain(f, || compile(f, &known, 0))).collect::<Result<Vec<_>>>()?;
        Ok(Object { arch: Arch::Sparc64, os: ryvex_codegen::Os::Linux, functions, data: module.data.clone() })
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    // The system leaves a window of its own below the arguments.
    asm.load_w(Width::X, O0, SP, BIAS + WINDOW as i32); // argc
    asm.alu_imm(AluOp::Add, O1, SP, BIAS + WINDOW as i32 + 8); // argv
    // The window and the parameters of `main`, on a multiple of 16; no
    // frame above.
    asm.alu_imm(AluOp::Add, AT, SP, BIAS);
    asm.alu_imm(AluOp::And, AT, AT, -16);
    asm.alu_imm(AluOp::Add, SP, AT, -(BIAS + MIN_FRAME as i32));
    asm.mv(FP, G0);
    asm.call("main");
    if !main_returns {
        asm.li(O0, 0);
    }
    asm.li(AT, SYS_EXIT_GROUP as i64);
    asm.word(SYSCALL);
    asm.word(TRAP);
    CompiledFunction { name: "_start".into(), linkage: Linkage::Export, code: asm.code, relocs: asm.relocs, align: 4 }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = Sparc64.compile(&module)?;
    obj.functions.insert(0, start(returns));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}
