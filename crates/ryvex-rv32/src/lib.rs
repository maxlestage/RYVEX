//! The RISC-V 32 backend of RYVEX (RV32IMAFD, without compressed
//! instructions): the ILP32D calling convention, machine code written word
//! by word, ELF32 objects and static Linux executables without any other
//! tool.
//!
//! # What it shares with RISC-V 64
//!
//! The instructions of RV32 are those of RV64 without the ones that work on
//! 64 bits (`ld`, `sd`, the `*w` operations, the conversions of 64-bit
//! integers): the encoder of [`ryvex_rv64::inst`] writes them, its [`Asm`]
//! made for 32 bits ([`Asm::rv32`]), as do its jumps that grow when a block
//! is out of reach and the epilogue. What differs is the instruction
//! selection ([`lower`]): the values of the IR in registers of 32 bits.
//!
//! # Values
//!
//! A `ptr` is a 32-bit address ([`ryvex_codegen::Arch::data_layout`] says so
//! to the optimizer and the interpreter): 4 bytes in memory, operations
//! modulo 2^32, never negative. An `i64` is a pair of registers, its low half
//! and its high half; its division and its conversions to and from floats
//! call the functions of [`ryvex_codegen::int64`], added to the module that
//! needs them under the names of [`NAMES`]. Floats are in the registers of
//! the D extension.
//!
//! # Several results
//!
//! The further results of the IR (`result`), which C does not have, follow
//! the first in a0 to a7 and fa0 to fa7; the words of the integers that find
//! no integer register go in the float registers left, one each. Never on
//! the stack: a caller that reads only the first results of a call could not
//! leave room for the others, so a function whose results do not fit is
//! refused (see [`lower::result_locs`]).
//!
//! # The frame
//!
//! As on RISC-V 64: s0 holds the stack pointer of the entry; below it ra,
//! the caller's s0 and the registers saved, then the slots and the spill
//! slots (8 bytes each), the outgoing arguments at the bottom. The stack is
//! aligned to 16 bytes.
//!
//! # System requests
//!
//! `ecall`: `write`, `read`, `exit_group`, and the 64-bit time calls
//! (`clock_gettime64`, `clock_nanosleep_time64`, the only ones of the
//! architecture), whose structure is the two `i64` the IR writes and reads;
//! `getrandom`.
//!
//! # Position-independent code
//!
//! As on RISC-V 64 ([`ryvex_codegen::pic`]): the address of a symbol another
//! module may define is read from the global offset table (`auipc`,
//! `R_RISCV_GOT_HI20`, then `lw`); the others are relative to the
//! instruction in every model, and calls are `R_RISCV_CALL_PLT`.
//!
//! The thread-local variables ([`ryvex_codegen::tls`]) are reached in the
//! models of RISC-V 64, whose functions do it
//! ([`ryvex_rv64::helpers::tls_functions_of`]) with `lw` where it has `ld`.
//!
//! Neither the Swift convention nor unwinding is compiled for RISC-V 32.
//!
//! # Builds that reuse
//!
//! The machine code of each function is kept between builds, and compiled
//! by the workers of a distributed build ([`ryvex_codegen::reuse`]): it
//! reads the function alone, after the module is made ready for the backend
//! (the sizes of the memory functions narrowed, the functions of
//! [`ryvex_codegen::int64`] added), which every build does the same way.
//! The relocations are kept with their addends (`Elf32_Rela` on RISC-V 32).
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, whose address is that of an `auipc` plus an offset.

pub mod atomics;
pub mod lower;

use ryvex_codegen::int64::{Helper, Names};
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::Cfi;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{BinOp, CastOp, Function, Inst as I, Linkage, Module, Type};
use ryvex_rv64::inst::*;

pub struct Rv32;

/// The names of the functions of [`ryvex_codegen::int64`] on RISC-V 32.
pub const NAMES: Names = Names {
    udivmod: "__ryvex_rv32_udivmod",
    sdivmod: "__ryvex_rv32_sdivmod",
    to_f64: "__ryvex_rv32_i64_to_f64",
    to_f32: "__ryvex_rv32_i64_to_f32",
    from_f64: "__ryvex_rv32_f64_to_i64",
};

/// What the allocator may use, as on RISC-V 64: values that live across
/// calls go to s1 to s11 and fs0 to fs11; t5 and t6, ft10 and ft11 are kept
/// for values in memory, t3 and t4 for pseudo-instructions and far
/// addresses.
struct Regs;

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

/// ft0 to ft7, ft8, ft9, fa0 to fa7, then fs0 to fs11: the saved ones last.
const FLOAT_REGS: [u8; 30] = [
    F0,
    F0 + 1,
    F0 + 2,
    F0 + 3,
    F0 + 4,
    F0 + 5,
    F0 + 6,
    F0 + 7,
    F0 + 28,
    F0 + 29,
    F0 + 10,
    F0 + 11,
    F0 + 12,
    F0 + 13,
    F0 + 14,
    F0 + 15,
    F0 + 16,
    F0 + 17,
    F0 + 8,
    F0 + 9,
    F0 + 18,
    F0 + 19,
    F0 + 20,
    F0 + 21,
    F0 + 22,
    F0 + 23,
    F0 + 24,
    F0 + 25,
    F0 + 26,
    F0 + 27,
];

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

/// Compiles one function. A division of `i64`, or a conversion between
/// `i64` and a float, calls a function of [`ryvex_codegen::int64`], which
/// [`Rv32`] adds to the object of the module (a function compiled alone
/// must find it elsewhere).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile(f, &|_| false)
}

/// [`compile_function`]; the address of a symbol for which `got` is true
/// is read from the global offset table (position-independent code, see
/// [`ryvex_codegen::pic`]): an `auipc` to its entry (`R_RISCV_GOT_HI20`)
/// and an `lw`, as on RISC-V 64. The other addresses are relative to the
/// instruction in every model, and calls are `R_RISCV_CALL_PLT`.
fn compile(f: &Function, got: &dyn Fn(&str) -> bool) -> Result<CompiledFunction> {
    let f = &*ryvex_codegen::asm::barriers(f, "RISC-V 32", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The accesses the IR knows to be misaligned, split as clang splits
    // them without `+unaligned-scalar-mem` (Linux emulates them, slowly):
    // an `i64` is two words, a `double` loaded by `fld` wants 8.
    let f = &*ryvex_codegen::unaligned::expand(
        f,
        ryvex_codegen::unaligned::Target {
            order: ryvex_ir::ByteOrder::Little,
            ptr: 4,
            int_most: 4,
            float_most: 8,
            hints: false,
        },
    );
    // The operations on bits, which the base processor has no instruction for.
    let f = &*ryvex_codegen::bits::expand(f, true, &|_, _| false);
    // The roundings of floats the processor has no instruction for (none).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| false);
    if f.uses_swift() {
        return Err(Error(format!("@{}: the Swift convention is compiled for x86-64 only, not for RISC-V 32", f.name)));
    }
    ryvex_codegen::unwind::refuse(f, "RISC-V 32")?;
    ryvex_codegen::results::refuse(f, "RISC-V 32", |types, _| lower::result_locs(types).is_some())?;
    let prepared = Prepared::for_arch(f, Arch::Riscv32);
    let mut lowered = lower::lower(&prepared);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = repeat_heads(&mut lowered.code.blocks);
    // The frame, below s0 (the stack pointer at the entry): ra, the caller's
    // s0, saved registers, slots, spills, each in 8 bytes; the outgoing
    // arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    // s0 is aligned to 16 (the stack pointer of the entry, less the home of
    // the variable arguments, a multiple of 16): a slot aligned beyond has
    // its address rounded in the bytes it keeps.
    overalign::check_frame(
        "RISC-V 32",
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
        let place = overalign::place(size, align, 16);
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
    let frame = Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::rv32(lowered.code.blocks.len(), forms);
        asm.dynamic_rounding = f.strict_float;
        // Prologue: sw ra and s0 at the top of the frame, s0 = the entry sp.
        // The rules of call frame information follow it as on RISC-V 64:
        // a debugger finds the frame of the caller with them.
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
                // x0 to x31, then f0 to f31), or in their spill slots below
                // s0; an `i64` in two of them.
                map.value_pairs(&lowered.values, &lowered.high, &alloc, |_, at| match at {
                    regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                    regalloc::Location::Slot(k) => Some(Loc::Mem(S0 as u16, frame.offset(FrameRef::Spill(k)))),
                });
                // The slots of the IR, at their place below s0, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, S0 as u16, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                map.frame(Arch::Riscv32, &asm.unwind.cfi);
                map.report(&f.name, asm.code.len());
                return Ok(CompiledFunction {
                    name: f.name.clone(),
                    linkage: f.linkage,
                    code: asm.code,
                    relocs: asm.relocs,
                    align: 4,
                    thumb: false,
                });
            }
            Err(longer) => forms = longer,
        }
    }
}

/// The functions of [`ryvex_codegen::int64`] a function calls, those of
/// the lanes of its vectors too, which are computed lane by lane.
fn helpers_of(f: &Function, needed: &mut Vec<Helper>) {
    let scalar = |t: Type| t.lane().map_or(t, |l| l.ty());
    for d in &f.insts {
        let ty = d.ty.map(scalar);
        let h = match &d.inst {
            I::Bin(BinOp::SDiv | BinOp::SRem, ..) | I::VBin(BinOp::SDiv | BinOp::SRem, ..) if ty == Some(Type::I64) => {
                Helper::SDivMod
            }
            I::Bin(BinOp::UDiv | BinOp::URem, ..) | I::VBin(BinOp::UDiv | BinOp::URem, ..) if ty == Some(Type::I64) => {
                Helper::UDivMod
            }
            I::Cast(CastOp::SIToF | CastOp::UIToF, a) if scalar(f.value_type(*a)) == Type::I64 => {
                if ty == Some(Type::F32) { Helper::ToF32 } else { Helper::ToF64 }
            }
            I::Cast(CastOp::FToSI | CastOp::FToUI, _) if matches!(ty, Some(Type::I64 | Type::Ptr)) => Helper::FromF64,
            _ => continue,
        };
        if !needed.contains(&h) {
            needed.push(h);
        }
    }
}

/// The module with the functions of [`ryvex_codegen::int64`] its functions
/// call, if any (local to it); `None` when it needs none.
pub fn with_helpers(module: &Module) -> Option<Module> {
    let mut needed = vec![];
    for f in &module.functions {
        helpers_of(f, &mut needed);
    }
    if needed.is_empty() {
        return None;
    }
    NAMES.add_to(module, &needed)
}

impl Backend for Rv32 {
    fn arch(&self) -> Arch {
        Arch::Riscv32
    }

    /// The object has, after the functions of the module, the functions of
    /// [`ryvex_codegen::int64`] they call.
    /// The memory functions of the C library are called with the size of
    /// 32 bits it takes ([`ryvex_codegen::runtime::narrow_sizes`]).
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let narrowed = ryvex_codegen::runtime::narrow_sizes(module);
        let module = narrowed.as_ref().unwrap_or(module);
        let with = with_helpers(module);
        let module = with.as_ref().unwrap_or(module);
        // The code of each function is kept between builds: it reads the
        // function alone, as the narrowing of the sizes and the helpers made it.
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "riscv32-linux");
        let got = ryvex_codegen::pic::through_got_of(module);
        let mut functions =
            module.functions.iter().map(|f| reuse.plain(f, || compile(f, &got))).collect::<Result<Vec<_>>>()?;
        // The addresses of the thread-local variables it reaches.
        functions.extend(ryvex_rv64::helpers::tls_functions_of(module, 4));
        // The atomic operations it calls.
        functions.extend(atomics::atomics(module));
        Ok(Object::of(module, Arch::Riscv32, ryvex_codegen::Os::Linux, functions, module.data.clone()))
    }
}

/// The entry of an executable: calls `main(argc, argv)` with the stack
/// aligned to 16 bytes, then exits with what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::rv32(0, vec![]);
    asm.load_w(Width::X, A0, SP, 0); // lw a0, 0(sp): argc
    asm.addi(A1, SP, 4); // argv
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

/// Compiles a module that defines `main` into a static Linux executable
/// (ELF32, for RISC-V).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 4)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = Rv32.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(code: &[u8]) -> Vec<u32> {
        code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    /// The words an assembler gives: `lw`/`sw` for the registers of 32 bits,
    /// constants by `lui` and `addi`, shifts of 5 bits.
    #[test]
    fn instructions_of_32_bits() {
        let mut asm = Asm::rv32(0, vec![]);
        asm.load_w(Width::X, A0, SP, 0); // lw a0, 0(sp)
        asm.store_w(Width::X, RA, SP, 8); // sw ra, 8(sp)
        asm.li(A0, 0x1234_5678); // lui a0, 0x12345; addi a0, a0, 0x678
        asm.li(A1, -1); // li a1, -1
        asm.li(A2, 0x8000_0000); // lui a2, 0x80000
        asm.li(A0, 0xffff_f800); // addi a0, zero, -2048
        assert_eq!(
            words(&asm.code),
            [0x0001_2503, 0x0011_2423, 0x1234_5537, 0x6785_0513, 0xfff0_0593, 0x8000_0637, 0x8000_0513]
        );
        // The entry: lw a0, 0(sp); addi a1, sp, 4.
        assert_eq!(words(&start(true).code)[..2], [0x0001_2503, 0x0041_0593]);
    }

    #[test]
    fn helpers_are_added_once() {
        let m = ryvex_ir::parse::module(
            "fn @f(i64, i64, f64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:f64 = param 2
  v3:i64 = sdiv v0, v1
  v4:f32 = uitofp v3
  v5:i64 = fptosi v2
  v6:f64 = fpext v4
  v7:i64 = fptoui v6
  v8:i64 = add v5, v7
  ret v8
}",
        )
        .unwrap();
        let with = with_helpers(&m).unwrap();
        let names: Vec<&str> = with.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["f", NAMES.sdivmod, NAMES.to_f32, NAMES.from_f64, NAMES.udivmod]);
        assert!(with_helpers(&with).is_none());
        let obj = Rv32.compile(&m).unwrap();
        assert_eq!(obj.functions.len(), 5);
    }
}
