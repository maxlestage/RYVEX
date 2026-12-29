//! The RISC-V 32 backend of RYVEX (RV32GC, or RV32G): the ILP32D calling
//! convention, machine code written instruction by instruction, ELF32
//! objects and static Linux executables without any other tool.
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
//! As on RISC-V 64 ([`ryvex_rv64::frame`]), the integer registers saved in 4
//! bytes each. The stack is aligned to 16 bytes.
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

use ryvex_codegen::frame::Moves;
use ryvex_codegen::int64::{Helper, Names};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc;
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{BinOp, CastOp, Function, Inst as I, Linkage, Module, Type};
use ryvex_rv64::frame;
use ryvex_rv64::inst::*;
use ryvex_rv64::regs::Regs;

pub struct Rv32;

/// The names of the functions of [`ryvex_codegen::int64`] on RISC-V 32.
pub const NAMES: Names = Names {
    udivmod: "__ryvex_rv32_udivmod",
    sdivmod: "__ryvex_rv32_sdivmod",
    to_f64: "__ryvex_rv32_i64_to_f64",
    to_f32: "__ryvex_rv32_i64_to_f32",
    from_f64: "__ryvex_rv32_f64_to_i64",
};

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
    let f = &*ryvex_codegen::asm::barriers(f, "RISC-V 32", true)?;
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
    // The high half of a product of two `i64`, which has no instruction.
    let f = &*ryvex_codegen::products::expand(f, &|_| false);
    // The operations on bits, which the base processor has no instruction for.
    let f = &*ryvex_codegen::bits::expand(f, true, &|_, _| false);
    // The roundings of floats, by conversions to an integer: of 32 bits
    // here, not enough for an `f64`.
    let f = &*ryvex_codegen::rounding::expand(f, &|_, t| t == Type::F32);
    ryvex_codegen::results::refuse_convs(f, "RISC-V 32", &[])?;
    ryvex_codegen::unwind::refuse(f, "RISC-V 32")?;
    ryvex_codegen::results::refuse(f, "RISC-V 32", |types, _| lower::result_locs(types).is_some())?;
    let prepared = Prepared::for_arch(f, Arch::Riscv32);
    ryvex_rv64::asm::check(&prepared.func, true)?;
    let mut lowered = lower::lower(&prepared);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs::of(&prepared.func), &mut lowered.code);
    let mut skipped = repeat_heads(&mut lowered.code.blocks);
    straighten(&mut lowered.code.blocks, &mut skipped);
    let frame =
        frame::of(&prepared.func, "RISC-V 32", &lowered.slots, &lowered.slot_values, lowered.outgoing, &alloc, true)?;

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    let mut gotos = Default::default();
    loop {
        let mut asm = Asm::rv32(lowered.code.blocks.len(), forms);
        asm.gotos = gotos;
        asm.enter(&frame);
        let mut map = Recorder::new();
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1..skipped.len()).find(|&b| !skipped[b]);
            if skipped[bi] {
                (0..=block.insts.len()).for_each(|i| map.at(block, i, asm.code.len()));
                continue;
            }
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        let finished = asm.finish();
        let settled = asm.gotos.settled(&asm.block_at);
        match finished {
            Ok(()) if settled => {
                // The values are in their registers (the numbers of DWARF:
                // x0 to x31, then f0 to f31), or in their spill slots below
                // s0; an `i64` in two of them.
                map.value_pairs(&lowered.values, &lowered.high, &alloc, |_, at| match at {
                    regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                    regalloc::Location::Slot(k) => {
                        Some(Loc::Mem(frame.base(SP, S0) as u16, frame.offset(FrameRef::Spill(k))))
                    }
                });
                // The slots of the IR, at their place in the frame, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(
                        v,
                        frame.base(SP, S0) as u16,
                        frame.offset(FrameRef::Slot(k)),
                        &frame.slot_places[k as usize],
                    )
                }));
                map.frame(Arch::Riscv32, &asm.unwind.cfi);
                map.report(&f.name, asm.code.len());
                return Ok(CompiledFunction {
                    name: f.name.clone(),
                    linkage: f.linkage,
                    code: asm.code,
                    relocs: asm.relocs,
                    align: asm.align,
                    thumb: false,
                });
            }
            Ok(()) => forms = asm.forms(),
            Err(longer) => forms = longer,
        }
        gotos = asm.gotos;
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
        let mut functions = ryvex_codegen::prepare::compiled(module, Arch::Riscv32)
            .map(|f| reuse.plain(f, || compile(f, &got)))
            .collect::<Result<Vec<_>>>()?;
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
    asm.far(RA, RA); // auipc ra, 0; jalr ra, 0(ra)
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
        let _cpu = ryvex_codegen::cpu::scoped(ryvex_codegen::cpu::Features::NO_C);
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
