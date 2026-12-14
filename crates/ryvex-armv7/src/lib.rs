//! The ARMv7 backend of RYVEX: ARMv7-A in the A32 instruction set (words of
//! 4 bytes), or in Thumb-2 when the build asks for it
//! ([`ryvex_codegen::thumb`], `-mthumb`), with the floats of VFPv3-D16, the
//! AAPCS-VFP calling convention of the hard-float EABI, ELF32 objects and
//! static Linux executables without any other tool. [`Armv7Softfp`] is the
//! same code with the soft-float convention of Android (`armeabi-v7a`):
//! floats cross calls in the core registers, as the integers of their bits.
//!
//! # Thumb-2
//!
//! The instructions selected and the registers allocated are the same in
//! both sets; [`inst::thumb`] writes them in halfwords, of 2 bytes where an
//! encoding holds the instruction, and puts what A32 makes conditional in
//! IT blocks. A function of Thumb code is aligned to 2 bytes (that is how
//! [`CompiledFunction::is_thumb`] knows it), its symbol has bit 0 set, and
//! the calls between Thumb and A32 code go through `blx` and `bx` as the
//! linker makes them (`R_ARM_THM_CALL`, `R_ARM_CALL`). Without `-mthumb`, the
//! code is the A32 code it always was, byte for byte.
//!
//! # What the code needs of the processor
//!
//! ARMv7-A and VFPv3 with 16 `d` registers, nothing more: no integer
//! division (a division of 32 bits goes through `f64`, see [`lower`]), no
//! NEON, no `d16` to `d31`. The integer loads and stores of the IR take any
//! address (ARMv7 does them unaligned, as Linux sets it up); those of floats
//! go through integer registers.
//!
//! # Values
//!
//! A `ptr` is a 32-bit address ([`ryvex_codegen::Arch::data_layout`] says so
//! to the optimizer and the interpreter): 4 bytes in memory, operations
//! modulo 2^32, never negative. An `i64` is a pair of registers, its low half
//! and its high half; its division and its conversions to and from floats
//! call the functions of [`ryvex_codegen::int64`], added to the module that
//! needs them under the names of [`NAMES`]. Floats are in `d` registers, an
//! `f32` in the low half of one ([`inst`]).
//!
//! # The frame
//!
//! `push {fp, lr}`, then `fp` (r11) holds the stack pointer of after the
//! push: the caller's `fp` at `[fp]`, the return address at `[fp + 4]`, the
//! arguments on the stack from `[fp + 8]`. Below `fp`, the registers saved
//! (8 bytes each), the slots and the spill slots (8 bytes each), the
//! outgoing arguments at the bottom. The stack stays aligned to 8 bytes, as
//! the AAPCS wants; a slot is aligned to 8 at most.
//!
//! For a debugger, each function tells the rules of call frame information
//! of its prologue and its epilogues, and where each value of the IR is, by
//! the numbers of the ARM DWARF ABI: r0 to r15 are 0 to 15, d0 to d15 are
//! 256 to 271 ([`ryvex_codegen::srcmap`]).
//!
//! # Relocations
//!
//! A call is a `bl` (`R_ARM_CALL`, 32 MiB either way), the address of a
//! symbol a `movw` and a `movt` (`R_ARM_MOVW_ABS_NC`, `R_ARM_MOVT_ABS`). The
//! branches inside a function reach 32 MiB: they never grow. In Thumb-2,
//! `R_ARM_THM_CALL` (16 MiB), `R_ARM_THM_MOVW_ABS_NC` and
//! `R_ARM_THM_MOVT_ABS` (`_PREL` in position-independent code); a branch
//! inside a function is of 2 bytes where its block is near.
//! Position-independent code ([`ryvex_codegen::pic`], for shared libraries
//! and executables of position) reads the address of a symbol another
//! module may define from the global offset table, through a word after a
//! branch over it that holds the address of its entry relative to the
//! place (`R_ARM_GOT_PREL`), and computes the others from the address of
//! the instruction (`R_ARM_MOVW_PREL_NC`, `R_ARM_MOVT_PREL`, `add` of pc).
//!
//! The thread-local variables of ELF (Android from API level 29) are
//! reached through the functions [`tls_access`] adds to the object, as clang writes the access:
//! the thread pointer from `TPIDRURO`, the offset or the entry of the
//! global offset table in a word after the code (`R_ARM_TLS_LE32`,
//! `R_ARM_TLS_IE32`, `R_ARM_TLS_GD32`), `__tls_get_addr` in a shared
//! library.
//!
//! # System requests
//!
//! `svc #0`, the number in r7: `write`, `read`, `exit_group`, and the 64-bit
//! time calls (`clock_gettime64`, `clock_nanosleep_time64`), whose structure
//! is the two `i64` the IR writes and reads; `getrandom`.
//!
//! The Swift convention is not compiled for ARMv7.
//!
//! # Unwinding
//!
//! An object has the unwinding tables of ARM (`.ARM.exidx`, `.ARM.extab`,
//! see [`ryvex_codegen::unwind`]), made from the rules the backend records
//! for the debugger: at every call, the frame address is `fp + 8`, `fp` and
//! `lr` are just below it, the other registers saved below `fp`. Their
//! instructions say so: the virtual stack pointer of the unwinder set from
//! `fp`, moved down to the lowest register saved, each register popped
//! from there up to `fp`, then `fp` and `lr`: three bytes for a function
//! that saves no other register (`0x9b 0x84 0x80`, in the index itself). A
//! function that calls nothing is never unwound from. A landing block finds
//! the exception in r0 and the selector in r1; `resume` calls
//! `__cxa_end_cleanup`, as clang does on ARM.
//!
//! # Builds that reuse
//!
//! The machine code of each function is kept between builds, and compiled
//! by the workers of a distributed build ([`ryvex_codegen::reuse`]): it
//! reads the function alone, after the module is made ready for the backend
//! (the sizes of the memory functions narrowed, the functions of
//! [`ryvex_codegen::int64`] added), which every build does the same way.
//! What the unwinder needs of each function is kept with its code.
//! The relocations are kept with their addends; the ELF32 writer puts the
//! addends in the bytes they patch when the object is written, as it always
//! does.

pub mod inst;
pub mod lower;

use inst::*;
use ryvex_codegen::int64::{Helper, Names};
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Access, Class, MachInst, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::Unwind;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{BinOp, CastOp, Function, Inst as I, Linkage, Module, Type};

pub struct Armv7;

/// The backend of ARMv7 with the convention of soft float that Android has
/// (`armeabi-v7a`, clang's `-mfloat-abi=softfp` for
/// `armv7a-linux-androideabi`): the same code as [`Armv7`], with VFP, but
/// each float an argument or a result is passed as the integer of its bits,
/// in the core registers and on the stack, as the base standard of the
/// AAPCS has them (see [`lower`]).
pub struct Armv7Softfp;

/// The names of the functions of [`ryvex_codegen::int64`] on ARMv7.
pub const NAMES: Names = Names {
    udivmod: "__ryvex_armv7_udivmod",
    sdivmod: "__ryvex_armv7_sdivmod",
    to_f64: "__ryvex_armv7_i64_to_f64",
    to_f32: "__ryvex_armv7_i64_to_f32",
    from_f64: "__ryvex_armv7_f64_to_i64",
};

/// What the allocator may use: the arguments registers first, then the
/// saved ones (r4 to r10, d8 to d13). r12 and lr, d14 and d15 are kept for
/// values in memory; r11 is the frame pointer.
struct Regs;

const INT_REGS: [u8; 11] = [R0, R1, R2, R3, R4, 5, 6, 7, 8, 9, 10];

/// d0 to d13: the arguments registers first.
const FLOAT_REGS: [u8; 14] =
    [D0, D0 + 1, D0 + 2, D0 + 3, D0 + 4, D0 + 5, D0 + 6, D0 + 7, D0 + 8, D0 + 9, D0 + 10, D0 + 11, D0 + 12, D0 + 13];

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
            Class::Int => [IP, LR],
            Class::Float | Class::Vector | Class::Wide => [D0 + 14, D0 + 15],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::W };
        Inst::StoreFrame { w, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::W };
        Inst::LoadFrame { w, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles one function. A division of `i64`, or a conversion between
/// `i64` and a float, calls a function of [`ryvex_codegen::int64`], which
/// [`Armv7`] adds to the object of the module (a function compiled alone
/// must find it elsewhere).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, false, &|_| false, false)?.0)
}

/// [`compile_function`], in the soft-float convention of [`Armv7Softfp`].
pub fn compile_function_softfp(f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, false, &|_| false, true)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules of its prologue and of its epilogues, its calls and its
/// landing blocks.
///
/// Position-independent code (`pic`, see [`ryvex_codegen::pic`]) reads the
/// address of a symbol for which `got` is true from the global offset
/// table, through a word in the code that holds the address of its entry
/// relative to the place (`R_ARM_GOT_PREL`, as clang writes it in its
/// literal pools), and computes the others from the address of the
/// instruction (`R_ARM_MOVW_PREL_NC`, `R_ARM_MOVT_PREL`). Calls stay
/// `R_ARM_CALL`, which the linker sends through the PLT; nothing is kept
/// in a register for them.
///
/// `soft`: the convention of soft float ([`Armv7Softfp`]).
///
/// The code is Thumb-2 when [`ryvex_codegen::thumb::current`] says so.
fn compile(f: &Function, pic: bool, got: &dyn Fn(&str) -> bool, soft: bool) -> Result<(CompiledFunction, Unwind)> {
    let thumb = ryvex_codegen::thumb::current();
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    if f.uses_swift() {
        return Err(Error(format!("@{}: the Swift convention is compiled for x86-64 only, not for ARMv7", f.name)));
    }
    // See [`lower::result_locs`].
    ryvex_codegen::results::refuse(f, "ARMv7", |types, _| {
        lower::result_locs(&if soft { lower::in_core_registers(types) } else { types.to_vec() }).is_some()
    })?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, soft, thumb);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && pic
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    // Every register the code names: the allocator counts those it writes,
    // not the scratch registers it only reloads into (d14 and d15 are saved
    // ones).
    let mut named = alloc.written;
    for block in &mut lowered.code.blocks {
        for inst in &mut block.insts {
            inst.regs(&mut |r, _: Access| named |= 1u128 << r.num());
        }
    }
    // The frame, below fp: the saved registers, slots, spills, each in 8
    // bytes; the outgoing arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| named & (1 << r) != 0).collect();
    // fp is aligned to 8, as the stack is: a slot aligned beyond has its
    // address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the first below
    // them, above the other slots.
    let mut off = -8 * saved.len() as i32;
    let slot_places: Vec<_> = lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, 8)).collect();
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
    // A function that moves sp has its outgoing arguments at sp, the memory
    // it takes above them.
    let dynamic = f.uses_dynamic_stack();
    let outgoing = if dynamic { lowered.outgoing.next_multiple_of(8) } else { lowered.outgoing };
    let size = ((-off) as u32 + outgoing).next_multiple_of(8);
    let home = f.stack_args().unwrap_or(0).next_multiple_of(8);
    let frame = Frame { slot_offsets, slot_places, spill_base, saved, size, dynamic, outgoing, home, pic };

    // The prologue ([`Asm::prologue`]), then the blocks. Thumb-2 code is
    // written twice: with branches of 4 bytes, then with those of 2 bytes
    // that reach their blocks ([`Asm::shortened`]); and each instruction
    // knows whether the flags it leaves are read.
    let blocks = &lowered.code.blocks;
    let write = |mut asm: Asm, map: &mut Recorder| {
        asm.prologue(&frame);
        for (bi, block) in blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1 < blocks.len()).then_some(bi + 1);
            let live = if thumb { inst::thumb::flags_live_after(&block.insts) } else { vec![] };
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.flags_live = live.get(i).copied().unwrap_or(false);
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        asm
    };
    let mut map = Recorder::new();
    let mut asm = if thumb {
        let sizes = write(Asm::thumb(blocks.len(), vec![]), &mut Recorder::new()).shortened();
        write(Asm::thumb(blocks.len(), sizes), &mut map)
    } else {
        write(Asm::new(blocks.len()), &mut map)
    };
    asm.finish().map_err(|e| Error(format!("@{}: {e}", f.name)))?;
    // The values are in their registers, or in their spill slots, found
    // from the stack pointer (the frame pointer moves for a far slot, the
    // stack pointer stays where the prologue put it); an `i64` in two of
    // them.
    map.value_pairs(&lowered.values, &lowered.high, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r))),
        regalloc::Location::Slot(k) => Some(frame_loc(&frame, FrameRef::Spill(k))),
    });
    // The slots of the IR, at their place above sp (or below fp), rounded
    // for those aligned beyond the frame.
    map.slots(lowered.slot_values.iter().filter_map(|&(k, v)| match frame_loc(&frame, FrameRef::Slot(k)) {
        Loc::Mem(reg, off) => Some(Slot::new(v, reg, off, &frame.slot_places[k as usize])),
        _ => None,
    }));
    map.frame(Arch::Armv7, &asm.cfi);
    map.report(&f.name, asm.code.len());
    let mut unwind = Unwind { cfi: std::mem::take(&mut asm.cfi), ..Unwind::of(&prepared.func) };
    unwind.calls = std::mem::take(&mut asm.calls);
    unwind.finish(asm.code.len());
    unwind.place_pads(&prepared.func, &prepared.order, &asm.block_at);
    // A function of Thumb code is aligned to 2 bytes, those of A32 to 4.
    let align = if thumb { 2 } else { 4 };
    let compiled =
        CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align };
    Ok((compiled, unwind))
}

/// Where a value of the frame is for the debugger: from sp, which stays
/// where the prologue put it while fp moves for a far value; from fp in a
/// function that moves sp.
fn frame_loc(frame: &Frame, at: FrameRef) -> Loc {
    if frame.dynamic {
        Loc::Mem(FP as u16, frame.offset(at))
    } else {
        Loc::Mem(SP as u16, frame.size as i32 + frame.offset(at))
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

/// The object of a module: after the functions of the module, the
/// functions of [`ryvex_codegen::int64`] they call. The memory functions of
/// the C library are called with the size of 32 bits it takes
/// ([`ryvex_codegen::runtime::narrow_sizes`]). After the data of the module
/// come the unwinding tables of its functions (see
/// [`ryvex_codegen::unwind`]). `soft`: the convention of soft float.
fn compile_module(module: &Module, soft: bool) -> Result<Object> {
    let narrowed = ryvex_codegen::runtime::narrow_sizes(module);
    let module = narrowed.as_ref().unwrap_or(module);
    let with = with_helpers(module);
    let module = with.as_ref().unwrap_or(module);
    // The code of each function is kept between builds: it reads the
    // function alone, as the narrowing of the sizes and the helpers made it
    // (the keys have the instruction set, [`ryvex_codegen::thumb::key`]).
    let reuse = ryvex_codegen::reuse::Reuse::new(module, if soft { "armv7-linux-softfp" } else { "armv7-linux" });
    let pic = ryvex_codegen::pic::current().model.is_relocatable();
    let got = ryvex_codegen::pic::through_got_of(module);
    let (functions, unwind): (Vec<_>, Vec<_>) = module
        .functions
        .iter()
        .map(|f| reuse.unwinding(f, || compile(f, pic, &got, soft)))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    // The addresses of the thread-local variables it reaches, never
    // unwound through (EXIDX_CANTUNWIND).
    let mut functions = functions;
    let mut unwind = unwind;
    for f in tls_functions(module) {
        functions.push(f);
        unwind.push(ryvex_codegen::unwind::Unwind::default());
    }
    let mut data = module.data.clone();
    data.extend(ryvex_codegen::unwind::tables(Arch::Armv7, &functions, &unwind)?);
    Ok(Object { arch: Arch::Armv7, os: ryvex_codegen::Os::Linux, functions, data })
}

/// A function `name() -> ptr` that gives the address, in the running
/// thread, of the thread-local variable `symbol` of ELF, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang: the thread pointer read from `TPIDRURO` (`mrc p15, 0, rX, c13,
/// c0, 3`); local-exec, plus the offset in a word after the code
/// (`R_ARM_TLS_LE32`); initial-exec, plus the offset read from the entry
/// of the global offset table that word gives relative to the place
/// (`R_ARM_TLS_IE32`); general-dynamic, the address of the entry that
/// describes the variable (`R_ARM_TLS_GD32`) given to `__tls_get_addr`,
/// which returns its address. Local-dynamic is general-dynamic, as clang
/// has it on ARM. Each word holds, as its addend, its distance from the
/// address the processor reads for pc in the instruction that adds pc.
///
/// In Thumb-2 ([`ryvex_codegen::thumb`]), the same steps in halfwords
/// ([`tls_access_thumb`]).
pub fn tls_access(name: &str, symbol: &str, model: ryvex_codegen::tls::Model) -> CompiledFunction {
    if ryvex_codegen::thumb::current() {
        return tls_access_thumb(name, symbol, model);
    }
    use ryvex_codegen::tls::Model;
    use ryvex_codegen::{CodeReloc, RelocKind};
    const MRC_TP_R1: u32 = 0xee1d_1f70; // mrc p15, 0, r1, c13, c0, 3
    const ADD_R0_R1_R0: u32 = 0xe081_0000; // add r0, r1, r0
    let reloc = |offset, kind, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    let (words, relocs): (Vec<u32>, _) = match model {
        Model::LocalExec => (
            // ldr r0, [pc, #8]; mrc; add r0, r1, r0; bx lr; the word, at 16.
            vec![0xe59f_0008, MRC_TP_R1, ADD_R0_R1_R0, BX_LR, 0],
            vec![reloc(16, RelocKind::ArmTlsLe32, 0)],
        ),
        Model::InitialExec => (
            // ldr r0, [pc, #12]; mrc; ldr r0, [pc, r0] (pc 16); add; bx lr;
            // the word, at 20.
            vec![0xe59f_000c, MRC_TP_R1, 0xe79f_0000, ADD_R0_R1_R0, BX_LR, 0],
            vec![reloc(20, RelocKind::ArmTlsIe32, 4)],
        ),
        Model::GeneralDynamic | Model::LocalDynamic => (
            // push {fp, lr}; mov fp, sp; ldr r0, [pc, #8]; add r0, pc, r0
            // (pc 20); bl __tls_get_addr; pop {fp, pc}; the word, at 24.
            vec![PUSH_FP_LR, 0xe1a0_b00d, 0xe59f_0008, 0xe08f_0000, 0xebff_fffe, POP_FP_PC, 0],
            vec![
                CodeReloc { offset: 16, kind: RelocKind::ArmCall, symbol: "__tls_get_addr".into(), addend: -8 },
                reloc(24, RelocKind::ArmTlsGd32, 4),
            ],
        ),
    };
    let code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs, align: 4 }
}

/// [`tls_access`] in Thumb-2: the word after the code is read from the
/// address of an instruction (`mov r0, pc`), which is the address of the
/// next one plus 2, as [`inst::thumb`] reads the words it writes among the
/// instructions; `add r0, pc` reads its own address plus 4.
pub fn tls_access_thumb(name: &str, symbol: &str, model: ryvex_codegen::tls::Model) -> CompiledFunction {
    use inst::thumb::{T_BL, T_BX_LR, T_MRC_TP_R1, T_POP_FP_PC, T_PUSH_FP_LR};
    use ryvex_codegen::tls::Model;
    use ryvex_codegen::{CodeReloc, RelocKind};
    const MOV_R0_PC: u32 = 0x4678;
    const ADD_R0_R1: u32 = 0x4408; // add r0, r1
    const ADD_R0_PC: u32 = 0x4478; // add r0, pc
    let ldr_r0 = |k: u32| 0xf8d0_0000 | k; // ldr.w r0, [r0, #k]
    let reloc = |offset, kind, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    let mut asm = Asm::thumb(0, vec![]);
    let relocs = match model {
        Model::LocalExec => {
            // mrc; mov r0, pc (4 + 4); ldr.w r0, [r0, #6]; add r0, r1;
            // bx lr; the word, at 14.
            asm.t32(T_MRC_TP_R1);
            asm.t16(MOV_R0_PC);
            asm.t32(ldr_r0(6));
            asm.t16(ADD_R0_R1);
            asm.t16(T_BX_LR);
            vec![reloc(14, RelocKind::ArmTlsLe32, 0)]
        }
        Model::InitialExec => {
            // mrc; mov r0, pc (8); ldr.w r0, [r0, #10]; add r0, pc (14);
            // ldr r0, [r0]; add r0, r1; bx lr; the word, at 18.
            asm.t32(T_MRC_TP_R1);
            asm.t16(MOV_R0_PC);
            asm.t32(ldr_r0(10));
            asm.t16(ADD_R0_PC);
            asm.t16(0x6800);
            asm.t16(ADD_R0_R1);
            asm.t16(T_BX_LR);
            vec![reloc(18, RelocKind::ArmTlsIe32, 4)]
        }
        Model::GeneralDynamic | Model::LocalDynamic => {
            // push {fp, lr}; mov fp, sp; mov r0, pc (10); ldr.w r0,
            // [r0, #12]; add r0, pc (16); bl __tls_get_addr; pop {fp, pc};
            // the word, at 22.
            asm.t32(T_PUSH_FP_LR);
            asm.t16(0x46eb);
            asm.t16(MOV_R0_PC);
            asm.t32(ldr_r0(12));
            asm.t16(ADD_R0_PC);
            asm.t32(T_BL);
            asm.t32(T_POP_FP_PC);
            vec![
                CodeReloc { offset: 14, kind: RelocKind::ThmCall, symbol: "__tls_get_addr".into(), addend: -4 },
                reloc(22, RelocKind::ArmTlsGd32, 6),
            ]
        }
    };
    asm.word(0);
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code: asm.code, relocs, align: 2 }
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &Module) -> Vec<CompiledFunction> {
    let needed = ryvex_codegen::tls::needed(module);
    needed.into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

impl Backend for Armv7 {
    fn arch(&self) -> Arch {
        Arch::Armv7
    }

    /// See [`compile_module`].
    fn compile(&self, module: &Module) -> Result<Object> {
        compile_module(module, false)
    }
}

impl Backend for Armv7Softfp {
    fn arch(&self) -> Arch {
        Arch::Armv7
    }

    /// As [`Armv7`] compiles it, in the convention of soft float.
    fn compile(&self, module: &Module) -> Result<Object> {
        compile_module(module, true)
    }
}

/// The entry of an executable: calls `main(argc, argv)` with the stack
/// aligned to 16 bytes, then exits with what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0);
    asm.word(0xe59d_0000); // ldr r0, [sp]: argc
    asm.word(0xe28d_1004); // add r1, sp, #4: argv
    asm.word(0xe3cd_d00f); // bic sp, sp, #15
    asm.li(FP, 0); // no caller frame
    let call_at = asm.code.len() as u32;
    asm.word(0xebff_fffe); // bl main
    if !main_returns {
        asm.li(R0, 0);
    }
    asm.li(R7, 248); // exit_group
    asm.word(SVC0);
    asm.word(UDF);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: vec![ryvex_codegen::CodeReloc {
            offset: call_at,
            kind: ryvex_codegen::RelocKind::ArmCall,
            symbol: "main".into(),
            addend: -8,
        }],
        align: 4,
    }
}

/// The functions of the run-time ABI of ARM that C compilers call where
/// ARMv7-A has no instruction: the divisions of 32 and 64 bits and the
/// conversions between `long long` and the floats (`__aeabi_idiv`,
/// `__aeabi_uldivmod`, `__aeabi_l2d`...), written in the IR, exported. They
/// follow the base standard, as that ABI wants: floats as their bits in
/// core registers, a quotient and its remainder as two results (r0 and r1,
/// or r0:r1 and r2:r3). The code of RYVEX does not call them; programs of
/// other compilers linked without their run-time library need them.
pub fn aeabi() -> Module {
    let mut text = String::new();
    for (name, t, div, rem) in [
        ("__aeabi_idivmod", "i32", "sdiv", "srem"),
        ("__aeabi_uidivmod", "i32", "udiv", "urem"),
        ("__aeabi_ldivmod", "i64", "sdiv", "srem"),
        ("__aeabi_uldivmod", "i64", "udiv", "urem"),
    ] {
        text += &format!(
            "export fn @{name}({t}, {t}) -> ({t}, {t}) {{\nb0:\n  v0:{t} = param 0\n  v1:{t} = param 1\n  \
             v2:{t} = {div} v0, v1\n  v3:{t} = {rem} v0, v1\n  retx 1, v3\n  ret v2\n}}\n"
        );
    }
    for (name, op) in [("__aeabi_idiv", "sdiv"), ("__aeabi_uidiv", "udiv")] {
        text += &format!(
            "export fn @{name}(i32, i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  \
             v2:i32 = {op} v0, v1\n  ret v2\n}}\n"
        );
    }
    // The bits of a float in an integer of its size.
    for (name, op, float, bits) in [
        ("__aeabi_l2d", "sitofp", "f64", "i64"),
        ("__aeabi_ul2d", "uitofp", "f64", "i64"),
        ("__aeabi_l2f", "sitofp", "f32", "i32"),
        ("__aeabi_ul2f", "uitofp", "f32", "i32"),
    ] {
        text += &format!(
            "export fn @{name}(i64) -> {bits} {{\nb0:\n  v0:i64 = param 0\n  v1:{float} = {op} v0\n  \
             v2:{bits} = bitcast v1\n  ret v2\n}}\n"
        );
    }
    for (name, op, float, bits) in [
        ("__aeabi_d2lz", "fptosi", "f64", "i64"),
        ("__aeabi_d2ulz", "fptoui", "f64", "i64"),
        ("__aeabi_f2lz", "fptosi", "f32", "i32"),
        ("__aeabi_f2ulz", "fptoui", "f32", "i32"),
    ] {
        text += &format!(
            "export fn @{name}({bits}) -> i64 {{\nb0:\n  v0:{bits} = param 0\n  v1:{float} = bitcast v0\n  \
             v2:i64 = {op} v1\n  ret v2\n}}\n"
        );
    }
    ryvex_ir::parse::module(&text).expect("the functions of the run-time ABI parse")
}

/// Compiles a module that defines `main` into a static Linux executable
/// (ELF32, for ARM).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 4)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = Armv7.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::Cfi;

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
        let obj = Armv7.compile(&m).unwrap();
        assert_eq!(obj.functions.len(), 5);
    }

    #[test]
    fn the_run_time_abi_compiles() {
        let m = aeabi();
        ryvex_ir::verify::module(&m).unwrap();
        assert_eq!(m.functions.len(), 14);
        assert!(Armv7.compile(&m).is_ok());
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
    /// each call is a `bl`, the first one unwinds to the landing block,
    /// `resume` calls `__cxa_end_cleanup`; the frame address is `fp + 8`
    /// at every call.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, false, &|_| false, false).unwrap();
        // @first, @second, __cxa_end_cleanup.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((compiled.code[c.start as usize + 3], c.end - c.start), (0xeb, 4));
        }
        let called: Vec<&str> = compiled.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(called, ["first", "second", "__cxa_end_cleanup"]);
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at <= u.calls[1].start);
        // push {fp, lr}; mov fp, sp: the frame address from fp from then on.
        assert_eq!(
            u.cfi[..4],
            [(4, Cfi::DefCfaOffset(8)), (4, Cfi::Saved(LR, 4)), (4, Cfi::Saved(FP, 8)), (8, Cfi::DefCfaRegister(FP))]
        );
    }

    /// The accesses to a thread-local variable of ELF: each `ldr` of pc
    /// reads the word of the relocation, whose addend is its distance from
    /// what the instruction that adds pc reads for it; general-dynamic
    /// calls `__tls_get_addr`, and so does local-dynamic, as clang has it.
    #[test]
    fn thread_locals_as_clang_reaches_them() {
        use ryvex_codegen::RelocKind;
        use ryvex_codegen::tls::Model;
        for (model, kind, add_pc) in [
            (Model::LocalExec, RelocKind::ArmTlsLe32, None),
            (Model::InitialExec, RelocKind::ArmTlsIe32, Some(8)),
            (Model::GeneralDynamic, RelocKind::ArmTlsGd32, Some(12)),
            (Model::LocalDynamic, RelocKind::ArmTlsGd32, Some(12)),
        ] {
            let f = tls_access("a", "x", model);
            let words: Vec<u32> = f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
            let r = f.relocs.iter().find(|r| r.symbol == "x").unwrap();
            assert_eq!(r.kind, kind, "{model:?}");
            assert_eq!(r.offset as usize, f.code.len() - 4, "{model:?}: the word ends the code");
            // ldr r0, [pc, #imm]: the instruction plus 8 plus imm.
            let at = words.iter().position(|w| w & 0xffff_f000 == 0xe59f_0000).unwrap();
            assert_eq!(4 * at as u32 + 8 + (words[at] & 0xfff), r.offset, "{model:?}");
            assert!(words.contains(&0xee1d_1f70) || add_pc == Some(12), "{model:?}: the thread pointer");
            if let Some(add) = add_pc {
                assert_eq!(r.addend, i64::from(r.offset) - (add + 8), "{model:?}");
            }
            let calls = f.relocs.iter().any(|r| r.kind == RelocKind::ArmCall && r.symbol == "__tls_get_addr");
            assert_eq!(calls, add_pc == Some(12), "{model:?}");
        }
    }

    /// The prologue and the epilogue of a function without a frame.
    #[test]
    fn prologue_and_epilogue() {
        let m = ryvex_ir::parse::module("fn @f(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  ret v0\n}").unwrap();
        let f = compile_function(&m.functions[0]).unwrap();
        let words: Vec<u32> = f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        // push {fp, lr}; mov fp, sp; ...; mov sp, fp; pop {fp, pc}
        assert_eq!(words[..2], [PUSH_FP_LR, 0xe1a0_b00d]);
        assert_eq!(words[words.len() - 2..], [0xe1a0_d00b, POP_FP_PC]);
    }
}
