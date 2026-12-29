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
//! are `vldr` and `vstr` where the IR promises an address aligned to 4 (an
//! access that says nothing of its alignment is aligned on its size, as
//! clang takes those of C), else they go through integer registers: no
//! `vldr`, `ldrd` or `ldm` meets a misaligned address.
//!
//! The older versions of the architecture ([`ryvex_codegen::arm`]: ARMv4T,
//! ARMv5T, ARMv5TE, ARMv6, ARMv6K, ARMv6KZ, as clang reads
//! `arm-linux-gnueabi`, `armv5te-...`, `arm-linux-gnueabihf`) get the same
//! instructions where they have them, others where they do not, in A32
//! only ([`inst`]): constants from `mov` and `orr` and the addresses of
//! symbols from a word after the code (no `movw`); `bfc` as shifts; before
//! ARMv6, `uxtb`, `sxth`... as `and` and shifts, and multiplications whose
//! result is not the register they read first; on ARMv4T, a call through a
//! register as `mov lr, pc` and `bx`, a return as a `pop` into lr and `bx
//! lr`. VFPv2 computes the floats from ARMv6 on, as VFPv3 does; of what
//! VFPv3 added, the code uses only the float constants of `vmov.f64` and
//! `vmov.f32`, on ARMv7-A, whose unit of floats is VFPv3 (as the build
//! attributes say, whatever `-mfpu=` names): before ARMv7, those constants
//! are read from the pool after the function too ([`inst::Inst::FConst`]).
//! Without VFP (ARMv5, ARMv4T, `-mfloat-abi=soft`)
//! the function is rewritten first ([`soft`]): its floats are integers, their
//! operations calls of the run-time ABI of ARM, its divisions of 32 bits
//! calls of functions the backend adds; [`aeabi`] then has the functions of
//! floats too, written with integers ([`softfloat`]). Before ARMv7 the
//! processor takes no misaligned word or halfword (clang's `+strict-align`
//! there): the accesses the IR knows to be misaligned are made of bytes
//! ([`ryvex_codegen::unaligned`]), as clang does. Thread-local variables
//! find the thread pointer with `__aeabi_read_tp` there, as clang has it.
//! The build attributes are clang's for each ([`attributes`]).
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
//! `push {r4-r10, fp, lr}` (the registers of r4 to r10 the function
//! writes, fp and lr), then `fp` (r11) holds the address of the `fp` saved:
//! the caller's `fp` at `[fp]`, the return address at `[fp + 4]`, the
//! arguments on the stack from `[fp + 8]`, the other registers pushed right
//! below `fp`. Below them, the `d` registers saved (`vpush`), the slots,
//! the spill slots (8 bytes each, shared by values that are never live
//! together), the outgoing arguments at the bottom. A return is `pop
//! {r4-r10, fp, pc}`. The stack stays aligned to 8 bytes, as the AAPCS
//! wants; a slot is aligned to 8 at most.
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
//! `fp`, moved down to the lowest register saved, the `d` registers popped
//! from there, then the core ones up to `fp` and `lr` in one mask: three
//! bytes for a function that saves no other register (`0x9b 0x84 0x80`, in
//! the index itself). A
//! function that calls nothing is never unwound from. A landing block finds
//! the exception in r0 and the selector in r1; `resume` calls
//! `__cxa_end_cleanup` in C++, as clang does on ARM, `_Unwind_Resume` in the
//! other languages.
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
//!
//! A `switch` of many cases close to each other adds four times its number
//! to pc, which goes to one of the `b` that follow, one for each value
//! ([`ryvex_codegen::switches`]): a table without a relocation, and no data
//! among the code, which in Thumb-2 a linker or a disassembler would have to
//! be told of. An entry reaches what any `b` does.

pub mod atomics;
pub mod inst;
pub mod lower;
pub mod soft;
pub mod softfloat;

use inst::*;
use ryvex_codegen::int64::{Helper, Names};
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Access, Class, MachInst, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unaligned;
use ryvex_codegen::unwind::Unwind;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{BinOp, ByteOrder, CastOp, Function, Inst as I, Linkage, Module, Type, Value};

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
/// values in memory; r11 is the frame pointer. Values in memory share
/// their spill slots where they are never live together; in Thumb-2 they
/// are read into a low register where one is free (2 bytes from sp).
struct Regs {
    thumb: bool,
    /// The function calls one that may return twice: the second return
    /// reads values that no edge says are live since, in slots that no
    /// other value may take.
    twice: bool,
}

/// r0 to r7: the registers of the instructions of 2 bytes of Thumb-2.
const LOW_REGS: [u8; 8] = [R0, R1, R2, R3, R4, 5, 6, R7];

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

    fn share_slots(&self) -> bool {
        !self.twice
    }

    fn reload_regs(&self, class: Class) -> &[u8] {
        if self.thumb && class == Class::Int { &LOW_REGS } else { &[] }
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
    let profile = ryvex_codegen::arm::current();
    if thumb && !profile.level.has_v7() {
        return Err(Error(format!(
            "@{}: RYVEX writes Thumb-2 code, which ARMv7 has, not the Thumb-1 of {}: compile it in A32 (-marm)",
            f.name,
            profile.level.name()
        )));
    }
    if profile.soft_float() && !soft {
        return Err(Error(format!(
            "@{}: the hard-float convention passes floats in the registers of VFP, which {} without VFP does not \
             have",
            f.name,
            profile.level.name()
        )));
    }
    let f = &*ryvex_codegen::asm::barriers(f, "ARMv7", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // Before ARMv7, no word or halfword at a misaligned address (clang's
    // `+strict-align` on Linux): those the IR knows of, and those whose
    // alignment is only hinted, are split. ARMv7 takes them in the core
    // registers, which the floats go through.
    let f = &*if profile.level.has_v7() {
        std::borrow::Cow::Borrowed(f)
    } else {
        unaligned::expand(
            f,
            unaligned::Target { order: ByteOrder::Little, ptr: 4, int_most: 4, float_most: 4, hints: true },
        )
    };
    // The high half of a product of two `i64`, which has no instruction.
    let f = &*ryvex_codegen::products::expand(f, &|_| false);
    // `clz` from ARMv5T on, `rev` from ARMv6, `rbit` (for `ctz`) from
    // ARMv7: elsewhere shifts and masks.
    let level = profile.level;
    let f = &*ryvex_codegen::bits::expand(f, true, &|op, t| {
        t == ryvex_ir::Type::I32
            && match op {
                ryvex_ir::UnOp::Clz => level.has_blx(),
                ryvex_ir::UnOp::Bswap => level.has_v6(),
                _ => level.has_v7(),
            }
    });
    // The roundings of floats the processor has no instruction for (none in VFPv3).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| false);
    // No fused multiplication-addition in VFPv3: `fma` is called.
    let f = &*ryvex_codegen::fma::expand(f, &|_| false);
    // Without VFP, the floats as integers and their operations as calls.
    let softened = if profile.soft_float() { Some(soft::soften(f)?) } else { None };
    let f = softened.as_deref().unwrap_or(f);
    ryvex_codegen::results::refuse_convs(f, "ARMv7", &[])?;
    // See [`lower::result_locs`]; without VFP, those in the registers of
    // VFP are refused too.
    ryvex_codegen::results::refuse(f, "ARMv7", |types, _| {
        let locs = lower::result_locs(&if soft { lower::in_core_registers(types) } else { types.to_vec() });
        locs.is_some_and(|l| profile.vfp || l.iter().flatten().all(|p| matches!(p, lower::Part::Gpr(_))))
    })?;
    let prepared = Prepared::for_arch(f, Arch::Armv7);
    let mut lowered = lower::lower(&prepared, soft, thumb);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && pic
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs { thumb, twice: f.calls_returns_twice() }, &mut lowered.code);
    straightened(&mut lowered.code.blocks);
    repeat_heads(&mut lowered.code.blocks);
    forwarded(&mut lowered.code.blocks);
    // Every register the code names: the allocator counts those it writes,
    // not the scratch registers it only reloads into (d14 and d15 are saved
    // ones).
    let mut named = alloc.written;
    for block in &mut lowered.code.blocks {
        for inst in &mut block.insts {
            inst.regs(&mut |r, _: Access| named |= 1u128 << r.num());
        }
    }
    // The frame, below fp: the saved registers (4 bytes for a core one, 8
    // for a `d` one), then the slots and the spills (8 bytes each); the
    // outgoing arguments at the bottom.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| named & (1 << r) != 0).collect();
    // fp is aligned to 8, as the stack is: a slot aligned beyond has its
    // address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the first below
    // them, above the other slots.
    overalign::check_frame(
        "ARMv7",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -(inst::saved_bytes(&saved).next_multiple_of(8) as i32);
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
    // The spill slots the code reads and writes the most nearest to sp,
    // where the instructions are the shortest.
    let mut uses = vec![0u32; alloc.spill_slots as usize];
    for inst in lowered.code.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::LoadFrame { at: FrameRef::Spill(k), .. } | Inst::StoreFrame { at: FrameRef::Spill(k), .. } = inst {
            uses[*k as usize] += 1;
        }
    }
    let mut order: Vec<u32> = (0..alloc.spill_slots).collect();
    order.sort_by_key(|&k| uses[k as usize]);
    let mut spill_at = vec![0; order.len()];
    for (at, &k) in order.iter().enumerate() {
        spill_at[k as usize] = at as u32;
    }
    // A function that calls nothing and keeps nothing in its frame needs no
    // frame pointer.
    let framed = lowered.code.blocks.iter().flat_map(|b| &b.insts).any(|i| {
        matches!(
            i,
            Inst::CallSym { .. }
                | Inst::CallReg { .. }
                | Inst::LoadFrame { .. }
                | Inst::StoreFrame { .. }
                | Inst::LeaFrame { .. }
                | Inst::StackAlloc { .. }
                | Inst::ReadSp { .. }
                | Inst::WriteSp { .. }
                | Inst::Landing
        )
    });
    let leaf = (!framed && !dynamic && home == 0 && size == inst::saved_bytes(&saved).next_multiple_of(8))
        .then_some(if saved.is_empty() && named & (1 << LR) == 0 { Leaf::Bare } else { Leaf::Pushes });
    let size = if leaf.is_some() { inst::saved_bytes(&saved) } else { size };
    let frame =
        Frame { slot_offsets, slot_places, spill_base, spill_at, saved, size, dynamic, outgoing, home, pic, leaf };

    // The prologue ([`Asm::prologue`]), then the blocks. Thumb-2 code is
    // written twice: with branches of 4 bytes, then with those of 2 bytes
    // that reach their blocks ([`Asm::shortened`]); and each instruction
    // knows whether the flags it leaves are read.
    let blocks = &lowered.code.blocks;
    let write = |mut asm: Asm, map: &mut Recorder| {
        asm.prologue(&frame);
        for (bi, block) in blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1..blocks.len()).find(|&j| !blocks[j].insts.is_empty());
            let live = if thumb { inst::thumb::flags_live_after(&block.insts) } else { vec![] };
            let mut i = 0;
            while i < block.insts.len() {
                map.at(block, i, asm.code.len());
                // In Thumb-2, `cmp r, #0` and `beq` or `bne` are one
                // instruction where they can be (`cbz`, `cbnz`).
                let after = live.get(i + 1).copied().unwrap_or(true);
                if thumb && let Some((reg, cond, target)) = inst::thumb::zero_branch(&block.insts[i..], after) {
                    map.at(block, i + 1, asm.code.len());
                    asm.t_branch_zero(reg, cond, target);
                    i += 2;
                    continue;
                }
                asm.flags_live = live.get(i).copied().unwrap_or(false);
                asm.emit(&block.insts[i], &frame, next);
                i += 1;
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
        // A32 is written again while a float constant does not reach the
        // pool after the code: those that do not are in the code.
        let mut far = vec![];
        loop {
            let mut asm = Asm::new(blocks.len());
            asm.far = far.clone();
            let asm = write(asm, &mut map);
            let misses = asm.pool_misses();
            if misses.is_empty() {
                break asm;
            }
            far.extend(misses);
            map = Recorder::new();
        }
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
        CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align, thumb };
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

/// The branches once the registers are allocated: those to a block that
/// only jumps (the copies of its edge gone) go where it jumps, such blocks
/// that nothing reaches any more are left empty (nothing written), and
/// `b<cond> next; b far` is `b<!cond> far`, the next block reached by
/// falling through.
fn straightened(blocks: &mut [regalloc::VBlock<Inst>]) {
    let only_jump = |b: &regalloc::VBlock<Inst>| match b.insts[..] {
        [Inst::Jump { target }] => Some(target),
        _ => None,
    };
    let to: Vec<usize> = (0..blocks.len())
        .map(|mut t| {
            for _ in 0..blocks.len() {
                match only_jump(&blocks[t]) {
                    Some(u) if u != t => t = u,
                    _ => break,
                }
            }
            t
        })
        .collect();
    let mut reached = vec![false; blocks.len()];
    reached[0] = true;
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        match inst {
            Inst::Jump { target } | Inst::Branch { target, .. } => {
                *target = to[*target];
                reached[*target] = true;
            }
            Inst::TableJump { targets, .. } => {
                *targets = targets.iter().map(|&t| to[t]).collect();
                targets.iter().for_each(|&t| reached[t] = true);
            }
            Inst::UnwindTo { block } => reached[*block] = true,
            _ => {}
        }
    }
    for s in blocks.iter_mut().flat_map(|b| &mut b.succs) {
        *s = to[*s];
    }
    for bi in 1..blocks.len() {
        let ends = matches!(
            blocks[bi - 1].insts.last(),
            Some(Inst::Jump { .. } | Inst::TableJump { .. } | Inst::Ret { .. } | Inst::Trap) | None
        );
        if !reached[bi] && ends && only_jump(&blocks[bi]).is_some() {
            blocks[bi].insts.clear();
            blocks[bi].succs.clear();
        }
    }
    for bi in 0..blocks.len() {
        let next = (bi + 1..blocks.len()).find(|&j| !blocks[j].insts.is_empty());
        if let [.., Inst::Branch { cond, target }, Inst::Jump { target: far }] = &mut blocks[bi].insts[..]
            && Some(*target) == next
            && *cond != Cond::Al
        {
            (*cond, *target, *far) = (cond.invert(), *far, *target);
        }
    }
}

/// Writes the heads of loops that end in a table of jumps again at the end
/// of the blocks that jump to them ([`ryvex_codegen::switches`]). Those that
/// nothing reaches any more are left empty.
fn repeat_heads(blocks: &mut [regalloc::VBlock<Inst>]) {
    use ryvex_codegen::switches::{self, End};
    let skipped = switches::repeat_heads(
        blocks,
        |i| match i {
            Inst::TableJump { .. } => End::Table,
            Inst::Jump { target } => End::Jump(*target),
            _ => End::Other,
        },
        |i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Svc { .. } | Inst::UnwindTo { .. }),
        |i, b| matches!(i, Inst::Branch { target, .. } | Inst::Jump { target } if *target == b),
    );
    for (block, skipped) in blocks.iter_mut().zip(skipped) {
        if skipped {
            block.insts.clear();
        }
    }
}

/// The words stored in the frame and read back in the same block while
/// the register stored still holds them: read from that register (a `mov`,
/// nothing when it is the same one). A spill slot is written by its stores
/// alone; the slots of the IR by any store or call, which forget them.
fn forwarded(blocks: &mut [regalloc::VBlock<Inst>]) {
    for block in blocks {
        let mut held: Vec<(FrameRef, regalloc::Reg)> = vec![];
        for inst in &mut block.insts {
            if let Inst::LoadFrame { w: Width::W, dst, at } = *inst
                && let Some(&(_, src)) = held.iter().find(|(a, _)| *a == at)
            {
                *inst = Inst::Mov { dst, src };
            }
            let spill = |at: &FrameRef| matches!(at, FrameRef::Spill(_));
            match inst {
                Inst::StoreFrame { at: FrameRef::OutArg(_), .. } => held.clear(),
                Inst::StoreFrame { w, src, at } => {
                    let at = *at;
                    held.retain(|(a, _)| if spill(&at) { *a != at } else { spill(a) });
                    if *w == Width::W {
                        held.push((at, *src));
                    }
                    continue;
                }
                Inst::Store { .. } | Inst::FStore { .. } => held.retain(|(a, _)| spill(a)),
                Inst::Alu { .. }
                | Inst::Mov { .. }
                | Inst::MovOp { .. }
                | Inst::MovCond { .. }
                | Inst::SetCond { .. }
                | Inst::LoadImm { .. }
                | Inst::Cmp { .. }
                | Inst::Mul { .. }
                | Inst::Umull { .. }
                | Inst::Smull { .. }
                | Inst::Ext { .. }
                | Inst::Sat { .. }
                | Inst::ShiftReg { .. }
                | Inst::Load { .. }
                | Inst::LeaFrame { .. }
                | Inst::LoadFrame { .. }
                | Inst::LeaSym { .. }
                | Inst::LoadGot { .. }
                | Inst::FAlu { .. }
                | Inst::FMulAcc { .. }
                | Inst::FLoad { .. }
                | Inst::FUn { .. }
                | Inst::FMov { .. }
                | Inst::FConst { .. }
                | Inst::FMovCond { .. }
                | Inst::FCmp { .. }
                | Inst::CvtFF { .. }
                | Inst::CvtIF { .. }
                | Inst::CvtFI { .. }
                | Inst::MovIF { .. }
                | Inst::MovFI { .. }
                | Inst::MovIF64 { .. }
                | Inst::FInsertHigh { .. }
                | Inst::FExtractHigh { .. }
                | Inst::Jump { .. }
                | Inst::Branch { .. }
                | Inst::TrapIf { .. }
                | Inst::UnwindTo { .. } => {}
                _ => held.clear(),
            }
            // What the instruction writes no longer holds what was stored.
            inst.regs(&mut |r, access| {
                if access != Access::Use {
                    held.retain(|(_, h)| *h != *r);
                }
            });
        }
    }
}

/// The functions of [`ryvex_codegen::int64`] a function calls, those of
/// the lanes of its vectors too, which are computed lane by lane.
fn helpers_of(f: &Function, needed: &mut Vec<Helper>) {
    let scalar = |t: Type| t.lane().map_or(t, |l| l.ty());
    // The divisions by a power of two are shifts (`lower`), no call.
    let by_shifts = |b: &Value| matches!(f.inst(*b), I::Iconst(k) if k.is_power_of_two() && *k > 1 && *k < 1 << 63);
    for d in &f.insts {
        let ty = d.ty.map(scalar);
        let h = match &d.inst {
            I::Bin(BinOp::UDiv | BinOp::SDiv | BinOp::URem, _, b, _) if by_shifts(b) => continue,
            I::Bin(BinOp::SDiv | BinOp::SRem, ..) | I::VBin(BinOp::SDiv | BinOp::SRem, ..) if ty == Some(Type::I64) => {
                Helper::SDivMod
            }
            I::Bin(BinOp::UDiv | BinOp::URem, ..) | I::VBin(BinOp::UDiv | BinOp::URem, ..) if ty == Some(Type::I64) => {
                Helper::UDivMod
            }
            // Without VFP, the run-time ABI converts ([`soft`]).
            I::Cast(..) if ryvex_codegen::arm::current().soft_float() => continue,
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
    let with = if needed.is_empty() { None } else { NAMES.add_to(module, &needed) };
    // Without VFP, the divisions of 32 bits call functions of their own
    // ([`soft`]), those of 64 bits too.
    let all = with.as_ref().unwrap_or(module);
    if !ryvex_codegen::arm::current().soft_float()
        || all.function(soft::UDIV32).is_some()
        || !all.functions.iter().any(divides_32)
    {
        return with;
    }
    let mut out = with.unwrap_or_else(|| module.clone());
    for mut f in soft::div32_functions() {
        f.linkage = Linkage::Local;
        out.functions.push(f);
    }
    Some(out)
}

/// Whether a function divides integers of 32 bits or fewer (or its lanes)
/// by a value the backend does not divide by multiplying (see [`lower`]).
fn divides_32(f: &Function) -> bool {
    let scalar = |t: Type| t.lane().map_or(t, |l| l.ty());
    f.insts.iter().any(|d| {
        let (op, b) = match &d.inst {
            I::Bin(op, _, b, _) | I::VBin(op, _, b) => (*op, *b),
            _ => return false,
        };
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        if !signed && !matches!(op, BinOp::UDiv | BinOp::URem) {
            return false;
        }
        let Some(t) = d.ty.map(scalar).filter(|t| matches!(t, Type::I8 | Type::I16 | Type::I32 | Type::Ptr)) else {
            return false;
        };
        let signed = signed && t != Type::Ptr;
        match f.inst(b) {
            I::Iconst(c) => {
                let c = if signed { t.sext(*c) as u64 } else { c & ((1u64 << t.bits().min(32)) - 1) };
                ryvex_codegen::divconst::plan(c, 32, signed).is_none()
            }
            _ => true,
        }
    })
}

/// The object of a module: after the functions of the module, the
/// functions of [`ryvex_codegen::int64`] they call. The memory functions of
/// the C library are called with the size of 32 bits it takes
/// ([`ryvex_codegen::runtime::narrow_sizes`]). After the data of the module
/// come the unwinding tables of its functions (see
/// [`ryvex_codegen::unwind`]). `soft`: the convention of soft float.
fn compile_module(module: &Module, soft: bool) -> Result<Object> {
    let lowered = ryvex_codegen::weak::addresses_in_memory(module);
    let module = &*lowered;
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
    let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::Armv7)
        .map(|f| reuse.unwinding(f, || compile(f, pic, &got, soft)))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    // The addresses of the thread-local variables it reaches, never
    // unwound through (EXIDX_CANTUNWIND).
    let mut functions = functions;
    let mut unwind = unwind;
    // The atomic operations it calls, neither.
    for f in tls_functions(module).into_iter().chain(atomics::atomics(module)) {
        functions.push(f);
        unwind.push(ryvex_codegen::unwind::Unwind::default());
    }
    let mut data = module.data.clone();
    data.extend(ryvex_codegen::unwind::tables(Arch::Armv7, &functions, &unwind)?);
    data.push(attributes(soft));
    Ok(Object::of(module, Arch::Armv7, ryvex_codegen::Os::Linux, functions, data))
}

/// The build attributes of the objects (`.ARM.attributes`), those clang
/// writes for the same target, which say to the linkers and to the tools
/// that read the code (`llvm-objdump` with no `--triple`) what it is:
/// ARMv7-A, A32 and Thumb-2 permitted, 4-byte `wchar_t`, enums of 4 bytes,
/// 8-byte alignment of the stack, IEEE-754 floating point; VFPv3-D16 and
/// the arguments in the VFP registers (`Tag_ABI_VFP_args`) on Linux
/// (`arm-linux-gnueabihf`, `-mfpu=vfpv3-d16`); VFPv3 and NEON on Android
/// (`armv7a-linux-androideabi`) and with the soft-float convention of
/// Linux (`armv7a-linux-gnueabi`), whose arguments have no attribute.
/// clang writes no `Tag_CPU_name` for `-march=armv7-a`, nor do these.
///
/// Before ARMv7 ([`ryvex_codegen::arm`]), those of clang for the version:
/// the processor it names (`Tag_CPU_name`: `arm7tdmi`, `arm1022e`,
/// `arm1176jzf-s`...), the version (`Tag_CPU_arch`, 6 for every ARMv6),
/// Thumb-1 permitted, VFPv2 where the code computes with VFP (none
/// without), no unaligned access (clang's `+strict-align` there), and the
/// security extensions on ARMv6KZ (`Tag_Virtualization_use`).
///
/// What the build optimizes for (`Tag_ABI_optimization_goals`), when the
/// build says it ([`ryvex_codegen::opt_goal`]): clang 21 writes it on Linux
/// with the value of the option `-O` (the best debugging for `-O0` and
/// without one, speed for `-O1`, `-O2`, `-Og`, more of it for `-O3` and
/// `-Ofast`, size for `-Os`, more of it for `-Oz`), and not for Android,
/// whose builds set none.
pub fn attributes(soft: bool) -> ryvex_ir::Data {
    let profile = ryvex_codegen::arm::current();
    let level = profile.level;
    // Tag_conformance "2.09", then the tags in their order, each a byte
    // with its value (the numbers of the ARM ABI addenda).
    let mut tags = vec![67];
    tags.extend_from_slice(b"2.09\0");
    if let Some(cpu) = level.cpu_name() {
        tags.push(5); // Tag_CPU_name
        tags.extend_from_slice(cpu.as_bytes());
        tags.push(0);
    }
    tags.extend_from_slice(&[6, level.cpu_arch()]); // Tag_CPU_arch
    if level.has_v7() {
        tags.extend_from_slice(&[7, b'A']); // Tag_CPU_arch_profile: application
    }
    tags.extend_from_slice(&[
        8,
        1, // Tag_ARM_ISA_use
        9,
        if level.has_v7() { 2 } else { 1 }, // Tag_THUMB_ISA_use: Thumb-2, Thumb-1
    ]);
    if !profile.vfp {
        // No unit of floats.
    } else if !level.has_v7() {
        tags.extend_from_slice(&[10, 2]); // Tag_FP_arch: VFPv2
    } else if soft {
        tags.extend_from_slice(&[10, 3, 12, 1]); // Tag_FP_arch: VFPv3; Tag_Advanced_SIMD_arch: NEON
    } else {
        tags.extend_from_slice(&[10, 4]); // Tag_FP_arch: VFPv3-D16
    }
    tags.extend_from_slice(&[
        14, 0, // Tag_ABI_PCS_R9_use: a register like the others
        15, 1, // Tag_ABI_PCS_RW_data: relative to pc
        16, 1, // Tag_ABI_PCS_RO_data: relative to pc
        17, 2, // Tag_ABI_PCS_GOT_use: through the GOT
        18, 4, // Tag_ABI_PCS_wchar_t: 4 bytes
        20, 1, // Tag_ABI_FP_denormal: IEEE-754
        21, 0, // Tag_ABI_FP_exceptions: none
        23, 3, // Tag_ABI_FP_number_model: IEEE-754
        24, 1, // Tag_ABI_align_needed: 8 bytes
        25, 1, // Tag_ABI_align_preserved: 8 bytes
        26, 2, // Tag_ABI_enum_size: 4 bytes
    ]);
    if !soft {
        tags.extend_from_slice(&[28, 1]); // Tag_ABI_VFP_args: in the VFP registers
    }
    // Tag_ABI_optimization_goals: what the option -O of the build says.
    if let Some(goal) = ryvex_codegen::opt_goal::current() {
        tags.extend_from_slice(&[30, goal as u8]);
    }
    tags.extend_from_slice(&[
        34,
        level.has_v7() as u8, // Tag_CPU_unaligned_access: as ARMv6 has it, or none
        38,
        1, // Tag_ABI_FP_16bit_format: IEEE-754
    ]);
    if level == ryvex_codegen::arm::Level::V6kz {
        tags.extend_from_slice(&[68, 1]); // Tag_Virtualization_use: TrustZone
    }
    // Format 'A', a subsection of the vendor "aeabi" (its size, its name),
    // with the attributes of the whole file (Tag_File, its size).
    let file = 5 + tags.len() as u32;
    let vendor = 4 + 6 + file;
    let mut bytes = vec![b'A'];
    bytes.extend_from_slice(&vendor.to_le_bytes());
    bytes.extend_from_slice(b"aeabi\0");
    bytes.push(1);
    bytes.extend_from_slice(&file.to_le_bytes());
    bytes.extend_from_slice(&tags);
    ryvex_ir::Data {
        name: "__ryvex_arm_attributes".into(),
        linkage: Linkage::Local,
        writable: false,
        align: 1,
        bytes,
        zeros: 0,
        section: Some(ryvex_codegen::elf::ARM_ATTRIBUTES.into()),
        relocs: vec![],
    }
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
    let level = ryvex_codegen::arm::current().level;
    if !level.has_v7() {
        return tls_access_v6(name, symbol, model, level);
    }
    tls_access_v7(name, symbol, model)
}

/// [`tls_access`] in A32 on ARMv7.
fn tls_access_v7(name: &str, symbol: &str, model: ryvex_codegen::tls::Model) -> CompiledFunction {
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
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs, align: 4, thumb: false }
}

/// [`tls_access`] before ARMv7, as clang writes it there: the thread pointer
/// from `__aeabi_read_tp`, which writes r0 alone (the C library has it, the
/// processor having no `TPIDRURO` before ARMv6K and clang reading it from
/// ARMv7 on); `push {fp, lr}` around the call. On ARMv4T, the return is a
/// `pop` into lr and `bx lr`.
fn tls_access_v6(
    name: &str,
    symbol: &str,
    model: ryvex_codegen::tls::Model,
    level: ryvex_codegen::arm::Level,
) -> CompiledFunction {
    use ryvex_codegen::tls::Model;
    use ryvex_codegen::{CodeReloc, RelocKind};
    const ADD_R0_R0_R1: u32 = 0xe080_0001; // add r0, r0, r1
    const READ_TP: u32 = 0xebff_fffe; // bl __aeabi_read_tp
    let ret: &[u32] = if level.has_blx() { &[POP_FP_PC] } else { &[0xe8bd_4800, BX_LR] };
    if matches!(model, Model::GeneralDynamic | Model::LocalDynamic) {
        // As on ARMv7: no thread pointer.
        let mut f = tls_access_v7(name, symbol, model);
        if !level.has_blx() {
            // pop {fp, lr}; bx lr: the word one further, which the `ldr`
            // reads 4 bytes further and the `add` of pc 4 bytes further
            // from it.
            let mut words: Vec<u32> = f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().expect("4"))).collect();
            words.splice(5..6, ret.iter().copied());
            words[2] += 4;
            f.code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            let word = f.relocs.iter_mut().find(|r| r.symbol == symbol).expect("the word");
            word.offset += 4;
            word.addend += 4;
        }
        return f;
    }
    // push {fp, lr}; ldr r1, [pc, #k] (the word); [ldr r1, [pc, r1]];
    // bl __aeabi_read_tp; add r0, r0, r1; the return; the word.
    let ie = model == Model::InitialExec;
    let mut words = vec![PUSH_FP_LR, 0xe59f_1000];
    if ie {
        words.push(0xe79f_1001); // ldr r1, [pc, r1]
    }
    let call_at = 4 * words.len() as u32;
    words.extend([READ_TP, ADD_R0_R0_R1]);
    words.extend_from_slice(ret);
    let word_at = 4 * words.len() as u32;
    words.push(0);
    // The `ldr` of the word reads its own address (4) plus 8.
    words[1] |= word_at - 12;
    let mut relocs =
        vec![CodeReloc { offset: call_at, kind: RelocKind::ArmCall, symbol: "__aeabi_read_tp".into(), addend: -8 }];
    relocs.push(if ie {
        // The second `ldr` reads its own address (8) plus 8.
        CodeReloc { offset: word_at, kind: RelocKind::ArmTlsIe32, symbol: symbol.into(), addend: word_at as i64 - 16 }
    } else {
        CodeReloc { offset: word_at, kind: RelocKind::ArmTlsLe32, symbol: symbol.into(), addend: 0 }
    });
    let code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs, align: 4, thumb: false }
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
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code: asm.code, relocs, align: 2, thumb: true }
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
        thumb: false,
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
///
/// For a processor without VFP ([`ryvex_codegen::arm`]), whose code calls
/// the functions of floats of the run-time ABI, those of
/// [`softfloat`] instead of the conversions, written with integers alone.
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
    if ryvex_codegen::arm::current().soft_float() {
        let mut m = ryvex_ir::parse::module(&text).expect("the functions of the run-time ABI parse");
        m.functions.extend(softfloat::functions());
        return m;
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
/// (ELF32, for ARM). For a processor without VFP ([`ryvex_codegen::arm`]),
/// the functions of floats it calls are those of [`softfloat`], and `sqrt`
/// and `sqrtf` too.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    // Without VFP, the functions of the run-time ABI it calls, and the
    // square roots of the C library.
    if ryvex_codegen::arm::current().soft_float() {
        let defined: std::collections::HashSet<String> = module.functions.iter().map(|f| f.name.clone()).collect();
        let runtime = aeabi().functions.into_iter().chain(softfloat::sqrt_functions());
        module.functions.extend(runtime.filter(|f| !defined.contains(&f.name)));
    }
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 4)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = if ryvex_codegen::arm::current().hard_float {
        Armv7.compile(&module)?
    } else {
        Armv7Softfp.compile(&module)?
    };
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
    /// `resume` calls `__cxa_end_cleanup` in C++; the frame address is `fp + 8`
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
        let f = ryvex_ir::parse::function(&GUARDED.replace("__gxx_personality_v0", "rust_eh_personality")).unwrap();
        let (compiled, _) = compile(&f, false, &|_| false, false).unwrap();
        let called: Vec<&str> = compiled.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(called, ["first", "second", "_Unwind_Resume"]);
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at <= u.calls[1].start);
        // push {r4-r7, fp, lr}; add fp, sp, #16: the frame address from fp
        // from then on, each register right below the one above it.
        let mut rules = vec![(4, Cfi::DefCfaOffset(24)), (4, Cfi::Saved(LR, 4)), (4, Cfi::Saved(FP, 8))];
        rules.extend((4..8).map(|r| (4, Cfi::Saved(r, 4 * (10 - r as u32)))));
        rules.push((8, Cfi::DefCfa(FP, 8)));
        assert_eq!(u.cfi[..rules.len()], rules);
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

    /// The build attributes, byte for byte those of clang 21 at `-O2`:
    /// `arm-linux-gnueabihf -march=armv7-a -mfpu=vfpv3-d16`, then
    /// `armv7a-linux-androideabi`; in a section of their own, of no symbol.
    /// `Tag_ABI_optimization_goals` (30) on Linux as clang writes it for
    /// `-O0` (6), `-O2` (1) and `-Os` (3), none when the build says no goal
    /// (Android, whose builds set none).
    #[test]
    fn build_attributes() {
        use ryvex_codegen::opt_goal::{self, Goal};
        let hex = |s: &str| -> Vec<u8> {
            let s: String = s.split_whitespace().collect();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let header = |n: u8| format!("41{:02x}000000 61656162 690001{:02x} 000000", n + 0x0a, n);
        let common = "43322e30 3900060a 07410801 09020a0";
        let linux = |goal: &str| {
            let n = if goal.is_empty() { 0x31 } else { 0x33 };
            hex(&format!(
                "{} {common}4 0e000f01 10011102 12041401 15001703 18011901 1a021c01 {goal} 22012601",
                header(n)
            ))
        };
        let android =
            hex(&format!("{} {common}3 0c010e00 0f011001 11021204 14011500 17031801 19011a02 22012601", header(0x31)));
        let m = ryvex_ir::parse::module("export fn @f() -> i32 {\nb0:\n  v0:i32 = iconst 1\n  ret v0\n}").unwrap();
        let section = |soft: bool, goal: Option<Goal>| {
            let obj = opt_goal::with(goal, || if soft { Armv7Softfp.compile(&m) } else { Armv7.compile(&m) }).unwrap();
            let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
            let names = String::from_utf8_lossy(&bytes).into_owned();
            assert!(!names.contains("__ryvex_arm_attributes"));
            ryvex_codegen::elf::section(&bytes, ryvex_codegen::elf::ARM_ATTRIBUTES).unwrap().map(<[u8]>::to_vec)
        };
        assert_eq!(section(false, Some(Goal::Speed)), Some(linux("1e01")));
        assert_eq!(section(false, Some(Goal::BestDebugging)), Some(linux("1e06")));
        assert_eq!(section(false, Some(Goal::Size)), Some(linux("1e03")));
        assert_eq!(section(false, None), Some(linux("")));
        assert_eq!(section(true, None), Some(android));
    }

    /// The build attributes before ARMv7 and with the soft-float convention
    /// of Linux, byte for byte those of clang 21 at `-O2` for each triple
    /// (Linux with the goal of `-O2`, Android without).
    #[test]
    fn build_attributes_of_each_version() {
        use ryvex_codegen::arm::Profile;
        use ryvex_codegen::opt_goal::{self, Goal};
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        // The header of the section (its size, "aeabi", Tag_File and its
        // size), Tag_conformance; the tags of the convention.
        let head = |n: u8| format!("41{:02x}00000061656162690001{:02x}00000043322e303900", n + 0x0a, n);
        let common = "0e000f01100111021204140115001703180119011a02";
        let v4t = "0561726d3774646d6900060208010901";
        let v5t = "0561726d313074646d6900060308010901";
        let v5te = "0561726d313032326500060408010901";
        let v6 = "0561726d313133366a662d73000606080109010a02";
        let v6k = "056d70636f7265000606080109010a02";
        let v6kz = "0561726d313137366a7a662d73000606080109010a02";
        let v7 = "060a0741080109020a030c01";
        for (triple, android, expected) in [
            ("arm-linux-gnueabi", false, format!("{}{v4t}{common}1e0122002601", head(0x37))),
            ("arm-linux-androideabi21", true, format!("{}{v4t}{common}22002601", head(0x35))),
            ("armv5t-linux-gnueabi", false, format!("{}{v5t}{common}1e0122002601", head(0x38))),
            ("armv5te-linux-gnueabi", false, format!("{}{v5te}{common}1e0122002601", head(0x37))),
            ("armv6-linux-gnueabihf", false, format!("{}{v6}{common}1c011e0122002601", head(0x3e))),
            ("armv6-linux-androideabi21", true, format!("{}{v6}{common}22002601", head(0x3a))),
            ("armv6k-linux-gnueabihf", false, format!("{}{v6k}{common}1c011e0122002601", head(0x39))),
            ("arm-linux-gnueabihf", false, format!("{}{v6kz}{common}1c011e01220026014401", head(0x41))),
            ("armv7a-linux-gnueabi", false, format!("{}{v7}{common}1e0122012601", head(0x33))),
        ] {
            let (arch, env) = triple.split_once('-').unwrap();
            let profile = Profile::of_triple(arch, env.ends_with("hf")).unwrap().unwrap();
            let goal = (!android).then_some(Goal::Speed);
            let m = ryvex_ir::parse::module("export fn @f() -> i32 {\nb0:\n  v0:i32 = iconst 1\n  ret v0\n}").unwrap();
            let bytes =
                ryvex_codegen::arm::with(profile, || {
                    let obj = opt_goal::with(goal, || {
                        if profile.hard_float { Armv7.compile(&m) } else { Armv7Softfp.compile(&m) }
                    })
                    .unwrap();
                    ryvex_codegen::elf::write_object(&obj).unwrap()
                });
            let section = ryvex_codegen::elf::section(&bytes, ryvex_codegen::elf::ARM_ATTRIBUTES).unwrap().unwrap();
            assert_eq!(section, hex(&expected), "{triple}");
        }
    }

    /// Before ARMv7, a word or a halfword the IR says is misaligned is read
    /// and written byte by byte (`ldrb`, `strb`), as clang does there
    /// (`+strict-align`); ARMv7 reads and writes it whole.
    #[test]
    fn misaligned_accesses_before_armv7() {
        let text = "fn @f(ptr) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:i32 = load v0+1 align 1\n  \
                    v2:i16 = load v0+6 align 1\n  store v1, v0+9 align 1\n  store v2, v0+15 align 1\n  \
                    v3:i32 = zext v2\n  v4:i32 = add v1, v3\n  ret v4\n}";
        let m = ryvex_ir::parse::module(text).unwrap();
        let words = |name: &str| -> Vec<u32> {
            let profile = ryvex_codegen::arm::Profile::parse_name(name).unwrap();
            let f = ryvex_codegen::arm::with(profile, || compile_function_softfp(&m.functions[0])).unwrap();
            f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
        };
        // `ldr`/`str` of a word, `ldrh`/`strh`, not from sp; `ldrb`/`strb`
        // (not the media instructions, `uxth`...).
        let transfer = |w: u32| w >> 26 & 3 == 1 && w & 0x0200_0010 != 0x0200_0010;
        let whole = |w: u32| (transfer(w) && w >> 22 & 1 == 0 && w >> 16 & 15 != 13) || w & 0x0e00_00f0 == 0xb0;
        let byte = |w: u32| transfer(w) && w >> 22 & 1 == 1;
        for name in ["armv4t", "armv5te", "armv6+vfp"] {
            let code = words(name);
            assert!(!code.iter().any(|&w| whole(w)), "{name}: {code:08x?}");
            assert_eq!(code.iter().filter(|&&w| byte(w)).count(), 12, "{name}: {code:08x?}");
        }
        let code = words("armv7-a+vfp");
        assert_eq!(code.iter().filter(|&&w| whole(w)).count(), 4, "{code:08x?}");
    }

    /// A comparison read by two branches and a select is made again before
    /// each of them, as clang does: no 0 or 1 of it, compared with 0.
    #[test]
    fn comparisons_read_by_branches() {
        let text = "fn @f(i32, i32, f64) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  \
                    v2:f64 = param 2\n  v3:i8 = icmp slt v0, v1\n  br v3, b1, b2\nb1:\n  call @g()\n  \
                    br v3, b2, b3\nb2:\n  v4:i8 = fcmp olt v2, v2\n  v5:i32 = select v4, v0, v1\n  ret v5\n\
                    b3:\n  v6:i32 = select v3, v0, v1\n  ret v6\n}\n\nfn @g() {\nb0:\n  ret\n}";
        let m = ryvex_ir::parse::module(text).unwrap();
        let f = compile_function(&m.functions[0]).unwrap();
        let words: Vec<u32> = f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        // cmp r, r before each branch and the select; one vcmp.
        assert_eq!(words.iter().filter(|&&w| w & 0xfff0_fff0 == 0xe150_0000).count(), 3);
        assert_eq!(words.iter().filter(|&&w| w & 0xffbf_0fd0 == 0xeeb4_0b40).count(), 1);
        // No `mov<cond> r, #1`, no `cmp r, #0`.
        assert!(!words.iter().any(|&w| w >> 28 != 0xe && w & 0x0fff_0fff == 0x03a0_0001), "{words:x?}");
        assert!(!words.iter().any(|&w| w & 0xfff0_ffff == 0xe350_0000), "{words:x?}");
    }

    /// The prologue and the epilogue: none for a function that calls
    /// nothing and keeps nothing on the stack, fp and lr pushed and popped
    /// into pc around a call, sp already where they were pushed.
    #[test]
    fn prologue_and_epilogue() {
        let text = "fn @g(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  ret v0\n}\n\n\
                    fn @f(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = call @g(v0)\n  ret v1\n}";
        let m = ryvex_ir::parse::module(text).unwrap();
        let words = |i: usize| -> Vec<u32> {
            let f = compile_function(&m.functions[i]).unwrap();
            f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
        };
        assert_eq!(words(0), [BX_LR]);
        // push {fp, lr}; mov fp, sp; bl g; pop {fp, pc}
        assert_eq!(words(1), [PUSH_FP_LR, 0xe1a0_b00d, 0xebff_fffe, POP_FP_PC]);
    }
}
