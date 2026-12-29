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
//! Floats are computed with SSE2, in the XMM registers; with SSE4.1 and FMA
//! where the build names a processor that has them (`-msse4.1`,
//! `-march=haswell`: [`ryvex_codegen::cpu`]), the roundings are `roundsd`
//! and the multiplication-additions `vfmadd231sd`, as clang writes them.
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
//! go through the x87 unit), the spill slots, the slots (an array that
//! overflows reaches no spilled value, and the copy of the canary of the
//! stack protector is above them); then the registers saved by `push`, the
//! return address, the arguments.
//!
//! # A stack aligned to 4
//!
//! With [`ryvex_codegen::realign`] (`-mstackrealign`, or the `"stackrealign"`
//! attribute of LLVM IR), a function assumes no more than the 4 bytes the
//! System V i386 convention promises, and gives 16 to the functions it
//! calls, as clang does: `push ebp`, `mov ebp, esp`, the saved registers,
//! `and esp, -16`, `sub esp, N`; the epilogue goes back by
//! `lea esp, [ebp - 4 * saved]` (or `mov esp, ebp`), pops them and ebp. The
//! frame is addressed from esp as before; the arguments, the address of the
//! variadic ones and that of the result returned in memory from ebp + 8. A
//! function whose esp moves (`alloca` of a size known only when it runs)
//! keeps the bottom of its frame in esi, saved like the others, and has
//! only edi left for the values it moves through memory. A function that
//! reaches the arguments of its caller ([`ryvex_ir::Inst::StackArgs`]: variable
//! ones, or its own frame and return address) is always made so: a chain of
//! frames goes through its ebp.
//!
//! # Unwinding
//!
//! An object has the tables of [`ryvex_codegen::unwind`]: the frame address
//! is esp plus what the prologue pushed and took, at each instruction, and
//! less what a callee took off the stack until the caller takes it back;
//! ebp plus 8 in a function that realigns the stack or whose esp moves. A
//! landing block finds the exception in eax and the selector in edx.
//!
//! # System requests
//!
//! `int 0x80`: `write`, `read`, `exit_group`, and the 64-bit time calls
//! (`clock_gettime64`, `clock_nanosleep_time64`), whose structure is the two
//! `i64` the IR writes and reads; `getrandom`.
//!
//! # Position-independent code
//!
//! For shared libraries and executables of position
//! ([`ryvex_codegen::pic`]), a function that names a symbol, or calls one
//! that another module may define, keeps the address of the global offset
//! table in ebx (saved, and left to no value): a `call` to the next
//! instruction, `pop ebx` and an `add` (`R_386_GOTPC`), as clang writes it.
//! The address of a symbol another module may define is read from the
//! table (`R_386_GOT32X`), the others are relative to it (`R_386_GOTOFF`);
//! calls go through the PLT (`R_386_PLT32`), whose entries in such a
//! module find the table in ebx.
//!
//! # Addresses
//!
//! The address of a symbol and that of a slot are computed again where
//! they are read rather than kept in a register or spilled, and the loads,
//! stores and operations on memory reach them without one, plus a register
//! for an element of an array, as clang does: `[counter]`, `[eax + table +
//! 8]`, `[ebx + table@GOTOFF + 8]`, `[esp + eax + 16]`
//! ([`inst::known_operands`]). None of the five registers of integers
//! (four with the global offset table or a frame pointer) needs to hold
//! such an address.
//!
//! Constants, and the addresses of symbols in code of fixed address, are
//! the immediates of the instructions that read them, as clang -m32 writes
//! them ([`inst::immediates`]): `mov dword [esp + 4], offset str`, `mov
//! byte [eax + 3], 45`, `cmp eax, offset end`, `imul eax, ecx, 56`, and
//! a branch on bits of a value is `test eax, 4096`; position-independent
//! code computes such an address from ebx where it is read (`lea eax, [ebx
//! + str@GOTOFF]`), as clang does.
//!
//! A word of memory that is only compared with a constant, or combined with
//! one and stored back where it was, is the memory operand of the
//! comparison or of the operation, `cmp dword [eax + 4], 10` and `add dword
//! [counter], 1` ([`lower`]), and so is a value of a spill slot read into a
//! register of the allocator for that alone, `add dword [esp + 16], 1`
//! ([`inst::memory_immediates`]).
//!
//! # Thread-local variables
//!
//! Those of ELF (Android from API level 29) are reached through the
//! functions [`tls_access`] adds to the object, which write the accesses of
//! clang in each model of [`ryvex_codegen::tls`]: the thread pointer from
//! `gs:0`, the global offset table found by a `call` to the next
//! instruction, `___tls_get_addr` called with its argument in eax.
//!
//! The Swift convention is not compiled for i686.
//!
//! # Builds that reuse
//!
//! The machine code of each function, with what the unwinder needs of it, is
//! kept between builds, and compiled by the workers of a distributed build
//! ([`ryvex_codegen::reuse`]): it reads the function alone, after the module
//! is made ready for the backend (the sizes of the memory functions narrowed,
//! the functions of [`ryvex_codegen::int64`] added), which every build does
//! the same way. The relocations are kept with their addends; the ELF32
//! writer puts the addends in the bytes they patch when the object is
//! written, as it always does.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]). They are counted
//! from the start of the function, whose address the instructions hold
//! (`R_386_32`), or, in position-independent code and in a function another
//! module may replace, from the address a `call` to the next instruction and
//! a `pop` give, without a relocation: at the start of the function when the
//! `switch` is in a loop.

pub mod atomics;
pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::Unwind;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct I686;

/// What the allocator may use: values that live across calls go to ebx and
/// ebp; esi and edi, xmm6 and xmm7 are kept for values in memory. A
/// function that moves esp keeps ebp as its frame pointer, as one that
/// realigns the stack does; one of position-independent code that reads
/// the global offset table keeps its address in ebx. A function that does
/// both, moves esp and realigns the stack, keeps esi too, the base of its
/// frame: edi alone is then kept for values in memory (a second one in an
/// instruction borrows a register, see [`regalloc`]).
struct Regs {
    frame_pointer: bool,
    got: bool,
    base: bool,
    /// The function calls `setjmp`.
    twice: bool,
}

const INT_REGS: [u8; 5] = [EAX, ECX, EDX, EBX, EBP];
const INT_REGS_GOT: [u8; 4] = [EAX, ECX, EDX, EBP];
const FLOAT_REGS: [u8; 6] = [XMM0, XMM0 + 1, XMM0 + 2, XMM0 + 3, XMM0 + 4, XMM0 + 5];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.got && self.frame_pointer => &INT_REGS_GOT[..3],
            Class::Int if self.got => &INT_REGS_GOT,
            Class::Int if self.frame_pointer => &INT_REGS[..4],
            Class::Int => &INT_REGS,
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int if self.base => [EDI, EDI],
            Class::Int => [ESI, EDI],
            Class::Float | Class::Vector | Class::Wide => [XMM0 + 6, XMM0 + 7],
        }
    }

    fn lends(&self) -> bool {
        !self.base
    }

    fn kept(&self) -> u128 {
        1 << EBX | 1 << EBP | 1 << ESI | 1 << EDI
    }

    fn share_web_slots(&self) -> bool {
        !self.twice
    }

    fn slot_move(&self, inst: &Inst) -> Option<regalloc::SlotMove> {
        let (spill, reg, at, kind) = match *inst {
            Inst::StoreFrame { kind, src, at } => (true, src, at, kind),
            Inst::LoadFrame { kind, dst, at } => (false, dst, at, kind),
            _ => return None,
        };
        let (FrameRef::Spill(slot), Kind::Int | Kind::F64) = (at, kind) else { return None };
        let class = if kind == Kind::Int { Class::Int } else { Class::Float };
        Some(regalloc::SlotMove { spill, reg: reg.num(), class, slot })
    }

    fn slot_named(&self, inst: &Inst) -> bool {
        self.slot_move(inst).is_some() || matches!(inst, Inst::At { at: Known::Frame(FrameRef::Spill(_)), .. })
    }

    fn slot_changed(&self, inst: &Inst) -> Option<u32> {
        match inst {
            Inst::At { at: Known::Frame(FrameRef::Spill(slot)), inst } if matches!(**inst, Inst::StoreImm { .. }) => {
                Some(*slot)
            }
            _ => None,
        }
    }

    fn own_slot(&self, inst: &Inst) -> Option<u32> {
        match *inst {
            Inst::LoadFrame { kind: Kind::Int | Kind::F64, at: FrameRef::InArg(at), .. } => Some(OF_CALLER + at),
            _ => None,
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

    /// A constant, or the address of a symbol in code of fixed address:
    /// `mov dword [esp + slot], imm`.
    fn spill_remat(&self, inst: &Inst, _class: Class, slot: u32) -> Option<Inst> {
        let imm = match inst {
            Inst::MovImm { imm, .. } => Imm::K(*imm),
            Inst::LeaSym { sym, .. } if !self.got => Imm::Sym(sym.clone()),
            _ => return None,
        };
        let store = Inst::StoreImm { s: Size::D, imm, base: regalloc::Reg::phys(KNOWN), off: 0 };
        Some(Inst::At { at: Known::Frame(FrameRef::Spill(slot)), inst: Box::new(store) })
    }
}

/// Compiles one function. A division of `i64` calls a function of
/// [`helpers`], which [`I686`] adds to the object of the module (a function
/// compiled alone must find it elsewhere).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, false, &|_| false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules of its prologue, of its epilogues and of the calls that take
/// arguments off the stack, its calls and its landing blocks.
///
/// Position-independent code (`pic`, see [`ryvex_codegen::pic`]) reads the
/// address of a symbol for which `got` is true from the global offset
/// table (`R_386_GOT32X`), and computes the others from its address
/// (`R_386_GOTOFF`), which the prologue puts in ebx: a `call` to the next
/// instruction, a `pop` and an `add` (`R_386_GOTPC`), as clang does. Calls
/// go through the PLT (`R_386_PLT32`), whose entries in a module of
/// position read the global offset table from ebx too.
fn compile(f: &Function, pic: bool, got: &dyn Fn(&str) -> bool) -> Result<(CompiledFunction, Unwind)> {
    let _cpu = ryvex_codegen::cpu::of_function(f)?;
    let f = &*ryvex_codegen::cpu::refuse_floats(f)?;
    let f = &*ryvex_codegen::asm::barriers(f, "i686", true)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The roundings of floats the processor has no instruction for: all
    // in SSE2, `fround` with SSE4.1 (`roundsd` has no mode for it).
    let f = &*ryvex_codegen::rounding::expand(f, &lower::native_rounding);
    // The high half of a product of two `i64`, which has no instruction.
    let f = &*ryvex_codegen::products::expand(f, &|_| false);
    // The operations on the bits of an `i64`, from those of its halves.
    let f = &*ryvex_codegen::bits::expand(f, true, &|_, t| t == ryvex_ir::Type::I32);
    // The fused multiplication-additions: `vfmadd231sd` with FMA, else a
    // call to `fma`.
    let f = &*ryvex_codegen::fma::expand(f, &lower::native_fma);
    ryvex_codegen::results::refuse_convs(f, "i686", &[1, 2, 3].map(ryvex_ir::Conv::Regparm))?;
    ryvex_codegen::results::refuse(f, "i686", |types, _| lower::result_locs(types).is_some())?;
    ryvex_codegen::prepare::refuse_stack_args(f, "i686", 0)?;
    let prepared = Prepared::for_arch(f, Arch::I686);
    let dynamic = f.uses_dynamic_stack();
    // -mstackrealign: ebp is the frame pointer, pushed first; esi the base
    // of the frame of a function that moves esp.
    // A function that reaches the arguments of its caller
    // (`Inst::StackArgs`) may read the address of its own frame, where the
    // frame pointer of the caller is expected: it is made so too.
    // Code without the registers of SSE for a stack aligned to 4 bytes
    // alone (-mpreferred-stack-boundary=2 of the kernels) needs no more
    // where none of its variables does.
    let aligned = |v: &ryvex_ir::InstData| matches!(v.inst, ryvex_ir::Inst::Slot { align, .. } if align > 4);
    let no_sse = ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::NO_SSE);
    let of_words = ryvex_codegen::realign::current()
        && no_sse
        && f.stack_args().is_none()
        && !dynamic
        && !prepared.func.insts.iter().any(aligned);
    let realign = !of_words && (ryvex_codegen::realign::current() || f.stack_args().is_some());
    // The registers of integers the allocator has, at the fewest: ebx
    // holds the address of the global offset table in position-independent
    // code that reaches a symbol.
    let assembly = lower::AsmRegisters { pic, pointer: dynamic || realign, base: dynamic && realign };
    lower::check_asm(&prepared.func, assembly)?;
    let fewest = Regs { frame_pointer: dynamic || realign, got: pic, base: false, twice: false };
    let registers = (fewest.allocatable(Class::Int).len(), fewest.allocatable(Class::Float).len());
    // Of a function another module may give, the code that runs may not be
    // where the symbol is.
    let own = (!pic && matches!(f.linkage, Linkage::Export | Linkage::Local)).then_some(f.name.as_str());
    let mut lowered = lower::lower(&prepared, registers, &|sym| pic && got(sym), own, assembly);
    let mut reads_got = false;
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        match inst {
            Inst::LeaSym { dst, sym } if pic && got(sym) => {
                *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
                reads_got = true;
            }
            Inst::LeaSym { .. } if pic => reads_got = true,
            Inst::CallSym { sym, .. } if pic && got(sym) => reads_got = true,
            _ => {}
        }
    }
    // The addresses of symbols and of the frame in the memory operands
    // that read them, without a register; then the constants and the
    // addresses of symbols in the immediates of the instructions.
    known_operands(&mut lowered.code.blocks);
    immediates(&mut lowered.code.blocks, pic);
    let regs = Regs {
        frame_pointer: dynamic || realign,
        got: reads_got,
        base: dynamic && realign,
        twice: f.calls_returns_twice(),
    };
    let alloc = regalloc::allocate(&regs, &mut lowered.code);
    memory_immediates(&mut lowered.code.blocks, &regs.scratch(Class::Int));
    let returns = |i: &Inst| matches!(i, Inst::Ret { .. });
    let zero = |dst| Inst::MovImm { dst, imm: 0 };
    ryvex_codegen::flags::repeated_comparisons(&mut lowered.code.blocks);
    ryvex_codegen::zero_regs::before_returns(&mut lowered.code.blocks, &[EAX, ECX, EDX], &[], returns, zero);
    zeros_by_xor(&mut lowered.code.blocks);
    let skipped = repeat_heads(&mut lowered.code.blocks);
    let saved: Vec<u8> = CALLEE_SAVED
        .iter()
        .copied()
        .filter(|&r| !(realign && r == EBP))
        .filter(|&r| {
            alloc.written & (1 << r) != 0
                || (dynamic && r == if realign { ESI } else { EBP })
                || (reads_got && r == EBX)
        })
        .collect();
    // From esp up: outgoing arguments, the temporary area where it is used,
    // spills, slots. (No float: no temporary area.)
    let insts = || lowered.code.blocks.iter().flat_map(|b| &b.insts);
    let temporary = if !of_words && insts().any(Inst::needs_temporary) { 16 } else { 0 };
    let calls = lowered.outgoing > 0 || insts().any(Inst::needs_aligned_stack);
    let tmp = lowered.outgoing.next_multiple_of(if of_words { 4 } else { 16 });
    let (spill_base, spill_bytes) = (tmp + temporary, if of_words { 4 } else { 8 });
    // esp is aligned to 16 (and ebp, esp at the end of the prologue): a slot
    // aligned beyond has its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the last slot,
    // nearest to the saved registers and the return address.
    overalign::check_frame(
        "i686",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = spill_base + spill_bytes * alloc.spill_slots;
    let slot_places: Vec<_> = lowered.slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
    let mut slot_offsets = vec![0; slot_places.len()];
    let values = ryvex_codegen::stack_protector::slot_values(&lowered.slot_values);
    for i in ryvex_codegen::stack_protector::slot_order(&prepared.func, &values, true) {
        let place = &slot_places[i];
        off = off.next_multiple_of(place.align);
        slot_offsets[i] = off;
        off += place.bytes;
    }
    // esp is aligned to 16 in the body: the return address and the saved
    // registers are above the frame (or, with the stack realigned, the
    // frame starts from esp aligned by the prologue).
    let above = 4 + 4 * saved.len() as u32;
    let size = match (of_words, realign) {
        (true, _) => off.next_multiple_of(4),
        (_, true) => off.next_multiple_of(16),
        // Nothing in memory, and nothing called.
        _ if off == 0 && !calls && !dynamic => 0,
        _ => (off + above).next_multiple_of(16) - above,
    };
    let frame = Frame {
        slot_offsets,
        slot_places,
        tmp,
        spill_base,
        spill_bytes,
        size,
        saved,
        dynamic,
        realign,
        pic,
        got: reads_got,
    };

    // Written again, with longer jumps, while some short one does not reach.
    let mut long = vec![];
    let (mut asm, mut map) = loop {
        let mut asm = Asm::new(lowered.code.blocks.len());
        asm.long = long;
        asm.prologue(&frame);
        let mut map = Recorder::new();
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            if skipped[bi] {
                continue;
            }
            let next = (bi + 1..skipped.len()).find(|&b| !skipped[b]);
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        match asm.finish() {
            Ok(()) => break (asm, map),
            Err(longer) => long = longer,
        }
    };
    // The values are in their registers, or in their spill slots above esp;
    // an `i64` in two of them.
    map.value_pairs(&lowered.values, &lowered.high, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => {
            let (base, offset) = asm.place(&frame, FrameRef::Spill(k));
            Some(Loc::Mem(base as u16, offset))
        }
    });
    // The slots of the IR, at their place above esp (or ebp), rounded for
    // those aligned beyond the frame.
    let base = asm.base as u16;
    map.slots(
        lowered
            .slot_values
            .iter()
            .map(|&(k, v)| Slot::new(v, base, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])),
    );
    map.frame(Arch::I686, &asm.cfi);
    map.report(&f.name, asm.code.len());
    let mut unwind = Unwind { cfi: std::mem::take(&mut asm.cfi), ..Unwind::of(&prepared.func) };
    unwind.calls = std::mem::take(&mut asm.calls);
    unwind.finish(asm.code.len());
    unwind.place_pads(&prepared.func, &prepared.order, &asm.block_at);
    let compiled = CompiledFunction {
        name: f.name.clone(),
        linkage: f.linkage,
        code: asm.code,
        relocs: asm.relocs,
        align: 16,
        thumb: false,
    };
    Ok((compiled, unwind))
}

impl Backend for I686 {
    fn arch(&self) -> Arch {
        Arch::I686
    }

    /// The object has, after the functions of the module, the division
    /// functions of [`helpers`] when they divide 64-bit integers.
    /// The memory functions of the C library are called with the size of
    /// 32 bits it takes ([`ryvex_codegen::runtime::narrow_sizes`]). After
    /// the data of the module come the unwinding tables of its functions
    /// (see [`ryvex_codegen::unwind`]), and after its functions those of
    /// [`ryvex_codegen::x87`] it calls, for the `long double` of C.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let narrowed = ryvex_codegen::runtime::narrow_sizes(module);
        let module = narrowed.as_ref().unwrap_or(module);
        let with = helpers::with_helpers(module);
        let module = with.as_ref().unwrap_or(module);
        // The code of each function is kept between builds: it reads the
        // function alone, as the narrowing of the sizes and the helpers made it.
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "i686-linux");
        let pic = ryvex_codegen::pic::current().model.is_relocatable();
        let got = ryvex_codegen::pic::through_got_of(module);
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::I686)
            .map(|f| reuse.unwinding(f, || compile(f, pic, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::I686, &functions, &unwind)?);
        // The functions of the `long double` of x87 the module calls.
        let mut functions = functions;
        functions.extend(ryvex_codegen::x87::functions(module, false));
        functions.extend(ryvex_codegen::x86_insts::functions(module));
        // The addresses of the thread-local variables it reaches.
        functions.extend(tls_functions(module));
        // The atomic operations it calls.
        functions.extend(atomics::atomics(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(stack_guard());
        }
        functions.extend(ryvex_codegen::speculation::thunks(&functions, false));
        Ok(Object::of(module, Arch::I686, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// A function `name() -> ptr` that gives the address, in the running
/// thread, of the thread-local variable `symbol` of ELF, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang, which the linker relaxes as it does those of clang (it knows
/// them by their bytes): local-exec, `mov eax, gs:0` and `lea eax, [eax +
/// symbol@ntpoff]`; initial-exec, the address of the global offset table in
/// ecx (`call`, `pop ecx`, `add ecx` of `R_386_GOTPC`), `mov eax, gs:0` and
/// `add eax, [ecx + symbol@gotntpoff]`; general-dynamic, that address in
/// ebx, which the PLT reads, `lea eax, [ebx*1 + symbol@tlsgd]` and `call
/// ___tls_get_addr@plt`; local-dynamic, `lea eax, [ebx + symbol@tlsldm]`,
/// the call, then `lea eax, [eax + symbol@dtpoff]`. The calls are made with
/// the stack aligned to 16 bytes.
pub fn tls_access(name: &str, symbol: &str, model: ryvex_codegen::tls::Model) -> CompiledFunction {
    use ryvex_codegen::tls::Model;
    use ryvex_codegen::{CodeReloc, RelocKind};
    const GS_0: [u8; 6] = [0x65, 0xa1, 0, 0, 0, 0]; // mov eax, gs:0
    // push ebp; mov ebp, esp; push ebx; push eax (the stack aligned to 16);
    // call next; pop ebx; add ebx, _GLOBAL_OFFSET_TABLE_ + 3.
    const GOT_IN_EBX: [u8; 17] = [0x55, 0x89, 0xe5, 0x53, 0x50, 0xe8, 0, 0, 0, 0, 0x5b, 0x81, 0xc3, 0, 0, 0, 0];
    const LEAVE: [u8; 6] = [0x83, 0xc4, 0x04, 0x5b, 0x5d, 0xc3]; // add esp, 4; pop ebx; pop ebp; ret
    let reloc = |offset, kind, symbol: &str, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    let got = |offset| reloc(offset, RelocKind::I386GotPc, GOT_SYMBOL, 3);
    let get_addr = "___tls_get_addr";
    let (code, relocs) = match model {
        Model::LocalExec => {
            let mut c = GS_0.to_vec();
            c.extend([0x8d, 0x80, 0, 0, 0, 0, 0xc3]); // lea eax, [eax + symbol@ntpoff]
            (c, vec![reloc(8, RelocKind::I386TlsLe, symbol, 0)])
        }
        Model::InitialExec => {
            let mut c = vec![0xe8, 0, 0, 0, 0, 0x59, 0x81, 0xc1, 0, 0, 0, 0]; // call next; pop ecx; add ecx, GOT
            c.extend(GS_0);
            c.extend([0x03, 0x81, 0, 0, 0, 0, 0xc3]); // add eax, [ecx + symbol@gotntpoff]
            (c, vec![got(8), reloc(20, RelocKind::I386TlsGotIe, symbol, 0)])
        }
        Model::GeneralDynamic => {
            let mut c = GOT_IN_EBX.to_vec();
            c.extend([0x8d, 0x04, 0x1d, 0, 0, 0, 0]); // lea eax, [ebx*1 + symbol@tlsgd]
            c.extend([0xe8, 0, 0, 0, 0]); // call ___tls_get_addr@plt
            c.extend(LEAVE);
            let relocs = vec![
                got(13),
                reloc(20, RelocKind::I386TlsGd, symbol, 0),
                reloc(25, RelocKind::I386Plt32, get_addr, -4),
            ];
            (c, relocs)
        }
        Model::LocalDynamic => {
            let mut c = GOT_IN_EBX.to_vec();
            c.extend([0x8d, 0x83, 0, 0, 0, 0]); // lea eax, [ebx + symbol@tlsldm]
            c.extend([0xe8, 0, 0, 0, 0]); // call ___tls_get_addr@plt
            c.extend([0x8d, 0x80, 0, 0, 0, 0]); // lea eax, [eax + symbol@dtpoff]
            c.extend(LEAVE);
            let relocs = vec![
                got(13),
                reloc(19, RelocKind::I386TlsLdm, symbol, 0),
                reloc(24, RelocKind::I386Plt32, get_addr, -4),
                reloc(30, RelocKind::I386TlsLdo32, symbol, 0),
            ];
            (c, relocs)
        }
    };
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs, align: 16, thumb: false }
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &Module) -> Vec<CompiledFunction> {
    let needed = ryvex_codegen::tls::needed(module);
    needed.into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

/// The canary of the stack protector in the block of the thread, where
/// the C library keeps it (`mov eax, gs:0x14`, as clang reads it on Linux
/// and Android): [`ryvex_codegen::stack_protector::GUARD_FUNCTION`].
pub fn stack_guard() -> CompiledFunction {
    CompiledFunction {
        name: ryvex_codegen::stack_protector::GUARD_FUNCTION.into(),
        linkage: Linkage::Local,
        code: vec![0x65, 0xa1, 0x14, 0, 0, 0, 0xc3],
        relocs: vec![],
        align: 16,
        thumb: false,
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
        thumb: false,
    }
}

/// Compiles a module that defines `main` into a static Linux executable
/// (ELF32, for i386).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 4)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = I686.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::RelocKind;
    use ryvex_codegen::unwind::Cfi;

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
    /// each call is a `call rel32`, the first one unwinds to the landing
    /// block; the frame address follows esp.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, false, &|_| false).unwrap();
        // @first, @second, _Unwind_Resume.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((compiled.code[c.start as usize], c.end - c.start), (0xe8, 5));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at <= u.calls[1].start);
        // push: the frame address 4 bytes further, the register at it.
        assert_eq!(compiled.code[0], 0x50 + EBX);
        assert_eq!(u.cfi[..2], [(1, Cfi::DefCfaOffset(8)), (1, Cfi::Saved(EBX, 8))]);
    }

    /// The accesses to a thread-local variable of ELF: the bytes and the
    /// relocations of clang's (`i686-linux-android29`, -fPIE and -fPIC).
    #[test]
    fn thread_locals_as_clang_reaches_them() {
        use ryvex_codegen::tls::Model;
        let access = |model| {
            let f = tls_access("a", "x", model);
            let relocs: Vec<(u32, RelocKind, i64)> = f.relocs.iter().map(|r| (r.offset, r.kind, r.addend)).collect();
            (f.code, relocs)
        };
        let (code, relocs) = access(Model::LocalExec);
        assert_eq!(code, [0x65, 0xa1, 0, 0, 0, 0, 0x8d, 0x80, 0, 0, 0, 0, 0xc3]);
        assert_eq!(relocs, [(8, RelocKind::I386TlsLe, 0)]);
        let (code, relocs) = access(Model::InitialExec);
        assert_eq!(code[..8], [0xe8, 0, 0, 0, 0, 0x59, 0x81, 0xc1]);
        assert_eq!(code[18..20], [0x03, 0x81]);
        assert_eq!(relocs, [(8, RelocKind::I386GotPc, 3), (20, RelocKind::I386TlsGotIe, 0)]);
        let (code, relocs) = access(Model::GeneralDynamic);
        assert_eq!(code[17..20], [0x8d, 0x04, 0x1d]);
        assert_eq!(
            relocs,
            [(13, RelocKind::I386GotPc, 3), (20, RelocKind::I386TlsGd, 0), (25, RelocKind::I386Plt32, -4)]
        );
        let (code, relocs) = access(Model::LocalDynamic);
        assert_eq!((code.len(), &code[28..30]), (40, &[0x8d, 0x80][..]));
        let kinds: Vec<RelocKind> = relocs.iter().map(|r| r.1).collect();
        assert_eq!(kinds, [RelocKind::I386GotPc, RelocKind::I386TlsLdm, RelocKind::I386Plt32, RelocKind::I386TlsLdo32]);
        assert!(tls_access("a", "x", Model::GeneralDynamic).relocs.iter().any(|r| r.symbol == "___tls_get_addr"));
    }

    /// `-mstackrealign`, as clang writes it: `push ebp; mov ebp, esp`, the
    /// saved registers pushed, `and esp, -16`, the frame taken; the
    /// arguments read from ebp + 8; the frame address ebp + 8 from the
    /// `mov` on, esp + 4 after `pop ebp`; `lea esp, [ebp - 4 * saved]` back
    /// to the saved registers. Without it, the code of before.
    #[test]
    fn the_stack_realigned_as_clang_does() {
        let f = ryvex_ir::parse::function(
            "fn @f(i32, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  v2:i32 = call @g(v0)\n  \
             v3:i32 = add v2, v1\n  v4:i32 = add v3, v0\n  ret v4\n}",
        )
        .unwrap();
        let plain = compile(&f, false, &|_| false).unwrap().0;
        let (compiled, u) = ryvex_codegen::realign::with(true, || compile(&f, false, &|_| false)).unwrap();
        assert_ne!(plain.code, compiled.code);
        let code = &compiled.code;
        assert_eq!(code[..3], [0x50 + EBP, 0x89, 0xe5]);
        // The registers kept, then the alignment.
        let saved = code[3..].iter().take_while(|&&b| (0x50..0x58).contains(&b)).count();
        assert!(saved > 0);
        assert_eq!(code[3 + saved..6 + saved], [0x83, 0xe4, 0xf0]);
        assert_eq!(code[6 + saved..8 + saved], [0x83, 0xec]);
        // Both arguments from ebp: `mov r32, [ebp + 8]`, `[ebp + 12]`.
        for disp in [8, 12] {
            assert!(code.windows(3).any(|w| w[0] == 0x8b && w[1] & 0xc7 == 0x45 && w[2] == disp), "{disp}");
        }
        // lea esp, [ebp - 4 * saved]; the pops; pop ebp; ret.
        let end = code.len() - 1;
        assert_eq!(code[end], 0xc3);
        assert_eq!(code[end - 1], 0x58 + EBP);
        assert_eq!(code[end - 4 - saved..end - 1 - saved], [0x8d, 0x65, (-(4 * saved as i32)) as u8]);
        assert_eq!(
            u.cfi[..4],
            [
                (1, Cfi::DefCfaOffset(8)),
                (1, Cfi::Saved(EBP, 8)),
                (3, Cfi::DefCfaRegister(EBP)),
                (4, Cfi::Saved(code[3] - 0x50, 12))
            ]
        );
        let last = u.cfi.iter().rposition(|c| c.1 == Cfi::DefCfa(ESP, 4)).expect("after pop ebp");
        assert_eq!(u.cfi[last].0 as usize, end);
    }

    /// With the stack realigned, a function that moves esp (an array of
    /// variable length) keeps the base of its frame in esi, saved, set
    /// after the frame is taken; its spill slots and its slots are found
    /// from esi, the arguments from ebp. In position-independent code ebx
    /// keeps the address of the global offset table besides: edi alone is
    /// left for values in memory, and the function still compiles with
    /// more values than registers.
    #[test]
    fn a_frame_that_moves_has_esi_for_its_base() {
        let mut text = String::from("fn @f(i64, ptr) -> i32 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = param 1\n");
        text += "  v2:ptr = alloca v0, 16\n  v3:ptr = addr @counter\n";
        // Ten values live across a call.
        for i in 0..10 {
            text += &format!("  v{}:i32 = load v1+{}\n", 4 + i, 4 * i);
        }
        text += "  call @g(v2, v3)\n  v14:i32 = add v4, v5\n";
        for i in 0..8 {
            text += &format!("  v{}:i32 = add v{}, v{}\n", 15 + i, 14 + i, 6 + i);
        }
        text += "  ret v22\n}";
        let f = ryvex_ir::parse::function(&text).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        for pic in [false, true] {
            let (compiled, u) = ryvex_codegen::realign::with(true, || compile(&f, pic, &|_| true)).unwrap();
            let code = &compiled.code;
            assert_eq!(code[..3], [0x50 + EBP, 0x89, 0xe5]);
            let saved: Vec<u8> =
                code[3..].iter().take_while(|&&b| (0x50..0x58).contains(&b)).map(|b| b - 0x50).collect();
            assert!(saved.contains(&ESI) && !saved.contains(&EBP), "{saved:?}");
            assert!(!pic || saved.contains(&EBX), "{saved:?}");
            let at = 3 + saved.len();
            assert_eq!(code[at..at + 3], [0x83, 0xe4, 0xf0]);
            // sub esp, size; mov esi, esp.
            let size = if code[at + 3] == 0x83 { 3 } else { 6 };
            assert_eq!(code[at + 3 + size..at + 5 + size], [0x89, 0xe6], "{pic}");
            // Values are kept in the frame from esi (`[esi + disp8]`).
            assert!(code.windows(2).any(|w| w[0] == 0x89 && w[1] & 0xc7 == 0x46));
            // The frame address stays ebp + 8 in the body.
            assert!(!u.cfi.iter().any(|c| matches!(c.1, Cfi::DefCfaOffset(o) if o > 8)), "{:?}", u.cfi);
        }
    }

    /// Whether `code` holds `bytes`.
    fn has(code: &[u8], bytes: &[u8]) -> bool {
        code.windows(bytes.len()).any(|w| w == bytes)
    }

    /// The code of a function of the IR, for the processor `cpu`; no call.
    fn code_for(text: &str, cpu: ryvex_codegen::cpu::Features) -> Vec<u8> {
        let f = ryvex_ir::parse::function(text).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let compiled = ryvex_codegen::cpu::with(cpu, || compile(&f, false, &|_| false)).unwrap().0;
        assert!(compiled.relocs.is_empty(), "{:?}", compiled.relocs);
        compiled.code
    }

    /// The roundings: `roundsd` with SSE4.1 (`roundsd xmm, xmm, 9` for
    /// `ffloor`), `fround` added to its half below and truncated; without,
    /// the sequence of `ryvex_codegen::rounding`, with no call. The
    /// multiplication-additions: `vfmadd231sd` with FMA (VEX `c4 e2`, W
    /// set, opcode `b9`) and its family for the negations, a call to `fma`
    /// without.
    #[test]
    fn roundings_and_fma_as_the_processor_has_them() {
        use ryvex_codegen::cpu::Features;
        let rounding =
            |op: &str| format!("fn @r(f64) -> f64 {{\nb0:\n  v0:f64 = param 0\n  v1:f64 = {op} v0\n  ret v1\n}}");
        let sse41 = Features::BASELINE.with(Features::SSE4_1);
        let floor = code_for(&rounding("ffloor"), sse41);
        assert!(floor.windows(6).any(|w| w[..4] == [0x66, 0x0f, 0x3a, 0x0b] && w[4] & 0xc0 == 0xc0 && w[5] == 9));
        let round = code_for(&rounding("fround"), sse41);
        assert!(has(&round, &[0x66, 0x0f, 0x3a, 0x0b]) && has(&round, &[0x0f, 0x56]), "orps of the half");
        for op in ["ffloor", "fceil", "ftrunc", "fnearest", "fround", "frint"] {
            let code = code_for(&rounding(op), Features::BASELINE);
            assert!(!has(&code, &[0x0f, 0x3a]), "{op}");
        }
        let fma = "fn @m(f64, f64, f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f64 = param 1\n  \
                   v2:f64 = param 2\n  v3:f64 = fma v0, v1, v2\n  ret v3\n}";
        let fused = code_for(fma, Features::X86_64_V3);
        assert!(fused.windows(4).any(|w| w[..2] == [0xc4, 0xe2] && w[2] & 0x87 == 0x81 && w[3] == 0xb9));
        let called = compile(&ryvex_ir::parse::function(fma).unwrap(), false, &|_| false).unwrap().0;
        assert!(called.relocs.iter().any(|r| r.symbol == "fma"));
        // A negated factor read there alone: `vfnmadd231sd` (`bd`), no
        // `xorps`; a negated addend: `vfmsub231sd` (`bb`).
        let negated = fma.replace("v3:f64 = fma v0, v1, v2", "v4:f64 = fneg v0\n  v3:f64 = fma v4, v1, v2");
        let code = code_for(&negated, Features::X86_64_V3);
        assert!(code.windows(4).any(|w| w[..2] == [0xc4, 0xe2] && w[3] == 0xbd) && !has(&code, &[0x0f, 0x57]));
        let negated = fma.replace("v3:f64 = fma v0, v1, v2", "v4:f64 = fneg v2\n  v3:f64 = fma v0, v1, v4");
        let code = code_for(&negated, Features::X86_64_V3);
        assert!(code.windows(4).any(|w| w[..2] == [0xc4, 0xe2] && w[3] == 0xbb) && !has(&code, &[0x0f, 0x57]));
    }

    /// `fabs` and `copysign` as the front-ends write them (the bits of the
    /// floats and masks), the negation, and `fmin` (a choice by `lt`, then
    /// by `x != x`): in the XMM registers, as clang computes them, with the
    /// masks made by `pcmpeqd` and a shift: no `movd` to a general register
    /// nor a jump.
    #[test]
    fn signs_and_choices_of_floats_stay_in_the_xmm_registers() {
        use ryvex_codegen::cpu::Features;
        let copysign = "fn @c(f64, f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f64 = param 1\n  \
                        v2:i64 = bitcast v0\n  v3:i64 = iconst 9223372036854775807\n  v4:i64 = and v2, v3\n  \
                        v5:i64 = bitcast v1\n  v6:i64 = iconst 9223372036854775808\n  v7:i64 = and v5, v6\n  \
                        v8:i64 = or v4, v7\n  v9:f64 = bitcast v8\n  ret v9\n}";
        let code = code_for(copysign, Features::BASELINE);
        // pcmpeqd, psrlq 1, andps, andnps, orps.
        assert!(has(&code, &[0x66, 0x0f, 0x76]) && has(&code, &[0x66, 0x0f, 0x73]));
        assert!(has(&code, &[0x0f, 0x54]) && has(&code, &[0x0f, 0x55]) && has(&code, &[0x0f, 0x56]));
        assert!(!has(&code, &[0x66, 0x0f, 0x7e]), "movd");
        let fabs = "fn @a(f32) -> f32 {\nb0:\n  v0:f32 = param 0\n  v1:i32 = bitcast v0\n  \
                    v2:i32 = iconst 2147483647\n  v3:i32 = and v1, v2\n  v4:f32 = bitcast v3\n  ret v4\n}";
        let code = code_for(fabs, Features::BASELINE);
        // psrld, andps.
        assert!(has(&code, &[0x66, 0x0f, 0x72]) && has(&code, &[0x0f, 0x54]));
        assert!(!has(&code, &[0x66, 0x0f, 0x7e]), "movd");
        let fmin = "fn @m(f64, f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f64 = param 1\n  \
                    v2:i8 = fcmp olt v1, v0\n  v3:f64 = select v2, v1, v0\n  v4:i8 = fcmp une v0, v0\n  \
                    v5:f64 = select v4, v1, v3\n  ret v5\n}";
        let code = code_for(fmin, Features::BASELINE);
        // minsd, cmpneqsd (`cmpsd` with the predicate 4), andnps.
        assert!(has(&code, &[0xf2, 0x0f, 0x5d]) && has(&code, &[0x0f, 0x55]));
        assert!(code.windows(5).any(|w| w[..3] == [0xf2, 0x0f, 0xc2] && w[4] == 4));
        let setcc = |code: &[u8]| code.windows(2).any(|w| w[0] == 0x0f && (0x90..0xa0).contains(&w[1]));
        assert!(!setcc(&code), "a choice by the flags");
        let neg = "fn @n(f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f64 = fneg v0\n  ret v1\n}";
        let code = code_for(neg, Features::BASELINE);
        assert!(has(&code, &[0x66, 0x0f, 0x76]) && has(&code, &[0x0f, 0x57]));
        assert!(!has(&code, &[0x66, 0x0f, 0x6e]), "movd");
    }

    /// Position-independent code: ebx is saved, then set to the address of
    /// the global offset table (`call` to the next instruction, `pop ebx`,
    /// `add ebx` of `R_386_GOTPC` + 3), which the addresses are read from
    /// or relative to; the call goes through the PLT.
    #[test]
    fn the_global_offset_table_in_ebx() {
        let f = ryvex_ir::parse::function(
            "fn @f() -> ptr {\nb0:\n  v0:ptr = addr @counter\n  v1:ptr = addr @mine\n  call @ext(v0, v1)\n  ret v0\n}",
        )
        .unwrap();
        let (compiled, _) = compile(&f, true, &|s| s != "mine").unwrap();
        assert_eq!(compiled.code[0], 0x50 + EBX);
        let at = compiled.code.windows(8).position(|w| w == [0xe8, 0, 0, 0, 0, 0x58 + EBX, 0x81, 0xc3]).unwrap();
        let kinds: Vec<(RelocKind, &str, i64)> =
            compiled.relocs.iter().map(|r| (r.kind, r.symbol.as_str(), r.addend)).collect();
        assert_eq!(compiled.relocs[0].offset as usize, at + 8);
        assert_eq!(
            kinds,
            [
                (RelocKind::I386GotPc, GOT_SYMBOL, 3),
                (RelocKind::I386Got32X, "counter", 0),
                (RelocKind::I386GotOff, "mine", 0),
                (RelocKind::I386Plt32, "ext", -4),
                // Read again after the call, not kept in a register.
                (RelocKind::I386Got32X, "counter", 0)
            ]
        );
        // Code of fixed address: absolute addresses, relative calls.
        assert!(
            compile(&f, false, &|_| true)
                .unwrap()
                .0
                .relocs
                .iter()
                .all(|r| r.kind == RelocKind::Abs32 || r.kind == RelocKind::Call32)
        );
    }

    /// The address of a symbol, and that address plus a register, are the
    /// memory operands of the loads and the stores that read them, as clang
    /// writes them: `[table + 8]`, `[eax + table + 4]`, `[ebx + table@GOTOFF
    /// + 8]`, `[ebx + eax + table@GOTOFF + 4]`, with no register for the
    /// address alone; those of the frame too, `[esp + eax + slot]`.
    #[test]
    fn known_addresses_in_the_memory_operands() {
        let f = ryvex_ir::parse::function(
            "fn @f(i64) -> i32 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = addr @table\n  v2:i32 = load v1+8\n  \
             v3:i64 = iconst 4\n  v4:i64 = mul v0, v3\n  v5:ptr = bitcast v4\n  v6:ptr = add v1, v5\n  \
             v7:i32 = load v6+4\n  v8:i32 = add v2, v7\n  store v8, v1\n  v9:ptr = slot 64, 4\n  \
             v10:ptr = add v9, v5\n  store v8, v10\n  v11:i32 = load v9\n  ret v11\n}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        for pic in [false, true] {
            let (compiled, _) = compile(&f, pic, &|_| false).unwrap();
            let kind = if pic { RelocKind::I386GotOff } else { RelocKind::Abs32 };
            let kinds: Vec<(RelocKind, &str, i64)> =
                compiled.relocs.iter().map(|r| (r.kind, r.symbol.as_str(), r.addend)).collect();
            let mut want = vec![(kind, "table", 8), (kind, "table", 4), (kind, "table", 0)];
            if pic {
                want.insert(0, (RelocKind::I386GotPc, GOT_SYMBOL, 3));
            }
            assert_eq!(kinds, want, "{pic}");
            let code = &compiled.code;
            let modrm = |r: &ryvex_codegen::CodeReloc| code[r.offset as usize - if pic { 2 } else { 1 }];
            let indexed = compiled.relocs.iter().filter(|r| r.kind == kind && r.addend == 4).map(modrm).next();
            if pic {
                // mov r, [ebx + index + disp32]: a SIB of base ebx.
                let sib = code[compiled.relocs[2].offset as usize - 1];
                assert_eq!((indexed.map(|m| m & 0xc7), sib & 7), (Some(0x84), EBX), "{code:02x?}");
            } else {
                // mov r, [index + disp32].
                assert_eq!(indexed.map(|m| m & 0xc0), Some(0x80), "{code:02x?}");
            }
            // No `lea r, [ebx + disp32]` of the address (nor `mov r, imm32`:
            // three relocations alone).
            assert!(!code.windows(2).any(|w| w[0] == 0x8d && w[1] & 0xc7 == 0x83), "{code:02x?}");
            // The store to the slot plus a register: [esp + index].
            assert!(code.windows(3).any(|w| w[0] == 0x89 && w[1] & 0xc7 == 0x04 && w[2] & 0xc7 == 0x04), "{code:02x?}");
        }
    }

    /// Constants and addresses of symbols in the immediates, as clang -m32
    /// writes them: an argument (`mov dword [esp], offset str`), a store
    /// (`mov dword [r], offset str`, `mov byte [r + 4], 45`), a comparison
    /// (`cmp r, offset end`), a product (`imul r, r, 56`), a branch on
    /// bits (`test r, 4096`); the address of a symbol plus a register that
    /// is stored, `lea r, [r + end]`. In position-independent code, the
    /// addresses are computed from ebx: `lea r, [ebx + str@GOTOFF]`, `lea
    /// r, [ebx + r + end@GOTOFF]`.
    #[test]
    fn constants_and_addresses_in_the_immediates() {
        let f = ryvex_ir::parse::function(
            "fn @f(i32, ptr) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  v2:ptr = addr @str\n  \
             v3:ptr = addr @end\n  store v2, v1\n  v4:i8 = iconst 45\n  store v4, v1+4\n  call @g(v2, v0)\n  \
             v5:i32 = iconst 56\n  v6:i32 = mul v0, v5\n  v7:ptr = add v3, v1\n  store v7, v1+8\n  \
             v8:i8 = icmp eq v1, v3\n  br v8, b1, b2\nb1:\n  v9:i32 = iconst 4096\n  v10:i32 = and v0, v9\n  \
             br v10, b2, b3\nb2:\n  ret v0\nb3:\n  ret v6\n}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, _) = compile(&f, false, &|_| false).unwrap();
        let code = &compiled.code;
        let at = |sym: &str| -> Vec<usize> {
            compiled.relocs.iter().filter(|r| r.symbol == sym).map(|r| r.offset as usize).collect()
        };
        // No `mov r, imm32` of an address.
        assert!(at("str").iter().chain(&at("end")).all(|&o| !(0xb8..0xc0).contains(&code[o - 1])), "{code:02x?}");
        // mov dword [r], offset str; mov dword [esp], offset str.
        let str_at = at("str");
        assert_eq!(str_at.len(), 2, "{code:02x?}");
        assert!(str_at.iter().all(|&o| code[o - 2] == 0xc7 || code[o - 3] == 0xc7), "{code:02x?}");
        assert!(has(code, &[0xc7, 0x04, 0x24]), "mov dword [esp], imm32: {code:02x?}");
        // lea r, [r + end]; cmp r, offset end.
        let end_at = at("end");
        assert_eq!(end_at.len(), 2, "{code:02x?}");
        assert!(end_at.iter().any(|&o| code[o - 2] == 0x8d && code[o - 1] & 0xc0 == 0x80), "{code:02x?}");
        assert!(end_at.iter().any(|&o| code[o - 2] == 0x81 && code[o - 1] & 0xf8 == 0xf8), "{code:02x?}");
        // mov byte [r + 4], 45; imul r, r, 56.
        assert!(code.windows(4).any(|w| w[0] == 0xc6 && w[1] & 0xf8 == 0x40 && w[2..] == [4, 45]), "{code:02x?}");
        assert!(code.windows(3).any(|w| w[0] == 0x6b && w[1] & 0xc0 == 0xc0 && w[2] == 56), "{code:02x?}");
        assert!(!code.windows(2).any(|w| w == [0x0f, 0xaf]), "imul r, r: {code:02x?}");
        // test r, 4096; no `and`.
        assert!(code.windows(6).any(|w| w[0] == 0xf7 && w[1] & 0xf8 == 0xc0 && w[2..] == [0, 0x10, 0, 0]));
        assert!(!code.windows(2).any(|w| w[0] == 0x81 && w[1] & 0xf8 == 0xe0), "and r, imm32: {code:02x?}");
        // Position-independent: relative to the global offset table.
        let (compiled, _) = compile(&f, true, &|_| false).unwrap();
        assert!(compiled.relocs.iter().all(|r| r.kind != RelocKind::Abs32), "{:?}", compiled.relocs);
        let code = &compiled.code;
        let lea_end = compiled.relocs.iter().filter(|r| r.symbol == "end").map(|r| r.offset as usize);
        // lea r, [ebx + index + end@GOTOFF]: a SIB of base ebx.
        assert!(
            lea_end.clone().any(|o| code[o - 3] == 0x8d && code[o - 2] & 0xc7 == 0x84 && code[o - 1] & 7 == EBX),
            "{code:02x?}"
        );
    }

    /// A word of memory combined with a constant where it is, or compared
    /// with one, as clang -m32 writes them: `add dword [r], 5`, `sub dword
    /// [counter], 2`, `cmp dword [r + 4], 10`; a value in a spill slot the
    /// same way (`add dword [esp + 16], 1`). Not where the word loaded is
    /// read again, nor across a store.
    #[test]
    fn operations_on_words_of_memory() {
        let f = ryvex_ir::parse::function(
            "fn @f(ptr, i32) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:i32 = param 1\n  v2:i32 = load v0\n  \
             v3:i32 = iconst 5\n  v4:i32 = add v2, v3\n  store v4, v0\n  v5:ptr = addr @counter\n  \
             v6:i32 = load v5\n  v7:i32 = iconst 2\n  v8:i32 = sub v6, v7\n  store v8, v5\n  \
             v9:i32 = load v0+4\n  v10:i32 = iconst 10\n  v11:i8 = icmp slt v9, v10\n  br v11, b1, b2\n\
             b1:\n  v12:i32 = load v0+8\n  store v1, v0+8\n  v13:i8 = icmp eq v12, v10\n  br v13, b2, b3\n\
             b2:\n  ret v1\nb3:\n  v14:i32 = load v0+12\n  v15:i32 = add v14, v3\n  store v15, v0+12\n  \
             ret v14\n}",
        )
        .unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, _) = compile(&f, false, &|_| false).unwrap();
        let code = &compiled.code;
        // add dword [r], 5: 83 /0 of a register without displacement.
        assert!(code.windows(3).any(|w| w[0] == 0x83 && w[1] & 0xf8 == 0x00 && w[2] == 5), "{code:02x?}");
        // sub dword [counter], 2.
        let counter = compiled.relocs.iter().find(|r| r.symbol == "counter").expect("counter").offset as usize;
        assert_eq!(code[counter - 2..counter], [0x83, 0x2d], "{code:02x?}");
        assert_eq!(code[counter + 4], 2);
        // cmp dword [r + 4], 10; the word read again is loaded, and so is
        // the one compared after a store to it.
        assert_eq!(code.windows(4).filter(|w| w[0] == 0x83 && w[1] & 0xf8 == 0x78 && w[3] == 10).count(), 1);
        assert_eq!(code.windows(3).filter(|w| w[0] == 0x83 && w[1] & 0xf8 == 0x40 && w[2] == 12).count(), 0);
        // Spill slots: eight counters of a loop that calls, more than the
        // registers that calls keep.
        let mut text =
            String::from("fn @g(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = iconst 0\n  jump b1\nb1:\n");
        for i in 1..=8 {
            text += &format!("  v{}:i32 = phi [b0: v1], [b1: v{}]\n", 10 + i, 30 + i);
        }
        text += "  call @h()\n";
        for i in 1..=8 {
            text += &format!("  v{}:i32 = iconst {i}\n  v{}:i32 = add v{}, v{}\n", 20 + i, 30 + i, 10 + i, 20 + i);
        }
        text += "  v40:i8 = icmp slt v31, v0\n  br v40, b1, b2\nb2:\n  v41:i32 = xor v31, v32\n";
        for i in 3..=8 {
            text += &format!("  v{}:i32 = xor v{}, v{}\n", 39 + i, 38 + i, 30 + i);
        }
        text += "  ret v47\n}";
        let g = ryvex_ir::parse::function(&text).unwrap();
        ryvex_ir::verify::function(&g).unwrap();
        let (compiled, _) = compile(&g, false, &|_| false).unwrap();
        let code = &compiled.code;
        // add dword [esp + disp], k; no `mov esi, [esp + disp]; add esi, k`.
        assert!(code.windows(3).any(|w| w[0] == 0x83 && w[1] & 0xc7 == 0x44 && w[2] == 0x24), "{code:02x?}");
        let reloaded = |w: &[u8]| {
            w[..3] == [0x8b, 0x74, 0x24] && w[4..6] == [0x83, 0xc6]
                || w[..3] == [0x8b, 0xb4, 0x24] && w[7..9] == [0x83, 0xc6]
        };
        assert!(!code.windows(9).any(reloaded), "{code:02x?}");
    }

    /// A system call whose argument is the address of a symbol, in
    /// position-independent code: the address is computed from ebx before
    /// ebx takes the first argument.
    #[test]
    fn the_arguments_of_a_system_call_before_ebx() {
        let f = ryvex_ir::parse::function(
            "fn @w(i32, i32, i32, i32, i32) -> i32 {\nb0:\n  v0:ptr = addr @buf\n  v1:i32 = iconst 1\n  \
             v2:i64 = iconst 5\n  v4:i32 = param 0\n  v5:i32 = param 1\n  v6:i32 = param 2\n  v7:i32 = param 3\n  \
             v8:i32 = param 4\n  call @g()\n  v3:i64 = sys write(v1, v0, v2)\n  v9:i32 = add v4, v5\n  v10:i32 = add v9, v6\n  \
             v11:i32 = add v10, v7\n  v12:i32 = add v11, v8\n  ret v12\n}",
        )
        .unwrap();
        let (compiled, _) = compile(&f, true, &|_| false).unwrap();
        let code = &compiled.code;
        // After the address of the table in ebx: the `lea` of the buffer,
        // then ebx written (`mov ebx, r` or `mov ebx, imm32`), `int 0x80`.
        let got = code.windows(3).position(|w| w == [0x58 + EBX, 0x81, 0xc3]).expect("pop ebx; add ebx") + 7;
        let lea = code.windows(2).position(|w| w[0] == 0x8d && w[1] & 0xc7 == 0x83).expect("lea r, [ebx + buf@GOTOFF]");
        let int = code.windows(2).position(|w| w == [0xcd, 0x80]).expect("int 0x80");
        let fd = (got..int)
            .find(|&i| code[i] == 0x89 && code[i + 1] & 0xc7 == 0xc0 | EBX || code[i] == 0xb8 + EBX)
            .unwrap_or_else(|| panic!("ebx written: {code:02x?}"));
        assert!(lea < fd, "{code:02x?}");
    }
}
