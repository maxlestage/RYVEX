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
//! go through the x87 unit), the spill slots, the slots (an array that
//! overflows reaches no spilled value, and the copy of the canary of the
//! stack protector is above them); then the registers saved by `push`, the
//! return address, the arguments.
//!
//! # Unwinding
//!
//! An object has the tables of [`ryvex_codegen::unwind`]: the frame address
//! is esp plus what the prologue pushed and took, at each instruction, and
//! less what a callee took off the stack until the caller takes it back. A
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
/// function that moves esp keeps ebp as its frame pointer; one of
/// position-independent code that reads the global offset table keeps its
/// address in ebx.
struct Regs {
    frame_pointer: bool,
    got: bool,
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
            Class::Int => [ESI, EDI],
            Class::Float | Class::Vector | Class::Wide => [XMM0 + 6, XMM0 + 7],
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
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    if f.uses_swift() {
        return Err(Error(format!("@{}: the Swift convention is compiled for x86-64 only, not for i686", f.name)));
    }
    ryvex_codegen::results::refuse(f, "i686", |types, _| lower::result_locs(types).is_some())?;
    ryvex_codegen::prepare::refuse_stack_args(f, "i686", 0)?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared);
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
    let dynamic = f.uses_dynamic_stack();
    let alloc = regalloc::allocate(&Regs { frame_pointer: dynamic, got: reads_got }, &mut lowered.code);
    let saved: Vec<u8> = CALLEE_SAVED
        .iter()
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0 || (dynamic && r == EBP) || (reads_got && r == EBX))
        .collect();
    // From esp up: outgoing arguments, the temporary area, spills, slots.
    let tmp = lowered.outgoing.next_multiple_of(16);
    let spill_base = tmp + 16;
    // esp is aligned to 16 (and ebp, esp at the end of the prologue): a slot
    // aligned beyond has its address rounded in the bytes it keeps.
    // The copy of the canary of the stack protector is the last slot,
    // nearest to the saved registers and the return address.
    let mut off = spill_base + 8 * alloc.spill_slots;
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
    // registers are above the frame.
    let above = 4 + 4 * saved.len() as u32;
    let size = (off + above).next_multiple_of(16) - above;
    let frame = Frame { slot_offsets, slot_places, tmp, spill_base, size, saved, dynamic, pic, got: reads_got };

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
        regalloc::Location::Slot(k) => Some(Loc::Mem(asm.base as u16, frame.offset(FrameRef::Spill(k)))),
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
    let compiled =
        CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 };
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
        let narrowed = ryvex_codegen::runtime::narrow_sizes(module);
        let module = narrowed.as_ref().unwrap_or(module);
        let with = helpers::with_helpers(module);
        let module = with.as_ref().unwrap_or(module);
        // The code of each function is kept between builds: it reads the
        // function alone, as the narrowing of the sizes and the helpers made it.
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "i686-linux");
        let pic = ryvex_codegen::pic::current().model.is_relocatable();
        let got = ryvex_codegen::pic::through_got_of(module);
        let (functions, unwind): (Vec<_>, Vec<_>) = module
            .functions
            .iter()
            .map(|f| reuse.unwinding(f, || compile(f, pic, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::I686, &functions, &unwind)?);
        // The functions of the `long double` of x87 the module calls.
        let mut functions = functions;
        functions.extend(ryvex_codegen::x87::functions(module, false));
        // The addresses of the thread-local variables it reaches.
        functions.extend(tls_functions(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(stack_guard());
        }
        Ok(Object { arch: Arch::I686, os: ryvex_codegen::Os::Linux, functions, data })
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
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs, align: 16 }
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
                (RelocKind::I386Plt32, "ext", -4)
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
}
