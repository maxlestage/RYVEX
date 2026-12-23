//! x86-64 code for Windows: its calling convention, and the entry of an
//! executable.
//!
//! The convention, as [`crate::lower`] and this module follow it:
//!
//! - the first four arguments are in rcx, rdx, r8, r9, or in xmm0 to xmm3
//!   for floats; the register is chosen by the position of the argument (the
//!   third argument is in r8 or xmm2, whatever the first two are);
//! - the others are on the stack, 8 bytes each, above 32 bytes that every
//!   call leaves to its callee, even with fewer than four arguments;
//! - a vector of the IR, named or variable, is the address of a copy aligned
//!   to 16 bytes that the caller makes, in the position of the vector, as
//!   the convention passes an `__m128` (its default one, not
//!   `__vectorcall`): see [`ryvex_codegen::prepare::vectors_by_reference`];
//!   a vector result is whole in xmm0;
//! - the result is in rax or xmm0; a result written through an address the
//!   caller gives (`sret` in the IR) has that address as its first argument,
//!   in rcx, and the function gives it back in rax;
//! - a function with variable arguments reads them all as integers: calls to
//!   functions of other modules, which may be such functions, and calls
//!   through an address give each float held in a register in the integer
//!   register of its position too;
//! - rbx, rbp, rsi, rdi, r12 to r15 and xmm6 to xmm15 are kept by a call;
//!   rax, rcx, rdx, r8 to r11 and xmm0 to xmm5 are not;
//! - rsp is a multiple of 16 at every call;
//! - a function whose frame reaches a page or more reads every page of it
//!   before it takes it: the system gives a stack its memory only as the
//!   page right below the used ones is touched. The loop is in the function
//!   itself (see [`Asm::probe_stack`]): no `__chkstk` is called, so the code
//!   needs no library.
//!
//! Functions with several results give the second one in rdx or xmm1, as on
//! Linux: Windows has no such functions, and both registers are free there.
//! Floats go on up to xmm5 only, the last register a call does not keep; a
//! function with more is refused. But two `f64` first are the two halves of
//! xmm0, the low one first: that is how the IR says a result of 16 bytes
//! that Windows returns whole in xmm0, an `__int128` or a vector of SSE;
//! four `f64` alone are xmm0 and xmm1 whole, a vector of 32 bytes (see
//! [`lower::xmm_whole`]); `movlhps` joins them, `movhlps` parts them.
//!
//! The frame is the one of the Linux code: the general registers the
//! function must keep are pushed, rbp one of them, as clang does, then rsp
//! goes down once for the XMM ones (saved whole, with `movaps`, at
//! multiples of 16), the slots, the values in memory and, at rsp, the
//! arguments of the calls, all reached from rsp. With
//! `-fno-omit-frame-pointer`, rbp is the frame pointer instead: `push rbp;
//! mov rbp, rsp`, the frame below it, the registers to keep saved by `mov`
//! and reached from rbp.
//!
//! Windows walks the stack with tables, not with rbp: for exceptions, for
//! `longjmp`, for debuggers. Each function comes with its unwinding
//! information ([`Unwind`]): what its first instructions push, take and
//! save. For that, rsp only moves in those first instructions, once for the
//! whole frame, and a function ends the way Windows recognizes: `add rsp`,
//! the pops (or `pop rbp`), `ret`. The information travels with the object as a read-only
//! data object named after the function (see
//! [`ryvex_codegen::coff::UNWIND_PREFIX`]), which the writers of PE/COFF
//! files turn into `.xdata` and `.pdata`.
//!
//! Exceptions follow the model of GCC, that of MinGW-w64 (the IR clang
//! writes for `x86_64-w64-mingw32`: `invoke`, `landingpad`, the personality
//! `__gxx_personality_seh0`). The information of a function with landing
//! pads names that personality as its handler, called while the system
//! looks for who stops an exception and while it unwinds the frames
//! (`UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER`); after its address come the
//! language-specific data of the Itanium ABI
//! ([`ryvex_codegen::unwind::windows_lsda`]), which the handler gives the
//! personality of the language (`_GCC_specific_handler` of libgcc). The
//! landing block receives the exception in rax and the selector in rdx, as
//! on Linux; `_Unwind_Resume` takes the exception in rcx. Windows takes a
//! return address on the first instruction of an epilogue for a frame
//! being undone, and calls no handler there: in such a function, a call
//! right before an epilogue is followed by a `nop`. A personality of DWARF
//! (`__gxx_personality_v0`) is refused, as are the funclets of the Microsoft
//! convention, by the importer.
//!
//! The same code can be written in an ELF object
//! (`ryvex_codegen::elf::write_object`, which does not look at the system of
//! an object): that is how its tests run it on Linux, against C functions
//! compiled with `ms_abi`.

use crate::inst::*;
use crate::lower::{self, Conv};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::{
    Arch, CodeReloc, CompiledFunction, Error, Object, Os, RelocKind, Result, coff, msvcrt, pe, windows,
};
use ryvex_ir::{Data, Function, Linkage, Module, Reloc, RelocForm};

/// What the allocator may use: the registers a call overwrites first, then
/// those it keeps, which the function saves when it writes them, rbp last
/// in a function without a frame pointer (`rbp`). r10 and r11, xmm4 and
/// xmm5, which a call overwrites, are kept for values in memory.
struct Regs {
    rbp: bool,
}

const INT_REGS: [u8; 13] = [RAX, RCX, RDX, R8, R9, RBX, RSI, RDI, R12, R13, R14, R15, RBP];
const FLOAT_REGS: [u8; 14] = [16, 17, 18, 19, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.rbp => &INT_REGS,
            Class::Int => &INT_REGS[..12],
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [R10, R11],
            Class::Float | Class::Vector | Class::Wide => [20, 21],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Wide {
            return Inst::StoreFrameY { src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        if class == Class::Vector {
            return Inst::StoreFrameV { src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        if class == Class::Wide {
            return Inst::LoadFrameY { dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        if class == Class::Vector {
            return Inst::LoadFrameV { dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) };
        }
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// The size of a frame from which the stack is taken page by page: the
/// system only promises one page below the last one touched, and a call
/// writes its return address 8 bytes below the frame.
pub const PROBED_FRAME: u32 = 4096;

/// What the first instructions of a function do to the stack, for who walks
/// it: `UNWIND_INFO`, version 1, without a frame register (rsp does not move
/// after those instructions); for a function with landing pads, with the
/// handler of the exceptions that go through it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Unwind {
    /// The length of the first instructions.
    prolog: u8,
    /// The 16-bit codes, in the order of the instructions.
    codes: Vec<Vec<u16>>,
    handler: Option<Handler>,
}

/// The handler of a function and the data the system gives it: the
/// language-specific data of the Itanium ABI, with its relocations.
#[derive(Clone, Debug, PartialEq)]
struct Handler {
    personality: String,
    data: Vec<u8>,
    relocs: Vec<Reloc>,
}

const UWOP_PUSH_NONVOL: u16 = 0;
const UWOP_ALLOC_LARGE: u16 = 1;
const UWOP_ALLOC_SMALL: u16 = 2;
const UWOP_SAVE_NONVOL: u16 = 4;
const UWOP_SAVE_NONVOL_FAR: u16 = 5;
const UWOP_SAVE_XMM128: u16 = 8;
const UWOP_SAVE_XMM128_FAR: u16 = 9;
/// The system calls the handler while it looks for who stops an exception
/// (`UNW_FLAG_EHANDLER`), and while it unwinds the frames up to it
/// (`UNW_FLAG_UHANDLER`).
const UNW_FLAG_EHANDLER: u8 = 1;
const UNW_FLAG_UHANDLER: u8 = 2;

impl Unwind {
    /// A code: where its instruction ends, the operation, and 4 bits of it.
    fn code(&mut self, end: usize, op: u16, info: u16, more: &[u16]) {
        self.prolog = u8::try_from(end).expect("a short prologue");
        let mut code = vec![end as u16 | (op << 8) | (info << 12)];
        code.extend_from_slice(more);
        self.codes.push(code);
    }

    /// `push` of a register the function must keep.
    pub fn push(&mut self, end: usize, reg: u8) {
        self.code(end, UWOP_PUSH_NONVOL, reg as u16, &[]);
    }

    /// `sub rsp, size`.
    pub fn alloc(&mut self, end: usize, size: u32) {
        match size {
            8..=128 => self.code(end, UWOP_ALLOC_SMALL, (size as u16 - 8) / 8, &[]),
            ..=0x7_fff8 => self.code(end, UWOP_ALLOC_LARGE, 0, &[(size / 8) as u16]),
            _ => self.code(end, UWOP_ALLOC_LARGE, 1, &[size as u16, (size >> 16) as u16]),
        }
    }

    /// A register saved in the frame, `at` bytes above rsp: a general
    /// register, or a whole XMM one at a multiple of 16.
    pub fn save(&mut self, end: usize, reg: u8, at: u32) {
        let (op, far, n, scale) = if reg >= XMM0 {
            (UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR, reg - XMM0, 16)
        } else {
            (UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR, reg, 8)
        };
        debug_assert_eq!(at % scale, 0);
        match u16::try_from(at / scale) {
            Ok(scaled) => self.code(end, op, n as u16, &[scaled]),
            Err(_) => self.code(end, far, n as u16, &[at as u16, (at >> 16) as u16]),
        }
    }

    /// Names the handler of the exceptions that go through the function,
    /// `personality` (see [`ryvex_codegen::unwind::windows_handler`]), and
    /// the data and relocations that follow it.
    pub fn handle(&mut self, personality: &str, (data, relocs): (Vec<u8>, Vec<Reloc>)) {
        self.handler = Some(Handler { personality: personality.into(), data, relocs });
    }

    /// The length of the codes, from the start of the information: where
    /// the address of the handler is.
    fn handler_at(&self) -> usize {
        let words: usize = self.codes.iter().map(Vec::len).sum();
        4 + 2 * words.next_multiple_of(2)
    }

    /// The bytes of the `UNWIND_INFO`: the codes of the last instruction
    /// first, in an even number of 16-bit words; then, with a handler, its
    /// address (relative to the image, 0 here: see [`Unwind::data`]) and
    /// its data.
    pub fn bytes(&self) -> Vec<u8> {
        let words: Vec<u16> = self.codes.iter().rev().flatten().copied().collect();
        let count = u8::try_from(words.len()).expect("a short prologue");
        let flags = if self.handler.is_some() { UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER } else { 0 };
        let mut out = vec![1 | flags << 3, self.prolog, count, 0];
        for w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        if words.len() % 2 == 1 {
            out.extend_from_slice(&[0, 0]);
        }
        if let Some(h) = &self.handler {
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&h.data);
        }
        out
    }

    /// The data object that carries the information of a function in an
    /// object, with the relocations of its handler and of the types its
    /// data names.
    pub fn data(&self, function: &str) -> Data {
        let mut relocs = vec![];
        if let Some(h) = &self.handler {
            let at = self.handler_at() as u32;
            let handler = h.personality.clone();
            relocs.push(Reloc { offset: at, symbol: handler, addend: 0, form: RelocForm::ImageRel32 });
            relocs.extend(h.relocs.iter().map(|r| Reloc { offset: at + 4 + r.offset, ..r.clone() }));
        }
        Data {
            name: format!("{}{function}", coff::UNWIND_PREFIX),
            linkage: Linkage::Local,
            writable: false,
            align: 4,
            bytes: self.bytes(),
            zeros: 0,
            section: None,
            relocs,
        }
    }
}

/// Compiles one function of a module that defines the symbols for which
/// `defined` is true, with the Windows calling convention.
pub fn compile_function(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, defined)?.0)
}

/// Compiles one function as [`compile_function`] does, and tells what its
/// first instructions do to the stack.
pub fn compile_function_unwind(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<(CompiledFunction, Unwind)> {
    if f.uses_swift() {
        return Err(Error(format!(
            "@{}: the Swift convention is compiled for x86-64 Linux only, not for Windows",
            f.name
        )));
    }
    // Exceptions follow the model of MinGW: a handler of the system that
    // reads the tables of the Itanium ABI.
    let handler = match f.personality.as_deref() {
        _ if !f.uses_unwind() => None,
        Some(p) if ryvex_codegen::unwind::windows_handler(p) => Some(p),
        Some(p) => {
            return Err(Error(format!(
                "@{}: the personality @{p} is not a handler of the exceptions of Windows: those of MinGW \
                 (`__gxx_personality_seh0`, as clang --target=x86_64-w64-mingw32 writes them) are compiled, \
                 not those of DWARF",
                f.name
            )));
        }
        None => return Err(Error(format!("@{}: landing pads without a personality", f.name))),
    };
    ryvex_codegen::prepare::refuse_dynamic_stack(f, "x86-64 Windows")?;
    let f = &*ryvex_codegen::asm::barriers(f, "x86-64 Windows", true)?;
    // No ymm register: the convention keeps the low halves of xmm6 to
    // xmm15 only, and passes vectors by reference.
    let f = &*ryvex_codegen::prepare::split_wide(f, "x86-64 Windows")?;
    let f = &*ryvex_codegen::prepare::vectors_by_reference(f);
    let f = &*ryvex_codegen::prepare::expand_vectors(f, &lower::native);
    let f = &*ryvex_codegen::rounding::expand(f, &lower::native_rounding);
    let f = &*ryvex_codegen::fma::expand(f, &lower::native_fma);
    // The choices of floats of branches without a jump.
    let converted = lower::if_convert(f);
    let f = converted.as_ref().unwrap_or(f);
    ryvex_codegen::prepare::refuse_stack_args(f, "x86-64 Windows", 32)?;
    ryvex_codegen::results::refuse(f, "x86-64 Windows", |types, conv| {
        lower::result_regs_for(conv, Conv::Win64, types).is_some()
    })?;
    // As clang, without a frame pointer unless it is asked for
    // (-fno-omit-frame-pointer): rbp is one more register.
    let pointer = ryvex_codegen::frame_pointer::current();
    let prepared = Prepared::for_arch(f, Arch::X86_64);
    lower::check_asm(&prepared.func, Conv::Win64, pointer, false)?;
    let mut lowered = lower::lower_for(&prepared, defined, Conv::Win64);
    rip_operands(&mut lowered.code.blocks, true);
    let alloc = regalloc::allocate(&Regs { rbp: !pointer }, &mut lowered.code);
    three_operand_adds(&mut lowered.code.blocks);
    zeros_by_xor(&mut lowered.code.blocks);
    // The frame, below rbp (or where it would be): saved registers, slots,
    // spills; at the bottom, the arguments of the calls, and the 32 bytes
    // each call leaves its callee. The general registers come first.
    let saved: Vec<u8> = WIN64_CALLEE_SAVED[..7]
        .iter()
        .chain(&[RBP])
        .chain(&WIN64_CALLEE_SAVED[7..])
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0)
        .collect();
    let mut frame = Frame {
        slot_offsets: vec![],
        slot_places: vec![],
        spill_base: 0,
        saved,
        size: 0,
        outgoing: lowered.outgoing,
        pointer,
        bias: 0,
        adjust: 0,
    };
    // rbp is aligned to 16: a slot aligned beyond has its address rounded in
    // the bytes it keeps.
    let mut off = -(frame.saved_size() as i64);
    let top = off;
    for &(size, align) in &lowered.slots {
        let place = ryvex_codegen::overalign::place(size, align, 16);
        off -= place.bytes as i64;
        off &= !(place.align as i64 - 1);
        frame.slot_offsets.push(off as i32);
        frame.slot_places.push(place);
    }
    off &= !7;
    frame.spill_base = off as i32;
    off -= 8 * alloc.spill_slots as i64;
    let size = (-off + lowered.outgoing as i64 + 15) & !15;
    // Every place of the frame is at a 32-bit distance of rbp.
    frame.size = i32::try_from(size).map_err(|_| Error(format!("@{}: a frame of more than 2 GiB", f.name)))? as u32;
    if !pointer {
        let pushed = frame.pushed().count() as u32;
        let leaf = !lowered
            .code
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Asm(_)));
        // `UWOP_SAVE_XMM128` counts from rsp by 16 bytes: rsp stays a
        // multiple of 16 where XMM registers are saved.
        let leaf = leaf && !frame.saved.iter().any(|&r| r >= XMM0);
        let lowest = (off < top).then_some(off as i32);
        frame.adjust = crate::without_pointer(frame.size, pushed, lowest, leaf, false);
        frame.bias = frame.adjust as i32 + 8 * pushed as i32 - 8;
    }

    let placement = crate::Placement::of(&mut lowered.code.blocks);
    let (mut asm, _, mut unwind) = crate::assemble(&lowered.code.blocks, &placement, &frame, |asm| {
        asm.windows = true;
        asm.handler = handler.is_some();
        asm.unwind = ryvex_codegen::unwind::Unwind::of(&prepared.func);
        let mut unwind = Unwind::default();
        if !frame.pointer {
            // Prologue: push the general registers to save; take the frame;
            // save the XMM ones.
            for r in frame.pushed() {
                asm.push(false, r);
                unwind.push(asm.code.len(), r);
            }
            if frame.adjust >= PROBED_FRAME {
                asm.probe_stack(frame.adjust);
            } else if frame.adjust > 0 {
                let rsp = regalloc::Reg::phys(RSP);
                asm.emit(&Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: rsp, imm: frame.adjust as i32 }, &frame, None);
            }
            if frame.adjust > 0 {
                unwind.alloc(asm.code.len(), frame.adjust);
            }
            for n in (0..frame.saved.len()).filter(|&n| frame.saved[n] >= XMM0) {
                asm.saved_reg(false, &frame, n);
                // Where rbp would be is `bias` above rsp.
                unwind.save(asm.code.len(), frame.saved[n], (frame.bias + frame.saved_offset(n)) as u32);
            }
            return unwind;
        }
        // Prologue: push rbp; mov rbp, rsp; take the frame; save registers.
        asm.code.push(0x55);
        unwind.push(asm.code.len(), RBP);
        asm.code.extend_from_slice(&[0x48, 0x89, 0xe5]);
        if frame.size >= PROBED_FRAME {
            asm.probe_stack(frame.size);
        } else if frame.size > 0 {
            let rsp = regalloc::Reg::phys(RSP);
            asm.emit(&Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: rsp, imm: frame.size as i32 }, &frame, None);
        }
        if frame.size > 0 {
            unwind.alloc(asm.code.len(), frame.size);
        }
        for n in 0..frame.saved.len() {
            asm.saved_reg(false, &frame, n);
            // rbp is where rsp was before the frame was taken.
            unwind.save(asm.code.len(), frame.saved[n], (frame.size as i32 + frame.saved_offset(n)) as u32);
        }
        unwind
    });
    // The calls and the landing blocks, for the handler: the data of a
    // function whose landing pads are all gone is not needed.
    let mut eh = std::mem::take(&mut asm.unwind);
    eh.place_pads(&prepared.func, &prepared.order, &asm.block_at);
    if let Some(personality) = handler
        && !eh.pads.is_empty()
    {
        unwind.handle(personality, ryvex_codegen::unwind::windows_lsda(&eh));
    }
    let (code, relocs, align) = (asm.code, asm.relocs, placement.align());
    let compiled = CompiledFunction { name: f.name.clone(), linkage: f.linkage, code, relocs, align, thumb: false };
    Ok((compiled, unwind))
}

/// Compiles a module for Windows: its requests to the system become calls to
/// `kernel32.dll` (see [`windows`]), and every function follows the Windows
/// calling convention.
pub fn compile(module: &Module) -> Result<Object> {
    let mut module = module.clone();
    windows::lower_sys(&mut module);
    let module = ryvex_codegen::weak::addresses_in_memory(&module);
    let defined = crate::defined_symbols(&module);
    let mut functions = vec![];
    let mut data = module.data.clone();
    // The code of each function and its unwinding information are kept
    // between builds.
    let reuse = ryvex_codegen::reuse::Reuse::new(&module, "x86_64-windows");
    for f in &module.functions {
        let (compiled, info) = reuse.with_data(f, || {
            let (compiled, unwind) = compile_function_unwind(f, &|name| defined.contains(name))?;
            Ok((compiled, unwind.data(&f.name)))
        })?;
        data.push(info);
        functions.push(compiled);
    }
    // The atomic operations it calls: they move no register of the stack,
    // and need no unwinding information.
    functions.extend(crate::helpers::atomics_windows(&module));
    functions.extend(crate::helpers::tls_functions_of(&module, crate::helpers::tls_access_windows));
    Ok(Object::of(&module, Arch::X86_64, Os::Windows, functions, data))
}

/// The name of the entry of an executable.
pub const START: &str = "__ryvex_start";

/// The entry of an executable: calls `main(0, null)`, then leaves the
/// process with what it returned (`ExitProcess`, which also ends the other
/// threads the system may have started). The system calls the entry as a
/// function: rsp is 8 below a multiple of 16.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut code = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp, 40
        0x31, 0xc9, // xor ecx, ecx
        0x31, 0xd2, // xor edx, edx
        0xe8, 0, 0, 0, 0, // call main
    ];
    let main_at = code.len() as u32 - 4;
    if main_returns {
        code.extend_from_slice(&[0x89, 0xc1]); // mov ecx, eax
    } else {
        code.extend_from_slice(&[0x31, 0xc9]); // xor ecx, ecx
    }
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0xcc]); // call ExitProcess; int3
    let exit_at = code.len() as u32 - 5;
    let call =
        |offset: u32, symbol: &str| CodeReloc { offset, kind: RelocKind::Call32, symbol: symbol.into(), addend: -4 };
    CompiledFunction {
        name: START.into(),
        linkage: Linkage::Export,
        code,
        relocs: vec![call(main_at, "main"), call(exit_at, windows::EXIT_PROCESS)],
        align: 16,
        thumb: false,
    }
}

/// What the entry does to the stack: it takes 40 bytes.
pub fn start_unwind() -> Unwind {
    let mut unwind = Unwind::default();
    unwind.alloc(4, 40);
    unwind
}

/// Compiles a module that defines `main` for a Windows executable: the
/// module with the runtime it needs and the entry [`START`], which a linker
/// (see [`ryvex_codegen::pe`]) turns into a program.
pub fn compile_program(module: &Module) -> Result<Object> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = compile(&module)?;
    obj.functions.insert(0, start(returns));
    obj.data.push(start_unwind().data(START));
    Ok(obj)
}

/// Compiles a module that defines `main` into a Windows executable (PE32+),
/// linked here: it only needs `kernel32.dll`, and `bcrypt.dll` when it asks
/// for random bytes.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    ryvex_codegen::pe::link_executable(&[compile_program(module)?], START)
}

/// Compiles a C program, a module that defines `main` and uses the C
/// library, into a Windows executable (PE32+) linked here. The symbols the
/// module does not define are imported from `msvcrt.dll` (see
/// [`ryvex_codegen::msvcrt`], which also gives the entry of the program),
/// or from `libraries` when one of them names the symbol. A symbol none of
/// them has is an error here, not when the program is loaded.
pub fn compile_c_executable(module: &Module, libraries: &[pe::Dll]) -> Result<Vec<u8>> {
    let mut module = module.clone();
    msvcrt::add_start(&mut module)?;
    msvcrt::link_program(compile(&module)?, libraries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    fn words(u: &Unwind) -> Vec<u16> {
        u.bytes()[4..].chunks(2).map(|w| u16::from_le_bytes([w[0], w[1]])).collect()
    }

    #[test]
    fn unwinding_codes() {
        // The entry: `sub rsp, 40`, 4 bytes long.
        assert_eq!(start_unwind().bytes(), [1, 4, 1, 0, 4, 0x42, 0, 0]);
        // Frames of every size: 8 to 128 bytes in the code itself, up to
        // 512 KiB less 8 in one more word, as a number of 8 bytes, the others
        // in two words.
        let alloc = |size: u32| {
            let mut u = Unwind::default();
            u.alloc(7, size);
            words(&u)
        };
        assert_eq!(alloc(16), [0x1207, 0]);
        assert_eq!(alloc(128), [0xf207, 0]);
        assert_eq!(alloc(144), [0x0107, 18]);
        assert_eq!(alloc(0x7_fff0), [0x0107, 0xfffe]);
        assert_eq!(alloc(0x8_0000), [0x1107, 0, 8, 0]);
        assert_eq!(alloc(0x7fff_fff0), [0x1107, 0xfff0, 0x7fff, 0]);
        // Saved registers: near, as a number of 8 or 16 bytes; far, in bytes.
        let mut u = Unwind::default();
        u.push(1, RBP);
        u.alloc(11, 0x9_0000);
        u.save(15, RBX, 0x8_fff8);
        u.save(19, R12, 0x7_fff8);
        u.save(24, 22, 0x10_0000);
        u.save(29, 31, 0xf_fff0);
        let bytes = u.bytes();
        assert_eq!(bytes[..4], [1, 29, 14, 0], "version 1, 29 bytes of prologue, 14 words");
        // The last instruction first.
        let expected = [
            [0xf81d, 0xffff].as_slice(), // xmm15, 16 * 0xffff above rsp
            &[0x6918, 0, 0x10],          // xmm6, far
            &[0xc413, 0xffff],           // r12, 8 * 0xffff above rsp
            &[0x350f, 0xfff8, 8],        // rbx, far
            &[0x110b, 0, 9],             // the frame
            &[0x5001],                   // push rbp
        ]
        .concat();
        assert_eq!(words(&u), expected);
        let data = u.data("f");
        assert_eq!(
            (data.name.as_str(), data.linkage, data.writable, data.align),
            (".xdata$f", Linkage::Local, false, 4)
        );
    }

    /// A function with a landing pad of MinGW: its information names the
    /// handler, relative to the image, then holds the data of the Itanium
    /// ABI with the address of the type it catches; the call right before
    /// an epilogue is followed by a `nop`.
    #[test]
    fn the_handler_of_a_function_with_landing_pads() {
        let text = "fn @guarded(i64) -> i64 personality @__gxx_personality_seh0 {
b0:
  v0:i64 = param 0
  v1:i64 = call @first(v0)
  invoke b1, b2
b1:
  v2:i64 = call @second(v1)
  ret v2
b2:
  v3:ptr = landingpad cleanup, catch @_ZTIi
  resume v3
}";
        let (f, u) = compiled(text);
        let info = u.data("guarded");
        let at = u.handler_at();
        assert_eq!(info.bytes[0], 1 | (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) << 3);
        assert_eq!(info.bytes[at..at + 4], [0; 4]);
        // No landing pad before: the LSDA starts with `omit`, then the
        // encoding of the type table, `absptr`, and the call sites in
        // ULEB128.
        assert_eq!(info.bytes[at + 4..at + 6], [0xff, 0x00]);
        let relocs: Vec<(u32, &str, RelocForm)> =
            info.relocs.iter().map(|r| (r.offset, r.symbol.as_str(), r.form)).collect();
        let types_at = info.bytes.len() as u32 - 8;
        assert_eq!(
            relocs,
            [(at as u32, "__gxx_personality_seh0", RelocForm::ImageRel32), (types_at, "_ZTIi", RelocForm::Abs64)]
        );
        // `call second` (e8 and 4 bytes), `nop`, then the epilogue (`add
        // rsp, 40; ret` without a frame pointer); the landing block, cold,
        // after it.
        let second = f.relocs.iter().find(|r| r.symbol == "second").unwrap().offset as usize;
        assert_eq!(f.code[second + 4..second + 10], [0x90, 0x48, 0x83, 0xc4, 0x28, 0xc3], "{:02x?}", f.code);
        let resume = f.relocs.iter().find(|r| r.symbol == "_Unwind_Resume").unwrap().offset as usize;
        assert_eq!((resume > second, &f.code[resume + 4..]), (true, &[0x0f, 0x0b][..]), "{:02x?}", f.code);
        // Without landing pads, no handler.
        let (_, plain) = compiled("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}\n");
        assert!(plain.data("f").relocs.is_empty() && plain.bytes()[0] == 1);
        // A personality of DWARF has no place in the tables of Windows.
        let dwarf = text.replace("__gxx_personality_seh0", "__gxx_personality_v0");
        let e = compile_function(&parse::function(&dwarf).unwrap(), &|_| false).unwrap_err();
        assert!(e.0.contains("@guarded: the personality @__gxx_personality_v0 is not a handler"), "{}", e.0);
    }

    fn compiled(text: &str) -> (CompiledFunction, Unwind) {
        let f = parse::function(text).unwrap();
        compile_function_unwind(&f, &|_| false).unwrap()
    }

    /// A function with a slot of `size` bytes that calls another one.
    fn with_slot(size: u32) -> (CompiledFunction, Unwind) {
        compiled(&format!(
            "fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:ptr = slot {size}, 16\n  store v0, v1\n  \
             v2:i64 = call @g(v1)\n  ret v2\n}}\n"
        ))
    }

    #[test]
    fn frames_and_what_is_told_of_them() {
        ryvex_codegen::frame_pointer::with(true, frames_with_a_pointer);
        // Without the frame pointer, as clang: nothing for a leaf, `sub
        // rsp, 40` ... `add rsp, 40; ret` around a call (the 32 bytes of
        // the callee and the slot, rsp a multiple of 16 at the call).
        let (f, u) = compiled("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}\n");
        assert_eq!(f.code, [0x48, 0x89, 0xc8, 0xc3]);
        assert_eq!(u.bytes(), [1, 0, 0, 0]);
        let (f, u) = with_slot(16);
        assert_eq!(f.code[..4], [0x48, 0x83, 0xec, 56]);
        assert_eq!(f.code[f.code.len() - 5..], [0x48, 0x83, 0xc4, 56, 0xc3]);
        assert_eq!(u.bytes(), [1, 4, 1, 0, 4, 0x62, 0, 0]);
        // Registers kept by calls are pushed, XMM ones saved above rsp at a
        // multiple of 16.
        let (f, u) = compiled(
            "fn @f(i64, f64) -> f64 {\nb0:\n  v0:i64 = param 0\n  v1:f64 = param 1\n  \
             v2:i64 = call @g(v0)\n  v3:f64 = call @h(v1)\n  v4:f64 = sitofp v2\n  \
             v5:f64 = fadd v3, v4\n  v6:f64 = fadd v5, v1\n  ret v6\n}\n",
        );
        assert!(!f.code.windows(4).any(|w| w == [0x55, 0x48, 0x89, 0xe5]), "{:02x?}", f.code);
        assert!(u.bytes()[2] > 0, "{:02x?}", u.bytes());
    }

    fn frames_with_a_pointer() {
        // No frame: `push rbp; mov rbp, rsp` ... `pop rbp; ret`.
        let (f, u) = compiled("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}\n");
        assert_eq!(f.code[..4], [0x55, 0x48, 0x89, 0xe5]);
        assert_eq!(f.code[f.code.len() - 2..], [0x5d, 0xc3]);
        assert_eq!(u.bytes(), [1, 1, 1, 0, 1, 0x50, 0, 0]);
        // A call: the 32 bytes of the callee, and the slot. `sub rsp, 48`
        // ... `add rsp, 48; pop rbp; ret`.
        let (f, u) = with_slot(16);
        assert_eq!(f.code[4..8], [0x48, 0x83, 0xec, 48]);
        assert_eq!(f.code[f.code.len() - 6..], [0x48, 0x83, 0xc4, 48, 0x5d, 0xc3]);
        assert_eq!(u.bytes(), [1, 8, 2, 0, 8, 0x52, 1, 0x50]);
        // The largest frame taken at once is 16 bytes short of a page; a
        // page or more is read first, with rsp where it was.
        let probe = [0x49, 0x81, 0xeb, 0x00, 0x10, 0x00, 0x00, 0x41, 0x85, 0x03];
        let probes = |f: &CompiledFunction| f.code.windows(probe.len()).any(|w| w == probe);
        let (f, u) = with_slot(PROBED_FRAME - 48);
        assert_eq!(f.code[4..11], [0x48, 0x81, 0xec, 0xf0, 0x0f, 0, 0]);
        assert!(!probes(&f));
        assert_eq!(words(&u), [0x010b, 0xff0 / 8, 0x5001, 0]);
        let (f, u) = with_slot(PROBED_FRAME - 32);
        assert!(probes(&f));
        // rsp moves once, after the pages are read: the last instruction of
        // the prologue.
        let sub = [0x48, 0x81, 0xec, 0x00, 0x10, 0, 0];
        let prolog = u.bytes()[1] as usize;
        assert_eq!(f.code[prolog - sub.len()..prolog], sub);
        assert_eq!(f.code[..prolog].windows(3).filter(|w| *w == [0x48, 0x81, 0xec]).count(), 1);
        assert_eq!(words(&u), [0x0100 | prolog as u16, 0x1000 / 8, 0x5001, 0]);
        assert_eq!(f.code[f.code.len() - 9..], [0x48, 0x81, 0xc4, 0x00, 0x10, 0, 0, 0x5d, 0xc3]);
    }
}
