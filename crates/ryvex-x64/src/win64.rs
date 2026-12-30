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
//! A function that takes memory of the stack while it runs (`alloca`, the
//! arrays of variable length of C) keeps the first form, rbp among the
//! registers it pushes, then sets rbp a little above rsp (`lea rbp, [rsp +
//! n]`, at most 128, for short displacements): rsp goes down later, page by
//! page ([`Asm::probe_down`]), the arguments of the calls and their 32
//! bytes stay at rsp, and the frame is reached from rbp. The unwinding
//! information says it (`UWOP_SET_FPREG`): the system then finds the frame
//! from rbp, and gives the handlers and the funclets the address rsp had
//! after the first instructions, as for any other function. The memory goes
//! away with the frame: when the function returns, or when an exception or
//! a `longjmp` leaves it.
//!
//! Windows walks the stack with tables, not with rbp: for exceptions, for
//! `longjmp`, for debuggers. Each function comes with its unwinding
//! information ([`Unwind`]): what its first instructions push, take and
//! save. For that, rsp only moves in those first instructions, once for the
//! whole frame (but for the functions above), and a function ends the way
//! Windows recognizes: `add rsp` (or `lea rsp, [rbp + n]`), the pops (or
//! `pop rbp`), `ret`. The information travels with the object as a read-only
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
//! (`__gxx_personality_v0`) is refused.
//!
//! Those of Microsoft (`__CxxFrameHandler3`, `__C_specific_handler`) call the
//! catches and the cleanups of a function, its funclets
//! ([`ryvex_ir::funclets`]), as functions. [`compile_unit`] compiles them with
//! the function, one after the other in one piece of code with one data
//! object, in which each has its own `UNWIND_INFO`:
//!
//! - a funclet receives in rdx the frame of the function, which is rsp after
//!   the first instructions of the function; it keeps it where its caller
//!   left it room (`[rsp + 16]`), and takes the address of the record of the
//!   function from it;
//! - a catch gives back in rax where the function goes on: the landing block
//!   of the call that threw, all registers lost but rsp (and rbp, where it
//!   is the frame register: the system finds the frame by it). A function (or a
//!   catch) with several landing blocks writes which one is its own before
//!   each call that has one, and goes on in a few instructions that jump to
//!   the one written last;
//! - the function keeps a word, `UnwindHelp`, that starts at -2: the handler
//!   writes there how far it ran the cleanups;
//! - the tables of C++ (`FuncInfo`) say the states and what undoes each, the
//!   `try` blocks with their handlers, and the state of each address: the
//!   handler looks for the address a call comes back to, so a state starts
//!   one byte after the start of its first call, and ends one byte after the
//!   end of its last;
//! - those of `__try` are a list of ranges of addresses, the inner ones
//!   first, each with its filter and where the function goes on, or with its
//!   `__finally`.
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
use ryvex_ir::funclets::{SEH, To};
use ryvex_ir::{Data, Function, Linkage, Module, Reloc, RelocForm};

/// What the allocator may use: the registers a call overwrites first, then
/// those it keeps, which the function saves when it writes them, rbp last
/// in a function without a frame pointer (`rbp`). r10 and r11, xmm4 and
/// xmm5, which a call overwrites, are kept for values in memory, where there
/// are any; or xmm14 and xmm15 (`last`), where a function of System V is called or compiled,
/// whose arguments go to xmm4 and xmm5 ([`lower::scratch_convention`]).
pub(crate) struct Regs {
    pub(crate) rbp: bool,
    pub(crate) last: bool,
    /// The virtual registers whose high halves are zeros ([`low_only`]).
    pub(crate) low: Vec<bool>,
}

const INT_REGS: [u8; 13] = [RAX, RCX, RDX, R8, R9, RBX, RSI, RDI, R12, R13, R14, R15, RBP];
const FLOAT_REGS: [u8; 14] = [16, 17, 18, 19, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];
const FLOAT_REGS_BUT_LAST: [u8; 14] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.rbp => &INT_REGS,
            Class::Int => &INT_REGS[..12],
            Class::Float | Class::Vector | Class::Wide if self.last => &FLOAT_REGS_BUT_LAST,
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [R10, R11],
            Class::Float | Class::Vector | Class::Wide if self.last => [30, 31],
            Class::Float | Class::Vector | Class::Wide => [20, 21],
        }
    }

    fn lends(&self) -> bool {
        true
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

    fn kept(&self) -> u128 {
        let ints = 1u128 << RBX | 1 << RSI | 1 << RDI | 1 << RBP | 1 << R12 | 1 << R13 | 1 << R14 | 1 << R15;
        ints | 0x3ff << (XMM0 + 6)
    }

    fn in_slot(&self, inst: &Inst, reg: regalloc::Reg, slot: u32) -> Option<Inst> {
        in_slot(inst, reg, slot, self.low[reg.vindex()])
    }

    fn slot_named(&self, inst: &Inst) -> bool {
        names_slot(inst)
    }

    fn own_slot(&self, inst: &Inst) -> Option<u32> {
        own_slot(inst)
    }

    fn slot_changed(&self, inst: &Inst) -> Option<u32> {
        slot_changed(inst)
    }
}

/// The size of a frame from which the stack is taken page by page: the
/// system only promises one page below the last one touched, and a call
/// writes its return address 8 bytes below the frame.
pub const PROBED_FRAME: u32 = 4096;

/// How far above rsp the frame register is set, at most: the places of a
/// frame on both sides of it have displacements of one byte.
const FRAME_REGISTER: u32 = 128;

/// What the first instructions of a function do to the stack, for who walks
/// it: `UNWIND_INFO`, version 1, with a frame register where rsp moves after
/// those instructions; for a function with landing pads, with the handler of
/// the exceptions that go through it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Unwind {
    /// The length of the first instructions.
    prolog: u8,
    /// The 16-bit codes, in the order of the instructions.
    codes: Vec<Vec<u16>>,
    /// The frame register, and how far above rsp it is set, by 16 bytes.
    frame: Option<(u8, u8)>,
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
const UWOP_SET_FPREG: u16 = 3;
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

    /// `lea reg, [rsp + above]`: the register says where the frame is from
    /// there on, whatever rsp becomes. `above`: a multiple of 16, 240 at
    /// most.
    pub fn frame_register(&mut self, end: usize, reg: u8, above: u32) {
        debug_assert!(above.is_multiple_of(16) && above <= 240);
        self.code(end, UWOP_SET_FPREG, 0, &[]);
        self.frame = Some((reg, (above / 16) as u8));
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
        let register = self.frame.map_or(0, |(reg, above)| reg | above << 4);
        let mut out = vec![1 | flags << 3, self.prolog, count, register];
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
/// first instructions do to the stack. A function with funclets is compiled
/// with them ([`compile_unit`]).
pub fn compile_function_unwind(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<(CompiledFunction, Unwind)> {
    if f.funclets.is_some() || f.funclet.is_some() {
        return Err(Error(format!("@{}: a function with funclets is compiled with them, not alone", f.name)));
    }
    let made = compile_part(f, defined, None)?;
    Ok((made.code, made.unwind))
}

/// A function, or a funclet, compiled.
struct Made {
    code: CompiledFunction,
    unwind: Unwind,
    /// Its calls, with their landing blocks.
    eh: ryvex_codegen::unwind::Unwind,
    /// From the stack pointer at the end of its prologue: where its record
    /// is, and the word where the handler of C++ keeps how far it unwound
    /// the function (`UnwindHelp`).
    record: u32,
    help: u32,
    /// And where a funclet keeps the frame of its parent.
    parent: u32,
    /// Where it goes on after a catch, in its code.
    resume: u32,
    /// Where each `__except` of it is, by number.
    here: Vec<(u32, u32)>,
}

/// Compiles a function; a funclet, whose parent has its record at `parent`
/// from the stack pointer of its frame.
fn compile_part(f: &Function, defined: &dyn Fn(&str) -> bool, parent: Option<u32>) -> Result<Made> {
    ryvex_codegen::results::refuse_convs(f, "Windows", &[ryvex_ir::Conv::Win64, ryvex_ir::Conv::SysV])?;
    let unit = f.funclets.is_some() || f.funclet.is_some();
    // Exceptions follow the model of MinGW: a handler of the system that
    // reads the tables of the Itanium ABI; or that of Microsoft, whose
    // tables [`compile_unit`] writes.
    let handler = match f.personality.as_deref() {
        _ if unit || !f.uses_unwind() => None,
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
    let _cpu = ryvex_codegen::cpu::of_function(f)?;
    let f = &*ryvex_codegen::asm::barriers(f, "x86-64 Windows", true)?;
    let f = &*ryvex_codegen::atomics::inline(f, Arch::X86_64);
    // The convention of the function: that of System V (`sysv fn`) has the
    // frame of the others, but no room for its callee above it.
    let own = Conv::Win64.of(f.conv);
    if own == Conv::SysV && (f.quad_ret || !f.quads.is_empty()) {
        return Err(Error(format!(
            "@{}: a sysv fn that takes or gives a vector of 16 bytes as its halves is not compiled for Windows",
            f.name
        )));
    }
    // No ymm register: the convention keeps the low halves of xmm6 to
    // xmm15 only, and passes vectors by reference.
    let f = &*ryvex_codegen::prepare::split_wide(f, "x86-64 Windows")?;
    let f = &*ryvex_codegen::prepare::vectors_by_reference(f, &|conv| Conv::Win64.of(conv) == Conv::Win64);
    let f = &*ryvex_codegen::prepare::expand_vectors(f, &lower::native);
    let f = &*ryvex_codegen::rounding::expand(f, &lower::native_rounding);
    let f = &*ryvex_codegen::fma::expand(f, &lower::native_fma);
    // The choices of floats of branches without a jump.
    let converted = lower::if_convert(f);
    let f = converted.as_ref().unwrap_or(f);
    ryvex_codegen::prepare::refuse_stack_args(f, "x86-64 Windows", if own == Conv::Win64 { 32 } else { 0 })?;
    ryvex_codegen::results::refuse(f, "x86-64 Windows", |types, conv| {
        lower::result_regs_for(conv, Conv::Win64, types).is_some()
    })?;
    // As clang, without a frame pointer unless it is asked for
    // (-fno-omit-frame-pointer): rbp is one more register.
    // A function that moves rsp has its frame reached from rbp, asked for or
    // not.
    let dynamic = f.uses_dynamic_stack();
    let pointer = ryvex_codegen::frame_pointer::current() && !dynamic;
    let prepared = Prepared::for_arch(f, Arch::X86_64);
    let scratch = lower::scratch_convention(&prepared.func, Conv::Win64);
    lower::check_asm(&prepared.func, scratch, pointer || dynamic, false)?;
    let mut lowered = lower::lower_for(&prepared, defined, Conv::Win64);
    rip_operands(&mut lowered.code.blocks, true);
    frame_operands(&mut lowered.code.blocks);
    let going_on = if unit { Some(GoingOn::of(f, &prepared, &mut lowered)?) } else { None };
    let low = low_only(&lowered.code.blocks, lowered.code.classes.len());
    let regs = Regs { rbp: !pointer && !dynamic, last: scratch == Conv::SysV, low };
    let alloc = regalloc::allocate(&regs, &mut lowered.code);
    three_operand_adds(&mut lowered.code.blocks);
    tests_of_results(&mut lowered.code.blocks);
    ryvex_codegen::flags::repeated_comparisons(&mut lowered.code.blocks);
    zeros_by_xor(&mut lowered.code.blocks);
    // The frame, below rbp (or where it would be): saved registers, slots,
    // spills; at the bottom, the arguments of the calls, and the 32 bytes
    // each call leaves its callee. The general registers come first.
    let (general, floats) = match own {
        Conv::Win64 => WIN64_CALLEE_SAVED.split_at(7),
        Conv::SysV => (&CALLEE_SAVED[..], &[][..]),
    };
    let saved: Vec<u8> = general
        .iter()
        .chain(&[RBP])
        .chain(floats)
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0 || dynamic && r == RBP)
        .collect();
    // The memory the function takes while it runs is above its outgoing
    // arguments: 16 bytes of them at a time.
    let outgoing = if dynamic { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let mut frame = Frame {
        slot_offsets: vec![],
        slot_places: vec![],
        spill_base: 0,
        spill_offsets: vec![],
        saved,
        size: 0,
        outgoing,
        pointer,
        bias: 0,
        adjust: 0,
        fixed: None,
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
    let size = (-off + outgoing as i64 + 15) & !15;
    // Every place of the frame is at a 32-bit distance of rbp.
    frame.size = i32::try_from(size).map_err(|_| Error(format!("@{}: a frame of more than 2 GiB", f.name)))? as u32;
    if !pointer {
        let pushed = frame.pushed().count() as u32;
        let leaf = !lowered.code.blocks.iter().flat_map(|b| &b.insts).any(Inst::needs_frame);
        // `UWOP_SAVE_XMM128` counts from rsp by 16 bytes: rsp stays a
        // multiple of 16 where XMM registers are saved.
        let leaf = leaf && !dynamic && !frame.saved.iter().any(|&r| r >= XMM0);
        let lowest = (off < top).then_some(off as i32);
        frame.adjust = crate::without_pointer(frame.size, pushed, lowest, leaf, false);
        frame.bias = frame.adjust as i32 + 8 * pushed as i32 - 8;
        frame.fixed = dynamic.then(|| (frame.adjust & !15).min(FRAME_REGISTER));
    }

    let mut placement = crate::Placement::of(&mut lowered.code.blocks);
    let stubs = going_on.as_ref().map(|g| g.add_blocks(f, &mut lowered.code.blocks, &mut placement));
    let (mut asm, _, mut unwind) = crate::assemble(&lowered.code.blocks, &placement, &frame, |asm| {
        asm.windows = true;
        asm.handler = handler.is_some() || unit;
        asm.unwind = ryvex_codegen::unwind::Unwind::of(&prepared.func);
        let mut unwind = Unwind::default();
        if parent.is_some() {
            // The frame of its parent comes in rdx: kept where the handler
            // looks for it.
            asm.code.extend_from_slice(&[0x48, 0x89, 0x54, 0x24, 0x10]); // mov [rsp + 16], rdx
        }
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
            if let Some(above) = frame.fixed {
                let (dst, rsp) = (regalloc::Reg::phys(RBP), regalloc::Reg::phys(RSP));
                asm.emit(&Inst::Lea { s: Size::Q, dst, base: rsp, index: None, disp: above as i32 }, &frame, None);
                unwind.frame_register(asm.code.len(), RBP, above);
            }
            for n in (0..frame.saved.len()).filter(|&n| frame.saved[n] >= XMM0) {
                asm.saved_reg(false, &frame, n);
                // Where rbp would be is `bias` above rsp.
                unwind.save(asm.code.len(), frame.saved[n], (frame.bias + frame.saved_offset(n)) as u32);
            }
            if let Some(g) = &going_on {
                g.start(asm, &frame, parent);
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
        if let Some(g) = &going_on {
            g.start(asm, &frame, parent);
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
    let at = |slot: Option<u32>| slot.map_or(0, |k| (above(&frame) + frame.offset(FrameRef::Slot(k))) as u32);
    let (record, help) = going_on.as_ref().map_or((0, 0), |g| (at(g.record), at(g.help)));
    let taken = if frame.pointer { frame.size + 8 } else { frame.adjust + 8 * frame.pushed().count() as u32 };
    let place = |b: usize| asm.block_at[b] as u32;
    let (resume, here) = match &stubs {
        Some(stubs) => (place(stubs.resume), stubs.here.iter().map(|&(n, b)| (n, place(b))).collect()),
        None => (0, vec![]),
    };
    let (code, relocs, align) = (asm.code, asm.relocs, placement.align());
    let code = CompiledFunction { name: f.name.clone(), linkage: f.linkage, code, relocs, align, thumb: false };
    Ok(Made { code, unwind, eh, record, help, parent: taken + 16, resume, here })
}

/// How far the stack pointer at the end of the prologue is below where the
/// offsets of a frame count from.
fn above(frame: &Frame) -> i32 {
    if frame.pointer { frame.size as i32 } else { frame.bias }
}

/// How a function with funclets, or a catch, goes on after a catch: by its
/// landing blocks, whose values are all in its frame. When it has several,
/// it writes before each call that may throw which one is its own.
struct GoingOn {
    /// The slots of the record, of `UnwindHelp` and of the number of the
    /// landing block.
    record: Option<u32>,
    help: Option<u32>,
    site: Option<u32>,
    /// The landing blocks where it may go on.
    landings: Vec<usize>,
}

/// The blocks where it does.
struct Stubs {
    resume: usize,
    here: Vec<(u32, usize)>,
}

impl GoingOn {
    /// Prepares the code of `f`, before its registers are allocated.
    fn of(f: &Function, prepared: &Prepared, lowered: &mut lower::Lowered) -> Result<GoingOn> {
        let func = &prepared.func;
        let mut slot = |size, align| {
            lowered.slots.push((size, align));
            lowered.slots.len() as u32 - 1
        };
        let help = f.funclets.is_some().then(|| slot(8, 8));
        // A landing block that only stops the program is one where no catch
        // brings the function.
        let landings: Vec<usize> = (prepared.order.iter().enumerate())
            .filter(|&(_, &b)| {
                let only = func.block(b).insts.len() == 1 && func.block(b).term.stops();
                func.landing_state(b).is_some() && !only
            })
            .map(|(bi, _)| bi)
            .collect();
        let site = (landings.len() > 1).then(|| slot(8, 8));
        let record = match func.funclet_record() {
            Some(v) => Some(
                lowered
                    .slot_values
                    .iter()
                    .position(|&x| x == v)
                    .ok_or_else(|| Error(format!("@{}: the record of its funclets is not a slot", f.name)))?
                    as u32,
            ),
            None if f.funclets.is_some() => {
                return Err(Error(format!("@{}: a function with funclets without a record", f.name)));
            }
            None => None,
        };
        let catch = f.funclet.as_ref().is_some_and(|c| c.within.is_some());
        for b in &mut lowered.code.blocks {
            let landing = b.insts.iter().find_map(|i| match i {
                Inst::UnwindTo { block } => Some(*block as u32),
                _ => None,
            });
            let call = b.insts.iter().rposition(|i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. }));
            let new = match (site, landing, call, b.insts.last_mut()) {
                (Some(slot), Some(site), Some(at), _) => Some((at, Inst::Site { slot, site })),
                (_, _, _, Some(Inst::Ret { rets, .. })) if catch => {
                    rets.push(regalloc::Reg::phys(RAX));
                    Some((b.insts.len() - 1, Inst::ResumeAt))
                }
                _ => None,
            };
            if let Some((at, inst)) = new {
                b.insts.insert(at, inst);
                b.marks.iter_mut().filter(|m| m.0 > at as u32).for_each(|m| m.0 += 1);
            }
        }
        Ok(GoingOn { record, help, site, landings })
    }

    /// Adds the blocks where it goes on, whose registers are fixed.
    fn add_blocks(
        &self,
        f: &Function,
        blocks: &mut Vec<regalloc::VBlock<Inst>>,
        placement: &mut crate::Placement,
    ) -> Stubs {
        let mut add = |insts: Vec<Inst>| {
            blocks.push(regalloc::VBlock { insts, succs: vec![], marks: vec![] });
            placement.order.push(blocks.len() - 1);
            placement.heads.push(false);
            placement.skipped.push(false);
            blocks.len() - 1
        };
        let resume = match (&self.landings[..], self.site) {
            ([only], _) => *only,
            ([.., last], Some(slot)) => {
                let r10 = regalloc::Reg::phys(R10);
                let at = FrameRef::Slot(slot);
                let mut insts = vec![Inst::Resumed, Inst::LoadFrame { float: false, dst: r10, at }];
                for &b in &self.landings[..self.landings.len() - 1] {
                    insts.push(Inst::CmpImm { s: Size::D, a: r10, imm: b as i32 });
                    insts.push(Inst::Jcc { cc: Cc::E, target: b });
                }
                insts.push(Inst::Jmp { target: *last });
                add(insts)
            }
            // No catch comes back here.
            _ => add(vec![Inst::Ud2]),
        };
        let handlers = f.funclets.iter().flat_map(|all| &all.tries).flat_map(|t| &t.handlers);
        let here = handlers.filter_map(|h| match h.to {
            To::Here(way) => {
                let slot = self.record.expect("checked");
                Some((way, add(vec![Inst::Resumed, Inst::Caught { slot, way }, Inst::Jmp { target: resume }])))
            }
            To::Funclet(_) => None,
        });
        Stubs { here: here.collect(), resume }
    }

    /// The end of the prologue: a function writes -2 in `UnwindHelp`, a
    /// funclet takes the record of its parent.
    fn start(&self, asm: &mut Asm, frame: &Frame, parent: Option<u32>) {
        if let Some(record) = parent {
            asm.code.extend_from_slice(&[0x48, 0x8d, 0x8a]); // lea rcx, [rdx + record]
            asm.code.extend_from_slice(&record.to_le_bytes());
        }
        if let Some(slot) = self.help {
            let (base, off) = frame.at(frame.offset(FrameRef::Slot(slot)));
            asm.emit(&Inst::StoreImm { s: Size::Q, imm: -2, base, index: None, off }, frame, None);
        }
    }
}

/// Compiles a function with its funclets, one after the other in one piece
/// of code, and their unwinding information with the tables the handler of
/// Microsoft reads ([`ryvex_ir::funclets`]).
pub fn compile_unit(
    f: &Function,
    funclet: &dyn Fn(&str) -> Option<Function>,
    defined: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Data)> {
    let all = f.funclets.as_deref().ok_or_else(|| Error(format!("@{}: a function without funclets", f.name)))?;
    let parent = compile_part(f, defined, None)?;
    let states = |m: &Made| -> Vec<(u32, u32, Option<u32>)> {
        let state = |c: &ryvex_codegen::unwind::CallSite| match c.pad.map(|p| &m.eh.pads[p].clauses[..]) {
            Some([ryvex_ir::Clause::State(s)]) => Some(*s),
            _ => None,
        };
        m.eh.calls.iter().map(|c| (c.start, c.end, state(c))).collect()
    };
    // Without a call in a state, nothing runs the funclets.
    if states(&parent).iter().all(|c| c.2.is_none()) {
        let data = parent.unwind.data(&f.name);
        return Ok((parent.code, data));
    }
    let mut code = parent.code.clone();
    // Each part, where it is, and for a funclet its name.
    let mut parts: Vec<(Option<&str>, u32, Made)> = vec![];
    let mut starts = std::collections::HashMap::new();
    let record = parent.record;
    parts.push((None, 0, parent));
    for name in all.names() {
        let g = funclet(name).ok_or_else(|| Error(format!("@{}: no funclet @{name}", f.name)))?;
        let made = compile_part(&g, defined, Some(record))?;
        code.align = code.align.max(made.code.align);
        code.code.resize(code.code.len().next_multiple_of(made.code.align as usize), 0xcc);
        let at = code.code.len() as u32;
        code.code.extend_from_slice(&made.code.code);
        code.relocs.extend(made.code.relocs.iter().map(|r| CodeReloc { offset: at + r.offset, ..r.clone() }));
        starts.insert(name, (at, g.funclet.as_ref().and_then(|c| c.within.clone()), parts.len()));
        parts.push((Some(name), at, made));
    }
    // Where the parent of each catch goes on.
    let resume = |name: &str| -> Result<u32> {
        let within = starts.get(name).and_then(|s| s.1.as_deref());
        let k = match within {
            Some(w) if w == f.name => 0,
            Some(w) => starts.get(w).map(|s| s.2).unwrap_or(usize::MAX),
            None => usize::MAX,
        };
        let part = parts.get(k).ok_or_else(|| Error(format!("@{name}: a catch in no part of @{}", f.name)))?;
        Ok(part.1 + part.2.resume)
    };
    let mut relocs = std::mem::take(&mut code.relocs);
    for r in relocs.extract_if(.., |r| r.symbol == RESUME) {
        let part = parts.iter().rev().find(|p| p.1 <= r.offset).and_then(|p| p.0);
        let to = resume(part.ok_or_else(|| Error(format!("@{}: goes on after no catch", f.name)))?)?;
        let rel = to.wrapping_sub(r.offset + 4);
        code.code[r.offset as usize..r.offset as usize + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code.relocs = relocs;

    // The tables: the information of each part, then what they share.
    let mut tables = Tables { function: &f.name, own: String::new(), bytes: vec![], relocs: vec![] };
    tables.own = coff::parts_name(&f.name, parts.len());
    let seh = f.personality.as_deref() == Some(SEH);
    let personality = f.personality.as_deref().expect("checked");
    let mut spans = vec![];
    // Where the parts name the tables of C++.
    let mut named = vec![];
    // SEH: the filters are given the record as the frame of the function,
    // by a few instructions before each.
    let mut filters = std::collections::HashMap::new();
    if seh {
        for filter in all.tries.iter().flat_map(|t| &t.handlers).filter_map(|h| h.ty.as_deref()) {
            filters.entry(filter).or_insert_with(|| {
                let at = code.code.len() as u32;
                code.code.extend_from_slice(&[0x48, 0x8d, 0x92]); // lea rdx, [rdx + record]
                code.code.extend_from_slice(&record.to_le_bytes());
                code.code.push(0xe9); // jmp filter
                let offset = code.code.len() as u32;
                let kind = RelocKind::Call32;
                code.relocs.push(CodeReloc { offset, kind, symbol: filter.into(), addend: -4 });
                code.code.extend_from_slice(&[0; 4]);
                at
            });
        }
    }
    for (name, at, made) in &parts {
        let handled = name.is_none_or(|n| starts[n].1.is_some());
        let info = tables.bytes.len() as u32;
        spans.push([*at, *at + made.code.code.len() as u32, info]);
        let mut unwind = made.unwind.clone();
        if !handled {
            tables.bytes.extend(unwind.bytes());
            continue;
        }
        unwind.handle(personality, (vec![], vec![]));
        tables.bytes.extend(unwind.bytes());
        let handler = tables.bytes.len() - 4;
        tables.relocs.push(Reloc {
            offset: handler as u32,
            symbol: personality.into(),
            addend: 0,
            form: RelocForm::ImageRel32,
        });
        if !seh {
            named.push(tables.bytes.len());
            tables.word(0);
            continue;
        }
        // The scopes of `__C_specific_handler`: for each call in a state,
        // the `__except` and the `__finally` around it, the inner ones
        // first.
        let count = tables.bytes.len();
        tables.word(0);
        let mut n = 0u32;
        let mut calls = states(made).into_iter().peekable();
        while let Some((start, mut end, state)) = calls.next() {
            while let Some(next) = calls.next_if(|c| c.2 == state) {
                end = next.1;
            }
            let mut around = state;
            while let Some(s) = around {
                let s = s as usize;
                let handler = all.tries.iter().find(|t| t.low as usize == s).map(|t| &t.handlers[0]);
                let cleanup = all.states[s].cleanup.as_deref();
                around = all.states[s].to;
                let (what, target) = match (handler, cleanup) {
                    (Some(h), _) => {
                        let To::Here(way) = h.to else { unreachable!("verified") };
                        let to = made.here.iter().find(|x| x.0 == way).expect("a block of its own").1;
                        (h.ty.as_deref().map(|t| filters[t]), Some(to))
                    }
                    (None, Some(c)) => (Some(starts[c].0), None),
                    (None, None) => continue,
                };
                n += 1;
                // Past the address each call comes back to, which is the
                // one the handler looks for, and not that of a call before.
                tables.code(start + 1);
                tables.code(end + 1);
                match what {
                    Some(at) => tables.code(at),
                    // `EXCEPTION_EXECUTE_HANDLER`: any exception.
                    None => tables.word(1),
                }
                match target {
                    Some(at) => tables.code(at),
                    None => tables.word(0),
                }
            }
        }
        tables.bytes[count..count + 4].copy_from_slice(&n.to_le_bytes());
    }
    if !seh {
        // `FuncInfo`, then the tables it names.
        let info = tables.bytes.len() as u32;
        for at in named {
            tables.at(at, info);
        }
        let mut map: Vec<(u32, Option<u32>)> = vec![(0, None)];
        for (name, at, made) in &parts {
            let base = match name {
                None => None,
                Some(n) => match all.try_of(n) {
                    Some((_, state)) => Some(state),
                    // A cleanup has no handler, which nothing asks for a
                    // state.
                    None => continue,
                },
            };
            if name.is_some() {
                map.push((*at, base));
            }
            // The handler looks for the address a call comes back to, that
            // of the instruction after it: a state starts after the first
            // byte of its first call, and the calls in no state of their
            // own start after the address the one before comes back to, as
            // clang writes them.
            let (mut now, mut before) = (base, *at);
            for (start, end, state) in states(made) {
                let state = state.or(base);
                if state != now {
                    map.push((if state == base { before } else { at + start } + 1, state));
                }
                (now, before) = (state, at + end);
            }
            if now != base {
                map.push((before + 1, base));
            }
        }
        let number = |s: Option<u32>| s.unwrap_or(u32::MAX);
        tables.word(0x1993_0522);
        tables.word(all.states.len() as u32);
        let unwind_at = tables.pending();
        tables.word(all.tries.len() as u32);
        let try_at = tables.pending();
        tables.word(map.len() as u32);
        let map_at = tables.pending();
        tables.word(parts[0].2.help);
        tables.word(0);
        // The library of C++ knows this version (`EHFlags`): only the
        // exceptions of C++ are caught (/EHs).
        tables.word(1);
        tables.here(unwind_at);
        for s in &all.states {
            tables.word(number(s.to));
            match &s.cleanup {
                Some(c) => tables.code(starts[c.as_str()].0),
                None => tables.word(0),
            }
        }
        if !all.tries.is_empty() {
            tables.here(try_at);
        }
        let mut lists = vec![];
        for t in &all.tries {
            [t.low, t.high, t.catch_high, t.handlers.len() as u32].into_iter().for_each(|x| tables.word(x));
            lists.push(tables.pending());
        }
        for (t, list) in all.tries.iter().zip(lists) {
            tables.here(list);
            for h in &t.handlers {
                let To::Funclet(name) = &h.to else { unreachable!("verified") };
                let (at, _, part) = &starts[name.as_str()];
                tables.word(h.flags);
                match &h.ty {
                    Some(t) => tables.symbol(t),
                    None => tables.word(0),
                }
                tables.word(h.object.map_or(0, |o| record + o));
                tables.code(*at);
                tables.word(parts[*part].2.parent);
            }
        }
        tables.here(map_at);
        for (at, state) in map {
            tables.code(at);
            tables.word(number(state));
        }
    }
    let data = coff::unwind_in_parts(&f.name, tables.bytes, tables.relocs, &spans);
    Ok((code, data))
}

/// The tables of a function with funclets, being written.
struct Tables<'a> {
    function: &'a str,
    /// The name of the data object they are.
    own: String,
    bytes: Vec<u8>,
    relocs: Vec<Reloc>,
}

impl Tables<'_> {
    fn word(&mut self, x: u32) {
        self.bytes.extend_from_slice(&x.to_le_bytes());
    }

    /// The address of a symbol, relative to the image.
    fn symbol(&mut self, symbol: &str) {
        self.relative(symbol.to_string(), 0);
    }

    /// The address of a place of the code of the function.
    fn code(&mut self, at: u32) {
        self.relative(self.function.to_string(), at);
    }

    fn relative(&mut self, symbol: String, addend: u32) {
        let offset = self.bytes.len() as u32;
        self.relocs.push(Reloc { offset, symbol, addend: addend as i64, form: RelocForm::ImageRel32 });
        self.word(0);
    }

    /// Room for the address of a table that comes later ([`Tables::here`]),
    /// 0 without one.
    fn pending(&mut self) -> usize {
        self.word(0);
        self.bytes.len() - 4
    }

    fn here(&mut self, pending: usize) {
        self.at(pending, self.bytes.len() as u32);
    }

    /// The word at `at` is the address of the place `to` of the tables.
    fn at(&mut self, at: usize, to: u32) {
        let symbol = self.own.clone();
        self.relocs.push(Reloc { offset: at as u32, symbol, addend: to as i64, form: RelocForm::ImageRel32 });
    }
}

/// Compiles a module for Windows: its requests to the system become calls to
/// `kernel32.dll` (see [`windows`]), and every function follows the Windows
/// calling convention.
pub fn compile(module: &Module) -> Result<Object> {
    let mut module = module.clone();
    windows::lower_sys(&mut module);
    let module = ryvex_codegen::weak::addresses_in_memory(&module);
    // Those of other modules without variable arguments are called as the
    // functions of this one.
    let mut defined = crate::defined_symbols(&module);
    defined.extend(module.fixed.iter().map(String::as_str));
    let mut functions = vec![];
    let mut data = module.data.clone();
    // The code of each function and its unwinding information are kept
    // between builds.
    let reuse = ryvex_codegen::reuse::Reuse::new(&module, "x86_64-windows");
    // The funclets are compiled with their parents.
    let funclets: std::collections::HashMap<&str, &Function> =
        module.functions.iter().filter(|f| f.funclet.is_some()).map(|f| (f.name.as_str(), f)).collect();
    for f in module.functions.iter().filter(|f| f.funclet.is_none()) {
        let (compiled, info) = reuse.with_data(f, || {
            if f.funclets.is_some() {
                let funclet = |name: &str| funclets.get(name).map(|&g| g.clone());
                return compile_unit(f, &funclet, &|name| defined.contains(name));
            }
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

    /// A function that takes memory of the stack while it runs: `push rbx;
    /// push rbp; sub rsp, n; lea rbp, [rsp + m]`, told as the frame register,
    /// with or without `-fno-omit-frame-pointer`; at the end, rsp comes from
    /// rbp.
    #[test]
    fn a_frame_kept_by_rbp() {
        let text = "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = alloca v0, 16\n  \
                    v2:i64 = call @g(v1)\n  v3:i64 = add v2, v0\n  ret v3\n}\n";
        for pointer in [false, true] {
            let (f, u) = ryvex_codegen::frame_pointer::with(pointer, || compiled(text));
            let bytes = u.bytes();
            // `sub rsp, 40`: the 32 bytes of the callee, rsp a multiple of
            // 16; rbp 32 bytes above.
            assert_eq!(f.code[..6], [0x53, 0x55, 0x48, 0x83, 0xec, 40], "{:02x?}", f.code);
            assert_eq!(f.code[6..11], [0x48, 0x8d, 0x6c, 0x24, 32], "{:02x?}", f.code);
            assert_eq!(bytes[..4], [1, 11, 4, 5 | 2 << 4], "{bytes:02x?}");
            assert_eq!(words(&u), [0x030b, 0x4206, 0x5002, 0x3001]);
            // `lea rsp, [rbp + 8]; pop rbp; pop rbx; ret`.
            assert_eq!(f.code[f.code.len() - 7..], [0x48, 0x8d, 0x65, 8, 0x5d, 0x5b, 0xc3], "{:02x?}", f.code);
            // The pages are touched one at a time: no `sub rsp` by a register
            // without a loop before it.
            assert!(f.code.windows(3).any(|w| w == [0x48, 0x81, 0xec] || w[1..] == [0x81, 0xec]), "{:02x?}", f.code);
        }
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
