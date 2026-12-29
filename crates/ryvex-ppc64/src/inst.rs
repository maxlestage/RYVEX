//! PowerPC64 machine instructions (the instructions of POWER8), and their
//! encoding.
//!
//! Registers are numbered 0 to 31 for `r0` to `r31` and 32 to 63 for `f0` to
//! `f31`. `r0` and `f0` are never given by the allocator: pseudo-instructions
//! use them as temporaries (`r0` reads as zero where an instruction takes a
//! base address, and in `addi` and `addis`: it is never used there). `r12`,
//! one of the two registers for values in memory, also takes the address of
//! a function called through a pointer, as the ELFv2 convention wants, and
//! the address of a far jump. `r2`, the TOC pointer of other compilers' code,
//! is never read: a function that calls another saves it and gives it back
//! as it came (in ELFv1, a call through a pointer loads the callee's, and
//! the saved one is reloaded after it). `r13`, the thread pointer, is left
//! alone.
//!
//! The condition fields `cr0` and `cr1` live inside one instruction, but for
//! `cr0` between [`Inst::Test`] and the [`Inst::ISel`] right after it: the
//! reloads and spills the allocator may put between them do not write it.
//! The link register is saved at the entry of every function, and free
//! inside: the address of a symbol and far jumps are computed from it.
//!
//! The byte order of the target changes the order of the bytes of an
//! instruction word ([`Asm::new`] takes the order) and where an `f32` lies
//! in the doubleword of a parameter on the stack: in its four bytes of low
//! weight, the first ones little-endian and the last ones big-endian.

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi, Unwind};
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::ByteOrder;
use std::collections::BTreeMap;

/// The integer temporary of pseudo-instructions, outside allocation.
pub const R0: u8 = 0;
pub const SP: u8 = 1;
pub const TOC: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R5: u8 = 5;
pub const R10: u8 = 10;
pub const R11: u8 = 11;
pub const R12: u8 = 12;
pub const R14: u8 = 14;
pub const R30: u8 = 30;
/// The frame pointer.
pub const FP: u8 = 31;
pub const F0: u8 = 32;
/// The link register, by its DWARF number.
pub const LR: u8 = 65;
pub const F1: u8 = 33;
pub const F13: u8 = 45;
pub const F14: u8 = 46;
pub const F30: u8 = 62;
pub const F31: u8 = 63;
/// The float temporary of pseudo-instructions, outside allocation.
pub const FAT: u8 = F0;

pub const INT_ARGS: [u8; 8] = [R3, R3 + 1, R3 + 2, R3 + 3, R3 + 4, R3 + 5, R3 + 6, R3 + 7];
pub const FLOAT_ARGS: [u8; 13] =
    [F1, F1 + 1, F1 + 2, F1 + 3, F1 + 4, F1 + 5, F1 + 6, F1 + 7, F1 + 8, F1 + 9, F1 + 10, F1 + 11, F1 + 12];

/// r14 to r30 and f14 to f31 (r31 is the frame pointer, saved apart).
pub const CALLEE_SAVED: [u8; 35] = {
    let mut r = [0u8; 35];
    let mut i = 0;
    while i < 17 {
        r[i] = R14 + i as u8;
        i += 1;
    }
    while i < 35 {
        r[i] = F14 + (i - 17) as u8;
        i += 1;
    }
    r
};

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: r0, r3 to r12, f0 to f13. A system call
/// is taken to overwrite them too.
pub const CALLER_SAVED: u128 = span(R0, R0) | span(R3, R12) | span(F0, F13);

/// Registers a landing block finds overwritten: f14 to f31. On
/// little-endian PowerPC64, the unwinder of LLVM (libunwind, that of the
/// Rust targets on musl) gives back the general registers the frames it
/// crosses saved, but not the float ones: they keep the values they had
/// where the exception was thrown (it writes them in the half of its record
/// of a vector register that it does not load). So no value lives in them
/// across a call that unwinds to a landing block, and a function with one
/// saves them all, for its caller.
pub const LANDING_CLOBBERED: u128 = span(F14, F31);

/// The numbers of the system calls of Linux.
pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_NANOSLEEP: u32 = 162;
pub const SYS_EXIT_GROUP: u32 = 234;
pub const SYS_CLOCK_GETTIME: u32 = 246;
pub const SYS_GETRANDOM: u32 = 359;

/// Bytes at the bottom of a frame in ELFv2: the back chain, and where a
/// callee saves the condition register, its return address and the TOC
/// pointer ([`Abi::header`]).
pub const FRAME_HEADER: u32 = 32;

/// The two conventions of PowerPC64 on Linux. ELFv2 is that of every
/// little-endian system and of the big-endian ones built on musl; ELFv1,
/// that of glibc on big-endian PowerPC64 (Debian's `ppc64`), differs in
/// what this backend writes by:
///
/// - the header of a frame, of 48 bytes rather than 32: the TOC pointer is
///   saved at 40 rather than 24, the parameters start at 48;
/// - a call: `bl` with `R_PPC64_REL24` followed by a `nop`, which the linker
///   replaces with `ld r2, 40(r1)` when it goes through a stub that changes
///   the TOC pointer;
/// - a call through a pointer, which is the address of a function
///   descriptor: its first doubleword is the address of the code, the
///   second the TOC pointer of the callee, the third its environment (in
///   `r11`); `r2` is given back from the header of the frame after it;
/// - the symbol of a function, which names its descriptor in `.opd` (see
///   [`crate::Ppc64Elfv1`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Abi {
    #[default]
    Elfv2,
    Elfv1,
}

impl Abi {
    /// The bytes of the header of a frame, below the parameters.
    pub fn header(self) -> u32 {
        match self {
            Abi::Elfv2 => FRAME_HEADER,
            Abi::Elfv1 => 48,
        }
    }

    /// The doubleword of the header of a frame that is for the TOC pointer,
    /// from the stack pointer: the stubs of the linker write it there, and
    /// the code of ELFv1 around a call by address.
    pub fn toc_save(self) -> i32 {
        match self {
            Abi::Elfv2 => 24,
            Abi::Elfv1 => 40,
        }
    }

    /// The offset of a doubleword of parameters from the stack pointer of
    /// the caller.
    pub fn arg_offset(self, doubleword: u32) -> i32 {
        (self.header() + 8 * doubleword) as i32
    }
}

/// Register-register integer operations, on 64 bits but `Srw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    /// Shifts by the low 7 bits of `b`: 64 and more give 0, or the sign.
    Sld,
    Srd,
    Srad,
    /// The low 32 bits of `a` shifted right, the upper 32 cleared.
    Srw,
    /// The high 64 bits of the product of 64, signed and unsigned.
    Mulhd,
    Mulhdu,
    /// The high 32 bits of the product of the low 32, signed and unsigned,
    /// in the low 32 bits (the upper 32 undefined).
    Mulhw,
    Mulhwu,
}

/// Integer operations with an immediate: 16 signed bits for `Addi`, 16
/// unsigned bits for the logical ones, an amount for shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmOp {
    Addi,
    /// `andi.`, which also writes `cr0`.
    Andi,
    Ori,
    Xori,
    Sldi,
    Srdi,
    /// The low 32 bits shifted right, the upper 32 cleared.
    Srwi,
    Sradi,
    /// The low 32 bits shifted right arithmetically, sign-extended.
    Srawi,
}

impl ImmOp {
    fn range(self) -> std::ops::Range<i32> {
        match self {
            ImmOp::Addi => -0x8000..0x8000,
            ImmOp::Andi | ImmOp::Ori | ImmOp::Xori => 0..0x1_0000,
            ImmOp::Sldi | ImmOp::Srdi | ImmOp::Sradi => 0..64,
            ImmOp::Srwi | ImmOp::Srawi => 0..32,
        }
    }
}

/// A load or a store: with a 16-bit offset (a multiple of 4 for some), and
/// with the offset in a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemOp {
    d: u32,
    /// The offset of the first form is a multiple of 4.
    ds: bool,
    x: u32,
}

pub const LBZ: MemOp = MemOp { d: 0x8800_0000, ds: false, x: 0x7c00_00ae };
pub const LHZ: MemOp = MemOp { d: 0xa000_0000, ds: false, x: 0x7c00_022e };
/// 32 bits, sign-extended.
pub const LWA: MemOp = MemOp { d: 0xe800_0002, ds: true, x: 0x7c00_02aa };
pub const LD: MemOp = MemOp { d: 0xe800_0000, ds: true, x: 0x7c00_002a };
pub const STB: MemOp = MemOp { d: 0x9800_0000, ds: false, x: 0x7c00_01ae };
pub const STH: MemOp = MemOp { d: 0xb000_0000, ds: false, x: 0x7c00_032e };
pub const STW: MemOp = MemOp { d: 0x9000_0000, ds: false, x: 0x7c00_012e };
pub const STD: MemOp = MemOp { d: 0xf800_0000, ds: true, x: 0x7c00_012a };
/// An `f32` in memory, in the double format in the register.
pub const LFS: MemOp = MemOp { d: 0xc000_0000, ds: false, x: 0x7c00_042e };
pub const LFD: MemOp = MemOp { d: 0xc800_0000, ds: false, x: 0x7c00_04ae };
pub const STFS: MemOp = MemOp { d: 0xd000_0000, ds: false, x: 0x7c00_052e };
pub const STFD: MemOp = MemOp { d: 0xd800_0000, ds: false, x: 0x7c00_05ae };

/// Integer comparisons, signed and unsigned, on 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq,
    Ne,
    Lt,
    Ge,
    Gt,
    Le,
    Ltu,
    Geu,
    Gtu,
    Leu,
}

impl Cond {
    pub fn invert(self) -> Cond {
        match self {
            Cond::Eq => Cond::Ne,
            Cond::Ne => Cond::Eq,
            Cond::Lt => Cond::Ge,
            Cond::Ge => Cond::Lt,
            Cond::Gt => Cond::Le,
            Cond::Le => Cond::Gt,
            Cond::Ltu => Cond::Geu,
            Cond::Geu => Cond::Ltu,
            Cond::Gtu => Cond::Leu,
            Cond::Leu => Cond::Gtu,
        }
    }

    pub fn is_unsigned(self) -> bool {
        matches!(self, Cond::Ltu | Cond::Geu | Cond::Gtu | Cond::Leu)
    }

    /// The bit of the condition field a comparison leaves, and whether the
    /// condition holds when it is set.
    fn bit(self) -> (u32, bool) {
        match self {
            Cond::Lt | Cond::Ltu => (LT, true),
            Cond::Ge | Cond::Geu => (LT, false),
            Cond::Gt | Cond::Gtu => (GT, true),
            Cond::Le | Cond::Leu => (GT, false),
            Cond::Eq => (EQ, true),
            Cond::Ne => (EQ, false),
        }
    }

    /// The immediates the comparison takes in place of a register: 16 signed
    /// bits, 16 unsigned bits for the unsigned ones, either for equality.
    pub fn immediates(self) -> std::ops::Range<i64> {
        match self {
            Cond::Eq | Cond::Ne => -0x8000..0x1_0000,
            c if c.is_unsigned() => 0..0x1_0000,
            _ => -0x8000..0x8000,
        }
    }
}

/// The bits of a condition field.
const LT: u32 = 0;
const GT: u32 = 1;
const EQ: u32 = 2;
/// Set by a float comparison with a NaN.
const UN: u32 = 3;

/// The second operand of a comparison: a register, or an immediate among
/// [`Cond::immediates`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rhs {
    Reg(Reg),
    Imm(i32),
}

/// Float operations on two registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// Float comparisons: all false when an operand is NaN, but `Ne`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatCond {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// How a value of the frame is read or written: 64-bit integer, `f32`, `f64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    X,
    S,
    D,
}

/// Where a value of the frame is: a slot of the IR, or a spill slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    Slot(u32),
    Spill(u32),
    /// The n-th doubleword of the parameters of this function, in the frame
    /// of its caller (the first 8 are those of the registers).
    InArg(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    Alu {
        op: AluOp,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// The immediate is in the range of the operation (see [`ImmOp`]).
    AluImm {
        op: ImmOp,
        dst: Reg,
        src: Reg,
        imm: i32,
    },
    Neg {
        dst: Reg,
        src: Reg,
    },
    Not {
        dst: Reg,
        src: Reg,
    },
    Mov {
        dst: Reg,
        src: Reg,
    },
    /// The low `bits` (1 to 63) of `src`, the others cleared.
    Zext {
        dst: Reg,
        src: Reg,
        bits: u32,
    },
    /// The `bits` of `src` from its bit `low` on, the others cleared.
    Field {
        dst: Reg,
        src: Reg,
        low: u32,
        bits: u32,
    },
    /// `src` with its `bits` low bits cleared.
    Clear {
        dst: Reg,
        src: Reg,
        bits: u32,
    },
    /// The low `bits` (8, 16 or 32) of `src`, sign-extended to 64 bits.
    Sext {
        dst: Reg,
        src: Reg,
        bits: u32,
    },
    /// Any 64-bit constant, in up to 5 instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`; any offset (through `r0` when it does not
    /// fit the instruction).
    Load {
        op: MemOp,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    Store {
        op: MemOp,
        src: Reg,
        base: Reg,
        off: i32,
    },
    /// The address of a slot of the IR, filled with zeros first: a slot
    /// starts so each time its instruction runs, as in the interpreter.
    Slot {
        dst: Reg,
        slot: u32,
        size: u32,
    },
    /// The address of the doubleword `at` of the parameters the function
    /// received, in the frame of its caller.
    ArgAddr {
        dst: Reg,
        at: u32,
    },
    /// A value in the frame: spills, reloads, parameters on the stack.
    LoadFrame {
        w: Width,
        dst: Reg,
        at: FrameRef,
    },
    StoreFrame {
        w: Width,
        src: Reg,
        at: FrameRef,
    },
    /// An outgoing argument, in the doubleword `at` of the parameters.
    StoreArg {
        w: Width,
        src: Reg,
        at: u32,
    },
    /// Memory from the stack: `size` bytes (rounded up to 16; the register
    /// is written), above the header and the outgoing parameters, its
    /// address in `dst` aligned to `align` (16 at least). The back chain
    /// moves with the stack pointer; the frame is addressed from r31.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `dst = r1`.
    ReadSp {
        dst: Reg,
    },
    /// `r1 = src`, the back chain copied to the new place.
    WriteSp {
        src: Reg,
    },
    /// The address of a symbol, relative to this place.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// The address of a symbol, read from its entry in the global offset
    /// table (position-independent code): the TOC pointer of the module
    /// into r2, relative to this place, then the entry, relative to it, in
    /// the form linkers expect (and rewrite to fewer instructions).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// `bl`.
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `bctrl`, the target in `r12` too.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// The system call `nr`: arguments from r3, the result in r3, negative
    /// for an error.
    Syscall {
        nr: u32,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    Jump {
        target: usize,
    },
    /// The address after this instruction, from which the entries of the
    /// tables of jumps read with it are counted: the table `number`, or all
    /// those of the function ([`SHARED_BASE`]).
    TableBase {
        dst: Reg,
        number: usize,
    },
    /// To the block of `targets` of the number `index`, through the table of
    /// jumps `table` (see [`ryvex_codegen::switches::Tables`]), whose
    /// entries are the distances from the [`Inst::TableBase`] `from`, in
    /// `base`. The index is below the length of the table; the two are only
    /// read, as nothing could be written after the jump.
    TableJump {
        index: Reg,
        base: Reg,
        from: usize,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// To `target` if `a cond b`, else on.
    Branch {
        cond: Cond,
        a: Reg,
        b: Rhs,
        target: usize,
    },
    /// The epilogue, then `blr`.
    Ret {
        rets: Vec<Reg>,
    },
    /// `trap`.
    Trap,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in r3 and the selector in r4, and f14 to f31 lost
    /// ([`LANDING_CLOBBERED`]).
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// Division or remainder with the checks of the IR: a zero divisor
    /// traps, and so does `min / -1` when `min` is given. `word` is for the
    /// unsigned operations on `i32`, sign-extended in their registers.
    Div {
        rem: bool,
        signed: bool,
        word: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        min: Option<i64>,
        /// Whether the code stops where the divisor is 0
        /// ([`ryvex_codegen::cpu::checks_divisions`]).
        check: bool,
    },
    /// 1 or 0: whether `a cond b`.
    SetCond {
        cond: Cond,
        dst: Reg,
        a: Reg,
        b: Rhs,
    },
    /// Compares `src` with zero, for the [`Inst::ISel`] that follows.
    Test {
        src: Reg,
    },
    /// `dst = a` if the value of the [`Inst::Test`] before was not zero, else `b`.
    ISel {
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// A fused multiplication-addition, rounded once: `fmadd` (`dst = a *
    /// b + c`) or, with `sub`, `fmsub` (`a * b - c`); `fmadds` and `fmsubs`
    /// for a single.
    FMadd {
        sub: bool,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
    },
    /// `cntlzw` or `cntlzd`.
    Cntlz {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    FNeg {
        dst: Reg,
        src: Reg,
    },
    /// `fsqrt`, or `fsqrts`, which rounds the root to a single.
    FSqrt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// A rounding to an integer, of a double or of a single in the double
    /// format: `frim` toward minus infinity, `frip` toward plus infinity,
    /// `friz` toward zero, `frin` to the nearest, away from zero between
    /// two (see [`frint`]).
    FRint {
        word: u32,
        dst: Reg,
        src: Reg,
    },
    /// A copy of a float register: an `f32` is there in the double format,
    /// so that this is also its conversion to `f64`.
    FMov {
        dst: Reg,
        src: Reg,
    },
    /// Rounds an `f64` to an `f32`.
    FRound {
        dst: Reg,
        src: Reg,
    },
    /// 1 or 0 in an integer register.
    FCmp {
        cond: FloatCond,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// A 64-bit integer, signed or not, to a float, rounded to nearest.
    CvtIF {
        double: bool,
        unsigned: bool,
        dst: Reg,
        src: Reg,
    },
    /// The bits of an `f64`, or of an `f32` in the low half of `src`, from
    /// an integer register.
    MovIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// The bits of an `f64`, or of an `f32` (sign-extended), to an integer
    /// register.
    MovFI {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// Float to integer as Rust's `as`: towards zero, saturating, NaN gives 0.
    /// The result follows the conventions of `bits` (see `lower`).
    FToI {
        signed: bool,
        bits: u32,
        dst: Reg,
        src: Reg,
    },
    /// `dst = cond != 0 ? a : b`, for floats (by branches).
    FSelect {
        dst: Reg,
        cond: Reg,
        a: Reg,
        b: Reg,
    },
}

impl Inst {
    /// Whether it needs the frame of its function: a place there, the stack
    /// pointer, or the return address kept while a call writes the link register.
    pub fn framed(&self) -> bool {
        matches!(
            self,
            Inst::Slot { .. }
                | Inst::ArgAddr { .. }
                | Inst::LoadFrame { .. }
                | Inst::StoreFrame { .. }
                | Inst::StoreArg { .. }
                | Inst::StackAlloc { .. }
                | Inst::ReadSp { .. }
                | Inst::WriteSp { .. }
                | Inst::LeaSym { .. }
                | Inst::LoadGot { .. }
                | Inst::TableBase { .. }
                | Inst::CallSym { .. }
                | Inst::CallReg { .. }
                | Inst::Syscall { .. }
                | Inst::Landing
                | Inst::UnwindTo { .. }
        )
    }
}

impl MachInst for Inst {
    fn leaves(&self) -> bool {
        matches!(self, Inst::Jump { .. } | Inst::TableJump { .. } | Inst::Branch { .. } | Inst::Ret { .. } | Inst::Trap)
    }

    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Alu { dst, a, b, .. }
            | Inst::FAlu { dst, a, b, .. }
            | Inst::FCmp { dst, a, b, .. }
            | Inst::ISel { dst, a, b }
            | Inst::Div { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::FMadd { dst, a, b, c, .. } => {
                f(a, Use);
                f(b, Use);
                f(c, Use);
                f(dst, Def)
            }
            Inst::AluImm { dst, src, .. }
            | Inst::Neg { dst, src }
            | Inst::Not { dst, src }
            | Inst::Cntlz { dst, src, .. }
            | Inst::Mov { dst, src }
            | Inst::Zext { dst, src, .. }
            | Inst::Field { dst, src, .. }
            | Inst::Clear { dst, src, .. }
            | Inst::Sext { dst, src, .. }
            | Inst::FMov { dst, src }
            | Inst::FNeg { dst, src }
            | Inst::FSqrt { dst, src, .. }
            | Inst::FRint { dst, src, .. }
            | Inst::FRound { dst, src }
            | Inst::CvtIF { dst, src, .. }
            | Inst::MovIF { dst, src, .. }
            | Inst::MovFI { dst, src, .. }
            | Inst::FToI { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::LoadImm { dst, .. }
            | Inst::Slot { dst, .. }
            | Inst::ArgAddr { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. }
            | Inst::LoadFrame { dst, .. } => f(dst, Def),
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } | Inst::Test { src } => f(src, Use),
            Inst::StackAlloc { size, dst, .. } => {
                f(size, UseDef);
                f(dst, Def)
            }
            Inst::ReadSp { dst } => f(dst, Def),
            Inst::WriteSp { src } => f(src, Use),
            Inst::Load { dst, base, .. } => {
                f(base, Use);
                f(dst, Def)
            }
            Inst::Store { src, base, .. } => {
                f(src, Use);
                f(base, Use)
            }
            Inst::CallSym { args, rets, .. } | Inst::Syscall { args, rets, .. } => {
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::CallReg { target, args, rets } => {
                f(target, Use);
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::Branch { a, b, .. } => {
                f(a, Use);
                if let Rhs::Reg(b) = b {
                    f(b, Use)
                }
            }
            Inst::SetCond { dst, a, b, .. } => {
                f(a, Use);
                if let Rhs::Reg(b) = b {
                    f(b, Use)
                }
                f(dst, Def)
            }
            Inst::Ret { rets } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableBase { dst, .. } => f(dst, Def),
            Inst::TableJump { index, base, .. } => {
                f(index, Use);
                f(base, Use)
            }
            Inst::Jump { .. } | Inst::Trap | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(R3), Def);
                f(&mut Reg::phys(R4), Def)
            }
            Inst::FSelect { dst, cond, a, b } => {
                f(cond, Use);
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
        }
    }

    fn lands(&self) -> bool {
        matches!(self, Inst::Landing)
    }

    fn as_move(&self) -> Option<(Reg, Reg)> {
        match self {
            Inst::Mov { dst, src } | Inst::FMov { dst, src } => Some((*dst, *src)),
            _ => None,
        }
    }

    /// A constant: emitted again where it is read rather than kept in a
    /// register or spilled (its instructions write no other register and
    /// leave the flags, where there are some).
    fn remat(&self) -> Option<Inst> {
        matches!(self, Inst::LoadImm { .. }).then(|| self.clone())
    }

    /// `li` or `lis` alone.
    fn remat_single(&self) -> bool {
        let Inst::LoadImm { imm, .. } = *self else { return false };
        let x = imm as i64;
        fits16(x) || x == x as i32 as i64 && x & 0xffff == 0
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Syscall { .. } => CALLER_SAVED,
            Inst::Landing => LANDING_CLOBBERED,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated. Offsets are from r31, the
/// address of the stack pointer at the entry.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of r31 has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    /// Saved registers, at `r31 - 16 - 8 * i` (the caller's r31 is above them).
    pub saved: Vec<u8>,
    pub size: u32,
    pub abi: Abi,
    /// Where r2 is saved, from r31, for a function of ELFv2 that calls
    /// others, or sets r2 to read the global offset table
    /// ([`Inst::LoadGot`]).
    pub toc_slot: Option<i32>,
    /// For a function that moves its stack pointer ([`Inst::StackAlloc`]):
    /// the bytes of the outgoing parameters above the header, that memory
    /// above them.
    pub outgoing: u32,
    /// No frame at all: nothing to keep there, no register to save, no call
    /// ([`Inst::framed`]).
    pub bare: bool,
}

impl Frame {
    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base - 8 * (i as i32 + 1),
            FrameRef::InArg(i) => self.abi.arg_offset(i),
        }
    }

    pub fn saved_offset(i: usize) -> i32 {
        -16 - 8 * i as i32
    }
}

/// Where a function leaves its return address, from the stack pointer at its entry.
const LR_SAVE: i32 = 16;

/// The alignment of a slot of the IR: what the IR asks, and at least what
/// the stores that fill it with zeros want (8 bytes at a time, then 4, 2
/// and 1). Beyond 16 bytes, its address is rounded when the program runs
/// (see [`ryvex_codegen::overalign`]).
pub fn slot_align(size: u32, align: u32) -> u32 {
    let stores = match size {
        8.. => 8,
        4.. => 4,
        2.. => 2,
        _ => 1,
    };
    align.max(stores)
}

// Encodings of the formats.

fn n(r: u8) -> u32 {
    (r & 31) as u32
}

/// Three registers, in the fields of bits 21, 16 and 11. The first is the
/// result of an arithmetic operation, but the source of a logical one, of a
/// shift and of a store, whose result is the second.
pub fn enc_x(op: u32, t: u8, a: u8, b: u8) -> u32 {
    op | (n(t) << 21) | (n(a) << 16) | (n(b) << 11)
}

/// Two registers and 16 bits, signed or not.
pub fn enc_d(op: u32, t: u8, a: u8, imm: i32) -> u32 {
    debug_assert!((-0x8000..0x1_0000).contains(&imm), "immediate {imm}");
    op | (n(t) << 21) | (n(a) << 16) | (imm as u32 & 0xffff)
}

fn rotate(op: u32, dst: u8, src: u8, sh: u32, mask: u32) -> u32 {
    op | (n(src) << 21)
        | (n(dst) << 16)
        | ((sh & 31) << 11)
        | ((mask & 31) << 6)
        | ((mask >> 5) << 5)
        | ((sh >> 5) << 1)
}

/// `src` rotated left by `sh`, the bits before `mb` (from the top) cleared.
pub fn rldicl(dst: u8, src: u8, sh: u32, mb: u32) -> u32 {
    rotate(0x7800_0000, dst, src, sh, mb)
}

/// `src` rotated left by `sh`, the bits after `me` (from the top) cleared.
pub fn rldicr(dst: u8, src: u8, sh: u32, me: u32) -> u32 {
    rotate(0x7800_0004, dst, src, sh, me)
}

/// The low 32 bits of `src` rotated left by `sh`, the bits `mb` to `me`
/// (from the top of the 32) kept, the others and the upper half cleared.
pub fn rlwinm(dst: u8, src: u8, sh: u32, mb: u32, me: u32) -> u32 {
    0x5400_0000 | (n(src) << 21) | (n(dst) << 16) | (sh << 11) | (mb << 6) | (me << 1)
}

/// The jump `w` (`b`, `bl` or a conditional branch) with the offset `off` in
/// bytes: 24 bits of words for `b` and `bl`, 14 for the conditional ones.
pub fn with_offset(w: u32, off: i32) -> u32 {
    debug_assert!(off % 4 == 0, "offset {off}");
    if w >> 26 == 18 {
        (w & 0xfc00_0003) | (off as u32 & 0x03ff_fffc)
    } else {
        (w & 0xffff_0003) | (off as u32 & 0xfffc)
    }
}

/// A conditional branch on the bit `bit` of the condition field `field`,
/// taken when the bit is as `set` says, without its offset.
fn bc(field: u32, bit: u32, set: bool) -> u32 {
    0x4000_0000 | ((if set { 12 } else { 4 }) << 21) | ((4 * field + bit) << 16)
}

const ADD: u32 = 0x7c00_0214;
/// `subf t, a, b`: `b - a`.
const SUBF: u32 = 0x7c00_0050;
const NEG: u32 = 0x7c00_00d0;
const MULLD: u32 = 0x7c00_01d2;
const MULHD: u32 = 0x7c00_0092;
const MULHDU: u32 = 0x7c00_0012;
const MULHW: u32 = 0x7c00_0096;
const MULHWU: u32 = 0x7c00_0016;
const DIVD: u32 = 0x7c00_03d2;
const DIVDU: u32 = 0x7c00_0392;
const DIVWU: u32 = 0x7c00_0396;
const AND: u32 = 0x7c00_0038;
const OR: u32 = 0x7c00_0378;
const XOR: u32 = 0x7c00_0278;
const NOR: u32 = 0x7c00_00f8;
const SLD: u32 = 0x7c00_0036;
const SRD: u32 = 0x7c00_0436;
const SRAD: u32 = 0x7c00_0634;
const SRW: u32 = 0x7c00_0430;
const SRADI: u32 = 0x7c00_0674;
const SRAWI: u32 = 0x7c00_0670;
const EXTSB: u32 = 0x7c00_0774;
const EXTSH: u32 = 0x7c00_0734;
const EXTSW: u32 = 0x7c00_07b4;
const ADDI: u32 = 0x3800_0000;
const ADDIS: u32 = 0x3c00_0000;
const ANDI: u32 = 0x7000_0000;
const ORI: u32 = 0x6000_0000;
const ORIS: u32 = 0x6400_0000;
const XORI: u32 = 0x6800_0000;
/// Comparisons on 64 bits into `cr0`.
const CMPD: u32 = 0x7c20_0000;
const CMPLD: u32 = 0x7c20_0040;
const CMPDI: u32 = 0x2c20_0000;
const CMPLDI: u32 = 0x2820_0000;
const ISEL: u32 = 0x7c00_001e;
const CROR: u32 = 0x4c00_0382;
/// `mfocrf rt, 0x80`: `cr0` in the bits 28 to 31 of the low half.
const MFOCRF_CR0: u32 = 0x7c18_0026;
const STDU: u32 = 0xf800_0001;
const STDUX: u32 = 0x7c00_016a;
/// The operations on `f32`, to which [`DOUBLE`] adds for those on `f64`.
const FADDS: u32 = 0xec00_002a;
const FSUBS: u32 = 0xec00_0028;
const FMULS: u32 = 0xec00_0032;
const FDIVS: u32 = 0xec00_0024;
/// `fmadds frt, fra, frc, frb` (`fra * frc + frb`), `fmsubs`.
const FMADDS: u32 = 0xec00_003a;
const FMSUBS: u32 = 0xec00_0038;
const DOUBLE: u32 = 0x1000_0000;
const CNTLZW: u32 = 0x7c00_0034;
const CNTLZD: u32 = 0x7c00_0074;
const FNEG: u32 = 0xfc00_0050;
const FSQRTS: u32 = 0xec00_002c;
const FMR: u32 = 0xfc00_0090;
const FRSP: u32 = 0xfc00_0018;

/// The word of `frim`, `frip`, `friz` or `frin` for a rounding of the IR;
/// none for `fnearest`, which POWER has only in the rounding mode of the
/// program (`xsrdpic`).
pub fn frint(op: ryvex_ir::UnOp) -> Option<u32> {
    use ryvex_ir::UnOp;
    Some(match op {
        UnOp::FFloor => 0xfc00_03d0,
        UnOp::FCeil => 0xfc00_0390,
        UnOp::FTrunc => 0xfc00_0350,
        UnOp::FRound => 0xfc00_0310,
        _ => return None,
    })
}
const FCMPU: u32 = 0xfc00_0000;
/// Integers to floats: `fcfids`, to which [`DOUBLE`] and [`UNSIGNED`] add.
const FCFIDS: u32 = 0xec00_069c;
const UNSIGNED: u32 = 0x0000_0100;
const FCTIDZ: u32 = 0xfc00_065e;
const FCTIDUZ: u32 = 0xfc00_075e;
const FCTIWZ: u32 = 0xfc00_001e;
const FCTIWUZ: u32 = 0xfc00_011e;
/// `mtvsrd`: 64 bits from an integer register to a float register.
const MTVSRD: u32 = 0x7c00_0166;
/// `mfvsrd`: 64 bits from a float register to an integer register.
const MFVSRD: u32 = 0x7c00_0066;
/// The bits of an `f32` in the upper half of a register to the double format.
const XSCVSPDPN: u32 = 0xf000_052c;
/// The double format to the bits of an `f32` in the upper half of a register.
const XSCVDPSPN: u32 = 0xf000_042c;
const MFLR: u32 = 0x7c08_02a6;
const MTLR: u32 = 0x7c08_03a6;
const MTCTR: u32 = 0x7c09_03a6;
const BCTR: u32 = 0x4e80_0420;
const BCTRL: u32 = 0x4e80_0421;
const BLR: u32 = 0x4e80_0020;
const B: u32 = 0x4800_0000;
const BL: u32 = 0x4800_0001;
/// `ori r0, r0, 0`.
const NOP: u32 = ORI;
/// `bdnz`: one less in the count register, and a jump while it is not zero.
const BDNZ: u32 = 0x4200_0000;
/// `bcl 20, 31, $+4`: the address of the next instruction into the link
/// register, in the form processors know not to be a call.
const BCL_NEXT: u32 = 0x429f_0005;
pub const SC: u32 = 0x4400_0002;
pub const TRAP: u32 = 0x7fe0_0008;
/// `tdeqi a, imm`: a trap when they are equal.
const TDEQI: u32 = 0x0880_0000;
/// `tdeq a, b`.
const TDEQ: u32 = 0x7c80_0088;

fn fits16(x: i64) -> bool {
    (-0x8000..0x8000).contains(&x)
}

/// Splits an offset into the parts of `addis` and of the 16 signed bits added after.
pub fn ha_lo(x: i64) -> (i32, i32) {
    let ha = (x + 0x8000) >> 16;
    ((ha as i16) as i32, (x as i16) as i32)
}

/// The number of the [`Inst::TableBase`] at the start of a function.
pub const SHARED_BASE: usize = usize::MAX;

/// Writes the heads of loops that end in a table of jumps again at the end
/// of the blocks that jump to them ([`ryvex_codegen::switches`]). Gives the
/// blocks nothing reaches any more, which write no code.
pub fn repeat_heads(blocks: &mut [ryvex_codegen::regalloc::VBlock<Inst>]) -> Vec<bool> {
    ryvex_codegen::switches::repeat_heads(
        blocks,
        |i| match i {
            Inst::TableJump { .. } => End::Table,
            Inst::Jump { target } => End::Jump(*target),
            _ => End::Other,
        },
        |i| {
            matches!(
                i,
                Inst::CallSym { .. }
                    | Inst::CallReg { .. }
                    | Inst::Syscall { .. }
                    | Inst::UnwindTo { .. }
                    | Inst::TableBase { .. }
            )
        },
        |i, b| matches!(i, Inst::Branch { target, .. } | Inst::Jump { target } if *target == b),
    )
}

/// A jump to a block to place once every block has its address.
struct Fixup {
    at: usize,
    kind: FixKind,
    target: usize,
    site: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixKind {
    /// A conditional branch, ±32 KiB.
    B14,
    /// `b`, ±32 MiB.
    B24,
    /// The address computed into the count register, ±2 GiB.
    Far,
    /// The load of an entry of a table of jumps.
    Table,
    /// The same, after the high part of its distance.
    FarTable,
}

/// Bytes of the far form of a jump.
const FAR_JUMP: i32 = 24;

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their shortest form: a conditional branch
/// alone, a `b` alone. When one does not reach, [`Asm::finish`] says which,
/// and the function is written again with longer forms for those: an
/// inverted branch over a `b`, then over a jump through the count register.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    order: ByteOrder,
    /// The convention: [`Abi::Elfv2`] unless set otherwise.
    pub abi: Abi,
    fixups: Vec<Fixup>,
    /// The form of each jump between blocks, in the order they are written.
    forms: Vec<u8>,
    /// The form jumps start in.
    first_form: u8,
    site: usize,
    /// The tables of jumps, written after the code.
    tables: Tables,
    /// The offset in the code each [`Inst::TableBase`] is the address of.
    bases: BTreeMap<usize, usize>,
    /// What the unwinder needs: the calls (those that may unwind with the
    /// index of their landing block in place of a landing pad) and the
    /// rules, in DWARF numbers (those of the registers here, and [`LR`]).
    pub unwind: Unwind,
}

impl Asm {
    pub fn new(order: ByteOrder, blocks: usize, forms: Vec<u8>) -> Asm {
        Asm::with_first_form(order, blocks, forms, 0)
    }

    /// As [`Asm::new`], every jump between blocks starting in the form
    /// `first_form` (0, 1 or 2) rather than in the shortest.
    pub fn with_first_form(order: ByteOrder, blocks: usize, forms: Vec<u8>, first_form: u8) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            order,
            abi: Abi::Elfv2,
            fixups: vec![],
            forms,
            first_form,
            site: 0,
            tables: Tables::default(),
            bases: BTreeMap::new(),
            unwind: Unwind::default(),
        }
    }

    /// A rule of the unwinder that holds from the next instruction.
    pub fn rule(&mut self, rule: Cfi) {
        self.unwind.cfi.push((self.code.len() as u32, rule))
    }

    pub fn word(&mut self, w: u32) {
        let mut bytes = [0; 4];
        self.order.write(w as u64, &mut bytes);
        self.code.extend_from_slice(&bytes)
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.order.write(w as u64, &mut self.code[at..at + 4])
    }

    fn word_at(&self, at: usize) -> u32 {
        self.order.read(&self.code[at..at + 4]) as u32
    }

    /// Where a value of the width `w` lies in the doubleword of a parameter
    /// at `off`: an `f32` in the four bytes of low weight.
    fn in_doubleword(&self, w: Width, off: i32) -> i32 {
        if w == Width::S && self.order == ByteOrder::Big { off + 4 } else { off }
    }

    /// `rd = rs + imm`, 16 signed bits.
    pub fn addi(&mut self, rd: u8, rs: u8, imm: i32) {
        debug_assert!(rs != R0 && fits16(imm as i64));
        self.word(enc_d(ADDI, rd, rs, imm))
    }

    fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        self.word(match op {
            AluOp::Add => enc_x(ADD, rd, a, b),
            AluOp::Sub => enc_x(SUBF, rd, b, a),
            AluOp::Mul => enc_x(MULLD, rd, a, b),
            AluOp::And => enc_x(AND, a, rd, b),
            AluOp::Or => enc_x(OR, a, rd, b),
            AluOp::Xor => enc_x(XOR, a, rd, b),
            AluOp::Sld => enc_x(SLD, a, rd, b),
            AluOp::Srd => enc_x(SRD, a, rd, b),
            AluOp::Srad => enc_x(SRAD, a, rd, b),
            AluOp::Srw => enc_x(SRW, a, rd, b),
            AluOp::Mulhd => enc_x(MULHD, rd, a, b),
            AluOp::Mulhdu => enc_x(MULHDU, rd, a, b),
            AluOp::Mulhw => enc_x(MULHW, rd, a, b),
            AluOp::Mulhwu => enc_x(MULHWU, rd, a, b),
        })
    }

    pub fn alu_imm(&mut self, op: ImmOp, rd: u8, rs: u8, imm: i32) {
        assert!(op.range().contains(&imm), "{op:?} with {imm}");
        let k = imm as u32;
        match op {
            ImmOp::Addi => self.addi(rd, rs, imm),
            ImmOp::Andi => self.word(enc_d(ANDI, rs, rd, imm)),
            ImmOp::Ori => self.word(enc_d(ORI, rs, rd, imm)),
            ImmOp::Xori => self.word(enc_d(XORI, rs, rd, imm)),
            ImmOp::Sldi => self.word(rldicr(rd, rs, k, 63 - k)),
            ImmOp::Srdi => self.word(rldicl(rd, rs, (64 - k) & 63, k)),
            ImmOp::Srwi => self.word(rlwinm(rd, rs, (32 - k) & 31, k, 31)),
            ImmOp::Sradi => self.word(enc_x(SRADI, rs, rd, 0) | ((k & 31) << 11) | ((k >> 5) << 1)),
            ImmOp::Srawi => self.word(enc_x(SRAWI, rs, rd, 0) | (k << 11)),
        }
    }

    /// `mr`, which is `or rd, rs, rs`.
    pub fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.word(enc_x(OR, rs, rd, rs))
        }
    }

    fn fmr(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.word(enc_x(FMR, rd, 0, rs))
        }
    }

    /// Any 64-bit constant into `rd` (which may be `r0`): 16 bits by `li`,
    /// 32 by `lis` and `ori`, and beyond, the upper half shifted into place
    /// before `oris` and `ori` for the lower one.
    pub fn li(&mut self, rd: u8, x: i64) {
        if fits16(x) {
            return self.word(enc_d(ADDI, rd, 0, x as i32));
        }
        if x == x as i32 as i64 || x == x as u32 as i64 {
            let low = x as i32;
            self.word(enc_d(ADDIS, rd, 0, low >> 16));
            if low & 0xffff != 0 {
                self.word(enc_d(ORI, rd, rd, low & 0xffff));
            }
            // 32 bits with the top one set, not its extension.
            if x != low as i64 {
                self.word(rldicl(rd, rd, 0, 32));
            }
            return;
        }
        self.li(rd, x >> 32);
        self.word(rldicr(rd, rd, 32, 31));
        let (high, low) = ((x >> 16) as i32 & 0xffff, x as i32 & 0xffff);
        if high != 0 {
            self.word(enc_d(ORIS, rd, rd, high));
        }
        if low != 0 {
            self.word(enc_d(ORI, rd, rd, low));
        }
    }

    /// A load or a store of `reg` at `base + off`. An offset the instruction
    /// does not take goes through `r0`.
    fn mem(&mut self, op: MemOp, reg: u8, base: u8, off: i32) {
        debug_assert!(base != R0);
        if fits16(off as i64) && (!op.ds || off % 4 == 0) {
            return self.word(enc_d(op.d, reg, base, off));
        }
        debug_assert!(reg != R0);
        self.li(R0, off as i64);
        self.word(enc_x(op.x, reg, base, R0))
    }

    /// `rd = base + off`, for any offset; `rd` is not `r0`.
    fn add_off(&mut self, rd: u8, base: u8, off: i32) {
        debug_assert!(rd != R0 && base != R0);
        if fits16(off as i64) {
            self.addi(rd, base, off)
        } else {
            let (ha, lo) = ha_lo(off as i64);
            self.word(enc_d(ADDIS, rd, base, ha));
            self.addi(rd, rd, lo)
        }
    }

    pub fn load_w(&mut self, w: Width, rd: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => LD,
            Width::S => LFS,
            Width::D => LFD,
        };
        self.mem(op, rd, base, off)
    }

    pub fn store_w(&mut self, w: Width, rs: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => STD,
            Width::S => STFS,
            Width::D => STFD,
        };
        self.mem(op, rs, base, off)
    }

    /// The entry of a function: the return address into the frame of the
    /// caller, r31 below it, then a frame of `size` bytes that starts with
    /// the address of the caller's, and the registers saved, with the TOC
    /// pointer of the caller when the function of ELFv2 calls others.
    ///
    /// The rules of the unwinder: the frame address (CFA) is r1 at the
    /// entry, then r31 until the epilogue. The return address is at
    /// CFA + 16, r31 at CFA - 8, the other registers below r31, the TOC
    /// pointer of the caller after them, each from the instruction after
    /// the one that writes it.
    pub fn prologue(&mut self, frame: &Frame) {
        self.word(MFLR | (n(R0) << 21));
        self.store_w(Width::X, R0, SP, LR_SAVE);
        self.rule(Cfi::SavedAbove(LR, LR_SAVE as u32));
        self.store_w(Width::X, FP, SP, -8);
        self.rule(Cfi::Saved(FP, 8));
        self.mv(FP, SP);
        self.rule(Cfi::DefCfaRegister(FP));
        self.push_frame(frame.size);
        if let Some(slot) = frame.toc_slot {
            self.store_w(Width::X, TOC, FP, slot);
            self.rule(Cfi::Saved(TOC, (-slot) as u32));
        }
        for (i, &r) in frame.saved.iter().enumerate() {
            let w = if r >= F0 { Width::D } else { Width::X };
            self.store_w(w, r, FP, Frame::saved_offset(i));
            self.rule(Cfi::Saved(r, (-Frame::saved_offset(i)) as u32));
        }
    }

    /// `stdu r1, -size(r1)`: a frame of `size` bytes, a multiple of 16.
    pub fn push_frame(&mut self, size: u32) {
        let size = size as i64;
        if fits16(-size) {
            self.word(enc_d(STDU, SP, SP, -size as i32))
        } else {
            self.li(R0, -size);
            self.word(enc_x(STDUX, SP, SP, R0))
        }
    }

    /// The rules of the unwinder follow each step; the code after `blr` has
    /// the rules of before.
    fn epilogue(&mut self, frame: &Frame) {
        for (i, &s) in frame.saved.iter().enumerate() {
            let w = if s >= F0 { Width::D } else { Width::X };
            self.load_w(w, s, FP, Frame::saved_offset(i));
        }
        self.rule(Cfi::Remember);
        for &s in &frame.saved {
            self.rule(Cfi::Restored(s));
        }
        if let Some(slot) = frame.toc_slot {
            self.load_w(Width::X, TOC, FP, slot);
            self.rule(Cfi::Restored(TOC));
        }
        self.mv(SP, FP);
        self.rule(Cfi::DefCfaRegister(SP));
        self.load_w(Width::X, R0, SP, LR_SAVE);
        self.load_w(Width::X, FP, SP, -8);
        self.rule(Cfi::Restored(FP));
        self.word(MTLR | (n(R0) << 21));
        self.rule(Cfi::Restored(LR));
        self.word(BLR);
        self.rule(Cfi::Restore);
    }

    /// `bl` to a symbol; in ELFv1, followed by the `nop` the linker may
    /// replace with the reload of the TOC pointer.
    pub fn call(&mut self, sym: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::PpcRel24, symbol: sym.into(), addend: 0 });
        self.word(BL);
        if self.abi == Abi::Elfv1 {
            self.word(NOP);
        }
    }

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(self.first_form);
        }
        (self.forms[site], site)
    }

    /// A jump of any length: the address of the second instruction, by the
    /// link register, plus what separates it from the target, into the
    /// count register through `r12`.
    fn far_jump(&mut self, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Far, target, site });
        self.word(BCL_NEXT);
        self.word(MFLR | (n(R12) << 21));
        self.word(enc_d(ADDIS, R12, R12, 0));
        self.word(enc_d(ADDI, R12, R12, 0));
        self.word(MTCTR | (n(R12) << 21));
        self.word(BCTR);
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B24, target, site });
            self.word(B);
        } else {
            self.far_jump(target, site)
        }
    }

    /// To `target` when the bit `bit` of `cr0` is as `set` says.
    fn branch_to(&mut self, bit: u32, set: bool, target: usize) {
        let (form, site) = self.next_form();
        match form {
            0 => {
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B14, target, site });
                self.word(bc(0, bit, set));
            }
            1 => {
                self.word(with_offset(bc(0, bit, !set), 8));
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B24, target, site });
                self.word(B);
            }
            _ => {
                self.word(with_offset(bc(0, bit, !set), 4 + FAR_JUMP));
                self.far_jump(target, site)
            }
        }
    }

    /// A forward jump inside a pseudo-instruction, `w` without its offset:
    /// gives where to patch it.
    fn forward(&mut self, w: u32) -> usize {
        self.word(w);
        self.code.len() - 4
    }

    /// The target of a forward jump is here.
    fn here(&mut self, at: usize) {
        let off = (self.code.len() - at) as i32;
        self.patch(at, with_offset(self.word_at(at), off));
    }

    /// The low `bits` of `rs`, the others cleared, into `rd`.
    fn zext(&mut self, rd: u8, rs: u8, bits: u32) {
        debug_assert!((1..64).contains(&bits));
        self.word(rldicl(rd, rs, 0, 64 - bits))
    }

    /// The low `bits` of `rs`, sign-extended, into `rd`.
    fn sext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.word(enc_x(EXTSB, rs, rd, 0)),
            16 => self.word(enc_x(EXTSH, rs, rd, 0)),
            32 => self.word(enc_x(EXTSW, rs, rd, 0)),
            _ => self.mv(rd, rs),
        }
    }

    /// Compares `a` with `b` into `cr0`, as `cond` reads them.
    fn cmp(&mut self, cond: Cond, a: u8, b: &Rhs) {
        match *b {
            Rhs::Reg(b) => self.word(enc_x(if cond.is_unsigned() { CMPLD } else { CMPD }, 0, a, b.num())),
            Rhs::Imm(k) => {
                assert!(cond.immediates().contains(&(k as i64)), "{cond:?} with {k}");
                let signed = !cond.is_unsigned() && fits16(k as i64);
                self.word(enc_d(if signed { CMPDI } else { CMPLDI }, 0, a, k))
            }
        }
    }

    /// The bit `bit` of `cr0` as 1 or 0 into `rd`, or its opposite.
    fn set_bit(&mut self, rd: u8, bit: u32, set: bool) {
        self.word(MFOCRF_CR0 | (n(rd) << 21));
        self.word(rlwinm(rd, rd, bit + 1, 31, 31));
        if !set {
            self.word(enc_d(XORI, rd, rd, 1));
        }
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AluImm { op, dst, src, imm } => self.alu_imm(*op, r(dst), r(src), *imm),
            Inst::Neg { dst, src } => self.word(enc_x(NEG, r(dst), r(src), 0)),
            Inst::Not { dst, src } => self.word(enc_x(NOR, r(src), r(dst), r(src))),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::Zext { dst, src, bits } => self.zext(r(dst), r(src), *bits),
            Inst::Field { dst, src, low, bits } => self.word(rldicl(r(dst), r(src), (64 - low) % 64, 64 - bits)),
            Inst::Clear { dst, src, bits } => self.word(rldicr(r(dst), r(src), 0, 63 - bits)),
            Inst::Sext { dst, src, bits } => self.sext(r(dst), r(src), *bits),
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off } => self.mem(*op, r(dst), r(base), *off),
            Inst::Store { op, src, base, off } => self.mem(*op, r(src), r(base), *off),
            Inst::Slot { dst, slot, size } if frame.slot_places[*slot as usize].round != 0 => {
                // Zeros in all the bytes the frame keeps for it, its address
                // rounded in them (`clrrdi`).
                let Place { round, bias, .. } = frame.slot_places[*slot as usize];
                let d = r(dst);
                self.slot(d, frame.offset(FrameRef::Slot(*slot)), *size + bias);
                self.add_off(d, d, bias as i32);
                self.word(rldicr(d, d, 0, 63 - round.trailing_zeros()));
            }
            Inst::Slot { dst, slot, size } => self.slot(r(dst), frame.offset(FrameRef::Slot(*slot)), *size),
            Inst::ArgAddr { dst, at } => self.slot(r(dst), frame.offset(FrameRef::InArg(*at)), 0),
            Inst::LoadFrame { w, dst, at } => {
                let off = match at {
                    FrameRef::InArg(_) => self.in_doubleword(*w, frame.offset(*at)),
                    _ => frame.offset(*at),
                };
                self.load_w(*w, r(dst), FP, off)
            }
            Inst::StoreFrame { w, src, at } => self.store_w(*w, r(src), FP, frame.offset(*at)),
            Inst::StoreArg { w, src, at } => {
                let off = self.in_doubleword(*w, frame.abi.arg_offset(*at));
                self.store_w(*w, r(src), SP, off)
            }
            Inst::StackAlloc { size, align, dst } => {
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(16) as i32;
                self.add_off(n, n, 15 + extra);
                // Cleared low 4 bits, then negated: `stdux` moves r1 by it
                // and writes the back chain where r1 is then.
                self.word(rldicr(n, n, 0, 59));
                self.word(enc_x(NEG, n, n, 0));
                self.load_w(Width::X, R0, SP, 0);
                self.word(enc_x(STDUX, R0, SP, n));
                self.add_off(d, SP, (frame.abi.header() + frame.outgoing) as i32);
                if *align > 16 {
                    self.add_off(d, d, *align as i32 - 1);
                    self.li(R0, -(*align as i64));
                    self.alu(AluOp::And, d, d, R0);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => {
                self.load_w(Width::X, R0, SP, 0);
                self.mv(SP, r(src));
                self.store_w(Width::X, R0, SP, 0);
            }
            Inst::LeaSym { dst, sym } => {
                let d = r(dst);
                self.word(BCL_NEXT);
                // The address the link register holds.
                let at = self.code.len() as u32;
                self.word(MFLR | (n(d) << 21));
                for (offset, kind) in [(at + 4, RelocKind::PpcRel16Ha), (at + 8, RelocKind::PpcRel16Lo)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: (offset - at) as i64 });
                }
                self.word(enc_d(ADDIS, d, d, 0));
                self.word(enc_d(ADDI, d, d, 0));
            }
            Inst::LoadGot { dst, sym } if self.abi == Abi::Elfv1 => {
                // r2 holds the TOC pointer of the module in ELFv1: the
                // descriptor of each function gives it, and the code
                // restores it after each call that may change it.
                let (d, at) = (r(dst), self.code.len() as u32);
                for (offset, kind) in [(at, RelocKind::PpcGot16Ha), (at + 4, RelocKind::PpcGot16LoDs)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(enc_d(ADDIS, d, TOC, 0));
                self.load_w(Width::X, d, d, 0);
            }
            Inst::LoadGot { dst, sym } => {
                let d = r(dst);
                self.word(BCL_NEXT);
                let at = self.code.len() as u32;
                self.word(MFLR | (n(d) << 21));
                let toc = ryvex_codegen::elf::TOC_BASE;
                for (offset, kind) in [(at + 4, RelocKind::PpcRel16Ha), (at + 8, RelocKind::PpcRel16Lo)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: toc.into(), addend: (offset - at) as i64 });
                }
                self.word(enc_d(ADDIS, TOC, d, 0));
                self.word(enc_d(ADDI, TOC, TOC, 0));
                for (offset, kind) in [(at + 12, RelocKind::PpcGot16Ha), (at + 16, RelocKind::PpcGot16LoDs)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(enc_d(ADDIS, d, TOC, 0));
                self.load_w(Width::X, d, d, 0);
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.call(sym);
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
            }
            Inst::CallReg { target, .. } if self.abi == Abi::Elfv1 => {
                // Through the descriptor, in r12: the code, the TOC pointer
                // and the environment of the callee; our own TOC pointer
                // around the call, where and as the unwinder looks for it.
                self.mv(R12, r(target));
                self.store_w(Width::X, TOC, SP, self.abi.toc_save());
                self.load_w(Width::X, R0, R12, 0);
                self.word(MTCTR | (n(R0) << 21));
                self.load_w(Width::X, TOC, R12, 8);
                self.load_w(Width::X, R11, R12, 16);
                let at = self.code.len() as u32;
                self.word(BCTRL);
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
                self.load_w(Width::X, TOC, SP, self.abi.toc_save());
            }
            Inst::CallReg { target, .. } => {
                self.mv(R12, r(target));
                self.word(MTCTR | (n(R12) << 21));
                let at = self.code.len() as u32;
                self.word(BCTRL);
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.unwind.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { nr, .. } => {
                self.li(R0, *nr as i64);
                self.word(SC);
                // An error comes as its positive number, with the summary
                // overflow bit of cr0.
                self.word(with_offset(bc(0, UN, false), 8));
                self.word(enc_x(NEG, R3, R3, 0));
            }
            Inst::TableBase { dst, number } => {
                self.word(BCL_NEXT);
                self.bases.insert(*number, self.code.len());
                self.word(MFLR | (n(r(dst)) << 21));
            }
            Inst::TableJump { index, base, from, table, targets } => {
                // The entries and the table are counted from the base:
                // `sldi`, `add`, `lwa`, `add`, `mtctr`, `bctr`.
                let (index, base) = (r(index), r(base));
                self.tables.jump(*table, targets, Some(self.bases[from]));
                let (form, site) = self.next_form();
                // In the scratch register of the allocator that does not
                // hold the base.
                let entry = if base == R12 { R11 } else { R12 };
                self.alu_imm(ImmOp::Sldi, entry, index, 2);
                let index = entry;
                self.alu(AluOp::Add, index, index, base);
                let kind = if form == 0 {
                    FixKind::Table
                } else {
                    self.word(enc_d(ADDIS, index, index, 0));
                    FixKind::FarTable
                };
                self.fixups.push(Fixup { at: self.code.len(), kind, target: *table, site });
                self.mem(LWA, index, index, 0);
                self.alu(AluOp::Add, index, index, base);
                self.word(MTCTR | (n(index) << 21));
                self.word(BCTR);
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => {
                self.cmp(*cond, r(a), b);
                let (bit, set) = cond.bit();
                self.branch_to(bit, set, *target)
            }
            Inst::Ret { .. } if frame.bare => self.word(BLR),
            Inst::Ret { .. } => self.epilogue(frame),
            Inst::Trap => self.word(TRAP),
            Inst::Div { rem, signed, word, dst, a, b, min, check } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                // Division by zero.
                if *check {
                    self.word(enc_d(TDEQI, 0, b, 0));
                }
                // The overflow of `min / -1`.
                if let Some(min) = min {
                    self.cmp(Cond::Eq, b, &Rhs::Imm(-1));
                    let not_minus_one = self.forward(bc(0, EQ, false));
                    self.li(R0, *min);
                    self.word(enc_x(TDEQ, 0, a, R0));
                    self.here(not_minus_one);
                }
                // `divwu` leaves the upper half undefined.
                let (div, word) = match (*signed, *word) {
                    (true, _) => (DIVD, false),
                    (false, true) => (DIVWU, true),
                    (false, false) => (DIVDU, false),
                };
                if *rem {
                    self.word(enc_x(div, R0, a, b));
                    self.word(enc_x(MULLD, R0, R0, b));
                    self.word(enc_x(SUBF, d, R0, a));
                } else {
                    self.word(enc_x(div, d, a, b));
                }
                if word {
                    self.sext(d, d, 32);
                }
            }
            Inst::SetCond { cond, dst, a, b } => {
                self.cmp(*cond, r(a), b);
                let (bit, set) = cond.bit();
                self.set_bit(r(dst), bit, set)
            }
            Inst::Test { src } => self.cmp(Cond::Eq, r(src), &Rhs::Imm(0)),
            Inst::ISel { dst, a, b } => {
                debug_assert!(r(b) != R0);
                self.word(enc_x(ISEL, r(dst), r(b), r(a)) | (EQ << 6))
            }
            Inst::FAlu { op, double, dst, a, b } => {
                let width = if *double { DOUBLE } else { 0 };
                self.word(match op {
                    FOp::Add => enc_x(FADDS | width, r(dst), r(a), r(b)),
                    FOp::Sub => enc_x(FSUBS | width, r(dst), r(a), r(b)),
                    FOp::Div => enc_x(FDIVS | width, r(dst), r(a), r(b)),
                    // The second operand of a product is in another field.
                    FOp::Mul => enc_x(FMULS | width, r(dst), r(a), 0) | (n(r(b)) << 6),
                })
            }
            Inst::FMadd { sub, double, dst, a, b, c } => {
                let op = if *sub { FMSUBS } else { FMADDS } | if *double { DOUBLE } else { 0 };
                // The second factor is in the field of the product.
                self.word(enc_x(op, r(dst), r(a), r(c)) | (n(r(b)) << 6))
            }
            Inst::Cntlz { wide, dst, src } => self.word(enc_x(if *wide { CNTLZD } else { CNTLZW }, r(src), r(dst), 0)),
            Inst::FNeg { dst, src } => self.word(enc_x(FNEG, r(dst), 0, r(src))),
            Inst::FSqrt { double, dst, src } => {
                self.word(enc_x(FSQRTS | if *double { DOUBLE } else { 0 }, r(dst), 0, r(src)))
            }
            Inst::FMov { dst, src } => self.fmr(r(dst), r(src)),
            Inst::FRint { word, dst, src } => self.word(enc_x(*word, r(dst), 0, r(src))),
            Inst::FRound { dst, src } => self.word(enc_x(FRSP, r(dst), 0, r(src))),
            Inst::FCmp { cond, dst, a, b } => {
                self.word(enc_x(FCMPU, 0, r(a), r(b)));
                let (bit, set) = match cond {
                    FloatCond::Eq => (EQ, true),
                    FloatCond::Ne => (EQ, false),
                    FloatCond::Lt => (LT, true),
                    FloatCond::Gt => (GT, true),
                    // Less or equal, greater or equal: the two bits into one.
                    FloatCond::Le => {
                        self.word(enc_x(CROR, EQ as u8, LT as u8, EQ as u8));
                        (EQ, true)
                    }
                    FloatCond::Ge => {
                        self.word(enc_x(CROR, EQ as u8, GT as u8, EQ as u8));
                        (EQ, true)
                    }
                };
                self.set_bit(r(dst), bit, set)
            }
            Inst::CvtIF { double, unsigned, dst, src } => {
                let d = r(dst);
                self.word(enc_x(MTVSRD, d, r(src), 0));
                let op = FCFIDS | if *double { DOUBLE } else { 0 } | if *unsigned { UNSIGNED } else { 0 };
                self.word(enc_x(op, d, 0, d));
            }
            Inst::MovIF { double, dst, src } => {
                let d = r(dst);
                if *double {
                    self.word(enc_x(MTVSRD, d, r(src), 0));
                } else {
                    self.word(rldicr(R0, r(src), 32, 31));
                    self.word(enc_x(MTVSRD, d, R0, 0));
                    self.word(enc_x(XSCVSPDPN, d, 0, d));
                }
            }
            Inst::MovFI { double, dst, src } => {
                let d = r(dst);
                if *double {
                    self.word(enc_x(MFVSRD, r(src), d, 0));
                } else {
                    self.word(enc_x(XSCVDPSPN, FAT, 0, r(src)));
                    self.word(enc_x(MFVSRD, FAT, d, 0));
                    self.alu_imm(ImmOp::Sradi, d, d, 32);
                }
            }
            Inst::FToI { signed, bits, dst, src } => self.f_to_i(*signed, *bits, r(dst), r(src)),
            Inst::FSelect { dst, cond, a, b } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                self.cmp(Cond::Eq, r(cond), &Rhs::Imm(0));
                let zero = self.forward(bc(0, EQ, true));
                self.word(enc_x(FMR, d, 0, a));
                let done = self.forward(B);
                self.here(zero);
                self.word(enc_x(FMR, d, 0, b));
                self.here(done);
            }
        }
    }

    /// The address `r31 + off` of a slot of `size` bytes into `rd`, after
    /// zeros in the slot, which [`slot_align`] aligned for these stores: 8
    /// bytes at a time, in a loop beyond a few, then 4, 2 and 1.
    fn slot(&mut self, rd: u8, off: i32, size: u32) {
        let words = (size / 8) as i32;
        let looped = words > 8;
        // In a loop, `rd` walks the slot, 8 bytes behind the store.
        self.add_off(rd, FP, if looped { off - 8 } else { off });
        if size == 0 {
            return;
        }
        let mut at = 8 * words;
        if looped {
            self.li(R0, words as i64);
            self.word(MTCTR | (n(R0) << 21));
            self.li(R0, 0);
            self.word(enc_d(STDU, R0, rd, 8));
            self.word(with_offset(BDNZ, -4));
            at = 8;
        } else {
            self.li(R0, 0);
            for i in 0..words {
                self.mem(STD, R0, rd, 8 * i);
            }
        }
        for (bytes, op) in [(4, STW), (2, STH), (1, STB)] {
            if size & bytes != 0 {
                self.mem(op, R0, rd, at);
                at += bytes as i32;
            }
        }
        if looped {
            self.add_off(rd, FP, off);
        }
    }

    /// Float to integer. The conversions round towards zero and saturate, to
    /// 32 or 64 bits; the signed ones give the lowest integer for NaN, which
    /// `cr1` remembers to give 0 instead. The smaller types are clamped from
    /// the 32-bit result.
    fn f_to_i(&mut self, signed: bool, bits: u32, dst: u8, src: u8) {
        if signed {
            self.word(enc_x(FCMPU | (1 << 23), 0, src, src));
        }
        let op = match (bits == 64, signed) {
            (true, true) => FCTIDZ,
            (true, false) => FCTIDUZ,
            (false, true) => FCTIWZ,
            (false, false) => FCTIWUZ,
        };
        self.word(enc_x(op, FAT, 0, src));
        self.word(enc_x(MFVSRD, FAT, dst, 0));
        if bits < 64 {
            // The upper half is undefined.
            self.sext(dst, dst, 32);
        }
        if bits < 32 {
            let (min, max) =
                if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, (1i64 << bits) - 1) };
            // An unsigned result above 2^31 is negative here: compared as
            // unsigned, it is above the highest of the type too.
            let cond = if signed { Cond::Gt } else { Cond::Gtu };
            self.cmp(cond, dst, &Rhs::Imm(max as i32));
            let fits = self.forward(bc(0, GT, false));
            self.li(dst, max);
            self.here(fits);
            if signed {
                self.cmp(Cond::Lt, dst, &Rhs::Imm(min as i32));
                let fits = self.forward(bc(0, LT, false));
                self.li(dst, min);
                self.here(fits);
            }
        }
        if signed {
            let number = self.forward(bc(1, UN, false));
            self.li(dst, 0);
            self.here(number);
            // The form of the type: the small ones zero-extended.
            if bits < 32 {
                self.zext(dst, dst, bits);
            }
        }
    }

    /// Places the jumps between blocks. When one does not reach its block,
    /// gives the forms to write the function again with.
    pub fn finish(&mut self) -> Result<(), Vec<u8>> {
        // A table is counted from the base of its entries.
        let tables = self.tables.places(self.code.len());
        let rel = |asm: &Asm, f: &Fixup| match f.kind {
            FixKind::Table | FixKind::FarTable => tables[&f.target] as i64 - asm.tables.from(f.target) as i64,
            _ => asm.block_at[f.target] as i64 - f.at as i64,
        };
        let mut grow = vec![];
        for f in &self.fixups {
            let rel = rel(self, f);
            let ok = match f.kind {
                FixKind::B14 => (-(1 << 15)..(1 << 15)).contains(&rel),
                FixKind::B24 => (-(1 << 25)..(1 << 25)).contains(&rel),
                FixKind::Far => (-(1i64 << 31)..(1i64 << 31) - (1 << 16)).contains(&rel),
                FixKind::Table => (-(1 << 15)..(1 << 15)).contains(&rel),
                FixKind::FarTable => (-(1i64 << 31)..(1i64 << 31) - (1 << 16)).contains(&rel),
            };
            if !ok {
                grow.push(f.site);
            }
        }
        if !grow.is_empty() {
            let mut forms = std::mem::take(&mut self.forms);
            for s in grow {
                forms[s] += 1;
            }
            return Err(forms);
        }
        for i in 0..self.fixups.len() {
            let f = &self.fixups[i];
            let (at, kind) = (f.at, f.kind);
            let rel = rel(self, f);
            match kind {
                FixKind::B14 | FixKind::B24 => self.patch(at, with_offset(self.word_at(at), rel as i32)),
                FixKind::Far => {
                    // From the second instruction, whose address `r12` holds.
                    let (ha, lo) = ha_lo(rel - 4);
                    self.patch(at + 8, enc_d(ADDIS, R12, R12, ha));
                    self.patch(at + 12, enc_d(ADDI, R12, R12, lo));
                }
                FixKind::Table => self.patch(at, self.word_at(at) | (rel as u32 & 0xfffc)),
                FixKind::FarTable => {
                    let (ha, lo) = ha_lo(rel);
                    self.patch(at - 4, self.word_at(at - 4) | (ha as u32 & 0xffff));
                    self.patch(at, self.word_at(at) | (lo as u32 & 0xfffc));
                }
            }
        }
        self.tables.write(&mut self.code, &self.block_at, self.order);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(f: impl Fn(&mut Asm)) -> u32 {
        let mut asm = Asm::new(ByteOrder::Little, 0, vec![]);
        f(&mut asm);
        assert_eq!(asm.code.len(), 4);
        asm.word_at(0)
    }

    /// As an assembler of the architecture writes them.
    #[test]
    fn known_encodings() {
        let (r3, r4, r5) = (R3, R4, R5);
        let (f1, f2, f3) = (F1, F1 + 1, F1 + 2);
        let alu = |op: AluOp| one(|a| a.alu(op, r3, r4, r5));
        assert_eq!(alu(AluOp::Add), 0x7c64_2a14);
        assert_eq!(alu(AluOp::Sub), 0x7c65_2050); // subf 3, 5, 4
        assert_eq!(alu(AluOp::Mul), 0x7c64_29d2);
        assert_eq!(alu(AluOp::And), 0x7c83_2838);
        assert_eq!(alu(AluOp::Or), 0x7c83_2b78);
        assert_eq!(alu(AluOp::Xor), 0x7c83_2a78);
        assert_eq!(alu(AluOp::Sld), 0x7c83_2836);
        assert_eq!(alu(AluOp::Srd), 0x7c83_2c36);
        assert_eq!(alu(AluOp::Srad), 0x7c83_2e34);
        assert_eq!(alu(AluOp::Srw), 0x7c83_2c30);
        assert_eq!(alu(AluOp::Mulhd), 0x7c64_2892);
        assert_eq!(alu(AluOp::Mulhdu), 0x7c64_2812);
        assert_eq!(alu(AluOp::Mulhw), 0x7c64_2896);
        assert_eq!(alu(AluOp::Mulhwu), 0x7c64_2816);
        let imm = |op: ImmOp, x: i32| one(|a| a.alu_imm(op, r3, r4, x));
        assert_eq!(imm(ImmOp::Addi, -3), 0x3864_fffd);
        assert_eq!(imm(ImmOp::Andi, 65535), 0x7083_ffff);
        assert_eq!(imm(ImmOp::Ori, 65535), 0x6083_ffff);
        assert_eq!(imm(ImmOp::Xori, 65535), 0x6883_ffff);
        assert_eq!(imm(ImmOp::Sldi, 37), 0x7883_2e86);
        assert_eq!(imm(ImmOp::Sldi, 32), 0x7883_07c6);
        assert_eq!(imm(ImmOp::Srdi, 37), 0x7883_d960);
        assert_eq!(imm(ImmOp::Srwi, 5), 0x5483_d97e);
        assert_eq!(imm(ImmOp::Sradi, 37), 0x7c83_2e76);
        assert_eq!(imm(ImmOp::Sradi, 5), 0x7c83_2e74);
        assert_eq!(imm(ImmOp::Srawi, 5), 0x7c83_2e70);
        assert_eq!(enc_x(NEG, r3, r4, 0), 0x7c64_00d0);
        assert_eq!(enc_x(NOR, r4, r3, r5), 0x7c83_28f8);
        assert_eq!(one(|a| a.mv(r3, r4)), 0x7c83_2378);
        assert_eq!(one(|a| a.mv(R12, r3)), 0x7c6c_1b78);
        assert_eq!(one(|a| a.zext(r3, r4, 32)), 0x7883_0020);
        assert_eq!(one(|a| a.zext(r3, r4, 16)), 0x7883_0420);
        assert_eq!(one(|a| a.zext(r3, r4, 8)), 0x7883_0620);
        assert_eq!(one(|a| a.zext(r3, r4, 6)), 0x7883_06a0);
        assert_eq!(one(|a| a.zext(r3, r4, 5)), 0x7883_06e0);
        assert_eq!(one(|a| a.sext(r3, r4, 8)), 0x7c83_0774);
        assert_eq!(one(|a| a.sext(r3, r4, 16)), 0x7c83_0734);
        assert_eq!(one(|a| a.sext(r3, r4, 32)), 0x7c83_07b4);
        assert_eq!(rldicr(r3, r4, 0, 59), 0x7883_06e4);
        assert_eq!(rlwinm(r3, r4, 3, 31, 31), 0x5483_1ffe);
        assert_eq!(enc_d(ADDIS, r3, r4, -3), 0x3c64_fffd);
        assert_eq!(enc_d(ORIS, r4, r3, 65535), 0x6483_ffff);
        assert_eq!(one(|a| a.li(R0, 234)), 0x3800_00ea);
        assert_eq!(one(|a| a.li(R0, -0x8000_0000)), 0x3c00_8000);
        assert_eq!(enc_x(DIVD, r3, r4, r5), 0x7c64_2bd2);
        assert_eq!(enc_x(DIVDU, r3, r4, r5), 0x7c64_2b92);
        assert_eq!(enc_x(DIVWU, r3, r4, r5), 0x7c64_2b96);
        assert_eq!(enc_x(MULLD, R0, R0, r5), 0x7c00_29d2);
        assert_eq!(enc_x(SUBF, r3, R0, r4), 0x7c60_2050);
        let cmp = |cond: Cond, b: Rhs| one(|a| a.cmp(cond, r4, &b));
        assert_eq!(cmp(Cond::Lt, Rhs::Reg(Reg::phys(r5))), 0x7c24_2800);
        assert_eq!(cmp(Cond::Ltu, Rhs::Reg(Reg::phys(r5))), 0x7c24_2840);
        assert_eq!(cmp(Cond::Lt, Rhs::Imm(-3)), 0x2c24_fffd);
        assert_eq!(cmp(Cond::Eq, Rhs::Imm(-3)), 0x2c24_fffd);
        assert_eq!(cmp(Cond::Ltu, Rhs::Imm(65535)), 0x2824_ffff);
        assert_eq!(cmp(Cond::Eq, Rhs::Imm(65535)), 0x2824_ffff);
        assert_eq!(enc_x(ISEL, r3, r4, r5) | (EQ << 6), 0x7c64_289e);
        assert_eq!(enc_x(CROR, EQ as u8, LT as u8, EQ as u8), 0x4c40_1382);
        assert_eq!(enc_x(CROR, EQ as u8, GT as u8, EQ as u8), 0x4c41_1382);
        assert_eq!(MFOCRF_CR0 | (n(r3) << 21), 0x7c78_0026);
        let mem = |op: MemOp, reg: u8, off: i32| one(|a| a.mem(op, reg, r4, off));
        assert_eq!(mem(LBZ, r3, -4), 0x8864_fffc);
        assert_eq!(mem(LHZ, r3, -4), 0xa064_fffc);
        assert_eq!(mem(LWA, r3, -4), 0xe864_fffe);
        assert_eq!(mem(LD, r3, -8), 0xe864_fff8);
        assert_eq!(mem(STB, r3, -4), 0x9864_fffc);
        assert_eq!(mem(STH, r3, -4), 0xb064_fffc);
        assert_eq!(mem(STW, r3, -4), 0x9064_fffc);
        assert_eq!(mem(STD, r3, -8), 0xf864_fff8);
        assert_eq!(mem(LFS, f1, -4), 0xc024_fffc);
        assert_eq!(mem(LFD, f1, -8), 0xc824_fff8);
        assert_eq!(mem(STFS, f1, -4), 0xd024_fffc);
        assert_eq!(mem(STFD, f1, -8), 0xd824_fff8);
        for (op, word) in [
            (LBZ, 0x7c64_28ae),
            (LHZ, 0x7c64_2a2e),
            (LWA, 0x7c64_2aaa),
            (LD, 0x7c64_282a),
            (STB, 0x7c64_29ae),
            (STH, 0x7c64_2b2e),
            (STW, 0x7c64_292e),
            (STD, 0x7c64_292a),
        ] {
            assert_eq!(enc_x(op.x, r3, r4, r5), word);
        }
        for (op, word) in [(LFS, 0x7c24_2c2e), (LFD, 0x7c24_2cae), (STFS, 0x7c24_2d2e), (STFD, 0x7c24_2dae)] {
            assert_eq!(enc_x(op.x, f1, r4, r5), word);
        }
        assert_eq!(enc_d(STDU, SP, SP, -128), 0xf821_ff81);
        assert_eq!(enc_d(STDU, R0, r3, 8), 0xf803_0009);
        assert_eq!(enc_x(STDUX, SP, SP, R0), 0x7c21_016a);
        assert_eq!(enc_d(STD.d, TOC, SP, Abi::Elfv2.toc_save()), 0xf841_0018);
        assert_eq!(enc_d(LD.d, TOC, SP, Abi::Elfv2.toc_save()), 0xe841_0018);
        // What the unwinder of libgcc looks for after a call in ELFv1.
        assert_eq!(enc_d(LD.d, TOC, SP, Abi::Elfv1.toc_save()), 0xe841_0028);
        assert_eq!(NOP, 0x6000_0000);
        assert_eq!(enc_x(FADDS | DOUBLE, f1, f2, f3), 0xfc22_182a);
        assert_eq!(enc_x(FADDS, f1, f2, f3), 0xec22_182a);
        assert_eq!(enc_x(FSUBS | DOUBLE, f1, f2, f3), 0xfc22_1828);
        assert_eq!(enc_x(FSUBS, f1, f2, f3), 0xec22_1828);
        assert_eq!(enc_x(FDIVS | DOUBLE, f1, f2, f3), 0xfc22_1824);
        assert_eq!(enc_x(FDIVS, f1, f2, f3), 0xec22_1824);
        assert_eq!(enc_x(FMULS | DOUBLE, f1, f2, 0) | (n(f3) << 6), 0xfc22_00f2);
        assert_eq!(enc_x(FMULS, f1, f2, 0) | (n(f3) << 6), 0xec22_00f2);
        // fmadd f1, f2, f3, f4 (f2 * f3 + f4) / fmsubs f1, f2, f3, f4
        assert_eq!(enc_x(FMADDS | DOUBLE, f1, f2, f3 + 1) | (n(f3) << 6), 0xfc22_20fa);
        assert_eq!(enc_x(FMSUBS, f1, f2, f3 + 1) | (n(f3) << 6), 0xec22_20f8);
        assert_eq!(enc_x(FNEG, f1, 0, f2), 0xfc20_1050);
        // fsqrt 1, 2; fsqrts 1, 2
        assert_eq!(enc_x(FSQRTS | DOUBLE, f1, 0, f2), 0xfc20_102c);
        assert_eq!(enc_x(FSQRTS, f1, 0, f2), 0xec20_102c);
        assert_eq!(enc_x(FMR, f1, 0, f2), 0xfc20_1090);
        assert_eq!(enc_x(FRSP, f1, 0, f2), 0xfc20_1018);
        assert_eq!(enc_x(FCMPU, 0, f2, f3), 0xfc02_1800);
        assert_eq!(enc_x(FCMPU | (1 << 23), 0, f2, f3), 0xfc82_1800);
        assert_eq!(enc_x(FCFIDS | DOUBLE, f1, 0, f2), 0xfc20_169c);
        assert_eq!(enc_x(FCFIDS | DOUBLE | UNSIGNED, f1, 0, f2), 0xfc20_179c);
        assert_eq!(enc_x(FCFIDS, f1, 0, f2), 0xec20_169c);
        assert_eq!(enc_x(FCFIDS | UNSIGNED, f1, 0, f2), 0xec20_179c);
        assert_eq!(enc_x(FCTIDZ, f1, 0, f2), 0xfc20_165e);
        assert_eq!(enc_x(FCTIDUZ, f1, 0, f2), 0xfc20_175e);
        assert_eq!(enc_x(FCTIWZ, f1, 0, f2), 0xfc20_101e);
        assert_eq!(enc_x(FCTIWUZ, f1, 0, f2), 0xfc20_111e);
        assert_eq!(enc_x(MTVSRD, f1, r4, 0), 0x7c24_0166);
        assert_eq!(enc_x(MFVSRD, f1, r4, 0), 0x7c24_0066);
        assert_eq!(enc_x(XSCVDPSPN, f1, 0, f2), 0xf020_142c);
        assert_eq!(enc_x(XSCVSPDPN, f1, 0, f2), 0xf020_152c);
        assert_eq!(MFLR | (n(R0) << 21), 0x7c08_02a6);
        assert_eq!(MTLR | (n(R0) << 21), 0x7c08_03a6);
        assert_eq!(MTCTR | (n(R12) << 21), 0x7d89_03a6);
        assert_eq!(with_offset(B, 64), 0x4800_0040);
        assert_eq!(with_offset(BL, 64), 0x4800_0041);
        assert_eq!(with_offset(bc(0, LT, true), 64), 0x4180_0040);
        assert_eq!(with_offset(bc(0, LT, false), 64), 0x4080_0040);
        assert_eq!(with_offset(bc(0, GT, true), 64), 0x4181_0040);
        assert_eq!(with_offset(bc(0, EQ, true), -64), 0x4182_ffc0);
        assert_eq!(with_offset(bc(0, UN, false), 8), 0x4083_0008);
        assert_eq!(with_offset(bc(1, UN, true), 8), 0x4187_0008);
        assert_eq!(with_offset(BDNZ, -4), 0x4200_fffc);
        assert_eq!(enc_d(TDEQI, 0, r5, 0), 0x0885_0000);
        assert_eq!(enc_x(TDEQ, 0, r5, R0), 0x7c85_0088);
        assert_eq!((BCTR, BCTRL, BLR, SC, TRAP), (0x4e80_0420, 0x4e80_0421, 0x4e80_0020, 0x4400_0002, 0x7fe0_0008));
        // rldicl 3, 4, 52, 55; clrldi 3, 4, 24; rldicr 3, 4, 0, 51.
        assert_eq!(rldicl(3, 4, 52, 55), 0x7883_a5e2);
        assert_eq!(rldicl(3, 4, 0, 24), 0x7883_0600);
        assert_eq!(rldicr(3, 4, 0, 51), 0x7883_04e4);
    }

    #[test]
    fn jump_offsets_round_trip() {
        for off in (-(1 << 15)..(1 << 15)).step_by(4) {
            let w = with_offset(bc(0, EQ, true), off);
            assert_eq!(((w & 0xfffc) as i16) as i32, off);
            assert_eq!(w & 0xffff_0003, bc(0, EQ, true));
        }
        for off in [-(1 << 25), -(1 << 15) - 4, -4, 0, 4, 1 << 15, (1 << 25) - 4] {
            let w = with_offset(BL, off);
            assert_eq!(((w & 0x03ff_fffc) << 6) as i32 >> 6, off);
            assert_eq!(w & 0xfc00_0003, BL);
        }
        for x in [-(1i64 << 31), -0x8001, -0x8000, -1, 0, 1, 0x7fff, 0x8000, 0x1234_8000, 0x7fff_7fff] {
            let (ha, lo) = ha_lo(x);
            assert!(fits16(ha as i64) && fits16(lo as i64), "{x}");
            assert_eq!(((ha as i64) << 16) + lo as i64, x);
        }
    }

    /// Runs `li`, `lis`, `ori`, `oris` and the two rotations of [`Asm::li`]
    /// on one register.
    fn run(code: &[u8]) -> i64 {
        let mut x = 0i64;
        for w in code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
            let imm = (w & 0xffff) as i64;
            x = match w >> 26 {
                14 => (imm as i16) as i64,
                15 => ((imm as i16) as i64) << 16,
                24 => x | imm,
                25 => x | (imm << 16),
                30 if w & 0x1f == 0 => x & 0xffff_ffff,
                30 => x << 32,
                _ => panic!("unexpected {w:#x}"),
            };
        }
        x
    }

    #[test]
    fn constants_of_every_size() {
        let mut values =
            vec![0i64, 1, -1, 0x7fff, -0x8000, 0x8000, -0x8001, 0xffff, 0x1_0000, 0x7fff_ffff, -0x8000_0000];
        values.extend([0x8000_0000, 0xffff_ffff, 0x1234_5678_9abc_def0, i64::MIN, i64::MAX, 0x0000_7fff_ffff_8000]);
        values.extend([0x43e0_0000_0000_0000, 0x5f00_0000, 0xffff_ffff_0000_0000u64 as i64, 0x0000_0001_0000_0000]);
        values.extend([0x7ff0_0000_8000_0000, 0x0000_8000_0000_0000, 0xffff_8000_0000_ffffu64 as i64]);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            values.push(seed as i64);
            values.push((seed >> (seed % 64)) as i64);
            values.push((seed as i64) >> (seed % 64));
        }
        for x in values {
            for rd in [R0, R3] {
                let mut asm = Asm::new(ByteOrder::Little, 0, vec![]);
                asm.li(rd, x);
                assert!(asm.code.len() <= 20, "{x:#x}");
                assert_eq!(run(&asm.code), x, "{x:#x}");
            }
        }
    }

    /// A jump through a table, whose entries are the distances of the
    /// blocks from an instruction whose address the function has, as
    /// llvm-mc encodes its instructions; a table too far for the load.
    #[test]
    fn tables_of_jumps() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 0,
            abi: Abi::Elfv2,
            toc_slot: None,
            outgoing: 0,
            bare: false,
        };
        let run = |forms: Vec<u8>, fill: usize| {
            let (index, base) = (Reg::phys(4), Reg::phys(5));
            let mut a = Asm::new(ByteOrder::Little, 2, forms);
            a.emit(&Inst::TableBase { dst: base, number: 0 }, &frame, None);
            let targets = [0, 1, 0].into();
            a.emit(&Inst::TableJump { index, base, from: 0, table: 0, targets }, &frame, None);
            a.block_at[1] = a.code.len();
            for _ in 0..fill {
                a.word(NOP);
            }
            a.finish()?;
            Ok::<Vec<u32>, Vec<u8>>(a.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect())
        };
        // bcl 20, 31, .+4; mflr 5; sldi 12, 4, 2; add 12, 12, 5; lwa
        // 12, 32(12); add 12, 12, 5; mtctr 12; bctr
        let near = run(vec![], 1).unwrap();
        assert_eq!(
            near[..8],
            [0x429f_0005, 0x7ca8_02a6, 0x788c_1764, 0x7d8c_2a14, 0xe98c_0022, 0x7d8c_2a14, 0x7d89_03a6, 0x4e80_0420]
        );
        assert_eq!(near[9..], [-4i32 as u32, 28, -4i32 as u32]);
        let forms = run(vec![], 0x2800).unwrap_err();
        assert_eq!(forms, [1]);
        // bcl 20, 31, .+4; mflr 5; sldi 12, 4, 2; add 12, 12, 5; addis
        // 12, 12, 1; lwa 12, -24544(12); add 12, 12, 5; mtctr 12; bctr
        let far = run(forms, 0x2800).unwrap();
        assert_eq!(
            far[..9],
            [
                0x429f_0005,
                0x7ca8_02a6,
                0x788c_1764,
                0x7d8c_2a14,
                0x3d8c_0001,
                0xe98c_a022,
                0x7d8c_2a14,
                0x7d89_03a6,
                0x4e80_0420
            ]
        );
        assert_eq!(far[10249..], [-4i32 as u32, 32, -4i32 as u32]);
    }
}
