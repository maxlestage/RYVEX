//! s390x machine instructions and their encoding.
//!
//! Registers are numbered 0 to 15 for `%r0` to `%r15` and 16 to 31 for
//! `%f0` to `%f15`. Five integer registers are never given by the
//! allocator: `%r0` and `%r1`, the temporaries of this module (`%r0` cannot
//! be the base of an address: there it reads as "no register"), `%r11`,
//! the frame pointer, `%r14`, the return address, and `%r15`, the stack
//! pointer; `%r12` and `%r13` are the registers the allocator keeps for
//! values in memory. Neither are `%f1` and `%f3`, temporaries too. The
//! condition code only lives inside one instruction of this module.
//!
//! Instructions are 2, 4 or 6 bytes long, most significant byte first, and
//! relative addresses count in halfwords. Beyond the base of the
//! architecture, the code uses the facilities of a z196: the instructions
//! with three operands (`agrk`), the conditional load (`locgr`) and the
//! conversions between floats and unsigned integers (`clgdbr`, `cdlgbr`).
//!
//! The processor reads and writes memory at any address: nothing here cares
//! for alignment, except that the address of a symbol is even.

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, Sibling};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi};
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::ByteOrder;

pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R5: u8 = 5;
pub const R6: u8 = 6;
pub const R10: u8 = 10;
/// The frame pointer: the stack pointer at the entry of the function.
pub const FP: u8 = 11;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
/// The return address.
pub const RA: u8 = 14;
pub const SP: u8 = 15;
pub const F0: u8 = 16;
/// The first float register a function gives back as it found it.
pub const F8: u8 = F0 + 8;

/// Temporaries of the instructions of this module: a value, and a value or
/// an address.
pub const T0: u8 = R0;
pub const T1: u8 = R1;
/// The float temporary.
pub const FT: u8 = F0 + 1;

/// The registers of integer arguments, in order.
pub const INT_ARGS: [u8; 5] = [R2, R3, R4, R5, R6];
/// The registers of float arguments, in order.
pub const FLOAT_ARGS: [u8; 4] = [F0, F0 + 2, F0 + 4, F0 + 6];
/// The registers of integer results: `%r2`, as in C; the others for the
/// further results only functions of the IR have.
pub const INT_RESULTS: [u8; 4] = [R2, R3, R4, R5];
/// The registers of float results: `%f0`, then those of the IR alone.
pub const FLOAT_RESULTS: [u8; 4] = [F0, F0 + 2, F0 + 4, F0 + 6];

/// The integer registers a function saves when it writes them; `%r11` to
/// `%r15` are saved by every function.
pub const CALLEE_SAVED_INT: [u8; 5] = [R6, 7, 8, 9, R10];
/// The float registers a function saves when it writes them.
pub const CALLEE_SAVED_FLOAT: [u8; 8] = [F8, F8 + 1, F8 + 2, F8 + 3, F8 + 4, F8 + 5, F8 + 6, F8 + 7];

const fn span(first: u8, last: u8) -> u128 {
    let n = (last - first + 1) as u32;
    ((1u128 << n) - 1) << first
}

/// What a call may overwrite: `%r0` to `%r5`, `%r14`, `%f0` to `%f7`.
pub const CALLER_SAVED: u128 = span(R0, R5) | span(RA, RA) | span(F0, F0 + 7);

/// The number of a register in DWARF: `%r0` to `%r15` are 0 to 15; the
/// float registers come after, `%f0`, `%f2`, `%f4`, `%f6`, `%f1`, `%f3`,
/// `%f5`, `%f7`, then the same order for `%f8` to `%f15`.
pub fn dwarf(r: u8) -> u8 {
    const FLOATS: [u8; 16] = [0, 4, 1, 5, 2, 6, 3, 7, 8, 12, 9, 13, 10, 14, 11, 15];
    if r >= F0 { 16 + FLOATS[(r - F0) as usize & 15] } else { r }
}

/// The bytes a caller keeps free at the bottom of its frame for the
/// functions it calls: they save registers there. Arguments on the stack
/// come after.
pub const SAVE_AREA: i32 = 160;

/// Operations on 64 bits, all with a destination of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Mul,
    /// The shifts read the low 6 bits of their amount.
    Shl,
    Shr,
    Sar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOp {
    /// Zero-extended.
    Bu,
    Hu,
    /// Sign-extended.
    W,
    D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOp {
    B,
    H,
    W,
    D,
}

/// A comparison of two 64-bit integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ltu,
    Leu,
    Gtu,
    Geu,
}

/// The masks of the condition code after a comparison: equal, low, high;
/// the last bit is "unordered" for floats.
pub const CC_EQ: u8 = 8;
pub const CC_LT: u8 = 4;
pub const CC_GT: u8 = 2;
pub const CC_NAN: u8 = 1;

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

    pub fn unsigned(self) -> bool {
        matches!(self, Cond::Ltu | Cond::Leu | Cond::Gtu | Cond::Geu)
    }

    /// The mask of the condition codes where the comparison holds.
    pub fn mask(self) -> u8 {
        match self {
            Cond::Eq => CC_EQ,
            Cond::Ne => CC_LT | CC_GT,
            Cond::Lt | Cond::Ltu => CC_LT,
            Cond::Le | Cond::Leu => CC_LT | CC_EQ,
            Cond::Gt | Cond::Gtu => CC_GT,
            Cond::Ge | Cond::Geu => CC_GT | CC_EQ,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add,
    Sub,
    Mul,
    Div,
}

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
    /// An argument passed on the stack to this function, by its offset in
    /// bytes from the first.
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
    /// `dst = src + imm`.
    AddImm {
        dst: Reg,
        src: Reg,
        imm: i32,
    },
    /// A shift ([`AluOp::Shl`], `Shr` or `Sar`) by 0 to 63 bits.
    ShiftImm {
        op: AluOp,
        dst: Reg,
        src: Reg,
        amount: u8,
    },
    /// `src` with the bits of `imm` inverted, in its low 32 bits.
    XorImm {
        dst: Reg,
        src: Reg,
        imm: u32,
    },
    Not {
        dst: Reg,
        src: Reg,
    },
    Neg {
        dst: Reg,
        src: Reg,
    },
    Mov {
        dst: Reg,
        src: Reg,
    },
    /// The low `bits` (8, 16 or 32) of `src`, the others cleared.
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
    /// Clears `dst` when `cond` is zero.
    ZeroIfZero {
        dst: Reg,
        cond: Reg,
    },
    /// Any 64-bit constant, in one or two instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`, at any offset.
    Load {
        op: LoadOp,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    Store {
        op: StoreOp,
        src: Reg,
        base: Reg,
        off: i32,
    },
    FLoad {
        double: bool,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    FStore {
        double: bool,
        src: Reg,
        base: Reg,
        off: i32,
    },
    /// An address in the frame.
    LeaFrame {
        dst: Reg,
        at: FrameRef,
    },
    /// Fills a slot of the IR with zeros: a slot starts so each time its
    /// instruction runs, as in the interpreter.
    ZeroSlot {
        slot: u32,
        size: u32,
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
    /// An outgoing argument, `off` bytes after the first on the stack.
    StoreArg {
        w: Width,
        src: Reg,
        off: i32,
    },
    /// Memory from the stack: `size` bytes (rounded up to 8; the register
    /// is written), above the area of the callees and the outgoing
    /// arguments, its address in `dst` aligned to `align`. The frame is then
    /// addressed from `%r11` only.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `dst = %r15`.
    ReadSp {
        dst: Reg,
    },
    /// `%r15 = src`.
    WriteSp {
        src: Reg,
    },
    /// `larl`: the address of a symbol, from that of the instruction.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `lgrl`: the address of a symbol, read from its entry in the global
    /// offset table (position-independent code).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// `brasl`.
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `basr`.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `svc nr`, or `svc 0` with the number in `%r1` when it does not fit
    /// the instruction: arguments from `%r2`, the result in `%r2` (the
    /// number of the error, negative, when the kernel refuses).
    Syscall {
        nr: u16,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    Jump {
        target: usize,
    },
    /// To the block of `targets` of the number `index`, through the table of
    /// jumps `table` (see [`ryvex_codegen::switches::Tables`]). The index is
    /// below the length of the table; it is only read, as nothing could be
    /// written after the jump, and what it reads goes to [`TABLE_ENTRY`].
    TableJump {
        index: Reg,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// To `target` if `a cond b`, else on.
    Branch {
        cond: Cond,
        a: Reg,
        b: Reg,
        target: usize,
    },
    /// To `target` if `a cond imm`, else on; the constant is of 8 bits,
    /// signed or not as the comparison.
    BranchImm {
        cond: Cond,
        a: Reg,
        imm: i16,
        target: usize,
    },
    /// The epilogue, then `br %r14`, or the jump to a function that returns to
    /// the caller ([`ryvex_ir::siblings`]).
    Ret {
        rets: Vec<Reg>,
        to: Option<Sibling>,
    },
    /// Two bytes that are no instruction.
    Trap,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in `%r6` and the selector in `%r7`.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// Division of 64-bit integers, the quotient or the remainder. A zero
    /// divisor traps in the processor, and so does the quotient of the
    /// smallest signed integer by -1; operands of fewer bits, extended,
    /// trap when the quotient is `limit`, which only that division gives.
    Div {
        signed: bool,
        rem: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        limit: Option<u32>,
    },
    /// The high 64 bits of the unsigned product of `a` and `b` (`mlgr`,
    /// through the pair `%r0`, `%r1`).
    MulHigh {
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// 1 or 0.
    Cmp {
        cond: Cond,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// 1 or 0; the constant is of 32 bits, signed or not as the comparison.
    CmpImm {
        cond: Cond,
        dst: Reg,
        a: Reg,
        imm: i64,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// A fused multiplication-addition, rounded once: `madbr` (`dst = a *
    /// b + c`) or, with `sub`, `msdbr` (`a * b - c`); `maebr` and `msebr`
    /// for a single. The instruction adds to its destination: `c` is copied
    /// there first.
    FMadd {
        sub: bool,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
    },
    /// `lrvr` or `lrvgr`: the bytes in the other order.
    Bswap {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    FNeg {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// The square root, rounded as the format says.
    FSqrt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fidbr` (`fiebr`): rounded to an integer in the mode `m3`, 1 to the
    /// nearest, away from zero between two, 4 to the even one between two,
    /// 5 toward zero, 6 toward plus infinity, 7 toward minus infinity.
    FRint {
        double: bool,
        m3: u8,
        dst: Reg,
        src: Reg,
    },
    /// A copy of the 64 bits of a float register, of either format.
    FMov {
        dst: Reg,
        src: Reg,
    },
    /// A float register with all bits clear: zero in both formats.
    FZero {
        dst: Reg,
    },
    /// 1 or 0 in an integer register: whether the condition code of the
    /// comparison is in `mask`.
    FCmp {
        mask: u8,
        double: bool,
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
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// Bits from an integer register: all 64, or the low 32 for a single.
    MovIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// Bits to an integer register (those of a single sign-extended).
    MovFI {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// Float to integer as Rust's `as`: towards zero, saturating, NaN gives 0.
    /// The result follows the conventions of `bits` (see `lower`).
    FToI {
        double: bool,
        signed: bool,
        bits: u32,
        dst: Reg,
        src: Reg,
    },
    /// `dst = cond != 0 ? a : b`, for floats.
    FSelect {
        dst: Reg,
        cond: Reg,
        a: Reg,
        b: Reg,
    },
}

/// The register an [`Inst::TableJump`] reads the entry of its table in: a
/// scratch register of the allocator, which holds its index at most there.
pub const TABLE_ENTRY: u8 = 13;

impl Inst {
    /// Whether it needs the frame of its function: a place there, the stack
    /// pointer, or the return address kept while a call writes %r14.
    pub fn framed(&self) -> bool {
        matches!(
            self,
            Inst::LeaFrame { .. }
                | Inst::ZeroSlot { .. }
                | Inst::LoadFrame { .. }
                | Inst::StoreFrame { .. }
                | Inst::StoreArg { .. }
                | Inst::StackAlloc { .. }
                | Inst::ReadSp { .. }
                | Inst::WriteSp { .. }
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
        matches!(
            self,
            Inst::Jump { .. }
                | Inst::TableJump { .. }
                | Inst::Branch { .. }
                | Inst::BranchImm { .. }
                | Inst::Ret { .. }
                | Inst::Trap
        )
    }

    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Alu { dst, a, b, .. }
            | Inst::FAlu { dst, a, b, .. }
            | Inst::FCmp { dst, a, b, .. }
            | Inst::Cmp { dst, a, b, .. }
            | Inst::Div { dst, a, b, .. }
            | Inst::MulHigh { dst, a, b } => {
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
            Inst::AddImm { dst, src, .. }
            | Inst::ShiftImm { dst, src, .. }
            | Inst::XorImm { dst, src, .. }
            | Inst::Not { dst, src }
            | Inst::Neg { dst, src }
            | Inst::Mov { dst, src }
            | Inst::Zext { dst, src, .. }
            | Inst::Field { dst, src, .. }
            | Inst::Clear { dst, src, .. }
            | Inst::Sext { dst, src, .. }
            | Inst::FMov { dst, src }
            | Inst::FNeg { dst, src, .. }
            | Inst::Bswap { dst, src, .. }
            | Inst::FSqrt { dst, src, .. }
            | Inst::FRint { dst, src, .. }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::MovIF { dst, src, .. }
            | Inst::MovFI { dst, src, .. }
            | Inst::FToI { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::CmpImm { dst, a, .. } => {
                f(a, Use);
                f(dst, Def)
            }
            Inst::ZeroIfZero { dst, cond } => {
                f(cond, Use);
                f(dst, UseDef)
            }
            Inst::LoadImm { dst, .. }
            | Inst::LeaFrame { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. }
            | Inst::FZero { dst }
            | Inst::LoadFrame { dst, .. } => f(dst, Def),
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } => f(src, Use),
            Inst::StackAlloc { size, dst, .. } => {
                f(size, UseDef);
                f(dst, Def)
            }
            Inst::ReadSp { dst } => f(dst, Def),
            Inst::WriteSp { src } => f(src, Use),
            Inst::Load { dst, base, .. } | Inst::FLoad { dst, base, .. } => {
                f(base, Use);
                f(dst, Def)
            }
            Inst::Store { src, base, .. } | Inst::FStore { src, base, .. } => {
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
                f(b, Use)
            }
            Inst::BranchImm { a, .. } => f(a, Use),
            Inst::Ret { rets, .. } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableJump { index, .. } => f(index, Use),
            Inst::Jump { .. } | Inst::Trap | Inst::ZeroSlot { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(R6), Def);
                f(&mut Reg::phys(7), Def)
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

    /// A constant that one instruction loads, or two that leave the
    /// condition code (`llihf` alone): emitted again where it is read rather
    /// than kept in a register or spilled. Those that need `oilf`, which sets
    /// the condition code, are not.
    fn remat(&self) -> Option<Inst> {
        match *self {
            Inst::LoadImm { imm, .. } if imm as i64 == imm as i32 as i64 || imm >> 32 == 0 || imm as u32 == 0 => {
                Some(self.clone())
            }
            _ => None,
        }
    }

    /// `oilf` sets the condition code.
    fn only_writes(&self) -> bool {
        matches!(self, Inst::LoadImm { .. })
    }

    /// `lghi`, `lgfi`, `llilf` or `llihf` alone.
    fn remat_single(&self) -> bool {
        matches!(*self, Inst::LoadImm { imm, .. } if imm as i64 == imm as i32 as i64 || imm >> 32 == 0 || imm as u32 == 0)
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            Inst::TableJump { .. } => 1 << TABLE_ENTRY,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated.
///
/// From the top: the area where the caller lets the function save its
/// integer registers (at the frame pointer, the stack pointer at the entry,
/// and above), the float registers saved, the values the allocator keeps
/// in memory, the slots of the IR, the arguments of the calls on the stack
/// and, at the stack pointer, the area the functions called save their
/// registers in. What lies above the slots is found from the frame
/// pointer, the slots and what is below from the stack pointer, which is
/// brought down to a multiple of 16 when a slot asks for more than the 8
/// bytes the convention gives. A slot aligned beyond 16 bytes has its
/// address rounded when the program runs (see
/// [`ryvex_codegen::overalign`]).
///
/// A function that moves its stack pointer ([`Inst::StackAlloc`]) has its
/// slots below the spills, found from the frame pointer, a multiple of 8;
/// one that asks for more is larger and has its address rounded in it.
pub struct Frame {
    /// Slots of the IR, from the stack pointer, or from the frame pointer
    /// in a function that moves its stack pointer.
    pub slot_offsets: Vec<i32>,
    /// The place of each slot: those whose address is rounded when the
    /// program runs.
    pub slot_places: Vec<Place>,
    pub dynamic: bool,
    /// The bytes of the outgoing arguments, above the area of the callees.
    pub outgoing: u32,
    /// Spill slot `i` is at `fp + spill_base - 8 * (i + 1)`.
    pub spill_base: i32,
    /// Float registers saved, at `fp - 8 * (i + 1)`.
    pub saved_floats: Vec<u8>,
    /// The first integer register saved: it and those up to `%r15` go to
    /// their places in the area of the caller, `8 * n` from the frame
    /// pointer.
    pub first_saved: u8,
    pub size: u32,
    /// Whether the stack pointer is aligned on 16 bytes after the frame is
    /// made.
    pub realign: bool,
    /// No frame at all: nothing to keep there, no register to save, no call
    /// ([`Inst::framed`]).
    pub bare: bool,
}

impl Frame {
    /// The base register and the offset of a place of the frame.
    pub fn place(&self, at: FrameRef) -> (u8, i32) {
        match at {
            FrameRef::Slot(i) if self.dynamic => (FP, self.slot_offsets[i as usize]),
            FrameRef::Slot(i) => (SP, self.slot_offsets[i as usize]),
            FrameRef::Spill(i) => (FP, self.spill_base - 8 * (i as i32 + 1)),
            FrameRef::InArg(off) => (FP, SAVE_AREA + off as i32),
        }
    }

    pub fn saved_float_offset(i: usize) -> i32 {
        -8 * (i as i32 + 1)
    }
}

/// The number of a float register in an instruction.
fn fr(r: u8) -> u8 {
    debug_assert!((F0..F0 + 16).contains(&r), "not a float register: {r}");
    r - F0
}

fn fits16(x: i64) -> bool {
    (-32768..32768).contains(&x)
}

fn fits20(x: i64) -> bool {
    (-(1 << 19)..(1 << 19)).contains(&x)
}

// Operation codes: those of two bytes, then the second byte of those with a
// first byte in common.
const LGR: u16 = 0xb904;
const LCGR: u16 = 0xb903;
const LGBR: u16 = 0xb906;
const LGHR: u16 = 0xb907;
const MSGR: u16 = 0xb90c;
const DSGR: u16 = 0xb90d;
const LGFR: u16 = 0xb914;
const LLGFR: u16 = 0xb916;
const CGR: u16 = 0xb920;
const CLGR: u16 = 0xb921;
const LLGCR: u16 = 0xb984;
const LLGHR: u16 = 0xb985;
const DLGR: u16 = 0xb987;
const MLGR: u16 = 0xb986;
const LOCGR: u16 = 0xb9e2;
const NGRK: u16 = 0xb9e4;
const OGRK: u16 = 0xb9e6;
const XGRK: u16 = 0xb9e7;
const AGRK: u16 = 0xb9e8;
const SGRK: u16 = 0xb9e9;
const LCEBR: u16 = 0xb303;
const SQEBR: u16 = 0xb314;
const SQDBR: u16 = 0xb315;
const FIEBR: u16 = 0xb357;
const FIDBR: u16 = 0xb35f;
const LDEBR: u16 = 0xb304;
const CEBR: u16 = 0xb309;
const AEBR: u16 = 0xb30a;
const SEBR: u16 = 0xb30b;
const DEBR: u16 = 0xb30d;
const LCDBR: u16 = 0xb313;
const MEEBR: u16 = 0xb317;
const CDBR: u16 = 0xb319;
const ADBR: u16 = 0xb31a;
const SDBR: u16 = 0xb31b;
const MDBR: u16 = 0xb31c;
/// `madbr r1, r3, r2` (`r1 = r3 * r2 + r1`), `msdbr` (`r3 * r2 - r1`);
/// `maebr` and `msebr` for a single.
const MADBR: u16 = 0xb31e;
const MSDBR: u16 = 0xb31f;
const MAEBR: u16 = 0xb30e;
const MSEBR: u16 = 0xb30f;
const DDBR: u16 = 0xb31d;
const LEDBR: u16 = 0xb344;
const LZDR: u16 = 0xb375;
const CFEBR: u16 = 0xb398;
const CFDBR: u16 = 0xb399;
const CLFEBR: u16 = 0xb39c;
const CLFDBR: u16 = 0xb39d;
const CELGBR: u16 = 0xb3a0;
const CDLGBR: u16 = 0xb3a1;
const CEGBR: u16 = 0xb3a4;
const CDGBR: u16 = 0xb3a5;
const CGEBR: u16 = 0xb3a8;
const CGDBR: u16 = 0xb3a9;
const CLGEBR: u16 = 0xb3ac;
const CLGDBR: u16 = 0xb3ad;
const LDGR: u16 = 0xb3c1;
const LGDR: u16 = 0xb3cd;
// Two registers, 2 bytes.
const BCR: u8 = 0x07;
const BASR: u8 = 0x0d;
const LDR: u8 = 0x28;
const SVC: u8 = 0x0a;
// A register, an index, a base and 12 bits.
const LA: u8 = 0x41;
// 0xa7: a register and 16 bits.
const BRC: u8 = 0x4;
const BRCTG: u8 = 0x7;
const LGHI: u8 = 0x9;
const AGHI: u8 = 0xb;
const CGHI: u8 = 0xf;
/// `nill`: an "and" of the low 16 bits, of the family 0xa5.
const NILL: u8 = 0x7;
// 0xc0 and 0xc2: a register and 32 bits.
const LARL: u8 = 0x0;
const LGFI: u8 = 0x1;
const BRCL: u8 = 0x4;
const BRASL: u8 = 0x5;
const XILF: u8 = 0x7;
const OILF: u8 = 0xd;
const LLIHF: u8 = 0xe;
const LLILF: u8 = 0xf;
const AGFI: u8 = 0x8;
/// `lgrl`, of the family 0xc4: 64 bits from an address relative to the
/// instruction.
const LGRL: u8 = 0x8;
const CGFI: u8 = 0xc;
const CLGFI: u8 = 0xe;
// 0xe3: a register, an index, a base and 20 bits.
const LG: u8 = 0x04;
const LGF: u8 = 0x14;
const STG: u8 = 0x24;
const STY: u8 = 0x50;
const STHY: u8 = 0x70;
const LAY: u8 = 0x71;
const STCY: u8 = 0x72;
const LLGC: u8 = 0x90;
const LLGH: u8 = 0x91;
// 0xed: the same for floats.
const LEY: u8 = 0x64;
const LDY: u8 = 0x65;
const STEY: u8 = 0x66;
const STDY: u8 = 0x67;
// 0xeb: two registers, a base and 20 bits.
const LMG: u8 = 0x04;
const SRAG: u8 = 0x0a;
const SRLG: u8 = 0x0c;
const SLLG: u8 = 0x0d;
const STMG: u8 = 0x24;
// 0xec: compare and branch, of registers or of a register and 8 bits.
const CGRJ: u8 = 0x64;
const CLGRJ: u8 = 0x65;
const CGIJ: u8 = 0x7c;
const CLGIJ: u8 = 0x7d;
/// `xc`: "exclusive or" of bytes of memory.
const XC: u8 = 0xd7;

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
        |i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Syscall { .. } | Inst::UnwindTo { .. }),
        |i, b| matches!(i, Inst::Branch { target, .. } | Inst::BranchImm { target, .. } | Inst::Jump { target } if *target == b),
    )
}

/// A jump to a block to place once every block has its address.
struct Fixup {
    /// Where the instruction that jumps starts.
    at: usize,
    kind: FixKind,
    target: usize,
    site: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixKind {
    /// 16 bits of halfwords: ±64 KiB.
    Rel16,
    /// 32 bits of halfwords: ±4 GiB.
    Rel32,
    /// The address of a table of jumps, by `larl`: ±4 GiB.
    Table,
}

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their short form: `j`, or one instruction
/// that compares and branches. When one does not reach, [`Asm::finish`]
/// says which, and the function is written again with the long form for
/// those: `jg`, or a comparison and `jg` on its condition.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    fixups: Vec<Fixup>,
    /// The form of each jump between blocks, in the order they are written.
    forms: Vec<u8>,
    /// The form jumps start in.
    first_form: u8,
    site: usize,
    /// The tables of jumps, written after the code.
    tables: Tables,
    /// The rules of call frame information of the code, each from its
    /// offset: those of the prologue ([`Asm::prologue`]) and of the
    /// epilogues.
    pub cfi: Vec<(u32, Cfi)>,
    /// Every call of the code, with the block it unwinds to (by its index).
    pub calls: Vec<CallSite>,
}

impl Asm {
    pub fn new(blocks: usize, forms: Vec<u8>) -> Asm {
        Asm::with_first_form(blocks, forms, 0)
    }

    /// As [`Asm::new`], every jump between blocks starting in the form
    /// `first_form` (0 or 1) rather than in the shortest.
    pub fn with_first_form(blocks: usize, forms: Vec<u8>, first_form: u8) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            forms,
            first_form,
            site: 0,
            tables: Tables::default(),
            cfi: vec![],
            calls: vec![],
        }
    }

    /// A rule of call frame information that holds from the next
    /// instruction.
    fn rule(&mut self, rule: Cfi) {
        self.cfi.push((self.code.len() as u32, rule))
    }

    /// The prologue of a function: the registers from `first_saved` to
    /// `%r15` saved in the area of the caller, the frame pointer set to the
    /// stack pointer of the entry, the frame made, the float registers
    /// saved. The frame address (CFA) is `%r15 + 160` at the entry, then
    /// `%r11 + 160`; each register is saved `160 - 8 n` bytes below it,
    /// `%r15` included: the unwinder takes the stack pointer of the caller
    /// from there, as the frame address is not that.
    pub fn prologue(&mut self, frame: &Frame) {
        self.save_area(true, frame.first_saved, SP);
        for r in frame.first_saved..=SP {
            self.rule(Cfi::Saved(r, (SAVE_AREA - 8 * r as i32) as u32));
        }
        self.mv(FP, SP);
        self.rule(Cfi::DefCfaRegister(FP));
        self.add_imm(SP, SP, -(frame.size as i32));
        if frame.realign {
            self.and_low(SP, 0xfff0);
        }
        for (i, &r) in frame.saved_floats.iter().enumerate() {
            self.store_w(Width::D, r, FP, Frame::saved_float_offset(i));
            self.rule(Cfi::Saved(dwarf(r), (SAVE_AREA - Frame::saved_float_offset(i)) as u32));
        }
    }

    fn bytes(&mut self, b: &[u8]) {
        self.code.extend_from_slice(b)
    }

    /// Two registers, 2 bytes.
    fn rr(&mut self, op: u8, r1: u8, r2: u8) {
        self.bytes(&[op, r1 << 4 | r2])
    }

    /// Two registers, 4 bytes, with two fields of 4 bits before them.
    fn rrf(&mut self, op: u16, m3: u8, m4: u8, r1: u8, r2: u8) {
        self.bytes(&[(op >> 8) as u8, op as u8, m3 << 4 | m4, r1 << 4 | r2])
    }

    fn rre(&mut self, op: u16, r1: u8, r2: u8) {
        self.rrf(op, 0, 0, r1, r2)
    }

    /// A register and 16 bits.
    fn ri(&mut self, family: u8, op: u8, r1: u8, imm: i32) {
        self.bytes(&[family, r1 << 4 | op, (imm >> 8) as u8, imm as u8])
    }

    /// A register and 32 bits.
    fn ril(&mut self, family: u8, op: u8, r1: u8, imm: u32) {
        self.bytes(&[family, r1 << 4 | op]);
        self.bytes(&imm.to_be_bytes())
    }

    /// A register, an index or a second register, a base and 20 signed bits.
    fn rxy(&mut self, family: u8, op: u8, r1: u8, x: u8, base: u8, d: i32) {
        debug_assert!(fits20(d as i64));
        self.bytes(&[family, r1 << 4 | x, base << 4 | ((d >> 8) & 0xf) as u8, d as u8, (d >> 12) as u8, op])
    }

    /// An access to memory at `base + off`, of any offset: far ones with
    /// the offset in `%r1`, as the index.
    fn mem(&mut self, family: u8, op: u8, r1: u8, base: u8, off: i32) {
        debug_assert!(base != R0);
        if fits20(off as i64) {
            self.rxy(family, op, r1, 0, base, off)
        } else {
            self.li(T1, off as i64);
            self.rxy(family, op, r1, T1, base, 0)
        }
    }

    pub fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.rre(LGR, rd, rs)
        }
    }

    /// Any 64-bit constant into `rd`: 16 or 32 bits sign-extended, 32 bits
    /// in either half, or both halves.
    pub fn li(&mut self, rd: u8, x: i64) {
        let (high, low) = ((x >> 32) as u32, x as u32);
        if fits16(x) {
            self.ri(0xa7, LGHI, rd, x as i32)
        } else if x == x as i32 as i64 {
            self.ril(0xc0, LGFI, rd, low)
        } else if high == 0 {
            self.ril(0xc0, LLILF, rd, low)
        } else {
            self.ril(0xc0, LLIHF, rd, high);
            if low != 0 {
                self.ril(0xc0, OILF, rd, low)
            }
        }
    }

    /// `rd = rs + imm`.
    pub fn add_imm(&mut self, rd: u8, rs: u8, imm: i32) {
        if rd == rs {
            if imm == 0 {
            } else if fits16(imm as i64) {
                self.ri(0xa7, AGHI, rd, imm)
            } else {
                self.ril(0xc2, AGFI, rd, imm as u32)
            }
        } else if fits20(imm as i64) && rs != R0 {
            self.rxy(0xe3, LAY, rd, 0, rs, imm)
        } else {
            self.mv(rd, rs);
            self.ril(0xc2, AGFI, rd, imm as u32)
        }
    }

    fn shift(&mut self, op: AluOp, rd: u8, rs: u8, amount_reg: u8, amount: u8) {
        let code = match op {
            AluOp::Shl => SLLG,
            AluOp::Shr => SRLG,
            AluOp::Sar => SRAG,
            _ => unreachable!("not a shift: {op:?}"),
        };
        self.rxy(0xeb, code, rd, rs, amount_reg, amount as i32)
    }

    pub fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        let code = match op {
            AluOp::Add => AGRK,
            AluOp::Sub => SGRK,
            AluOp::And => NGRK,
            AluOp::Or => OGRK,
            AluOp::Xor => XGRK,
            AluOp::Mul => {
                // `rd *= r`: the other operand first when `rd` holds one.
                let other = if rd == b {
                    a
                } else {
                    self.mv(rd, a);
                    b
                };
                return self.rre(MSGR, rd, other);
            }
            AluOp::Shl | AluOp::Shr | AluOp::Sar => return self.shift(op, rd, a, b, 0),
        };
        self.rrf(code, b, 0, rd, a)
    }

    /// The low `bits` of `rs`, the others cleared, into `rd`.
    fn zext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.rre(LLGCR, rd, rs),
            16 => self.rre(LLGHR, rd, rs),
            32 => self.rre(LLGFR, rd, rs),
            _ => self.mv(rd, rs),
        }
    }

    /// The bits `first` to `last` of `rs` turned left by `by`, the highest
    /// being 0, the others cleared, into `rd`.
    fn risbg(&mut self, rd: u8, rs: u8, first: u32, last: u32, by: u32) {
        self.bytes(&[0xec, rd << 4 | rs, first as u8, last as u8 | 0x80, by as u8, 0x55])
    }

    /// The low `bits` of `rs`, sign-extended, into `rd`.
    fn sext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.rre(LGBR, rd, rs),
            16 => self.rre(LGHR, rd, rs),
            32 => self.rre(LGFR, rd, rs),
            _ => self.mv(rd, rs),
        }
    }

    /// Compares two registers as 64-bit integers, signed or not.
    fn compare(&mut self, unsigned: bool, a: u8, b: u8) {
        self.rre(if unsigned { CLGR } else { CGR }, a, b)
    }

    /// Compares a register with a constant of 32 bits, signed or not.
    fn compare_imm(&mut self, unsigned: bool, a: u8, imm: i64) {
        if unsigned {
            let imm = u32::try_from(imm).expect("an unsigned constant of 32 bits");
            self.ril(0xc2, CLGFI, a, imm)
        } else if fits16(imm) {
            self.ri(0xa7, CGHI, a, imm as i32)
        } else {
            let imm = i32::try_from(imm).expect("a signed constant of 32 bits");
            self.ril(0xc2, CGFI, a, imm as u32)
        }
    }

    /// `rd = rs` when the condition code is in `mask`.
    fn load_on(&mut self, mask: u8, rd: u8, rs: u8) {
        self.rrf(LOCGR, mask, 0, rd, rs)
    }

    /// 1 into `rd` when the condition code is in `mask`, else 0.
    fn flag(&mut self, mask: u8, rd: u8) {
        self.li(rd, 0);
        self.li(T1, 1);
        self.load_on(mask, rd, T1)
    }

    /// A branch of 4 bytes over the `skip` bytes after it, when the
    /// condition code is in `mask`.
    fn skip_if(&mut self, mask: u8, skip: i32) {
        self.ri(0xa7, BRC, mask, (4 + skip) / 2)
    }

    fn trap(&mut self) {
        self.bytes(&[0, 0])
    }

    pub fn load_w(&mut self, w: Width, r: u8, base: u8, off: i32) {
        match w {
            Width::X => self.mem(0xe3, LG, r, base, off),
            Width::S => self.mem(0xed, LEY, fr(r), base, off),
            Width::D => self.mem(0xed, LDY, fr(r), base, off),
        }
    }

    pub fn store_w(&mut self, w: Width, r: u8, base: u8, off: i32) {
        match w {
            Width::X => self.mem(0xe3, STG, r, base, off),
            Width::S => self.mem(0xed, STEY, fr(r), base, off),
            Width::D => self.mem(0xed, STDY, fr(r), base, off),
        }
    }

    /// `stmg` or `lmg` of the registers `first` to `%r15`, at their places
    /// in the area the caller keeps for them, from `base`.
    pub fn save_area(&mut self, store: bool, first: u8, base: u8) {
        self.rxy(0xeb, if store { STMG } else { LMG }, first, SP, base, 8 * first as i32)
    }

    /// `nill`: clears the bits of the low 16 that are not in `mask`.
    pub fn and_low(&mut self, r: u8, mask: u16) {
        self.ri(0xa5, NILL, r, mask as i32)
    }

    /// The address of slot `i`, rounded in the bytes the frame keeps for it,
    /// into `rd`: `nill` up to 64 KiB, two shifts beyond.
    fn slot_address(&mut self, rd: u8, frame: &Frame, i: u32) {
        let Place { round, bias, .. } = frame.slot_places[i as usize];
        let (base, off) = frame.place(FrameRef::Slot(i));
        self.lea(rd, base, off + bias as i32);
        if round <= 1 << 16 {
            self.and_low(rd, round.wrapping_neg() as u16)
        } else {
            let k = round.trailing_zeros() as u8;
            self.shift(AluOp::Shr, rd, rd, 0, k);
            self.shift(AluOp::Shl, rd, rd, 0, k)
        }
    }

    /// `brasl %r14, sym`.
    pub fn call(&mut self, sym: &str) {
        let offset = self.code.len() as u32 + 2;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::S390Plt32Dbl, symbol: sym.into(), addend: 2 });
        self.ril(0xc0, BRASL, RA, 0)
    }

    /// `larl`: the address of a symbol into `rd`.
    pub fn la(&mut self, rd: u8, sym: &str) {
        let offset = self.code.len() as u32 + 2;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::S390Pc32Dbl, symbol: sym.into(), addend: 2 });
        self.ril(0xc0, LARL, rd, 0)
    }

    /// `lgrl`: the address of a symbol into `rd`, from its entry in the
    /// global offset table.
    pub fn load_got(&mut self, rd: u8, sym: &str) {
        let offset = self.code.len() as u32 + 2;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::S390GotEnt, symbol: sym.into(), addend: 2 });
        self.ril(0xc4, LGRL, rd, 0)
    }

    /// `br %r14`.
    pub fn ret(&mut self) {
        self.rr(BCR, 15, RA)
    }

    /// `svc`.
    pub fn svc(&mut self, nr: u8) {
        self.bytes(&[SVC, nr])
    }

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(self.first_form);
        }
        (self.forms[site], site)
    }

    /// `jg` on the condition codes of `mask`: 6 bytes, any distance.
    fn far_jump(&mut self, mask: u8, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Rel32, target, site });
        self.ril(0xc0, BRCL, mask, 0)
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Rel16, target, site });
            self.ri(0xa7, BRC, 15, 0)
        } else {
            self.far_jump(15, target, site)
        }
    }

    fn branch_to(&mut self, cond: Cond, a: u8, b: u8, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Rel16, target, site });
            let op = if cond.unsigned() { CLGRJ } else { CGRJ };
            self.bytes(&[0xec, a << 4 | b, 0, 0, cond.mask() << 4, op])
        } else {
            self.compare(cond.unsigned(), a, b);
            self.far_jump(cond.mask(), target, site)
        }
    }

    fn branch_imm_to(&mut self, cond: Cond, a: u8, imm: i16, target: usize) {
        let (form, site) = self.next_form();
        let range = if cond.unsigned() { 0..256 } else { -128..128 };
        assert!(range.contains(&imm), "{cond:?} with {imm}");
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Rel16, target, site });
            let op = if cond.unsigned() { CLGIJ } else { CGIJ };
            self.bytes(&[0xec, a << 4 | cond.mask(), 0, 0, imm as u8, op])
        } else {
            self.compare_imm(cond.unsigned(), a, imm as i64);
            self.far_jump(cond.mask(), target, site)
        }
    }

    fn fmov(&mut self, fd: u8, fs: u8) {
        if fd != fs {
            self.rr(LDR, fr(fd), fr(fs))
        }
    }

    /// `dst = a * b + c` (`- c` with `sub`), fused: the addend in the
    /// destination, through the temporary when the destination holds a
    /// factor.
    fn fmadd(&mut self, sub: bool, double: bool, dst: u8, a: u8, b: u8, c: u8) {
        let code = match (sub, double) {
            (false, true) => MADBR,
            (true, true) => MSDBR,
            (false, false) => MAEBR,
            (true, false) => MSEBR,
        };
        let to = if (dst == a || dst == b) && dst != c { FT } else { dst };
        self.fmov(to, c);
        self.bytes(&[(code >> 8) as u8, code as u8, fr(to) << 4, fr(a) << 4 | fr(b)]);
        self.fmov(dst, to)
    }

    /// Compares two floats: equal, low, high or unordered.
    fn fcmp(&mut self, double: bool, a: u8, b: u8) {
        self.rre(if double { CDBR } else { CEBR }, fr(a), fr(b))
    }

    /// The registers of the caller, before a return.
    fn epilogue(&mut self, frame: &Frame) {
        for (i, &f) in frame.saved_floats.iter().enumerate() {
            self.load_w(Width::D, f, FP, Frame::saved_float_offset(i));
        }
        // The frame pointer and the stack pointer are among them.
        self.save_area(false, frame.first_saved, FP);
        // Every register is back; the code after `br` has the
        // rules of before.
        self.rule(Cfi::Remember);
        self.rule(Cfi::DefCfa(SP, SAVE_AREA as u32));
        for r in (frame.first_saved..=SP).chain(frame.saved_floats.iter().map(|&f| dwarf(f))) {
            self.rule(Cfi::Restored(r));
        }
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AddImm { dst, src, imm } => self.add_imm(r(dst), r(src), *imm),
            Inst::ShiftImm { op, dst, src, amount } => self.shift(*op, r(dst), r(src), 0, *amount),
            Inst::XorImm { dst, src, imm } => {
                self.mv(r(dst), r(src));
                self.ril(0xc0, XILF, r(dst), *imm)
            }
            Inst::Not { dst, src } => {
                // -x - 1
                self.rre(LCGR, r(dst), r(src));
                self.add_imm(r(dst), r(dst), -1)
            }
            Inst::Neg { dst, src } => self.rre(LCGR, r(dst), r(src)),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::Zext { dst, src, bits } => self.zext(r(dst), r(src), *bits),
            // `risbg`: the bits counted from the highest, after a rotation.
            Inst::Field { dst, src, low, bits } => self.risbg(r(dst), r(src), 64 - bits, 63, (64 - low) % 64),
            Inst::Clear { dst, src, bits } => self.risbg(r(dst), r(src), 0, 63 - bits, 0),
            Inst::Sext { dst, src, bits } => self.sext(r(dst), r(src), *bits),
            Inst::ZeroIfZero { dst, cond } => {
                self.compare_imm(false, r(cond), 0);
                self.li(T0, 0);
                self.load_on(CC_EQ, r(dst), T0)
            }
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off } => {
                let code = match op {
                    LoadOp::Bu => LLGC,
                    LoadOp::Hu => LLGH,
                    LoadOp::W => LGF,
                    LoadOp::D => LG,
                };
                self.mem(0xe3, code, r(dst), r(base), *off)
            }
            Inst::Store { op, src, base, off } => {
                let code = match op {
                    StoreOp::B => STCY,
                    StoreOp::H => STHY,
                    StoreOp::W => STY,
                    StoreOp::D => STG,
                };
                self.mem(0xe3, code, r(src), r(base), *off)
            }
            Inst::FLoad { double, dst, base, off } => {
                self.load_w(if *double { Width::D } else { Width::S }, r(dst), r(base), *off)
            }
            Inst::FStore { double, src, base, off } => {
                self.store_w(if *double { Width::D } else { Width::S }, r(src), r(base), *off)
            }
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                self.slot_address(r(dst), frame, *i)
            }
            Inst::LeaFrame { dst, at } => {
                let (base, off) = frame.place(*at);
                self.lea(r(dst), base, off)
            }
            Inst::ZeroSlot { slot, size } if frame.slot_places[*slot as usize].round != 0 => {
                self.slot_address(T1, frame, *slot);
                self.zero(T1, 0, *size)
            }
            Inst::ZeroSlot { slot, size } => {
                let (base, off) = frame.place(FrameRef::Slot(*slot));
                self.zero(base, off, *size)
            }
            Inst::LoadFrame { w, dst, at } => {
                let (base, off) = frame.place(*at);
                self.load_w(*w, r(dst), base, off)
            }
            Inst::StoreFrame { w, src, at } => {
                let (base, off) = frame.place(*at);
                self.store_w(*w, r(src), base, off)
            }
            Inst::StoreArg { w, src, off } => self.store_w(*w, r(src), SP, SAVE_AREA + *off),
            Inst::StackAlloc { size, align, dst } => {
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(8) as i32;
                self.add_imm(n, n, 7 + extra);
                self.and_low(n, 0xfff8);
                self.alu(AluOp::Sub, SP, SP, n);
                self.lea(d, SP, SAVE_AREA + frame.outgoing as i32);
                if *align > 8 {
                    self.add_imm(d, d, *align as i32 - 1);
                    self.li(T1, -(*align as i64));
                    self.alu(AluOp::And, d, d, T1);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => self.mv(SP, r(src)),
            Inst::LeaSym { dst, sym } => self.la(r(dst), sym),
            Inst::LoadGot { dst, sym } => self.load_got(r(dst), sym),
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.call(sym);
                self.calls.push(CallSite { start: at, end: at + 6, pad: None });
            }
            Inst::CallReg { target, .. } => {
                let at = self.code.len() as u32;
                self.rr(BASR, RA, r(target));
                self.calls.push(CallSite { start: at, end: at + 2, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { nr, .. } => match u8::try_from(*nr) {
                Ok(nr) => self.svc(nr),
                // A number beyond the 8 bits of the instruction: in `%r1`,
                // with `svc 0`.
                Err(_) => {
                    self.li(T1, *nr as i64);
                    self.svc(0)
                }
            },
            Inst::TableJump { index, table, targets } => {
                // The entries are the distances of the blocks from the
                // table: `sllg`, `larl`, `lgf`, `b`.
                let entry = TABLE_ENTRY;
                self.shift(AluOp::Shl, entry, r(index), 0, 2);
                self.tables.jump(*table, targets, None);
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Table, target: *table, site: 0 });
                self.ril(0xc0, LARL, R1, 0);
                self.rxy(0xe3, LGF, entry, entry, R1, 0);
                self.bytes(&[0x47, 0xf0 | entry, R1 << 4, 0]);
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => self.branch_to(*cond, r(a), r(b), *target),
            Inst::BranchImm { cond, a, imm, target } => self.branch_imm_to(*cond, r(a), *imm, *target),
            Inst::Ret { to, .. } => {
                if !frame.bare {
                    self.epilogue(frame);
                }
                match to {
                    None => self.ret(),
                    Some(Sibling::Symbol(sym)) => {
                        let (offset, symbol) = (self.code.len() as u32 + 2, sym.clone());
                        self.relocs.push(CodeReloc { offset, kind: RelocKind::S390Plt32Dbl, symbol, addend: 2 });
                        self.ril(0xc0, BRCL, 15, 0) // jg
                    }
                    Some(Sibling::Register(r)) => self.rr(BCR, 15, r.num()),
                }
                if !frame.bare {
                    self.rule(Cfi::Restore)
                }
            }
            Inst::Trap => self.trap(),
            Inst::Div { signed, rem, dst, a, b, limit } => {
                // The dividend in `%r1`, below `%r0`; the remainder comes
                // in `%r0` and the quotient in `%r1`.
                self.mv(T1, r(a));
                if *signed {
                    self.rre(DSGR, T0, r(b))
                } else {
                    self.li(T0, 0);
                    self.rre(DLGR, T0, r(b))
                }
                if let Some(limit) = limit {
                    self.ril(0xc2, CLGFI, T1, *limit);
                    self.skip_if(CC_LT | CC_GT, 2);
                    self.trap()
                }
                self.mv(r(dst), if *rem { T0 } else { T1 })
            }
            Inst::MulHigh { dst, a, b } => {
                // `%r1` times `b`: the high half in `%r0`, the low in `%r1`.
                self.mv(T1, r(a));
                self.rre(MLGR, T0, r(b));
                self.mv(r(dst), T0)
            }
            Inst::Cmp { cond, dst, a, b } => {
                self.compare(cond.unsigned(), r(a), r(b));
                self.flag(cond.mask(), r(dst))
            }
            Inst::CmpImm { cond, dst, a, imm } => {
                self.compare_imm(cond.unsigned(), r(a), *imm);
                self.flag(cond.mask(), r(dst))
            }
            Inst::FAlu { op, double, dst, a, b } => {
                let code = match (op, double) {
                    (FOp::Add, true) => ADBR,
                    (FOp::Sub, true) => SDBR,
                    (FOp::Mul, true) => MDBR,
                    (FOp::Div, true) => DDBR,
                    (FOp::Add, false) => AEBR,
                    (FOp::Sub, false) => SEBR,
                    (FOp::Mul, false) => MEEBR,
                    (FOp::Div, false) => DEBR,
                };
                // `x op= y`: through the temporary when the destination
                // holds the second operand.
                let (dst, a, b) = (r(dst), r(a), r(b));
                let to = if dst == b && a != b { FT } else { dst };
                self.fmov(to, a);
                self.rre(code, fr(to), fr(b));
                self.fmov(dst, to)
            }
            Inst::FMadd { sub, double, dst, a, b, c } => self.fmadd(*sub, *double, r(dst), r(a), r(b), r(c)),
            Inst::Bswap { wide, dst, src } => self.rre(if *wide { 0xb90f } else { 0xb91f }, r(dst), r(src)),
            Inst::FNeg { double, dst, src } => self.rre(if *double { LCDBR } else { LCEBR }, fr(r(dst)), fr(r(src))),
            Inst::FSqrt { double, dst, src } => self.rre(if *double { SQDBR } else { SQEBR }, fr(r(dst)), fr(r(src))),
            Inst::FRint { double, m3, dst, src } => {
                self.rrf(if *double { FIDBR } else { FIEBR }, *m3, 0, fr(r(dst)), fr(r(src)))
            }
            Inst::FMov { dst, src } => self.fmov(r(dst), r(src)),
            Inst::FZero { dst } => self.rre(LZDR, fr(r(dst)), 0),
            Inst::FCmp { mask, double, dst, a, b } => {
                self.fcmp(*double, r(a), r(b));
                self.flag(*mask, r(dst))
            }
            Inst::CvtIF { double, unsigned, dst, src } => {
                let code = match (unsigned, double) {
                    (false, false) => CEGBR,
                    (false, true) => CDGBR,
                    (true, false) => CELGBR,
                    (true, true) => CDLGBR,
                };
                self.rre(code, fr(r(dst)), r(src))
            }
            Inst::CvtFF { to_double, dst, src } => {
                self.rre(if *to_double { LDEBR } else { LEDBR }, fr(r(dst)), fr(r(src)))
            }
            Inst::MovIF { double, dst, src } => {
                // A single is in the upper half of its register.
                let from = if *double {
                    r(src)
                } else {
                    self.shift(AluOp::Shl, T1, r(src), 0, 32);
                    T1
                };
                self.rre(LDGR, fr(r(dst)), from)
            }
            Inst::MovFI { double, dst, src } => {
                self.rre(LGDR, r(dst), fr(r(src)));
                if !*double {
                    self.shift(AluOp::Sar, r(dst), r(dst), 0, 32)
                }
            }
            Inst::FToI { double, signed, bits, dst, src } => self.f_to_i(*double, *signed, *bits, r(dst), r(src)),
            Inst::FSelect { dst, cond, a, b } => {
                self.compare_imm(false, r(cond), 0);
                self.fmov(FT, r(a));
                if r(b) != FT {
                    self.skip_if(CC_LT | CC_GT, 2);
                    self.rr(LDR, fr(FT), fr(r(b)));
                }
                self.fmov(r(dst), FT)
            }
        }
    }

    /// The address `base + off` into `rd`.
    fn lea(&mut self, rd: u8, base: u8, off: i32) {
        if fits20(off as i64) {
            self.rxy(0xe3, LAY, rd, 0, base, off)
        } else {
            self.li(T1, off as i64);
            self.bytes(&[LA, rd << 4 | T1, base << 4, 0])
        }
    }

    /// Zeros in the `size` bytes at `base + off`: `xc` of the bytes with
    /// themselves, 256 at a time, in a loop beyond a few.
    fn zero(&mut self, base: u8, off: i32, size: u32) {
        let xc = |asm: &mut Asm, len: u32, base: u8, d: i32| {
            let at = [base << 4 | (d >> 8) as u8, d as u8];
            asm.bytes(&[XC, (len - 1) as u8, at[0], at[1], at[0], at[1]])
        };
        if size == 0 {
            return;
        }
        if size <= 256 && (0..4096).contains(&off) {
            return xc(self, size, base, off);
        }
        self.lea(T1, base, off);
        let (blocks, rest) = (size / 256, size % 256);
        let next = |asm: &mut Asm| asm.bytes(&[LA, T1 << 4, T1 << 4 | 1, 0]);
        if blocks <= 4 {
            for i in 0..blocks {
                xc(self, 256, T1, 0);
                if i + 1 < blocks || rest > 0 {
                    next(self)
                }
            }
        } else {
            self.li(T0, blocks as i64);
            xc(self, 256, T1, 0);
            next(self);
            // Back over the two instructions, while the count is not zero.
            self.ri(0xa7, BRCTG, T0, -5)
        }
        if rest > 0 {
            xc(self, rest, T1, 0)
        }
    }

    /// A float to an integer of `bits`, as `as` in Rust. The processor
    /// rounds towards zero and saturates on its own, to 32 or 64 bits; it
    /// gives the smallest signed integer for NaN, where 0 is wanted.
    fn f_to_i(&mut self, double: bool, signed: bool, bits: u32, dst: u8, src: u8) {
        let wide = bits == 64;
        let code = match (signed, wide, double) {
            (true, true, true) => CGDBR,
            (true, true, false) => CGEBR,
            (true, false, true) => CFDBR,
            (true, false, false) => CFEBR,
            (false, true, true) => CLGDBR,
            (false, true, false) => CLGEBR,
            (false, false, true) => CLFDBR,
            (false, false, false) => CLFEBR,
        };
        // Towards zero.
        self.rrf(code, 5, 0, dst, fr(src));
        // Unordered with itself: NaN.
        self.fcmp(double, src, src);
        self.li(T1, 0);
        self.load_on(CC_NAN, dst, T1);
        if wide {
            return;
        }
        // The 32 bits of the result, on 64 bits: the form of an `i32` is
        // sign-extended, whatever the conversion.
        if signed || bits == 32 {
            self.sext(dst, dst, 32)
        } else {
            self.zext(dst, dst, 32)
        }
        if bits < 32 {
            let (min, max) =
                if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, (1i64 << bits) - 1) };
            self.compare_imm(false, dst, max);
            self.li(T1, max);
            self.load_on(CC_GT, dst, T1);
            if signed {
                self.compare_imm(false, dst, min);
                self.li(T1, min);
                self.load_on(CC_LT, dst, T1);
                // The form of the type: zero-extended.
                self.zext(dst, dst, bits)
            }
        }
    }

    /// Places the jumps between blocks. When one does not reach its block,
    /// gives the forms to write the function again with.
    pub fn finish(&mut self) -> Result<(), Vec<u8>> {
        let tables = self.tables.places(self.code.len());
        let rel = |asm: &Asm, f: &Fixup| {
            let to = if f.kind == FixKind::Table { tables[&f.target] } else { asm.block_at[f.target] };
            (to as i64 - f.at as i64) / 2
        };
        let mut grow = vec![];
        for f in &self.fixups {
            let rel = rel(self, f);
            let ok = match f.kind {
                FixKind::Rel16 => fits16(rel),
                FixKind::Rel32 => i32::try_from(rel).is_ok(),
                // The entries have 32 bits too, and count bytes.
                FixKind::Table => {
                    assert!(i32::try_from(rel * 2).is_ok(), "a function of more than 2 GiB");
                    true
                }
            };
            if !ok {
                grow.push(f.site);
            }
        }
        if !grow.is_empty() {
            let mut forms = std::mem::take(&mut self.forms);
            for s in grow {
                assert!(forms[s] == 0, "a function of more than 4 GiB");
                forms[s] = 1;
            }
            return Err(forms);
        }
        for f in &self.fixups {
            let rel = rel(self, f);
            let at = f.at + 2;
            match f.kind {
                FixKind::Rel16 => self.code[at..at + 2].copy_from_slice(&(rel as i16).to_be_bytes()),
                FixKind::Rel32 | FixKind::Table => self.code[at..at + 4].copy_from_slice(&(rel as i32).to_be_bytes()),
            }
        }
        self.tables.write(&mut self.code, &self.block_at, ByteOrder::Big);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fused_multiplication_additions() {
        let code = |sub, double, dst, a, b, c| {
            let mut asm = Asm::new(0, vec![]);
            asm.fmadd(sub, double, dst, a, b, c);
            asm.code
        };
        // madbr %f0, %f2, %f4 (f0 = f2 * f4 + f0)
        assert_eq!(code(false, true, F0, F0 + 2, F0 + 4, F0), [0xb3, 0x1e, 0x00, 0x24]);
        // ldr %f3, %f5; msebr %f3, %f6, %f7
        assert_eq!(code(true, false, F0 + 3, F0 + 6, F0 + 7, F0 + 5), [0x28, 0x35, 0xb3, 0x0f, 0x30, 0x67]);
        // The destination a factor: ldr %f1, %f4; madbr %f1, %f2, %f3; ldr %f2, %f1
        assert_eq!(code(false, true, F0 + 2, F0 + 2, F0 + 3, F0 + 4), [0x28, 0x14, 0xb3, 0x1e, 0x10, 0x23, 0x28, 0x21]);
    }

    #[test]
    fn constants_of_every_size() {
        let code = |x: i64| {
            let mut a = Asm::new(0, vec![]);
            a.li(R2, x);
            a.code
        };
        assert_eq!(code(-1), [0xa7, 0x29, 0xff, 0xff]);
        assert_eq!(code(0x12345), [0xc0, 0x21, 0, 1, 0x23, 0x45]);
        assert_eq!(code(0xffff_ffff), [0xc0, 0x2f, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(code(1 << 40), [0xc0, 0x2e, 0, 0, 1, 0]);
        assert_eq!(code(0x0123_4567_89ab_cdefu64 as i64).len(), 12);
    }

    #[test]
    fn jumps_count_in_halfwords() {
        let mut a = Asm::new(2, vec![]);
        a.block_at[0] = 0;
        a.jump_to(1);
        a.branch_to(Cond::Ltu, R2, R3, 0);
        a.block_at[1] = a.code.len();
        a.finish().unwrap();
        // j .+10; clgrjl %r2, %r3, .-4
        assert_eq!(a.code, [0xa7, 0xf4, 0, 5, 0xec, 0x23, 0xff, 0xfe, 0x40, 0x65]);
    }

    #[test]
    fn far_jumps_ask_for_the_long_form() {
        let mut a = Asm::new(2, vec![]);
        a.jump_to(1);
        a.code.resize(70_000, 0);
        a.block_at[1] = a.code.len();
        assert_eq!(a.finish(), Err(vec![1]));
        let mut a = Asm::new(2, vec![1]);
        a.jump_to(1);
        a.code.resize(70_000, 0);
        a.block_at[1] = a.code.len();
        a.finish().unwrap();
        assert_eq!(a.code[..6], [0xc0, 0xf4, 0, 0, 0x88, 0xb8]);
    }

    /// A jump through a table, whose entries are the distances of the
    /// blocks from it, as llvm-mc encodes its instructions.
    #[test]
    fn tables_of_jumps() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            dynamic: false,
            outgoing: 0,
            spill_base: 0,
            saved_floats: vec![],
            first_saved: 6,
            size: 0,
            realign: false,
            bare: false,
        };
        let mut a = Asm::new(2, vec![]);
        a.emit(&Inst::TableJump { index: Reg::phys(3), table: 0, targets: [0, 1, 0].into() }, &frame, None);
        a.block_at[1] = a.code.len();
        a.finish().unwrap();
        // sllg %r13, %r3, 2; larl %r1, .+18; lgf %r13, 0(%r13,%r1); b
        // 0(%r13,%r1)
        assert_eq!(
            a.code[..22],
            [
                0xeb, 0xd3, 0x00, 0x02, 0x00, 0x0d, 0xc0, 0x10, 0x00, 0x00, 0x00, 0x09, 0xe3, 0xdd, 0x10, 0x00, 0x00,
                0x14, 0x47, 0xfd, 0x10, 0x00
            ]
        );
        // The table is on 4 bytes.
        assert_eq!(a.code.len(), 24 + 12);
        let table: Vec<i32> = a.code[24..].chunks(4).map(|w| i32::from_be_bytes(w.try_into().unwrap())).collect();
        assert_eq!(table, [-24, -2, -24]);
    }
}
