//! SPARC V9 machine instructions, and their encoding.
//!
//! Registers are numbered 0 to 31 for `%g0` to `%g7`, `%o0` to `%o7`, `%l0`
//! to `%l7` and `%i0` to `%i7`, and 32 to 63 for the float registers of 64
//! bits: 32 + n is `%d(2n)`, from `%d0` to `%d62`. An `f32` is in the first
//! half of its register, the single `%f(2n)`, which only `%d0` to `%d30`
//! have: the allocator gives no other, and the two beyond them that
//! pseudo-instructions use ([`FAT`] and [`FAT2`]) only hold doubles and
//! integers of 64 bits.
//!
//! `%g1`, `%g2` and `%g3` are the integer temporaries of
//! pseudo-instructions, `%g4` and `%g5` the registers for values in memory;
//! `%g6` and `%g7` belong to the system. `%o7` takes the address of a call.
//! Every function opens a register window (`save`): `%l0` to `%l7` and
//! `%i0` to `%i5` are its own, and nothing has to be saved in the frame.
//!
//! Every jump, call and return is followed by a `nop`: the instruction
//! after them runs before the jump is taken, and nothing else is put there
//! (but for the loads and stores at any address, below).
//! Comparisons are on 64 bits (`%xcc`). The condition codes live inside one
//! instruction.
//!
//! No instruction moves bits between an integer and a float register:
//! they go through a doubleword of the frame kept for that.
//!
//! The processor refuses a misaligned load or store (the system then stops
//! the program). Those the IR knows to be misaligned are split before
//! ([`ryvex_codegen::unaligned`]), into pieces that say they are aligned;
//! those that say nothing are taken to be aligned on their size, as clang
//! takes them: one instruction each. Those of 2, 4 and 8 bytes that only
//! hint their alignment ([`ryvex_ir::Function::hint`], the `memarg` of
//! WebAssembly) look at their address first, and go byte by byte when it
//! is not a multiple of their size, unless the selection knows it is one (a
//! slot of the frame, a data object of the module). The instruction for
//! the aligned address is the one after the branch that skips the bytes,
//! and runs only when the branch is taken: the one use made here of that
//! place.

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::CallSite;
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::ByteOrder;
use std::collections::BTreeMap;

pub const G0: u8 = 0;
/// The integer temporaries of pseudo-instructions, outside allocation.
pub const AT: u8 = 1;
pub const AT2: u8 = 2;
pub const AT3: u8 = 3;
pub const G4: u8 = 4;
pub const G5: u8 = 5;
pub const O0: u8 = 8;
pub const O1: u8 = 9;
pub const O2: u8 = 10;
pub const O5: u8 = 13;
pub const SP: u8 = 14;
pub const O7: u8 = 15;
pub const L0: u8 = 16;
/// `%l7`: the address of the global offset table in position-independent
/// code, as the SPARC conventions have it.
pub const GOT_POINTER: u8 = L0 + 7;
/// The symbol of the global offset table, which the linker defines.
pub const GOT_SYMBOL: &str = "_GLOBAL_OFFSET_TABLE_";
pub const I0: u8 = 24;
pub const I1: u8 = 25;
pub const I5: u8 = 29;
pub const FP: u8 = 30;
pub const I7: u8 = 31;
/// `%d0`; `D0 + n` is `%d(2n)`.
pub const D0: u8 = 32;
/// The float temporaries of pseudo-instructions, outside allocation:
/// `%d32` and `%d34`, which have no single half.
pub const FAT: u8 = D0 + 16;
pub const FAT2: u8 = D0 + 17;

/// The registers of the first six parameters, as the caller names them; the
/// callee finds them in `%i0` to `%i5`.
pub const INT_ARGS: [u8; 6] = [O0, O0 + 1, O0 + 2, O0 + 3, O0 + 4, O5];
/// The positions among the parameters whose floats are in registers: a
/// double at the position `n` in `%d(2n)`, a single in `%f(2n + 1)`.
pub const FLOAT_ARG_SLOTS: u32 = 16;
/// The first position whose float register is one of the two kept for
/// values in memory: a float there goes through its doubleword of the
/// parameters (see [`Inst::HomeArgs`]).
pub const LATE_FLOAT_ARG: u32 = 14;
/// The results a function may have in registers, each at its position
/// among them, as C returns a structure of doublewords: an integer among
/// the first six in the register of that number from `%o0` for the caller
/// (`%i0` for the callee), a float among the first fourteen in the float
/// register of that number, a single in its first half. C stops at four
/// doublewords; functions of the IR go on.
pub const INT_RESULTS: usize = 6;
pub const FLOAT_RESULTS: usize = LATE_FLOAT_ARG as usize;

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: `%g1` to `%g5`, `%o0` to `%o5`, `%o7`
/// and every float register. A system call is taken to overwrite them too.
pub const CALLER_SAVED: u128 = span(AT, G5) | span(O0, O5) | span(O7, O7) | span(D0, D0 + 31);

/// The numbers of the system calls of Linux.
pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_EXIT_GROUP: u32 = 188;
pub const SYS_NANOSLEEP: u32 = 249;
pub const SYS_CLOCK_GETTIME: u32 = 257;
pub const SYS_GETRANDOM: u32 = 347;

/// What is added to the stack and frame pointers to get the addresses they
/// stand for.
pub const BIAS: i32 = 2047;
/// Bytes at the bottom of a frame where the system saves the 16 registers
/// of the window when it needs it for another function.
pub const WINDOW: u32 = 128;
/// The least frame: the window, and the doublewords of the six parameters
/// a callee has in registers.
pub const MIN_FRAME: u32 = WINDOW + 8 * INT_ARGS.len() as u32;

/// Integer operations on two registers, or on a register and an immediate
/// of 13 signed bits (6 or 5 bits for the amount of a shift).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    /// The low 64 bits of the product.
    Mul,
    And,
    Or,
    Xor,
    /// Shifts on 64 bits, by the low 6 bits of the amount.
    Sllx,
    Srlx,
    Srax,
    /// Shifts by the low 5 bits of the amount. `Sll` shifts the 64 bits;
    /// `Srl` and `Sra` shift the low 32 and extend the result to 64 bits,
    /// with zeros or with the sign.
    Sll,
    Srl,
    Sra,
}

impl AluOp {
    /// The `op3` field, and for a shift whether it is on 64 bits.
    fn code(self) -> (u32, Option<bool>) {
        match self {
            AluOp::Add => (ADD, None),
            AluOp::Sub => (SUB, None),
            AluOp::Mul => (MULX, None),
            AluOp::And => (AND, None),
            AluOp::Or => (OR, None),
            AluOp::Xor => (XOR, None),
            AluOp::Sllx => (SLL, Some(true)),
            AluOp::Srlx => (SRL, Some(true)),
            AluOp::Srax => (SRA, Some(true)),
            AluOp::Sll => (SLL, Some(false)),
            AluOp::Srl => (SRL, Some(false)),
            AluOp::Sra => (SRA, Some(false)),
        }
    }

    /// The immediates the operation takes.
    pub fn immediates(self) -> std::ops::Range<i64> {
        match self.code().1 {
            None => -0x1000..0x1000,
            Some(true) => 0..64,
            Some(false) => 0..32,
        }
    }
}

/// What a load or a store moves: an integer register, the single half of a
/// float register, or the whole of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Int,
    Single,
    Double,
}

/// A load or a store, with an offset of 13 signed bits or in a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemOp {
    op3: u32,
    kind: Kind,
    bytes: i32,
}

impl MemOp {
    /// The bytes read or written.
    pub fn bytes(self) -> u32 {
        self.bytes as u32
    }
}

pub const LDUB: MemOp = MemOp { op3: 0x01, kind: Kind::Int, bytes: 1 };
pub const LDUH: MemOp = MemOp { op3: 0x02, kind: Kind::Int, bytes: 2 };
/// 32 bits, sign-extended.
pub const LDSW: MemOp = MemOp { op3: 0x08, kind: Kind::Int, bytes: 4 };
pub const LDX: MemOp = MemOp { op3: 0x0b, kind: Kind::Int, bytes: 8 };
pub const STB: MemOp = MemOp { op3: 0x05, kind: Kind::Int, bytes: 1 };
pub const STH: MemOp = MemOp { op3: 0x06, kind: Kind::Int, bytes: 2 };
pub const STW: MemOp = MemOp { op3: 0x04, kind: Kind::Int, bytes: 4 };
pub const STX: MemOp = MemOp { op3: 0x0e, kind: Kind::Int, bytes: 8 };
pub const LDF: MemOp = MemOp { op3: 0x20, kind: Kind::Single, bytes: 4 };
pub const LDDF: MemOp = MemOp { op3: 0x23, kind: Kind::Double, bytes: 8 };
pub const STF: MemOp = MemOp { op3: 0x24, kind: Kind::Single, bytes: 4 };
pub const STDF: MemOp = MemOp { op3: 0x27, kind: Kind::Double, bytes: 8 };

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

    /// The condition field of a branch, a conditional move or a trap.
    fn code(self) -> u32 {
        match self {
            Cond::Eq => 1,
            Cond::Ne => 9,
            Cond::Lt => 3,
            Cond::Ge => 11,
            Cond::Gt => 10,
            Cond::Le => 2,
            Cond::Ltu => 5,
            Cond::Geu => 13,
            Cond::Gtu => 12,
            Cond::Leu => 4,
        }
    }

    /// The immediates a comparison takes in place of a register: 13 signed
    /// bits, which an unsigned comparison reads extended to 64 bits as the
    /// register of the constant would hold it.
    pub fn immediates(self) -> std::ops::Range<i64> {
        -0x1000..0x1000
    }
}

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

impl FloatCond {
    /// The condition field of a conditional move on `%fcc0`.
    fn code(self) -> u32 {
        match self {
            FloatCond::Eq => 9,
            // Less, greater or unordered.
            FloatCond::Ne => 1,
            FloatCond::Lt => 4,
            FloatCond::Le => 13,
            FloatCond::Gt => 6,
            FloatCond::Ge => 11,
        }
    }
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
    /// of its caller (the first 6 are those of the integer registers).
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
    /// The immediate is among [`AluOp::immediates`].
    AluImm {
        op: AluOp,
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
    /// The low `bits` (1 to 63) of `src`, sign-extended to 64 bits.
    Sext {
        dst: Reg,
        src: Reg,
        bits: u32,
    },
    /// Any 64-bit constant, in up to 8 instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`; any offset (through `%g1` when it does not
    /// fit the instruction), and any address unless `aligned`.
    Load {
        op: MemOp,
        dst: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
    },
    Store {
        op: MemOp,
        src: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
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
    /// is written), above the window and the parameters of the callees,
    /// its address in `dst` aligned to `align` (16 at least). The frame is
    /// addressed from `%fp`, which the window keeps.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `dst = %sp`.
    ReadSp {
        dst: Reg,
    },
    /// `%sp = src`.
    WriteSp {
        src: Reg,
    },
    /// At the entry of a function: the floats that came in the registers
    /// kept for values in memory (the positions from [`LATE_FLOAT_ARG`]),
    /// each written to its doubleword of the parameters, where
    /// [`Inst::LoadFrame`] finds it.
    HomeArgs {
        floats: Vec<(u32, Width)>,
    },
    /// The address of a symbol, which is below 16 TiB; in
    /// position-independent code, read from its entry of the global offset
    /// table (`R_SPARC_GOT22`, `R_SPARC_GOT10`), whose address `%l7`
    /// holds.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `call`. `late` are the floats to read from their doublewords of the
    /// parameters into their registers first (see [`Inst::HomeArgs`]).
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        late: Vec<(u32, Width)>,
    },
    /// `jmpl` that leaves its address in `%o7`.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        late: Vec<(u32, Width)>,
    },
    /// The system call `nr`: arguments from `%o0`, the result in `%o0`,
    /// negative for an error.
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
    /// `base`. The index is below the length of the table.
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
    /// `ret` and `restore`: the window of the caller, and its stack.
    Ret {
        rets: Vec<Reg>,
    },
    /// `ta 5`.
    Trap,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in `%i0` and the selector in `%i1`, written into the
    /// window of the function: what was there is lost.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// Division or remainder on 64 bits with the checks of the IR: a zero
    /// divisor traps (the processor sees to it), and so does `min / -1`
    /// when `min` is given.
    Div {
        rem: bool,
        signed: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        min: Option<i64>,
    },
    /// 1 or 0: whether `a cond b`.
    SetCond {
        cond: Cond,
        dst: Reg,
        a: Reg,
        b: Rhs,
    },
    /// `dst = 0` if `cond` is zero, else unchanged.
    ZeroIfZero {
        dst: Reg,
        cond: Reg,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    FNeg {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    FSqrt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// A copy of the 64 bits of a float register, whatever it holds.
    FMov {
        dst: Reg,
        src: Reg,
    },
    /// An `f32` to the second half of the register `dst`, where the
    /// convention passes it.
    SingleToArg {
        dst: Reg,
        src: Reg,
    },
    /// An `f32` from the second half of the register `src`.
    SingleFromArg {
        dst: Reg,
        src: Reg,
    },
    /// `f32` to `f64`, or `f64` rounded to `f32`.
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// 1 or 0 in an integer register.
    FCmp {
        cond: FloatCond,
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

impl Inst {
    /// Whether it needs the frame of its function: a place there, the stack
    /// pointer, or the return address kept while a call writes %o7.
    pub fn framed(&self) -> bool {
        matches!(
            self,
            Inst::Load { op, aligned: false, .. } | Inst::Store { op, aligned: false, .. } if op.kind != Kind::Int
        ) || matches!(
            self,
            Inst::Slot { .. }
                | Inst::ArgAddr { .. }
                | Inst::LoadFrame { .. }
                | Inst::StoreFrame { .. }
                | Inst::StoreArg { .. }
                | Inst::StackAlloc { .. }
                | Inst::ReadSp { .. }
                | Inst::WriteSp { .. }
                | Inst::HomeArgs { .. }
                | Inst::MovIF { .. }
                | Inst::MovFI { .. }
                | Inst::CvtIF { .. }
                | Inst::FToI { .. }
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
            | Inst::Div { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::AluImm { dst, src, .. }
            | Inst::Neg { dst, src }
            | Inst::Not { dst, src }
            | Inst::Mov { dst, src }
            | Inst::Zext { dst, src, .. }
            | Inst::Sext { dst, src, .. }
            | Inst::FMov { dst, src }
            | Inst::SingleToArg { dst, src }
            | Inst::SingleFromArg { dst, src }
            | Inst::FNeg { dst, src, .. }
            | Inst::FSqrt { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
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
            | Inst::LoadFrame { dst, .. } => f(dst, Def),
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } => f(src, Use),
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
            Inst::CallReg { target, args, rets, .. } => {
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
            Inst::ZeroIfZero { dst, cond } => {
                f(cond, Use);
                f(dst, UseDef)
            }
            Inst::Ret { rets } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableBase { dst, .. } => f(dst, Def),
            Inst::TableJump { index, base, .. } => {
                f(index, Use);
                f(base, Use)
            }
            Inst::Jump { .. } | Inst::Trap | Inst::HomeArgs { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(I0), Def);
                f(&mut Reg::phys(I1), Def)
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

    /// `mov` or `sethi` alone.
    fn remat_single(&self) -> bool {
        let Inst::LoadImm { imm, .. } = *self else { return false };
        let x = imm as i64;
        fits13(x) || x >> 32 == 0 && x & 0x3ff == 0
    }

    fn clobbers(&self) -> u128 {
        match self {
            // The registers of the window are not in a `jmp_buf`: after a
            // `longjmp` they hold what they last held, for another value
            // since. What the second return reads is in the frame, in a
            // slot of its own.
            Inst::CallSym { sym, .. } if ryvex_ir::RETURNS_TWICE.contains(&sym.as_str()) => {
                CALLER_SAVED | span(L0, L0 + 7) | span(I0, I5)
            }
            Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Syscall { .. } => CALLER_SAVED,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated. Offsets are from the
/// address the frame pointer stands for (`%fp` + [`BIAS`]), which is that
/// of the frame of the caller: the values of the function are below it.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of the address of the frame has its
    /// address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    pub size: u32,
    /// The bytes above the stack pointer (+ the bias) for the window and
    /// the parameters of the callees: memory taken from the stack when the
    /// program runs is above them, a multiple of 16 in a function that
    /// takes some.
    pub callees: u32,
    /// Position-independent code ([`ryvex_codegen::pic`]): addresses are
    /// read from the global offset table, calls go through the PLT.
    pub pic: bool,
    /// No frame at all: nothing to keep there, no register to save, no call
    /// ([`Inst::framed`]).
    pub bare: bool,
}

impl Frame {
    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base - 8 * (i as i32 + 1),
            FrameRef::InArg(i) => arg_offset(i),
        }
    }
}

/// The doubleword at the top of a frame through which bits go between
/// integer and float registers, from the address of the frame.
pub const TRANSFER: i32 = -8;

/// The offset of a doubleword of parameters from the address of the frame
/// of the caller.
pub fn arg_offset(doubleword: u32) -> i32 {
    (WINDOW + 8 * doubleword) as i32
}

/// Where a value of the width `w` lies in the doubleword of a parameter at
/// `off`: an `f32` in its last four bytes.
fn in_doubleword(w: Width, off: i32) -> i32 {
    if w == Width::S { off + 4 } else { off }
}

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

/// The field of an integer register.
fn n(r: u8) -> u32 {
    debug_assert!(r < D0, "an integer register: {r}");
    r as u32
}

/// The field of a float register of 64 bits: its number without the bit of
/// weight 1, which that of weight 32 replaces.
fn nd(r: u8) -> u32 {
    debug_assert!((D0..D0 + 32).contains(&r), "a float register: {r}");
    let number = 2 * (r - D0) as u32;
    (number & 0x1e) | (number >> 5)
}

/// The field of the single in the first half of a float register.
fn ns(r: u8) -> u32 {
    assert!((D0..D0 + 16).contains(&r), "a float register with a single half: {r}");
    2 * (r - D0) as u32
}

/// The field of a float register that holds a single or a double.
fn nf(double: bool, r: u8) -> u32 {
    if double { nd(r) } else { ns(r) }
}

fn fits13(x: i64) -> bool {
    (-0x1000..0x1000).contains(&x)
}

/// An arithmetic instruction on two registers, by its `op3` and the fields
/// of its registers.
pub fn enc_rr(op3: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    0x8000_0000 | (rd << 25) | (op3 << 19) | (rs1 << 14) | rs2
}

/// An arithmetic instruction on a register and 13 signed bits.
pub fn enc_ri(op3: u32, rd: u32, rs1: u32, imm: i32) -> u32 {
    debug_assert!(fits13(imm as i64), "immediate {imm}");
    0x8000_0000 | (rd << 25) | (op3 << 19) | (rs1 << 14) | 0x2000 | (imm as u32 & 0x1fff)
}

/// `sethi`: 22 bits above 10 zeros, the upper half cleared.
pub fn sethi(rd: u8, imm22: u32) -> u32 {
    debug_assert!(imm22 < 1 << 22);
    (n(rd) << 25) | 0x0100_0000 | imm22
}

/// A float operation, of `op3` 0x34 (arithmetic) or 0x35 (comparisons and
/// conditional moves).
fn fpop(op3: u32, opf: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    0x8000_0000 | (rd << 25) | (op3 << 19) | (rs1 << 14) | (opf << 5) | rs2
}

/// A conditional move of a register or of 11 signed bits on `%xcc`
/// (`float` false) or `%fcc0`, without its source.
fn movcc(float: bool, cond: u32, rd: u8) -> u32 {
    0x8000_0000 | (n(rd) << 25) | (MOVCC << 19) | (cond << 14) | if float { 0 } else { 0x4_1000 }
}

/// A branch on `%xcc`, predicted taken, without its offset.
fn bp(cond: u32) -> u32 {
    (cond << 25) | 0x0068_0000
}

/// A branch on the contents of a register, predicted taken, without its
/// offset: `rcond` is 1 for zero, 3 for negative, 5 for not zero.
fn bpr(rcond: u32, rs1: u8) -> u32 {
    (rcond << 25) | 0x00c8_0000 | (n(rs1) << 14)
}

/// The jump `w` (`ba`, a branch on `%xcc` or on a register) with the
/// offset `off` in bytes: 22 bits of words for `ba`, 19 for the branches on
/// `%xcc`, 16 for those on a register.
pub fn with_offset(w: u32, off: i32) -> u32 {
    debug_assert!(off % 4 == 0, "offset {off}");
    let words = (off >> 2) as u32;
    match (w >> 22) & 7 {
        2 => (w & 0xffc0_0000) | (words & 0x3f_ffff),
        1 => (w & 0xfff8_0000) | (words & 0x7_ffff),
        _ => (w & 0xffcf_c000) | ((words & 0xc000) << 6) | (words & 0x3fff),
    }
}

const ADD: u32 = 0x00;
const AND: u32 = 0x01;
const OR: u32 = 0x02;
const XOR: u32 = 0x03;
const SUB: u32 = 0x04;
const XNOR: u32 = 0x07;
const MULX: u32 = 0x09;
const UDIVX: u32 = 0x0d;
const ANDCC: u32 = 0x11;
const ORCC: u32 = 0x12;
const SUBCC: u32 = 0x14;
const SLL: u32 = 0x25;
const SRL: u32 = 0x26;
const SRA: u32 = 0x27;
const MOVCC: u32 = 0x2c;
const SDIVX: u32 = 0x2d;
const MOVR: u32 = 0x2f;
const JMPL: u32 = 0x38;
const SAVE: u32 = 0x3c;
/// The bit of a shift that makes it one on 64 bits.
const SHIFT_X: u32 = 0x1000;
/// The conditions on the contents of a register.
const R_ZERO: u32 = 1;
const R_NEGATIVE: u32 = 3;
const R_NOT_ZERO: u32 = 5;
/// The conditions of an integer comparison the pseudo-instructions use.
const C_NE: u32 = 9;
const C_LT: u32 = 3;
const C_GT: u32 = 10;
const C_GTU: u32 = 12;
/// The carry is set.
const C_CS: u32 = 5;
/// The conditions of a float comparison the pseudo-instructions use.
const F_UNORDERED: u32 = 7;
const F_GE: u32 = 11;
/// The float operations, on singles: those on doubles are one more, but
/// for the conversions.
const FMOVS: u32 = 0x01;
const FMOVD: u32 = 0x02;
const FNEGS: u32 = 0x05;
const FSQRTS: u32 = 0x29;
const FADDS: u32 = 0x41;
const FSUBS: u32 = 0x45;
const FMULS: u32 = 0x49;
const FDIVS: u32 = 0x4d;
const FDTOX: u32 = 0x82;
const FXTOS: u32 = 0x84;
const FXTOD: u32 = 0x88;
const FDTOS: u32 = 0xc6;
const FSTOD: u32 = 0xc9;
const FCMPS: u32 = 0x51;
const FCMPD: u32 = 0x52;
/// `fmovrd`, without its condition.
const FMOVRD: u32 = 0x06;
const FPOP1: u32 = 0x34;
const FPOP2: u32 = 0x35;
pub const NOP: u32 = 0x0100_0000;
const BA: u32 = 0x1080_0000;
/// `be,a %xcc`, without its offset: when it is not taken, the instruction
/// that follows it does not run.
const BE_ANNUL: u32 = 0x2268_0000;
const CALL: u32 = 0x4000_0000;
/// `jmpl %i7 + 8, %g0`.
const RET: u32 = 0x81c7_e008;
/// `jmpl %o7 + 8, %g0`.
const RETL: u32 = 0x81c3_e008;
const RESTORE: u32 = 0x81e8_0000;
/// `rd %pc, %g1`.
const RD_PC: u32 = 0x8341_4000;
/// `ta 0x6d`: the system call of Linux on 64 bits.
pub const SYSCALL: u32 = 0x91d0_206d;
/// `ta 5`.
pub const TRAP: u32 = 0x91d0_2005;
/// `te %xcc, 5`: a trap when the comparison found equal.
const TRAP_IF_EQUAL: u32 = 0x83d0_3005;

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
    /// A conditional branch, ±1 MiB.
    B19,
    /// `ba`, ±8 MiB.
    B22,
    /// The address computed from that of the instruction, ±2 GiB.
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
/// alone, a `ba` alone. When one does not reach, [`Asm::finish`] says which,
/// and the function is written again with longer forms for those: an
/// inverted branch over a `ba`, then over a jump to an address computed
/// from that of the instruction.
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
    /// The offset in the code each [`Inst::TableBase`] is the address of.
    bases: BTreeMap<usize, usize>,
    /// Every call of the code, its delay slot included, with the block it
    /// unwinds to (by its index).
    pub calls: Vec<CallSite>,
}

impl Asm {
    pub fn new(blocks: usize, forms: Vec<u8>) -> Asm {
        Asm::with_first_form(blocks, forms, 0)
    }

    /// As [`Asm::new`], every jump between blocks starting in the form
    /// `first_form` (0, 1 or 2) rather than in the shortest.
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
            bases: BTreeMap::new(),
            calls: vec![],
        }
    }

    pub fn word(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_be_bytes())
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.code[at..at + 4].copy_from_slice(&w.to_be_bytes())
    }

    fn word_at(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.code[at..at + 4].try_into().expect("4 bytes"))
    }

    fn rr(&mut self, op3: u32, rd: u8, rs1: u8, rs2: u8) {
        self.word(enc_rr(op3, n(rd), n(rs1), n(rs2)))
    }

    fn ri(&mut self, op3: u32, rd: u8, rs1: u8, imm: i32) {
        self.word(enc_ri(op3, n(rd), n(rs1), imm))
    }

    pub fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        let (op3, x) = op.code();
        self.word(enc_rr(op3, n(rd), n(a), n(b)) | if x == Some(true) { SHIFT_X } else { 0 })
    }

    pub fn alu_imm(&mut self, op: AluOp, rd: u8, rs: u8, imm: i32) {
        assert!(op.immediates().contains(&(imm as i64)), "{op:?} with {imm}");
        let (op3, x) = op.code();
        self.word(enc_ri(op3, n(rd), n(rs), imm) | if x == Some(true) { SHIFT_X } else { 0 })
    }

    /// `mov`, which is `or %g0, rs, rd`.
    pub fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.rr(OR, rd, G0, rs)
        }
    }

    /// The 64 bits of a float register to another.
    fn fmovd(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.word(fpop(FPOP1, FMOVD, nd(rd), 0, nd(rs)))
        }
    }

    /// Any 64-bit constant into `rd`, without another register: 13 signed
    /// bits by `mov`, 32 bits by `sethi` and `or` (or `xor`, which sets the
    /// upper half of a negative one), a number that ends with zeros shifted
    /// into place, and beyond, the upper half followed by the lower one in
    /// three pieces.
    pub fn li(&mut self, rd: u8, x: i64) {
        if fits13(x) {
            return self.ri(OR, rd, G0, x as i32);
        }
        if x >> 32 == 0 {
            self.word(sethi(rd, (x >> 10) as u32));
            if x & 0x3ff != 0 {
                self.ri(OR, rd, rd, (x & 0x3ff) as i32);
            }
            return;
        }
        if x >> 31 == -1 {
            self.word(sethi(rd, (!x >> 10) as u32));
            return self.ri(XOR, rd, rd, ((x & 0x3ff) | -0x400) as i32);
        }
        let zeros = x.trailing_zeros();
        let rest = x >> zeros;
        if zeros > 0 && (rest >> 32 == 0 || rest >> 31 == -1) {
            self.li(rd, rest);
            return self.alu_imm(AluOp::Sllx, rd, rd, zeros as i32);
        }
        self.li(rd, x >> 32);
        let low = x as u32;
        let mut shift = 0;
        for (bits, piece) in [(12, low >> 20), (12, (low >> 8) & 0xfff), (8, low & 0xff)] {
            shift += bits;
            if piece != 0 {
                self.alu_imm(AluOp::Sllx, rd, rd, shift);
                self.ri(OR, rd, rd, piece as i32);
                shift = 0;
            }
        }
        if shift != 0 {
            self.alu_imm(AluOp::Sllx, rd, rd, shift);
        }
    }

    /// A load or a store of `reg` at `base + off`. An offset the instruction
    /// does not take goes through `%g1`.
    fn mem(&mut self, op: MemOp, reg: u8, base: u8, off: i32) {
        let rd = match op.kind {
            Kind::Int => n(reg),
            Kind::Single => ns(reg),
            Kind::Double => nd(reg),
        };
        let w = 0xc000_0000 | (rd << 25) | (op.op3 << 19) | (n(base) << 14);
        if fits13(off as i64) {
            return self.word(w | 0x2000 | (off as u32 & 0x1fff));
        }
        debug_assert!(reg != AT && base != AT);
        self.li(AT, off as i64);
        self.word(w | n(AT))
    }

    /// A load of 2, 4 or 8 bytes at any address: the instruction itself
    /// when the address is a multiple of the size, else the bytes one by
    /// one, the first of the most weight.
    fn load_any(&mut self, op: MemOp, reg: u8, base: u8, off: i32) {
        self.add_off(AT, base, off);
        self.ri(ANDCC, G0, AT, op.bytes - 1);
        let done = self.code.len();
        self.word(BE_ANNUL);
        self.mem(op, reg, AT, 0);
        let (value, byte) = if op.kind == Kind::Int { (reg, AT2) } else { (AT2, AT3) };
        self.mem(LDUB, value, AT, 0);
        for i in 1..op.bytes {
            self.mem(LDUB, byte, AT, i);
            self.alu_imm(AluOp::Sllx, value, value, 8);
            self.rr(OR, value, value, byte);
        }
        match op.kind {
            Kind::Int if op == LDSW => self.sext(reg, reg, 32),
            Kind::Int => {}
            Kind::Single => {
                self.mem(STW, value, FP, BIAS + TRANSFER);
                self.mem(LDF, reg, FP, BIAS + TRANSFER);
            }
            Kind::Double => self.int_to_float_reg(reg, value),
        }
        self.here(done);
    }

    /// A store of 2, 4 or 8 bytes at any address, as [`Asm::load_any`].
    fn store_any(&mut self, op: MemOp, reg: u8, base: u8, off: i32) {
        self.add_off(AT, base, off);
        self.ri(ANDCC, G0, AT, op.bytes - 1);
        let done = self.code.len();
        self.word(BE_ANNUL);
        self.mem(op, reg, AT, 0);
        let value = match op.kind {
            Kind::Int => reg,
            Kind::Single => {
                self.mem(STF, reg, FP, BIAS + TRANSFER);
                self.mem(LDSW, AT3, FP, BIAS + TRANSFER);
                AT3
            }
            Kind::Double => {
                self.float_to_int_reg(AT3, reg);
                AT3
            }
        };
        for i in 0..op.bytes - 1 {
            self.alu_imm(AluOp::Srlx, AT2, value, 8 * (op.bytes - 1 - i));
            self.mem(STB, AT2, AT, i);
        }
        self.mem(STB, value, AT, op.bytes - 1);
        self.here(done);
    }

    /// A single in the second half of a float register, read or written at
    /// `base + off`, which fits the instruction.
    fn mem_odd_single(&mut self, op: MemOp, reg: u8, base: u8, off: i32) {
        debug_assert!(fits13(off as i64));
        self.word(
            0xc000_0000 | ((ns(reg) + 1) << 25) | (op.op3 << 19) | (n(base) << 14) | 0x2000 | (off as u32 & 0x1fff),
        )
    }

    /// `rd = base + off`, for any offset; `base` is not `%g1`.
    fn add_off(&mut self, rd: u8, base: u8, off: i32) {
        if fits13(off as i64) {
            self.ri(ADD, rd, base, off)
        } else {
            debug_assert!(base != AT);
            self.li(AT, off as i64);
            self.rr(ADD, rd, base, AT)
        }
    }

    pub fn load_w(&mut self, w: Width, rd: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => LDX,
            Width::S => LDF,
            Width::D => LDDF,
        };
        self.mem(op, rd, base, off)
    }

    pub fn store_w(&mut self, w: Width, rs: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => STX,
            Width::S => STF,
            Width::D => STDF,
        };
        self.mem(op, rs, base, off)
    }

    /// The entry of a function: a new window, and a frame of `size` bytes
    /// below that of the caller.
    pub fn prologue(&mut self, frame: &Frame) {
        let size = frame.size as i64;
        if fits13(-size) {
            self.ri(SAVE, SP, SP, -size as i32)
        } else {
            self.li(AT, -size);
            self.rr(SAVE, SP, SP, AT)
        }
    }

    /// `%l7` = the address of the global offset table, as clang computes
    /// it: a `call` to the instruction after its delay slot, which leaves
    /// its own address in `%o7`, the distance from it to the table in
    /// `%l7` (`R_SPARC_PC22` and `R_SPARC_PC10`, each against
    /// `_GLOBAL_OFFSET_TABLE_` plus its distance from the `call`), then the
    /// sum.
    pub fn got_pointer(&mut self) {
        let at = self.code.len() as u32;
        self.word(CALL | 2);
        for (offset, kind) in [(at + 4, RelocKind::SparcPc22), (at + 8, RelocKind::SparcPc10)] {
            let symbol = GOT_SYMBOL.into();
            self.relocs.push(CodeReloc { offset, kind, symbol, addend: (offset - at) as i64 });
        }
        self.word(sethi(GOT_POINTER, 0));
        self.ri(OR, GOT_POINTER, GOT_POINTER, 0);
        self.rr(ADD, GOT_POINTER, GOT_POINTER, O7);
    }

    /// `call` to a symbol, and the `nop` that follows it.
    pub fn call(&mut self, sym: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::SparcCall30, symbol: sym.into(), addend: 0 });
        self.word(CALL);
        self.word(NOP)
    }

    /// The system call whose number is `nr`; an error comes as its positive
    /// number with the carry set, and leaves as a negative number.
    pub fn syscall(&mut self, nr: u32) {
        self.li(AT, nr as i64);
        self.word(SYSCALL);
        self.rr(SUB, AT, G0, O0);
        self.word(movcc(false, C_CS, O0) | n(AT));
    }

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(self.first_form);
        }
        (self.forms[site], site)
    }

    /// A jump of any length: the address of its first instruction plus
    /// what separates it from the target, through `%g1` and `%g2`.
    fn far_jump(&mut self, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Far, target, site });
        self.word(RD_PC);
        self.word(sethi(AT2, 0));
        self.ri(OR, AT2, AT2, 0);
        // The 32 bits of the distance, extended with their sign.
        self.alu_imm(AluOp::Sra, AT2, AT2, 0);
        self.rr(JMPL, G0, AT, AT2);
        self.word(NOP);
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B22, target, site });
            self.word(BA);
            self.word(NOP);
        } else {
            self.far_jump(target, site)
        }
    }

    /// To `target` when the last comparison found `cond`.
    fn branch_to(&mut self, cond: Cond, target: usize) {
        let (form, site) = self.next_form();
        match form {
            0 => {
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B19, target, site });
                self.word(bp(cond.code()));
                self.word(NOP);
            }
            1 => {
                self.word(with_offset(bp(cond.invert().code()), 16));
                self.word(NOP);
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B22, target, site });
                self.word(BA);
                self.word(NOP);
            }
            _ => {
                self.word(with_offset(bp(cond.invert().code()), 8 + FAR_JUMP));
                self.word(NOP);
                self.far_jump(target, site)
            }
        }
    }

    /// A forward jump inside a pseudo-instruction, `w` without its offset,
    /// and the `nop` that follows it: gives where to patch it.
    fn forward(&mut self, w: u32) -> usize {
        self.word(w);
        self.word(NOP);
        self.code.len() - 8
    }

    /// The target of a forward jump is here.
    fn here(&mut self, at: usize) {
        let off = (self.code.len() - at) as i32;
        self.patch(at, with_offset(self.word_at(at), off));
    }

    /// The low `bits` of `rs`, the others cleared, into `rd`.
    fn zext(&mut self, rd: u8, rs: u8, bits: u32) {
        debug_assert!((1..64).contains(&bits));
        match bits {
            1..=12 => self.ri(AND, rd, rs, (1 << bits) - 1),
            32 => self.alu_imm(AluOp::Srl, rd, rs, 0),
            _ => {
                self.alu_imm(AluOp::Sllx, rd, rs, 64 - bits as i32);
                self.alu_imm(AluOp::Srlx, rd, rd, 64 - bits as i32)
            }
        }
    }

    /// The low `bits` of `rs`, sign-extended, into `rd`.
    fn sext(&mut self, rd: u8, rs: u8, bits: u32) {
        debug_assert!((1..64).contains(&bits));
        if bits == 32 {
            return self.alu_imm(AluOp::Sra, rd, rs, 0);
        }
        self.alu_imm(AluOp::Sllx, rd, rs, 64 - bits as i32);
        self.alu_imm(AluOp::Srax, rd, rd, 64 - bits as i32)
    }

    /// Compares `a` with `b` into `%xcc`.
    fn cmp(&mut self, cond: Cond, a: u8, b: &Rhs) {
        match *b {
            Rhs::Reg(b) => self.rr(SUBCC, G0, a, b.num()),
            Rhs::Imm(k) => {
                assert!(cond.immediates().contains(&(k as i64)), "{cond:?} with {k}");
                self.ri(SUBCC, G0, a, k)
            }
        }
    }

    /// 1 into `rd` if the last comparison (of floats when `float`) found
    /// the condition of code `cond`, else 0.
    fn set_flag(&mut self, float: bool, cond: u32, rd: u8) {
        self.ri(OR, rd, G0, 0);
        self.word(movcc(float, cond, rd) | 0x2000 | 1);
    }

    /// `rd = rs` if the last comparison found the condition of code `cond`.
    fn mov_if(&mut self, float: bool, cond: u32, rd: u8, rs: u8) {
        self.word(movcc(float, cond, rd) | n(rs))
    }

    /// `rd = rs` if `test` is as `rcond` says.
    fn mov_if_reg(&mut self, rcond: u32, test: u8, rd: u8, rs: u8) {
        self.word(enc_rr(MOVR, n(rd), n(test), n(rs)) | (rcond << 10))
    }

    /// The 64 bits of the integer register `rs` into the float register `rd`.
    fn int_to_float_reg(&mut self, rd: u8, rs: u8) {
        self.mem(STX, rs, FP, BIAS + TRANSFER);
        self.mem(LDDF, rd, FP, BIAS + TRANSFER);
    }

    /// The 64 bits of the float register `rs` into the integer register `rd`.
    fn float_to_int_reg(&mut self, rd: u8, rs: u8) {
        self.mem(STDF, rs, FP, BIAS + TRANSFER);
        self.mem(LDX, rd, FP, BIAS + TRANSFER);
    }

    /// The floats of the parameters that go through their doublewords: from
    /// the doublewords at `base` to the registers (`load`), or back.
    fn late_floats(&mut self, load: bool, floats: &[(u32, Width)], base: u8) {
        for &(position, w) in floats {
            let reg = D0 + position as u8;
            let off = BIAS + arg_offset(position);
            match (w, load) {
                (Width::S, true) => self.mem_odd_single(LDF, reg, base, off + 4),
                (Width::S, false) => self.mem_odd_single(STF, reg, base, off + 4),
                (_, true) => self.mem(LDDF, reg, base, off),
                (_, false) => self.mem(STDF, reg, base, off),
            }
        }
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AluImm { op, dst, src, imm } => self.alu_imm(*op, r(dst), r(src), *imm),
            Inst::Neg { dst, src } => self.rr(SUB, r(dst), G0, r(src)),
            Inst::Not { dst, src } => self.rr(XNOR, r(dst), r(src), G0),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::Zext { dst, src, bits } => self.zext(r(dst), r(src), *bits),
            Inst::Sext { dst, src, bits } => self.sext(r(dst), r(src), *bits),
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off, aligned } => {
                if *aligned || op.bytes == 1 {
                    self.mem(*op, r(dst), r(base), *off)
                } else {
                    self.load_any(*op, r(dst), r(base), *off)
                }
            }
            Inst::Store { op, src, base, off, aligned } => {
                if *aligned || op.bytes == 1 {
                    self.mem(*op, r(src), r(base), *off)
                } else {
                    self.store_any(*op, r(src), r(base), *off)
                }
            }
            Inst::Slot { dst, slot, size } if frame.slot_places[*slot as usize].round != 0 => {
                // Zeros in all the bytes the frame keeps for it, its address
                // rounded in them.
                let Place { round, bias, .. } = frame.slot_places[*slot as usize];
                let d = r(dst);
                self.slot(d, frame.offset(FrameRef::Slot(*slot)), *size + bias);
                self.add_off(d, d, bias as i32);
                self.li(AT, -(round as i64));
                self.alu(AluOp::And, d, d, AT);
            }
            Inst::Slot { dst, slot, size } => self.slot(r(dst), frame.offset(FrameRef::Slot(*slot)), *size),
            Inst::ArgAddr { dst, at } => self.slot(r(dst), frame.offset(FrameRef::InArg(*at)), 0),
            Inst::LoadFrame { w, dst, at } => {
                let off = match at {
                    FrameRef::InArg(_) => in_doubleword(*w, frame.offset(*at)),
                    _ => frame.offset(*at),
                };
                self.load_w(*w, r(dst), FP, BIAS + off)
            }
            Inst::StoreFrame { w, src, at } => self.store_w(*w, r(src), FP, BIAS + frame.offset(*at)),
            Inst::StoreArg { w, src, at } => self.store_w(*w, r(src), SP, BIAS + in_doubleword(*w, arg_offset(*at))),
            Inst::StackAlloc { size, align, dst } => {
                // `%sp` stays 2047 below a multiple of 16, a window above it.
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(16) as i32;
                self.add_off(n, n, 15 + extra);
                self.alu_imm(AluOp::And, n, n, -16);
                self.alu(AluOp::Sub, SP, SP, n);
                self.add_off(d, SP, BIAS + frame.callees as i32);
                if *align > 16 {
                    self.add_off(d, d, *align as i32 - 1);
                    self.li(AT, -(*align as i64));
                    self.alu(AluOp::And, d, d, AT);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => self.mv(SP, r(src)),
            Inst::HomeArgs { floats } => self.late_floats(false, floats, FP),
            Inst::LeaSym { dst, sym } if frame.pic => {
                let (d, at) = (r(dst), self.code.len() as u32);
                for (offset, kind) in [(at, RelocKind::SparcGot22), (at + 4, RelocKind::SparcGot10)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(sethi(d, 0));
                self.ri(OR, d, d, 0);
                // ldx [%l7 + d], d
                self.word(0xc000_0000 | (n(d) << 25) | (LDX.op3 << 19) | (n(GOT_POINTER) << 14) | n(d));
            }
            Inst::LeaSym { dst, sym } => {
                let d = r(dst);
                let at = self.code.len() as u32;
                for (offset, kind) in
                    [(at, RelocKind::SparcH44), (at + 4, RelocKind::SparcM44), (at + 12, RelocKind::SparcL44)]
                {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(sethi(d, 0));
                self.ri(OR, d, d, 0);
                self.alu_imm(AluOp::Sllx, d, d, 12);
                self.ri(OR, d, d, 0);
            }
            Inst::CallSym { sym, late, .. } => {
                self.late_floats(true, late, SP);
                let at = self.code.len() as u32;
                if frame.pic {
                    // Through the PLT of a module of position.
                    let symbol = sym.clone();
                    self.relocs.push(CodeReloc { offset: at, kind: RelocKind::SparcWplt30, symbol, addend: 0 });
                    self.word(CALL);
                    self.word(NOP);
                } else {
                    self.call(sym);
                }
                self.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::CallReg { target, late, .. } => {
                self.late_floats(true, late, SP);
                let at = self.code.len() as u32;
                self.rr(JMPL, O7, r(target), G0);
                self.word(NOP);
                self.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { nr, .. } => self.syscall(*nr),
            Inst::TableBase { dst, number } => {
                // Some processors take many cycles to give it: not at each
                // turn of a loop.
                self.bases.insert(*number, self.code.len());
                self.word((RD_PC & !(31 << 25)) | (n(r(dst)) << 25));
            }
            Inst::TableJump { index, base, from, table, targets } => {
                // The entries and the table are counted from the base:
                // `sllx`, `add`, `ldsw`, `jmpl`.
                self.tables.jump(*table, targets, Some(self.bases[from]));
                let (form, site) = self.next_form();
                self.alu_imm(AluOp::Sllx, AT, r(index), 2);
                self.alu(AluOp::Add, AT, AT, r(base));
                let kind = if form == 0 {
                    FixKind::Table
                } else {
                    self.word(sethi(AT2, 0));
                    self.alu(AluOp::Add, AT, AT, AT2);
                    FixKind::FarTable
                };
                self.fixups.push(Fixup { at: self.code.len(), kind, target: *table, site });
                self.mem(LDSW, AT, AT, 0);
                self.rr(JMPL, G0, AT, r(base));
                self.word(NOP);
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => {
                self.cmp(*cond, r(a), b);
                self.branch_to(*cond, *target)
            }
            Inst::Ret { .. } if frame.bare => {
                self.word(RETL);
                self.word(NOP);
            }
            Inst::Ret { .. } => {
                self.word(RET);
                self.word(RESTORE);
            }
            Inst::Trap => self.word(TRAP),
            Inst::Div { rem, signed, dst, a, b, min } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                // The overflow of `min / -1`: zero when the divisor is -1
                // and the dividend `min`.
                if let Some(min) = min {
                    self.rr(XNOR, AT, b, G0);
                    self.li(AT2, *min);
                    self.rr(XOR, AT2, a, AT2);
                    self.rr(ORCC, G0, AT, AT2);
                    self.word(TRAP_IF_EQUAL);
                }
                let div = if *signed { SDIVX } else { UDIVX };
                if *rem {
                    self.rr(div, AT, a, b);
                    self.rr(MULX, AT, AT, b);
                    self.rr(SUB, d, a, AT);
                } else {
                    self.rr(div, d, a, b);
                }
            }
            Inst::SetCond { cond, dst, a, b } => {
                self.cmp(*cond, r(a), b);
                self.set_flag(false, cond.code(), r(dst))
            }
            Inst::ZeroIfZero { dst, cond } => self.mov_if_reg(R_ZERO, r(cond), r(dst), G0),
            Inst::FAlu { op, double, dst, a, b } => {
                let opf = match op {
                    FOp::Add => FADDS,
                    FOp::Sub => FSUBS,
                    FOp::Mul => FMULS,
                    FOp::Div => FDIVS,
                } + *double as u32;
                self.word(fpop(FPOP1, opf, nf(*double, r(dst)), nf(*double, r(a)), nf(*double, r(b))))
            }
            Inst::FNeg { double, dst, src } => {
                self.word(fpop(FPOP1, FNEGS + *double as u32, nf(*double, r(dst)), 0, nf(*double, r(src))))
            }
            Inst::FSqrt { double, dst, src } => {
                self.word(fpop(FPOP1, FSQRTS + *double as u32, nf(*double, r(dst)), 0, nf(*double, r(src))))
            }
            Inst::FMov { dst, src } => self.fmovd(r(dst), r(src)),
            Inst::SingleToArg { dst, src } => self.word(fpop(FPOP1, FMOVS, ns(r(dst)) + 1, 0, ns(r(src)))),
            Inst::SingleFromArg { dst, src } => self.word(fpop(FPOP1, FMOVS, ns(r(dst)), 0, ns(r(src)) + 1)),
            Inst::CvtFF { to_double, dst, src } => self.word(if *to_double {
                fpop(FPOP1, FSTOD, nd(r(dst)), 0, ns(r(src)))
            } else {
                fpop(FPOP1, FDTOS, ns(r(dst)), 0, nd(r(src)))
            }),
            Inst::FCmp { cond, double, dst, a, b } => {
                let opf = if *double { FCMPD } else { FCMPS };
                self.word(fpop(FPOP2, opf, 0, nf(*double, r(a)), nf(*double, r(b))));
                self.set_flag(true, cond.code(), r(dst))
            }
            Inst::CvtIF { double, unsigned, dst, src } => {
                let (d, s) = (r(dst), r(src));
                let convert = |asm: &mut Asm, from: u8| {
                    asm.int_to_float_reg(FAT, from);
                    let opf = if *double { FXTOD } else { FXTOS };
                    asm.word(fpop(FPOP1, opf, nf(*double, d), 0, nd(FAT)));
                };
                if !*unsigned {
                    return convert(self, s);
                }
                // A number from 2^63 up is negative as a signed one: half of
                // it is converted (its last bit kept for the rounding),
                // then doubled.
                let large = self.forward(bpr(R_NEGATIVE, s));
                convert(self, s);
                let done = self.forward(BA);
                self.here(large);
                self.alu_imm(AluOp::Srlx, AT, s, 1);
                self.ri(AND, AT2, s, 1);
                self.rr(OR, AT, AT, AT2);
                convert(self, AT);
                let field = nf(*double, d);
                self.word(fpop(FPOP1, FADDS + *double as u32, field, field, field));
                self.here(done);
            }
            Inst::MovIF { double, dst, src } => {
                if *double {
                    self.int_to_float_reg(r(dst), r(src))
                } else {
                    self.mem(STW, r(src), FP, BIAS + TRANSFER);
                    self.mem(LDF, r(dst), FP, BIAS + TRANSFER);
                }
            }
            Inst::MovFI { double, dst, src } => {
                if *double {
                    self.float_to_int_reg(r(dst), r(src))
                } else {
                    self.mem(STF, r(src), FP, BIAS + TRANSFER);
                    self.mem(LDSW, r(dst), FP, BIAS + TRANSFER);
                }
            }
            Inst::FToI { double, signed, bits, dst, src } => self.f_to_i(*double, *signed, *bits, r(dst), r(src)),
            Inst::FSelect { dst, cond, a, b } => {
                let (d, c, a, b) = (r(dst), r(cond), r(a), r(b));
                let fmovr = |rcond: u32, rd: u8, rs: u8| fpop(FPOP2, FMOVRD, nd(rd), n(c), nd(rs)) | (rcond << 10);
                if d == a {
                    self.word(fmovr(R_ZERO, d, b))
                } else {
                    self.fmovd(d, b);
                    self.word(fmovr(R_NOT_ZERO, d, a))
                }
            }
        }
    }

    /// The address of a slot of `size` bytes at `off` from the address of
    /// the frame into `rd`, after zeros in the slot, which [`slot_align`]
    /// aligned for these stores: 8 bytes at a time, in a loop beyond a few,
    /// then 4, 2 and 1.
    fn slot(&mut self, rd: u8, off: i32, size: u32) {
        self.add_off(rd, FP, BIAS + off);
        let words = (size / 8) as i32;
        if words > 8 {
            // From the last doubleword down to the first.
            self.li(AT, 8 * words as i64);
            let head = self.code.len();
            self.ri(SUBCC, AT, AT, 8);
            self.word(0xc000_0000 | (STX.op3 << 19) | (n(rd) << 14) | n(AT));
            let back = head as i32 - self.code.len() as i32;
            self.word(with_offset(bp(C_NE), back));
            self.word(NOP);
        } else {
            for i in 0..words {
                self.mem(STX, G0, rd, 8 * i);
            }
        }
        let mut at = 8 * words;
        for (bytes, op) in [(4, STW), (2, STH), (1, STB)] {
            if size & bytes != 0 {
                self.mem(op, G0, rd, at);
                at += bytes as i32;
            }
        }
    }

    /// Float to integer. The conversion to 64 bits rounds towards zero and
    /// gives the nearest integer for what is beyond them; the smaller types
    /// are clamped from its result, and what is not a number gives 0. A
    /// single is converted as the double it is equal to.
    fn f_to_i(&mut self, double: bool, signed: bool, bits: u32, dst: u8, src: u8) {
        let s = if double {
            src
        } else {
            self.word(fpop(FPOP1, FSTOD, nd(FAT), 0, ns(src)));
            FAT
        };
        if !signed && bits == 64 {
            // From 2^63 up, 2^63 less converted, then added to the integer:
            // one conversion whatever the number, and a difference that is
            // exact, as the other conversion or a difference below 2^63
            // would raise exceptions for a number the type holds.
            self.li(AT, 0x43e0_0000_0000_0000);
            self.int_to_float_reg(FAT2, AT);
            self.word(fpop(FPOP2, FCMPD, 0, nd(s), nd(FAT2)));
            self.mv(AT2, G0);
            self.mov_if(true, F_GE, AT2, AT);
            self.int_to_float_reg(FAT2, AT2);
            self.word(fpop(FPOP1, FSUBS + 1, nd(FAT2), nd(s), nd(FAT2)));
            self.word(fpop(FPOP1, FDTOX, nd(FAT2), 0, nd(FAT2)));
        } else {
            self.word(fpop(FPOP1, FDTOX, nd(FAT2), 0, nd(s)));
        }
        self.float_to_int_reg(dst, FAT2);
        if !signed {
            // Nothing below zero.
            self.mov_if_reg(R_NEGATIVE, dst, dst, G0);
        }
        if !signed && bits == 64 {
            self.li(AT, i64::MIN);
            self.rr(OR, AT, dst, AT);
            self.mov_if(true, F_GE, dst, AT);
        } else {
            self.word(fpop(FPOP2, FCMPD, 0, nd(s), nd(s)));
        }
        self.mov_if(true, F_UNORDERED, dst, G0);
        if bits == 64 {
            return;
        }
        let (min, max) =
            if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, (1i64 << bits) - 1) };
        self.li(AT, max);
        self.rr(SUBCC, G0, dst, AT);
        self.mov_if(false, if signed { C_GT } else { C_GTU }, dst, AT);
        if signed {
            self.li(AT, min);
            self.rr(SUBCC, G0, dst, AT);
            self.mov_if(false, C_LT, dst, AT);
        }
        // The form of the type: the small ones zero-extended, 32 bits
        // sign-extended.
        match (signed, bits) {
            (true, 8 | 16) => self.zext(dst, dst, bits),
            (false, 32) => self.sext(dst, dst, 32),
            _ => {}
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
                FixKind::B19 => (-(1 << 20)..(1 << 20)).contains(&rel),
                FixKind::B22 => (-(1 << 23)..(1 << 23)).contains(&rel),
                FixKind::Far => i32::try_from(rel).is_ok(),
                FixKind::Table => fits13(rel),
                FixKind::FarTable => i32::try_from(rel).is_ok(),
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
                FixKind::B19 | FixKind::B22 => self.patch(at, with_offset(self.word_at(at), rel as i32)),
                FixKind::Far => {
                    // From the first instruction, whose address `%g1` holds.
                    let rel = rel as u32;
                    self.patch(at + 4, sethi(AT2, rel >> 10));
                    self.patch(at + 8, enc_ri(OR, n(AT2), n(AT2), (rel & 0x3ff) as i32));
                }
                FixKind::Table => self.patch(at, self.word_at(at) | (rel as u32 & 0x1fff)),
                FixKind::FarTable => {
                    // The tables are after the code: no sign.
                    self.patch(at - 8, sethi(AT2, rel as u32 >> 10));
                    self.patch(at, self.word_at(at) | (rel as u32 & 0x3ff));
                }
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
    fn jump_offsets_round_trip() {
        for off in [-(1 << 20), -4096, -4, 0, 4, 4096, (1 << 20) - 4] {
            let w = with_offset(bp(C_NE), off);
            assert_eq!(((w & 0x7_ffff) << 13) as i32 >> 11, off);
            assert_eq!(w & 0xfff8_0000, bp(C_NE));
        }
        for off in [-(1 << 23), -(1 << 20) - 4, -4, 0, 4, 1 << 20, (1 << 23) - 4] {
            let w = with_offset(BA, off);
            assert_eq!(((w & 0x3f_ffff) << 10) as i32 >> 8, off);
            assert_eq!(w & 0xffc0_0000, BA);
        }
        for off in [-(1 << 17), -4, 0, 4, 60, (1 << 17) - 4] {
            let w = with_offset(bpr(R_NEGATIVE, O1), off);
            let words = ((w >> 6) & 0xc000) | (w & 0x3fff);
            assert_eq!(((words << 16) as i32) >> 14, off);
            assert_eq!(w & 0xffcf_c000, bpr(R_NEGATIVE, O1));
        }
    }

    /// Runs `mov`, `sethi`, `or`, `xor` and `sllx` of [`Asm::li`] on one
    /// register.
    fn run(code: &[u8]) -> i64 {
        let mut x = 0i64;
        for w in code.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())) {
            let imm = (((w & 0x1fff) << 19) as i32 >> 19) as i64;
            x = match (w >> 30, (w >> 19) & 0x3f) {
                (0, _) => ((w & 0x3f_ffff) as i64) << 10,
                (2, OR) if (w >> 14) & 31 == 0 => imm,
                (2, OR) => x | imm,
                (2, XOR) => x ^ imm,
                (2, SLL) => x << (w & 63),
                _ => panic!("unexpected {w:#x}"),
            };
        }
        x
    }

    #[test]
    fn constants_of_every_size() {
        let mut values =
            vec![0i64, 1, -1, 0xfff, -0x1000, 0x1000, -0x1001, 0xffff, 0x1_0000, 0x7fff_ffff, -0x8000_0000];
        values.extend([0x8000_0000, 0xffff_ffff, 0x1234_5678_9abc_def0, i64::MIN, i64::MAX, 0x0000_7fff_ffff_8000]);
        values.extend([0x43e0_0000_0000_0000, 0x5f00_0000, 0xffff_ffff_0000_0000u64 as i64, 0x0000_0001_0000_0000]);
        values.extend([0x7ff0_0000_8000_0000, 0x0000_8000_0000_0000, 0xffff_8000_0000_ffffu64 as i64]);
        values.extend([-0x8000_0001, 0x1_0000_0001, -0x1_0000_0000, 0x0010_0000_0000_0100, 0x00ff_0000_00ff_0000]);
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
            for rd in [AT, O0] {
                let mut asm = Asm::new(0, vec![]);
                asm.li(rd, x);
                assert!(asm.code.len() <= 32, "{x:#x}");
                assert_eq!(run(&asm.code), x, "{x:#x}");
            }
        }
    }

    /// A jump that does not reach its block takes its next form, up to
    /// the one that reaches anywhere.
    #[test]
    fn jumps_grow_to_the_form_that_reaches() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: TRANSFER,
            size: MIN_FRAME,
            callees: MIN_FRAME,
            pic: false,
            bare: false,
        };
        let far = 9 << 20;
        let branch = Inst::Branch { cond: Cond::Lt, a: Reg::phys(O0), b: Rhs::Imm(0), target: 1 };
        let mut forms = vec![];
        let mut sizes = vec![];
        let asm = loop {
            let mut asm = Asm::new(2, forms);
            asm.emit(&branch, &frame, None);
            asm.emit(&Inst::Jump { target: 1 }, &frame, None);
            sizes.push(asm.code.len());
            asm.block_at[1] = far;
            match asm.finish() {
                Ok(()) => break asm,
                Err(longer) => forms = longer,
            }
        };
        // A branch, then one over a `ba`, then over a far jump; a `ba`,
        // then a far jump.
        assert_eq!(sizes, [12 + 8, 20 + 24, 36 + 24]);
        assert_eq!(asm.forms, [2, 1]);
        for at in [12, 36] {
            assert_eq!(asm.word_at(at), RD_PC);
            let distance = ((asm.word_at(at + 4) & 0x3f_ffff) << 10) | (asm.word_at(at + 8) & 0x3ff);
            assert_eq!(distance as usize, far - at);
        }
    }

    /// The fields of the float registers: a double beyond `%d30` has the
    /// bit of weight 32 of its number in the bit of weight 1.
    #[test]
    fn float_register_fields() {
        assert_eq!((nd(D0), nd(D0 + 1), nd(D0 + 15)), (0, 2, 30));
        assert_eq!((nd(FAT), nd(FAT2), nd(D0 + 31)), (1, 3, 31));
        assert_eq!((ns(D0), ns(D0 + 1), ns(D0 + 15)), (0, 2, 30));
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
            size: 0,
            callees: 0,
            pic: false,
            bare: false,
        };
        let run = |forms: Vec<u8>, fill: usize| {
            let (index, base) = (Reg::phys(8), Reg::phys(9));
            let mut a = Asm::new(2, forms);
            a.emit(&Inst::TableBase { dst: base, number: 0 }, &frame, None);
            let targets = [0, 1, 0].into();
            a.emit(&Inst::TableJump { index, base, from: 0, table: 0, targets }, &frame, None);
            a.block_at[1] = a.code.len();
            for _ in 0..fill {
                a.word(NOP);
            }
            a.finish()?;
            Ok::<Vec<u32>, Vec<u8>>(a.code.chunks(4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect())
        };
        // rd %pc, %o1; sllx %o0, 2, %g1; add %g1, %o1, %g1; ldsw
        // [%g1+28], %g1; jmp %g1+%o1; nop
        let near = run(vec![], 1).unwrap();
        assert_eq!(near[..6], [0x9341_4000, 0x832a_3002, 0x8200_4009, 0xc240_601c, 0x81c0_4009, 0x0100_0000]);
        assert_eq!(near[7..], [0, 24, 0]);
        let forms = run(vec![], 0x500).unwrap_err();
        assert_eq!(forms, [1]);
        // rd %pc, %o1; sllx %o0, 2, %g1; add %g1, %o1, %g1; sethi
        // 5, %g2; add %g1, %g2, %g1; ldsw [%g1+32], %g1; jmp
        // %g1+%o1; nop
        let far = run(forms, 0x500).unwrap();
        assert_eq!(
            far[..8],
            [0x9341_4000, 0x832a_3002, 0x8200_4009, 0x0500_0005, 0x8200_4002, 0xc240_6020, 0x81c0_4009, 0x0100_0000]
        );
        assert_eq!(far[1288..], [0, 32, 0]);
    }
}
