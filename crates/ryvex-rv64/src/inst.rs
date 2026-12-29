//! RISC-V machine instructions (RV64IMAFD, and their forms of 16 bits), and
//! their encoding.
//!
//! The RISC-V 32 backend (`ryvex-rv32`) writes its code with the same
//! instructions and the same [`Asm`], made by [`Asm::rv32`]: there an integer
//! register has 32 bits, a constant is one of 32 bits, [`Width::X`] reads and
//! writes 4 bytes, and the instructions only RV64 has (`ld`, `sd`, the `*w`
//! operations, the conversions of 64-bit integers) are never asked for.
//!
//! Registers are numbered 0 to 31 for `x0` to `x31` and 32 to 63 for `f0` to
//! `f31`. Two integer registers, `t3` and `t4`, are never given by the
//! allocator: pseudo-instructions and far addresses use them as temporaries.

use crate::frame::Frame;
use ryvex_asm::RiscvField as Field;
use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, Class, MachInst, Reg, Sibling};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi, Unwind};
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::{ByteOrder, UnOp};

pub const ZERO: u8 = 0;
pub const RA: u8 = 1;
pub const SP: u8 = 2;
pub const T0: u8 = 5;
pub const T1: u8 = 6;
pub const T2: u8 = 7;
/// The frame pointer.
pub const S0: u8 = 8;
pub const S1: u8 = 9;
pub const A0: u8 = 10;
pub const A1: u8 = 11;
pub const A2: u8 = 12;
pub const A7: u8 = 17;
pub const T3: u8 = 28;
pub const T4: u8 = 29;
pub const T5: u8 = 30;
pub const T6: u8 = 31;
/// `f0`.
pub const F0: u8 = 32;
pub const FA0: u8 = F0 + 10;

/// The temporaries of pseudo-instructions, outside allocation.
pub const AT: u8 = T3;
pub const AT2: u8 = T4;

pub const INT_ARGS: [u8; 8] = [A0, A0 + 1, A0 + 2, A0 + 3, A0 + 4, A0 + 5, A0 + 6, A0 + 7];
pub const FLOAT_ARGS: [u8; 8] = [FA0, FA0 + 1, FA0 + 2, FA0 + 3, FA0 + 4, FA0 + 5, FA0 + 6, FA0 + 7];

/// s1 to s11, fs0 to fs11 (s0, which may be the frame pointer, is saved
/// before them).
pub const CALLEE_SAVED: [u8; 23] = [
    S1,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    F0 + 8,
    F0 + 9,
    F0 + 18,
    F0 + 19,
    F0 + 20,
    F0 + 21,
    F0 + 22,
    F0 + 23,
    F0 + 24,
    F0 + 25,
    F0 + 26,
    F0 + 27,
];

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: ra, t0 to t6, a0 to a7, ft0 to ft11, fa0 to fa7.
pub const CALLER_SAVED: u128 = span(RA, RA)
    | span(T0, T2)
    | span(A0, A7)
    | span(T3, T6)
    | span(F0, F0 + 7)
    | span(F0 + 10, F0 + 17)
    | span(F0 + 28, F0 + 31);

/// Register-register integer operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    Sll,
    Slt,
    Sltu,
    Xor,
    Srl,
    Sra,
    Or,
    And,
    Mul,
    /// The upper half of the unsigned product (RISC-V 32 multiplies the
    /// halves of 64-bit integers with it).
    Mulhu,
    /// The upper half of the signed product.
    Mulh,
    Addw,
    Subw,
    Sllw,
    Srlw,
    Sraw,
    Mulw,
}

impl AluOp {
    /// (opcode, funct3, funct7)
    fn code(self) -> (u32, u32, u32) {
        match self {
            AluOp::Add => (0x33, 0, 0),
            AluOp::Sub => (0x33, 0, 0x20),
            AluOp::Sll => (0x33, 1, 0),
            AluOp::Slt => (0x33, 2, 0),
            AluOp::Sltu => (0x33, 3, 0),
            AluOp::Xor => (0x33, 4, 0),
            AluOp::Srl => (0x33, 5, 0),
            AluOp::Sra => (0x33, 5, 0x20),
            AluOp::Or => (0x33, 6, 0),
            AluOp::And => (0x33, 7, 0),
            AluOp::Mul => (0x33, 0, 1),
            AluOp::Mulhu => (0x33, 3, 1),
            AluOp::Mulh => (0x33, 1, 1),
            AluOp::Addw => (0x3b, 0, 0),
            AluOp::Subw => (0x3b, 0, 0x20),
            AluOp::Sllw => (0x3b, 1, 0),
            AluOp::Srlw => (0x3b, 5, 0),
            AluOp::Sraw => (0x3b, 5, 0x20),
            AluOp::Mulw => (0x3b, 0, 1),
        }
    }
}

/// Integer operations with a 12-bit immediate (a shift amount for shifts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmOp {
    Addi,
    Slti,
    Sltiu,
    Xori,
    Ori,
    Andi,
    Slli,
    Srli,
    Srai,
    Addiw,
    Slliw,
    Srliw,
    Sraiw,
}

impl ImmOp {
    /// (opcode, funct3, bits above the shift amount)
    fn code(self) -> (u32, u32, i32) {
        match self {
            ImmOp::Addi => (0x13, 0, 0),
            ImmOp::Slti => (0x13, 2, 0),
            ImmOp::Sltiu => (0x13, 3, 0),
            ImmOp::Xori => (0x13, 4, 0),
            ImmOp::Ori => (0x13, 6, 0),
            ImmOp::Andi => (0x13, 7, 0),
            ImmOp::Slli => (0x13, 1, 0),
            ImmOp::Srli => (0x13, 5, 0),
            ImmOp::Srai => (0x13, 5, 0x400),
            ImmOp::Addiw => (0x1b, 0, 0),
            ImmOp::Slliw => (0x1b, 1, 0),
            ImmOp::Srliw => (0x1b, 5, 0),
            ImmOp::Sraiw => (0x1b, 5, 0x400),
        }
    }

    fn is_shift(self) -> bool {
        matches!(self, ImmOp::Slli | ImmOp::Srli | ImmOp::Srai | ImmOp::Slliw | ImmOp::Srliw | ImmOp::Sraiw)
    }
}

/// Division and remainder, numbered by their funct3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivOp {
    Div = 4,
    Divu = 5,
    Rem = 6,
    Remu = 7,
}

/// Loads, numbered by their funct3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOp {
    Lb = 0,
    Lh = 1,
    Lw = 2,
    Ld = 3,
    Lbu = 4,
    Lhu = 5,
    Lwu = 6,
}

/// Stores, numbered by their funct3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOp {
    Sb = 0,
    Sh = 1,
    Sw = 2,
    Sd = 3,
}

/// Branch conditions, numbered by their funct3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    Lt = 4,
    Ge = 5,
    Ltu = 6,
    Geu = 7,
}

impl Cond {
    pub fn invert(self) -> Cond {
        match self {
            Cond::Eq => Cond::Ne,
            Cond::Ne => Cond::Eq,
            Cond::Lt => Cond::Ge,
            Cond::Ge => Cond::Lt,
            Cond::Ltu => Cond::Geu,
            Cond::Geu => Cond::Ltu,
        }
    }
}

/// Float operations on two registers: (funct5, rounding mode or variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add,
    Sub,
    Mul,
    Div,
    /// Sign injection: with equal operands, a copy.
    Sgnj,
    /// Negated sign injection: with equal operands, a negation.
    Sgnjn,
    /// Exclusive or of the signs: with equal operands, the absolute value.
    Sgnjx,
    /// The square root of the first operand; the second is not read.
    Sqrt,
}

impl FOp {
    fn code(self) -> (u32, u32) {
        match self {
            FOp::Add => (0, DYN),
            FOp::Sub => (1, DYN),
            FOp::Mul => (2, DYN),
            FOp::Div => (3, DYN),
            FOp::Sgnj => (4, 0),
            FOp::Sgnjn => (4, 1),
            FOp::Sgnjx => (4, 2),
            FOp::Sqrt => (11, DYN),
        }
    }
}

/// Float comparisons, numbered by their funct3: 1 or 0 in an integer register,
/// 0 when an operand is NaN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FCmpOp {
    Le = 0,
    Lt = 1,
    Eq = 2,
}

/// The integer side of a conversion, numbered as in `fcvt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntKind {
    W = 0,
    Wu = 1,
    L = 2,
    Lu = 3,
}

/// Round to nearest, ties to even: the conversions that are always exact,
/// and those of `roundeven`.
const RNE: u32 = 0;
/// Round as the register `frm` says: every operation that rounds, as clang
/// has them, for a program that calls `fesetround` whatever its functions
/// say of the environment of floats.
const DYN: u32 = 7;
/// Round towards zero.
const RTZ: u32 = 1;

/// The rounding mode in which a conversion to an integer computes a rounding
/// of the IR.
fn rounding_mode(op: UnOp) -> u32 {
    match op {
        UnOp::FNearest => RNE,
        UnOp::FTrunc => RTZ,
        // Down, up, to nearest with ties away from zero.
        UnOp::FFloor => 2,
        UnOp::FCeil => 3,
        UnOp::FRound => 4,
        UnOp::FRint => DYN,
        _ => unreachable!("not a rounding"),
    }
}

/// How a value of the frame is read or written: an integer register (64
/// bits, or 32 on RISC-V 32), `f32`, `f64`.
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
    /// The n-th 8-byte argument passed on the stack to this function.
    InArg(u32),
    /// The bytes of the arguments passed on the stack to this function,
    /// this many from the first (RISC-V 32, whose words are of 4 bytes).
    InArgAt(u32),
}

/// What [`Inst::Asm`] holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Inline {
    pub statement: ryvex_asm::statement::Statement,
    pub uses: Vec<Reg>,
    pub defs: Vec<Reg>,
    /// The operands of a statement whose registers the allocator chooses
    /// (see [`ryvex_asm::statement::is_free`]), by their numbers; `uses` and
    /// `defs` are empty then.
    pub free: Vec<(usize, Reg, Access)>,
    pub clobbers: u128,
    /// The blocks its labels are, when it may leave its own
    /// ([`ryvex_asm::gotos`]).
    pub labels: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    Alu {
        op: AluOp,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// The immediate fits 12 signed bits (or is a shift amount).
    AluImm {
        op: ImmOp,
        dst: Reg,
        src: Reg,
        imm: i32,
    },
    Mov {
        dst: Reg,
        src: Reg,
    },
    /// Memory from the stack: `size` bytes (rounded up to 16; the register
    /// is written), above the outgoing arguments, its address in `dst`
    /// aligned to `align` (16 at least). The frame is addressed from s0,
    /// which the function keeps.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `dst = sp`.
    ReadSp {
        dst: Reg,
    },
    /// `sp = src`.
    WriteSp {
        src: Reg,
    },
    /// Any 64-bit constant, in up to 8 instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`; any offset (far ones through `t3`).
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
    /// An outgoing argument, at `sp + off`.
    StoreArg {
        w: Width,
        src: Reg,
        off: i32,
    },
    /// `auipc` + `addi`: the address of a symbol.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `auipc` + `ld`: the address of a symbol read from its entry of the
    /// global offset table (position-independent code).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// `auipc ra` + `jalr ra`.
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// A system call: the number in a7, arguments from a0, the result in a0.
    Ecall {
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    Jump {
        target: usize,
    },
    /// To the block of `targets` of the number `index`, through the table of
    /// jumps `table` (see [`ryvex_codegen::switches::Tables`]). The index is
    /// below the length of the table.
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
    /// The epilogue, then `ret`, or the jump to a function that returns to
    /// the caller ([`ryvex_ir::siblings`]).
    Ret {
        rets: Vec<Reg>,
        to: Option<Sibling>,
    },
    /// `unimp`: an illegal instruction.
    Trap,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in a0 and the selector in a1.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// Division with the checks of the IR: a zero divisor traps, and so does
    /// `min / -1` when `min` is given.
    Div {
        op: DivOp,
        word: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        min: Option<i64>,
        /// Whether the code stops where the divisor is 0
        /// ([`ryvex_codegen::cpu::checks_divisions`]).
        check: bool,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// A fused multiplication-addition, rounded once (R4 type): `fmadd`
    /// (`dst = a * b + c`), `fmsub` (`a * b - c`), `fnmsub` (`-(a * b) +
    /// c`) or `fnmadd` (`-(a * b) - c`), its major opcode `opcode` (see
    /// [`fmadd`]).
    FMadd {
        opcode: u32,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
    },
    /// A copy of the 64 bits of a float register.
    FMov {
        dst: Reg,
        src: Reg,
    },
    FCmp {
        op: FCmpOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// The float `src` rounded to an integer by `op` where `small` is not 0
    /// (its magnitude is below 2^52, or 2^23 for an `f32`), else itself:
    /// see [`round`].
    RoundInt {
        op: UnOp,
        double: bool,
        dst: Reg,
        src: Reg,
        small: Reg,
    },
    /// Integer to float, rounded as `frm` says.
    CvtIF {
        double: bool,
        from: IntKind,
        dst: Reg,
        src: Reg,
    },
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fmv.w.x` / `fmv.d.x`: bits from an integer register.
    MovIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fmv.x.w` / `fmv.x.d`: bits to an integer register (`f32` sign-extended).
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
    /// A statement of inline assembly.
    Asm(Box<Inline>),
    /// Copies `src` to `dst` if `cond` holds for `a` and `b`: over a branch,
    /// as clang does without the extension Zicond.
    MovIf {
        cond: Cond,
        a: Reg,
        b: Reg,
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

impl MachInst for Inst {
    fn leaves(&self) -> bool {
        matches!(self, Inst::Jump { .. } | Inst::TableJump { .. } | Inst::Branch { .. } | Inst::Ret { .. } | Inst::Trap)
            || matches!(self, Inst::Asm(a) if !a.labels.is_empty())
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
            Inst::FMadd { dst, a, b, c, .. } => {
                f(a, Use);
                f(b, Use);
                f(c, Use);
                f(dst, Def)
            }
            Inst::AluImm { dst, src, .. }
            | Inst::Mov { dst, src }
            | Inst::FMov { dst, src }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::MovIF { dst, src, .. }
            | Inst::MovFI { dst, src, .. }
            | Inst::FToI { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::RoundInt { dst, src, small, .. } => {
                f(src, Use);
                f(small, Use);
                f(dst, Def)
            }
            Inst::LoadImm { dst, .. }
            | Inst::LeaFrame { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. } => f(dst, Def),
            Inst::LoadFrame { dst, .. } => f(dst, Def),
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
            Inst::CallSym { args, rets, .. } | Inst::Ecall { args, rets } => {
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
            Inst::Ret { rets, .. } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableJump { index, .. } => f(index, Use),
            Inst::Jump { .. } | Inst::Trap | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(A0), Def);
                f(&mut Reg::phys(A1), Def)
            }
            Inst::Asm(a) => {
                a.uses.iter_mut().for_each(|r| f(r, Use));
                a.free.iter_mut().for_each(|(_, r, access)| f(r, *access));
                a.defs.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::MovIf { a, b, dst, src, .. } => {
                f(a, Use);
                f(b, Use);
                f(src, Use);
                f(dst, UseDef)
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

    /// `addi` alone, or `lui` alone (12 bits, or 32 whose low 12 are zero).
    fn remat_single(&self) -> bool {
        let Inst::LoadImm { imm, .. } = *self else { return false };
        let x = imm as i64;
        fits12(x) || i32::try_from(x).is_ok() && x & 0xfff == 0
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            Inst::Asm(a) => a.clobbers,
            _ => 0,
        }
    }
}

// Encodings of the six formats.

fn n(r: u8) -> u32 {
    (r & 31) as u32
}

pub fn enc_r(op: u32, rd: u8, f3: u32, rs1: u8, rs2: u8, f7: u32) -> u32 {
    op | (n(rd) << 7) | (f3 << 12) | (n(rs1) << 15) | (n(rs2) << 20) | (f7 << 25)
}

pub fn enc_i(op: u32, rd: u8, f3: u32, rs1: u8, imm: i32) -> u32 {
    debug_assert!((-2048..2048).contains(&imm), "immediate {imm}");
    op | (n(rd) << 7) | (f3 << 12) | (n(rs1) << 15) | (((imm as u32) & 0xfff) << 20)
}

pub fn enc_s(op: u32, f3: u32, rs1: u8, rs2: u8, imm: i32) -> u32 {
    debug_assert!((-2048..2048).contains(&imm), "offset {imm}");
    let i = imm as u32;
    op | ((i & 0x1f) << 7) | (f3 << 12) | (n(rs1) << 15) | (n(rs2) << 20) | (((i >> 5) & 0x7f) << 25)
}

pub fn enc_b(f3: u32, rs1: u8, rs2: u8, off: i32) -> u32 {
    let o = off as u32;
    0x63 | (((o >> 11) & 1) << 7)
        | (((o >> 1) & 0xf) << 8)
        | (f3 << 12)
        | (n(rs1) << 15)
        | (n(rs2) << 20)
        | (((o >> 5) & 0x3f) << 25)
        | (((o >> 12) & 1) << 31)
}

pub fn enc_u(op: u32, rd: u8, imm20: i32) -> u32 {
    op | (n(rd) << 7) | (((imm20 as u32) & 0xfffff) << 12)
}

pub fn enc_j(rd: u8, off: i32) -> u32 {
    let o = off as u32;
    0x6f | (n(rd) << 7)
        | (((o >> 12) & 0xff) << 12)
        | (((o >> 11) & 1) << 20)
        | (((o >> 1) & 0x3ff) << 21)
        | (((o >> 20) & 1) << 31)
}

/// The bits of the distance of a jump, which it reaches.
fn distance(field: Field, distance: i64) -> u32 {
    field.bits(distance).expect("a jump that reaches") as u32
}

/// `c.j`.
fn short_jump(off: i64) -> u16 {
    0xa001 | distance(Field::ShortJump, off) as u16
}

/// An instruction of the OP-FP major opcode.
fn enc_fp(funct5: u32, double: bool, rd: u8, rs1: u8, rs2: u8, rm: u32) -> u32 {
    enc_r(0x53, rd, rm, rs1, rs2, (funct5 << 2) | double as u32)
}

/// The major opcode of the fused multiplication-addition of floats `a * b +
/// c` with the product negated (`neg_product`) and the addend negated
/// (`neg_addend`): `fmadd`, `fmsub`, `fnmsub`, `fnmadd`.
pub fn fmadd(neg_product: bool, neg_addend: bool) -> u32 {
    match (neg_product, neg_addend) {
        (false, false) => 0x43,
        (false, true) => 0x47,
        (true, false) => 0x4b,
        (true, true) => 0x4f,
    }
}

/// An instruction of type R4: `rd = rs1 * rs2 + rs3` and its negations.
fn enc_r4(opcode: u32, double: bool, rd: u8, rs1: u8, rs2: u8, rs3: u8, rm: u32) -> u32 {
    n(rs3) << 27 | (double as u32) << 25 | n(rs2) << 20 | n(rs1) << 15 | rm << 12 | n(rd) << 7 | opcode
}

pub const UNIMP: u32 = 0xc000_1073;
pub const ECALL: u32 = 0x0000_0073;

/// Splits a 32-bit value into the parts of `lui`/`auipc` and of a 12-bit
/// signed immediate added after.
pub fn hi_lo(x: i64) -> (i32, i32) {
    let hi = (x + 0x800) >> 12;
    let lo = x - (hi << 12);
    (hi as i32, lo as i32)
}

fn fits12(x: i64) -> bool {
    (-2048..2048).contains(&x)
}

/// The float `src` of 64 bits (`double`) or 32 rounded to an integer by `op`,
/// into `dst`, as clang computes it: by a conversion to an integer and back
/// in the rounding mode of `op`, exact whatever that of the program, where
/// the number may have a fraction (an integer, an infinity or a NaN is
/// itself). One of 64 bits needs the integers of RISC-V 64.
pub fn round(l: &mut impl crate::asm::Selection, op: UnOp, double: bool, dst: Reg, src: Reg) {
    let (bits, magnitude, big) = (l.temporary(Class::Int), l.temporary(Class::Float), l.temporary(Class::Float));
    let small = l.temporary(Class::Int);
    let imm = if double { (1u64 << 52) as f64 } else { (1u64 << 23) as f64 };
    let imm = if double { imm.to_bits() } else { u64::from((imm as f32).to_bits()) };
    l.emit(Inst::LoadImm { dst: bits, imm });
    l.emit(Inst::MovIF { double, dst: big, src: bits });
    l.emit(Inst::FAlu { op: FOp::Sgnjx, double, dst: magnitude, a: src, b: src });
    l.emit(Inst::FCmp { op: FCmpOp::Lt, double, dst: small, a: magnitude, b: big });
    l.emit(Inst::RoundInt { op, double, dst, src, small });
}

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
        |i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Ecall { .. } | Inst::UnwindTo { .. }),
        |i, b| matches!(i, Inst::Branch { target, .. } | Inst::Jump { target } if *target == b),
    )
}

/// Takes away the blocks of a jump alone, once the registers are known: those
/// of the edges whose copies are all from a register to itself. What goes to
/// one goes where it goes; it is `skipped`. A branch to the block that comes
/// next then turns around. Nothing changes in the builds that keep their code
/// as it comes ([`ryvex_codegen::layout::Layout::cold`]).
pub fn straighten(blocks: &mut [ryvex_codegen::regalloc::VBlock<Inst>], skipped: &mut [bool]) {
    if !ryvex_codegen::layout::current().cold {
        return;
    }
    // Where the block goes, if it is a jump alone. The first one is where the
    // code comes from the prologue.
    let through = |b: usize| match blocks[b].insts.split_last() {
        Some((Inst::Jump { target }, rest))
            if b != 0 && !skipped[b] && rest.iter().all(|i| i.as_move().is_some_and(|(d, s)| d == s)) =>
        {
            Some(*target)
        }
        _ => None,
    };
    // Its place in the end: itself for a loop of such blocks.
    let to: Vec<usize> = (0..blocks.len())
        .map(|b| {
            let mut at = b;
            for _ in 0..blocks.len() {
                match through(at) {
                    Some(next) => at = next,
                    None => return at,
                }
            }
            b
        })
        .collect();
    for (b, to) in to.iter().enumerate() {
        skipped[b] |= *to != b;
    }
    for b in (0..blocks.len()).filter(|&b| !skipped[b]) {
        let next = (b + 1..skipped.len()).find(|&n| !skipped[n]);
        let insts = &mut blocks[b].insts;
        for inst in insts.iter_mut() {
            match inst {
                Inst::Jump { target } | Inst::Branch { target, .. } => *target = to[*target],
                Inst::TableJump { targets, .. } => *targets = targets.iter().map(|&t| to[t]).collect(),
                Inst::Asm(a) => a.labels.iter_mut().for_each(|t| *t = to[*t]),
                _ => {}
            }
        }
        if let [.., Inst::Branch { cond, target: near, .. }, Inst::Jump { target: far }] = &mut insts[..]
            && Some(*near) == next
        {
            *cond = cond.invert();
            std::mem::swap(near, far);
        }
    }
}

/// A jump to a block to place once every block has its address.
struct Fixup {
    at: usize,
    kind: FixKind,
    target: usize,
    site: usize,
    /// It is a branch, or the jump an inverted branch goes over.
    branch: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixKind {
    /// `c.beqz` or `c.bnez`, ±256 bytes.
    ShortB,
    /// A conditional branch, ±4 KiB.
    B,
    /// `c.j`, ±2 KiB.
    ShortJ,
    /// `jal`, ±1 MiB.
    J,
    /// `auipc` + `jalr`, ±2 GiB.
    Pair,
    /// The address of a table of jumps, by `auipc`: ±2 GiB.
    Table,
}

impl FixKind {
    /// Whether it reaches a target this far.
    fn reaches(self, distance: i64) -> bool {
        let half = match self {
            FixKind::ShortB => 1 << 8,
            FixKind::B => 1 << 12,
            FixKind::ShortJ => 1 << 11,
            FixKind::J => 1 << 20,
            // `auipc` and an offset of 12 bits.
            FixKind::Pair | FixKind::Table => (1 << 31) - (1 << 11),
        };
        (-half..half).contains(&distance)
    }
}

/// The forms of a jump between blocks, from the shortest: `c.j`, `jal`,
/// `auipc` and `jalr`.
const JUMPS: [(FixKind, u32); 3] = [(FixKind::ShortJ, 2), (FixKind::J, 4), (FixKind::Pair, 8)];

/// The registers a return restores at most to be written each time: those
/// that restore more share the first one.
const SHARED_RETURN: usize = 2;

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their shortest form: `c.beqz` or a branch
/// alone, `c.j` or `jal`. When some do not reach, [`Asm::finish`] says which,
/// and the function is written again with longer forms for those: an inverted
/// branch over a `jal`, then over `auipc` + `jalr`.
///
/// The instructions have 16 bits where they can ([`Asm::compressed`]): an
/// instruction that a relocation or a jump to place fills in later is
/// written whole ([`Asm::whole`]).
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    fixups: Vec<Fixup>,
    /// The form of each jump between blocks, in the order they are written:
    /// 0 for one of 16 bits, 1 for one instruction of 32.
    forms: Vec<u8>,
    site: usize,
    /// A return is written ([`SHARED_RETURN`]): it is where the last entry of
    /// [`Asm::block_at`] says, the one after those of the blocks.
    returns: bool,
    /// The tables of jumps, written after the code.
    tables: Tables,
    /// The statements that jump to blocks.
    pub gotos: ryvex_asm::gotos::Gotos,
    /// What the unwinder needs: the calls (those that may unwind with the
    /// index of their landing block in place of a landing pad) and the
    /// rules, in DWARF numbers (those of the registers here).
    pub unwind: Unwind,
    /// The alignment of the function: that of its instructions, 4 for its
    /// tables of jumps, or what its inline assembly asks.
    pub align: u32,
    /// The instructions of 16 bits are written (the extension C), those that
    /// do what one of 32 bits does.
    pub compressed: bool,
    /// Code for RISC-V 32: registers and constants of 32 bits.
    pub xlen32: bool,
}

impl Asm {
    /// For the processor the code of this thread is for
    /// ([`ryvex_codegen::cpu::compressed`]).
    pub fn new(blocks: usize, forms: Vec<u8>) -> Asm {
        let compressed = ryvex_codegen::cpu::compressed();
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks + 1],
            fixups: vec![],
            forms,
            site: 0,
            returns: false,
            tables: Tables::default(),
            gotos: Default::default(),
            unwind: Unwind::default(),
            align: if compressed { 2 } else { 4 },
            compressed,
            xlen32: false,
        }
    }

    /// An assembler for RISC-V 32 (RV32IMAFD).
    pub fn rv32(blocks: usize, forms: Vec<u8>) -> Asm {
        Asm { xlen32: true, ..Asm::new(blocks, forms) }
    }

    /// The forms of its jumps, for the function to be written again.
    pub fn forms(&self) -> Vec<u8> {
        self.forms.clone()
    }

    /// The bits of an integer register.
    fn xlen(&self) -> i32 {
        if self.xlen32 { 32 } else { 64 }
    }

    /// A rule of the unwinder that holds from the next instruction.
    pub fn rule(&mut self, rule: Cfi) {
        self.unwind.cfi.push((self.code.len() as u32, rule))
    }

    /// An instruction, in 16 bits if it has such a form.
    pub fn word(&mut self, w: u32) {
        match ryvex_asm::riscv_short(w, self.xlen32).filter(|_| self.compressed) {
            Some(short) => self.half(short),
            None => self.whole(w),
        }
    }

    /// An instruction in 32 bits, one to fill in later.
    fn whole(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_le_bytes())
    }

    fn half(&mut self, w: u16) {
        self.code.extend_from_slice(&w.to_le_bytes())
    }

    /// An instruction that is none: the program stops.
    fn trap(&mut self) {
        if self.compressed { self.half(0) } else { self.whole(UNIMP) }
    }

    /// `auipc ra` and `jalr ra`, or the same with a register that a jump
    /// overwrites: a relocation gives them their distance.
    pub fn far(&mut self, link: u8, through: u8) {
        self.whole(enc_u(0x17, through, 0));
        self.whole(enc_i(0x67, link, 0, through, 0));
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.code[at..at + 4].copy_from_slice(&w.to_le_bytes())
    }

    pub fn addi(&mut self, rd: u8, rs: u8, imm: i32) {
        self.word(enc_i(0x13, rd, 0, rs, imm))
    }

    fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        let (opc, f3, f7) = op.code();
        self.word(enc_r(opc, rd, f3, a, b, f7))
    }

    fn alu_imm(&mut self, op: ImmOp, rd: u8, rs: u8, imm: i32) {
        let (opc, f3, extra) = op.code();
        if op.is_shift() {
            let max = if opc == 0x1b { 32 } else { self.xlen() };
            assert!((0..max).contains(&imm), "shift by {imm}");
            self.word(enc_i(opc, rd, f3, rs, 0) | (((imm | extra) as u32) << 20))
        } else {
            self.word(enc_i(opc, rd, f3, rs, imm))
        }
    }

    fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.addi(rd, rs, 0)
        }
    }

    /// Any 64-bit constant into `rd`: `lui` and `addiw` for 32 bits, and
    /// above, the constant without its low 12 bits, shifted into place. On
    /// RISC-V 32, the low 32 bits of `x`, by `lui` and `addi`.
    pub fn li(&mut self, rd: u8, x: i64) {
        let x = if self.xlen32 { x as i32 as i64 } else { x };
        if fits12(x) {
            return self.addi(rd, ZERO, x as i32);
        }
        if self.xlen32 {
            let (hi, lo) = hi_lo(x);
            self.word(enc_u(0x37, rd, hi));
            if lo != 0 {
                self.addi(rd, rd, lo);
            }
            return;
        }
        if i32::try_from(x).is_ok() {
            let (hi, lo) = hi_lo(x);
            self.word(enc_u(0x37, rd, hi));
            if lo != 0 {
                self.alu_imm(ImmOp::Addiw, rd, rd, lo);
            }
            return;
        }
        let lo = (x << 52) >> 52;
        let rest = x.wrapping_sub(lo);
        let shift = rest.trailing_zeros();
        self.li(rd, rest >> shift);
        self.alu_imm(ImmOp::Slli, rd, rd, shift as i32);
        if lo != 0 {
            self.addi(rd, rd, lo as i32);
        }
    }

    /// A load or a store at `base + off`: `op(base, off12)` gives the
    /// instruction. Far offsets go through `t3`.
    fn mem(&mut self, base: u8, off: i32, op: impl Fn(u8, i32) -> u32) {
        if fits12(off as i64) {
            return self.word(op(base, off));
        }
        let (hi, lo) = hi_lo(off as i64);
        // The value stored is in the register of the address, as that of
        // inline assembly may be: another one is saved for it.
        let word = op(base, 0);
        if word & 0x7f == 0x23 && (word >> 20 & 31) as u8 == AT {
            let long = i64::from(off) + if base == SP { 16 } else { 0 };
            self.addi(SP, SP, -16);
            self.store_w(Width::X, T5, SP, 0);
            self.li(T5, long);
            self.alu(AluOp::Add, T5, T5, base);
            self.word(op(T5, 0));
            self.load_w(Width::X, T5, SP, 0);
            return self.addi(SP, SP, 16);
        }
        if (-0x80000..0x80000).contains(&hi) {
            self.word(enc_u(0x37, AT, hi));
            self.alu(AluOp::Add, AT, AT, base);
            self.word(op(AT, lo))
        } else {
            self.li(AT, off as i64);
            self.alu(AluOp::Add, AT, AT, base);
            self.word(op(AT, 0))
        }
    }

    /// `rd = base + off`, for any offset.
    fn add_off(&mut self, rd: u8, base: u8, off: i32) {
        if fits12(off as i64) {
            self.addi(rd, base, off)
        } else {
            self.li(AT, off as i64);
            self.alu(AluOp::Add, rd, base, AT)
        }
    }

    pub fn load_w(&mut self, w: Width, rd: u8, base: u8, off: i32) {
        match w {
            Width::X => {
                let op = if self.xlen32 { LoadOp::Lw } else { LoadOp::Ld };
                self.mem(base, off, |b, o| enc_i(0x03, rd, op as u32, b, o))
            }
            Width::S => self.mem(base, off, |b, o| enc_i(0x07, rd, 2, b, o)),
            Width::D => self.mem(base, off, |b, o| enc_i(0x07, rd, 3, b, o)),
        }
    }

    pub fn store_w(&mut self, w: Width, rs: u8, base: u8, off: i32) {
        match w {
            Width::X => {
                let op = if self.xlen32 { StoreOp::Sw } else { StoreOp::Sd };
                self.mem(base, off, |b, o| enc_s(0x23, op as u32, b, rs, o))
            }
            Width::S => self.mem(base, off, |b, o| enc_s(0x27, 2, b, rs, o)),
            Width::D => self.mem(base, off, |b, o| enc_s(0x27, 3, b, rs, o)),
        }
    }

    /// `sp -= amount` (or `+=` for a negative amount).
    pub fn sub_sp(&mut self, amount: i64) {
        if amount == 0 {
            return;
        }
        if fits12(-amount) {
            self.addi(SP, SP, -amount as i32)
        } else {
            self.li(AT, amount);
            self.alu(AluOp::Sub, SP, SP, AT)
        }
    }

    /// The form of the next jump, `shortest` at least, and its number.
    fn next_form(&mut self, shortest: u8) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(0);
        }
        self.forms[site] = self.forms[site].max(shortest);
        (self.forms[site], site)
    }

    fn fix(&mut self, kind: FixKind, target: usize, site: usize, branch: bool) {
        self.fixups.push(Fixup { at: self.code.len(), kind, target, site, branch });
    }

    /// A jump of the form `form` of [`JUMPS`], maybe that of a branch.
    fn jump_of(&mut self, form: u8, target: usize, site: usize, branch: bool) {
        let kind = JUMPS[form as usize].0;
        self.fix(kind, target, site, branch);
        match kind {
            FixKind::ShortJ => self.half(short_jump(0)),
            FixKind::J => self.whole(enc_j(ZERO, 0)),
            _ => self.far(ZERO, AT),
        }
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form(if self.compressed { 0 } else { 1 });
        self.jump_of(form, target, site, false);
    }

    /// The form of 16 bits of a branch of distance 0, if it has one.
    fn short_branch(&self, w: u32) -> Option<u16> {
        ryvex_asm::riscv_short_branch(w).filter(|_| self.compressed)
    }

    /// A branch: alone, or inverted, over the jump of its form.
    fn branch_to(&mut self, cond: Cond, a: u8, b: u8, target: usize) {
        let w = enc_b(cond as u32, a, b, 0);
        let short = self.short_branch(w);
        let (form, site) = self.next_form(if short.is_some() { 0 } else { 1 });
        match (form, short) {
            (0, Some(short)) => {
                self.fix(FixKind::ShortB, target, site, true);
                self.half(short);
            }
            (0 | 1, _) => {
                self.fix(FixKind::B, target, site, true);
                self.whole(w);
            }
            _ => {
                let over = self.branch_fwd(cond.invert(), a, b);
                self.jump_of(form - 1, target, site, true);
                self.here_whole(over);
            }
        }
    }

    /// A forward branch inside a pseudo-instruction: gives where it is, for
    /// [`Asm::here`].
    fn branch_fwd(&mut self, cond: Cond, a: u8, b: u8) -> usize {
        self.whole(enc_b(cond as u32, a, b, 0));
        self.code.len() - 4
    }

    /// The target of a forward branch is here: over instructions that
    /// nothing fills in later, which come nearer when the branch is short.
    fn here(&mut self, at: usize) {
        let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
        let far = (self.code.len() - at - 2) as i64;
        match self.short_branch(w) {
            Some(short) if FixKind::ShortB.reaches(far) => {
                let short = short | distance(Field::ShortBranch, far) as u16;
                self.code.splice(at..at + 4, short.to_le_bytes());
            }
            _ => self.here_whole(at),
        }
    }

    /// As [`Asm::here`], the branch in 32 bits.
    fn here_whole(&mut self, at: usize) {
        let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
        self.patch(at, w | distance(Field::Branch, (self.code.len() - at) as i64));
    }

    /// The zero-extension of the low `bits` of `rd`.
    fn zext(&mut self, rd: u8, bits: u32) {
        let xlen = self.xlen();
        match bits {
            8 => self.alu_imm(ImmOp::Andi, rd, rd, 255),
            16 | 32 if (bits as i32) < xlen => {
                self.alu_imm(ImmOp::Slli, rd, rd, xlen - bits as i32);
                self.alu_imm(ImmOp::Srli, rd, rd, xlen - bits as i32);
            }
            _ => {}
        }
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AluImm { op, dst, src, imm } => self.alu_imm(*op, r(dst), r(src), *imm),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off } => {
                let rd = r(dst);
                self.mem(r(base), *off, |b, o| enc_i(0x03, rd, *op as u32, b, o))
            }
            Inst::Store { op, src, base, off } => {
                let rs = r(src);
                self.mem(r(base), *off, |b, o| enc_s(0x23, *op as u32, b, rs, o))
            }
            Inst::FLoad { double, dst, base, off } => {
                self.load_w(if *double { Width::D } else { Width::S }, r(dst), r(base), *off)
            }
            Inst::FStore { double, src, base, off } => {
                self.store_w(if *double { Width::D } else { Width::S }, r(src), r(base), *off)
            }
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it: `t3` only.
                let Place { round, bias, .. } = frame.slot_places[*i as usize];
                let d = r(dst);
                self.add_off(d, frame.base(), frame.offset(FrameRef::Slot(*i)) + bias as i32);
                self.li(AT, -(round as i64));
                self.alu(AluOp::And, d, d, AT);
            }
            Inst::LeaFrame { dst, at } => self.add_off(r(dst), frame.base(), frame.offset(*at)),
            Inst::StackAlloc { size, align, dst } => {
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(16) as i32;
                self.add_off(n, n, 15 + extra);
                self.alu_imm(ImmOp::Andi, n, n, -16);
                self.alu(AluOp::Sub, SP, SP, n);
                self.add_off(d, SP, frame.outgoing as i32);
                if *align > 16 {
                    self.add_off(d, d, *align as i32 - 1);
                    self.li(AT, -(*align as i64));
                    self.alu(AluOp::And, d, d, AT);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => self.mv(SP, r(src)),
            Inst::LoadFrame { w, dst, at } => self.load_w(*w, r(dst), frame.base(), frame.offset(*at)),
            Inst::StoreFrame { w, src, at } => self.store_w(*w, r(src), frame.base(), frame.offset(*at)),
            Inst::StoreArg { w, src, off } => self.store_w(*w, r(src), SP, *off),
            Inst::LeaSym { dst, sym } => {
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc {
                    offset: at,
                    kind: RelocKind::RvPcrelHi20,
                    symbol: sym.clone(),
                    addend: 0,
                });
                self.relocs.push(CodeReloc {
                    offset: at + 4,
                    kind: RelocKind::RvPcrelLo12I,
                    symbol: sym.clone(),
                    addend: at as i64,
                });
                self.whole(enc_u(0x17, r(dst), 0));
                self.whole(enc_i(0x13, r(dst), 0, r(dst), 0));
            }
            Inst::LoadGot { dst, sym } => {
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::RvGotHi20, symbol: sym.clone(), addend: 0 });
                self.relocs.push(CodeReloc {
                    offset: at + 4,
                    kind: RelocKind::RvPcrelLo12I,
                    symbol: sym.clone(),
                    addend: at as i64,
                });
                self.whole(enc_u(0x17, r(dst), 0));
                let load = if self.xlen32 { LoadOp::Lw } else { LoadOp::Ld };
                self.whole(enc_i(0x03, r(dst), load as u32, r(dst), 0));
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::RvCall, symbol: sym.clone(), addend: 0 });
                self.far(RA, RA);
                self.unwind.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::CallReg { target, .. } => {
                let at = self.code.len() as u32;
                self.word(enc_i(0x67, RA, 0, r(target), 0));
                self.unwind.calls.push(CallSite { start: at, end: self.code.len() as u32, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.unwind.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Ecall { .. } => self.word(ECALL),
            Inst::Asm(a) => {
                let start = self.code.len() as u32;
                // Encoded once already, before the lowering.
                let slot = |_| unreachable!("an address is in a register");
                let mut statement = std::borrow::Cow::Borrowed(&a.statement);
                for &(i, r, _) in &a.free {
                    statement.to_mut().set_register(i, r.num() - if r.num() < F0 { 0 } else { F0 });
                }
                let code = if a.labels.is_empty() {
                    statement.encode(start, &slot)
                } else {
                    self.gotos.encode(&statement, &a.labels, start, &slot)
                };
                let code = code.expect("a statement that was checked");
                self.align = self.align.max(code.align);
                self.code.extend_from_slice(&code.bytes);
                self.relocs.extend(code.relocs.into_iter().map(|r| {
                    // The addend of these is the place of their `auipc`.
                    let low = matches!(r.kind, RelocKind::RvPcrelLo12I | RelocKind::RvPcrelLo12S);
                    let addend = r.addend + if low { i64::from(start) } else { 0 };
                    CodeReloc { offset: start + r.offset, addend, ..r }
                }));
            }
            Inst::TableJump { index, table, targets } => {
                // The entries are the distances of the blocks from the
                // table, whose address is that of the `auipc` plus the
                // parts `finish` writes: the low one in the load, then in
                // the jump, after the entry it brought.
                self.alu_imm(ImmOp::Slli, AT, r(index), 2);
                self.tables.jump(*table, targets, None);
                self.align = self.align.max(4);
                self.fix(FixKind::Table, *table, 0, false);
                self.whole(enc_u(0x17, AT2, 0));
                self.alu(AluOp::Add, AT, AT, AT2);
                self.whole(enc_i(0x03, AT, 2, AT, 0));
                self.alu(AluOp::Add, AT, AT, AT2);
                self.whole(enc_i(0x67, ZERO, 0, AT, 0));
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => self.branch_to(*cond, r(a), r(b), *target),
            // The returns share the first one where it takes more than a
            // jump to it.
            Inst::Ret { to: None, .. } if frame.saved.len() > SHARED_RETURN => {
                let shared = self.block_at.len() - 1;
                if self.returns {
                    return self.jump_to(shared);
                }
                self.returns = true;
                self.block_at[shared] = self.code.len();
                self.epilogue(frame, None)
            }
            Inst::Ret { to, .. } => self.epilogue(frame, to.as_ref()),
            Inst::Trap => self.trap(),
            Inst::Div { op, word, dst, a, b, min, check } => {
                let (a, b) = (r(a), r(b));
                // Division by zero.
                if *check {
                    let not_zero = self.branch_fwd(Cond::Ne, b, ZERO);
                    self.trap();
                    self.here(not_zero);
                }
                // The overflow of `min / -1`.
                if let Some(min) = min {
                    self.addi(AT, b, 1);
                    let not_minus_one = self.branch_fwd(Cond::Ne, AT, ZERO);
                    self.li(AT, *min);
                    let not_min = self.branch_fwd(Cond::Ne, a, AT);
                    self.trap();
                    self.here(not_min);
                    self.here(not_minus_one);
                }
                self.word(enc_r(if *word { 0x3b } else { 0x33 }, r(dst), *op as u32, a, b, 1));
            }
            Inst::FAlu { op, double, dst, a, b } => {
                let (f5, rm) = op.code();
                // The field of the second operand of a square root is 0.
                let b = if *op == FOp::Sqrt { 0 } else { r(b) };
                self.word(enc_fp(f5, *double, r(dst), r(a), b, rm))
            }
            Inst::FMadd { opcode, double, dst, a, b, c } => {
                self.word(enc_r4(*opcode, *double, r(dst), r(a), r(b), r(c), DYN))
            }
            Inst::FMov { dst, src } => {
                if dst != src {
                    self.word(enc_fp(4, true, r(dst), r(src), r(src), 0))
                }
            }
            Inst::FCmp { op, double, dst, a, b } => self.word(enc_fp(0x14, *double, r(dst), r(a), r(b), *op as u32)),
            Inst::CvtIF { double, from, dst, src } => {
                let exact = *double && matches!(from, IntKind::W | IntKind::Wu);
                self.word(enc_fp(0x1a, *double, r(dst), r(src), *from as u8, if exact { RNE } else { DYN }))
            }
            Inst::CvtFF { to_double, dst, src } => {
                let rm = if *to_double { RNE } else { DYN };
                self.word(enc_fp(0x08, *to_double, r(dst), r(src), !*to_double as u8, rm))
            }
            Inst::RoundInt { op, double, dst, src, small } => {
                let (d, s, rm) = (r(dst), r(src), rounding_mode(*op));
                // The conversion loses the sign of a zero, which the operand
                // gives back: it stays until then. Of the two registers for
                // values in memory, one is not that of the operand.
                let through = match (d == s, s == F0 + 30) {
                    (false, _) => d,
                    (true, true) => F0 + 31,
                    (true, false) => F0 + 30,
                };
                if d != s {
                    self.word(enc_fp(4, true, d, s, s, 0));
                }
                let end = self.branch_fwd(Cond::Eq, r(small), ZERO);
                let kind = if *double { IntKind::L } else { IntKind::W } as u8;
                self.word(enc_fp(0x18, *double, AT, s, kind, rm));
                self.word(enc_fp(0x1a, *double, through, AT, kind, rm));
                self.word(enc_fp(4, *double, d, through, s, 0));
                self.here(end);
            }
            Inst::MovIF { double, dst, src } => self.word(enc_fp(0x1e, *double, r(dst), r(src), 0, 0)),
            Inst::MovFI { double, dst, src } => self.word(enc_fp(0x1c, *double, r(dst), r(src), 0, 0)),
            Inst::FToI { double, signed, bits, dst, src } => self.f_to_i(*double, *signed, *bits, r(dst), r(src)),
            Inst::MovIf { cond, a, b, dst, src } => {
                if r(dst) != r(src) {
                    let over = self.branch_fwd(cond.invert(), r(a), r(b));
                    self.mv(r(dst), r(src));
                    self.here(over);
                }
            }
            Inst::FSelect { dst, cond, a, b } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                // The one of the two whose register it does not have is
                // copied last, where it is the one chosen.
                if d != a && d != b {
                    self.word(enc_fp(4, true, d, a, a, 0));
                }
                if a != b {
                    let (keep, other) = if d == b { (Cond::Eq, a) } else { (Cond::Ne, b) };
                    let end = self.branch_fwd(keep, r(cond), ZERO);
                    self.word(enc_fp(4, true, d, other, other, 0));
                    self.here(end);
                }
            }
        }
    }

    /// Float to integer: `fcvt` towards zero saturates, but gives the maximum
    /// for NaN; a mask from `feq src, src` makes it 0. Below 32 bits, the
    /// 64-bit result (32-bit on RISC-V 32) is clamped to the range of the
    /// type.
    fn f_to_i(&mut self, double: bool, signed: bool, bits: u32, dst: u8, src: u8) {
        self.word(enc_fp(0x14, double, AT, src, src, FCmpOp::Eq as u32));
        let kind = match (bits, signed) {
            (32, true) => IntKind::W,
            (32, false) => IntKind::Wu,
            (b, true) if self.xlen32 && b < 32 => IntKind::W,
            (b, false) if self.xlen32 && b < 32 => IntKind::Wu,
            (_, true) => IntKind::L,
            (_, false) => IntKind::Lu,
        };
        assert!(!self.xlen32 || bits <= 32, "a conversion to {bits} bits on RISC-V 32");
        self.word(enc_fp(0x18, double, dst, src, kind as u8, RTZ));
        if bits < 32 {
            let max = if signed { (1i64 << (bits - 1)) - 1 } else { (1i64 << bits) - 1 };
            self.li(AT2, max);
            let below = self.branch_fwd(if signed { Cond::Lt } else { Cond::Ltu }, dst, AT2);
            self.mv(dst, AT2);
            self.here(below);
            if signed {
                self.li(AT2, -(1i64 << (bits - 1)));
                let above = self.branch_fwd(Cond::Ge, dst, AT2);
                self.mv(dst, AT2);
                self.here(above);
                self.zext(dst, bits);
            }
        }
        self.alu(AluOp::Sub, AT, ZERO, AT);
        self.alu(AluOp::And, dst, dst, AT);
    }

    /// Places the jumps between blocks. When some do not reach their block,
    /// gives the forms to write the function again with.
    pub fn finish(&mut self) -> Result<(), Vec<u8>> {
        if self.lengthen() {
            return Err(std::mem::take(&mut self.forms));
        }
        let tables = self.tables.places(self.code.len());
        for i in 0..self.fixups.len() {
            let Fixup { at, kind, target, .. } = self.fixups[i];
            let to = if kind == FixKind::Table { tables[&target] } else { self.block_at[target] };
            let rel = to as i64 - at as i64;
            assert!(kind.reaches(rel), "a function of more than 2 GiB");
            let (hi, lo) = hi_lo(rel);
            let bits = |field| distance(field, rel);
            match kind {
                FixKind::ShortB | FixKind::ShortJ => {
                    let field = if kind == FixKind::ShortB { Field::ShortBranch } else { Field::ShortJump };
                    self.code[at] |= bits(field) as u8;
                    self.code[at + 1] |= (bits(field) >> 8) as u8;
                }
                FixKind::B => self.fill(at, bits(Field::Branch)),
                FixKind::J => self.fill(at, bits(Field::Jump)),
                FixKind::Pair => {
                    self.fill(at, enc_u(0, 0, hi));
                    self.fill(at + 4, enc_i(0, 0, 0, 0, lo));
                }
                FixKind::Table => {
                    // Each `add` between them has a form of 16 bits.
                    let add = if self.compressed { 2 } else { 4 };
                    self.fill(at, enc_u(0, 0, hi));
                    self.fill(at + 4 + add, enc_i(0, 0, 0, 0, lo));
                    self.fill(at + 8 + 2 * add, enc_i(0, 0, 0, 0, lo));
                }
            }
        }
        self.tables.write(&mut self.code, &self.block_at, ByteOrder::Little);
        Ok(())
    }

    /// Puts bits in an instruction that has zeros there.
    fn fill(&mut self, at: usize, bits: u32) {
        let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
        self.patch(at, w | bits);
    }

    /// Chooses longer forms for the jumps that do not reach their block, and
    /// for those that would not once these are longer. Whether there are
    /// some.
    fn lengthen(&mut self) -> bool {
        // The jumps, in the order of the code: how many are before the
        // target of each.
        let jumps: Vec<&Fixup> = self.fixups.iter().filter(|f| f.kind != FixKind::Table).collect();
        let before: Vec<usize> =
            jumps.iter().map(|f| jumps.partition_point(|g| g.at < self.block_at[f.target])).collect();
        // The bytes a branch, or a jump, takes in a form.
        let size = |branch: bool, form: u8| match (branch, form) {
            (true, 0) => 2,
            (true, 1) => 4,
            // The inverted branch, of 32 bits.
            (true, _) => 4 + JUMPS[form as usize - 1].1 as i64,
            (false, _) => JUMPS[form as usize].1 as i64,
        };
        let kind = |branch: bool, form: u8| match (branch, form) {
            (true, 0) => FixKind::ShortB,
            (true, 1) => FixKind::B,
            (true, _) => JUMPS[form as usize - 1].0,
            (false, _) => JUMPS[form as usize].0,
        };
        // The bytes of the inverted branch, before the jump.
        let over = |branch: bool, form: u8| if branch && form > 1 { 4 } else { 0 };
        let mut forms = self.forms.clone();
        // The bytes added by the jumps before each one, then by them all.
        let mut added = vec![0i64; jumps.len() + 1];
        loop {
            let mut longer = false;
            for (i, f) in jumps.iter().enumerate() {
                let (branch, form) = (f.branch, forms[f.site]);
                let at = f.at as i64 - over(branch, self.forms[f.site]) + over(branch, form);
                let rel = self.block_at[f.target] as i64 + added[before[i]] - at - added[i];
                if !kind(branch, form).reaches(rel) {
                    forms[f.site] += 1;
                    longer = true;
                }
            }
            if !longer {
                break;
            }
            for (i, f) in jumps.iter().enumerate() {
                let more = size(f.branch, forms[f.site]) - size(f.branch, self.forms[f.site]);
                added[i + 1] = added[i] + more;
            }
        }
        let some = forms != self.forms;
        self.forms = forms;
        some
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::cpu::Features;

    /// The operations that round do it as `frm` says; the conversions that
    /// are always exact have the mode an assembler writes for them, and
    /// those to integers the one C asks.
    #[test]
    fn rounding_modes() {
        let _cpu = ryvex_codegen::cpu::scoped(Features::NO_C);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 16,
            outgoing: 0,
            home: 0,
            pointer: false,
            dynamic: false,
        };
        let mode = |inst: Inst| {
            let mut asm = Asm::new(0, vec![]);
            asm.emit(&inst, &frame, None);
            asm.code.chunks(4).map(|w| w[1] >> 4 & 7).max().unwrap() as u32
        };
        let (dst, a) = (Reg::phys(FA0), Reg::phys(FA0 + 1));
        for double in [false, true] {
            for op in [FOp::Add, FOp::Sub, FOp::Mul, FOp::Div, FOp::Sqrt] {
                assert_eq!(mode(Inst::FAlu { op, double, dst, a, b: a }), DYN, "{op:?}");
            }
            assert_eq!(mode(Inst::FMadd { opcode: fmadd(false, false), double, dst, a, b: a, c: a }), DYN);
            assert_eq!(mode(Inst::CvtIF { double, from: IntKind::L, dst, src: Reg::phys(A0) }), DYN);
            let word = mode(Inst::CvtIF { double, from: IntKind::W, dst, src: Reg::phys(A0) });
            assert_eq!(word, if double { RNE } else { DYN });
            assert_eq!(mode(Inst::CvtFF { to_double: double, dst, src: a }), if double { RNE } else { DYN });
        }
        let mut asm = Asm::new(0, vec![]);
        asm.emit(&Inst::FToI { double: true, signed: true, bits: 64, dst: Reg::phys(A0), src: a }, &frame, None);
        // fcvt.l.d a0, fa1, rtz.
        assert_eq!(asm.code[4..8], 0xc225_9553u32.to_le_bytes());
    }

    #[test]
    fn known_encodings() {
        assert_eq!(enc_i(0x67, ZERO, 0, RA, 0), 0x0000_8067); // ret
        assert_eq!(enc_i(0x13, ZERO, 0, ZERO, 0), 0x0000_0013); // nop
        assert_eq!(ECALL, 0x0000_0073);
        assert_eq!(enc_r(0x33, A0, 0, A0, A1, 0), 0x00b5_0533); // add a0, a0, a1
        assert_eq!(enc_i(0x03, RA, 3, SP, 8), 0x0081_3083); // ld ra, 8(sp)
        assert_eq!(enc_s(0x23, 3, SP, RA, 8), 0x0011_3423); // sd ra, 8(sp)
        assert_eq!(enc_j(ZERO, 0), 0x0000_006f); // j .
        assert_eq!(enc_u(0x37, A0, 1), 0x0000_1537); // lui a0, 1
        assert_eq!(enc_i(0x13, SP, 0, SP, -16), 0xff01_0113); // addi sp, sp, -16
        let (op, f3, f7) = AluOp::Mulh.code();
        assert_eq!(enc_r(op, A0, f3, A1, A2, f7), 0x02c5_9533); // mulh a0, a1, a2
        let (op, f3, f7) = AluOp::Mulhu.code();
        assert_eq!(enc_r(op, A0, f3, A1, A2, f7), 0x02c5_b533); // mulhu a0, a1, a2
        // fmadd.d fa0, fa1, fa2, fa3, rne / fmsub.s ft0, ft1, ft2, ft3, rne /
        // fnmsub.d fs0, fs1, fa0, fa1, rne / fnmadd.s fa5, fa4, fa3, fa2, rne
        assert_eq!(enc_r4(fmadd(false, false), true, 10, 11, 12, 13, RNE), 0x6ac5_8543);
        assert_eq!(enc_r4(fmadd(false, true), false, 0, 1, 2, 3, RNE), 0x1820_8047);
        assert_eq!(enc_r4(fmadd(true, false), true, 8, 9, 10, 11, RNE), 0x5aa4_844b);
        assert_eq!(enc_r4(fmadd(true, true), false, 15, 14, 13, 12, RNE), 0x60d7_07cf);
    }

    fn b_offset(w: u32) -> i32 {
        let imm = ((w >> 31) & 1) << 12 | ((w >> 7) & 1) << 11 | ((w >> 25) & 0x3f) << 5 | ((w >> 8) & 0xf) << 1;
        ((imm << 19) as i32) >> 19
    }

    fn j_offset(w: u32) -> i32 {
        let imm = ((w >> 31) & 1) << 20 | ((w >> 12) & 0xff) << 12 | ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3ff) << 1;
        ((imm << 11) as i32) >> 11
    }

    #[test]
    fn branch_and_jump_offsets_round_trip() {
        for off in (-4096..4096).step_by(2) {
            assert_eq!(b_offset(enc_b(0, 1, 2, off)), off);
        }
        for off in [-(1 << 20), -4096, -2, 0, 2, 2048, 4094, 0x7_fffe, (1 << 20) - 2] {
            assert_eq!(j_offset(enc_j(ZERO, off)), off);
        }
    }

    /// Runs `lui`, `addi`, `addiw` and `slli` on one register.
    fn run(code: &[u8]) -> i64 {
        let mut x = 0i64;
        for w in code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
            let imm = (w as i32) >> 20;
            let rs1_is_zero = (w >> 15) & 31 == 0;
            let src = if rs1_is_zero { 0 } else { x };
            x = match (w & 0x7f, (w >> 12) & 7) {
                (0x37, _) => ((w & 0xffff_f000) as i32) as i64,
                (0x13, 0) => src.wrapping_add(imm as i64),
                (0x1b, 0) => (src.wrapping_add(imm as i64) as i32) as i64,
                (0x13, 1) => src << (imm & 63),
                _ => panic!("unexpected {w:#x}"),
            };
        }
        x
    }

    #[test]
    fn constants_of_every_size() {
        let _cpu = ryvex_codegen::cpu::scoped(Features::NO_C);
        let mut values = vec![0i64, 1, -1, 2047, -2048, 2048, -2049, 0x7fff_f800, 0x7fff_ffff, -0x8000_0000];
        values.extend([0x8000_0000, 0xffff_ffff, 0x1234_5678_9abc_def0, i64::MIN, i64::MAX, 0x0000_7fff_ffff_f800]);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            values.push(seed as i64);
            values.push((seed >> (seed % 64)) as i64);
        }
        for x in values {
            let mut asm = Asm::new(0, vec![]);
            asm.li(A0, x);
            assert!(asm.code.len() <= 32, "{x:#x}");
            assert_eq!(run(&asm.code), x, "{x:#x}");
        }
    }

    /// A jump through a table, whose entries are the distances of the
    /// blocks from it, as llvm-mc encodes its instructions.
    #[test]
    fn tables_of_jumps() {
        let _cpu = ryvex_codegen::cpu::scoped(Features::NO_C);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 0,
            outgoing: 0,
            home: 0,
            pointer: false,
            dynamic: false,
        };
        let run = |fill: usize| {
            let mut a = Asm::new(2, vec![]);
            a.emit(&Inst::TableJump { index: Reg::phys(10), table: 0, targets: [0, 1, 0].into() }, &frame, None);
            a.block_at[1] = a.code.len();
            for _ in 0..fill {
                a.word(0x0000_0013);
            }
            a.finish().unwrap();
            let words: Vec<u32> = a.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
            words
        };
        // slli t3, a0, 2; auipc t4, 0; add t3, t3, t4; lw t3,
        // 24(t3); add t3, t3, t4; jr 24(t3)
        let near = run(1);
        assert_eq!(near[..6], [0x0025_1e13, 0x0000_0e97, 0x01de_0e33, 0x018e_2e03, 0x01de_0e33, 0x018e_0067]);
        assert_eq!(near[7..], [-28i32 as u32, -4i32 as u32, -28i32 as u32]);
        // A low part below zero.
        // slli t3, a0, 2; auipc t4, 1; add t3, t3, t4; lw t3,
        // -1004(t3); add t3, t3, t4; jr -1004(t3)
        let far = run(0x300);
        assert_eq!(far[..6], [0x0025_1e13, 0x0000_1e97, 0x01de_0e33, 0xc14e_2e03, 0x01de_0e33, 0xc14e_0067]);
        assert_eq!(far[774..], [-0xc18i32 as u32, -0xc00i32 as u32, -0xc18i32 as u32]);
    }

    /// The same in instructions of 16 bits: the table is at a multiple of 4
    /// from the start of a function so aligned.
    #[test]
    fn tables_of_jumps_after_short_instructions() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 0,
            outgoing: 0,
            home: 0,
            pointer: false,
            dynamic: false,
        };
        let mut a = Asm::new(2, vec![]);
        a.emit(&Inst::TableJump { index: Reg::phys(10), table: 0, targets: [0, 1, 0].into() }, &frame, None);
        a.block_at[1] = a.code.len();
        a.word(0x0000_0013);
        a.finish().unwrap();
        // slli t3, a0, 2; auipc t4, 0; c.add t3, t4; lw t3, 20(t3);
        // c.add t3, t4; jr 20(t3); c.nop
        let code = [
            0x0025_1e13u32.to_le_bytes().to_vec(),
            0x0000_0e97u32.to_le_bytes().to_vec(),
            0x9e76u16.to_le_bytes().to_vec(),
            0x014e_2e03u32.to_le_bytes().to_vec(),
            0x9e76u16.to_le_bytes().to_vec(),
            0x014e_0067u32.to_le_bytes().to_vec(),
            0x0001u16.to_le_bytes().to_vec(),
        ];
        let mut code = code.concat();
        assert_eq!(a.code[..code.len()], code);
        code.resize(24, 0);
        let entries = [-24i32, -4, -24].map(i32::to_le_bytes).concat();
        assert_eq!((a.code[24..].to_vec(), a.align), (entries, 4));
    }

    /// Where the jump at `at` goes, and the length of the instruction (or
    /// the two of a far one).
    fn target(code: &[u8], at: usize) -> (i64, usize) {
        let half = u16::from_le_bytes([code[at], code[at + 1]]);
        let bit = |from: u32, to: u32| i64::from(half >> from & 1) << to;
        if half & 3 != 3 {
            let off = match half >> 13 {
                5 => {
                    let off = bit(12, 11) + bit(11, 4) + bit(10, 9) + bit(9, 8) + bit(8, 10) + bit(7, 6) + bit(6, 7);
                    (off + bit(5, 3) + bit(4, 2) + bit(3, 1) + bit(2, 5)) << 52 >> 52
                }
                6 | 7 => {
                    let off = bit(12, 8) + bit(11, 4) + bit(10, 3) + bit(6, 7) + bit(5, 6);
                    (off + bit(4, 2) + bit(3, 1) + bit(2, 5)) << 55 >> 55
                }
                _ => panic!("{half:#x}"),
            };
            return (at as i64 + off, 2);
        }
        let word = |at: usize| u32::from_le_bytes(code[at..at + 4].try_into().unwrap());
        let w = word(at);
        match w & 0x7f {
            0x63 => (at as i64 + i64::from(b_offset(w)), 4),
            0x6f => (at as i64 + i64::from(j_offset(w)), 4),
            0x17 => {
                assert_eq!(word(at + 4) & 0xf_ffff, u32::from(AT) << 15 | 0x67);
                let hi = i64::from((w & 0xffff_f000) as i32);
                (at as i64 + hi + i64::from(word(at + 4) as i32 >> 20), 8)
            }
            _ => panic!("{w:#x}"),
        }
    }

    /// A jump and branches of each kind over every distance where a form
    /// ends, forward and back: each goes where it should, in the shortest
    /// form that does.
    #[test]
    fn jumps_reach_in_their_shortest_form() {
        for (compressed, cpu) in [(true, Features::BASELINE), (false, Features::NO_C)] {
            let _cpu = ryvex_codegen::cpu::scoped(cpu);
            let limits = [1 << 8, 1 << 11, 1 << 12, 1 << 20];
            for between in limits.iter().flat_map(|l| [-12, -10, -8, -6, -4, -2, 0, 2].map(|d| (l + d) as usize)) {
                // Which: 0 is a jump, 1 `bnez a0`, 2 `bltu t0, a0`.
                for (which, back) in [(0, false), (0, true), (1, false), (1, true), (2, false), (2, true)] {
                    let mut forms = vec![];
                    let asm = loop {
                        let mut a = Asm::new(2, forms);
                        a.code.resize(if back { between } else { 0 }, 0x13);
                        a.block_at[1] = 0;
                        match which {
                            0 => a.jump_to(1),
                            1 => a.branch_to(Cond::Ne, A0, ZERO, 1),
                            _ => a.branch_to(Cond::Ltu, T0, A0, 1),
                        }
                        if !back {
                            a.code.resize(a.code.len() + between, 0x13);
                            a.block_at[1] = a.code.len();
                        }
                        match a.finish() {
                            Ok(()) => break a,
                            Err(longer) => forms = longer,
                        }
                    };
                    let mut at = if back { between } else { 0 };
                    let (mut to, mut len) = target(&asm.code, at);
                    let end = if back { asm.code.len() } else { asm.code.len() - between };
                    if at + len != end {
                        // The inverted branch, over the jump.
                        assert_eq!(to, end as i64);
                        at += len;
                        (to, len) = target(&asm.code, at);
                        assert_eq!(at + len, end);
                    }
                    assert_eq!(to, asm.block_at[1] as i64, "{which} {back} {between}");
                    // The bytes of the shortest form, by the distance there
                    // would be.
                    let far = |size: usize| if back { -(between as i64) } else { (between + size) as i64 };
                    let fits = |size: usize, reach: i64| (-reach..reach).contains(&far(size));
                    let size = match which {
                        0 if compressed && fits(2, 1 << 11) => 2,
                        0 if fits(4, 1 << 20) => 4,
                        0 => 8,
                        1 if compressed && fits(2, 1 << 8) => 2,
                        _ if fits(4, 1 << 12) => 4,
                        _ if if back { between + 4 <= 1 << 20 } else { fits(4, 1 << 20) } => 8,
                        _ => 12,
                    };
                    let start = if back { between } else { 0 };
                    assert_eq!(end - start, size, "{which} {back} {between}");
                }
            }
        }
    }
}
