//! RISC-V 64 machine instructions (RV64IMAFD, without compressed forms), and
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

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, Class, MachInst, Reg};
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

/// s1 to s11, fs0 to fs11 (s0 is the frame pointer, saved apart).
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
    /// The epilogue, then `ret`.
    Ret {
        rets: Vec<Reg>,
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
            Inst::Ret { rets } => rets.iter_mut().for_each(|r| f(r, Use)),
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
            Inst::FSelect { dst, cond, a, b } => {
                f(cond, Use);
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
        }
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

/// The frame, known once registers are allocated. Offsets are from s0, the
/// address of the stack pointer at the entry, less `home`.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of s0 has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    /// Saved registers, at `s0 - 24 - 8 * i` (ra and s0 are above them).
    pub saved: Vec<u8>,
    pub size: u32,
    /// The bytes of the outgoing arguments, at the bottom of the stack:
    /// memory taken from the stack when the program runs is above them.
    pub outgoing: u32,
    /// The bytes at the top of the frame, right below the arguments on the
    /// stack, where a function with variable arguments saves the argument
    /// registers ([`ryvex_ir::Inst::StackArgs`]), a multiple of 16: s0
    /// is below them.
    pub home: u32,
}

impl Frame {
    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base - 8 * (i as i32 + 1),
            FrameRef::InArg(i) => self.home as i32 + 8 * i as i32,
            FrameRef::InArgAt(b) => (self.home + b) as i32,
        }
    }

    pub fn saved_offset(i: usize) -> i32 {
        -24 - 8 * i as i32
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

/// A jump to a block to place once every block has its address.
struct Fixup {
    at: usize,
    kind: FixKind,
    target: usize,
    site: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixKind {
    /// A conditional branch, ±4 KiB.
    B,
    /// `jal`, ±1 MiB.
    J,
    /// `auipc` + `jalr`, ±2 GiB.
    Pair,
    /// The address of a table of jumps, by `auipc`: ±2 GiB.
    Table,
}

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their shortest form: a branch alone, a
/// `jal` alone. When one does not reach, [`Asm::finish`] says which, and the
/// function is written again with longer forms for those: an inverted branch
/// over a `jal`, then over `auipc` + `jalr`.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    fixups: Vec<Fixup>,
    /// The form of each jump between blocks, in the order they are written.
    forms: Vec<u8>,
    site: usize,
    /// The tables of jumps, written after the code.
    tables: Tables,
    /// What the unwinder needs: the calls (those that may unwind with the
    /// index of their landing block in place of a landing pad) and the
    /// rules, in DWARF numbers (those of the registers here).
    pub unwind: Unwind,
    /// The alignment of the function: 4, or what its inline assembly asks.
    pub align: u32,
    /// Code for RISC-V 32: registers and constants of 32 bits.
    pub xlen32: bool,
}

impl Asm {
    pub fn new(blocks: usize, forms: Vec<u8>) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            forms,
            site: 0,
            tables: Tables::default(),
            unwind: Unwind::default(),
            align: 4,
            xlen32: false,
        }
    }

    /// An assembler for RISC-V 32 (RV32IMAFD).
    pub fn rv32(blocks: usize, forms: Vec<u8>) -> Asm {
        Asm { xlen32: true, ..Asm::new(blocks, forms) }
    }

    /// The bits of an integer register.
    fn xlen(&self) -> i32 {
        if self.xlen32 { 32 } else { 64 }
    }

    /// A rule of the unwinder that holds from the next instruction.
    pub fn rule(&mut self, rule: Cfi) {
        self.unwind.cfi.push((self.code.len() as u32, rule))
    }

    pub fn word(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_le_bytes())
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.code[at..at + 4].copy_from_slice(&w.to_le_bytes())
    }

    /// The first steps of a prologue: `home` bytes kept at the top of the
    /// frame ([`Frame::home`]), ra and s0 saved below them, s0 set to the
    /// address above where they are, with the rules of call frame
    /// information of each step.
    pub fn enter(&mut self, home: u32) {
        let top = 16 + home;
        self.addi(SP, SP, -(top as i32));
        self.rule(Cfi::DefCfaOffset(top));
        self.store_w(Width::X, RA, SP, 8);
        self.rule(Cfi::Saved(RA, 8 + home));
        self.store_w(Width::X, S0, SP, 0);
        self.rule(Cfi::Saved(S0, top));
        self.addi(S0, SP, 16);
        self.rule(Cfi::DefCfa(S0, home));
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

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(0);
        }
        (self.forms[site], site)
    }

    fn far_jump(&mut self, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Pair, target, site });
        self.word(enc_u(0x17, AT, 0));
        self.word(enc_i(0x67, ZERO, 0, AT, 0));
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::J, target, site });
            self.word(enc_j(ZERO, 0));
        } else {
            self.far_jump(target, site)
        }
    }

    fn branch_to(&mut self, cond: Cond, a: u8, b: u8, target: usize) {
        let (form, site) = self.next_form();
        match form {
            0 => {
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B, target, site });
                self.word(enc_b(cond as u32, a, b, 0));
            }
            1 => {
                self.word(enc_b(cond.invert() as u32, a, b, 8));
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::J, target, site });
                self.word(enc_j(ZERO, 0));
            }
            _ => {
                self.word(enc_b(cond.invert() as u32, a, b, 12));
                self.far_jump(target, site)
            }
        }
    }

    /// A forward branch inside a pseudo-instruction: gives where to patch it.
    fn branch_fwd(&mut self, cond: Cond, a: u8, b: u8) -> usize {
        self.word(enc_b(cond as u32, a, b, 0));
        self.code.len() - 4
    }

    /// The target of a forward branch is here.
    fn here(&mut self, at: usize) {
        let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
        let off = (self.code.len() - at) as i32;
        let f3 = (w >> 12) & 7;
        let (rs1, rs2) = (((w >> 15) & 31) as u8, ((w >> 20) & 31) as u8);
        self.patch(at, enc_b(f3, rs1, rs2, off));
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
                self.add_off(d, S0, frame.offset(FrameRef::Slot(*i)) + bias as i32);
                self.li(AT, -(round as i64));
                self.alu(AluOp::And, d, d, AT);
            }
            Inst::LeaFrame { dst, at } => self.add_off(r(dst), S0, frame.offset(*at)),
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
            Inst::LoadFrame { w, dst, at } => self.load_w(*w, r(dst), S0, frame.offset(*at)),
            Inst::StoreFrame { w, src, at } => self.store_w(*w, r(src), S0, frame.offset(*at)),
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
                self.word(enc_u(0x17, r(dst), 0));
                self.addi(r(dst), r(dst), 0);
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
                self.word(enc_u(0x17, r(dst), 0));
                self.load_w(Width::X, r(dst), r(dst), 0);
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::RvCall, symbol: sym.clone(), addend: 0 });
                self.word(enc_u(0x17, RA, 0));
                self.word(enc_i(0x67, RA, 0, RA, 0));
                self.unwind.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::CallReg { target, .. } => {
                let at = self.code.len() as u32;
                self.word(enc_i(0x67, RA, 0, r(target), 0));
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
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
                let code = statement.encode(start, &slot).expect("a statement that was checked");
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
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Table, target: *table, site: 0 });
                self.word(enc_u(0x17, AT2, 0));
                self.alu(AluOp::Add, AT, AT, AT2);
                self.word(enc_i(0x03, AT, 2, AT, 0));
                self.alu(AluOp::Add, AT, AT, AT2);
                self.word(enc_i(0x67, ZERO, 0, AT, 0));
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => self.branch_to(*cond, r(a), r(b), *target),
            Inst::Ret { .. } => {
                for (i, &s) in frame.saved.iter().enumerate() {
                    let w = if s >= F0 { Width::D } else { Width::X };
                    self.load_w(w, s, S0, Frame::saved_offset(i));
                }
                // The rules of the unwinder follow each step; the code
                // after `ret` has the rules of before.
                self.rule(Cfi::Remember);
                for &s in &frame.saved {
                    self.rule(Cfi::Restored(s));
                }
                self.load_w(Width::X, RA, S0, -8);
                self.rule(Cfi::Restored(RA));
                self.mv(AT, S0);
                self.rule(if frame.home == 0 { Cfi::DefCfaRegister(AT) } else { Cfi::DefCfa(AT, frame.home) });
                self.load_w(Width::X, S0, AT, -16);
                self.rule(Cfi::Restored(S0));
                if frame.home == 0 {
                    self.mv(SP, AT);
                } else {
                    self.addi(SP, AT, frame.home as i32);
                }
                self.rule(Cfi::DefCfa(SP, 0));
                self.word(enc_i(0x67, ZERO, 0, RA, 0));
                self.rule(Cfi::Restore);
            }
            Inst::Trap => self.word(UNIMP),
            Inst::Div { op, word, dst, a, b, min } => {
                let (a, b) = (r(a), r(b));
                // Division by zero.
                self.word(enc_b(Cond::Ne as u32, b, ZERO, 8));
                self.word(UNIMP);
                // The overflow of `min / -1`.
                if let Some(min) = min {
                    self.addi(AT, b, 1);
                    let not_minus_one = self.branch_fwd(Cond::Ne, AT, ZERO);
                    self.li(AT, *min);
                    self.word(enc_b(Cond::Ne as u32, a, AT, 8));
                    self.word(UNIMP);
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
            Inst::FSelect { dst, cond, a, b } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                self.word(enc_b(Cond::Eq as u32, r(cond), ZERO, 12));
                self.word(enc_fp(4, true, d, a, a, 0));
                self.word(enc_j(ZERO, 8));
                self.word(enc_fp(4, true, d, b, b, 0));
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
            self.word(enc_b(if signed { Cond::Lt } else { Cond::Ltu } as u32, dst, AT2, 8));
            self.mv(dst, AT2);
            if signed {
                self.li(AT2, -(1i64 << (bits - 1)));
                self.word(enc_b(Cond::Ge as u32, dst, AT2, 8));
                self.mv(dst, AT2);
                self.zext(dst, bits);
            }
        }
        self.alu(AluOp::Sub, AT, ZERO, AT);
        self.alu(AluOp::And, dst, dst, AT);
    }

    /// Places the jumps between blocks. When one does not reach its block,
    /// gives the forms to write the function again with.
    pub fn finish(&mut self) -> Result<(), Vec<u8>> {
        let tables = self.tables.places(self.code.len());
        let rel = |asm: &Asm, f: &Fixup| {
            (if f.kind == FixKind::Table { tables[&f.target] } else { asm.block_at[f.target] }) as i64 - f.at as i64
        };
        let mut grow = vec![];
        for f in &self.fixups {
            let rel = rel(self, f);
            let ok = match f.kind {
                FixKind::B => (-4096..4096).contains(&rel),
                FixKind::J => (-(1 << 20)..(1 << 20)).contains(&rel),
                FixKind::Pair => i32::try_from(rel).is_ok(),
                FixKind::Table => {
                    assert!(i32::try_from(rel).is_ok(), "a function of more than 2 GiB");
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
                forms[s] += 1;
            }
            return Err(forms);
        }
        for i in 0..self.fixups.len() {
            let f = &self.fixups[i];
            let (at, kind) = (f.at, f.kind);
            let rel = rel(self, f);
            let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
            match kind {
                FixKind::B => {
                    let (f3, rs1, rs2) = ((w >> 12) & 7, ((w >> 15) & 31) as u8, ((w >> 20) & 31) as u8);
                    self.patch(at, enc_b(f3, rs1, rs2, rel as i32))
                }
                FixKind::J => self.patch(at, enc_j(ZERO, rel as i32)),
                FixKind::Pair => {
                    let (hi, lo) = hi_lo(rel);
                    self.patch(at, enc_u(0x17, AT, hi));
                    self.patch(at + 4, enc_i(0x67, ZERO, 0, AT, lo));
                }
                FixKind::Table => {
                    let (hi, lo) = hi_lo(rel);
                    self.patch(at, enc_u(0x17, AT2, hi));
                    self.patch(at + 8, enc_i(0x03, AT, 2, AT, lo));
                    self.patch(at + 16, enc_i(0x67, ZERO, 0, AT, lo));
                }
            }
        }
        self.tables.write(&mut self.code, &self.block_at, ByteOrder::Little);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operations that round do it as `frm` says; the conversions that
    /// are always exact have the mode an assembler writes for them, and
    /// those to integers the one C asks.
    #[test]
    fn rounding_modes() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 16,
            outgoing: 0,
            home: 0,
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
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            size: 0,
            outgoing: 0,
            home: 0,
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
}
