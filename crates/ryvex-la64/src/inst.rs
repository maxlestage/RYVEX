//! LoongArch64 machine instructions (LA64 with single and double floats),
//! and their encoding.
//!
//! Registers are numbered 0 to 31 for `r0` to `r31` and 32 to 63 for `f0` to
//! `f31`. Two integer registers, `t7` and `t8`, and one float register,
//! `ft15`, are never given by the allocator: pseudo-instructions and far
//! addresses use them as temporaries. The condition flag `fcc0` only lives
//! inside one instruction of this module.

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, Sibling};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi, Unwind};
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::ByteOrder;

pub const ZERO: u8 = 0;
pub const RA: u8 = 1;
pub const SP: u8 = 3;
pub const A0: u8 = 4;
pub const A1: u8 = 5;
pub const A2: u8 = 6;
pub const A7: u8 = 11;
pub const T0: u8 = 12;
pub const T4: u8 = 16;
pub const T5: u8 = 17;
pub const T6: u8 = 18;
pub const T7: u8 = 19;
pub const T8: u8 = 20;
/// The frame pointer.
pub const FP: u8 = 22;
pub const S0: u8 = 23;
pub const S8: u8 = 31;
/// `f0`, which is `fa0`.
pub const F0: u8 = 32;
pub const FA0: u8 = F0;
/// `ft0`.
pub const FT0: u8 = F0 + 8;
/// `fs0`.
pub const FS0: u8 = F0 + 24;

/// The temporaries of pseudo-instructions, outside allocation.
pub const AT: u8 = T7;
pub const AT2: u8 = T8;
/// The float temporary of pseudo-instructions (`ft15`), outside allocation.
pub const FAT: u8 = F0 + 23;

pub const INT_ARGS: [u8; 8] = [A0, A0 + 1, A0 + 2, A0 + 3, A0 + 4, A0 + 5, A0 + 6, A0 + 7];
pub const FLOAT_ARGS: [u8; 8] = [FA0, FA0 + 1, FA0 + 2, FA0 + 3, FA0 + 4, FA0 + 5, FA0 + 6, FA0 + 7];

/// s0 to s8, fs0 to fs7 (fp is the frame pointer, saved apart).
pub const CALLEE_SAVED: [u8; 17] = [
    S0,
    S0 + 1,
    S0 + 2,
    S0 + 3,
    S0 + 4,
    S0 + 5,
    S0 + 6,
    S0 + 7,
    S8,
    FS0,
    FS0 + 1,
    FS0 + 2,
    FS0 + 3,
    FS0 + 4,
    FS0 + 5,
    FS0 + 6,
    FS0 + 7,
];

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: ra, a0 to a7, t0 to t8, fa0 to fa7, ft0 to ft15.
pub const CALLER_SAVED: u128 = span(RA, RA) | span(A0, T8) | span(F0, F0 + 23);

/// Registers the kernel may overwrite in a system call, besides a0: t0 to t8.
pub const SYSCALL_CLOBBERED: u128 = span(T0, T8);

/// Register-register integer operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    AddW,
    AddD,
    SubW,
    SubD,
    Slt,
    Sltu,
    /// `a` if `b` is not zero, else 0.
    Maskeqz,
    /// `a` if `b` is zero, else 0.
    Masknez,
    Nor,
    And,
    Or,
    Xor,
    SllW,
    SrlW,
    SraW,
    SllD,
    SrlD,
    SraD,
    MulW,
    MulD,
    /// The high 32 bits of the product of the low 32 bits, signed or
    /// unsigned, sign-extended; the high 64 bits of the product of 64.
    MulhW,
    MulhWu,
    MulhD,
    MulhDu,
}

impl AluOp {
    fn code(self) -> u32 {
        match self {
            AluOp::AddW => 0x0010_0000,
            AluOp::AddD => 0x0010_8000,
            AluOp::SubW => 0x0011_0000,
            AluOp::SubD => 0x0011_8000,
            AluOp::Slt => 0x0012_0000,
            AluOp::Sltu => 0x0012_8000,
            AluOp::Maskeqz => 0x0013_0000,
            AluOp::Masknez => 0x0013_8000,
            AluOp::Nor => 0x0014_0000,
            AluOp::And => 0x0014_8000,
            AluOp::Or => 0x0015_0000,
            AluOp::Xor => 0x0015_8000,
            AluOp::SllW => 0x0017_0000,
            AluOp::SrlW => 0x0017_8000,
            AluOp::SraW => 0x0018_0000,
            AluOp::SllD => 0x0018_8000,
            AluOp::SrlD => 0x0019_0000,
            AluOp::SraD => 0x0019_8000,
            AluOp::MulW => 0x001c_0000,
            AluOp::MulD => 0x001d_8000,
            AluOp::MulhW => 0x001c_8000,
            AluOp::MulhWu => 0x001d_0000,
            AluOp::MulhD => 0x001e_0000,
            AluOp::MulhDu => 0x001e_8000,
        }
    }
}

/// Integer operations with an immediate: 12 signed bits for additions and
/// comparisons, 12 unsigned bits for the logical ones, an amount for shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmOp {
    Slti,
    Sltui,
    AddiW,
    AddiD,
    Andi,
    Ori,
    Xori,
    SlliW,
    SlliD,
    SrliW,
    SrliD,
    SraiW,
    SraiD,
}

impl ImmOp {
    /// The instruction, and the range of its immediate.
    fn code(self) -> (u32, std::ops::Range<i32>) {
        match self {
            ImmOp::Slti => (0x0200_0000, -2048..2048),
            ImmOp::Sltui => (0x0240_0000, -2048..2048),
            ImmOp::AddiW => (0x0280_0000, -2048..2048),
            ImmOp::AddiD => (0x02c0_0000, -2048..2048),
            ImmOp::Andi => (0x0340_0000, 0..4096),
            ImmOp::Ori => (0x0380_0000, 0..4096),
            ImmOp::Xori => (0x03c0_0000, 0..4096),
            ImmOp::SlliW => (0x0040_8000, 0..32),
            ImmOp::SlliD => (0x0041_0000, 0..64),
            ImmOp::SrliW => (0x0044_8000, 0..32),
            ImmOp::SrliD => (0x0045_0000, 0..64),
            ImmOp::SraiW => (0x0048_8000, 0..32),
            ImmOp::SraiD => (0x0049_0000, 0..64),
        }
    }
}

/// Division and remainder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivOp {
    Div,
    Mod,
    Divu,
    Modu,
}

impl DivOp {
    fn code(self, word: bool) -> u32 {
        let base = match self {
            DivOp::Div => 0x0020_0000,
            DivOp::Mod => 0x0020_8000,
            DivOp::Divu => 0x0021_0000,
            DivOp::Modu => 0x0021_8000,
        };
        if word { base } else { base + 0x0002_0000 }
    }
}

/// Loads, numbered by their instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOp {
    B = 0x2800_0000,
    H = 0x2840_0000,
    W = 0x2880_0000,
    D = 0x28c0_0000,
    Bu = 0x2a00_0000,
    Hu = 0x2a40_0000,
    Wu = 0x2a80_0000,
}

/// Stores, numbered by their instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOp {
    B = 0x2900_0000,
    H = 0x2940_0000,
    W = 0x2980_0000,
    D = 0x29c0_0000,
}

const FLD_S: u32 = 0x2b00_0000;
const FST_S: u32 = 0x2b40_0000;
const FLD_D: u32 = 0x2b80_0000;
const FST_D: u32 = 0x2bc0_0000;

/// Branch conditions, numbered by their instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0x5800_0000,
    Ne = 0x5c00_0000,
    Lt = 0x6000_0000,
    Ge = 0x6400_0000,
    Ltu = 0x6800_0000,
    Geu = 0x6c00_0000,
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

/// Float operations on two registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add,
    Sub,
    Mul,
    Div,
}

impl FOp {
    fn code(self, double: bool) -> u32 {
        let single = match self {
            FOp::Add => 0x0100_8000,
            FOp::Sub => 0x0102_8000,
            FOp::Mul => 0x0104_8000,
            FOp::Div => 0x0106_8000,
        };
        if double { single + 0x8000 } else { single }
    }
}

/// Float comparisons, numbered as in `fcmp`: all false when an operand is
/// NaN, but `Une`, which is then true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatCond {
    Lt = 0x2,
    Eq = 0x4,
    Le = 0x6,
    Une = 0x18,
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
    /// The n-th 8-byte argument passed on the stack to this function.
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
    /// Any 64-bit constant, in up to 4 instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`; any offset (far ones through `t7`).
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
    /// An outgoing argument, at `sp + off`.
    StoreArg {
        w: Width,
        src: Reg,
        off: i32,
    },
    /// Memory from the stack: `size` bytes (rounded up to 16; the register
    /// is written), above the outgoing arguments, its address in `dst`
    /// aligned to `align` (16 at least). The frame is addressed from fp,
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
    /// `pcalau12i` + `addi.d`: the address of a symbol.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `pcalau12i` + `ld.d`: the address of a symbol, read from its entry
    /// in the global offset table (position-independent code).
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
    /// `jirl ra, target, 0`.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// A system call: the number in a7, arguments from a0, the result in a0.
    Syscall {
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
    /// `break 0`.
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
    /// A fused multiplication-addition, rounded once: `fmadd.d` (`dst = a
    /// * b + c`) or, with `sub`, `fmsub.d` (`a * b - c`); `fmadd.s` and
    /// `fmsub.s` for a single.
    FMadd {
        sub: bool,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
    },
    /// `ctz`, `clz` or `revb`, by the word of the instruction.
    Bits {
        word: u32,
        dst: Reg,
        src: Reg,
    },
    FNeg {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fsqrt.s` or `fsqrt.d`.
    FSqrt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `frint.s` or `frint.d`: rounded to an integer in the rounding mode
    /// of the program, to the nearest (the even one between two) unless
    /// changed.
    FRint {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// A copy of the 64 bits of a float register.
    FMov {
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
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `movgr2fr.w` / `movgr2fr.d`: bits from an integer register.
    MovIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `movfr2gr.s` / `movfr2gr.d`: bits to an integer register (`f32` sign-extended).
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
    /// pointer, or the return address kept while a call writes ra.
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
            | Inst::Zext { dst, src, .. }
            | Inst::Field { dst, src, .. }
            | Inst::Clear { dst, src, .. }
            | Inst::Sext { dst, src, .. }
            | Inst::FMov { dst, src }
            | Inst::FNeg { dst, src, .. }
            | Inst::Bits { dst, src, .. }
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
            Inst::CallSym { args, rets, .. } | Inst::Syscall { args, rets } => {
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
            Inst::Jump { .. } | Inst::Trap | Inst::ZeroSlot { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(A0), Def);
                f(&mut Reg::phys(A1), Def)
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

    /// `addi.w`, `ori`, `lu12i.w` or `lu52i.d` alone.
    fn remat_single(&self) -> bool {
        let Inst::LoadImm { imm, .. } = *self else { return false };
        let x = imm as i64;
        fits12(x) || (0..4096).contains(&x) || x == x as i32 as i64 && x & 0xfff == 0 || x & 0x000f_ffff_ffff_ffff == 0
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            Inst::Syscall { .. } => SYSCALL_CLOBBERED,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated. Offsets are from fp, the
/// address of the stack pointer at the entry, less `home`.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of fp has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    /// Saved registers, at `fp - 24 - 8 * i` (ra and fp are above them).
    pub saved: Vec<u8>,
    pub size: u32,
    /// The bytes of the outgoing arguments, at the bottom of the stack:
    /// memory taken from the stack when the program runs is above them.
    pub outgoing: u32,
    /// The bytes at the top of the frame, right below the arguments on the
    /// stack, where a function with variable arguments saves the argument
    /// registers ([`ryvex_ir::Inst::StackArgs`]), a multiple of 16: fp
    /// is below them.
    pub home: u32,
    /// No frame at all: nothing to keep there, no register to save, no call
    /// ([`Inst::framed`]).
    pub bare: bool,
}

impl Frame {
    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base - 8 * (i as i32 + 1),
            FrameRef::InArg(i) => self.home as i32 + 8 * i as i32,
        }
    }

    pub fn saved_offset(i: usize) -> i32 {
        -24 - 8 * i as i32
    }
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

fn n(r: u8) -> u32 {
    (r & 31) as u32
}

/// Three registers: `op rd, rj, rk`.
pub fn enc_3r(op: u32, rd: u8, rj: u8, rk: u8) -> u32 {
    op | (n(rk) << 10) | (n(rj) << 5) | n(rd)
}

/// Two registers: `op rd, rj`.
pub fn enc_2r(op: u32, rd: u8, rj: u8) -> u32 {
    op | (n(rj) << 5) | n(rd)
}

/// The 4R type: `fmadd.d fd, fj, fk, fa`.
pub fn enc_4r(op: u32, rd: u8, rj: u8, rk: u8, ra: u8) -> u32 {
    op | (n(ra) << 15) | (n(rk) << 10) | (n(rj) << 5) | n(rd)
}

/// `fmadd.s fd, fj, fk, fa` (`fj * fk + fa`), `fmadd.d`, `fmsub.s` (`fj *
/// fk - fa`), `fmsub.d`. `fnmadd` and `fnmsub` negate the result, not the
/// product.
const FMADD_S: u32 = 0x0810_0000;
const FMADD_D: u32 = 0x0820_0000;
const FMSUB_S: u32 = 0x0850_0000;
const FMSUB_D: u32 = 0x0860_0000;

/// Two registers and 12 bits, signed or not: `op rd, rj, imm`.
pub fn enc_i12(op: u32, rd: u8, rj: u8, imm: i32) -> u32 {
    debug_assert!((-2048..4096).contains(&imm), "immediate {imm}");
    op | (((imm as u32) & 0xfff) << 10) | (n(rj) << 5) | n(rd)
}

/// A register and 20 signed bits: `op rd, imm`.
pub fn enc_i20(op: u32, rd: u8, imm: i32) -> u32 {
    op | (((imm as u32) & 0xfffff) << 5) | n(rd)
}

/// A conditional branch on two registers, or `jirl`: `op rj, rd, off`, the
/// offset in bytes, on 16 bits of words.
pub fn enc_b16(op: u32, rj: u8, rd: u8, off: i32) -> u32 {
    with_offset(op | (n(rj) << 5) | n(rd), off)
}

/// The instruction `w`, a jump of any form, with the offset `off` in bytes:
/// 16 bits of words for the branches on two registers and `jirl`, 21 for the
/// branches on one register or flag, 26 for `b` and `bl`.
pub fn with_offset(w: u32, off: i32) -> u32 {
    debug_assert!(off % 4 == 0, "offset {off}");
    let o = (off >> 2) as u32;
    match w >> 26 {
        0x10..=0x12 => (w & 0xfc00_03e0) | ((o & 0xffff) << 10) | ((o >> 16) & 0x1f),
        0x14 | 0x15 => (w & 0xfc00_0000) | ((o & 0xffff) << 10) | ((o >> 16) & 0x3ff),
        _ => (w & 0xfc00_03ff) | ((o & 0xffff) << 10),
    }
}

const BEQZ: u32 = 0x4000_0000;
const BNEZ: u32 = 0x4400_0000;
/// `bcnez fcc0`.
const BCNEZ: u32 = 0x4800_0100;
const JIRL: u32 = 0x4c00_0000;
const PCADDU12I: u32 = 0x1c00_0000;
/// `alsl.d rd, rj, rk, n`: `(rj << n) + rk`, with `n - 1` from the bit 15.
const ALSL_D: u32 = 0x002c_0000;
const B: u32 = 0x5000_0000;
const BL: u32 = 0x5400_0000;
const LU12I_W: u32 = 0x1400_0000;
const LU32I_D: u32 = 0x1600_0000;
const LU52I_D: u32 = 0x0300_0000;
const PCALAU12I: u32 = 0x1a00_0000;
const PCADDU18I: u32 = 0x1e00_0000;
const BSTRPICK_D: u32 = 0x00c0_0000;
const BSTRINS_D: u32 = 0x0080_0000;
const EXT_W_H: u32 = 0x0000_5800;
pub const CLZ_W: u32 = 0x0000_1400;
pub const CLZ_D: u32 = 0x0000_2400;
pub const CTZ_W: u32 = 0x0000_1c00;
pub const CTZ_D: u32 = 0x0000_2c00;
/// The bytes of each half of 32 bits in the other order.
pub const REVB_2W: u32 = 0x0000_3800;
pub const REVB_D: u32 = 0x0000_3c00;
const EXT_W_B: u32 = 0x0000_5c00;
const ANDN: u32 = 0x0016_8000;
const FNEG_S: u32 = 0x0114_1400;
const FNEG_D: u32 = 0x0114_1800;
const FSQRT_S: u32 = 0x0114_4400;
const FSQRT_D: u32 = 0x0114_4800;
const FRINT_S: u32 = 0x011e_4400;
const FRINT_D: u32 = 0x011e_4800;
const FMOV_D: u32 = 0x0114_9800;
const MOVGR2FR_W: u32 = 0x0114_a400;
const MOVGR2FR_D: u32 = 0x0114_a800;
const MOVFR2GR_S: u32 = 0x0114_b400;
const MOVFR2GR_D: u32 = 0x0114_b800;
/// `movcf2gr rd, fcc0`.
const MOVCF2GR: u32 = 0x0114_dc00;
const FCVT_S_D: u32 = 0x0119_1800;
const FCVT_D_S: u32 = 0x0119_2400;
const FTINTRZ_W_S: u32 = 0x011a_8400;
const FTINTRZ_W_D: u32 = 0x011a_8800;
const FTINTRZ_L_S: u32 = 0x011a_a400;
const FTINTRZ_L_D: u32 = 0x011a_a800;
const FFINT_S_L: u32 = 0x011d_1800;
const FFINT_D_L: u32 = 0x011d_2800;
const FCMP_S: u32 = 0x0c10_0000;
const FCMP_D: u32 = 0x0c20_0000;

pub const SYSCALL: u32 = 0x002b_0000;
/// `break 0`: a trap.
pub const BREAK: u32 = 0x002a_0000;
/// `break 7`: a division by zero, as compilers of C mark it.
const BREAK_DIVZERO: u32 = BREAK | 7;
/// `break 6`: an overflow.
const BREAK_OVERFLOW: u32 = BREAK | 6;

fn fits12(x: i64) -> bool {
    (-2048..2048).contains(&x)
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
        |i| matches!(i, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Syscall { .. } | Inst::UnwindTo { .. }),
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
    /// A conditional branch, ±128 KiB.
    B16,
    /// `b`, ±128 MiB.
    B26,
    /// `pcaddu18i` + `jirl`, ±128 GiB.
    Pair,
    /// The address of a table of jumps, by `pcaddu12i`: ±2 GiB.
    Table,
}

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their shortest form: a branch alone, a `b`
/// alone. When one does not reach, [`Asm::finish`] says which, and the
/// function is written again with longer forms for those: an inverted branch
/// over a `b`, then over `pcaddu18i` + `jirl`.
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
    /// What the unwinder needs: the calls (those that may unwind with the
    /// index of their landing block in place of a landing pad) and the
    /// rules, in DWARF numbers (those of the registers here).
    pub unwind: Unwind,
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
            unwind: Unwind::default(),
        }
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

    fn word_at(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"))
    }

    pub fn addi(&mut self, rd: u8, rs: u8, imm: i32) {
        self.alu_imm(ImmOp::AddiD, rd, rs, imm)
    }

    fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        self.word(enc_3r(op.code(), rd, a, b))
    }

    pub fn alu_imm(&mut self, op: ImmOp, rd: u8, rs: u8, imm: i32) {
        let (code, range) = op.code();
        assert!(range.contains(&imm), "{op:?} with {imm}");
        self.word(enc_i12(code, rd, rs, imm))
    }

    pub fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.alu(AluOp::Or, rd, rs, ZERO)
        }
    }

    /// Any 64-bit constant into `rd`: the low 32 bits by `lu12i.w` and `ori`
    /// (sign-extended), then bits 32 to 51 by `lu32i.d` and the 12 above by
    /// `lu52i.d`, when they are not the extension of the bits below.
    pub fn li(&mut self, rd: u8, x: i64) {
        if x & 0x000f_ffff_ffff_ffff == 0 && x != 0 {
            return self.word(enc_i12(LU52I_D, rd, ZERO, (x >> 52) as i32));
        }
        let low = x as i32;
        if fits12(low as i64) {
            self.alu_imm(ImmOp::AddiW, rd, ZERO, low);
        } else {
            let (hi, lo) = (low >> 12, low & 0xfff);
            if hi == 0 {
                self.alu_imm(ImmOp::Ori, rd, ZERO, lo);
            } else {
                self.word(enc_i20(LU12I_W, rd, hi));
                if lo != 0 {
                    self.alu_imm(ImmOp::Ori, rd, rd, lo);
                }
            }
        }
        // What the register holds, and what it would with bits 32 to 51 set.
        let mut have = low as i64;
        let to_52 = (x << 12) >> 12;
        if have != to_52 {
            self.word(enc_i20(LU32I_D, rd, (to_52 >> 32) as i32));
            have = to_52;
        }
        if have != x {
            self.word(enc_i12(LU52I_D, rd, rd, (x >> 52) as i32));
        }
    }

    /// A load or a store at `base + off`: `op(base, off12)` gives the
    /// instruction. Far offsets go through `t7`.
    fn mem(&mut self, base: u8, off: i32, op: impl Fn(u8, i32) -> u32) {
        if fits12(off as i64) {
            return self.word(op(base, off));
        }
        self.li(AT, off as i64);
        self.alu(AluOp::AddD, AT, AT, base);
        self.word(op(AT, 0))
    }

    /// `rd = base + off`, for any offset.
    fn add_off(&mut self, rd: u8, base: u8, off: i32) {
        if fits12(off as i64) {
            self.addi(rd, base, off)
        } else {
            self.li(AT, off as i64);
            self.alu(AluOp::AddD, rd, base, AT)
        }
    }

    pub fn load_w(&mut self, w: Width, rd: u8, base: u8, off: i32) {
        let code = match w {
            Width::X => LoadOp::D as u32,
            Width::S => FLD_S,
            Width::D => FLD_D,
        };
        self.mem(base, off, |b, o| enc_i12(code, rd, b, o))
    }

    pub fn store_w(&mut self, w: Width, rs: u8, base: u8, off: i32) {
        let code = match w {
            Width::X => StoreOp::D as u32,
            Width::S => FST_S,
            Width::D => FST_D,
        };
        self.mem(base, off, |b, o| enc_i12(code, rs, b, o))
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
            self.alu(AluOp::SubD, SP, SP, AT)
        }
    }

    /// `bl` to a symbol.
    pub fn call(&mut self, sym: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::LaB26, symbol: sym.into(), addend: 0 });
        self.word(BL)
    }

    /// `ret`, which is `jirl zero, ra, 0`.
    pub fn ret(&mut self) {
        self.word(enc_b16(JIRL, RA, ZERO, 0))
    }

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(self.first_form);
        }
        (self.forms[site], site)
    }

    fn far_jump(&mut self, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Pair, target, site });
        self.word(enc_i20(PCADDU18I, AT, 0));
        self.word(enc_b16(JIRL, AT, ZERO, 0));
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B26, target, site });
            self.word(B);
        } else {
            self.far_jump(target, site)
        }
    }

    fn branch_to(&mut self, cond: Cond, a: u8, b: u8, target: usize) {
        let (form, site) = self.next_form();
        match form {
            0 => {
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B16, target, site });
                self.word(enc_b16(cond as u32, a, b, 0));
            }
            1 => {
                self.word(enc_b16(cond.invert() as u32, a, b, 8));
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B26, target, site });
                self.word(B);
            }
            _ => {
                self.word(enc_b16(cond.invert() as u32, a, b, 12));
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
        match bits {
            8 => self.alu_imm(ImmOp::Andi, rd, rs, 255),
            16 | 32 => self.word(enc_2r(BSTRPICK_D | ((bits - 1) << 16), rd, rs)),
            _ => self.mv(rd, rs),
        }
    }

    /// The low `bits` of `rs`, sign-extended, into `rd`.
    fn sext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.word(enc_2r(EXT_W_B, rd, rs)),
            16 => self.word(enc_2r(EXT_W_H, rd, rs)),
            32 => self.alu_imm(ImmOp::SlliW, rd, rs, 0),
            _ => self.mv(rd, rs),
        }
    }

    /// The registers and the stack pointer of the caller, before a return.
    fn epilogue(&mut self, frame: &Frame) {
        for (i, &s) in frame.saved.iter().enumerate() {
            let w = if s >= F0 { Width::D } else { Width::X };
            self.load_w(w, s, FP, Frame::saved_offset(i));
        }
        // The rules of the unwinder follow each step; the code
        // after `ret` has the rules of before.
        self.rule(Cfi::Remember);
        for &s in &frame.saved {
            self.rule(Cfi::Restored(s));
        }
        self.load_w(Width::X, RA, FP, -8);
        self.rule(Cfi::Restored(RA));
        self.mv(AT, FP);
        self.rule(if frame.home == 0 { Cfi::DefCfaRegister(AT) } else { Cfi::DefCfa(AT, frame.home) });
        self.load_w(Width::X, FP, AT, -16);
        self.rule(Cfi::Restored(FP));
        if frame.home == 0 {
            self.mv(SP, AT);
        } else {
            self.addi(SP, AT, frame.home as i32);
        }
        self.rule(Cfi::DefCfa(SP, 0));
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AluImm { op, dst, src, imm } => self.alu_imm(*op, r(dst), r(src), *imm),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::Zext { dst, src, bits } => self.zext(r(dst), r(src), *bits),
            // `bstrpick.d`; `bstrins.d` of zeros.
            Inst::Field { dst, src, low, bits } => {
                self.word(enc_2r(BSTRPICK_D | ((low + bits - 1) << 16) | (low << 10), r(dst), r(src)))
            }
            Inst::Clear { dst, src, bits } => {
                self.mv(r(dst), r(src));
                self.word(enc_2r(BSTRINS_D | ((bits - 1) << 16), r(dst), ZERO));
            }
            Inst::Sext { dst, src, bits } => self.sext(r(dst), r(src), *bits),
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off } => {
                let rd = r(dst);
                self.mem(r(base), *off, |b, o| enc_i12(*op as u32, rd, b, o))
            }
            Inst::Store { op, src, base, off } => {
                let rs = r(src);
                self.mem(r(base), *off, |b, o| enc_i12(*op as u32, rs, b, o))
            }
            Inst::FLoad { double, dst, base, off } => {
                self.load_w(if *double { Width::D } else { Width::S }, r(dst), r(base), *off)
            }
            Inst::FStore { double, src, base, off } => {
                self.store_w(if *double { Width::D } else { Width::S }, r(src), r(base), *off)
            }
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it: `$t7` only.
                let Place { round, bias, .. } = frame.slot_places[*i as usize];
                let d = r(dst);
                self.add_off(d, FP, frame.offset(FrameRef::Slot(*i)) + bias as i32);
                self.li(AT, -(round as i64));
                self.alu(AluOp::And, d, d, AT);
            }
            Inst::LeaFrame { dst, at } => self.add_off(r(dst), FP, frame.offset(*at)),
            // A rounded slot: all the bytes the frame keeps for it.
            Inst::ZeroSlot { slot, size } => {
                let bias = frame.slot_places[*slot as usize].bias;
                self.zero(frame.offset(FrameRef::Slot(*slot)), *size + bias)
            }
            Inst::LoadFrame { w, dst, at } => self.load_w(*w, r(dst), FP, frame.offset(*at)),
            Inst::StoreFrame { w, src, at } => self.store_w(*w, r(src), FP, frame.offset(*at)),
            Inst::StoreArg { w, src, off } => self.store_w(*w, r(src), SP, *off),
            Inst::StackAlloc { size, align, dst } => {
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(16) as i32;
                self.add_off(n, n, 15 + extra);
                self.li(AT, -16);
                self.alu(AluOp::And, n, n, AT);
                self.alu(AluOp::SubD, SP, SP, n);
                self.add_off(d, SP, frame.outgoing as i32);
                if *align > 16 {
                    self.add_off(d, d, *align as i32 - 1);
                    self.li(AT, -(*align as i64));
                    self.alu(AluOp::And, d, d, AT);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => self.mv(SP, r(src)),
            Inst::LeaSym { dst, sym } => {
                let at = self.code.len() as u32;
                for (offset, kind) in [(at, RelocKind::LaPcalaHi20), (at + 4, RelocKind::LaPcalaLo12)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(enc_i20(PCALAU12I, r(dst), 0));
                self.addi(r(dst), r(dst), 0);
            }
            Inst::LoadGot { dst, sym } => {
                let at = self.code.len() as u32;
                for (offset, kind) in [(at, RelocKind::LaGotHi20), (at + 4, RelocKind::LaGotLo12)] {
                    self.relocs.push(CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 });
                }
                self.word(enc_i20(PCALAU12I, r(dst), 0));
                self.load_w(Width::X, r(dst), r(dst), 0);
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.call(sym);
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
            }
            Inst::CallReg { target, .. } => {
                let at = self.code.len() as u32;
                self.word(enc_b16(JIRL, r(target), RA, 0));
                self.unwind.calls.push(CallSite { start: at, end: at + 4, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.unwind.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { .. } => self.word(SYSCALL),
            Inst::TableJump { index, table, targets } => {
                // The entries are the distances of the blocks from the
                // table, whose address is that of the `pcaddu12i` plus the
                // parts `finish` writes: the low one in the load, then in
                // the jump, after the entry it brought.
                self.tables.jump(*table, targets, None);
                self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Table, target: *table, site: 0 });
                self.word(enc_i20(PCADDU12I, AT2, 0));
                self.word(enc_3r(ALSL_D | 1 << 15, AT, r(index), AT2));
                self.word(enc_i12(LoadOp::W as u32, AT, AT, 0));
                self.alu(AluOp::AddD, AT, AT, AT2);
                self.word(enc_b16(JIRL, AT, ZERO, 0));
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => self.branch_to(*cond, r(a), r(b), *target),
            Inst::Ret { to, .. } => {
                if !frame.bare {
                    self.epilogue(frame);
                }
                match to {
                    None => self.ret(),
                    Some(Sibling::Symbol(sym)) => {
                        let (offset, symbol) = (self.code.len() as u32, sym.clone());
                        self.relocs.push(CodeReloc { offset, kind: RelocKind::LaB26, symbol, addend: 0 });
                        self.word(B)
                    }
                    Some(Sibling::Register(r)) => self.word(enc_b16(JIRL, r.num(), ZERO, 0)),
                }
                if !frame.bare {
                    self.rule(Cfi::Restore);
                }
            }
            Inst::Trap => self.word(BREAK),
            Inst::Div { op, word, dst, a, b, min, check } => {
                let (a, b) = (r(a), r(b));
                // Division by zero.
                if *check {
                    self.word(with_offset(BNEZ | (n(b) << 5), 8));
                    self.word(BREAK_DIVZERO);
                }
                // The overflow of `min / -1`.
                if let Some(min) = min {
                    self.addi(AT, b, 1);
                    let not_minus_one = self.forward(BNEZ | (n(AT) << 5));
                    self.li(AT, *min);
                    self.word(enc_b16(Cond::Ne as u32, a, AT, 8));
                    self.word(BREAK_OVERFLOW);
                    self.here(not_minus_one);
                }
                self.word(enc_3r(op.code(*word), r(dst), a, b));
            }
            Inst::FAlu { op, double, dst, a, b } => self.word(enc_3r(op.code(*double), r(dst), r(a), r(b))),
            Inst::FMadd { sub, double, dst, a, b, c } => {
                let op = match (sub, double) {
                    (false, false) => FMADD_S,
                    (false, true) => FMADD_D,
                    (true, false) => FMSUB_S,
                    (true, true) => FMSUB_D,
                };
                self.word(enc_4r(op, r(dst), r(a), r(b), r(c)))
            }
            Inst::Bits { word, dst, src } => self.word(enc_2r(*word, r(dst), r(src))),
            Inst::FNeg { double, dst, src } => self.word(enc_2r(if *double { FNEG_D } else { FNEG_S }, r(dst), r(src))),
            Inst::FSqrt { double, dst, src } => {
                self.word(enc_2r(if *double { FSQRT_D } else { FSQRT_S }, r(dst), r(src)))
            }
            Inst::FRint { double, dst, src } => {
                self.word(enc_2r(if *double { FRINT_D } else { FRINT_S }, r(dst), r(src)))
            }
            Inst::FMov { dst, src } => {
                if dst != src {
                    self.word(enc_2r(FMOV_D, r(dst), r(src)))
                }
            }
            Inst::FCmp { cond, double, dst, a, b } => {
                self.fcmp(*cond, *double, r(a), r(b));
                self.word(enc_2r(MOVCF2GR, r(dst), 0));
            }
            Inst::CvtIF { double, unsigned, dst, src } => self.i_to_f(*double, *unsigned, r(dst), r(src)),
            Inst::CvtFF { to_double, dst, src } => {
                self.word(enc_2r(if *to_double { FCVT_D_S } else { FCVT_S_D }, r(dst), r(src)))
            }
            Inst::MovIF { double, dst, src } => {
                self.word(enc_2r(if *double { MOVGR2FR_D } else { MOVGR2FR_W }, r(dst), r(src)))
            }
            Inst::MovFI { double, dst, src } => {
                self.word(enc_2r(if *double { MOVFR2GR_D } else { MOVFR2GR_S }, r(dst), r(src)))
            }
            Inst::FToI { double, signed, bits, dst, src } => self.f_to_i(*double, *signed, *bits, r(dst), r(src)),
            Inst::FSelect { dst, cond, a, b } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                self.word(with_offset(BEQZ | (n(r(cond)) << 5), 12));
                self.word(enc_2r(FMOV_D, d, a));
                self.word(with_offset(B, 8));
                self.word(enc_2r(FMOV_D, d, b));
            }
        }
    }

    /// Zeros in the `size` bytes at `fp + off`, which [`slot_align`] aligned
    /// for these stores: 8 bytes at a time, in a loop beyond a few, then 4, 2
    /// and 1.
    fn zero(&mut self, off: i32, size: u32) {
        let words = (size / 8) as i32;
        let store = |asm: &mut Asm, op: StoreOp, off: i32| asm.mem(FP, off, |b, o| enc_i12(op as u32, ZERO, b, o));
        if words <= 8 {
            for i in 0..words {
                store(self, StoreOp::D, off + 8 * i);
            }
        } else {
            // The end first: a far address goes through `t7`.
            self.add_off(AT2, FP, off + 8 * words);
            self.add_off(AT, FP, off);
            self.word(enc_i12(StoreOp::D as u32, ZERO, AT, 0));
            self.addi(AT, AT, 8);
            self.word(enc_b16(Cond::Ne as u32, AT, AT2, -8));
        }
        let mut at = off + 8 * words;
        for (bytes, op) in [(4, StoreOp::W), (2, StoreOp::H), (1, StoreOp::B)] {
            if size & bytes != 0 {
                store(self, op, at);
                at += bytes as i32;
            }
        }
    }

    /// `fcmp.cond fcc0, a, b`.
    fn fcmp(&mut self, cond: FloatCond, double: bool, a: u8, b: u8) {
        let op = if double { FCMP_D } else { FCMP_S };
        self.word(enc_3r(op | ((cond as u32) << 15), 0, a, b))
    }

    /// A 64-bit integer to a float. `ffint` reads a signed integer: one with
    /// its top bit set, read unsigned, is halved first (its lowest bit kept
    /// for the rounding), and the result doubled.
    fn i_to_f(&mut self, double: bool, unsigned: bool, dst: u8, src: u8) {
        let ffint = if double { FFINT_D_L } else { FFINT_S_L };
        let big = unsigned.then(|| self.forward(enc_b16(Cond::Lt as u32, src, ZERO, 0)));
        self.word(enc_2r(MOVGR2FR_D, dst, src));
        self.word(enc_2r(ffint, dst, dst));
        if let Some(big) = big {
            let done = self.forward(B);
            self.here(big);
            self.alu_imm(ImmOp::SrliD, AT, src, 1);
            self.alu_imm(ImmOp::Andi, AT2, src, 1);
            self.alu(AluOp::Or, AT, AT, AT2);
            self.word(enc_2r(MOVGR2FR_D, dst, AT));
            self.word(enc_2r(ffint, dst, dst));
            self.word(enc_3r(FOp::Add.code(double), dst, dst, dst));
            self.here(done);
        }
    }

    /// Float to integer. `ftintrz` rounds towards zero, saturates, and gives
    /// 0 for NaN, to a signed integer of 32 or 64 bits. The other types are
    /// clamped from the 64-bit result; unsigned 64 bits, at and above 2^63,
    /// converts the value less 2^63.
    fn f_to_i(&mut self, double: bool, signed: bool, bits: u32, dst: u8, src: u8) {
        let to_l = if double { FTINTRZ_L_D } else { FTINTRZ_L_S };
        match (bits, signed) {
            (32, true) => {
                self.word(enc_2r(if double { FTINTRZ_W_D } else { FTINTRZ_W_S }, FAT, src));
                self.word(enc_2r(MOVFR2GR_S, dst, FAT));
            }
            (64, true) => {
                self.word(enc_2r(to_l, FAT, src));
                self.word(enc_2r(MOVFR2GR_D, dst, FAT));
            }
            (64, false) => {
                // 2^63, as a float of the type of `src`.
                if double {
                    self.li(AT, 0x43e0_0000_0000_0000);
                    self.word(enc_2r(MOVGR2FR_D, FAT, AT));
                } else {
                    self.li(AT, 0x5f00_0000);
                    self.word(enc_2r(MOVGR2FR_W, FAT, AT));
                }
                // 2^63 <= src: false for NaN.
                self.fcmp(FloatCond::Le, double, FAT, src);
                let big = self.forward(BCNEZ);
                self.word(enc_2r(to_l, FAT, src));
                self.word(enc_2r(MOVFR2GR_D, dst, FAT));
                // A negative result becomes 0.
                self.alu_imm(ImmOp::SraiD, AT, dst, 63);
                self.word(enc_3r(ANDN, dst, dst, AT));
                let done = self.forward(B);
                self.here(big);
                self.word(enc_3r(FOp::Sub.code(double), FAT, src, FAT));
                self.word(enc_2r(to_l, FAT, FAT));
                self.word(enc_2r(MOVFR2GR_D, dst, FAT));
                self.li(AT, i64::MIN);
                self.alu(AluOp::AddD, dst, dst, AT);
                self.here(done);
            }
            _ => {
                self.word(enc_2r(to_l, FAT, src));
                self.word(enc_2r(MOVFR2GR_D, dst, FAT));
                let (min, max) =
                    if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, (1i64 << bits) - 1) };
                self.li(AT, max);
                self.word(enc_b16(Cond::Ge as u32, AT, dst, 8));
                self.mv(dst, AT);
                let low = if min == 0 {
                    ZERO
                } else {
                    self.li(AT, min);
                    AT
                };
                self.word(enc_b16(Cond::Ge as u32, dst, low, 8));
                self.mv(dst, low);
                // The form of the type: `i32` sign-extended, the smaller ones
                // zero-extended.
                if bits == 32 {
                    self.sext(dst, dst, 32)
                } else if signed {
                    self.zext(dst, dst, bits)
                }
            }
        }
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
                FixKind::B16 => (-(1 << 17)..(1 << 17)).contains(&rel),
                FixKind::B26 => (-(1 << 27)..(1 << 27)).contains(&rel),
                FixKind::Pair => (-(1i64 << 37)..(1i64 << 37) - (1 << 17)).contains(&rel),
                FixKind::Table => {
                    assert!((-(1i64 << 31)..(1i64 << 31) - 2048).contains(&rel), "a function of more than 2 GiB");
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
            match kind {
                FixKind::B16 | FixKind::B26 => self.patch(at, with_offset(self.word_at(at), rel as i32)),
                FixKind::Pair => {
                    let (hi, lo) = hi_lo18(rel);
                    self.patch(at, enc_i20(PCADDU18I, AT, hi));
                    self.patch(at + 4, enc_b16(JIRL, AT, ZERO, lo));
                }
                FixKind::Table => {
                    let hi = (rel + 0x800) >> 12;
                    let lo = (rel - (hi << 12)) as i32;
                    self.patch(at, enc_i20(PCADDU12I, AT2, hi as i32));
                    self.patch(at + 8, enc_i12(LoadOp::W as u32, AT, AT, lo));
                    self.patch(at + 16, enc_b16(JIRL, AT, ZERO, lo));
                }
            }
        }
        self.tables.write(&mut self.code, &self.block_at, ByteOrder::Little);
        Ok(())
    }
}

/// Splits a relative address into the parts of `pcaddu18i` and of the 18-bit
/// signed offset `jirl` adds after.
pub fn hi_lo18(x: i64) -> (i32, i32) {
    let hi = (x + (1 << 17)) >> 18;
    let lo = x - (hi << 18);
    (hi as i32, lo as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As an assembler of the architecture writes them.
    #[test]
    fn known_encodings() {
        let (a0, a1, a2) = (A0, A1, A2);
        let (fa0, fa1, fa2) = (FA0, FA0 + 1, FA0 + 2);
        assert_eq!(enc_3r(AluOp::AddW.code(), a0, a1, a2), 0x0010_18a4);
        assert_eq!(enc_3r(AluOp::AddD.code(), a0, a1, a2), 0x0010_98a4);
        assert_eq!(enc_3r(AluOp::SubD.code(), a0, a1, a2), 0x0011_98a4);
        assert_eq!(enc_3r(AluOp::Sltu.code(), a0, a1, a2), 0x0012_98a4);
        assert_eq!(enc_3r(AluOp::Maskeqz.code(), a0, a1, a2), 0x0013_18a4);
        assert_eq!(enc_3r(AluOp::Masknez.code(), a0, a1, a2), 0x0013_98a4);
        assert_eq!(enc_3r(AluOp::Nor.code(), a0, a1, a2), 0x0014_18a4);
        assert_eq!(enc_3r(AluOp::Xor.code(), a0, a1, a2), 0x0015_98a4);
        assert_eq!(enc_3r(ANDN, a0, a1, a2), 0x0016_98a4);
        assert_eq!(enc_3r(AluOp::SraW.code(), a0, a1, a2), 0x0018_18a4);
        assert_eq!(enc_3r(AluOp::SraD.code(), a0, a1, a2), 0x0019_98a4);
        assert_eq!(enc_3r(AluOp::MulW.code(), a0, a1, a2), 0x001c_18a4);
        assert_eq!(enc_3r(AluOp::MulD.code(), a0, a1, a2), 0x001d_98a4);
        assert_eq!(enc_3r(AluOp::MulhW.code(), a0, a1, a2), 0x001c_98a4);
        assert_eq!(enc_3r(AluOp::MulhWu.code(), a0, a1, a2), 0x001d_18a4);
        assert_eq!(enc_3r(AluOp::MulhD.code(), a0, a1, a2), 0x001e_18a4);
        assert_eq!(enc_3r(AluOp::MulhDu.code(), a0, a1, a2), 0x001e_98a4);
        assert_eq!(enc_3r(DivOp::Div.code(true), a0, a1, a2), 0x0020_18a4);
        assert_eq!(enc_3r(DivOp::Modu.code(true), a0, a1, a2), 0x0021_98a4);
        assert_eq!(enc_3r(DivOp::Div.code(false), a0, a1, a2), 0x0022_18a4);
        assert_eq!(enc_3r(DivOp::Mod.code(false), a0, a1, a2), 0x0022_98a4);
        assert_eq!(enc_3r(DivOp::Divu.code(false), a0, a1, a2), 0x0023_18a4);
        assert_eq!(enc_3r(DivOp::Modu.code(false), a0, a1, a2), 0x0023_98a4);
        let imm = |op: ImmOp, x: i32| {
            let mut asm = Asm::new(0, vec![]);
            asm.alu_imm(op, a0, a1, x);
            asm.word_at(0)
        };
        assert_eq!(imm(ImmOp::SlliW, 5), 0x0040_94a4);
        assert_eq!(imm(ImmOp::SlliD, 37), 0x0041_94a4);
        assert_eq!(imm(ImmOp::SrliW, 5), 0x0044_94a4);
        assert_eq!(imm(ImmOp::SrliD, 37), 0x0045_94a4);
        assert_eq!(imm(ImmOp::SraiW, 5), 0x0048_94a4);
        assert_eq!(imm(ImmOp::SraiD, 37), 0x0049_94a4);
        assert_eq!(imm(ImmOp::Slti, -3), 0x023f_f4a4);
        assert_eq!(imm(ImmOp::Sltui, -3), 0x027f_f4a4);
        assert_eq!(imm(ImmOp::AddiW, -3), 0x02bf_f4a4);
        assert_eq!(imm(ImmOp::AddiD, -3), 0x02ff_f4a4);
        assert_eq!(imm(ImmOp::Andi, 4095), 0x037f_fca4);
        assert_eq!(imm(ImmOp::Ori, 4095), 0x03bf_fca4);
        assert_eq!(imm(ImmOp::Xori, 4095), 0x03ff_fca4);
        assert_eq!(enc_i12(LU52I_D, a0, a1, -3), 0x033f_f4a4);
        assert_eq!(enc_i20(LU12I_W, a0, -3), 0x15ff_ffa4);
        assert_eq!(enc_i20(LU32I_D, a0, -3), 0x17ff_ffa4);
        assert_eq!(enc_i20(PCALAU12I, a0, -3), 0x1bff_ffa4);
        assert_eq!(enc_i20(PCADDU18I, a0, -3), 0x1fff_ffa4);
        assert_eq!(enc_2r(BSTRPICK_D | (31 << 16), a0, a1), 0x00df_00a4);
        assert_eq!(enc_2r(BSTRPICK_D | (15 << 16), a0, a1), 0x00cf_00a4);
        assert_eq!(enc_2r(EXT_W_H, a0, a1), 0x0000_58a4);
        assert_eq!(enc_2r(EXT_W_B, a0, a1), 0x0000_5ca4);
        assert_eq!(enc_i12(LoadOp::B as u32, a0, a1, -3), 0x283f_f4a4);
        assert_eq!(enc_i12(LoadOp::D as u32, a0, a1, -3), 0x28ff_f4a4);
        assert_eq!(enc_i12(LoadOp::Hu as u32, a0, a1, -3), 0x2a7f_f4a4);
        assert_eq!(enc_i12(LoadOp::Wu as u32, a0, a1, -3), 0x2abf_f4a4);
        assert_eq!(enc_i12(StoreOp::B as u32, a0, a1, -3), 0x293f_f4a4);
        assert_eq!(enc_i12(StoreOp::W as u32, a0, a1, -3), 0x29bf_f4a4);
        assert_eq!(enc_i12(FLD_S, fa0, a1, -3), 0x2b3f_f4a0);
        assert_eq!(enc_i12(FST_S, fa0, a1, -3), 0x2b7f_f4a0);
        assert_eq!(enc_i12(FLD_D, fa0, a1, -3), 0x2bbf_f4a0);
        assert_eq!(enc_i12(FST_D, fa0, a1, -3), 0x2bff_f4a0);
        assert_eq!(enc_3r(FOp::Add.code(false), fa0, fa1, fa2), 0x0100_8820);
        assert_eq!(enc_3r(FOp::Add.code(true), fa0, fa1, fa2), 0x0101_0820);
        assert_eq!(enc_3r(FOp::Sub.code(true), fa0, fa1, fa2), 0x0103_0820);
        assert_eq!(enc_3r(FOp::Mul.code(false), fa0, fa1, fa2), 0x0104_8820);
        // fmadd.d $fa0, $fa1, $fa2, $fa3 / fmsub.s $fa0, $fa1, $fa2, $fa3
        assert_eq!(enc_4r(FMADD_D, fa0, fa1, fa2, fa2 + 1), 0x0821_8820);
        assert_eq!(enc_4r(FMSUB_S, fa0, fa1, fa2, fa2 + 1), 0x0851_8820);
        assert_eq!(enc_3r(FOp::Div.code(true), fa0, fa1, fa2), 0x0107_0820);
        assert_eq!(enc_2r(FNEG_S, fa0, fa1), 0x0114_1420);
        assert_eq!(enc_2r(FNEG_D, fa0, fa1), 0x0114_1820);
        // fsqrt.s $fa0, $fa1; fsqrt.d $fa0, $fa1
        assert_eq!(enc_2r(FSQRT_S, fa0, fa1), 0x0114_4420);
        assert_eq!(enc_2r(FSQRT_D, fa0, fa1), 0x0114_4820);
        assert_eq!(enc_2r(FMOV_D, fa0, fa1), 0x0114_9820);
        assert_eq!(enc_2r(MOVGR2FR_W, fa0, a1), 0x0114_a4a0);
        assert_eq!(enc_2r(MOVGR2FR_D, fa0, a1), 0x0114_a8a0);
        assert_eq!(enc_2r(MOVFR2GR_S, a0, fa1), 0x0114_b424);
        assert_eq!(enc_2r(MOVFR2GR_D, a0, fa1), 0x0114_b824);
        assert_eq!(enc_2r(MOVCF2GR, a0, 0), 0x0114_dc04);
        assert_eq!(enc_2r(FCVT_S_D, fa0, fa1), 0x0119_1820);
        assert_eq!(enc_2r(FCVT_D_S, fa0, fa1), 0x0119_2420);
        assert_eq!(enc_2r(FTINTRZ_W_S, fa0, fa1), 0x011a_8420);
        assert_eq!(enc_2r(FTINTRZ_W_D, fa0, fa1), 0x011a_8820);
        assert_eq!(enc_2r(FTINTRZ_L_S, fa0, fa1), 0x011a_a420);
        assert_eq!(enc_2r(FTINTRZ_L_D, fa0, fa1), 0x011a_a820);
        assert_eq!(enc_2r(FFINT_S_L, fa0, fa1), 0x011d_1820);
        assert_eq!(enc_2r(FFINT_D_L, fa0, fa1), 0x011d_2820);
        let fcmp = |cond: FloatCond, double: bool| {
            let mut asm = Asm::new(0, vec![]);
            asm.fcmp(cond, double, fa1, fa2);
            asm.word_at(0)
        };
        assert_eq!(fcmp(FloatCond::Eq, false), 0x0c12_0820);
        assert_eq!(fcmp(FloatCond::Eq, true), 0x0c22_0820);
        assert_eq!(fcmp(FloatCond::Lt, true), 0x0c21_0820);
        assert_eq!(fcmp(FloatCond::Le, true), 0x0c23_0820);
        assert_eq!(fcmp(FloatCond::Une, true), 0x0c2c_0820);
        assert_eq!(fcmp(FloatCond::Une, false), 0x0c1c_0820);
        assert_eq!(with_offset(BEQZ | (n(a1) << 5), 64), 0x4000_40a0);
        assert_eq!(with_offset(BNEZ | (n(a1) << 5), 64), 0x4400_40a0);
        assert_eq!(with_offset(BCNEZ, 64), 0x4800_4100);
        assert_eq!(enc_b16(JIRL, a1, RA, 0), 0x4c00_00a1);
        assert_eq!(enc_b16(JIRL, RA, ZERO, 0), 0x4c00_0020); // ret
        assert_eq!(enc_b16(JIRL, a1, ZERO, 64), 0x4c00_40a0);
        assert_eq!(with_offset(B, 64), 0x5000_4000);
        assert_eq!(with_offset(B, -64), 0x53ff_c3ff);
        assert_eq!(with_offset(BL, 64), 0x5400_4000);
        assert_eq!(enc_b16(Cond::Eq as u32, a1, a2, 64), 0x5800_40a6);
        assert_eq!(enc_b16(Cond::Ne as u32, a1, a2, 64), 0x5c00_40a6);
        assert_eq!(enc_b16(Cond::Lt as u32, a1, a2, 64), 0x6000_40a6);
        assert_eq!(enc_b16(Cond::Ge as u32, a1, a2, 64), 0x6400_40a6);
        assert_eq!(enc_b16(Cond::Ltu as u32, a1, a2, 64), 0x6800_40a6);
        assert_eq!(enc_b16(Cond::Geu as u32, a1, a2, -64), 0x6fff_c0a6);
        assert_eq!(SYSCALL, 0x002b_0000);
        assert_eq!(BREAK_DIVZERO, 0x002a_0007);
        assert_eq!(enc_3r(AluOp::Or.code(), a0, a1, ZERO), 0x0015_00a4); // move a0, a1
        // bstrpick.d a0, a1, 20, 12; bstrins.d a0, zero, 11, 0.
        assert_eq!(enc_2r(BSTRPICK_D | (20 << 16) | (12 << 10), a0, a1), 0x00d4_30a4);
        assert_eq!(enc_2r(BSTRINS_D | (11 << 16), a0, ZERO), 0x008b_0004);
    }

    fn offset_of(w: u32) -> i32 {
        let low = (w >> 10) & 0xffff;
        let (bits, o) = match w >> 26 {
            0x10..=0x12 => (21, low | ((w & 0x1f) << 16)),
            0x14 | 0x15 => (26, low | ((w & 0x3ff) << 16)),
            _ => (16, low),
        };
        (((o << (32 - bits)) as i32) >> (32 - bits)) << 2
    }

    #[test]
    fn branch_and_jump_offsets_round_trip() {
        for off in (-(1 << 17)..(1 << 17)).step_by(4) {
            assert_eq!(offset_of(enc_b16(Cond::Lt as u32, 5, 6, off)), off);
        }
        for off in [-(1 << 22), -(1 << 17) - 4, -4, 0, 4, 1 << 17, (1 << 22) - 4] {
            assert_eq!(offset_of(with_offset(BNEZ | (7 << 5), off)), off);
            assert_eq!(with_offset(BNEZ | (7 << 5), off) & 0xfc00_03e0, BNEZ | (7 << 5));
        }
        for off in [-(1 << 27), -(1 << 22) - 4, -4, 0, 4, 1 << 22, (1 << 27) - 4] {
            assert_eq!(offset_of(with_offset(B, off)), off);
        }
        for rel in
            [-(1i64 << 37), -(1 << 27) - 4, -(1 << 17) - 4, -(1 << 17), -4, 0, 4, (1 << 17) - 4, 1 << 17, 1 << 30]
        {
            let (hi, lo) = hi_lo18(rel);
            assert!((-(1 << 17)..(1 << 17)).contains(&lo) && (-(1 << 19)..(1 << 19)).contains(&hi), "{rel}");
            assert_eq!(((hi as i64) << 18) + lo as i64, rel);
        }
    }

    /// Runs `addi.w`, `ori`, `lu12i.w`, `lu32i.d` and `lu52i.d` on one register.
    fn run(code: &[u8]) -> i64 {
        let mut x = 0i64;
        for w in code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
            let src = if (w >> 5) & 31 == 0 { 0 } else { x };
            let si12 = ((w << 10) as i32 >> 20) as i64;
            let si20 = ((w << 7) as i32 >> 12) as i64;
            x = match w & 0xffc0_0000 {
                0x0280_0000 => (src.wrapping_add(si12) as i32) as i64,
                0x0380_0000 => src | (si12 & 0xfff),
                0x0300_0000 => (src & 0x000f_ffff_ffff_ffff) | (si12 << 52),
                _ => match w & 0xfe00_0000 {
                    0x1400_0000 => ((si20 << 12) as i32) as i64,
                    0x1600_0000 => (x & 0xffff_ffff) | (si20 << 32),
                    _ => panic!("unexpected {w:#x}"),
                },
            };
        }
        x
    }

    #[test]
    fn constants_of_every_size() {
        let mut values =
            vec![0i64, 1, -1, 2047, -2048, 2048, -2049, 4095, 4096, 0x7fff_f800, 0x7fff_ffff, -0x8000_0000];
        values.extend([0x8000_0000, 0xffff_ffff, 0x1234_5678_9abc_def0, i64::MIN, i64::MAX, 0x0000_7fff_ffff_f800]);
        values.extend([0x43e0_0000_0000_0000, 0x5f00_0000, 0x000f_ffff_ffff_ffff, 0x0008_0000_0000_0000, 1 << 52]);
        values.extend([0xffff_ffff_0000_0000u64 as i64, 0x0000_0001_0000_0000, 0x7ff0_0000_8000_0000]);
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
            let mut asm = Asm::new(0, vec![]);
            asm.li(A0, x);
            assert!(asm.code.len() <= 16, "{x:#x}");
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
            bare: false,
        };
        let run = |fill: usize| {
            let mut a = Asm::new(2, vec![]);
            a.emit(&Inst::TableJump { index: Reg::phys(4), table: 0, targets: [0, 1, 0].into() }, &frame, None);
            a.block_at[1] = a.code.len();
            for _ in 0..fill {
                a.word(0x0340_0000);
            }
            a.finish().unwrap();
            let words: Vec<u32> = a.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
            words
        };
        // pcaddu12i $t8, 0; alsl.d $t7, $a0, $t8, 2; ld.w $t7, $t7,
        // 24; add.d $t7, $t7, $t8; jirl $zero, $t7, 24
        let near = run(1);
        assert_eq!(near[..5], [0x1c00_0014, 0x002c_d093, 0x2880_6273, 0x0010_d273, 0x4c00_1a60]);
        assert_eq!(near[6..], [-24i32 as u32, -4i32 as u32, -24i32 as u32]);
        // A low part below zero.
        // pcaddu12i $t8, 1; alsl.d $t7, $a0, $t8, 2; ld.w $t7, $t7,
        // -1004; add.d $t7, $t7, $t8; jirl $zero, $t7, -1004
        let far = run(0x300);
        assert_eq!(far[..5], [0x1c00_0034, 0x002c_d093, 0x28b0_5273, 0x0010_d273, 0x4ffc_1660]);
        assert_eq!(far[773..], [-0xc14i32 as u32, -0xc00i32 as u32, -0xc14i32 as u32]);
    }
}
