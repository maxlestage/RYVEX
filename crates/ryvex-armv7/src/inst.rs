//! ARMv7-A machine instructions in the A32 encoding (words of 4 bytes,
//! little-endian), with those of VFPv3-D16, and their encoding; in Thumb-2
//! when the build asks for it ([`thumb`]).
//!
//! Registers are numbered 0 to 15 for `r0` to `r15` and 16 to 31 for `d0` to
//! `d15`. An `f32` lives in the low half of a `d` register (`s0` of `d0`,
//! `s2` of `d1`...): the allocator gives `d` registers to both kinds of
//! floats, and the instructions of single precision name the even `s`
//! register of the `d` they are given. The odd ones are only read and
//! written where the convention of calls puts an `f32` there
//! ([`Inst::FInsertHigh`], [`Inst::FExtractHigh`]).
//!
//! `r11` is the frame pointer; `r12` and `lr` are the two registers of the
//! allocator for values in memory, `d14` and `d15` its two float ones. No
//! other register is kept aside: a pseudo-instruction never needs a
//! temporary. An address of the frame beyond what an instruction holds is
//! reached by moving the frame pointer there and back around the access
//! (`add`/`sub`, which leave the flags as they are).
//!
//! The flags (`cpsr`) pass from one instruction to the next: a comparison
//! is one instruction, what reads its flags (a conditional move, a branch,
//! an addition with carry) another, right after it. Nothing the allocator
//! puts between them changes the flags: its reloads and spills are loads and
//! stores.

use ryvex_codegen::arm::Level;
use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg};
use ryvex_codegen::unwind::{CallSite, Cfi};
use ryvex_codegen::{CodeReloc, RelocKind};

pub mod thumb;

pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
/// The number of a system call.
pub const R7: u8 = 7;
/// The frame pointer.
pub const FP: u8 = 11;
pub const IP: u8 = 12;
pub const SP: u8 = 13;
pub const LR: u8 = 14;
pub const PC: u8 = 15;
/// `d0`.
pub const D0: u8 = 16;

/// r4 to r10, d8 to d15 (r11 is the frame pointer, saved apart).
pub const CALLEE_SAVED: [u8; 15] =
    [R4, 5, 6, 7, 8, 9, 10, D0 + 8, D0 + 9, D0 + 10, D0 + 11, D0 + 12, D0 + 13, D0 + 14, D0 + 15];

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: r0 to r3, r12, lr, d0 to d7.
pub const CALLER_SAVED: u128 = span(R0, R3) | span(IP, IP) | span(LR, LR) | span(D0, D0 + 7);

/// Conditions, numbered as in the instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    /// Carry set: unsigned `>=`.
    Hs = 2,
    /// Carry clear: unsigned `<`.
    Lo = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
    Al = 14,
}

impl Cond {
    pub fn invert(self) -> Cond {
        use Cond::*;
        match self {
            Eq => Ne,
            Ne => Eq,
            Hs => Lo,
            Lo => Hs,
            Mi => Pl,
            Pl => Mi,
            Vs => Vc,
            Vc => Vs,
            Hi => Ls,
            Ls => Hi,
            Ge => Lt,
            Lt => Ge,
            Gt => Le,
            Le => Gt,
            Al => Al,
        }
    }

    fn bits(self) -> u32 {
        (self as u32) << 28
    }
}

/// Operations on a register and a second operand, numbered by their opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    And = 0,
    Eor = 1,
    Sub = 2,
    /// `b - a`.
    Rsb = 3,
    Add = 4,
    Adc = 5,
    Sbc = 6,
    /// `b - a - !carry`.
    Rsc = 7,
    Orr = 12,
    /// `a & !b`.
    Bic = 14,
}

/// The kinds of shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Lsl = 0,
    Lsr = 1,
    Asr = 2,
}

/// The second operand of an operation: a register, a constant that an
/// instruction holds ([`imm_fits`]), or a register shifted by 1 to 31.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op2 {
    Reg(Reg),
    Imm(u32),
    Shifted(Reg, Shift, u8),
}

/// Extensions of the low byte or halfword of a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ext {
    Sxtb,
    Sxth,
    Uxtb,
    Uxth,
}

/// Loads and stores of integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemOp {
    Word,
    Byte,
    Half,
}

/// Whether `vldr` and `vstr` hold the offset: a multiple of 4 below 1024
/// either way.
pub fn vmem_fits(off: i32) -> bool {
    off % 4 == 0 && (-1020..=1020).contains(&off)
}

impl MemOp {
    /// Whether the instruction holds this offset: 12 bits for words and
    /// bytes, 8 for halfwords, either sign.
    pub fn fits(self, off: i32) -> bool {
        let max = if self == MemOp::Half { 255 } else { 4095 };
        (-max..=max).contains(&off)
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

/// The products accumulated in a register ([`Inst::FMulAcc`]): the
/// product rounded, then added, as `vmul` and `vadd` compute them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MulAcc {
    /// `vmla`: `dst + a * b`.
    Add,
    /// `vmls`: `dst - a * b` (`dst + -(a * b)`).
    Sub,
    /// `vnmls`: `a * b - dst` (`-dst + a * b`).
    SubFrom,
}

/// Operations on the bits of one register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitOp {
    /// The zeros above the highest bit set (ARMv5T).
    Clz,
    /// The bits in the other order (ARMv6T2).
    Rbit,
    /// The bytes in the other order (ARMv6).
    Rev,
}

/// Float operations on one register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FUnOp {
    Neg,
    Sqrt,
}

/// How a value of the frame is read or written: an integer register (a
/// word, or a byte or a halfword zero-extended), the `f32` of a `d`
/// register, a `d` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    W,
    S,
    D,
    B,
    H,
}

impl Width {
    /// The load or the store of an integer register.
    fn mem_op(self) -> Option<MemOp> {
        match self {
            Width::W => Some(MemOp::Word),
            Width::B => Some(MemOp::Byte),
            Width::H => Some(MemOp::Half),
            Width::S | Width::D => None,
        }
    }
}

/// Where a value of the frame is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    /// A slot of the IR.
    Slot(u32),
    /// This many bytes into a slot of the IR (one aligned to 8 at most):
    /// what a load or a store of the slot reaches, without its address in
    /// a register.
    SlotAt(u32, i32),
    /// A spill slot.
    Spill(u32),
    /// The arguments passed on the stack to this function, this many bytes
    /// from the first.
    InArgAt(u32),
    /// The outgoing arguments and results of a call, this many bytes above
    /// the stack pointer.
    OutArg(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    /// `dst = a op b`, setting the flags when `s`.
    Alu {
        op: AluOp,
        s: bool,
        dst: Reg,
        a: Reg,
        b: Op2,
    },
    /// A copy between integer registers.
    Mov {
        dst: Reg,
        src: Reg,
    },
    /// `mov` (or `mvn` when `not`) of a second operand: a constant, a
    /// shifted register.
    MovOp {
        not: bool,
        dst: Reg,
        src: Op2,
    },
    /// `clz`, `rbit` or `rev`.
    Bits {
        op: BitOp,
        dst: Reg,
        src: Reg,
    },
    /// `dst = src` when the condition holds, else `dst` as it was.
    MovCond {
        cond: Cond,
        dst: Reg,
        src: Op2,
    },
    /// 1 when the flags say `cond`, else 0: `mov dst, #0` and `mov<cond>
    /// dst, #1` (in Thumb-2, `ite` and the two `mov`).
    SetCond {
        cond: Cond,
        dst: Reg,
    },
    /// Any 32-bit constant: `mov`, `mvn`, or `movw` and `movt`.
    LoadImm {
        dst: Reg,
        imm: u32,
    },
    /// `cmp a, b` (`cmn` when `neg`), when the condition holds.
    Cmp {
        cond: Cond,
        neg: bool,
        a: Reg,
        b: Op2,
    },
    Mul {
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// The 64 bits of the unsigned product.
    Umull {
        lo: Reg,
        hi: Reg,
        a: Reg,
        b: Reg,
    },
    /// The 64 bits of the signed product.
    Smull {
        lo: Reg,
        hi: Reg,
        a: Reg,
        b: Reg,
    },
    Ext {
        op: Ext,
        dst: Reg,
        src: Reg,
    },
    /// `ssat` or `usat`: `src` read as signed, clamped to the integers of
    /// `bits` bits (signed or unsigned).
    Sat {
        signed: bool,
        bits: u8,
        dst: Reg,
        src: Reg,
    },
    /// `dst = src` shifted by the low byte of `amount` (32 or more: 0, or
    /// the sign for `asr`).
    ShiftReg {
        op: Shift,
        dst: Reg,
        src: Reg,
        amount: Reg,
    },
    /// `dst = mem[base + off]`, zero-extended; the offset fits
    /// ([`MemOp::fits`]).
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
    /// An address in the frame.
    LeaFrame {
        dst: Reg,
        at: FrameRef,
    },
    /// A value in the frame: spills, reloads, arguments and results on the
    /// stack.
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
    /// Memory from the stack: `size` bytes (rounded up to 8; the register
    /// is written), above the outgoing arguments, its address in `dst`
    /// aligned to `align` (8 at least). The frame is addressed from fp,
    /// the outgoing arguments from sp.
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
    /// `movw` + `movt`: the address of a symbol; in position-independent
    /// code, relative to the place (`R_ARM_MOVW_PREL_NC`,
    /// `R_ARM_MOVT_PREL`), then `add dst, pc, dst`.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// The address of a symbol read from its entry of the global offset
    /// table (position-independent code): `ldr dst, [pc]` of the word after
    /// a `b` over it, the address of the entry relative to the place
    /// (`R_ARM_GOT_PREL`), then `ldr dst, [pc, dst]`.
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
    /// `blx`.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `svc #0`: the number in r7, arguments from r0, the result in r0.
    Svc {
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    Jump {
        target: usize,
    },
    /// To the block of `targets` of the number `index`, through the table of
    /// jumps `table`: a `b` for each, right after the jump, over which it
    /// adds four times the index to pc (see [`ryvex_codegen::switches`]).
    /// The index is below the length of the table.
    TableJump {
        index: Reg,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// To `target` if the flags say `cond`, else on.
    Branch {
        cond: Cond,
        target: usize,
    },
    /// The epilogue, then the return.
    Ret {
        rets: Vec<Reg>,
    },
    /// `udf`: an undefined instruction.
    Trap,
    /// `udf` when the flags say `cond`.
    TrapIf {
        cond: Cond,
    },
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in r0 and the selector in r1.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    FUn {
        op: FUnOp,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `dst = dst + a * b`, or the other [`MulAcc`]: the product rounded
    /// first, as a `vmul` then a `vadd` give it (VFPv2 has them).
    FMulAcc {
        op: MulAcc,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `vldr` of a `d` register (`double`) or of the `f32` of one at `base
    /// + off`: an offset that is a multiple of 4 below 1024 either way
    /// ([`vmem_fits`]), an address aligned to 4.
    FLoad {
        double: bool,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    /// `vstr`, as [`Inst::FLoad`].
    FStore {
        double: bool,
        src: Reg,
        base: Reg,
        off: i32,
    },
    /// A float constant, by its bits (those of an `f32` in the low 32):
    /// `vmov.f64` or `vmov.f32` of the 8 bits VFPv3 holds ([`vfp_imm`]);
    /// else, in A32, `vldr` from the pool of constants after the code of
    /// the function ([`Asm::finish`]). Thumb-2 has only the first (a
    /// function of Thumb code is aligned to 2 bytes, a pool of words would
    /// not be: [`crate::lower`] makes the others of integers there).
    FConst {
        double: bool,
        dst: Reg,
        bits: u64,
    },
    /// A copy of a whole `d` register.
    FMov {
        dst: Reg,
        src: Reg,
    },
    /// `dst = src` when the condition holds.
    FMovCond {
        cond: Cond,
        dst: Reg,
        src: Reg,
    },
    /// `vcmp` then `vmrs`: the flags of the comparison, unordered giving
    /// C and V.
    FCmp {
        double: bool,
        a: Reg,
        b: Reg,
    },
    /// `f32` to `f64` or back.
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// The integer of 32 bits in the low half of `src` to a float.
    CvtIF {
        double: bool,
        signed: bool,
        dst: Reg,
        src: Reg,
    },
    /// A float to an integer of 32 bits in the low half of `dst`: towards
    /// zero, saturating, NaN giving 0.
    CvtFI {
        double: bool,
        signed: bool,
        dst: Reg,
        src: Reg,
    },
    /// The bits of an integer register to the low half of a `d` register.
    MovIF {
        dst: Reg,
        src: Reg,
    },
    /// The bits of the low half of a `d` register (the high one when
    /// `high`) to an integer register.
    MovFI {
        high: bool,
        dst: Reg,
        src: Reg,
    },
    /// The 64 bits of two integer registers to a `d` register.
    MovIF64 {
        dst: Reg,
        lo: Reg,
        hi: Reg,
    },
    /// The `f32` of `src` to the high half of `dst`, a `d` register whose low
    /// half is kept.
    FInsertHigh {
        dst: Reg,
        src: Reg,
    },
    /// The high half of `src` as the `f32` of `dst`.
    FExtractHigh {
        dst: Reg,
        src: Reg,
    },
}

fn op2_regs(b: &mut Op2, f: &mut dyn FnMut(&mut Reg, Access)) {
    match b {
        Op2::Reg(r) | Op2::Shifted(r, ..) => f(r, Access::Use),
        Op2::Imm(_) => {}
    }
}

impl MachInst for Inst {
    fn leaves(&self) -> bool {
        matches!(self, Inst::Jump { .. } | Inst::TableJump { .. } | Inst::Branch { .. } | Inst::Ret { .. } | Inst::Trap)
    }

    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Alu { dst, a, b, .. } => {
                f(a, Use);
                op2_regs(b, f);
                f(dst, Def)
            }
            Inst::MovOp { dst, src, .. } => {
                op2_regs(src, f);
                f(dst, Def)
            }
            Inst::Bits { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::MovCond { dst, src, .. } => {
                op2_regs(src, f);
                f(dst, UseDef)
            }
            Inst::Cmp { a, b, .. } => {
                f(a, Use);
                op2_regs(b, f)
            }
            Inst::Mul { dst, a, b } | Inst::FAlu { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::Umull { lo, hi, a, b } | Inst::Smull { lo, hi, a, b } => {
                f(a, Use);
                f(b, Use);
                f(lo, Def);
                f(hi, Def)
            }
            Inst::ShiftReg { dst, src, amount, .. } => {
                f(src, Use);
                f(amount, Use);
                f(dst, Def)
            }
            Inst::MovIF64 { dst, lo, hi } => {
                f(lo, Use);
                f(hi, Use);
                f(dst, Def)
            }
            Inst::Mov { dst, src }
            | Inst::FMov { dst, src }
            | Inst::Ext { dst, src, .. }
            | Inst::Sat { dst, src, .. }
            | Inst::FUn { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFI { dst, src, .. }
            | Inst::MovIF { dst, src }
            | Inst::MovFI { dst, src, .. }
            | Inst::FExtractHigh { dst, src } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::FMovCond { dst, src, .. } | Inst::FInsertHigh { dst, src } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::FMulAcc { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, UseDef)
            }
            Inst::FLoad { dst, base, .. } => {
                f(base, Use);
                f(dst, Def)
            }
            Inst::FStore { src, base, .. } => {
                f(src, Use);
                f(base, Use)
            }
            Inst::LoadImm { dst, .. }
            | Inst::FConst { dst, .. }
            | Inst::SetCond { dst, .. }
            | Inst::LeaFrame { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. } => f(dst, Def),
            Inst::LoadFrame { dst, .. } => f(dst, Def),
            Inst::StoreFrame { src, .. } => f(src, Use),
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
            Inst::CallSym { args, rets, .. } | Inst::Svc { args, rets } => {
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::CallReg { target, args, rets } => {
                f(target, Use);
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::FCmp { a, b, .. } => {
                f(a, Use);
                f(b, Use)
            }
            Inst::Ret { rets } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableJump { index, .. } => f(index, Use),
            Inst::Jump { .. } | Inst::Branch { .. } | Inst::Trap | Inst::TrapIf { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(R0), Def);
                f(&mut Reg::phys(R1), Def)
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

    /// A constant, or in A32 an address in the frame: emitted again where
    /// it is read rather than kept in a register or spilled (its
    /// instructions write no other register and leave the flags, where
    /// there are some; sp and fp do not move where an address of the frame
    /// is read from them). In Thumb-2 an address of the frame stays a value:
    /// read back from near sp into a low register, it takes 2 bytes, often
    /// fewer than computing it again.
    fn remat(&self) -> Option<Inst> {
        let frame = matches!(self, Inst::LeaFrame { .. }) && !ryvex_codegen::thumb::current();
        (matches!(self, Inst::LoadImm { .. } | Inst::FConst { .. }) || frame).then(|| self.clone())
    }

    /// `mov` or `mvn` of 8 bits, alone in A32 and in Thumb-2; a float
    /// constant (`vmov` or `vldr`).
    fn remat_single(&self) -> bool {
        matches!(*self, Inst::LoadImm { imm, .. } if imm < 256 || !imm < 256) || matches!(self, Inst::FConst { .. })
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            _ => 0,
        }
    }
}

/// The frame of a function, below the frame pointer, which points at the
/// saved frame pointer of the caller (the return address above it, then
/// the arguments on the stack).
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 8 bytes of fp has its address rounded.
    pub slot_places: Vec<Place>,
    /// Where the spill slots start, down from it.
    pub spill_base: i32,
    /// The place of each spill slot, counted down from `spill_base` (the
    /// same as its number where there is none): those the code reads and
    /// writes the most are the nearest to sp.
    pub spill_at: Vec<u32>,
    /// The registers saved (see [`Frame::core`] and [`Frame::doubles`]).
    pub saved: Vec<u8>,
    /// The bytes from the frame pointer down to the stack pointer.
    pub size: u32,
    /// The function moves sp ([`Inst::StackAlloc`]): its outgoing
    /// arguments are found from sp, the memory it takes above them, at
    /// `outgoing` bytes, a multiple of 8.
    pub dynamic: bool,
    pub outgoing: u32,
    /// The bytes at the top of the frame, right below the arguments on the
    /// stack, where a function with variable arguments saves r0 to r3
    /// ([`ryvex_ir::Inst::StackArgs`]), a multiple of 8: the return address
    /// and the saved frame pointer are below them.
    pub home: u32,
    /// Position-independent code ([`ryvex_codegen::pic`]): the addresses
    /// of symbols are computed from that of the instruction.
    pub pic: bool,
    /// A function that calls nothing and has nothing in its frame: no frame
    /// pointer. It pushes the registers it saves with lr (`push {r4, lr}`,
    /// `pop {r4, pc}`), or nothing (a return is `bx lr`) when it saves none
    /// and writes no lr.
    pub leaf: Option<Leaf>,
}

/// See [`Frame::leaf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// The registers saved and lr are pushed.
    Pushes,
    /// Nothing is pushed.
    Bare,
}

impl Frame {
    /// The offset from the frame pointer.
    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::SlotAt(i, off) => self.slot_offsets[i as usize] + off,
            FrameRef::Spill(i) => {
                let at = self.spill_at.get(i as usize).copied().unwrap_or(i);
                self.spill_base - 8 * (at as i32 + 1)
            }
            FrameRef::InArgAt(b) => (8 + self.home + b) as i32,
            FrameRef::OutArg(b) => b as i32 - self.size as i32,
        }
    }

    /// The core registers saved (r4 to r10), which the prologue pushes with
    /// fp and lr.
    pub fn core(&self) -> Vec<u8> {
        self.saved.iter().copied().filter(|&r| r < D0).collect()
    }

    /// The `d` registers the prologue pushes below them (`vpush`): from the
    /// first saved to the last.
    pub fn doubles(&self) -> Option<(u8, u8)> {
        doubles(&self.saved)
    }

    /// The bytes of the registers saved below fp.
    pub fn saved_bytes(&self) -> u32 {
        saved_bytes(&self.saved)
    }

    /// The mask of `push` and `pop`: the core registers saved, fp, and lr
    /// (or pc, `last`).
    fn push_mask(&self, last: u8) -> u32 {
        let fp = if self.leaf.is_some() { 0 } else { 1 << FP };
        self.core().iter().fold(fp | (1 << last), |m, &r| m | (1 << r))
    }
}

/// See [`Frame::doubles`].
pub fn doubles(saved: &[u8]) -> Option<(u8, u8)> {
    let mut d = saved.iter().copied().filter(|&r| r >= D0);
    let first = d.next()?;
    Some(d.fold((first, first), |(a, b), r| (a.min(r), b.max(r))))
}

/// The bytes of the registers saved below fp: 4 for each core register, 8
/// for each `d` register of [`doubles`].
pub fn saved_bytes(saved: &[u8]) -> u32 {
    let core = saved.iter().filter(|&&r| r < D0).count() as u32;
    4 * core + doubles(saved).map_or(0, |(a, b)| 8 * (b - a + 1) as u32)
}

/// `vpush {d<first>-d<last>}` (`pop`: `vpop`), the same bits in A32 and in
/// Thumb-2.
fn vpush(first: u8, last: u8, pop: bool) -> u32 {
    let (vd, d) = dreg(first);
    let base = if pop { 0xecbd_0b00 } else { 0xed2d_0b00 };
    base | (d << 22) | (vd << 12) | (2 * (last - first + 1) as u32)
}

/// The number of DWARF of a register (the ARM DWARF ABI): r0 to r15 are 0
/// to 15, d0 to d31 are 256 to 287. An `f32` is in the low half of its `d`
/// register.
pub fn dwarf(r: u8) -> u16 {
    if r >= D0 { 256 + (r - D0) as u16 } else { r as u16 }
}

/// Whether a load or a store of the frame holds the offset `off` from the
/// frame pointer.
fn frame_fits(w: Width, off: i32) -> bool {
    match w.mem_op() {
        Some(op) => op.fits(off),
        None => (-1020..=1020).contains(&off),
    }
}

/// The constant as an instruction holds it (`rot:imm8`, 8 bits rotated
/// right by an even amount), if it can.
pub fn imm_fits(x: u32) -> Option<u32> {
    (0..16).find_map(|rot| {
        let v = x.rotate_left(2 * rot);
        (v < 256).then_some((rot << 8) | v)
    })
}

/// The 8 bits `abcdefgh` of `vmov.f64` or `vmov.f32` (VFPv3) that make
/// the float of bits `x` (an `f32` in the low 32), if they can: the sign
/// `a`, an exponent of -3 to 4 (`NOT(b)`, `b` repeated, `cd`), 4 bits of
/// mantissa (`efgh`), the others zero. Not 0.0, whose exponent is none of
/// those.
pub fn vfp_imm(double: bool, x: u64) -> Option<u32> {
    // The bits below the mantissa that is held, and the place of `b`.
    let (zeros, b_at, repeats) = if double { (48, 54, 8) } else { (19, 25, 5) };
    let top = if double { 63 } else { 31 };
    if (!double && x >> 32 != 0) || x & ((1 << zeros) - 1) != 0 {
        return None;
    }
    let b = (x >> b_at) & 1;
    let ones = (1 << repeats) - 1;
    if (x >> b_at) & ones != b * ones || (x >> (top - 1)) & 1 == b {
        return None;
    }
    Some((((x >> top) << 7) | (b << 6) | ((x >> zeros) & 0x3f)) as u32)
}

/// The bits of `x` as constants an instruction holds, each 8 bits at an
/// even position, from the lowest.
fn byte_chunks(mut x: u32) -> Vec<u32> {
    let mut chunks = vec![];
    while x != 0 {
        let at = x.trailing_zeros() & !1;
        let chunk = x & (0xff << at);
        chunks.push(chunk);
        x &= !chunk;
    }
    chunks
}

/// The number of an integer register in an instruction.
fn n(r: u8) -> u32 {
    debug_assert!(r < 16, "r{r} is not an integer register");
    r as u32
}

/// `(Vd, D)` of a `d` register: its number, in 4 bits and 1.
fn dreg(r: u8) -> (u32, u32) {
    debug_assert!((D0..D0 + 16).contains(&r), "{r} is not a d register");
    let d = (r - D0) as u32;
    (d & 15, d >> 4)
}

/// `(Vd, D)` of an `s` register: its number over 2, and its low bit.
fn sreg(s: u32) -> (u32, u32) {
    (s >> 1, s & 1)
}

/// The `s` register of the low half of a `d` register.
fn low(r: u8) -> u32 {
    2 * (r - D0) as u32
}

pub const UDF: u32 = 0xe7f0_00f0;
pub const SVC0: u32 = 0xef00_0000;
/// `push {fp, lr}`.
pub const PUSH_FP_LR: u32 = 0xe92d_4800;
/// `pop {fp, pc}`.
pub const POP_FP_PC: u32 = 0xe8bd_8800;
/// `bx lr`.
pub const BX_LR: u32 = 0xe12f_ff1e;
/// `vmrs APSR_nzcv, fpscr`.
const VMRS: u32 = 0xeef1_fa10;

/// A data-processing instruction: `cond op{s} rd, rn, op2`, with the bits
/// of the second operand already encoded (bit 25 for a constant).
fn enc_dp(cond: Cond, opcode: u32, s: bool, rn: u8, rd: u8, op2: u32) -> u32 {
    cond.bits() | (opcode << 21) | ((s as u32) << 20) | (n(rn) << 16) | (n(rd) << 12) | op2
}

/// The bits of a second operand.
fn enc_op2(b: Op2) -> u32 {
    match b {
        Op2::Reg(r) => n(r.num()),
        Op2::Imm(k) => (1 << 25) | imm_fits(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction")),
        Op2::Shifted(r, sh, amount) => {
            debug_assert!((1..32).contains(&amount), "a shift by {amount}");
            ((amount as u32) << 7) | ((sh as u32) << 5) | n(r.num())
        }
    }
}

/// A VFP data-processing instruction on three `d` registers.
fn enc_vfp_d(base: u32, d: u8, nn: u8, m: u8) -> u32 {
    let ((vd, dd), (vn, nb), (vm, mb)) = (dreg(d), dreg(nn), dreg(m));
    base | 0x100 | (dd << 22) | (vn << 16) | (vd << 12) | (nb << 7) | (mb << 5) | vm
}

/// The same on three `s` registers.
fn enc_vfp_s(base: u32, d: u32, nn: u32, m: u32) -> u32 {
    let ((vd, dd), (vn, nb), (vm, mb)) = (sreg(d), sreg(nn), sreg(m));
    base | (dd << 22) | (vn << 16) | (vd << 12) | (nb << 7) | (mb << 5) | vm
}

struct Fixup {
    at: usize,
    target: usize,
    /// Thumb-2: the condition of the branch, and its size: 2 bytes, 4, or
    /// 6 for a conditional branch over a `b.w` ([`Asm::shortened`]).
    cond: Cond,
    size: u8,
    /// Thumb-2: the low register a `cmp` with 0 before the branch reads
    /// (on `eq` or `ne`): the two are a `cbz` or a `cbnz` of 2 bytes where
    /// the block is ahead and near, else the `cmp` of 2 bytes and the
    /// branch, counted in `size`.
    zero: Option<u8>,
    /// An entry of a table of jumps, of 4 bytes wherever its block is.
    entry: bool,
}

pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    fixups: Vec<Fixup>,
    /// Where each table of jumps is, once written ([`Inst::TableJump`]).
    tables: std::collections::BTreeMap<usize, usize>,
    /// The code is Thumb-2 ([`thumb`]), not A32.
    pub thumb: bool,
    /// Thumb-2: whether the flags the instruction emitted next leaves are
    /// read after it, by a branch or a conditional instruction; when they
    /// are not, its encodings of 2 bytes that set them may be chosen.
    pub flags_live: bool,
    /// Thumb-2: for each branch to a block, in their order, its size
    /// ([`Asm::shortened`]).
    sizes: Vec<u8>,
    /// The rules of call frame information of the code, each from its
    /// offset (the numbers of the registers are those of DWARF).
    pub cfi: Vec<(u32, Cfi)>,
    /// Every call of the code, with the block it unwinds to (by its index).
    pub calls: Vec<CallSite>,
    /// The version of the architecture the code is for
    /// ([`ryvex_codegen::arm`]): what it has of ARMv7.
    pub level: Level,
    /// A32: the `vldr` of the pool of constants after the code
    /// ([`Inst::FConst`]): where each is, the bits it reads and whether
    /// they are those of an `f64`.
    pool: Vec<(usize, u64, bool)>,
    /// The constants of the pool, by their order in the code, that are
    /// written in it instead ([`Asm::pool_misses`]).
    pub far: Vec<usize>,
    /// How many constants of the pool have been emitted.
    constants: usize,
}

impl Asm {
    pub fn new(blocks: usize) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            tables: Default::default(),
            thumb: false,
            flags_live: false,
            sizes: vec![],
            cfi: vec![],
            calls: vec![],
            level: ryvex_codegen::arm::current().level,
            pool: vec![],
            far: vec![],
            constants: 0,
        }
    }

    /// An assembler of Thumb-2 code, its branches to blocks of the sizes
    /// `sizes` gives, by their order ([`Asm::shortened`]); with none, of the
    /// largest size.
    pub fn thumb(blocks: usize, sizes: Vec<u8>) -> Asm {
        Asm { thumb: true, sizes, ..Asm::new(blocks) }
    }

    /// A call of `len` bytes, just written.
    fn call_site(&mut self, len: u32) {
        let end = self.code.len() as u32;
        self.calls.push(CallSite { start: end - len, end, pad: None });
    }

    /// A rule of call frame information that holds from the next
    /// instruction.
    pub fn rule(&mut self, rule: Cfi) {
        self.cfi.push((self.code.len() as u32, rule))
    }

    pub fn word(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_le_bytes())
    }

    /// An instruction of VFP, written as A32 has it with the condition
    /// `al`: a word in A32, the same bits as two halfwords in Thumb-2.
    fn vfp(&mut self, w: u32) {
        if self.thumb { self.t32(w) } else { self.word(w) }
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.code[at..at + 4].copy_from_slice(&w.to_le_bytes())
    }

    fn dp(&mut self, op: AluOp, s: bool, rd: u8, rn: u8, b: Op2) {
        self.word(enc_dp(Cond::Al, op as u32, s, rn, rd, enc_op2(b)))
    }

    /// `mov rd, rm`.
    pub fn mov(&mut self, rd: u8, rm: u8) {
        if rd != rm {
            self.word(enc_dp(Cond::Al, 13, false, 0, rd, n(rm)))
        }
    }

    /// `rd = rn + k`, in as many `add` or `sub` of 8 bits as it takes; the
    /// flags are left as they are.
    pub fn add_imm(&mut self, rd: u8, rn: u8, k: i64) {
        if k == 0 {
            return self.mov(rd, rn);
        }
        let opcode = if k > 0 { AluOp::Add } else { AluOp::Sub } as u32;
        let mut m = k.unsigned_abs() as u32;
        let mut src = rn;
        while m != 0 {
            let at = m.trailing_zeros() & !1;
            let chunk = m & (0xff << at);
            self.word(enc_dp(Cond::Al, opcode, false, src, rd, (1 << 25) | imm_fits(chunk).expect("8 bits")));
            m &= !chunk;
            src = rd;
        }
    }

    /// `bfc rd, #0, #bits`: the low `bits` bits of `rd` cleared (1 to 31);
    /// before ARMv7, a shift right and back.
    pub fn clear_low(&mut self, rd: u8, bits: u32) {
        debug_assert!((1..32).contains(&bits));
        if !self.level.has_v7() {
            self.word(enc_dp(Cond::Al, 13, false, 0, rd, (bits << 7) | ((Shift::Lsr as u32) << 5) | n(rd)));
            return self.word(enc_dp(Cond::Al, 13, false, 0, rd, (bits << 7) | ((Shift::Lsl as u32) << 5) | n(rd)));
        }
        self.word(0xe7c0_001f | ((bits - 1) << 16) | (n(rd) << 12))
    }

    /// Any constant of 32 bits: `mov` or `mvn`, else `movw` and `movt`;
    /// before ARMv7, which has no `movw`, `mov` and an `orr` for each
    /// other byte (or `mvn` and `bic`, when fewer).
    pub fn li(&mut self, rd: u8, k: u32) {
        if let Some(i) = imm_fits(k) {
            return self.word(enc_dp(Cond::Al, 13, false, 0, rd, (1 << 25) | i));
        }
        if let Some(i) = imm_fits(!k) {
            return self.word(enc_dp(Cond::Al, 15, false, 0, rd, (1 << 25) | i));
        }
        if !self.level.has_v7() {
            let (ones, zeros) = (byte_chunks(k), byte_chunks(!k));
            // mov and orr, or mvn and bic.
            let (chunks, first, rest) = if zeros.len() < ones.len() { (zeros, 15, 14) } else { (ones, 13, 12) };
            for (i, c) in chunks.into_iter().enumerate() {
                let (opcode, rn) = if i == 0 { (first, 0) } else { (rest, rd) };
                self.word(enc_dp(Cond::Al, opcode, false, rn, rd, (1 << 25) | imm_fits(c).expect("8 bits")));
            }
            return;
        }
        self.movw(rd, k & 0xffff);
        if k >> 16 != 0 {
            self.movt(rd, k >> 16);
        }
    }

    /// The address of `sym` read from a word after the instruction, where
    /// the processor has no `movw` (before ARMv7): `ldr rd, [pc]` of the
    /// word after a `b` over it, the address itself (`R_ARM_ABS32`) or, in
    /// position-independent code, its distance from the place
    /// (`R_ARM_REL32`) that `add rd, pc, rd` then adds, as clang's literal
    /// pools have them.
    fn address_word(&mut self, rd: u8, sym: &str, pic: bool) {
        let at = self.code.len() as u32;
        self.word(0xe59f_0000 | (n(rd) << 12));
        self.word(0xea00_0000);
        // The `add` reads its own address plus 8, 12 bytes after the word.
        let (kind, addend) = if pic { (RelocKind::PcRel32, -12) } else { (RelocKind::Abs32, 0) };
        self.relocs.push(CodeReloc { offset: at + 8, kind, symbol: sym.into(), addend });
        self.word(0);
        if pic {
            self.word(0xe08f_0000 | (n(rd) << 12) | n(rd));
        }
    }

    /// `pop` of a mask that ends with lr, then `bx lr`, as ARMv4T returns
    /// (a `pop` into pc does not change to Thumb there); the rules of call
    /// frame information of the frame given back, `home` bytes left above.
    fn pop_and_return(&mut self, mask: u32, home: u32) {
        self.word(0xe8bd_0000 | mask);
        self.rule(Cfi::DefCfaOffset(home));
        if mask & (1 << FP) != 0 {
            self.rule(Cfi::Restored(FP));
        }
        self.rule(Cfi::Restored(LR));
        if home > 0 {
            self.add_sp(home as i64);
            self.rule(Cfi::DefCfaOffset(0));
        }
        self.word(BX_LR);
    }

    fn movw(&mut self, rd: u8, k: u32) {
        self.word(0xe300_0000 | ((k & 0xf000) << 4) | (n(rd) << 12) | (k & 0xfff))
    }

    fn movt(&mut self, rd: u8, k: u32) {
        self.word(0xe340_0000 | ((k & 0xf000) << 4) | (n(rd) << 12) | (k & 0xfff))
    }

    /// A load or a store of an integer at `base + off`, which fits.
    fn mem(&mut self, op: MemOp, load: bool, rt: u8, base: u8, off: i32) {
        debug_assert!(op.fits(off), "offset {off}");
        let up = ((off >= 0) as u32) << 23;
        let m = off.unsigned_abs();
        let w = match op {
            MemOp::Word | MemOp::Byte => {
                let byte = ((op == MemOp::Byte) as u32) << 22;
                0xe500_0000 | up | byte | ((load as u32) << 20) | m
            }
            MemOp::Half => 0xe140_00b0 | up | ((load as u32) << 20) | ((m >> 4) << 8) | (m & 15),
        };
        self.word(w | (n(base) << 16) | (n(rt) << 12))
    }

    /// `vldr` or `vstr` of a `d` register (`double`) or an `s` one, at
    /// `base + off`, a multiple of 4 below 1024 either way.
    fn vmem(&mut self, double: bool, load: bool, reg: u8, base: u8, off: i32) {
        debug_assert!(off % 4 == 0 && (-1020..=1020).contains(&off), "offset {off}");
        let up = ((off >= 0) as u32) << 23;
        let (vd, d) = if double { dreg(reg) } else { sreg(low(reg)) };
        let cp = if double { 0xb00 } else { 0xa00 };
        self.vfp(
            0xed00_0000
                | up
                | (d << 22)
                | ((load as u32) << 20)
                | (n(base) << 16)
                | (vd << 12)
                | cp
                | (off.unsigned_abs() >> 2),
        )
    }

    /// A load or a store of `w` at `base + off`, which the instruction
    /// holds (in Thumb-2 too).
    fn frame_mem(&mut self, w: Width, load: bool, reg: u8, base: u8, off: i32) {
        match w.mem_op() {
            Some(op) if self.thumb => self.t_mem(op, load, reg, base, off),
            Some(op) => self.mem(op, load, reg, base, off),
            None => self.vmem(w == Width::D, load, reg, base, off),
        }
    }

    /// A value of the frame at `fp + off`, read or written: from fp where
    /// the instruction holds the offset, else from sp where it holds that
    /// one (sp stays where the prologue put it, in a function that does not
    /// move it). Else the frame pointer moves by the rest and back; the
    /// frame address is found meanwhile from sp, or in a function that
    /// moves sp from fp and how far it moved.
    fn frame_access(&mut self, frame: &Frame, w: Width, load: bool, reg: u8, off: i32) {
        if frame_fits(w, off) {
            return self.frame_mem(w, load, reg, FP, off);
        }
        let s = frame.size as i32 + off;
        if !frame.dynamic && s >= 0 && frame_fits(w, s) {
            return self.frame_mem(w, load, reg, SP, s);
        }
        // What is left of the offset fits the instruction.
        let unit = if w == Width::H { 256 } else { 1024 };
        let (delta, rest) = (off - off % unit, off % unit);
        let cfa = 8 + frame.home;
        self.rule(if frame.dynamic {
            Cfi::DefCfa(FP, (cfa as i32 - delta) as u32)
        } else {
            Cfi::DefCfa(SP, frame.size + cfa)
        });
        self.add_imm(FP, FP, delta as i64);
        self.frame_mem(w, load, reg, FP, rest);
        self.add_imm(FP, FP, -delta as i64);
        self.rule(Cfi::DefCfa(FP, cfa));
    }

    fn vfp_d(&mut self, base: u32, d: u8, a: u8, b: u8) {
        self.vfp(enc_vfp_d(base, d, a, b))
    }

    fn vfp_s(&mut self, base: u32, d: u32, a: u32, b: u32) {
        self.vfp(enc_vfp_s(base, d, a, b))
    }

    /// `vmov.f64 dd, dm` when the condition holds (in Thumb-2, the
    /// condition is that of the IT block it is in).
    fn fmov(&mut self, cond: Cond, d: u8, m: u8) {
        if d != m || cond != Cond::Al {
            let cond = if self.thumb { Cond::Al } else { cond };
            self.vfp(enc_vfp_d(0x0eb0_0b40, d, D0, m) | cond.bits())
        }
    }

    /// `b` to a block, its offset written by [`Asm::finish`].
    fn branch_to(&mut self, cond: Cond, target: usize) {
        self.fixups.push(Fixup { at: self.code.len(), target, cond, size: 4, zero: None, entry: false });
        self.word(cond.bits() | 0x0a00_0000);
    }

    /// `add pc, pc, index, lsl #2`, then the table: pc is the address of the
    /// instruction plus 8, over a word nothing runs. A jump written again
    /// ([`ryvex_codegen::switches::copied_heads`]) goes to the same table,
    /// behind it: what separates the two is taken off through ip, in as many
    /// instructions as it has groups of 8 bits. In A32.
    fn table_jump(&mut self, index: u8, table: usize, targets: &[usize]) {
        let shifted = |r: u8| Op2::Shifted(Reg::phys(r), Shift::Lsl, 2);
        let Some(&start) = self.tables.get(&table) else {
            self.dp(AluOp::Add, false, PC, PC, shifted(index));
            self.word(UDF);
            self.tables.insert(table, self.code.len());
            for &target in targets {
                self.fixups.push(Fixup {
                    at: self.code.len(),
                    target,
                    cond: Cond::Al,
                    size: 4,
                    zero: None,
                    entry: true,
                });
                self.word(Cond::Al.bits() | 0x0a00_0000);
            }
            return;
        };
        self.word(enc_dp(Cond::Al, 13, false, 0, IP, enc_op2(shifted(index))));
        // From the pc the last instruction reads.
        let behind = |groups: usize| (self.code.len() + 4 * groups + 8 - start) as u32;
        let groups = (1..4).find(|&n| behind(n) < 1 << (8 * n + 2)).expect("a table 32 MiB away at most");
        let behind = behind(groups);
        for shift in (0..groups as u32).map(|n| 8 * n + 2) {
            self.dp(AluOp::Sub, false, IP, IP, Op2::Imm(behind & (0xff << shift)));
        }
        self.dp(AluOp::Add, false, PC, PC, Op2::Reg(Reg::phys(IP)));
    }

    /// The prologue: `push {r4-r10, fp, lr}` (the core registers saved, fp
    /// and lr), fp set to the address of fp saved, `vpush` of the `d`
    /// registers saved, then the rest of the frame below; with the rules of
    /// call frame information after each step: the frame address is the
    /// stack pointer of the entry, fp + 8; the number of DWARF of a `d`
    /// register is 256 and its own. A function with variable arguments
    /// first keeps `home` bytes for r0 to r3 right below its arguments on
    /// the stack. The same in Thumb-2, but for the encodings.
    pub fn prologue(&mut self, frame: &Frame) {
        if let Some(leaf) = frame.leaf {
            return self.leaf_prologue(frame, leaf);
        }
        let home = frame.home;
        if home > 0 {
            self.add_sp(-(home as i64));
            self.rule(Cfi::DefCfaOffset(home));
        }
        let core = frame.core();
        let mask = frame.push_mask(LR);
        if self.thumb {
            self.t32(0xe92d_0000 | mask)
        } else {
            self.word(0xe92d_0000 | mask)
        }
        let n = core.len() as u32;
        self.rule(Cfi::DefCfaOffset(home + 8 + 4 * n));
        self.rule(Cfi::Saved(LR, home + 4));
        self.rule(Cfi::Saved(FP, home + 8));
        for (i, &r) in core.iter().enumerate() {
            self.rule(Cfi::Saved(r, home + 8 + 4 * (n - i as u32)));
        }
        if self.thumb {
            self.t_add_imm(FP, SP, 4 * n as i64)
        } else {
            self.add_imm(FP, SP, 4 * n as i64)
        }
        self.rule(if home == 0 && n == 0 { Cfi::DefCfaRegister(FP) } else { Cfi::DefCfa(FP, home + 8) });
        if let Some((first, last)) = frame.doubles() {
            self.vfp(vpush(first, last, false));
            for d in first..=last {
                self.rule(Cfi::SavedHigh(dwarf(d), home + 8 + 4 * n + 8 * (last - d + 1) as u32));
            }
        }
        self.add_sp(-((frame.size - frame.saved_bytes()) as i64));
    }

    /// `push` and `pop` of the mask: in Thumb-2, of 2 bytes for the low
    /// registers with lr (`pc`).
    fn push_pop(&mut self, pop: bool, mask: u32) {
        let (base, last) = if pop { (0xe8bd_0000, PC) } else { (0xe92d_0000, LR) };
        if !self.thumb {
            self.word(base | mask)
        } else if mask & !(0xff | (1 << last)) == 0 {
            self.t16(if pop { 0xbd00 } else { 0xb500 } | (mask & 0xff))
        } else {
            self.t32(base | mask)
        }
    }

    /// The prologue of a [`Frame::leaf`]: the registers saved and lr
    /// pushed, the frame address sp plus what was pushed; or nothing.
    fn leaf_prologue(&mut self, frame: &Frame, leaf: Leaf) {
        if leaf == Leaf::Bare {
            return;
        }
        let core = frame.core();
        let n = core.len() as u32;
        self.push_pop(false, frame.push_mask(LR));
        self.rule(Cfi::DefCfaOffset(4 + 4 * n));
        self.rule(Cfi::Saved(LR, 4));
        for (i, &r) in core.iter().enumerate() {
            self.rule(Cfi::Saved(r, 4 + 4 * (n - i as u32)));
        }
        if let Some((first, last)) = frame.doubles() {
            self.vfp(vpush(first, last, false));
            let m = (last - first + 1) as u32;
            self.rule(Cfi::DefCfaOffset(4 + 4 * n + 8 * m));
            for d in first..=last {
                self.rule(Cfi::SavedHigh(dwarf(d), 4 + 4 * n + 8 * (last - d + 1) as u32));
            }
        }
    }

    /// The return of a [`Frame::leaf`].
    fn leaf_epilogue(&mut self, frame: &Frame, leaf: Leaf) {
        if leaf == Leaf::Bare {
            return if self.thumb { self.t16(thumb::T_BX_LR) } else { self.word(BX_LR) };
        }
        self.rule(Cfi::Remember);
        if let Some((first, last)) = frame.doubles() {
            self.vfp(vpush(first, last, true));
            self.rule(Cfi::DefCfaOffset(4 + 4 * frame.core().len() as u32));
        }
        if self.level.has_blx() || self.thumb {
            self.push_pop(true, frame.push_mask(PC));
        } else {
            self.pop_and_return(frame.push_mask(LR), 0);
        }
        self.rule(Cfi::Restore);
    }

    /// sp moved by `k` bytes.
    fn add_sp(&mut self, k: i64) {
        if self.thumb { self.t_add_imm(SP, SP, k) } else { self.add_imm(SP, SP, k) }
    }

    /// The epilogue and the return: sp back to the registers saved (from
    /// fp, or in Thumb-2 by the size of the frame where sp did not move),
    /// `vpop`, then `pop {r4-r10, fp, pc}`; or, with `home` bytes above the
    /// return address, `pop {..., fp, lr}`, sp moved over them, `bx lr`.
    /// The rules of call frame information follow the steps that move the
    /// frame (a register read back is still where it was saved); the code
    /// after the return has the rules of before.
    fn epilogue(&mut self, frame: &Frame) {
        if let Some(leaf) = frame.leaf {
            return self.leaf_epilogue(frame, leaf);
        }
        let home = frame.home;
        let n = frame.core().len() as u32;
        let k = frame.saved_bytes();
        self.rule(Cfi::Remember);
        let rest = frame.size - k;
        if !frame.dynamic && rest == 0 {
            // sp is still where the registers were pushed.
        } else if !self.thumb {
            self.add_imm(SP, FP, -(k as i64));
        } else if k == 0 {
            self.t_mov(SP, FP);
        } else if !frame.dynamic && rest < 4096 {
            self.t_add_imm(SP, SP, rest as i64);
        } else {
            // Thumb-2 has no `sub sp, fp, #k`: through r12, which a return
            // does not keep.
            self.t_add_imm(IP, FP, -(k as i64));
            self.t_mov(SP, IP);
        }
        self.rule(if home == 0 && k == 0 { Cfi::DefCfaRegister(SP) } else { Cfi::DefCfa(SP, home + 8 + k) });
        if let Some((first, last)) = frame.doubles() {
            self.vfp(vpush(first, last, true));
            self.rule(Cfi::DefCfaOffset(home + 8 + 4 * n));
        }
        let pop = |asm: &mut Asm, mask: u32| {
            if asm.thumb { asm.t32(0xe8bd_0000 | mask) } else { asm.word(0xe8bd_0000 | mask) }
        };
        if home == 0 && !self.level.has_blx() && !self.thumb {
            self.pop_and_return(frame.push_mask(LR), 0);
        } else if home == 0 {
            pop(self, frame.push_mask(PC));
        } else {
            // The bytes above the return address given back too.
            pop(self, frame.push_mask(LR));
            self.rule(Cfi::DefCfaOffset(home));
            self.rule(Cfi::Restored(FP));
            self.rule(Cfi::Restored(LR));
            self.add_sp(home as i64);
            self.rule(Cfi::DefCfaOffset(0));
            if self.thumb { self.t16(thumb::T_BX_LR) } else { self.word(BX_LR) }
        }
        self.rule(Cfi::Restore);
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        if self.thumb && !thumb::same_in_both(inst) {
            return self.t_emit(inst, frame, next_block);
        }
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, s, dst, a, b } => self.dp(*op, *s, r(dst), r(a), *b),
            Inst::Mov { dst, src } => self.mov(r(dst), r(src)),
            Inst::MovOp { not, dst, src } => {
                self.word(enc_dp(Cond::Al, if *not { 15 } else { 13 }, false, 0, r(dst), enc_op2(*src)))
            }
            Inst::Bits { op, dst, src } => {
                let word = match op {
                    BitOp::Clz => 0xe16f_0f10,
                    BitOp::Rbit => 0xe6ff_0f30,
                    BitOp::Rev => 0xe6bf_0f30,
                };
                self.word(word | (n(r(dst)) << 12) | n(r(src)))
            }
            Inst::MovCond { cond, dst, src } => self.word(enc_dp(*cond, 13, false, 0, r(dst), enc_op2(*src))),
            Inst::SetCond { cond, dst } => {
                self.word(enc_dp(Cond::Al, 13, false, 0, r(dst), 1 << 25));
                self.word(enc_dp(*cond, 13, false, 0, r(dst), (1 << 25) | 1));
            }
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm),
            Inst::Cmp { cond, neg, a, b } => {
                self.word(enc_dp(*cond, if *neg { 11 } else { 10 }, true, r(a), 0, enc_op2(*b)))
            }
            Inst::Mul { dst, a, b } => {
                // Before ARMv6, the product is not written to the register
                // read first (Rm): the other one is, or a copy of it.
                let (d, mut a, mut b) = (r(dst), r(a), r(b));
                if !self.level.has_v6() && d == a {
                    if d != b {
                        (a, b) = (b, a);
                    } else {
                        let tmp = if d == IP { LR } else { IP };
                        self.mov(tmp, a);
                        a = tmp;
                    }
                }
                self.word(0xe000_0090 | (n(d) << 16) | (n(b) << 8) | n(a))
            }
            Inst::Umull { lo, hi, a, b } | Inst::Smull { lo, hi, a, b } => {
                let (lo, hi, mut a, mut b) = (r(lo), r(hi), r(a), r(b));
                // Both halves are written by one instruction, so never
                // given one register.
                assert_ne!(lo, hi, "umull into one register");
                let base = if matches!(inst, Inst::Smull { .. }) { 0xe0c0_0090 } else { 0xe080_0090 };
                // Before ARMv6, neither half is written to the register
                // read first (Rm): the other one is, or a copy of it (in r0,
                // kept on the stack, when the two scratch registers are the
                // halves).
                let clash = |x: u8| x == lo || x == hi;
                let mut saved = false;
                if !self.level.has_v6() && clash(a) {
                    if !clash(b) {
                        (a, b) = (b, a);
                    } else {
                        let tmp = [IP, LR, R0].into_iter().find(|&t| !clash(t)).expect("a free register");
                        saved = tmp == R0;
                        if saved {
                            self.word(0xe52d_0004); // str r0, [sp, #-4]!
                        }
                        self.mov(tmp, a);
                        a = tmp;
                    }
                }
                self.word(base | (n(hi) << 16) | (n(lo) << 12) | (n(b) << 8) | n(a));
                if saved {
                    self.word(0xe49d_0004); // ldr r0, [sp], #4
                }
            }
            Inst::Ext { op, dst, src } if !self.level.has_v6() => {
                // Before ARMv6: `and` for a byte, shifts for the others.
                let (d, m) = (r(dst), r(src));
                let shifted = |sh: Shift, k: u32, rm: u8| (k << 7) | ((sh as u32) << 5) | n(rm);
                match op {
                    Ext::Uxtb => self.dp(AluOp::And, false, d, m, Op2::Imm(0xff)),
                    Ext::Uxth | Ext::Sxtb | Ext::Sxth => {
                        let k = if *op == Ext::Sxtb { 24 } else { 16 };
                        let back = if *op == Ext::Uxth { Shift::Lsr } else { Shift::Asr };
                        self.word(enc_dp(Cond::Al, 13, false, 0, d, shifted(Shift::Lsl, k, m)));
                        self.word(enc_dp(Cond::Al, 13, false, 0, d, shifted(back, k, d)));
                    }
                }
            }
            Inst::Ext { op, dst, src } => {
                let base = match op {
                    Ext::Sxtb => 0xe6af_0070,
                    Ext::Sxth => 0xe6bf_0070,
                    Ext::Uxtb => 0xe6ef_0070,
                    Ext::Uxth => 0xe6ff_0070,
                };
                self.word(base | (n(r(dst)) << 12) | n(r(src)))
            }
            Inst::Sat { signed, bits, dst, src } => {
                // Only the conversions of VFP clamp, which ARMv6 has.
                assert!(self.level.has_v6(), "ssat and usat before ARMv6");
                let w = if *signed {
                    0xe6a0_0010 | ((*bits as u32 - 1) << 16)
                } else {
                    0xe6e0_0010 | ((*bits as u32) << 16)
                };
                self.word(w | (n(r(dst)) << 12) | n(r(src)))
            }
            Inst::ShiftReg { op, dst, src, amount } => self.word(enc_dp(
                Cond::Al,
                13,
                false,
                0,
                r(dst),
                (n(r(amount)) << 8) | ((*op as u32) << 5) | (1 << 4) | n(r(src)),
            )),
            Inst::Load { op, dst, base, off } => self.mem(*op, true, r(dst), r(base), *off),
            Inst::Store { op, src, base, off } => self.mem(*op, false, r(src), r(base), *off),
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it, with `bfc`.
                let Place { round, bias, .. } = frame.slot_places[*i as usize];
                let d = r(dst);
                self.add_imm(d, FP, frame.offset(FrameRef::Slot(*i)) as i64 + bias as i64);
                self.clear_low(d, round.trailing_zeros());
            }
            Inst::LeaFrame { dst, at } => self.add_imm(r(dst), FP, frame.offset(*at) as i64),
            Inst::LoadFrame { w, dst, at } => self.frame_access(frame, *w, true, r(dst), frame.offset(*at)),
            Inst::StoreFrame { w, src, at: FrameRef::OutArg(b) } if frame.dynamic => {
                // From sp, which moves: through a scratch register the
                // value is not in when the offset is too far.
                let (src, off) = (r(src), *b as i32);
                let (base, off) = if frame_fits(*w, off) {
                    (SP, off)
                } else {
                    let tmp = if src == IP { LR } else { IP };
                    self.add_imm(tmp, SP, off as i64);
                    (tmp, 0)
                };
                self.frame_mem(*w, false, src, base, off)
            }
            Inst::StoreFrame { w, src, at } => self.frame_access(frame, *w, false, r(src), frame.offset(*at)),
            Inst::StackAlloc { size, align, dst } => {
                // sp stays a multiple of 8.
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(8);
                self.add_imm(n, n, 7 + extra as i64);
                self.dp(AluOp::Bic, false, n, n, Op2::Imm(7));
                self.dp(AluOp::Sub, false, SP, SP, Op2::Reg(Reg::phys(n)));
                self.add_imm(d, SP, frame.outgoing as i64);
                if *align > 8 {
                    self.add_imm(d, d, *align as i64 - 1);
                    self.li(n, *align - 1);
                    self.dp(AluOp::Bic, false, d, d, Op2::Reg(Reg::phys(n)));
                }
            }
            Inst::ReadSp { dst } => self.mov(r(dst), SP),
            Inst::WriteSp { src } => self.mov(SP, r(src)),
            Inst::LeaSym { dst, sym } if !self.level.has_v7() => self.address_word(r(dst), sym, frame.pic),
            Inst::LeaSym { dst, sym } if frame.pic => {
                // The `add` reads its own address plus 8: 16 bytes after
                // the `movw`, 12 after the `movt`.
                let (at, d) = (self.code.len() as u32, r(dst));
                for (i, kind) in [RelocKind::ArmMovwPrel, RelocKind::ArmMovtPrel].into_iter().enumerate() {
                    let addend = 4 * i as i64 - 16;
                    self.relocs.push(CodeReloc { offset: at + 4 * i as u32, kind, symbol: sym.clone(), addend });
                }
                self.movw(d, 0);
                self.movt(d, 0);
                self.word(0xe08f_0000 | (n(d) << 12) | n(d));
            }
            Inst::LoadGot { dst, sym } => {
                // The second `ldr` reads its own address plus 8, 12 bytes
                // after the word.
                let (at, d) = (self.code.len() as u32, n(r(dst)));
                self.word(0xe59f_0000 | (d << 12));
                self.word(0xea00_0000);
                let symbol = sym.clone();
                self.relocs.push(CodeReloc { offset: at + 8, kind: RelocKind::ArmGotPrel, symbol, addend: -12 });
                self.word(0);
                self.word(0xe79f_0000 | (d << 12) | d);
            }
            Inst::LeaSym { dst, sym } => {
                let at = self.code.len() as u32;
                for (i, kind) in [RelocKind::ArmMovwAbs, RelocKind::ArmMovtAbs].into_iter().enumerate() {
                    self.relocs.push(CodeReloc { offset: at + 4 * i as u32, kind, symbol: sym.clone(), addend: 0 });
                }
                self.movw(r(dst), 0);
                self.movt(r(dst), 0);
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                // The processor reads the address of the `bl` plus 8.
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::ArmCall, symbol: sym.clone(), addend: -8 });
                self.word(0xebff_fffe);
                self.call_site(4);
            }
            Inst::CallReg { target, .. } if !self.level.has_blx() => {
                // ARMv4T has no `blx`: lr set to the address after the `bx`
                // (pc reads 8 ahead), through r12 when the address is in lr.
                let mut t = r(target);
                if t == LR {
                    self.mov(IP, LR);
                    t = IP;
                }
                self.mov(LR, PC);
                self.word(0xe12f_ff10 | n(t));
                self.call_site(8);
            }
            Inst::CallReg { target, .. } => {
                self.word(0xe12f_ff30 | n(r(target)));
                self.call_site(4);
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Svc { .. } => self.word(SVC0),
            Inst::TableJump { index, table, targets } => self.table_jump(r(index), *table, targets),
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.branch_to(Cond::Al, *target)
                }
            }
            Inst::Branch { cond, target } => self.branch_to(*cond, *target),
            Inst::Ret { .. } => self.epilogue(frame),
            Inst::Trap => self.word(UDF),
            Inst::TrapIf { cond } => {
                // Over the `udf` unless the condition holds: `b` to the
                // address of the branch plus 8.
                self.word(cond.invert().bits() | 0x0a00_0000);
                self.word(UDF);
            }
            Inst::FAlu { op, double, dst, a, b } => {
                let base = match op {
                    FOp::Add => 0x0e30_0a00,
                    FOp::Sub => 0x0e30_0a40,
                    FOp::Mul => 0x0e20_0a00,
                    FOp::Div => 0x0e80_0a00,
                } | Cond::Al.bits();
                if *double {
                    self.vfp_d(base, r(dst), r(a), r(b))
                } else {
                    self.vfp_s(base, low(r(dst)), low(r(a)), low(r(b)))
                }
            }
            Inst::FUn { op, double, dst, src } => {
                let base = match op {
                    FUnOp::Neg => 0xeeb1_0a40,
                    FUnOp::Sqrt => 0xeeb1_0ac0,
                };
                if *double {
                    self.vfp_d(base, r(dst), D0, r(src))
                } else {
                    self.vfp_s(base, low(r(dst)), 0, low(r(src)))
                }
            }
            Inst::FMulAcc { op, double, dst, a, b } => {
                let base = match op {
                    MulAcc::Add => 0x0e00_0a00,
                    MulAcc::Sub => 0x0e00_0a40,
                    MulAcc::SubFrom => 0x0e10_0a00,
                } | Cond::Al.bits();
                if *double {
                    self.vfp_d(base, r(dst), r(a), r(b))
                } else {
                    self.vfp_s(base, low(r(dst)), low(r(a)), low(r(b)))
                }
            }
            Inst::FLoad { double, dst, base, off } => self.vmem(*double, true, r(dst), r(base), *off),
            Inst::FStore { double, src, base, off } => self.vmem(*double, false, r(src), r(base), *off),
            Inst::FConst { double, dst, bits } => self.fconst(*double, r(dst), *bits),
            Inst::FMov { dst, src } => self.fmov(Cond::Al, r(dst), r(src)),
            Inst::FMovCond { cond, dst, src } => self.fmov(*cond, r(dst), r(src)),
            Inst::FCmp { double, a, b } => {
                // `vcmp`: Vd the first operand, Vm the second.
                if *double {
                    self.vfp_d(0xeeb4_0a40, r(a), D0, r(b))
                } else {
                    self.vfp_s(0xeeb4_0a40, low(r(a)), 0, low(r(b)))
                }
                self.vfp(VMRS);
            }
            Inst::CvtFF { to_double, dst, src } => {
                if *to_double {
                    // vcvt.f64.f32 dd, sm
                    let ((vd, d), (vm, m)) = (dreg(r(dst)), sreg(low(r(src))));
                    self.vfp(0xeeb7_0ac0 | (d << 22) | (vd << 12) | (m << 5) | vm)
                } else {
                    // vcvt.f32.f64 sd, dm
                    let ((vd, d), (vm, m)) = (sreg(low(r(dst))), dreg(r(src)));
                    self.vfp(0xeeb7_0bc0 | (d << 22) | (vd << 12) | (m << 5) | vm)
                }
            }
            Inst::CvtIF { double, signed, dst, src } => {
                // vcvt.f64.s32 dd, sm (or .f32, or .u32): op is the sign.
                let (vm, m) = sreg(low(r(src)));
                let (vd, d) = if *double { dreg(r(dst)) } else { sreg(low(r(dst))) };
                let w = 0xeeb8_0a40 | ((*double as u32) << 8) | ((*signed as u32) << 7);
                self.vfp(w | (d << 22) | (vd << 12) | (m << 5) | vm)
            }
            Inst::CvtFI { double, signed, dst, src } => {
                // vcvt.s32.f64 sd, dm (or .u32, or .f32): towards zero.
                let (vd, d) = sreg(low(r(dst)));
                let (vm, m) = if *double { dreg(r(src)) } else { sreg(low(r(src))) };
                let opc2 = if *signed { 0x5 } else { 0x4 };
                let w = 0xeeb8_0ac0 | (opc2 << 16) | ((*double as u32) << 8);
                self.vfp(w | (d << 22) | (vd << 12) | (m << 5) | vm)
            }
            Inst::MovIF { dst, src } => {
                let (vn, nb) = sreg(low(r(dst)));
                self.vfp(0xee00_0a10 | (vn << 16) | (n(r(src)) << 12) | (nb << 7))
            }
            Inst::MovFI { high, dst, src } => {
                let (vn, nb) = sreg(low(r(src)) + *high as u32);
                self.vfp(0xee10_0a10 | (vn << 16) | (n(r(dst)) << 12) | (nb << 7))
            }
            Inst::MovIF64 { dst, lo, hi } => {
                let (vm, m) = dreg(r(dst));
                self.vfp(0xec40_0b10 | (n(r(hi)) << 16) | (n(r(lo)) << 12) | (m << 5) | vm)
            }
            Inst::FInsertHigh { dst, src } => self.vfp_s(0xeeb0_0a40, low(r(dst)) + 1, 0, low(r(src))),
            Inst::FExtractHigh { dst, src } => self.vfp_s(0xeeb0_0a40, low(r(dst)), 0, low(r(src)) + 1),
        }
    }

    /// A float constant ([`Inst::FConst`]): `vmov` of its 8 bits where
    /// VFPv3 holds them; else `vldr` of a word or two of the pool after the
    /// code, whose offset [`Asm::finish`] writes. One the pool is too far
    /// for ([`Asm::far`]) is read from the words right after the `vldr`,
    /// which a `b` passes over.
    fn fconst(&mut self, double: bool, d: u8, bits: u64) {
        if self.level.has_v7()
            && let Some(imm) = vfp_imm(double, bits)
        {
            let (vd, dd) = if double { dreg(d) } else { sreg(low(d)) };
            let size = if double { 0xb00 } else { 0xa00 };
            return self.vfp(0xeeb0_0000 | size | (dd << 22) | ((imm >> 4) << 16) | (vd << 12) | (imm & 15));
        }
        assert!(!self.thumb, "a float constant of the pool in Thumb-2");
        let k = self.constants;
        self.constants += 1;
        if !self.far.contains(&k) {
            self.pool.push((self.code.len(), bits, double));
            return self.vmem(double, true, d, PC, 0);
        }
        // `vldr` reads pc plus 8: the word after the `b`, which goes on
        // after the words.
        self.vmem(double, true, d, PC, 0);
        self.word(0xea00_0000 | double as u32);
        self.word(bits as u32);
        if double {
            self.word((bits >> 32) as u32);
        }
    }

    /// The pool of constants after the code: each `f64` once, then each
    /// `f32` once, a word or two each; with the offset of each from the
    /// code.
    fn pool_layout(&self) -> Vec<((u64, bool), usize)> {
        let mut layout: Vec<((u64, bool), usize)> = vec![];
        let mut at = self.code.len();
        for double in [true, false] {
            for &(_, bits, d) in &self.pool {
                if d == double && !layout.iter().any(|e| e.0 == (bits, d)) {
                    layout.push(((bits, d), at));
                    at += if d { 8 } else { 4 };
                }
            }
        }
        layout
    }

    /// The constants of the pool, by their order in the code, whose `vldr`
    /// does not reach their place after the code (1020 bytes from its
    /// address plus 8): to write again with them in [`Asm::far`].
    pub fn pool_misses(&self) -> Vec<usize> {
        let layout = self.pool_layout();
        let near: Vec<usize> = (0..self.constants).filter(|k| !self.far.contains(k)).collect();
        (self.pool.iter().zip(near))
            .filter(|((at, bits, d), _)| {
                let place = layout.iter().find(|e| e.0 == (*bits, *d)).expect("in the pool").1;
                !vmem_fits(place as i32 - (*at as i32 + 8))
            })
            .map(|(_, k)| k)
            .collect()
    }

    /// The offsets of the branches to blocks, then the pool of constants
    /// after the code ([`Inst::FConst`]). A `b` reaches 32 MiB either way:
    /// a function larger than that is refused.
    pub fn finish(&mut self) -> Result<(), String> {
        if self.thumb {
            return self.t_finish();
        }
        let layout = self.pool_layout();
        for (at, bits, d) in std::mem::take(&mut self.pool) {
            let place = layout.iter().find(|e| e.0 == (bits, d)).expect("in the pool").1;
            let rel = place as i32 - (at as i32 + 8);
            if !vmem_fits(rel) {
                return Err(format!("a constant {rel} bytes from its vldr"));
            }
            // The offset of the `vldr` written with 0, upwards.
            let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
            let w = if rel < 0 { w & !(1 << 23) } else { w };
            self.patch(at, w | (rel.unsigned_abs() >> 2));
        }
        for &((bits, d), _) in &layout {
            self.word(bits as u32);
            if d {
                self.word((bits >> 32) as u32);
            }
        }
        for i in 0..self.fixups.len() {
            let Fixup { at, target, .. } = self.fixups[i];
            let rel = self.block_at[target] as i64 - (at as i64 + 8);
            if !(-(1 << 25)..(1 << 25)).contains(&rel) {
                return Err(format!("a branch of {rel} bytes: the function is too large"));
            }
            let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes"));
            self.patch(at, (w & 0xff00_0000) | ((rel >> 2) as u32 & 0x00ff_ffff));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::overalign;

    fn words(code: &[u8]) -> Vec<u32> {
        code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    fn reg(n: u8) -> Reg {
        Reg::phys(n)
    }

    fn one(inst: Inst) -> Vec<u32> {
        let mut asm = Asm::new(1);
        asm.emit(&inst, &frame(), None);
        words(&asm.code)
    }

    fn frame() -> Frame {
        Frame {
            slot_offsets: vec![-16, -5000, -5100],
            slot_places: vec![overalign::place(8, 8, 8), overalign::place(8, 8, 8), overalign::place(40, 64, 8)],
            spill_base: -16,
            spill_at: vec![],
            saved: vec![],
            size: 5016,
            dynamic: false,
            outgoing: 0,
            home: 0,
            pic: false,
            leaf: None,
        }
    }

    /// The words `llvm-mc -triple=armv7-linux-gnueabihf -mattr=+vfp3d16` gives.
    #[test]
    fn known_encodings() {
        let add = |op, s, b| one(Inst::Alu { op, s, dst: reg(0), a: reg(1), b });
        assert_eq!(add(AluOp::Add, false, Op2::Reg(reg(2))), [0xe081_0002]); // add r0, r1, r2
        assert_eq!(add(AluOp::Sub, true, Op2::Imm(255)), [0xe251_00ff]); // subs r0, r1, #255
        assert_eq!(add(AluOp::Orr, false, Op2::Shifted(reg(2), Shift::Lsl, 3)), [0xe181_0182]); // orr r0, r1, r2, lsl #3
        assert_eq!(add(AluOp::Adc, false, Op2::Imm(0xff00_0000)), [0xe2a1_04ff]); // adc r0, r1, #0xff000000
        assert_eq!(one(Inst::Cmp { cond: Cond::Al, neg: false, a: reg(3), b: Op2::Imm(0) }), [0xe353_0000]); // cmp r3, #0
        assert_eq!(one(Inst::Cmp { cond: Cond::Eq, neg: true, a: reg(3), b: Op2::Imm(1) }), [0x0373_0001]); // cmneq r3, #1
        assert_eq!(one(Inst::MovCond { cond: Cond::Lt, dst: reg(0), src: Op2::Imm(1) }), [0xb3a0_0001]); // movlt r0, #1
        assert_eq!(one(Inst::Mul { dst: reg(0), a: reg(1), b: reg(2) }), [0xe000_0291]); // mul r0, r1, r2
        assert_eq!(one(Inst::Umull { lo: reg(0), hi: reg(1), a: reg(2), b: reg(3) }), [0xe081_0392]); // umull r0, r1, r2, r3
        assert_eq!(one(Inst::Smull { lo: reg(0), hi: reg(1), a: reg(2), b: reg(3) }), [0xe0c1_0392]); // smull r0, r1, r2, r3
        assert_eq!(one(Inst::Ext { op: Ext::Sxth, dst: reg(0), src: reg(1) }), [0xe6bf_0071]); // sxth r0, r1
        assert_eq!(one(Inst::Sat { signed: true, bits: 8, dst: reg(0), src: reg(1) }), [0xe6a7_0011]); // ssat r0, #8, r1
        assert_eq!(one(Inst::Sat { signed: false, bits: 16, dst: reg(0), src: reg(1) }), [0xe6f0_0011]); // usat r0, #16, r1
        assert_eq!(one(Inst::ShiftReg { op: Shift::Asr, dst: reg(0), src: reg(1), amount: reg(2) }), [0xe1a0_0251]); // asr r0, r1, r2
        let load = |op, off| one(Inst::Load { op, dst: reg(0), base: reg(1), off });
        assert_eq!(load(MemOp::Word, 4), [0xe591_0004]); // ldr r0, [r1, #4]
        assert_eq!(load(MemOp::Byte, -1), [0xe551_0001]); // ldrb r0, [r1, #-1]
        assert_eq!(load(MemOp::Half, 0x12), [0xe1d1_01b2]); // ldrh r0, [r1, #18]
        assert_eq!(one(Inst::Store { op: MemOp::Half, src: reg(0), base: reg(1), off: -2 }), [0xe141_00b2]); // strh r0, [r1, #-2]
        let d = |n| reg(D0 + n);
        assert_eq!(one(Inst::FAlu { op: FOp::Add, double: true, dst: d(0), a: d(1), b: d(2) }), [0xee31_0b02]); // vadd.f64 d0, d1, d2
        assert_eq!(one(Inst::FAlu { op: FOp::Div, double: false, dst: d(0), a: d(1), b: d(2) }), [0xee81_0a02]); // vdiv.f32 s0, s2, s4
        let acc = |op, double| one(Inst::FMulAcc { op, double, dst: d(0), a: d(1), b: d(2) });
        assert_eq!(acc(MulAcc::Add, true), [0xee01_0b02]); // vmla.f64 d0, d1, d2
        assert_eq!(acc(MulAcc::Sub, true), [0xee01_0b42]); // vmls.f64 d0, d1, d2
        assert_eq!(acc(MulAcc::SubFrom, true), [0xee11_0b02]); // vnmls.f64 d0, d1, d2
        assert_eq!(acc(MulAcc::Add, false), [0xee01_0a02]); // vmla.f32 s0, s2, s4
        assert_eq!(acc(MulAcc::Sub, false), [0xee01_0a42]); // vmls.f32 s0, s2, s4
        let fload = |double, off| one(Inst::FLoad { double, dst: d(3), base: reg(1), off });
        assert_eq!(fload(true, 8), [0xed91_3b02]); // vldr d3, [r1, #8]
        assert_eq!(fload(false, -1020), [0xed11_3aff]); // vldr s6, [r1, #-1020]
        assert_eq!(one(Inst::FStore { double: true, src: d(9), base: reg(2), off: 1016 }), [0xed82_9bfe]); // vstr d9, [r2, #1016]
        assert_eq!(one(Inst::FUn { op: FUnOp::Sqrt, double: true, dst: d(3), src: d(4) }), [0xeeb1_3bc4]); // vsqrt.f64 d3, d4
        assert_eq!(one(Inst::FUn { op: FUnOp::Neg, double: false, dst: d(1), src: d(1) }), [0xeeb1_1a41]); // vneg.f32 s2, s2
        assert_eq!(one(Inst::FMov { dst: d(8), src: d(1) }), [0xeeb0_8b41]); // vmov.f64 d8, d1
        assert_eq!(one(Inst::FCmp { double: true, a: d(0), b: d(1) }), [0xeeb4_0b41, 0xeef1_fa10]); // vcmp.f64 d0, d1; vmrs
        assert_eq!(one(Inst::CvtFF { to_double: true, dst: d(1), src: d(2) }), [0xeeb7_1ac2]); // vcvt.f64.f32 d1, s4
        assert_eq!(one(Inst::CvtFF { to_double: false, dst: d(1), src: d(2) }), [0xeeb7_1bc2]); // vcvt.f32.f64 s2, d2
        assert_eq!(one(Inst::CvtIF { double: true, signed: true, dst: d(0), src: d(1) }), [0xeeb8_0bc1]); // vcvt.f64.s32 d0, s2
        assert_eq!(one(Inst::CvtIF { double: false, signed: false, dst: d(0), src: d(1) }), [0xeeb8_0a41]); // vcvt.f32.u32 s0, s2
        assert_eq!(one(Inst::CvtFI { double: true, signed: true, dst: d(0), src: d(1) }), [0xeebd_0bc1]); // vcvt.s32.f64 s0, d1
        assert_eq!(one(Inst::CvtFI { double: false, signed: false, dst: d(0), src: d(1) }), [0xeebc_0ac1]); // vcvt.u32.f32 s0, s2
        assert_eq!(one(Inst::MovIF { dst: d(1), src: reg(3) }), [0xee01_3a10]); // vmov s2, r3
        assert_eq!(one(Inst::MovFI { high: true, dst: reg(3), src: d(0) }), [0xee10_3a90]); // vmov r3, s1
        assert_eq!(one(Inst::MovIF64 { dst: d(2), lo: reg(0), hi: reg(1) }), [0xec41_0b12]); // vmov d2, r0, r1
        assert_eq!(one(Inst::FInsertHigh { dst: d(0), src: d(2) }), [0xeef0_0a42]); // vmov.f32 s1, s4
        assert_eq!(one(Inst::FExtractHigh { dst: d(2), src: d(0) }), [0xeeb0_2a60]); // vmov.f32 s4, s1
        assert_eq!(one(Inst::LoadFrame { w: Width::D, dst: d(8), at: FrameRef::Slot(0) }), [0xed1b_8b04]); // vldr d8, [fp, #-16]
        assert_eq!(one(Inst::StoreFrame { w: Width::W, src: reg(4), at: FrameRef::InArgAt(0) }), [0xe58b_4008]); // str r4, [fp, #8]
        assert_eq!(one(Inst::CallReg { target: reg(4), args: vec![], rets: vec![] }), [0xe12f_ff34]); // blx r4
        assert_eq!(one(Inst::TrapIf { cond: Cond::Eq }), [0x1a00_0000, UDF]); // bne .+8; udf
    }

    /// An access far from fp is made from sp, which stays 5016 bytes below
    /// it; in a function that moves sp, the frame pointer moves there and
    /// back.
    #[test]
    fn far_frame_accesses() {
        let far = Inst::LoadFrame { w: Width::D, dst: Reg::phys(D0), at: FrameRef::Slot(1) };
        assert_eq!(one(far.clone()), [0xed9d_0b04]); // vldr d0, [sp, #16]
        let w = one(Inst::StoreFrame { w: Width::W, src: Reg::phys(R0), at: FrameRef::OutArg(4) });
        assert_eq!(w, [0xe58d_0004]); // str r0, [sp, #4]
        let w = one(Inst::LoadFrame { w: Width::H, dst: Reg::phys(R1), at: FrameRef::SlotAt(0, 2) });
        assert_eq!(w, [0xe15b_10be]); // ldrh r1, [fp, #-14]
        // sub fp, fp, #4096; vldr d0, [fp, #-904]; add fp, fp, #4096.
        let mut asm = Asm::new(1);
        asm.emit(&far, &Frame { dynamic: true, ..frame() }, None);
        assert_eq!(words(&asm.code), [0xe24b_ba01, 0xed1b_0be2, 0xe28b_ba01]);
    }

    /// The address of a slot aligned beyond the 8 bytes of the frame
    /// pointer is rounded in the bytes the frame keeps for it.
    #[test]
    fn over_aligned_slots() {
        // sub r0, fp, #948; sub r0, r0, #4096; bfc r0, #0, #6: fp - 5100 + 56, rounded to 64.
        let w = one(Inst::LeaFrame { dst: reg(0), at: FrameRef::Slot(2) });
        assert_eq!(w, [0xe24b_0fed, 0xe240_0a01, 0xe7c5_001f]);
        let mut asm = Asm::new(1);
        asm.clear_low(3, 12);
        assert_eq!(words(&asm.code), [0xe7cb_301f]); // bfc r3, #0, #12
    }

    /// The float constants: `vmov` of the 8 bits of VFPv3 (as llvm-mc
    /// encodes them), else `vldr` from the pool after the code, each
    /// constant once, or from the words after a `b` where the pool is
    /// too far.
    #[test]
    fn float_constants() {
        assert_eq!(vfp_imm(true, 0.5f64.to_bits()), Some(0x60));
        assert_eq!(vfp_imm(true, (-2.0f64).to_bits()), Some(0x80));
        assert_eq!(vfp_imm(false, u64::from(31.0f32.to_bits())), Some(0x3f));
        assert_eq!(vfp_imm(false, u64::from(0.125f32.to_bits())), Some(0x40));
        for x in [0.0, -0.0, 0.1, 32.5, 0.0625 * 1.0625 / 2.0, f64::INFINITY, f64::NAN, 1e300] {
            assert_eq!(vfp_imm(true, x.to_bits()), None, "{x}");
            assert_eq!(vfp_imm(false, u64::from((x as f32).to_bits())), None, "{x}");
        }
        // Every value of the 8 bits, and only them, as the ARM ARM
        // expands them (VFPExpandImm).
        let mut held = 0;
        for x in -64..=64 {
            for k in 16..32 {
                let v = f64::from(k) * 2f64.powi(x) / 16.0;
                let found = vfp_imm(true, v.to_bits()).is_some();
                assert_eq!(found, (-3..=4).contains(&x), "{v}");
                assert_eq!(vfp_imm(false, u64::from((v as f32).to_bits())).is_some(), found, "{v}");
                held += found as u32;
            }
        }
        assert_eq!(held, 128);
        let d = |n| reg(D0 + n);
        assert_eq!(one(Inst::FConst { double: true, dst: d(0), bits: 0.5f64.to_bits() }), [0xeeb6_0b00]); // vmov.f64 d0, #0.5
        assert_eq!(one(Inst::FConst { double: true, dst: d(13), bits: (-2.0f64).to_bits() }), [0xeeb8_db00]);
        assert_eq!(one(Inst::FConst { double: false, dst: d(13), bits: 31.0f32.to_bits().into() }), [0xeeb3_da0f]); // vmov.f32 s26, #31.0
        // vldr d3, [pc, #8]; vldr s4, [pc, #12]; vldr d1, [pc]; bx lr; then
        // 0.1 and 0.1f.
        let tenth = 0.1f64.to_bits();
        let mut asm = Asm::new(1);
        asm.emit(&Inst::FConst { double: true, dst: d(3), bits: tenth }, &frame(), None);
        asm.emit(&Inst::FConst { double: false, dst: d(2), bits: 0.1f32.to_bits().into() }, &frame(), None);
        asm.emit(&Inst::FConst { double: true, dst: d(1), bits: tenth }, &frame(), None);
        asm.word(BX_LR);
        assert!(asm.pool_misses().is_empty());
        asm.finish().unwrap();
        let pool = [tenth as u32, (tenth >> 32) as u32, 0.1f32.to_bits()];
        assert_eq!(words(&asm.code), [[0xed9f_3b02, 0xed9f_2a03, 0xed9f_1b00, BX_LR].as_slice(), &pool].concat());
        // Too far: vldr d3, [pc]; b .+16; the words.
        let mut asm = Asm::new(1);
        asm.emit(&Inst::FConst { double: true, dst: d(3), bits: tenth }, &frame(), None);
        (0..300).for_each(|_| asm.word(BX_LR));
        assert_eq!(asm.pool_misses(), [0]);
        let mut asm = Asm::new(1);
        asm.far = vec![0];
        asm.emit(&Inst::FConst { double: true, dst: d(3), bits: tenth }, &frame(), None);
        assert_eq!(words(&asm.code), [0xed9f_3b00, 0xea00_0001, tenth as u32, (tenth >> 32) as u32]);
    }

    /// Constants: `mov`, `mvn`, `movw` and `movt`; additions of any size.
    #[test]
    fn constants_and_additions() {
        let li = |k| {
            let mut asm = Asm::new(0);
            asm.li(R0, k);
            words(&asm.code)
        };
        assert_eq!(li(0), [0xe3a0_0000]);
        assert_eq!(li(0xff00_0000), [0xe3a0_04ff]);
        assert_eq!(li(0xffff_ffff), [0xe3e0_0000]); // mvn r0, #0
        assert_eq!(li(0x1234_5678), [0xe305_0678, 0xe341_0234]); // movw; movt
        assert_eq!(li(0xabcd), [0xe30a_0bcd]);
        let mut asm = Asm::new(0);
        asm.add_imm(SP, SP, -0x1_2344);
        // sub sp, sp, #0x344; sub sp, sp, #0x12000
        assert_eq!(words(&asm.code), [0xe24d_dfd1, 0xe24d_da12]);
        for k in [1u32, 255, 256, 0x3fc, 0x102, 0xf000_000f, 0x8000_0000] {
            let fits = imm_fits(k);
            let back = fits.map(|i| (i & 0xff).rotate_right(2 * (i >> 8)));
            assert!(back.is_none() || back == Some(k), "{k:#x}");
        }
        assert!(imm_fits(0x102).is_none() && imm_fits(0xf000_000f).is_some());
    }

    /// The jump written again goes to the table of the first one, however far
    /// behind it is.
    #[test]
    fn table_jumps_written_again() {
        for far in [0, 900, 1020, 1100, 200_000, 262_100, 262_200, 30_000_000] {
            let mut asm = Asm::new(1);
            asm.table_jump(R0, 0, &[0, 0, 0]);
            // add pc, pc, r0, lsl #2; udf; b; b; b
            assert_eq!(words(&asm.code)[..3], [0xe08f_f100, UDF, 0xea00_0000]);
            asm.code.resize(20 + far, 0);
            asm.table_jump(R1, 0, &[0, 0, 0]);
            let again = words(&asm.code[20 + far..]);
            // lsl ip, r1, #2; sub ip, ip, #...; add pc, pc, ip
            assert_eq!(again[0], 0xe1a0_c101);
            assert_eq!(again[again.len() - 1], 0xe08f_f00c);
            let mut behind = 0;
            for w in &again[1..again.len() - 1] {
                assert_eq!(w & 0xffff_f000, 0xe24c_c000);
                behind += (w & 0xff).rotate_right(2 * ((w >> 8) & 15)) as usize;
            }
            assert_eq!(asm.code.len() - 4 + 8 - behind, 8, "{far}");
            asm.finish().unwrap();
        }
    }
}
