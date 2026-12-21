//! 32-bit x86 machine instructions (P6 with SSE2), and their encoding;
//! with SSE4.1 (`roundsd`) and FMA (`vfmadd231sd`, in the encoding of VEX)
//! where the processor of the build has them ([`ryvex_codegen::cpu`]).
//!
//! Registers are numbered 0 to 7 for the general ones, in the order of the
//! encoding (eax, ecx, edx, ebx, esp, ebp, esi, edi), and 8 to 15 for xmm0
//! to xmm7. Only eax, ecx, edx and ebx have a low byte (`al`...): the
//! instructions that want one (`setcc`, a store of a byte, `movzx` from a
//! byte register) are written otherwise for the other registers.
//!
//! The frame is addressed from esp, which stays where the prologue puts it
//! until the epilogue: ebp is a register like the others. Floats that go to
//! or come from the x87 unit (the results of the i386 convention, the
//! conversions of `i64`) pass through a temporary area of the frame.

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg};
use ryvex_codegen::unwind::{CallSite, Cfi};
use ryvex_codegen::{CodeReloc, RelocKind};

pub const EAX: u8 = 0;
pub const ECX: u8 = 1;
pub const EDX: u8 = 2;
pub const EBX: u8 = 3;
pub const ESP: u8 = 4;
pub const EBP: u8 = 5;
pub const ESI: u8 = 6;
pub const EDI: u8 = 7;
pub const XMM0: u8 = 8;

/// What a function gives back as it found it: ebx, ebp, esi, edi.
pub const CALLEE_SAVED: [u8; 4] = [EBX, EBP, ESI, EDI];

/// Registers a call may overwrite: eax, ecx, edx, every XMM register.
pub const CALLER_SAVED: u128 = (1 << EAX) | (1 << ECX) | (1 << EDX) | (0xff << XMM0);

/// Condition codes, numbered as in the encoding of `jcc`, `setcc`, `cmovcc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cc {
    O = 0,
    No = 1,
    B = 2,
    Ae = 3,
    E = 4,
    Ne = 5,
    Be = 6,
    A = 7,
    S = 8,
    Ns = 9,
    P = 10,
    Np = 11,
    L = 12,
    Ge = 13,
    Le = 14,
    G = 15,
}

impl Cc {
    pub fn invert(self) -> Cc {
        const ALL: [Cc; 16] = [
            Cc::O,
            Cc::No,
            Cc::B,
            Cc::Ae,
            Cc::E,
            Cc::Ne,
            Cc::Be,
            Cc::A,
            Cc::S,
            Cc::Ns,
            Cc::P,
            Cc::Np,
            Cc::L,
            Cc::Ge,
            Cc::Le,
            Cc::G,
        ];
        ALL[(self as u8 ^ 1) as usize]
    }
}

/// The operations of the group of `add`, numbered as in their encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add = 0,
    Or = 1,
    Adc = 2,
    Sbb = 3,
    And = 4,
    Sub = 5,
    Xor = 6,
    Cmp = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Shl = 4,
    Shr = 5,
    Sar = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add = 0x58,
    Mul = 0x59,
    Sub = 0x5c,
    Div = 0x5e,
    /// The square root of the source.
    Sqrt = 0x51,
    /// `dst < src ? dst : src`: the source when either is a NaN or both
    /// are zeros.
    Min = 0x5d,
    /// `dst > src ? dst : src`, the same way.
    Max = 0x5f,
}

/// The operations on the bits of XMM registers (`andps`...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FLogic {
    And = 0x54,
    /// `dst = !dst & src`.
    AndNot = 0x55,
    Or = 0x56,
    Xor = 0x57,
}

/// A constant of the XMM registers made without memory nor a general
/// register: all its bits clear (`xorps`), or set (`pcmpeqd`) then
/// shifted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FMask {
    /// Zero: `+0.0`.
    Zero,
    /// Every bit but the sign bit of a double (`psrlq 1`), of a float
    /// (`psrld 1`): `andps` with it is the absolute value.
    Magnitude { double: bool },
    /// The sign bit alone (`psllq 63`, `pslld 31`): `-0.0`.
    Sign { double: bool },
}

/// The size of an access to memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    B,
    W,
    D,
}

/// What a value of the frame is: a general register, or a float of 4 or 8
/// bytes in an XMM register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Int,
    F32,
    F64,
}

/// Where a value of the frame is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    /// A slot of the IR.
    Slot(u32),
    /// A spill slot of 8 bytes.
    Spill(u32),
    /// The bytes of the arguments passed to this function, from the first.
    InArg(u32),
    /// The 16 bytes of the temporary area, from its start.
    Tmp(u32),
}

/// A machine instruction; `Reg` operands are 32-bit general registers or
/// XMM registers, as their names say.
#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    Mov {
        dst: Reg,
        src: Reg,
    },
    /// `mov r32, imm32`: flags are kept.
    MovImm {
        dst: Reg,
        imm: u32,
    },
    Alu {
        op: Alu,
        dst: Reg,
        src: Reg,
    },
    AluImm {
        op: Alu,
        dst: Reg,
        imm: i32,
    },
    Test {
        a: Reg,
        b: Reg,
    },
    Imul {
        dst: Reg,
        src: Reg,
    },
    /// `mul` / `imul` of one operand: edx:eax = eax * src, unsigned or
    /// signed.
    Mul {
        signed: bool,
        src: Reg,
    },
    /// 0 or 1 in the whole register.
    Setcc {
        cc: Cc,
        dst: Reg,
    },
    Cmov {
        cc: Cc,
        dst: Reg,
        src: Reg,
    },
    /// The count is in `cl`.
    Shift {
        op: Shift,
        dst: Reg,
    },
    ShiftImm {
        op: Shift,
        dst: Reg,
        imm: u8,
    },
    /// `shld dst, src, imm` (or `shrd` with `right`): `dst` shifted, the
    /// bits coming in taken from `src`.
    ShldImm {
        right: bool,
        dst: Reg,
        src: Reg,
        imm: u8,
    },
    /// A shift of the 64 bits of `hi:lo` by `cl` modulo 64: `shld` (or
    /// `shrd`), the shift of the other half, then the halves moved when the
    /// count is 32 or more.
    Shift64 {
        op: Shift,
        lo: Reg,
        hi: Reg,
    },
    Neg {
        dst: Reg,
    },
    Not {
        dst: Reg,
    },
    /// `movzx` / `movsx` from the low byte or word of `src`.
    Ext {
        signed: bool,
        from: Size,
        dst: Reg,
        src: Reg,
    },
    /// `cdq`: edx from the sign of eax.
    Cdq,
    /// `div` / `idiv`: edx:eax by `src`.
    Div {
        signed: bool,
        src: Reg,
    },
    /// A load of 1 or 2 bytes zero-extended, or of 4.
    Load {
        s: Size,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    Store {
        s: Size,
        src: Reg,
        base: Reg,
        off: i32,
    },
    LoadF {
        double: bool,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    StoreF {
        double: bool,
        src: Reg,
        base: Reg,
        off: i32,
    },
    LeaFrame {
        dst: Reg,
        at: FrameRef,
    },
    LoadFrame {
        kind: Kind,
        dst: Reg,
        at: FrameRef,
    },
    StoreFrame {
        kind: Kind,
        src: Reg,
        at: FrameRef,
    },
    /// An outgoing argument, at `esp + off`.
    StoreArg {
        kind: Kind,
        src: Reg,
        off: u32,
    },
    /// Memory of the stack of `size` bytes (a register the instruction
    /// overwrites), aligned to `align`: esp goes down by the size rounded to
    /// 16 bytes (and more for an alignment above 16), and `dst` is the
    /// address above the outgoing arguments, which stay at esp. The frame
    /// is reached through ebp, which does not move.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `mov dst, esp`: the level of the stack.
    ReadSp {
        dst: Reg,
    },
    /// `mov esp, src`: the stack back to a level read before.
    WriteSp {
        src: Reg,
    },
    /// `mov dst, imm32`: the address of a symbol; in position-independent
    /// code, `lea dst, [ebx + sym@GOTOFF]`.
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `mov dst, [ebx + sym@GOT]`: the address of a symbol read from its
    /// entry of the global offset table, whose address ebx holds
    /// (position-independent code).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// `pop`: the bytes of arguments the callee takes off the stack (the
    /// address of the result of a function that has one), which the caller
    /// takes back at once. `x87`: the callee leaves a float in st0, which
    /// goes to the temporary area (with `Some(double)`).
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        pop: u32,
        x87: Option<bool>,
    },
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        pop: u32,
        x87: Option<bool>,
    },
    /// `int 0x80`; esi is cleared first when `clear_esi`.
    Int80 {
        args: Vec<Reg>,
        clear_esi: bool,
    },
    Jmp {
        target: usize,
    },
    Jcc {
        cc: Cc,
        target: usize,
    },
    /// The epilogue, then `ret` (`ret pop`). `x87`: a float to give back in
    /// st0, with whether it is a double.
    Ret {
        rets: Vec<Reg>,
        x87: Option<(Reg, bool)>,
        pop: u16,
    },
    Ud2,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in eax and the selector in edx.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// `ud2` when the flags say `cc`.
    TrapIf {
        cc: Cc,
    },
    MovF {
        dst: Reg,
        src: Reg,
    },
    /// `j!cc` over a `movaps`.
    CmovF {
        cc: Cc,
        dst: Reg,
        src: Reg,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// [`Inst::FAlu`] whose source is at `[base + off]`: `addsd dst, [mem]`
    /// (the scalar operations of SSE do not want their operand aligned).
    FAluMem {
        op: FOp,
        double: bool,
        dst: Reg,
        base: Reg,
        off: i32,
    },
    Ucomi {
        double: bool,
        a: Reg,
        b: Reg,
    },
    /// [`Inst::Ucomi`] whose `b` is at `[base + off]`: `ucomisd a, [mem]`.
    UcomiMem {
        double: bool,
        a: Reg,
        base: Reg,
        off: i32,
    },
    /// A constant made from nothing ([`FMask`]).
    FMask {
        mask: FMask,
        dst: Reg,
    },
    /// `andps`, `andnps`, `orps`, `xorps`.
    FLogic {
        op: FLogic,
        dst: Reg,
        src: Reg,
    },
    /// `cmpsd` / `cmpss` with predicate `pred` (0 `eq`, 1 `lt`, 2 `le`, 4
    /// `neq`, which holds for a NaN): `dst` all ones where `dst pred src`,
    /// else zeros.
    FCmp {
        double: bool,
        pred: u8,
        dst: Reg,
        src: Reg,
    },
    /// `psllq dst, 32`: the bits of a double whose low half is zero, from
    /// that half moved in (`movd`).
    ShiftUp32 {
        dst: Reg,
    },
    /// SSE4.1: `roundsd` / `roundss` of `src` to an integer in `mode` (8
    /// to the nearest, the even one between two, 9 down, 10 up, 11 toward
    /// zero, 12 in the mode of the processor), without the exception of an
    /// inexact result.
    Round {
        double: bool,
        mode: u8,
        dst: Reg,
        src: Reg,
    },
    /// FMA: `vfmadd231sd dst, a, b` (`vfmadd231ss`): `dst = a * b + dst`,
    /// rounded once; the product negated (`neg`: `vfnmadd231sd`), the
    /// addend (`sub`: `vfmsub231sd`), or both (`vfnmsub231sd`).
    Fma {
        double: bool,
        neg: bool,
        sub: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `cvtsi2sd` / `cvtsi2ss` from a signed 32-bit integer.
    CvtIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `movd` between a general register and an XMM one.
    MovIF {
        dst: Reg,
        src: Reg,
    },
    MovFI {
        dst: Reg,
        src: Reg,
    },
    /// A double from the two halves of its bits.
    PackF64 {
        dst: Reg,
        lo: Reg,
        hi: Reg,
        tmp: Reg,
    },
    /// The two halves of the bits of a double (`src` is kept).
    UnpackF64 {
        lo: Reg,
        hi: Reg,
        src: Reg,
        tmp: Reg,
    },
    /// The float the last call left in the temporary area.
    FromCall {
        double: bool,
        dst: Reg,
    },
    /// A 64-bit integer to float, through the x87 unit (`fild`), rounded
    /// once; `unsigned`: 2^64 added to a negative one.
    I64ToF {
        double: bool,
        unsigned: bool,
        dst: Reg,
        lo: Reg,
        hi: Reg,
    },
    /// Float to integer of `bits` as Rust's `as`: saturating, NaN gives 0;
    /// for 64 bits the result is `hi:lo`, through the x87 unit. `src` is
    /// kept (read and written); `tmp` is an XMM register.
    FToInt {
        double: bool,
        signed: bool,
        bits: u32,
        lo: Reg,
        hi: Option<Reg>,
        src: Reg,
        tmp: Reg,
    },
}

impl MachInst for Inst {
    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Mov { dst, src }
            | Inst::Ext { dst, src, .. }
            | Inst::MovF { dst, src }
            | Inst::Round { dst, src, .. }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::MovIF { dst, src }
            | Inst::MovFI { dst, src } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::MovImm { dst, .. }
            | Inst::Setcc { dst, .. }
            | Inst::LeaFrame { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. }
            | Inst::LoadFrame { dst, .. }
            | Inst::FMask { dst, .. }
            | Inst::FromCall { dst, .. } => f(dst, Def),
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } => f(src, Use),
            Inst::StackAlloc { size, dst, .. } => {
                f(size, UseDef);
                f(dst, Def)
            }
            Inst::ReadSp { dst } => f(dst, Def),
            Inst::WriteSp { src } => f(src, Use),
            Inst::Alu { op: Alu::Cmp, dst, src } => {
                f(dst, Use);
                f(src, Use)
            }
            Inst::Alu { dst, src, .. }
            | Inst::Imul { dst, src }
            | Inst::Cmov { dst, src, .. }
            | Inst::CmovF { dst, src, .. }
            | Inst::FAlu { dst, src, .. }
            | Inst::FLogic { dst, src, .. }
            | Inst::FCmp { dst, src, .. }
            | Inst::ShldImm { dst, src, .. } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::AluImm { op, dst, .. } => f(dst, if *op == Alu::Cmp { Use } else { UseDef }),
            Inst::Test { a, b } | Inst::Ucomi { a, b, .. } => {
                f(a, Use);
                f(b, Use)
            }
            Inst::FAluMem { dst, base, .. } => {
                f(base, Use);
                f(dst, UseDef)
            }
            Inst::UcomiMem { a, base, .. } => {
                f(a, Use);
                f(base, Use)
            }
            Inst::Mul { src, .. } => {
                f(src, Use);
                f(&mut Reg::phys(EAX), UseDef);
                f(&mut Reg::phys(EDX), Def)
            }
            Inst::Shift { dst, .. } => {
                f(&mut Reg::phys(ECX), Use);
                f(dst, UseDef)
            }
            Inst::Shift64 { lo, hi, .. } => {
                f(&mut Reg::phys(ECX), Use);
                f(lo, UseDef);
                f(hi, UseDef)
            }
            Inst::ShiftImm { dst, .. } | Inst::Neg { dst } | Inst::Not { dst } | Inst::ShiftUp32 { dst } => {
                f(dst, UseDef)
            }
            Inst::Cdq => {
                f(&mut Reg::phys(EAX), Use);
                f(&mut Reg::phys(EDX), Def)
            }
            Inst::Div { src, .. } => {
                f(src, Use);
                f(&mut Reg::phys(EAX), UseDef);
                f(&mut Reg::phys(EDX), UseDef)
            }
            Inst::Load { dst, base, .. } | Inst::LoadF { dst, base, .. } => {
                f(base, Use);
                f(dst, Def)
            }
            Inst::Store { src, base, .. } | Inst::StoreF { src, base, .. } => {
                f(src, Use);
                f(base, Use)
            }
            Inst::CallSym { args, rets, .. } => {
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::CallReg { target, args, rets, .. } => {
                f(target, Use);
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::Int80 { args, .. } => {
                args.iter_mut().for_each(|r| f(r, Use));
                f(&mut Reg::phys(EAX), Def)
            }
            Inst::Ret { rets, x87, .. } => {
                rets.iter_mut().for_each(|r| f(r, Use));
                if let Some((r, _)) = x87 {
                    f(r, Use)
                }
            }
            Inst::Jmp { .. } | Inst::Jcc { .. } | Inst::Ud2 | Inst::TrapIf { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(EAX), Def);
                f(&mut Reg::phys(EDX), Def)
            }
            Inst::Fma { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, UseDef)
            }
            Inst::PackF64 { dst, lo, hi, tmp } => {
                f(lo, Use);
                f(hi, Use);
                f(dst, Def);
                f(tmp, Def)
            }
            Inst::UnpackF64 { lo, hi, src, tmp } => {
                f(src, UseDef);
                f(lo, Def);
                f(hi, Def);
                f(tmp, Def)
            }
            Inst::I64ToF { dst, lo, hi, .. } => {
                f(lo, Use);
                f(hi, Use);
                f(dst, Def)
            }
            Inst::FToInt { lo, hi, src, tmp, .. } => {
                f(src, UseDef);
                f(lo, Def);
                if let Some(hi) = hi {
                    f(hi, Def)
                }
                f(tmp, Def)
            }
        }
    }

    fn as_move(&self) -> Option<(Reg, Reg)> {
        match self {
            Inst::Mov { dst, src } | Inst::MovF { dst, src } => Some((*dst, *src)),
            _ => None,
        }
    }

    /// A constant: emitted again where it is read rather than kept in a
    /// register or spilled (`mov r32, imm32`, and the masks of the XMM
    /// registers, which leave the flags).
    fn remat(&self) -> Option<Inst> {
        matches!(self, Inst::MovImm { .. } | Inst::FMask { .. }).then(|| self.clone())
    }

    /// `addsd`, `mulsd`, and `add`, `and`, `or`, `xor`, `imul` (the flags
    /// do not depend on the order either): the copy before one reads the
    /// operand that dies there.
    fn commutes(&self) -> bool {
        match self {
            Inst::FAlu { op, .. } => matches!(op, FOp::Add | FOp::Mul),
            Inst::FLogic { op, .. } => *op != FLogic::AndNot,
            Inst::Alu { op, .. } => matches!(op, Alu::Add | Alu::And | Alu::Or | Alu::Xor),
            Inst::Imul { .. } => true,
            _ => false,
        }
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            Inst::Int80 { clear_esi: true, .. } => 1 << ESI,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated: from esp up, the
/// outgoing arguments, the temporary area, the slots, the spill slots;
/// above them the saved registers (pushed), the return address and the
/// arguments of the caller. With the stack realigned ([`Frame::realign`]),
/// the frame is aligned to 16 below the saved registers, at a distance
/// from them known only when the function runs.
pub struct Frame {
    pub slot_offsets: Vec<u32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of esp has its address rounded.
    pub slot_places: Vec<Place>,
    pub tmp: u32,
    pub spill_base: u32,
    /// The bytes `sub esp` takes.
    pub size: u32,
    /// The registers pushed by the prologue, in order.
    pub saved: Vec<u8>,
    /// The function moves esp ([`Inst::StackAlloc`]): ebp, pushed among
    /// the others, is esp at the end of the prologue, the frame and the
    /// frame address (CFA) are found from it, and its memory is above the
    /// outgoing arguments (`tmp` bytes from esp). With [`Frame::realign`],
    /// esi plays that part (saved among the others), as with clang.
    pub dynamic: bool,
    /// The stack is realigned (`-mstackrealign`, [`ryvex_codegen::realign`]):
    /// the prologue is `push ebp; mov ebp, esp`, the pushes of the saved
    /// registers, `and esp, -16`, `sub esp, size`. The frame address is
    /// ebp plus 8, the arguments of the caller are read from there up, and
    /// the epilogue is `lea esp, [ebp - 4 * saved]`, the pops, `pop ebp`.
    /// `saved` does not have ebp, which is pushed first.
    pub realign: bool,
    /// Position-independent code ([`ryvex_codegen::pic`]): calls go
    /// through the PLT, addresses are found from the global offset table.
    pub pic: bool,
    /// The prologue sets ebx, saved among the others, to the address of the
    /// global offset table, which the code reads addresses from and which
    /// the PLT entries of a module of position expect there.
    pub got: bool,
}

impl Frame {
    /// The frame address (CFA, the stack pointer before the call) is esp
    /// plus this in the body: the frame, the registers pushed, the return
    /// address.
    pub fn cfa_offset(&self) -> u32 {
        self.size + 4 * self.saved.len() as u32 + 4
    }

    /// Whether the frame address is found from esp in the body; else from
    /// ebp, which does not move.
    pub fn cfa_from_esp(&self) -> bool {
        !self.dynamic && !self.realign
    }

    /// The place of `at` from the register the frame is addressed from
    /// (esp, ebp or esi); with the stack realigned, that of an argument of
    /// the caller is from ebp ([`Asm::place`]).
    pub fn offset(&self, at: FrameRef) -> i32 {
        (match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base + 8 * i,
            FrameRef::Tmp(k) => self.tmp + k,
            FrameRef::InArg(k) if self.realign => 8 + k,
            FrameRef::InArg(k) => self.size + 4 * self.saved.len() as u32 + 4 + k,
        }) as i32
    }
}

/// Machine code being written, with the jumps to fix once blocks are placed.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    /// (position of the rel32, block)
    pub fixups: Vec<(usize, usize)>,
    /// The rules of call frame information of the code, each from its
    /// offset: esp is the only register the frame address is found from.
    pub cfi: Vec<(u32, Cfi)>,
    /// Every call of the code, with the block it unwinds to (by its index).
    pub calls: Vec<CallSite>,
    /// The register the frame is addressed from: esp, or ebp in a function
    /// that moves esp ([`Inst::StackAlloc`]), where ebp is esp at the end
    /// of the prologue (esi with the stack realigned, ebp being the frame
    /// pointer then).
    pub base: u8,
}

/// The number of a register in DWARF: eax to edi are 0 to 7, as in the
/// instructions; xmm0 to xmm7 are 21 to 28.
pub fn dwarf(r: u8) -> u8 {
    if r >= XMM0 { 21 + (r - XMM0) } else { r }
}

fn n(r: Reg) -> u8 {
    r.num() & 7
}

fn xmm(r: Reg) -> u8 {
    debug_assert!(r.num() >= XMM0, "{r:?} is not an XMM register");
    r.num() - XMM0
}

/// Whether a general register has a low byte.
fn has_byte(r: u8) -> bool {
    r < 4
}

const ESP_REG: Reg = Reg::phys(ESP);

/// The symbol of the global offset table, which the linker defines.
pub const GOT_SYMBOL: &str = "_GLOBAL_OFFSET_TABLE_";

impl Asm {
    pub fn new(blocks: usize) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            cfi: vec![],
            calls: vec![],
            base: ESP,
        }
    }

    /// A rule of call frame information that holds from the next
    /// instruction.
    fn rule(&mut self, rule: Cfi) {
        self.cfi.push((self.code.len() as u32, rule))
    }

    /// The register and the offset of `at`: from the base of the frame,
    /// but the arguments of the caller from ebp when the stack is
    /// realigned.
    pub fn place(&self, frame: &Frame, at: FrameRef) -> (u8, i32) {
        match at {
            FrameRef::InArg(_) if frame.realign => (EBP, frame.offset(at)),
            _ => (self.base, frame.offset(at)),
        }
    }

    pub fn b(&mut self, x: u8) {
        self.code.push(x)
    }

    fn d(&mut self, x: u32) {
        self.code.extend_from_slice(&x.to_le_bytes())
    }

    /// Opcode bytes, then the ModRM of two registers (`reg`, `rm`, numbers).
    fn rr(&mut self, op: &[u8], reg: u8, rm: u8) {
        self.code.extend_from_slice(op);
        self.b(0xc0 | ((reg & 7) << 3) | (rm & 7));
    }

    /// Opcode bytes, then the ModRM of `[base + off]`.
    fn rm(&mut self, op: &[u8], reg: u8, base: u8, off: i32) {
        self.code.extend_from_slice(op);
        let md = if off == 0 && base != EBP {
            0x00
        } else if (-128..128).contains(&off) {
            0x40
        } else {
            0x80
        };
        self.b(md | ((reg & 7) << 3) | (base & 7));
        if base == ESP {
            self.b(0x24); // SIB: base only
        }
        match md {
            0x40 => self.b(off as i8 as u8),
            0x80 => self.d(off as u32),
            _ => {}
        }
    }

    pub fn mov_rr(&mut self, dst: u8, src: u8) {
        if dst != src {
            self.rr(&[0x89], src, dst)
        }
    }

    pub fn mov_imm(&mut self, dst: u8, imm: u32) {
        self.b(0xb8 + dst);
        self.d(imm)
    }

    /// `mov dword [esp + off], imm`.
    fn store_imm(&mut self, off: i32, imm: u32) {
        self.rm(&[0xc7], 0, self.base, off);
        self.d(imm)
    }

    pub fn alu_imm(&mut self, op: Alu, dst: u8, imm: i32) {
        if (-128..128).contains(&imm) {
            self.rr(&[0x83], op as u8, dst);
            self.b(imm as i8 as u8);
        } else {
            self.rr(&[0x81], op as u8, dst);
            self.d(imm as u32);
        }
    }

    fn jump_to(&mut self, op: &[u8], target: usize) {
        self.code.extend_from_slice(op);
        self.fixups.push((self.code.len(), target));
        self.d(0);
    }

    /// A forward jump inside a pseudo-instruction: gives where to patch it.
    fn jcc_fwd(&mut self, cc: Cc) -> usize {
        self.code.extend_from_slice(&[0x0f, 0x80 + cc as u8, 0, 0, 0, 0]);
        self.code.len()
    }

    fn jmp_fwd(&mut self) -> usize {
        self.code.extend_from_slice(&[0xe9, 0, 0, 0, 0]);
        self.code.len()
    }

    /// The target of a forward jump of a pseudo-instruction is here.
    fn here(&mut self, after: usize) {
        let rel = (self.code.len() - after) as u32;
        self.code[after - 4..after].copy_from_slice(&rel.to_le_bytes());
    }

    fn fp(double: bool) -> u8 {
        if double { 0xf2 } else { 0xf3 }
    }

    /// An SSE instruction on two XMM registers.
    fn sse(&mut self, prefix: Option<u8>, op: u8, reg: u8, rm: u8) {
        if let Some(p) = prefix {
            self.b(p);
        }
        self.rr(&[0x0f, op], reg, rm)
    }

    /// An SSE instruction on an XMM register and `[base + off]`.
    fn sse_mem(&mut self, prefix: Option<u8>, op: u8, reg: u8, base: u8, off: i32) {
        if let Some(p) = prefix {
            self.b(p);
        }
        self.rm(&[0x0f, op], reg, base, off)
    }

    /// `movss` / `movsd` from (`load`) or to `[esp + off]`.
    fn movs_frame(&mut self, load: bool, double: bool, x: u8, off: i32) {
        self.movs_at(load, double, x, self.base, off)
    }

    /// `movss` / `movsd` between an XMM register and `[base + off]`.
    fn movs_at(&mut self, load: bool, double: bool, x: u8, base: u8, off: i32) {
        self.sse_mem(Some(Asm::fp(double)), if load { 0x10 } else { 0x11 }, x, base, off)
    }

    /// `ucomiss` / `ucomisd x, [esp + off]`.
    fn ucomi_frame(&mut self, double: bool, x: u8, off: i32) {
        self.sse_mem(double.then_some(0x66), 0x2e, x, self.base, off)
    }

    /// `fld` / `fstp` of a float of the frame.
    fn x87_frame(&mut self, load: bool, double: bool, off: i32) {
        self.rm(&[if double { 0xdd } else { 0xd9 }], if load { 0 } else { 3 }, self.base, off)
    }

    /// `mov [base + off], r8` from any register: through one of eax, ecx,
    /// edx and ebx (exchanged with it, then back) for the others.
    fn store_byte(&mut self, src: u8, base: u8, off: i32) {
        if has_byte(src) {
            return self.rm(&[0x88], src, base, off);
        }
        let t = (0..4).find(|&r| r != base).expect("a byte register");
        self.rr(&[0x87], src, t); // xchg t, src
        let base = if base == src { t } else { base };
        self.rm(&[0x88], t, base, off);
        self.rr(&[0x87], src, t);
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let fr = |at| frame.offset(at);
        match inst {
            Inst::Mov { dst, src } => self.mov_rr(n(*dst), n(*src)),
            Inst::MovImm { dst, imm } => self.mov_imm(n(*dst), *imm),
            Inst::Alu { op, dst, src } => self.rr(&[(*op as u8) * 8 + 1], n(*src), n(*dst)),
            Inst::AluImm { op, dst, imm } => self.alu_imm(*op, n(*dst), *imm),
            Inst::Test { a, b } => self.rr(&[0x85], n(*b), n(*a)),
            Inst::Imul { dst, src } => self.rr(&[0x0f, 0xaf], n(*dst), n(*src)),
            Inst::Mul { signed, src } => self.rr(&[0xf7], if *signed { 5 } else { 4 }, n(*src)),
            Inst::Setcc { cc, dst } => {
                let d = n(*dst);
                if has_byte(d) {
                    self.rr(&[0x0f, 0x90 + *cc as u8], 0, d);
                    self.rr(&[0x0f, 0xb6], d, d); // movzx r32, r8
                } else {
                    // mov d, 0; j!cc over; mov d, 1 (flags kept).
                    self.mov_imm(d, 0);
                    let j = self.jcc_fwd(cc.invert());
                    self.mov_imm(d, 1);
                    self.here(j);
                }
            }
            Inst::Cmov { cc, dst, src } => self.rr(&[0x0f, 0x40 + *cc as u8], n(*dst), n(*src)),
            Inst::Shift { op, dst } => self.rr(&[0xd3], *op as u8, n(*dst)),
            Inst::ShiftImm { op, dst, imm } => {
                if *imm != 0 {
                    self.rr(&[0xc1], *op as u8, n(*dst));
                    self.b(*imm);
                }
            }
            Inst::ShldImm { right, dst, src, imm } => {
                self.rr(&[0x0f, if *right { 0xac } else { 0xa4 }], n(*src), n(*dst));
                self.b(*imm);
            }
            Inst::Shift64 { op, lo, hi } => {
                let (lo, hi) = (n(*lo), n(*hi));
                // The half the bits go to, then the other.
                let (to, from) = if *op == Shift::Shl { (hi, lo) } else { (lo, hi) };
                self.rr(&[0x0f, if *op == Shift::Shl { 0xa5 } else { 0xad }], from, to);
                self.rr(&[0xd3], *op as u8, from);
                self.rr(&[0xf6], 0, ECX); // test cl, imm8
                self.b(32);
                let j = self.jcc_fwd(Cc::E);
                self.mov_rr(to, from);
                if *op == Shift::Sar {
                    self.rr(&[0xc1], Shift::Sar as u8, from);
                    self.b(31);
                } else {
                    self.rr(&[0x31], from, from); // xor
                }
                self.here(j);
            }
            Inst::Neg { dst } => self.rr(&[0xf7], 3, n(*dst)),
            Inst::Not { dst } => self.rr(&[0xf7], 2, n(*dst)),
            Inst::Ext { signed, from, dst, src } => {
                let (d, s) = (n(*dst), n(*src));
                match (signed, from) {
                    (_, Size::D) => self.mov_rr(d, s),
                    (false, Size::W) => self.rr(&[0x0f, 0xb7], d, s),
                    (true, Size::W) => self.rr(&[0x0f, 0xbf], d, s),
                    (false, Size::B) if has_byte(s) => self.rr(&[0x0f, 0xb6], d, s),
                    (true, Size::B) if has_byte(s) => self.rr(&[0x0f, 0xbe], d, s),
                    (false, Size::B) => {
                        self.mov_rr(d, s);
                        self.alu_imm(Alu::And, d, 0xff);
                    }
                    (true, Size::B) => {
                        self.mov_rr(d, s);
                        self.rr(&[0xc1], Shift::Shl as u8, d);
                        self.b(24);
                        self.rr(&[0xc1], Shift::Sar as u8, d);
                        self.b(24);
                    }
                }
            }
            Inst::Cdq => self.b(0x99),
            Inst::Div { signed, src } => self.rr(&[0xf7], if *signed { 7 } else { 6 }, n(*src)),
            Inst::Load { s, dst, base, off } => {
                let op: &[u8] = match s {
                    Size::B => &[0x0f, 0xb6],
                    Size::W => &[0x0f, 0xb7],
                    Size::D => &[0x8b],
                };
                self.rm(op, n(*dst), n(*base), *off)
            }
            Inst::Store { s, src, base, off } => match s {
                Size::B => self.store_byte(n(*src), n(*base), *off),
                Size::W => {
                    self.b(0x66);
                    self.rm(&[0x89], n(*src), n(*base), *off)
                }
                Size::D => self.rm(&[0x89], n(*src), n(*base), *off),
            },
            Inst::LoadF { double, dst, base, off } => {
                self.sse_mem(Some(Asm::fp(*double)), 0x10, xmm(*dst), n(*base), *off)
            }
            Inst::StoreF { double, src, base, off } => {
                self.sse_mem(Some(Asm::fp(*double)), 0x11, xmm(*src), n(*base), *off)
            }
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it.
                let Place { round, bias, .. } = frame.slot_places[*i as usize];
                self.rm(&[0x8d], n(*dst), self.base, fr(FrameRef::Slot(*i)) + bias as i32);
                self.alu_imm(Alu::And, n(*dst), -(round as i32))
            }
            Inst::LeaFrame { dst, at } => {
                let (base, off) = self.place(frame, *at);
                self.rm(&[0x8d], n(*dst), base, off)
            }
            Inst::LoadFrame { kind, dst, at } => {
                let (base, off) = self.place(frame, *at);
                match kind {
                    Kind::Int => self.rm(&[0x8b], n(*dst), base, off),
                    Kind::F32 | Kind::F64 => self.movs_at(true, *kind == Kind::F64, xmm(*dst), base, off),
                }
            }
            Inst::StoreFrame { kind, src, at } => {
                let (base, off) = self.place(frame, *at);
                match kind {
                    Kind::Int => self.rm(&[0x89], n(*src), base, off),
                    Kind::F32 | Kind::F64 => self.movs_at(false, *kind == Kind::F64, xmm(*src), base, off),
                }
            }
            Inst::StoreArg { kind, src, off } => match kind {
                Kind::Int => self.rm(&[0x89], n(*src), ESP, *off as i32),
                Kind::F32 | Kind::F64 => {
                    let op = if *kind == Kind::F64 { 0xf2 } else { 0xf3 };
                    self.sse_mem(Some(op), 0x11, xmm(*src), ESP, *off as i32)
                }
            },
            Inst::StackAlloc { size, align, dst } => {
                // The size rounded to 16, with room to align above 16.
                let extra = (*align).max(16) as i32 - 16;
                self.alu_imm(Alu::Add, n(*size), 15 + extra);
                self.alu_imm(Alu::And, n(*size), -16);
                self.rr(&[0x29], n(*size), ESP); // sub esp, size
                self.rm(&[0x8d], n(*dst), ESP, frame.tmp as i32);
                if *align > 16 {
                    self.alu_imm(Alu::Add, n(*dst), *align as i32 - 1);
                    self.alu_imm(Alu::And, n(*dst), -(*align as i32));
                }
            }
            Inst::ReadSp { dst } => self.mov_rr(n(*dst), ESP),
            Inst::WriteSp { src } => self.mov_rr(ESP, n(*src)),
            Inst::LeaSym { dst, sym } if frame.pic => self.got_relative(0x8d, n(*dst), RelocKind::I386GotOff, sym),
            Inst::LeaSym { dst, sym } => {
                self.b(0xb8 + n(*dst));
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: RelocKind::Abs32,
                    symbol: sym.clone(),
                    addend: 0,
                });
                self.d(0);
            }
            Inst::LoadGot { dst, sym } => self.got_relative(0x8b, n(*dst), RelocKind::I386Got32X, sym),
            Inst::CallSym { sym, pop, x87, .. } => {
                let at = self.code.len() as u32;
                self.b(0xe8);
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: if frame.pic { RelocKind::I386Plt32 } else { RelocKind::Call32 },
                    symbol: sym.clone(),
                    addend: -4,
                });
                self.d(0);
                self.calls.push(CallSite { start: at, end: at + 5, pad: None });
                self.after_call(*pop, *x87, frame);
            }
            Inst::CallReg { target, pop, x87, .. } => {
                let at = self.code.len() as u32;
                self.rr(&[0xff], 2, n(*target));
                self.calls.push(CallSite { start: at, end: self.code.len() as u32, pad: None });
                self.after_call(*pop, *x87, frame);
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Int80 { clear_esi, .. } => {
                // esi is the base of the frame of a function that moves
                // esp with the stack realigned: kept on the stack meanwhile
                // (the frame address is found from ebp).
                let keep = *clear_esi && self.base == ESI;
                if keep {
                    self.b(0x50 + ESI);
                }
                if *clear_esi {
                    self.rr(&[0x31], ESI, ESI);
                }
                self.code.extend_from_slice(&[0xcd, 0x80]);
                if keep {
                    self.b(0x58 + ESI);
                }
                if frame.got {
                    // ebx gave the kernel an argument.
                    self.got_pointer(frame);
                }
            }
            Inst::Jmp { target } => {
                if next_block != Some(*target) {
                    self.jump_to(&[0xe9], *target)
                }
            }
            Inst::Jcc { cc, target } => self.jump_to(&[0x0f, 0x80 + *cc as u8], *target),
            Inst::Ret { x87, pop, .. } => {
                if let Some((src, double)) = x87 {
                    let at = fr(FrameRef::Tmp(0));
                    self.movs_frame(false, *double, xmm(*src), at);
                    self.x87_frame(true, *double, at);
                }
                // The rules follow esp down to the return address; the code
                // after `ret` has the rules of before.
                self.rule(Cfi::Remember);
                if frame.realign {
                    self.realigned_epilogue(frame);
                } else {
                    self.epilogue(frame);
                }
                if *pop > 0 {
                    self.b(0xc2);
                    self.code.extend_from_slice(&pop.to_le_bytes());
                } else {
                    self.b(0xc3);
                }
                self.rule(Cfi::Restore);
            }
            Inst::Ud2 => self.code.extend_from_slice(&[0x0f, 0x0b]),
            Inst::TrapIf { cc } => {
                let j = self.jcc_fwd(cc.invert());
                self.code.extend_from_slice(&[0x0f, 0x0b]);
                self.here(j);
            }
            Inst::MovF { dst, src } => {
                if dst != src {
                    self.sse(None, 0x28, xmm(*dst), xmm(*src));
                }
            }
            Inst::CmovF { cc, dst, src } => {
                let j = self.jcc_fwd(cc.invert());
                self.sse(None, 0x28, xmm(*dst), xmm(*src));
                self.here(j);
            }
            Inst::FAlu { op, double, dst, src } => self.sse(Some(Asm::fp(*double)), *op as u8, xmm(*dst), xmm(*src)),
            Inst::Ucomi { double, a, b } => self.sse(double.then_some(0x66), 0x2e, xmm(*a), xmm(*b)),
            Inst::FAluMem { op, double, dst, base, off } => {
                self.sse_mem(Some(Asm::fp(*double)), *op as u8, xmm(*dst), n(*base), *off)
            }
            Inst::UcomiMem { double, a, base, off } => {
                self.sse_mem(double.then_some(0x66), 0x2e, xmm(*a), n(*base), *off)
            }
            Inst::FMask { mask, dst } => {
                let d = xmm(*dst);
                // psrlq / psrld d, 1; psllq d, 63 / pslld d, 31.
                let shift = match *mask {
                    FMask::Zero => None,
                    FMask::Magnitude { double } => Some((if double { 0x73 } else { 0x72 }, 2, 1)),
                    FMask::Sign { double: true } => Some((0x73, 6, 63)),
                    FMask::Sign { double: false } => Some((0x72, 6, 31)),
                };
                match shift {
                    None => self.sse(None, 0x57, d, d), // xorps
                    Some((op, ext, bits)) => {
                        self.sse(Some(0x66), 0x76, d, d); // pcmpeqd
                        self.sse(Some(0x66), op, ext, d);
                        self.b(bits);
                    }
                }
            }
            Inst::FLogic { op, dst, src } => self.sse(None, *op as u8, xmm(*dst), xmm(*src)),
            Inst::FCmp { double, pred, dst, src } => {
                self.sse(Some(Asm::fp(*double)), 0xc2, xmm(*dst), xmm(*src));
                self.b(*pred);
            }
            Inst::ShiftUp32 { dst } => {
                self.sse(Some(0x66), 0x73, 6, xmm(*dst)); // psllq dst, 32
                self.b(32);
            }
            Inst::Round { double, mode, dst, src } => {
                self.b(0x66);
                self.rr(&[0x0f, 0x3a, if *double { 0x0b } else { 0x0a }], xmm(*dst), xmm(*src));
                self.b(*mode);
            }
            Inst::Fma { double, neg, sub, dst, a, b } => {
                // VEX of three bytes: R, X, B clear (inverted), the map
                // 0F 38; W for the double, vvvv the first factor
                // (inverted), 128 bits, the prefix 66.
                self.b(0xc4);
                self.b(0xe2);
                self.b(((*double as u8) << 7) | ((!xmm(*a) & 15) << 3) | 1);
                self.rr(&[0xb9 | (*neg as u8) << 2 | (*sub as u8) << 1], xmm(*dst), xmm(*b));
            }
            Inst::CvtIF { double, dst, src } => {
                self.sse(None, 0x57, xmm(*dst), xmm(*dst)); // xorps: no dependency
                self.sse(Some(Asm::fp(*double)), 0x2a, xmm(*dst), n(*src))
            }
            Inst::CvtFF { to_double, dst, src } => self.sse(Some(Asm::fp(!*to_double)), 0x5a, xmm(*dst), xmm(*src)),
            Inst::MovIF { dst, src } => self.sse(Some(0x66), 0x6e, xmm(*dst), n(*src)),
            Inst::MovFI { dst, src } => self.sse(Some(0x66), 0x7e, xmm(*src), n(*dst)),
            Inst::PackF64 { dst, lo, hi, tmp } => {
                self.sse(Some(0x66), 0x6e, xmm(*dst), n(*lo));
                self.sse(Some(0x66), 0x6e, xmm(*tmp), n(*hi));
                self.sse(Some(0x66), 0x62, xmm(*dst), xmm(*tmp)); // punpckldq
            }
            Inst::UnpackF64 { lo, hi, src, tmp } => {
                self.sse(Some(0x66), 0x7e, xmm(*src), n(*lo));
                self.sse(Some(0x66), 0x70, xmm(*tmp), xmm(*src)); // pshufd tmp, src, 1
                self.b(1);
                self.sse(Some(0x66), 0x7e, xmm(*tmp), n(*hi));
            }
            Inst::FromCall { double, dst } => self.movs_frame(true, *double, xmm(*dst), fr(FrameRef::Tmp(0))),
            Inst::I64ToF { double, unsigned, dst, lo, hi } => {
                let at = fr(FrameRef::Tmp(0));
                self.rm(&[0x89], n(*lo), self.base, at);
                self.rm(&[0x89], n(*hi), self.base, at + 4);
                self.rm(&[0xdf], 5, self.base, at); // fild qword
                if *unsigned {
                    self.rr(&[0x85], n(*hi), n(*hi));
                    let j = self.jcc_fwd(Cc::Ns);
                    self.store_imm(at + 8, 0x5f80_0000); // 2^64 as a float
                    self.rm(&[0xd8], 0, self.base, at + 8); // fadd dword
                    self.here(j);
                }
                self.x87_frame(false, *double, at);
                self.movs_frame(true, *double, xmm(*dst), at);
            }
            Inst::FToInt { double, signed, bits, lo, hi, src, tmp } => {
                self.f_to_int(*double, *signed, *bits, n(*lo), hi.map(n), xmm(*src), xmm(*tmp), frame)
            }
        }
    }

    /// The epilogue up to `ret`: the frame given back, the saved registers
    /// popped; the rules follow esp down to the return address.
    fn epilogue(&mut self, frame: &Frame) {
        let mut cfa = frame.cfa_offset();
        if frame.dynamic {
            // esp back to the end of the prologue.
            self.mov_rr(ESP, EBP);
            self.rule(Cfi::DefCfa(ESP, cfa));
        }
        if frame.size > 0 {
            self.alu_imm(Alu::Add, ESP, frame.size as i32);
            cfa -= frame.size;
            self.rule(Cfi::DefCfaOffset(cfa));
        }
        for &r in frame.saved.iter().rev() {
            self.b(0x58 + r); // pop
            cfa -= 4;
            self.rule(Cfi::DefCfaOffset(cfa));
            self.rule(Cfi::Restored(r));
        }
    }

    /// The epilogue of a function that realigned the stack, as clang
    /// writes it: esp back to the saved registers from ebp
    /// (`lea esp, [ebp - 4 * saved]`, `mov esp, ebp` when there are none),
    /// the pops, `pop ebp`; the frame address is ebp plus 8 until then, esp
    /// plus 4 after.
    fn realigned_epilogue(&mut self, frame: &Frame) {
        let saved = 4 * frame.saved.len() as i32;
        if saved == 0 {
            self.mov_rr(ESP, EBP);
        } else {
            self.rm(&[0x8d], ESP, EBP, -saved);
        }
        for &r in frame.saved.iter().rev() {
            self.b(0x58 + r); // pop
            self.rule(Cfi::Restored(r));
        }
        self.b(0x58 + EBP);
        self.rule(Cfi::DefCfa(ESP, 4));
        self.rule(Cfi::Restored(EBP));
    }

    /// After a call: the bytes the callee took off the stack are taken back,
    /// and its float result goes from st0 to the temporary area.
    fn after_call(&mut self, pop: u32, x87: Option<bool>, frame: &Frame) {
        if pop > 0 && !frame.cfa_from_esp() {
            // The frame address is found from ebp.
            self.alu_imm(Alu::Sub, ESP, pop as i32);
        } else if pop > 0 {
            // esp is `pop` bytes higher until it is taken back.
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset() - pop));
            self.alu_imm(Alu::Sub, ESP, pop as i32);
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset()));
        }
        if let Some(double) = x87 {
            self.x87_frame(false, double, frame.offset(FrameRef::Tmp(0)));
        }
    }

    /// `lo (hi) = src as iN/uN`, as Rust defines it.
    #[allow(clippy::too_many_arguments)]
    fn f_to_int(
        &mut self,
        double: bool,
        signed: bool,
        bits: u32,
        lo: u8,
        hi: Option<u8>,
        src: u8,
        tmp: u8,
        frame: &Frame,
    ) {
        let (min, max): (i64, u64) = if signed {
            (i64::MIN >> (64 - bits), (1u64 << (bits - 1)) - 1)
        } else {
            (0, if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 })
        };
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let min = min as u64 & mask;
        // Below `low` gives min, at or above `high` gives max.
        let low = if signed { -(2f64.powi(bits as i32 - 1)) } else { 0.0 };
        let high = 2f64.powi(bits as i32 - signed as i32);
        let at = frame.offset(FrameRef::Tmp(0));
        let konst = |asm: &mut Asm, x: f64| {
            if double {
                let b = x.to_bits();
                asm.store_imm(at + 8, b as u32);
                asm.store_imm(at + 12, (b >> 32) as u32);
            } else {
                asm.store_imm(at + 8, (x as f32).to_bits());
            }
        };
        let set = |asm: &mut Asm, x: u64| {
            asm.mov_imm(lo, x as u32);
            if let Some(hi) = hi {
                asm.mov_imm(hi, (x >> 32) as u32);
            }
        };
        let mut ends = vec![];
        // NaN: 0.
        set(self, 0);
        self.sse(double.then_some(0x66), 0x2e, src, src);
        ends.push(self.jcc_fwd(Cc::P));
        konst(self, low);
        set(self, min);
        self.ucomi_frame(double, src, at + 8);
        ends.push(self.jcc_fwd(Cc::B));
        konst(self, high);
        set(self, max);
        self.ucomi_frame(double, src, at + 8);
        ends.push(self.jcc_fwd(Cc::Ae));
        // In range. Unsigned of 32 or 64 bits: at or above the top bit, that
        // bit is taken away before the conversion and put back after.
        let mut big = None;
        if !signed && bits >= 32 {
            konst(self, 2f64.powi(bits as i32 - 1));
            self.ucomi_frame(double, src, at + 8);
            let small = self.jcc_fwd(Cc::B);
            self.sse(None, 0x28, tmp, src); // movaps
            self.sse_mem(Some(Asm::fp(double)), FOp::Sub as u8, tmp, self.base, at + 8);
            self.truncate(double, bits, lo, hi, tmp, at);
            self.alu_imm(Alu::Xor, hi.unwrap_or(lo), i32::MIN);
            big = Some(self.jmp_fwd());
            self.here(small);
        }
        self.truncate(double, bits, lo, hi, src, at);
        if signed && bits < 32 {
            self.alu_imm(Alu::And, lo, mask as i32);
        }
        if let Some(j) = big {
            self.here(j);
        }
        for e in ends {
            self.here(e);
        }
    }

    /// The conversion toward zero of a float known to be in range: `cvtt`
    /// for 32 bits, the x87 unit for 64 (`fistp` with the rounding toward
    /// zero set for the time of it).
    fn truncate(&mut self, double: bool, bits: u32, lo: u8, hi: Option<u8>, x: u8, at: i32) {
        let Some(hi) = hi else {
            self.sse(Some(Asm::fp(double)), 0x2c, lo, x);
            return;
        };
        debug_assert_eq!(bits, 64);
        self.movs_frame(false, double, x, at);
        self.x87_frame(true, double, at);
        self.rm(&[0xd9], 7, self.base, at + 8); // fnstcw [at + 8]
        self.rm(&[0x0f, 0xb7], lo, self.base, at + 8); // movzx lo, word
        self.alu_imm(Alu::Or, lo, 0x0c00);
        self.b(0x66);
        self.rm(&[0x89], lo, self.base, at + 10); // mov word [at + 10], lo
        self.rm(&[0xd9], 5, self.base, at + 10); // fldcw
        self.rm(&[0xdf], 7, self.base, at); // fistp qword
        self.rm(&[0xd9], 5, self.base, at + 8); // fldcw: back
        self.rm(&[0x8b], lo, self.base, at);
        self.rm(&[0x8b], hi, self.base, at + 4);
    }

    /// The prologue: the registers to keep pushed, then the frame taken.
    pub fn prologue(&mut self, frame: &Frame) {
        if frame.realign {
            return self.realigned_prologue(frame);
        }
        // The frame address is esp + 4 at the entry; each push moves esp.
        for (i, &r) in frame.saved.iter().enumerate() {
            self.b(0x50 + r);
            let cfa = 4 + 4 * (i as u32 + 1);
            self.rule(Cfi::DefCfaOffset(cfa));
            self.rule(Cfi::Saved(r, cfa));
        }
        if frame.size > 0 {
            self.alu_imm(Alu::Sub, ESP, frame.size as i32);
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset()));
        }
        if frame.dynamic {
            // ebp is esp from here, which may move: the frame address and
            // the frame are found from ebp.
            self.mov_rr(EBP, ESP);
            self.rule(Cfi::DefCfa(EBP, frame.cfa_offset()));
            self.base = EBP;
        }
        if frame.got {
            self.got_pointer(frame);
        }
    }

    /// The prologue of a function that realigns the stack, as clang writes
    /// it: `push ebp; mov ebp, esp` (the frame address is ebp + 8 from
    /// there), the registers to keep pushed, `and esp, -16`, `sub esp,
    /// size`; in a function that moves esp, `mov esi, esp`, the base of the
    /// frame.
    fn realigned_prologue(&mut self, frame: &Frame) {
        self.b(0x50 + EBP);
        self.rule(Cfi::DefCfaOffset(8));
        self.rule(Cfi::Saved(EBP, 8));
        self.mov_rr(EBP, ESP);
        self.rule(Cfi::DefCfaRegister(EBP));
        for (i, &r) in frame.saved.iter().enumerate() {
            self.b(0x50 + r);
            self.rule(Cfi::Saved(r, 8 + 4 * (i as u32 + 1)));
        }
        self.alu_imm(Alu::And, ESP, -16);
        if frame.size > 0 {
            self.alu_imm(Alu::Sub, ESP, frame.size as i32);
        }
        if frame.dynamic {
            self.mov_rr(ESI, ESP);
            self.base = ESI;
        }
        if frame.got {
            self.got_pointer(frame);
        }
    }

    /// ebx = the address of the global offset table, as clang computes it:
    /// `call` to the next instruction, `pop ebx` (the address of the
    /// `pop`), `add ebx, _GLOBAL_OFFSET_TABLE_ + 3` (`R_386_GOTPC`, whose
    /// field is 3 bytes after the `pop`).
    fn got_pointer(&mut self, frame: &Frame) {
        self.code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        if frame.cfa_from_esp() {
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset() + 4));
        }
        self.b(0x58 + EBX);
        if frame.cfa_from_esp() {
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset()));
        }
        self.rr(&[0x81], Alu::Add as u8, EBX);
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::I386GotPc, symbol: GOT_SYMBOL.into(), addend: 3 });
        self.d(0);
    }

    /// `op reg, [ebx + disp32]`, the displacement relative to the global
    /// offset table (`mov` of an entry, `lea` of an address).
    fn got_relative(&mut self, op: u8, reg: u8, kind: RelocKind, sym: &str) {
        self.b(op);
        self.b(0x80 | (reg << 3) | EBX);
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind, symbol: sym.into(), addend: 0 });
        self.d(0);
    }

    /// Patches the jumps once every block has its place.
    pub fn finish(&mut self) {
        for &(at, b) in &self.fixups {
            let rel = self.block_at[b] as i64 - (at as i64 + 4);
            self.code[at..at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
        }
    }
}

/// `esp`, for the code that names it.
pub const fn esp() -> Reg {
    ESP_REG
}
