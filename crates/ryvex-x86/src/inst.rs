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

use ryvex_codegen::flags::{Flagged, Flags};
use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, VBlock};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi};
use ryvex_codegen::{CodeReloc, RelocKind, cpu, speculation};
use ryvex_ir::ByteOrder;
use std::collections::BTreeMap;

pub const EAX: u8 = 0;
pub const ECX: u8 = 1;
pub const EDX: u8 = 2;
pub const EBX: u8 = 3;
pub const ESP: u8 = 4;
pub const EBP: u8 = 5;
pub const ESI: u8 = 6;
pub const EDI: u8 = 7;
pub const XMM0: u8 = 8;
/// Not a register: the base of the memory operand of an instruction in
/// [`Inst::At`], whose address is known without one.
pub const KNOWN: u8 = 64;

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

/// An address known without a register ([`Inst::At`]).
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    /// That of a symbol: `[sym + off]`, or `[ebx + sym@GOTOFF + off]` in
    /// position-independent code.
    Sym(String),
    /// A place of the frame, from the register the frame is addressed from:
    /// `[esp + place + off]`.
    Frame(FrameRef),
}

/// An immediate operand: a constant, or the address of a symbol, which code
/// of fixed address writes in the instruction (`R_386_32`), as clang does:
/// `mov dword [esp], offset str`.
#[derive(Clone, Debug, PartialEq)]
pub enum Imm {
    K(u32),
    Sym(String),
}

/// What [`Inst::Asm`] holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Inline {
    pub statement: ryvex_asm::statement::Statement,
    /// The numbers of the slots of the frame its text reaches.
    pub slots: Vec<(ryvex_ir::Value, u32)>,
    pub uses: Vec<Reg>,
    pub defs: Vec<Reg>,
    pub clobbers: u128,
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
    /// `test a, imm`: the flags of `a & imm` (`test al, imm8` when the
    /// immediate fits a byte and `a` has one). With `sign`, the sign is
    /// read too, which is bit 31: that of the byte form is bit 7.
    TestImm {
        a: Reg,
        imm: u32,
        sign: bool,
    },
    Imul {
        dst: Reg,
        src: Reg,
    },
    /// `imul dst, src, imm`: the product by a constant, without a copy
    /// first.
    ImulImm {
        dst: Reg,
        src: Reg,
        imm: i32,
    },
    /// [`Inst::AluImm`] whose immediate is the address of a symbol (code of
    /// fixed address): `cmp eax, offset end`, `add eax, offset table`.
    AluSym {
        op: Alu,
        dst: Reg,
        sym: String,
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
    /// `bsf` (`bsr` when `high`): the number of the lowest (highest) bit
    /// set of `src`; for 0, `dst` is unknown and the flag Z set.
    BitScan {
        high: bool,
        dst: Reg,
        src: Reg,
    },
    Bswap {
        dst: Reg,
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
    /// The address of a place of the frame (a slot aligned no more than
    /// the frame is: see [`Inst::LeaRounded`]).
    LeaFrame {
        dst: Reg,
        at: FrameRef,
    },
    /// The address of a slot aligned beyond the frame: `lea`, then `and`
    /// rounds it in what the frame keeps for it (which writes the flags).
    LeaRounded {
        dst: Reg,
        slot: u32,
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
    /// An outgoing argument known without a register: `mov dword [esp +
    /// off], imm`.
    StoreArgImm {
        imm: Imm,
        off: u32,
    },
    /// `mov [base + off], imm` of 1, 2 or 4 bytes (the address of a symbol:
    /// 4).
    StoreImm {
        s: Size,
        imm: Imm,
        base: Reg,
        off: i32,
    },
    /// `op dword [base + off], imm` of the group of `add`: a word of memory
    /// combined with a constant where it is (`cmp` compares it), as clang
    /// writes `add dword [counter], 1` and `cmp dword [esp + 8], 10`
    /// ([`crate::lower`], [`memory_immediates`]).
    AluMemImm {
        op: Alu,
        base: Reg,
        off: i32,
        imm: i32,
    },
    /// `lea dst, [base]`, in an [`Inst::At`] alone: the address of a
    /// symbol or of a place of the frame plus a register, `lea eax, [ecx +
    /// table]`, `lea eax, [esp + ecx + 16]`.
    Lea {
        dst: Reg,
        base: Reg,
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
    /// A load, a store or an operation that reads memory whose address is
    /// known without a register, that of a symbol or of a place of the
    /// frame, plus its offset and, for an element of an array, a register:
    /// its base is [`KNOWN`] or that register, and its memory operand
    /// `[sym + off]`, `[reg + sym + off]`, `[esp + reg + place + off]`, as
    /// clang reaches them, rather than the address first in a register (see
    /// [`known_operands`]).
    At {
        at: Known,
        inst: Box<Inst>,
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
    /// A statement of inline assembly: its operands are in the registers it
    /// names, and in the slots of the frame it reaches.
    Asm(Box<Inline>),
    /// `int 0x80`; esi is cleared first when `clear_esi`.
    Int80 {
        args: Vec<Reg>,
        clear_esi: bool,
    },
    Jmp {
        target: usize,
    },
    /// The address of the `pop` of this instruction (`call` to the next one,
    /// then `pop`: the flags are kept), from which the entries of the tables
    /// of jumps read with it are counted: the table `number`, or all those
    /// of the function ([`SHARED_BASE`]).
    TableBase {
        dst: Reg,
        number: usize,
    },
    /// `index` = the address of the block of `targets` of that number, read
    /// from the table of jumps `table` (see
    /// [`ryvex_codegen::switches::Tables`]), whose entries are the distances
    /// from `base`: that of an [`Inst::TableBase`]. The index is below the
    /// length of the table. The jump is another instruction: where the two
    /// registers are in memory and one of them is borrowed (see
    /// [`ryvex_codegen::regalloc`]), it is given back between the two, and
    /// nothing runs after the jump.
    TableEntry {
        index: Reg,
        base: Base,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// To the address in `to`, that of an [`Inst::TableEntry`].
    TableJump {
        to: Reg,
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
    /// After inline assembly that wrote ebx, once its outputs are read: ebx
    /// is the address of the global offset table again, in a function that
    /// reads it; no code in another.
    GotAgain,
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
    fn leaves(&self) -> bool {
        matches!(self, Inst::Jmp { .. } | Inst::Jcc { .. } | Inst::TableJump { .. } | Inst::Ret { .. } | Inst::Ud2)
    }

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
            | Inst::LeaRounded { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::LoadGot { dst, .. }
            | Inst::LoadFrame { dst, .. }
            | Inst::FMask { dst, .. }
            | Inst::FromCall { dst, .. } => f(dst, Def),
            Inst::At { inst, .. } => inst.regs(&mut |r, a| {
                if *r != Reg::phys(KNOWN) {
                    f(r, a)
                }
            }),
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } => f(src, Use),
            Inst::StoreArgImm { .. } => {}
            Inst::TestImm { a, .. } => f(a, Use),
            Inst::StoreImm { base, .. } | Inst::AluMemImm { base, .. } => f(base, Use),
            Inst::Lea { dst, base } | Inst::ImulImm { dst, src: base, .. } => {
                f(base, Use);
                f(dst, Def)
            }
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
            Inst::AluImm { op, dst, .. } | Inst::AluSym { op, dst, .. } => {
                f(dst, if *op == Alu::Cmp { Use } else { UseDef })
            }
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
            Inst::ShiftImm { dst, .. }
            | Inst::Neg { dst }
            | Inst::Not { dst }
            | Inst::Bswap { dst }
            | Inst::ShiftUp32 { dst } => f(dst, UseDef),
            Inst::BitScan { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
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
            Inst::Asm(a) => {
                a.uses.iter_mut().for_each(|r| f(r, Use));
                a.defs.iter_mut().for_each(|r| f(r, Def))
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
            Inst::TableBase { dst, .. } => f(dst, Def),
            Inst::TableEntry { index, base, .. } => {
                f(index, UseDef);
                if let Base::Reg(base, _) = base {
                    f(base, Use)
                }
            }
            Inst::TableJump { to } => f(to, Use),
            Inst::Jmp { .. }
            | Inst::Jcc { .. }
            | Inst::Ud2
            | Inst::GotAgain
            | Inst::TrapIf { .. }
            | Inst::UnwindTo { .. } => {}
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

    fn lands(&self) -> bool {
        matches!(self, Inst::Landing)
    }

    fn as_move(&self) -> Option<(Reg, Reg)> {
        match self {
            Inst::Mov { dst, src } | Inst::MovF { dst, src } => Some((*dst, *src)),
            _ => None,
        }
    }

    /// A constant, the address of a symbol or of a place of the frame:
    /// emitted again where it is read rather than kept in a register or
    /// spilled (`mov r32, imm32`, `lea`, the load of an entry of the global
    /// offset table, which does not change, and the masks of the XMM
    /// registers, which leave the flags), as clang computes them again.
    /// Not the address of a slot rounded by an `and`.
    fn remat(&self) -> Option<Inst> {
        matches!(
            self,
            Inst::MovImm { .. }
                | Inst::FMask { .. }
                | Inst::LeaSym { .. }
                | Inst::LoadGot { .. }
                | Inst::LeaFrame { .. }
        )
        .then(|| self.clone())
    }

    /// All of them but the masks that shift all ones (`pcmpeqd`, then
    /// `psrlq` or `psllq`).
    fn remat_single(&self) -> bool {
        !matches!(self, Inst::FMask { mask: FMask::Magnitude { .. } | FMask::Sign { .. }, .. })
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
            Inst::Asm(a) => a.clobbers,
            _ => 0,
        }
    }
}

impl Inst {
    /// Whether the instruction reads the flags an instruction before it
    /// wrote.
    fn reads_flags(&self) -> bool {
        matches!(
            self,
            Inst::Alu { op: Alu::Adc | Alu::Sbb, .. }
                | Inst::AluImm { op: Alu::Adc | Alu::Sbb, .. }
                | Inst::Setcc { .. }
                | Inst::Cmov { .. }
                | Inst::CmovF { .. }
                | Inst::Jcc { .. }
                | Inst::TrapIf { .. }
        )
    }

    /// The base of the memory operand of a load, a store or an operation
    /// that reads memory.
    fn base(&mut self) -> Option<&mut Reg> {
        match self {
            Inst::Load { base, .. }
            | Inst::Store { base, .. }
            | Inst::StoreImm { base, .. }
            | Inst::AluMemImm { base, .. }
            | Inst::Lea { base, .. }
            | Inst::LoadF { base, .. }
            | Inst::StoreF { base, .. }
            | Inst::FAluMem { base, .. }
            | Inst::UcomiMem { base, .. } => Some(base),
            _ => None,
        }
    }
}

/// Before allocation: the loads, stores and operations on memory whose base
/// is the address of a symbol or of a place of the frame, which an
/// instruction alone wrote (`mov r, imm32`, `lea r, [ebx + sym@GOTOFF]`,
/// `lea r, [esp + place]`), reach it without a register ([`Inst::At`]), as
/// clang does: `mov eax, [counter]`, `addsd xmm0, [ebx + x@GOTOFF + 8]`,
/// `movsd xmm0, [esp + 24]`. Such an address is computed again where a
/// register is still wanted for it and none is free (see
/// [`MachInst::remat`]): it is never spilled, and none of the five
/// registers of integers the allocator has needs to hold it. The address
/// of a symbol read from the global offset table ([`Inst::LoadGot`]) and
/// that of a slot rounded when the program runs ([`Inst::LeaRounded`])
/// stay in registers.
///
/// Such an address plus a register (`mov d, a; add d, x`), read by memory
/// operands alone, is that register in them, the addition gone, as clang
/// reaches an element of a global array: `movsd xmm0, [eax + bodies + 48]`,
/// `[ebx + eax + a@GOTOFF]`, `[esp + eax + 16]`. The register must hold
/// the same value wherever the sum is read: written once, or only before
/// the sum in its block. A sum read otherwise (stored, passed, compared) is
/// one `lea` of the two, as clang computes it: `lea eax, [ecx + bodies]`,
/// `lea eax, [ebx + ecx + a@GOTOFF]`, `lea eax, [esp + ecx + 16]`.
pub fn known_operands(blocks: &mut [VBlock<Inst>]) {
    use std::collections::{HashMap, HashSet};
    // Where each register is written, and how many times it is read, as the
    // base of a memory operand and otherwise.
    let mut writes: HashMap<Reg, Vec<(usize, usize)>> = HashMap::new();
    let mut reads: HashMap<Reg, (u32, u32)> = HashMap::new();
    let mut known: HashMap<Reg, Known> = HashMap::new();
    for (bi, b) in blocks.iter_mut().enumerate() {
        for (i, inst) in b.insts.iter_mut().enumerate() {
            match inst {
                Inst::LeaSym { dst, sym } if dst.is_virt() => {
                    known.insert(*dst, Known::Sym(sym.clone()));
                }
                Inst::LeaFrame { dst, at } if dst.is_virt() => {
                    known.insert(*dst, Known::Frame(*at));
                }
                _ => {}
            }
            if let Some(base) = inst.base() {
                reads.entry(*base).or_default().0 += 1;
            }
            inst.regs(&mut |r, a| {
                if !r.is_virt() {
                    return;
                }
                if a != Access::Use {
                    writes.entry(*r).or_default().push((bi, i));
                }
                if a != Access::Def {
                    reads.entry(*r).or_default().1 += 1;
                }
            });
        }
    }
    let written_once = |r: &Reg| writes.get(r).is_some_and(|w| w.len() == 1);
    known.retain(|r, _| written_once(r));
    if known.is_empty() {
        return;
    }
    // And their copies, each written once.
    loop {
        let before = known.len();
        for inst in blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Mov { dst, src } = inst
                && dst.is_virt()
                && written_once(dst)
                && !known.contains_key(dst)
                && let Some(at) = known.get(src)
            {
                known.insert(*dst, at.clone());
            }
        }
        if known.len() == before {
            break;
        }
    }
    // The sums of such an address and a register, read by memory operands
    // alone: the register of each, and the copy and the addition that go.
    // The others are computed by a `lea` of the two, in place of the copy
    // and the addition (whose flags nothing reads).
    let mut sums: HashMap<Reg, (Known, Reg)> = HashMap::new();
    let mut gone: HashSet<(usize, usize)> = HashSet::new();
    let mut leas: HashMap<(usize, usize), Inst> = HashMap::new();
    for (bi, b) in blocks.iter().enumerate() {
        for i in 1..b.insts.len() {
            let Inst::Mov { dst: d, src: a } = b.insts[i - 1] else { continue };
            let Inst::Alu { op: Alu::Add, dst, src: c } = b.insts[i] else { continue };
            let (at, x) = match (known.get(&a), known.get(&c)) {
                (Some(at), None) => (at, c),
                (None, Some(at)) => (at, a),
                _ => continue,
            };
            if dst != d || !d.is_virt() || !x.is_virt() || x == d {
                continue;
            }
            // Written by these two, read by the addition and as a base.
            let only_based = reads.get(&d).is_some_and(|&(based, all)| all == based + 1);
            let steady =
                writes.get(&x).is_some_and(|w| w.len() == 1 || w.iter().all(|&(wb, wi)| wb == bi && wi + 1 < i));
            if writes.get(&d).map(Vec::len) == Some(2) && only_based && steady {
                sums.insert(d, (at.clone(), x));
                gone.insert((bi, i - 1));
                gone.insert((bi, i));
            } else if !b.insts.get(i + 1).is_some_and(Inst::reads_flags) {
                leas.insert((bi, i), Inst::At { at: at.clone(), inst: Box::new(Inst::Lea { dst: d, base: x }) });
                gone.insert((bi, i - 1));
            }
        }
    }
    // The memory operands.
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        let Some(base) = inst.base() else { continue };
        let (at, reg) = match (sums.get(base), known.get(base)) {
            (Some((at, x)), _) => (at.clone(), *x),
            (None, Some(at)) => (at.clone(), Reg::phys(KNOWN)),
            (None, None) => continue,
        };
        *base = reg;
        let inner = std::mem::replace(inst, Inst::Ud2);
        *inst = Inst::At { at, inst: Box::new(inner) };
    }
    for ((bi, i), lea) in leas {
        blocks[bi].insts[i] = lea;
    }
    for (bi, b) in blocks.iter_mut().enumerate() {
        remove(b, |i, _| gone.contains(&(bi, i)));
    }
    // The copies that nothing reads any more, and those that only such
    // copies read; the allocator takes out the `lea`s nobody reads.
    let copy = |i: &Inst| match i {
        Inst::Mov { dst, .. } if known.contains_key(dst) => Some(*dst),
        _ => None,
    };
    let mut unread: HashSet<Reg> = HashSet::new();
    loop {
        let mut reads: HashSet<Reg> = HashSet::new();
        for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
            if copy(inst).is_some_and(|d| unread.contains(&d)) {
                continue;
            }
            inst.regs(&mut |r, a| {
                if a != Access::Def && known.contains_key(r) {
                    reads.insert(*r);
                }
            });
        }
        let before = unread.len();
        unread.extend(known.keys().filter(|r| !reads.contains(r)));
        if unread.len() == before {
            break;
        }
    }
    for b in blocks {
        remove(b, |_, i| copy(i).is_some_and(|d| unread.contains(&d)));
    }
}

impl Flagged for Inst {
    fn flags(&self) -> Flags {
        match self {
            Inst::At { inst, .. } => match inst.flags() {
                // The memory may be another.
                Flags::Compared => Flags::Lost,
                does => does,
            },
            Inst::Alu { op: Alu::Cmp, .. }
            | Inst::AluImm { op: Alu::Cmp, .. }
            | Inst::Test { .. }
            | Inst::TestImm { .. }
            | Inst::Ucomi { .. } => Flags::Compared,
            Inst::Jcc { .. }
            | Inst::Jmp { .. }
            | Inst::Setcc { .. }
            | Inst::Cmov { .. }
            | Inst::CmovF { .. }
            | Inst::Mov { .. }
            | Inst::MovImm { .. }
            | Inst::Load { .. }
            | Inst::Store { .. }
            | Inst::StoreImm { .. }
            | Inst::LoadF { .. }
            | Inst::StoreF { .. }
            | Inst::LeaFrame { .. }
            | Inst::LoadFrame { .. }
            | Inst::StoreFrame { .. }
            | Inst::StoreArg { .. }
            | Inst::StoreArgImm { .. }
            | Inst::Lea { .. }
            | Inst::LeaSym { .. }
            | Inst::MovF { .. } => Flags::Kept,
            _ => Flags::Lost,
        }
    }

    fn goes_to(&self) -> Option<usize> {
        match *self {
            Inst::Jcc { target, .. } | Inst::Jmp { target } => Some(target),
            _ => None,
        }
    }

    fn nothing() -> Inst {
        Inst::Mov { dst: Reg::phys(EAX), src: Reg::phys(EAX) }
    }
}

/// After allocation: `mov r, 0` is `xor r, r` where the flags are read by
/// nothing after it: the next instruction that touches them, in its block
/// or in those that follow, writes them, or the function returns (2 bytes
/// instead of 5, as clang writes it). The zeros the allocator computes
/// where they are read, or writes in place of a copy
/// ([`MachInst::remat`]), are such instructions too.
pub fn zeros_by_xor(blocks: &mut [VBlock<Inst>]) {
    let mut zeros = vec![];
    for (bi, b) in blocks.iter().enumerate() {
        for (i, inst) in b.insts.iter().enumerate() {
            if matches!(inst, Inst::MovImm { imm: 0, .. }) && flags_dead(blocks, bi, i + 1, 2) {
                zeros.push((bi, i));
            }
        }
    }
    for (bi, i) in zeros {
        if let Inst::MovImm { dst, imm: 0 } = blocks[bi].insts[i] {
            blocks[bi].insts[i] = Inst::Alu { op: Alu::Xor, dst, src: dst };
        }
    }
}

/// After allocation: a value in a spill slot read into a register the
/// allocator keeps for values in memory (`scratch`: esi, edi), combined
/// with a constant there and written back (`mov esi, [esp + 16]; add esi,
/// 1; mov [esp + 16], esi`), or read only to be compared with one, is
/// combined or compared where it is: `add dword [esp + 16], 1`, `cmp dword
/// [esp + 16], 10`, which leave the flags the operation on the register
/// leaves. Nothing reads the register after: the next instruction of the
/// block that names it writes it, or none does (the allocator keeps
/// nothing in those registers from one block to another). The load and
/// the store become copies of the register to itself, which make no code:
/// the instructions keep their places, where the allocation says the
/// values are.
pub fn memory_immediates(blocks: &mut [VBlock<Inst>], scratch: &[u8]) {
    for b in blocks.iter_mut() {
        for i in 0..b.insts.len() {
            let Inst::LoadFrame { kind: Kind::Int, dst, at: at @ FrameRef::Spill(_) } = b.insts[i] else { continue };
            if !scratch.contains(&dst.num()) {
                continue;
            }
            let (op, imm, end) = match (b.insts.get(i + 1), b.insts.get(i + 2)) {
                (Some(&Inst::AluImm { op: Alu::Cmp, dst: d, imm }), _) if d == dst => (Alu::Cmp, imm, i + 2),
                (
                    Some(&Inst::AluImm { op: op @ (Alu::Add | Alu::Sub | Alu::And | Alu::Or | Alu::Xor), dst: d, imm }),
                    Some(&Inst::StoreFrame { kind: Kind::Int, src, at: back }),
                ) if d == dst && src == dst && back == at => (op, imm, i + 3),
                _ => continue,
            };
            if !unread(&b.insts[end..], dst) {
                continue;
            }
            let inst = Box::new(Inst::AluMemImm { op, base: Reg::phys(KNOWN), off: 0, imm });
            b.insts[i + 1] = Inst::At { at: Known::Frame(at), inst };
            b.insts[i] = Inst::Mov { dst, src: dst };
            if end == i + 3 {
                b.insts[i + 2] = Inst::Mov { dst, src: dst };
            }
        }
    }
}

/// Whether the instructions read the physical register `r` before they
/// write it, if they do.
fn unread(insts: &[Inst], r: Reg) -> bool {
    for inst in insts {
        let (mut read, mut written) = (false, inst.clobbers() & (1u128 << r.num()) != 0);
        inst.clone().regs(&mut |x, a| {
            if *x == r {
                read |= a != Access::Def;
                written |= a != Access::Use;
            }
        });
        if read || written {
            return !read;
        }
    }
    true
}

/// Whether the flags are dead before instruction `from` of block `b`: the
/// first instruction after it that touches them writes them without
/// reading them, or the function returns, through the blocks that follow
/// (`depth` of them at most). Those known not to read them are passed
/// over, whether they write them or not (a shift by `cl`, an extension of
/// a register without a byte by `and`); any other may read them.
fn flags_dead(blocks: &[VBlock<Inst>], b: usize, from: usize, depth: u32) -> bool {
    for inst in &blocks[b].insts[from.min(blocks[b].insts.len())..] {
        let inst = match inst {
            Inst::At { inst, .. } => &**inst,
            inst => inst,
        };
        match inst {
            Inst::Alu { op: Alu::Adc | Alu::Sbb, .. }
            | Inst::AluImm { op: Alu::Adc | Alu::Sbb, .. }
            | Inst::AluSym { op: Alu::Adc | Alu::Sbb, .. } => return false,
            Inst::Alu { .. }
            | Inst::AluImm { .. }
            | Inst::AluSym { .. }
            | Inst::AluMemImm { .. }
            | Inst::Test { .. }
            | Inst::TestImm { .. }
            | Inst::Imul { .. }
            | Inst::ImulImm { .. }
            | Inst::BitScan { .. }
            | Inst::Neg { .. }
            | Inst::Mul { .. }
            | Inst::Div { .. }
            | Inst::ShiftImm { imm: 1.., .. }
            | Inst::Ucomi { .. }
            | Inst::UcomiMem { .. }
            | Inst::CallSym { .. }
            | Inst::CallReg { .. }
            | Inst::Asm(_)
            | Inst::GotAgain
            | Inst::Ret { .. } => return true,
            Inst::Jmp { .. } => break,
            Inst::Mov { .. }
            | Inst::MovImm { .. }
            | Inst::Load { .. }
            | Inst::Store { .. }
            | Inst::StoreImm { .. }
            | Inst::LoadF { .. }
            | Inst::StoreF { .. }
            | Inst::LeaFrame { .. }
            | Inst::LoadFrame { .. }
            | Inst::StoreFrame { .. }
            | Inst::StoreArg { .. }
            | Inst::StoreArgImm { .. }
            | Inst::Lea { .. }
            | Inst::LeaSym { .. }
            | Inst::LoadGot { .. }
            | Inst::MovF { .. }
            | Inst::MovIF { .. }
            | Inst::MovFI { .. }
            | Inst::FAlu { .. }
            | Inst::FAluMem { .. }
            | Inst::FMask { .. }
            | Inst::FLogic { .. }
            | Inst::FCmp { .. }
            | Inst::Fma { .. }
            | Inst::CvtIF { .. }
            | Inst::CvtFF { .. }
            | Inst::Ext { .. }
            | Inst::Shift { .. }
            | Inst::ShiftImm { .. }
            | Inst::ShldImm { .. }
            | Inst::Bswap { .. }
            | Inst::Not { .. } => {}
            _ => return false,
        }
    }
    let succs = &blocks[b].succs;
    depth > 0 && !succs.is_empty() && succs.iter().all(|&s| flags_dead(blocks, s, 0, depth - 1))
}

/// What a register written once by an instruction alone holds.
#[derive(Clone)]
enum Held {
    K(u32),
    Sym(String),
    Frame(FrameRef),
}

/// Before allocation, after [`known_operands`]: the constants, and in code
/// of fixed address the addresses of symbols, that an instruction alone
/// wrote (`mov r, imm32`), are the immediates of the instructions that read
/// them, as clang writes them: `mov dword [esp + 4], offset str`, `mov byte
/// [x], 45`, `cmp eax, offset end`, `imul eax, ecx, 56`. A copy of such a
/// value, or of the address of a place of the frame, to a register the
/// convention names is written as the value itself (`mov ebx, 1` for
/// `int 0x80`, not `mov eax, 1; mov ebx, eax`), and an extension of a
/// constant is the constant extended. Position-independent code computes
/// the address of a symbol from ebx where it is read (`lea r, [ebx +
/// sym@GOTOFF]`), as clang does.
pub fn immediates(blocks: &mut [VBlock<Inst>], pic: bool) {
    use std::collections::HashMap;
    let mut writes: HashMap<Reg, u32> = HashMap::new();
    let mut held: HashMap<Reg, Held> = HashMap::new();
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        match inst {
            Inst::MovImm { dst, imm } => {
                held.insert(*dst, Held::K(*imm));
            }
            Inst::LeaSym { dst, sym } => {
                held.insert(*dst, Held::Sym(sym.clone()));
            }
            Inst::LeaFrame { dst, at } => {
                held.insert(*dst, Held::Frame(*at));
            }
            _ => {}
        }
        inst.regs(&mut |r, a| {
            if a != Access::Use {
                *writes.entry(*r).or_default() += 1;
            }
        });
    }
    let once = |r: &Reg| r.is_virt() && writes.get(r) == Some(&1);
    held.retain(|r, _| once(r));
    if held.is_empty() {
        return;
    }
    // And their copies, each written once.
    loop {
        let before = held.len();
        for inst in blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Mov { dst, src } = inst
                && once(dst)
                && !held.contains_key(dst)
                && let Some(h) = held.get(src)
            {
                held.insert(*dst, h.clone());
            }
        }
        if held.len() == before {
            break;
        }
    }
    let imm = |r: &Reg| match held.get(r) {
        Some(Held::K(k)) => Some(Imm::K(*k)),
        Some(Held::Sym(sym)) if !pic => Some(Imm::Sym(sym.clone())),
        _ => None,
    };
    for b in blocks.iter_mut() {
        // The copies before a product, which reads their source instead.
        let mut copies = vec![];
        for i in 0..b.insts.len() {
            let inst = match &b.insts[i] {
                Inst::At { inst, .. } => &**inst,
                inst => inst,
            };
            let new = match inst {
                // A copy to a register of the convention (an argument of
                // `int 0x80`, a result, the count of a shift): the value
                // itself. Those to virtual registers stay copies, which the
                // allocator joins.
                Inst::Mov { dst, src } if !dst.is_virt() => match held.get(src) {
                    Some(Held::K(k)) => Inst::MovImm { dst: *dst, imm: *k },
                    Some(Held::Sym(sym)) if !pic => Inst::LeaSym { dst: *dst, sym: sym.clone() },
                    Some(Held::Frame(at)) => Inst::LeaFrame { dst: *dst, at: *at },
                    _ => continue,
                },
                Inst::StoreArg { kind: Kind::Int, src, off } => match imm(src) {
                    Some(imm) => Inst::StoreArgImm { imm, off: *off },
                    None => continue,
                },
                Inst::Store { s, src, base, off } => match imm(src) {
                    Some(Imm::Sym(_)) if *s != Size::D => continue,
                    Some(imm) => Inst::StoreImm { s: *s, imm, base: *base, off: *off },
                    None => continue,
                },
                Inst::Alu { op, dst, src } => match imm(src) {
                    Some(Imm::K(k)) => Inst::AluImm { op: *op, dst: *dst, imm: k as i32 },
                    Some(Imm::Sym(sym)) => Inst::AluSym { op: *op, dst: *dst, sym },
                    None => continue,
                },
                Inst::Imul { dst, src } => match held.get(src) {
                    Some(Held::K(k)) => {
                        let from = match i.checked_sub(1).map(|p| &b.insts[p]) {
                            Some(Inst::Mov { dst: d, src: a }) if d == dst && a != dst => {
                                copies.push(i - 1);
                                *a
                            }
                            _ => *dst,
                        };
                        Inst::ImulImm { dst: *dst, src: from, imm: *k as i32 }
                    }
                    _ => continue,
                },
                Inst::Ext { signed, from, dst, src } => match held.get(src) {
                    Some(Held::K(k)) => {
                        let k = match (signed, from) {
                            (_, Size::D) => *k,
                            (false, Size::W) => *k & 0xffff,
                            (false, Size::B) => *k & 0xff,
                            (true, Size::W) => *k as u16 as i16 as u32,
                            (true, Size::B) => *k as u8 as i8 as u32,
                        };
                        Inst::MovImm { dst: *dst, imm: k }
                    }
                    _ => continue,
                },
                _ => continue,
            };
            let slot = match &mut b.insts[i] {
                Inst::At { inst, .. } => &mut **inst,
                inst => inst,
            };
            *slot = new;
        }
        remove(b, |i, _| copies.contains(&i));
    }
}

/// Takes out of a block the instructions `dead(index, inst)` says, the
/// marks of the instructions of the IR following theirs.
fn remove(b: &mut VBlock<Inst>, dead: impl Fn(usize, &Inst) -> bool) {
    if !b.insts.iter().enumerate().any(|(i, inst)| dead(i, inst)) {
        return;
    }
    let mut kept = Vec::with_capacity(b.insts.len());
    let mut place = vec![0u32; b.insts.len() + 1];
    for (k, inst) in std::mem::take(&mut b.insts).into_iter().enumerate() {
        place[k] = kept.len() as u32;
        if !dead(k, &inst) {
            kept.push(inst);
        }
    }
    let end = place.len() - 1;
    place[end] = kept.len() as u32;
    for (at, _) in &mut b.marks {
        *at = place[*at as usize];
    }
    b.insts = kept;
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
    /// The temporary area; the outgoing arguments end there. Its 16 bytes
    /// are the first of the others where no instruction needs it
    /// ([`Inst::needs_temporary`]).
    pub tmp: u32,
    pub spill_base: u32,
    /// Those of a spill slot: 8, or 4 in code that has integers alone.
    pub spill_bytes: u32,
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

impl Inst {
    /// Whether the instruction passes a value by the temporary area.
    pub fn needs_temporary(&self) -> bool {
        match self {
            Inst::Ret { x87, .. } => x87.is_some(),
            Inst::CallSym { x87, .. } | Inst::CallReg { x87, .. } => x87.is_some(),
            Inst::FromCall { .. } | Inst::I64ToF { .. } | Inst::FToInt { .. } => true,
            Inst::At { at, inst } => matches!(at, Known::Frame(FrameRef::Tmp(_))) || inst.needs_temporary(),
            _ => false,
        }
    }

    /// Whether the instruction calls, or may.
    pub fn needs_aligned_stack(&self) -> bool {
        matches!(self, Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Asm(_) | Inst::UnwindTo { .. })
    }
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
            FrameRef::Spill(i) if i >= OF_CALLER => return self.offset(FrameRef::InArg(i - OF_CALLER)),
            FrameRef::Spill(i) => self.spill_base + self.spill_bytes * i,
            FrameRef::Tmp(k) => self.tmp + k,
            FrameRef::InArg(k) if self.realign => 8 + k,
            FrameRef::InArg(k) => self.size + 4 * self.saved.len() as u32 + 4 + k,
        }) as i32
    }
}

/// The number, among the spill slots, of the first byte of the arguments
/// the caller gave on the stack: one of them that nothing writes stays
/// there ([`ryvex_codegen::regalloc::RegInfo::own_slot`]).
pub const OF_CALLER: u32 = 1 << 30;

/// What the entries of a table of jumps are counted from.
#[derive(Clone, Debug, PartialEq)]
pub enum Base {
    /// The start of the function, whose symbol is this one: in code of
    /// fixed address, where the instructions hold it (`R_386_32`).
    Start(String),
    /// The address of the [`Inst::TableBase`] of this number, in this
    /// register.
    Reg(Reg, usize),
}

/// The number of the [`Inst::TableBase`] at the start of a function.
pub const SHARED_BASE: usize = usize::MAX;

/// Writes the heads of loops that end in a table of jumps again at the end
/// of the blocks that jump to them ([`ryvex_codegen::switches`]). Gives the
/// blocks nothing reaches any more, which write no code.
pub fn repeat_heads(blocks: &mut [VBlock<Inst>]) -> Vec<bool> {
    ryvex_codegen::switches::repeat_heads(
        blocks,
        |i| match i {
            Inst::TableJump { .. } => End::Table,
            Inst::Jmp { target } => End::Jump(*target),
            _ => End::Other,
        },
        |i| {
            matches!(
                i,
                Inst::CallSym { .. }
                    | Inst::CallReg { .. }
                    | Inst::Int80 { .. }
                    | Inst::Asm(_)
                    | Inst::UnwindTo { .. }
                    | Inst::TableBase { .. }
            )
        },
        |i, b| matches!(i, Inst::Jcc { target, .. } | Inst::Jmp { target } if *target == b),
    )
}

/// Machine code being written, with the jumps to fix once blocks are placed.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    /// The jumps to blocks, to patch once the blocks are placed.
    pub fixups: Vec<Fixup>,
    /// The jumps to blocks that need a distance of 4 bytes, by their number
    /// in the order of the code; the others have one of 1 byte. The
    /// function is written with short ones everywhere, then again, until
    /// each reaches ([`Asm::finish`]).
    pub long: Vec<bool>,
    /// How many jumps to blocks are written.
    jumps: usize,
    /// The tables of jumps, written after the code; and where each of their
    /// jumps has the place of its table (disp32), the number of the table,
    /// and the relocation there if any.
    tables: Tables,
    table_fixups: Vec<(usize, usize, Option<usize>)>,
    /// The offset in the code each [`Inst::TableBase`] is the address of.
    bases: BTreeMap<usize, usize>,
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
    /// The memory operand of the instruction being written, in an
    /// [`Inst::At`], less the offset of the instruction: [`Asm::rm`] writes
    /// it in place of `[base + off]`.
    at: Option<Mem>,
    /// The jumps by a register are checked
    /// ([`ryvex_codegen::branch_protection::Protection::branch`]).
    branches: bool,
    /// The code is for the mode of 16 bits ([`Asm::halve`]).
    half: bool,
}

/// A jump to a block: where its distance is written, on 1 byte or on 4
/// (`long`), and its number in the order of the code.
pub struct Fixup {
    pub at: usize,
    pub block: usize,
    pub long: bool,
    pub jump: usize,
}

/// A memory operand: `[base + index + disp]`, the displacement an offset,
/// or the address of a symbol plus the offset (`reloc`).
#[derive(Clone)]
struct Mem {
    base: Option<u8>,
    index: Option<u8>,
    off: i32,
    reloc: Option<(RelocKind, String)>,
}

impl Mem {
    fn at(base: u8, off: i32) -> Mem {
        Mem { base: Some(base), index: None, off, reloc: None }
    }

    /// Whether the address is read from the register `r`.
    fn reads(&self, r: u8) -> bool {
        self.base == Some(r) || self.index == Some(r)
    }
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
            long: vec![],
            jumps: 0,
            tables: Tables::default(),
            table_fixups: vec![],
            bases: BTreeMap::new(),
            cfi: vec![],
            calls: vec![],
            base: ESP,
            at: None,
            branches: ryvex_codegen::branch_protection::current().branch,
            half: cpu::current().has(cpu::Features::HALF),
        }
    }

    /// Instructions of [`speculation`].
    fn with_relocs(&mut self, (code, relocs): speculation::Code) {
        let at = self.code.len() as u32;
        self.code.extend(code);
        self.relocs.extend(relocs.into_iter().map(|r| CodeReloc { offset: at + r.offset, ..r }));
    }

    /// `endbr32`, where a jump or a call by a register may come, when the
    /// processor is to check them ([`ryvex_codegen::branch_protection`]).
    fn landing(&mut self) {
        if self.branches {
            self.code.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfb]);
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
            FrameRef::Spill(i) if frame.realign && i >= OF_CALLER => (EBP, frame.offset(at)),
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

    /// The memory operand `[base + off]`; in an [`Inst::At`], its own plus
    /// `off`.
    fn mem(&mut self, base: u8, off: i32) -> Mem {
        match self.at.take() {
            None => Mem::at(base, off),
            Some(m) => Mem { off: m.off.wrapping_add(off), ..m },
        }
    }

    /// Opcode bytes, then the ModRM of `[base + off]` (see [`Asm::mem`]).
    fn rm(&mut self, op: &[u8], reg: u8, base: u8, off: i32) {
        let m = self.mem(base, off);
        self.code.extend_from_slice(op);
        self.modrm_mem(reg, m)
    }

    /// The ModRM of a memory operand, its SIB and its displacement.
    fn modrm_mem(&mut self, reg: u8, m: Mem) {
        let reg = (reg & 7) << 3;
        let Some(base) = m.base.map(|b| b & 7) else {
            // [disp32]
            debug_assert!(m.index.is_none() && m.reloc.is_some(), "an address without a register");
            self.b(reg | 5);
            return self.disp32(m);
        };
        let md = if m.reloc.is_some() || !(-128..128).contains(&m.off) {
            0x80
        } else if m.off == 0 && base != EBP {
            0x00
        } else {
            0x40
        };
        match m.index {
            None if base == ESP => {
                self.b(md | reg | 4);
                self.b(0x24); // SIB: base only
            }
            None => self.b(md | reg | base),
            Some(x) => {
                debug_assert_ne!(x, ESP, "esp is never an index");
                self.b(md | reg | 4);
                self.b(((x & 7) << 3) | base); // SIB: base + index * 1
            }
        }
        match md {
            0x40 => self.b(m.off as i8 as u8),
            0x80 => self.disp32(m),
            _ => {}
        }
    }

    /// The displacement of 4 bytes of a memory operand: its offset, or the
    /// address of its symbol plus it.
    fn disp32(&mut self, m: Mem) {
        if let Some((kind, symbol)) = m.reloc {
            let offset = self.code.len() as u32;
            self.relocs.push(CodeReloc { offset, kind, symbol, addend: m.off as i64 });
            return self.d(0);
        }
        self.d(m.off as u32)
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

    /// The immediate of 4 bytes of an instruction: a constant, or the
    /// address of a symbol.
    fn imm32(&mut self, imm: &Imm) {
        match imm {
            Imm::K(k) => self.d(*k),
            Imm::Sym(symbol) => {
                let offset = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset, kind: RelocKind::Abs32, symbol: symbol.clone(), addend: 0 });
                self.d(0)
            }
        }
    }

    /// The address of this function, `name`, to reach its table of jumps.
    fn own_address_imm(&mut self, name: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::I386Own32, symbol: name.into(), addend: 0 });
        self.d(0)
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

    /// A jump to block `target`, `op` its opcode of a distance of 4 bytes:
    /// written with one of 1 byte unless [`Asm::long`] says that it does
    /// not reach.
    fn jump_to(&mut self, op: &[u8], target: usize) {
        let (jump, long) = (self.jumps, self.long.get(self.jumps).copied().unwrap_or(false));
        self.jumps += 1;
        if long {
            self.code.extend_from_slice(op);
        } else {
            self.b(if let [0x0f, cc] = op { cc - 0x10 } else { 0xeb });
        }
        self.fixups.push(Fixup { at: self.code.len(), block: target, long, jump });
        if long { self.d(0) } else { self.b(0) }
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
        let mut m = self.mem(base, off);
        if has_byte(src) {
            self.b(0x88);
            return self.modrm_mem(src, m);
        }
        let t = (0..4).find(|&r| !m.reads(r)).expect("a byte register");
        self.rr(&[0x87], src, t); // xchg t, src
        for r in [&mut m.base, &mut m.index].into_iter().flatten() {
            if *r == src {
                *r = t;
            }
        }
        self.b(0x88);
        self.modrm_mem(t, m);
        self.rr(&[0x87], src, t);
    }

    /// Makes the code from the offset `start` that of the mode of 16 bits
    /// ([`ryvex_asm::half`]), if the function is for it, and moves what was
    /// noted of it.
    fn halve(&mut self, start: usize) {
        if !self.half {
            return;
        }
        let (code, moves) = ryvex_asm::half(&self.code[start..]).expect("instructions of the backend");
        let end = self.code.len();
        // Where something after the start of an instruction is, or its start.
        let place = |at: usize| {
            if at < start || at == end {
                return if at < start { at } else { start + code.len() };
            }
            let m = moves[moves.partition_point(|m| m.from <= at - start) - 1];
            let inside = at - start - m.from;
            start + m.to + if inside == 0 { 0 } else { inside.wrapping_add_signed(m.by) }
        };
        for r in self.relocs.iter_mut().rev().take_while(|r| r.offset as usize >= start) {
            r.offset = place(r.offset as usize) as u32;
        }
        for f in self.fixups.iter_mut().rev().take_while(|f| f.at >= start) {
            f.at = place(f.at);
        }
        for r in self.cfi.iter_mut().rev().take_while(|r| r.0 as usize >= start) {
            r.0 = place(r.0 as usize) as u32;
        }
        for c in self.calls.iter_mut().rev().take_while(|c| c.end as usize > start) {
            (c.start, c.end) = (place(c.start as usize) as u32, place(c.end as usize) as u32);
        }
        self.code.splice(start.., code);
    }

    /// The code of an instruction.
    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let start = self.code.len();
        self.emit_whole(inst, frame, next_block);
        // Inline assembly is written for that mode.
        if !matches!(inst, Inst::Asm(_)) {
            self.halve(start);
        }
    }

    fn emit_whole(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        if let Inst::At { at, inst } = inst {
            // The register added to the address, if any.
            let index = inst.clone().base().map(|r| r.num()).filter(|&r| r != KNOWN);
            self.at = Some(match at {
                Known::Sym(sym) if frame.pic => {
                    Mem { base: Some(EBX), index, off: 0, reloc: Some((RelocKind::I386GotOff, sym.clone())) }
                }
                Known::Sym(sym) => {
                    Mem { base: index, index: None, off: 0, reloc: Some((RelocKind::Abs32, sym.clone())) }
                }
                Known::Frame(at) => {
                    let (base, off) = self.place(frame, *at);
                    Mem { base: Some(base), index, off, reloc: None }
                }
            });
            self.emit_whole(inst, frame, next_block);
            debug_assert!(self.at.is_none(), "{inst:?} has no memory operand of one register");
            return;
        }
        let fr = |at| frame.offset(at);
        match inst {
            Inst::Mov { dst, src } => self.mov_rr(n(*dst), n(*src)),
            Inst::MovImm { dst, imm } => self.mov_imm(n(*dst), *imm),
            Inst::Alu { op, dst, src } => self.rr(&[(*op as u8) * 8 + 1], n(*src), n(*dst)),
            Inst::AluImm { op, dst, imm } => self.alu_imm(*op, n(*dst), *imm),
            Inst::Test { a, b } => self.rr(&[0x85], n(*b), n(*a)),
            Inst::TestImm { a, imm, sign } => {
                if *imm <= if *sign { 0x7f } else { 0xff } && has_byte(n(*a)) {
                    self.rr(&[0xf6], 0, n(*a));
                    self.b(*imm as u8)
                } else {
                    self.rr(&[0xf7], 0, n(*a));
                    self.d(*imm)
                }
            }
            Inst::Imul { dst, src } => self.rr(&[0x0f, 0xaf], n(*dst), n(*src)),
            Inst::ImulImm { dst, src, imm } => {
                if (-128..128).contains(imm) {
                    self.rr(&[0x6b], n(*dst), n(*src));
                    self.b(*imm as i8 as u8);
                } else {
                    self.rr(&[0x69], n(*dst), n(*src));
                    self.d(*imm as u32);
                }
            }
            Inst::AluSym { op, dst, sym } => {
                self.rr(&[0x81], *op as u8, n(*dst));
                self.imm32(&Imm::Sym(sym.clone()))
            }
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
            Inst::BitScan { high, dst, src } => self.rr(&[0x0f, 0xbc + *high as u8], n(*dst), n(*src)),
            Inst::Bswap { dst } => {
                self.b(0x0f);
                self.b(0xc8 + n(*dst))
            }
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
            Inst::LeaRounded { dst, slot } => {
                // Rounded in what the frame keeps for it.
                let Place { round, bias, .. } = frame.slot_places[*slot as usize];
                self.rm(&[0x8d], n(*dst), self.base, fr(FrameRef::Slot(*slot)) + bias as i32);
                self.alu_imm(Alu::And, n(*dst), -(round as i32))
            }
            Inst::LeaFrame { dst, at } => {
                debug_assert!(
                    !matches!(at, FrameRef::Slot(i) if frame.slot_places[*i as usize].round != 0),
                    "a slot to round"
                );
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
            Inst::StoreArgImm { imm, off } => {
                self.rm(&[0xc7], 0, ESP, *off as i32);
                self.imm32(imm)
            }
            Inst::StoreImm { s, imm, base, off } => match (s, imm) {
                (Size::D, _) => {
                    self.rm(&[0xc7], 0, n(*base), *off);
                    self.imm32(imm)
                }
                (Size::W, Imm::K(k)) => {
                    self.b(0x66);
                    self.rm(&[0xc7], 0, n(*base), *off);
                    self.code.extend_from_slice(&(*k as u16).to_le_bytes())
                }
                (Size::B, Imm::K(k)) => {
                    self.rm(&[0xc6], 0, n(*base), *off);
                    self.b(*k as u8)
                }
                (_, Imm::Sym(_)) => unreachable!("an address of 4 bytes"),
            },
            Inst::Lea { dst, base } => self.rm(&[0x8d], n(*dst), n(*base), 0),
            Inst::AluMemImm { op, base, off, imm } => {
                if (-128..128).contains(imm) {
                    self.rm(&[0x83], *op as u8, n(*base), *off);
                    self.b(*imm as i8 as u8);
                } else {
                    self.rm(&[0x81], *op as u8, n(*base), *off);
                    self.d(*imm as u32);
                }
            }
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
            Inst::At { .. } => unreachable!("written by its own"),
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
                if ryvex_ir::RETURNS_TWICE.contains(&sym.as_str()) {
                    self.landing();
                }
                self.after_call(*pop, *x87, frame);
            }
            Inst::CallReg { target, pop, x87, .. } => {
                let at = self.code.len() as u32;
                match speculation::by_register(n(*target), true, false) {
                    Some(code) => self.with_relocs(code),
                    None => self.rr(&[0xff], 2, n(*target)),
                }
                self.calls.push(CallSite { start: at, end: self.code.len() as u32, pad: None });
                self.after_call(*pop, *x87, frame);
            }
            Inst::GotAgain if frame.got => self.got_pointer(frame),
            Inst::Landing => self.landing(),
            Inst::GotAgain => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Asm(a) => {
                let start = self.code.len() as u32;
                let slot = |v| {
                    let k = a.slots.iter().find(|s| s.0 == v).expect("a slot of the statement").1;
                    (self.base, i64::from(frame.offset(FrameRef::Slot(k))))
                };
                // Encoded once already, before the frame was known.
                let code = a.statement.encode(start, &slot).expect("a statement that was checked");
                self.code.extend_from_slice(&code.bytes);
                self.relocs.extend(code.relocs.into_iter().map(|r| CodeReloc { offset: start + r.offset, ..r }));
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
            Inst::TableBase { dst, number } => {
                self.own_address(frame, n(*dst));
                // Of the `pop`, the last byte.
                self.bases.insert(*number, self.code.len() - 1);
            }
            // mov index, [base + index * 4 + table]; add index, base.
            Inst::TableEntry { index, base, table, targets } => {
                let index = n(*index);
                let from = if let Base::Reg(_, number) = base { self.bases[number] } else { 0 };
                self.tables.jump(*table, targets, Some(from));
                match base {
                    Base::Start(name) => {
                        self.code.extend_from_slice(&[0x8b, 0x04 | (index << 3), 0x85 | (index << 3)]);
                        self.table_fixups.push((self.code.len(), *table, Some(self.relocs.len())));
                        self.own_address_imm(name);
                        self.rr(&[0x81], Alu::Add as u8, index);
                        self.own_address_imm(name);
                    }
                    Base::Reg(base, _) => {
                        let base = n(*base);
                        self.code.extend_from_slice(&[0x8b, 0x84 | (index << 3), 0x80 | (index << 3) | base]);
                        self.table_fixups.push((self.code.len(), *table, None));
                        self.d(0);
                        self.rr(&[0x01], base, index);
                    }
                }
            }
            Inst::TableJump { to } => {
                // `notrack`: the blocks of a table start with no `endbr32`.
                if self.branches {
                    self.b(0x3e);
                }
                self.rr(&[0xff], 4, n(*to));
                self.code.extend(speculation::after_jump());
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
                self.with_relocs(speculation::ret(*pop, false));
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
        let start = self.code.len();
        self.prologue_whole(frame);
        self.halve(start);
    }

    fn prologue_whole(&mut self, frame: &Frame) {
        self.landing();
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

    /// `reg` = the address of the `pop` this ends with: `call` to the next
    /// instruction, `pop reg`.
    fn own_address(&mut self, frame: &Frame, reg: u8) {
        self.code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        if frame.cfa_from_esp() {
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset() + 4));
        }
        self.b(0x58 + reg);
        if frame.cfa_from_esp() {
            self.rule(Cfi::DefCfaOffset(frame.cfa_offset()));
        }
    }

    /// ebx = the address of the global offset table, as clang computes it:
    /// `call` to the next instruction, `pop ebx` (the address of the
    /// `pop`), `add ebx, _GLOBAL_OFFSET_TABLE_ + 3` (`R_386_GOTPC`, whose
    /// field is 3 bytes after the `pop`).
    fn got_pointer(&mut self, frame: &Frame) {
        self.own_address(frame, EBX);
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

    /// Patches the jumps once every block has its place, and writes the
    /// tables; if a short jump does not reach, gives [`Asm::long`] for the
    /// function to be written again, with that jump long.
    pub fn finish(&mut self) -> Result<(), Vec<bool>> {
        let rel = |f: &Fixup| self.block_at[f.block] as i64 - (f.at as i64 + if f.long { 4 } else { 1 });
        let far = self.fixups.iter().filter(|f| !f.long && i8::try_from(rel(f)).is_err());
        let far: Vec<usize> = far.map(|f| f.jump).collect();
        if !far.is_empty() {
            let mut long = std::mem::take(&mut self.long);
            long.resize(self.jumps.max(long.len()), false);
            far.into_iter().for_each(|j| long[j] = true);
            return Err(long);
        }
        for f in &self.fixups {
            let (rel, bytes) = (rel(f), if f.long { 4 } else { 1 });
            self.code[f.at..f.at + bytes].copy_from_slice(&rel.to_le_bytes()[..bytes]);
        }
        let places = self.tables.places(self.code.len());
        for &(at, table, reloc) in &self.table_fixups {
            let off = places[&table] - self.tables.from(table);
            match reloc {
                Some(k) => self.relocs[k].addend = off as i64,
                None => self.code[at..at + 4].copy_from_slice(&(off as u32).to_le_bytes()),
            }
        }
        self.tables.write(&mut self.code, &self.block_at, ByteOrder::Little);
        Ok(())
    }
}

/// `esp`, for the code that names it.
pub const fn esp() -> Reg {
    ESP_REG
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of one instruction, in a frame whose temporary area is at
    /// `esp + 16`, with its relocations (offset, symbol, addend).
    fn one(inst: Inst) -> (Vec<u8>, Vec<(u32, String, i64)>) {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            tmp: 16,
            spill_base: 32,
            spill_bytes: 8,
            size: 32,
            saved: vec![],
            dynamic: false,
            realign: false,
            pic: false,
            got: false,
        };
        let mut asm = Asm::new(1);
        asm.emit(&inst, &frame, None);
        assert!(asm.relocs.iter().all(|r| r.kind == RelocKind::Abs32));
        (asm.code, asm.relocs.into_iter().map(|r| (r.offset, r.symbol, r.addend)).collect())
    }

    fn r(n: u8) -> Reg {
        Reg::phys(n)
    }

    /// The immediates, as llvm-mc encodes them (`--triple=i686`): `imul`
    /// of three operands, `test`, the stores of a constant or of the address of a
    /// symbol, `cmp` with the address of a symbol, and the `lea` of a known
    /// address plus a register.
    #[test]
    fn encodings_of_the_immediates() {
        let bytes = |inst| one(inst).0;
        // imul eax, ecx, 7 / imul esi, edi, -1000
        assert_eq!(bytes(Inst::ImulImm { dst: r(EAX), src: r(ECX), imm: 7 }), [0x6b, 0xc1, 0x07]);
        assert_eq!(bytes(Inst::ImulImm { dst: r(ESI), src: r(EDI), imm: -1000 }), [0x69, 0xf7, 0x18, 0xfc, 0xff, 0xff]);
        // test cl, 1 / test esi, 1 / test edx, 0x1000
        assert_eq!(bytes(Inst::TestImm { a: r(ECX), imm: 1, sign: false }), [0xf6, 0xc1, 0x01]);
        assert_eq!(bytes(Inst::TestImm { a: r(ESI), imm: 1, sign: false }), [0xf7, 0xc6, 0x01, 0, 0, 0]);
        assert_eq!(bytes(Inst::TestImm { a: r(EDX), imm: 0x1000, sign: false }), [0xf7, 0xc2, 0, 0x10, 0, 0]);
        // mov dword [esp + 8], 5
        let arg = Inst::StoreArgImm { imm: Imm::K(5), off: 8 };
        assert_eq!(bytes(arg), [0xc7, 0x44, 0x24, 0x08, 0x05, 0, 0, 0]);
        // mov byte [eax + 3], 45 / mov word [ecx - 2], 0x1234 / mov dword [ebx], 7
        let store = |s, imm, base, off| Inst::StoreImm { s, imm: Imm::K(imm), base: r(base), off };
        assert_eq!(bytes(store(Size::B, 45, EAX, 3)), [0xc6, 0x40, 0x03, 0x2d]);
        assert_eq!(bytes(store(Size::W, 0x1234, ECX, -2)), [0x66, 0xc7, 0x41, 0xfe, 0x34, 0x12]);
        assert_eq!(bytes(store(Size::D, 7, EBX, 0)), [0xc7, 0x03, 0x07, 0, 0, 0]);
        // cmp eax, offset end
        let (code, relocs) = one(Inst::AluSym { op: Alu::Cmp, dst: r(EAX), sym: "end".into() });
        assert_eq!((code, relocs), (vec![0x81, 0xf8, 0, 0, 0, 0], vec![(2, "end".into(), 0)]));
        // mov dword [x + 4], offset y
        let inst = Inst::StoreImm { s: Size::D, imm: Imm::Sym("y".into()), base: r(KNOWN), off: 4 };
        let (code, relocs) = one(Inst::At { at: Known::Sym("x".into()), inst: Box::new(inst) });
        assert_eq!(code, [0xc7, 0x05, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(relocs, [(2, "x".into(), 4), (6, "y".into(), 0)]);
        // add dword [eax], 5 / sub dword [ecx + 4], 1000 / add dword [counter + 8], 1
        let mem = |op, base, off, imm| Inst::AluMemImm { op, base: r(base), off, imm };
        assert_eq!(bytes(mem(Alu::Add, EAX, 0, 5)), [0x83, 0x00, 0x05]);
        assert_eq!(bytes(mem(Alu::Sub, ECX, 4, 1000)), [0x81, 0x69, 0x04, 0xe8, 0x03, 0, 0]);
        let (code, relocs) =
            one(Inst::At { at: Known::Sym("counter".into()), inst: Box::new(mem(Alu::Add, KNOWN, 8, 1)) });
        assert_eq!((code, relocs), (vec![0x83, 0x05, 0, 0, 0, 0, 0x01], vec![(2, "counter".into(), 8)]));
        // lea eax, [ecx + table] / lea edx, [esp + ecx + 16]
        let lea = |dst, base| Box::new(Inst::Lea { dst: r(dst), base: r(base) });
        let (code, relocs) = one(Inst::At { at: Known::Sym("table".into()), inst: lea(EAX, ECX) });
        assert_eq!((code, relocs), (vec![0x8d, 0x81, 0, 0, 0, 0], vec![(2, "table".into(), 0)]));
        assert_eq!(
            bytes(Inst::At { at: Known::Frame(FrameRef::Tmp(0)), inst: lea(EDX, ECX) }),
            [0x8d, 0x54, 0x0c, 0x10]
        );
    }
}
