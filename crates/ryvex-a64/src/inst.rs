//! AArch64 machine instructions, and their encoding: one little-endian 32-bit
//! word each, a few pseudo-instructions expanding to several.

use ryvex_codegen::flags::{Flagged, Flags};
use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, Sibling};
use ryvex_codegen::unwind::{CallSite, Cfi, Unwind};
use ryvex_codegen::{CodeReloc, Error, RelocKind};
use std::collections::BTreeMap;

// General registers x0 to x30 as 0 to 30; 31 is the stack pointer or the zero
// register, as the instruction reads it. SIMD and float registers v0 to v31
// are 32 to 63.
pub const X0: u8 = 0;
pub const X1: u8 = 1;
pub const X2: u8 = 2;
pub const X8: u8 = 8;
/// The assembler's own temporary: large offsets and immediates inside one
/// instruction. Never allocated, never a scratch register of the allocator.
pub const AT: u8 = 15;
pub const IP0: u8 = 16;
pub const IP1: u8 = 17;
pub const FP: u8 = 29;
pub const LR: u8 = 30;
pub const SP: u8 = 31;
/// The zero register, in the instructions that read 31 as it.
pub const ZR: u8 = 31;
pub const V0: u8 = 32;

pub const INT_ARGS: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

/// x19 to x28, and d8 to d15 (only their low 64 bits are kept across calls,
/// which is all a float of the IR uses).
pub const CALLEE_SAVED: [u8; 18] = [19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 40, 41, 42, 43, 44, 45, 46, 47];

/// Registers a call may overwrite: x0 to x18, the link register, v0 to v7
/// and v16 to v31.
pub const CALLER_SAVED: u128 = 0x7_ffff | (1 << LR) | (0xff << V0) | (0xffff << (V0 + 16));

/// Condition codes, numbered as in the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    /// Unsigned higher or same (carry set).
    Hs = 2,
    /// Unsigned lower (carry clear).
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
}

impl Cond {
    pub fn invert(self) -> Cond {
        use Cond::*;
        [Ne, Eq, Lo, Hs, Pl, Mi, Vc, Vs, Ls, Hi, Lt, Ge, Le, Gt][self as usize]
    }
}

/// What a conditional selection makes of its second operand when the
/// condition does not hold (see [`Inst::Csx`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Csx {
    /// `csinc`: plus one.
    Inc,
    /// `csinv`: its bits inverted.
    Inv,
    /// `csneg`: negated.
    Neg,
}

/// The flags `nzcv` (N in bit 3, Z, C, V in bit 0) for which `cond` holds
/// if `holds`, or fails: what `ccmp` sets when its own condition fails.
pub fn nzcv(cond: Cond, holds: bool) -> u8 {
    let test = |f: u8| {
        let (n, z, c, v) = (f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0);
        match cond {
            Cond::Eq => z,
            Cond::Ne => !z,
            Cond::Hs => c,
            Cond::Lo => !c,
            Cond::Mi => n,
            Cond::Pl => !n,
            Cond::Vs => v,
            Cond::Vc => !v,
            Cond::Hi => c && !z,
            Cond::Ls => !(c && !z),
            Cond::Ge => n == v,
            Cond::Lt => n != v,
            Cond::Gt => !z && n == v,
            Cond::Le => !(!z && n == v),
        }
    };
    (0..16).find(|&f| test(f) == holds).expect("every condition holds and fails on some flags")
}

/// Operations on two registers, giving a third.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    /// `add` and `sub` that set the flags.
    Adds,
    Subs,
    And,
    Orr,
    Eor,
    /// `and`, `orr` and `eor` of the bits of the second operand inverted.
    Bic,
    Orn,
    Eon,
    Mul,
    UDiv,
    SDiv,
    /// Shifts by a register, modulo the width of the operation.
    Lsl,
    Lsr,
    Asr,
    /// A rotation to the right by a register.
    Ror,
    /// The high 64 bits of the product of two 64-bit registers, unsigned or
    /// signed (64 bits whatever `wide` says).
    UMulH,
    SMulH,
    /// The 64-bit product of two 32-bit registers, unsigned or signed
    /// (`umull`, `smull`; 64 bits whatever `wide` says).
    UMull,
    SMull,
}

impl AluOp {
    /// The 32-bit form; bit 31 makes it 64-bit.
    fn base(self) -> u32 {
        match self {
            AluOp::Add => 0x0b00_0000,
            AluOp::Sub => 0x4b00_0000,
            AluOp::Adds => 0x2b00_0000,
            AluOp::Subs => 0x6b00_0000,
            AluOp::And => 0x0a00_0000,
            AluOp::Orr => 0x2a00_0000,
            AluOp::Eor => 0x4a00_0000,
            AluOp::Bic => 0x0a20_0000,
            AluOp::Orn => 0x2a20_0000,
            AluOp::Eon => 0x4a20_0000,
            // madd rd, rn, rm, zr
            AluOp::Mul => 0x1b00_7c00,
            AluOp::UDiv => 0x1ac0_0800,
            AluOp::SDiv => 0x1ac0_0c00,
            AluOp::Lsl => 0x1ac0_2000,
            AluOp::Lsr => 0x1ac0_2400,
            AluOp::Asr => 0x1ac0_2800,
            AluOp::Ror => 0x1ac0_2c00,
            AluOp::UMulH => 0x9bc0_7c00,
            AluOp::SMulH => 0x9b40_7c00,
            // umaddl / smaddl xd, wn, wm, xzr
            AluOp::UMull => 0x9ba0_7c00,
            AluOp::SMull => 0x9b20_7c00,
        }
    }
}

/// The shift of the second operand of [`Inst::AluShift`], numbered as in
/// the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Lsl = 0,
    Lsr = 1,
    Asr = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// What a load or a store moves: integers of 1, 2, 4, 8 bytes (zero-extended
/// when loaded), a float of 4 or 8 bytes, or a vector of 16 (`q`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mem {
    B,
    H,
    W,
    X,
    S,
    D,
    Q,
}

impl Mem {
    /// log2 of the size in bytes.
    pub fn scale(self) -> u32 {
        match self {
            Mem::B => 0,
            Mem::H => 1,
            Mem::W | Mem::S => 2,
            Mem::X | Mem::D => 3,
            Mem::Q => 4,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, Mem::S | Mem::D | Mem::Q)
    }

    /// `ldr` with an unsigned scaled offset; `str` is the same without bit 22.
    fn load_op(self) -> u32 {
        match self {
            Mem::B => 0x3940_0000,
            Mem::H => 0x7940_0000,
            Mem::W => 0xb940_0000,
            Mem::X => 0xf940_0000,
            Mem::S => 0xbd40_0000,
            Mem::D => 0xfd40_0000,
            Mem::Q => 0x3dc0_0000,
        }
    }
}

/// The index of a memory operand: a register scaled by 1 or by the size
/// of the access (`lsl`), or its low 32 bits sign-extended first (`sxtw`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Index {
    pub reg: Reg,
    pub scale: u8,
    pub sxtw: bool,
}

/// Where a value of the frame is: a slot of the IR, or a spill slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    Slot(u32),
    Spill(u32),
}

/// What [`Inst::Asm`] holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Inline {
    /// None: an empty one, which only keeps the order of the loads and the
    /// stores around it.
    pub statement: Option<ryvex_asm::statement::Statement>,
    pub uses: Vec<Reg>,
    pub defs: Vec<Reg>,
    /// The operands of a statement whose registers the allocator chooses
    /// (see [`ryvex_asm::statement::is_free`]), by their numbers; `uses` and
    /// `defs` are empty then.
    pub free: Vec<(usize, Reg, Access)>,
    /// It needs no frame ([`ryvex_asm::statement::keeps_leaf`]).
    pub calm: bool,
    /// It gives a value from its operands and nothing else
    /// ([`ryvex_ir::Asm::is_computation`]).
    pub computation: bool,
    pub clobbers: u128,
    /// The blocks its labels are, when it may leave its own
    /// ([`ryvex_asm::gotos`]).
    pub labels: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    /// `mov`: 64 bits, or 32 clearing the upper half.
    Mov {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    /// `movz` / `movn` then `movk`, or `orr` of a bitmask immediate.
    MovImm {
        dst: Reg,
        imm: u64,
    },
    Alu {
        op: AluOp,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `add`, `sub`, `and`, `orr` or `eor` of a register shifted by a
    /// constant: `dst = a op (b << shift)`, or `>>`.
    AluShift {
        op: AluOp,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        kind: Shift,
        shift: u8,
    },
    /// `add` / `sub` of the low `from` bits of a register (8, 16 or 32),
    /// extended with zeros or with their sign, then shifted left by 0 to 4:
    /// `add x0, x1, w2, sxtw #3`.
    AluExt {
        sub: bool,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        signed: bool,
        from: u8,
        shift: u8,
    },
    /// `add` / `sub` of a 12-bit immediate, shifted left by 12 or not
    /// (`imm` a multiple of 4096 below 2^24).
    AddImm {
        sub: bool,
        wide: bool,
        dst: Reg,
        a: Reg,
        imm: u32,
    },
    /// The same, `adds` or `subs`: with the flags.
    AddsImm {
        sub: bool,
        wide: bool,
        dst: Reg,
        a: Reg,
        imm: u32,
    },
    /// `ubfm` / `sbfm`: extensions, shifts by a constant, bit fields.
    Bfm {
        signed: bool,
        wide: bool,
        dst: Reg,
        src: Reg,
        immr: u8,
        imms: u8,
    },
    Neg {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    /// `clz`, `rbit` or `rev`: the word of the instruction on x0 and x0
    /// ([`CLZ`], [`RBIT`], [`rev`]).
    Bits {
        word: u32,
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    /// `ror` by a constant.
    Ror {
        wide: bool,
        dst: Reg,
        src: Reg,
        imm: u8,
    },
    /// `mvn`.
    Not {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    Cmp {
        wide: bool,
        a: Reg,
        b: Reg,
    },
    /// `cmp wa, wb, sxtb` (or `sxth`): `b` sign-extended from `from` bits.
    CmpSext {
        from: u32,
        a: Reg,
        b: Reg,
    },
    CmpImm {
        wide: bool,
        a: Reg,
        imm: u32,
    },
    /// `cmp a, #0`, of the result of an addition or a subtraction that does
    /// not overflow, as numbers with a sign ([`crate::results`]).
    CmpZero {
        wide: bool,
        a: Reg,
    },
    /// `cmn a, #imm` (`adds zr, a, #imm`): the flags of a comparison with
    /// `-imm`.
    CmnImm {
        wide: bool,
        a: Reg,
        imm: u32,
    },
    /// `tst a, #imm` (`ands zr, a, #imm`) of a bitmask immediate (see
    /// [`bitmask`]): Z set when no bit of `imm` is set in `a`.
    TstImm {
        wide: bool,
        a: Reg,
        imm: u64,
    },
    /// `tst a, b` (`ands zr, a, b`): the flags of `a & b`.
    Tst {
        wide: bool,
        a: Reg,
        b: Reg,
        /// Of the bits of `b` inverted: `bics` without a result.
        not: bool,
    },
    /// `ccmp a, b, #nzcv, cond`: the flags of `cmp a, b` when `cond` holds
    /// on the flags before, else `nzcv`.
    Ccmp {
        cond: Cond,
        wide: bool,
        a: Reg,
        b: Reg,
        nzcv: u8,
    },
    /// `ccmp a, #imm, #nzcv, cond`, or `ccmn` (`neg`) for `-imm`: an
    /// immediate of 5 bits.
    CcmpImm {
        cond: Cond,
        wide: bool,
        neg: bool,
        a: Reg,
        imm: u8,
        nzcv: u8,
    },
    /// `fccmp a, b, #nzcv, cond`.
    FCcmp {
        cond: Cond,
        double: bool,
        a: Reg,
        b: Reg,
        nzcv: u8,
    },
    /// 1 if the condition holds, else 0.
    Cset {
        cond: Cond,
        dst: Reg,
    },
    /// `dst = cond ? a : b`.
    Csel {
        cond: Cond,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `dst = cond ? a : b + 1` (`csinc`), `~b` (`csinv`) or `-b`
    /// (`csneg`).
    Csx {
        op: Csx,
        cond: Cond,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `and`, `orr` or `eor` of a bitmask immediate (see [`bitmask`]).
    LogicImm {
        op: AluOp,
        wide: bool,
        dst: Reg,
        a: Reg,
        imm: u64,
    },
    /// `madd` (`dst = c + a * b`) or `msub` (`c - a * b`).
    MAdd {
        sub: bool,
        wide: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
    },
    /// `cbnz` over a `brk`: stops the program when `src` is 0.
    TrapIfZero {
        wide: bool,
        src: Reg,
    },
    /// The memory operands of loads and stores are `[base + off]`, or
    /// `[base + index]` (`off` 0) with an index.
    Load {
        m: Mem,
        dst: Reg,
        base: Reg,
        index: Option<Index>,
        off: i32,
    },
    Store {
        m: Mem,
        src: Reg,
        base: Reg,
        index: Option<Index>,
        off: i32,
    },
    /// An access of a volatile object, at `[base]`: one that is not paired
    /// with another, and that nothing which touches memory goes past
    /// ([`crate::pairs`]).
    Volatile {
        store: bool,
        m: Mem,
        reg: Reg,
        base: Reg,
    },
    /// `ldp`: `a` from `[base + off]`, `b` from the bytes after, once
    /// registers are allocated (see [`crate::pairs`]).
    LoadPair {
        m: Mem,
        a: Reg,
        b: Reg,
        base: Reg,
        off: i32,
    },
    /// `stp`, as [`Inst::LoadPair`].
    StorePair {
        m: Mem,
        a: Reg,
        b: Reg,
        base: Reg,
        off: i32,
    },
    /// A load or a store that adds `off` to its base, once registers are
    /// allocated: before the access (`[base, #off]!`, `pre`) or after it
    /// (`[base], #off`).
    LoadWb {
        m: Mem,
        dst: Reg,
        base: Reg,
        off: i32,
        pre: bool,
    },
    StoreWb {
        m: Mem,
        src: Reg,
        base: Reg,
        off: i32,
        pre: bool,
    },
    /// An instruction that another one took in (the second of a pair, the
    /// addition of a base that a load or a store writes back): no code.
    Merged,
    /// An address in the frame.
    AddrFrame {
        dst: Reg,
        at: FrameRef,
    },
    /// The address of the arguments passed on the stack to this function.
    AddrArgs {
        dst: Reg,
    },
    /// A value in the frame: spills, reloads, parameters on the stack.
    LoadFrame {
        float: bool,
        dst: Reg,
        at: FrameRef,
    },
    StoreFrame {
        float: bool,
        src: Reg,
        at: FrameRef,
    },
    /// An argument passed on the stack to this function, `off` bytes above
    /// the saved x29 and x30.
    LoadArg {
        m: Mem,
        dst: Reg,
        off: u32,
    },
    /// An outgoing argument, at `sp + off`.
    StoreArg {
        m: Mem,
        src: Reg,
        off: u32,
    },
    /// `adrp` + `add`.
    AddrSym {
        dst: Reg,
        sym: String,
    },
    /// `adrp` + `ldr`: the address of a symbol of another image, read from
    /// the entry of the global offset table the linker makes for it.
    AddrGot {
        dst: Reg,
        sym: String,
    },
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
    /// `svc #0`: the number in x8, the result in x0.
    Svc {
        args: Vec<Reg>,
    },
    /// A statement of inline assembly, its operands in the registers it
    /// names.
    Asm(Box<Inline>),
    B {
        target: usize,
    },
    BCond {
        cond: Cond,
        target: usize,
    },
    /// `adr`: the address of a table of branches, after the code of the
    /// function ([`Asm::finish`]): for each value the distance of its block
    /// from the table, 4 bytes. Beyond 1 MiB, which `adr` does not reach,
    /// two `add`s after it, for 16 MiB.
    TableAddr {
        dst: Reg,
        table: usize,
    },
    /// `ldrsw dst, [base, index, lsl #2]`: a distance of the table; not
    /// `wide`, the index is of 32 bits: `uxtw #2`.
    TableLoad {
        dst: Reg,
        base: Reg,
        index: Reg,
        wide: bool,
    },
    /// `br to`: to one of the blocks `targets` of the table, in the order of
    /// its values.
    TableBr {
        to: Reg,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// `cbz` / `cbnz`; with a bit, `tbz` / `tbnz`, which test it alone
    /// (and reach ±32 KiB only).
    Cb {
        nonzero: bool,
        wide: bool,
        src: Reg,
        bit: Option<u8>,
        target: usize,
    },
    /// The epilogue, then `ret`, or the jump to a function that returns to
    /// the caller ([`ryvex_ir::siblings`]).
    Ret {
        rets: Vec<Reg>,
        to: Option<Sibling>,
    },
    Brk,
    /// After a call that never returns: no code. (Windows, which looks for
    /// the function an address of return is in, wants an instruction there.)
    End,
    /// `brk #0xF003`: `__fastfail` of Windows, with its code in x0 (see
    /// [`ryvex_codegen::windows::FASTFAIL`]). It does not return.
    FastFail {
        code: Reg,
    },
    /// [`ryvex_ir::SETJMP`], the buffer in x1: writes x29 there, the address
    /// after the first return, and sp; w0 is 0, and 1 where a jump to that
    /// address goes on. Of the other registers none has then what it had:
    /// a value that lives across it is in memory, and those the function
    /// keeps for its caller are saved.
    SetJmp,
    /// [`ryvex_ir::LONGJMP`], the buffer in x1: takes x29 and sp from it and
    /// jumps where it says.
    LongJmp,
    /// Memory of the stack of `size` bytes (a register the instruction
    /// overwrites), aligned to `align`: sp goes down by the size rounded to
    /// 16 bytes (and more for an alignment above 16), and `dst` is the
    /// address above the outgoing arguments, which stay at sp. The frame of
    /// such a function is reached through x29 ([`Frame::fp_based`]).
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `mov dst, sp`: the level of the stack.
    ReadSp {
        dst: Reg,
    },
    /// `mov sp, src`: the stack back to a level read before.
    WriteSp {
        src: Reg,
    },
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in x0 and the selector in x1.
    Landing,
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    /// `fmov` between float registers (64 bits).
    MovF {
        dst: Reg,
        src: Reg,
    },
    /// `mov dd, vn.d[1]`: the high 64 bits of a vector register, where a
    /// 128-bit float has its high half.
    MovHigh {
        dst: Reg,
        src: Reg,
    },
    /// `mov vd.d[1], vn.d[0]`: sets the high 64 bits of a vector register,
    /// keeping the low ones.
    InsHigh {
        dst: Reg,
        src: Reg,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// A fused multiplication-addition, rounded once: `fmadd` (`dst = c +
    /// a * b`), `fmsub` (`c - a * b`), `fnmadd` (`-c - a * b`) or
    /// `fnmsub` (`a * b - c`), as `word` says (see [`fmadd`]).
    FMadd {
        word: u32,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        c: Reg,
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
    /// A rounding to an integer: `frintm`, `frintp`, `frintz`, `frintn`,
    /// `frinta` (see [`frint`]).
    FRint {
        word: u32,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    FCmp {
        double: bool,
        a: Reg,
        b: Reg,
    },
    FCsel {
        cond: Cond,
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// `fmov` of an immediate of 8 bits (see [`fmov_imm`]), or `movi dd,
    /// #0` for none: a float constant without a general register.
    FMovImm {
        double: bool,
        dst: Reg,
        imm8: Option<u8>,
    },
    /// `fmov` from a general register (`wn` to `sd`, `xn` to `dd`).
    FMovFromInt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fmov` to a general register.
    FMovToInt {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `scvtf` / `ucvtf` from a 32-bit or 64-bit register.
    IntToF {
        signed: bool,
        wide: bool,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fcvtzs` / `fcvtzu` to a 32-bit or 64-bit register: saturating, NaN gives 0.
    FToInt {
        signed: bool,
        wide: bool,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `fcvt` between `f32` and `f64`.
    FCvt {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `mov vd.16b, vn.16b`: a whole vector register.
    MovV {
        dst: Reg,
        src: Reg,
    },
    /// An instruction of Advanced SIMD of three registers, `word | rm << 16
    /// | rn << 5 | rd`, with `a` as `rn` and `b` as `rm`.
    Neon3 {
        word: u32,
        dst: Reg,
        a: Reg,
        b: Reg,
    },
    /// Of two, `word | rn << 5 | rd` (general registers for `dup` from one,
    /// `umov` to one).
    Neon2 {
        word: u32,
        dst: Reg,
        src: Reg,
    },
    /// `ins` of a lane, from a general register or a lane of a vector one,
    /// or `bsl` (with `b` as `rm`): the other lanes (bits) of `dst` read.
    NeonTied {
        word: u32,
        dst: Reg,
        src: Reg,
        b: Option<Reg>,
    },
    /// A vector in the frame: the two spill slots `k` and `k + 1`.
    LoadFrameV {
        dst: Reg,
        at: FrameRef,
    },
    StoreFrameV {
        src: Reg,
        at: FrameRef,
    },
    /// `movi vd.2d, #0` or `#-1`: every bit 0, or 1.
    VSplatBit {
        ones: bool,
        dst: Reg,
    },
}

/// How many instructions [`Asm::mov_imm`] writes.
fn mov_imm_steps(imm: u64) -> u32 {
    let n = if imm >> 32 != 0 { 4 } else { 2 };
    let chunks = (0..n).map(|i| (imm >> (16 * i)) & 0xffff);
    let zeros = chunks.clone().filter(|&c| c == 0).count();
    let ones = chunks.clone().filter(|&c| c == 0xffff).count();
    let steps = (n - zeros.max(ones)).max(1) as u32;
    if bitmask(imm, n == 4).is_some() { 1 } else { steps }
}

impl Flagged for Inst {
    fn flags(&self) -> Flags {
        match self {
            Inst::Cmp { .. }
            | Inst::CmpSext { .. }
            | Inst::CmpImm { .. }
            | Inst::CmpZero { .. }
            | Inst::CmnImm { .. }
            | Inst::TstImm { .. }
            | Inst::Tst { .. }
            | Inst::FCmp { .. } => Flags::Compared,
            Inst::Alu { op: AluOp::Adds | AluOp::Subs, .. } => Flags::Lost,
            Inst::B { .. }
            | Inst::BCond { .. }
            | Inst::Cb { .. }
            | Inst::Cset { .. }
            | Inst::Csel { .. }
            | Inst::Csx { .. }
            | Inst::FCsel { .. }
            | Inst::Mov { .. }
            | Inst::MovImm { .. }
            | Inst::Alu { .. }
            | Inst::AluShift { .. }
            | Inst::AluExt { .. }
            | Inst::AddImm { .. }
            | Inst::Bfm { .. }
            | Inst::Neg { .. }
            | Inst::Not { .. }
            | Inst::LogicImm { .. }
            | Inst::MAdd { .. }
            | Inst::Load { .. }
            | Inst::Store { .. }
            | Inst::LoadPair { .. }
            | Inst::StorePair { .. }
            | Inst::LoadFrame { .. }
            | Inst::StoreFrame { .. }
            | Inst::LoadArg { .. }
            | Inst::StoreArg { .. }
            | Inst::AddrFrame { .. }
            | Inst::AddrSym { .. }
            | Inst::Merged
            | Inst::MovF { .. }
            | Inst::FAlu { .. }
            | Inst::FMadd { .. }
            | Inst::FNeg { .. }
            | Inst::FMovImm { .. }
            | Inst::FMovFromInt { .. }
            | Inst::FMovToInt { .. }
            | Inst::IntToF { .. } => Flags::Kept,
            _ => Flags::Lost,
        }
    }

    fn goes_to(&self) -> Option<usize> {
        match *self {
            Inst::B { target } | Inst::BCond { target, .. } | Inst::Cb { target, .. } => Some(target),
            _ => None,
        }
    }

    fn nothing() -> Inst {
        Inst::Merged
    }
}

impl MachInst for Inst {
    fn fails(&self) -> bool {
        match self {
            Inst::Brk | Inst::End | Inst::FastFail { .. } => true,
            Inst::CallSym { sym, .. } => ryvex_codegen::regalloc::says_a_failure(sym),
            _ => false,
        }
    }

    fn leaves(&self) -> bool {
        matches!(
            self,
            Inst::B { .. }
                | Inst::BCond { .. }
                | Inst::TableBr { .. }
                | Inst::Cb { .. }
                | Inst::Ret { .. }
                | Inst::Brk
                | Inst::End
                | Inst::FastFail { .. }
        ) || matches!(self, Inst::Asm(a) if !a.labels.is_empty())
    }

    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Mov { dst, src, .. }
            | Inst::Bfm { dst, src, .. }
            | Inst::Neg { dst, src, .. }
            | Inst::Not { dst, src, .. }
            | Inst::Bits { dst, src, .. }
            | Inst::Ror { dst, src, .. }
            | Inst::MovF { dst, src }
            | Inst::MovHigh { dst, src }
            | Inst::FNeg { dst, src, .. }
            | Inst::FSqrt { dst, src, .. }
            | Inst::FRint { dst, src, .. }
            | Inst::FMovFromInt { dst, src, .. }
            | Inst::FMovToInt { dst, src, .. }
            | Inst::IntToF { dst, src, .. }
            | Inst::FToInt { dst, src, .. }
            | Inst::FCvt { dst, src, .. }
            | Inst::MovV { dst, src }
            | Inst::Neon2 { dst, src, .. }
            | Inst::AddImm { dst, a: src, .. }
            | Inst::AddsImm { dst, a: src, .. }
            | Inst::LogicImm { dst, a: src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::Load { dst, base, index, .. } => {
                f(base, Use);
                if let Some(i) = index {
                    f(&mut i.reg, Use);
                }
                f(dst, Def)
            }
            Inst::Volatile { store, reg, base, .. } => {
                let access = if *store { Use } else { Def };
                f(base, Use);
                f(reg, access)
            }
            Inst::LoadPair { a, b, base, .. } => {
                f(base, Use);
                f(a, Def);
                f(b, Def)
            }
            Inst::StorePair { a, b, base, .. } => {
                f(a, Use);
                f(b, Use);
                f(base, Use)
            }
            Inst::LoadWb { dst, base, .. } => {
                f(base, UseDef);
                f(dst, Def)
            }
            Inst::StoreWb { src, base, .. } => {
                f(src, Use);
                f(base, UseDef)
            }
            Inst::MovImm { dst, .. }
            | Inst::Cset { dst, .. }
            | Inst::AddrFrame { dst, .. }
            | Inst::AddrArgs { dst }
            | Inst::LoadFrame { dst, .. }
            | Inst::LoadArg { dst, .. }
            | Inst::AddrSym { dst, .. }
            | Inst::TableAddr { dst, .. }
            | Inst::LoadFrameV { dst, .. }
            | Inst::VSplatBit { dst, .. }
            | Inst::FMovImm { dst, .. }
            | Inst::AddrGot { dst, .. } => f(dst, Def),
            Inst::Neon3 { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::NeonTied { dst, src, b, .. } => {
                f(src, Use);
                if let Some(b) = b {
                    f(b, Use);
                }
                f(dst, UseDef)
            }
            Inst::Alu { dst, a, b, .. }
            | Inst::AluShift { dst, a, b, .. }
            | Inst::AluExt { dst, a, b, .. }
            | Inst::Csel { dst, a, b, .. }
            | Inst::Csx { dst, a, b, .. }
            | Inst::FAlu { dst, a, b, .. }
            | Inst::FCsel { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::FMadd { dst, a, b, c, .. } | Inst::MAdd { dst, a, b, c, .. } => {
                f(a, Use);
                f(b, Use);
                f(c, Use);
                f(dst, Def)
            }
            Inst::InsHigh { dst, src } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::Cmp { a, b, .. }
            | Inst::Tst { a, b, .. }
            | Inst::CmpSext { a, b, .. }
            | Inst::FCmp { a, b, .. }
            | Inst::Ccmp { a, b, .. }
            | Inst::FCcmp { a, b, .. } => {
                f(a, Use);
                f(b, Use)
            }
            Inst::Store { src, base, index, .. } => {
                f(src, Use);
                f(base, Use);
                if let Some(i) = index {
                    f(&mut i.reg, Use);
                }
            }
            Inst::CmpImm { a: src, .. }
            | Inst::CmpZero { a: src, .. }
            | Inst::CmnImm { a: src, .. }
            | Inst::TstImm { a: src, .. }
            | Inst::CcmpImm { a: src, .. }
            | Inst::TrapIfZero { src, .. }
            | Inst::StoreFrame { src, .. }
            | Inst::StoreArg { src, .. }
            | Inst::StoreFrameV { src, .. }
            | Inst::Cb { src, .. }
            | Inst::FastFail { code: src } => f(src, Use),
            Inst::CallSym { args, rets, .. } => {
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::CallReg { target, args, rets } => {
                f(target, Use);
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::Asm(a) => {
                a.uses.iter_mut().for_each(|r| f(r, Use));
                a.free.iter_mut().for_each(|(_, r, access)| f(r, *access));
                a.defs.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::Svc { args } => {
                args.iter_mut().for_each(|r| f(r, Use));
                f(&mut Reg::phys(X0), Def)
            }
            Inst::Ret { rets, .. } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::TableLoad { dst, base, index, .. } => {
                f(base, Use);
                f(index, Use);
                f(dst, Def)
            }
            Inst::TableBr { to, .. } => f(to, Use),
            Inst::B { .. } | Inst::BCond { .. } | Inst::Brk | Inst::End | Inst::UnwindTo { .. } | Inst::Merged => {}
            Inst::Landing => {
                f(&mut Reg::phys(X0), Def);
                f(&mut Reg::phys(X1), Def)
            }
            Inst::SetJmp => {
                f(&mut Reg::phys(X1), Use);
                f(&mut Reg::phys(X0), Def)
            }
            Inst::LongJmp => f(&mut Reg::phys(X1), Use),
            Inst::StackAlloc { size, dst, .. } => {
                f(size, UseDef);
                f(dst, Def)
            }
            Inst::ReadSp { dst } => f(dst, Def),
            Inst::WriteSp { src } => f(src, Use),
        }
    }

    fn lands(&self) -> bool {
        matches!(self, Inst::Landing)
    }

    fn as_move(&self) -> Option<(Reg, Reg)> {
        match self {
            Inst::Mov { wide: true, dst, src } | Inst::MovF { dst, src } | Inst::MovV { dst, src } => {
                Some((*dst, *src))
            }
            _ => None,
        }
    }

    /// A constant, the address of a symbol or of the frame: emitted again
    /// where it is read rather than kept in a register or spilled (none of
    /// them touches the flags).
    fn remat(&self) -> Option<Inst> {
        match self {
            Inst::MovImm { .. }
            | Inst::AddrFrame { .. }
            | Inst::AddrSym { .. }
            | Inst::TableAddr { .. }
            | Inst::VSplatBit { .. } => Some(self.clone()),
            _ => None,
        }
    }

    /// `movz`, `movn` or `orr` alone (see [`Asm::mov_imm`]), and `movi`. Not an
    /// address: that of the frame may take more than one `add`, and that of
    /// a symbol is `adrp` and `add`.
    fn remat_single(&self) -> bool {
        match *self {
            Inst::MovImm { imm, .. } => mov_imm_steps(imm) == 1,
            Inst::VSplatBit { .. } | Inst::TableAddr { .. } => true,
            _ => false,
        }
    }

    /// An address of the frame may take two, that of a symbol takes two.
    fn remat_steps(&self) -> u32 {
        match *self {
            _ if self.remat_single() => 1,
            Inst::MovImm { imm, .. } => mov_imm_steps(imm),
            Inst::AddrSym { .. } => 2,
            _ => 1,
        }
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } => CALLER_SAVED,
            Inst::SetJmp => CALLEE_SAVED.iter().fold(CALLER_SAVED, |all, &r| all | 1 << r),
            Inst::Asm(a) => a.clobbers,
            _ => 0,
        }
    }
}

/// The frame, known once registers are allocated. Everything is addressed
/// from sp, upwards: outgoing arguments, spill slots, slots of the IR, saved
/// registers; then x29 and x30, where x29 points; then the arguments passed
/// on the stack. (Windows lays it out otherwise, see [`crate::windows`]:
/// only the places below are read here.)
pub struct Frame {
    pub slot_offsets: Vec<u32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of sp has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: u32,
    pub saved: Vec<u8>,
    pub save_base: u32,
    /// Bytes below the saved x29 and x30, a multiple of 16.
    pub size: u32,
    /// How far above x29 the arguments passed on the stack start.
    pub args_at: u32,
    /// The block the epilogue starts, after the last block of the function,
    /// where every `ret` goes (Windows); `None` when each `ret` has its own.
    pub epilogue: Option<usize>,
    /// The function moves sp ([`Inst::StackAlloc`]): its frame is reached
    /// from x29, which points `size` bytes above where sp was after the
    /// prologue, and its outgoing arguments take `outgoing` bytes at sp.
    pub fp_based: bool,
    pub outgoing: u32,
    pub layout: Layout,
}

/// Where a function keeps x29 and x30 (but on Windows, whose prologue is in
/// [`crate::windows`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// At the top of the frame, pushed first: `stp x29, x30, [sp, #-16]!;
    /// mov x29, sp; sub sp, sp, #size`.
    Top,
    /// Right above the outgoing arguments, in a frame of this many bytes:
    /// `stp x29, x30, [sp, #-total]!; mov x29, sp`, or with outgoing
    /// arguments `sub sp, sp, #total; stp x29, x30, [sp, #outgoing]; add
    /// x29, sp, #outgoing`. What a function that moves sp keeps is above
    /// x29, where the offsets of loads and stores reach far.
    Bottom(u32),
    /// Where they are: a function that calls nothing takes `size` bytes of
    /// the stack, if it needs any.
    Leaf,
}

impl Frame {
    /// A frame with nothing in it.
    pub fn empty() -> Frame {
        Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            saved: vec![],
            save_base: 0,
            size: 0,
            args_at: 16,
            epilogue: None,
            fp_based: false,
            outgoing: 0,
            layout: Layout::Top,
        }
    }
}

impl Frame {
    /// The saved registers by pairs where `stp` and `ldp` reach them, from
    /// sp in the prologue and from the base of the epilogue (x29 in a
    /// function that moves sp): the index of each first one, and whether
    /// the next one, of the same class, is with it.
    pub fn saved_pairs(&self) -> Vec<(usize, bool)> {
        let mut out = vec![];
        let mut i = 0;
        while i < self.saved.len() {
            let at = self.save_base as i64 + 8 * i as i64;
            let reaches = |off: i64| i32::try_from(off).is_ok_and(|off| pair_reaches(Mem::X, off));
            let two = self.saved.get(i + 1).is_some_and(|&next| (next >= V0) == (self.saved[i] >= V0))
                && reaches(at)
                && reaches(self.from_base(at).1);
            out.push((i, two));
            i += 1 + two as usize;
        }
        out
    }
}

impl Frame {
    /// The base register and offset of a place of the frame.
    pub fn place(&self, at: FrameRef) -> (u8, i64) {
        let off = match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize] as i64,
            FrameRef::Spill(i) => self.spill_base as i64 + 8 * i as i64,
        };
        self.from_base(off)
    }

    /// The base register and offset of what is `off` bytes above sp after
    /// the prologue: sp, or x29 in a function that moves sp.
    pub fn from_base(&self, off: i64) -> (u8, i64) {
        match self.layout {
            _ if !self.fp_based => (SP, off),
            Layout::Bottom(_) => (FP, off - self.outgoing as i64),
            _ => (FP, off - self.size as i64),
        }
    }

    /// The bytes from sp after the prologue to sp on entry.
    fn total(&self) -> u32 {
        match self.layout {
            Layout::Top => self.size + 16,
            Layout::Bottom(total) => total,
            Layout::Leaf => self.size,
        }
    }

    /// Whether one instruction moves sp by the whole frame and accesses the
    /// first pair at its bottom: x29 and x30, or in a leaf the first two
    /// registers saved.
    fn at_once(&self) -> bool {
        // The reach of `ldp`: 504 bytes.
        match self.layout {
            Layout::Top => false,
            Layout::Bottom(total) => self.outgoing == 0 && total <= 504,
            Layout::Leaf => self.size <= 504 && self.save_base == 0 && self.saved_pairs().first() == Some(&(0, true)),
        }
    }

    /// The base register and offset of the first argument on the stack.
    fn arguments(&self) -> (u32, i64) {
        match self.layout {
            Layout::Leaf => (SP as u32, self.size as i64),
            _ => (FP as u32, self.args_at as i64),
        }
    }
}

// Encoders of single instructions. `r` is the encoding number (0 to 31).

fn gpr(r: Reg) -> u32 {
    let n = r.num();
    debug_assert!(n < 32, "{r:?} is not a general register");
    n as u32
}

fn fpr(r: Reg) -> u32 {
    let n = r.num();
    debug_assert!((V0..V0 + 32).contains(&n), "{r:?} is not a float register");
    (n - V0) as u32
}

fn sf(wide: bool) -> u32 {
    (wide as u32) << 31
}

/// The fused multiplication-addition of floats `a * b + c` with the
/// product negated (`neg_product`) and the addend negated (`neg_addend`):
/// `fmadd`, `fmsub`, `fnmsub`, `fnmadd` (see [`Inst::FMadd`]).
pub fn fmadd(neg_product: bool, neg_addend: bool) -> u32 {
    match (neg_product, neg_addend) {
        (false, false) => 0x1f00_0000,
        (true, false) => 0x1f00_8000,
        (false, true) => 0x1f20_8000,
        (true, true) => 0x1f20_0000,
    }
}

/// The fields `N:immr:imms` of a bitmask immediate of `and`, `orr` and
/// `eor` (bits 22 to 10 of the instruction), if `imm` is one: a run of
/// ones rotated in an element of 2, 4, 8, 16, 32 or 64 bits, repeated
/// (of 32 bits for a 32-bit operation, whose upper half `imm` ignores).
pub fn bitmask(imm: u64, wide: bool) -> Option<u32> {
    let imm = if wide { imm } else { (imm & 0xffff_ffff) | imm << 32 };
    if imm == 0 || imm == u64::MAX {
        return None;
    }
    let mut size = 64;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if imm & mask != (imm >> half) & mask {
            break;
        }
        size = half;
    }
    let mask = if size == 64 { u64::MAX } else { (1u64 << size) - 1 };
    let elt = imm & mask;
    let ones = elt.count_ones();
    let run = (1u64 << ones) - 1;
    let ror = |x: u64, r: u32| if r == 0 { x } else { ((x >> r) | (x << (size - r))) & mask };
    // The rotation that brings the run of ones to the low bits.
    let rot = (0..size).find(|&r| ror(elt, r) == run)?;
    let immr = (size - rot) % size;
    let nimms = (!(size - 1) << 1) | (ones - 1);
    let n = ((nimms >> 6) & 1) ^ 1;
    Some(n << 12 | immr << 6 | (nimms & 0x3f))
}

/// The 8 bits of `fmov` of an immediate that give the float of these bits
/// (`double`, or the low 32 bits of a single), if one does: ±(16 + m) / 16
/// × 2^e, `m` from 0 to 15, `e` from -3 to 4.
pub fn fmov_imm(bits: u64, double: bool) -> Option<u8> {
    (0..=255u8).find(|&k| {
        let (a, b, low) = ((k >> 7) as u64, ((k >> 6) & 1) as u64, (k & 0x3f) as u64);
        let x = if double {
            a << 63 | (b ^ 1) << 62 | (if b == 1 { 0xff } else { 0 }) << 54 | low << 48
        } else {
            a << 31 | (b ^ 1) << 30 | (if b == 1 { 0x1f } else { 0 }) << 25 | low << 19
        };
        x == bits
    })
}

/// The scalar rounding of a float to an integer, and that of the lanes of
/// a vector (`.4s`; bit 22 set for `.2d`): `frintm` toward minus
/// infinity, `frintp` toward plus infinity, `frintz` toward zero, `frintn`
/// to the nearest, the even one between two, `frinta` to the nearest, away
/// from zero between two, whatever the rounding mode of the processor;
/// `frinti` in that mode.
pub fn frint(op: ryvex_ir::UnOp) -> Option<(u32, u32)> {
    use ryvex_ir::UnOp;
    Some(match op {
        UnOp::FFloor => (0x1e25_4000, 0x4e21_9800),
        UnOp::FCeil => (0x1e24_c000, 0x4ea1_8800),
        UnOp::FTrunc => (0x1e25_c000, 0x4ea1_9800),
        UnOp::FNearest => (0x1e24_4000, 0x4e21_8800),
        UnOp::FRound => (0x1e26_4000, 0x6e21_8800),
        UnOp::FRint => (0x1e27_c000, 0x6ea1_9800),
        _ => return None,
    })
}

/// `rbit`, which exchanges the bits of a register of 32 bits (64 with `sf`).
pub const RBIT: u32 = 0x5ac0_0000;
pub const CLZ: u32 = 0x5ac0_1000;

/// `rev`: the bytes of a register in the other order.
pub fn rev(wide: bool) -> u32 {
    if wide { 0x5ac0_0c00 } else { 0x5ac0_0800 }
}

/// `ftype` of the float instructions: 0 for single, 1 for double.
fn ftype(double: bool) -> u32 {
    (double as u32) << 22
}

/// `add`/`sub` (immediate), `rd` and `rn` may be sp. `imm` < 4096, shifted
/// left by 12 when `shift`.
pub fn add_imm(wide: bool, sub: bool, rd: u32, rn: u32, imm: u32, shift: bool) -> u32 {
    debug_assert!(imm < 4096);
    sf(wide) | if sub { 0x5100_0000 } else { 0x1100_0000 } | (shift as u32) << 22 | imm << 10 | rn << 5 | rd
}

/// The 12 bits of an immediate of `add`, `sub`, `cmp`, and whether they
/// are shifted left by 12 (an immediate of 4096 or more, a multiple of
/// 4096 below 2^24).
fn shifted_imm(imm: u32) -> (u32, bool) {
    if imm < 4096 {
        (imm, false)
    } else {
        debug_assert!(imm & 0xfff == 0 && imm < 1 << 24, "{imm:#x} is no immediate of add");
        (imm >> 12, true)
    }
}

/// `add`/`sub` (extended register, `uxtx`): sp may be `rd` or `rn`.
pub fn add_ext(sub: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    (if sub { 0xcb20_6000 } else { 0x8b20_6000 }) | rm << 16 | rn << 5 | rd
}

/// `movz`, `movn`, `movk`: 16 bits at `16 * hw`.
pub fn mov_wide(op: u32, wide: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
    sf(wide) | op | hw << 21 | (imm16 & 0xffff) << 5 | rd
}

const MOVN: u32 = 0x1280_0000;
const MOVZ: u32 = 0x5280_0000;
const MOVK: u32 = 0x7280_0000;

pub fn bfm(signed: bool, wide: bool, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    let base = if signed { 0x1300_0000 } else { 0x5300_0000 };
    // N equals sf.
    sf(wide) | base | (wide as u32) << 22 | immr << 16 | imms << 10 | rn << 5 | rd
}

pub fn csinc(wide: bool, rd: u32, rn: u32, rm: u32, cond: Cond) -> u32 {
    sf(wide) | 0x1a80_0400 | rm << 16 | (cond as u32) << 12 | rn << 5 | rd
}

/// Load or store at `rn + imm12 * size`.
pub fn mem_scaled(m: Mem, load: bool, rt: u32, rn: u32, imm12: u32) -> u32 {
    let op = if load { m.load_op() } else { m.load_op() & !0x0040_0000 };
    op | imm12 << 10 | rn << 5 | rt
}

/// Load or store at `rn + imm9` (`ldur` / `stur`).
pub fn mem_unscaled(m: Mem, load: bool, rt: u32, rn: u32, imm9: i32) -> u32 {
    let op = if load { m.load_op() } else { m.load_op() & !0x0040_0000 };
    (op & !0x0100_0000) | ((imm9 as u32) & 0x1ff) << 12 | rn << 5 | rt
}

/// Load or store at `rn + rm`.
pub fn mem_reg(m: Mem, load: bool, rt: u32, rn: u32, rm: u32) -> u32 {
    let op = if load { m.load_op() } else { m.load_op() & !0x0040_0000 };
    (op & !0x0100_0000) | 0x0020_6800 | rm << 16 | rn << 5 | rt
}

/// Load or store at `rn + imm9`, `rn` written with the address before the
/// access (`pre`, `[rn, #imm9]!`) or after it (`[rn], #imm9`).
pub fn mem_wb(m: Mem, load: bool, rt: u32, rn: u32, imm9: i32, pre: bool) -> u32 {
    mem_unscaled(m, load, rt, rn, imm9) | if pre { 0xc00 } else { 0x400 }
}

/// `ldp` / `stp` at `rn + off`, `off` a multiple of the size of `m` (`W`,
/// `X`, `S`, `D`, `Q`) of 7 bits once divided by it.
pub fn mem_pair(m: Mem, load: bool, rt: u32, rt2: u32, rn: u32, off: i32) -> u32 {
    let op = match m {
        Mem::W => 0x2900_0000,
        Mem::X => 0xa900_0000,
        Mem::S => 0x2d00_0000,
        Mem::D => 0x6d00_0000,
        Mem::Q => 0xad00_0000,
        Mem::B | Mem::H => unreachable!("no pairs of bytes"),
    };
    let imm7 = ((off >> m.scale()) as u32) & 0x7f;
    op | (load as u32) << 22 | imm7 << 15 | rt2 << 10 | rn << 5 | rt
}

/// Whether `ldp` and `stp` of `m` reach `off`.
pub fn pair_reaches(m: Mem, off: i32) -> bool {
    let size = 1 << m.scale();
    !matches!(m, Mem::B | Mem::H) && off % size == 0 && (-64..64).contains(&(off / size))
}

pub const RET: u32 = 0xd65f_03c0;
/// `bti c`, `bti j`, `paciasp`, `autiasp`: hints, that do nothing on the
/// processors before those that have them.
const BTI_C: u32 = 0xd503_245f;
const BTI_J: u32 = 0xd503_249f;
const PACIASP: u32 = 0xd503_233f;
const AUTIASP: u32 = 0xd503_23bf;
pub const NOP: u32 = 0xd503_201f;
pub const BRK: u32 = 0xd420_0000;
pub const SVC0: u32 = 0xd400_0001;
/// `stp x29, x30, [sp, #-16]!`
pub const PUSH_FP_LR: u32 = 0xa9bf_7bfd;
/// `ldp x29, x30, [sp], #16`
pub const POP_FP_LR: u32 = 0xa8c1_7bfd;

/// A branch to fix once the blocks are placed.
#[derive(Clone, Copy, Debug)]
pub struct Fixup {
    /// The position of the branch.
    pub at: usize,
    /// The block it goes to.
    pub block: usize,
    /// For a conditional branch (`b.cond`, `cbz`, `cbnz`, whose field is
    /// 19 bits, ±1 MiB), its number among those of the function; `None`
    /// for `b` (26 bits, ±128 MiB).
    pub cond: Option<usize>,
    /// `tbz` or `tbnz`, whose field is 14 bits (±32 KiB).
    pub tb: bool,
}

/// Machine code being written, with the branches to fix once blocks are placed.
///
/// A conditional branch reaches ±1 MiB. One whose block is further away
/// (a function of more than 1 MiB, or a block that the layout moved to its
/// end) is written as the inverse branch over a `b`, which reaches ±128
/// MiB: [`Asm::finish`] tells which, by their number in [`Asm::long`], and
/// the function is written again, as an assembler relaxes its branches.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    pub fixups: Vec<Fixup>,
    /// The conditional branches, by their number in the function, written
    /// as the inverse branch over a `b`.
    pub long: Vec<bool>,
    /// The conditional branches written so far.
    conds: usize,
    /// The tables of branches, by number, written after the code: the blocks
    /// of each, and the addresses to patch with its place.
    tables: BTreeMap<usize, std::sync::Arc<[usize]>>,
    table_refs: Vec<TableRef>,
    /// The statements that jump to blocks.
    pub gotos: ryvex_asm::gotos::Gotos,
    /// What the unwinder of Linux needs: the calls (those that may unwind
    /// with the index of their landing block in place of a landing pad) and
    /// the rules of the epilogues.
    pub unwind: Unwind,
    /// What the processor is to check of the jumps and of the returns.
    pub protection: ryvex_codegen::branch_protection::Protection,
}

/// The DWARF number of a register: x0 to x30, sp, then v0 to v31 from 64.
pub fn dwarf(r: u8) -> u8 {
    if r >= V0 { r - V0 + 64 } else { r }
}

impl Asm {
    pub fn new(blocks: usize) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            long: vec![],
            conds: 0,
            tables: BTreeMap::new(),
            table_refs: vec![],
            gotos: Default::default(),
            unwind: Unwind::default(),
            protection: ryvex_codegen::branch_protection::current(),
        }
    }

    /// `bti j`, where a jump by a register may come, when the processor is
    /// to check them ([`ryvex_codegen::branch_protection`]).
    pub fn landing(&mut self) {
        if self.protection.branch {
            self.w(BTI_J);
        }
    }

    /// Whether the function signs the address it returns to.
    fn signs(&self, frame: &Frame) -> bool {
        self.protection.signs(frame.layout != Layout::Leaf)
    }

    /// NOPs up to a multiple of `align` bytes (a power of two, at least 4).
    pub fn align(&mut self, align: usize) {
        for _ in 0..ryvex_codegen::layout::padding(self.code.len(), align) / 4 {
            self.w(NOP);
        }
    }

    /// Takes the whole pages of `n` bytes of stack (a register), and leaves
    /// in it what is left to take, less than a page, as Windows wants it:
    /// the system gives a stack its memory only as the page right below the
    /// used ones is touched. Each page is read before sp goes down to it,
    /// the first one where sp is, which nothing may have read since the
    /// prologue took it.
    fn probe_down(&mut self, n: u32) {
        let (sp, x15) = (SP as u32, 15);
        let page = |sub_flags: bool, rd: u32, rn: u32| {
            add_imm(true, true, rd, rn, 1, true) | if sub_flags { 0x2000_0000 } else { 0 }
        };
        self.w(mem_scaled(Mem::X, true, ZR as u32, sp, 0)); // ldr xzr, [sp]
        self.w(page(true, ZR as u32, n)); // cmp n, #1, lsl #12
        self.w(0x5400_0000 | 6 << 5 | Cond::Lo as u32); // b.lo, past the loop
        self.w(page(false, x15, sp)); // sub x15, sp, #1, lsl #12
        self.w(mem_scaled(Mem::X, true, ZR as u32, x15, 0)); // ldr xzr, [x15]
        self.w(add_imm(true, false, sp, x15, 0, false)); // mov sp, x15
        self.w(page(false, n, n)); // sub n, n, #1, lsl #12
        self.w(0x1400_0000 | (-6i32 as u32 & 0x3ff_ffff)); // b, to the cmp
    }

    fn call_site(&mut self) {
        let end = self.code.len() as u32;
        self.unwind.calls.push(CallSite { start: end - 4, end, pad: None });
    }

    pub fn w(&mut self, x: u32) {
        self.code.extend_from_slice(&x.to_le_bytes())
    }

    /// Any 64-bit constant into a general register, in at most four instructions.
    pub fn mov_imm(&mut self, rd: u32, imm: u64) {
        let wide = imm >> 32 != 0;
        let n = if wide { 4 } else { 2 };
        let chunks: Vec<u32> = (0..n).map(|i| ((imm >> (16 * i)) & 0xffff) as u32).collect();
        let zeros = chunks.iter().filter(|&&c| c == 0).count();
        let ones = chunks.iter().filter(|&&c| c == 0xffff).count();
        // Starting from all ones (movn) or from zero (movz), whichever leaves
        // fewer chunks to set.
        let (fill, first_op) = if ones > zeros { (0xffff, MOVN) } else { (0, MOVZ) };
        // `orr rd, zr, #imm`, where one instruction of these is not enough.
        if chunks.iter().filter(|&&c| c != fill).count() > 1
            && let Some(fields) = bitmask(imm, wide)
        {
            return self.w(sf(wide) | 0x3200_03e0 | fields << 10 | rd);
        }
        let first = chunks.iter().position(|&c| c != fill).unwrap_or(0);
        let c0 = if first_op == MOVN { !chunks[first] & 0xffff } else { chunks[first] };
        self.w(mov_wide(first_op, wide, rd, c0, first as u32));
        for (i, &c) in chunks.iter().enumerate() {
            if i != first && c != fill {
                self.w(mov_wide(MOVK, wide, rd, c, i as u32));
            }
        }
    }

    /// `rd = rn ± imm`, for any immediate; `rd` and `rn` may be sp.
    pub fn add_any(&mut self, sub: bool, rd: u32, rn: u32, imm: u64) {
        if imm < 4096 {
            self.w(add_imm(true, sub, rd, rn, imm as u32, false));
        } else if imm < 1 << 24 {
            self.w(add_imm(true, sub, rd, rn, (imm >> 12) as u32, true));
            if imm & 0xfff != 0 {
                self.w(add_imm(true, sub, rd, rd, (imm & 0xfff) as u32, false));
            }
        } else {
            self.mov_imm(AT as u32, imm);
            self.w(add_ext(sub, rd, rn, AT as u32));
        }
    }

    /// Saves one or two registers (`str`, `stp`) at `rn + off`, or reads
    /// them back (`load`: `ldr`, `ldp`); two in [`Frame::saved_pairs`].
    pub fn save(&mut self, regs: &[u8], load: bool, rn: u32, off: i64) {
        let m = if regs[0] >= V0 { Mem::D } else { Mem::X };
        let rt = |r: u8| Asm::reg_num(Reg::phys(r));
        match *regs {
            [a, b] => self.w(mem_pair(m, load, rt(a), rt(b), rn, off as i32)),
            _ => self.mem(m, load, rt(regs[0]), rn, off),
        }
    }

    /// A load or a store at `rn + off`, whatever the offset.
    pub fn mem(&mut self, m: Mem, load: bool, rt: u32, rn: u32, off: i64) {
        let size = 1i64 << m.scale();
        if off >= 0 && off % size == 0 && off / size < 4096 {
            self.w(mem_scaled(m, load, rt, rn, (off / size) as u32));
        } else if (-256..256).contains(&off) {
            self.w(mem_unscaled(m, load, rt, rn, off as i32));
        } else if !load && rt == AT as u32 && matches!(m, Mem::W | Mem::X) {
            // The value is in the register of the offset, as that of inline
            // assembly may be: another one is saved to hold the offset.
            let (other, below) = (IP0 as u32, if rn == SP as u32 { 16 } else { 0 });
            self.w(0xF81F_0FE0 | other); // str x16, [sp, #-16]!
            self.mov_imm(other, (off + below) as u64);
            self.w(mem_reg(m, false, rt, rn, other));
            self.w(0xF841_07E0 | other); // ldr x16, [sp], #16
        } else {
            self.mov_imm(AT as u32, off as u64);
            self.w(mem_reg(m, load, rt, rn, AT as u32));
        }
    }

    /// A load or a store at `rn + off`, or at `rn + index * scale`.
    fn mem_at(&mut self, m: Mem, load: bool, rt: u32, rn: u32, index: Option<Index>, off: i32) {
        let Some(Index { reg, scale, sxtw }) = index else { return self.mem(m, load, rt, rn, off as i64) };
        debug_assert!(off == 0, "no offset with an index");
        debug_assert!(scale == 1 || scale as u32 == 1 << m.scale(), "an index scaled by 1 or the size");
        let shifted = if scale > 1 { 0x1000 } else { 0 };
        let w = mem_reg(m, load, rt, rn, gpr(reg)) | shifted;
        // The option `sxtw` (110) in place of `lsl` (011).
        self.w(if sxtw { (w & !0xe000) | 0xc000 } else { w });
    }

    fn reg_num(r: Reg) -> u32 {
        if r.num() >= V0 { fpr(r) } else { gpr(r) }
    }

    fn branch(&mut self, word: u32, target: usize, cond: Option<usize>, tb: bool) {
        self.fixups.push(Fixup { at: self.code.len(), block: target, cond, tb });
        self.w(word);
    }

    /// Sets bits of the instruction at `at`.
    fn patch(&mut self, at: usize, bits: u32) {
        let w = u32::from_le_bytes(self.code[at..at + 4].try_into().expect("4 bytes")) | bits;
        self.code[at..at + 4].copy_from_slice(&w.to_le_bytes());
    }

    /// A conditional branch, `word`, to `target`; or, if it is one of
    /// [`Asm::long`], `inverse` over a `b` to `target`. `tb`: `tbz` or
    /// `tbnz`, of a shorter reach.
    fn cond_branch(&mut self, word: u32, inverse: u32, target: usize, tb: bool) {
        let k = self.conds;
        self.conds += 1;
        if self.long.get(k).copied().unwrap_or(false) {
            self.w(inverse | 2 << 5);
            self.branch(0x1400_0000, target, None, false)
        } else {
            self.branch(word, target, Some(k), tb)
        }
    }

    /// `stp` that takes `by` bytes of the stack first, or `ldp` that gives
    /// them back after.
    fn pair_moving_sp(&mut self, regs: [u8; 2], load: bool, by: u32) {
        let m = if regs[0] >= V0 { Mem::D } else { Mem::X };
        let [a, b] = regs.map(|r| Asm::reg_num(Reg::phys(r)));
        // The offset form, its bits 23 and 24 (01: after; 11: before; 10:
        // sp left as it is).
        let word = mem_pair(m, load, a, b, SP as u32, if load { by as i32 } else { -(by as i32) });
        self.w((word & !(3 << 23)) | if load { 1 << 23 } else { 3 << 23 });
    }

    /// The prologue, and its rules for the unwinder: the frame address is
    /// sp and the bytes taken, then x29 and what is above it, as the body
    /// may move sp; a register is saved from the instruction after the one
    /// that writes it. `left`: the instructions that do nothing it starts
    /// with ([`ryvex_ir::Entry`]).
    pub fn prologue(&mut self, frame: &Frame, left: u16) {
        // The signature is one of the places a call by a register may go to:
        // but where instructions are left before it, for a tracer that reads
        // the address not signed yet.
        let marked = left > 0 && self.protection.branch;
        if marked {
            self.w(BTI_C);
        }
        for _ in 0..left {
            self.w(NOP);
        }
        if self.signs(frame) {
            self.w(PACIASP);
            self.unwind.cfi.push((self.code.len() as u32, Cfi::WindowSave));
        } else if self.protection.branch && !marked {
            self.w(BTI_C);
        }
        let total = frame.total();
        let at_once = frame.at_once();
        let mut pairs = frame.saved_pairs();
        let rules = |asm: &mut Asm, rules: &[Cfi]| {
            let at = asm.code.len() as u32;
            asm.unwind.cfi.extend(rules.iter().map(|&c| (at, c)));
        };
        let saved = |k: usize| Cfi::Saved(dwarf(frame.saved[k]), total - frame.save_base - 8 * k as u32);
        match frame.layout {
            Layout::Top => {
                self.w(PUSH_FP_LR);
                rules(self, &[Cfi::DefCfaOffset(16), Cfi::Saved(FP, 16), Cfi::Saved(LR, 8)]);
                self.w(add_imm(true, false, FP as u32, SP as u32, 0, false));
                rules(self, &[Cfi::DefCfaRegister(FP)]);
                if frame.size > 0 {
                    self.add_any(true, SP as u32, SP as u32, frame.size as u64);
                }
            }
            Layout::Bottom(_) => {
                let record = frame.outgoing;
                let there = [Cfi::Saved(FP, total - record), Cfi::Saved(LR, total - record - 8)];
                if at_once {
                    self.pair_moving_sp([FP, LR], false, total);
                    rules(self, &[Cfi::DefCfaOffset(total)]);
                } else {
                    self.add_any(true, SP as u32, SP as u32, total as u64);
                    rules(self, &[Cfi::DefCfaOffset(total)]);
                    self.save(&[FP, LR], false, SP as u32, record as i64);
                }
                rules(self, &there);
                self.w(add_imm(true, false, FP as u32, SP as u32, record, false));
                rules(self, &[Cfi::DefCfa(FP, total - record)]);
            }
            Layout::Leaf if at_once => {
                pairs.remove(0);
                self.pair_moving_sp([frame.saved[0], frame.saved[1]], false, total);
                rules(self, &[Cfi::DefCfaOffset(total), saved(0), saved(1)]);
            }
            Layout::Leaf if total > 0 => {
                self.add_any(true, SP as u32, SP as u32, total as u64);
                rules(self, &[Cfi::DefCfaOffset(total)]);
            }
            Layout::Leaf => {}
        }
        for (i, two) in pairs {
            let regs = &frame.saved[i..i + 1 + two as usize];
            self.save(regs, false, SP as u32, frame.save_base as i64 + 8 * i as i64);
            rules(self, &(i..i + regs.len()).map(saved).collect::<Vec<_>>());
        }
    }

    /// The epilogue: saved registers back, sp and x29, x30 restored. The
    /// rules of the unwinder follow: the registers are back before sp
    /// leaves their copies below it, the frame address is sp once x29 and
    /// x30 are back; the code after the `ret` that follows has the rules of
    /// before.
    pub fn epilogue(&mut self, frame: &Frame) {
        let (total, at_once) = (frame.total(), frame.at_once());
        if total == 0 {
            if self.signs(frame) {
                self.unwind.cfi.push((self.code.len() as u32, Cfi::Remember));
                self.check_signature();
            }
            return;
        }
        let mut pairs = frame.saved_pairs();
        if at_once && frame.layout == Layout::Leaf {
            pairs.remove(0);
        }
        for (i, two) in pairs {
            let (base, off) = frame.from_base(frame.save_base as i64 + 8 * i as i64);
            self.save(&frame.saved[i..i + 1 + two as usize], true, base as u32, off);
        }
        let at = self.code.len() as u32;
        self.unwind.cfi.push((at, Cfi::Remember));
        let back = |asm: &mut Asm, first: usize| {
            let at = asm.code.len() as u32;
            asm.unwind.cfi.extend(frame.saved.iter().skip(first).map(|&r| (at, Cfi::Restored(dwarf(r)))));
        };
        match frame.layout {
            Layout::Top => {
                back(self, 0);
                // sp is there already where nothing moved it.
                if frame.size > 0 || frame.fp_based {
                    self.w(add_imm(true, false, SP as u32, FP as u32, 0, false)); // mov sp, x29
                }
                self.w(POP_FP_LR);
            }
            Layout::Bottom(_) => {
                back(self, 0);
                let record = frame.outgoing;
                if frame.fp_based {
                    self.add_any(record > 0, SP as u32, FP as u32, record as u64);
                }
                if at_once {
                    self.pair_moving_sp([FP, LR], true, total);
                } else {
                    // The frame address is that of sp while x29 comes back.
                    let at = self.code.len() as u32;
                    self.unwind.cfi.push((at, Cfi::DefCfa(SP, total)));
                    self.save(&[FP, LR], true, SP as u32, record as i64);
                    let at = self.code.len() as u32;
                    self.unwind.cfi.extend([Cfi::Restored(FP), Cfi::Restored(LR)].map(|c| (at, c)));
                    self.add_any(false, SP as u32, SP as u32, total as u64);
                }
            }
            Layout::Leaf if at_once => {
                back(self, 2);
                self.pair_moving_sp([frame.saved[0], frame.saved[1]], true, total);
                let at = self.code.len() as u32;
                self.unwind.cfi.extend(frame.saved[..2].iter().map(|&r| (at, Cfi::Restored(dwarf(r)))));
            }
            Layout::Leaf => {
                back(self, 0);
                self.add_any(false, SP as u32, SP as u32, total as u64);
            }
        }
        let at = self.code.len() as u32;
        self.unwind.cfi.push((at, Cfi::DefCfa(SP, 0)));
        if frame.layout != Layout::Leaf && !matches!(frame.layout, Layout::Bottom(_) if !at_once) {
            self.unwind.cfi.extend([Cfi::Restored(FP), Cfi::Restored(LR)].map(|c| (at, c)));
        }
        if self.signs(frame) {
            self.check_signature();
        } else {
            self.unwind.cfi.push((at + 4, Cfi::Restore));
        }
    }

    /// Checks the address the function returns to and takes its signature
    /// away, right before the `ret`, after which the rules of before are
    /// back.
    fn check_signature(&mut self) {
        self.w(AUTIASP);
        let at = self.code.len() as u32;
        self.unwind.cfi.extend([(at, Cfi::WindowSave), (at + 4, Cfi::Restore)]);
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        match inst {
            Inst::Mov { wide, dst, src } => {
                if dst != src || !wide {
                    // orr rd, zr, rm
                    self.w(sf(*wide) | 0x2a00_03e0 | gpr(*src) << 16 | gpr(*dst))
                }
            }
            Inst::MovImm { dst, imm } => self.mov_imm(gpr(*dst), *imm),
            Inst::Alu { op, wide, dst, a, b } => {
                self.w(sf(*wide) | op.base() | gpr(*b) << 16 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::AluShift { op, wide, dst, a, b, kind, shift } => {
                let by = (*kind as u32) << 22 | (*shift as u32) << 10;
                self.w(sf(*wide) | op.base() | by | gpr(*b) << 16 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::AluExt { sub, wide, dst, a, b, signed, from, shift } => {
                let op = if *sub { AluOp::Sub } else { AluOp::Add };
                let option = ((*signed as u32) << 2) | (from.trailing_zeros() - 3);
                let ext = 1 << 21 | option << 13 | (*shift as u32) << 10;
                self.w(sf(*wide) | op.base() | ext | gpr(*b) << 16 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::AddImm { sub, wide, dst, a, imm } => {
                let (imm, shift) = shifted_imm(*imm);
                self.w(add_imm(*wide, *sub, gpr(*dst), gpr(*a), imm, shift))
            }
            Inst::AddsImm { sub, wide, dst, a, imm } => {
                let (imm, shift) = shifted_imm(*imm);
                self.w(1 << 29 | add_imm(*wide, *sub, gpr(*dst), gpr(*a), imm, shift))
            }
            Inst::Bfm { signed, wide, dst, src, immr, imms } => {
                self.w(bfm(*signed, *wide, gpr(*dst), gpr(*src), *immr as u32, *imms as u32))
            }
            Inst::Neg { wide, dst, src } => self.w(sf(*wide) | 0x4b00_03e0 | gpr(*src) << 16 | gpr(*dst)),
            Inst::Bits { word, wide, dst, src } => self.w(sf(*wide) | word | gpr(*src) << 5 | gpr(*dst)),
            // `extr` of a register and itself.
            Inst::Ror { wide, dst, src, imm } => {
                let n = if *wide { 0x8040_0000 } else { 0 };
                self.w(n | 0x1380_0000 | gpr(*src) << 16 | u32::from(*imm) << 10 | gpr(*src) << 5 | gpr(*dst))
            }
            Inst::Not { wide, dst, src } => self.w(sf(*wide) | 0x2a20_03e0 | gpr(*src) << 16 | gpr(*dst)),
            Inst::Cmp { wide, a, b } => self.w(sf(*wide) | 0x6b00_001f | gpr(*b) << 16 | gpr(*a) << 5),
            Inst::CmpSext { from, a, b } => {
                let option = if *from == 8 { 4 } else { 5 };
                self.w(0x6b20_001f | gpr(*b) << 16 | option << 13 | gpr(*a) << 5)
            }
            Inst::CmpImm { wide, a, imm } => {
                // subs zr, a, #imm
                let (imm, shift) = shifted_imm(*imm);
                self.w(sf(*wide) | 0x7100_001f | (shift as u32) << 22 | imm << 10 | gpr(*a) << 5)
            }
            Inst::CmpZero { wide, a } => self.w(sf(*wide) | 0x7100_001f | gpr(*a) << 5),
            Inst::CmnImm { wide, a, imm } => {
                // adds zr, a, #imm
                let (imm, shift) = shifted_imm(*imm);
                self.w(sf(*wide) | 0x3100_001f | (shift as u32) << 22 | imm << 10 | gpr(*a) << 5)
            }
            Inst::TstImm { wide, a, imm } => {
                let fields = bitmask(*imm, *wide).expect("a bitmask immediate");
                self.w(sf(*wide) | 0x7200_001f | fields << 10 | gpr(*a) << 5)
            }
            Inst::Tst { wide, a, b, not } => {
                self.w(sf(*wide) | 0x6a00_001f | (*not as u32) << 21 | gpr(*b) << 16 | gpr(*a) << 5)
            }
            Inst::Ccmp { cond, wide, a, b, nzcv } => {
                self.w(sf(*wide) | 0x7a40_0000 | gpr(*b) << 16 | (*cond as u32) << 12 | gpr(*a) << 5 | *nzcv as u32)
            }
            Inst::CcmpImm { cond, wide, neg, a, imm, nzcv } => {
                let op = if *neg { 0x3a40_0800 } else { 0x7a40_0800 };
                let imm = (*imm as u32 & 31) << 16;
                self.w(sf(*wide) | op | imm | (*cond as u32) << 12 | gpr(*a) << 5 | *nzcv as u32)
            }
            Inst::FCcmp { cond, double, a, b, nzcv } => self.w(0x1e20_0400
                | ftype(*double)
                | fpr(*b) << 16
                | (*cond as u32) << 12
                | fpr(*a) << 5
                | *nzcv as u32),
            Inst::Cset { cond, dst } => self.w(csinc(false, gpr(*dst), ZR as u32, ZR as u32, cond.invert())),
            Inst::Csel { cond, wide, dst, a, b } => {
                self.w(sf(*wide) | 0x1a80_0000 | gpr(*b) << 16 | (*cond as u32) << 12 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::Csx { op, cond, wide, dst, a, b } => {
                let op = match op {
                    Csx::Inc => 0x1a80_0400,
                    Csx::Inv => 0x5a80_0000,
                    Csx::Neg => 0x5a80_0400,
                };
                self.w(sf(*wide) | op | gpr(*b) << 16 | (*cond as u32) << 12 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::TrapIfZero { wide, src } => {
                // cbnz src, over the brk
                self.w(sf(*wide) | 0x3500_0000 | 2 << 5 | gpr(*src));
                self.w(BRK);
            }
            Inst::Load { m, dst, base, index, off } => {
                self.mem_at(*m, true, Asm::reg_num(*dst), gpr(*base), *index, *off)
            }
            Inst::Store { m, src, base, index, off } => {
                self.mem_at(*m, false, Asm::reg_num(*src), gpr(*base), *index, *off)
            }
            Inst::Volatile { store, m, reg, base } => self.mem_at(*m, !*store, Asm::reg_num(*reg), gpr(*base), None, 0),
            Inst::LoadPair { m, a, b, base, off } => {
                self.w(mem_pair(*m, true, Asm::reg_num(*a), Asm::reg_num(*b), gpr(*base), *off))
            }
            Inst::StorePair { m, a, b, base, off } => {
                self.w(mem_pair(*m, false, Asm::reg_num(*a), Asm::reg_num(*b), gpr(*base), *off))
            }
            Inst::LoadWb { m, dst, base, off, pre } => {
                self.w(mem_wb(*m, true, Asm::reg_num(*dst), gpr(*base), *off, *pre))
            }
            Inst::StoreWb { m, src, base, off, pre } => {
                self.w(mem_wb(*m, false, Asm::reg_num(*src), gpr(*base), *off, *pre))
            }
            Inst::Merged => {}
            Inst::LogicImm { op, wide, dst, a, imm } => {
                let base = match op {
                    AluOp::And => 0x1200_0000,
                    AluOp::Orr => 0x3200_0000,
                    _ => 0x5200_0000,
                };
                let fields = bitmask(*imm, *wide).expect("a bitmask immediate");
                self.w(sf(*wide) | base | fields << 10 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::MAdd { sub, wide, dst, a, b, c } => {
                let op = if *sub { 0x1b00_8000 } else { 0x1b00_0000 };
                self.w(sf(*wide) | op | gpr(*b) << 16 | gpr(*c) << 10 | gpr(*a) << 5 | gpr(*dst))
            }
            Inst::FMovImm { double, dst, imm8: Some(k) } => {
                self.w(0x1e20_1000 | ftype(*double) | (*k as u32) << 13 | fpr(*dst))
            }
            Inst::FMovImm { dst, imm8: None, .. } => self.w(0x2f00_e400 | fpr(*dst)),
            Inst::AddrFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it.
                let Place { round, bias, .. } = frame.slot_places[*i as usize];
                let (base, off) = frame.place(FrameRef::Slot(*i));
                let (d, off, k) = (gpr(*dst), off + bias as i64, round.trailing_zeros());
                self.add_any(off < 0, d, base as u32, off.unsigned_abs());
                self.w(bfm(false, true, d, d, k, 63)); // lsr d, d, #k
                self.w(bfm(false, true, d, d, 64 - k, 63 - k)); // lsl d, d, #k
            }
            Inst::AddrFrame { dst, at } => {
                let (base, off) = frame.place(*at);
                self.add_any(off < 0, gpr(*dst), base as u32, off.unsigned_abs())
            }
            Inst::AddrArgs { dst } => {
                let (base, off) = frame.arguments();
                self.add_any(false, gpr(*dst), base, off as u64)
            }
            Inst::StackAlloc { size, align, dst } => {
                let (n, d) = (gpr(*size), gpr(*dst));
                // The size rounded to 16, with room to align above 16.
                let extra = (*align).max(16) as u64 - 16;
                self.add_any(false, n, n, 15 + extra);
                self.w(bfm(false, true, n, n, 4, 63)); // lsr n, n, #4
                self.w(bfm(false, true, n, n, 60, 59)); // lsl n, n, #4
                // Windows, which alone has one epilogue.
                let windows = frame.epilogue.is_some();
                if windows {
                    self.probe_down(n);
                }
                self.w(add_ext(true, SP as u32, SP as u32, n)); // sub sp, sp, n
                if windows {
                    // A call writes nothing at sp here: a function called
                    // next, whose frame of less than a page is not read
                    // first, may touch no more than the page below this.
                    self.w(mem_scaled(Mem::X, true, ZR as u32, SP as u32, 0)); // ldr xzr, [sp]
                }
                self.add_any(false, d, SP as u32, frame.outgoing as u64);
                if *align > 16 {
                    let k = align.trailing_zeros();
                    self.add_any(false, d, d, *align as u64 - 1);
                    self.w(bfm(false, true, d, d, k, 63)); // lsr d, d, #k
                    self.w(bfm(false, true, d, d, 64 - k, 63 - k)); // lsl d, d, #k
                }
            }
            // mov dst, sp; mov sp, src.
            Inst::ReadSp { dst } => self.w(add_imm(true, false, gpr(*dst), SP as u32, 0, false)),
            Inst::WriteSp { src } => self.w(add_imm(true, false, SP as u32, gpr(*src), 0, false)),
            Inst::LoadFrame { float, dst, at } => {
                let (base, off) = frame.place(*at);
                self.mem(if *float { Mem::D } else { Mem::X }, true, Asm::reg_num(*dst), base as u32, off)
            }
            Inst::StoreFrame { float, src, at } => {
                let (base, off) = frame.place(*at);
                self.mem(if *float { Mem::D } else { Mem::X }, false, Asm::reg_num(*src), base as u32, off)
            }
            Inst::LoadFrameV { dst, at } => {
                let (base, off) = frame.place(*at);
                self.mem(Mem::Q, true, fpr(*dst), base as u32, off)
            }
            Inst::StoreFrameV { src, at } => {
                let (base, off) = frame.place(*at);
                self.mem(Mem::Q, false, fpr(*src), base as u32, off)
            }
            Inst::MovV { dst, src } => {
                if dst != src {
                    self.w(0x4ea0_1c00 | fpr(*src) << 16 | fpr(*src) << 5 | fpr(*dst))
                }
            }
            Inst::Neon3 { word, dst, a, b } => self.w(word | fpr(*b) << 16 | fpr(*a) << 5 | fpr(*dst)),
            Inst::Neon2 { word, dst, src } => self.w(word | Asm::reg_num(*src) << 5 | Asm::reg_num(*dst)),
            Inst::NeonTied { word, dst, src, b } => {
                let rm = b.map_or(0, |b| fpr(b) << 16);
                self.w(word | rm | Asm::reg_num(*src) << 5 | fpr(*dst))
            }
            Inst::VSplatBit { ones, dst } => self.w(if *ones { 0x6f07_e7e0 } else { 0x6f00_e400 } | fpr(*dst)),
            Inst::LoadArg { m, dst, off } => {
                let (base, at) = frame.arguments();
                self.mem(*m, true, Asm::reg_num(*dst), base, at + *off as i64)
            }
            Inst::StoreArg { m, src, off } => self.mem(*m, false, Asm::reg_num(*src), SP as u32, *off as i64),
            Inst::AddrSym { dst, sym } => {
                let rd = gpr(*dst);
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc {
                    offset: at,
                    kind: RelocKind::A64AdrPage21,
                    symbol: sym.clone(),
                    addend: 0,
                });
                self.w(0x9000_0000 | rd); // adrp rd, sym
                self.relocs.push(CodeReloc {
                    offset: at + 4,
                    kind: RelocKind::A64AddLo12,
                    symbol: sym.clone(),
                    addend: 0,
                });
                self.w(add_imm(true, false, rd, rd, 0, false));
            }
            Inst::AddrGot { dst, sym } => {
                let rd = gpr(*dst);
                let at = self.code.len() as u32;
                let reloc = |offset, kind| CodeReloc { offset, kind, symbol: sym.clone(), addend: 0 };
                self.relocs.push(reloc(at, RelocKind::A64GotPage21));
                self.w(0x9000_0000 | rd); // adrp rd, sym@GOTPAGE
                self.relocs.push(reloc(at + 4, RelocKind::A64GotLo12));
                self.w(mem_scaled(Mem::X, true, rd, rd, 0)); // ldr rd, [rd, sym@GOTPAGEOFF]
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::A64Call26, symbol: sym.clone(), addend: 0 });
                self.w(0x9400_0000); // bl
                self.call_site();
                if ryvex_ir::RETURNS_TWICE.contains(&sym.as_str()) {
                    self.landing();
                }
            }
            Inst::CallReg { target, .. } => {
                self.w(0xd63f_0000 | gpr(*target) << 5); // blr
                self.call_site();
            }
            Inst::Landing => self.landing(),
            Inst::UnwindTo { block } => {
                self.unwind.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Svc { .. } => self.w(SVC0),
            Inst::Asm(a) => {
                let start = self.code.len() as u32;
                if let Some(statement) = &a.statement {
                    // Encoded once already, before the lowering.
                    let slot = |_| unreachable!("an address is in a register");
                    let mut statement = std::borrow::Cow::Borrowed(statement);
                    for &(i, r, _) in &a.free {
                        statement.to_mut().set_register(i, r.num() - if r.num() < V0 { 0 } else { V0 });
                    }
                    let code = if a.labels.is_empty() {
                        statement.encode(start, &slot)
                    } else {
                        self.gotos.encode(&statement, &a.labels, start, &slot)
                    };
                    let code = code.expect("a statement that was checked");
                    self.code.extend_from_slice(&code.bytes);
                    self.relocs.extend(code.relocs.into_iter().map(|r| CodeReloc { offset: start + r.offset, ..r }));
                }
            }
            Inst::B { target } => {
                if next_block != Some(*target) {
                    self.branch(0x1400_0000, *target, None, false)
                }
            }
            Inst::TableAddr { dst, table } => {
                let k = self.conds;
                self.conds += 1;
                let long = self.long.get(k).copied().unwrap_or(false);
                self.table_refs.push(TableRef { at: self.code.len(), table: *table, branch: k, long });
                self.w(0x1000_0000 | gpr(*dst));
                if long {
                    self.w(add_imm(true, false, gpr(*dst), gpr(*dst), 0, true));
                    self.w(add_imm(true, false, gpr(*dst), gpr(*dst), 0, false));
                }
            }
            Inst::TableLoad { dst, base, index, wide } => {
                self.w(if *wide { 0xb8a0_7800 } else { 0xb8a0_5800 } | gpr(*index) << 16 | gpr(*base) << 5 | gpr(*dst))
            }
            Inst::TableBr { to, table, targets } => {
                self.w(0xd61f_0000 | gpr(*to) << 5);
                self.tables.entry(*table).or_insert_with(|| targets.clone());
            }
            Inst::BCond { cond, target } => {
                self.cond_branch(0x5400_0000 | *cond as u32, 0x5400_0000 | cond.invert() as u32, *target, false)
            }
            Inst::Cb { nonzero, wide, src, bit: None, target } => {
                let word = |nonzero| sf(*wide) | if nonzero { 0x3500_0000 } else { 0x3400_0000 } | gpr(*src);
                self.cond_branch(word(*nonzero), word(!*nonzero), *target, false)
            }
            Inst::Cb { nonzero, src, bit: Some(bit), target, .. } => {
                let (b5, b40) = ((*bit as u32) >> 5, (*bit as u32) & 31);
                let word = |nonzero| b5 << 31 | if nonzero { 0x3700_0000 } else { 0x3600_0000 } | b40 << 19 | gpr(*src);
                self.cond_branch(word(*nonzero), word(!*nonzero), *target, true)
            }
            Inst::Ret { to, .. } => match frame.epilogue {
                Some(epilogue) => {
                    if next_block != Some(epilogue) {
                        self.branch(0x1400_0000, epilogue, None, false)
                    }
                }
                None => {
                    self.epilogue(frame);
                    match to {
                        None => self.w(RET),
                        Some(Sibling::Symbol(sym)) => {
                            let (offset, symbol) = (self.code.len() as u32, sym.clone());
                            self.relocs.push(CodeReloc { offset, kind: RelocKind::A64Call26, symbol, addend: 0 });
                            self.w(0x1400_0000); // b
                        }
                        Some(Sibling::Register(r)) => self.w(0xd61f_0000 | gpr(*r) << 5), // br
                    }
                }
            },
            Inst::Brk => self.w(BRK),
            Inst::End => {}
            Inst::FastFail { .. } => self.w(BRK | 0xf003 << 5),
            Inst::SetJmp => {
                self.w(0xf900_003d); // str x29, [x1]
                self.w(0x1000_00c0); // adr x0, the last instruction
                self.w(0xf900_0420); // str x0, [x1, #8]
                self.w(0x9100_03e0); // mov x0, sp
                self.w(0xf900_0820); // str x0, [x1, #16]
                self.w(0x5280_0000); // mov w0, #0
                self.w(0x1400_0002 + u32::from(self.protection.branch)); // b, after the next
                self.landing();
                self.w(0x5280_0020); // mov w0, #1
            }
            Inst::LongJmp => {
                self.w(0xf940_003d); // ldr x29, [x1]
                self.w(0xf940_0420); // ldr x0, [x1, #8]
                self.w(0xf940_0821); // ldr x1, [x1, #16]
                self.w(0x9100_003f); // mov sp, x1
                self.w(0xd61f_0000); // br x0
            }
            Inst::MovF { dst, src } => {
                if dst != src {
                    self.w(0x1e60_4000 | fpr(*src) << 5 | fpr(*dst))
                }
            }
            Inst::MovHigh { dst, src } => self.w(0x5e18_0400 | fpr(*src) << 5 | fpr(*dst)),
            Inst::InsHigh { dst, src } => self.w(0x6e18_0400 | fpr(*src) << 5 | fpr(*dst)),
            Inst::FAlu { op, double, dst, a, b } => {
                let opc = match op {
                    FOp::Mul => 0x0800,
                    FOp::Div => 0x1800,
                    FOp::Add => 0x2800,
                    FOp::Sub => 0x3800,
                };
                self.w(0x1e20_0000 | ftype(*double) | opc | fpr(*b) << 16 | fpr(*a) << 5 | fpr(*dst))
            }
            Inst::FMadd { word, double, dst, a, b, c } => {
                self.w(word | ftype(*double) | fpr(*b) << 16 | fpr(*c) << 10 | fpr(*a) << 5 | fpr(*dst))
            }
            Inst::FNeg { double, dst, src } => self.w(0x1e21_4000 | ftype(*double) | fpr(*src) << 5 | fpr(*dst)),
            Inst::FSqrt { double, dst, src } => self.w(0x1e21_c000 | ftype(*double) | fpr(*src) << 5 | fpr(*dst)),
            Inst::FRint { word, double, dst, src } => self.w(word | ftype(*double) | fpr(*src) << 5 | fpr(*dst)),
            Inst::FCmp { double, a, b } => self.w(0x1e20_2000 | ftype(*double) | fpr(*b) << 16 | fpr(*a) << 5),
            Inst::FCsel { cond, double, dst, a, b } => {
                self.w(0x1e20_0c00 | ftype(*double) | fpr(*b) << 16 | (*cond as u32) << 12 | fpr(*a) << 5 | fpr(*dst))
            }
            Inst::FMovFromInt { double, dst, src } => {
                let op = if *double { 0x9e67_0000 } else { 0x1e27_0000 };
                self.w(op | gpr(*src) << 5 | fpr(*dst))
            }
            Inst::FMovToInt { double, dst, src } => {
                let op = if *double { 0x9e66_0000 } else { 0x1e26_0000 };
                self.w(op | fpr(*src) << 5 | gpr(*dst))
            }
            Inst::IntToF { signed, wide, double, dst, src } => {
                let op = if *signed { 0x1e22_0000 } else { 0x1e23_0000 };
                self.w(sf(*wide) | op | ftype(*double) | gpr(*src) << 5 | fpr(*dst))
            }
            Inst::FToInt { signed, wide, double, dst, src } => {
                let op = if *signed { 0x1e38_0000 } else { 0x1e39_0000 };
                self.w(sf(*wide) | op | ftype(*double) | fpr(*src) << 5 | gpr(*dst))
            }
            Inst::FCvt { to_double, dst, src } => {
                let op = if *to_double { 0x1e22_c000 } else { 0x1e62_4000 };
                self.w(op | fpr(*src) << 5 | fpr(*dst))
            }
        }
    }

    /// Patches the branches once every block has its place; if a
    /// conditional branch does not reach its block, gives [`Asm::long`] for
    /// the function to be written again, with that branch long too, and
    /// patches nothing. A `b` reaches ±128 MiB: a function as large is
    /// refused.
    /// The tables of branches are written after the code.
    pub fn finish(&mut self) -> std::result::Result<(), Far> {
        let rel = |f: &Fixup| (self.block_at[f.block] as i64 - f.at as i64) >> 2;
        let reach = |f: &Fixup| if f.tb { 1 << 13 } else { 1 << 18 };
        let mut far: Vec<usize> =
            (self.fixups.iter()).filter_map(|f| f.cond.filter(|_| !(-reach(f)..reach(f)).contains(&rel(f)))).collect();
        // Where the tables go, one after the other.
        let mut end = self.code.len();
        let tables: BTreeMap<usize, usize> = (self.tables.iter())
            .map(|(&number, blocks)| {
                let start = end;
                end += 4 * blocks.len();
                (number, start)
            })
            .collect();
        far.extend(self.table_refs.iter().filter(|r| !r.long && tables[&r.table] - r.at >= 1 << 20).map(|r| r.branch));
        if !far.is_empty() {
            let mut long = self.long.clone();
            long.resize(self.conds, false);
            for k in far {
                long[k] = true;
            }
            return Err(Far::Branches(long));
        }
        if self.fixups.iter().any(|f| !(-(1 << 25)..1 << 25).contains(&rel(f))) {
            return Err(Far::Function);
        }
        if self.table_refs.iter().any(|r| tables[&r.table] - r.at >= 1 << 24) {
            return Err(Far::Table);
        }
        for f in &self.fixups {
            let w = u32::from_le_bytes(self.code[f.at..f.at + 4].try_into().expect("4 bytes"));
            let w = match f.cond {
                Some(_) if f.tb => w | ((rel(f) as u32) & 0x3fff) << 5,
                Some(_) => w | ((rel(f) as u32) & 0x7_ffff) << 5,
                None => w | (rel(f) as u32) & 0x3ff_ffff,
            };
            self.code[f.at..f.at + 4].copy_from_slice(&w.to_le_bytes());
        }
        for r in std::mem::take(&mut self.table_refs) {
            let rel = (tables[&r.table] - r.at) as u32;
            if r.long {
                self.patch(r.at + 4, (rel >> 12) << 10);
                self.patch(r.at + 8, (rel & 0xfff) << 10);
            } else {
                self.patch(r.at, (rel & 3) << 29 | (rel >> 2) << 5);
            }
        }
        for (number, blocks) in std::mem::take(&mut self.tables) {
            for &b in blocks.iter() {
                self.w((self.block_at[b] as i64 - tables[&number] as i64) as i32 as u32);
            }
        }
        Ok(())
    }
}

/// The address of a table of branches, to patch once it has its place.
struct TableRef {
    at: usize,
    table: usize,
    /// Its number among the conditional branches, for [`Asm::long`].
    branch: usize,
    long: bool,
}

/// Why [`Asm::finish`] did not patch the branches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Far {
    /// Some conditional branches do not reach: the function is to be
    /// written again with these long ([`Asm::long`]).
    Branches(Vec<bool>),
    /// A `b` does not reach: a function of 128 MiB or more.
    Function,
    /// The address of a table of branches does not reach: a function of
    /// 16 MiB or more with one.
    Table,
}

impl Far {
    /// The error of a function that no branch reaches across.
    pub fn error(&self, function: &str) -> Error {
        let why = match self {
            Far::Table => "16 MiB or more, across which a table of branches is not reached",
            _ => "128 MiB or more, which a branch does not cross",
        };
        Error(format!("@{function}: a function of {why}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(f: impl FnOnce(&mut Asm)) -> Vec<u32> {
        let mut a = Asm::new(0);
        f(&mut a);
        a.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    fn one(inst: Inst) -> Vec<u32> {
        words(|a| a.emit(&inst, &Frame::empty(), None))
    }

    #[test]
    fn fixed_words() {
        assert_eq!(RET, 0xd65f03c0);
        assert_eq!(NOP, 0xd503201f);
        assert_eq!(one(Inst::Brk), [0xd4200000]);
        assert_eq!(one(Inst::FastFail { code: Reg::phys(X0) }), [0xd43e0060]);
        // mov x29, sp
        assert_eq!(add_imm(true, false, 29, 31, 0, false), 0x910003fd);
        // stp x29, x30, [sp, #-16]! / ldp x29, x30, [sp], #16
        assert_eq!(PUSH_FP_LR, 0xa9bf7bfd);
        assert_eq!(POP_FP_LR, 0xa8c17bfd);
    }

    #[test]
    fn data_processing() {
        let (x, v) = (Reg::phys, |n: u8| Reg::phys(V0 + n));
        // add x0, x1, x2
        assert_eq!(one(Inst::Alu { op: AluOp::Add, wide: true, dst: x(0), a: x(1), b: x(2) }), [0x8b020020]);
        // mul w0, w1, w2
        assert_eq!(one(Inst::Alu { op: AluOp::Mul, wide: false, dst: x(0), a: x(1), b: x(2) }), [0x1b027c20]);
        // sdiv x0, x1, x2
        assert_eq!(one(Inst::Alu { op: AluOp::SDiv, wide: true, dst: x(0), a: x(1), b: x(2) }), [0x9ac20c20]);
        // umulh x0, x1, x2 / smulh x3, x4, x5
        assert_eq!(one(Inst::Alu { op: AluOp::UMulH, wide: true, dst: x(0), a: x(1), b: x(2) }), [0x9bc27c20]);
        assert_eq!(one(Inst::Alu { op: AluOp::SMulH, wide: true, dst: x(3), a: x(4), b: x(5) }), [0x9b457c83]);
        // umull x0, w1, w2 / smull x0, w1, w2
        assert_eq!(one(Inst::Alu { op: AluOp::UMull, wide: true, dst: x(0), a: x(1), b: x(2) }), [0x9ba27c20]);
        assert_eq!(one(Inst::Alu { op: AluOp::SMull, wide: true, dst: x(0), a: x(1), b: x(2) }), [0x9b227c20]);
        // add x0, x1, x2, lsl #3 / sub w3, w4, w5, lsl #2
        let shifted = |op, wide, [d, a, b]: [u8; 3], kind, shift| {
            one(Inst::AluShift { op, wide, dst: x(d), a: x(a), b: x(b), kind, shift })
        };
        assert_eq!(shifted(AluOp::Add, true, [0, 1, 2], Shift::Lsl, 3), [0x8b020c20]);
        assert_eq!(shifted(AluOp::Sub, false, [3, 4, 5], Shift::Lsl, 2), [0x4b050883]);
        // eor w0, w1, w2, lsr #24 / orr x3, x4, x5, lsl #8 / and w6, w7, w8,
        // asr #3 / add x9, x10, x11, lsr #32, as clang encodes them
        assert_eq!(shifted(AluOp::Eor, false, [0, 1, 2], Shift::Lsr, 24), [0x4a426020]);
        assert_eq!(shifted(AluOp::Orr, true, [3, 4, 5], Shift::Lsl, 8), [0xaa052083]);
        assert_eq!(shifted(AluOp::And, false, [6, 7, 8], Shift::Asr, 3), [0x0a880ce6]);
        assert_eq!(shifted(AluOp::Add, true, [9, 10, 11], Shift::Lsr, 32), [0x8b4b8149]);
        // add x0, x1, w2, sxtw #2 / sub x3, x4, w5, uxtb / add w6, w7, w8,
        // uxth #4 / sub x9, x10, w11, sxth #1 / add x0, x1, w2, uxtw
        let ext = |sub, wide, [d, a, b]: [u8; 3], signed, from, shift| {
            one(Inst::AluExt { sub, wide, dst: x(d), a: x(a), b: x(b), signed, from, shift })
        };
        assert_eq!(ext(false, true, [0, 1, 2], true, 32, 2), [0x8b22c820]);
        assert_eq!(ext(true, true, [3, 4, 5], false, 8, 0), [0xcb250083]);
        assert_eq!(ext(false, false, [6, 7, 8], false, 16, 4), [0x0b2830e6]);
        assert_eq!(ext(true, true, [9, 10, 11], true, 16, 1), [0xcb2ba549]);
        assert_eq!(ext(false, true, [0, 1, 2], false, 32, 0), [0x8b224020]);
        // str xzr, [x1, #8] / strh wzr, [x2]
        assert_eq!(one(Inst::Store { m: Mem::X, src: x(ZR), base: x(1), index: None, off: 8 }), [0xf900043f]);
        assert_eq!(one(Inst::Store { m: Mem::H, src: x(ZR), base: x(2), index: None, off: 0 }), [0x7900005f]);
        // With an index, as llvm-mc encodes them: strb w24, [x10, x12] /
        // ldrb w12, [x10, x27] / str x3, [x1, x2, lsl #3] / ldr x3, [x1, x2]
        // / ldr w5, [sp, x7, lsl #2] / strh wzr, [x2, x9, lsl #1] /
        // ldr d1, [x0, x5, lsl #3] / str s2, [x4, x6]
        let load = |m, dst, base, i, scale| {
            one(Inst::Load { m, dst, base: x(base), index: Some(Index { reg: x(i), scale, sxtw: false }), off: 0 })
        };
        let store = |m, src, base, i, scale| {
            one(Inst::Store { m, src, base: x(base), index: Some(Index { reg: x(i), scale, sxtw: false }), off: 0 })
        };
        assert_eq!(store(Mem::B, x(24), 10, 12, 1), [0x382c6958]);
        assert_eq!(load(Mem::B, x(12), 10, 27, 1), [0x387b694c]);
        assert_eq!(store(Mem::X, x(3), 1, 2, 8), [0xf8227823]);
        assert_eq!(load(Mem::X, x(3), 1, 2, 1), [0xf8626823]);
        assert_eq!(load(Mem::W, x(5), SP, 7, 4), [0xb8677be5]);
        assert_eq!(store(Mem::H, x(ZR), 2, 9, 2), [0x7829785f]);
        assert_eq!(load(Mem::D, x(V0 + 1), 0, 5, 8), [0xfc657801]);
        assert_eq!(store(Mem::S, x(V0 + 2), 4, 6, 1), [0xbc266882]);
        // mov x0, x1
        assert_eq!(one(Inst::Mov { wide: true, dst: x(0), src: x(1) }), [0xaa0103e0]);
        // cmp x0, x1
        assert_eq!(one(Inst::Cmp { wide: true, a: x(0), b: x(1) }), [0xeb01001f]);
        // cset w0, eq
        assert_eq!(one(Inst::Cset { cond: Cond::Eq, dst: x(0) }), [0x1a9f17e0]);
        // ccmp x1, x2, #4, ne / ccmp w1, #5, #0, lt / ccmn x3, #7, #2, ge
        assert_eq!(one(Inst::Ccmp { cond: Cond::Ne, wide: true, a: x(1), b: x(2), nzcv: 4 }), [0xfa421024]);
        let ccmp = |cond, wide, neg, a, imm, nzcv| one(Inst::CcmpImm { cond, wide, neg, a: x(a), imm, nzcv });
        assert_eq!(ccmp(Cond::Lt, false, false, 1, 5, 0), [0x7a45b820]);
        assert_eq!(ccmp(Cond::Ge, true, true, 3, 7, 2), [0xba47a862]);
        // fccmp d1, d2, #8, eq / fccmp s1, s2, #0, mi
        assert_eq!(one(Inst::FCcmp { cond: Cond::Eq, double: true, a: v(1), b: v(2), nzcv: 8 }), [0x1e620428]);
        assert_eq!(one(Inst::FCcmp { cond: Cond::Mi, double: false, a: v(1), b: v(2), nzcv: 0 }), [0x1e224420]);
        // csinc w0, w1, w2, ne / csinv x0, x1, x2, eq / csneg w3, w4, w5, lt
        let csx = |op, cond, wide, d, a, b| one(Inst::Csx { op, cond, wide, dst: x(d), a: x(a), b: x(b) });
        assert_eq!(csx(Csx::Inc, Cond::Ne, false, 0, 1, 2), [0x1a821420]);
        assert_eq!(csx(Csx::Inv, Cond::Eq, true, 0, 1, 2), [0xda820020]);
        assert_eq!(csx(Csx::Neg, Cond::Lt, false, 3, 4, 5), [0x5a85b483]);
        // csel x0, x1, xzr, ne
        assert_eq!(one(Inst::Csel { cond: Cond::Ne, wide: true, dst: x(0), a: x(1), b: x(ZR) }), [0x9a9f1020]);
        // tst w9, #1 / tst x3, #0x100000000
        assert_eq!(one(Inst::TstImm { wide: false, a: x(9), imm: 1 }), [0x7200013f]);
        assert_eq!(one(Inst::TstImm { wide: true, a: x(3), imm: 1 << 32 }), [0xf260007f]);
        assert_eq!(one(Inst::TstImm { wide: false, a: x(9), imm: 0xff0 }), [0x721c1d3f]);
        assert_eq!(one(Inst::Tst { wide: false, a: x(9), b: x(10), not: false }), [0x6a0a013f]);
        // bics wzr, w0, w1
        assert_eq!(one(Inst::Tst { wide: false, a: x(0), b: x(1), not: true }), [0x6a21001f]);
        assert_eq!(one(Inst::Tst { wide: true, a: x(3), b: x(28), not: false }), [0xea1c007f]);
        // cmn w1, #5 / cmn x1, #5, lsl #12
        assert_eq!(one(Inst::CmnImm { wide: false, a: x(1), imm: 5 }), [0x3100143f]);
        assert_eq!(one(Inst::CmnImm { wide: true, a: x(1), imm: 5 << 12 }), [0xb140143f]);
        // The flags that make each condition hold, and fail.
        for c in 0..14u8 {
            let cond = [Cond::Eq, Cond::Ne, Cond::Hs, Cond::Lo, Cond::Mi, Cond::Pl, Cond::Vs]
                .into_iter()
                .chain([Cond::Vc, Cond::Hi, Cond::Ls, Cond::Ge, Cond::Lt, Cond::Gt, Cond::Le])
                .nth(c as usize)
                .unwrap();
            assert_ne!(nzcv(cond, true), nzcv(cond, false));
            assert_eq!(nzcv(cond, true), nzcv(cond.invert(), false));
        }
        assert_eq!((nzcv(Cond::Eq, true), nzcv(Cond::Eq, false)), (4, 0));
        // uxtb w0, w1 / sxtw x0, w1
        assert_eq!(one(Inst::Bfm { signed: false, wide: false, dst: x(0), src: x(1), immr: 0, imms: 7 }), [0x53001c20]);
        assert_eq!(one(Inst::Bfm { signed: true, wide: true, dst: x(0), src: x(1), immr: 0, imms: 31 }), [0x93407c20]);
        // ror w0, w1, #25; ror x0, x1, #51
        assert_eq!(one(Inst::Ror { wide: false, dst: x(0), src: x(1), imm: 25 }), [0x13816420]);
        assert_eq!(one(Inst::Ror { wide: true, dst: x(0), src: x(1), imm: 51 }), [0x93c1cc20]);
        // ror w0, w1, w2; ror x9, x10, x11; bic w0, w1, w2; orn x3, x4, x5; eon x6, x7, x8
        let alu = |op, wide, d, a, b| one(Inst::Alu { op, wide, dst: x(d), a: x(a), b: x(b) });
        assert_eq!(alu(AluOp::Ror, false, 0, 1, 2), [0x1ac22c20]);
        assert_eq!(alu(AluOp::Ror, true, 9, 10, 11), [0x9acb2d49]);
        assert_eq!(alu(AluOp::Bic, false, 0, 1, 2), [0x0a220020]);
        assert_eq!(alu(AluOp::Orn, true, 3, 4, 5), [0xaa250083]);
        assert_eq!(alu(AluOp::Eon, true, 6, 7, 8), [0xca2800e6]);
        // fadd d0, d1, d2
        assert_eq!(one(Inst::FAlu { op: FOp::Add, double: true, dst: v(0), a: v(1), b: v(2) }), [0x1e622820]);
        // fmadd d0, d1, d2, d3 / fmsub s4, s5, s6, s7 / fnmsub d8, d9, d10, d11 / fnmadd s1, s2, s3, s4
        let fma = |(np, nc), double, d, a, b, c| {
            one(Inst::FMadd { word: fmadd(np, nc), double, dst: v(d), a: v(a), b: v(b), c: v(c) })
        };
        assert_eq!(fma((false, false), true, 0, 1, 2, 3), [0x1f420c20]);
        assert_eq!(fma((true, false), false, 4, 5, 6, 7), [0x1f069ca4]);
        assert_eq!(fma((false, true), true, 8, 9, 10, 11), [0x1f6aad28]);
        assert_eq!(fma((true, true), false, 1, 2, 3, 4), [0x1f231041]);
        // fcvt d0, s1
        assert_eq!(one(Inst::FCvt { to_double: true, dst: v(0), src: v(1) }), [0x1e22c020]);
        // fmov d0, x1
        assert_eq!(one(Inst::FMovFromInt { double: true, dst: v(0), src: x(1) }), [0x9e670020]);
        // scvtf d0, x1
        assert_eq!(one(Inst::IntToF { signed: true, wide: true, double: true, dst: v(0), src: x(1) }), [0x9e620020]);
        // fcvtzs w0, d1
        assert_eq!(one(Inst::FToInt { signed: true, wide: false, double: true, dst: x(0), src: v(1) }), [0x1e780020]);
    }

    #[test]
    fn memory() {
        // ldr x0, [x1, #8] / ldrb w0, [x1] / str w0, [sp, #4]
        assert_eq!(mem_scaled(Mem::X, true, 0, 1, 1), 0xf9400420);
        assert_eq!(mem_scaled(Mem::B, true, 0, 1, 0), 0x39400020);
        assert_eq!(mem_scaled(Mem::W, false, 0, 31, 1), 0xb90007e0);
        // ldr x0, [x1, x2]
        assert_eq!(mem_reg(Mem::X, true, 0, 1, 2), 0xf8626820);
        // ldur x0, [x1, #-8]
        assert_eq!(mem_unscaled(Mem::X, true, 0, 1, -8), 0xf85f8020);
    }

    /// A conditional branch that does not reach its block (±1 MiB) is
    /// written again as the inverse branch over a `b`.
    #[test]
    fn far_conditional_branches() {
        let frame = Frame::empty();
        let body = |a: &mut Asm| {
            a.emit(&Inst::BCond { cond: Cond::Eq, target: 1 }, &frame, None);
            a.emit(&Inst::Cb { nonzero: false, wide: true, src: Reg::phys(3), bit: None, target: 1 }, &frame, None);
            a.emit(&Inst::BCond { cond: Cond::Lt, target: 0 }, &frame, None);
            for _ in 0..1 << 18 {
                a.w(NOP);
            }
            a.block_at[1] = a.code.len();
        };
        let mut a = Asm::new(2);
        body(&mut a);
        let Err(Far::Branches(long)) = a.finish() else { panic!("a branch of 1 MiB") };
        assert_eq!(long, [true, true, false]);
        let mut a = Asm::new(2);
        a.long = long;
        body(&mut a);
        a.finish().unwrap();
        let word = |i: usize| u32::from_le_bytes(a.code[4 * i..4 * i + 4].try_into().unwrap());
        let end = a.block_at[1] as u32 / 4;
        // b.ne over `b`; cbnz x3 over `b`; b.lt to the start.
        assert_eq!((word(0), word(1)), (0x5400_0041, 0x1400_0000 | (end - 1)));
        assert_eq!((word(2), word(3)), (0xb500_0043, 0x1400_0000 | (end - 3)));
        assert_eq!(word(4), 0x5400_0000 | Cond::Lt as u32 | (-4i32 as u32 & 0x7_ffff) << 5);
    }

    /// A table of branches is after the code, each entry the distance of a
    /// block from the table; its address takes three instructions where
    /// `adr` does not reach it, and a function that it takes more to cross is
    /// refused.
    #[test]
    fn tables_of_branches() {
        let frame = Frame::empty();
        let body = |a: &mut Asm, fill: usize| {
            let (x1, x2, x3) = (Reg::phys(1), Reg::phys(2), Reg::phys(3));
            a.emit(&Inst::TableAddr { dst: x2, table: 0 }, &frame, None);
            a.emit(&Inst::TableLoad { dst: x3, base: x2, index: x1, wide: fill == 1 }, &frame, None);
            a.emit(&Inst::TableBr { to: x3, table: 0, targets: [0, 1, 0].into() }, &frame, None);
            a.block_at[1] = a.code.len();
            for _ in 0..fill {
                a.w(NOP);
            }
        };
        let word = |a: &Asm, at: usize| u32::from_le_bytes(a.code[at..at + 4].try_into().unwrap());
        let mut a = Asm::new(2);
        body(&mut a, 1);
        a.finish().unwrap();
        // adr x2, #16; ldrsw x3, [x2, x1, lsl #2]; br x3; nop
        let code: Vec<u32> = (0..4).map(|i| word(&a, 4 * i)).collect();
        assert_eq!(code, [0x1000_0082, 0xb8a1_7843, 0xd61f_0060, NOP]);
        let table: Vec<i32> = (4..7).map(|i| word(&a, 4 * i) as i32).collect();
        assert_eq!(table, [-16, -4, -16]);
        assert_eq!(a.code.len(), 28);

        let mut a = Asm::new(2);
        body(&mut a, 1 << 18);
        let Err(Far::Branches(long)) = a.finish() else { panic!("a table beyond 1 MiB") };
        assert_eq!(long, [true]);
        let mut a = Asm::new(2);
        a.long = long;
        body(&mut a, 1 << 18);
        let table = a.code.len();
        a.finish().unwrap();
        // adr x2, #0; add x2, x2, #0x100, lsl #12; add x2, x2, #0x14
        assert_eq!(table, 0x10_0014);
        assert_eq!([word(&a, 0), word(&a, 4), word(&a, 8)], [0x1000_0002, 0x9144_0042, 0x9100_5042]);
        assert_eq!(word(&a, table) as i32, -0x10_0014);

        let mut a = Asm::new(2);
        a.long = vec![true];
        body(&mut a, 1 << 22);
        assert_eq!(a.finish(), Err(Far::Table));
    }

    /// The instructions of bitmask immediates, multiplication-additions of
    /// integers, pairs, write-backs, indexes of 32 bits sign-extended,
    /// float immediates and shifted immediates, as llvm-mc encodes them.
    #[test]
    fn immediates_pairs_and_write_backs() {
        let (x, v) = (Reg::phys, |n: u8| Reg::phys(V0 + n));
        let logic = |op, wide, d, a, imm| one(Inst::LogicImm { op, wide, dst: x(d), a: x(a), imm });
        // and w10, w10, #0x1 / and x1, x2, #0xfffffffffffffff8 / orr w3, w4,
        // #0xff00 / eor x5, x6, #0x5555555555555555 / and x7, x8,
        // #0x1ffffffffffffff8
        assert_eq!(logic(AluOp::And, false, 10, 10, 1), [0x1200014a]);
        assert_eq!(logic(AluOp::And, true, 1, 2, !7), [0x927df041]);
        assert_eq!(logic(AluOp::Orr, false, 3, 4, 0xff00), [0x32181c83]);
        assert_eq!(logic(AluOp::Eor, true, 5, 6, 0x5555_5555_5555_5555), [0xd200f0c5]);
        assert_eq!(logic(AluOp::And, true, 7, 8, 0x1fff_ffff_ffff_fff8), [0x927de507]);
        // None for 0, all ones, and what is no rotated run of ones.
        for (imm, wide) in [(0, true), (u64::MAX, true), (0xffff_ffff, false), (5, true), (0x1234, false)] {
            assert_eq!(bitmask(imm, wide), None, "{imm:#x}");
        }
        // madd w0, w1, w2, w3 / msub x4, x5, x6, x7
        assert_eq!(one(Inst::MAdd { sub: false, wide: false, dst: x(0), a: x(1), b: x(2), c: x(3) }), [0x1b020c20]);
        assert_eq!(one(Inst::MAdd { sub: true, wide: true, dst: x(4), a: x(5), b: x(6), c: x(7) }), [0x9b069ca4]);
        // ldp d1, d2, [x3, #-512] / stp x4, x5, [x6, #504] / ldp w7, w8, [x9,
        // #8] / stp s10, s11, [x12, #-4] / ldp q1, q2, [x3, #1008]
        let pair = |load, m, a, b, base, off| {
            one(if load {
                Inst::LoadPair { m, a, b, base: x(base), off }
            } else {
                Inst::StorePair { m, a, b, base: x(base), off }
            })
        };
        assert_eq!(pair(true, Mem::D, v(1), v(2), 3, -512), [0x6d600861]);
        assert_eq!(pair(false, Mem::X, x(4), x(5), 6, 504), [0xa91f94c4]);
        assert_eq!(pair(true, Mem::W, x(7), x(8), 9, 8), [0x29412127]);
        assert_eq!(pair(false, Mem::S, v(10), v(11), 12, -4), [0x2d3fad8a]);
        assert_eq!(pair(true, Mem::Q, v(1), v(2), 3, 1008), [0xad5f8861]);
        assert!(pair_reaches(Mem::X, -512) && pair_reaches(Mem::X, 504) && pair_reaches(Mem::Q, 1008));
        assert!(!pair_reaches(Mem::X, 512) && !pair_reaches(Mem::X, 4) && !pair_reaches(Mem::H, 0));
        // ldr x6, [x5], #8 / str d7, [x8, #-16]! / ldr w1, [x2], #-256 /
        // str q3, [x4], #255
        assert_eq!(one(Inst::LoadWb { m: Mem::X, dst: x(6), base: x(5), off: 8, pre: false }), [0xf84084a6]);
        assert_eq!(one(Inst::StoreWb { m: Mem::D, src: v(7), base: x(8), off: -16, pre: true }), [0xfc1f0d07]);
        assert_eq!(one(Inst::LoadWb { m: Mem::W, dst: x(1), base: x(2), off: -256, pre: false }), [0xb8500441]);
        assert_eq!(one(Inst::StoreWb { m: Mem::Q, src: v(3), base: x(4), off: 255, pre: false }), [0x3c8ff483]);
        // ldr x1, [x2, w3, sxtw #3] / str s4, [x5, w6, sxtw] / ldrb w7,
        // [x8, w9, sxtw]
        let index = |reg, scale| Some(Index { reg: x(reg), scale, sxtw: true });
        assert_eq!(one(Inst::Load { m: Mem::X, dst: x(1), base: x(2), index: index(3, 8), off: 0 }), [0xf863d841]);
        assert_eq!(one(Inst::Store { m: Mem::S, src: v(4), base: x(5), index: index(6, 1), off: 0 }), [0xbc26c8a4]);
        assert_eq!(one(Inst::Load { m: Mem::B, dst: x(7), base: x(8), index: index(9, 1), off: 0 }), [0x3869c907]);
        // fmov d1, #0.5 / fmov s2, #-31.0 / movi d3, #0
        let half = fmov_imm(0.5f64.to_bits(), true);
        let minus31 = fmov_imm((-31.0f32).to_bits() as u64, false);
        assert_eq!(one(Inst::FMovImm { double: true, dst: v(1), imm8: half }), [0x1e6c1001]);
        assert_eq!(one(Inst::FMovImm { double: false, dst: v(2), imm8: minus31 }), [0x1e37f002]);
        assert_eq!(one(Inst::FMovImm { double: true, dst: v(3), imm8: None }), [0x2f00e403]);
        for f in [0.1f64, 33.0, 0.0625 / 2.0, 1e10] {
            assert_eq!(fmov_imm(f.to_bits(), true), None, "{f}");
        }
        // cmp x1, #1, lsl #12 / add w2, w3, #4095, lsl #12 / sub x4, x5, #5,
        // lsl #12
        assert_eq!(one(Inst::CmpImm { wide: true, a: x(1), imm: 0x1000 }), [0xf140043f]);
        assert_eq!(one(Inst::AddImm { sub: false, wide: false, dst: x(2), a: x(3), imm: 0xfff000 }), [0x117ffc62]);
        assert_eq!(one(Inst::AddImm { sub: true, wide: true, dst: x(4), a: x(5), imm: 0x5000 }), [0xd14014a4]);
    }

    /// `tbz` and `tbnz` reach ±32 KiB: beyond, the inverse over a `b`.
    #[test]
    fn tests_of_a_bit() {
        let frame = Frame::empty();
        let body = |a: &mut Asm, gap: usize| {
            a.emit(&Inst::Cb { nonzero: false, wide: false, src: Reg::phys(1), bit: Some(0), target: 1 }, &frame, None);
            a.emit(&Inst::Cb { nonzero: true, wide: true, src: Reg::phys(2), bit: Some(63), target: 0 }, &frame, None);
            for _ in 0..gap {
                a.w(NOP);
            }
            a.block_at[1] = a.code.len();
        };
        let mut a = Asm::new(2);
        body(&mut a, 0);
        a.finish().unwrap();
        // tbz w1, #0, .+8 / tbnz x2, #63, .-4
        assert_eq!(a.code, [0x36000041u32, 0xb7ffffe2].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>());
        let mut a = Asm::new(2);
        body(&mut a, 1 << 13);
        let Err(Far::Branches(long)) = a.finish() else { panic!("a test of a bit across 32 KiB") };
        assert_eq!(long, [true, false]);
        let mut a = Asm::new(2);
        a.long = long;
        body(&mut a, 1 << 13);
        a.finish().unwrap();
        let word = |i: usize| u32::from_le_bytes(a.code[4 * i..4 * i + 4].try_into().unwrap());
        // tbnz w1, #0 over the `b`, then `b` to the end.
        assert_eq!((word(0), word(1)), (0x3700_0041, 0x1400_0000 | (a.block_at[1] as u32 / 4 - 1)));
    }

    #[test]
    fn constants() {
        // movz x0, #1 is written in 32 bits: movz w0, #1
        assert_eq!(words(|a| a.mov_imm(0, 1)), [0x52800020]);
        // mov w0, #-1: movn w0, #0
        assert_eq!(words(|a| a.mov_imm(0, 0xffff_ffff)), [0x12800000]);
        // mov x0, #-2: movn x0, #1
        assert_eq!(words(|a| a.mov_imm(0, u64::MAX - 1)), [0x92800020]);
        // 0x1234_0000_5678: movz x0, #0x5678; movk x0, #0x1234, lsl #32
        assert_eq!(words(|a| a.mov_imm(0, 0x1234_0000_5678)), [0xd28acf00, 0xf2c24680]);
    }
}
