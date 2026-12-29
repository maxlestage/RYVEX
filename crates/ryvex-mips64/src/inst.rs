//! MIPS64 machine instructions (release 2, with the double-float unit), and
//! their encoding.
//!
//! Registers are numbered 0 to 31 for `$0` to `$31` and 32 to 63 for `$f0`
//! to `$f31`. Three integer registers are never given by the allocator:
//! `$at` and `$t8`, the temporaries of pseudo-instructions and far
//! addresses, and `$t9`, which holds the address of a function called
//! through a register, as position-independent callees expect. Neither are
//! the float registers `$f22` and `$f23`, nor `$gp`, which the code never
//! reads or writes. `hi`, `lo` and the condition flag `$fcc0` only live
//! inside one instruction of this module.
//!
//! Every branch and jump is followed by a `nop` in its delay slot.
//!
//! The processor refuses a misaligned load or store (a Linux kernel then
//! emulates it, slowly; `qemu` stops the program). An access is taken to
//! be aligned on its size, as clang takes it, unless the IR says less of
//! its address ([`ryvex_ir::Function::align`]) or only hints it
//! ([`ryvex_ir::Function::hint`], the `memarg` of WebAssembly): those of
//! 2, 4 and 8 bytes are then written for any address, as clang writes
//! them, with `lwl`/`lwr`, `ldl`/`ldr`, their stores or byte by byte,
//! unless the selection knows the address is aligned all the same (a slot
//! of the frame, a data object of the module). Which end of the value each
//! of the two instructions takes is all that the byte order of the target
//! changes here, with the order of the bytes of an instruction word
//! ([`Asm::new`] takes the order).

use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg};
use ryvex_codegen::switches::{End, Tables};
use ryvex_codegen::unwind::{CallSite, Cfi};
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::ByteOrder;
use std::collections::BTreeMap;

pub const ZERO: u8 = 0;
pub const AT: u8 = 1;
pub const V0: u8 = 2;
pub const V1: u8 = 3;
pub const A0: u8 = 4;
pub const A1: u8 = 5;
pub const A2: u8 = 6;
pub const A3: u8 = 7;
pub const A7: u8 = 11;
/// `$12`, the first of the four temporaries of the n64 convention.
pub const T0: u8 = 12;
pub const T1: u8 = 13;
pub const T2: u8 = 14;
pub const T3: u8 = 15;
pub const S0: u8 = 16;
pub const S7: u8 = 23;
pub const T8: u8 = 24;
pub const T9: u8 = 25;
/// The global pointer of position-independent code (`$28`): the address
/// of the global offset table, plus 0x7ff0.
pub const GP: u8 = 28;
pub const SP: u8 = 29;
/// The frame pointer (`$30`).
pub const FP: u8 = 30;
pub const RA: u8 = 31;
pub const F0: u8 = 32;
/// The first float argument.
pub const F12: u8 = F0 + 12;
/// The first float register a callee saves.
pub const F24: u8 = F0 + 24;

/// The second temporary of pseudo-instructions, outside allocation (the
/// first is `$at`).
pub const AT2: u8 = T8;
/// The float temporaries of pseudo-instructions, outside allocation.
pub const FAT: u8 = F0 + 23;
pub const FAT2: u8 = F0 + 22;

/// The integer registers of the first eight arguments, by position.
pub const INT_ARGS: [u8; 8] = [A0, A0 + 1, A0 + 2, A0 + 3, A0 + 4, A0 + 5, A0 + 6, A0 + 7];
/// The float registers of the first eight arguments, by position.
pub const FLOAT_ARGS: [u8; 8] = [F12, F12 + 1, F12 + 2, F12 + 3, F12 + 4, F12 + 5, F12 + 6, F12 + 7];

/// Where integer results go: `$v0` and `$v1` as the convention says, then,
/// for functions of the IR with more, the argument registers.
pub const INT_RESULTS: [u8; 10] = [V0, V1, A0, A0 + 1, A0 + 2, A0 + 3, A0 + 4, A0 + 5, A0 + 6, A0 + 7];
/// Where float results go: `$f0` and `$f2` as the convention says, then
/// `$f1`, `$f3` and the temporaries from `$f4`.
pub const FLOAT_RESULTS: [u8; 12] =
    [F0, F0 + 2, F0 + 1, F0 + 3, F0 + 4, F0 + 5, F0 + 6, F0 + 7, F0 + 8, F0 + 9, F0 + 10, F0 + 11];

/// s0 to s7, f24 to f31 (fp is the frame pointer, saved apart; gp is only
/// written by position-independent code, which saves it first).
pub const CALLEE_SAVED: [u8; 16] = [
    S0,
    S0 + 1,
    S0 + 2,
    S0 + 3,
    S0 + 4,
    S0 + 5,
    S0 + 6,
    S7,
    F24,
    F24 + 1,
    F24 + 2,
    F24 + 3,
    F24 + 4,
    F24 + 5,
    F24 + 6,
    F24 + 7,
];

const fn span(first: u8, last: u8) -> u128 {
    ((1u128 << (last + 1)) - 1) & !((1u128 << first) - 1)
}

/// Registers a call may overwrite: at, v0, v1, a0 to a7, t0 to t3, t8, t9,
/// ra, f0 to f23.
pub const CALLER_SAVED: u128 = span(AT, T3) | span(T8, T9) | span(RA, RA) | span(F0, F0 + 23);

/// Registers the kernel may overwrite in a system call, besides v0: at, v1,
/// a3 (its error flag), `$8` to `$15`, t8 and t9.
pub const SYSCALL_CLOBBERED: u128 = span(AT, AT) | span(V1, V1) | span(A3, T3) | span(T8, T9);

/// Register-register integer operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Addu,
    Daddu,
    Subu,
    Dsubu,
    Slt,
    Sltu,
    And,
    Or,
    Xor,
    Nor,
    /// The shifts take the amount from their second operand.
    Sllv,
    Srlv,
    Srav,
    Dsllv,
    Dsrlv,
    Dsrav,
    /// `mul`: the low 32 bits of the product, sign-extended.
    Mul,
    /// `dmult` then `mflo`: the low 64 bits of the product.
    Dmul,
    /// `mult` or `multu` then `mfhi`: the high 32 bits of the product of
    /// two numbers of 32 bits (sign-extended in their registers), signed or
    /// unsigned, sign-extended.
    Mulh,
    Mulhu,
    /// `dmult` or `dmultu` then `mfhi`: the high 64 bits of the product.
    Dmulh,
    Dmulhu,
}

/// Integer operations with an immediate: 16 signed bits for additions and
/// comparisons, 16 unsigned bits for the logical ones, an amount for shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmOp {
    Addiu,
    Daddiu,
    Slti,
    Sltiu,
    Andi,
    Ori,
    Xori,
    Sll,
    Srl,
    Sra,
    Dsll,
    Dsrl,
    Dsra,
}

impl ImmOp {
    /// The range of the immediate.
    pub fn range(self) -> std::ops::Range<i32> {
        match self {
            ImmOp::Addiu | ImmOp::Daddiu | ImmOp::Slti | ImmOp::Sltiu => -32768..32768,
            ImmOp::Andi | ImmOp::Ori | ImmOp::Xori => 0..65536,
            ImmOp::Sll | ImmOp::Srl | ImmOp::Sra => 0..32,
            ImmOp::Dsll | ImmOp::Dsrl | ImmOp::Dsra => 0..64,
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

/// What a load reads: a byte or two without their sign, four bytes with it,
/// eight bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOp {
    Bu,
    Hu,
    W,
    D,
}

/// What a store writes: 1, 2, 4 or 8 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOp {
    B,
    H,
    W,
    D,
}

/// Branch conditions on two registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq,
    Ne,
    Lt,
    Ge,
    Ltu,
    Geu,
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

/// Float operations on two registers, numbered by their function field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add = 0,
    Sub = 1,
    Mul = 2,
    Div = 3,
}

/// Float comparisons: all false when an operand is NaN, but `Une`, which
/// is then true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatCond {
    Eq,
    Lt,
    Le,
    Une,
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
    /// The immediate is in the range of the operation (see [`ImmOp::range`]).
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
    /// The low `bits` of `src`, sign-extended to 64 bits: 32 bits of any
    /// register, 8 or 16 of one whose bits above them are clear.
    Sext {
        dst: Reg,
        src: Reg,
        bits: u32,
    },
    /// `movz dst, $zero, cond`: clears `dst` when `cond` is zero.
    ZeroIfZero {
        dst: Reg,
        cond: Reg,
    },
    /// Any 64-bit constant, in up to 6 instructions.
    LoadImm {
        dst: Reg,
        imm: u64,
    },
    /// `dst = mem[base + off]`; any offset (far ones through `$at`), and
    /// any address unless `aligned`.
    Load {
        op: LoadOp,
        dst: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
    },
    Store {
        op: StoreOp,
        src: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
    },
    FLoad {
        double: bool,
        dst: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
    },
    FStore {
        double: bool,
        src: Reg,
        base: Reg,
        off: i32,
        aligned: bool,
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
    /// aligned to `align` (16 at least). The frame is addressed from $fp,
    /// which the function keeps.
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `dst = $sp`.
    ReadSp {
        dst: Reg,
    },
    /// `$sp = src`.
    WriteSp {
        src: Reg,
    },
    /// The absolute address of a symbol: `lui`, three `daddiu` and two
    /// shifts; in position-independent code, the entry of its page in the
    /// global offset table (`R_MIPS_GOT_PAGE`) and its offset in the page
    /// (`R_MIPS_GOT_OFST`).
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `ld dst, %got_disp(sym)($gp)`: the address of a symbol read from its
    /// entry of the global offset table (position-independent code).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// `jal`; in position-independent code, `jalr $t9` of the address read
    /// from the global offset table (`R_MIPS_GOT_DISP`).
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `jalr $t9` of the address of a function another module may define,
    /// read from its entry of the global offset table, which the dynamic
    /// linker may fill at the first call (`R_MIPS_CALL16`).
    CallGot {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// `jalr $t9`, the address copied there first.
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
    },
    /// A system call: the number in v0, arguments from a0, the result in v0
    /// (the number of the error, negative, when the kernel refuses).
    Syscall {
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
        b: Reg,
        target: usize,
    },
    /// The epilogue, then `jr $ra`.
    Ret {
        rets: Vec<Reg>,
    },
    /// `break`.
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
    /// `clz` or `dclz`.
    Clz {
        wide: bool,
        dst: Reg,
        src: Reg,
    },
    /// The bytes in the other order: `wsbh` then `rotr` by 16, or `dsbh`
    /// then `dshd`.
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
    /// A copy between float registers, in the format of the value.
    FMov {
        double: bool,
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
    /// `mtc1` / `dmtc1`: bits from an integer register.
    MovIF {
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `mfc1` / `dmfc1`: bits to an integer register (`f32` sign-extended).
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
        double: bool,
        dst: Reg,
        cond: Reg,
        a: Reg,
        b: Reg,
    },
}

impl Inst {
    /// Whether it needs the frame of its function: a place there, the stack
    /// pointer, or the return address kept while a call writes $ra.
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
                | Inst::CallGot { .. }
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
            | Inst::Div { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::AluImm { dst, src, .. }
            | Inst::Mov { dst, src }
            | Inst::Zext { dst, src, .. }
            | Inst::Field { dst, src, .. }
            | Inst::Clear { dst, src, .. }
            | Inst::Sext { dst, src, .. }
            | Inst::FMov { dst, src, .. }
            | Inst::FNeg { dst, src, .. }
            | Inst::Clz { dst, src, .. }
            | Inst::Bswap { dst, src, .. }
            | Inst::FSqrt { dst, src, .. }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::MovIF { dst, src, .. }
            | Inst::MovFI { dst, src, .. }
            | Inst::FToI { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::ZeroIfZero { dst, cond } => {
                f(cond, Use);
                f(dst, UseDef)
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
            Inst::CallSym { args, rets, .. } | Inst::CallGot { args, rets, .. } | Inst::Syscall { args, rets } => {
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
            Inst::TableBase { dst, .. } => f(dst, Def),
            Inst::TableJump { index, base, .. } => {
                f(index, Use);
                f(base, Use)
            }
            Inst::Jump { .. } | Inst::Trap | Inst::ZeroSlot { .. } | Inst::UnwindTo { .. } => {}
            Inst::Landing => {
                f(&mut Reg::phys(A0), Def);
                f(&mut Reg::phys(A1), Def)
            }
            Inst::FSelect { dst, cond, a, b, .. } => {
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
            Inst::Mov { dst, src } | Inst::FMov { dst, src, .. } => Some((*dst, *src)),
            _ => None,
        }
    }

    /// A constant: emitted again where it is read rather than kept in a
    /// register or spilled (its instructions write no other register and
    /// leave the flags, where there are some).
    fn remat(&self) -> Option<Inst> {
        matches!(self, Inst::LoadImm { .. }).then(|| self.clone())
    }

    /// `daddiu`, `ori` or `lui` alone.
    fn remat_single(&self) -> bool {
        let Inst::LoadImm { imm, .. } = *self else { return false };
        let x = imm as i64;
        fits16(x) || (0..65536).contains(&x) || x == x as i32 as i64 && x & 0xffff == 0
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { .. } | Inst::CallGot { .. } | Inst::CallReg { .. } => CALLER_SAVED,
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
    /// Position-independent code ([`ryvex_codegen::pic`]): addresses and
    /// calls go through the global offset table, from `$gp`, which the
    /// prologue computes (`$gp` is then among the registers saved).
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

/// `SPECIAL`: `funct rd, rs, rt`, with a shift amount.
pub fn enc_r(funct: u32, rs: u8, rt: u8, rd: u8, sa: u32) -> u32 {
    (n(rs) << 21) | (n(rt) << 16) | (n(rd) << 11) | ((sa & 31) << 6) | funct
}

/// An operation and 16 bits: `op rt, rs, imm`, or `op rt, imm(rs)`.
pub fn enc_i(op: u32, rs: u8, rt: u8, imm: i32) -> u32 {
    debug_assert!((-32768..65536).contains(&imm), "immediate {imm}");
    (op << 26) | (n(rs) << 21) | (n(rt) << 16) | (imm as u32 & 0xffff)
}

/// A float operation: `funct.fmt fd, fs, ft`.
pub fn enc_f(fmt: u32, ft: u8, fs: u8, fd: u8, funct: u32) -> u32 {
    0x4400_0000 | (fmt << 21) | (n(ft) << 16) | (n(fs) << 11) | (n(fd) << 6) | funct
}

/// The instruction `w`, a branch, with the offset `off` in bytes from the
/// branch itself: 16 bits of words, counted from its delay slot.
pub fn with_offset(w: u32, off: i32) -> u32 {
    debug_assert!(off % 4 == 0, "offset {off}");
    (w & 0xffff_0000) | (((off - 4) >> 2) as u32 & 0xffff)
}

pub const NOP: u32 = 0;
pub const SYSCALL: u32 = 0x0000_000c;
/// `break`: a trap.
pub const BREAK: u32 = 0x0000_000d;

// Function fields of `SPECIAL`.
const SLL: u32 = 0x00;
const SRL: u32 = 0x02;
const SRA: u32 = 0x03;
const SLLV: u32 = 0x04;
const SRLV: u32 = 0x06;
const SRAV: u32 = 0x07;
const JR: u32 = 0x08;
const JALR: u32 = 0x09;
const MOVZ: u32 = 0x0a;
const MOVN: u32 = 0x0b;
const MFHI: u32 = 0x10;
const MFLO: u32 = 0x12;
const DSLLV: u32 = 0x14;
const DSRLV: u32 = 0x16;
const DSRAV: u32 = 0x17;
const DIV: u32 = 0x1a;
const DIVU: u32 = 0x1b;
const MULT: u32 = 0x18;
const MULTU: u32 = 0x19;
const DMULT: u32 = 0x1c;
const DMULTU: u32 = 0x1d;
const DDIV: u32 = 0x1e;
const DDIVU: u32 = 0x1f;
const ADDU: u32 = 0x21;
const SUBU: u32 = 0x23;
const AND: u32 = 0x24;
const OR: u32 = 0x25;
const XOR: u32 = 0x26;
const NOR: u32 = 0x27;
const SLT: u32 = 0x2a;
const SLTU: u32 = 0x2b;
const DADDU: u32 = 0x2d;
const DSUBU: u32 = 0x2f;
const TEQ: u32 = 0x34;
const DSLL: u32 = 0x38;
const DSRL: u32 = 0x3a;
const DSRA: u32 = 0x3b;
const DSLL32: u32 = 0x3c;
const DSRL32: u32 = 0x3e;
const DSRA32: u32 = 0x3f;

// Operations.
const REGIMM: u32 = 0x01;
const JAL: u32 = 0x03;
const BEQ: u32 = 0x04;
const BNE: u32 = 0x05;
const BLEZ: u32 = 0x06;
const BGTZ: u32 = 0x07;
const ADDIU: u32 = 0x09;
const SLTI: u32 = 0x0a;
const SLTIU: u32 = 0x0b;
const ANDI: u32 = 0x0c;
const ORI: u32 = 0x0d;
const XORI: u32 = 0x0e;
const LUI: u32 = 0x0f;
const DADDIU: u32 = 0x19;
const LDL: u32 = 0x1a;
const LDR: u32 = 0x1b;
const LWL: u32 = 0x22;
const LW: u32 = 0x23;
const LBU: u32 = 0x24;
const LHU: u32 = 0x25;
const LWR: u32 = 0x26;
const SB: u32 = 0x28;
const SH: u32 = 0x29;
const SWL: u32 = 0x2a;
const SW: u32 = 0x2b;
const SDL: u32 = 0x2c;
const SDR: u32 = 0x2d;
const SWR: u32 = 0x2e;
const LWC1: u32 = 0x31;
const LDC1: u32 = 0x35;
const LD: u32 = 0x37;
const SWC1: u32 = 0x39;
const SDC1: u32 = 0x3d;
const SD: u32 = 0x3f;

/// `mul rd, rs, rt`, of `SPECIAL2`.
const MUL: u32 = 0x7000_0002;
/// `dext rt, rs, 0, 32`, without its registers.
const SPECIAL3: u32 = 0x7c00_0000;
const DEXT_32: u32 = 0x7c00_f803;
/// `seb rd, rt` and `seh rd, rt`, without their registers.
const CLZ: u32 = 0x7000_0020;
const DCLZ: u32 = 0x7000_0024;
const WSBH: u32 = 0x7c00_00a0;
const DSBH: u32 = 0x7c00_00a4;
const DSHD: u32 = 0x7c00_0164;
const ROTR: u32 = 0x0020_0002;
const SEB: u32 = 0x7c00_0420;
const SEH: u32 = 0x7c00_0620;
/// `bltz`, `bgez` and `bal` (`bgezal $zero`) in the register field of `REGIMM`.
const BLTZ: u8 = 0;
const BGEZ: u8 = 1;
const BAL: u8 = 0x11;

// Float formats, and the function fields of the float operations.
const FMT_S: u32 = 16;
const FMT_D: u32 = 17;
const FMT_L: u32 = 21;
const F_MOV: u32 = 6;
const F_NEG: u32 = 7;
const F_SQRT: u32 = 4;
const F_TRUNC_L: u32 = 9;
const F_MOVN: u32 = 0x13;
const F_CVT_S: u32 = 32;
const F_CVT_D: u32 = 33;
/// `c.cond.fmt` on the flag 0: quiet comparisons.
const C_EQ: u32 = 0x32;
const C_OLT: u32 = 0x34;
const C_OLE: u32 = 0x36;
const C_ULE: u32 = 0x37;
/// Moves between integer and float registers: `op rt, fs`.
const MFC1: u32 = 0x4400_0000;
const DMFC1: u32 = 0x4420_0000;
const MTC1: u32 = 0x4480_0000;
const DMTC1: u32 = 0x44a0_0000;
/// `bc1f` and `bc1t` on the flag 0.
const BC1F: u32 = 0x4500_0000;
const BC1T: u32 = 0x4501_0000;
/// `movf rd, rs, $fcc0` and `movt rd, rs, $fcc0`, without their registers.
const MOVF: u32 = 0x0000_0001;
const MOVT: u32 = 0x0001_0001;

/// Trap codes the kernel reports as an arithmetic error.
const TRAP_OVERFLOW: u32 = 6;
const TRAP_DIVZERO: u32 = 7;

fn fmt_of(double: bool) -> u32 {
    if double { FMT_D } else { FMT_S }
}

fn fits16(x: i64) -> bool {
    (-32768..32768).contains(&x)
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
                    | Inst::CallGot { .. }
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
    /// A branch, ±128 KiB.
    B16,
    /// `bal` over one instruction, `lui`, `daddiu`, `daddu`, `jr`: ±2 GiB.
    Far,
    /// The load of an entry of a table of jumps.
    Table,
    /// The same, after the high part of its distance.
    FarTable,
}

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// Jumps between blocks start in their short form: a branch alone. When one
/// does not reach, [`Asm::finish`] says which, and the function is written
/// again with the long form for those: the address computed from that of
/// the instruction (which `bal` gives, in `$ra`: every function keeps its
/// return address in its frame) and a jump through `$at`; a conditional
/// branch becomes the inverted branch over that.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    order: ByteOrder,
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
    /// The rules of call frame information of the code, each from its
    /// offset (the numbers of the registers are those of DWARF).
    pub cfi: Vec<(u32, Cfi)>,
    /// Every call of the code, its delay slot included, with the block it
    /// unwinds to (by its index).
    pub calls: Vec<CallSite>,
}

impl Asm {
    pub fn new(order: ByteOrder, blocks: usize, forms: Vec<u8>) -> Asm {
        Asm::with_first_form(order, blocks, forms, 0)
    }

    /// As [`Asm::new`], every jump between blocks starting in the form
    /// `first_form` (0 or 1) rather than in the shortest.
    pub fn with_first_form(order: ByteOrder, blocks: usize, forms: Vec<u8>, first_form: u8) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            order,
            fixups: vec![],
            forms,
            first_form,
            site: 0,
            tables: Tables::default(),
            bases: BTreeMap::new(),
            cfi: vec![],
            calls: vec![],
        }
    }

    /// A rule of call frame information that holds from the next
    /// instruction.
    pub fn rule(&mut self, rule: Cfi) {
        self.cfi.push((self.code.len() as u32, rule))
    }

    fn big(&self) -> bool {
        self.order == ByteOrder::Big
    }

    pub fn word(&mut self, w: u32) {
        let mut bytes = [0; 4];
        self.order.write(w as u64, &mut bytes);
        self.code.extend_from_slice(&bytes)
    }

    fn patch(&mut self, at: usize, w: u32) {
        self.order.write(w as u64, &mut self.code[at..at + 4])
    }

    pub fn word_at(&self, at: usize) -> u32 {
        self.order.read(&self.code[at..at + 4]) as u32
    }

    /// A branch or a jump, and the `nop` of its delay slot.
    fn branch(&mut self, w: u32) {
        self.word(w);
        self.word(NOP)
    }

    pub fn addi(&mut self, rd: u8, rs: u8, imm: i32) {
        self.alu_imm(ImmOp::Daddiu, rd, rs, imm)
    }

    pub fn alu(&mut self, op: AluOp, rd: u8, a: u8, b: u8) {
        let funct = match op {
            AluOp::Addu => ADDU,
            AluOp::Daddu => DADDU,
            AluOp::Subu => SUBU,
            AluOp::Dsubu => DSUBU,
            AluOp::Slt => SLT,
            AluOp::Sltu => SLTU,
            AluOp::And => AND,
            AluOp::Or => OR,
            AluOp::Xor => XOR,
            AluOp::Nor => NOR,
            // The amount is the register `rs` of the instruction.
            AluOp::Sllv => return self.word(enc_r(SLLV, b, a, rd, 0)),
            AluOp::Srlv => return self.word(enc_r(SRLV, b, a, rd, 0)),
            AluOp::Srav => return self.word(enc_r(SRAV, b, a, rd, 0)),
            AluOp::Dsllv => return self.word(enc_r(DSLLV, b, a, rd, 0)),
            AluOp::Dsrlv => return self.word(enc_r(DSRLV, b, a, rd, 0)),
            AluOp::Dsrav => return self.word(enc_r(DSRAV, b, a, rd, 0)),
            AluOp::Mul => return self.word(MUL | enc_r(0, a, b, rd, 0)),
            AluOp::Dmul => {
                self.word(enc_r(DMULT, a, b, 0, 0));
                return self.word(enc_r(MFLO, 0, 0, rd, 0));
            }
            AluOp::Mulh | AluOp::Mulhu | AluOp::Dmulh | AluOp::Dmulhu => {
                let mult = match op {
                    AluOp::Mulh => MULT,
                    AluOp::Mulhu => MULTU,
                    AluOp::Dmulh => DMULT,
                    _ => DMULTU,
                };
                self.word(enc_r(mult, a, b, 0, 0));
                return self.word(enc_r(MFHI, 0, 0, rd, 0));
            }
        };
        self.word(enc_r(funct, a, b, rd, 0))
    }

    pub fn alu_imm(&mut self, op: ImmOp, rd: u8, rs: u8, imm: i32) {
        assert!(op.range().contains(&imm), "{op:?} with {imm}");
        let shift = |low: u32, high: u32| {
            if imm < 32 { enc_r(low, 0, rs, rd, imm as u32) } else { enc_r(high, 0, rs, rd, imm as u32 - 32) }
        };
        let w = match op {
            ImmOp::Addiu => enc_i(ADDIU, rs, rd, imm),
            ImmOp::Daddiu => enc_i(DADDIU, rs, rd, imm),
            ImmOp::Slti => enc_i(SLTI, rs, rd, imm),
            ImmOp::Sltiu => enc_i(SLTIU, rs, rd, imm),
            ImmOp::Andi => enc_i(ANDI, rs, rd, imm),
            ImmOp::Ori => enc_i(ORI, rs, rd, imm),
            ImmOp::Xori => enc_i(XORI, rs, rd, imm),
            ImmOp::Sll => enc_r(SLL, 0, rs, rd, imm as u32),
            ImmOp::Srl => enc_r(SRL, 0, rs, rd, imm as u32),
            ImmOp::Sra => enc_r(SRA, 0, rs, rd, imm as u32),
            ImmOp::Dsll => shift(DSLL, DSLL32),
            ImmOp::Dsrl => shift(DSRL, DSRL32),
            ImmOp::Dsra => shift(DSRA, DSRA32),
        };
        self.word(w)
    }

    pub fn mv(&mut self, rd: u8, rs: u8) {
        if rd != rs {
            self.alu(AluOp::Or, rd, rs, ZERO)
        }
    }

    /// Any 64-bit constant into `rd`: 16 bits by `daddiu` or `ori`, 32 bits
    /// (sign-extended) by `lui` and `ori`; beyond, the upper 32 bits that
    /// way, then each lower 16 bits shifted in (6 instructions at most).
    pub fn li(&mut self, rd: u8, x: i64) {
        if fits16(x) {
            return self.addi(rd, ZERO, x as i32);
        }
        if (0..65536).contains(&x) {
            return self.alu_imm(ImmOp::Ori, rd, ZERO, x as i32);
        }
        if x == x as i32 as i64 {
            self.word(enc_i(LUI, 0, rd, (x >> 16) as i32 & 0xffff));
            if x & 0xffff != 0 {
                self.alu_imm(ImmOp::Ori, rd, rd, (x & 0xffff) as i32);
            }
            return;
        }
        // The low bits all set: -1, shifted right.
        if (x as u64 + 1).is_power_of_two() {
            self.addi(rd, ZERO, -1);
            return self.alu_imm(ImmOp::Dsrl, rd, rd, (x as u64).leading_zeros() as i32);
        }
        self.li(rd, x >> 32);
        // Shifts are joined over the 16 bits that are zero.
        let mut shift = 0;
        for part in [(x >> 16) & 0xffff, x & 0xffff] {
            shift += 16;
            if part != 0 {
                self.alu_imm(ImmOp::Dsll, rd, rd, shift);
                self.alu_imm(ImmOp::Ori, rd, rd, part as i32);
                shift = 0;
            }
        }
        if shift != 0 {
            self.alu_imm(ImmOp::Dsll, rd, rd, shift);
        }
    }

    /// A base and an offset that reach `base + off` to `base + off + span`
    /// with 16 bits: those given, or `$at` and 0 for a far address.
    fn near(&mut self, base: u8, off: i32, span: i32) -> (u8, i32) {
        if fits16(off as i64) && fits16(off as i64 + span as i64) {
            return (base, off);
        }
        self.li(AT, off as i64);
        self.alu(AluOp::Daddu, AT, AT, base);
        (AT, 0)
    }

    /// An aligned load or store at `base + off`, of any offset.
    fn mem(&mut self, op: u32, rt: u8, base: u8, off: i32) {
        let (base, off) = self.near(base, off, 0);
        self.word(enc_i(op, base, rt, off))
    }

    /// The two instructions that read or write 4 or 8 bytes at any address:
    /// the one of the lower bytes of the value, then the one of the upper.
    fn unaligned(&mut self, right: u32, left: u32, size: i32, rt: u8, base: u8, off: i32) {
        let (low, high) = if self.big() { (off + size - 1, off) } else { (off, off + size - 1) };
        self.word(enc_i(right, base, rt, low));
        self.word(enc_i(left, base, rt, high))
    }

    /// A load of 4 (sign-extended) or 8 bytes at any address.
    fn load_unaligned(&mut self, dword: bool, rd: u8, base: u8, off: i32) {
        let size = if dword { 8 } else { 4 };
        let (base, off) = self.near(base, off, size - 1);
        // The first instruction must not overwrite the base of the second.
        let t = if rd == base { AT2 } else { rd };
        let (right, left) = if dword { (LDR, LDL) } else { (LWR, LWL) };
        self.unaligned(right, left, size, t, base, off);
        self.mv(rd, t)
    }

    /// A store of 4 or 8 bytes at any address.
    fn store_unaligned(&mut self, dword: bool, rs: u8, base: u8, off: i32) {
        let size = if dword { 8 } else { 4 };
        let (base, off) = self.near(base, off, size - 1);
        let (right, left) = if dword { (SDR, SDL) } else { (SWR, SWL) };
        self.unaligned(right, left, size, rs, base, off)
    }

    fn load(&mut self, op: LoadOp, rd: u8, base: u8, off: i32, aligned: bool) {
        match (op, aligned) {
            (LoadOp::Bu, _) => self.mem(LBU, rd, base, off),
            (LoadOp::Hu, true) => self.mem(LHU, rd, base, off),
            (LoadOp::W, true) => self.mem(LW, rd, base, off),
            (LoadOp::D, true) => self.mem(LD, rd, base, off),
            (LoadOp::Hu, false) => {
                // Byte by byte: the upper one in `$t8`, as `rd` may be the base.
                let (base, off) = self.near(base, off, 1);
                let (low, high) = if self.big() { (off + 1, off) } else { (off, off + 1) };
                self.word(enc_i(LBU, base, AT2, high));
                self.word(enc_i(LBU, base, rd, low));
                self.alu_imm(ImmOp::Dsll, AT2, AT2, 8);
                self.alu(AluOp::Or, rd, rd, AT2)
            }
            (LoadOp::W, false) => self.load_unaligned(false, rd, base, off),
            (LoadOp::D, false) => self.load_unaligned(true, rd, base, off),
        }
    }

    fn store(&mut self, op: StoreOp, rs: u8, base: u8, off: i32, aligned: bool) {
        match (op, aligned) {
            (StoreOp::B, _) => self.mem(SB, rs, base, off),
            (StoreOp::H, true) => self.mem(SH, rs, base, off),
            (StoreOp::W, true) => self.mem(SW, rs, base, off),
            (StoreOp::D, true) => self.mem(SD, rs, base, off),
            (StoreOp::H, false) => {
                let (base, off) = self.near(base, off, 1);
                let (low, high) = if self.big() { (off + 1, off) } else { (off, off + 1) };
                self.word(enc_i(SB, base, rs, low));
                self.alu_imm(ImmOp::Dsrl, AT2, rs, 8);
                self.word(enc_i(SB, base, AT2, high))
            }
            (StoreOp::W, false) => self.store_unaligned(false, rs, base, off),
            (StoreOp::D, false) => self.store_unaligned(true, rs, base, off),
        }
    }

    /// `rd = base + off`, for any offset.
    fn add_off(&mut self, rd: u8, base: u8, off: i32) {
        if fits16(off as i64) {
            self.addi(rd, base, off)
        } else {
            self.li(AT, off as i64);
            self.alu(AluOp::Daddu, rd, base, AT)
        }
    }

    /// An aligned load of a value of the frame.
    pub fn load_w(&mut self, w: Width, rd: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => LD,
            Width::S => LWC1,
            Width::D => LDC1,
        };
        self.mem(op, rd, base, off)
    }

    /// An aligned store of a value of the frame.
    pub fn store_w(&mut self, w: Width, rs: u8, base: u8, off: i32) {
        let op = match w {
            Width::X => SD,
            Width::S => SWC1,
            Width::D => SDC1,
        };
        self.mem(op, rs, base, off)
    }

    /// `sp -= amount` (or `+=` for a negative amount).
    pub fn sub_sp(&mut self, amount: i64) {
        if amount == 0 {
            return;
        }
        if fits16(-amount) {
            self.addi(SP, SP, -amount as i32)
        } else {
            self.li(AT, amount);
            self.alu(AluOp::Dsubu, SP, SP, AT)
        }
    }

    /// `jal` to a symbol.
    pub fn call(&mut self, sym: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::MipsCall26, symbol: sym.into(), addend: 0 });
        self.branch(JAL << 26)
    }

    /// The absolute address of a symbol into `rd`.
    pub fn la(&mut self, rd: u8, sym: &str) {
        let reloc = |asm: &mut Asm, kind| {
            let offset = asm.code.len() as u32;
            asm.relocs.push(CodeReloc { offset, kind, symbol: sym.into(), addend: 0 });
        };
        reloc(self, RelocKind::MipsHighest);
        self.word(enc_i(LUI, 0, rd, 0));
        reloc(self, RelocKind::MipsHigher);
        self.addi(rd, rd, 0);
        self.alu_imm(ImmOp::Dsll, rd, rd, 16);
        reloc(self, RelocKind::MipsHi16);
        self.addi(rd, rd, 0);
        self.alu_imm(ImmOp::Dsll, rd, rd, 16);
        reloc(self, RelocKind::MipsLo16);
        self.addi(rd, rd, 0);
    }

    /// A relocation of position-independent code at the next instruction.
    fn got_reloc(&mut self, kind: RelocKind, sym: &str) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind, symbol: sym.into(), addend: 0 });
    }

    /// `$gp` from the address of the function, which its caller left in
    /// `$t9`: `lui` and `daddiu` of the address of `$gp` minus that of the
    /// function, as clang computes it (`%hi(%neg(%gp_rel(f)))`).
    pub fn gp_from_t9(&mut self, function: &str) {
        self.got_reloc(RelocKind::MipsGpHi16, function);
        self.word(enc_i(LUI, 0, GP, 0));
        self.alu(AluOp::Daddu, GP, GP, T9);
        self.got_reloc(RelocKind::MipsGpLo16, function);
        self.addi(GP, GP, 0);
    }

    /// `jr $ra`.
    pub fn ret(&mut self) {
        self.branch(enc_r(JR, RA, 0, 0, 0))
    }

    fn next_form(&mut self) -> (u8, usize) {
        let site = self.site;
        self.site += 1;
        if self.forms.len() <= site {
            self.forms.push(self.first_form);
        }
        (self.forms[site], site)
    }

    /// A jump of any distance: 6 instructions.
    fn far_jump(&mut self, target: usize, site: usize) {
        self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::Far, target, site });
        // `$ra` is the address after the delay slot, which holds the `lui`.
        self.word(with_offset(enc_i(REGIMM, ZERO, BAL, 0), 8));
        self.word(enc_i(LUI, 0, AT, 0));
        self.addi(AT, AT, 0);
        self.alu(AluOp::Daddu, AT, AT, RA);
        self.branch(enc_r(JR, AT, 0, 0, 0));
    }

    fn jump_to(&mut self, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B16, target, site });
            self.branch(enc_i(BEQ, ZERO, ZERO, 0));
        } else {
            self.far_jump(target, site)
        }
    }

    /// The branch taken when `a cond b`, without its offset; a comparison
    /// into `$at` first when the processor has no such branch.
    fn cond_branch(&mut self, cond: Cond, a: u8, b: u8) -> u32 {
        match (cond, a, b) {
            (Cond::Eq, ..) => enc_i(BEQ, a, b, 0),
            (Cond::Ne, ..) => enc_i(BNE, a, b, 0),
            (Cond::Lt, _, ZERO) => enc_i(REGIMM, a, BLTZ, 0),
            (Cond::Ge, _, ZERO) => enc_i(REGIMM, a, BGEZ, 0),
            (Cond::Lt, ZERO, _) => enc_i(BGTZ, b, 0, 0),
            (Cond::Ge, ZERO, _) => enc_i(BLEZ, b, 0, 0),
            _ => {
                let unsigned = matches!(cond, Cond::Ltu | Cond::Geu);
                self.alu(if unsigned { AluOp::Sltu } else { AluOp::Slt }, AT, a, b);
                let less = matches!(cond, Cond::Lt | Cond::Ltu);
                enc_i(if less { BNE } else { BEQ }, AT, ZERO, 0)
            }
        }
    }

    fn branch_to(&mut self, cond: Cond, a: u8, b: u8, target: usize) {
        let (form, site) = self.next_form();
        if form == 0 {
            let w = self.cond_branch(cond, a, b);
            self.fixups.push(Fixup { at: self.code.len(), kind: FixKind::B16, target, site });
            self.branch(w);
        } else {
            // Over its delay slot and the 6 instructions of the jump.
            let w = self.cond_branch(cond.invert(), a, b);
            self.branch(with_offset(w, 32));
            self.far_jump(target, site)
        }
    }

    /// A forward branch inside a pseudo-instruction, `w` without its offset,
    /// and its delay slot: gives where to patch it.
    fn forward(&mut self, w: u32) -> usize {
        self.branch(w);
        self.code.len() - 8
    }

    /// The target of a forward branch is here.
    fn here(&mut self, at: usize) {
        let off = (self.code.len() - at) as i32;
        self.patch(at, with_offset(self.word_at(at), off));
    }

    /// The low `bits` of `rs`, the others cleared, into `rd`.
    fn zext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.alu_imm(ImmOp::Andi, rd, rs, 0xff),
            16 => self.alu_imm(ImmOp::Andi, rd, rs, 0xffff),
            32 => self.word(DEXT_32 | (n(rs) << 21) | (n(rd) << 16)),
            _ => self.mv(rd, rs),
        }
    }

    /// The low `bits` of `rs`, sign-extended, into `rd` (see [`Inst::Sext`]).
    fn sext(&mut self, rd: u8, rs: u8, bits: u32) {
        match bits {
            8 => self.word(SEB | (n(rs) << 16) | (n(rd) << 11)),
            16 => self.word(SEH | (n(rs) << 16) | (n(rd) << 11)),
            32 => self.alu_imm(ImmOp::Sll, rd, rs, 0),
            _ => self.mv(rd, rs),
        }
    }

    /// `rd = rs` when `rt` is not zero.
    fn movn(&mut self, rd: u8, rs: u8, rt: u8) {
        self.word(enc_r(MOVN, rs, rt, rd, 0))
    }

    fn fmov(&mut self, double: bool, fd: u8, fs: u8) {
        if fd != fs {
            self.word(enc_f(fmt_of(double), 0, fs, fd, F_MOV))
        }
    }

    /// The bits of an integer register into a float register.
    fn float_bits(&mut self, double: bool, fd: u8, rs: u8) {
        self.word(if double { DMTC1 } else { MTC1 } | (n(rs) << 16) | (n(fd) << 11))
    }

    /// The bits of a float register into an integer register.
    fn bits_of_float(&mut self, double: bool, rd: u8, fs: u8) {
        self.word(if double { DMFC1 } else { MFC1 } | (n(rd) << 16) | (n(fs) << 11))
    }

    /// `c.cond.fmt a, b`, into the flag 0.
    fn fcmp(&mut self, cond: u32, double: bool, a: u8, b: u8) {
        self.word(enc_f(fmt_of(double), b, a, 0, cond))
    }

    /// The registers and the stack pointer of the caller, and the return.
    fn epilogue(&mut self, frame: &Frame) {
        for (i, &s) in frame.saved.iter().enumerate() {
            let w = if s >= F0 { Width::D } else { Width::X };
            self.load_w(w, s, FP, Frame::saved_offset(i));
        }
        // The rules of call frame information follow each step;
        // the code after `jr` and its delay slot has the rules of
        // before.
        self.rule(Cfi::Remember);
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
        self.ret();
        self.rule(Cfi::Restore);
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        match inst {
            Inst::Alu { op, dst, a, b } => self.alu(*op, r(dst), r(a), r(b)),
            Inst::AluImm { op, dst, src, imm } => self.alu_imm(*op, r(dst), r(src), *imm),
            Inst::Mov { dst, src } => self.mv(r(dst), r(src)),
            Inst::Zext { dst, src, bits } => self.zext(r(dst), r(src), *bits),
            // `dext`, `dextm` or `dextu`; `dins` or `dinsm` of zeros.
            Inst::Field { dst, src, low, bits } => {
                let (op, size, low) = match (*low, *bits) {
                    (low, bits) if low >= 32 => (2, bits, low - 32),
                    (low, bits) if bits > 32 => (1, bits - 32, low),
                    (low, bits) => (3, bits, low),
                };
                self.word(SPECIAL3 | (n(r(src)) << 21) | (n(r(dst)) << 16) | ((size - 1) << 11) | (low << 6) | op)
            }
            Inst::Clear { dst, src, bits } => {
                self.mv(r(dst), r(src));
                let (op, last) = if *bits > 32 { (5, bits - 33) } else { (7, bits - 1) };
                self.word(SPECIAL3 | (n(r(dst)) << 16) | (last << 11) | op)
            }
            Inst::Sext { dst, src, bits } => self.sext(r(dst), r(src), *bits),
            Inst::ZeroIfZero { dst, cond } => self.word(enc_r(MOVZ, ZERO, r(cond), r(dst), 0)),
            Inst::LoadImm { dst, imm } => self.li(r(dst), *imm as i64),
            Inst::Load { op, dst, base, off, aligned } => self.load(*op, r(dst), r(base), *off, *aligned),
            Inst::Store { op, src, base, off, aligned } => self.store(*op, r(src), r(base), *off, *aligned),
            Inst::FLoad { double, dst, base, off, aligned } => {
                if *aligned {
                    self.load_w(if *double { Width::D } else { Width::S }, r(dst), r(base), *off)
                } else {
                    self.load_unaligned(*double, AT2, r(base), *off);
                    self.float_bits(*double, r(dst), AT2)
                }
            }
            Inst::FStore { double, src, base, off, aligned } => {
                if *aligned {
                    self.store_w(if *double { Width::D } else { Width::S }, r(src), r(base), *off)
                } else {
                    self.bits_of_float(*double, AT2, r(src));
                    self.store_unaligned(*double, AT2, r(base), *off)
                }
            }
            Inst::LeaFrame { dst, at: FrameRef::Slot(i) } if frame.slot_places[*i as usize].round != 0 => {
                // Rounded in what the frame keeps for it: `$at` only.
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
                self.alu(AluOp::Dsubu, SP, SP, n);
                self.add_off(d, SP, frame.outgoing as i32);
                if *align > 16 {
                    self.add_off(d, d, *align as i32 - 1);
                    self.li(AT, -(*align as i64));
                    self.alu(AluOp::And, d, d, AT);
                }
            }
            Inst::ReadSp { dst } => self.mv(r(dst), SP),
            Inst::WriteSp { src } => self.mv(SP, r(src)),
            Inst::LeaSym { dst, sym } if frame.pic => {
                let d = r(dst);
                self.got_reloc(RelocKind::MipsGotPage, sym);
                self.load_w(Width::X, d, GP, 0);
                self.got_reloc(RelocKind::MipsGotOfst, sym);
                self.addi(d, d, 0);
            }
            Inst::LoadGot { dst, sym } => {
                self.got_reloc(RelocKind::MipsGotDisp, sym);
                self.load_w(Width::X, r(dst), GP, 0);
            }
            Inst::CallSym { sym, .. } | Inst::CallGot { sym, .. } if frame.pic => {
                let kind =
                    if matches!(inst, Inst::CallGot { .. }) { RelocKind::MipsCall16 } else { RelocKind::MipsGotDisp };
                self.got_reloc(kind, sym);
                self.load_w(Width::X, T9, GP, 0);
                let at = self.code.len() as u32;
                self.branch(enc_r(JALR, T9, 0, RA, 0));
                self.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::LeaSym { dst, sym } => self.la(r(dst), sym),
            Inst::CallSym { sym, .. } | Inst::CallGot { sym, .. } => {
                let at = self.code.len() as u32;
                self.call(sym);
                self.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::CallReg { target, .. } => {
                self.mv(T9, r(target));
                let at = self.code.len() as u32;
                self.branch(enc_r(JALR, T9, 0, RA, 0));
                self.calls.push(CallSite { start: at, end: at + 8, pad: None });
            }
            Inst::Landing => {}
            Inst::UnwindTo { block } => {
                self.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { .. } => {
                self.word(SYSCALL);
                // The kernel gives the number of an error, and a3 not zero.
                self.alu(AluOp::Dsubu, AT, ZERO, V0);
                self.movn(V0, AT, A3)
            }
            Inst::TableBase { dst, number } => {
                // `bal` gives the address after its delay slot, where the
                // copy of it is. It is a call for the processors that guess
                // where a function returns: they lose one return, which is
                // why it is not done at each turn of a loop.
                self.word(with_offset(enc_i(REGIMM, ZERO, BAL, 0), 8));
                self.mv(r(dst), RA);
                self.bases.insert(*number, self.code.len());
            }
            Inst::TableJump { index, base, from, table, targets } => {
                // The entries and the table are counted from the base:
                // `dsll`, `daddu`, `lw`, `daddu`, `jr`.
                self.tables.jump(*table, targets, Some(self.bases[from]));
                let (form, site) = self.next_form();
                self.alu_imm(ImmOp::Dsll, AT, r(index), 2);
                self.alu(AluOp::Daddu, AT, AT, r(base));
                let kind = if form == 0 {
                    FixKind::Table
                } else {
                    self.word(enc_i(LUI, 0, AT2, 0));
                    self.alu(AluOp::Daddu, AT, AT, AT2);
                    FixKind::FarTable
                };
                self.fixups.push(Fixup { at: self.code.len(), kind, target: *table, site });
                self.word(enc_i(LW, AT, AT, 0));
                self.alu(AluOp::Daddu, AT, AT, r(base));
                self.branch(enc_r(JR, AT, 0, 0, 0));
            }
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.jump_to(*target)
                }
            }
            Inst::Branch { cond, a, b, target } => self.branch_to(*cond, r(a), r(b), *target),
            Inst::Ret { .. } if frame.bare => self.ret(),
            Inst::Ret { .. } => self.epilogue(frame),
            Inst::Trap => self.word(BREAK),
            Inst::Div { op, word, dst, a, b, min, check } => {
                let (a, b) = (r(a), r(b));
                // Division by zero.
                if *check {
                    self.word(enc_r(TEQ, b, ZERO, 0, 0) | (TRAP_DIVZERO << 6));
                }
                // The overflow of `min / -1`: `a ^ min` and `!b` both zero.
                if let Some(min) = min {
                    self.li(AT, *min);
                    self.alu(AluOp::Xor, AT, AT, a);
                    self.alu(AluOp::Nor, AT2, b, ZERO);
                    self.alu(AluOp::Or, AT, AT, AT2);
                    self.word(enc_r(TEQ, AT, ZERO, 0, 0) | (TRAP_OVERFLOW << 6));
                }
                let funct = match (op, word) {
                    (DivOp::Div | DivOp::Mod, true) => DIV,
                    (DivOp::Divu | DivOp::Modu, true) => DIVU,
                    (DivOp::Div | DivOp::Mod, false) => DDIV,
                    (DivOp::Divu | DivOp::Modu, false) => DDIVU,
                };
                self.word(enc_r(funct, a, b, 0, 0));
                let from = if matches!(op, DivOp::Div | DivOp::Divu) { MFLO } else { MFHI };
                self.word(enc_r(from, 0, 0, r(dst), 0));
            }
            Inst::FAlu { op, double, dst, a, b } => self.word(enc_f(fmt_of(*double), r(b), r(a), r(dst), *op as u32)),
            // Both fields of the result, `rt` and `rd`, are its register.
            Inst::Clz { wide, dst, src } => self.word(enc_r(if *wide { DCLZ } else { CLZ }, r(src), r(dst), r(dst), 0)),
            Inst::Bswap { wide: false, dst, src } => {
                self.word(enc_r(WSBH, 0, r(src), r(dst), 0));
                self.word(enc_r(ROTR, 0, r(dst), r(dst), 16))
            }
            Inst::Bswap { wide: true, dst, src } => {
                self.word(enc_r(DSBH, 0, r(src), r(dst), 0));
                self.word(enc_r(DSHD, 0, r(dst), r(dst), 0))
            }
            Inst::FNeg { double, dst, src } => self.word(enc_f(fmt_of(*double), 0, r(src), r(dst), F_NEG)),
            Inst::FSqrt { double, dst, src } => self.word(enc_f(fmt_of(*double), 0, r(src), r(dst), F_SQRT)),
            Inst::FMov { double, dst, src } => self.fmov(*double, r(dst), r(src)),
            Inst::FCmp { cond, double, dst, a, b } => {
                let (code, when) = match cond {
                    FloatCond::Eq => (C_EQ, MOVF),
                    FloatCond::Lt => (C_OLT, MOVF),
                    FloatCond::Le => (C_OLE, MOVF),
                    // Not "ordered and equal".
                    FloatCond::Une => (C_EQ, MOVT),
                };
                self.fcmp(code, *double, r(a), r(b));
                self.alu_imm(ImmOp::Ori, r(dst), ZERO, 1);
                self.word(when | (n(r(dst)) << 11));
            }
            Inst::CvtIF { double, unsigned, dst, src } => self.i_to_f(*double, *unsigned, r(dst), r(src)),
            Inst::CvtFF { to_double, dst, src } => {
                let w = if *to_double {
                    enc_f(FMT_S, 0, r(src), r(dst), F_CVT_D)
                } else {
                    enc_f(FMT_D, 0, r(src), r(dst), F_CVT_S)
                };
                self.word(w)
            }
            Inst::MovIF { double, dst, src } => self.float_bits(*double, r(dst), r(src)),
            Inst::MovFI { double, dst, src } => self.bits_of_float(*double, r(dst), r(src)),
            Inst::FToI { double, signed, bits, dst, src } => self.f_to_i(*double, *signed, *bits, r(dst), r(src)),
            Inst::FSelect { double, dst, cond, a, b } => {
                self.fmov(*double, FAT, r(b));
                self.word(enc_f(fmt_of(*double), r(cond), r(a), FAT, F_MOVN));
                self.fmov(*double, r(dst), FAT);
            }
        }
    }

    /// Zeros in the `size` bytes at `fp + off`, which [`slot_align`] aligned
    /// for these stores: 8 bytes at a time, in a loop beyond a few, then 4, 2
    /// and 1.
    fn zero(&mut self, off: i32, size: u32) {
        let words = (size / 8) as i32;
        if words <= 8 {
            for i in 0..words {
                self.mem(SD, ZERO, FP, off + 8 * i);
            }
        } else {
            // The end first: a far address goes through `$at`.
            self.add_off(AT2, FP, off + 8 * words);
            self.add_off(AT, FP, off);
            self.word(enc_i(SD, AT, ZERO, 0));
            self.addi(AT, AT, 8);
            self.branch(with_offset(enc_i(BNE, AT, AT2, 0), -8));
        }
        let mut at = off + 8 * words;
        for (bytes, op) in [(4, SW), (2, SH), (1, SB)] {
            if size & bytes != 0 {
                self.mem(op, ZERO, FP, at);
                at += bytes as i32;
            }
        }
    }

    /// A 64-bit integer to a float. `cvt` reads a signed integer: one with
    /// its top bit set, read unsigned, is halved first (its lowest bit kept
    /// for the rounding), and the result doubled.
    fn i_to_f(&mut self, double: bool, unsigned: bool, dst: u8, src: u8) {
        let cvt = enc_f(FMT_L, 0, dst, dst, if double { F_CVT_D } else { F_CVT_S });
        let big = unsigned.then(|| self.forward(enc_i(REGIMM, src, BLTZ, 0)));
        self.float_bits(true, dst, src);
        self.word(cvt);
        if let Some(big) = big {
            let done = self.forward(enc_i(BEQ, ZERO, ZERO, 0));
            self.here(big);
            self.alu_imm(ImmOp::Dsrl, AT, src, 1);
            self.alu_imm(ImmOp::Andi, AT2, src, 1);
            self.alu(AluOp::Or, AT, AT, AT2);
            self.float_bits(true, dst, AT);
            self.word(cvt);
            self.word(enc_f(fmt_of(double), dst, dst, dst, FOp::Add as u32));
            self.here(done);
        }
    }

    /// 2^63 as a float of the type of the source, into `$f23`.
    fn two_63(&mut self, double: bool) {
        self.li(AT, if double { 0x43e0_0000_0000_0000 } else { 0x5f00_0000 });
        self.float_bits(double, FAT, AT)
    }

    /// Float to integer. `trunc.l` rounds towards zero, and gives the
    /// largest integer for anything it cannot convert (the legacy NaN mode
    /// of the processor): NaN and the values out of range are told apart
    /// first, by comparisons. The types below 64 bits are clamped from the
    /// 64-bit result; unsigned 64 bits, at and above 2^63, converts the
    /// value less 2^63.
    fn f_to_i(&mut self, double: bool, signed: bool, bits: u32, dst: u8, src: u8) {
        let fmt = fmt_of(double);
        let trunc = |asm: &mut Asm, fs: u8| {
            asm.word(enc_f(fmt, 0, fs, FAT, F_TRUNC_L));
            asm.bits_of_float(true, dst, FAT)
        };
        let mut done = vec![];
        if signed || bits < 64 {
            // NaN gives 0.
            self.mv(dst, ZERO);
            self.fcmp(C_EQ, double, src, src);
            done.push(self.forward(BC1F));
            // 2^63 and above give the largest integer.
            self.two_63(double);
            self.li(dst, i64::MAX);
            self.fcmp(C_OLE, double, FAT, src);
            done.push(self.forward(BC1T));
            // -2^63 and below give the smallest.
            self.word(enc_f(fmt, 0, FAT, FAT, F_NEG));
            self.li(dst, i64::MIN);
            self.fcmp(C_OLE, double, src, FAT);
            done.push(self.forward(BC1T));
            trunc(self, src);
        } else {
            // NaN, zero and below give 0.
            self.mv(dst, ZERO);
            self.float_bits(true, FAT, ZERO);
            self.fcmp(C_ULE, double, src, FAT);
            done.push(self.forward(BC1T));
            self.two_63(double);
            self.fcmp(C_OLT, double, src, FAT);
            let small = self.forward(BC1T);
            // 2^64 and above give the largest integer.
            self.word(enc_f(fmt, FAT, FAT, FAT2, FOp::Add as u32));
            self.addi(dst, ZERO, -1);
            self.fcmp(C_OLE, double, FAT2, src);
            done.push(self.forward(BC1T));
            self.word(enc_f(fmt, FAT, src, FAT2, FOp::Sub as u32));
            trunc(self, FAT2);
            self.li(AT, i64::MIN);
            self.alu(AluOp::Daddu, dst, dst, AT);
            done.push(self.forward(enc_i(BEQ, ZERO, ZERO, 0)));
            self.here(small);
            trunc(self, src);
        }
        for at in done {
            self.here(at);
        }
        if bits < 64 {
            let (min, max) =
                if signed { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) } else { (0, (1i64 << bits) - 1) };
            self.li(AT, max);
            self.alu(AluOp::Slt, AT2, AT, dst);
            self.movn(dst, AT, AT2);
            let low = if min == 0 {
                ZERO
            } else {
                self.li(AT, min);
                AT
            };
            self.alu(AluOp::Slt, AT2, dst, low);
            self.movn(dst, low, AT2);
            // The form of the type: `i32` sign-extended, the smaller ones
            // zero-extended.
            if bits == 32 {
                self.sext(dst, dst, 32)
            } else if signed {
                self.zext(dst, dst, bits)
            }
        }
    }

    /// Places the jumps between blocks. When one does not reach its block,
    /// gives the forms to write the function again with.
    pub fn finish(&mut self) -> Result<(), Vec<u8>> {
        // From the delay slot of a branch; from the instruction after the
        // delay slot of the `bal` of a far jump.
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
                FixKind::B16 => (-(1 << 17)..(1 << 17)).contains(&(rel - 4)),
                FixKind::Far => (-(1i64 << 31)..(1i64 << 31) - (1 << 15)).contains(&(rel - 8)),
                FixKind::Table => (-(1 << 15)..(1 << 15)).contains(&rel),
                FixKind::FarTable => (-(1i64 << 31)..(1i64 << 31) - (1 << 15)).contains(&rel),
            };
            if !ok {
                grow.push(f.site);
            }
        }
        if !grow.is_empty() {
            let mut forms = std::mem::take(&mut self.forms);
            for s in grow {
                assert!(forms[s] == 0, "a function of more than 2 GiB");
                forms[s] = 1;
            }
            return Err(forms);
        }
        for i in 0..self.fixups.len() {
            let f = &self.fixups[i];
            let (at, kind) = (f.at, f.kind);
            let rel = rel(self, f);
            match kind {
                FixKind::B16 => self.patch(at, with_offset(self.word_at(at), rel as i32)),
                FixKind::Far => {
                    let (hi, lo) = hi_lo16(rel - 8);
                    self.patch(at + 4, enc_i(LUI, 0, AT, hi & 0xffff));
                    self.patch(at + 8, enc_i(DADDIU, AT, AT, lo));
                }
                FixKind::Table => self.patch(at, enc_i(LW, AT, AT, rel as i32)),
                FixKind::FarTable => {
                    let (hi, lo) = hi_lo16(rel);
                    self.patch(at - 8, enc_i(LUI, 0, AT2, hi & 0xffff));
                    self.patch(at, enc_i(LW, AT, AT, lo));
                }
            }
        }
        self.tables.write(&mut self.code, &self.block_at, self.order);
        Ok(())
    }
}

/// Splits a relative address into the 16 bits of `lui` and the signed 16
/// bits `daddiu` adds after.
pub fn hi_lo16(x: i64) -> (i32, i32) {
    let hi = (x + 0x8000) >> 16;
    let lo = x - (hi << 16);
    (hi as i32, lo as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `daddiu`, `ori`, `lui` and the constant shifts on one register.
    fn run(code: &[u8]) -> i64 {
        let mut x = 0i64;
        for w in code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
            let src = if (w >> 21) & 31 == 0 { 0 } else { x };
            let simm = w as u16 as i16 as i64;
            let sa = (w >> 6) & 31;
            x = match w >> 26 {
                DADDIU => src.wrapping_add(simm),
                ORI => src | (w & 0xffff) as i64,
                LUI => (simm << 16) as i32 as i64,
                0 => match w & 0x3f {
                    DSLL => x << sa,
                    DSLL32 => x << (sa + 32),
                    DSRL => ((x as u64) >> sa) as i64,
                    DSRL32 => ((x as u64) >> (sa + 32)) as i64,
                    _ => panic!("unexpected {w:#x}"),
                },
                _ => panic!("unexpected {w:#x}"),
            };
        }
        x
    }

    #[test]
    fn constants_of_every_size() {
        let mut values = vec![0i64, 1, -1, 32767, -32768, 32768, -32769, 65535, 65536, 0x7fff_8000, 0x7fff_ffff];
        values.extend([-0x8000_0000, 0x8000_0000, 0xffff_ffff, 0x1234_5678_9abc_def0, i64::MIN, i64::MAX]);
        values.extend([0x43e0_0000_0000_0000, 0x5f00_0000, 0x0000_ffff_0000_0000, 0x0001_0000_0000_ffff, 1 << 52]);
        values.extend([0xffff_ffff_0000_0000u64 as i64, 0x0000_0001_0000_0000, 0x7ff0_0000_8000_0000, 0x3fff_ffff]);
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
            let mut asm = Asm::new(ByteOrder::Little, 0, vec![]);
            asm.li(A0, x);
            assert!(asm.code.len() <= 24, "{x:#x}");
            assert_eq!(run(&asm.code), x, "{x:#x}");
        }
    }

    #[test]
    fn branch_and_jump_offsets_round_trip() {
        let offset_of = |w: u32| ((w as u16 as i16 as i32) << 2) + 4;
        for off in (-(1 << 17) + 4..(1 << 17) + 4).step_by(4) {
            let w = with_offset(enc_i(BNE, 5, 6, 0), off);
            assert_eq!(offset_of(w), off);
            assert_eq!(w & 0xffff_0000, enc_i(BNE, 5, 6, 0));
        }
        for rel in [-(1i64 << 31), -(1 << 17) - 4, -0x8000, -0x8001, -4, 0, 4, 0x7fff, 0x8000, (1 << 31) - 0x8001] {
            let (hi, lo) = hi_lo16(rel);
            assert!((-32768..32768).contains(&lo) && (-32768..32768).contains(&hi), "{rel}");
            assert_eq!(((hi as i64) << 16) + lo as i64, rel);
        }
    }

    /// Both byte orders write the same words.
    #[test]
    fn words_in_both_byte_orders() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut asm = Asm::new(order, 0, vec![]);
            asm.li(A0, 0x1234_5678);
            assert_eq!(asm.word_at(0), 0x3c04_1234);
            assert_eq!(asm.word_at(4), 0x3484_5678);
            assert_eq!(asm.code[0], if order == ByteOrder::Big { 0x3c } else { 0x34 });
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
            outgoing: 0,
            home: 0,
            pic: false,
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
        // bal .+8; move $5, $ra; dsll $1, $4, 2; daddu $1, $1, $5;
        // lw $1, 28($1); daddu $1, $1, $5; jr $1; nop
        let near = run(vec![], 1).unwrap();
        assert_eq!(
            near[..8],
            [0x0411_0001, 0x03e0_2825, 0x0004_08b8, 0x0025_082d, 0x8c21_001c, 0x0025_082d, 0x0020_0008, 0x0000_0000]
        );
        assert_eq!(near[9..], [-8i32 as u32, 24, -8i32 as u32]);
        let forms = run(vec![], 0x2800).unwrap_err();
        assert_eq!(forms, [1]);
        // bal .+8; move $5, $ra; dsll $1, $4, 2; daddu $1, $1, $5;
        // lui $24, 1; daddu $1, $1, $24; lw $1, -24544($1); daddu
        // $1, $1, $5; jr $1; nop
        let far = run(forms, 0x2800).unwrap();
        assert_eq!(
            far[..10],
            [
                0x0411_0001,
                0x03e0_2825,
                0x0004_08b8,
                0x0025_082d,
                0x3c18_0001,
                0x0038_082d,
                0x8c21_a020,
                0x0025_082d,
                0x0020_0008,
                0x0000_0000
            ]
        );
        assert_eq!(far[10250..], [-8i32 as u32, 32, -8i32 as u32]);
    }
}
