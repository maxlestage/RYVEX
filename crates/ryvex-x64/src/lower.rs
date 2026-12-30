//! Instruction selection: from the IR to x86-64 instructions on virtual
//! registers.
//!
//! Integers narrower than 64 bits are kept zero-extended in their registers:
//! operations that could set the upper bits (add, sub, mul, shl, neg, not on
//! `i8` and `i16`) clear them after. An `i32` whose high half nothing reads
//! ([`ryvex_codegen::bits::low_halves`]) may have anything there: a
//! truncation, a parameter or the result of a call is then not cleared.

mod asm;
mod avx;
mod simd;

pub use asm::check as check_asm;

use crate::inst::*;
use ryvex_codegen::bits::Turn;
use ryvex_codegen::cpu::Features;
use ryvex_codegen::divconst::{self, Plan};
use ryvex_codegen::overflow::{self, Checked, Operand};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, MachInst, Reg, Sibling, VBlock, VCode};
use ryvex_codegen::srcmap::Origin;
use ryvex_codegen::switches;
use ryvex_ir::{BinOp, Block, Callee, CastOp, FCond, ICond, Inst as I, Lane, SysOp, Term, Type, UnOp, Value};
use std::collections::{HashMap, HashSet};

pub use simd::native;

/// Whether a rounding of a float to an integer is lowered as it is:
/// `roundsd` and `roundss` of SSE4.1, which have no mode for `fround`, or
/// without SSE4.1 every one through an integer ([`Inst::RoundSse2`]).
pub fn native_rounding(op: UnOp, _: Type) -> bool {
    !ryvex_codegen::cpu::current().has(Features::SSE4_1) || round_imm(op).is_some()
}

/// Whether the processor fuses the multiplication-additions of floats
/// (FMA), and of vectors of floats: the others are computed before
/// ([`ryvex_codegen::fma`]), those of vectors that round once lane by lane
/// ([`native`]).
pub fn native_fma(_: Type) -> bool {
    ryvex_codegen::cpu::current().has(Features::FMA)
}

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR.
    pub slots: Vec<(u32, u32)>,
    /// The value of the IR of each slot, in the same order.
    pub slot_values: Vec<Value>,
    /// Bytes of arguments passed on the stack by the calls of the function.
    pub outgoing: u32,
    /// The virtual register of each value of the IR that has one.
    pub values: Vec<Option<Reg>>,
}

/// A calling convention: where arguments and results are, and what a call
/// keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Conv {
    /// The System V convention, of Linux and the other Unix systems.
    #[default]
    SysV,
    /// The convention of 64-bit Windows.
    Win64,
}

impl Conv {
    /// The convention a function of the IR of the convention `ir` has on a
    /// system whose C convention is `self`. Swift adds to the one of System
    /// V, the only one it has here.
    pub fn of(self, ir: ryvex_ir::Conv) -> Conv {
        match ir {
            ryvex_ir::Conv::C | ryvex_ir::Conv::Swift | ryvex_ir::Conv::Regparm(_) => self,
            ryvex_ir::Conv::Win64 => Conv::Win64,
            ryvex_ir::Conv::SysV => Conv::SysV,
        }
    }

    /// Where the arguments of a call go, and how many 8-byte words of stack
    /// the call takes for them.
    pub fn classify(self, types: &[Type]) -> (Vec<ArgLoc>, u32) {
        match self {
            Conv::SysV => classify(types),
            Conv::Win64 => classify_win64(types),
        }
    }

    /// The registers a call may overwrite.
    pub fn caller_saved(self) -> u128 {
        match self {
            Conv::SysV => CALLER_SAVED,
            Conv::Win64 => WIN64_CALLER_SAVED,
        }
    }
}

/// The functions of a module that receive a vector of 16 bytes whole in a
/// register of SSE ([`ryvex_ir::Function::quads`]) or return one in xmm0
/// (`quad_ret`), by name. A direct call that gives such a function its
/// parameters, of their types, places them as the function receives them,
/// and reads its result so: a call of the IR cannot say it otherwise. (A
/// call of another signature, such as one compiled before the function
/// joined the module, places its values as any call does.)
#[derive(Default)]
pub struct Callees<'a> {
    quads: HashMap<&'a str, &'a ryvex_ir::Function>,
    /// The functions of other modules without variable arguments
    /// ([`ryvex_ir::Module::fixed`]).
    fixed: HashSet<&'a str>,
}

impl<'a> Callees<'a> {
    /// Those of a module.
    pub fn of(module: &'a ryvex_ir::Module) -> Callees<'a> {
        let quads = |f: &&ryvex_ir::Function| (!f.quads.is_empty() || f.quad_ret) && f.conv != ryvex_ir::Conv::Swift;
        Callees {
            quads: module.functions.iter().filter(quads).map(|f| (f.name.as_str(), f)).collect(),
            fixed: module.fixed.iter().map(String::as_str).collect(),
        }
    }

    /// The function a call by name with arguments of these types gives its
    /// parameters to, if it is one of them.
    fn of_call(&self, name: &str, types: &[Type]) -> Option<&'a ryvex_ir::Function> {
        let f = *self.quads.get(name)?;
        (types.len() >= f.params.len() && types[..f.params.len()] == f.params[..]).then_some(f)
    }
}

/// How `c ? a : b`, of floats chosen by a comparison of floats `c`, is
/// computed without a jump, as clang computes it: `maxsd` or `minsd` when
/// it chooses the greater or the smaller of the two compared (strictly:
/// what those give for a NaN and for two zeros); else, with AVX, a mask of
/// the comparison and `vblendvpd`.
fn float_choice(f: &ryvex_ir::Function, c: Value, a: Value, b: Value, avx: bool) -> Option<FloatSelect> {
    let I::Fcmp(cond, x, y) = *f.inst(c) else { return None };
    let t = f.ty(a)?;
    if !matches!(t, Type::F32 | Type::F64) || f.ty(x) != Some(t) || f.ty(b) != Some(t) {
        return None;
    }
    Some(match cond {
        FCond::Gt if (a, b) == (x, y) => FloatSelect::Op(FOp::Max, x, y),
        FCond::Gt if (a, b) == (y, x) => FloatSelect::Op(FOp::Min, y, x),
        FCond::Lt if (a, b) == (x, y) => FloatSelect::Op(FOp::Min, x, y),
        FCond::Lt if (a, b) == (y, x) => FloatSelect::Op(FOp::Max, y, x),
        _ if !avx => return None,
        // `gt` and `ge` as `lt` and `le` of the operands swapped.
        FCond::Eq => FloatSelect::Blend { pred: 0, x, y, t: a, f: b },
        FCond::Lt => FloatSelect::Blend { pred: 1, x, y, t: a, f: b },
        FCond::Le => FloatSelect::Blend { pred: 2, x, y, t: a, f: b },
        FCond::Ne => FloatSelect::Blend { pred: 4, x, y, t: a, f: b },
        FCond::Gt => FloatSelect::Blend { pred: 1, x: y, y: x, t: a, f: b },
        FCond::Ge => FloatSelect::Blend { pred: 2, x: y, y: x, t: a, f: b },
    })
}

/// The choices of floats that a branch on a comparison of floats makes
/// (`x > y ? x : y`: a diamond or a triangle of empty blocks, and the one
/// phi of the block where they join) become `select`s at the end of the
/// block of the branch, where [`float_choice`] computes them without a
/// jump, as LLVM's SimplifyCFG speculates them for its backend: with
/// `maxsd` or `minsd`, and with AVX by a mask and `vblendvpd`. The empty
/// blocks are left unreachable. `None` when there is none.
pub fn if_convert(f: &ryvex_ir::Function) -> Option<ryvex_ir::Function> {
    let avx = ryvex_codegen::cpu::current().has(Features::AVX);
    let cfg = ryvex_ir::analysis::Cfg::new(f);
    let uses = f.use_counts();
    let empty_from = |x: Block, b: Block| {
        f.block(x).insts.is_empty() && cfg.preds[x.index()] == [b] && matches!(f.block(x).term, Term::Jump(_))
    };
    let mut changes = vec![];
    for b in f.block_ids() {
        let Term::Br(c, then, other) = f.block(b).term else { continue };
        if then == other || uses[c.index()] != 1 || !f.block(b).insts.contains(&c) {
            continue;
        }
        let target = |x: Block| match f.block(x).term {
            Term::Jump(j) => j,
            _ => x,
        };
        // The join, and the block each value comes from: the arm, or `b`.
        let (join, from_then, from_other) =
            if empty_from(then, b) && empty_from(other, b) && target(then) == target(other) {
                (target(then), then, other)
            } else if empty_from(then, b) && target(then) == other {
                (other, then, b)
            } else if empty_from(other, b) && target(other) == then {
                (then, b, other)
            } else {
                continue;
            };
        if join == b {
            continue;
        }
        let mut preds = cfg.preds[join.index()].to_vec();
        preds.sort();
        let mut want = vec![from_then, from_other];
        want.sort();
        if preds != want {
            continue;
        }
        let phis: Vec<Value> =
            f.block(join).insts.iter().copied().take_while(|&v| matches!(f.inst(v), I::Phi(_))).collect();
        let [phi] = phis[..] else { continue };
        let I::Phi(incoming) = f.inst(phi) else { unreachable!() };
        let from = |x: Block| incoming.iter().find(|(p, _)| *p == x).map(|&(_, v)| v);
        let (Some(a), Some(z)) = (from(from_then), from(from_other)) else { continue };
        if float_choice(f, c, a, z, avx).is_some() {
            changes.push((b, c, a, z, join, phi, [then, other]));
        }
    }
    if changes.is_empty() {
        return None;
    }
    let mut g = f.clone();
    // A choice between the results of others (`max(x, min(y, z))`): the phis
    // of those made already are gone.
    let mut made: HashMap<Value, Value> = HashMap::new();
    for (b, c, a, z, join, phi, arms) in changes {
        let [a, z] = [a, z].map(|v| made.get(&v).copied().unwrap_or(v));
        let s = g.add_inst(I::Select(c, a, z), g.ty(phi));
        g.block_mut(b).insts.push(s);
        g.block_mut(b).term = Term::Jump(join);
        for arm in arms.into_iter().filter(|&x| x != join) {
            g.block_mut(arm).term = Term::Trap;
        }
        g.block_mut(join).insts.retain(|&v| v != phi);
        g.replace_uses(phi, s);
        made.insert(phi, s);
    }
    Some(g)
}

/// A part of the bits of a float put together by [`Lower::bits_of_floats`]:
/// those of a float `and` a mask, or a constant.
#[derive(Clone, Copy, Debug)]
enum BitsPart {
    Masked(Value, u64),
    Const(u64),
}

/// The constant of 16 bytes whose lanes of floats (`double`) or doubles
/// are each `bits`.
fn lanes16(double: bool, bits: u64) -> [u8; 16] {
    let lanes = if double {
        bits as u128 | (bits as u128) << 64
    } else {
        (bits & 0xffff_ffff) as u128 * 0x0000_0001_0000_0001_0000_0001_0000_0001
    };
    lanes.to_le_bytes()
}

/// The immediate of `roundsd` and its kin (see [`Sse::ROUNDSD`]) for a
/// rounding to an integer, the flag of inexact results kept clear: of its
/// own mode, or of the one of MXCSR for `frint`; none for `fround`, which
/// they have no mode for.
fn round_imm(op: UnOp) -> Option<u8> {
    Some(match op {
        UnOp::FNearest => 8,
        UnOp::FFloor => 9,
        UnOp::FCeil => 10,
        UnOp::FTrunc => 11,
        UnOp::FRint => 12,
        _ => return None,
    })
}

/// A choice of floats without a jump ([`float_choice`]): an
/// operation of two of them (`maxsd x, y`), or `t` where the comparison
/// `pred` of `x` and `y` holds, `f` where not. Or, without AVX, `t` where
/// `x` is a NaN (`x != x`, as `llvm.minnum` is written), `f` where not:
/// `ucomisd x, x` sets the parity flag alone for that (see
/// [`Lower::float_select`]).
enum FloatSelect {
    Op(FOp, Value, Value),
    Blend { pred: u8, x: Value, y: Value, t: Value, f: Value },
    Unordered { x: Value, t: Value, f: Value },
}

struct Lower<'a> {
    p: &'a Prepared,
    /// The convention of the functions of C of the system, and that of this
    /// function.
    system: Conv,
    conv: Conv,
    /// Whether inline assembly names the symbols of its operands in memory.
    by_name: bool,
    /// Whether the call being lowered may come back to a landing block of
    /// the unwinder of the Unix systems.
    lands: bool,
    /// The condition of the last choice, whose flags are there while so many
    /// instructions are written.
    chosen: Option<(Value, Cc, usize)>,
    /// Whether the call being lowered ends the function, and may be a jump
    /// ([`ryvex_ir::siblings`]).
    last: bool,
    /// The call was one: the block returns no more.
    left: bool,
    /// Whether the function holds vectors of 32 bytes.
    ymm: bool,
    /// Whether the module defines a symbol: calls to the others set `al`.
    defined: &'a dyn Fn(&str) -> bool,
    /// System V: the functions of the module with vectors of 16 bytes.
    callees: &'a Callees<'a>,
    code: VCode<Inst>,
    vregs: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<Value>,
    /// The number of tables of jumps ([`Inst::TableJmp`]).
    tables: usize,
    /// What goes at the end of the first block.
    before: Vec<Inst>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
    /// The stores that make an operation on a load of their bytes
    /// ([`Lower::read_modify_write`]).
    rmw: HashMap<Value, (BinOp, Value)>,
    /// The `and`s of a load compared with 0, tested in memory
    /// ([`Lower::bits_in_memory`]).
    tested_mem: HashMap<Value, BitsInMemory>,
    /// The operand of each multiplication-addition read last there, which
    /// the instruction then writes: `vfmadd231sd` for the addend,
    /// `vfmadd213sd` for a factor ([`Lower::fma`]).
    fma_dst: HashMap<Value, Value>,
    /// The load each multiplication-addition reads from memory itself
    /// ([`Inst::FmaMem`]).
    fma_mem: HashMap<Value, Value>,
    /// The `i32` of which nothing reads the high half of their register,
    /// which may be anything ([`ryvex_codegen::bits::low_halves`]).
    low_halves: Vec<bool>,
    /// The comparisons of which only the low byte of their register is
    /// read: the others may be anything ([`Lower::low_byte`]).
    low_bytes: Vec<bool>,
    /// The `i8` and `i16` of which nothing reads the bits above in their
    /// register, which may be anything ([`ryvex_codegen::bits::low_parts`]).
    low_parts: Vec<bool>,
    /// The loads read once, by an extension with their sign: that one, whose
    /// register the load writes (`movsx rax, dword [mem]`).
    signed_loads: HashMap<Value, Value>,
    /// The values read only to know whether they are 0, a conversion or
    /// what a caller or a callee gave, whose bits above are unknown: what to
    /// test instead, and at which size (see [`only_tested`]).
    tested_at: Vec<Option<(Value, Size)>>,
    /// The rotations: the value turned, and by how many bits
    /// ([`ryvex_codegen::bits::rotation`]).
    rotations: HashMap<Value, (Value, Turn)>,
    /// The products of two `i64` of which both halves are wanted in a block,
    /// one `mul`: of the first of the two instructions the other one, which
    /// has none (that one is a key too).
    products: HashMap<Value, Option<Value>>,
    /// The operation of the block whose overflow its branch asks for, made
    /// there ([`ryvex_codegen::overflow`]).
    checked: Option<Checked>,
    /// The loads of another block that the operations reading them read
    /// again from memory (see [`ryvex_codegen::reread`]): not made where
    /// they are.
    reread: Vec<bool>,
    /// The comparisons that read the flags of the one before the jump to their
    /// block, each with that one ([`ryvex_codegen::flags::left_by_the_jump`]).
    known: HashMap<Value, Value>,
    /// How many of them read each value.
    unread: HashMap<Value, u32>,
    /// The address of the result, which a function of the Windows convention
    /// that receives one and returns nothing else gives back in rax.
    sret: Option<Reg>,
    /// The block being lowered.
    at: Block,
    /// The operation lowered is on vectors of 32 bytes: the instructions of
    /// VEX are those of ymm registers (see [`simd`]).
    wide: bool,
}

/// The values that nothing reads but to know whether they are 0 (a branch, a
/// comparison with 0, an extension or a truncation read by such ones only):
/// a conversion, for which what it converts is tested, at the size of the
/// bits it keeps; a parameter or the result of a call, whose bits above
/// need not be cleared then.
fn only_tested(p: &Prepared) -> Vec<Option<(Value, Size)>> {
    let f = &p.func;
    let int = |x: Value| f.ty(x).is_some_and(Type::is_int);
    let mut tests = vec![0u32; f.insts.len()];
    let mut out = vec![None; f.insts.len()];
    for b in f.block_ids() {
        if let Term::Br(c, ..) = f.block(b).term {
            tests[c.index()] += 1;
        }
        for &v in &f.block(b).insts {
            if let I::Icmp(ICond::Eq | ICond::Ne, a, z) = *f.inst(v)
                && matches!(f.inst(z), I::Iconst(0))
            {
                tests[a.index()] += 1;
            }
        }
    }
    let alone = |tests: &[u32], v: Value| tests[v.index()] > 0 && tests[v.index()] == p.uses[v.index()];
    // A conversion comes after what it reads, in the blocks as in one.
    for &b in p.cfg.rpo.iter().rev() {
        for &v in f.block(b).insts.iter().rev() {
            if let I::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, x) = *f.inst(v)
                && int(v)
                && int(x)
                && alone(&tests, v)
            {
                tests[x.index()] += 1;
            }
        }
    }
    for &v in p.cfg.rpo.iter().flat_map(|&b| &f.block(b).insts) {
        if !int(v) || !alone(&tests, v) {
            continue;
        }
        let own = Some((v, mem_size(f.value_type(v))));
        out[v.index()] = match *f.inst(v) {
            I::Param(_) => own,
            _ if f.inst(v).is_call() => own,
            I::Cast(op @ (CastOp::Zext | CastOp::Sext | CastOp::Trunc), x) if int(x) => {
                let own = mem_size(f.value_type(v));
                // Not what the instructions of a block may leave out, nor a
                // phi, which the copies of a loop may write before its
                // branch.
                let there = match *f.inst(x) {
                    I::Param(_) => true,
                    I::Bin(op, ..) => op != BinOp::And,
                    _ => f.inst(x).is_call(),
                };
                match out[x.index()] {
                    Some((x, s)) if op == CastOp::Trunc => Some((x, own.min(s))),
                    None if op == CastOp::Trunc && there => Some((x, own)),
                    given => given,
                }
            }
            _ => None,
        };
    }
    out
}

pub fn op_size(t: Type) -> Size {
    if matches!(t, Type::I64 | Type::Ptr) { Size::Q } else { Size::D }
}

pub fn mem_size(t: Type) -> Size {
    match t.bytes() {
        1 => Size::B,
        2 => Size::W,
        4 => Size::D,
        _ => Size::Q,
    }
}

fn class(t: Type) -> Class {
    if t.is_wide() {
        Class::Wide
    } else if t.is_vector() {
        Class::Vector
    } else if t.is_float() {
        Class::Float
    } else {
        Class::Int
    }
}

/// Whether a value of the type is in an XMM register: a float, a vector.
fn in_xmm(t: Type) -> bool {
    t.is_float() || t.is_vector()
}

fn icc(c: ICond) -> Cc {
    match c {
        ICond::Eq => Cc::E,
        ICond::Ne => Cc::Ne,
        ICond::Slt => Cc::L,
        ICond::Sle => Cc::Le,
        ICond::Sgt => Cc::G,
        ICond::Sge => Cc::Ge,
        ICond::Ult => Cc::B,
        ICond::Ule => Cc::Be,
        ICond::Ugt => Cc::A,
        ICond::Uge => Cc::Ae,
    }
}

/// What sets the flags of `x & y` compared with 0, the `and` not made (see
/// [`Lower::tested`]).
enum Tested {
    /// `test x, y`.
    Regs { s: Size, x: Value, y: Value },
    /// `test x, imm`.
    Imm { s: Size, x: Value, imm: i32 },
    /// `bt x, bit`: the bit is the carry.
    Bit { x: Value, bit: u8 },
    /// `bt x, at`: the same, of a number computed ([`Lower::bit_at`]).
    BitAt { s: Size, x: Value, at: Value },
    /// `test [at + off], imm` ([`Lower::bits_in_memory`]).
    Mem(BitsInMemory),
}

/// The bits of a load read only to know whether one of them is set, tested
/// where they are: `test s [at + off], imm`.
#[derive(Clone, Copy)]
struct BitsInMemory {
    s: Size,
    at: Value,
    off: i32,
    imm: i32,
}

/// Where the arguments of a call go: a register, or 8 bytes on the stack;
/// the high half of a register of SSE (that of a vector of 16 bytes,
/// see [`classify_quads`]).
#[derive(Clone, Copy, Debug)]
pub enum ArgLoc {
    Reg(u8),
    Stack(u32),
    High(u8),
}

pub fn classify(types: &[Type]) -> (Vec<ArgLoc>, u32) {
    classify_quads(types, &[])
}

/// The same, with the vectors of 16 bytes of the parameters of a function
/// ([`ryvex_ir::Function::quads`]): the value at each index of `quads`
/// and the next are the two halves of one, which takes one register of SSE
/// whole (the low half in its low 64 bits), or 16 bytes of the stack at a
/// multiple of 16 once the eight are taken. A call of such a function of
/// the module places them so ([`Callees`]); the other calls that pass one
/// go through [`ryvex_codegen::sysv`].
pub fn classify_quads(types: &[Type], quads: &[u32]) -> (Vec<ArgLoc>, u32) {
    let (mut ni, mut nf, mut stack) = (0, 0, 0);
    // The place of the high half of the vector before it.
    let mut high = None;
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if let Some(loc) = high.take() {
                loc
            } else if t.is_wide() {
                // A vector of 32 bytes: a ymm register (AVX), or 32 bytes
                // of the stack at a multiple of 32, which the backend
                // refuses (see [`refuse_wide_on_stack`]).
                if nf < 8 {
                    nf += 1;
                    ArgLoc::Reg(XMM0 + nf - 1)
                } else {
                    stack = u32::next_multiple_of(stack, 4) + 4;
                    ArgLoc::Stack(stack - 4)
                }
            } else if t.is_vector() {
                // A vector of the IR: a register of SSE, or 16 bytes of the
                // stack at a multiple of 16.
                if nf < 8 {
                    nf += 1;
                    ArgLoc::Reg(XMM0 + nf - 1)
                } else {
                    stack = u32::next_multiple_of(stack, 2) + 2;
                    ArgLoc::Stack(stack - 2)
                }
            } else if quads.contains(&(i as u32)) {
                if nf < 8 {
                    nf += 1;
                    high = Some(ArgLoc::High(XMM0 + nf - 1));
                    ArgLoc::Reg(XMM0 + nf - 1)
                } else {
                    stack = u32::next_multiple_of(stack, 2) + 2;
                    high = Some(ArgLoc::Stack(stack - 1));
                    ArgLoc::Stack(stack - 2)
                }
            } else if t.is_float() && nf < 8 {
                nf += 1;
                ArgLoc::Reg(XMM0 + nf - 1)
            } else if !t.is_float() && ni < 6 {
                ni += 1;
                ArgLoc::Reg(INT_ARGS[ni as usize - 1])
            } else {
                stack += 1;
                ArgLoc::Stack(stack - 1)
            }
        })
        .collect();
    (locs, stack)
}

/// The Windows convention: the first four arguments in rcx, rdx, r8, r9 or,
/// for floats, xmm0 to xmm3, the register being chosen by the position of the
/// argument; the others on the stack, above the 32 bytes every call leaves
/// for the callee to keep its register arguments in. `Stack(n)` is here the
/// n-th word of that whole area: argument `n`, from the fifth.
pub fn classify_win64(types: &[Type]) -> (Vec<ArgLoc>, u32) {
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, t)| match (i < 4, t.is_float()) {
            (true, true) => ArgLoc::Reg(XMM0 + i as u8),
            (true, false) => ArgLoc::Reg(WIN64_INT_ARGS[i]),
            (false, _) => ArgLoc::Stack(i as u32),
        })
        .collect();
    (locs, types.len().max(4) as u32)
}

/// The convention whose pair of XMM registers a function of a system of the
/// convention `system` keeps for the values that are in memory: xmm4 and
/// xmm5 where all is as on Windows; else xmm14 and xmm15, as in System V,
/// which passes arguments in the first two: in a function that calls one of
/// System V, or that is one.
pub fn scratch_convention(f: &ryvex_ir::Function, system: Conv) -> Conv {
    let calls = |i: &I| matches!(i, I::CallAs(ryvex_ir::Conv::SysV, ..));
    let sysv = system.of(f.conv) == Conv::SysV
        || system == Conv::SysV
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| calls(f.inst(v)));
    if sysv { Conv::SysV } else { Conv::Win64 }
}

/// Where the arguments go in a convention of the IR, on System V: for Swift,
/// the address of the result (`sret`) in rax, the last two arguments in r13
/// (context) and r12 (error), the others as in C.
pub fn classify_for(conv: ryvex_ir::Conv, sret: bool, types: &[Type]) -> (Vec<ArgLoc>, u32) {
    if conv != ryvex_ir::Conv::Swift {
        return classify(types);
    }
    let first = sret as usize;
    let (mut locs, stack) = classify(&types[first..types.len() - 2]);
    if sret {
        locs.insert(0, ArgLoc::Reg(RAX));
    }
    locs.extend([ArgLoc::Reg(R13), ArgLoc::Reg(R12)]);
    (locs, stack)
}

/// The registers of the results of a call: integers in rax, rdx, rcx and
/// r8, then `floats` floats from xmm0. `None` when they do not fit: results
/// are never in memory (see [`ryvex_codegen::results`]). The first `2 *
/// whole` results are the halves of xmm0 (and of xmm1), the low one first
/// (see [`xmm_whole`]).
fn result_regs(types: &[Type], floats: u8, whole: usize) -> Option<Vec<u8>> {
    let (mut ni, mut nf) = (0, whole as u8);
    types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if i < 2 * whole {
                Some(XMM0 + i as u8 / 2)
            } else if in_xmm(*t) {
                nf += 1;
                (nf <= floats).then_some(XMM0 + nf - 1)
            } else {
                ni += 1;
                [RAX, RDX, RCX, R8].get(ni - 1).copied()
            }
        })
        .collect()
}

/// How many registers of SSE the first results of a function of the
/// convention `ir`, on a system of the convention `system`, fill whole, two
/// `f64` in each, the low half first: in the convention of Windows, results that begin with
/// two `f64` are xmm0 whole, and four `f64` alone are xmm0 and xmm1. That
/// is where the convention returns a value of 16 bytes (an `__int128`, a
/// vector of SSE) or a vector of 32 bytes (in two registers, as the backend
/// of LLVM does without AVX), which the front-ends give as the `f64` of its
/// bits. It has no function of several results otherwise, so nothing
/// else is in xmm1 after xmm0 whole. A caller that reads the first result
/// only finds it in xmm0 all the same.
pub fn xmm_whole(ir: ryvex_ir::Conv, system: Conv, types: &[Type]) -> usize {
    if system.of(ir) != Conv::Win64 || types.len() < 2 || types[..2] != [Type::F64, Type::F64] {
        return 0;
    }
    if types.len() == 4 && types.iter().all(|&t| t == Type::F64) { 2 } else { 1 }
}

/// The registers of the results of a function of the convention `ir`, on a
/// system of the convention `system`: integers in rax, rdx, rcx and r8, floats
/// in xmm0 to xmm7, the registers of the arguments (xmm0 to xmm5 for Windows,
/// where a call keeps the others, and two `f64` first in xmm0 whole, see
/// [`xmm_whole`]). For Swift, the first (the error) in r12, then up to four
/// integers and four floats. `None` when they do not fit.
pub fn result_regs_for(ir: ryvex_ir::Conv, system: Conv, types: &[Type]) -> Option<Vec<u8>> {
    match (ir, types.split_first()) {
        (ryvex_ir::Conv::Swift, Some((_, rest))) => {
            Some(std::iter::once(R12).chain(result_regs(rest, 4, 0)?).collect())
        }
        _ => result_regs(types, if system.of(ir) == Conv::Win64 { 6 } else { 8 }, xmm_whole(ir, system, types)),
    }
}

/// Refuses a function that receives a vector of 32 bytes on the stack, or
/// passes one there: after eight vectors and floats in registers, System V
/// wants it at a multiple of 32, which the frame, aligned to 16, is not.
pub fn refuse_wide_on_stack(f: &ryvex_ir::Function) -> ryvex_codegen::Result<()> {
    let on_stack = |types: &[Type], quads: &[u32]| {
        let (locs, _) = classify_quads(types, quads);
        types.iter().zip(&locs).any(|(t, l)| t.is_wide() && matches!(l, ArgLoc::Stack(_)))
    };
    let calls = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| match f.inst(v) {
        I::Call(_, args, _) | I::CallInd(_, args, _) | I::CallAs(_, _, args, _) => {
            let types: Vec<Type> = args.iter().map(|&a| f.value_type(a)).collect();
            on_stack(&types, &[])
        }
        _ => false,
    });
    if calls || on_stack(&f.params, &f.quads) {
        return Err(ryvex_codegen::Error(format!(
            "@{}: a vector of 32 bytes on the stack, after eight vectors and floats in registers, is not \
             compiled for x86-64",
            f.name
        )));
    }
    Ok(())
}

/// Lowers a function. `defined` tells which symbols its module defines:
/// before a call to any other symbol, and before every indirect call, `al`
/// receives the number of vector registers holding arguments, as the System V
/// convention wants for functions with variable arguments (the others ignore
/// it, and [`ryvex_ir::Module::fixed`] says of some that they are others).
pub fn lower(p: &Prepared, defined: &dyn Fn(&str) -> bool) -> Lowered {
    lower_in(p, defined, &Callees::default(), false)
}

/// As [`lower`], the calls to the functions of `callees` placing the
/// vectors of 16 bytes they take and return as they do; `by_name`: inline
/// assembly may name the symbols of its operands in memory.
pub fn lower_in(p: &Prepared, defined: &dyn Fn(&str) -> bool, callees: &Callees, by_name: bool) -> Lowered {
    lower_with(p, defined, callees, Conv::SysV, by_name)
}

/// What one instruction of BMI makes of an operation and one of its operands
/// ([`Lower::few_bits`]).
enum FewBits {
    /// `x & !y`, `not` the inverted bits.
    Not { x: Value, y: Value, not: Value },
    /// An operation on the lowest bit of `x`, `from` its other operand.
    Lowest { op: LowestBit, x: Value, from: Value },
    /// The number of the highest bit of `x`, `none` for no bit, and `add`
    /// more; `zeros` is that of the zeros above it, and `from` this one or
    /// its low half. (`bsr`, of every processor.)
    Highest { x: Value, from: Value, zeros: Value, none: u64, add: i32 },
}

impl FewBits {
    /// The operand that is not made then.
    fn made(&self) -> Value {
        match *self {
            FewBits::Not { not, .. } => not,
            FewBits::Lowest { from, .. } | FewBits::Highest { from, .. } => from,
        }
    }
}

/// What [`Lower::reads_again`] knows of the function: the block of each
/// instruction, and the comparisons of floats that a choice computes in
/// registers ([`Lower::float_select`]).
struct Seen {
    block: Vec<Option<Block>>,
    chosen: Vec<bool>,
}

/// Lowers a function for a system of the C convention `conv`: that of the
/// function and of its calls, but of those the IR says otherwise.
/// With the Windows convention, the calls for which the System V one sets
/// `al` copy each float argument held in a register to the integer register
/// of the same position, as functions with variable arguments want there.
pub fn lower_for(p: &Prepared, defined: &dyn Fn(&str) -> bool, conv: Conv) -> Lowered {
    lower_with(p, defined, &Callees::default(), conv, false)
}

fn lower_with(p: &Prepared, defined: &dyn Fn(&str) -> bool, callees: &Callees, system: Conv, by_name: bool) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        system,
        conv: system.of(f.conv),
        by_name,
        lands: false,
        last: false,
        left: false,
        chosen: None,
        ymm: f.insts.iter().any(|i| i.ty.is_some_and(Type::is_wide)),
        defined,
        callees,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        vregs: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        tables: 0,
        before: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        rmw: HashMap::new(),
        tested_mem: HashMap::new(),
        fma_dst: HashMap::new(),
        fma_mem: HashMap::new(),
        low_halves: ryvex_codegen::bits::low_halves(f, false),
        low_bytes: vec![false; f.insts.len()],
        low_parts: ryvex_codegen::bits::low_parts(f),
        signed_loads: HashMap::new(),
        tested_at: only_tested(p),
        at: Block(0),
        rotations: HashMap::new(),
        products: HashMap::new(),
        checked: None,
        reread: vec![],
        known: HashMap::new(),
        unread: HashMap::new(),
        sret: None,
        wide: false,
    };
    // A load of a float of another block, read only by operations of
    // floats, multiplication-additions and comparisons that may read its
    // bytes again (see [`Lower::reads_again`]). The block of each
    // instruction, and the comparisons that a choice of floats computes in
    // registers.
    let mut seen = Seen { block: vec![None; f.insts.len()], chosen: vec![false; f.insts.len()] };
    for &b in &p.order {
        for &v in &f.block(b).insts {
            seen.block[v.index()] = Some(b);
            if let I::Select(c, ..) = *f.inst(v)
                && l.float_select(v).is_some()
            {
                seen.chosen[c.index()] = true;
            }
        }
    }
    // The low and the high half of one product.
    for &b in &p.order {
        let insts = &f.block(b).insts;
        for (i, &v) in insts.iter().enumerate() {
            let I::Bin(BinOp::UMulH | BinOp::SMulH, x, y, _) = *f.inst(v) else { continue };
            let same = |&&w: &&Value| {
                matches!(*f.inst(w), I::Bin(BinOp::Mul, p, q, _) if (p, q) == (x, y) || (p, q) == (y, x))
                    && p.uses[w.index()] > 0
                    && !l.products.contains_key(&w)
            };
            if let Some(&low) = insts.iter().find(same) {
                let after = insts[i..].contains(&low);
                let (first, second) = if after { (v, low) } else { (low, v) };
                l.products.insert(first, Some(second));
                l.products.insert(second, None);
            }
        }
    }
    // Two shifts of a value put together are a rotation of it.
    for &b in &p.order {
        let insts = &f.block(b).insts;
        for &v in insts {
            if let Some(r) = ryvex_codegen::bits::rotation(f, v, insts, &p.uses, true) {
                r.shifts.iter().chain(&r.idle).for_each(|s| l.fused[s.index()] = true);
                l.rotations.insert(v, (r.value, r.by));
            }
        }
    }
    l.reread = ryvex_codegen::reread::loads(f, &p.cfg, &|u, x| l.reads_again(u, x, &seen), &|_| false);
    for (fused, &again) in l.fused.iter_mut().zip(&l.reread) {
        *fused |= again;
    }
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let I::Cast(CastOp::Sext, x) = *f.inst(v)
            && matches!(f.inst(x), I::Load(..))
            && p.uses[x.index()] == 1
            && !l.reread[x.index()]
            && matches!(f.ty(v), Some(Type::I32 | Type::I64))
        {
            l.signed_loads.insert(x, v);
        }
    }
    // A comparison of integers that only branches read is made again by
    // each, in whatever block: `cmp` and `jcc`, which the processor fuses,
    // rather than `setcc`, `movzx`, then `test` and `jcc` at each branch
    // (the test of a loop rotated, read at its head and at its end). So is
    // it by the choices of its block, `cmp` and `cmov`.
    let mut branches = vec![0u32; f.insts.len()];
    for &b in &p.order {
        if let Term::Br(c, ..) = f.block(b).term {
            branches[c.index()] += 1;
        }
    }
    for &b in &p.order {
        for &v in &f.block(b).insts {
            if let I::Select(c, x, y) = *f.inst(v)
                && c != x
                && c != y
                && f.ty(v).is_some_and(|t| !t.is_vector())
                && seen.block[c.index()] == Some(b)
            {
                branches[c.index()] += 1;
            }
        }
    }
    for &b in &p.order {
        for &c in &f.block(b).insts {
            if let I::Icmp(..) = f.inst(c)
                && branches[c.index()] > 0
                && branches[c.index()] == p.uses[c.index()]
            {
                l.fused[c.index()] = true;
            }
        }
    }
    // The bits of a value (`and x, y`) read only by a comparison with 0, a
    // branch or a choice: these test them, `test x, y`, and the `and` is not
    // made, nor the copy of `x` before it.
    for &b in &p.order {
        let bits = |c: Value| p.uses[c.index()] == 1 && l.tested(ICond::Ne, c).is_some();
        let mut made: Vec<Value> = vec![];
        // One bit of a value, whose number is not a constant: `bt`.
        let one = |c: Value| l.bit_at(c).filter(|b| !l.reread[b.1.index()] && !l.reread[b.2.index()]).map(|b| b.0);
        for &v in &f.block(b).insts {
            match *f.inst(v) {
                I::Icmp(ICond::Eq | ICond::Ne, a, z) if bits(a) && matches!(f.inst(z), I::Iconst(0)) => {
                    made.push(a);
                    made.extend(one(a));
                }
                I::Icmp(_, a, z) if bits(a) && matches!(f.inst(z), I::Iconst(0)) => made.push(a),
                I::Select(c, ..) if bits(c) => {
                    made.push(c);
                    made.extend(one(c));
                }
                _ => {}
            }
        }
        if let Term::Br(c, ..) = f.block(b).term
            && bits(c)
        {
            made.push(c);
            made.extend(one(c));
        }
        made.iter().for_each(|m| l.fused[m.index()] = true);
    }
    let compares = |c: Value| match *f.inst(c) {
        I::Icmp(_, a, _) => {
            l.fused[c.index()] && !l.fused[a.index()] && l.tested_at[a.index()].is_none() && !l.reread[a.index()]
        }
        _ => false,
    };
    for (again, c) in ryvex_codegen::flags::left_by_the_jump(p, &compares) {
        l.known.insert(again, c);
        f.inst(again).for_each_arg(|x| *l.unread.entry(x).or_default() += 1);
    }
    l.comparisons_of_a_byte();
    l.conversions_of_counts();
    // The registers cleared before a return would be those of the arguments.
    let clears = ryvex_codegen::zero_regs::current().is_some();
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
        if bi == 0 {
            l.params();
        }
        let data = f.block(b);
        l.lands = system == Conv::SysV && matches!(data.term, Term::Invoke(..));
        let last = if clears { None } else { ryvex_ir::siblings::jump(f, b) };
        l.left = false;
        l.chosen = None;
        // A statement that jumps to blocks itself.
        let goto = ryvex_asm::gotos::at_end(ryvex_asm::Machine::X86_64, f, b, &p.uses)
            .filter(|_| p.latch[b.index()].is_none());
        for v in goto.iter().flat_map(|g| [Some(g.statement), g.compared]).flatten() {
            l.fused[v.index()] = true;
        }
        // A comparison of floats too, but of equality: `ucomisd` and the
        // jump on one flag.
        if let Term::Br(c, ..) = data.term
            && let I::Icmp(..) | I::Fcmp(FCond::Gt | FCond::Ge | FCond::Lt | FCond::Le, ..) = f.inst(c)
            && p.uses[c.index()] == 1
            && let Some(at) = data.insts.iter().position(|&x| x == c)
        {
            // Made at the jump, a comparison that reads a float again from
            // memory would read what a store between them wrote.
            let again = match *f.inst(c) {
                I::Fcmp(_, a, b) => l.reread[a.index()] || l.reread[b.index()],
                _ => false,
            };
            l.fused[c.index()] = !again || data.insts[at + 1..].iter().all(|&y| l.pure(y));
        }
        // A shift by 1 to 3 that only an addition of the block reads is the
        // scaled index of a `lea`.
        for &v in &data.insts {
            if let Some((_, shl, cast)) = l.scaled_add(v)
                && data.insts.contains(&shl)
                && cast.is_none_or(|c| data.insts.contains(&c))
            {
                l.fused[shl.index()] = true;
                if let Some(c) = cast {
                    l.fused[c.index()] = true;
                }
            }
        }
        // A store of an operation of integers on a load of the same bytes,
        // each read there alone, with nothing between the load and the
        // store that touches memory: one instruction, `add [mem], x` (see
        // [`Lower::read_modify_write`]).
        for (k, &v) in data.insts.iter().enumerate() {
            if let Some((op, y, made)) = l.read_modify_write(v, &data.insts[..k]) {
                made.iter().for_each(|m| l.fused[m.index()] = true);
                l.rmw.insert(v, (op, y));
            }
        }
        // What an instruction of BMI makes of an operation with an operand
        // read there alone.
        for (k, &v) in data.insts.iter().enumerate() {
            if !l.fused[v.index()]
                && let Some(bits) = l.few_bits(v)
                && let made = bits.made()
                && let zeros = if let FewBits::Highest { zeros, .. } = bits { zeros } else { made }
                && [made, zeros].iter().all(|x| data.insts[..k].contains(x))
                && ![v, made, zeros].iter().any(|&x| f.inst(x).args().iter().any(|y| l.fused[y.index()]))
            {
                l.fused[made.index()] = true;
                l.fused[zeros.index()] = true;
            }
        }
        // An addition read only as the address of loads and stores of the
        // block is the base and the index of their memory operands: the
        // addition is not made (`[rbp + rdi + 8]` for each access of
        // `&a[j]`, no `lea` before them).
        let here: std::collections::HashSet<Value> = data.insts.iter().copied().collect();
        let mut reads: Vec<(Value, u32)> = vec![];
        for &v in &data.insts {
            let a = match *f.inst(v) {
                I::Load(a, _) => a,
                I::Store(x, a, _) if x != a => a,
                I::Asm(ref asm) => match ryvex_codegen::asm::prefetched(asm) {
                    Some((_, a, _)) => a,
                    None => continue,
                },
                _ => continue,
            };
            match reads.iter_mut().find(|(x, _)| *x == a) {
                Some((_, n)) => *n += 1,
                None => reads.push((a, 1)),
            }
        }
        for (a, n) in reads {
            if let Some((_, _, _, made)) = l.indexed_read(a, n)
                && made.iter().all(|m| here.contains(m))
            {
                for m in made {
                    l.fused[m.index()] = true;
                }
            }
        }
        // A load of an integer read once, by an operation of integers or
        // a comparison of the block after it, is its memory operand (`add
        // eax, [mem]`, `cmp [mem], 3`) when nothing between them touches
        // memory (see [`Lower::foldable_int_load`]).
        for (k, &v) in data.insts.iter().enumerate() {
            if let Some(x) = l.foldable_int_load(v, &data.insts[..k], &data.insts[k + 1..], &data.term) {
                l.fused[x.index()] = true;
            }
        }
        // The bits of such a load compared with 0 (`test [mem], 4`), or the
        // load itself by the branch of the block (`cmp [mem], 0`).
        for (k, &v) in data.insts.iter().enumerate() {
            let bits = match *f.inst(v) {
                I::Icmp(ICond::Eq | ICond::Ne, a, z) if matches!(f.inst(z), I::Iconst(0)) => a,
                I::Select(c, ..) => c,
                _ => continue,
            };
            // Where the test is: at the branch, for a comparison made there,
            // which may be that of another block.
            let end = if !l.fused[v.index()] {
                k
            } else if let Some(at) = l.choice_after(v, &data.insts[k + 1..]) {
                k + 1 + at
            } else if matches!(data.term, Term::Br(c, ..) if c == v && p.uses[v.index()] == 1) {
                data.insts.len()
            } else {
                continue;
            };
            l.test_in_memory(bits, &data.insts[..end]);
        }
        if let Term::Br(c, ..) = data.term {
            l.test_in_memory(c, &data.insts);
            if f.ty(c).is_some_and(Type::is_int) && l.load_before(c, &data.insts) {
                l.fused[c.index()] = true;
            }
        }
        // A load of a float read once, by an operation of floats of the
        // block after it, is the memory operand of that operation (`vaddsd
        // d, a, [mem]` with AVX, `addsd d, [mem]` after the copy of `a`
        // without: the scalar operations of SSE do not want their operand
        // aligned), when nothing between them touches memory; with AVX, a
        // load of a vector too (`vaddpd d, a, [mem]`).
        for (k, &v) in data.insts.iter().enumerate() {
            if let Some(x) = l.foldable_load(v, &data.insts[..k]) {
                l.fused[x.index()] = true;
            }
        }
        // An absolute value of a float (see [`Lower::abs_of`]): `andps`
        // with a mask, the integers between left out.
        for &v in &data.insts {
            if let Some((_, i, w)) = l.abs_of(v)
                && data.insts.contains(&i)
                && p.uses[i.index()] == 1
            {
                l.fused[i.index()] = true;
                if data.insts.contains(&w) && p.uses[w.index()] == 1 {
                    l.fused[w.index()] = true;
                }
            }
        }
        // The bits of floats put together (see [`Lower::bits_of_floats`]):
        // in the float registers, the integers between left out where
        // nothing else reads them.
        for &v in &data.insts {
            if let Some((_, made)) = l.bits_of_floats(v)
                && data.insts.contains(&made[0])
                && p.uses[made[0].index()] == 1
            {
                let left_out = |m: Value| data.insts.contains(&m) && p.uses[m.index()] == 1;
                l.fused[made[0].index()] = true;
                // The integer of a float is read by its mask: left out only
                // with it.
                for mask in made[1..].chunks(2) {
                    for &m in mask.iter().take_while(|&&m| left_out(m)) {
                        l.fused[m.index()] = true;
                    }
                }
            }
        }
        // The low lane of a vector of floats read only by operations on
        // floats of the block after it: they read the register of the
        // vector, whose low lane is the float (see [`Lower::low_lane`]).
        for (k, &v) in data.insts.iter().enumerate() {
            if let I::VExtract(a, 0) = *f.inst(v)
                && f.ty(a).is_some_and(|t| !t.is_wide() && t.lane().is_some_and(ryvex_ir::Lane::is_float))
            {
                let reads: usize = data.insts[k + 1..]
                    .iter()
                    .map(|&u| match *f.inst(u) {
                        I::Bin(op, x, y, _) if op.is_float() && f.ty(u).is_some_and(Type::is_float) => {
                            (x == v) as usize + (y == v) as usize
                        }
                        _ => 0,
                    })
                    .sum();
                if reads == p.uses[v.index()] as usize {
                    l.fused[v.index()] = true;
                }
            }
        }
        // The least or the greatest of the integers of two vectors, one
        // instruction for a comparison and the choice by it (see
        // [`Lower::least_or_greatest`]).
        let taken = |c| l.least_or_greatest(c).map(|_| true);
        for (_, made) in ryvex_codegen::blend::left_out(f, &data.insts, &p.uses, &taken) {
            made.iter().for_each(|m| l.fused[m.index()] = true);
        }
        // What one instruction computes of vectors (see [`Lower::whole`]).
        for &v in data.insts.iter().rev() {
            if !l.fused[v.index()] && matches!(f.inst(v), I::VBin(..)) && !f.ty(v).is_some_and(Type::is_wide) {
                let whole = l.whole(v);
                let alone = |made: &[Value]| ryvex_codegen::pairs::alone(f, &data.insts, &p.uses, v, made);
                if let Some(w) = whole.iter().find(|w| alone(&w.3)) {
                    w.3.iter().for_each(|m| l.fused[m.index()] = true);
                }
            }
        }
        // A subtraction that stops at 0: `psubusb`, `psubusw`.
        let taken = |s| l.saturated(s).is_some();
        for m in ryvex_codegen::blend::saturated_left_out(f, &data.insts, &p.uses, &taken) {
            l.fused[m.index()] = true;
        }
        // A negation of a float read once, by a multiplication-addition of
        // the block: `vfnmadd`, `vfmsub` or `vfnmsub` negate it; so is one
        // of a vector of floats (its sign bits flipped).
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, true) {
            l.fused[x.index()] = true;
        }
        for x in ryvex_codegen::fma::vector_negations(f, &data.insts, &p.uses, true) {
            l.fused[x.index()] = true;
        }
        // An operand of a multiplication-addition computed in the block and
        // read last there: the destination of the instruction. Each value
        // read in the block: how many times, and at which instruction last.
        if data.insts.iter().any(|&v| matches!(f.inst(v), I::Fma(..))) {
            let mut reads: HashMap<Value, (u32, usize)> = HashMap::new();
            let at: HashMap<Value, usize> = data.insts.iter().enumerate().map(|(k, &v)| (v, k)).collect();
            for (k, &v) in data.insts.iter().enumerate() {
                f.inst(v).for_each_arg(|x| {
                    let r = reads.entry(x).or_insert((0, k));
                    *r = (r.0 + 1, k);
                });
            }
            // A load read once, by a multiplication-addition of the block
            // after it, nothing between that touches memory, is its memory
            // operand rather than its destination: the addend
            // (`vfmadd213sd`), else the second factor (`vfmadd231sd`,
            // `vfmadd132sd`); so is a load of another block read again here
            // (see [`Lower::reads_again`]: no other operand is a load it
            // could read from memory instead). Not the first factor, unless
            // it is the second too: in memory, it would come second in the
            // formula of every form, and of two NaN factors, the processor
            // would give the second (see [`Lower::fma`]).
            for (k, &v) in data.insts.iter().enumerate() {
                let I::Fma(_, ra, rb, rc) = *f.inst(v) else { continue };
                let ([a, b, c], ..) = ryvex_codegen::fma::operands(f, v, &l.fused);
                let foldable = |x: Value, raw: Value| {
                    x == raw
                        && (x != a || a == b)
                        && f.ty(x) == f.ty(v)
                        && (l.reread[x.index()] || l.load_before(x, &data.insts[..k]))
                };
                let folded = [(c, rc), (a, ra), (b, rb)].into_iter().find(|&(x, raw)| foldable(x, raw)).map(|p| p.0);
                let last = |x: Value| {
                    Some(x) != folded
                        && at.get(&x).is_some_and(|&j| j < k)
                        && reads.get(&x) == Some(&(p.uses[x.index()], k))
                };
                if let Some(x) = [c, a, b].into_iter().find(|&x| last(x)) {
                    l.fma_dst.insert(v, x);
                }
                if let Some(x) = folded {
                    l.fused[x.index()] = true;
                    l.fma_mem.insert(v, x);
                }
            }
        }
        // A comparison of floats read only by a choice of floats of the
        // block, which computes it (see [`Lower::float_select`]).
        for &v in &data.insts {
            if let (&I::Select(c, ..), Some(choice)) = (f.inst(v), l.float_select(v))
                && data.insts.contains(&c)
            {
                // `x != x`: when only such choices of the block read it.
                let unordered = |u: &&Value| {
                    matches!(*f.inst(**u), I::Select(d, ..) if d == c)
                        && matches!(l.float_select(**u), Some(FloatSelect::Unordered { .. }))
                };
                if !matches!(choice, FloatSelect::Unordered { .. })
                    || data.insts.iter().filter(unordered).count() == p.uses[c.index()] as usize
                {
                    l.fused[c.index()] = true;
                }
            }
        }
        l.at = b;
        if let Term::Br(c, ..) = data.term
            && p.latch[b.index()].is_none()
            && goto.is_none()
        {
            l.overflow_at_branch(c, &data.insts);
        }
        // Its result is made there, with the flags.
        let late = l.checked.as_ref().and_then(|k| k.result);
        for &v in &data.insts {
            if !l.fused[v.index()] && Some(v) != late {
                marks.mark(&l.out, Origin::Inst(v));
                l.last = last == Some(v);
                l.inst(v);
            }
        }
        let mut succs = vec![];
        if !l.left {
            if let Some(g) = &goto {
                marks.mark(&l.out, Origin::Inst(g.statement));
                l.goto(g);
            } else {
                marks.mark(&l.out, p.end(b));
                l.term(b);
            }
            succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        }
        p.block_done();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    if let Some(first) = l.code.blocks.first_mut() {
        let at = first.insts.iter().rposition(|i| !i.leaves()).map_or(0, |i| i + 1);
        first.insts.splice(at..at, std::mem::take(&mut l.before));
    }
    regalloc::drop_unreached(&mut l.code.blocks);
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.vregs }
}

impl Lower<'_> {
    fn ty(&self, v: Value) -> Type {
        self.p.func.value_type(v)
    }

    fn reg(&mut self, v: Value) -> Reg {
        self.p.read(v);
        if let Some(r) = self.vregs[v.index()] {
            return r;
        }
        let r = self.code.new_reg(class(self.ty(v)));
        self.vregs[v.index()] = Some(r);
        r
    }

    fn tmp(&mut self, c: Class) -> Reg {
        self.code.new_reg(c)
    }

    fn e(&mut self, i: Inst) {
        self.out.push(i)
    }

    fn block_index(&self, b: Block) -> usize {
        self.p.cfg.order[b.index()]
    }

    /// The constant of a value, if it is one that fits an instruction of size `s`.
    fn imm(&self, v: Value, s: Size) -> Option<i32> {
        match self.p.func.inst(v) {
            I::Iconst(x) => match s {
                Size::Q => i32::try_from(*x as i64).ok(),
                _ => Some(*x as u32 as i32),
            },
            _ => None,
        }
    }

    /// For `v = add a, (shl x, k)` of 32 or 64 bits (or of the other order),
    /// with `k` from 1 to 3 and the shift read only there: the other operand,
    /// the shift, and for an address the `bitcast` of the shift to a `ptr`
    /// read only there, between them (as an imported `getelementptr` makes
    /// it).
    fn scaled_add(&self, v: Value) -> Option<(Value, Value, Option<Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::Add, a, b, _) = *f.inst(v) else { return None };
        if !matches!(f.ty(v), Some(Type::I32 | Type::I64 | Type::Ptr)) {
            return None;
        }
        let once = |x: Value| self.p.uses[x.index()] == 1;
        let shl = |x: Value| {
            let (x, cast) = match *f.inst(x) {
                I::Cast(CastOp::Bitcast, y) if once(x) && f.ty(y) == Some(Type::I64) => (y, Some(x)),
                _ => (x, None),
            };
            let is_shl =
                once(x) && matches!(f.inst(x), I::Bin(BinOp::Shl, _, k, _) if matches!(f.inst(*k), I::Iconst(1..=3)));
            is_shl.then_some((x, cast))
        };
        if let Some((s, cast)) = shl(b) {
            Some((a, s, cast))
        } else if let Some((s, cast)) = shl(a) {
            Some((b, s, cast))
        } else {
            None
        }
    }

    /// For an address `a = add base, x` of a `ptr` read `reads` times (by
    /// the loads and the stores of a block, as their address alone): the
    /// base, the index (`x`, or the `i64` that a `bitcast` read there alone
    /// made `x`, without a shift left by 1 to 3 read there alone, which is
    /// its scale), and the instructions that only the memory operand needs
    /// then. The address may also be the `bitcast` to a `ptr` of such an
    /// addition of `i64` read there alone, as the C front-end makes `&a[i]`.
    fn indexed_read(&self, a: Value, reads: u32) -> Option<(Value, Value, u8, Vec<Value>)> {
        if self.p.func.ty(a) != Some(Type::Ptr) || self.p.uses[a.index()] != reads {
            return None;
        }
        self.split_address(a)
    }

    /// The base, the index and its scale of an address `a` (see
    /// [`Lower::indexed_read`]), however often it is read.
    fn split_address(&self, a: Value) -> Option<(Value, Value, u8, Vec<Value>)> {
        let f = &self.p.func;
        let once = |x: Value| self.p.uses[x.index()] == 1;
        let (sum, first) = match *f.inst(a) {
            I::Bin(BinOp::Add, ..) => (a, vec![a]),
            I::Cast(CastOp::Bitcast, x)
                if once(x) && f.ty(x) == Some(Type::I64) && matches!(f.inst(x), I::Bin(BinOp::Add, ..)) =>
            {
                (x, vec![a, x])
            }
            _ => return None,
        };
        let I::Bin(BinOp::Add, p, q, _) = *f.inst(sum) else { return None };
        // An operand as an index: the value, its scale, what made it.
        let split = |x: Value| {
            let (mut i, mut made) = (x, first.clone());
            if let I::Cast(CastOp::Bitcast, y) = *f.inst(i)
                && once(i)
                && f.ty(y) == Some(Type::I64)
            {
                made.push(i);
                i = y;
            }
            if let I::Bin(BinOp::Shl, y, k, _) = *f.inst(i)
                && once(i)
                && let I::Iconst(k @ 1..=3) = *f.inst(k)
            {
                made.push(i);
                return (y, 1u8 << k, made);
            }
            (i, 1, made)
        };
        // One that is shifted first, the one [`Lower::scaled_add`] takes: its
        // shift is made nowhere else. Then one that only loses a `bitcast`.
        let (iq, sq, mq) = split(q);
        let (ip, sp, mp) = split(p);
        if sq > 1 || sp == 1 && mq.len() > first.len() {
            return Some((p, iq, sq, mq));
        }
        if mp.len() > first.len() {
            return Some((q, ip, sp, mp));
        }
        Some((p, q, 1, first))
    }

    /// A multiplication-addition of floats, fused (FMA, the others are
    /// computed before): `vfmadd231sd d, a, b` after `d = c`, the
    /// destination the addend, or `vfmadd132sd d, c, b` after `d = a`,
    /// `vfmadd213sd d, a, c` after `d = b`, when a factor, not the addend,
    /// is read last there ([`Lower::fma_dst`]), or else read nowhere else:
    /// the register allocator then needs no copy. Each form has `a` as its
    /// first factor (`SRC2 * SRC3 + DEST`, `DEST * SRC3 + SRC2`, `SRC2 *
    /// DEST + SRC3`): of several NaN operands the processor gives the first
    /// of that formula, quieted, which is then `a`, then `b`, then `c`, as
    /// the interpreter and clang's folding have it ([`ryvex_ir::FmaOp`]). A negated operand read
    /// only here is the negation of the instruction (`vfnmadd`: the
    /// product, `vfmsub`: the addend, `vfnmsub`: both), and a load read
    /// only here its operand in memory ([`Lower::fma_mem`]). On vectors,
    /// the same of every lane (`vfmadd231pd`, `vfmadd213ps`...), of 16
    /// bytes or of 32 in ymm registers.
    fn fma(&mut self, v: Value) {
        let ([a, b, c], neg_product, neg_addend) = ryvex_codegen::fma::operands(&self.p.func, v, &self.fused);
        let kind = (neg_addend as u8) * 2 + (neg_product as u8) * 4;
        let once = |x: Value| self.p.uses[x.index()] == 1 && [a, b, c].iter().filter(|&&y| y == x).count() == 1;
        let last = self.fma_dst.get(&v).copied();
        let t = self.ty(v);
        let double = t.lane().map_or(t, Lane::ty) == Type::F64;
        let vector = t.is_vector().then(|| t.is_wide());
        let copy = |dst, src| if t.is_wide() { Inst::MovY { dst, src } } else { Inst::MovF { dst, src } };
        if let Some(m) = self.fma_mem.get(&v).copied() {
            // `vfmadd213sd d, a, [c]` after `d = b`; `vfmadd132sd d, c,
            // [x]` after `d = y` where `y` is read last here, else
            // `vfmadd231sd d, y, [x]` after `d = c` (`x` is `b`, or `a`
            // when it is `b` too: see `fma_mem`).
            let (op, first, other) = if m == c {
                (0xa9, b, a)
            } else {
                let y = if m == a { b } else { a };
                if last == Some(y) { (0x99, y, c) } else { (0xb9, c, y) }
            };
            let I::Load(at, off) = *self.p.func.inst(m) else { unreachable!("a load") };
            let (base, index) = self.address(at);
            let (d, first, other) = (self.reg(v), self.reg(first), self.reg(other));
            self.e(copy(d, first));
            return self.e(Inst::FmaMem { op: op + kind, double, vector, dst: d, a: other, base, index, off });
        }
        let (op, first, a, src) = if last == Some(c) || (last.is_none() && (once(c) || !(once(a) || once(b)))) {
            (0xb9, c, a, b)
        } else if last == Some(a) || (last.is_none() && once(a)) {
            (0x99, a, c, b)
        } else {
            (0xa9, b, a, c)
        };
        let (d, first, a, src) = (self.reg(v), self.reg(first), self.reg(a), self.reg(src));
        self.e(copy(d, first));
        self.e(Inst::Fma { op: op + kind, double, vector, dst: d, a, src })
    }

    /// For an operation of floats `v` (add, sub, mul, div), or with AVX one
    /// on vectors that an instruction makes ([`Lower::simple_vbin`]), the
    /// load among its operands that it can read from memory: of its type,
    /// read there alone, among the instructions `before` it in its block
    /// with none after it that touches memory (a store, a call, another
    /// load, which may be volatile). The second operand, or the first of an
    /// operation whose operands commute, which [`Lower::bin`] and
    /// [`Lower::vbin`] then swap.
    fn foldable_load(&self, v: Value, before: &[Value]) -> Option<Value> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        let (op, a, b) = match *f.inst(v) {
            I::Bin(op @ (BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv), a, b, _)
                if matches!(t, Type::F32 | Type::F64) =>
            {
                (op, a, b)
            }
            // An operation on vectors of one instruction, with AVX alone:
            // the forms of SSE want their operand in memory aligned.
            I::VBin(op, a, b)
                if self.has(Features::AVX)
                    && t.lane().is_some_and(|lane| self.simple_vbin(op, lane, t.is_wide()).is_some()) =>
            {
                (op, a, b)
            }
            _ => return None,
        };
        let foldable = |x: Value| f.ty(x) == Some(t) && self.load_before(x, before);
        if foldable(b) {
            Some(b)
        } else if op.is_commutative() && foldable(a) {
            Some(a)
        } else {
            None
        }
    }

    /// Whether the operation of floats `u` reads the load `x` of another
    /// block from memory with no more code than from its register. Without
    /// AVX, the first operand is copied to the destination first: a load
    /// in its place (`movsd d, [mem]`), or the second operand is read from
    /// memory (`subsd d, [mem]`), after a load or a copy of the first. With
    /// AVX, the first operand is read from its register: `x` is the second
    /// operand alone (or the first of an operation whose operands commute),
    /// and the other one is no load, which the operation could want to
    /// read from memory too.
    ///
    /// A multiplication-addition reads one operand from memory (`vfmadd231sd
    /// d, a, [mem]` after the copy of the addend, `vfmadd213sd d, b, [mem]`
    /// after that of a factor): `x` read once there, not as the first factor
    /// (see [`Lower::fma`]), and no other operand a load it could read from
    /// memory instead, one of another block or one of its block read there
    /// alone. A comparison (`ucomisd a, [mem]`)
    /// reads its second operand from memory: `b` of `gt` and `ge`, `a` of
    /// `lt` and `le`, which compare the other way, either of `eq` and `ne`;
    /// the other one no load of another block, and the comparison read by
    /// no choice of floats that computes it in registers (see
    /// [`Lower::float_select`]).
    fn reads_again(&self, u: Value, x: Value, seen: &Seen) -> bool {
        let f = &self.p.func;
        let t = f.ty(x);
        if !matches!(t, Some(Type::F32 | Type::F64)) {
            return false;
        }
        let load = |y: Value| matches!(f.inst(y), I::Load(..));
        let elsewhere = |y: Value| load(y) && seen.block[y.index()] != seen.block[u.index()];
        match *f.inst(u) {
            I::Bin(op @ (BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv), a, b, _) if f.ty(u) == t => {
                if !self.has(Features::AVX) {
                    return true;
                }
                let other = if b == x { a } else { b };
                a != b && (b == x || op.is_commutative()) && !load(other)
            }
            I::Fma(_, a, b, c) if f.ty(u) == t => {
                let operands = [a, b, c];
                let alone = |y: Value| self.p.uses[y.index()] == 1;
                x != a
                    && operands.iter().filter(|&&y| y == x).count() == 1
                    && operands.iter().all(|&y| y == x || !(elsewhere(y) || load(y) && alone(y)))
            }
            I::Fcmp(cond, a, b) if a != b && !seen.chosen[u.index()] => {
                let (memory, other) = if b == x { (b, a) } else { (a, b) };
                let second = match cond {
                    FCond::Gt | FCond::Ge => b,
                    FCond::Lt | FCond::Le => a,
                    FCond::Eq | FCond::Ne => memory,
                };
                memory == second && !elsewhere(other)
            }
            _ => false,
        }
    }

    /// Whether an instruction neither writes memory nor stops the
    /// program: a load may move past it, another load too (a volatile or
    /// an atomic one is a call).
    fn pure(&self, x: Value) -> bool {
        matches!(
            self.p.func.inst(x),
            I::Iconst(_)
                | I::Fconst(_)
                | I::Bin(..)
                | I::Fma(..)
                | I::Unary(..)
                | I::Icmp(..)
                | I::Fcmp(..)
                | I::Cast(..)
                | I::Select(..)
                | I::Copy(_)
                | I::Load(..)
                | I::Addr(_)
                | I::Nop
                | I::Debug(..)
                | I::VConst(_)
                | I::VBin(..)
                | I::VIcmp(..)
                | I::VFcmp(..)
                | I::VSplat(_)
                | I::VExtract(..)
                | I::VInsert(..)
                | I::VShuffle(..)
                | I::VHalf(..)
                | I::VConcat(..)
        )
    }

    /// Where the choice is, among the instructions `after` a comparison of
    /// their block, that alone reads it, if one does.
    fn choice_after(&self, c: Value, after: &[Value]) -> Option<usize> {
        let reads = |&y: &Value| matches!(*self.p.func.inst(y), I::Select(d, ..) if d == c);
        if self.p.uses[c.index()] == 1 { after.iter().position(reads) } else { None }
    }

    /// Whether `x` is a load read once, among the instructions `before` an
    /// instruction of its block, with none after it that writes memory:
    /// that instruction may read its memory instead.
    fn load_before(&self, x: Value, before: &[Value]) -> bool {
        matches!(self.p.func.inst(x), I::Load(..))
            && self.p.uses[x.index()] - self.unread.get(&x).unwrap_or(&0) == 1
            && before.iter().rposition(|&y| y == x).is_some_and(|k| before[k + 1..].iter().all(|&y| self.pure(y)))
    }

    /// For an operation of integers `v` of 32 or 64 bits (add, sub, and, or,
    /// xor, mul) or a comparison of such integers, the load among its
    /// operands that it can read from memory ([`Lower::load_before`]): the
    /// second operand, or the first of an operation whose operands commute
    /// (which [`Lower::bin`] then swaps), or either of a comparison, which
    /// is `cmp reg, [mem]` or `cmp [mem], reg`, of a byte or of 16 bits
    /// too. A comparison made at the
    /// branch of its block, `after` the instructions of the block, wants
    /// nothing that writes memory after the load to the end of the block;
    /// one the branches of other blocks make again reads no memory. The
    /// same to the choice that makes it.
    fn foldable_int_load(&self, v: Value, before: &[Value], after: &[Value], term: &Term) -> Option<Value> {
        let f = &self.p.func;
        let int = |x: Value| matches!(f.ty(x), Some(Type::I32 | Type::I64 | Type::Ptr));
        match *f.inst(v) {
            I::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Mul), a, b, _)
                if int(v)
                    && !self.fused[v.index()]
                    && !self.lea_of_scaled_index(v)
                    && self.few_bits(v).is_none_or(|x| !self.fused[x.made().index()]) =>
            {
                // The operands of the same width (a `ptr` and an `i64`).
                let fits = |x: Value| op_size(self.ty(x)) == op_size(self.ty(v)) && self.load_before(x, before);
                if fits(b) && a != b {
                    Some(b)
                } else if op.is_commutative() && fits(a) && a != b {
                    Some(a)
                } else {
                    None
                }
            }
            I::Icmp(_, a, b) if a != b && (int(a) || matches!(f.ty(a), Some(Type::I8 | Type::I16))) => {
                // An immediate of 16 bits has a prefix that processors decode
                // slowly: it is not read beside memory.
                let word = f.ty(a) == Some(Type::I16);
                let long = |x: Value| matches!(*f.inst(x), I::Iconst(k) if word && i8::try_from(k as i16).is_err());
                let at_branch = self.fused[v.index()];
                let mut after = after;
                if at_branch && let Some(at) = self.choice_after(v, after) {
                    after = &after[..at];
                } else if at_branch && !(self.p.uses[v.index()] == 1 && matches!(*term, Term::Br(c, ..) if c == v)) {
                    return None;
                }
                let fits = |x: Value| {
                    mem_size(self.ty(x)) == mem_size(self.ty(a))
                        && self.load_before(x, before)
                        && (!at_branch || after.iter().all(|&y| self.pure(y)))
                };
                if fits(b) && self.imm(a, op_size(self.ty(a))).is_none() {
                    Some(b)
                } else if fits(a) && !long(b) {
                    Some(a)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// For the bits `a = and x, imm` read only by a comparison with 0 (left
    /// out: [`Lower::tested`]) after the instructions `before` of its
    /// block, `x` a load read there alone, extended or truncated on its way
    /// or not, with nothing after it that writes memory: what tests them in
    /// memory, the one byte that holds them if there is one, and what is
    /// not made then.
    fn bits_in_memory(&self, a: Value, before: &[Value]) -> Option<(BitsInMemory, Vec<Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::And, x, y, _) = *f.inst(a) else { return None };
        let (mut x, k) = match (f.inst(x), f.inst(y)) {
            (_, I::Iconst(k)) => (x, *k),
            (I::Iconst(k), _) => (y, *k),
            _ => return None,
        };
        let mut k = k & f.ty(a).filter(|t| t.is_int())?.mask();
        let mut made = vec![];
        while let I::Cast(op @ (CastOp::Zext | CastOp::Trunc | CastOp::Bitcast), y) = *f.inst(x)
            && self.p.uses[x.index()] == 1
        {
            let from = f.ty(y).filter(|t| t.is_int())?;
            if op == CastOp::Zext {
                k &= from.mask();
            }
            made.push(x);
            x = y;
        }
        if k == 0 || !self.load_before(x, before) {
            return None;
        }
        made.push(x);
        let I::Load(at, off) = *f.inst(x) else { unreachable!("a load") };
        let bytes = mem_size(f.ty(x)?).bytes();
        let first = k.trailing_zeros() / 8;
        let (s, off, imm) = if k >> (8 * first) <= 0xff {
            (Size::B, off.checked_add(first as i32)?, (k >> (8 * first)) as i32)
        } else if bytes >= 4 && k >> 32 == 0 {
            (Size::D, off, k as u32 as i32)
        } else if bytes == 8 {
            (Size::Q, off, i32::try_from(k as i64).ok()?)
        } else {
            return None;
        };
        Some((BitsInMemory { s, at, off, imm }, made))
    }

    /// Tests the bits `a` in memory if they may be
    /// ([`Lower::bits_in_memory`]).
    fn test_in_memory(&mut self, a: Value, before: &[Value]) {
        if self.fused[a.index()]
            && let Some((bits, made)) = self.bits_in_memory(a, before)
        {
            made.iter().for_each(|m| self.fused[m.index()] = true);
            self.tested_mem.insert(a, bits);
        }
    }

    /// Whether `v` is the `lea` of a scaled index ([`Lower::scaled_add`]),
    /// its shift left out: the operands are registers then.
    fn lea_of_scaled_index(&self, v: Value) -> bool {
        self.scaled_add(v).is_some_and(|(_, shl, _)| self.fused[shl.index()])
    }

    /// For a store `v` of an operation of integers (add, sub, and, or,
    /// xor) on a load of the same bytes (the same address and offset), the
    /// operation read only there and the load only by it, the load among
    /// the instructions `before` the store with none after it that touches
    /// memory: the operation, its other operand and what the store makes in
    /// one instruction (`add [mem], y`, `or qword [mem], 1`). A `ptr` that moves by an `i64` is one too: the
    /// load, its bits, the sum and the `ptr` of it.
    fn read_modify_write(&self, v: Value, before: &[Value]) -> Option<(BinOp, Value, Vec<Value>)> {
        let f = &self.p.func;
        let I::Store(stored, a, off) = *f.inst(v) else { return None };
        let t = f.ty(stored)?;
        let alone = |x: Value| x != a && self.p.uses[x.index()] == 1 && before.contains(&x);
        if !(t.is_int() || t == Type::Ptr) || !alone(stored) {
            return None;
        }
        // Through a copy of the bits of a `ptr`.
        let bits = |x: Value| match *f.inst(x) {
            I::Cast(CastOp::Bitcast, y) if alone(x) && mem_size(self.ty(y)) == mem_size(t) => y,
            _ => x,
        };
        let x = if t == Type::Ptr { bits(stored) } else { stored };
        if !alone(x) || !f.ty(x).is_some_and(Type::is_int) {
            return None;
        }
        let I::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor), p, q, _) = *f.inst(x) else {
            return None;
        };
        if self.lea_of_scaled_index(x) {
            return None;
        }
        let same = |y: Value| {
            let y = bits(y);
            *f.inst(y) == I::Load(a, off) && f.ty(y) == Some(t) && self.load_before(y, before)
        };
        let (loaded, other) = if same(p) && q != p && q != a {
            (p, q)
        } else if op.is_commutative() && same(q) && p != q && p != a {
            (q, p)
        } else {
            return None;
        };
        let mut made = vec![x, stored, loaded, bits(loaded)];
        made.dedup();
        Some((op, other, made))
    }

    /// For `v = bitcast (and (bitcast x), m)` of a float, `m` every bit but
    /// the sign bit: an absolute value, as `fabs` and `llvm.fabs` are
    /// written in the IR. `x`, the `and` and the inner `bitcast`.
    fn abs_of(&self, v: Value) -> Option<(Value, Value, Value)> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        let I::Cast(CastOp::Bitcast, i) = *f.inst(v) else { return None };
        let I::Bin(BinOp::And, p, q, _) = *f.inst(i) else { return None };
        let it = f.ty(i)?;
        if !matches!(t, Type::F32 | Type::F64) || it.bits() != t.bits() {
            return None;
        }
        let abs = it.mask() >> 1;
        let mask = |m: Value| matches!(*f.inst(m), I::Iconst(k) if k & it.mask() == abs);
        let w = if mask(q) {
            p
        } else if mask(p) {
            q
        } else {
            return None;
        };
        let I::Cast(CastOp::Bitcast, x) = *f.inst(w) else { return None };
        (f.ty(x) == Some(t)).then_some((x, i, w))
    }

    /// For `v = bitcast (or p, q)` of a float whose two operands are each
    /// the bits of a float with a mask (`and (bitcast x), m`) or a
    /// constant: the bits put together in the float registers, `andps`
    /// with the masks and `orps`, rather than in general registers. That
    /// is `copysign` as the front-ends write it (`m` every bit but the
    /// sign bit for one, the sign bit for the other), and the sign of a
    /// float given to a constant. The two parts, and the integer
    /// instructions between them and `v`: the `or` first, then each mask
    /// followed by the `bitcast` it reads.
    fn bits_of_floats(&self, v: Value) -> Option<([BitsPart; 2], Vec<Value>)> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        let I::Cast(CastOp::Bitcast, o) = *f.inst(v) else { return None };
        let I::Bin(BinOp::Or, p, q, _) = *f.inst(o) else { return None };
        let it = f.ty(o)?;
        if !matches!(t, Type::F32 | Type::F64) || it.bits() != t.bits() {
            return None;
        }
        let mut made = vec![o];
        let mut part = |w: Value| -> Option<BitsPart> {
            match *f.inst(w) {
                I::Iconst(k) => Some(BitsPart::Const(k & it.mask())),
                I::Bin(BinOp::And, a, b, _) => {
                    let (x, m) = match (f.inst(a), f.inst(b)) {
                        (_, I::Iconst(m)) => (a, *m),
                        (I::Iconst(m), _) => (b, *m),
                        _ => return None,
                    };
                    let I::Cast(CastOp::Bitcast, x0) = *f.inst(x) else { return None };
                    if f.ty(x0) != Some(t) {
                        return None;
                    }
                    made.extend([w, x]);
                    Some(BitsPart::Masked(x0, m & it.mask()))
                }
                _ => None,
            }
        };
        let (a, b) = (part(p)?, part(q)?);
        match (a, b) {
            (BitsPart::Const(_), BitsPart::Const(_)) => None,
            (BitsPart::Const(_), _) => Some(([b, a], made)),
            _ => Some(([a, b], made)),
        }
    }

    /// The value whose register an operation on floats reads for `x`: for
    /// the low lane of a vector taken out for such operations alone, the
    /// vector, whose register holds it there (`mulsd d, v` reads the low
    /// lane of `v`; the other lanes of a float in a register are left
    /// unread).
    fn low_lane(&self, x: Value) -> Value {
        match *self.p.func.inst(x) {
            I::VExtract(a, 0) if self.fused[x.index()] => a,
            _ => x,
        }
    }

    /// How a choice of floats `v` by a comparison of floats read there
    /// alone is computed without a jump (see [`float_choice`]).
    fn float_select(&self, v: Value) -> Option<FloatSelect> {
        let I::Select(c, a, b) = *self.p.func.inst(v) else { return None };
        let f = &self.p.func;
        if self.p.uses[c.index()] == 1
            && let Some(choice) = float_choice(f, c, a, b, self.has(Features::AVX))
        {
            return Some(choice);
        }
        // Each choice by `x != x` makes the comparison again.
        match *f.inst(c) {
            I::Fcmp(FCond::Ne, x, y) if x == y && matches!(f.ty(a), Some(Type::F32 | Type::F64)) => {
                Some(FloatSelect::Unordered { x, t: a, f: b })
            }
            _ => None,
        }
    }

    /// The memory operand of a load or a store at `a`: the base, and the
    /// index with its scale when the address is made there.
    fn address(&mut self, a: Value) -> (Reg, Option<(Reg, u8)>) {
        if self.fused[a.index()]
            && let Some((base, index, scale, _)) = self.split_address(a)
        {
            let (base, index) = (self.reg(base), self.reg(index));
            return (base, Some((index, scale)));
        }
        (self.reg(a), None)
    }

    /// For the low 8 or 16 bits of a value read again after, `and a, b`:
    /// `movzx d, a` rather than the `and` of a copy. It leaves the flags.
    fn extended_from(&self, a: Value, b: Value) -> Option<Size> {
        let from = match self.imm(b, Size::Q)? {
            0xff => Size::B,
            0xffff => Size::W,
            _ => return None,
        };
        (self.p.uses[a.index()] > 1).then_some(from)
    }

    /// Whether the code of `x` leaves the flags: a copy, an extension or a
    /// truncation of an integer (`mov`, `movzx`, `movsx`), or no code.
    fn keeps_flags(&self, x: Value) -> bool {
        let f = &self.p.func;
        let int = |y: Value| f.ty(y).is_some_and(|t| t.is_int() || t == Type::Ptr);
        match *f.inst(x) {
            I::Nop | I::Debug(..) => true,
            I::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc | CastOp::Bitcast, y) | I::Copy(y) => int(x) && int(y),
            _ => false,
        }
    }

    /// The comparison `c` is the zero extension of, as C makes the
    /// `int` of `a < b` that `if` reads; `c` itself if none.
    fn extended(&self, mut c: Value) -> Value {
        let f = &self.p.func;
        while let I::Cast(CastOp::Zext, x) = *f.inst(c)
            && matches!(f.inst(x), I::Icmp(..) | I::Fcmp(..) | I::Cast(CastOp::Zext, _))
        {
            c = x;
        }
        c
    }

    /// Whether `a` is the address of a symbol, or a copy of one.
    fn symbol(&self, mut a: Value) -> bool {
        let f = &self.p.func;
        loop {
            match *f.inst(a) {
                I::Addr(_) => return true,
                I::Cast(CastOp::Bitcast, x) | I::Copy(x) if f.ty(x) == Some(Type::Ptr) => a = x,
                _ => return false,
            }
        }
    }

    /// Whether `x` is a phi that `v` is one of the incoming values of.
    fn carries(&self, x: Value, v: Value) -> bool {
        matches!(self.p.func.inst(x), I::Phi(incoming) if incoming.iter().any(|&(_, y)| y == v))
    }

    /// Whether the register of a value may have anything above the bits of
    /// its type.
    fn loose(&self, v: Value) -> bool {
        self.low_halves[v.index()] || self.low_parts[v.index()]
    }

    /// Clears the bits above an `i8` or `i16` `v` in `d`, if something reads
    /// them.
    fn narrow(&mut self, v: Value, d: Reg, t: Type) {
        if !self.low_parts[v.index()] {
            self.clear_above(d, t);
        }
    }

    /// Clears the bits above an `i8` or `i16`.
    fn clear_above(&mut self, d: Reg, t: Type) {
        match t {
            Type::I8 => self.e(Inst::Ext { signed: false, from: Size::B, dst: d, src: d }),
            Type::I16 => self.e(Inst::Ext { signed: false, from: Size::W, dst: d, src: d }),
            _ => {}
        }
    }

    fn mov(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_wide() {
            self.e(Inst::MovY { dst, src })
        } else if in_xmm(t) {
            self.e(Inst::MovF { dst, src })
        } else {
            self.e(Inst::Mov { s: Size::Q, dst, src })
        }
    }

    /// Where the arguments of a function or of a call go. The Swift
    /// convention exists on System V only: the others refuse it before.
    fn classify(&self, conv: ryvex_ir::Conv, sret: bool, types: &[Type]) -> (Vec<ArgLoc>, u32) {
        match conv {
            ryvex_ir::Conv::Swift => classify_for(conv, sret, types),
            _ => self.system.of(conv).classify(types),
        }
    }

    /// The registers a call of a function of the convention `conv` may
    /// overwrite, for the code after it. Between the two conventions:
    ///
    /// - a function of System V has no duty to keep rsi, rdi and xmm6 to
    ///   xmm15: one of Windows that calls it saves them for its own caller,
    ///   as registers it writes;
    /// - a function of Windows keeps the low halves of ymm6 to ymm15 only:
    ///   nothing stays there where vectors of 32 bytes are;
    /// - an exception that comes to a landing block through the frames of
    ///   functions of Windows leaves there the registers System V keeps, and
    ///   no other: the unwinders of the Unix systems give back no more.
    fn clobbers(&self, conv: Conv) -> u128 {
        let floats: u128 = 0x3ff << (XMM0 + 6);
        match conv {
            Conv::Win64 if self.lands => WIN64_CALLER_SAVED | CALLER_SAVED,
            Conv::Win64 if self.ymm => WIN64_CALLER_SAVED | floats,
            conv => conv.caller_saved(),
        }
    }

    fn params(&mut self) {
        let f = &self.p.func;
        let (locs, _) = match (self.conv, f.conv) {
            (_, ryvex_ir::Conv::Swift) | (Conv::Win64, _) => self.classify(f.conv, f.sret, &f.params),
            _ => classify_quads(&f.params, &f.quads),
        };
        if self.conv == Conv::Win64 && f.sret && f.ret.is_none() {
            let r = self.tmp(Class::Int);
            self.e(Inst::Mov { s: Size::Q, dst: r, src: Reg::phys(RCX) });
            self.sret = Some(r);
        }
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        // Every parameter leaves its register before anything else runs.
        for (v, i) in params {
            let t = self.ty(v);
            let d = self.reg(v);
            match locs[i as usize] {
                ArgLoc::Reg(r) => self.mov(t, d, Reg::phys(r)),
                ArgLoc::Stack(k) if t.is_vector() => self.e(Inst::LoadFrameV { dst: d, at: FrameRef::InArg(k) }),
                ArgLoc::Stack(k) => self.e(Inst::LoadFrame { float: t.is_float(), dst: d, at: FrameRef::InArg(k) }),
                ArgLoc::High(r) => self.e(Inst::MovHigh { dst: d, src: Reg::phys(r) }),
            }
            self.given(v, d);
        }
    }

    /// Clears the bits above a value that a caller or a callee gave, which
    /// may be anything, if something reads them.
    fn given(&mut self, v: Value, d: Reg) {
        match self.ty(v) {
            _ if self.tested_at[v.index()].is_some() => {}
            Type::I32 if self.low_halves[v.index()] => {}
            Type::I32 => self.e(Inst::Mov { s: Size::D, dst: d, src: d }),
            t => self.narrow(v, d, t),
        }
    }

    /// A call, of its convention and with its `sret` flag.
    fn call(
        &mut self,
        how: (ryvex_ir::Conv, bool),
        args: &[Value],
        ret: Option<Type>,
        target: Result<String, Reg>,
        result: Option<Value>,
    ) {
        self.call_to(how, args, ret, target, None, result)
    }

    /// A call; `named`, the function an indirect call is known to call.
    fn call_to(
        &mut self,
        (conv, sret): (ryvex_ir::Conv, bool),
        args: &[Value],
        ret: Option<Type>,
        target: Result<String, Reg>,
        named: Option<&str>,
        result: Option<Value>,
    ) {
        // The convention of the callee, on this system.
        let its = self.system.of(conv);
        let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect();
        // A function of the module that takes or returns a vector of 16
        // bytes whole in a register of SSE.
        let name = match &target {
            Ok(sym) => Some(sym.as_str()),
            Err(_) => named,
        };
        let callee = match name {
            Some(sym) if conv != ryvex_ir::Conv::Swift && its == Conv::SysV => self.callees.of_call(sym, &types),
            _ => None,
        };
        let (locs, stack) = match callee {
            Some(g) => classify_quads(&types, &g.quads),
            None => self.classify(conv, sret, &types),
        };
        self.outgoing = self.outgoing.max(stack * 8);
        let mut arg_regs = vec![];
        // Stack arguments first: they may need registers of their own.
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Stack(k) = loc {
                let r = self.reg(a);
                if self.ty(a).is_vector() {
                    self.e(Inst::StoreArgV { src: r, off: 8 * *k as i32 });
                } else {
                    self.e(Inst::StoreArg { float: self.ty(a).is_float(), src: r, off: 8 * *k as i32 });
                }
            }
        }
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Reg(p) = loc {
                let r = self.reg(a);
                self.mov(self.ty(a), Reg::phys(*p), r);
                arg_regs.push(Reg::phys(*p));
            }
        }
        // The high halves, once the low ones are in their registers.
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::High(p) = loc {
                let r = self.reg(a);
                self.e(Inst::MovToHigh { dst: Reg::phys(*p), src: r });
            }
        }
        // The callee may take variable arguments: `al` is the number of vector
        // registers used. rax becomes an argument of the call, so the target
        // of an indirect call is never given rax.
        // No function of the Swift convention takes variable arguments.
        let external = conv != ryvex_ir::Conv::Swift
            && match &target {
                Ok(sym) => {
                    let fixed = self.callees.fixed.contains(sym.as_str());
                    !fixed && !ryvex_codegen::prepare::is_of_runtime(sym) && !(self.defined)(sym)
                }
                Err(_) => true,
            };
        if external && its == Conv::SysV {
            let vector = locs.iter().filter(|l| matches!(l, ArgLoc::Reg(r) if *r >= XMM0)).count();
            self.e(Inst::MovImm { dst: Reg::phys(RAX), imm: vector as u64 });
            arg_regs.push(Reg::phys(RAX));
        }
        // The Windows convention: a function with variable arguments reads
        // them all as integers, so a float in one of the four registers is
        // also given in the integer register of its position.
        if external && its == Conv::Win64 {
            for (i, loc) in locs.iter().enumerate().take(4) {
                if matches!(loc, ArgLoc::Reg(r) if *r >= XMM0) {
                    let (int, float) = (Reg::phys(WIN64_INT_ARGS[i]), Reg::phys(XMM0 + i as u8));
                    self.e(Inst::MovFI { s: Size::Q, dst: int, src: float });
                    arg_regs.push(int);
                }
            }
        }
        // The results: the call's own, then those `result` reads after it.
        let mut results: Vec<(Value, Type)> = vec![];
        if let (Some(v), Some(t)) = (result, ret) {
            results.push((v, t));
            let f = &self.p.func;
            let block = f.blocks.iter().find(|b| b.insts.contains(&v)).expect("placed");
            let at = block.insts.iter().position(|&x| x == v).expect("placed");
            let mut extra: Vec<(u32, Value)> = block.insts[at + 1..]
                .iter()
                .map_while(|&x| match f.inst(x) {
                    I::Result(c, n) if *c == v => Some((*n, x)),
                    _ => None,
                })
                .collect();
            extra.sort();
            results.extend(extra.into_iter().map(|(_, x)| (x, self.ty(x))));
        }
        let types: Vec<Type> = results.iter().map(|r| r.1).collect();
        // System V: a vector of 16 bytes whole in xmm0.
        let quad = callee.is_some_and(|g| g.quad_ret);
        let regs = if quad { result_regs(&types, 8, 1) } else { result_regs_for(conv, self.system, &types) };
        let regs = regs.expect("results refused before lowering");
        let whole = if quad { 1 } else { xmm_whole(conv, self.system, &types) };
        let high = |i: usize| i < 2 * whole && i % 2 == 1;
        let rets: Vec<Reg> = regs.iter().map(|&r| Reg::phys(r)).collect();
        // A register of SSE whole is defined once, for both of its halves.
        let defined: Vec<Reg> = rets.iter().enumerate().filter(|&(i, _)| !high(i)).map(|(_, &r)| r).collect();
        let clobbers = self.clobbers(its);
        // A vector of 32 bytes in a ymm register: the callee uses AVX.
        let wide = args.iter().map(|&a| self.ty(a)).chain(types.iter().copied()).any(Type::is_wide);
        let ymm = if wide { Ymm::Passed } else { Ymm::Kept };
        // The last thing the function does, for a caller that finds the
        // results in the same registers: a jump, the arguments all in
        // registers. The epilogue gives back those it saved and leaves r11.
        let (f, swift) = (&self.p.func, ryvex_ir::Conv::Swift);
        let alike = its == Conv::SysV && self.conv == its && conv != swift && f.conv != swift && quad == f.quad_ret;
        if self.last && alike && stack == 0 && !wide {
            let to = match target {
                Ok(sym) => Sibling::Symbol(sym),
                Err(target) => {
                    let r11 = Reg::phys(R11);
                    self.e(Inst::Mov { s: Size::Q, dst: r11, src: target });
                    arg_regs.push(r11);
                    Sibling::Register(r11)
                }
            };
            self.left = true;
            return self.e(Inst::Ret { rets: arg_regs, ymm, to: Some(Box::new(to)) });
        }
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets: defined, clobbers, ymm }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets: defined, clobbers, ymm }),
        }
        for (i, ((v, t), r)) in results.into_iter().zip(rets).enumerate() {
            let d = self.reg(v);
            if high(i) {
                self.e(Inst::MovHigh { dst: d, src: r });
                continue;
            }
            self.mov(t, d, r);
            self.given(v, d);
        }
    }

    fn inst(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        let vector = |x: Value| f.ty(x).is_some_and(Type::is_vector);
        match ryvex_codegen::prepare::made(f, v) {
            I::VConst(_)
            | I::VBin(..)
            | I::VIcmp(..)
            | I::VFcmp(..)
            | I::VSplat(_)
            | I::VExtract(..)
            | I::VInsert(..)
            | I::VShuffle(..)
            | I::VHalf(..)
            | I::VConcat(..) => self.vector(v),
            I::Cast(_, _) | I::Copy(_) | I::Load(..) | I::Select(..) if vector(v) => self.vector(v),
            I::Store(x, ..) if vector(x) => self.vector(v),
            // Results are taken with their call, extra results at `ret`.
            I::Param(_) | I::Nop | I::Debug(..) | I::Phi(_) | I::Result(..) | I::RetExtra(..) => {}
            I::Iconst(x) => {
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: x })
            }
            // The exception leaves rax, and the selector rdx when it is read.
            // Windows: no value comes with a state.
            I::LandingPad { clauses, .. } if matches!(clauses[..], [ryvex_ir::Clause::State(_)]) => {
                self.e(Inst::Resumed);
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: 0 })
            }
            I::LandingPad { .. } => {
                self.e(Inst::Landing);
                let d = self.reg(v);
                self.e(Inst::Mov { s: Size::Q, dst: d, src: Reg::phys(RAX) });
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let d = self.reg(x);
                    self.e(Inst::Mov { s: Size::D, dst: d, src: Reg::phys(RDX) })
                }
            }
            I::TypeId(sym) => {
                let at = f.catch_types().iter().position(|t| t.as_deref() == Some(&sym)).expect("counted");
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: at as u64 + 1 })
            }
            // +0.0: `pxor d, d`, as clang's `xorps`, emitted again where it
            // is read.
            I::Fconst(x) if x.to_bits() == 0 => {
                let d = self.reg(v);
                self.e(Inst::VZero { dst: d, wide: false })
            }
            I::Fconst(x) => {
                // From memory, as clang does: emitted again where it is read
                // too.
                let double = t.expect("typed") == Type::F64;
                let bits = if double { x.to_bits() } else { u64::from((x as f32).to_bits()) };
                let dst = self.reg(v);
                self.at_const(bits, Inst::LoadF { double, dst, base: Reg::phys(RIP), index: None, off: 0 })
            }
            I::Copy(a) => {
                let (d, a) = (self.reg(v), self.reg(a));
                self.mov(t.expect("typed"), d, a)
            }
            I::Bin(op, a, b, _) => self.bin(v, op, a, b),
            I::Fma(..) => self.fma(v),
            I::Unary(UnOp::FSqrt, a) if self.has(Features::AVX) => {
                // vsqrtsd d, a, a: no copy.
                let double = t == Some(Type::F64);
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::VFAlu { op: FOp::Sqrt, double, dst: d, a: ra, src: ra })
            }
            // vxorps d, a, [mask]: no copy.
            I::Unary(UnOp::FNeg, a) if self.has(Features::AVX) => {
                let double = t == Some(Type::F64);
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::FNeg { double, dst: d, src: Some(ra) })
            }
            I::Unary(..) if vector(v) => self.vector(v),
            // SSE4.1: `roundsd d, a, mode`, `vroundsd d, a, a, mode`, `fround`
            // being computed before (`ryvex_codegen::rounding`); SSE2: through
            // an integer.
            I::Unary(op, a) if op.is_rounding() => {
                let double = t == Some(Type::F64);
                let (d, ra) = (self.reg(v), self.reg(a));
                if !self.has(Features::SSE4_1) {
                    let (t1, t2, t3) = (self.tmp(Class::Int), self.tmp(Class::Float), self.tmp(Class::Float));
                    return self.e(Inst::RoundSse2 { op, double, dst: d, src: ra, t1, t2, t3 });
                }
                let op_ = if double { Sse::ROUNDSD } else { Sse::ROUNDSS };
                let imm = round_imm(op).expect("fround is computed before");
                if self.has(Features::AVX) {
                    return self.e(Inst::Vex { op: op_, dst: d, a: Some(ra), src: ra, imm: Some(imm), wide: false });
                }
                self.e(Inst::Sse { op: op_, dst: d, src: ra, imm: Some(imm) })
            }
            I::Unary(op, a) if op.is_bits() => self.bits(v, op, a),
            I::Unary(op, a) => {
                let t = t.expect("typed");
                let (d, ra) = (self.reg(v), self.reg(a));
                self.mov(t, d, ra);
                match op {
                    UnOp::Neg => self.e(Inst::Neg { s: op_size(t), dst: d }),
                    UnOp::Not => self.e(Inst::Not { s: op_size(t), dst: d }),
                    UnOp::FNeg => self.e(Inst::FNeg { double: t == Type::F64, dst: d, src: None }),
                    UnOp::FSqrt => self.e(Inst::FAlu { op: FOp::Sqrt, double: t == Type::F64, dst: d, src: d }),
                    _ => unreachable!("the roundings are above"),
                }
                if t.is_int() {
                    self.narrow(v, d, t)
                }
            }
            I::Icmp(c, a, b) => {
                let cc = self.condition(c, a, b);
                if !self.known.contains_key(&v) {
                    self.compare(c, a, b);
                }
                let (d, clear) = (self.reg(v), !self.low_bytes[v.index()]);
                self.e(Inst::Setcc { cc, dst: d, clear })
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let [ra, rb] = self.fcmp_regs(a, b);
                let (d, clear) = (self.reg(v), !self.low_bytes[v.index()]);
                match c {
                    FCond::Gt | FCond::Ge | FCond::Lt | FCond::Le => {
                        let cc = self.fcompare(c, a, b);
                        self.e(Inst::Setcc { cc, dst: d, clear })
                    }
                    FCond::Eq | FCond::Ne => {
                        let t2 = self.tmp(Class::Int);
                        // Either operand second: the one read from memory,
                        // if one is.
                        let (ra, b, rb) = if ra.is_none() { (rb, a, ra) } else { (ra, b, rb) };
                        self.ucomi(double, ra, b, rb);
                        let (c1, c2, op) =
                            if c == FCond::Eq { (Cc::E, Cc::Np, Alu::And) } else { (Cc::Ne, Cc::P, Alu::Or) };
                        self.e(Inst::Setcc { cc: c1, dst: d, clear });
                        self.e(Inst::Setcc { cc: c2, dst: t2, clear });
                        self.e(Inst::Alu { op, s: Size::D, dst: d, src: t2 })
                    }
                }
            }
            I::Cast(CastOp::Bitcast, i) if self.fused[i.index()] && self.abs_of(v).is_some() => {
                let (x, ..) = self.abs_of(v).expect("checked");
                let double = t == Some(Type::F64);
                let (d, rx) = (self.reg(v), self.reg(x));
                if self.has(Features::AVX) {
                    return self.e(Inst::FAbs { double, dst: d, src: Some(rx) });
                }
                self.e(Inst::MovF { dst: d, src: rx });
                self.e(Inst::FAbs { double, dst: d, src: None })
            }
            I::Cast(CastOp::Bitcast, o) if self.fused[o.index()] && self.bits_of_floats(v).is_some() => {
                let ([a, b], _) = self.bits_of_floats(v).expect("checked");
                let double = t == Some(Type::F64);
                let avx = self.has(Features::AVX);
                let d = self.reg(v);
                let masked = |l: &mut Self, d: Reg, x: Value, m: u64| {
                    let rx = l.reg(x);
                    if avx {
                        return l.e(Inst::FPool { op: Sse::ANDPS, dst: d, src: Some(rx), mask: lanes16(double, m) });
                    }
                    l.e(Inst::MovF { dst: d, src: rx });
                    l.e(Inst::FPool { op: Sse::ANDPS, dst: d, src: None, mask: lanes16(double, m) })
                };
                let BitsPart::Masked(x, m) = a else { unreachable!("a constant second") };
                match b {
                    BitsPart::Const(k) => {
                        masked(self, d, x, m);
                        self.e(Inst::FPool { op: Sse::ORPS, dst: d, src: avx.then_some(d), mask: lanes16(double, k) })
                    }
                    BitsPart::Masked(y, my) => {
                        let tmp = self.tmp(Class::Float);
                        masked(self, tmp, y, my);
                        masked(self, d, x, m);
                        if avx {
                            self.e(Inst::Vex { op: Sse::ORPS, dst: d, a: Some(d), src: tmp, imm: None, wide: false })
                        } else {
                            self.e(Inst::Sse { op: Sse::ORPS, dst: d, src: tmp, imm: None })
                        }
                    }
                }
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, ..) if self.fused[c.index()] && self.float_select(v).is_some() => {
                let t = t.expect("typed");
                let double = t == Type::F64;
                let d = self.reg(v);
                match self.float_select(v).expect("a choice of floats") {
                    FloatSelect::Op(op, x, y) if self.has(Features::AVX) => {
                        let (rx, ry) = (self.reg(x), self.reg(y));
                        self.e(Inst::VFAlu { op, double, dst: d, a: rx, src: ry })
                    }
                    FloatSelect::Op(op, x, y) => {
                        let (rx, ry) = (self.reg(x), self.reg(y));
                        self.e(Inst::MovF { dst: d, src: rx });
                        self.e(Inst::FAlu { op, double, dst: d, src: ry })
                    }
                    FloatSelect::Blend { pred, x, y, t: yes, f: no } => {
                        let (rx, ry, mask) = (self.reg(x), self.reg(y), self.tmp(Class::Float));
                        self.e(Inst::VCmpF { double, dst: mask, a: rx, b: ry, pred });
                        let (rt, rf) = (self.reg(yes), self.reg(no));
                        self.e(Inst::VBlend { double, dst: d, f: rf, t: rt, mask })
                    }
                    FloatSelect::Unordered { x, t: yes, f: no } => {
                        let (rx, rt, rf) = (self.reg(x), self.reg(yes), self.reg(no));
                        self.e(Inst::MovF { dst: d, src: rf });
                        self.e(Inst::Ucomi { double: self.ty(x) == Type::F64, a: rx, b: rx });
                        self.e(Inst::CmovF { cc: Cc::P, dst: d, src: rt })
                    }
                }
            }
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                // The flags of the choice before it, by the same comparison.
                let cc = match self.chosen {
                    Some((last, cc, at)) if last == c && at == self.out.len() => cc,
                    _ => self.truth(c),
                };
                // The copy leaves the flags.
                self.mov(t, d, rb);
                if t.is_float() {
                    self.e(Inst::CmovF { cc, dst: d, src: ra })
                } else {
                    self.e(Inst::Cmov { cc, s: op_size(t), dst: d, src: ra })
                }
                self.chosen = Some((c, cc, self.out.len()));
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                if let Some(&x) = self.signed_loads.get(&v) {
                    let (from, to) = (mem_size(t), op_size(self.ty(x)));
                    let ((base, index), dst) = (self.address(a), self.reg(x));
                    return self.e(Inst::LoadS { from, to, dst, base, index, off });
                }
                let ((base, index), d) = (self.address(a), self.reg(v));
                if t.is_float() {
                    self.e(Inst::LoadF { double: t == Type::F64, dst: d, base, index, off })
                } else {
                    self.e(Inst::Load { s: mem_size(t), dst: d, base, index, off })
                }
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                // A constant as an immediate: an integer of 32 bits or less,
                // or of 64 bits that a sign-extended 32 bits give; a float by
                // its bits, under the same rule.
                let imm = match *f.inst(x) {
                    I::Iconst(_) => self.imm(x, op_size(tx)),
                    I::Fconst(z) if tx == Type::F32 => Some((z as f32).to_bits() as i32),
                    I::Fconst(z) => i32::try_from(z.to_bits() as i64).ok(),
                    _ => None,
                };
                if let Some(imm) = imm {
                    let (base, index) = self.address(a);
                    self.e(Inst::StoreImm { s: mem_size(tx), imm, base, index, off });
                    return;
                }
                // A store of an operation on a load of its bytes
                // ([`Lower::read_modify_write`]): `add [mem], y`.
                if let Some(&(op, y)) = self.rmw.get(&v) {
                    let op = match op {
                        BinOp::Add => Alu::Add,
                        BinOp::Sub => Alu::Sub,
                        BinOp::And => Alu::And,
                        BinOp::Or => Alu::Or,
                        _ => Alu::Xor,
                    };
                    let s = mem_size(tx);
                    let imm = self.imm(y, op_size(tx));
                    let src = if imm.is_none() { Some(self.reg(y)) } else { None };
                    let (base, index) = self.address(a);
                    return match (imm, src) {
                        (Some(imm), _) => self.e(Inst::AluImmToMem { op, s, imm, base, index, off }),
                        (None, Some(src)) => self.e(Inst::AluToMem { op, s, src, base, index, off }),
                        (None, None) => unreachable!(),
                    };
                }
                let (src, (base, index)) = (self.reg(x), self.address(a));
                if tx.is_float() {
                    self.e(Inst::StoreF { double: tx == Type::F64, src, base, index, off })
                } else {
                    self.e(Inst::Store { s: mem_size(tx), src, base, index, off })
                }
            }
            I::Slot { size, align } => {
                self.slots.push((size, align));
                self.slot_values.push(v);
                let (d, slot) = (self.reg(v), self.slots.len() as u32 - 1);
                if ryvex_codegen::overalign::place(size, align, ryvex_codegen::overalign::stack()).round != 0 {
                    self.e(Inst::LeaRounded { dst: d, slot })
                } else {
                    self.e(Inst::LeaFrame { dst: d, at: FrameRef::Slot(slot) })
                }
            }
            I::Addr(sym) => {
                let d = self.reg(v);
                self.e(Inst::LeaSym { dst: d, sym })
            }
            // The size is copied: the instruction rounds it in place.
            I::Alloca(size, align) => {
                let (s, tmp) = (self.reg(size), self.tmp(Class::Int));
                self.e(Inst::Mov { s: Size::Q, dst: tmp, src: s });
                let d = self.reg(v);
                self.e(Inst::StackAlloc { size: tmp, align, dst: d })
            }
            I::StackSave => {
                let d = self.reg(v);
                self.e(Inst::ReadSp { dst: d })
            }
            // Above the return address; on Windows the four words of the
            // registers come first, the room below the address.
            I::StackArgs(_) => {
                let d = self.reg(v);
                let first = if self.conv == Conv::Win64 { 4 } else { 0 };
                self.e(Inst::LeaFrame { dst: d, at: FrameRef::InArg(first) })
            }
            I::StackRestore(level) => {
                let r = self.reg(level);
                self.e(Inst::WriteSp { src: r })
            }
            // What makes the record of the funclets known to them: no code.
            I::Call(callee, ..) if callee == ryvex_ir::funclets::FRAME => {}
            // `__builtin_setjmp` and `__builtin_longjmp`, the buffer in rcx.
            I::Call(callee, args, _) if callee == ryvex_ir::SETJMP && args.len() == 1 => {
                let buffer = self.reg(args[0]);
                self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RCX), src: buffer });
                self.e(Inst::SetJmp);
                if t.is_some() {
                    let d = self.reg(v);
                    self.e(Inst::Mov { s: Size::D, dst: d, src: Reg::phys(RAX) });
                }
            }
            I::Call(callee, args, _) if callee == ryvex_ir::LONGJMP && args.len() == 1 => {
                let buffer = self.reg(args[0]);
                self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RCX), src: buffer });
                self.e(Inst::LongJmp);
            }
            I::Call(callee, args, sret) => self.call((ryvex_ir::Conv::C, sret), &args, t, Ok(callee), t.map(|_| v)),
            I::CallInd(p, args, sret) => {
                let target = self.reg(p);
                // The address of a function of the module, which a call that
                // gives it more values than its parameters (the words of the
                // stack of a function with variable arguments) is made
                // through.
                let named = match f.inst(p) {
                    I::Addr(name) => Some(name.clone()),
                    _ => None,
                };
                self.call_to((ryvex_ir::Conv::C, sret), &args, t, Err(target), named.as_deref(), t.map(|_| v))
            }
            I::CallAs(conv, Callee::Symbol(callee), args, sret) => {
                self.call((conv, sret), &args, t, Ok(callee), t.map(|_| v))
            }
            I::CallAs(conv, Callee::Value(p), args, sret) => {
                let target = self.reg(p);
                self.call((conv, sret), &args, t, Err(target), t.map(|_| v))
            }
            I::Asm(asm) => match ryvex_codegen::asm::prefetched(&asm) {
                Some((hint, at, off)) => {
                    let (base, index) = self.address(at);
                    self.e(Inst::Prefetch { hint, base, index, off })
                }
                None => self.asm(v, &asm),
            },
            I::Sys(op, args) => {
                let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
                // Linux: the number in rax; `zeroed` are arguments of the
                // system call the request does not have.
                let (nr, dests, zeroed): (u64, &[u8], &[u8]) = match op {
                    SysOp::Write => (1, &[RDI, RSI, RDX], &[]),
                    SysOp::Exit => (231, &[RDI], &[]),
                    SysOp::Read => (0, &[RDI, RSI, RDX], &[]),
                    // clock_gettime.
                    SysOp::Clock => (228, &[RDI, RSI], &[]),
                    // nanosleep, without the time left.
                    SysOp::Sleep => (35, &[RDI], &[RSI]),
                    // getrandom, without flags.
                    SysOp::Random => (318, &[RDI, RSI], &[RDX]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(p), src: r });
                }
                for &p in zeroed {
                    self.e(Inst::MovImm { dst: Reg::phys(p), imm: 0 });
                }
                self.e(Inst::MovImm { dst: Reg::phys(RAX), imm: nr });
                let mut sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                sys_args.push(Reg::phys(RAX));
                self.e(Inst::Syscall { args: sys_args });
                match op {
                    SysOp::Exit => self.e(Inst::Ud2),
                    _ => {
                        let d = self.reg(v);
                        self.e(Inst::Mov { s: Size::Q, dst: d, src: Reg::phys(RAX) })
                    }
                }
            }
        }
    }

    /// `ucomisd` of `a` and `b`, of an ordered comparison but of equality:
    /// the condition of the flags that is its result (`a` above `b`, or
    /// `b` above `a` for `lt` and `le`; never for a NaN).
    fn fcompare(&mut self, c: FCond, a: Value, b: Value) -> Cc {
        let double = self.ty(a) == Type::F64;
        let [ra, rb] = self.fcmp_regs(a, b);
        let (x, y, ry) = if matches!(c, FCond::Gt | FCond::Ge) { (ra, b, rb) } else { (rb, a, ra) };
        self.ucomi(double, x, y, ry);
        if matches!(c, FCond::Gt | FCond::Lt) { Cc::A } else { Cc::Ae }
    }

    /// `inst`, whose memory operand is the constant `bits`.
    fn at_const(&mut self, bits: u64, inst: Inst) {
        self.e(Inst::AtConst { bits, inst: Box::new(inst) })
    }

    /// The bits of a constant float that is read once (not 0, whose register
    /// is made without memory).
    fn lone_float(&self, x: Value) -> Option<u64> {
        match *self.p.func.inst(x) {
            I::Fconst(c) if self.p.uses[x.index()] == 1 && c.to_bits() != 0 => {
                Some(if self.ty(x) == Type::F64 { c.to_bits() } else { u64::from((c as f32).to_bits()) })
            }
            _ => None,
        }
    }

    /// The registers of the operands of a comparison of floats, in their
    /// order, but for a load of another block read again from memory
    /// ([`Lower::reads_again`]).
    fn fcmp_regs(&mut self, a: Value, b: Value) -> [Option<Reg>; 2] {
        [a, b].map(|x| (!self.reread[x.index()]).then(|| self.reg(x)))
    }

    /// `ucomisd a, b` of the register `a` and the value `b`, in its register
    /// `rb`, or else read again from memory: `ucomisd a, [mem]`.
    fn ucomi(&mut self, double: bool, a: Option<Reg>, b: Value, rb: Option<Reg>) {
        let a = a.expect("the first operand in a register");
        if let Some(bits) = self.lone_float(b) {
            let (base, index, off) = (Reg::phys(RIP), None, 0);
            return self.at_const(bits, Inst::UcomiMem { double, a, base, index, off });
        }
        if let Some(b) = rb {
            return self.e(Inst::Ucomi { double, a, b });
        }
        let I::Load(at, off) = *self.p.func.inst(b) else { unreachable!("a load") };
        let (base, index) = self.address(at);
        self.e(Inst::UcomiMem { double, a, base, index, off })
    }
    /// For the bits `a = and x, y` of integers, what sets the flags of a
    /// comparison `cond` of them with 0, all of them, or for an equality the
    /// one read ([`Lower::condition`]): the shortest there is. Not for an
    /// immediate of 16 bits, whose prefix processors decode slowly.
    fn tested(&self, cond: ICond, a: Value) -> Option<Tested> {
        let f = &self.p.func;
        if let Some(&bits) = self.tested_mem.get(&a) {
            return Some(Tested::Mem(bits));
        }
        let I::Bin(BinOp::And, x, y, _) = *f.inst(a) else { return None };
        let t = f.ty(a).filter(|&t| t.is_int() || t == Type::Ptr)?;
        let known = |v: Value| match *f.inst(v) {
            I::Iconst(k) => Some(k & t.mask()),
            _ => None,
        };
        if matches!(cond, ICond::Eq | ICond::Ne)
            && let Some((shift, x, at)) = self.bit_at(a)
            && self.fused[shift.index()]
        {
            return Some(Tested::BitAt { s: op_size(t), x, at });
        }
        let (x, y) = if known(x).is_some() { (y, x) } else { (x, y) };
        // A narrow integer is zero-extended in its register: only its sign
        // wants its own size.
        let zero = matches!(cond, ICond::Eq | ICond::Ne);
        let s = if zero { op_size(t) } else { mem_size(t) };
        let imm = |s: Size, k: u64| Some(Tested::Imm { s, x, imm: k as u32 as i32 });
        match known(y) {
            Some(k) if zero && k <= 0xff => imm(Size::B, k),
            Some(k) if zero && k >> 32 == 0 => imm(Size::D, k),
            Some(k) if matches!(s, Size::B | Size::D) => imm(s, k),
            Some(k) if s == Size::Q && i32::try_from(k as i64).is_ok() => imm(s, k),
            Some(k) if zero && k.is_power_of_two() => Some(Tested::Bit { x, bit: k.trailing_zeros() as u8 }),
            _ => Some(Tested::Regs { s, x, y }),
        }
    }

    /// For `a = and (shr x, at), 1` or `and x, (shl 1, at)` of 32 or 64 bits,
    /// one bit of `x`: the shift, if nothing else reads it, `x` and `at`.
    fn bit_at(&self, a: Value) -> Option<(Value, Value, Value)> {
        let f = &self.p.func;
        let I::Bin(BinOp::And, x, y, _) = *f.inst(a) else { return None };
        if !matches!(f.ty(a), Some(Type::I32 | Type::I64)) {
            return None;
        }
        let one = |v: Value| matches!(f.inst(v), I::Iconst(1));
        [(x, y), (y, x)].into_iter().find_map(|(shift, other)| {
            if self.p.uses[shift.index()] != 1 || shift == other {
                return None;
            }
            match *f.inst(shift) {
                I::Bin(BinOp::LShr | BinOp::AShr, x, at, _) if one(other) => Some((shift, x, at)),
                I::Bin(BinOp::Shl, k, at, _) if one(k) => Some((shift, other, at)),
                _ => None,
            }
            .filter(|b| !matches!(f.inst(b.2), I::Iconst(_)))
        })
    }

    /// For an operation `v` of 32 or 64 bits, what one instruction makes of
    /// it with one of its operands: of the processors that have BMI, but for
    /// the highest bit.
    fn few_bits(&self, v: Value) -> Option<FewBits> {
        let f = &self.p.func;
        // `31 - clz(x)`: the number of the highest bit, which `bsr` gives.
        if let I::Bin(op @ (BinOp::Sub | BinOp::Xor), a, b, _) = *f.inst(v)
            && !self.has(Features::LZCNT)
        {
            for (from, k) in [(b, a), (a, b)] {
                // The number of zeros of an `i64`, taken as an `i32`.
                let zeros = match *f.inst(from) {
                    I::Cast(CastOp::Trunc, y) if self.p.uses[y.index()] == 1 => y,
                    _ => from,
                };
                let (&I::Unary(UnOp::Clz, x), &I::Iconst(k)) = (f.inst(zeros), f.inst(k)) else { continue };
                if self.p.uses[from.index()] != 1 || !matches!(self.ty(v), Type::I32 | Type::I64) {
                    continue;
                }
                // Of 0, which has as many zeros as bits, `bsr` gives -1 or
                // what the `xor` makes of them.
                let last = u64::from(self.ty(x).bits()) - 1;
                let (none, add) = match op {
                    BinOp::Xor if k == last => (2 * last + 1, 0),
                    BinOp::Sub if from == b => (self.ty(v).mask(), k.wrapping_sub(last) as i64),
                    _ => continue,
                };
                let Ok(add) = i32::try_from(add) else { continue };
                return Some(FewBits::Highest { x, from, zeros, none, add });
            }
        }
        if !self.has(Features::BMI) || self.rotations.contains_key(&v) {
            return None;
        }
        let I::Bin(op @ (BinOp::And | BinOp::Xor), a, b, _) = *f.inst(v) else { return None };
        if !matches!(f.ty(v), Some(Type::I32 | Type::I64)) {
            return None;
        }
        if op == BinOp::And
            && let Some((x, not, y)) = ryvex_codegen::bits::inverted(f, v, &self.p.uses)
        {
            return Some(FewBits::Not { x, y, not });
        }
        let is = |v: Value, k: i32| self.imm(v, op_size(self.ty(v))) == Some(k);
        [(a, b), (b, a)].into_iter().find_map(|(x, from)| {
            if self.p.uses[from.index()] != 1 {
                return None;
            }
            let op = match *f.inst(from) {
                I::Bin(BinOp::Add, y, k, _) if y == x && is(k, -1) => LowestBit::Clear,
                I::Bin(BinOp::Sub, y, k, _) if y == x && is(k, 1) => LowestBit::Clear,
                I::Unary(UnOp::Neg, y) if y == x && op == BinOp::And => {
                    return Some(FewBits::Lowest { op: LowestBit::Keep, x, from });
                }
                _ => return None,
            };
            let op = if matches!(f.inst(v), I::Bin(BinOp::Xor, ..)) { LowestBit::Mask } else { op };
            Some(FewBits::Lowest { op, x, from })
        })
    }

    /// What a shift reads its count from: the integer `b` is made of, by a
    /// conversion that shifts alone read ([`Lower::conversions_of_counts`]),
    /// for its low bits are the same.
    fn counted(&self, b: Value) -> Value {
        match *self.p.func.inst(b) {
            I::Cast(CastOp::Sext | CastOp::Zext | CastOp::Trunc, x) if self.fused[b.index()] => x,
            _ => b,
        }
    }

    /// Leaves out the conversions of integers that only shifts of 32 or 64
    /// bits read, as their counts, which they take modulo their width.
    fn conversions_of_counts(&mut self) {
        let f = &self.p.func;
        let mut reads = vec![0u32; f.insts.len()];
        for &v in self.p.order.iter().flat_map(|&b| &f.block(b).insts) {
            if let I::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, x, n, _) = *f.inst(v)
                && x != n
                && matches!(f.ty(v), Some(Type::I32 | Type::I64))
                && let I::Cast(CastOp::Sext | CastOp::Zext | CastOp::Trunc, from) = *f.inst(n)
                && !self.fused[v.index()]
                && !self.fused[from.index()]
                && !self.signed_loads.contains_key(&from)
                && !self.rotations.contains_key(&v)
            {
                reads[n.index()] += 1;
            }
        }
        for (v, n) in reads.into_iter().enumerate() {
            self.fused[v] |= n > 0 && n == self.p.uses[v];
        }
    }

    /// The comparison whose 0 or 1 is the integer `v`, itself or extended,
    /// if there is one.
    fn compared(&self, v: Value) -> Option<Value> {
        let f = &self.p.func;
        let c = match *f.inst(v) {
            I::Cast(CastOp::Zext, c) => c,
            _ => v,
        };
        (f.ty(c) == Some(Type::I8) && matches!(f.inst(c), I::Icmp(..) | I::Fcmp(..))).then_some(c)
    }

    /// Finds the comparisons whose low byte alone is read, by stores of it
    /// and by tests of its bits with others, `a > 0 & b == c`, which are of
    /// a byte: `setcc` without the `movzx` ([`Lower::low_bytes`]).
    fn comparisons_of_a_byte(&mut self) {
        let f = &self.p.func;
        let mut reads = vec![0u32; f.insts.len()];
        let mut extended = vec![];
        for &b in &self.p.order {
            for &v in &f.block(b).insts {
                match *f.inst(v) {
                    I::Store(x, a, _) if x != a && self.compared(x) == Some(x) => reads[x.index()] += 1,
                    I::Bin(BinOp::And, x, y, _) if self.fused[v.index()] && x != y => {
                        let Some(Tested::Regs { x, y, .. }) = self.tested(ICond::Ne, v) else { continue };
                        for z in [x, y] {
                            match self.compared(z) {
                                Some(c) if c == z => reads[c.index()] += 1,
                                Some(c) if self.p.uses[z.index()] == 1 => {
                                    reads[c.index()] += 1;
                                    extended.push((z, c));
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for (v, n) in reads.into_iter().enumerate() {
            self.low_bytes[v] = n > 0 && n == self.p.uses[v] && !self.fused[v];
        }
        for (z, c) in extended {
            self.fused[z.index()] |= self.low_bytes[c.index()];
        }
    }

    /// What tests the bits `a` compared with `b`, if the comparison does it.
    fn tested_by(&self, cond: ICond, a: Value, b: Value) -> Option<Tested> {
        let zero = matches!(self.p.func.inst(b), I::Iconst(0));
        if zero && self.fused[a.index()] { self.tested(cond, a) } else { None }
    }

    fn test(&mut self, t: Tested) {
        match t {
            Tested::Regs { mut s, x, y } => {
                let [a, b] = [x, y].map(|v| match self.compared(v).filter(|c| self.low_bytes[c.index()]) {
                    Some(c) => {
                        s = Size::B;
                        self.reg(c)
                    }
                    None => self.reg(v),
                });
                self.e(Inst::Test { s, a, b })
            }
            Tested::Imm { s, x, imm } => {
                let a = self.reg(x);
                self.e(Inst::TestImm { s, a, imm })
            }
            Tested::Bit { x, bit } => {
                let a = self.reg(x);
                self.e(Inst::Bt { a, bit })
            }
            Tested::BitAt { s, x, at } => {
                let (a, bit) = (self.reg(x), self.reg(at));
                self.e(Inst::BtReg { s, a, bit })
            }
            Tested::Mem(BitsInMemory { s, at, off, imm }) => {
                let (base, index) = self.address(at);
                self.e(Inst::TestImmMem { s, imm, base, index, off })
            }
        }
    }

    /// Sets the flags for whether the integer `c` is not 0, and gives the
    /// condition that says it.
    fn truth(&mut self, c: Value) -> Cc {
        if self.fused[c.index()]
            && let I::Icmp(cond, x, y) = *self.p.func.inst(c)
        {
            self.compare(cond, x, y);
            return self.condition(cond, x, y);
        }
        if self.fused[c.index()]
            && let Some(t) = self.tested(ICond::Ne, c)
        {
            let cc = if matches!(t, Tested::Bit { .. } | Tested::BitAt { .. }) { Cc::B } else { Cc::Ne };
            self.test(t);
            return cc;
        }
        if self.fused[c.index()]
            && let I::Load(at, off) = *self.p.func.inst(c)
        {
            let s = mem_size(self.ty(c));
            let (base, index) = self.address(at);
            self.e(Inst::AluImmToMem { op: Alu::Cmp, s, imm: 0, base, index, off });
            return Cc::Ne;
        }
        let (x, s) = self.tested_at[c.index()].unwrap_or((c, op_size(self.ty(c))));
        let r = self.reg(x);
        self.e(Inst::Test { s, a: r, b: r });
        Cc::Ne
    }

    /// The condition that holds after [`Lower::compare`] when `cond` does.
    fn condition(&self, cond: ICond, a: Value, b: Value) -> Cc {
        match self.tested_by(cond, a, b) {
            Some(Tested::Bit { .. } | Tested::BitAt { .. }) if cond == ICond::Eq => Cc::Ae,
            Some(Tested::Bit { .. } | Tested::BitAt { .. }) => Cc::B,
            _ => icc(cond),
        }
    }

    /// The operation whose overflow the comparison `c`, which ends the block
    /// of `insts`, asks for is made at the branch, if nothing else took what
    /// it is made of.
    fn overflow_at_branch(&mut self, c: Value, insts: &[Value]) {
        // Another comparison reads the flags of this one.
        if self.known.contains_key(&c) || self.known.values().any(|&k| k == c) {
            return;
        }
        let takes = |op, _, signed| signed || op != BinOp::Mul;
        let Some(k) = overflow::checked(&self.p.func, insts, &self.p.uses, c, &takes) else { return };
        let f = &self.p.func;
        // The bits compared with 0 are not made already.
        let tested = |v: Value| matches!(f.inst(v), I::Bin(BinOp::And, ..));
        let free = |v: Value| !self.fused[v.index()] && !self.rmw.contains_key(&v);
        // A load that the operation alone reads, as its memory operand, is
        // made where it was.
        let load = |v: Value| self.p.uses[v.index()] == 1 && matches!(f.inst(v), I::Load(..));
        // A product whose other half is made with it, for another reader.
        let whole = |r: Value| match self.products.get(&r) {
            Some(&Some(other)) => k.made.contains(&other),
            Some(None) => k.made.iter().any(|m| self.products.get(m) == Some(&Some(r))),
            None => true,
        };
        let operands: Vec<Value> =
            [k.a, k.b].iter().filter_map(|&o| if let Operand::Value(v) = o { Some(v) } else { None }).collect();
        if !k.made.iter().all(|&m| free(m) || tested(m))
            || !k.result.is_none_or(|r| free(r) && whole(r))
            || !operands
                .iter()
                .all(|&v| (free(v) || load(v)) && !self.reread[v.index()] && !self.signed_loads.contains_key(&v))
        {
            return;
        }
        operands.iter().for_each(|v| self.fused[v.index()] = false);
        for v in k.made.iter().chain([&c]) {
            self.fused[v.index()] = true;
            self.products.remove(v);
        }
        if let Some(r) = k.result {
            self.products.remove(&r);
        }
        self.checked = Some(k);
    }

    /// Makes such an operation. Gives the condition of the branch.
    fn checked(&mut self, k: &Checked) -> Cc {
        let s = op_size(k.ty);
        let imm = |o: Operand| match o {
            Operand::Const(k) if s == Size::Q => i32::try_from(k as i64).ok(),
            Operand::Const(k) => Some(k as u32 as i32),
            Operand::Value(_) => None,
        };
        let carried = |o: Operand| matches!((o, k.result), (Operand::Value(x), Some(r)) if self.carries(x, r));
        // The constant second, or the variable of a loop first.
        let turned = k.op != BinOp::Sub && imm(k.b).is_none() && (imm(k.a).is_some() || carried(k.b) && !carried(k.a));
        let (a, b) = if turned { (k.b, k.a) } else { (k.a, k.b) };
        let imm = imm(b);
        let mut reg = |o: Operand| match o {
            Operand::Value(v) => self.reg(v),
            Operand::Const(k) => {
                let r = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: r, imm: k });
                r
            }
        };
        let ra = reg(a);
        let rb = if imm.is_none() { Some(reg(b)) } else { None };
        let cc = if k.signed { Cc::O } else { Cc::B };
        let cc = if k.overflows { cc } else { cc.invert() };
        // No result: that of a comparison is dropped.
        if k.result.is_none() && k.op == BinOp::Sub {
            match (imm, rb) {
                (Some(imm), _) => self.e(Inst::CmpImm { s, a: ra, imm }),
                (None, Some(b)) => self.e(Inst::Cmp { s, a: ra, b }),
                (None, None) => unreachable!("a register or a constant"),
            }
            return cc;
        }
        let dst = match k.result {
            Some(r) => self.reg(r),
            None => self.tmp(Class::Int),
        };
        let op = if k.op == BinOp::Sub { Alu::Sub } else { Alu::Add };
        match (imm, rb) {
            (Some(imm), _) if k.op == BinOp::Mul => self.e(Inst::ImulImm { s, dst, src: ra, imm }),
            (Some(imm), _) => {
                self.e(Inst::Mov { s: Size::Q, dst, src: ra });
                self.e(Inst::AluImm { op, s, dst, imm })
            }
            (None, Some(src)) => {
                self.e(Inst::Mov { s: Size::Q, dst, src: ra });
                match k.op {
                    BinOp::Mul => self.e(Inst::Imul { s, dst, src }),
                    _ => self.e(Inst::Alu { op, s, dst, src }),
                }
            }
            (None, None) => unreachable!("a register or a constant"),
        }
        cc
    }

    /// `cmp a, b` at the size of their type; a load folded into the
    /// comparison ([`Lower::foldable_int_load`]) is its memory operand.
    fn compare(&mut self, cond: ICond, a: Value, b: Value) {
        if let Some(t) = self.tested_by(cond, a, b) {
            return self.test(t);
        }
        if let Some((x, s)) = self.tested_at[a.index()] {
            let r = self.reg(x);
            return self.e(Inst::Test { s, a: r, b: r });
        }
        let t = self.ty(a);
        let s = mem_size(t);
        let loaded = |x: Value| match *self.p.func.inst(x) {
            I::Load(at, off) if self.fused[x.index()] => Some((at, off)),
            _ => None,
        };
        if let Some((at, off)) = loaded(b) {
            let ra = self.reg(a);
            let (base, index) = self.address(at);
            return self.e(Inst::AluMem { op: Alu::Cmp, s, dst: ra, base, index, off });
        }
        if let Some((at, off)) = loaded(a) {
            // Of 16 bits, the sign the immediate of a byte is extended with.
            let imm = self.imm(b, op_size(t)).map(|k| if s == Size::W { i32::from(k as i16) } else { k });
            let rb = if imm.is_none() { Some(self.reg(b)) } else { None };
            let (base, index) = self.address(at);
            return match (imm, rb) {
                (Some(imm), _) => self.e(Inst::AluImmToMem { op: Alu::Cmp, s, imm, base, index, off }),
                (None, Some(src)) => self.e(Inst::AluToMem { op: Alu::Cmp, s, src, base, index, off }),
                (None, None) => unreachable!(),
            };
        }
        // A narrow integer has zeros above it in its register: but for its
        // sign, it compares as one of 32 bits.
        let signed = matches!(cond, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let s = if signed { s } else { op_size(t) };
        let ra = self.reg(a);
        match self.imm(b, op_size(t)) {
            // The same flags, in fewer bytes, and there already after what
            // computed the value ([`crate::inst::tests_of_results`]).
            Some(0) => self.e(Inst::Test { s, a: ra, b: ra }),
            Some(imm) if s != Size::W => self.e(Inst::CmpImm { s, a: ra, imm }),
            _ => {
                let rb = self.reg(b);
                self.e(Inst::Cmp { s, a: ra, b: rb })
            }
        }
    }

    /// `ctz`, `clz` and `bswap` of an `i32` or an `i64`.
    ///
    /// `bsf` and `bsr` leave their result as it was for 0, on every
    /// processor of x86-64: it is made what the operation gives of 0
    /// before (for `clz`, before the `xor` that counts from the top). `bsf`
    /// is written `tzcnt`, which the processors with BMI run faster. A
    /// build for them, or for those with LZCNT, has the number of bits for 0
    /// by `tzcnt` and `lzcnt` alone. Neither is needed where the value is
    /// known not to be 0 ([`ryvex_codegen::nonzero`]).
    fn bits(&mut self, v: Value, op: UnOp, a: Value) {
        let t = self.p.func.value_type(v);
        let (d, ra) = (self.reg(v), self.reg(a));
        let (s, bits) = (op_size(t), t.bits() as i32);
        let known = |l: &Self| ryvex_codegen::nonzero::nonzero(&l.p.func, &l.p.cfg, a, l.at);
        match op {
            UnOp::Bswap => {
                self.mov(t, d, ra);
                self.e(Inst::Bswap { s, dst: d })
            }
            UnOp::Ctz if self.has(Features::BMI) => self.e(Inst::CountZeros { high: false, s, dst: d, src: ra }),
            UnOp::Clz if self.has(Features::LZCNT) => self.e(Inst::CountZeros { high: true, s, dst: d, src: ra }),
            UnOp::Ctz if known(self) => self.e(Inst::CountZeros { high: false, s, dst: d, src: ra }),
            UnOp::Clz if known(self) => {
                self.e(Inst::HighBit { s, dst: d, src: ra });
                self.e(Inst::AluImm { op: Alu::Xor, s, dst: d, imm: bits - 1 })
            }
            UnOp::Ctz => {
                self.e(Inst::MovImm { dst: d, imm: bits as u64 });
                self.e(Inst::BitScan { high: false, s, dst: d, src: ra })
            }
            _ => {
                self.e(Inst::MovImm { dst: d, imm: 2 * bits as u64 - 1 });
                self.e(Inst::BitScan { high: true, s, dst: d, src: ra });
                self.e(Inst::AluImm { op: Alu::Xor, s, dst: d, imm: bits - 1 })
            }
        }
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        let s = op_size(t);
        // The result is a copy of the first operand, then changed by the
        // second: for an integer operation that does not care about order,
        // the constant goes second (as an immediate), and the variable of a
        // loop that this computes the next value of goes first, so that the
        // copy, and the one back to the variable, are of a register to itself
        // (an addition or a product of floats too).
        let (a, b) = match op {
            BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Mul | BinOp::FAdd | BinOp::FMul
                if self.imm(b, s).is_none()
                    && (self.imm(a, s).is_some() || self.carries(b, v) && !self.carries(a, v)) =>
            {
                (b, a)
            }
            _ => (a, b),
        };
        if op.is_high() || self.products.contains_key(&v) {
            return self.wide_product(v, a, b);
        }
        if let Some(&(x, by)) = self.rotations.get(&v) {
            let (d, x) = (self.reg(v), self.reg(x));
            if let Turn::Left(left) = by
                && self.has(Features::BMI2)
            {
                return self.e(Inst::RorX { s, dst: d, src: x, imm: t.bits() as u8 - left });
            }
            if let Turn::By { count, .. } = by {
                let count = self.reg(self.counted(count));
                self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RCX), src: count });
            }
            self.e(Inst::Mov { s: Size::Q, dst: d, src: x });
            return match by {
                Turn::Left(left) => self.e(Inst::ShiftImm { op: Shift::Rol, s, dst: d, imm: left }),
                Turn::By { right: false, .. } => self.e(Inst::Shift { op: Shift::Rol, s, dst: d }),
                Turn::By { right: true, .. } => self.e(Inst::Shift { op: Shift::Ror, s, dst: d }),
            };
        }
        if let Some(bits) = self.few_bits(v).filter(|x| self.fused[x.made().index()]) {
            let d = self.reg(v);
            return match bits {
                FewBits::Not { x, y, .. } => {
                    let (src, not) = (self.reg(x), self.reg(y));
                    self.e(Inst::Andn { s, dst: d, not, src })
                }
                FewBits::Lowest { op, x, .. } => {
                    let src = self.reg(x);
                    self.e(Inst::LowestBit { op, s, dst: d, src })
                }
                FewBits::Highest { x, none, add, .. } => {
                    let src = self.reg(x);
                    let of = op_size(self.ty(x));
                    if ryvex_codegen::nonzero::nonzero(&self.p.func, &self.p.cfg, x, self.at) {
                        self.e(Inst::HighBit { s: of, dst: d, src });
                    } else {
                        // `bsr` leaves it as it was for 0.
                        self.e(Inst::MovImm { dst: d, imm: none });
                        self.e(Inst::BitScan { high: true, s: of, dst: d, src });
                    }
                    if add != 0 {
                        self.e(Inst::AluImm { op: Alu::Add, s, dst: d, imm: add });
                    }
                }
            };
        }
        // A load folded into the operation ([`Lower::foldable_load`]) is
        // its second operand; one of another block read again here
        // ([`Lower::reads_again`]) too, unless it is the first operand of an
        // operation whose operands do not commute.
        let loaded = |x: Value| self.fused[x.index()] && matches!(self.p.func.inst(x), I::Load(..));
        let (a, b, folded) = match (loaded(a), loaded(b)) {
            (_, true) => (a, b, true),
            (true, false) if !self.reread[a.index()] || op.is_commutative() => (b, a, true),
            _ => (a, b, false),
        };
        // The register of the first operand, unless the operation reads it
        // from memory too (without AVX: a load in place of its copy).
        let a_loaded = loaded(a);
        let d = self.reg(v);
        let ra = if a_loaded { None } else { Some(self.reg(self.low_lane(a))) };
        if t.is_float() {
            let fop = match op {
                BinOp::FAdd => FOp::Add,
                BinOp::FSub => FOp::Sub,
                BinOp::FMul => FOp::Mul,
                _ => FOp::Div,
            };
            let double = t == Type::F64;
            if folded {
                let I::Load(at, off) = *self.p.func.inst(b) else { unreachable!() };
                let (base, index) = self.address(at);
                if self.has(Features::AVX) {
                    let ra = ra.expect("the first operand in a register");
                    return self.e(Inst::VFAluMem { op: fop, double, dst: d, a: ra, base, index, off });
                }
                self.first_operand(d, a, ra, double);
                return self.e(Inst::FAluMem { op: fop, double, dst: d, base, index, off });
            }
            // A constant read there alone: from memory, its load left out by
            // the allocator, as nothing reads it.
            if let Some(bits) = self.lone_float(b) {
                let (base, index, off) = (Reg::phys(RIP), None, 0);
                if self.has(Features::AVX) {
                    let ra = ra.expect("the first operand in a register");
                    return self.at_const(bits, Inst::VFAluMem { op: fop, double, dst: d, a: ra, base, index, off });
                }
                self.first_operand(d, a, ra, double);
                return self.at_const(bits, Inst::FAluMem { op: fop, double, dst: d, base, index, off });
            }
            let rb = self.reg(self.low_lane(b));
            if self.has(Features::AVX) {
                // vaddsd d, a, b: three operands, no copy.
                let ra = ra.expect("the first operand in a register");
                return self.e(Inst::VFAlu { op: fop, double, dst: d, a: ra, src: rb });
            }
            self.first_operand(d, a, ra, double);
            self.e(Inst::FAlu { op: fop, double, dst: d, src: rb });
            return;
        }
        let ra = ra.expect("an integer in a register");
        let alu = match op {
            BinOp::Add => Some(Alu::Add),
            BinOp::Sub => Some(Alu::Sub),
            BinOp::And => Some(Alu::And),
            BinOp::Or => Some(Alu::Or),
            BinOp::Xor => Some(Alu::Xor),
            _ => None,
        };
        if op == BinOp::Add
            && let Some((base, shl, _)) = self.scaled_add(v)
            && self.fused[shl.index()]
        {
            let I::Bin(_, x, k, _) = *self.p.func.inst(shl) else { unreachable!() };
            let I::Iconst(k) = *self.p.func.inst(k) else { unreachable!() };
            let (base, index) = (self.reg(base), self.reg(x));
            self.e(Inst::Lea { s, dst: d, base, index: Some((index, 1 << k)), disp: 0 });
            return;
        }
        // The address of a symbol plus a constant: a `lea`, which reaches
        // the symbol from rip (see [`crate::inst::rip_operands`]).
        if op == BinOp::Add
            && s == Size::Q
            && self.symbol(a)
            && let Some(disp) = self.imm(b, s)
        {
            self.e(Inst::Lea { s, dst: d, base: ra, index: None, disp });
            return;
        }
        // A load folded into the operation ([`Lower::foldable_int_load`]).
        if folded {
            let I::Load(at, off) = *self.p.func.inst(b) else { unreachable!() };
            let (base, index) = self.address(at);
            if op == BinOp::Mul
                && let Some(imm) = self.imm(a, s)
            {
                return self.e(Inst::ImulImmMem { s, dst: d, base, index, off, imm });
            }
            self.e(Inst::Mov { s: Size::Q, dst: d, src: ra });
            return match alu {
                Some(op) => self.e(Inst::AluMem { op, s, dst: d, base, index, off }),
                None => self.e(Inst::ImulMem { s, dst: d, base, index, off }),
            };
        }
        if op == BinOp::And
            && let Some(from) = self.extended_from(a, b)
        {
            return self.e(Inst::Ext { signed: false, from, dst: d, src: ra });
        }
        if let Some(alu) = alu {
            self.e(Inst::Mov { s: Size::Q, dst: d, src: ra });
            // A mask without high bits clears them in 32 bits too.
            let s = if op == BinOp::And && self.imm(b, s).is_some_and(|k| k >= 0) { Size::D } else { s };
            match self.imm(b, s) {
                Some(imm) => self.e(Inst::AluImm { op: alu, s, dst: d, imm }),
                None => {
                    let rb = self.reg(b);
                    self.e(Inst::Alu { op: alu, s, dst: d, src: rb })
                }
            }
            if matches!(op, BinOp::Add | BinOp::Sub) {
                self.narrow(v, d, t);
            }
            return;
        }
        match op {
            BinOp::Mul => {
                match self.imm(b, s) {
                    // imul d, a, imm: no copy.
                    Some(imm) => self.e(Inst::ImulImm { s, dst: d, src: ra, imm }),
                    None => {
                        let rb = self.reg(b);
                        self.e(Inst::Mov { s: Size::Q, dst: d, src: ra });
                        self.e(Inst::Imul { s, dst: d, src: rb });
                    }
                }
                self.narrow(v, d, t)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let sh = match op {
                    BinOp::Shl => Shift::Shl,
                    BinOp::LShr => Shift::Shr,
                    _ => Shift::Sar,
                };
                let bits = t.bits();
                let count = match self.p.func.inst(b) {
                    I::Iconst(x) => Some((*x % bits as u64) as u8),
                    _ => None,
                };
                if count.is_none() && bits >= 32 && self.has(Features::BMI2) {
                    let count = self.reg(self.counted(b));
                    return self.e(Inst::ShiftX { op: sh, s, dst: d, src: ra, count });
                }
                if count.is_none() {
                    let rb = self.reg(self.counted(b));
                    self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RCX), src: rb });
                    if bits < 32 {
                        self.e(Inst::AluImm { op: Alu::And, s: Size::D, dst: Reg::phys(RCX), imm: bits as i32 - 1 });
                    }
                }
                if sh == Shift::Sar && bits < 32 {
                    let from = if bits == 8 { Size::B } else { Size::W };
                    self.e(Inst::Ext { signed: true, from, dst: d, src: ra });
                } else {
                    self.e(Inst::Mov { s: Size::Q, dst: d, src: ra });
                }
                match count {
                    // The copy, but of 32 bits.
                    Some(0) => self.e(Inst::Mov { s, dst: d, src: d }),
                    Some(imm) => self.e(Inst::ShiftImm { op: sh, s, dst: d, imm }),
                    None => self.e(Inst::Shift { op: sh, s, dst: d }),
                }
                if sh != Shift::Shr {
                    self.narrow(v, d, t)
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let I::Iconst(c) = *self.p.func.inst(b)
                    && self.div_const(op, t, d, ra, c)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let (mut xa, mut xb) = (ra, self.reg(b));
                if signed && t.bits() < 32 {
                    let from = if t.bits() == 8 { Size::B } else { Size::W };
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.e(Inst::Ext { signed: true, from, dst: ta, src: xa });
                    self.e(Inst::Ext { signed: true, from, dst: tb, src: xb });
                    (xa, xb) = (ta, tb);
                }
                self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RAX), src: xa });
                if signed {
                    self.e(Inst::SignRax { s });
                } else {
                    self.e(Inst::MovImm { dst: Reg::phys(RDX), imm: 0 });
                }
                self.e(Inst::Div { signed, s, src: xb });
                let res = if matches!(op, BinOp::SDiv | BinOp::UDiv) { RAX } else { RDX };
                self.e(Inst::Mov { s: Size::Q, dst: d, src: Reg::phys(res) });
                if signed {
                    // A negative result of a 32-bit division fills 32 bits only.
                    match t {
                        Type::I8 | Type::I16 => self.narrow(v, d, t),
                        _ => {}
                    }
                }
            }
            _ => unreachable!("handled above"),
        }
    }

    /// The first operand `a` of an operation of floats of two addresses
    /// put in its destination `d`: copied from its register `ra`, or
    /// loaded when the operation reads it from memory (a load of another
    /// block read again, or one of its block when the second operand is
    /// such a load), or a constant read there alone.
    fn first_operand(&mut self, d: Reg, a: Value, ra: Option<Reg>, double: bool) {
        if let Some(bits) = self.lone_float(a) {
            return self.at_const(bits, Inst::LoadF { double, dst: d, base: Reg::phys(RIP), index: None, off: 0 });
        }
        if let Some(ra) = ra {
            return self.e(Inst::MovF { dst: d, src: ra });
        }
        let I::Load(at, off) = *self.p.func.inst(a) else { unreachable!("a load") };
        let (base, index) = self.address(at);
        self.e(Inst::LoadF { double, dst: d, base, index, off })
    }

    /// A division or a remainder of `ra` by the constant `c`, into `d`,
    /// by a multiplication and shifts (see [`divconst`]): `i8`, `i16` and
    /// `i32` as divisions of 32 bits, in 64-bit registers. `false`: the
    /// divisor is 0, or -1 for a signed division, which stay divisions
    /// (they stop the program as the IR says, `MIN / -1` included).
    fn div_const(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let bits = if t.bits() == 64 { 64 } else { 32 };
        let c = if signed { t.sext(c) as u64 } else { c };
        let Some(plan) = divconst::plan(c, bits, signed) else { return false };
        let s = if bits == 64 { Size::Q } else { Size::D };
        let c = c & if bits == 64 { u64::MAX } else { u32::MAX as u64 };
        // The dividend; sign-extended to 64 bits for a signed division of
        // 32 bits, as the multiplications by a 32-bit factor want it.
        let x = if signed && bits == 32 {
            let x = self.tmp(Class::Int);
            self.e(Inst::Ext { signed: true, from: mem_size(t), dst: x, src: ra });
            x
        } else {
            ra
        };
        let q = self.tmp(Class::Int);
        match plan {
            Plan::One => self.e(Inst::Mov { s: if signed { s } else { Size::Q }, dst: q, src: x }),
            Plan::UPow2(k) => {
                self.e(Inst::Mov { s: Size::Q, dst: q, src: x });
                if rem {
                    self.and_imm(s, q, (1u64 << k) - 1);
                    self.e(Inst::Mov { s: Size::Q, dst: d, src: q });
                    return true;
                }
                self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: q, imm: k as u8 });
            }
            Plan::SPow2 { k, neg } => {
                // q = x + (2^k - 1 if x is negative)
                self.e(Inst::Mov { s: Size::Q, dst: q, src: x });
                if k == 1 {
                    self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: q, imm: bits as u8 - 1 });
                } else {
                    self.e(Inst::ShiftImm { op: Shift::Sar, s, dst: q, imm: bits as u8 - 1 });
                    self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: q, imm: (bits - k) as u8 });
                }
                self.e(Inst::Alu { op: Alu::Add, s, dst: q, src: x });
                if rem {
                    // x - (q & -2^k)
                    self.and_imm(s, q, (1u64 << k).wrapping_neg());
                    self.e(Inst::Mov { s: Size::Q, dst: d, src: x });
                    self.e(Inst::Alu { op: Alu::Sub, s, dst: d, src: q });
                    self.clear_above(d, t);
                    return true;
                }
                self.e(Inst::ShiftImm { op: Shift::Sar, s, dst: q, imm: k as u8 });
                if neg {
                    self.e(Inst::Neg { s, dst: q });
                }
            }
            Plan::Unsigned(u) if bits == 32 => {
                // The whole product of 64 bits, its high half shifted.
                match i32::try_from(u.magic) {
                    Ok(imm) => self.e(Inst::ImulImm { s: Size::Q, dst: q, src: x, imm }),
                    Err(_) => {
                        self.e(Inst::MovImm { dst: q, imm: u.magic });
                        self.e(Inst::Imul { s: Size::Q, dst: q, src: x });
                    }
                }
                if u.add {
                    self.e(Inst::ShiftImm { op: Shift::Shr, s: Size::Q, dst: q, imm: 32 });
                    self.e(Inst::Alu { op: Alu::Add, s: Size::Q, dst: q, src: x });
                    self.e(Inst::ShiftImm { op: Shift::Shr, s: Size::Q, dst: q, imm: u.shift as u8 + 1 });
                } else {
                    self.e(Inst::ShiftImm { op: Shift::Shr, s: Size::Q, dst: q, imm: 32 + u.shift as u8 });
                }
            }
            Plan::Unsigned(u) => {
                let h = self.mul_high(false, x, u.magic);
                if u.add {
                    // ((x - h) >> 1) + h
                    self.e(Inst::Mov { s: Size::Q, dst: q, src: x });
                    self.e(Inst::Alu { op: Alu::Sub, s, dst: q, src: h });
                    self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: q, imm: 1 });
                    self.e(Inst::Alu { op: Alu::Add, s, dst: q, src: h });
                } else {
                    self.e(Inst::Mov { s: Size::Q, dst: q, src: h });
                }
                if u.shift > 0 {
                    self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: q, imm: u.shift as u8 });
                }
            }
            Plan::Signed(m) => {
                if bits == 32 {
                    // The magic number fits 32 bits, signed: the whole
                    // product of the sign-extended operands.
                    self.e(Inst::ImulImm { s: Size::Q, dst: q, src: x, imm: m.magic as i32 });
                    if m.add || m.sub {
                        self.e(Inst::ShiftImm { op: Shift::Sar, s: Size::Q, dst: q, imm: 32 });
                    } else {
                        self.e(Inst::ShiftImm { op: Shift::Sar, s: Size::Q, dst: q, imm: 32 + m.shift as u8 });
                    }
                } else {
                    let h = self.mul_high(true, x, m.magic as u64);
                    self.e(Inst::Mov { s: Size::Q, dst: q, src: h });
                }
                if m.add || m.sub {
                    let op = if m.add { Alu::Add } else { Alu::Sub };
                    self.e(Inst::Alu { op, s, dst: q, src: x });
                }
                if (bits == 64 || m.add || m.sub) && m.shift > 0 {
                    self.e(Inst::ShiftImm { op: Shift::Sar, s, dst: q, imm: m.shift as u8 });
                }
                // One more for a negative quotient.
                let sign = self.tmp(Class::Int);
                self.e(Inst::Mov { s, dst: sign, src: q });
                self.e(Inst::ShiftImm { op: Shift::Shr, s, dst: sign, imm: bits as u8 - 1 });
                self.e(Inst::Alu { op: Alu::Add, s, dst: q, src: sign });
            }
        }
        if rem {
            // x - q * c
            match i32::try_from(if bits == 64 { c as i64 } else { c as u32 as i32 as i64 }) {
                Ok(imm) => self.e(Inst::ImulImm { s, dst: q, src: q, imm }),
                Err(_) => {
                    let k = self.tmp(Class::Int);
                    self.e(Inst::MovImm { dst: k, imm: c });
                    self.e(Inst::Imul { s, dst: q, src: k });
                }
            }
            self.e(Inst::Mov { s: Size::Q, dst: d, src: x });
            self.e(Inst::Alu { op: Alu::Sub, s, dst: d, src: q });
        } else {
            self.e(Inst::Mov { s: Size::Q, dst: d, src: q });
        }
        if signed {
            self.clear_above(d, t);
        }
        true
    }

    /// The high half of the 64-bit product of `x` and a constant, signed or
    /// not: `mul` of rdx:rax.
    fn mul_high(&mut self, signed: bool, x: Reg, magic: u64) -> Reg {
        let m = self.tmp(Class::Int);
        self.e(Inst::MovImm { dst: m, imm: magic });
        self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RAX), src: x });
        self.e(Inst::MulWide { signed, s: Size::Q, src: m });
        let h = self.tmp(Class::Int);
        self.e(Inst::Mov { s: Size::Q, dst: h, src: Reg::phys(RDX) });
        h
    }

    /// The high half of the product of two `i64`, with the low one if that
    /// is wanted too ([`Lower::products`]): `mul` or `imul` of rdx:rax.
    fn wide_product(&mut self, v: Value, a: Value, b: Value) {
        let other = match self.products.get(&v) {
            Some(None) => return,
            Some(&Some(other)) => Some(other),
            None => None,
        };
        let op_of = |v: Value| if let I::Bin(op, ..) = *self.p.func.inst(v) { op } else { BinOp::Mul };
        let (ra, rb) = (self.reg(a), self.reg(b));
        let made = [Some(v), other].map(|v| v.map(|v| (op_of(v), v)));
        let signed = made.iter().flatten().any(|m| m.0 == BinOp::SMulH);
        self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RAX), src: ra });
        self.e(Inst::MulWide { signed, s: Size::Q, src: rb });
        for (op, v) in made.into_iter().flatten() {
            let src = Reg::phys(if op == BinOp::Mul { RAX } else { RDX });
            let d = self.reg(v);
            self.e(Inst::Mov { s: Size::Q, dst: d, src });
        }
    }

    /// `and dst, mask`, through a register when the mask does not fit an
    /// immediate.
    fn and_imm(&mut self, s: Size, dst: Reg, mask: u64) {
        let imm = if s == Size::Q { i32::try_from(mask as i64).ok() } else { Some(mask as u32 as i32) };
        match imm {
            Some(imm) => self.e(Inst::AluImm { op: Alu::And, s, dst, imm }),
            None => {
                let k = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: k, imm: mask });
                self.e(Inst::Alu { op: Alu::And, s, dst, src: k });
            }
        }
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        let (from, to) = (self.ty(a), self.ty(v));
        // Made by the load, or by what tests it.
        if self.signed_loads.get(&a) == Some(&v) && !self.fused[a.index()] || self.tested_at[v.index()].is_some() {
            return;
        }
        let ra = self.reg(a);
        let d = self.reg(v);
        let narrow_size = |t: Type| if t == Type::I8 { Size::B } else { Size::W };
        match op {
            CastOp::Zext => self.e(Inst::Mov { s: Size::Q, dst: d, src: ra }),
            // Not negative: the same with zeros above, as registers have it.
            CastOp::Sext if !self.loose(a) && ryvex_codegen::bits::not_negative(&self.p.func, a) => {
                self.e(Inst::Mov { s: Size::Q, dst: d, src: ra })
            }
            CastOp::Sext if to == Type::I32 => self.e(Inst::ExtD { from: mem_size(from), dst: d, src: ra }),
            CastOp::Sext => {
                self.e(Inst::Ext { signed: true, from: mem_size(from), dst: d, src: ra });
                self.narrow(v, d, to)
            }
            CastOp::Trunc
                if self.loose(v) || !self.loose(a) && ryvex_codegen::bits::fits(&self.p.func, a, to.bits()) =>
            {
                self.e(Inst::Mov { s: Size::Q, dst: d, src: ra })
            }
            CastOp::Trunc => match to {
                Type::I32 => self.e(Inst::Mov { s: Size::D, dst: d, src: ra }),
                _ => self.e(Inst::Ext { signed: false, from: narrow_size(to), dst: d, src: ra }),
            },
            CastOp::Bitcast => match (from.is_float(), to.is_float()) {
                (false, true) => self.e(Inst::MovIF { s: mem_size(to), dst: d, src: ra }),
                (true, false) => self.e(Inst::MovFI { s: mem_size(from), dst: d, src: ra }),
                _ => self.e(Inst::Mov { s: Size::Q, dst: d, src: ra }),
            },
            CastOp::SIToF => {
                let double = to == Type::F64;
                match from.bits() {
                    8 | 16 => {
                        let t = self.tmp(Class::Int);
                        self.e(Inst::Ext { signed: true, from: narrow_size(from), dst: t, src: ra });
                        self.e(Inst::CvtIF { double, s: Size::Q, dst: d, src: t })
                    }
                    32 => self.e(Inst::CvtIF { double, s: Size::D, dst: d, src: ra }),
                    _ => self.e(Inst::CvtIF { double, s: Size::Q, dst: d, src: ra }),
                }
            }
            CastOp::UIToF => {
                let double = to == Type::F64;
                if from.bits() < 64 {
                    self.e(Inst::CvtIF { double, s: Size::Q, dst: d, src: ra })
                } else {
                    let tmp = self.tmp(Class::Int);
                    self.e(Inst::CvtU64F { double, dst: d, src: ra, tmp })
                }
            }
            CastOp::FToSI | CastOp::FToUI => {
                let t2 = self.tmp(Class::Float);
                self.e(Inst::FToISat {
                    double: from == Type::F64,
                    signed: op == CastOp::FToSI,
                    bits: to.bits(),
                    dst: d,
                    src: ra,
                    t2,
                })
            }
            CastOp::FExt => self.e(Inst::CvtFF { to_double: true, dst: d, src: ra }),
            CastOp::FTrunc => self.e(Inst::CvtFF { to_double: false, dst: d, src: ra }),
        }
    }

    /// The copies of the phis of `to` on the edge from `b`, which are
    /// parallel: every source is read before any phi is written.
    fn phi_copies(&mut self, b: Block, to: Block) {
        let moves = self.p.phi_moves(b, to);
        let temps: Vec<(Reg, Value, Type)> = moves
            .iter()
            .map(|&(phi, src)| {
                let t = self.ty(phi);
                let tmp = self.tmp(class(t));
                let s = self.reg(src);
                self.mov(t, tmp, s);
                (tmp, phi, t)
            })
            .collect();
        for (tmp, phi, t) in temps {
            let d = self.reg(phi);
            self.mov(t, d, tmp);
        }
    }

    /// A jump by a table ([`ryvex_codegen::switches`]) to the block of the
    /// value `r`, or to `default`: the distance of the value from the start
    /// of the table, as an integer without a sign, is below the length of
    /// the table for the values in it only. `clear`: whether the register
    /// holds the value alone, its high half zero for one of 32 bits.
    fn jump_table(&mut self, b: Block, s: Size, r: Reg, clear: bool, table: &switches::Table, default: Option<Block>) {
        let index = if table.low == 0 && clear { r } else { self.tmp(Class::Int) };
        if index != r {
            // Of 32 bits, the copy clears the high half.
            self.e(Inst::Mov { s, dst: index, src: r });
        }
        let low = if s == Size::D { table.low as u32 as i32 as i64 } else { table.low as i64 };
        if let Ok(imm) = i32::try_from(low) {
            if imm != 0 {
                self.e(Inst::AluImm { op: Alu::Sub, s, dst: index, imm });
            }
        } else {
            let tmp = self.tmp(Class::Int);
            self.e(Inst::MovImm { dst: tmp, imm: table.low });
            self.e(Inst::Alu { op: Alu::Sub, s, dst: index, src: tmp });
        }
        if let Some(default) = default {
            self.e(Inst::CmpImm { s, a: index, imm: table.blocks.len() as i32 - 1 });
            let target = self.block_index(default);
            self.e(Inst::Jcc { cc: Cc::A, target });
        }
        let (base, to) = (self.tmp(Class::Int), self.tmp(Class::Int));
        let targets: std::sync::Arc<[usize]> = table.blocks.iter().map(|&b| self.block_index(b)).collect();
        let number = self.tables;
        self.tables += 1;
        // In a loop, the address is computed before, for each of its turns.
        let address = Inst::TableAddr { dst: base, table: number };
        if self.p.table_made_first(b) {
            self.before.push(address);
        } else {
            self.e(address);
        }
        self.e(Inst::TableLoad { dst: to, base, index });
        self.e(Inst::Alu { op: Alu::Add, s: Size::Q, dst: to, src: base });
        self.e(Inst::TableJmp { to, table: number, targets });
    }

    /// The end of the block `b`, which the program never comes to: nothing
    /// after a call, which does not return.
    fn end(&self, b: Block) -> Inst {
        let f = &self.p.func;
        let last = f.block(b).insts.iter().rev().map(|&v| f.inst(v)).find(|i| !matches!(i, I::Debug(..)));
        match last {
            Some(i) if i.is_call() && self.system != Conv::Win64 => Inst::End,
            _ => Inst::Ud2,
        }
    }

    fn term(&mut self, b: Block) {
        let f = &self.p.func;
        let next = self.p.next_block(b);
        match f.block(b).term.clone() {
            Term::Ret(v) => {
                let mut values: Vec<Value> = v.into_iter().collect();
                let mut extra: Vec<(u32, Value)> = f
                    .block(b)
                    .insts
                    .iter()
                    .filter_map(|&x| match f.inst(x) {
                        I::RetExtra(n, y) => Some((*n, *y)),
                        _ => None,
                    })
                    .collect();
                extra.sort();
                values.extend(extra.into_iter().map(|e| e.1));
                let types: Vec<Type> = values.iter().map(|&x| self.ty(x)).collect();
                // System V: a vector of 16 bytes whole in xmm0.
                let quad = f.quad_ret && self.conv == Conv::SysV && f.conv != ryvex_ir::Conv::Swift;
                let regs = if quad { result_regs(&types, 8, 1) } else { result_regs_for(f.conv, self.system, &types) };
                let regs = regs.expect("results refused before lowering");
                let whole = if quad { 1 } else { xmm_whole(f.conv, self.system, &types) };
                let mut rets = vec![];
                for (i, ((x, t), r)) in values.into_iter().zip(types.clone()).zip(regs).enumerate() {
                    let src = self.reg(x);
                    if i < 2 * whole && i % 2 == 1 {
                        self.e(Inst::MovToHigh { dst: Reg::phys(r), src });
                        continue;
                    }
                    self.mov(t, Reg::phys(r), src);
                    rets.push(Reg::phys(r));
                }
                if let (Some(address), true) = (self.sret, rets.is_empty()) {
                    self.e(Inst::Mov { s: Size::Q, dst: Reg::phys(RAX), src: address });
                    rets.push(Reg::phys(RAX));
                }
                let ymm = if types.iter().any(|t| t.is_wide()) { Ymm::Passed } else { Ymm::Kept };
                self.e(Inst::Ret { rets, ymm, to: None })
            }
            Term::Jump(to) => {
                self.phi_copies(b, to);
                let target = self.block_index(to);
                self.e(Inst::Jmp { target })
            }
            Term::Br(c, then, other) => {
                // The copies of an edge back to the head of a loop, before
                // the branch (see `prepare::latch_copies`).
                if let Some(to) = self.p.latch[b.index()] {
                    self.phi_copies(b, to);
                    self.code.early.push(self.p.copied(b, to, &[&self.vregs]));
                }
                let cc = if let Some(k) = self.checked.take() {
                    self.checked(&k)
                } else if self.fused[c.index()] {
                    match f.inst(c).clone() {
                        I::Fcmp(cond, x, y) => self.fcompare(cond, x, y),
                        I::Icmp(cond, x, y) => {
                            if !self.known.contains_key(&c) {
                                self.compare(cond, x, y);
                            }
                            self.condition(cond, x, y)
                        }
                        I::Bin(BinOp::And, ..) | I::Load(..) => self.truth(c),
                        _ => unreachable!(),
                    }
                } else if let insts = &f.block(b).insts
                    && let c = self.extended(c)
                    && let Some(k) = insts.iter().rposition(|&x| x == c)
                    && insts[k + 1..].iter().all(|&x| self.keeps_flags(x))
                    && let Some(cc) = match *f.inst(c) {
                        // Made in the block (or the comparison it extends),
                        // and read elsewhere too, with
                        // only copies and extensions after it: the flags of
                        // its `cmp` are still there (`setcc` and `movzx`
                        // leave them, as do those and what the allocator
                        // puts before the jump), or those of the `and` or
                        // `or` of a comparison of floats of equality, zero
                        // where it is false.
                        I::Icmp(cond, x, y) => Some(self.condition(cond, x, y)),
                        I::Fcmp(cond @ (FCond::Gt | FCond::Ge | FCond::Lt | FCond::Le), ..) => {
                            Some(if matches!(cond, FCond::Gt | FCond::Lt) { Cc::A } else { Cc::Ae })
                        }
                        I::Fcmp(FCond::Eq | FCond::Ne, ..) => Some(Cc::Ne),
                        // The bits of a value, made for what else reads
                        // them: the `and` is the last of its code, if it is
                        // one.
                        I::Bin(BinOp::And, x, y, _) if self.extended_from(x, y).is_none() => Some(Cc::Ne),
                        _ => None,
                    }
                {
                    cc
                } else {
                    self.truth(c)
                };
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if next == Some(then) {
                    self.e(Inst::Jcc { cc: cc.invert(), target: ei });
                    self.e(Inst::Jmp { target: ti })
                } else {
                    self.e(Inst::Jcc { cc, target: ti });
                    self.e(Inst::Jmp { target: ei })
                }
            }
            Term::Switch(x, cases, default) => {
                let t = self.ty(x);
                let s = op_size(t);
                let r = self.reg(x);
                if let Some(mut table) = self.p.table(&cases, default) {
                    let whole = self.p.whole_table(x, &mut table, default);
                    let clear = !self.low_halves[x.index()];
                    return self.jump_table(b, s, r, clear, &table, (!whole).then_some(default));
                }
                for (k, to) in cases {
                    let bits = if s == Size::Q { k } else { k as u32 as u64 };
                    match i32::try_from(k as i64)
                        .ok()
                        .filter(|_| s == Size::Q)
                        .or((s == Size::D).then_some(k as u32 as i32))
                    {
                        Some(_) if bits == 0 => self.e(Inst::Test { s, a: r, b: r }),
                        Some(imm) => self.e(Inst::CmpImm { s, a: r, imm }),
                        None => {
                            let tmp = self.tmp(Class::Int);
                            self.e(Inst::MovImm { dst: tmp, imm: k });
                            self.e(Inst::Cmp { s, a: r, b: tmp })
                        }
                    }
                    let target = self.block_index(to);
                    self.e(Inst::Jcc { cc: Cc::E, target });
                }
                let target = self.block_index(default);
                self.e(Inst::Jmp { target })
            }
            Term::Trap => self.e(Inst::Ud2),
            Term::Unreachable => {
                let end = self.end(b);
                self.e(end)
            }
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let next = self.p.func.block(to);
                if next.term == Term::Unreachable && next.insts.is_empty() && self.system != Conv::Win64 {
                    return self.e(Inst::End);
                }
                let target = self.block_index(to);
                self.e(Inst::Jmp { target })
            }
            // `_Unwind_Resume` does not return. On Windows, its argument is
            // in rcx, and the call leaves it its 32 bytes.
            Term::Resume(v) => {
                let r = self.reg(v);
                let first = Reg::phys(if self.system == Conv::Win64 { RCX } else { RDI });
                if self.system == Conv::Win64 {
                    self.outgoing = self.outgoing.max(32);
                }
                self.e(Inst::Mov { s: Size::Q, dst: first, src: r });
                let clobbers = self.system.caller_saved();
                self.e(Inst::CallSym {
                    sym: "_Unwind_Resume".into(),
                    args: vec![first],
                    rets: vec![],
                    clobbers,
                    ymm: Ymm::Kept,
                });
                self.e(if self.system == Conv::Win64 { Inst::Ud2 } else { Inst::End })
            }
        }
    }
}
