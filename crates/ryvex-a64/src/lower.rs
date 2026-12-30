//! Instruction selection: from the IR to AArch64 instructions on virtual
//! registers.
//!
//! Integers narrower than 64 bits are kept zero-extended in their registers.
//! Operations on `i8`, `i16` and `i32` work on the 32-bit registers, which
//! clear the upper half; those that could set bits above an `i8` or an `i16`
//! (add, sub, mul, shl, neg, not, signed division) clear them after. An `i32`
//! whose high half nothing reads ([`ryvex_codegen::bits::low_halves`]) may
//! have anything there: a truncation, a parameter or the result of a call is
//! then not cleared.

mod asm;
mod simd;

pub use asm::check as check_asm;

use crate::inst::*;
use ryvex_codegen::bits::Turn;
use ryvex_codegen::divconst::{self, Plan};
use ryvex_codegen::overflow::{self, Checked, Operand};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, MachInst, Reg, Sibling, VBlock, VCode};
use ryvex_codegen::srcmap::Origin;
use ryvex_codegen::{Os, darwin, switches, windows};
use ryvex_ir::{BinOp, Block, CastOp, FCond, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};

pub use simd::native;

/// The memory operand of loads and stores whose address an addition makes
/// there (see [`Lower::indexed`]).
struct Indexed {
    base: Value,
    index: Value,
    scale: u8,
    sxtw: bool,
    made: Vec<Value>,
}

/// A run of the low bits of a value shifted right by a constant (see
/// [`Lower::field`]): `width` bits from the bit `lsb` of `value`, the
/// others 0 (`ubfx`).
#[derive(Clone)]
struct Field {
    value: Value,
    lsb: u8,
    width: u8,
    made: Vec<Value>,
}

/// The second operand of an addition or of a subtraction that the
/// instruction extends and shifts itself (see [`Lower::extended`]).
#[derive(Clone)]
struct Extended {
    other: Value,
    value: Value,
    signed: bool,
    from: u8,
    shift: u8,
    made: Vec<Value>,
}

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR.
    pub slots: Vec<(u32, u32)>,
    /// The slot of each `slot` instruction of the IR: its index in
    /// [`Lowered::slots`], and its value (for a debugger,
    /// [`ryvex_codegen::srcmap::Recorder::slots`]).
    pub slot_values: Vec<(u32, Value)>,
    /// Bytes of arguments passed on the stack by the calls of the function.
    pub outgoing: u32,
    /// The virtual register of each value of the IR, by its index: where
    /// a debugger finds it ([`ryvex_codegen::srcmap::Recorder::values`]).
    pub values: Vec<Option<Reg>>,
}

/// The calling convention of the system a function is compiled for, and what
/// it needs to know that the IR does not say.
#[derive(Clone, Copy)]
pub enum Conv<'a> {
    /// AAPCS64, as Linux follows it.
    Aapcs64,
    /// The convention of macOS, see [`classify_darwin`].
    Darwin {
        /// Whether the module defines a symbol: the address of any other is
        /// read from the global offset table, as it may be in another image.
        defined: &'a dyn Fn(&str) -> bool,
        /// The number of named parameters of a function that takes variable
        /// arguments; `None` for the others.
        variadic: &'a dyn Fn(&str) -> Option<usize>,
    },
    /// The convention of Windows, see [`classify_windows`].
    Windows {
        /// Whether the module defines a symbol: its functions are called as
        /// the IR declares them.
        defined: &'a dyn Fn(&str) -> bool,
        /// The number of named parameters of a function of another module
        /// that takes variable arguments; `None` for the others.
        variadic: &'a dyn Fn(&str) -> Option<usize>,
    },
}

impl Conv<'_> {
    pub fn os(&self) -> Os {
        match self {
            Conv::Aapcs64 => Os::Linux,
            Conv::Darwin { .. } => Os::Macos,
            Conv::Windows { .. } => Os::Windows,
        }
    }
}

struct Lower<'a> {
    p: &'a Prepared,
    conv: Conv<'a>,
    code: VCode<Inst>,
    vregs: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    /// Whether the call being lowered ends the function, and may be a jump
    /// ([`ryvex_ir::siblings`]).
    last: bool,
    /// The call was one: the block returns no more.
    left: bool,
    /// The number of tables of branches ([`Inst::TableBr`]).
    tables: usize,
    /// What goes at the end of the first block.
    before: Vec<Inst>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them, and the
    /// other instructions made by those that read them.
    fused: Vec<bool>,
    /// The addresses that only the loads and the stores of the block being
    /// lowered read, at no offset: the log2 of the size of what they move,
    /// or `None` when it differs from one to the other.
    addresses: std::collections::HashMap<Value, Option<u32>>,
    /// The rotations: the value turned, and by how many bits
    /// ([`ryvex_codegen::bits::rotation`]).
    rotations: std::collections::HashMap<Value, (Value, Turn)>,
    /// The truncations of an `i64` to an `i32` that only read the low 32
    /// bits of their register: the register of the `i64` (see
    /// [`ryvex_codegen::bits::low_halves`]).
    low_halves: Vec<bool>,
    /// The `i8` and the `i16` that may have anything in the bits above (see
    /// [`ryvex_codegen::bits::low_parts`]).
    low_parts: Vec<bool>,
    /// The values computed as a run of bits of another one.
    fields: std::collections::HashMap<Value, Field>,
    /// The additions and subtractions whose second operand is extended.
    extended: std::collections::HashMap<Value, Extended>,
    /// The condition whose flags the last comparison set, and what to test,
    /// while nothing emitted since changed them.
    flags_now: Option<(Value, Cond)>,
    /// The operation of the block whose overflow its branch asks for, made
    /// there ([`ryvex_codegen::overflow`]).
    checked: Option<Checked>,
}

fn class(t: Type) -> Class {
    if t.is_vector() {
        Class::Vector
    } else if t.is_float() {
        Class::Float
    } else {
        Class::Int
    }
}

/// Whether a value of the type is in a register of SIMD: a float, a vector.
fn in_v(t: Type) -> bool {
    t.is_float() || t.is_vector()
}

/// Whether a constant is an immediate of `add`, `sub` and `cmp`: 12 bits,
/// shifted left by 12 or not.
pub fn arith_imm(k: u64) -> bool {
    k < 4096 || k & 0xfff == 0 && k < 1 << 24
}

/// The immediate of `cmn` that compares an integer of `t` (32 or 64 bits)
/// with the constant `k`: its negation, if it fits 12 bits (shifted by 12
/// or not) and is not 0.
pub fn neg_imm(k: u64, t: Type) -> Option<u32> {
    let mask = match t {
        Type::I32 => u32::MAX as u64,
        Type::I64 | Type::Ptr => u64::MAX,
        _ => return None,
    };
    let n = k.wrapping_neg() & mask;
    (n != 0 && arith_imm(n)).then_some(n as u32)
}

/// Whether a type works on the 64-bit registers.
pub fn wide(t: Type) -> bool {
    matches!(t, Type::I64 | Type::Ptr)
}

pub fn mem_kind(t: Type) -> Mem {
    match t {
        Type::Vector(_) => Mem::Q,
        Type::Wide(_) => unreachable!("vectors of 32 bytes are split before"),
        Type::I8 => Mem::B,
        Type::I16 => Mem::H,
        Type::I32 => Mem::W,
        Type::I64 | Type::Ptr => Mem::X,
        Type::F32 => Mem::S,
        Type::F64 => Mem::D,
    }
}

fn icond(c: ICond) -> Cond {
    match c {
        ICond::Eq => Cond::Eq,
        ICond::Ne => Cond::Ne,
        ICond::Slt => Cond::Lt,
        ICond::Sle => Cond::Le,
        ICond::Sgt => Cond::Gt,
        ICond::Sge => Cond::Ge,
        ICond::Ult => Cond::Lo,
        ICond::Ule => Cond::Ls,
        ICond::Ugt => Cond::Hi,
        ICond::Uge => Cond::Hs,
    }
}

/// The condition after `fcmp`: unordered sets C and V, so only these give
/// false when a side is NaN (and `ne` gives true, as `une` wants).
fn fcond(c: FCond) -> Cond {
    match c {
        FCond::Eq => Cond::Eq,
        FCond::Ne => Cond::Ne,
        FCond::Lt => Cond::Mi,
        FCond::Le => Cond::Ls,
        FCond::Gt => Cond::Gt,
        FCond::Ge => Cond::Ge,
    }
}

/// Where an argument of a call goes: a register, or the stack, `off` bytes
/// from its top, stored as `m`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgLoc {
    Reg(u8),
    Stack {
        off: u32,
        m: Mem,
    },
    /// The high 64 bits of a vector register: the high half of a 128-bit
    /// float (see [`ryvex_ir::Function::quads`]).
    High(u8),
}

/// AAPCS64: integers in x0 to x7, floats in v0 to v7, the others on the
/// stack, 8 bytes each, in order. With `sret`, the first argument is the
/// address of the result, in x8. Gives the places and the bytes of stack.
pub fn classify(types: &[Type], sret: bool) -> (Vec<ArgLoc>, u32) {
    classify_quads(types, sret, &[])
}

/// The same, with 128-bit floats: the value at each index of `quads` and
/// the next are the two halves of one, which takes one vector register
/// whole (the low half in its low 64 bits), or 16 bytes of the stack at a
/// multiple of 16 once the eight are taken.
pub fn classify_quads(types: &[Type], sret: bool, quads: &[u32]) -> (Vec<ArgLoc>, u32) {
    let (mut ni, mut nf, mut stack) = (0, 0, 0u32);
    // The place of the high half of the 128-bit float before it.
    let mut high = None;
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if let Some(loc) = high.take() {
                loc
            } else if sret && i == 0 {
                ArgLoc::Reg(X8)
            } else if quads.contains(&(i as u32)) {
                if nf < 8 {
                    nf += 1;
                    high = Some(ArgLoc::High(V0 + nf - 1));
                    ArgLoc::Reg(V0 + nf - 1)
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                    high = Some(ArgLoc::Stack { off: stack - 8, m: Mem::D });
                    ArgLoc::Stack { off: stack - 16, m: Mem::D }
                }
            } else if in_v(*t) && nf < 8 {
                nf += 1;
                ArgLoc::Reg(V0 + nf - 1)
            } else if !in_v(*t) && ni < 8 {
                ni += 1;
                ArgLoc::Reg(INT_ARGS[ni as usize - 1])
            } else if t.is_vector() {
                stack = stack.next_multiple_of(16) + 16;
                ArgLoc::Stack { off: stack - 16, m: Mem::Q }
            } else {
                stack += 8;
                ArgLoc::Stack { off: stack - 8, m: if t.is_float() { Mem::D } else { Mem::X } }
            }
        })
        .collect();
    (locs, stack)
}

/// The convention of macOS on Apple Silicon. Registers are given as by
/// AAPCS64, but an argument on the stack takes its own size there, aligned
/// to it, not 8 bytes. `named` is the number of named parameters of a callee
/// that takes variable arguments (the address of the result of `sret` not
/// counted): the arguments after them all go on the stack, 8 bytes each,
/// whatever registers are left. Gives the places and the bytes of stack, a
/// multiple of 8.
pub fn classify_darwin(types: &[Type], sret: bool, named: Option<usize>) -> (Vec<ArgLoc>, u32) {
    let (mut ni, mut nf, mut stack) = (0, 0, 0u32);
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, &t)| {
            if sret && i == 0 {
                ArgLoc::Reg(X8)
            } else if named.is_some_and(|n| i - sret as usize >= n) {
                let off = stack.next_multiple_of(8);
                stack = off + t.bytes().max(8);
                ArgLoc::Stack { off, m: if in_v(t) { mem_kind(t) } else { Mem::X } }
            } else if in_v(t) && nf < 8 {
                nf += 1;
                ArgLoc::Reg(V0 + nf - 1)
            } else if !in_v(t) && ni < 8 {
                ni += 1;
                ArgLoc::Reg(INT_ARGS[ni as usize - 1])
            } else {
                let off = stack.next_multiple_of(t.bytes());
                stack = off + t.bytes();
                ArgLoc::Stack { off, m: mem_kind(t) }
            }
        })
        .collect();
    (locs, stack.next_multiple_of(8))
}

/// The convention of Windows on ARM64: AAPCS64, but for a callee that takes
/// variable arguments (`variadic`). Its arguments, the named ones too, all
/// go in x0 to x7, floats as the bits they are, then on the stack, 8 bytes
/// each: no float register carries any. The address of a result in memory
/// stays in x8. Gives the places and the bytes of stack.
pub fn classify_windows(types: &[Type], sret: bool, variadic: bool) -> (Vec<ArgLoc>, u32) {
    if !variadic {
        return classify(types, sret);
    }
    let (mut ni, mut stack) = (0, 0);
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, &t)| {
            if sret && i == 0 {
                ArgLoc::Reg(X8)
            } else if ni < 8 {
                ni += 1;
                ArgLoc::Reg(INT_ARGS[ni - 1])
            } else {
                stack += 8;
                ArgLoc::Stack { off: stack - 8, m: if t.is_float() { mem_kind(t) } else { Mem::X } }
            }
        })
        .collect();
    (locs, stack)
}

/// The registers of the results of a call: integers in x0 to x7, floats in
/// v0 to v7, the registers of the arguments (v8 to v15 are kept by a call,
/// x16 and x17 are the scratch registers). `None` when they do not fit:
/// results are never in memory (see [`ryvex_codegen::results`]).
pub fn result_regs(types: &[Type]) -> Option<Vec<u8>> {
    result_regs_quads(types, false)
}

/// The same; with `quads`, the results are pairs of halves of 128-bit
/// floats ([`ryvex_ir::Function::quad_ret`]): the two of pair `k` are in
/// v`k`, the low one in its low 64 bits, the high one in its high 64 bits.
pub fn result_regs_quads(types: &[Type], quads: bool) -> Option<Vec<u8>> {
    if quads {
        let n = types.len().div_ceil(2);
        return (n <= 8).then(|| (0..types.len()).map(|i| V0 + (i / 2) as u8).collect());
    }
    let (mut ni, mut nf) = (0u8, 0u8);
    types
        .iter()
        .map(|&t| {
            if in_v(t) {
                nf += 1;
                (nf <= 8).then_some(V0 + nf - 1)
            } else {
                ni += 1;
                (ni <= 8).then_some(ni - 1)
            }
        })
        .collect()
}

pub fn lower(p: &Prepared, conv: Conv) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        conv,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        vregs: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        last: false,
        left: false,
        tables: 0,
        before: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        addresses: std::collections::HashMap::new(),
        rotations: std::collections::HashMap::new(),
        low_halves: ryvex_codegen::bits::low_halves(f, true),
        low_parts: ryvex_codegen::bits::low_parts(f),
        fields: std::collections::HashMap::new(),
        extended: std::collections::HashMap::new(),
        flags_now: None,
        checked: None,
    };
    // The 8 bytes of a vector loaded and splat into both halves of a
    // vector register (a vector of 8 bytes read from memory, see
    // `ryvex_c`), with nothing between that writes memory: `ld1r`, which
    // the splat makes of the load.
    for &b in &p.order {
        let data = f.block(b);
        for (i, &v) in data.insts.iter().enumerate() {
            if let I::VSplat(x) = *f.inst(v)
                && f.ty(v) == Some(Type::Vector(ryvex_ir::Lane::F64))
                && f.ty(x) == Some(Type::F64)
                && let I::Load(_, 0) = f.inst(x)
                && p.uses[x.index()] == 1
                && let Some(j) = data.insts[..i].iter().rposition(|&y| y == x)
                && data.insts[j + 1..i].iter().all(|&y| !f.inst(y).has_side_effects())
            {
                l.fused[x.index()] = true;
            }
        }
    }
    // An addition read only as the address of loads and stores, at no
    // offset, in any block, is the base and the index of their operand,
    // as clang sinks it into the blocks of its accesses. (A load made into
    // another instruction reads its address in a register.)
    let accesses = || {
        p.order.iter().flat_map(|&b| &f.block(b).insts).filter(|v| !l.fused[v.index()]).filter_map(|&v| {
            match *f.inst(v) {
                I::Load(a, 0) => Some((a, f.value_type(v))),
                I::Store(x, a, 0) if x != a => Some((a, f.value_type(x))),
                _ => None,
            }
        })
    };
    let mut counts = std::collections::HashMap::new();
    for (a, t) in accesses() {
        let scale = mem_kind(t).scale();
        let e = l.addresses.entry(a).or_insert(Some(scale));
        if *e != Some(scale) {
            *e = None;
        }
        *counts.entry(a).or_insert(0) += 1;
    }
    l.addresses.retain(|a, _| counts[a] == p.uses[a.index()]);
    let found: Vec<_> = accesses().filter_map(|(a, t)| l.indexed(a, t)).collect();
    for x in found {
        for m in x.made {
            l.fused[m.index()] = true;
        }
    }
    // The comparisons that a condition made of several may make again, with
    // `ccmp`.
    let mut chained = vec![false; f.insts.len()];
    for &b in &p.order {
        for &v in &f.block(b).insts {
            if let I::Bin(BinOp::And | BinOp::Or, x, y, _) = *f.inst(v) {
                chained[x.index()] = true;
                chained[y.index()] = true;
            }
        }
    }
    // On Windows the epilogue is one for every return; the registers cleared
    // before a return would be those of the arguments.
    let jumps = !matches!(conv, Conv::Windows { .. }) && ryvex_codegen::zero_regs::current().is_none();
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
        if bi == 0 {
            l.params();
        }
        l.flags_now = None;
        let data = f.block(b);
        let here: std::collections::HashSet<Value> = data.insts.iter().copied().collect();
        let once_here = |x: Value| p.uses[x.index()] == 1 && here.contains(&x);
        // The comparison a branch reads alone is its condition: `b.cond`,
        // `cbz` and `cbnz` against zero, `tbz` and `tbnz` for a sign or a
        // bit, as does the bit a branch tests.
        if let Term::Br(c, ..) = data.term
            && once_here(c)
        {
            match f.inst(c) {
                I::Icmp(..) | I::Fcmp(..) => {
                    l.fused[c.index()] = true;
                    if let Some((_, _, made)) = l.compared_bit(c)
                        && made.iter().all(|m| once_here(*m))
                    {
                        made.iter().for_each(|m| l.fused[m.index()] = true);
                    }
                }
                I::Bin(BinOp::And, ..) if l.bit_test(c).is_some() => {
                    if let Some((_, _, made)) = l.bit_test(c)
                        && made.iter().all(|m| once_here(*m))
                    {
                        l.fused[c.index()] = true;
                        made.iter().for_each(|m| l.fused[m.index()] = true);
                    }
                }
                I::Bin(BinOp::And | BinOp::Or, ..) => l.fuse_chain(c, &once_here),
                _ => {}
            }
        }
        // A comparison that only the selections and the branch of the block
        // read, as their condition, sets the flags of their `csel`s, those
        // of the first serving the others while nothing changes them (see
        // [`Lower::flags`]); so do the comparisons of an `and` or an `or`
        // of comparisons, `cmp` then `ccmp`.
        let conditions_here = |c: Value| {
            let selects = data
                .insts
                .iter()
                .filter(|&&u| {
                    matches!(*f.inst(u), I::Select(x, a, b) if x == c && a != c && b != c)
                        && !f.value_type(u).is_vector()
                })
                .count();
            let branch = matches!(data.term, Term::Br(x, ..) if x == c) as usize;
            here.contains(&c) && selects + branch == p.uses[c.index()] as usize
        };
        for &v in &data.insts {
            let I::Select(c, ..) = *f.inst(v) else { continue };
            if f.value_type(v).is_vector() || !conditions_here(c) {
                continue;
            }
            match f.inst(c) {
                I::Icmp(..) | I::Fcmp(..) => {
                    l.fused[c.index()] = true;
                    // A bit tested: `tst`.
                    if let Some((_, _, made)) = l.compared_bit(c)
                        && made.iter().all(|m| once_here(*m))
                    {
                        made.iter().for_each(|m| l.fused[m.index()] = true);
                    }
                }
                // A bit tested: `tst`.
                I::Bin(BinOp::And, ..) if let Some((_, _, made)) = l.bit_test(c) => {
                    if made.iter().all(|m| once_here(*m)) {
                        l.fused[c.index()] = true;
                        made.iter().for_each(|m| l.fused[m.index()] = true);
                    }
                }
                // Other bits tested.
                I::Bin(BinOp::And, ..) if l.tested_alone(c).is_some() => l.fused[c.index()] = true,
                I::Bin(BinOp::And | BinOp::Or, ..) => l.fuse_chain(c, &once_here),
                _ => {}
            }
        }
        // The bits of a value (`and x, y`) that a comparison with 0 alone
        // reads: `tst x, y` for the two, but where the comparison is the
        // `cbz`, `cbnz`, `tbz` or `tbnz` of the branch.
        for &v in &data.insts {
            let I::Icmp(cond, a, z) = *f.inst(v) else { continue };
            let at_branch = l.fused[v.index()]
                && p.uses[v.index()] == 1
                && matches!(data.term, Term::Br(c, ..) if c == v)
                && matches!(cond, ICond::Eq | ICond::Ne | ICond::Slt | ICond::Sge);
            if l.constant(z) == Some(0)
                && !chained[v.index()]
                && !at_branch
                && once_here(a)
                && !l.fused[a.index()]
                && l.tested(cond, a).is_some()
            {
                l.fused[a.index()] = true;
            }
        }
        // A value plus one, inverted or negated, that a selection of
        // integers of 32 or 64 bits alone reads, as its second operand (or
        // its first, the condition inverted): `csinc`, `csinv`, `csneg`.
        for &v in &data.insts {
            let I::Select(_, a, b) = *f.inst(v) else { continue };
            if !matches!(f.value_type(v), Type::I32 | Type::I64) {
                continue;
            }
            let ok = |x: Value| {
                once_here(x)
                    && !l.fused[x.index()]
                    && l.cs_operand(x).is_some_and(|(_, y)| !l.fused[y.index()] && y != x)
            };
            if ok(b) {
                l.fused[b.index()] = true;
            } else if ok(a) {
                l.fused[a.index()] = true;
            }
        }
        // Two shifts of a value put together are a rotation of it, which
        // reads its count whole.
        for &v in &data.insts {
            if let Some(r) = ryvex_codegen::bits::rotation(f, v, &data.insts, &p.uses, false) {
                r.shifts.iter().chain(&r.idle).for_each(|s| l.fused[s.index()] = true);
                l.rotations.insert(v, (r.value, r.by));
            }
        }
        // The count of a shift taken modulo its width by the code (`and`
        // with 31 or 63, an extension, a truncation): the instruction
        // takes it so.
        for &v in &data.insts {
            if !l.fused[v.index()]
                && let Some((_, made)) = l.shift_count(v)
                && made.iter().all(|m| once_here(*m) && !l.fused[m.index()])
            {
                made.iter().for_each(|m| l.fused[m.index()] = true);
            }
        }
        // An extension that only an addition or a subtraction of the block
        // reads, shifted or not, is made by that instruction. Here and
        // below, what makes a part of an instruction is not taken from it
        // by another when it takes a part of others itself: what it reads
        // would then be made nowhere.
        for &v in &data.insts {
            if !l.fused[v.index()]
                && let Some(x) = l.extended(v)
                && x.made.iter().all(|m| once_here(*m) && !l.fused[m.index()])
                && !l.fused[x.value.index()]
            {
                x.made.iter().for_each(|m| l.fused[m.index()] = true);
                l.extended.insert(v, x);
            }
        }
        // A run of bits of a value: `ubfx` for the shift and the mask.
        for &v in data.insts.iter().rev() {
            if !l.fused[v.index()]
                && let Some(x) = l.field(v)
                && x.made.iter().all(|m| once_here(*m) && !l.fused[m.index()])
                && !l.fused[x.value.index()]
            {
                x.made.iter().for_each(|m| l.fused[m.index()] = true);
                l.fields.insert(v, x);
            }
        }
        // A shift that only an operation of the block reads is the shifted
        // operand of that instruction.
        for &v in &data.insts {
            if !l.fused[v.index()]
                && !l.extended.contains_key(&v)
                && !l.rotations.contains_key(&v)
                && let Some((_, shift)) = l.shifted_operand(v)
                && here.contains(&shift)
                && !l.fused[shift.index()]
                && !l.fields.contains_key(&shift)
                && !f.inst(shift).args().iter().any(|x| l.fused[x.index()])
            {
                l.fused[shift.index()] = true;
            }
        }
        // The bits of an operand inverted for it alone: `bic`, `orn`, `eon`.
        for &v in &data.insts {
            if !l.extended.contains_key(&v)
                && !l.rotations.contains_key(&v)
                && !l.fields.contains_key(&v)
                && l.shifted_operand(v).is_none_or(|(_, shift)| !l.fused[shift.index()])
                && let Some((_, not, y)) = ryvex_codegen::bits::inverted(f, v, &p.uses)
                && here.contains(&not)
                && !l.fused[y.index()]
            {
                l.fused[not.index()] = true;
            }
        }
        // A negation of a float read once, by a multiplication-addition of
        // the block: `fmsub`, `fnmsub` or `fnmadd` negate it; `fmls` that of
        // a factor of vectors (its sign bits flipped).
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, true) {
            l.fused[x.index()] = true;
        }
        for x in ryvex_codegen::fma::vector_negations(f, &data.insts, &p.uses, false) {
            l.fused[x.index()] = true;
        }
        // A choice on the lanes of vectors: `bsl`, or `smin` and the like
        // for the comparison and the choice by it.
        let taken = |c| Some(l.least_or_greatest(c).is_some());
        for (_, made) in ryvex_codegen::blend::left_out(f, &data.insts, &p.uses, &taken) {
            made.iter().for_each(|m| l.fused[m.index()] = true);
        }
        // What one instruction computes of vectors (see [`Lower::whole`]).
        for &v in data.insts.iter().rev() {
            if !l.fused[v.index()]
                && matches!(f.inst(v), I::VBin(..))
                && let Some((_, made)) = l.whole(v)
                && ryvex_codegen::pairs::alone(f, &data.insts, &p.uses, v, &made)
            {
                made.iter().for_each(|m| l.fused[m.index()] = true);
            }
        }
        // A subtraction that stops at 0: `uqsub`.
        for m in ryvex_codegen::blend::saturated_left_out(f, &data.insts, &p.uses, &|_| true) {
            l.fused[m.index()] = true;
        }
        // A product of integers that only an addition or a subtraction of
        // the block reads: `madd`, `msub`.
        for &v in &data.insts {
            if !l.fused[v.index()]
                && !l.extended.contains_key(&v)
                && let Some((_, mul, _)) = l.product_operand(v)
                && here.contains(&mul)
                && !l.fused[mul.index()]
                && l.shifted_operand(v).is_none_or(|(_, shl)| !l.fused[shl.index()])
                && !f.inst(mul).args().iter().any(|x| l.fused[x.index()])
            {
                l.fused[mul.index()] = true;
            }
        }
        let last = if jumps { ryvex_ir::siblings::jump(f, b) } else { None };
        // A statement that jumps to blocks itself.
        let goto = ryvex_asm::gotos::at_end(ryvex_asm::Machine::Aarch64, f, b, &p.uses)
            .filter(|_| p.latch[b.index()].is_none());
        for v in goto.iter().flat_map(|g| [Some(g.statement), g.compared]).flatten() {
            l.fused[v.index()] = true;
        }
        l.left = false;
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
    // The loads and stores that may become pairs brought together, in
    // optimized code (see [`crate::pairs`]).
    if ryvex_codegen::layout::current().cold {
        crate::pairs::cluster(&mut l.code.blocks);
    }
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
        // What leaves the flags as they were: the flags of a condition
        // stay those of `flags_now`.
        let keeps = matches!(
            i,
            Inst::Load { .. }
                | Inst::Store { .. }
                | Inst::Volatile { .. }
                | Inst::Mov { .. }
                | Inst::MovImm { .. }
                | Inst::AddImm { .. }
                | Inst::Alu { .. }
                | Inst::AluShift { .. }
                | Inst::AluExt { .. }
                | Inst::MAdd { .. }
                | Inst::LogicImm { .. }
                | Inst::Bfm { .. }
                | Inst::Neg { .. }
                | Inst::Not { .. }
                | Inst::Bits { .. }
                | Inst::Ror { .. }
                | Inst::Csel { .. }
                | Inst::Csx { .. }
                | Inst::Cset { .. }
                | Inst::FCsel { .. }
                | Inst::AddrSym { .. }
                | Inst::FAlu { .. }
                | Inst::FMadd { .. }
                | Inst::FNeg { .. }
        );
        if !keeps {
            self.flags_now = None;
        }
        self.out.push(i)
    }

    fn block_index(&self, b: Block) -> usize {
        self.p.cfg.order[b.index()]
    }

    /// The constant of a value, if it is one.
    fn constant(&self, v: Value) -> Option<u64> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(*x),
            _ => None,
        }
    }

    /// For an operation of 32 or 64 bits (`add`, `sub`, `and`, `or`, `xor`)
    /// of a value and of one shifted by a constant `k` below the width, the
    /// shift read only there (the second operand of `sub`): the other
    /// operand and the shift. None when the other operand is an immediate
    /// of the instruction without a shift.
    fn shifted_operand(&self, v: Value) -> Option<(Value, Value)> {
        let f = &self.p.func;
        let I::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor), a, b, _) = *f.inst(v) else {
            return None;
        };
        let t = f.ty(v)?;
        if !matches!(t, Type::I32 | Type::I64 | Type::Ptr) {
            return None;
        }
        let shifted = |x: Value| {
            self.p.uses[x.index()] == 1
                && matches!(f.inst(x), I::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, _, k, _)
                    if matches!(f.inst(*k), I::Iconst(k) if (1..t.bits() as u64).contains(k)))
        };
        let (other, shift) = if shifted(b) {
            (a, b)
        } else if op != BinOp::Sub && shifted(a) {
            (b, a)
        } else {
            return None;
        };
        let immediate = |k: u64| match op {
            BinOp::Add => arith_imm(k) || neg_imm(k, t).is_some(),
            BinOp::Sub => false,
            _ => bitmask(k, wide(t)).is_some(),
        };
        (!self.constant(other).is_some_and(immediate)).then_some((other, shift))
    }

    /// For `v = add a, x` (or of the other order) or `v = sub a, x` of 32 or
    /// 64 bits, `x` an extension of an integer of 8, 16 or 32 bits, or the
    /// low bits of one kept by a mask, shifted left by 4 at most or not:
    /// the operands of the instruction that extends it itself, and what it
    /// makes. None for zeros above a register that has them.
    fn extended(&self, v: Value) -> Option<Extended> {
        let f = &self.p.func;
        let I::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = *f.inst(v) else { return None };
        if !matches!(f.ty(v)?, Type::I32 | Type::I64) {
            return None;
        }
        let split = |x: Value| {
            let (mut x, mut shift, mut made) = (x, 0, vec![]);
            if let I::Bin(BinOp::Shl, y, k, _) = *f.inst(x)
                && let Some(k @ 1..=4) = self.constant(k)
            {
                made.push(x);
                (x, shift) = (y, k as u8);
            }
            made.push(x);
            let (value, signed, from) = match *f.inst(x) {
                I::Cast(CastOp::Sext, y) if self.loose(y) || !ryvex_codegen::bits::not_negative(f, y) => {
                    (y, true, f.ty(y)?.bits())
                }
                I::Cast(CastOp::Zext, y)
                    if let I::Cast(CastOp::Trunc, z) = *f.inst(y)
                        && matches!(f.ty(y), Some(Type::I8 | Type::I16)) =>
                {
                    made.push(y);
                    (z, false, f.ty(y)?.bits())
                }
                I::Bin(BinOp::And, y, k, _) => match self.constant(k) {
                    Some(0xff) => (y, false, 8),
                    Some(0xffff) => (y, false, 16),
                    Some(0xffff_ffff) => (y, false, 32),
                    _ => return None,
                },
                _ => return None,
            };
            // The bits of a shift are a field ([`Lower::field`]), as short.
            let field = !signed && matches!(f.inst(value), I::Bin(BinOp::LShr, _, k, _) if self.constant(*k).is_some());
            (!field).then_some((value, signed, from as u8, shift, made))
        };
        let once = |m: &Vec<Value>| m.iter().all(|x| self.p.uses[x.index()] == 1);
        let (other, (value, signed, from, shift, made)) = match split(b).filter(|x| once(&x.4)) {
            Some(x) => (a, x),
            None if op == BinOp::Add => (b, split(a).filter(|x| once(&x.4))?),
            None => return None,
        };
        let imm = self.constant(other).is_some();
        (!imm).then_some(Extended { other, value, signed, from, shift, made })
    }

    /// For the low bits of a value shifted right by a constant (`and` with
    /// a mask of ones from bit 0, a truncation), or of a truncation: the
    /// bits of the value they are, and the instructions that make them in
    /// more than one step, each read there alone.
    fn field(&self, v: Value) -> Option<Field> {
        let f = &self.p.func;
        let t = f.ty(v).filter(|t| t.is_int())?;
        let once = |x: Value| self.p.uses[x.index()] == 1;
        let (mut x, width) = match *f.inst(v) {
            I::Bin(BinOp::And, x, k, _) => {
                let k = self.constant(k)? & t.mask();
                if k & k.wrapping_add(1) != 0 || k == 0 {
                    return None;
                }
                (x, k.count_ones())
            }
            I::Cast(CastOp::Trunc, x) => (x, t.bits()),
            _ => return None,
        };
        let mut made = vec![];
        if let I::Cast(CastOp::Trunc, y) = *f.inst(x)
            && once(x)
            && width <= f.ty(x)?.bits()
        {
            made.push(x);
            x = y;
        }
        let mut lsb = 0;
        if let I::Bin(op @ (BinOp::LShr | BinOp::AShr), y, k, _) = *f.inst(x)
            && once(x)
            && let Some(k) = self.constant(k)
            && let Some(bits) = f.ty(x).map(|t| t.bits())
            && k < bits as u64
            && k as u32 + width <= bits
            && (op == BinOp::LShr || !self.loose(y))
        {
            made.push(x);
            x = y;
            lsb = k as u8;
        }
        (!made.is_empty()).then_some(Field { value: x, lsb, width: width as u8, made })
    }

    /// Whether the register of a value may have anything above the bits of
    /// its type.
    fn loose(&self, v: Value) -> bool {
        self.low_halves[v.index()] || self.low_parts[v.index()]
    }

    /// For an address `a = add base, x` of a `ptr` (or the `ptr` an `i64`
    /// sum is made into, read there alone) that only loads and stores of
    /// `t` of the block read, at no offset: the base, the index (`x`, or
    /// the `i64` that a `bitcast` read there alone made `x`, without a
    /// shift left by the size of `t` read there alone, which is its scale,
    /// and without an extension read there alone: `sxtw` for a sign, none
    /// for zeros, which the register of a narrow integer has), and the
    /// instructions that only the memory operand needs then. None when the
    /// index is shifted by another amount, which the addition takes.
    fn indexed(&self, a: Value, t: Type) -> Option<Indexed> {
        let f = &self.p.func;
        let once = |x: Value| self.p.uses[x.index()] == 1;
        if f.ty(a) != Some(Type::Ptr) || self.addresses.get(&a) != Some(&Some(mem_kind(t).scale())) {
            return None;
        }
        let mut made = vec![a];
        let mut sum = a;
        if let I::Cast(CastOp::Bitcast, y) = *f.inst(a)
            && f.ty(y) == Some(Type::I64)
            && once(y)
        {
            made.push(y);
            sum = y;
        }
        let I::Bin(BinOp::Add, p, q, _) = *f.inst(sum) else { return None };
        let size = mem_kind(t).scale() as u64;
        // An operand as an index: the value, its scale, whether it is
        // sign-extended, what made it.
        let split = |x: Value| {
            let (mut i, mut made) = (x, vec![]);
            if let I::Cast(CastOp::Bitcast, y) = *f.inst(i)
                && once(i)
                && f.ty(y) == Some(Type::I64)
            {
                made.push(i);
                i = y;
            }
            let mut scale = 1;
            if let I::Bin(BinOp::Shl, y, k, _) = *f.inst(i)
                && once(i)
                && let I::Iconst(k) = *f.inst(k)
            {
                if k != size || k == 0 {
                    return None;
                }
                made.push(i);
                i = y;
                scale = 1u8 << k;
            }
            let mut sxtw = false;
            if let I::Cast(op @ (CastOp::Sext | CastOp::Zext), y) = *f.inst(i)
                && once(i)
                && f.ty(i) == Some(Type::I64)
                && let Some(from) = f.ty(y)
                && (from == Type::I32 || op == CastOp::Zext && matches!(from, Type::I8 | Type::I16))
            {
                made.push(i);
                i = y;
                sxtw = op == CastOp::Sext;
            }
            Some((i, scale, sxtw, made))
        };
        let (iq, sq, xq, mq) = split(q)?;
        if !mq.is_empty() {
            made.extend(mq);
            return Some(Indexed { base: p, index: iq, scale: sq, sxtw: xq, made });
        }
        let (ip, sp, xp, mp) = split(p)?;
        if !mp.is_empty() {
            made.extend(mp);
            return Some(Indexed { base: q, index: ip, scale: sp, sxtw: xp, made });
        }
        Some(Indexed { base: p, index: q, scale: 1, sxtw: false, made })
    }

    /// The memory operand of a load or a store at `a`: the base, and the
    /// index when the address is made there.
    fn address(&mut self, a: Value, t: Type) -> (Reg, Option<Index>) {
        if self.fused[a.index()]
            && let Some(x) = self.indexed(a, t)
        {
            let (base, reg) = (self.reg(x.base), self.reg(x.index));
            return (base, Some(Index { reg, scale: x.scale, sxtw: x.sxtw }));
        }
        (self.reg(a), None)
    }

    /// For `v = and x, 2^k` of an integer: the register to test (`x`, or
    /// the value a truncation read there alone made `x`), the bit, and the
    /// truncation.
    fn bit_test(&self, v: Value) -> Option<(Value, u8, Vec<Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::And, a, b, _) = *f.inst(v) else { return None };
        let t = f.ty(v).filter(|t| t.is_int())?;
        let (x, k) = match (self.constant(a), self.constant(b)) {
            (_, Some(k)) => (a, k),
            (Some(k), None) => (b, k),
            _ => return None,
        };
        let k = k & if t.bits() == 64 { u64::MAX } else { (1 << t.bits()) - 1 };
        if !k.is_power_of_two() {
            return None;
        }
        let bit = k.trailing_zeros() as u8;
        if let I::Cast(CastOp::Trunc, y) = *f.inst(x)
            && self.p.uses[x.index()] == 1
        {
            return Some((y, bit, vec![x]));
        }
        Some((x, bit, vec![]))
    }

    /// For `c = icmp eq|ne (and x, 2^k), 0`: what [`Lower::bit_test`]
    /// gives of the `and`, which is among what it made then.
    fn compared_bit(&self, c: Value) -> Option<(Value, u8, Vec<Value>)> {
        let f = &self.p.func;
        let I::Icmp(ICond::Eq | ICond::Ne, a, b) = *f.inst(c) else { return None };
        if self.constant(b) != Some(0) || self.p.uses[a.index()] != 1 {
            return None;
        }
        let (x, bit, mut made) = self.bit_test(a)?;
        made.push(a);
        Some((x, bit, made))
    }

    /// For the bits `a = and x, y` of integers: `x`, and the constant or the
    /// value that `tst` takes with it to set the flags of the comparison
    /// `cond` of `a` with 0. Not for the order of integers without a sign,
    /// which reads the carry (`cmp` with 0 sets it, `tst` clears it), nor
    /// for that of narrow ones, whose sign is not that of their register.
    fn tested(&self, cond: ICond, a: Value) -> Option<(Value, Result<u64, Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::And, x, y, _) = *f.inst(a) else { return None };
        let t = f.ty(a).filter(|t| t.is_int())?;
        match cond {
            ICond::Eq | ICond::Ne => {}
            ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge if t.bits() >= 32 => {}
            _ => return None,
        }
        let (x, y) = if self.constant(x).is_some() { (y, x) } else { (x, y) };
        let imm = self.constant(y).map(|k| k & t.mask()).filter(|&k| crate::inst::bitmask(k, wide(t)).is_some());
        Some((x, imm.ok_or(y)))
    }

    /// The same for bits that are a condition themselves, true when they are
    /// not 0, and no `and` of comparisons ([`Lower::chain`]).
    fn tested_alone(&self, c: Value) -> Option<(Value, Result<u64, Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::And, x, y, _) = *f.inst(c) else { return None };
        let compared = |v: Value| matches!(f.inst(v), I::Icmp(..) | I::Fcmp(..));
        if compared(x) || compared(y) { None } else { self.tested(ICond::Ne, c) }
    }

    fn tst(&mut self, t: Type, (x, y): (Value, Result<u64, Value>)) {
        // What a `not` left for this instruction is of, on either side.
        let inverted = |v: Value| match *self.p.func.inst(v) {
            I::Unary(UnOp::Not, z) if self.fused[v.index()] => Some(z),
            _ => None,
        };
        match y {
            Ok(imm) => {
                let a = self.reg(x);
                self.e(Inst::TstImm { wide: wide(t), a, imm });
            }
            Err(y) => {
                let (x, y, not) = match (inverted(x), inverted(y)) {
                    (_, Some(z)) => (x, z, true),
                    (Some(z), None) => (y, z, true),
                    (None, None) => (x, y, false),
                };
                let (a, b) = (self.reg(x), self.reg(y));
                self.e(Inst::Tst { wide: wide(t), a, b, not })
            }
        }
    }

    /// For a shift `v` of 32 or 64 bits by a register: the count the
    /// instruction may read in place of its own, which has the same low
    /// bits (through extensions, truncations and an `and` that keeps all
    /// the bits the instruction reads), and those instructions, which
    /// only the count needs.
    fn shift_count(&self, v: Value) -> Option<(Value, Vec<Value>)> {
        let f = &self.p.func;
        let I::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, _, c, _) = *f.inst(v) else { return None };
        let low = match f.ty(v) {
            Some(Type::I32) => 31,
            Some(Type::I64) => 63,
            _ => return None,
        };
        let (mut x, mut made) = (c, vec![]);
        loop {
            if self.p.uses[x.index()] != 1 {
                break;
            }
            match *f.inst(x) {
                I::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, y) if f.ty(y).is_some_and(|t| t.bits() >= 8) => {
                    made.push(x);
                    x = y;
                }
                I::Bin(BinOp::And, y, k, _) if self.constant(k).is_some_and(|k| k & low == low) => {
                    made.push(x);
                    x = y;
                }
                _ => break,
            }
        }
        (!made.is_empty() && self.constant(x).is_none()).then_some((x, made))
    }

    /// For `v = add c, (mul a, b)` (or of the other order) or `v = sub c,
    /// (mul a, b)` of integers, the product read only there: `c`, the
    /// product, and whether it is subtracted.
    fn product_operand(&self, v: Value) -> Option<(Value, Value, bool)> {
        let f = &self.p.func;
        let I::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = *f.inst(v) else { return None };
        if !f.ty(v).is_some_and(|t| t.is_int()) {
            return None;
        }
        let is_mul = |x: Value| self.p.uses[x.index()] == 1 && matches!(f.inst(x), I::Bin(BinOp::Mul, ..));
        if is_mul(b) {
            Some((a, b, op == BinOp::Sub))
        } else if op == BinOp::Add && is_mul(a) {
            Some((b, a, false))
        } else {
            None
        }
    }

    /// The constant of a value, if it fits the 12 bits of `add`, `sub`,
    /// `cmp`, shifted left by 12 or not (see [`arith_imm`]).
    fn imm12(&self, v: Value) -> Option<u32> {
        self.constant(v).filter(|&x| arith_imm(x)).map(|x| x as u32)
    }

    /// Clears the bits above an `i8` or an `i16`, and the upper half of an `i32`.
    fn canonical(&mut self, d: Reg, t: Type) {
        match t {
            Type::I8 | Type::I16 => {
                self.e(Inst::Bfm { signed: false, wide: false, dst: d, src: d, immr: 0, imms: t.bits() as u8 - 1 })
            }
            Type::I32 => self.e(Inst::Mov { wide: false, dst: d, src: d }),
            _ => {}
        }
    }

    /// Clears the bits above an `i8` or an `i16` after a 32-bit operation.
    fn narrow(&mut self, d: Reg, t: Type) {
        if t.bits() < 32 {
            self.canonical(d, t)
        }
    }

    /// The same for the result `v`, unless its readers take only its bits
    /// ([`Lower::loose`]).
    fn clear(&mut self, v: Value, d: Reg, t: Type) {
        if !self.loose(v) {
            self.narrow(d, t)
        }
    }

    /// `dst` = the bits `x` of a value.
    fn bits_of(&mut self, dst: Reg, x: &Field) {
        let wide = wide(self.ty(x.value));
        let src = self.reg(x.value);
        self.e(Inst::Bfm { signed: false, wide, dst, src, immr: x.lsb, imms: x.lsb + x.width - 1 })
    }

    /// `dst` = `src` sign-extended from the width of `t`, in 32 bits.
    fn sext32(&mut self, dst: Reg, src: Reg, t: Type) {
        self.e(Inst::Bfm { signed: true, wide: false, dst, src, immr: 0, imms: t.bits() as u8 - 1 })
    }

    fn mov(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_vector() {
            self.e(Inst::MovV { dst, src })
        } else if t.is_float() {
            self.e(Inst::MovF { dst, src })
        } else {
            self.e(Inst::Mov { wide: true, dst, src })
        }
    }

    /// Where the arguments of a call to `callee` go, or the parameters of
    /// the function itself.
    fn classify(&self, types: &[Type], sret: bool, callee: Option<&str>) -> (Vec<ArgLoc>, u32) {
        match self.conv {
            // The parameters of the function itself may be 128-bit floats.
            Conv::Aapcs64 if callee.is_none() => classify_quads(types, sret, &self.p.func.quads),
            Conv::Aapcs64 => classify(types, sret),
            Conv::Darwin { defined, variadic } => {
                // A function of the module has the parameters the IR gives it.
                let named = callee.filter(|c| !defined(c)).and_then(variadic);
                classify_darwin(types, sret, named)
            }
            Conv::Windows { defined, variadic } => {
                let named = callee.filter(|c| !defined(c)).and_then(variadic);
                classify_windows(types, sret, named.is_some())
            }
        }
    }

    fn params(&mut self) {
        let f = &self.p.func;
        let (locs, _) = self.classify(&f.params, f.sret, None);
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        // Every parameter leaves its register before anything else runs. The
        // bits above a narrow argument are not defined by the convention.
        for (v, i) in params {
            let t = self.ty(v);
            let d = self.reg(v);
            match locs[i as usize] {
                ArgLoc::Reg(r) => self.mov(t, d, Reg::phys(r)),
                ArgLoc::Stack { off, m } => self.e(Inst::LoadArg { m, dst: d, off }),
                ArgLoc::High(r) => self.e(Inst::MovHigh { dst: d, src: Reg::phys(r) }),
            }
            if !self.loose(v) {
                self.canonical(d, t);
            }
        }
    }

    fn call(
        &mut self,
        args: &[Value],
        sret: bool,
        ret: Option<Type>,
        target: Result<String, Reg>,
        result: Option<Value>,
    ) {
        let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect();
        let (locs, stack) = self.classify(&types, sret, target.as_deref().ok());
        self.outgoing = self.outgoing.max(stack);
        let mut arg_regs = vec![];
        // Stack arguments first: they may need registers of their own.
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Stack { off, m } = *loc {
                let r = self.reg(a);
                self.e(Inst::StoreArg { m, src: r, off });
            }
        }
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Reg(p) = loc {
                let r = self.reg(a);
                let t = self.ty(a);
                if t.is_float() && *p < V0 {
                    // A float in an integer register (Windows).
                    self.e(Inst::FMovToInt { double: t == Type::F64, dst: Reg::phys(*p), src: r });
                } else {
                    self.mov(t, Reg::phys(*p), r);
                }
                arg_regs.push(Reg::phys(*p));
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
        let rets: Vec<Reg> =
            result_regs(&types).expect("results refused before lowering").into_iter().map(Reg::phys).collect();
        // The last thing the function does, for a caller that finds the
        // results in the same registers.
        if self.last && stack == 0 && !self.p.func.quad_ret {
            let to = match target {
                Ok(sym) => Sibling::Symbol(sym),
                Err(target) => {
                    let x17 = Reg::phys(17);
                    self.e(Inst::Mov { wide: true, dst: x17, src: target });
                    arg_regs.push(x17);
                    Sibling::Register(x17)
                }
            };
            self.left = true;
            return self.e(Inst::Ret { rets: arg_regs, to: Some(to) });
        }
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets: rets.clone() }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets: rets.clone() }),
        }
        for ((v, t), r) in results.into_iter().zip(rets) {
            let d = self.reg(v);
            self.mov(t, d, r);
            if !self.loose(v) {
                self.canonical(d, t);
            }
        }
    }

    fn inst(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        let vector = |x: Value| f.ty(x).is_some_and(Type::is_vector);
        match ryvex_codegen::prepare::made(f, v) {
            // Of a volatile object.
            I::Load(a, _) if matches!(f.inst(v), I::Call(..)) => {
                let (base, reg) = (self.reg(a), self.reg(v));
                self.e(Inst::Volatile { store: false, m: mem_kind(t.expect("typed")), reg, base })
            }
            I::Store(x, a, _) if matches!(f.inst(v), I::Call(..)) => {
                let (base, reg) = (self.reg(a), self.reg(x));
                self.e(Inst::Volatile { store: true, m: mem_kind(self.ty(x)), reg, base })
            }
            I::VConst(_)
            | I::VBin(..)
            | I::VIcmp(..)
            | I::VFcmp(..)
            | I::VSplat(_)
            | I::VExtract(..)
            | I::VInsert(..)
            | I::VShuffle(..) => self.vector(v),
            I::VHalf(..) | I::VConcat(..) => unreachable!("vectors of 32 bytes are split before"),
            I::Cast(..) | I::Select(..) | I::Unary(..) | I::Fma(..) if vector(v) => self.vector(v),
            // Results are taken with their call, extra results at `ret`.
            I::Param(_) | I::Nop | I::Debug(..) | I::Phi(_) | I::Result(..) | I::RetExtra(..) => {}
            // The exception leaves x0, and the selector x1 when it is read.
            I::LandingPad { .. } => {
                self.e(Inst::Landing);
                let d = self.reg(v);
                self.e(Inst::Mov { wide: true, dst: d, src: Reg::phys(X0) });
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let d = self.reg(x);
                    self.e(Inst::Mov { wide: false, dst: d, src: Reg::phys(X1) })
                }
            }
            I::TypeId(sym) => {
                let at = f.catch_types().iter().position(|t| t.as_deref() == Some(&sym)).expect("counted");
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: at as u64 + 1 })
            }
            I::Iconst(x) => {
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: x })
            }
            I::Fconst(x) => {
                let double = t == Some(Type::F64);
                let bits = if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
                // Zero, and the constants of 8 bits of `fmov`, without a
                // general register.
                if bits == 0 || fmov_imm(bits, double).is_some() {
                    let d = self.reg(v);
                    let imm8 = if bits == 0 { None } else { fmov_imm(bits, double) };
                    return self.e(Inst::FMovImm { double, dst: d, imm8 });
                }
                let tmp = self.tmp(Class::Int);
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: tmp, imm: bits });
                self.e(Inst::FMovFromInt { double, dst: d, src: tmp })
            }
            I::Copy(a) => {
                let (d, a) = (self.reg(v), self.reg(a));
                self.mov(t.expect("typed"), d, a)
            }
            I::Bin(op, a, b, _) => self.bin(v, op, a, b),
            // `fmadd`, or with negations `fmsub`, `fnmsub`, `fnmadd`.
            I::Fma(..) => {
                let ([a, b, c], neg_product, neg_addend) = ryvex_codegen::fma::operands(f, v, &self.fused);
                let word = crate::inst::fmadd(neg_product, neg_addend);
                let double = t == Some(Type::F64);
                let (ra, rb, rc, d) = (self.reg(a), self.reg(b), self.reg(c), self.reg(v));
                self.e(Inst::FMadd { word, double, dst: d, a: ra, b: rb, c: rc })
            }
            // `ctz` is `clz` of the bits in the other order.
            I::Unary(op, a) if op.is_bits() => {
                let wide = wide(t.expect("typed"));
                let (d, ra) = (self.reg(v), self.reg(a));
                let word = match op {
                    UnOp::Ctz => crate::inst::RBIT,
                    UnOp::Clz => crate::inst::CLZ,
                    _ => crate::inst::rev(wide),
                };
                self.e(Inst::Bits { word, wide, dst: d, src: ra });
                if op == UnOp::Ctz {
                    self.e(Inst::Bits { word: crate::inst::CLZ, wide, dst: d, src: d })
                }
            }
            I::Unary(op, a) => {
                let t = t.expect("typed");
                let (d, ra) = (self.reg(v), self.reg(a));
                match op {
                    UnOp::Neg => self.e(Inst::Neg { wide: wide(t), dst: d, src: ra }),
                    UnOp::Not => self.e(Inst::Not { wide: wide(t), dst: d, src: ra }),
                    UnOp::FNeg => self.e(Inst::FNeg { double: t == Type::F64, dst: d, src: ra }),
                    UnOp::FSqrt => self.e(Inst::FSqrt { double: t == Type::F64, dst: d, src: ra }),
                    op => {
                        let (word, _) = crate::inst::frint(op).expect("a rounding");
                        self.e(Inst::FRint { word, double: t == Type::F64, dst: d, src: ra })
                    }
                }
                if t.is_int() {
                    self.clear(v, d, t)
                }
            }
            I::Icmp(..) | I::Fcmp(..) => {
                // The flags stay for a selection that reads the result.
                let cond = self.flags(v);
                let d = self.reg(v);
                self.e(Inst::Cset { cond, dst: d })
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                // The flags of the comparisons themselves, or of the result.
                let cond = if self.fused[c.index()] {
                    self.flags(c)
                } else if let Some((x, cond)) = self.flags_now
                    && x == c
                {
                    cond
                } else {
                    let rc = self.reg(c);
                    self.e(Inst::CmpImm { wide: wide(self.ty(c)), a: rc, imm: 0 });
                    Cond::Ne
                };
                let d = self.reg(v);
                if t.is_float() {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    self.e(Inst::FCsel { cond, double: t == Type::F64, dst: d, a: ra, b: rb });
                    return;
                }
                // `csinc`, `csinv` or `csneg` of an operand made for it.
                let made = |x: Value| self.fused[x.index()].then(|| self.cs_operand(x)).flatten();
                let (made_b, made_a) = (made(b), made(a));
                if let Some((op, y)) = made_b {
                    let (ra, ry) = (self.int_or_zero(a), self.reg(y));
                    self.e(Inst::Csx { op, cond, wide: wide(t), dst: d, a: ra, b: ry });
                } else if let Some((op, y)) = made_a {
                    let (rb, ry) = (self.int_or_zero(b), self.reg(y));
                    self.e(Inst::Csx { op, cond: cond.invert(), wide: wide(t), dst: d, a: rb, b: ry });
                } else {
                    let (ra, rb) = (self.int_or_zero(a), self.int_or_zero(b));
                    self.e(Inst::Csel { cond, wide: true, dst: d, a: ra, b: rb })
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let ((base, index), d) = (self.address(a, t), self.reg(v));
                self.e(Inst::Load { m: mem_kind(t), dst: d, base, index, off })
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let (base, index) = self.address(a, tx);
                // Zero, of an integer or a float, from the zero register.
                let zero = match *f.inst(x) {
                    I::Iconst(0) => true,
                    I::Fconst(z) => z.to_bits() == 0,
                    _ => false,
                };
                if zero {
                    let m = match tx.bytes() {
                        1 => Mem::B,
                        2 => Mem::H,
                        4 => Mem::W,
                        _ => Mem::X,
                    };
                    self.e(Inst::Store { m, src: Reg::phys(ZR), base, index, off });
                    return;
                }
                let src = self.reg(x);
                self.e(Inst::Store { m: mem_kind(tx), src, base, index, off })
            }
            I::Slot { size, align } => {
                self.slots.push((size, align));
                self.slot_values.push((self.slots.len() as u32 - 1, v));
                let d = self.reg(v);
                self.e(Inst::AddrFrame { dst: d, at: FrameRef::Slot(self.slots.len() as u32 - 1) })
            }
            // The size is copied: the instruction rounds it in place.
            I::Alloca(size, align) => {
                let (s, tmp) = (self.reg(size), self.tmp(Class::Int));
                self.e(Inst::Mov { wide: true, dst: tmp, src: s });
                let d = self.reg(v);
                self.e(Inst::StackAlloc { size: tmp, align, dst: d })
            }
            I::StackSave => {
                let d = self.reg(v);
                self.e(Inst::ReadSp { dst: d })
            }
            I::StackArgs(_) => {
                let d = self.reg(v);
                self.e(Inst::AddrArgs { dst: d })
            }
            I::StackRestore(level) => {
                let r = self.reg(level);
                self.e(Inst::WriteSp { src: r })
            }
            I::Addr(sym) => {
                let d = self.reg(v);
                match self.conv {
                    Conv::Darwin { defined, .. } if !defined(&sym) => self.e(Inst::AddrGot { dst: d, sym }),
                    _ => self.e(Inst::AddrSym { dst: d, sym }),
                }
            }
            // `__fastfail(code)` of Windows: its instruction, the code in x0.
            I::Call(callee, args, false)
                if self.conv.os() == Os::Windows && callee == windows::FASTFAIL && args.len() == 1 && t.is_none() =>
            {
                let code = self.reg(args[0]);
                self.mov(Type::I64, Reg::phys(X0), code);
                self.e(Inst::FastFail { code: Reg::phys(X0) })
            }
            // `__builtin_setjmp` and `__builtin_longjmp`, the buffer in x1.
            I::Call(callee, args, _) if callee == ryvex_ir::SETJMP && args.len() == 1 => {
                let buffer = self.reg(args[0]);
                self.mov(Type::Ptr, Reg::phys(X0 + 1), buffer);
                self.e(Inst::SetJmp);
                if t.is_some() {
                    let d = self.reg(v);
                    self.mov(Type::I32, d, Reg::phys(X0));
                }
            }
            I::Call(callee, args, _) if callee == ryvex_ir::LONGJMP && args.len() == 1 => {
                let buffer = self.reg(args[0]);
                self.mov(Type::Ptr, Reg::phys(X0 + 1), buffer);
                self.e(Inst::LongJmp);
            }
            I::Call(callee, args, sret) => self.call(&args, sret, t, Ok(callee), t.map(|_| v)),
            I::CallInd(p, args, sret) => {
                // By its name where it is known: a call that gives fewer
                // arguments than the function has parameters, of one with
                // variable arguments, is not a call by name of the IR.
                let target = match f.inst(p) {
                    I::Addr(name) if self.conv.os() == Os::Linux => Ok(name.clone()),
                    _ => Err(self.reg(p)),
                };
                self.call(&args, sret, t, target, t.map(|_| v))
            }
            I::Asm(asm) => self.asm(v, &asm),
            // macOS: the function of libSystem; it never returns from `exit`.
            I::Sys(op, args) if self.conv.os() == Os::Macos => {
                self.call(&args, false, t, Ok(darwin::sys_function(op).into()), t.map(|_| v));
                if op == SysOp::Exit {
                    self.e(Inst::Brk)
                }
            }
            I::CallAs(..) => unreachable!("refused before lowering"),
            I::Sys(..) if self.conv.os() == Os::Windows => {
                unreachable!("rewritten into calls by ryvex_codegen::windows::lower_sys")
            }
            I::Sys(op, args) => {
                let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
                // Linux: the number in x8, the arguments from x0; `zeroed`
                // are arguments of the system call the request does not have.
                let (nr, dests, zeroed): (u64, &[u8], &[u8]) = match op {
                    SysOp::Write => (64, &[X0, X1, X2], &[]),
                    SysOp::Exit => (94, &[X0], &[]),
                    SysOp::Read => (63, &[X0, X1, X2], &[]),
                    // clock_gettime.
                    SysOp::Clock => (113, &[X0, X1], &[]),
                    // nanosleep, without the time left.
                    SysOp::Sleep => (101, &[X0], &[X1]),
                    // getrandom, without flags.
                    SysOp::Random => (278, &[X0, X1], &[X2]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.e(Inst::Mov { wide: true, dst: Reg::phys(p), src: r });
                }
                for &p in zeroed {
                    self.e(Inst::MovImm { dst: Reg::phys(p), imm: 0 });
                }
                self.e(Inst::MovImm { dst: Reg::phys(X8), imm: nr });
                let mut sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                sys_args.push(Reg::phys(X8));
                self.e(Inst::Svc { args: sys_args });
                match op {
                    SysOp::Exit => self.e(Inst::Brk),
                    _ => {
                        let d = self.reg(v);
                        self.e(Inst::Mov { wide: true, dst: d, src: Reg::phys(X0) })
                    }
                }
            }
        }
    }

    /// Compares two integers for `c`: gives the condition to test.
    fn compare(&mut self, c: ICond, a: Value, b: Value) -> Cond {
        let t = self.ty(a);
        if self.fused[a.index()]
            && self.constant(b) == Some(0)
            && let Some(bits) = self.tested(c, a)
        {
            self.tst(t, bits);
            return icond(c);
        }
        let ra = self.reg(a);
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        if signed && t.bits() < 32 {
            // Both sides sign-extended to 32 bits: `a` by hand, `b` by the
            // extended-register form of `cmp`.
            let ta = self.tmp(Class::Int);
            self.sext32(ta, ra, t);
            let rb = self.reg(b);
            self.e(Inst::CmpSext { from: t.bits(), a: ta, b: rb });
        } else if self.constant(b) == Some(0)
            && matches!(self.p.func.inst(a), I::Bin(BinOp::Add | BinOp::Sub, _, _, w) if w.nsw())
        {
            self.e(Inst::CmpZero { wide: wide(t), a: ra });
        } else if let Some(imm) = self.imm12(b) {
            self.e(Inst::CmpImm { wide: wide(t), a: ra, imm });
        } else if let Some(imm) = self.constant(b).and_then(|k| neg_imm(k, t)) {
            // `cmp x, #-5` as `cmn x, #5`.
            self.e(Inst::CmnImm { wide: wide(t), a: ra, imm });
        } else {
            let rb = self.reg(b);
            self.e(Inst::Cmp { wide: wide(t), a: ra, b: rb });
        }
        icond(c)
    }

    /// Whether a condition is computed by comparisons in a row: the `and`
    /// or the `or` of a comparison and of a comparison, or of such a
    /// condition that `inner` accepts (read once, in the block).
    fn chain(&self, c: Value, inner: &dyn Fn(Value) -> bool) -> bool {
        let f = &self.p.func;
        let I::Bin(BinOp::And | BinOp::Or, x, y, _) = *f.inst(c) else { return false };
        let leaf = |v: Value| match *f.inst(v) {
            I::Icmp(_, a, _) => !f.value_type(a).is_vector(),
            I::Fcmp(_, a, _) => matches!(f.value_type(a), Type::F32 | Type::F64),
            _ => false,
        };
        let below = |v: Value| leaf(v) || inner(v) && self.chain(v, inner);
        leaf(y) && below(x) || leaf(x) && below(y)
    }

    /// Fuses the condition `c` of a branch or a selection, an `and` or an
    /// `or` of comparisons, into the `cmp` and `ccmp` that compute it
    /// ([`Lower::flags`]): the comparisons and the conditions read once
    /// in the block are made there; a comparison read elsewhere too is made
    /// again.
    fn fuse_chain(&mut self, c: Value, once_here: &dyn Fn(Value) -> bool) {
        if !self.chain(c, once_here) {
            return;
        }
        let f = &self.p.func;
        let mut work = vec![c];
        while let Some(v) = work.pop() {
            self.fused[v.index()] = true;
            if let I::Bin(_, x, y, _) = *f.inst(v) {
                work.extend([x, y].into_iter().filter(|&u| once_here(u)));
            }
        }
    }

    /// The operation whose overflow the comparison `c`, which ends the block
    /// of `insts`, asks for is made at the branch, if nothing else took what
    /// it is made of.
    fn overflow_at_branch(&mut self, c: Value, insts: &[Value]) {
        let takes = |op, _, _| op != BinOp::Mul;
        let Some(k) = overflow::checked(&self.p.func, insts, &self.p.uses, c, &takes) else { return };
        let taken = |v: Value| {
            self.fused[v.index()]
                || self.extended.contains_key(&v)
                || self.fields.contains_key(&v)
                || self.rotations.contains_key(&v)
        };
        let tested = |v: Value| matches!(self.p.func.inst(v), I::Bin(BinOp::And, ..));
        let operand = |o: Operand| matches!(o, Operand::Value(v) if self.fused[v.index()]);
        if k.made.iter().any(|&m| taken(m) && !tested(m)) || k.result.is_some_and(taken) || operand(k.a) || operand(k.b)
        {
            return;
        }
        for v in k.made.iter().chain([&c]) {
            self.fused[v.index()] = true;
        }
        self.checked = Some(k);
    }

    /// Makes such an operation: `adds` or `subs`. Gives the condition of the
    /// branch.
    fn checked(&mut self, k: &Checked) -> Cond {
        let wide = wide(k.ty);
        let sub = k.op == BinOp::Sub;
        // The constant second; one below zero is taken away instead: only of
        // a sum with a sign, whose overflow is then the same.
        let turned = !sub && matches!(k.a, Operand::Const(_));
        let (a, b) = if turned { (k.b, k.a) } else { (k.a, k.b) };
        let imm = match b {
            Operand::Const(n) if arith_imm(n) => Some((sub, n as u32)),
            Operand::Const(n) if k.signed => neg_imm(n, k.ty).map(|n| (!sub, n)),
            _ => None,
        };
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
        let dst = match k.result {
            Some(r) => self.reg(r),
            None => self.tmp(Class::Int),
        };
        match (imm, rb) {
            (Some((sub, imm)), _) => self.e(Inst::AddsImm { sub, wide, dst, a: ra, imm }),
            (None, Some(b)) => {
                let op = if sub { AluOp::Subs } else { AluOp::Adds };
                self.e(Inst::Alu { op, wide, dst, a: ra, b })
            }
            (None, None) => unreachable!("a register or a constant"),
        }
        // The carry of a subtraction is that it borrows nothing.
        let cond = match (k.signed, sub) {
            (true, _) => Cond::Vs,
            (false, false) => Cond::Hs,
            (false, true) => Cond::Lo,
        };
        if k.overflows { cond } else { cond.invert() }
    }

    /// Sets the flags for a condition fused into its reader: a comparison,
    /// or the `and` or the `or` of comparisons ([`Lower::chain`]), with
    /// `cmp` then `ccmp`. Gives the condition to test.
    fn flags(&mut self, c: Value) -> Cond {
        if let Some((x, cond)) = self.flags_now
            && x == c
        {
            return cond;
        }
        let f = &self.p.func;
        let cond = match *f.inst(c) {
            // A bit of a register, whose `and` is not made: `tst`.
            I::Icmp(ic, ..)
                if let Some((x, bit, made)) = self.compared_bit(c)
                    && made.iter().all(|m| self.fused[m.index()]) =>
            {
                let rx = self.reg(x);
                self.e(Inst::TstImm { wide: bit >= 32, a: rx, imm: 1 << bit });
                if ic == ICond::Eq { Cond::Eq } else { Cond::Ne }
            }
            I::Icmp(ic, x, y) => self.compare(ic, x, y),
            I::Bin(BinOp::And, ..) if let Some((x, bit, _)) = self.bit_test(c) => {
                let rx = self.reg(x);
                self.e(Inst::TstImm { wide: bit >= 32, a: rx, imm: 1 << bit });
                Cond::Ne
            }
            I::Bin(BinOp::And, ..) if let Some(bits) = self.tested_alone(c) => {
                self.tst(self.ty(c), bits);
                Cond::Ne
            }
            I::Fcmp(fc, x, y) => {
                let double = self.ty(x) == Type::F64;
                let (rx, ry) = (self.reg(x), self.reg(y));
                self.e(Inst::FCmp { double, a: rx, b: ry });
                fcond(fc)
            }
            I::Bin(op @ (BinOp::And | BinOp::Or), x, y, _) => {
                let leaf = |v: Value| matches!(f.inst(v), I::Icmp(..) | I::Fcmp(..));
                let (first, last) = if leaf(y) { (x, y) } else { (y, x) };
                let before = self.flags(first);
                // `a && b`: `b` is compared when `a` holds, and fails
                // otherwise; `a || b`: compared when `a` fails, and holds
                // otherwise.
                let and = op == BinOp::And;
                self.ccmp(last, if and { before } else { before.invert() }, !and)
            }
            _ => unreachable!("a fused condition"),
        };
        self.flags_now = Some((c, cond));
        cond
    }

    /// The flags of the comparison `c` when `when` holds on the flags of
    /// before, else flags for which its condition is `otherwise`: `ccmp`,
    /// `ccmn` or `fccmp`. Gives the condition of `c`.
    fn ccmp(&mut self, c: Value, when: Cond, otherwise: bool) -> Cond {
        let f = &self.p.func;
        match *f.inst(c) {
            I::Icmp(ic, a, b) => {
                let cond = icond(ic);
                let nzcv = nzcv(cond, otherwise);
                let t = self.ty(a);
                let signed = matches!(ic, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
                let k = self.constant(b);
                if signed && t.bits() < 32 {
                    // Both sides sign-extended to 32 bits.
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.sext32(ta, ra, t);
                    self.sext32(tb, rb, t);
                    self.e(Inst::Ccmp { cond: when, wide: false, a: ta, b: tb, nzcv });
                } else if let Some(k) = k.filter(|&k| k < 32) {
                    let ra = self.reg(a);
                    self.e(Inst::CcmpImm { cond: when, wide: wide(t), neg: false, a: ra, imm: k as u8, nzcv });
                } else if let Some(n) = k.and_then(|k| neg_imm(k, t)).filter(|&n| n < 32) {
                    let ra = self.reg(a);
                    self.e(Inst::CcmpImm { cond: when, wide: wide(t), neg: true, a: ra, imm: n as u8, nzcv });
                } else {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    self.e(Inst::Ccmp { cond: when, wide: wide(t), a: ra, b: rb, nzcv });
                }
                cond
            }
            I::Fcmp(fc, a, b) => {
                let cond = fcond(fc);
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                self.e(Inst::FCcmp { cond: when, double, a: ra, b: rb, nzcv: nzcv(cond, otherwise) });
                cond
            }
            _ => unreachable!("a comparison"),
        }
    }

    /// For a value of 32 or 64 bits that a selection may compute itself:
    /// `y + 1` (`csinc`), `~y` (`csinv`) or `-y` (`csneg`), and `y`.
    fn cs_operand(&self, v: Value) -> Option<(Csx, Value)> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        if !matches!(t, Type::I32 | Type::I64) {
            return None;
        }
        let ones = if t == Type::I64 { u64::MAX } else { u32::MAX as u64 };
        match *f.inst(v) {
            I::Bin(BinOp::Add, y, k, _) | I::Bin(BinOp::Add, k, y, _) if self.constant(k) == Some(1) => {
                Some((Csx::Inc, y))
            }
            I::Bin(BinOp::Sub, y, k, _) if self.constant(k) == Some(ones) => Some((Csx::Inc, y)),
            I::Bin(BinOp::Xor, y, k, _) | I::Bin(BinOp::Xor, k, y, _) if self.constant(k) == Some(ones) => {
                Some((Csx::Inv, y))
            }
            I::Bin(BinOp::Sub, z, y, _) if self.constant(z) == Some(0) => Some((Csx::Neg, y)),
            I::Unary(UnOp::Not, y) => Some((Csx::Inv, y)),
            I::Unary(UnOp::Neg, y) => Some((Csx::Neg, y)),
            _ => None,
        }
    }

    /// The register of an integer, the zero register for 0.
    fn int_or_zero(&mut self, v: Value) -> Reg {
        if self.constant(v) == Some(0) { Reg::phys(ZR) } else { self.reg(v) }
    }

    /// For `and`, `orr` or `eor` of `t` with a constant that is a bitmask
    /// immediate (see [`bitmask`]), of either side: the other side and
    /// the constant, of the bits of `t`.
    fn logic_imm(&self, op: BinOp, t: Type, a: Value, b: Value) -> Option<(Value, u64)> {
        let mask = if t.bits() >= 64 { u64::MAX } else { (1u64 << t.bits()) - 1 };
        let (x, k) = match (self.constant(a), self.constant(b)) {
            (_, Some(k)) => (a, k),
            (Some(k), None) => (b, k),
            _ => return None,
        };
        let k = k & mask;
        // `and` with all the bits of `t` is a copy, which the other form
        // gives the allocator.
        let ok = !(op == BinOp::And && k == mask) && bitmask(k, wide(t)).is_some();
        ok.then_some((x, k))
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        let w = wide(t);
        let d = self.reg(v);
        if let Some(&(x, by)) = self.rotations.get(&v) {
            let src = self.reg(x);
            return match by {
                Turn::Left(left) => self.e(Inst::Ror { wide: w, dst: d, src, imm: t.bits() as u8 - left }),
                Turn::By { count, .. } => {
                    let count = self.reg(count);
                    self.e(Inst::Alu { op: AluOp::Ror, wide: w, dst: d, a: src, b: count })
                }
            };
        }
        if let Some((x, not, y)) = ryvex_codegen::bits::inverted(&self.p.func, v, &self.p.uses)
            && self.fused[not.index()]
        {
            let (a, b) = (self.reg(x), self.reg(y));
            let op = match op {
                BinOp::And => AluOp::Bic,
                BinOp::Or => AluOp::Orn,
                _ => AluOp::Eon,
            };
            return self.e(Inst::Alu { op, wide: w, dst: d, a, b });
        }
        if let Some(x) = self.extended.get(&v).cloned() {
            let (a, b) = (self.reg(x.other), self.reg(x.value));
            let (sub, signed, from, shift) = (op == BinOp::Sub, x.signed, x.from, x.shift);
            return self.e(Inst::AluExt { sub, wide: w, dst: d, a, b, signed, from, shift });
        }
        if let Some(x) = self.fields.get(&v).cloned() {
            return self.bits_of(d, &x);
        }
        let ra = self.reg(a);
        if t.is_float() {
            let rb = self.reg(b);
            let op = match op {
                BinOp::FAdd => FOp::Add,
                BinOp::FSub => FOp::Sub,
                BinOp::FMul => FOp::Mul,
                _ => FOp::Div,
            };
            self.e(Inst::FAlu { op, double: t == Type::F64, dst: d, a: ra, b: rb });
            return;
        }
        match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
                if let Some((other, shift)) = self.shifted_operand(v)
                    && self.fused[shift.index()] =>
            {
                let I::Bin(way, x, k, _) = *self.p.func.inst(shift) else { unreachable!() };
                let Some(k) = self.constant(k) else { unreachable!() };
                let kind = match way {
                    BinOp::Shl => Shift::Lsl,
                    BinOp::LShr => Shift::Lsr,
                    _ => Shift::Asr,
                };
                let op = match op {
                    BinOp::Add => AluOp::Add,
                    BinOp::Sub => AluOp::Sub,
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    _ => AluOp::Eor,
                };
                let (a, b) = (self.reg(other), self.reg(x));
                self.e(Inst::AluShift { op, wide: w, dst: d, a, b, kind, shift: k as u8 });
            }
            BinOp::Add | BinOp::Sub
                if let Some((c, mul, sub)) = self.product_operand(v)
                    && self.fused[mul.index()] =>
            {
                let I::Bin(_, x, y, _) = *self.p.func.inst(mul) else { unreachable!() };
                let (rc, rx, ry) = (self.reg(c), self.reg(x), self.reg(y));
                self.e(Inst::MAdd { sub, wide: w, dst: d, a: rx, b: ry, c: rc });
                self.clear(v, d, t)
            }
            BinOp::Add | BinOp::Sub => {
                let sub = op == BinOp::Sub;
                // A constant, or its negation, that fits 12 bits.
                let mask = if w { u64::MAX } else { u32::MAX as u64 };
                let k = self.constant(b);
                match k {
                    Some(k) if arith_imm(k) => self.e(Inst::AddImm { sub, wide: w, dst: d, a: ra, imm: k as u32 }),
                    Some(k) if arith_imm(k.wrapping_neg() & mask) => {
                        let imm = (k.wrapping_neg() & mask) as u32;
                        self.e(Inst::AddImm { sub: !sub, wide: w, dst: d, a: ra, imm })
                    }
                    _ => {
                        let rb = self.reg(b);
                        let op = if sub { AluOp::Sub } else { AluOp::Add };
                        self.e(Inst::Alu { op, wide: w, dst: d, a: ra, b: rb })
                    }
                }
                self.clear(v, d, t)
            }
            BinOp::And | BinOp::Or | BinOp::Xor if let Some((x, imm)) = self.logic_imm(op, t, a, b) => {
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    _ => AluOp::Eor,
                };
                let rx = self.reg(x);
                self.e(Inst::LogicImm { op: alu, wide: w, dst: d, a: rx, imm });
            }
            BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Mul | BinOp::UMulH | BinOp::SMulH => {
                let rb = self.reg(b);
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    BinOp::Xor => AluOp::Eor,
                    BinOp::UMulH => AluOp::UMulH,
                    BinOp::SMulH => AluOp::SMulH,
                    _ => AluOp::Mul,
                };
                self.e(Inst::Alu { op: alu, wide: w, dst: d, a: ra, b: rb });
                if op == BinOp::Mul {
                    self.clear(v, d, t)
                }
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let b = match self.shift_count(v) {
                    Some((x, made)) if made.iter().all(|m| self.fused[m.index()]) => x,
                    _ => b,
                };
                self.shift(op, t, d, ra, b, !self.loose(v))
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.constant(b)
                    && self.div_const(op, t, d, ra, c)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rb = self.reg(b);
                // A64 gives 0 for a division by zero; the IR stops the program.
                if ryvex_codegen::cpu::checks_divisions() {
                    self.e(Inst::TrapIfZero { wide: w, src: rb });
                }
                let (mut xa, mut xb) = (ra, rb);
                if signed && t.bits() < 32 {
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.sext32(ta, ra, t);
                    self.sext32(tb, rb, t);
                    (xa, xb) = (ta, tb);
                }
                let div = if signed { AluOp::SDiv } else { AluOp::UDiv };
                if matches!(op, BinOp::SDiv | BinOp::UDiv) {
                    self.e(Inst::Alu { op: div, wide: w, dst: d, a: xa, b: xb });
                } else {
                    // a - (a / b) * b
                    let q = self.tmp(Class::Int);
                    self.e(Inst::Alu { op: div, wide: w, dst: q, a: xa, b: xb });
                    self.e(Inst::Alu { op: AluOp::Mul, wide: w, dst: q, a: q, b: xb });
                    self.e(Inst::Alu { op: AluOp::Sub, wide: w, dst: d, a: xa, b: q });
                }
                if signed {
                    self.clear(v, d, t)
                }
            }
            _ => unreachable!("float operations are handled above"),
        }
    }

    /// A division or a remainder of `ra` by the constant `c`, into `d`,
    /// by a multiplication and shifts (see [`divconst`]): `i8`, `i16` and
    /// `i32` as divisions of 32 bits. `false`: the divisor is 0, or -1 for a
    /// signed division, which stay divisions.
    fn div_const(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let w = wide(t);
        let bits: u8 = if w { 64 } else { 32 };
        let c = if signed { t.sext(c) as u64 } else { c };
        let Some(plan) = divconst::plan(c, bits as u32, signed) else { return false };
        let c = c & if w { u64::MAX } else { u32::MAX as u64 };
        // Shifts by a constant, of the width of the operation.
        let lsr = |dst, src, k: u8| Inst::Bfm { signed: false, wide: w, dst, src, immr: k, imms: bits - 1 };
        let asr = |dst, src, k: u8| Inst::Bfm { signed: true, wide: w, dst, src, immr: k, imms: bits - 1 };
        let x = if signed && t.bits() < 32 {
            let x = self.tmp(Class::Int);
            self.sext32(x, ra, t);
            x
        } else {
            ra
        };
        let q = self.tmp(Class::Int);
        match plan {
            Plan::One => self.e(Inst::Mov { wide: true, dst: q, src: x }),
            Plan::UPow2(k) => {
                if rem {
                    let m = self.tmp(Class::Int);
                    self.e(Inst::MovImm { dst: m, imm: (1u64 << k) - 1 });
                    self.e(Inst::Alu { op: AluOp::And, wide: w, dst: d, a: x, b: m });
                    return true;
                }
                self.e(lsr(q, x, k as u8));
            }
            Plan::SPow2 { k, neg } => {
                // q = x + (2^k - 1 if x is negative)
                if k == 1 {
                    self.e(lsr(q, x, bits - 1));
                } else {
                    self.e(asr(q, x, bits - 1));
                    self.e(lsr(q, q, bits - k as u8));
                }
                self.e(Inst::Alu { op: AluOp::Add, wide: w, dst: q, a: q, b: x });
                if rem {
                    // x - (q with its low k bits cleared)
                    let k = k as u8;
                    self.e(lsr(q, q, k));
                    self.e(Inst::Bfm { signed: false, wide: w, dst: q, src: q, immr: bits - k, imms: bits - 1 - k });
                    self.e(Inst::Alu { op: AluOp::Sub, wide: w, dst: d, a: x, b: q });
                    self.narrow(d, t);
                    return true;
                }
                self.e(asr(q, q, k as u8));
                if neg {
                    self.e(Inst::Neg { wide: w, dst: q, src: q });
                }
            }
            Plan::Unsigned(u) => {
                let m = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: m, imm: u.magic });
                let shift = u.shift as u8;
                if !w {
                    // The whole product of 64 bits, its high half shifted.
                    self.e(Inst::Alu { op: AluOp::UMull, wide: true, dst: q, a: x, b: m });
                    let all = |dst, src, k: u8| Inst::Bfm { signed: false, wide: true, dst, src, immr: k, imms: 63 };
                    if u.add {
                        self.e(all(q, q, 32));
                        self.e(Inst::Alu { op: AluOp::Add, wide: true, dst: q, a: q, b: x });
                        self.e(all(q, q, shift + 1));
                    } else {
                        self.e(all(q, q, 32 + shift));
                    }
                } else {
                    let h = self.tmp(Class::Int);
                    self.e(Inst::Alu { op: AluOp::UMulH, wide: true, dst: h, a: x, b: m });
                    if u.add {
                        // ((x - h) >> 1) + h
                        self.e(Inst::Alu { op: AluOp::Sub, wide: true, dst: q, a: x, b: h });
                        self.e(lsr(q, q, 1));
                        self.e(Inst::Alu { op: AluOp::Add, wide: true, dst: q, a: q, b: h });
                        self.e(lsr(q, q, shift));
                    } else {
                        self.e(lsr(q, h, shift));
                    }
                }
            }
            Plan::Signed(s) => {
                let m = self.tmp(Class::Int);
                let shift = s.shift as u8;
                let mul = if w { AluOp::SMulH } else { AluOp::SMull };
                self.e(Inst::MovImm { dst: m, imm: s.magic as u64 & if w { u64::MAX } else { u32::MAX as u64 } });
                self.e(Inst::Alu { op: mul, wide: true, dst: q, a: x, b: m });
                let shifted = if w {
                    false
                } else if s.add || s.sub {
                    self.e(Inst::Bfm { signed: true, wide: true, dst: q, src: q, immr: 32, imms: 63 });
                    false
                } else {
                    self.e(Inst::Bfm { signed: true, wide: true, dst: q, src: q, immr: 32 + shift, imms: 63 });
                    true
                };
                if s.add || s.sub {
                    let op = if s.add { AluOp::Add } else { AluOp::Sub };
                    self.e(Inst::Alu { op, wide: w, dst: q, a: q, b: x });
                }
                if !shifted {
                    self.e(asr(q, q, shift));
                }
                // One more for a negative quotient.
                let sign = self.tmp(Class::Int);
                self.e(lsr(sign, q, bits - 1));
                self.e(Inst::Alu { op: AluOp::Add, wide: w, dst: q, a: q, b: sign });
            }
        }
        if rem {
            // x - q * c
            let k = self.tmp(Class::Int);
            self.e(Inst::MovImm { dst: k, imm: c });
            self.e(Inst::MAdd { sub: true, wide: w, dst: d, a: q, b: k, c: x });
        } else {
            self.e(Inst::Mov { wide: true, dst: d, src: q });
        }
        if signed {
            self.narrow(d, t);
        }
        true
    }

    /// Shifts, the count taken modulo the width of `t`. `clear`: whether the
    /// bits above a narrow result must be 0.
    fn shift(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, b: Value, clear: bool) {
        let bits = t.bits();
        let w = wide(t);
        // The width the instruction works on.
        let size = if w { 64 } else { 32 };
        if let Some(k) = self.constant(b) {
            let k = (k % bits as u64) as u8;
            let (signed, immr, imms) = match op {
                BinOp::Shl => (false, (size - k) % size, size - 1 - k),
                BinOp::LShr => (false, k, size - 1),
                // The field from bit k to the sign of the narrow value, sign-extended.
                _ => (true, k, bits as u8 - 1),
            };
            self.e(Inst::Bfm { signed, wide: w, dst: d, src: ra, immr, imms });
        } else {
            let mut count = self.reg(b);
            let mut src = ra;
            if bits < 32 {
                // The hardware takes the count modulo 32: keep the low bits.
                let c = self.tmp(Class::Int);
                let imms = bits.trailing_zeros() as u8 - 1;
                self.e(Inst::Bfm { signed: false, wide: false, dst: c, src: count, immr: 0, imms });
                count = c;
                if op == BinOp::AShr {
                    let s = self.tmp(Class::Int);
                    self.sext32(s, ra, t);
                    src = s;
                }
            }
            let alu = match op {
                BinOp::Shl => AluOp::Lsl,
                BinOp::LShr => AluOp::Lsr,
                _ => AluOp::Asr,
            };
            self.e(Inst::Alu { op: alu, wide: w, dst: d, a: src, b: count });
        }
        if op != BinOp::LShr && clear {
            self.narrow(d, t)
        }
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        if let Some(x) = self.fields.get(&v).cloned() {
            let d = self.reg(v);
            return self.bits_of(d, &x);
        }
        // The register of the `i64`, whose high half nothing reads.
        if op == CastOp::Trunc && self.low_halves[v.index()] && self.vregs[v.index()].is_none() {
            self.vregs[v.index()] = Some(self.reg(a));
            return;
        }
        let (from, to) = (self.ty(a), self.ty(v));
        let ra = self.reg(a);
        let d = self.reg(v);
        match op {
            CastOp::Zext => self.e(Inst::Mov { wide: true, dst: d, src: ra }),
            // Not negative: the same with zeros above, as registers have it.
            CastOp::Sext if !self.loose(a) && ryvex_codegen::bits::not_negative(&self.p.func, a) => {
                self.e(Inst::Mov { wide: true, dst: d, src: ra })
            }
            CastOp::Sext => {
                let imms = from.bits() as u8 - 1;
                self.e(Inst::Bfm { signed: true, wide: wide(to), dst: d, src: ra, immr: 0, imms });
                self.clear(v, d, to)
            }
            // The bits left out are 0 already, or nothing reads them.
            CastOp::Trunc
                if self.loose(v)
                    || !self.loose(a) && ryvex_ir::analysis::possible_bits(&self.p.func, a, 6) & !to.mask() == 0 =>
            {
                self.e(Inst::Mov { wide: true, dst: d, src: ra })
            }
            CastOp::Trunc => {
                self.e(Inst::Bfm { signed: false, wide: false, dst: d, src: ra, immr: 0, imms: to.bits() as u8 - 1 })
            }
            CastOp::Bitcast => match (from.is_float(), to.is_float()) {
                (false, true) => self.e(Inst::FMovFromInt { double: to == Type::F64, dst: d, src: ra }),
                (true, false) => self.e(Inst::FMovToInt { double: from == Type::F64, dst: d, src: ra }),
                _ => self.mov(to, d, ra),
            },
            CastOp::SIToF | CastOp::UIToF => {
                let signed = op == CastOp::SIToF;
                let mut src = ra;
                if signed && from.bits() < 32 {
                    src = self.tmp(Class::Int);
                    self.sext32(src, ra, from);
                }
                self.e(Inst::IntToF { signed, wide: wide(from), double: to == Type::F64, dst: d, src })
            }
            CastOp::FToSI | CastOp::FToUI => {
                let signed = op == CastOp::FToSI;
                let double = from == Type::F64;
                // fcvtzs / fcvtzu saturate to 32 or 64 bits and give 0 for
                // NaN, as Rust's `as`; narrower targets are clamped after.
                self.e(Inst::FToInt { signed, wide: wide(to), double, dst: d, src: ra });
                if to.bits() < 32 {
                    let bits = to.bits();
                    let max = if signed { (1u64 << (bits - 1)) - 1 } else { (1u64 << bits) - 1 };
                    let hi = self.tmp(Class::Int);
                    self.e(Inst::MovImm { dst: hi, imm: max });
                    self.e(Inst::Cmp { wide: false, a: d, b: hi });
                    let above = if signed { Cond::Gt } else { Cond::Hi };
                    self.e(Inst::Csel { cond: above, wide: false, dst: d, a: hi, b: d });
                    if signed {
                        let lo = self.tmp(Class::Int);
                        self.e(Inst::MovImm { dst: lo, imm: (-(1i64 << (bits - 1))) as u32 as u64 });
                        self.e(Inst::Cmp { wide: false, a: d, b: lo });
                        self.e(Inst::Csel { cond: Cond::Lt, wide: false, dst: d, a: lo, b: d });
                        self.canonical(d, to);
                    }
                }
            }
            CastOp::FExt => self.e(Inst::FCvt { to_double: true, dst: d, src: ra }),
            CastOp::FTrunc => self.e(Inst::FCvt { to_double: false, dst: d, src: ra }),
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

    /// A branch by a table ([`ryvex_codegen::switches`]) to the block of the
    /// value `r`, or to `default`: the distance of the value from the start
    /// of the table, as an integer without a sign, is below the length of
    /// the table for the values in it only. No `default`: it has no other.
    fn jump_table(&mut self, b: Block, wide: bool, r: Reg, table: &switches::Table, default: Option<Block>) {
        let index = if table.low == 0 {
            r
        } else {
            let index = self.tmp(Class::Int);
            if arith_imm(table.low) {
                self.e(Inst::AddImm { sub: true, wide, dst: index, a: r, imm: table.low as u32 });
            } else {
                let tmp = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: tmp, imm: table.low });
                self.e(Inst::Alu { op: AluOp::Sub, wide, dst: index, a: r, b: tmp });
            }
            index
        };
        if let Some(default) = default {
            let last = table.blocks.len() as u64 - 1;
            if arith_imm(last) {
                self.e(Inst::CmpImm { wide, a: index, imm: last as u32 });
            } else {
                let tmp = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: tmp, imm: last });
                self.e(Inst::Cmp { wide, a: index, b: tmp });
            }
            let target = self.block_index(default);
            self.e(Inst::BCond { cond: Cond::Hi, target });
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
        self.e(Inst::TableLoad { dst: to, base, index, wide });
        self.e(Inst::Alu { op: AluOp::Add, wide: true, dst: to, a: to, b: base });
        self.e(Inst::TableBr { to, table: number, targets });
    }

    /// The end of the block `b`, which the program never comes to: nothing
    /// after a call, which does not return.
    fn end(&self, b: Block) -> Inst {
        let f = &self.p.func;
        let last = f.block(b).insts.iter().rev().map(|&v| f.inst(v)).find(|i| !matches!(i, I::Debug(..)));
        match last {
            Some(i) if i.is_call() && self.conv.os() != Os::Windows => Inst::End,
            _ => Inst::Brk,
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
                // 128-bit floats on Linux: the high half of each in the high
                // bits of the register of its low half.
                let quads = f.quad_ret && matches!(self.conv, Conv::Aapcs64);
                let regs = result_regs_quads(&types, quads).expect("results refused before lowering");
                let mut rets = vec![];
                for (i, ((x, t), r)) in values.into_iter().zip(types.clone()).zip(regs).enumerate() {
                    let src = self.reg(x);
                    if quads && i % 2 == 1 {
                        self.e(Inst::InsHigh { dst: Reg::phys(r), src });
                        continue;
                    }
                    self.mov(t, Reg::phys(r), src);
                    rets.push(Reg::phys(r));
                }
                self.e(Inst::Ret { rets, to: None })
            }
            Term::Jump(to) => {
                self.phi_copies(b, to);
                let target = self.block_index(to);
                self.e(Inst::B { target })
            }
            Term::Br(c, then, other) => {
                // The copies of an edge back to the head of a loop, before
                // the branch (see `prepare::latch_copies`).
                if let Some(to) = self.p.latch[b.index()] {
                    self.phi_copies(b, to);
                    self.code.early.push(self.p.copied(b, to, &[&self.vregs]));
                }
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                // The branch to `then` when the test holds, as a `b.cond`,
                // or as a `cbnz` (`tbnz`) of a register.
                let test = if let Some(k) = self.checked.take() {
                    Ok(self.checked(&k))
                } else if !self.fused[c.index()] {
                    Err((true, self.reg(c), wide(self.ty(c)), None))
                } else {
                    match f.inst(c).clone() {
                        I::Icmp(..) if let Some((x, bit, _)) = self.compared_bit(c) => {
                            let I::Icmp(ic, ..) = *f.inst(c) else { unreachable!() };
                            Err((ic == ICond::Ne, self.reg(x), bit >= 32, Some(bit)))
                        }
                        I::Bin(BinOp::And, ..) if let Some((x, bit, _)) = self.bit_test(c) => {
                            Err((true, self.reg(x), bit >= 32, Some(bit)))
                        }
                        I::Bin(BinOp::And | BinOp::Or, ..) => Ok(self.flags(c)),
                        I::Icmp(ic, x, y) if self.constant(y) == Some(0) && !self.fused[x.index()] => {
                            let t = self.ty(x);
                            match ic {
                                ICond::Eq | ICond::Ne => Err((ic == ICond::Ne, self.reg(x), wide(t), None)),
                                // The sign bit, of a narrow integer too,
                                // whose register has it zero-extended.
                                ICond::Slt | ICond::Sge => {
                                    Err((ic == ICond::Slt, self.reg(x), wide(t), Some(t.bits() as u8 - 1)))
                                }
                                _ => Ok(self.flags(c)),
                            }
                        }
                        I::Icmp(..) | I::Fcmp(..) => Ok(self.flags(c)),
                        _ => unreachable!("a fused condition"),
                    }
                };
                let (to, fall, holds) = if next == Some(then) { (ei, ti, false) } else { (ti, ei, true) };
                match test {
                    Ok(cond) => self.e(Inst::BCond { cond: if holds { cond } else { cond.invert() }, target: to }),
                    Err((nonzero, src, wide, bit)) => {
                        self.e(Inst::Cb { nonzero: nonzero == holds, wide, src, bit, target: to })
                    }
                }
                self.e(Inst::B { target: fall })
            }
            Term::Switch(x, cases, default) => {
                let t = self.ty(x);
                let r = self.reg(x);
                if let Some(mut table) = self.p.table(&cases, default) {
                    let whole = self.p.whole_table(x, &mut table, default);
                    return self.jump_table(b, wide(t), r, &table, (!whole).then_some(default));
                }
                for (k, to) in cases {
                    if arith_imm(k) {
                        self.e(Inst::CmpImm { wide: wide(t), a: r, imm: k as u32 });
                    } else if let Some(imm) = neg_imm(k, t) {
                        self.e(Inst::CmnImm { wide: wide(t), a: r, imm });
                    } else {
                        let tmp = self.tmp(Class::Int);
                        self.e(Inst::MovImm { dst: tmp, imm: k });
                        self.e(Inst::Cmp { wide: wide(t), a: r, b: tmp });
                    }
                    let target = self.block_index(to);
                    self.e(Inst::BCond { cond: Cond::Eq, target });
                }
                let target = self.block_index(default);
                self.e(Inst::B { target })
            }
            Term::Trap => self.e(Inst::Brk),
            Term::Unreachable => {
                let end = self.end(b);
                self.e(end)
            }
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let next = self.p.func.block(to);
                if next.term == Term::Unreachable && next.insts.is_empty() && self.conv.os() != Os::Windows {
                    return self.e(Inst::End);
                }
                let target = self.block_index(to);
                self.e(Inst::B { target })
            }
            // `_Unwind_Resume` does not return.
            Term::Resume(v) => {
                let r = self.reg(v);
                let x0 = Reg::phys(X0);
                self.e(Inst::Mov { wide: true, dst: x0, src: r });
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![x0], rets: vec![] });
                self.e(if self.conv.os() == Os::Windows { Inst::Brk } else { Inst::End })
            }
        }
    }
}
