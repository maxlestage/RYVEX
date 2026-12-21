//! Instruction selection: from the IR to AArch64 instructions on virtual
//! registers.
//!
//! Integers narrower than 64 bits are kept zero-extended in their registers.
//! Operations on `i8`, `i16` and `i32` work on the 32-bit registers, which
//! clear the upper half; those that could set bits above an `i8` or an `i16`
//! (add, sub, mul, shl, neg, not, signed division) clear them after.

mod simd;

use crate::inst::*;
use ryvex_codegen::divconst::{self, Plan};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Class, Reg, VBlock, VCode};
use ryvex_codegen::srcmap::{Marks, Origin};
use ryvex_codegen::{Os, darwin, windows};
use ryvex_ir::{BinOp, Block, CastOp, FCond, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};

pub use simd::native;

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
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them, and the
    /// other instructions made by those that read them.
    fused: Vec<bool>,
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
        code: VCode { blocks: vec![], classes: vec![] },
        vregs: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
    };
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = Marks::of(b);
        if bi == 0 {
            l.params();
        }
        let data = f.block(b);
        if let Term::Br(c, ..) = data.term
            && let I::Icmp(..) = f.inst(c)
            && p.uses[c.index()] == 1
            && data.insts.contains(&c)
        {
            l.fused[c.index()] = true;
        }
        // A shift that only an addition or a subtraction of the block reads
        // is the shifted operand of that instruction.
        for &v in &data.insts {
            if let Some((_, shl)) = l.shifted_operand(v)
                && data.insts.contains(&shl)
            {
                l.fused[shl.index()] = true;
            }
        }
        // The 8 bytes of a vector loaded and splat into both halves of a
        // vector register (a vector of 8 bytes read from memory, see
        // `ryvex_c`), with nothing between that writes memory: `ld1r`,
        // which the splat makes of the load.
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
        // A negation of a float read once, by a multiplication-addition of
        // the block: `fmsub`, `fnmsub` or `fnmadd` negate it; `fmls` that of
        // a factor of vectors (its sign bits flipped).
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, true) {
            l.fused[x.index()] = true;
        }
        for x in ryvex_codegen::fma::vector_negations(f, &data.insts, &p.uses, false) {
            l.fused[x.index()] = true;
        }
        // An addition read only as the address of a load or a store of the
        // block, at no offset, is the base and the index of its operand.
        let here: std::collections::HashSet<Value> = data.insts.iter().copied().collect();
        for &v in &data.insts {
            if l.fused[v.index()] {
                continue;
            }
            let (a, t) = match *f.inst(v) {
                I::Load(a, 0) => (a, f.value_type(v)),
                I::Store(x, a, 0) if x != a => (a, f.value_type(x)),
                _ => continue,
            };
            if let Some((_, _, _, made)) = l.indexed(a, t)
                && made.iter().all(|m| here.contains(m))
            {
                for m in made {
                    l.fused[m.index()] = true;
                }
            }
        }
        for &v in &data.insts {
            if !l.fused[v.index()] {
                marks.mark(&l.out, Origin::Inst(v));
                l.inst(v);
            }
        }
        marks.mark(&l.out, Origin::Term(b));
        l.term(b);
        let succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.vregs }
}

impl Lower<'_> {
    fn ty(&self, v: Value) -> Type {
        self.p.func.value_type(v)
    }

    fn reg(&mut self, v: Value) -> Reg {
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

    /// The constant of a value, if it is one.
    fn constant(&self, v: Value) -> Option<u64> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(*x),
            _ => None,
        }
    }

    /// For `v = add a, (shl x, k)` (or of the other order) or `v = sub a,
    /// (shl x, k)` of 32 or 64 bits, with a constant `k` below the width and
    /// the shift read only there: the other operand and the shift.
    fn shifted_operand(&self, v: Value) -> Option<(Value, Value)> {
        let f = &self.p.func;
        let I::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = *f.inst(v) else { return None };
        let t = f.ty(v)?;
        if !matches!(t, Type::I32 | Type::I64 | Type::Ptr) {
            return None;
        }
        let is_shl = |x: Value| {
            self.p.uses[x.index()] == 1
                && matches!(f.inst(x), I::Bin(BinOp::Shl, _, k, _)
                    if matches!(f.inst(*k), I::Iconst(k) if (1..t.bits() as u64).contains(k)))
        };
        if is_shl(b) {
            Some((a, b))
        } else if op == BinOp::Add && is_shl(a) {
            Some((b, a))
        } else {
            None
        }
    }

    /// For an address `a = add base, x` of a `ptr` read once, by a load or
    /// a store of `t`: the base, the index (`x`, or the `i64` that a
    /// `bitcast` read there alone made `x`, without a shift left by the
    /// size of `t` read there alone, which is its scale), and the
    /// instructions that only the memory operand needs then. None when the
    /// index is shifted by another amount, which the addition takes.
    fn indexed(&self, a: Value, t: Type) -> Option<(Value, Value, u8, Vec<Value>)> {
        let f = &self.p.func;
        let once = |x: Value| self.p.uses[x.index()] == 1;
        let I::Bin(BinOp::Add, p, q, _) = *f.inst(a) else { return None };
        if f.ty(a) != Some(Type::Ptr) || !once(a) {
            return None;
        }
        let size = mem_kind(t).scale() as u64;
        // An operand as an index: the value, its scale, what made it.
        let split = |x: Value| {
            let (mut i, mut made) = (x, vec![a]);
            if let I::Cast(CastOp::Bitcast, y) = *f.inst(i)
                && once(i)
                && f.ty(y) == Some(Type::I64)
            {
                made.push(i);
                i = y;
            }
            if let I::Bin(BinOp::Shl, y, k, _) = *f.inst(i)
                && once(i)
                && let I::Iconst(k) = *f.inst(k)
            {
                if k != size || k == 0 {
                    return None;
                }
                made.push(i);
                return Some((y, 1u8 << k, made));
            }
            Some((i, 1, made))
        };
        let (iq, sq, mq) = split(q)?;
        if mq.len() > 1 {
            return Some((p, iq, sq, mq));
        }
        let (ip, sp, mp) = split(p)?;
        if mp.len() > 1 {
            return Some((q, ip, sp, mp));
        }
        Some((p, q, 1, vec![a]))
    }

    /// The memory operand of a load or a store at `a`: the base, and the
    /// index with its scale when the address is made there.
    fn address(&mut self, a: Value, t: Type) -> (Reg, Option<(Reg, u8)>) {
        if self.fused[a.index()]
            && let Some((base, index, scale, _)) = self.indexed(a, t)
        {
            let (base, index) = (self.reg(base), self.reg(index));
            return (base, Some((index, scale)));
        }
        (self.reg(a), None)
    }

    /// The constant of a value, if it fits the 12 bits of `add`, `sub`, `cmp`.
    fn imm12(&self, v: Value) -> Option<u32> {
        self.constant(v).filter(|&x| x < 4096).map(|x| x as u32)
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
            self.canonical(d, t);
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
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets: rets.clone() }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets: rets.clone() }),
        }
        for ((v, t), r) in results.into_iter().zip(rets) {
            let d = self.reg(v);
            self.mov(t, d, r);
            self.canonical(d, t);
        }
    }

    fn inst(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        let vector = |x: Value| f.ty(x).is_some_and(Type::is_vector);
        match f.inst(v).clone() {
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
                    self.narrow(d, t)
                }
            }
            I::Icmp(c, a, b) => {
                let cond = self.compare(c, a, b);
                let d = self.reg(v);
                self.e(Inst::Cset { cond, dst: d })
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                self.e(Inst::FCmp { double, a: ra, b: rb });
                self.e(Inst::Cset { cond: fcond(c), dst: d })
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                self.e(Inst::CmpImm { wide: wide(self.ty(c)), a: rc, imm: 0 });
                if t.is_float() {
                    self.e(Inst::FCsel { cond: Cond::Ne, double: t == Type::F64, dst: d, a: ra, b: rb })
                } else {
                    self.e(Inst::Csel { cond: Cond::Ne, wide: true, dst: d, a: ra, b: rb })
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
            I::Call(callee, args, sret) => self.call(&args, sret, t, Ok(callee), t.map(|_| v)),
            I::CallInd(p, args, sret) => {
                let target = self.reg(p);
                self.call(&args, sret, t, Err(target), t.map(|_| v))
            }
            // macOS: the function of libSystem; it never returns from `exit`.
            I::Sys(op, args) if self.conv.os() == Os::Macos => {
                self.call(&args, false, t, Ok(darwin::sys_function(op).into()), t.map(|_| v));
                if op == SysOp::Exit {
                    self.e(Inst::Brk)
                }
            }
            I::SwiftCall(..) => unreachable!("refused before lowering"),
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
        let ra = self.reg(a);
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        if signed && t.bits() < 32 {
            // Both sides sign-extended to 32 bits: `a` by hand, `b` by the
            // extended-register form of `cmp`.
            let ta = self.tmp(Class::Int);
            self.sext32(ta, ra, t);
            let rb = self.reg(b);
            self.e(Inst::CmpSext { from: t.bits(), a: ta, b: rb });
        } else if let Some(imm) = self.imm12(b) {
            self.e(Inst::CmpImm { wide: wide(t), a: ra, imm });
        } else {
            let rb = self.reg(b);
            self.e(Inst::Cmp { wide: wide(t), a: ra, b: rb });
        }
        icond(c)
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        let w = wide(t);
        let d = self.reg(v);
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
            BinOp::Add | BinOp::Sub
                if let Some((other, shl)) = self.shifted_operand(v)
                    && self.fused[shl.index()] =>
            {
                let I::Bin(_, x, k, _) = *self.p.func.inst(shl) else { unreachable!() };
                let Some(k) = self.constant(k) else { unreachable!() };
                let (a, b) = (self.reg(other), self.reg(x));
                self.e(Inst::AluShift { sub: op == BinOp::Sub, wide: w, dst: d, a, b, shift: k as u8 });
            }
            BinOp::Add | BinOp::Sub => {
                let sub = op == BinOp::Sub;
                // A constant, or its negation, that fits 12 bits.
                let mask = if w { u64::MAX } else { u32::MAX as u64 };
                let k = self.constant(b);
                match k {
                    Some(k) if k < 4096 => self.e(Inst::AddImm { sub, wide: w, dst: d, a: ra, imm: k as u32 }),
                    Some(k) if k.wrapping_neg() & mask < 4096 => {
                        let imm = (k.wrapping_neg() & mask) as u32;
                        self.e(Inst::AddImm { sub: !sub, wide: w, dst: d, a: ra, imm })
                    }
                    _ => {
                        let rb = self.reg(b);
                        let op = if sub { AluOp::Sub } else { AluOp::Add };
                        self.e(Inst::Alu { op, wide: w, dst: d, a: ra, b: rb })
                    }
                }
                self.narrow(d, t)
            }
            BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Mul => {
                let rb = self.reg(b);
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    BinOp::Xor => AluOp::Eor,
                    _ => AluOp::Mul,
                };
                self.e(Inst::Alu { op: alu, wide: w, dst: d, a: ra, b: rb });
                if op == BinOp::Mul {
                    self.narrow(d, t)
                }
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => self.shift(op, t, d, ra, b),
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.constant(b)
                    && self.div_const(op, t, d, ra, c)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rb = self.reg(b);
                // A64 gives 0 for a division by zero; the IR stops the program.
                self.e(Inst::TrapIfZero { wide: w, src: rb });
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
                    self.narrow(d, t)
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
            // (not `msub`: an instruction reads two values at most, which
            // may be in memory)
            let k = self.tmp(Class::Int);
            self.e(Inst::MovImm { dst: k, imm: c });
            self.e(Inst::Alu { op: AluOp::Mul, wide: w, dst: q, a: q, b: k });
            self.e(Inst::Alu { op: AluOp::Sub, wide: w, dst: d, a: x, b: q });
        } else {
            self.e(Inst::Mov { wide: true, dst: d, src: q });
        }
        if signed {
            self.narrow(d, t);
        }
        true
    }

    /// Shifts, the count taken modulo the width of `t`.
    fn shift(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, b: Value) {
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
        if op != BinOp::LShr {
            self.narrow(d, t)
        }
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        let (from, to) = (self.ty(a), self.ty(v));
        let ra = self.reg(a);
        let d = self.reg(v);
        match op {
            CastOp::Zext => self.e(Inst::Mov { wide: true, dst: d, src: ra }),
            CastOp::Sext => {
                let imms = from.bits() as u8 - 1;
                self.e(Inst::Bfm { signed: true, wide: wide(to), dst: d, src: ra, immr: 0, imms });
                self.narrow(d, to)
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
                self.e(Inst::Ret { rets })
            }
            Term::Jump(to) => {
                // The copies of the phis are parallel: every source is read
                // before any phi is written.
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
                let target = self.block_index(to);
                self.e(Inst::B { target })
            }
            Term::Br(c, then, other) => {
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if self.fused[c.index()] {
                    let I::Icmp(ic, x, y) = f.inst(c).clone() else { unreachable!() };
                    let cond = self.compare(ic, x, y);
                    if next == Some(then) {
                        self.e(Inst::BCond { cond: cond.invert(), target: ei });
                        self.e(Inst::B { target: ti })
                    } else {
                        self.e(Inst::BCond { cond, target: ti });
                        self.e(Inst::B { target: ei })
                    }
                } else {
                    let r = self.reg(c);
                    let w = wide(self.ty(c));
                    if next == Some(then) {
                        self.e(Inst::Cb { nonzero: false, wide: w, src: r, target: ei });
                        self.e(Inst::B { target: ti })
                    } else {
                        self.e(Inst::Cb { nonzero: true, wide: w, src: r, target: ti });
                        self.e(Inst::B { target: ei })
                    }
                }
            }
            Term::Switch(x, cases, default) => {
                let t = self.ty(x);
                let r = self.reg(x);
                for (k, to) in cases {
                    if k < 4096 {
                        self.e(Inst::CmpImm { wide: wide(t), a: r, imm: k as u32 });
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
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let target = self.block_index(to);
                self.e(Inst::B { target })
            }
            // `_Unwind_Resume` does not return.
            Term::Resume(v) => {
                let r = self.reg(v);
                let x0 = Reg::phys(X0);
                self.e(Inst::Mov { wide: true, dst: x0, src: r });
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![x0], rets: vec![] });
                self.e(Inst::Brk)
            }
        }
    }
}
