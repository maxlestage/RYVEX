//! Narrowing of 64-bit arithmetic of which only the low 32 bits are read.
//!
//! An `add`, `sub`, `mul`, `and`, `or`, `xor`, `neg`, `not`, or `shl` by
//! a constant below 32, of `i64`, whose result is only truncated to 32 bits
//! or less (or taken as a `ptr` on a target of 32-bit pointers, which keeps
//! the low word of an `i64`) is computed as an `i32`: in two's complement
//! the low bits of these operations are those of the operation on the low
//! bits of the operands, so the value is exactly the same, on every target.
//! A target of 32-bit registers then computes no high half that nothing
//! reads (pointer arithmetic done in 64 bits, as LLVM IR's `getelementptr`
//! with an `i64` index and the C of `long long` cast to `int` write it).
//!
//! The operands become `i32`: a constant its low bits, a `sext` or a `zext`
//! of an `i32` that `i32` itself (of a narrower integer, a `sext` or a `zext`
//! to `i32`), an operation narrowed in turn its narrowed value, a `ptr`
//! taken as an `i64` its low word on a target of 32-bit pointers, anything
//! else a `trunc`. An operation is narrowed when one operand at least needs
//! no `trunc`, so that the code never grows; a value a debugger is told of
//! ([`Inst::Debug`]), or that a phi, a terminator, or any other instruction
//! reads whole, stays as it is. On a target of 32-bit pointers, a `sext` or
//! a `zext` of an `i32` to `i64` taken as a `ptr` becomes a `sext` or a
//! `zext` to `ptr`.

use crate::util::{ConstPool, Replacements, pointer_mask, remove_marked};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, CastOp, Function, Inst, Type, UnOp, Value, Wrap};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let ptr32 = pointer_mask() == 0xffff_ffff;
    let cfg = Cfg::new(f);
    let n = f.insts.len();
    // The instructions that read each value, and the values read otherwise
    // (by a terminator, a debugger's mark, or from a block not reached).
    let mut users: Vec<Vec<Value>> = vec![vec![]; n];
    let mut pinned = vec![false; n];
    for b in f.block_ids() {
        let reachable = cfg.reachable(b);
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Debug(_, what) => {
                    if let Some(x) = what.operand() {
                        pinned[x.index()] = true;
                    }
                }
                inst if reachable => inst.for_each_arg(|a| users[a.index()].push(v)),
                inst => inst.for_each_arg(|a| pinned[a.index()] = true),
            }
        }
        if let Some(a) = f.block(b).term.arg() {
            pinned[a.index()] = true;
        }
    }
    let candidate: Vec<bool> = (0..n).map(|i| is_candidate(f, Value(i as u32))).collect();
    // Whether only the low 32 bits of a candidate are read, by truncations
    // and by other candidates of which the same holds: the largest such set.
    let mut low: Vec<bool> = (0..n).map(|i| candidate[i] && !pinned[i]).collect();
    loop {
        let mut changed = false;
        for i in 0..n {
            if low[i] && !users[i].iter().all(|&u| reads_low(f, u, Value(i as u32), ptr32, &low)) {
                low[i] = false;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // In the order of the blocks, each operand before what reads it: which
    // to narrow, and the new instructions, placed after the old ones.
    let mut narrowed: Vec<Option<Value>> = vec![None; n];
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; n];
    let mut consts = ConstPool::default();
    let mut any = false;
    for &b in &cfg.rpo {
        let old = f.block(b).insts.clone();
        let mut insts = Vec::with_capacity(old.len());
        for v in old {
            insts.push(v);
            if low[v.index()] && worth_it(f, v, ptr32, &narrowed) {
                let mut new = vec![];
                let x = narrow(f, v, ptr32, &narrowed, &mut consts, &mut new);
                insts.extend(new);
                narrowed[v.index()] = Some(x);
                dead[v.index()] = true;
                any = true;
                continue;
            }
            // `bitcast (sext x) to ptr` on a target of 32-bit pointers.
            if ptr32
                && let Inst::Cast(CastOp::Bitcast, a) = *f.inst(v)
                && f.ty(v) == Some(Type::Ptr)
                && let Inst::Cast(op @ (CastOp::Sext | CastOp::Zext), x) = *f.inst(a)
                && f.ty(x) == Some(Type::I32)
            {
                *f.inst_mut(v) = Inst::Cast(op, x);
                any = true;
            }
        }
        f.block_mut(b).insts = insts;
    }
    if !any {
        return false;
    }
    consts.finish(f);
    // What read the old values reads the new ones.
    for i in 0..n {
        let Some(x) = narrowed[i] else { continue };
        for &u in &users[i] {
            match *f.inst(u) {
                Inst::Cast(CastOp::Trunc, _) if f.ty(u) == Some(Type::I32) => {
                    repl.set(u, x);
                    dead[u.index()] = true;
                }
                Inst::Cast(CastOp::Trunc, _) => *f.inst_mut(u) = Inst::Cast(CastOp::Trunc, x),
                Inst::Cast(CastOp::Bitcast, _) => *f.inst_mut(u) = Inst::Cast(CastOp::Sext, x),
                // A narrowed operation, which reads the new value already.
                _ => debug_assert!(narrowed[u.index()].is_some(), "a reader of {i} not narrowed"),
            }
        }
    }
    repl.apply(f);
    remove_marked(f, &dead);
    true
}

/// An operation of `i64` that may be computed in 32 bits.
fn is_candidate(f: &Function, v: Value) -> bool {
    if f.ty(v) != Some(Type::I64) {
        return false;
    }
    match *f.inst(v) {
        Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor, ..) => true,
        Inst::Bin(BinOp::Shl, _, k, _) => matches!(*f.inst(k), Inst::Iconst(k) if k < 32),
        Inst::Unary(UnOp::Neg | UnOp::Not, _) => true,
        _ => false,
    }
}

/// Whether `u` reads only the low 32 bits of its operand `v`.
fn reads_low(f: &Function, u: Value, v: Value, ptr32: bool, low: &[bool]) -> bool {
    match *f.inst(u) {
        Inst::Cast(CastOp::Trunc, _) => f.ty(u).is_some_and(|t| t.bits() <= 32),
        Inst::Cast(CastOp::Bitcast, _) => ptr32 && f.ty(u) == Some(Type::Ptr),
        // The value shifted, not the count.
        Inst::Bin(BinOp::Shl, a, k, _) => low[u.index()] && a == v && k != v,
        _ => low[u.index()],
    }
}

/// Whether an operand is had in 32 bits without a `trunc`.
fn cheap(f: &Function, x: Value, ptr32: bool, narrowed: &[Option<Value>]) -> bool {
    if narrowed[x.index()].is_some() {
        return true;
    }
    match *f.inst(x) {
        Inst::Iconst(_) => true,
        Inst::Cast(CastOp::Sext | CastOp::Zext, y) => f.ty(y).is_some_and(|t| t != Type::Ptr && t.bits() <= 32),
        Inst::Cast(CastOp::Bitcast, p) => ptr32 && f.ty(p) == Some(Type::Ptr),
        _ => false,
    }
}

/// Whether narrowing `v` adds no instruction: one of its operands is
/// cheap ([`cheap`]).
fn worth_it(f: &Function, v: Value, ptr32: bool, narrowed: &[Option<Value>]) -> bool {
    let mut any = false;
    f.inst(v).for_each_arg(|a| any |= cheap(f, a, ptr32, narrowed));
    any
}

/// The `i32` of `v`'s operation, the instructions it needs added to `new`
/// in order.
fn narrow(
    f: &mut Function,
    v: Value,
    ptr32: bool,
    narrowed: &[Option<Value>],
    consts: &mut ConstPool,
    new: &mut Vec<Value>,
) -> Value {
    let inst = match f.inst(v).clone() {
        Inst::Bin(op, a, b, _) => {
            let a = operand(f, a, ptr32, narrowed, consts, new);
            let b = operand(f, b, ptr32, narrowed, consts, new);
            Inst::Bin(op, a, b, Wrap::NONE)
        }
        Inst::Unary(op, a) => Inst::Unary(op, operand(f, a, ptr32, narrowed, consts, new)),
        other => unreachable!("not a candidate: {other:?}"),
    };
    let x = f.add_inst(inst, Some(Type::I32));
    new.push(x);
    x
}

/// The low 32 bits of the operand `x`, as an `i32`: a constant from
/// `consts` (placed in the entry block), the new instructions it needs
/// added to `new`.
fn operand(
    f: &mut Function,
    x: Value,
    ptr32: bool,
    narrowed: &[Option<Value>],
    consts: &mut ConstPool,
    new: &mut Vec<Value>,
) -> Value {
    if let Some(y) = narrowed[x.index()] {
        return y;
    }
    let inst = match *f.inst(x) {
        Inst::Iconst(k) => return consts.int(f, Type::I32, k),
        Inst::Cast(CastOp::Sext | CastOp::Zext, y) if f.ty(y) == Some(Type::I32) => return y,
        Inst::Cast(op @ (CastOp::Sext | CastOp::Zext), y)
            if f.ty(y).is_some_and(|t| t != Type::Ptr && t.bits() < 32) =>
        {
            Inst::Cast(op, y)
        }
        Inst::Cast(CastOp::Bitcast, p) if ptr32 && f.ty(p) == Some(Type::Ptr) => Inst::Cast(CastOp::Trunc, p),
        _ => Inst::Cast(CastOp::Trunc, x),
    };
    let y = f.add_inst(inst, Some(Type::I32));
    new.push(y);
    y
}
