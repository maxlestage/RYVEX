//! Where a branch has found a value to be equal to a constant, the constant
//! takes its place: `if (n == 4 && memcmp(p, "rust", n) == 0)` compares 4
//! bytes, a case of a `switch` knows the number it is the case of, the side
//! of a test that fails knows that it did. LLVM does it in `gvn`.
//!
//! What a block knows holds in all the blocks it dominates, when it is
//! entered by the edge that says it alone.

use crate::util::{ConstPool, const_bits, int_const};
use ryvex_ir::analysis::{Cfg, DomTree, possible_bits};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};
use std::collections::HashMap;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    // What each block learns from the edge it is entered by.
    let mut learns: Vec<Vec<(Value, u64)>> = vec![vec![]; f.blocks.len()];
    let mut any = false;
    for &b in &cfg.rpo {
        let [p] = cfg.preds[b.index()][..] else { continue };
        if b != f.entry() {
            learns[b.index()] = edge(f, p, b);
            any |= !learns[b.index()].is_empty();
        }
    }
    if !any {
        return false;
    }
    let dom = DomTree::new(&cfg);
    let mut pool = ConstPool::default();
    let mut known: HashMap<Value, Vec<u64>> = HashMap::new();
    let mut changed = false;
    let mut stack: Vec<(Block, bool)> = cfg.rpo.first().map(|&entry| (entry, false)).into_iter().collect();
    while let Some((b, leaving)) = stack.pop() {
        if leaving {
            for (x, _) in &learns[b.index()] {
                known.get_mut(x).and_then(Vec::pop);
            }
            continue;
        }
        for &(x, k) in &learns[b.index()] {
            known.entry(x).or_default().push(k);
        }
        stack.push((b, true));
        stack.extend(dom.children[b.index()].iter().rev().map(|&c| (c, false)));
        let mut new = |f: &mut Function, x: Value| -> Option<Value> {
            let k = known.get(&x).and_then(|v| v.last().copied())?;
            let ty = f.value_type(x);
            Some(pool.int(f, ty, k & ty.mask()))
        };
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            if matches!(f.inst(v), Inst::Phi(_)) || f.inst(v).is_debug() {
                continue;
            }
            let mut args = vec![];
            f.inst(v).for_each_arg(|a| args.push(a));
            for a in args {
                if let Some(c) = new(f, a) {
                    f.inst_mut(v).map_args(|x| {
                        if *x == a {
                            *x = c
                        }
                    });
                    changed = true;
                }
            }
        }
        // (The number of a `switch` it has the case of: `sccp` folds it.)
        if let Some(a) = f.block(b).term.arg()
            && let Some(c) = new(f, a)
        {
            f.block_mut(b).term.map_arg(|x| *x = c);
            changed = true;
        }
        // What the phis of the blocks after take from this one.
        for &s in &cfg.succs[b.index()] {
            for i in 0..crate::util::phi_count(f, s) {
                let v = f.block(s).insts[i];
                let Inst::Phi(incoming) = f.inst(v) else { unreachable!() };
                let Some(at) = incoming.iter().position(|e| e.0 == b) else { continue };
                let x = incoming[at].1;
                if let Some(c) = new(f, x) {
                    if let Inst::Phi(incoming) = f.inst_mut(v) {
                        incoming[at].1 = c;
                    }
                    changed = true;
                }
            }
        }
    }
    pool.finish(f);
    changed
}

/// What the edge from `p` to `b`, the only one into `b`, says.
fn edge(f: &Function, p: Block, b: Block) -> Vec<(Value, u64)> {
    let mut out = vec![];
    match &f.block(p).term {
        &Term::Br(c, yes, no) if yes != no => condition(f, c, b == yes, &mut out, 4),
        Term::Switch(x, cases, default) if *default != b => {
            let mut here = cases.iter().filter(|c| c.1 == b);
            if let (Some(k), None) = (here.next(), here.next()) {
                equal(f, *x, k.0, &mut out);
            }
        }
        _ => {}
    }
    // (A constant is known already.)
    out.retain(|(x, _)| const_bits(f, *x).is_none());
    out
}

/// What it says that `c` is not 0, or is.
fn condition(f: &Function, c: Value, holds: bool, out: &mut Vec<(Value, u64)>, depth: u32) {
    if !f.ty(c).is_some_and(|t| t.is_int()) {
        return;
    }
    if !holds {
        out.push((c, 0));
    } else if possible_bits(f, c, 4) == 1 {
        out.push((c, 1));
    }
    if depth == 0 {
        return;
    }
    match *f.inst(c) {
        Inst::Icmp(cond, x, k) if cond == if holds { ICond::Eq } else { ICond::Ne } => {
            if let Some(k) = int_const(f, k) {
                equal(f, x, k, out);
            }
        }
        // Both sides of `a && b` that holds, of `a || b` that does not.
        Inst::Bin(BinOp::And, x, y, _) if holds && bit(f, x) && bit(f, y) => {
            condition(f, x, true, out, depth - 1);
            condition(f, y, true, out, depth - 1);
        }
        Inst::Bin(BinOp::Or, x, y, _) if !holds => {
            condition(f, x, false, out, depth - 1);
            condition(f, y, false, out, depth - 1);
        }
        Inst::Cast(CastOp::Zext, x) => condition(f, x, holds, out, depth - 1),
        _ => {}
    }
}

fn bit(f: &Function, x: Value) -> bool {
    possible_bits(f, x, 4) == 1
}

/// `x` is `k`, and what it is made of is what gives it.
fn equal(f: &Function, x: Value, k: u64, out: &mut Vec<(Value, u64)>) {
    let Some(t) = f.ty(x).filter(|t| t.is_int()) else { return };
    // (An address is only known to be null.)
    if t == Type::Ptr && k != 0 {
        return;
    }
    out.push((x, k));
    match *f.inst(x) {
        Inst::Cast(CastOp::Zext | CastOp::Bitcast, y)
            if f.ty(y).is_some_and(|t| t.is_int() && (t != Type::Ptr || k == 0) && k & !t.mask() == 0) =>
        {
            equal(f, y, k, out);
        }
        _ => {}
    }
}
