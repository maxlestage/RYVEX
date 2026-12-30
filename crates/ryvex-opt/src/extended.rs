//! A number that a loop keeps in two widths, kept in one.
//!
//! `goto *table[op = *pc++]` of an interpreter reads a byte, extends it to
//! the 32 bits of `op` and to the 64 of the index: where the ways to the next
//! turn meet, each is a phi, a copy on each of these ways and a register. The
//! wide one is the extension of the other, made after the phis, which most
//! instructions that read it make themselves.
//!
//! What a switch reads is not extended for it either.

use crate::util::{Replacements, phi_count};
use ryvex_ir::{Block, CastOp, Function, Inst, Term, Value};

/// How the values of `p` are those of `q`, narrower, on every way into their
/// block.
fn extension(f: &Function, p: Value, q: Value) -> Option<CastOp> {
    let (Inst::Phi(wide), Inst::Phi(narrow)) = (f.inst(p), f.inst(q)) else { return None };
    let (mut zero, mut sign) = (true, true);
    for (i, &(from, x)) in wide.iter().enumerate() {
        let same = narrow.get(i).filter(|e| e.0 == from).or_else(|| narrow.iter().find(|e| e.0 == from));
        let y = same?.1;
        match (f.inst(x), f.inst(y)) {
            _ if x == p && y == q => {}
            (Inst::Iconst(k), Inst::Iconst(j)) => {
                zero &= k == j;
                sign &= *k == f.value_type(q).sext(*j) as u64 & f.value_type(p).mask();
            }
            (&Inst::Cast(op @ (CastOp::Zext | CastOp::Sext), a), inst) => {
                if a != y && *inst != Inst::Cast(op, a) {
                    return None;
                }
                zero &= op == CastOp::Zext;
                sign &= op == CastOp::Sext;
            }
            _ => return None,
        }
        if !zero && !sign {
            return None;
        }
    }
    match (zero, sign) {
        (true, _) => Some(CastOp::Zext),
        (_, true) => Some(CastOp::Sext),
        _ => None,
    }
}

/// Makes the phis of integers that extend another one of their block its
/// extensions. Returns whether something changed.
pub(crate) fn phis(f: &mut Function) -> bool {
    let mut repl = Replacements::new(f);
    let mut changed = false;
    for b in f.block_ids() {
        let n = phi_count(f, b);
        let mut ints: Vec<Value> =
            f.block(b).insts[..n].iter().copied().filter(|&v| f.value_type(v).is_int()).collect();
        // The narrowest first: a wider one may extend its extension.
        ints.sort_by_key(|&v| f.value_type(v).bits());
        let mut made = vec![];
        for &p in &ints {
            let bits = f.value_type(p).bits();
            let of = ints.iter().copied().filter(|&q| f.value_type(q).bits() < bits);
            if let Some((q, op)) = of.filter_map(|q| Some((q, extension(f, p, q)?))).next() {
                made.push((p, q, op));
            }
        }
        for (k, &(p, q, op)) in made.iter().enumerate() {
            let ty = f.ty(p);
            let x = f.add_inst(Inst::Cast(op, q), ty);
            f.block_mut(b).insts.insert(n + k, x);
            repl.set(p, x);
        }
        if !made.is_empty() {
            f.block_mut(b).insts.retain(|v| !made.iter().any(|m| m.0 == *v));
            changed = true;
        }
    }
    if changed {
        repl.apply(f);
    }
    changed
}

/// A switch on an extension reads what it extends, of 32 bits at least (the
/// narrower ones are extended for a comparison anyway), where each of its
/// numbers is one of those. Returns whether it changed.
pub(crate) fn switch(f: &mut Function, b: Block) -> bool {
    let Term::Switch(v, cases, _) = &f.block(b).term else { return false };
    let Inst::Cast(op @ (CastOp::Zext | CastOp::Sext), x) = *f.inst(*v) else { return false };
    let (from, to) = (f.value_type(x), f.value_type(*v));
    let whole = |k: u64| match op {
        CastOp::Zext => k & from.mask(),
        _ => from.sext(k & from.mask()) as u64 & to.mask(),
    };
    if from.bits() < 32 || cases.iter().any(|c| whole(c.0) != c.0) {
        return false;
    }
    if let Term::Switch(v, cases, _) = &mut f.block_mut(b).term {
        *v = x;
        cases.iter_mut().for_each(|c| c.0 &= from.mask());
    }
    true
}
