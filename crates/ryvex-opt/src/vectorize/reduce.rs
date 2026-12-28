//! Reductions of integers: a phi of the header that takes, at each turn,
//! its value combined by one operation with what the turn computes, read by
//! nothing else in the loop. The operations are those whose order does not
//! change the result, modulo the bits of the type: additions (and
//! subtractions from it), `and`, `or`, `xor`, the minimum and the maximum.
//! Each lane of the vector loop combines the turns of its own; the lanes are
//! combined after it.
//!
//! The way from the phi to its next value may go through several of these
//! operations, and through extensions and truncations to no fewer bits than
//! the phi has (`c ^= a[i]` of a `char` is computed in an `int`): the bits
//! the phi keeps depend on those bits alone.

use super::{Choice, Shape};
use ryvex_ir::{BinOp, CastOp, Function, ICond, Inst, Type, Value};
use std::collections::HashMap;

/// What a reduction computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Add,
    And,
    Or,
    Xor,
    /// The least or the greatest of the values: `a` when `cond(a, b)`,
    /// else `b`.
    Best(ICond),
}

/// The comparison of two numbers that are never negative, as one of
/// integers without a sign.
pub(super) fn unsigned(c: ICond) -> ICond {
    match c {
        ICond::Slt => ICond::Ult,
        ICond::Sle => ICond::Ule,
        ICond::Sgt => ICond::Ugt,
        ICond::Sge => ICond::Uge,
        c => c,
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Reduction {
    pub kind: Kind,
    /// What a turn gives to the least or to the greatest.
    pub given: Option<Value>,
}

/// What reads each value of a loop.
pub(super) struct Users {
    /// In the loop, an instruction that reads it twice twice; the phis of
    /// the header for what comes from the latch.
    inside: HashMap<Value, Vec<Value>>,
    /// The conditions of the ways out. (Those of the branches inside are
    /// read by the choices they make.)
    exits: Vec<Value>,
}

impl Users {
    pub(super) fn new(f: &Function, s: &Shape) -> Users {
        let mut inside: HashMap<Value, Vec<Value>> = HashMap::new();
        for &v in &s.body {
            f.inst(v).for_each_arg(|a| inside.entry(a).or_default().push(v));
            // The condition a phi of the blocks inside chooses by.
            if let Some(choice) = s.choices.get(&v) {
                choice.for_each(&mut |c, condition| {
                    if condition {
                        inside.entry(c).or_default().push(v);
                    }
                });
            }
        }
        for &p in &s.phis {
            inside.entry(s.incoming(f, p).1).or_default().push(p);
        }
        Users { inside, exits: s.exits.iter().map(|e| e.cond).collect() }
    }

    fn of(&self, v: Value) -> &[Value] {
        self.inside.get(&v).map_or(&[], |u| u)
    }

    /// The values of the loop read outside it, the marks for a debugger
    /// left out, but in the blocks `aside`.
    pub(super) fn outside(&self, f: &Function, s: &Shape, aside: &[bool]) -> Vec<Value> {
        let mut out = vec![];
        let mut see = |x: Value| {
            if s.has(x) && !out.contains(&x) {
                out.push(x);
            }
        };
        let read = |b: &ryvex_ir::Block| !s.blocks.contains(b) && !aside.get(b.index()).is_some_and(|&a| a);
        for b in f.block_ids().filter(read) {
            for &v in &f.block(b).insts {
                f.inst(v).for_each_arg(&mut see);
            }
            if let Some(x) = f.block(b).term.arg() {
                see(x);
            }
        }
        out
    }
}

const ERR: &str = "a value of the turn before that is no counter nor a reduction";

impl Reduction {
    /// The reduction the phi `p` of the header is.
    pub(super) fn of(f: &Function, s: &Shape, users: &Users, p: Value) -> Result<Reduction, &'static str> {
        let t = f.ty(p).ok_or(ERR)?;
        if t.is_float() {
            return Err("a reduction of floats, whose order counts");
        }
        if !matches!(t, Type::I8 | Type::I16 | Type::I32 | Type::I64) {
            return Err(ERR);
        }
        let next = s.incoming(f, p).1;
        if next == p || !s.has(next) {
            return Err(ERR);
        }
        if let Some((kind, x)) = best(f, s, users, p, next) {
            return Ok(Reduction { kind, given: Some(x) });
        }
        let mut kind = None;
        let mut at = p;
        while at != next {
            let &[u] = users.of(at) else { return Err(ERR) };
            // A store has no value.
            if users.exits.contains(&at) || s.phis.contains(&u) || f.ty(u).is_none_or(|x| x.bits() < t.bits()) {
                return Err(ERR);
            }
            let k = match *f.inst(u) {
                Inst::Bin(BinOp::Add, ..) => Some(Kind::Add),
                Inst::Bin(BinOp::Sub, a, _, _) if a == at => Some(Kind::Add),
                Inst::Bin(BinOp::And, ..) => Some(Kind::And),
                Inst::Bin(BinOp::Or, ..) => Some(Kind::Or),
                Inst::Bin(BinOp::Xor, ..) => Some(Kind::Xor),
                Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, _) => None,
                Inst::Copy(_) => None,
                _ => return Err(ERR),
            };
            if k.is_some() && kind.is_some() && k != kind {
                return Err(ERR);
            }
            kind = kind.or(k);
            at = u;
        }
        if users.of(next) != [p] || users.exits.contains(&next) {
            return Err(ERR);
        }
        kind.map(|kind| Reduction { kind, given: None }).ok_or(ERR)
    }
}

/// The minimum or the maximum: `next` is `p` or another value `x` of its
/// type, as a comparison of the two says. C compares and chooses numbers
/// of 8 or 16 bits as `int`s: both are then extended the same way, whose
/// order is that of the values, and `next` is the low bits of the choice.
/// Returns `x` too.
fn best(f: &Function, s: &Shape, users: &Users, p: Value, next: Value) -> Option<(Kind, Value)> {
    let chosen = match *f.inst(next) {
        Inst::Cast(CastOp::Trunc, x) => x,
        _ => next,
    };
    let (c, a, b) = match *f.inst(chosen) {
        Inst::Select(c, a, b) => (c, a, b),
        _ => match s.choices.get(&chosen)? {
            Choice::If(c, a, b) => match (&**a, &**b) {
                (&Choice::Of(a), &Choice::Of(b)) => (*c, a, b),
                _ => return None,
            },
            _ => return None,
        },
    };
    if !s.has(c) {
        return None;
    }
    let Inst::Icmp(cond, l, r) = *f.inst(c) else { return None };
    // The values themselves, and the one extension of them there may be.
    let t = f.value_type(p);
    let mut extension = None;
    let mut one_way = true;
    let mut bare = |v: Value| match *f.inst(v) {
        Inst::Cast(op @ (CastOp::Zext | CastOp::Sext), x) if f.value_type(v) != t => {
            one_way &= *extension.get_or_insert(op) == op;
            x
        }
        _ => v,
    };
    let (ax, bx, lx, rx) = (bare(a), bare(b), bare(l), bare(r));
    // An extension of one operand of the comparison alone changes the order.
    let wide = |v: Value, x: Value| v != x;
    if !one_way || wide(l, lx) != wide(r, rx) || [ax, bx, lx, rx].iter().any(|&v| f.value_type(v) != t) {
        return None;
    }
    if ax == bx || (ax != p && bx != p) || (lx, rx) != (ax, bx) && (lx, rx) != (bx, ax) {
        return None;
    }
    let cond = match (cond, extension.filter(|_| wide(l, lx)) == Some(CastOp::Zext)) {
        (ICond::Eq | ICond::Ne, _) => return None,
        (ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge, false) if wide(l, lx) => return None,
        (c, false) => c,
        (ICond::Slt, true) => ICond::Ult,
        (ICond::Sle, true) => ICond::Ule,
        (ICond::Sgt, true) => ICond::Ugt,
        (ICond::Sge, true) => ICond::Uge,
        (c, true) => c,
    };
    // Nothing else reads the phi, nor what is made of it.
    let own = |v: Value| v == c || v == chosen || v == next || matches!(f.inst(v), Inst::Cast(_, x) if *x == p);
    let mut made = vec![p, c, chosen];
    made.extend(users.of(p).iter().copied().filter(|&v| v != next));
    if made.iter().any(|&v| v != next && !users.of(v).iter().all(|&u| own(u)))
        || users.of(next) != [p]
        || made.iter().any(|v| users.exits.contains(v))
        || users.exits.contains(&next)
    {
        return None;
    }
    // `next = cond(l, r) ? a : b`, as `cond(a, b) ? a : b`.
    let kind = Kind::Best(if (lx, rx) == (ax, bx) { cond } else { cond.swap() });
    Some((kind, if ax == p { bx } else { ax }))
}
