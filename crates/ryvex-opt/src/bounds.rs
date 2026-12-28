//! Comparisons that the way into a block already decides: the bounds checks
//! that the test of a loop, or a test before it, already makes.
//!
//! A block entered by one edge alone, from a `br` or a `switch`, knows what
//! the condition of that edge was: `c` true or false, and when `c` is an
//! `icmp`, the comparison that held (`and` and `or` of conditions, and `xor`
//! by 1 of a comparison, are taken apart). Everything such a block knows
//! holds in the blocks it dominates. An `icmp` that these facts decide
//! becomes a constant, and a `br` they decide a `jump`; a `switch` loses the
//! cases they exclude.
//!
//! When an operand of an `icmp` is a phi of a block that dominates it, the
//! `icmp` is also looked at along each edge into that block, with the
//! incoming value in place of the phi and what is known at the end of the
//! predecessor, the condition of the edge included: when every edge
//! decides it the same way, so does the block. That is the check
//! `j < n` at the top of a rotated loop `while j < n { a[j] = ..; j += i }`
//! whose guard and latch have just tested `j < n` on the way in.
//!
//! Facts are compared as they are written (`a < b` decides `a <= b`,
//! `b < a`, `a != b`, and so on, a chain of two included), and through
//! ranges of values: the values a value is compared with, and what an
//! instruction can give (`zext`, `sext`, `trunc`, `and`, `urem`, `udiv` and
//! `lshr` by a constant, `or`, `xor`, `add`, `sub` and `mul` of ranges,
//! `select`, a phi of few values).
//! Integers of the IR wrap: a range of an addition or a subtraction is
//! only kept when no sum of the operands' ranges wraps, or all of them wrap
//! once the same way, one of a product when none wraps, unless the
//! operation promises not to wrap (`nsw` for the signed range, `nuw` for
//! the unsigned one): its result is then the exact one, within the
//! numbers of its type. Read as ranges, `i < n` never says anything of
//! `i + 1`; but a side of a comparison that is a value plus a constant by
//! additions and subtractions that promise not to wrap in the order
//! compared (`nsw` for the signed one, `nuw` for the unsigned one) is that
//! exact sum, which the facts on the same values bound: with `i + 1` an
//! `add nsw`, `i < n` decides `i + 1 <= n`, `i < n - 1` decides `i + 1 <
//! n`, `i + 2 < n` decides `i < n`. Signed and unsigned ranges are kept apart, one giving the
//! other only when it does not cross the place where the two orders
//! differ; two values both in the lower half of both orders compare the
//! same way in each.

use crate::util::{ConstPool, Replacements, drop_phi_entries_if_no_edge, mask};
use ryvex_ir::analysis::{Cfg, DomTree, positions};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::cell::Cell;
use std::collections::HashMap;

/// The dominators whose facts a block takes, at most: a function of very
/// deep dominator trees is not walked to its entry from every block.
const MAX_DOMINATORS: usize = 128;
/// The facts a block takes, at most.
const MAX_FACTS: usize = 64;
/// The additions of a constant that promise not to wrap that a side of a
/// comparison is taken apart through, at most.
const OFFSET_DEPTH: u32 = 4;
/// How deep ranges look into the operands of an instruction, or into the
/// other side of a fact.
const RANGE_DEPTH: u32 = 3;
/// The ranges one question may work out, at most.
const RANGE_BUDGET: u32 = 256;
/// The ways into a phi whose values give it a range, at most.
const MAX_PHI: usize = 4;
/// The cases of a `switch` whose default edge tells that the value is none
/// of them, at most.
const MAX_SWITCH_CASES: usize = 16;

/// How two values compare, `>` and `>=` written with their sides exchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rel {
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
}

impl Rel {
    /// The relation of an `icmp` of two `ty` and the order of its sides. An
    /// address of 32 bits is never negative: its signed comparisons are the
    /// unsigned ones, as the interpreter and the backends have them.
    fn of(cond: ICond, ty: Type) -> (Rel, bool) {
        let cond = match cond {
            _ if ty != Type::Ptr || mask(ty) == u64::MAX => cond,
            ICond::Slt => ICond::Ult,
            ICond::Sle => ICond::Ule,
            ICond::Sgt => ICond::Ugt,
            ICond::Sge => ICond::Uge,
            c => c,
        };
        match cond {
            ICond::Eq => (Rel::Eq, false),
            ICond::Ne => (Rel::Ne, false),
            ICond::Ult => (Rel::Ult, false),
            ICond::Ule => (Rel::Ule, false),
            ICond::Ugt => (Rel::Ult, true),
            ICond::Uge => (Rel::Ule, true),
            ICond::Slt => (Rel::Slt, false),
            ICond::Sle => (Rel::Sle, false),
            ICond::Sgt => (Rel::Slt, true),
            ICond::Sge => (Rel::Sle, true),
        }
    }

    /// Whether `x rel x` holds.
    fn reflexive(self) -> bool {
        matches!(self, Rel::Eq | Rel::Ule | Rel::Sle)
    }
}

/// A side of a fact: a value, or the bits of a constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Val(Value),
    Const(u64),
}

/// `a rel b` holds, both of type `ty`.
#[derive(Clone, Copy, Debug)]
struct Fact {
    a: Side,
    rel: Rel,
    b: Side,
    ty: Type,
}

/// The values a value may have, as two intervals that both hold: one in
/// the unsigned order, one in the signed order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    ulo: u64,
    uhi: u64,
    slo: i64,
    shi: i64,
}

/// The bits of a type, for the target being optimized for.
fn bits(ty: Type) -> u32 {
    64 - mask(ty).leading_zeros()
}

/// The bits of an integer read as signed.
fn sext(ty: Type, x: u64) -> i64 {
    let shift = 64 - bits(ty);
    ((x << shift) as i64) >> shift
}

fn smin(ty: Type) -> i64 {
    sext(ty, 1 << (bits(ty) - 1))
}

fn smax(ty: Type) -> i64 {
    (mask(ty) >> 1) as i64
}

impl Range {
    fn full(ty: Type) -> Range {
        Range { ulo: 0, uhi: mask(ty), slo: smin(ty), shi: smax(ty) }
    }

    fn exact(ty: Type, x: u64) -> Range {
        let x = x & mask(ty);
        Range { ulo: x, uhi: x, slo: sext(ty, x), shi: sext(ty, x) }
    }

    /// No value: the facts contradict each other.
    fn set_empty(&mut self) {
        self.ulo = 1;
        self.uhi = 0;
    }

    fn is_empty(&self) -> bool {
        self.ulo > self.uhi || self.slo > self.shi
    }

    fn unsigned(&mut self, lo: u64, hi: u64) {
        self.ulo = self.ulo.max(lo);
        self.uhi = self.uhi.min(hi);
    }

    fn signed(&mut self, lo: i64, hi: i64) {
        self.slo = self.slo.max(lo);
        self.shi = self.shi.min(hi);
    }

    fn meet(&mut self, o: &Range) {
        self.unsigned(o.ulo, o.uhi);
        self.signed(o.slo, o.shi);
    }

    /// Narrows each interval by the other, where the other lies on one
    /// side of the place where the orders differ.
    fn refine(&mut self, ty: Type) {
        for _ in 0..2 {
            if self.is_empty() {
                return;
            }
            if self.slo >= 0 {
                self.unsigned(self.slo as u64, self.shi as u64);
            } else if self.shi < 0 {
                self.unsigned(self.slo as u64 & mask(ty), self.shi as u64 & mask(ty));
            }
            if self.is_empty() {
                return;
            }
            if self.uhi <= smax(ty) as u64 {
                self.signed(self.ulo as i64, self.uhi as i64);
            } else if self.ulo > smax(ty) as u64 {
                self.signed(sext(ty, self.ulo), sext(ty, self.uhi));
            }
        }
    }

    /// The union of two ranges.
    fn join(&self, o: &Range) -> Range {
        Range { ulo: self.ulo.min(o.ulo), uhi: self.uhi.max(o.uhi), slo: self.slo.min(o.slo), shi: self.shi.max(o.shi) }
    }
}

/// `lo..=hi` computed without wrapping, as a range of `ty`: as it is when it
/// fits, moved by 2^bits when both ends went past the same end of the type
/// (every value wrapped once, in the same direction), none otherwise.
fn wrap_unsigned(ty: Type, lo: i128, hi: i128) -> Option<(u64, u64)> {
    let m = mask(ty) as i128;
    let span = m + 1;
    for shift in [0, -span, span] {
        let (l, h) = (lo + shift, hi + shift);
        if 0 <= l && h <= m {
            return Some((l as u64, h as u64));
        }
    }
    None
}

/// As [`wrap_unsigned`], in the signed order.
fn wrap_signed(ty: Type, lo: i128, hi: i128) -> Option<(i64, i64)> {
    let (min, max) = (smin(ty) as i128, smax(ty) as i128);
    let span = max - min + 1;
    for shift in [0, -span, span] {
        let (l, h) = (lo + shift, hi + shift);
        if min <= l && h <= max {
            return Some((l as i64, h as i64));
        }
    }
    None
}

/// Whether `a rel b` holds for every value of the ranges (`Some(true)`), for
/// none (`Some(false)`), or neither.
fn compare_ranges(rel: Rel, a: &Range, b: &Range) -> Option<bool> {
    let disjoint = a.uhi < b.ulo || b.uhi < a.ulo || a.shi < b.slo || b.shi < a.slo;
    let same = a.ulo == a.uhi && b.ulo == b.uhi && a.ulo == b.ulo;
    match rel {
        Rel::Eq | Rel::Ne if same => Some(rel == Rel::Eq),
        Rel::Eq | Rel::Ne if disjoint => Some(rel == Rel::Ne),
        Rel::Ult if a.uhi < b.ulo => Some(true),
        Rel::Ult if a.ulo >= b.uhi => Some(false),
        Rel::Ule if a.uhi <= b.ulo => Some(true),
        Rel::Ule if a.ulo > b.uhi => Some(false),
        Rel::Slt if a.shi < b.slo => Some(true),
        Rel::Slt if a.slo >= b.shi => Some(false),
        Rel::Sle if a.shi <= b.slo => Some(true),
        Rel::Sle if a.slo > b.shi => Some(false),
        _ => None,
    }
}

struct Pass<'f> {
    f: &'f Function,
    cfg: Cfg,
    dom: DomTree,
    /// The facts each block knows on entry, from the one edge into it.
    entry: Vec<Vec<Fact>>,
    /// The block of each placed instruction.
    block_of: Vec<Option<Block>>,
    /// The ranges the current question may still work out.
    budget: Cell<u32>,
}

impl<'f> Pass<'f> {
    fn new(f: &'f Function) -> Pass<'f> {
        let cfg = Cfg::new(f);
        let dom = DomTree::new(&cfg);
        let block_of = positions(f).into_iter().map(|p| p.map(|(b, _)| b)).collect();
        let mut p =
            Pass { f, cfg, dom, entry: vec![vec![]; f.blocks.len()], block_of, budget: Cell::new(RANGE_BUDGET) };
        for &s in &p.cfg.rpo {
            if s == f.entry() {
                continue;
            }
            if let [pred] = p.cfg.preds[s.index()] {
                let mut facts = vec![];
                p.edge_facts(pred, s, &mut facts);
                p.entry[s.index()] = facts;
            }
        }
        p
    }

    fn side(&self, v: Value) -> Side {
        match self.f.inst(v) {
            Inst::Iconst(x) => Side::Const(*x & mask(self.f.value_type(v))),
            _ => Side::Val(v),
        }
    }

    /// What the edge from `p` to `s` tells, when it is the only edge from
    /// `p` to `s`.
    fn edge_facts(&self, p: Block, s: Block, out: &mut Vec<Fact>) {
        match &self.f.block(p).term {
            Term::Br(c, t, e) if t != e => self.cond_facts(*c, s == *t, out, 0),
            Term::Switch(x, cases, default) => {
                let ty = self.f.value_type(*x);
                let to_s = cases.iter().filter(|c| c.1 == s).count() + (*default == s) as usize;
                if to_s != 1 {
                    return;
                }
                if *default == s && cases.len() <= MAX_SWITCH_CASES {
                    for &(k, _) in cases {
                        out.push(Fact { a: self.side(*x), rel: Rel::Ne, b: Side::Const(k & mask(ty)), ty });
                    }
                } else if let Some(&(k, _)) = cases.iter().find(|c| c.1 == s) {
                    out.push(Fact { a: self.side(*x), rel: Rel::Eq, b: Side::Const(k & mask(ty)), ty });
                }
            }
            _ => {}
        }
    }

    /// The facts of a condition `c` that is `truth` (non-zero when true).
    fn cond_facts(&self, c: Value, truth: bool, out: &mut Vec<Fact>, depth: u32) {
        let f = self.f;
        let Some(ty) = f.ty(c).filter(|t| t.is_int()) else { return };
        out.push(Fact { a: self.side(c), rel: if truth { Rel::Ne } else { Rel::Eq }, b: Side::Const(0), ty });
        if depth >= 4 {
            return;
        }
        match *f.inst(c) {
            Inst::Icmp(cond, a, b) => {
                let (rel, swap) = Rel::of(if truth { cond } else { cond.invert() }, f.value_type(a));
                let (a, b) = if swap { (b, a) } else { (a, b) };
                out.push(Fact { a: self.side(a), rel, b: self.side(b), ty: f.value_type(a) });
            }
            // Non-zero: so is each side. Zero: so is each side.
            Inst::Bin(BinOp::And, x, y, _) if truth => {
                self.cond_facts(x, true, out, depth + 1);
                self.cond_facts(y, true, out, depth + 1);
            }
            Inst::Bin(BinOp::Or, x, y, _) if !truth => {
                self.cond_facts(x, false, out, depth + 1);
                self.cond_facts(y, false, out, depth + 1);
            }
            // The negation of a comparison, which is 0 or 1.
            Inst::Bin(BinOp::Xor, x, one, _) | Inst::Bin(BinOp::Xor, one, x, _)
                if matches!(f.inst(one), Inst::Iconst(1)) && matches!(f.inst(x), Inst::Icmp(..)) =>
            {
                self.cond_facts(x, !truth, out, depth + 1)
            }
            _ => {}
        }
    }

    /// What is known in block `b`: the facts of its dominators (itself
    /// included), the nearest first.
    fn facts_at(&self, b: Block) -> Vec<Fact> {
        let mut out = vec![];
        let mut at = b;
        for _ in 0..MAX_DOMINATORS {
            out.extend_from_slice(&self.entry[at.index()]);
            if out.len() >= MAX_FACTS {
                out.truncate(MAX_FACTS);
                break;
            }
            match self.dom.idom[at.index()] {
                Some(d) if d != at => at = d,
                _ => break,
            }
        }
        out
    }

    /// Whether the definition of `v` is the same wherever `h` is: a
    /// constant, or a value of a block that strictly dominates `h`.
    fn above(&self, v: Value, h: Block) -> bool {
        matches!(self.f.inst(v), Inst::Iconst(_))
            || self.block_of[v.index()].is_some_and(|d| d != h && self.dom.dominates(d, h))
    }

    /// The range of `v` where `facts` hold.
    fn range(&self, v: Value, facts: &[Fact], depth: u32) -> Range {
        let ty = self.f.value_type(v);
        if let Side::Const(x) = self.side(v) {
            return Range::exact(ty, x);
        }
        let mut r = Range::full(ty);
        if self.budget.get() == 0 {
            return r;
        }
        self.budget.set(self.budget.get() - 1);
        if depth > 0 {
            r.meet(&self.inst_range(v, ty, facts, depth - 1));
        }
        for fact in facts.iter().filter(|x| x.ty == ty) {
            let (other, left) = if fact.a == Side::Val(v) {
                (fact.b, true)
            } else if fact.b == Side::Val(v) {
                (fact.a, false)
            } else {
                continue;
            };
            let o = match other {
                Side::Const(x) => Range::exact(ty, x),
                Side::Val(w) if depth > 0 && w != v => self.range(w, facts, depth - 1),
                Side::Val(_) => continue,
            };
            // An empty range of the other side: an empty one here.
            if o.is_empty() {
                return o;
            }
            match (fact.rel, left) {
                (Rel::Eq, _) => r.meet(&o),
                (Rel::Ne, _) if o.ulo == o.uhi => {
                    // The value of the other side is not one this side has:
                    // an end of a range that holds it moves past it.
                    if r.ulo == o.ulo {
                        match r.ulo.checked_add(1) {
                            Some(l) => r.ulo = l,
                            None => r.set_empty(),
                        }
                    } else if r.uhi == o.ulo {
                        match r.uhi.checked_sub(1) {
                            Some(h) => r.uhi = h,
                            None => r.set_empty(),
                        }
                    }
                    if r.slo == o.slo {
                        match r.slo.checked_add(1) {
                            Some(l) => r.slo = l,
                            None => r.set_empty(),
                        }
                    } else if r.shi == o.slo {
                        match r.shi.checked_sub(1) {
                            Some(h) => r.shi = h,
                            None => r.set_empty(),
                        }
                    }
                }
                (Rel::Ne, _) => {}
                (Rel::Ult, true) => match o.uhi.checked_sub(1) {
                    Some(h) => r.unsigned(0, h),
                    None => r.set_empty(),
                },
                (Rel::Ule, true) => r.unsigned(0, o.uhi),
                (Rel::Ult, false) => match o.ulo.checked_add(1).filter(|&l| l <= mask(ty)) {
                    Some(l) => r.unsigned(l, mask(ty)),
                    None => r.set_empty(),
                },
                (Rel::Ule, false) => r.unsigned(o.ulo, mask(ty)),
                (Rel::Slt, true) => match o.shi.checked_sub(1).filter(|&h| h >= smin(ty)) {
                    Some(h) => r.signed(smin(ty), h),
                    None => r.set_empty(),
                },
                (Rel::Sle, true) => r.signed(smin(ty), o.shi),
                (Rel::Slt, false) => match o.slo.checked_add(1).filter(|&l| l <= smax(ty)) {
                    Some(l) => r.signed(l, smax(ty)),
                    None => r.set_empty(),
                },
                (Rel::Sle, false) => r.signed(o.slo, smax(ty)),
            }
        }
        r.refine(ty);
        r
    }

    /// What the instruction of `v`, of type `ty`, can give, from the ranges
    /// of its operands.
    fn inst_range(&self, v: Value, ty: Type, facts: &[Fact], depth: u32) -> Range {
        let f = self.f;
        let mut r = Range::full(ty);
        let konst = |x: Value| match f.inst(x) {
            Inst::Iconst(k) => Some(*k & mask(f.value_type(x))),
            _ => None,
        };
        match *f.inst(v) {
            Inst::Icmp(..) => r.unsigned(0, 1),
            Inst::Cast(CastOp::Zext, x) => {
                let from = f.value_type(x);
                let rx = self.range(x, facts, depth);
                r.unsigned(rx.ulo.min(mask(from)), rx.uhi.min(mask(from)));
            }
            Inst::Cast(CastOp::Sext, x) => {
                let rx = self.range(x, facts, depth);
                r.signed(rx.slo, rx.shi);
            }
            Inst::Cast(CastOp::Trunc, x) => {
                let rx = self.range(x, facts, depth);
                if rx.uhi <= mask(ty) {
                    r.unsigned(rx.ulo, rx.uhi);
                }
            }
            Inst::Cast(CastOp::Bitcast, x) if f.value_type(x).is_int() && bits(f.value_type(x)) == bits(ty) => {
                r = self.range(x, facts, depth);
            }
            Inst::Bin(BinOp::And, x, y, _) => {
                let (rx, ry) = (self.range(x, facts, depth), self.range(y, facts, depth));
                r.unsigned(0, rx.uhi.min(ry.uhi));
            }
            // No bit above the highest that a side may have.
            Inst::Bin(op @ (BinOp::Or | BinOp::Xor), x, y, _) => {
                let (rx, ry) = (self.range(x, facts, depth), self.range(y, facts, depth));
                let high = rx.uhi | ry.uhi;
                let least = if op == BinOp::Or { rx.ulo.max(ry.ulo) } else { 0 };
                r.unsigned(least, u64::MAX.checked_shr(high.leading_zeros()).unwrap_or(0));
            }
            // What is known here may not be of the values on the ways in.
            Inst::Phi(ref entries) if entries.len() <= MAX_PHI => {
                let mut of = entries.iter().map(|e| self.range(e.1, &[], depth));
                if let Some(first) = of.next() {
                    r = of.fold(first, |r, o| r.join(&o));
                }
            }
            Inst::Bin(BinOp::URem, x, y, _) if konst(y).is_some_and(|k| k != 0) => {
                let rx = self.range(x, facts, depth);
                r.unsigned(0, rx.uhi.min(konst(y).unwrap_or(1) - 1));
            }
            Inst::Bin(BinOp::UDiv, x, y, _) if konst(y).is_some_and(|k| k != 0) => {
                let k = konst(y).unwrap_or(1);
                let rx = self.range(x, facts, depth);
                r.unsigned(rx.ulo / k, rx.uhi / k);
            }
            Inst::Bin(BinOp::LShr, x, y, _) if konst(y).is_some_and(|k| k < bits(ty) as u64) => {
                let k = konst(y).unwrap_or(0);
                let rx = self.range(x, facts, depth);
                r.unsigned(rx.ulo >> k, rx.uhi >> k);
            }
            Inst::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul), x, y, wrap) => {
                let (a, b) = (self.range(x, facts, depth), self.range(y, facts, depth));
                if a.is_empty() || b.is_empty() {
                    return a;
                }
                // An operation that promises not to wrap gives the exact
                // result: within the bounds of the operands' ranges, and
                // within the numbers of its type.
                let exact = |lo: (i128, i128), hi: (i128, i128), signed: bool| {
                    let corners = match op {
                        BinOp::Add => [lo.0 + lo.1, hi.0 + hi.1, lo.0 + lo.1, hi.0 + hi.1],
                        BinOp::Sub => [lo.0 - hi.1, hi.0 - lo.1, lo.0 - hi.1, hi.0 - lo.1],
                        _ => [
                            lo.0.saturating_mul(lo.1),
                            lo.0.saturating_mul(hi.1),
                            hi.0.saturating_mul(lo.1),
                            hi.0.saturating_mul(hi.1),
                        ],
                    };
                    let (min, max) = if signed { (smin(ty) as i128, smax(ty) as i128) } else { (0, mask(ty) as i128) };
                    let l = corners.iter().copied().min().unwrap_or(min).max(min);
                    let h = corners.iter().copied().max().unwrap_or(max).min(max);
                    (l, h)
                };
                if wrap.nsw() {
                    let (l, h) = exact((a.slo as i128, b.slo as i128), (a.shi as i128, b.shi as i128), true);
                    r.signed(l as i64, h as i64);
                }
                if wrap.nuw() {
                    let (l, h) = exact((a.ulo as i128, b.ulo as i128), (a.uhi as i128, b.uhi as i128), false);
                    r.unsigned(l as u64, h as u64);
                }
                let (ul, uh, sl, sh) = match op {
                    BinOp::Add => (
                        a.ulo as i128 + b.ulo as i128,
                        a.uhi as i128 + b.uhi as i128,
                        a.slo as i128 + b.slo as i128,
                        a.shi as i128 + b.shi as i128,
                    ),
                    BinOp::Sub => (
                        a.ulo as i128 - b.uhi as i128,
                        a.uhi as i128 - b.ulo as i128,
                        a.slo as i128 - b.shi as i128,
                        a.shi as i128 - b.slo as i128,
                    ),
                    _ => {
                        // In the unsigned order, when the largest product
                        // does not wrap.
                        let (ul, uh) = (a.ulo as u128 * b.ulo as u128, a.uhi as u128 * b.uhi as u128);
                        if uh <= mask(ty) as u128 {
                            r.unsigned(ul as u64, uh as u64);
                        }
                        return r;
                    }
                };
                if let Some((l, h)) = wrap_unsigned(ty, ul, uh) {
                    r.unsigned(l, h);
                }
                if let Some((l, h)) = wrap_signed(ty, sl, sh) {
                    r.signed(l, h);
                }
            }
            Inst::Select(_, x, y) => {
                r = self.range(x, facts, depth).join(&self.range(y, facts, depth));
            }
            _ => {}
        }
        r
    }

    /// Whether a chain of at most two facts of type `ty` says `x <= y` (or
    /// `x < y` when it says `strict`), in the signed order or not:
    /// `Some(strict)`.
    fn ordered(&self, facts: &[Fact], ty: Type, x: Side, y: Side, signed: bool) -> Option<bool> {
        let (lt, le) = if signed { (Rel::Slt, Rel::Sle) } else { (Rel::Ult, Rel::Ule) };
        // The steps up from a side: (to, strict).
        let steps = |from: Side| {
            facts.iter().filter(move |fact| fact.ty == ty).filter_map(move |fact| {
                if fact.rel == Rel::Eq {
                    if fact.a == from {
                        return Some((fact.b, false));
                    }
                    if fact.b == from {
                        return Some((fact.a, false));
                    }
                    return None;
                }
                (fact.a == from && (fact.rel == lt || fact.rel == le)).then_some((fact.b, fact.rel == lt))
            })
        };
        let mut best: Option<bool> = None;
        for (mid, s1) in steps(x) {
            if mid == y {
                best = Some(best.unwrap_or(false) | s1);
                continue;
            }
            for (to, s2) in steps(mid) {
                if to == y {
                    best = Some(best.unwrap_or(false) | s1 | s2);
                }
            }
        }
        best
    }

    /// Whether the facts, as they are written, decide `x rel y` of type
    /// `ty`.
    fn written(&self, facts: &[Fact], ty: Type, rel: Rel, x: Side, y: Side) -> Option<bool> {
        let order = |signed: bool| (self.ordered(facts, ty, x, y, signed), self.ordered(facts, ty, y, x, signed));
        let same = |f: &&Fact| f.ty == ty && (f.a == x && f.b == y || f.a == y && f.b == x);
        match rel {
            Rel::Ult | Rel::Slt => match order(rel == Rel::Slt) {
                (Some(true), _) => Some(true),
                (_, Some(_)) => Some(false),
                _ => None,
            },
            Rel::Ule | Rel::Sle => match order(rel == Rel::Sle) {
                (Some(_), _) => Some(true),
                (_, Some(true)) => Some(false),
                _ => None,
            },
            Rel::Eq | Rel::Ne => {
                let strict = |s: bool| matches!(order(s), (Some(true), _) | (_, Some(true)));
                let ne = facts.iter().filter(same).any(|f| f.rel == Rel::Ne) || strict(false) || strict(true);
                let eq = facts.iter().filter(same).any(|f| f.rel == Rel::Eq);
                match (eq, ne) {
                    (true, false) => Some(rel == Rel::Eq),
                    (false, true) => Some(rel == Rel::Ne),
                    _ => None,
                }
            }
        }
    }

    /// `s` as a value (or a constant) plus a constant, exactly, in the
    /// signed order or not: through the additions and subtractions of a
    /// constant that promise not to wrap in that order (`nsw` for the
    /// signed one, `nuw` for the other), which then compute the exact sum.
    fn offset(&self, s: Side, signed: bool) -> (Side, i128) {
        let f = self.f;
        let (mut cur, mut off) = (s, 0i128);
        for _ in 0..OFFSET_DEPTH {
            let Side::Val(v) = cur else { break };
            let ty = f.value_type(v);
            let k = |x: Value| match self.side(x) {
                Side::Const(c) => Some(if signed { sext(ty, c) as i128 } else { c as i128 }),
                Side::Val(_) => None,
            };
            let keeps = |w: Wrap| if signed { w.nsw() } else { w.nuw() };
            let (next, d) = match *f.inst(v) {
                Inst::Bin(BinOp::Add, a, b, w) if keeps(w) => match (k(a), k(b)) {
                    (_, Some(c)) => (a, c),
                    (Some(c), _) => (b, c),
                    _ => break,
                },
                Inst::Bin(BinOp::Sub, a, b, w) if keeps(w) => match k(b) {
                    Some(c) => (a, -c),
                    None => break,
                },
                _ => break,
            };
            cur = self.side(next);
            off += d;
        }
        (cur, off)
    }

    /// Whether the facts decide `x rel y` of type `ty` once each side is
    /// read as a value plus a constant ([`Pass::offset`]): with `i + 1` an
    /// `add nsw`, `i < n` says `i + 1 <= n`, `i < n - 1` (a `sub nsw`)
    /// says `i + 1 < n`, and `i + 2 < n` says `i < n`. Of the difference
    /// of the two values, each fact on the same two gives a bound (or one
    /// value it is not), all of them exact sums in the integers.
    fn by_offsets(&self, facts: &[Fact], ty: Type, rel: Rel, x: Side, y: Side) -> Option<bool> {
        let orders: &[bool] = match rel {
            Rel::Slt | Rel::Sle => &[true],
            Rel::Ult | Rel::Ule => &[false],
            Rel::Eq | Rel::Ne => &[true, false],
        };
        for &signed in orders {
            let (rx, ox) = self.offset(x, signed);
            let (ry, oy) = self.offset(y, signed);
            let num = |s: Side| match s {
                Side::Const(c) => Some(if signed { sext(ty, c) as i128 } else { c as i128 }),
                Side::Val(_) => None,
            };
            // The bounds of `rx - ry`, and the values it is not.
            let (mut lo, mut hi) = (i128::MIN, i128::MAX);
            let mut not = vec![];
            if rx == ry {
                (lo, hi) = (0, 0);
            } else if let (Some(a), Some(b)) = (num(rx), num(ry)) {
                (lo, hi) = (a - b, a - b);
            } else {
                for fact in facts.iter().filter(|fact| fact.ty == ty) {
                    let order = match fact.rel {
                        Rel::Slt | Rel::Sle => Some(true),
                        Rel::Ult | Rel::Ule => Some(false),
                        Rel::Eq | Rel::Ne => None,
                    };
                    if order.is_some_and(|o| o != signed) {
                        continue;
                    }
                    // `ra + oa rel rb + ob`: `ra - rb rel ob - oa`.
                    let (ra, oa) = self.offset(fact.a, signed);
                    let (rb, ob) = self.offset(fact.b, signed);
                    let k = ob - oa;
                    // `rx - ry` is `ra - rb`, or its opposite.
                    let same = if (ra, rb) == (rx, ry) {
                        true
                    } else if (ra, rb) == (ry, rx) {
                        false
                    } else {
                        continue;
                    };
                    match (fact.rel, same) {
                        (Rel::Slt | Rel::Ult, true) => hi = hi.min(k - 1),
                        (Rel::Sle | Rel::Ule, true) => hi = hi.min(k),
                        (Rel::Slt | Rel::Ult, false) => lo = lo.max(1 - k),
                        (Rel::Sle | Rel::Ule, false) => lo = lo.max(-k),
                        (Rel::Eq, _) => {
                            let d = if same { k } else { -k };
                            (lo, hi) = (lo.max(d), hi.min(d));
                        }
                        (Rel::Ne, _) => not.push(if same { k } else { -k }),
                    }
                }
            }
            // Facts that contradict each other: a place never reached.
            if lo > hi {
                return None;
            }
            // `x rel y` is `rx - ry rel q`.
            let q = oy - ox;
            let known = match rel {
                Rel::Slt | Rel::Ult if hi < q => Some(true),
                Rel::Slt | Rel::Ult if lo >= q => Some(false),
                Rel::Sle | Rel::Ule if hi <= q => Some(true),
                Rel::Sle | Rel::Ule if lo > q => Some(false),
                Rel::Eq | Rel::Ne if lo == q && hi == q => Some(rel == Rel::Eq),
                Rel::Eq | Rel::Ne if q < lo || q > hi || not.contains(&q) => Some(rel == Rel::Ne),
                _ => None,
            };
            if known.is_some() {
                return known;
            }
        }
        None
    }

    /// Whether `a cond b` is decided where `facts` hold, `a` and `b` being
    /// read as they are there.
    fn decide(&self, facts: &[Fact], cond: ICond, a: Value, b: Value) -> Option<bool> {
        let (rel, swap) = Rel::of(cond, self.f.value_type(a));
        let (a, b) = if swap { (b, a) } else { (a, b) };
        if a == b {
            return Some(rel.reflexive());
        }
        let ty = self.f.value_type(a);
        let (x, y) = (self.side(a), self.side(b));
        if let Some(known) = self.written(facts, ty, rel, x, y) {
            return Some(known);
        }
        if let Some(known) = self.by_offsets(facts, ty, rel, x, y) {
            return Some(known);
        }
        self.budget.set(RANGE_BUDGET);
        let (ra, rb) = (self.range(a, facts, RANGE_DEPTH), self.range(b, facts, RANGE_DEPTH));
        // Facts that contradict each other: a place never reached, left alone.
        if ra.is_empty() || rb.is_empty() {
            return None;
        }
        if let Some(known) = compare_ranges(rel, &ra, &rb) {
            return Some(known);
        }
        // Between values of the upper half of neither order, the signed
        // order is the unsigned one.
        let other = match rel {
            Rel::Ult => Rel::Slt,
            Rel::Ule => Rel::Sle,
            Rel::Slt => Rel::Ult,
            Rel::Sle => Rel::Ule,
            Rel::Eq | Rel::Ne => return None,
        };
        if ra.slo >= 0 && rb.slo >= 0 && ra.uhi <= smax(ty) as u64 && rb.uhi <= smax(ty) as u64 {
            return self.written(facts, ty, other, x, y);
        }
        None
    }

    /// Whether `x` is the constant `k` where `facts` hold.
    fn is_case(&self, facts: &[Fact], x: Value, k: u64) -> Option<bool> {
        let ty = self.f.value_type(x);
        if let Side::Const(x) = self.side(x) {
            return Some(x == k);
        }
        if let Some(known) = self.written(facts, ty, Rel::Eq, self.side(x), Side::Const(k)) {
            return Some(known);
        }
        self.budget.set(RANGE_BUDGET);
        let r = self.range(x, facts, RANGE_DEPTH);
        if r.is_empty() { None } else { compare_ranges(Rel::Eq, &r, &Range::exact(ty, k)) }
    }

    /// The cases of a `switch` on `x` in block `b` that it cannot take, or
    /// the one it takes: what is known in the block says it, or, of a phi,
    /// what is known along every edge into the block of the phi.
    fn cases(&self, b: Block, x: Value, cases: &[(u64, Block)]) -> Vec<Option<bool>> {
        let mask = mask(self.f.value_type(x));
        let facts = self.facts_at(b);
        let mut known: Vec<Option<bool>> = cases.iter().map(|c| self.is_case(&facts, x, c.0 & mask)).collect();
        let (Inst::Phi(entries), Some(h)) = (self.f.inst(x), self.block_of[x.index()]) else { return known };
        if known.iter().all(|k| k.is_some()) || !self.dom.dominates(h, b) {
            return known;
        }
        let mut preds = self.cfg.live_preds(h);
        preds.dedup();
        let mut along: Vec<Vec<Option<bool>>> = vec![];
        for p in preds {
            let Some(&(_, x)) = entries.iter().find(|e| e.0 == p) else { return known };
            let mut facts = vec![];
            if self.cfg.preds[h.index()].iter().filter(|&&q| q == p).count() == 1 {
                self.edge_facts(p, h, &mut facts);
            }
            facts.extend(self.facts_at(p));
            along.push(cases.iter().map(|c| self.is_case(&facts, x, c.0 & mask)).collect());
        }
        for (i, known) in known.iter_mut().enumerate().filter(|(_, k)| k.is_none()) {
            let first = along.first().and_then(|a| a[i]);
            *known = first.filter(|_| along.iter().all(|a| a[i] == first));
        }
        known
    }

    /// Whether the `icmp` `v` of block `b` is decided along every edge into
    /// the block of a phi it reads, which dominates `b`.
    fn decide_by_edges(&self, b: Block, cond: ICond, x: Value, y: Value) -> Option<bool> {
        let f = self.f;
        let phi_block = |v: Value| match f.inst(v) {
            Inst::Phi(_) => self.block_of[v.index()],
            _ => None,
        };
        let h = phi_block(x).or_else(|| phi_block(y))?;
        if h == f.entry() || !self.dom.dominates(h, b) {
            return None;
        }
        // Each side: a phi of `h`, or the same value on every edge.
        for v in [x, y] {
            if phi_block(v) != Some(h) && !self.above(v, h) {
                return None;
            }
        }
        let incoming = |v: Value, p: Block| match f.inst(v) {
            Inst::Phi(entries) if phi_block(v) == Some(h) => entries.iter().find(|e| e.0 == p).map(|e| e.1),
            _ => Some(v),
        };
        let mut preds = self.cfg.live_preds(h);
        preds.dedup();
        let mut answer = None;
        for p in preds {
            let mut facts = vec![];
            // An edge counted twice (`br c, h, h`) tells nothing.
            if self.cfg.preds[h.index()].iter().filter(|&&q| q == p).count() == 1 {
                self.edge_facts(p, h, &mut facts);
            }
            facts.extend(self.facts_at(p));
            let (xe, ye) = (incoming(x, p)?, incoming(y, p)?);
            let d = self.decide(&facts, cond, xe, ye)?;
            if answer.is_some_and(|a| a != d) {
                return None;
            }
            answer = Some(d);
        }
        answer
    }
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    if f.blocks.is_empty() {
        return false;
    }
    let (decided, branches, switches) = {
        let p = Pass::new(f);
        let mut decided: Vec<(Value, bool)> = vec![];
        let mut branches: Vec<(Block, bool)> = vec![];
        let mut switches: Vec<(Block, Vec<Option<bool>>)> = vec![];
        let uses = f.use_counts();
        for &b in &p.cfg.rpo {
            let data = f.block(b);
            let has_icmp = data.insts.iter().any(|&v| matches!(f.inst(v), Inst::Icmp(..)) && uses[v.index()] > 0);
            let br = match data.term {
                Term::Br(c, t, e) if t != e => Some(c),
                _ => None,
            };
            if let Term::Switch(x, cases, _) = &data.term
                && cases.len() <= MAX_SWITCH_CASES
            {
                let known = p.cases(b, *x, cases);
                if known.iter().any(|k| k.is_some()) {
                    switches.push((b, known));
                }
            }
            if !has_icmp && br.is_none() {
                continue;
            }
            let facts = p.facts_at(b);
            let mut here: HashMap<Value, bool> = HashMap::new();
            for &v in &data.insts {
                let Inst::Icmp(cond, x, y) = *f.inst(v) else { continue };
                // Unread, or of two constants, which the folder takes.
                if uses[v.index()] == 0 || matches!(f.inst(x), Inst::Iconst(_)) && matches!(f.inst(y), Inst::Iconst(_))
                {
                    continue;
                }
                let d = p.decide(&facts, cond, x, y).or_else(|| p.decide_by_edges(b, cond, x, y));
                if let Some(d) = d {
                    decided.push((v, d));
                    here.insert(v, d);
                }
            }
            // A branch on a condition that the block already knows.
            if let Some(c) = br {
                let known = here.get(&c).copied().or_else(|| {
                    let ty = f.ty(c)?;
                    let zero = Side::Const(0);
                    facts.iter().filter(|x| x.ty == ty && (x.a == Side::Val(c) && x.b == zero)).find_map(|x| {
                        match x.rel {
                            Rel::Ne => Some(true),
                            Rel::Eq => Some(false),
                            _ => None,
                        }
                    })
                });
                let known = known.or_else(|| match *f.inst(c) {
                    Inst::Icmp(cond, x, y) => p.decide(&facts, cond, x, y),
                    _ => None,
                });
                if let Some(k) = known {
                    branches.push((b, k));
                }
            }
        }
        (decided, branches, switches)
    };
    if decided.is_empty() && branches.is_empty() && switches.is_empty() {
        return false;
    }
    let mut pool = ConstPool::default();
    let mut rep = Replacements::new(f);
    for &(v, d) in &decided {
        let ty = f.value_type(v);
        let k = pool.int(f, ty, d as u64);
        rep.set(v, k);
    }
    pool.finish(f);
    rep.apply(f);
    for (b, k) in branches {
        let Term::Br(_, t, e) = f.block(b).term else { continue };
        let (to, gone) = if k { (t, e) } else { (e, t) };
        f.block_mut(b).term = Term::Jump(to);
        drop_phi_entries_if_no_edge(f, gone, b);
    }
    for (b, known) in switches {
        let Term::Switch(x, mut cases, default) = f.block(b).term.clone() else { continue };
        let gone: Vec<Block> = f.block(b).term.successors();
        let taken = known.iter().position(|k| *k == Some(true)).map(|i| cases[i].1);
        let mut kept = known.iter().map(|k| k.is_none());
        cases.retain(|_| kept.next() == Some(true));
        f.block_mut(b).term = match taken {
            Some(to) => Term::Jump(to),
            None if cases.is_empty() => Term::Jump(default),
            None => Term::Switch(x, cases, default),
        };
        for s in gone {
            drop_phi_entries_if_no_edge(f, s, b);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, interp, parse, verify};

    /// The function of `text` before and after the pass, checked.
    fn pass(text: &str) -> (Function, Function) {
        let before = parse::function(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        verify::function(&before).unwrap();
        let mut after = before.clone();
        run(&mut after);
        verify::function(&after).unwrap_or_else(|e| panic!("{e}\n{after}"));
        (before, after)
    }

    /// A module of one function.
    fn alone(f: &Function) -> Module {
        let mut m = Module::default();
        m.functions.push(f.clone());
        m
    }

    /// What a run of the function of `m` gives: its result, or whether it
    /// stopped on a trap (`Err(true)`) or for another reason (out of fuel:
    /// `Err(false)`).
    fn outcome(m: &Module, args: &[u64]) -> Result<i64, bool> {
        let name = &m.functions[0].name;
        interp::run(m, name, args, 4_000).map(|o| o.code).map_err(|e| e.message.contains("trap"))
    }

    /// `before` and `after` do the same on each list of arguments.
    fn same(before: &Function, after: &Function, args: impl IntoIterator<Item = Vec<u64>>) {
        let (b, a) = (alone(before), alone(after));
        for args in args {
            assert_eq!(outcome(&b, &args), outcome(&a, &args), "{args:?}\n{after}");
        }
    }

    /// Whether the comparison `v` is still read.
    fn read(f: &Function, v: u32) -> bool {
        f.use_counts()[v as usize] > 0
    }

    /// Bytes across the range with bytes near the ends of both orders.
    fn pairs() -> impl Iterator<Item = Vec<u64>> {
        let near = [0u64, 1, 2, 3, 100, 126, 127, 128, 129, 130, 200, 253, 254, 255];
        (0..256u64)
            .step_by(7)
            .chain(near)
            .flat_map(move |a| near.into_iter().flat_map(move |b| [vec![a, b], vec![b, a]]))
    }

    /// A `switch` loses the cases that what is known excludes, by a branch
    /// before it, by the ways into the block of a phi, by the highest bit of
    /// an `or` and of an `xor`: what is left does the same.
    #[test]
    fn cases_that_are_excluded() {
        let cases = |f: &Function| -> usize {
            let of = |b: &ryvex_ir::BlockData| if let Term::Switch(_, cases, _) = &b.term { cases.len() } else { 0 };
            f.blocks.iter().map(of).sum()
        };
        let last = "b4: v20:i8 = iconst 20 ret v20 b5: v21:i8 = iconst 21 ret v21 b6: v22:i8 = iconst 22 ret v22 \
                    b7: v23:i8 = iconst 23 ret v23";
        let texts = [
            // Below 10: neither 10 nor 200.
            (
                "b0: v0:i8 = param 0 v1:i8 = param 1 v2:i8 = iconst 10 v3:i8 = icmp ult v0, v2 br v3, b1, b4 \
              b1: switch v0, [1: b6, 10: b7, 200: b4], b5 b2: jump b3 b3: ret v0",
                1,
            ),
            // 1 or 2, on the two ways in.
            (
                "b0: v0:i8 = param 0 v1:i8 = param 1 v2:i8 = iconst 1 v3:i8 = iconst 2 br v0, b1, b2 b1: jump b3 \
              b2: jump b3 b3: v4:i8 = phi [b1: v2], [b2: v3] switch v4, [1: b6, 2: b7, 3: b4], b5",
                2,
            ),
            // Two bits of `or` and of `xor`.
            (
                "b0: v0:i8 = param 0 v1:i8 = param 1 v2:i8 = iconst 1 v3:i8 = iconst 2 v4:i8 = and v0, v2 \
              v5:i8 = and v1, v3 v6:i8 = or v4, v5 switch v6, [1: b6, 3: b7, 4: b4], b5 b1: jump b2 b2: jump b3 b3: ret v0",
                2,
            ),
            (
                "b0: v0:i8 = param 0 v1:i8 = param 1 v2:i8 = iconst 3 v3:i8 = iconst 2 v4:i8 = and v0, v2 \
              v5:i8 = and v1, v3 v6:i8 = xor v4, v5 switch v6, [0: b6, 3: b7, 9: b4], b5 b1: jump b2 b2: jump b3 b3: ret v0",
                2,
            ),
        ];
        for (text, left) in texts {
            let (before, after) = pass(&format!("fn @f(i8, i8) -> i8 {{ {text} {last} }}"));
            assert_eq!((cases(&before), cases(&after)), (3, left), "{after}");
            same(&before, &after, pairs());
        }
    }

    /// The sieve's inner loop once rotated, on bytes: the guard and the
    /// latch test `j < n`, so the check at the top of the loop is always
    /// true there, also when `j += step` wraps.
    const WALK: &str = "fn @walk(i8, i8, i8) -> i8 {
b0:
  v0:i8 = param 0
  v1:i8 = param 1
  v2:i8 = param 2
  v3:i8 = iconst 0
  v4:i8 = iconst 1
  v5:i8 = icmp ult v0, v1
  br v5, b1, b4
b1:
  v6:i8 = phi [b0: v0], [b2: v9]
  v7:i8 = phi [b0: v3], [b2: v10]
  v8:i8 = icmp ult v6, v1
  br v8, b2, b3
b2:
  v9:i8 = add v6, v2
  v10:i8 = add v7, v4
  v11:i8 = icmp ult v9, v1
  br v11, b1, b4
b3:
  trap
b4:
  v12:i8 = phi [b0: v3], [b2: v10]
  ret v12
}";

    fn walks() -> impl Iterator<Item = Vec<u64>> {
        (0..256u64).step_by(9).chain([254, 255]).flat_map(|j| {
            [0u64, 1, 2, 100, 200, 254, 255]
                .into_iter()
                .flat_map(move |n| [1u64, 3, 100, 128, 200, 255].into_iter().map(move |s| vec![j, n, s]))
        })
    }

    #[test]
    fn the_check_of_a_rotated_loop() {
        let (before, after) = pass(WALK);
        assert!(!read(&after, 8), "{after}");
        assert_eq!(after.block(Block(1)).term, Term::Jump(Block(2)), "{after}");
        same(&before, &after, walks());
        // Nothing more to do.
        let mut again = after.clone();
        crate::dce::run(&mut again);
        assert!(!run(&mut again), "{again}");
    }

    /// A latch or a guard that tests `j <= n`, a check against another
    /// bound, a guard in the signed order: the check stays.
    #[test]
    fn checks_that_stay() {
        for text in [
            WALK.replace("v11:i8 = icmp ult v9, v1", "v11:i8 = icmp ule v9, v1"),
            WALK.replace("v8:i8 = icmp ult v6, v1", "v8:i8 = icmp ult v6, v2"),
            WALK.replace("v5:i8 = icmp ult v0, v1", "v5:i8 = icmp ule v0, v1"),
            WALK.replace("v5:i8 = icmp ult v0, v1", "v5:i8 = icmp slt v0, v1"),
        ] {
            let (before, after) = pass(&text);
            assert!(read(&after, 8), "{after}");
            assert!(matches!(after.block(Block(1)).term, Term::Br(Value(8), ..)), "{after}");
            same(&before, &after, walks());
        }
    }

    /// `i < n - 1` says nothing of `i + 1 < n`: with `n` = 0, `n - 1` is the
    /// largest byte, and `i + 1` reaches it.
    #[test]
    fn a_bound_that_wraps() {
        let text = "fn @next(i8, i8) -> i8 {
b0:
  v0:i8 = param 0
  v1:i8 = param 1
  v2:i8 = iconst 1
  v3:i8 = sub v1, v2
  v4:i8 = icmp ult v0, v3
  br v4, b1, b3
b1:
  v5:i8 = add v0, v2
  v6:i8 = icmp ult v5, v1
  br v6, b2, b4
b2:
  ret v5
b3:
  ret v2
b4:
  trap
}";
        let (before, after) = pass(text);
        assert!(read(&after, 6), "{after}");
        same(&before, &after, pairs());
        assert_eq!(outcome(&alone(&after), &[254, 0]), Err(true));
    }

    /// The same with arithmetic that promises not to wrap: `i < n - 1`
    /// (`sub nsw`) says `i + 1 < n` (`add nsw`) in the signed order, as
    /// `nuw` does in the unsigned one; `i < n` says `i + 1 <= n` and `i + 1
    /// != n + 1`, and `i + 2 < n` says `i < n`. The arguments that break a
    /// promise are left out: the result has no meaning there.
    #[test]
    fn sums_that_promise_not_to_wrap() {
        let text = |flag: &str, lt: &str, le: &str| {
            format!(
                "fn @next(i8, i8) -> i8 {{
b0:
  v0:i8 = param 0
  v1:i8 = param 1
  v2:i8 = iconst 1
  v12:i8 = iconst 2
  v13:i8 = add {flag} v0, v12
  v14:i8 = icmp {lt} v13, v1
  br v14, b5, b6
b1:
  v5:i8 = add {flag} v0, v2
  v6:i8 = icmp {lt} v5, v1
  v7:i8 = icmp {le} v5, v3
  v8:i8 = add {flag} v1, v2
  v9:i8 = icmp ne v5, v8
  v10:i8 = and v7, v9
  v11:i8 = and v6, v10
  br v11, b2, b4
b2:
  ret v5
b3:
  ret v2
b4:
  trap
b5:
  v15:i8 = icmp {lt} v0, v1
  ret v15
b6:
  v3:i8 = sub {flag} v1, v2
  v4:i8 = icmp {lt} v0, v3
  br v4, b1, b3
}}"
            )
        };
        for (flag, lt, le, signed) in [("nsw", "slt", "sle", true), ("nuw", "ult", "ule", false)] {
            let (before, after) = pass(&text(flag, lt, le));
            for v in [6, 7, 9, 15] {
                assert!(!read(&after, v), "{flag} v{v}\n{after}");
            }
            let keeps = |x: u64, d: i64| {
                if signed {
                    (-128..=127).contains(&(x as u8 as i8 as i64 + d))
                } else {
                    (0..=255).contains(&(x as i64 + d))
                }
            };
            let args = pairs().filter(|a| keeps(a[0], 2) && keeps(a[1], 1) && keeps(a[1], -1));
            same(&before, &after, args);
        }
        // Without the promises, nothing of it.
        let (_, after) = pass(&text("", "slt", "sle"));
        for v in [6, 7, 9, 15] {
            assert!(read(&after, v), "v{v}\n{after}");
        }
    }

    /// Ranges near the largest byte: `x < 200` gives `x + 50 < 250`, but
    /// not `x + 100 < 255` (199 + 100 wraps to 43, 155 + 100 is 255);
    /// `100 <= x < 200` gives `x + 156 < 100`, every sum wrapping once.
    #[test]
    fn sums_near_the_largest_value() {
        let text = "fn @wrap(i8) -> i8 {
b0:
  v0:i8 = param 0
  v1:i8 = iconst 200
  v2:i8 = icmp ult v0, v1
  br v2, b1, b3
b1:
  v3:i8 = iconst 50
  v4:i8 = add v0, v3
  v5:i8 = iconst 250
  v6:i8 = icmp ult v4, v5
  v7:i8 = iconst 100
  v8:i8 = add v0, v7
  v9:i8 = iconst 255
  v10:i8 = icmp ult v8, v9
  v11:i8 = add v6, v10
  v12:i8 = icmp uge v0, v7
  br v12, b2, b4
b2:
  v13:i8 = iconst 156
  v14:i8 = add v0, v13
  v15:i8 = icmp ult v14, v7
  v16:i8 = add v11, v15
  ret v16
b3:
  ret v0
b4:
  ret v11
}";
        let (before, after) = pass(text);
        assert!(!read(&after, 6) && read(&after, 10) && !read(&after, 15), "{after}");
        same(&before, &after, (0..256).map(|x| vec![x]));
    }

    /// A bound that changes in the loop: `i < n` says nothing of
    /// `i < n - 2`, but holds until the loop moves on.
    #[test]
    fn a_bound_that_changes() {
        let text = "fn @shrink(i8) -> i8 {
b0:
  v0:i8 = param 0
  v1:i8 = iconst 0
  v2:i8 = iconst 1
  v3:i8 = iconst 2
  jump b1
b1:
  v4:i8 = phi [b0: v1], [b6: v8]
  v5:i8 = phi [b0: v0], [b6: v7]
  v6:i8 = icmp ult v4, v5
  br v6, b2, b5
b2:
  v7:i8 = sub v5, v3
  v9:i8 = icmp ult v4, v7
  br v9, b3, b4
b3:
  v10:i8 = icmp ult v4, v5
  br v10, b6, b4
b6:
  v8:i8 = add v4, v2
  jump b1
b4:
  trap
b5:
  ret v4
}";
        let (before, after) = pass(text);
        assert!(read(&after, 9), "{after}");
        assert!(!read(&after, 10), "{after}");
        assert_eq!(after.block(Block(3)).term, Term::Jump(Block(6)));
        same(&before, &after, (0..256).map(|x| vec![x]));
    }

    /// `i < n` signed says nothing of `i < n` unsigned (`i` = -1); with
    /// `i >= 0` it does, both being in the lower half of both orders.
    #[test]
    fn signed_and_unsigned() {
        let text = "fn @mix(i8, i8) -> i8 {
b0:
  v0:i8 = param 0
  v1:i8 = param 1
  v2:i8 = iconst 0
  v3:i8 = icmp slt v0, v1
  br v3, b1, b4
b1:
  v4:i8 = icmp ult v0, v1
  v5:i8 = icmp sge v0, v2
  br v5, b2, b3
b2:
  v6:i8 = icmp ult v0, v1
  v7:i8 = icmp ule v1, v0
  v8:i8 = add v6, v7
  v9:i8 = add v8, v4
  ret v9
b3:
  ret v4
b4:
  ret v2
}";
        let (before, after) = pass(text);
        assert!(read(&after, 4), "{after}");
        assert!(!read(&after, 6) && !read(&after, 7), "{after}");
        same(&before, &after, pairs());
    }

    /// What a `switch` and an `and` of conditions tell.
    #[test]
    fn switches_and_conjunctions() {
        let text = "fn @pick(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 3
  v3:i64 = iconst 10
  switch v0, [3: b1, 4: b2], b3
b1:
  v4:i8 = icmp eq v0, v2
  v5:i64 = zext v4
  ret v5
b2:
  v6:i8 = icmp ugt v0, v2
  v7:i64 = zext v6
  ret v7
b3:
  v8:i8 = icmp ne v0, v2
  v9:i8 = icmp ult v1, v3
  v10:i8 = icmp ult v0, v1
  v11:i8 = and v9, v10
  br v11, b4, b5
b4:
  v12:i8 = icmp ult v0, v3
  v13:i8 = add v12, v8
  v14:i64 = zext v13
  ret v14
b5:
  ret v1
}";
        let (before, after) = pass(text);
        for v in [4, 6, 8, 12] {
            assert!(!read(&after, v), "v{v}\n{after}");
        }
        let values = [0u64, 2, 3, 4, 9, 10, 11, u64::MAX];
        same(&before, &after, values.iter().flat_map(|&a| values.iter().map(move |&b| vec![a, b])));
    }
}
