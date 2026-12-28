//! How many times a loop runs, known when it is entered.
//!
//! The branch of the latch compares a value that grows by a constant with
//! one that does not change. The loop goes on `d / step` times after its
//! first turn, `d` being what separates the first value tested from the
//! last: that is exact modulo the bits of the values for `!=`, when `step`
//! divides `d`, and for `<` and the others when the first test passes too.
//! There, a `d` that `step` does not divide makes one turn more, when the
//! last value tested does not go past the ends of the type.
//! When a condition does not hold (the loop then runs once, or wraps
//! around, or never ends), the loop runs as it was.

use super::{Exit, Steps};
use crate::fold::eval;
use crate::util::{const_bits, int_const, mask};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};

/// The test of the turns: the loop goes on while `pred(tested, bound)`.
pub(super) struct Trip {
    /// A value that grows by `step` at each turn.
    pub tested: Value,
    /// What it is compared with, that does not change: 0 when `None`.
    pub bound: Option<Value>,
    /// Its absolute value is a power of two.
    pub step: i64,
    /// `ne`, or `slt` or `ult` for a positive step, `sgt` or `ugt` for a
    /// negative one, or these with equality.
    pub pred: ICond,
    pub ty: Type,
    /// Whether the way into the loop already passed the first test, or
    /// stopped at it (`i < n` was tested for `i + 1 < n` here).
    pub guarded: bool,
}

pub(super) const ERR: &str = "the number of turns is not known";

impl Trip {
    /// The turns that a way out of the loop counts.
    pub(super) fn of(st: &Steps, exit: &Exit) -> Result<Trip, &'static str> {
        let (f, s) = (st.f, st.s);
        let Exit { cond, stay_true, .. } = *exit;
        if !s.has(cond) {
            return Err(ERR);
        }
        let (tested, bound, step, pred) = match *f.inst(cond) {
            Inst::Icmp(p, a, b) => {
                let p = if stay_true { p } else { p.invert() };
                match (st.signed(a), st.signed(b)) {
                    (Some(k), Some(0)) if k != 0 => (a, Some(b), k, p),
                    (Some(0), Some(k)) if k != 0 => (b, Some(a), k, p.swap()),
                    _ => return Err(ERR),
                }
            }
            // `while (n--)`: the counter itself.
            _ => match st.signed(cond) {
                Some(k) if k != 0 && stay_true => (cond, None, k, ICond::Ne),
                _ => return Err(ERR),
            },
        };
        let ends = match pred {
            ICond::Ne => true,
            ICond::Slt | ICond::Ult | ICond::Sle | ICond::Ule => step > 0,
            ICond::Sgt | ICond::Ugt | ICond::Sge | ICond::Uge => step < 0,
            ICond::Eq => false,
        };
        if !ends || !step.unsigned_abs().is_power_of_two() {
            return Err(ERR);
        }
        let mut t = Trip { tested, bound, step, pred, ty: f.value_type(tested), guarded: false };
        t.guarded = t.is_guarded(st);
        Ok(t)
    }

    /// Whether the branch that enters the loop says that the counter starts
    /// below the bound, the value tested being the counter plus 1.
    fn is_guarded(&self, st: &Steps) -> bool {
        let (f, s) = (st.f, st.s);
        let (Some(bound), 1, ICond::Slt | ICond::Ult) = (self.bound, self.step, self.pred) else { return false };
        let signed = self.pred == ICond::Slt;
        let Inst::Bin(BinOp::Add, p, one, _) = *f.inst(self.tested) else { return false };
        if !st.counters.contains_key(&p) || int_const(f, one) != Some(1) {
            return false;
        }
        let start = s.incoming(f, p).0;
        let Term::Br(c, t, e) = f.block(s.pre).term else { return false };
        if t == e || s.has(bound) {
            return false;
        }
        let Inst::Icmp(q, a, b) = *f.inst(c) else { return false };
        let q = if t == s.header { q } else { q.invert() };
        // The same number: the value, a constant of the same number, or its
        // extension, which keeps the order.
        let same = |x: Value, narrow: Value| {
            x == narrow
                || matches!((const_bits(f, x), const_bits(f, narrow)), (Some(i), Some(j)) if {
                    let (ti, tj) = (f.value_type(x), f.value_type(narrow));
                    if signed { ti.sext(i) == tj.sext(j) } else { i == j }
                })
                || match *f.inst(x) {
                    Inst::Cast(CastOp::Sext, y) => signed && y == narrow,
                    Inst::Cast(CastOp::Zext, y) => !signed && y == narrow,
                    _ => false,
                }
        };
        let below = if signed { ICond::Slt } else { ICond::Ult };
        q == below && same(start, a) && same(bound, b) || q == below.swap() && same(start, b) && same(bound, a)
    }

    /// Whether a test before the loop compares its bound or what its
    /// counter starts from, with one another or with a constant: a loop
    /// that may make no turn. A comparison with something else says nothing
    /// of the turns.
    pub(super) fn tested_before(&self, st: &Steps) -> bool {
        let (f, s) = (st.f, st.s);
        let bare = |mut v: Value| {
            while let Inst::Cast(CastOp::Sext | CastOp::Zext | CastOp::Bitcast | CastOp::Trunc, x) | Inst::Copy(x) =
                *f.inst(v)
            {
                v = x;
            }
            v
        };
        let mut read = vec![];
        if let Some(b) = self.bound.filter(|&b| !s.has(b) && const_bits(f, b).is_none()) {
            read.push(bare(b));
        }
        for &p in s.phis.iter().filter(|p| st.counters.contains_key(p)) {
            let x = s.incoming(f, p).0;
            if const_bits(f, x).is_none() {
                read.push(bare(x));
            }
        }
        // A bound that is the number of elements between two addresses: the
        // test is of these (`start == end`, for the slices of Rust).
        let ends = |b: Value| match *f.inst(bare(b)) {
            Inst::Bin(BinOp::LShr | BinOp::AShr | BinOp::SDiv | BinOp::UDiv, d, _, _) => match *f.inst(bare(d)) {
                Inst::Bin(BinOp::Sub, e, s, _) => Some((bare(e), bare(s))),
                _ => None,
            },
            _ => None,
        };
        let ends = self.bound.filter(|&b| !s.has(b)).and_then(ends);
        let reads = |c: Value| match *f.inst(c) {
            Inst::Icmp(_, a, b) if ends.is_some_and(|(e, s)| [(e, s), (s, e)].contains(&(bare(a), bare(b)))) => true,
            Inst::Icmp(_, a, b) => {
                let (x, y) = (read.contains(&bare(a)), read.contains(&bare(b)));
                x && (y || const_bits(f, b).is_some()) || y && const_bits(f, a).is_some()
            }
            _ => false,
        };
        // The branch may be some blocks before.
        f.block_ids().any(|b| {
            matches!(f.block(b).term, Term::Br(c, t, e) if !s.blocks.contains(&b)
            && t != e
            && [t, e].iter().any(|&t| t == s.header || t == s.pre)
            && reads(c))
        })
    }

    /// Whether the last value tested may be past the bound.
    pub(super) fn may_pass(&self) -> bool {
        self.pred != ICond::Ne && self.step.unsigned_abs() > 1
    }

    /// The bounds from which the last value tested goes past the end of the
    /// type: above it for a positive step, below for a negative one.
    pub(super) fn furthest(&self) -> u64 {
        let more = self.step.unsigned_abs() - 1;
        let top = mask(self.ty) >> 1;
        let signed = matches!(self.pred, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        match (signed, self.step > 0) {
            (true, true) => top - more,
            (true, false) => top.wrapping_add(1).wrapping_add(more) & mask(self.ty),
            (false, true) => mask(self.ty) - more,
            (false, false) => more,
        }
    }

    /// The instructions of the tests of the turns, about.
    pub(super) fn cost(&self) -> u64 {
        let ordered = self.pred != ICond::Ne && !self.guarded;
        let steps = self.step.unsigned_abs() > 1;
        3 + 2 * ordered as u64 + 4 * (self.ty.bits() == 64 || self.ty == Type::Ptr) as u64 + 3 * steps as u64
    }

    /// The same for a way out that is not the first tested
    /// ([`super::emit`]).
    pub(super) fn cost_too(&self) -> u64 {
        5 + 2 * (self.pred != ICond::Ne) as u64
    }

    /// The number of turns, when it is a constant.
    pub(super) fn constant(&self, st: &Steps) -> Option<u64> {
        let m = mask(self.ty);
        let first = start_bits(st, self.tested, 12)?;
        let bound = self.bound.map_or(Some(0), |b| start_bits(st, b, 12))?;
        let bound = match self.pred {
            ICond::Sle | ICond::Ule => bound.wrapping_add(1) & m,
            ICond::Sge | ICond::Uge => bound.wrapping_sub(1) & m,
            _ => bound,
        };
        if self.pred != ICond::Ne && !strict(self.pred).eval(self.ty, first, bound) {
            return Some(1);
        }
        let d = if self.step > 0 { bound.wrapping_sub(first) } else { first.wrapping_sub(bound) } & m;
        let k = self.step.unsigned_abs();
        if self.may_pass() {
            let end = self.furthest();
            let passes = strict(self.pred).swap().eval(self.ty, bound, end);
            return if passes { Some(1) } else { d.div_ceil(k).checked_add(1) };
        }
        if !d.is_multiple_of(k) {
            return Some(1);
        }
        (d / k).checked_add(1)
    }

    /// The most turns that the loop runs, when it is known: what a loop
    /// before it, or a test, leaves of the elements of an array, or the low
    /// bits of a number (`n & 15`). It only serves to say whether vectors
    /// are worth it.
    pub(super) fn at_most(&self, st: &Steps, cfg: &Cfg) -> Option<u64> {
        if let Some(t) = self.constant(st) {
            return Some(t);
        }
        let g = Greatest { f: st.f, cfg };
        let pre = st.s.pre;
        let bound = self.bound.unwrap_or(self.tested);
        let zero = self.bound.is_none().then_some(0);
        let konst = |v: Value| start_bits(st, v, 12).map(|k| self.ty.sext(k) as i128);
        // From the last value to the first one, or the other way.
        let d = if self.step > 0 {
            zero.or_else(|| g.of(bound, pre, 8))? - konst(self.tested)?
        } else {
            // The counter, and what is added to it before it is tested.
            let (mut v, mut more) = (self.tested, 0);
            while let Inst::Bin(op @ (BinOp::Add | BinOp::Sub), a, k, _) = *st.f.inst(v)
                && let Some(k) = int_const(st.f, k)
            {
                let k = self.ty.sext(k) as i128;
                more += if op == BinOp::Add { k } else { -k };
                v = a;
            }
            let v = if st.counters.contains_key(&v) { st.s.incoming(st.f, v).0 } else { return None };
            g.of(v, pre, 8)? + more - zero.or_else(|| konst(bound))?
        };
        let k = self.step.unsigned_abs() as i128;
        let equal = matches!(self.pred, ICond::Sle | ICond::Ule | ICond::Sge | ICond::Uge) as i128;
        u64::try_from(((d + equal).max(0) + k - 1) / k + 1).ok()
    }
}

/// The greatest numbers that values may be, from what is computed and the
/// branches that lead somewhere.
struct Greatest<'a> {
    f: &'a Function,
    cfg: &'a Cfg,
}

impl Greatest<'_> {
    /// The greatest that `v` may be in the block `at`, as a number with a
    /// sign.
    fn of(&self, v: Value, at: Block, depth: u32) -> Option<i128> {
        let f = self.f;
        let t = f.ty(v).filter(|t| t.is_int())?;
        if let Some(k) = int_const(f, v) {
            return Some(t.sext(k) as i128);
        }
        let depth = depth.checked_sub(1)?;
        let konst = |x: Value| int_const(f, x).map(|k| t.sext(k) as i128).filter(|&k| k >= 0);
        let computed = match *f.inst(v) {
            Inst::Copy(a) | Inst::Cast(CastOp::Sext | CastOp::Zext, a) => self.of(a, at, depth),
            Inst::Bin(BinOp::And, a, b, _) => konst(a).or_else(|| konst(b)),
            Inst::Bin(BinOp::URem, _, b, _) => konst(b).filter(|&k| k > 0).map(|k| k - 1),
            Inst::Phi(ref incoming) => {
                let to = f.block_ids().find(|&b| f.block(b).insts.contains(&v))?;
                let one = |&(from, x): &(Block, Value)| self.edge(x, from, to).or_else(|| self.of(x, from, depth));
                incoming.iter().map(one).try_fold(i128::MIN, |m, x| Some(m.max(x?)))
            }
            _ => None,
        };
        // The branches that every way to the block takes.
        let (mut b, mut tested) = (at, None);
        for _ in 0..8 {
            let [from] = self.cfg.preds[b.index()][..] else { break };
            tested = self.edge(v, from, b);
            if tested.is_some() {
                break;
            }
            b = from;
        }
        match (computed, tested) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The greatest that a value may be when a branch goes from a block to
    /// another.
    fn edge(&self, v: Value, from: Block, to: Block) -> Option<i128> {
        let Term::Br(c, t, e) = self.f.block(from).term else { return None };
        let Inst::Icmp(p, a, b) = *self.f.inst(c) else { return None };
        let p = if t == to { p } else { p.invert() };
        let (p, k) = match () {
            _ if t == e => return None,
            _ if a == v => (p, b),
            _ if b == v => (p.swap(), a),
            _ => return None,
        };
        let k = self.f.value_type(v).sext(int_const(self.f, k)?) as i128;
        match p {
            ICond::Slt | ICond::Ult => Some(k - 1),
            ICond::Sle | ICond::Ule | ICond::Eq => Some(k),
            _ => None,
        }
    }
}

/// The strict comparison of the order of `pred`.
pub(super) fn strict(pred: ICond) -> ICond {
    match pred {
        ICond::Sle => ICond::Slt,
        ICond::Ule => ICond::Ult,
        ICond::Sge => ICond::Sgt,
        ICond::Uge => ICond::Ugt,
        p => p,
    }
}

/// The bits of a value of a counter's making on the first turn, when they
/// are constant.
fn start_bits(st: &Steps, v: Value, depth: u32) -> Option<u64> {
    if !st.s.has(v) {
        return const_bits(st.f, v);
    }
    if depth == 0 {
        return None;
    }
    if st.counters.contains_key(&v) {
        return start_bits(st, st.s.incoming(st.f, v).0, depth - 1);
    }
    if matches!(st.f.inst(v), Inst::Phi(_)) {
        return None;
    }
    eval(st.f, st.f.inst(v), st.f.ty(v), |a| start_bits(st, a, depth - 1))
}
