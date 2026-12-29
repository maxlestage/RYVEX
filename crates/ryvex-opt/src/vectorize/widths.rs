//! What a loop computes on vectors, and in lanes of how many bits.
//!
//! The values the stores write and the reductions add up are computed on
//! vectors, with all they are computed from. Each integer is computed in
//! lanes that hold the bits read of it, no fewer: an addition, a product,
//! a logic operation or a shift left gives its low bits from the low
//! bits of its operands; a comparison or a shift right needs its operands
//! exactly, which are then those of a narrower type when their values are
//! known to fit ([`Range`]). So `d[i] = (a[i] + b[i] + 1) >> 1` of bytes,
//! which C computes in an `int`, takes lanes of 16 bits.
//!
//! A value whose numbers all fit lanes narrower than what is read of it,
//! and is computed from such values, is computed there and extended where
//! it is read: `d[i] = a[i] + b[i]` of bytes into `int`s takes lanes of 16
//! bits until the store ([`Widen::natural`]).
//!
//! What codecs and checksums do has instructions on the narrow lanes
//! themselves, where the numbers are never negative ([`Whole`]): a
//! difference that stops at 0, one without its sign, the mean of two. A sum
//! wider than what it adds takes it by pairs of lanes, or their products
//! ([`Pairs`]): the order of the additions does not change it.

use super::deps::{Access, Deps};
use super::reduce::{Kind, Reduction};
use super::search::Search;
use super::{Choice, Steps, lane_type};
use crate::util::{int_const, mask};
use ryvex_ir::{BinOp, CastOp, FCond, FmaOp, ICond, Inst, Type, UnOp, Value, Vectors};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

/// The smallest and the largest value of an integer, read as signed.
type Range = (i128, i128);

/// The lanes of a vector loop, at most, and the vectors that hold the
/// lanes of one value.
const MAX_LANES: u32 = 16;
const MAX_PARTS: u32 = 8;
/// The instructions of a vector loop made of two turns of the smallest one,
/// at most: past them, the loop does not wait for its own results.
const INTERLEAVED: u32 = 12;
/// The instructions that count the turns of a vector loop.
const TURN: u32 = 3;

const ERR: &str = "an operation that vectors do not compute";

/// How a value is held in the lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Held {
    /// The low bits of an integer, or a float.
    Number,
    /// All ones for true, zeros for false: a comparison.
    Mask,
}

/// An operation on two numbers that are never negative and fit their lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Whole {
    /// `x - y` where `x` is the greater, 0 elsewhere. A `y` that does not
    /// change may be above the numbers of the lanes: the greatest of them
    /// then.
    Less(Value, Value),
    /// The difference without its sign.
    Apart(Value, Value),
    /// Half the sum, or of the sum and 1.
    Mean(Value, Value, bool),
}

impl Whole {
    pub(super) fn args(self) -> [Value; 2] {
        match self {
            Whole::Less(x, y) | Whole::Apart(x, y) | Whole::Mean(x, y, _) => [x, y],
        }
    }
}

/// What a sum adds at each turn, or takes away: a number, or a product.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pairs {
    pub a: Value,
    pub b: Option<Value>,
    pub minus: bool,
    /// The bits of the lanes added, whether they have a sign, and those of
    /// the lanes of the sum.
    pub from: u32,
    pub signed: bool,
    pub to: u32,
}

pub(super) struct Widths {
    /// The turns of the loop made at each turn of the vector loop.
    pub lanes: u32,
    pub vectors: Vectors,
    /// The bits of the lanes of each value of the loop computed on
    /// vectors, and how it is held there. The counters are not in it.
    pub of: HashMap<Value, (u32, Held)>,
    /// The values wider than their lanes, all of whose numbers fit them:
    /// whether some are negative.
    pub exact: HashMap<Value, bool>,
    /// The comparisons, as they are made in these lanes.
    pub compared: HashMap<Value, ICond>,
    /// The numbers read as conditions, and the bits of the lanes where they
    /// are compared with 0.
    pub tested: HashMap<Value, u32>,
    /// The shifts right of numbers that are never negative: with zeros or
    /// with the sign, the same.
    pub logical: Vec<Value>,
    /// The values that are one operation of the targets with what they are
    /// computed from.
    pub whole: HashMap<Value, Whole>,
    /// The products of SSE2 of numbers of 16 bits with their signs, in lanes
    /// of 32.
    pub short: Vec<Value>,
    /// The sums made by pairs of lanes. Their lanes in `of` are those of the
    /// sum.
    pub pairs: BTreeMap<Value, Pairs>,
    /// The counters read as numbers by the vectors.
    pub counters: Vec<Value>,
    /// The instructions of a turn of the vector loop, and those of a turn
    /// of the loop, about.
    pub costs: (u32, u32),
}

struct Widen<'a, 'b> {
    st: &'b Steps<'a>,
    reductions: &'b BTreeMap<Value, Reduction>,
    deps: &'b Deps,
    search: Option<&'b Search>,
    vectors: Vectors,
    ranges: HashMap<Value, Range>,
    /// The narrowest lanes each value is computed in as a number, without
    /// a truncation of what it is computed from.
    natural: HashMap<Value, u32>,
    /// The bits read of each value, or wanted of a mask.
    read: HashMap<Value, u32>,
    out: Widths,
}

fn full(bits: u32) -> Range {
    (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
}

/// The bits of the lanes that hold so many bits.
fn round(bits: u32) -> u32 {
    bits.max(8).next_power_of_two()
}

/// The narrowest lanes of integers that hold a range, signed or not.
fn fits(r: Range, signed: bool) -> u32 {
    [8, 16, 32]
        .into_iter()
        .find(|&b| {
            if signed {
                let (lo, hi) = full(b);
                r.0 >= lo && r.1 <= hi
            } else {
                r.0 >= 0 && r.1 < 1 << b
            }
        })
        .unwrap_or(64)
}

/// A constant as `2^a + 2^b` or `2^a - 2^b`: the operation, `a` and `b`.
/// SSE2 has no product of lanes of 32 bits: three instructions make it
/// then, where six do for the others.
pub(super) fn shifts(k: u64) -> Option<(BinOp, u32, u32)> {
    let k = k as u32;
    let low = k.isolate_lowest_one();
    let b = low.trailing_zeros();
    let (sum, difference) = (k ^ low, k.wrapping_add(low));
    if sum.is_power_of_two() {
        Some((BinOp::Add, sum.trailing_zeros(), b))
    } else if difference.is_power_of_two() {
        Some((BinOp::Sub, difference.trailing_zeros(), b))
    } else {
        None
    }
}

/// The narrowest lanes that hold a range as [`Widths::exact`] says.
fn fit(r: Range) -> u32 {
    fits(r, r.0 < 0)
}

impl Widths {
    pub(super) fn of(
        st: &Steps,
        reductions: &BTreeMap<Value, Reduction>,
        deps: &Deps,
        search: Option<&Search>,
        vectors: Vectors,
    ) -> Result<Widths, &'static str> {
        let out = Widths {
            lanes: 0,
            vectors,
            of: HashMap::new(),
            exact: HashMap::new(),
            compared: HashMap::new(),
            tested: HashMap::new(),
            logical: vec![],
            whole: HashMap::new(),
            short: vec![],
            pairs: BTreeMap::new(),
            counters: vec![],
            costs: (0, 0),
        };
        let mut w = Widen {
            st,
            reductions,
            deps,
            search,
            vectors,
            ranges: HashMap::new(),
            natural: HashMap::new(),
            read: HashMap::new(),
            out,
        };
        w.numbers();
        if w.narrow_best() {
            w.numbers();
        }
        let (f, s) = (st.f, st.s);
        for (&p, r) in reductions {
            if let Some(pairs) = w.pairs(p, r) {
                w.read.insert(p, pairs.to);
                w.out.of.insert(p, (pairs.to, Held::Number));
                w.out.pairs.insert(p, pairs);
                for x in [Some(pairs.a), pairs.b].into_iter().flatten() {
                    w.need(x, pairs.from)?;
                }
                continue;
            }
            let bits = w.reduced(p, r);
            w.read.insert(p, bits);
            w.out.of.insert(p, (bits, Held::Number));
            w.need(s.incoming(f, p).1, bits)?;
        }
        for &v in &s.body {
            if let Inst::Store(x, ..) = *f.inst(v) {
                let t = lane_type(f.value_type(x)).ok_or(ERR)?;
                w.need(x, t.bits())?;
            }
        }
        for (c, bits) in search.iter().flat_map(|s| s.leaves.iter().map(|l| (l.0, 8 * s.bytes))) {
            w.need_mask(c, bits)?;
        }
        for &v in s.body.iter().rev() {
            if let Some(&d) = w.read.get(&v) {
                w.operands(v, d)?;
            }
        }
        w.lanes()?;
        Ok(w.out)
    }
}

impl Widen<'_, '_> {
    /// Finds the ranges and the narrowest lanes of the values of the body.
    fn numbers(&mut self) {
        for &v in &self.st.s.body {
            let r = self.range_of(v);
            self.ranges.insert(v, r);
            let n = self.natural_of(v);
            self.natural.insert(v, n);
        }
    }

    /// The least and the greatest of numbers that fit narrower lanes are
    /// found there, from the greatest or the least number these lanes hold
    /// ([`super::emit`]): the value the loop starts with is compared after
    /// it. Returns whether there are some.
    fn narrow_best(&mut self) -> bool {
        let mut any = false;
        for (&p, r) in self.reductions {
            let Some(x) = r.given else { continue };
            let n = self.natural(x);
            if n < self.bits(p) {
                let negative = self.range(x).0 < 0;
                self.out.exact.insert(p, negative);
                self.ranges.insert(p, if negative { full(n) } else { (0, (1 << n) - 1) });
                self.natural.insert(p, n);
                any = true;
            }
        }
        any
    }

    /// The lanes a reduction is computed in. The bits above those of the
    /// numbers that `and`, `or` and `xor` combine are all alike, and so are
    /// those of the result.
    fn reduced(&mut self, p: Value, r: &Reduction) -> u32 {
        let f = self.st.f;
        let bits = f.value_type(p).bits();
        if let Kind::Best(_) = r.kind {
            return self.natural(p).min(bits);
        }
        if let Kind::And | Kind::Or | Kind::Xor = r.kind
            && let Inst::Bin(_, a, b, _) = *f.inst(self.st.s.incoming(f, p).1)
            && let Some(x) = if a == p {
                Some(b)
            } else if b == p {
                Some(a)
            } else {
                None
            }
            && self.natural(x) < bits
        {
            self.out.exact.insert(p, self.range(x).0 < 0);
            return self.natural(x);
        }
        bits
    }

    fn bits(&self, v: Value) -> u32 {
        crate::util::mask(self.st.f.value_type(v)).count_ones()
    }

    /// The values an integer may have on any turn, whatever the promises
    /// not to wrap say.
    fn range(&self, v: Value) -> Range {
        if let Some(&r) = self.ranges.get(&v) {
            return r;
        }
        let t = self.st.f.value_type(v);
        if !t.is_int() {
            return full(64);
        }
        match int_const(self.st.f, v) {
            Some(k) => (t.sext(k) as i128, t.sext(k) as i128),
            None => full(self.bits(v)),
        }
    }

    fn range_of(&self, v: Value) -> Range {
        let f = self.st.f;
        let Some(t) = f.ty(v).filter(|t| t.is_int()) else { return full(64) };
        let all = full(self.bits(v));
        let r = |x: Value| self.range(x);
        if let Some((whole, _)) = self.whole(v) {
            let [x, y] = whole.args();
            return (0, if let Whole::Less(..) = whole { r(x).1 } else { r(x).1.max(r(y).1) });
        }
        let corners = |a: Range, b: Range, op: fn(i128, i128) -> i128| {
            let c = [op(a.0, b.0), op(a.0, b.1), op(a.1, b.0), op(a.1, b.1)];
            (c.into_iter().min().expect("four"), c.into_iter().max().expect("four"))
        };
        let got = match *f.inst(v) {
            Inst::Iconst(k) => (t.sext(k) as i128, t.sext(k) as i128),
            Inst::Icmp(..) | Inst::Fcmp(..) => (0, 1),
            Inst::Copy(a) => r(a),
            Inst::Bin(BinOp::Add, a, b, _) => (r(a).0 + r(b).0, r(a).1 + r(b).1),
            Inst::Bin(BinOp::Sub, a, b, _) => (r(a).0 - r(b).1, r(a).1 - r(b).0),
            Inst::Bin(BinOp::Mul, a, b, _) if fits(r(a), true) <= 32 && fits(r(b), true) <= 32 => {
                corners(r(a), r(b), |x, y| x * y)
            }
            Inst::Bin(BinOp::And, a, b, _) => match (r(a), r(b)) {
                (x, y) if x.0 >= 0 && y.0 >= 0 => (0, x.1.min(y.1)),
                (x, _) if x.0 >= 0 => (0, x.1),
                (_, y) if y.0 >= 0 => (0, y.1),
                _ => all,
            },
            Inst::Bin(BinOp::Or | BinOp::Xor, a, b, _) if r(a).0 >= 0 && r(b).0 >= 0 => {
                (0, (r(a).1.max(r(b).1) as u128 + 1).next_power_of_two() as i128 - 1)
            }
            Inst::Bin(op @ (BinOp::LShr | BinOp::AShr), a, k, _) if op == BinOp::AShr || r(a).0 >= 0 => {
                match int_const(f, k) {
                    Some(k) => (r(a).0 >> (k % t.bits() as u64), r(a).1 >> (k % t.bits() as u64)),
                    None => all,
                }
            }
            Inst::Bin(BinOp::LShr, _, k, _) => match int_const(f, k).map(|k| (k % t.bits() as u64) as u32) {
                Some(k) if k > 0 => (0, (1i128 << (self.bits(v) - k)) - 1),
                _ => all,
            },
            Inst::Bin(BinOp::Shl, a, k, _) if fits(r(a), true) <= 32 => match int_const(f, k) {
                Some(k) => (r(a).0 << (k % t.bits() as u64), r(a).1 << (k % t.bits() as u64)),
                None => all,
            },
            Inst::Unary(UnOp::Neg, a) => (-r(a).1, -r(a).0),
            Inst::Unary(UnOp::Not, a) => (-1 - r(a).1, -1 - r(a).0),
            Inst::Cast(CastOp::Zext, a) if t != Type::Ptr => match r(a) {
                x if x.0 >= 0 => x,
                _ => (0, (1i128 << self.bits(a)) - 1),
            },
            Inst::Cast(CastOp::Sext | CastOp::Trunc, a) => r(a),
            Inst::Select(_, a, b) => (r(a).0.min(r(b).0), r(a).1.max(r(b).1)),
            Inst::Phi(_) => match self.st.s.choices.get(&v) {
                Some(choice) => {
                    let mut all: Option<Range> = None;
                    choice.for_each(&mut |x, condition| {
                        if !condition {
                            let x = r(x);
                            all = Some(all.map_or(x, |y| (x.0.min(y.0), x.1.max(y.1))));
                        }
                    });
                    all.expect("a choice has values")
                }
                None => all,
            },
            _ => all,
        };
        if got.0 >= all.0 && got.1 <= all.1 { got } else { all }
    }

    /// The narrowest lanes that hold a value as a number, those it is
    /// computed in first.
    fn natural(&self, v: Value) -> u32 {
        match self.natural.get(&v) {
            Some(&n) => n,
            None => fit(self.range(v)).min(self.bits(v)),
        }
    }

    /// The operation that a value is with those it is computed from, of
    /// numbers that are never negative, and the lanes of up to 16 bits that
    /// hold them: the targets have an instruction for it.
    fn whole(&self, v: Value) -> Option<(Whole, u32)> {
        let (f, s) = (self.st.f, self.st.s);
        let (c, a, b) = match (f.inst(v), s.choices.get(&v)) {
            (&Inst::Select(c, a, b), _) => (c, a, b),
            (Inst::Phi(_), Some(Choice::If(c, a, b))) => match (&**a, &**b) {
                (&Choice::Of(a), &Choice::Of(b)) => (*c, a, b),
                _ => return None,
            },
            _ => return self.mean(v),
        };
        let Inst::Icmp(p, x, y) = *f.inst(c) else { return None };
        if !s.has(c) {
            return None;
        }
        // `x > y ? a : b`, or `x >= y`.
        let (p, a, b) =
            if matches!(p, ICond::Ult | ICond::Ule | ICond::Slt | ICond::Sle) { (p.invert(), b, a) } else { (p, a, b) };
        let signed = matches!(p, ICond::Sgt | ICond::Sge);
        if !signed && !matches!(p, ICond::Ugt | ICond::Uge) {
            return None;
        }
        // `a - b`, the subtraction of a constant too.
        let less = |v: Value| match *f.inst(v) {
            Inst::Bin(BinOp::Sub, m, n, _) => Some((m, n)),
            _ => None,
        };
        let is_less = |v: Value, x: Value, y: Value| match *f.inst(v) {
            Inst::Bin(BinOp::Add, m, n, _) => {
                m == x
                    && matches!((int_const(f, n), int_const(f, y)), (Some(j), Some(k))
                        if j.wrapping_add(k) & mask(f.value_type(v)) == 0)
            }
            _ => less(v) == Some((x, y)),
        };
        // `d >= 0 ? d : -d` of a difference: -1 or 0 is less than it.
        let sign = matches!((p, int_const(f, y)), (ICond::Sge, Some(0)))
            || p == ICond::Sgt && int_const(f, y).is_some_and(|k| matches!(f.value_type(y).sext(k), -1 | 0));
        let negated = |v: Value, d: Value| match *f.inst(v) {
            Inst::Unary(UnOp::Neg, x) => x == d,
            Inst::Bin(BinOp::Sub, z, x, _) => x == d && int_const(f, z) == Some(0),
            _ => false,
        };
        let (whole, x, y) = if int_const(f, b) == Some(0) && is_less(a, x, y) {
            (Whole::Less(x, y), x, y)
        } else if is_less(a, x, y) && less(b) == Some((y, x)) {
            (Whole::Apart(x, y), x, y)
        } else if sign && a == x && negated(b, x) {
            let (x, y) = less(x)?;
            (Whole::Apart(x, y), x, y)
        } else {
            return None;
        };
        let changes = |x: Value| s.has(x) && self.st.step(x).is_none();
        let ry = self.range(y);
        // The order of the numbers, whatever the comparison.
        if !changes(x) || self.range(x).0 < 0 || (signed || sign) && ry.0 < 0 {
            return None;
        }
        let mut w = fits(self.range(x), false);
        // A `y` that does not change may be any number where it is the
        // greater: the result is 0.
        if changes(y) || !matches!(whole, Whole::Less(..)) {
            if !changes(y) && s.has(y) && self.st.step(y) != Some(0) || ry.0 < 0 {
                return None;
            }
            w = w.max(fits(ry, false));
        } else if s.has(y) && self.st.step(y) != Some(0) {
            return None;
        }
        (w <= 16 && w <= self.bits(v)).then_some((whole, w))
    }

    /// `(x + y + 1) >> 1`, or without the 1.
    fn mean(&self, v: Value) -> Option<(Whole, u32)> {
        let f = self.st.f;
        let (Inst::Bin(op, sum, k, _), Some(t)) = (f.inst(v), f.ty(v)) else { return None };
        let by = match op {
            BinOp::LShr | BinOp::AShr => 1,
            BinOp::UDiv | BinOp::SDiv => 2,
            _ => return None,
        };
        if int_const(f, *k) != Some(by) {
            return None;
        }
        let mut one = 0u64;
        let mut list = vec![];
        let mut left = vec![*sum];
        while let Some(x) = left.pop() {
            match *f.inst(x) {
                _ if let Some(k) = int_const(f, x) => one = one.wrapping_add(k),
                Inst::Bin(BinOp::Add, a, b, _) if self.st.s.has(x) && list.len() < 2 && left.len() < 4 => {
                    left.extend([a, b])
                }
                _ => list.push(x),
            }
        }
        let [x, y] = list[..] else { return None };
        let r = |x: Value| self.range(x);
        let inside = |x: Value| self.st.s.has(x) && self.st.step(x).is_none();
        if one > 1 || r(x).0 < 0 || r(y).0 < 0 || !inside(x) || !inside(y) {
            return None;
        }
        // The sum of numbers of 16 bits is one of 32.
        let w = fits(r(x), false).max(fits(r(y), false));
        (w <= 16 && t.bits() >= 32).then_some((Whole::Mean(x, y, one == 1), w))
    }

    /// The sum that a reduction makes by pairs of lanes, when the numbers
    /// added are narrower than it: each lane of the sum takes two of them, or
    /// more, extended by the addition itself.
    fn pairs(&self, p: Value, r: &Reduction) -> Option<Pairs> {
        let f = self.st.f;
        if r.kind != Kind::Add {
            return None;
        }
        let (x, minus) = match *f.inst(self.st.s.incoming(f, p).1) {
            Inst::Bin(BinOp::Add, a, b, _) if a == p => (b, false),
            Inst::Bin(BinOp::Add, a, b, _) if b == p => (a, false),
            Inst::Bin(BinOp::Sub, a, b, _) if a == p => (b, true),
            _ => return None,
        };
        let changes = |x: Value| self.st.s.has(x) && self.st.step(x).is_none();
        if !changes(x) || self.is_mask(x) {
            return None;
        }
        let bits = self.bits(p);
        let sse = self.vectors == Vectors::Sse2;
        let short = |x: Value| fits(self.range(x), true) <= 16;
        // The product under the extensions, computed with no fewer bits.
        let mut m = x;
        while let Inst::Cast(CastOp::Bitcast | CastOp::Trunc, a) | Inst::Copy(a) = *f.inst(m)
            && self.st.s.has(a)
            && f.value_type(a).is_int()
        {
            m = a;
        }
        if let Inst::Bin(BinOp::Mul, a, b, _) = *f.inst(m)
            && bits == 32
            && short(a)
            && short(b)
            && self.natural(m) > 8
        {
            let fixed = |x: Value| changes(x) || self.st.step(x) == Some(0);
            if fixed(a) && fixed(b) {
                return Some(Pairs { a, b: Some(b), minus, from: 16, to: 32, signed: true });
            }
        }
        let r = self.range(x);
        let from = self.natural(x);
        let of = |from: u32, to: u32, signed: bool| {
            (from < bits).then_some(Pairs { a: x, b: None, minus, from, to, signed })
        };
        match (sse, from) {
            (true, 8) if r.0 >= 0 => of(8, 64, false),
            (true, 8 | 16) if short(x) && bits == 32 => of(16, 32, true),
            (true, _) | (false, 64) => None,
            (false, _) => of(from, bits.max(2 * from), r.0 < 0),
        }
    }

    fn natural_of(&self, v: Value) -> u32 {
        let f = self.st.f;
        let Some(t) = f.ty(v) else { return 8 };
        let bits = self.bits(v);
        if !t.is_int() || self.st.step(v).is_some() {
            return bits;
        }
        if let Some((_, w)) = self.whole(v) {
            return w;
        }
        let of = |list: &[Value]| list.iter().map(|&a| self.natural(a)).max().unwrap_or(8);
        let from = match *f.inst(v) {
            Inst::Icmp(c, a, b) => return self.comparison(c, a, b).0,
            Inst::Fcmp(_, a, _) => return self.bits(a),
            Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor, a, b, _) if self.is_mask(v) => return of(&[a, b]),
            Inst::Bin(BinOp::LShr, a, ..) if self.range(a).0 < 0 => bits,
            Inst::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, a, k, _) if int_const(f, k).is_some() => of(&[a]),
            Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor, a, b, _) => {
                of(&[a, b])
            }
            Inst::Unary(UnOp::Neg | UnOp::Not, a) | Inst::Copy(a) => of(&[a]),
            Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, a) => of(&[a]),
            Inst::Cast(CastOp::Bitcast, a) if f.value_type(a).is_int() => of(&[a]),
            Inst::Select(_, a, b) => of(&[a, b]),
            Inst::Phi(_) if self.st.s.choices.contains_key(&v) => {
                let mut n = 8;
                self.st.s.choices[&v].for_each(&mut |x, condition| {
                    if !condition {
                        n = n.max(self.natural(x));
                    }
                });
                n
            }
            _ => bits,
        };
        from.max(fit(self.range(v))).min(bits)
    }

    /// The lanes a comparison is made in, as narrow as the numbers allow
    /// without a truncation, and the comparison made there.
    fn comparison(&self, c: ICond, a: Value, b: Value) -> (u32, ICond) {
        let (ra, rb) = (self.range(a), self.range(b));
        let all = self.bits(a);
        let signed = fits(ra, true).max(fits(rb, true));
        let unsigned = fits(ra, false).max(fits(rb, false));
        let positive = ra.0 >= 0 && rb.0 >= 0;
        let as_signed = match c {
            ICond::Ult => ICond::Slt,
            ICond::Ule => ICond::Sle,
            ICond::Ugt => ICond::Sgt,
            ICond::Uge => ICond::Sge,
            c => c,
        };
        let as_unsigned = super::reduce::unsigned(c);
        // The order is that of the numbers for the signed conditions, and
        // for the others when none is negative.
        let numbers = positive || c == as_signed;
        // The sign extended changes the order of the unsigned no more.
        let least = if positive { unsigned.min(signed) } else { signed };
        let w = least.max(self.natural(a)).max(self.natural(b)).min(all);
        let c = match numbers {
            true if signed <= w => as_signed,
            true if positive => as_unsigned,
            _ => c,
        };
        (w, c)
    }

    /// Whether a value of the loop is a comparison, or several joined by
    /// `and`, `or` and `xor`: held as a mask.
    fn is_mask(&self, v: Value) -> bool {
        self.st.s.has(v)
            && self.st.step(v).is_none()
            && match *self.st.f.inst(v) {
                Inst::Icmp(..) | Inst::Fcmp(..) => true,
                Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor, a, b, _) => self.is_mask(a) && self.is_mask(b),
                _ => false,
            }
    }

    /// Says that `bits` of `v` are read.
    fn need(&mut self, v: Value, bits: u32) -> Result<(), &'static str> {
        let f = self.st.f;
        let t = f.value_type(v);
        let lane = lane_type(t).ok_or(ERR)?;
        if !self.st.s.has(v) {
            return Ok(());
        }
        if self.st.step(v).is_some() {
            if !self.out.counters.contains(&v) {
                self.out.counters.push(v);
            }
            return Ok(());
        }
        if self.reductions.contains_key(&v) {
            return Ok(());
        }
        if self.st.s.phis.contains(&v) {
            return Err(ERR);
        }
        debug_assert!(bits <= lane.bits() || self.is_mask(v));
        let d = self.read.entry(v).or_insert(0);
        *d = (*d).max(bits);
        Ok(())
    }

    /// Says that `c` chooses between values of lanes of `bits`.
    fn need_mask(&mut self, c: Value, bits: u32) -> Result<(), &'static str> {
        if self.is_mask(c) {
            return self.need(c, bits);
        }
        // Whether it is not 0.
        if !self.st.f.value_type(c).is_int() {
            return Err(ERR);
        }
        if !self.st.s.has(c) || self.st.step(c) == Some(0) {
            return self.need(c, bits);
        }
        let w = self.natural(c);
        self.out.tested.insert(c, w);
        self.need(c, w)
    }

    /// Computes `v`, of which `d` bits are read: how it is held, and what
    /// it reads of its operands.
    fn operands(&mut self, v: Value, d: u32) -> Result<(), &'static str> {
        let f = self.st.f;
        let t = f.value_type(v);
        let bits = self.bits(v);
        let lane = lane_type(t).ok_or(ERR)?;
        if self.is_mask(v) {
            return self.mask(v, d);
        }
        // The lanes: those of the bits read, or fewer when they hold the
        // number, which is then extended where more bits are read.
        let n = if t.is_int() { self.natural(v) } else { bits };
        let r = self.range(v);
        let e = round(d).min(bits).min(n);
        let exact = e < round(d);
        let mut held = e;
        if let Some((whole, w)) = self.whole(v) {
            for x in whole.args() {
                self.need(x, w)?;
            }
            self.out.whole.insert(v, whole);
            self.out.of.insert(v, (w, Held::Number));
            if w < round(d) {
                self.out.exact.insert(v, false);
            }
            return Ok(());
        }
        // The narrowest lanes of a product or of a shift.
        let least = |w: u32| if self.vectors == Vectors::Sse2 { w.max(16) } else { w };
        match *f.inst(v) {
            Inst::Load(..) => held = bits,
            Inst::Copy(a) => self.need(a, e)?,
            Inst::Bin(op, a, b, _) if op.is_float() => {
                held = lane.bits();
                self.need(a, held)?;
                self.need(b, held)?;
            }
            Inst::Bin(op, a, b, _) => {
                held = match op {
                    BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor => e,
                    BinOp::Mul => least(e),
                    BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                        // The count does not change.
                        if self.st.step(b) != Some(0) {
                            return Err(ERR);
                        }
                        let k = int_const(f, b).map(|k| (k % bits as u64) as u32);
                        if k.is_some() && op != BinOp::Shl && self.range(a).0 >= 0 {
                            self.out.logical.push(v);
                        }
                        match k {
                            None => bits,
                            // Lanes of more bits than the count. The
                            // numbers of both fit them when `exact`.
                            Some(k) if exact || op == BinOp::Shl => least(round(e.max(k + 1)).min(bits)),
                            // The bits read come from those above by `k`,
                            // or the value is that of a narrower type.
                            Some(k) => {
                                let r = self.range(a);
                                let known =
                                    round(d.max(k + 1)).max(fits(r, op == BinOp::AShr && r.0 < 0)).max(self.natural(a));
                                least(round(d + k).min(known).min(bits))
                            }
                        }
                    }
                    _ => return Err(ERR),
                };
                if held > bits {
                    return Err(ERR);
                }
                let short = |x: Value| fits(self.range(x), true) <= 16;
                if op == BinOp::Mul && held == 32 && self.vectors == Vectors::Sse2 && short(a) && short(b) {
                    self.out.short.push(v);
                }
                self.need(a, held)?;
                if !matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr) {
                    self.need(b, held)?;
                }
            }
            Inst::Unary(UnOp::Neg | UnOp::Not, a) => self.need(a, e)?,
            Inst::Unary(op, a) if op == UnOp::FNeg || op.is_rounding() && self.vectors == Vectors::Neon => {
                held = lane.bits();
                self.need(a, held)?;
            }
            Inst::Fma(op, a, b, c) if op == FmaOp::MulAdd || self.vectors == Vectors::Neon => {
                held = lane.bits();
                for x in [a, b, c] {
                    self.need(x, held)?;
                }
            }
            Inst::Cast(CastOp::Trunc, a) => self.need(a, e)?,
            Inst::Cast(CastOp::Zext | CastOp::Sext, a) => {
                let from = self.bits(a);
                // A comparison is made as wide as what reads it.
                self.need(a, if self.is_mask(a) { e } else { e.min(from) })?;
                debug_assert!(e <= from || self.is_mask(a));
            }
            Inst::Cast(CastOp::Bitcast, a) if t.is_int() && f.value_type(a).is_int() => self.need(a, e)?,
            Inst::Cast(CastOp::Bitcast, a) if f.value_type(a).bits() == t.bits() => {
                held = bits;
                self.need(a, bits)?;
            }
            Inst::Cast(CastOp::SIToF, a) if t == Type::F32 && f.value_type(a) == Type::I32 => {
                held = 32;
                self.need(a, 32)?;
            }
            Inst::Select(c, a, b) => {
                self.need(a, e)?;
                self.need(b, e)?;
                self.need_mask(c, e)?;
            }
            Inst::Phi(_) => {
                let mut all = vec![];
                self.st.s.choices.get(&v).ok_or(ERR)?.for_each(&mut |x, condition| all.push((x, condition)));
                for (x, condition) in all {
                    if condition { self.need_mask(x, e)? } else { self.need(x, e)? }
                }
            }
            _ => return Err(ERR),
        }
        self.out.of.insert(v, (held, Held::Number));
        if exact && held < round(d) {
            self.out.exact.insert(v, r.0 < 0);
        }
        Ok(())
    }

    /// The operands of a mask, wanted in lanes of `d` bits.
    fn mask(&mut self, v: Value, d: u32) -> Result<(), &'static str> {
        let f = self.st.f;
        let bits = match *f.inst(v) {
            Inst::Icmp(c, a, b) => {
                let t = f.value_type(a);
                if !t.is_int() {
                    return Err(ERR);
                }
                let (w, c) = self.comparison(c, a, b);
                if w == 64 && !matches!(c, ICond::Eq | ICond::Ne) && self.vectors == Vectors::Sse2 {
                    return Err(ERR);
                }
                self.need(a, w)?;
                self.need(b, w)?;
                self.out.compared.insert(v, c);
                w
            }
            Inst::Fcmp(_, a, b) => {
                let w = f.value_type(a).bits();
                self.need(a, w)?;
                self.need(b, w)?;
                w
            }
            Inst::Bin(_, a, b, _) => {
                self.need(a, d)?;
                self.need(b, d)?;
                d
            }
            _ => return Err(ERR),
        };
        self.out.of.insert(v, (bits, Held::Mask));
        Ok(())
    }

    /// The lanes of a turn of the vector loop, if it runs fewer
    /// instructions than the turns of the loop it stands for.
    fn lanes(&mut self) -> Result<(), &'static str> {
        let f = self.st.f;
        let pairs = |v: &Value| self.out.pairs.get(v);
        let of = &self.out.of;
        let mut bits: Vec<u32> = of.iter().map(|(v, h)| pairs(v).map_or(h.0, |p| p.from)).collect();
        for &v in &self.st.s.body {
            if let Inst::Store(x, ..) = *f.inst(v) {
                bits.push(f.value_type(x).bits());
            }
        }
        // What is compared with 0 in lanes of its own: nothing else may be
        // that narrow (the low byte of the number of the turn).
        bits.extend(self.out.tested.values());
        let (Some(&least), Some(&most)) = (bits.iter().min(), bits.iter().max()) else {
            return Err("nothing to compute");
        };
        let lanes = 128 / least;
        if let Some(s) = self.search {
            // One vector is read at each turn: no lane is narrower than what
            // is read. The numbers of the turns are not kept.
            let counted = self.out.counters.iter().any(|&v| self.st.step(v) != Some(0));
            if least != 8 * s.bytes || counted {
                return Err("a search of something else than what it reads");
            }
        }
        if lanes * most > 128 * MAX_PARTS {
            return Err("numbers of too many sizes");
        }
        // The registers live from a turn to the next, and those of the
        // widest values and what is made of them.
        let held = |(p, r): (&Value, &Reduction)| {
            lanes * pairs(p).map_or(self.out.of[p].0, |p| p.from) / 128
                * if matches!(r.kind, Kind::Best(_)) { 3 } else { 1 }
        };
        let twos = self.deps.accesses.iter().any(|a| a.half.is_some());
        let live = (self.reductions.iter().map(held).sum::<u32>() + lanes * most / 128) << twos as u32;
        if live > if self.vectors == Vectors::Sse2 { 16 } else { 32 } {
            return Err("more vectors than registers");
        }
        let (vector, scalar) = self.costs(lanes)?;
        let twice = self.search.is_none() && least == most && 2 * lanes <= MAX_LANES && vector <= INTERLEAVED;
        self.out.lanes = if twice { 2 * lanes } else { lanes };
        self.out.costs = (if twice { 2 * vector - TURN } else { vector }, scalar);
        // One vector of two for each turn is no gain, two may be.
        let (n, vector) = if twos { (self.out.lanes, self.out.costs.0) } else { (lanes, vector) };
        if 10 * vector > 8 * scalar * n {
            return Err("no fewer instructions");
        }
        Ok(())
    }

    /// The load of one element of two that a value is in the same lanes.
    fn one_of_two(&self, mut v: Value) -> Option<&Access> {
        let of = &self.out.of;
        while let Inst::Cast(CastOp::Trunc | CastOp::Zext | CastOp::Sext, a) | Inst::Copy(a) = *self.st.f.inst(v)
            && of.get(&a).is_some_and(|h| of.get(&v) == Some(h))
        {
            v = a;
        }
        self.deps.accesses.iter().find(|a| a.inst == v && !a.store && a.half.is_some())
    }

    /// The instructions of a turn of the vector loop, and those of a turn
    /// of the loop, about.
    fn costs(&self, lanes: u32) -> Result<(u32, u32), &'static str> {
        let f = self.st.f;
        let sse = self.vectors == Vectors::Sse2;
        let (mut vector, mut scalar) = (TURN, 2);
        let parts = |bits: u32| lanes * bits / 128;
        // The elements of two read alone, not extended where they are.
        let alone = RefCell::new(vec![]);
        // From the lanes a value is held in to those it is read in.
        let read = |v: Value, bits: u32, mask: bool| -> u32 {
            let Some(&(from, held)) = self.out.of.get(&v) else { return 0 };
            let mut n = 0;
            if let Some(a) = self.one_of_two(v)
                && bits <= from
                && !alone.borrow().contains(&a.inst)
            {
                alone.borrow_mut().push(a.inst);
                n += parts(from)
                    * match (sse, a.bytes, a.before() > 0) {
                        (true, 1, _) | (true, 2, true) => 3,
                        (true, 2, false) => 5,
                        _ => 1,
                    };
            }
            let mut w = from;
            while w > bits {
                w /= 2;
                n += parts(w) * if sse && w < 32 { 5 } else { 1 };
            }
            let signed = self.out.exact.get(&v).is_some_and(|&s| s) && !mask;
            while w < bits {
                w *= 2;
                n += parts(w) * (1 + signed as u32);
            }
            n + if held == Held::Mask && !mask { parts(bits) } else { 0 }
        };
        for p in self.out.pairs.values() {
            let each = match (p.b.is_some(), sse) {
                (_, true) => 1,
                (true, _) => 3,
                _ => (p.to / p.from).trailing_zeros(),
            };
            let more: u32 = [Some(p.a), p.b].into_iter().flatten().map(|x| read(x, p.from, false)).sum();
            vector += parts(p.from) * (1 + each) + more;
            scalar += 1 + 2 * p.b.is_some() as u32;
        }
        // What it takes to read or to write one element of two, for each
        // vector of them.
        let two = |v: Value| match self.deps.access(v) {
            Access { half: None, .. } => 1,
            Access { store: true, .. } => 2,
            Access { half: Some(half), .. } => 1 + half.other.is_none() as u32,
        };
        for &v in &self.st.s.body {
            let inst = f.inst(v);
            if let Inst::Store(x, ..) = *inst {
                let bits = f.value_type(x).bits();
                vector += two(v) * parts(bits) + read(x, bits, false);
                scalar += 1;
                continue;
            }
            let Some(&(bits, held)) = self.out.of.get(&v) else { continue };
            let n = parts(bits);
            let is_mask = held == Held::Mask;
            let args = |list: &[Value]| {
                list.iter().map(|&a| read(a, bits, is_mask && !matches!(inst, Inst::Icmp(..)))).sum::<u32>()
            };
            let (each, more, one) = match *inst {
                _ if let Some(whole) = self.out.whole.get(&v) => {
                    let each = match whole {
                        Whole::Apart(..) if sse => 3,
                        Whole::Mean(_, _, false) if sse => 5,
                        _ => 1,
                    };
                    (each, args(&whole.args()), 3)
                }
                Inst::Load(..) => (two(v), 0, 1),
                Inst::Icmp(_, a, b) => {
                    let c = self.out.compared[&v];
                    let unsigned = matches!(c, ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge);
                    let flipped = matches!(c, ICond::Ne | ICond::Sle | ICond::Sge | ICond::Ule | ICond::Uge);
                    let each = match sse {
                        true if bits == 64 => 4,
                        true => 1 + 2 * flipped as u32 + 4 * unsigned as u32,
                        false => 1 + (c == ICond::Ne) as u32,
                    };
                    (each, args(&[a, b]), 1)
                }
                Inst::Fcmp(c, a, b) => (1 + (!sse && c == FCond::Ne) as u32, args(&[a, b]), 1),
                Inst::Bin(op, a, b, _) => {
                    let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
                    let each = match (op, bits) {
                        (BinOp::Mul, 8) if sse => return Err(ERR),
                        (BinOp::Mul, 64) => return Err(ERR),
                        (BinOp::Mul, 32) if self.out.short.contains(&v) => 2,
                        (BinOp::Mul, 32) if sse => {
                            let k = int_const(f, b).or(int_const(f, a));
                            if k.is_some_and(|k| shifts(k).is_some()) { 3 } else { 6 }
                        }
                        (BinOp::AShr, 64) if sse && !self.out.logical.contains(&v) => return Err(ERR),
                        _ if shift && bits == 8 && sse => return Err(ERR),
                        _ if shift && int_const(f, b).is_none() => 4,
                        _ => 1,
                    };
                    let one = if matches!(op, BinOp::Mul | BinOp::FDiv) { 2 } else { 1 };
                    (each, if shift { args(&[a]) } else { args(&[a, b]) }, one)
                }
                Inst::Unary(op, a) => (1 + (op == UnOp::Not) as u32, args(&[a]), 1),
                Inst::Fma(_, a, b, c) => (1 + sse as u32, args(&[a, b, c]), 2),
                Inst::Cast(CastOp::SIToF, a) => (1, args(&[a]), 1),
                Inst::Cast(..) | Inst::Copy(_) if self.one_of_two(v).is_some() => (0, 0, 0),
                Inst::Cast(_, a) | Inst::Copy(a) => (0, args(&[a]), 0),
                Inst::Select(c, a, b) => (3, args(&[a, b]) + read(c, bits, true), 1),
                Inst::Phi(_) => {
                    let choice = &self.st.s.choices[&v];
                    let mut more = 0;
                    choice.for_each(&mut |x, condition| more += read(x, bits, condition));
                    (3 * choice.conditions(), more, choice.conditions())
                }
                _ => (1, 0, 1),
            };
            vector += each * n + more;
            scalar += one;
        }
        // Those that count the turns are tested before the vector loop only.
        scalar += self.st.s.exits.len() as u32 - 1 - self.search.map_or(0, |s| s.leaves.len()) as u32;
        for (s, &(c, _)) in self.search.iter().flat_map(|s| s.leaves.iter().map(move |l| (s, l))) {
            vector += 1 + read(c, 8 * s.bytes, true);
            scalar += 1;
        }
        if self.search.is_some() {
            // The bits of the lanes, and their test.
            vector += if sse { 3 } else { 5 };
        }
        Ok((vector, scalar))
    }
}
