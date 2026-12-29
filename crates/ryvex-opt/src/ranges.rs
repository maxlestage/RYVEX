//! Two tests of one integer that ask whether it is in a range, made one.
//!
//! `x >= 21 && x <= 32` is `x - 21 <= 11` of numbers without a sign, and
//! `x == 4 || x == 5` is `x - 4 < 2`: one subtraction and one comparison in
//! place of two comparisons, and one branch in place of two. This runs at the
//! end: the passes before read what each test says of `x`.

use crate::simplify_cfg::{Ways, carry_marks};
use crate::util::{Replacements, drop_phi_entries_if_no_edge, int_const, phis};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, Function, ICond, Inst, Term, Type, Value, Wrap};

/// The integers from `low` on, `count` of them, modulo `2^bits`: neither none
/// nor all of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Range {
    low: u64,
    count: u128,
    bits: u32,
}

impl Range {
    /// The numbers from `low` up to `end`, not included.
    fn new(low: u64, end: u64, bits: u32) -> Option<Range> {
        let count = u128::from(end.wrapping_sub(low) & mask(bits));
        (count != 0).then_some(Range { low: low & mask(bits), count, bits })
    }

    /// Those that `x` is compared with `k` for.
    fn of(c: ICond, k: u64, ty: Type) -> Option<Range> {
        let bits = ty.bits();
        let low = 1u64 << (bits - 1);
        let next = k.wrapping_add(1);
        match c {
            ICond::Eq => Range::new(k, next, bits),
            ICond::Ne => Range::new(next, k, bits),
            ICond::Ult => Range::new(0, k, bits),
            ICond::Ule => Range::new(0, next, bits),
            ICond::Ugt => Range::new(next, 0, bits),
            ICond::Uge => Range::new(k, 0, bits),
            ICond::Slt => Range::new(low, k, bits),
            ICond::Sle => Range::new(low, next, bits),
            ICond::Sgt => Range::new(next, low, bits),
            ICond::Sge => Range::new(k, low, bits),
        }
    }

    /// The other numbers.
    fn others(self) -> Range {
        let low = (u128::from(self.low) + self.count) as u64 & mask(self.bits);
        Range { low, count: (1 << self.bits) - self.count, bits: self.bits }
    }

    /// The numbers of both, when they are a range.
    fn and(self, other: Range) -> Option<Range> {
        // Counted from the first of `self`.
        let from = u128::from(other.low.wrapping_sub(self.low) & mask(self.bits));
        let all = 1u128 << self.bits;
        let (end, back) = (from + other.count, (from + other.count).saturating_sub(all));
        let after = from < self.count;
        let (low, count) = match (after, back > 0) {
            (true, false) => (from, end.min(self.count) - from),
            (false, true) => (0, back.min(self.count)),
            _ => return None,
        };
        Some(Range { low: self.low.wrapping_add(low as u64) & mask(self.bits), count, bits: self.bits })
    }

    /// The comparison that says whether a number, less the second, is one of
    /// them.
    fn test(self, ty: Type) -> (ICond, u64, u64) {
        let end = (u128::from(self.low) + self.count) as u64 & mask(self.bits);
        let least = 1u64 << (self.bits - 1);
        match self {
            Range { count: 1, low, .. } => (ICond::Eq, 0, low),
            _ if self.others().count == 1 => (ICond::Ne, 0, end),
            Range { low: 0, .. } => (ICond::Ult, 0, end),
            Range { low, .. } if end == 0 => (ICond::Uge, 0, low),
            Range { low, .. } if low == least => (ICond::Slt, 0, end),
            Range { low, .. } if end == least => (ICond::Sge, 0, low),
            Range { low, count, .. } => (ICond::Ult, low, count as u64 & ty.mask()),
        }
    }
}

fn mask(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

/// What a comparison with a constant says of the integer it reads.
fn asked(f: &Function, c: Value) -> Option<(Value, Range)> {
    let Inst::Icmp(c, x, k) = *f.inst(c) else { return None };
    let ty = f.ty(x).filter(|t| t.is_int() && *t != Type::Ptr && t.bits() <= 64)?;
    Some((x, Range::of(c, int_const(f, k)?, ty)?))
}

/// Writes the test of `x` in a range before the instruction `at` of `b` (at
/// its end when there is none).
fn write(f: &mut Function, (b, at): (Block, usize), x: Value, range: Range) -> Value {
    let ty = f.value_type(x);
    let (c, less, k) = range.test(ty);
    let mut made = vec![];
    let mut add = |f: &mut Function, i: Inst, ty: Type| {
        let v = f.add_inst(i, Some(ty));
        made.push(v);
        v
    };
    let mut y = x;
    if less != 0 {
        let less = add(f, Inst::Iconst(less.wrapping_neg() & ty.mask()), ty);
        y = add(f, Inst::Bin(BinOp::Add, x, less, Wrap::NONE), ty);
    }
    let k = add(f, Inst::Iconst(k), ty);
    let v = add(f, Inst::Icmp(c, y, k), Type::I8);
    f.block_mut(b).insts.splice(at..at, made);
    v
}

/// The two tests of `x` that `b`, then the block it goes on to, make, where
/// each may leave for the same block: that second block, `x`, the numbers it
/// goes on for, and where.
struct Pair {
    second: Block,
    x: Value,
    range: Range,
    on: Block,
    out: Block,
    /// Nothing else goes to `on`.
    only: bool,
}

fn pair(f: &Function, cfg: &Cfg, uses: &[u32], b: Block) -> Option<Pair> {
    let Term::Br(c, t, e) = f.block(b).term else { return None };
    if t == e || uses[c.index()] != 1 {
        return None;
    }
    let (x, first) = asked(f, c)?;
    [(t, e, first), (e, t, first.others())].into_iter().find_map(|(second, out, first)| {
        let Term::Br(c, t, e) = f.block(second).term else { return None };
        let data = f.block(second);
        if second == b || cfg.preds[second.index()].len() != 1 || t == e || uses[c.index()] != 1 {
            return None;
        }
        // Only the comparison is made there.
        let nothing = |i: &Inst| matches!(i, Inst::Iconst(_)) || i.is_debug();
        if data.insts.iter().any(|&v| v != c && !nothing(f.inst(v))) || !data.insts.contains(&c) {
            return None;
        }
        let (y, then) = asked(f, c)?;
        let (on, then) = match out {
            _ if out == e => (t, then),
            _ if out == t => (e, then.others()),
            _ => return None,
        };
        if y != x {
            return None;
        }
        // The same values come from both.
        let same = phis(f, out).into_iter().all(|p| {
            let Inst::Phi(list) = f.inst(p) else { return false };
            let from = |b: Block| list.iter().find(|e| e.0 == b).map(|e| e.1);
            from(b) == from(second)
        });
        let range = if same { first.and(then)? } else { return None };
        Some(Pair { second, x, range, on, out, only: cfg.preds[on.index()].len() == 1 })
    })
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // The two tests of a block, put together.
    let mut repl = Replacements::new(f);
    for b in f.block_ids() {
        let mut at = 0;
        while let Some(&v) = f.block(b).insts.get(at) {
            if let Inst::Bin(op @ (BinOp::And | BinOp::Or), p, q, _) = *f.inst(v)
                && f.ty(v) == Some(Type::I8)
                && let (Some((x, r)), Some((y, s))) = (asked(f, p), asked(f, q))
                && x == y
                && let Some(range) = match op {
                    BinOp::And => r.and(s),
                    _ => r.others().and(s.others()).map(Range::others),
                }
            {
                let before = f.block(b).insts.len();
                let new = write(f, (b, at), x, range);
                at += f.block(b).insts.len() - before;
                repl.set(v, new);
                changed = true;
            }
            at += 1;
        }
    }
    if changed {
        repl.apply(f);
    }
    // Those of two blocks.
    loop {
        let cfg = Cfg::new(f);
        let uses = f.use_counts();
        let mut taken = vec![false; f.blocks.len()];
        let mut found = vec![];
        for &b in &cfg.rpo {
            if !taken[b.index()]
                && let Some(p) = pair(f, &cfg, &uses, b).filter(|p| !taken[p.second.index()])
            {
                taken[b.index()] = true;
                taken[p.second.index()] = true;
                found.push((b, p));
            }
        }
        if found.is_empty() {
            break;
        }
        for (b, p) in found {
            join(f, b, &p);
        }
        crate::simplify_cfg::remove_unreachable(f);
        changed = true;
    }
    if changed {
        crate::dce::run(f);
    }
    changed
}

/// Makes the two tests one, in `b`.
fn join(f: &mut Function, b: Block, p: &Pair) {
    // The constants of the second block may be read after it.
    let kept: Vec<Value> =
        f.block(p.second).insts.iter().copied().filter(|&v| matches!(f.inst(v), Inst::Iconst(_))).collect();
    f.block_mut(b).insts.extend(kept);
    let marks: Vec<Value> = f.block(p.second).insts.iter().copied().filter(|&v| f.inst(v).is_debug()).collect();
    f.block_mut(p.second).insts.clear();
    if !marks.is_empty() {
        let again = marks.iter().map(|&m| f.add_inst(f.inst(m).clone(), None)).collect();
        carry_marks(f, p.on, marks, if p.only { Ways::This } else { Ways::Others });
        carry_marks(f, p.out, again, Ways::Others);
    }
    let end = f.block(b).insts.len();
    let c = write(f, (b, end), p.x, p.range);
    f.block_mut(b).term = Term::Br(c, p.on, p.out);
    // `b` takes the place of the second block, which nothing goes to.
    for v in phis(f, p.on) {
        if let Inst::Phi(list) = &mut f.insts[v.index()].inst {
            list.iter_mut().filter(|e| e.0 == p.second).for_each(|e| e.0 = b);
        }
    }
    f.block_mut(p.second).term = Term::Trap;
    drop_phi_entries_if_no_edge(f, p.out, p.second);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_say_what_two_comparisons_do() {
        use ICond::*;
        let holds = |c: ICond, x: u64, k: u64| {
            let (s, t) = (Type::I8.sext(x), Type::I8.sext(k));
            match c {
                Eq => x == k,
                Ne => x != k,
                Ult => x < k,
                Ule => x <= k,
                Ugt => x > k,
                Uge => x >= k,
                Slt => s < t,
                Sle => s <= t,
                Sgt => s > t,
                Sge => s >= t,
            }
        };
        let all = [Eq, Ne, Ult, Ule, Ugt, Uge, Slt, Sle, Sgt, Sge];
        let some = [0, 1, 2, 5, 126, 127, 128, 129, 130, 200, 254, 255];
        let says = |r: Range, x: u64| {
            let (c, less, k) = r.test(Type::I8);
            holds(c, x.wrapping_sub(less) & 255, k)
        };
        let mut both = 0;
        for (c, j) in all.iter().flat_map(|&c| some.map(|j| (c, j))) {
            let Some(r) = Range::of(c, j, Type::I8) else {
                let n = (0..256).filter(|&x| holds(c, x, j)).count();
                assert!(n == 0 || n == 256, "{c:?} {j}");
                continue;
            };
            assert!((0..256).all(|x| says(r, x) == holds(c, x, j)), "{c:?} {j}: {r:?}");
            assert!((0..256).all(|x| says(r.others(), x) != holds(c, x, j)), "not {c:?} {j}: {r:?}");
            for (d, k) in all.iter().flat_map(|&d| some.map(|k| (d, k))) {
                if let Some(s) = Range::of(d, k, Type::I8)
                    && let Some(t) = r.and(s)
                {
                    let same = (0..256).all(|x| says(t, x) == (holds(c, x, j) && holds(d, x, k)));
                    assert!(same, "{c:?} {j} and {d:?} {k}: {t:?}");
                    both += 1;
                }
            }
        }
        assert!(both > 5000, "{both}");
    }
}
