//! Tests of one number, one after the other.
//!
//! - A `switch` whose default is a block that does nothing but look at the
//!   same number again (`if (x == 0) .. else if (x == 1) ..`, the `if let` of
//!   Rust, a search in the values of an `enum`) takes the cases of that
//!   block: one `switch`, which the backends compile in as many steps as the
//!   number of cases has bits, or in one jump. A branch before or after a
//!   `switch` goes in it when there are [`FEWEST`] cases together; branches
//!   alone stay in the order of the source, where the first is often the one
//!   that is taken.
//! - A `switch` whose cases, consecutive numbers, all go to one block and
//!   bring it constants that go up with the number (`A => 1, B => 2, C => 3`,
//!   an `enum` made from its number) is a test of the range, and the
//!   constants are computed.

use crate::simplify_cfg;
use crate::util::{drop_phi_entries_if_no_edge, int_const, only_debug, phis, unique_succs};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};

/// Cases, at least, of the `switch` that a branch goes in.
const FEWEST: usize = 4;
/// Cases, at most, of the `switch` that one takes others in.
const MOST: usize = 1024;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // From the last tests of a chain to the first.
    for b in (0..f.blocks.len()).rev().map(|b| Block(b as u32)) {
        changed |= take_in(f, b);
    }
    if changed {
        simplify_cfg::remove_unreachable(f);
    }
    let mut computed = false;
    for b in f.block_ids().collect::<Vec<_>>() {
        computed |= compute(f, b);
    }
    if computed {
        simplify_cfg::remove_unreachable(f);
    }
    changed | computed
}

/// What the end of a block tests: a number, where it goes for some values,
/// and where for the others.
struct Test {
    x: Value,
    cases: Vec<(u64, Block)>,
    default: Block,
    /// Made of a branch.
    branch: bool,
}

/// The test a block ends with, if it is one of constants.
fn test(f: &Function, b: Block) -> Option<Test> {
    match f.block(b).term {
        Term::Switch(x, ref cases, default) => Some(Test { x, cases: cases.clone(), default, branch: false }),
        Term::Br(c, yes, no) if yes != no => {
            let Inst::Icmp(cond @ (ICond::Eq | ICond::Ne), x, k) = *f.inst(c) else { return None };
            f.ty(x).filter(|&t| t.is_int() && t != Type::Ptr)?;
            let k = int_const(f, k)?;
            let (to, default) = if cond == ICond::Eq { (yes, no) } else { (no, yes) };
            Some(Test { x, cases: vec![(k, to)], default, branch: true })
        }
        _ => None,
    }
}

/// Whether a block does nothing but its test: what it computes besides is
/// the comparison and its constant, which nothing else reads.
fn only_tests(f: &Function, b: Block) -> bool {
    let compared = match f.block(b).term {
        Term::Br(c, ..) => match *f.inst(c) {
            Inst::Icmp(_, _, k) => [Some(c), Some(k)],
            _ => return false,
        },
        _ => [None, None],
    };
    let mine = &f.block(b).insts;
    let extra: Vec<Value> = mine.iter().copied().filter(|&v| !f.inst(v).is_debug()).collect();
    extra.iter().all(|v| compared.contains(&Some(*v)))
        && f.block_ids().filter(|&o| o != b).all(|o| {
            let mut free = f.block(o).term.arg().is_none_or(|a| !extra.contains(&a));
            if free && !extra.is_empty() {
                f.block(o).insts.iter().for_each(|&v| f.inst(v).for_each_arg(|a| free &= !extra.contains(&a)));
            }
            free
        })
}

/// What each phi of `to` takes from `from`.
fn brought(f: &Function, to: Block, from: Block) -> Vec<Option<Value>> {
    let from = |v: Value| match f.inst(v) {
        Inst::Phi(incoming) => incoming.iter().find(|e| e.0 == from).map(|e| e.1),
        _ => None,
    };
    phis(f, to).into_iter().map(from).collect()
}

/// Takes the cases of the default of the `switch` of `b` into it, while that
/// is a test of the same number. Returns whether it changed.
fn take_in(f: &mut Function, b: Block) -> bool {
    let Some(first) = test(f, b) else { return false };
    let (d, x) = (first.default, first.x);
    if d == b || d == f.entry() || first.cases.iter().any(|c| c.1 == d) || f.is_landing(d) {
        return false;
    }
    let Some(second) = test(f, d).filter(|t| t.x == x) else { return false };
    let more: Vec<(u64, Block)> =
        second.cases.iter().copied().filter(|c| !first.cases.iter().any(|k| k.0 == c.0)).collect();
    let n = first.cases.len() + more.len();
    if n > MOST
        || (first.branch && second.branch || n < FEWEST) && (first.branch || second.branch)
        || second.default == d
        || more.iter().any(|c| c.1 == d)
        || !phis(f, d).is_empty()
        || !only_debug(f, d) && !only_tests(f, d)
    {
        return false;
    }
    // Each block the second test goes to is now entered from here, with what
    // it takes from there: through a block of its own, where it is entered
    // from here with something else already.
    let mut cases = first.cases;
    let mut default = second.default;
    let mut mine: Vec<Block> = cases.iter().map(|c| c.1).collect();
    mine.dedup();
    let mut to: Vec<Block> = more.iter().map(|c| c.1).chain([default]).collect();
    to.sort_unstable();
    to.dedup();
    let mut instead: Vec<(Block, Block)> = vec![];
    for t in to {
        let takes = brought(f, t, d);
        let from = if mine.contains(&t) {
            if brought(f, t, b) == takes {
                continue;
            }
            let way = f.add_block();
            f.block_mut(way).term = Term::Jump(t);
            f.block_mut(way).site = f.block(d).site;
            instead.push((t, way));
            way
        } else {
            b
        };
        for (v, x) in phis(f, t).into_iter().zip(takes) {
            if let (Inst::Phi(incoming), Some(x)) = (f.inst_mut(v), x) {
                incoming.push((from, x));
            }
        }
    }
    let place = |t: Block| instead.iter().find(|i| i.0 == t).map_or(t, |i| i.1);
    default = place(default);
    cases.extend(more.into_iter().map(|(k, t)| (k, place(t))));
    f.block_mut(b).term = Term::Switch(x, cases, default);
    true
}

/// Computes what a `switch` of consecutive numbers brings to the one block
/// all its cases go to. Returns whether it changed.
fn compute(f: &mut Function, b: Block) -> bool {
    let Term::Switch(x, cases, default) = &f.block(b).term else { return false };
    let (x, default, n) = (*x, *default, cases.len() as u64);
    let Some(tx) = f.ty(x).filter(|&t| t.is_int() && t != Type::Ptr) else { return false };
    if n < 3 {
        return false;
    }
    let mut cases = cases.clone();
    cases.sort_unstable_by_key(|c| c.0);
    let low = cases[0].0;
    if cases.iter().enumerate().any(|(i, c)| c.0 != low.wrapping_add(i as u64)) {
        return false;
    }
    // Where a case goes, past a block that only jumps, constants aside, and
    // the block it is entered from.
    let idle =
        |t: Block| f.block(t).insts.iter().all(|&v| matches!(f.inst(v), Inst::Iconst(_)) || f.inst(v).is_debug());
    let way = |t: Block| match f.block(t).term {
        Term::Jump(to) if idle(t) && t != f.entry() => (to, t),
        _ => (t, b),
    };
    let (to, _) = way(cases[0].1);
    if to == b || phis(f, to).is_empty() {
        return false;
    }
    let mut takes: Vec<Vec<Option<Value>>> = vec![];
    for c in &cases {
        let (t, from) = way(c.1);
        if t != to {
            return false;
        }
        takes.push(brought(f, to, from));
    }
    // Each phi takes one value everywhere, or `first + step * (x - low)`.
    enum Takes {
        One(Value),
        Constant(Type, u64),
        Line(Type, u64, u64),
    }
    let mut lines = vec![];
    let all = phis(f, to);
    for (i, &v) in all.iter().enumerate() {
        let Some(values) = takes.iter().map(|t| t[i]).collect::<Option<Vec<Value>>>() else { return false };
        if values.iter().all(|&y| y == values[0]) {
            lines.push(Takes::One(values[0]));
            continue;
        }
        let Some(t) = f.ty(v).filter(|&t| t.is_int() && t != Type::Ptr) else { return false };
        let Some(k) = values.iter().map(|&y| int_const(f, y)).collect::<Option<Vec<u64>>>() else { return false };
        let step = k[1].wrapping_sub(k[0]) & t.mask();
        let line = |(i, &y): (usize, &u64)| y & t.mask() == k[0].wrapping_add(step.wrapping_mul(i as u64)) & t.mask();
        // (Up or down by one: more would take a product.)
        if !k.iter().enumerate().all(line) || step > 1 && step != t.mask() {
            return false;
        }
        lines.push(if step == 0 { Takes::Constant(t, k[0]) } else { Takes::Line(t, k[0], step) });
    }
    if !lines.iter().any(|l| matches!(l, Takes::Line(..))) {
        return false;
    }
    let site = f.block(b).site;
    let add = |f: &mut Function, to: Block, inst: Inst, t: Type| {
        let v = f.add_inst(inst, Some(t));
        f.insts[v.index()].site = site;
        f.block_mut(to).insts.push(v);
        v
    };
    let near = f.add_block();
    let place = if low == 0 {
        x
    } else {
        let k = add(f, b, Inst::Iconst(low), tx);
        add(f, b, Inst::Bin(BinOp::Sub, x, k, Wrap::NONE), tx)
    };
    let last = add(f, b, Inst::Iconst(n - 1), tx);
    let within = add(f, b, Inst::Icmp(ICond::Ule, place, last), Type::I8);
    let old = unique_succs(f, b);
    f.block_mut(b).term = Term::Br(within, near, default);
    f.block_mut(near).term = Term::Jump(to);
    f.block_mut(near).site = site;
    for (v, line) in all.into_iter().zip(lines) {
        let y = match line {
            Takes::One(y) => y,
            Takes::Constant(t, k) => add(f, near, Inst::Iconst(k), t),
            Takes::Line(t, first, step) => {
                let cast = match t.bits().cmp(&tx.bits()) {
                    std::cmp::Ordering::Less => Some(CastOp::Trunc),
                    std::cmp::Ordering::Equal => None,
                    std::cmp::Ordering::Greater => Some(CastOp::Zext),
                };
                let y = cast.map_or(place, |op| add(f, near, Inst::Cast(op, place), t));
                let k = add(f, near, Inst::Iconst(first), t);
                match step {
                    1 if first == 0 => y,
                    1 => add(f, near, Inst::Bin(BinOp::Add, y, k, Wrap::NONE), t),
                    _ => add(f, near, Inst::Bin(BinOp::Sub, k, y, Wrap::NONE), t),
                }
            }
        };
        if let Inst::Phi(incoming) = f.inst_mut(v) {
            incoming.push((near, y));
        }
    }
    for s in old {
        drop_phi_entries_if_no_edge(f, s, b);
    }
    true
}
