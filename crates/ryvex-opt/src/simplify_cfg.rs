//! Simplification of the control-flow graph.
//!
//! Repeated until nothing changes:
//! - branches on constants, `br c, X, X`, and switches on constants or whose
//!   cases all go to the default become jumps, and a switch on one of two
//!   constants a branch;
//! - unreachable blocks are removed and the others renumbered (the entry stays
//!   `b0`), and phi entries for edges that no longer exist are dropped;
//! - phis with a single incoming value, or the same value from everywhere, are
//!   replaced by that value;
//! - a block whose only predecessor jumps to it unconditionally is merged into
//!   that predecessor;
//! - an empty block that only jumps elsewhere is skipped, when the phis of its
//!   target allow it.

use crate::fold::not_null;
use crate::util::{
    Replacements, drop_phi_entries_if_no_edge, int_const, only_debug, phi_count, phis, remove_marked, rename_phi_pred,
    unique_succs,
};
use ryvex_ir::analysis::{Cfg, DomTree, possible_bits};
use ryvex_ir::{Block, DebugValue, Function, Inst, Life, Term, Value, is_life_mark, life_mark};
use std::collections::HashMap;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // The graph of the function, shared by the steps while none of them
    // changes a terminator or the blocks (most of them, most of the time).
    let mut cfg: Option<Cfg> = None;
    // Every step makes the function smaller, so this ends; the bound is a
    // safety net.
    for _ in 0..10_000 {
        let mut round = false;
        if fold_terminators(f) {
            round = true;
            cfg = None;
        }
        round |= step(f, &mut cfg, fold_known_branches);
        let g = cfg.take().unwrap_or_else(|| Cfg::new(f));
        let (dropped, renumbered) = remove_unreachable_in(f, &g);
        round |= dropped || renumbered;
        let g = if renumbered { Cfg::new(f) } else { g };
        // Only phis change in simplify_phis: the graph stays.
        round |= simplify_phis(f, &g);
        cfg = Some(g);
        round |= step(f, &mut cfg, merge_blocks);
        round |= step(f, &mut cfg, skip_forwarders);
        if !round {
            break;
        }
        changed = true;
    }
    changed
}

/// Runs a step with the graph of `f` (made if it is not there), which it
/// keeps unless the step changed something.
fn step(f: &mut Function, cfg: &mut Option<Cfg>, run: fn(&mut Function, &Cfg) -> bool) -> bool {
    let g = cfg.take().unwrap_or_else(|| Cfg::new(f));
    let changed = run(f, &g);
    if !changed {
        *cfg = Some(g);
    }
    changed
}

/// Turns branches whose target is known into jumps.
fn fold_terminators(f: &mut Function) -> bool {
    let mut changed = false;
    for b in f.block_ids() {
        let new = match &f.block(b).term {
            Term::Br(_, t, e) if t == e => Some(Term::Jump(*t)),
            Term::Br(c, t, e) => match int_const(f, *c) {
                Some(x) => Some(Term::Jump(if x != 0 { *t } else { *e })),
                None => not_null(f, *c, 8).then_some(Term::Jump(*t)),
            },
            Term::Switch(x, cases, default) => match int_const(f, *x) {
                Some(k) => Some(Term::Jump(cases.iter().find(|c| c.0 == k).map_or(*default, |c| c.1))),
                None if cases.iter().all(|c| c.1 == *default) => Some(Term::Jump(*default)),
                // One of two numbers: the discriminant of an `Option` that
                // Rust makes of whether a pointer is null.
                None if let Inst::Select(c, a, b) = *f.inst(*x)
                    && let (Some(j), Some(k)) = (int_const(f, a), int_const(f, b)) =>
                {
                    let to = |k: u64| cases.iter().find(|c| c.0 == k).map_or(*default, |c| c.1);
                    Some(Term::Br(c, to(j), to(k)))
                }
                None => all_cases(f, *x, cases, *default),
            },
            _ => None,
        };
        if let Some(new) = new {
            let old = unique_succs(f, b);
            f.block_mut(b).term = new;
            for s in old {
                drop_phi_entries_if_no_edge(f, s, b);
            }
            changed = true;
        }
    }
    changed
}

/// A `switch` without its default where the bits `x` may have give no value
/// but those of the cases (`switch (x & 3)` with four of them): the last one
/// takes its place.
fn all_cases(f: &Function, x: Value, cases: &[(u64, Block)], default: Block) -> Option<Term> {
    let bits = possible_bits(f, x, 4);
    if bits.count_ones() > 8 || cases.last().is_none_or(|c| c.1 == default) {
        return None;
    }
    let mut values: Vec<u64> = cases.iter().map(|c| c.0).filter(|k| k & !bits == 0).collect();
    values.sort_unstable();
    values.dedup();
    if values.len() != 1 << bits.count_ones() {
        return None;
    }
    let (&(_, last), rest) = cases.split_last()?;
    Some(if rest.is_empty() { Term::Jump(last) } else { Term::Switch(x, rest.to_vec(), last) })
}

/// Folds the branches on a condition that a dominating branch already
/// decided. A block entered by one edge only, the `then` edge of `br c, t, e`,
/// runs with `c` true, and so does every block it dominates (`false` on the
/// `else` side); a branch on `c` there always goes the same way.
fn fold_known_branches(f: &mut Function, cfg: &Cfg) -> bool {
    let mut fact: Vec<Option<(Value, bool)>> = vec![None; f.blocks.len()];
    for &b in &cfg.rpo {
        let mut edges = cfg.preds[b.index()].iter().filter(|&&p| cfg.reachable(p));
        let (Some(&p), None) = (edges.next(), edges.next()) else { continue };
        if let Term::Br(c, t, e) = f.block(p).term
            && t != e
        {
            fact[b.index()] = Some((c, b == t));
        }
    }
    // A block knows its condition from the branch of its predecessor, which
    // it cannot dominate (the entry has no predecessor): a branch is folded
    // only when another branch reads the same condition. Most of the time
    // none does, and the dominators are not needed.
    let mut branches: HashMap<Value, u32> = HashMap::new();
    for &x in &cfg.rpo {
        if let Term::Br(c, t, e) = f.block(x).term
            && t != e
        {
            *branches.entry(c).or_default() += 1;
        }
    }
    if !fact.iter().flatten().any(|(c, _)| branches.get(c).is_some_and(|&n| n > 1)) {
        return false;
    }
    let dom = DomTree::new(cfg);
    // The branches are visited down the dominator tree, with what the
    // dominators of the block (itself included) know of each condition, the
    // nearest one last: one walk, however deep the tree is.
    let mut known: HashMap<Value, Vec<bool>> = HashMap::new();
    let mut folds = vec![];
    let mut stack: Vec<(Block, bool)> = cfg.rpo.first().map(|&entry| (entry, false)).into_iter().collect();
    while let Some((x, leaving)) = stack.pop() {
        let own = fact[x.index()];
        if leaving {
            if let Some((c, _)) = own {
                known.get_mut(&c).and_then(Vec::pop);
            }
            continue;
        }
        if let Some((c, value)) = own {
            known.entry(c).or_default().push(value);
        }
        stack.push((x, true));
        stack.extend(dom.children[x.index()].iter().rev().map(|&c| (c, false)));
        let Term::Br(c, t, e) = f.block(x).term else { continue };
        if t == e {
            continue;
        }
        if let Some(&value) = known.get(&c).and_then(|v| v.last()) {
            folds.push((x, if value { t } else { e }));
        }
    }
    folds.sort_by_key(|&(x, _)| cfg.order[x.index()]);
    for &(x, to) in &folds {
        let old = unique_succs(f, x);
        f.block_mut(x).term = Term::Jump(to);
        for s in old {
            drop_phi_entries_if_no_edge(f, s, x);
        }
    }
    !folds.is_empty()
}

/// Removes the blocks the entry cannot reach, renumbering the others in
/// order, and drops the phi entries of edges that do not exist. Returns
/// whether the function changed.
pub(crate) fn remove_unreachable(f: &mut Function) -> bool {
    let (dropped, renumbered) = remove_unreachable_in(f, &Cfg::new(f));
    dropped || renumbered
}

/// [`remove_unreachable`], with the graph of `f`. Returns whether phi entries
/// were dropped, and whether blocks were removed (the graph is then that of
/// another function).
fn remove_unreachable_in(f: &mut Function, cfg: &Cfg) -> (bool, bool) {
    let mut changed = false;
    // Phi entries for blocks that are not reachable predecessors.
    for &b in &cfg.rpo {
        if phi_count(f, b) == 0 {
            continue;
        }
        let preds = cfg.live_preds(b);
        for v in phis(f, b) {
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                let before = incoming.len();
                incoming.retain(|(p, _)| preds.binary_search(p).is_ok());
                changed |= incoming.len() != before;
            }
        }
    }
    if cfg.rpo.len() == f.blocks.len() {
        return (changed, false);
    }
    let mut new_index: Vec<Option<Block>> = vec![None; f.blocks.len()];
    let mut next = 0;
    for b in f.block_ids() {
        if cfg.reachable(b) {
            new_index[b.index()] = Some(Block(next));
            next += 1;
        }
    }
    let old = std::mem::take(&mut f.blocks);
    for (i, mut data) in old.into_iter().enumerate() {
        if new_index[i].is_none() {
            for v in data.insts {
                f.insts[v.index()].inst = Inst::Nop;
            }
            continue;
        }
        data.term.map_successors(|s| *s = new_index[s.index()].expect("a reachable block goes to reachable blocks"));
        f.blocks.push(data);
    }
    for b in f.block_ids() {
        for v in phis(f, b) {
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                for (p, _) in incoming.iter_mut() {
                    *p = new_index[p.index()].expect("entries of unreachable blocks were dropped");
                }
            }
        }
    }
    (changed, true)
}

/// Replaces phis whose incoming values (other than the phi itself) are all
/// the same value.
fn simplify_phis(f: &mut Function, cfg: &Cfg) -> bool {
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut any = false;
    for &b in &cfg.rpo {
        for i in 0..phi_count(f, b) {
            let v = f.block(b).insts[i];
            let Inst::Phi(incoming) = f.inst(v) else { unreachable!() };
            let mut only = None;
            let mut several = false;
            for &(_, x) in incoming {
                let x = repl.resolve(x);
                if x == v || only == Some(x) {
                    continue;
                }
                if only.is_some() {
                    several = true;
                    break;
                }
                only = Some(x);
            }
            if let (Some(x), false) = (only, several) {
                repl.set(v, x);
                dead[v.index()] = true;
                any = true;
            }
        }
    }
    if !any {
        return false;
    }
    repl.apply(f);
    remove_marked(f, &dead)
}

/// Merges blocks into their single predecessor, when that predecessor jumps
/// to them unconditionally.
fn merge_blocks(f: &mut Function, cfg: &Cfg) -> bool {
    // One pass: merging `b` into `p` gives the edges of `b` to `p` and
    // changes no count of incoming edges, so the graph is computed once; the
    // phis of the merged blocks are replaced together at the end.
    let mut repl = Replacements::new(f);
    let mut merged = vec![false; f.blocks.len()];
    let mut changed = false;
    for &p in &cfg.rpo {
        if merged[p.index()] {
            continue;
        }
        while let Term::Jump(b) = f.block(p).term {
            if b == f.entry() || b == p || cfg.preds[b.index()].len() != 1 {
                break;
            }
            changed = true;
            merged[b.index()] = true;
            // The phis of b have one entry, from p.
            let block_phis = phis(f, b);
            for &v in &block_phis {
                let Inst::Phi(incoming) = f.inst(v) else { unreachable!() };
                let x = incoming.iter().find(|e| e.0 == p).expect("the phi lists its predecessor").1;
                repl.set(v, x);
                *f.inst_mut(v) = Inst::Nop;
            }
            let data = std::mem::replace(
                f.block_mut(b),
                ryvex_ir::BlockData { insts: vec![], term: Term::Trap, site: ryvex_ir::Site::NONE },
            );
            let target = f.block_mut(p);
            target.insts.extend(data.insts.into_iter().skip(block_phis.len()));
            target.term = data.term;
            target.site = data.site;
            for s in unique_succs(f, p) {
                rename_phi_pred(f, s, b, p);
            }
        }
    }
    repl.apply(f);
    changed
}

/// Skips blocks that hold nothing but a jump: their predecessors go straight
/// to the target, when the phis of the target allow it.
fn skip_forwarders(f: &mut Function, cfg: &Cfg) -> bool {
    // One pass, the predecessors kept up to date as blocks are skipped.
    let mut live_preds: Vec<Option<Vec<Block>>> = vec![None; f.blocks.len()];
    // Made for the marks of a debugger only.
    let mut dom: Option<DomTree> = None;
    let mut changed = false;
    for &b in &cfg.rpo {
        let Term::Jump(t) = f.block(b).term else { continue };
        if b == f.entry() || t == b || !only_debug(f, b) {
            continue;
        }
        let preds = live_preds[b.index()].take().unwrap_or_else(|| cfg.live_preds(b));
        let target_phis = phis(f, t);
        // The value each phi of t takes from b.
        let from_b: Vec<_> = target_phis
            .iter()
            .map(|&v| match f.inst(v) {
                Inst::Phi(incoming) => incoming.iter().find(|e| e.0 == b).map(|e| e.1),
                _ => None,
            })
            .collect();
        // A predecessor that already goes to t must bring the same values.
        let conflict = from_b.iter().any(Option::is_none)
            || preds.iter().any(|&p| {
                f.block(p).term.successors().contains(&t)
                    && target_phis.iter().zip(&from_b).any(|(&v, &vb)| match f.inst(v) {
                        Inst::Phi(incoming) => incoming.iter().find(|e| e.0 == p).map(|e| e.1) != vb,
                        _ => true,
                    })
            });
        if conflict {
            live_preds[b.index()] = Some(preds);
            continue;
        }
        // The marks for a debugger of b go to t: as they are when b was the
        // only way to t, else as what is known on every way.
        let marks = std::mem::take(&mut f.block_mut(b).insts);
        if !marks.is_empty() {
            let of_t = live_preds[t.index()].clone().unwrap_or_else(|| cfg.live_preds(t));
            let ways = if of_t == [b] {
                Ways::This
            } else {
                // Skipping a block leaves the others dominated as they were.
                let dom = dom.get_or_insert_with(|| DomTree::new(cfg));
                let back = of_t.iter().all(|&p| p == b || dom.dominates(t, p));
                if back { Ways::Loop } else { Ways::Others }
            };
            carry_marks(f, t, marks, ways);
        }
        let already: Vec<bool> = preds.iter().map(|&p| f.block(p).term.successors().contains(&t)).collect();
        for &p in &preds {
            f.block_mut(p).term.map_successors(|s| {
                if *s == b {
                    *s = t
                }
            });
        }
        for (&v, vb) in target_phis.iter().zip(from_b) {
            let vb = vb.expect("checked");
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                incoming.retain(|e| e.0 != b);
                for (&p, &had) in preds.iter().zip(&already) {
                    if !had {
                        incoming.push((p, vb));
                    }
                }
            }
        }
        // The predecessors of b are those of t now, and b has none.
        let of_t = live_preds[t.index()].get_or_insert_with(|| cfg.live_preds(t));
        of_t.retain(|&p| p != b);
        of_t.extend(&preds);
        of_t.sort();
        of_t.dedup();
        live_preds[b.index()] = Some(vec![]);
        changed = true;
    }
    changed
}

/// The ways to a block, of which one comes from a block that is skipped.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Ways {
    /// No other.
    This,
    /// The others come back from the loop the block is the start of.
    Loop,
    /// There are others.
    Others,
}

/// Puts the marks for a debugger of a block skipped on its way to `t` at
/// the start of `t` (after its phis): as they are when every way to `t`
/// went through them; else each variable they name is out of scope there if
/// they left it so, and of a value not known otherwise (its value on the
/// other ways may not be the one they gave; its scope is what the ways that
/// meet there say). A variable, or an inlined call, whose scope they start
/// before a loop is in scope in it: nothing else would say so. The marks of
/// the place of a call are left: the block holds no call. So are those of
/// where what is in a slot starts, unless every way goes through them; it
/// may have ended where some do.
pub(crate) fn carry_marks(f: &mut Function, t: Block, mut marks: Vec<Value>, ways: Ways) {
    // What is in a slot has ended on the ways through the block.
    let ends = |&m: &Value| life_mark(f.inst(m)).filter(|l| l.1 != Life::Starts).map(|l| l.0);
    let ended: Vec<Value> = if ways == Ways::This { vec![] } else { marks.iter().filter_map(ends).collect() };
    marks.retain(|&m| {
        let call =
            matches!(f.inst(m), Inst::Debug(_, DebugValue::Line(..))) || ways != Ways::This && is_life_mark(f.inst(m));
        if call {
            *f.inst_mut(m) = Inst::Nop;
        }
        !call
    });
    marks.extend(ended.into_iter().map(|s| f.add_inst(Life::MayEnd.mark(s), None)));
    if marks.is_empty() {
        return;
    }
    let kept = if ways == Ways::This {
        marks
    } else {
        // Those whose scope starts here.
        let start = |&m: &Value| match *f.inst(m) {
            Inst::Debug(var, DebugValue::Declared | DebugValue::Addr(_)) => Some(var),
            _ => None,
        };
        let starts: Vec<u32> = marks.iter().filter_map(start).collect();
        // The last mark of each variable, in their order.
        let mut last: Vec<(u32, Value)> = vec![];
        for &m in &marks {
            let Inst::Debug(var, _) = *f.inst(m) else { continue };
            if is_life_mark(f.inst(m)) {
                continue;
            }
            match last.iter_mut().find(|l| l.0 == var) {
                Some(l) => l.1 = m,
                None => last.push((var, m)),
            }
        }
        let life: Vec<Value> = marks.iter().copied().filter(|&m| is_life_mark(f.inst(m))).collect();
        for &m in &marks {
            if !last.iter().any(|l| l.1 == m) && !life.contains(&m) {
                *f.inst_mut(m) = Inst::Nop;
            }
        }
        for &(var, m) in &last {
            let out = matches!(f.inst(m), Inst::Debug(_, DebugValue::Out));
            let what = match out {
                true => DebugValue::Out,
                false if ways == Ways::Loop && starts.contains(&var) => DebugValue::Declared,
                false => DebugValue::Unknown,
            };
            *f.inst_mut(m) = Inst::Debug(var, what);
        }
        last.into_iter().map(|l| l.1).chain(life).collect()
    };
    let at = phi_count(f, t);
    f.block_mut(t).insts.splice(at..at, kept);
}
