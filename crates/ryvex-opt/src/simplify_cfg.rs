//! Simplification of the control-flow graph.
//!
//! Repeated until nothing changes:
//! - branches on constants, `br c, X, X`, and switches on constants or whose
//!   cases all go to the default become jumps;
//! - unreachable blocks are removed and the others renumbered (the entry stays
//!   `b0`), and phi entries for edges that no longer exist are dropped;
//! - phis with a single incoming value, or the same value from everywhere, are
//!   replaced by that value;
//! - a block whose only predecessor jumps to it unconditionally is merged into
//!   that predecessor;
//! - an empty block that only jumps elsewhere is skipped, when the phis of its
//!   target allow it.

use crate::util::{
    Replacements, drop_phi_entries_if_no_edge, int_const, phis, remove_marked, rename_phi_pred, unique_succs,
};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{Block, Function, Inst, Term, Value};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // Every step makes the function smaller, so this ends; the bound is a
    // safety net.
    for _ in 0..10_000 {
        let mut round = fold_terminators(f);
        round |= fold_known_branches(f);
        round |= remove_unreachable(f);
        round |= simplify_phis(f);
        round |= merge_blocks(f);
        round |= skip_forwarders(f);
        if !round {
            break;
        }
        changed = true;
    }
    changed
}

/// Turns branches whose target is known into jumps.
fn fold_terminators(f: &mut Function) -> bool {
    let mut changed = false;
    for b in f.block_ids() {
        let new = match &f.block(b).term {
            Term::Br(_, t, e) if t == e => Some(Term::Jump(*t)),
            Term::Br(c, t, e) => int_const(f, *c).map(|x| Term::Jump(if x != 0 { *t } else { *e })),
            Term::Switch(x, cases, default) => match int_const(f, *x) {
                Some(k) => Some(Term::Jump(cases.iter().find(|c| c.0 == k).map_or(*default, |c| c.1))),
                None if cases.iter().all(|c| c.1 == *default) => Some(Term::Jump(*default)),
                None => None,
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

/// Folds the branches on a condition that a dominating branch already
/// decided. A block entered by one edge only, the `then` edge of `br c, t, e`,
/// runs with `c` true, and so does every block it dominates (`false` on the
/// `else` side); a branch on `c` there always goes the same way.
fn fold_known_branches(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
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
    let mut folds = vec![];
    for &x in &cfg.rpo {
        let Term::Br(c, t, e) = f.block(x).term else { continue };
        if t == e {
            continue;
        }
        let mut d = x;
        loop {
            if let Some((c2, value)) = fact[d.index()]
                && c2 == c
            {
                folds.push((x, if value { t } else { e }));
                break;
            }
            match dom.idom[d.index()] {
                Some(up) if up != d => d = up,
                _ => break,
            }
        }
    }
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
    let cfg = Cfg::new(f);
    let mut changed = false;
    // Phi entries for blocks that are not reachable predecessors.
    for &b in &cfg.rpo {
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
        return changed;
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
    true
}

/// Replaces phis whose incoming values (other than the phi itself) are all
/// the same value.
fn simplify_phis(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    for &b in &cfg.rpo {
        for v in phis(f, b) {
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
            }
        }
    }
    repl.apply(f);
    remove_marked(f, &dead)
}

/// Merges blocks into their single predecessor, when that predecessor jumps
/// to them unconditionally.
fn merge_blocks(f: &mut Function) -> bool {
    let mut changed = false;
    loop {
        let cfg = Cfg::new(f);
        let found = cfg.rpo.iter().copied().find_map(|b| {
            let preds = &cfg.preds[b.index()];
            if b == f.entry() || preds.len() != 1 {
                return None;
            }
            let p = preds[0];
            (p != b && f.block(p).term == Term::Jump(b)).then_some((p, b))
        });
        let Some((p, b)) = found else { return changed };
        changed = true;
        // The phis of b have one entry, from p.
        let block_phis = phis(f, b);
        for &v in &block_phis {
            let Inst::Phi(incoming) = f.inst(v).clone() else { unreachable!() };
            let x = incoming.iter().find(|e| e.0 == p).expect("the phi lists its predecessor").1;
            f.replace_uses(v, x);
            *f.inst_mut(v) = Inst::Nop;
        }
        let data = std::mem::replace(f.block_mut(b), ryvex_ir::BlockData { insts: vec![], term: Term::Trap });
        let target = f.block_mut(p);
        target.insts.extend(data.insts.into_iter().skip(block_phis.len()));
        target.term = data.term;
        for s in unique_succs(f, p) {
            rename_phi_pred(f, s, b, p);
        }
    }
}

/// Skips blocks that hold nothing but a jump: their predecessors go straight
/// to the target, when the phis of the target allow it.
fn skip_forwarders(f: &mut Function) -> bool {
    let mut changed = false;
    loop {
        let cfg = Cfg::new(f);
        let mut done = false;
        for &b in &cfg.rpo {
            let Term::Jump(t) = f.block(b).term else { continue };
            if b == f.entry() || t == b || !f.block(b).insts.is_empty() {
                continue;
            }
            let preds = cfg.live_preds(b);
            let target_phis = phis(f, t);
            // The value each phi of t takes from b.
            let from_b: Vec<_> = target_phis
                .iter()
                .map(|&v| match f.inst(v) {
                    Inst::Phi(incoming) => incoming.iter().find(|e| e.0 == b).map(|e| e.1),
                    _ => None,
                })
                .collect();
            if from_b.iter().any(Option::is_none) {
                continue;
            }
            // A predecessor that already goes to t must bring the same values.
            let conflict = preds.iter().any(|&p| {
                f.block(p).term.successors().contains(&t)
                    && target_phis.iter().zip(&from_b).any(|(&v, &vb)| match f.inst(v) {
                        Inst::Phi(incoming) => incoming.iter().find(|e| e.0 == p).map(|e| e.1) != vb,
                        _ => true,
                    })
            });
            if conflict {
                continue;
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
            changed = true;
            done = true;
            break;
        }
        if !done {
            return changed;
        }
    }
}
