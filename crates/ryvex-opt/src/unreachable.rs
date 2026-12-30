//! The ways that lead where the program never goes.
//!
//! The default of a `match` on every variant of an `enum`, what follows
//! `__builtin_unreachable`: a block that ends in [`Term::Unreachable`] and
//! does nothing that shows before is reached by no run of the program, nor
//! is one that can only go to such blocks. A branch with one of them on a
//! side always takes the other, and a switch on a few numbers needs no test
//! for the last one (the backends leave out that of a table of jumps).
//!
//! This is work of the end: until then, a branch says something of the
//! values it reads to the blocks after it, which would be lost.

use crate::dce::is_root;
use crate::util::{drop_phi_entries_if_no_edge, unique_succs};
use ryvex_ir::{Block, Function, Inst, Term};
use std::collections::HashMap;

/// The most cases of a switch whose default is one of them afterwards: more
/// may be a table of jumps.
const FEW: usize = 4;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    if !f.blocks.iter().any(|b| b.term == Term::Unreachable) {
        return false;
    }
    // The blocks from which nothing else than their end is reached.
    let quiet = |f: &Function, b: Block| {
        f.block(b).insts.iter().all(|&v| match f.inst(v) {
            Inst::Store(..) | Inst::Debug(..) => true,
            Inst::LandingPad { .. } => false,
            inst => !is_root(f, inst),
        })
    };
    let quiet: Vec<bool> = f.block_ids().map(|b| quiet(f, b)).collect();
    let mut never = vec![false; f.blocks.len()];
    loop {
        let mut more = false;
        for b in f.block_ids().rev() {
            if never[b.index()] || !quiet[b.index()] {
                continue;
            }
            let dead = match &f.block(b).term {
                Term::Unreachable => true,
                Term::Jump(_) | Term::Br(..) | Term::Switch(..) => {
                    f.block(b).term.successors().iter().all(|s| never[s.index()])
                }
                _ => false,
            };
            never[b.index()] = dead;
            more |= dead;
        }
        if !more {
            break;
        }
    }
    let mut changed = false;
    for b in f.block_ids() {
        let is = |b: Block| never[b.index()];
        let new = match &f.block(b).term {
            _ if is(b) => continue,
            Term::Br(_, t, e) if is(*t) != is(*e) => Term::Jump(if is(*t) { *e } else { *t }),
            Term::Switch(x, cases, default) if cases.iter().any(|c| is(c.1)) || is(*default) => {
                let mut left: Vec<(u64, Block)> = cases.iter().copied().filter(|c| !is(c.1)).collect();
                let mut default = *default;
                if is(default) && !left.is_empty() && left.len() <= FEW {
                    // The block of most of the numbers, the last of them.
                    let mut count: HashMap<Block, usize> = HashMap::new();
                    left.iter().for_each(|c| *count.entry(c.1).or_default() += 1);
                    default = left.iter().rev().max_by_key(|c| (count[&c.1], c.0)).expect("a case").1;
                    left.retain(|c| c.1 != default);
                }
                match left.is_empty() {
                    true => Term::Jump(default),
                    false if left.len() == cases.len() => continue,
                    false => Term::Switch(*x, left, default),
                }
            }
            _ => continue,
        };
        let old = unique_succs(f, b);
        f.block_mut(b).term = new;
        for s in old {
            drop_phi_entries_if_no_edge(f, s, b);
        }
        changed = true;
    }
    if changed {
        crate::simplify_cfg::run(f);
        crate::dce::run(f);
    }
    changed
}
