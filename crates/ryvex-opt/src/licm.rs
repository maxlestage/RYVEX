//! Loop-invariant code motion.
//!
//! In each natural loop, innermost first, the instructions that compute the
//! same thing on every iteration (pure, unable to stop the program, and whose
//! operands are defined outside the loop or are themselves invariant) move to
//! the preheader: the single block outside the loop that jumps to its header.
//! When the header has no such block, one is made, and the phis of the header
//! take the values from outside through it.

use crate::util::{division_may_trap, phis};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops, positions};
use ryvex_ir::{Block, Function, Inst, Term, Value};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    let mut done: Vec<Block> = vec![];
    loop {
        let cfg = Cfg::new(f);
        let dom = DomTree::new(&cfg);
        let all = loops(&cfg, &dom);
        let Some(l) = all.iter().filter(|l| !done.contains(&l.header)).max_by_key(|l| l.depth) else {
            return changed;
        };
        done.push(l.header);
        // A landing block is entered by unwinding only: it cannot be given
        // a preheader.
        if f.is_landing(l.header) {
            continue;
        }
        changed |= hoist(f, &cfg, l);
    }
}

/// Whether an instruction can run where it was not going to, as often as wanted.
fn movable(f: &Function, inst: &Inst) -> bool {
    match inst {
        Inst::Bin(..) if !inst.is_pure() => !division_may_trap(f, inst),
        _ => inst.is_pure(),
    }
}

fn hoist(f: &mut Function, cfg: &Cfg, l: &Loop) -> bool {
    let pos = positions(f);
    let mut in_loop: Vec<bool> = pos.iter().map(|p| p.is_some_and(|(b, _)| l.contains(b))).collect();
    let mut moved: Vec<Value> = vec![];
    for &b in cfg.rpo.iter().filter(|&&b| l.contains(b)) {
        for &v in &f.block(b).insts {
            let inst = f.inst(v);
            if matches!(inst, Inst::Phi(_)) || !movable(f, inst) {
                continue;
            }
            let mut invariant = true;
            inst.for_each_arg(|a| invariant &= !in_loop[a.index()]);
            if invariant {
                in_loop[v.index()] = false;
                moved.push(v);
            }
        }
    }
    if moved.is_empty() {
        return false;
    }
    let pre = preheader(f, cfg, l);
    let mut is_moved = vec![false; f.insts.len()];
    for &v in &moved {
        is_moved[v.index()] = true;
    }
    for &b in &l.blocks {
        f.block_mut(b).insts.retain(|v| !is_moved[v.index()]);
    }
    f.block_mut(pre).insts.extend(moved);
    true
}

/// The preheader of a loop, made if needed.
fn preheader(f: &mut Function, cfg: &Cfg, l: &Loop) -> Block {
    let h = l.header;
    let outside: Vec<Block> = cfg.live_preds(h).into_iter().filter(|&p| !l.contains(p)).collect();
    if let [p] = outside[..]
        && f.block(p).term == Term::Jump(h)
    {
        return p;
    }
    let pre = f.add_block();
    f.block_mut(pre).term = Term::Jump(h);
    for &p in &outside {
        f.block_mut(p).term.map_successors(|s| {
            if *s == h {
                *s = pre
            }
        });
    }
    for phi in phis(f, h) {
        let Inst::Phi(incoming) = f.inst(phi).clone() else { unreachable!() };
        let (from_outside, inside): (Vec<_>, Vec<_>) = incoming.into_iter().partition(|(p, _)| outside.contains(p));
        let first = from_outside.first().map(|e| e.1);
        let value = if from_outside.iter().all(|e| Some(e.1) == first) {
            first.expect("a header has a predecessor outside its loop")
        } else {
            let ty = f.value_type(phi);
            let v = f.add_inst(Inst::Phi(from_outside), Some(ty));
            f.block_mut(pre).insts.push(v);
            v
        };
        let mut incoming = inside;
        incoming.push((pre, value));
        *f.inst_mut(phi) = Inst::Phi(incoming);
    }
    pre
}
