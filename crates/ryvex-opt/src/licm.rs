//! Loop-invariant code motion.
//!
//! In each natural loop, innermost first, the instructions that compute the
//! same thing on every iteration (pure, unable to stop the program, and whose
//! operands are defined outside the loop or are themselves invariant) move to
//! the preheader: the single block outside the loop that jumps to its header.
//! When the header has no such block, one is made, and the phis of the header
//! take the values from outside through it.

use crate::util::{division_may_trap, phis};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{Block, Function, Inst, Term, Value};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    let mut done: Vec<Block> = vec![];
    // The graph and its loops, made again only when a preheader is added
    // (moving instructions changes neither).
    let mut graph: Option<(Cfg, Vec<Loop>)> = None;
    loop {
        let (cfg, all) = graph.get_or_insert_with(|| {
            let cfg = Cfg::new(f);
            let all = loops(&cfg, &DomTree::new(&cfg));
            (cfg, all)
        });
        let Some(l) = all.iter().filter(|l| !done.contains(&l.header)).max_by_key(|l| l.depth) else {
            return changed;
        };
        done.push(l.header);
        // A landing block is entered by unwinding only: it cannot be given
        // a preheader.
        if f.is_landing(l.header) {
            continue;
        }
        let blocks = f.blocks.len();
        changed |= hoist(f, cfg, l);
        if f.blocks.len() != blocks {
            graph = None;
        }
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
    // The values defined in the loop, and its blocks in reverse postorder:
    // read from the loop alone, not from the whole function.
    let mut in_loop = vec![false; f.insts.len()];
    for &b in &l.blocks {
        for &v in &f.block(b).insts {
            in_loop[v.index()] = true;
        }
    }
    let mut blocks: Vec<Block> = l.blocks.iter().copied().filter(|&b| cfg.reachable(b)).collect();
    blocks.sort_by_key(|b| cfg.order[b.index()]);
    let mut moved: Vec<Value> = vec![];
    for &b in &blocks {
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

/// The preheader of a loop, made if needed: the single block outside the
/// loop that jumps to its header.
pub(crate) fn preheader(f: &mut Function, cfg: &Cfg, l: &Loop) -> Block {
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
