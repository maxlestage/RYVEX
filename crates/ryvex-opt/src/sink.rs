//! What is computed before a branch and read only after it, on ways that do
//! not always run, is computed there: `size_t n = end - p; if (rare) f(n);`,
//! or what [`crate::licm`] put before the loop of an interpreter for a few of
//! its instructions, which would wait for them in memory.
//!
//! An instruction goes where its value is read, one copy for each block that
//! reads it, when these blocks run less often, all together, than its own: how
//! often is what the shape of the code says ([`frequencies`]: ten turns for a
//! loop, a branch half of the times on each side, each case of a `switch` as
//! often as the others). Only pure instructions of about one machine
//! instruction go: no load, whose memory may change on the way, nothing that
//! may stop the program, no constant (the backends compute these where they
//! are read). The last instructions go first, so that what they read may
//! follow them.
//!
//! It runs once the rest is done: [`crate::licm`] would take back from the
//! loops what goes in them. The marks for a debugger do not count as readers:
//! the variable has its value from where the value is computed on, and none
//! before.

use crate::util::{forget_removed, phis};
use ryvex_ir::analysis::{Cfg, DomTree, loops};
use ryvex_ir::{BinOp, Block, Function, Inst, Term, Value};

/// The most copies of an instruction: past the first, each makes the code
/// longer.
const COPIES: usize = 4;
/// How many times less often than its block the readers of an instruction
/// run, at least, for one copy and for more.
const LESS: f64 = 0.75;
const LESS_FOR_COPIES: f64 = 0.5;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    if cfg.rpo.len() < 2 {
        return false;
    }
    let often = frequencies(f, &cfg);
    // The blocks that read each value, each once: where a phi takes one, the
    // block it comes from.
    let mut readers: Vec<Vec<Block>> = vec![vec![]; f.insts.len()];
    let read = |readers: &mut Vec<Vec<Block>>, x: Value, b: Block| {
        let to = &mut readers[x.index()];
        if to.last() != Some(&b) && !to.contains(&b) {
            to.push(b);
        }
    };
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => {
                    incoming.iter().filter(|e| cfg.reachable(e.0)).for_each(|&(p, x)| read(&mut readers, x, p))
                }
                inst if inst.is_debug() => {}
                inst => inst.for_each_arg(|x| read(&mut readers, x, b)),
            }
        }
        if let Some(x) = f.block(b).term.arg() {
            read(&mut readers, x, b);
        }
    }
    let mut gone = vec![false; f.insts.len()];
    let mut changed = false;
    for &b in cfg.rpo.iter().rev() {
        for i in (0..f.block(b).insts.len()).rev() {
            let v = f.block(b).insts[i];
            let to = &readers[v.index()];
            if to.is_empty() || to.len() > COPIES || !goes(f.inst(v)) || to.contains(&b) {
                continue;
            }
            // After a call that may unwind, nothing runs but on the ways out.
            if to.iter().any(|&u| matches!(f.block(u).term, Term::Invoke(..))) {
                continue;
            }
            let all: f64 = to.iter().map(|u| often[u.index()]).sum();
            let most = if to.len() == 1 { LESS } else { LESS_FOR_COPIES };
            if all > most * often[b.index()] {
                continue;
            }
            let to = std::mem::take(&mut readers[v.index()]);
            for &u in &to {
                let (inst, ty) = (f.inst(v).clone(), f.ty(v));
                inst.for_each_arg(|x| read(&mut readers, x, u));
                let c = f.add_inst(inst, ty);
                let data = f.insts[v.index()].clone();
                f.copy_marks(c, &data);
                write(f, u, v, c);
            }
            // Its operands are no longer read here, but for the others.
            let mut left = vec![];
            f.inst(v).for_each_arg(|x| left.push(x));
            f.block_mut(b).insts.remove(i);
            for x in left {
                if !reads(f, b, x) {
                    readers[x.index()].retain(|&u| u != b);
                }
            }
            gone[v.index()] = true;
            changed = true;
        }
    }
    if changed {
        forget_removed(f, |x| gone.get(x.index()).is_some_and(|&g| g));
    }
    changed
}

/// Whether an instruction may go: pure, and about one instruction of the
/// machine.
fn goes(inst: &Inst) -> bool {
    match inst {
        Inst::Bin(op, ..) => !matches!(op, BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem),
        Inst::Unary(..) | Inst::Cast(..) | Inst::Icmp(..) | Inst::Fcmp(..) | Inst::Select(..) => true,
        _ => false,
    }
}

/// Whether the block `b` reads `x`, itself or by a phi after it.
fn reads(f: &Function, b: Block, x: Value) -> bool {
    let mut any = f.block(b).term.arg() == Some(x);
    for &v in &f.block(b).insts {
        let inst = f.inst(v);
        if !inst.is_debug() && !matches!(inst, Inst::Phi(_)) {
            inst.for_each_arg(|a| any |= a == x);
        }
    }
    any || f
        .block(b)
        .term
        .successors()
        .into_iter()
        .any(|s| phis(f, s).into_iter().any(|p| matches!(f.inst(p), Inst::Phi(incoming) if incoming.contains(&(b, x)))))
}

/// Puts `c`, a copy of `v`, in the block `b`, before the first instruction
/// that reads `v`, and has the block read it.
fn write(f: &mut Function, b: Block, v: Value, c: Value) {
    let insts = f.block(b).insts.clone();
    let mut at = None;
    for (i, &u) in insts.iter().enumerate() {
        let inst = f.inst_mut(u);
        if inst.is_debug() || matches!(inst, Inst::Phi(_)) {
            continue;
        }
        let mut here = false;
        inst.map_args(|a| {
            if *a == v {
                (*a, here) = (c, true);
            }
        });
        // The other results of the function are set last.
        if here || matches!(f.inst(u), Inst::RetExtra(..)) {
            at = at.or(Some(i));
        }
    }
    f.block_mut(b).insts.insert(at.unwrap_or(insts.len()), c);
    let term = &mut f.block_mut(b).term;
    if term.arg() == Some(v) {
        term.map_arg(|a| *a = c);
    }
    for s in f.block(b).term.successors() {
        for p in phis(f, s) {
            if let Inst::Phi(incoming) = f.inst_mut(p) {
                incoming.iter_mut().filter(|e| **e == (b, v)).for_each(|e| e.1 = c);
            }
        }
    }
}

/// How often each block runs for one run of the function, by the shape of the
/// code: ten turns for a loop, one way out of it in ten turns, the other
/// branches as often on each side.
fn frequencies(f: &Function, cfg: &Cfg) -> Vec<f64> {
    const TURNS: f64 = 10.0;
    let dom = DomTree::new(cfg);
    let mut all = loops(cfg, &dom);
    // The innermost loop of each block, the outer loops first.
    all.sort_by_key(|l| l.depth);
    let mut within: Vec<Option<usize>> = vec![None; f.blocks.len()];
    for (i, l) in all.iter().enumerate() {
        l.blocks.iter().for_each(|b| within[b.index()] = Some(i));
    }
    let mut often = vec![0.0; f.blocks.len()];
    often[f.entry().index()] = 1.0;
    for &b in &cfg.rpo {
        if within[b.index()].is_some_and(|l| all[l].header == b) {
            often[b.index()] *= TURNS;
        }
        let stays = |s: Block| within[b.index()].is_none_or(|l| all[l].contains(s));
        let to = f.block(b).term.successors();
        for &s in &to {
            let share = match to[..] {
                [x, y] if stays(x) != stays(y) => {
                    if stays(s) {
                        1.0 - 1.0 / TURNS
                    } else {
                        1.0 / TURNS
                    }
                }
                _ if matches!(f.block(b).term, Term::Invoke(..)) => (to[0] == s) as u32 as f64,
                _ => 1.0 / to.len() as f64,
            };
            // What goes back to a loop is in its turns.
            if cfg.order[s.index()] > cfg.order[b.index()] {
                often[s.index()] += often[b.index()] * share;
            }
        }
    }
    often
}
