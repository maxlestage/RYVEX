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
//! A sum of 64 bits that the loads and the stores of its block have as their
//! address, and that only other blocks read otherwise, goes too: `p + 1` in
//! `if (p[1] == p[1 - d]) f(p + 1);` is the offset of both loads (see
//! [`offsets`]).
//!
//! It runs once the rest is done: [`crate::licm`] would take back from the
//! loops what goes in them. The marks for a debugger do not count as readers:
//! the variable has its value from where the value is computed on, and none
//! before.

use crate::util::{forget_removed, phis};
use ryvex_ir::analysis::{Cfg, DomTree, loops};
use ryvex_ir::{BinOp, Block, CastOp, Function, Inst, Term, Type, Value, Wrap};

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
    let folded = offsets(f, &cfg, &often);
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
    let mut changed = folded;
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

/// The offsets that the loads and the stores of every target have room for.
const NEAR: std::ops::RangeInclusive<i64> = -256..=2047;

/// What reads a value: an instruction, or something else (a phi, on the way
/// from the block; what ends the block).
type Reader = (Block, Option<Value>);

/// For each sum `y = x + k` of an `i64` and a constant that nothing in its
/// block reads but as the address of loads and stores, or in the sum with
/// another value that is only such an address, and that the others blocks
/// read less often: `k` goes to the offsets of these accesses, whose
/// addresses are made of `x`. Returns whether the function changed; `y` is
/// then read nowhere in its block.
fn offsets(f: &mut Function, cfg: &Cfg, often: &[f64]) -> bool {
    let mut readers: Vec<Vec<Reader>> = vec![vec![]; f.insts.len()];
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => incoming.iter().for_each(|&(p, x)| readers[x.index()].push((p, None))),
                inst if inst.is_debug() => {}
                inst => inst.for_each_arg(|x| readers[x.index()].push((b, Some(v)))),
            }
        }
        if let Some(x) = f.block(b).term.arg() {
            readers[x.index()].push((b, None));
        }
    }
    let mut changed = false;
    for &b in &cfg.rpo {
        let mut i = 0;
        while i < f.block(b).insts.len() {
            let y = f.block(b).insts[i];
            i += 1;
            let Some(plan) = plan(f, &readers, often, b, y) else { continue };
            changed = true;
            // The address made of `x` alone: the pointer whose bits it is,
            // if there is one.
            if !plan.alone.is_empty() {
                let base = match *f.inst(plan.x) {
                    Inst::Cast(CastOp::Bitcast, p) if f.ty(p) == Some(Type::Ptr) => p,
                    _ => {
                        let p = f.add_inst(Inst::Cast(CastOp::Bitcast, plan.x), Some(Type::Ptr));
                        f.block_mut(b).insts.insert(i, p);
                        p
                    }
                };
                plan.alone.iter().for_each(|&v| move_access(f, v, base, plan.k));
            }
            for (sum, z, accesses) in plan.sums {
                let s = f.add_inst(Inst::Bin(BinOp::Add, plan.x, z, Wrap::default()), Some(Type::I64));
                let p = f.add_inst(Inst::Cast(CastOp::Bitcast, s), Some(Type::Ptr));
                let at = f.block(b).insts.iter().position(|&v| v == sum).expect("the sum is in the block");
                f.block_mut(b).insts.splice(at..at, [s, p]);
                accesses.iter().for_each(|&v| move_access(f, v, p, plan.k));
            }
        }
    }
    if changed {
        crate::dce::run(f);
    }
    changed
}

/// The load or the store `v` reaches its bytes from `base`, `k` further.
fn move_access(f: &mut Function, v: Value, base: Value, k: i32) {
    if let Inst::Load(a, off) | Inst::Store(_, a, off) = f.inst_mut(v) {
        *a = base;
        *off += k;
    }
}

/// How the readers of a sum `y = x + k` in its block do without it.
struct Plan {
    x: Value,
    k: i32,
    /// The accesses at `y`.
    alone: Vec<Value>,
    /// The sums of `y` and another value: the sum, that value, and the
    /// accesses there.
    sums: Vec<(Value, Value, Vec<Value>)>,
}

/// See [`offsets`].
fn plan(f: &Function, readers: &[Vec<Reader>], often: &[f64], b: Block, y: Value) -> Option<Plan> {
    // (Those made here are not looked at again.)
    let Inst::Bin(BinOp::Add, x, k, _) = *f.inst(y) else { return None };
    let of = readers.get(y.index())?;
    let Inst::Iconst(k) = *f.inst(k) else { return None };
    let k = k as i64;
    if f.ty(y) != Some(Type::I64) || !NEAR.contains(&k) || of.is_empty() || matches!(f.inst(x), Inst::Iconst(_)) {
        return None;
    }
    // An access at `p`, near enough once moved.
    let access = |v: Value, p: Value| match *f.inst(v) {
        Inst::Load(a, off) => a == p && NEAR.contains(&(i64::from(off) + k)),
        Inst::Store(what, a, off) => a == p && what != p && NEAR.contains(&(i64::from(off) + k)),
        _ => false,
    };
    let to_ptr = |v: Value| matches!(f.inst(v), Inst::Cast(CastOp::Bitcast, _)) && f.ty(v) == Some(Type::Ptr);
    let mut plan = Plan { x, k: k as i32, alone: vec![], sums: vec![] };
    let mut others: Vec<Block> = vec![];
    for &(at, v) in of {
        if at != b {
            others.push(at);
            continue;
        }
        let v = v?;
        if to_ptr(v) {
            for &(at, u) in &readers[v.index()] {
                match u {
                    _ if at != b => others.push(at),
                    Some(u) if access(u, v) => plan.alone.push(u),
                    _ => return None,
                }
            }
            continue;
        }
        let Inst::Bin(BinOp::Add, p, q, _) = *f.inst(v) else { return None };
        let z = if p == y { q } else { p };
        if z == y || matches!(f.inst(z), Inst::Iconst(_)) {
            return None;
        }
        let mut accesses = vec![];
        for &(_, c) in &readers[v.index()] {
            let c = c.filter(|&c| to_ptr(c))?;
            for &(_, u) in &readers[c.index()] {
                accesses.push(u.filter(|&u| access(u, c))?);
            }
        }
        plan.sums.push((v, z, accesses));
    }
    others.sort_unstable();
    others.dedup();
    let all: f64 = others.iter().map(|u| often[u.index()]).sum();
    let most = if others.len() > 1 { LESS_FOR_COPIES } else { LESS };
    // The backends find by themselves the sum that is an address alone.
    let gains = !others.is_empty() && !plan.alone.is_empty() || !plan.sums.is_empty();
    let sinks = others.len() <= COPIES
        && all <= most * often[b.index()]
        && !others.iter().any(|&u| matches!(f.block(u).term, Term::Invoke(..)));
    (gains && sinks).then_some(plan)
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
