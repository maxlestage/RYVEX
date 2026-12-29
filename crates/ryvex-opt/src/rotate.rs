//! Loop rotation: `while (c) body` becomes `if (c) do body while (c)`.
//!
//! A loop whose header tests the condition and branches either into the
//! loop or out of it, and whose latches jump back to the header, runs two
//! branches on each turn: the conditional one of the header and the jump of
//! the latch. Its header is copied into the block before the loop (the
//! guard, which then branches into the loop or past it); the header itself
//! stays where it was, now reached from the latches only, and is the test
//! at the bottom of the loop, whose first block is now the one the header
//! went to inside. With one latch, [`crate::simplify_cfg`] merges the
//! header into it: one conditional branch on each turn, and the backends
//! put the code of the loop in one piece with the test at its end. LLVM
//! does the same (`loop-rotate`) before its other loop passes.
//!
//! The instructions of the header run as many times as before, in the same
//! order, along every path (the copy in the guard instead of the header on
//! entry): any of them may be copied but those whose value is an address of
//! their own or that move the stack (`slot`, `alloca`, `stacksave`,
//! `stackrestore`), the parameters and landing pads, and the calls. A loop
//! whose header calls a function waits for the inliner: rotated first, the
//! test inlined later in the copy and at the bottom would no longer be the
//! one that dominates the body, which other passes read (a bounds check
//! the test of the loop already makes, a loop of a few turns to unroll).
//! For the same reason the pass runs last at `-O2`, once the others have
//! settled the loop. A header of more than [`MAX_HEADER`] instructions is
//! left as it is, as LLVM leaves those above 16.
//!
//! The values of the header are then defined twice, in the guard and in the
//! header. Where they are read, they become phis of the two: in the block
//! the header went to inside the loop (for the loop, which the header no
//! longer dominates), and in the block it went to outside (for what follows
//! the loop); an edge from the header to a block that has other
//! predecessors gets a block of its own for these phis. Where they are read
//! elsewhere too (after a join of the exit and a `break`: `while (n > 0 &&
//! m > 0)`), the phis are at the joins that need them ([`crate::ssa`]). The
//! marks for a debugger follow the phis where there are
//! some (those of the header said again at the start of the blocks it goes
//! to, where the guard and the header meet), and say the variable was
//! optimized out where there are none: the code does not depend on them.

use crate::util::{phi_count, rename_phi_pred};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{Block, DebugValue, Function, Inst, Term, Value};
use std::collections::HashMap;

/// Instructions, at most, of a header to copy (the marks for a debugger
/// left out).
pub const MAX_HEADER: usize = 16;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // The headers already looked at; a rotated loop has a new header, which
    // its latch, the old header, leaves by a branch: it is not rotated
    // again.
    let mut seen: Vec<Block> = vec![];
    loop {
        let cfg = Cfg::new(f);
        let dom = DomTree::new(&cfg);
        // Innermost first.
        let all = loops(&cfg, &dom);
        let Some(l) = all.iter().rev().find(|l| !seen.contains(&l.header)) else {
            return changed;
        };
        seen.push(l.header);
        changed |= rotate(f, &cfg, &dom, l);
    }
}

/// Whether an instruction of a header may run in the guard instead.
pub(crate) fn copyable(inst: &Inst) -> bool {
    !inst.is_call()
        && !matches!(
            inst,
            Inst::Phi(_)
                | Inst::Param(_)
                | Inst::Slot { .. }
                | Inst::Alloca(..)
                | Inst::StackSave
                | Inst::StackRestore(_)
                | Inst::LandingPad { .. }
                | Inst::Asm(_)
        )
}

/// Where a value of the header is read, outside the header.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Side {
    /// In the loop, or after it through the block the header went to in it.
    Inside,
    /// After the loop, through the block the header went to outside.
    Outside,
}

/// Rotates the loop `l` if it has the shape. Returns whether it did.
fn rotate(f: &mut Function, cfg: &Cfg, dom: &DomTree, l: &Loop) -> bool {
    let h = l.header;
    if h == f.entry() || f.is_landing(h) {
        return false;
    }
    let Term::Br(cond, t, e) = f.block(h).term else { return false };
    let (body, exit, true_stays) = match (l.contains(t), l.contains(e)) {
        (true, false) => (t, e, true),
        (false, true) => (e, t, false),
        _ => return false,
    };
    if body == h || f.is_landing(exit) {
        return false;
    }
    // Every latch jumps back; every edge into the three blocks is from a
    // block the entry reaches.
    let all_reachable = |b: Block| cfg.preds[b.index()].iter().all(|&p| cfg.reachable(p));
    if !all_reachable(h) || !all_reachable(body) || !all_reachable(exit) {
        return false;
    }
    let latches: Vec<Block> = cfg.live_preds(h).into_iter().filter(|&p| l.contains(p)).collect();
    // One that branches back (a `continue` in an `if`) gets a block of its
    // own that jumps, below; a loop left by the branches of all of them is
    // tested at its end already.
    let branches: Vec<Block> = latches.iter().copied().filter(|&p| f.block(p).term != Term::Jump(h)).collect();
    if branches.len() == latches.len() || branches.iter().any(|&p| !matches!(f.block(p).term, Term::Br(..))) {
        return false;
    }
    let nphis = phi_count(f, h);
    let rest: Vec<Value> = f.block(h).insts[nphis..].to_vec();
    if rest.iter().filter(|&&v| !f.inst(v).is_debug()).count() > MAX_HEADER
        || rest.iter().any(|&v| !copyable(f.inst(v)))
    {
        return false;
    }
    let mut in_header = vec![false; f.insts.len()];
    for &v in &f.block(h).insts {
        in_header[v.index()] = true;
    }
    // Whether a value is one of the header (those made later are not).
    let defined = |x: Value| in_header.get(x.index()).copied().unwrap_or(false);
    let own_body = cfg.live_preds(body) == [h];
    let own_exit = cfg.live_preds(exit) == [h];
    // The side of each use of a value of the header in block `x` (for a
    // phi, the predecessor it comes from), `None` if it has none.
    let side = |x: Block| {
        if dom.dominates(body, x) {
            Some(Side::Inside)
        } else if own_exit && dom.dominates(exit, x) {
            Some(Side::Outside)
        } else {
            None
        }
    };
    let blocks = f.blocks.len();
    let mut sided = true;
    for b in f.block_ids() {
        if b == h || !cfg.reachable(b) {
            continue;
        }
        for &v in &f.block(b).insts {
            let ok = match f.inst(v) {
                Inst::Phi(incoming) => incoming.iter().all(|&(p, x)| !defined(x) || p == h || side(p).is_some()),
                inst => {
                    let mut ok = true;
                    inst.for_each_arg(|x| ok &= !defined(x) || side(b).is_some());
                    ok
                }
            };
            sided &= ok;
        }
        sided &= !f.block(b).term.arg().is_some_and(defined) || side(b).is_some();
    }
    if !sided && !crate::ssa::repairable(f, cfg, h) {
        return false;
    }

    if !branches.is_empty() {
        for p in branches {
            crate::widen::split_edge(f, p, h);
        }
        let cfg = Cfg::new(f);
        let dom = DomTree::new(&cfg);
        let all = loops(&cfg, &dom);
        return all.iter().find(|l| l.header == h).is_some_and(|l| rotate(f, &cfg, &dom, l));
    }

    // The guard: the preheader, made if needed, which takes the copy of the
    // header.
    let guard = crate::licm::preheader(f, cfg, l);
    let mut copy: HashMap<Value, Value> = HashMap::new();
    for &phi in &f.block(h).insts[..nphis] {
        let Inst::Phi(incoming) = f.inst(phi) else { unreachable!() };
        let from_guard = incoming.iter().find(|e| e.0 == guard).expect("the preheader goes to the header").1;
        copy.insert(phi, from_guard);
    }
    let mut copies = vec![];
    for &v in &rest {
        let mut inst = f.inst(v).clone();
        inst.map_args(|a| *a = copy.get(a).copied().unwrap_or(*a));
        let ty = f.ty(v);
        let c = f.add_inst(inst, ty);
        let data = f.insts[v.index()].clone();
        f.copy_marks(c, &data);
        copy.insert(v, c);
        copies.push(c);
    }
    f.block_mut(guard).insts.extend(copies);
    f.block_mut(guard).site = f.block(h).site;
    if !sided {
        let c = copy.get(&cond).copied().unwrap_or(cond);
        f.block_mut(guard).term = Term::Br(c, t, e);
        for i in 0..nphis {
            let v = f.block(h).insts[i];
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                incoming.retain(|e| e.0 != guard);
            }
        }
        for to in [t, e] {
            for i in 0..phi_count(f, to) {
                let v = f.block(to).insts[i];
                if let Inst::Phi(incoming) = f.inst_mut(v) {
                    let x = incoming.iter().find(|e| e.0 == h).expect("the header goes there").1;
                    incoming.push((guard, copy.get(&x).copied().unwrap_or(x)));
                }
            }
        }
        let defs = copy.into_iter().map(|(v, c)| (v, vec![(h, v), (guard, c)])).collect();
        let cfg = Cfg::new(f);
        crate::ssa::repair(f, &cfg, h, defs, &[]);
        return true;
    }
    // The blocks the header goes to, each with no other predecessor.
    let own = |f: &mut Function, to: Block, alone: bool| {
        if alone {
            return to;
        }
        let b = f.add_block();
        f.block_mut(b).term = Term::Jump(to);
        rename_phi_pred(f, to, h, b);
        f.block_mut(h).term.map_successors(|s| {
            if *s == to {
                *s = b
            }
        });
        b
    };
    let inside = own(f, body, own_body);
    let outside = own(f, exit, own_exit);
    let c = copy.get(&cond).copied().unwrap_or(cond);
    f.block_mut(guard).term = if true_stays { Term::Br(c, inside, outside) } else { Term::Br(c, outside, inside) };
    // The header is entered from the latches only.
    for i in 0..nphis {
        let v = f.block(h).insts[i];
        if let Inst::Phi(incoming) = f.inst_mut(v) {
            incoming.retain(|e| e.0 != guard);
        }
    }
    // The phis already in the blocks the header goes to (when they have no
    // other predecessor) take the copy from the guard.
    for (to, alone) in [(body, own_body), (exit, own_exit)] {
        if !alone {
            continue;
        }
        for i in 0..phi_count(f, to) {
            let v = f.block(to).insts[i];
            let Inst::Phi(incoming) = f.inst(v) else { unreachable!() };
            let x = incoming.iter().find(|e| e.0 == h).expect("the header goes there").1;
            let x = copy.get(&x).copied().unwrap_or(x);
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                incoming.push((guard, x));
            }
        }
    }
    // The phis of the values of the header, made as they are needed, and
    // placed once every use is read.
    let mut merged: HashMap<(Value, Side), Value> = HashMap::new();
    let mut made: Vec<(Block, Value)> = vec![];
    let mut merge = |f: &mut Function, v: Value, s: Side| {
        *merged.entry((v, s)).or_insert_with(|| {
            let at = if s == Side::Inside { inside } else { outside };
            let ty = f.ty(v);
            let phi = f.add_inst(Inst::Phi(vec![(guard, copy[&v]), (h, v)]), ty);
            made.push((at, phi));
            phi
        })
    };
    // The uses: those of the blocks that were there (the new ones read
    // nothing of the header but the phis just made), the marks for a
    // debugger last.
    let mut marks = vec![];
    for b in (0..blocks).map(|i| Block(i as u32)) {
        if !cfg.reachable(b) {
            continue;
        }
        // In the header, only the phis: what they take from the latches
        // (a value of the header of the turn before) is read there.
        let n = if b == h { nphis } else { f.block(b).insts.len() };
        for i in 0..n {
            let v = f.block(b).insts[i];
            let mut inst = f.inst(v).clone();
            match &mut inst {
                Inst::Phi(incoming) => {
                    for (p, x) in incoming.iter_mut() {
                        if !defined(*x) {
                            continue;
                        }
                        // From the header, the value is there; from the
                        // block of its own made for an edge of the header,
                        // it is the phi there.
                        let s = if *p == h {
                            None
                        } else if *p == inside && !own_body {
                            Some(Side::Inside)
                        } else if *p == outside && !own_exit {
                            Some(Side::Outside)
                        } else {
                            side(*p)
                        };
                        if let Some(s) = s {
                            *x = merge(f, *x, s);
                        }
                    }
                }
                Inst::Debug(..) => {
                    marks.push((b, v));
                    continue;
                }
                _ => {
                    let s = side(b);
                    inst.map_args(|x| {
                        if let Some(s) = s.filter(|_| defined(*x)) {
                            *x = merge(f, *x, s);
                        }
                    });
                }
            }
            *f.inst_mut(v) = inst;
        }
        if b == h {
            continue;
        }
        let mut term = f.block(b).term.clone();
        term.map_arg(|x| {
            if let Some(s) = side(b).filter(|_| defined(*x)) {
                *x = merge(f, *x, s);
            }
        });
        f.block_mut(b).term = term;
    }
    for (at, phi) in made {
        f.block_mut(at).insts.insert(0, phi);
    }
    // What the marks of the header say at its end holds on its edges, from
    // the guard as from the header: said again of the phis where a value
    // of the header has one (none is made for the marks alone, which must
    // not change the code).
    let mut last: Vec<(u32, DebugValue)> = vec![];
    for &v in &f.block(h).insts {
        if let Inst::Debug(var, what) = *f.inst(v) {
            last.retain(|e| e.0 != var);
            last.push((var, what));
        }
    }
    for (at, s) in [(inside, Side::Inside), (outside, Side::Outside)] {
        let mut again = vec![];
        for &(var, what) in &last {
            let Some(&phi) = what.operand().and_then(|x| merged.get(&(x, s))) else { continue };
            let now = match what {
                DebugValue::Addr(_) => DebugValue::Addr(phi),
                _ => DebugValue::Value(phi),
            };
            again.push(f.add_inst(Inst::Debug(var, now), None));
        }
        let n = phi_count(f, at);
        f.block_mut(at).insts.splice(n..n, again);
    }
    for (b, v) in marks {
        let Inst::Debug(var, what) = *f.inst(v) else { unreachable!() };
        let Some(x) = what.operand().filter(|&x| defined(x)) else { continue };
        let now = match side(b).and_then(|s| merged.get(&(x, s))) {
            Some(&phi) => match what {
                DebugValue::Addr(_) => DebugValue::Addr(phi),
                _ => DebugValue::Value(phi),
            },
            None => match what {
                DebugValue::Addr(_) => DebugValue::Declared,
                _ => f.debug_constant(x).unwrap_or(DebugValue::Unknown),
            },
        };
        *f.inst_mut(v) = Inst::Debug(var, now);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;
    use ryvex_ir::parse;

    fn rotated(text: &str) -> Function {
        let mut f = parse::function(text).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        assert!(run(&mut f), "rotated");
        ryvex_ir::verify::function(&f).unwrap();
        f
    }

    const SUM: &str = "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v5:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v1], [b2: v4]
  v6:i64 = phi [b0: v1], [b2: v7]
  v10:i64 = phi [b0: v5], [b2: v2]
  v3:i8 = icmp slt v2, v0
  br v3, b2, b3
b2:
  v4:i64 = add v2, v5
  v7:i64 = add v6, v2
  jump b1
b3:
  v8:i64 = mul v6, v2
  v11:i64 = sub v8, v10
  ret v11
}";

    /// The test is copied into the entry, which branches past the loop;
    /// the header, reached from the latch only, branches back to the body
    /// or out; every iteration count gives what it gave, the value of the
    /// turn before (`v10`) included.
    #[test]
    fn a_counted_loop() {
        let before = parse::function(SUM).unwrap();
        let f = rotated(SUM);
        assert!(matches!(f.block(Block(0)).term, Term::Br(_, Block(2), Block(3))), "{f:?}");
        assert!(matches!(f.block(Block(1)).term, Term::Br(_, Block(2), Block(3))));
        assert_eq!(f.block(Block(1)).term, before.block(Block(1)).term);
        // Not rotated again.
        let mut again = f.clone();
        assert!(!run(&mut again));
        for n in [0u64, 1, 2, 7, (-3i64) as u64] {
            let m = |f: &Function| {
                let mut m = ryvex_ir::Module::default();
                m.functions.push(f.clone());
                interp::run(&m, "sum", &[n], 1 << 20).unwrap().code
            };
            assert_eq!(m(&before), m(&f), "n = {n}");
        }
        // The pipeline merges the header into the latch: one block, one
        // conditional branch, back to itself.
        let mut g = f.clone();
        crate::simplify_cfg::run(&mut g);
        ryvex_ir::verify::function(&g).unwrap();
        let selfloop =
            g.block_ids().filter(|&b| matches!(g.block(b).term, Term::Br(_, t, e) if t == b || e == b)).count();
        assert_eq!(selfloop, 1, "{g:?}");
    }

    /// A `continue` on a condition branches back to the header: it goes
    /// through a block of its own, and the loop is rotated. One that all its
    /// latches leave by a branch is tested at its end already.
    #[test]
    fn a_conditional_continue() {
        let text = "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v5:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v1], [b2: v4], [b4: v4]
  v6:i64 = phi [b0: v1], [b2: v6], [b4: v7]
  v3:i8 = icmp slt v2, v0
  br v3, b2, b3
b2:
  v4:i64 = add v2, v5
  v8:i64 = and v2, v5
  v9:i8 = icmp eq v8, v1
  br v9, b1, b4
b4:
  v7:i64 = add v6, v2
  jump b1
b3:
  ret v6
}";
        let before = parse::function(text).unwrap();
        let f = rotated(text);
        assert!(matches!(f.block(Block(0)).term, Term::Br(_, Block(2), _)), "{f:?}");
        for n in [0u64, 1, 2, 9] {
            let m = |f: &Function| {
                let mut m = ryvex_ir::Module::default();
                m.functions.push(f.clone());
                interp::run(&m, "sum", &[n], 1 << 20).unwrap().code
            };
            assert_eq!(m(&before), m(&f), "n = {n}");
        }
        let mut f = parse::function(&text.replace("  jump b1\nb3", "  br v9, b3, b1\nb3")).unwrap();
        assert!(!run(&mut f), "{f:?}");
    }

    /// The mark of the counter in the header is said again of its phi at
    /// the start of the body and after the loop, where the guard and the
    /// header meet: a debugger still shows it in the loop.
    #[test]
    fn the_marks_of_the_header() {
        let text = SUM.replace("  v3:i8 = icmp", "  debug 0, v2\n  v3:i8 = icmp");
        let f = rotated(&text);
        for b in [Block(2), Block(3)] {
            let insts = &f.block(b).insts;
            let n = phi_count(&f, b);
            let Inst::Debug(0, DebugValue::Value(phi)) = *f.inst(insts[n]) else { panic!("no mark in {b:?}: {f:?}") };
            assert!(matches!(f.inst(phi), Inst::Phi(e) if e.contains(&(Block(1), Value(2)))), "{f:?}");
        }
        // The copy in the guard names the first value.
        assert!(f.block(Block(0)).insts.iter().any(|&v| *f.inst(v) == Inst::Debug(0, DebugValue::Value(Value(1)))));
    }

    /// A `break` joins the exit after the loop: the edge from the header
    /// gets a block of its own, where the phis are.
    #[test]
    fn an_exit_with_other_predecessors() {
        let text = "fn @find(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b3: v7]
  v5:i8 = icmp ult v4, v0
  br v5, b2, b4
b2:
  v6:i8 = icmp eq v4, v1
  br v6, b4, b3
b3:
  v7:i64 = add v4, v3
  jump b1
b4:
  v8:i64 = phi [b1: v4], [b2: v1]
  ret v8
}";
        let before = parse::function(text).unwrap();
        let f = rotated(text);
        for (n, k) in [(0u64, 0u64), (5, 3), (5, 9), (1, 0)] {
            let m = |f: &Function| {
                let mut m = ryvex_ir::Module::default();
                m.functions.push(f.clone());
                interp::run(&m, "find", &[n, k], 1 << 20).unwrap().code
            };
            assert_eq!(m(&before), m(&f), "{n} {k}");
        }
    }

    /// A loop of four turns, rotated and merged into one block that
    /// branches back to itself, is still unrolled, into straight code that
    /// gives what the loop gave.
    #[test]
    fn a_rotated_loop_is_unrolled() {
        let text = SUM.replace("v0:i64 = param 0", "v9:i64 = param 0\n  v0:i64 = iconst 4");
        let before = parse::function(&text).unwrap();
        let mut f = rotated(&text);
        crate::simplify_cfg::run(&mut f);
        assert!(crate::unroll::run(&mut f), "{f}");
        crate::simplify_cfg::run(&mut f);
        ryvex_ir::verify::function(&f).unwrap();
        let cfg = Cfg::new(&f);
        assert!(loops(&cfg, &DomTree::new(&cfg)).is_empty(), "{f}");
        let m = |f: &Function| {
            let mut m = ryvex_ir::Module::default();
            m.functions.push(f.clone());
            interp::run(&m, "sum", &[0], 1 << 20).unwrap().code
        };
        assert_eq!((m(&before), m(&f)), (6 * 4 - 3, 6 * 4 - 3));
    }

    /// A header that reads memory is copied; one that calls a function, or
    /// holds a slot of the frame, is not.
    #[test]
    fn what_a_header_may_hold() {
        let calls = "fn @drain(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b2: v6]
  v4:i64 = call @next(v0)
  v5:i8 = icmp ne v4, v1
  br v5, b2, b3
b2:
  v6:i64 = add v3, v2
  jump b1
b3:
  ret v3
}";
        let left = |text: &str| {
            let mut f = parse::function(text).unwrap();
            ryvex_ir::verify::function(&f).unwrap();
            assert!(!run(&mut f), "rotated:\n{f:?}");
        };
        // A call waits for the inliner; a load is copied; a slot is not.
        left(calls);
        let load = calls.replace("v4:i64 = call @next(v0)", "v4:i64 = load v0");
        let f = rotated(&load);
        let loads = f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count();
        assert_eq!(loads, 2);
        left(&calls.replace("v4:i64 = call @next(v0)", "v9:ptr = slot 8, 8\n  v4:i64 = load v9"));
    }
}
