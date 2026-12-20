//! Full unrolling of small loops whose trip count is known.
//!
//! The loops handled have the shape left by the other passes for a counted
//! loop: a header `h` (phis, then a test) entered from a single block outside,
//! branching either to a body block `b` that jumps back to `h`, or out of the
//! loop; or, once [`crate::rotate`] has made it a `do while`, one block
//! (phis, the body, then the test) that branches either back to itself or
//! out. The trip count is found by running the header and the body on
//! constants (the phis start from their values on entry); when the test is
//! decided at each visit and the loop ends within [`MAX_TRIPS`] iterations, the
//! loop is replaced by one straight block: the header and the body copied in
//! the order they would run, then the header a last time (the block of a
//! `do while` as many times as it runs), then a jump to the exit. Side
//! effects keep their order, so any instruction may be copied.

use crate::fold::eval;
use crate::simplify_cfg::remove_unreachable;
use crate::util::{Replacements, const_bits, phi_count, rename_phi_pred};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{Block, Function, Inst, Term, Value};
use std::collections::HashMap;

/// Iterations, at most, of a loop to unroll.
pub const MAX_TRIPS: usize = 8;
/// Instructions, at most, of the unrolled block.
const MAX_SIZE: usize = 128;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // Each unrolled loop is gone; the bound is a safety net.
    for _ in 0..64 {
        let cfg = Cfg::new(f);
        let dom = DomTree::new(&cfg);
        let mut done = false;
        for l in loops(&cfg, &dom) {
            if let Some(shape) = shape(f, &cfg, &l)
                && let Some(trips) = trip_count(f, &shape)
                && (size(f, shape.header) + shape.body.map_or(0, |b| size(f, b))) * shape.runs(trips) <= MAX_SIZE
            {
                unroll(f, &shape, trips);
                done = true;
                break;
            }
        }
        if !done {
            break;
        }
        changed = true;
        remove_unreachable(f);
    }
    changed
}

/// The instructions of a block, the marks for a debugger left out.
fn size(f: &Function, b: Block) -> usize {
    f.block(b).insts.iter().filter(|&&v| !f.inst(v).is_debug()).count()
}

/// A loop of the handled shape.
struct Shape {
    header: Block,
    /// The block that jumps back to the header; `None` for a loop of one
    /// block, which branches back to itself.
    body: Option<Block>,
    /// The single predecessor outside the loop.
    pre: Block,
    exit: Block,
    /// The test of the header, and whether true stays in the loop.
    cond: Value,
    true_stays: bool,
}

impl Shape {
    /// The block that branches back to the header.
    fn latch(&self) -> Block {
        self.body.unwrap_or(self.header)
    }

    /// How many times the header runs when the body runs `trips` times.
    fn runs(&self, trips: usize) -> usize {
        trips + self.body.is_some() as usize
    }
}

fn shape(f: &Function, cfg: &Cfg, l: &Loop) -> Option<Shape> {
    let h = l.header;
    let body = match l.blocks[..] {
        [x] if x == h => h,
        [x, y] => {
            let body = if x == h { y } else { x };
            if f.block(body).term != Term::Jump(h) || cfg.live_preds(body) != [h] || phi_count(f, body) != 0 {
                return None;
            }
            body
        }
        _ => return None,
    };
    let preds = cfg.live_preds(h);
    let outside: Vec<Block> = preds.iter().copied().filter(|&p| p != body).collect();
    let [pre] = outside[..] else { return None };
    if cfg.preds[h.index()].len() != preds.len() {
        return None;
    }
    let Term::Br(cond, t, e) = f.block(h).term else { return None };
    let (exit, true_stays) = match (t == body, e == body) {
        (true, false) => (e, true),
        (false, true) => (t, false),
        _ => return None,
    };
    // Each phi of the header: one value from outside, one from the latch.
    for i in 0..phi_count(f, h) {
        let Inst::Phi(incoming) = f.inst(f.block(h).insts[i]) else { unreachable!() };
        let mut from: Vec<Block> = incoming.iter().map(|e| e.0).collect();
        from.sort();
        let mut want = vec![pre, body];
        want.sort();
        if from != want {
            return None;
        }
    }
    Some(Shape { header: h, body: (body != h).then_some(body), pre, exit, cond, true_stays })
}

/// The value a phi takes from `pred`.
fn incoming(f: &Function, phi: Value, pred: Block) -> Value {
    let Inst::Phi(entries) = f.inst(phi) else { panic!("not a phi") };
    entries.iter().find(|e| e.0 == pred).expect("checked by shape").1
}

/// Runs the loop on constants: the number of times the body runs (the block
/// of a loop of one block), if the test is known each time and the loop ends
/// soon enough.
fn trip_count(f: &Function, s: &Shape) -> Option<usize> {
    let h = f.block(s.header);
    let nphis = phi_count(f, s.header);
    let mut known: HashMap<Value, u64> = HashMap::new();
    let mut phis: Vec<Option<u64>> = h.insts[..nphis].iter().map(|&p| const_bits(f, incoming(f, p, s.pre))).collect();
    for trips in 0..=MAX_TRIPS {
        known.clear();
        for (&p, x) in h.insts[..nphis].iter().zip(&phis) {
            if let Some(x) = x {
                known.insert(p, *x);
            }
        }
        let step = |v: Value, known: &mut HashMap<Value, u64>| {
            let get = |a: Value| known.get(&a).copied().or_else(|| const_bits(f, a));
            if let Some(x) = eval(f, f.inst(v), f.ty(v), get) {
                known.insert(v, x);
            }
        };
        for &v in &h.insts[nphis..] {
            step(v, &mut known);
        }
        let c = known.get(&s.cond).copied().or_else(|| const_bits(f, s.cond))?;
        if (c != 0) != s.true_stays {
            return Some(trips + s.body.is_none() as usize);
        }
        for &v in s.body.map_or(&[][..], |b| &f.block(b).insts) {
            step(v, &mut known);
        }
        phis = h.insts[..nphis]
            .iter()
            .map(|&p| {
                let x = incoming(f, p, s.latch());
                known.get(&x).copied().or_else(|| const_bits(f, x))
            })
            .collect();
    }
    None
}

fn unroll(f: &mut Function, s: &Shape, trips: usize) {
    let nphis = phi_count(f, s.header);
    let header: Vec<Value> = f.block(s.header).insts.clone();
    let body: Vec<Value> = s.body.map_or(vec![], |b| f.block(b).insts.clone());
    let (phis, header_rest) = header.split_at(nphis);
    // What each value of the loop stands for in the current copy.
    let mut cur: HashMap<Value, Value> = phis.iter().map(|&p| (p, incoming(f, p, s.pre))).collect();
    let mut out: Vec<Value> = vec![];
    let copy = |f: &mut Function, v: Value, cur: &mut HashMap<Value, Value>, out: &mut Vec<Value>| {
        let mut inst = f.inst(v).clone();
        inst.map_args(|a| *a = cur.get(a).copied().unwrap_or(*a));
        let ty = f.ty(v);
        let nv = f.add_inst(inst, ty);
        let data = f.insts[v.index()].clone();
        f.copy_marks(nv, &data);
        cur.insert(v, nv);
        out.push(nv);
    };
    let runs = s.runs(trips);
    for run in 0..runs {
        for &v in header_rest {
            copy(f, v, &mut cur, &mut out);
        }
        if run + 1 == runs {
            break;
        }
        for &v in &body {
            copy(f, v, &mut cur, &mut out);
        }
        let next: Vec<Value> = phis
            .iter()
            .map(|&p| {
                let x = incoming(f, p, s.latch());
                cur.get(&x).copied().unwrap_or(x)
            })
            .collect();
        for (&p, x) in phis.iter().zip(next) {
            cur.insert(p, x);
        }
    }
    let block = f.add_block();
    f.block_mut(block).insts = out;
    f.block_mut(block).term = Term::Jump(s.exit);
    f.block_mut(s.pre).term.map_successors(|b| {
        if *b == s.header {
            *b = block
        }
    });
    rename_phi_pred(f, s.exit, s.header, block);
    // Uses outside the loop of what the header defines read the last copy.
    let mut repl = Replacements::new(f);
    for &v in &header {
        repl.set(v, cur[&v]);
    }
    let loop_blocks = [s.header, s.latch()];
    for b in f.block_ids() {
        if loop_blocks.contains(&b) {
            continue;
        }
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            repl.rewrite_inst(f, v);
        }
        let mut term = f.block(b).term.clone();
        term.map_arg(|a| *a = repl.resolve(*a));
        f.block_mut(b).term = term;
    }
}
