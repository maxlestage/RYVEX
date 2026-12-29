//! Jumps through a test whose answer is known: a block that joins several
//! ways and branches on what they bring (`x = found ? n : 0; if (x > best)`)
//! goes, from a way that decides the branch (or the `switch`: the variant of
//! an `enum` of Rust that a way has just made), always to the same side. That
//! way gets a copy of the instructions of the block, specialized by its
//! values, that jumps there: it runs neither the test nor its operands, which
//! the passes after this one remove from the copy. LLVM does the same
//! (`jump-threading`).
//!
//! The answer is known from the constants the phis of the block take from
//! that way, from the bits their values may have, and from the branches and
//! the switches the way went through before (the test of `if (c) a(); if (c)
//! b();`).
//!
//! The ways of a block that go to one side share one copy. A block is copied
//! when it holds at most [`MAX_BLOCK`] instructions besides its phis, none of
//! them one that may not be copied (a call, a slot, an `asm`). The head of a
//! loop is left alone, as block and as side: a way in through its test is
//! what [`crate::rotate`] is for, and a loop with two heads or one more latch
//! is read less well by the other passes. The values of the block that others
//! read are repaired by [`crate::ssa`], where it can.

use crate::fold::known_compare;
use crate::rotate::copyable;
use crate::util::{const_bits, phi_count};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};
use std::collections::HashMap;

/// Instructions, at most, of a block to copy, its phis and the marks for a
/// debugger left out.
pub const MAX_BLOCK: usize = 6;
/// Blocks copied, at most, by a run of the pass: each costs a look at the
/// whole graph.
const MAX_COPIES: usize = 200;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    through(f, MAX_BLOCK)
}

/// As [`run`] where the code is to be small: through the blocks that hold
/// their test alone, which is not made any more.
pub fn run_small(f: &mut Function) -> bool {
    through(f, 1)
}

fn through(f: &mut Function, most: usize) -> bool {
    let mut graph: Option<(Cfg, DomTree)> = None;
    let mut heads: Vec<bool> = vec![];
    let mut copies = 0;
    for b in f.block_ids().collect::<Vec<_>>() {
        if !matches!(f.block(b).term, Term::Br(..) | Term::Switch(..)) || !small(f, b, most) {
            continue;
        }
        let (cfg, dom) = graph.get_or_insert_with(|| {
            let cfg = Cfg::new(f);
            let dom = DomTree::new(&cfg);
            (cfg, dom)
        });
        if heads.is_empty() {
            heads = loop_heads(cfg);
        }
        if b == f.entry() || heads[b.index()] || !cfg.reachable(b) {
            continue;
        }
        let groups = known_ways(f, cfg, dom, b, &heads);
        if groups.is_empty() || !crate::ssa::repairable(f, cfg, b) {
            continue;
        }
        for (to, ways) in groups {
            thread(f, b, to, &ways);
            copies += 1;
        }
        graph = None;
        // The blocks added are the head of nothing.
        heads.resize(f.blocks.len(), false);
        if copies >= MAX_COPIES {
            break;
        }
    }
    copies > 0
}

/// The blocks an edge goes back to in the order of a walk of the graph: the
/// heads of the loops, and of the cycles that are no loop.
fn loop_heads(cfg: &Cfg) -> Vec<bool> {
    let mut at = vec![usize::MAX; cfg.preds.len()];
    for (i, b) in cfg.rpo.iter().enumerate() {
        at[b.index()] = i;
    }
    let back = |b: Block| cfg.live_preds(b).iter().any(|p| at[p.index()] >= at[b.index()]);
    (0..cfg.preds.len()).map(|i| at[i] != usize::MAX && back(Block(i as u32))).collect()
}

/// Whether the instructions of a block may be copied, and are `most` at most.
fn small(f: &Function, b: Block, most: usize) -> bool {
    let mut n = 0;
    for &v in &f.block(b).insts {
        let inst = f.inst(v);
        if inst.is_debug() || matches!(inst, Inst::Phi(_)) {
            continue;
        }
        n += 1;
        if n > most || !copyable(inst) {
            return false;
        }
    }
    true
}

/// The ways into `b` that decide its branch, by the side they go to.
fn known_ways(f: &Function, cfg: &Cfg, dom: &DomTree, b: Block, heads: &[bool]) -> Vec<(Block, Vec<Block>)> {
    let (test, sides) = match f.block(b).term {
        Term::Br(c, t, e) => (c, vec![t, e]),
        Term::Switch(x, ref cases, default) => (x, cases.iter().map(|c| c.1).chain([default]).collect()),
        _ => return vec![],
    };
    if sides.contains(&b) || sides.iter().all(|&s| s == sides[0]) {
        return vec![];
    }
    let mut groups: Vec<(Block, Vec<Block>)> = vec![];
    let ways = cfg.live_preds(b);
    if ways.len() < 2 {
        return vec![];
    }
    for p in ways {
        if !matches!(f.block(p).term, Term::Jump(_) | Term::Br(..) | Term::Switch(..)) {
            continue;
        }
        let way = Way { f, cfg, dom, b, p };
        let to = match f.block(b).term {
            Term::Switch(_, ref cases, default) => {
                way.number(test, 6).map(|k| cases.iter().find(|c| c.0 == k).map_or(default, |c| c.1))
            }
            _ => way.truth(test, 6).map(|goes| sides[!goes as usize]),
        };
        let Some(to) = to else { continue };
        if heads[to.index()] || f.is_landing(to) {
            continue;
        }
        match groups.iter_mut().find(|g| g.0 == to) {
            Some(g) if !g.1.contains(&p) => g.1.push(p),
            Some(_) => {}
            None => groups.push((to, vec![p])),
        }
    }
    groups
}

/// What a way brings: a number, or a value defined before the block.
#[derive(Clone, Copy)]
enum Known {
    Bits(u64),
    Value(Value),
}

/// The way into `b` from `p`.
struct Way<'a> {
    f: &'a Function,
    cfg: &'a Cfg,
    dom: &'a DomTree,
    b: Block,
    p: Block,
}

impl Way<'_> {
    /// Whether `v`, read in the block, is not 0 on this way, if it is known.
    fn truth(&self, v: Value, depth: u32) -> Option<bool> {
        match self.value(v, depth)? {
            Known::Bits(k) => Some(k != 0),
            Known::Value(x) => self.branched(x),
        }
    }

    /// The number `v`, read in the block, is on this way, if it is known.
    fn number(&self, v: Value, depth: u32) -> Option<u64> {
        match self.value(v, depth)? {
            Known::Bits(k) => Some(k),
            Known::Value(x) => self.switched(x),
        }
    }

    /// What `v`, an integer read in the block, is on this way.
    fn value(&self, v: Value, depth: u32) -> Option<Known> {
        let f = self.f;
        let ty = f.ty(v).filter(|t| t.is_int())?;
        if depth == 0 {
            return None;
        }
        if let Some(k) = const_bits(f, v) {
            return Some(Known::Bits(k & ty.mask()));
        }
        if !f.block(self.b).insts.contains(&v) {
            return Some(Known::Value(v));
        }
        let bits = |x: Value| match self.value(x, depth - 1)? {
            Known::Bits(k) => Some(k),
            Known::Value(_) => None,
        };
        let known = match *f.inst(v) {
            Inst::Phi(ref incoming) => {
                let x = incoming.iter().find(|e| e.0 == self.p)?.1;
                return Some(match const_bits(f, x) {
                    Some(k) => Known::Bits(k & ty.mask()),
                    None => Known::Value(x),
                });
            }
            Inst::Icmp(c, x, y) => {
                let t = f.ty(x).filter(|&t| t.is_int() && t != Type::Ptr)?;
                match (self.value(x, depth - 1)?, self.value(y, depth - 1)?) {
                    (Known::Bits(x), Known::Bits(y)) => c.eval(t, x, y) as u64,
                    (Known::Value(x), Known::Bits(k)) => self.compared(c, t, x, k)? as u64,
                    (Known::Bits(k), Known::Value(x)) => self.compared(c.swap(), t, x, k)? as u64,
                    (Known::Value(_), Known::Value(_)) => return None,
                }
            }
            Inst::Bin(BinOp::And, x, y, _) => match (bits(x), bits(y)) {
                (Some(0), _) | (_, Some(0)) => 0,
                (x, y) => x? & y?,
            },
            Inst::Bin(BinOp::Or, x, y, _) => bits(x)? | bits(y)?,
            Inst::Bin(BinOp::Xor, x, y, _) => bits(x)? ^ bits(y)?,
            Inst::Cast(CastOp::Zext | CastOp::Trunc, x) => bits(x)?,
            Inst::Cast(CastOp::Bitcast, x) if f.ty(x).is_some_and(|t| t.is_int()) => bits(x)?,
            _ => return None,
        };
        Some(Known::Bits(known & ty.mask()))
    }

    /// `x c k`, of numbers of type `t`, if it is known on this way.
    fn compared(&self, c: ICond, t: Type, x: Value, k: u64) -> Option<bool> {
        known_compare(self.f, c, x, k).or_else(|| self.switched(x).map(|x| c.eval(t, x, k)))
    }

    /// Whether `c` is not 0 where the way enters the block, as a branch on
    /// it that the way went through says.
    fn branched(&self, c: Value) -> Option<bool> {
        self.went(|from, to| match self.f.block(from).term {
            Term::Br(x, t, e) if x == c && t != e => Some(t == to),
            _ => None,
        })
    }

    /// The number `x` is where the way enters the block, as a switch on it
    /// that the way went through says, or a branch on whether it is equal to
    /// a constant.
    fn switched(&self, x: Value) -> Option<u64> {
        let f = self.f;
        self.went(|from, to| match f.block(from).term {
            Term::Switch(y, ref cases, default) if y == x && default != to => {
                let mut here = cases.iter().filter(|c| c.1 == to);
                here.next().filter(|_| here.next().is_none()).map(|c| c.0)
            }
            Term::Br(c, t, e) if t != e => match *f.inst(c) {
                Inst::Icmp(ICond::Eq, y, k) if y == x && t == to => const_bits(f, k),
                Inst::Icmp(ICond::Ne, y, k) if y == x && e == to => const_bits(f, k),
                _ => None,
            },
            _ => None,
        })
    }

    /// What `side` says of the edges, given by their ends, that the way went
    /// through: the first it says something of, from the last.
    fn went<T>(&self, side: impl Fn(Block, Block) -> Option<T>) -> Option<T> {
        if let Some(goes) = side(self.p, self.b) {
            return Some(goes);
        }
        // The blocks that dominate the way, entered by one edge.
        let mut at = self.p;
        for _ in 0..64 {
            if let [q] = self.cfg.live_preds(at)[..]
                && let Some(goes) = side(q, at)
            {
                return Some(goes);
            }
            match self.dom.idom[at.index()] {
                Some(d) if d != at => at = d,
                _ => return None,
            }
        }
        None
    }
}

/// Sends the blocks `ways`, which go to `b`, to a copy of `b` that jumps to
/// `to`.
fn thread(f: &mut Function, b: Block, to: Block, ways: &[Block]) {
    let n = f.add_block();
    let nphis = phi_count(f, b);
    let mut copy: HashMap<Value, Value> = HashMap::new();
    let mut insts = vec![];
    for i in 0..nphis {
        let phi = f.block(b).insts[i];
        let ty = f.ty(phi);
        let Inst::Phi(incoming) = f.inst_mut(phi) else { unreachable!() };
        let mine: Vec<(Block, Value)> = incoming.iter().copied().filter(|e| ways.contains(&e.0)).collect();
        incoming.retain(|e| !ways.contains(&e.0));
        let x = if let [one] = mine[..] {
            one.1
        } else {
            let x = f.add_inst(Inst::Phi(mine), ty);
            insts.push(x);
            x
        };
        copy.insert(phi, x);
    }
    for i in nphis..f.block(b).insts.len() {
        let v = f.block(b).insts[i];
        let mut inst = f.inst(v).clone();
        inst.map_args(|a| *a = copy.get(a).copied().unwrap_or(*a));
        let ty = f.ty(v);
        let c = f.add_inst(inst, ty);
        let data = f.insts[v.index()].clone();
        f.copy_marks(c, &data);
        copy.insert(v, c);
        insts.push(c);
    }
    f.block_mut(n).insts = insts;
    f.block_mut(n).term = Term::Jump(to);
    for &p in ways {
        f.block_mut(p).term.map_successors(|s| {
            if *s == b {
                *s = n
            }
        });
    }
    for i in 0..phi_count(f, to) {
        let v = f.block(to).insts[i];
        if let Inst::Phi(incoming) = f.inst_mut(v) {
            let x = incoming.iter().find(|e| e.0 == b).expect("the block goes there").1;
            incoming.push((n, copy.get(&x).copied().unwrap_or(x)));
        }
    }
    let defs = copy.into_iter().map(|(v, c)| (v, vec![(b, v), (n, c)])).collect();
    let cfg = Cfg::new(f);
    crate::ssa::repair(f, &cfg, b, defs, &[n]);
}
