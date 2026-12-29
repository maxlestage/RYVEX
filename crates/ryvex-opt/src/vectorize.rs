//! Vectorization of loops: a loop that does the same operations on
//! consecutive elements of arrays does them on vectors of 16 bytes, several
//! elements at each turn, on the targets whose backend has such registers
//! ([`Vectors`] of the [`ryvex_ir::DataLayout`]: SSE2 on x86-64, NEON on
//! AArch64). LLVM does the same (`loop-vectorize`). The pass runs once on
//! each function at the end of `-O2`, once the loops have settled and
//! before [`crate::lsr`], which then writes the addresses of the new loop.
//!
//! # The loops taken
//!
//! An innermost loop with one block outside that enters it, one latch, whose
//! branch is the only way out, and nothing in it that may stop the program,
//! call, or touch memory but by plain loads and stores. The blocks inside,
//! when there are several, are the arms of branches that only choose
//! values: all of them are computed, and each phi where they meet is a
//! choice made on every lane. The
//! number of turns is known on entry ([`trip`]): the branch of the latch
//! compares a counter with a value that does not change.
//!
//! A loop that writes nothing and accumulates nothing may have other ways
//! out, that every turn comes to, on what it reads: it searches
//! ([`search`]). The number of turns may then be tested anywhere in it.
//!
//! The phis of the header are counters (they grow by a constant) or
//! reductions of integers ([`reduce`]): a sum, an `and`, an `or`, a `xor`, a
//! minimum or a maximum of the values of all the turns, that nothing else in
//! the loop reads. A sum of floats is not one: added in another order, it
//! is another number, and nothing in the IR allows that.
//!
//! Each access is at an address that grows by the size of what it reads or
//! writes at each turn, or lessens by it. Where most go down, the lanes hold
//! the turns from the last to the first, as the memory does; the lanes of an
//! access that goes the other way are turned over. The address may pass over
//! two elements at each turn (`a[2 * i]`, the two halves of complex numbers,
//! of stereo sound, of the colours of an image): two vectors hold all of
//! them, of which one shuffle takes one or the other, and two shuffles put
//! together the two a turn writes. A store of only one of them would write
//! the other: the loop stays as it was.
//!
//! What is computed is what the lanes of the vectors of the target
//! compute ([`widths`]); an integer is computed in lanes as narrow as what
//! is read of it allows (C computes the sum of two bytes in an `int`, of
//! which `p[i] = a[i] + b[i]` keeps a byte).
//!
//! # What is made
//!
//! The loop stays as it is, for the turns left, and what comes before it is
//! new ([`emit`]):
//!
//! ```text
//! before:   t = the turns; t >= enough ? checks : rest
//! checks:   the accesses do not meet ? start : rest   (as many as needed)
//! start:    m = t & -lanes; the values in every lane
//! vector:   the turns 0 to m, `lanes` at a time
//! end:      the reductions; t == m ? after : rest
//! rest:     phis: the start of the loop, or the turn m
//! loop:     as it was
//! after:    phis: what the loop leaves
//! ```
//!
//! For a loop that searches, the vector loop goes to `rest` at the first
//! turn that leaves, which the loop as it was runs again.
//!
//! # Why it computes the same
//!
//! Every turn from 0 to `m` runs in the loop as it was: the vector loop
//! reads and writes no byte that it would not. (Where it reads one element
//! of two, the vectors read those between them too, never past the last: a
//! turn at least is left to the loop as it was, whose element is after them.
//! No page starts between two bytes that the loop reads so close to each
//! other without having one of them. A search reads some, but in the same 16
//! bytes as one that the loop reads, at a multiple of 16.) In one turn of the vector
//! loop, each access is made for all the lanes where the first of them
//! would be: an access `X` then comes before an access `Y` that follows it
//! in the body, for every pair of lanes, where the loop made `Y` of the lane
//! `j` before `X` of a later lane `k`. When one of the two is a store,
//! that is the same unless these two touch a common byte, that is unless
//! the address of `Y` is above that of `X` by less than the bytes of a turn
//! of the vector loop: one subtraction and one comparison of the first
//! addresses, exact, whatever the number of turns ([`deps`]). It is decided
//! here when the addresses differ by a constant or cannot meet
//! ([`crate::alias`], the [`ryvex_ir::TypeTag`]s), else when the program runs; the
//! accesses of elements of two sizes are checked by the bytes of all the
//! turns. A store a small distance before a load leaves the loop as it was.
//! The first of two stores written together waits for the second, past what
//! is between them, which is then compared with it in the same turn too.
//!
//! The turns are counted in the bits of the counter, modulo which it wraps
//! as the loop does: a loop that would not end, or that goes past the
//! end of the integers, does not pass the first tests and runs as it was.
//! An extension of a counter that may wrap is checked not to.
//!
//! A volatile or atomic access is a call for the front-ends of C and of
//! LLVM IR and for the backend of rustc, which no loop taken has. A debugger is told
//! that the variables the loop changes are not known in the vector loop.
//!
//! A function that already has vectors is left alone: it was written
//! with them, or this pass made them (the C front-end optimizes some
//! functions twice), and what loops it still has run the turns they left.

mod deps;
mod emit;
mod reduce;
mod search;
mod trip;
mod widths;

use crate::util::{const_bits, int_const, mask, phi_count, pointer_mask};
use reduce::Reduction;
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{BinOp, Block, CastOp, Function, Inst, Lane, Term, Type, Value, Vectors};
use std::collections::{BTreeMap, HashMap};

/// The instructions of a loop taken, at most.
const MAX_BODY: usize = 96;
/// The branches followed to say what a phi inside a loop holds, at most.
const MAX_BRANCHES: u32 = 8;
/// The ways out of a loop, at most.
const MAX_EXITS: usize = 6;
/// The loops rewritten in one function, at most.
const MAX_LOOPS: usize = 64;

/// The instructions before a vector loop and after it, about, but for the
/// tests.
const AROUND: u64 = 4;
/// The extensions of counters checked before a loop, at most.
const MAX_EXTENSIONS: usize = 4;

/// Runs the pass for x86-64. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    run_for(f, Vectors::Sse2)
}

/// Runs the pass for AArch64.
pub fn run_neon(f: &mut Function) -> bool {
    run_for(f, Vectors::Neon)
}

/// Changes nothing: the pass for a target without vectors.
pub fn run_none(_: &mut Function) -> bool {
    false
}

/// Runs the pass for a target of the vectors given.
pub fn run_for(f: &mut Function, vectors: Vectors) -> bool {
    run_why(f, vectors, &mut |_, _| {})
}

/// [`run_for`], which tells `why` each loop it looked at was refused, by
/// its header, or `Ok` with the lanes of the vector loop (for the tests).
pub fn run_why(f: &mut Function, vectors: Vectors, why: &mut dyn FnMut(Block, Result<u32, &'static str>)) -> bool {
    // A function that leaves the registers of the vectors alone.
    let without = f.cpu.as_deref().is_some_and(|names| names.split(',').any(|n| n == "no-sse"));
    if vectors == Vectors::None || without || f.blocks.len() < 2 || pointer_mask() != u64::MAX || crate::left_alone(f) {
        return false;
    }
    let mut headers = {
        let cfg = Cfg::new(f);
        if !has_back_edge(&cfg) {
            return false;
        }
        let dom = DomTree::new(&cfg);
        candidates(f, &cfg, &loops(&cfg, &dom), why)
    };
    if headers.is_empty() || ryvex_ir::vector::has_vectors(f) {
        return false;
    }
    // The counters extended to index an array, of 64 bits first: what
    // [`crate::lsr`] starts with.
    let mut changed = crate::widen::ENABLED && crate::widen::run(f);
    let mut done = 0;
    // Made again only once a loop is rewritten.
    let mut graph = None;
    while let Some(h) = headers.pop() {
        let (cfg, dom, all) = graph.get_or_insert_with(|| {
            let cfg = Cfg::new(f);
            let dom = DomTree::new(&cfg);
            let all = loops(&cfg, &dom);
            (cfg, dom, all)
        });
        let Some(l) = all.iter().find(|l| l.header == h) else { continue };
        let nested = all.iter().any(|m| m.header != h && m.contains(h));
        let r = Shape::of(f, cfg, dom, l).and_then(|s| Plan::of(f, cfg, dom, s, vectors, nested));
        why(h, r.as_ref().map(|p| p.lanes).map_err(|e| *e));
        if let Ok(plan) = r {
            // What it makes is on the line of the test of the loop.
            let (site, insts, blocks) = (f.block(h).site, f.insts.len(), f.blocks.len());
            emit::rewrite(f, plan);
            f.insts[insts..].iter_mut().filter(|d| d.site.line == 0).for_each(|d| d.site = site);
            f.blocks[blocks..].iter_mut().filter(|b| b.site.line == 0).for_each(|b| b.site = site);
            graph = None;
            done += 1;
            if done == MAX_LOOPS {
                break;
            }
        }
    }
    if done > 0 {
        crate::simplify_cfg::run(f);
        crate::dce::run(f);
        changed = true;
    }
    changed
}

/// Whether the graph has an edge back to a block before in the order.
fn has_back_edge(cfg: &Cfg) -> bool {
    cfg.rpo.iter().any(|&b| cfg.succs[b.index()].iter().any(|s| cfg.order[s.index()] <= cfg.order[b.index()]))
}

/// The headers of the loops worth a look: innermost, of few instructions,
/// all of a kind the pass knows.
fn candidates(
    f: &Function,
    cfg: &Cfg,
    all: &[Loop],
    why: &mut dyn FnMut(Block, Result<u32, &'static str>),
) -> Vec<Block> {
    let inner = |l: &Loop| !all.iter().any(|m| m.header != l.header && l.contains(m.header));
    let mut out = vec![];
    for l in all.iter().filter(|l| inner(l)) {
        match quick(f, cfg, l) {
            Ok(()) => out.push(l.header),
            Err(e) => why(l.header, Err(e)),
        }
    }
    out
}

/// What can be refused at a glance.
fn quick(f: &Function, cfg: &Cfg, l: &Loop) -> Result<(), &'static str> {
    let mut size = 0;
    let mut exits = 0;
    for &b in &l.blocks {
        exits += cfg.succs[b.index()].iter().filter(|&&s| !l.contains(s)).count();
        for &v in &f.block(b).insts {
            let inst = f.inst(v);
            if inst.is_debug() || matches!(inst, Inst::Nop) {
                continue;
            }
            if inst.has_side_effects() && !matches!(inst, Inst::Store(..)) || matches!(inst, Inst::Asm(_)) {
                return Err("a call or another effect");
            }
            if crate::util::division_may_trap(f, inst) {
                return Err("a division that may stop the program");
            }
            size += 1;
            if size > MAX_BODY {
                return Err("too many instructions");
            }
        }
    }
    match exits {
        1 => Ok(()),
        2..=MAX_EXITS => Ok(()),
        _ => Err("too many ways out"),
    }
}

/// A loop of the shape taken.
struct Shape {
    header: Block,
    /// The block whose branch goes back to the header or leaves the loop.
    latch: Block,
    /// The single block outside that enters the loop.
    pre: Block,
    /// All its blocks, in the order of the graph, and those that every turn
    /// runs.
    blocks: Vec<Block>,
    always: Vec<Block>,
    /// The branches that leave the loop, in the order a turn runs them.
    exits: Vec<Exit>,
    /// Whether the last of them is that of the latch.
    ends: bool,
    /// The phis of the header.
    phis: Vec<Value>,
    /// The other instructions in the order they run, the marks for a
    /// debugger left out; the arms of the branches inside one after the other.
    body: Vec<Value>,
    /// The phis of the blocks inside.
    choices: HashMap<Value, Choice>,
    /// Whether each value, by index, is computed in the loop.
    inside: Vec<bool>,
    /// The ways out that a turn passes before each load, those after the
    /// first.
    late: HashMap<Value, usize>,
}

/// A branch that leaves a loop.
#[derive(Clone, Copy, Debug)]
struct Exit {
    cond: Value,
    /// Whether the loop goes on when the condition holds.
    stay_true: bool,
    /// Where it leaves the loop to.
    to: Block,
}

impl Shape {
    fn of(f: &Function, cfg: &Cfg, dom: &DomTree, l: &Loop) -> Result<Shape, &'static str> {
        let h = l.header;
        if h == f.entry() || f.is_landing(h) {
            return Err("the header is entered otherwise");
        }
        if cfg.preds[h.index()].len() != 2 {
            return Err("not one block that enters and one latch");
        }
        let (mut latch, mut pre) = (None, None);
        for &p in &cfg.preds[h.index()] {
            if l.contains(p) { latch = Some(p) } else { pre = Some(p) }
        }
        let (Some(latch), Some(pre)) = (latch, pre) else { return Err("not one block that enters and one latch") };
        if !cfg.reachable(pre) {
            return Err("not one block that enters and one latch");
        }
        let mut blocks: Vec<Block> = l.blocks.clone();
        blocks.sort_by_key(|b| cfg.order[b.index()]);
        let mut inside = vec![false; f.insts.len()];
        let mut body = vec![];
        let nphis = phi_count(f, h);
        let phis = f.block(h).insts[..nphis].to_vec();
        let mut choices = HashMap::new();
        let mut always = vec![];
        let mut exits: Vec<Exit> = vec![];
        let mut late = HashMap::new();
        for &b in &blocks {
            if !matches!(f.block(b).term, Term::Jump(_) | Term::Br(..)) {
                return Err("a switch in the loop");
            }
            for &p in f.block(b).insts[..phi_count(f, b)].iter().filter(|_| b != h) {
                let Inst::Phi(incoming) = f.inst(p) else { unreachable!() };
                let from = dom.idom[b.index()].ok_or("a block that nothing leads to")?;
                let mut ways = Ways { f, cfg, l, to: b, latch, incoming, left: MAX_BRANCHES };
                choices.insert(p, ways.from(from)?.ok_or("a block that nothing leads to")?);
            }
            // An arm runs for some lanes only: nothing there may be seen
            // from another.
            let each = dom.dominates(b, latch);
            if each {
                always.push(b);
            }
            let back = |s: &Block| l.contains(*s) && cfg.order[s.index()] <= cfg.order[b.index()];
            if cfg.succs[b.index()].iter().any(|s| if b == latch { *s != h && l.contains(*s) } else { back(s) }) {
                return Err("a way back inside the loop");
            }
            for (i, &v) in f.block(b).insts.iter().enumerate() {
                inside[v.index()] = true;
                let inst = f.inst(v);
                if inst.is_debug() || matches!(inst, Inst::Nop) || b == h && i < nphis {
                    continue;
                }
                if !each && matches!(inst, Inst::Load(..) | Inst::Store(..)) {
                    return Err("an access of memory on some turns only");
                }
                if !exits.is_empty() && matches!(inst, Inst::Load(..)) {
                    late.insert(v, exits.len());
                }
                body.push(v);
            }
            if let Term::Br(cond, t, e) = f.block(b).term
                && l.contains(t) != l.contains(e)
            {
                if !each {
                    return Err("a way out on some turns only");
                }
                let stay_true = l.contains(t);
                exits.push(Exit { cond, stay_true, to: if stay_true { e } else { t } });
            }
        }
        if exits.is_empty() {
            return Err("no way out");
        }
        // The latch, that every turn comes to, is the last of the blocks.
        let ends = cfg.succs[latch.index()].iter().any(|&s| !l.contains(s));
        Ok(Shape { header: h, latch, pre, blocks, always, exits, ends, phis, body, choices, inside, late })
    }

    fn has(&self, v: Value) -> bool {
        self.inside.get(v.index()).copied().unwrap_or(false)
    }

    /// What the phi of the header takes from outside, and from the latch.
    fn incoming(&self, f: &Function, phi: Value) -> (Value, Value) {
        let Inst::Phi(incoming) = f.inst(phi) else { panic!("not a phi") };
        let from = |b: Block| incoming.iter().find(|e| e.0 == b).expect("a phi has a value for each predecessor").1;
        (from(self.pre), from(self.latch))
    }
}

/// The value of a phi of a block inside a loop, by the conditions of the
/// branches that lead there.
#[derive(Clone, Debug, PartialEq)]
enum Choice {
    Of(Value),
    /// The first when the condition holds.
    If(Value, Box<Choice>, Box<Choice>),
}

impl Choice {
    /// Calls `f` on each value chosen from (`false`) and on each condition
    /// (`true`).
    fn for_each(&self, f: &mut dyn FnMut(Value, bool)) {
        match self {
            Choice::Of(v) => f(*v, false),
            Choice::If(c, a, b) => {
                f(*c, true);
                a.for_each(f);
                b.for_each(f);
            }
        }
    }

    /// The conditions in it.
    fn conditions(&self) -> u32 {
        let mut n = 0;
        self.for_each(&mut |_, condition| n += condition as u32);
        n
    }
}

/// What a phi of the block `to` holds when the block `from`, before it, runs:
/// the ways from one to the other, followed. `None` when none goes there.
struct Ways<'a> {
    f: &'a Function,
    cfg: &'a Cfg,
    l: &'a Loop,
    to: Block,
    latch: Block,
    incoming: &'a [(Block, Value)],
    /// The branches it may still follow.
    left: u32,
}

impl Ways<'_> {
    fn from(&mut self, from: Block) -> Result<Option<Choice>, &'static str> {
        if from == self.latch {
            return Ok(None);
        }
        match self.f.block(from).term {
            Term::Jump(b) => self.edge(from, b),
            Term::Br(c, t, e) => {
                self.left = self.left.checked_sub(1).ok_or("too many branches")?;
                Ok(match (self.edge(from, t)?, self.edge(from, e)?) {
                    (Some(x), Some(y)) if x == y => Some(x),
                    (Some(x), Some(y)) => Some(Choice::If(c, Box::new(x), Box::new(y))),
                    (x, y) => x.or(y),
                })
            }
            _ => Err("a switch in the loop"),
        }
    }

    fn edge(&mut self, from: Block, b: Block) -> Result<Option<Choice>, &'static str> {
        if b == self.to {
            return Ok(self.incoming.iter().find(|i| i.0 == from).map(|i| Choice::Of(i.1)));
        }
        if !self.l.contains(b) || self.cfg.order[b.index()] > self.cfg.order[self.to.index()] {
            return Ok(None);
        }
        self.from(b)
    }
}

/// The type of the lanes a value of the type is computed in: those of an
/// `i64` for a `ptr`.
fn lane_type(t: Type) -> Option<Lane> {
    if t == Type::Ptr { Some(Lane::I64) } else { Lane::of(t) }
}

/// The lane of integers of so many bits.
fn int_lane(bits: u32) -> Lane {
    match bits {
        8 => Lane::I8,
        16 => Lane::I16,
        32 => Lane::I32,
        _ => Lane::I64,
    }
}

/// The values of a loop that grow by the same amount at each turn.
struct Steps<'a> {
    f: &'a Function,
    s: &'a Shape,
    /// The counters: the phis of the header that grow by a constant.
    counters: HashMap<Value, u64>,
}

impl<'a> Steps<'a> {
    fn new(f: &'a Function, s: &'a Shape) -> Steps<'a> {
        let mut counters = HashMap::new();
        // Those that take what another phi makes: what each adds to it.
        let mut others = vec![];
        for &p in &s.phis {
            let Some(t) = f.ty(p).filter(|t| t.is_int()) else { continue };
            let (_, mut v) = s.incoming(f, p);
            let mut step = 0u64;
            for _ in 0..8 {
                if v == p {
                    if step & mask(t) != 0 {
                        counters.insert(p, step & mask(t));
                    }
                    break;
                }
                let (next, k) = match *f.inst(v) {
                    Inst::Phi(_) if s.phis.contains(&v) && f.ty(v) == Some(t) => {
                        others.push((p, v, step & mask(t)));
                        break;
                    }
                    Inst::Copy(a) => (a, 0),
                    Inst::Cast(CastOp::Bitcast, a)
                        if f.value_type(a).bits() == t.bits() && f.value_type(a).is_int() =>
                    {
                        (a, 0)
                    }
                    Inst::Bin(BinOp::Add, a, b, _) => match (int_const(f, a), int_const(f, b)) {
                        (_, Some(k)) => (a, k),
                        (Some(k), _) => (b, k),
                        _ => break,
                    },
                    Inst::Bin(BinOp::Sub, a, b, _) => match int_const(f, b) {
                        Some(k) => (a, k.wrapping_neg()),
                        _ => break,
                    },
                    _ => break,
                };
                step = step.wrapping_add(k);
                v = next;
            }
        }
        // The same counter twice.
        for (p, q, k) in others {
            let (x, y) = (s.incoming(f, p).0, s.incoming(f, q).0);
            let same = x == y || const_bits(f, x).is_some_and(|x| const_bits(f, y) == Some(x));
            if same && counters.get(&q) == Some(&k) {
                counters.insert(p, k);
            }
        }
        Steps { f, s, counters }
    }

    /// How much an integer grows at each turn, modulo the bits of its type:
    /// 0 for one from outside. `None`: not by the same amount.
    fn step(&self, v: Value) -> Option<u64> {
        self.step_in(v, 12)
    }

    fn step_in(&self, v: Value, depth: u32) -> Option<u64> {
        if !self.s.has(v) {
            return Some(0);
        }
        if let Some(&k) = self.counters.get(&v) {
            return Some(k);
        }
        if matches!(self.f.inst(v), Inst::Fconst(_)) {
            return Some(0);
        }
        let t = self.f.ty(v).filter(|t| t.is_int())?;
        if depth == 0 {
            return None;
        }
        let of = |x: Value| self.step_in(x, depth - 1);
        let r = match *self.f.inst(v) {
            Inst::Iconst(_) | Inst::Addr(_) => 0,
            Inst::Copy(a) => of(a)?,
            Inst::Bin(BinOp::Add, a, b, _) => of(a)?.wrapping_add(of(b)?),
            Inst::Bin(BinOp::Sub, a, b, _) => of(a)?.wrapping_sub(of(b)?),
            Inst::Bin(BinOp::Mul, a, b, _) => match (int_const(self.f, a), int_const(self.f, b)) {
                (_, Some(k)) => of(a)?.wrapping_mul(k),
                (Some(k), _) => of(b)?.wrapping_mul(k),
                _ => return None,
            },
            Inst::Bin(BinOp::Shl, a, b, _) => of(a)? << (int_const(self.f, b)? % t.bits() as u64),
            Inst::Cast(CastOp::Trunc, a) => of(a)?,
            Inst::Cast(CastOp::Bitcast, a) if self.f.ty(a)?.is_int() => of(a)?,
            // Exact while the counter does not wrap: checked before the
            // loop ([`emit`]).
            Inst::Cast(CastOp::Zext | CastOp::Sext, a) => {
                let at = self.f.ty(a)?;
                match at.sext(of(a)?) {
                    k @ -16..=16 => k as u64,
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(r & mask(t))
    }

    /// The step, signed.
    fn signed(&self, v: Value) -> Option<i64> {
        let bits = mask(self.f.ty(v)?).count_ones();
        let k = self.step(v)?;
        Some(((k << (64 - bits)) as i64) >> (64 - bits))
    }

    /// The extensions of counters that the value is computed by, which must
    /// not wrap: the type of the extension, and the counter.
    fn extensions(&self, v: Value, out: &mut Vec<(CastOp, Value)>) {
        if !self.s.has(v) || self.counters.contains_key(&v) || self.step(v).is_none() {
            return;
        }
        if let Inst::Cast(op @ (CastOp::Zext | CastOp::Sext), a) = *self.f.inst(v)
            && self.step(a) != Some(0)
            && !out.contains(&(op, a))
        {
            out.push((op, a));
        }
        self.f.inst(v).for_each_arg(|a| self.extensions(a, out));
    }
}

/// For a loop with several ways out, whether what is read after that of the
/// latch is told from what is read after the others: the blocks that only the
/// others lead to. `None` where a value of the loop is read after both, or by
/// a phi that joins them.
fn after_latch(f: &Function, cfg: &Cfg, dom: &DomTree, s: &Shape) -> Option<Vec<bool>> {
    let exit = s.exits.last().expect("a way out").to;
    let mut led = vec![false; f.blocks.len()];
    let mut todo = vec![exit];
    while let Some(b) = todo.pop() {
        if !s.blocks.contains(&b) && !std::mem::replace(&mut led[b.index()], true) {
            todo.extend(&cfg.succs[b.index()]);
        }
    }
    let alone = cfg.preds[exit.index()].iter().all(|&p| p == s.latch);
    let after = |b: Block| alone && dom.dominates(exit, b);
    for b in f.block_ids().filter(|b| led[b.index()] && cfg.reachable(*b)) {
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => {
                    if incoming.iter().any(|&(p, x)| s.has(x) && !(p == s.latch && b == exit) && !after(p)) {
                        return None;
                    }
                }
                inst if inst.is_debug() => {}
                inst => {
                    if !after(b) && inst.args().iter().any(|&x| s.has(x)) {
                        return None;
                    }
                }
            }
        }
        if !after(b) && f.block(b).term.arg().is_some_and(|x| s.has(x)) {
            return None;
        }
    }
    Some(led.into_iter().map(|l| !l).collect())
}

/// All that is needed to rewrite a loop.
struct Plan {
    s: Shape,
    /// The values that grow by the same amount at each turn, and by how
    /// much ([`Steps::step`]).
    steps: HashMap<Value, u64>,
    trip: trip::Trip,
    /// The other ways out that count the turns.
    others: Vec<trip::Trip>,
    /// In the order of the values: the code made of them is the same each
    /// time.
    reductions: BTreeMap<Value, Reduction>,
    widths: widths::Widths,
    deps: deps::Deps,
    /// The extensions of counters that must not wrap.
    extensions: Vec<(CastOp, Value)>,
    /// The turns of the loop made at each turn of the vector loop.
    lanes: u32,
    /// The turns the loop must run for the vector loop to be entered.
    enough: u64,
    /// The values of the loop read after it, by the way out of the latch.
    outs: Vec<Value>,
    /// The blocks that only another way out leads to, which read what the
    /// loop as it was leaves.
    aside: Vec<bool>,
    /// Whether the last turn is always left to the loop as it was: it
    /// leaves values that the vector loop does not.
    leave_one: bool,
    /// The other ways out of a loop that searches: none for one that counts
    /// its turns alone.
    search: Option<search::Search>,
}

impl Plan {
    /// `nested`: the loop is inside another one.
    fn of(
        f: &Function,
        cfg: &Cfg,
        dom: &DomTree,
        s: Shape,
        vectors: Vectors,
        nested: bool,
    ) -> Result<Plan, &'static str> {
        let steps = Steps::new(f, &s);
        // The ways out that count the turns, that of the latch first; what
        // the others test is what the loop reads.
        let mut counts: Vec<bool> = vec![];
        let mut others = vec![];
        for e in &s.exits {
            let t = trip::Trip::of(&steps, e).ok();
            counts.push(t.is_some());
            others.extend(t);
        }
        if others.is_empty() {
            return Err(trip::ERR);
        }
        let by_latch = s.ends && counts.last() == Some(&true);
        let trip = if by_latch { others.pop().expect("one at least") } else { others.remove(0) };
        let searches = counts.contains(&false);
        let users = reduce::Users::new(f, &s);
        let mut reductions = BTreeMap::new();
        for &p in &s.phis {
            if !steps.counters.contains_key(&p) {
                if searches {
                    return Err("a search that computes too");
                }
                reductions.insert(p, Reduction::of(f, &s, &users, p)?);
            }
        }
        let mut deps = deps::Deps::of(&steps)?;
        let search = match searches {
            false => None,
            true => Some(search::Search::of(&s, &deps, &counts)?),
        };
        let widths = widths::Widths::of(&steps, &reductions, &deps, search.as_ref(), vectors)?;
        let lanes = widths.lanes;
        if deps.accesses.is_empty() && reductions.is_empty() {
            return Err("nothing to compute");
        }
        let (outs, aside) = match s.exits.len() {
            1 if by_latch => (users.outside(f, &s, &[]), vec![]),
            _ if by_latch && search.is_none() => match after_latch(f, cfg, dom, &s) {
                Some(aside) => (users.outside(f, &s, &aside), aside),
                None => (vec![], vec![]),
            },
            _ => (vec![], vec![]),
        };
        // The loop as it was makes one turn at least where it leaves what
        // the vector loop does not know, or by a way that is not the latch.
        let leave_one = search.is_some()
            || !by_latch
            || s.exits.len() > 1 && aside.is_empty()
            || deps.past()
            || outs
                .iter()
                .any(|&v| steps.step(v).is_none() && !reductions.iter().any(|(&p, _)| s.incoming(f, p).1 == v));
        let enough = lanes as u64 + leave_one as u64;
        let most = trip.at_most(&steps, cfg);
        // Another way out ends the vector loop one turn before.
        let few = |t: &trip::Trip| t.at_most(&steps, cfg).is_some_and(|t| t <= lanes as u64);
        if most.is_some_and(|t| t < enough) || others.iter().any(few) {
            return Err("too few turns");
        }
        deps.solve(f, lanes)?;
        let mut extensions = vec![];
        for a in &deps.accesses {
            steps.extensions(a.addr, &mut extensions);
        }
        for &v in widths.counters.iter().chain(&outs).chain([&trip.tested]).chain(others.iter().map(|t| &t.tested)) {
            steps.extensions(v, &mut extensions);
        }
        if extensions.len() > MAX_EXTENSIONS {
            return Err("too many extensions of counters");
        }
        // The tests before the vector loop and what follows it are worth
        // their time for the turns such a loop often makes: few when it
        // copies some bytes before it tests anything (`do ... while`),
        // less than a vector of them when a loop around does it again and
        // again (a decoder that copies what it has already written).
        let one = lanes as u64;
        let (turns, tests) = match trip.constant(&steps) {
            Some(t) => (t.min(1 << 20), 0),
            None if trip.tested_before(&steps) => (one.max(16), trip.cost()),
            None if nested => (8, trip.cost()),
            None => (one.max(8), trip.cost()),
        };
        let turns = turns.min(most.unwrap_or(u64::MAX));
        let around = AROUND
            + search.as_ref().map_or(0, |s| s.cost())
            + tests
            + others.iter().map(|t| t.cost_too()).sum::<u64>()
            + deps.checks.iter().map(deps::Check::cost).sum::<u64>()
            + 4 * (extensions.len() + reductions.len()) as u64;
        let (mut vector, scalar) = widths.costs;
        // The lanes turned over.
        for a in deps.accesses.iter().filter(|a| deps.turned(a)) {
            let each = match (a.step, vectors) {
                (16, _) => 0,
                (8, _) | (4, Vectors::Sse2) => 1,
                (2, Vectors::Sse2) => 3,
                (_, Vectors::Sse2) => 6,
                _ => 2,
            };
            vector += each * lanes * a.step / 16;
        }
        if 10 * vector > 8 * scalar * lanes {
            return Err("no fewer instructions");
        }
        let (whole, left) = (turns / lanes as u64, turns % lanes as u64);
        if around + whole * vector as u64 + left * scalar as u64 > turns * scalar as u64 * 9 / 10 {
            return Err("too much before the vectors for a few turns");
        }
        let all: HashMap<Value, u64> =
            s.phis.iter().chain(&s.body).filter_map(|&v| Some((v, steps.step(v)?))).collect();
        Ok(Plan {
            s,
            steps: all,
            trip,
            others,
            reductions,
            widths,
            deps,
            extensions,
            lanes,
            enough,
            outs,
            aside,
            leave_one,
            search,
        })
    }
}
