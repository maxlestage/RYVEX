//! Loop strength reduction: an address that a loop computes from its
//! counter at each turn (`base + i * 56`) becomes a value of its own that
//! starts, before the loop, where the address starts and grows by 56 at
//! each turn; and the counter, when it then serves nothing but the test of
//! the loop, gives way to that value, compared with its last value,
//! computed once before the loop. LLVM does the same (`indvars`, then
//! `loop-reduce`). It is the last pass at `-O2`, run once on each function
//! after the others have settled (see [`crate::Pipeline`]): the other
//! passes read a loop better by its counter (how many times it runs, the
//! bounds it checks).
//!
//! The loops handled have one block outside that goes to the header (the
//! preheader, or a guard that branches to the header or past the loop: a
//! preheader is then made on that edge, when the loop is rewritten) and
//! one latch (the block inside that jumps back, or branches). A
//! counter is a phi of the header that starts from a value of the
//! preheader and that the latch gives back plus a constant. The values of
//! the loop that change by the same amount at each turn are read as
//! *forms*: a sum of values from outside the loop times constants, a
//! constant, and the step of each turn. A counter is one, so is a value
//! from outside (of step 0), and so are their sums, differences, products
//! and left shifts by constants, and their truncations: all of these are
//! exact modulo the width of the type, as the IR computes. An extension
//! (`sext`, `zext`) to a type of more bits is not: `sext (i + 1)` is not
//! `sext i + 1` when `i + 1` wraps. An extension is read as a
//! form only when the value extended is the counter times a constant plus
//! a constant, and that value is shown never to wrap on any turn: its
//! operations promise it (`nsw` for `sext`, `nuw` for `zext`, as C's `int`
//! arithmetic does, the increment of the counter among them), or the
//! counter grows by `c` and the test of the latch, which every turn after
//! the first passed to begin, bounds it (`i + c < n` lets `i` reach `n -
//! 1` at most), as does what is known of its start and of `n` (constants,
//! the tests that lead to the preheader, the counters of the loops around).
//! An extension to as many bits as the value has, or fewer (`sext` of an
//! `i32` to a `ptr` of 32 bits), changes no bit that counts, and is exact.
//! On a 64-bit target, a counter whose increment promises not to wrap has
//! become a counter of 64 bits before: [`crate::widen`] runs first, as
//! LLVM's `indvars` does, and no extension of it is left.
//!
//! The values read as forms that something else in the loop uses (a load,
//! a store, a call) are rewritten when all their uses are in the loop (but
//! a counter plus values from outside in its own type, `i + n`, which costs
//! an addition at most and keeps the counter and those values for a
//! debugger): the ones of the same type, step and values from outside
//! become one new phi, which starts at the form's value computed in the
//! preheader and grows by the step in the latch; the others of the group
//! are the phi plus their difference, a constant, folded into the offsets
//! of the loads and stores that read them as addresses (or added). What
//! only served them is then removed.
//!
//! When the counter itself then serves only its increment, and the
//! increment only the phi and the test of the latch, the test becomes a
//! comparison of a new phi with its value at the end, and the counter goes.
//! That is exact when the loop leaves exactly when the increment reaches
//! `n`: a step of 1 (or -1) and a test `<` (or `>`, signed or unsigned, or
//! `<=` and `>=` of a constant), the start known to be below `n` when the
//! loop is entered (else the first test would not be the last), or a test
//! `!=`; and when the new value tells apart the increments of all the
//! turns: two of them differ by `k * m` modulo `2^W` (`m` the factor of
//! the counter in the form, `W` the bits of its type) for a `k` below the
//! number of turns, so the number of turns, bounded by the bits of the
//! counter or by what is known of its start and of `n`, must not reach
//! `2^W` divided by the largest power of two that divides `m`. A 32-bit
//! counter of 64-bit addresses always passes; a counter of addresses of
//! its own width (32-bit targets, 64-bit indices) passes when the bounds
//! are known.
//!
//! The registers and the instructions of each turn decide the rest: a new
//! phi lives through the whole loop, as does the end value of a rewritten
//! test. A loop is rewritten only when the values it needs throughout are
//! no more than before, and when it runs fewer instructions at each turn
//! (or as many, with fewer such values). No longer needed there: the
//! counters and the values from outside that only the rewritten
//! computations read, the bound of a rewritten test, and a rewritten value
//! that lived through the loop already (read in a loop inside, or read
//! several times and not computed in the operands of the accesses). The
//! address of a symbol or of a slot of the frame plus a constant needs no
//! register: the backends put it in the operands of the accesses, or
//! compute it again (an end of that kind costs an instruction at each
//! turn). An instruction is counted as the backend of the target computes
//! an address ([`ryvex_ir::Addressing`] of its layout): on x86, AArch64 and
//! ARM, the scaling of an index by 1, 2, 4 or 8 and an addition read only
//! as an address cost nothing, being operands of the access; on RISC-V,
//! MIPS64, LoongArch64 and the others, whose accesses take a base and a
//! constant alone, the scaling is a shift and the addition an addition
//! (but that of a constant, in the offset). A cast that keeps the bits
//! costs nothing anywhere. There, pointers that advance are preferred: a
//! loop may take a register more for each instruction it saves at each
//! turn (they have 31), the instructions decide before the registers which
//! group is left out, a counter plus values from outside read as an address
//! (`p[i]` of bytes) is rewritten too, and so is a value read after the
//! loop (the new phi holds it there). The start of a new phi is then the
//! address that the way into the loop computes already plus a constant,
//! when there is one (`a[i]`, loaded by the guard of a rotated `while
//! (a[i] < p) i++`, is the start of `a[i + 1]` less 4). What the rewriting
//! computes before the loop (the starts of the new phis, the end of the
//! test) runs each time the loop is entered, unless it goes before a loop
//! around it: the instructions it saves in [`TURNS`] turns, and the
//! registers it frees but for the values that live after the loop all the
//! same, must make up for it. The copies at the end of a merge sort, a
//! turn or two at each call, beside an index of their own that stays, so
//! no longer advance as pointers. When all the groups of a
//! loop do not pay, the group without which the balance is best is left
//! out, until they pay.
//! The instructions computed once go to the outermost preheader whose
//! loop does not define their operands, as [`crate::licm`] would place
//! them. A debugger is told that a removed counter was optimized out.

use crate::util::{Replacements, int_const, mask, phi_count, phis, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops, positions};
use ryvex_ir::{Addressing, BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// Loops rewritten, at most, in one function.
const MAX_LOOPS: usize = 256;
/// How deep a range looks into operands, facts and the loops around.
const RANGE_DEPTH: u32 = 6;
/// The groups of a loop, at most, that are weighed.
const MAX_GROUPS: usize = 12;
/// The dominators whose entering edge gives a fact, at most.
const MAX_FACT_BLOCKS: usize = 32;
/// The turns a loop is taken to run each time it is entered, to weigh what
/// a rewriting computes before it against what it saves at each turn.
const TURNS: usize = 4;

/// The bits of a value of type `ty` on the target (a `ptr` has those of
/// its pointers).
fn bits(ty: Type) -> u32 {
    mask(ty).count_ones()
}

/// `x`, of `w` bits, as a signed number.
fn signed(w: u32, x: u64) -> i128 {
    let shift = 64 - w;
    (((x << shift) as i64) >> shift) as i128
}

/// The smallest and largest numbers of `w` bits, signed or not.
fn domain(w: u32, is_signed: bool) -> (i128, i128) {
    if is_signed { (-(1i128 << (w - 1)), (1i128 << (w - 1)) - 1) } else { (0, (1i128 << w) - 1) }
}

/// A value from outside the loop that a form adds up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Atom {
    /// The value itself, of the type of the form.
    Inv(Value),
    /// The start of the counter (the phi), on entry into the loop.
    Start(Value),
    /// A cast of a value from outside to the type of the form.
    CastInv(CastOp, Value),
    /// A cast of the start of the counter.
    CastStart(CastOp, Value),
}

impl Atom {
    /// The counter whose start this is, if it is one.
    fn counter(self) -> Option<Value> {
        match self {
            Atom::Start(p) | Atom::CastStart(_, p) => Some(p),
            _ => None,
        }
    }
}

/// What a value of the loop is on the turn `k` (from 0), modulo the bits of
/// its type: the sum of its terms and constant, plus `k` times the step.
#[derive(Clone, Debug, PartialEq)]
struct Form {
    terms: Vec<(Atom, u64)>,
    konst: u64,
    step: u64,
}

impl Form {
    fn konst(k: u64) -> Form {
        Form { terms: vec![], konst: k, step: 0 }
    }

    fn atom(a: Atom) -> Form {
        Form { terms: vec![(a, 1)], konst: 0, step: 0 }
    }

    /// The constant, when the form is one.
    fn as_const(&self) -> Option<u64> {
        (self.terms.is_empty() && self.step == 0).then_some(self.konst)
    }

    fn add(mut self, o: &Form, m: u64) -> Form {
        for &(a, c) in &o.terms {
            match self.terms.iter_mut().find(|t| t.0 == a) {
                Some(t) => t.1 = t.1.wrapping_add(c) & m,
                None => self.terms.push((a, c & m)),
            }
        }
        self.terms.retain(|t| t.1 != 0);
        self.konst = self.konst.wrapping_add(o.konst) & m;
        self.step = self.step.wrapping_add(o.step) & m;
        self
    }

    fn scale(mut self, k: u64, m: u64) -> Form {
        for t in &mut self.terms {
            t.1 = t.1.wrapping_mul(k) & m;
        }
        self.terms.retain(|t| t.1 != 0);
        self.konst = self.konst.wrapping_mul(k) & m;
        self.step = self.step.wrapping_mul(k) & m;
        self
    }

    /// The form cast to the type `to` by `op`, when the cast keeps the sums
    /// and products modulo its width: a truncation, a bitcast, an extension
    /// to as many bits or fewer. A cast of a cast is taken when the second
    /// is a bitcast (of an `i64` to a `ptr`, or back): the first cast then
    /// goes to the type of the second, or none is left.
    fn cast(self, op: CastOp, to: Type, f: &Function) -> Option<Form> {
        let m = mask(to);
        let mut terms = vec![];
        let retype = |op: CastOp, v: Value, start: bool| -> Option<Atom> {
            Some(match (op, start) {
                (CastOp::Bitcast, false) if f.value_type(v) == to => Atom::Inv(v),
                (CastOp::Bitcast, true) if f.value_type(v) == to => Atom::Start(v),
                (CastOp::Bitcast | CastOp::Sext | CastOp::Zext, false) => Atom::CastInv(op, v),
                (CastOp::Bitcast | CastOp::Sext | CastOp::Zext, true) => Atom::CastStart(op, v),
                _ => return None,
            })
        };
        for (a, c) in self.terms {
            let a = match a {
                Atom::Inv(v) if op == CastOp::Bitcast => retype(op, v, false)?,
                Atom::Start(p) if op == CastOp::Bitcast => retype(op, p, true)?,
                Atom::Inv(v) => Atom::CastInv(op, v),
                Atom::Start(p) => Atom::CastStart(op, p),
                Atom::CastInv(first, v) if op == CastOp::Bitcast => retype(first, v, false)?,
                Atom::CastStart(first, p) if op == CastOp::Bitcast => retype(first, p, true)?,
                _ => return None,
            };
            if c & m != 0 {
                terms.push((a, c & m));
            }
        }
        Some(Form { terms, konst: self.konst & m, step: self.step & m })
    }

    /// Whether the two forms differ by a constant alone.
    fn same_terms(&self, o: &Form) -> bool {
        self.terms.len() == o.terms.len() && self.terms.iter().all(|t| o.terms.contains(t))
    }
}

/// A counter of a loop: a phi of the header, its start (from the
/// preheader), its increment (from the latch) and its step.
#[derive(Clone, Copy, Debug)]
struct Counter {
    phi: Value,
    start: Value,
    next: Value,
    step: u64,
}

/// The test of the latch on the increment of a counter: the loop goes on
/// while `pred(next, bound)` holds.
#[derive(Clone, Copy, Debug)]
struct Test {
    cond: Value,
    counter: Value,
    pred: ICond,
    bound: Value,
    /// Whether the latch goes back to the header when `cond` is true.
    stay_true: bool,
}

/// A loop of the shape handled.
#[derive(Clone, Debug)]
struct Shape {
    header: Block,
    /// The preheader, when the loop has one; else the rewriting makes one
    /// (`split`).
    pre: Block,
    split: bool,
    /// Where what holds on entry into the loop holds: the end of the
    /// preheader, the edge into the loop from the single block outside
    /// that branches to it, or the immediate dominator of the header.
    entry: At,
    latch: Block,
    counters: Vec<Counter>,
    test: Option<Test>,
}

/// A condition known to hold: `a cond b`.
type Fact = (ICond, Value, Value);

/// The numbers a value may hold, from the first to the second.
type Range = (i128, i128);

/// A place of a function: the end of a block, or the edge from it to the
/// second block.
type At = (Block, Option<Block>);

/// What reads each value of a function: the instructions placed (marks for
/// a debugger left out), the terminators.
struct Users {
    /// Where the readers of each value start in `items`.
    start: Vec<u32>,
    items: Vec<Value>,
    terms: HashMap<Value, Vec<Block>>,
}

impl Users {
    fn new(f: &Function) -> Users {
        let mut count = vec![0u32; f.insts.len() + 1];
        let mut terms: HashMap<Value, Vec<Block>> = HashMap::new();
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                f.inst(v).for_each_arg(|a| count[a.index() + 1] += 1);
            }
            if let Some(a) = f.block(b).term.arg() {
                terms.entry(a).or_default().push(b);
            }
        }
        for i in 1..count.len() {
            count[i] += count[i - 1];
        }
        let mut next = count.clone();
        let mut items = vec![Value(0); count[f.insts.len()] as usize];
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                f.inst(v).for_each_arg(|a| {
                    items[next[a.index()] as usize] = v;
                    next[a.index()] += 1;
                });
            }
        }
        Users { start: count, items, terms }
    }

    /// The instructions that read `v` (an instruction that reads it twice
    /// twice).
    fn insts(&self, v: Value) -> &[Value] {
        &self.items[self.start[v.index()] as usize..self.start[v.index() + 1] as usize]
    }

    /// The blocks whose terminator reads `v`.
    fn terms(&self, v: Value) -> &[Block] {
        self.terms.get(&v).map_or(&[], |t| t)
    }
}

/// What is known of a function to rewrite its loops.
struct Analysis<'a> {
    f: &'a Function,
    /// What the accesses of the target compute in their operands.
    addressing: Addressing,
    cfg: &'a Cfg,
    dom: &'a DomTree,
    all: &'a [Loop],
    block_of: &'a [Option<(Block, usize)>],
    users: &'a Users,
    shapes: RefCell<HashMap<Block, Option<Shape>>>,
    facts: RefCell<HashMap<At, Vec<Fact>>>,
    ranges: RefCell<HashMap<(Value, bool), Option<Range>>>,
}

/// A group of values rewritten as one new phi: its type, its form (that of
/// the first value), and each value with its difference from the form.
#[derive(Clone)]
struct Group {
    ty: Type,
    form: Form,
    members: Vec<(Value, u64)>,
}

/// The rewriting of a test: the group whose phi it compares, the counter
/// it replaces, and the bound that ends the loop (a constant made when the
/// test was `<=` or `>=` of a constant).
struct Exit {
    group: usize,
    test: Test,
    bound: Bound,
}

#[derive(Clone, Copy)]
enum Bound {
    Value(Value),
    Const(u64),
}

/// What to do to a loop.
struct Plan {
    shape: Shape,
    groups: Vec<Group>,
    exit: Option<Exit>,
    /// The values that go, once rewritten.
    dead: Vec<Value>,
    /// The preheader of the loop and those of the loops around it that
    /// have one (innermost first, up to the first that has none), with the
    /// blocks of their loops: where what is computed once goes.
    pres: Vec<(Block, Vec<Block>)>,
    /// For each group, a value the way into the loop computes already and
    /// the constant its start differs by ([`Analysis::found`]).
    found: Vec<Option<(Value, u64)>>,
}

/// What a value of 64 bits is made of, when it is not taken apart: a value,
/// or the extension of one (`sext` when `true`, `zext` when `false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Leaf {
    Val(Value),
    Ext(bool, Value),
}

/// A sum of leaves times constants (sorted, none of them 0) plus a
/// constant, modulo 2^64.
type Linear = (Vec<(Leaf, u64)>, u64);

/// `a + b * k`, modulo 2^64.
fn linear_add(a: Linear, b: &Linear, k: u64) -> Linear {
    let (mut terms, c) = a;
    for &(leaf, x) in &b.0 {
        match terms.iter_mut().find(|t| t.0 == leaf) {
            Some(t) => t.1 = t.1.wrapping_add(x.wrapping_mul(k)),
            None => terms.push((leaf, x.wrapping_mul(k))),
        }
    }
    terms.retain(|t| t.1 != 0);
    terms.sort();
    (terms, c.wrapping_add(b.1.wrapping_mul(k)))
}

/// What `v`, an integer of 64 bits or a `ptr` of 64 bits, computes, taken
/// apart through sums, differences, products and shifts by constants and
/// bitcasts, `depth` deep at most.
fn linear(f: &Function, v: Value, depth: u32) -> Linear {
    let leaf = |l: Leaf| (vec![(l, 1)], 0);
    let k = |x: Value| int_const(f, x);
    let wide = |x: Value| matches!(f.ty(x), Some(Type::I64 | Type::Ptr));
    if let Some(c) = k(v) {
        return (vec![], c);
    }
    if depth == 0 {
        return leaf(Leaf::Val(v));
    }
    let sub = |x: Value| linear(f, x, depth - 1);
    match *f.inst(v) {
        Inst::Cast(CastOp::Bitcast, a) if wide(a) => sub(a),
        Inst::Cast(op @ (CastOp::Sext | CastOp::Zext), a) => leaf(Leaf::Ext(op == CastOp::Sext, a)),
        Inst::Bin(BinOp::Add, a, b, _) => linear_add(sub(a), &sub(b), 1),
        Inst::Bin(BinOp::Sub, a, b, _) => linear_add(sub(a), &sub(b), u64::MAX),
        Inst::Bin(BinOp::Mul, a, b, _) if k(b).is_some() => linear_add((vec![], 0), &sub(a), k(b).unwrap_or(0)),
        Inst::Bin(BinOp::Mul, a, b, _) if k(a).is_some() => linear_add((vec![], 0), &sub(b), k(a).unwrap_or(0)),
        Inst::Bin(BinOp::Shl, a, b, _) if k(b).is_some_and(|s| s < 64) => {
            linear_add((vec![], 0), &sub(a), 1u64 << k(b).unwrap_or(0))
        }
        _ => leaf(Leaf::Val(v)),
    }
}

impl<'a> Analysis<'a> {
    fn block(&self, v: Value) -> Option<Block> {
        self.block_of.get(v.index()).copied().flatten().map(|p| p.0)
    }

    /// The loop of header `h`, if it has the shape.
    fn shape_of(&self, h: Block) -> Option<Shape> {
        if let Some(s) = self.shapes.borrow().get(&h) {
            return s.clone();
        }
        let s = self.all.iter().find(|l| l.header == h).and_then(|l| self.shape(l));
        self.shapes.borrow_mut().insert(h, s.clone());
        s
    }

    fn shape(&self, l: &Loop) -> Option<Shape> {
        let f = self.f;
        let h = l.header;
        if f.is_landing(h) || !self.cfg.preds[h.index()].iter().all(|&p| self.cfg.reachable(p)) {
            return None;
        }
        let (inside, outside): (Vec<Block>, Vec<Block>) =
            self.cfg.live_preds(h).into_iter().partition(|&p| l.contains(p));
        let [latch] = inside[..] else { return None };
        let (pre, split, entry) = match outside[..] {
            [p] if f.block(p).term == Term::Jump(h) => (p, false, (p, None)),
            [p] if matches!(f.block(p).term, Term::Br(_, t, e) if t != e) => (p, true, (p, Some(h))),
            [] => return None,
            _ => {
                let d = self.dom.idom[h.index()]?;
                (d, true, (d, None))
            }
        };
        if outside.iter().any(|&p| matches!(f.block(p).term, Term::Invoke(..))) {
            return None;
        }
        // The increments go at the end of the latch: not after the call of
        // an `invoke`, which ends its block.
        if !matches!(f.block(latch).term, Term::Jump(_) | Term::Br(..)) {
            return None;
        }
        let mut counters = vec![];
        for phi in phis(f, h) {
            let Inst::Phi(incoming) = f.inst(phi) else { continue };
            let ty = f.value_type(phi);
            if !ty.is_int() {
                continue;
            }
            let from = |b: Block| incoming.iter().find(|e| e.0 == b).map(|e| e.1);
            // The same start from every block outside.
            let starts: Vec<Option<Value>> = outside.iter().map(|&p| from(p)).collect();
            let (Some(&Some(start)), Some(next)) = (starts.first(), from(latch)) else { continue };
            if starts.iter().any(|&x| x != Some(start)) || incoming.len() != outside.len() + 1 {
                continue;
            }
            if !self.block(next).is_some_and(|b| l.contains(b)) {
                continue;
            }
            let k = |x: Value| int_const(f, x).map(|k| k & mask(ty));
            let step = match *f.inst(next) {
                Inst::Bin(BinOp::Add, a, b, _) if a == phi => k(b),
                Inst::Bin(BinOp::Add, a, b, _) if b == phi => k(a),
                Inst::Bin(BinOp::Sub, a, b, _) if a == phi => k(b).map(|k| k.wrapping_neg() & mask(ty)),
                _ => None,
            };
            if let Some(step) = step.filter(|&s| s != 0) {
                counters.push(Counter { phi, start, next, step });
            }
        }
        let mut test = None;
        if let Term::Br(cond, t, e) = f.block(latch).term
            && t != e
            && (t == h || e == h)
            && let Inst::Icmp(c, a, b) = *f.inst(cond)
        {
            let outside = |v: Value| int_const(f, v).is_some() || self.block(v).is_some_and(|b| !l.contains(b));
            let found = counters.iter().find_map(|k| {
                if k.next == a && outside(b) {
                    Some((k.phi, c, b))
                } else if k.next == b && outside(a) {
                    Some((k.phi, c.swap(), a))
                } else {
                    None
                }
            });
            if let Some((counter, pred, bound)) = found {
                let stay_true = t == h;
                let pred = if stay_true { pred } else { pred.invert() };
                test = Some(Test { cond, counter, pred, bound, stay_true });
            }
        }
        Some(Shape { header: h, pre, split, entry, latch, counters, test })
    }

    /// The conditions known to hold in `at` (`a cond b`): those of the edges
    /// that enter, alone, a block that dominates it, and that of the edge to
    /// the second block when there is one (the edge into a loop that has
    /// no preheader yet).
    fn facts(&self, at: At) -> Vec<Fact> {
        if let Some(v) = self.facts.borrow().get(&at) {
            return v.clone();
        }
        let mut out = vec![];
        if let (b, Some(to)) = at
            && let Term::Br(c, t, e) = self.f.block(b).term
            && t != e
            && let Inst::Icmp(cond, x, y) = *self.f.inst(c)
        {
            out.push((if to == t { cond } else { cond.invert() }, x, y));
        }
        let mut cur = at.0;
        for _ in 0..MAX_FACT_BLOCKS {
            if let [q] = self.cfg.live_preds(cur)[..]
                && let Term::Br(c, t, e) = self.f.block(q).term
                && t != e
                && let Inst::Icmp(cond, a, b) = *self.f.inst(c)
            {
                out.push((if cur == t { cond } else { cond.invert() }, a, b));
            }
            match self.dom.idom[cur.index()] {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        self.facts.borrow_mut().insert(at, out.clone());
        out
    }

    /// Whether two values are the same, or constants of the same bits.
    fn same(&self, a: Value, b: Value) -> bool {
        a == b || (int_const(self.f, a).is_some() && int_const(self.f, a) == int_const(self.f, b))
    }

    /// The numbers `v` may hold in `at`, as signed or unsigned numbers of
    /// its width.
    fn range(&self, v: Value, is_signed: bool, at: At, depth: u32) -> (i128, i128) {
        let f = self.f;
        let Some(ty) = f.ty(v).filter(|t| t.is_int()) else { return (0, -1) };
        let w = bits(ty);
        let (lo, hi) = domain(w, is_signed);
        let interp = |k: u64| if is_signed { signed(w, k) } else { (k & mask(ty)) as i128 };
        if let Some(k) = int_const(f, v) {
            return (interp(k), interp(k));
        }
        let mut r = (lo, hi);
        if depth >= RANGE_DEPTH {
            return r;
        }
        let meet = |r: &mut (i128, i128), o: (i128, i128)| {
            r.0 = r.0.max(o.0);
            r.1 = r.1.min(o.1);
        };
        match *f.inst(v) {
            Inst::Phi(_) => {
                if let Some(b) = self.block(v)
                    && let Some(o) = self.counter_range(b, v, is_signed, depth + 1)
                {
                    meet(&mut r, o);
                }
            }
            Inst::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) if int_const(f, b).is_some() => {
                let k = signed(w, int_const(f, b).unwrap_or(0));
                let k = if op == BinOp::Sub { -k } else { k };
                let o = self.range(a, is_signed, at, depth + 1);
                if o.0 + k >= lo && o.1 + k <= hi {
                    meet(&mut r, (o.0 + k, o.1 + k));
                }
            }
            Inst::Cast(op @ (CastOp::Zext | CastOp::Sext), a) if f.ty(a).is_some_and(|t| bits(t) < w) => {
                let o = self.range(a, op == CastOp::Sext, at, depth + 1);
                if is_signed || o.0 >= 0 {
                    meet(&mut r, o);
                }
            }
            _ => {}
        }
        for (cond, a, b) in self.facts(at) {
            let (cond, other) = if self.same(a, v) {
                (cond, b)
            } else if self.same(b, v) {
                (cond.swap(), a)
            } else {
                continue;
            };
            let o = || self.range(other, is_signed, at, depth + 1);
            match (cond, is_signed) {
                (ICond::Slt, true) | (ICond::Ult, false) => r.1 = r.1.min(o().1 - 1),
                (ICond::Sle, true) | (ICond::Ule, false) => r.1 = r.1.min(o().1),
                (ICond::Sgt, true) | (ICond::Ugt, false) => r.0 = r.0.max(o().0 + 1),
                (ICond::Sge, true) | (ICond::Uge, false) => r.0 = r.0.max(o().0),
                (ICond::Eq, _) => meet(&mut r, o()),
                _ => {}
            }
        }
        r
    }

    /// The numbers a counter of the loop of header `h` and its increment
    /// hold on every turn, as signed or unsigned numbers of their width,
    /// when the test of the latch keeps them from wrapping (see the
    /// [module](self)).
    fn counter_range(&self, h: Block, phi: Value, is_signed: bool, depth: u32) -> Option<(i128, i128)> {
        if let Some(r) = self.ranges.borrow().get(&(phi, is_signed)) {
            return *r;
        }
        // A cycle (a start that depends on the counter) knows nothing.
        self.ranges.borrow_mut().insert((phi, is_signed), None);
        let r = self.counter_range_of(h, phi, is_signed, depth);
        self.ranges.borrow_mut().insert((phi, is_signed), r);
        r
    }

    fn counter_range_of(&self, h: Block, phi: Value, is_signed: bool, depth: u32) -> Option<(i128, i128)> {
        let shape = self.shape_of(h)?;
        let k = shape.counters.iter().find(|k| k.phi == phi)?;
        let test = shape.test.filter(|t| t.counter == phi)?;
        let w = bits(self.f.value_type(phi));
        let (dmin, dmax) = domain(w, is_signed);
        let c = signed(w, k.step);
        let s = self.range(k.start, is_signed, shape.entry, depth);
        let n = self.range(test.bound, is_signed, shape.entry, depth);
        if s.0 > s.1 || n.0 > n.1 {
            return None;
        }
        use ICond::*;
        match (test.pred, is_signed) {
            (Slt, true) | (Ult, false) | (Sle, true) | (Ule, false) if c > 0 => {
                let most = if matches!(test.pred, Slt | Ult) { n.1 - 1 } else { n.1 };
                let hi = s.1.max(most);
                (hi + c <= dmax).then_some((s.0, hi + c))
            }
            (Sgt, true) | (Ugt, false) | (Sge, true) | (Uge, false) if c < 0 => {
                let least = if matches!(test.pred, Sgt | Ugt) { n.0 + 1 } else { n.0 };
                let lo = s.0.min(least);
                (lo + c >= dmin).then_some((lo + c, s.1))
            }
            _ => None,
        }
    }

    /// Whether `v` is defined in the loop, outside the loops inside it.
    fn inside(&self, l: &Loop, inner: &[bool], v: Value) -> bool {
        self.block(v).is_some_and(|b| l.contains(b) && !inner[b.index()])
    }

    /// Whether `v` is defined before the loop.
    fn before(&self, l: &Loop, v: Value) -> bool {
        self.block(v).is_some_and(|b| !l.contains(b))
    }

    /// The form of `v` in the loop, if it has one.
    fn form(
        &self,
        l: &Loop,
        inner: &[bool],
        shape: &Shape,
        v: Value,
        memo: &mut HashMap<Value, Option<Form>>,
    ) -> Option<Form> {
        if let Some(x) = memo.get(&v) {
            return x.clone();
        }
        memo.insert(v, None);
        let r = self.form_of(l, inner, shape, v, memo);
        memo.insert(v, r.clone());
        r
    }

    fn form_of(
        &self,
        l: &Loop,
        inner: &[bool],
        shape: &Shape,
        v: Value,
        memo: &mut HashMap<Value, Option<Form>>,
    ) -> Option<Form> {
        let f = self.f;
        let ty = f.ty(v).filter(|t| t.is_int())?;
        let m = mask(ty);
        if let Some(k) = int_const(f, v) {
            return Some(Form::konst(k & m));
        }
        if self.before(l, v) {
            // A bitcast is seen through, so that a value and its bitcast
            // made before the loop add up as one.
            if let Inst::Cast(CastOp::Bitcast, a) = *f.inst(v)
                && f.ty(a).is_some_and(|t| t.is_int() && bits(t) == bits(ty))
            {
                return Form::atom(Atom::Inv(a)).cast(CastOp::Bitcast, ty, f);
            }
            return Some(Form::atom(Atom::Inv(v)));
        }
        if !self.inside(l, inner, v) {
            return None;
        }
        let mut sub = |x: Value| self.form(l, inner, shape, x, memo);
        match *f.inst(v) {
            Inst::Phi(_) => {
                let k = shape.counters.iter().find(|k| k.phi == v)?;
                Some(Form { terms: vec![(Atom::Start(v), 1)], konst: 0, step: k.step })
            }
            Inst::Copy(a) => sub(a),
            Inst::Bin(BinOp::Add, a, b, _) => Some(sub(a)?.add(&sub(b)?, m)),
            Inst::Bin(BinOp::Sub, a, b, _) => Some(sub(a)?.add(&sub(b)?.scale(m, m), m)),
            Inst::Bin(BinOp::Mul, a, b, _) => {
                let (x, y) = (sub(a)?, sub(b)?);
                match (x.as_const(), y.as_const()) {
                    (_, Some(k)) => Some(x.scale(k, m)),
                    (Some(k), _) => Some(y.scale(k, m)),
                    _ => None,
                }
            }
            Inst::Bin(BinOp::Shl, a, b, _) => {
                let k = int_const(f, b).filter(|&k| k < bits(ty) as u64)?;
                Some(sub(a)?.scale(1 << k, m))
            }
            Inst::Cast(op, a) => {
                let from = f.ty(a)?;
                if !from.is_int() || from.is_vector() {
                    return None;
                }
                let widen = bits(ty) > bits(from);
                match op {
                    CastOp::Trunc | CastOp::Bitcast | CastOp::Sext | CastOp::Zext if !widen => sub(a)?.cast(op, ty, f),
                    CastOp::Sext | CastOp::Zext => {
                        let x = sub(a)?;
                        if x.step == 0 {
                            // An invariant computed in the loop: a cast of a
                            // value from outside only.
                            return match x.terms[..] {
                                [(Atom::Inv(u), 1)] if x.konst == 0 => Some(Form::atom(Atom::CastInv(op, u))),
                                [] => {
                                    let k =
                                        if op == CastOp::Sext { signed(bits(from), x.konst) as u64 } else { x.konst };
                                    Some(Form::konst(k & m))
                                }
                                _ => None,
                            };
                        }
                        self.widened(l, inner, shape, op, a, m)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The form of an extension `op` of `a` to a type of more bits (mask
    /// `m`): `a` must be a counter times a constant plus a constant, shown
    /// never to leave the numbers of its width (signed for `sext`) on any
    /// turn, nor any value it is computed from.
    fn widened(&self, l: &Loop, inner: &[bool], shape: &Shape, op: CastOp, a: Value, m: u64) -> Option<Form> {
        let is_signed = op == CastOp::Sext;
        let (phi, factor, k) = self.affine(l, inner, shape, a, is_signed, 0)?;
        let Some(phi) = phi else { return Some(Form::konst(k as u64 & m)) };
        let counter = shape.counters.iter().find(|c| c.phi == phi)?;
        // The step in numbers. A counter whose increment promises not to
        // wrap as the extension reads it (`nuw` for `zext`, `nsw` for
        // `sext`) advances by its constant read that way: `add nuw 200` of
        // an `i8` is +200, not -56. Without the promise, the range of the
        // counter was proved with the step read signed.
        let ty = self.f.value_type(phi);
        let keeps = |w: Wrap| if is_signed { w.nsw() } else { w.nuw() };
        let read = |k: u64| if is_signed { signed(bits(ty), k) } else { (k & mask(ty)) as i128 };
        let c = match *self.f.inst(counter.next) {
            Inst::Bin(BinOp::Add, a, b, w) if keeps(w) => read(int_const(self.f, if a == phi { b } else { a })?),
            Inst::Bin(BinOp::Sub, a, b, w) if keeps(w) && a == phi => -read(int_const(self.f, b)?),
            _ => signed(bits(ty), counter.step),
        };
        let step = factor.checked_mul(c)? as u64 & m;
        let factor = factor as u64 & m;
        let terms = if factor == 0 { vec![] } else { vec![(Atom::CastStart(op, phi), factor)] };
        Some(Form { terms, konst: k as u64 & m, step })
    }

    /// `v` as `factor * counter + k` in numbers (not modulo), with every
    /// value it is computed from within the numbers of its width on every
    /// turn: (the counter, factor, k).
    fn affine(
        &self,
        l: &Loop,
        inner: &[bool],
        shape: &Shape,
        v: Value,
        is_signed: bool,
        depth: u32,
    ) -> Option<(Option<Value>, i128, i128)> {
        let f = self.f;
        let ty = f.ty(v)?;
        let w = bits(ty);
        let (lo, hi) = domain(w, is_signed);
        let interp = |k: u64| if is_signed { signed(w, k) } else { (k & mask(ty)) as i128 };
        if let Some(k) = int_const(f, v) {
            return Some((None, 0, interp(k)));
        }
        if depth > 8 || !self.inside(l, inner, v) {
            return None;
        }
        // An operation that promises not to wrap (`nsw` for `sext`, `nuw`
        // for `zext`) stays within the numbers of its width by itself, as
        // does a counter whose increment promises it.
        let keeps = |w: Wrap| if is_signed { w.nsw() } else { w.nuw() };
        let mut promised = false;
        let r = match *f.inst(v) {
            Inst::Phi(_) => {
                let k = shape.counters.iter().find(|k| k.phi == v)?;
                promised = matches!(*f.inst(k.next), Inst::Bin(_, _, _, wrap) if keeps(wrap));
                (Some(v), 1, 0)
            }
            Inst::Copy(a) => self.affine(l, inner, shape, a, is_signed, depth + 1)?,
            Inst::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl), a, b, wrap) => {
                promised = keeps(wrap);
                let x = self.affine(l, inner, shape, a, is_signed, depth + 1)?;
                let y = if op == BinOp::Shl {
                    let k = int_const(f, b).filter(|&k| k < w as u64)?;
                    (None, 0, 1i128 << k)
                } else {
                    self.affine(l, inner, shape, b, is_signed, depth + 1)?
                };
                let phi = match (x.0, y.0) {
                    (Some(p), Some(q)) if p != q => return None,
                    (p, q) => p.or(q),
                };
                match op {
                    BinOp::Add => (phi, x.1.checked_add(y.1)?, x.2.checked_add(y.2)?),
                    BinOp::Sub => (phi, x.1.checked_sub(y.1)?, x.2.checked_sub(y.2)?),
                    _ if y.0.is_none() => (phi, x.1.checked_mul(y.2)?, x.2.checked_mul(y.2)?),
                    _ if x.0.is_none() => (phi, y.1.checked_mul(x.2)?, y.2.checked_mul(x.2)?),
                    _ => return None,
                }
            }
            _ => return None,
        };
        if promised {
            return Some(r);
        }
        // Every turn keeps the value within the numbers of its width.
        let (a, b) = match r.0 {
            None => (r.2, r.2),
            Some(p) => {
                let (plo, phi_hi) = self.counter_range(shape.header, p, is_signed, 0)?;
                let at = |x: i128| r.1.checked_mul(x)?.checked_add(r.2);
                let (x, y) = (at(plo)?, at(phi_hi)?);
                (x.min(y), x.max(y))
            }
        };
        if a < lo || b > hi {
            return None;
        }
        Some(r)
    }

    /// Whether `a pred b` holds in `at`: a fact says so, or the ranges.
    fn holds(&self, pred: ICond, a: Value, b: Value, at: At) -> bool {
        let implies = |known: ICond| {
            known == pred
                || matches!(
                    (known, pred),
                    (ICond::Slt, ICond::Sle)
                        | (ICond::Ult, ICond::Ule)
                        | (ICond::Sgt, ICond::Sge)
                        | (ICond::Ugt, ICond::Uge)
                )
        };
        for (cond, x, y) in self.facts(at) {
            if (self.same(x, a) && self.same(y, b) && implies(cond))
                || (self.same(x, b) && self.same(y, a) && implies(cond.swap()))
            {
                return true;
            }
        }
        let is_signed = matches!(pred, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let (ra, rb) = (self.range(a, is_signed, at, 0), self.range(b, is_signed, at, 0));
        match pred {
            ICond::Slt | ICond::Ult => ra.1 < rb.0,
            ICond::Sle | ICond::Ule => ra.1 <= rb.0,
            ICond::Sgt | ICond::Ugt => ra.0 > rb.1,
            ICond::Sge | ICond::Uge => ra.0 >= rb.1,
            _ => false,
        }
    }

    /// What to do to the loop `l`, if anything.
    fn plan(&self, l: &Loop) -> Option<Plan> {
        let f = self.f;
        let shape = self.shape_of(l.header)?;
        if shape.counters.is_empty() {
            return None;
        }
        let mut inner = vec![false; f.blocks.len()];
        for m in self.all.iter().filter(|m| m.header != l.header && l.contains(m.header)) {
            for &b in &m.blocks {
                inner[b.index()] = true;
            }
        }
        let mut blocks: Vec<Block> =
            l.blocks.iter().copied().filter(|&b| !inner[b.index()] && self.cfg.reachable(b)).collect();
        blocks.sort_by_key(|b| self.cfg.order[b.index()]);
        let mut memo = HashMap::new();
        let in_loop = |b: Block| l.contains(b);
        let used_outside = |v: Value| {
            self.users.insts(v).iter().any(|&u| self.block(u).is_none_or(|b| !in_loop(b)))
                || self.users.terms(v).iter().any(|&b| !in_loop(b))
        };
        // The values of the loop of a form that changes at each turn and
        // that something other than such a value reads.
        let nexts: Vec<Value> = shape.counters.iter().map(|k| k.next).collect();
        let stepping = |v: Value, memo: &mut HashMap<Value, Option<Form>>| {
            self.inside(l, &inner, v)
                && !matches!(f.inst(v), Inst::Phi(_))
                && self.form(l, &inner, &shape, v, memo).is_some_and(|x| x.step != 0)
        };
        let mut candidates: Vec<(Value, Form)> = vec![];
        for &b in &blocks {
            for &v in &f.block(b).insts {
                if !matches!(f.ty(v), Some(Type::I32 | Type::I64 | Type::Ptr))
                    || nexts.contains(&v)
                    || !stepping(v, &mut memo)
                {
                    continue;
                }
                let read =
                    !self.users.terms(v).is_empty() || self.users.insts(v).iter().any(|&u| !stepping(u, &mut memo));
                // Read after the loop, it is the new phi there as well (the
                // header dominates the ways out, and the phi holds the value
                // of the turn that left); where the accesses take an index,
                // it stays as it is.
                if !read || (used_outside(v) && self.addressing == Addressing::Indexed) {
                    continue;
                }
                let form = memo[&v].clone().expect("a form");
                // A counter plus values from outside, in its own type, costs
                // an addition at most (none in the operands of an access
                // that takes an index): it stays, and with it the counter
                // and those values, which a debugger shows; but for an
                // address where the accesses take none, which a pointer
                // that advances saves.
                let plain =
                    |&(a, c): &(Atom, u64)| matches!(a, Atom::Inv(_)) || (matches!(a, Atom::Start(_)) && c == 1);
                let indexed = self.addressing == Addressing::Indexed;
                if form.terms.iter().all(plain) && (indexed || !self.only_addresses(v)) {
                    continue;
                }
                // Of no counter but those of this loop.
                if form.terms.iter().any(|t| t.0.counter().is_some_and(|p| !shape.counters.iter().any(|k| k.phi == p)))
                {
                    continue;
                }
                candidates.push((v, form));
            }
        }
        if candidates.is_empty() {
            return None;
        }
        let mut groups: Vec<Group> = vec![];
        for (v, form) in candidates {
            let ty = f.value_type(v);
            match groups.iter_mut().find(|g| g.ty == ty && g.form.step == form.step && g.form.same_terms(&form)) {
                Some(g) => g.members.push((v, form.konst.wrapping_sub(g.form.konst) & mask(ty))),
                None => groups.push(Group { ty, form, members: vec![(v, 0)] }),
            }
        }
        // All the groups if they pay; else, one by one, without the group
        // whose absence leaves the best balance of the values needed
        // throughout the loop, until they pay.
        groups.truncate(MAX_GROUPS);
        let (exit, dead) = loop {
            let all: Vec<usize> = (0..groups.len()).collect();
            let (pays, _, exit, dead) = self.balance(l, &inner, &shape, &groups, &all);
            if pays {
                break (exit, dead);
            }
            if groups.len() == 1 {
                return None;
            }
            let without = |i: usize| -> Vec<usize> { all.iter().copied().filter(|&j| j != i).collect() };
            let worst = (0..groups.len())
                .max_by_key(|&i| (self.balance(l, &inner, &shape, &groups, &without(i)).1, std::cmp::Reverse(i)))
                .expect("groups");
            groups.remove(worst);
        };
        let mut pres = vec![(shape.pre, l.blocks.clone())];
        let mut around: Vec<&Loop> = self.all.iter().filter(|m| m.header != l.header && m.contains(l.header)).collect();
        around.sort_by_key(|m| std::cmp::Reverse(m.depth));
        for m in around {
            match self.cfg.live_preds(m.header).into_iter().filter(|&p| !m.contains(p)).collect::<Vec<_>>()[..] {
                [p] if f.block(p).term == Term::Jump(m.header) => pres.push((p, m.blocks.clone())),
                _ => break,
            }
        }
        let found = groups.iter().map(|g| self.found(l, &shape, &g.form, g.ty)).collect();
        Some(Plan { shape, groups, exit, dead, pres, found })
    }

    /// Whether rewriting the groups `chosen` pays (see the [module](self)),
    /// the balance of the values needed throughout the loop (those freed
    /// less those added) and of the instructions of each turn (saved less
    /// added), the instructions first where the accesses take no index, the
    /// rewriting of the test it would make and the values that would go.
    fn balance(
        &self,
        l: &Loop,
        inner: &[bool],
        shape: &Shape,
        groups: &[Group],
        chosen: &[usize],
    ) -> (bool, (i64, i64), Option<Exit>, Vec<Value>) {
        let f = self.f;
        let groups: Vec<Group> = chosen.iter().map(|&i| groups[i].clone()).collect();
        let mut exit = self.exit(shape, &groups);
        let (mut dead, mut freed, mut removed, mut live_after) = self.effect(l, inner, shape, &groups, exit.as_ref());
        // A test rewritten while its counter stays saves nothing.
        if let Some(e) = &exit
            && !dead.contains(&e.test.counter)
        {
            exit = None;
            (dead, freed, removed, live_after) = self.effect(l, inner, shape, &groups, None);
        }
        let in_place =
            groups.iter().flat_map(|g| &g.members).filter(|m| m.1 != 0 && !folds(f, self.users, m.0, m.1)).count();
        // The end of a rewritten test lives through the loop in a register,
        // or, the address of a symbol or a slot plus a constant, is
        // computed again at each turn.
        let end = exit.as_ref().is_some_and(|e| end_needs_register(f, &groups[e.group].form, e.bound));
        let new = groups.len() + end as usize;
        let added = groups.len() + exit.is_some() as usize * (1 + !end as usize) + in_place;
        // Fewer instructions at each turn, or as many and fewer registers.
        let mut pays = new <= freed && (removed > added || (removed == added && new < freed));
        // Where the accesses take no index, a pointer that advances saves
        // the scaling and the addition of each access: it may take a
        // register more for each instruction it saves at each turn (the
        // targets of that kind have 31 registers).
        if self.addressing == Addressing::Offset && removed > added && new <= freed + (removed - added) {
            pays = true;
        }
        // What is computed before the loop each time it is entered (the
        // starts of the new phis, the end of the test) is paid for by the
        // turns: a loop of a few turns (the copies at the end of a merge)
        // saves less than it costs. Computed once before a loop around, it
        // costs nothing that counts.
        let setup = self.setup(l, shape, &groups, exit.as_ref());
        let registers = (freed - live_after).saturating_sub(new);
        if setup > 0 && removed.saturating_sub(added) * TURNS + registers < setup {
            pays = false;
        }
        let exit = exit.map(|e| Exit { group: chosen[e.group], ..e });
        let (values, insts) = (freed as i64 - new as i64, removed as i64 - added as i64);
        // The balance compared, the instructions first where they decide.
        let balance = match self.addressing {
            Addressing::Indexed => (values, insts),
            Addressing::Offset => (insts, values),
        };
        (pays, balance, exit, dead)
    }

    /// The instructions computed before the loop each time it is entered
    /// for the groups and the test (as [`Emit::form`] computes their
    /// values): none when all of them go before a loop around it, whose
    /// turns pay for them.
    fn setup(&self, l: &Loop, shape: &Shape, groups: &[Group], exit: Option<&Exit>) -> usize {
        let f = self.f;
        let start = |p: Value| shape.counters.iter().find(|k| k.phi == p).map_or(p, |k| k.start);
        // The loop around it, if any: what it defines is new at each entry.
        let around = self.all.iter().filter(|m| m.header != l.header && m.contains(l.header)).max_by_key(|m| m.depth);
        let mut each_entry = around.is_none();
        let mut cost = |form: &Form, bound: Option<(Value, Value)>| {
            let mut n = 0;
            let mut acc = false;
            for &(atom, coef) in &form.terms {
                let v = match atom {
                    Atom::Inv(v) | Atom::CastInv(_, v) => v,
                    Atom::Start(p) | Atom::CastStart(_, p) => match bound {
                        Some((counter, n)) if counter == p => n,
                        _ => start(p),
                    },
                };
                let konst = int_const(f, v).is_some();
                if around.is_some_and(|m| self.block(v).is_some_and(|b| m.contains(b))) {
                    each_entry = true;
                }
                if konst {
                    continue;
                }
                n += matches!(atom, Atom::CastInv(op, _) | Atom::CastStart(op, _) if op != CastOp::Bitcast) as usize;
                n += (coef != 1) as usize;
                n += acc as usize;
                acc = true;
            }
            n + (acc && form.konst != 0) as usize
        };
        let mut total = 0;
        let mut found_around = false;
        for g in groups {
            let c = cost(&g.form, None);
            // A start the way in computes already, plus a constant.
            total += match self.found(l, shape, &g.form, g.ty) {
                Some((v, d)) if c > (d != 0) as usize => {
                    found_around |= around.is_some_and(|m| self.block(v).is_some_and(|b| m.contains(b)));
                    (d != 0) as usize
                }
                _ => c,
            };
        }
        if let Some(e) = exit {
            let bound = match e.bound {
                Bound::Value(n) => n,
                // A constant: the end is computed from it as from a value.
                Bound::Const(_) => e.test.bound,
            };
            total += cost(&groups[e.group].form, Some((e.test.counter, bound)));
        }
        if each_entry || found_around { total } else { 0 }
    }

    /// A value that the way into the loop computes already (in the blocks
    /// that dominate it, the nearest first), whose start of `form` is that
    /// value plus a constant: the address a rotated loop loads before its
    /// first turn (`a[i]` of `while (a[i] < p) i++`), which the start of
    /// the pointer that replaces `a[i + 1]` is plus 4. Where the accesses
    /// take no index, and on 64-bit targets alone (the sums are taken
    /// modulo 2^64).
    fn found(&self, l: &Loop, shape: &Shape, form: &Form, ty: Type) -> Option<(Value, u64)> {
        const DEPTH: u32 = 4;
        if self.addressing != Addressing::Offset || mask(Type::Ptr) != u64::MAX || bits(ty) != 64 {
            return None;
        }
        let f = self.f;
        let start = |p: Value| shape.counters.iter().find(|k| k.phi == p).map_or(p, |k| k.start);
        let mut want: Linear = (vec![], form.konst);
        for &(atom, coef) in &form.terms {
            let part = match atom {
                Atom::Inv(v) | Atom::CastInv(CastOp::Bitcast, v) => linear(f, v, DEPTH),
                Atom::Start(p) | Atom::CastStart(CastOp::Bitcast, p) => linear(f, start(p), DEPTH),
                Atom::CastInv(op, v) => (vec![(Leaf::Ext(op == CastOp::Sext, v), 1)], 0),
                Atom::CastStart(op, p) => (vec![(Leaf::Ext(op == CastOp::Sext, start(p)), 1)], 0),
            };
            want = linear_add(want, &part, coef);
        }
        // A form of one value alone is that value: nothing to find.
        if want.0.len() < 2 && want.0.iter().all(|t| t.1 == 1) {
            return None;
        }
        let mut b = shape.entry.0;
        for _ in 0..4 {
            if l.contains(b) {
                return None;
            }
            for &v in f.block(b).insts.iter().rev().take(64) {
                if !matches!(f.ty(v), Some(Type::I64 | Type::Ptr)) || matches!(f.inst(v), Inst::Phi(_)) {
                    continue;
                }
                let have = linear(f, v, DEPTH);
                if have.0 == want.0 {
                    return Some((v, want.1.wrapping_sub(have.1)));
                }
            }
            match self.dom.idom[b.index()] {
                Some(d) if d != b => b = d,
                _ => break,
            }
        }
        None
    }

    /// What an instruction costs at each turn, as the backends compute an
    /// address: nothing for a phi, a bitcast, a cast that keeps the bits,
    /// an addition of a constant that only loads and stores read as their
    /// address (in their offset), and, where the accesses take a scaled
    /// index (x86, AArch64 and ARM), the scaling of an index by 1, 2, 4 or
    /// 8 and any addition that only they read; one instruction for the
    /// others. Elsewhere (RISC-V, MIPS64, LoongArch64...) the scaling is a
    /// shift and the addition an addition.
    fn cost(&self, v: Value) -> usize {
        let f = self.f;
        let only_addresses = |v: Value| self.only_addresses(v);
        let k = |x: Value| int_const(f, x);
        let indexed = self.addressing == Addressing::Indexed;
        match *f.inst(v) {
            Inst::Phi(_) | Inst::Copy(_) | Inst::Cast(CastOp::Bitcast, _) => 0,
            Inst::Cast(_, a) if bits(f.value_type(v)) <= bits(f.value_type(a)) => 0,
            Inst::Bin(BinOp::Shl, _, b, _) if indexed && k(b).is_some_and(|k| k <= 3) => 0,
            Inst::Bin(BinOp::Shl, _, b, _) if k(b) == Some(0) => 0,
            Inst::Bin(BinOp::Mul, _, b, _) if indexed && k(b).is_some_and(|k| matches!(k, 2 | 4 | 8)) => 0,
            Inst::Bin(BinOp::Mul, _, b, _) if k(b) == Some(1) => 0,
            Inst::Bin(BinOp::Add, a, b, _) if (indexed || k(a).is_some() || k(b).is_some()) && only_addresses(v) => 0,
            _ => 1,
        }
    }

    /// Whether loads and stores alone read `v`, as their address (or a
    /// bitcast of it).
    fn only_addresses(&self, v: Value) -> bool {
        let f = self.f;
        let address = |v: Value, u: Value| match *f.inst(u) {
            Inst::Load(a, _) => a == v,
            Inst::Store(x, a, _) => a == v && x != v,
            _ => false,
        };
        self.users.terms(v).is_empty()
            && self.users.insts(v).iter().all(|&u| {
                address(v, u)
                    || (matches!(f.inst(u), Inst::Cast(CastOp::Bitcast, _))
                        && self.users.terms(u).is_empty()
                        && self.users.insts(u).iter().all(|&w| address(u, w)))
            })
    }

    /// Whether `v` takes an instruction of its own to compute, not only
    /// operands of the accesses that read it: something among the values
    /// it is computed from in the loop costs an instruction.
    fn computed(&self, v: Value, gone: &[Value]) -> bool {
        let mut work = vec![v];
        let mut seen: HashSet<Value> = HashSet::new();
        while let Some(x) = work.pop() {
            if !seen.insert(x) || (x != v && gone.binary_search(&x).is_err()) {
                continue;
            }
            // An addition is in the operands of an access where they take
            // an index; elsewhere it is an instruction as the others.
            let add = matches!(self.f.inst(x), Inst::Bin(BinOp::Add, ..));
            if self.cost(x) > 0 && (!add || self.addressing == Addressing::Offset) {
                return true;
            }
            self.f.inst(x).for_each_arg(|a| work.push(a));
        }
        false
    }

    /// The rewriting of the test of the loop, if it can be (see the
    /// [module](self)).
    fn exit(&self, shape: &Shape, groups: &[Group]) -> Option<Exit> {
        let f = self.f;
        let test = shape.test?;
        let k = *shape.counters.iter().find(|k| k.phi == test.counter)?;
        let ty = f.value_type(k.phi);
        let w = bits(ty);
        let c = signed(w, k.step);
        let at = shape.entry;
        use ICond::*;
        let konst = |n: Value| int_const(f, n).map(|x| x & mask(ty));
        // The test as `<` or `>` (or `!=`), its bound, and the domain.
        let (pred, bound) = match test.pred {
            Slt | Ult | Sgt | Ugt | Ne => (test.pred, Bound::Value(test.bound)),
            Sle | Ule | Sge | Uge => {
                let n = konst(test.bound)?;
                let is_signed = matches!(test.pred, Sle | Sge);
                let (lo, hi) = domain(w, is_signed);
                let x = if is_signed { signed(w, n) } else { n as i128 };
                match test.pred {
                    Sle | Ule if x < hi => (if is_signed { Slt } else { Ult }, Bound::Const((x + 1) as u64 & mask(ty))),
                    Sge | Uge if x > lo => (if is_signed { Sgt } else { Ugt }, Bound::Const((x - 1) as u64 & mask(ty))),
                    _ => return None,
                }
            }
            _ => return None,
        };
        let up = matches!(pred, Slt | Ult);
        let down = matches!(pred, Sgt | Ugt);
        if !((up && c == 1) || (down && c == -1) || (pred == Ne && c.abs() == 1)) {
            return None;
        }
        // The turns, at most.
        let turns = if pred == Ne {
            1i128 << w
        } else {
            // The loop is entered with the start on the side of the bound
            // it leaves at: its first increment does not pass the bound.
            if !self.holds(test.pred, k.start, test.bound, at) {
                return None;
            }
            let is_signed = matches!(pred, Slt | Sgt);
            let s = self.range(k.start, is_signed, at, 0);
            let n = match bound {
                Bound::Value(n) => self.range(n, is_signed, at, 0),
                Bound::Const(x) => {
                    let x = if is_signed { signed(w, x) } else { x as i128 };
                    (x, x)
                }
            };
            (if up { n.1 - s.0 } else { s.1 - n.0 }).min(1i128 << w)
        };
        let fits = |g: &Group| {
            // The counter of the test alone, once.
            let mut counters = g.form.terms.iter().filter(|t| t.0.counter().is_some());
            let (Some(&(atom, factor)), None) = (counters.next(), counters.next()) else { return false };
            if atom.counter() != Some(k.phi) {
                return false;
            }
            let room = bits(g.ty) - factor.trailing_zeros().min(bits(g.ty));
            turns <= 1i128 << room
        };
        // The first group that fits, one whose end needs no register first.
        let fitting: Vec<usize> = (0..groups.len()).filter(|&i| fits(&groups[i])).collect();
        let free_end = |&i: &usize| !end_needs_register(f, &groups[i].form, bound);
        let group = fitting.iter().copied().find(free_end).or(fitting.first().copied())?;
        Some(Exit { group, test, bound })
    }

    /// What the rewriting removes: the values that go, how many of the
    /// values the loop needs throughout it frees (the counters and the
    /// values from outside no longer read in the loop), and the
    /// instructions of each turn it saves.
    fn effect(
        &self,
        l: &Loop,
        inner: &[bool],
        shape: &Shape,
        groups: &[Group],
        exit: Option<&Exit>,
    ) -> (Vec<Value>, usize, usize, usize) {
        let f = self.f;
        let member: HashSet<Value> = groups.iter().flat_map(|g| &g.members).map(|m| m.0).collect();
        // The values that may go: what the members are computed from in
        // the loop, the members replaced whole, the counter and test of a
        // rewritten exit.
        let mut list = vec![];
        let mut maybe: HashSet<Value> = HashSet::new();
        let mut work: Vec<Value> = vec![];
        // The members rewritten in place: they stay.
        let mut kept: HashSet<Value> = HashSet::new();
        for g in groups {
            for &(v, d) in &g.members {
                if d == 0 || folds(f, self.users, v, d) {
                    work.push(v);
                } else {
                    kept.insert(v);
                    f.inst(v).for_each_arg(|a| work.push(a));
                }
            }
        }
        if let Some(e) = exit {
            let k = shape.counters.iter().find(|k| k.phi == e.test.counter).expect("the counter of the test");
            work.extend([k.phi, k.next, e.test.cond]);
        }
        while let Some(v) = work.pop() {
            if maybe.contains(&v) || kept.contains(&v) || !self.inside(l, inner, v) || crate::dce::is_root(f, f.inst(v))
            {
                continue;
            }
            maybe.insert(v);
            list.push(v);
            if !matches!(f.inst(v), Inst::Phi(_)) {
                f.inst(v).for_each_arg(|a| work.push(a));
            }
        }
        // Everything that may go goes, but what is still read by what
        // stays: the members no longer read their operands, and their
        // readers read the new phis.
        let test_cond = exit.map(|e| e.test.cond);
        let mut dead = maybe;
        loop {
            let mut again = false;
            for &v in &list {
                if !dead.contains(&v) || member.contains(&v) {
                    continue;
                }
                let read = self.users.insts(v).iter().any(|u| !dead.contains(u) && !member.contains(u))
                    || self.users.terms(v).iter().any(|&b| test_cond != Some(v) || b != shape.latch);
                if read {
                    dead.remove(&v);
                    again = true;
                }
            }
            if !again {
                break;
            }
        }
        // A member rewritten in place still reads, but not its operands.
        let mut removed = 0;
        let mut gone: Vec<Value> = list.iter().copied().filter(|v| dead.contains(v)).collect();
        gone.sort();
        for &v in &gone {
            removed += self.cost(v);
        }
        for m in groups.iter().flat_map(|g| &g.members) {
            if !dead.contains(&m.0) {
                removed += self.cost(m.0);
            }
        }
        // The values the loop needs throughout: its counters, the values
        // from outside it reads (constants aside).
        let mut freed = 0;
        let mut live_after = 0;
        let mut seen: Vec<Value> = vec![];
        let mut candidates: Vec<Value> = vec![];
        for &v in &gone {
            if matches!(f.inst(v), Inst::Phi(_)) {
                freed += 1;
            }
            f.inst(v).for_each_arg(|a| candidates.push(a));
        }
        for m in groups.iter().flat_map(|g| &g.members) {
            f.inst(m.0).for_each_arg(|a| candidates.push(a));
        }
        for a in candidates {
            if seen.contains(&a) || !self.before(l, a) || free(f, a) {
                continue;
            }
            seen.push(a);
            let in_loop_read = self.users.insts(a).iter().any(|&u| {
                let Some(b) = self.block(u) else { return false };
                if !l.contains(b) || dead.contains(&u) || member.contains(&u) {
                    return false;
                }
                // A phi of the header reads it on entry, before the loop.
                match f.inst(u) {
                    Inst::Phi(incoming) => incoming.iter().any(|&(p, x)| x == a && l.contains(p)),
                    _ => true,
                }
            }) || self.users.terms(a).iter().any(|&b| l.contains(b));
            if !in_loop_read {
                freed += 1;
                // Read after the loop, it keeps its register through it all
                // the same (a block after the loop comes after its header
                // in the order of the graph; one before it too, at worst).
                let after = |b: Block| !l.contains(b) && self.cfg.order[b.index()] > self.cfg.order[l.header.index()];
                if self.users.insts(a).iter().any(|&u| self.block(u).is_some_and(after))
                    || self.users.terms(a).iter().any(|&b| after(b))
                {
                    live_after += 1;
                }
            }
        }
        // A group read in a loop inside lives through it already: its new
        // phi takes the place of that register. (A phi of the header of
        // that loop reads its start on the way in, not inside.) So does a
        // value read several times that an access cannot compute in its
        // operands (`base + i * 56`, not `base + i * 8`).
        for g in groups {
            let read_inside = |&(v, _): &(Value, u64)| {
                self.users.insts(v).iter().any(|&u| match f.inst(u) {
                    Inst::Phi(incoming) => incoming.iter().any(|&(p, x)| x == v && inner[p.index()]),
                    _ => self.block(u).is_some_and(|b| inner[b.index()]),
                })
            };
            let held = |&(v, _): &(Value, u64)| self.users.insts(v).len() > 1 && self.computed(v, &gone);
            if g.members.iter().any(read_inside) || g.members.iter().any(held) {
                freed += 1;
            }
        }
        (gone, freed, removed, live_after)
    }
}

/// Whether the end of a rewritten test, the value of `form` at the bound,
/// needs a register: it does not when it is the address of a symbol or a
/// slot plus a constant.
fn end_needs_register(f: &Function, form: &Form, bound: Bound) -> bool {
    let free_atom = |&(a, c): &(Atom, u64)| match a {
        Atom::Inv(v) | Atom::CastInv(CastOp::Bitcast, v) => c == 1 && free(f, v),
        _ => a.counter().is_some(),
    };
    !form.terms.iter().all(free_atom) || matches!(bound, Bound::Value(n) if int_const(f, n).is_none())
}

/// Whether a value needs no register of its own through a loop: a
/// constant, the address of a symbol or of a slot of the frame (which the
/// backends put in the operands of the accesses, or compute again), plus a
/// constant.
fn free(f: &Function, v: Value) -> bool {
    match *f.inst(v) {
        Inst::Iconst(_) | Inst::Addr(_) | Inst::Slot { .. } => true,
        Inst::Cast(CastOp::Bitcast, a) => free(f, a),
        Inst::Bin(BinOp::Add, a, b, _) => {
            (free(f, a) && int_const(f, b).is_some()) || (free(f, b) && int_const(f, a).is_some())
        }
        _ => false,
    }
}

/// Whether every reader of `v` is a load or a store at the address `v`,
/// whose offset can take `d` more.
fn folds(f: &Function, users: &Users, v: Value, d: u64) -> bool {
    let d = signed(bits(f.value_type(v)), d);
    users.terms(v).is_empty()
        && users.insts(v).iter().all(|&u| match *f.inst(u) {
            Inst::Load(a, o) => a == v && i32::try_from(o as i128 + d).is_ok(),
            Inst::Store(x, a, o) => a == v && x != v && i32::try_from(o as i128 + d).is_ok(),
            _ => false,
        })
}

/// An operand of what [`Emit`] computes: a constant not made yet, or a
/// value.
#[derive(Clone, Copy)]
enum Opd {
    K(u64),
    V(Value),
}

/// Instructions computed once before a loop, constants folded: each goes to
/// the end of the outermost preheader whose loop does not define its
/// operands (the loop's own, or one of a loop around it), as the code motion
/// of [`crate::licm`] would place it.
struct Emit<'a> {
    /// The preheaders, innermost first, with the blocks of their loops.
    pres: &'a [(Block, Vec<Block>)],
    block_of: &'a [Option<(Block, usize)>],
    /// The blocks of the values made here.
    made: HashMap<Value, Block>,
    consts: HashMap<(Type, u64), Value>,
}

impl Emit<'_> {
    fn block(&self, v: Value) -> Option<Block> {
        self.made.get(&v).copied().or_else(|| self.block_of.get(v.index()).copied().flatten().map(|p| p.0))
    }

    /// Places `inst` (of operands `args`) as far out as it may go.
    fn push(&mut self, f: &mut Function, inst: Inst, ty: Type, args: &[Value]) -> Value {
        let mut at = self.pres[0].0;
        for (pre, blocks) in self.pres {
            let defined_in = |v: Value| self.block(v).is_none_or(|b| blocks.binary_search(&b).is_ok());
            if args.iter().any(|&a| defined_in(a)) {
                break;
            }
            at = *pre;
        }
        // The same computation there already (a constant, a cast of the
        // same value that another loop needed).
        let insts = &f.block(at).insts;
        if let Some(&v) =
            insts[insts.len().saturating_sub(64)..].iter().find(|&&v| *f.inst(v) == inst && f.ty(v) == Some(ty))
        {
            return v;
        }
        let v = f.add_inst(inst, Some(ty));
        f.block_mut(at).insts.push(v);
        self.made.insert(v, at);
        v
    }

    fn value(&mut self, f: &mut Function, x: Opd, ty: Type) -> Value {
        match x {
            Opd::V(v) => v,
            Opd::K(k) => {
                let k = k & mask(ty);
                if let Some(&v) = self.consts.get(&(ty, k)) {
                    return v;
                }
                let v = self.push(f, Inst::Iconst(k), ty, &[]);
                self.consts.insert((ty, k), v);
                v
            }
        }
    }

    fn opd(f: &Function, v: Value) -> Opd {
        match int_const(f, v) {
            Some(k) => Opd::K(k & mask(f.value_type(v))),
            None => Opd::V(v),
        }
    }

    fn bin(&mut self, f: &mut Function, op: BinOp, a: Opd, b: Opd, ty: Type) -> Opd {
        let m = mask(ty);
        match (op, a, b) {
            (BinOp::Add, Opd::K(x), Opd::K(y)) => Opd::K(x.wrapping_add(y) & m),
            (BinOp::Mul, Opd::K(x), Opd::K(y)) => Opd::K(x.wrapping_mul(y) & m),
            (BinOp::Shl, Opd::K(x), Opd::K(y)) => Opd::K(x.wrapping_shl(y as u32) & m),
            (BinOp::Shl, x, Opd::K(0)) => x,
            (BinOp::Add, x, Opd::K(0)) | (BinOp::Add, Opd::K(0), x) | (BinOp::Mul, x, Opd::K(1)) => x,
            (BinOp::Mul, _, Opd::K(0)) => Opd::K(0),
            // A product by a power of two, as a shift.
            (BinOp::Mul, x, Opd::K(k)) if k.is_power_of_two() => {
                self.bin(f, BinOp::Shl, x, Opd::K(k.trailing_zeros() as u64), ty)
            }
            _ => {
                let (a, b) = (self.value(f, a, ty), self.value(f, b, ty));
                Opd::V(self.push(f, Inst::Bin(op, a, b, Wrap::NONE), ty, &[a, b]))
            }
        }
    }

    fn cast(&mut self, f: &mut Function, op: CastOp, v: Value, ty: Type) -> Opd {
        let from = f.value_type(v);
        match Emit::opd(f, v) {
            Opd::K(k) => Opd::K(
                match op {
                    CastOp::Sext => signed(bits(from), k) as u64,
                    _ => k & mask(from),
                } & mask(ty),
            ),
            Opd::V(v) => Opd::V(self.push(f, Inst::Cast(op, v), ty, &[v])),
        }
    }

    /// The value of `form` (of type `ty`) on entry, the start of each
    /// counter given by `start`.
    fn form(&mut self, f: &mut Function, form: &Form, ty: Type, start: impl Fn(Value) -> Value) -> Value {
        let mut acc = Opd::K(0);
        for &(atom, coef) in &form.terms {
            let a = match atom {
                Atom::Inv(v) => Emit::opd(f, v),
                Atom::Start(p) => Emit::opd(f, start(p)),
                Atom::CastInv(op, v) => self.cast(f, op, v, ty),
                Atom::CastStart(op, p) => self.cast(f, op, start(p), ty),
            };
            let term = self.bin(f, BinOp::Mul, a, Opd::K(coef), ty);
            acc = self.bin(f, BinOp::Add, acc, term, ty);
        }
        acc = self.bin(f, BinOp::Add, acc, Opd::K(form.konst), ty);
        self.value(f, acc, ty)
    }
}

/// Rewrites a loop as planned.
fn rewrite(f: &mut Function, cfg: &Cfg, l: &Loop, users: &Users, block_of: &[Option<(Block, usize)>], plan: Plan) {
    let Plan { mut shape, groups, exit, dead, mut pres, found } = plan;
    if shape.split {
        // The preheader, a block of the loops around it.
        let pre = crate::licm::preheader(f, cfg, l);
        for (_, blocks) in pres.iter_mut().skip(1) {
            let at = blocks.binary_search(&pre).unwrap_err();
            blocks.insert(at, pre);
        }
        pres[0].0 = pre;
        shape.pre = pre;
    }
    let mut emit = Emit { pres: &pres, block_of, made: HashMap::new(), consts: HashMap::new() };
    let starts: HashMap<Value, Value> = shape.counters.iter().map(|k| (k.phi, k.start)).collect();
    let mut repl = Replacements::new(f);
    let mut nexts = vec![];
    let mut gone = vec![false; f.insts.len()];
    for &v in &dead {
        gone[v.index()] = true;
    }
    for (g, found) in groups.iter().zip(found) {
        let start = match found {
            // What the way in computes already, plus a constant.
            Some((v, d)) => {
                let v = if f.value_type(v) == g.ty { Opd::V(v) } else { emit.cast(f, CastOp::Bitcast, v, g.ty) };
                let start = emit.bin(f, BinOp::Add, v, Opd::K(d), g.ty);
                emit.value(f, start, g.ty)
            }
            None => emit.form(f, &g.form, g.ty, |p| starts[&p]),
        };
        let step = emit.value(f, Opd::K(g.form.step), g.ty);
        let phi = f.add_inst(Inst::Phi(vec![(shape.pre, start)]), Some(g.ty));
        let at = phi_count(f, shape.header);
        f.block_mut(shape.header).insts.insert(at, phi);
        let next = f.add_inst(Inst::Bin(BinOp::Add, phi, step, Wrap::NONE), Some(g.ty));
        f.block_mut(shape.latch).insts.push(next);
        if let Inst::Phi(incoming) = f.inst_mut(phi) {
            incoming.push((shape.latch, next));
        }
        nexts.push(next);
        for &(v, d) in &g.members {
            if d == 0 {
                repl.set(v, phi);
            } else if folds(f, users, v, d) {
                let d = signed(bits(g.ty), d) as i32;
                for &u in users.insts(v) {
                    match f.inst_mut(u) {
                        Inst::Load(a, o) | Inst::Store(_, a, o) => {
                            *a = phi;
                            *o = o.wrapping_add(d);
                        }
                        _ => unreachable!("a member folded into its readers"),
                    }
                }
            } else {
                let k = emit.value(f, Opd::K(d), g.ty);
                *f.inst_mut(v) = Inst::Bin(BinOp::Add, phi, k, Wrap::NONE);
            }
        }
    }
    if let Some(e) = exit {
        let g = &groups[e.group];
        let bound = match e.bound {
            Bound::Value(n) => n,
            Bound::Const(k) => emit.value(f, Opd::K(k), f.value_type(e.test.counter)),
        };
        let end = emit.form(f, &g.form, g.ty, |p| if p == e.test.counter { bound } else { starts[&p] });
        let cond = if e.test.stay_true { ICond::Ne } else { ICond::Eq };
        let test = f.add_inst(Inst::Icmp(cond, nexts[e.group], end), Some(Type::I8));
        f.block_mut(shape.latch).insts.push(test);
        f.block_mut(shape.latch).term.map_arg(|a| *a = test);
    }
    repl.apply(f);
    gone.resize(f.insts.len(), false);
    remove_marked(f, &gone);
}

/// Runs the pass for a target whose accesses take a scaled index (x86,
/// AArch64, ARM). Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    run_for(f, Addressing::Indexed)
}

/// Runs the pass for a target whose accesses take a base and a constant
/// alone (RISC-V, MIPS64, LoongArch64...), where the scaling of an index
/// and its addition to the base are instructions: the pass is run so for
/// a [`ryvex_ir::DataLayout`] of [`Addressing::Offset`].
pub fn run_offset(f: &mut Function) -> bool {
    run_for(f, Addressing::Offset)
}

/// Runs the pass for a target whose accesses compute `addressing`.
/// Returns whether the function changed.
pub fn run_for(f: &mut Function, addressing: Addressing) -> bool {
    // The counters that promise not to wrap, of 64 bits first.
    let widened = crate::widen::ENABLED && crate::widen::run(f);
    // The graph and its loops, made again when a preheader is added.
    let mut graph: Option<(Cfg, DomTree, Vec<Loop>)> = None;
    let mut done: HashSet<Block> = HashSet::new();
    let mut block_of = positions(f);
    let mut users = Users::new(f);
    let mut changed = 0;
    loop {
        let (cfg, dom, all) = graph.get_or_insert_with(|| {
            let cfg = Cfg::new(f);
            let dom = DomTree::new(&cfg);
            let all = loops(&cfg, &dom);
            (cfg, dom, all)
        });
        // Innermost first: the starts of their new phis are then values of
        // the loops around, which may take them in turn.
        let next = (0..all.len())
            .filter(|&i| !done.contains(&all[i].header))
            .max_by_key(|&i| (all[i].depth, std::cmp::Reverse(i)));
        let Some(i) = next else { break };
        done.insert(all[i].header);
        let plan = {
            let an = Analysis {
                f: &*f,
                addressing,
                cfg,
                dom,
                all,
                block_of: &block_of,
                users: &users,
                shapes: RefCell::new(HashMap::new()),
                facts: RefCell::new(HashMap::new()),
                ranges: RefCell::new(HashMap::new()),
            };
            an.plan(&all[i])
        };
        let Some(plan) = plan else { continue };
        let split = plan.shape.split;
        rewrite(f, cfg, &all[i], &users, &block_of, plan);
        changed += 1;
        if changed == MAX_LOOPS {
            break;
        }
        block_of = positions(f);
        users = Users::new(f);
        if split {
            graph = None;
        }
    }
    widened || changed > 0
}
