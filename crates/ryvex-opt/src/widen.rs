//! The widening of counters, what LLVM's `indvars` does before its loop
//! strength reduction: a counter of 32 bits (or fewer) of a loop that
//! promises not to wrap (its increment is an `add nsw`, or `nuw`) and that
//! the loop extends to 64 bits (`sext i` to index an array, as C computes
//! `a[i]` of an `int i`) becomes a counter of 64 bits. The extension is
//! then that counter itself, and a 64-bit target computes no `movsxd`
//! (`sxtw`, `sext.w`) at each turn. [`crate::lsr`] runs it first.
//!
//! The promise makes it exact: the counter starts at the extension of its
//! start, and each turn adds the extension of the step to both without
//! leaving the numbers of either type, so that the wide counter is always
//! the extension of the narrow one (`sext` for `nsw`, `zext` for `nuw`).
//! The same holds of what the loop computes from the counter with values
//! from outside it by sums, differences, products and left shifts that
//! promise as much (`sext (i + 1)` of an `add nsw` is the wide counter plus
//! 1), and of a phi of the header that carries one of them from a turn to
//! the next (`i` beside `i + 1`): those that lead to an extension are
//! widened with it. A comparison of
//! one of them with a value from outside compares their extensions (both
//! extensions keep the unsigned order and equality, `sext` the signed order
//! too). What else reads the narrow values reads the truncation of the wide
//! ones, which costs nothing on x86-64 and AArch64 (a 32-bit register is
//! the low half of its 64-bit one), and an instruction on RISC-V, MIPS64
//! and LoongArch64 (which keep an `i32` sign-extended): a phi after the
//! loop that reads a narrow value on its way out takes the truncation on
//! that edge alone (at the end of the block that leaves, when it jumps;
//! else in a block of its own on the edge), not at each turn.
//!
//! Only on targets of 64-bit pointers, where an index is extended to 64
//! bits and a 64-bit counter is a register: on a 32-bit target it would
//! be a pair. A loop is taken when its header has one latch, and the same
//! start from each block outside that enters it. The extensions of the
//! values from outside go at the end of that block when there is one,
//! else right after the values.

/// Whether the optimizer runs this pass. It does not: a review found five
/// ways in which it breaks a function (a truncation put between the phis
/// of a header, the entry blocks of a loop kept from before another
/// loop's edge was split, instructions put before a landing pad or after
/// the call of an invoke block, an extension placed before the truncation
/// it reads). The pass stays for its tests until each is fixed and has
/// its own.
pub const ENABLED: bool = false;

use crate::util::{Replacements, int_const, phi_count, phis, pointer_mask, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops, positions};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::collections::{HashMap, HashSet};

/// Counters widened, at most, in one function.
const MAX_COUNTERS: usize = 256;
/// How far the values computed from a counter are followed to an extension.
const MAX_DEPTH: u32 = 4;

/// What reads a value: the instructions placed (an instruction that reads
/// it twice twice), and the blocks whose terminator does.
struct Users {
    insts: Vec<Vec<Value>>,
    terms: HashMap<Value, Vec<Block>>,
}

impl Users {
    fn new(f: &Function) -> Users {
        let mut insts = vec![vec![]; f.insts.len()];
        let mut terms: HashMap<Value, Vec<Block>> = HashMap::new();
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                f.inst(v).for_each_arg(|a| insts[a.index()].push(v));
            }
            if let Some(a) = f.block(b).term.arg() {
                terms.entry(a).or_default().push(b);
            }
        }
        Users { insts, terms }
    }
}

/// Something that reads a member and keeps reading a narrow value: an
/// instruction, or the terminator of a block. A branch reads the wide
/// value itself (it is 0 when the narrow one is).
#[derive(Clone, Copy, PartialEq)]
enum Reader {
    Inst(Value),
    Term(Block),
}

/// A counter to widen and what reads it.
struct Plan {
    /// `sext` (`nsw`) or `zext` (`nuw`).
    signed: bool,
    narrow: Type,
    /// The blocks outside that enter the loop.
    outs: Vec<Block>,
    /// The one of them, when there is one: the extensions of the values
    /// from outside go at its end.
    pre: Option<Block>,
    header: Block,
    latch: Block,
    phi: Value,
    start: Value,
    /// The values widened: the counter (first), its increment, what is
    /// computed from them and the phis of their values on the turn before,
    /// each after its operands.
    members: Vec<Value>,
    /// The extensions of members, which become the wide values.
    exts: Vec<(Value, Value)>,
    /// The comparisons of a member with a value from outside, made on the
    /// wide values.
    cmps: Vec<Value>,
    /// What else reads the members: it reads their truncation, made
    /// right after the wide value for a reader in the loop, before the
    /// reader for one after it, and on the edge out of the loop for a phi
    /// after it (so that the loop does not compute it).
    readers: Vec<(Value, Reader)>,
}

struct Finder<'a> {
    f: &'a Function,
    dom: &'a DomTree,
    block_of: &'a [Option<(Block, usize)>],
    users: &'a Users,
}

impl Finder<'_> {
    fn block(&self, v: Value) -> Option<Block> {
        self.block_of.get(v.index()).copied().flatten().map(|p| p.0)
    }

    /// Whether `v` is a constant, or a value from outside the loop known
    /// when it is entered: one whose extension may be made before it.
    fn invariant(&self, l: &Loop, v: Value) -> bool {
        int_const(self.f, v).is_some()
            || self.block(v).is_some_and(|b| !l.contains(b) && self.dom.dominates(b, l.header))
    }

    /// The flag a member's operation must carry.
    fn keeps(signed: bool, w: Wrap) -> bool {
        if signed { w.nsw() } else { w.nuw() }
    }

    /// Whether `u`, read by the extension of the counter of type `narrow`,
    /// is that extension to 64 bits.
    fn is_ext(&self, signed: bool, u: Value) -> bool {
        let op = if signed { CastOp::Sext } else { CastOp::Zext };
        matches!(*self.f.inst(u), Inst::Cast(o, _) if o == op) && matches!(self.f.ty(u), Some(Type::I64 | Type::Ptr))
    }

    /// Whether `u`, which reads the member `x`, is computed from it and
    /// from values from outside by an operation that keeps the promise.
    fn derived(&self, l: &Loop, signed: bool, narrow: Type, x: Value, u: Value) -> bool {
        if self.f.ty(u) != Some(narrow) || !self.block(u).is_some_and(|b| l.contains(b)) {
            return false;
        }
        match *self.f.inst(u) {
            Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul, a, b, w) if Self::keeps(signed, w) => {
                (a == x && b != x && self.invariant(l, b)) || (b == x && a != x && self.invariant(l, a))
            }
            Inst::Bin(BinOp::Shl, a, b, w) if Self::keeps(signed, w) => {
                a == x && int_const(self.f, b).is_some_and(|k| k < narrow.bits() as u64)
            }
            _ => false,
        }
    }

    /// Whether `u` is a phi of the header that takes the member `x` from the
    /// latch and the same value from outside on every way in: the value of
    /// `x` on the turn before (`i` beside `i + 1`, when a loop carries both).
    fn lagged(&self, l: &Loop, outs: &[Block], latch: Block, x: Value, u: Value) -> bool {
        let Inst::Phi(incoming) = self.f.inst(u) else { return false };
        if self.block(u) != Some(l.header) || self.f.ty(u) != self.f.ty(x) || incoming.len() != outs.len() + 1 {
            return false;
        }
        let from = |b: Block| incoming.iter().find(|e| e.0 == b).map(|e| e.1);
        let Some(start) = from(outs[0]) else { return false };
        from(latch) == Some(x) && outs.iter().all(|&b| from(b) == Some(start)) && self.invariant(l, start)
    }

    /// Whether widening `u` leads to an extension, within `depth` steps.
    fn useful(&self, l: &Loop, signed: bool, narrow: Type, u: Value, depth: u32) -> bool {
        self.users.insts[u.index()].iter().any(|&w| {
            self.is_ext(signed, w)
                || (depth < MAX_DEPTH
                    && self.derived(l, signed, narrow, u, w)
                    && self.useful(l, signed, narrow, w, depth + 1))
        })
    }

    /// Whether `u`, a comparison that reads the member `x`, may compare the
    /// extensions.
    fn comparable(&self, l: &Loop, signed: bool, x: Value, u: Value) -> bool {
        let Inst::Icmp(c, a, b) = *self.f.inst(u) else { return false };
        let other = if a == x { b } else { a };
        let order_kept =
            signed || matches!(c, ICond::Eq | ICond::Ne | ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge);
        other != x && order_kept && self.invariant(l, other)
    }

    /// The plan for the counter `phi` of the loop `l`, if it is one to
    /// widen: by `sext` when its increment is `nsw`, else by `zext` when it
    /// is `nuw`.
    fn plan(&self, l: &Loop, outs: &[Block], latch: Block, phi: Value) -> Option<Plan> {
        let f = self.f;
        f.ty(phi).filter(|t| matches!(t, Type::I8 | Type::I16 | Type::I32))?;
        let Inst::Phi(incoming) = f.inst(phi) else { return None };
        if incoming.len() != outs.len() + 1 {
            return None;
        }
        let from = |b: Block| incoming.iter().find(|e| e.0 == b).map(|e| e.1);
        let (start, next) = (from(outs[0])?, from(latch)?);
        if outs.iter().any(|&b| from(b) != Some(start)) {
            return None;
        }
        if !self.block(next).is_some_and(|b| l.contains(b)) || !self.invariant(l, start) {
            return None;
        }
        // An increment by a constant that promises not to wrap.
        let k = |x: Value| int_const(f, x).is_some();
        let w = match *f.inst(next) {
            Inst::Bin(BinOp::Add, a, b, w) if (a == phi && k(b)) || (b == phi && k(a)) => w,
            Inst::Bin(BinOp::Sub, a, b, w) if a == phi && k(b) => w,
            _ => return None,
        };
        let signed = w.nsw().then(|| self.plan_of(l, outs, latch, phi, start, next, true)).flatten();
        signed.or_else(|| w.nuw().then(|| self.plan_of(l, outs, latch, phi, start, next, false)).flatten())
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_of(
        &self,
        l: &Loop,
        outs: &[Block],
        latch: Block,
        phi: Value,
        start: Value,
        next: Value,
        signed: bool,
    ) -> Option<Plan> {
        let narrow = self.f.value_type(phi);
        let mut members = vec![phi, next];
        let mut exts = vec![];
        let mut cmps = vec![];
        let mut readers = vec![];
        let mut i = 0;
        while i < members.len() {
            let x = members[i];
            i += 1;
            for &b in self.users.terms.get(&x).map_or(&[][..], |t| t) {
                readers.push((x, Reader::Term(b)));
            }
            let mut seen: HashSet<Value> = HashSet::new();
            for &u in &self.users.insts[x.index()] {
                if !seen.insert(u) {
                    continue;
                }
                if (x == next && u == phi) || (x == phi && u == next) {
                    continue;
                }
                if self.is_ext(signed, u) {
                    exts.push((u, x));
                } else if !members.contains(&u)
                    && (self.derived(l, signed, narrow, x, u) || self.lagged(l, outs, latch, x, u))
                    && self.useful(l, signed, narrow, u, 0)
                {
                    members.push(u);
                } else if members.contains(&u) {
                    // Read by a member already found: widened with it.
                } else if self.comparable(l, signed, x, u) {
                    cmps.push(u);
                } else {
                    readers.push((x, Reader::Inst(u)));
                }
            }
        }
        // Worth it when the loop extends one of them.
        if !exts.iter().any(|&(u, _)| self.block(u).is_some_and(|b| l.contains(b))) {
            return None;
        }
        // The extensions at the end of the block that enters the loop, when
        // there is one that ends in a jump or a branch.
        let pre = match outs {
            [p] if matches!(self.f.block(*p).term, Term::Jump(_) | Term::Br(..)) => Some(*p),
            _ => None,
        };
        let outs = outs.to_vec();
        Some(Plan { signed, narrow, outs, pre, header: l.header, latch, phi, start, members, exts, cmps, readers })
    }
}

/// The values a plan changes: its members, extensions and comparisons.
fn touched(p: &Plan) -> impl Iterator<Item = Value> + '_ {
    p.members.iter().copied().chain(p.exts.iter().map(|e| e.0)).chain(p.cmps.iter().copied())
}

/// Inserts `v` after the phis of `b`.
fn insert_first(f: &mut Function, b: Block, v: Value) {
    let at = phi_count(f, b);
    f.block_mut(b).insts.insert(at, v);
}

/// Inserts `v` right after `after` in its block (or at `at` of `b`).
fn insert_after(f: &mut Function, b: Block, after: Value, v: Value) {
    let insts = &mut f.block_mut(b).insts;
    let at = insts.iter().position(|&x| x == after).map_or(insts.len(), |i| i + 1);
    insts.insert(at, v);
}

/// The wide values made, of every plan applied: the wide value of each
/// member, and whether its plan extends by `sext`; and the extensions of
/// values from outside (by the value, the kind and where they are).
#[derive(Default)]
struct Made {
    members: HashMap<Value, (Value, bool)>,
    outside: HashMap<(Value, bool, Option<Block>), Value>,
}

/// Makes the wide values of a plan and rewrites what read the narrow ones.
fn apply(
    f: &mut Function,
    l: &Loop,
    p: &Plan,
    block_of: &[Option<(Block, usize)>],
    made: &mut Made,
    dead: &mut Vec<bool>,
) {
    let ext_op = if p.signed { CastOp::Sext } else { CastOp::Zext };
    let wrap = if p.signed { Wrap::NSW } else { Wrap::NUW };
    // The extension of a value from outside, at the end of the block that
    // enters the loop, else right after the value (a constant: the
    // constant of 64 bits, in the entry block, once); of a counter of
    // another loop, widened the same way, its wide value.
    let widen_outside = |f: &mut Function, made: &mut Made, v: Value| -> Value {
        if let Some(&(w, signed)) = made.members.get(&v)
            && signed == p.signed
        {
            return w;
        }
        // The truncation of a wide value of another plan, made since.
        if let Inst::Cast(CastOp::Trunc, w) = *f.inst(v)
            && made.members.values().any(|&(x, signed)| x == w && signed == p.signed)
        {
            return w;
        }
        let k = int_const(f, v);
        let place = block_of
            .get(v.index())
            .copied()
            .flatten()
            .or_else(|| f.block_ids().find_map(|b| f.block(b).insts.iter().position(|&x| x == v).map(|i| (b, i))));
        let key = (v, p.signed, if k.is_some() { None } else { p.pre.or(place.map(|b| b.0)) });
        if let Some(&w) = made.outside.get(&key) {
            return w;
        }
        let w = match k {
            Some(k) => {
                let k = if p.signed { p.narrow.sext(k) as u64 } else { k & p.narrow.mask() };
                f.add_inst(Inst::Iconst(k), Some(Type::I64))
            }
            None => f.add_inst(Inst::Cast(ext_op, v), Some(Type::I64)),
        };
        match (p.pre, k, place) {
            (_, Some(_), _) => crate::util::insert_in_entry(f, &[w]),
            (Some(pre), ..) => f.block_mut(pre).insts.push(w),
            (None, None, Some((b, _))) if matches!(f.inst(v), Inst::Phi(_)) => {
                let at = phi_count(f, b);
                f.block_mut(b).insts.insert(at, w);
            }
            (None, None, Some((b, _))) => insert_after(f, b, v, w),
            _ => crate::util::insert_in_entry(f, &[w]),
        }
        made.outside.insert(key, w);
        w
    };
    let mut wide: HashMap<Value, Value> = HashMap::new();
    // The counter: a phi of 64 bits after those of the header.
    let wstart = widen_outside(f, made, p.start);
    let wphi = f.add_inst(Inst::Phi(p.outs.iter().map(|&b| (b, wstart)).collect()), Some(Type::I64));
    let at = phi_count(f, p.header);
    f.block_mut(p.header).insts.insert(at, wphi);
    wide.insert(p.phi, wphi);
    for &x in &p.members[1..] {
        if let Inst::Phi(incoming) = f.inst(x).clone() {
            // A phi of the turn before: its start, then the wide member.
            let start = incoming.iter().find(|e| e.0 != p.latch).expect("a way in").1;
            let latch = incoming.iter().find(|e| e.0 == p.latch).expect("the latch").1;
            let ws = match wide.get(&start) {
                Some(&w) => w,
                None => widen_outside(f, made, start),
            };
            let mut list: Vec<(Block, Value)> = p.outs.iter().map(|&b| (b, ws)).collect();
            list.push((p.latch, wide[&latch]));
            let wx = f.add_inst(Inst::Phi(list), Some(Type::I64));
            insert_first(f, p.header, wx);
            wide.insert(x, wx);
            continue;
        }
        let Inst::Bin(op, a, b, _) = *f.inst(x) else { unreachable!("a member is an operation or a phi") };
        let mut operand = |f: &mut Function, v: Value| match wide.get(&v) {
            Some(&w) => w,
            None => widen_outside(f, made, v),
        };
        let (wa, wb) = if op == BinOp::Shl {
            let k = int_const(f, b).expect("a shift by a constant");
            (operand(f, a), f.add_inst(Inst::Iconst(k), Some(Type::I64)))
        } else {
            (operand(f, a), operand(f, b))
        };
        let wx = f.add_inst(Inst::Bin(op, wa, wb, wrap), Some(Type::I64));
        let b = block_of[x.index()].expect("a member is placed").0;
        insert_after(f, b, x, wx);
        if op == BinOp::Shl {
            insert_after(f, b, x, wb);
        }
        wide.insert(x, wx);
    }
    if let Inst::Phi(incoming) = f.inst_mut(wphi) {
        let next = p.members[1];
        incoming.push((p.latch, wide[&next]));
    }
    // The truncations of the members still read narrow: one right after
    // the wide value for the readers in the loop, one at the start of each
    // block after it that reads it (at the end of the block it comes from,
    // for a phi: a block may need both, that of its end being too late for
    // what the block reads).
    let mut truncs: HashMap<(Value, Option<Block>, bool), Value> = HashMap::new();
    let mut trunc = |f: &mut Function, x: Value, at: Option<Block>, end: bool| -> Value {
        if let Some(&t) = truncs.get(&(x, at, end)) {
            return t;
        }
        let wx = wide[&x];
        let t = f.add_inst(Inst::Cast(CastOp::Trunc, wx), Some(p.narrow));
        match at {
            Some(b) if end => f.block_mut(b).insts.push(t),
            Some(b) => insert_first(f, b, t),
            None if x == p.phi => insert_first(f, p.header, t),
            None => insert_after(f, block_of[x.index()].expect("a member is placed").0, wx, t),
        }
        truncs.insert((x, at, end), t);
        t
    };
    let in_loop = |b: Block| l.contains(b);
    for &(x, r) in &p.readers {
        match r {
            Reader::Term(b) => {
                let to = match f.block(b).term {
                    Term::Br(..) => wide[&x],
                    _ if in_loop(b) => trunc(f, x, None, false),
                    _ => trunc(f, x, Some(b), true),
                };
                f.block_mut(b).term.map_arg(|a| *a = to);
            }
            Reader::Inst(u) => {
                let b = block_of[u.index()].expect("a reader is placed").0;
                if let Inst::Phi(incoming) = f.inst(u).clone() {
                    let mut incoming = incoming;
                    for e in incoming.iter_mut().filter(|e| e.1 == x) {
                        e.1 = if !in_loop(e.0) {
                            trunc(f, x, Some(e.0), true)
                        } else if in_loop(b) {
                            trunc(f, x, None, false)
                        } else {
                            // Read on the way out: the truncation on that
                            // edge alone, not at each turn (at the end of
                            // the block that leaves when it jumps, else in
                            // a block of its own on the edge).
                            match f.block(e.0).term {
                                Term::Jump(_) => trunc(f, x, Some(e.0), true),
                                Term::Br(_, t, o) if t != o && !f.is_landing(b) => {
                                    e.0 = split_edge(f, e.0, b);
                                    trunc(f, x, Some(e.0), true)
                                }
                                _ => trunc(f, x, None, false),
                            }
                        };
                    }
                    *f.inst_mut(u) = Inst::Phi(incoming);
                    continue;
                }
                let t = if in_loop(b) { trunc(f, x, None, false) } else { trunc(f, x, Some(b), false) };
                f.inst_mut(u).map_args(|a| {
                    if *a == x {
                        *a = t;
                    }
                });
            }
        }
    }
    // An extension becomes the wide value (a `ptr` of 64 bits, its bitcast).
    for &(u, x) in &p.exts {
        let wx = wide[&x];
        *f.inst_mut(u) = if f.ty(u) == Some(Type::Ptr) { Inst::Cast(CastOp::Bitcast, wx) } else { Inst::Copy(wx) };
    }
    for &u in &p.cmps {
        let Inst::Icmp(c, a, b) = *f.inst(u) else { unreachable!("a comparison") };
        let mut side = |f: &mut Function, v: Value| match wide.get(&v) {
            Some(&w) => w,
            None => widen_outside(f, made, v),
        };
        let (wa, wb) = (side(f, a), side(f, b));
        *f.inst_mut(u) = Inst::Icmp(c, wa, wb);
    }
    for &x in &p.members {
        mark(dead, x);
        made.members.insert(x, (wide[&x], p.signed));
    }
}

/// A block of its own on the edge from `from` to `to`, which is the only
/// edge between them: `from` goes to it, it jumps to `to`, and the phis of
/// `to` take from it what they took from `from`.
fn split_edge(f: &mut Function, from: Block, to: Block) -> Block {
    let n = f.add_block();
    f.block_mut(n).term = Term::Jump(to);
    f.block_mut(from).term.map_successors(|s| {
        if *s == to {
            *s = n;
        }
    });
    for phi in phis(f, to) {
        if let Inst::Phi(incoming) = f.inst_mut(phi) {
            for e in incoming.iter_mut().filter(|e| e.0 == from) {
                e.0 = n;
            }
        }
    }
    n
}

fn mark(dead: &mut Vec<bool>, v: Value) {
    if dead.len() <= v.index() {
        dead.resize(v.index() + 1, false);
    }
    dead[v.index()] = true;
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    if pointer_mask() != u64::MAX || f.blocks.is_empty() {
        return false;
    }
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let all = loops(&cfg, &dom);
    if all.is_empty() {
        return false;
    }
    let block_of = positions(f);
    let users = Users::new(f);
    let finder = Finder { f, dom: &dom, block_of: &block_of, users: &users };
    let mut plans: Vec<Plan> = vec![];
    let mut taken: HashSet<Value> = HashSet::new();
    for l in &all {
        let h = l.header;
        if f.is_landing(h) {
            continue;
        }
        let (inside, outside): (Vec<Block>, Vec<Block>) = cfg.live_preds(h).into_iter().partition(|&p| l.contains(p));
        let [latch] = inside[..] else { continue };
        // Every edge into the header from a block reached, once.
        if outside.is_empty() || cfg.preds[h.index()].len() != outside.len() + 1 {
            continue;
        }
        if outside.iter().any(|&p| matches!(f.block(p).term, Term::Invoke(..))) {
            continue;
        }
        for phi in phis(f, h) {
            if plans.len() == MAX_COUNTERS {
                break;
            }
            let Some(p) = finder.plan(l, &outside, latch, phi) else { continue };
            if touched(&p).any(|v| taken.contains(&v)) {
                continue;
            }
            taken.extend(touched(&p));
            plans.push(p);
        }
    }
    if plans.is_empty() {
        return false;
    }
    let mut dead = vec![false; f.insts.len()];
    let mut made = Made::default();
    // In the order of the graph, loops around first: a loop after another,
    // or inside it, reads its wide counters.
    plans.sort_by_key(|p| cfg.order[p.header.index()]);
    for p in &plans {
        let l = all.iter().find(|l| l.header == p.header).expect("the loop of a plan");
        apply(f, l, p, &block_of, &mut made, &mut dead);
    }
    let mut repl = Replacements::new(f);
    // The copies that stand for extensions go.
    for &(u, _) in plans.iter().flat_map(|p| &p.exts) {
        if let Inst::Copy(x) = *f.inst(u) {
            repl.set(u, x);
            mark(&mut dead, u);
        }
    }
    // A member that something made since reads (the extension of a value
    // from outside, for a loop inside that extends it another way) reads its
    // truncation.
    let mut late: Vec<Value> = vec![];
    let gone = |a: Value| dead.get(a.index()).copied().unwrap_or(false) && repl.resolve(a) == a;
    for b in f.block_ids() {
        for &v in &f.block(b).insts {
            if dead.get(v.index()).copied().unwrap_or(false) {
                continue;
            }
            f.inst(v).for_each_arg(|a| {
                if gone(a) && made.members.contains_key(&a) {
                    late.push(a);
                }
            });
        }
        if let Some(a) = f.block(b).term.arg()
            && gone(a)
            && made.members.contains_key(&a)
        {
            late.push(a);
        }
    }
    late.sort();
    late.dedup();
    for x in late {
        let (wx, _) = made.members[&x];
        let t = f.add_inst(Inst::Cast(CastOp::Trunc, wx), Some(f.value_type(x)));
        let (b, _) = block_of[x.index()].expect("a member is placed");
        if matches!(f.inst(x), Inst::Phi(_)) {
            let at = phi_count(f, b);
            f.block_mut(b).insts.insert(at, t);
        } else {
            insert_after(f, b, wx, t);
        }
        repl.set(x, t);
    }
    repl.apply(f);
    dead.resize(f.insts.len(), false);
    remove_marked(f, &dead);
    true
}
