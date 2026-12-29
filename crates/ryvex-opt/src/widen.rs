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
//!
//! Everything the pass adds goes through [`insert`], at a [`Place`]: after
//! all the phis of a block and its landing pad, right after a value (and
//! the other results of its call), at the end of a block but before the
//! call an `invoke` is about, or on an edge, in a block of its own when it
//! cannot be at the end of the block the edge leaves. The pass works in
//! rounds: each plans on the function as it is, then applies the plans
//! that read nothing another plan of the round changed, neither a value it
//! made wide nor a block whose edge it split; the others wait for the next
//! round, which plans them again on what the first ones left.

/// Whether the optimizer runs this pass (before [`crate::lsr`]).
pub const ENABLED: bool = true;

use crate::util::{Replacements, insert_in_entry, int_const, phi_count, phis, pointer_mask, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops, positions};
use ryvex_ir::{BinOp, Block, CastOp, DebugValue, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::collections::{HashMap, HashSet};

/// Counters widened, at most, in one function.
const MAX_COUNTERS: usize = 256;
/// Rounds, at most: loops one inside the other whose counters start from
/// one another take one each.
const MAX_ROUNDS: usize = 32;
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
    /// The index of its loop.
    of: usize,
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
    /// right after the wide value for a reader in the loop, at the start of
    /// its block for one after it, and on the edge out of the loop for a
    /// phi after it (so that the loop does not compute it).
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
    fn plan(&self, (of, l): (usize, &Loop), outs: &[Block], latch: Block, phi: Value) -> Option<Plan> {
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
        let signed = w.nsw().then(|| self.plan_of((of, l), outs, latch, phi, start, next, true)).flatten();
        signed.or_else(|| w.nuw().then(|| self.plan_of((of, l), outs, latch, phi, start, next, false)).flatten())
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_of(
        &self,
        (of, l): (usize, &Loop),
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
        Some(Plan { of, signed, narrow, outs, pre, header: l.header, latch, phi, start, members, exts, cmps, readers })
    }
}

/// Where an instruction may go in a function that stays valid.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    /// The start of a block: after its phis, or after the landing pad and
    /// its selector.
    Start(Block),
    /// Right after a value of the block, and after the other results of its
    /// call; after all the phis for a phi.
    After(Block, Value),
    /// The end of a block: before its terminator, and before the call it is
    /// about for an `invoke`.
    End(Block),
}

/// Inserts `v` at a place.
fn insert(f: &mut Function, place: Place, v: Value) {
    let result = |f: &Function, x: &Value| matches!(f.inst(*x), Inst::Result(..));
    let (b, at) = match place {
        Place::After(b, x) if !matches!(f.inst(x), Inst::Phi(_)) => {
            let insts = &f.block(b).insts;
            let at = insts.iter().position(|&y| y == x).expect("the value is in the block") + 1;
            (b, at + insts[at..].iter().take_while(|y| result(f, y)).count())
        }
        Place::Start(b) | Place::After(b, _) if f.is_landing(b) => {
            (b, 1 + f.block(b).insts[1..].iter().take_while(|y| result(f, y)).count())
        }
        Place::Start(b) | Place::After(b, _) => (b, phi_count(f, b)),
        Place::End(b) => {
            let insts = &f.block(b).insts;
            let call = f.invoke_call(b).and_then(|c| insts.iter().position(|&y| y == c));
            (b, call.unwrap_or(insts.len()))
        }
    };
    f.block_mut(b).insts.insert(at, v);
}

/// What a round knows of the function as it was at its start.
struct Graph<'a> {
    dom: &'a DomTree,
    all: &'a [Loop],
    block_of: &'a [Option<(Block, usize)>],
}

impl Graph<'_> {
    /// The block of a value placed when the round started.
    fn block(&self, v: Value) -> Block {
        self.block_of.get(v.index()).copied().flatten().expect("the value is placed").0
    }
}

/// What the plans applied in a round have changed.
#[derive(Default)]
struct Changed {
    /// The values made wide, the extensions and the comparisons of them.
    values: HashSet<Value>,
    /// The values whose plan would no longer be what it was: those that read
    /// a truncation now (the counter of a loop inside, which starts from a
    /// value made wide), and those from outside a loop that an extension
    /// made since reads.
    around: HashSet<Value>,
    /// The two ends of the edges split.
    blocks: HashSet<Block>,
    /// The wide value of each member.
    wide: HashMap<Value, Value>,
}

impl Changed {
    /// Whether the plan `p` reads something changed since it was made: a
    /// value it widens, extends or compares, or a block it goes by.
    fn touches(&self, f: &Function, p: &Plan) -> bool {
        if self.values.is_empty() {
            return false;
        }
        let value = |v: &Value| self.values.contains(v);
        let block = |b: &Block| self.blocks.contains(b);
        // What a value reads, a phi by the blocks it comes from too.
        let read = |v: &Value| {
            let mut hit = value(v);
            f.inst(*v).for_each_arg(|a| hit |= value(&a));
            if let Inst::Phi(incoming) = f.inst(*v) {
                hit |= incoming.iter().any(|e| block(&e.0));
            }
            hit
        };
        p.members.iter().any(|v| read(v) || self.around.contains(v))
            || p.exts.iter().any(|(u, x)| value(u) || value(x))
            || p.cmps.iter().any(|v| read(v) || self.around.contains(v))
            || p.outs.iter().chain([&p.header, &p.latch]).any(block)
            || p.readers.iter().any(|&(x, r)| {
                value(&x)
                    || match r {
                        Reader::Term(b) => block(&b),
                        Reader::Inst(u) if matches!(f.inst(u), Inst::Phi(_)) => read(&u),
                        Reader::Inst(u) => value(&u),
                    }
            })
    }
}

/// An extension made of a value from outside a loop.
struct Extension {
    /// The block at the end of which it is, or `None` for one that every
    /// reader of the value may read (a constant, or right after the value).
    end_of: Option<Block>,
    wide: Value,
}

/// The wide values made, in every round.
#[derive(Default)]
struct Made {
    /// The wide value of each member, with its type before and whether it is
    /// extended by `sext`: the extension of its truncation is itself.
    wide: HashMap<Value, (Type, bool)>,
    /// The extensions of the values from outside, by the value and the kind.
    outside: HashMap<(Value, bool), Vec<Extension>>,
}

/// The place for an instruction that runs when the edge from `from` to `to`
/// is taken and, as far as it can be, only then: the end of `from` when it
/// goes nowhere else, else a block of its own on the edge. `None` when the
/// edge cannot have one: a `switch`, an edge that unwinds, two edges between
/// the same blocks.
fn on_edge(f: &mut Function, from: Block, to: Block, changed: &mut Changed) -> Option<Place> {
    let once = match f.block(from).term {
        Term::Jump(_) => return Some(Place::End(from)),
        Term::Br(_, t, e) => t != e,
        Term::Invoke(next, landing) => next == to && next != landing,
        _ => false,
    };
    if !once || f.is_landing(to) {
        return None;
    }
    changed.blocks.extend([from, to]);
    Some(Place::End(split_edge(f, from, to)))
}

/// The place where what is computed from `v` alone may go, to be read
/// wherever `v` is: right after it. The value of a call that may unwind
/// exists only where the call has returned: on that edge.
fn after(f: &mut Function, g: &Graph, v: Value, changed: &mut Changed) -> Place {
    let b = g.block(v);
    if let Some(call) = f.invoke_call(b)
        && let Term::Invoke(next, _) = f.block(b).term
        && (v == call || matches!(*f.inst(v), Inst::Result(c, _) if c == call))
    {
        return on_edge(f, b, next, changed).expect("the edge of a call that returns");
    }
    Place::After(b, v)
}

/// The extension to 64 bits of a value from outside the loop of `p`: one
/// already made that the loop may read, else a new one, at the end of the
/// block that enters the loop, or right after the value (a constant: the
/// constant of 64 bits, in the entry block); of the truncation of a wide
/// value, that value.
fn widen_outside(f: &mut Function, g: &Graph, p: &Plan, made: &mut Made, changed: &mut Changed, v: Value) -> Value {
    if let Inst::Cast(CastOp::Trunc, w) = *f.inst(v)
        && made.wide.get(&w) == Some(&(p.narrow, p.signed))
    {
        return w;
    }
    let known = made.outside.entry((v, p.signed)).or_default();
    let reaches = |b: Block| b != p.header && g.dom.dominates(b, p.header);
    if let Some(x) = known.iter().find(|x| x.end_of.is_none_or(reaches)) {
        return x.wide;
    }
    if let Some(k) = int_const(f, v) {
        let k = if p.signed { p.narrow.sext(k) as u64 } else { k & p.narrow.mask() };
        let w = f.add_inst(Inst::Iconst(k), Some(Type::I64));
        insert_in_entry(f, &[w]);
        known.push(Extension { end_of: None, wide: w });
        return w;
    }
    let w = f.add_inst(Inst::Cast(if p.signed { CastOp::Sext } else { CastOp::Zext }, v), Some(Type::I64));
    let place = p.pre.map_or_else(|| after(f, g, v, changed), Place::End);
    insert(f, place, w);
    changed.around.insert(v);
    known.push(Extension { end_of: p.pre, wide: w });
    w
}

/// The place of the truncation of a member for one of its readers: before
/// the reader, on every way to it, and at each turn of the loop `l` only
/// when the loop reads it. The member is in the block `x_block`, its wide
/// value is `wx`; the reader is a phi of the block `to` that reads it from
/// the block `from`, or something else in the block `to`.
fn trunc_place(
    f: &mut Function,
    l: &Loop,
    changed: &mut Changed,
    (x_block, wx): (Block, Value),
    from: Option<Block>,
    to: Block,
) -> Place {
    // A member is an operation or a phi of the loop: its block goes on
    // after it, and every reader of it is after it.
    let turn = Place::After(x_block, wx);
    match from {
        // An operation or a terminator of the loop, or after it.
        None if l.contains(to) => turn,
        None => Place::Start(to),
        // A phi reads at the end of the block it comes from.
        Some(from) if !l.contains(from) => Place::End(from),
        Some(_) if l.contains(to) => turn,
        Some(from) => on_edge(f, from, to, changed).unwrap_or(turn),
    }
}

/// Makes the wide values of a plan and rewrites what read the narrow ones.
fn apply(f: &mut Function, g: &Graph, p: &Plan, made: &mut Made, changed: &mut Changed) {
    let l = &g.all[p.of];
    let wrap = if p.signed { Wrap::NSW } else { Wrap::NUW };
    let mut wide: HashMap<Value, Value> = HashMap::new();
    // The counter: a phi of 64 bits after those of the header.
    let wstart = widen_outside(f, g, p, made, changed, p.start);
    let wphi = f.add_inst(Inst::Phi(p.outs.iter().map(|&b| (b, wstart)).collect()), Some(Type::I64));
    let at = phi_count(f, p.header);
    f.block_mut(p.header).insts.insert(at, wphi);
    wide.insert(p.phi, wphi);
    for &x in &p.members[1..] {
        if let Inst::Phi(incoming) = f.inst(x).clone() {
            // A phi of the turn before: its start, then the wide member.
            let start = incoming.iter().find(|e| e.0 != p.latch).expect("a way in").1;
            let latch = incoming.iter().find(|e| e.0 == p.latch).expect("the latch").1;
            let ws = widen_outside(f, g, p, made, changed, start);
            let mut list: Vec<(Block, Value)> = p.outs.iter().map(|&b| (b, ws)).collect();
            list.push((p.latch, wide[&latch]));
            let wx = f.add_inst(Inst::Phi(list), Some(Type::I64));
            let at = phi_count(f, p.header);
            f.block_mut(p.header).insts.insert(at, wx);
            wide.insert(x, wx);
            continue;
        }
        let Inst::Bin(op, a, b, _) = *f.inst(x) else { unreachable!("a member is an operation or a phi") };
        let mut operand = |f: &mut Function, v: Value| match wide.get(&v) {
            Some(&w) => w,
            None => widen_outside(f, g, p, made, changed, v),
        };
        let place = Place::After(g.block(x), x);
        let (wa, wb) = if op == BinOp::Shl {
            let k = int_const(f, b).expect("a shift by a constant");
            (operand(f, a), f.add_inst(Inst::Iconst(k), Some(Type::I64)))
        } else {
            (operand(f, a), operand(f, b))
        };
        let wx = f.add_inst(Inst::Bin(op, wa, wb, wrap), Some(Type::I64));
        insert(f, place, wx);
        if op == BinOp::Shl {
            insert(f, place, wb);
        }
        wide.insert(x, wx);
    }
    if let Inst::Phi(incoming) = f.inst_mut(wphi) {
        let next = p.members[1];
        incoming.push((p.latch, wide[&next]));
    }
    // The truncations of the members still read narrow, one at each place.
    let mut truncs: HashMap<(Value, Place), Value> = HashMap::new();
    let mut trunc = |f: &mut Function, x: Value, place: Place| -> Value {
        *truncs.entry((x, place)).or_insert_with(|| {
            let t = f.add_inst(Inst::Cast(CastOp::Trunc, wide[&x]), Some(p.narrow));
            insert(f, place, t);
            t
        })
    };
    for &(x, r) in &p.readers {
        let wx = wide[&x];
        let at = (g.block(x), wx);
        match r {
            Reader::Term(b) => {
                let to = if let Term::Br(..) = f.block(b).term {
                    wx
                } else {
                    let place = trunc_place(f, l, changed, at, None, b);
                    trunc(f, x, place)
                };
                f.block_mut(b).term.map_arg(|a| *a = to);
            }
            Reader::Inst(u) => {
                changed.around.insert(u);
                let b = g.block(u);
                let Inst::Phi(incoming) = f.inst(u) else {
                    let place = trunc_place(f, l, changed, at, None, b);
                    let t = trunc(f, x, place);
                    f.inst_mut(u).map_args(|a| {
                        if *a == x {
                            *a = t;
                        }
                    });
                    continue;
                };
                // An edge split gives the entry another block, not another
                // number.
                for i in 0..incoming.len() {
                    let entry = |f: &Function| match f.inst(u) {
                        Inst::Phi(incoming) => incoming[i],
                        _ => unreachable!("a phi"),
                    };
                    let (from, v) = entry(f);
                    if v != x {
                        continue;
                    }
                    let place = trunc_place(f, l, changed, at, Some(from), b);
                    let t = trunc(f, x, place);
                    if let Inst::Phi(incoming) = f.inst_mut(u) {
                        incoming[i].1 = t;
                    }
                }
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
            None => widen_outside(f, g, p, made, changed, v),
        };
        let (wa, wb) = (side(f, a), side(f, b));
        *f.inst_mut(u) = Inst::Icmp(c, wa, wb);
    }
    changed.wide.extend(p.members.iter().map(|&x| (x, wide[&x])));
    made.wide.extend(p.members.iter().map(|x| (wide[x], (p.narrow, p.signed))));
    changed.values.extend(p.members.iter().chain(p.exts.iter().map(|(u, _)| u)).chain(&p.cmps));
}

/// A block of its own on the edge from `from` to `to`, which is the only
/// edge between them: `from` goes to it, it jumps to `to`, and the phis of
/// `to` take from it what they took from `from`.
pub(crate) fn split_edge(f: &mut Function, from: Block, to: Block) -> Block {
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

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    if pointer_mask() != u64::MAX || f.blocks.is_empty() {
        return false;
    }
    let mut made = Made::default();
    let mut left = MAX_COUNTERS;
    for _ in 0..MAX_ROUNDS {
        if !round(f, &mut made, &mut left) {
            break;
        }
    }
    left < MAX_COUNTERS
}

/// Plans the counters of the function and widens those that do not read what
/// another one changed, `left` of them at most. Returns whether some wait
/// for another round.
fn round(f: &mut Function, made: &mut Made, left: &mut usize) -> bool {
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
    for (of, l) in all.iter().enumerate() {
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
        plans.extend(phis(f, h).into_iter().filter_map(|phi| finder.plan((of, l), &outside, latch, phi)));
    }
    // In the order of the graph, loops around first: a loop after another,
    // or inside it, reads its wide counters.
    plans.sort_by_key(|p| cfg.order[p.header.index()]);
    let graph = Graph { dom: &dom, all: &all, block_of: &block_of };
    let mut changed = Changed::default();
    let mut waiting = false;
    for p in &plans {
        if *left == 0 {
            waiting = false;
            break;
        }
        if changed.touches(f, p) {
            waiting = true;
            continue;
        }
        apply(f, &graph, p, made, &mut changed);
        *left -= 1;
    }
    if changed.values.is_empty() {
        return false;
    }
    // Nothing reads the members any more; the copies that stand for
    // extensions go.
    let mut dead = vec![false; f.insts.len()];
    let mut repl = Replacements::new(f);
    for &v in &changed.values {
        match *f.inst(v) {
            Inst::Copy(x) => repl.set(v, x),
            // An extension to a `ptr`, a comparison.
            Inst::Cast(..) | Inst::Icmp(..) => continue,
            _ => {}
        }
        dead[v.index()] = true;
    }
    repl.apply(f);
    // A debugger finds a variable that was a member in the low bits of the
    // wide value, which are the same.
    if !changed.wide.is_empty() {
        for b in 0..f.blocks.len() {
            for i in 0..f.blocks[b].insts.len() {
                if let Inst::Debug(_, DebugValue::Value(x)) = f.inst_mut(f.blocks[b].insts[i])
                    && let Some(&w) = changed.wide.get(x)
                {
                    *x = w;
                }
            }
        }
    }
    remove_marked(f, &dead);
    waiting
}
