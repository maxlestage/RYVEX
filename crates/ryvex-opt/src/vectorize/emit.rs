//! The loop rewritten: the blocks before it, the vector loop, and what
//! joins them to the loop as it was (see the documentation of [`super`]).

use super::deps::{Check, Span, Sum};
use super::reduce::{Kind, unsigned};
use super::search::{CHUNK, Search};
use super::trip::{Trip, strict};
use super::widths::{Held, Pairs, Whole, shifts};
use super::{Choice, Plan, Shape, int_lane, lane_type};
use crate::fold::eval;
use crate::util::{Replacements, const_bits, const_inst, int_const, mask, rename_phi_pred};
use ryvex_ir::{
    Asm, BinOp, Block, CastOp, DebugValue, Function, ICond, Inst, Lane, Term, Type, TypeTag, UnOp, Value, Vectors,
    Wrap, vector,
};
use std::collections::HashMap;

/// A loop of 64 bits that turns as many times goes past the end of the
/// memory: it stops there as it was, and the numbers of bytes below do not
/// wrap.
const TURNS: u64 = 1 << 58;
/// The accesses that share an address are at most so far from it.
const NEAR: i64 = 1 << 20;

pub(super) fn rewrite(f: &mut Function, p: Plan) {
    if p.search.is_some() {
        return rewrite_search(f, p);
    }
    let test = f.add_block();
    let start = f.add_block();
    let vec = f.add_block();
    let end = f.add_block();
    let rest = f.add_block();
    let mut e = Emit::new(f, &p, [test, start, vec, end, rest]);
    let (turns, whole) = e.checks();
    let m = e.enter(whole);
    let next = e.body(m);
    e.at = end;
    let mut outs: HashMap<Value, Value> = HashMap::new();
    let mut resumed = vec![];
    let done: HashMap<Value, Value> =
        p.reductions.keys().map(|&r| (r, e.reduced(r, &next[&r]))).collect::<Vec<_>>().into_iter().collect();
    for &phi in &p.s.phis {
        let v = match done.get(&phi) {
            Some(&v) => v,
            None => e.after_turns(phi, m),
        };
        resumed.push(v);
    }
    if p.leave_one {
        e.f.block_mut(end).term = Term::Jump(rest);
    } else {
        for &v in &p.outs {
            let last = match p.s.phis.iter().find(|&&r| done.contains_key(&r) && p.s.incoming(e.f, r).1 == v) {
                Some(r) => done[r],
                None => {
                    let last = e.add_const(turns, u64::MAX);
                    e.after_turns(v, last)
                }
            };
            outs.insert(v, last);
        }
        let c = e.icmp(ICond::Eq, turns, m);
        let after = e.f.add_block();
        e.f.block_mut(end).term = Term::Br(c, after, rest);
    }
    let (s, enters, made) = (&p.s, e.enters, e.made);
    if let Term::Br(_, after, _) = f.block(end).term {
        resume(f, s, [test, rest], &enters, &[(end, resumed)]);
        return leave(f, &p, [after, end, vec, rest], &made, &outs);
    }
    resume(f, s, [test, rest], &enters, &[(end, resumed)]);
    let last = marks(f, s);
    unknown(f, &last, [vec, rest]);
}

/// The way into the loop as it was: `rest`, from the blocks `enters` with
/// what the loop starts with, and from others with the values of its phis.
fn resume(f: &mut Function, s: &Shape, [test, rest]: [Block; 2], enters: &[Block], from: &[(Block, Vec<Value>)]) {
    for (i, &phi) in s.phis.iter().enumerate() {
        let first = s.incoming(f, phi).0;
        let mut incoming: Vec<(Block, Value)> = enters.iter().map(|&b| (b, first)).collect();
        incoming.extend(from.iter().map(|(b, values)| (*b, values[i])));
        let t = f.ty(phi);
        let q = f.add_inst(Inst::Phi(incoming), t);
        f.block_mut(rest).insts.push(q);
        if let Inst::Phi(incoming) = f.inst_mut(phi) {
            for i in incoming.iter_mut().filter(|i| i.0 == s.pre) {
                *i = (rest, q);
            }
        }
    }
    f.block_mut(rest).term = Term::Jump(s.header);
    f.block_mut(s.pre).term.map_successors(|b| {
        if *b == s.header {
            *b = test
        }
    });
}

/// A loop that searches ([`super::search`]): the vector loop goes to the
/// loop as it was, at the first turn that leaves it, or at one of the last
/// turns, one at least. All the ways out stay those of that loop, and so do
/// the values read after it.
///
/// ```text
/// before:   t = the turns; t > lanes ? start : rest
/// start:    s = the bytes from the last multiple of 16 to the first element
/// vector:   the bits of the lanes that leave, those of the first `s` bytes
///           aside; none ? next : found
/// next:     vector, or rest at a turn from t - lanes to t - 1
/// found:    rest, at the turn of the lowest bit
/// ```
fn rewrite_search(f: &mut Function, p: Plan) {
    let [test, start, vec, next, found, end, rest] = std::array::from_fn(|_| f.add_block());
    let mut e = Emit::new(f, &p, [test, start, vec, end, rest]);
    let (_, whole) = e.checks();
    let (at_end, at_found) = e.search(whole, next, found);
    let enters = e.enters;
    resume(f, &p.s, [test, rest], &enters, &[(end, at_end), (found, at_found)]);
    for b in [found, end] {
        f.block_mut(b).term = Term::Jump(rest);
    }
    let last = marks(f, &p.s);
    unknown(f, &last, [vec, rest]);
}

/// What the last marks for a debugger in a loop say of each variable: not
/// known when not every turn makes it.
fn marks(f: &Function, s: &Shape) -> Vec<(u32, DebugValue)> {
    let mut last: Vec<(u32, DebugValue)> = vec![];
    for &b in &s.blocks {
        for &v in &f.block(b).insts {
            if let Inst::Debug(var, d) = *f.inst(v)
                && !ryvex_ir::is_life_mark(f.inst(v))
            {
                last.retain(|l| l.0 != var);
                last.push((var, if s.always.contains(&b) { d } else { DebugValue::Unknown }));
            }
        }
    }
    last
}

/// In the vector loop and after it, what the loop changes is not known.
fn unknown(f: &mut Function, last: &[(u32, DebugValue)], blocks: [Block; 2]) {
    for (&(var, d), b) in last.iter().rev().flat_map(|l| blocks.map(|b| (l, b))) {
        if !matches!(d, DebugValue::Line(..) | DebugValue::Addr(_)) {
            let v = f.add_inst(Inst::Debug(var, DebugValue::Unknown), None);
            let n = crate::util::phi_count(f, b);
            f.block_mut(b).insts.insert(n, v);
        }
    }
}

/// The way out: `after`, where the values the loop leaves come from the
/// loop or from the end of the vector loop.
fn leave(f: &mut Function, p: &Plan, blocks: [Block; 4], made: &[Block], outs: &HashMap<Value, Value>) {
    let [after, end, vec, rest] = blocks;
    let s = &p.s;
    let exit = s.exits.last().expect("a way out").to;
    f.block_mut(s.latch).term.map_successors(|b| {
        if *b == exit {
            *b = after
        }
    });
    rename_phi_pred(f, exit, s.latch, after);
    f.block_mut(after).term = Term::Jump(exit);
    let mut new = Replacements::new(f);
    let mut phis = vec![];
    for &v in &p.outs {
        let t = f.ty(v);
        let q = f.add_inst(Inst::Phi(vec![(s.latch, v), (end, outs[&v])]), t);
        phis.push(q);
        new.set(v, q);
    }
    // The marks for a debugger: what the last ones in the loop say, when
    // it is known after it.
    let last = marks(f, s);
    let known = |v: Value| if s.has(v) { p.outs.contains(&v).then(|| new.resolve(v)) } else { Some(v) };
    let marks: Vec<Value> = last
        .iter()
        .filter(|(_, d)| !matches!(d, DebugValue::Line(..)))
        .map(|&(var, d)| {
            let d = match d {
                DebugValue::Value(v) => known(v).map_or(DebugValue::Unknown, DebugValue::Value),
                d => d,
            };
            f.add_inst(Inst::Debug(var, d), None)
        })
        .collect();
    for b in f.block_ids().collect::<Vec<_>>() {
        // What only another way out leads to reads what the loop leaves.
        let aside = p.aside.get(b.index()).is_some_and(|&a| a);
        if s.blocks.contains(&b) || b == after || made.contains(&b) || aside {
            continue;
        }
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            if let Inst::Debug(var, DebugValue::Value(x)) = *f.inst(v)
                && s.has(x)
                && !p.outs.contains(&x)
            {
                *f.inst_mut(v) = Inst::Debug(var, DebugValue::Unknown);
            }
            new.rewrite_inst(f, v);
        }
        f.block_mut(b).term.map_arg(|v| *v = new.resolve(*v));
    }
    let known: Vec<Value> = phis.into_iter().chain(marks).collect();
    f.block_mut(after).insts = known;
    unknown(f, &last, [vec, rest]);
}

struct Emit<'f, 'p> {
    f: &'f mut Function,
    p: &'p Plan,
    /// The block written.
    at: Block,
    /// The values of the loop on its first turn.
    starts: HashMap<Value, Value>,
    start: Block,
    vec: Block,
    rest: Block,
    /// The vectors of each value of the loop, in the lanes it is held in.
    values: HashMap<Value, Vec<Value>>,
    /// The same as they were read: in lanes of so many bits, as a mask.
    read: HashMap<(Value, u32, bool), Vec<Value>>,
    /// The phis of the vector loop, with their first and next values.
    phis: Vec<(Value, Value, Value)>,
    /// The addresses made at this turn: the access they are of.
    bases: Vec<(usize, Value)>,
    /// The vectors read, with the elements of two at each turn, since the
    /// last store: the address on the first turn, how much it grows, and the
    /// bytes of an element.
    twos: Vec<(Sum, i64, u32, Vec<Value>)>,
    /// The values that are one element of two of these vectors, and whether
    /// it is the high one.
    halves: HashMap<Value, (Vec<Value>, bool)>,
    /// The counter of the vector loop, and whether it counts bytes. It goes
    /// down from 0 when the accesses do ([`super::deps::Deps::down`]).
    turns: Option<(Value, bool)>,
    end: Block,
    /// In a search, the bytes from the last multiple of 16 to the first
    /// element: the vector loop starts so many bytes before it.
    early: Option<Value>,
    /// The blocks that go to the loop as it was without the vector loop,
    /// and all those made but `after`.
    enters: Vec<Block>,
    made: Vec<Block>,
}

impl<'f, 'p> Emit<'f, 'p> {
    fn new(f: &'f mut Function, p: &'p Plan, blocks: [Block; 5]) -> Emit<'f, 'p> {
        let [test, start, vec, end, rest] = blocks;
        Emit {
            f,
            p,
            at: test,
            starts: HashMap::new(),
            start,
            vec,
            rest,
            values: HashMap::new(),
            read: HashMap::new(),
            phis: vec![],
            bases: vec![],
            twos: vec![],
            halves: HashMap::new(),
            turns: None,
            end,
            early: None,
            enters: vec![],
            made: blocks.to_vec(),
        }
    }

    fn put(&mut self, inst: Inst, t: Type) -> Value {
        let v = self.f.add_inst(inst, Some(t));
        self.f.block_mut(self.at).insts.push(v);
        v
    }

    /// An instruction, or the constant it gives.
    fn fold(&mut self, inst: Inst, t: Type) -> Value {
        let k = eval(self.f, &inst, Some(t), |a| const_bits(self.f, a));
        match k.and_then(|k| const_inst(t, k)) {
            Some(k) => self.put(k, t),
            None => self.put(inst, t),
        }
    }

    fn int(&mut self, t: Type, k: u64) -> Value {
        self.put(Inst::Iconst(k & mask(t)), t)
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        let t = self.f.value_type(a);
        let zero = |v: Value| int_const(self.f, v) == Some(0);
        match op {
            BinOp::Add | BinOp::Sub | BinOp::Shl | BinOp::LShr | BinOp::Or | BinOp::Xor if zero(b) => a,
            BinOp::Add | BinOp::Or | BinOp::Xor if zero(a) => b,
            BinOp::Sub if a == b => self.int(t, 0),
            BinOp::Sub if int_const(self.f, b).is_some() => {
                let k = int_const(self.f, b).expect("a constant");
                self.add_const(a, k.wrapping_neg())
            }
            _ => self.fold(Inst::Bin(op, a, b, Wrap::NONE), t),
        }
    }

    fn add_const(&mut self, a: Value, k: u64) -> Value {
        let t = self.f.value_type(a);
        // `x + j + k`.
        let (a, k) = match *self.f.inst(a) {
            Inst::Bin(BinOp::Add, x, j, _) if int_const(self.f, j).is_some() => {
                (x, k.wrapping_add(int_const(self.f, j).expect("a constant")))
            }
            _ => (a, k),
        };
        let k = self.int(t, k);
        self.bin(BinOp::Add, a, k)
    }

    fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.fold(Inst::Icmp(c, a, b), Type::I8)
    }

    fn cast(&mut self, op: CastOp, a: Value, t: Type) -> Value {
        if self.f.value_type(a) == t { a } else { self.fold(Inst::Cast(op, a), t) }
    }

    /// The low bits of an integer, or its bits with zeros above.
    fn resize(&mut self, a: Value, t: Type) -> Value {
        let (from, to) = (self.f.value_type(a).bits(), t.bits());
        let op = match from.cmp(&to) {
            std::cmp::Ordering::Less => CastOp::Zext,
            std::cmp::Ordering::Equal => CastOp::Bitcast,
            std::cmp::Ordering::Greater => CastOp::Trunc,
        };
        self.cast(op, a, t)
    }

    /// An address as an `i64`.
    fn number(&mut self, a: Value) -> Value {
        match *self.f.inst(a) {
            Inst::Cast(CastOp::Bitcast, x) if self.f.value_type(x) == Type::I64 => x,
            _ => self.cast(CastOp::Bitcast, a, Type::I64),
        }
    }

    /// The value of a counter, or of what is computed from one, on the
    /// first turn, computed before the loop.
    fn first(&mut self, v: Value) -> Value {
        if !self.p.s.has(v) {
            return v;
        }
        if let Some(&x) = self.starts.get(&v) {
            return x;
        }
        let x = if self.p.s.phis.contains(&v) {
            self.p.s.incoming(self.f, v).0
        } else {
            let mut inst = self.f.inst(v).clone();
            for a in inst.args() {
                self.first(a);
            }
            inst.map_args(|a| *a = self.starts.get(a).copied().unwrap_or(*a));
            let t = self.f.value_type(v);
            // The blocks before the loop follow each other.
            let before = if self.at == self.vec || self.at == self.end { self.start } else { self.at };
            let at = std::mem::replace(&mut self.at, before);
            let x = match inst {
                Inst::Bin(op, a, b, _) => self.bin(op, a, b),
                _ => self.fold(inst, t),
            };
            self.at = at;
            x
        };
        self.starts.insert(v, x);
        x
    }

    /// `v` after `n` turns, an `i64`: `n` times the step past the first.
    fn after_turns(&mut self, v: Value, n: Value) -> Value {
        let a = self.first(v);
        let t = self.f.value_type(v);
        let k = self.p.steps[&v];
        if k == 0 {
            return a;
        }
        // An address is computed as an integer.
        let it = if t == Type::Ptr { Type::I64 } else { t };
        let by = self.times(n, k, it);
        let a = self.cast(CastOp::Bitcast, a, it);
        let x = self.bin(BinOp::Add, a, by);
        self.cast(CastOp::Bitcast, x, t)
    }

    /// `n * k` in the type.
    fn times(&mut self, n: Value, k: u64, t: Type) -> Value {
        let n = self.resize(n, t);
        let (k, bits) = (k & mask(t), t.bits());
        let minus = k.wrapping_neg() & mask(t);
        if k.is_power_of_two() {
            let s = self.int(t, k.trailing_zeros() as u64);
            return self.bin(BinOp::Shl, n, s);
        }
        if minus.is_power_of_two() && minus.trailing_zeros() < bits {
            let s = self.int(t, minus.trailing_zeros() as u64);
            let x = self.bin(BinOp::Shl, n, s);
            let zero = self.int(t, 0);
            return self.fold(Inst::Bin(BinOp::Sub, zero, x, Wrap::NONE), t);
        }
        let k = self.int(t, k);
        self.bin(BinOp::Mul, n, k)
    }

    /// Goes to a new block when `c` holds, else to the loop as it was.
    fn check(&mut self, c: Value) {
        if int_const(self.f, c).is_some_and(|k| k != 0) {
            return;
        }
        let next = self.f.add_block();
        self.f.block_mut(self.at).term = Term::Br(c, next, self.rest);
        self.enters.push(self.at);
        self.at = next;
        self.made.push(next);
    }

    /// The tests before the vector loop. Returns the number of turns.
    fn checks(&mut self) -> (Value, Value) {
        let p = self.p;
        let tested = self.first(p.trip.tested);
        let t = p.trip.ty;
        let it = if t == Type::Ptr { Type::I64 } else { t };
        let tested = self.cast(CastOp::Bitcast, tested, it);
        let mut bound = match p.trip.bound {
            Some(b) => {
                let b = self.first(b);
                self.cast(CastOp::Bitcast, b, it)
            }
            None => self.int(it, 0),
        };
        match p.trip.pred {
            ICond::Sle | ICond::Ule => bound = self.add_const(bound, 1),
            ICond::Sge | ICond::Uge => bound = self.add_const(bound, u64::MAX),
            _ => {}
        }
        let d = if p.trip.step > 0 { self.bin(BinOp::Sub, bound, tested) } else { self.bin(BinOp::Sub, tested, bound) };
        let shift = p.trip.step.unsigned_abs().trailing_zeros() as u64;
        let signed = matches!(p.trip.pred, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let small = it.bits() == 64 && signed && self.is_small(tested) && self.is_small(bound);
        // Enough turns, by what separates the first value from the last,
        // which has a sign when no subtraction of them wraps.
        let least = (p.enough - 1) << shift;
        let ordered = p.trip.pred != ICond::Ne && !p.trip.guarded && !small;
        let (low, high) = if p.trip.step > 0 { (tested, bound) } else { (bound, tested) };
        if least > mask(it) {
            let never = self.int(Type::I8, 0);
            self.check(never);
        } else if ordered && let Some(c) = self.far(low, high, least, signed) {
            self.check(c);
        } else {
            let least = self.int(it, least);
            let c = self.icmp(if small { ICond::Sge } else { ICond::Uge }, d, least);
            self.check(c);
            if ordered {
                let c = self.icmp(strict(p.trip.pred), tested, bound);
                self.check(c);
            }
        }
        let k = self.int(it, shift);
        let more = if p.trip.may_pass() {
            // As many turns more as `d - 1` has steps, and one: `d` is not 0.
            let d = self.add_const(d, u64::MAX);
            let more = self.bin(BinOp::LShr, d, k);
            let more = self.resize(more, Type::I64);
            self.add_const(more, 1)
        } else {
            let more = self.bin(BinOp::LShr, d, k);
            self.resize(more, Type::I64)
        };
        let turns = self.add_const(more, 1);
        // Not so many that they do not end.
        if it.bits() == 64 && shift < 6 && !small {
            let most = self.int(Type::I64, TURNS.trailing_zeros() as u64);
            let x = self.bin(BinOp::LShr, more, most);
            let zero = self.int(Type::I64, 0);
            let c = self.icmp(ICond::Eq, x, zero);
            self.check(c);
        }
        if p.trip.may_pass() {
            // The last value tested is in the type.
            if !small {
                let end = self.int(it, p.trip.furthest());
                let c = match (signed, p.trip.step > 0) {
                    (true, true) => ICond::Sle,
                    (true, false) => ICond::Sge,
                    (false, true) => ICond::Ule,
                    (false, false) => ICond::Uge,
                };
                let c = self.icmp(c, bound, end);
                self.check(c);
            }
        } else if shift > 0 {
            let low = self.int(it, (1 << shift) - 1);
            let x = self.bin(BinOp::And, d, low);
            let zero = self.int(it, 0);
            let c = self.icmp(ICond::Eq, x, zero);
            self.check(c);
        }
        for &(op, a) in &p.extensions {
            self.no_wrap(op, a, more, it);
        }
        // The turns that the loop makes to their end, or all but the last.
        let mut whole = if p.leave_one { more } else { turns };
        for t in &p.others {
            let n = self.passed(t);
            let c = self.icmp(ICond::Ult, n, whole);
            whole = self.fold(Inst::Select(c, n, whole), Type::I64);
        }
        let mut reached = turns;
        if !p.others.is_empty() {
            let least = self.int(Type::I64, p.lanes as u64);
            let c = self.icmp(ICond::Uge, whole, least);
            self.check(c);
            reached = if p.leave_one { self.add_const(whole, 1) } else { whole };
        }
        for &c in &p.deps.checks {
            self.apart(c, reached);
        }
        if let Some(s) = &p.search {
            self.aligned(s);
        }
        self.f.block_mut(self.at).term = Term::Jump(self.start);
        (turns, whole)
    }

    /// The turns that pass a way out before one leaves by it, or fewer. The
    /// value tested does not wrap in these: it grows by less than what
    /// separates it from the bound.
    fn passed(&mut self, t: &Trip) -> Value {
        let it = if t.ty == Type::Ptr { Type::I64 } else { t.ty };
        let tested = self.first(t.tested);
        let tested = self.cast(CastOp::Bitcast, tested, it);
        let mut bound = match t.bound {
            Some(b) => {
                let b = self.first(b);
                self.cast(CastOp::Bitcast, b, it)
            }
            None => self.int(it, 0),
        };
        // Past the end of the type, it is no bound: the comparison below
        // fails, or no turn is counted.
        match t.pred {
            ICond::Sle | ICond::Ule => bound = self.add_const(bound, 1),
            ICond::Sge | ICond::Uge => bound = self.add_const(bound, u64::MAX),
            _ => {}
        }
        let up = t.step > 0;
        let from_zero = up && strict(t.pred) == ICond::Ult && int_const(self.f, tested) == Some(0);
        if t.pred != ICond::Ne && !from_zero {
            let c = self.icmp(strict(t.pred), tested, bound);
            self.check(c);
        }
        let d = if up { self.bin(BinOp::Sub, bound, tested) } else { self.bin(BinOp::Sub, tested, bound) };
        let k = self.int(it, t.step.unsigned_abs().trailing_zeros() as u64);
        let n = self.bin(BinOp::LShr, d, k);
        self.resize(n, Type::I64)
    }

    /// Checks that the arrays of a search are as far from a multiple of 16
    /// one as the other, a number of elements, and says how far.
    fn aligned(&mut self, s: &Search) {
        let low = self.int(Type::I64, CHUNK as u64 - 1);
        let zero = self.int(Type::I64, 0);
        let mut first = None;
        for &v in &s.arrays {
            let a = self.p.deps.access(v);
            let at = self.first(a.addr);
            let at = self.number(at);
            let at = self.add_const(at, a.offset as i64 as u64);
            match first {
                None => first = Some(at),
                Some(first) => {
                    let x = self.bin(BinOp::Xor, first, at);
                    let x = self.bin(BinOp::And, x, low);
                    let c = self.icmp(ICond::Eq, x, zero);
                    self.check(c);
                }
            }
        }
        let first = first.expect("an array");
        if s.bytes > 1 {
            let within = self.int(Type::I64, s.bytes as u64 - 1);
            let x = self.bin(BinOp::And, first, within);
            let c = self.icmp(ICond::Eq, x, zero);
            self.check(c);
        }
        self.early = Some(self.bin(BinOp::And, first, low));
    }

    /// The vector loop of a search, of the `whole` turns that no count
    /// ends. Returns the values of the phis of the
    /// loop where it ends without a turn that leaves, and where it finds
    /// one.
    fn search(&mut self, whole: Value, next: Block, found: Block) -> (Vec<Value>, Vec<Value>) {
        let p = self.p;
        let s = p.search.as_ref().expect("a search");
        let bytes = s.bytes as u64;
        let sse = p.widths.vectors == Vectors::Sse2;
        // The bits of each lane, and the type that holds those of a vector.
        let (each, t) = match (sse, bytes) {
            (true, 1 | 2) => (bytes, Type::I32),
            (true, _) => (1, Type::I32),
            (false, _) => (4 * bytes, Type::I64),
        };
        // Counted in bytes, from the multiple of 16: the last turn is left.
        self.at = self.start;
        let early = self.early.expect("where the arrays start");
        let last = self.times(whole, bytes, Type::I64);
        let last = self.bin(BinOp::Add, last, early);
        let whole = self.int(Type::I64, (CHUNK as u64).wrapping_neg());
        let limit = self.bin(BinOp::And, last, whole);
        let zero = self.int(Type::I64, 0);
        let none = self.int(t, 0);
        let ones = self.int(t, u64::MAX);
        let before = if each >= bytes {
            self.times(early, each / bytes, Type::I64)
        } else {
            let k = self.int(Type::I64, (bytes / each).trailing_zeros() as u64);
            self.bin(BinOp::LShr, early, k)
        };
        let before = self.resize(before, t);
        let before = self.bin(BinOp::Shl, ones, before);
        let n = self.f.add_inst(Inst::Phi(vec![]), Some(Type::I64));
        let seen = self.f.add_inst(Inst::Phi(vec![]), Some(t));
        self.turns = Some((n, true));
        self.at = self.vec;
        self.turn();
        let mut any: Option<Value> = None;
        for &(c, when) in &s.leaves {
            let mut m = self.get_mask(c, 8 * s.bytes)[0];
            if !when {
                let t = self.f.value_type(m);
                m = match *self.f.inst(m) {
                    Inst::VIcmp(c, x, y) => self.put(Inst::VIcmp(c.invert(), x, y), t),
                    _ => {
                        let ones = self.constant(t.lane().expect("a vector"), u64::MAX);
                        self.vbin(BinOp::Xor, m, ones)
                    }
                };
            }
            any = Some(any.map_or(m, |x| self.vbin(BinOp::Or, x, m)));
        }
        let bits = self.bits(any.expect("a way out"), s.bytes);
        let bits = self.put(Inst::Bin(BinOp::And, bits, seen, Wrap::NONE), t);
        let c = self.put(Inst::Icmp(ICond::Ne, bits, none), Type::I8);
        self.f.block_mut(self.vec).term = Term::Br(c, found, next);
        self.at = next;
        let by = self.int(Type::I64, CHUNK as u64);
        let more = self.put(Inst::Bin(BinOp::Add, n, by, Wrap::NONE), Type::I64);
        let c = self.put(Inst::Icmp(ICond::Ne, more, limit), Type::I8);
        self.f.block_mut(next).term = Term::Br(c, self.vec, self.end);
        *self.f.inst_mut(n) = Inst::Phi(vec![(self.start, zero), (next, more)]);
        *self.f.inst_mut(seen) = Inst::Phi(vec![(self.start, before), (next, ones)]);
        self.f.block_mut(self.vec).insts.splice(0..0, [n, seen]);
        self.f.block_mut(self.start).term = Term::Jump(self.vec);
        self.at = found;
        let lane = self.put(Inst::Unary(UnOp::Ctz, bits), t);
        let lane = self.resize(lane, Type::I64);
        let at = if each >= bytes {
            let k = self.int(Type::I64, (each / bytes).trailing_zeros() as u64);
            self.bin(BinOp::LShr, lane, k)
        } else {
            self.times(lane, bytes, Type::I64)
        };
        let at = self.bin(BinOp::Add, n, at);
        let at_found = self.after_bytes(at);
        self.at = self.end;
        (self.after_bytes(limit), at_found)
    }

    /// The phis of the loop at the turn whose element is so many bytes after
    /// the multiple of 16 where a search starts.
    fn after_bytes(&mut self, at: Value) -> Vec<Value> {
        let p = self.p;
        let early = self.early.expect("where the arrays start");
        let passed = self.bin(BinOp::Sub, at, early);
        let bytes = p.search.as_ref().expect("a search").bytes as u64;
        let mut turn = None;
        let of = |&phi: &Value| {
            let (first, t, k) = (self.first(phi), self.f.value_type(phi), p.steps[&phi]);
            let it = if t == Type::Ptr { Type::I64 } else { t };
            let by = if k.is_multiple_of(bytes) {
                self.times(passed, k / bytes, it)
            } else {
                let turn = *turn.get_or_insert_with(|| {
                    let k = self.int(Type::I64, bytes.trailing_zeros() as u64);
                    self.bin(BinOp::LShr, passed, k)
                });
                self.times(turn, k, it)
            };
            let first = self.cast(CastOp::Bitcast, first, it);
            let x = self.bin(BinOp::Add, first, by);
            self.cast(CastOp::Bitcast, x, t)
        };
        p.s.phis.iter().map(of).collect()
    }

    /// The masks of the lanes of a vector as the bits of an integer, those of
    /// the first lane the lowest: a bit for each byte or each lane of SSE2,
    /// 4 for each byte on NEON, which has no instruction for it.
    fn bits(&mut self, m: Value, bytes: u32) -> Value {
        if self.p.widths.vectors == Vectors::Sse2 {
            let signs = Asm::signs(Type::Vector(int_lane(8 * bytes)), m, false);
            return self.put(Inst::Asm(Box::new(signs)), Type::I32);
        }
        let mut x = m;
        let mut wide = int_lane(8 * bytes);
        if bytes == 1 {
            // Half of each pair of bytes, in the low one.
            wide = Lane::I16;
            let four = self.int(Type::I32, 4);
            x = self.lanes_of(m, wide);
            x = self.vbin(BinOp::LShr, x, four);
        }
        debug_assert_eq!(self.f.value_type(x), Type::Vector(wide));
        let x = self.narrowed(&[x, x])[0];
        let x = self.lanes_of(x, Lane::I64);
        self.put(Inst::VExtract(x, 0), Type::I64)
    }

    /// Whether `high` is above `low` by `least` or more, in one comparison
    /// that nothing makes wrap: one of them is a constant.
    fn far(&mut self, low: Value, high: Value, least: u64, signed: bool) -> Option<Value> {
        let t = self.f.value_type(low);
        let number = |k: u64| if signed { t.sext(k) as i128 } else { (k & mask(t)) as i128 };
        let (min, max) = match signed {
            true => (-(1i128 << (t.bits() - 1)), (1i128 << (t.bits() - 1)) - 1),
            false => (0, mask(t) as i128),
        };
        let (v, c, k) = match (int_const(self.f, low), int_const(self.f, high)) {
            (Some(_), Some(_)) => return None,
            (Some(k), _) => (high, if signed { ICond::Sge } else { ICond::Uge }, number(k) + least as i128),
            (_, Some(k)) => (low, if signed { ICond::Sle } else { ICond::Ule }, number(k) - least as i128),
            _ => return None,
        };
        if k < min || k > max {
            return Some(self.int(Type::I8, 0));
        }
        let k = self.int(t, k as u64);
        Some(self.icmp(c, v, k))
    }

    /// Whether a value of 64 bits, read as signed, is that of an integer of
    /// 32, give or take a constant.
    fn is_small(&self, v: Value) -> bool {
        let near = |v: Value| int_const(self.f, v).is_some_and(|k| (k as i64).unsigned_abs() < 1 << 32);
        match *self.f.inst(v) {
            Inst::Cast(CastOp::Zext | CastOp::Sext, x) => self.f.value_type(x).bits() <= 32,
            Inst::Bin(BinOp::Add, a, b, _) => near(b) && self.is_small(a),
            _ => near(v),
        }
    }

    /// Checks that `a`, a counter extended by `op`, does not wrap in the
    /// `more` turns after the first.
    fn no_wrap(&mut self, op: CastOp, a: Value, more: Value, it: Type) {
        let t = self.f.value_type(a);
        let step = t.sext(self.p.steps[&a]);
        // So many turns go over all the integers of the type once at most:
        // it wraps when the last is on the other side of the first.
        if t.bits() < it.bits() || step.unsigned_abs() > 1 {
            let most = self.int(Type::I64, mask(t) / step.unsigned_abs());
            let c = self.icmp(ICond::Ule, more, most);
            self.check(c);
        }
        let first = self.first(a);
        let last = self.after_turns(a, more);
        let up = step > 0;
        let c = match (op == CastOp::Zext, up) {
            (true, true) => ICond::Uge,
            (true, false) => ICond::Ule,
            (false, true) => ICond::Sge,
            (false, false) => ICond::Sle,
        };
        let zero = int_const(self.f, first) == Some(0) && c == ICond::Uge;
        if !zero {
            let c = self.icmp(c, last, first);
            self.check(c);
        }
    }

    /// Checks that two accesses do not meet (see [`super::deps`]).
    fn apart(&mut self, c: Check, turns: Value) {
        let near = c.near();
        // Where both go down, all is the same with the two exchanged.
        let (x, y) = if near && c.x.step < 0 { (c.y, c.x) } else { (c.x, c.y) };
        // The first bytes that each reads or writes, or for `near` the bytes
        // of its first turn.
        let mut low = |s: &Span| {
            let at = self.first(s.addr);
            let at = self.number(at);
            if near || s.step > 0 {
                return (at, s.offset);
            }
            let step = s.step.unsigned_abs();
            let all = self.times(turns, step, Type::I64);
            (self.bin(BinOp::Sub, at, all), s.offset + step as i64)
        };
        let ((xa, xo), (ya, yo)) = (low(&x), low(&y));
        let d = self.bin(BinOp::Sub, ya, xa);
        let more = yo.wrapping_sub(xo);
        if near {
            // The distances from `least` to `most` are refused.
            let step = x.step.abs();
            let first = if c.same_turn { 0 } else { step };
            let last = if c.same_turn { 0 } else { step * (self.p.lanes as i64 - 1) };
            let (least, most) = (first - y.bytes as i64 + 1, last + x.bytes as i64 - 1);
            let d = self.add_const(d, (more - least) as u64);
            let count = self.int(Type::I64, (most - least + 1) as u64);
            let c = self.icmp(ICond::Uge, d, count);
            return self.check(c);
        }
        // The bytes of all the turns: the last one ends with those it
        // touches.
        let mut all = |s: &Span| {
            let step = s.step.unsigned_abs();
            let all = self.times(turns, step, Type::I64);
            self.add_const(all, (s.bytes as u64).wrapping_sub(step))
        };
        let (xs, ys) = (all(&x), all(&y));
        let d = self.add_const(d, more as u64);
        let c = self.icmp(ICond::Uge, d, xs);
        self.check(c);
        let zero = self.int(Type::I64, 0);
        let d = self.bin(BinOp::Sub, zero, d);
        let c = self.icmp(ICond::Uge, d, ys);
        self.check(c);
    }

    /// The block before the vector loop. Returns the turns the vector
    /// loop makes.
    fn enter(&mut self, whole: Value) -> Value {
        self.at = self.start;
        let m = self.int(Type::I64, (self.p.lanes as u64).wrapping_neg());
        self.bin(BinOp::And, whole, m)
    }

    /// The vector loop. Returns the vectors each reduction takes from its
    /// last turn.
    fn body(&mut self, m: Value) -> HashMap<Value, Vec<Value>> {
        let p = self.p;
        let step = p.deps.accesses.first().map_or(1, |a| a.step);
        let same = p.deps.accesses.iter().all(|a| a.step == step);
        // It counts down when the accesses go down.
        let unit = if same { step as u64 } else { 1 };
        let unit = if p.deps.down { unit.wrapping_neg() } else { unit };
        let limit = self.times(m, unit, Type::I64);
        let zero = self.int(Type::I64, 0);
        let n = self.f.add_inst(Inst::Phi(vec![]), Some(Type::I64));
        self.turns = Some((n, same));
        for (&r, red) in &p.reductions {
            let bits = p.widths.of[&r].0;
            let l = int_lane(bits);
            let first = p.s.incoming(self.f, r).0;
            self.at = self.start;
            let init = match red.kind {
                // The first value, when the lanes hold it.
                Kind::Best(_) if let Some(k) = self.start_in_lanes(r) => self.constant(l, k),
                // Lanes narrower than the type: see [`super::widths`].
                Kind::Best(c) if let Some(&negative) = p.widths.exact.get(&r) => {
                    let top = 1 << (bits - 1);
                    let least = matches!(c, ICond::Slt | ICond::Sle | ICond::Ult | ICond::Ule);
                    let signed = negative && matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
                    let k = match (least, signed) {
                        (true, true) => top - 1,
                        (true, false) => u64::MAX,
                        (false, true) => top,
                        (false, false) => 0,
                    };
                    self.constant(l, k)
                }
                Kind::Best(_) => self.put(Inst::VSplat(first), Type::Vector(l)),
                Kind::And => self.constant(l, u64::MAX),
                _ => self.constant(l, 0),
            };
            let from = p.widths.pairs.get(&r).map_or(bits, |p| p.from);
            let parts: Vec<Value> = (0..self.parts(from))
                .map(|_| {
                    let phi = self.f.add_inst(Inst::Phi(vec![]), Some(Type::Vector(l)));
                    self.phis.push((phi, init, phi));
                    phi
                })
                .collect();
            self.values.insert(r, parts);
        }
        self.at = self.vec;
        self.turn();
        let mut out = HashMap::new();
        for &r in p.reductions.keys() {
            let next = match p.widths.pairs.get(&r) {
                Some(&pairs) => {
                    let a = self.get(pairs.a, pairs.from);
                    let b = pairs.b.map(|b| self.get(b, pairs.from));
                    let op = if pairs.minus { BinOp::Sub } else { BinOp::Add };
                    let sums = self.values[&r].clone();
                    let add = |(i, s)| {
                        let x = self.pairs(pairs, a[i], b.as_ref().map(|b| b[i]));
                        self.vbin(op, s, x)
                    };
                    sums.into_iter().enumerate().map(add).collect()
                }
                None => {
                    let next = p.s.incoming(self.f, r).1;
                    self.get(next, p.widths.of[&r].0)
                }
            };
            for (&phi, &x) in self.values[&r].iter().zip(&next) {
                self.phis.iter_mut().find(|q| q.0 == phi).expect("its phi").2 = x;
            }
            out.insert(r, next);
        }
        let by = self.int(Type::I64, (p.lanes as u64).wrapping_mul(unit));
        let next = self.put(Inst::Bin(BinOp::Add, n, by, Wrap::NONE), Type::I64);
        let c = self.put(Inst::Icmp(ICond::Ne, next, limit), Type::I8);
        self.phis.push((n, zero, next));
        let mut phis = vec![];
        for &(phi, first, next) in &self.phis {
            *self.f.inst_mut(phi) = Inst::Phi(vec![(self.start, first), (self.vec, next)]);
            phis.push(phi);
        }
        self.f.block_mut(self.vec).insts.splice(0..0, phis);
        self.f.block_mut(self.start).term = Term::Jump(self.vec);
        self.f.block_mut(self.vec).term = Term::Br(c, self.vec, self.end);
        out
    }

    /// What a turn of the vector loop computes, in the block written.
    fn turn(&mut self) {
        let p = self.p;
        for &v in &p.s.body {
            if let Inst::Store(x, ..) = *self.f.inst(v) {
                self.store(v, x);
            } else if self.is_half(v) {
                self.half_read(v);
            } else if let Some(&(bits, held)) = p.widths.of.get(&v) {
                // The same numbers in the same lanes.
                if let Inst::Copy(a) | Inst::Cast(CastOp::Trunc | CastOp::Zext | CastOp::Sext, a) = *self.f.inst(v)
                    && let Some(twos) = self.halves.get(&a).cloned()
                    && p.widths.of.get(&a) == Some(&(bits, held))
                {
                    self.halves.insert(v, twos);
                    continue;
                }
                let parts = match held {
                    Held::Mask => self.compare(v, bits),
                    Held::Number => self.compute(v, bits),
                };
                debug_assert_eq!(parts.len() as u32, self.parts(bits));
                self.values.insert(v, parts);
            }
        }
    }

    /// The value a least or a greatest starts with, when it is a constant
    /// that lanes narrower than its type hold as they hold the others.
    fn start_in_lanes(&self, r: Value) -> Option<u64> {
        let negative = *self.p.widths.exact.get(&r)?;
        let first = self.p.s.incoming(self.f, r).0;
        let k = self.f.value_type(r).sext(int_const(self.f, first)?);
        let bits = self.p.widths.of[&r].0;
        let holds = if negative { (k << (64 - bits)) >> (64 - bits) == k } else { k >= 0 && k < 1 << bits };
        holds.then_some(k as u64)
    }

    /// The vectors that hold a value in lanes of so many bits.
    fn parts(&self, bits: u32) -> u32 {
        self.p.lanes * bits / 128
    }

    /// A vector of the same integer in every lane, made before the loop.
    fn constant(&mut self, l: Lane, k: u64) -> Value {
        self.lanes(l, |_| k)
    }

    fn lanes(&mut self, l: Lane, lane: impl Fn(u32) -> u64) -> Value {
        let bytes = vector::to_bytes(vector::from_lanes(l, (0..l.count()).map(lane)));
        let same = |v: Value| self.f.ty(v) == Some(Type::Vector(l)) && *self.f.inst(v) == Inst::VConst(bytes);
        if let Some(&v) = self.f.block(self.start).insts.iter().find(|&&v| same(v)) {
            return v;
        }
        let at = std::mem::replace(&mut self.at, self.start);
        let v = self.put(Inst::VConst(bytes), Type::Vector(l));
        self.at = at;
        v
    }

    fn vbin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        let t = self.f.value_type(a);
        self.put(Inst::VBin(op, a, b), t)
    }

    /// A vector read as lanes of another type.
    fn lanes_of(&mut self, a: Value, l: Lane) -> Value {
        if self.f.value_type(a) == Type::Vector(l) {
            return a;
        }
        if let Inst::Cast(CastOp::Bitcast, b) = *self.f.inst(a)
            && self.f.value_type(b) == Type::Vector(l)
        {
            return b;
        }
        self.put(Inst::Cast(CastOp::Bitcast, a), Type::Vector(l))
    }

    fn shuffle(&mut self, a: Value, b: Value, pick: impl Fn(u32) -> u32) -> Value {
        let t = self.f.value_type(a);
        let mut picks = [0; 32];
        for i in 0..t.lanes() {
            picks[i as usize] = pick(i) as u8;
        }
        self.put(Inst::VShuffle(a, b, picks), t)
    }

    /// The lanes of `a` and `b` in turn: those of the low halves, and those
    /// of the high ones, as lanes twice as wide.
    fn interleave(&mut self, a: Value, b: Value) -> [Value; 2] {
        let l = self.f.value_type(a).lane().expect("a vector");
        let n = l.count();
        let wide = int_lane(2 * l.bits());
        [0, n / 2].map(|from| {
            let x = self.shuffle(a, b, |i| from + i / 2 + i % 2 * n);
            self.lanes_of(x, wide)
        })
    }

    /// The low halves of the lanes, in half the vectors.
    fn narrowed(&mut self, parts: &[Value]) -> Vec<Value> {
        let l = self.f.value_type(parts[0]).lane().expect("a vector");
        let half = int_lane(l.bits() / 2);
        parts
            .chunks(2)
            .map(|c| {
                let (a, b) = (self.lanes_of(c[0], half), self.lanes_of(c[1], half));
                self.shuffle(a, b, |i| 2 * i)
            })
            .collect()
    }

    /// The vectors of a value read in lanes of so many bits: its low bits,
    /// or a float.
    fn get(&mut self, v: Value, bits: u32) -> Vec<Value> {
        if let Some(x) = self.read.get(&(v, bits, false)) {
            return x.clone();
        }
        let parts = self.make(v, bits);
        self.read.insert((v, bits, false), parts.clone());
        parts
    }

    fn make(&mut self, v: Value, bits: u32) -> Vec<Value> {
        let p = self.p;
        let l = match lane_type(self.f.value_type(v)) {
            Some(l) if l.is_float() => l,
            _ => int_lane(bits),
        };
        if !p.s.has(v) || p.steps.get(&v) == Some(&0) {
            let x = self.first(v);
            let at = std::mem::replace(&mut self.at, self.start);
            let x = match const_bits(self.f, x) {
                Some(k) => self.constant(l, k),
                None => {
                    let x = if l.is_float() { x } else { self.resize(x, l.ty()) };
                    self.put(Inst::VSplat(x), Type::Vector(l))
                }
            };
            self.at = at;
            return vec![x; self.parts(bits) as usize];
        }
        if let Some(&k) = p.steps.get(&v) {
            return self.counter(v, l, k);
        }
        let (held, how) = p.widths.of[&v];
        if how == Held::Mask {
            let one = self.constant(l, 1);
            let mask = self.get_mask(v, bits);
            return mask.into_iter().map(|m| self.vbin(BinOp::And, m, one)).collect();
        }
        let mut w = held;
        let mut parts = match self.halves.get(&v).cloned() {
            // Extended where they are, in the lanes of two.
            Some((twos, high)) if w < bits && !l.is_float() => {
                let signed = *p.widths.exact.get(&v).expect("more bits are read than are held");
                w *= 2;
                let of = |x| {
                    let x = self.lanes_of(x, int_lane(w));
                    match (high, signed) {
                        (false, false) => {
                            let low = self.constant(int_lane(w), (1 << (w / 2)) - 1);
                            self.vbin(BinOp::And, x, low)
                        }
                        _ => self.half(x, high, signed),
                    }
                };
                twos.into_iter().map(of).collect()
            }
            Some((twos, high)) => self.one_of_two(&twos, high),
            None => self.values[&v].clone(),
        };
        while w < bits {
            // Every number of it fits its lanes.
            let signed = *p.widths.exact.get(&v).expect("more bits are read than are held");
            parts = self.extended(&parts, signed);
            w *= 2;
        }
        while w > bits {
            parts = self.narrowed(&parts);
            w /= 2;
        }
        parts
    }

    /// The lanes extended to twice their bits, in twice the vectors.
    fn extended(&mut self, parts: &[Value], signed: bool) -> Vec<Value> {
        let t = self.f.value_type(parts[0]);
        let zero = self.constant(t.lane().expect("a vector"), 0);
        let mut out = vec![];
        for &x in parts {
            let high = if signed { self.put(Inst::VIcmp(ICond::Slt, x, zero), t) } else { zero };
            out.extend(self.interleave(x, high));
        }
        out
    }

    /// The vectors of a counter: its value on each turn.
    fn counter(&mut self, v: Value, l: Lane, k: u64) -> Vec<Value> {
        let first = self.first(v);
        // The turn of each lane.
        let down = self.p.deps.down;
        let turn = |i: u32| (if down { l.count() - 1 - i } else { i }) as u64;
        let t = Type::Vector(l);
        let at = std::mem::replace(&mut self.at, self.start);
        let from = self.lanes(l, |i| k.wrapping_mul(turn(i)));
        let init = match const_bits(self.f, first) {
            Some(x) => self.lanes(l, |i| x.wrapping_add(k.wrapping_mul(turn(i)))),
            None => {
                let x = self.resize(first, l.ty());
                let x = self.put(Inst::VSplat(x), t);
                self.vbin(BinOp::Add, x, from)
            }
        };
        self.at = at;
        let phi = self.f.add_inst(Inst::Phi(vec![]), Some(t));
        let n = self.parts(l.bits());
        let mut parts = vec![phi];
        let by = self.constant(l, k.wrapping_mul(l.count() as u64));
        for i in 0..n {
            let x = self.vbin(BinOp::Add, parts[i as usize], by);
            parts.push(x);
        }
        let next = parts.pop().expect("one more");
        self.phis.push((phi, init, next));
        if down {
            parts.reverse();
        }
        parts
    }

    /// The masks of a condition, in lanes of so many bits.
    fn get_mask(&mut self, v: Value, bits: u32) -> Vec<Value> {
        if let Some(x) = self.read.get(&(v, bits, true)) {
            return x.clone();
        }
        let p = self.p;
        if !p.s.has(v) || p.steps.get(&v) == Some(&0) {
            // The same for every turn: 0 or -1 in each lane.
            let c = self.first(v);
            let t = int_lane(bits).ty();
            let at = std::mem::replace(&mut self.at, self.start);
            let zero = self.int(self.f.value_type(c), 0);
            let c = self.icmp(ICond::Ne, c, zero);
            let c = self.resize(c, t);
            let zero = self.int(t, 0);
            let c = self.fold(Inst::Bin(BinOp::Sub, zero, c, Wrap::NONE), t);
            let x = self.put(Inst::VSplat(c), Type::Vector(int_lane(bits)));
            self.at = at;
            return vec![x; self.parts(bits) as usize];
        }
        let (mut w, how) = p.widths.of.get(&v).copied().unwrap_or((bits, Held::Number));
        let mut parts = if how == Held::Mask {
            self.values[&v].clone()
        } else {
            // A number that is not 0, in the lanes its values fit.
            w = self.p.widths.tested[&v];
            let zero = self.constant(int_lane(w), 0);
            let x = self.get(v, w);
            x.into_iter().map(|x| self.put(Inst::VIcmp(ICond::Ne, x, zero), Type::Vector(int_lane(w)))).collect()
        };
        while w > bits {
            parts = self.narrowed(&parts);
            w /= 2;
        }
        while w < bits {
            parts = parts.into_iter().flat_map(|x| self.interleave(x, x)).collect();
            w *= 2;
        }
        self.read.insert((v, bits, true), parts.clone());
        parts
    }

    /// The lowest address of an access on this turn, the constant added to
    /// it, and whether the lanes are to be turned over.
    fn address(&mut self, v: Value) -> (Value, i32, bool) {
        let deps = &self.p.deps;
        let all = &deps.accesses;
        let i = all.iter().position(|a| a.inst == v).expect("an access");
        let a = &all[i];
        let turned = deps.turned(a);
        // The last turn is the lowest.
        let low = if a.down { ((self.p.lanes - 1) * a.step) as i32 } else { 0 } + a.before() as i32;
        for &(j, addr) in &self.bases {
            let b = &all[j];
            if let Some(d) = a.first.minus(&b.first)
                && a.grows() == b.grows()
                && d.abs() < NEAR
                && (b.offset as i64).abs() < NEAR
            {
                return (addr, b.offset + d as i32 - low, turned);
            }
        }
        let (n, bytes) = self.turns.expect("a counter");
        let first = self.first(a.addr);
        let at = std::mem::replace(&mut self.at, self.start);
        let mut first = self.number(first);
        if let Some(early) = self.early {
            first = self.bin(BinOp::Sub, first, early);
        }
        self.at = at;
        let by = if bytes { n } else { self.times(n, a.step as u64, Type::I64) };
        let op = if turned { BinOp::Sub } else { BinOp::Add };
        let x = self.put(Inst::Bin(op, first, by, Wrap::NONE), Type::I64);
        let addr = self.put(Inst::Cast(CastOp::Bitcast, x), Type::Ptr);
        self.bases.push((i, addr));
        (addr, a.offset - low, turned)
    }

    /// The lanes of the vectors in the other order, by shuffles that the
    /// targets have: the halves, then what is in each; without one for
    /// bytes, those of each word by shifts.
    fn turned_over(&mut self, parts: &[Value]) -> Vec<Value> {
        parts.iter().rev().map(|&x| self.turn_over(x)).collect()
    }

    fn turn_over(&mut self, x: Value) -> Value {
        let l = self.f.value_type(x).lane().expect("a vector");
        let bytes = l.bytes();
        let neon = self.p.widths.vectors == Vectors::Neon;
        if bytes == 8 || bytes == 4 && !neon {
            return self.shuffle(x, x, |i| l.count() - 1 - i);
        }
        let halves = self.lanes_of(x, Lane::I64);
        let halves = self.shuffle(halves, halves, |i| 1 - i);
        if neon {
            let x = self.lanes_of(halves, l);
            return self.shuffle(x, x, |i| i ^ (8 / bytes - 1));
        }
        let words = self.lanes_of(halves, Lane::I16);
        let words = self.shuffle(words, words, |i| i ^ 3);
        if bytes == 2 {
            return words;
        }
        let eight = self.int(Type::I32, 8);
        let (up, down) = (self.vbin(BinOp::Shl, words, eight), self.vbin(BinOp::LShr, words, eight));
        let x = self.vbin(BinOp::Or, up, down);
        self.lanes_of(x, l)
    }

    fn access(&mut self, of: Value, inst: Inst, t: Option<Type>, bytes: u32) -> Value {
        let align = if self.early.is_some() { CHUNK } else { self.f.align(of).unwrap_or(bytes).max(1) };
        let v = self.f.add_inst(inst, t);
        self.f.set_align(v, align);
        self.f.set_tag(v, TypeTag::NONE);
        self.f.block_mut(self.at).insts.push(v);
        v
    }

    fn store(&mut self, v: Value, x: Value) {
        let l = lane_type(self.f.value_type(x)).expect("a scalar");
        let all = &self.p.deps.accesses;
        let i = all.iter().position(|a| a.inst == v).expect("an access");
        let mut values = vec![x];
        if let Some(half) = all[i].half {
            // Written with the other, once the values of both are made.
            let other = all[i + 1..].iter().find(|a| Some(a.inst) == half.other);
            if other.is_some() {
                return;
            }
            let Some(Inst::Store(y, ..)) = half.other.map(|o| self.f.inst(o)) else { unreachable!("a pair of stores") };
            values.insert(!half.high as usize, *y);
        }
        let (addr, offset, turned) = self.address(v);
        let mut parts: Vec<Vec<Value>> = values.into_iter().map(|x| self.get(x, l.bits())).collect();
        if turned {
            parts = parts.iter().map(|p| self.turned_over(p)).collect();
        }
        let whole = match &parts[..] {
            [a, b] => {
                let n = l.count();
                let mut both = vec![];
                for (&a, &b) in a.iter().zip(b) {
                    for from in [0, n / 2] {
                        both.push(self.shuffle(a, b, |i| from + i / 2 + i % 2 * n));
                    }
                }
                both
            }
            _ => parts.remove(0),
        };
        for (i, &x) in whole.iter().enumerate() {
            self.access(v, Inst::Store(x, addr, offset + 16 * i as i32), None, l.bytes());
        }
        self.twos.clear();
    }

    /// Whether a value is a load of one element of two.
    fn is_half(&self, v: Value) -> bool {
        self.p.deps.accesses.iter().any(|a| a.inst == v && !a.store && a.half.is_some())
    }

    /// Reads the vectors that an element of two is in, or finds those read
    /// for the other.
    fn half_read(&mut self, v: Value) {
        let a = self.p.deps.access(v);
        let (bytes, grows, half) = (a.bytes, a.grows(), a.half.expect("one of two"));
        let mut first = a.first.clone();
        first.lower(a.before());
        let known = self.twos.iter().find(|(f, g, b, _)| (*g, *b) == (grows, bytes) && f.minus(&first) == Some(0));
        let twos = match known {
            Some((.., twos)) => twos.clone(),
            None => {
                let l = lane_type(self.f.value_type(v)).expect("a scalar");
                let (addr, offset, turned) = self.address(v);
                let mut twos: Vec<Value> = (0..2 * self.parts(l.bits()))
                    .map(|i| self.access(v, Inst::Load(addr, offset + 16 * i as i32), Some(Type::Vector(l)), l.bytes()))
                    .collect();
                if turned {
                    // Each pair in its order.
                    twos = twos.iter().rev().map(|&x| self.turn_pairs(x)).collect();
                }
                self.twos.push((first, grows, bytes, twos.clone()));
                twos
            }
        };
        self.halves.insert(v, (twos, half.high));
    }

    /// The pairs of lanes of a vector in the other order.
    fn turn_pairs(&mut self, x: Value) -> Value {
        let l = self.f.value_type(x).lane().expect("a vector");
        if l.bytes() == 8 {
            return x;
        }
        let x = self.lanes_of(x, int_lane(2 * l.bits()));
        let x = self.turn_over(x);
        self.lanes_of(x, l)
    }

    /// One lane of two, in half the vectors. SSE2 has one instruction for
    /// the bytes and the words that fit (`packuswb`, `packssdw`).
    fn one_of_two(&mut self, twos: &[Value], high: bool) -> Vec<Value> {
        let l = self.f.value_type(twos[0]).lane().expect("a vector");
        if self.p.widths.vectors == Vectors::Neon || l.bytes() > 2 {
            return twos.chunks(2).map(|c| self.shuffle(c[0], c[1], |i| 2 * i + high as u32)).collect();
        }
        let wide = int_lane(2 * l.bits());
        let of = |x| {
            let x = self.lanes_of(x, wide);
            match (high, l.bytes()) {
                (false, 1) => {
                    let low = self.constant(wide, mask(l.ty()));
                    self.vbin(BinOp::And, x, low)
                }
                (false, _) => x,
                (true, n) => self.half(x, true, n == 2),
            }
        };
        let parts: Vec<Value> = twos.iter().copied().map(of).collect();
        self.narrowed(&parts)
    }

    /// A comparison, or several joined.
    fn compare(&mut self, v: Value, bits: u32) -> Vec<Value> {
        let t = Type::Vector(int_lane(bits));
        let inst = self.f.inst(v).clone();
        let (Inst::Icmp(_, a, b) | Inst::Fcmp(_, a, b) | Inst::Bin(_, a, b, _)) = inst else {
            unreachable!("not a comparison")
        };
        if let Inst::Bin(op, ..) = inst {
            let (a, b) = (self.get_mask(a, bits), self.get_mask(b, bits));
            return a.into_iter().zip(b).map(|(x, y)| self.vbin(op, x, y)).collect();
        }
        let (a, b) = (self.get(a, bits), self.get(b, bits));
        a.into_iter()
            .zip(b)
            .map(|(x, y)| {
                let inst = match inst {
                    Inst::Fcmp(c, ..) => Inst::VFcmp(c, x, y),
                    _ => Inst::VIcmp(self.p.widths.compared[&v], x, y),
                };
                self.put(inst, t)
            })
            .collect()
    }

    /// The vectors of a number of the lanes, or of one that does not change
    /// and is never negative: the greatest of the lanes when it is above it.
    fn at_most(&mut self, y: Value, l: Lane) -> Vec<Value> {
        let t = self.f.value_type(y);
        if t.bits() <= l.bits() || self.p.s.has(y) && self.p.steps.get(&y) != Some(&0) {
            return self.get(y, l.bits());
        }
        let y = self.first(y);
        let at = std::mem::replace(&mut self.at, self.start);
        let most = self.int(t, mask(l.ty()));
        let c = self.icmp(ICond::Ult, y, most);
        let y = self.fold(Inst::Select(c, y, most), t);
        let x = match const_bits(self.f, y) {
            Some(k) => self.constant(l, k),
            None => {
                let y = self.resize(y, l.ty());
                self.put(Inst::VSplat(y), Type::Vector(l))
            }
        };
        self.at = at;
        vec![x; self.parts(l.bits()) as usize]
    }

    /// `a - b` where `a` is the greater, else 0: one instruction for the
    /// backends (`ryvex_codegen::blend::saturated`).
    fn less(&mut self, a: Value, b: Value) -> Value {
        let t = self.f.value_type(a);
        let m = self.put(Inst::VIcmp(ICond::Uge, a, b), t);
        let d = self.vbin(BinOp::Sub, a, b);
        self.vbin(BinOp::And, m, d)
    }

    /// Half of `a + b`, or of `a + b + 1`, whose sum no lane holds: what
    /// both have, and half of what one has (`ryvex_codegen::blend::mean`).
    /// The shift is one of words, that every target has.
    fn mean(&mut self, a: Value, b: Value, up: bool) -> Value {
        let l = self.f.value_type(a).lane().expect("a vector");
        let one = self.vbin(BinOp::Xor, a, b);
        let mut words = one;
        if l == Lane::I8 {
            let high = self.constant(l, 0xfe);
            let half = self.vbin(BinOp::And, one, high);
            words = self.lanes_of(half, Lane::I16);
        }
        let by = self.int(Type::I32, 1);
        let half = self.vbin(BinOp::LShr, words, by);
        let half = self.lanes_of(half, l);
        if up {
            let both = self.vbin(BinOp::Or, a, b);
            return self.vbin(BinOp::Sub, both, half);
        }
        let both = self.vbin(BinOp::And, a, b);
        self.vbin(BinOp::Add, both, half)
    }

    /// The low half, or the high one, of each lane of a vector, extended to
    /// the lane.
    fn half(&mut self, x: Value, high: bool, signed: bool) -> Value {
        let l = self.f.value_type(x).lane().expect("a vector");
        let k = self.int(Type::I32, l.bits() as u64 / 2);
        let x = if high { x } else { self.vbin(BinOp::Shl, x, k) };
        self.vbin(if signed { BinOp::AShr } else { BinOp::LShr }, x, k)
    }

    /// The sums of the lanes of `a`, or of their products with those of
    /// `b`, by two and as many times as the lanes of the sum ask for
    /// (`ryvex_codegen::pairs`).
    fn pairs(&mut self, p: Pairs, a: Value, b: Option<Value>) -> Value {
        // SSE2 has only the products: those with 1.
        let b = match b {
            None if p.signed && self.p.widths.vectors == Vectors::Sse2 => Some(self.constant(Lane::I16, 1)),
            b => b,
        };
        let mut bits = 2 * p.from;
        let mut x = self.lanes_of(a, int_lane(bits));
        x = match b {
            Some(b) => {
                let b = self.lanes_of(b, int_lane(bits));
                let [low, high] = [false, true].map(|high| {
                    let (x, y) = (self.half(x, high, true), self.half(b, high, true));
                    self.vbin(BinOp::Mul, x, y)
                });
                self.vbin(BinOp::Add, low, high)
            }
            None => self.pair(x, p.signed),
        };
        while bits < p.to {
            bits *= 2;
            x = self.lanes_of(x, int_lane(bits));
            x = self.pair(x, p.signed);
        }
        x
    }

    fn pair(&mut self, x: Value, signed: bool) -> Value {
        let (low, high) = (self.half(x, false, signed), self.half(x, true, signed));
        self.vbin(BinOp::Add, low, high)
    }

    /// `m ? a : b` on each lane.
    fn choose(&mut self, m: Value, a: Value, b: Value) -> Value {
        let l = self.f.value_type(a).lane().expect("a vector");
        let int = l.int();
        let (a, b) = (self.lanes_of(a, int), self.lanes_of(b, int));
        let zero = |v: Value| matches!(self.f.inst(v), Inst::VConst(b) if *b == [0; 32]);
        let x = if zero(b) {
            self.vbin(BinOp::And, m, a)
        } else {
            let x = self.vbin(BinOp::Xor, a, b);
            let x = self.vbin(BinOp::And, m, x);
            self.vbin(BinOp::Xor, b, x)
        };
        self.lanes_of(x, l)
    }

    fn chosen(&mut self, choice: &Choice, bits: u32) -> Vec<Value> {
        match choice {
            Choice::Of(v) => self.get(*v, bits),
            Choice::If(c, a, b) => {
                let (a, b, m) = (self.chosen(a, bits), self.chosen(b, bits), self.get_mask(*c, bits));
                (0..m.len()).map(|i| self.choose(m[i], a[i], b[i])).collect()
            }
        }
    }

    /// The vectors of a value, in lanes of `bits`.
    fn compute(&mut self, v: Value, bits: u32) -> Vec<Value> {
        let l = match lane_type(self.f.value_type(v)).expect("a scalar") {
            l if l.is_float() => l,
            _ => int_lane(bits),
        };
        let t = Type::Vector(l);
        let inst = self.f.inst(v).clone();
        let choice = match inst {
            Inst::Select(c, a, b) => Some(Choice::If(c, Box::new(Choice::Of(a)), Box::new(Choice::Of(b)))),
            Inst::Phi(_) => Some(self.p.s.choices[&v].clone()),
            _ => None,
        };
        if let Some(&whole) = self.p.widths.whole.get(&v) {
            let [x, y] = whole.args();
            let a = self.get(x, bits);
            let b = if let Whole::Less(..) = whole { self.at_most(y, l) } else { self.get(y, bits) };
            let of = |(a, b)| match whole {
                Whole::Less(..) => self.less(a, b),
                Whole::Apart(..) => {
                    let (x, y) = (self.less(a, b), self.less(b, a));
                    self.vbin(BinOp::Or, x, y)
                }
                Whole::Mean(_, _, up) => self.mean(a, b, up),
            };
            return a.into_iter().zip(b).map(of).collect();
        }
        if let Some(choice) = choice {
            return self.chosen(&choice, bits);
        }
        match inst {
            Inst::Load(..) => {
                let (addr, offset, turned) = self.address(v);
                let parts: Vec<Value> = (0..self.parts(bits))
                    .map(|i| self.access(v, Inst::Load(addr, offset + 16 * i as i32), Some(t), l.bytes()))
                    .collect();
                if turned { self.turned_over(&parts) } else { parts }
            }
            Inst::Bin(op @ (BinOp::Shl | BinOp::LShr | BinOp::AShr), a, b, _) => {
                let all = self.f.value_type(v).bits();
                let count = self.first(b);
                let at = std::mem::replace(&mut self.at, self.start);
                let count = match int_const(self.f, count) {
                    Some(k) => self.int(Type::I32, k % all as u64),
                    None => self.resize(count, Type::I32),
                };
                self.at = at;
                let op = if self.p.widths.logical.contains(&v) { BinOp::LShr } else { op };
                self.get(a, bits).into_iter().map(|x| self.vbin(op, x, count)).collect()
            }
            // Of numbers of 16 bits, `pmaddwd`, the high halves of the ones
            // without their signs (`ryvex_codegen::pairs::product`).
            Inst::Bin(BinOp::Mul, a, b, _) if self.p.widths.short.contains(&v) => {
                let (a, b) = (self.get(a, bits), self.get(b, bits));
                let of = |(a, b)| {
                    let low = self.constant(Lane::I32, 0xffff);
                    let a = self.vbin(BinOp::And, a, low);
                    let (a, b) = (self.half(a, false, true), self.half(b, false, true));
                    self.vbin(BinOp::Mul, a, b)
                };
                a.into_iter().zip(b).map(of).collect()
            }
            Inst::Bin(BinOp::Mul, a, b, _)
                if l == Lane::I32
                    && self.p.widths.vectors == Vectors::Sse2
                    && let Some((x, k)) =
                        int_const(self.f, b).map(|k| (a, k)).or(int_const(self.f, a).map(|k| (b, k)))
                    && let Some((op, up, low)) = shifts(k) =>
            {
                let at = std::mem::replace(&mut self.at, self.start);
                let (up, low) = (self.int(Type::I32, up as u64), self.int(Type::I32, low as u64));
                self.at = at;
                self.get(x, bits)
                    .into_iter()
                    .map(|x| {
                        let y = if int_const(self.f, low) == Some(0) { x } else { self.vbin(BinOp::Shl, x, low) };
                        let x = self.vbin(BinOp::Shl, x, up);
                        self.vbin(op, x, y)
                    })
                    .collect()
            }
            Inst::Bin(op, a, b, _) => {
                let (a, b) = (self.get(a, bits), self.get(b, bits));
                a.into_iter().zip(b).map(|(x, y)| self.vbin(op, x, y)).collect()
            }
            Inst::Unary(UnOp::Neg, a) => {
                let zero = self.constant(l, 0);
                self.get(a, bits).into_iter().map(|x| self.vbin(BinOp::Sub, zero, x)).collect()
            }
            Inst::Unary(UnOp::Not, a) => {
                let ones = self.constant(l, u64::MAX);
                self.get(a, bits).into_iter().map(|x| self.vbin(BinOp::Xor, x, ones)).collect()
            }
            Inst::Unary(UnOp::FNeg, a) => {
                let sign = self.constant(l.int(), 1 << (l.bits() - 1));
                self.get(a, bits)
                    .into_iter()
                    .map(|x| {
                        let x = self.lanes_of(x, l.int());
                        let x = self.vbin(BinOp::Xor, x, sign);
                        self.lanes_of(x, l)
                    })
                    .collect()
            }
            Inst::Unary(op, a) => self.get(a, bits).into_iter().map(|x| self.put(Inst::Unary(op, x), t)).collect(),
            Inst::Fma(op, a, b, c) => {
                let (a, b, c) = (self.get(a, bits), self.get(b, bits), self.get(c, bits));
                (0..a.len()).map(|i| self.put(Inst::Fma(op, a[i], b[i], c[i]), t)).collect()
            }
            // What is held of an extension is what is held of the number
            // extended.
            Inst::Copy(a) | Inst::Cast(CastOp::Trunc | CastOp::Zext | CastOp::Sext, a) => self.get(a, bits),
            Inst::Cast(CastOp::Bitcast, a) => self.get(a, bits).into_iter().map(|x| self.lanes_of(x, l)).collect(),
            Inst::Cast(CastOp::SIToF, a) => {
                self.get(a, bits).into_iter().map(|x| self.put(Inst::Cast(CastOp::SIToF, x), t)).collect()
            }
            _ => unreachable!("an operation the plan does not have"),
        }
    }

    /// One operation of a reduction on two vectors, or two scalars.
    fn combine(&mut self, kind: Kind, a: Value, b: Value) -> Value {
        let op = match kind {
            Kind::Add => BinOp::Add,
            Kind::And => BinOp::And,
            Kind::Or => BinOp::Or,
            Kind::Xor => BinOp::Xor,
            Kind::Best(c) => {
                let t = self.f.value_type(a);
                if !t.is_vector() {
                    let c = self.icmp(c, a, b);
                    return self.fold(Inst::Select(c, a, b), t);
                }
                let m = self.put(Inst::VIcmp(c, a, b), t);
                return self.choose(m, a, b);
            }
        };
        if self.f.value_type(a).is_vector() { self.vbin(op, a, b) } else { self.bin(op, a, b) }
    }

    /// The value of a reduction after the vector loop, from the vectors of
    /// its last turn.
    fn reduced(&mut self, r: Value, parts: &[Value]) -> Value {
        let all = self.p.reductions[&r].kind;
        let exact = self.p.widths.exact.get(&r).copied();
        let kind = match all {
            Kind::Best(c) if exact == Some(false) => Kind::Best(unsigned(c)),
            kind => kind,
        };
        let mut parts = parts.to_vec();
        while parts.len() > 1 {
            parts = parts.chunks(2).map(|c| self.combine(kind, c[0], c[1])).collect();
        }
        let l = int_lane(self.p.widths.of[&r].0);
        // Each half with the other, down to one lane.
        let mut x = parts[0];
        let mut half = 64;
        while half >= l.bits() {
            let wide = self.lanes_of(x, Lane::I64);
            let y = if half == 64 {
                self.shuffle(wide, wide, |_| 1)
            } else {
                let by = self.int(Type::I32, half as u64);
                self.vbin(BinOp::LShr, wide, by)
            };
            let y = self.lanes_of(y, l);
            x = self.combine(kind, x, y);
            half /= 2;
        }
        let x = self.put(Inst::VExtract(x, 0), l.ty());
        let t = self.f.value_type(r);
        let x = match exact {
            _ if t.bits() < l.bits() => self.resize(x, t),
            Some(true) => self.cast(CastOp::Sext, x, t),
            _ => self.cast(CastOp::Zext, x, t),
        };
        match kind {
            // In every lane from the start.
            Kind::Best(_) if exact.is_none() || self.start_in_lanes(r).is_some() => x,
            _ => self.combine(all, x, self.p.s.incoming(self.f, r).0),
        }
    }
}
