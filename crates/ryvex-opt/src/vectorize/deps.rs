//! The accesses of a loop, and which of them may meet.
//!
//! See the documentation of [`super`]: the vector loop makes an access `X`
//! of a turn `k` before an access `Y`, after `X` in the body, of a turn `j`
//! before `k`, for the turns of one turn of the vector loop. Nothing else
//! changes places. Where both go down through the memory, all is the same
//! with the addresses in the other order; where one goes up and the other
//! down, or one passes over more bytes than the other at each turn, they
//! must share no byte in all the turns.
//!
//! An address may pass over two elements at each turn ([`Half`]). The two
//! stores of a pair are made together, where the second is: the first one
//! then comes after the accesses between them, those of its own turn too.

use super::{Steps, lane_type};
use crate::alias::Analysis;
use crate::util::int_const;
use ryvex_ir::{BinOp, CastOp, Function, Inst, Type, TypeTag, Value};

/// The pairs of accesses compared before the loop, at most.
const MAX_CHECKS: usize = 6;

/// An address on the first turn: a sum of values times constants, and a
/// constant, modulo 2^64.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Sum {
    terms: Vec<(Value, u64)>,
    konst: u64,
}

impl Sum {
    fn add(mut self, o: Sum, times: u64) -> Sum {
        for (v, k) in o.terms {
            let k = k.wrapping_mul(times);
            match self.terms.iter_mut().find(|t| t.0 == v) {
                Some(t) => t.1 = t.1.wrapping_add(k),
                None => self.terms.push((v, k)),
            }
        }
        self.terms.retain(|t| t.1 != 0);
        self.konst = self.konst.wrapping_add(o.konst.wrapping_mul(times));
        self
    }

    /// The address so many bytes before.
    pub(super) fn lower(&mut self, bytes: u32) {
        self.konst = self.konst.wrapping_sub(bytes as u64);
    }

    /// `self - o` when it is a constant.
    pub(super) fn minus(&self, o: &Sum) -> Option<i64> {
        let same = self.terms.len() == o.terms.len() && self.terms.iter().all(|t| o.terms.contains(t));
        same.then_some(self.konst.wrapping_sub(o.konst) as i64)
    }
}

pub(super) struct Access {
    pub inst: Value,
    pub store: bool,
    pub addr: Value,
    pub offset: i32,
    /// The bytes of an element.
    pub bytes: u32,
    /// How much the address grows at each turn, or lessens when it goes
    /// `down`: the bytes of an element, or of two.
    pub step: u32,
    pub down: bool,
    pub first: Sum,
    /// The element of two it is, when the address passes over two of them.
    pub half: Option<Half>,
    /// Where it is in the body.
    at: usize,
    tag: TypeTag,
}

/// One element of the two that the address of an access passes over at each
/// turn. The vectors take both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Half {
    /// Whether it is the one at the higher address.
    pub high: bool,
    /// The access of the other one. Without one, the bytes of the other are
    /// only between two elements the loop reads: on the last turn it reads
    /// nothing past them.
    pub other: Option<Value>,
}

/// The bytes an access touches at each turn, or those of the two that share
/// the elements of a turn.
#[derive(Clone, Copy, Debug)]
pub(super) struct Span {
    pub addr: Value,
    pub offset: i64,
    pub bytes: u32,
    /// How much its address grows at each turn.
    pub step: i64,
}

impl Access {
    /// How much the address grows at each turn.
    pub(super) fn grows(&self) -> i64 {
        if self.down { -(self.step as i64) } else { self.step as i64 }
    }

    /// The bytes of the element before the one it touches that the vectors
    /// take with it.
    pub(super) fn before(&self) -> u32 {
        if self.half.is_some_and(|h| h.high) { self.bytes } else { 0 }
    }

    /// What it touches, with the other element where the loop does.
    fn span(&self, both: bool) -> (Span, Sum) {
        let both = both && self.half.is_some_and(|h| h.other.is_some());
        let (before, bytes) = if both { (self.before(), 2 * self.bytes) } else { (0, self.bytes) };
        let mut first = self.first.clone();
        first.lower(before);
        (Span { addr: self.addr, offset: self.offset as i64 - before as i64, bytes, step: self.grows() }, first)
    }
}

/// Two accesses to compare before the loop.
#[derive(Clone, Copy, Debug)]
pub(super) struct Check {
    pub x: Span,
    pub y: Span,
    /// The turns `k` of `x` that a turn `j` of `y` must not meet, of those of
    /// one turn of the vector loop: from `j` on, or from the one after. All
    /// the turns when their addresses do not grow alike.
    pub same_turn: bool,
}

impl Check {
    /// Whether the addresses grow alike: one comparison is enough.
    pub(super) fn near(&self) -> bool {
        self.x.step == self.y.step
    }

    /// The instructions it takes, about.
    pub(super) fn cost(&self) -> u64 {
        if self.near() { 5 } else { 9 + 2 * (self.x.step < 0) as u64 + 2 * (self.y.step < 0) as u64 }
    }
}

pub(super) struct Deps {
    /// In the order the vector loop makes them.
    pub accesses: Vec<Access>,
    pub checks: Vec<Check>,
    /// Whether the lanes of the vectors hold the turns from the last to the
    /// first, as the memory does where most accesses go down.
    pub down: bool,
}

const CLOSE: &str = "a turn reads or writes what a turn close to it writes";

impl Deps {
    /// Whether the lanes of the vectors hold the turns in the other order
    /// than the memory does for this access: they are turned over.
    pub(super) fn turned(&self, a: &Access) -> bool {
        a.down != self.down
    }

    pub(super) fn access(&self, inst: Value) -> &Access {
        self.accesses.iter().find(|a| a.inst == inst).expect("an access")
    }

    /// Whether an access reads bytes the loop does not read after its last
    /// element: the last turn is left to the loop as it was.
    pub(super) fn past(&self) -> bool {
        self.accesses.iter().any(|a| a.half.is_some_and(|h| h.other.is_none()))
    }

    pub(super) fn of(st: &Steps) -> Result<Deps, &'static str> {
        let f = st.f;
        let mut accesses = vec![];
        // The bytes a turn accesses going up, and going down.
        let mut ways = [0, 0];
        for &v in &st.s.body {
            let (addr, offset, t, store) = match *f.inst(v) {
                Inst::Load(a, o) => (a, o, f.value_type(v), false),
                Inst::Store(x, a, o) => (a, o, f.value_type(x), true),
                _ => continue,
            };
            let bytes = lane_type(t).ok_or("an access of a vector")?.bytes();
            let (step, down) = match st.signed(addr) {
                Some(k) if [1, 2].contains(&(k.unsigned_abs() / bytes as u64)) && k % bytes as i64 == 0 => {
                    (k.unsigned_abs() as u32, k < 0)
                }
                _ => return Err("an access that does not go from an element to the next"),
            };
            ways[down as usize] += bytes;
            let mut first = sum(st, addr, 12);
            first.konst = first.konst.wrapping_add(offset as i64 as u64);
            let at = accesses.len();
            let a = Access { inst: v, store, addr, offset, bytes, step, down, first, half: None, at, tag: f.tag(v) };
            accesses.push(a);
        }
        pair(&mut accesses)?;
        Ok(Deps { accesses, checks: vec![], down: ways[1] > ways[0] })
    }

    /// Decides which pairs may meet, for a vector loop of `lanes`.
    pub(super) fn solve(&mut self, f: &Function, lanes: u32) -> Result<(), &'static str> {
        let mut an: Option<Analysis> = None;
        let mut checks: Vec<(Check, Sum, Sum)> = vec![];
        for (i, x) in self.accesses.iter().enumerate() {
            for y in &self.accesses[i + 1..] {
                if !x.store && !y.store {
                    continue;
                }
                // The access of `x` moves before one of `y` made earlier: a
                // load before a store, or a store. In the same turn too when
                // `y` is a store that waits for the other of its pair.
                let moved = y.at < x.at;
                let apart = if y.store && !x.store { !x.tag.may_alias(y.tag) } else { x.tag.other_member(y.tag) };
                let alike = x.grows() == y.grows();
                if let Some(d) = y.first.minus(&x.first) {
                    if alike {
                        let meet = |k: i64| {
                            let d = d as i128 - (k * x.grows()) as i128;
                            d < x.bytes as i128 && d > -(y.bytes as i128)
                        };
                        if (!moved as i64..lanes as i64).any(meet) {
                            return Err(CLOSE);
                        }
                        continue;
                    }
                    if x.down == y.down && x.step == x.bytes && y.step == y.bytes {
                        return Err(CLOSE);
                    }
                    // By all their bytes.
                } else {
                    if apart {
                        continue;
                    }
                    let an = an.get_or_insert_with(|| Analysis::new(f));
                    if !an.may_meet(&an.address(x.addr), &an.address(y.addr)) {
                        continue;
                    }
                }
                let mut check = |both: bool, same_turn: bool| {
                    let ((x, a), (y, b)) = (x.span(both), y.span(both));
                    checks.push((Check { x, y, same_turn }, a, b));
                };
                check(true, false);
                // Where the pairs start at the same place, each element of
                // one meets its own of the other alone.
                if moved && alike {
                    check(false, true);
                }
            }
        }
        // Two accesses of the same place are compared once.
        let mut seen: Vec<(Check, Sum, Sum)> = vec![];
        for (c, a, b) in checks {
            let same = |x: &Span, y: &Span| x.bytes == y.bytes && x.step == y.step;
            let known = seen.iter().any(|(d, p, q)| {
                let one = same(&c.x, &d.x) && same(&c.y, &d.y) && (p, q) == (&a, &b) && c.same_turn == d.same_turn;
                one || !c.near() && same(&c.x, &d.y) && same(&c.y, &d.x) && (q, p) == (&a, &b)
            });
            if !known {
                seen.push((c, a, b));
            }
        }
        self.checks = seen.into_iter().map(|c| c.0).collect();
        if self.checks.len() > MAX_CHECKS {
            return Err("too many accesses that may meet");
        }
        Ok(())
    }
}

/// Finds, for the accesses that pass over two elements at each turn, the one
/// of the other element. A store waits for the other, which the vectors
/// write with it.
fn pair(accesses: &mut Vec<Access>) -> Result<(), &'static str> {
    // How far `b` is above `a`, when they go together.
    let above = |a: &Access, b: &Access| {
        let alike = a.store == b.store && a.bytes == b.bytes && a.grows() == b.grows();
        if alike { b.first.minus(&a.first) } else { None }
    };
    for i in 0..accesses.len() {
        let a = &accesses[i];
        if a.step == a.bytes || a.half.is_some() {
            continue;
        }
        let bytes = a.bytes as i64;
        // The element after it, or the one before.
        let find = |d: i64| accesses.iter().position(|b| above(a, b) == Some(d) && (!b.store || b.half.is_none()));
        let (high, other) = match (find(bytes), find(-bytes)) {
            (Some(j), _) => (false, Some(j)),
            (_, Some(j)) => (true, Some(j)),
            // Alone: what is between two of them is read, and nothing
            // before the first nor after the last.
            _ => (a.down, None),
        };
        if a.store {
            let j = other.ok_or("a store of one element of two")?;
            let (x, y) = (accesses[i].inst, accesses[j].inst);
            accesses[i].half = Some(Half { high, other: Some(y) });
            accesses[j].half = Some(Half { high: !high, other: Some(x) });
        } else {
            let (x, y) = (accesses[i].inst, other.map(|j| accesses[j].inst));
            accesses[i].half = Some(Half { high, other: y });
            if let Some(j) = other {
                accesses[j].half.get_or_insert(Half { high: !high, other: Some(x) });
            }
        }
    }
    // The stores that wait, next to those they wait for.
    for at in 0..accesses.len() {
        let i = accesses.iter().position(|a| a.at == at).expect("one of each");
        if let (true, Some(Half { other: Some(other), .. })) = (accesses[i].store, accesses[i].half) {
            let j = accesses.iter().position(|a| a.inst == other).expect("the other");
            if accesses[j].at > at {
                let a = accesses.remove(i);
                accesses.insert(j - 1, a);
            }
        }
    }
    Ok(())
}

/// The sum a value of 64 bits is on the first turn; a value that is none is
/// a term of its own (an extension of a counter: that of its start).
fn sum(st: &Steps, v: Value, depth: u32) -> Sum {
    let f = st.f;
    let one = || Sum { terms: vec![(v, 1)], konst: 0 };
    let wide = |x: Value| matches!(f.ty(x), Some(Type::I64 | Type::Ptr));
    if depth == 0 || !wide(v) {
        return one();
    }
    if let Some(k) = int_const(f, v) {
        return Sum { terms: vec![], konst: k };
    }
    if st.counters.contains_key(&v) {
        return sum(st, st.s.incoming(f, v).0, depth - 1);
    }
    let of = |x: Value| sum(st, x, depth - 1);
    match *f.inst(v) {
        Inst::Copy(a) => of(a),
        Inst::Cast(CastOp::Bitcast, a) if wide(a) => of(a),
        Inst::Bin(BinOp::Add, a, b, _) => of(a).add(of(b), 1),
        Inst::Bin(BinOp::Sub, a, b, _) => of(a).add(of(b), u64::MAX),
        Inst::Bin(BinOp::Shl, a, b, _) => match int_const(f, b) {
            Some(k) => Sum::default().add(of(a), 1 << (k % 64)),
            None => one(),
        },
        Inst::Bin(BinOp::Mul, a, b, _) => match (int_const(f, a), int_const(f, b)) {
            (_, Some(k)) => Sum::default().add(of(a), k),
            (Some(k), _) => Sum::default().add(of(b), k),
            _ => one(),
        },
        _ => one(),
    }
}
