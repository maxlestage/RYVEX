//! The accesses of a loop, and which of them may meet.
//!
//! See the documentation of [`super`]: the vector loop makes an access `X`
//! of a turn `k` before an access `Y`, after `X` in the body, of a turn `j`
//! before `k`, for the turns of one turn of the vector loop. Nothing else
//! changes places. Where both go down through the memory, all is the same
//! with the addresses in the other order; where one goes up and the other
//! down, they must share no byte in all the turns.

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
    /// The bytes of an element, by which the address grows at each turn, or
    /// lessens when it goes `down`.
    pub bytes: u32,
    pub down: bool,
    pub first: Sum,
    tag: TypeTag,
}

impl Access {
    /// How much the address grows at each turn.
    fn step(&self) -> i32 {
        if self.down { -(self.bytes as i32) } else { self.bytes as i32 }
    }
}

pub(super) struct Deps {
    /// In the order they are made.
    pub accesses: Vec<Access>,
    /// The pairs `(X, Y)` to compare before the loop, by their numbers.
    pub checks: Vec<(usize, usize)>,
    /// Whether the lanes of the vectors hold the turns from the last to the
    /// first, as the memory does where most accesses go down.
    pub down: bool,
}

impl Deps {
    /// Whether the lanes of the vectors hold the turns in the other order
    /// than the memory does for this access: they are turned over.
    pub(super) fn turned(&self, a: &Access) -> bool {
        a.down != self.down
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
            let down = match st.signed(addr) {
                Some(k) if k == bytes as i64 => false,
                Some(k) if k == -(bytes as i64) => true,
                _ => return Err("an access that does not go from an element to the next"),
            };
            ways[down as usize] += bytes;
            let mut first = sum(st, addr, 12);
            first.konst = first.konst.wrapping_add(offset as i64 as u64);
            accesses.push(Access { inst: v, store, addr, offset, bytes, down, first, tag: f.tag(v) });
        }
        Ok(Deps { accesses, checks: vec![], down: ways[1] > ways[0] })
    }

    /// Decides which pairs may meet, for a vector loop of `lanes`.
    pub(super) fn solve(&mut self, f: &Function, lanes: u32) -> Result<(), &'static str> {
        let mut an: Option<Analysis> = None;
        for (i, x) in self.accesses.iter().enumerate() {
            for (j, y) in self.accesses.iter().enumerate().skip(i + 1) {
                if !x.store && !y.store {
                    continue;
                }
                // The access of `x` moves before one of `y` made earlier: a
                // load before a store, or a store.
                let apart = if y.store && !x.store { !x.tag.may_alias(y.tag) } else { x.tag.other_member(y.tag) };
                if let Some(d) = y.first.minus(&x.first) {
                    // Towards one another: by all their bytes.
                    if x.down != y.down {
                        self.checks.push((i, j));
                        continue;
                    }
                    let d = if x.down { -d } else { d };
                    if x.bytes != y.bytes || (1..(lanes * x.bytes) as i64).contains(&d) {
                        return Err("a turn reads or writes what a turn close to it writes");
                    }
                    continue;
                }
                if apart {
                    continue;
                }
                let an = an.get_or_insert_with(|| Analysis::new(f));
                if !an.may_meet(&an.address(x.addr), &an.address(y.addr)) {
                    continue;
                }
                self.checks.push((i, j));
            }
        }
        // Two accesses of the same place are compared once.
        let mut seen: Vec<(&Sum, &Sum, i32, i32)> = vec![];
        let all = &self.accesses;
        self.checks.retain(|&(i, j)| {
            let key = (&all[i].first, &all[j].first, all[i].step(), all[j].step());
            let new = !seen.contains(&key);
            if new {
                seen.push(key);
            }
            new
        });
        if self.checks.len() > MAX_CHECKS {
            return Err("too many accesses that may meet");
        }
        Ok(())
    }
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
