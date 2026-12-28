//! The constants of addresses go to the offsets of the loads and stores:
//! `a[i + 1]` reads 8 bytes after `a + 8 * i`, rather than at `a` and eight
//! times an `i + 1` computed for it, and `a[i]`, `a[i + 1]` and `a[i - 1]`
//! share one address.
//!
//! The constant comes out of the sums, the shifts, the products by constants
//! and the extension of an `int` sum that does not wrap: the computation of
//! the address is made again without it, and the old one goes where nothing
//! else reads it. So a constant only moves when its addition is then read
//! nowhere, or when what the address makes of it is there already without
//! the constant: the program never computes more than before.
//!
//! It runs once the loops have their shape ([`crate::lsr`] and
//! [`crate::widen`] read the variables of the loops in these sums), for
//! pointers of 64 bits: in 32 bits, WebAssembly does not wrap the sum of an
//! address and its offset.

use crate::util::Replacements;
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, CastOp, Function, Inst, Type, Value, Wrap};
use std::collections::HashMap;

/// The offsets that the loads and the stores of every target have room for.
const NEAR: std::ops::RangeInclusive<i64> = -256..=2047;

/// A computation of an address, to find one already made: the constants by
/// their values, the operands of a sum in the order of their numbers.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Cast(CastOp, Value, Type),
    Op(BinOp, Value, Value, Type),
    By(BinOp, Value, u64, Type),
}

/// Where a value is computed: the block, and the place there (what is made
/// before the instruction `n` has the place `2 n`, the instruction `2 n + 1`).
type Place = (Block, usize);

/// What the values are without their constant.
struct Parts {
    /// The constant that comes out of each value, 0 for none.
    k: Vec<i64>,
    /// The sums whose constant stays.
    stays: Vec<bool>,
}

fn wide(t: Option<Type>) -> bool {
    matches!(t, Some(Type::I64 | Type::Ptr))
}

fn known(f: &Function, v: Value) -> Option<u64> {
    match *f.inst(v) {
        Inst::Iconst(k) => Some(k),
        _ => None,
    }
}

/// A sum with a constant: the other operand, and what is added.
fn sum(f: &Function, v: Value) -> Option<(Value, i64)> {
    let t = f.ty(v)?;
    match *f.inst(v) {
        Inst::Bin(BinOp::Add, x, k, _) if known(f, x).is_none() => Some((x, t.sext(known(f, k)?))),
        Inst::Bin(BinOp::Sub, x, k, _) if known(f, x).is_none() => Some((x, t.sext(known(f, k)?).checked_neg()?)),
        _ => None,
    }
}

/// The sum of an `int` that does not wrap, which its extension takes the
/// constant from.
fn int_sum(f: &Function, v: Value) -> Option<(Value, i64)> {
    match *f.inst(v) {
        Inst::Bin(.., w) if f.ty(v) == Some(Type::I32) && w.nsw() => sum(f, v),
        _ => None,
    }
}

impl Parts {
    /// The constant that comes out of `v`, with those of its operands known.
    fn constant(&self, f: &Function, v: Value) -> i64 {
        if self.stays[v.index()] {
            return 0;
        }
        if let Some((_, k)) = int_sum(f, v) {
            return k;
        }
        if !wide(f.ty(v)) {
            return 0;
        }
        let k = |x: Value| self.k[x.index()];
        match *f.inst(v) {
            Inst::Cast(CastOp::Bitcast, x) if wide(f.ty(x)) => k(x),
            Inst::Cast(CastOp::Sext, x) if int_sum(f, x).is_some() => k(x),
            Inst::Bin(BinOp::Add | BinOp::Sub, x, ..) if let Some((_, by)) = sum(f, v) => k(x).wrapping_add(by),
            Inst::Bin(BinOp::Add, x, y, _) => k(x).wrapping_add(k(y)),
            Inst::Bin(BinOp::Sub, x, y, _) => k(x).wrapping_sub(k(y)),
            Inst::Bin(BinOp::Shl, x, by, _) => match known(f, by) {
                Some(by @ 0..64) => k(x).wrapping_shl(by as u32),
                _ => 0,
            },
            Inst::Bin(BinOp::Mul, x, by, _) => known(f, by).map_or(0, |by| k(x).wrapping_mul(by as i64)),
            _ => 0,
        }
    }

    /// `v` without its constant: a value, or what computes it from the
    /// values that `rest` gives for its operands without theirs.
    fn rest(&self, f: &Function, v: Value, rest: &dyn Fn(Value) -> Option<Value>) -> Option<Result<Value, Inst>> {
        let of = |x: Value| if self.k[x.index()] == 0 { Some(x) } else { rest(x) };
        if let Some((x, _)) = sum(f, v) {
            return of(x).map(Ok);
        }
        Some(Err(match *f.inst(v) {
            // The sum of an `int` gives what it adds the constant to.
            Inst::Cast(op, x) => Inst::Cast(op, of(x)?),
            Inst::Bin(op @ (BinOp::Shl | BinOp::Mul), x, by, _) => Inst::Bin(op, of(x)?, by, Wrap::NONE),
            Inst::Bin(op, x, y, _) => Inst::Bin(op, of(x)?, of(y)?, Wrap::NONE),
            _ => return None,
        }))
    }
}

fn key(f: &Function, inst: &Inst, t: Type) -> Option<Key> {
    match *inst {
        Inst::Cast(op @ (CastOp::Bitcast | CastOp::Sext), x) => Some(Key::Cast(op, x, t)),
        Inst::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::Shl | BinOp::Mul), x, y, _) => Some(match (f.inst(y), op) {
            (&Inst::Iconst(k), _) => Key::By(op, x, k, t),
            (_, BinOp::Add | BinOp::Mul) if x > y => Key::Op(op, y, x, t),
            _ => Key::Op(op, x, y, t),
        }),
        _ => None,
    }
}

/// The computations made, and where.
struct Made {
    at: HashMap<Key, Vec<(Place, Value)>>,
    dom: DomTree,
}

impl Made {
    fn new(f: &Function, cfg: &Cfg) -> Made {
        let mut at: HashMap<Key, Vec<(Place, Value)>> = HashMap::new();
        for &b in &cfg.rpo {
            for (i, &v) in f.block(b).insts.iter().enumerate() {
                if let Some(k) = f.ty(v).and_then(|t| key(f, f.inst(v), t)) {
                    at.entry(k).or_default().push(((b, 2 * i + 1), v));
                }
            }
        }
        Made { at, dom: DomTree::new(cfg) }
    }

    /// One like `inst` whose result is there at `place`: of the block for
    /// what a load or a store may compute itself (a sum, a shift), which it
    /// does only where nothing else reads it.
    fn find(&self, f: &Function, inst: &Inst, t: Type, (b, n): Place) -> Option<Value> {
        let all = self.at.get(&key(f, inst, t)?)?;
        let far = matches!(inst, Inst::Cast(CastOp::Sext, _) | Inst::Bin(BinOp::Mul, ..));
        all.iter().find(|((c, m), _)| if *c == b { *m < n } else { far && self.dom.dominates(*c, b) }).map(|p| p.1)
    }
}

/// The address of a load or a store, and its offset.
fn access(f: &Function, v: Value) -> Option<(Value, i32)> {
    match *f.inst(v) {
        Inst::Load(a, off) => Some((a, off)),
        Inst::Store(x, a, off) if x != a => Some((a, off)),
        _ => None,
    }
}

/// Rounds of the choice of the constants that move, at most.
const ROUNDS: usize = 10;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let n = f.insts.len();
    let insts = |f: &Function| -> Vec<Value> { cfg.rpo.iter().flat_map(|&b| &f.block(b).insts).copied().collect() };
    let all = insts(f);
    if !all.iter().any(|&v| sum(f, v).is_some()) {
        return false;
    }
    let mut parts = Parts { k: vec![0; n], stays: vec![false; n] };
    let mut made: Option<Made> = None;
    let mut rounds = 0;
    let Choice { taken, needed, .. } = loop {
        all.iter().for_each(|&v| parts.k[v.index()] = parts.constant(f, v));
        let choice = Choice::new(f, &cfg, &all, &parts);
        if !choice.taken.contains(&true) || rounds == ROUNDS {
            return false;
        }
        rounds += 1;
        if !choice.keep(f, &cfg, &mut parts, made.get_or_insert_with(|| Made::new(f, &cfg))) {
            break choice;
        }
    };
    let mut made = made.expect("made by the choice");
    let mut rest: Vec<Option<Value>> = vec![None; n];
    let mut same = Replacements::new(f);
    for &b in &cfg.rpo {
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut insts = Vec::with_capacity(old.len());
        for (i, v) in old.into_iter().enumerate() {
            if needed[v.index()] {
                let (place, t) = ((b, 2 * i), f.value_type(v));
                rest[v.index()] = match parts.rest(f, v, &|x| rest[x.index()]) {
                    Some(Ok(x)) => Some(x),
                    Some(Err(inst)) => Some(match made.find(f, &inst, t, place) {
                        // (Its result is read where its promise may not be
                        // kept.)
                        Some(x) => {
                            if let Inst::Bin(.., w) = f.inst_mut(x) {
                                *w = Wrap::NONE;
                            }
                            x
                        }
                        None => {
                            let k = key(f, &inst, t);
                            let x = f.add_inst(inst, Some(t));
                            made.at.entry(k.expect("of an address")).or_default().push((place, x));
                            insts.push(x);
                            x
                        }
                    }),
                    None => unreachable!("a value with a constant"),
                };
            } else if let Some(t) = f.ty(v)
                && let Some(x) = made.find(f, f.inst(v), t, (b, 2 * i))
                && x.index() >= n
            {
                // One of the program, after the one made for an address.
                same.set(v, x);
            }
            if taken[v.index()]
                && let Inst::Load(a, off) | Inst::Store(_, a, off) = f.inst_mut(v)
            {
                *off += parts.k[a.index()] as i32;
                *a = rest[a.index()].expect("an address without its constant");
            }
            insts.push(v);
        }
        f.block_mut(b).insts = insts;
    }
    same.apply(f);
    crate::dce::run(f);
    true
}

/// The accesses whose offset takes a constant, and what they need.
struct Choice {
    taken: Vec<bool>,
    /// The values that they need without their constant.
    needed: Vec<bool>,
    /// The values that only such accesses read, as their address, and the
    /// computations of these addresses that nothing else reads.
    only: Vec<bool>,
}

impl Choice {
    fn new(f: &Function, cfg: &Cfg, all: &[Value], parts: &Parts) -> Choice {
        let n = f.insts.len();
        let (mut taken, mut only, mut needed) = (vec![false; n], vec![true; n], vec![false; n]);
        for x in cfg.rpo.iter().filter_map(|&b| f.block(b).term.arg()) {
            only[x.index()] = false;
        }
        for &v in all {
            if let phi @ Inst::Phi(_) = f.inst(v) {
                phi.for_each_arg(|x| only[x.index()] = false);
            }
        }
        // (Every other reader of a value comes after it.)
        for &v in all.iter().rev() {
            let inst = f.inst(v);
            if let Some((a, off)) = access(f, v)
                && parts.k[a.index()] != 0
                && NEAR.contains(&parts.k[a.index()].saturating_add(i64::from(off)))
            {
                taken[v.index()] = true;
                needed[a.index()] = true;
                if let Inst::Store(x, ..) = *inst {
                    only[x.index()] = false;
                }
                continue;
            }
            if needed[v.index()] {
                inst.for_each_arg(|x| needed[x.index()] |= parts.k[x.index()] != 0);
            }
            if !(needed[v.index()] && only[v.index()] || inst.is_debug()) {
                inst.for_each_arg(|x| only[x.index()] = false);
            }
        }
        Choice { taken, needed, only }
    }

    /// Marks the constants that stay where they are: those whose sum is
    /// computed anyway, for what else reads it, unless what the addresses
    /// make of it is there without the constant; and those of what would be
    /// computed twice. Returns whether there are some.
    fn keep(&self, f: &Function, cfg: &Cfg, parts: &mut Parts, made: &Made) -> bool {
        let only = |v: Value| self.only[v.index()];
        let mut there: Vec<Option<Value>> = vec![None; f.insts.len()];
        let mut stay = vec![];
        for &b in &cfg.rpo {
            for (i, &v) in f.block(b).insts.iter().enumerate() {
                if self.taken[v.index()] {
                    // A sum alone is as good an address as what it adds
                    // to: the backends find the offset by themselves, and
                    // which of the two waits in a register is all that
                    // would change.
                    let (mut a, _) = access(f, v).expect("an access");
                    while let Inst::Cast(CastOp::Bitcast, x) = *f.inst(a) {
                        a = x;
                    }
                    if sum(f, a).is_some_and(|(x, _)| !only(a) || parts.k[x.index()] == 0) {
                        stay.push(a);
                    }
                }
                if !self.needed[v.index()] {
                    continue;
                }
                let place = (b, 2 * i);
                there[v.index()] = match parts.rest(f, v, &|x| there[x.index()]) {
                    Some(Ok(x)) => Some(x),
                    Some(Err(inst)) => made.find(f, &inst, f.value_type(v), place),
                    None => None,
                };
                if there[v.index()].is_none() && sum(f, v).is_none() {
                    if !only(v) {
                        stay.push(v);
                    }
                    f.inst(v).for_each_arg(|x| {
                        if self.needed[x.index()] && !only(x) && sum(f, x).is_some() {
                            stay.push(x);
                        }
                    });
                }
            }
        }
        stay.iter().for_each(|v| parts.stays[v.index()] = true);
        !stay.is_empty()
    }
}
