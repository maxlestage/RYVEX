//! Copies between slots: a value built in one place and moved to another.
//!
//! A front-end gives each variable and each temporary a slot of its own. A
//! value of more than a few words that is moved (`let h = make();` in Rust,
//! the structure a call of C returns) is written in one, copied whole into
//! another (or into a member of a larger one) by `memcpy`, and the first is
//! not used again. When the bytes of the two are never both of use, they are
//! made the same bytes, and the copy goes. What is left is one slot, that
//! [`crate::sroa`] splits if its address goes nowhere. LLVM does the same
//! (the stack moves of `memcpyopt`).
//!
//! A byte of a slot is live where it may be read later before it is written
//! again. The two may share their bytes if, wherever one is written, the same
//! byte of the other is not live, but by the copies between them, which give
//! both the same contents. A call that is given the address of a slot, or any
//! call once the address escaped ([`crate::alias`]), reads and writes it all.
//! Two addresses that were not equal become so: the pass leaves alone those
//! that the function compares, and two that others may. It leaves alone too
//! a slot that is worked on, read and written member by member, whose members
//! will be registers, beside one that must stay in memory: a copy costs less
//! than each of these accesses.

use crate::alias::{Analysis, Pts, Root};
use crate::util::{Replacements, int_const, remove_marked};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, Function, Inst, Term, Type, TypeTag, Value};

/// The parts a slot is cut in, each live or not: single bytes for one of at
/// most this many.
const PARTS: u64 = 128;
/// Copies looked at, at most, in one run: each costs a look at the whole
/// function.
const MAX_LOOKED: usize = 100;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    let mut known: Option<(Analysis, Cfg)> = None;
    let mut looked = 0;
    let (mut b, mut i) = (0, 0);
    while b < f.blocks.len() {
        let Some(&v) = f.blocks[b].insts.get(i) else {
            (b, i) = (b + 1, 0);
            continue;
        };
        i += 1;
        let Some(pair) = Pair::of(f, v) else { continue };
        looked += 1;
        if looked > MAX_LOOKED {
            break;
        }
        let (an, cfg) = known.get_or_insert_with(|| (Analysis::new(f), Cfg::new(f)));
        if !cfg.reachable(Block(b as u32)) || !(Look { f, an, pair }).may_share(cfg) {
            continue;
        }
        share(f, an, pair);
        (changed, known) = (true, None);
        // The copy went, and the entry may have more instructions.
        (b, i) = (0, 0);
    }
    changed
}

/// A call of `memcpy`, `memmove` or `memset`: the address written, that read,
/// and the size.
fn memory_call(f: &Function, v: Value) -> Option<(Value, Option<Value>, Value)> {
    let Inst::Call(name, args, _) = f.inst(v) else { return None };
    let &[to, from, n] = &args[..] else { return None };
    if f.ty(v).is_some_and(|t| t != Type::Ptr) {
        return None;
    }
    match name.as_str() {
        "memcpy" | "memmove" => Some((to, Some(from), n)),
        "memset" => Some((to, None, n)),
        _ => None,
    }
}

/// Two slots, one copied whole from or to `at` in the other.
#[derive(Clone, Copy)]
struct Pair {
    whole: Value,
    other: Value,
    at: u64,
    size: u64,
}

impl Pair {
    /// The slots of the copy `v`, if it is one.
    fn of(f: &Function, v: Value) -> Option<Pair> {
        let (to, Some(from), n) = memory_call(f, v)? else { return None };
        let n = int_const(f, n).filter(|&n| n > 0)?;
        let slot = |a: Value| {
            let (Root::Value(s), k) = Analysis::root(f, a) else { return None };
            let Inst::Slot { size, align } = *f.inst(s) else { return None };
            // Of the entry, where each runs once.
            f.block(f.entry()).insts.contains(&s).then_some((s, k, u64::from(size), u64::from(align)))
        };
        let (to, from) = (slot(to)?, slot(from)?);
        [(to, from), (from, to)].into_iter().find_map(|(x, y)| {
            let at = u64::try_from(y.1).ok()?;
            let fits = x.1 == 0 && x.2 == n && at + n <= y.2 && at % x.3.max(1) == 0;
            (x.0 != y.0 && fits).then_some(Pair { whole: x.0, other: y.0, at, size: n })
        })
    }
}

/// What an instruction does with the parts of a slot: those it may read,
/// those it may write, those it surely writes.
#[derive(Clone, Copy, Default)]
struct Effect {
    reads: u128,
    writes: u128,
    kills: u128,
}

impl Effect {
    const ALL: Effect = Effect { reads: !0, writes: !0, kills: 0 };
}

/// How a slot is accessed.
struct Uses {
    /// Not only member by member: it stays in memory.
    pinned: bool,
    /// Its members are read, and written.
    worked: bool,
}

struct Look<'a> {
    f: &'a Function,
    an: &'a Analysis,
    pair: Pair,
}

impl Look<'_> {
    /// Whether an address of `p` may be one of the slot.
    fn is_of(&self, p: &Pts, slot: Value) -> bool {
        p.is_any() || p.objects().iter().any(|&o| self.object_is(o, slot))
    }

    fn object_is(&self, o: u32, slot: Value) -> bool {
        *self.an.object(o) == crate::alias::Object::Local(slot)
    }

    /// Whether memory that the function does not know may be the slot.
    fn escaped(&self, slot: Value) -> bool {
        let p = self.an.pts(slot);
        p.is_any() || p.objects().iter().any(|&o| self.object_is(o, slot) && self.an.escaped(o))
    }

    /// The parts of the bytes from `at` to `at + n` of the slot, those it
    /// touches and those it covers, counted from the first byte that the two
    /// slots share.
    fn parts(&self, slot: Value, at: i64, n: u64) -> (u128, u128) {
        let start = if slot == self.pair.whole { 0 } else { self.pair.at as i64 };
        let (from, to) = (at - start, at - start + n as i64);
        let (from, to) = (from.clamp(0, self.pair.size as i64) as u64, to.clamp(0, self.pair.size as i64) as u64);
        if from >= to {
            return (0, 0);
        }
        let part = self.pair.size.div_ceil(PARTS);
        let bits = |a: u64, b: u64| if a >= b { 0 } else { (!0u128 >> (128 - (b - a))) << a };
        // The last part may be shorter than the others.
        let covered = if to == self.pair.size { to.div_ceil(part) } else { to / part };
        (bits(from / part, to.div_ceil(part)), bits(from.div_ceil(part), covered))
    }

    /// The parts of the slot that `n` bytes (unknown if `None`) at `addr +
    /// offset` may touch, and those they cover. `out` says whether the
    /// address of the slot may have escaped before.
    fn touched(&self, slot: Value, addr: Value, offset: i64, n: Option<u64>, out: bool) -> (u128, u128) {
        let (root, at) = Analysis::location(self.f, addr, offset);
        if root == Root::Value(slot)
            && let (Some(at), Some(n)) = (at, n)
        {
            return self.parts(slot, at, n);
        }
        if let Root::Value(r) = root
            && r != slot
            && matches!(self.f.inst(r), Inst::Slot { .. })
        {
            return (0, 0);
        }
        let p = self.an.address(addr);
        if self.is_of(&p, slot) || p.is_unknown() && out { (!0, 0) } else { (0, 0) }
    }

    /// Whether `v` is a copy between the two that leaves the same contents
    /// in both.
    fn is_same_copy(&self, v: Value) -> bool {
        let Some((to, Some(from), n)) = memory_call(self.f, v) else { return false };
        let place = |a: Value| {
            let (root, k) = Analysis::root(self.f, a);
            if root == Root::Value(self.pair.whole) {
                Some((true, k))
            } else if root == Root::Value(self.pair.other) {
                Some((false, k - self.pair.at as i64))
            } else {
                None
            }
        };
        int_const(self.f, n) == Some(self.pair.size)
            && matches!((place(to), place(from)), (Some((a, 0)), Some((b, 0))) if a != b)
    }

    /// Whether the instruction gives the address of the slot to a call, or
    /// keeps it: not one that only reads and writes at it.
    fn passes(&self, v: Value, slot: Value) -> bool {
        let f = self.f;
        let given = |x: Value| self.is_of(&self.an.pts(x), slot);
        match f.inst(v) {
            Inst::Store(x, ..) => given(*x),
            Inst::Asm(asm) if asm.is_hint() => false,
            _ if memory_call(f, v).is_some() => false,
            Inst::Asm(_) | Inst::RetExtra(..) | Inst::StackRestore(_) | Inst::Alloca(..) => self.any_arg(v, given),
            inst => inst.is_opaque() && self.any_arg(v, given),
        }
    }

    fn any_arg(&self, v: Value, is: impl Fn(Value) -> bool) -> bool {
        let mut any = false;
        self.f.inst(v).for_each_arg(|a| any |= is(a));
        any
    }

    /// What `v` does with the bytes of the slot that the two share.
    fn effect(&self, v: Value, slot: Value, out: bool) -> Effect {
        let f = self.f;
        match f.inst(v) {
            &Inst::Load(a, o) => {
                let n = f.ty(v).map(|t| u64::from(t.bytes()));
                Effect { reads: self.touched(slot, a, o.into(), n, out).0, ..Effect::default() }
            }
            &Inst::Store(x, a, o) => {
                let n = f.ty(x).map(|t| u64::from(t.bytes()));
                let (writes, kills) = self.touched(slot, a, o.into(), n, out);
                Effect { reads: 0, writes, kills }
            }
            Inst::Asm(asm) if asm.is_hint() => Effect::default(),
            inst if inst.is_opaque() || matches!(inst, Inst::Asm(_)) => {
                if let Some((to, from, n)) = memory_call(f, v) {
                    let n = int_const(f, n);
                    let (writes, kills) = self.touched(slot, to, 0, n, out);
                    let reads = from.map_or(0, |from| self.touched(slot, from, 0, n, out).0);
                    return Effect { reads, writes, kills };
                }
                if out || self.passes(v, slot) { Effect::ALL } else { Effect::default() }
            }
            _ => Effect::default(),
        }
    }

    /// Whether two addresses are compared, one that may be of a slot and one
    /// that is not known to be of the same.
    fn compared(&self) -> bool {
        let f = self.f;
        f.blocks.iter().flat_map(|b| &b.insts).any(|&v| {
            let Inst::Icmp(_, a, b) = *f.inst(v) else { return false };
            let (a, b) = (self.an.pts(a), self.an.pts(b));
            let none = |p: &Pts| p.objects().is_empty() && !p.is_unknown() && !p.is_any();
            [self.pair.whole, self.pair.other].into_iter().any(|slot| {
                let alone = |p: &Pts| !p.is_unknown() && !p.is_any() && p.objects().len() == 1;
                (self.is_of(&a, slot) || self.is_of(&b, slot)) && !none(&a) && !none(&b) && !(a == b && alone(&a))
            })
        })
    }

    /// Whether the two may be the same bytes.
    fn may_share(&self, cfg: &Cfg) -> bool {
        let f = self.f;
        let slots = [self.pair.whole, self.pair.other];
        // The address of one that others keep may be compared with that of
        // the other, wherever it goes.
        let [passed, escaped] = [
            slots.map(|s| f.blocks.iter().flat_map(|b| &b.insts).any(|&v| self.passes(v, s))),
            slots.map(|s| self.escapes(s)),
        ];
        if escaped[0] && passed[1] || escaped[1] && passed[0] || self.compared() {
            return false;
        }
        let uses = slots.map(|s| self.uses(s));
        let pinned = [0, 1].map(|k| passed[k] || escaped[k] || uses[k].pinned);
        if pinned[0] != pinned[1] && uses[pinned[0] as usize].worked {
            return false;
        }
        let out = slots.map(|s| self.out(cfg, s));
        // What each block reads before it writes it, and what it writes.
        let n = f.blocks.len();
        let mut effects: Vec<Vec<[Effect; 2]>> = vec![vec![]; n];
        let mut summary = vec![[Effect::default(); 2]; n];
        for &b in &cfg.rpo {
            let mut here = [out[0][b.index()], out[1][b.index()]];
            let ends = matches!(f.block(b).term, Term::Invoke(..));
            for &v in &f.block(b).insts {
                let mut e = [0, 1].map(|k| self.effect(v, slots[k], here[k] == Some(true)));
                // The call that ends the block may not have written all.
                if ends && f.inst(v).is_call() {
                    e.iter_mut().for_each(|e| e.kills = 0);
                }
                // Both at once: a call that reads one and writes the other.
                let any = |e: &Effect| e.reads | e.writes;
                if f.inst(v).is_opaque()
                    && !self.is_same_copy(v)
                    && (e[0].writes & any(&e[1]) != 0 || e[1].writes & any(&e[0]) != 0)
                {
                    return false;
                }
                for k in 0..2 {
                    if self.passes(v, slots[k]) {
                        here[k] = Some(true);
                    }
                }
                effects[b.index()].push(e);
            }
            for e in effects[b.index()].iter().rev() {
                for (s, e) in summary[b.index()].iter_mut().zip(e) {
                    s.reads = s.reads & !e.kills | e.reads;
                    s.kills |= e.kills;
                }
            }
        }
        // The bytes live where each block ends.
        let mut live_in = vec![[0u128; 2]; n];
        let after = |live_in: &[[u128; 2]], b: Block| {
            let mut live = [0u128; 2];
            for s in f.block(b).term.successors() {
                live[0] |= live_in[s.index()][0];
                live[1] |= live_in[s.index()][1];
            }
            live
        };
        loop {
            let mut changed = false;
            for &b in cfg.rpo.iter().rev() {
                let live = after(&live_in, b);
                let s = &summary[b.index()];
                let new = [0, 1].map(|k| live[k] & !s[k].kills | s[k].reads);
                changed |= new != live_in[b.index()];
                live_in[b.index()] = new;
            }
            if !changed {
                break;
            }
        }
        cfg.rpo.iter().all(|&b| {
            let mut live = after(&live_in, b);
            f.block(b).insts.iter().zip(&effects[b.index()]).rev().all(|(&v, e)| {
                let free = e[0].writes & live[1] == 0 && e[1].writes & live[0] == 0 || self.is_same_copy(v);
                live = [0, 1].map(|k| live[k] & !e[k].kills | e[k].reads);
                free
            })
        })
    }

    /// How the slot is accessed, but by the copies between the two.
    fn uses(&self, slot: Value) -> Uses {
        let f = self.f;
        let (mut read, mut written, mut pinned) = (false, false, false);
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            let addr = match *f.inst(v) {
                Inst::Load(a, _) | Inst::Store(_, a, _) => a,
                _ => {
                    pinned |= memory_call(f, v).is_some() && !self.is_same_copy(v) && {
                        let given = |x: Value| self.is_of(&self.an.pts(x), slot);
                        self.any_arg(v, given)
                    };
                    continue;
                }
            };
            match Analysis::location(f, addr, 0) {
                (Root::Value(r), Some(_)) if r == slot => {
                    let load = matches!(f.inst(v), Inst::Load(..));
                    (read, written) = (read | load, written | !load);
                }
                _ => pinned |= self.is_of(&self.an.address(addr), slot),
            }
        }
        Uses { pinned, worked: read && written }
    }

    /// Whether the address of the slot may be kept by others.
    fn escapes(&self, slot: Value) -> bool {
        self.escaped(slot)
            || self.f.blocks.iter().any(|b| match b.term {
                Term::Ret(Some(x)) | Term::Resume(x) => self.is_of(&self.an.pts(x), slot),
                _ => false,
            })
    }

    /// Whether the address of the slot may have been given away where each
    /// block starts; `None` for one that is not reached.
    fn out(&self, cfg: &Cfg, slot: Value) -> Vec<Option<bool>> {
        let f = self.f;
        let mut at = vec![None; f.blocks.len()];
        at[f.entry().index()] = Some(false);
        if !self.escaped(slot) {
            return at.into_iter().map(|_| Some(false)).collect();
        }
        let gives: Vec<bool> = f.blocks.iter().map(|b| b.insts.iter().any(|&v| self.passes(v, slot))).collect();
        loop {
            let mut changed = false;
            for &b in &cfg.rpo {
                let Some(here) = at[b.index()] else { continue };
                let after = here || gives[b.index()];
                for s in f.block(b).term.successors() {
                    let new = Some(after || at[s.index()] == Some(true));
                    changed |= at[s.index()] != new;
                    at[s.index()] = new;
                }
            }
            if !changed {
                return at;
            }
        }
    }
}

/// Makes the first slot of the pair the bytes of the second that it was
/// copied from or to, and removes the copies between them.
fn share(f: &mut Function, an: &Analysis, pair: Pair) {
    let Pair { whole, other, at, .. } = pair;
    let look = Look { f, an, pair };
    let copies: Vec<Value> =
        f.blocks.iter().flat_map(|b| &b.insts).copied().filter(|&v| look.is_same_copy(v)).collect();
    // What the source says of the types of one is not true of the other.
    let accesses: Vec<Value> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .copied()
        .filter(|&v| match *f.inst(v) {
            Inst::Load(a, _) | Inst::Store(_, a, _) => {
                let p = an.address(a);
                look.is_of(&p, whole) || look.is_of(&p, other)
            }
            _ => false,
        })
        .collect();
    for v in accesses {
        f.set_tag(v, TypeTag::NONE);
    }
    let (Inst::Slot { align: a, .. }, Inst::Slot { size, align: b }) = (f.inst(whole).clone(), f.inst(other).clone())
    else {
        unreachable!("two slots")
    };
    *f.inst_mut(other) = Inst::Slot { size, align: a.max(b) };
    let entry = f.entry();
    let insts = &mut f.block_mut(entry).insts;
    let place = insts.iter().position(|&v| v == whole || v == other).expect("the slots are in the entry");
    insts.retain(|&v| v != other && v != whole);
    insts.insert(place, other);
    let mut to = other;
    if at != 0 {
        let k = f.add_inst(Inst::Iconst(at), Some(Type::Ptr));
        to = f.add_inst(Inst::Bin(BinOp::Add, other, k, ryvex_ir::Wrap::NONE), Some(Type::Ptr));
        f.block_mut(entry).insts.splice(place + 1..place + 1, [k, to]);
    }
    let mut replaced = Replacements::new(f);
    replaced.set(whole, to);
    let mut dead = vec![false; f.insts.len()];
    // Where one starts or ends says nothing of both.
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if ryvex_ir::life_mark(f.inst(v)).is_some_and(|(s, _)| s == whole || s == other) {
            dead[v.index()] = true;
        }
    }
    for v in copies {
        // A copy gives the address it wrote.
        let (d, ..) = memory_call(f, v).expect("a copy");
        replaced.set(v, d);
        dead[v.index()] = true;
    }
    replaced.apply(f);
    dead[whole.index()] = true;
    remove_marked(f, &dead);
}
