//! Slots of the frame that are never in use at the same time share their
//! memory.
//!
//! A front-end gives each variable a slot of its own, and the inliner adds
//! those of each call it replaces: a function of Rust has hundreds, of which
//! a few hold something at a given place. The frame gets smaller, and so
//! does the code, whose offsets then take one byte.
//!
//! When a slot is in use is known in two ways:
//! - from the marks that say where its variable starts and ends
//!   ([`ryvex_ir::DEBUG_LIVE_MARK`], [`ryvex_ir::DEBUG_DEAD_MARK`]), made by
//!   the front-ends that know it and by the inliner. A pass may drop such a
//!   mark, or move an access: the marks of a slot are read only when each
//!   use of its address is where they say that it is in use, on every way
//!   there;
//! - from its accesses, when its address goes nowhere: it holds something
//!   from a store to the last load that may read it.
//!
//! It runs once the rest of the optimizer has, but for what works on whole
//! functions of any origin, and removes the marks.

use crate::util::{Replacements, int_const, remove_marked};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, DebugValue, Function, Inst, Life, TypeTag, Value, life_mark};
use std::collections::HashMap;

/// Slots, at most, of a function whose slots are compared, by pairs.
const MOST: usize = 4000;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let shared = share(f);
    // The marks have no reader after this pass.
    let mut marks = vec![false; f.insts.len()];
    let mut any = false;
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if ryvex_ir::is_life_mark(f.inst(v)) {
            marks[v.index()] = true;
            any = true;
        }
    }
    if any {
        remove_marked(f, &marks);
    }
    shared | any
}

/// A set of slots, by number.
#[derive(Clone, PartialEq)]
struct Set(Vec<u64>);

impl Set {
    fn new(n: usize) -> Set {
        Set(vec![0; n.div_ceil(64)])
    }

    fn has(&self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 != 0
    }

    fn add(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64);
    }

    fn remove(&mut self, i: usize) {
        self.0[i / 64] &= !(1 << (i % 64));
    }

    /// Adds those of `other`. Returns whether there were new ones.
    fn join(&mut self, other: &Set) -> bool {
        let mut new = false;
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            new |= b & !*a != 0;
            *a |= b;
        }
        new
    }

    fn each(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(w, &bits)| {
            let mut left = bits;
            std::iter::from_fn(move || {
                (left != 0).then(|| {
                    let i = left.trailing_zeros() as usize;
                    left &= left - 1;
                    w * 64 + i
                })
            })
        })
    }
}

/// What an instruction does to a slot.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    /// Reads it, or more than reading and writing it.
    Uses,
    /// Writes some of it, and reads nothing.
    Writes,
    /// Writes all of it, and reads nothing.
    Fills,
    /// Its variable starts.
    Starts,
    /// Its variable ends.
    Ends,
    /// Its variable has ended on some of the ways there.
    MayEnd,
}

impl Does {
    /// Whether it is a mark, which touches no memory.
    fn mark(self) -> bool {
        matches!(self, Does::Starts | Does::Ends | Does::MayEnd)
    }
}

/// An instruction that does something to slots.
struct Event {
    does: Vec<(usize, Does)>,
}

struct Slots {
    /// The slots, the instructions.
    of: Vec<Value>,
    /// The events of each block, in order.
    events: Vec<Vec<Event>>,
    /// The slots whose address is read by something that may keep it.
    escapes: Set,
    /// The accesses by an address in each slot, and the addresses made of
    /// it.
    accesses: Vec<Vec<Value>>,
}

fn share(f: &mut Function) -> bool {
    let entry = f.entry();
    let slots: Vec<Value> =
        f.block(entry).insts.iter().copied().filter(|&v| matches!(f.inst(v), Inst::Slot { .. })).collect();
    if slots.len() < 2 || slots.len() > MOST {
        return false;
    }
    let cfg = Cfg::new(f);
    let mut all = Slots::new(f, slots);
    all.settle(&cfg);
    let n = all.of.len();
    // The slots whose marks can be read, and those that share nothing.
    let marked = all.marked(f, &cfg);
    let known: Vec<bool> = (0..n).map(|i| marked.has(i) || !all.escapes.has(i)).collect();
    let near = all.together(f, &cfg, &marked, &known);
    // The largest first: the others fit in their memory.
    let sizes: Vec<(u32, u32)> = (all.of.iter())
        .map(|&v| match *f.inst(v) {
            Inst::Slot { size, align } => (size, align),
            _ => unreachable!("a slot"),
        })
        .collect();
    let mut order: Vec<usize> = (0..n).filter(|&i| known[i]).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(sizes[i].0), i));
    let mut groups: Vec<(Vec<usize>, Set)> = vec![];
    for i in order {
        let free = groups.iter_mut().find(|(_, near)| !near.has(i));
        match free {
            Some((members, others)) => {
                members.push(i);
                others.join(&near[i]);
            }
            None => groups.push((vec![i], near[i].clone())),
        }
    }
    groups.retain(|g| g.0.len() > 1);
    if groups.is_empty() {
        return false;
    }
    let mut replaced = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut moved: Vec<Value> = vec![];
    for (members, _) in &groups {
        let first = all.of[members[0]];
        let align = members.iter().map(|&i| sizes[i].1).max().expect("some");
        if let Inst::Slot { align: a, .. } = f.inst_mut(first) {
            *a = align;
        }
        moved.push(first);
        for &i in &members[1..] {
            replaced.set(all.of[i], first);
            dead[all.of[i].index()] = true;
        }
        for &i in members {
            // What the source says of the types of one is not true of the
            // other.
            all.accesses[i].iter().for_each(|&v| f.set_tag(v, TypeTag::NONE));
        }
    }
    // A variable whose slot is shared from what the program reads of it, and
    // not from where it is in scope, is no longer known there.
    let by_reads: Vec<Value> =
        groups.iter().flat_map(|g| &g.0).filter(|&&i| !marked.has(i)).map(|&i| all.of[i]).collect();
    for i in 0..f.insts.len() {
        if let Inst::Debug(var, DebugValue::Addr(a)) = f.insts[i].inst
            && by_reads.contains(&a)
        {
            f.insts[i].inst = Inst::Debug(var, DebugValue::Declared);
        }
    }
    let insts = &mut f.block_mut(entry).insts;
    insts.retain(|v| !moved.contains(v));
    insts.splice(0..0, moved);
    replaced.apply(f);
    remove_marked(f, &dead);
    true
}

/// The slots an address is made of, for each value.
fn roots(f: &Function, slots: &[Value]) -> HashMap<Value, Vec<usize>> {
    let mut of: HashMap<Value, Vec<usize>> = slots.iter().enumerate().map(|(i, &v)| (v, vec![i])).collect();
    let mut readers: HashMap<Value, Vec<Value>> = HashMap::new();
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if made_of(f, v) {
            f.inst(v).for_each_arg(|a| readers.entry(a).or_default().push(v));
        }
    }
    let mut left: Vec<Value> = slots.to_vec();
    while let Some(v) = left.pop() {
        let from = of[&v].clone();
        for &r in readers.get(&v).into_iter().flatten() {
            let to = of.entry(r).or_default();
            let before = to.len();
            to.extend(from.iter().filter(|i| !to.contains(i)).copied().collect::<Vec<_>>());
            if to.len() > before {
                left.push(r);
            }
        }
    }
    of
}

/// Whether a value may be an address made of one that it reads.
fn made_of(f: &Function, v: Value) -> bool {
    match f.inst(v) {
        Inst::Bin(..) | Inst::Unary(..) | Inst::Select(..) | Inst::Phi(_) | Inst::Copy(_) | Inst::Cast(..) => true,
        // Its result is the address it wrote.
        Inst::Call(name, args, _) => writes_first(name, args),
        _ => false,
    }
}

/// Whether what a comparison of `x` and `y`, made of the slots `a` and `b`,
/// says does not depend on where the slots are.
fn apart(f: &Function, a: &[usize], b: &[usize], x: Value, y: Value) -> bool {
    match (a, b) {
        ([], []) => true,
        ([i], [j]) => i == j,
        ([_], []) => int_const(f, y) == Some(0),
        ([], [_]) => int_const(f, x) == Some(0),
        _ => false,
    }
}

fn writes_first(name: &str, args: &[Value]) -> bool {
    matches!(name, "memcpy" | "memmove" | "memset") && args.len() == 3
}

impl Slots {
    fn new(f: &Function, slots: Vec<Value>) -> Slots {
        let of = roots(f, &slots);
        let n = slots.len();
        let size: Vec<u64> = slots
            .iter()
            .map(|&v| match *f.inst(v) {
                Inst::Slot { size, .. } => u64::from(size),
                _ => unreachable!("a slot"),
            })
            .collect();
        let number: HashMap<Value, usize> = slots.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let mut escapes = Set::new(n);
        let mut accesses: Vec<Vec<Value>> = vec![vec![]; n];
        let mut events: Vec<Vec<Event>> = vec![];
        let none: Vec<usize> = vec![];
        let at = |a: Value| of.get(&a).unwrap_or(&none);
        for b in f.block_ids() {
            let mut list: Vec<Event> = vec![];
            for &v in &f.block(b).insts {
                let inst = f.inst(v);
                let mut does: Vec<(usize, Does)> = vec![];
                if let Some((a, what)) = life_mark(inst) {
                    if let Some(&i) = number.get(&a) {
                        let what = match what {
                            Life::Starts => Does::Starts,
                            Life::Ends => Does::Ends,
                            Life::MayEnd => Does::MayEnd,
                        };
                        does.push((i, what));
                    }
                } else if !inst.is_debug() {
                    let mut add = |i: usize, what: Does| match does.iter_mut().find(|d| d.0 == i) {
                        Some(d) => d.1 = Does::Uses,
                        None => does.push((i, what)),
                    };
                    match inst {
                        Inst::Load(a, _) => {
                            for &i in at(*a) {
                                add(i, Does::Uses);
                                accesses[i].push(v);
                            }
                        }
                        Inst::Store(x, a, o) => {
                            let whole = |i: usize| {
                                *o == 0 && *a == slots[i] && f.ty(*x).is_some_and(|t| u64::from(t.bytes()) >= size[i])
                            };
                            for &i in at(*a) {
                                add(i, if whole(i) { Does::Fills } else { Does::Writes });
                                accesses[i].push(v);
                            }
                            for &i in at(*x) {
                                add(i, Does::Uses);
                                escapes.add(i);
                            }
                        }
                        Inst::Call(name, args, _) if writes_first(name, args) => {
                            let n = int_const(f, args[2]).unwrap_or(0);
                            for &i in at(args[0]) {
                                add(i, if args[0] == slots[i] && n >= size[i] { Does::Fills } else { Does::Writes });
                            }
                            if name != "memset" {
                                at(args[1]).iter().for_each(|&i| add(i, Does::Uses));
                            }
                            for &i in at(args[2]) {
                                add(i, Does::Uses);
                                escapes.add(i);
                            }
                        }
                        Inst::Call(name, args, _) if matches!(name.as_str(), "memcmp" | "bcmp") => {
                            args.iter().flat_map(|&a| at(a)).for_each(|&i| add(i, Does::Uses));
                        }
                        // Where it is computed, the memory is not touched.
                        _ if made_of(f, v) => {}
                        // Two places in one slot, or null: the answer stays. Two
                        // slots, or one and what was read, are not the same
                        // address, and would become it.
                        &Inst::Icmp(_, x, y) if apart(f, at(x), at(y), x, y) => {}
                        _ => inst.for_each_arg(|a| {
                            for &i in at(a) {
                                add(i, Does::Uses);
                                escapes.add(i);
                            }
                        }),
                    }
                }
                if !does.is_empty() {
                    list.push(Event { does });
                }
            }
            if let Some(x) = f.block(b).term.arg() {
                let does: Vec<(usize, Does)> = at(x).iter().map(|&i| (i, Does::Uses)).collect();
                does.iter().for_each(|d| escapes.add(d.0));
                if !does.is_empty() {
                    list.push(Event { does });
                }
            }
            events.push(list);
        }
        Slots { of: slots, events, escapes, accesses }
    }

    /// Settles the marks that say that a variable may have ended: it has if
    /// nothing after names its slot before it starts again.
    fn settle(&mut self, cfg: &Cfg) {
        if !self.events.iter().flatten().flat_map(|e| &e.does).any(|d| d.1 == Does::MayEnd) {
            return;
        }
        let n = self.of.len();
        let mut after: Vec<Set> = vec![Set::new(n); self.events.len()];
        let back = |set: &mut Set, e: &Event| {
            for &(i, what) in &e.does {
                if what == Does::Starts { set.remove(i) } else { set.add(i) }
            }
        };
        let mut left = true;
        while left {
            left = false;
            for &b in cfg.rpo.iter().rev() {
                let mut set = after[b.index()].clone();
                self.events[b.index()].iter().rev().for_each(|e| back(&mut set, e));
                for &p in cfg.preds[b.index()].iter().filter(|&&p| cfg.reachable(p)) {
                    left |= after[p.index()].join(&set) && cfg.order[p.index()] >= cfg.order[b.index()];
                }
            }
        }
        for (events, mut set) in self.events.iter_mut().zip(after) {
            for e in events.iter_mut().rev() {
                let named = set.clone();
                back(&mut set, e);
                e.does.retain_mut(|d| {
                    if d.1 == Does::MayEnd {
                        d.1 = Does::Ends;
                        return !named.has(d.0);
                    }
                    true
                });
            }
        }
    }

    /// The slots that have marks which hold: each use of the address is where
    /// the variable has started and not ended, on every way there.
    fn marked(&self, f: &Function, cfg: &Cfg) -> Set {
        let n = self.of.len();
        let mut starts = Set::new(n);
        for (i, what) in self.events.iter().flatten().flat_map(|e| &e.does) {
            if *what == Does::Starts {
                starts.add(*i);
            }
        }
        if starts.0.iter().all(|&w| w == 0) {
            return starts;
        }
        let through = |set: &mut Set, b: Block, wrong: Option<&mut Set>| {
            let mut out = Set::new(n);
            for (i, what) in self.events[b.index()].iter().flat_map(|e| &e.does) {
                match what {
                    Does::Starts => set.add(*i),
                    Does::Ends | Does::MayEnd => set.remove(*i),
                    _ if !set.has(*i) => out.add(*i),
                    _ => {}
                }
            }
            if let Some(wrong) = wrong {
                wrong.join(&out);
            }
        };
        let mut end: Vec<Option<Set>> = vec![None; f.blocks.len()];
        let start = |b: Block, end: &[Option<Set>]| {
            if b == f.entry() {
                return Set::new(n);
            }
            let from =
                cfg.preds[b.index()].iter().filter(|&&p| cfg.reachable(p)).filter_map(|p| end[p.index()].as_ref());
            let mut all: Option<Set> = None;
            for s in from {
                match &mut all {
                    Some(a) => a.0.iter_mut().zip(&s.0).for_each(|(a, b)| *a &= b),
                    None => all = Some(s.clone()),
                }
            }
            all.unwrap_or_else(|| Set::new(n))
        };
        loop {
            let mut changed = false;
            for &b in &cfg.rpo {
                let mut set = start(b, &end);
                through(&mut set, b, None);
                if end[b.index()].as_ref() != Some(&set) {
                    end[b.index()] = Some(set);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut wrong = Set::new(n);
        for &b in &cfg.rpo {
            let mut set = start(b, &end);
            through(&mut set, b, Some(&mut wrong));
        }
        starts.0.iter_mut().zip(&wrong.0).for_each(|(a, b)| *a &= !b);
        starts
    }

    /// The slots in use together with each one, itself included.
    fn together(&self, f: &Function, cfg: &Cfg, marked: &Set, known: &[bool]) -> Vec<Set> {
        let n = self.of.len();
        let blocks = f.blocks.len();
        let hidden = |i: usize| self.escapes.has(i);
        // Those that may hold something, from what was done before.
        let forward = |set: &mut Set, e: &Event| {
            for &(i, what) in &e.does {
                match what {
                    Does::Starts if marked.has(i) && hidden(i) => set.add(i),
                    Does::Starts | Does::Ends | Does::MayEnd if marked.has(i) => set.remove(i),
                    Does::Starts | Does::Ends | Does::MayEnd => {}
                    _ => set.add(i),
                }
            }
        };
        // Those that may be read later: of those whose address goes
        // elsewhere, nothing is known.
        let backward = |set: &mut Set, e: &Event| {
            for &(i, what) in &e.does {
                match what {
                    _ if hidden(i) => {}
                    Does::Uses => set.add(i),
                    Does::Fills => set.remove(i),
                    Does::Writes => {}
                    Does::Starts | Does::Ends | Does::MayEnd if marked.has(i) => set.remove(i),
                    Does::Starts | Does::Ends | Does::MayEnd => {}
                }
            }
        };
        let mut before: Vec<Set> = vec![Set::new(n); blocks];
        let mut after: Vec<Set> = vec![Set::new(n); blocks];
        let mut left = true;
        while left {
            left = false;
            for &b in &cfg.rpo {
                let mut set = before[b.index()].clone();
                self.events[b.index()].iter().for_each(|e| forward(&mut set, e));
                for &s in &cfg.succs[b.index()] {
                    // (Again only for a block that was seen already.)
                    left |= before[s.index()].join(&set) && cfg.order[s.index()] <= cfg.order[b.index()];
                }
            }
        }
        left = true;
        while left {
            left = false;
            for &b in cfg.rpo.iter().rev() {
                let mut set = after[b.index()].clone();
                self.events[b.index()].iter().rev().for_each(|e| backward(&mut set, e));
                for &p in cfg.preds[b.index()].iter().filter(|&&p| cfg.reachable(p)) {
                    left |= after[p.index()].join(&set) && cfg.order[p.index()] >= cfg.order[b.index()];
                }
            }
        }
        let mut near = vec![Set::new(n); n];
        let all_known = {
            let mut s = Set::new(n);
            (0..n).filter(|&i| known[i]).for_each(|i| s.add(i));
            s
        };
        for &b in &cfg.rpo {
            let events = &self.events[b.index()];
            // What is read after each event, from the last one.
            let mut reads: Vec<Set> = Vec::with_capacity(events.len() + 1);
            let mut set = after[b.index()].clone();
            reads.push(set.clone());
            for e in events.iter().rev() {
                backward(&mut set, e);
                reads.push(set.clone());
            }
            reads.reverse();
            // Two are in use together where one starts to hold something while
            // the other does: past a place where several ways meet, each may
            // come from its own way.
            let mut holds = before[b.index()].clone();
            for (k, e) in events.iter().enumerate() {
                forward(&mut holds, e);
                let mark = e.does.iter().all(|d| d.1.mark());
                let mut now = holds.clone();
                for (w, x) in now.0.iter_mut().enumerate() {
                    // While it runs, what it reads and what is read after.
                    let read = reads[k + 1].0[w] | if mark { 0 } else { reads[k].0[w] };
                    *x &= (read | self.escapes.0[w]) & all_known.0[w];
                }
                for &(i, what) in &e.does {
                    let starts = if self.escapes.has(i) { what == Does::Starts } else { !what.mark() };
                    if !starts || !known[i] {
                        continue;
                    }
                    near[i].join(&now);
                    near[i].add(i);
                    now.each().for_each(|j| near[j].add(i));
                }
            }
        }
        near
    }
}
