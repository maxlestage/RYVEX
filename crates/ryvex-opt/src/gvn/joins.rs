//! Loads across the joins of the control-flow graph: the part of
//! [`super`] that follows memory along every edge, where the walk down the
//! dominator tree only enters a block from the one block before it.
//!
//! A location is a root, an offset and a type, as [`crate::alias`] places
//! an access. A dataflow over the graph finds where each location read by
//! a load is known on every way in: written by a store or read by a load on
//! each path, and not written since by anything that may write it (a store
//! the alias analysis cannot keep apart from it, a call that may reach it,
//! a `stackrestore`), nor left behind by its root (an address computed again
//! is another address: the root defined at each turn of a loop). A slot
//! holds zeros where it is defined, as [`crate::mem2reg`] takes it. A load
//! of a location known there reads the value it holds, through phis placed
//! where the predecessors give different values (built as SSA is, in the
//! blocks a load needs alone). The value of a store or a load of another
//! type of the same width serves through a `bitcast`: an integer and a
//! float, or a `ptr` and an integer where pointers take 8 bytes.
//!
//! What goes around a loop, along an edge back to a block earlier in the
//! reverse postorder, is only what is known of objects that did not escape:
//! the IR does not tell an atomic or a volatile load from a plain one (see
//! [`crate::licm`]), and another thread or a device may change escaped
//! memory while a loop waits for it; such a load stays in the loop, read at
//! each turn. Forward edges carry everything, as the walk down the
//! dominator tree does. (The C front-end makes each access of a `volatile`
//! object a call, which writes and reads what it is given.)
//!
//! A load known on every way into its block but one is made fully
//! redundant too, when that is clearly worth it and safe (partial
//! redundancy of loads): the way not known is a forward edge from a block
//! that goes nowhere else (the preheader of a loop whose turns store the
//! location, the side of an `if` that does not read it), the address is
//! computed before the block, and nothing before the load in its block may
//! write the location or stop the program (a call, a division that may
//! trap), unless the load is inside a slot. The load moves to the end of
//! that block, where it runs exactly when it ran, and the other ways give
//! their values through a phi: no load is added to a path, nor run where it
//! was not.

use crate::alias::{Analysis, Pts, Root};
use crate::licm::{in_slot, may_stop};
use crate::util::{ConstPool, Replacements, phi_count, remove_marked, unique_succs};
use ryvex_ir::analysis::{Cfg, positions};
use ryvex_ir::{Block, CastOp, DataLayout, Function, Inst, Term, Type, Value};
use std::collections::{HashMap, HashSet};

/// Locations followed, at most: the loads past them are left to the walk
/// down the dominator tree.
const MAX_LOCATIONS: usize = 4096;

/// A set of locations, by number.
type Bits = Vec<u64>;

fn get(bits: &[u64], i: usize) -> bool {
    bits[i / 64] >> (i % 64) & 1 != 0
}

fn set(bits: &mut [u64], i: usize) {
    bits[i / 64] |= 1 << (i % 64);
}

fn or(a: &mut [u64], b: &[u64]) {
    a.iter_mut().zip(b).for_each(|(x, y)| *x |= y);
}

/// Where the value of a location comes from at a point.
#[derive(Clone, Copy, Debug)]
enum Src {
    /// A value of its type: what a store wrote or a load read.
    Same(Value),
    /// A value of another type of the same width, read through a bitcast
    /// placed after `after`, the store or the load, of block `block`.
    Cast { value: Value, after: Value, block: Block },
    /// The zeros of a slot, where it is defined.
    Zero,
}

/// Whether a value of `from` stored in memory reads as one of `to` through
/// a bitcast.
fn convertible(from: Type, to: Type, layout: DataLayout) -> bool {
    from != to
        && from.bits() == to.bits()
        && layout.size(from) == layout.size(to)
        && (layout.wide_pointers() || (from != Type::Ptr && to != Type::Ptr))
}

/// The locations followed, and the sets of them that a store or a call may
/// write, by what the alias analysis tells of their roots (the sets of
/// [`super`]'s memory, as bits).
struct Locations {
    /// The root (by number), offset and type of each location.
    list: Vec<(usize, i64, Type)>,
    index: HashMap<(usize, i64, Type), usize>,
    roots: HashMap<Root, usize>,
    /// The locations of each root.
    by_root: Vec<Vec<usize>>,
    /// The same, as bits.
    root_bits: Vec<Bits>,
    /// The locations whose roots may point into each object.
    by_object: HashMap<u32, Bits>,
    /// Those whose roots may point anywhere, into memory the function does
    /// not know, into an object that escaped, or only into objects that did
    /// not.
    any: Bits,
    unknown: Bits,
    escaped: Bits,
    private: Bits,
    all: Bits,
}

impl Locations {
    /// The locations the loads of reachable blocks read.
    fn new(f: &Function, cfg: &Cfg, an: &Analysis) -> Locations {
        let mut list = vec![];
        let mut index = HashMap::new();
        let mut roots: HashMap<Root, usize> = HashMap::new();
        let mut by_root: Vec<Vec<usize>> = vec![];
        'blocks: for &b in &cfg.rpo {
            for &v in &f.block(b).insts {
                let Inst::Load(a, o) = *f.inst(v) else { continue };
                let (r, Some(o)) = Analysis::location(f, a, o as i64) else { continue };
                let n = roots.len();
                let r = *roots.entry(r).or_insert(n);
                if r == by_root.len() {
                    by_root.push(vec![]);
                }
                let key = (r, o, f.value_type(v));
                if index.contains_key(&key) {
                    continue;
                }
                if list.len() == MAX_LOCATIONS {
                    break 'blocks;
                }
                index.insert(key, list.len());
                by_root[r].push(list.len());
                list.push(key);
            }
        }
        let words = list.len().div_ceil(64);
        let mut all = vec![0; words];
        (0..list.len()).for_each(|i| set(&mut all, i));
        let mut locs = Locations {
            list,
            index,
            roots,
            by_root,
            root_bits: vec![],
            by_object: HashMap::new(),
            any: vec![0; words],
            unknown: vec![0; words],
            escaped: vec![0; words],
            private: vec![0; words],
            all,
        };
        let mut roots: Vec<(&Root, &usize)> = locs.roots.iter().collect();
        roots.sort_by_key(|&(_, &r)| r);
        for (root, &r) in roots {
            let mut bits = vec![0; words];
            locs.by_root[r].iter().for_each(|&l| set(&mut bits, l));
            let p = an.root_pts(root);
            if p.is_any() {
                or(&mut locs.any, &bits);
            }
            for &o in p.objects() {
                or(locs.by_object.entry(o).or_insert_with(|| vec![0; words]), &bits);
            }
            if an.address_unknown(&p) {
                or(&mut locs.unknown, &bits);
            }
            if an.has_escaped(&p) {
                or(&mut locs.escaped, &bits);
            }
            if an.private(&p) {
                or(&mut locs.private, &bits);
            }
            locs.root_bits.push(bits);
        }
        locs
    }

    fn words(&self) -> usize {
        self.all.len()
    }

    /// The location a load reads, if it is followed.
    fn of_load(&self, f: &Function, v: Value) -> Option<usize> {
        let Inst::Load(a, o) = *f.inst(v) else { return None };
        let (r, Some(o)) = Analysis::location(f, a, o as i64) else { return None };
        let r = *self.roots.get(&r)?;
        self.index.get(&(r, o, f.value_type(v))).copied()
    }

    /// Adds to `out` the locations that memory at `p` may be (what
    /// [`super`]'s memory forgets of it).
    fn reached(&self, an: &Analysis, p: &Pts, out: &mut [u64]) {
        if p.is_any() {
            or(out, &self.all);
            return;
        }
        or(out, &self.any);
        for o in p.objects() {
            if let Some(bits) = self.by_object.get(o) {
                or(out, bits);
            }
        }
        if an.address_unknown(p) {
            or(out, &self.unknown);
            or(out, &self.escaped);
        } else if an.has_escaped(p) {
            or(out, &self.unknown);
        }
    }

    /// What instruction `v` of block `b` does to the locations: those it
    /// may change, set in `kill` (cleared first), then those whose value it
    /// gives, in `gens`.
    #[allow(clippy::too_many_arguments)]
    fn effects(
        &self,
        f: &Function,
        an: &Analysis,
        layout: DataLayout,
        b: Block,
        v: Value,
        kill: &mut [u64],
        gens: &mut Vec<(usize, Src)>,
    ) {
        kill.fill(0);
        gens.clear();
        // A root defined again: its locations are other bytes now.
        let own = self.roots.get(&Root::Value(v)).copied();
        if let Some(r) = own {
            or(kill, &self.root_bits[r]);
        }
        // The locations at `r + o` that a value of `ty` gives.
        let give = |r: usize, o: i64, ty: Type, value: Value, after: Value, gens: &mut Vec<(usize, Src)>| {
            for &l in &self.by_root[r] {
                let (_, lo, lt) = self.list[l];
                if lo != o {
                    continue;
                }
                if lt == ty {
                    gens.push((l, Src::Same(value)));
                } else if convertible(ty, lt, layout) {
                    gens.push((l, Src::Cast { value, after, block: b }));
                }
            }
        };
        match *f.inst(v) {
            Inst::Slot { size, .. } => {
                for &l in own.map_or(&[][..], |r| &self.by_root[r]) {
                    let (_, o, t) = self.list[l];
                    if o >= 0 && o + t.bytes() as i64 <= size as i64 {
                        gens.push((l, Src::Zero));
                    }
                }
            }
            Inst::Load(a, o) => {
                if let (r, Some(o)) = Analysis::location(f, a, o as i64)
                    && let Some(&r) = self.roots.get(&r)
                {
                    give(r, o, f.value_type(v), v, v, gens);
                }
            }
            Inst::Store(x, a, o) => {
                let ty = f.value_type(x);
                let (root, o) = Analysis::location(f, a, o as i64);
                self.reached(an, &an.root_pts(&root), kill);
                let r = self.roots.get(&root).copied();
                match (r, o) {
                    (Some(r), Some(o)) => {
                        // The root of the store keeps the bytes it does not
                        // touch.
                        kill.iter_mut().zip(&self.root_bits[r]).for_each(|(k, m)| *k &= !m);
                        let end = o + ty.bytes() as i64;
                        for &l in &self.by_root[r] {
                            let (_, lo, lt) = self.list[l];
                            if lo < end && o < lo + lt.bytes() as i64 {
                                set(kill, l);
                            }
                        }
                        give(r, o, ty, x, v, gens);
                    }
                    (Some(r), None) => or(kill, &self.root_bits[r]),
                    (None, _) => {}
                }
            }
            Inst::Call(..) | Inst::CallInd(..) | Inst::SwiftCall(..) | Inst::Sys(..) => {
                or(kill, &self.any);
                or(kill, &self.unknown);
                or(kill, &self.escaped);
                f.inst(v).for_each_arg(|a| {
                    let p = an.pts(a);
                    // An argument that names no object reaches none.
                    if !p.objects().is_empty() || p.is_any() {
                        self.reached(an, &p, kill);
                    }
                });
            }
            // The stack is given back: the memory of the `alloca`s after the
            // level may be given again.
            Inst::StackRestore(_) => or(kill, &self.all),
            _ => {}
        }
    }
}

/// What a block does to the locations: those it gives at its end, those it
/// may change, and where the value of each one it gives comes from.
struct Transfer {
    gen_bits: Bits,
    kill: Bits,
    gen_src: HashMap<usize, Src>,
}

/// The dataflow: the locations known at the start and at the end of each
/// block.
struct Flow {
    transfer: Vec<Transfer>,
    live_in: Vec<Bits>,
    live_out: Vec<Bits>,
}

/// Whether a location known at the end of `p` comes into `b` along their
/// edge: an edge back carries the memory of private objects only.
fn carried(locs: &Locations, cfg: &Cfg, flow: &Flow, p: Block, b: Block, l: usize) -> bool {
    get(&flow.live_out[p.index()], l) && (cfg.order[p.index()] < cfg.order[b.index()] || get(&locs.private, l))
}

fn solve(f: &Function, cfg: &Cfg, an: &Analysis, locs: &Locations, layout: DataLayout) -> Flow {
    let words = locs.words();
    let mut kill = vec![0; words];
    let mut gens = vec![];
    let transfer: Vec<Transfer> = f
        .block_ids()
        .map(|b| {
            let mut t = Transfer { gen_bits: vec![0; words], kill: vec![0; words], gen_src: HashMap::new() };
            if !cfg.reachable(b) {
                return t;
            }
            for &v in &f.block(b).insts {
                locs.effects(f, an, layout, b, v, &mut kill, &mut gens);
                or(&mut t.kill, &kill);
                t.gen_bits.iter_mut().zip(&kill).for_each(|(g, k)| *g &= !k);
                for &(l, s) in &gens {
                    set(&mut t.gen_bits, l);
                    t.gen_src.insert(l, s);
                }
            }
            t
        })
        .collect();
    let n = f.blocks.len();
    let starts_empty = |b: Block| b == f.entry() || f.is_landing(b);
    let mut live_in: Vec<Bits> =
        f.block_ids().map(|b| if starts_empty(b) { vec![0; words] } else { locs.all.clone() }).collect();
    let out = |t: &Transfer, i: &Bits| -> Bits {
        t.gen_bits.iter().zip(i).zip(&t.kill).map(|((g, i), k)| g | (i & !k)).collect()
    };
    let mut live_out: Vec<Bits> = (0..n).map(|b| out(&transfer[b], &live_in[b])).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for &b in &cfg.rpo {
            if starts_empty(b) {
                continue;
            }
            let mut now = locs.all.clone();
            for &p in cfg.preds[b.index()].iter().filter(|&&p| cfg.reachable(p)) {
                let back = cfg.order[p.index()] >= cfg.order[b.index()];
                for ((x, o), m) in now.iter_mut().zip(&live_out[p.index()]).zip(&locs.private) {
                    *x &= if back { o & m } else { *o };
                }
            }
            if now != live_in[b.index()] {
                live_out[b.index()] = out(&transfer[b.index()], &now);
                live_in[b.index()] = now;
                changed = true;
            }
        }
    }
    Flow { transfer, live_in, live_out }
}

/// Moves to the end of a predecessor the loads that are known on every way
/// into their block but that one (see the module's documentation). Returns
/// whether it moved any.
fn partial(f: &mut Function, cfg: &Cfg, an: &Analysis, locs: &Locations, flow: &Flow, layout: DataLayout) -> bool {
    let pos = positions(f);
    let defined_in = |v: Value| pos.get(v.index()).copied().flatten().map(|(b, _)| b);
    let words = locs.words();
    let mut kill = vec![0; words];
    let mut gens = vec![];
    // (block, address, offset, type, alignment) of the loads to add.
    let mut added: Vec<(Block, Value, i32, Type, u32, u32)> = vec![];
    for &b in &cfg.rpo {
        let preds = cfg.live_preds(b);
        if preds.len() < 2 || b == f.entry() || f.is_landing(b) {
            continue;
        }
        let mut live = flow.live_in[b.index()].clone();
        let mut changed = vec![0; words];
        let mut stops = false;
        for &v in &f.block(b).insts {
            if let Some(l) = locs.of_load(f, v)
                && !get(&live, l)
                && !get(&changed, l)
                && let Inst::Load(a, o) = *f.inst(v)
            {
                let ty = f.value_type(v);
                let mut missing = preds.iter().filter(|&&p| !carried(locs, cfg, flow, p, b, l));
                if let (Some(&u), None) = (missing.next(), missing.next())
                    && cfg.order[u.index()] < cfg.order[b.index()]
                    && unique_succs(f, u) == [b]
                    && !matches!(f.block(u).term, Term::Invoke(..))
                    && (!stops || in_slot(f, a, o, ty.bytes()))
                {
                    // The address, computed before the block: the operand of
                    // the load, or its root.
                    let at = if defined_in(a) != Some(b) {
                        Some((a, o))
                    } else {
                        match Analysis::location(f, a, o as i64) {
                            (Root::Value(r), Some(k)) if defined_in(r) != Some(b) => {
                                i32::try_from(k).ok().map(|k| (r, k))
                            }
                            _ => None,
                        }
                    };
                    if let Some((a, o)) = at {
                        let data = &f.insts[v.index()];
                        added.push((u, a, o, ty, data.align, data.hint));
                    }
                }
            }
            locs.effects(f, an, layout, b, v, &mut kill, &mut gens);
            or(&mut changed, &kill);
            live.iter_mut().zip(&kill).for_each(|(x, k)| *x &= !k);
            for &(l, _) in &gens {
                set(&mut live, l);
                set(&mut changed, l);
            }
            stops |= may_stop(f, f.inst(v));
        }
    }
    for &(u, a, o, ty, align, hint) in &added {
        // The root may be the integer the address was made of.
        let a = if f.value_type(a) == Type::Ptr {
            a
        } else {
            let cast = f.add_inst(Inst::Cast(CastOp::Bitcast, a), Some(Type::Ptr));
            f.block_mut(u).insts.push(cast);
            cast
        };
        let load = f.add_inst(Inst::Load(a, o), Some(ty));
        f.set_align(load, align);
        f.set_hint(load, hint);
        f.block_mut(u).insts.push(load);
    }
    !added.is_empty()
}

/// The values built for the loads replaced: phis, bitcasts and zeros.
struct Builder {
    pool: ConstPool,
    /// The phis made, by block, and all of them.
    phis: Vec<Vec<Value>>,
    made: Vec<Value>,
    /// The bitcasts made, by the instruction they follow, value and type,
    /// and where they go.
    casts: HashMap<(Value, Value, Type), Value>,
    placed_after: Vec<(Block, Value, Value)>,
}

impl Builder {
    fn value(&mut self, f: &mut Function, src: Src, ty: Type) -> Value {
        match src {
            Src::Same(x) => x,
            Src::Zero => self.pool.get(f, ty, 0).expect("zero is not a NaN"),
            Src::Cast { value, after, block } => *self.casts.entry((after, value, ty)).or_insert_with(|| {
                let c = f.add_inst(Inst::Cast(CastOp::Bitcast, value), Some(ty));
                self.placed_after.push((block, after, c));
                c
            }),
        }
    }
}

/// Runs this part of the pass. Returns whether the function changed.
pub(super) fn run(f: &mut Function, cfg: &Cfg, an: &Analysis, layout: DataLayout) -> bool {
    // Without a join, the walk down the dominator tree sees every way in.
    if !cfg.rpo.iter().any(|&b| cfg.preds[b.index()].len() > 1) {
        return false;
    }
    let locs = Locations::new(f, cfg, an);
    if locs.list.is_empty() {
        return false;
    }
    let mut flow = solve(f, cfg, an, &locs, layout);
    // The loads moved give their values at the end of their new blocks.
    let moved = partial(f, cfg, an, &locs, &flow, layout);
    if moved {
        flow = solve(f, cfg, an, &locs, layout);
    }
    let words = locs.words();
    let mut kill = vec![0; words];
    let mut gens = vec![];
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut builder = Builder {
        pool: ConstPool::default(),
        phis: vec![vec![]; f.blocks.len()],
        made: vec![],
        casts: HashMap::new(),
        placed_after: vec![],
    };
    // The loads that read what their block starts with, by location.
    let mut from_start: HashMap<usize, Vec<(Value, Block)>> = HashMap::new();
    for &b in &cfg.rpo {
        // What a block knows from its own accesses alone, the walk finds.
        if flow.live_in[b.index()].iter().all(|&w| w == 0) {
            continue;
        }
        let mut live = flow.live_in[b.index()].clone();
        let mut here: HashMap<usize, Src> = HashMap::new();
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            if let Some(l) = locs.of_load(f, v)
                && get(&live, l)
            {
                dead[v.index()] = true;
                match here.get(&l) {
                    Some(&s) => {
                        let x = builder.value(f, s, locs.list[l].2);
                        repl.set(v, x);
                    }
                    None => from_start.entry(l).or_default().push((v, b)),
                }
            }
            locs.effects(f, an, layout, b, v, &mut kill, &mut gens);
            live.iter_mut().zip(&kill).for_each(|(x, k)| *x &= !k);
            for &(l, s) in &gens {
                set(&mut live, l);
                here.insert(l, s);
            }
        }
    }
    let mut order: Vec<usize> = from_start.keys().copied().collect();
    order.sort();
    for l in order {
        build(f, cfg, &flow, &mut builder, &mut repl, l, locs.list[l].2, &from_start[&l]);
    }
    if !moved && dead.iter().all(|d| !d) {
        return false;
    }
    // Phis that give one value (or themselves) are that value.
    dead.resize(f.insts.len(), false);
    let mut again = true;
    while again {
        again = false;
        for &phi in &builder.made {
            if dead[phi.index()] {
                continue;
            }
            let Inst::Phi(incoming) = f.inst(phi) else { unreachable!() };
            let mut values = incoming.iter().map(|&(_, x)| repl.resolve(x)).filter(|&x| x != phi);
            let Some(first) = values.next() else { continue };
            if values.all(|x| x == first) {
                repl.set(phi, first);
                dead[phi.index()] = true;
                again = true;
            }
        }
    }
    for b in f.block_ids() {
        let new = std::mem::take(&mut builder.phis[b.index()]);
        if !new.is_empty() {
            let at = phi_count(f, b);
            f.block_mut(b).insts.splice(at..at, new);
        }
    }
    for &(b, after, c) in &builder.placed_after {
        let at = f.block(b).insts.iter().position(|&x| x == after).expect("the instruction a bitcast follows");
        f.block_mut(b).insts.insert(at + 1, c);
    }
    builder.pool.finish(f);
    dead.resize(f.insts.len(), false);
    repl.apply(f);
    remove_marked(f, &dead);
    true
}

/// Gives the loads of location `l` (of type `ty`) that read what their
/// blocks start with the value it holds there: through phis in the blocks
/// of several predecessors on the way back to where it was stored or read.
#[allow(clippy::too_many_arguments)]
fn build(
    f: &mut Function,
    cfg: &Cfg,
    flow: &Flow,
    builder: &mut Builder,
    repl: &mut Replacements,
    l: usize,
    ty: Type,
    loads: &[(Value, Block)],
) {
    let gives = |p: Block| get(&flow.transfer[p.index()].gen_bits, l);
    // The blocks whose start is needed: those of the loads, and back from
    // them through the blocks that do not give the location.
    let mut needed: HashSet<Block> = HashSet::new();
    let mut work: Vec<Block> = loads.iter().map(|&(_, b)| b).collect();
    let mut phis: HashMap<Block, Value> = HashMap::new();
    let mut list = vec![];
    while let Some(b) = work.pop() {
        if !needed.insert(b) {
            continue;
        }
        debug_assert!(get(&flow.live_in[b.index()], l), "{} is known at the start of {b}", l);
        let preds = cfg.live_preds(b);
        if preds.len() > 1 {
            let phi = f.add_inst(Inst::Phi(vec![]), Some(ty));
            phis.insert(b, phi);
            builder.phis[b.index()].push(phi);
            builder.made.push(phi);
            list.push((b, phi));
        }
        work.extend(preds.into_iter().filter(|&p| !gives(p)));
    }
    let mut start: HashMap<Block, Value> = HashMap::new();
    // The value at the end of `p`, or `None` when it is the value at its
    // start.
    let at_end = |f: &mut Function, builder: &mut Builder, p: Block| -> Option<Value> {
        gives(p).then(|| builder.value(f, flow.transfer[p.index()].gen_src[&l], ty))
    };
    // The value at the start of `b`: up the blocks of one predecessor to a
    // phi or to a block that gives the location.
    let mut at_start = |f: &mut Function, builder: &mut Builder, b: Block| -> Value {
        let mut chain = vec![];
        let mut cur = b;
        let x = loop {
            if let Some(&x) = start.get(&cur).or(phis.get(&cur)) {
                break x;
            }
            chain.push(cur);
            let p = cfg.live_preds(cur)[0];
            if let Some(x) = at_end(f, builder, p) {
                break x;
            }
            cur = p;
        };
        for c in chain {
            start.insert(c, x);
        }
        x
    };
    for &(v, b) in loads {
        let x = at_start(f, builder, b);
        repl.set(v, x);
    }
    for (b, phi) in list {
        let mut incoming = vec![];
        for p in cfg.live_preds(b) {
            let x = match at_end(f, builder, p) {
                Some(x) => x,
                None => at_start(f, builder, p),
            };
            incoming.push((p, x));
        }
        *f.inst_mut(phi) = Inst::Phi(incoming);
    }
}
