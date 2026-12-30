//! A value in memory that a loop writes at each turn (`*out += v[i]`, a
//! member of a structure, a global) is kept in a register while the loop
//! runs, and written where it is left. LLVM does the same (the promotion of
//! `licm`).
//!
//! The accesses taken are those of one address, which does not change in the
//! loop, all of one type, when nothing else in the loop may touch the same
//! bytes ([`crate::alias`]) and the loop holds neither call, system call,
//! inline assembly, move of the stack nor anything that may stop the
//! program: what the memory holds is seen by nobody before a way out.
//!
//! # Why nothing is accessed that was not
//!
//! A store of the loop runs before every way out: its block dominates all the
//! blocks that leave. The store made on each way out then writes what the
//! program had written there already. The load made before the loop, where the
//! loop reads the value too, needs an access that runs on the first turn
//! whatever happens, as the loads that [`crate::licm`] moves do, or memory of
//! a slot.
//!
//! The memory becomes a slot of its own, that [`crate::mem2reg`] makes the
//! values and the phis of.

use crate::alias::{Access, Analysis, Root};
use crate::licm::{in_slot, inner_blocks, may_stop, preheader, runs_first, split};
use crate::util::phi_count;
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{Block, Function, Inst, Life, Term, Type, TypeTag, Value, life_mark};

/// The accesses of memory of a loop, at most: each pair of them is compared.
const MAX_ACCESSES: usize = 128;
/// The ways out of a loop, at most: each has its store.
const MAX_EXITS: usize = 4;
/// The values kept in registers by a loop, at most.
const MAX_VALUES: usize = 8;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut done: Vec<Block> = vec![];
    let mut changed = false;
    let mut graph: Option<(Cfg, DomTree, Vec<Loop>, Analysis)> = None;
    loop {
        if graph.is_none() {
            let cfg = Cfg::new(f);
            let dom = DomTree::new(&cfg);
            let all = loops(&cfg, &dom);
            if !all.iter().any(|l| !done.contains(&l.header) && worth_a_look(f, l)) {
                return changed;
            }
            graph = Some((cfg, dom, all, Analysis::new(f)));
        }
        let (cfg, dom, all, an) = graph.as_ref().expect("made above");
        let next = all.iter().filter(|l| !done.contains(&l.header)).max_by_key(|l| l.depth);
        let Some(l) = next.cloned() else { return changed };
        done.push(l.header);
        if f.is_landing(l.header) || !worth_a_look(f, &l) {
            continue;
        }
        let found = candidates(f, cfg, dom, all, &l, an);
        if !found.is_empty() {
            let g = graph.take().expect("made above");
            promote(f, &g.0, &l, found);
            crate::mem2reg::run(f);
            changed = true;
        }
    }
}

/// Whether a loop writes memory, and does nothing that asks for it to be
/// written when the program does.
fn worth_a_look(f: &Function, l: &Loop) -> bool {
    let mut stores = false;
    for &b in &l.blocks {
        if !matches!(f.block(b).term, Term::Jump(_) | Term::Br(..) | Term::Switch(..)) {
            return false;
        }
        for &v in &f.block(b).insts {
            let inst = f.inst(v);
            if may_stop(f, inst) || matches!(inst, Inst::StackSave | Inst::StackRestore(_)) {
                return false;
            }
            stores |= matches!(inst, Inst::Store(..));
        }
    }
    stores
}

/// A place in memory that a loop reads and writes.
struct Place {
    at: (Root, i64),
    ty: Type,
    /// Its loads and stores.
    uses: Vec<Value>,
    /// The address, computed out of the loop, with the offset to it.
    addr: Option<(Value, i32)>,
    /// A store that runs before every way out.
    store: Option<Value>,
    /// Whether the loop reads it.
    read: bool,
    /// Whether it can be read before the loop.
    readable: bool,
}

/// The places to keep in registers.
fn candidates(f: &Function, cfg: &Cfg, dom: &DomTree, all: &[Loop], l: &Loop, an: &Analysis) -> Vec<Place> {
    let out = |b: Block| cfg.succs[b.index()].iter().any(|&s| !l.contains(s));
    let exits: Vec<Block> = l.blocks.iter().copied().filter(|&b| cfg.reachable(b) && out(b)).collect();
    let mut targets: Vec<Block> = exits.iter().flat_map(|b| &cfg.succs[b.index()]).copied().collect();
    targets.retain(|&t| !l.contains(t));
    targets.sort();
    targets.dedup();
    if targets.is_empty() || targets.len() > MAX_EXITS || targets.iter().any(|&t| f.is_landing(t)) {
        return vec![];
    }
    let mut in_loop = vec![false; f.insts.len()];
    for &b in &l.blocks {
        f.block(b).insts.iter().for_each(|v| in_loop[v.index()] = true);
    }
    let inner = inner_blocks(f, all, l);
    let mut accesses: Vec<(Value, Access)> = vec![];
    let mut places: Vec<Place> = vec![];
    // Whether what is in a slot ends in the loop: another slot may take its
    // memory after it, which a store through an address of any origin would
    // then write.
    let mut ends = false;
    for &b in &l.blocks {
        for (i, &v) in f.block(b).insts.iter().enumerate() {
            ends |= life_mark(f.inst(v)).is_some_and(|(_, what)| what != Life::Starts);
            let (addr, o, ty, store) = match *f.inst(v) {
                Inst::Load(a, o) => (a, o, f.value_type(v), false),
                Inst::Store(x, a, o) => (a, o, f.value_type(x), true),
                _ => continue,
            };
            let Some(access) = Access::of(f, v) else { return vec![] };
            accesses.push((v, access));
            if accesses.len() > MAX_ACCESSES {
                return vec![];
            }
            let (root, Some(at)) = Analysis::location(f, addr, o as i64) else { continue };
            if let Root::Value(r) = root
                && in_loop[r.index()]
            {
                continue;
            }
            let k = places.iter().position(|p| p.ty == ty && p.at.1 == at && p.at.0 == root).unwrap_or_else(|| {
                let (uses, addr, store) = (vec![], None, None);
                places.push(Place { at: (root, at), ty, uses, addr, store, read: false, readable: false });
                places.len() - 1
            });
            let p = &mut places[k];
            p.uses.push(v);
            if !in_loop[addr.index()] {
                p.addr = p.addr.or(Some((addr, o)));
            }
            p.read |= !store;
            if store && exits.iter().all(|&x| dom.dominates(b, x)) {
                p.store = p.store.or(Some(v));
            }
            p.readable |= in_slot(f, addr, o, ty.bytes()) || runs_first(f, cfg, dom, l, &inner, b, i);
        }
    }
    places.retain(|p| {
        p.addr.is_some()
            && !(ends && matches!(p.at.0, Root::Value(r) if !matches!(f.inst(r), Inst::Slot { .. })))
            && p.store.is_some()
            && (!p.read || p.readable)
            && accesses.iter().all(|(v, other)| {
                let meets = |u: &Value| Access::of(f, *u).is_none_or(|a| an.may_alias(f, a, *other));
                p.uses.contains(v) || !p.uses.iter().any(meets)
            })
    });
    places.truncate(MAX_VALUES);
    places
}

fn promote(f: &mut Function, cfg: &Cfg, l: &Loop, places: Vec<Place>) {
    // The blocks where the loop leaves, entered from it alone.
    let mut targets: Vec<(Block, Vec<Block>)> = vec![];
    for &b in l.blocks.iter().filter(|&&b| cfg.reachable(b)) {
        for &s in cfg.succs[b.index()].iter().filter(|&&s| !l.contains(s)) {
            match targets.iter_mut().find(|t| t.0 == s) {
                Some(t) if t.1.contains(&b) => {}
                Some(t) => t.1.push(b),
                None => targets.push((s, vec![b])),
            }
        }
    }
    let mut ends = vec![];
    for (to, from) in targets {
        let alone = cfg.preds[to.index()].iter().all(|p| from.contains(p));
        ends.push(if alone { to } else { split(f, to, &from) });
    }
    let pre = preheader(f, cfg, l);
    for p in places {
        let (addr, o) = p.addr.expect("checked");
        let model = f.insts[p.store.expect("checked").index()].clone();
        // The bytes are read and written there as one of the accesses says,
        // whichever: nothing is said of their type when these differ.
        let tag = f.tag(p.uses[0]);
        let tag = if p.uses.iter().all(|&u| f.tag(u) == tag) { tag } else { TypeTag::NONE };
        let bytes = p.ty.bytes();
        let slot = f.add_inst(Inst::Slot { size: bytes, align: bytes }, Some(Type::Ptr));
        let entry = f.entry();
        f.block_mut(entry).insts.insert(0, slot);
        for &u in &p.uses {
            match f.inst_mut(u) {
                Inst::Load(a, o) | Inst::Store(_, a, o) => (*a, *o) = (slot, 0),
                _ => unreachable!("an access"),
            }
            f.set_tag(u, TypeTag::NONE);
            f.set_align(u, 0);
            f.set_hint(u, 0);
        }
        let marked = |f: &mut Function, v: Value| {
            f.copy_marks(v, &model);
            f.set_tag(v, tag);
        };
        if p.read {
            let x = f.add_inst(Inst::Load(addr, o), Some(p.ty));
            marked(f, x);
            let s = f.add_inst(Inst::Store(x, slot, 0), None);
            f.block_mut(pre).insts.extend([x, s]);
        }
        for &b in &ends {
            let x = f.add_inst(Inst::Load(slot, 0), Some(p.ty));
            let s = f.add_inst(Inst::Store(x, addr, o), None);
            marked(f, s);
            let n = phi_count(f, b);
            f.block_mut(b).insts.splice(n..n, [x, s]);
        }
    }
}
