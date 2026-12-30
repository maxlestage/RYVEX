//! Promotion of frame slots to SSA values.
//!
//! A slot is promoted when its address is only ever the address operand of
//! loads and stores at offset 0, all of one type whose size is the size of the
//! slot: the slot then holds one value at a time, and nothing else can see it.
//! Vectors of one size count as one type, whatever their lanes: the accesses
//! of the others are casts of its value.
//! Phis are placed on the iterated dominance frontiers of the blocks that write
//! the slot, where it is read afterwards, then a walk of the dominator tree renames: each load reads the
//! value last written on the way down. The slot instruction itself writes
//! zero, as the interpreter fills a slot with zeros each time it is executed.
//!
//! Slots that are only ever written are removed with their stores.
//!
//! The marks for a debugger ([`Inst::Debug`]) follow the variables: a mark
//! that puts a variable in a promoted slot becomes the mark of its
//! declaration (in scope, its value not known yet), each store to the slot becomes a mark of the value stored, and
//! each phi of the slot a mark of the phi, after the phis of its block. So
//! the variable is known by its value wherever the slot was read or not, but
//! past a place where several values meet and nothing reads what they give.

use crate::util::{ConstPool, Replacements, phi_count, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{Block, CastOp, DebugValue, Function, Inst, Type, Value, is_life_mark, life_mark};

/// A slot to promote.
struct Candidate {
    /// The type the slot is read and written with.
    ty: Type,
    /// Read or written as vectors of other lanes too (see
    /// [`one_vector_type`]).
    mixed: bool,
}

/// The slots that can be promoted, and for each value the index of the
/// candidate it is the slot of.
fn candidates(f: &Function, cfg: &Cfg) -> (Vec<Candidate>, Vec<Option<usize>>) {
    let n = f.insts.len();
    // For each slot: the type it is accessed with, and whether it is fine.
    let mut ty: Vec<Option<Type>> = vec![None; n];
    let mut ok = vec![false; n];
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            if let Inst::Slot { .. } = f.inst(v) {
                ok[v.index()] = true;
            }
        }
    }
    let mut bad = vec![false; n];
    let mut mixed = vec![false; n];
    let mut access = |slot: Value, t: Option<Type>, bad: &mut Vec<bool>| match (ty[slot.index()], t) {
        (_, None) => bad[slot.index()] = true,
        (None, Some(t)) => ty[slot.index()] = Some(t),
        (Some(old), Some(t)) if old != t => {
            // The same bytes as other lanes.
            if old.is_vector() && t.is_vector() && old.bytes() == t.bytes() {
                mixed[slot.index()] = true;
            } else {
                bad[slot.index()] = true;
            }
        }
        _ => {}
    };
    for b in f.block_ids() {
        let reachable = cfg.reachable(b);
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Load(a, 0) if reachable => access(*a, f.ty(v), &mut bad),
                Inst::Store(x, a, 0) if reachable && x != a => {
                    access(*a, f.ty(*x), &mut bad);
                    bad[x.index()] = true;
                }
                inst => inst.for_each_arg(|a| bad[a.index()] = true),
            }
        }
        if let Some(a) = f.block(b).term.arg() {
            bad[a.index()] = true;
        }
    }
    let mut out = vec![];
    let mut index = vec![None; n];
    for i in 0..n {
        if !ok[i] || bad[i] {
            continue;
        }
        let Inst::Slot { size, .. } = f.insts[i].inst else { unreachable!() };
        // A slot never read nor written has no type: it is left to `dce`.
        let Some(t) = ty[i] else { continue };
        if t.bytes() != size {
            continue;
        }
        index[i] = Some(out.len());
        out.push(Candidate { ty: t, mixed: mixed[i] });
    }
    (out, index)
}

/// Removes the slots that are only written (their address only ever the
/// address operand of stores), with their stores: nothing can read them.
fn remove_write_only(f: &mut Function) -> bool {
    let n = f.insts.len();
    let mut slot = vec![false; n];
    let mut other_use = vec![false; n];
    for b in &f.blocks {
        for &v in &b.insts {
            match f.inst(v) {
                Inst::Slot { .. } => slot[v.index()] = true,
                Inst::Store(x, _, _) => other_use[x.index()] = true,
                inst => inst.for_each_arg(|a| other_use[a.index()] = true),
            }
        }
        if let Some(a) = b.term.arg() {
            other_use[a.index()] = true;
        }
    }
    let vars = debug_vars(f);
    let mut dead = vec![false; n];
    let mut marks = vec![];
    let mut any = false;
    for b in &f.blocks {
        for &v in &b.insts {
            match *f.inst(v) {
                Inst::Slot { .. } if !other_use[v.index()] => dead[v.index()] = true,
                Inst::Store(x, a, 0)
                    if slot[a.index()]
                        && !other_use[a.index()]
                        && vars.contains_key(&a)
                        && matches!(*f.inst(a), Inst::Slot { size, .. } if f.ty(x).is_some_and(|t| t.bytes() == size)) =>
                {
                    marks.push((v, x, a))
                }
                Inst::Store(_, a, _) if slot[a.index()] && !other_use[a.index()] => dead[v.index()] = true,
                _ => continue,
            }
            any = true;
        }
    }
    // A store to the slot of a variable: a mark of the value it holds.
    for (v, x, a) in marks {
        mark_value(f, v, &vars[&a], x);
    }
    any && remove_marked(f, &dead)
}

/// The variables of the marks that put them in a slot, by slot.
fn debug_vars(f: &Function) -> std::collections::HashMap<Value, Vec<u32>> {
    let mut vars: std::collections::HashMap<Value, Vec<u32>> = std::collections::HashMap::new();
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::Debug(var, DebugValue::Addr(a)) = *f.inst(v)
            && !is_life_mark(f.inst(v))
        {
            let list = vars.entry(a).or_default();
            if !list.contains(&var) {
                list.push(var);
            }
        }
    }
    vars
}

/// Turns instruction `v` (a store) into the mark that the variables `vars`
/// hold `x` from there on (one more mark after it for each further variable).
fn mark_value(f: &mut Function, v: Value, vars: &[u32], x: Value) {
    let Some((&first, rest)) = vars.split_first() else { return };
    *f.inst_mut(v) = Inst::Debug(first, DebugValue::Value(x));
    if rest.is_empty() {
        return;
    }
    let more: Vec<Value> = rest.iter().map(|&var| f.add_inst(Inst::Debug(var, DebugValue::Value(x)), None)).collect();
    for b in 0..f.blocks.len() {
        if let Some(i) = f.blocks[b].insts.iter().position(|&w| w == v) {
            f.blocks[b].insts.splice(i + 1..i + 1, more);
            return;
        }
    }
}

/// The dominance frontier of each block.
fn frontiers(cfg: &Cfg, dom: &DomTree) -> Vec<Vec<Block>> {
    let mut df = vec![vec![]; cfg.succs.len()];
    for &b in &cfg.rpo {
        let preds = cfg.live_preds(b);
        if preds.len() < 2 {
            continue;
        }
        let idom = dom.idom[b.index()].expect("reachable");
        for p in preds {
            let mut runner = p;
            while runner != idom {
                if !df[runner.index()].contains(&b) {
                    df[runner.index()].push(b);
                }
                runner = dom.idom[runner.index()].expect("reachable");
            }
        }
    }
    df
}

/// Makes the loads and the stores of the candidates read and written as
/// vectors of several lanes those of one type, the others casts of the
/// value loaded or stored.
fn one_vector_type(f: &mut Function, cands: &[Candidate], index: &[Option<usize>]) {
    let of = |a: Value| index.get(a.index()).copied().flatten().map(|k| &cands[k]).filter(|c| c.mixed).map(|c| c.ty);
    for b in f.block_ids() {
        let insts = std::mem::take(&mut f.block_mut(b).insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            match *f.inst(v) {
                Inst::Load(a, off) if let Some(t) = of(a).filter(|&t| f.ty(v) != Some(t)) => {
                    let whole = f.add_inst(Inst::Load(a, off), Some(t));
                    out.push(whole);
                    let load = &mut f.insts[v.index()];
                    let (align, tag) = (std::mem::take(&mut load.align), std::mem::take(&mut load.tag));
                    load.inst = Inst::Cast(CastOp::Bitcast, whole);
                    (f.insts[whole.index()].align, f.insts[whole.index()].tag) = (align, tag);
                }
                Inst::Store(x, a, off) if let Some(t) = of(a).filter(|&t| f.ty(x) != Some(t)) => {
                    let whole = f.add_inst(Inst::Cast(CastOp::Bitcast, x), Some(t));
                    out.push(whole);
                    *f.inst_mut(v) = Inst::Store(whole, a, off);
                }
                _ => {}
            }
            out.push(v);
        }
        f.block_mut(b).insts = out;
    }
}

/// Where the values of the slots are still to be read.
struct Reads {
    /// For each candidate, the blocks that access its slot, and whether the
    /// first access there reads it.
    first: Vec<Vec<(Block, bool)>>,
    /// The candidate each block was last seen for.
    accessed: Vec<Option<usize>>,
    live: Vec<Option<usize>>,
}

impl Reads {
    fn new(f: &Function, cfg: &Cfg, index: &[Option<usize>], n: usize) -> Reads {
        let mut first: Vec<Vec<(Block, bool)>> = vec![vec![]; n];
        for &b in &cfg.rpo {
            for &v in &f.block(b).insts {
                let (slot, reads) = match *f.inst(v) {
                    Inst::Load(a, _) => (a, true),
                    Inst::Store(_, a, _) => (a, false),
                    Inst::Slot { .. } => (v, false),
                    _ => continue,
                };
                if let Some(k) = index[slot.index()]
                    && first[k].last().is_none_or(|e| e.0 != b)
                {
                    first[k].push((b, reads));
                }
            }
        }
        Reads { first, accessed: vec![None; f.blocks.len()], live: vec![None; f.blocks.len()] }
    }

    /// Finds the blocks at whose start the value of the slot of candidate `k`
    /// is still to be read: those `live` says `k` of.
    fn look(&mut self, cfg: &Cfg, k: usize) {
        for e in &self.first[k] {
            self.accessed[e.0.index()] = Some(k);
        }
        let mut work: Vec<Block> = self.first[k].iter().filter(|e| e.1).map(|e| e.0).collect();
        for b in &work {
            self.live[b.index()] = Some(k);
        }
        while let Some(b) = work.pop() {
            for p in cfg.live_preds(b) {
                if self.accessed[p.index()] != Some(k) && self.live[p.index()] != Some(k) {
                    self.live[p.index()] = Some(k);
                    work.push(p);
                }
            }
        }
    }

    fn at_start(&self, b: Block, k: usize) -> bool {
        self.live[b.index()] == Some(k)
    }
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let removed = remove_write_only(f);
    let cfg = Cfg::new(f);
    let (cands, mut index) = candidates(f, &cfg);
    if cands.is_empty() {
        return removed;
    }
    if cands.iter().any(|c| c.mixed) {
        one_vector_type(f, &cands, &index);
        index.resize(f.insts.len(), None);
    }
    let dom = DomTree::new(&cfg);
    let df = frontiers(&cfg, &dom);

    // Where each slot is written: its own block (the zeros) and the stores.
    let mut def_blocks: Vec<Vec<Block>> = vec![vec![]; cands.len()];
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            let k = match f.inst(v) {
                Inst::Slot { .. } => index[v.index()],
                Inst::Store(_, a, _) => index[a.index()],
                _ => None,
            };
            if let Some(k) = k
                && def_blocks[k].last() != Some(&b)
            {
                def_blocks[k].push(b);
            }
        }
    }
    // Where the phis go: the iterated dominance frontiers, where the slot is
    // read afterwards. A landing block has no phi (its edges are those of
    // unwinding, which carry no copy): each call that unwinds to one that
    // needs one gets a landing block of its own first.
    let mut reads = Reads::new(f, &cfg, &index, cands.len());
    let mut phi_blocks: Vec<Vec<Block>> = vec![vec![]; cands.len()];
    let mut unknown: Vec<(Block, usize)> = vec![];
    let mut shared: Vec<Block> = vec![];
    let mut has_phi: Vec<Option<usize>> = vec![None; f.blocks.len()];
    for k in 0..cands.len() {
        let mut work = def_blocks[k].clone();
        if work.iter().all(|b| df[b.index()].is_empty()) {
            continue;
        }
        reads.look(&cfg, k);
        while let Some(b) = work.pop() {
            for &d in &df[b.index()] {
                if has_phi[d.index()] == Some(k) {
                    continue;
                }
                has_phi[d.index()] = Some(k);
                match (reads.at_start(d, k), f.is_landing(d)) {
                    (true, false) => phi_blocks[k].push(d),
                    (true, true) if shared.contains(&d) => {}
                    (true, true) => shared.push(d),
                    (false, _) => unknown.push((d, k)),
                }
                work.push(d);
            }
        }
    }
    if !shared.is_empty() {
        for d in shared {
            crate::landings::apart(f, d);
        }
        run(f);
        return true;
    }
    // The variables of each candidate, for the marks.
    let vars = debug_vars(f);
    let mut cand_vars: Vec<Vec<u32>> = vec![vec![]; cands.len()];
    for (slot, list) in &vars {
        if let Some(k) = index[slot.index()] {
            cand_vars[k] = list.clone();
        }
    }
    let mut stores: Vec<(Value, usize, Value)> = vec![];
    let mut pool = ConstPool::default();
    let zeros: Vec<Value> = cands.iter().map(|c| pool.get(f, c.ty, 0).expect("zero is not NaN")).collect();
    // The phis: (block, candidate, phi).
    let mut new_phis: Vec<Vec<(usize, Value)>> = vec![vec![]; f.blocks.len()];
    for (k, c) in cands.iter().enumerate() {
        for &d in &phi_blocks[k] {
            let phi = f.add_inst(Inst::Phi(vec![]), Some(c.ty));
            new_phis[d.index()].push((k, phi));
        }
    }

    // The variables whose value nothing reads from there on: it is not known
    // any more.
    let mut lost: Vec<(Block, u32)> = vec![];
    for (d, k) in unknown {
        lost.extend(cand_vars[k].iter().map(|&var| (d, var)));
    }

    // Renaming, down the dominator tree.
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut current: Vec<Value> = zeros.clone();
    /// A step of the walk: entering a block, or leaving one and restoring the
    /// values current before it.
    enum Step {
        Enter(Block),
        Leave(Vec<Value>),
    }
    let mut stack = vec![Step::Enter(f.entry())];
    while let Some(step) = stack.pop() {
        let b = match step {
            Step::Leave(saved) => {
                current = saved;
                continue;
            }
            Step::Enter(b) => b,
        };
        stack.push(Step::Leave(current.clone()));
        for &(k, phi) in &new_phis[b.index()] {
            current[k] = phi;
        }
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            match *f.inst(v) {
                Inst::Slot { .. } if let Some(k) = index[v.index()] => {
                    current[k] = zeros[k];
                    dead[v.index()] = true;
                }
                Inst::Load(a, _) if let Some(k) = index[a.index()] => {
                    repl.set(v, current[k]);
                    dead[v.index()] = true;
                }
                Inst::Store(x, a, _) if let Some(k) = index[a.index()] => {
                    current[k] = repl.resolve(x);
                    if cand_vars[k].is_empty() {
                        dead[v.index()] = true;
                    } else {
                        stores.push((v, k, current[k]));
                    }
                }
                // In the slot no longer: in scope, its value not yet known.
                Inst::Debug(..) if life_mark(f.inst(v)).is_some_and(|(a, _)| index[a.index()].is_some()) => {
                    dead[v.index()] = true;
                }
                Inst::Debug(var, DebugValue::Addr(a)) if index[a.index()].is_some() => {
                    *f.inst_mut(v) = Inst::Debug(var, DebugValue::Declared);
                }
                _ => {}
            }
        }
        for s in crate::util::unique_succs(f, b) {
            for &(k, phi) in &new_phis[s.index()] {
                if let Inst::Phi(incoming) = f.inst_mut(phi) {
                    incoming.push((b, current[k]));
                }
            }
        }
        for &c in dom.children[b.index()].iter().rev() {
            stack.push(Step::Enter(c));
        }
    }
    // Place the phis, then rewrite the uses of the loads.
    for b in f.block_ids() {
        if new_phis[b.index()].is_empty() {
            continue;
        }
        let at = phi_count(f, b);
        let phis: Vec<Value> = new_phis[b.index()].iter().map(|x| x.1).collect();
        let n = phis.len();
        f.block_mut(b).insts.splice(at..at, phis);
        // The marks of the phis of variables, after every phi.
        let mut marks = vec![];
        for &(k, phi) in &new_phis[b.index()] {
            for &var in &cand_vars[k] {
                marks.push(f.add_inst(Inst::Debug(var, DebugValue::Value(phi)), None));
            }
        }
        let at = at + n;
        f.block_mut(b).insts.splice(at..at, marks);
    }
    for (d, var) in lost {
        let mark = f.add_inst(Inst::Debug(var, DebugValue::Unknown), None);
        let first = |v: Value| matches!(f.inst(v), Inst::Phi(_) | Inst::LandingPad { .. } | Inst::Result(..));
        let insts = &f.block(d).insts;
        // (After what a block starts with.)
        let at = insts.iter().position(|&v| !first(v)).unwrap_or(insts.len());
        f.block_mut(d).insts.insert(at, mark);
    }
    // The stores of variables: marks of the values they wrote.
    for (v, k, x) in stores {
        mark_value(f, v, &cand_vars[k], x);
    }
    dead.resize(f.insts.len(), false);
    repl.apply(f);
    remove_marked(f, &dead);
    pool.finish(f);
    true
}
