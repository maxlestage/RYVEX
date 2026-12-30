//! The landing blocks, where the exceptions of the calls of a function
//! arrive ([`Term::Invoke`]).
//!
//! A landing block has no phi: its edges are those of unwinding, on which no
//! code can run. Where several calls unwind to one, a value that differs
//! from call to call has no place there, and would stay in memory. So
//! [`apart`] gives each call a landing block of its own, that does nothing
//! but take the exception and jump to what was the landing block, now a
//! block like the others: [`crate::mem2reg`] asks for it when a slot is worth
//! it. At the end, [`run`] puts together again those that turned out alike.
//!
//! A call that no exception leaves needs no landing block: [`calm`] says
//! which functions those are, and [`settle`] makes their calls plain ones,
//! after which the code that would have run is not there any more.

use crate::simplify_cfg;
use crate::util::{phis, rename_phi_pred};
use ryvex_ir::{Block, Callee, Clause, Function, Inst, Module, Term, Type, Value};
use std::collections::{HashMap, HashSet};

/// Whether no exception goes past a landing pad of these clauses to the
/// callers of the function: it stops them all.
pub(crate) fn stops_all(clauses: &[Clause]) -> bool {
    clauses.iter().any(|c| match c {
        Clause::Catch(t) => t.is_none(),
        Clause::Filter(list) => list.is_empty(),
        Clause::State(_) => false,
    })
}

/// Whether an exception may leave an instruction, the functions `calm`
/// known. The accesses of volatile objects and the atomic operations, which
/// the backends make themselves, are calls in the IR alone: an `invoke` of
/// one would have no call to say where its exceptions go.
pub(crate) fn may_unwind(inst: &Inst, calm: &HashSet<String>) -> bool {
    match inst {
        Inst::Call(name, ..) if name.starts_with("volatile.") || name.starts_with("__ryvex_atomic_") => false,
        Inst::Call(name, ..) | Inst::CallAs(_, Callee::Symbol(name), ..) => !calm.contains(name),
        inst => inst.is_call(),
    }
}

/// Whether the function has calls that unwind to one of its blocks.
pub(crate) fn has_invokes(f: &Function) -> bool {
    f.blocks.iter().any(|b| matches!(b.term, Term::Invoke(..)))
}

/// The functions that no exception leaves: those the module says so of
/// ([`Module::nounwind`]), those of the C library that RYVEX itself calls,
/// and those of the module whose code shows it. A function that calls
/// itself is calm when nothing else says otherwise.
pub(crate) fn calm(m: &Module) -> HashSet<String> {
    let mut known: HashSet<String> = m.nounwind.iter().cloned().collect();
    known.extend(["memcpy", "memmove", "memset", "memcmp", "bcmp", "strlen"].map(String::from));
    // The others are taken for calm, but those of which something is not.
    let maybe =
        |f: &&Function| !f.blocks.is_empty() && f.linkage.is_final() && f.funclets.is_none() && f.funclet.is_none();
    let mut asked: Vec<&Function> = m.functions.iter().filter(maybe).filter(|f| !known.contains(&f.name)).collect();
    known.extend(asked.iter().map(|f| f.name.clone()));
    // Who calls whom, so that each function is looked at again only when
    // one it calls is not calm after all.
    let mut callers: HashMap<&str, Vec<&Function>> = HashMap::new();
    for &f in &asked {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Call(name, ..) | Inst::CallAs(_, Callee::Symbol(name), ..) = f.inst(v) {
                let list = callers.entry(name).or_default();
                if list.last().is_none_or(|g| g.name != f.name) {
                    list.push(f);
                }
            }
        }
    }
    while let Some(f) = asked.pop() {
        if known.contains(&f.name) && leaves(f, &known) {
            known.remove(&f.name);
            asked.extend(callers.get(f.name.as_str()).into_iter().flatten());
        }
    }
    known
}

/// Whether an exception may leave a function, the functions `calm` known.
fn leaves(f: &Function, calm: &HashSet<String>) -> bool {
    f.block_ids().any(|b| {
        let data = f.block(b);
        let caught = match data.term {
            Term::Resume(_) => return true,
            Term::Invoke(_, landing) => match f.block(landing).insts.first().map(|&v| f.inst(v)) {
                // (What a cleanup runs ends with a `resume`, or not.)
                Some(Inst::LandingPad { cleanup, clauses }) if *cleanup || stops_all(clauses) => f.invoke_call(b),
                _ => None,
            },
            _ => None,
        };
        data.insts.iter().any(|&v| Some(v) != caught && may_unwind(f.inst(v), calm))
    })
}

/// Makes plain calls of those that no exception leaves. Returns whether the
/// module changed.
pub fn settle(m: &mut Module) -> bool {
    if !m.functions.iter().any(has_invokes) {
        return false;
    }
    let calm = calm(m);
    let mut changed = false;
    for f in m.functions.iter_mut().filter(|f| !crate::left_alone(f) && f.funclets.is_none()) {
        let mut cut = false;
        for b in f.block_ids().collect::<Vec<_>>() {
            let Term::Invoke(next, _) = f.block(b).term else { continue };
            if f.invoke_call(b).is_some_and(|v| !may_unwind(f.inst(v), &calm)) {
                f.block_mut(b).term = Term::Jump(next);
                cut = true;
            }
        }
        if cut {
            simplify_cfg::remove_unreachable(f);
            changed = true;
        }
    }
    changed
}

/// What reads the selector of a landing pad, right after it.
fn selector_of(f: &Function, b: Block) -> Option<Value> {
    let pad = *f.block(b).insts.first()?;
    f.block(b).insts.iter().copied().find(|&v| matches!(f.inst(v), Inst::Result(x, 1) if *x == pad))
}

/// Gives the landing block `b` in front of it a new one for each of `from`,
/// groups of blocks whose calls unwind to it, which jumps to `b`; `b` is
/// then a block like the others, where the exception and its selector are
/// phis. Returns the new blocks.
fn in_front(f: &mut Function, b: Block, from: &[Vec<Block>]) -> Vec<Block> {
    let pad = f.block(b).insts[0];
    let selector = selector_of(f, b);
    let (mut pads, mut selectors) = (vec![], vec![]);
    for group in from {
        let n = f.add_block();
        f.block_mut(n).site = f.block(b).site;
        let copy = |f: &mut Function, v: Value, inst: Inst, ty: Type| {
            let new = f.add_inst(inst, Some(ty));
            f.insts[new.index()].site = f.insts[v.index()].site;
            f.block_mut(n).insts.push(new);
            new
        };
        let own = f.inst(pad).clone();
        let own = copy(f, pad, own, Type::Ptr);
        pads.push((n, own));
        if let Some(s) = selector {
            selectors.push((n, copy(f, s, Inst::Result(own, 1), Type::I32)));
        }
        f.block_mut(n).term = Term::Jump(b);
        for &p in group {
            f.block_mut(p).term.map_successors(|s| {
                if *s == b {
                    *s = n;
                }
            });
        }
    }
    let new = pads.iter().map(|p| p.0).collect();
    *f.inst_mut(pad) = Inst::Phi(pads);
    if let Some(s) = selector {
        *f.inst_mut(s) = Inst::Phi(selectors);
        // The phis are first.
        let insts = &mut f.block_mut(b).insts;
        insts.retain(|&v| v != s);
        insts.insert(1, s);
    }
    new
}

/// The blocks whose calls unwind to `b`.
fn unwinding_to(f: &Function, b: Block) -> Vec<Block> {
    f.block_ids().filter(|&p| matches!(f.block(p).term, Term::Invoke(_, l) if l == b)).collect()
}

/// Gives each call that unwinds to `b` a landing block of its own: see the
/// [module](self).
pub(crate) fn apart(f: &mut Function, b: Block) {
    let from: Vec<Vec<Block>> = unwinding_to(f, b).into_iter().map(|p| vec![p]).collect();
    in_front(f, b, &from);
}

/// Makes of the landing block `b` a block like the others, behind a new
/// landing block, which is returned: code that has the exception already
/// may then jump to it ([`arrive`]).
pub(crate) fn open(f: &mut Function, b: Block) -> Block {
    let from = unwinding_to(f, b);
    in_front(f, b, &[from])[0]
}

/// Whether [`selector`] finds the selector of the exception `x`: it is that
/// of landing pads, no load between.
pub(crate) fn knows_selector(f: &Function, x: Value) -> bool {
    let mut seen = vec![];
    let mut work = vec![x];
    while let Some(x) = work.pop() {
        if seen.contains(&x) {
            continue;
        }
        seen.push(x);
        match f.inst(x) {
            Inst::LandingPad { .. } => {}
            Inst::Phi(incoming) => work.extend(incoming.iter().map(|e| e.1)),
            _ => return false,
        }
    }
    true
}

/// The selector of the exception `x`, where `x` is known: that of its
/// landing pad, or a phi where `x` is one. `made`: those found so far.
fn selector(f: &mut Function, x: Value, made: &mut HashMap<Value, Value>) -> Value {
    if let Some(&s) = made.get(&x) {
        return s;
    }
    let b = f.block_ids().find(|&b| f.block(b).insts.contains(&x)).expect("the exception is in a block");
    match f.inst(x).clone() {
        Inst::Phi(incoming) => {
            let s = f.add_inst(Inst::Phi(vec![]), Some(Type::I32));
            f.block_mut(b).insts.insert(0, s);
            made.insert(x, s);
            let incoming = incoming.into_iter().map(|(p, y)| (p, selector(f, y, made))).collect();
            *f.inst_mut(s) = Inst::Phi(incoming);
            s
        }
        _ => {
            let s = selector_of(f, b).unwrap_or_else(|| {
                let s = f.add_inst(Inst::Result(x, 1), Some(Type::I32));
                f.block_mut(b).insts.insert(1, s);
                s
            });
            made.insert(x, s);
            s
        }
    }
}

/// Makes the blocks of `from`, which go on unwinding with an exception, jump
/// to `b` with it instead: a block that [`open`] made one like the others,
/// from the landing block `landing`.
pub(crate) fn arrive(f: &mut Function, b: Block, landing: Block, from: &[(Block, Value)]) {
    // The phis of the exception and of its selector: what comes from the
    // landing block tells them from others.
    let own = f.block(landing).insts[0];
    let reads = selector_of(f, landing);
    let of = |f: &Function, x: Value| {
        phis(f, b).into_iter().find(|&v| matches!(f.inst(v), Inst::Phi(incoming) if incoming.contains(&(landing, x))))
    };
    let pad = of(f, own).expect("the exception is a phi");
    let selected = reads.map(|s| of(f, s).expect("the selector is a phi"));
    let mut made = HashMap::new();
    for &(p, x) in from {
        f.block_mut(p).term = Term::Jump(b);
        let s = selected.map(|to| (to, selector(f, x, &mut made)));
        for (to, y) in [Some((pad, x)), s].into_iter().flatten() {
            if let Inst::Phi(incoming) = f.inst_mut(to) {
                incoming.push((p, y));
            }
        }
    }
}

/// Makes the calls of the block `b` that an exception may leave unwind to
/// `landing`: the block ends after each of them, and goes on in a new one.
/// The call it ends with already is left ([`Term::Invoke`]).
pub(crate) fn guard(f: &mut Function, mut b: Block, landing: Block, calm: &HashSet<String>) {
    let done = f.invoke_call(b);
    let mut at = 0;
    while let Some(&v) = f.block(b).insts.get(at) {
        at += 1;
        if Some(v) == done || !may_unwind(f.inst(v), calm) {
            continue;
        }
        while f.block(b).insts.get(at).is_some_and(|&r| matches!(f.inst(r), Inst::Result(c, _) if *c == v)) {
            at += 1;
        }
        let next = f.add_block();
        let rest = f.block_mut(b).insts.split_off(at);
        let term = std::mem::replace(&mut f.block_mut(b).term, Term::Invoke(next, landing));
        let site = f.insts[v.index()].site;
        let site = std::mem::replace(&mut f.block_mut(b).site, site);
        let to = f.block_mut(next);
        (to.insts, to.term, to.site) = (rest, term, site);
        for s in crate::util::unique_succs(f, next) {
            rename_phi_pred(f, s, b, next);
        }
        (b, at) = (next, 0);
    }
}

/// What a landing block that only jumps gives a phi of the block it jumps
/// to.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Gives {
    Exception,
    Selector,
    Value(Value),
}

/// Landing blocks that do the same: jump `to` a block, stop the exceptions
/// of `clauses` (or `cleanup`) and give the phis of `to` what `gives` says.
struct Alike {
    to: Block,
    cleanup: bool,
    clauses: Vec<Clause>,
    gives: Vec<Gives>,
    blocks: Vec<Block>,
}

/// Puts together the landing blocks that do nothing but jump to one block,
/// stop the same exceptions and give its phis the same values. Returns
/// whether the function changed.
pub fn run(f: &mut Function) -> bool {
    if !has_invokes(f) {
        return false;
    }
    // By the block they jump to, in the order of the blocks.
    let mut groups: Vec<Alike> = vec![];
    let mut at: HashMap<Block, Vec<usize>> = HashMap::new();
    for b in f.block_ids() {
        let Term::Jump(to) = f.block(b).term else { continue };
        let [pad, rest @ ..] = &f.block(b).insts[..] else { continue };
        let Inst::LandingPad { cleanup, clauses } = f.inst(*pad) else { continue };
        let selector = selector_of(f, b);
        if clauses.iter().any(|c| matches!(c, Clause::State(_)))
            || rest.iter().any(|&v| Some(v) != selector && !f.inst(v).is_debug())
        {
            continue;
        }
        let gives: Vec<Gives> = phis(f, to)
            .into_iter()
            .filter_map(|v| {
                let Inst::Phi(incoming) = f.inst(v) else { return None };
                let x = incoming.iter().find(|e| e.0 == b)?.1;
                Some(match x {
                    x if x == *pad => Gives::Exception,
                    x if Some(x) == selector => Gives::Selector,
                    x => Gives::Value(x),
                })
            })
            .collect();
        let known = at.entry(to).or_default();
        let same = |g: &Alike| (g.cleanup, &g.clauses, &g.gives) == (*cleanup, clauses, &gives);
        match known.iter().find(|&&g| same(&groups[g])) {
            Some(&g) => groups[g].blocks.push(b),
            None => {
                known.push(groups.len());
                groups.push(Alike { to, cleanup: *cleanup, clauses: clauses.clone(), gives, blocks: vec![b] });
            }
        }
    }
    let mut into: HashMap<Block, Block> = HashMap::new();
    for Alike { to, blocks, .. } in &groups {
        let [first, others @ ..] = &blocks[..] else { continue };
        if others.is_empty() {
            continue;
        }
        into.extend(others.iter().map(|&b| (b, *first)));
        for v in phis(f, *to) {
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                incoming.retain(|e| !others.contains(&e.0));
            }
        }
        // What the first says to a debugger may not hold for the others.
        let insts = f.block(*first).insts.iter().copied().filter(|&v| !f.inst(v).is_debug()).collect();
        f.block_mut(*first).insts = insts;
    }
    if into.is_empty() {
        return false;
    }
    for b in &mut f.blocks {
        if let Term::Invoke(_, landing) = &mut b.term
            && let Some(&to) = into.get(landing)
        {
            *landing = to;
        }
    }
    simplify_cfg::remove_unreachable(f);
    simplify_cfg::run(f);
    true
}
