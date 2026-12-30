//! What a function does before its calls, apart from the rest.
//!
//! A function that calls others saves registers, and keeps in them what it
//! needs after its calls. Where it returns first for most of what it is given
//! (`if (p->count > 0) return p->next++;`, then the calls), that is work for
//! nothing: here the rest becomes a function of its own, called last, which is
//! a jump ([`ryvex_ir::siblings`]), and the head has no frame. GCC does the
//! same (its functions `.part.0`); clang gives the head its frame later.
//!
//! The head is what is reached from the entry without going through the first
//! block of a part: it returns somewhere, and calls nothing but what is
//! called last. A part is all that is reached from its first block, a few
//! instructions that the head has too (a common return) written twice.

use crate::siblings;
use crate::util::{forget_removed, phi_count, pointer_mask};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::siblings::ends;
use ryvex_ir::{
    BinOp, Block, Conv, DEBUG_CALL_MARK, DataLayout, DebugValue, Entry, Function, ICond, Inline, Inst, Linkage, Module,
    PartOf, Siblings, Term, Type, Value, debug_var_parts,
};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most parts a function is cut in, but its head.
const PARTS: usize = 3;
/// The most instructions written twice.
const TWICE: usize = 6;
/// The most instructions of a head: in more, a frame is a small part of the
/// work.
const HEAD: usize = 60;
/// How often a head returns, at least, of its calls: a part costs a jump to
/// the others.
const OFTEN: f64 = 0.2;

/// Whether the calls of the block, the ones it makes last left out, need a
/// frame.
fn calls(f: &Function, b: Block) -> bool {
    let last = ends(f, b).filter(|_| f.siblings == Siblings::May);
    if matches!(f.block(b).term, Term::Invoke(..)) {
        return true;
    }
    f.block(b).insts.iter().any(|&v| match f.inst(v) {
        _ if Some(v) == last => false,
        Inst::Call(name, args, _) => !in_place(f, name, args),
        i => i.is_call() || matches!(i, Inst::Asm(_) | Inst::LandingPad { .. }),
    })
}

/// Whether a call is written as a few instructions.
fn in_place(f: &Function, name: &str, args: &[Value]) -> bool {
    let small = |v: &Value| matches!(f.inst(*v), Inst::Iconst(n) if *n <= 64);
    match name {
        "memcpy" | "memmove" | "memset" => args.last().is_some_and(small),
        _ => name.starts_with("volatile."),
    }
}

/// How often a branch goes to its first block, as far as its condition tells:
/// a number is seldom the one it is compared with, an address seldom null.
fn taken(f: &Function, c: Value) -> f64 {
    let zero = |v: Value| matches!(f.inst(v), Inst::Iconst(0));
    let (rare, some) = (0.1, 0.25);
    match *f.inst(c) {
        Inst::Icmp(ICond::Eq, _, y) => {
            if zero(y) {
                rare
            } else {
                some
            }
        }
        Inst::Icmp(ICond::Ne, _, y) => {
            if zero(y) {
                1.0 - rare
            } else {
                1.0 - some
            }
        }
        Inst::Icmp(ICond::Slt | ICond::Sle, _, y) if zero(y) => rare,
        Inst::Icmp(ICond::Sgt | ICond::Sge, _, y) if zero(y) => 1.0 - rare,
        Inst::Icmp(..) | Inst::Fcmp(..) | Inst::Bin(..) => 0.5,
        _ => 1.0 - rare,
    }
}

/// How often the head returns, of a call of the function.
fn returns(f: &Function, cfg: &Cfg, head: &[bool]) -> f64 {
    let mut often = vec![0.0; f.blocks.len()];
    often[f.entry().index()] = 1.0;
    let mut all = 0.0;
    for &b in cfg.rpo.iter().filter(|b| head[b.index()]) {
        let now: f64 = often[b.index()];
        match &f.block(b).term {
            Term::Ret(_) => all += now,
            Term::Br(c, t, e) => {
                let p = taken(f, *c);
                often[t.index()] += now * p;
                often[e.index()] += now * (1.0 - p);
            }
            term => {
                let to = term.successors();
                to.iter().for_each(|s| often[s.index()] += now / to.len() as f64);
            }
        }
    }
    all
}

/// A part of a function: its first block and the blocks it reaches.
struct Part {
    first: Block,
    blocks: Vec<bool>,
}

fn reached(f: &Function, from: Block, not: &[Block]) -> Vec<bool> {
    let mut seen = vec![false; f.blocks.len()];
    let mut next = vec![from];
    while let Some(b) = next.pop() {
        if !not.contains(&b) && !std::mem::replace(&mut seen[b.index()], true) {
            next.extend(f.block(b).term.successors());
        }
    }
    seen
}

/// Whether a value is made again, rather than given: a constant, an address
/// of a symbol or of the frame, and the sums of these.
fn again(f: &Function, v: Value, depth: u32) -> bool {
    depth > 0
        && match f.inst(v) {
            Inst::Iconst(_) | Inst::Fconst(_) | Inst::VConst(_) | Inst::Addr(_) | Inst::Slot { .. } => true,
            Inst::Cast(_, x) | Inst::Copy(x) => again(f, *x, depth - 1),
            Inst::Bin(BinOp::Add, x, y, _) => again(f, *x, depth - 1) && again(f, *y, depth - 1),
            _ => false,
        }
}

/// Whether a value made [`again`] is an address in a slot.
fn in_slot(f: &Function, v: Value) -> bool {
    let mut any = matches!(f.inst(v), Inst::Slot { .. });
    f.inst(v).for_each_arg(|a| any |= in_slot(f, a));
    any
}

/// Where the function is cut: the first block of each part.
fn cuts(f: &Function) -> Option<(Vec<Part>, Vec<bool>)> {
    let need: Vec<Block> = f.block_ids().filter(|&b| calls(f, b)).collect();
    let entry = f.entry();
    // The entry may not be a part, and something returns.
    if need.is_empty() || need.contains(&entry) || !f.blocks.iter().any(|b| matches!(b.term, Term::Ret(_))) {
        return None;
    }
    let cfg = Cfg::new(f);
    let need: Vec<Block> = need.into_iter().filter(|&b| cfg.reachable(b)).collect();
    let dom = DomTree::new(&cfg);
    let mut top = *need.first()?;
    while !need.iter().all(|&b| dom.dominates(top, b)) {
        top = dom.idom[top.index()]?;
    }
    let tried = |firsts: Vec<Block>| -> Option<(Vec<Part>, Vec<bool>)> {
        if firsts.is_empty() || firsts.len() > PARTS || firsts.contains(&entry) {
            return None;
        }
        let head = reached(f, entry, &firsts);
        let blocks = |of: &[bool]| (0..of.len()).filter(|&i| of[i]).map(|i| Block(i as u32)).collect::<Vec<_>>();
        let inside = blocks(&head);
        let real = |v: &&Value| !matches!(f.inst(**v), Inst::Phi(_) | Inst::Debug(..));
        let size = |b: Block| f.block(b).insts.iter().filter(real).count();
        if !inside.iter().any(|&b| matches!(f.block(b).term, Term::Ret(_)))
            || inside.iter().map(|&b| size(b)).sum::<usize>() > HEAD
        {
            return None;
        }
        if returns(f, &cfg, &head) < OFTEN {
            return None;
        }
        let mut parts = vec![];
        for &first in &firsts {
            let of = reached(f, first, &[]);
            let twice: Vec<Block> = inside.iter().copied().filter(|b| of[b.index()]).collect();
            if of[entry.index()] || twice.iter().map(|&b| size(b) + 1).sum::<usize>() > TWICE {
                return None;
            }
            // What is written twice does not go back to the part, which
            // would read what the head computed there.
            if twice.iter().any(|&b| reached(f, b, &[])[first.index()]) {
                return None;
            }
            parts.push(Part { first, blocks: of });
        }
        Some((parts, head))
    };
    let below = || -> Vec<Block> {
        let has = |c: Block| need.iter().any(|&b| dom.dominates(c, b));
        dom.children[top.index()].iter().copied().filter(|&c| has(c)).collect()
    };
    if !need.contains(&top)
        && let Some(found) = tried(below())
    {
        return Some(found);
    }
    let mut at = top;
    while at != entry {
        if let Some(found) = tried(vec![at]) {
            return Some(found);
        }
        at = dom.idom[at.index()]?;
    }
    None
}

/// What a part is given, for each of its parameters: a value of the head and
/// the value that stands for it in the part, if any.
struct Given {
    params: Vec<(Type, Value, Option<Value>)>,
}

/// What `part` reads that the head makes, but what is made again.
fn needed(f: &Function, part: &Part) -> (Vec<Value>, Vec<Value>) {
    let mut made = vec![false; f.insts.len()];
    for (b, data) in f.blocks.iter().enumerate() {
        if part.blocks[b] {
            data.insts.iter().for_each(|v| made[v.index()] = true);
        }
    }
    let (mut needed, mut again_) = (vec![], vec![]);
    let mut seen = HashSet::new();
    let mut read = |v: Value| {
        if !made[v.index()] && seen.insert(v) {
            if again(f, v, 4) { again_.push(v) } else { needed.push(v) }
        }
    };
    for (_, data) in f.blocks.iter().enumerate().filter(|(b, _)| part.blocks[*b]) {
        for &v in &data.insts {
            match f.inst(v) {
                Inst::Phi(list) => {
                    for &(from, x) in list {
                        if part.blocks[from.index()] {
                            read(x);
                        }
                    }
                }
                i => i.for_each_arg(&mut read),
            }
        }
        data.term.arg().into_iter().for_each(&mut read);
    }
    (needed, again_)
}

/// The parameters of a part: what it reads that is a parameter of the
/// function already keeps its register, the others take those left.
fn given(f: &mut Function, values: Vec<(Value, Value)>, most: usize) -> Option<Given> {
    let simple = |t: Type| matches!(t, Type::Ptr | Type::F32 | Type::F64) || t.is_int() && t.bits() <= 64;
    if !values.iter().all(|&(v, _)| f.ty(v).is_some_and(simple)) {
        return None;
    }
    let mut params = vec![];
    for float in [false, true] {
        let mine = |f: &Function, v: Value| f.value_type(v).is_float() == float;
        let mut places: Vec<Option<(Type, Value, Option<Value>)>> = vec![];
        // The place of each parameter of the function, in the registers of
        // its kind.
        let own: Vec<u32> = (0..f.params.len() as u32).filter(|&k| f.params[k as usize].is_float() == float).collect();
        let mut left = vec![];
        for &(v, inside) in values.iter().filter(|e| mine(f, e.0)) {
            let place = match f.inst(v) {
                Inst::Param(k) => own.iter().position(|o| o == k).filter(|&p| p < most),
                _ => None,
            };
            match place {
                Some(p) => {
                    if places.len() <= p {
                        places.resize(p + 1, None);
                    }
                    if places[p].is_some() {
                        left.push((v, inside));
                    } else {
                        places[p] = Some((f.value_type(v), v, Some(inside)));
                    }
                }
                None => left.push((v, inside)),
            }
        }
        for (v, inside) in left {
            let new = Some((f.value_type(v), v, Some(inside)));
            match places.iter_mut().find(|p| p.is_none()) {
                Some(p) => *p = new,
                None => places.push(new),
            }
        }
        // What the function got there, where the part reads nothing.
        for (p, place) in places.iter().enumerate() {
            params.push(match *place {
                Some(x) => x,
                None => {
                    let ty = f.params[own[p] as usize];
                    let entry = f.entry();
                    let known = f.block(entry).insts.iter().find(|&&v| *f.inst(v) == Inst::Param(own[p]));
                    let v = known.copied().unwrap_or_else(|| {
                        let v = f.add_inst(Inst::Param(own[p]), Some(ty));
                        f.block_mut(entry).insts.insert(0, v);
                        v
                    });
                    (ty, v, None)
                }
            });
        }
    }
    let words: usize = params.iter().map(|p| if p.0 == Type::I64 && pointer_mask() >> 32 == 0 { 2 } else { 1 }).sum();
    (words <= most && params.iter().all(|p| simple(p.0))).then_some(Given { params })
}

/// Whether the function may be cut.
fn may(f: &Function) -> bool {
    f.blocks.len() > 2
        && f.siblings != Siblings::Never
        && !f.strict_float
        && !f.uses_dynamic_stack()
        && f.stack_args().is_none()
        && !f.calls_returns_twice()
        && f.conv == Conv::C
        && f.inline != Inline::Always
        && f.entry == Entry::default()
        && f.quads.is_empty()
        && !f.quad_ret
        && !f.sret
        && f.section.is_none()
        && f.personality.is_none()
        && f.funclet.is_none()
        && f.linkage != Linkage::Once
        && f.part.is_none()
}

/// Cuts `f`: its parts, whose names are `name` of their number. `most`: the
/// registers for the arguments of a call.
fn cut(f: &mut Function, most: usize, mut name: impl FnMut() -> String) -> Vec<Function> {
    let Some((parts, head)) = cuts(f) else { return vec![] };
    // Whether the head reads or writes memory of the frame.
    let of_slot = |v: Value| again(f, v, 4) && in_slot(f, v);
    let frame = f.block_ids().filter(|b| head[b.index()]).any(|b| {
        let mut any = false;
        for &v in f.block(b).insts.iter().filter(|&&v| !again(f, v, 4)) {
            f.inst(v).for_each_arg(|a| any |= of_slot(a));
        }
        any
    });
    let mut plans = vec![];
    let mut g = f.clone();
    for part in &parts {
        let (needed, again_) = needed(f, part);
        // The memory of the frame is that of the part alone.
        if frame && again_.iter().any(|&v| in_slot(f, v)) || needed.iter().any(|&v| ryvex_ir::siblings::in_frame(f, v))
        {
            return vec![];
        }
        // The phis of the first block get what the head has for them: the
        // value itself when it comes from one block.
        let from: Vec<Block> =
            f.block_ids().filter(|b| head[b.index()] && f.block(*b).term.successors().contains(&part.first)).collect();
        let mut values: Vec<(Value, Value)> = needed.iter().map(|&v| (v, v)).collect();
        for &v in &f.block(part.first).insts[..phi_count(f, part.first)] {
            let Inst::Phi(list) = f.inst(v) else { continue };
            let x = match from[..] {
                [b] => list.iter().find(|e| e.0 == b).map(|e| e.1),
                _ => Some(v),
            };
            let Some(x) = x else { return vec![] };
            values.push((x, v));
        }
        let Some(given) = given(&mut g, values, most) else { return vec![] };
        plans.push((given, again_));
    }
    let mut made = vec![];
    let whole = g.clone();
    let debug = f.has_debug();
    for (part, (given, again_)) in parts.iter().zip(plans) {
        let marks = if debug { marks_at(f, &head, part.first) } else { vec![] };
        let mut p = whole.clone();
        p.name = name();
        p.linkage = Linkage::Local;
        p.params = given.params.iter().map(|e| e.0).collect();
        let keep = |list: &[u32]| {
            let is = |v: Value| matches!(g.inst(v), Inst::Param(k) if list.contains(k));
            (0..given.params.len() as u32).filter(|&k| is(given.params[k as usize].1)).collect::<Vec<u32>>()
        };
        (p.nonnull, p.noalias) = (keep(&f.nonnull), keep(&f.noalias));
        let number = |v: Value| if let Inst::Param(k) = *g.inst(v) { Some(k) } else { None };
        let params = given.params.iter().map(|e| number(e.1)).collect();
        p.part = Some(Box::new(PartOf { whole: f.name.clone(), params }));
        let mut start = vec![];
        let mut repl = crate::util::Replacements::new(&p);
        let phis = phi_count(&g, part.first);
        let phis: Vec<Value> = g.block(part.first).insts[..phis].to_vec();
        let mut incoming = vec![];
        for (k, &(ty, _, inside)) in given.params.iter().enumerate() {
            let v = p.add_inst(Inst::Param(k as u32), Some(ty));
            start.push(v);
            match inside {
                Some(x) if phis.contains(&x) => incoming.push((x, v)),
                Some(x) => repl.set(x, v),
                None => {}
            }
        }
        fn make(p: &mut Function, start: &mut Vec<Value>, repl: &mut crate::util::Replacements, v: Value) -> Value {
            let known = repl.resolve(v);
            if known != v {
                return known;
            }
            let mut data = p.insts[v.index()].clone();
            data.inst.map_args(|a| *a = make(p, start, repl, *a));
            p.insts.push(data);
            let new = Value(p.insts.len() as u32 - 1);
            start.push(new);
            repl.set(v, new);
            new
        }
        for v in again_ {
            make(&mut p, &mut start, &mut repl, v);
        }
        for v in phis {
            let given = incoming.iter().find(|e| e.0 == v).map(|e| e.1);
            if let Inst::Phi(list) = p.inst_mut(v) {
                list.retain(|e| part.blocks[e.0.index()]);
                list.extend(given.map(|x| (Block(0), x)));
            }
        }
        // What the variables of the source hold where the part starts.
        for (var, what) in &marks {
            let what = match what.operand() {
                Some(v) => match (what, repl.resolve(v)) {
                    (DebugValue::Addr(_), new) if new == v => DebugValue::Declared,
                    (_, new) if new == v => f.debug_constant(v).unwrap_or(DebugValue::Unknown),
                    (DebugValue::Addr(_), new) => DebugValue::Addr(new),
                    (_, new) => DebugValue::Value(new),
                },
                None => *what,
            };
            start.push(p.add_inst(Inst::Debug(*var, what), None));
        }
        let entry = p.entry();
        p.block_mut(entry).insts = start;
        p.block_mut(entry).term = Term::Jump(part.first);
        repl.apply(&mut p);
        let gone: Vec<bool> = {
            let mut gone = vec![true; p.insts.len()];
            let blocks = (0..p.blocks.len()).filter(|&b| b == 0 || part.blocks[b]);
            blocks.for_each(|b| p.blocks[b].insts.iter().for_each(|v| gone[v.index()] = false));
            gone
        };
        forget_removed(&mut p, |v| gone[v.index()]);
        tidy(&mut p);
        // The call, in the place of the part.
        let mut insts = vec![];
        for &v in &f.block(part.first).insts[..phi_count(f, part.first)] {
            if let Inst::Phi(list) = g.inst_mut(v) {
                list.retain(|e| head[e.0.index()]);
            }
            insts.push(v);
        }
        let args = given.params.iter().map(|e| e.1).collect();
        let call = g.add_inst(Inst::Call(p.name.clone(), args, false), g.ret);
        insts.push(call);
        let extra: Vec<Type> = g.extra_rets.clone();
        let results: Vec<Value> =
            (1..).zip(&extra).map(|(n, &ty)| g.add_inst(Inst::Result(call, n), Some(ty))).collect();
        insts.extend(&results);
        for (n, x) in (1..).zip(results) {
            insts.push(g.add_inst(Inst::RetExtra(n, x), None));
        }
        let ret = g.ret.map(|_| call);
        let data = g.block_mut(part.first);
        data.insts = insts;
        data.term = Term::Ret(ret);
        made.push(p);
    }
    tidy(&mut g);
    *f = g;
    made
}

/// The marks for a debugger that say, where the block `first` starts, what
/// they say in the head: which variables are in scope, and what they hold
/// where every way to it says the same.
fn marks_at(f: &Function, head: &[bool], first: Block) -> Vec<(u32, DebugValue)> {
    /// Whether it is in scope, and what it holds, if known.
    type State = (bool, Option<DebugValue>);
    let after = |s: State, what: DebugValue| match what {
        DebugValue::Addr(_) => (true, Some(what)),
        DebugValue::Declared => (true, None),
        DebugValue::Out => (false, None),
        DebugValue::Unknown => (s.0, None),
        DebugValue::Value(_) | DebugValue::Const(..) => (s.0, Some(what)),
        DebugValue::Line(..) => s,
    };
    let cfg = Cfg::new(f);
    let mut marked: BTreeMap<u32, HashMap<Block, Vec<DebugValue>>> = BTreeMap::new();
    for b in f.block_ids().filter(|b| head[b.index()]) {
        for &v in &f.block(b).insts {
            if let Inst::Debug(var, what) = *f.inst(v)
                && debug_var_parts(var).1 != DEBUG_CALL_MARK
                && !ryvex_ir::is_life_mark(f.inst(v))
            {
                marked.entry(var).or_default().entry(b).or_default().push(what);
            }
        }
    }
    let mut out = vec![];
    for (var, marks) in marked {
        let mut end: Vec<Option<State>> = vec![None; f.blocks.len()];
        let start = |b: Block, end: &[Option<State>]| {
            let from = cfg.preds[b.index()].iter().filter(|p| head[p.index()]).filter_map(|p| end[p.index()]);
            let from = from.reduce(|a, b| (a.0 && b.0, if a.1 == b.1 { a.1 } else { None }));
            if b == f.entry() { Some((false, None)) } else { from }
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in cfg.rpo.iter().filter(|b| head[b.index()]) {
                let Some(s) = start(b, &end) else { continue };
                let s = marks.get(&b).into_iter().flatten().fold(s, |s, &what| after(s, what));
                changed |= end[b.index()].replace(s) != Some(s);
            }
        }
        match start(first, &end) {
            Some((true, Some(what @ DebugValue::Addr(_)))) => out.push((var, what)),
            Some((true, what)) => {
                out.push((var, DebugValue::Declared));
                out.extend(what.map(|w| (var, w)));
            }
            _ => {}
        }
    }
    out
}

fn tidy(f: &mut Function) {
    crate::simplify_cfg::run(f);
    crate::dce::run(f);
    crate::compact::run(f);
}

/// Cuts the functions of a module where that spares a frame, for a target
/// that says so ([`DataLayout::given`]).
pub fn run(m: &mut Module, layout: DataLayout) {
    let most = usize::from(layout.given);
    if most == 0 || layout.small {
        return;
    }
    let mut out = Vec::with_capacity(m.functions.len());
    let names: HashSet<String> = m.functions.iter().map(|f| f.name.clone()).collect();
    for mut f in std::mem::take(&mut m.functions) {
        let mut parts = vec![];
        if may(&f) {
            let own = f.name.clone();
            siblings::settle(&mut f);
            let mut n = 0;
            parts = cut(&mut f, most, || {
                loop {
                    n += 1;
                    let name = if n == 1 { format!("{own}.rest") } else { format!("{own}.rest.{n}") };
                    if !names.contains(&name) {
                        return name;
                    }
                }
            });
        }
        if !parts.is_empty() {
            siblings::settle(&mut f);
            parts.iter_mut().for_each(siblings::settle);
        }
        out.push(f);
        out.extend(parts);
    }
    m.functions = out;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{interp, parse, verify};

    /// The module cut for `given` registers, checked to do the same.
    fn cut_module(text: &str, given: u8) -> Module {
        let mut m = parse::module(text).unwrap_or_else(|e| panic!("{e}: {text}"));
        let before = interp::run(&m, "main", &[], 100_000);
        siblings::run(&mut m);
        run(&mut m, DataLayout::LP64.with_given(given));
        verify::module(&m).unwrap_or_else(|e| panic!("{e:?}: {m}"));
        assert_eq!(parse::module(&m.to_string()).unwrap().to_string(), m.to_string());
        assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
        let after = interp::run(&m, "main", &[], 100_000);
        assert_eq!(before.map(|r| (r.code, r.stdout)).ok(), after.map(|r| (r.code, r.stdout)).ok(), "{m}");
        m
    }

    /// `f(n, k)`: `if (n > 9) return n * 3;`, then `rest`.
    fn early(rest: &str) -> String {
        format!(
            "extern fixed @putchar
fn @g(i64) -> i64 noinline {{
b0:
  v0:i64 = param 0
  v1:i32 = trunc v0
  v2:i32 = call @putchar(v1)
  ret v0
}}
export fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 9
  v3:i64 = iconst 3
  v4:ptr = slot 16, 8
  v5:i64 = mul v0, v3
  v6:i8 = icmp sgt v0, v2
  br v6, b1, b2
b1:
  ret v5
{rest}
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 65
  v1:i64 = iconst 6
  v2:i64 = call @f(v0, v1)
  v3:i64 = call @f(v1, v0)
  v4:i64 = add v2, v3
  ret v4
}}
"
        )
    }

    #[test]
    fn what_comes_after_an_early_return_is_a_function() {
        let text =
            early("b2:\n  store v5, v4\n  v7:i64 = call @g(v1)\n  v8:i64 = load v4\n  v9:i64 = add v7, v8\n  ret v9");
        let m = cut_module(&text, 6);
        let (f, rest) = (m.function("f").unwrap(), m.function("f.rest").unwrap());
        assert_eq!(f.siblings, Siblings::May);
        assert!(!f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Slot { .. })), "{m}");
        assert_eq!(rest.linkage, Linkage::Local);
        // The second parameter keeps its register, the product takes the
        // other.
        assert_eq!(**rest.part.as_ref().unwrap(), PartOf { whole: "f".into(), params: vec![None, Some(1)] });
        // Not enough registers, or none.
        assert!(cut_module(&text, 1).function("f.rest").is_none());
        assert!(cut_module(&text, 0).function("f.rest").is_none());
        // Not a function another module may bring too.
        let once = text.replace("export fn @f", "once fn @f");
        assert!(cut_module(&once, 6).function("f.rest").is_none());
    }

    #[test]
    fn a_loop_stays_whole() {
        // The loop goes back to a block the head goes through.
        let m = cut_module(
            &early(
                "b2:
  jump b3
b3:
  v7:i64 = phi [b2: v1], [b4: v10]
  v8:i64 = iconst 60
  v9:i8 = icmp slt v7, v8
  br v9, b1, b4
b4:
  v10:i64 = sub v7, v3
  v11:i64 = call @g(v10)
  jump b3",
            ),
            6,
        );
        let f = m.function("f").unwrap();
        let rest = m.function("f.rest").unwrap();
        assert!(!f.blocks.iter().any(|b| matches!(b.term, Term::Jump(b) if b == f.entry())), "{m}");
        assert!(rest.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(rest.inst(v), Inst::Phi(_))), "{m}");
    }

    #[test]
    fn a_return_written_twice() {
        let m = cut_module(
            &early(
                "b2:
  v7:i8 = icmp slt v0, v1
  br v7, b3, b4
b3:
  v8:i64 = call @g(v1)
  jump b4
b4:
  v9:i64 = phi [b2: v5], [b3: v8]
  v10:i64 = add v9, v2
  ret v10",
            ),
            6,
        );
        let rest = m.function("f.rest").unwrap();
        assert_eq!(rest.blocks.len(), 1, "{m}");
    }

    #[test]
    fn what_a_debugger_is_told() {
        let text = early("b2:\n  v7:i64 = call @g(v1)\n  debug 0, v5\n  v8:i64 = add v7, v1\n  ret v8");
        let text = text.replace("  v6:i8 = icmp", "  debug 1, declared\n  debug 1, v5\n  debug 2, declared\n  debug 2, v1\n  debug 3, declared\n  debug 3, v3\n  \
             debug 4, declared\n  debug 4, out\n  v6:i8 = icmp");
        let marked = cut_module(&text, 6);
        let rest = marked.function("f.rest").unwrap();
        let marks: Vec<&Inst> =
            rest.blocks.iter().flat_map(|b| &b.insts).map(|&v| rest.inst(v)).filter(|i| i.is_debug()).collect();
        // The product is not given to the part.
        let known = [
            Inst::Debug(1, DebugValue::Declared),
            Inst::Debug(1, DebugValue::Unknown),
            Inst::Debug(2, DebugValue::Declared),
            Inst::Debug(2, DebugValue::Value(Value(1))),
            Inst::Debug(3, DebugValue::Declared),
            Inst::Debug(3, DebugValue::Const(Type::I64, 3)),
            Inst::Debug(0, DebugValue::Unknown),
        ];
        assert_eq!(marks, known.iter().collect::<Vec<_>>(), "{marked}");
        // The same code without the marks.
        let plain: String = text.lines().filter(|l| !l.trim().starts_with("debug")).map(|l| format!("{l}\n")).collect();
        let plain = cut_module(&plain, 6);
        for f in &plain.functions {
            assert_eq!(marked.function(&f.name).unwrap().without_debug().0.to_string(), f.to_string());
        }
    }
}
