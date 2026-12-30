//! What several blocks do last, before they all go to the same place, is
//! done once: the ways out of a function that each write the same error,
//! the cases of a `switch` that end with the same call, the copies of a
//! function that was inlined several times.
//!
//! The instructions the blocks end with are compared from the last one up.
//! Those that are the same go to a new block, which the others jump to; what
//! differs between them is brought by phis, where that costs no more than it
//! did: the arguments of a call, the value a `store` writes, what a phi of
//! the block after takes. LLVM does it in two steps (`simplifycfg` for the
//! values, the "tail merging" of machine code).
//!
//! It is done where the code gets smaller by an estimate of the bytes of
//! each instruction, once the rest of the optimizer has run: a block entered
//! from many ways knows less than each of them.

use crate::util::{drop_phi_entries_if_no_edge, phis, unique_succs};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, DebugValue, Function, Inst, Site, Term, Value};
use std::collections::HashMap;

/// Bytes, at least, that the code gets smaller by when blocks are joined.
const LEAST: i64 = 8;
/// Blocks a block is compared with, at most.
const COMPARED: usize = 200;
/// Instructions, at most, of the end of a block that are looked at.
const LONGEST: usize = 100;
/// Times the whole function is looked at.
const ROUNDS: usize = 4;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    for _ in 0..ROUNDS {
        if !round(f) {
            break;
        }
        changed = true;
        crate::simplify_cfg::run(f);
    }
    changed
}

/// An instruction that costs nothing to make again where it is read.
fn free(inst: &Inst) -> bool {
    matches!(inst, Inst::Iconst(_) | Inst::Fconst(_) | Inst::VConst(_) | Inst::Addr(_))
}

/// An instruction that may go to the block that is shared.
fn goes(inst: &Inst) -> bool {
    !(free(inst)
        || inst.is_debug()
        || matches!(
            inst,
            Inst::Param(_)
                | Inst::Slot { .. }
                | Inst::Alloca(..)
                | Inst::StackSave
                | Inst::StackRestore(_)
                | Inst::StackArgs(_)
                | Inst::Phi(_)
                | Inst::Asm(_)
                | Inst::LandingPad { .. }
                | Inst::Nop
        ))
}

/// The end of a block but for its values and where its phis come from.
fn same_end(a: &Term, b: &Term) -> bool {
    match (a, b) {
        (Term::Ret(x), Term::Ret(y)) => x.is_some() == y.is_some(),
        (Term::Jump(x), Term::Jump(y)) => x == y,
        (Term::Trap, Term::Trap) | (Term::Unreachable, Term::Unreachable) | (Term::Resume(_), Term::Resume(_)) => true,
        (Term::Br(_, a, b), Term::Br(_, c, d)) | (Term::Invoke(a, b), Term::Invoke(c, d)) => a == c && b == d,
        (Term::Switch(_, a, b), Term::Switch(_, c, d)) => a == c && b == d,
        _ => false,
    }
}

/// Where a value is read.
#[derive(Clone, Copy, PartialEq)]
enum Reader {
    Inst(Value),
    /// The end of a block.
    End(Block),
    /// A phi, from this block.
    Phi(Block),
}

/// What is known of the function while blocks are joined.
struct Look {
    /// The readers of each value, those of the marks for a debugger left out.
    readers: Vec<Vec<Reader>>,
    /// The block each value is in.
    place: Vec<Option<Block>>,
}

impl Look {
    fn new(f: &Function) -> Look {
        let mut look = Look { readers: vec![vec![]; f.insts.len()], place: vec![None; f.insts.len()] };
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                look.place[v.index()] = Some(b);
                match f.inst(v) {
                    Inst::Phi(incoming) => {
                        incoming.iter().for_each(|&(p, x)| look.readers[x.index()].push(Reader::Phi(p)))
                    }
                    inst if inst.is_debug() => {}
                    inst => inst.for_each_arg(|x| look.readers[x.index()].push(Reader::Inst(v))),
                }
            }
            if let Some(x) = f.block(b).term.arg() {
                look.readers[x.index()].push(Reader::End(b));
            }
        }
        look
    }
}

fn round(f: &mut Function) -> bool {
    if f.blocks.len() < 3 {
        return false;
    }
    let cfg = Cfg::new(f);
    let at = |b: Block| cfg.order[b.index()];
    // The blocks that end alike, in their order.
    let mut groups: Vec<Vec<Block>> = vec![];
    let mut by_end: HashMap<(u8, Option<Block>), Vec<usize>> = HashMap::new();
    for &b in &cfg.rpo {
        let term = &f.block(b).term;
        let kind = match term {
            Term::Ret(_) => 0,
            Term::Jump(_) => 1,
            Term::Br(..) => 2,
            Term::Switch(..) => 3,
            Term::Trap => 4,
            Term::Invoke(..) => 5,
            Term::Resume(_) => 6,
            Term::Unreachable => 7,
        };
        let to = term.successors();
        // The head of a loop keeps the ways it is entered by.
        if to.iter().any(|&s| cfg.live_preds(s).iter().any(|&p| at(p) >= at(s))) {
            continue;
        }
        let alike = by_end.entry((kind, to.first().copied())).or_default();
        match alike.iter().find(|&&g| same_end(&f.block(groups[g][0]).term, term)) {
            Some(&g) => groups[g].push(b),
            None => {
                alike.push(groups.len());
                groups.push(vec![b]);
            }
        }
    }
    groups.retain(|g| g.len() > 1);
    if groups.is_empty() {
        return false;
    }
    let look = Look::new(f);
    let ends: HashMap<Block, Vec<Value>> = groups.iter().flatten().map(|&b| (b, end(f, b))).collect();
    let mut changed = false;
    // A block joined, or entered from another place, waits for the next round.
    let mut touched = vec![false; f.blocks.len()];
    for mut group in groups {
        while group.len() > 1 {
            let first = group[0];
            let mut left: Vec<Block> = group[1..].to_vec();
            if touched[first.index()] {
                group = left;
                continue;
            }
            left.retain(|b| !touched[b.index()]);
            // How much of its end each block has in common with the first.
            let common: Vec<(Block, usize)> =
                left.iter().take(COMPARED).map(|&b| (b, alike(f, &ends[&first], &ends[&b]))).collect();
            let mut lengths: Vec<usize> = common.iter().map(|c| c.1).filter(|&n| n > 0).collect();
            lengths.sort_unstable();
            lengths.dedup();
            let mut best: Option<Join> = None;
            for &n in lengths.iter().rev().take(8) {
                let mut blocks = vec![first];
                blocks.extend(common.iter().filter(|c| c.1 >= n).map(|c| c.0));
                if let Some(join) = Join::new(f, &cfg, &look, &ends, blocks, n)
                    && best.as_ref().is_none_or(|b| b.gain < join.gain)
                {
                    best = Some(join);
                }
            }
            if let Some(join) = best.filter(|b| b.gain >= LEAST) {
                left.retain(|b| !join.blocks.contains(b));
                join.blocks.iter().for_each(|b| touched[b.index()] = true);
                // The values of the blocks after are read by other phis now.
                for s in unique_succs(f, first) {
                    touched[s.index()] = true;
                }
                join.make(f, &look);
                changed = true;
            }
            group = left;
        }
    }
    changed
}

/// The last instructions of a block that count, from the last one up.
fn end(f: &Function, b: Block) -> Vec<Value> {
    let count = |v: &Value| !(free(f.inst(*v)) || f.inst(*v).is_debug());
    f.block(b).insts.iter().rev().copied().filter(count).take_while(|&v| goes(f.inst(v))).take(LONGEST).collect()
}

/// The instructions two ends have in common, but for their values.
fn alike(f: &Function, a: &[Value], b: &[Value]) -> usize {
    a.iter().zip(b).take_while(|&(&x, &y)| same_inst(f, x, y)).count()
}

/// Whether two instructions do the same with their values.
fn same_inst(f: &Function, x: Value, y: Value) -> bool {
    let (a, b) = (&f.insts[x.index()], &f.insts[y.index()]);
    if std::mem::discriminant(&a.inst) != std::mem::discriminant(&b.inst)
        || (a.ty, a.tag, a.align, a.hint) != (b.ty, b.tag, b.align, b.hint)
    {
        return false;
    }
    let (mut types, mut others) = (vec![], vec![]);
    a.inst.for_each_arg(|v| types.push(f.value_type(v)));
    b.inst.for_each_arg(|v| others.push(f.value_type(v)));
    if types != others {
        return false;
    }
    let bare = |inst: &Inst| {
        let mut inst = inst.clone();
        inst.map_args(|v| *v = Value(0));
        inst
    };
    bare(&a.inst) == bare(&b.inst)
}

/// What the blocks that are joined bring for one operand.
#[derive(Clone, Copy, PartialEq)]
enum Brings {
    /// All this value.
    One(Value),
    /// All the instruction of their ends at this place.
    End(usize),
    /// Each its own.
    Each,
}

/// Blocks to join.
struct Join {
    blocks: Vec<Block>,
    /// Their ends that become one, from the last instruction up.
    ends: Vec<Vec<Value>>,
    /// Bytes of code less.
    gain: i64,
}

impl Join {
    /// The join of the last `n` instructions of `blocks`, or of as many of
    /// them as can be.
    fn new(
        f: &Function,
        cfg: &Cfg,
        look: &Look,
        all: &HashMap<Block, Vec<Value>>,
        blocks: Vec<Block>,
        mut n: usize,
    ) -> Option<Join> {
        loop {
            // What follows a call or a landing pad right away stays with it.
            while n > 0 && matches!(f.inst(all[&blocks[0]][n - 1]), Inst::Result(..)) {
                n -= 1;
            }
            // And what a `ret` gives with it.
            if n == 0 || blocks.iter().any(|b| all[b].get(n).is_some_and(|&v| matches!(f.inst(v), Inst::RetExtra(..))))
            {
                return None;
            }
            let ends: Vec<Vec<Value>> = blocks.iter().map(|b| all[b][..n].to_vec()).collect();
            if matches!(f.block(blocks[0]).term, Term::Invoke(..))
                && !ends[0].iter().any(|&v| matches!(f.inst(v), Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..)))
            {
                return None;
            }
            let mut join = Join { blocks: blocks.clone(), ends, gain: 0 };
            match join.weigh(f, cfg, look) {
                Ok(()) => return Some(join),
                Err(fewer) => n = fewer,
            }
        }
    }

    /// What the blocks bring for an operand that each reads as `xs`; `Err`
    /// with how many instructions could be joined instead.
    fn brings(&self, f: &Function, xs: &[Value]) -> Result<Brings, usize> {
        let first = xs[0];
        if xs.iter().all(|&x| x == first) {
            return Ok(Brings::One(first));
        }
        let place = |(end, x): (&Vec<Value>, &Value)| end.iter().position(|v| v == x);
        let places: Vec<Option<usize>> = self.ends.iter().zip(xs).map(place).collect();
        if let Some(least) = places.iter().flatten().min() {
            // (One that is not at the same place in all is made before.)
            return if places.iter().all(|p| *p == places[0]) { Ok(Brings::End(*least)) } else { Err(*least) };
        }
        let same = |&x: &Value| free(f.inst(x)) && f.ty(x) == f.ty(first) && f.inst(x) == f.inst(first);
        Ok(if xs.iter().all(same) { Brings::One(first) } else { Brings::Each })
    }

    /// Counts what the join gains; `Err` with how many instructions could be
    /// joined instead, when these cannot.
    fn weigh(&mut self, f: &Function, cfg: &Cfg, look: &Look) -> Result<(), usize> {
        let others = self.blocks.len() as i64 - 1;
        let n = self.ends[0].len();
        // Nothing else reads the values made there.
        for (end, &b) in self.ends.iter().zip(&self.blocks) {
            for (i, &v) in end.iter().enumerate().rev() {
                let mine = |r: &Reader| match *r {
                    Reader::Inst(u) => end[..i].contains(&u),
                    Reader::End(e) | Reader::Phi(e) => e == b,
                };
                if !look.readers[v.index()].iter().all(mine) {
                    return Err(i);
                }
            }
        }
        let mut gain = 0;
        let mut brought: Vec<Vec<Value>> = vec![];
        // From the first instruction, so that one cut leaves the most.
        let mut worst: Result<(), usize> = Ok(());
        for i in 0..n {
            let inst = f.inst(self.ends[0][i]);
            let args: Vec<Vec<Value>> = self.ends.iter().map(|end| args(f.inst(end[i]))).collect();
            gain += others * size(inst);
            for a in 0..args[0].len() {
                let xs: Vec<Value> = args.iter().map(|x| x[a]).collect();
                if self.brings(f, &xs)? != Brings::Each {
                    continue;
                }
                let may = match inst {
                    Inst::Call(..) | Inst::RetExtra(..) => true,
                    Inst::Store(..) => a == 0,
                    // (Not the function itself.)
                    Inst::CallInd(..) => a > 0,
                    _ => false,
                };
                if !may {
                    worst = Err(i);
                    break;
                }
                if !brought.contains(&xs) {
                    // The arguments are moves already.
                    gain -= if matches!(inst, Inst::Store(..)) { 3 * (others + 1) } else { 3 * others };
                    brought.push(xs);
                }
            }
            if worst.is_err() {
                break;
            }
        }
        worst?;
        let term = &f.block(self.blocks[0]).term;
        if term.arg().is_some() {
            let xs: Vec<Value> = self.blocks.iter().map(|&b| f.block(b).term.arg().expect("the same end")).collect();
            if self.brings(f, &xs)? == Brings::Each && !matches!(term, Term::Ret(_) | Term::Resume(_)) {
                return Err(0);
            }
        }
        for s in unique_succs(f, self.blocks[0]) {
            for v in phis(f, s) {
                self.brings(f, &self.entries(f, v))?;
            }
        }
        // A jump to the shared block instead of the end of each.
        gain += match term {
            Term::Jump(to) if cfg.live_preds(*to).len() == self.blocks.len() => 0,
            Term::Jump(_) => -3,
            Term::Br(..) => 2 * others,
            Term::Switch(..) => 8 * others,
            _ => -3 * others,
        };
        self.gain = gain;
        Ok(())
    }

    /// What a phi of a block after takes from each block.
    fn entries(&self, f: &Function, phi: Value) -> Vec<Value> {
        let Inst::Phi(incoming) = f.inst(phi) else { unreachable!() };
        let from = |b: &Block| incoming.iter().find(|e| e.0 == *b).expect("an entry for each edge").1;
        self.blocks.iter().map(from).collect()
    }

    /// Joins the blocks.
    fn make(&self, f: &mut Function, look: &Look) {
        let shared = f.add_block();
        let mut new = New { shared, blocks: &self.blocks, phis: vec![], constants: vec![] };
        // The instructions of the first block are the ones that stay.
        let first: Vec<Value> = self.ends[0].iter().rev().copied().collect();
        let mut value = |f: &mut Function, xs: Vec<Value>| match self.brings(f, &xs).expect("weighed") {
            Brings::One(x) => new.reach(f, look, x),
            Brings::End(i) => self.ends[0][i],
            Brings::Each => new.phi(f, xs),
        };
        for (k, &v) in first.iter().enumerate() {
            let i = first.len() - 1 - k;
            let lists: Vec<Vec<Value>> = self.ends.iter().map(|end| args(f.inst(end[i]))).collect();
            let with: Vec<Value> =
                (0..lists[0].len()).map(|a| value(f, lists.iter().map(|l| l[a]).collect())).collect();
            let mut with = with.into_iter();
            f.inst_mut(v).map_args(|a| *a = with.next().expect("as many"));
            let sites: Vec<Site> = self.ends.iter().map(|end| f.insts[end[i].index()].site).collect();
            f.insts[v.index()].site = one_site(&sites);
        }
        let mut term = f.block(self.blocks[0]).term.clone();
        if term.arg().is_some() {
            let xs: Vec<Value> = self.blocks.iter().map(|&b| f.block(b).term.arg().expect("the same end")).collect();
            let x = value(f, xs);
            term.map_arg(|a| *a = x);
        }
        let after = unique_succs(f, self.blocks[0]);
        for &s in &after {
            for v in phis(f, s) {
                let x = value(f, self.entries(f, v));
                if let Inst::Phi(incoming) = f.inst_mut(v) {
                    incoming.push((shared, x));
                }
            }
        }
        let sites: Vec<Site> = self.blocks.iter().map(|&b| f.block(b).site).collect();
        let New { phis, constants, .. } = new;
        let mut insts: Vec<Value> = phis.into_iter().map(|p| p.1).collect();
        insts.extend(constants.into_iter().map(|c| c.1));
        insts.extend(first);
        let block = f.block_mut(shared);
        block.insts = insts;
        block.term = term;
        block.site = one_site(&sites);
        for (k, (&b, end)) in self.blocks.iter().zip(&self.ends).enumerate() {
            let mut kept = std::mem::take(&mut f.block_mut(b).insts);
            kept.retain(|v| !end.contains(v));
            // The marks for a debugger stay, but for what they say of the
            // instructions that went, and for the places of their calls.
            let from = kept.len();
            for i in (0..from).rev() {
                let v = kept[i];
                match *f.inst(v) {
                    // What is after it now may still use the slot.
                    Inst::Debug(ryvex_ir::DEBUG_DEAD_MARK, _) => {
                        *f.inst_mut(v) = Inst::Nop;
                        kept.remove(i);
                    }
                    Inst::Debug(_, DebugValue::Line(..)) if !called_after(f, &kept[i + 1..]) => {
                        *f.inst_mut(v) = Inst::Nop;
                        kept.remove(i);
                    }
                    Inst::Debug(var, DebugValue::Value(x)) if end.contains(&x) => {
                        *f.inst_mut(v) = Inst::Debug(var, DebugValue::Unknown);
                    }
                    _ => {}
                }
            }
            if k > 0 {
                end.iter().for_each(|&v| *f.inst_mut(v) = Inst::Nop);
            }
            let block = f.block_mut(b);
            block.insts = kept;
            block.term = Term::Jump(shared);
            for &s in &after {
                drop_phi_entries_if_no_edge(f, s, b);
            }
        }
    }
}

/// Whether a call is among these instructions.
fn called_after(f: &Function, insts: &[Value]) -> bool {
    insts.iter().any(|&v| matches!(f.inst(v), Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..)))
}

/// The line all these are on, if it is one.
fn one_site(sites: &[Site]) -> Site {
    let first = sites[0];
    if sites.iter().all(|s| (s.line, s.scope) == (first.line, first.scope)) { first } else { Site::NONE }
}

/// The block being made.
struct New<'a> {
    shared: Block,
    blocks: &'a [Block],
    phis: Vec<(Vec<Value>, Value)>,
    /// The constants made again there: which, and as what.
    constants: Vec<(Value, Value)>,
}

impl New<'_> {
    /// `x`, or the same constant made where the new block reads it.
    fn reach(&mut self, f: &mut Function, look: &Look, x: Value) -> Value {
        if !free(f.inst(x)) || look.place[x.index()] == Some(f.entry()) {
            return x;
        }
        if let Some(c) = self.constants.iter().find(|c| c.0 == x) {
            return c.1;
        }
        let c = f.add_inst(f.inst(x).clone(), f.ty(x));
        self.constants.push((x, c));
        c
    }

    fn phi(&mut self, f: &mut Function, xs: Vec<Value>) -> Value {
        debug_assert!(self.shared.index() < f.blocks.len());
        if let Some(p) = self.phis.iter().find(|p| p.0 == xs) {
            return p.1;
        }
        let ty = f.ty(xs[0]);
        let p = f.add_inst(Inst::Phi(self.blocks.iter().copied().zip(xs.iter().copied()).collect()), ty);
        self.phis.push((xs, p));
        p
    }
}

/// The values an instruction reads, in their order.
fn args(inst: &Inst) -> Vec<Value> {
    let mut all = vec![];
    inst.for_each_arg(|v| all.push(v));
    all
}

/// Bytes, about, of an instruction, with the moves of the arguments of a
/// call.
fn size(inst: &Inst) -> i64 {
    match inst {
        Inst::Call(_, args, _) | Inst::CallInd(_, args, _) | Inst::CallAs(_, _, args, _) => 5 + 3 * args.len() as i64,
        Inst::Result(..) | Inst::Copy(_) => 0,
        Inst::RetExtra(..) => 3,
        Inst::Load(..) | Inst::Store(..) | Inst::Select(..) => 4,
        Inst::Sys(..) => 6,
        _ => 3,
    }
}
