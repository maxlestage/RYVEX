//! Where the lanes of vectors are read.
//!
//! The elements of a vector are taken from it right after it ([`Fx::unpack`]),
//! those of a mask too. When LLVM tests the lanes one by one, as for a loop
//! that stores some of them (`std::replace`), all would be in registers from
//! there on, up to the blocks that read them: more than there are. So each
//! lane, and what is computed of it alone, goes where it is read, when one
//! block alone reads it.

use crate::translate::Fx;
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, Function, Inst, Term, Value};
use std::collections::{HashMap, HashSet};

/// The number of the cycle each block is in, 0 for none.
fn cycles(f: &Function) -> Vec<usize> {
    // The strongly connected parts of the graph: one more than a block, or
    // a block that goes to itself.
    let n = f.blocks.len();
    let next: Vec<Vec<Block>> = f.blocks.iter().map(|b| b.term.successors()).collect();
    let (mut order, mut low, mut on) = (vec![0usize; n], vec![0usize; n], vec![false; n]);
    let (mut stack, mut count, mut out, mut found) = (vec![], 0, vec![0; n], 0);
    for start in 0..n {
        if order[start] != 0 {
            continue;
        }
        let mut work = vec![(start, 0)];
        while let Some(&mut (b, ref mut i)) = work.last_mut() {
            if *i == 0 {
                count += 1;
                (order[b], low[b], on[b]) = (count, count, true);
                stack.push(b);
            }
            if let Some(s) = next[b].get(*i).map(|s| s.index()) {
                *i += 1;
                if order[s] == 0 {
                    work.push((s, 0));
                } else if on[s] {
                    low[b] = low[b].min(order[s]);
                }
                continue;
            }
            work.pop();
            if let Some(&(up, _)) = work.last() {
                low[up] = low[up].min(low[b]);
            }
            if low[b] == order[b] {
                let from = stack.iter().rposition(|&x| x == b).expect("on the stack");
                let part = stack.split_off(from);
                found += 1;
                let cycle = part.len() > 1 || next[b].iter().any(|s| s.index() == b);
                for x in part {
                    on[x] = false;
                    out[x] = if cycle { found } else { 0 };
                }
            }
        }
    }
    out
}

/// Whether `to` may run again before `from` does. When that takes more than
/// a glance to say, it may.
fn repeats(f: &Function, from: Block, to: Block) -> bool {
    let mut seen = HashSet::from([from]);
    let mut work = vec![to];
    while let Some(b) = work.pop() {
        for s in f.blocks[b.index()].term.successors() {
            if s == to || seen.len() > 500 {
                return true;
            }
            if seen.insert(s) {
                work.push(s);
            }
        }
    }
    false
}

impl Fx<'_, '_> {
    /// Moves the lanes, and what is computed in case something reads it
    /// ([`Fx::in_case`]), to the block that reads them, when it is one
    /// alone and runs no more often.
    pub(crate) fn settle_places(&mut self) {
        let optional = self.optional();
        let f = &mut self.f;
        // What only computes, from one vector or from one lane.
        let moves = |f: &Function, v: Value| {
            let one = match f.inst(v) {
                Inst::VExtract(..) => true,
                Inst::Cast(..) | Inst::Bin(..) | Inst::Icmp(..) => optional[v.index()],
                _ => false,
            };
            one && f.ty(v).is_some_and(|t| !t.is_vector())
        };
        let mut home: Vec<Option<Block>> = vec![None; f.insts.len()];
        let mut any = false;
        for b in f.block_ids() {
            for &v in &f.blocks[b.index()].insts {
                home[v.index()] = Some(b);
                any |= matches!(f.inst(v), Inst::VExtract(..));
            }
        }
        if !any {
            return;
        }
        // The readers of each: instructions, or the ends of blocks.
        #[derive(Clone, Copy)]
        enum Reader {
            Inst(Value),
            End(Block),
        }
        let mut readers: HashMap<Value, Vec<Reader>> = HashMap::new();
        for b in f.block_ids() {
            for &v in &f.blocks[b.index()].insts {
                if let Inst::Phi(list) = f.inst(v) {
                    for &(from, x) in list.iter().filter(|(_, x)| moves(f, *x)) {
                        readers.entry(x).or_default().push(Reader::End(from));
                    }
                    continue;
                }
                f.inst(v).for_each_arg(|a| {
                    if moves(f, a) {
                        readers.entry(a).or_default().push(Reader::Inst(v));
                    }
                });
            }
            match &f.blocks[b.index()].term {
                &(Term::Ret(Some(v)) | Term::Br(v, ..) | Term::Switch(v, ..) | Term::Resume(v)) if moves(f, v) => {
                    readers.entry(v).or_default().push(Reader::End(b));
                }
                _ => {}
            }
        }
        let cycle = cycles(f);
        let mut again: HashMap<(Block, Block), bool> = HashMap::new();
        let mut moved: Vec<bool> = vec![false; f.insts.len()];
        // The readers of a value before it, so that their places are known.
        // The numbers of the blocks do not say it (one cut in two ends after
        // all the others); in reverse postorder a block comes after those
        // that all paths to it cross. What nothing reaches stays.
        let cfg = Cfg::new(f);
        let all: Vec<Value> =
            cfg.rpo.iter().rev().flat_map(|b| f.blocks[b.index()].insts.iter().rev()).copied().collect();
        for v in all {
            let (Some(list), Some(from)) = (readers.get(&v), home[v.index()]) else { continue };
            let place = |r: &Reader| match *r {
                Reader::Inst(u) => home[u.index()],
                Reader::End(b) => Some(b),
            };
            let Some(to) = place(&list[0]) else { continue };
            // A call that may unwind ends its block.
            let end = list.iter().any(|r| matches!(r, Reader::End(_)));
            let ends = end && matches!(f.blocks[to.index()].term, Term::Invoke(..));
            let reached = cfg.order[to.index()] != usize::MAX;
            if to == from || ends || !reached || list.iter().any(|r| place(r) != Some(to)) {
                continue;
            }
            // Outside the loops, in another one, or perhaps in one more.
            let inside = cycle[to.index()];
            let often = inside != 0
                && (inside != cycle[from.index()] || *again.entry((from, to)).or_insert_with(|| repeats(f, from, to)));
            if often {
                continue;
            }
            home[v.index()] = Some(to);
            moved[v.index()] = true;
        }
        if !moved.contains(&true) {
            return;
        }
        // Puts a value in the block `b`, the one that was found for it.
        let put = |f: &Function, v: Value, b: Block, moved: &mut [bool], out: &mut Vec<Value>| {
            let mut work = vec![(v, false)];
            while let Some((v, ready)) = work.pop() {
                if ready {
                    out.push(v);
                } else if std::mem::take(&mut moved[v.index()]) {
                    debug_assert_eq!(home[v.index()], Some(b), "v{} is put away from its place", v.index());
                    work.push((v, true));
                    f.inst(v).for_each_arg(|a| work.push((a, false)));
                }
            }
        };
        let gone = moved.clone();
        let mut lists: Vec<Vec<Value>> = vec![];
        // The blocks that read them, by the reader in its place: each is
        // read in one block alone.
        for b in f.block_ids() {
            let block = &f.blocks[b.index()];
            let mut out = Vec::with_capacity(block.insts.len());
            for &v in block.insts.iter().filter(|v| !gone[v.index()]) {
                if !matches!(f.inst(v), Inst::Phi(_)) {
                    f.inst(v).for_each_arg(|a| put(f, a, b, &mut moved, &mut out));
                }
                out.push(v);
            }
            lists.push(out);
        }
        for b in f.block_ids() {
            let mut late = vec![];
            if let Term::Ret(Some(v)) | Term::Br(v, ..) | Term::Switch(v, ..) | Term::Resume(v) =
                f.blocks[b.index()].term
            {
                late.push(v);
            }
            for s in f.blocks[b.index()].term.successors() {
                for &p in &f.blocks[s.index()].insts {
                    let Inst::Phi(list) = f.inst(p) else { break };
                    late.extend(list.iter().filter(|(from, _)| *from == b).map(|(_, x)| *x));
                }
            }
            for v in late {
                put(f, v, b, &mut moved, &mut lists[b.index()]);
            }
        }
        for (b, insts) in f.blocks.iter_mut().zip(lists) {
            b.insts = insts;
        }
    }
}
