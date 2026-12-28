//! One entry for each cycle of a function.
//!
//! WebAssembly has no jump into the middle of a loop, which a `goto`, a
//! `switch` around a loop (the state machines of `bzip2`, the interpreters)
//! or the optimizer makes. A dispatch of the whole function
//! ([`crate::func`]) runs any graph, but then everything is alive at every
//! jump, and an engine takes seconds to compile a large function. So a cycle
//! with several entries gets one: a block that all the edges to those
//! entries go to, with the number of the one they are for. The rest of the
//! function keeps its shape. The cycles inside are done the same way, once
//! what goes back to the entry of the cycle around them is left out.
//!
//! The values the entries choose by the edge (their phis) are chosen in the
//! new block. An edge gives nothing to those of the other entries, which
//! nothing reads on its way: what an entry defines is only read past it.

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, Function, Inst, Term, Type, Value};
use std::borrow::Cow;
use std::collections::HashMap;

/// The function with one entry for each of its cycles; itself when it is so.
pub(crate) fn single(f: &Function) -> Cow<'_, Function> {
    let mut out = Cow::Borrowed(f);
    let mut left = vec![(Cfg::new(f).rpo, f.entry())];
    while let Some((region, entry)) = left.pop() {
        for (mut cycle, entries) in cycles(&out, &region, entry) {
            let one = match entries[..] {
                [one] => one,
                _ => {
                    let (chooser, between) = choose(out.to_mut(), &region, &entries);
                    let inside: Vec<Block> =
                        between.into_iter().filter(|(from, _)| cycle.contains(from)).map(|b| b.1).collect();
                    cycle.extend(inside);
                    cycle.push(chooser);
                    chooser
                }
            };
            left.push((cycle, one));
        }
    }
    out
}

/// The cycles of some blocks, the edges back to their `entry` left out, with
/// the blocks where each is entered.
fn cycles(f: &Function, region: &[Block], entry: Block) -> Vec<(Vec<Block>, Vec<Block>)> {
    let at: HashMap<Block, usize> = region.iter().enumerate().map(|(i, &b)| (b, i)).collect();
    let next = |b: Block| -> Vec<usize> {
        let to = f.block(b).term.successors();
        to.iter().filter(|&&s| s != entry).filter_map(|s| at.get(s).copied()).collect()
    };
    let next: Vec<Vec<usize>> = region.iter().map(|&b| next(b)).collect();
    // The strongly connected components, by the algorithm of Tarjan without
    // recursion: `low` is the oldest block each one goes back to.
    let n = region.len();
    let (mut seen, mut low, mut component) = (vec![u32::MAX; n], vec![0u32; n], vec![u32::MAX; n]);
    let (mut clock, mut count) = (0, 0);
    let (mut open, mut path): (Vec<usize>, Vec<(usize, usize)>) = (vec![], vec![]);
    for root in 0..n {
        if seen[root] != u32::MAX {
            continue;
        }
        path.push((root, 0));
        while let Some(&mut (b, ref mut i)) = path.last_mut() {
            if *i == 0 && seen[b] == u32::MAX {
                (seen[b], low[b]) = (clock, clock);
                clock += 1;
                open.push(b);
            }
            if let Some(&s) = next[b].get(*i) {
                *i += 1;
                if seen[s] == u32::MAX {
                    path.push((s, 0));
                } else if component[s] == u32::MAX {
                    low[b] = low[b].min(seen[s]);
                }
                continue;
            }
            path.pop();
            if let Some(&(p, _)) = path.last() {
                low[p] = low[p].min(low[b]);
            }
            if low[b] == seen[b] {
                while let Some(x) = open.pop() {
                    component[x] = count;
                    if x == b {
                        break;
                    }
                }
                count += 1;
            }
        }
    }
    let mut members: Vec<Vec<usize>> = vec![vec![]; count as usize];
    (0..n).for_each(|i| members[component[i] as usize].push(i));
    let mut entered = vec![false; n];
    for (b, to) in next.iter().enumerate() {
        to.iter().filter(|&&s| component[s] != component[b]).for_each(|&s| entered[s] = true);
    }
    let blocks = |all: &mut dyn Iterator<Item = usize>| all.map(|i| region[i]).collect::<Vec<_>>();
    let cycle =
        |m: &Vec<usize>| (blocks(&mut m.iter().copied()), blocks(&mut m.iter().copied().filter(|&i| entered[i])));
    members.iter().filter(|m| m.len() > 1).map(cycle).collect()
}

/// Puts a block before the `entries` of a cycle: every edge of the region to
/// one of them goes there. Gives it, and the blocks added on the edges of
/// those that go to several, with where they come from.
fn choose(f: &mut Function, region: &[Block], entries: &[Block]) -> (Block, Vec<(Block, Block)>) {
    let chooser = f.add_block();
    let mut between = vec![];
    // For each entry, the blocks its edges now come from, by the old ones.
    let mut from: Vec<HashMap<Block, Block>> = vec![HashMap::new(); entries.len()];
    let mut number = vec![];
    for &b in region {
        let to = f.block(b).term.successors();
        let mine: Vec<usize> = (0..entries.len()).filter(|&i| to.contains(&entries[i])).collect();
        for &i in &mine {
            let last = if mine.len() == 1 {
                b
            } else {
                let last = f.add_block();
                f.blocks[last.index()].term = Term::Jump(chooser);
                between.push((b, last));
                last
            };
            let k = f.add_inst(Inst::Iconst(i as u64), Some(Type::I32));
            f.blocks[last.index()].insts.push(k);
            number.push((last, k));
            from[i].insert(b, last);
            let target = if last == b { chooser } else { last };
            f.blocks[b.index()].term.map_successors(|s| {
                if *s == entries[i] {
                    *s = target;
                }
            });
        }
    }
    let mut insts = vec![f.add_inst(Inst::Phi(number), Some(Type::I32))];
    for (i, &e) in entries.iter().enumerate() {
        let phis: Vec<Value> =
            f.block(e).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect();
        for v in phis {
            let Inst::Phi(incoming) = f.inst(v) else { unreachable!("a phi") };
            let incoming = incoming.iter().filter_map(|(b, x)| Some((*from[i].get(b)?, *x))).collect();
            let chosen = f.add_inst(Inst::Phi(incoming), f.ty(v));
            insts.push(chosen);
            *f.inst_mut(v) = Inst::Phi(vec![(chooser, chosen)]);
        }
    }
    let (last, cases) = entries.split_last().expect("several entries");
    let cases = cases.iter().enumerate().map(|(i, &e)| (i as u64, e)).collect();
    let block = &mut f.blocks[chooser.index()];
    block.term = Term::Switch(insts[0], cases, *last);
    block.insts = insts;
    (chooser, between)
}
