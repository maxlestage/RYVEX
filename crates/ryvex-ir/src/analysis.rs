//! Facts about the control flow of a function: predecessors, reverse
//! postorder, dominators, loops.

use crate::{Block, Function, Value};

/// The control-flow graph: predecessors and successors of each block, and the
/// blocks reachable from the entry in reverse postorder.
#[derive(Clone, Debug)]
pub struct Cfg {
    pub succs: Vec<Vec<Block>>,
    pub preds: Vec<Vec<Block>>,
    /// The reachable blocks, each before its successors (except along back edges).
    pub rpo: Vec<Block>,
    /// Position of each block in `rpo`; `usize::MAX` for unreachable blocks.
    pub order: Vec<usize>,
}

impl Cfg {
    pub fn new(f: &Function) -> Cfg {
        let n = f.blocks.len();
        let succs: Vec<Vec<Block>> = f.blocks.iter().map(|b| b.term.successors()).collect();
        let mut preds = vec![vec![]; n];
        for (i, s) in succs.iter().enumerate() {
            for &t in s {
                // One entry per edge: a `br v, b1, b1` gives b1 two predecessors.
                preds[t.index()].push(Block(i as u32));
            }
        }
        let mut post = vec![];
        let mut seen = vec![false; n];
        if n > 0 {
            // Iterative depth-first search: (block, next successor to visit).
            let mut stack = vec![(Block(0), 0usize)];
            seen[0] = true;
            while let Some((b, i)) = stack.pop() {
                if let Some(&s) = succs[b.index()].get(i) {
                    stack.push((b, i + 1));
                    if !seen[s.index()] {
                        seen[s.index()] = true;
                        stack.push((s, 0));
                    }
                } else {
                    post.push(b);
                }
            }
        }
        post.reverse();
        let mut order = vec![usize::MAX; n];
        for (i, b) in post.iter().enumerate() {
            order[b.index()] = i;
        }
        Cfg { succs, preds, rpo: post, order }
    }

    pub fn reachable(&self, b: Block) -> bool {
        self.order[b.index()] != usize::MAX
    }

    /// Reachable predecessors of a block, without repeats.
    pub fn live_preds(&self, b: Block) -> Vec<Block> {
        let mut v: Vec<Block> = self.preds[b.index()].iter().copied().filter(|&p| self.reachable(p)).collect();
        v.sort();
        v.dedup();
        v
    }
}

/// The dominator tree: a block dominates another when every path from the
/// entry to the second goes through the first.
#[derive(Clone, Debug)]
pub struct DomTree {
    /// The immediate dominator; the entry's is itself; `None` if unreachable.
    pub idom: Vec<Option<Block>>,
    pub children: Vec<Vec<Block>>,
    /// Preorder numbers in the tree, for constant-time dominance tests.
    pre: Vec<u32>,
    post: Vec<u32>,
}

impl DomTree {
    /// The iterative algorithm of Cooper, Harvey and Kennedy, on reverse postorder.
    pub fn new(cfg: &Cfg) -> DomTree {
        let n = cfg.succs.len();
        let mut idom: Vec<Option<Block>> = vec![None; n];
        if let Some(&entry) = cfg.rpo.first() {
            idom[entry.index()] = Some(entry);
            let intersect = |idom: &[Option<Block>], mut a: Block, mut b: Block| {
                while a != b {
                    while cfg.order[a.index()] > cfg.order[b.index()] {
                        a = idom[a.index()].expect("processed");
                    }
                    while cfg.order[b.index()] > cfg.order[a.index()] {
                        b = idom[b.index()].expect("processed");
                    }
                }
                a
            };
            let mut changed = true;
            while changed {
                changed = false;
                for &b in &cfg.rpo[1..] {
                    let mut new: Option<Block> = None;
                    for &p in &cfg.preds[b.index()] {
                        if idom[p.index()].is_none() {
                            continue;
                        }
                        new = Some(match new {
                            None => p,
                            Some(x) => intersect(&idom, p, x),
                        });
                    }
                    if new.is_some() && idom[b.index()] != new {
                        idom[b.index()] = new;
                        changed = true;
                    }
                }
            }
        }
        let mut children = vec![vec![]; n];
        for &b in cfg.rpo.iter().skip(1) {
            if let Some(d) = idom[b.index()] {
                children[d.index()].push(b);
            }
        }
        let mut pre = vec![u32::MAX; n];
        let mut post = vec![0; n];
        if let Some(&entry) = cfg.rpo.first() {
            let mut counter = 0;
            let mut stack = vec![(entry, false)];
            while let Some((b, done)) = stack.pop() {
                if done {
                    post[b.index()] = counter;
                    continue;
                }
                pre[b.index()] = counter;
                counter += 1;
                stack.push((b, true));
                for &c in children[b.index()].iter().rev() {
                    stack.push((c, false));
                }
            }
        }
        DomTree { idom, children, pre, post }
    }

    /// Whether `a` dominates `b` (a block dominates itself).
    pub fn dominates(&self, a: Block, b: Block) -> bool {
        let (pa, pb) = (self.pre[a.index()], self.pre[b.index()]);
        pa != u32::MAX && pb != u32::MAX && pa <= pb && self.post[b.index()] <= self.post[a.index()]
    }

    /// The blocks in a preorder of the tree: each after its dominator.
    pub fn preorder(&self, entry: Block) -> Vec<Block> {
        let mut out = vec![];
        let mut stack = vec![entry];
        while let Some(b) = stack.pop() {
            out.push(b);
            stack.extend(self.children[b.index()].iter().rev());
        }
        out
    }
}

/// A natural loop: a header and the blocks that reach a back edge to it
/// without going through it.
#[derive(Clone, Debug)]
pub struct Loop {
    pub header: Block,
    pub blocks: Vec<Block>,
    /// Depth of nesting, 1 for an outermost loop.
    pub depth: u32,
}

impl Loop {
    pub fn contains(&self, b: Block) -> bool {
        self.blocks.binary_search(&b).is_ok()
    }
}

/// The loops of a function, innermost last for each header nest.
pub fn loops(cfg: &Cfg, dom: &DomTree) -> Vec<Loop> {
    let mut by_header: Vec<(Block, Vec<Block>)> = vec![];
    for &b in &cfg.rpo {
        for &s in &cfg.succs[b.index()] {
            if !dom.dominates(s, b) {
                continue;
            }
            // b -> s is a back edge: s is a header.
            let mut body = vec![s];
            let mut work = vec![b];
            while let Some(x) = work.pop() {
                if body.contains(&x) {
                    continue;
                }
                body.push(x);
                work.extend(cfg.preds[x.index()].iter().copied().filter(|&p| cfg.reachable(p)));
            }
            match by_header.iter_mut().find(|(h, _)| *h == s) {
                Some((_, blocks)) => blocks.extend(body),
                None => by_header.push((s, body)),
            }
        }
    }
    let mut out: Vec<Loop> = by_header
        .into_iter()
        .map(|(header, mut blocks)| {
            blocks.sort();
            blocks.dedup();
            Loop { header, blocks, depth: 1 }
        })
        .collect();
    let depths: Vec<u32> = out
        .iter()
        .map(|l| out.iter().filter(|o| o.blocks.len() > l.blocks.len() && o.contains(l.header)).count() as u32 + 1)
        .collect();
    for (l, d) in out.iter_mut().zip(depths) {
        l.depth = d;
    }
    out.sort_by_key(|l| l.depth);
    out
}

/// Where each placed instruction is: its block and its index in it.
pub fn positions(f: &Function) -> Vec<Option<(Block, usize)>> {
    let mut pos = vec![None; f.insts.len()];
    for b in f.block_ids() {
        for (i, &v) in f.block(b).insts.iter().enumerate() {
            pos[v.index()] = Some((b, i));
        }
    }
    pos
}

/// The values live at the start of each block (phis of the block excluded:
/// they are defined there).
pub fn live_in(f: &Function, cfg: &Cfg) -> Vec<Vec<Value>> {
    let n = f.blocks.len();
    let words = f.insts.len().div_ceil(64);
    let mut live: Vec<Vec<u64>> = vec![vec![0; words]; n];
    let set = |s: &mut Vec<u64>, v: Value| s[v.index() / 64] |= 1 << (v.index() % 64);
    let clear = |s: &mut Vec<u64>, v: Value| s[v.index() / 64] &= !(1 << (v.index() % 64));
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo.iter().rev() {
            let data = f.block(b);
            let mut cur = vec![0u64; words];
            for &s in &cfg.succs[b.index()] {
                for (c, l) in cur.iter_mut().zip(&live[s.index()]) {
                    *c |= l;
                }
                // The phis of a successor read, along this edge, the value from b.
                for &v in &f.block(s).insts {
                    if let crate::Inst::Phi(incoming) = f.inst(v) {
                        for &(p, x) in incoming {
                            if p == b {
                                set(&mut cur, x);
                            }
                        }
                    }
                }
            }
            if let Some(a) = data.term.arg() {
                set(&mut cur, a);
            }
            for &v in data.insts.iter().rev() {
                clear(&mut cur, v);
                if !matches!(f.inst(v), crate::Inst::Phi(_)) {
                    f.inst(v).for_each_arg(|a| set(&mut cur, a));
                }
            }
            if cur != live[b.index()] {
                live[b.index()] = cur;
                changed = true;
            }
        }
    }
    live.into_iter()
        .map(|s| {
            let mut v = vec![];
            for (w, bits) in s.iter().enumerate() {
                let mut bits = *bits;
                while bits != 0 {
                    let i = bits.trailing_zeros() as usize;
                    v.push(Value((w * 64 + i) as u32));
                    bits &= bits - 1;
                }
            }
            v
        })
        .collect()
}
