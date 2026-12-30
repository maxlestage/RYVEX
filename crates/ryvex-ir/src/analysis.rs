//! Facts about the control flow of a function: predecessors, reverse
//! postorder, dominators, loops.

use crate::{BinOp, Block, CastOp, Function, Inst, Type, UnOp, Value};

/// A list of blocks for each block (its successors, or its predecessors),
/// all in one vector: `lists[b.index()]` is the list of `b`. Made in two
/// allocations, however many blocks there are: the graph of a function is
/// made again by most passes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockLists {
    /// Where the list of each block starts in `items`, and where the last
    /// one ends.
    start: Vec<u32>,
    items: Vec<Block>,
}

impl BlockLists {
    /// The number of lists (of blocks).
    pub fn len(&self) -> usize {
        self.start.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The lists, in the order of the blocks.
    pub fn iter(&self) -> impl Iterator<Item = &[Block]> {
        (0..self.len()).map(|i| &self[i])
    }
}

impl std::ops::Index<usize> for BlockLists {
    type Output = [Block];

    fn index(&self, i: usize) -> &[Block] {
        &self.items[self.start[i] as usize..self.start[i + 1] as usize]
    }
}

/// Calls `f` on each successor of a terminator, in the order of
/// [`crate::Term::successors`], without making a vector of them.
pub(crate) fn for_each_successor(term: &crate::Term, mut f: impl FnMut(Block)) {
    use crate::Term;
    match term {
        Term::Ret(_) | Term::Trap | Term::Unreachable | Term::Resume(_) => {}
        Term::Jump(b) => f(*b),
        Term::Br(_, t, e) | Term::Invoke(t, e) => {
            f(*t);
            f(*e)
        }
        Term::Switch(_, cases, default) => {
            cases.iter().for_each(|c| f(c.1));
            f(*default)
        }
    }
}

/// The control-flow graph: predecessors and successors of each block, and the
/// blocks reachable from the entry in reverse postorder.
#[derive(Clone, Debug)]
pub struct Cfg {
    pub succs: BlockLists,
    /// One entry per edge, in the order of the blocks they come from: a
    /// `br v, b1, b1` gives b1 two predecessors.
    pub preds: BlockLists,
    /// The reachable blocks, each before its successors (except along back edges).
    pub rpo: Vec<Block>,
    /// Position of each block in `rpo`; `usize::MAX` for unreachable blocks.
    pub order: Vec<usize>,
}

impl Cfg {
    pub fn new(f: &Function) -> Cfg {
        let n = f.blocks.len();
        let mut succs = BlockLists { start: Vec::with_capacity(n + 1), items: vec![] };
        // How many edges come into each block.
        let mut incoming = vec![0u32; n];
        for b in &f.blocks {
            succs.start.push(succs.items.len() as u32);
            for_each_successor(&b.term, |s| {
                succs.items.push(s);
                incoming[s.index()] += 1;
            });
        }
        succs.start.push(succs.items.len() as u32);
        // The predecessors, in the order of the blocks they come from.
        let mut start = Vec::with_capacity(n + 1);
        let mut at = 0u32;
        for count in incoming {
            start.push(at);
            at += count;
        }
        start.push(at);
        let mut items = vec![Block(0); at as usize];
        let mut next = start.clone();
        for i in 0..n {
            for &t in &succs[i] {
                items[next[t.index()] as usize] = Block(i as u32);
                next[t.index()] += 1;
            }
        }
        let preds = BlockLists { start, items };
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
    /// The algorithm SEMI-NCA (Georgiadis, Tarjan and Werneck): the
    /// semidominators of Lengauer and Tarjan, then each immediate dominator
    /// as the nearest common ancestor, in the depth-first tree, of the
    /// parent and the semidominator. Nearly linear in the edges, where the
    /// iterative algorithms walk up the tree for each edge, for each round:
    /// quadratic on a long chain of blocks that all branch to one block.
    pub fn new(cfg: &Cfg) -> DomTree {
        let n = cfg.succs.len();
        let mut idom: Vec<Option<Block>> = vec![None; n];
        if let Some(&entry) = cfg.rpo.first() {
            const NONE: u32 = u32::MAX;
            // Depth-first preorder from the entry: `num` of each block,
            // `vertex` of each number, `parent` in the tree (by number).
            let mut num = vec![NONE; n];
            let mut vertex: Vec<Block> = Vec::with_capacity(cfg.rpo.len());
            let mut parent: Vec<u32> = Vec::with_capacity(cfg.rpo.len());
            let mut stack: Vec<(Block, u32)> = vec![(entry, NONE)];
            while let Some((b, from)) = stack.pop() {
                if num[b.index()] != NONE {
                    continue;
                }
                num[b.index()] = vertex.len() as u32;
                vertex.push(b);
                parent.push(from);
                let me = num[b.index()];
                for &s in cfg.succs[b.index()].iter().rev() {
                    if num[s.index()] == NONE {
                        stack.push((s, me));
                    }
                }
            }
            let count = vertex.len();
            let mut semi: Vec<u32> = (0..count as u32).collect();
            let mut label: Vec<u32> = (0..count as u32).collect();
            let mut ancestor: Vec<u32> = vec![NONE; count];
            let mut path: Vec<u32> = vec![];
            for w in (1..count).rev() {
                for &p in &cfg.preds[vertex[w].index()] {
                    let v = num[p.index()];
                    if v == NONE {
                        continue;
                    }
                    // eval(v): the vertex of least semidominator on the
                    // path of the forest from v up (its root excluded),
                    // compressing the path.
                    let u = if ancestor[v as usize] == NONE {
                        v
                    } else {
                        let mut x = v;
                        while ancestor[ancestor[x as usize] as usize] != NONE {
                            path.push(x);
                            x = ancestor[x as usize];
                        }
                        while let Some(y) = path.pop() {
                            let a = ancestor[y as usize];
                            if semi[label[a as usize] as usize] < semi[label[y as usize] as usize] {
                                label[y as usize] = label[a as usize];
                            }
                            ancestor[y as usize] = ancestor[a as usize];
                        }
                        label[v as usize]
                    };
                    if semi[u as usize] < semi[w] {
                        semi[w] = semi[u as usize];
                    }
                }
                ancestor[w] = parent[w];
            }
            // The immediate dominator is the nearest ancestor of the parent
            // that is not below the semidominator.
            let mut dom: Vec<u32> = parent.clone();
            for w in 1..count {
                let mut d = dom[w];
                while d > semi[w] {
                    d = dom[d as usize];
                }
                dom[w] = d;
            }
            idom[entry.index()] = Some(entry);
            for w in 1..count {
                idom[vertex[w].index()] = Some(vertex[dom[w] as usize]);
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
    // The blocks already in the body of the back edge numbered `edge`.
    let mut in_body: Vec<usize> = vec![usize::MAX; cfg.succs.len()];
    let mut edge = 0;
    for &b in &cfg.rpo {
        for &s in &cfg.succs[b.index()] {
            if !dom.dominates(s, b) {
                continue;
            }
            // b -> s is a back edge: s is a header.
            edge += 1;
            let mut body = vec![s];
            in_body[s.index()] = edge;
            let mut work = vec![b];
            while let Some(x) = work.pop() {
                if in_body[x.index()] == edge {
                    continue;
                }
                in_body[x.index()] = edge;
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

/// The bits `v` may have set: a clear bit is known to be 0. `depth`: how
/// many instructions to look through.
pub fn possible_bits(f: &Function, v: Value, depth: u32) -> u64 {
    let Some(ty) = f.ty(v) else { return u64::MAX };
    let all = ty.mask();
    if depth == 0 || !ty.is_int() {
        return all;
    }
    let shift = |k: Value| match f.inst(k) {
        Inst::Iconst(k) => Some(*k),
        _ => None,
    };
    let p = |x: Value| possible_bits(f, x, depth - 1);
    // Every bit up to the highest of a number that is not above `max`.
    let up_to = |max: Option<u64>| match max {
        Some(max) if max <= all => u64::MAX.checked_shr(max.leading_zeros()).unwrap_or(0),
        _ => all,
    };
    let r = match *f.inst(v) {
        Inst::Iconst(c) => c,
        Inst::Icmp(..) | Inst::Fcmp(..) => 1,
        Inst::Cast(CastOp::Zext, x) => p(x) & f.ty(x).map_or(all, Type::mask),
        Inst::Cast(CastOp::Trunc, x) => p(x),
        Inst::Bin(BinOp::And, a, b, _) => p(a) & p(b),
        Inst::Bin(BinOp::Or | BinOp::Xor, a, b, _) => p(a) | p(b),
        Inst::Bin(BinOp::LShr, a, k, _) => match shift(k) {
            Some(k) if k < ty.bits() as u64 => p(a) >> k,
            _ => all,
        },
        // Of a number that is not negative.
        Inst::Bin(BinOp::AShr, a, k, _) => match (shift(k), p(a)) {
            (Some(k), bits) if k < ty.bits() as u64 && bits >> (ty.bits() - 1) & 1 == 0 => bits >> k,
            _ => all,
        },
        Inst::Bin(BinOp::Shl, a, k, _) => match shift(k) {
            Some(k) if k < ty.bits() as u64 => p(a) << k,
            _ => all,
        },
        // (The bits a number may have make the largest it may be; the low
        // ones that both sides have clear stay so.)
        Inst::Bin(BinOp::Add, a, b, _) => {
            let (a, b) = (p(a), p(b));
            up_to(a.checked_add(b)) & u64::MAX.checked_shl((a | b).trailing_zeros()).unwrap_or(0)
        }
        Inst::Bin(BinOp::Mul, a, b, _) => {
            let (a, b) = (p(a), p(b));
            up_to(a.checked_mul(b)) & u64::MAX.checked_shl(a.trailing_zeros() + b.trailing_zeros()).unwrap_or(0)
        }
        // An address is a multiple of the alignment.
        Inst::Slot { align, .. } => !(u64::from(align.max(1)) - 1),
        Inst::Cast(CastOp::Bitcast, x) if f.ty(x).is_some_and(|t| t.is_int()) => p(x),
        Inst::Bin(BinOp::UMulH, a, b, _) => {
            let most = ((u128::from(p(a)) * u128::from(p(b))) >> 64) as u64;
            u64::MAX.checked_shr(most.leading_zeros()).unwrap_or(0)
        }
        Inst::Select(_, a, b) => p(a) | p(b),
        // The values that meet, a few of them looked at from nearby.
        Inst::Phi(ref incoming) if incoming.len() <= 8 => {
            let mut bits = 0;
            for &(_, x) in incoming.iter().filter(|e| e.1 != v) {
                bits |= possible_bits(f, x, (depth - 1).min(2));
                if bits & all == all {
                    break;
                }
            }
            bits
        }
        // At most the number of bits.
        Inst::Unary(UnOp::Ctz | UnOp::Clz, _) => 2 * u64::from(ty.bits()) - 1,
        _ => all,
    };
    r & all
}

/// The bits of `v` that are known to be 1, as [`possible_bits`] gives those
/// that may be.
pub fn certain_bits(f: &Function, v: Value, depth: u32) -> u64 {
    let Some(ty) = f.ty(v).filter(|t| t.is_int()) else { return 0 };
    if depth == 0 {
        return 0;
    }
    let p = |x: Value| certain_bits(f, x, depth - 1);
    let shift = |k: Value| match *f.inst(k) {
        Inst::Iconst(k) if k < ty.bits() as u64 => Some(k),
        _ => None,
    };
    let r = match *f.inst(v) {
        Inst::Iconst(c) => c,
        Inst::Cast(CastOp::Zext | CastOp::Trunc, x) => p(x),
        Inst::Bin(BinOp::And, a, b, _) => p(a) & p(b),
        Inst::Bin(BinOp::Or, a, b, _) => p(a) | p(b),
        Inst::Bin(BinOp::LShr, a, k, _) => shift(k).map_or(0, |k| p(a) >> k),
        Inst::Bin(BinOp::Shl, a, k, _) => shift(k).map_or(0, |k| p(a) << k),
        Inst::Select(_, a, b) => p(a) & p(b),
        Inst::Phi(ref incoming) if incoming.len() <= 8 => {
            let near = (depth - 1).min(2);
            let others = incoming.iter().filter(|e| e.1 != v);
            others.map(|e| certain_bits(f, e.1, near)).reduce(|a, b| a & b).unwrap_or(0)
        }
        _ => 0,
    };
    r & ty.mask()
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

/// Whether a function computes numbers alone from the address of its
/// arguments on the stack, which it neither reads nor gives to another: that
/// of its frame, `__builtin_frame_address(0)`, compared with the end of the
/// stack. Inlined, it is that of the function it goes into, as GCC and clang
/// have it.
pub fn only_an_address(f: &Function) -> bool {
    let mut of_it = vec![false; f.insts.len()];
    // The values are made before they are read, but for the phis.
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        let inst = f.inst(v);
        let mut reads = false;
        inst.for_each_arg(|a| reads |= of_it[a.index()]);
        match inst {
            Inst::StackArgs(_) | Inst::Bin(..) | Inst::Cast(..) => {
                of_it[v.index()] = reads || matches!(inst, Inst::StackArgs(_));
            }
            Inst::Icmp(..) => {}
            Inst::Debug(..) => {}
            _ if reads => return false,
            _ => {}
        }
    }
    // Nor read before in the order of the blocks.
    f.blocks.iter().flat_map(|b| &b.insts).all(|&v| {
        let mut reads = false;
        f.inst(v).for_each_arg(|a| reads |= of_it[a.index()]);
        !reads || of_it[v.index()] || matches!(f.inst(v), Inst::Icmp(..) | Inst::Debug(..))
    })
}
