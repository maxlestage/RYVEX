//! Register allocation by linear scan, for every backend with registers.
//!
//! A backend selects instructions on virtual registers, and may name physical
//! registers where the instruction set or the calling convention wants them
//! (arguments, results, `div` on x86-64). The allocator:
//!
//! 1. numbers positions: instruction `i` reads its operands at `2i` and writes
//!    its results at `2i + 1`;
//! 2. computes which virtual registers are live across blocks, and gives each
//!    one interval, from its first position to its last;
//! 3. gives each physical register the ranges where it is taken by the code
//!    itself (written, then read; overwritten by a call);
//! 4. scans the intervals by start, giving each a free register whose ranges do
//!    not meet it, preferably the one of the other side of a move; when none is
//!    free, the interval that is cheapest to keep in memory goes there: the one
//!    with the fewest reads and writes for its length, those in loops counting
//!    ten times more per level of nesting (a value carried around a loop and
//!    read at each turn stays in a register);
//! 5. rewrites the code: registers in place of virtual ones, and for those in
//!    memory, a reload into a scratch register before the instruction and a
//!    spill after it.
//!
//! A backend keeps two scratch registers per class out of allocation, and
//! makes sure an instruction reads at most two values of a class in memory
//! (it reads all of its operands before it writes its results).

use std::fmt::Debug;

/// A register: physical below [`VIRT`], virtual from it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reg(pub u32);

pub const VIRT: u32 = 1 << 16;

impl Reg {
    pub const fn phys(n: u8) -> Reg {
        Reg(n as u32)
    }

    pub const fn virt(n: u32) -> Reg {
        Reg(VIRT + n)
    }

    pub fn is_virt(self) -> bool {
        self.0 >= VIRT
    }

    pub fn vindex(self) -> usize {
        debug_assert!(self.is_virt());
        (self.0 - VIRT) as usize
    }

    /// The number of a physical register.
    pub fn num(self) -> u8 {
        assert!(!self.is_virt(), "virtual register {self:?} after allocation");
        self.0 as u8
    }
}

impl Debug for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.is_virt() { write!(f, "%{}", self.0 - VIRT) } else { write!(f, "r{}", self.0) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Class {
    Int,
    Float,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Use,
    Def,
    /// Read, then written: the two-address instructions of x86-64.
    UseDef,
}

/// A machine instruction, as the allocator sees it.
pub trait MachInst: Clone + Debug {
    /// Calls `f` on every register operand, read or written.
    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access));
    /// `(destination, source)` for a copy between registers of one class.
    fn as_move(&self) -> Option<(Reg, Reg)> {
        None
    }
    /// The physical registers the instruction overwrites besides its operands
    /// (bit `n` for register `n`): a call.
    fn clobbers(&self) -> u128 {
        0
    }
}

/// What the allocator needs to know of a backend.
pub trait RegInfo {
    type Inst: MachInst;
    /// The registers it may give, in order of preference.
    fn allocatable(&self, class: Class) -> &[u8];
    /// Two registers per class, never given, for values in memory.
    fn scratch(&self, class: Class) -> [u8; 2];
    /// Writes a register to a spill slot.
    fn spill(&self, reg: u8, class: Class, slot: u32) -> Self::Inst;
    /// Reads a register from a spill slot.
    fn reload(&self, reg: u8, class: Class, slot: u32) -> Self::Inst;
}

#[derive(Clone, Debug)]
pub struct VBlock<I> {
    pub insts: Vec<I>,
    /// Indices of the successors in [`VCode::blocks`].
    pub succs: Vec<usize>,
}

/// A function on virtual registers, its blocks in the order of the code.
#[derive(Clone, Debug)]
pub struct VCode<I> {
    pub blocks: Vec<VBlock<I>>,
    /// The class of each virtual register.
    pub classes: Vec<Class>,
}

impl<I> VCode<I> {
    pub fn new_reg(&mut self, class: Class) -> Reg {
        self.classes.push(class);
        Reg::virt(self.classes.len() as u32 - 1)
    }
}

/// The result of allocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    /// Physical registers written by the code (bit `n` for register `n`).
    pub written: u128,
    /// 8-byte spill slots used.
    pub spill_slots: u32,
    /// Virtual registers that went to memory.
    pub spilled: u32,
}

#[derive(Clone, Copy, Debug)]
struct Interval {
    vreg: usize,
    start: u32,
    end: u32,
}

enum Home {
    Unset,
    Reg(u8),
    Slot(u32),
}

pub fn allocate<R: RegInfo>(info: &R, code: &mut VCode<R::Inst>) -> Allocation {
    let nv = code.classes.len();
    let words = nv.div_ceil(64).max(1);
    // Positions of the blocks.
    let mut block_start = vec![];
    let mut g = 0u32;
    for b in &code.blocks {
        block_start.push(g);
        g += b.insts.len() as u32;
    }
    let total = g;
    // Liveness: gen and kill sets per block, then live-out to a fixed point.
    let nb = code.blocks.len();
    let mut gen_set = vec![vec![0u64; words]; nb];
    let mut kill = vec![vec![0u64; words]; nb];
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        for inst in b.insts.iter_mut() {
            let mut uses = vec![];
            let mut defs = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt() {
                    match a {
                        Access::Use => uses.push(r.vindex()),
                        Access::Def => defs.push(r.vindex()),
                        Access::UseDef => {
                            uses.push(r.vindex());
                            defs.push(r.vindex())
                        }
                    }
                }
            });
            for u in uses {
                if kill[bi][u / 64] & (1 << (u % 64)) == 0 {
                    gen_set[bi][u / 64] |= 1 << (u % 64);
                }
            }
            for d in defs {
                kill[bi][d / 64] |= 1 << (d % 64);
            }
        }
    }
    let mut live_in = vec![vec![0u64; words]; nb];
    let mut live_out = vec![vec![0u64; words]; nb];
    let mut changed = true;
    while changed {
        changed = false;
        for bi in (0..nb).rev() {
            let mut out = vec![0u64; words];
            for &s in &code.blocks[bi].succs {
                for (o, l) in out.iter_mut().zip(&live_in[s]) {
                    *o |= l;
                }
            }
            let inn: Vec<u64> = (0..words).map(|w| gen_set[bi][w] | (out[w] & !kill[bi][w])).collect();
            if inn != live_in[bi] || out != live_out[bi] {
                live_in[bi] = inn;
                live_out[bi] = out;
                changed = true;
            }
        }
    }
    let depth = loop_depth(&code.blocks);
    // How much each virtual register is read and written, by loop depth.
    let mut weight = vec![0f64; nv];
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        let w = 10f64.powi(depth[bi].min(6) as i32);
        for inst in b.insts.iter_mut() {
            inst.regs(&mut |r, _| {
                if r.is_virt() {
                    weight[r.vindex()] += w;
                }
            });
        }
    }
    // Intervals of virtual registers, ranges of physical ones.
    let mut start = vec![u32::MAX; nv];
    let mut end = vec![0u32; nv];
    let mut fixed: Vec<Vec<(u32, u32)>> = vec![vec![]; 128];
    let mut hints: Vec<Vec<usize>> = vec![vec![]; nv];
    let mut phys_hint: Vec<Option<u8>> = vec![None; nv];
    let touch = |v: usize, p: u32, start: &mut Vec<u32>, end: &mut Vec<u32>| {
        start[v] = start[v].min(p);
        end[v] = end[v].max(p);
    };
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        let first = block_start[bi] * 2;
        let last = (block_start[bi] + b.insts.len() as u32) * 2;
        for w in 0..words {
            for (set, pos) in [(&live_in[bi], first), (&live_out[bi], last)] {
                let mut bits = set[w];
                while bits != 0 {
                    let v = w * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    touch(v, pos, &mut start, &mut end);
                }
            }
        }
        for (i, inst) in b.insts.iter_mut().enumerate() {
            let gpos = block_start[bi] + i as u32;
            let (use_pos, def_pos) = (2 * gpos, 2 * gpos + 1);
            if let Some((d, s)) = inst.as_move() {
                match (d.is_virt(), s.is_virt()) {
                    (true, true) => {
                        hints[d.vindex()].push(s.vindex());
                        hints[s.vindex()].push(d.vindex());
                    }
                    (true, false) => phys_hint[d.vindex()] = Some(s.num()),
                    (false, true) => phys_hint[s.vindex()] = Some(d.num()),
                    _ => {}
                }
            }
            let mut phys_uses = vec![];
            let mut phys_defs = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt() {
                    let v = r.vindex();
                    match a {
                        Access::Use => touch(v, use_pos, &mut start, &mut end),
                        Access::Def => touch(v, def_pos, &mut start, &mut end),
                        Access::UseDef => {
                            touch(v, use_pos, &mut start, &mut end);
                            touch(v, def_pos, &mut start, &mut end)
                        }
                    }
                } else {
                    let n = r.num() as usize;
                    if a != Access::Def {
                        phys_uses.push(n);
                    }
                    if a != Access::Use {
                        phys_defs.push(n);
                    }
                }
            });
            for n in phys_uses {
                match fixed[n].last_mut() {
                    Some(r) => r.1 = r.1.max(use_pos),
                    None => fixed[n].push((0, use_pos)),
                }
            }
            let clobbers = inst.clobbers();
            for (n, ranges) in fixed.iter_mut().enumerate() {
                if clobbers & (1 << n) != 0 || phys_defs.contains(&n) {
                    match ranges.last_mut() {
                        Some(r) if r.1 >= def_pos.saturating_sub(1) && r.1 >= use_pos => r.1 = r.1.max(def_pos),
                        _ => ranges.push((def_pos, def_pos)),
                    }
                }
            }
        }
    }
    let _ = total;
    let mut intervals: Vec<Interval> =
        (0..nv).filter(|&v| start[v] != u32::MAX).map(|v| Interval { vreg: v, start: start[v], end: end[v] }).collect();
    intervals.sort_by_key(|i| (i.start, i.end));

    let meets_fixed = |p: u8, s: u32, e: u32| -> bool {
        let ranges = &fixed[p as usize];
        // The first range that ends at or after s.
        let i = ranges.partition_point(|r| r.1 < s);
        ranges.get(i).is_some_and(|r| r.0 <= e)
    };

    let mut home: Vec<Home> = (0..nv).map(|_| Home::Unset).collect();
    let mut active: Vec<Interval> = vec![];
    let mut taken: u128 = 0;
    let mut slots = 0u32;
    let mut spilled = 0u32;
    for cur in intervals {
        active.retain(|a| {
            if a.end < cur.start {
                if let Home::Reg(p) = home[a.vreg] {
                    taken &= !(1u128 << p);
                }
                false
            } else {
                true
            }
        });
        let class = code.classes[cur.vreg];
        let free = |p: u8, taken: u128| taken & (1u128 << p) == 0 && !meets_fixed(p, cur.start, cur.end);
        let mut wanted: Vec<u8> = hints[cur.vreg]
            .iter()
            .filter_map(|&h| match home[h] {
                Home::Reg(p) => Some(p),
                _ => None,
            })
            .collect();
        wanted.extend(phys_hint[cur.vreg]);
        let choice = wanted
            .into_iter()
            .filter(|p| info.allocatable(class).contains(p))
            .find(|&p| free(p, taken))
            .or_else(|| info.allocatable(class).iter().copied().find(|&p| free(p, taken)));
        if let Some(p) = choice {
            home[cur.vreg] = Home::Reg(p);
            taken |= 1u128 << p;
            active.push(cur);
            continue;
        }
        // Nothing free: the cheapest interval to keep in memory goes there,
        // this one or one of the class whose register it can take.
        let cost = |i: &Interval| weight[i.vreg] / (i.end - i.start + 1) as f64;
        let victim = active
            .iter()
            .enumerate()
            .filter(|(_, a)| code.classes[a.vreg] == class)
            .filter(|(_, a)| match home[a.vreg] {
                Home::Reg(p) => !meets_fixed(p, cur.start, cur.end),
                _ => false,
            })
            .min_by(|(_, a), (_, b)| cost(a).total_cmp(&cost(b)))
            .filter(|(_, a)| cost(a) < cost(&cur))
            .map(|(i, _)| i);
        match victim {
            Some(i) => {
                let a = active.remove(i);
                let Home::Reg(p) = home[a.vreg] else { unreachable!() };
                home[a.vreg] = Home::Slot(slots);
                home[cur.vreg] = Home::Reg(p);
                active.push(cur);
            }
            None => home[cur.vreg] = Home::Slot(slots),
        }
        slots += 1;
        spilled += 1;
    }

    // Rewriting.
    let mut written: u128 = 0;
    for b in code.blocks.iter_mut() {
        let old = std::mem::take(&mut b.insts);
        let mut out = Vec::with_capacity(old.len());
        for mut inst in old {
            // Values in memory read or written by this instruction: (vreg, access).
            let mut mem: Vec<(usize, Access)> = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt()
                    && let Home::Slot(_) = home[r.vindex()]
                {
                    match mem.iter_mut().find(|m| m.0 == r.vindex()) {
                        Some(m) if m.1 != a => m.1 = Access::UseDef,
                        Some(_) => {}
                        None => mem.push((r.vindex(), a)),
                    }
                }
            });
            let mut scratch_of: Vec<(usize, u8)> = vec![];
            for class in [Class::Int, Class::Float] {
                let pool = info.scratch(class);
                let mut busy = [false; 2];
                let mut readers = [false; 2];
                // Read values first, then those only written, which may share a
                // register with a value only read.
                for pass in 0..2 {
                    for &(v, a) in mem.iter().filter(|m| code.classes[m.0] == class) {
                        if (a == Access::Def) != (pass == 1) {
                            continue;
                        }
                        let i = if pass == 0 {
                            let i = busy
                                .iter()
                                .position(|b| !b)
                                .expect("more than two values in memory in one instruction");
                            readers[i] = a == Access::Use;
                            i
                        } else {
                            busy.iter()
                                .position(|b| !b)
                                .or_else(|| readers.iter().position(|&r| r))
                                .expect("more than two values in memory in one instruction")
                        };
                        busy[i] = true;
                        if pass == 1 {
                            readers[i] = false;
                        }
                        scratch_of.push((v, pool[i]));
                    }
                }
            }
            for &(v, a) in &mem {
                if a != Access::Def {
                    let Home::Slot(s) = home[v] else { unreachable!() };
                    let r = scratch_of.iter().find(|x| x.0 == v).expect("given").1;
                    out.push(info.reload(r, code.classes[v], s));
                }
            }
            inst.regs(&mut |r, a| {
                if r.is_virt() {
                    let v = r.vindex();
                    *r = match home[v] {
                        Home::Reg(p) => Reg::phys(p),
                        Home::Slot(_) => Reg::phys(scratch_of.iter().find(|x| x.0 == v).expect("given").1),
                        // Never live: a result nobody reads. Any register of the class will do.
                        Home::Unset => Reg::phys(info.scratch(code.classes[v])[0]),
                    };
                }
                if a != Access::Use {
                    written |= 1u128 << r.num();
                }
            });
            written |= inst.clobbers();
            out.push(inst);
            for &(v, a) in &mem {
                if a != Access::Use {
                    let Home::Slot(s) = home[v] else { unreachable!() };
                    let r = scratch_of.iter().find(|x| x.0 == v).expect("given").1;
                    out.push(info.spill(r, code.classes[v], s));
                }
            }
        }
        b.insts = out;
    }
    Allocation { written, spill_slots: slots, spilled }
}

/// The number of loops each block is in. A loop is a header and the blocks
/// that reach one of its back edges (found by a depth-first search) without
/// going through the header; the back edges of one header make one loop.
fn loop_depth<I>(blocks: &[VBlock<I>]) -> Vec<u32> {
    let n = blocks.len();
    let mut preds: Vec<Vec<usize>> = vec![vec![]; n];
    for (b, block) in blocks.iter().enumerate() {
        for &s in &block.succs {
            preds[s].push(b);
        }
    }
    // Depth-first search: an edge to a block still on the stack goes back.
    let mut latches: Vec<Vec<usize>> = vec![vec![]; n];
    let mut state = vec![0u8; n]; // 0: unseen, 1: on the stack, 2: done
    if n > 0 {
        let mut stack = vec![(0usize, 0usize)];
        state[0] = 1;
        while let Some(top) = stack.last_mut() {
            let b = top.0;
            if let Some(&s) = blocks[b].succs.get(top.1) {
                top.1 += 1;
                match state[s] {
                    0 => {
                        state[s] = 1;
                        stack.push((s, 0));
                    }
                    1 => latches[s].push(b),
                    _ => {}
                }
            } else {
                state[b] = 2;
                stack.pop();
            }
        }
    }
    let mut depth = vec![0u32; n];
    let mut in_loop = vec![usize::MAX; n];
    for (h, ls) in latches.iter().enumerate() {
        if ls.is_empty() {
            continue;
        }
        in_loop[h] = h;
        depth[h] += 1;
        let mut work: Vec<usize> = ls.clone();
        while let Some(b) = work.pop() {
            if in_loop[b] == h {
                continue;
            }
            in_loop[b] = h;
            depth[b] += 1;
            work.extend(preds[b].iter().copied().filter(|&p| state[p] != 0));
        }
    }
    depth
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A toy machine: `Op(dst, a, b)` with 4 registers, 2 of them scratch.
    #[derive(Clone, Debug, PartialEq)]
    enum T {
        Op(Reg, Reg, Reg),
        Def(Reg),
        Use(Reg),
        Mov(Reg, Reg),
        Call,
        Spill(u8, u32),
        Reload(u8, u32),
    }

    impl MachInst for T {
        fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
            match self {
                T::Op(d, a, b) => {
                    f(a, Access::Use);
                    f(b, Access::Use);
                    f(d, Access::Def)
                }
                T::Def(d) => f(d, Access::Def),
                T::Use(u) => f(u, Access::Use),
                T::Mov(d, s) => {
                    f(s, Access::Use);
                    f(d, Access::Def)
                }
                _ => {}
            }
        }
        fn as_move(&self) -> Option<(Reg, Reg)> {
            match self {
                T::Mov(d, s) => Some((*d, *s)),
                _ => None,
            }
        }
        fn clobbers(&self) -> u128 {
            if *self == T::Call { 0b0011 } else { 0 }
        }
    }

    struct Toy;
    impl RegInfo for Toy {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
    }

    fn code(insts: Vec<T>, nv: u32) -> VCode<T> {
        VCode { blocks: vec![VBlock { insts, succs: vec![] }], classes: vec![Class::Int; nv as usize] }
    }

    fn blocks(succs: &[&[usize]]) -> Vec<VBlock<T>> {
        succs.iter().map(|s| VBlock { insts: vec![], succs: s.to_vec() }).collect()
    }

    #[test]
    fn loop_depth_counts_each_loop_once() {
        // 0 -> 1 (outer header) -> 2 (inner header) <-> 3; 2 -> 4 -> 1 and
        // 1 -> 5 -> 1: three back edges, two loops; 6 is after them.
        let b = blocks(&[&[1], &[2, 6], &[3, 4], &[2], &[1, 5], &[1], &[]]);
        assert_eq!(loop_depth(&b), vec![0, 1, 2, 2, 1, 1, 0]);
    }

    #[test]
    fn values_live_across_a_call_avoid_clobbered_registers() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Call, T::Use(v(0))], 1);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 0);
        let T::Def(r) = c.blocks[0].insts[0] else { panic!() };
        assert!(r.num() >= 2, "{r:?} is clobbered by the call");
    }

    #[test]
    fn spills_when_registers_run_out() {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        insts.extend((0..6).map(|i| T::Use(v(i))));
        let mut c = code(insts, 6);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 2);
        assert!(c.blocks[0].insts.iter().filter(|i| matches!(i, T::Spill(..))).count() == 2);
        // At every point, the registers given hold distinct live values.
    }

    #[test]
    fn moves_are_coalesced() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Use(v(1))], 2);
        allocate(&Toy, &mut c);
        let T::Mov(d, s) = c.blocks[0].insts[1] else { panic!() };
        assert_eq!(d, s);
    }

    #[test]
    fn fixed_registers_are_respected() {
        let v = Reg::virt;
        let p = Reg::phys;
        // r0 holds a parameter until it is copied; v0 is live meanwhile.
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), p(0)), T::Op(v(2), v(0), v(1)), T::Use(v(2))], 3);
        allocate(&Toy, &mut c);
        let T::Def(r) = c.blocks[0].insts[0] else { panic!() };
        assert_ne!(r, p(0));
    }
}
