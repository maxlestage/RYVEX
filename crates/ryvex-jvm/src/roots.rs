//! The roots of the collector in the frames of the functions.
//!
//! The collector (see `gc`) finds the objects a function still needs in a
//! stack of its own, `jvm.gc.roots`: static memory, apart from the stack
//! of the machine, so that nothing is assumed of how a backend lays its
//! frames out. `jvm.gc.top` is the end of the part in use.
//!
//! [`insert`] rewrites one function, after it is built and before any
//! optimization. A *safepoint* is a call that may reach the allocator.
//! Before each one, the function writes the references it will use after
//! the call at `base`, `base + 8`..., `base` being the top of the stack
//! when the function was entered, and sets the top after them. Nothing is
//! done when a function returns: its caller sets the top again before its
//! next safepoint, so that what a callee left above is never read. The
//! collector does not move objects, so nothing is read back after the
//! call.
//!
//! What is a reference:
//!
//! - a value of type `ptr` that a parameter, a load, a call or a phi
//!   gives (the operand stack of the bytecode, the temporaries of the
//!   library, the exception a call returned);
//! - a variable (a slot of 8 bytes whose address is only used by loads
//!   and stores of the slot) that holds such a value (the local variables
//!   of the bytecode);
//! - for an address computed from references (`array + 16 + 8 * i`, as a
//!   `ptr` or as an `i64`), the references it is computed from.
//!
//! What is not: constants, the addresses of symbols and of slots. A value
//! that is not a reference to an object of the heap (a class descriptor,
//! a string constant) may be written too: the collector tells them apart
//! by their address, and accepts an address inside an object.
//!
//! Liveness is computed over these candidates, backwards, to a fixed
//! point: only what is live after a safepoint is written before it. A
//! function without safepoints is left as it is, and so is one whose
//! safepoints are each the first of their path and keep nothing (a method
//! that only allocates the exception of a failed check): the top its
//! caller set is still right there.
//!
//! The stack of roots has an end: where a function reads the top, it
//! checks that its frame fits, and ends the program with the message of a
//! `StackOverflowError` otherwise.

use crate::GcFault;
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::rc::Rc;

/// The cell that holds the end of the roots in use.
pub(crate) const TOP: &str = "jvm.gc.top";
/// The stack of roots.
pub(crate) const ROOTS: &str = "jvm.gc.roots";
/// The function that ends the program when the roots do not fit.
pub(crate) const OVERFLOW: &str = "jvm.gc.overflow";

pub(crate) struct Config<'a> {
    /// Whether a call may reach the allocator.
    pub safepoint: &'a dyn Fn(Value, &Inst) -> bool,
    /// How far from the start of the stack of roots a frame may start, in
    /// bytes: the room left after it holds the largest frame.
    pub limit: u64,
    /// A kind of root left out on purpose, by the tests of the tests.
    pub fault: Option<GcFault>,
    /// The values that are an exception on its way to a handler (only
    /// filled for [`GcFault::Exception`]).
    pub exceptions: &'a [Value],
    /// Whether the program has threads: the top and the stack of roots
    /// are then those of the running thread, in its block (see
    /// `threads`).
    pub threads: bool,
}

/// A set of candidates, as bits.
#[derive(Clone, PartialEq)]
struct Bits(Vec<u64>);

impl Bits {
    fn new(n: usize) -> Bits {
        Bits(vec![0; n.div_ceil(64)])
    }

    fn set(&mut self, i: u32) {
        self.0[i as usize / 64] |= 1 << (i % 64);
    }

    fn clear(&mut self, i: u32) {
        self.0[i as usize / 64] &= !(1 << (i % 64));
    }

    fn union(&mut self, other: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= b;
        }
    }

    fn members(&self) -> Vec<u32> {
        let mut out = vec![];
        for (w, bits) in self.0.iter().enumerate() {
            let mut bits = *bits;
            while bits != 0 {
                out.push((w * 64) as u32 + bits.trailing_zeros());
                bits &= bits - 1;
            }
        }
        out
    }
}

/// What a candidate is: a value, or the content of a variable.
#[derive(Clone, Copy, PartialEq)]
enum Cand {
    Value(Value),
    Slot(Value, Type),
}

struct Analysis {
    cands: Vec<Cand>,
    /// For each value, the candidates it is computed from.
    origins: Vec<Rc<[u32]>>,
    /// For each slot that is a variable holding a reference, its candidate.
    slot: Vec<Option<u32>>,
}

/// Whether the instruction is a load or a store of the variable `s`.
fn slot_access(inst: &Inst, s: Value) -> bool {
    match inst {
        Inst::Load(a, 0) => *a == s,
        Inst::Store(x, a, 0) => *a == s && *x != s,
        _ => false,
    }
}

fn analyse(f: &Function, cfg: &Cfg) -> Analysis {
    let n = f.insts.len();
    // The slots that are variables: every use is a load or a store of
    // the whole slot.
    let mut var: Vec<bool> = f.insts.iter().map(|i| matches!(i.inst, Inst::Slot { size: 8, .. })).collect();
    for b in &f.blocks {
        for &v in &b.insts {
            let inst = f.inst(v);
            inst.for_each_arg(|a| {
                if var[a.index()] && !slot_access(inst, a) {
                    var[a.index()] = false;
                }
            });
        }
        if let Some(a) = b.term.arg() {
            var[a.index()] = false;
        }
    }

    let empty: Rc<[u32]> = Rc::from(vec![]);
    let mut order: Vec<Block> = cfg.rpo.clone();
    order.extend(f.block_ids().filter(|&b| !cfg.reachable(b)));
    // Phis of integers that carry an address: found by iteration.
    let mut int_phi = vec![false; n];
    loop {
        let mut cands: Vec<Cand> = vec![];
        let mut origins: Vec<Rc<[u32]>> = vec![empty.clone(); n];
        for &b in &order {
            for &v in &f.block(b).insts {
                let ty = f.ty(v);
                let own = match f.inst(v) {
                    Inst::Param(_)
                    | Inst::Load(..)
                    | Inst::Call(..)
                    | Inst::CallInd(..)
                    | Inst::SwiftCall(..)
                    | Inst::Result(..)
                    | Inst::Sys(..) => ty == Some(Type::Ptr),
                    Inst::Phi(_) => ty == Some(Type::Ptr) || int_phi[v.index()],
                    _ => false,
                };
                if own {
                    cands.push(Cand::Value(v));
                    origins[v.index()] = Rc::from(vec![cands.len() as u32 - 1]);
                    continue;
                }
                if !matches!(ty, Some(Type::Ptr | Type::I64)) {
                    continue;
                }
                let merged = |parts: &[Value]| -> Rc<[u32]> {
                    let mut all: Vec<u32> = parts.iter().flat_map(|p| origins[p.index()].iter().copied()).collect();
                    if all.is_empty() {
                        return empty.clone();
                    }
                    all.sort_unstable();
                    all.dedup();
                    Rc::from(all)
                };
                let derived = match f.inst(v) {
                    Inst::Cast(CastOp::Bitcast, a) | Inst::Copy(a) => origins[a.index()].clone(),
                    Inst::Bin(BinOp::Add | BinOp::Sub, a, b, _) => merged(&[*a, *b]),
                    Inst::Select(_, a, b) => merged(&[*a, *b]),
                    _ => empty.clone(),
                };
                origins[v.index()] = derived;
            }
        }
        let mut again = false;
        for b in &f.blocks {
            for &v in &b.insts {
                if let Inst::Phi(incoming) = f.inst(v)
                    && f.ty(v) == Some(Type::I64)
                    && !int_phi[v.index()]
                    && incoming.iter().any(|(_, x)| !origins[x.index()].is_empty())
                {
                    int_phi[v.index()] = true;
                    again = true;
                }
            }
        }
        if again {
            continue;
        }
        // The variables that hold references.
        let mut holds: Vec<Option<Type>> = vec![None; n];
        for b in &f.blocks {
            for &v in &b.insts {
                match f.inst(v) {
                    Inst::Load(s, 0) if var[s.index()] && f.ty(v) == Some(Type::Ptr) => {
                        holds[s.index()] = Some(Type::Ptr);
                    }
                    Inst::Store(x, s, 0) if var[s.index()] && !origins[x.index()].is_empty() => {
                        let ty = f.value_type(*x);
                        if holds[s.index()] != Some(Type::Ptr) {
                            holds[s.index()] = Some(ty);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut slot = vec![None; n];
        for (i, h) in holds.iter().enumerate() {
            if let Some(ty) = h {
                cands.push(Cand::Slot(Value(i as u32), *ty));
                slot[i] = Some(cands.len() as u32 - 1);
            }
        }
        return Analysis { cands, origins, slot };
    }
}

/// A reference stored in a slot that is not a variable (a buffer, a slot
/// whose address is passed on) would be missed: the name of such a
/// function is given back as an error.
fn check_buffers(f: &Function, a: &Analysis) -> Result<(), String> {
    let base = |mut v: Value| loop {
        match f.inst(v) {
            Inst::Slot { .. } => return Some(v),
            Inst::Cast(CastOp::Bitcast, x) => v = *x,
            Inst::Bin(BinOp::Add | BinOp::Sub, x, _, _) => v = *x,
            _ => return None,
        }
    };
    for b in &f.blocks {
        for &v in &b.insts {
            if let Inst::Store(x, at, _) = f.inst(v)
                && !a.origins[x.index()].is_empty()
                && let Some(s) = base(*at)
                && a.slot[s.index()].is_none()
            {
                return Err(format!("{}: {v} stores a reference in a slot the collector does not see", f.name));
            }
        }
    }
    Ok(())
}

/// Adds to `f` the code that keeps its roots; gives the number of entries
/// of its largest frame.
pub(crate) fn insert(f: &mut Function, config: &Config) -> Result<u32, String> {
    let cfg = Cfg::new(f);
    let is_safepoint = |f: &Function, v: Value| (config.safepoint)(v, f.inst(v));
    let reachable: Vec<Block> = cfg.rpo.clone();
    if !reachable.iter().any(|&b| f.block(b).insts.iter().any(|&v| is_safepoint(f, v))) {
        return Ok(0);
    }
    let a = analyse(f, &cfg);
    check_buffers(f, &a)?;
    let count = a.cands.len();

    // Liveness of the candidates at the start of each block.
    let nb = f.blocks.len();
    let mut live_in: Vec<Bits> = vec![Bits::new(count); nb];
    let uses = |cur: &mut Bits, v: Value| {
        for &c in a.origins[v.index()].iter() {
            cur.set(c);
        }
    };
    // The candidates live at the end of `b`.
    let live_out = |live_in: &[Bits], b: Block| {
        let mut cur = Bits::new(count);
        for &s in &cfg.succs[b.index()] {
            cur.union(&live_in[s.index()]);
            for &v in &f.block(s).insts {
                let Inst::Phi(incoming) = f.inst(v) else { break };
                for &(p, x) in incoming {
                    if p == b {
                        uses(&mut cur, x);
                    }
                }
            }
        }
        if let Some(x) = f.block(b).term.arg() {
            uses(&mut cur, x);
        }
        cur
    };
    // One instruction, backwards.
    let step = |cur: &mut Bits, v: Value| {
        for &c in a.origins[v.index()].iter() {
            if a.cands[c as usize] == Cand::Value(v) {
                cur.clear(c);
            }
        }
        match f.inst(v) {
            Inst::Phi(_) => {}
            Inst::Load(s, 0) if a.slot[s.index()].is_some() => cur.set(a.slot[s.index()].expect("checked")),
            Inst::Store(x, s, 0) if a.slot[s.index()].is_some() => {
                cur.clear(a.slot[s.index()].expect("checked"));
                uses(cur, *x);
            }
            inst => inst.for_each_arg(|x| uses(cur, x)),
        }
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &b in reachable.iter().rev() {
            let mut cur = live_out(&live_in, b);
            for &v in f.block(b).insts.iter().rev() {
                step(&mut cur, v);
            }
            if cur != live_in[b.index()] {
                live_in[b.index()] = cur;
                changed = true;
            }
        }
    }

    // What each safepoint keeps.
    // For the fault: the exceptions on their way, and the variables a
    // handler puts them in.
    let mut flying: Vec<Value> = config.exceptions.to_vec();
    let mut caught: Vec<Value> = vec![];
    if !flying.is_empty() {
        // The stack of a handler starts with a phi of them.
        let mut changed = true;
        while changed {
            changed = false;
            for &v in f.blocks.iter().flat_map(|b| &b.insts) {
                if let Inst::Phi(incoming) = f.inst(v)
                    && !flying.contains(&v)
                    && !incoming.is_empty()
                    && incoming.iter().all(|(_, x)| *x == v || flying.contains(x))
                {
                    flying.push(v);
                    changed = true;
                }
            }
        }
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Store(x, slot, 0) = f.inst(v)
                && flying.contains(x)
            {
                caught.push(*slot);
            }
        }
    }
    let exception = |c: u32| match a.cands[c as usize] {
        Cand::Value(v) => flying.contains(&v),
        Cand::Slot(s, _) => caught.contains(&s),
    };
    let dropped = |c: u32| match (config.fault, a.cands[c as usize]) {
        (Some(GcFault::Temporaries), Cand::Value(_)) => true,
        (Some(GcFault::Locals), Cand::Slot(..)) => true,
        (Some(GcFault::Exception), _) => exception(c),
        _ => false,
    };
    let mut kept: Vec<(Value, Vec<u32>)> = vec![];
    let mut weight = vec![0u32; count];
    for &b in &reachable {
        let mut cur = live_out(&live_in, b);
        for &v in f.block(b).insts.iter().rev() {
            if is_safepoint(f, v) {
                let mut after = cur.clone();
                for &c in a.origins[v.index()].iter() {
                    after.clear(c);
                }
                let list: Vec<u32> = after.members().into_iter().filter(|&c| !dropped(c)).collect();
                for &c in &list {
                    weight[c as usize] += 1;
                }
                kept.push((v, list));
            }
            step(&mut cur, v);
        }
    }
    // The candidates kept by the most safepoints come first: their place
    // in the frame is then the same from one safepoint to the next.
    for (_, list) in &mut kept {
        list.sort_by_key(|&c| (std::cmp::Reverse(weight[c as usize]), c));
    }
    let frame = kept.iter().map(|(_, l)| l.len()).max().unwrap_or(0) as u32;

    // A safepoint is the first of its path when no other one leads to it.
    let mut after_safepoint = vec![false; nb];
    let mut work: Vec<Block> =
        reachable.iter().copied().filter(|&b| f.block(b).insts.iter().any(|&v| is_safepoint(f, v))).collect();
    while let Some(b) = work.pop() {
        for &s in &cfg.succs[b.index()] {
            if !std::mem::replace(&mut after_safepoint[s.index()], true) {
                work.push(s);
            }
        }
    }
    let untouched = reachable.iter().all(|&b| {
        let insts = &f.block(b).insts;
        let n = insts.iter().filter(|&&v| is_safepoint(f, v)).count();
        n == 0 || (n == 1 && !after_safepoint[b.index()])
    }) && frame == 0;
    if untouched {
        return Ok(0);
    }

    // The entry block is cut after its parameters and slots: there the
    // top is read and the room for the frame checked.
    let lead =
        f.blocks[0].insts.iter().take_while(|&&v| matches!(f.inst(v), Inst::Param(_) | Inst::Slot { .. })).count();
    let rest = f.blocks[0].insts.split_off(lead);
    let body = f.add_block();
    let overflow = f.add_block();
    f.blocks[body.index()].insts = rest;
    f.blocks[body.index()].term = std::mem::replace(&mut f.blocks[0].term, Term::Trap);
    let moved: Vec<Block> = f.blocks[body.index()].term.successors();
    for s in moved {
        let phis: Vec<Value> =
            f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect();
        for v in phis {
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                for (p, _) in incoming {
                    if *p == Block(0) {
                        *p = body;
                    }
                }
            }
        }
    }
    let mut head: Vec<Value> = vec![];
    let add = |f: &mut Function, list: &mut Vec<Value>, inst: Inst, ty: Option<Type>| {
        let v = f.add_inst(inst, ty);
        list.push(v);
        v
    };
    let (top, base, roots) = if config.threads {
        let tp = add(f, &mut head, Inst::Call("__ryvex_thread_self".into(), vec![], false), Some(Type::Ptr));
        let tp_int = add(f, &mut head, Inst::Cast(CastOp::Bitcast, tp), Some(Type::I64));
        let offset = add(f, &mut head, Inst::Iconst(crate::threads::TOP as u64), Some(Type::I64));
        let cell = add(f, &mut head, Inst::Bin(BinOp::Add, tp_int, offset, Wrap::NONE), Some(Type::I64));
        let top = add(f, &mut head, Inst::Cast(CastOp::Bitcast, cell), Some(Type::Ptr));
        let base = add(f, &mut head, Inst::Load(top, 0), Some(Type::Ptr));
        let roots = add(f, &mut head, Inst::Load(tp, crate::threads::ROOTS), Some(Type::Ptr));
        (top, base, roots)
    } else {
        let top = add(f, &mut head, Inst::Addr(TOP.into()), Some(Type::Ptr));
        let base = add(f, &mut head, Inst::Load(top, 0), Some(Type::Ptr));
        (top, base, add(f, &mut head, Inst::Addr(ROOTS.into()), Some(Type::Ptr)))
    };
    let base_int = add(f, &mut head, Inst::Cast(CastOp::Bitcast, base), Some(Type::I64));
    let roots_int = add(f, &mut head, Inst::Cast(CastOp::Bitcast, roots), Some(Type::I64));
    let used = add(f, &mut head, Inst::Bin(BinOp::Sub, base_int, roots_int, Wrap::NONE), Some(Type::I64));
    let limit = add(f, &mut head, Inst::Iconst(config.limit), Some(Type::I64));
    let full = add(f, &mut head, Inst::Icmp(ICond::Ugt, used, limit), Some(Type::I8));
    // The top after a frame of each size, computed once.
    let mut tops: Vec<Option<Value>> = vec![None; frame as usize + 1];
    tops[0] = Some(base);
    for (_, list) in &kept {
        let k = list.len();
        if tops[k].is_none() {
            let bytes = add(f, &mut head, Inst::Iconst(8 * k as u64), Some(Type::I64));
            let sum = add(f, &mut head, Inst::Bin(BinOp::Add, base_int, bytes, Wrap::NONE), Some(Type::I64));
            tops[k] = Some(add(f, &mut head, Inst::Cast(CastOp::Bitcast, sum), Some(Type::Ptr)));
        }
    }
    f.blocks[0].insts.extend(head);
    f.blocks[0].term = Term::Br(full, overflow, body);
    let stop = f.add_inst(Inst::Call(OVERFLOW.into(), vec![], false), None);
    f.blocks[overflow.index()].insts.push(stop);

    // The stores before each safepoint. In a block, a place of the frame
    // that already holds the value is not written again.
    let kept: std::collections::HashMap<Value, Vec<u32>> = kept.into_iter().collect();
    let blocks: Vec<Block> = reachable.iter().map(|&b| if b == Block(0) { body } else { b }).collect();
    for b in blocks {
        let old = std::mem::take(&mut f.blocks[b.index()].insts);
        let mut new = Vec::with_capacity(old.len());
        // What each place holds: the candidate, and for a variable the
        // number of stores to it seen in the block.
        let mut held: Vec<Option<(u32, u32)>> = vec![None; frame as usize];
        let mut version: Vec<u32> = vec![];
        for v in old {
            if let Inst::Store(_, s, 0) = f.inst(v)
                && let Some(c) = a.slot[s.index()]
            {
                if version.is_empty() {
                    version = vec![0; count];
                }
                version[c as usize] += 1;
            }
            if is_safepoint(f, v) {
                let list = &kept[&v];
                for (i, &c) in list.iter().enumerate() {
                    let now = (c, version.get(c as usize).copied().unwrap_or(0));
                    if held[i] == Some(now) {
                        continue;
                    }
                    held[i] = Some(now);
                    let value = match a.cands[c as usize] {
                        Cand::Value(x) => x,
                        Cand::Slot(s, ty) => add(f, &mut new, Inst::Load(s, 0), Some(ty)),
                    };
                    add(f, &mut new, Inst::Store(value, base, 8 * i as i32), None);
                }
                add(f, &mut new, Inst::Store(tops[list.len()].expect("made above"), top, 0), None);
                // The callee writes above the top.
                held[list.len()..].fill(None);
            }
            new.push(v);
        }
        f.blocks[b.index()].insts = new;
    }
    Ok(frame)
}
