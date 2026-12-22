//! The reduction of a failing program: instructions replaced by constants or
//! by one of their operands, branches turned into jumps, functions removed,
//! for as long as the failure persists.
//!
//! A reduction must not bring in what the generator avoids (see
//! [`crate::program`]): [`guarded`] checks that the guards are still whole, and
//! the caller checks that the interpreter still runs the program to its end.

use crate::program::shapes::WALK;
use ryvex_ir::*;

/// Whether the guards the generator puts before what the IR leaves open are
/// all in place: bits of floats without NaN, pointers inside their region,
/// copies within the regions, slots written before they are read.
pub fn guarded(m: &Module) -> bool {
    m.functions.iter().all(guarded_function)
}

fn guarded_function(f: &Function) -> bool {
    for b in &f.blocks {
        for &v in &b.insts {
            let ok = match f.inst(v) {
                Inst::Cast(CastOp::Bitcast, x) if f.value_type(*x).is_float() => without_nan(f, *x),
                Inst::Cast(CastOp::Bitcast, x) if f.ty(v) == Some(Type::Ptr) => {
                    inner_pointer(f, *x) || walks(f, v, &mut vec![])
                }
                Inst::Store(x, _, _) if f.value_type(*x).is_float() => without_nan(f, *x),
                // The length of a copy within the regions.
                Inst::Call(name, args, _) if matches!(name.as_str(), "memcpy" | "memmove" | "memset" | "memcmp") => {
                    args.len() == 3 && small(f, args[2], Type::I64) || iconst(f, args[2]).is_some_and(|k| k <= 64)
                }
                _ => true,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn fconst(f: &Function, v: Value) -> Option<f64> {
    match f.inst(v) {
        Inst::Fconst(x) => Some(*x),
        _ => None,
    }
}

fn iconst(f: &Function, v: Value) -> Option<u64> {
    match f.inst(v) {
        Inst::Iconst(x) => Some(*x),
        _ => None,
    }
}

/// `select (fcmp une x, x), k, x` with `k` not NaN, or a constant not NaN.
fn without_nan(f: &Function, v: Value) -> bool {
    if let Some(k) = fconst(f, v) {
        return !k.is_nan();
    }
    let Inst::Select(c, k, x) = f.inst(v) else { return false };
    matches!(f.inst(*c), Inst::Fcmp(FCond::Ne, a, b) if a == x && b == x) && fconst(f, *k).is_some_and(|k| !k.is_nan())
}

/// A value below the width of its type (a length below 64): a constant, or
/// a value masked with a constant.
fn small(f: &Function, s: Value, ty: Type) -> bool {
    let bits = ty.bits() as u64;
    if let Some(k) = iconst(f, s) {
        return k < bits;
    }
    match f.inst(s) {
        Inst::Bin(BinOp::And, a, b, _) => {
            iconst(f, *a).is_some_and(|k| k < bits) || iconst(f, *b).is_some_and(|k| k < bits)
        }
        _ => false,
    }
}

/// The address of a pointer plus `(x & 3) << 3` (or a constant multiple of
/// 8 below 32), as integers.
fn inner_pointer(f: &Function, a: Value) -> bool {
    let Inst::Bin(BinOp::Add, p, off, _) = f.inst(a) else { return false };
    if !matches!(f.inst(*p), Inst::Cast(CastOp::Bitcast, q) if f.ty(*q) == Some(Type::Ptr)) {
        return false;
    }
    if let Some(k) = iconst(f, *off) {
        return k % 8 == 0 && k < 32;
    }
    let Inst::Bin(BinOp::Shl, x, s, _) = f.inst(*off) else { return false };
    if iconst(f, *s) != Some(3) {
        return false;
    }
    match f.inst(*x) {
        Inst::Bin(BinOp::And, a, b, _) => {
            iconst(f, *a).is_some_and(|k| k <= 3) || iconst(f, *b).is_some_and(|k| k <= 3)
        }
        Inst::Iconst(k) => *k <= 3,
        _ => false,
    }
}

/// Whether a pointer is one of a loop that walks the page kept for them
/// (its address read from `ptrs`), advanced or not: a loop that goes too far
/// stops on the page after it, which nothing may read.
fn walks(f: &Function, p: Value, seen: &mut Vec<Value>) -> bool {
    if seen.contains(&p) {
        return false;
    }
    seen.push(p);
    match f.inst(p) {
        Inst::Load(a, WALK) => matches!(f.inst(*a), Inst::Addr(s) if s.ends_with("ptrs")),
        Inst::Phi(incoming) => incoming.iter().any(|&(_, x)| walks(f, x, seen)),
        Inst::Cast(CastOp::Bitcast, a) => match f.inst(*a) {
            Inst::Bin(BinOp::Add, q, _, _) => {
                matches!(f.inst(*q), Inst::Cast(CastOp::Bitcast, q) if f.ty(*q) == Some(Type::Ptr) && walks(f, *q, seen))
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether a store writes a slot before anything reads it: in the entry
/// block, a constant or a pointer stored straight into a slot. Those stay.
fn initializes(f: &Function, b: Block, v: Value) -> bool {
    let Inst::Store(x, a, _) = f.inst(v) else { return false };
    b == f.entry()
        && matches!(f.inst(*a), Inst::Slot { .. })
        && (matches!(f.inst(*x), Inst::Iconst(_) | Inst::Fconst(_)) || f.ty(*x) == Some(Type::Ptr))
}

/// The number of instructions of a module, to tell progress.
pub fn size(m: &Module) -> usize {
    m.functions.iter().map(|f| f.size()).sum::<usize>() + m.functions.len() * 4
}

/// Replaces `v` by a zero of its type, or removes it when it has no value.
/// Gives false when that is not possible (pointers, parameters, slots).
fn zero(f: &mut Function, v: Value) -> bool {
    let ty = f.ty(v);
    match f.inst(v) {
        Inst::Param(_) | Inst::Slot { .. } | Inst::Addr(_) | Inst::Nop | Inst::LandingPad { .. } => return false,
        _ if ty == Some(Type::Ptr) => return false,
        _ => {}
    }
    let Some((b, i)) = position(f, v) else { return false };
    if f.inst(v).is_call() {
        // Its further results go with it.
        let results: Vec<Value> = f.block(b).insts[i + 1..]
            .iter()
            .copied()
            .take_while(|&r| matches!(f.inst(r), Inst::Result(c, _) if *c == v))
            .collect();
        for r in results {
            let t = f.value_type(r);
            *f.inst_mut(r) = if t.is_float() { Inst::Fconst(0.0) } else { Inst::Iconst(0) };
        }
    }
    match ty {
        None => {
            if initializes(f, b, v) {
                return false;
            }
            f.block_mut(b).insts.remove(i);
        }
        Some(t) => {
            let is_phi = matches!(f.inst(v), Inst::Phi(_));
            *f.inst_mut(v) = if t.is_float() { Inst::Fconst(0.0) } else { Inst::Iconst(0) };
            if is_phi {
                // After the phis of the block.
                f.block_mut(b).insts.remove(i);
                let insts = &f.block(b).insts;
                let at = insts.iter().position(|&x| !matches!(f.inst(x), Inst::Phi(_))).unwrap_or(insts.len());
                f.block_mut(b).insts.insert(at, v);
            }
        }
    }
    true
}

fn position(f: &Function, v: Value) -> Option<(Block, usize)> {
    f.block_ids().find_map(|b| f.block(b).insts.iter().position(|&x| x == v).map(|i| (b, i)))
}

/// Replaces `v` by its operand `n` when of the same type.
fn forward(f: &mut Function, v: Value, n: usize) -> bool {
    // Not pointers: one may point to less than the other.
    let Some(ty) = f.ty(v).filter(|&t| t != Type::Ptr) else { return false };
    let operand = match f.inst(v) {
        Inst::Bin(_, a, b, _) => [Some(*a), Some(*b)][n.min(1)],
        Inst::Unary(_, a) | Inst::Copy(a) if n == 0 => Some(*a),
        Inst::Select(_, a, b) => [Some(*a), Some(*b)][n.min(1)],
        _ => None,
    };
    let Some(x) = operand.filter(|&x| f.ty(x) == Some(ty)) else { return false };
    let Some((b, i)) = position(f, v) else { return false };
    f.replace_uses(v, x);
    f.block_mut(b).insts.remove(i);
    true
}

/// Turns the terminator of `b` into a jump to its successor `n`.
fn jump(f: &mut Function, b: Block, n: usize) -> bool {
    let succs = f.block(b).term.successors();
    if !matches!(f.block(b).term, Term::Br(..) | Term::Switch(..)) || n >= succs.len() {
        return false;
    }
    let to = succs[n];
    f.block_mut(b).term = Term::Jump(to);
    // The blocks it no longer goes to forget it.
    for s in succs {
        if s == to {
            continue;
        }
        for i in 0..f.block(s).insts.len() {
            let v = f.block(s).insts[i];
            if let Inst::Phi(incoming) = f.inst_mut(v) {
                incoming.retain(|(p, _)| *p != b);
            }
        }
    }
    true
}

/// Removes what nothing uses, and the blocks nothing reaches.
fn tidy(m: &mut Module) {
    for f in &mut m.functions {
        ryvex_opt::dce::run(f);
        ryvex_opt::compact::run(f);
    }
    // Functions and data nothing names, until none is left.
    loop {
        let named = |name: &str| {
            m.data.iter().any(|d| d.name != name && d.relocs.iter().any(|r| r.symbol == name))
                || m.functions.iter().any(|g| {
                    g.blocks.iter().flat_map(|b| &b.insts).any(|&v| match g.inst(v) {
                        Inst::Call(s, ..) | Inst::Addr(s) => s == name,
                        _ => false,
                    })
                })
        };
        if let Some(i) = m.functions.iter().position(|g| g.name != "main" && !named(&g.name)) {
            m.functions.remove(i);
        } else if let Some(i) = m.data.iter().position(|d| !named(&d.name)) {
            m.data.remove(i);
        } else {
            break;
        }
    }
}

/// An edit of one function: what it changes, at a place.
#[derive(Clone, Copy)]
enum Edit {
    Zero(Value),
    Forward(Value, usize),
    Jump(Block, usize),
}

fn apply(f: &mut Function, e: Edit) -> bool {
    match e {
        Edit::Zero(v) => zero(f, v),
        Edit::Forward(v, n) => forward(f, v, n),
        Edit::Jump(b, n) => jump(f, b, n),
    }
}

/// Reduces `m` while `fails` holds; `fails(m)` holds at the start. `budget`
/// bounds the number of tries.
pub fn reduce(m: &Module, mut fails: impl FnMut(&Module) -> bool, budget: usize) -> Module {
    let mut best = m.clone();
    let mut tries = 0;
    let mut attempt = |cand: Module, best: &mut Module, tries: &mut usize| -> bool {
        *tries += 1;
        if verify::module(&cand).is_ok() && guarded(&cand) && fails(&cand) {
            *best = cand;
            true
        } else {
            false
        }
    };
    // The tidy module first.
    let mut tidied = best.clone();
    tidy(&mut tidied);
    if tidied.to_string() != best.to_string() {
        attempt(tidied, &mut best, &mut tries);
    }
    loop {
        let start = size(&best);
        // Whole functions: their calls replaced by zeros.
        let mut fi = 0;
        while fi < best.functions.len() && tries < budget {
            let name = best.functions[fi].name.clone();
            if name != "main" {
                let mut cand = best.clone();
                let mut ok = true;
                for g in &mut cand.functions {
                    let calls: Vec<Value> = g
                        .blocks
                        .iter()
                        .flat_map(|b| &b.insts)
                        .copied()
                        .filter(|&v| matches!(g.inst(v), Inst::Call(s, ..) if *s == name))
                        .collect();
                    for v in calls {
                        ok &= zero(g, v);
                    }
                }
                if ok {
                    tidy(&mut cand);
                    if cand.functions.len() < best.functions.len() && attempt(cand, &mut best, &mut tries) {
                        continue;
                    }
                }
            }
            fi += 1;
        }
        for fi in 0..best.functions.len() {
            // Branches, then instructions in chunks, then operands; the
            // edits of an earlier function may have removed this one.
            if fi >= best.functions.len() {
                break;
            }
            let f = &best.functions[fi];
            let edits: Vec<Edit> = f
                .block_ids()
                .flat_map(|b| (0..f.block(b).term.successors().len()).map(move |n| Edit::Jump(b, n)))
                .collect();
            run_edits(&mut best, fi, edits, &mut attempt, &mut tries, budget, false);
            if fi >= best.functions.len() {
                break;
            }
            let f = &best.functions[fi];
            let edits: Vec<Edit> = f.blocks.iter().flat_map(|b| &b.insts).rev().map(|&v| Edit::Zero(v)).collect();
            run_edits(&mut best, fi, edits, &mut attempt, &mut tries, budget, true);
            if fi >= best.functions.len() {
                break;
            }
            let f = &best.functions[fi];
            let edits: Vec<Edit> = f
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .rev()
                .flat_map(|&v| [Edit::Forward(v, 0), Edit::Forward(v, 1)])
                .collect();
            run_edits(&mut best, fi, edits, &mut attempt, &mut tries, budget, false);
            if fi >= best.functions.len() {
                break;
            }
        }
        if size(&best) >= start || tries >= budget {
            break;
        }
    }
    // When the tidy module no longer fails (the failure may depend on the
    // registers and the frame), its parts one by one.
    for pass in [ryvex_opt::dce::run, ryvex_opt::compact::run] {
        let mut cand = best.clone();
        cand.functions.iter_mut().for_each(|f| {
            pass(f);
        });
        if cand.to_string() != best.to_string() {
            attempt(cand, &mut best, &mut tries);
        }
    }
    best
}

/// Tries edits of function `fi`: in chunks, halved down to one, when
/// `chunks`; one by one otherwise. The values edits name stay valid: an
/// edit never renumbers, and the tidying after it is tried apart.
fn run_edits(
    best: &mut Module,
    fi: usize,
    edits: Vec<Edit>,
    attempt: &mut impl FnMut(Module, &mut Module, &mut usize) -> bool,
    tries: &mut usize,
    budget: usize,
    chunks: bool,
) {
    let mut size = if chunks { edits.len().div_ceil(2).max(1) } else { 1 };
    let mut done = vec![false; edits.len()];
    loop {
        let mut i = 0;
        while i < edits.len() && *tries < budget {
            let end = (i + size).min(edits.len());
            if done[i..end].iter().all(|&d| d) {
                i = end;
                continue;
            }
            let mut cand = best.clone();
            if fi >= cand.functions.len() {
                return;
            }
            let mut any = false;
            for (k, e) in edits[i..end].iter().enumerate() {
                if !done[i + k] && apply(&mut cand.functions[fi], *e) {
                    any = true;
                }
            }
            if any && attempt(cand, best, tries) {
                done[i..end].iter_mut().for_each(|d| *d = true);
            }
            i = end;
        }
        if size == 1 || *tries >= budget {
            break;
        }
        size = size.div_ceil(2);
    }
    // Then the tidy module, renumbered.
    let mut cand = best.clone();
    tidy(&mut cand);
    if cand.to_string() != best.to_string() {
        attempt(cand, best, tries);
    }
}
