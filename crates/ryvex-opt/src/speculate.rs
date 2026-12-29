//! If-conversion: the small branches that only choose between values
//! become `select`s, for the targets that choose without a jump
//! ([`ryvex_ir::Selects`]), as LLVM's SimplifyCFG speculates them.
//!
//! A block that branches on `c` to two arms that both jump to one block
//! (a diamond), or to one arm that jumps to its other successor (a
//! triangle), where each arm has a single predecessor, no phis, and at most
//! [`ARM`] cheap instructions: integer arithmetic but divisions and
//! products, comparisons, conversions between integers, constants of
//! integers, addresses of symbols, a negation of a float, and loads of
//! bytes the block itself already read or wrote (of the plain accesses of
//! C, no call since, which may have freed the memory, or of a slot, so
//! that reading them again cannot stop the program).
//! The arms move to the end of the block, each phi of the join that takes
//! two values from the two ways takes `select c, then, else` from the block
//! instead, and the block jumps to the join; [`crate::simplify_cfg`] then
//! removes the arms and merges the join into the block. The instructions
//! and the selects together are at most [`BUDGET`], so that the work done
//! on both ways stays below what a mispredicted branch costs. The
//! instructions moved lose their promises not to wrap (`nsw`, `nuw`),
//! which only held on their own way, and the marks of a debugger in the
//! arms are dropped.
//!
//! For the targets that compare under the flags of another comparison
//! (AArch64's `ccmp`: [`Selects::Compares`]), [`run`] also merges the
//! branches of `a && b` and `a || b`: a block that branches on a
//! comparison to a block of at most [`ARM`] cheap instructions and a
//! branch on another comparison, both branches going to the same block on
//! one side (whose phis take one same value from the two), branches once
//! on the `and` (or the `or`) of the two, the second comparison inverted
//! when its way to the shared block is the other one. Either condition may
//! itself be such an `and` or `or`, the other being a comparison, up to
//! four comparisons: the backend computes them in a row, `cmp` then
//! `ccmp`.
//!
//! [`Selects::Compares`]: ryvex_ir::Selects::Compares

use crate::licm::in_slot;
use crate::util::phis;
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, CastOp, Function, Inst, Term, Type, UnOp, Value, Wrap};

/// The instructions of an arm, at most.
pub const ARM: usize = 2;
/// The instructions of the arms and the selects of a diamond or a triangle,
/// at most.
pub const BUDGET: usize = 6;
/// The comparisons joined by `and` and `or` in one condition, at most.
const LEAVES: usize = 4;

/// Turns the small diamonds and triangles into `select`s, and merges the
/// branches of `a && b` and `a || b` (the targets of `csel` and `ccmp`).
/// Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    speculate(f, true)
}

/// Turns the small diamonds and triangles into `select`s (the targets of a
/// conditional move alone, `cmov`).
pub fn run_moves(f: &mut Function) -> bool {
    speculate(f, false)
}

/// Changes nothing: the pass for the targets whose `select`s cost a branch
/// or more ([`ryvex_ir::Selects::Branches`]).
pub fn run_branches(_: &mut Function) -> bool {
    false
}

fn speculate(f: &mut Function, conditions: bool) -> bool {
    let mut changed = false;
    // Each change empties a block for good: this ends. The bound is a
    // safety net.
    for _ in 0..64 {
        let cfg = Cfg::new(f);
        let mut touched = vec![false; f.blocks.len()];
        let mut round = false;
        for &b in &cfg.rpo {
            if touched[b.index()] {
                continue;
            }
            let done = choice(f, &cfg, b) || conditions && condition(f, &cfg, b);
            if done {
                // The blocks around changed: the graph is that of before
                // until the next round.
                touched[b.index()] = true;
                for s in cfg.succs[b.index()].iter() {
                    touched[s.index()] = true;
                    for t in cfg.succs[s.index()].iter() {
                        touched[t.index()] = true;
                    }
                }
                round = true;
            }
        }
        if !round {
            break;
        }
        changed = true;
    }
    changed
}

/// Whether a value is 0 or 1: a comparison, or the `and` or `or` of such
/// values, of at most `LEAVES` comparisons in all; gives their number.
fn boolean(f: &Function, v: Value, depth: usize) -> Option<usize> {
    match *f.inst(v) {
        Inst::Icmp(..) | Inst::Fcmp(..) => Some(1),
        Inst::Bin(BinOp::And | BinOp::Or, a, b, _) if depth < LEAVES => {
            let n = boolean(f, a, depth + 1)? + boolean(f, b, depth + 1)?;
            (n <= LEAVES).then_some(n)
        }
        _ => None,
    }
}

/// Whether an instruction of an arm may run on both ways, at the end of the
/// block `from`, cheaply and without stopping the program.
fn cheap(f: &Function, from: Block, v: Value) -> bool {
    let t = f.ty(v);
    if t.is_some_and(|t| t.is_vector()) {
        return false;
    }
    match *f.inst(v) {
        Inst::Bin(op, ..) => {
            t.is_some_and(Type::is_int)
                && matches!(
                    op,
                    BinOp::Add
                        | BinOp::Sub
                        | BinOp::And
                        | BinOp::Or
                        | BinOp::Xor
                        | BinOp::Shl
                        | BinOp::LShr
                        | BinOp::AShr
                )
        }
        Inst::Unary(op, _) => matches!(op, UnOp::Neg | UnOp::Not | UnOp::FNeg),
        Inst::Icmp(..) | Inst::Iconst(_) | Inst::Addr(_) | Inst::Copy(_) => true,
        Inst::Cast(op, x) => {
            matches!(op, CastOp::Zext | CastOp::Sext | CastOp::Trunc)
                || op == CastOp::Bitcast && t.is_some_and(Type::is_int) && f.ty(x).is_some_and(Type::is_int)
        }
        Inst::Load(a, o) => {
            let Some(bytes) = t.map(Type::bytes) else { return false };
            // Bytes read or written before in the block: on both ways.
            let touches = |u: Value| match *f.inst(u) {
                Inst::Load(x, p) => x == a && p == o && f.ty(u).is_some_and(|t| t.bytes() >= bytes),
                Inst::Store(y, x, p) => x == a && p == o && f.ty(y).is_some_and(|t| t.bytes() >= bytes),
                _ => false,
            };
            let insts = &f.block(from).insts;
            // A call or a system call after that access may have freed the
            // memory (`free`, `munmap`), and the condition say it did: only
            // a slot is still there.
            let frees = |u: Value| f.inst(u).is_opaque() || matches!(f.inst(u), Inst::StackRestore(_));
            let kept = insts.iter().rev().take_while(|&&u| !frees(u)).any(|&u| touches(u));
            kept && !f.tag(v).is_none() || insts.iter().any(|&u| touches(u)) && in_slot(f, a, o, bytes)
        }
        _ => false,
    }
}

/// The instructions of an arm of the block `from`, if it is one: a block
/// whose only predecessor is `from`, without phis, of at most [`ARM`] cheap
/// instructions (the marks of a debugger aside), that jumps to another
/// block; gives that block too.
fn arm(f: &Function, cfg: &Cfg, from: Block, x: Block) -> Option<(Vec<Value>, Block)> {
    if x == from || cfg.preds[x.index()] != [from] {
        return None;
    }
    let Term::Jump(join) = f.block(x).term else { return None };
    if join == x || join == from {
        return None;
    }
    let insts: Vec<Value> = f.block(x).insts.iter().copied().filter(|&v| !f.inst(v).is_debug()).collect();
    if insts.len() > ARM || !insts.iter().all(|&v| cheap(f, from, v)) {
        return None;
    }
    Some((insts, join))
}

/// Moves the instructions of `arms` (blocks of `from`'s branch) to the end
/// of `from`, without their promises not to wrap, and drops what else they
/// hold (the marks of a debugger); the arms are left unreachable.
fn hoist(f: &mut Function, from: Block, arms: &[Block]) {
    for &x in arms {
        let insts = std::mem::take(&mut f.block_mut(x).insts);
        for v in insts {
            if f.inst(v).is_debug() {
                *f.inst_mut(v) = Inst::Nop;
                continue;
            }
            if let Inst::Bin(_, _, _, w) = f.inst_mut(v) {
                *w = Wrap::NONE;
            }
            // Its line may not be one that runs.
            f.insts[v.index()].site = ryvex_ir::Site::NONE;
            f.block_mut(from).insts.push(v);
        }
        f.block_mut(x).term = Term::Trap;
    }
}

/// Whether `c` tells where a statement of assembly went (`asm goto`), which
/// jumps there itself and gives no value to choose by.
fn by_statement(f: &Function, c: Value) -> bool {
    let read = if let Inst::Icmp(_, x, _) = *f.inst(c) { x } else { c };
    matches!(f.inst(read), Inst::Asm(asm) if asm.is_goto())
}

/// A diamond or a triangle of `b` becomes `select`s. Whether it did.
fn choice(f: &mut Function, cfg: &Cfg, b: Block) -> bool {
    let Term::Br(c, then, other) = f.block(b).term else { return false };
    if then == other || f.ty(c).is_none_or(|t| t == Type::Ptr) || by_statement(f, c) {
        return false;
    }
    // The join, the arms, and the block each value comes from: an arm, or
    // `b` itself.
    let (join, arms, from_then, from_other) = match (arm(f, cfg, b, then), arm(f, cfg, b, other)) {
        (Some((x, j)), Some((y, k))) if j == k => (j, x.len() + y.len(), then, other),
        (Some((x, j)), _) if j == other => (j, x.len(), then, b),
        (_, Some((y, k))) if k == then => (k, y.len(), b, other),
        _ => return false,
    };
    // The values each phi of the join takes from the two ways.
    let mut pairs = vec![];
    for phi in phis(f, join) {
        let Inst::Phi(incoming) = f.inst(phi) else { unreachable!() };
        let from = |x: Block| incoming.iter().find(|e| e.0 == x).map(|e| e.1);
        let (Some(x), Some(y)) = (from(from_then), from(from_other)) else { return false };
        let t = f.value_type(phi);
        if x != y && (t.is_vector() || !(t.is_int() || t.is_float())) {
            return false;
        }
        pairs.push((phi, x, y, t));
    }
    let selects = pairs.iter().filter(|p| p.1 != p.2).count();
    if arms + selects > BUDGET {
        return false;
    }
    let moved: Vec<Block> = [then, other].into_iter().filter(|&x| x != join && x != b).collect();
    hoist(f, b, &moved);
    for (phi, x, y, t) in pairs {
        let chosen = if x == y {
            x
        } else {
            let s = f.add_inst(Inst::Select(c, x, y), Some(t));
            f.block_mut(b).insts.push(s);
            s
        };
        let Inst::Phi(incoming) = f.inst_mut(phi) else { unreachable!() };
        incoming.retain(|e| e.0 != from_then && e.0 != from_other);
        incoming.push((b, chosen));
    }
    f.block_mut(b).term = Term::Jump(join);
    true
}

/// The branches of `a && b` or `a || b` from `b` become one. Whether they
/// did.
fn condition(f: &mut Function, cfg: &Cfg, b: Block) -> bool {
    let Term::Br(c1, then, other) = f.block(b).term else { return false };
    if then == other || by_statement(f, c1) {
        return false;
    }
    // `second` is the block of the second test; `shared` the block both
    // reach, from `b` when `c1` is `on_shared`.
    for (second, shared, on_shared) in [(then, other, false), (other, then, true)] {
        if second == b || cfg.preds[second.index()] != [b] || !phis(f, second).is_empty() {
            continue;
        }
        let Term::Br(c2, t2, e2) = f.block(second).term else { continue };
        if t2 == e2 || (t2 != shared && e2 != shared) || t2 == second || e2 == second {
            continue;
        }
        let insts: Vec<Value> = f.block(second).insts.iter().copied().filter(|&v| !f.inst(v).is_debug()).collect();
        if insts.len() > ARM || !insts.iter().all(|&v| cheap(f, b, v)) {
            continue;
        }
        // Both ways to `shared` give its phis one value.
        let same = phis(f, shared).iter().all(|&phi| {
            let Inst::Phi(incoming) = f.inst(phi) else { unreachable!() };
            let from = |x: Block| incoming.iter().find(|e| e.0 == x).map(|e| e.1);
            from(b).is_some() && from(b) == from(second)
        });
        // One of the two a comparison alone: the conditions are compared
        // in a row, each under the flags of those before.
        let (Some(n1), Some(n2)) = (boolean(f, c1, 0), boolean(f, c2, 0)) else { continue };
        if !same || n1 + n2 > LEAVES || n1.min(n2) > 1 {
            continue;
        }
        // The second test goes to `shared` when `c2` is `on_shared2`.
        let on_shared2 = t2 == shared;
        let rest = if on_shared2 { e2 } else { t2 };
        // `c2` inverted, when it goes to `shared` on the other side: a
        // comparison of integers the branch alone reads, in the block.
        let uses = || f.use_counts()[c2.index()];
        if on_shared2 != on_shared && !(matches!(f.inst(c2), Inst::Icmp(..)) && insts.contains(&c2) && uses() == 1) {
            continue;
        }
        hoist(f, b, &[second]);
        if on_shared2 != on_shared
            && let Inst::Icmp(cond, ..) = f.inst_mut(c2)
        {
            *cond = cond.invert();
        }
        // On `shared` when either goes there: `or` when it is on true,
        // `and` of the ways to `rest` when it is on false.
        let op = if on_shared { BinOp::Or } else { BinOp::And };
        let joined = f.add_inst(Inst::Bin(op, c1, c2, Wrap::NONE), Some(Type::I8));
        f.block_mut(b).insts.push(joined);
        f.block_mut(b).term = if on_shared { Term::Br(joined, shared, rest) } else { Term::Br(joined, rest, shared) };
        // `rest` came from `second`, now from `b`; `shared` from both, now
        // from `b` alone.
        crate::util::rename_phi_pred(f, rest, second, b);
        for phi in phis(f, shared) {
            if let Inst::Phi(incoming) = f.inst_mut(phi) {
                incoming.retain(|e| e.0 != second);
            }
        }
        return true;
    }
    false
}
