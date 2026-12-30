//! Constant folding and algebraic simplification.
//!
//! Each instruction whose operands are constants is computed now, exactly as
//! the interpreter would compute it (a division that would stop the program is
//! left alone, and no NaN is ever made a constant). Other instructions go
//! through local rewrites: identities (`x + 0`, `x * 1`, `x ^ x`...), strength
//! reduction (`x * 8` is `x << 3`, `x udiv 8` is `x >> 3`), reassociation of
//! constants (`(x + 1) + 2` is `x + 3`, `(x - 1) + 3` is `x + 2`), cast
//! chains, and a canonical form:
//! constants to the right of commutative operations and comparisons.
//!
//! The bits a value may have set are tracked through constants, comparisons,
//! extensions and shifts, so that a mask that keeps them all (`and x, 1` of a
//! value that is 0 or 1) goes away, and a mask that keeps none of them is 0.
//! So are those it surely has set: a mask of `x | c` may be a constant.
//! The sign bit of a negated comparison, `lshr (zext (neg c)), w - 1`, is the
//! comparison itself: front-ends make that from vector masks.
//!
//! An extension is zero when what it extends is, so a branch, a choice or a
//! comparison with 0 looks through it: `(a > b) != 0` that C computes in an
//! `int`, then in a `long` (`__builtin_expect`), is `a > b` again. So is the
//! negation of a 0-or-1 value (`xor c, 1`, the `!` of C) the inverse
//! comparison, or the other way of what reads it. A comparison of extensions
//! (or of one with a constant) is that of what they extend: `(int)c == 69`
//! of a byte compares the byte, which a target may then read from memory.
//!
//! The promises of `nsw` and `nuw` ([`ryvex_ir::Wrap`]) are kept where the
//! rewrite keeps them (operands exchanged; `x * 2^k` as `x << k`; `x - c`
//! as `x + -c`; constants that meet, when both operations promised and the
//! constants meet without wrapping), dropped elsewhere. They decide
//! comparisons that need no wrap: `x + 1 > x` of an `add nsw` is true,
//! `x + c1 < y + c1` is `x < y`, `x + c1 < c2` is `x < c2 - c1` (for the
//! signed conditions with `nsw`, the unsigned ones with `nuw`; the last two
//! of sums read by the comparison alone).

use crate::alias::{Analysis, Root};
use crate::util::{ConstPool, Replacements, const_bits, float_of, int_const, remove_marked};
use ryvex_ir::analysis::{Cfg, certain_bits, possible_bits};
use ryvex_ir::interp::cast;
use ryvex_ir::{BinOp, CastOp, FmaOp, Function, ICond, Inst, Term, Type, UnOp, Value, Wrap};
use std::cmp::Ordering;

/// Computes an instruction whose operands are known, giving the canonical bits
/// of its result. `get` gives the bits of an operand, if known. `None`: an
/// operand is unknown, the instruction does not compute a value, it would stop
/// the program, or it would give a NaN.
pub(crate) fn eval(f: &Function, inst: &Inst, ty: Option<Type>, get: impl Fn(Value) -> Option<u64>) -> Option<u64> {
    let t = ty?;
    let r = match inst {
        Inst::Iconst(x) => *x,
        Inst::Fconst(x) if !x.is_nan() => crate::util::bits_of_float(t, *x),
        Inst::Bin(op, a, b, _) if op.is_float() => {
            let (x, y) = (float_of(t, get(*a)?), float_of(t, get(*b)?));
            crate::util::bits_of_float(t, op.eval_float(x, y))
        }
        // A promise broken gives no defined result: the bits it wraps to
        // are as good as any.
        Inst::Bin(op, a, b, _) => op.eval_int(t, get(*a)?, get(*b)?)?,
        Inst::Unary(op, a) if !op.is_float() => op.eval_int(t, get(*a)?)?,
        Inst::Unary(UnOp::FNeg, a) => crate::util::bits_of_float(t, -float_of(t, get(*a)?)),
        Inst::Unary(UnOp::FSqrt, a) => crate::util::bits_of_float(t, ryvex_ir::interp::sqrt(t, float_of(t, get(*a)?))),
        Inst::Unary(op, a) if op.is_rounding() && t.is_float() => {
            let x = float_of(t, get(*a)?);
            let r = op.round(t, x);
            // `frint` of a fraction is of the rounding mode when it runs.
            if *op == UnOp::FRint && r != x {
                return None;
            }
            crate::util::bits_of_float(t, r)
        }
        Inst::Fma(op, a, b, c) => {
            let (x, y, z) = (float_of(t, get(*a)?), float_of(t, get(*b)?), float_of(t, get(*c)?));
            let r = op.eval(t, x, y, z);
            // `fmuladd` is fused or not as the target computes it: folded
            // where both give the same.
            if *op == FmaOp::MulAdd && FmaOp::Fused.eval(t, x, y, z).to_bits() != r.to_bits() {
                return None;
            }
            crate::util::bits_of_float(t, r)
        }
        Inst::Icmp(c, a, b) => c.eval(f.ty(*a)?, get(*a)?, get(*b)?) as u64,
        Inst::Fcmp(c, a, b) => {
            let at = f.ty(*a)?;
            c.eval(float_of(at, get(*a)?), float_of(at, get(*b)?)) as u64
        }
        Inst::Cast(op, a) => cast(*op, f.ty(*a)?, t, get(*a)?),
        Inst::Select(c, a, b) => {
            if get(*c)? != 0 {
                get(*a)?
            } else {
                get(*b)?
            }
        }
        Inst::Copy(a) => get(*a)?,
        _ => return None,
    };
    let r = r & crate::util::mask(t);
    if t.is_float() && float_of(t, r).is_nan() {
        return None;
    }
    Some(r)
}

/// What an instruction simplifies to.
enum Simple {
    /// A constant, given by its bits.
    Const(u64),
    /// Another value, already computed.
    Value(Value),
    /// A cheaper or more canonical instruction of the same type.
    Inst(Inst),
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let mut pool = ConstPool::default();
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut changed = false;
    // How many times each value is read, as the pass starts (see
    // `icmp_offsets`).
    let mut uses = vec![0u32; f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            f.inst(v).for_each_arg(|a| uses[a.index()] += 1);
        }
        if let Some(a) = b.term.arg() {
            uses[a.index()] += 1;
        }
    }
    for &b in &cfg.rpo {
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            if matches!(f.inst(v), Inst::Phi(_)) {
                continue;
            }
            repl.rewrite_inst(f, v);
            pool.anchor = Some((b, v));
            // A rewrite can enable another: a few rounds per instruction.
            for _ in 0..8 {
                let Some(s) = simplify(f, v, &mut pool, &uses) else { break };
                changed = true;
                match s {
                    Simple::Const(bits) => {
                        let ty = f.value_type(v);
                        let inst = crate::util::const_inst(ty, bits).expect("no NaN is folded");
                        *f.inst_mut(v) = inst;
                        break;
                    }
                    Simple::Value(x) => {
                        repl.set(v, x);
                        if dead.len() <= v.index() {
                            dead.resize(v.index() + 1, false);
                        }
                        dead[v.index()] = true;
                        break;
                    }
                    Simple::Inst(inst) => *f.inst_mut(v) = inst,
                }
            }
        }
    }
    repl.apply(f);
    // The anchors of the new constants are placed until the dead are removed.
    changed |= pool.finish(f);
    remove_marked(f, &dead);
    for &b in &cfg.rpo {
        changed |= simplify_branch(f, b) || crate::extended::switch(f, b) || impossible_cases(f, b);
    }
    changed |= crate::extended::phis(f);
    changed |= vector_phis(f);
    changed
}

/// The phis of `f64` read only by splats into vectors of two `f64` (the
/// bits of a vector of 8 bytes, see [`halves_equal`]), one of whose values
/// is the low half of a vector whose halves are the same: made phis of the
/// vectors, the splats replaced by them. Each of its other values is splat
/// at the end of the block it comes from. A loop that carries a vector of
/// 8 bytes then keeps it in its register, rather than making it again from
/// its low half at each turn.
fn vector_phis(f: &mut Function) -> bool {
    let both = Type::Vector(ryvex_ir::Lane::F64);
    let mut users: Vec<Vec<Value>> = vec![vec![]; f.insts.len()];
    let mut in_term = vec![false; f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            f.inst(v).for_each_arg(|a| users[a.index()].push(v));
        }
        if let Some(a) = b.term.arg() {
            in_term[a.index()] = true;
        }
    }
    let low = |f: &Function, x: Value| match *f.inst(x) {
        Inst::VExtract(a, 0) if f.ty(a) == Some(both) && halves_equal(f, a, &mut vec![], &mut 64) => Some(a),
        _ => None,
    };
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut changed = false;
    let phis: Vec<(ryvex_ir::Block, Value)> = f
        .block_ids()
        .flat_map(|b| f.block(b).insts.iter().map(move |&v| (b, v)))
        .filter(|&(_, v)| matches!(f.inst(v), Inst::Phi(_)) && f.ty(v) == Some(Type::F64))
        .collect();
    for (_, p) in phis {
        let splats = &users[p.index()];
        if splats.is_empty()
            || in_term[p.index()]
            || !splats.iter().all(|&u| matches!(f.inst(u), Inst::VSplat(x) if *x == p) && f.ty(u) == Some(both))
        {
            continue;
        }
        let Inst::Phi(list) = f.inst(p).clone() else { unreachable!() };
        if !list.iter().any(|&(_, x)| low(f, x).is_some()) {
            continue;
        }
        let mut out = vec![];
        for (pred, x) in list {
            let v = match low(f, x) {
                Some(a) => a,
                None => {
                    let s = f.add_inst(Inst::VSplat(x), Some(both));
                    f.block_mut(pred).insts.push(s);
                    s
                }
            };
            out.push((pred, v));
        }
        f.insts[p.index()] = ryvex_ir::InstData {
            inst: Inst::Phi(out),
            ty: Some(both),
            tag: ryvex_ir::TypeTag::NONE,
            align: 0,
            hint: 0,
            site: f.insts[p.index()].site,
        };
        for &u in &users[p.index()] {
            repl.set(u, p);
            dead[u.index()] = true;
        }
        changed = true;
    }
    if changed {
        repl.apply(f);
        remove_marked(f, &dead);
    }
    changed
}

/// `br (icmp ne x, 0)` is `br x`; `br (icmp eq x, 0)` is `br x` with the
/// targets exchanged. An extension is zero when what it extends is: `br
/// (zext x)` is `br x`; and `br (xor c, 1)` of a 0-or-1 value is `br c` with
/// the targets exchanged.
fn simplify_branch(f: &mut Function, b: ryvex_ir::Block) -> bool {
    let Term::Br(c, t, e) = f.block(b).term else { return false };
    if let Inst::Cast(CastOp::Zext | CastOp::Sext, x) = *f.inst(c) {
        f.block_mut(b).term = Term::Br(x, t, e);
        return true;
    }
    if let Some(x) = negated(f, c) {
        f.block_mut(b).term = Term::Br(x, e, t);
        return true;
    }
    match truth(f, c) {
        Some(Truth::Of(x)) => {
            f.block_mut(b).term = Term::Br(x, t, e);
            return true;
        }
        Some(Truth::Sign(x)) => {
            let zero = f.add_inst(Inst::Iconst(0), f.ty(x));
            let less = f.add_inst(Inst::Icmp(ICond::Slt, x, zero), Some(Type::I8));
            f.block_mut(b).insts.extend([zero, less]);
            f.block_mut(b).term = Term::Br(less, t, e);
            return true;
        }
        None => {}
    }
    // Always taken: `simplify_cfg` makes a jump of the branch on a constant.
    if !matches!(f.inst(c), Inst::Iconst(_)) && (never_zero(f, c, 4) || not_null(f, c, 8)) {
        let k = f.add_inst(Inst::Iconst(1), Some(Type::I8));
        f.block_mut(b).insts.push(k);
        f.block_mut(b).term = Term::Br(k, t, e);
        return true;
    }
    let Inst::Icmp(cond @ (ICond::Ne | ICond::Eq), x, z) = *f.inst(c) else { return false };
    if int_const(f, z) != Some(0) {
        return false;
    }
    f.block_mut(b).term = if cond == ICond::Ne { Term::Br(x, t, e) } else { Term::Br(x, e, t) };
    true
}

/// Takes out of a `switch` the cases that its number, by the bits it may
/// have ([`possible_bits`]), is never.
fn impossible_cases(f: &mut Function, b: ryvex_ir::Block) -> bool {
    let Term::Switch(x, cases, _) = &f.block(b).term else { return false };
    let bits = possible_bits(f, *x, 6);
    let never = |k: u64| k & !bits != 0;
    if !cases.iter().any(|c| never(c.0)) {
        return false;
    }
    let gone: Vec<ryvex_ir::Block> = cases.iter().filter(|c| never(c.0)).map(|c| c.1).collect();
    if let Term::Switch(_, cases, _) = &mut f.block_mut(b).term {
        cases.retain(|c| !never(c.0));
    }
    for to in gone {
        crate::util::drop_phi_entries_if_no_edge(f, to, b);
    }
    true
}

/// The side of the `or` of `v` that has all of the bits `kept` it may have,
/// when the other has none: two halves put together, of which one is read.
fn one_half(f: &Function, v: Value, kept: u64) -> Option<Value> {
    let Inst::Bin(BinOp::Or, a, b, _) = *f.inst(v) else { return None };
    let without = |x: Value| possible_bits(f, x, 4) & kept == 0;
    match (without(a), without(b)) {
        (true, _) => Some(b),
        (_, true) => Some(a),
        _ => None,
    }
}

/// Bits of a value that are those of another one: `v` is `(of shifted left by
/// left) & mask` in the bits that were asked for.
#[derive(Clone, Copy)]
struct Part {
    of: Value,
    left: i32,
    mask: u64,
}

/// The value the bits `asked` of `v` come from, through shifts, masks,
/// extensions and pieces put together with `or`: halves of a number cut and
/// put together again are that number. `budget`: the instructions left to
/// look at.
fn part(f: &Function, v: Value, asked: u64, budget: &mut u32) -> Part {
    let whole = Part { of: v, left: 0, mask: u64::MAX };
    let Some(ty) = f.ty(v).filter(|&t| t.is_int() && t != Type::Ptr) else { return whole };
    let whole = Part { mask: ty.mask(), ..whole };
    if *budget == 0 {
        return whole;
    }
    *budget -= 1;
    let int = |x: Value| f.ty(x).filter(|&t| t.is_int() && t != Type::Ptr);
    let amount = |k: Value| int_const(f, k).filter(|&k| k < u64::from(ty.bits())).map(|k| k as u32);
    match *f.inst(v) {
        Inst::Cast(CastOp::Trunc, x) if int(x).is_some() => {
            let p = part(f, x, asked & ty.mask(), budget);
            Part { mask: p.mask & ty.mask(), ..p }
        }
        Inst::Cast(CastOp::Zext, x) if let Some(t) = int(x) => {
            let p = part(f, x, asked & t.mask(), budget);
            Part { mask: p.mask & t.mask(), ..p }
        }
        Inst::Bin(BinOp::And, x, k, _) if let Some(k) = int_const(f, k) => {
            let p = part(f, x, asked & k, budget);
            Part { mask: p.mask & k, ..p }
        }
        Inst::Bin(BinOp::LShr, x, k, _) if let Some(k) = amount(k) => {
            let p = part(f, x, (asked << k) & ty.mask(), budget);
            Part { left: p.left - k as i32, mask: (p.mask & ty.mask()) >> k, ..p }
        }
        Inst::Bin(BinOp::Shl, x, k, _) if let Some(k) = amount(k) => {
            let p = part(f, x, (asked & ty.mask()) >> k, budget);
            Part { left: p.left + k as i32, mask: (p.mask << k) & ty.mask(), ..p }
        }
        Inst::Bin(BinOp::Or, x, y, _) => {
            let (bx, by) = (possible_bits(f, x, 4), possible_bits(f, y, 4));
            if by & asked == 0 {
                return part(f, x, asked, budget);
            }
            if bx & asked == 0 {
                return part(f, y, asked, budget);
            }
            let (p, q) = (part(f, x, asked & bx, budget), part(f, y, asked & by, budget));
            if p.of == q.of && p.left == q.left {
                // (Of the bits a side was not asked for, nothing is said.)
                Part { mask: p.mask & bx | q.mask & by, ..p }
            } else {
                whole
            }
        }
        _ => whole,
    }
}

/// `v`, made of bits of one other value ([`part`]), as that value or one
/// instruction on it.
fn from_part(f: &mut Function, v: Value, pool: &mut ConstPool) -> Option<Simple> {
    let ty = f.ty(v).filter(|&t| t.is_int() && t != Type::Ptr)?;
    let p = part(f, v, ty.mask(), &mut 40);
    if p.of == v {
        return None;
    }
    if p.mask & ty.mask() == 0 {
        // Every bit went out.
        return Some(Simple::Const(0));
    }
    let from = f.ty(p.of)?;
    // The bits of `of` that are there: none is lost by the shift.
    let new = if p.left == 0 {
        match (p.mask == ty.mask(), p.mask == from.mask()) {
            (true, true) => return Some(Simple::Value(p.of)),
            (true, _) if from.bits() > ty.bits() => Inst::Cast(CastOp::Trunc, p.of),
            (_, true) if from.bits() < ty.bits() => Inst::Cast(CastOp::Zext, p.of),
            // (Nothing is gained by the mask it is already.)
            _ if matches!(*f.inst(v), Inst::Bin(BinOp::And, a, _, _) if a == p.of) => return None,
            _ if from == ty => {
                let k = pool.before(f, ty, Inst::Iconst(p.mask));
                Inst::Bin(BinOp::And, p.of, k, Wrap::NONE)
            }
            _ => return None,
        }
    } else if p.left < 0 && from.bits() >= ty.bits() {
        let k = (-p.left) as u32;
        let rest = from.mask().checked_shr(k).unwrap_or(0);
        if p.mask != rest & ty.mask() {
            return None;
        }
        // (Its low half alone takes no instruction.)
        let itself = |x: Value| x == p.of || matches!(*f.inst(x), Inst::Cast(CastOp::Trunc, y) if y == p.of);
        let by = match *f.inst(v) {
            Inst::Bin(BinOp::LShr, x, _, _) if itself(x) => return None,
            Inst::Cast(CastOp::Trunc, x) if matches!(*f.inst(x), Inst::Bin(BinOp::LShr, y, _, _) if itself(y)) => {
                return None;
            }
            _ => pool.before(f, from, Inst::Iconst(u64::from(k))),
        };
        let down = Inst::Bin(BinOp::LShr, p.of, by, Wrap::NONE);
        if from == ty { down } else { Inst::Cast(CastOp::Trunc, pool.before(f, from, down)) }
    } else {
        return None;
    };
    (new != *f.inst(v)).then_some(Simple::Inst(new))
}

fn is_zeros(f: &Function, v: Value) -> bool {
    matches!(f.inst(v), Inst::VConst(bytes) if bytes.iter().all(|&b| b == 0))
}

fn is_pow2(x: u64) -> Option<u64> {
    x.is_power_of_two().then(|| x.trailing_zeros() as u64)
}

/// Tries to simplify the instruction `v`.
fn simplify(f: &mut Function, v: Value, pool: &mut ConstPool, uses: &[u32]) -> Option<Simple> {
    let ty = f.ty(v)?;
    let inst = f.inst(v).clone();
    if !matches!(inst, Inst::Iconst(_) | Inst::Fconst(_))
        && let Some(bits) = eval(f, &inst, Some(ty), |a| const_bits(f, a))
    {
        return Some(Simple::Const(bits));
    }
    if let Inst::Bin(BinOp::Or | BinOp::LShr | BinOp::And, ..) | Inst::Cast(CastOp::Trunc, _) = inst
        && let Some(new) = from_part(f, v, pool)
    {
        return Some(new);
    }
    match inst {
        Inst::Copy(a) => Some(Simple::Value(a)),
        // The negation of a comparison nothing else reads.
        Inst::Bin(BinOp::Xor, a, one, _)
            if ty == Type::I8
                && int_const(f, one) == Some(1)
                && uses.get(a.index()) == Some(&1)
                && let Some(inverse) = inverse(f, a) =>
        {
            Some(Simple::Inst(inverse))
        }
        Inst::Bin(op @ (BinOp::And | BinOp::Or), a, b, _)
            if let Some(inst) = in_range(f, op, a, b).or_else(|| in_range(f, op, b, a)) =>
        {
            Some(Simple::Inst(inst))
        }
        // `(a < b) & (c < d)` of the numbers these are in C: the flags are
        // put together, then extended.
        Inst::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor), a, b, _)
            if let (Inst::Cast(CastOp::Zext, x), Inst::Cast(CastOp::Zext, y)) = (f.inst(a), f.inst(b))
                && let (x, y) = (*x, *y)
                && f.ty(x) == Some(Type::I8)
                && f.ty(y) == Some(Type::I8)
                && [a, b].iter().any(|v| uses.get(v.index()) == Some(&1))
                && is_bool(f, x)
                && is_bool(f, y) =>
        {
            let both = pool.before(f, Type::I8, Inst::Bin(op, x, y, Wrap::NONE));
            Some(Simple::Inst(Inst::Cast(CastOp::Zext, both)))
        }
        Inst::Bin(op, a, b, wrap) if !op.is_float() => simplify_int_bin(f, op, a, b, wrap, ty, (pool, uses)),
        Inst::Unary(op @ (UnOp::Neg | UnOp::Not), a) => match *f.inst(a) {
            Inst::Unary(inner, x) if inner == op => Some(Simple::Value(x)),
            _ => None,
        },
        Inst::Unary(op, a) if op.is_rounding() => simplify_rounding(f, op, a, ty),
        // The bytes in the other order, twice.
        Inst::Unary(UnOp::Bswap, a) => match *f.inst(a) {
            Inst::Unary(UnOp::Bswap, x) => Some(Simple::Value(x)),
            _ => None,
        },
        Inst::Fma(op, a, b, c) if ty.is_vector() => simplify_vector_fma(f, op, [a, b, c], ty),
        // The lanes below 0 of what is already zeros or ones.
        Inst::VIcmp(ICond::Slt, a, zeros)
            if is_zeros(f, zeros) && matches!(f.inst(a), Inst::VIcmp(..) | Inst::VFcmp(..)) && f.ty(a) == Some(ty) =>
        {
            Some(Simple::Value(a))
        }
        // The signs of `x < 0` are those of `x`.
        Inst::Asm(mut asm) => {
            let (lane, v) = asm.signs_of()?;
            let Inst::VIcmp(ICond::Slt, x, zeros) = *f.inst(v) else { return None };
            if !is_zeros(f, zeros) || f.ty(v)?.lane() != Some(lane) {
                return None;
            }
            asm.args_mut().for_each(|a| *a = x);
            Some(Simple::Inst(Inst::Asm(asm)))
        }
        Inst::Icmp(c, a, b) => simplify_icmp(f, c, a, b, pool, uses),
        Inst::Select(c, a, b) if let Some(x) = negated(f, c) => Some(Simple::Inst(Inst::Select(x, b, a))),
        Inst::Select(c, a, b) => {
            if a == b {
                return Some(Simple::Value(a));
            }
            if let Some(x) = int_const(f, c) {
                return Some(Simple::Value(if x != 0 { a } else { b }));
            }
            if never_zero(f, c, 4) {
                return Some(Simple::Value(a));
            }
            if let Some(n) = zeros_or_width(f, c, a, b) {
                return Some(Simple::Value(n));
            }
            // `x == K ? x : y`: K is known, x is not. The same of what
            // extends x or cuts it.
            if let Inst::Icmp(e @ (ICond::Eq | ICond::Ne), x, k) = *f.inst(c)
                && let Some(k) = int_const(f, k)
                && int_const(f, x).is_none()
                && let Some(k) = known_of(f, if e == ICond::Eq { a } else { b }, x, k)
            {
                let k = pool.int(f, ty, k);
                return Some(Simple::Inst(if e == ICond::Eq { Inst::Select(c, k, b) } else { Inst::Select(c, a, k) }));
            }
            // A choice by an extension is one by what it extends.
            match *f.inst(c) {
                Inst::Cast(CastOp::Zext | CastOp::Sext, x) => Some(Simple::Inst(Inst::Select(x, a, b))),
                _ => None,
            }
        }
        Inst::Cast(op, a) => simplify_cast(f, op, a, ty),
        Inst::VExtract(a, k) => simplify_extract(f, a, k, ty),
        Inst::VInsert(w, x, k) => {
            if let Some(a) = rebuilt(f, v) {
                return Some(Simple::Value(a));
            }
            let lane = ty.lane()?;
            // A constant put in a constant; the same value in every lane.
            if let (Inst::VConst(bytes), Some(bits)) = (f.inst(w), const_bits(f, x)) {
                let mut bytes = *bytes;
                ryvex_ir::vector::set_lane_bits(&mut bytes, lane, k as u32, bits);
                return Some(Simple::Inst(Inst::VConst(bytes)));
            }
            splatted(f, v).map(|x| Simple::Inst(Inst::VSplat(x)))
        }
        Inst::VSplat(x) => {
            // The low half of a vector whose halves are the same, made
            // again: that vector (a vector of 8 bytes, see `halves_equal`).
            if let Inst::VExtract(a, 0) = *f.inst(x)
                && f.ty(a) == Some(ty)
                && matches!(ty, Type::Vector(l) if l.count() == 2)
                && halves_equal(f, a, &mut vec![], &mut 64)
            {
                return Some(Simple::Value(a));
            }
            let (lane, bits) = (ty.lane()?, const_bits(f, x)?);
            let all = ryvex_ir::vector::from_lanes(lane, (0..ty.lanes()).map(|_| bits));
            Some(Simple::Inst(Inst::VConst(ryvex_ir::vector::to_bytes(all))))
        }
        Inst::VHalf(a, k) => match f.inst(a) {
            Inst::VConcat(lo, hi) => Some(Simple::Value(if k == 0 { *lo } else { *hi })),
            Inst::VConst(bytes) => {
                let mut half = [0u8; 32];
                half[..16].copy_from_slice(&bytes[16 * k as usize..16 * k as usize + 16]);
                Some(Simple::Inst(Inst::VConst(half)))
            }
            Inst::VSplat(x) => Some(Simple::Inst(Inst::VSplat(*x))),
            _ => None,
        },
        Inst::VConcat(lo, hi) => match (f.inst(lo), f.inst(hi)) {
            (Inst::VHalf(a, 0), Inst::VHalf(b, 1)) if a == b => Some(Simple::Value(*a)),
            (Inst::VConst(x), Inst::VConst(y)) => {
                let mut bytes = [0u8; 32];
                bytes[..16].copy_from_slice(&x[..16]);
                bytes[16..].copy_from_slice(&y[..16]);
                Some(Simple::Inst(Inst::VConst(bytes)))
            }
            (Inst::VSplat(x), Inst::VSplat(y)) if x == y => Some(Simple::Inst(Inst::VSplat(*x))),
            _ => None,
        },
        Inst::VShuffle(a, b, picks) => {
            let n = ty.lanes() as usize;
            if (0..n).all(|i| picks[i] as usize == i) {
                Some(Simple::Value(a))
            } else if (0..n).all(|i| picks[i] as usize == n + i) {
                Some(Simple::Value(b))
            } else if (1..n).all(|i| picks[i] == picks[0]) {
                // One lane in every lane, a scalar known where it is put
                // (`insertelement` then `shufflevector` with a mask of
                // zeros, as LLVM writes a splat): a splat of that scalar.
                let k = picks[0] as usize;
                let (src, k) = if k < n { (a, k) } else { (b, k - n) };
                known_lane(f, src, k as u8).map(|x| Simple::Inst(Inst::VSplat(x)))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A rounding to an integer ([`UnOp::FFloor`] and the others) of what is
/// an integer already: of another rounding, of a conversion from an
/// integer (whose zero is `+0.0`, which every rounding keeps). Of a vector
/// constant, whose lanes are no NaN: the constant of the rounded lanes
/// (for `frint`, of lanes already integers).
fn simplify_rounding(f: &Function, op: UnOp, a: Value, ty: Type) -> Option<Simple> {
    match *f.inst(a) {
        Inst::Unary(inner, _) if inner.is_rounding() => Some(Simple::Value(a)),
        Inst::Cast(CastOp::SIToF | CastOp::UIToF, _) => Some(Simple::Value(a)),
        Inst::VConst(bytes) => {
            let lane = ty.lane()?;
            let x = ryvex_ir::vector::from_bytes(&bytes);
            let lanes = (0..ty.lanes()).map(|i| ryvex_ir::vector::lane(x, lane, i));
            if lanes.clone().any(|bits| float_of(lane.ty(), bits).is_nan()) {
                return None;
            }
            let r = ryvex_ir::vector::unary(op, ty, x);
            if op == UnOp::FRint && r != x {
                return None;
            }
            Some(Simple::Inst(Inst::VConst(ryvex_ir::vector::to_bytes(r))))
        }
        _ => None,
    }
}

/// A multiplication-addition of vector constants: the constant of its
/// lanes, when none of them is a NaN, and for `fmuladd` when each lane is
/// the same fused or not (see [`FmaOp`]).
fn simplify_vector_fma(f: &Function, op: FmaOp, operands: [Value; 3], ty: Type) -> Option<Simple> {
    let lane = ty.lane()?;
    let mut bits = [[0u128; 2]; 3];
    for (x, &v) in bits.iter_mut().zip(&operands) {
        let Inst::VConst(bytes) = f.inst(v) else { return None };
        *x = ryvex_ir::vector::from_bytes(bytes);
    }
    let [a, b, c] = bits;
    let r = ryvex_ir::vector::fma(op, ty, a, b, c);
    let nan = |x| (0..ty.lanes()).any(|i| float_of(lane.ty(), ryvex_ir::vector::lane(x, lane, i)).is_nan());
    if [a, b, c, r].into_iter().any(nan) || op == FmaOp::MulAdd && ryvex_ir::vector::fma(FmaOp::Fused, ty, a, b, c) != r
    {
        return None;
    }
    Some(Simple::Inst(Inst::VConst(ryvex_ir::vector::to_bytes(r))))
}

/// The number `v` is where `x` is `k`: `x`, or an integer of another width
/// made of it.
fn known_of(f: &Function, v: Value, x: Value, k: u64) -> Option<u64> {
    let (from, to) = (f.ty(x)?, f.ty(v)?);
    if v == x {
        return Some(k);
    }
    if !from.is_int() || !to.is_int() || from == Type::Ptr || to == Type::Ptr {
        return None;
    }
    match *f.inst(v) {
        Inst::Cast(CastOp::Zext | CastOp::Trunc, y) if y == x => Some(k & from.mask() & to.mask()),
        Inst::Cast(CastOp::Sext, y) if y == x => Some(from.sext(k) as u64 & to.mask()),
        _ => None,
    }
}

/// `v` as another value plus a constant, through the numbers of addresses
/// where they are as wide as `i64`.
fn based(f: &Function, mut v: Value) -> (Value, u64) {
    let mut sum = 0u64;
    let wide = crate::util::mask(Type::Ptr) == !0;
    for _ in 0..6 {
        v = match *f.inst(v) {
            Inst::Bin(BinOp::Add, x, k, _) if let Some(k) = int_const(f, k) => {
                sum = sum.wrapping_add(k);
                x
            }
            Inst::Bin(BinOp::Sub, x, k, _) if let Some(k) = int_const(f, k) => {
                sum = sum.wrapping_sub(k);
                x
            }
            Inst::Cast(CastOp::Bitcast, x)
                if wide && [f.ty(x), f.ty(v)].iter().all(|t| matches!(t, Some(Type::Ptr | Type::I64))) =>
            {
                x
            }
            _ => break,
        };
    }
    (v, sum)
}

/// `a - b` where the two share a term: `(x + y) - x`, `x - (x - y)`, `(e -
/// x) - (e - y)`. What is left of the sums promises nothing.
fn difference(f: &Function, a: Value, b: Value, ty: Type) -> Option<Simple> {
    let ((x, j), (y, k)) = (based(f, a), based(f, b));
    if x == y {
        return Some(Simple::Const(j.wrapping_sub(k) & ty.mask()));
    }
    let sub = |x, y| Some(Simple::Inst(Inst::Bin(BinOp::Sub, x, y, Wrap::NONE)));
    let neg = |x| Some(Simple::Inst(Inst::Unary(UnOp::Neg, x)));
    // Each as `x + y`, or `x - y`.
    let of = |v: Value| match *f.inst(v) {
        Inst::Bin(op @ (BinOp::Add | BinOp::Sub), x, y, _) => Some((op, x, y)),
        _ => None,
    };
    match of(a) {
        Some((BinOp::Add, x, y)) if x == b => return Some(Simple::Value(y)),
        Some((BinOp::Add, x, y)) if y == b => return Some(Simple::Value(x)),
        Some((BinOp::Sub, x, y)) if x == b => return neg(y),
        _ => {}
    }
    // `~x` is `-1 - x`, and `-x` is `0 - x`.
    if let (&Inst::Unary(p @ (UnOp::Not | UnOp::Neg), x), &Inst::Unary(q, y)) = (f.inst(a), f.inst(b))
        && p == q
    {
        return sub(y, x);
    }
    match (of(a), of(b)) {
        (_, Some((BinOp::Add, x, y))) if x == a => neg(y),
        (_, Some((BinOp::Add, x, y))) if y == a => neg(x),
        (_, Some((BinOp::Sub, x, y))) if x == a => Some(Simple::Value(y)),
        (Some((BinOp::Sub, e, x)), Some((BinOp::Sub, g, y))) if e == g => sub(y, x),
        (Some((BinOp::Sub, x, e)), Some((BinOp::Sub, y, g))) if e == g => sub(x, y),
        (Some((BinOp::Add, x, y)), Some((BinOp::Add, z, w))) => match () {
            _ if x == z => sub(y, w),
            _ if x == w => sub(y, z),
            _ if y == z => sub(x, w),
            _ if y == w => sub(x, z),
            _ => None,
        },
        _ => None,
    }
}

/// `x == 0 ? bits : ctz x`, in either order, and the same of `clz`: the
/// count alone, which gives the number of bits for 0.
fn zeros_or_width(f: &Function, c: Value, a: Value, b: Value) -> Option<Value> {
    let Inst::Icmp(cond @ (ICond::Eq | ICond::Ne), x, z) = *f.inst(c) else { return None };
    let (none, count) = if cond == ICond::Eq { (a, b) } else { (b, a) };
    let counted = match *f.inst(count) {
        Inst::Cast(CastOp::Trunc, n) => n,
        _ => count,
    };
    let Inst::Unary(UnOp::Ctz | UnOp::Clz, y) = *f.inst(counted) else { return None };
    (x == y && int_const(f, z) == Some(0) && int_const(f, none) == f.ty(x).map(|t| u64::from(t.bits())))
        .then_some(count)
}

/// A lane of a vector known where it is made: the value put there, that
/// of a constant, of a splat.
fn simplify_extract(f: &Function, a: Value, k: u8, ty: Type) -> Option<Simple> {
    match *f.inst(a) {
        Inst::VInsert(_, x, j) if j == k => Some(Simple::Value(x)),
        Inst::VInsert(w, _, _) => Some(Simple::Inst(Inst::VExtract(w, k))),
        Inst::VSplat(x) => Some(Simple::Value(x)),
        Inst::VConcat(lo, hi) => {
            let n = f.ty(lo)?.lanes() as u8;
            Some(Simple::Inst(Inst::VExtract(if k < n { lo } else { hi }, k % n)))
        }
        Inst::VConst(bytes) => {
            let lane = f.ty(a)?.lane()?;
            let bits = ryvex_ir::vector::lane_bits(&bytes, lane, k as u32);
            (!(ty.is_float() && float_of(ty, bits).is_nan())).then_some(Simple::Const(bits))
        }
        _ => None,
    }
}

/// Whether the high half of a vector is known to hold the lanes of its low
/// half: so is a splat, and what lane-wise operations make of such vectors.
/// The front-ends keep a vector of 8 bytes so, in the low half of a vector
/// of the IR ([`Inst::VSplat`] of the `f64` of its bits where it is read
/// from memory or received), so that the `f64` of its low half, made a
/// vector again, is that vector. A phi reached again on a cycle (in
/// `phis`) is so if its other values are. `budget` bounds the values
/// visited. Only for a vector of 16 bytes.
pub(crate) fn halves_equal(f: &Function, v: Value, phis: &mut Vec<Value>, budget: &mut u32) -> bool {
    let Some(Type::Vector(lane)) = f.ty(v) else { return false };
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let half = lane.count() as usize / 2;
    match f.inst(v) {
        Inst::VSplat(_) => true,
        Inst::VConst(bytes) => bytes[..8] == bytes[8..16],
        Inst::VBin(op, a, b) => {
            let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
            halves_equal(f, *a, phis, budget) && (shift || halves_equal(f, *b, phis, budget))
        }
        Inst::VIcmp(_, a, b) | Inst::VFcmp(_, a, b) => {
            halves_equal(f, *a, phis, budget) && halves_equal(f, *b, phis, budget)
        }
        Inst::Fma(_, a, b, c) => [a, b, c].into_iter().all(|&x| halves_equal(f, x, phis, budget)),
        // Lane by lane, or the same bytes.
        Inst::Cast(_, a) => halves_equal(f, *a, phis, budget),
        Inst::Select(_, a, b) => halves_equal(f, *a, phis, budget) && halves_equal(f, *b, phis, budget),
        // Each lane of the high half picks what the lane of the low half
        // does.
        Inst::VShuffle(_, _, picks) => (0..half).all(|i| picks[i] == picks[i + half]),
        // The same value put in a lane of each half.
        Inst::VInsert(w, x, k) => match *f.inst(*w) {
            Inst::VInsert(u, y, j) if y == *x && (j as usize).abs_diff(*k as usize) == half => {
                halves_equal(f, u, phis, budget)
            }
            _ => false,
        },
        Inst::Phi(list) => {
            if phis.contains(&v) {
                return true;
            }
            phis.push(v);
            let all = list.iter().all(|&(_, x)| halves_equal(f, x, phis, budget));
            phis.pop();
            all
        }
        Inst::Copy(a) => halves_equal(f, *a, phis, budget),
        _ => false,
    }
}

/// The scalar in lane `k` of `v`, when the `vinsert` or the splat that
/// put it there is seen.
fn known_lane(f: &Function, mut v: Value, k: u8) -> Option<Value> {
    loop {
        match *f.inst(v) {
            Inst::VInsert(_, x, j) if j == k => return Some(x),
            Inst::VInsert(w, _, _) => v = w,
            Inst::VSplat(x) => return Some(x),
            _ => return None,
        }
    }
}

/// A chain of `vinsert` that puts one value in every lane: that value.
fn splatted(f: &Function, v: Value) -> Option<Value> {
    let n = f.ty(v)?.lanes() as usize;
    let mut set = vec![false; n];
    let mut value = None;
    let mut cur = v;
    while let Inst::VInsert(w, x, k) = *f.inst(cur) {
        if !set[k as usize] {
            if value.is_some_and(|y| y != x) {
                return None;
            }
            value = Some(x);
            set[k as usize] = true;
        }
        cur = w;
    }
    set.iter().all(|&s| s).then_some(value?)
}

/// A chain of `vinsert` that puts back each lane of one vector, in its
/// place (over zeros, or over the vector itself): that vector.
fn rebuilt(f: &Function, v: Value) -> Option<Value> {
    let ty = f.ty(v)?;
    let n = ty.lanes() as usize;
    let mut set = vec![false; n];
    let mut source = None;
    let mut cur = v;
    loop {
        match *f.inst(cur) {
            Inst::VInsert(w, x, k) => {
                if !set[k as usize] {
                    let Inst::VExtract(a, j) = *f.inst(x) else { return None };
                    if j != k || f.ty(a) != Some(ty) || source.is_some_and(|s| s != a) {
                        return None;
                    }
                    source = Some(a);
                    set[k as usize] = true;
                }
                cur = w;
            }
            _ if Some(cur) == source => return source,
            _ => return set.iter().all(|&s| s).then_some(source?),
        }
    }
}

/// Whether an integer is known not to be 0: one of its bits is set (`x | 1`,
/// extended or not), or it is one of several such integers. `depth`: how
/// many instructions to look through.
fn never_zero(f: &Function, v: Value, depth: u32) -> bool {
    if depth == 0 || !f.ty(v).is_some_and(|t| t.is_int() && t != Type::Ptr) {
        return false;
    }
    match *f.inst(v) {
        Inst::Iconst(_) => int_const(f, v) != Some(0),
        Inst::Bin(BinOp::Or, a, b, _) => never_zero(f, b, depth - 1) || never_zero(f, a, depth - 1),
        Inst::Cast(CastOp::Zext | CastOp::Sext, x) => never_zero(f, x, depth - 1),
        Inst::Select(_, a, b) => never_zero(f, a, depth - 1) && never_zero(f, b, depth - 1),
        Inst::Phi(ref incoming) => {
            incoming.len() <= 8 && incoming.iter().all(|&(_, x)| int_const(f, x).is_some_and(|k| k != 0))
        }
        _ => false,
    }
}

/// Whether an address is known not to be null: that of a slot, a parameter
/// `nonnull`, and what is further than one in the same object (`add nuw`),
/// at each turn of a loop too. `depth`: how many instructions to look
/// through.
pub(crate) fn not_null(f: &Function, v: Value, depth: u32) -> bool {
    fn of(f: &Function, v: Value, depth: u32, phis: &mut Vec<Value>) -> bool {
        if depth == 0 {
            return false;
        }
        match *f.inst(v) {
            Inst::Slot { .. } => true,
            Inst::Param(k) => f.nonnull.contains(&k),
            Inst::Copy(x) => of(f, x, depth - 1, phis),
            Inst::Cast(CastOp::Bitcast, x) if f.ty(x).is_some_and(|t| t.is_int()) => of(f, x, depth - 1, phis),
            Inst::Bin(BinOp::Add, a, b, w) if w.nuw() && f.ty(v) == Some(Type::Ptr) => {
                of(f, a, depth - 1, phis) || of(f, b, depth - 1, phis)
            }
            Inst::Select(_, a, b) => of(f, a, depth - 1, phis) && of(f, b, depth - 1, phis),
            // What it is on the way back is what it was, or further.
            Inst::Phi(ref incoming) => {
                phis.contains(&v) || {
                    phis.push(v);
                    incoming.iter().all(|&(_, x)| of(f, x, depth - 1, phis))
                }
            }
            _ => false,
        }
    }
    of(f, v, depth, &mut vec![])
}

/// A comparison of an integer with a constant that the bits the integer may
/// have decide ([`possible_bits`]): it is at most the number they make all
/// together, and no number that has another one.
fn icmp_bits(f: &Function, c: ICond, a: Value, k: u64) -> Option<bool> {
    if k == 0 && matches!(c, ICond::Eq | ICond::Ne) && not_null(f, a, 8) {
        return Some(c == ICond::Ne);
    }
    let ty = f.ty(a).filter(|&t| t.is_int() && t != Type::Ptr)?;
    if k == 0 && matches!(c, ICond::Eq | ICond::Ne) && never_zero(f, a, 4) {
        return Some(c == ICond::Ne);
    }
    let bits = possible_bits(f, a, 6);
    if bits == ty.mask() {
        return None;
    }
    let sign = 1u64 << (ty.bits() - 1);
    let (positive, negative) = (bits & sign == 0, k & sign != 0);
    match c {
        ICond::Eq | ICond::Ne if k & !bits != 0 => Some(c == ICond::Ne),
        ICond::Ult if bits < k => Some(true),
        ICond::Uge if bits < k => Some(false),
        ICond::Ule if bits <= k => Some(true),
        ICond::Ugt if bits <= k => Some(false),
        ICond::Slt | ICond::Sle if positive && negative => Some(false),
        ICond::Sgt | ICond::Sge if positive && negative => Some(true),
        ICond::Slt if positive && bits < k => Some(true),
        ICond::Sge if positive && bits < k => Some(false),
        ICond::Sle if positive && bits <= k => Some(true),
        ICond::Sgt if positive && bits <= k => Some(false),
        _ => None,
    }
}

/// [`icmp_bits`], and the comparisons that hold of every number, or of none:
/// for a constant that is not in the code yet.
pub(crate) fn known_compare(f: &Function, c: ICond, a: Value, k: u64) -> Option<bool> {
    let ty = f.ty(a).filter(|t| t.is_int())?;
    match c {
        ICond::Ult | ICond::Uge if k == 0 => Some(c == ICond::Uge),
        ICond::Ugt | ICond::Ule if k == ty.mask() => Some(c == ICond::Ule),
        _ => icmp_bits(f, c, a, k),
    }
}

/// Whether `v` is a comparison or another value that is 0 or 1.
fn is_bool(f: &Function, v: Value) -> bool {
    possible_bits(f, v, 6) & !1 == 0
}

/// The 0-or-1 value of which `v` is the negation, `xor c, 1`.
fn negated(f: &Function, v: Value) -> Option<Value> {
    match *f.inst(v) {
        Inst::Bin(BinOp::Xor, c, one, _) if int_const(f, one) == Some(1) && is_bool(f, c) => Some(c),
        _ => None,
    }
}

/// A shift by `c` of a value shifted already, the same way: one shift by
/// the sum. The bits shifted may have been cut between, down to `ty`, where
/// that takes none above them: a field of bits read from the end of a word.
fn shift_again(f: &mut Function, op: BinOp, a: Value, c: u64, ty: Type, pool: &mut ConstPool) -> Option<Simple> {
    let shift = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Bin(o, x, k, _) if o == op => {
            let bits = u64::from(f.ty(v)?.bits());
            int_const(f, k).filter(|&k| k < bits).map(|k| (x, k, bits))
        }
        _ => None,
    };
    if let Some((x, k, bits)) = shift(f, a) {
        return Some(match op {
            _ if c + k < bits => {
                let k = pool.int(f, ty, c + k);
                Simple::Inst(Inst::Bin(op, x, k, Wrap::NONE))
            }
            BinOp::AShr => {
                let k = pool.int(f, ty, bits - 1);
                Simple::Inst(Inst::Bin(op, x, k, Wrap::NONE))
            }
            _ => Simple::Const(0),
        });
    }
    let Inst::Cast(CastOp::Trunc, wide) = *f.inst(a) else { return None };
    let (x, k, bits) = shift(f, wide).filter(|_| op == BinOp::LShr)?;
    if k + u64::from(ty.bits()) < bits {
        return None;
    }
    let from = f.ty(wide)?;
    let k = pool.int(f, from, k + c);
    let all = pool.before(f, from, Inst::Bin(op, x, k, Wrap::NONE));
    Some(Simple::Inst(Inst::Cast(CastOp::Trunc, all)))
}

/// What an integer that is only compared with zero says of another.
enum Truth {
    /// It is zero when that one is.
    Of(Value),
    /// It is zero when that one is not negative.
    Sign(Value),
}

fn truth(f: &Function, v: Value) -> Option<Truth> {
    let v = match *f.inst(v) {
        // One bit, whatever it is cut to.
        Inst::Cast(CastOp::Trunc, x) if possible_bits(f, x, 2) == 1 => x,
        _ => v,
    };
    let Inst::Bin(op @ (BinOp::LShr | BinOp::AShr), x, k, _) = *f.inst(v) else { return None };
    let k = int_const(f, k)?;
    let top = u64::from(f.ty(x)?.bits()) - 1;
    match *f.inst(x) {
        _ if k == top => Some(Truth::Sign(x)),
        // The high bits cut, by a shift that leaves zeros below: `x &
        // 0x7fffffff` of a field of bits.
        Inst::Bin(BinOp::Shl, _, j, _) if op == BinOp::LShr => {
            int_const(f, j).filter(|&j| k <= j && j <= top).map(|_| Truth::Of(x))
        }
        _ => None,
    }
}

/// The comparison that holds when the comparison `v` does not. Of floats,
/// only an equality has one: neither `a < b` nor `a >= b` holds of a NaN.
fn inverse(f: &Function, v: Value) -> Option<Inst> {
    match *f.inst(v) {
        Inst::Icmp(c, a, b) => Some(Inst::Icmp(c.invert(), a, b)),
        Inst::Fcmp(ryvex_ir::FCond::Eq, a, b) => Some(Inst::Fcmp(ryvex_ir::FCond::Ne, a, b)),
        Inst::Fcmp(ryvex_ir::FCond::Ne, a, b) => Some(Inst::Fcmp(ryvex_ir::FCond::Eq, a, b)),
        _ => None,
    }
}

/// What the comparisons that `v` is computed from compare, always the same
/// two values, and whether as signed numbers, in `pair`. Gives false where
/// `v` is computed from something else.
fn ordered_pair(f: &Function, v: Value, depth: u32, pair: &mut Option<(Value, Value, Option<bool>)>) -> bool {
    match f.inst(v) {
        Inst::Iconst(_) => true,
        &Inst::Icmp(c, x, y) => {
            let own = match c {
                ICond::Eq | ICond::Ne => None,
                ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge => Some(true),
                _ => Some(false),
            };
            let (a, b, signed) = *pair.get_or_insert((x, y, own));
            *pair = Some((a, b, signed.or(own)));
            ((x, y) == (a, b) || (y, x) == (a, b)) && (own.is_none() || own == signed.or(own))
        }
        i @ (Inst::Bin(..) | Inst::Cast(..) | Inst::Select(..)) if depth > 0 => {
            let mut all = true;
            i.for_each_arg(|x| all = all && ordered_pair(f, x, depth - 1, pair));
            all
        }
        _ => false,
    }
}

/// `v`, computed from comparisons of the two values of a pair, where `holds`
/// says which of them hold.
fn where_ordered(f: &Function, v: Value, x: Value, holds: &dyn Fn(ICond) -> bool) -> Option<u64> {
    match f.inst(v) {
        &Inst::Icmp(c, a, _) => Some(holds(if a == x { c } else { c.swap() }) as u64),
        i => eval(f, i, f.ty(v), |a| where_ordered(f, a, x, holds)),
    }
}

/// The result of a comparison such as `(x > y) - (x < y)`, or `x < y ? -1 :
/// x > y`, itself compared with a constant, as after the call of a sort to
/// what orders its elements: a comparison of `x` and `y`.
fn icmp_ordered(f: &Function, c: ICond, a: Value, k: u64) -> Option<Simple> {
    let ty = f.ty(a)?;
    let mut pair = None;
    if !matches!(f.inst(a), Inst::Bin(..) | Inst::Cast(..) | Inst::Select(..)) || !ordered_pair(f, a, 4, &mut pair) {
        return None;
    }
    let (x, y, signed) = pair?;
    // Where x is below y, where it is y, and where it is above.
    let at = |order: Ordering| {
        let holds = |c: ICond| match c {
            ICond::Eq => order.is_eq(),
            ICond::Ne => order.is_ne(),
            ICond::Slt | ICond::Ult => order.is_lt(),
            ICond::Sle | ICond::Ule => order.is_le(),
            ICond::Sgt | ICond::Ugt => order.is_gt(),
            ICond::Sge | ICond::Uge => order.is_ge(),
        };
        Some(c.eval(ty, where_ordered(f, a, x, &holds)?, k))
    };
    let of = |s, u| Some(if signed == Some(false) { u } else { s });
    let c = match (at(Ordering::Less)?, at(Ordering::Equal)?, at(Ordering::Greater)?) {
        (false, false, false) => return Some(Simple::Const(0)),
        (true, true, true) => return Some(Simple::Const(1)),
        (false, true, false) => Some(ICond::Eq),
        (true, false, true) => Some(ICond::Ne),
        (true, false, false) => of(ICond::Slt, ICond::Ult),
        (true, true, false) => of(ICond::Sle, ICond::Ule),
        (false, false, true) => of(ICond::Sgt, ICond::Ugt),
        (false, true, true) => of(ICond::Sge, ICond::Uge),
    };
    Some(Simple::Inst(Inst::Icmp(c?, x, y)))
}

/// A comparison of an extension with one of the same kind and type, or with
/// a constant: that of what is extended. Zeros above make both operands
/// positive, so that a comparison of signed numbers is one without signs;
/// a constant that no extension gives decides the comparison.
fn icmp_extended(f: &mut Function, c: ICond, a: Value, b: Value, pool: &mut ConstPool) -> Option<Simple> {
    let ty = f.ty(a)?;
    let Inst::Cast(kind @ (CastOp::Zext | CastOp::Sext), x) = *f.inst(a) else { return None };
    let from = f.ty(x)?;
    if ty == Type::Ptr || from == Type::Ptr {
        return None;
    }
    let equality = matches!(c, ICond::Eq | ICond::Ne);
    let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
    let unsigned = match c {
        ICond::Slt => ICond::Ult,
        ICond::Sle => ICond::Ule,
        ICond::Sgt => ICond::Ugt,
        ICond::Sge => ICond::Uge,
        _ => c,
    };
    if let Inst::Cast(other, y) = *f.inst(b)
        && other == kind
        && f.ty(y) == Some(from)
    {
        let c = if kind == CastOp::Zext { unsigned } else { c };
        return Some(Simple::Inst(Inst::Icmp(c, x, y)));
    }
    let k = int_const(f, b)? & ty.mask();
    if kind == CastOp::Sext {
        let small = k & from.mask();
        let fits = ty.sext(k) == from.sext(small);
        // Without signs, the extension keeps the order too.
        return fits.then(|| {
            let k = pool.int(f, from, small);
            Simple::Inst(Inst::Icmp(c, x, k))
        });
    }
    if signed && ty.sext(k) < 0 {
        return Some(Simple::Const(matches!(c, ICond::Sgt | ICond::Sge) as u64));
    }
    if k > from.mask() {
        let less = matches!(unsigned, ICond::Ult | ICond::Ule);
        return Some(Simple::Const(if equality { c == ICond::Ne } else { less } as u64));
    }
    let k = pool.int(f, from, k);
    Some(Simple::Inst(Inst::Icmp(unsigned, x, k)))
}

/// `0 <= x & x < n`, with a sign, of an `n` that is not negative: `x < n`
/// without one; and `x < 0 | x >= n`: `x >= n`.
fn in_range(f: &Function, op: BinOp, sign: Value, end: Value) -> Option<Inst> {
    let (&Inst::Icmp(s, x, z), &Inst::Icmp(e, y, n)) = (f.inst(sign), f.inst(end)) else { return None };
    let ty = f.ty(x)?;
    if x != y || !ty.is_int() {
        return None;
    }
    let inside = match (s, int_const(f, z)?) {
        (ICond::Sge, 0) => true,
        (ICond::Slt, 0) => false,
        (ICond::Sgt, k) if k == ty.mask() => true,
        (ICond::Sle, k) if k == ty.mask() => false,
        _ => return None,
    };
    let e = match (inside, e) {
        (true, ICond::Slt) => ICond::Ult,
        (true, ICond::Sle) => ICond::Ule,
        (false, ICond::Sge) => ICond::Uge,
        (false, ICond::Sgt) => ICond::Ugt,
        _ => return None,
    };
    let positive = possible_bits(f, n, 6) >> (ty.bits() - 1) & 1 == 0;
    (inside == (op == BinOp::And) && positive).then_some(Inst::Icmp(e, x, n))
}

/// The high half of the product of two numbers with a sign, as the product
/// of two integers of 128 bits computes it from the unsigned one of their
/// low halves: `umulh x, y + x * (y >> 63) + (x >> 63) * y`, whose terms
/// are in any order. The two numbers.
fn signed_high(f: &Function, a: Value, b: Value) -> Option<(Value, Value)> {
    if f.ty(a) != Some(Type::I64) {
        return None;
    }
    let bin = |v: Value| if let Inst::Bin(op, x, y, _) = *f.inst(v) { Some((op, x, y)) } else { None };
    // `x * (y >> 63)`.
    let term = |v: Value| {
        let (BinOp::Mul, p, q) = bin(v)? else { return None };
        let sign = |s: Value| match bin(s)? {
            (BinOp::AShr, y, k) if int_const(f, k) == Some(63) => Some(y),
            _ => None,
        };
        sign(q).map(|y| (p, y)).or_else(|| sign(p).map(|y| (q, y)))
    };
    let two = |t: Value, u: Value| {
        let ((x, y), (z, w)) = (term(t)?, term(u)?);
        ((x, y) == (w, z)).then_some((x, y))
    };
    let of = |h: Value, (x, y): (Value, Value)| {
        matches!(bin(h), Some((BinOp::UMulH, p, q)) if (p, q) == (x, y) || (p, q) == (y, x)).then_some((x, y))
    };
    for (sum, last) in [(a, b), (b, a)] {
        let Some((BinOp::Add, p, q)) = bin(sum) else { continue };
        let found = [(p, q, last), (q, p, last), (last, p, q)]
            .into_iter()
            .find_map(|(h, t, u)| matches!(bin(h), Some((BinOp::UMulH, ..))).then(|| of(h, two(t, u)?)).flatten());
        if found.is_some() {
            return found;
        }
    }
    None
}

fn simplify_int_bin(
    f: &mut Function,
    op: BinOp,
    a: Value,
    b: Value,
    wrap: Wrap,
    ty: Type,
    (pool, uses): (&mut ConstPool, &[u32]),
) -> Option<Simple> {
    use BinOp::*;
    let ca = int_const(f, a);
    let cb = int_const(f, b);
    let mask = ty.mask();
    let smin = 1u64 << (ty.bits() - 1);
    // Constants to the right: the same operation, its promises with it.
    if op.is_commutative() && ca.is_some() && cb.is_none() {
        return Some(Simple::Inst(Inst::Bin(op, b, a, wrap)));
    }
    if let (And | LShr, Some(k)) = (op, cb) {
        let kept = match op {
            And => k,
            _ => mask.checked_shl(k as u32).unwrap_or(0) & mask,
        };
        if let Some(half) = one_half(f, a, kept) {
            return Some(Simple::Inst(Inst::Bin(op, half, b, wrap)));
        }
    }
    if a == b {
        match op {
            Sub | Xor => return Some(Simple::Const(0)),
            And | Or => return Some(Simple::Value(a)),
            _ => {}
        }
    }
    // A shift by a multiple of the width is no shift: the amount is taken
    // modulo the width.
    if matches!(op, Shl | LShr | AShr) {
        if let Some(c) = cb
            && c % ty.bits() as u64 == 0
        {
            return Some(Simple::Value(a));
        }
        if let Some(c) = cb.filter(|&c| c >= ty.bits() as u64) {
            let k = pool.int(f, ty, c % ty.bits() as u64);
            return Some(Simple::Inst(Inst::Bin(op, a, k, Wrap::NONE)));
        }
        // The top bit of a negated 0-or-1 value of width w, moved to bit 0:
        // lshr (zext (neg c)), w - 1 is c.
        if op == LShr
            && let Some(k) = cb
            && let Inst::Cast(CastOp::Zext, n) = *f.inst(a)
            && let Inst::Unary(UnOp::Neg, c) = *f.inst(n)
            && f.ty(n).is_some_and(|t| k == t.bits() as u64 - 1)
            && is_bool(f, c)
            && let Some(tc) = f.ty(c)
        {
            return Some(match tc.bits().cmp(&ty.bits()) {
                std::cmp::Ordering::Equal => Simple::Value(c),
                std::cmp::Ordering::Less => Simple::Inst(Inst::Cast(CastOp::Zext, c)),
                std::cmp::Ordering::Greater => Simple::Inst(Inst::Cast(CastOp::Trunc, c)),
            });
        }
        if ca == Some(0) {
            return Some(Simple::Const(0));
        }
        if let Some(c) = cb
            && let Some(s) = shift_again(f, op, a, c, ty, pool)
        {
            return Some(s);
        }
        if ty.bits().is_power_of_two()
            && let Some(k) = amount(f, b, ty.bits() as u64 - 1, pool, uses)
        {
            return Some(Simple::Inst(Inst::Bin(op, a, k, wrap)));
        }
        return None;
    }
    if let Some(c) = cb {
        match (op, c) {
            (Add | Sub | Or | Xor, 0) => return Some(Simple::Value(a)),
            (Mul | And, 0) => return Some(Simple::Const(0)),
            (Mul | SDiv | UDiv, 1) => return Some(Simple::Value(a)),
            (SRem | URem, 1) => return Some(Simple::Const(0)),
            (UMulH, 0 | 1) | (SMulH, 0) => return Some(Simple::Const(0)),
            // The bits that `x * 2^k` moves above the 64, or their sign.
            (UMulH, c) if let Some(k) = is_pow2(c) => {
                let k = pool.int(f, ty, u64::from(ty.bits()) - k);
                return Some(Simple::Inst(Inst::Bin(LShr, a, k, Wrap::NONE)));
            }
            (SMulH, c)
                if c != smin
                    && let Some(k) = is_pow2(c) =>
            {
                let k = pool.int(f, ty, (u64::from(ty.bits()) - k).min(u64::from(ty.bits()) - 1));
                return Some(Simple::Inst(Inst::Bin(AShr, a, k, Wrap::NONE)));
            }
            (And, m) if m == mask => return Some(Simple::Value(a)),
            (And, m) if possible_bits(f, a, 6) & !m == 0 => return Some(Simple::Value(a)),
            (And, m) if possible_bits(f, a, 6) & m == 0 => return Some(Simple::Const(0)),
            // A mask of a union: those of its bits that are known, or one
            // side alone where the other has none of the mask.
            (And, m) if let Inst::Bin(Or, x, y, _) = *f.inst(a) => {
                let (may, sure) = (possible_bits(f, a, 6), certain_bits(f, a, 6));
                if may & m & !sure == 0 {
                    return Some(Simple::Const(sure & m));
                }
                let without = |v: Value| possible_bits(f, v, 6) & m == 0;
                if let Some(x) = [(x, y), (y, x)].into_iter().find_map(|(x, y)| without(y).then_some(x)) {
                    return Some(Simple::Inst(Inst::Bin(And, x, b, Wrap::NONE)));
                }
            }
            // Every bit the value may have is set already (`(a < b) | 1`).
            (Or, m) if possible_bits(f, a, 6) & !m == 0 => return Some(Simple::Const(m)),
            // Only when it lets the constants meet: (x +- c1) - c2. `x - c`
            // is `x + -c` without wrapping when `-c` is a number (`c` not
            // the smallest); never so of the unsigned numbers.
            (Sub, c) if matches!(*f.inst(a), Inst::Bin(Add | Sub, _, c1, _) if int_const(f, c1).is_some()) => {
                let neg = pool.int(f, ty, c.wrapping_neg() & mask);
                let w = if c != smin { wrap.meet(Wrap::NSW) } else { Wrap::NONE };
                return Some(Simple::Inst(Inst::Bin(Add, a, neg, w)));
            }
            // `x * 2^k` is `x << k`: as exact unsigned, and signed but for
            // `2^(w-1)`, a negative number.
            (Mul, c) if let Some(k) = is_pow2(c) => {
                let w = if k + 1 < ty.bits() as u64 { wrap } else { wrap.meet(Wrap::NUW) };
                let k = pool.int(f, ty, k);
                return Some(Simple::Inst(Inst::Bin(Shl, a, k, w)));
            }
            (UDiv, c) if let Some(k) = is_pow2(c) => {
                let k = pool.int(f, ty, k);
                return Some(Simple::Inst(Inst::Bin(LShr, a, k, Wrap::NONE)));
            }
            (URem, c) if is_pow2(c).is_some() => {
                let m = pool.int(f, ty, c - 1);
                return Some(Simple::Inst(Inst::Bin(And, a, m, Wrap::NONE)));
            }
            _ => {}
        }
        // `(x << k) * c` is `x * (c << k)`, where no shifts and additions
        // make a product by `c`.
        if op == Mul
            && c.count_ones().min((!c & mask).count_ones()) > 3
            && let Inst::Bin(Shl, x, k, _) = *f.inst(a)
            && let Some(k) = int_const(f, k).filter(|&k| k < u64::from(ty.bits()))
            && c << k & mask != 0
        {
            let k = pool.int(f, ty, c << k & mask);
            return Some(Simple::Inst(Inst::Bin(Mul, x, k, Wrap::NONE)));
        }
        // Reassociation: (x op c1) op c2 is x op (c1 op c2). A promise of
        // both operations holds of the new one when the constants meet
        // without breaking it: the exact result is the same.
        if op == Add
            && let Inst::Bin(Sub, x, c1, inner) = *f.inst(a)
            && let Some(c1) = int_const(f, c1)
        {
            let k = c.wrapping_sub(c1) & mask;
            let w = wrap.meet(inner).meet(Wrap::of_consts(Sub, ty, c, c1));
            let k = pool.int(f, ty, k);
            return Some(Simple::Inst(Inst::Bin(Add, x, k, w)));
        }
        if matches!(op, Add | Mul | And | Or | Xor)
            && let Inst::Bin(inner, x, c1, inner_wrap) = *f.inst(a)
            && inner == op
            && let Some(c1) = int_const(f, c1)
        {
            let k = op.eval_int(ty, c1, c)?;
            let w = wrap.meet(inner_wrap).meet(Wrap::of_consts(op, ty, c1, c));
            let k = pool.int(f, ty, k);
            return Some(Simple::Inst(Inst::Bin(op, x, k, w)));
        }
    }
    if op == Sub && ca == Some(0) {
        return Some(Simple::Inst(Inst::Unary(UnOp::Neg, b)));
    }
    if op == Sub
        && ty != Type::Ptr
        && let Some(s) = difference(f, a, b, ty)
    {
        return Some(s);
    }
    // `(x - y) + y`.
    if op == Add
        && let Some(x) = [(a, b), (b, a)].into_iter().find_map(|(d, y)| match *f.inst(d) {
            Inst::Bin(Sub, x, z, _) if z == y => Some(x),
            _ => None,
        })
    {
        return Some(Simple::Value(x));
    }
    if op == Add
        && let Some((x, y)) = signed_high(f, a, b)
    {
        return Some(Simple::Inst(Inst::Bin(SMulH, x, y, Wrap::NONE)));
    }
    // `x + -y`, of integers.
    if op == Add
        && ty != Type::Ptr
        && let Some((x, y)) = [(a, b), (b, a)].into_iter().find_map(|(x, n)| match *f.inst(n) {
            Inst::Unary(UnOp::Neg, y) => Some((x, y)),
            _ => None,
        })
    {
        return Some(Simple::Inst(Inst::Bin(Sub, x, y, Wrap::NONE)));
    }
    // `-1 - x` is `~x`.
    if op == Sub && ty != Type::Ptr && ca == Some(mask) {
        return Some(Simple::Inst(Inst::Unary(UnOp::Not, b)));
    }
    None
}

/// `v` as a value plus a constant that does not wrap, for the comparisons
/// of `signed` numbers (or unsigned): the operand and the constant of an
/// `add nsw` (`nuw`) of a constant, of a `sub nsw` of one; else `v` and 0.
fn offset(f: &Function, v: Value, signed: bool, ty: Type) -> (Value, i128) {
    let num = |k: u64| if signed { ty.sext(k) as i128 } else { k as i128 };
    let keeps = |w: Wrap| if signed { w.nsw() } else { w.nuw() };
    match *f.inst(v) {
        Inst::Bin(BinOp::Add, x, k, w)
            if keeps(w)
                && let Some(k) = int_const(f, k) =>
        {
            (x, num(k))
        }
        Inst::Bin(BinOp::Sub, x, k, w)
            if signed
                && keeps(w)
                && let Some(k) = int_const(f, k) =>
        {
            (x, -num(k))
        }
        _ => (v, 0),
    }
}

/// A comparison of two values that differ by constants that do not wrap
/// ([`offset`]): `x + c1 < x + c2` is `c1 < c2`, `x + c < y + c` is `x <
/// y`, `x + c1 < c2` is `x < c2 - c1` when that is a number of the type.
/// But for the first, only of sums that nothing else reads (`uses`), as
/// LLVM does: the test of a loop on its increment stays one, and the
/// counter is not kept beside its increment for it.
fn icmp_offsets(f: &mut Function, c: ICond, a: Value, b: Value, pool: &mut ConstPool, uses: &[u32]) -> Option<Simple> {
    let ty = f.ty(a)?;
    if !ty.is_int() || ty == Type::Ptr {
        return None;
    }
    let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
    let unsigned = matches!(c, ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge);
    if !signed && !unsigned {
        return None;
    }
    let (x, c1) = offset(f, a, signed, ty);
    let (y, c2) = offset(f, b, signed, ty);
    if c1 == 0 && c2 == 0 {
        return None;
    }
    let holds = |p: i128, q: i128| match c {
        ICond::Slt | ICond::Ult => p < q,
        ICond::Sle | ICond::Ule => p <= q,
        ICond::Sgt | ICond::Ugt => p > q,
        _ => p >= q,
    };
    if x == y {
        return Some(Simple::Const(holds(c1, c2) as u64));
    }
    let alone = |v: Value, k: i128| k == 0 || uses.get(v.index()) == Some(&1);
    if !alone(a, c1) || !alone(b, c2) {
        return None;
    }
    if c1 == c2 {
        return Some(Simple::Inst(Inst::Icmp(c, x, y)));
    }
    let (lo, hi) = if signed {
        (-(1i128 << (ty.bits() - 1)), (1i128 << (ty.bits() - 1)) - 1)
    } else {
        (0, (1i128 << ty.bits()) - 1)
    };
    // A constant on one side: it takes the other's constant.
    let num = |k: u64| if signed { ty.sext(k) as i128 } else { k as i128 };
    if c2 == 0
        && let Some(k) = int_const(f, y)
    {
        let k = num(k) - c1;
        if (lo..=hi).contains(&k) {
            let k = pool.int(f, ty, k as u64 & ty.mask());
            return Some(Simple::Inst(Inst::Icmp(c, x, k)));
        }
    }
    if c1 == 0
        && let Some(k) = int_const(f, x)
    {
        let k = num(k) - c2;
        if (lo..=hi).contains(&k) {
            let k = pool.int(f, ty, k as u64 & ty.mask());
            return Some(Simple::Inst(Inst::Icmp(c, k, y)));
        }
    }
    None
}

/// A comparison of two places of one object, a symbol or a slot, known by
/// their distances: `&x + 8 < &x + 16`. An object does not go past the end
/// of the memory, and neither does what is this near its start.
fn icmp_places(f: &Function, c: ICond, a: Value, b: Value) -> Option<bool> {
    const NEAR: i64 = 4096;
    let ((x, i), (y, j)) = (Analysis::root(f, a), Analysis::root(f, b));
    let object = match &x {
        Root::Symbol(_) => true,
        Root::Value(v) => matches!(f.inst(*v), Inst::Slot { .. }),
    };
    if !object || x != y || !(0..NEAR).contains(&i) || !(0..NEAR).contains(&j) {
        return None;
    }
    match c {
        ICond::Eq | ICond::Ne | ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge => {
            Some(c.eval(Type::I64, i as u64, j as u64))
        }
        _ => None,
    }
}

fn simplify_icmp(f: &mut Function, c: ICond, a: Value, b: Value, pool: &mut ConstPool, uses: &[u32]) -> Option<Simple> {
    if a == b {
        let r = matches!(c, ICond::Eq | ICond::Sle | ICond::Sge | ICond::Ule | ICond::Uge);
        return Some(Simple::Const(r as u64));
    }
    let ca = int_const(f, a);
    let cb = int_const(f, b);
    if ca.is_some() && cb.is_none() {
        return Some(Simple::Inst(Inst::Icmp(c.swap(), b, a)));
    }
    if cb.is_none()
        && let Some(holds) = icmp_places(f, c, a, b)
    {
        return Some(Simple::Const(holds as u64));
    }
    let ty = f.ty(a)?;
    // Without a sign, more than 0 is not 0.
    match (c, cb) {
        (ICond::Ugt, Some(0)) => return Some(Simple::Inst(Inst::Icmp(ICond::Ne, a, b))),
        (ICond::Ule, Some(0)) => return Some(Simple::Inst(Inst::Icmp(ICond::Eq, a, b))),
        (ICond::Uge | ICond::Ult, Some(1)) => {
            let zero = pool.int(f, ty, 0);
            let c = if c == ICond::Ult { ICond::Eq } else { ICond::Ne };
            return Some(Simple::Inst(Inst::Icmp(c, a, zero)));
        }
        (ICond::Eq | ICond::Ne, Some(0)) => match truth(f, a) {
            Some(Truth::Of(x)) => {
                let zero = pool.int(f, f.value_type(x), 0);
                return Some(Simple::Inst(Inst::Icmp(c, x, zero)));
            }
            Some(Truth::Sign(x)) => {
                let zero = pool.int(f, f.value_type(x), 0);
                let c = if c == ICond::Ne { ICond::Slt } else { ICond::Sge };
                return Some(Simple::Inst(Inst::Icmp(c, x, zero)));
            }
            None => {}
        },
        _ => {}
    }
    match (c, cb) {
        (ICond::Ult, Some(0)) => return Some(Simple::Const(0)),
        (ICond::Uge, Some(0)) => return Some(Simple::Const(1)),
        (ICond::Ugt, Some(m)) if m == ty.mask() => return Some(Simple::Const(0)),
        (ICond::Ule, Some(m)) if m == ty.mask() => return Some(Simple::Const(1)),
        _ => {}
    }
    if let Some(k) = cb
        && let Some(holds) = icmp_bits(f, c, a, k)
    {
        return Some(Simple::Const(holds as u64));
    }
    // An extension is zero when what it extends is.
    if cb == Some(0)
        && matches!(c, ICond::Ne | ICond::Eq)
        && let Inst::Cast(CastOp::Zext | CastOp::Sext, x) = *f.inst(a)
    {
        let tx = f.ty(x)?;
        let zero = pool.int(f, tx, 0);
        return Some(Simple::Inst(Inst::Icmp(c, x, zero)));
    }
    // A comparison of a comparison (0 or 1) with 0.
    if cb == Some(0)
        && let Inst::Icmp(inner, x, y) = *f.inst(a)
    {
        match c {
            ICond::Ne | ICond::Ugt => return Some(Simple::Value(a)),
            ICond::Eq | ICond::Ule => return Some(Simple::Inst(Inst::Icmp(inner.invert(), x, y))),
            _ => {}
        }
    }
    // Whether a 0-or-1 value is 1, or is not, and whether its negation is 0.
    if let (ICond::Eq | ICond::Ne, Some(k @ (0 | 1))) = (c, cb)
        && is_bool(f, a)
    {
        let set = (c == ICond::Eq) == (k == 1);
        if let Some(x) = negated(f, a) {
            let zero = pool.int(f, ty, 0);
            return Some(Simple::Inst(Inst::Icmp(if set { ICond::Eq } else { ICond::Ne }, x, zero)));
        }
        if set && ty == Type::I8 {
            return Some(Simple::Value(a));
        }
        if k == 1 {
            let zero = pool.int(f, ty, 0);
            return Some(Simple::Inst(Inst::Icmp(if set { ICond::Ne } else { ICond::Eq }, a, zero)));
        }
    }
    // A choice between two constants, compared with a third.
    if let Some(k) = cb
        && let Inst::Select(d, x, y) = *f.inst(a)
        && let (Some(x), Some(y)) = (int_const(f, x), int_const(f, y))
    {
        let mut zero = |f: &mut Function| f.ty(d).map(|t| pool.int(f, t, 0));
        return Some(match (c.eval(ty, x, k), c.eval(ty, y, k)) {
            (true, true) => Simple::Const(1),
            (false, false) => Simple::Const(0),
            (true, false) => Simple::Inst(Inst::Icmp(ICond::Ne, d, zero(f)?)),
            (false, true) => Simple::Inst(Inst::Icmp(ICond::Eq, d, zero(f)?)),
        });
    }
    if let Some(k) = cb
        && let Some(s) = icmp_ordered(f, c, a, k)
    {
        return Some(s);
    }
    // `x + c == k` is `x == k - c`, and `x - y == 0` is `x == y`: of sums
    // that nothing else reads, as in [`icmp_offsets`].
    if let (ICond::Eq | ICond::Ne, Some(k)) = (c, cb)
        && ty != Type::Ptr
        && uses.get(a.index()) == Some(&1)
        && let Inst::Bin(op @ (BinOp::Add | BinOp::Sub), x, y, _) = *f.inst(a)
    {
        if let Some(j) = int_const(f, y) {
            let k = if op == BinOp::Add { k.wrapping_sub(j) } else { k.wrapping_add(j) };
            let k = pool.int(f, ty, k & ty.mask());
            return Some(Simple::Inst(Inst::Icmp(c, x, k)));
        }
        if op == BinOp::Sub && k == 0 {
            return Some(Simple::Inst(Inst::Icmp(c, x, y)));
        }
    }
    if let Some(s) = icmp_extended(f, c, a, b, pool) {
        return Some(s);
    }
    icmp_offsets(f, c, a, b, pool, uses)
}

/// The amount of a shift of `low + 1` bits written with less: only its bits
/// of `low` count. `k` for `k & m` where the mask keeps those (`k & 63`
/// before a shift of 64 bits, which C and LLVM IR write as a shift past the
/// width is undefined), `-x` for `64 - x`, and the same of what is extended.
/// `(64 - x) - y` is `-(x + y)`: a sum that a reader of bits, which takes
/// them from a word one after the other, has already.
fn amount(f: &mut Function, b: Value, low: u64, pool: &mut ConstPool, uses: &[u32]) -> Option<Value> {
    // Made here, or read here only.
    let alone = |v: Value| uses.get(v.index()).is_none_or(|&n| n <= 1);
    let none = |f: &Function, c: Value| int_const(f, c).is_some_and(|c| c & low == 0);
    let all = |f: &Function, m: Value| int_const(f, m).is_some_and(|m| m & low == low);
    match *f.inst(b) {
        Inst::Bin(BinOp::And, k, m, _) if all(f, m) => Some(amount(f, k, low, pool, uses).unwrap_or(k)),
        Inst::Bin(BinOp::Sub, c, x, _) if alone(b) && none(f, c) => {
            let ty = f.value_type(b);
            Some(pool.before(f, ty, Inst::Unary(UnOp::Neg, x)))
        }
        Inst::Bin(BinOp::Sub, a, y, _)
            if alone(b)
                && alone(a)
                && let Inst::Bin(BinOp::Sub, c, x, _) = *f.inst(a)
                && none(f, c) =>
        {
            let ty = f.value_type(b);
            let sum = pool.before(f, ty, Inst::Bin(BinOp::Add, x, y, Wrap::NONE));
            Some(pool.before(f, ty, Inst::Unary(UnOp::Neg, sum)))
        }
        Inst::Cast(op @ (CastOp::Zext | CastOp::Sext | CastOp::Trunc), k)
            if alone(b) && f.ty(k).is_some_and(|t| t.mask() & low == low) =>
        {
            let k = amount(f, k, low, pool, uses)?;
            let ty = f.value_type(b);
            Some(pool.before(f, ty, Inst::Cast(op, k)))
        }
        _ => None,
    }
}

fn simplify_cast(f: &Function, op: CastOp, a: Value, ty: Type) -> Option<Simple> {
    if op == CastOp::Trunc
        && let Some(half) = one_half(f, a, ty.mask())
    {
        return Some(Simple::Inst(Inst::Cast(op, half)));
    }
    let Inst::Cast(inner, x) = *f.inst(a) else { return None };
    let tx = f.ty(x)?;
    let ta = f.ty(a)?;
    match (inner, op) {
        (CastOp::Zext, CastOp::Zext) => Some(Simple::Inst(Inst::Cast(CastOp::Zext, x))),
        (CastOp::Sext, CastOp::Sext) => Some(Simple::Inst(Inst::Cast(CastOp::Sext, x))),
        // The zero-extended value has its top bit clear.
        (CastOp::Zext, CastOp::Sext) => Some(Simple::Inst(Inst::Cast(CastOp::Zext, x))),
        (CastOp::Trunc, CastOp::Trunc) => Some(Simple::Inst(Inst::Cast(CastOp::Trunc, x))),
        (CastOp::Zext | CastOp::Sext, CastOp::Trunc) => {
            if ty == tx {
                Some(Simple::Value(x))
            } else if ty.bits() < tx.bits() {
                Some(Simple::Inst(Inst::Cast(CastOp::Trunc, x)))
            } else {
                Some(Simple::Inst(Inst::Cast(inner, x)))
            }
        }
        // Through a pointer of 32 bits, an integer or a float of 64 loses its
        // upper half.
        (CastOp::Bitcast, CastOp::Bitcast)
            if ta == Type::Ptr && tx != Type::Ptr && tx.bits() > crate::util::mask(Type::Ptr).count_ones() =>
        {
            None
        }
        (CastOp::Bitcast, CastOp::Bitcast) => {
            if ty == tx {
                Some(Simple::Value(x))
            } else {
                debug_assert_eq!(ta.bits(), ty.bits());
                Some(Simple::Inst(Inst::Cast(CastOp::Bitcast, x)))
            }
        }
        _ => None,
    }
}
