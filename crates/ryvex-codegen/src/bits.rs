//! The operations on the bits of an integer ([`UnOp::Ctz`], [`UnOp::Clz`],
//! [`UnOp::Bswap`]) that a backend has no instruction for, written with the
//! shifts, masks and additions that every backend has (see [`expand`]).

use ryvex_ir::analysis::{Cfg, DomTree, loops, possible_bits};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, UnOp, Value, Wrap};

/// The function with each operation on bits for which `native` is false
/// replaced by what computes it (the values keep their numbers). A function
/// without one is given back as it is.
///
/// Of a word:
///
/// - `ctz x` counts the bits set of `~x & (x - 1)`, those below the lowest
///   one set: all of them for 0;
/// - `clz x` counts the bits clear of `x` once every bit below the highest
///   one set is set too; where only `ctz` is missing, it is computed from
///   `clz`: `bits - clz (~x & (x - 1))`;
/// - `bswap` exchanges the bytes, then the halves (then the halves of 32
///   bits).
///
/// Where the registers have 32 bits (`narrow`), an `i64` is computed from
/// its two halves, by the operation on an `i32`: its instruction, if there
/// is one.
///
/// In a loop, a mask that takes several instructions on many processors is
/// computed once, at the end of the entry block (before the call of an
/// `invoke`).
pub fn expand<'a>(
    f: &'a Function,
    narrow: bool,
    native: &dyn Fn(UnOp, Type) -> bool,
) -> std::borrow::Cow<'a, Function> {
    let todo = |f: &Function, v: Value| match f.inst(v) {
        Inst::Unary(op, _) if op.is_bits() => f.ty(v).is_some_and(|t| !native(*op, t)),
        _ => false,
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| todo(f, v)) {
        return std::borrow::Cow::Borrowed(f);
    }
    let cfg = Cfg::new(f);
    let mut looped = vec![false; f.blocks.len()];
    for b in loops(&cfg, &DomTree::new(&cfg)).iter().flat_map(|l| &l.blocks) {
        looped[b.index()] = true;
    }
    let mut masks = vec![];
    let mut g = f.clone();
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if todo(&g, v) {
                let Inst::Unary(op, x) = *g.inst(v) else { unreachable!() };
                let t = g.value_type(v);
                let masks = looped[b].then_some(&mut masks);
                let mut e = Emit { f: &mut g, out: &mut out, masks, native };
                let r = if narrow && t == Type::I64 { e.halves(op, x) } else { e.word(op, x, t) };
                *g.inst_mut(v) = r;
            }
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    let end = crate::prepare::room_at_end(&g, Block(0));
    g.blocks[0].insts.splice(end..end, masks);
    std::borrow::Cow::Owned(g)
}

/// Whether an integer is known to have a sign bit of 0: its extension with
/// its sign is the one with zeros.
pub fn not_negative(f: &Function, v: Value) -> bool {
    f.ty(v).is_some_and(|t| t.is_int() && possible_bits(f, v, 4) >> (t.bits() - 1) & 1 == 0)
}

/// Whether an integer of 64 bits is known to be below 2^`bits`.
pub fn fits(f: &Function, v: Value, bits: u32) -> bool {
    f.ty(v).is_some_and(Type::is_int) && possible_bits(f, v, 4) >> bits == 0
}

/// The `i32` whose every reader reads only the low 32 bits of its register
/// (operations of 32 bits, comparisons, stores of 4 bytes, extensions of
/// the sign, conversions to floats, branches, functions called and the
/// caller, for which it may be anything too), for a backend whose other
/// registers have the high half of an `i32` clear: one that is a truncation
/// of an `i64`, or that comes from a caller or a callee, need not clear it.
/// A phi whose readers are such may take one. Every other `i32` is false.
/// `unsigned_floats`: whether a
/// conversion of an integer without a sign to a float reads 32 bits.
pub fn low_halves(f: &Function, unsigned_floats: bool) -> Vec<bool> {
    let mut ok: Vec<bool> = f.insts.iter().map(|d| d.ty == Some(Type::I32)).collect();
    let made = |v: Value| matches!(f.inst(v), Inst::Cast(CastOp::Trunc, _) | Inst::Param(_)) || f.inst(v).is_call();
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| ok[v.index()] && made(v)) {
        ok.fill(false);
        return ok;
    }
    let mut phis = vec![];
    for b in &f.blocks {
        for &u in &b.insts {
            let inst = f.inst(u);
            let low = match *inst {
                Inst::Phi(_) if ok[u.index()] || f.ty(u) == Some(Type::I32) => {
                    phis.push(u);
                    Some((true, None))
                }
                Inst::Bin(op, _, y, _) => {
                    let t = f.ty(u);
                    let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
                    let div = matches!(op, BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem);
                    // Of 32 bits, or the count of a shift.
                    Some((t == Some(Type::I32) && !div, shift.then_some(y)))
                }
                Inst::Unary(UnOp::Neg | UnOp::Not | UnOp::Clz | UnOp::Ctz | UnOp::Bswap, _) => {
                    Some((f.ty(u) == Some(Type::I32), None))
                }
                Inst::Icmp(_, x, _) => Some((f.ty(x) == Some(Type::I32), None)),
                Inst::Cast(CastOp::UIToF, _) => Some((unsigned_floats, None)),
                Inst::Cast(CastOp::Bitcast, _) => Some((f.ty(u).is_some_and(Type::is_float), None)),
                Inst::Cast(CastOp::Sext | CastOp::Trunc | CastOp::SIToF, _) | Inst::Debug(..) => Some((true, None)),
                // Not of what a backend may make itself: an operation
                // (`volatile.store.i32`), the bytes of `memset`.
                Inst::Call(ref name, ..) if !name.contains('.') && !name.starts_with("mem") => Some((true, None)),
                Inst::CallInd(..) => Some((true, None)),
                _ => None,
            };
            let stored = match *inst {
                Inst::Store(x, a, _) if x != a => Some(x),
                _ => None,
            };
            inst.for_each_arg(|a| {
                let fine = match low {
                    Some((all, count)) => all || count == Some(a),
                    None => stored == Some(a),
                };
                if !fine {
                    ok[a.index()] = false;
                }
            });
        }
        match b.term {
            Term::Br(..) | Term::Switch(..) | Term::Ret(_) => {}
            _ => {
                if let Some(v) = b.term.arg() {
                    ok[v.index()] = false;
                }
            }
        }
    }
    // What a phi with another reader takes.
    let mut wide: Vec<Value> = phis.iter().copied().filter(|p| !ok[p.index()]).collect();
    while let Some(p) = wide.pop() {
        f.inst(p).for_each_arg(|x| {
            if std::mem::replace(&mut ok[x.index()], false) && matches!(f.inst(x), Inst::Phi(_)) {
                wide.push(x);
            }
        });
    }
    // The others are made with a high half of 0.
    let mut left: Vec<bool> = ok.iter().enumerate().map(|(v, &ok)| ok && made(Value(v as u32))).collect();
    loop {
        let before = phis.len();
        phis.retain(|p| {
            let mut takes = false;
            f.inst(*p).for_each_arg(|x| takes |= left[x.index()]);
            left[p.index()] = ok[p.index()] && takes;
            !takes
        });
        if phis.len() == before {
            return left;
        }
    }
}

/// The `i8` and the `i16` whose every reader takes only the bits of their
/// type from their register (stores, truncations, extensions of the sign,
/// comparisons of signed numbers, sums, products and shifts to the left,
/// whose results are cleared when they must be), for a backend whose
/// registers have the bits above clear: what makes one need not clear them.
/// A phi, a choice or an operation bit by bit whose readers are such may
/// take one. Every other value is false.
pub fn low_parts(f: &Function) -> Vec<bool> {
    let narrow = |v: Value| matches!(f.ty(v), Some(Type::I8 | Type::I16));
    let mut ok: Vec<bool> = f.insts.iter().map(|d| matches!(d.ty, Some(Type::I8 | Type::I16))).collect();
    if !ok.contains(&true) {
        return ok;
    }
    // Those that pass on the bits above of what they read, and the values
    // that must have them clear.
    let mut through: Vec<Value> = vec![];
    let mut clear: Vec<Value> = vec![];
    let constant = |v: Value| matches!(f.inst(v), Inst::Iconst(_));
    for b in &f.blocks {
        for &u in &b.insts {
            let inst = f.inst(u);
            let all = match *inst {
                Inst::Phi(_) if narrow(u) => {
                    through.push(u);
                    true
                }
                Inst::Bin(BinOp::And, x, y, _) if narrow(u) && (constant(x) || constant(y)) => true,
                Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor, ..) if narrow(u) => {
                    through.push(u);
                    true
                }
                Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::AShr, ..) => narrow(u),
                Inst::Unary(UnOp::Neg | UnOp::Not, _) => narrow(u),
                Inst::Icmp(ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge, ..) => true,
                Inst::Cast(CastOp::Sext | CastOp::Trunc | CastOp::SIToF, _) | Inst::Debug(..) => true,
                _ => false,
            };
            // What is stored, and what a choice takes, not its condition.
            let one = match *inst {
                Inst::Store(x, a, _) if x != a => vec![x],
                Inst::Select(c, x, y) if narrow(u) && c != x && c != y => {
                    through.push(u);
                    vec![x, y]
                }
                _ => vec![],
            };
            inst.for_each_arg(|a| {
                if ok[a.index()] && !all && !one.contains(&a) {
                    ok[a.index()] = false;
                    clear.push(a);
                }
            });
        }
        if let Some(v) = b.term.arg()
            && std::mem::replace(&mut ok[v.index()], false)
        {
            clear.push(v);
        }
    }
    // What passes on the bits above and must have them clear takes values
    // that have them clear.
    let passes: std::collections::HashSet<Value> = through.into_iter().collect();
    while let Some(p) = clear.pop() {
        if passes.contains(&p) {
            f.inst(p).for_each_arg(|x| {
                if std::mem::replace(&mut ok[x.index()], false) {
                    clear.push(x);
                }
            });
        }
    }
    ok
}

/// The rotations of integers of 32 and 64 bits: `x << k | x >> (bits - k)`
/// of one value, whose two shifts are read there alone.
pub struct Rotation {
    pub value: Value,
    pub by: Turn,
    pub shifts: [Value; 2],
    /// What computes the count of the other shift for it alone, and the
    /// conversions of this one: nothing reads them any more.
    pub idle: Vec<Value>,
}

/// How far a [`Rotation`] turns, and which way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// To the left, from 1 to the width less 1.
    Left(u8),
    /// By the low bits of a value, as many as the width asks, to the left or
    /// (`right`) to the right.
    By { count: Value, right: bool },
}

/// What a backend with an instruction for it makes of `v`, one of the
/// instructions `insts` of a block with the two shifts (`uses`: how many
/// times each value is read). By a value, the way whose count is the cheaper
/// one, or to the right alone (`left` false) for a target that has no
/// rotation to the left by a register.
pub fn rotation(f: &Function, v: Value, insts: &[Value], uses: &[u32], left: bool) -> Option<Rotation> {
    let Inst::Bin(BinOp::Or | BinOp::Xor, p, q, _) = *f.inst(v) else { return None };
    let bits = match f.ty(v) {
        Some(Type::I32) => 32,
        Some(Type::I64) => 64,
        _ => return None,
    };
    // Which way, of what, by how many bits.
    let shift = |s: Value| {
        let Inst::Bin(op @ (BinOp::Shl | BinOp::LShr), x, k, _) = *f.inst(s) else { return None };
        (uses[s.index()] == 1).then_some((op, x, k))
    };
    let (p_shift, q_shift) = (shift(p)?, shift(q)?);
    let (l, r) = if p_shift.0 == BinOp::Shl { (p_shift, q_shift) } else { (q_shift, p_shift) };
    if l.0 != BinOp::Shl || r.0 != BinOp::LShr || l.1 != r.1 || !insts.contains(&p) || !insts.contains(&q) {
        return None;
    }
    let mut idle = vec![];
    let by = match (f.inst(l.2), f.inst(r.2)) {
        (&Inst::Iconst(a), &Inst::Iconst(b)) if (1..bits).contains(&a) && b == bits - a => Turn::Left(a as u8),
        (Inst::Iconst(_), _) | (_, Inst::Iconst(_)) => return None,
        _ => {
            let right = if opposite(f, l.2, r.2, bits) {
                true
            } else if opposite(f, r.2, l.2, bits) {
                !left
            } else {
                return None;
            };
            let (mut count, mut other) = if right { (r.2, l.2) } else { (l.2, r.2) };
            // The conversions of the count, but of what a load may extend.
            while uses[count.index()] == 1
                && let Some(x) = converted(f, count)
                && !matches!(f.inst(x), Inst::Load(..))
            {
                idle.push(count);
                count = x;
            }
            while uses[other.index()] == 1 {
                idle.push(other);
                other = match *f.inst(other) {
                    Inst::Unary(UnOp::Neg, x) | Inst::Bin(BinOp::Sub, _, x, _) => x,
                    _ => match converted(f, other) {
                        Some(x) => x,
                        None => break,
                    },
                };
            }
            Turn::By { count, right }
        }
    };
    Some(Rotation { value: l.1, by, shifts: [p, q], idle })
}

/// For an operation bit by bit `v` of 32 or 64 bits that reads the `not` of
/// a value which nothing else reads, for a target with an instruction for
/// both (`andn`, `bic`): the other operand, the `not` and what it is of.
pub fn inverted(f: &Function, v: Value, uses: &[u32]) -> Option<(Value, Value, Value)> {
    let Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor, a, b, _) = *f.inst(v) else { return None };
    if !matches!(f.ty(v), Some(Type::I32 | Type::I64)) || a == b {
        return None;
    }
    [(a, b), (b, a)].into_iter().find_map(|(x, not)| match *f.inst(not) {
        Inst::Unary(UnOp::Not, y) if uses[not.index()] == 1 && !matches!(f.inst(x), Inst::Iconst(_)) => {
            Some((x, not, y))
        }
        _ => None,
    })
}

/// Whether a shift of `bits` bits by `a` is one by `-b`: `a` is `-b`, or a
/// multiple of the width less `b`, through the conversions of both.
fn opposite(f: &Function, a: Value, b: Value, bits: u64) -> bool {
    let whole = |mut x: Value| {
        while let Some(y) = converted(f, x) {
            x = y;
        }
        x
    };
    match *f.inst(whole(a)) {
        Inst::Unary(UnOp::Neg, y) => whole(y) == whole(b),
        Inst::Bin(BinOp::Sub, k, y, _) => {
            matches!(*f.inst(k), Inst::Iconst(k) if k % bits == 0) && whole(y) == whole(b)
        }
        _ => false,
    }
}

/// What a count is a conversion of, with the low bits that a shift reads.
fn converted(f: &Function, x: Value) -> Option<Value> {
    match *f.inst(x) {
        Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, y) if f.ty(y).is_some_and(|t| t.is_int()) => Some(y),
        _ => None,
    }
}

struct Emit<'f> {
    f: &'f mut Function,
    out: &'f mut Vec<Value>,
    /// In a loop, the masks that the entry block will compute.
    masks: Option<&'f mut Vec<Value>>,
    native: &'f dyn Fn(UnOp, Type) -> bool,
}

impl Emit<'_> {
    fn add(&mut self, inst: Inst, t: Type) -> Value {
        let v = self.f.add_inst(inst, Some(t));
        self.out.push(v);
        v
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value, t: Type) -> Value {
        self.add(Inst::Bin(op, a, b, Wrap::NONE), t)
    }

    /// The low bits of a constant that fill the type.
    fn mask(&mut self, k: u64, t: Type) -> Value {
        let k = Inst::Iconst(k & t.mask());
        let Some(masks) = &mut self.masks else { return self.add(k, t) };
        if let Some(&v) = masks.iter().find(|&&v| *self.f.inst(v) == k && self.f.value_type(v) == t) {
            return v;
        }
        let v = self.f.add_inst(k, Some(t));
        masks.push(v);
        v
    }

    /// `a op k`, a small constant.
    fn with(&mut self, op: BinOp, a: Value, k: u64, t: Type) -> Value {
        let k = self.add(Inst::Iconst(k & t.mask()), t);
        self.bin(op, a, k, t)
    }

    /// The operation on an `i32`, its instruction if the target has it.
    fn small(&mut self, op: UnOp, x: Value) -> Value {
        let inst = if (self.native)(op, Type::I32) { Inst::Unary(op, x) } else { self.word(op, x, Type::I32) };
        self.add(inst, Type::I32)
    }

    /// The operation on an `i64` from those on its halves: the instructions
    /// before the last appended, the last given back.
    fn halves(&mut self, op: UnOp, x: Value) -> Inst {
        let (small, wide) = (Type::I32, Type::I64);
        let lo = self.add(Inst::Cast(CastOp::Trunc, x), small);
        let hi = self.with(BinOp::LShr, x, 32, wide);
        let hi = self.add(Inst::Cast(CastOp::Trunc, hi), small);
        let (a, b) = (self.small(op, lo), self.small(op, hi));
        if op == UnOp::Bswap {
            let a = self.add(Inst::Cast(CastOp::Zext, a), wide);
            let b = self.add(Inst::Cast(CastOp::Zext, b), wide);
            let a = self.with(BinOp::Shl, a, 32, wide);
            return Inst::Bin(BinOp::Or, a, b, Wrap::NONE);
        }
        // The half that is counted first, and the other one after 32 zeros.
        let (first, near, far) = if op == UnOp::Ctz { (lo, a, b) } else { (hi, b, a) };
        let far = self.with(BinOp::Add, far, 32, small);
        let zero = self.add(Inst::Iconst(0), small);
        let some = self.add(Inst::Icmp(ICond::Ne, first, zero), Type::I8);
        let n = self.add(Inst::Select(some, near, far), small);
        Inst::Cast(CastOp::Zext, n)
    }

    /// The operation on an integer that a register holds.
    fn word(&mut self, op: UnOp, x: Value, t: Type) -> Inst {
        match op {
            UnOp::Ctz => {
                let below = self.with(BinOp::Sub, x, 1, t);
                let not = self.add(Inst::Unary(UnOp::Not, x), t);
                let m = self.bin(BinOp::And, below, not, t);
                if (self.native)(UnOp::Clz, t) {
                    let n = self.add(Inst::Unary(UnOp::Clz, m), t);
                    let bits = self.add(Inst::Iconst(u64::from(t.bits())), t);
                    return Inst::Bin(BinOp::Sub, bits, n, Wrap::NONE);
                }
                self.popcount(m, t)
            }
            UnOp::Clz => {
                let mut v = x;
                let mut sh = 1;
                while sh < t.bits() {
                    let s = self.with(BinOp::LShr, v, u64::from(sh), t);
                    v = self.bin(BinOp::Or, v, s, t);
                    sh *= 2;
                }
                let not = self.add(Inst::Unary(UnOp::Not, v), t);
                self.popcount(not, t)
            }
            _ => {
                // The bytes of each 16 bits, then those of each 32 bits.
                let mut v = x;
                for (sh, mask) in [(8, 0x00ff_00ff_00ff_00ff), (16, 0x0000_ffff_0000_ffff)] {
                    if sh * 2 == t.bits() {
                        break;
                    }
                    let mask = self.mask(mask, t);
                    let high = self.with(BinOp::LShr, v, u64::from(sh), t);
                    let high = self.bin(BinOp::And, high, mask, t);
                    let low = self.bin(BinOp::And, v, mask, t);
                    let low = self.with(BinOp::Shl, low, u64::from(sh), t);
                    v = self.bin(BinOp::Or, high, low, t);
                }
                let half = u64::from(t.bits() / 2);
                let high = self.with(BinOp::LShr, v, half, t);
                let low = self.with(BinOp::Shl, v, half, t);
                Inst::Bin(BinOp::Or, high, low, Wrap::NONE)
            }
        }
    }

    /// The number of bits set: sums of 2, 4 and 8 bits, then the bytes added
    /// by a multiplication.
    fn popcount(&mut self, x: Value, t: Type) -> Inst {
        let ones = self.mask(0x5555_5555_5555_5555, t);
        let s = self.with(BinOp::LShr, x, 1, t);
        let s = self.bin(BinOp::And, s, ones, t);
        let x = self.bin(BinOp::Sub, x, s, t);
        let twos = self.mask(0x3333_3333_3333_3333, t);
        let a = self.bin(BinOp::And, x, twos, t);
        let s = self.with(BinOp::LShr, x, 2, t);
        let s = self.bin(BinOp::And, s, twos, t);
        let x = self.bin(BinOp::Add, a, s, t);
        let s = self.with(BinOp::LShr, x, 4, t);
        let x = self.bin(BinOp::Add, x, s, t);
        let fours = self.mask(0x0f0f_0f0f_0f0f_0f0f, t);
        let x = self.bin(BinOp::And, x, fours, t);
        let bytes = self.mask(0x0101_0101_0101_0101, t);
        let x = self.bin(BinOp::Mul, x, bytes, t);
        let top = self.add(Inst::Iconst(u64::from(t.bits() - 8)), t);
        Inst::Bin(BinOp::LShr, x, top, Wrap::NONE)
    }
}

/// A program that writes what the bits of a value compared with 0 give, in
/// each integer type, with masks of one bit and of several and with a mask
/// in a register, for each comparison and for the bits as a condition: read
/// by a branch, by a choice, and as a result. What a test runs and compares
/// with the interpreter.
#[doc(hidden)]
pub fn sample_program() -> String {
    use std::fmt::Write;
    let conds = ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge", "itself"];
    let mut text = String::new();
    let mut n = 0;
    for (ty, bits) in [("i8", 8), ("i16", 16), ("i32", 32), ("i64", 64)] {
        let top = 1u64 << (bits - 1);
        // The last, 0, is for the mask in a register.
        let mut masks = vec![4, 0x80, top, top | 6, u64::MAX << 5, u64::MAX << (bits - 5), 0];
        if bits == 64 {
            masks.extend([1 << 31, 1 << 40, 0xff << 28, 0x1234_5678 << 8, u64::MAX << 31]);
        }
        for m in masks {
            for (c, how) in conds.iter().flat_map(|c| ["branch", "choice", "result"].map(|how| (*c, how))) {
                let mask = if m == 0 {
                    "load v0+8".into()
                } else {
                    format!("iconst {}", (m << (64 - bits)) as i64 >> (64 - bits))
                };
                let read = if c == "itself" { "v4" } else { "v6" };
                write!(
                    text,
                    "fn @f{n}(ptr, ptr) {{\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  v2:{ty} = load v0\n  \
                     v3:{ty} = {mask}\n  v4:{ty} = and v2, v3\n  v5:{ty} = iconst 0\n"
                )
                .unwrap();
                match (c, how) {
                    ("itself", "result") => text += "  v6:i8 = icmp ne v4, v3\n",
                    ("itself", _) => {}
                    _ => writeln!(text, "  v6:i8 = icmp {c} v4, v5").unwrap(),
                }
                text += &match how {
                    "branch" => format!(
                        "  br {read}, b1, b2\nb1:\n  v7:i8 = iconst 3\n  store v7, v1\n  ret\n\
                         b2:\n  v8:i8 = iconst 5\n  store v8, v1\n  ret\n}}\n"
                    ),
                    "choice" => format!(
                        "  v7:i32 = load v0+16\n  v8:i32 = load v0+20\n  v9:i32 = select {read}, v7, v8\n  \
                         v10:i8 = trunc v9\n  store v10, v1\n  ret\n}}\n"
                    ),
                    _ => "  store v6, v1\n  ret\n}\n".into(),
                };
                n += 1;
            }
        }
    }
    // The values, each with its mask and the two of the choices.
    let values: [u64; 7] = [0, 4, 0x80, u64::MAX, 0x8080_8080_8080_8080, 1 << 40 | 1 << 31, 0x7f7f_7f7f_7f7f_7f7f];
    text += "data @in align 8 = \"";
    for (i, v) in values.iter().enumerate() {
        let mask = values[(i * 3 + 2) % values.len()] | 1 << (9 * i);
        for b in v.to_le_bytes().iter().chain(&mask.to_le_bytes()).chain(&[9, 0, 0, 0, 7, 0, 0, 0]) {
            write!(text, "\\x{b:02x}").unwrap();
        }
    }
    writeln!(text, "\"\ndata mut @out align 8 = zeroes {}", n * values.len()).unwrap();
    text += "fn @all(ptr, ptr) {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  v2:ptr = iconst 1\n";
    let mut out = "v1".to_string();
    for k in 0..n {
        writeln!(text, "  call @f{k}(v0, {out})\n  v{}:ptr = add {out}, v2", 3 + k).unwrap();
        out = format!("v{}", 3 + k);
    }
    text += "  ret\n}\nexport fn @main() -> i32 {\nb0:\n  v0:ptr = addr @in\n  v1:ptr = addr @out\n";
    let mut v = 2;
    for i in 0..values.len() {
        writeln!(text, "  v{v}:ptr = iconst {}\n  v{}:ptr = add v0, v{v}", 24 * i, v + 1).unwrap();
        writeln!(text, "  v{}:ptr = iconst {}\n  v{}:ptr = add v1, v{}", v + 2, n * i, v + 3, v + 2).unwrap();
        writeln!(text, "  call @all(v{}, v{})", v + 1, v + 3).unwrap();
        v += 4;
    }
    writeln!(text, "  v{v}:i32 = iconst 1\n  v{}:i64 = iconst {}", v + 1, n * values.len()).unwrap();
    writeln!(text, "  v{}:i64 = sys write(v{v}, v1, v{})", v + 2, v + 1).unwrap();
    writeln!(text, "  v{}:i32 = iconst 0\n  ret v{}\n}}", v + 3, v + 3).unwrap();
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, Term, interp, verify};

    type Native<'a> = &'a dyn Fn(UnOp, Type) -> bool;

    /// Every operation, expanded as each kind of target asks, gives what it
    /// says it does, 0 included.
    #[test]
    fn computes_what_the_operation_says() {
        let mut numbers = vec![0u64, 1, 2, 3, 0x80, 0xff00, 0x1234_5678, 0x8000_0000, 0xffff_ffff, 1 << 32];
        numbers.extend([0x0123_4567_89ab_cdef, 1 << 63, u64::MAX, 0xffff_ffff_0000_0000]);
        let clz_only = |op: UnOp, t: Type| op == UnOp::Clz && t == Type::I32;
        let small = |_: UnOp, t: Type| t == Type::I32;
        for op in [UnOp::Ctz, UnOp::Clz, UnOp::Bswap] {
            for t in [Type::I32, Type::I64] {
                let mut f = Function::new("f", vec![t], Some(t));
                let b = f.add_block();
                let x = f.add_inst(Inst::Param(0), Some(t));
                let r = f.add_inst(Inst::Unary(op, x), Some(t));
                f.block_mut(b).insts = vec![x, r];
                f.block_mut(b).term = Term::Ret(Some(r));
                let ways: [(bool, Native); 5] = [
                    (false, &|_, _| false),
                    (true, &|_, _| false),
                    (false, &clz_only),
                    (true, &clz_only),
                    (true, &small),
                ];
                for (narrow, native) in ways {
                    let g = expand(&f, narrow, native).into_owned();
                    verify::function(&g).unwrap();
                    for v in g.blocks.iter().flat_map(|b| &b.insts) {
                        if let Inst::Unary(op, _) = g.inst(*v) {
                            assert!(!op.is_bits() || native(*op, g.value_type(*v)), "{g}");
                        }
                    }
                    let mut m = Module::default();
                    m.functions.push(g);
                    for &n in &numbers {
                        let n = n & t.mask();
                        let got = interp::run(&m, "f", &[n], 1000).expect("runs").code as u64 & t.mask();
                        assert_eq!(got, op.eval_int(t, n).unwrap(), "{op} {n:#x} {t}\n{m}");
                    }
                }
            }
        }
    }

    /// The masks of an operation in a loop are computed out of it, once.
    #[test]
    fn computes_the_masks_of_a_loop_once() {
        let m = ryvex_ir::parse::module(
            "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 40
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b1: v9]
  v5:i64 = phi [b0: v1], [b1: v8]
  v6:i64 = add v0, v4
  v7:i64 = ctz v6
  v10:i64 = clz v6
  v11:i64 = mul v7, v10
  v8:i64 = add v5, v11
  v9:i64 = add v4, v2
  v12:i8 = icmp ne v9, v3
  br v12, b1, b2
b2:
  ret v8
}
",
        )
        .unwrap();
        let mut n = m.clone();
        n.functions[0] = expand(&m.functions[0], false, &|_, _| false).into_owned();
        verify::module(&n).unwrap();
        let large = |f: &Function, b: usize| {
            f.blocks[b].insts.iter().filter(|&&v| matches!(f.inst(v), Inst::Iconst(k) if *k > 64)).count()
        };
        assert_eq!((large(&n.functions[0], 0), large(&n.functions[0], 1)), (4, 0), "{n}");
        for x in [0u64, 5, 1 << 40, u64::MAX - 3] {
            let run = |m: &Module| interp::run(m, "f", &[x], 100_000).expect("runs").code;
            assert_eq!(run(&m), run(&n), "{x}");
        }
    }

    /// Also when the entry block ends with an `invoke`: the masks go before
    /// its call, as the loop may be reached by unwinding.
    #[test]
    fn the_masks_of_a_loop_go_before_the_call_of_an_invoke() {
        let f = ryvex_ir::parse::function(
            "fn @f(i64) -> i64 personality @p {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 40
  call @g(v0)
  invoke b2, b1
b1:
  v3:ptr = landingpad catch null
  jump b2
b2:
  v4:i64 = phi [b0: v0], [b1: v1], [b2: v5]
  v5:i64 = ctz v4
  br v5, b2, b3
b3:
  ret v5
}
",
        )
        .unwrap();
        let g = expand(&f, false, &|_, _| false).into_owned();
        verify::function(&g).unwrap();
        assert!(g.blocks[0].insts.len() > f.blocks[0].insts.len(), "{g}");
    }

    #[test]
    fn two_shifts_of_a_value_are_a_rotation() {
        let turns = |ty: &str, first: &str, second: &str, both: &str| {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f({ty}, {ty}) -> {ty} {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = param 1\n  \
                 v2:{ty} = iconst 7\n  v3:{ty} = iconst 25\n  v4:{ty} = {first}\n  v5:{ty} = {second}\n  \
                 v6:{ty} = {both}\n  ret v6\n}}\n"
            ))
            .unwrap();
            rotation(&f, Value(6), &f.blocks[0].insts, &f.use_counts(), true).map(|r| (r.value.0, r.by))
        };
        assert_eq!(turns("i32", "shl v0, v2", "lshr v0, v3", "or v4, v5"), Some((0, Turn::Left(7))));
        assert_eq!(turns("i32", "lshr v1, v2", "shl v1, v3", "xor v4, v5"), Some((1, Turn::Left(25))));
        // Of another width, of two values, of the sign, one read twice.
        assert_eq!(turns("i64", "shl v0, v2", "lshr v0, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "lshr v1, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "ashr v0, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "lshr v0, v3", "or v4, v4"), None);
    }

    #[test]
    fn a_rotation_by_a_value() {
        let turns = |left: bool, counts: &str, first: &str, second: &str| {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f(i64, i32) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i32 = param 1\n{counts}  \
                 v5:i64 = {first}\n  v6:i64 = {second}\n  v7:i64 = or v5, v6\n  ret v7\n}}\n"
            ))
            .unwrap();
            rotation(&f, Value(7), &f.blocks[0].insts, &f.use_counts(), left)
                .map(|r| (r.by, r.idle.iter().map(|v| v.0).collect::<Vec<_>>()))
        };
        let by = |count: u32, right: bool| Turn::By { count: Value(count), right };
        let opposite = "  v2:i32 = neg v1\n  v3:i64 = sext v2\n  v4:i64 = zext v1\n";
        let to_left = ("shl v0, v4", "lshr v0, v3");
        assert_eq!(turns(true, opposite, to_left.0, to_left.1), Some((by(1, false), vec![4, 3, 2])));
        assert_eq!(turns(false, opposite, to_left.0, to_left.1), Some((by(2, true), vec![3, 4])));
        assert_eq!(turns(true, opposite, "lshr v0, v4", "shl v0, v3"), Some((by(1, true), vec![4, 3, 2])));
        assert_eq!(turns(false, opposite, "lshr v0, v4", "shl v0, v3"), Some((by(1, true), vec![4, 3, 2])));
        let less =
            |k: u32| format!("  v2:i32 = iconst {k}\n  v3:i32 = sub v2, v1\n  v4:i64 = zext v3\n  v8:i64 = zext v1\n");
        let of = |k| turns(true, &less(k), "shl v0, v8", "lshr v0, v4");
        assert_eq!(of(64), Some((by(1, false), vec![8, 4, 3])));
        assert_eq!(of(32), None);
        // Two counts that say nothing of each other.
        assert_eq!(turns(true, opposite, "shl v0, v4", "lshr v0, v4"), None);
    }

    #[test]
    fn an_i32_whose_readers_take_32_bits_has_a_free_high_half() {
        let f = ryvex_ir::parse::function(
            "fn @f(i64, i32, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i32 = trunc v0
  v4:i32 = add v3, v1
  v5:i32 = iconst 0
  jump b1
b1:
  v6:i32 = phi [b0: v3], [b1: v7]
  v7:i32 = add v6, v4
  v8:i8 = icmp ult v7, v1
  br v8, b1, b2
b2:
  v9:i32 = phi [b1: v2]
  v10:i64 = zext v9
  v11:i64 = sext v6
  v12:i64 = add v10, v11
  ret v12
}
",
        )
        .unwrap();
        let low = low_halves(&f, true);
        let free: Vec<usize> = (0..low.len()).filter(|&v| low[v]).collect();
        // Not the parameter that a phi takes whose reader reads all of it,
        // nor what an operation makes.
        assert_eq!(free, [1, 3, 6]);
    }

    #[test]
    fn what_is_known_of_the_bits() {
        let f = ryvex_ir::parse::function(
            "fn @f(i32, i64) -> i32 {
b0:
  v0:i32 = param 0
  v1:i64 = param 1
  v2:i32 = iconst 7
  v3:i32 = iconst 255
  v4:i32 = lshr v0, v2
  v5:i32 = and v0, v3
  v6:i64 = zext v5
  v7:i32 = shl v5, v2
  v8:i32 = ashr v5, v2
  v9:i32 = ashr v0, v2
  ret v7
}
",
        )
        .unwrap();
        let v = Value;
        assert!([v(4), v(5), v(6), v(7)].iter().all(|&x| not_negative(&f, x)));
        assert!(!not_negative(&f, v(0)) && !not_negative(&f, v(1)));
        // The sign of a number that is not negative is no 1 to copy.
        assert!(fits(&f, v(8), 1) && !fits(&f, v(9), 31));
        assert!(fits(&f, v(6), 8) && !fits(&f, v(6), 7) && fits(&f, v(4), 25) && !fits(&f, v(1), 32));
    }
}
