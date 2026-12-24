//! The operations on the bits of an integer ([`UnOp::Ctz`], [`UnOp::Clz`],
//! [`UnOp::Bswap`]) that a backend has no instruction for, written with the
//! shifts, masks and additions that every backend has (see [`expand`]).

use ryvex_ir::analysis::{Cfg, DomTree, loops};
use ryvex_ir::{BinOp, CastOp, Function, ICond, Inst, Type, UnOp, Value, Wrap};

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
/// computed once, at the end of the entry block.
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
    g.blocks[0].insts.extend(masks);
    std::borrow::Cow::Owned(g)
}

/// The rotations of integers of 32 and 64 bits by a constant: `x << k | x >>
/// (bits - k)` of one value, whose two shifts are read there alone.
pub struct Rotation {
    pub value: Value,
    /// To the left, from 1 to the width less 1.
    pub left: u8,
    pub shifts: [Value; 2],
}

/// What a backend with an instruction for it makes of `v`, one of the
/// instructions `insts` of a block with the two shifts (`uses`: how many
/// times each value is read).
pub fn rotation(f: &Function, v: Value, insts: &[Value], uses: &[u32]) -> Option<Rotation> {
    let Inst::Bin(BinOp::Or | BinOp::Xor, p, q, _) = *f.inst(v) else { return None };
    let bits = match f.ty(v) {
        Some(Type::I32) => 32,
        Some(Type::I64) => 64,
        _ => return None,
    };
    // Which way, of what, by how many bits.
    let shift = |s: Value| {
        let Inst::Bin(op @ (BinOp::Shl | BinOp::LShr), x, k, _) = *f.inst(s) else { return None };
        let Inst::Iconst(k) = *f.inst(k) else { return None };
        (uses[s.index()] == 1).then_some((op, x, k))
    };
    let (p_shift, q_shift) = (shift(p)?, shift(q)?);
    let (left, right) = if p_shift.0 == BinOp::Shl { (p_shift, q_shift) } else { (q_shift, p_shift) };
    let turns = left.0 == BinOp::Shl
        && right.0 == BinOp::LShr
        && left.1 == right.1
        && (1..bits).contains(&left.2)
        && right.2 == bits - left.2;
    (turns && insts.contains(&p) && insts.contains(&q)).then_some(Rotation {
        value: left.1,
        left: left.2 as u8,
        shifts: [p, q],
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, Term, interp, verify};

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
                let ways: [(bool, &dyn Fn(UnOp, Type) -> bool); 5] = [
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

    #[test]
    fn two_shifts_of_a_value_are_a_rotation() {
        let turns = |ty: &str, first: &str, second: &str, both: &str| {
            let f = ryvex_ir::parse::function(&format!(
                "fn @f({ty}, {ty}) -> {ty} {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = param 1\n  \
                 v2:{ty} = iconst 7\n  v3:{ty} = iconst 25\n  v4:{ty} = {first}\n  v5:{ty} = {second}\n  \
                 v6:{ty} = {both}\n  ret v6\n}}\n"
            ))
            .unwrap();
            rotation(&f, Value(6), &f.blocks[0].insts, &f.use_counts()).map(|r| (r.value.0, r.left))
        };
        assert_eq!(turns("i32", "shl v0, v2", "lshr v0, v3", "or v4, v5"), Some((0, 7)));
        assert_eq!(turns("i32", "lshr v1, v2", "shl v1, v3", "xor v4, v5"), Some((1, 25)));
        // Of another width, of two values, of the sign, one read twice.
        assert_eq!(turns("i64", "shl v0, v2", "lshr v0, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "lshr v1, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "ashr v0, v3", "or v4, v5"), None);
        assert_eq!(turns("i32", "shl v0, v2", "lshr v0, v3", "or v4, v4"), None);
    }
}
