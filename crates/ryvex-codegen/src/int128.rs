//! Integers of 128 bits in pairs of `i64`, which is how the IR holds them:
//! the operations written with the instructions of the IR, shared by the
//! front-ends that have such integers (`ryvex-llvm` for the `i128` of LLVM,
//! `ryvex-c` for `__int128`), and the functions a module can add for what
//! takes a loop: division and the conversions from and to floats.
//!
//! The operations take a [`Pair`] (its low word and its high word) and
//! emit their instructions through [`Emit`]: additions with their carry,
//! the product of two pairs from the high half of the products of words
//! ([`mulhu`]), shifts by any count of 0 to 127, comparisons from those of
//! the words.
//!
//! The functions of [`Helper`] are built for a name a front-end gives them,
//! local to its module, so that a program needs no library of a compiler
//! (`__divti3`, `__floattidf`...), which Windows does not have:
//!
//! - division: `(a.lo, a.hi, b.lo, b.hi: i64, rem: i32) -> (i64, i64)`, the
//!   quotient or, when `rem` is not 0, the remainder, unsigned or signed
//!   (as C: towards zero, the remainder of the sign of the dividend). Both
//!   trap on a division by zero. When both operands hold in 64 bits, one
//!   division of the IR does it; when the divisor holds in 32 bits, four do
//!   it, on the dividend taken 32 bits at a time; otherwise the quotient is
//!   found bit by bit (128 steps);
//! - `(lo, hi: i64, unsigned: i32) -> f64`, and `-> f32`: rounded once, in
//!   the rounding mode in force. The highest bits of the magnitude, those
//!   below them kept in their last bit, are converted with their sign, which
//!   the modes that round up or down look at, then scaled by a power of two;
//! - `(x: f64, unsigned: i32) -> (i64, i64)`: towards zero, saturating, NaN
//!   giving 0, as Rust's `as` (C leaves the values out of range undefined).

use ryvex_ir::builder::Builder;
use ryvex_ir::{BinOp, CastOp, FCond, Function, ICond, Inst, Linkage, Type, UnOp, Value, Wrap};

/// What emits instructions into the current block of a function.
pub trait Emit {
    fn emit(&mut self, inst: Inst, ty: Option<Type>) -> Value;
    fn type_of(&self, v: Value) -> Type;
}

impl Emit for Builder<'_> {
    fn emit(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        self.push(inst, ty)
    }

    fn type_of(&self, v: Value) -> Type {
        self.ty(v)
    }
}

/// An integer of 128 bits: two `i64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    pub lo: Value,
    pub hi: Value,
}

impl Pair {
    pub fn new(lo: Value, hi: Value) -> Pair {
        Pair { lo, hi }
    }
}

fn konst(e: &mut impl Emit, ty: Type, x: u64) -> Value {
    e.emit(Inst::Iconst(x & ty.mask()), Some(ty))
}

fn bin(e: &mut impl Emit, op: BinOp, a: Value, b: Value) -> Value {
    let t = e.type_of(a);
    e.emit(Inst::Bin(op, a, b, Wrap::NONE), Some(t))
}

/// `a op k` for a constant `k` of the type of `a`.
fn bin_k(e: &mut impl Emit, op: BinOp, a: Value, k: u64) -> Value {
    let t = e.type_of(a);
    let k = konst(e, t, k);
    bin(e, op, a, k)
}

fn icmp(e: &mut impl Emit, c: ICond, a: Value, b: Value) -> Value {
    e.emit(Inst::Icmp(c, a, b), Some(Type::I8))
}

fn select(e: &mut impl Emit, c: Value, a: Value, b: Value) -> Value {
    let t = e.type_of(a);
    e.emit(Inst::Select(c, a, b), Some(t))
}

/// An `i8` of 0 or 1 as an `i64`.
fn wide(e: &mut impl Emit, c: Value) -> Value {
    e.emit(Inst::Cast(CastOp::Zext, c), Some(Type::I64))
}

/// `a & b`, `a | b` or `a ^ b`, word by word.
pub fn bitwise(e: &mut impl Emit, op: BinOp, a: Pair, b: Pair) -> Pair {
    Pair::new(bin(e, op, a.lo, b.lo), bin(e, op, a.hi, b.hi))
}

pub fn add(e: &mut impl Emit, a: Pair, b: Pair) -> Pair {
    let lo = bin(e, BinOp::Add, a.lo, b.lo);
    let c = icmp(e, ICond::Ult, lo, a.lo);
    let c = wide(e, c);
    let hi = bin(e, BinOp::Add, a.hi, b.hi);
    Pair::new(lo, bin(e, BinOp::Add, hi, c))
}

pub fn sub(e: &mut impl Emit, a: Pair, b: Pair) -> Pair {
    let lo = bin(e, BinOp::Sub, a.lo, b.lo);
    let c = icmp(e, ICond::Ult, a.lo, b.lo);
    let c = wide(e, c);
    let hi = bin(e, BinOp::Sub, a.hi, b.hi);
    Pair::new(lo, bin(e, BinOp::Sub, hi, c))
}

/// The product, its low 128 bits.
pub fn mul(e: &mut impl Emit, a: Pair, b: Pair) -> Pair {
    let lo = bin(e, BinOp::Mul, a.lo, b.lo);
    let high = mulhu(e, a.lo, b.lo);
    let c1 = bin(e, BinOp::Mul, a.lo, b.hi);
    let c2 = bin(e, BinOp::Mul, a.hi, b.lo);
    let hi = bin(e, BinOp::Add, high, c1);
    Pair::new(lo, bin(e, BinOp::Add, hi, c2))
}

pub fn neg(e: &mut impl Emit, a: Pair) -> Pair {
    let z = konst(e, Type::I64, 0);
    sub(e, Pair::new(z, z), a)
}

pub fn not(e: &mut impl Emit, a: Pair) -> Pair {
    let lo = e.emit(Inst::Unary(UnOp::Not, a.lo), Some(Type::I64));
    let hi = e.emit(Inst::Unary(UnOp::Not, a.hi), Some(Type::I64));
    Pair::new(lo, hi)
}

/// A shift by the count in the low 7 bits of `n`, an `i64`: `op` is
/// `Shl`, `LShr` or `AShr`.
pub fn shift(e: &mut impl Emit, op: BinOp, a: Pair, n: Value) -> Pair {
    let s = bin_k(e, BinOp::And, n, 127);
    let small = bin_k(e, BinOp::And, s, 63);
    let k = konst(e, Type::I64, 64);
    let big = icmp(e, ICond::Uge, s, k);
    let inv = konst(e, Type::I64, 63);
    let inv = bin(e, BinOp::Sub, inv, small);
    if op == BinOp::Shl {
        let l1 = bin_k(e, BinOp::LShr, a.lo, 1);
        let carry = bin(e, BinOp::LShr, l1, inv);
        let h = bin(e, BinOp::Shl, a.hi, small);
        let hi_small = bin(e, BinOp::Or, h, carry);
        let lo_small = bin(e, BinOp::Shl, a.lo, small);
        let z = konst(e, Type::I64, 0);
        let lo = select(e, big, z, lo_small);
        let hi = select(e, big, lo_small, hi_small);
        return Pair::new(lo, hi);
    }
    let arith = op == BinOp::AShr;
    let h1 = bin_k(e, BinOp::Shl, a.hi, 1);
    let carry = bin(e, BinOp::Shl, h1, inv);
    let l = bin(e, BinOp::LShr, a.lo, small);
    let lo_small = bin(e, BinOp::Or, l, carry);
    let sop = if arith { BinOp::AShr } else { BinOp::LShr };
    let hi_small = bin(e, sop, a.hi, small);
    let fill = if arith { bin_k(e, BinOp::AShr, a.hi, 63) } else { konst(e, Type::I64, 0) };
    let lo = select(e, big, hi_small, lo_small);
    let hi = select(e, big, fill, hi_small);
    Pair::new(lo, hi)
}

/// The high 64 bits of the product of two `i64`, unsigned.
pub fn mulhu(e: &mut impl Emit, a: Value, b: Value) -> Value {
    bin(e, BinOp::UMulH, a, b)
}

/// The same from the products of the halves of the two, for a processor
/// without an instruction for it ([`crate::products`]).
pub(crate) fn mulhu_of_halves(e: &mut impl Emit, a: Value, b: Value) -> Value {
    let m = 0xffff_ffffu64;
    let a0 = bin_k(e, BinOp::And, a, m);
    let a1 = bin_k(e, BinOp::LShr, a, 32);
    let b0 = bin_k(e, BinOp::And, b, m);
    let b1 = bin_k(e, BinOp::LShr, b, 32);
    let p00 = bin(e, BinOp::Mul, a0, b0);
    let p01 = bin(e, BinOp::Mul, a0, b1);
    let p10 = bin(e, BinOp::Mul, a1, b0);
    let p11 = bin(e, BinOp::Mul, a1, b1);
    let c = bin_k(e, BinOp::LShr, p00, 32);
    let l01 = bin_k(e, BinOp::And, p01, m);
    let l10 = bin_k(e, BinOp::And, p10, m);
    let mid = bin(e, BinOp::Add, c, l01);
    let mid = bin(e, BinOp::Add, mid, l10);
    let h01 = bin_k(e, BinOp::LShr, p01, 32);
    let h10 = bin_k(e, BinOp::LShr, p10, 32);
    let hm = bin_k(e, BinOp::LShr, mid, 32);
    let r = bin(e, BinOp::Add, p11, h01);
    let r = bin(e, BinOp::Add, r, h10);
    bin(e, BinOp::Add, r, hm)
}

/// A comparison of two pairs, an `i8` of 0 or 1.
pub fn cmp(e: &mut impl Emit, cond: ICond, a: Pair, b: Pair) -> Value {
    let el = icmp(e, ICond::Eq, a.lo, b.lo);
    let eh = icmp(e, ICond::Eq, a.hi, b.hi);
    let eq = bin(e, BinOp::And, el, eh);
    let (hi_c, lo_c) = match cond {
        ICond::Eq => return eq,
        ICond::Ne => return bin_k(e, BinOp::Xor, eq, 1),
        ICond::Ult => (ICond::Ult, ICond::Ult),
        ICond::Ule => (ICond::Ult, ICond::Ule),
        ICond::Ugt => (ICond::Ugt, ICond::Ugt),
        ICond::Uge => (ICond::Ugt, ICond::Uge),
        ICond::Slt => (ICond::Slt, ICond::Ult),
        ICond::Sle => (ICond::Slt, ICond::Ule),
        ICond::Sgt => (ICond::Sgt, ICond::Ugt),
        ICond::Sge => (ICond::Sgt, ICond::Uge),
    };
    let h = icmp(e, hi_c, a.hi, b.hi);
    let l = icmp(e, lo_c, a.lo, b.lo);
    let l = bin(e, BinOp::And, eh, l);
    bin(e, BinOp::Or, h, l)
}

/// Whether a pair is not zero, an `i8`.
pub fn nonzero(e: &mut impl Emit, a: Pair) -> Value {
    let o = bin(e, BinOp::Or, a.lo, a.hi);
    let z = konst(e, Type::I64, 0);
    icmp(e, ICond::Ne, o, z)
}

/// An `i64` extended to 128 bits.
pub fn extend(e: &mut impl Emit, v: Value, signed: bool) -> Pair {
    let hi = if signed { bin_k(e, BinOp::AShr, v, 63) } else { konst(e, Type::I64, 0) };
    Pair::new(v, hi)
}

/// A pair given by its value.
pub fn constant(e: &mut impl Emit, v: u128) -> Pair {
    Pair::new(konst(e, Type::I64, v as u64), konst(e, Type::I64, (v >> 64) as u64))
}

/// A function a module adds for its integers of 128 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Helper {
    UDivMod,
    SDivMod,
    ToF64,
    ToF32,
    FromF64,
}

impl Helper {
    pub const ALL: [Helper; 5] = [Helper::UDivMod, Helper::SDivMod, Helper::ToF64, Helper::ToF32, Helper::FromF64];

    /// The helpers this one calls.
    pub fn calls(self) -> &'static [Helper] {
        match self {
            Helper::SDivMod => &[Helper::UDivMod],
            _ => &[],
        }
    }

    /// Whether it computes with floats: in a program that reads their
    /// environment, it is to be compiled as the functions that do
    /// ([`Function::strict_float`]).
    pub fn has_floats(self) -> bool {
        matches!(self, Helper::ToF64 | Helper::ToF32 | Helper::FromF64)
    }

    /// The function, local, under the name `name`; `name_of` names the
    /// helpers it calls.
    pub fn function(self, name: &str, name_of: impl Fn(Helper) -> String) -> Function {
        let (params, ret, extra) = match self {
            Helper::UDivMod | Helper::SDivMod => {
                (vec![Type::I64, Type::I64, Type::I64, Type::I64, Type::I32], Type::I64, vec![Type::I64])
            }
            Helper::ToF64 => (vec![Type::I64, Type::I64, Type::I32], Type::F64, vec![]),
            Helper::ToF32 => (vec![Type::I64, Type::I64, Type::I32], Type::F32, vec![]),
            Helper::FromF64 => (vec![Type::F64, Type::I32], Type::I64, vec![Type::I64]),
        };
        let mut f = Function::new(name, params, Some(ret));
        f.extra_rets = extra;
        f.linkage = Linkage::Local;
        let mut b = Builder::new(&mut f);
        match self {
            Helper::UDivMod => udivmod(&mut b),
            Helper::SDivMod => sdivmod(&mut b, &name_of(Helper::UDivMod)),
            Helper::ToF64 => to_float(&mut b, Type::F64),
            Helper::ToF32 => to_float(&mut b, Type::F32),
            Helper::FromF64 => from_f64(&mut b),
        }
        f
    }
}

/// Returns a pair: the low word, and the high one as the extra result.
fn ret_pair(b: &mut Builder, p: Pair) {
    b.push(Inst::RetExtra(1, p.hi), None);
    b.ret(Some(p.lo));
}

/// A pair kept in a slot of 16 bytes, low word first, across the blocks of
/// a loop.
fn load_pair(b: &mut Builder, slot: Value) -> Pair {
    Pair::new(b.load(Type::I64, slot, 0), b.load(Type::I64, slot, 8))
}

fn store_pair(b: &mut Builder, p: Pair, slot: Value) {
    b.store(p.lo, slot, 0);
    b.store(p.hi, slot, 8);
}

fn udivmod(b: &mut Builder) {
    let p = b.params();
    let (a, d, rem) = (Pair::new(p[0], p[1]), Pair::new(p[2], p[3]), p[4]);
    let z32 = b.iconst(Type::I32, 0);
    let rem = b.icmp(ICond::Ne, rem, z32);
    let z = b.iconst(Type::I64, 0);
    let (trap, nonzero_d) = (b.new_block(), b.new_block());
    let dz = nonzero(b, d);
    b.br(dz, nonzero_d, trap);
    b.switch_to(trap);
    b.term(ryvex_ir::Term::Trap);
    // Both in 64 bits: one division.
    b.switch_to(nonzero_d);
    let (small, not_small) = (b.new_block(), b.new_block());
    let highs = b.bin(BinOp::Or, a.hi, d.hi);
    let both = b.icmp(ICond::Eq, highs, z);
    b.br(both, small, not_small);
    b.switch_to(small);
    let q = b.bin(BinOp::UDiv, a.lo, d.lo);
    let r = b.bin(BinOp::URem, a.lo, d.lo);
    let lo = b.select(rem, r, q);
    ret_pair(b, Pair::new(lo, z));
    // A divisor of 32 bits: the dividend 32 bits at a time, each step's
    // remainder and the next 32 bits holding in 64.
    b.switch_to(not_small);
    let (digits, long) = (b.new_block(), b.new_block());
    let m32 = b.iconst(Type::I64, 0xffff_ffff);
    let d_hi0 = b.icmp(ICond::Eq, d.hi, z);
    let d_32 = b.icmp(ICond::Ule, d.lo, m32);
    let short = b.bin(BinOp::And, d_hi0, d_32);
    b.br(short, digits, long);
    b.switch_to(digits);
    let k32 = b.iconst(Type::I64, 32);
    let parts = [b.bin(BinOp::LShr, a.hi, k32), b.bin(BinOp::And, a.hi, m32), b.bin(BinOp::LShr, a.lo, k32)];
    let last = b.bin(BinOp::And, a.lo, m32);
    let mut r = z;
    let mut qs = vec![];
    for digit in parts.into_iter().chain([last]) {
        let up = b.bin(BinOp::Shl, r, k32);
        let x = b.bin(BinOp::Or, up, digit);
        qs.push(b.bin(BinOp::UDiv, x, d.lo));
        r = b.bin(BinOp::URem, x, d.lo);
    }
    let q3 = b.bin(BinOp::Shl, qs[0], k32);
    let qhi = b.bin(BinOp::Or, q3, qs[1]);
    let q1 = b.bin(BinOp::Shl, qs[2], k32);
    let qlo = b.bin(BinOp::Or, q1, qs[3]);
    let lo = b.select(rem, r, qlo);
    let hi = b.select(rem, z, qhi);
    ret_pair(b, Pair::new(lo, hi));
    // Bit by bit: the remainder takes the next bit of the dividend, and
    // gives the divisor back when it holds it.
    b.switch_to(long);
    let (head, done) = (b.new_block(), b.new_block());
    let (n, q, r) = (b.slot(16, 8), b.slot(16, 8), b.slot(16, 8));
    let count = b.slot(8, 8);
    store_pair(b, a, n);
    store_pair(b, Pair::new(z, z), q);
    store_pair(b, Pair::new(z, z), r);
    let k128 = b.iconst(Type::I64, 128);
    b.store(k128, count, 0);
    b.jump(head);
    b.switch_to(head);
    let (one, k63) = (b.iconst(Type::I64, 1), b.iconst(Type::I64, 63));
    let nv = load_pair(b, n);
    let rv = load_pair(b, r);
    let qv = load_pair(b, q);
    let top = b.bin(BinOp::LShr, nv.hi, k63);
    // A remainder of 128 bits that loses its highest bit holds the divisor.
    let lost = b.bin(BinOp::LShr, rv.hi, k63);
    let lost = b.icmp(ICond::Ne, lost, z);
    let shifted = |b: &mut Builder, p: Pair, bit: Value| {
        let carry = b.bin(BinOp::LShr, p.lo, k63);
        let hi = b.bin(BinOp::Shl, p.hi, one);
        let hi = b.bin(BinOp::Or, hi, carry);
        let lo = b.bin(BinOp::Shl, p.lo, one);
        Pair::new(b.bin(BinOp::Or, lo, bit), hi)
    };
    let rv = shifted(b, rv, top);
    let nv = shifted(b, nv, z);
    let fits = cmp(b, ICond::Uge, rv, d);
    let fits = b.bin(BinOp::Or, fits, lost);
    let less = sub(b, rv, d);
    let rv = Pair::new(b.select(fits, less.lo, rv.lo), b.select(fits, less.hi, rv.hi));
    let bit = wide(b, fits);
    let qv = shifted(b, qv, bit);
    store_pair(b, nv, n);
    store_pair(b, rv, r);
    store_pair(b, qv, q);
    let c = b.load(Type::I64, count, 0);
    let c = b.bin(BinOp::Sub, c, one);
    b.store(c, count, 0);
    let more = b.icmp(ICond::Ne, c, z);
    b.br(more, head, done);
    b.switch_to(done);
    let (rv, qv) = (load_pair(b, r), load_pair(b, q));
    let out = Pair::new(b.select(rem, rv.lo, qv.lo), b.select(rem, rv.hi, qv.hi));
    ret_pair(b, out);
}

/// The magnitude of a signed pair, and whether it was negative.
fn magnitude(b: &mut Builder, a: Pair) -> (Pair, Value) {
    let z = b.iconst(Type::I64, 0);
    let negative = b.icmp(ICond::Slt, a.hi, z);
    let n = neg(b, a);
    (Pair::new(b.select(negative, n.lo, a.lo), b.select(negative, n.hi, a.hi)), negative)
}

fn sdivmod(b: &mut Builder, unsigned: &str) {
    let p = b.params();
    let (a, d, rem) = (Pair::new(p[0], p[1]), Pair::new(p[2], p[3]), p[4]);
    let (ma, na) = magnitude(b, a);
    let (md, nd) = magnitude(b, d);
    let r = b.push(Inst::Call(unsigned.into(), vec![ma.lo, ma.hi, md.lo, md.hi, rem], false), Some(Type::I64));
    let rh = b.push(Inst::Result(r, 1), Some(Type::I64));
    let out = Pair::new(r, rh);
    // The quotient is negative when the signs differ, the remainder when
    // the dividend is.
    let z32 = b.iconst(Type::I32, 0);
    let is_rem = b.icmp(ICond::Ne, rem, z32);
    let differ = b.bin(BinOp::Xor, na, nd);
    let negative = b.select(is_rem, na, differ);
    let n = neg(b, out);
    let out = Pair::new(b.select(negative, n.lo, out.lo), b.select(negative, n.hi, out.hi));
    ret_pair(b, out);
}

/// The number of bits of an `i64` that is not 0, up to its highest set one.
fn bit_length(b: &mut Builder, x: Value) -> Value {
    let z = b.iconst(Type::I64, 0);
    let mut x = x;
    let mut n = b.iconst(Type::I64, 1);
    for s in [32u64, 16, 8, 4, 2, 1] {
        let k = b.iconst(Type::I64, s as i64);
        let t = b.bin(BinOp::LShr, x, k);
        let c = b.icmp(ICond::Ne, t, z);
        x = b.select(c, t, x);
        let add = b.select(c, k, z);
        n = b.bin(BinOp::Add, n, add);
    }
    n
}

fn to_float(b: &mut Builder, t: Type) {
    let p = b.params();
    let (a, unsigned) = (Pair::new(p[0], p[1]), p[2]);
    let z = b.iconst(Type::I64, 0);
    let z32 = b.iconst(Type::I32, 0);
    let signed = b.icmp(ICond::Eq, unsigned, z32);
    let below = b.icmp(ICond::Slt, a.hi, z);
    let negative = b.bin(BinOp::And, signed, below);
    let n = neg(b, a);
    let m = Pair::new(b.select(negative, n.lo, a.lo), b.select(negative, n.hi, a.hi));
    let (small, large, done) = (b.new_block(), b.new_block(), b.new_block());
    let out = b.slot(8, 8);
    let k63 = b.iconst(Type::I64, 63);
    let above = b.bin(BinOp::LShr, m.lo, k63);
    let above = b.bin(BinOp::Or, above, m.hi);
    let fits = b.icmp(ICond::Eq, above, z);
    b.br(fits, small, large);
    // A magnitude of 63 bits: the low word is the number.
    b.switch_to(small);
    let f = b.cast(CastOp::SIToF, a.lo, t);
    b.store(f, out, 0);
    b.jump(done);
    // At most 64 bits, those below kept in the last one (so that it rounds
    // once, as the whole would), then 63 the same way, which hold with
    // their sign: the conversion rounds the number, not its magnitude. Then
    // times 2 to the bits shifted out, which is exact.
    b.switch_to(large);
    let sh = bit_length(b, m.hi);
    let top = shift(b, BinOp::LShr, m, sh);
    let k64 = b.iconst(Type::I64, 64);
    let back = b.bin(BinOp::Sub, k64, sh);
    let out_bits = b.bin(BinOp::Shl, m.lo, back);
    let sticky = b.icmp(ICond::Ne, out_bits, z);
    let sticky = wide(b, sticky);
    let v = b.bin(BinOp::Or, top.lo, sticky);
    let one = b.iconst(Type::I64, 1);
    let last = b.bin(BinOp::And, v, one);
    let v = b.bin(BinOp::LShr, v, one);
    let v = b.bin(BinOp::Or, v, last);
    let nv = b.bin(BinOp::Sub, z, v);
    let v = b.select(negative, nv, v);
    let f = b.cast(CastOp::SIToF, v, t);
    let (bias, at, it) = if t == Type::F64 { (1023, 52, Type::I64) } else { (127, 23, Type::I32) };
    let e = if it == Type::I64 { sh } else { b.cast(CastOp::Trunc, sh, it) };
    let k = b.iconst(it, bias + 1);
    let e = b.bin(BinOp::Add, e, k);
    let k = b.iconst(it, at);
    let e = b.bin(BinOp::Shl, e, k);
    let scale = b.cast(CastOp::Bitcast, e, t);
    let f = b.bin(BinOp::FMul, f, scale);
    b.store(f, out, 0);
    b.jump(done);
    b.switch_to(done);
    let r = b.load(t, out, 0);
    b.ret(Some(r));
}

fn from_f64(b: &mut Builder) {
    let p = b.params();
    let (x, unsigned) = (p[0], p[1]);
    let z = b.iconst(Type::I64, 0);
    let z32 = b.iconst(Type::I32, 0);
    let is_unsigned = b.icmp(ICond::Ne, unsigned, z32);
    let bits = b.cast(CastOp::Bitcast, x, Type::I64);
    let negative = b.icmp(ICond::Slt, bits, z);
    let mask = b.iconst(Type::I64, i64::MAX);
    let abs_bits = b.bin(BinOp::And, bits, mask);
    let a = b.cast(CastOp::Bitcast, abs_bits, Type::F64);
    let nan = b.fcmp(FCond::Ne, x, x);
    let all = b.iconst(Type::I64, -1);
    let max_hi_signed = b.iconst(Type::I64, i64::MAX);
    let (small, large, done, nan_b, check) =
        (b.new_block(), b.new_block(), b.new_block(), b.new_block(), b.new_block());
    let out = b.slot(16, 8);
    b.br(nan, nan_b, check);
    b.switch_to(nan_b);
    ret_pair(b, Pair::new(z, z));
    b.switch_to(check);
    let two63 = b.fconst(Type::F64, 9_223_372_036_854_775_808.0);
    let fits = b.fcmp(FCond::Lt, a, two63);
    b.br(fits, small, large);
    // Below 2^63: one conversion.
    b.switch_to(small);
    let m = b.cast(CastOp::FToSI, a, Type::I64);
    store_pair(b, Pair::new(m, z), out);
    b.jump(done);
    // At least 2^63: the 53 bits of the mantissa shifted to their place,
    // or the largest magnitude when it does not hold.
    b.switch_to(large);
    let k52 = b.iconst(Type::I64, 52);
    let e = b.bin(BinOp::LShr, abs_bits, k52);
    let k = b.iconst(Type::I64, 1075);
    let up = b.bin(BinOp::Sub, e, k);
    let frac = b.iconst(Type::I64, (1i64 << 52) - 1);
    let mant = b.bin(BinOp::And, abs_bits, frac);
    let implicit = b.iconst(Type::I64, 1i64 << 52);
    let mant = b.bin(BinOp::Or, mant, implicit);
    let m = shift(b, BinOp::Shl, Pair::new(mant, z), up);
    // 2^128 and more for an unsigned result, 2^127 for a signed one.
    let k127 = b.iconst(Type::I64, 1023 + 127);
    let k128 = b.iconst(Type::I64, 1023 + 128);
    let limit = b.select(is_unsigned, k128, k127);
    let over = b.icmp(ICond::Uge, e, limit);
    let max_hi = b.select(is_unsigned, all, max_hi_signed);
    let lo = b.select(over, all, m.lo);
    let hi = b.select(over, max_hi, m.hi);
    store_pair(b, Pair::new(lo, hi), out);
    b.jump(done);
    // The sign: an unsigned result of a negative number is 0; a signed
    // one is negated, the largest magnitude becoming the least value.
    b.switch_to(done);
    let m = load_pair(b, out);
    let n = neg(b, m);
    let min_hi = b.iconst(Type::I64, i64::MIN);
    let at_max = b.icmp(ICond::Eq, m.hi, max_hi_signed);
    let all_lo = b.icmp(ICond::Eq, m.lo, all);
    let saturated = b.bin(BinOp::And, at_max, all_lo);
    let n = Pair::new(b.select(saturated, z, n.lo), b.select(saturated, min_hi, n.hi));
    let signed_neg = Pair::new(b.select(negative, n.lo, m.lo), b.select(negative, n.hi, m.hi));
    let unsigned_neg = Pair::new(b.select(negative, z, m.lo), b.select(negative, z, m.hi));
    let r = Pair::new(
        b.select(is_unsigned, unsigned_neg.lo, signed_neg.lo),
        b.select(is_unsigned, unsigned_neg.hi, signed_neg.hi),
    );
    ret_pair(b, r);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, interp};

    fn name(h: Helper) -> String {
        format!("t.{h:?}")
    }

    /// The helpers, and functions that give one word of a pair result each:
    /// `@lo.NAME` and `@hi.NAME`, with the arguments of the helper.
    fn module() -> Module {
        let mut m = Module::default();
        for h in Helper::ALL {
            m.functions.push(h.function(&name(h), name));
            let f = &m.functions.last().unwrap();
            if f.extra_rets.is_empty() {
                continue;
            }
            let params = f.params.clone();
            for word in [0, 1] {
                let mut g =
                    Function::new(format!("{}.{}", ["lo", "hi"][word], name(h)), params.clone(), Some(Type::I64));
                let mut b = Builder::new(&mut g);
                let args = b.params();
                let r = b.push(Inst::Call(name(h), args, false), Some(Type::I64));
                let hi = b.push(Inst::Result(r, 1), Some(Type::I64));
                b.ret(Some(if word == 0 { r } else { hi }));
                m.functions.push(g);
            }
        }
        ryvex_ir::verify::module(&m).unwrap();
        m
    }

    fn run(m: &Module, name: &str, args: &[u64]) -> u64 {
        interp::run(m, name, args, 10_000_000).unwrap().code as u64
    }

    fn pair_of(m: &Module, h: Helper, args: &[u64]) -> u128 {
        let lo = run(m, &format!("lo.{}", name(h)), args);
        let hi = run(m, &format!("hi.{}", name(h)), args);
        (lo as u128) | ((hi as u128) << 64)
    }

    fn values() -> Vec<u128> {
        let mut v: Vec<u128> = vec![0, 1, 2, 3, 7, 10, 1 << 32, (1 << 32) - 1, (1 << 64) - 1, 1 << 64, (1 << 64) + 1];
        v.extend([u128::MAX, u128::MAX - 1, 1 << 127, (1 << 127) - 1, (1 << 127) + 1, 1 << 53, (1 << 53) + 1]);
        v.extend([(1 << 100) + (1 << 47) + 1, 0x1234_5678_9abc_def0_0fed_cba9_8765_4321, 1 << 24, (1 << 89) - 1]);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..300 {
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let x = ((next() as u128) << 64) | next() as u128;
            let s = next() % 128;
            v.push(x);
            v.push(x >> s);
            v.push((x >> s).wrapping_neg());
        }
        v
    }

    #[test]
    fn they_divide() {
        let m = module();
        let v = values();
        for (i, &a) in v.iter().enumerate() {
            for j in [i * 7 + 3, i * 13 + 1, i + 5] {
                let d = v[j % v.len()] >> (j % 120);
                if d == 0 {
                    continue;
                }
                let args = |rem: u64| [a as u64, (a >> 64) as u64, d as u64, (d >> 64) as u64, rem];
                assert_eq!(pair_of(&m, Helper::UDivMod, &args(0)), a / d, "{a} / {d}");
                assert_eq!(pair_of(&m, Helper::UDivMod, &args(1)), a % d, "{a} % {d}");
                let (sa, sd) = (a as i128, d as i128);
                if sd == -1 && sa == i128::MIN {
                    continue;
                }
                assert_eq!(pair_of(&m, Helper::SDivMod, &args(0)) as i128, sa / sd, "{sa} / {sd}");
                assert_eq!(pair_of(&m, Helper::SDivMod, &args(1)) as i128, sa % sd, "{sa} % {sd}");
            }
        }
    }

    #[test]
    fn they_convert_to_floats() {
        let m = module();
        // The interpreter returns the bits of a float.
        let near = [(1u128 << 64) + (1 << 11), (1u128 << 64) + (1 << 11) + 1, (1u128 << 90) + (3 << 37)];
        for x in values().into_iter().chain(near) {
            let args = |u: u64| [x as u64, (x >> 64) as u64, u];
            assert_eq!(run(&m, &name(Helper::ToF64), &args(1)), (x as f64).to_bits(), "{x} as f64");
            assert_eq!(run(&m, &name(Helper::ToF64), &args(0)), (x as i128 as f64).to_bits(), "{x} as i128 as f64");
            assert_eq!(run(&m, &name(Helper::ToF32), &args(1)) as u32, (x as f32).to_bits(), "{x} as f32");
            let want = (x as i128 as f32).to_bits();
            assert_eq!(run(&m, &name(Helper::ToF32), &args(0)) as u32, want, "{x} as i128 as f32");
        }
    }

    #[test]
    fn they_convert_from_floats() {
        let m = module();
        let mut xs: Vec<f64> = vec![0.0, -0.0, 0.5, -0.5, 1.0, -1.0, 1e300, -1e300, f64::NAN, f64::INFINITY];
        xs.extend([f64::NEG_INFINITY, 2f64.powi(63), -(2f64.powi(63)), 2f64.powi(64), 2f64.powi(127)]);
        xs.extend([-(2f64.powi(127)), 2f64.powi(128), 2f64.powi(127) * 1.5, -(2f64.powi(126) * 1.75), 1e38]);
        for x in values() {
            xs.push(x as f64);
            xs.push(-(x as f64) * 0.37);
        }
        for x in xs {
            let unsigned = pair_of(&m, Helper::FromF64, &[x.to_bits(), 1]);
            assert_eq!(unsigned, x as u128, "{x} as u128");
            let signed = pair_of(&m, Helper::FromF64, &[x.to_bits(), 0]) as i128;
            assert_eq!(signed, x as i128, "{x} as i128");
        }
    }
}
