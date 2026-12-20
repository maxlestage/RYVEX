//! The functions of floats of the run-time ABI of ARM, written in the IR
//! with integers alone, for the code of a processor without VFP (see
//! [`crate::soft`]) linked without libgcc or compiler-rt: those clang and
//! RYVEX call there (`__aeabi_dadd`, `__aeabi_fmul`, `__aeabi_dcmplt`,
//! `__aeabi_i2d`, `__aeabi_d2iz`, `__aeabi_f2d`...), and `__clzsi2` and
//! `__clzdi2`, which clang calls for `__builtin_clz` on ARMv4T. They follow
//! the base standard of the AAPCS: a float as the integer of its bits.
//!
//! The arithmetic is that of IEEE 754 in the default mode, as the
//! algorithms of Berkeley SoftFloat 3 have it: each result rounded once,
//! to the nearest, ties to even, subnormal numbers kept. A significand is
//! computed in 64 bits, its leading bit at bit 62 when the result is
//! packed, 10 bits below the last of an `f64` to round with (39 for an
//! `f32`, the lowest of them set when bits shifted out were not all
//! zeros). The product of two significands is taken in 128 bits, from
//! four products of 32 bits; the quotient bit by bit, 63 of them.
//!
//! An `f32` operation is computed in `f64` and rounded to `f32`: the sum,
//! the difference, the product and the quotient of two `f32` are exact or
//! rounded to the nearest `f64` first, and with 53 bits for 24 that first
//! rounding never changes the second (the `f32` result is that of a single
//! rounding). A NaN operand gives itself, quiet; an invalid operation
//! (`inf - inf`, `0 * inf`, `0 / 0`) the default NaN of ARM, positive. A
//! conversion to an integer truncates towards zero, saturates, and gives 0
//! for a NaN, as VFP does.

use ryvex_ir::builder::Builder;
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Linkage, Type, Value};

/// A format of IEEE 754: the bits of its exponent and of its fraction.
#[derive(Clone, Copy)]
struct Format {
    exp_bits: u32,
    frac_bits: u32,
}

const F64: Format = Format { exp_bits: 11, frac_bits: 52 };
const F32: Format = Format { exp_bits: 8, frac_bits: 23 };

impl Format {
    fn bias(self) -> i64 {
        (1 << (self.exp_bits - 1)) - 1
    }

    /// The bits of an infinity of the format, without the sign.
    fn inf(self) -> u64 {
        ((1 << self.exp_bits) - 1) << self.frac_bits
    }

    /// The type of the bits of a value of the format.
    fn ty(self) -> Type {
        if self.frac_bits == 52 { Type::I64 } else { Type::I32 }
    }

    /// The function that rounds and packs a result of the format.
    fn pack(self) -> &'static str {
        if self.frac_bits == 52 { PACK_D } else { PACK_F }
    }
}

const PACK_D: &str = "__ryvex_soft_pack_d";
const PACK_F: &str = "__ryvex_soft_pack_f";
const CLZ64: &str = "__ryvex_soft_clz64";
const CMP_D: &str = "__ryvex_soft_cmp_d";
const U2D: &str = "__ryvex_soft_u2d";
const U2F: &str = "__ryvex_soft_u2f";
const D2I: &str = "__ryvex_soft_d2i";

/// The sign bit of an `f64`, its quiet bit, its default NaN.
const SIGN: u64 = 1 << 63;
const QUIET: u64 = 1 << 51;
const DEFAULT_NAN: u64 = 0x7ff8_0000_0000_0000;
const FRAC: u64 = (1 << 52) - 1;
const HIDDEN: u64 = 1 << 52;

/// The instructions of a function being written, on 64-bit integers
/// unless said.
struct G<'f> {
    b: Builder<'f>,
}

impl<'f> G<'f> {
    fn new(f: &'f mut Function) -> G<'f> {
        G { b: Builder::new(f) }
    }

    fn params(&self) -> Vec<Value> {
        self.b.params()
    }

    fn k(&mut self, x: u64) -> Value {
        self.b.iconst(Type::I64, x as i64)
    }

    fn k32(&mut self, x: u32) -> Value {
        self.b.iconst(Type::I32, x as i64)
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.b.bin(op, a, b)
    }

    fn add(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Add, a, b)
    }

    fn sub(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Sub, a, b)
    }

    fn and(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::And, a, b)
    }

    fn or(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Or, a, b)
    }

    fn xor(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Xor, a, b)
    }

    fn mul(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Mul, a, b)
    }

    fn shl(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Shl, a, b)
    }

    fn lshr(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::LShr, a, b)
    }

    fn xork(&mut self, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.xor(a, k)
    }

    fn andk(&mut self, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.and(a, k)
    }

    fn ork(&mut self, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.or(a, k)
    }

    fn addk(&mut self, a: Value, k: i64) -> Value {
        let k = self.k(k as u64);
        self.add(a, k)
    }

    fn shlk(&mut self, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.shl(a, k)
    }

    fn lshrk(&mut self, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.lshr(a, k)
    }

    fn cmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.b.icmp(c, a, b)
    }

    fn cmpk(&mut self, c: ICond, a: Value, k: u64) -> Value {
        let k = self.k(k);
        self.cmp(c, a, k)
    }

    fn sel(&mut self, c: Value, a: Value, b: Value) -> Value {
        self.b.select(c, a, b)
    }

    fn selk(&mut self, c: Value, a: u64, b: u64) -> Value {
        let (a, b) = (self.k(a), self.k(b));
        self.sel(c, a, b)
    }

    /// 1 or 0, an `i64`, of a condition.
    fn bit(&mut self, c: Value) -> Value {
        self.b.cast(CastOp::Zext, c, Type::I64)
    }

    fn cast(&mut self, op: CastOp, a: Value, ty: Type) -> Value {
        self.b.cast(op, a, ty)
    }

    fn call(&mut self, name: &str, args: Vec<Value>, ret: Type) -> Value {
        self.b.call(name, args, Some(ret))
    }

    fn ret(&mut self, v: Value) {
        self.b.ret(Some(v))
    }

    /// Returns `v` when `c` holds, else goes on.
    fn ret_if(&mut self, c: Value, v: Value) {
        let (then, next) = (self.b.new_block(), self.b.new_block());
        self.b.br(c, then, next);
        self.b.switch_to(then);
        self.b.ret(Some(v));
        self.b.switch_to(next);
    }

    /// `x` shifted right by `dist` (0 or more), its lowest bit set when a
    /// bit shifted out was set (`softfloat_shiftRightJam64`).
    fn jam(&mut self, x: Value, dist: Value) -> Value {
        let small = self.cmpk(ICond::Ult, dist, 63);
        let d = self.andk(dist, 63);
        let shifted = self.lshr(x, d);
        let one = self.k(1);
        let low = self.shl(one, d);
        let mask = self.addk(low, -1);
        let out = self.and(x, mask);
        let lost = self.cmpk(ICond::Ne, out, 0);
        let lost = self.bit(lost);
        let near = self.or(shifted, lost);
        let any = self.cmpk(ICond::Ne, x, 0);
        let far = self.bit(any);
        self.sel(small, near, far)
    }

    fn clz(&mut self, x: Value) -> Value {
        self.call(CLZ64, vec![x], Type::I64)
    }

    /// The parts of an `f64`: its sign (0 or 1), its exponent field, its
    /// fraction.
    fn unpack(&mut self, a: Value) -> (Value, Value, Value) {
        let s = self.lshrk(a, 63);
        let e = self.lshrk(a, 52);
        let e = self.andk(e, 0x7ff);
        let f = self.andk(a, FRAC);
        (s, e, f)
    }

    /// The significand of a finite nonzero `f64`, its leading bit at 52,
    /// and its exponent: those of a subnormal number shifted up, its
    /// exponent below 1 (`softfloat_normSubnormalF64Sig`).
    fn normalized(&mut self, e: Value, f: Value) -> (Value, Value) {
        let sub = self.cmpk(ICond::Eq, e, 0);
        let lz = self.clz(f);
        let shift = self.addk(lz, -11);
        let shift = self.andk(shift, 63);
        let up = self.shl(f, shift);
        let one = self.k(1);
        let low = self.sub(one, shift);
        let normal = self.ork(f, HIDDEN);
        let sig = self.sel(sub, up, normal);
        let exp = self.sel(sub, low, e);
        (sig, exp)
    }
}

/// A function of the runtime, exported or local to the module.
fn function(name: &str, params: Vec<Type>, ret: Type, export: bool, body: impl FnOnce(&mut G)) -> Function {
    let mut f = Function::new(name, params, Some(ret));
    f.linkage = if export { Linkage::Export } else { Linkage::Local };
    body(&mut G::new(&mut f));
    f
}

/// `pack(sign, exp, sig) -> bits`: the value `sig / 2^62 * 2^(exp + 1 -
/// bias)` rounded to the format, the sign put on it: an infinity when it
/// is too large, subnormal or zero when too small
/// (`softfloat_roundPackToF64`). `sig` is below 2^63; the bits of an `f32`
/// are the low 32 of the result.
fn pack(fmt: Format) -> Function {
    let shift = 62 - fmt.frac_bits as u64;
    let half = 1u64 << (shift - 1);
    let max_exp = (1u64 << fmt.exp_bits) - 3;
    let top = fmt.exp_bits + fmt.frac_bits;
    function(fmt.pack(), vec![Type::I64; 3], Type::I64, false, |g| {
        let [sign, exp, sig] = g.params()[..] else { unreachable!() };
        let zero = g.k(0);
        let neg = g.cmp(ICond::Slt, exp, zero);
        let minus = g.sub(zero, exp);
        let tiny = g.jam(sig, minus);
        let sig = g.sel(neg, tiny, sig);
        let exp = g.sel(neg, zero, exp);
        let above = g.cmpk(ICond::Sgt, exp, max_exp);
        let at_max = g.cmpk(ICond::Eq, exp, max_exp);
        let up = g.addk(sig, half as i64);
        let carries = g.cmpk(ICond::Uge, up, 1 << 63);
        let over = g.and(at_max, carries);
        let over = g.or(over, above);
        let round = g.andk(sig, (1 << shift) - 1);
        let rounded = g.lshrk(up, shift);
        let tie = g.cmpk(ICond::Eq, round, half);
        let even = g.selk(tie, !1, !0);
        let rounded = g.and(rounded, even);
        let gone = g.cmpk(ICond::Eq, rounded, 0);
        let exp = g.sel(gone, zero, exp);
        let s = g.shlk(sign, top as u64);
        let e = g.shlk(exp, fmt.frac_bits as u64);
        let se = g.or(s, e);
        let packed = g.add(se, rounded);
        let inf = g.ork(s, fmt.inf());
        let out = g.sel(over, inf, packed);
        g.ret(out);
    })
}

/// `clz64(x)`: the zeros above the highest bit set of `x`, by halves (64
/// for 0).
fn clz64() -> Function {
    function(CLZ64, vec![Type::I64], Type::I64, false, |g| {
        let x = g.params()[0];
        let mut x = x;
        let mut n = g.k(0);
        for k in [32u64, 16, 8, 4, 2, 1] {
            let top = g.lshrk(x, 64 - k);
            let none = g.cmpk(ICond::Eq, top, 0);
            let more = g.addk(n, k as i64);
            n = g.sel(none, more, n);
            let shifted = g.shlk(x, k);
            x = g.sel(none, shifted, x);
        }
        let zero = g.cmpk(ICond::Eq, x, 0);
        let last = g.addk(n, 1);
        let n = g.sel(zero, last, n);
        g.ret(n);
    })
}

/// The NaN of an operation on two `f64`: `a`, else `b`, made quiet; or
/// nothing, and the magnitudes.
fn nans(g: &mut G, a: Value, b: Value) -> (Value, Value) {
    let ma = g.andk(a, !SIGN);
    let mb = g.andk(b, !SIGN);
    let nan_a = g.cmpk(ICond::Ugt, ma, F64.inf());
    let qa = g.ork(a, QUIET);
    g.ret_if(nan_a, qa);
    let nan_b = g.cmpk(ICond::Ugt, mb, F64.inf());
    let qb = g.ork(b, QUIET);
    g.ret_if(nan_b, qb);
    (ma, mb)
}

/// `dadd(a, b)`, and the difference with the sign of `b` flipped.
fn dadd() -> Function {
    function("__aeabi_dadd", vec![Type::I64; 2], Type::I64, true, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let (ma, mb) = nans(g, a, b);
        let inf_a = g.cmpk(ICond::Eq, ma, F64.inf());
        let inf_b = g.cmpk(ICond::Eq, mb, F64.inf());
        let signs = g.xor(a, b);
        let differ = g.cmpk(ICond::Uge, signs, SIGN);
        let both = g.and(inf_a, inf_b);
        let invalid = g.and(both, differ);
        let nan = g.k(DEFAULT_NAN);
        g.ret_if(invalid, nan);
        g.ret_if(inf_a, a);
        g.ret_if(inf_b, b);
        // x the larger in magnitude.
        let swap = g.cmp(ICond::Ult, ma, mb);
        let x = g.sel(swap, b, a);
        let y = g.sel(swap, a, b);
        let (sx, ex, fx) = g.unpack(x);
        let (_, ey, fy) = g.unpack(y);
        let side = |g: &mut G, e: Value, f: Value| {
            let sub = g.cmpk(ICond::Eq, e, 0);
            let hidden = g.selk(sub, 0, HIDDEN);
            let sig = g.or(f, hidden);
            let sig = g.shlk(sig, 9);
            let one = g.k(1);
            let exp = g.sel(sub, one, e);
            (sig, exp)
        };
        let (sig_x, exp_x) = side(g, ex, fx);
        let (sig_y, exp_y) = side(g, ey, fy);
        let dist = g.sub(exp_x, exp_y);
        let sig_y = g.jam(sig_y, dist);
        let sum = g.add(sig_x, sig_y);
        let diff = g.sub(sig_x, sig_y);
        let r = g.sel(differ, diff, sum);
        // Zero: +0 from two opposite values, the sign of two zeros alike.
        let zero = g.cmpk(ICond::Eq, r, 0);
        let signed = g.shlk(sx, 63);
        let z = g.k(0);
        let zero_value = g.sel(differ, z, signed);
        g.ret_if(zero, zero_value);
        let lz = g.clz(r);
        let n = g.addk(lz, -1);
        let sig = g.shl(r, n);
        let exp = g.sub(exp_x, n);
        let out = g.call(PACK_D, vec![sx, exp, sig], Type::I64);
        g.ret(out);
    })
}

/// `dsub(a, b)`, `dadd(a, -b)`; with `reversed`, `drsub(a, b)`, `dadd(-a,
/// b)`.
fn dsub(name: &str, reversed: bool) -> Function {
    function(name, vec![Type::I64; 2], Type::I64, true, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let (a, b) = if reversed { (g.xork(a, SIGN), b) } else { (a, g.xork(b, SIGN)) };
        let out = g.call("__aeabi_dadd", vec![a, b], Type::I64);
        g.ret(out);
    })
}

/// The product of two 64-bit integers, high half and low half.
fn mul128(g: &mut G, a: Value, b: Value) -> (Value, Value) {
    const M32: u64 = 0xffff_ffff;
    let (al, bl) = (g.andk(a, M32), g.andk(b, M32));
    let (ah, bh) = (g.lshrk(a, 32), g.lshrk(b, 32));
    let ll = g.mul(al, bl);
    let lh = g.mul(al, bh);
    let hl = g.mul(ah, bl);
    let hh = g.mul(ah, bh);
    let ll_hi = g.lshrk(ll, 32);
    let lh_lo = g.andk(lh, M32);
    let hl_lo = g.andk(hl, M32);
    let mid = g.add(ll_hi, lh_lo);
    let mid = g.add(mid, hl_lo);
    let ll_lo = g.andk(ll, M32);
    let mid_lo = g.shlk(mid, 32);
    let lo = g.or(ll_lo, mid_lo);
    let lh_hi = g.lshrk(lh, 32);
    let hl_hi = g.lshrk(hl, 32);
    let mid_hi = g.lshrk(mid, 32);
    let hi = g.add(hh, lh_hi);
    let hi = g.add(hi, hl_hi);
    let hi = g.add(hi, mid_hi);
    (hi, lo)
}

/// The special operands of a product or a quotient: NaNs, infinities and
/// zeros, per `table` (which of NaN, the signed infinity or the signed
/// zero each case gives); then the sign of the result and the parts.
struct Specials {
    /// What `inf op inf`, `inf op 0`, `0 op inf`, `inf op finite`, `finite
    /// op inf`, `0 op 0`, `0 op finite`, `finite op 0` give.
    inf_inf: u64,
    inf_zero: u64,
    zero_inf: u64,
    inf_x: u64,
    x_inf: u64,
    zero_zero: u64,
    zero_x: u64,
    x_zero: u64,
}

/// What [`Specials`] names: NaN, an infinity, a zero (with the sign).
const NAN: u64 = 0;
const INF: u64 = 1;
const ZERO: u64 = 2;

fn specials(g: &mut G, a: Value, b: Value, t: &Specials) -> Value {
    let (ma, mb) = nans(g, a, b);
    let signs = g.xor(a, b);
    let sign = g.andk(signs, SIGN);
    let inf = g.ork(sign, F64.inf());
    let nan = g.k(DEFAULT_NAN);
    let pick = |what: u64| match what {
        NAN => nan,
        INF => inf,
        _ => sign,
    };
    let inf_a = g.cmpk(ICond::Eq, ma, F64.inf());
    let inf_b = g.cmpk(ICond::Eq, mb, F64.inf());
    let zero_a = g.cmpk(ICond::Eq, ma, 0);
    let zero_b = g.cmpk(ICond::Eq, mb, 0);
    let cases = [
        (inf_a, inf_b, t.inf_inf),
        (inf_a, zero_b, t.inf_zero),
        (zero_a, inf_b, t.zero_inf),
        (zero_a, zero_b, t.zero_zero),
    ];
    for (x, y, what) in cases {
        let c = g.and(x, y);
        let v = pick(what);
        g.ret_if(c, v);
    }
    for (c, what) in [(inf_a, t.inf_x), (inf_b, t.x_inf), (zero_a, t.zero_x), (zero_b, t.x_zero)] {
        let v = pick(what);
        g.ret_if(c, v);
    }
    g.lshrk(sign, 63)
}

fn dmul() -> Function {
    function("__aeabi_dmul", vec![Type::I64; 2], Type::I64, true, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let t = Specials {
            inf_inf: INF,
            inf_zero: NAN,
            zero_inf: NAN,
            inf_x: INF,
            x_inf: INF,
            zero_zero: ZERO,
            zero_x: ZERO,
            x_zero: ZERO,
        };
        let sign = specials(g, a, b, &t);
        let (_, ea, fa) = g.unpack(a);
        let (_, eb, fb) = g.unpack(b);
        let (fa, ea) = g.normalized(ea, fa);
        let (fb, eb) = g.normalized(eb, fb);
        let exp = g.add(ea, eb);
        let exp = g.addk(exp, -F64.bias());
        let x = g.shlk(fa, 10);
        let y = g.shlk(fb, 11);
        let (hi, lo) = mul128(g, x, y);
        let lost = g.cmpk(ICond::Ne, lo, 0);
        let lost = g.bit(lost);
        let sig = g.or(hi, lost);
        let small = g.cmpk(ICond::Ult, sig, 1 << 62);
        let less = g.addk(exp, -1);
        let exp = g.sel(small, less, exp);
        let doubled = g.shlk(sig, 1);
        let sig = g.sel(small, doubled, sig);
        let out = g.call(PACK_D, vec![sign, exp, sig], Type::I64);
        g.ret(out);
    })
}

fn ddiv() -> Function {
    function("__aeabi_ddiv", vec![Type::I64; 2], Type::I64, true, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let t = Specials {
            inf_inf: NAN,
            inf_zero: INF,
            zero_inf: ZERO,
            inf_x: INF,
            x_inf: ZERO,
            zero_zero: NAN,
            zero_x: ZERO,
            x_zero: INF,
        };
        let sign = specials(g, a, b, &t);
        let (_, ea, fa) = g.unpack(a);
        let (_, eb, fb) = g.unpack(b);
        let (fa, ea) = g.normalized(ea, fa);
        let (fb, eb) = g.normalized(eb, fb);
        let exp = g.sub(ea, eb);
        let exp = g.addk(exp, F64.bias() - 1);
        let lt = g.cmp(ICond::Ult, fa, fb);
        let less = g.addk(exp, -1);
        let exp = g.sel(lt, less, exp);
        let doubled = g.shlk(fa, 1);
        let fa = g.sel(lt, doubled, fa);
        // 63 bits of the quotient, the remainder below 2 * fb.
        let zero = g.k(0);
        let count = g.k(63);
        let entry = g.b.block;
        let body = g.b.new_block();
        let done = g.b.new_block();
        g.b.jump(body);
        g.b.switch_to(body);
        let rem = g.b.phi(Type::I64, vec![(entry, fa)]);
        let q = g.b.phi(Type::I64, vec![(entry, zero)]);
        let n = g.b.phi(Type::I64, vec![(entry, count)]);
        let take = g.cmp(ICond::Uge, rem, fb);
        let less = g.sub(rem, fb);
        let left = g.sel(take, less, rem);
        let next_rem = g.shlk(left, 1);
        let bit = g.bit(take);
        let shifted = g.shlk(q, 1);
        let next_q = g.or(shifted, bit);
        let next_n = g.addk(n, -1);
        let more = g.cmpk(ICond::Ne, next_n, 0);
        add_incoming(g, body, &[(rem, next_rem), (q, next_q), (n, next_n)]);
        g.b.br(more, body, done);
        g.b.switch_to(done);
        let lost = g.cmpk(ICond::Ne, next_rem, 0);
        let lost = g.bit(lost);
        let sig = g.or(next_q, lost);
        let out = g.call(PACK_D, vec![sign, exp, sig], Type::I64);
        g.ret(out);
    })
}

/// The values of the back edge of a loop of one block, for its phis.
fn add_incoming(g: &mut G, block: Block, back: &[(Value, Value)]) {
    for &(phi, v) in back {
        if let ryvex_ir::Inst::Phi(incoming) = &mut g.b.func.insts[phi.index()].inst {
            incoming.push((block, v));
        }
    }
}

/// `cmp(a, b)` of two `f64`: -1, 0 or 1, 2 when unordered.
fn cmp_d() -> Function {
    function(CMP_D, vec![Type::I64; 2], Type::I32, false, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let ma = g.andk(a, !SIGN);
        let mb = g.andk(b, !SIGN);
        let nan_a = g.cmpk(ICond::Ugt, ma, F64.inf());
        let nan_b = g.cmpk(ICond::Ugt, mb, F64.inf());
        let nan = g.or(nan_a, nan_b);
        let two = g.k32(2);
        g.ret_if(nan, two);
        let both = g.or(ma, mb);
        let zeros = g.cmpk(ICond::Eq, both, 0);
        let same = g.cmp(ICond::Eq, a, b);
        let equal = g.or(zeros, same);
        let zero = g.k32(0);
        g.ret_if(equal, zero);
        let sa = g.lshrk(a, 63);
        let sb = g.lshrk(b, 63);
        let differ = g.cmp(ICond::Ne, sa, sb);
        let negative = g.cmpk(ICond::Ne, sa, 0);
        let below = g.cmp(ICond::Ult, a, b);
        let above = g.cmp(ICond::Ugt, a, b);
        let alike = g.sel(negative, above, below);
        let lt = g.sel(differ, negative, alike);
        let (minus, plus) = (g.k32(u32::MAX), g.k32(1));
        let out = g.sel(lt, minus, plus);
        g.ret(out);
    })
}

/// `__aeabi_dcmpeq` and the others: 1 when the comparison holds, from
/// [`cmp_d`]; those of `f32` on the `f64` of their operands (exact).
fn comparisons() -> Vec<Function> {
    let mut out = vec![];
    for (suffix, holds) in
        [("eq", &[0][..]), ("lt", &[-1]), ("le", &[-1, 0]), ("gt", &[1]), ("ge", &[0, 1]), ("un", &[2])]
    {
        for double in [true, false] {
            let name = format!("__aeabi_{}cmp{suffix}", if double { "d" } else { "f" });
            let ty = if double { Type::I64 } else { Type::I32 };
            out.push(function(&name, vec![ty; 2], Type::I32, true, |g| {
                let [mut a, mut b] = g.params()[..] else { unreachable!() };
                if !double {
                    a = g.call("__aeabi_f2d", vec![a], Type::I64);
                    b = g.call("__aeabi_f2d", vec![b], Type::I64);
                }
                let c = g.call(CMP_D, vec![a, b], Type::I32);
                let mut any = None;
                for &k in holds {
                    let k = g.k32(k as u32);
                    let is = g.cmp(ICond::Eq, c, k);
                    any = Some(match any {
                        None => is,
                        Some(x) => g.b.bin(BinOp::Or, x, is),
                    });
                }
                let r = g.cast(CastOp::Zext, any.expect("a value"), Type::I32);
                g.ret(r);
            }));
        }
    }
    out
}

/// `f2d(a)`: exact.
fn f2d() -> Function {
    function("__aeabi_f2d", vec![Type::I32], Type::I64, true, |g| {
        let a = g.params()[0];
        let x = g.cast(CastOp::Zext, a, Type::I64);
        let s = g.lshrk(x, 31);
        let sign = g.shlk(s, 63);
        let e = g.lshrk(x, 23);
        let e = g.andk(e, 0xff);
        let f = g.andk(x, (1 << 23) - 1);
        let wide = g.shlk(f, 29);
        // An infinity, a NaN (made quiet).
        let special = g.cmpk(ICond::Eq, e, 0xff);
        let some = g.cmpk(ICond::Ne, f, 0);
        let quiet = g.selk(some, QUIET, 0);
        let v = g.ork(sign, F64.inf());
        let v = g.or(v, wide);
        let v = g.or(v, quiet);
        g.ret_if(special, v);
        let zero = g.cmpk(ICond::Eq, x, 0);
        let minus = g.cmpk(ICond::Eq, x, 1 << 31);
        let zero = g.or(zero, minus);
        g.ret_if(zero, sign);
        // A subnormal number has a normal f64.
        let sub = g.cmpk(ICond::Eq, e, 0);
        let lz = g.clz(f);
        let shift = g.addk(lz, -40);
        let shift = g.andk(shift, 63);
        let up = g.shl(f, shift);
        let one = g.k(1);
        let low = g.sub(one, shift);
        let f = g.sel(sub, up, f);
        let e = g.sel(sub, low, e);
        let f = g.andk(f, (1 << 23) - 1);
        let e = g.addk(e, F64.bias() - F32.bias());
        let e = g.shlk(e, 52);
        let f = g.shlk(f, 29);
        let v = g.or(sign, e);
        let v = g.or(v, f);
        g.ret(v);
    })
}

/// `d2f(a)`: rounded once.
fn d2f() -> Function {
    function("__aeabi_d2f", vec![Type::I64], Type::I32, true, |g| {
        let a = g.params()[0];
        let (s, e, f) = g.unpack(a);
        let sign = g.shlk(s, 31);
        let special = g.cmpk(ICond::Eq, e, 0x7ff);
        let some = g.cmpk(ICond::Ne, f, 0);
        let payload = g.lshrk(f, 29);
        let nan = g.ork(payload, 0x7fc0_0000);
        let inf = g.k(0x7f80_0000);
        let v = g.sel(some, nan, inf);
        let v = g.or(v, sign);
        let v = g.cast(CastOp::Trunc, v, Type::I32);
        g.ret_if(special, v);
        let sub = g.cmpk(ICond::Eq, e, 0);
        let hidden = g.selk(sub, 0, HIDDEN);
        let sig = g.or(f, hidden);
        let sig = g.shlk(sig, 10);
        let one = g.k(1);
        let e = g.sel(sub, one, e);
        let exp = g.addk(e, F32.bias() - F64.bias() - 1);
        let out = g.call(PACK_F, vec![s, exp, sig], Type::I64);
        let out = g.cast(CastOp::Trunc, out, Type::I32);
        g.ret(out);
    })
}

/// `u2d(m, sign)` or `u2f(m, sign)`: the magnitude `m` with the sign
/// (0 or 1), rounded once.
fn from_magnitude(fmt: Format) -> Function {
    let name = if fmt.frac_bits == 52 { U2D } else { U2F };
    function(name, vec![Type::I64; 2], Type::I64, false, |g| {
        let [m, sign] = g.params()[..] else { unreachable!() };
        let zero = g.cmpk(ICond::Eq, m, 0);
        let z = g.k(0);
        g.ret_if(zero, z);
        let top = g.cmpk(ICond::Uge, m, 1 << 63);
        let half = g.lshrk(m, 1);
        let low = g.andk(m, 1);
        let jammed = g.or(half, low);
        let lz = g.clz(m);
        let n = g.addk(lz, -1);
        let n = g.andk(n, 63);
        let up = g.shl(m, n);
        let sig = g.sel(top, jammed, up);
        // The leading bit of m at 63 - lz.
        let lead = g.k(63);
        let lead = g.sub(lead, lz);
        let exp = g.addk(lead, fmt.bias() - 1);
        let out = g.call(fmt.pack(), vec![sign, exp, sig], Type::I64);
        g.ret(out);
    })
}

/// The conversions of integers to floats: the magnitude and the sign to
/// [`from_magnitude`].
fn int_to_float() -> Vec<Function> {
    let mut out = vec![];
    for (name, from, signed, fmt) in [
        ("__aeabi_i2d", Type::I32, true, F64),
        ("__aeabi_ui2d", Type::I32, false, F64),
        ("__aeabi_l2d", Type::I64, true, F64),
        ("__aeabi_ul2d", Type::I64, false, F64),
        ("__aeabi_i2f", Type::I32, true, F32),
        ("__aeabi_ui2f", Type::I32, false, F32),
        ("__aeabi_l2f", Type::I64, true, F32),
        ("__aeabi_ul2f", Type::I64, false, F32),
    ] {
        out.push(function(name, vec![from], fmt.ty(), true, |g| {
            let a = g.params()[0];
            let x = match from {
                Type::I32 if signed => g.cast(CastOp::Sext, a, Type::I64),
                Type::I32 => g.cast(CastOp::Zext, a, Type::I64),
                _ => a,
            };
            let (m, sign) = if signed {
                let s = g.lshrk(x, 63);
                let zero = g.k(0);
                let neg = g.sub(zero, x);
                let negative = g.cmpk(ICond::Ne, s, 0);
                (g.sel(negative, neg, x), s)
            } else {
                (x, g.k(0))
            };
            let callee = if fmt.frac_bits == 52 { U2D } else { U2F };
            let out = g.call(callee, vec![m, sign], Type::I64);
            let out = if fmt.ty() == Type::I32 { g.cast(CastOp::Trunc, out, Type::I32) } else { out };
            g.ret(out);
        }));
    }
    out
}

/// `d2i(a, kind) -> i64`: an `f64` towards zero, saturating, NaN giving 0;
/// `kind` 0 for `i32`, 1 for `u32`, 2 for `i64`, 3 for `u64`.
fn d2i() -> Function {
    function(D2I, vec![Type::I64, Type::I32], Type::I64, false, |g| {
        let [a, kind] = g.params()[..] else { unreachable!() };
        let (s, e, f) = g.unpack(a);
        let ma = g.andk(a, !SIGN);
        let nan = g.cmpk(ICond::Ugt, ma, F64.inf());
        let zero = g.k(0);
        g.ret_if(nan, zero);
        // The magnitude truncated (below 2^64), or too large for any.
        let sig = g.ork(f, HIDDEN);
        let shift = g.addk(e, -(F64.bias() + 52));
        let huge = g.cmpk(ICond::Sgt, shift, 11);
        let left = g.cmpk(ICond::Sge, shift, 0);
        let k = g.andk(shift, 63);
        let up = g.shl(sig, k);
        let right = g.sub(zero, shift);
        let far = g.cmpk(ICond::Ugt, right, 63);
        let r = g.andk(right, 63);
        let down = g.lshr(sig, r);
        let down = g.sel(far, zero, down);
        let small = g.cmpk(ICond::Ult, e, F64.bias() as u64);
        let m = g.sel(left, up, down);
        let m = g.sel(small, zero, m);
        let negative = g.cmpk(ICond::Ne, s, 0);
        let neg = g.sub(zero, m);
        // The bounds of each kind: the largest magnitude of each sign, the
        // values beyond.
        let mut result = zero;
        for (k, max_pos, max_neg, lo, hi) in [
            (0u32, 0x7fff_ffffu64, 0x8000_0000u64, 0xffff_ffff_8000_0000u64, 0x7fff_ffffu64),
            (1, 0xffff_ffff, 0, 0, 0xffff_ffff),
            (2, 0x7fff_ffff_ffff_ffff, 1 << 63, 1 << 63, 0x7fff_ffff_ffff_ffff),
            (3, u64::MAX, 0, 0, u64::MAX),
        ] {
            let bound = g.selk(negative, max_neg, max_pos);
            let beyond = g.cmp(ICond::Ugt, m, bound);
            let over = g.or(beyond, huge);
            let sat = g.selk(negative, lo, hi);
            let value = g.sel(negative, neg, m);
            let v = g.sel(over, sat, value);
            let this = g.k32(k);
            let is = g.cmp(ICond::Eq, kind, this);
            result = g.sel(is, v, result);
        }
        g.ret(result);
    })
}

/// The conversions of floats to integers, by [`d2i`] (an `f32` made an
/// `f64` first, exactly).
fn float_to_int() -> Vec<Function> {
    let mut out = vec![];
    for (name, double, kind) in [
        ("__aeabi_d2iz", true, 0),
        ("__aeabi_d2uiz", true, 1),
        ("__aeabi_d2lz", true, 2),
        ("__aeabi_d2ulz", true, 3),
        ("__aeabi_f2iz", false, 0),
        ("__aeabi_f2uiz", false, 1),
        ("__aeabi_f2lz", false, 2),
        ("__aeabi_f2ulz", false, 3),
    ] {
        let (from, to) = (if double { Type::I64 } else { Type::I32 }, if kind < 2 { Type::I32 } else { Type::I64 });
        out.push(function(name, vec![from], to, true, |g| {
            let mut a = g.params()[0];
            if !double {
                a = g.call("__aeabi_f2d", vec![a], Type::I64);
            }
            let k = g.k32(kind);
            let v = g.call(D2I, vec![a, k], Type::I64);
            let v = if to == Type::I32 { g.cast(CastOp::Trunc, v, Type::I32) } else { v };
            g.ret(v);
        }));
    }
    out
}

/// The operations of `f32`, in `f64`; `reversed`, the operands in the
/// other order (`frsub`).
fn single(name: &str, double: &str, reversed: bool) -> Function {
    function(name, vec![Type::I32; 2], Type::I32, true, |g| {
        let [a, b] = g.params()[..] else { unreachable!() };
        let x = g.call("__aeabi_f2d", vec![a], Type::I64);
        let y = g.call("__aeabi_f2d", vec![b], Type::I64);
        let args = if reversed { vec![y, x] } else { vec![x, y] };
        let r = g.call(double, args, Type::I64);
        let r = g.call("__aeabi_d2f", vec![r], Type::I32);
        g.ret(r);
    })
}

/// `__clzsi2` and `__clzdi2` of libgcc: the zeros above the highest bit
/// set (of an `i32`, of an `i64`), as an `i32`.
fn clz_functions() -> Vec<Function> {
    let mut out = vec![];
    for (name, ty) in [("__clzsi2", Type::I32), ("__clzdi2", Type::I64)] {
        out.push(function(name, vec![ty], Type::I32, true, |g| {
            let a = g.params()[0];
            let x = if ty == Type::I32 { g.cast(CastOp::Zext, a, Type::I64) } else { a };
            let n = g.clz(x);
            let n = if ty == Type::I32 { g.addk(n, -32) } else { n };
            let n = g.cast(CastOp::Trunc, n, Type::I32);
            g.ret(n);
        }));
    }
    out
}

/// `sqrt` and `sqrtf` of the C library, correctly rounded, without
/// `errno` (NaN for a negative number, as `fsqrt` of the IR has it): for
/// the static executables RYVEX links without a C library, whose code
/// calls them without VFP ([`crate::soft`]). The root is found bit by bit:
/// 55 bits of the root of the significand (made even of exponent), then
/// whether a remainder is left; that of an `f32` is that of its `f64`,
/// rounded (53 bits for 24: the first rounding never changes the second).
pub fn sqrt_functions() -> Vec<Function> {
    let sqrt = function("sqrt", vec![Type::I64], Type::I64, true, |g| {
        let a = g.params()[0];
        let ma = g.andk(a, !SIGN);
        let nan = g.cmpk(ICond::Ugt, ma, F64.inf());
        let quiet = g.ork(a, QUIET);
        g.ret_if(nan, quiet);
        // Zeros give themselves, negative numbers NaN, +inf itself.
        let zero = g.cmpk(ICond::Eq, ma, 0);
        g.ret_if(zero, a);
        let negative = g.cmpk(ICond::Uge, a, SIGN);
        let nan = g.k(DEFAULT_NAN);
        g.ret_if(negative, nan);
        let inf = g.cmpk(ICond::Eq, a, F64.inf());
        g.ret_if(inf, a);
        let (_, e, f) = g.unpack(a);
        let (f, e) = g.normalized(e, f);
        // x = f * 2^(u - 52), u even.
        let u = g.addk(e, -F64.bias());
        let odd = g.andk(u, 1);
        let is_odd = g.cmpk(ICond::Ne, odd, 0);
        let doubled = g.shlk(f, 1);
        let m = g.sel(is_odd, doubled, f);
        let u = g.sub(u, odd);
        // The radicand m * 2^56 consumed two bits at a time from the top
        // of m << 10 (the bits below are zeros).
        let zero = g.k(0);
        let top = g.shlk(m, 10);
        let count = g.k(55);
        let entry = g.b.block;
        let body = g.b.new_block();
        let done = g.b.new_block();
        g.b.jump(body);
        g.b.switch_to(body);
        let rem = g.b.phi(Type::I64, vec![(entry, zero)]);
        let root = g.b.phi(Type::I64, vec![(entry, zero)]);
        let bits = g.b.phi(Type::I64, vec![(entry, top)]);
        let n = g.b.phi(Type::I64, vec![(entry, count)]);
        let shifted = g.shlk(rem, 2);
        let pair = g.lshrk(bits, 62);
        let r = g.or(shifted, pair);
        let next_bits = g.shlk(bits, 2);
        let trial = g.shlk(root, 2);
        let trial = g.ork(trial, 1);
        let take = g.cmp(ICond::Uge, r, trial);
        let less = g.sub(r, trial);
        let next_rem = g.sel(take, less, r);
        let twice = g.shlk(root, 1);
        let bit = g.bit(take);
        let next_root = g.or(twice, bit);
        let next_n = g.addk(n, -1);
        let more = g.cmpk(ICond::Ne, next_n, 0);
        add_incoming(g, body, &[(rem, next_rem), (root, next_root), (bits, next_bits), (n, next_n)]);
        g.b.br(more, body, done);
        g.b.switch_to(done);
        let lost = g.cmpk(ICond::Ne, next_rem, 0);
        let lost = g.bit(lost);
        let sig = g.shlk(next_root, 8);
        let sig = g.or(sig, lost);
        let k1 = g.k(1);
        let half = g.bin(BinOp::AShr, u, k1);
        let exp = g.addk(half, F64.bias() - 1);
        let plus = g.k(0);
        let out = g.call(PACK_D, vec![plus, exp, sig], Type::I64);
        g.ret(out);
    });
    let sqrtf = function("sqrtf", vec![Type::I32], Type::I32, true, |g| {
        let a = g.params()[0];
        let x = g.call("__aeabi_f2d", vec![a], Type::I64);
        let r = g.call("sqrt", vec![x], Type::I64);
        let r = g.call("__aeabi_d2f", vec![r], Type::I32);
        g.ret(r);
    });
    vec![sqrt, sqrtf]
}

/// Every function of the module (see the module).
pub fn functions() -> Vec<Function> {
    let mut out = vec![pack(F64), pack(F32), clz64(), cmp_d(), from_magnitude(F64), from_magnitude(F32), d2i()];
    out.extend([dadd(), dmul(), ddiv(), f2d(), d2f()]);
    out.extend([dsub("__aeabi_dsub", false), dsub("__aeabi_drsub", true)]);
    for (name, double, reversed) in [
        ("__aeabi_fadd", "__aeabi_dadd", false),
        ("__aeabi_fsub", "__aeabi_dsub", false),
        ("__aeabi_frsub", "__aeabi_dsub", true),
        ("__aeabi_fmul", "__aeabi_dmul", false),
        ("__aeabi_fdiv", "__aeabi_ddiv", false),
    ] {
        out.push(single(name, double, reversed));
    }
    out.extend(comparisons());
    out.extend(int_to_float());
    out.extend(float_to_int());
    out.extend(clz_functions());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, interp};

    fn module() -> Module {
        let m = Module { functions: functions(), ..Default::default() };
        ryvex_ir::verify::module(&m).unwrap();
        m
    }

    fn run(m: &Module, name: &str, args: &[u64]) -> u64 {
        interp::run(m, name, args, 10_000_000).unwrap_or_else(|e| panic!("{name}{args:x?}: {e}")).code as u64
    }

    /// A generator of numbers that reach every kind of float: random bits,
    /// and the edges (zeros, subnormal numbers, the largest, infinities,
    /// NaNs, integers).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn doubles() -> Vec<f64> {
        let mut v = vec![
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.5,
            1.5,
            2.0,
            3.0,
            0.1,
            1e300,
            -1e300,
            1e-300,
            f64::MAX,
            f64::MIN_POSITIVE,
            f64::MIN_POSITIVE / 3.0,
            5e-324,
            -5e-324,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            1.0 + f64::EPSILON,
            1.0 - f64::EPSILON / 2.0,
            4503599627370496.0,
            9007199254740993.0,
            2147483647.5,
            -2147483648.7,
            4294967295.9,
            9.3e18,
            -9.3e18,
            1.8e19,
            3.4028235677973366e38,
            3.4028236e38,
            1.1754942e-38,
            1.4e-45,
            7.0e-46,
        ];
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..300 {
            v.push(f64::from_bits(r.next()));
            // Exponents near each other, and small ones.
            let near = (r.next() & 0x800f_ffff_ffff_ffff) | ((1000 + r.next() % 48) << 52);
            v.push(f64::from_bits(near));
            v.push(f64::from_bits(r.next() & 0x801f_ffff_ffff_ffff));
            v.push((r.next() as i64 >> (r.next() % 64)) as f64);
            v.push(f32::from_bits(r.next() as u32) as f64);
        }
        v
    }

    fn same(x: u64, y: u64, nan: bool) -> bool {
        x == y || nan && f64::from_bits(x).is_nan() && f64::from_bits(y).is_nan()
    }

    #[test]
    fn arithmetic_of_doubles() {
        let m = module();
        let v = doubles();
        let mut r = Rng(7);
        for _ in 0..6000 {
            let (a, b) = (v[r.next() as usize % v.len()], v[r.next() as usize % v.len()]);
            let args = [a.to_bits(), b.to_bits()];
            for (name, expected) in
                [("__aeabi_dadd", a + b), ("__aeabi_dsub", a - b), ("__aeabi_dmul", a * b), ("__aeabi_ddiv", a / b)]
            {
                let got = run(&m, name, &args);
                assert!(same(got, expected.to_bits(), true), "{name}({a:e}, {b:e}) = {:e}", f64::from_bits(got));
            }
            for (name, expected) in [
                ("__aeabi_dcmpeq", a == b),
                ("__aeabi_dcmplt", a < b),
                ("__aeabi_dcmple", a <= b),
                ("__aeabi_dcmpgt", a > b),
                ("__aeabi_dcmpge", a >= b),
                ("__aeabi_dcmpun", a.is_nan() || b.is_nan()),
            ] {
                assert_eq!(run(&m, name, &args) as u32, expected as u32, "{name}({a:e}, {b:e})");
            }
        }
        // Invalid operations give the default NaN, positive.
        let inf = f64::INFINITY.to_bits();
        assert_eq!(run(&m, "__aeabi_dsub", &[inf, inf]), DEFAULT_NAN);
        assert_eq!(run(&m, "__aeabi_dmul", &[0, inf]), DEFAULT_NAN);
        assert_eq!(run(&m, "__aeabi_ddiv", &[0, 0]), DEFAULT_NAN);
        assert_eq!(run(&m, "__aeabi_drsub", &[1.0f64.to_bits(), 3.0f64.to_bits()]), 2.0f64.to_bits());
    }

    #[test]
    fn arithmetic_of_singles() {
        let m = module();
        let v: Vec<f32> = doubles().into_iter().map(|d| d as f32).collect();
        let mut r = Rng(11);
        for _ in 0..4000 {
            let (a, b) = (v[r.next() as usize % v.len()], v[r.next() as usize % v.len()]);
            let args = [a.to_bits() as u64, b.to_bits() as u64];
            for (name, expected) in
                [("__aeabi_fadd", a + b), ("__aeabi_fsub", a - b), ("__aeabi_fmul", a * b), ("__aeabi_fdiv", a / b)]
            {
                let got = run(&m, name, &args) as u32;
                let ok = got == expected.to_bits() || f32::from_bits(got).is_nan() && expected.is_nan();
                assert!(ok, "{name}({a:e}, {b:e}) = {:e}, not {expected:e}", f32::from_bits(got));
            }
            assert_eq!(run(&m, "__aeabi_fcmplt", &args) as u32, (a < b) as u32, "{a} < {b}");
            assert_eq!(run(&m, "__aeabi_fcmpeq", &args) as u32, (a == b) as u32, "{a} == {b}");
        }
        assert_eq!(
            run(&m, "__aeabi_frsub", &[1.0f32.to_bits() as u64, 3.0f32.to_bits() as u64]) as u32,
            2.0f32.to_bits()
        );
    }

    #[test]
    fn square_roots() {
        let mut m = module();
        m.functions.extend(sqrt_functions());
        ryvex_ir::verify::module(&m).unwrap();
        for d in doubles() {
            let got = run(&m, "sqrt", &[d.to_bits()]);
            assert!(same(got, d.sqrt().to_bits(), true), "sqrt({d:e}) = {:e}", f64::from_bits(got));
            let f = d as f32;
            let got = run(&m, "sqrtf", &[f.to_bits() as u64]) as u32;
            assert!(got == f.sqrt().to_bits() || f.sqrt().is_nan() && f32::from_bits(got).is_nan(), "sqrtf({f:e})");
        }
    }

    #[test]
    fn conversions() {
        let m = module();
        for d in doubles() {
            let bits = d.to_bits();
            let f = d as f32;
            let got = run(&m, "__aeabi_d2f", &[bits]) as u32;
            assert!(got == f.to_bits() || f.is_nan() && f32::from_bits(got).is_nan(), "{d:e} as f32");
            let back = run(&m, "__aeabi_f2d", &[f.to_bits() as u64]);
            assert!(same(back, (f as f64).to_bits(), true), "{f:e} as f64");
            assert_eq!(run(&m, "__aeabi_d2iz", &[bits]) as u32, d as i32 as u32, "{d:e} as i32");
            assert_eq!(run(&m, "__aeabi_d2uiz", &[bits]) as u32, d as u32, "{d:e} as u32");
            assert_eq!(run(&m, "__aeabi_d2lz", &[bits]), d as i64 as u64, "{d:e} as i64");
            assert_eq!(run(&m, "__aeabi_d2ulz", &[bits]), d as u64, "{d:e} as u64");
            assert_eq!(run(&m, "__aeabi_f2iz", &[f.to_bits() as u64]) as u32, f as i32 as u32, "{f:e} as i32");
            assert_eq!(run(&m, "__aeabi_f2ulz", &[f.to_bits() as u64]), f as u64, "{f:e} as u64");
        }
        let mut r = Rng(3);
        let mut ints: Vec<u64> = vec![0, 1, u64::MAX, 1 << 63, (1 << 63) - 1, 1 << 53, (1 << 53) + 1, 0xffff_ffff];
        ints.extend((0..400).map(|_| r.next() >> (r.next() % 64)));
        ints.extend((0..100).map(|_| (r.next() as i64 >> (r.next() % 64)) as u64));
        for x in ints {
            let (i, u) = (x as u32 as i32, x as u32);
            assert_eq!(run(&m, "__aeabi_i2d", &[i as u32 as u64]), (i as f64).to_bits(), "{i}");
            assert_eq!(run(&m, "__aeabi_ui2d", &[u as u64]), (u as f64).to_bits(), "{u}");
            assert_eq!(run(&m, "__aeabi_l2d", &[x]), (x as i64 as f64).to_bits(), "{}", x as i64);
            assert_eq!(run(&m, "__aeabi_ul2d", &[x]), (x as f64).to_bits(), "{x}");
            assert_eq!(run(&m, "__aeabi_i2f", &[i as u32 as u64]) as u32, (i as f32).to_bits(), "{i}");
            assert_eq!(run(&m, "__aeabi_ui2f", &[u as u64]) as u32, (u as f32).to_bits(), "{u}");
            assert_eq!(run(&m, "__aeabi_l2f", &[x]) as u32, (x as i64 as f32).to_bits(), "{}", x as i64);
            assert_eq!(run(&m, "__aeabi_ul2f", &[x]) as u32, (x as f32).to_bits(), "{x}");
            assert_eq!(run(&m, "__clzdi2", &[x]) as u32, x.leading_zeros(), "clz {x:x}");
            if u != 0 {
                assert_eq!(run(&m, "__clzsi2", &[u as u64]) as u32, u.leading_zeros(), "clz {u:x}");
            }
        }
    }
}
