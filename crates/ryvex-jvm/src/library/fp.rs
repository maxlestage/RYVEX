//! Floats and doubles as text: `Double.toString` and `Float.toString`.
//!
//! Java (since JDK 19) asks for the shortest decimal that reads back as
//! the same number, the closest to it among the shortest, with at least
//! two digits; the digits here come from the Schubfach algorithm
//! (Raffaello Giulietti, "The Schubfach way to render doubles", 2020),
//! written from the paper:
//!
//! - A finite number is `c * 2^q`. Its neighbours bound the interval of
//!   the decimals that read back as it; `k = floor(log10(2^q))` is the
//!   decimal exponent at which at most two multiples of `10^k` and at
//!   least one of `10^(k+1)` can lie in the interval.
//! - The number and the bounds are scaled by `10^-k` with one 64 by 126
//!   bit multiplication each, using a table of the powers of ten rounded
//!   up to 126 bits; the low bits are kept as one sticky bit, which is
//!   enough to compare with the candidates.
//! - A multiple of `10^(k+1)` in the interval is the answer, else the
//!   multiple of `10^k` closest to the number.
//!
//! The table is computed when the program is imported, with exact
//! integer arithmetic ([`power_of_ten`]).
//!
//! The layout of the text is that of `Double.toString`: plain decimals
//! from `10^-3` up to `10^7`, the "computerized scientific notation"
//! elsewhere, and always a digit after the point.

use crate::emit::{Fb, V, map, sink};
use crate::runtime::{Helper, plain};
use ryvex_ir::{Data, Linkage, Type};

use Type::{F32, F64, I16, I32, I64, Ptr};

/// The smallest and the largest power of ten in the table: the opposites
/// of the decimal exponents of the largest and the smallest doubles.
const MIN_POWER: i32 = -292;
const MAX_POWER: i32 = 324;

/// `floor(log10(2^q))` is `(q * LOG10_2) >> 41`, and
/// `floor(log10(3/4 * 2^q))` is `(q * LOG10_2 + LOG10_3_4) >> 41`, for
/// the exponents of doubles (checked in the tests below).
const LOG10_2: i64 = 661_971_961_083;
const LOG10_3_4: i64 = -274_743_187_321;

const MASK63: i64 = i64::MAX;

pub(super) const HELPERS: &[Helper] = &[
    plain("mulhi", &[I64, I64], Some(I64), mulhi),
    plain("scale", &[I64, I64, I64], Some(I64), scale),
    plain("shortest", &[I64, I32, I32, Ptr], Some(I64), shortest),
    plain("decimal_chars", &[Ptr, I32, I64, I32], Some(I32), decimal_chars),
    plain("double_chars", &[Ptr, F64], Some(I32), double_chars),
    plain("float_chars", &[Ptr, F32], Some(I32), float_chars),
    plain("sb_double", &[Ptr, F64], None, |f| {
        let buffer = f.slot(64, 2);
        let n = f.h("double_chars", &[buffer, f.param(1)]);
        f.h("sb_chars", &[f.param(0), buffer, n]);
        f.ret_void()
    }),
    plain("sb_float", &[Ptr, F32], None, |f| {
        let buffer = f.slot(64, 2);
        let n = f.h("float_chars", &[buffer, f.param(1)]);
        f.h("sb_chars", &[f.param(0), buffer, n]);
        f.ret_void()
    }),
];

/// A natural number, least significant digit first, in base 2^32.
struct Natural(Vec<u32>);

impl Natural {
    fn times(&mut self, m: u32) {
        let mut carry = 0u64;
        for d in &mut self.0 {
            let x = *d as u64 * m as u64 + carry;
            *d = x as u32;
            carry = x >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
    }

    fn divide(&mut self, m: u32) {
        let mut rest = 0u64;
        for d in self.0.iter_mut().rev() {
            let x = (rest << 32) | *d as u64;
            *d = (x / m as u64) as u32;
            rest = x % m as u64;
        }
        while self.0.len() > 1 && self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn bits(&self) -> u32 {
        let top = self.0.last().copied().unwrap_or(0);
        (self.0.len() as u32 - 1) * 32 + (32 - top.leading_zeros())
    }

    fn bit(&self, i: u32) -> u128 {
        self.0.get((i / 32) as usize).map_or(0, |d| (d >> (i % 32) & 1) as u128)
    }

    /// The 126 bits from bit `low` up.
    fn window(&self, low: i64) -> u128 {
        (0..126).filter(|i| low + i >= 0).fold(0, |acc, i| acc | self.bit((low + i) as u32) << i)
    }
}

/// `floor(10^e * 2^(125 - l)) + 1` with `l = floor(log2(10^e))`: the 126
/// top bits of `10^e`, rounded up; and `l`.
fn power_of_ten(e: i32) -> (u128, i32) {
    let mut power = Natural(vec![1]);
    for _ in 0..e.unsigned_abs() {
        power.times(10);
    }
    let l = power.bits() as i32 - 1;
    if e >= 0 {
        return (power.window(l as i64 - 125) + 1, l);
    }
    // 2^(126 + l) / 10^-e has 126 bits: 10^-e is between 2^l and 2^(l+1).
    let mut n = Natural(vec![0; (126 + l as usize) / 32 + 1]);
    n.0[(126 + l as usize) / 32] = 1 << ((126 + l) % 32);
    for _ in 0..-e {
        n.divide(10);
    }
    (n.window(0) + 1, -(l + 1))
}

/// The table of the powers of ten: for each, the high and the low 63 bits
/// of its 126 bits, and `floor(log2)` of the power.
fn table(f: &Fb) -> String {
    let name = "jvm.powers_of_ten";
    if !f.w.has_data(name) {
        let mut bytes = vec![];
        for e in MIN_POWER..=MAX_POWER {
            let (g, l) = power_of_ten(e);
            crate::bytes::u64(f.w.order(), &mut bytes, (g >> 63) as u64);
            crate::bytes::u64(f.w.order(), &mut bytes, g as u64 & MASK63 as u64);
            crate::bytes::u64(f.w.order(), &mut bytes, l as u64);
        }
        f.w.add_data(Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs: vec![],
        });
    }
    name.into()
}

/// `(a, b) -> high`: the high 64 bits of the unsigned product.
fn mulhi(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    let low = 0xffff_ffffi64;
    let (a1, a0, b1, b0) = (a.lshr(32), a & low, b.lshr(32), b & low);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let middle = p00.lshr(32) + (p01 & low) + (p10 & low);
    f.ret(p11 + p01.lshr(32) + p10.lshr(32) + middle.lshr(32));
}

/// `(g1, g0, c) -> v`: the product of `c` and the 126 bits `g1 * 2^63 +
/// g0`, shifted right by 126, with one more bit at the bottom: whether
/// anything was lost.
fn scale(f: &Fb) {
    let (g1, g0, c) = (f.param(0), f.param(1), f.param(2));
    let x1 = f.h("mulhi", &[g0, c]);
    let y0 = g1 * c;
    let y1 = f.h("mulhi", &[g1, c]);
    let z = y0.lshr(1) + x1;
    let high = y1 + z.lshr(63);
    f.ret(high | ((z & MASK63) + MASK63).lshr(63));
}

/// `(c, q, irregular, exponent) -> digits`: the shortest decimal of
/// `c * 2^q`, as `digits * 10^exponent`, the exponent written through
/// the pointer. `irregular` says that the number is a power of two whose
/// lower neighbour is closer than the upper one.
fn shortest(f: &Fb) {
    let (c, q, irregular, exponent) = (f.param(0), f.param(1).long(), f.param(2).ne(0), f.param(3));
    let out = c & 1;
    let cb = c << 2;
    let cbr = cb + 2;
    let cbl = f.select(irregular, cb - 1, cb - 2);
    let k = (q * LOG10_2 + f.select(irregular, f.i64(LOG10_3_4), f.i64(0))) >> 41;
    exponent.store(0, k.int());
    let entry = f.addr(table(f)).offset((k.neg() - MIN_POWER as i64) * 24);
    let (g1, g0) = (entry.load(I64, 0), entry.load(I64, 8));
    // 2^h scales the products so that their two low bits are the
    // quarter and the sticky bit.
    let h = q + entry.load(I64, 16) + 2;
    let vb = f.h("scale", &[g1, g0, cb << h]);
    let vbl = f.h("scale", &[g1, g0, cbl << h]);
    let vbr = f.h("scale", &[g1, g0, cbr << h]);
    let s = vb.lshr(2);
    f.if_(s.uge(100), || {
        // A multiple of 10^(k+1) in the interval: at most one is.
        let below = s.udiv(10) * 10;
        let above = below + 10;
        let low_in = (vbl + out).ule(below << 2);
        let high_in = ((above << 2) + out).ule(vbr);
        f.if_(low_in.ne(high_in), || f.ret(f.select(low_in, below, above)));
    });
    let t = s + 1;
    let low_in = (vbl + out).ule(s << 2);
    let high_in = ((t << 2) + out).ule(vbr);
    f.if_(low_in.ne(high_in), || f.ret(f.select(low_in, s, t)));
    // Both are in: the closest, the even one in a tie.
    let middle = (s + t) << 1;
    f.ret(f.select(vb.ult(middle) | (vb.eq(middle) & (s & 1).eq(0)), s, t));
}

/// Stores ASCII text at `at` as UTF-16 and returns its length.
fn put<'a>(f: &'a Fb<'a>, at: V<'a>, text: &str) -> V<'a> {
    for (i, c) in text.bytes().enumerate() {
        at.store(2 * i as i32, f.iconst(I16, c as i64));
    }
    f.i32(text.len() as i64)
}

/// `(buffer, negative, digits, exponent) -> length`: writes `digits *
/// 10^exponent` as `Double.toString` lays it out; the buffer has room for
/// 26 code units.
fn decimal_chars(f: &Fb) {
    let (buffer, negative) = (f.param(0), f.param(1));
    let digits = f.var_of(f.param(2));
    let exponent = f.var_of(f.param(3));
    f.while_(
        || digits.get().urem(10).eq(0),
        || {
            digits.set(digits.get().udiv(10));
            exponent.add(1);
        },
    );
    // The digits, the first at `first`.
    let text = f.slot(40, 2);
    let first = f.var_of(f.i32(20));
    f.loop_(|| {
        first.add(-1);
        text.index(first.get(), 2).store(0, (digits.get().urem(10) + '0' as i64).trunc(I16));
        digits.set(digits.get().udiv(10));
        f.if_(digits.get().eq(0), || f.break_());
    });
    let n = f.i32(20) - first.get();
    let digit = map(|i| text.index(first.get() + i, 2).load(I16, 0));
    let at = f.var(I32);
    let emit = sink(|c| {
        buffer.index(at.get(), 2).store(0, c);
        at.add(1);
    });
    let ascii = |c: char| f.iconst(I16, c as i64);
    // Emits the digits from `from` on, or a zero when there is none.
    let rest = sink(|from| {
        let i = f.var_of(from);
        f.if_(from.sge(n), || emit(ascii('0')));
        f.while_(
            || i.get().slt(n),
            || {
                emit(digit(i.get()));
                i.add(1);
            },
        );
    });
    f.if_(negative.ne(0), || emit(ascii('-')));
    // The exponent of the first digit.
    let e = exponent.get() + n - 1;
    f.if_else(
        e.sge(-3) & e.slt(7),
        || {
            f.if_else(
                e.sge(0),
                || {
                    let i = f.var(I32);
                    f.while_(
                        || i.get().sle(e),
                        || {
                            f.if_else(i.get().slt(n), || emit(digit(i.get())), || emit(ascii('0')));
                            i.add(1);
                        },
                    );
                    emit(ascii('.'));
                    rest(e + 1);
                },
                || {
                    emit(ascii('0'));
                    emit(ascii('.'));
                    let zeros = f.var_of(e.neg() - 1);
                    f.while_(
                        || zeros.get().sgt(0),
                        || {
                            emit(ascii('0'));
                            zeros.add(-1);
                        },
                    );
                    rest(f.i32(0));
                },
            );
        },
        || {
            emit(digit(f.i32(0)));
            emit(ascii('.'));
            rest(f.i32(1));
            emit(ascii('E'));
            at.set(at.get() + f.h("long_chars", &[buffer.index(at.get(), 2), e.long()]));
        },
    );
    f.ret(at.get());
}

/// The text of a float of `bits` bits whose fraction has `fraction` bits.
fn chars<'a>(f: &'a Fb<'a>, bits: V<'a>, fraction: i64) {
    let buffer = f.param(0);
    let width = bits.ty().bits() as i64;
    let bits = bits.zext(I64);
    let negative = bits.lshr(width - 1).int();
    let top = (1i64 << (width - 1 - fraction)) - 1;
    let e = bits.lshr(fraction) & top;
    let m = bits & ((1i64 << fraction) - 1);
    let signed = |text: &'static str| {
        f.if_(negative.ne(0), || f.ret(put(f, buffer, &format!("-{text}"))));
        f.ret(put(f, buffer, text))
    };
    f.if_(e.eq(top), || {
        f.if_(m.ne(0), || f.ret(put(f, buffer, "NaN")));
        signed("Infinity")
    });
    f.if_((e | m).eq(0), || signed("0.0"));
    // The exponent of the lowest bit of a subnormal number.
    let lowest = 2 - (top >> 1) - fraction - 1;
    let exponent = f.slot(8, 8);
    let digits = f.var(I64);
    f.if_else(
        e.ne(0),
        || {
            let irregular = (m.eq(0) & e.ugt(1)).zext(I32);
            let q = (e + (lowest - 1)).int();
            digits.set(f.h("shortest", &[m | (1i64 << fraction), q, irregular, exponent]));
        },
        || {
            // The smallest subnormal numbers have one digit: the second
            // comes from ten times the number, one exponent lower.
            let tiny = if fraction == 52 { 3 } else { 8 };
            f.if_else(
                m.ult(tiny),
                || {
                    digits.set(f.h("shortest", &[m * 10, f.i32(lowest), f.i32(0), exponent]));
                    exponent.store(0, exponent.load(I32, 0) - 1);
                },
                || digits.set(f.h("shortest", &[m, f.i32(lowest), f.i32(0), exponent])),
            );
        },
    );
    f.ret(f.h("decimal_chars", &[buffer, negative, digits.get(), exponent.load(I32, 0)]));
}

/// `(buffer, value) -> length`: `Double.toString` as UTF-16; the buffer
/// has room for 26 code units.
fn double_chars(f: &Fb) {
    chars(f, f.param(1).bitcast(I64), 52);
}

/// `(buffer, value) -> length`: `Float.toString`.
fn float_chars(f: &Fb) {
    chars(f, f.param(1).bitcast(I32), 23);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powers_of_ten() {
        assert_eq!(power_of_ten(0), (1 << 125 | 1, 0));
        assert_eq!(power_of_ten(1), ((10 << 122) + 1, 3));
        assert_eq!(power_of_ten(3), ((1000 << 116) + 1, 9));
        // 2^129 / 10 is (2^128 - 1) / 5, which is exact, and a bit more.
        assert_eq!(power_of_ten(-1), (u128::MAX / 5 + 1, -4));
        for e in MIN_POWER..=MAX_POWER {
            let (g, l) = power_of_ten(e);
            assert_eq!(g >> 125, 1, "10^{e}");
            // floor(log2(10^e)), from the logarithm in floating point:
            // no power of ten but 1 is close to a power of two.
            assert_eq!(l, (e as f64 * std::f64::consts::LOG2_10).floor() as i32, "10^{e}");
        }
    }

    #[test]
    fn logarithms() {
        for q in -1130..=1030i64 {
            let exact = (q as f64 * std::f64::consts::LOG10_2).floor() as i64;
            assert_eq!((q * LOG10_2) >> 41, exact, "2^{q}");
            let exact = (q as f64 * std::f64::consts::LOG10_2 + 0.75f64.log10()).floor() as i64;
            assert_eq!((q * LOG10_2 + LOG10_3_4) >> 41, exact, "3/4 * 2^{q}");
        }
    }
}
