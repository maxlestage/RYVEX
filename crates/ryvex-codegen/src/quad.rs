//! The constants of a `long double` of 128 bits (IEEE 754 binary128): the
//! exact conversion of its literals, decimal and hexadecimal, and the
//! arithmetic of constant expressions, rounded to nearest, ties to even, as
//! a program does it when it runs. The front-end of C and that of LLVM IR
//! read their constants with it.
//!
//! Every operation is done exactly, on integers as large as it takes
//! ([`Big`]), and rounded once ([`round`]): a decimal literal is the
//! fraction of its digits and a power of ten, a sum or a product is an
//! integer times a power of two, a quotient a fraction. The same functions
//! serve the formats of `double` and `float` ([`Format`]), which is how
//! they are tested against the arithmetic of the machine.

use std::cmp::Ordering;

/// An IEEE 754 binary format: the bits of its significand, the implicit
/// one included, and of its exponent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub mant: u32,
    pub ebits: u32,
}

/// binary128, the `long double` of 128 bits.
pub const QUAD: Format = Format { mant: 113, ebits: 15 };
/// binary64, `double`.
pub const DOUBLE: Format = Format { mant: 53, ebits: 11 };
/// binary32, `float`.
pub const SINGLE: Format = Format { mant: 24, ebits: 8 };
/// `_Float16`, in the 16 low bits.
pub const HALF: Format = Format { mant: 11, ebits: 5 };
/// The extended format of x87, the `long double` of x86-64 and i686 Linux:
/// 64 bits of significand, 15 of exponent. The functions here see its
/// integer bit as implicit, as in the formats of IEEE 754 (79 bits, the
/// sign at bit 78); in memory it is explicit ([`x87_memory`]).
pub const X87: Format = Format { mant: 64, ebits: 15 };

impl Format {
    fn emax(self) -> i64 {
        (1i64 << (self.ebits - 1)) - 1
    }

    fn emin(self) -> i64 {
        1 - self.emax()
    }

    fn sign_bit(self) -> u128 {
        1u128 << (self.mant - 1 + self.ebits)
    }

    fn frac_mask(self) -> u128 {
        (1u128 << (self.mant - 1)) - 1
    }

    fn exp_field(self, bits: u128) -> i64 {
        ((bits >> (self.mant - 1)) & ((1u128 << self.ebits) - 1)) as i64
    }

    fn infinity(self, neg: bool) -> u128 {
        let inf = ((1u128 << self.ebits) - 1) << (self.mant - 1);
        if neg { inf | self.sign_bit() } else { inf }
    }

    /// The quiet NaN with no payload, positive.
    fn nan(self) -> u128 {
        self.infinity(false) | (1u128 << (self.mant - 2))
    }
}

/// What the bits of a number of a format are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parts {
    Nan,
    Inf(bool),
    /// The sign, and the value `m * 2^e`.
    Finite(bool, u128, i64),
}

fn decode(bits: u128, f: Format) -> Parts {
    let neg = bits & f.sign_bit() != 0;
    let exp = f.exp_field(bits);
    let frac = bits & f.frac_mask();
    let all = (1i64 << f.ebits) - 1;
    if exp == all {
        return if frac == 0 { Parts::Inf(neg) } else { Parts::Nan };
    }
    let shift = f.mant as i64 - 1;
    if exp == 0 {
        Parts::Finite(neg, frac, f.emin() - shift)
    } else {
        Parts::Finite(neg, frac | (1u128 << shift), exp - f.emax() - shift)
    }
}

/// An unsigned integer of any size: its 32-bit limbs, the lowest first, no
/// zero at the top.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_u128(mut x: u128) -> Big {
        let mut v = vec![];
        while x != 0 {
            v.push(x as u32);
            x >>= 32;
        }
        Big(v)
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// The number of its bits.
    fn bits(&self) -> i64 {
        match self.0.last() {
            None => 0,
            Some(&top) => 32 * (self.0.len() as i64 - 1) + (32 - top.leading_zeros() as i64),
        }
    }

    fn shl(&self, n: i64) -> Big {
        if self.is_zero() {
            return self.clone();
        }
        let (words, bits) = ((n / 32) as usize, (n % 32) as u32);
        let mut v = vec![0u32; words];
        let mut carry = 0u32;
        for &x in &self.0 {
            v.push(if bits == 0 { x } else { (x << bits) | carry });
            carry = if bits == 0 { 0 } else { x >> (32 - bits) };
        }
        v.push(carry);
        let mut b = Big(v);
        b.trim();
        b
    }

    fn mul_small(&mut self, m: u32) {
        let mut carry = 0u64;
        for x in &mut self.0 {
            let p = *x as u64 * m as u64 + carry;
            *x = p as u32;
            carry = p >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
    }

    fn add_small(&mut self, a: u32) {
        let mut carry = a as u64;
        for x in &mut self.0 {
            if carry == 0 {
                return;
            }
            let s = *x as u64 + carry;
            *x = s as u32;
            carry = s >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
    }

    fn mul(&self, other: &Big) -> Big {
        let mut v = vec![0u32; self.0.len() + other.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.0.iter().enumerate() {
                let t = v[i + j] as u64 + a as u64 * b as u64 + carry;
                v[i + j] = t as u32;
                carry = t >> 32;
            }
            v[i + other.0.len()] = carry as u32;
        }
        let mut b = Big(v);
        b.trim();
        b
    }

    fn add(&self, other: &Big) -> Big {
        let n = self.0.len().max(other.0.len());
        let mut v = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let s = *self.0.get(i).unwrap_or(&0) as u64 + *other.0.get(i).unwrap_or(&0) as u64 + carry;
            v.push(s as u32);
            carry = s >> 32;
        }
        v.push(carry as u32);
        let mut b = Big(v);
        b.trim();
        b
    }

    /// `self - other`, which is not negative.
    fn sub(&self, other: &Big) -> Big {
        let mut v = self.0.clone();
        let mut borrow = 0i64;
        for (i, x) in v.iter_mut().enumerate() {
            let d = *x as i64 - *other.0.get(i).unwrap_or(&0) as i64 - borrow;
            borrow = i64::from(d < 0);
            *x = d.rem_euclid(1 << 32) as u32;
        }
        let mut b = Big(v);
        b.trim();
        b
    }

    fn cmp(&self, other: &Big) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    fn pow10(n: u32) -> Big {
        let mut b = Big::from_u128(1);
        for _ in 0..n / 9 {
            b.mul_small(1_000_000_000);
        }
        b.mul_small(10u32.pow(n % 9));
        b
    }

    /// The quotient, which must hold in 128 bits, and whether something
    /// is left.
    fn div(&self, d: &Big) -> (u128, bool) {
        let mut rem = self.clone();
        let mut q = 0u128;
        let top = (self.bits() - d.bits()).max(0);
        for i in (0..=top).rev() {
            let s = d.shl(i);
            if rem.cmp(&s) != Ordering::Less {
                rem = rem.sub(&s);
                q |= 1u128 << i;
            }
        }
        (q, !rem.is_zero())
    }
}

/// `num / den * 2^e2`, with its sign, rounded to nearest (ties to even) in
/// a format: its bits. `den` is not zero.
fn round(neg: bool, num: &Big, den: &Big, e2: i64, f: Format) -> u128 {
    let sign = if neg { f.sign_bit() } else { 0 };
    if num.is_zero() {
        return sign;
    }
    let mant = f.mant as i64;
    // A quotient of at least `mant + 2` bits: the significand, the bit
    // that rounds it, and one more.
    let s = mant + 2 - (num.bits() - den.bits());
    let (q, sticky) = if s >= 0 { num.shl(s).div(den) } else { num.div(&den.shl(-s)) };
    let qb = 128 - q.leading_zeros() as i64;
    let exp = qb - 1 + e2 - s;
    if exp > f.emax() {
        return f.infinity(neg);
    }
    let mut drop = qb - mant;
    if exp < f.emin() {
        drop += f.emin() - exp;
    }
    let kept = if drop > qb {
        0
    } else {
        let kept = q >> drop;
        let rest = q & ((1u128 << drop) - 1);
        let half = 1u128 << (drop - 1);
        let up = rest > half || (rest == half && (sticky || kept & 1 == 1));
        kept + u128::from(up)
    };
    let bits = if exp < f.emin() {
        // A subnormal number, or the least normal one it rounds up to.
        kept
    } else {
        (((exp + f.emax() - 1) as u128) << (mant - 1)) + kept
    };
    if f.exp_field(bits) == (1i64 << f.ebits) - 1 || bits >> (mant - 1 + f.ebits as i64) != 0 {
        return f.infinity(neg);
    }
    sign | bits
}

/// The value `m * 2^e`, with its sign, in a format.
fn exact(neg: bool, m: Big, e: i64, f: Format) -> u128 {
    round(neg, &m, &Big::from_u128(1), e, f)
}

/// The bits of a decimal or hexadecimal floating constant (without its
/// suffix: `1.5e3`, `0x1.8p3`), rounded to the format. `None` if it is not
/// one.
pub fn parse(text: &str, f: Format) -> Option<u128> {
    let lower = text.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        let (m, e) = hex.split_once('p')?;
        let e: i64 = e.parse().ok()?;
        let (int, frac) = m.split_once('.').unwrap_or((m, ""));
        if int.is_empty() && frac.is_empty() {
            return None;
        }
        let mut n = Big(vec![]);
        for c in int.chars().chain(frac.chars()) {
            n.mul_small(16);
            n.add_small(c.to_digit(16)?);
        }
        let e2 = e.saturating_sub(4 * frac.len() as i64);
        return Some(scaled(n, e2, f));
    }
    let (m, e) = match lower.split_once('e') {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => (&lower[..], 0),
    };
    let (int, frac) = m.split_once('.').unwrap_or((m, ""));
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let mut n = Big(vec![]);
    let mut digits = 0i64;
    for c in int.chars().chain(frac.chars()) {
        let d = c.to_digit(10)?;
        if n.is_zero() && d == 0 {
            continue;
        }
        n.mul_small(10);
        n.add_small(d);
        digits += 1;
    }
    if n.is_zero() {
        return Some(0);
    }
    let e10 = e.saturating_sub(frac.len() as i64);
    // Far beyond the range of any format: infinite, or zero.
    let magnitude = digits.saturating_add(e10);
    if magnitude > 5000 {
        return Some(f.infinity(false));
    }
    if magnitude < -5000 {
        return Some(0);
    }
    Some(if e10 >= 0 {
        exact(false, n.mul(&Big::pow10(e10 as u32)), 0, f)
    } else {
        round(false, &n, &Big::pow10((-e10) as u32), 0, f)
    })
}

/// `n * 2^e2`, with no exponent too large to work with.
fn scaled(n: Big, e2: i64, f: Format) -> u128 {
    if n.is_zero() {
        return 0;
    }
    let top = n.bits().saturating_add(e2);
    if top > 20000 {
        return f.infinity(false);
    }
    if top < -20000 {
        return 0;
    }
    exact(false, n, e2, f)
}

/// A quiet NaN of a format, positive, with the low bits of `payload` below
/// its quiet bit, as `__builtin_nan` gives it.
pub fn nan(payload: u128, f: Format) -> u128 {
    f.nan() | (payload & (f.frac_mask() >> 1))
}

/// A signaling NaN of a format, positive, with the low bits of `payload`, as
/// `__builtin_nans` gives it: the bit below the quiet one where they are all
/// zeros, which would be an infinity.
pub fn signaling_nan(payload: u128, f: Format) -> u128 {
    let quiet = 1u128 << (f.mant - 2);
    let payload = payload & (quiet - 1);
    f.infinity(false) | if payload == 0 { quiet >> 1 } else { payload }
}

/// A number of one format in another (a NaN stays a NaN, quiet, its
/// payload kept from the top).
pub fn convert(bits: u128, from: Format, to: Format) -> u128 {
    match decode(bits, from) {
        Parts::Nan => {
            let neg = bits & from.sign_bit() != 0;
            let payload = bits & from.frac_mask();
            let payload =
                if to.mant >= from.mant { payload << (to.mant - from.mant) } else { payload >> (from.mant - to.mant) };
            let nan = to.nan() | payload;
            if neg { nan | to.sign_bit() } else { nan }
        }
        Parts::Inf(neg) => to.infinity(neg),
        Parts::Finite(neg, m, e) => exact(neg, Big::from_u128(m), e, to),
    }
}

/// An integer of 128 bits, signed or not, in a format.
pub fn from_int(v: u128, signed: bool, f: Format) -> u128 {
    let neg = signed && (v as i128) < 0;
    let mag = if neg { (v as i128).unsigned_abs() } else { v };
    exact(neg, Big::from_u128(mag), 0, f)
}

/// The integer part of a number, as an integer of 128 bits, signed or
/// not: towards zero, the values out of range saturated, a NaN 0 (C leaves
/// them undefined).
pub fn to_int(bits: u128, signed: bool, f: Format) -> u128 {
    let (neg, m, e) = match decode(bits, f) {
        Parts::Nan => return 0,
        Parts::Inf(neg) => (neg, u128::MAX, 0),
        Parts::Finite(neg, m, e) => (neg, m, e),
    };
    let mag: Option<u128> = if e >= 0 {
        if m != 0 && (e >= 128 || m.leading_zeros() < e as u32) { None } else { Some(m << e.min(127)) }
    } else if e <= -128 {
        Some(0)
    } else {
        Some(m >> -e)
    };
    match (signed, neg) {
        (false, true) => 0,
        (false, false) => mag.unwrap_or(u128::MAX),
        (true, false) => mag.filter(|&x| x <= i128::MAX as u128).unwrap_or(i128::MAX as u128),
        (true, true) => match mag {
            Some(x) if x <= 1u128 << 127 => (x as i128).wrapping_neg() as u128,
            _ => i128::MIN as u128,
        },
    }
}

/// A class of floats, as the macros of `<math.h>` tell them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatClass {
    Nan,
    Infinite,
    Finite,
    Normal,
    Subnormal,
    Zero,
    /// The sign bit set, of a zero or a NaN too (`signbit`).
    Negative,
}

/// Whether a number is of a class.
pub fn is(bits: u128, class: FloatClass, f: Format) -> bool {
    let (exp, all) = (f.exp_field(bits), (1i64 << f.ebits) - 1);
    let frac = bits & f.frac_mask();
    match class {
        FloatClass::Nan => exp == all && frac != 0,
        FloatClass::Infinite => exp == all && frac == 0,
        FloatClass::Finite => exp != all,
        FloatClass::Normal => exp != all && exp != 0,
        FloatClass::Subnormal => exp == 0 && frac != 0,
        FloatClass::Zero => exp == 0 && frac == 0,
        FloatClass::Negative => bits & f.sign_bit() != 0,
    }
}

/// Whether a number is zero, of either sign.
pub fn is_zero(bits: u128, f: Format) -> bool {
    bits & !f.sign_bit() == 0
}

pub fn neg(bits: u128, f: Format) -> u128 {
    bits ^ f.sign_bit()
}

/// The order of two numbers; `None` when one is a NaN.
pub fn compare(a: u128, b: u128, f: Format) -> Option<Ordering> {
    let (pa, pb) = (decode(a, f), decode(b, f));
    if pa == Parts::Nan || pb == Parts::Nan {
        return None;
    }
    if is_zero(a, f) && is_zero(b, f) {
        return Some(Ordering::Equal);
    }
    // The magnitudes order as their bits do.
    let key = |x: u128| {
        let mag = (x & !f.sign_bit()) as i128;
        if x & f.sign_bit() != 0 { -mag } else { mag }
    };
    Some(key(a).cmp(&key(b)))
}

/// The 80 bits of a number of [`X87`] in memory, from those the functions
/// here give: the sign and the exponent in bits 64 to 79, the integer bit
/// (bit 63) set but for zeros and subnormal numbers.
pub fn x87_memory(bits: u128) -> u128 {
    let frac = bits & ((1u128 << 63) - 1);
    let sign_exp = bits >> 63;
    let integer = u128::from(sign_exp & 0x7fff != 0);
    (sign_exp << 64) | (integer << 63) | frac
}

/// The bits of a number of a format as they are in memory: those of
/// [`x87_memory`] for [`X87`], the same bits for the others.
pub fn memory(bits: u128, f: Format) -> u128 {
    if f == X87 { x87_memory(bits) } else { bits }
}

/// The arithmetic operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

/// `a op b`, rounded once.
pub fn arith(op: Op, a: u128, b: u128, f: Format) -> u128 {
    let b = if op == Op::Sub { neg(b, f) } else { b };
    let (pa, pb) = (decode(a, f), decode(b, f));
    match (op, pa, pb) {
        (_, Parts::Nan, _) => a | f.nan(),
        (_, _, Parts::Nan) => b | f.nan(),
        (Op::Add | Op::Sub, Parts::Inf(x), Parts::Inf(y)) => {
            if x == y {
                a
            } else {
                f.nan()
            }
        }
        (Op::Add | Op::Sub, Parts::Inf(_), _) => a,
        (Op::Add | Op::Sub, _, Parts::Inf(_)) => b,
        (Op::Add | Op::Sub, Parts::Finite(na, ma, ea), Parts::Finite(nb, mb, eb)) => {
            let e = ea.min(eb);
            let x = Big::from_u128(ma).shl(ea - e);
            let y = Big::from_u128(mb).shl(eb - e);
            if na == nb {
                return round(na, &x.add(&y), &Big::from_u128(1), e, f);
            }
            match x.cmp(&y) {
                // An exact zero is positive, when rounding to nearest.
                Ordering::Equal => 0,
                Ordering::Greater => exact(na, x.sub(&y), e, f),
                Ordering::Less => exact(nb, y.sub(&x), e, f),
            }
        }
        (Op::Mul, Parts::Inf(x), Parts::Inf(y)) => f.infinity(x != y),
        (Op::Mul, Parts::Inf(x), Parts::Finite(y, m, _)) | (Op::Mul, Parts::Finite(y, m, _), Parts::Inf(x)) => {
            if m == 0 { f.nan() } else { f.infinity(x != y) }
        }
        (Op::Mul, Parts::Finite(na, ma, ea), Parts::Finite(nb, mb, eb)) => {
            exact(na != nb, Big::from_u128(ma).mul(&Big::from_u128(mb)), ea + eb, f)
        }
        (Op::Div, Parts::Inf(_), Parts::Inf(_)) => f.nan(),
        (Op::Div, Parts::Inf(x), Parts::Finite(y, ..)) => f.infinity(x != y),
        (Op::Div, Parts::Finite(x, ..), Parts::Inf(y)) => {
            if x != y {
                f.sign_bit()
            } else {
                0
            }
        }
        (Op::Div, Parts::Finite(na, ma, ea), Parts::Finite(nb, mb, eb)) => {
            if mb == 0 {
                return if ma == 0 { f.nan() } else { f.infinity(na != nb) };
            }
            round(na != nb, &Big::from_u128(ma), &Big::from_u128(mb), ea - eb, f)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(x: f64) -> u128 {
        x.to_bits() as u128
    }

    fn random(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// Decimal constants rounded as Rust rounds them, for `double` and
    /// `float`: the same rounding serves binary128.
    #[test]
    fn decimal_constants_round_as_the_machine() {
        let fixed = [
            "0.1",
            "1",
            "1.5",
            "2.2250738585072014e-308",
            "4.9406564584124654e-324",
            "2.4703282292062327e-324",
            "2.4703282292062328e-324",
            "1.7976931348623157e308",
            "1.7976931348623159e308",
            "123456789012345678901234567890",
            "9007199254740993",
            "9007199254740995",
            "0.000001",
            "1e-400",
            "1e400",
            "3.4028235e38",
            "1.4e-45",
            "7.0064923216240854e-46",
            "0.30000000000000004",
            ".5",
            "5.",
            "0e10",
            "1e-320",
        ];
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut texts: Vec<String> = fixed.iter().map(|s| s.to_string()).collect();
        for _ in 0..3000 {
            let digits = 1 + random(&mut seed) % 25;
            let mut s: String = (0..digits).map(|_| char::from(b'0' + (random(&mut seed) % 10) as u8)).collect();
            let dot = (random(&mut seed) % (digits + 1)) as usize;
            s.insert(dot, '.');
            let e = (random(&mut seed) % 700) as i64 - 350;
            texts.push(format!("{s}e{e}"));
            texts.push(f64::from_bits(random(&mut seed) & !(1 << 63)).to_string());
        }
        for t in &texts {
            let want: f64 = t.parse().unwrap();
            assert_eq!(parse(t, DOUBLE), Some(d(want)), "{t}");
            let want: f32 = t.parse().unwrap();
            assert_eq!(parse(t, SINGLE), Some(want.to_bits() as u128), "{t} as float");
        }
        assert_eq!(parse("0x1.8p3", DOUBLE), Some(d(12.0)));
        assert_eq!(parse("0x.1p-1070", DOUBLE), Some(1));
        assert_eq!(parse("0x1p-1075", DOUBLE), Some(0));
        assert_eq!(parse("0x1.0000000000001p-1074", DOUBLE), Some(1));
    }

    /// Sums, differences, products and quotients of `double` values, and
    /// conversions, as the machine computes them.
    #[test]
    fn arithmetic_rounds_as_the_machine() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut xs: Vec<f64> = vec![0.0, -0.0, 1.0, -1.0, 0.5, 3.0, 1e308, -1e308, 5e-324, 2.2250738585072014e-308];
        xs.extend([f64::INFINITY, f64::NEG_INFINITY, f64::NAN, 1.0 + f64::EPSILON, 0.1, 1e-300, 123456.789]);
        for _ in 0..400 {
            xs.push(f64::from_bits(random(&mut seed)));
            let small = (random(&mut seed) % 2000) as f64 - 1000.0;
            xs.push(small / 7.0);
        }
        for (i, &x) in xs.iter().enumerate() {
            for &y in xs.iter().skip(i % 13).step_by(17) {
                for (op, r) in [(Op::Add, x + y), (Op::Sub, x - y), (Op::Mul, x * y), (Op::Div, x / y)] {
                    let got = arith(op, d(x), d(y), DOUBLE);
                    if r.is_nan() {
                        assert!(f64::from_bits(got as u64).is_nan(), "{x} {op:?} {y}");
                    } else {
                        assert_eq!(got, d(r), "{x:e} {op:?} {y:e}");
                    }
                }
                assert_eq!(compare(d(x), d(y), DOUBLE), x.partial_cmp(&y), "{x} <=> {y}");
            }
            if !x.is_nan() {
                assert_eq!(convert(d(x), DOUBLE, SINGLE), (x as f32).to_bits() as u128, "{x} as f32");
                let back = convert(convert(d(x), DOUBLE, QUAD), QUAD, DOUBLE);
                assert_eq!(back, d(x), "{x} through binary128");
                assert_eq!(to_int(d(x), true, DOUBLE), x as i128 as u128, "{x} as i128");
                assert_eq!(to_int(d(x), false, DOUBLE), x as u128, "{x} as u128");
            }
            let v = random(&mut seed) as u128 * random(&mut seed) as u128;
            let v = v >> (random(&mut seed) % 128);
            assert_eq!(from_int(v, false, DOUBLE), d(v as f64), "{v} as f64");
            assert_eq!(from_int(v, true, DOUBLE), d(v as i128 as f64), "{v} as i128 as f64");
        }
    }

    /// Some constants of binary128, as clang gives their bits.
    #[test]
    fn binary128_constants() {
        let q = |s: &str| parse(s, QUAD).unwrap();
        assert_eq!(q("1"), 0x3fff_0000_0000_0000_0000_0000_0000_0000);
        assert_eq!(q("0.1"), 0x3ffb_9999_9999_9999_9999_9999_9999_999a);
        assert_eq!(q("3.14159265358979323846264338327950288"), 0x4000_921f_b544_42d1_8469_898c_c517_01b8);
        assert_eq!(q("1.18973149535723176508575932662800702e+4932"), 0x7ffe_ffff_ffff_ffff_ffff_ffff_ffff_ffff);
        assert_eq!(q("6.47517511943802511092443895822764655e-4966"), 1);
        assert_eq!(q("3.36210314311209350626267781732175260e-4932"), 0x0001_0000_0000_0000_0000_0000_0000_0000);
        assert_eq!(q("1.92592994438723585305597794258492732e-34"), 0x3f8f_0000_0000_0000_0000_0000_0000_0000);
        assert_eq!(q("1e5000"), QUAD.infinity(false));
        let third = arith(Op::Div, q("1"), q("3"), QUAD);
        assert_eq!(third, 0x3ffd_5555_5555_5555_5555_5555_5555_5555);
        assert_eq!(arith(Op::Mul, third, q("3"), QUAD), q("1"));
        assert_eq!(convert(q("0.1"), QUAD, DOUBLE), d(0.1));
        assert_eq!(from_int(u128::MAX, false, QUAD), 0x407f_0000_0000_0000_0000_0000_0000_0000);
        assert_eq!(to_int(neg(q("12345678901234567890123.75"), QUAD), true, QUAD) as i128, -12345678901234567890123);
    }

    /// Constants of the extended format of x87, in memory, as GCC writes
    /// them for x86-64 (`long double x = ...;` in its assembly).
    #[test]
    fn x87_constants() {
        let x = |s: &str| x87_memory(parse(s, X87).unwrap());
        assert_eq!(x("1"), 0x3fff_8000_0000_0000_0000);
        assert_eq!(x("0.1"), 0x3ffb_cccc_cccc_cccc_cccd);
        assert_eq!(x("3.14159265358979323846264338327950288"), 0x4000_c90f_daa2_2168_c235);
        assert_eq!(x("1.18973149535723176502126385303097021e+4932"), 0x7ffe_ffff_ffff_ffff_ffff);
        assert_eq!(x("3.36210314311209350626267781732175260e-4932"), 0x0001_8000_0000_0000_0000);
        assert_eq!(x("3.64519953188247460252840593361941982e-4951"), 1);
        assert_eq!(x("1.08420217248550443400745280086994171e-19"), 0x3fc0_8000_0000_0000_0000);
        assert_eq!(x("1e5000"), 0x7fff_8000_0000_0000_0000);
        assert_eq!(x87_memory(neg(parse("2.5", X87).unwrap(), X87)), 0xc000_a000_0000_0000_0000);
        assert_eq!(x87_memory(convert(d(f64::NAN), DOUBLE, X87)), 0x7fff_c000_0000_0000_0000);
        assert_eq!(x87_memory(from_int(u64::MAX as u128, false, X87)), 0x403e_ffff_ffff_ffff_ffff);
        // 2^64 + 1 rounds to 2^64; 2^64 + 3 to 2^64 + 4.
        assert_eq!(x87_memory(from_int((1 << 64) + 1, false, X87)), 0x403f_8000_0000_0000_0000);
        assert_eq!(x87_memory(from_int((1 << 64) + 3, false, X87)), 0x403f_8000_0000_0000_0002);
        let third = arith(Op::Div, parse("1", X87).unwrap(), parse("3", X87).unwrap(), X87);
        assert_eq!(x87_memory(third), 0x3ffd_aaaa_aaaa_aaaa_aaab);
        assert_eq!(convert(third, X87, DOUBLE), d(1.0 / 3.0));
        let v = neg(parse("12345678901234567.75", X87).unwrap(), X87);
        assert_eq!(to_int(v, true, X87) as i128, -12345678901234567);
        // A NaN of a payload, as __builtin_nanl("0x1234") gives it.
        assert_eq!(x87_memory(nan(0x1234, X87)), 0x7fff_c000_0000_0000_1234);
        assert_eq!(nan(1, QUAD), 0x7fff_8000_0000_0000_0000_0000_0000_0001);
    }
}
