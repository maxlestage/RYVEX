//! The `_Complex` types: their constants, computed as clang folds them, and
//! the functions of their products and quotients where no library of the
//! compiler has them.
//!
//! A `_Complex` type is a [`Type::Record`] of a number of its own
//! ([`Type::complex`]), with two members, the real part then the imaginary
//! one: what copies a structure copies it, and what passes one passes it,
//! but where the convention of the target tells them apart ([`crate::abi`]).
//!
//! An operand of a real type is not made `_Complex` (C17 6.3.1.8, Annex G):
//! it only takes the type of the parts, so that `x * z` is two products and
//! `x + z` one sum. The product of two `_Complex` numbers is the usual
//! formula; when both parts of it are NaN, a function of the library of the
//! compiler computes it again (`__muldc3`), as it may be infinite. Their
//! quotient always is that function's (`__divdc3`).

use crate::ast::{BinOp, Expr, ExprKind, FloatClass, UnOp};
use crate::consteval::{self, Const};
use crate::quad;
use crate::types::{Type, Types};

/// The two parts of a constant expression of a `_Complex` type.
pub fn parts(e: &Expr, types: &Types) -> Option<[Const; 2]> {
    let ty = e.ty.complex_part()?;
    let m = Maths { ty, types };
    match &e.kind {
        ExprKind::Complex(re, im) => Some([consteval::eval(re, types)?, consteval::eval(im, types)?]),
        ExprKind::Cast(x) => match x.ty.complex_part() {
            Some(from) => {
                let [re, im] = parts(x, types)?;
                Some([consteval::cast(re, from, ty, types)?, consteval::cast(im, from, ty, types)?])
            }
            None => Some([consteval::cast(consteval::eval(x, types)?, &x.ty, ty, types)?, m.int(0)]),
        },
        ExprKind::Unary(op, x) => {
            let [re, im] = parts(x, types)?;
            Some(if *op == UnOp::Neg { [m.neg(re), m.neg(im)] } else { [re, m.neg(im)] })
        }
        ExprKind::Binary(op, a, b) => m.binary(*op, operand(a, types)?, operand(b, types)?),
        ExprKind::Cond(c, a, b) => parts(if consteval::known_truth(c, types)? { a } else { b }, types),
        _ => None,
    }
}

/// Whether two constant numbers, one at least `_Complex`, are equal: a real
/// one has no imaginary part, zero.
pub fn equal(a: &Expr, b: &Expr, types: &Types) -> Option<bool> {
    let ty = a.ty.complex_part().or_else(|| b.ty.complex_part())?;
    let m = Maths { ty, types };
    let ((a_re, a_im), (b_re, b_im)) = (operand(a, types)?, operand(b, types)?);
    let zero = || m.int(0);
    Some(m.equal(&a_re, &b_re) && m.equal(&a_im.unwrap_or_else(zero), &b_im.unwrap_or_else(zero)))
}

/// An operand: its real part, and its imaginary one if it is `_Complex`.
type Operand = (Const, Option<Const>);

fn operand(e: &Expr, types: &Types) -> Option<Operand> {
    if e.ty.is_complex() {
        let [re, im] = parts(e, types)?;
        return Some((re, Some(im)));
    }
    Some((consteval::eval(e, types)?, None))
}

/// The arithmetic of constants of the type `ty`, that of the parts.
struct Maths<'a> {
    ty: &'a Type,
    types: &'a Types,
}

impl Maths<'_> {
    fn format(&self) -> quad::Format {
        match self.ty {
            _ if self.types.is_quad(self.ty) => self.types.quad_format(self.ty),
            Type::Float => quad::SINGLE,
            _ => quad::DOUBLE,
        }
    }

    /// The bits of a float, in its format.
    fn bits(&self, c: &Const) -> u128 {
        match c {
            Const::Float(f) if *self.ty == Type::Float => u128::from((*f as f32).to_bits()),
            Const::Float(f) => u128::from(f.to_bits()),
            Const::Quad(q, _) => *q,
            Const::Int(_) | Const::Addr(..) => unreachable!("a part that is a float"),
        }
    }

    /// The float of these bits.
    fn of_bits(&self, bits: u128) -> Const {
        match self.ty {
            _ if self.types.is_quad(self.ty) => Const::Quad(bits, self.format()),
            Type::Float => Const::Float(f32::from_bits(bits as u32).into()),
            _ => Const::Float(f64::from_bits(bits as u64)),
        }
    }

    fn int(&self, v: u128) -> Const {
        consteval::cast(Const::Int(v), &crate::types::INT, self.ty, self.types).expect("a number")
    }

    fn is(&self, c: &Const, class: FloatClass) -> bool {
        quad::is(self.bits(c), class, self.format())
    }

    fn neg(&self, c: Const) -> Const {
        match c {
            Const::Int(v) => Const::Int(consteval::normalize(v.wrapping_neg(), self.ty, self.types)),
            Const::Float(f) => Const::Float(-f),
            Const::Quad(q, f) => Const::Quad(quad::neg(q, f), f),
            c => c,
        }
    }

    fn equal(&self, a: &Const, b: &Const) -> bool {
        match (a, b) {
            (Const::Int(a), Const::Int(b)) => a == b,
            _ => quad::compare(self.bits(a), self.bits(b), self.format()).is_some_and(|o| o.is_eq()),
        }
    }

    /// An operation on two parts; `None` for a division of integers by zero.
    fn arith(&self, op: BinOp, a: &Const, b: &Const) -> Option<Const> {
        Some(match (a, b) {
            (Const::Int(a), Const::Int(b)) => {
                let r = consteval::binary_int(op, *a, *b, self.ty, self.types)?;
                Const::Int(consteval::normalize(r, self.ty, self.types))
            }
            (Const::Float(a), Const::Float(b)) => {
                Const::Float(consteval::arith_float(op, *a, *b, *self.ty == Type::Float)?)
            }
            (Const::Quad(a, f), Const::Quad(b, _)) => {
                let op = match op {
                    BinOp::Add => quad::Op::Add,
                    BinOp::Sub => quad::Op::Sub,
                    BinOp::Mul => quad::Op::Mul,
                    BinOp::Div => quad::Op::Div,
                    _ => return None,
                };
                Const::Quad(quad::arith(op, *a, *b, *f), *f)
            }
            _ => return None,
        })
    }

    fn binary(&self, op: BinOp, (a, b): Operand, (c, d): Operand) -> Option<[Const; 2]> {
        let arith = |op, x: &Const, y: &Const| self.arith(op, x, y);
        match (op, b, d) {
            (BinOp::Add | BinOp::Sub, b, d) => {
                let im = match (b, d) {
                    (Some(b), Some(d)) => arith(op, &b, &d)?,
                    (None, Some(d)) if op == BinOp::Sub => self.neg(d),
                    (b, d) => b.or(d)?,
                };
                Some([arith(op, &a, &c)?, im])
            }
            (BinOp::Mul, Some(b), Some(d)) => self.product([a, b, c, d]),
            (BinOp::Mul, None, Some(d)) => Some([arith(op, &a, &c)?, arith(op, &a, &d)?]),
            (BinOp::Mul | BinOp::Div, Some(b), None) => Some([arith(op, &a, &c)?, arith(op, &b, &c)?]),
            (BinOp::Div, b, Some(d)) => self.quotient([a, b.unwrap_or_else(|| self.int(0)), c, d]),
            _ => None,
        }
    }

    /// `x * y + z * t`, or the difference of the two products.
    fn products(&self, sum: BinOp, [x, y, z, t]: [&Const; 4]) -> Option<Const> {
        self.arith(sum, &self.arith(BinOp::Mul, x, y)?, &self.arith(BinOp::Mul, z, t)?)
    }

    /// `v` with the sign of `of`.
    fn signed(&self, v: Const, of: &Const) -> Const {
        if self.is(of, FloatClass::Negative) { self.neg(v) } else { v }
    }

    /// 1 for an infinity, else 0, with the sign of the number: a point of
    /// the unit square in the direction of an infinite number.
    fn boxed(&self, c: &Const) -> Const {
        self.signed(self.int(self.is(c, FloatClass::Infinite).into()), c)
    }

    /// Zero with the sign of a NaN, or the number that is no NaN.
    fn known(&self, c: &Const) -> Const {
        if self.is(c, FloatClass::Nan) { self.signed(self.int(0), c) } else { c.clone() }
    }

    fn infinity(&self) -> Const {
        let f = self.format();
        self.of_bits(((1 << f.ebits) - 1) << (f.mant - 1))
    }

    fn nans(&self, [re, im]: &[Const; 2]) -> bool {
        !matches!(re, Const::Int(_)) && self.is(re, FloatClass::Nan) && self.is(im, FloatClass::Nan)
    }

    /// `(a + bi) * (c + di)`: infinite when an operand is, whatever its
    /// other part and the other operand, but zero, are (Annex G.5.1).
    fn product(&self, [a, b, c, d]: [Const; 4]) -> Option<[Const; 2]> {
        let formula = |[a, b, c, d]: [&Const; 4]| {
            Some([self.products(BinOp::Sub, [a, c, b, d])?, self.products(BinOp::Add, [a, d, b, c])?])
        };
        let r = formula([&a, &b, &c, &d])?;
        if !self.nans(&r) {
            return Some(r);
        }
        let infinite = |x: &Const| self.is(x, FloatClass::Infinite);
        let (mut a, mut b, mut c, mut d) = (a, b, c, d);
        let overflowed = [(&a, &c), (&b, &d), (&a, &d), (&b, &c)]
            .into_iter()
            .any(|(x, y)| self.arith(BinOp::Mul, x, y).is_some_and(|p| infinite(&p)));
        let (first, second) = (infinite(&a) || infinite(&b), infinite(&c) || infinite(&d));
        if first {
            (a, b, c, d) = (self.boxed(&a), self.boxed(&b), self.known(&c), self.known(&d));
        }
        if second {
            (a, b, c, d) = (self.known(&a), self.known(&b), self.boxed(&c), self.boxed(&d));
        }
        if !first && !second {
            if !overflowed {
                return Some(r);
            }
            (a, b, c, d) = (self.known(&a), self.known(&b), self.known(&c), self.known(&d));
        }
        let [re, im] = formula([&a, &b, &c, &d])?;
        let infinity = self.infinity();
        Some([self.arith(BinOp::Mul, &infinity, &re)?, self.arith(BinOp::Mul, &infinity, &im)?])
    }

    /// `(a + bi) / (c + di)`: the divisor scaled to about 1 first, and the
    /// infinities and the zeros Annex G.5.1 wants in the place of NaNs.
    fn quotient(&self, [a, b, c, d]: [Const; 4]) -> Option<[Const; 2]> {
        let formula = |[a, b, c, d]: [&Const; 4]| {
            Some([self.products(BinOp::Add, [a, c, b, d])?, self.products(BinOp::Sub, [b, c, a, d])?])
        };
        if matches!(a, Const::Int(_)) {
            let den = self.products(BinOp::Add, [&c, &c, &d, &d])?;
            let [re, im] = formula([&a, &b, &c, &d])?;
            return Some([self.arith(BinOp::Div, &re, &den)?, self.arith(BinOp::Div, &im, &den)?]);
        }
        let finite = |x: &Const| self.is(x, FloatClass::Finite);
        let infinite = |x: &Const| self.is(x, FloatClass::Infinite);
        // The exponent of the larger part of the divisor.
        let scale = match (self.exponent(&c), self.exponent(&d)) {
            _ if infinite(&c) || infinite(&d) => 0,
            (Some(x), Some(y)) => x.max(y),
            (x, y) => x.or(y).unwrap_or(0),
        };
        let (c, d) = (self.scaled(&c, -scale)?, self.scaled(&d, -scale)?);
        let den = self.products(BinOp::Add, [&c, &c, &d, &d])?;
        let [re, im] = formula([&a, &b, &c, &d])?;
        let part = |x: &Const| self.scaled(&self.arith(BinOp::Div, x, &den)?, -scale);
        let r = [part(&re)?, part(&im)?];
        if !self.nans(&r) {
            return Some(r);
        }
        let (times, [re, im]) = if self.is(&den, FloatClass::Zero) {
            if self.is(&a, FloatClass::Nan) && self.is(&b, FloatClass::Nan) {
                return Some(r);
            }
            (self.signed(self.infinity(), &c), [a, b])
        } else if (infinite(&a) || infinite(&b)) && finite(&c) && finite(&d) {
            (self.infinity(), formula([&self.boxed(&a), &self.boxed(&b), &c, &d])?)
        } else if (infinite(&c) || infinite(&d)) && finite(&a) && finite(&b) {
            (self.int(0), formula([&a, &b, &self.boxed(&c), &self.boxed(&d)])?)
        } else {
            return Some(r);
        };
        Some([self.arith(BinOp::Mul, &times, &re)?, self.arith(BinOp::Mul, &times, &im)?])
    }

    /// The exponent of 2 of a number, `None` for a zero, an infinity or a
    /// NaN.
    fn exponent(&self, c: &Const) -> Option<i32> {
        let f = self.format();
        if !self.is(c, FloatClass::Finite) || self.is(c, FloatClass::Zero) {
            return None;
        }
        if self.is(c, FloatClass::Subnormal) {
            // Made a normal number first.
            return Some(self.exponent(&self.scaled(c, f.mant as i32)?)? - f.mant as i32);
        }
        let field = self.bits(c) >> (f.mant - 1) & ((1 << f.ebits) - 1);
        Some(field as i32 - self.bias())
    }

    fn bias(&self) -> i32 {
        (1 << (self.format().ebits - 1)) - 1
    }

    /// `c` times 2 to the power `n`, by products with normal numbers.
    fn scaled(&self, c: &Const, n: i32) -> Option<Const> {
        let most = self.bias() - 1;
        let step = n.clamp(-most, most);
        let power = self.of_bits(((step + self.bias()) as u128) << (self.format().mant - 1));
        let r = self.arith(BinOp::Mul, c, &power)?;
        if step == n { Some(r) } else { self.scaled(&r, n - step) }
    }
}

/// The function of the library of the compiler (libgcc, compiler-rt) for a
/// product (`mul`) or a quotient (`div`) of numbers of parts of the type
/// `part`: `__muldc3` for `double`.
pub fn library_name(op: &str, part: &Type, types: &Types) -> String {
    let kind = match part {
        Type::Float => 's',
        _ if types.is_x87(part) => 'x',
        _ if types.is_quad(part) => 't',
        _ => 'd',
    };
    format!("__{op}{kind}c3")
}

/// The function [`own_functions`] has in its place.
pub fn own_name(op: &str, part: &Type) -> String {
    format!("__ryvex_{op}{}c3", if *part == Type::Float { 's' } else { 'd' })
}

/// The functions of the products and the quotients of `float` and `double`
/// for Windows, whose C library has none of them: C a unit that needs them
/// is compiled with, as functions of its own. They are the constants' own
/// ([`Maths::product`], [`Maths::quotient`]), but that a quotient of
/// `float` is computed in `double`, where nothing overflows.
pub fn own_functions(float: bool) -> String {
    let number = if float { "float" } else { "double" };
    let (kind, scale, scaled) = if float {
        ('s', "", ["c", "d", "(a * c + b * d) / m", "(b * c - a * d) / m"].map(String::from))
    } else {
        let scaled = |x: &str| format!("__ryvex_scaled({x}, -n)");
        ('d', SCALE, [scaled("c"), scaled("d"), scaled("(a * c + b * d) / m"), scaled("(b * c - a * d) / m")])
    };
    let [c, d, re, im] = scaled;
    let exponent = if float { "" } else { "int n = __ryvex_exponent(c, d);" };
    OWN.replace("KIND", &kind.to_string())
        .replace("NUMBER", number)
        .replace("EXPONENT", exponent)
        .replace("SCALED_C", &c)
        .replace("SCALED_D", &d)
        .replace("REAL_PART", &re)
        .replace("IMAGINARY_PART", &im)
        .replace("SCALE", scale)
}

/// The exponent of the larger part of a divisor (0 when it is zero or not
/// finite), and a number times 2 to the power `n`.
const SCALE: &str = r"
static int __ryvex_exponent(double c, double d) {
    union { double value; unsigned long long bits; } m, e;
    m.value = __builtin_fabs(c);
    e.value = __builtin_fabs(d);
    if (!(m.value >= e.value))
        m.value = e.value;
    if (__builtin_isinf(c) || __builtin_isinf(d) || !(m.value > 0))
        return 0;
    int below = 0;
    if (m.bits >> 52 == 0) {
        m.value *= 0x1p54;
        below = 54;
    }
    return (int)(m.bits >> 52) - 1023 - below;
}
static double __ryvex_scaled(double x, int n) {
    union { unsigned long long bits; double value; } power;
    for (;;) {
        int step = n > 1022 ? 1022 : n < -1022 ? -1022 : n;
        power.bits = (unsigned long long)(step + 1023) << 52;
        x *= power.value;
        if (step == n)
            return x;
        n -= step;
    }
}
";

const OWN: &str = r"SCALE
static double __ryvex_boxedKIND(double x) {
    double one = __builtin_isinf(x) ? 1 : 0;
    return __builtin_signbit(x) ? -one : one;
}
static double __ryvex_knownKIND(double x) {
    return !__builtin_isnan(x) ? x : __builtin_signbit(x) ? -0.0 : 0.0;
}
static NUMBER _Complex __ryvex_mulKINDc3(NUMBER x, NUMBER y, NUMBER z, NUMBER t) {
    double a = x, b = y, c = z, d = t;
    NUMBER ac = x * z, bd = y * t, ad = x * t, bc = y * z;
    int first = __builtin_isinf(a) || __builtin_isinf(b);
    int second = __builtin_isinf(c) || __builtin_isinf(d);
    if (first) {
        a = __ryvex_boxedKIND(a);
        b = __ryvex_boxedKIND(b);
        c = __ryvex_knownKIND(c);
        d = __ryvex_knownKIND(d);
    }
    if (second) {
        a = __ryvex_knownKIND(a);
        b = __ryvex_knownKIND(b);
        c = __ryvex_boxedKIND(c);
        d = __ryvex_boxedKIND(d);
    }
    if (!first && !second) {
        if (!__builtin_isinf(ac) && !__builtin_isinf(bd) && !__builtin_isinf(ad) && !__builtin_isinf(bc))
            return __builtin_complex(ac - bd, ad + bc);
        a = __ryvex_knownKIND(a);
        b = __ryvex_knownKIND(b);
        c = __ryvex_knownKIND(c);
        d = __ryvex_knownKIND(d);
    }
    double re = a * c - b * d, im = a * d + b * c;
    return __builtin_complex((NUMBER)(__builtin_inf() * re), (NUMBER)(__builtin_inf() * im));
}
static NUMBER _Complex __ryvex_divKINDc3(NUMBER x, NUMBER y, NUMBER z, NUMBER t) {
    double a = x, b = y, c = z, d = t;
    EXPONENT
    c = SCALED_C;
    d = SCALED_D;
    double m = c * c + d * d;
    double re = REAL_PART, im = IMAGINARY_PART;
    if (!__builtin_isnan(re) || !__builtin_isnan(im))
        return __builtin_complex((NUMBER)re, (NUMBER)im);
    if (m == 0) {
        if (!__builtin_isnan(a) || !__builtin_isnan(b)) {
            double infinity = __builtin_signbit(c) ? -__builtin_inf() : __builtin_inf();
            re = infinity * a;
            im = infinity * b;
        }
    } else if ((__builtin_isinf(a) || __builtin_isinf(b)) && __builtin_isfinite(c) && __builtin_isfinite(d)) {
        a = __ryvex_boxedKIND(a);
        b = __ryvex_boxedKIND(b);
        re = __builtin_inf() * (a * c + b * d);
        im = __builtin_inf() * (b * c - a * d);
    } else if ((__builtin_isinf(c) || __builtin_isinf(d)) && __builtin_isfinite(a) && __builtin_isfinite(b)) {
        c = __ryvex_boxedKIND(c);
        d = __ryvex_boxedKIND(d);
        re = 0.0 * (a * c + b * d);
        im = 0.0 * (b * c - a * d);
    }
    return __builtin_complex((NUMBER)re, (NUMBER)im);
}
";

#[cfg(test)]
mod tests {
    use crate::{Arch, Level, Options, compile_str};

    /// Constants of static storage, the infinite products of Annex G among
    /// them, by the bits of their parts.
    #[test]
    fn constants() {
        let text = "#define C __builtin_complex
#define INF __builtin_inf()
#define NAN __builtin_nan(\"\")
_Static_assert((1 + 2i) * (3 - 4i) == 11 + 2i && (17 + 4i) / 2 == 8 + 2i, \"integers\");
_Static_assert((1.0 + 2i) / (3 - 4i) == C(-0.2, 0.4) && ~(1 + 2i) == 1 - 2i, \"floats\");
_Static_assert(__imag__ (1.0fi * 2) == 2 && !0i && (int)(3.7 + 1i) == 3, \"parts\");
_Static_assert(__real__ (C(INF, NAN) * C(1.0, 1.0)) == INF, \"an infinite product\");
_Static_assert(__imag__ (C(NAN, INF) * C(1.0, 1.0)) == INF, \"an infinite product\");
_Static_assert(__real__ (C(1.0, 1.0) / C(0.0, 0.0)) == INF, \"over zero\");
_Static_assert(C(1.0, 2.0) / C(INF, 1.0) == 0, \"over an infinity\");
_Static_assert(C(1e300, 1e300) / C(1e300, -1e300) == 1i, \"out of the range of the squares\");
_Static_assert(C(1e4000L, 0.0L) / C(1e4000L, 0.0L) == 1, \"long double\");
double _Complex z = 1.5 - 2.5i; float _Complex f[2] = { 1i, { 3, 4, 5 } }; long double _Complex w = 1 / 2.0i;";
        for arch in [Arch::X86_64, Arch::Riscv64] {
            let options = Options::new(arch, Level::O0);
            let unit = compile_str("t.c", text, &options).unwrap_or_else(|e| panic!("{e}"));
            let data = |name: &str| unit.data.iter().find(|d| &*d.name == name).unwrap().bytes.clone();
            let f64s = |v: [f64; 2]| v.map(f64::to_le_bytes).concat();
            let f32s = |v: [f32; 4]| v.map(f32::to_le_bytes).concat();
            assert_eq!(data("z"), f64s([1.5, -2.5]));
            assert_eq!(data("f"), f32s([0.0, 1.0, 3.0, 4.0]));
            assert_eq!(data("w").len(), 32);
        }
    }

    /// The functions of the products and the quotients are in the units that
    /// need them for Windows, and only in those.
    #[test]
    fn functions_for_windows() {
        let windows = Options::for_target(crate::Target::new(Arch::X86_64, crate::Os::Windows), Level::O0);
        let own = |text: &str, options: &Options| {
            let unit = compile_str("t.c", text, options).unwrap_or_else(|e| panic!("{e}"));
            let mut names: Vec<String> = unit.functions.iter().map(|f| f.name.to_string()).collect();
            names.retain(|n| n.ends_with("c3"));
            names.sort();
            names
        };
        let double = "double _Complex f(double _Complex a, double _Complex b) { return a / b; }";
        let float = "float _Complex f(float _Complex a, float _Complex b) { return a * b; }";
        let neither = "double _Complex f(double _Complex a, double b) { return a * b + a / b; }";
        assert_eq!(own(double, &windows), ["__ryvex_divdc3"]);
        assert_eq!(own(float, &windows), ["__ryvex_mulsc3"]);
        assert_eq!(own(neither, &windows), [""; 0]);
        assert_eq!(own(double, &Options { limited_range: true, ..windows }), [""; 0]);
        assert_eq!(own(double, &Options::new(Arch::X86_64, Level::O0)), [""; 0]);
    }
}
