//! `Math` and `StrictMath`, and the float operations the IR lacks.
//!
//! Every function here gives the result of Java bit for bit: they are the
//! ones IEEE 754 or the Java specification defines exactly. `fma` is the
//! fused multiplication-addition of the IR (`vfmadd231sd`, `fmadd`...,
//! the `fma` of RYVEX's runtime on a target without it). `sqrt` is
//! computed one bit at a time on integers and rounded to nearest; the
//! remainder (`%` on floats, JLS 15.17.3) by shifting and subtracting the
//! significands, which is exact. The functions Java defines only within
//! an error bound (`pow`, `exp`, `log`, `sin`...) are not in the library:
//! a result that differs in the last bit from the one of `java` would be
//! worse than a refusal. With a JDK, those of `StrictMath` are its
//! bytecode (fdlibm, which Java defines them by), and those of `Math`
//! that `java` computes with code of the machine are refused
//! (`World::machine_math`).

use crate::emit::{Fb, V};
use crate::runtime::{Helper, plain};
use crate::world::*;
use ryvex_ir::Type;

use Type::{F32, F64, I32, I64};

const SIGN: i64 = i64::MIN;
const FRACTION: i64 = (1 << 52) - 1;
const HIDDEN: i64 = 1 << 52;

pub(super) const HELPERS: &[Helper] = &[
    plain("fmod", &[F64, F64], Some(F64), fmod),
    plain("sqrt", &[F64], Some(F64), sqrt),
    plain("floor", &[F64], Some(F64), floor),
    plain("rint", &[F64], Some(F64), rint),
];

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    if name != "java/lang/Math" && name != "java/lang/StrictMath" {
        return None;
    }
    let mut spec = ClassSpec::new(name, "java/lang/Object")
        .access(crate::classfile::ACC_FINAL)
        .static_method("sqrt", "(D)D", |f| f.ret(f.h("sqrt", &[f.param(0)])))
        .static_method("floor", "(D)D", |f| f.ret(f.h("floor", &[f.param(0)])))
        .static_method("ceil", "(D)D", |f| f.ret(f.h("floor", &[f.param(0).neg()]).neg()))
        .static_method("rint", "(D)D", |f| f.ret(f.h("rint", &[f.param(0)])))
        .static_method("round", "(D)J", round)
        .static_method("round", "(F)I", round)
        .static_method("toIntExact", "(J)I", |f| {
            let v = f.param(0);
            f.if_(v.int().long().ne(v), || overflow(f, I32));
            f.ret(v.int())
        })
        .static_method("floorDiv", "(JI)J", |f| floor_div(f, f.param(0), f.param(1).long(), false))
        .static_method("floorMod", "(JI)I", |f| floor_div(f, f.param(0), f.param(1).long(), true))
        // The exact product plus the third, rounded once: the fused
        // multiplication-addition of the IR, as `java` computes it with
        // the instruction of the machine (and the JDK with `BigDecimal`).
        .static_method("fma", "(DDD)D", fma)
        .static_method("fma", "(FFF)F", fma);
    for p in ["I", "J", "F", "D"] {
        let (unary, binary) = (format!("({p}){p}"), format!("({p}{p}){p}"));
        spec = spec
            .static_method("abs", &unary, abs)
            .static_method("max", &binary, max)
            .static_method("min", &binary, min);
    }
    for p in ["F", "D"] {
        spec = spec.static_method("signum", &format!("({p}){p}"), |f| {
            let v = f.param(0);
            let one = f.fconst(v.ty(), 1.0);
            // NaN and the zeros are their own sign.
            f.ret(f.select(v.fogt(f.zero(v.ty())), one, f.select(v.folt(f.zero(v.ty())), one.neg(), v)))
        });
    }
    for p in ["I", "J"] {
        let (unary, binary) = (format!("({p}){p}"), format!("({p}{p}){p}"));
        spec = spec
            .static_method("floorDiv", &binary, |f| floor_div(f, f.param(0), f.param(1), false))
            .static_method("floorMod", &binary, |f| floor_div(f, f.param(0), f.param(1), true))
            .static_method("addExact", &binary, |f| {
                let (a, b) = (f.param(0), f.param(1));
                let r = a + b;
                // The sum overflows when its sign differs from both signs.
                f.if_(((a ^ r) & (b ^ r)).slt(0), || overflow(f, a.ty()));
                f.ret(r)
            })
            .static_method("subtractExact", &binary, |f| {
                let (a, b) = (f.param(0), f.param(1));
                let r = a - b;
                f.if_(((a ^ b) & (a ^ r)).slt(0), || overflow(f, a.ty()));
                f.ret(r)
            })
            .static_method("multiplyExact", &binary, |f| {
                let (a, b) = (f.param(0), f.param(1));
                if a.ty() == I32 {
                    let r = a.long() * b.long();
                    f.if_(r.int().long().ne(r), || overflow(f, I32));
                    f.ret(r.int())
                } else {
                    let r = a * b;
                    let smallest = f.i64(i64::MIN);
                    f.if_((a.eq(-1) & b.eq(smallest)) | (b.eq(-1) & a.eq(smallest)), || overflow(f, I64));
                    // No division overflows here: the case above is gone.
                    f.if_(a.ne(0) & a.ne(-1), || f.if_(r.sdiv(a).ne(b), || overflow(f, I64)));
                    f.ret(r)
                }
            })
            .static_method("negateExact", &unary, |f| {
                let a = f.param(0);
                f.if_(a.eq(a.neg()) & a.ne(0), || overflow(f, a.ty()));
                f.ret(a.neg())
            })
            .static_method("incrementExact", &unary, |f| {
                let a = f.param(0);
                f.if_((a + 1).slt(a), || overflow(f, a.ty()));
                f.ret(a + 1)
            })
            .static_method("decrementExact", &unary, |f| {
                let a = f.param(0);
                f.if_((a - 1).sgt(a), || overflow(f, a.ty()));
                f.ret(a - 1)
            });
    }
    Some(spec)
}

fn fma(f: &Fb) {
    f.ret(f.fma(f.param(0), f.param(1), f.param(2)));
}

/// Throws the `ArithmeticException` of an exact operation.
fn overflow(f: &Fb, ty: Type) {
    let text = if ty == I32 { "integer overflow" } else { "long overflow" };
    f.throw_new("java/lang/ArithmeticException", f.lit(text));
}

fn abs(f: &Fb) {
    let v = f.param(0);
    f.ret(match v.ty() {
        F32 => (v.bitcast(I32) & 0x7fff_ffff).bitcast(F32),
        F64 => (v.bitcast(I64) & i64::MAX).bitcast(F64),
        _ => f.select(v.slt(0), v.neg(), v),
    });
}

/// `Math.max` of two floats: NaN if one is, and the positive zero above
/// the negative one.
pub(super) fn fmax<'a>(a: V<'a>, b: V<'a>) -> V<'a> {
    let f = a.f;
    let int = if a.ty() == F32 { I32 } else { I64 };
    let zeros = (a.bitcast(int) & b.bitcast(int)).bitcast(a.ty());
    let ordered = f.select(a.foeq(b), zeros, f.select(a.fogt(b), a, b));
    f.select(a.fune(a), a, f.select(b.fune(b), b, ordered))
}

/// `Math.min` of two floats: see [`fmax`].
pub(super) fn fmin<'a>(a: V<'a>, b: V<'a>) -> V<'a> {
    let f = a.f;
    let int = if a.ty() == F32 { I32 } else { I64 };
    let zeros = (a.bitcast(int) | b.bitcast(int)).bitcast(a.ty());
    let ordered = f.select(a.foeq(b), zeros, f.select(a.folt(b), a, b));
    f.select(a.fune(a), a, f.select(b.fune(b), b, ordered))
}

fn max(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.ret(if a.ty().is_float() { fmax(a, b) } else { f.select(a.sge(b), a, b) });
}

fn min(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.ret(if a.ty().is_float() { fmin(a, b) } else { f.select(a.sle(b), a, b) });
}

/// `floorDiv`, or `floorMod` narrowed to the type of the result.
fn floor_div<'a>(f: &'a Fb<'a>, a: V<'a>, b: V<'a>, modulo: bool) {
    f.if_(b.eq(0), || f.throw(f.h("throw_arith", &[])));
    let ret = f.ret.expect("a result");
    // The smallest value divided by -1 wraps: the quotient is the
    // dividend and the remainder zero.
    f.if_(b.eq(-1), || f.ret(if modulo { f.zero(ret) } else { a.neg() }));
    let (q, r) = (a.sdiv(b), a.srem(b));
    let adjust = r.ne(0) & (r ^ b).slt(0);
    let result = if modulo { f.select(adjust, r + b, r) } else { f.select(adjust, q - 1, q) };
    f.ret(result.trunc(ret));
}

/// `Math.round`: the closest integer, a tie going up; NaN gives 0 and
/// what is out of range the nearest bound.
fn round(f: &Fb) {
    let ret = f.ret.expect("a result");
    let v = f.param(0).fext();
    let below = f.h("floor", &[v]);
    // Exact: `v - below` is in [0, 1).
    let up = v.fsub(below).foge(f.f64(0.5));
    f.ret(f.select(up, below.fadd(f.f64(1.0)), below).to_int(ret));
}

/// `(x) -> floor(x)`.
fn floor(f: &Fb) {
    let x = f.param(0);
    let magnitude = x.bitcast(I64) & i64::MAX;
    // NaN, the infinities and what has no fraction bits: 2^52 and above.
    f.if_(magnitude.uge(0x4330_0000_0000_0000), || f.ret(x));
    let t = x.to_int(I64).to_float(F64);
    // An integer already, a negative zero included.
    f.if_(t.foeq(x), || f.ret(x));
    f.ret(f.select(t.fogt(x), t.fsub(f.f64(1.0)), t));
}

/// `(x) -> rint(x)`: the closest integer, a tie going to the even one.
fn rint(f: &Fb) {
    let x = f.param(0);
    let bits = x.bitcast(I64);
    f.if_((bits & i64::MAX).uge(0x4330_0000_0000_0000), || f.ret(x));
    // Adding 2^52 leaves no room for a fraction: the sum is rounded to an
    // integer, in the rounding mode of IEEE 754.
    let big = f.f64(4503599627370496.0);
    let magnitude = (bits & i64::MAX).bitcast(F64);
    let rounded = magnitude.fadd(big).fsub(big);
    f.ret((rounded.bitcast(I64) | (bits & SIGN)).bitcast(F64));
}

/// The significand of a finite number that is not zero, with its top bit
/// at position 52, and the exponent of its lowest bit.
fn normalized<'a>(f: &'a Fb<'a>, bits: V<'a>) -> (V<'a>, V<'a>) {
    let exponent = (bits.lshr(52) & 0x7ff) - 1075;
    let m = f.var_of(bits & FRACTION);
    let e = f.var_of(exponent);
    f.if_else(
        exponent.eq(-1075),
        || {
            e.set(f.i64(-1074));
            f.while_(
                || m.get().ult(HIDDEN),
                || {
                    m.set(m.get() << 1);
                    e.add(-1);
                },
            );
        },
        || m.set(m.get() | HIDDEN),
    );
    (m.get(), e.get())
}

/// `(x, y) -> x % y` of Java (the `fmod` of C): the result has the sign of
/// `x` and is exact.
fn fmod(f: &Fb) {
    let (x, y) = (f.param(0), f.param(1));
    let (xb, yb) = (x.bitcast(I64), y.bitcast(I64));
    let (xm, ym) = (xb & i64::MAX, yb & i64::MAX);
    let infinity = 0x7ff0_0000_0000_0000i64;
    // NaN operands, an infinite dividend, a zero divisor.
    f.if_(xm.uge(infinity) | ym.ugt(infinity) | ym.eq(0), || f.ret(f.f64(f64::NAN)));
    // A smaller dividend (a zero is one), or an infinite divisor.
    f.if_(xm.ult(ym), || f.ret(x));
    let (mx, ex) = normalized(f, xm);
    let (my, ey) = normalized(f, ym);
    let r = f.var_of(mx.urem(my));
    let n = f.var_of(ex - ey);
    f.while_(
        || n.get().sgt(0),
        || {
            let twice = r.get() << 1;
            r.set(f.select(twice.uge(my), twice - my, twice));
            n.add(-1);
        },
    );
    let sign = xb & SIGN;
    f.if_(r.get().eq(0), || f.ret(sign.bitcast(F64)));
    // The remainder is `r * 2^ey`, which a double holds exactly.
    let e = f.var_of(ey);
    f.while_(
        || r.get().ult(HIDDEN),
        || {
            r.set(r.get() << 1);
            e.add(-1);
        },
    );
    let biased = e.get() + 1075;
    let normal = ((biased << 52) | (r.get() & FRACTION) | sign).bitcast(F64);
    f.if_(biased.sge(1), || f.ret(normal));
    f.ret((r.get().lshr(f.i64(1) - biased) | sign).bitcast(F64));
}

/// `(x) -> sqrt(x)`, rounded to nearest.
fn sqrt(f: &Fb) {
    let x = f.param(0);
    let bits = x.bitcast(I64);
    // NaN, the zeros and the positive infinity are their own roots.
    f.if_(x.fune(x) | (bits & i64::MAX).eq(0) | bits.eq(0x7ff0_0000_0000_0000), || f.ret(x));
    f.if_(bits.slt(0), || f.ret(f.f64(f64::NAN)));
    let (m, e) = normalized(f, bits);
    // An even exponent: x = m * 2^e with m below 2^54.
    let odd = (e & 1).ne(0);
    let m = f.select(odd, m << 1, m);
    let e = f.select(odd, e - 1, e);
    // The root of m * 2^54, 54 bits, two bits of the operand for each:
    // the 27 pairs of m, then zeros.
    let root = f.var(I64);
    let rest = f.var(I64);
    let i = f.var_of(f.i64(0));
    f.while_(
        || i.get().slt(54),
        || {
            let shift = f.i64(52) - i.get() * 2;
            let pair = f.select(i.get().slt(27), m.lshr(shift & 63) & 3, f.i64(0));
            let rem = (rest.get() << 2) | pair;
            let trial = (root.get() << 2) | 1;
            let fits = rem.uge(trial);
            rest.set(f.select(fits, rem - trial, rem));
            root.set((root.get() << 1) | fits.zext(I64));
            i.add(1);
        },
    );
    // 53 bits and one more to round with; a root is never halfway
    // between two doubles.
    let q = root.get().lshr(1) + (root.get() & 1);
    let biased = (e >> 1) - 26 + 1075;
    f.ret(((biased << 52) + (q - HIDDEN)).bitcast(F64));
}
