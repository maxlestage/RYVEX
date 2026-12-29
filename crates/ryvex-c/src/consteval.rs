//! Constant expressions: integer constant expressions (array sizes, case
//! labels, enumerators, bit-field widths) and the initializers of objects
//! with static storage, which may also be addresses of objects and
//! functions plus an offset.

use crate::ast::{BinOp, Builtin, Expr, ExprKind, FloatClass, UnOp};
use crate::quad;
use crate::types::{Type, Types};
use ryvex_codegen::half;
use std::rc::Rc;

/// The value of a constant expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    /// An integer (or null pointer): the bits of its type, sign-extended
    /// to 128 bits for signed types.
    Int(u128),
    Float(f64),
    /// A `long double` of 128 bits: its bits.
    Quad(u128, quad::Format),
    /// The address of a symbol plus a byte offset.
    Addr(Rc<str>, i64),
}

/// The symbol of the data of a string literal.
pub fn str_symbol(id: u32) -> Rc<str> {
    format!(".L.str.{id}").into()
}

/// The bits of an integer of type `t`, in the canonical form of
/// [`Const::Int`]. A pointer keeps the bits of its 64.
pub fn normalize(v: u128, t: &Type, types: &Types) -> u128 {
    if t.is_bool() {
        return (v != 0) as u128;
    }
    if !t.is_integer() {
        return v as u64 as u128;
    }
    let bits = match t {
        Type::Int(crate::types::IntKind::BitInt(n), _, _) => u64::from(*n),
        _ => types.size(t) * 8,
    };
    if bits >= 128 || bits == 0 {
        return v;
    }
    let masked = v & ((1u128 << bits) - 1);
    if t.is_signed() { (((masked << (128 - bits)) as i128) >> (128 - bits)) as u128 } else { masked }
}

/// The length of an array an integer constant expression gives, or why it
/// is none: whether it is negative, else above 64 bits.
pub fn length(e: &Expr, types: &Types) -> Option<Result<u64, bool>> {
    let Const::Int(v) = eval(e, types)? else { return None };
    let negative = e.ty.is_signed() && (v as i128) < 0;
    Some(u64::try_from(v).map_err(|_| negative))
}

/// The value of an integer constant expression, its low 64 bits.
pub fn int(e: &Expr, types: &Types) -> Option<i64> {
    match eval(e, types)? {
        Const::Int(v) => Some(v as i64),
        _ => None,
    }
}

/// The value of an integer constant expression of 128 bits, signed.
pub fn int128(e: &Expr, types: &Types) -> Option<i128> {
    match eval(e, types)? {
        Const::Int(v) => Some(v as i128),
        _ => None,
    }
}

/// An operation of arithmetic (`+`, `-`, `*`, `/`) on two constants of type
/// `double`, or of type `float` with `single` (rounded to a `float`
/// first), as clang folds it: a NaN operand gives the first NaN, quieted,
/// and an invalid operation (`0.0 / 0.0`, `inf - inf`, `0.0 * inf`) the NaN
/// of positive sign, whatever the machine running the compiler gives (x86
/// gives the negative one). glibc's `NAN`, without `__GNUC__`, is
/// `(0.0f / 0.0f)`: positive, as with clang and GCC.
pub fn arith_float(op: BinOp, x: f64, y: f64, single: bool) -> Option<f64> {
    let (x, y) = if single { (x as f32 as f64, y as f32 as f64) } else { (x, y) };
    let r = if let Some(&nan) = [x, y].iter().find(|v| v.is_nan()) {
        f64::from_bits(nan.to_bits() | 1 << 51)
    } else {
        let r = match op {
            BinOp::Add => x + y,
            BinOp::Sub => x - y,
            BinOp::Mul => x * y,
            BinOp::Div => x / y,
            _ => return None,
        };
        if r.is_nan() { f64::from_bits(0x7ff8_0000_0000_0000) } else { r }
    };
    Some(if single { r as f32 as f64 } else { r })
}

/// A `double` rounded once to the type `to`, `_Float16`, `float` or
/// `double`.
pub fn rounded(f: f64, to: &Type) -> f64 {
    match to {
        Type::Half(_) => half::to_f64(half::from_f64(f)),
        Type::Float => f as f32 as f64,
        _ => f,
    }
}

/// The bits of a constant of a type other than a `long double` of 80 or 128
/// bits, and their format.
pub fn float_bits(f: f64, ty: &Type) -> (u128, quad::Format) {
    match ty {
        Type::Half(_) => (half::from_f64(f).into(), quad::HALF),
        Type::Float => ((f as f32).to_bits().into(), quad::SINGLE),
        _ => (f.to_bits().into(), quad::DOUBLE),
    }
}

pub fn eval(e: &Expr, types: &Types) -> Option<Const> {
    let int = |v: u128| Some(Const::Int(normalize(v, &e.ty, types)));
    match &e.kind {
        ExprKind::Int(v) => int(*v),
        ExprKind::Float(f) if types.is_quad(&e.ty) => {
            let to = types.quad_format(&e.ty);
            Some(Const::Quad(quad::convert(f.to_bits() as u128, quad::DOUBLE, to), to))
        }
        ExprKind::Float(f) => Some(Const::Float(rounded(*f, &e.ty))),
        ExprKind::Quad(q) => Some(Const::Quad(*q, types.quad_format(&e.ty))),
        ExprKind::Cast(x) => cast(eval(x, types)?, &x.ty, &e.ty, types),
        ExprKind::Unary(op, x) => {
            let c = eval(x, types)?;
            match (op, c) {
                (UnOp::Neg, Const::Int(v)) => int(v.wrapping_neg()),
                (UnOp::Neg, Const::Float(f)) => Some(Const::Float(-f)),
                (UnOp::Neg, Const::Quad(q, f)) => Some(Const::Quad(quad::neg(q, f), f)),
                (UnOp::LogNot, Const::Quad(q, f)) => int(quad::is_zero(q, f) as u128),
                (UnOp::BitNot, Const::Int(v)) => int(!v),
                (UnOp::LogNot, Const::Int(v)) => int((v == 0) as u128),
                (UnOp::LogNot, Const::Float(f)) => int((f == 0.0) as u128),
                (UnOp::LogNot, c @ Const::Addr(..)) => int(!truth(&c, types)? as u128),
                _ => None,
            }
        }
        ExprKind::Binary(op, a, b) if a.ty.is_complex() || b.ty.is_complex() => {
            let equal = crate::complex::equal(a, b, types)?;
            int(((*op == BinOp::Eq) == equal).into())
        }
        // A part of a `_Complex` constant.
        ExprKind::Member(z, f) if z.ty.is_complex() => {
            let [re, im] = crate::complex::parts(z, types)?;
            Some(if f.offset == 0 { re } else { im })
        }
        ExprKind::Binary(op, a, b) => {
            let (x, y) = (eval(a, types)?, eval(b, types)?);
            match (x, y) {
                (Const::Int(x), Const::Int(y)) => int(binary_int(*op, x, y, &a.ty, types)?),
                (Const::Float(x), Const::Float(y)) => {
                    match op {
                        BinOp::Eq => return int((x == y) as u128),
                        BinOp::Ne => return int((x != y) as u128),
                        BinOp::Lt => return int((x < y) as u128),
                        BinOp::Le => return int((x <= y) as u128),
                        BinOp::Gt => return int((x > y) as u128),
                        BinOp::Ge => return int((x >= y) as u128),
                        _ => {}
                    }
                    Some(Const::Float(arith_float(*op, x, y, e.ty == Type::Float)?))
                }
                (Const::Quad(x, f), Const::Quad(y, _)) => {
                    let op = match op {
                        BinOp::Add => quad::Op::Add,
                        BinOp::Sub => quad::Op::Sub,
                        BinOp::Mul => quad::Op::Mul,
                        BinOp::Div => quad::Op::Div,
                        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                            let ord = quad::compare(x, y, f);
                            let truth = match op {
                                BinOp::Eq => ord.is_some_and(|o| o.is_eq()),
                                BinOp::Ne => ord.is_none_or(|o| o.is_ne()),
                                BinOp::Lt => ord.is_some_and(|o| o.is_lt()),
                                BinOp::Le => ord.is_some_and(|o| o.is_le()),
                                BinOp::Gt => ord.is_some_and(|o| o.is_gt()),
                                _ => ord.is_some_and(|o| o.is_ge()),
                            };
                            return int(truth as u128);
                        }
                        _ => return None,
                    };
                    Some(Const::Quad(quad::arith(op, x, y, f), f))
                }
                (Const::Addr(s, o), Const::Addr(t, p)) if s == t => match op {
                    BinOp::Eq => int((o == p) as u128),
                    BinOp::Ne => int((o != p) as u128),
                    BinOp::Sub => int((o - p) as i128 as u128),
                    BinOp::Lt => int((o < p) as u128),
                    BinOp::Le => int((o <= p) as u128),
                    BinOp::Gt => int((o > p) as u128),
                    BinOp::Ge => int((o >= p) as u128),
                    _ => None,
                },
                // An object is nowhere near the null pointer.
                (ref c @ Const::Addr(..), Const::Int(0)) | (Const::Int(0), ref c @ Const::Addr(..))
                    if matches!(op, BinOp::Eq | BinOp::Ne) =>
                {
                    int((truth(c, types)? == (*op == BinOp::Ne)) as u128)
                }
                // Of an address converted to an integer that holds it.
                (Const::Addr(s, o), Const::Int(n)) if matches!(op, BinOp::Add | BinOp::Sub) => {
                    let n = if *op == BinOp::Sub { (n as i64).wrapping_neg() } else { n as i64 };
                    Some(Const::Addr(s, o.wrapping_add(n)))
                }
                (Const::Int(n), Const::Addr(s, o)) if *op == BinOp::Add => {
                    Some(Const::Addr(s, o.wrapping_add(n as i64)))
                }
                _ => None,
            }
        }
        ExprKind::PtrAdd(p, i, scale) => {
            let Const::Int(i) = eval(i, types)? else { return None };
            let delta = (i as i64).wrapping_mul(*scale as i64);
            match eval(p, types)? {
                Const::Int(v) => int((v as u64).wrapping_add(delta as u64) as u128),
                Const::Addr(s, o) => Some(Const::Addr(s, o.wrapping_add(delta))),
                Const::Float(_) | Const::Quad(..) => None,
            }
        }
        ExprKind::PtrDiff(a, b, scale) => match (eval(a, types)?, eval(b, types)?) {
            (Const::Int(x), Const::Int(y)) => {
                int(((x as u64).wrapping_sub(y as u64) as i64 / (*scale).max(1) as i64) as i128 as u128)
            }
            (Const::Addr(s, x), Const::Addr(t, y)) if s == t => int(((x - y) / (*scale).max(1) as i64) as i128 as u128),
            _ => None,
        },
        ExprKind::LogAnd(a, b) => {
            let x = truth(&eval(a, types)?, types)?;
            if !x {
                return int(0);
            }
            int(truth(&eval(b, types)?, types)? as u128)
        }
        ExprKind::LogOr(a, b) => {
            let x = truth(&eval(a, types)?, types)?;
            if x {
                return int(1);
            }
            int(truth(&eval(b, types)?, types)? as u128)
        }
        ExprKind::Cond(c, a, b) => {
            if truth(&eval(c, types)?, types)? {
                eval(a, types)
            } else {
                eval(b, types)
            }
        }
        ExprKind::Addr(x) | ExprKind::Decay(x) => address(x, types),
        // Rounded after each operation, whatever the target computes beyond.
        ExprKind::Builtin(Builtin::HalfOf | Builtin::HalfIn, args) => match eval(&args[0], types)? {
            Const::Float(f) => Some(Const::Float(rounded(f, &e.ty))),
            _ => None,
        },
        ExprKind::Builtin(op, args) => {
            let v = classify(*op, args, types).map(|v| v as i128 as u128);
            int(v.or_else(|| on_bits(*op, args, types))?)
        }
        _ => None,
    }
}

/// The value of a builtin that tells the class of a constant float, as
/// clang folds them: `signbit(-1.0)` is a constant expression.
fn classify(op: Builtin, args: &[Expr], types: &Types) -> Option<i64> {
    // The bits of an operand, and their format.
    let bits = |e: &Expr| match eval(e, types)? {
        Const::Float(f) => Some(float_bits(f, &e.ty)),
        Const::Quad(q, f) => Some((q, f)),
        _ => None,
    };
    let is = |(b, f): (u128, quad::Format), class| quad::is(b, class, f);
    Some(match op {
        Builtin::Unordered => i64::from(is(bits(&args[0])?, FloatClass::Nan) || is(bits(&args[1])?, FloatClass::Nan)),
        Builtin::Quiet(op) => {
            let ((x, f), (y, _)) = (bits(&args[0])?, bits(&args[1])?);
            i64::from(quad::compare(x, y, f).is_some_and(|o| match op {
                BinOp::Lt => o.is_lt(),
                BinOp::Le => o.is_le(),
                BinOp::Gt => o.is_gt(),
                _ => o.is_ge(),
            }))
        }
        Builtin::LessGreater => {
            let ((x, f), (y, _)) = (bits(&args[0])?, bits(&args[1])?);
            i64::from(quad::compare(x, y, f).is_some_and(|o| o.is_ne()))
        }
        Builtin::Is(class) => i64::from(is(bits(&args[0])?, class)),
        Builtin::IsInfSign => {
            let x = bits(&args[0])?;
            let sign = if is(x, FloatClass::Negative) { -1 } else { 1 };
            if is(x, FloatClass::Infinite) { sign } else { 0 }
        }
        Builtin::FpClassify => {
            let x = bits(&args[0])?;
            let of =
                [FloatClass::Nan, FloatClass::Infinite, FloatClass::Normal, FloatClass::Subnormal, FloatClass::Zero];
            self::int(&args[1 + of.into_iter().position(|c| is(x, c))?], types)?
        }
        _ => return None,
    })
}

/// The value of a builtin on the bits of constant integers, as clang folds
/// them: `__builtin_popcount(7)` is a constant expression, and
/// `__builtin_clz(0)`, which has no value, is not.
fn on_bits(op: Builtin, args: &[Expr], types: &Types) -> Option<u128> {
    if !args.first()?.ty.is_integer() || args[0].ty.is_wide_int() {
        return None;
    }
    let width = types.size(&args[0].ty) as u32 * 8;
    let mask = u64::MAX >> (64 - width);
    let bits = |e: &Expr| match eval(e, types)? {
        Const::Int(v) => Some(v as u64 & mask),
        _ => None,
    };
    let x = bits(&args[0])?;
    // The sign bit and those that are the same.
    let signed = ((x << (64 - width)) as i64) >> (64 - width);
    let count = |n: u32| Some(u128::from(n));
    let or_other = |n: u32| {
        if x != 0 { count(n) } else { Some(int(args.get(1)?, types)? as i128 as u128) }
    };
    match op {
        Builtin::Popcount => count(x.count_ones()),
        Builtin::Parity => count(x.count_ones() % 2),
        Builtin::Clz => or_other(x.leading_zeros().wrapping_sub(64 - width)),
        Builtin::Ctz => or_other(x.trailing_zeros()),
        Builtin::Ffs => count(if x == 0 { 0 } else { x.trailing_zeros() + 1 }),
        Builtin::Clrsb => {
            let differ = (signed ^ (signed >> 63)) as u64;
            count(differ.leading_zeros() - (64 - width) - 1)
        }
        Builtin::Abs => Some(signed.wrapping_abs() as i128 as u128),
        Builtin::Bswap => Some(u128::from((x << (64 - width)).swap_bytes())),
        Builtin::Bitreverse => Some(u128::from((x << (64 - width)).reverse_bits())),
        Builtin::Rotate { left } => {
            let n = (bits(&args[1])? % u64::from(width)) as u32;
            let n = if left { n } else { (width - n) % width };
            Some(u128::from((x << n | x.checked_shr(width - n).unwrap_or(0)) & mask))
        }
        _ => None,
    }
}

/// Whether an integer constant expression is true; `None` for any other
/// expression (an address may be that of a weak symbol, null: see
/// [`Types::weak`]).
pub fn known_truth(e: &Expr, types: &Types) -> Option<bool> {
    match eval(e, types)? {
        Const::Int(v) => Some(v != 0),
        _ => None,
    }
}

/// Whether an expression computes on floats, of any type, or converts one:
/// what the rounding mode changes, or what may raise an exception.
pub fn computes_floats(e: &Expr) -> bool {
    let floats = |t: &Type| t.complex_part().unwrap_or(t).is_float();
    match &e.kind {
        ExprKind::Binary(_, a, b) | ExprKind::LogAnd(a, b) | ExprKind::LogOr(a, b) => {
            matches!(e.kind, ExprKind::Binary(..)) && (floats(&a.ty) || floats(&b.ty))
                || computes_floats(a)
                || computes_floats(b)
        }
        ExprKind::Unary(_, x) => floats(&x.ty) || computes_floats(x),
        // The parts of a `_Complex` number.
        ExprKind::Member(z, _) => computes_floats(z),
        ExprKind::Complex(re, im) => computes_floats(re) || computes_floats(im),
        ExprKind::Cast(x) => floats(&e.ty) || floats(&x.ty) || computes_floats(x),
        ExprKind::Cond(c, a, b) => [c, a, b].into_iter().any(|x| computes_floats(x)),
        ExprKind::Builtin(_, args) => args.iter().any(|a| a.ty.is_float() || computes_floats(a)),
        _ => false,
    }
}

fn truth(c: &Const, types: &Types) -> Option<bool> {
    match c {
        Const::Int(v) => Some(*v != 0),
        Const::Float(f) => Some(*f != 0.0),
        Const::Quad(q, f) => Some(!quad::is_zero(*q, *f)),
        // That of a weak symbol may be null.
        Const::Addr(s, _) => (!types.weak.contains(s)).then_some(true),
    }
}

/// The address of an lvalue with static storage.
fn address(e: &Expr, types: &Types) -> Option<Const> {
    match &e.kind {
        ExprKind::Global(name) => Some(Const::Addr(name.clone(), 0)),
        ExprKind::Str(id) => Some(Const::Addr(str_symbol(*id), 0)),
        ExprKind::Member(base, f) if f.bits.is_none() => match address(base, types)? {
            Const::Addr(s, o) => Some(Const::Addr(s, o + f.offset as i64)),
            Const::Int(v) => Some(Const::Int((v as u64).wrapping_add(f.offset) as u128)),
            Const::Float(_) | Const::Quad(..) => None,
        },
        ExprKind::Deref(p) => eval(p, types),
        _ => None,
    }
}

pub fn binary_int(op: BinOp, x: u128, y: u128, t: &Type, types: &Types) -> Option<u128> {
    let signed = t.is_signed();
    let bits = (types.size(t) * 8).clamp(8, 128) as u32;
    let (sx, sy) = (x as i128, y as i128);
    Some(match op {
        BinOp::Add => x.wrapping_add(y),
        BinOp::Sub => x.wrapping_sub(y),
        BinOp::Mul => x.wrapping_mul(y),
        BinOp::Div | BinOp::Rem => {
            if y == 0 {
                return None;
            }
            match (signed, op) {
                (true, BinOp::Div) => sx.wrapping_div(sy) as u128,
                (true, _) => sx.wrapping_rem(sy) as u128,
                (false, BinOp::Div) => x / y,
                (false, _) => x % y,
            }
        }
        BinOp::Shl => x.wrapping_shl(y as u32 % bits),
        BinOp::Shr => {
            if signed {
                (sx >> (y as u32 % bits)) as u128
            } else {
                x >> (y as u32 % bits)
            }
        }
        BinOp::And => x & y,
        BinOp::Or => x | y,
        BinOp::Xor => x ^ y,
        BinOp::Eq => (x == y) as u128,
        BinOp::Ne => (x != y) as u128,
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let ord = if signed { sx.cmp(&sy) } else { x.cmp(&y) };
            (match op {
                BinOp::Lt => ord.is_lt(),
                BinOp::Le => ord.is_le(),
                BinOp::Gt => ord.is_gt(),
                _ => ord.is_ge(),
            }) as u128
        }
    })
}

/// Converts a constant from one type to another.
pub fn cast(c: Const, from: &Type, to: &Type, types: &Types) -> Option<Const> {
    if to.is_void() {
        return Some(Const::Int(0));
    }
    if to.is_bool() {
        return truth(&c, types).map(|b| Const::Int(b as u128));
    }
    if types.is_quad(to) {
        let ld = types.quad_format(to);
        let q = match c {
            Const::Int(v) => quad::from_int(v, from.is_signed() || from.is_pointer(), ld),
            Const::Float(f) => quad::convert(f.to_bits() as u128, quad::DOUBLE, ld),
            Const::Quad(q, f) => quad::convert(q, f, ld),
            Const::Addr(..) => return None,
        };
        return Some(Const::Quad(q, ld));
    }
    match c {
        Const::Quad(q, ld) => {
            if to.is_float() {
                let f = match to {
                    Type::Half(_) => half::to_f64(quad::convert(q, ld, quad::HALF) as u16),
                    Type::Float => f32::from_bits(quad::convert(q, ld, quad::SINGLE) as u32) as f64,
                    _ => f64::from_bits(quad::convert(q, ld, quad::DOUBLE) as u64),
                };
                Some(Const::Float(f))
            } else {
                Some(Const::Int(normalize(quad::to_int(q, to.is_signed(), ld), to, types)))
            }
        }
        Const::Int(v) => {
            if to.is_float() {
                // Rounded once, to the type asked: through a `double`, an
                // integer above 2^53 would be rounded twice.
                let signed = from.is_signed() || from.is_pointer();
                if to.is_half() {
                    // Every integer below its largest number is a `double`.
                    let f = if signed { v as i128 as f64 } else { v as f64 };
                    return Some(Const::Float(rounded(f, to)));
                }
                Some(Const::Float(match (*to == Type::Float, signed) {
                    (true, true) => v as i128 as f32 as f64,
                    (true, false) => v as f32 as f64,
                    (false, true) => v as i128 as f64,
                    (false, false) => v as f64,
                }))
            } else {
                Some(Const::Int(normalize(v, to, types)))
            }
        }
        Const::Float(f) => {
            if to.is_float() {
                Some(Const::Float(rounded(f, to)))
            } else if to.is_signed() {
                Some(Const::Int(normalize(f as i128 as u128, to, types)))
            } else {
                Some(Const::Int(normalize(f as u128, to, types)))
            }
        }
        Const::Addr(s, o) => {
            // An address fits only in a pointer or an integer of its size.
            if to.is_pointer() || (to.is_integer() && types.size(to) == types.pointer_size()) {
                Some(Const::Addr(s, o))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::Loc;
    use crate::types::{INT, UINT};

    fn bin(op: BinOp, a: Expr, b: Expr, ty: Type) -> Expr {
        Expr::new(ExprKind::Binary(op, Box::new(a), Box::new(b)), ty, Loc::default())
    }

    #[test]
    fn integer_rules() {
        let t = Types::default();
        let i = |v: i64| Expr::int(v as i128 as u128, INT, Loc::default());
        let u = |v: u64| Expr::int(v as u128, UINT, Loc::default());
        assert_eq!(int(&bin(BinOp::Div, i(-7), i(2), INT), &t), Some(-3));
        assert_eq!(int(&bin(BinOp::Shr, i(-8), i(1), INT), &t), Some(-4));
        assert_eq!(int(&bin(BinOp::Add, u(0xffff_ffff), u(1), UINT), &t), Some(0));
        assert_eq!(int(&bin(BinOp::Lt, u(0xffff_ffff), u(1), INT), &t), Some(0));
        assert_eq!(int(&bin(BinOp::Div, i(1), i(0), INT), &t), None);
        let c = Expr::new(ExprKind::Cast(Box::new(i(300))), Type::char_type(true), Loc::default());
        assert_eq!(int(&c, &t), Some(44));
    }

    /// The NaNs of operations on constants, as clang folds them: an
    /// invalid operation gives the positive NaN (x86 computes the negative
    /// one), a NaN operand the first, quieted. glibc's `NAN` without
    /// `__GNUC__`, `(0.0f / 0.0f)`, in an initializer and in a function,
    /// and its negation.
    #[test]
    fn nans_of_constants() {
        let bits = |x: Option<f64>| x.unwrap().to_bits();
        assert_eq!(bits(arith_float(BinOp::Div, 0.0, 0.0, false)), 0x7ff8_0000_0000_0000);
        assert_eq!(bits(arith_float(BinOp::Sub, f64::INFINITY, f64::INFINITY, false)), 0x7ff8_0000_0000_0000);
        assert_eq!(bits(arith_float(BinOp::Mul, 0.0, f64::INFINITY, true)), 0x7ff8_0000_0000_0000);
        let (n1, n2) = (f64::from_bits(0x7ff8_0000_0000_0001), f64::from_bits(0xfff0_0000_0000_0002));
        assert_eq!(bits(arith_float(BinOp::Sub, 1.0, n2, false)), 0xfff8_0000_0000_0002);
        assert_eq!(bits(arith_float(BinOp::Add, n1, n2, false)), 0x7ff8_0000_0000_0001);
        assert_eq!(arith_float(BinOp::Div, 1.0, 3.0, true), Some((1f32 / 3.0) as f64));
        let source = "float g = (0.0f / 0.0f);\n\
                      float f(void) { return (0.0f / 0.0f); }\n\
                      double d(void) { return -(0.0 / 0.0) + 0.0 * __builtin_inf(); }\n";
        let m = crate::compile_str("nan.c", source, &crate::Options::default()).unwrap();
        let g = m.data.iter().find(|d| d.name == "g").unwrap();
        assert_eq!(g.bytes, 0x7fc0_0000u32.to_le_bytes());
        // The NaNs each function computes with.
        let consts = |name: &str| -> Vec<u64> {
            let f = m.functions.iter().find(|f| f.name == name).unwrap();
            let insts = f.blocks.iter().flat_map(|b| &b.insts).map(|&v| f.inst(v));
            let nan = |i: &ryvex_ir::Inst| match i {
                ryvex_ir::Inst::Fconst(x) if x.is_nan() => Some(x.to_bits()),
                _ => None,
            };
            insts.filter_map(nan).collect()
        };
        assert_eq!(consts("f"), [0x7ff8_0000_0000_0000]);
        // `-NaN + NaN`: the first, negative.
        assert_eq!(consts("d"), [0xfff8_0000_0000_0000]);
    }
}
