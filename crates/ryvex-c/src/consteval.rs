//! Constant expressions: integer constant expressions (array sizes, case
//! labels, enumerators, bit-field widths) and the initializers of objects
//! with static storage, which may also be addresses of objects and
//! functions plus an offset.

use crate::ast::{BinOp, Expr, ExprKind, UnOp};
use crate::quad;
use crate::types::{Type, Types};
use std::rc::Rc;

/// The value of a constant expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    /// An integer (or null pointer): the bits of its type, sign-extended
    /// to 128 bits for signed types.
    Int(u128),
    Float(f64),
    /// A `long double` of 128 bits: its bits.
    Quad(u128),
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
    let size = types.size(t);
    if !t.is_integer() {
        return v as u64 as u128;
    }
    if size >= 16 || size == 0 {
        return v;
    }
    let bits = size * 8;
    let masked = v & ((1u128 << bits) - 1);
    if t.is_signed() { (((masked << (128 - bits)) as i128) >> (128 - bits)) as u128 } else { masked }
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

pub fn eval(e: &Expr, types: &Types) -> Option<Const> {
    let int = |v: u128| Some(Const::Int(normalize(v, &e.ty, types)));
    let ld = types.ld_format();
    match &e.kind {
        ExprKind::Int(v) => int(*v),
        ExprKind::Float(f) if types.is_quad(&e.ty) => {
            Some(Const::Quad(quad::convert(f.to_bits() as u128, quad::DOUBLE, types.ld_format())))
        }
        ExprKind::Float(f) => Some(Const::Float(if e.ty == Type::Float { *f as f32 as f64 } else { *f })),
        ExprKind::Quad(q) => Some(Const::Quad(*q)),
        ExprKind::Cast(x) => cast(eval(x, types)?, &x.ty, &e.ty, types),
        ExprKind::Unary(op, x) => {
            let c = eval(x, types)?;
            match (op, c) {
                (UnOp::Neg, Const::Int(v)) => int(v.wrapping_neg()),
                (UnOp::Neg, Const::Float(f)) => Some(Const::Float(-f)),
                (UnOp::Neg, Const::Quad(q)) => Some(Const::Quad(quad::neg(q, ld))),
                (UnOp::LogNot, Const::Quad(q)) => int(quad::is_zero(q, ld) as u128),
                (UnOp::BitNot, Const::Int(v)) => int(!v),
                (UnOp::LogNot, Const::Int(v)) => int((v == 0) as u128),
                (UnOp::LogNot, Const::Float(f)) => int((f == 0.0) as u128),
                (UnOp::LogNot, Const::Addr(..)) => int(0),
                _ => None,
            }
        }
        ExprKind::Binary(op, a, b) => {
            let (x, y) = (eval(a, types)?, eval(b, types)?);
            match (x, y) {
                (Const::Int(x), Const::Int(y)) => int(binary_int(*op, x, y, &a.ty, types)?),
                (Const::Float(x), Const::Float(y)) => {
                    let r = match op {
                        BinOp::Add => x + y,
                        BinOp::Sub => x - y,
                        BinOp::Mul => x * y,
                        BinOp::Div => x / y,
                        BinOp::Eq => return int((x == y) as u128),
                        BinOp::Ne => return int((x != y) as u128),
                        BinOp::Lt => return int((x < y) as u128),
                        BinOp::Le => return int((x <= y) as u128),
                        BinOp::Gt => return int((x > y) as u128),
                        BinOp::Ge => return int((x >= y) as u128),
                        _ => return None,
                    };
                    Some(Const::Float(if e.ty == Type::Float { r as f32 as f64 } else { r }))
                }
                (Const::Quad(x), Const::Quad(y)) => {
                    let op = match op {
                        BinOp::Add => quad::Op::Add,
                        BinOp::Sub => quad::Op::Sub,
                        BinOp::Mul => quad::Op::Mul,
                        BinOp::Div => quad::Op::Div,
                        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                            let ord = quad::compare(x, y, ld);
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
                    Some(Const::Quad(quad::arith(op, x, y, ld)))
                }
                (Const::Addr(s, o), Const::Addr(t, p)) if s == t => match op {
                    BinOp::Eq => int((o == p) as u128),
                    BinOp::Ne => int((o != p) as u128),
                    _ => None,
                },
                _ => None,
            }
        }
        ExprKind::PtrAdd(p, i, scale) => {
            let Const::Int(i) = eval(i, types)? else { return None };
            let delta = (i as i64).wrapping_mul(*scale as i64);
            match eval(p, types)? {
                Const::Int(v) => int((v as u64).wrapping_add(delta as u64) as u128),
                Const::Addr(s, o) => Some(Const::Addr(s, o.wrapping_add(delta))),
                Const::Float(_) | Const::Quad(_) => None,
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
        _ => None,
    }
}

/// Whether an integer constant expression is true; `None` for any other
/// expression (an address may be that of a weak symbol, null).
pub fn known_truth(e: &Expr, types: &Types) -> Option<bool> {
    match eval(e, types)? {
        Const::Int(v) => Some(v != 0),
        _ => None,
    }
}

fn truth(c: &Const, types: &Types) -> Option<bool> {
    match c {
        Const::Int(v) => Some(*v != 0),
        Const::Float(f) => Some(*f != 0.0),
        Const::Quad(q) => Some(!quad::is_zero(*q, types.ld_format())),
        Const::Addr(..) => Some(true),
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
            Const::Float(_) | Const::Quad(_) => None,
        },
        ExprKind::Deref(p) => eval(p, types),
        _ => None,
    }
}

fn binary_int(op: BinOp, x: u128, y: u128, t: &Type, types: &Types) -> Option<u128> {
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
    let ld = types.ld_format();
    if to.is_void() {
        return Some(Const::Int(0));
    }
    if to.is_bool() {
        return truth(&c, types).map(|b| Const::Int(b as u128));
    }
    if types.is_quad(to) {
        return Some(Const::Quad(match c {
            Const::Int(v) => quad::from_int(v, from.is_signed() || from.is_pointer(), ld),
            Const::Float(f) => quad::convert(f.to_bits() as u128, quad::DOUBLE, ld),
            Const::Quad(q) => q,
            Const::Addr(..) => return None,
        }));
    }
    match c {
        Const::Quad(q) => {
            if to.is_float() {
                let f = if *to == Type::Float {
                    f32::from_bits(quad::convert(q, ld, quad::SINGLE) as u32) as f64
                } else {
                    f64::from_bits(quad::convert(q, ld, quad::DOUBLE) as u64)
                };
                Some(Const::Float(f))
            } else {
                Some(Const::Int(normalize(quad::to_int(q, to.is_signed(), ld), to, types)))
            }
        }
        Const::Int(v) => {
            if to.is_float() {
                let f = if from.is_signed() || from.is_pointer() { v as i128 as f64 } else { v as f64 };
                Some(Const::Float(if *to == Type::Float { f as f32 as f64 } else { f }))
            } else {
                Some(Const::Int(normalize(v, to, types)))
            }
        }
        Const::Float(f) => {
            if to.is_float() {
                Some(Const::Float(if *to == Type::Float { f as f32 as f64 } else { f }))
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
}
