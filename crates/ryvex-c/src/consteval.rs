//! Constant expressions: integer constant expressions (array sizes, case
//! labels, enumerators, bit-field widths) and the initializers of objects
//! with static storage, which may also be addresses of objects and
//! functions plus an offset.

use crate::ast::{BinOp, Expr, ExprKind, UnOp};
use crate::types::{Type, Types};
use std::rc::Rc;

/// The value of a constant expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    /// An integer (or null pointer): the bits of its type, sign-extended
    /// to 64 bits for signed types.
    Int(u64),
    Float(f64),
    /// The address of a symbol plus a byte offset.
    Addr(Rc<str>, i64),
}

/// The symbol of the data of a string literal.
pub fn str_symbol(id: u32) -> Rc<str> {
    format!(".L.str.{id}").into()
}

/// The bits of an integer of type `t`, in the canonical form of
/// [`Const::Int`].
pub fn normalize(v: u64, t: &Type, types: &Types) -> u64 {
    if t.is_bool() {
        return (v != 0) as u64;
    }
    let size = types.size(t);
    if !t.is_integer() || size >= 8 || size == 0 {
        return v;
    }
    let bits = size * 8;
    let masked = v & ((1u64 << bits) - 1);
    if t.is_signed() { (((masked << (64 - bits)) as i64) >> (64 - bits)) as u64 } else { masked }
}

/// The value of an integer constant expression.
pub fn int(e: &Expr, types: &Types) -> Option<i64> {
    match eval(e, types)? {
        Const::Int(v) => Some(v as i64),
        _ => None,
    }
}

pub fn eval(e: &Expr, types: &Types) -> Option<Const> {
    let int = |v: u64| Some(Const::Int(normalize(v, &e.ty, types)));
    match &e.kind {
        ExprKind::Int(v) => int(*v),
        ExprKind::Float(f) => Some(Const::Float(if e.ty == Type::Float { *f as f32 as f64 } else { *f })),
        ExprKind::Cast(x) => cast(eval(x, types)?, &x.ty, &e.ty, types),
        ExprKind::Unary(op, x) => {
            let c = eval(x, types)?;
            match (op, c) {
                (UnOp::Neg, Const::Int(v)) => int(v.wrapping_neg()),
                (UnOp::Neg, Const::Float(f)) => Some(Const::Float(-f)),
                (UnOp::BitNot, Const::Int(v)) => int(!v),
                (UnOp::LogNot, Const::Int(v)) => int((v == 0) as u64),
                (UnOp::LogNot, Const::Float(f)) => int((f == 0.0) as u64),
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
                        BinOp::Eq => return int((x == y) as u64),
                        BinOp::Ne => return int((x != y) as u64),
                        BinOp::Lt => return int((x < y) as u64),
                        BinOp::Le => return int((x <= y) as u64),
                        BinOp::Gt => return int((x > y) as u64),
                        BinOp::Ge => return int((x >= y) as u64),
                        _ => return None,
                    };
                    Some(Const::Float(if e.ty == Type::Float { r as f32 as f64 } else { r }))
                }
                (Const::Addr(s, o), Const::Addr(t, p)) if s == t => match op {
                    BinOp::Eq => int((o == p) as u64),
                    BinOp::Ne => int((o != p) as u64),
                    _ => None,
                },
                _ => None,
            }
        }
        ExprKind::PtrAdd(p, i, scale) => {
            let Const::Int(i) = eval(i, types)? else { return None };
            let delta = (i as i64).wrapping_mul(*scale as i64);
            match eval(p, types)? {
                Const::Int(v) => int(v.wrapping_add(delta as u64)),
                Const::Addr(s, o) => Some(Const::Addr(s, o.wrapping_add(delta))),
                Const::Float(_) => None,
            }
        }
        ExprKind::PtrDiff(a, b, scale) => match (eval(a, types)?, eval(b, types)?) {
            (Const::Int(x), Const::Int(y)) => int(((x.wrapping_sub(y)) as i64 / (*scale).max(1) as i64) as u64),
            (Const::Addr(s, x), Const::Addr(t, y)) if s == t => int(((x - y) / (*scale).max(1) as i64) as u64),
            _ => None,
        },
        ExprKind::LogAnd(a, b) => {
            let x = truth(&eval(a, types)?)?;
            if !x {
                return int(0);
            }
            int(truth(&eval(b, types)?)? as u64)
        }
        ExprKind::LogOr(a, b) => {
            let x = truth(&eval(a, types)?)?;
            if x {
                return int(1);
            }
            int(truth(&eval(b, types)?)? as u64)
        }
        ExprKind::Cond(c, a, b) => {
            if truth(&eval(c, types)?)? {
                eval(a, types)
            } else {
                eval(b, types)
            }
        }
        ExprKind::Addr(x) | ExprKind::Decay(x) => address(x, types),
        _ => None,
    }
}

fn truth(c: &Const) -> Option<bool> {
    match c {
        Const::Int(v) => Some(*v != 0),
        Const::Float(f) => Some(*f != 0.0),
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
            Const::Int(v) => Some(Const::Int(v.wrapping_add(f.offset))),
            Const::Float(_) => None,
        },
        ExprKind::Deref(p) => eval(p, types),
        _ => None,
    }
}

fn binary_int(op: BinOp, x: u64, y: u64, t: &Type, types: &Types) -> Option<u64> {
    let signed = t.is_signed();
    let bits = (types.size(t) * 8).clamp(8, 64) as u32;
    let (sx, sy) = (x as i64, y as i64);
    Some(match op {
        BinOp::Add => x.wrapping_add(y),
        BinOp::Sub => x.wrapping_sub(y),
        BinOp::Mul => x.wrapping_mul(y),
        BinOp::Div | BinOp::Rem => {
            if y == 0 {
                return None;
            }
            match (signed, op) {
                (true, BinOp::Div) => sx.wrapping_div(sy) as u64,
                (true, _) => sx.wrapping_rem(sy) as u64,
                (false, BinOp::Div) => x / y,
                (false, _) => x % y,
            }
        }
        BinOp::Shl => x.wrapping_shl(y as u32 % bits),
        BinOp::Shr => {
            if signed {
                (sx >> (y as u32 % bits)) as u64
            } else {
                x >> (y as u32 % bits)
            }
        }
        BinOp::And => x & y,
        BinOp::Or => x | y,
        BinOp::Xor => x ^ y,
        BinOp::Eq => (x == y) as u64,
        BinOp::Ne => (x != y) as u64,
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let ord = if signed { sx.cmp(&sy) } else { x.cmp(&y) };
            (match op {
                BinOp::Lt => ord.is_lt(),
                BinOp::Le => ord.is_le(),
                BinOp::Gt => ord.is_gt(),
                _ => ord.is_ge(),
            }) as u64
        }
    })
}

/// Converts a constant from one type to another.
pub fn cast(c: Const, from: &Type, to: &Type, types: &Types) -> Option<Const> {
    if to.is_void() {
        return Some(Const::Int(0));
    }
    if to.is_bool() {
        return truth(&c).map(|b| Const::Int(b as u64));
    }
    match c {
        Const::Int(v) => {
            if to.is_float() {
                let f = if from.is_signed() || from.is_pointer() { v as i64 as f64 } else { v as f64 };
                Some(Const::Float(if *to == Type::Float { f as f32 as f64 } else { f }))
            } else {
                Some(Const::Int(normalize(v, to, types)))
            }
        }
        Const::Float(f) => {
            if to.is_float() {
                Some(Const::Float(if *to == Type::Float { f as f32 as f64 } else { f }))
            } else if to.is_signed() {
                Some(Const::Int(normalize(f as i64 as u64, to, types)))
            } else {
                Some(Const::Int(normalize(f as u64, to, types)))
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
        let i = |v: i64| Expr::int(v as u64, INT, Loc::default());
        let u = |v: u64| Expr::int(v, UINT, Loc::default());
        assert_eq!(int(&bin(BinOp::Div, i(-7), i(2), INT), &t), Some(-3));
        assert_eq!(int(&bin(BinOp::Shr, i(-8), i(1), INT), &t), Some(-4));
        assert_eq!(int(&bin(BinOp::Add, u(0xffff_ffff), u(1), UINT), &t), Some(0));
        assert_eq!(int(&bin(BinOp::Lt, u(0xffff_ffff), u(1), INT), &t), Some(0));
        assert_eq!(int(&bin(BinOp::Div, i(1), i(0), INT), &t), None);
        let c = Expr::new(ExprKind::Cast(Box::new(i(300))), Type::char_type(true), Loc::default());
        assert_eq!(int(&c, &t), Some(44));
    }
}
