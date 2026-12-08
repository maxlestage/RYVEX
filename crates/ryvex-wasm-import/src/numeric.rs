//! The numeric instructions, with wasm semantics, from the operations of the
//! IR. What the IR has no instruction for is expanded:
//!
//! - `clz`, `ctz`, `popcnt`: without branches; `popcnt` is the classic sum of
//!   bit fields, `ctz x = popcnt((x & -x) - 1)`, `clz x = popcnt(!smear(x))`
//!   where `smear` copies each bit to the right.
//! - `rotl`, `rotr`: two shifts, the counts masked (a count of 0 gives `x`).
//! - `abs`, `neg`, `copysign`: on the bits, so NaNs keep their payload.
//! - `min`, `max`: NaN if either operand is NaN; for equal operands the bits
//!   are or-ed (`min`, so `min(-0, +0) = -0`) or and-ed (`max`).
//! - `trunc`, `floor`, `ceil`: for `|x| < 2^52` (`2^23` for `f32`), through
//!   a conversion to `i64` and back, corrected by one for `floor` and `ceil`;
//!   `nearest` adds and subtracts `2^52` (rounding to even, as the hardware
//!   does). Larger values, infinities and NaNs are integers already: they are
//!   returned (NaNs quieted). The sign of the input is copied to the result,
//!   which gives the zeros their wasm sign.
//! - `sqrt`: a helper computes the correctly rounded `f64` root with integer
//!   operations; for `f32`, the `f64` root of the extended value rounded to
//!   `f32` is the correctly rounded `f32` root (53 >= 2 * 24 + 2 bits).

use crate::decode::ValType;
use crate::func::{Res, Tx, err};
use crate::runtime::Helper;
use ryvex_ir::{BinOp, CastOp, FCond, ICond, Type, Value};

const ICONDS: [ICond; 10] = [
    ICond::Eq,
    ICond::Ne,
    ICond::Slt,
    ICond::Ult,
    ICond::Sgt,
    ICond::Ugt,
    ICond::Sle,
    ICond::Ule,
    ICond::Sge,
    ICond::Uge,
];

const FCONDS: [FCond; 6] = [FCond::Eq, FCond::Ne, FCond::Lt, FCond::Gt, FCond::Le, FCond::Ge];

/// The integer type of the same width as a float type.
fn int_of(t: Type) -> Type {
    if t == Type::F32 { Type::I32 } else { Type::I64 }
}

fn val_of(t: Type) -> ValType {
    match t {
        Type::I32 => ValType::I32,
        Type::I64 => ValType::I64,
        Type::F32 => ValType::F32,
        _ => ValType::F64,
    }
}

impl Tx<'_, '_> {
    fn bool_i32(&mut self, c: Value) -> Value {
        self.cast(CastOp::Zext, c, Type::I32)
    }

    fn fconst(&mut self, t: Type, x: f64) -> Value {
        self.b().fconst(t, x)
    }

    fn bits_of(&mut self, x: Value) -> Value {
        let t = int_of(self.ty(x));
        self.cast(CastOp::Bitcast, x, t)
    }

    fn float_of(&mut self, x: Value, t: Type) -> Value {
        self.cast(CastOp::Bitcast, x, t)
    }

    fn sign_bit(&mut self, t: Type) -> Value {
        let it = int_of(t);
        self.iconst(it, 1i64 << (it.bits() - 1))
    }

    pub(crate) fn numeric(&mut self, code: u8) -> Res<()> {
        match code {
            0x45 | 0x50 => {
                let t = if code == 0x45 { ValType::I32 } else { ValType::I64 };
                let x = self.pop(t)?;
                let zero = self.iconst(crate::translate::ir_type(t), 0);
                let c = self.icmp(ICond::Eq, x, zero);
                let r = self.bool_i32(c);
                self.push(r, ValType::I32);
            }
            0x46..=0x4f | 0x51..=0x5a => {
                let (t, k) = if code < 0x50 { (ValType::I32, code - 0x46) } else { (ValType::I64, code - 0x51) };
                let b = self.pop(t)?;
                let a = self.pop(t)?;
                let c = self.icmp(ICONDS[k as usize], a, b);
                let r = self.bool_i32(c);
                self.push(r, ValType::I32);
            }
            0x5b..=0x66 => {
                let (t, k) = if code < 0x61 { (ValType::F32, code - 0x5b) } else { (ValType::F64, code - 0x61) };
                let b = self.pop(t)?;
                let a = self.pop(t)?;
                let c = self.fcmp(FCONDS[k as usize], a, b);
                let r = self.bool_i32(c);
                self.push(r, ValType::I32);
            }
            0x67..=0x8a => {
                let (t, k) = if code < 0x79 { (ValType::I32, code - 0x67) } else { (ValType::I64, code - 0x79) };
                if k < 3 {
                    let x = self.pop(t)?;
                    let r = match k {
                        0 => self.clz(x),
                        1 => self.ctz(x),
                        _ => self.popcnt(x),
                    };
                    self.push(r, t);
                } else {
                    let b = self.pop(t)?;
                    let a = self.pop(t)?;
                    let r = self.int_binary(k, a, b);
                    self.push(r, t);
                }
            }
            0x8b..=0xa6 => {
                let (t, k) = if code < 0x99 { (ValType::F32, code - 0x8b) } else { (ValType::F64, code - 0x99) };
                if k < 7 {
                    let x = self.pop(t)?;
                    let r = self.float_unary(k, x);
                    self.push(r, t);
                } else {
                    let b = self.pop(t)?;
                    let a = self.pop(t)?;
                    let r = self.float_binary(k, a, b);
                    self.push(r, t);
                }
            }
            0xa7..=0xc4 => self.conversion(code)?,
            _ => return err(format!("unknown numeric opcode {code:#04x}")),
        }
        Ok(())
    }

    fn int_binary(&mut self, k: u8, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        match k {
            3 => self.bin(BinOp::Add, a, b),
            4 => self.bin(BinOp::Sub, a, b),
            5 => self.bin(BinOp::Mul, a, b),
            6 => {
                let zero = self.iconst(t, 0);
                let by_zero = self.icmp(ICond::Eq, b, zero);
                self.trap_if(by_zero);
                let min = self.iconst(t, 1i64 << (t.bits() - 1));
                let minus_one = self.iconst(t, -1);
                let c1 = self.icmp(ICond::Eq, a, min);
                let c2 = self.icmp(ICond::Eq, b, minus_one);
                let overflow = self.bin(BinOp::And, c1, c2);
                self.trap_if(overflow);
                self.bin(BinOp::SDiv, a, b)
            }
            7 | 9 => {
                let zero = self.iconst(t, 0);
                let by_zero = self.icmp(ICond::Eq, b, zero);
                self.trap_if(by_zero);
                self.bin(if k == 7 { BinOp::UDiv } else { BinOp::URem }, a, b)
            }
            8 => {
                let zero = self.iconst(t, 0);
                let by_zero = self.icmp(ICond::Eq, b, zero);
                self.trap_if(by_zero);
                // x rem -1 is 0, which x rem 1 gives without the overflow of MIN.
                let minus_one = self.iconst(t, -1);
                let one = self.iconst(t, 1);
                let is_m1 = self.icmp(ICond::Eq, b, minus_one);
                let d = self.select(is_m1, one, b);
                self.bin(BinOp::SRem, a, d)
            }
            10 => self.bin(BinOp::And, a, b),
            11 => self.bin(BinOp::Or, a, b),
            12 => self.bin(BinOp::Xor, a, b),
            13 => self.bin(BinOp::Shl, a, b),
            14 => self.bin(BinOp::AShr, a, b),
            15 => self.bin(BinOp::LShr, a, b),
            _ => {
                // Rotations.
                let mask = self.iconst(t, t.bits() as i64 - 1);
                let k1 = self.bin(BinOp::And, b, mask);
                let zero = self.iconst(t, 0);
                let neg = self.bin(BinOp::Sub, zero, b);
                let k2 = self.bin(BinOp::And, neg, mask);
                let (first, second) = if k == 16 { (BinOp::Shl, BinOp::LShr) } else { (BinOp::LShr, BinOp::Shl) };
                let x = self.bin(first, a, k1);
                let y = self.bin(second, a, k2);
                self.bin(BinOp::Or, x, y)
            }
        }
    }

    fn popcnt(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let wide = t == Type::I64;
        let m = |pattern: u64| if wide { pattern as i64 } else { pattern as u32 as i64 };
        let c1 = self.iconst(t, 1);
        let c2 = self.iconst(t, 2);
        let c4 = self.iconst(t, 4);
        let m1 = self.iconst(t, m(0x5555_5555_5555_5555));
        let m2 = self.iconst(t, m(0x3333_3333_3333_3333));
        let m4 = self.iconst(t, m(0x0f0f_0f0f_0f0f_0f0f));
        let h = self.iconst(t, m(0x0101_0101_0101_0101));
        let top = self.iconst(t, t.bits() as i64 - 8);
        // x - ((x >> 1) & m1)
        let s = self.bin(BinOp::LShr, x, c1);
        let s = self.bin(BinOp::And, s, m1);
        let x = self.bin(BinOp::Sub, x, s);
        // (x & m2) + ((x >> 2) & m2)
        let lo = self.bin(BinOp::And, x, m2);
        let s = self.bin(BinOp::LShr, x, c2);
        let hi = self.bin(BinOp::And, s, m2);
        let x = self.bin(BinOp::Add, lo, hi);
        // (x + (x >> 4)) & m4
        let s = self.bin(BinOp::LShr, x, c4);
        let x = self.bin(BinOp::Add, x, s);
        let x = self.bin(BinOp::And, x, m4);
        // (x * h) >> (bits - 8)
        let x = self.bin(BinOp::Mul, x, h);
        self.bin(BinOp::LShr, x, top)
    }

    fn ctz(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let zero = self.iconst(t, 0);
        let one = self.iconst(t, 1);
        let neg = self.bin(BinOp::Sub, zero, x);
        let low = self.bin(BinOp::And, x, neg);
        let below = self.bin(BinOp::Sub, low, one);
        self.popcnt(below)
    }

    fn clz(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let mut x = x;
        let mut shift = 1;
        while shift < t.bits() {
            let s = self.iconst(t, shift as i64);
            let y = self.bin(BinOp::LShr, x, s);
            x = self.bin(BinOp::Or, x, y);
            shift *= 2;
        }
        let ones = self.iconst(t, -1);
        let not = self.bin(BinOp::Xor, x, ones);
        self.popcnt(not)
    }

    fn fabs(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let bits = self.bits_of(x);
        let sign = self.sign_bit(t);
        let ones = self.iconst(int_of(t), -1);
        let mask = self.bin(BinOp::Xor, sign, ones);
        let r = self.bin(BinOp::And, bits, mask);
        self.float_of(r, t)
    }

    fn fneg(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let bits = self.bits_of(x);
        let sign = self.sign_bit(t);
        let r = self.bin(BinOp::Xor, bits, sign);
        self.float_of(r, t)
    }

    /// The magnitude of `a` with the sign of `b`.
    fn copysign(&mut self, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        let ia = self.bits_of(a);
        let ib = self.bits_of(b);
        let sign = self.sign_bit(t);
        let ones = self.iconst(int_of(t), -1);
        let mask = self.bin(BinOp::Xor, sign, ones);
        let mag = self.bin(BinOp::And, ia, mask);
        let s = self.bin(BinOp::And, ib, sign);
        let r = self.bin(BinOp::Or, mag, s);
        self.float_of(r, t)
    }

    fn float_unary(&mut self, k: u8, x: Value) -> Value {
        match k {
            0 => self.fabs(x),
            1 => self.fneg(x),
            6 => self.sqrt(x),
            _ => self.round(k, x),
        }
    }

    fn sqrt(&mut self, x: Value) -> Value {
        if self.ty(x) == Type::F64 {
            return self.helper(Helper::Sqrt, vec![x], Some(Type::F64));
        }
        let wide = self.cast(CastOp::FExt, x, Type::F64);
        let r = self.helper(Helper::Sqrt, vec![wide], Some(Type::F64));
        self.cast(CastOp::FTrunc, r, Type::F32)
    }

    /// `ceil` (2), `floor` (3), `trunc` (4), `nearest` (5).
    fn round(&mut self, k: u8, x: Value) -> Value {
        let t = self.ty(x);
        let big = if t == Type::F32 { 8388608.0 } else { 4503599627370496.0 };
        let ax = self.fabs(x);
        let limit = self.fconst(t, big);
        let small = self.fcmp(FCond::Lt, ax, limit);
        let r = if k == 5 {
            let s = self.bin(BinOp::FAdd, ax, limit);
            self.bin(BinOp::FSub, s, limit)
        } else {
            let i = self.cast(CastOp::FToSI, x, Type::I64);
            let tr = self.cast(CastOp::SIToF, i, t);
            match k {
                2 => {
                    let one = self.fconst(t, 1.0);
                    let up = self.bin(BinOp::FAdd, tr, one);
                    let below = self.fcmp(FCond::Lt, tr, x);
                    self.select(below, up, tr)
                }
                3 => {
                    let one = self.fconst(t, 1.0);
                    let down = self.bin(BinOp::FSub, tr, one);
                    let above = self.fcmp(FCond::Gt, tr, x);
                    self.select(above, down, tr)
                }
                _ => tr,
            }
        };
        let signed = self.copysign(r, x);
        // Large values, infinities, NaNs: x itself (NaNs quieted by the add).
        let minus_zero = self.fconst(t, -0.0);
        let same = self.bin(BinOp::FAdd, x, minus_zero);
        self.select(small, signed, same)
    }

    fn float_binary(&mut self, k: u8, a: Value, b: Value) -> Value {
        match k {
            7 => self.bin(BinOp::FAdd, a, b),
            8 => self.bin(BinOp::FSub, a, b),
            9 => self.bin(BinOp::FMul, a, b),
            10 => self.bin(BinOp::FDiv, a, b),
            11 | 12 => self.min_max(k == 11, a, b),
            _ => self.copysign(a, b),
        }
    }

    fn min_max(&mut self, min: bool, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        let lt = self.fcmp(FCond::Lt, a, b);
        let gt = self.fcmp(FCond::Gt, a, b);
        let ua = self.fcmp(FCond::Ne, a, a);
        let ub = self.fcmp(FCond::Ne, b, b);
        let nan = self.bin(BinOp::Or, ua, ub);
        let ia = self.bits_of(a);
        let ib = self.bits_of(b);
        let eq_bits = self.bin(if min { BinOp::Or } else { BinOp::And }, ia, ib);
        let eq = self.float_of(eq_bits, t);
        let (first, second) = if min { (lt, gt) } else { (gt, lt) };
        let inner = self.select(second, b, eq);
        let r = self.select(first, a, inner);
        let quiet = self.bin(BinOp::FAdd, a, b);
        self.select(nan, quiet, r)
    }

    /// A float to integer conversion that traps on NaN and out of range.
    fn trunc_checked(&mut self, x: Value, to: Type, signed: bool) -> Value {
        let t = self.ty(x);
        // The valid inputs: lo < x (or lo <= x) and x < hi.
        let (lo, inclusive, hi) = match (to, signed) {
            (Type::I32, true) if t == Type::F64 => (-2147483649.0, false, 2147483648.0),
            (Type::I32, true) => (-2147483648.0, true, 2147483648.0),
            (Type::I32, false) => (-1.0, false, 4294967296.0),
            (_, true) => (-9223372036854775808.0, true, 9223372036854775808.0),
            (_, false) => (-1.0, false, 18446744073709551616.0),
        };
        let lo = self.fconst(t, lo);
        let hi = self.fconst(t, hi);
        let c1 = self.fcmp(if inclusive { FCond::Ge } else { FCond::Gt }, x, lo);
        let c2 = self.fcmp(FCond::Lt, x, hi);
        let ok = self.bin(BinOp::And, c1, c2);
        self.trap_unless(ok);
        self.cast(if signed { CastOp::FToSI } else { CastOp::FToUI }, x, to)
    }

    fn conversion(&mut self, code: u8) -> Res<()> {
        use ValType::*;
        let (from, to) = match code {
            0xa7 => (I64, I32),
            0xa8 | 0xa9 => (F32, I32),
            0xaa | 0xab => (F64, I32),
            0xac | 0xad => (I32, I64),
            0xae | 0xaf => (F32, I64),
            0xb0 | 0xb1 => (F64, I64),
            0xb2 | 0xb3 => (I32, F32),
            0xb4 | 0xb5 => (I64, F32),
            0xb6 => (F64, F32),
            0xb7 | 0xb8 => (I32, F64),
            0xb9 | 0xba => (I64, F64),
            0xbb => (F32, F64),
            0xbc => (F32, I32),
            0xbd => (F64, I64),
            0xbe => (I32, F32),
            0xbf => (I64, F64),
            0xc0 | 0xc1 => (I32, I32),
            _ => (I64, I64),
        };
        let x = self.pop(from)?;
        let ty = crate::translate::ir_type(to);
        let r = match code {
            0xa7 => self.cast(CastOp::Trunc, x, ty),
            0xa8 | 0xaa | 0xae | 0xb0 => self.trunc_checked(x, ty, true),
            0xa9 | 0xab | 0xaf | 0xb1 => self.trunc_checked(x, ty, false),
            0xac => self.cast(CastOp::Sext, x, ty),
            0xad => self.cast(CastOp::Zext, x, ty),
            0xb2 | 0xb4 | 0xb7 | 0xb9 => self.cast(CastOp::SIToF, x, ty),
            0xb3 | 0xb5 | 0xb8 | 0xba => self.cast(CastOp::UIToF, x, ty),
            0xb6 => self.cast(CastOp::FTrunc, x, ty),
            0xbb => self.cast(CastOp::FExt, x, ty),
            0xbc..=0xbf => self.cast(CastOp::Bitcast, x, ty),
            _ => {
                let narrow = match code {
                    0xc0 | 0xc2 => Type::I8,
                    0xc1 | 0xc3 => Type::I16,
                    _ => Type::I32,
                };
                let n = self.cast(CastOp::Trunc, x, narrow);
                self.cast(CastOp::Sext, n, ty)
            }
        };
        self.push(r, val_of(ty));
        Ok(())
    }

    /// The saturating conversions: the casts of the IR.
    pub(crate) fn trunc_sat(&mut self, n: u8) -> Res<()> {
        if n > 7 {
            return err(format!("unknown saturating conversion {n}"));
        }
        let from = if n & 2 == 0 { ValType::F32 } else { ValType::F64 };
        let to = if n < 4 { Type::I32 } else { Type::I64 };
        let x = self.pop(from)?;
        let op = if n & 1 == 0 { CastOp::FToSI } else { CastOp::FToUI };
        let r = self.cast(op, x, to);
        self.push(r, val_of(to));
        Ok(())
    }
}
