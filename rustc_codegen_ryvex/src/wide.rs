//! 128-bit integers. RYVEX has no 128-bit type: these values stay in memory
//! (low half first) and their operations work on two 64-bit halves, with the
//! harder ones (multiplication, division) done by the functions of
//! `compiler_builtins`, which the standard library always links.

use rustc_middle::mir::{BinOp as MirBin, UnOp as MirUn};
use rustc_middle::ty::layout::TyAndLayout;
use ryvex_ir::{BinOp, ICond, Inst, Type, UnOp, Value};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::rvalue::icond;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// The two halves of a 128-bit operand.
    pub fn wide_halves(&mut self, op: OpRef<'tcx>) -> (Value, Value) {
        let (p, align) = match op.val {
            OpVal::Mem(p, align) => (p, align),
            _ => (self.spill(op), op.layout.align),
        };
        let lo = self.load_aligned(Type::I64, p, 0, align);
        let hi = self.load_aligned(Type::I64, p, 8, align);
        (lo, hi)
    }

    /// A 128-bit value from its halves, in a fresh slot.
    pub fn wide_value(&mut self, lo: Value, hi: Value, layout: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let p = self.alloca(16, 16);
        self.store(lo, p, 0);
        self.store(hi, p, 8);
        OpRef::mem(p, layout)
    }

    /// Calls a `compiler_builtins` function on 128-bit values; returns the
    /// halves of its 128-bit result.
    pub fn wide_call(&mut self, name: &str, args: Vec<Value>) -> (Value, Value) {
        let lo = self.call(name, args, Some(Type::I64));
        let hi = self.push(Inst::Result(lo, 1), Some(Type::I64));
        (lo, hi)
    }

    pub fn wide_unop(&mut self, op: MirUn, a: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let (lo, hi) = self.wide_halves(a);
        match op {
            MirUn::Not => {
                let l = self.bx().unary(UnOp::Not, lo);
                let h = self.bx().unary(UnOp::Not, hi);
                self.wide_value(l, h, to)
            }
            _ => {
                let zero = self.iconst(Type::I64, 0);
                let (l, h) = self.wide_sub((zero, zero), (lo, hi));
                self.wide_value(l, h, to)
            }
        }
    }

    fn wide_add(&mut self, a: (Value, Value), b: (Value, Value)) -> (Value, Value) {
        let lo = self.bin(BinOp::Add, a.0, b.0);
        let c = self.bx().icmp(ICond::Ult, lo, a.0);
        let carry = self.int_resize(c, Type::I64, false);
        let h = self.bin(BinOp::Add, a.1, b.1);
        let hi = self.bin(BinOp::Add, h, carry);
        (lo, hi)
    }

    fn wide_sub(&mut self, a: (Value, Value), b: (Value, Value)) -> (Value, Value) {
        let lo = self.bin(BinOp::Sub, a.0, b.0);
        let c = self.bx().icmp(ICond::Ult, a.0, b.0);
        let borrow = self.int_resize(c, Type::I64, false);
        let h = self.bin(BinOp::Sub, a.1, b.1);
        let hi = self.bin(BinOp::Sub, h, borrow);
        (lo, hi)
    }

    /// `a cond b` on 128-bit values.
    pub fn wide_compare(&mut self, cond: ICond, a: (Value, Value), b: (Value, Value)) -> Value {
        match cond {
            ICond::Eq | ICond::Ne => {
                let x = self.bin(BinOp::Xor, a.0, b.0);
                let y = self.bin(BinOp::Xor, a.1, b.1);
                let z = self.bin(BinOp::Or, x, y);
                let zero = self.iconst(Type::I64, 0);
                self.bx().icmp(cond, z, zero)
            }
            _ => {
                // The high halves decide, unless they are equal.
                let strict = match cond {
                    ICond::Slt | ICond::Sle => ICond::Slt,
                    ICond::Sgt | ICond::Sge => ICond::Sgt,
                    ICond::Ult | ICond::Ule => ICond::Ult,
                    _ => ICond::Ugt,
                };
                let low = match cond {
                    ICond::Slt | ICond::Ult => ICond::Ult,
                    ICond::Sle | ICond::Ule => ICond::Ule,
                    ICond::Sgt | ICond::Ugt => ICond::Ugt,
                    _ => ICond::Uge,
                };
                let first = self.bx().icmp(strict, a.1, b.1);
                let eq = self.bx().icmp(ICond::Eq, a.1, b.1);
                let second = self.bx().icmp(low, a.0, b.0);
                let tie = self.bin(BinOp::And, eq, second);
                self.bin(BinOp::Or, first, tie)
            }
        }
    }

    /// `ctpop`, `ctlz`, `cttz`, `bswap` and `bitreverse` on a 128-bit
    /// value, from the same operations on its halves.
    pub fn wide_bit_intrinsic(&mut self, name: &str, a: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let (lo, hi) = self.wide_halves(a);
        let zero = self.iconst(Type::I64, 0);
        let sixty_four = self.iconst(Type::I64, 64);
        let count = |cx: &mut Self, v: Value| {
            let v = match crate::abi::repr(to) {
                crate::abi::Repr::Scalar(t) => cx.int_resize(v, t, false),
                _ => v,
            };
            OpRef { val: OpVal::Imm(v), layout: to }
        };
        match name {
            "ctpop" => {
                let a = self.bit_intrinsic("ctpop", lo);
                let b = self.bit_intrinsic("ctpop", hi);
                let r = self.bin(BinOp::Add, a, b);
                count(self, r)
            }
            "ctlz" | "ctlz_nonzero" => {
                let in_hi = self.bit_intrinsic("ctlz", hi);
                let in_lo = self.bit_intrinsic("ctlz", lo);
                let in_lo = self.bin(BinOp::Add, in_lo, sixty_four);
                let hi_zero = self.bx().icmp(ICond::Eq, hi, zero);
                let r = self.bx().select(hi_zero, in_lo, in_hi);
                count(self, r)
            }
            "cttz" | "cttz_nonzero" => {
                let in_lo = self.bit_intrinsic("cttz", lo);
                let in_hi = self.bit_intrinsic("cttz", hi);
                let in_hi = self.bin(BinOp::Add, in_hi, sixty_four);
                let lo_zero = self.bx().icmp(ICond::Eq, lo, zero);
                let r = self.bx().select(lo_zero, in_hi, in_lo);
                count(self, r)
            }
            _ => {
                // bswap and bitreverse: the halves swap places.
                let l = self.bit_intrinsic(name, hi);
                let h = self.bit_intrinsic(name, lo);
                self.wide_value(l, h, to)
            }
        }
    }

    /// `x` shifted by `s`, less than 128: each half by `s` modulo 64, with
    /// the bits that leave the other one, then a half in the place of the
    /// other for 64 and more.
    fn wide_shift(&mut self, op: BinOp, x: (Value, Value), s: Value) -> (Value, Value) {
        let k = |fx: &mut Self, v: i64| fx.iconst(Type::I64, v);
        let left = op == BinOp::Shl;
        let (near, far) = if left { x } else { (x.1, x.0) };
        let back = if left { BinOp::LShr } else { BinOp::Shl };
        // The bits of `near` that go to the other half, by 64 - s: by one,
        // then by 63 - s, a shift of 64 bits being one of none.
        let one = k(self, 1);
        let ones = k(self, 63);
        let rest = self.bin(BinOp::Xor, s, ones);
        let gone = self.bin(back, near, one);
        let gone = self.bin(back, gone, rest);
        let of_near = self.bin(op, near, s);
        let of_far = self.bin(if left { op } else { BinOp::LShr }, far, s);
        let of_far = self.bin(BinOp::Or, of_far, gone);
        let empty = if op == BinOp::AShr { self.bin(op, near, ones) } else { k(self, 0) };
        let bit = k(self, 64);
        let whole = self.bin(BinOp::And, s, bit);
        let zero = k(self, 0);
        let whole = self.bx().icmp(ICond::Ne, whole, zero);
        let new_near = self.bx().select(whole, empty, of_near);
        let new_far = self.bx().select(whole, of_near, of_far);
        if left { (new_near, new_far) } else { (new_far, new_near) }
    }

    /// Rotation of a 128-bit value.
    pub fn wide_rotate(&mut self, left: bool, a: OpRef<'tcx>, amount: Value, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let x = self.wide_halves(a);
        let amount = self.int_resize(amount, Type::I64, false);
        let mask = self.iconst(Type::I64, 127);
        let s = self.bin(BinOp::And, amount, mask);
        let bits = self.iconst(Type::I64, 128);
        let back = self.bin(BinOp::Sub, bits, s);
        let back = self.bin(BinOp::And, back, mask);
        let (first, second) = if left { (BinOp::Shl, BinOp::LShr) } else { (BinOp::LShr, BinOp::Shl) };
        let a = self.wide_shift(first, x, s);
        let b = self.wide_shift(second, x, back);
        let l = self.bin(BinOp::Or, a.0, b.0);
        let h = self.bin(BinOp::Or, a.1, b.1);
        self.wide_value(l, h, to)
    }

    /// A cast between a 128-bit integer and a float, by the conversion
    /// functions of `compiler_builtins` (which saturate like `as`).
    pub fn wide_float_cast(
        &mut self,
        kind: rustc_middle::mir::CastKind,
        op: OpRef<'tcx>,
        to: TyAndLayout<'tcx>,
    ) -> Option<OpRef<'tcx>> {
        use rustc_middle::mir::CastKind;
        match (kind, repr(op.layout), repr(to)) {
            (CastKind::IntToFloat, Repr::Mem, Repr::Scalar(t)) if op.layout.size.bytes() == 16 && t.is_float() => {
                let signed = op.layout.ty.is_signed();
                let f = match (signed, t) {
                    (true, Type::F64) => "__floattidf",
                    (false, Type::F64) => "__floatuntidf",
                    (true, _) => "__floattisf",
                    (false, _) => "__floatuntisf",
                };
                let (lo, hi) = self.wide_halves(op);
                let r = self.call(f, vec![lo, hi], Some(t));
                Some(OpRef { val: OpVal::Imm(r), layout: to })
            }
            (CastKind::FloatToInt, Repr::Scalar(t), Repr::Mem) if to.size.bytes() == 16 && t.is_float() => {
                let signed = to.ty.is_signed();
                let f = match (signed, t) {
                    (true, Type::F64) => "__fixdfti",
                    (false, Type::F64) => "__fixunsdfti",
                    (true, _) => "__fixsfti",
                    (false, _) => "__fixunssfti",
                };
                let v = self.imm(op);
                let (l, h) = self.wide_call(f, vec![v]);
                Some(self.wide_value(l, h, to))
            }
            _ => None,
        }
    }

    /// A sum, a difference or a product of 128 bits (`AddWithOverflow`...),
    /// and whether it overflows.
    fn wide_overflowing(
        &mut self,
        op: MirBin,
        x: (Value, Value),
        y: (Value, Value),
        signed: bool,
    ) -> ((Value, Value), Value) {
        match op {
            MirBin::AddWithOverflow => {
                let r = self.wide_add(x, y);
                let of = if signed {
                    let s1 = self.bin(BinOp::Xor, x.1, r.1);
                    let s2 = self.bin(BinOp::Xor, y.1, r.1);
                    let both = self.bin(BinOp::And, s1, s2);
                    let zero = self.iconst(Type::I64, 0);
                    self.bx().icmp(ICond::Slt, both, zero)
                } else {
                    self.wide_compare(ICond::Ult, r, x)
                };
                (r, of)
            }
            MirBin::SubWithOverflow => {
                let r = self.wide_sub(x, y);
                let of = if signed {
                    let s1 = self.bin(BinOp::Xor, x.1, y.1);
                    let s2 = self.bin(BinOp::Xor, x.1, r.1);
                    let both = self.bin(BinOp::And, s1, s2);
                    let zero = self.iconst(Type::I64, 0);
                    self.bx().icmp(ICond::Slt, both, zero)
                } else {
                    self.wide_compare(ICond::Ult, x, y)
                };
                (r, of)
            }
            _ => {
                let flag = self.alloca(4, 4);
                let zero = self.iconst(Type::I32, 0);
                self.store(zero, flag, 0);
                let f = if signed { "__rust_i128_mulo" } else { "__rust_u128_mulo" };
                let r = self.wide_call(f, vec![x.0, x.1, y.0, y.1, flag]);
                let o = self.load(Type::I32, flag, 0);
                let z = self.iconst(Type::I32, 0);
                let of = self.bx().icmp(ICond::Ne, o, z);
                (r, of)
            }
        }
    }

    /// `saturating_add` and `saturating_sub`: the bound that the exact result
    /// is past, when it overflows.
    pub fn wide_saturating(
        &mut self,
        op: MirBin,
        a: OpRef<'tcx>,
        b: OpRef<'tcx>,
        to: TyAndLayout<'tcx>,
    ) -> OpRef<'tcx> {
        let signed = a.layout.ty.is_signed();
        let (x, y) = (self.wide_halves(a), self.wide_halves(b));
        let (r, of) = self.wide_overflowing(op, x, y, signed);
        let (low, high) = if signed {
            // The minimum for a negative `x`, the maximum for another.
            let by = self.iconst(Type::I64, 63);
            let sign = self.bin(BinOp::AShr, x.1, by);
            let ones = self.iconst(Type::I64, -1);
            let max = self.iconst(Type::I64, i64::MAX);
            (self.bin(BinOp::Xor, sign, ones), self.bin(BinOp::Xor, sign, max))
        } else {
            let bound = self.iconst(Type::I64, if op == MirBin::AddWithOverflow { -1 } else { 0 });
            (bound, bound)
        };
        let l = self.bx().select(of, low, r.0);
        let h = self.bx().select(of, high, r.1);
        self.wide_value(l, h, to)
    }

    pub fn wide_binop(&mut self, op: MirBin, a: OpRef<'tcx>, b: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        if a.layout.size.bytes() != 16 {
            self.unsupported(&format!("the operation {op:?} on `{}`", a.layout.ty));
            return OpRef::zst(to);
        }
        let signed = a.layout.ty.is_signed();
        let x = self.wide_halves(a);
        let bool_result = |_: &mut Self, v: Value| OpRef { val: OpVal::Imm(v), layout: to };
        match op {
            MirBin::Eq | MirBin::Ne | MirBin::Lt | MirBin::Le | MirBin::Gt | MirBin::Ge => {
                let y = self.wide_halves(b);
                let r = self.wide_compare(icond(op, signed), x, y);
                bool_result(self, r)
            }
            MirBin::Cmp => {
                let y = self.wide_halves(b);
                let (lt, gt) = if signed { (ICond::Slt, ICond::Sgt) } else { (ICond::Ult, ICond::Ugt) };
                let l = self.wide_compare(lt, x, y);
                let g = self.wide_compare(gt, x, y);
                let r = self.bin(BinOp::Sub, g, l);
                bool_result(self, r)
            }
            MirBin::Shl | MirBin::ShlUnchecked | MirBin::Shr | MirBin::ShrUnchecked => {
                let amount = match b.val {
                    OpVal::Mem(..) => self.wide_halves(b).0,
                    _ => {
                        let v = self.imm(b);
                        self.int_resize(v, Type::I64, false)
                    }
                };
                let mask = self.iconst(Type::I64, 127);
                let amount = self.bin(BinOp::And, amount, mask);
                let op = match op {
                    MirBin::Shl | MirBin::ShlUnchecked => BinOp::Shl,
                    _ if signed => BinOp::AShr,
                    _ => BinOp::LShr,
                };
                let (l, h) = self.wide_shift(op, x, amount);
                self.wide_value(l, h, to)
            }
            MirBin::AddWithOverflow | MirBin::SubWithOverflow | MirBin::MulWithOverflow => {
                let y = self.wide_halves(b);
                let (r, of) = self.wide_overflowing(op, x, y, signed);
                // A `(u128, bool)` in memory.
                let p = self.alloca(to.size.bytes(), 16);
                self.store(r.0, p, 0);
                self.store(r.1, p, 8);
                let flag_off = to.fields.offset(1).bytes();
                self.store(of, p, flag_off as i64);
                OpRef::mem(p, to)
            }
            _ => {
                let y = self.wide_halves(b);
                let (l, h) = match op {
                    MirBin::Add | MirBin::AddUnchecked => self.wide_add(x, y),
                    MirBin::Sub | MirBin::SubUnchecked => self.wide_sub(x, y),
                    MirBin::BitAnd => (self.bin(BinOp::And, x.0, y.0), self.bin(BinOp::And, x.1, y.1)),
                    MirBin::BitOr => (self.bin(BinOp::Or, x.0, y.0), self.bin(BinOp::Or, x.1, y.1)),
                    MirBin::BitXor => (self.bin(BinOp::Xor, x.0, y.0), self.bin(BinOp::Xor, x.1, y.1)),
                    MirBin::Mul | MirBin::MulUnchecked => self.wide_call("__multi3", vec![x.0, x.1, y.0, y.1]),
                    MirBin::Div => {
                        let f = if signed { "__divti3" } else { "__udivti3" };
                        self.wide_call(f, vec![x.0, x.1, y.0, y.1])
                    }
                    MirBin::Rem => {
                        let f = if signed { "__modti3" } else { "__umodti3" };
                        self.wide_call(f, vec![x.0, x.1, y.0, y.1])
                    }
                    _ => {
                        self.unsupported(&format!("the operation {op:?} on `{}`", a.layout.ty));
                        return OpRef::zst(to);
                    }
                };
                self.wide_value(l, h, to)
            }
        }
    }
}
