//! The floats of 16 bits, `_Float16` and `__fp16`: a value is its bits in an
//! `i16`, which [`crate::parse`] has the operations convert to `float` and
//! back ([`Builtin::HalfIn`], [`Builtin::HalfOf`]), as
//! [`ryvex_codegen::half`] says. In a call, the bits are in the low half of
//! an `f32`, the register of the convention.

use super::*;
use ryvex_codegen::half::{self, Native};

impl FnGen<'_> {
    /// What the processor the function is for converts them with.
    fn half_native(&self) -> Option<Native> {
        match self.conv {
            Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64 => Some(Native::Aarch64),
            Conv::SysV | Conv::Win64 | Conv::I386 if cpu::current().has(cpu::Features::F16C) => Some(Native::F16c),
            _ => None,
        }
    }

    fn half_call(&mut self, h: half::Helper, args: Vec<Value>, ret: T) -> Value {
        if !self.half_helpers.contains(&h) {
            self.half_helpers.push(h);
        }
        self.push(Inst::Call(h.name().into(), args, false), Some(ret))
    }

    /// The bits of a `float` or a `double` rounded, once, to 16 bits.
    pub(super) fn rounded_half(&mut self, x: Value) -> Value {
        let strict = self.def.strict_float;
        if let (Inst::Fconst(f), false) = (self.func.inst(x), strict) {
            let bits = half::from_f64(*f);
            return self.iconst(T::I16, bits.into());
        }
        let t = self.ty(x);
        if let Some(asm) = half::from_float(self.half_native(), x, t, strict) {
            let f = self.push(Inst::Asm(Box::new(asm)), Some(T::F32));
            return self.half_received(f);
        }
        let x = if t == T::F64 { x } else { self.cast_ir(CastOp::FExt, x, T::F64) };
        let bits = self.half_call(half::Helper::FromF64, vec![x], T::I32);
        self.cast_ir(CastOp::Trunc, bits, T::I16)
    }

    /// The value of a float of 16 bits as an `f32` or an `f64`, `t`.
    pub(super) fn widened_half(&mut self, bits: Value, t: T) -> Value {
        let strict = self.def.strict_float;
        if let (Inst::Iconst(b), false) = (self.func.inst(bits), strict) {
            let f = half::to_f64(*b as u16);
            return self.fconst(t, f);
        }
        if let Some(native) = self.half_native() {
            let f = self.half_register(bits, T::F32);
            if let Some(asm) = half::to_float(Some(native), f, t, strict) {
                return self.push(Inst::Asm(Box::new(asm)), Some(t));
            }
        }
        if t == T::F64 {
            let f = self.widened_half(bits, T::F32);
            return self.cast_ir(CastOp::FExt, f, t);
        }
        let bits = self.cast_ir(CastOp::Zext, bits, T::I32);
        self.half_call(half::Helper::ToF32, vec![bits], T::F32)
    }

    /// The bits of a float of 16 bits in the type `want` a convention passes
    /// it in: in the low bits of an `f32` or of an integer. The bits above,
    /// of which no callee may ask anything, are all set on RISC-V and
    /// LoongArch, where a narrower float in a register is so marked.
    pub(super) fn half_register(&mut self, bits: Value, want: T) -> Value {
        let boxed = matches!(self.conv, Conv::Lp64d | Conv::Ilp32d | Conv::La64);
        // The register they were just received in, as it is.
        if let Inst::Cast(CastOp::Trunc, w) = *self.func.inst(bits)
            && let Inst::Cast(CastOp::Bitcast, f) = *self.func.inst(w)
            && want == T::F32
            && self.ty(f) == want
            && !boxed
        {
            return f;
        }
        let mut w = self.cast_ir(CastOp::Zext, bits, T::I32);
        if boxed {
            let above = self.iconst(T::I32, 0xffff_0000);
            w = self.bin(IrBin::Or, w, above);
        }
        match want {
            T::F32 => self.cast_ir(CastOp::Bitcast, w, T::F32),
            t => self.resize(w, t, false),
        }
    }

    /// The bits of a float of 16 bits received as [`FnGen::half_register`]
    /// gives it.
    pub(super) fn half_received(&mut self, v: Value) -> Value {
        let v = match self.ty(v) {
            T::F32 => self.cast_ir(CastOp::Bitcast, v, T::I32),
            T::F64 => self.cast_ir(CastOp::Bitcast, v, T::I64),
            _ => v,
        };
        self.resize(v, T::I16, false)
    }

    /// Whether a float of 16 bits is not a zero, as an `i8`.
    pub(super) fn half_nonzero(&mut self, bits: Value) -> Value {
        let mask = self.iconst(T::I16, 0x7fff);
        let any = self.bin(IrBin::And, bits, mask);
        let zero = self.iconst(T::I16, 0);
        self.icmp(ICond::Ne, any, zero)
    }

    /// The conversion of a scalar of which one type at least is of 16 bits,
    /// each rounded once; the other is not of 128 bits.
    pub(super) fn conv_half(&mut self, v: Value, from: &Type, to: &Type) -> Value {
        const DOUBLE: Type = Type::Double(false);
        if from.is_half() && to.is_half() {
            return v;
        }
        if from.is_half() {
            if to.is_bool() {
                return self.half_nonzero(v);
            }
            if vt(to) == T::F64 {
                return self.widened_half(v, T::F64);
            }
            let f = self.widened_half(v, T::F32);
            return self.conv(f, &Type::Float, to);
        }
        if from.is_float() {
            return self.rounded_half(v);
        }
        // Every integer that is not above the largest is a `double`.
        let f = self.conv(v, from, &DOUBLE);
        self.rounded_half(f)
    }

    /// The `float` an operation computes with for `e`, a `_Float16`: where
    /// the target keeps what the operations of an expression compute beyond
    /// 16 bits, and `e` is one, that itself.
    pub(super) fn half_operand(&mut self, e: &Expr) -> Result<Value> {
        if let Some(x) = self.excess(e) {
            return self.rval(x);
        }
        let v = self.rval(e)?;
        Ok(self.widened_half(v, T::F32))
    }

    /// The operation in `float` that a `_Float16` is the rounded result of,
    /// where the target does not round it within an expression.
    fn excess<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        match &e.kind {
            ExprKind::Builtin(Builtin::HalfOf, args) if self.types.half_excess => Some(&args[0]),
            _ => None,
        }
    }

    /// The operation that gives an operand of type `float`, once the two
    /// conversions between it and the operation it is of are taken away.
    pub(super) fn through_half<'e>(&self, e: &'e Expr) -> &'e Expr {
        match &e.kind {
            ExprKind::Builtin(Builtin::HalfIn, args) => self.excess(&args[0]).map_or(e, |x| self.through_half(x)),
            _ => e,
        }
    }

    /// An operation done in `float`, rounded: its sign changed alone is that
    /// of the bits.
    pub(super) fn half_result(&mut self, e: &Expr) -> Result<Value> {
        if let ExprKind::Unary(UnOp::Neg, x) = &e.kind
            && let ExprKind::Builtin(Builtin::HalfIn, args) = &x.kind
            && self.excess(&args[0]).is_none()
        {
            let bits = self.rval(&args[0])?;
            let sign = self.iconst(T::I16, 0x8000);
            return Ok(self.bin(IrBin::Xor, bits, sign));
        }
        let x = self.rval(e)?;
        Ok(self.rounded_half(x))
    }

    /// The type a piece of an aggregate has in memory: an `f32` where a float
    /// of 16 bits is is that ([`abi::half_at`]).
    pub(super) fn piece_in_memory(&self, t: T, ty: &Type, off: u32) -> T {
        if t == T::F32 && abi::half_at(ty, off, self.types) { T::I16 } else { t }
    }

    /// [`FnGen::load_piece`] of an aggregate of type `ty`.
    pub(super) fn load_member(&mut self, t: T, ty: &Type, base: Value, off: u32, align: u64) -> Value {
        let there = self.piece_in_memory(t, ty, off);
        let v = self.load_piece(there, base, off.into(), align);
        if there == t { v } else { self.half_register(v, t) }
    }

    /// [`FnGen::store_piece`] of an aggregate of type `ty`, at `at` bytes.
    pub(super) fn store_member(&mut self, v: Value, ty: &Type, base: Value, at: i64, off: u32) {
        let t = self.ty(v);
        let v = if self.piece_in_memory(t, ty, off) == t { v } else { self.half_received(v) };
        self.store_piece(v, base, at + i64::from(off), 0);
    }

    /// A `long double` of 128 or 80 bits as a `double` rounded to odd: cut
    /// after its 53 bits, the last one set when something is lost, so that
    /// rounding it again to 16 bits rounds the value itself. One too large or
    /// too small for a `double` is one as far beyond every float of 16 bits.
    pub(super) fn quad_to_odd(&mut self, p: Pair) -> Value {
        let k = |g: &mut Self, v: u64| g.iconst(T::I64, v as i64);
        let exponent = k(self, 0x7fff);
        // The sign at the top, the exponent, and the 52 bits after the
        // leading one, the last one saying that there are more.
        let (sign, e, fraction, rest) = if self.types.x87 {
            let (bit, by) = (k(self, 0x8000), k(self, 48));
            let s = self.bin(IrBin::And, p.hi, bit);
            let sign = self.bin(IrBin::Shl, s, by);
            let e = self.bin(IrBin::And, p.hi, exponent);
            let (one, twelve, low) = (k(self, 1), k(self, 12), k(self, 0x7ff));
            // Without the leading one, which this format writes.
            let m = self.bin(IrBin::Shl, p.lo, one);
            (sign, e, self.bin(IrBin::LShr, m, twelve), self.bin(IrBin::And, p.lo, low))
        } else {
            let (bit, by, mask) = (k(self, 1 << 63), k(self, 48), k(self, (1 << 48) - 1));
            let sign = self.bin(IrBin::And, p.hi, bit);
            let e = self.bin(IrBin::LShr, p.hi, by);
            let e = self.bin(IrBin::And, e, exponent);
            let (four, sixty, low) = (k(self, 4), k(self, 60), k(self, (1 << 60) - 1));
            let m = self.bin(IrBin::And, p.hi, mask);
            let m = self.bin(IrBin::Shl, m, four);
            let below = self.bin(IrBin::LShr, p.lo, sixty);
            (sign, e, self.bin(IrBin::Or, m, below), self.bin(IrBin::And, p.lo, low))
        };
        let zero = k(self, 0);
        let more = self.icmp(ICond::Ne, rest, zero);
        let more = self.resize(more, T::I64, false);
        let fraction = self.bin(IrBin::Or, fraction, more);
        // Beyond 2^1000, and 2^-1000 below, unless it is a zero.
        let (bias, by) = (k(self, 16383 - 1023), k(self, 52));
        let own = self.bin(IrBin::Sub, e, bias);
        let own = self.bin(IrBin::Shl, own, by);
        let own = self.bin(IrBin::Or, own, fraction);
        let (top, large) = (k(self, 16383 + 1000), k(self, 2023 << 52));
        let above = self.icmp(ICond::Ugt, e, top);
        let r = self.select(above, large, own);
        let (bottom, small) = (k(self, 16383 - 1000), k(self, 23 << 52));
        let any = self.bin(IrBin::Or, e, fraction);
        let any = self.icmp(ICond::Ne, any, zero);
        let small = self.select(any, small, zero);
        let under = self.icmp(ICond::Ult, e, bottom);
        let r = self.select(under, small, r);
        let infinite = k(self, 0x7ff << 52);
        let special = self.bin(IrBin::Or, infinite, fraction);
        let last = self.icmp(ICond::Eq, e, exponent);
        let r = self.select(last, special, r);
        let r = self.bin(IrBin::Or, r, sign);
        self.cast_ir(CastOp::Bitcast, r, T::F64)
    }
}
