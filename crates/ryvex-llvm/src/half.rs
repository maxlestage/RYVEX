//! `half`, the float of 16 bits (`_Float16` of C, `f16` of Rust): a value is
//! its bits in an `i16`, as in memory. The IR of RYVEX has no such float:
//! each operation widens its operands to `f32` and rounds what it gives,
//! which is what an operation of 16 bits gives, as
//! [`ryvex_codegen::half`] says (a fused multiplication and addition is done
//! in `f64`). LLVM does the same where the processor has no arithmetic of 16
//! bits, and where it may have one RYVEX does not use it. A conversion is
//! rounded once, whatever it is from.
//!
//! In a call, the bits are in the low half of the register of a `float`, or
//! of the word that stands for it: an `f32` that is never computed with
//! ([`crate::layout::Layout::crossing`]). A vector of them, computed element
//! by element, crosses it as the vector of `i16` of its bits; on x86-64
//! (System V) one of 1 to 4 elements takes the low 8 bytes of a register of
//! SSE ([`crate::abi::float_pairs`]). The bits above a `half` in its register
//! say nothing, but on RISC-V and LoongArch64, where they are all set.

use crate::Error;
use crate::abi::Abi;
use crate::llvm::{Arg, Operand, Ty};
use crate::pieces::Shape;
use crate::translate::{Fx, Sc, err};
use ryvex_codegen::half::{self, Helper, Native};
use ryvex_codegen::{Arch, cpu};
use ryvex_ir::{BinOp, CastOp, FmaOp, ICond, Inst, Lane, Type, Value};

impl Fx<'_, '_> {
    /// Whether a type is `half`, or a vector of them.
    pub(crate) fn is_half(&self, ty: &Ty) -> Result<bool, Error> {
        Ok(match self.lay().resolve(ty)? {
            Ty::Half => true,
            Ty::Vector(_, e) => *self.lay().resolve(e)? == Ty::Half,
            _ => false,
        })
    }

    /// What the processor the module is for converts them with.
    fn half_native(&self) -> Option<Native> {
        match self.cx.target.arch {
            Arch::Aarch64 => Some(Native::Aarch64),
            Arch::X86_64 | Arch::I686 if cpu::current().has(cpu::Features::F16C) => Some(Native::F16c),
            _ => None,
        }
    }

    fn half_helper(&mut self, h: Helper, x: Value, ret: Type) -> Value {
        self.cx.halves.borrow_mut().insert(h);
        self.push(Inst::Call(h.name().into(), vec![x], false), Some(ret))
    }

    /// The bits of an `f32` or an `f64` rounded, once, to 16 bits.
    pub(crate) fn rounded_half(&mut self, x: Value) -> Value {
        if let Inst::Fconst(f) = self.f.inst(x) {
            let bits = half::from_f64(*f);
            return self.iconst(Type::I16, bits.into());
        }
        let t = self.ty(x);
        if let Some(asm) = half::from_float(self.half_native(), x, t, false) {
            let f = self.push(Inst::Asm(Box::new(asm)), Some(Type::F32));
            return self.half_received(f);
        }
        let x = if t == Type::F64 { x } else { self.cast(CastOp::FExt, x, Type::F64) };
        let bits = self.half_helper(Helper::FromF64, x, Type::I32);
        self.resize(bits, Type::I16)
    }

    /// The value of a `half` as an `f32`, exact.
    pub(crate) fn widened_half(&mut self, bits: Value) -> Value {
        if let Inst::Iconst(b) = self.f.inst(bits) {
            let f = half::to_f64(*b as u16);
            return self.fconst(Type::F32, f);
        }
        if let Some(native) = self.half_native() {
            let w = self.resize(bits, Type::I32);
            let f = self.cast(CastOp::Bitcast, w, Type::F32);
            if let Some(asm) = half::to_float(Some(native), f, Type::F32, false) {
                return self.push(Inst::Asm(Box::new(asm)), Some(Type::F32));
            }
        }
        let bits = self.resize(bits, Type::I32);
        self.half_helper(Helper::ToF32, bits, Type::F32)
    }

    fn widened_half_f64(&mut self, bits: Value) -> Value {
        let f = self.widened_half(bits);
        self.cast(CastOp::FExt, f, Type::F64)
    }

    // --- Calls ---------------------------------------------------------------------

    /// The bits of a `half` as the `i32` whose register crosses a call.
    pub(crate) fn half_register(&mut self, bits: Value) -> Value {
        let w = self.resize(bits, Type::I32);
        match self.cx.abi {
            Abi::Lp64d | Abi::Ilp32d | Abi::La64 => self.bin_k(BinOp::Or, w, 0xffff_0000),
            _ => w,
        }
    }

    /// The bits of the `half` in the low half of an `f32`.
    fn half_received(&mut self, f: Value) -> Value {
        let w = self.cast(CastOp::Bitcast, f, Type::I32);
        self.resize(w, Type::I16)
    }

    /// The leaves of a value of type `ty` as they cross a call, each `half`
    /// alone or in an aggregate an `f32`.
    pub(crate) fn halves_sent(&mut self, ty: &Ty, mut vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        if self.lay().floated(ty)?.is_some() {
            let leaves = self.lay().crossing(ty)?;
            for (v, l) in vals.iter_mut().zip(leaves) {
                if l.ty == Type::F32 && self.ty(*v) == Type::I16 {
                    let w = self.half_register(*v);
                    *v = self.cast(CastOp::Bitcast, w, Type::F32);
                }
            }
        }
        Ok(vals)
    }

    /// The opposite of [`Fx::halves_sent`].
    pub(crate) fn halves_received(&mut self, ty: &Ty, mut vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        if self.lay().floated(ty)?.is_some() {
            let leaves = self.leaves(ty)?;
            for (v, l) in vals.iter_mut().zip(leaves) {
                if l.ty == Type::I16 && self.ty(*v) == Type::F32 {
                    *v = self.half_received(*v);
                }
            }
        }
        Ok(vals)
    }

    /// x86-64: the `f64` of the low 8 bytes of the register of SSE that a
    /// vector of [`crate::abi::float_pairs`] is in.
    pub(crate) fn sse_register(&mut self, elements: &[Value]) -> Value {
        let t = self.ty(elements[0]);
        if let Some(s) = Self::low_shape(t, elements.len())
            && self.found(s, &[elements])
        {
            let v = self.pack(s.vt, elements);
            return self.low_scalar(v, Type::F64);
        }
        if t.is_float() {
            return self.float_pair(elements);
        }
        let width = 8 * u64::from(t.bytes());
        let mut word = self.iconst(Type::I64, 0);
        for (i, &e) in elements.iter().enumerate() {
            let e = self.resize(e, Type::I64);
            let e = if i == 0 { e } else { self.bin_k(BinOp::Shl, e, width * i as u64) };
            word = self.bin(BinOp::Or, word, e);
        }
        self.cast(CastOp::Bitcast, word, Type::F64)
    }

    /// The `n` elements of type `of` of such a vector.
    pub(crate) fn sse_lanes(&mut self, of: Type, n: usize, v: Value) -> Vec<Value> {
        if let Some(s) = Self::low_shape(of, n) {
            let v = self.low_lanes(v, Type::Vector(Lane::F64), s);
            return self.unpack_n(v, n);
        }
        if of.is_float() {
            return self.float_halves(v).to_vec();
        }
        let width = 8 * u64::from(of.bytes());
        let word = self.cast(CastOp::Bitcast, v, Type::I64);
        let element = |i: usize| {
            let e = if i == 0 { word } else { self.bin_k(BinOp::LShr, word, width * i as u64) };
            self.resize(e, of)
        };
        (0..n).map(element).collect()
    }

    /// How such a vector is held in the low lanes of one of the IR
    /// ([`crate::pieces`]).
    fn low_shape(of: Type, n: usize) -> Option<Shape> {
        let lane = [Lane::I8, Lane::I16, Lane::I32, Lane::F32].into_iter().find(|l| l.ty() == of)?;
        let narrow = n >= 2 && n * of.bytes() as usize == 8;
        narrow.then_some(Shape { vt: Type::Vector(lane), n, count: 1, plain: false })
    }

    /// The elements of a vector passed so.
    pub(crate) fn sse_elements(&mut self, ty: &Ty, v: Value) -> Result<Vec<Value>, Error> {
        let leaves = self.leaves(ty)?;
        Ok(self.sse_lanes(leaves[0].ty, leaves.len(), v))
    }

    // --- Operations ------------------------------------------------------------------

    /// A conversion between a `half` and another type, or between vectors of
    /// them; not a `bitcast`.
    pub(crate) fn half_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        // The same type with another element.
        let with = |this: &Self, ty: &Ty, e: Ty| {
            Ok::<_, Error>(match this.lay().resolve(ty)? {
                Ty::Vector(n, _) => Ty::Vector(*n, Box::new(e)),
                _ => e,
            })
        };
        if !matches!(op, "fpext" | "fptrunc" | "fptosi" | "fptoui" | "sitofp" | "uitofp") {
            return err(format!("{op} of a half is not supported"));
        }
        if self.is_half(from)? {
            if self.is_half(to)? {
                return Ok(v);
            }
            // Exact in `float`, and so is whatever is made of it.
            let wide = v.into_iter().map(|x| self.widened_half(x)).collect();
            let (_, e) = self.lanes(to)?;
            if e == Ty::Float {
                return Ok(wide);
            }
            let from = with(self, from, Ty::Float)?;
            return self.convert(op, &from, wide, to);
        }
        let (_, e) = self.lanes(from)?;
        let wide = match e {
            Ty::Float | Ty::Double => v,
            Ty::X86Fp80 => vec![self.x87_to_odd(&v)?],
            // An `f64` holds every integer below 2^53, and rounds the
            // others far above the largest `half`.
            Ty::Int(_) => {
                let to = with(self, to, Ty::Double)?;
                self.convert(op, from, v, &to)?
            }
            e => return err(format!("{op} from {} to half is not supported", crate::layout::show(&e))),
        };
        Ok(wide.into_iter().map(|x| self.rounded_half(x)).collect())
    }

    /// The `f64` nearest to an `x86_fp80` that is not exact and between two
    /// of them, the odd one: what is rounded from it to fewer bits is as if
    /// it were from the `x86_fp80`.
    fn x87_to_odd(&mut self, v: &[Value]) -> Result<Value, Error> {
        let fp80 = Ty::X86Fp80;
        let near = self.x87_convert("fptrunc", &fp80, v.to_vec(), &Ty::Double)?[0];
        let back = self.x87_convert("fpext", &Ty::Double, vec![near], &fp80)?;
        // The same number, or a NaN.
        let same = self.x87_cmp("ueq", &back, v)?;
        let magnitude = |this: &mut Self, v: &[Value]| {
            let high = this.bin_k(BinOp::And, v[1], 0x7fff);
            vec![v[0], high]
        };
        let (a, b) = (magnitude(self, &back), magnitude(self, v));
        let below = self.x87_cmp("olt", &a, &b)?;
        let bits = self.cast(CastOp::Bitcast, near, Type::I64);
        let odd = self.bin_k(BinOp::And, bits, 1);
        let (up, down) = (self.bin_k(BinOp::Add, bits, 1), self.bin_k(BinOp::Sub, bits, 1));
        let next = self.select(below, up, down);
        let zero = self.iconst(Type::I64, 0);
        let odd = self.icmp(ICond::Ne, odd, zero);
        let kept = self.bin(BinOp::Or, same, odd);
        let bits = self.select(kept, bits, next);
        Ok(self.cast(CastOp::Bitcast, bits, Type::F64))
    }

    /// An intrinsic that takes or gives a `half`, or a vector of them:
    /// `None` when it does not, or when [`Fx::intrinsic`] has what to do with
    /// one.
    pub(crate) fn half_intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Option<Vec<Value>>, Error> {
        let parts: Vec<&str> = name.split('.').skip(1).collect();
        // The conversions of the versions of LLVM where a `half` in memory
        // was an `i16`.
        if let (["convert", "to" | "from", "fp16", ..], [x]) = (&parts[..], args) {
            let v = self.operand(&x.ty, &x.value)?;
            let (from, to) = if parts[1] == "to" { (&x.ty, &Ty::Half) } else { (&Ty::Half, ret) };
            return self.half_convert(if parts[1] == "to" { "fptrunc" } else { "fpext" }, from, v, to).map(Some);
        }
        let mut wide = vec![];
        for a in args {
            wide.push(self.lay().floated(&a.ty)?);
        }
        let wide_ret = if *ret == Ty::Void { None } else { self.lay().floated(ret)? };
        if wide_ret.is_none() && wide.iter().all(|w| w.is_none()) {
            return Ok(None);
        }
        // The bits alone (`fabs`, `copysign`, `is.fpclass`), or a sum or a
        // product whose every step is rounded. So are those that only move
        // elements (`llvm.vector.reverse`...) or write them (the pattern of
        // a fill): through a `float` a NaN would change, and the pattern
        // would be of another size.
        let bits_alone = match parts[..] {
            ["fabs" | "copysign", ..] | ["is", "fpclass", ..] | ["experimental", "memset", ..] => true,
            ["vector", "reduce", op, ..] => matches!(op, "fadd" | "fmul"),
            ["vector", ..] => true,
            _ => false,
        };
        if bits_alone {
            return Ok(None);
        }
        let mut lists = vec![];
        for a in args {
            lists.push(self.operand(&a.ty, &a.value)?);
        }
        if let (["fma" | "fmuladd", ..], [x, y, z]) = (&parts[..], &lists[..]) {
            let mut out = vec![];
            for i in 0..x.len() {
                out.push(if parts[0] == "fma" {
                    let [x, y, z] = [x, y, z].map(|l| self.widened_half_f64(l[i]));
                    let r = self.push(Inst::Fma(FmaOp::Fused, x, y, z), Some(half::FUSED));
                    self.rounded_half(r)
                } else {
                    let product = self.bin1("fmul", Sc::Half, x[i], y[i])?;
                    self.bin1("fadd", Sc::Half, product, z[i])?
                });
            }
            return Ok(Some(out));
        }
        // The same on `float`s, as LLVM does it, and its results rounded.
        let mut given = vec![];
        for (i, ((a, w), list)) in args.iter().zip(wide).zip(lists).enumerate() {
            let Some(ty) = w else {
                given.push(a.clone());
                continue;
            };
            let vals = self.recast(&a.ty, &ty, list)?;
            // A name no value of LLVM has.
            let local = format!("\u{1}half.{i}");
            self.vals.insert(local.clone(), vals);
            given.push(Arg { ty, attrs: a.attrs.clone(), value: Operand::Local(local) });
        }
        let Some(wide) = wide_ret else {
            return self.intrinsic(name, ret, &given).map(Some);
        };
        let r = self.intrinsic(name, &wide, &given)?;
        self.recast(&wide, ret, r).map(Some)
    }

    /// The values of the leaves of a value of type `from` as those of `to`,
    /// which differs by `half`s for `float`s, or `float`s for `half`s.
    fn recast(&mut self, from: &Ty, to: &Ty, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        let (a, b) = (self.leaves(from)?, self.leaves(to)?);
        if a.len() != vals.len() || b.len() != vals.len() {
            return err("a value of another type than its own");
        }
        let mut out = vec![];
        for ((v, a), b) in vals.into_iter().zip(a).zip(b) {
            out.push(match (a.ty, b.ty) {
                (Type::I16, Type::F32) => self.widened_half(v),
                (Type::F32, Type::I16) => self.rounded_half(v),
                _ => v,
            });
        }
        Ok(out)
    }
}
