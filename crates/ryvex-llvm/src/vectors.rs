//! Vectors of 16 bytes (`<4 x float>`, `<2 x i64>`, `<16 x i8>`...) as the
//! vectors of the IR, and on AArch64 those of 8 bytes (`<2 x float>`, `<8 x
//! i8>`...) as the low half of one, as NEON computes them in its `d`
//! registers (see [`crate::abi::vector_lanes`]). A value of LLVM is kept as
//! the list of its elements (see [`crate::translate`]); the operations that
//! the IR has on whole vectors take them as one value (`pack`) and give
//! back the elements of the result (`unpack`, `vextract`). The elements of
//! a vector unpacked, packed again in the same order, are the vector
//! itself: loads, operations and stores of vectors follow each other
//! without going through the elements, which are left unread. The lanes
//! above a vector of 8 bytes hold anything: no element is read from them,
//! and its loads and stores take its 8 bytes alone.

use crate::Error;
use crate::abi::Neon;
use crate::llvm::Ty;
use crate::translate::Fx;
use ryvex_ir::{BinOp, CastOp, Inst, Lane, Type, Value};

impl Fx<'_, '_> {
    /// The vector of the IR of a vector type of LLVM of 16 bytes, of
    /// integers of 8 to 64 bits or of floats.
    pub fn vector16(&self, ty: &Ty) -> Option<Type> {
        crate::abi::vector16(self.lay(), ty)
    }

    /// The vector of the IR that holds a vector type of LLVM, and the
    /// number of its elements (see [`crate::abi::vector_lanes`]).
    pub fn vector_lanes(&self, ty: &Ty) -> Option<(Type, usize)> {
        crate::abi::vector_lanes(self.lay(), ty)
    }

    /// The bits of a constant scalar, if the value is one.
    fn constant_bits(&self, v: Value) -> Option<u64> {
        match *self.f.inst(v) {
            Inst::Iconst(x) => Some(x),
            Inst::Fconst(x) if self.ty(v) == Type::F32 => Some((x as f32).to_bits() as u64),
            Inst::Fconst(x) => Some(x.to_bits()),
            _ => None,
        }
    }

    /// The elements as one vector of type `vt`, from its first lane: the
    /// vector they were taken from, a constant, or the elements put in lane
    /// by lane.
    pub fn pack(&mut self, vt: Type, elems: &[Value]) -> Value {
        let lane = vt.lane().expect("a vector");
        if let Inst::VExtract(v, 0) = *self.f.inst(elems[0])
            && self.ty(v) == vt
            && elems.iter().enumerate().all(|(i, &e)| *self.f.inst(e) == Inst::VExtract(v, i as u8))
        {
            return v;
        }
        let bits: Option<Vec<u64>> = elems.iter().map(|&e| self.constant_bits(e)).collect();
        if let Some(bits) = bits {
            let mut bytes = 0u128;
            for (i, b) in bits.into_iter().enumerate() {
                bytes |= (b as u128 & ((1u128 << lane.bits()) - 1)) << (i as u32 * lane.bits());
            }
            return self.push(Inst::VConst(bytes.to_le_bytes()), Some(vt));
        }
        let mut v = self.push(Inst::VConst([0; 16]), Some(vt));
        for (i, &e) in elems.iter().enumerate() {
            if self.constant_bits(e) != Some(0) {
                v = self.push(Inst::VInsert(v, e, i as u8), Some(vt));
            }
        }
        v
    }

    /// The elements of a vector.
    pub fn unpack(&mut self, v: Value) -> Vec<Value> {
        let lane = self.ty(v).lane().expect("a vector");
        self.unpack_n(v, lane.count() as usize)
    }

    /// The first `n` elements of a vector.
    pub fn unpack_n(&mut self, v: Value, n: usize) -> Vec<Value> {
        let lane = self.ty(v).lane().expect("a vector");
        (0..n).map(|i| self.push(Inst::VExtract(v, i as u8), Some(lane.ty()))).collect()
    }

    /// Takes out of the function the lanes of vectors that nothing reads
    /// and the vectors made only for them: unpacking a vector takes all its
    /// elements, of which most programs read a few or none, and without
    /// the optimizer (-O0) each would cost an instruction.
    pub fn drop_unread_lanes(&mut self) {
        let f = &mut self.f;
        let pure = |f: &ryvex_ir::Function, v: Value| match f.inst(v) {
            Inst::VExtract(..) | Inst::VInsert(..) | Inst::VConst(_) | Inst::VSplat(_) | Inst::VShuffle(..) => true,
            Inst::Cast(_, x) => f.value_type(v).is_vector() && f.value_type(*x).is_vector(),
            _ => false,
        };
        let mut uses = f.use_counts();
        let mut dropped = vec![false; f.insts.len()];
        let mut work: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
        while let Some(v) = work.pop() {
            if dropped[v.index()] || uses[v.index()] > 0 || !pure(f, v) {
                continue;
            }
            dropped[v.index()] = true;
            f.inst(v).for_each_arg(|a| {
                uses[a.index()] -= 1;
                work.push(a);
            });
        }
        for b in &mut f.blocks {
            b.insts.retain(|v| !dropped[v.index()]);
        }
    }

    /// The registers of the vectors of a value of LLVM passed in vector
    /// registers on AArch64 ([`crate::abi::neon`]), from its elements.
    pub fn neon_registers(&mut self, members: &[Neon], elems: &[Value]) -> Vec<Value> {
        let mut out = vec![];
        let mut at = 0;
        for m in members {
            let e = &elems[at..at + m.n];
            at += m.n;
            out.push(if m.short { self.d_of(m.vt, e) } else { self.pack(m.vt, e) });
        }
        out
    }

    /// The elements of a value of LLVM passed in vector registers on
    /// AArch64, from those registers.
    pub fn neon_elements(&mut self, members: &[Neon], regs: &[Value]) -> Vec<Value> {
        let mut out = vec![];
        for (m, &r) in members.iter().zip(regs) {
            out.extend(if m.short { self.d_elements(m.vt, m.n, r) } else { self.unpack(r) });
        }
        out
    }

    /// The `f64` of the bits of a vector of 8 bytes, held in the low half
    /// of a vector of type `vt`: the `d` register.
    fn d_of(&mut self, vt: Type, elems: &[Value]) -> Value {
        match (vt.lane(), elems) {
            (Some(Lane::F64), [x]) => *x,
            (Some(Lane::I64), [x]) => self.cast(CastOp::Bitcast, *x, Type::F64),
            _ => {
                let v = self.pack(vt, elems);
                let d = Type::Vector(Lane::F64);
                let v = if vt == d { v } else { self.cast(CastOp::Bitcast, v, d) };
                self.push(Inst::VExtract(v, 0), Some(Type::F64))
            }
        }
    }

    /// The `n` elements of a vector of 8 bytes from the `f64` of its bits
    /// (see [`Fx::d_of`]).
    fn d_elements(&mut self, vt: Type, n: usize, d: Value) -> Vec<Value> {
        match vt.lane() {
            Some(Lane::F64) if n == 1 => vec![d],
            Some(Lane::I64) if n == 1 => vec![self.cast(CastOp::Bitcast, d, Type::I64)],
            _ => {
                let v = self.d_vector(vt, d);
                self.unpack_n(v, n)
            }
        }
    }

    /// The vector of type `vt` whose low half holds the bits of `d`, an
    /// `f64`: the vector register of a `d` register.
    fn d_vector(&mut self, vt: Type, d: Value) -> Value {
        let both = Type::Vector(Lane::F64);
        let v = self.push(Inst::VSplat(d), Some(both));
        if vt == both { v } else { self.cast(CastOp::Bitcast, v, vt) }
    }

    /// An operation of LLVM on vectors of 16 bytes, whole: `None` for the
    /// others (made element by element).
    pub fn vector_bin(&mut self, op: &str, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let (vt, n) = self.vector_lanes(ty)?;
        let lane = vt.lane()?;
        let ir = match (op, lane.is_float()) {
            ("add", false) => BinOp::Add,
            ("sub", false) => BinOp::Sub,
            ("mul", false) => BinOp::Mul,
            ("and", false) => BinOp::And,
            ("or", false) => BinOp::Or,
            ("xor", false) => BinOp::Xor,
            ("shl", false) => BinOp::Shl,
            ("lshr", false) => BinOp::LShr,
            ("ashr", false) => BinOp::AShr,
            ("fadd", true) => BinOp::FAdd,
            ("fsub", true) => BinOp::FSub,
            ("fmul", true) => BinOp::FMul,
            ("fdiv", true) => BinOp::FDiv,
            _ => return None,
        };
        let x = self.pack(vt, a);
        let r = if matches!(ir, BinOp::Shl | BinOp::LShr | BinOp::AShr) {
            // The same count in every element, below the bits of one (LLVM
            // gives poison beyond): the IR shifts by one count.
            let count = b[0];
            let same = b
                .iter()
                .all(|&c| c == count || self.constant_bits(c).is_some_and(|k| Some(k) == self.constant_bits(count)));
            if !same || self.constant_bits(count).is_some_and(|k| k >= lane.bits() as u64) {
                return None;
            }
            let count = self.resize(count, Type::I32);
            self.push(Inst::VBin(ir, x, count), Some(vt))
        } else {
            let y = self.pack(vt, b);
            self.push(Inst::VBin(ir, x, y), Some(vt))
        };
        Some(self.unpack_n(r, n))
    }

    /// `fneg` of a vector of floats: the sign bits flipped.
    pub fn vector_fneg(&mut self, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let (vt, n) = self.vector_lanes(ty)?;
        let lane = vt.lane()?;
        let it = Type::Vector(lane.int());
        let sign = (0..lane.count()).fold(0u128, |m, i| m | 1 << (i * lane.bits() + lane.bits() - 1));
        let x = self.pack(vt, a);
        let mask = self.push(Inst::VConst(sign.to_le_bytes()), Some(it));
        let bits = self.push(Inst::Cast(CastOp::Bitcast, x), Some(it));
        let flipped = self.push(Inst::VBin(BinOp::Xor, bits, mask), Some(it));
        let r = self.push(Inst::Cast(CastOp::Bitcast, flipped), Some(vt));
        Some(self.unpack_n(r, n))
    }

    /// A conversion between vectors of 16 bytes, or of 8: `bitcast`, and
    /// between integers and floats of the same width.
    pub fn vector_convert(&mut self, op: &str, from: &Ty, v: &[Value], to: &Ty) -> Option<Vec<Value>> {
        let ((ft, nf), (tt, nt)) = (self.vector_lanes(from)?, self.vector_lanes(to)?);
        let (fl, tl) = (ft.lane()?, tt.lane()?);
        // Both of 16 bytes, or both of 8.
        if nf * fl.bytes() as usize != nt * tl.bytes() as usize {
            return None;
        }
        let cast = match op {
            "bitcast" => CastOp::Bitcast,
            "sitofp" if !fl.is_float() && tl.is_float() && fl.bytes() == tl.bytes() => CastOp::SIToF,
            "uitofp" if !fl.is_float() && tl.is_float() && fl.bytes() == tl.bytes() => CastOp::UIToF,
            "fptosi" if fl.is_float() && !tl.is_float() && fl.bytes() == tl.bytes() => CastOp::FToSI,
            "fptoui" if fl.is_float() && !tl.is_float() && fl.bytes() == tl.bytes() => CastOp::FToUI,
            _ => return None,
        };
        let x = self.pack(ft, v);
        let r = if ft == tt { x } else { self.push(Inst::Cast(cast, x), Some(tt)) };
        Some(self.unpack_n(r, nt))
    }

    /// `shufflevector` of two vectors into one of the same elements, each
    /// of 16 bytes or of 8 (two halves joined, a half taken...); an element
    /// left undefined is the first.
    pub fn vector_shuffle(
        &mut self,
        ty: &Ty,
        rty: &Ty,
        a: &[Value],
        b: &[Value],
        picks: &[Option<usize>],
    ) -> Option<Vec<Value>> {
        let ((vt, n), (rt, m)) = (self.vector_lanes(ty)?, self.vector_lanes(rty)?);
        if rt != vt || picks.len() != m {
            return None;
        }
        // The lanes of the second vector start at the end of the first.
        let lanes = vt.lane()?.count() as usize;
        let mut k = [0u8; 16];
        for (i, p) in picks.iter().enumerate() {
            k[i] = match *p {
                Some(p) if p < n => p as u8,
                Some(p) if p < 2 * n => (lanes + p - n) as u8,
                _ => 0,
            };
        }
        let (x, y) = (self.pack(vt, a), self.pack(vt, b));
        let r = self.push(Inst::VShuffle(x, y, k), Some(vt));
        Some(self.unpack_n(r, m))
    }

    /// A load of a vector, whole: of 8 bytes, those alone, in a `d`
    /// register.
    pub fn vector_load(&mut self, ty: &Ty, p: Value) -> Option<Vec<Value>> {
        let (vt, n) = self.vector_lanes(ty)?;
        let v = if n < vt.lane()?.count() as usize {
            let d = self.load(Type::F64, p, 0);
            self.d_vector(vt, d)
        } else {
            self.load(vt, p, 0)
        };
        Some(self.unpack_n(v, n))
    }

    /// A store of a vector, whole: of 8 bytes, those alone.
    pub fn vector_store(&mut self, ty: &Ty, v: &[Value], p: Value) -> Result<bool, Error> {
        let Some((vt, n)) = self.vector_lanes(ty) else { return Ok(false) };
        if v.len() != n {
            return Err(Error::new(0, "a store of a value of another type"));
        }
        let x = if n < vt.lane().expect("a vector").count() as usize { self.d_of(vt, v) } else { self.pack(vt, v) };
        self.store(x, p, 0);
        Ok(true)
    }
}
