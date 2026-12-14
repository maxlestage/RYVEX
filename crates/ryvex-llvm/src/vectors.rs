//! Vectors of 16 bytes (`<4 x float>`, `<2 x i64>`, `<16 x i8>`...) as the
//! vectors of the IR. A value of LLVM is kept as the list of its elements
//! (see [`crate::translate`]); the operations that the IR has on whole
//! vectors take them as one value (`pack`) and give back the elements of
//! the result (`unpack`, `vextract`). The elements of a vector unpacked,
//! packed again in the same order, are the vector itself: loads, operations
//! and stores of vectors follow each other without going through the
//! elements, which are left unread.

use crate::Error;
use crate::llvm::Ty;
use crate::translate::Fx;
use ryvex_ir::{BinOp, CastOp, Inst, Type, Value};

impl Fx<'_, '_> {
    /// The vector of the IR of a vector type of LLVM of 16 bytes, of
    /// integers of 8 to 64 bits or of floats.
    pub fn vector16(&self, ty: &Ty) -> Option<Type> {
        crate::abi::vector16(self.lay(), ty)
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

    /// The elements as one vector of type `vt`: the vector they were
    /// taken from, a constant, or the elements put in lane by lane.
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
        (0..lane.count()).map(|i| self.push(Inst::VExtract(v, i as u8), Some(lane.ty()))).collect()
    }

    /// An operation of LLVM on vectors of 16 bytes, whole: `None` for the
    /// others (made element by element).
    pub fn vector_bin(&mut self, op: &str, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let vt = self.vector16(ty)?;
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
        Some(self.unpack(r))
    }

    /// `fneg` of a vector of floats: the sign bits flipped.
    pub fn vector_fneg(&mut self, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let vt = self.vector16(ty)?;
        let lane = vt.lane()?;
        let it = Type::Vector(lane.int());
        let sign = (0..lane.count()).fold(0u128, |m, i| m | 1 << (i * lane.bits() + lane.bits() - 1));
        let x = self.pack(vt, a);
        let mask = self.push(Inst::VConst(sign.to_le_bytes()), Some(it));
        let bits = self.push(Inst::Cast(CastOp::Bitcast, x), Some(it));
        let flipped = self.push(Inst::VBin(BinOp::Xor, bits, mask), Some(it));
        let r = self.push(Inst::Cast(CastOp::Bitcast, flipped), Some(vt));
        Some(self.unpack(r))
    }

    /// A conversion between vectors of 16 bytes: `bitcast`, and between
    /// integers and floats of the same width.
    pub fn vector_convert(&mut self, op: &str, from: &Ty, v: &[Value], to: &Ty) -> Option<Vec<Value>> {
        let (ft, tt) = (self.vector16(from)?, self.vector16(to)?);
        let (fl, tl) = (ft.lane()?, tt.lane()?);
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
        Some(self.unpack(r))
    }

    /// `shufflevector` of two vectors of 16 bytes into one of the same
    /// type; an element left undefined is the first.
    pub fn vector_shuffle(
        &mut self,
        ty: &Ty,
        rty: &Ty,
        a: &[Value],
        b: &[Value],
        picks: &[Option<usize>],
    ) -> Option<Vec<Value>> {
        let vt = self.vector16(ty)?;
        if self.vector16(rty)? != vt {
            return None;
        }
        let n = vt.lane()?.count() as usize;
        let mut k = [0u8; 16];
        for (i, p) in picks.iter().enumerate() {
            k[i] = p.filter(|&p| p < 2 * n).unwrap_or(0) as u8;
        }
        let (x, y) = (self.pack(vt, a), self.pack(vt, b));
        let r = self.push(Inst::VShuffle(x, y, k), Some(vt));
        Some(self.unpack(r))
    }

    /// A load of a vector of 16 bytes, whole.
    pub fn vector_load(&mut self, ty: &Ty, p: Value) -> Option<Vec<Value>> {
        let vt = self.vector16(ty)?;
        let v = self.load(vt, p, 0);
        Some(self.unpack(v))
    }

    /// A store of a vector of 16 bytes, whole.
    pub fn vector_store(&mut self, ty: &Ty, v: &[Value], p: Value) -> Result<bool, Error> {
        let Some(vt) = self.vector16(ty) else { return Ok(false) };
        if v.len() != vt.lane().expect("a vector").count() as usize {
            return Err(Error::new(0, "a store of a value of another type"));
        }
        let x = self.pack(vt, v);
        self.store(x, p, 0);
        Ok(true)
    }
}
