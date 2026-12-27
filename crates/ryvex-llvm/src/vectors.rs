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
//! and its loads and stores take its 8 bytes alone. On x86-64 (System V),
//! those of 32 bytes (`<8 x float>`, `<8 x i32>`...) too, as the vectors of
//! 32 bytes of the IR, in ymm registers with AVX. Those of other sizes, by
//! pieces: see [`crate::pieces`].

use crate::abi::Neon;
use crate::llvm::Ty;
use crate::pieces::{Form, Shape};
use crate::shuffles::Pick;
use crate::translate::Fx;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{BinOp, CastOp, FmaOp, Inst, Lane, Type, UnOp, Value};

impl Fx<'_, '_> {
    /// The vector of the IR that holds a vector type of LLVM, and the
    /// number of its elements (see [`crate::abi::vector_lanes`]).
    pub fn vector_lanes(&self, ty: &Ty) -> Option<(Type, usize)> {
        crate::abi::vector_lanes(self.lay(), ty)
    }

    /// The bits of a constant scalar, if the value is one.
    pub(crate) fn constant_bits(&self, v: Value) -> Option<u64> {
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
        if let Some(v) = self.extracted(vt, elems) {
            return v;
        }
        if vt.is_wide() && !self.constants(elems) {
            // By halves, when one is not of scalars.
            let half = vt.half();
            let (lo, hi) = elems.split_at(elems.len() / 2);
            let halves = 2 * lo.len() == vt.lanes() as usize;
            if halves && [lo, hi].iter().any(|e| !matches!(self.form(half, e), Form::Scalars | Form::Constant)) {
                let (lo, hi) = (self.pack(half, lo), self.pack(half, hi));
                return self.push(Inst::VConcat(lo, hi), Some(vt));
            }
        }
        if !vt.is_wide() && self.has_masks() {
            return self.gathered(vt, elems);
        }
        let bits: Option<Vec<u64>> = elems.iter().map(|&e| self.constant_bits(e)).collect();
        if let Some(bits) = bits {
            return self.push(ryvex_ir::vector::constant(lane, bits), Some(vt));
        }
        let mut v = self.push(Inst::VConst([0; 32]), Some(vt));
        for (i, &e) in elems.iter().enumerate() {
            if self.constant_bits(e) != Some(0) {
                v = self.push(Inst::VInsert(v, e, i as u8), Some(vt));
            }
        }
        v
    }

    /// [`Fx::pack`] for an operation on floats: zeros in the lanes above a
    /// narrow vector (see [`crate::pieces`]).
    pub(crate) fn pack_clean(&mut self, vt: Type, elems: &[Value]) -> Value {
        let v = self.pack(vt, elems);
        self.cleaned(v, elems.len())
    }

    /// The lanes from `k` on of the vector the elements are taken from, in
    /// order, if they are.
    fn run(&self, elems: &[Value]) -> Option<(Value, u8)> {
        let Inst::VExtract(v, k) = *self.f.inst(*elems.first()?) else { return None };
        elems.iter().enumerate().all(|(i, &e)| *self.f.inst(e) == Inst::VExtract(v, k + i as u8)).then_some((v, k))
    }

    /// The vector of type `vt` of the elements, when they are those of a
    /// vector already: the vector itself, the half of one of 32 bytes, two
    /// of 16 bytes joined.
    fn extracted(&mut self, vt: Type, elems: &[Value]) -> Option<Value> {
        if let Some((v, 0)) = self.run(elems)
            && self.ty(v) == vt
        {
            return Some(v);
        }
        let n = vt.lanes() as usize;
        if elems.len() != n {
            return None;
        }
        if vt.is_wide() {
            let (lo, hi) = elems.split_at(n / 2);
            if let (Some((a, 0)), Some((b, 0))) = (self.run(lo), self.run(hi))
                && self.ty(a) == vt.half()
                && self.ty(b) == vt.half()
            {
                return Some(self.push(Inst::VConcat(a, b), Some(vt)));
            }
            return None;
        }
        let (w, k) = self.run(elems)?;
        (self.ty(w) == Type::Wide(vt.lane()?) && (k as usize).is_multiple_of(n))
            .then(|| self.push(Inst::VHalf(w, k / n as u8), Some(vt)))
    }

    /// Whether the elements are those of a vector already, which
    /// [`Fx::pack`] gives without putting them in lane by lane.
    pub(crate) fn is_packed(&self, vt: Type, elems: &[Value]) -> bool {
        let n = vt.lanes() as usize;
        let whole = |t: Type, e: &[Value]| self.run(e).is_some_and(|(v, k)| k == 0 && self.ty(v) == t);
        if whole(vt, elems) {
            return true;
        }
        if vt.is_wide() {
            return elems.len() == n && elems.chunks(n / 2).all(|half| whole(vt.half(), half));
        }
        elems.len() == n && self.run(elems).is_some_and(|(v, _)| self.ty(v) == vt.wide())
    }

    /// The elements of a vector.
    pub fn unpack(&mut self, v: Value) -> Vec<Value> {
        let n = self.ty(v).lanes();
        self.unpack_n(v, n as usize)
    }

    /// The first `n` elements of a vector.
    pub fn unpack_n(&mut self, v: Value, n: usize) -> Vec<Value> {
        let lane = self.ty(v).lane().expect("a vector");
        (0..n).map(|i| self.push(Inst::VExtract(v, i as u8), Some(lane.ty()))).collect()
    }

    /// Takes out of the function the lanes of vectors that nothing reads
    /// and the vectors made only for them, and what was made in case it was
    /// read ([`Fx::in_case`]): unpacking a vector takes all its
    /// elements, of which most programs read a few or none, and without
    /// the optimizer (-O0) each would cost an instruction.
    pub fn drop_unread_lanes(&mut self) {
        let optional = self.optional();
        let f = &mut self.f;
        let pure = |f: &ryvex_ir::Function, v: Value| match f.inst(v) {
            Inst::VExtract(..) | Inst::VInsert(..) | Inst::VConst(_) | Inst::VSplat(_) | Inst::VShuffle(..) => true,
            Inst::VBin(..) | Inst::VIcmp(..) | Inst::VFcmp(..) | Inst::VHalf(..) | Inst::VConcat(..) => true,
            Inst::Cast(_, x) => f.value_type(v).is_vector() && f.value_type(*x).is_vector(),
            _ => false,
        };
        let mut uses = f.use_counts();
        let mut dropped = vec![false; f.insts.len()];
        let mut work: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
        while let Some(v) = work.pop() {
            if dropped[v.index()] || uses[v.index()] > 0 || !(optional[v.index()] || pure(f, v)) {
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

    /// An operation of LLVM on vectors held whole: `None` for the others
    /// (made element by element).
    pub fn vector_bin(&mut self, op: &str, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty)?;
        let lane = s.vt.lane()?;
        if !s.plain && !self.cheap(op, lane) || !self.fits(s, &[a, b]) {
            return None;
        }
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
        let mut out = vec![];
        for r in s.pieces() {
            out.extend(self.piece_bin(ir, s, &a[r.clone()], &b[r])?);
        }
        Some(out)
    }

    fn piece_bin(&mut self, ir: BinOp, s: Shape, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let (vt, n) = (s.vt, s.n);
        let lane = vt.lane()?;
        let x = self.pack_clean(vt, a);
        if matches!(ir, BinOp::Add | BinOp::Sub) {
            // 1 added where a mask is ones: the mask, -1, taken away.
            let y = self.pack(vt, b);
            let other = if ir == BinOp::Add { BinOp::Sub } else { BinOp::Add };
            let found = match (self.extended_mask(y), self.extended_mask(x)) {
                (Some(m), _) => Some((x, m)),
                (None, Some(m)) if ir == BinOp::Add => Some((y, m)),
                _ => None,
            };
            if let Some((x, m)) = found {
                let r = self.push(Inst::VBin(other, x, m), Some(vt));
                return Some(self.unpack_n(r, n));
            }
        }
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
            let y = if ir == BinOp::FDiv {
                let y = self.pack(vt, b);
                self.divisor(y, n)
            } else {
                self.pack_clean(vt, b)
            };
            self.push(Inst::VBin(ir, x, y), Some(vt))
        };
        self.stays_clean(r, n);
        Some(self.unpack_n(r, n))
    }

    /// `llvm.fma` and `llvm.fmuladd` of vectors of floats, lane by lane.
    pub fn vector_fma(&mut self, op: FmaOp, ty: &Ty, a: &[Value], b: &[Value], c: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty)?;
        let slow = op == FmaOp::Fused && self.cx.arch == Arch::X86_64 && !cpu::current().has(Features::FMA);
        if !s.vt.lane()?.is_float() || !s.plain && slow || !self.fits(s, &[a, b, c]) {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            let [x, y, z] = [a, b, c].map(|e| self.pack_clean(s.vt, &e[r.clone()]));
            let r = self.push(Inst::Fma(op, x, y, z), Some(s.vt));
            self.stays_clean(r, s.n);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// `fneg` of a vector of floats: the sign bits flipped.
    pub fn vector_fneg(&mut self, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty).filter(|&s| self.fits(s, &[a]))?;
        let vt = s.vt;
        let lane = vt.lane()?;
        let it = vt.with_lane(lane.int());
        let sign = 1u64 << (lane.bits() - 1);
        // Zeros above a narrow vector stay so.
        let above = if s.plain { vt.lanes() as usize } else { s.n };
        let mut out = vec![];
        for r in s.pieces() {
            let x = self.pack_clean(vt, &a[r]);
            let mask = self.push(ryvex_ir::vector::constant(lane.int(), (0..above).map(|_| sign)), Some(it));
            let bits = self.push(Inst::Cast(CastOp::Bitcast, x), Some(it));
            let flipped = self.push(Inst::VBin(BinOp::Xor, bits, mask), Some(it));
            let r = self.push(Inst::Cast(CastOp::Bitcast, flipped), Some(vt));
            self.stays_clean(r, s.n);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// A rounding of a vector of floats (`llvm.floor`...), lane by lane.
    pub fn vector_unary(&mut self, op: UnOp, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty)?;
        // SSE4.1 has the instruction, but for halves away from zero.
        let slow = self.cx.arch == Arch::X86_64 && (op == UnOp::FRound || !cpu::current().has(Features::SSE4_1));
        if !s.vt.lane()?.is_float() || !s.plain && slow || !self.fits(s, &[a]) {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            let x = self.pack_clean(s.vt, &a[r]);
            let r = self.push(Inst::Unary(op, x), Some(s.vt));
            self.stays_clean(r, s.n);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// A conversion between vectors held whole: `bitcast`, and between
    /// integers and floats of the same width, or `float`s and integers of
    /// less.
    pub fn vector_convert(&mut self, op: &str, from: &Ty, v: &[Value], to: &Ty) -> Option<Vec<Value>> {
        let (s, t) = (self.shape(from)?, self.shape(to)?);
        let (fl, tl) = (s.vt.lane()?, t.vt.lane()?);
        if !self.fits(s, &[v]) {
            return None;
        }
        let small = |l: Lane| matches!(l, Lane::I8 | Lane::I16);
        if self.has_masks() && self.found(s, &[v]) {
            // Through integers of 32 bits, which hold them all.
            let words = |ty: &Ty| match ty {
                Ty::Vector(n, _) => Some(Ty::Vector(*n, Box::new(Ty::Int(32)))),
                _ => None,
            };
            match op {
                "sitofp" | "uitofp" if small(fl) && tl == Lane::F32 => {
                    let words = words(self.lay().resolve(to).ok()?)?;
                    let wide =
                        self.vector_resize(if op == "sitofp" { "sext" } else { "zext" }, from, v, &words, None)?;
                    return self.vector_convert("sitofp", &words, &wide, to);
                }
                "fptosi" | "fptoui" if fl == Lane::F32 && small(tl) => {
                    let words = words(self.lay().resolve(from).ok()?)?;
                    let wide = self.vector_convert("fptosi", from, v, &words)?;
                    // One the type does not hold is no value of LLVM.
                    return self.vector_resize("trunc", &words, &wide, to, Some(op == "fptosi"));
                }
                _ => {}
            }
        }
        // Pieces of the same size.
        if s.n * fl.bytes() as usize != t.n * tl.bytes() as usize || s.count != t.count {
            return None;
        }
        let (ints, same) = ((fl.is_float(), tl.is_float()), fl.bytes() == tl.bytes());
        let cast = match (op, ints) {
            ("bitcast", _) => CastOp::Bitcast,
            ("sitofp", (false, true)) if same => CastOp::SIToF,
            ("uitofp", (false, true)) if same => CastOp::UIToF,
            ("fptosi", (true, false)) if same => CastOp::FToSI,
            ("fptoui", (true, false)) if same => CastOp::FToUI,
            _ => return None,
        };
        if !(s.plain && t.plain) && !(self.converts(op, s, t) && self.found(s, &[v])) {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            let mut x = self.pack(s.vt, &v[r]);
            if cast != CastOp::Bitcast {
                x = self.zeros_above(x, s.n);
            }
            let r = if s.vt == t.vt { x } else { self.push(Inst::Cast(cast, x), Some(t.vt)) };
            if cast != CastOp::Bitcast {
                self.stays_clean(r, t.n);
            }
            out.extend(self.unpack_n(r, t.n));
        }
        Some(out)
    }

    /// `shufflevector` of two vectors into one of the same elements, each
    /// of 16 bytes, of 32 or of 8; an element left undefined is the first.
    /// (Two halves joined, a half taken, are the elements taken and put
    /// back, which [`Fx::pack`] sees.)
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
        let lanes = vt.lanes() as usize;
        let mut k = [0u8; 32];
        for (i, p) in picks.iter().enumerate() {
            k[i] = match *p {
                Some(p) if p < n => p as u8,
                Some(p) if p < 2 * n => (lanes + p - n) as u8,
                _ => 0,
            };
        }
        let (x, y) = (self.pack(vt, a), self.pack(vt, b));
        if self.has_masks() && !vt.is_wide() {
            // By the lanes left undefined, one there is an instruction for.
            let mut wanted = vec![Pick::Any; lanes];
            for (i, p) in picks.iter().enumerate().filter(|(_, p)| p.is_some_and(|p| p < 2 * n)) {
                wanted[i] = p.map_or(Pick::Any, |_| Pick::Lane(k[i] as usize));
            }
            let of = |x: usize| wanted.iter().all(|&p| matches!(p, Pick::Lane(k) if k / lanes == x) || p == Pick::Any);
            let (x, y, alone) = if of(0) { (x, x, true) } else { (x, y, x == y) };
            if let Some(s) = self.arranged(vt.lane()?, &wanted, alone) {
                let r = self.shuffled(x, y, s);
                return Some(self.unpack_n(r, m));
            }
        }
        let r = self.push(Inst::VShuffle(x, y, k), Some(vt));
        Some(self.unpack_n(r, m))
    }
}
