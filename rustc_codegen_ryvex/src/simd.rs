//! SIMD intrinsics. Vectors live in memory, as the other values that are not
//! scalars, and are read and written whole where the processor has registers
//! for them (x86-64 with SSE2, AArch64): the slots they are in then become
//! values of the IR. The `simd_*` intrinsics it has instructions for work on
//! these ([`FnCx::whole_simd`]): the comparisons and the masks that the
//! standard library's hash tables are made of, additions, products, bits. The
//! others work one lane at a time, through the scalar operations, as all do
//! on the other targets: slow but exact.

use rustc_abi::{Align, BackendRepr};
use rustc_middle::mir::{BinOp as MirBin, UnOp as MirUn};
use rustc_middle::ty::layout::TyAndLayout;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{Asm, BinOp, CastOp, FCond, ICond, Inst, Lane, Type, Value, vector};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

/// The bytes of a vector register.
const WHOLE: u64 = 16;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// The type of the IR of a vector of 8, 16 or 32 bytes, where the target
    /// has registers for vectors: one of 8 bytes is the low half of one of 16.
    pub fn vector_type(&mut self, layout: TyAndLayout<'tcx>) -> Option<Type> {
        let registers = match self.cx.arch {
            Arch::X86_64 => !cpu::current().has(Features::NO_SSE),
            Arch::Aarch64 => true,
            _ => false,
        };
        if !registers || !matches!(layout.backend_repr, BackendRepr::SimdVector { .. }) {
            return None;
        }
        let BackendRepr::SimdVector { element, .. } = layout.backend_repr else { return None };
        let lane = match crate::abi::scalar_type(element)? {
            Type::I8 => Lane::I8,
            Type::I16 => Lane::I16,
            Type::I32 => Lane::I32,
            Type::I64 | Type::Ptr => Lane::I64,
            Type::F32 => Lane::F32,
            Type::F64 => Lane::F64,
            _ => return None,
        };
        match layout.size.bytes() {
            8 | WHOLE => Some(Type::Vector(lane)),
            32 => Some(Type::Wide(lane)),
            _ => None,
        }
    }

    /// The vector `op`, zeros above the 8 bytes of a short one.
    fn whole(&mut self, op: OpRef<'tcx>, t: Type) -> Value {
        let OpVal::Mem(p, align) = op.val else {
            let p = self.spill(op);
            return self.whole(OpRef::mem(p, op.layout), t);
        };
        if op.layout.size.bytes() >= WHOLE {
            return self.load_aligned(t, p, 0, align);
        }
        let x = self.load_aligned(Type::I64, p, 0, align);
        let pair = Type::Vector(Lane::I64);
        let zeros = self.push(Inst::VConst([0; 32]), Some(pair));
        let x = self.push(Inst::VInsert(zeros, x, 0), Some(pair));
        self.recast(x, t)
    }

    fn set_whole(&mut self, x: Value, dest: PlaceRef<'tcx>) {
        if dest.layout.size.bytes() >= WHOLE {
            return self.store_aligned(x, dest.ptr, 0, dest.align);
        }
        let x = self.recast(x, Type::Vector(Lane::I64));
        let x = self.push(Inst::VExtract(x, 0), Some(Type::I64));
        self.store_aligned(x, dest.ptr, 0, dest.align);
    }

    /// The bytes of a vector as lanes of another type.
    fn recast(&mut self, x: Value, t: Type) -> Value {
        if self.ty(x) == t { x } else { self.cast(CastOp::Bitcast, x, t) }
    }

    /// Copies a value that is a vector whole, if it is one; false otherwise.
    pub fn copy_vector(&mut self, op: OpRef<'tcx>, dest: Value, align: Align) -> bool {
        let Some(t) = self.vector_type(op.layout).filter(|_| op.layout.size.bytes() >= WHOLE) else { return false };
        let x = self.whole(op, t);
        self.store_aligned(x, dest, 0, align);
        true
    }

    /// Lowers a `simd_*` intrinsic to the instructions of vectors of the IR;
    /// false if it is not one of those, or the target has no registers for
    /// its vectors.
    fn whole_simd(&mut self, name: &str, ops: &[OpRef<'tcx>], dest: PlaceRef<'tcx>) -> bool {
        let first = ops[0].layout;
        match name {
            "simd_splat" => {
                let Some(t) = self.vector_type(dest.layout) else { return false };
                let lane = t.lane().expect("a vector").ty();
                let x = self.imm(ops[0]);
                let x = self.convert_scalar(x, lane);
                let x = self.push(Inst::VSplat(x), Some(t));
                self.set_whole(x, dest);
                return true;
            }
            "simd_select" => {
                let (Some(m), Some(t)) = (self.vector_type(first), self.vector_type(dest.layout)) else { return false };
                let ints = |t: Type| t.with_lane(t.lane().expect("a vector").int());
                if ints(m) != ints(t) {
                    return false;
                }
                // Each lane of the mask is zeros or ones.
                let [m, x, y] = [(0, m), (1, t), (2, t)].map(|(i, t)| {
                    let x = self.whole(ops[i], t);
                    self.recast(x, ints(t))
                });
                let vt = Some(ints(t));
                let ones = std::array::from_fn(|i| if i < t.bytes() as usize { !0 } else { 0 });
                let ones = self.push(Inst::VConst(ones), vt);
                let not = self.push(Inst::VBin(BinOp::Xor, m, ones), vt);
                let x = self.push(Inst::VBin(BinOp::And, m, x), vt);
                let y = self.push(Inst::VBin(BinOp::And, not, y), vt);
                let r = self.push(Inst::VBin(BinOp::Or, x, y), vt);
                let r = self.recast(r, t);
                self.set_whole(r, dest);
                return true;
            }
            _ => {}
        }
        let Some(t) = self.vector_type(first) else { return false };
        let lane = t.lane().expect("a vector");
        let (n, elem) = self.lanes(first);
        let float = lane.is_float();
        let conditions = match name {
            "simd_eq" => Some((ICond::Eq, ICond::Eq, FCond::Eq)),
            "simd_ne" => Some((ICond::Ne, ICond::Ne, FCond::Ne)),
            "simd_lt" => Some((ICond::Slt, ICond::Ult, FCond::Lt)),
            "simd_le" => Some((ICond::Sle, ICond::Ule, FCond::Le)),
            "simd_gt" => Some((ICond::Sgt, ICond::Ugt, FCond::Gt)),
            "simd_ge" => Some((ICond::Sge, ICond::Uge, FCond::Ge)),
            _ => None,
        };
        if let Some((signed, unsigned, of_floats)) = conditions {
            // The lanes of the mask may have another width.
            let to = Some(t.with_lane(lane.int()));
            if self.vector_type(dest.layout) != to {
                return false;
            }
            let (x, y) = (self.whole(ops[0], t), self.whole(ops[1], t));
            let r = match (float, elem.ty.is_signed()) {
                (true, _) => self.push(Inst::VFcmp(of_floats, x, y), to),
                (_, true) => self.push(Inst::VIcmp(signed, x, y), to),
                _ => self.push(Inst::VIcmp(unsigned, x, y), to),
            };
            self.set_whole(r, dest);
            return true;
        }
        let op = match (name, float) {
            ("simd_add", false) => Some(BinOp::Add),
            ("simd_sub", false) => Some(BinOp::Sub),
            // SSE2 has no product of bytes nor of 64 bits.
            ("simd_mul", false) if matches!(lane, Lane::I16 | Lane::I32) => Some(BinOp::Mul),
            ("simd_and", false) => Some(BinOp::And),
            ("simd_or", false) => Some(BinOp::Or),
            ("simd_xor", false) => Some(BinOp::Xor),
            ("simd_add", true) => Some(BinOp::FAdd),
            ("simd_sub", true) => Some(BinOp::FSub),
            ("simd_mul", true) => Some(BinOp::FMul),
            // No 0 by 0 above a short vector: nothing sees it.
            ("simd_div", true) => Some(BinOp::FDiv),
            _ => None,
        };
        if let Some(op) = op {
            let (x, y) = (self.whole(ops[0], t), self.whole(ops[1], t));
            let r = self.push(Inst::VBin(op, x, y), Some(t));
            self.set_whole(r, dest);
            return true;
        }
        let constant = |fx: &mut Self, op: OpRef<'tcx>| {
            let i = fx.imm(op);
            match *fx.func.inst(i) {
                Inst::Iconst(k) if k < n => Some(k as u8),
                _ => None,
            }
        };
        match name {
            "simd_extract" | "simd_extract_dyn" => {
                let Some(k) = constant(self, ops[1]) else { return false };
                let x = self.whole(ops[0], t);
                let r = self.push(Inst::VExtract(x, k), Some(lane.ty()));
                self.store_to(OpRef { val: OpVal::Imm(r), layout: elem }, dest);
            }
            "simd_insert" | "simd_insert_dyn" => {
                let Some(k) = constant(self, ops[1]) else { return false };
                let x = self.whole(ops[0], t);
                let e = self.imm(ops[2]);
                let e = self.convert_scalar(e, lane.ty());
                let r = self.push(Inst::VInsert(x, e, k), Some(t));
                self.set_whole(r, dest);
            }
            "simd_bitmask" => {
                let Repr::Scalar(to) = repr(dest.layout) else { return false };
                let x = self.whole(ops[0], t);
                let Some(mut r) = self.signs(x) else { return false };
                // What is above the lanes is no part of them.
                if n < u64::from(t.bytes() / lane.bytes()) {
                    let kept = self.iconst(Type::I32, (1 << n) - 1);
                    r = self.bin(BinOp::And, r, kept);
                }
                let r = self.int_resize(r, to, false);
                self.store_aligned(r, dest.ptr, 0, dest.align);
            }
            _ => return false,
        }
        true
    }

    /// The signs of the lanes of a vector as the bits of an
    /// integer, the first lane in the lowest, zeros above.
    fn signs(&mut self, x: Value) -> Option<Value> {
        let t = self.ty(x);
        let lane = t.lane()?.int();
        let x = self.recast(x, t.with_lane(lane));
        if t.is_wide() {
            let half = Some(t.with_lane(lane).half());
            let [lo, hi] = [0, 1].map(|k| self.push(Inst::VHalf(x, k), half));
            let all = lane.count() as u64;
            let lo = self.signs(lo)?;
            let hi = self.signs(hi)?;
            let by = self.iconst(Type::I32, all as i64);
            let hi = self.bin(BinOp::Shl, hi, by);
            return Some(self.bin(BinOp::Or, lo, hi));
        }
        if self.cx.arch == Arch::X86_64 {
            let vex = cpu::current().has(Features::AVX);
            let bytes = Type::Vector(Lane::I8);
            let x = match lane {
                Lane::I16 => self.push(Inst::Asm(Box::new(Asm::packed(self.ty(x), x, x, false, vex))), Some(bytes)),
                _ => x,
            };
            let signs = Asm::signs(self.ty(x), x, vex);
            let r = self.push(Inst::Asm(Box::new(signs)), Some(Type::I32));
            if lane != Lane::I16 {
                return Some(r);
            }
            // The lanes were packed twice.
            let kept = self.iconst(Type::I32, 0xff);
            return Some(self.bin(BinOp::And, r, kept));
        }
        // The bit of each lane at its place in its half, then those of a half
        // put together by a product.
        if lane != Lane::I8 {
            return None;
        }
        let zeros = self.push(Inst::VConst([0; 32]), Some(t));
        let negative = self.push(Inst::VIcmp(ICond::Slt, x, zeros), Some(t));
        let bits = self.push(vector::constant(lane, (0..16).map(|i| 1 << (i % 8))), Some(t));
        let kept = self.push(Inst::VBin(BinOp::And, negative, bits), Some(t));
        let kept = self.recast(kept, Type::Vector(Lane::I64));
        let [lo, hi] = [0, 1].map(|k| {
            let half = self.push(Inst::VExtract(kept, k), Some(Type::I64));
            let ones = self.iconst(Type::I64, 0x0101_0101_0101_0101);
            let sum = self.bin(BinOp::Mul, half, ones);
            let by = self.iconst(Type::I64, 56);
            self.bin(BinOp::LShr, sum, by)
        });
        let by = self.iconst(Type::I64, 8);
        let hi = self.bin(BinOp::Shl, hi, by);
        let r = self.bin(BinOp::Or, lo, hi);
        Some(self.int_resize(r, Type::I32, false))
    }

    /// The number of lanes and the lane layout of a vector.
    fn lanes(&mut self, v: TyAndLayout<'tcx>) -> (u64, TyAndLayout<'tcx>) {
        let (n, elem) = v.ty.simd_size_and_type(self.tcx);
        (n, self.layout(elem))
    }

    /// Lane `i` of the vector at `p`.
    fn lane(&mut self, p: Value, i: Value, elem: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let size = self.iconst(Type::I64, elem.size.bytes() as i64);
        let i = self.int_resize(i, Type::I64, false);
        let off = self.bin(BinOp::Mul, i, size);
        let at = self.ptr_add(p, off);
        self.load_operand(PlaceRef::new(at, elem))
    }

    fn lane_at(&mut self, p: Value, i: u64, elem: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let at = self.ptr_off(p, (i * elem.size.bytes()) as i64);
        self.load_operand(PlaceRef::new(at, elem))
    }

    fn set_lane(&mut self, p: Value, i: u64, v: OpRef<'tcx>, elem: TyAndLayout<'tcx>) {
        let at = self.ptr_off(p, (i * elem.size.bytes()) as i64);
        self.store_operand(OpRef { layout: elem, ..v }, at);
    }

    /// An all-ones or all-zeros lane of `elem` from a boolean.
    fn mask_lane(&mut self, b: Value, elem: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let Repr::Scalar(t) = repr(elem) else { return OpRef::zst(elem) };
        let it = if t.is_float() { if t == Type::F32 { Type::I32 } else { Type::I64 } } else { t };
        let one = self.int_resize(b, it, false);
        let zero = self.iconst(it, 0);
        let m = self.bin(BinOp::Sub, zero, one);
        let m = self.bitcast(m, t);
        OpRef { val: OpVal::Imm(m), layout: elem }
    }

    /// Whether a lane is not zero.
    fn lane_true(&mut self, v: OpRef<'tcx>) -> Value {
        let x = self.imm(v);
        let x = self.bitcast_int(x);
        let t = self.ty(x);
        let zero = self.iconst(t, 0);
        self.bx().icmp(ICond::Ne, x, zero)
    }

    /// The signs of the lanes of `a`, one bit a lane from the lowest, in a
    /// vector of the size of `a` that is zero above them: the bit is set
    /// for a negative lane, or with `inverted` for one that is not.
    pub fn sign_mask(&mut self, a: OpRef<'tcx>, inverted: bool, dest: PlaceRef<'tcx>) {
        let (n, elem) = self.lanes(a.layout);
        let a = self.spill(a);
        let mut r = self.iconst(Type::I64, 0);
        let top = self.iconst(Type::I64, elem.size.bits() as i64 - 1);
        let one = self.iconst(Type::I64, 1);
        for i in 0..n.min(64) {
            let x = self.lane_at(a, i, elem);
            let x = self.imm(x);
            let x = self.bitcast_int(x);
            let x = self.int_resize(x, Type::I64, false);
            let bit = self.bin(BinOp::LShr, x, top);
            let bit = self.bin(BinOp::And, bit, one);
            let bit = if inverted { self.bin(BinOp::Xor, bit, one) } else { bit };
            let k = self.iconst(Type::I64, i as i64);
            let bit = self.bin(BinOp::Shl, bit, k);
            r = self.bin(BinOp::Or, r, bit);
        }
        let zero = self.iconst(Type::I64, 0);
        self.store_aligned(r, dest.ptr, 0, dest.align);
        for at in (8..dest.layout.size.bytes()).step_by(8) {
            self.store_aligned(zero, dest.ptr, at as i64, dest.align);
        }
    }

    /// Lowers a `simd_*` intrinsic; false if it is not one RYVEX knows.
    pub fn codegen_simd(&mut self, name: &str, ops: &[OpRef<'tcx>], dest: PlaceRef<'tcx>) -> bool {
        if self.whole_simd(name, ops, dest) {
            return true;
        }
        let binary = match name {
            "simd_add" => Some(MirBin::Add),
            "simd_sub" => Some(MirBin::Sub),
            "simd_mul" => Some(MirBin::Mul),
            "simd_div" => Some(MirBin::Div),
            "simd_rem" => Some(MirBin::Rem),
            "simd_shl" => Some(MirBin::Shl),
            "simd_shr" => Some(MirBin::Shr),
            "simd_and" => Some(MirBin::BitAnd),
            "simd_or" => Some(MirBin::BitOr),
            "simd_xor" => Some(MirBin::BitXor),
            "simd_eq" => Some(MirBin::Eq),
            "simd_ne" => Some(MirBin::Ne),
            "simd_lt" => Some(MirBin::Lt),
            "simd_le" => Some(MirBin::Le),
            "simd_gt" => Some(MirBin::Gt),
            "simd_ge" => Some(MirBin::Ge),
            _ => None,
        };
        if let Some(op) = binary {
            let (n, elem) = self.lanes(ops[0].layout);
            let (_, out) = self.lanes(dest.layout);
            let a = self.spill(ops[0]);
            let b = self.spill(ops[1]);
            let compare = matches!(op, MirBin::Eq | MirBin::Ne | MirBin::Lt | MirBin::Le | MirBin::Gt | MirBin::Ge);
            let bool_layout = self.layout(self.tcx.types.bool);
            for i in 0..n {
                let x = self.lane_at(a, i, elem);
                let y = self.lane_at(b, i, elem);
                let r = if compare {
                    let c = self.codegen_binop(op, x, y, bool_layout);
                    let c = self.imm(c);
                    self.mask_lane(c, out)
                } else {
                    self.codegen_binop(op, x, y, out)
                };
                self.set_lane(dest.ptr, i, r, out);
            }
            return true;
        }
        match name {
            "simd_neg" => {
                let (n, elem) = self.lanes(ops[0].layout);
                let a = self.spill(ops[0]);
                for i in 0..n {
                    let x = self.lane_at(a, i, elem);
                    let r = self.codegen_unop(MirUn::Neg, x, elem);
                    self.set_lane(dest.ptr, i, r, elem);
                }
            }
            "simd_splat" => {
                let (n, elem) = self.lanes(dest.layout);
                for i in 0..n {
                    self.set_lane(dest.ptr, i, ops[0], elem);
                }
            }
            "simd_extract" | "simd_extract_dyn" => {
                let (_, elem) = self.lanes(ops[0].layout);
                let a = self.spill(ops[0]);
                let i = self.imm(ops[1]);
                let v = self.lane(a, i, elem);
                self.store_to(v, dest);
            }
            "simd_insert" | "simd_insert_dyn" => {
                let (_, elem) = self.lanes(ops[0].layout);
                self.store_to(ops[0], dest);
                let i = self.imm(ops[1]);
                let i = self.int_resize(i, Type::I64, false);
                let size = self.iconst(Type::I64, elem.size.bytes() as i64);
                let off = self.bin(BinOp::Mul, i, size);
                let at = self.ptr_add(dest.ptr, off);
                self.store_operand(ops[2], at);
            }
            "simd_select" => {
                let (n, mask) = self.lanes(ops[0].layout);
                let (_, elem) = self.lanes(dest.layout);
                let m = self.spill(ops[0]);
                let a = self.spill(ops[1]);
                let b = self.spill(ops[2]);
                for i in 0..n {
                    let ml = self.lane_at(m, i, mask);
                    let c = self.lane_true(ml);
                    let x = self.lane_at(a, i, elem);
                    let y = self.lane_at(b, i, elem);
                    let (x, y) = (self.imm(x), self.imm(y));
                    let r = self.bx().select(c, x, y);
                    self.set_lane(dest.ptr, i, OpRef { val: OpVal::Imm(r), layout: elem }, elem);
                }
            }
            "simd_select_bitmask" => {
                let (n, elem) = self.lanes(dest.layout);
                let m = self.imm(ops[0]);
                let m = self.int_resize(m, Type::I64, false);
                let a = self.spill(ops[1]);
                let b = self.spill(ops[2]);
                for i in 0..n {
                    let k = self.iconst(Type::I64, i as i64);
                    let bit = self.bin(BinOp::LShr, m, k);
                    let one = self.iconst(Type::I64, 1);
                    let bit = self.bin(BinOp::And, bit, one);
                    let zero = self.iconst(Type::I64, 0);
                    let c = self.bx().icmp(ICond::Ne, bit, zero);
                    let x = self.lane_at(a, i, elem);
                    let y = self.lane_at(b, i, elem);
                    let (x, y) = (self.imm(x), self.imm(y));
                    let r = self.bx().select(c, x, y);
                    self.set_lane(dest.ptr, i, OpRef { val: OpVal::Imm(r), layout: elem }, elem);
                }
            }
            "simd_bitmask" => {
                // Bit i of the result: the highest bit of lane i.
                let (n, elem) = self.lanes(ops[0].layout);
                if n > 64 {
                    return false;
                }
                let a = self.spill(ops[0]);
                let mut r = self.iconst(Type::I64, 0);
                let top = self.iconst(Type::I64, elem.size.bits() as i64 - 1);
                for i in 0..n {
                    let x = self.lane_at(a, i, elem);
                    let x = self.imm(x);
                    let x = self.bitcast_int(x);
                    let x = self.int_resize(x, Type::I64, false);
                    let bit = self.bin(BinOp::LShr, x, top);
                    let one = self.iconst(Type::I64, 1);
                    let bit = self.bin(BinOp::And, bit, one);
                    let k = self.iconst(Type::I64, i as i64);
                    let bit = self.bin(BinOp::Shl, bit, k);
                    r = self.bin(BinOp::Or, r, bit);
                }
                match repr(dest.layout) {
                    Repr::Scalar(t) => {
                        let v = self.int_resize(r, t, false);
                        self.store_aligned(v, dest.ptr, 0, dest.align);
                    }
                    _ => {
                        // A byte array, little-endian.
                        for byte in 0..dest.layout.size.bytes().min(8) {
                            let k = self.iconst(Type::I64, 8 * byte as i64);
                            let b = self.bin(BinOp::LShr, r, k);
                            let b = self.int_resize(b, Type::I8, false);
                            self.store_aligned(b, dest.ptr, byte as i64, dest.align);
                        }
                    }
                }
            }
            "simd_shuffle" => {
                // simd_shuffle(a, b, indices): lane i is lane indices[i] of
                // the concatenation of a and b.
                let (n, elem) = self.lanes(ops[0].layout);
                let (out_n, _) = self.lanes(dest.layout);
                let size = elem.size.bytes();
                let both = self.alloca(2 * n * size, 16);
                let a = self.spill(ops[0]);
                let b = self.spill(ops[1]);
                self.memcpy(both, a, n * size);
                let second = self.ptr_off(both, (n * size) as i64);
                self.memcpy(second, b, n * size);
                let idx = self.spill(ops[2]);
                let tmp = self.alloca(out_n * size, 16);
                for i in 0..out_n {
                    let k = self.load(Type::I32, idx, 4 * i as i64);
                    let v = self.lane(both, k, elem);
                    self.set_lane(tmp, i, v, elem);
                }
                self.memcpy_aligned(dest.ptr, dest.align, tmp, Align::from_bytes(16).unwrap(), out_n * size);
            }
            "simd_cast" | "simd_as" => {
                let (n, from) = self.lanes(ops[0].layout);
                let (_, to) = self.lanes(dest.layout);
                let (Repr::Scalar(ft), Repr::Scalar(tt)) = (repr(from), repr(to)) else { return false };
                if ft.is_float() || tt.is_float() {
                    return false;
                }
                let signed = from.ty.is_signed();
                let a = self.spill(ops[0]);
                for i in 0..n {
                    let x = self.lane_at(a, i, from);
                    let x = self.imm(x);
                    let r = self.int_resize(x, tt, signed);
                    self.set_lane(dest.ptr, i, OpRef { val: OpVal::Imm(r), layout: to }, to);
                }
            }
            "simd_reduce_and"
            | "simd_reduce_or"
            | "simd_reduce_xor"
            | "simd_reduce_add_unordered"
            | "simd_reduce_mul_unordered"
            | "simd_reduce_all"
            | "simd_reduce_any" => {
                let (n, elem) = self.lanes(ops[0].layout);
                let a = self.spill(ops[0]);
                if name == "simd_reduce_all" || name == "simd_reduce_any" {
                    let mut acc = self.iconst(Type::I8, (name == "simd_reduce_all") as i64);
                    for i in 0..n {
                        let x = self.lane_at(a, i, elem);
                        let t = self.lane_true(x);
                        let op = if name == "simd_reduce_all" { BinOp::And } else { BinOp::Or };
                        acc = self.bin(op, acc, t);
                    }
                    self.store_aligned(acc, dest.ptr, 0, dest.align);
                    return true;
                }
                let op = match name {
                    "simd_reduce_and" => MirBin::BitAnd,
                    "simd_reduce_or" => MirBin::BitOr,
                    "simd_reduce_xor" => MirBin::BitXor,
                    "simd_reduce_add_unordered" => MirBin::Add,
                    _ => MirBin::Mul,
                };
                let mut acc = self.lane_at(a, 0, elem);
                for i in 1..n {
                    let x = self.lane_at(a, i, elem);
                    acc = self.codegen_binop(op, acc, x, elem);
                }
                self.store_to(acc, dest);
            }
            _ => return false,
        }
        true
    }
}
