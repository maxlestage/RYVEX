//! SIMD intrinsics. RYVEX has no vector types: vectors live in memory and
//! the `simd_*` intrinsics work one lane at a time, through the scalar
//! operations. This is slow but exact, and enough for the SSE2, Advanced
//! SIMD and LSX code the standard library's hash tables use.

use rustc_abi::Align;
use rustc_middle::mir::{BinOp as MirBin, UnOp as MirUn};
use rustc_middle::ty::layout::TyAndLayout;
use ryvex_ir::{BinOp, ICond, Type, Value};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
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
