//! Places: the address of a value in memory, its metadata when it is unsized
//! (a slice length or a vtable), and its layout; projections from MIR places.

use rustc_abi::{Align, FieldIdx, FieldsShape, Size, TagEncoding, VariantIdx, Variants};
use rustc_middle::mir::{self, PlaceElem, ProjectionElem};
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{self, Ty};
use ryvex_ir::{BinOp, Type, Value};

use crate::function::FnCx;
use crate::operand::OpVal;

#[derive(Clone, Copy, Debug)]
pub struct PlaceRef<'tcx> {
    pub ptr: Value,
    /// The length or vtable of an unsized place.
    pub meta: Option<Value>,
    pub layout: TyAndLayout<'tcx>,
    /// The alignment known of `ptr`: that of the layout, or less for a
    /// field of a packed structure and what is projected from it, as
    /// rustc_codegen_ssa computes it.
    pub align: Align,
}

impl<'tcx> PlaceRef<'tcx> {
    /// A place at an address aligned as its layout wants.
    pub fn new(ptr: Value, layout: TyAndLayout<'tcx>) -> PlaceRef<'tcx> {
        PlaceRef { ptr, meta: None, layout, align: layout.align }
    }

    /// A place at an address aligned to `align` only.
    pub fn aligned(ptr: Value, layout: TyAndLayout<'tcx>, align: Align) -> PlaceRef<'tcx> {
        PlaceRef { ptr, meta: None, layout, align }
    }

    /// The place of field `i`, at its offset; the metadata goes to an
    /// unsized last field.
    pub fn project_field(&self, fx: &mut FnCx<'_, 'tcx>, i: usize) -> PlaceRef<'tcx> {
        let field = self.layout.field(&*fx.cx, i);
        self.project_field_with(fx, i, field)
    }

    pub fn project_field_with(&self, fx: &mut FnCx<'_, 'tcx>, i: usize, field: TyAndLayout<'tcx>) -> PlaceRef<'tcx> {
        let offset = self.layout.fields.offset(i).bytes();
        let align = self.align.restrict_for_offset(Size::from_bytes(offset));
        if field.is_sized() {
            let ptr = fx.ptr_off(self.ptr, offset as i64);
            return PlaceRef { ptr, meta: None, layout: field, align };
        }
        // An unsized last field. Its offset depends on its alignment, known
        // only from the vtable for a trait object.
        let tail = fx.tcx.struct_tail_for_codegen(field.ty, fx.cx.typing_env());
        let ptr = match tail.kind() {
            ty::Dynamic(..) if offset != 0 => {
                let vtable = self.meta.expect("a trait object has a vtable");
                let align = fx.load(Type::I64, vtable, 16);
                let unaligned = fx.iconst(Type::I64, offset as i64);
                let one = fx.iconst(Type::I64, 1);
                let mask = fx.bin(BinOp::Sub, align, one);
                let sum = fx.bin(BinOp::Add, unaligned, mask);
                let inv = fx.bx().unary(ryvex_ir::UnOp::Not, mask);
                let aligned = fx.bin(BinOp::And, sum, inv);
                fx.ptr_further(self.ptr, aligned)
            }
            _ => fx.ptr_off(self.ptr, offset as i64),
        };
        PlaceRef { ptr, meta: self.meta, layout: field, align }
    }

    /// The same memory seen as one variant of an enum.
    pub fn downcast(&self, fx: &FnCx<'_, 'tcx>, variant: VariantIdx) -> PlaceRef<'tcx> {
        PlaceRef { layout: self.layout.for_variant(&*fx.cx, variant), ..*self }
    }
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// The address of a MIR place.
    pub fn codegen_place(&mut self, place: mir::Place<'tcx>) -> PlaceRef<'tcx> {
        let mut cur = self.locals[place.local];
        let mut place_ty = mir::PlaceTy::from_ty(cur.layout.ty);
        for elem in place.projection.iter() {
            cur = self.project(cur, place_ty, elem);
            place_ty = place_ty.projection_ty(self.tcx, elem);
        }
        cur
    }

    fn project(&mut self, cur: PlaceRef<'tcx>, place_ty: mir::PlaceTy<'tcx>, elem: PlaceElem<'tcx>) -> PlaceRef<'tcx> {
        let projected = place_ty.projection_ty(self.tcx, elem);
        match elem {
            ProjectionElem::Deref => {
                let pointee = projected.ty;
                let layout = self.layout(pointee);
                let op = self.load_operand(cur);
                // What a pointer points to has the alignment of its type.
                let align = layout.align;
                match op.val {
                    OpVal::Imm(p) => PlaceRef { ptr: p, meta: None, layout, align },
                    OpVal::Pair(p, m) => PlaceRef { ptr: p, meta: Some(m), layout, align },
                    OpVal::Mem(..) | OpVal::Zst => {
                        self.unsupported(&format!("dereferencing a `{}`", cur.layout.ty));
                        let p = self.undef(Type::Ptr);
                        PlaceRef::new(p, layout)
                    }
                }
            }
            ProjectionElem::Field(f, ty) => {
                let layout = self.layout(ty);
                cur.project_field_with(self, f.as_usize(), layout)
            }
            ProjectionElem::Index(local) => {
                let idx_place = self.locals[local];
                let idx = self.load_operand(idx_place);
                let idx = self.imm(idx);
                self.index_place(cur, projected.ty, idx, None)
            }
            ProjectionElem::ConstantIndex { offset, from_end, .. } => {
                let (idx, at) = if from_end {
                    let len = self.place_len(cur);
                    let off = self.iconst(Type::I64, offset as i64);
                    (self.bin(BinOp::Sub, len, off), None)
                } else {
                    (self.iconst(Type::I64, offset as i64), Some(offset))
                };
                self.index_place(cur, projected.ty, idx, at)
            }
            ProjectionElem::Subslice { from, to, from_end } => {
                let elem_layout = cur.layout.field(&*self.cx, 0);
                let offset = from * elem_layout.size.bytes();
                let ptr = self.ptr_off(cur.ptr, offset as i64);
                let align = cur.align.restrict_for_offset(Size::from_bytes(offset));
                let layout = self.layout(projected.ty);
                let meta = if from_end {
                    let len = self.place_len(cur);
                    let cut = self.iconst(Type::I64, (from + to) as i64);
                    Some(self.bin(BinOp::Sub, len, cut))
                } else {
                    None
                };
                PlaceRef { ptr, meta, layout, align }
            }
            ProjectionElem::Downcast(_, v) => cur.downcast(self, v),
            ProjectionElem::OpaqueCast(ty) | ProjectionElem::UnwrapUnsafeBinder(ty) => {
                PlaceRef { layout: self.layout(ty), ..cur }
            }
            ProjectionElem::Wrap(_) | ProjectionElem::PhantomDeref => {
                PlaceRef { layout: self.layout(projected.ty), ..cur }
            }
        }
    }

    /// Element `idx` of an array or slice place: aligned as the array, and
    /// as the offset of an element (of any element when `at` is `None`).
    fn index_place(&mut self, cur: PlaceRef<'tcx>, elem_ty: Ty<'tcx>, idx: Value, at: Option<u64>) -> PlaceRef<'tcx> {
        let layout = self.layout(elem_ty);
        let size = layout.size.bytes();
        let align = cur.align.restrict_for_offset(Size::from_bytes(at.map_or(size, |i| i * size)));
        let idx = self.int_resize(idx, Type::I64, false);
        let ptr = if size == 0 {
            cur.ptr
        } else {
            let s = self.iconst(Type::I64, size as i64);
            let off = self.bin(BinOp::Mul, idx, s);
            self.ptr_further(cur.ptr, off)
        };
        PlaceRef { ptr, meta: None, layout, align }
    }

    /// The number of elements of an array or slice place.
    pub fn place_len(&mut self, place: PlaceRef<'tcx>) -> Value {
        match place.layout.fields {
            FieldsShape::Array { count, .. } if place.layout.is_sized() => self.iconst(Type::I64, count as i64),
            _ => place.meta.expect("an unsized array has a length"),
        }
    }

    /// Reads the discriminant of an enum place, as an integer of type `to`.
    pub fn read_discriminant(&mut self, place: PlaceRef<'tcx>, to: Type) -> Value {
        let layout = place.layout;
        if layout.is_uninhabited() {
            return self.undef(to);
        }
        match &layout.variants {
            Variants::Empty => self.undef(to),
            Variants::Single { index } => {
                let d = layout.ty.discriminant_for_variant(self.tcx, *index).map(|d| d.val).unwrap_or(0);
                self.iconst(to, d as i64)
            }
            Variants::Multiple { tag, tag_encoding, tag_field, .. } => {
                let tag_place = place.project_field(self, tag_field.as_usize());
                let signed = matches!(tag.primitive(), rustc_abi::Primitive::Int(_, true));
                if tag_place.layout.size.bytes() == 16 {
                    return self.read_wide_discriminant(tag_place, tag_encoding, to);
                }
                let tag_op = self.load_operand(tag_place);
                let tag_val = self.imm(tag_op);
                match tag_encoding {
                    TagEncoding::Direct => {
                        let v = self.bitcast_int(tag_val);
                        self.int_resize(v, to, signed)
                    }
                    TagEncoding::Niche { untagged_variant, niche_variants, niche_start } => {
                        let v = self.bitcast_int(tag_val);
                        let t = self.ty(v);
                        let start = self.iconst(t, *niche_start as i64);
                        let relative = self.bin(BinOp::Sub, v, start);
                        let relative_max = niche_variants.last.as_u32() - niche_variants.start.as_u32();
                        let max = self.iconst(t, relative_max as i64);
                        let is_niche = self.bx().icmp(ryvex_ir::ICond::Ule, relative, max);
                        // In niche-encoded enums, discriminants are variant indices.
                        let rel = self.int_resize(relative, to, false);
                        let first = self.iconst(to, niche_variants.start.as_u32() as i64);
                        let tagged = self.bin(BinOp::Add, rel, first);
                        let untagged = self.iconst(to, untagged_variant.as_u32() as i64);
                        self.bx().select(is_niche, tagged, untagged)
                    }
                }
            }
        }
    }

    /// `read_discriminant` for a 128-bit tag.
    fn read_wide_discriminant(
        &mut self,
        tag_place: PlaceRef<'tcx>,
        encoding: &TagEncoding<VariantIdx>,
        to: Type,
    ) -> Value {
        let lo = self.load_aligned(Type::I64, tag_place.ptr, 0, tag_place.align);
        let hi = self.load_aligned(Type::I64, tag_place.ptr, 8, tag_place.align);
        match encoding {
            // Direct tags are the discriminants, which fit in 64 bits.
            TagEncoding::Direct => self.int_resize(lo, to, false),
            TagEncoding::Niche { untagged_variant, niche_variants, niche_start } => {
                let s_lo = self.iconst(Type::I64, *niche_start as u64 as i64);
                let s_hi = self.iconst(Type::I64, (*niche_start >> 64) as u64 as i64);
                // relative = tag - niche_start, on 128 bits.
                let r_lo = self.bin(BinOp::Sub, lo, s_lo);
                let borrow = self.bx().icmp(ryvex_ir::ICond::Ult, lo, s_lo);
                let borrow = self.int_resize(borrow, Type::I64, false);
                let r_hi = self.bin(BinOp::Sub, hi, s_hi);
                let r_hi = self.bin(BinOp::Sub, r_hi, borrow);
                let relative_max = niche_variants.last.as_u32() - niche_variants.start.as_u32();
                let max = self.iconst(Type::I64, relative_max as i64);
                let zero = self.iconst(Type::I64, 0);
                let hi_zero = self.bx().icmp(ryvex_ir::ICond::Eq, r_hi, zero);
                let lo_in = self.bx().icmp(ryvex_ir::ICond::Ule, r_lo, max);
                let is_niche = self.bin(BinOp::And, hi_zero, lo_in);
                let rel = self.int_resize(r_lo, to, false);
                let first = self.iconst(to, niche_variants.start.as_u32() as i64);
                let tagged = self.bin(BinOp::Add, rel, first);
                let untagged = self.iconst(to, untagged_variant.as_u32() as i64);
                self.bx().select(is_niche, tagged, untagged)
            }
        }
    }

    /// A pointer seen as an integer; other values unchanged.
    pub fn bitcast_int(&mut self, v: Value) -> Value {
        match self.ty(v) {
            Type::Ptr => self.bitcast(v, Type::I64),
            Type::F32 => self.bitcast(v, Type::I32),
            Type::F64 => self.bitcast(v, Type::I64),
            _ => v,
        }
    }

    /// Writes the tag that marks the variant of an enum place.
    pub fn set_discriminant(&mut self, place: PlaceRef<'tcx>, variant: VariantIdx) {
        let layout = place.layout;
        if layout.for_variant(&*self.cx, variant).is_uninhabited() {
            self.trap();
            return;
        }
        match &layout.variants {
            Variants::Empty | Variants::Single { .. } => {}
            Variants::Multiple { tag_encoding: TagEncoding::Direct, tag_field, .. } => {
                let discr = layout.ty.discriminant_for_variant(self.tcx, variant).expect("an enum").val;
                self.store_tag(place, *tag_field, discr);
            }
            Variants::Multiple {
                tag_encoding: TagEncoding::Niche { untagged_variant, niche_variants, niche_start },
                tag_field,
                ..
            } => {
                if variant != *untagged_variant {
                    let niche_layout = layout.field(&*self.cx, tag_field.as_usize());
                    let value = (variant.as_u32() - niche_variants.start.as_u32()) as u128;
                    let value = value.wrapping_add(*niche_start) & niche_layout.size.unsigned_int_max();
                    self.store_tag(place, *tag_field, value);
                }
            }
        }
    }

    fn store_tag(&mut self, place: PlaceRef<'tcx>, field: FieldIdx, value: u128) {
        let tag_place = place.project_field(self, field.as_usize());
        if tag_place.layout.size.bytes() == 16 {
            let lo = self.iconst(Type::I64, value as u64 as i64);
            let hi = self.iconst(Type::I64, (value >> 64) as u64 as i64);
            self.store_aligned(lo, tag_place.ptr, 0, tag_place.align);
            self.store_aligned(hi, tag_place.ptr, 8, tag_place.align);
            return;
        }
        let t = match crate::abi::repr(tag_place.layout) {
            crate::abi::Repr::Scalar(t) => t,
            _ => {
                self.unsupported(&format!("the tag of `{}`", place.layout.ty));
                return;
            }
        };
        let int_t = if t == Type::Ptr { Type::I64 } else { t };
        let v = self.iconst(int_t, value as i64);
        let v = self.bitcast(v, t);
        self.store_aligned(v, tag_place.ptr, 0, tag_place.align);
    }
}
