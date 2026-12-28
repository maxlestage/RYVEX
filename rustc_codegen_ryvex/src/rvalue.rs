//! Rvalues: each is computed and written into its destination place.

use rustc_middle::mir::{self, AggregateKind, BinOp as MirBin, CastKind, Rvalue, UnOp as MirUn};
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{self, Instance, Ty};
use ryvex_ir::{BinOp, CastOp, FCond, ICond, Type, UnOp, Value, Wrap};

use crate::abi::{Repr, repr};
use crate::function::{FnCx, align_at};
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn codegen_rvalue(&mut self, dest: PlaceRef<'tcx>, rv: &Rvalue<'tcx>) {
        match rv {
            Rvalue::Use(op, _) | Rvalue::WrapUnsafeBinder(op, _) => {
                let o = self.codegen_operand(op);
                self.store_to(o, dest);
            }
            Rvalue::CopyForDeref(place) | Rvalue::Reborrow(_, _, place) => {
                let p = self.codegen_place(*place);
                let o = self.load_operand(p);
                self.store_to(o, dest);
            }
            Rvalue::Repeat(op, count) => {
                let o = self.codegen_operand(op);
                let count = count.try_to_target_usize(self.tcx).expect("a monomorphic array length");
                self.repeat(dest, o, count);
            }
            Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place) => {
                let p = self.codegen_place(*place);
                let val = match p.meta {
                    Some(m) => OpVal::Pair(p.ptr, m),
                    None => OpVal::Imm(p.ptr),
                };
                self.store_to(OpRef { val, layout: dest.layout }, dest);
            }
            Rvalue::ThreadLocalRef(def_id) => {
                let p = self.thread_local_address(*def_id);
                self.store_aligned(p, dest.ptr, 0, dest.align);
            }
            Rvalue::Cast(kind, op, _) => {
                let o = self.codegen_operand(op);
                if let CastKind::PointerCoercion(PointerCoercion::Unsize, _) = kind
                    && let OpVal::Mem(src, align) = o.val
                {
                    // A struct holding a pointer: coerced field by field.
                    self.coerce_unsized_into(PlaceRef::aligned(src, o.layout, align), dest);
                    return;
                }
                let r = self.codegen_cast(*kind, o, dest.layout);
                self.store_to(r, dest);
            }
            Rvalue::BinaryOp(op, ops) => {
                let a = self.codegen_operand(&ops.0);
                let b = self.codegen_operand(&ops.1);
                let r = self.codegen_binop(*op, a, b, dest.layout);
                self.store_to(r, dest);
            }
            Rvalue::UnaryOp(op, a) => {
                let a = self.codegen_operand(a);
                let r = self.codegen_unop(*op, a, dest.layout);
                self.store_to(r, dest);
            }
            Rvalue::Discriminant(place) => {
                let p = self.codegen_place(*place);
                match repr(dest.layout) {
                    Repr::Scalar(t) => {
                        let v = self.read_discriminant(p, t);
                        self.store_aligned(v, dest.ptr, 0, dest.align);
                    }
                    _ => self.unsupported(&format!("a discriminant of type `{}`", dest.layout.ty)),
                }
            }
            Rvalue::Aggregate(kind, ops) => self.codegen_aggregate(dest, kind, ops),
        }
    }

    /// `[x; count]`.
    fn repeat(&mut self, dest: PlaceRef<'tcx>, elem: OpRef<'tcx>, count: u64) {
        let size = elem.layout.size.bytes();
        if size == 0 || count == 0 {
            return;
        }
        if count <= 8 {
            for i in 0..count {
                let p = self.ptr_off(dest.ptr, (i * size) as i64);
                self.store_operand_aligned(elem, p, align_at(dest.align, (i * size) as i64));
            }
            return;
        }
        // A loop over a counter kept in memory.
        let counter = self.alloca(8, 8);
        let zero = self.iconst(Type::I64, 0);
        self.store(zero, counter, 0);
        let (head, body, exit) = (self.new_block(), self.new_block(), self.new_block());
        self.jump(head);
        self.switch_to(head);
        let i = self.load(Type::I64, counter, 0);
        let n = self.iconst(Type::I64, count as i64);
        let more = self.bx().icmp(ICond::Ult, i, n);
        self.br(more, body, exit);
        self.switch_to(body);
        let s = self.iconst(Type::I64, size as i64);
        let off = self.bin(BinOp::Mul, i, s);
        let p = self.ptr_add(dest.ptr, off);
        self.store_operand_aligned(elem, p, align_at(dest.align, size as i64));
        let one = self.iconst(Type::I64, 1);
        let next = self.bin(BinOp::Add, i, one);
        self.store(next, counter, 0);
        self.jump(head);
        self.switch_to(exit);
    }

    fn codegen_aggregate(
        &mut self,
        dest: PlaceRef<'tcx>,
        kind: &AggregateKind<'tcx>,
        ops: &rustc_index::IndexSlice<rustc_abi::FieldIdx, mir::Operand<'tcx>>,
    ) {
        match kind {
            AggregateKind::Array(_) => {
                let elem = dest.layout.field(&*self.cx, 0);
                let size = elem.size.bytes();
                for (i, op) in ops.iter().enumerate() {
                    let o = self.codegen_operand(op);
                    let p = self.ptr_off(dest.ptr, (i as u64 * size) as i64);
                    self.store_operand_aligned(o, p, align_at(dest.align, (i as u64 * size) as i64));
                }
            }
            AggregateKind::RawPtr(..) => {
                let data = self.codegen_operand(&ops[rustc_abi::FieldIdx::from_u32(0)]);
                let meta = self.codegen_operand(&ops[rustc_abi::FieldIdx::from_u32(1)]);
                let data = self.imm(data);
                let val = match meta.val {
                    OpVal::Zst => OpVal::Imm(data),
                    _ => {
                        let m = self.imm(meta);
                        OpVal::Pair(data, m)
                    }
                };
                self.store_to(OpRef { val, layout: dest.layout }, dest);
            }
            AggregateKind::Adt(def_id, variant, _, _, active_field) => {
                let adt = self.tcx.adt_def(*def_id);
                if let Some(f) = active_field {
                    // A union: one field.
                    let o = self.codegen_operand(&ops[rustc_abi::FieldIdx::from_u32(0)]);
                    let field = dest.project_field(self, f.as_usize());
                    self.store_to(o, field);
                    return;
                }
                let vdest = if adt.is_enum() { dest.downcast(self, *variant) } else { dest };
                for (i, op) in ops.iter().enumerate() {
                    let o = self.codegen_operand(op);
                    if o.layout.is_zst() {
                        continue;
                    }
                    let field = vdest.project_field(self, i);
                    self.store_to(o, field);
                }
                if adt.is_enum() {
                    self.set_discriminant(dest, *variant);
                }
            }
            AggregateKind::Tuple
            | AggregateKind::Closure(..)
            | AggregateKind::Coroutine(..)
            | AggregateKind::CoroutineClosure(..) => {
                for (i, op) in ops.iter().enumerate() {
                    let o = self.codegen_operand(op);
                    if o.layout.is_zst() {
                        continue;
                    }
                    let field = dest.project_field(self, i);
                    self.store_to(o, field);
                }
                // A new coroutine starts in its "unresumed" state.
                if matches!(kind, AggregateKind::Coroutine(..)) {
                    self.set_discriminant(dest, rustc_abi::FIRST_VARIANT);
                }
            }
        }
    }

    // --- Casts -----------------------------------------------------------------

    pub fn codegen_cast(&mut self, kind: CastKind, op: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let tcx = self.tcx;
        match kind {
            CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_), _) => match *op.layout.ty.kind() {
                ty::FnDef(def_id, args) => {
                    let args = args.no_bound_vars().expect("monomorphic");
                    let instance = Instance::resolve_for_fn_ptr(tcx, self.cx.typing_env(), def_id, args)
                        .expect("a function that can be pointed to");
                    let sym = self.cx.symbol(instance);
                    let p = self.bx().addr(sym);
                    OpRef { val: OpVal::Imm(p), layout: to }
                }
                _ => {
                    self.unsupported("a reified function pointer of a non-function");
                    OpRef { val: OpVal::Imm(self.undef(Type::Ptr)), layout: to }
                }
            },
            CastKind::PointerCoercion(PointerCoercion::ClosureFnPointer(_), _) => match *op.layout.ty.kind() {
                ty::Closure(def_id, args) => {
                    let instance = Instance::resolve_closure(tcx, def_id, args, ty::ClosureKind::FnOnce);
                    let sym = self.cx.symbol(instance);
                    let p = self.bx().addr(sym);
                    OpRef { val: OpVal::Imm(p), layout: to }
                }
                _ => {
                    self.unsupported("a closure function pointer of a non-closure");
                    OpRef { val: OpVal::Imm(self.undef(Type::Ptr)), layout: to }
                }
            },
            CastKind::PointerCoercion(PointerCoercion::Unsize, _) => self.unsize_operand(op, to),
            CastKind::PointerCoercion(
                PointerCoercion::UnsafeFnPointer | PointerCoercion::MutToConstPointer | PointerCoercion::ArrayToPointer,
                _,
            )
            | CastKind::FnPtrToPtr
            | CastKind::Transmute
            | CastKind::BoxDerefTransmute
            | CastKind::Subtype => self.transmute_operand(op, to),
            CastKind::PtrToPtr => match (op.val, repr(to)) {
                (OpVal::Pair(p, _), Repr::Scalar(_)) => OpRef { val: OpVal::Imm(p), layout: to },
                _ => self.transmute_operand(op, to),
            },
            CastKind::IntToInt => self.int_to_int(op, to),
            CastKind::PointerExposeProvenance | CastKind::PointerWithExposedProvenance => {
                let v = self.imm(op);
                match repr(to) {
                    Repr::Scalar(t) => {
                        let r = self.int_resize(v, t, false);
                        OpRef { val: OpVal::Imm(r), layout: to }
                    }
                    _ => self.int_to_int(op, to),
                }
            }
            CastKind::FloatToInt | CastKind::IntToFloat | CastKind::FloatToFloat => {
                let (Repr::Scalar(from_t), Repr::Scalar(to_t)) = (repr(op.layout), repr(to)) else {
                    if let Some(r) = self.wide_float_cast(kind, op, to) {
                        return r;
                    }
                    self.unsupported(&format!("a cast from `{}` to `{}`", op.layout.ty, to.ty));
                    return OpRef::mem(self.undef(Type::Ptr), to);
                };
                let v = self.imm(op);
                let r = match kind {
                    CastKind::FloatToInt => {
                        let c = if to.ty.is_signed() { CastOp::FToSI } else { CastOp::FToUI };
                        self.cast(c, v, to_t)
                    }
                    CastKind::IntToFloat => {
                        let c = if op.layout.ty.is_signed() { CastOp::SIToF } else { CastOp::UIToF };
                        self.cast(c, v, to_t)
                    }
                    _ => match (from_t, to_t) {
                        (Type::F32, Type::F64) => self.cast(CastOp::FExt, v, to_t),
                        (Type::F64, Type::F32) => self.cast(CastOp::FTrunc, v, to_t),
                        _ => v,
                    },
                };
                OpRef { val: OpVal::Imm(r), layout: to }
            }
        }
    }

    /// `as` between integers (and `bool`, `char`), 128-bit ones included.
    fn int_to_int(&mut self, op: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let signed = op.layout.ty.is_signed();
        match (repr(op.layout), repr(to)) {
            (Repr::Scalar(_), Repr::Scalar(t)) => {
                let v = self.imm(op);
                let r = self.int_resize(v, t, signed);
                OpRef { val: OpVal::Imm(r), layout: to }
            }
            (Repr::Mem, Repr::Scalar(t)) => {
                // From a 128-bit integer: its low bits.
                let p = self.spill(op);
                let lo = self.load(Type::I64, p, 0);
                let r = self.int_resize(lo, t, false);
                OpRef { val: OpVal::Imm(r), layout: to }
            }
            (Repr::Scalar(_), Repr::Mem) => {
                let v = self.imm(op);
                let lo = self.int_resize(v, Type::I64, signed);
                let hi = if signed {
                    let s = self.iconst(Type::I64, 63);
                    self.bin(BinOp::AShr, lo, s)
                } else {
                    self.iconst(Type::I64, 0)
                };
                let p = self.alloca(16, 16);
                self.store(lo, p, 0);
                self.store(hi, p, 8);
                OpRef::mem(p, to)
            }
            (Repr::Mem, Repr::Mem) => {
                let p = self.spill(op);
                OpRef::mem(p, to)
            }
            _ => {
                self.unsupported(&format!("a cast from `{}` to `{}`", op.layout.ty, to.ty));
                OpRef::zst(to)
            }
        }
    }

    // --- Unsizing ----------------------------------------------------------------

    /// A pointer (or a struct around one) to a sized value, made a pointer to
    /// an unsized value: the length or vtable joins the address.
    fn unsize_operand(&mut self, op: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let (src_pointee, dst_pointee) = self.unsize_pointees(op.layout.ty, to.ty);
        let (ptr, old) = match op.val {
            OpVal::Imm(p) => (p, None),
            OpVal::Pair(p, m) => (p, Some(m)),
            _ => {
                let p = self.spill(op);
                self.coerce_unsized_into(PlaceRef::new(p, op.layout), PlaceRef::new(p, to));
                return OpRef::mem(p, to);
            }
        };
        let info = self.unsized_info(src_pointee, dst_pointee, old);
        OpRef { val: OpVal::Pair(ptr, info), layout: to }
    }

    /// The pointee types of a coercion `src -> dst`, through the structs that
    /// wrap the pointer (`Box`, `NonNull`, `Rc`...).
    fn unsize_pointees(&self, src: Ty<'tcx>, dst: Ty<'tcx>) -> (Ty<'tcx>, Ty<'tcx>) {
        match (src.kind(), dst.kind()) {
            (ty::Ref(_, a, _) | ty::RawPtr(a, _), ty::Ref(_, b, _) | ty::RawPtr(b, _)) => (*a, *b),
            (ty::Pat(a, _), ty::Pat(b, _)) => self.unsize_pointees(*a, *b),
            (ty::Adt(..), ty::Adt(..)) => {
                let (sl, dl) = (self.layout(src), self.layout(dst));
                for i in 0..sl.fields.count() {
                    let sf = sl.field(&*self.cx, i);
                    if sf.is_1zst() {
                        continue;
                    }
                    let df = dl.field(&*self.cx, i);
                    return self.unsize_pointees(sf.ty, df.ty);
                }
                (src, dst)
            }
            _ => (src, dst),
        }
    }

    /// The metadata of an unsizing: an array length, or a vtable.
    fn unsized_info(&mut self, source: Ty<'tcx>, target: Ty<'tcx>, old: Option<Value>) -> Value {
        let tcx = self.tcx;
        let (source, target) = tcx.struct_lockstep_tails_for_codegen(source, target, self.cx.typing_env());
        match (source.kind(), target.kind()) {
            (ty::Array(_, len), ty::Slice(_)) => {
                let n = len.try_to_target_usize(tcx).expect("a monomorphic length");
                self.iconst(Type::I64, n as i64)
            }
            (ty::Dynamic(a, ..), ty::Dynamic(b, ..)) => {
                let old = old.expect("a trait object has a vtable");
                if a.principal_def_id() == b.principal_def_id() || b.principal_def_id().is_none() {
                    return old;
                }
                match tcx.supertrait_vtable_slot((source, target)) {
                    Some(slot) => self.load(Type::Ptr, old, 8 * slot as i64),
                    None => old,
                }
            }
            (_, ty::Dynamic(data, ..)) => {
                let principal = data.principal().map(|p| tcx.instantiate_bound_regions_with_erased(p));
                let id = tcx.vtable_allocation((source, principal));
                let sym = self.cx.alloc_symbol(id);
                self.bx().addr(sym)
            }
            _ => {
                self.unsupported(&format!("unsizing `{source}` to `{target}`"));
                self.undef(Type::I64)
            }
        }
    }

    /// Unsizing in memory, for structs with several fields.
    fn coerce_unsized_into(&mut self, src: PlaceRef<'tcx>, dst: PlaceRef<'tcx>) {
        match (src.layout.ty.kind(), dst.layout.ty.kind()) {
            (ty::Ref(..) | ty::RawPtr(..), ty::Ref(..) | ty::RawPtr(..)) => {
                let op = self.load_operand(src);
                let r = self.unsize_operand(op, dst.layout);
                self.store_to(r, dst);
            }
            (ty::Adt(def, _), ty::Adt(..)) => {
                let n = def.non_enum_variant().fields.len();
                // Read every field before writing any: `src` and `dst` may
                // be the same memory.
                let mut done = vec![];
                for i in 0..n {
                    let sf = src.project_field(self, i);
                    let df = dst.project_field(self, i);
                    if df.layout.is_zst() {
                        continue;
                    }
                    let op = self.load_operand(sf);
                    let op = if sf.layout.ty == df.layout.ty {
                        match op.val {
                            OpVal::Mem(..) => OpRef::mem(self.spill_copy(op), op.layout),
                            _ => op,
                        }
                    } else {
                        match op.val {
                            OpVal::Mem(p, align) => {
                                let tmp = self.alloca_layout(df.layout);
                                let src = PlaceRef::aligned(p, sf.layout, align);
                                self.coerce_unsized_into(src, PlaceRef::new(tmp, df.layout));
                                OpRef::mem(tmp, df.layout)
                            }
                            _ => self.unsize_operand(op, df.layout),
                        }
                    };
                    done.push((op, df));
                }
                for (op, df) in done {
                    self.store_to(op, df);
                }
            }
            _ => self.unsupported(&format!("coercing `{}` to `{}`", src.layout.ty, dst.layout.ty)),
        }
    }

    // --- Operators -------------------------------------------------------------

    pub fn codegen_unop(&mut self, op: MirUn, a: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        match op {
            MirUn::PtrMetadata => match a.val {
                OpVal::Pair(_, m) => OpRef { val: OpVal::Imm(m), layout: to },
                OpVal::Mem(..) => {
                    let (_, m) = self.pair(a);
                    OpRef { val: OpVal::Imm(m), layout: to }
                }
                _ => OpRef::zst(to),
            },
            MirUn::Not | MirUn::Neg => {
                if repr(a.layout) == Repr::Mem {
                    return self.wide_unop(op, a, to);
                }
                let v = self.imm(a);
                let t = self.ty(v);
                let r = match op {
                    MirUn::Not if a.layout.ty.is_bool() => {
                        let one = self.iconst(t, 1);
                        self.bin(BinOp::Xor, v, one)
                    }
                    MirUn::Not => self.bx().unary(UnOp::Not, v),
                    _ if t.is_float() => self.bx().unary(UnOp::FNeg, v),
                    _ => self.bx().unary(UnOp::Neg, v),
                };
                OpRef { val: OpVal::Imm(r), layout: to }
            }
        }
    }

    pub fn codegen_binop(&mut self, op: MirBin, a: OpRef<'tcx>, b: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let lhs_ty = a.layout.ty;
        match repr(a.layout) {
            Repr::Pair(..) => {
                let (a0, a1) = self.pair(a);
                let (b0, b1) = self.pair(b);
                let r = self.compare_pairs(op, (a0, a1), (b0, b1));
                return OpRef { val: OpVal::Imm(r), layout: to };
            }
            Repr::Mem => return self.wide_binop(op, a, b, to),
            Repr::Zst => {
                // Comparisons of `()` and the like.
                let r = matches!(op, MirBin::Eq | MirBin::Le | MirBin::Ge);
                let v = self.iconst(Type::I8, r as i64);
                return match op {
                    MirBin::Eq | MirBin::Ne | MirBin::Lt | MirBin::Le | MirBin::Gt | MirBin::Ge => {
                        OpRef { val: OpVal::Imm(v), layout: to }
                    }
                    _ => OpRef::zst(to),
                };
            }
            Repr::Scalar(_) => {}
        }
        let x = self.imm(a);
        let y = self.imm(b);
        let t = self.ty(x);
        if t.is_float() {
            let r = match op {
                MirBin::Add => self.bin(BinOp::FAdd, x, y),
                MirBin::Sub => self.bin(BinOp::FSub, x, y),
                MirBin::Mul => self.bin(BinOp::FMul, x, y),
                MirBin::Div => self.bin(BinOp::FDiv, x, y),
                MirBin::Rem => {
                    let f = if t == Type::F32 { "fmodf" } else { "fmod" };
                    self.call(f, vec![x, y], Some(t))
                }
                MirBin::Eq => self.bx().fcmp(FCond::Eq, x, y),
                MirBin::Ne => self.bx().fcmp(FCond::Ne, x, y),
                MirBin::Lt => self.bx().fcmp(FCond::Lt, x, y),
                MirBin::Le => self.bx().fcmp(FCond::Le, x, y),
                MirBin::Gt => self.bx().fcmp(FCond::Gt, x, y),
                MirBin::Ge => self.bx().fcmp(FCond::Ge, x, y),
                _ => {
                    self.unsupported(&format!("the float operation {op:?}"));
                    x
                }
            };
            return OpRef { val: OpVal::Imm(r), layout: to };
        }
        let signed = lhs_ty.is_signed();
        let r = match op {
            MirBin::Offset => {
                let pointee = lhs_ty.builtin_deref(true).expect("offset of a pointer");
                let size = self.layout(pointee).size.bytes();
                let idx = self.int_resize(y, Type::I64, b.layout.ty.is_signed());
                let s = self.iconst(Type::I64, size as i64);
                let off = self.bin(BinOp::Mul, idx, s);
                // `offset(isize)` may go back.
                if b.layout.ty.is_signed() { self.ptr_add(x, off) } else { self.ptr_further(x, off) }
            }
            MirBin::AddWithOverflow | MirBin::SubWithOverflow | MirBin::MulWithOverflow => {
                let (r, of) = self.overflowing(op, x, y, signed);
                return OpRef { val: OpVal::Pair(r, of), layout: to };
            }
            MirBin::Shl | MirBin::ShlUnchecked | MirBin::Shr | MirBin::ShrUnchecked => {
                let y = self.bitcast_int(y);
                let y = self.int_resize(y, t, false);
                let bop = match op {
                    MirBin::Shl | MirBin::ShlUnchecked => BinOp::Shl,
                    _ if signed => BinOp::AShr,
                    _ => BinOp::LShr,
                };
                self.bin(bop, x, y)
            }
            MirBin::Cmp => {
                let (lt, gt) = if signed { (ICond::Slt, ICond::Sgt) } else { (ICond::Ult, ICond::Ugt) };
                let l = self.bx().icmp(lt, x, y);
                let g = self.bx().icmp(gt, x, y);
                self.bin(BinOp::Sub, g, l)
            }
            MirBin::Eq | MirBin::Ne | MirBin::Lt | MirBin::Le | MirBin::Gt | MirBin::Ge => {
                let y = if self.ty(y) != t { self.convert_scalar(y, t) } else { y };
                let c = icond(op, signed);
                self.bx().icmp(c, x, y)
            }
            _ => {
                let bop = match op {
                    MirBin::Add | MirBin::AddUnchecked => BinOp::Add,
                    MirBin::Sub | MirBin::SubUnchecked => BinOp::Sub,
                    MirBin::Mul | MirBin::MulUnchecked => BinOp::Mul,
                    MirBin::Div if signed => BinOp::SDiv,
                    MirBin::Div => BinOp::UDiv,
                    MirBin::Rem if signed => BinOp::SRem,
                    MirBin::Rem => BinOp::URem,
                    MirBin::BitXor => BinOp::Xor,
                    MirBin::BitAnd => BinOp::And,
                    MirBin::BitOr => BinOp::Or,
                    _ => unreachable!("handled above"),
                };
                let y = if self.ty(y) != t { self.convert_scalar(y, t) } else { y };
                // `unchecked_add` and the like (the steps of a range among
                // them) promise not to wrap, as rustc tells LLVM: `nsw` of
                // a signed type, `nuw` of an unsigned one.
                let unchecked = matches!(op, MirBin::AddUnchecked | MirBin::SubUnchecked | MirBin::MulUnchecked);
                let wrap = match () {
                    _ if !unchecked || t == Type::Ptr => Wrap::NONE,
                    _ if signed => Wrap::NSW,
                    _ => Wrap::NUW,
                };
                self.bx().bin_wrap(bop, x, y, wrap)
            }
        };
        OpRef { val: OpVal::Imm(r), layout: to }
    }

    /// Comparison of two pairs (wide pointers), lexicographic.
    fn compare_pairs(&mut self, op: MirBin, a: (Value, Value), b: (Value, Value)) -> Value {
        let (a0, a1) = (self.bitcast_int(a.0), self.bitcast_int(a.1));
        let (b0, b1) = (self.bitcast_int(b.0), self.bitcast_int(b.1));
        match op {
            MirBin::Eq | MirBin::Ne => {
                let e0 = self.bx().icmp(ICond::Eq, a0, b0);
                let e1 = self.bx().icmp(ICond::Eq, a1, b1);
                let both = self.bin(BinOp::And, e0, e1);
                if op == MirBin::Eq {
                    both
                } else {
                    let one = self.iconst(Type::I8, 1);
                    self.bin(BinOp::Xor, both, one)
                }
            }
            _ => {
                let strict = match op {
                    MirBin::Lt | MirBin::Le => ICond::Ult,
                    _ => ICond::Ugt,
                };
                let first = self.bx().icmp(strict, a0, b0);
                let eq0 = self.bx().icmp(ICond::Eq, a0, b0);
                let second = self.bx().icmp(icond(op, false), a1, b1);
                let tie = self.bin(BinOp::And, eq0, second);
                self.bin(BinOp::Or, first, tie)
            }
        }
    }

    /// The result of `a op b` and whether it overflowed.
    pub fn overflowing(&mut self, op: MirBin, x: Value, y: Value, signed: bool) -> (Value, Value) {
        let t = self.ty(x);
        let y = if self.ty(y) != t { self.convert_scalar(y, t) } else { y };
        let zero = self.iconst(t, 0);
        match op {
            MirBin::AddWithOverflow => {
                let r = self.bin(BinOp::Add, x, y);
                let of = if signed {
                    // Both operands have the sign the result lacks.
                    let a = self.bin(BinOp::Xor, x, r);
                    let b = self.bin(BinOp::Xor, y, r);
                    let both = self.bin(BinOp::And, a, b);
                    self.bx().icmp(ICond::Slt, both, zero)
                } else {
                    self.bx().icmp(ICond::Ult, r, x)
                };
                (r, of)
            }
            MirBin::SubWithOverflow => {
                let r = self.bin(BinOp::Sub, x, y);
                let of = if signed {
                    let a = self.bin(BinOp::Xor, x, y);
                    let b = self.bin(BinOp::Xor, x, r);
                    let both = self.bin(BinOp::And, a, b);
                    self.bx().icmp(ICond::Slt, both, zero)
                } else {
                    self.bx().icmp(ICond::Ult, x, y)
                };
                (r, of)
            }
            _ => {
                let r = self.bin(BinOp::Mul, x, y);
                if t.bits() < 64 {
                    // Exact in 64 bits: overflow if the result does not
                    // survive a round trip through the narrow type.
                    let (wx, wy) = (self.int_resize(x, Type::I64, signed), self.int_resize(y, Type::I64, signed));
                    let wide = self.bin(BinOp::Mul, wx, wy);
                    let back = self.int_resize(r, Type::I64, signed);
                    let of = self.bx().icmp(ICond::Ne, wide, back);
                    return (r, of);
                }
                // 64 bits: check by division, avoiding the traps of `0` and
                // of `MIN / -1`.
                let one = self.iconst(t, 1);
                let x_zero = self.bx().icmp(ICond::Eq, x, zero);
                if signed {
                    let m1 = self.iconst(t, -1);
                    let x_m1 = self.bx().icmp(ICond::Eq, x, m1);
                    let special = self.bin(BinOp::Or, x_zero, x_m1);
                    let safe = self.bx().select(special, one, x);
                    let q = self.bin(BinOp::SDiv, r, safe);
                    let general = self.bx().icmp(ICond::Ne, q, y);
                    let min = self.iconst(t, i64::MIN);
                    let y_min = self.bx().icmp(ICond::Eq, y, min);
                    let f = self.iconst(Type::I8, 0);
                    let a = self.bx().select(x_m1, y_min, general);
                    let of = self.bx().select(x_zero, f, a);
                    (r, of)
                } else {
                    let safe = self.bx().select(x_zero, one, x);
                    let q = self.bin(BinOp::UDiv, r, safe);
                    let general = self.bx().icmp(ICond::Ne, q, y);
                    let f = self.iconst(Type::I8, 0);
                    let of = self.bx().select(x_zero, f, general);
                    (r, of)
                }
            }
        }
    }

    /// Runs `body` for the then-branch of a condition; joins after.
    pub fn if_then(&mut self, cond: Value, body: impl FnOnce(&mut Self)) {
        let (then, join) = (self.new_block(), self.new_block());
        self.br(cond, then, join);
        self.switch_to(then);
        body(self);
        self.jump(join);
        self.switch_to(join);
    }
}

pub fn icond(op: MirBin, signed: bool) -> ICond {
    match (op, signed) {
        (MirBin::Eq, _) => ICond::Eq,
        (MirBin::Ne, _) => ICond::Ne,
        (MirBin::Lt, true) => ICond::Slt,
        (MirBin::Lt, false) => ICond::Ult,
        (MirBin::Le, true) => ICond::Sle,
        (MirBin::Le, false) => ICond::Ule,
        (MirBin::Gt, true) => ICond::Sgt,
        (MirBin::Gt, false) => ICond::Ugt,
        (MirBin::Ge, true) => ICond::Sge,
        (MirBin::Ge, false) => ICond::Uge,
        _ => ICond::Eq,
    }
}
