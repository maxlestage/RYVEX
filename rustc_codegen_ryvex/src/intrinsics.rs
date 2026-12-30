//! Intrinsics: the functions the compiler implements itself. Those not
//! handled here are called through their fallback body when they have one
//! (rustc then compiles that body like any function).

use rustc_abi::Align;
use rustc_attr_ir::LangItem;
use rustc_middle::mir::{self, SourceInfo};
use rustc_middle::ty::layout::{TyAndLayout, ValidityRequirement};
use rustc_middle::ty::{self, Instance};
use rustc_span::Spanned;
use ryvex_ir::asm::{Asm, AsmClass, AsmOperand, AsmPlace};
use ryvex_ir::{BinOp, CastOp, ICond, Inst, Type, Value};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// Writes the result of an intrinsic call into `dest`. `false`: not
    /// handled here, call its fallback body.
    pub fn codegen_intrinsic(
        &mut self,
        instance: Instance<'tcx>,
        args: &[Spanned<mir::Operand<'tcx>>],
        dest: PlaceRef<'tcx>,
        source_info: SourceInfo,
    ) -> bool {
        let tcx = self.tcx;
        let def = tcx.intrinsic(instance.def_id()).expect("an intrinsic");
        let ty::Intrinsic::Rustc(sym) = def.name else {
            self.unsupported(&format!("the backend intrinsic {}", def.name));
            return true;
        };
        let name = sym.as_str();
        let gargs = instance.args;

        // Values rustc's interpreter computes.
        if matches!(
            name,
            "size_of" | "align_of" | "needs_drop" | "type_name" | "type_id" | "variant_count" | "pref_align_of"
        ) {
            match tcx.const_eval_instance(self.cx.typing_env(), instance, source_info.span) {
                Ok(val) => {
                    let op = self.const_value(val, dest.layout);
                    self.store_to(op, dest);
                }
                Err(_) => self.unsupported(&format!("the intrinsic {name} on these types")),
            }
            return true;
        }
        if let Some(req) = ValidityRequirement::from_rustc_intrinsic(sym) {
            let ty = gargs.type_at(0);
            let valid = tcx.check_validity_requirement((req, self.cx.typing_env().as_query_input(ty))).unwrap_or(false);
            if !valid {
                let msg = format!("attempted to instantiate invalid value of type `{ty}`");
                let s = self.str_constant(&msg);
                self.call_lang_item(LangItem::PanicNounwind, vec![s], None, None);
            }
            return true;
        }

        let ops: Vec<OpRef<'tcx>> = args.iter().map(|a| self.codegen_operand(&a.node)).collect();
        let result = |fx: &mut Self, v: Value| {
            let op = OpRef { val: OpVal::Imm(v), layout: dest.layout };
            fx.store_to(op, dest);
        };
        if let Some(r) = self.on_scalars(name, &ops, dest.layout) {
            self.store_to(r, dest);
            return true;
        }
        match name {
            "abort" | "abort_immediate" | "breakpoint" => self.trap(),
            "unreachable" => self.unreachable(),
            "caller_location" => {
                let v = self.caller_location_value(source_info);
                result(self, v);
            }
            "likely" | "unlikely" => self.store_to(ops[0], dest),
            // Nothing is known of what is read back: a statement of assembly
            // that has the address may have changed it.
            "black_box" => {
                self.store_to(ops[0], dest);
                let address = AsmOperand::In { value: dest.ptr, place: AsmPlace::Class(AsmClass::Int) };
                let hidden = Asm {
                    template: String::new(),
                    intel: false,
                    volatile: true,
                    memory: true,
                    anywhere: false,
                    operands: vec![address],
                    clobbers: vec![],
                };
                self.push(Inst::Asm(Box::new(hidden)), None);
            }
            "cold_path" | "assume" | "forget" => {}
            "ub_checks" => {
                let v = self.iconst(Type::I8, tcx.sess.ub_checks() as i64);
                result(self, v);
            }
            "overflow_checks" => {
                let v = self.iconst(Type::I8, tcx.sess.overflow_checks() as i64);
                result(self, v);
            }
            "contract_checks" => {
                let v = self.iconst(Type::I8, tcx.sess.contract_checks() as i64);
                result(self, v);
            }
            "copy" | "copy_nonoverlapping" | "volatile_copy_memory" | "volatile_copy_nonoverlapping_memory" => {
                // copy(src, dst, count); the volatile ones take (dst, src, count).
                let (src, dst) = if name.starts_with("volatile") { (ops[1], ops[0]) } else { (ops[0], ops[1]) };
                let bytes = self.byte_count(gargs.type_at(0), ops[2]);
                let (src, dst) = (self.imm(src), self.imm(dst));
                self.memcpy_dyn(dst, src, bytes, !name.contains("nonoverlapping"));
            }
            "write_bytes" | "volatile_set_memory" => {
                let bytes = self.byte_count(gargs.type_at(0), ops[2]);
                let dst = self.imm(ops[0]);
                let val = self.imm(ops[1]);
                self.memset_dyn(dst, val, bytes);
            }
            "volatile_load" | "unaligned_volatile_load" => {
                let p = self.imm(ops[0]);
                let align = if name == "volatile_load" { dest.layout.align } else { Align::ONE };
                let op = self.load_volatile(PlaceRef::aligned(p, dest.layout, align));
                self.store_to(op, dest);
            }
            "volatile_store" | "unaligned_volatile_store" | "nontemporal_store" => {
                let p = self.imm(ops[0]);
                let align = if name == "unaligned_volatile_store" { Align::ONE } else { ops[1].layout.align };
                self.store_volatile(ops[1], p, align);
            }
            "exact_div" | "unchecked_div" | "unchecked_rem" => {
                let op = if name == "unchecked_rem" { mir::BinOp::Rem } else { mir::BinOp::Div };
                let r = self.codegen_binop(op, ops[0], ops[1], dest.layout);
                self.store_to(r, dest);
            }
            "ptr_offset_from" | "ptr_offset_from_unsigned" => {
                let size = self.layout(gargs.type_at(0)).size.bytes().max(1);
                let a = self.imm(ops[0]);
                let b = self.imm(ops[1]);
                let a = self.bitcast(a, Type::I64);
                let b = self.bitcast(b, Type::I64);
                let d = self.bin(BinOp::Sub, a, b);
                let s = self.iconst(Type::I64, size as i64);
                let op = if name == "ptr_offset_from" { BinOp::SDiv } else { BinOp::UDiv };
                let r = self.bin(op, d, s);
                result(self, r);
            }
            "arith_offset" => {
                let size = self.layout(gargs.type_at(0)).size.bytes();
                let p = self.imm(ops[0]);
                let n = self.imm(ops[1]);
                let n = self.int_resize(n, Type::I64, true);
                let s = self.iconst(Type::I64, size as i64);
                let off = self.bin(BinOp::Mul, n, s);
                let r = self.ptr_add(p, off);
                result(self, r);
            }
            "ptr_mask" => {
                let p = self.imm(ops[0]);
                let m = self.imm(ops[1]);
                let p = self.bitcast(p, Type::I64);
                let m = self.int_resize(m, Type::I64, false);
                let r = self.bin(BinOp::And, p, m);
                let r = self.bitcast(r, Type::Ptr);
                result(self, r);
            }
            "raw_eq" => {
                let size = self.layout(gargs.type_at(0)).size.bytes();
                let a = self.imm(ops[0]);
                let b = self.imm(ops[1]);
                let n = self.iconst(Type::I64, size as i64);
                let c = self.call("memcmp", vec![a, b, n], Some(Type::I32));
                let zero = self.iconst(Type::I32, 0);
                let r = self.bx().icmp(ICond::Eq, c, zero);
                result(self, r);
            }
            "compare_bytes" => {
                let a = self.imm(ops[0]);
                let b = self.imm(ops[1]);
                let n = self.imm(ops[2]);
                let n = self.int_resize(n, Type::I64, false);
                let r = self.call("memcmp", vec![a, b, n], Some(Type::I32));
                result(self, r);
            }
            "size_of_val" | "align_of_val" => {
                let layout = self.layout(gargs.type_at(0));
                let meta = match ops[0].val {
                    OpVal::Pair(_, m) => Some(m),
                    _ => None,
                };
                let (size, align) = self.size_and_align_of(layout, meta);
                result(self, if name == "size_of_val" { size } else { align });
            }
            "vtable_size" | "vtable_align" => {
                let vt = self.imm(ops[0]);
                let off = if name == "vtable_size" { 8 } else { 16 };
                let r = self.load(Type::I64, vt, off);
                result(self, r);
            }
            "float_to_int_unchecked" => {
                let x = self.imm(ops[0]);
                let Repr::Scalar(t) = repr(dest.layout) else {
                    match self.wide_float_cast(mir::CastKind::FloatToInt, ops[0], dest.layout) {
                        Some(r) => self.store_to(r, dest),
                        None => self.unsupported("float_to_int_unchecked of these types"),
                    }
                    return true;
                };
                let c = if dest.layout.ty.is_signed() { CastOp::FToSI } else { CastOp::FToUI };
                let r = self.cast(c, x, t);
                result(self, r);
            }
            "fadd_fast" | "fadd_algebraic" | "fsub_fast" | "fsub_algebraic" | "fmul_fast" | "fmul_algebraic"
            | "fdiv_fast" | "fdiv_algebraic" | "frem_fast" | "frem_algebraic" => {
                let op = match &name[..4] {
                    "fadd" => mir::BinOp::Add,
                    "fsub" => mir::BinOp::Sub,
                    "fmul" => mir::BinOp::Mul,
                    "fdiv" => mir::BinOp::Div,
                    _ => mir::BinOp::Rem,
                };
                let r = self.codegen_binop(op, ops[0], ops[1], dest.layout);
                self.store_to(r, dest);
            }
            "catch_unwind" => self.codegen_catch_unwind(&ops, dest),
            n if n.starts_with("atomic_") => self.codegen_atomic(n, gargs, &ops, dest),
            n if n.starts_with("simd_") && self.codegen_simd(n, &ops, dest) => {}
            _ => {
                if def.must_be_overridden {
                    self.unsupported(&format!("the intrinsic {name}"));
                    return true;
                }
                return false;
            }
        }
        true
    }

    /// The intrinsics that compute an integer or a float from others: the
    /// result, whose layout is `to`. `None` if `name` is no such one. Those
    /// on vectors are made of them, lane by lane (see `simd`).
    pub fn on_scalars(&mut self, name: &str, ops: &[OpRef<'tcx>], to: TyAndLayout<'tcx>) -> Option<OpRef<'tcx>> {
        let imm = |v: Value| Some(OpRef { val: OpVal::Imm(v), layout: to });
        match name {
            "ctpop" | "ctlz" | "ctlz_nonzero" | "cttz" | "cttz_nonzero" | "bswap" | "bitreverse" => {
                if repr(ops[0].layout) == Repr::Mem {
                    return Some(self.wide_bit_intrinsic(name, ops[0], to));
                }
                let x = self.imm(ops[0]);
                let r = self.bit_intrinsic(name, x);
                imm(match repr(to) {
                    Repr::Scalar(t) => self.int_resize(r, t, false),
                    _ => r,
                })
            }
            "rotate_left" | "rotate_right" => {
                if repr(ops[0].layout) == Repr::Mem {
                    let s = self.imm(ops[1]);
                    return Some(self.wide_rotate(name == "rotate_left", ops[0], s, to));
                }
                let x = self.imm(ops[0]);
                let t = self.ty(x);
                let s = self.imm(ops[1]);
                let s = self.int_resize(s, t, false);
                let mask = self.iconst(t, t.bits() as i64 - 1);
                let s = self.bin(BinOp::And, s, mask);
                let bits = self.iconst(t, t.bits() as i64);
                let back = self.bin(BinOp::Sub, bits, s);
                let back = self.bin(BinOp::And, back, mask);
                let (first, second) =
                    if name == "rotate_left" { (BinOp::Shl, BinOp::LShr) } else { (BinOp::LShr, BinOp::Shl) };
                let a = self.bin(first, x, s);
                let b = self.bin(second, x, back);
                imm(self.bin(BinOp::Or, a, b))
            }
            "saturating_add" | "saturating_sub" => {
                let op =
                    if name == "saturating_add" { mir::BinOp::AddWithOverflow } else { mir::BinOp::SubWithOverflow };
                if repr(ops[0].layout) == Repr::Mem {
                    return Some(self.wide_saturating(op, ops[0], ops[1], to));
                }
                let signed = ops[0].layout.ty.is_signed();
                let x = self.imm(ops[0]);
                let y = self.imm(ops[1]);
                let t = self.ty(x);
                let (r, of) = self.overflowing(op, x, y, signed);
                let sat = if signed {
                    let zero = self.iconst(t, 0);
                    let neg = self.bx().icmp(ICond::Slt, x, zero);
                    let min = self.iconst(t, 1i64 << (t.bits() - 1));
                    let max = self.iconst(t, (1i64 << (t.bits() - 1)).wrapping_sub(1));
                    self.bx().select(neg, min, max)
                } else if name == "saturating_add" {
                    self.iconst(t, -1)
                } else {
                    self.iconst(t, 0)
                };
                imm(self.bx().select(of, sat, r))
            }
            // The square root of IEEE 754, correctly rounded: an instruction
            // of every target (`fsqrt`), where a call of the C library would
            // make the values of floats live across it go to memory.
            "sqrt" if matches!(repr(to), Repr::Scalar(t) if t.is_float()) => {
                let x = self.imm(ops[0]);
                imm(self.bx().unary(ryvex_ir::UnOp::FSqrt, x))
            }
            // `mul_add`, rounded once: the fused multiplication-addition of
            // the IR (`vfmadd231sd` with FMA, `fmadd`..., a call of `fma`
            // elsewhere); `mul_add_relaxed`, fused where the target has the
            // instruction, as LLVM computes `llvm.fmuladd`.
            "fma" | "fmuladd" if matches!(repr(to), Repr::Scalar(Type::F32 | Type::F64)) => {
                let op = if name == "fma" { ryvex_ir::FmaOp::Fused } else { ryvex_ir::FmaOp::MulAdd };
                let (a, b, c) = (self.imm(ops[0]), self.imm(ops[1]), self.imm(ops[2]));
                imm(self.bx().fma(op, a, b, c))
            }
            "sqrt" | "floor" | "ceil" | "trunc" | "round" | "round_ties_even" | "sin" | "cos" | "exp" | "exp2"
            | "log" | "log10" | "log2" | "powf" | "fma" | "powi" => {
                let Repr::Scalar(t) = repr(to) else {
                    self.unsupported(&format!("{name} on `{}`", to.ty));
                    return Some(OpRef::zst(to));
                };
                let base = match name {
                    "round_ties_even" => "rint",
                    "powf" => "pow",
                    "powi" if t == Type::F32 => "__powisf2",
                    "powi" => "__powidf2",
                    n => n,
                };
                let callee = if t == Type::F32 && name != "powi" { format!("{base}f") } else { base.to_string() };
                let vals: Vec<Value> = ops.iter().map(|&o| self.imm(o)).collect();
                imm(self.call(&callee, vals, Some(t)))
            }
            _ => None,
        }
    }

    /// Calls of `extern "unadjusted"` LLVM intrinsics (from `core::arch`).
    pub fn codegen_llvm_intrinsic(
        &mut self,
        instance: Instance<'tcx>,
        args: &[Spanned<mir::Operand<'tcx>>],
        dest: PlaceRef<'tcx>,
    ) {
        let name = self.tcx.codegen_fn_attrs(instance.def_id()).symbol_name.map(|s| s.to_string());
        match name.as_deref() {
            // Hints of a loop that waits: nothing to do.
            Some("llvm.x86.sse2.pause" | "llvm.aarch64.isb" | "llvm.loongarch.ibar") => {}
            Some("llvm.aarch64.dmb" | "llvm.aarch64.dsb" | "llvm.loongarch.dbar") => self.atomic_fence(),
            // What the hash tables of the standard library of LoongArch
            // take from LSX beyond the `simd_*` intrinsics.
            Some(n @ ("llvm.loongarch.lsx.vmskltz.b" | "llvm.loongarch.lsx.vmskgez.b")) => {
                let a = self.codegen_operand(&args[0].node);
                self.sign_mask(a, n.ends_with("gez.b"), dest);
            }
            other => {
                let what = format!("the LLVM intrinsic {}", other.unwrap_or("?"));
                self.unsupported(&what);
            }
        }
    }

    /// `count * size_of::<T>()`, in an `i64`.
    fn byte_count(&mut self, ty: ty::Ty<'tcx>, count: OpRef<'tcx>) -> Value {
        let size = self.layout(ty).size.bytes();
        let n = self.imm(count);
        let n = self.int_resize(n, Type::I64, false);
        let s = self.iconst(Type::I64, size as i64);
        self.bin(BinOp::Mul, n, s)
    }

    /// A `&'static str` constant.
    pub fn str_constant(&mut self, s: &str) -> OpRef<'tcx> {
        let name = self.cx.bytes_data(s.as_bytes().to_vec(), 1);
        let p = self.bx().addr(name);
        let len = self.iconst(Type::I64, s.len() as i64);
        let ty = ty::Ty::new_static_str(self.tcx);
        OpRef { val: OpVal::Pair(p, len), layout: self.layout(ty) }
    }

    /// Size and alignment of a value whose layout may be unsized.
    pub fn size_and_align_of(&mut self, layout: TyAndLayout<'tcx>, meta: Option<Value>) -> (Value, Value) {
        if layout.is_sized() {
            let s = self.iconst(Type::I64, layout.size.bytes() as i64);
            let a = self.iconst(Type::I64, layout.align.bytes() as i64);
            return (s, a);
        }
        let meta = meta.expect("an unsized value has metadata");
        match layout.ty.kind() {
            ty::Dynamic(..) => {
                let s = self.load(Type::I64, meta, 8);
                let a = self.load(Type::I64, meta, 16);
                (s, a)
            }
            ty::Slice(_) | ty::Str => {
                let elem = layout.field(&*self.cx, 0);
                let es = self.iconst(Type::I64, elem.size.bytes() as i64);
                let s = self.bin(BinOp::Mul, meta, es);
                let a = self.iconst(Type::I64, elem.align.bytes() as i64);
                (s, a)
            }
            _ => {
                // A struct ending with an unsized field.
                let last = layout.fields.count() - 1;
                let offset = layout.fields.offset(last).bytes();
                let field = layout.field(&*self.cx, last);
                let (fs, fa) = self.size_and_align_of(field, Some(meta));
                let sa = self.iconst(Type::I64, layout.align.bytes() as i64);
                let bigger = self.bx().icmp(ICond::Ugt, fa, sa);
                let align = self.bx().select(bigger, fa, sa);
                let off = self.iconst(Type::I64, offset as i64);
                let unrounded = self.bin(BinOp::Add, off, fs);
                let one = self.iconst(Type::I64, 1);
                let mask = self.bin(BinOp::Sub, align, one);
                let sum = self.bin(BinOp::Add, unrounded, mask);
                let inv = self.bx().unary(ryvex_ir::UnOp::Not, mask);
                let size = self.bin(BinOp::And, sum, inv);
                (size, align)
            }
        }
    }

    /// ctpop, ctlz, cttz, bswap, bitreverse on an integer, in the word of 32
    /// or 64 bits that holds it, whose instructions the processors have.
    pub fn bit_intrinsic(&mut self, name: &str, x: Value) -> Value {
        use ryvex_ir::UnOp;
        let t = self.ty(x);
        let bits = t.bits() as i64;
        let word = if bits > 32 { Type::I64 } else { Type::I32 };
        let above = word.bits() as i64 - bits;
        let w = self.int_resize(x, word, false);
        match name {
            "ctpop" => {
                let w = self.int_resize(w, Type::I64, false);
                self.popcount64(w)
            }
            "cttz" | "cttz_nonzero" => {
                // A bit above the integer stops the count.
                let w = if above == 0 {
                    w
                } else {
                    let end = self.iconst(word, 1 << bits);
                    self.bin(BinOp::Or, w, end)
                };
                self.bx().unary(UnOp::Ctz, w)
            }
            "ctlz" | "ctlz_nonzero" => {
                let n = self.bx().unary(UnOp::Clz, w);
                let above = self.iconst(word, above);
                self.bin(BinOp::Sub, n, above)
            }
            _ => {
                let mut r = self.bx().unary(UnOp::Bswap, w);
                if name == "bitreverse" {
                    // In each byte: its halves, the pairs, the bits.
                    for (by, low) in [(4, 0x0f), (2, 0x33), (1, 0x55)] {
                        let low = self.iconst(word, 0x0101_0101_0101_0101 * low);
                        let k = self.iconst(word, by);
                        let down = self.bin(BinOp::LShr, r, k);
                        let down = self.bin(BinOp::And, down, low);
                        let up = self.bin(BinOp::And, r, low);
                        let up = self.bin(BinOp::Shl, up, k);
                        r = self.bin(BinOp::Or, down, up);
                    }
                }
                // The word has them at its top.
                let above = self.iconst(word, above);
                let r = self.bin(BinOp::LShr, r, above);
                self.int_resize(r, t, false)
            }
        }
    }

    fn popcount64(&mut self, x: Value) -> Value {
        let c = |fx: &mut Self, v: u64| fx.iconst(Type::I64, v as i64);
        let one = c(self, 1);
        let m1 = c(self, 0x5555_5555_5555_5555);
        let s = self.bin(BinOp::LShr, x, one);
        let s = self.bin(BinOp::And, s, m1);
        let x = self.bin(BinOp::Sub, x, s);
        let m2 = c(self, 0x3333_3333_3333_3333);
        let two = c(self, 2);
        let a = self.bin(BinOp::And, x, m2);
        let b = self.bin(BinOp::LShr, x, two);
        let b = self.bin(BinOp::And, b, m2);
        let x = self.bin(BinOp::Add, a, b);
        let four = c(self, 4);
        let s = self.bin(BinOp::LShr, x, four);
        let x = self.bin(BinOp::Add, x, s);
        let m4 = c(self, 0x0f0f_0f0f_0f0f_0f0f);
        let x = self.bin(BinOp::And, x, m4);
        let h = c(self, 0x0101_0101_0101_0101);
        let x = self.bin(BinOp::Mul, x, h);
        let k = c(self, 56);
        self.bin(BinOp::LShr, x, k)
    }
}
