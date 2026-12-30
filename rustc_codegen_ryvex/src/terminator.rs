//! Terminators: branches, returns, calls (with the calling convention),
//! drops and checks.

use rustc_abi::{Align, ExternAbi};
use rustc_attr_ir::LangItem;
use rustc_middle::mir::interpret::Scalar;
use rustc_middle::mir::{self, AssertKind, BasicBlock, ConstValue, SourceInfo, TerminatorKind, UnwindAction};
use rustc_middle::ty::{self, Instance, InstanceKind, ShimKind};
use rustc_span::Spanned;
use rustc_span::{DUMMY_SP, Span};
use ryvex_ir::{Inst, Term, Type, Value};

use crate::abi::{ArgPass, Conv, Signature, Slot, passed_type, scratch_size, slots};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

/// Whether inline assembly is only instructions that tell the processor the
/// program waits (`pause`, `yield`, `isb`) or do nothing, between assembler
/// options.
fn is_wait_hint(template: &[rustc_ast::InlineAsmTemplatePiece]) -> bool {
    let mut text = String::new();
    for piece in template {
        match piece {
            rustc_ast::InlineAsmTemplatePiece::String(s) => text.push_str(s),
            rustc_ast::InlineAsmTemplatePiece::Placeholder { .. } => return false,
        }
    }
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(".option"));
    lines.all(|l| matches!(l, "pause" | "yield" | "isb" | "nop" | ".insn i 0x0F, 0, x0, x0, 0x010"))
}

/// What a call jumps to.
pub enum Callee {
    Symbol(String),
    Pointer(Value),
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn lower_terminator(&mut self, _bb: BasicBlock, term: &mir::Terminator<'tcx>) {
        match &term.kind {
            TerminatorKind::Goto { target, .. } => {
                let b = self.block(*target);
                self.jump(b);
            }
            TerminatorKind::SwitchInt { discr, targets } => self.lower_switch(discr, targets),
            TerminatorKind::Return => self.lower_return(),
            TerminatorKind::Unreachable | TerminatorKind::CoroutineDrop => self.term(Term::Unreachable),
            TerminatorKind::UnwindResume => self.lower_resume(),
            TerminatorKind::UnwindTerminate(reason) => self.lower_terminate(*reason),
            TerminatorKind::Drop { place, target, unwind, .. } => {
                self.lower_drop(*place, *unwind);
                let b = self.block(*target);
                self.jump(b);
            }
            TerminatorKind::Call { func, args, destination, target, unwind, fn_span, .. } => {
                self.lower_call(func, args, *destination, *target, *unwind, *fn_span, term.source_info);
            }
            TerminatorKind::TailCall { func, args, fn_span } => {
                let ret = mir::Place::return_place();
                // A call into the return place, then a return.
                let after = self.new_block();
                let unwind = UnwindAction::Continue;
                self.lower_call_to(func, args, ret, Some(after), unwind, *fn_span, term.source_info);
                self.switch_to(after);
                self.lower_return();
            }
            TerminatorKind::Assert { cond, expected, msg, target, unwind } => {
                self.lower_assert(cond, *expected, msg, *target, *unwind, term.source_info);
            }
            TerminatorKind::FalseEdge { real_target, .. } | TerminatorKind::FalseUnwind { real_target, .. } => {
                let b = self.block(*real_target);
                self.jump(b);
            }
            TerminatorKind::Yield { .. } => {
                self.unsupported("coroutine yields");
            }
            TerminatorKind::InlineAsm { template, operands, options, targets, .. } => {
                // The hint of a loop that waits (`core::hint::spin_loop` on
                // RISC-V): nothing has to be done for it.
                match targets.first() {
                    Some(&target) if operands.is_empty() && is_wait_hint(template) => {
                        let b = self.block(target);
                        self.jump(b);
                    }
                    _ => {
                        if let Err(why) = self.lower_asm(template, operands, *options, targets) {
                            self.unsupported(&format!("inline assembly ({why})"));
                        }
                    }
                }
            }
        }
    }

    fn lower_switch(&mut self, discr: &mir::Operand<'tcx>, targets: &mir::SwitchTargets) {
        // A discriminant known now (a constant, a runtime check): one way.
        let known = match discr {
            mir::Operand::Constant(c) => match c.const_.eval(self.tcx, self.cx.typing_env(), c.span) {
                Ok(ConstValue::Scalar(Scalar::Int(i))) => Some(i.to_bits_unchecked()),
                _ => None,
            },
            mir::Operand::RuntimeChecks(k) => Some(k.value(self.tcx.sess) as u128),
            _ => None,
        };
        if let Some(v) = known {
            let b = self.block(targets.target_for_value(v));
            self.jump(b);
            return;
        }
        let op = self.codegen_operand(discr);
        let v = if let OpVal::Mem(..) = op.val {
            // A 128-bit discriminant: one comparison per case.
            let x = self.wide_halves(op);
            for (value, bb) in targets.iter() {
                let lo = self.iconst(Type::I64, value as u64 as i64);
                let hi = self.iconst(Type::I64, (value >> 64) as u64 as i64);
                let eq = self.wide_compare(ryvex_ir::ICond::Eq, x, (lo, hi));
                let target = self.block(bb);
                let next = self.new_block();
                self.br(eq, target, next);
                self.switch_to(next);
            }
            let default = self.block(targets.otherwise());
            self.jump(default);
            return;
        } else {
            let v = self.imm(op);
            self.bitcast_int(v)
        };
        let cases: Vec<(u64, BasicBlock)> = targets.iter().map(|(x, bb)| (x as u64, bb)).collect();
        let cases: Vec<(u64, ryvex_ir::Block)> = cases.into_iter().map(|(x, bb)| (x, self.block(bb))).collect();
        let default = self.block(targets.otherwise());
        if cases.len() == 1 && self.ty(v) == Type::I8 && cases[0].0 == 0 {
            // `if` on a boolean.
            let (zero_target, other) = (cases[0].1, default);
            self.term(Term::Br(v, other, zero_target));
            return;
        }
        self.term(Term::Switch(v, cases, default));
    }

    fn lower_return(&mut self) {
        let place = self.locals[mir::RETURN_PLACE];
        match self.sig.ret.clone() {
            ArgPass::Parts { parts, conv, .. } => {
                let vals: Vec<Value> = parts
                    .iter()
                    .map(|&(t, off)| {
                        let v = self.load(t, place.ptr, off as i64);
                        self.passed_value(v, conv)
                    })
                    .collect();
                for (n, &v) in vals.iter().enumerate().skip(1) {
                    self.push(Inst::RetExtra(n as u32, v), None);
                }
                self.term(Term::Ret(Some(vals[0])));
            }
            ArgPass::Indirect if self.sig.returns_pointer => self.term(Term::Ret(Some(place.ptr))),
            _ => self.term(Term::Ret(None)),
        }
    }

    // --- Calls -------------------------------------------------------------------

    fn lower_call(
        &mut self,
        func: &mir::Operand<'tcx>,
        args: &[Spanned<mir::Operand<'tcx>>],
        destination: mir::Place<'tcx>,
        target: Option<BasicBlock>,
        unwind: UnwindAction,
        fn_span: Span,
        source_info: SourceInfo,
    ) {
        let target = target.map(|t| self.block(t));
        self.lower_call_to(func, args, destination, target, unwind, fn_span, source_info);
    }

    fn lower_call_to(
        &mut self,
        func: &mir::Operand<'tcx>,
        args: &[Spanned<mir::Operand<'tcx>>],
        destination: mir::Place<'tcx>,
        target: Option<ryvex_ir::Block>,
        unwind: UnwindAction,
        fn_span: Span,
        source_info: SourceInfo,
    ) {
        let tcx = self.tcx;
        // The place of a call, for `#[track_caller]`, is the span of the
        // function called (`.unwrap()` in `x.unwrap()`).
        let source_info = SourceInfo { span: fn_span, ..source_info };
        let callee = self.codegen_operand(func);
        let callee_ty = callee.layout.ty;
        let mut virtual_index = None;
        let (instance, mut target_fn) = match *callee_ty.kind() {
            ty::FnDef(def_id, generic_args) => {
                let generic_args = generic_args.no_bound_vars().expect("monomorphic");
                let instance = Instance::expect_resolve(tcx, self.cx.typing_env(), def_id, generic_args, fn_span);
                match instance.def {
                    InstanceKind::Shim(ShimKind::DropGlue(_, None)) => {
                        self.finish_call(target);
                        return;
                    }
                    InstanceKind::Intrinsic(_) => {
                        let dest = self.codegen_place(destination);
                        if self.codegen_intrinsic(instance, args, dest, source_info) {
                            self.finish_call(target);
                            return;
                        }
                        // The fallback body of the intrinsic.
                        let fallback = Instance::new_raw(instance.def_id(), instance.args);
                        (Some(fallback), Some(Callee::Symbol(self.cx.symbol(fallback))))
                    }
                    InstanceKind::LlvmIntrinsic(_) => {
                        let dest = self.codegen_place(destination);
                        self.codegen_llvm_intrinsic(instance, args, dest);
                        self.finish_call(target);
                        return;
                    }
                    InstanceKind::Virtual(_, idx) => {
                        virtual_index = Some(idx);
                        (Some(instance), None)
                    }
                    _ => (Some(instance), Some(Callee::Symbol(self.cx.symbol(instance)))),
                }
            }
            ty::FnPtr(..) => {
                let p = self.imm(callee);
                (None, Some(Callee::Pointer(p)))
            }
            _ => {
                self.unsupported(&format!("calling a `{callee_ty}`"));
                return;
            }
        };

        let sig = callee_ty.fn_sig(tcx);
        let fixed = sig.inputs().skip_binder().len();
        let extra_args =
            tcx.mk_type_list_from_iter(args[fixed.min(args.len())..].iter().map(|a| a.node.ty(self.mir, tcx)));
        let fn_abi = match instance {
            Some(i) => self.cx.fn_abi_of_instance(i, extra_args),
            None => self.cx.fn_abi_of_fn_ptr(sig, extra_args),
        };
        let csig = Signature::new(fn_abi, tcx);
        if let Some(what) = csig.unsupported() {
            let what = what.to_string();
            self.unsupported(&what);
            return;
        }

        let dest = self.codegen_place(destination);
        let mut ir_args = vec![];
        if matches!(csig.ret, ArgPass::Indirect) {
            ir_args.push(dest.ptr);
        }
        let (first, untuple) = if sig.abi() == ExternAbi::RustCall && !args.is_empty() {
            (&args[..args.len() - 1], args.last())
        } else {
            (args, None)
        };
        let mut abi_index = 0;
        for (i, arg) in first.iter().enumerate() {
            let op = self.codegen_operand(&arg.node);
            if i == 0
                && let Some(idx) = virtual_index
            {
                // `self` of a trait object: the data pointer, and the method
                // from the vtable.
                let (data, vtable) = self.pair(op);
                let f = self.load(Type::Ptr, vtable, 8 * idx as i64);
                target_fn = Some(Callee::Pointer(f));
                ir_args.push(data);
                abi_index += 1;
                continue;
            }
            let is_move = matches!(arg.node, mir::Operand::Move(_));
            let pass = csig.args[abi_index].clone();
            abi_index += 1;
            self.push_arg(op, &pass, is_move, &mut ir_args);
        }
        if let Some(tuple) = untuple {
            let op = self.codegen_operand(&tuple.node);
            let ty::Tuple(fields) = op.layout.ty.kind() else {
                self.unsupported("a rust-call argument that is not a tuple");
                return;
            };
            for j in 0..fields.len() {
                let f = self.extract_field(op, j);
                let pass = csig.args[abi_index].clone();
                abi_index += 1;
                self.push_arg(f, &pass, false, &mut ir_args);
            }
        }
        if instance.is_some_and(|i| i.def.requires_caller_location(tcx)) {
            let loc = self.caller_location_value(source_info);
            ir_args.push(loc);
        }
        let callee = target_fn.expect("a callee");
        let landing = self.unwind_block(unwind, fn_abi.can_unwind);
        if let Callee::Symbol(s) = &callee
            && !fn_abi.can_unwind
        {
            self.cx.nounwind.insert(s.clone());
        }
        self.emit_call(callee, ir_args, &csig, dest, landing);
        self.finish_call(target);
    }

    /// Jumps to the block after a call, or traps after one that does not
    /// return.
    fn finish_call(&mut self, target: Option<ryvex_ir::Block>) {
        match target {
            Some(b) => self.jump(b),
            None => self.unreachable(),
        }
    }

    /// The call instruction, and the result written to `dest`. With a
    /// landing block, the call may unwind to it: the result is written where
    /// the call has returned.
    pub fn emit_call(
        &mut self,
        callee: Callee,
        args: Vec<Value>,
        csig: &Signature,
        dest: PlaceRef<'tcx>,
        landing: Option<ryvex_ir::Block>,
    ) {
        let ret = csig.ret_type;
        let args = csig.ordered(args);
        let call = match callee {
            callee if csig.conv != ryvex_ir::Conv::C => {
                let callee = match callee {
                    Callee::Symbol(s) => ryvex_ir::Callee::Symbol(s),
                    Callee::Pointer(p) => ryvex_ir::Callee::Value(p),
                };
                self.push(Inst::CallAs(csig.conv, callee, args, csig.sret), ret)
            }
            Callee::Symbol(s) => {
                *self.cx.fixed.entry(s.clone()).or_insert(true) &= !csig.variadic;
                self.push(Inst::Call(s, args, csig.sret), ret)
            }
            Callee::Pointer(p) => self.push(Inst::CallInd(p, args, csig.sret), ret),
        };
        let mut results = vec![call];
        for (n, &t) in csig.extra_rets.iter().enumerate() {
            results.push(self.push(Inst::Result(call, n as u32 + 1), Some(t)));
        }
        self.invoke(landing);
        if let ArgPass::Parts { parts, cast, conv, .. } = &csig.ret {
            if conv.widens() {
                // The results came extended to the whole register.
                for (r, &(t, _)) in results.iter_mut().zip(parts) {
                    *r = self.int_resize(*r, t, false);
                }
            }
            let size = dest.layout.size.bytes();
            if *cast && size < scratch_size(0, parts) {
                let tmp = self.alloca(scratch_size(size, parts), 8);
                for (&(_, off), &v) in parts.iter().zip(&results) {
                    self.store(v, tmp, off as i64);
                }
                self.memcpy_aligned(dest.ptr, dest.align, tmp, Align::EIGHT, size);
            } else {
                for (&(_, off), &v) in parts.iter().zip(&results) {
                    self.store_aligned(v, dest.ptr, off as i64, dest.align);
                }
            }
        }
    }

    /// Adds the RYVEX arguments of one Rust argument.
    pub fn push_arg(&mut self, op: OpRef<'tcx>, pass: &ArgPass, is_move: bool, out: &mut Vec<Value>) {
        match pass {
            ArgPass::Ignore | ArgPass::Unsupported(_) => {}
            ArgPass::Parts { parts, cast, pad, conv } => {
                let vals: Vec<Value> = match (op.val, parts.len()) {
                    (OpVal::Imm(v), 1) if !cast => vec![self.convert_scalar(v, parts[0].0)],
                    (OpVal::Pair(a, b), 2) if !cast => {
                        vec![self.convert_scalar(a, parts[0].0), self.convert_scalar(b, parts[1].0)]
                    }
                    (OpVal::Mem(p, align), _) if !cast => {
                        parts.iter().map(|&(t, off)| self.load_aligned(t, p, off as i64, align)).collect()
                    }
                    _ => {
                        // Through a scratch area large enough for every register.
                        let tmp = self.alloca(scratch_size(op.layout.size.bytes(), parts), 16);
                        self.store_operand(op, tmp);
                        parts.iter().map(|&(t, off)| self.load(t, tmp, off as i64)).collect()
                    }
                };
                for slot in slots(parts, pad) {
                    let v = match slot {
                        Slot::Part(i) => self.passed_value(vals[i], *conv),
                        // Registers or stack the convention leaves unused.
                        Slot::Pad(j) => self.undef(pad[j].1),
                    };
                    out.push(v);
                }
            }
            ArgPass::Indirect => {
                // The callee takes the value aligned as its layout wants: a
                // field of a packed structure goes through a copy.
                let p = match op.val {
                    OpVal::Mem(p, align) if is_move && align >= op.layout.align => p,
                    _ => self.spill_copy(op),
                };
                out.push(p);
            }
        }
    }

    /// A part of an argument or of a result as the signature passes it.
    fn passed_value(&mut self, v: Value, conv: Conv) -> Value {
        let t = self.ty(v);
        match conv {
            Conv::None => v,
            Conv::Sext | Conv::Zext if passed_type(t, conv) == t => v,
            Conv::Sext => self.int_resize(v, Type::I64, true),
            Conv::Zext => self.int_resize(v, Type::I64, false),
            Conv::FloatBits => self.bitcast(v, passed_type(t, conv)),
        }
    }

    /// The `&'static Location` of the source of a call, or the one this
    /// function received if it is `#[track_caller]`.
    pub fn caller_location_value(&mut self, source_info: SourceInfo) -> Value {
        let mir = self.mir;
        let tcx = self.tcx;
        let found: Result<Value, Span> = mir.caller_location_span(source_info, self.caller_location.map(Ok), tcx, Err);
        match found {
            Ok(v) => v,
            Err(span) => {
                let val = tcx.span_as_caller_location(span);
                let layout = self.layout(tcx.caller_location_ty());
                let op = self.const_value(val, layout);
                self.imm(op)
            }
        }
    }

    /// Calls a function of the language (a panic entry point) with these
    /// arguments; it does not return. `unwind`: what happens if it unwinds.
    pub fn call_lang_item(
        &mut self,
        item: LangItem,
        args: Vec<OpRef<'tcx>>,
        location: Option<Value>,
        unwind: Option<UnwindAction>,
    ) {
        let tcx = self.tcx;
        let def_id = tcx.require_lang_item(item, DUMMY_SP);
        let instance = Instance::mono(tcx, def_id);
        let fn_abi = self.cx.fn_abi_of_instance(instance, ty::List::empty());
        let csig = Signature::new(fn_abi, tcx);
        let mut ir_args = vec![];
        for (op, pass) in args.into_iter().zip(csig.args.clone()) {
            self.push_arg(op, &pass, false, &mut ir_args);
        }
        if let Some(loc) = location {
            ir_args.push(loc);
        }
        let sym = self.cx.symbol(instance);
        let dummy = self.alloca(16, 16);
        let dest = PlaceRef::new(dummy, fn_abi.ret.layout);
        let landing = unwind.and_then(|u| self.unwind_block(u, fn_abi.can_unwind));
        self.emit_call(Callee::Symbol(sym), ir_args, &csig, dest, landing);
        self.unreachable();
    }

    // --- Drops and checks ----------------------------------------------------------

    fn lower_drop(&mut self, place: mir::Place<'tcx>, unwind: UnwindAction) {
        let tcx = self.tcx;
        let ty = place.ty(self.mir, tcx).ty;
        let drop_fn = Instance::resolve_drop_glue(tcx, ty);
        if let InstanceKind::Shim(ShimKind::DropGlue(_, None)) = drop_fn.def {
            return;
        }
        let p = self.codegen_place(place);
        match ty.kind() {
            ty::Dynamic(..) => {
                // Entry 0 of the vtable; null when there is nothing to drop.
                let vtable = p.meta.expect("a trait object has a vtable");
                let f = self.load(Type::Ptr, vtable, 0);
                let null = self.iconst(Type::Ptr, 0);
                let some = self.bx().icmp(ryvex_ir::ICond::Ne, f, null);
                let ptr = p.ptr;
                let landing = self.unwind_block(unwind, true);
                self.if_then(some, |fx| {
                    fx.push(Inst::CallInd(f, vec![ptr], false), None);
                    fx.invoke(landing);
                });
            }
            _ => {
                let fn_abi = self.cx.fn_abi_of_instance(drop_fn, ty::List::empty());
                let csig = Signature::new(fn_abi, tcx);
                let mut args = vec![p.ptr];
                if let Some(m) = p.meta {
                    args.push(m);
                }
                if csig.params.len() != args.len() {
                    self.unsupported(&format!("dropping a `{ty}`"));
                    return;
                }
                let sym = self.cx.symbol(drop_fn);
                let landing = self.unwind_block(unwind, fn_abi.can_unwind);
                self.push(Inst::Call(sym, args, false), None);
                self.invoke(landing);
            }
        }
    }

    fn lower_assert(
        &mut self,
        cond: &mir::Operand<'tcx>,
        expected: bool,
        msg: &mir::AssertMessage<'tcx>,
        target: BasicBlock,
        unwind: UnwindAction,
        source_info: SourceInfo,
    ) {
        let ok = self.block(target);
        // The functions of the standard library that check an overflow only
        // when the crate they are compiled in asks for it (`Sum` for the
        // integers): the check is in their MIR whatever the crate asks.
        if msg.is_optional_overflow_check() && !self.tcx.sess.overflow_checks() {
            self.jump(ok);
            return;
        }
        let c = self.codegen_operand(cond);
        let c = self.imm(c);
        let fail = self.new_block();
        if expected {
            self.br(c, ok, fail);
        } else {
            self.br(c, fail, ok);
        }
        self.switch_to(fail);
        let location = self.caller_location_value(source_info);
        let (item, args) = match msg {
            AssertKind::BoundsCheck { len, index } => {
                let index = self.codegen_operand(index);
                let len = self.codegen_operand(len);
                (LangItem::PanicBoundsCheck, vec![index, len])
            }
            AssertKind::MisalignedPointerDereference { required, found } => {
                let required = self.codegen_operand(required);
                let found = self.codegen_operand(found);
                (LangItem::PanicMisalignedPointerDereference, vec![required, found])
            }
            AssertKind::NullPointerDereference => (LangItem::PanicNullPointerDereference, vec![]),
            AssertKind::NullReferenceConstructed => (LangItem::PanicNullReferenceConstructed, vec![]),
            AssertKind::InvalidEnumConstruction(source) => {
                let source = self.codegen_operand(source);
                (LangItem::PanicInvalidEnumConstruction, vec![source])
            }
            _ => (msg.panic_function(), vec![]),
        };
        self.call_lang_item(item, args, Some(location), Some(unwind));
        self.term(Term::Unreachable);
    }
}
