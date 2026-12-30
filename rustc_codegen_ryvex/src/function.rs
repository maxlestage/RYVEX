//! The lowering of one MIR body to a RYVEX function.
//!
//! Every MIR local lives in a frame slot (`slot`), and values move between
//! slots through loads and stores: the IR stays in SSA form without any phi,
//! and the RYVEX optimizer is free to promote slots to registers later. Values
//! that have a scalar or pair representation travel as one or two RYVEX
//! values ([`crate::operand::OpVal`]); the others stay in memory.

use rustc_abi::{Align, Size};
use rustc_attr_ir::InlineAttr;
use rustc_index::IndexVec;
use rustc_middle::mir::{self, BasicBlock, Body, Local, StatementKind};
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{self, EarlyBinder, Instance, Ty, TyCtxt};
use rustc_target::callconv::FnAbi;
use ryvex_codegen::Arch;
use ryvex_ir::{BinOp, Block, Builder, CastOp, Function, Inst, Linkage, Term, Type, Value, Wrap};

use crate::abi::{ArgPass, Signature, Slot, scratch_size, slots};
use crate::context::ModuleCx;
use crate::debug::FnDebug;
use crate::place::PlaceRef;

/// The state of the lowering of one function.
pub struct FnCx<'a, 'tcx> {
    pub cx: &'a mut ModuleCx<'tcx>,
    pub tcx: TyCtxt<'tcx>,
    pub instance: Instance<'tcx>,
    pub mir: &'tcx Body<'tcx>,
    pub fn_abi: &'tcx FnAbi<'tcx, Ty<'tcx>>,
    pub sig: Signature,
    pub func: Function,
    /// The block instructions are appended to.
    pub cur: Block,
    /// The RYVEX block of each MIR block, created when first reached.
    blocks: IndexVec<BasicBlock, Option<Block>>,
    /// MIR blocks reached but not lowered yet.
    queue: Vec<BasicBlock>,
    pub locals: IndexVec<Local, PlaceRef<'tcx>>,
    /// The `&'static Location` passed to a `#[track_caller]` function.
    pub caller_location: Option<Value>,
    /// Whether panics unwind (`-C panic=unwind`): see [`crate::unwind`].
    pub unwinds: bool,
    /// The frame slot of the exception being unwound, once cleanup code
    /// needs it.
    pub exception: Option<Value>,
    /// The landing block in front of each MIR cleanup block calls unwind to.
    pub landings: IndexVec<BasicBlock, Option<Block>>,
    /// The landing blocks that stop the program, one per reason.
    pub terminates: [Option<Block>; 2],
    /// What a debugger is told of the function (see [`crate::debug`]).
    pub debug: Option<FnDebug>,
    /// The slots made since the last statement.
    pub temps: Vec<Value>,
    /// The slots made for a terminator, by the blocks it goes to.
    pub over: Vec<(BasicBlock, Vec<Value>)>,
}

/// Lowers the MIR of an instance into a RYVEX function named `name`.
pub fn lower_instance<'tcx>(
    cx: &mut ModuleCx<'tcx>,
    instance: Instance<'tcx>,
    name: String,
    linkage: Linkage,
) -> Function {
    let tcx = cx.tcx;
    let generic_mir = tcx.instance_mir(instance.def);
    let mir = instance.instantiate_mir_and_normalize_erasing_regions(
        tcx,
        cx.typing_env(),
        EarlyBinder::bind(tcx, generic_mir.clone()),
    );
    let mir: &'tcx Body<'tcx> = tcx.arena.alloc(mir);
    let fn_abi = cx.fn_abi_of_instance(instance, ty::List::empty());
    let sig = Signature::new(fn_abi, tcx);
    let mut func = Function::new(name.clone(), sig.params.clone(), sig.ret_type);
    func.extra_rets = sig.extra_rets.clone();
    func.sret = sig.sret;
    func.noalias = sig.noalias.clone();
    func.nonnull = sig.nonnull.clone();
    func.conv = sig.conv;
    func.linkage = linkage;
    let attrs = tcx.codegen_instance_attrs(instance.def);
    func.inline = match attrs.inline {
        InlineAttr::Never => ryvex_ir::Inline::Never,
        InlineAttr::Always | InlineAttr::Force { .. } => ryvex_ir::Inline::Always,
        InlineAttr::Hint => ryvex_ir::Inline::Hint,
        InlineAttr::None => ryvex_ir::Inline::Auto,
    };
    // The convention of C extends a small integer that a function returns,
    // and that of Rust does not: what a call of the latter gives is not what
    // the former returns.
    if !fn_abi.conv.is_rustic_abi() && matches!(sig.ret_type, Some(t) if t.is_int() && t.bits() < 64) {
        func.siblings = ryvex_ir::Siblings::Never;
    }
    let cx_unwinds = cx.unwinds;
    let mut fx = FnCx {
        cx,
        tcx,
        instance,
        mir,
        fn_abi,
        sig,
        func,
        cur: Block(0),
        blocks: IndexVec::from_elem_n(None, mir.basic_blocks.len()),
        queue: vec![],
        locals: IndexVec::new(),
        caller_location: None,
        unwinds: cx_unwinds,
        exception: None,
        landings: IndexVec::from_elem_n(None, mir.basic_blocks.len()),
        terminates: [None; 2],
        debug: None,
        temps: vec![],
        over: vec![],
    };
    // Creates the entry block and its parameters.
    Builder::new(&mut fx.func);
    if let Some(what) = fx.sig.unsupported().map(str::to_string) {
        fx.cx.unsupported(&what, &name);
        fx.func.blocks[0].term = Term::Trap;
        return fx.func;
    }
    fx.start_debug();
    fx.prologue();
    fx.declare_variables();
    let start = fx.block(mir::START_BLOCK);
    fx.jump(start);
    while let Some(bb) = fx.queue.pop() {
        fx.lower_block(bb);
    }
    fx.end_temps();
    fx.settle_debug();
    fx.func
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    // --- Building instructions ---------------------------------------------

    pub fn bx(&mut self) -> Builder<'_> {
        Builder { func: &mut self.func, block: self.cur }
    }

    pub fn push(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        self.bx().push(inst, ty)
    }

    pub fn ty(&self, v: Value) -> Type {
        self.func.value_type(v)
    }

    pub fn iconst(&mut self, ty: Type, x: i64) -> Value {
        self.bx().iconst(ty, x)
    }

    pub fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.bx().bin(op, a, b)
    }

    pub fn load(&mut self, ty: Type, addr: Value, off: i64) -> Value {
        match i32::try_from(off) {
            Ok(off) => self.bx().load(ty, addr, off),
            Err(_) => {
                let a = self.ptr_off(addr, off);
                self.bx().load(ty, a, 0)
            }
        }
    }

    pub fn store(&mut self, v: Value, addr: Value, off: i64) {
        self.store_access(v, addr, off);
    }

    /// The store of `store`, given back.
    fn store_access(&mut self, v: Value, addr: Value, off: i64) -> Value {
        let (addr, off) = match i32::try_from(off) {
            Ok(off) => (addr, off),
            Err(_) => (self.ptr_off(addr, off), 0),
        };
        self.push(Inst::Store(v, addr, off), None)
    }

    /// A load from `addr + off`, `addr` aligned to `align`: an access the
    /// alignment of `addr + off` does not cover says it (see
    /// [`ryvex_ir::Function::align`]), as the `align` LLVM is given.
    pub fn load_aligned(&mut self, ty: Type, addr: Value, off: i64, align: Align) -> Value {
        let v = self.load(ty, addr, off);
        self.say_align(v, ty, align, off);
        v
    }

    /// A store to `addr + off`, `addr` aligned to `align` (see
    /// [`FnCx::load_aligned`]).
    pub fn store_aligned(&mut self, v: Value, addr: Value, off: i64, align: Align) {
        let s = self.store_access(v, addr, off);
        let ty = self.ty(v);
        self.say_align(s, ty, align, off);
    }

    /// Gives the access `v` of type `ty` the alignment of `addr + off` when
    /// it is below the bytes the access takes; an access that says nothing
    /// is aligned on its size.
    fn say_align(&mut self, v: Value, ty: Type, align: Align, off: i64) {
        let align = align_at(align, off).bytes();
        if align < u64::from(ty.bytes()) {
            self.func.set_align(v, align as u32);
        }
    }

    pub fn cast(&mut self, op: CastOp, v: Value, to: Type) -> Value {
        self.bx().cast(op, v, to)
    }

    /// Reinterprets the bits of a value as another type of the same size
    /// (an integer as a pointer, a float as an integer...).
    pub fn bitcast(&mut self, v: Value, to: Type) -> Value {
        let from = self.ty(v);
        if from == to {
            return v;
        }
        if from.bits() == to.bits() {
            return self.cast(CastOp::Bitcast, v, to);
        }
        // Different sizes: through an integer of the source size.
        let int_from = int_of_bits(from.bits());
        let x = if from == int_from { v } else { self.cast(CastOp::Bitcast, v, int_from) };
        let int_to = int_of_bits(to.bits());
        let y = self.int_resize(x, int_to, false);
        if int_to == to { y } else { self.cast(CastOp::Bitcast, y, to) }
    }

    /// An integer (or pointer) converted to another integer type: truncated,
    /// or extended according to `signed`.
    pub fn int_resize(&mut self, v: Value, to: Type, signed: bool) -> Value {
        let from = self.ty(v);
        if from == to {
            return v;
        }
        let v = if from == Type::Ptr { self.cast(CastOp::Bitcast, v, Type::I64) } else { v };
        let from = self.ty(v);
        let target = if to == Type::Ptr { Type::I64 } else { to };
        let r = if from.bits() < target.bits() {
            self.cast(if signed { CastOp::Sext } else { CastOp::Zext }, v, target)
        } else if from.bits() > target.bits() {
            self.cast(CastOp::Trunc, v, target)
        } else {
            v
        };
        if to == Type::Ptr { self.cast(CastOp::Bitcast, r, Type::Ptr) } else { r }
    }

    /// `p + off` for a constant offset.
    pub fn ptr_off(&mut self, p: Value, off: i64) -> Value {
        if off == 0 {
            return p;
        }
        let p = self.bitcast(p, Type::Ptr);
        let o = self.iconst(Type::Ptr, off);
        self.bx().bin_wrap(BinOp::Add, p, o, if off > 0 { Wrap::NUW } else { Wrap::NONE })
    }

    /// `p + off` for an offset in an `i64` value.
    pub fn ptr_add(&mut self, p: Value, off: Value) -> Value {
        let p = self.bitcast(p, Type::Ptr);
        let o = self.int_resize(off, Type::Ptr, false);
        self.bin(BinOp::Add, p, o)
    }

    /// The same, further in the object that `p` points in.
    pub fn ptr_further(&mut self, p: Value, off: Value) -> Value {
        let p = self.bitcast(p, Type::Ptr);
        let o = self.int_resize(off, Type::Ptr, false);
        self.bx().bin_wrap(BinOp::Add, p, o, Wrap::NUW)
    }

    /// Memory in the frame, for the whole run of the function.
    pub fn alloca(&mut self, size: u64, align: u64) -> Value {
        let v = self
            .func
            .add_inst(Inst::Slot { size: size.max(1) as u32, align: align.clamp(1, 16) as u32 }, Some(Type::Ptr));
        // In the entry block, before its terminator.
        self.func.blocks[0].insts.push(v);
        self.temps.push(v);
        v
    }

    /// Says that what is in the slot `v` starts here, or ends (nothing
    /// without the optimizer, which alone reads it).
    fn mark_life(&mut self, v: Value, starts: bool) {
        if crate::driver::opt_level(self.tcx) == ryvex_opt::Level::O0 {
            return;
        }
        let var = if starts { ryvex_ir::DEBUG_LIVE_MARK } else { ryvex_ir::DEBUG_DEAD_MARK };
        self.push(Inst::Debug(var, ryvex_ir::DebugValue::Addr(v)), None);
    }

    /// The slot of a local, if it has one of its own.
    fn slot_of(&self, local: Local) -> Option<Value> {
        let p = self.locals[local].ptr;
        matches!(self.func.inst(p), Inst::Slot { .. }).then_some(p)
    }

    /// Lowers a statement or a terminator with `lower`; the slots made for it
    /// alone are in use from there on, and given back.
    fn with_temps(&mut self, lower: impl FnOnce(&mut Self)) -> Vec<Value> {
        self.temps.clear();
        let (at, n) = (self.cur, self.func.block(self.cur).insts.len());
        lower(self);
        let temps = std::mem::take(&mut self.temps);
        if temps.is_empty() || crate::driver::opt_level(self.tcx) == ryvex_opt::Level::O0 {
            return vec![];
        }
        let mark = |&v: &Value| Inst::Debug(ryvex_ir::DEBUG_LIVE_MARK, ryvex_ir::DebugValue::Addr(v));
        let marks: Vec<Value> = temps.iter().map(|v| self.func.add_inst(mark(v), None)).collect();
        self.func.block_mut(at).insts.splice(n..n, marks);
        temps
    }

    /// Ends the slots made for each terminator where the next blocks start.
    fn end_temps(&mut self) {
        for (bb, temps) in std::mem::take(&mut self.over) {
            let Some(b) = self.blocks[bb] else { continue };
            let mark = |v: Value| Inst::Debug(ryvex_ir::DEBUG_DEAD_MARK, ryvex_ir::DebugValue::Addr(v));
            let marks: Vec<Value> = temps.into_iter().map(|v| self.func.add_inst(mark(v), None)).collect();
            let first =
                |v: &Value| !matches!(self.func.inst(*v), Inst::Phi(_) | Inst::LandingPad { .. } | Inst::Result(..));
            let insts = &self.func.block(b).insts;
            let at = insts.iter().position(first).unwrap_or(insts.len());
            self.func.block_mut(b).insts.splice(at..at, marks);
        }
    }

    /// A frame slot for a value of this layout.
    pub fn alloca_layout(&mut self, layout: TyAndLayout<'tcx>) -> Value {
        self.alloca(layout.size.bytes().next_multiple_of(8), layout.align.bytes())
    }

    pub fn call(&mut self, callee: &str, args: Vec<Value>, ret: Option<Type>) -> Value {
        self.bx().call(callee, args, ret)
    }

    /// Copies `size` bytes between two addresses aligned on 8 bytes;
    /// small copies are done inline.
    pub fn memcpy(&mut self, dst: Value, src: Value, size: u64) {
        let eight = Align::EIGHT;
        self.memcpy_aligned(dst, eight, src, eight, size);
    }

    /// Copies `size` bytes from `src`, aligned to `src_align`, to `dst`,
    /// aligned to `dst_align`; small copies are done inline, in accesses
    /// that say the alignment their addresses lack. On RISC-V, which
    /// splits those (see `ryvex_codegen::unaligned`), the pieces are no
    /// wider than the alignment, as LLVM copies there, and more than 16 of
    /// them are a call of `memcpy`.
    pub fn memcpy_aligned(&mut self, dst: Value, dst_align: Align, src: Value, src_align: Align, size: u64) {
        if size == 0 {
            return;
        }
        let widest = match self.cx.arch {
            Arch::Riscv64 => dst_align.min(src_align).bytes().min(8),
            _ => 8,
        };
        if size <= 64 && size.div_ceil(widest) <= 16 {
            let mut off = 0u64;
            while off < size {
                let left = size - off;
                let t = match left.min(widest) {
                    8.. => Type::I64,
                    4..=7 => Type::I32,
                    2..=3 => Type::I16,
                    _ => Type::I8,
                };
                let v = self.load_aligned(t, src, off as i64, src_align);
                self.store_aligned(v, dst, off as i64, dst_align);
                off += t.bytes() as u64;
            }
            return;
        }
        let n = self.iconst(Type::I64, size as i64);
        self.call("memcpy", vec![dst, src, n], Some(Type::Ptr));
    }

    /// Copies a number of bytes known when the program runs.
    pub fn memcpy_dyn(&mut self, dst: Value, src: Value, size: Value, overlapping: bool) {
        let size = self.int_resize(size, Type::I64, false);
        let callee = if overlapping { "memmove" } else { "memcpy" };
        self.call(callee, vec![dst, src, size], Some(Type::Ptr));
    }

    /// Sets `size` bytes to the byte `val`.
    pub fn memset_dyn(&mut self, dst: Value, val: Value, size: Value) {
        let size = self.int_resize(size, Type::I64, false);
        let val = self.int_resize(val, Type::I32, false);
        self.call("memset", vec![dst, val, size], Some(Type::Ptr));
    }

    /// A value of the type, for code that cannot be reached.
    pub fn undef(&mut self, t: Type) -> Value {
        if t.is_float() {
            let i = self.iconst(int_of_bits(t.bits()), 0);
            self.cast(CastOp::Bitcast, i, t)
        } else {
            self.iconst(t, 0)
        }
    }

    // --- Blocks ----------------------------------------------------------------

    pub fn new_block(&mut self) -> Block {
        self.func.add_block()
    }

    pub fn switch_to(&mut self, b: Block) {
        self.cur = b;
    }

    pub fn term(&mut self, t: Term) {
        self.func.blocks[self.cur.index()].term = t;
        self.place_end();
    }

    pub fn jump(&mut self, to: Block) {
        self.term(Term::Jump(to));
    }

    pub fn br(&mut self, cond: Value, then: Block, other: Block) {
        self.term(Term::Br(cond, then, other));
    }

    /// Ends the current block with a trap and continues in a new block that
    /// nothing reaches.
    pub fn trap(&mut self) {
        self.ends(Term::Trap);
    }

    /// The same, where the program never goes.
    pub fn unreachable(&mut self) {
        self.ends(Term::Unreachable);
    }

    fn ends(&mut self, term: Term) {
        self.term(term);
        let dead = self.new_block();
        self.switch_to(dead);
    }

    /// Reports an unsupported construct and traps in its place.
    pub fn unsupported(&mut self, what: &str) {
        let name = self.func.name.clone();
        self.cx.unsupported(what, &name);
        self.trap();
    }

    /// The RYVEX block of a MIR block, queued for lowering on first use.
    pub fn block(&mut self, bb: BasicBlock) -> Block {
        if let Some(b) = self.blocks[bb] {
            return b;
        }
        let b = self.new_block();
        self.blocks[bb] = Some(b);
        self.queue.push(bb);
        b
    }

    pub fn layout(&self, ty: Ty<'tcx>) -> TyAndLayout<'tcx> {
        self.cx.layout(ty)
    }

    // --- The body --------------------------------------------------------------

    /// Slots for the locals, and the parameters stored into them.
    fn prologue(&mut self) {
        let mir = self.mir;
        let params = Builder { func: &mut self.func, block: Block(0) }.params();
        let params = self.sig.arguments(params);
        let mut next_param = 0;
        let ret_layout = self.fn_abi.ret.layout;
        let ret_place = match &self.sig.ret {
            ArgPass::Indirect => {
                next_param = 1;
                PlaceRef::new(params[0], ret_layout)
            }
            ArgPass::Parts { parts, .. } => {
                let size = scratch_size(ret_layout.size.bytes(), parts);
                let p = self.alloca(size, ret_layout.align.bytes().max(8));
                PlaceRef::new(p, ret_layout)
            }
            _ => {
                let p = self.alloca_layout(ret_layout);
                PlaceRef::new(p, ret_layout)
            }
        };
        let mut locals = IndexVec::with_capacity(mir.local_decls.len());
        locals.push(ret_place);
        let mut abi_index = 0;
        for (local, decl) in mir.local_decls.iter_enumerated().skip(1) {
            let layout = self.layout(decl.ty);
            let is_arg = local.as_usize() <= mir.arg_count;
            if !is_arg {
                let p = self.alloca_layout(layout);
                locals.push(PlaceRef::new(p, layout));
                continue;
            }
            if Some(local) == mir.spread_arg {
                // A "rust-call" tuple, passed as its fields one by one.
                let p = self.alloca_layout(layout);
                let place = PlaceRef::new(p, layout);
                let ty::Tuple(fields) = layout.ty.kind() else {
                    bug_unsupported(self, "a spread argument that is not a tuple");
                    locals.push(place);
                    continue;
                };
                for i in 0..fields.len() {
                    let field = place.project_field(self, i);
                    let pass = self.sig.args[abi_index].clone();
                    abi_index += 1;
                    self.store_param(&pass, &params, &mut next_param, field);
                }
                locals.push(place);
                continue;
            }
            let Some(pass) = self.sig.args.get(abi_index).cloned() else {
                // The `VaList` of a variadic function: no parameter carries it.
                bug_unsupported(self, "the definition of a variadic function");
                let p = self.alloca_layout(layout);
                locals.push(PlaceRef::new(p, layout));
                continue;
            };
            abi_index += 1;
            match pass {
                ArgPass::Indirect => {
                    // The caller's copy belongs to the callee.
                    locals.push(PlaceRef::new(params[next_param], layout));
                    next_param += 1;
                }
                ArgPass::Parts { ref parts, .. } => {
                    let size = scratch_size(layout.size.bytes(), parts);
                    let p = self.alloca(size, layout.align.bytes());
                    let place = PlaceRef::new(p, layout);
                    self.store_param(&pass, &params, &mut next_param, place);
                    locals.push(place);
                }
                _ => {
                    let p = self.alloca_layout(layout);
                    locals.push(PlaceRef::new(p, layout));
                }
            }
        }
        if self.instance.def.requires_caller_location(self.tcx) {
            self.caller_location = params.get(next_param).copied();
        }
        self.locals = locals;
    }

    /// Stores the parameters of one argument into the memory of its local.
    fn store_param(&mut self, pass: &ArgPass, params: &[Value], next: &mut usize, place: PlaceRef<'tcx>) {
        match pass {
            ArgPass::Parts { parts, cast, pad, conv } => {
                let mut vals = vec![];
                for slot in slots(parts, pad) {
                    if let Slot::Part(i) = slot {
                        // An integer that came extended to the whole register.
                        let t = parts[i].0;
                        let v = if conv.widens() { self.int_resize(params[*next], t, false) } else { params[*next] };
                        vals.push(v);
                    }
                    *next += 1;
                }
                if *cast && place.layout.size.bytes() < scratch_size(0, parts) {
                    // Write the registers whole into a scratch area, then
                    // copy the bytes of the value.
                    let tmp = self.alloca(scratch_size(place.layout.size.bytes(), parts), 8);
                    for (&(_, off), v) in parts.iter().zip(vals) {
                        self.store(v, tmp, off as i64);
                    }
                    self.memcpy_aligned(place.ptr, place.align, tmp, Align::EIGHT, place.layout.size.bytes());
                } else {
                    // The registers of a value cast to wider integers may be
                    // wider than the alignment of its slot.
                    for (&(_, off), v) in parts.iter().zip(vals) {
                        self.store_aligned(v, place.ptr, off as i64, place.align);
                    }
                }
            }
            ArgPass::Indirect => {
                // A field of a spread tuple, passed by pointer: copy it in.
                let align = place.layout.align;
                self.memcpy_aligned(place.ptr, place.align, params[*next], align, place.layout.size.bytes());
                *next += 1;
            }
            ArgPass::Ignore | ArgPass::Unsupported(_) => {}
        }
    }

    fn lower_block(&mut self, bb: BasicBlock) {
        let b = self.blocks[bb].expect("created when queued");
        self.switch_to(b);
        let data = &self.mir.basic_blocks[bb];
        if !self.lowers(data) {
            // Cleanup blocks run only while unwinding: with `panic=abort`
            // nothing unwinds.
            self.term(Term::Trap);
            return;
        }
        for stmt in &data.statements {
            self.set_place(stmt.source_info);
            for v in self.with_temps(|fx| fx.lower_statement(stmt)) {
                self.mark_life(v, false);
            }
        }
        self.set_place(data.terminator.source_info);
        let temps = self.with_temps(|fx| fx.lower_terminator(bb, &data.terminator));
        if !temps.is_empty() {
            self.over.extend(data.terminator.successors().map(|to| (to, temps.clone())));
        }
    }

    fn lower_statement(&mut self, stmt: &mir::Statement<'tcx>) {
        match &stmt.kind {
            StatementKind::Assign(assign) => {
                let (place, rvalue) = &**assign;
                let dest = self.codegen_place(*place);
                self.codegen_rvalue(dest, rvalue);
            }
            StatementKind::SetDiscriminant { place, variant_index } => {
                let dest = self.codegen_place(**place);
                self.set_discriminant(dest, *variant_index);
            }
            StatementKind::Intrinsic(intrinsic) => match &**intrinsic {
                mir::NonDivergingIntrinsic::Assume(_) => {}
                mir::NonDivergingIntrinsic::CopyNonOverlapping(copy) => {
                    let src = self.codegen_operand(&copy.src);
                    let dst = self.codegen_operand(&copy.dst);
                    let count = self.codegen_operand(&copy.count);
                    let pointee = src.layout.ty.builtin_deref(true).expect("pointer");
                    let elem = self.layout(pointee).size.bytes();
                    let src = self.imm(src);
                    let dst = self.imm(dst);
                    let count = self.imm(count);
                    let count = self.int_resize(count, Type::I64, false);
                    let esize = self.iconst(Type::I64, elem as i64);
                    let bytes = self.bin(BinOp::Mul, count, esize);
                    self.memcpy_dyn(dst, src, bytes, false);
                }
            },
            StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                if let Some(p) = self.slot_of(*local) {
                    self.mark_life(p, matches!(stmt.kind, StatementKind::StorageLive(_)));
                }
            }
            StatementKind::FakeRead(..)
            | StatementKind::PlaceMention(_)
            | StatementKind::AscribeUserType(..)
            | StatementKind::Coverage(_)
            | StatementKind::ConstEvalCounter
            | StatementKind::Nop
            | StatementKind::BackwardIncompatibleDropHint { .. } => {}
        }
    }
}

fn bug_unsupported(fx: &mut FnCx<'_, '_>, what: &str) {
    fx.unsupported(what);
}

/// The alignment of `addr + off` for an address aligned to `align`.
pub fn align_at(align: Align, off: i64) -> Align {
    align.restrict_for_offset(Size::from_bytes(off.unsigned_abs()))
}

/// The integer type of a number of bits.
pub fn int_of_bits(bits: u32) -> Type {
    match bits {
        8 => Type::I8,
        16 => Type::I16,
        32 => Type::I32,
        _ => Type::I64,
    }
}
