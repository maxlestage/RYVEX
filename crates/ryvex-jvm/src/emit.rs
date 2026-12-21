//! The builder the class library and the runtime are written with.
//!
//! [`Fb`] builds one function; its methods take `&self`, so that
//! expressions nest. [`V`] is a value with its builder: the operators of
//! Rust (`+`, `&`, `<<`...) and methods (`slt`, `load`, `zext`...) add
//! instructions. Structured control flow takes closures (`if_`, `while_`),
//! and variables ([`Var`]) are frame slots, which the optimizer promotes.
//!
//! A function follows one of two conventions. A plain function returns its
//! result. A Java function (every method, and the helpers that may throw)
//! also returns the pending exception, null when there is none: as its
//! only result when the method is `void`, as a second result otherwise.
//! [`Fb::jcall`] calls a Java function and returns the exception to the
//! caller if there is one; [`Fb::throw`] returns one.

use crate::world::World;
use ryvex_ir::{BinOp, Block, CastOp, FCond, FmaOp, Function, ICond, Inst, Linkage, Term, Type, UnOp, Value, Wrap};
use std::cell::{Cell, RefCell};

pub(crate) struct Fb<'w> {
    pub w: &'w World<'w>,
    func: RefCell<Function>,
    cur: Cell<Block>,
    /// Where the next slot goes in the entry block: after the parameters.
    slots: Cell<usize>,
    /// The blocks `continue_` and `break_` go to, innermost last.
    loops: RefCell<Vec<(Block, Block)>>,
    /// Whether the function returns the pending exception.
    pub java: bool,
    /// The result, without the exception.
    pub ret: Option<Type>,
    /// For a method of the library: its name and its descriptor.
    pub method: (String, String),
    /// For a method of the library: the name of its class.
    pub class: String,
}

/// The IR signature of a function: with the Java convention, the exception
/// is the result of a `void` function and the second result of the others.
pub(crate) fn signature(ret: Option<Type>, java: bool) -> (Option<Type>, Vec<Type>) {
    match (java, ret) {
        (false, r) => (r, vec![]),
        (true, None) => (Some(Type::Ptr), vec![]),
        (true, Some(t)) => (Some(t), vec![Type::Ptr]),
    }
}

impl<'w> Fb<'w> {
    pub fn new(w: &'w World<'w>, name: &str, params: &[Type], ret: Option<Type>, java: bool) -> Fb<'w> {
        let (ir_ret, extra) = signature(ret, java);
        let mut func = Function::new(name, params.to_vec(), ir_ret);
        func.extra_rets = extra;
        func.linkage = Linkage::Local;
        let entry = func.add_block();
        for (i, &t) in params.iter().enumerate() {
            let v = func.add_inst(Inst::Param(i as u32), Some(t));
            func.blocks[0].insts.push(v);
        }
        Fb {
            w,
            func: RefCell::new(func),
            cur: Cell::new(entry),
            slots: Cell::new(params.len()),
            loops: RefCell::new(vec![]),
            java,
            ret,
            method: (String::new(), String::new()),
            class: String::new(),
        }
    }

    /// Makes the function visible from other modules.
    pub fn set_export(&mut self) {
        self.func.get_mut().linkage = Linkage::Export;
    }

    pub fn finish(self) -> Function {
        self.func.into_inner()
    }

    fn v(&self, v: Value) -> V<'_> {
        V { f: self, v }
    }

    pub fn push(&self, inst: Inst, ty: Option<Type>) -> Value {
        let mut func = self.func.borrow_mut();
        let v = func.add_inst(inst, ty);
        func.blocks[self.cur.get().index()].insts.push(v);
        v
    }

    pub fn ty(&self, v: Value) -> Type {
        self.func.borrow().value_type(v)
    }

    pub fn param(&self, i: usize) -> V<'_> {
        self.v(Value(i as u32))
    }

    pub fn iconst(&self, ty: Type, x: i64) -> V<'_> {
        self.v(self.push(Inst::Iconst(x as u64 & ty.mask()), Some(ty)))
    }

    pub fn i8(&self, x: i64) -> V<'_> {
        self.iconst(Type::I8, x)
    }

    pub fn i32(&self, x: i64) -> V<'_> {
        self.iconst(Type::I32, x)
    }

    pub fn i64(&self, x: i64) -> V<'_> {
        self.iconst(Type::I64, x)
    }

    pub fn null(&self) -> V<'_> {
        self.iconst(Type::Ptr, 0)
    }

    pub fn fconst(&self, ty: Type, x: f64) -> V<'_> {
        let x = if ty == Type::F32 { x as f32 as f64 } else { x };
        self.v(self.push(Inst::Fconst(x), Some(ty)))
    }

    pub fn f64(&self, x: f64) -> V<'_> {
        self.fconst(Type::F64, x)
    }

    /// The zero of a type.
    pub fn zero(&self, ty: Type) -> V<'_> {
        if ty.is_float() { self.fconst(ty, 0.0) } else { self.iconst(ty, 0) }
    }

    pub fn addr(&self, symbol: impl Into<String>) -> V<'_> {
        self.v(self.push(Inst::Addr(symbol.into()), Some(Type::Ptr)))
    }

    pub fn bin(&self, op: BinOp, a: Value, b: Value) -> Value {
        let ty = self.ty(a);
        self.push(Inst::Bin(op, a, b, Wrap::NONE), Some(ty))
    }

    pub fn cast(&self, op: CastOp, a: Value, ty: Type) -> Value {
        self.push(Inst::Cast(op, a), Some(ty))
    }

    pub fn select<'a>(&'a self, c: V<'a>, a: V<'a>, b: V<'a>) -> V<'a> {
        self.v(self.push(Inst::Select(c.v, a.v, b.v), Some(a.ty())))
    }

    /// `a * b + c` of floats rounded once ([`FmaOp::Fused`]): the
    /// instruction where the target has one, `fma` (`fmaf`) of the runtime
    /// elsewhere.
    pub fn fma<'a>(&'a self, a: V<'a>, b: V<'a>, c: V<'a>) -> V<'a> {
        self.v(self.push(Inst::Fma(FmaOp::Fused, a.v, b.v, c.v), Some(a.ty())))
    }

    /// After a call of a Java function: returns its exception to the caller
    /// if it left one; gives the result (the exception itself for `void`).
    fn after_jcall(&self, call: Value, ret: Option<Type>) -> V<'_> {
        let exc = match ret {
            None => call,
            Some(_) => self.push(Inst::Result(call, 1), Some(Type::Ptr)),
        };
        self.in_flight(exc);
        let exc = self.v(exc);
        self.if_(exc.ne(0), || self.throw(exc));
        self.v(call)
    }

    /// A call of a Java method through its address, taken from a table of
    /// methods at the place of `name` `desc`.
    pub fn jcall_virtual<'a>(
        &'a self,
        target: V<'a>,
        args: &[V<'a>],
        ret: Option<Type>,
        name: &str,
        desc: &str,
    ) -> V<'a> {
        let args = args.iter().map(|a| a.v).collect();
        let (ir_ret, _) = signature(ret, true);
        let call = self.push(Inst::CallInd(target.v, args, false), ir_ret);
        self.virtual_call(call, name, desc);
        self.after_jcall(call, ret)
    }

    /// Notes that `call` reaches an implementation of `name` `desc`.
    pub fn virtual_call(&self, call: Value, name: &str, desc: &str) {
        self.w.note_virtual(&self.func.borrow().name, call, name, desc);
    }

    /// Notes that `v` is an exception on its way to a handler.
    pub fn in_flight(&self, v: Value) {
        self.w.note_exception(&self.func.borrow().name, v);
    }

    /// A call of a Java function by name: see [`Fb::after_jcall`].
    pub fn jcall<'a>(&'a self, name: &str, args: &[V<'a>], ret: Option<Type>) -> V<'a> {
        let args = args.iter().map(|a| a.v).collect();
        let (ir_ret, _) = signature(ret, true);
        let call = self.push(Inst::Call(name.to_string(), args, false), ir_ret);
        self.after_jcall(call, ret)
    }

    /// A call of a Java function through its address.
    pub fn jcall_ind<'a>(&'a self, target: V<'a>, args: &[V<'a>], ret: Option<Type>) -> V<'a> {
        let args = args.iter().map(|a| a.v).collect();
        let (ir_ret, _) = signature(ret, true);
        let call = self.push(Inst::CallInd(target.v, args, false), ir_ret);
        self.after_jcall(call, ret)
    }

    pub fn block(&self) -> Block {
        self.func.borrow_mut().add_block()
    }

    pub fn current(&self) -> Block {
        self.cur.get()
    }

    pub fn switch_to(&self, b: Block) {
        self.cur.set(b)
    }

    /// Ends the current block; what is built next, until a `switch_to`,
    /// goes to a block nothing reaches.
    pub fn term(&self, term: Term) {
        self.func.borrow_mut().blocks[self.cur.get().index()].term = term;
        let dead = self.block();
        self.switch_to(dead);
    }

    pub fn jump(&self, to: Block) {
        self.term(Term::Jump(to))
    }

    pub fn br(&self, c: V<'_>, then: Block, other: Block) {
        self.term(Term::Br(c.v, then, other))
    }

    pub fn trap(&self) {
        self.term(Term::Trap)
    }

    /// Returns from a plain function, or from a Java function without an
    /// exception.
    pub fn ret(&self, v: V<'_>) {
        if self.java {
            let null = self.null();
            self.push(Inst::RetExtra(1, null.v), None);
        }
        self.term(Term::Ret(Some(v.v)))
    }

    pub fn ret_void(&self) {
        if self.java {
            let null = self.null();
            self.term(Term::Ret(Some(null.v)))
        } else {
            self.term(Term::Ret(None))
        }
    }

    /// Returns from a Java function with the exception `exc`.
    pub fn throw(&self, exc: V<'_>) {
        debug_assert!(self.java);
        match self.ret {
            None => self.term(Term::Ret(Some(exc.v))),
            Some(t) => {
                let zero = self.zero(t);
                self.push(Inst::RetExtra(1, exc.v), None);
                self.term(Term::Ret(Some(zero.v)))
            }
        }
    }

    pub fn if_(&self, c: V<'_>, then: impl FnOnce()) {
        let (t, join) = (self.block(), self.block());
        self.br(c, t, join);
        self.switch_to(t);
        then();
        self.jump(join);
        self.switch_to(join);
    }

    pub fn if_else(&self, c: V<'_>, then: impl FnOnce(), other: impl FnOnce()) {
        let (t, e, join) = (self.block(), self.block(), self.block());
        self.br(c, t, e);
        self.switch_to(t);
        then();
        self.jump(join);
        self.switch_to(e);
        other();
        self.jump(join);
        self.switch_to(join);
    }

    /// `while cond() { body() }`; `continue_` evaluates the condition
    /// again.
    pub fn while_<'a>(&'a self, cond: impl FnOnce() -> V<'a>, body: impl FnOnce()) {
        let (head, inside, exit) = (self.block(), self.block(), self.block());
        self.jump(head);
        self.switch_to(head);
        let c = cond();
        self.br(c, inside, exit);
        self.switch_to(inside);
        self.loops.borrow_mut().push((head, exit));
        body();
        self.loops.borrow_mut().pop();
        self.jump(head);
        self.switch_to(exit);
    }

    /// `loop { body() }`, left with `break_` or a return.
    pub fn loop_(&self, body: impl FnOnce()) {
        let (head, exit) = (self.block(), self.block());
        self.jump(head);
        self.switch_to(head);
        self.loops.borrow_mut().push((head, exit));
        body();
        self.loops.borrow_mut().pop();
        self.jump(head);
        self.switch_to(exit);
    }

    pub fn break_(&self) {
        let (_, exit) = *self.loops.borrow().last().expect("break outside a loop");
        self.jump(exit)
    }

    pub fn continue_(&self) {
        let (head, _) = *self.loops.borrow().last().expect("continue outside a loop");
        self.jump(head)
    }

    /// The address of `size` bytes of the frame. Slots live in the entry
    /// block, whatever block is being built.
    pub fn slot(&self, size: u32, align: u32) -> V<'_> {
        let mut func = self.func.borrow_mut();
        let v = func.add_inst(Inst::Slot { size, align }, Some(Type::Ptr));
        func.blocks[0].insts.insert(self.slots.get(), v);
        self.slots.set(self.slots.get() + 1);
        V { f: self, v }
    }

    /// A variable, zero from here on: one declared in a loop is zero again
    /// in every round.
    pub fn var(&self, ty: Type) -> Var<'_> {
        self.var_of(self.zero(ty))
    }

    /// A variable holding `v` from here on.
    pub fn var_of<'a>(&'a self, v: V<'a>) -> Var<'a> {
        let var = Var { slot: self.slot(8, 8), ty: v.ty() };
        var.set(v);
        var
    }

    /// Changes the incoming values of a phi built with [`Fb::phi`].
    pub fn set_phi(&self, phi: Value, incoming: Vec<(Block, Value)>) {
        *self.func.borrow_mut().inst_mut(phi) = Inst::Phi(incoming);
    }

    /// A phi at the start of `block`, to be filled with [`Fb::set_phi`].
    pub fn phi(&self, block: Block, ty: Type) -> Value {
        let mut func = self.func.borrow_mut();
        let v = func.add_inst(Inst::Phi(vec![]), Some(ty));
        let at = func.blocks[block.index()]
            .insts
            .iter()
            .take_while(|&&i| matches!(func.insts[i.index()].inst, Inst::Phi(_)))
            .count();
        func.blocks[block.index()].insts.insert(at, v);
        v
    }

    pub fn wrap(&self, v: Value) -> V<'_> {
        self.v(v)
    }
}

/// A value and the function it belongs to.
#[derive(Clone, Copy)]
pub(crate) struct V<'a> {
    pub f: &'a Fb<'a>,
    pub v: Value,
}

/// Gives a closure from a value to a value the type the compiler does not
/// infer: both of the same function.
pub(crate) fn map<'a, F: Fn(V<'a>) -> V<'a>>(f: F) -> F {
    f
}

/// The same for a closure that takes a value and gives nothing.
pub(crate) fn sink<'a, F: Fn(V<'a>)>(f: F) -> F {
    f
}

/// A variable: a slot of the frame.
#[derive(Clone, Copy)]
pub(crate) struct Var<'a> {
    slot: V<'a>,
    ty: Type,
}

impl<'a> Var<'a> {
    pub fn get(&self) -> V<'a> {
        self.slot.load(self.ty, 0)
    }

    pub fn set(&self, v: V<'a>) {
        self.slot.store(0, v)
    }

    /// Adds a constant to an integer variable.
    pub fn add(&self, n: i64) {
        self.set(self.get() + n)
    }
}

/// The right operand of an operator: a value, or a constant of the type of
/// the left operand.
pub(crate) trait Operand<'a> {
    fn value(self, like: V<'a>) -> V<'a>;
}

impl<'a> Operand<'a> for V<'a> {
    fn value(self, _: V<'a>) -> V<'a> {
        self
    }
}

impl<'a> Operand<'a> for i64 {
    fn value(self, like: V<'a>) -> V<'a> {
        like.f.iconst(like.ty(), self)
    }
}

impl<'a> V<'a> {
    pub fn ty(self) -> Type {
        self.f.ty(self.v)
    }

    fn bin(self, op: BinOp, other: impl Operand<'a>) -> V<'a> {
        let b = other.value(self);
        V { f: self.f, v: self.f.bin(op, self.v, b.v) }
    }

    fn icmp(self, c: ICond, other: impl Operand<'a>) -> V<'a> {
        let b = other.value(self);
        V { f: self.f, v: self.f.push(Inst::Icmp(c, self.v, b.v), Some(Type::I8)) }
    }

    fn fcmp(self, c: FCond, other: V<'a>) -> V<'a> {
        V { f: self.f, v: self.f.push(Inst::Fcmp(c, self.v, other.v), Some(Type::I8)) }
    }

    pub fn eq(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Eq, o)
    }

    pub fn ne(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Ne, o)
    }

    pub fn slt(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Slt, o)
    }

    pub fn sle(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Sle, o)
    }

    pub fn sgt(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Sgt, o)
    }

    pub fn sge(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Sge, o)
    }

    pub fn ult(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Ult, o)
    }

    pub fn ule(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Ule, o)
    }

    pub fn uge(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Uge, o)
    }

    pub fn ugt(self, o: impl Operand<'a>) -> V<'a> {
        self.icmp(ICond::Ugt, o)
    }

    pub fn foeq(self, o: V<'a>) -> V<'a> {
        self.fcmp(FCond::Eq, o)
    }

    pub fn fune(self, o: V<'a>) -> V<'a> {
        self.fcmp(FCond::Ne, o)
    }

    pub fn folt(self, o: V<'a>) -> V<'a> {
        self.fcmp(FCond::Lt, o)
    }

    pub fn fogt(self, o: V<'a>) -> V<'a> {
        self.fcmp(FCond::Gt, o)
    }

    pub fn foge(self, o: V<'a>) -> V<'a> {
        self.fcmp(FCond::Ge, o)
    }

    pub fn sdiv(self, o: impl Operand<'a>) -> V<'a> {
        self.bin(BinOp::SDiv, o)
    }

    pub fn udiv(self, o: impl Operand<'a>) -> V<'a> {
        self.bin(BinOp::UDiv, o)
    }

    pub fn srem(self, o: impl Operand<'a>) -> V<'a> {
        self.bin(BinOp::SRem, o)
    }

    pub fn urem(self, o: impl Operand<'a>) -> V<'a> {
        self.bin(BinOp::URem, o)
    }

    /// A shift to the right that brings zeros in.
    pub fn lshr(self, o: impl Operand<'a>) -> V<'a> {
        self.bin(BinOp::LShr, o)
    }

    pub fn fadd(self, o: V<'a>) -> V<'a> {
        self.bin(BinOp::FAdd, o)
    }

    pub fn fsub(self, o: V<'a>) -> V<'a> {
        self.bin(BinOp::FSub, o)
    }

    pub fn fmul(self, o: V<'a>) -> V<'a> {
        self.bin(BinOp::FMul, o)
    }

    pub fn fdiv(self, o: V<'a>) -> V<'a> {
        self.bin(BinOp::FDiv, o)
    }

    pub fn neg(self) -> V<'a> {
        let op = if self.ty().is_float() { UnOp::FNeg } else { UnOp::Neg };
        V { f: self.f, v: self.f.push(Inst::Unary(op, self.v), Some(self.ty())) }
    }

    /// The opposite of a condition (an `i8`, 0 or 1).
    pub fn not(self) -> V<'a> {
        self ^ 1
    }

    fn cast(self, op: CastOp, ty: Type) -> V<'a> {
        if self.ty() == ty {
            return self;
        }
        V { f: self.f, v: self.f.cast(op, self.v, ty) }
    }

    pub fn zext(self, ty: Type) -> V<'a> {
        self.cast(CastOp::Zext, ty)
    }

    pub fn sext(self, ty: Type) -> V<'a> {
        self.cast(CastOp::Sext, ty)
    }

    pub fn trunc(self, ty: Type) -> V<'a> {
        self.cast(CastOp::Trunc, ty)
    }

    pub fn bitcast(self, ty: Type) -> V<'a> {
        self.cast(CastOp::Bitcast, ty)
    }

    /// A signed integer to a float.
    pub fn to_float(self, ty: Type) -> V<'a> {
        self.cast(CastOp::SIToF, ty)
    }

    /// A float to a signed integer: saturating, NaN gives 0.
    pub fn to_int(self, ty: Type) -> V<'a> {
        self.cast(CastOp::FToSI, ty)
    }

    pub fn fext(self) -> V<'a> {
        self.cast(CastOp::FExt, Type::F64)
    }

    pub fn ftrunc(self) -> V<'a> {
        self.cast(CastOp::FTrunc, Type::F32)
    }

    /// An `i32` extended with its sign to an `i64`.
    pub fn long(self) -> V<'a> {
        self.sext(Type::I64)
    }

    /// The low 32 bits of an `i64`.
    pub fn int(self) -> V<'a> {
        self.trunc(Type::I32)
    }

    /// The address `self + bytes`, `bytes` being an `i64`.
    pub fn offset(self, bytes: impl Operand<'a>) -> V<'a> {
        let base = self.bitcast(Type::I64);
        (base + bytes.value(base)).bitcast(Type::Ptr)
    }

    /// The address `self + index * scale`, `index` being an `i32` (read as
    /// signed) or an `i64`.
    pub fn index(self, index: V<'a>, scale: i64) -> V<'a> {
        self.offset(index.sext(Type::I64) * scale)
    }

    pub fn load(self, ty: Type, offset: i32) -> V<'a> {
        V { f: self.f, v: self.f.push(Inst::Load(self.v, offset), Some(ty)) }
    }

    /// Writes `value` at `self + offset`.
    pub fn store(self, offset: i32, value: V<'a>) {
        self.f.push(Inst::Store(value.v, self.v, offset), None);
    }

    /// A load from `self + offset` that only hints that this address is
    /// aligned on the size of `ty` ([`ryvex_ir::Function::hint`]): the
    /// words of copies of memory at any address, most of them aligned.
    pub fn load_hinted(self, ty: Type, offset: i32) -> V<'a> {
        let v = self.load(ty, offset);
        self.f.func.borrow_mut().set_hint(v.v, ty.bytes());
        v
    }

    /// A store to `self + offset` that hints its alignment, as
    /// [`V::load_hinted`].
    pub fn store_hinted(self, offset: i32, value: V<'a>) {
        let bytes = self.f.ty(value.v).bytes();
        let s = self.f.push(Inst::Store(value.v, self.v, offset), None);
        self.f.func.borrow_mut().set_hint(s, bytes);
    }
}

macro_rules! operator {
    ($trait:ident, $method:ident, $op:expr) => {
        impl<'a, R: Operand<'a>> std::ops::$trait<R> for V<'a> {
            type Output = V<'a>;
            fn $method(self, other: R) -> V<'a> {
                self.bin($op, other)
            }
        }
    };
}

operator!(Add, add, BinOp::Add);
operator!(Sub, sub, BinOp::Sub);
operator!(Mul, mul, BinOp::Mul);
operator!(BitAnd, bitand, BinOp::And);
operator!(BitOr, bitor, BinOp::Or);
operator!(BitXor, bitxor, BinOp::Xor);
operator!(Shl, shl, BinOp::Shl);
operator!(Shr, shr, BinOp::AShr);
