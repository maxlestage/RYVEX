//! Bytecode to the IR, one method at a time.
//!
//! - The operand stack is tracked as SSA values while the code is read.
//!   Where control joins with values on the stack (a conditional
//!   expression), the block gets one phi per value. Blocks are translated
//!   in the order control reaches them, so the types on the stack at the
//!   start of a block are those of the first edge that leads to it; the
//!   other edges must agree.
//! - Local variables are slots of the frame, one per variable and type
//!   used; the optimizer promotes them to values.
//! - Exceptions: a method returns the pending exception beside its result
//!   (see `emit`). After each call, and where an instruction throws, a
//!   non-null exception goes to a dispatch block made for the handlers
//!   that cover the instruction: it tests the class of the exception
//!   against each `catch`, in the order of the exception table (JVMS
//!   2.10), and returns the exception to the caller when none matches.
//! - Checks: null references, array indices, array sizes, casts, stores
//!   into arrays of references and integer division by zero throw the
//!   exceptions of the JVM. Division of the smallest integer by -1 wraps.
//!   Shift counts are masked. Floats convert to integers by saturation,
//!   NaN giving 0, which is what the casts of the IR do.
//! - Classes are initialized at the first `new`, static call or static
//!   field access from outside the class and its subclasses (JVMS 5.5).
//! - `monitorenter` and `monitorexit` only check their operand in a
//!   program of one thread; with threads, they take and leave the monitor
//!   of the object (see `threads`).

use crate::Error;
use crate::bytecode::{self as bc, Insn};
use crate::classfile::{self as cf, Class, Constant};
use crate::descriptor::{self, JType};
use crate::emit::{Fb, V};
use crate::world::*;
use ryvex_ir::{Block, Function, Inst, Term, Type, Value};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use Type::{F32, F64, I8, I16, I32, I64, Ptr};

/// A block of bytecode: where it starts in the IR and what flows in.
struct JBlock {
    ir: Block,
    /// One phi per value on the stack at the start.
    phis: Vec<Value>,
    incoming: Vec<(Block, Vec<Value>)>,
    done: bool,
}

/// The block that finds the handler of an exception thrown under a given
/// list of handlers.
struct Dispatch {
    block: Block,
    phi: Value,
    incoming: Vec<(Block, Value)>,
}

pub(crate) struct Tx<'a> {
    pub w: &'a World<'a>,
    pub f: &'a Fb<'a>,
    pub class: &'a Rc<ClassInfo>,
    pub file: &'a Class,
    method: &'a cf::Method,
    code: &'a cf::Code,
    leaders: HashSet<u32>,
    blocks: HashMap<u32, JBlock>,
    work: Vec<u32>,
    /// The text the instruction before this one loaded, and where that
    /// one is: what `Class.forName` is given, when it is a constant.
    last_string: Option<(u32, String)>,
    /// What is known of values of the operand stack when the code is
    /// translated: the constants the access to memory of the JDK names
    /// (see `atomics`).
    known: HashMap<Value, Known>,
    /// The same for the local variables, in the block being translated.
    known_locals: HashMap<u32, Known>,
    /// The local variables that hold one class constant in the whole
    /// method, stored once (`Class<?> k = ForkJoinPool.class`): known in
    /// every block.
    constant_locals: HashMap<u32, Known>,
    pub stack: Vec<V<'a>>,
    locals: HashMap<(u32, Type), V<'a>>,
    dispatch: HashMap<Vec<usize>, Dispatch>,
    /// The offset of the instruction being translated.
    pub pc: u32,
}

/// Generates the function of a method.
pub(crate) fn method(w: &World<'_>, class: &Rc<ClassInfo>, index: usize) -> Result<Function, Error> {
    let m = &class.methods[index];
    let (params, ret) = ir_signature(&m.desc, m.is_static());
    let name = class.method_symbol(index);
    let shown = format!("{}.{}{}", descriptor::dotted(&class.name), m.name, m.desc);
    let mut f = Fb::new(w, &name, &params, ret, true);
    f.method = (m.name.clone(), m.desc.clone());
    f.class = class.name.clone();
    match &m.body {
        Body::Native(body) => body(&f),
        Body::Lambda(lambda) => crate::indy::lambda_body(&f, class, lambda)?,
        Body::Abstract => return Err(Error::new(format!("{shown} is abstract and is called"))),
        Body::Missing => return Err(Error::new(format!("{shown} is a native method, which is not supported"))),
        Body::Cut(why) => {
            return Err(Error::new(format!("{shown} is not supported: {why}")));
        }
        Body::Code if w.threads && m.access & cf::ACC_SYNCHRONIZED != 0 => {
            // The method holds the monitor around a call of its body.
            let body = format!("{name}.$locked");
            let (c, made) = (class.clone(), body.clone());
            w.request(&body, move |w| {
                let m = &c.methods[index];
                let (params, ret) = ir_signature(&m.desc, m.is_static());
                let mut f = Fb::new(w, &made, &params, ret, true);
                f.method = (m.name.clone(), m.desc.clone());
                f.class = c.name.clone();
                let file = w.file(c.file.expect("bytecode comes from a class file"))?;
                code(w, &f, &c, file, &file.methods[index])?;
                Ok(f.finish())
            });
            let lock = if m.is_static() { f.class_ptr(&class.name) } else { f.param(0) };
            f.h("monitor.enter", &[lock]);
            let args: Vec<_> = (0..params.len()).map(|i| f.param(i)).collect();
            let (result, e) = f.try_call(&body, &args, ret);
            let (_, left) = f.try_call(&w.helper("monitor.exit"), &[lock], None);
            let e = f.select(left.ne(0), left, e);
            f.if_(e.ne(0), || f.throw(e));
            match ret {
                Some(_) => f.ret(result),
                None => f.ret_void(),
            }
        }
        Body::Code => {
            let file = w.file(class.file.expect("bytecode comes from a class file"))?;
            code(w, &f, class, file, &file.methods[index])?;
        }
    }
    Ok(f.finish())
}

/// The function of a method that a class of the library takes from the
/// class file `file` of the JDK, or from what `subst` puts in its place:
/// see [`World::jdk_static`] and [`World::jdk_instance`].
pub(crate) fn foreign<'w>(
    w: &'w World<'w>,
    class: &Rc<ClassInfo>,
    file: usize,
    index: usize,
    subst: Option<crate::subst::Subst>,
) -> Result<Function, Error> {
    let file = w.file(file)?;
    let m = &file.methods[index];
    let (params, ret) = ir_signature(&m.descriptor, m.access & cf::ACC_STATIC != 0);
    let mut f = Fb::new(w, &format!("{}.{}{}", class.name, m.name, m.descriptor), &params, ret, true);
    f.method = (m.name.clone(), m.descriptor.clone());
    f.class = class.name.clone();
    match subst {
        Some(crate::subst::Subst::Native(body)) => body(&f),
        Some(crate::subst::Subst::Cut(why)) => {
            let shown = format!("{}.{}{}", descriptor::dotted(&class.name), m.name, m.descriptor);
            return Err(Error::new(format!("{shown} is not supported: {why}")));
        }
        None => code(w, &f, class, file, m)?,
    }
    Ok(f.finish())
}

/// Translates the bytecode of `method` into the function `f` builds.
fn code<'a>(
    w: &'a World<'a>,
    f: &'a Fb<'a>,
    class: &'a Rc<ClassInfo>,
    file: &'a Class,
    method: &'a cf::Method,
) -> Res<()> {
    let code = method.code.as_ref().expect("the body is bytecode");
    let mut tx = Tx {
        w,
        f,
        class,
        file,
        method,
        code,
        leaders: HashSet::new(),
        blocks: HashMap::new(),
        work: vec![],
        last_string: None,
        known: HashMap::new(),
        known_locals: HashMap::new(),
        constant_locals: HashMap::new(),
        stack: vec![],
        locals: HashMap::new(),
        dispatch: HashMap::new(),
        pc: 0,
    };
    tx.run()
}

type Res<T> = Result<T, Error>;

/// A value of the operand stack that is a constant: a `Class`, a
/// `String`, or the field (of an object or static) `getDeclaredField`
/// gives for two of them.
#[derive(Clone)]
enum Known {
    Class(String),
    Str(String),
    Field(String, String),
    /// The static field `getDeclaredField` gives for them.
    Static(String, String),
    /// A `MethodHandles.Lookup` of the class.
    Lookup(String),
}

impl<'a> Tx<'a> {
    /// An error at the instruction being translated.
    pub fn error(&self, msg: impl std::fmt::Display) -> Error {
        Error::new(format!(
            "{}.{}{} at {}: {msg}",
            descriptor::dotted(&self.class.name),
            self.method.name,
            self.method.descriptor,
            self.pc
        ))
    }

    pub fn err<T>(&self, msg: impl std::fmt::Display) -> Res<T> {
        Err(self.error(msg))
    }

    /// Says where an error of the class file or of the classes comes from.
    pub fn at<T>(&self, r: Res<T>) -> Res<T> {
        r.map_err(|e| self.error(e))
    }

    pub fn load_class(&self, name: &str) -> Res<Rc<ClassInfo>> {
        self.at(self.w.class(name))
    }

    /// In the bytecode the JDK has for a class of the library: refuses
    /// a use of an instance member of `class` when that class is one of
    /// the superclasses the class has in the JDK and not in the library
    /// (`AbstractStringBuilder` for `StringBuilder`). The receiver may be
    /// the object of the library, which has neither the fields nor the
    /// table of methods of that superclass.
    fn foreign_super(&self, class: &str, member: &str) -> Res<()> {
        if self.class.file.is_some() || class == "java/lang/Object" {
            return Ok(());
        }
        let mut file = self.file;
        while let Some(parent) = file.super_name.as_deref().filter(|p| *p != "java/lang/Object") {
            let Some(jdk) = self.w.jdk else { break };
            let Some(index) = self.at(jdk.index(parent))? else { break };
            if parent == class && crate::library::class(parent).is_none() {
                return self.err(format!(
                    "{}.{member} is of a superclass that {} has in the JDK and not in the class library: \
                     this method of the JDK is not supported",
                    descriptor::dotted(class),
                    descriptor::dotted(&self.class.name)
                ));
            }
            file = self.at(jdk.class(index))?;
        }
        Ok(())
    }

    pub fn push(&mut self, v: V<'a>) {
        self.stack.push(v)
    }

    pub fn pop(&mut self, ty: Type) -> Res<V<'a>> {
        match self.stack.pop() {
            Some(v) if v.ty() == ty => Ok(v),
            Some(v) => self.err(format!("the operand stack holds an {} where an {ty} is expected", v.ty())),
            None => self.err("the operand stack is empty"),
        }
    }

    fn pop_any(&mut self) -> Res<V<'a>> {
        match self.stack.pop() {
            Some(v) => Ok(v),
            None => self.err("the operand stack is empty"),
        }
    }

    /// The slot of a local variable holding a value of type `ty`.
    fn local(&mut self, n: u32, ty: Type) -> V<'a> {
        let f = self.f;
        *self.locals.entry((n, ty)).or_insert_with(|| f.slot(8, 8))
    }

    /// The IR block of the bytecode at `pc`, reached from the current block
    /// with the current stack.
    fn edge(&mut self, pc: u32) -> Res<Block> {
        let f = self.f;
        let types: Vec<Type> = self.stack.iter().map(|v| v.ty()).collect();
        let values: Vec<Value> = self.stack.iter().map(|v| v.v).collect();
        if let Entry::Vacant(entry) = self.blocks.entry(pc) {
            let ir = f.block();
            let phis = types.iter().map(|&t| f.phi(ir, t)).collect();
            entry.insert(JBlock { ir, phis, incoming: vec![], done: false });
            self.work.push(pc);
        }
        let block = &self.blocks[&pc];
        let expected: Vec<Type> = block.phis.iter().map(|&p| f.ty(p)).collect();
        if expected != types {
            return self.err(format!("the operand stack does not have the same shape on every path to {pc}"));
        }
        let from = f.current();
        let block = self.blocks.get_mut(&pc).expect("just looked up");
        if !block.incoming.iter().any(|(b, _)| *b == from) {
            block.incoming.push((from, values));
        }
        Ok(block.ir)
    }

    /// Where an exception thrown by the current instruction goes: the
    /// block, and the list of handlers it stands for.
    fn landing(&mut self) -> Res<Vec<usize>> {
        let pc = self.pc;
        let key: Vec<usize> = (0..self.code.handlers.len())
            .filter(|&i| (self.code.handlers[i].start..self.code.handlers[i].end).contains(&pc))
            .collect();
        if self.dispatch.contains_key(&key) {
            return Ok(key);
        }
        let f = self.f;
        let (saved_block, saved_stack) = (f.current(), std::mem::take(&mut self.stack));
        let block = f.block();
        let phi = f.phi(block, Ptr);
        f.in_flight(phi);
        self.dispatch.insert(key.clone(), Dispatch { block, phi, incoming: vec![] });
        f.switch_to(block);
        let e = f.wrap(phi);
        let mut caught = false;
        for &i in &key {
            let h = self.code.handlers[i].clone();
            self.stack = vec![e];
            if h.catch_type == 0 {
                let target = self.edge(h.target)?;
                f.jump(target);
                caught = true;
                break;
            }
            let name = self.at(self.file.class_name(h.catch_type))?;
            let class = self.load_class(&name)?;
            let matches = f.h("instanceof", &[e, f.addr(class.symbol())]).ne(0);
            let target = self.edge(h.target)?;
            let next = f.block();
            f.br(matches, target, next);
            f.switch_to(next);
        }
        if !caught {
            f.throw(e);
        }
        f.switch_to(saved_block);
        self.stack = saved_stack;
        Ok(key)
    }

    /// Throws `exc` from the current instruction; the current block ends.
    pub fn throw(&mut self, exc: V<'a>) -> Res<()> {
        let key = self.landing()?;
        let d = self.dispatch.get_mut(&key).expect("made by landing");
        d.incoming.push((self.f.current(), exc.v));
        self.f.jump(d.block);
        Ok(())
    }

    /// After a call: goes on if `exc` is null, throws it otherwise.
    pub fn check(&mut self, exc: V<'a>) -> Res<()> {
        let f = self.f;
        let key = self.landing()?;
        let next = f.block();
        let d = self.dispatch.get_mut(&key).expect("made by landing");
        d.incoming.push((f.current(), exc.v));
        f.br(exc.ne(0), d.block, next);
        f.switch_to(next);
        Ok(())
    }

    /// Throws the exception `make` builds if `cond` holds.
    fn guard(&mut self, cond: V<'a>, make: impl FnOnce(&'a Fb<'a>) -> V<'a>) -> Res<()> {
        let f = self.f;
        let (bad, ok) = (f.block(), f.block());
        f.br(cond, bad, ok);
        f.switch_to(bad);
        let e = make(f);
        self.throw(e)?;
        f.switch_to(ok);
        Ok(())
    }

    pub fn null_check(&mut self, v: V<'a>) -> Res<()> {
        self.guard(v.eq(0), |f| f.h("throw_npe", &[]))
    }

    /// Calls a Java function; an exception goes to the handlers.
    pub fn call(&mut self, symbol: &str, args: &[V<'a>], ret: Option<Type>) -> Res<V<'a>> {
        let (result, exc) = self.f.try_call(symbol, args, ret);
        self.check(exc)?;
        Ok(result)
    }

    /// Calls a Java function of the runtime.
    fn helper(&mut self, name: &str, args: &[V<'a>], ret: Option<Type>) -> Res<V<'a>> {
        let symbol = self.w.helper(name);
        self.call(&symbol, args, ret)
    }

    /// Initializes `class` if this may be its first use (JVMS 5.5): the
    /// class of the method and its superclasses are initialized already.
    pub fn init(&mut self, class: &Rc<ClassInfo>) -> Res<()> {
        if !class.needs_init || class.id == self.class.id || !class.is_interface() && self.class.is_subclass_of(class) {
            return Ok(());
        }
        let f = self.f;
        let (first, done) = (f.block(), f.block());
        let statics = f.addr(class.statics_symbol());
        if self.w.threads {
            // 3 once done (see `World::init_fn`), read in the order of the
            // stores of the thread that initialized the class.
            f.br(crate::threads::load(f, 1, statics).ne(3), first, done);
        } else {
            f.br(statics.load(I8, 0).ne(1), first, done);
        }
        f.switch_to(first);
        let (_, exc) = f.try_call(&self.w.init_fn(class), &[], None);
        self.check(exc)?;
        f.jump(done);
        f.switch_to(done);
        Ok(())
    }

    fn run(&mut self) -> Res<()> {
        let f = self.f;
        let insns = match bc::decode(&self.code.bytes) {
            Ok(i) => i,
            Err((pc, msg)) => {
                self.pc = pc;
                return self.err(msg);
            }
        };
        let index: HashMap<u32, usize> = insns.iter().enumerate().map(|(i, x)| (x.pc, i)).collect();
        for (i, x) in insns.iter().enumerate() {
            self.pc = x.pc;
            let mut targets: Vec<u32> = x.cases.iter().map(|c| c.1).collect();
            if x.is_branch() || matches!(x.op, bc::TABLESWITCH | bc::LOOKUPSWITCH) {
                targets.push(x.a as u32);
            }
            if x.is_branch() && x.op != bc::GOTO {
                match insns.get(i + 1) {
                    Some(next) => targets.push(next.pc),
                    None => return self.err("the code ends with a conditional branch"),
                }
            }
            for t in targets {
                if !index.contains_key(&t) {
                    return self.err(format!("a branch goes to {t}, inside an instruction"));
                }
                self.leaders.insert(t);
            }
        }
        for h in &self.code.handlers {
            if !index.contains_key(&h.target) {
                return self.err(format!("a handler starts at {}, inside an instruction", h.target));
            }
            self.leaders.insert(h.target);
        }

        // The parameters go to their local variables.
        self.pc = 0;
        let (params, _) = descriptor::method_type(&self.method.descriptor).expect("checked by the parser");
        let mut types: Vec<Type> = if self.method.access & cf::ACC_STATIC != 0 { vec![] } else { vec![Ptr] };
        types.extend(params.iter().map(|p| p.stack()));
        let mut n = 0;
        for (i, &t) in types.iter().enumerate() {
            self.local(n, t).store(0, f.param(i));
            n += if matches!(t, I64 | F64) { 2 } else { 1 };
        }
        if n > self.code.max_locals as u32 {
            return self.err("the parameters do not fit in the local variables");
        }
        self.constant_locals(&insns, n)?;
        let start = self.edge(0)?;
        f.jump(start);

        while let Some(pc) = self.work.pop() {
            let block = self.blocks.get_mut(&pc).expect("queued by edge");
            if std::mem::replace(&mut block.done, true) {
                continue;
            }
            f.switch_to(block.ir);
            self.stack = block.phis.iter().map(|&p| f.wrap(p)).collect();
            let mut i = index[&pc];
            self.last_string = None;
            self.known_locals = self.constant_locals.clone();
            loop {
                self.pc = insns[i].pc;
                if self.insn(&insns[i])? {
                    break;
                }
                self.last_string.take_if(|(at, _)| *at != self.pc);
                i += 1;
                let Some(next) = insns.get(i) else {
                    return self.err("control runs past the end of the code");
                };
                if self.leaders.contains(&next.pc) {
                    let target = self.edge(next.pc)?;
                    f.jump(target);
                    break;
                }
            }
        }

        for b in self.blocks.values() {
            for (i, &phi) in b.phis.iter().enumerate() {
                f.set_phi(phi, b.incoming.iter().map(|(from, values)| (*from, values[i])).collect());
            }
        }
        for d in self.dispatch.values() {
            f.set_phi(d.phi, d.incoming.clone());
        }
        Ok(())
    }

    fn binary(&mut self, ty: Type, op: impl FnOnce(V<'a>, V<'a>) -> V<'a>) -> Res<()> {
        let b = self.pop(ty)?;
        let a = self.pop(ty)?;
        self.push(op(a, b));
        Ok(())
    }

    /// A shift: the count is an `int`, of which 5 or 6 bits count.
    fn shift(&mut self, ty: Type, op: impl FnOnce(V<'a>, V<'a>) -> V<'a>) -> Res<()> {
        let count = self.pop(I32)?;
        let a = self.pop(ty)?;
        let count = (count & (ty.bits() as i64 - 1)).zext(ty);
        self.push(op(a, count));
        Ok(())
    }

    fn convert(&mut self, from: Type, op: impl FnOnce(V<'a>) -> V<'a>) -> Res<()> {
        let a = self.pop(from)?;
        self.push(op(a));
        Ok(())
    }

    /// `idiv`, `irem`, `ldiv`, `lrem`: a zero divisor throws; the smallest
    /// integer divided by -1 is itself, with a remainder of 0.
    fn divide(&mut self, ty: Type, rem: bool) -> Res<()> {
        let b = self.pop(ty)?;
        let a = self.pop(ty)?;
        self.guard(b.eq(0), |f| f.h("throw_arith", &[]))?;
        let f = self.f;
        let minus_one = b.eq(-1);
        let safe = f.select(minus_one, f.iconst(ty, 1), b);
        self.push(if rem { a.srem(safe) } else { f.select(minus_one, a.neg(), a.sdiv(safe)) });
        Ok(())
    }

    /// `fcmpl`, `fcmpg`, `dcmpl`, `dcmpg`: -1, 0 or 1; `nan` when an
    /// operand is NaN.
    fn float_compare(&mut self, ty: Type, nan: i64) -> Res<()> {
        let b = self.pop(ty)?;
        let a = self.pop(ty)?;
        let f = self.f;
        let (minus, zero, one) = (f.i32(-1), f.i32(0), f.i32(1));
        self.push(if nan > 0 {
            f.select(a.folt(b), minus, f.select(a.foeq(b), zero, one))
        } else {
            f.select(a.fogt(b), one, f.select(a.foeq(b), zero, minus))
        });
        Ok(())
    }

    /// The address of the element `index` of `array`, after the checks.
    fn element(&mut self, array: V<'a>, index: V<'a>, size: i64) -> Res<V<'a>> {
        self.null_check(array)?;
        let len = self.f.len(array);
        self.guard(index.uge(len), |f| f.h("throw_index", &[index, len]))?;
        Ok(self.f.data(array).index(index, size))
    }

    fn array_load(&mut self, storage: Type, unsigned: bool) -> Res<()> {
        let index = self.pop(I32)?;
        let array = self.pop(Ptr)?;
        let v = self.element(array, index, storage.bytes() as i64)?.load(storage, 0);
        self.push(widen(v, unsigned));
        Ok(())
    }

    fn array_store(&mut self, storage: Type) -> Res<()> {
        let value = self.pop(stack_type(storage))?;
        let index = self.pop(I32)?;
        let array = self.pop(Ptr)?;
        let at = self.element(array, index, storage.bytes() as i64)?;
        if storage == Ptr {
            self.helper("store_check", &[array, value], None)?;
        }
        at.store(0, value.trunc(storage));
        Ok(())
    }

    /// A conditional branch to `target`, else to the next instruction.
    fn branch(&mut self, cond: V<'a>, target: u32, next: u32) -> Res<bool> {
        let then = self.edge(target)?;
        let other = self.edge(next)?;
        if then == other {
            self.f.jump(then);
        } else {
            self.f.br(cond, then, other);
        }
        Ok(true)
    }

    /// The class a `Class` constant names.
    fn class_at(&mut self, index: i32) -> Res<Rc<ClassInfo>> {
        let name = self.at(self.file.class_name(index as u16))?;
        self.load_class(&name)
    }

    fn field(&mut self, op: u8, index: i32) -> Res<()> {
        let f = self.f;
        let (class, name, desc, _) = self.at(self.file.member_ref(index as u16))?;
        let is_static = op <= bc::GETSTATIC + 1;
        if !is_static {
            self.foreign_super(&class, &name)?;
        }
        let class = self.load_class(&class)?;
        let mut found = self.w.find_field(&class, &name, &desc);
        if found.is_none()
            && op == bc::GETSTATIC
            && let Some(value) = crate::subst::library_static(&class.name, &name)
        {
            self.push(f.i32(value));
            return Ok(());
        }
        if found.is_none() && is_static {
            // A static field the JDK gives a class of the library.
            found = self.at(self.w.companion(&class))?.and_then(|c| self.w.find_field(&c, &name, &desc));
        }
        let Some((owner, i)) = found else {
            let shown = descriptor::dotted(&class.name);
            if self.class.file.is_none() && class.file.is_none() {
                // The bytecode the JDK has for a class of the library.
                return self.err(format!(
                    "the field {name} the JDK gives {shown} is not in the class library: \
                     this method of the JDK is not supported"
                ));
            }
            return self.err(format!("the class {shown} has no field {name} of type {desc}"));
        };
        let field = &owner.fields[i];
        let (storage, offset) = (field.ty.storage(), field.offset as i32);
        // The bytecode the JDK has for a class of the library sees the
        // objects of the library, whose fields are not those of the JDK.
        if !field.is_static
            && self.class.file.is_none()
            && owner.file.is_none()
            && !crate::subst::same_field(&owner.name, &name)
        {
            return self.err(format!(
                "the field {name} of {} is not the one of the JDK: this method of the JDK is not supported",
                descriptor::dotted(&owner.name)
            ));
        }
        if is_static != field.is_static {
            return self.err(format!(
                "the field {}.{name} is {}static",
                descriptor::dotted(&owner.name),
                if is_static { "not " } else { "" }
            ));
        }
        let of_jdk = owner.file.is_some_and(|file| file >= self.w.input.len());
        if op == bc::GETSTATIC
            && of_jdk
            && let Some(value) = crate::subst::static_int(&owner.name, &name)
        {
            // An `int` up to JDK 22, a `long` since.
            self.push(if desc == "J" { f.i64(value) } else { f.i32(value) });
            return Ok(());
        }
        if is_static && field.constant.is_none() && of_jdk && crate::subst::no_initializer(&owner.name) {
            return self.err(format!(
                "the static field {}.{name} is not supported: the initializer of its class is cut",
                descriptor::dotted(&owner.name)
            ));
        }
        let is_put = (op - bc::GETSTATIC) % 2 == 1;
        let value = if is_put { Some(self.pop(field.ty.stack())?) } else { None };
        let base = if is_static {
            self.init(&owner)?;
            f.addr(owner.statics_symbol())
        } else {
            let object = self.pop(Ptr)?;
            self.null_check(object)?;
            object
        };
        // With threads, a volatile field is read and written atomically,
        // in a sequentially consistent order.
        let volatile = self.w.threads
            && owner
                .file
                .and_then(|i| self.w.file(i).ok())
                .is_some_and(|c| c.fields.iter().any(|x| x.name == name && x.access & cf::ACC_VOLATILE != 0));
        match value {
            Some(v) => {
                let v = if field.ty == JType::Boolean { v & 1 } else { v };
                if volatile {
                    crate::threads::store_typed(f, base.offset(offset as i64), v.trunc(storage));
                } else {
                    base.store(offset, v.trunc(storage));
                }
            }
            None if volatile => {
                let v = crate::threads::load_typed(f, storage, base.offset(offset as i64));
                self.push(widen(v, field.ty.unsigned()))
            }
            None => self.push(widen(base.load(storage, offset), field.ty.unsigned())),
        }
        Ok(())
    }

    /// `Class.forName` of a constant: the class if the program, the class
    /// library or the JDK has it, as the class loader would find it, and
    /// `ClassNotFoundException` if none has. No class is looked for while
    /// the program runs, so that any other name is refused.
    fn for_name(&mut self) -> Res<()> {
        let f = self.f;
        let Some((_, text)) = self.last_string.take() else {
            return self
                .err("Class.forName of a name that is not a constant: no class is loaded while the program runs");
        };
        self.pop(Ptr)?;
        let name = text.replace('.', "/");
        let primitive = crate::world::PRIMITIVES.contains(&&*name);
        if primitive || text.contains(['/', '[']) || !self.at(self.w.exists(&name))? {
            if text.starts_with('[') {
                return self.err(format!("Class.forName of the array class {text} is not supported"));
            }
            // Only a JDK knows whether it has a class of its packages.
            let of_a_jdk = ["java/", "javax/", "jdk/", "sun/", "com/sun/"].iter().any(|p| name.starts_with(p));
            if of_a_jdk && !primitive && !self.w.has_jdk() {
                return self.err(format!("Class.forName of {text}, which is not in the class library"));
            }
            let message = f.addr(self.w.str(&text));
            self.guard(f.i32(1), |f| f.exception("java/lang/ClassNotFoundException", message))?;
            self.push(f.null());
            return Ok(());
        }
        let class = self.load_class(&name)?;
        self.load_class("java/lang/Class")?;
        self.init(&class)?;
        self.push(f.addr(class.symbol()));
        Ok(())
    }

    /// A call of the method `name` `desc` of an interface of
    /// `jdk.internal.access`, whose receiver is null here: the static
    /// method that does its work, or an error (see
    /// [`crate::subst::shared_secret`]).
    fn shared_secret(&mut self, target: Option<(&str, &str)>, interface: &str, name: &str, desc: &str) -> Res<()> {
        let Some((class, name)) = target else {
            return self.err(format!(
                "{}.{name}{desc} is not supported: the access to the inside of the classes of the JDK \
                 (jdk.internal.access.SharedSecrets)",
                descriptor::dotted(interface)
            ));
        };
        let Some((params, ret)) = descriptor::method_type(desc) else {
            return self.err(format!("bad method descriptor {desc}"));
        };
        let mut args = vec![];
        for p in params.iter().rev() {
            args.push(self.pop(p.stack())?);
        }
        args.reverse();
        self.pop(Ptr)?;
        let class = self.load_class(class)?;
        let ret = (ret != JType::Void).then(|| ret.stack());
        let found = self.w.find_method(&class, name, desc).filter(|(c, m)| c.methods[*m].is_static());
        let result = if let Some((owner, m)) = found {
            self.init(&owner)?;
            self.call(&self.w.method_fn(&owner, m), &args, ret)?
        } else {
            // An instance method that no class overrides, of the object
            // the first argument is: the same descriptor without it.
            let own = params.first().map(|p| format!("({}", &desc[1 + p.descriptor().len()..]));
            let Some((owner, m)) =
                own.and_then(|own| self.w.find_method(&class, name, &own)).filter(|(c, m)| !c.methods[*m].is_static())
            else {
                return self.err(format!("{}.{name}{desc} is not a static method", descriptor::dotted(&class.name)));
            };
            self.null_check(args[0])?;
            self.call(&self.w.method_fn(&owner, m), &args, ret)?
        };
        if ret.is_some() {
            self.push(result);
        }
        Ok(())
    }

    /// Whether the code is that of the JDK: of a class of the JDK, or
    /// the bytecode the JDK has for a class of the library.
    fn of_jdk(&self) -> bool {
        self.class.file.is_none_or(|file| file >= self.w.input.len())
    }

    /// Pops the arguments of a call of `desc`, the receiver too unless
    /// `is_static`; gives them in order.
    fn pop_args(&mut self, desc: &str, is_static: bool) -> Res<Vec<V<'a>>> {
        let Some((params, _)) = descriptor::method_type(desc) else {
            return self.err(format!("bad method descriptor {desc}"));
        };
        let mut args = vec![];
        for p in params.iter().rev() {
            args.push(self.pop(p.stack())?);
        }
        if !is_static {
            args.push(self.pop(Ptr)?);
        }
        args.reverse();
        Ok(args)
    }

    /// The constant `v` is known to be, if any.
    fn known(&self, v: V<'a>) -> Option<Known> {
        self.known.get(&v.v).cloned()
    }

    /// The offset of the instance field `name` of the class `class`, for
    /// `Unsafe.objectFieldOffset` and `VarHandle`s.
    fn field_offset(&mut self, class: &str, name: &str) -> Res<i64> {
        let c = self.load_class(class)?;
        let Some(field) = c.field(name) else {
            return self.err(format!("the class {} has no instance field {name}", descriptor::dotted(class)));
        };
        if c.file.is_none() && !crate::subst::same_field(class, name) {
            return self.err(format!(
                "the field {name} of {} in the class library is not the one of the JDK: \
                 the access to it by its offset is not supported",
                descriptor::dotted(class)
            ));
        }
        Ok(field.offset as i64)
    }

    /// The calls of the JDK through which it reaches memory (see
    /// `atomics`): `Unsafe.objectFieldOffset` and what gives the field
    /// it is asked for, the `VarHandle`s and their access modes. Whether
    /// the call was one of them, and is translated.
    fn memory_access(&mut self, op: u8, class: &str, name: &str, desc: &str) -> Res<bool> {
        let f = self.f;
        match (class, name, desc) {
            ("jdk/internal/misc/Unsafe", "objectFieldOffset", _) => {
                let args = self.pop_args(desc, false)?;
                let field = match (args.get(1).and_then(|a| self.known(*a)), args.get(2).and_then(|a| self.known(*a))) {
                    (Some(Known::Field(class, name)), None) => Some((class, name)),
                    (Some(Known::Class(class)), Some(Known::Str(name))) => Some((class, name)),
                    _ => None,
                };
                let Some((class, name)) = field else {
                    return self.err(
                        "Unsafe.objectFieldOffset of a field that is not a constant: fields are not looked for \
                         while the program runs",
                    );
                };
                let offset = self.field_offset(&class, &name)?;
                self.push(f.i64(offset));
            }
            ("java/lang/Class", "getDeclaredField", "(Ljava/lang/String;)Ljava/lang/reflect/Field;")
                if self.of_jdk() =>
            {
                let args = self.pop_args(desc, false)?;
                let (Some(Known::Class(class)), Some(Known::Str(name))) = (self.known(args[0]), self.known(args[1]))
                else {
                    return self.err("Class.getDeclaredField is not supported: reflection (java.lang.reflect)");
                };
                let c = self.load_class(&class)?;
                let is_static = c.field(&name).is_none() && c.fields.iter().any(|x| x.is_static && x.name == name);
                if !is_static {
                    self.field_offset(&class, &name)?;
                }
                // The field is only given to `Unsafe.objectFieldOffset`, or
                // to `staticFieldBase` and `staticFieldOffset`: anything
                // else would be reflection, which is cut.
                let v = f.null();
                self.known.insert(v.v, if is_static { Known::Static(class, name) } else { Known::Field(class, name) });
                self.push(v);
            }
            // The place of a static field (`ForkJoinPool.poolIds`): the
            // statics of its class, initialized, and the offset in them.
            ("jdk/internal/misc/Unsafe", "staticFieldBase" | "staticFieldOffset", _) => {
                let args = self.pop_args(desc, false)?;
                let Some(Known::Static(class, field)) = args.get(1).and_then(|a| self.known(*a)) else {
                    return self.err(format!(
                        "Unsafe.{name} of a field that is not a constant static field: fields are not looked for \
                         while the program runs"
                    ));
                };
                let c = self.load_class(&class)?;
                let offset = c.fields.iter().find(|x| x.is_static && x.name == field).map(|x| x.offset as i64);
                let Some(offset) = offset else {
                    return self.err(format!("the class {} has no static field {field}", descriptor::dotted(&class)));
                };
                if name == "staticFieldBase" {
                    self.init(&c)?;
                    self.push(f.addr(c.statics_symbol()));
                } else {
                    self.push(f.i64(offset));
                }
            }
            (
                "java/lang/invoke/MethodHandles",
                "lookup" | "privateLookupIn",
                "()Ljava/lang/invoke/MethodHandles$Lookup;"
                | "(Ljava/lang/Class;Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;",
            ) if self.of_jdk() => {
                // A lookup is only asked for its `VarHandle`s, below.
                let args = self.pop_args(desc, true)?;
                let class = match args.first() {
                    Some(class) => match self.known(*class) {
                        Some(Known::Class(class)) => class,
                        _ => return self.err("MethodHandles.privateLookupIn of a class that is not a constant"),
                    },
                    None => self.class.name.clone(),
                };
                let v = f.null();
                self.known.insert(v.v, Known::Lookup(class));
                self.push(v);
            }
            (
                "java/lang/invoke/MethodHandles$Lookup" | "jdk/internal/invoke/MhUtil",
                "findVarHandle" | "findStaticVarHandle",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"
                | "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"
                | "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)\
                   Ljava/lang/invoke/VarHandle;",
            ) if self.of_jdk() => {
                // The lookup, then the class unless it is that of the
                // lookup (`MhUtil` of JDK 25), the name and the type.
                let args = self.pop_args(desc, class != "java/lang/invoke/MethodHandles$Lookup")?;
                let known: Vec<Option<Known>> = args.iter().map(|a| self.known(*a)).collect();
                let field = match &known[..] {
                    [_, Some(Known::Class(class)), Some(Known::Str(field)), _] => Some((class.clone(), field.clone())),
                    [Some(Known::Lookup(class)), Some(Known::Str(field)), _] => Some((class.clone(), field.clone())),
                    _ => None,
                };
                let Some((class, field)) = field else {
                    return self.err(format!("MethodHandles.Lookup.{name} of a field that is not a constant"));
                };
                let handle = if name == "findVarHandle" {
                    let offset = self.field_offset(&class, &field)?;
                    self.w.var_handle(&format!("{class}.{field}"), offset, None)
                } else {
                    let c = self.load_class(&class)?;
                    let Some(info) = c.fields.iter().find(|x| x.is_static && x.name == field) else {
                        return self
                            .err(format!("the class {} has no static field {field}", descriptor::dotted(&class)));
                    };
                    let offset = info.offset as i64;
                    self.init(&c)?;
                    self.w.var_handle(&format!("{class}.{field}"), offset, Some(c.statics_symbol()))
                };
                let handle = self.at(handle)?;
                self.push(f.addr(handle));
            }
            (
                "java/lang/invoke/MethodHandles",
                "arrayElementVarHandle",
                "(Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;",
            ) if self.of_jdk() => {
                let args = self.pop_args(desc, true)?;
                let Some(Known::Class(class)) = self.known(args[0]) else {
                    return self.err("MethodHandles.arrayElementVarHandle of a class that is not a constant");
                };
                if crate::atomics::element_size(&class) == 0 {
                    return self.err(format!("{} is not an array class", descriptor::dotted(&class)));
                }
                let handle = self.at(self.w.var_handle(&class, ARRAY_DATA as i64, None))?;
                self.push(f.addr(handle));
            }
            ("java/lang/invoke/VarHandle", _, _)
                if op == bc::INVOKEVIRTUAL
                    && self.of_jdk()
                    && let Some(access) = crate::atomics::handle_access(name) =>
            {
                self.handle_access(access, name, desc)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// An access mode of a `VarHandle` (see `atomics`): the descriptor of
    /// the call says what the handle reaches, a static field (no
    /// coordinate), a field of an object (one) or an element of an array
    /// (two).
    fn handle_access(&mut self, access: crate::atomics::Op, name: &str, desc: &str) -> Res<()> {
        let f = self.f;
        let Some((params, ret)) = descriptor::method_type(desc) else {
            return self.err(format!("bad method descriptor {desc}"));
        };
        let Some(ty) = crate::atomics::value_type(access, &params, &ret) else {
            return self.err(format!("VarHandle.{name}{desc} is not supported"));
        };
        let coordinates = params.len().checked_sub(access.values()).unwrap_or(usize::MAX);
        let args = self.pop_args(desc, false)?;
        let handle = args[0];
        self.null_check(handle)?;
        let offset = handle.load(I64, 8);
        let at = match coordinates {
            0 => handle.load(Ptr, 16).offset(offset),
            1 => {
                self.null_check(args[1])?;
                args[1].offset(offset)
            }
            2 if params[1] == JType::Int => {
                let JType::Ref(array) = &params[0] else {
                    return self.err(format!("VarHandle.{name}{desc}: the first coordinate is not an array"));
                };
                let size = crate::atomics::element_size(array);
                if size == 0 {
                    return self.err(format!("VarHandle.{name}{desc}: the first coordinate is not an array"));
                }
                let (array, index) = (args[1], args[2]);
                self.null_check(array)?;
                let len = f.len(array);
                self.guard(index.uge(len), |f| f.h("throw_index", &[index, len]))?;
                if ty.is_ref() && access != crate::atomics::Op::Get {
                    let stored = args[args.len() - 1];
                    self.helper("store_check", &[array, stored], None)?;
                }
                array.offset(offset).index(index, size)
            }
            _ => return self.err(format!("VarHandle.{name}{desc} is not supported")),
        };
        let values = &args[args.len() - access.values()..];
        if let Some(v) = crate::atomics::access(f, access, &ty, at, values)
            && ret != JType::Void
        {
            self.push(v);
        }
        Ok(())
    }

    fn invoke(&mut self, op: u8, index: i32) -> Res<()> {
        let f = self.f;
        let (class_name, name, desc, _) = self.at(self.file.member_ref(index as u16))?;
        if let Some(target) = crate::subst::shared_secret(&class_name, &name, &desc) {
            return self.shared_secret(target, &class_name, &name, &desc);
        }
        if self.memory_access(op, &class_name, &name, &desc)? {
            return Ok(());
        }
        if op != 0xb8 {
            self.foreign_super(&class_name, &format!("{name}{desc}"))?;
        }
        let class = self.load_class(&class_name)?;
        let Some((params, ret)) = descriptor::method_type(&desc) else {
            return self.err(format!("bad method descriptor {desc}"));
        };
        let shown = format!("{}.{name}{desc}", descriptor::dotted(&class.name));
        let is_static = op == 0xb8;
        if is_static && shown == "java.lang.Class.forName(Ljava/lang/String;)Ljava/lang/Class;" {
            return self.for_name();
        }
        let of_a_subclass =
            self.method.name == "<init>" && self.class.id != class.id && self.class.is_subclass_of(&class);
        if op == 0xb7
            && name == "<init>"
            && class.library
            && !of_a_subclass
            && let Some(why) = crate::subst::no_instances(&class, self.w.threads)
        {
            // The constructor of an object that `new` did not make: the
            // program ended there.
            for p in params.iter().rev() {
                self.pop(p.stack())?;
            }
            self.pop(Ptr)?;
            f.unsupported(why);
            return Ok(());
        }
        let of_the_program = self.class.file.is_some_and(|file| file < self.w.input.len());
        if is_static
            && of_the_program
            && let Some(why) = self.at(self.w.machine_math(&class.name, &name, &desc))?
        {
            return self.err(format!("{shown} is not supported: {why}"));
        }
        let Some((mut owner, mut m)) = self.w.find_method(&class, &name, &desc) else {
            // A static method the library lacks: the one of the JDK.
            if is_static && let Some(symbol) = self.at(self.w.jdk_static(&class, &name, &desc))? {
                let mut args = vec![];
                for p in params.iter().rev() {
                    args.push(self.pop(p.stack())?);
                }
                args.reverse();
                self.init(&class)?;
                let ret = (ret != JType::Void).then(|| ret.stack());
                let result = self.call(&symbol, &args, ret)?;
                if ret.is_some() {
                    self.push(result);
                }
                return Ok(());
            }
            // An instance method a final class of the library lacks.
            if !is_static && let Some(symbol) = self.at(self.w.jdk_instance(&class, &name, &desc))? {
                let mut args = vec![];
                for p in params.iter().rev() {
                    args.push(self.pop(p.stack())?);
                }
                args.push(self.pop(Ptr)?);
                args.reverse();
                self.null_check(args[0])?;
                let ret = (ret != JType::Void).then(|| ret.stack());
                let result = self.call(&symbol, &args, ret)?;
                if ret.is_some() {
                    self.push(result);
                }
                return Ok(());
            }
            let place = if class.library { "the class library" } else { "the program" };
            return self.err(format!("{shown} is not in {place}"));
        };
        if owner.methods[m].is_static() != is_static {
            return self.err(format!("{shown} is {}static", if is_static { "not " } else { "" }));
        }
        let mut args = vec![];
        for p in params.iter().rev() {
            args.push(self.pop(p.stack())?);
        }
        if !is_static {
            args.push(self.pop(Ptr)?);
        }
        args.reverse();
        let ret = (ret != JType::Void).then(|| ret.stack());
        let result = if is_static {
            self.init(&owner)?;
            self.call(&self.w.method_fn(&owner, m), &args, ret)?
        } else {
            self.null_check(args[0])?;
            let method = &owner.methods[m];
            let direct = op == 0xb7
                || method.access & (cf::ACC_PRIVATE | cf::ACC_FINAL) != 0
                || owner.access & cf::ACC_FINAL != 0 && !owner.is_array();
            if op == 0xb7
                && name != "<init>"
                && !class.is_interface()
                && class.id != self.class.id
                && self.class.is_subclass_of(&class)
                && let Some(parent) = &self.class.super_class
            {
                // `super.m()`: the method of the superclass (JVMS
                // `invokespecial`).
                match self.w.find_method(parent, &name, &desc) {
                    Some(found) => (owner, m) = found,
                    None => return self.err(format!("{shown} is not in a superclass")),
                }
            }
            if direct {
                if matches!(owner.methods[m].body, Body::Abstract) {
                    return self.err(format!("{shown} is abstract and is called directly"));
                }
                // The receiver of a constructor and of `super.m()` exists;
                // another one is of `class`, if the program makes any.
                let function = match op {
                    0xb7 => self.w.method_fn(&owner, m),
                    _ => self.w.instance_fn(&class, &owner, m),
                };
                self.call(&function, &args, ret)?
            } else {
                let object_class = args[0].load(Ptr, 0);
                let target = if op == 0xb9 && owner.is_interface() {
                    let selector = self.w.selector(&name, &desc);
                    f.h("itable", &[object_class, f.i64(selector as i64)])
                } else {
                    // A method of a class, `Object` for one called through
                    // an interface.
                    let Some(slot) = class.vslot(&name, &desc) else {
                        return self.err(format!("{shown} is not a virtual method"));
                    };
                    self.w.call_virtual(&name, &desc);
                    object_class.load(Ptr, CLASS_VTABLE + 8 * slot as i32)
                };
                let (ir_ret, _) = crate::emit::signature(ret, true);
                let call = f.push(Inst::CallInd(target.v, args.iter().map(|a| a.v).collect(), false), ir_ret);
                f.virtual_call(call, &name, &desc);
                let exc = match ret {
                    None => call,
                    Some(_) => f.push(Inst::Result(call, 1), Some(Ptr)),
                };
                f.in_flight(exc);
                self.check(f.wrap(exc))?;
                f.wrap(call)
            }
        };
        if ret.is_some() {
            self.push(result);
        }
        Ok(())
    }

    /// Finds the local variables (from `first`, after the parameters)
    /// that are stored once in the method, a class constant (`ldc`): as
    /// the verifier sees that every load follows a store, they hold that
    /// class wherever they are read (see [`Tx::constant_locals`]).
    fn constant_locals(&mut self, insns: &[bc::Insn], first: u32) -> Res<()> {
        let mut stores: HashMap<u32, (usize, u32)> = HashMap::new();
        for (i, x) in insns.iter().enumerate() {
            let slot = match x.op {
                0x36..=0x3a | bc::IINC => x.a as u32,
                0x3b..=0x4e => ((x.op - 0x3b) % 4) as u32,
                _ => continue,
            };
            // A `long` or a `double` takes two.
            let two = matches!(x.op, 0x37 | 0x39 | 0x3f..=0x42 | 0x47..=0x4a);
            for n in [Some(slot), two.then_some(slot + 1)].into_iter().flatten() {
                stores.entry(n).or_insert((i, 0)).1 += 1;
            }
        }
        for (n, (i, count)) in stores {
            let x = &insns[i];
            let is_astore = x.op == bc::ASTORE || matches!(x.op, 0x4b..=0x4e);
            // A store that a branch reaches may store what another path
            // left on the stack.
            if count != 1 || n < first || !is_astore || i == 0 || self.leaders.contains(&x.pc) {
                continue;
            }
            let ldc = &insns[i - 1];
            if !matches!(ldc.op, bc::LDC | bc::LDC_W) {
                continue;
            }
            if let Constant::Class(_) = self.at(self.file.constant(ldc.a as u16))? {
                let class = self.class_at(ldc.a)?;
                self.constant_locals.insert(n, Known::Class(class.name.clone()));
            }
        }
        Ok(())
    }

    fn constant(&mut self, index: i32, wide: bool) -> Res<()> {
        let f = self.f;
        let v = match (self.at(self.file.constant(index as u16))?, wide) {
            (Constant::Integer(x), false) => f.i32(*x as i64),
            (Constant::Float(x), false) => f.fconst(F32, *x as f64),
            (Constant::Long(x), true) => f.i64(*x),
            (Constant::Double(x), true) => f.fconst(F64, *x),
            (Constant::String(s), false) => {
                let units = self.at(self.file.utf16(*s))?;
                let text = String::from_utf16_lossy(&units);
                self.last_string = Some((self.pc, text.clone()));
                let v = f.addr(self.w.string(&units));
                self.known.insert(v.v, Known::Str(text));
                v
            }
            (Constant::Class(_), false) => {
                self.load_class("java/lang/Class")?;
                let class = self.class_at(index)?;
                let v = f.addr(class.symbol());
                self.known.insert(v.v, Known::Class(class.name.clone()));
                v
            }
            (Constant::MethodHandle(..), false) => return self.err("ldc of a method handle is not supported"),
            (Constant::MethodType(_), false) => return self.err("ldc of a method type is not supported"),
            (Constant::Dynamic(..), _) => return self.err("dynamically computed constants are not supported"),
            _ => return self.err(format!("ldc of the constant {index}, which cannot be loaded")),
        };
        self.push(v);
        Ok(())
    }

    /// Whether the value on the stack takes two entries in the JVM.
    fn wide(v: V<'a>) -> bool {
        matches!(v.ty(), I64 | F64)
    }

    /// Translates one instruction; `true` when control does not go on to
    /// the next one.
    fn insn(&mut self, x: &Insn) -> Res<bool> {
        let f = self.f;
        let a = x.a;
        // With threads, a branch back is where a thread stops for a
        // collection (see `threads`).
        let switch = matches!(x.op, bc::TABLESWITCH | bc::LOOKUPSWITCH);
        if self.w.threads && (x.is_branch() || switch) && ((a as u32) <= x.pc || x.cases.iter().any(|c| c.1 <= x.pc)) {
            crate::threads::poll(f);
        }
        match x.op {
            0x00 => {}
            0x01 => self.push(f.null()),
            0x02..=0x08 => self.push(f.i32(x.op as i64 - 3)),
            0x09 | 0x0a => self.push(f.i64(x.op as i64 - 9)),
            0x0b..=0x0d => self.push(f.fconst(F32, (x.op - 0x0b) as f64)),
            0x0e | 0x0f => self.push(f.fconst(F64, (x.op - 0x0e) as f64)),
            bc::BIPUSH | bc::SIPUSH => self.push(f.i32(a as i64)),
            bc::LDC | bc::LDC_W => self.constant(a, false)?,
            bc::LDC2_W => self.constant(a, true)?,
            // Loads and stores of local variables.
            0x15..=0x2d => {
                let (kind, n) = if x.op <= 0x19 {
                    (x.op - 0x15, a as u32)
                } else {
                    ((x.op - 0x1a) / 4, ((x.op - 0x1a) % 4) as u32)
                };
                let ty = [I32, I64, F32, F64, Ptr][kind as usize];
                let v = self.local(n, ty).load(ty, 0);
                if let Some(k) = self.known_locals.get(&n).filter(|_| ty == Ptr) {
                    self.known.insert(v.v, k.clone());
                }
                self.push(v);
            }
            0x36..=0x4e => {
                let (kind, n) = if x.op <= 0x3a {
                    (x.op - 0x36, a as u32)
                } else {
                    ((x.op - 0x3b) / 4, ((x.op - 0x3b) % 4) as u32)
                };
                let ty = [I32, I64, F32, F64, Ptr][kind as usize];
                let v = self.pop(ty)?;
                self.local(n, ty).store(0, v);
                if matches!(ty, I64 | F64) {
                    self.known_locals.remove(&(n + 1));
                }
                match self.known(v).filter(|_| ty == Ptr) {
                    Some(k) => self.known_locals.insert(n, k),
                    None => self.known_locals.remove(&n),
                };
            }
            0x2e => self.array_load(I32, false)?,
            0x2f => self.array_load(I64, false)?,
            0x30 => self.array_load(F32, false)?,
            0x31 => self.array_load(F64, false)?,
            0x32 => self.array_load(Ptr, false)?,
            0x33 => self.array_load(I8, false)?,
            0x34 => self.array_load(I16, true)?,
            0x35 => self.array_load(I16, false)?,
            0x4f => self.array_store(I32)?,
            0x50 => self.array_store(I64)?,
            0x51 => self.array_store(F32)?,
            0x52 => self.array_store(F64)?,
            0x53 => self.array_store(Ptr)?,
            0x54 => self.array_store(I8)?,
            0x55 | 0x56 => self.array_store(I16)?,
            // The stack (JVMS 6.5, `pop` to `swap`): a long or a double is
            // one value here and two entries there.
            0x57 => {
                let v = self.pop_any()?;
                if Self::wide(v) {
                    return self.err("pop of a long or a double");
                }
            }
            0x58 => {
                let v = self.pop_any()?;
                if !Self::wide(v) {
                    self.pop_any()?;
                }
            }
            0x59 => {
                let v = self.pop_any()?;
                self.stack.extend([v, v]);
            }
            0x5a => {
                let v1 = self.pop_any()?;
                let v2 = self.pop_any()?;
                self.stack.extend([v1, v2, v1]);
            }
            0x5b => {
                let v1 = self.pop_any()?;
                let v2 = self.pop_any()?;
                if Self::wide(v2) {
                    self.stack.extend([v1, v2, v1]);
                } else {
                    let v3 = self.pop_any()?;
                    self.stack.extend([v1, v3, v2, v1]);
                }
            }
            0x5c => {
                let v1 = self.pop_any()?;
                if Self::wide(v1) {
                    self.stack.extend([v1, v1]);
                } else {
                    let v2 = self.pop_any()?;
                    self.stack.extend([v2, v1, v2, v1]);
                }
            }
            0x5d => {
                let v1 = self.pop_any()?;
                let v2 = self.pop_any()?;
                if Self::wide(v1) {
                    self.stack.extend([v1, v2, v1]);
                } else {
                    let v3 = self.pop_any()?;
                    self.stack.extend([v2, v1, v3, v2, v1]);
                }
            }
            0x5e => {
                let v1 = self.pop_any()?;
                let v2 = self.pop_any()?;
                if Self::wide(v1) && Self::wide(v2) {
                    self.stack.extend([v1, v2, v1]);
                } else if Self::wide(v1) {
                    let v3 = self.pop_any()?;
                    self.stack.extend([v1, v3, v2, v1]);
                } else {
                    let v3 = self.pop_any()?;
                    if Self::wide(v3) {
                        self.stack.extend([v2, v1, v3, v2, v1]);
                    } else {
                        let v4 = self.pop_any()?;
                        self.stack.extend([v2, v1, v4, v3, v2, v1]);
                    }
                }
            }
            0x5f => {
                let v1 = self.pop_any()?;
                let v2 = self.pop_any()?;
                self.stack.extend([v1, v2]);
            }
            // Arithmetic: integers wrap.
            0x60 => self.binary(I32, |a, b| a + b)?,
            0x61 => self.binary(I64, |a, b| a + b)?,
            0x62 => self.binary(F32, |a, b| a.fadd(b))?,
            0x63 => self.binary(F64, |a, b| a.fadd(b))?,
            0x64 => self.binary(I32, |a, b| a - b)?,
            0x65 => self.binary(I64, |a, b| a - b)?,
            0x66 => self.binary(F32, |a, b| a.fsub(b))?,
            0x67 => self.binary(F64, |a, b| a.fsub(b))?,
            0x68 => self.binary(I32, |a, b| a * b)?,
            0x69 => self.binary(I64, |a, b| a * b)?,
            0x6a => self.binary(F32, |a, b| a.fmul(b))?,
            0x6b => self.binary(F64, |a, b| a.fmul(b))?,
            0x6c => self.divide(I32, false)?,
            0x6d => self.divide(I64, false)?,
            0x6e => self.binary(F32, |a, b| a.fdiv(b))?,
            0x6f => self.binary(F64, |a, b| a.fdiv(b))?,
            0x70 => self.divide(I32, true)?,
            0x71 => self.divide(I64, true)?,
            0x72 => self.binary(F32, |a, b| a.f.h("fmod", &[a.fext(), b.fext()]).ftrunc())?,
            0x73 => self.binary(F64, |a, b| a.f.h("fmod", &[a, b]))?,
            0x74 => self.convert(I32, |a| a.neg())?,
            0x75 => self.convert(I64, |a| a.neg())?,
            0x76 => self.convert(F32, |a| a.neg())?,
            0x77 => self.convert(F64, |a| a.neg())?,
            0x78 => self.shift(I32, |a, n| a << n)?,
            0x79 => self.shift(I64, |a, n| a << n)?,
            0x7a => self.shift(I32, |a, n| a >> n)?,
            0x7b => self.shift(I64, |a, n| a >> n)?,
            0x7c => self.shift(I32, |a, n| a.lshr(n))?,
            0x7d => self.shift(I64, |a, n| a.lshr(n))?,
            0x7e => self.binary(I32, |a, b| a & b)?,
            0x7f => self.binary(I64, |a, b| a & b)?,
            0x80 => self.binary(I32, |a, b| a | b)?,
            0x81 => self.binary(I64, |a, b| a | b)?,
            0x82 => self.binary(I32, |a, b| a ^ b)?,
            0x83 => self.binary(I64, |a, b| a ^ b)?,
            bc::IINC => {
                let slot = self.local(a as u32, I32);
                slot.store(0, slot.load(I32, 0) + x.b as i64);
            }
            // Conversions.
            0x85 => self.convert(I32, |a| a.long())?,
            0x86 => self.convert(I32, |a| a.to_float(F32))?,
            0x87 => self.convert(I32, |a| a.to_float(F64))?,
            0x88 => self.convert(I64, |a| a.int())?,
            0x89 => self.convert(I64, |a| a.to_float(F32))?,
            0x8a => self.convert(I64, |a| a.to_float(F64))?,
            0x8b => self.convert(F32, |a| a.to_int(I32))?,
            0x8c => self.convert(F32, |a| a.to_int(I64))?,
            0x8d => self.convert(F32, |a| a.fext())?,
            0x8e => self.convert(F64, |a| a.to_int(I32))?,
            0x8f => self.convert(F64, |a| a.to_int(I64))?,
            0x90 => self.convert(F64, |a| a.ftrunc())?,
            0x91 => self.convert(I32, |a| a.trunc(I8).sext(I32))?,
            0x92 => self.convert(I32, |a| a.trunc(I16).zext(I32))?,
            0x93 => self.convert(I32, |a| a.trunc(I16).sext(I32))?,
            // Comparisons.
            0x94 => self.binary(I64, |a, b| a.sgt(b).zext(I32) - a.slt(b).zext(I32))?,
            0x95 => self.float_compare(F32, -1)?,
            0x96 => self.float_compare(F32, 1)?,
            0x97 => self.float_compare(F64, -1)?,
            0x98 => self.float_compare(F64, 1)?,
            0x99..=0xa4 => {
                let b = if x.op >= 0x9f { self.pop(I32)? } else { f.i32(0) };
                let v = self.pop(I32)?;
                let c = match (x.op - 0x99) % 6 {
                    0 => v.eq(b),
                    1 => v.ne(b),
                    2 => v.slt(b),
                    3 => v.sge(b),
                    4 => v.sgt(b),
                    _ => v.sle(b),
                };
                return self.branch(c, a as u32, self.next_pc(x)?);
            }
            0xa5 | 0xa6 => {
                let b = self.pop(Ptr)?;
                let v = self.pop(Ptr)?;
                let c = if x.op == 0xa5 { v.eq(b) } else { v.ne(b) };
                return self.branch(c, a as u32, self.next_pc(x)?);
            }
            bc::IFNULL | bc::IFNONNULL => {
                let v = self.pop(Ptr)?;
                let c = if x.op == bc::IFNULL { v.eq(0) } else { v.ne(0) };
                return self.branch(c, a as u32, self.next_pc(x)?);
            }
            bc::GOTO => {
                let target = self.edge(a as u32)?;
                f.jump(target);
                return Ok(true);
            }
            bc::JSR | bc::RET => return self.err("jsr and ret (subroutines of old class files) are not supported"),
            bc::TABLESWITCH | bc::LOOKUPSWITCH => {
                let key = self.pop(I32)?;
                let default = self.edge(a as u32)?;
                let mut cases = vec![];
                for &(value, target) in &x.cases {
                    cases.push((value as u32 as u64, self.edge(target)?));
                }
                f.term(Term::Switch(key.v, cases, default));
                return Ok(true);
            }
            0xac..=0xb0 => {
                let (_, ret) = descriptor::method_type(&self.method.descriptor).expect("checked by the parser");
                let ty = [I32, I64, F32, F64, Ptr][(x.op - 0xac) as usize];
                if ret == JType::Void || ret.stack() != ty {
                    return self.err("a return of another type than the result of the method");
                }
                let v = self.pop(ty)?;
                // What does not fit the declared type is cut (JVMS
                // `ireturn`).
                f.ret(match ret {
                    JType::Boolean => v & 1,
                    JType::Byte | JType::Short | JType::Char => widen(v.trunc(ret.storage()), ret.unsigned()),
                    _ => v,
                });
                return Ok(true);
            }
            bc::RETURN => {
                if !self.method.descriptor.ends_with('V') {
                    return self.err("a return without a value in a method that has a result");
                }
                // What a constructor wrote in final fields is seen by the
                // threads its object reaches.
                let finals =
                    self.file.fields.iter().any(|x| x.access & (cf::ACC_FINAL | cf::ACC_STATIC) == cf::ACC_FINAL);
                if self.w.threads && self.method.name == "<init>" && finals {
                    crate::threads::publish(f);
                }
                f.ret_void();
                return Ok(true);
            }
            0xb2..=0xb5 => self.field(x.op, a)?,
            0xb6..=0xb9 => self.invoke(x.op, a)?,
            bc::INVOKEDYNAMIC => crate::indy::call_site(self, a as u16)?,
            bc::NEW => {
                let class = self.class_at(a)?;
                if class.is_array() || class.access & (cf::ACC_ABSTRACT | cf::ACC_INTERFACE) != 0 {
                    return self.err(format!("new of {}, which has no instances", descriptor::dotted(&class.name)));
                }
                if let Some(why) = crate::subst::no_instances(&class, self.w.threads).filter(|_| class.library) {
                    // What follows cannot run.
                    f.unsupported(why);
                    self.push(f.null());
                } else {
                    self.init(&class)?;
                    self.w.instantiate(&class);
                    let object = f.h("try_new", &[f.addr(class.symbol())]);
                    self.guard(object.eq(0), |f| f.out_of_memory())?;
                    self.push(object);
                }
            }
            bc::NEWARRAY | bc::ANEWARRAY => {
                let name = if x.op == bc::NEWARRAY {
                    match a {
                        4..=11 => format!("[{}", b"ZCFDBSIJ"[a as usize - 4] as char),
                        _ => return self.err(format!("newarray of the unknown type {a}")),
                    }
                } else {
                    format!("[{}", JType::Ref(self.at(self.file.class_name(a as u16))?).descriptor())
                };
                let class = self.load_class(&name)?;
                let len = self.pop(I32)?;
                let array = self.helper("new_array", &[f.addr(class.symbol()), len], Some(Ptr))?;
                self.push(array);
            }
            0xbe => {
                let array = self.pop(Ptr)?;
                self.null_check(array)?;
                self.push(f.len(array));
            }
            bc::ATHROW => {
                let e = self.pop(Ptr)?;
                self.null_check(e)?;
                self.throw(e)?;
                return Ok(true);
            }
            bc::CHECKCAST => {
                let class = self.class_at(a)?;
                let object = self.pop(Ptr)?;
                if class.name != "java/lang/Object" {
                    self.helper("checkcast", &[object, f.addr(class.symbol())], None)?;
                }
                self.push(object);
            }
            bc::INSTANCEOF => {
                let class = self.class_at(a)?;
                let object = self.pop(Ptr)?;
                self.push(f.h("instanceof", &[object, f.addr(class.symbol())]));
            }
            0xc2 | 0xc3 => {
                let object = self.pop(Ptr)?;
                self.null_check(object)?;
                if self.w.threads && x.op == 0xc2 {
                    f.h("monitor.enter", &[object]);
                } else if self.w.threads {
                    self.helper("monitor.exit", &[object], None)?;
                }
            }
            bc::MULTIANEWARRAY => {
                let class = self.class_at(a)?;
                let n = x.b as usize;
                if n == 0 || n > class.name.bytes().take_while(|&c| c == b'[').count() {
                    return self.err("multianewarray with more dimensions than its type");
                }
                let lengths = f.slot(4 * n as u32, 4);
                for i in (0..n).rev() {
                    let len = self.pop(I32)?;
                    lengths.store(4 * i as i32, len);
                }
                let array = self.helper("new_multi", &[f.addr(class.symbol()), lengths, f.i32(n as i64)], Some(Ptr))?;
                self.push(array);
            }
            op => return self.err(format!("the instruction {op:#04x} is not supported")),
        }
        Ok(false)
    }

    /// The offset of the instruction after `x`: the other target of a
    /// conditional branch, which `run` made a leader.
    fn next_pc(&self, x: &Insn) -> Res<u32> {
        // A conditional branch is 3 bytes long.
        let next = x.pc + 3;
        if self.leaders.contains(&next) { Ok(next) } else { self.err("a conditional branch ends the code") }
    }
}

/// The type on the operand stack of a value stored as `storage`.
fn stack_type(storage: Type) -> Type {
    if matches!(storage, I8 | I16) { I32 } else { storage }
}

/// A value read from a field or an array, as it is on the operand stack.
fn widen(v: V<'_>, unsigned: bool) -> V<'_> {
    match v.ty() {
        I8 | I16 if unsigned => v.zext(I32),
        I8 | I16 => v.sext(I32),
        _ => v,
    }
}
