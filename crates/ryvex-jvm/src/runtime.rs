//! The runtime: the functions the translated code and the class library
//! call, written in the IR.
//!
//! - Memory: objects come from `jvm.alloc` and are reclaimed by the
//!   collector (see `gc`).
//! - Types: `subtype` walks the descriptors (see `world`), for
//!   `instanceof`, `checkcast`, `catch` and stores into arrays of
//!   references.
//! - Exceptions: the helpers named `throw_*` build the exceptions the
//!   bytecode instructions throw, with the messages of the JVM.
//! - Text: `StringBuilder`s are filled through the `sb_*` helpers, by the
//!   library and by string concatenation; `write_chars` writes UTF-16 as
//!   UTF-8, an unpaired surrogate as `?`.
//! - `main`: runs the `main` of the program with an empty `String[]`;
//!   an exception it leaves is printed as `java` prints it, without the
//!   stack trace, and the status is 1.

use crate::Error;
use crate::descriptor;
use crate::emit::{Fb, V, map};
use crate::world::*;
use ryvex_ir::{Data, Function, Inst, Linkage, Reloc, RelocForm, SysOp, Type};
use std::rc::Rc;

use Type::{I8, I16, I32, I64, Ptr};

/// A function of the runtime: `jvm.<name>`.
pub(crate) struct Helper {
    name: &'static str,
    params: &'static [Type],
    ret: Option<Type>,
    /// Whether it may throw: it then follows the Java convention.
    java: bool,
    /// Whether the collector must not run in it: see [`quiet`].
    quiet: bool,
    body: Gen,
}

pub(crate) const fn plain(name: &'static str, params: &'static [Type], ret: Option<Type>, body: Gen) -> Helper {
    Helper { name, params, ret, java: false, quiet: false, body }
}

/// A function that makes an exception of the runtime (a
/// `NullPointerException`, an index out of bounds). The collector does
/// not run while it allocates, so that its callers are not functions that
/// may collect: most methods can throw one of these, few allocate
/// otherwise, and those that do not keep no roots. The function is
/// `jvm.<name>`, which counts itself in `jvm.gc.quiet` around a call of
/// its body, `jvm.<name>.do`.
pub(crate) const fn quiet(name: &'static str, params: &'static [Type], ret: Option<Type>, body: Gen) -> Helper {
    Helper { name, params, ret, java: false, quiet: true, body }
}

pub(crate) const fn java(name: &'static str, params: &'static [Type], ret: Option<Type>, body: Gen) -> Helper {
    Helper { name, params, ret, java: true, quiet: false, body }
}

const HELPERS: &[Helper] = &[
    plain("new", &[Ptr], Some(Ptr), |f| new(f, "alloc")),
    plain("try_new", &[Ptr], Some(Ptr), |f| new(f, "try_alloc")),
    plain("array", &[Ptr, I32], Some(Ptr), |f| array(f, "alloc")),
    plain("try_array", &[Ptr, I32], Some(Ptr), |f| array(f, "try_alloc")),
    java("new_array", &[Ptr, I32], Some(Ptr), new_array),
    java("new_multi", &[Ptr, Ptr, I32], Some(Ptr), new_multi),
    plain("subtype", &[Ptr, Ptr], Some(I8), subtype),
    plain("instanceof", &[Ptr, Ptr], Some(I32), instanceof),
    java("checkcast", &[Ptr, Ptr], None, checkcast),
    java("store_check", &[Ptr, Ptr], None, store_check),
    plain("itable", &[Ptr, I64], Some(Ptr), itable),
    plain("exception", &[Ptr, Ptr], Some(Ptr), exception),
    quiet("throw_npe", &[], Some(Ptr), throw_npe),
    quiet("throw_arith", &[], Some(Ptr), throw_arith),
    quiet("throw_index", &[I32, I32], Some(Ptr), throw_index),
    quiet("throw_negative_size", &[I32], Some(Ptr), throw_negative_size),
    quiet("throw_cast", &[Ptr, Ptr], Some(Ptr), throw_cast),
    plain("copy", &[Ptr, Ptr, I64], None, copy),
    plain("move", &[Ptr, Ptr, I64], None, move_bytes),
    plain("string_of_chars", &[Ptr, I32], Some(Ptr), string_of_chars),
    plain("write_chars", &[I32, Ptr, I32, I32], None, write_chars),
    plain("long_chars", &[Ptr, I64], Some(I32), long_chars),
    java("to_string", &[Ptr], Some(Ptr), to_string),
    plain("sb_new", &[], Some(Ptr), sb_new),
    plain("sb_reserve", &[Ptr, I32], None, sb_reserve),
    plain("sb_chars", &[Ptr, Ptr, I32], None, sb_chars),
    plain("sb_str", &[Ptr, Ptr], None, sb_str),
    plain("sb_char", &[Ptr, I32], None, sb_char),
    plain("sb_long", &[Ptr, I64], None, sb_long),
    plain("sb_string", &[Ptr], Some(Ptr), sb_string),
    plain("trace", &[Ptr], None, trace),
    plain("trace_to", &[Ptr, I32], None, trace_to),
    plain("uncaught", &[Ptr], None, uncaught),
];

fn find(name: &str) -> &'static Helper {
    HELPERS
        .iter()
        .chain(crate::gc::HELPERS)
        .chain(crate::threads::HELPERS)
        .chain(crate::library::HELPERS.iter().flat_map(|h| h.iter()))
        .find(|h| h.name == name)
        .unwrap_or_else(|| panic!("no runtime function {name}"))
}

impl<'w> World<'w> {
    /// The symbol of a function of the runtime, which is generated.
    pub fn helper(&self, name: &str) -> String {
        let h = find(name);
        let symbol = format!("jvm.{name}");
        // With threads, the collector may run anywhere: the count of
        // `jvm.gc.quiet` would be that of every thread.
        let quiet = h.quiet && !self.threads;
        let made = if quiet { format!("{symbol}{}", crate::gc::QUIET_BODY) } else { symbol.clone() };
        if quiet {
            let (outer, inner) = (symbol.clone(), made.clone());
            self.request(&symbol, move |w| {
                let f = Fb::new(w, &outer, h.params, h.ret, false);
                let count = f.addr(crate::gc::quiet(w));
                count.store(0, count.load(I64, 0) + 1);
                let args = (0..h.params.len()).map(|i| f.param(i).v).collect();
                let result = f.wrap(f.push(Inst::Call(inner, args, false), h.ret));
                count.store(0, count.load(I64, 0) - 1);
                match h.ret {
                    Some(_) => f.ret(result),
                    None => f.ret_void(),
                }
                Ok(f.finish())
            });
        }
        self.request(&made.clone(), move |w| {
            let f = Fb::new(w, &made, h.params, h.ret, h.java);
            (h.body)(&f);
            Ok(f.finish())
        });
        symbol
    }

    /// The function that initializes a class (JVMS 5.5): a Java function
    /// without parameters, which does nothing the second time.
    ///
    /// The first byte of the statics of the class is its state: 0 before,
    /// 1 once the initialization has started (in a program of one thread,
    /// started or done is the same to the code that asks; with threads,
    /// 1 is in progress and 3 done, see `threads`), 2 if it failed. An
    /// exception of the initializer that is not an `Error` is thrown as the
    /// cause of an `ExceptionInInitializerError`; the class is then
    /// unusable, and each later use throws a `NoClassDefFoundError` whose
    /// cause tells the first failure, in the words of the JVM.
    pub fn init_fn(&self, class: &Rc<ClassInfo>) -> String {
        const THROWABLE: &str = "java/lang/Throwable";
        let name = format!("{}.$init", class.name);
        let c = class.clone();
        let made = name.clone();
        self.request(&name, move |w| {
            let f = Fb::new(w, &made, &[], None, true);
            let state = f.addr(c.statics_symbol());
            let failure = format!("{}.$failure", c.name);
            w.root(&failure, 0, 1);
            w.add_data(Data {
                name: failure.clone(),
                linkage: Linkage::Local,
                writable: true,
                align: 8,
                bytes: vec![0; 8],
                zeros: 0,
                section: None,
                relocs: vec![],
            });
            let failed = || {
                let text = format!("Could not initialize class {}", descriptor::dotted(&c.name));
                let e = f.exception("java/lang/NoClassDefFoundError", f.lit(&text));
                let first = f.exception("java/lang/ExceptionInInitializerError", f.addr(&failure).load(Ptr, 0));
                f.put(e, THROWABLE, "cause", first);
                f.throw(e)
            };
            if w.threads {
                // 3 once done. A thread that finds the initialization
                // started by another waits for it; the one that runs it
                // (its block in the bytes 4 to 8) goes on.
                f.loop_(|| {
                    let current = crate::threads::load(&f, 1, state);
                    f.if_(current.eq(3), || f.ret_void());
                    f.if_(current.eq(2), failed);
                    f.if_(current.eq(1), || {
                        let owner = crate::threads::load(&f, 4, state.offset(4));
                        f.if_(owner.int().eq(crate::threads::init_owner(&f)), || f.ret_void());
                        f.h("thread.init_wait", &[state]);
                        f.continue_()
                    });
                    f.if_(crate::threads::cas(&f, 1, state, f.i64(0), f.i64(1)).eq(0), || {
                        crate::threads::store(&f, 4, state.offset(4), crate::threads::init_owner(&f));
                        f.break_()
                    });
                });
            } else {
                let current = state.load(I8, 0);
                f.if_(current.eq(1), || f.ret_void());
                f.if_(current.eq(2), failed);
                state.store(0, f.i8(1));
            }
            // Records the failure `e` and leaves with `thrown`.
            let fail = |e: V, thrown: V| {
                if !w.threads {
                    state.store(0, f.i8(2));
                }
                let (text, bad) = f.try_call(&w.helper("to_string"), &[e], Some(Ptr));
                let text = f.select(bad.ne(0), e.load(Ptr, 0).load(Ptr, CLASS_NAME), text);
                let sb = f.h("sb_new", &[]);
                f.h("sb_str", &[sb, f.lit("Exception ")]);
                f.h("sb_str", &[sb, text]);
                if w.threads {
                    let thread = f.h("thread.current", &[]);
                    f.h("sb_str", &[sb, f.lit(" [in thread \"")]);
                    f.h("sb_str", &[sb, f.get(thread, "java/lang/Thread", "name")]);
                    f.h("sb_str", &[sb, f.lit("\"]")]);
                } else {
                    f.h("sb_str", &[sb, f.lit(" [in thread \"main\"]")]);
                }
                f.addr(&failure).store(0, f.h("sb_string", &[sb]));
                if w.threads {
                    f.h("thread.init_done", &[state, f.i32(2)]);
                }
                f.throw(thrown)
            };
            if !c.is_interface() {
                // The superclass, then the superinterfaces that declare a
                // default method.
                let with_defaults = c.supers.iter().filter(|s| s.is_interface() && s.has_defaults());
                for s in c.super_class.iter().chain(with_defaults) {
                    if s.needs_init {
                        let (_, e) = f.try_call(&w.init_fn(s), &[], None);
                        f.if_(e.ne(0), || fail(e, e));
                    }
                }
            }
            if let Some(m) = c.method("<clinit>", "()V") {
                let (_, e) = f.try_call(&w.method_fn(&c, m), &[], None);
                f.if_(e.ne(0), || {
                    let is_error = f.h("instanceof", &[e, f.class_ptr("java/lang/Error")]).ne(0);
                    f.if_(is_error, || fail(e, e));
                    let wrapped = f.exception("java/lang/ExceptionInInitializerError", f.null());
                    f.put(wrapped, THROWABLE, "cause", e);
                    fail(e, wrapped)
                });
            }
            if w.threads {
                f.h("thread.init_done", &[state, f.i32(3)]);
            }
            f.ret_void();
            Ok(f.finish())
        });
        name
    }

    /// Read-only bytes, the same object for the same bytes.
    pub fn bytes(&self, bytes: &[u8]) -> String {
        let name = format!("jvm.bytes.{:08x}.{}", crate::jar::crc32(bytes), bytes.len());
        self.add_data(Data {
            name: name.clone(),
            linkage: Linkage::Local,
            writable: false,
            align: 1,
            bytes: bytes.to_vec(),
            zeros: 0,
            section: None,
            relocs: vec![],
        });
        name
    }

    /// A `VarHandle` the JDK makes in its initializers, named `what`
    /// (see `atomics`): a constant whose class is `VarHandle`, with the
    /// offset of what it reaches at 8 and, for a static field, the
    /// address of the static fields of its class at 16.
    pub fn var_handle(&self, what: &str, offset: i64, statics: Option<String>) -> Result<String, Error> {
        const CLASS: &str = "java/lang/invoke/VarHandle";
        self.class(CLASS)?;
        let name = format!("jvm.varhandle.{what}");
        let mut bytes = vec![0u8; 24];
        crate::bytes::put_u64(self.order(), &mut bytes, 8, offset as u64);
        let mut relocs =
            vec![Reloc { offset: 0, symbol: format!("{CLASS}.$class"), addend: 0, form: RelocForm::Abs64 }];
        relocs.extend(statics.map(|symbol| Reloc { offset: 16, symbol, addend: 0, form: RelocForm::Abs64 }));
        self.add_data(Data {
            name: name.clone(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs,
        });
        Ok(name)
    }

    /// An object of `class` that is a constant of the module, made once
    /// under the name `name`, of which the program may call the methods:
    /// the `Unsafe` of the JDK, which has no fields.
    pub fn constant_object(&self, name: &str, class: &str) -> Result<String, Error> {
        let c = self.class(class)?;
        self.instantiate(&c);
        if !self.has_data(name) {
            self.add_data(Data {
                name: name.into(),
                linkage: Linkage::Local,
                writable: false,
                align: 8,
                bytes: vec![0; c.instance_size.next_multiple_of(8).max(16) as usize],
                zeros: 0,
                section: None,
                relocs: vec![Reloc { offset: 0, symbol: c.symbol(), addend: 0, form: RelocForm::Abs64 }],
            });
        }
        Ok(name.into())
    }
}

impl<'w> Fb<'w> {
    /// The descriptor of a class, which is loaded.
    pub fn class_ptr(&self, name: &str) -> V<'_> {
        match self.w.class(name) {
            Ok(c) => self.addr(c.symbol()),
            Err(e) => {
                self.w.fail(e);
                self.null()
            }
        }
    }

    /// The offset and the type of an instance field of a class of the
    /// library.
    pub fn field_at(&self, class: &str, field: &str) -> (i32, Type) {
        match self.w.class(class) {
            Ok(c) => {
                let f = c.field(field).unwrap_or_else(|| panic!("no field {field} in {class}"));
                (f.offset as i32, f.ty.storage())
            }
            Err(e) => {
                self.w.fail(e);
                (8, Ptr)
            }
        }
    }

    /// The address of the static field `field` of the class `class`.
    pub fn static_field(&self, class: &str, field: &str) -> V<'_> {
        let found = self.w.class(class).and_then(|c| match c.fields.iter().find(|x| x.is_static && x.name == field) {
            Some(x) => Ok((c.statics_symbol(), x.offset)),
            None => Err(Error::new(format!("the class {class} has no static field {field}"))),
        });
        match found {
            Ok((symbol, offset)) => self.addr(symbol).offset(offset as i64),
            Err(e) => {
                self.w.fail(e);
                self.null()
            }
        }
    }

    /// Reads a static field of a class, which is initialized first.
    pub fn get_static(&self, class: &str, field: &str, ty: Type) -> V<'_> {
        match self.w.class(class) {
            Ok(c) if c.needs_init => {
                self.jcall(&self.w.init_fn(&c), &[], None);
            }
            Ok(_) => {}
            Err(e) => self.w.fail(e),
        }
        self.static_field(class, field).load(ty, 0)
    }

    /// Reads an instance field of an object of a class of the library.
    pub fn get<'a>(&'a self, object: V<'a>, class: &str, field: &str) -> V<'a> {
        let (offset, ty) = self.field_at(class, field);
        object.load(ty, offset)
    }

    pub fn put<'a>(&'a self, object: V<'a>, class: &str, field: &str, value: V<'a>) {
        let (offset, _) = self.field_at(class, field);
        object.store(offset, value)
    }

    /// The `OutOfMemoryError` the allocation instructions of the bytecode
    /// throw: there is one, made in advance, a constant of the module
    /// whose fields the collector takes as roots.
    pub fn out_of_memory(&self) -> V<'_> {
        const NAME: &str = "jvm.oom";
        const CLASS: &str = "java/lang/OutOfMemoryError";
        let w = self.w;
        if !w.has_data(NAME) {
            match w.class(CLASS) {
                Ok(class) => {
                    let message = class.field("message").expect("a field of Throwable").offset;
                    let relocs = [(0, format!("{CLASS}.$class")), (message, w.str("Java heap space"))];
                    w.add_data(Data {
                        name: NAME.into(),
                        linkage: Linkage::Local,
                        writable: true,
                        align: 8,
                        bytes: vec![0; class.instance_size.next_multiple_of(8) as usize],
                        zeros: 0,
                        section: None,
                        relocs: relocs
                            .into_iter()
                            .map(|(offset, symbol)| Reloc { offset, symbol, addend: 0, form: RelocForm::Abs64 })
                            .collect(),
                    });
                    let mut next = Some(&class);
                    while let Some(c) = next {
                        for field in c.fields.iter().filter(|field| !field.is_static && field.ty.is_ref()) {
                            w.root(NAME, field.offset, 1);
                        }
                        next = c.super_class.as_ref();
                    }
                }
                Err(e) => w.fail(e),
            }
        }
        self.addr(NAME)
    }

    /// A `String` constant.
    pub fn lit(&self, text: &str) -> V<'_> {
        self.addr(self.w.str(text))
    }

    /// Calls a function of the runtime; one that may throw returns its
    /// exception to the caller of this function.
    pub fn h<'a>(&'a self, name: &str, args: &[V<'a>]) -> V<'a> {
        let h = find(name);
        let symbol = self.w.helper(name);
        if h.java {
            return self.jcall(&symbol, args, h.ret);
        }
        let args = args.iter().map(|a| a.v).collect();
        self.wrap(self.push(Inst::Call(symbol, args, false), h.ret))
    }

    /// Calls a Java function and gives its result and its exception,
    /// without returning it.
    pub fn try_call<'a>(&'a self, symbol: &str, args: &[V<'a>], ret: Option<Type>) -> (V<'a>, V<'a>) {
        let args = args.iter().map(|a| a.v).collect();
        let (ir_ret, _) = crate::emit::signature(ret, true);
        let call = self.push(Inst::Call(symbol.to_string(), args, false), ir_ret);
        let exc = match ret {
            None => call,
            Some(_) => self.push(Inst::Result(call, 1), Some(Ptr)),
        };
        self.in_flight(exc);
        (self.wrap(call), self.wrap(exc))
    }

    fn resolve(&self, class: &str, name: &str, desc: &str) -> Option<(Rc<ClassInfo>, Rc<ClassInfo>, usize)> {
        let found = self.w.class(class).and_then(|c| match self.w.find_method(&c, name, desc) {
            Some((owner, m)) => Ok((c, owner, m)),
            None => Err(Error::new(format!("the class library has no method {class}.{name}{desc}"))),
        });
        found.map_err(|e| self.w.fail(e)).ok()
    }

    /// Calls the method `name` `desc` of the class of `args[0]`, through
    /// its table of virtual methods; `class` is a class that declares or
    /// inherits the method. The receiver is not null.
    pub fn vcall<'a>(&'a self, class: &str, name: &str, desc: &str, args: &[V<'a>]) -> V<'a> {
        let ret = ir_signature(desc, false).1;
        let slot = self.resolve(class, name, desc).and_then(|(c, _, _)| c.vslot(name, desc));
        let Some(slot) = slot else { return self.zero(ret.unwrap_or(Ptr)) };
        self.w.call_virtual(name, desc);
        let target = args[0].load(Ptr, 0).load(Ptr, CLASS_VTABLE + 8 * slot as i32);
        self.jcall_virtual(target, args, ret, name, desc)
    }

    /// Calls the method `name` `desc` of the interface `class` on
    /// `args[0]`, which is not null.
    pub fn icall<'a>(&'a self, class: &str, name: &str, desc: &str, args: &[V<'a>]) -> V<'a> {
        let ret = ir_signature(desc, false).1;
        if let Err(e) = self.w.class(class) {
            self.w.fail(e);
        }
        let selector = self.w.selector(name, desc);
        let target = self.h("itable", &[args[0].load(Ptr, 0), self.i64(selector as i64)]);
        self.jcall_virtual(target, args, ret, name, desc)
    }

    /// Calls a method of the library directly: a static method, a
    /// constructor, or a method without regard to overriding.
    pub fn scall<'a>(&'a self, class: &str, name: &str, desc: &str, args: &[V<'a>]) -> V<'a> {
        let ret = ir_signature(desc, true).1;
        // A static method the library leaves to the JDK.
        let of_jdk = self.w.class(class).and_then(|c| match self.w.find_method(&c, name, desc) {
            Some(_) => Ok(None),
            None => self.w.jdk_static(&c, name, desc),
        });
        match of_jdk {
            Ok(Some(symbol)) => return self.jcall(&symbol, args, ret),
            Ok(None) => {}
            Err(e) => self.w.fail(e),
        }
        let Some((_, owner, m)) = self.resolve(class, name, desc) else { return self.zero(ret.unwrap_or(Ptr)) };
        let ret = ir_signature(desc, owner.methods[m].is_static()).1;
        self.jcall(&self.w.method_fn(&owner, m), args, ret)
    }

    /// An exception of a class of the library with a message (or null).
    pub fn exception<'a>(&'a self, class: &str, message: V<'a>) -> V<'a> {
        // A class of the JDK, whose methods its objects then reach.
        if let Ok(c) = self.w.class(class) {
            self.w.instantiate(&c);
        }
        self.h("exception", &[self.class_ptr(class), message])
    }

    /// Throws a new exception of a class of the library.
    pub fn throw_new<'a>(&'a self, class: &str, message: V<'a>) {
        self.throw(self.exception(class, message))
    }

    /// Throws a `NullPointerException` if `v` is null.
    pub fn null_check(&self, v: V<'_>) {
        self.if_(v.eq(0), || self.throw(self.h("throw_npe", &[])));
    }

    pub fn sys_write<'a>(&'a self, fd: V<'a>, bytes: V<'a>, len: V<'a>) {
        self.push(Inst::Sys(SysOp::Write, vec![fd.v, bytes.v, len.v]), Some(I64));
    }

    pub fn sys_exit(&self, code: V<'_>) {
        self.push(Inst::Sys(SysOp::Exit, vec![code.v]), None);
    }

    /// Ends the program where it reaches something of the JDK that is
    /// not supported and that only a run can tell: with a line that says
    /// what, and the status 70.
    pub fn unsupported(&self, what: &str) {
        self.write_text(2, &format!("ryvex-jvm: not supported: {what}\n"));
        self.sys_exit(self.i32(70));
        self.trap()
    }

    /// Writes ASCII text to a file descriptor.
    pub fn write_text(&self, fd: i64, text: &str) {
        self.write_text_to(self.i32(fd), text)
    }

    /// [`Fb::write_text`] to a file descriptor known when the program
    /// runs.
    pub fn write_text_to<'a>(&'a self, fd: V<'a>, text: &str) {
        self.sys_write(fd, self.addr(self.w.bytes(text.as_bytes())), self.i64(text.len() as i64));
    }

    /// The length of an array.
    pub fn len<'a>(&'a self, array: V<'a>) -> V<'a> {
        array.load(I32, ARRAY_LEN)
    }

    /// The address of the first element of an array.
    pub fn data<'a>(&'a self, array: V<'a>) -> V<'a> {
        array.offset(ARRAY_DATA as i64)
    }

    /// The number of code units of a `String`.
    pub fn str_len<'a>(&'a self, s: V<'a>) -> V<'a> {
        self.len(s.load(Ptr, 8))
    }

    /// The address of the first code unit of a `String`.
    pub fn str_data<'a>(&'a self, s: V<'a>) -> V<'a> {
        self.data(s.load(Ptr, 8))
    }

    /// The code unit `i` of the text at `data`, as an `int`.
    pub fn unit<'a>(&'a self, data: V<'a>, i: V<'a>) -> V<'a> {
        data.index(i, 2).load(I16, 0).zext(I32)
    }
}

/// `(class) -> object`: a new object, its fields zero. `jvm.new` is for
/// the library and ends the program when there is no memory left;
/// `jvm.try_new`, for the `new` of the bytecode, gives null.
fn new(f: &Fb, alloc: &str) {
    let class = f.param(0);
    let object = f.h(alloc, &[class.load(I32, CLASS_SIZE).zext(I64)]);
    f.if_(object.eq(0), || f.ret(object));
    object.store(0, class);
    f.ret(object);
}

/// `(class, length) -> array`: a new array; the length is not negative.
/// `jvm.array` and `jvm.try_array` are as `jvm.new` and `jvm.try_new`.
fn array(f: &Fb, alloc: &str) {
    let (class, len) = (f.param(0), f.param(1));
    let size = len.zext(I64) * class.load(I32, CLASS_SIZE).zext(I64) + ARRAY_DATA as i64;
    let a = f.h(alloc, &[size]);
    f.if_(a.eq(0), || f.ret(a));
    a.store(0, class);
    a.store(ARRAY_LEN, len);
    f.ret(a);
}

/// `(class, length) -> array`: the array instructions of the bytecode.
fn new_array(f: &Fb) {
    let (class, len) = (f.param(0), f.param(1));
    f.if_(len.slt(0), || f.throw(f.h("throw_negative_size", &[len])));
    let a = f.h("try_array", &[class, len]);
    f.if_(a.eq(0), || f.throw(f.out_of_memory()));
    f.ret(a);
}

/// `(class, lengths, n) -> array`: an array of `n` dimensions (JVMS
/// `multianewarray`); `lengths` points to `n` `i32`s.
fn new_multi(f: &Fb) {
    let (class, dims, n) = (f.param(0), f.param(1), f.param(2));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(n),
        || {
            let d = dims.index(i.get(), 4).load(I32, 0);
            f.if_(d.slt(0), || f.throw(f.h("throw_negative_size", &[d])));
            i.add(1);
        },
    );
    let len = dims.load(I32, 0);
    let a = f.h("try_array", &[class, len]);
    f.if_(a.eq(0), || f.throw(f.out_of_memory()));
    f.if_(n.sgt(1), || {
        let k = f.var(I32);
        f.while_(
            || k.get().slt(len),
            || {
                let sub = f.h("new_multi", &[class.load(Ptr, CLASS_ELEM), dims.offset(4), n - 1]);
                f.data(a).index(k.get(), 8).store(0, sub);
                k.add(1);
            },
        );
    });
    f.ret(a);
}

/// `(class, target) -> i8`: whether an object of `class` is an instance of
/// `target` (JVMS `instanceof`).
fn subtype(f: &Fb) {
    let (class, target) = (f.var_of(f.param(0)), f.var_of(f.param(1)));
    f.loop_(|| {
        let (c, t) = (class.get(), target.get());
        f.if_(c.eq(t), || f.ret(f.i8(1)));
        f.if_((t.load(I32, CLASS_FLAGS) & FLAG_ARRAY).eq(0), || f.break_());
        // An array is an instance of an array type when its elements are
        // instances of the elements of the type.
        f.if_((c.load(I32, CLASS_FLAGS) & FLAG_ARRAY).eq(0), || f.ret(f.i8(0)));
        let (ce, te) = (c.load(Ptr, CLASS_ELEM), t.load(Ptr, CLASS_ELEM));
        f.if_(ce.eq(0) | te.eq(0), || f.ret(f.i8(0)));
        class.set(ce);
        target.set(te);
    });
    let supers = class.get().load(Ptr, CLASS_SUPERS);
    let n = supers.load(I64, 0);
    let i = f.var(I64);
    f.while_(
        || i.get().slt(n),
        || {
            f.if_(supers.offset(i.get() * 8).load(Ptr, 8).eq(target.get()), || f.ret(f.i8(1)));
            i.add(1);
        },
    );
    f.ret(f.i8(0));
}

fn instanceof(f: &Fb) {
    let (object, target) = (f.param(0), f.param(1));
    f.if_(object.eq(0), || f.ret(f.i32(0)));
    f.ret(f.h("subtype", &[object.load(Ptr, 0), target]).zext(I32));
}

fn checkcast(f: &Fb) {
    let (object, target) = (f.param(0), f.param(1));
    f.if_(object.eq(0), || f.ret_void());
    let class = object.load(Ptr, 0);
    f.if_(f.h("subtype", &[class, target]).ne(0), || f.ret_void());
    f.throw(f.h("throw_cast", &[class, target]));
}

/// `(array, value)`: throws `ArrayStoreException` unless `value` may be
/// stored in the array of references (JVMS `aastore`).
fn store_check(f: &Fb) {
    let (array, value) = (f.param(0), f.param(1));
    f.if_(value.eq(0), || f.ret_void());
    let class = value.load(Ptr, 0);
    f.if_(f.h("subtype", &[class, array.load(Ptr, 0).load(Ptr, CLASS_ELEM)]).ne(0), || f.ret_void());
    f.throw_new("java/lang/ArrayStoreException", class.load(Ptr, CLASS_NAME));
}

/// `(class, selector) -> function`: the interface method of a class.
fn itable(f: &Fb) {
    let (class, selector) = (f.param(0), f.param(1));
    let table = class.load(Ptr, CLASS_ITABLE);
    f.if_(table.eq(0), || f.trap());
    let n = table.load(I64, 0);
    let i = f.var(I64);
    f.while_(
        || i.get().slt(n),
        || {
            let entry = table.offset(i.get() * 16);
            f.if_(entry.load(I64, 8).eq(selector), || f.ret(entry.load(Ptr, 16)));
            i.add(1);
        },
    );
    f.trap();
}

/// `(class, message) -> exception`: a new `Throwable` of `class`.
fn exception(f: &Fb) {
    let e = f.h("new", &[f.param(0)]);
    f.put(e, "java/lang/Throwable", "message", f.param(1));
    f.ret(e);
}

fn throw_npe(f: &Fb) {
    f.ret(f.exception("java/lang/NullPointerException", f.null()));
}

fn throw_arith(f: &Fb) {
    f.ret(f.exception("java/lang/ArithmeticException", f.lit("/ by zero")));
}

fn throw_index(f: &Fb) {
    let sb = f.h("sb_new", &[]);
    f.h("sb_str", &[sb, f.lit("Index ")]);
    f.h("sb_long", &[sb, f.param(0).long()]);
    f.h("sb_str", &[sb, f.lit(" out of bounds for length ")]);
    f.h("sb_long", &[sb, f.param(1).long()]);
    f.ret(f.exception("java/lang/ArrayIndexOutOfBoundsException", f.h("sb_string", &[sb])));
}

fn throw_negative_size(f: &Fb) {
    let sb = f.h("sb_new", &[]);
    f.h("sb_long", &[sb, f.param(0).long()]);
    f.ret(f.exception("java/lang/NegativeArraySizeException", f.h("sb_string", &[sb])));
}

/// `(class, target) -> exception`: the `ClassCastException` of the JVM,
/// which says where each class comes from.
fn throw_cast(f: &Fb) {
    let (class, target) = (f.param(0), f.param(1));
    let (a, b) = (class.load(Ptr, CLASS_NAME), target.load(Ptr, CLASS_NAME));
    let library = map(|c| (c.load(I32, CLASS_FLAGS) & FLAG_LIBRARY).ne(0));
    let (la, lb) = (library(class), library(target));
    let sb = f.h("sb_new", &[]);
    let text = |s: &str| {
        f.h("sb_str", &[sb, f.lit(s)]);
    };
    let name = |s: V| {
        f.h("sb_str", &[sb, s]);
    };
    let module = |l: V| {
        f.if_else(l, || text("module java.base of loader 'bootstrap'"), || text("unnamed module of loader 'app'"))
    };
    text("class ");
    name(a);
    text(" cannot be cast to class ");
    name(b);
    text(" (");
    name(a);
    f.if_else(
        la.eq(lb),
        || {
            text(" and ");
            name(b);
            text(" are in ");
            module(la);
        },
        || {
            text(" is in ");
            module(la);
            text("; ");
            name(b);
            text(" is in ");
            module(lb);
        },
    );
    text(")");
    f.ret(f.exception("java/lang/ClassCastException", f.h("sb_string", &[sb])));
}

/// `(to, from, bytes)`: copies memory that does not overlap, or towards
/// lower addresses. Its words are at any multiple of the size of an
/// element (the chars of a string from its middle): they hint their
/// alignment, which SPARC64 tests and MIPS64 reads with `lwl`/`lwr`.
fn copy(f: &Fb) {
    let (to, from, n) = (f.param(0), f.param(1), f.param(2));
    let i = f.var(I64);
    f.while_(
        || (i.get() + 8).sle(n),
        || {
            to.offset(i.get()).store_hinted(0, from.offset(i.get()).load_hinted(I64, 0));
            i.add(8);
        },
    );
    f.while_(
        || i.get().slt(n),
        || {
            to.offset(i.get()).store(0, from.offset(i.get()).load(I8, 0));
            i.add(1);
        },
    );
    f.ret_void();
}

/// `(to, from, bytes)`: copies memory that may overlap.
fn move_bytes(f: &Fb) {
    let (to, from, n) = (f.param(0), f.param(1), f.param(2));
    f.if_(to.bitcast(I64).ult(from.bitcast(I64)) | to.bitcast(I64).uge(from.bitcast(I64) + n), || {
        f.h("copy", &[to, from, n]);
        f.ret_void();
    });
    let i = f.var_of(n);
    f.while_(
        || i.get().sge(8),
        || {
            i.add(-8);
            to.offset(i.get()).store_hinted(0, from.offset(i.get()).load_hinted(I64, 0));
        },
    );
    f.while_(
        || i.get().sgt(0),
        || {
            i.add(-1);
            to.offset(i.get()).store(0, from.offset(i.get()).load(I8, 0));
        },
    );
    f.ret_void();
}

/// `(units, length) -> String`: a new `String` of UTF-16 code units.
fn string_of_chars(f: &Fb) {
    let (src, len) = (f.param(0), f.param(1));
    let s = f.h("new", &[f.class_ptr("java/lang/String")]);
    let value = f.h("array", &[f.class_ptr("[C"), len]);
    s.store(8, value);
    f.h("copy", &[f.data(value), src, len.zext(I64) * 2]);
    f.ret(s);
}

/// `(fd, units, length, newline)`: writes UTF-16 text as UTF-8, then a
/// line feed if `newline` is not 0.
fn write_chars(f: &Fb) {
    const BUFFER: i64 = 512;
    let (fd, src, len, newline) = (f.param(0), f.param(1), f.param(2), f.param(3));
    let buffer = f.slot(BUFFER as u32, 1);
    let (n, i) = (f.var(I64), f.var(I32));
    let put = |b: V| {
        buffer.offset(n.get()).store(0, b.trunc(I8));
        n.add(1);
    };
    let flush = || {
        f.sys_write(fd, buffer, n.get());
        n.set(f.i64(0));
    };
    f.while_(
        || i.get().slt(len),
        || {
            f.if_(n.get().sgt(BUFFER - 8), flush);
            let c = src.index(i.get(), 2).load(I16, 0).zext(I32);
            i.add(1);
            f.if_(c.ult(0x80), || {
                put(c);
                f.continue_();
            });
            f.if_(c.ult(0x800), || {
                put(c.lshr(6) | 0xc0);
                put((c & 0x3f) | 0x80);
                f.continue_();
            });
            f.if_((c & 0xf800).ne(0xd800), || {
                put(c.lshr(12) | 0xe0);
                put((c.lshr(6) & 0x3f) | 0x80);
                put((c & 0x3f) | 0x80);
                f.continue_();
            });
            // A high surrogate followed by a low one is one character.
            f.if_(c.ult(0xdc00) & i.get().slt(len), || {
                let low = src.index(i.get(), 2).load(I16, 0).zext(I32);
                f.if_((low & 0xfc00).eq(0xdc00), || {
                    i.add(1);
                    let cp = ((c & 0x3ff) << 10) + (low & 0x3ff) + 0x10000;
                    put(cp.lshr(18) | 0xf0);
                    put((cp.lshr(12) & 0x3f) | 0x80);
                    put((cp.lshr(6) & 0x3f) | 0x80);
                    put((cp & 0x3f) | 0x80);
                    f.continue_();
                });
            });
            put(f.i32('?' as i64));
        },
    );
    f.if_(newline.ne(0), || put(f.i32('\n' as i64)));
    f.if_(n.get().sgt(0), flush);
    f.ret_void();
}

/// `(buffer, value) -> length`: writes a signed number in decimal, as
/// UTF-16; the buffer has room for 20 code units.
fn long_chars(f: &Fb) {
    let (buffer, value) = (f.param(0), f.param(1));
    let tmp = f.slot(40, 2);
    let negative = value.slt(0);
    let u = f.var_of(f.select(negative, value.neg(), value));
    let at = f.var_of(f.i64(20));
    f.loop_(|| {
        at.add(-1);
        tmp.offset(at.get() * 2).store(0, (u.get().urem(10) + '0' as i64).trunc(I16));
        u.set(u.get().udiv(10));
        f.if_(u.get().eq(0), || f.break_());
    });
    f.if_(negative, || {
        at.add(-1);
        tmp.offset(at.get() * 2).store(0, f.iconst(I16, '-' as i64));
    });
    let n = f.i64(20) - at.get();
    f.h("copy", &[buffer, tmp.offset(at.get() * 2), n * 2]);
    f.ret(n.int());
}

/// `(object) -> String`: `String.valueOf(Object)`.
fn to_string(f: &Fb) {
    let object = f.param(0);
    f.if_(object.eq(0), || f.ret(f.lit("null")));
    let s = f.vcall("java/lang/Object", "toString", "()Ljava/lang/String;", &[object]);
    f.if_(s.eq(0), || f.ret(f.lit("null")));
    f.ret(s);
}

const SB: &str = "java/lang/StringBuilder";

fn sb_new(f: &Fb) {
    let sb = f.h("new", &[f.class_ptr(SB)]);
    f.put(sb, SB, "value", f.h("array", &[f.class_ptr("[C"), f.i32(16)]));
    f.ret(sb);
}

/// `(builder, more)`: makes room for `more` code units.
fn sb_reserve(f: &Fb) {
    let (sb, more) = (f.param(0), f.param(1));
    let value = f.get(sb, SB, "value");
    let count = f.get(sb, SB, "count");
    let need = count.long() + more.long();
    let capacity = f.len(value).long();
    f.if_(need.sle(capacity), || f.ret_void());
    let double = capacity * 2 + 2;
    let grown = f.select(need.sgt(double), need, double);
    // More than an array holds: the allocation ends the program.
    let grown = f.select(grown.sgt(i32::MAX as i64), f.i64(i32::MAX as i64), grown);
    f.if_(need.sgt(i32::MAX as i64), || {
        f.h("alloc", &[f.i64(i64::MAX / 2)]);
    });
    let new = f.h("array", &[f.class_ptr("[C"), grown.int()]);
    f.h("copy", &[f.data(new), f.data(value), count.long() * 2]);
    f.put(sb, SB, "value", new);
    f.ret_void();
}

fn sb_chars(f: &Fb) {
    let (sb, src, len) = (f.param(0), f.param(1), f.param(2));
    f.h("sb_reserve", &[sb, len]);
    let count = f.get(sb, SB, "count");
    f.h("copy", &[f.data(f.get(sb, SB, "value")).index(count, 2), src, len.long() * 2]);
    f.put(sb, SB, "count", count + len);
    f.ret_void();
}

/// `(builder, string)`: appends a `String`, `null` for null.
fn sb_str(f: &Fb) {
    let sb = f.param(0);
    let s = f.select(f.param(1).eq(0), f.lit("null"), f.param(1));
    f.h("sb_chars", &[sb, f.str_data(s), f.str_len(s)]);
    f.ret_void();
}

fn sb_char(f: &Fb) {
    let (sb, c) = (f.param(0), f.param(1));
    f.h("sb_reserve", &[sb, f.i32(1)]);
    let count = f.get(sb, SB, "count");
    f.data(f.get(sb, SB, "value")).index(count, 2).store(0, c.trunc(I16));
    f.put(sb, SB, "count", count + 1);
    f.ret_void();
}

fn sb_long(f: &Fb) {
    let buffer = f.slot(40, 2);
    let n = f.h("long_chars", &[buffer, f.param(1)]);
    f.h("sb_chars", &[f.param(0), buffer, n]);
    f.ret_void();
}

fn sb_string(f: &Fb) {
    let sb = f.param(0);
    f.ret(f.h("string_of_chars", &[f.data(f.get(sb, SB, "value")), f.get(sb, SB, "count")]));
}

/// Prints an exception on the standard error as `printStackTrace` does,
/// without the frames of the stack: its `toString`, the exceptions it
/// suppressed, then its cause, in the same way. `indent` starts the lines
/// of the causes.
fn chain<'a>(f: &'a Fb<'a>, fd: V<'a>, first: V<'a>, indent: &str, suppressed: bool) {
    const THROWABLE: &str = "java/lang/Throwable";
    let e = f.var_of(first);
    let depth = f.var(I32);
    f.loop_(|| {
        let (s, failed) = f.try_call(&f.w.helper("to_string"), &[e.get()], Some(Ptr));
        // An exception whose `toString` throws is named by its class.
        let s = f.select(failed.ne(0), e.get().load(Ptr, 0).load(Ptr, CLASS_NAME), s);
        f.h("write_chars", &[fd, f.str_data(s), f.str_len(s), f.i32(1)]);
        if suppressed {
            let list = f.get(e.get(), THROWABLE, "suppressed");
            f.if_(list.ne(0), || {
                let i = f.var(I32);
                f.while_(
                    || i.get().slt(f.len(list)),
                    || {
                        f.write_text_to(fd, "\tSuppressed: ");
                        chain(f, fd, f.data(list).index(i.get(), 8).load(Ptr, 0), "\t", false);
                        i.add(1);
                    },
                );
            });
        }
        let cause = f.get(e.get(), THROWABLE, "cause");
        f.if_(cause.eq(0) | cause.eq(e.get()) | depth.get().sgt(64), || f.break_());
        e.set(cause);
        depth.add(1);
        f.write_text_to(fd, &format!("{indent}Caused by: "));
    });
}

/// `(exception)`: `printStackTrace`, see [`chain`].
fn trace(f: &Fb) {
    chain(f, f.i32(2), f.param(0), "", true);
    f.ret_void();
}

/// `(exception, fd)`: the same, to the file descriptor `fd`.
fn trace_to(f: &Fb) {
    chain(f, f.param(1), f.param(0), "", true);
    f.ret_void();
}

/// `(exception)`: prints an exception nothing caught, as `java` does.
fn uncaught(f: &Fb) {
    f.write_text(2, "Exception in thread \"main\" ");
    f.h("trace", &[f.param(0)]);
    f.ret_void();
}

/// The function that gives the constants of an enum, for `Enum.valueOf`:
/// it initializes the class and calls its `values`.
pub(crate) fn enum_values_fn(w: &World<'_>, class: &Rc<ClassInfo>) -> String {
    let name = format!("{}.$values", class.name);
    let c = class.clone();
    let made = name.clone();
    w.request(&name, move |w| {
        let f = Fb::new(w, &made, &[], Some(Ptr), true);
        if c.needs_init {
            f.jcall(&w.init_fn(&c), &[], None);
        }
        let m = c.method("values", &format!("()[L{};", c.name)).expect("checked by is_enum");
        f.ret(f.jcall(&w.method_fn(&c, m), &[], Some(Ptr)));
        Ok(f.finish())
    });
    name
}

/// The entry point: runs `main(String[])` of `class`.
pub(crate) fn main_fn(w: &World<'_>, class: &Rc<ClassInfo>) -> Result<Function, Error> {
    let desc = "([Ljava/lang/String;)V";
    let found = w.find_method(class, "main", desc).filter(|(c, m)| c.methods[*m].is_static());
    let Some((owner, m)) = found else {
        return Err(Error::new(format!(
            "the class {} has no method public static void main(String[])",
            descriptor::dotted(&class.name)
        )));
    };
    if w.threads {
        // `main` makes the running thread the main one, then runs the
        // program, which ends when the other threads that are not
        // daemons have ended.
        let mut f = Fb::new(w, "main", &[], Some(I32), false);
        f.set_export();
        crate::threads::set_main(&f);
        let class = class.clone();
        w.request("jvm.main_body", move |w| run_main(w, "jvm.main_body", &class, &owner, m));
        f.ret(f.wrap(f.push(Inst::Call("jvm.main_body".into(), vec![], false), Some(I32))));
        return Ok(f.finish());
    }
    run_main(w, "main", class, &owner, m)
}

/// The function that runs `main` and gives the status of the program.
fn run_main(
    w: &World<'_>,
    name: &str,
    class: &Rc<ClassInfo>,
    owner: &Rc<ClassInfo>,
    m: usize,
) -> Result<Function, Error> {
    let mut f = Fb::new(w, name, &[], Some(I32), false);
    if name == "main" {
        f.set_export();
    }
    let end = |status: i64| {
        if w.threads {
            f.h("thread.await", &[]);
        }
        f.ret(f.i32(status));
    };
    let args = f.h("array", &[f.class_ptr("[Ljava/lang/String;"), f.i32(0)]);
    let failed = |e: V| {
        f.if_(e.ne(0), || {
            f.h("uncaught", &[e]);
            end(1);
        })
    };
    if class.needs_init {
        failed(f.try_call(&w.init_fn(class), &[], None).1);
    }
    failed(f.try_call(&w.method_fn(owner, m), &[args], None).1);
    end(0);
    Ok(f.finish())
}
