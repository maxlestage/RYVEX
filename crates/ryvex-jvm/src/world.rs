//! The classes of a program and what is generated for them.
//!
//! A class comes from a class file, from the class library (see `library`)
//! or from a call site (the class of a lambda); arrays have classes too.
//! [`World::class`] loads one by name, with its superclass and its
//! interfaces, and links it: the offsets of its fields, its table of
//! virtual methods, the set of its supertypes.
//!
//! Functions are generated on demand: translating `main` asks for the
//! methods it calls, which ask for others. A virtual method is generated
//! when a call site somewhere names its name and descriptor and its class
//! is loaded; the other entries of the tables stay null.
//!
//! # Layout
//!
//! An object starts with the address of the descriptor of its class;
//! fields follow, each aligned to its size, those of the superclass first.
//! An array holds its length (an `i32`) at offset 8 and its elements from
//! offset 16. A `String` has one field, a `char[]` of UTF-16 code units
//! that nothing else refers to.
//!
//! The descriptor of a class is itself an object of `java.lang.Class`:
//!
//! ```text
//!  0  the descriptor of java.lang.Class (null if the program never uses it)
//!  8  the name, a String ("java.lang.String", "[I")
//! 16  the descriptor of the superclass
//! 24  flags (i32): 1 interface, 2 array, 4 class of the library, 8 abstract,
//!     16 primitive, 32 a `java.lang.ref.Reference`, 64 a `SoftReference`
//! 28  the size of an instance, or of an element for an array (i32)
//! 32  the descriptor of the element class, for an array of references
//! 40  the supertypes: a count (i64), then the descriptor of every class
//!     and interface the class is a subtype of
//! 48  the interface methods: a count (i64), then pairs of a selector
//!     (i64, one per name and descriptor) and the address of the method
//! 56  for an enum, a function giving the array of its constants
//! 64  the references an instance holds, for the collector: a count
//!     (i32), then the offset (i32) of each field of reference type;
//!     null when there are none, and for arrays. The `referent` of a
//!     `java.lang.ref.Reference` is not among them: the collector reads
//!     it apart (see `gc`)
//! 72  the descriptor of the class of the arrays of this class, if the
//!     program has it (for `java.lang.reflect.Array.newInstance`)
//! 80  the virtual methods, 8 bytes each
//! ```
//!
//! The static fields of a class are one data object, `<class>.$static`;
//! its first byte says whether the class is initialized.

use crate::classfile::{self as cf, Class};
use crate::descriptor::{self, JType};
use crate::emit::Fb;
use crate::{Error, Options, bytes};
use ryvex_ir::{Data, Function, Linkage, Module, Reloc, RelocForm, Type};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub(crate) const CLASS_NAME: i32 = 8;
pub(crate) const CLASS_SUPER: i32 = 16;
pub(crate) const CLASS_FLAGS: i32 = 24;
pub(crate) const CLASS_SIZE: i32 = 28;
pub(crate) const CLASS_ELEM: i32 = 32;
pub(crate) const CLASS_SUPERS: i32 = 40;
pub(crate) const CLASS_ITABLE: i32 = 48;
pub(crate) const CLASS_ENUM: i32 = 56;
pub(crate) const CLASS_REFS: i32 = 64;
pub(crate) const CLASS_ARRAY: i32 = 72;
pub(crate) const CLASS_VTABLE: i32 = 80;

pub(crate) const FLAG_INTERFACE: i64 = 1;
pub(crate) const FLAG_ARRAY: i64 = 2;
pub(crate) const FLAG_LIBRARY: i64 = 4;
pub(crate) const FLAG_ABSTRACT: i64 = 8;
pub(crate) const FLAG_PRIMITIVE: i64 = 16;
/// A subclass of `java.lang.ref.Reference`, whose referent the collector
/// does not follow as it follows the other fields (see `gc`).
pub(crate) const FLAG_REFERENCE: i64 = 32;
/// A subclass of `java.lang.ref.SoftReference`.
pub(crate) const FLAG_SOFT: i64 = 64;

/// The class of the references the collector knows of, and the field it
/// clears.
pub(crate) const REFERENCE: &str = "java/lang/ref/Reference";
pub(crate) const REFERENT: &str = "referent";

/// The names of the classes of the primitive types and of `void`
/// (`int.class`): classes of the library without a superclass, of which
/// there are no objects.
pub(crate) const PRIMITIVES: [&str; 9] = ["boolean", "byte", "char", "short", "int", "long", "float", "double", "void"];

pub(crate) const ARRAY_LEN: i32 = 8;
pub(crate) const ARRAY_DATA: i32 = 16;

/// Where the static fields start in `<class>.$static`.
const STATICS_START: u32 = 8;

/// Builds the body of a method of the library.
pub(crate) type Gen = fn(&Fb<'_>);

pub(crate) enum Body {
    /// The bytecode of the method of the same index in the class file.
    Code,
    Native(Gen),
    Abstract,
    /// A `native` method of a class file.
    Missing,
    /// A method of a class of the JDK that is cut out on purpose, and
    /// why: calling it ends the program with that reason (see `subst`).
    Cut(&'static str),
    /// The method of the class of a lambda.
    Lambda(Rc<crate::indy::Lambda>),
}

pub(crate) struct MethodInfo {
    pub name: String,
    pub desc: String,
    pub access: u16,
    pub body: Body,
}

impl MethodInfo {
    pub fn is_static(&self) -> bool {
        self.access & cf::ACC_STATIC != 0
    }

    /// Whether calls go through the table of virtual methods.
    pub fn is_virtual(&self) -> bool {
        self.access & (cf::ACC_STATIC | cf::ACC_PRIVATE) == 0 && !self.name.starts_with('<')
    }
}

pub(crate) struct FieldInfo {
    pub name: String,
    pub ty: JType,
    pub is_static: bool,
    /// From the start of the object, or of the static data of the class.
    pub offset: u32,
    /// The `ConstantValue` of a static field of a class file.
    pub constant: Option<u16>,
    /// For a static field of the library: gives the symbol whose address
    /// the field holds at first.
    pub init: Option<fn(&World<'_>) -> String>,
}

pub(crate) struct VSlot {
    pub name: String,
    pub desc: String,
    /// The class (its number) and the index of the method; `None` when it
    /// is abstract.
    pub target: Option<(usize, usize)>,
    /// The method comes from an interface: a method of a class replaces it.
    pub from_interface: bool,
    /// The package of the class that declared the slot, when only that
    /// package may override it.
    pub package: Option<String>,
}

pub(crate) struct ClassInfo {
    pub id: usize,
    pub name: String,
    pub access: u16,
    pub super_class: Option<Rc<ClassInfo>>,
    pub interfaces: Vec<Rc<ClassInfo>>,
    /// For an array: the type of its elements.
    pub element: Option<JType>,
    pub element_class: Option<Rc<ClassInfo>>,
    /// The index of the class file, in the classes given to `import`.
    pub file: Option<usize>,
    pub library: bool,
    pub fields: Vec<FieldInfo>,
    pub methods: Vec<MethodInfo>,
    pub instance_size: u32,
    pub statics_size: u32,
    pub vtable: Vec<VSlot>,
    /// Every class and interface this one is a subtype of, itself left out.
    pub supers: Vec<Rc<ClassInfo>>,
    /// Whether using the class runs code first: it or a class initialized
    /// with it has a `<clinit>`.
    pub needs_init: bool,
}

impl ClassInfo {
    pub fn is_interface(&self) -> bool {
        self.access & cf::ACC_INTERFACE != 0
    }

    pub fn is_array(&self) -> bool {
        self.element.is_some()
    }

    pub fn is_subclass_of(&self, other: &ClassInfo) -> bool {
        self.id == other.id || self.supers.iter().any(|s| s.id == other.id)
    }

    pub fn method(&self, name: &str, desc: &str) -> Option<usize> {
        self.methods.iter().position(|m| m.name == name && m.desc == desc)
    }

    fn has_clinit(&self) -> bool {
        self.method("<clinit>", "()V").is_some()
    }

    /// An interface with a default method is initialized with the classes
    /// that implement it (JVMS 5.5).
    pub fn has_defaults(&self) -> bool {
        self.methods.iter().any(|m| m.is_virtual() && !matches!(m.body, Body::Abstract))
    }

    /// The symbol of the descriptor of the class.
    pub fn symbol(&self) -> String {
        format!("{}.$class", self.name)
    }

    pub fn statics_symbol(&self) -> String {
        format!("{}.$static", self.name)
    }

    pub fn method_symbol(&self, index: usize) -> String {
        let m = &self.methods[index];
        format!("{}.{}{}", self.name, m.name, m.desc)
    }

    /// The slot of the virtual method `name` `desc`: the last one, which
    /// the most derived declaration made.
    pub fn vslot(&self, name: &str, desc: &str) -> Option<usize> {
        self.vtable.iter().rposition(|s| s.name == name && s.desc == desc)
    }

    /// An instance field of this class or of a superclass.
    pub fn field(&self, name: &str) -> Option<&FieldInfo> {
        self.fields
            .iter()
            .find(|f| f.name == name && !f.is_static)
            .or_else(|| self.super_class.as_ref().and_then(|s| s.field(name)))
    }
}

/// What a class is made of, before it is linked.
pub(crate) struct ClassSpec {
    pub name: String,
    pub access: u16,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<FieldInfo>,
    pub methods: Vec<MethodInfo>,
    pub file: Option<usize>,
    pub library: bool,
}

impl ClassSpec {
    /// A public class of the library; `super_name` is empty for `Object`.
    pub fn new(name: &str, super_name: &str) -> ClassSpec {
        ClassSpec {
            name: name.into(),
            access: cf::ACC_PUBLIC,
            super_name: (!super_name.is_empty()).then(|| super_name.to_string()),
            interfaces: vec![],
            fields: vec![],
            methods: vec![],
            file: None,
            library: true,
        }
    }

    pub fn interface(name: &str) -> ClassSpec {
        let mut c = ClassSpec::new(name, "java/lang/Object");
        c.access |= cf::ACC_INTERFACE | cf::ACC_ABSTRACT;
        c
    }

    pub fn access(mut self, flags: u16) -> ClassSpec {
        self.access |= flags;
        self
    }

    pub fn implements(mut self, names: &[&str]) -> ClassSpec {
        self.interfaces.extend(names.iter().map(|n| n.to_string()));
        self
    }

    pub fn field(mut self, name: &str, desc: &str) -> ClassSpec {
        let ty = descriptor::field_type(desc).expect("descriptor of the library");
        self.fields.push(FieldInfo { name: name.into(), ty, is_static: false, offset: 0, constant: None, init: None });
        self
    }

    pub fn static_field(mut self, name: &str, desc: &str, init: fn(&World<'_>) -> String) -> ClassSpec {
        let ty = descriptor::field_type(desc).expect("descriptor of the library");
        self.fields.push(FieldInfo {
            name: name.into(),
            ty,
            is_static: true,
            offset: 0,
            constant: None,
            init: Some(init),
        });
        self
    }

    fn add(mut self, name: &str, desc: &str, access: u16, body: Body) -> ClassSpec {
        debug_assert!(descriptor::method_type(desc).is_some(), "{name}{desc}");
        self.methods.push(MethodInfo { name: name.into(), desc: desc.into(), access: access | cf::ACC_PUBLIC, body });
        self
    }

    /// An instance method (or a constructor).
    pub fn method(self, name: &str, desc: &str, body: Gen) -> ClassSpec {
        self.add(name, desc, 0, Body::Native(body))
    }

    /// An instance method no class overrides.
    pub fn final_method(self, name: &str, desc: &str, body: Gen) -> ClassSpec {
        self.add(name, desc, cf::ACC_FINAL, Body::Native(body))
    }

    pub fn static_method(self, name: &str, desc: &str, body: Gen) -> ClassSpec {
        self.add(name, desc, cf::ACC_STATIC, Body::Native(body))
    }

    pub fn abstract_method(self, name: &str, desc: &str) -> ClassSpec {
        self.add(name, desc, cf::ACC_ABSTRACT, Body::Abstract)
    }
}

/// Builds a function that was asked for.
pub(crate) type Make = Box<dyn for<'w> FnOnce(&'w World<'w>) -> Result<Function, Error>>;

/// A direct call that waits: the class of its receiver, the class that
/// has the method, and the method.
type Waiting = (Rc<ClassInfo>, Rc<ClassInfo>, usize);

pub(crate) struct World<'w> {
    pub input: &'w [Class],
    pub options: &'w Options,
    /// Where the classes that neither the program nor the library has
    /// come from.
    pub jdk: Option<&'w crate::Jdk>,
    /// Whether the program starts threads: the module is then made for
    /// several (see `threads`).
    pub threads: bool,
    /// Set when a module made for one thread reaches what starts or waits
    /// for another: the program is then translated again, for several.
    pub wants_threads: Cell<bool>,
    /// The classes of class files that the program makes objects of:
    /// only their virtual methods can be reached through a table.
    instantiated: RefCell<HashSet<usize>>,
    /// The function being built, and for each function the one that was
    /// being built when it was first asked for: an error in the classes
    /// of the JDK tells how the program gets there.
    building: RefCell<String>,
    /// Direct calls of instance methods whose receiver is of a class the
    /// program makes no object of, so far: the class, then the method.
    waiting: RefCell<Vec<Waiting>>,
    asked_by: RefCell<HashMap<String, String>>,
    by_name: HashMap<&'w str, usize>,
    classes: RefCell<Vec<Rc<ClassInfo>>>,
    ids: RefCell<HashMap<String, usize>>,
    loading: RefCell<Vec<String>>,
    strings: RefCell<HashMap<Vec<u16>, String>>,
    /// The names of the functions asked for.
    known: RefCell<HashSet<String>>,
    queue: RefCell<Vec<(String, Make)>>,
    functions: RefCell<Vec<Function>>,
    data: RefCell<Vec<Data>>,
    data_names: RefCell<HashSet<String>>,
    /// The names and descriptors virtual calls use.
    called: RefCell<HashSet<(String, String)>>,
    /// The numbers of the names and descriptors interface calls use.
    selectors: RefCell<HashMap<(String, String), u32>>,
    /// `Enum.valueOf` is used: enums need the function of their constants.
    pub enum_values: Cell<bool>,
    counter: Cell<u32>,
    error: RefCell<Option<Error>>,
    /// The static cells that may refer to objects of the heap: a symbol,
    /// an offset in it, and the number of references from there.
    roots: RefCell<Vec<(String, u32, u32)>>,
    /// For the tests of the collector ([`crate::GcFault::Exception`]):
    /// by function, the values that are the exception of a call.
    exceptions: RefCell<HashMap<String, Vec<ryvex_ir::Value>>>,
    /// By function, its calls through a table of methods: the call, and
    /// the end of the names of the functions it may reach.
    virtuals: RefCell<HashMap<String, Vec<(ryvex_ir::Value, String)>>>,
}

/// The default method `name` `desc` among the interfaces of `supers` that
/// no other of them overrides, if there is exactly one.
fn most_specific(supers: &[Rc<ClassInfo>], name: &str, desc: &str) -> Option<(usize, usize)> {
    let declaring: Vec<(&Rc<ClassInfo>, usize)> = supers
        .iter()
        .filter(|s| s.is_interface())
        .filter_map(|s| s.method(name, desc).filter(|&m| s.methods[m].is_virtual()).map(|m| (s, m)))
        .collect();
    let mut found = None;
    for (i, m) in &declaring {
        let overridden = declaring.iter().any(|(j, _)| j.id != i.id && j.is_subclass_of(i));
        if !overridden && !matches!(i.methods[*m].body, Body::Abstract) {
            if found.is_some() {
                return None;
            }
            found = Some((i.id, *m));
        }
    }
    found
}

impl<'w> World<'w> {
    pub fn new(
        input: &'w [Class],
        options: &'w Options,
        jdk: Option<&'w crate::Jdk>,
        threads: bool,
    ) -> Result<World<'w>, Error> {
        let mut by_name = HashMap::new();
        for (i, c) in input.iter().enumerate() {
            if by_name.insert(c.name.as_str(), i).is_some() {
                return Err(Error::new(format!("the class {} is given twice", descriptor::dotted(&c.name))));
            }
        }
        Ok(World {
            input,
            jdk,
            threads,
            wants_threads: Cell::new(false),
            instantiated: RefCell::default(),
            building: RefCell::default(),
            waiting: RefCell::default(),
            asked_by: RefCell::default(),
            options,
            by_name,
            classes: RefCell::default(),
            ids: RefCell::default(),
            loading: RefCell::default(),
            strings: RefCell::default(),
            known: RefCell::default(),
            queue: RefCell::default(),
            functions: RefCell::default(),
            data: RefCell::default(),
            data_names: RefCell::default(),
            called: RefCell::default(),
            selectors: RefCell::default(),
            enum_values: Cell::new(false),
            counter: Cell::new(0),
            error: RefCell::default(),
            roots: RefCell::default(),
            exceptions: RefCell::default(),
            virtuals: RefCell::default(),
        })
    }

    /// Records an error found where no `Result` is returned (while the
    /// library builds a function); the first one is what `import` gives.
    pub fn fail(&self, e: Error) {
        self.error.borrow_mut().get_or_insert(e);
    }

    /// Tells the collector that `count` cells of 8 bytes at `offset` in
    /// the data object `symbol` may refer to objects of the heap.
    pub fn root(&self, symbol: &str, offset: u32, count: u32) {
        self.roots.borrow_mut().push((symbol.to_string(), offset, count));
    }

    /// The static roots, each once, in a fixed order.
    pub fn static_roots(&self) -> Vec<(String, u32, u32)> {
        let mut roots = self.roots.borrow().clone();
        roots.sort();
        roots.dedup();
        roots
    }

    /// Notes a value of `function` that is an exception on its way to a
    /// handler; only the fault that needs them keeps them.
    pub fn note_exception(&self, function: &str, value: ryvex_ir::Value) {
        if self.options.gc_fault == Some(crate::GcFault::Exception) {
            self.exceptions.borrow_mut().entry(function.to_string()).or_default().push(value);
        }
    }

    /// Notes that the call `call` of `function` goes through a table of
    /// methods to an implementation of `name` `desc`: the collector then
    /// knows which functions it may reach (see [`ClassInfo::method_symbol`]).
    pub fn note_virtual(&self, function: &str, call: ryvex_ir::Value, name: &str, desc: &str) {
        self.virtuals.borrow_mut().entry(function.to_string()).or_default().push((call, format!(".{name}{desc}")));
    }

    pub fn virtual_calls(&self, function: &str) -> Vec<(ryvex_ir::Value, String)> {
        self.virtuals.borrow().get(function).cloned().unwrap_or_default()
    }

    pub fn exception_values(&self, function: &str) -> Vec<ryvex_ir::Value> {
        self.exceptions.borrow().get(function).cloned().unwrap_or_default()
    }

    /// A number no other call gives.
    pub fn fresh(&self) -> u32 {
        self.counter.set(self.counter.get() + 1);
        self.counter.get()
    }

    pub fn class_by_id(&self, id: usize) -> Rc<ClassInfo> {
        self.classes.borrow()[id].clone()
    }

    pub fn loaded(&self, name: &str) -> Option<Rc<ClassInfo>> {
        self.ids.borrow().get(name).map(|&id| self.classes.borrow()[id].clone())
    }

    /// The class `name`, loaded and linked if it was not.
    pub fn class(&self, name: &str) -> Result<Rc<ClassInfo>, Error> {
        if let Some(c) = self.loaded(name) {
            return Ok(c);
        }
        if self.loading.borrow().iter().any(|n| n == name) {
            return Err(Error::new(format!(
                "the class {} is its own superclass or superinterface",
                descriptor::dotted(name)
            )));
        }
        let spec = if name.starts_with('[') {
            let Some(element) = descriptor::element(name) else {
                return Err(Error::new(format!("{name} is not the descriptor of an array type")));
            };
            let mut spec = ClassSpec::new(name, "java/lang/Object").access(cf::ACC_FINAL);
            spec.library = match &element {
                JType::Ref(e) => self.class(e)?.library,
                _ => true,
            };
            spec
        } else if let Some(spec) = crate::library::class(name) {
            // An interface of the library is its abstract methods only:
            // the one of the JDK has its default and static methods too.
            let bare =
                spec.access & cf::ACC_INTERFACE != 0 && spec.methods.iter().all(|m| matches!(m.body, Body::Abstract));
            match self.jdk {
                Some(jdk) if bare => match jdk.index(name)? {
                    Some(i) => self.file_spec(self.input.len() + i)?,
                    None => spec,
                },
                // What the library only knows for ASCII is left to the JDK.
                Some(_) => {
                    let mut spec = spec;
                    spec.methods.retain(|m| !crate::subst::left_to_the_jdk(name, &m.name, &m.desc));
                    spec
                }
                None => spec,
            }
        } else if let Some(&i) = self.by_name.get(name) {
            self.file_spec(i)?
        } else if let Some(jdk) = self.jdk
            && let Some(i) = jdk.index(name)?
        {
            self.file_spec(self.input.len() + i)?
        } else {
            let jdk = if self.jdk.is_some() { ", nor in java.base of the JDK" } else { "" };
            return Err(Error::new(format!(
                "the class {} is neither in the program nor in the class library{jdk}",
                descriptor::dotted(name)
            )));
        };
        self.loading.borrow_mut().push(name.to_string());
        let linked = self.link(spec);
        self.loading.borrow_mut().pop();
        linked
    }

    /// Adds a class made for a call site.
    /// The byte order of the target.
    pub fn order(&self) -> ryvex_ir::ByteOrder {
        self.options.byte_order
    }

    /// Whether the classes of a JDK are behind those of the library.
    pub fn has_jdk(&self) -> bool {
        self.jdk.is_some()
    }

    /// Whether a class has the name: in the program, in the class
    /// library or in the JDK.
    pub fn exists(&self, name: &str) -> Result<bool, Error> {
        Ok(self.by_name.contains_key(name)
            || crate::library::class(name).is_some()
            || match self.jdk {
                Some(jdk) => jdk.index(name)?.is_some(),
                None => false,
            })
    }

    pub fn define(&self, spec: ClassSpec) -> Result<Rc<ClassInfo>, Error> {
        self.link(spec)
    }

    /// The class file of a number: those of the program come first, then
    /// those of the JDK.
    pub fn file(&self, index: usize) -> Result<&'w Class, Error> {
        match (index.checked_sub(self.input.len()), self.jdk) {
            (Some(i), Some(jdk)) => jdk.class(i),
            _ => Ok(&self.input[index]),
        }
    }

    /// Notes that the program makes objects of `class`.
    pub fn instantiate(&self, class: &ClassInfo) {
        self.instantiated.borrow_mut().insert(class.id);
    }

    /// Whether objects of exactly `class` may exist, as far as the
    /// functions built so far tell: the library makes objects of its
    /// classes as it pleases, the program by `new` only.
    fn dispatches(&self, class: &ClassInfo) -> bool {
        class.file.is_none() || self.instantiated.borrow().contains(&class.id)
    }

    /// Whether an object whose class is `class` or one of its subtypes
    /// may exist.
    fn may_exist(&self, class: &ClassInfo) -> bool {
        (self.classes.borrow().iter())
            .any(|c| self.dispatches(c) && (c.id == class.id || c.supers.iter().any(|s| s.id == class.id)))
    }

    /// The function of the instance method `m` of `owner`, called
    /// directly on an object of `receiver`. It is built once such an
    /// object may exist: a call on what can only be null (the stream of a
    /// collection that is never read from one) does not pull its method
    /// in, and what that method needs.
    pub fn instance_fn(&self, receiver: &Rc<ClassInfo>, owner: &Rc<ClassInfo>, m: usize) -> String {
        if self.may_exist(receiver) {
            return self.method_fn(owner, m);
        }
        self.waiting.borrow_mut().push((receiver.clone(), owner.clone(), m));
        owner.method_symbol(m)
    }

    /// Builds the functions of [`World::instance_fn`] whose receiver may
    /// exist by now.
    fn build_waiting(&self) {
        let waiting = std::mem::take(&mut *self.waiting.borrow_mut());
        for (receiver, owner, m) in waiting {
            if self.may_exist(&receiver) {
                self.method_fn(&owner, m);
            } else {
                self.waiting.borrow_mut().push((receiver, owner, m));
            }
        }
    }

    /// Gives the functions of [`World::instance_fn`] that were never
    /// built a body that ends the program: nothing can call them.
    fn stub_waiting(&self) {
        let waiting = std::mem::take(&mut *self.waiting.borrow_mut());
        for (_, owner, m) in waiting {
            let symbol = owner.method_symbol(m);
            let made = symbol.clone();
            self.request(&symbol, move |w| {
                let method = &owner.methods[m];
                let (params, ret) = ir_signature(&method.desc, method.is_static());
                let f = Fb::new(w, &made, &params, ret, true);
                f.unsupported("a method of a class the program makes no object of was called");
                Ok(f.finish())
            });
        }
    }

    /// The class file the JDK has for the class `class` of the library.
    fn jdk_file(&self, class: &ClassInfo) -> Result<Option<(usize, &'w Class)>, Error> {
        let Some(jdk) = self.jdk.filter(|_| class.library && class.file.is_none() && !class.is_array()) else {
            return Ok(None);
        };
        let Some(index) = jdk.index(&class.name)? else { return Ok(None) };
        Ok(Some((self.input.len() + index, jdk.class(index)?)))
    }

    /// The function of a method that the class `class` of the library
    /// lacks, made from the bytecode the JDK has for it, or from what
    /// `subst` puts in its place; `None` if the JDK has none either.
    fn jdk_method(
        &self,
        class: &Rc<ClassInfo>,
        name: &str,
        desc: &str,
        is_static: bool,
    ) -> Result<Option<String>, Error> {
        let Some((file, of_jdk)) = self.jdk_file(class)? else { return Ok(None) };
        let found = of_jdk
            .methods
            .iter()
            .position(|m| m.name == name && m.descriptor == desc && (m.access & cf::ACC_STATIC != 0) == is_static);
        let Some(method) = found else { return Ok(None) };
        let subst = crate::subst::method(&class.name, name, desc, self.threads);
        if subst.is_none() && of_jdk.methods[method].code.is_none() {
            return Ok(None);
        }
        let symbol = format!("{}.{name}{desc}", class.name);
        let class = class.clone();
        self.request(&symbol, move |w| crate::translate::foreign(w, &class, file, method, subst));
        Ok(Some(symbol))
    }

    /// Why the program may not call the static method `name` `desc` of
    /// `class`, a method of `java.lang.Math` whose results in `java` are
    /// not those of its bytecode (see [`crate::subst::machine_math`]).
    /// The code of the JDK may: it only takes estimates from them
    /// (`BigInteger` the number of digits of a number from `Math.log`).
    pub fn machine_math(&self, class: &str, name: &str, desc: &str) -> Result<Option<&'static str>, Error> {
        // Without a JDK, the class library has none of them.
        let Some(jdk) = self.jdk else { return Ok(None) };
        Ok(crate::subst::machine_math(class, name, desc, jdk.release()?))
    }

    /// The function of a static method that the class `class` of the
    /// library lacks: see [`World::jdk_method`].
    pub fn jdk_static(&self, class: &Rc<ClassInfo>, name: &str, desc: &str) -> Result<Option<String>, Error> {
        self.jdk_method(class, name, desc, true)
    }

    /// The function of an instance method that the final class `class`
    /// of the library lacks. The bytecode of the JDK then runs on an
    /// object of the library: it may call its methods, and not read its
    /// fields (see `translate`), which are not those of the JDK. A class
    /// that can be extended has none: a call would miss the method of a
    /// subclass.
    pub fn jdk_instance(&self, class: &Rc<ClassInfo>, name: &str, desc: &str) -> Result<Option<String>, Error> {
        if class.access & cf::ACC_FINAL == 0 || name.starts_with('<') || !crate::subst::jdk_instance(&class.name) {
            return Ok(None);
        }
        self.jdk_method(class, name, desc, false)
    }

    /// The static fields the JDK gives the class `class` of the library,
    /// and the initializer that sets them: a class of their own, named
    /// after it, that the bytecode of the JDK reads where the class of
    /// the library has no such field. `None` without a JDK that has the
    /// class.
    pub fn companion(&self, class: &Rc<ClassInfo>) -> Result<Option<Rc<ClassInfo>>, Error> {
        let name = format!("{}$jdk", class.name);
        if let Some(c) = self.loaded(&name) {
            return Ok(Some(c));
        }
        if !crate::subst::companion(&class.name) {
            return Ok(None);
        }
        let Some((file, _)) = self.jdk_file(class)? else { return Ok(None) };
        let mut spec = self.file_spec(file)?;
        spec.name = name;
        spec.super_name = Some("java/lang/Object".into());
        spec.interfaces.clear();
        spec.access = cf::ACC_FINAL | cf::ACC_ABSTRACT;
        spec.fields.retain(|f| f.is_static);
        // The methods keep their places: the bytecode of one is found by
        // its index in the class file.
        for m in &mut spec.methods {
            if m.name != "<clinit>" {
                m.name = format!("<{}>", m.name.trim_matches(['<', '>']));
                m.body = Body::Abstract;
            }
        }
        self.link(spec).map(Some)
    }

    fn file_spec(&self, index: usize) -> Result<ClassSpec, Error> {
        let c = self.file(index)?;
        let from_jdk = index >= self.input.len();
        let mut fields: Vec<FieldInfo> = c
            .fields
            .iter()
            .map(|f| FieldInfo {
                name: f.name.clone(),
                ty: descriptor::field_type(&f.descriptor).expect("checked by the parser"),
                is_static: f.access & cf::ACC_STATIC != 0,
                offset: 0,
                constant: f.constant.filter(|_| f.access & cf::ACC_STATIC != 0),
                init: None,
            })
            .collect();
        if from_jdk {
            for (name, desc) in crate::subst::extra_fields(&c.name, self.threads) {
                let ty = descriptor::field_type(desc).expect("a descriptor of subst");
                fields.push(FieldInfo {
                    name: name.to_string(),
                    ty,
                    is_static: false,
                    offset: 0,
                    constant: None,
                    init: None,
                });
            }
        }
        let methods = c
            .methods
            .iter()
            .map(|m| MethodInfo {
                name: m.name.clone(),
                desc: m.descriptor.clone(),
                access: m.access,
                body: match if from_jdk {
                    crate::subst::method(&c.name, &m.name, &m.descriptor, self.threads)
                } else {
                    crate::subst::of_a_runtime(&c.name, &m.name, &m.descriptor)
                } {
                    Some(crate::subst::Subst::Native(body)) => Body::Native(body),
                    Some(crate::subst::Subst::Cut(why)) => Body::Cut(why),
                    None if m.code.is_some() => Body::Code,
                    None if m.access & cf::ACC_NATIVE != 0 => Body::Missing,
                    None => Body::Abstract,
                },
            })
            .collect();
        Ok(ClassSpec {
            name: c.name.clone(),
            access: c.access,
            super_name: c.super_name.clone(),
            interfaces: c.interfaces.clone(),
            fields,
            methods,
            file: Some(index),
            library: from_jdk,
        })
    }

    fn link(&self, spec: ClassSpec) -> Result<Rc<ClassInfo>, Error> {
        let super_class = spec.super_name.as_deref().map(|s| self.class(s)).transpose()?;
        let interfaces: Vec<Rc<ClassInfo>> = spec.interfaces.iter().map(|i| self.class(i)).collect::<Result<_, _>>()?;
        let is_interface = spec.access & cf::ACC_INTERFACE != 0;
        let shown = descriptor::dotted(&spec.name);
        if let Some(s) = &super_class
            && (s.is_interface() || s.access & cf::ACC_FINAL != 0)
        {
            return Err(Error::new(format!(
                "the class {shown} extends {}, which it cannot",
                descriptor::dotted(&s.name)
            )));
        }
        if let Some(i) = interfaces.iter().find(|i| !i.is_interface()) {
            return Err(Error::new(format!(
                "the class {shown} implements {}, which is not an interface",
                descriptor::dotted(&i.name)
            )));
        }
        let element = if spec.name.starts_with('[') { descriptor::element(&spec.name) } else { None };
        let element_class = match &element {
            Some(JType::Ref(e)) => Some(self.class(e)?),
            _ => None,
        };

        // The supertypes, each once.
        let mut supers: Vec<Rc<ClassInfo>> = vec![];
        for s in super_class.iter().chain(&interfaces) {
            for t in std::iter::once(s).chain(&s.supers) {
                if !supers.iter().any(|x| x.id == t.id) {
                    supers.push(t.clone());
                }
            }
        }

        // The fields: instance fields after those of the superclass.
        let mut fields = spec.fields;
        let mut instance_size = super_class.as_ref().map_or(8, |s| s.instance_size);
        let mut statics_size = STATICS_START;
        for f in &mut fields {
            let size = f.ty.storage().bytes();
            let at = if f.is_static { &mut statics_size } else { &mut instance_size };
            f.offset = at.next_multiple_of(size);
            *at = f.offset + size;
        }

        // The virtual methods: those of the superclass, overridden or
        // followed by those the class declares (JVMS 5.4.5), then the
        // methods of its interfaces that no class declares.
        let id = self.classes.borrow().len();
        let mut vtable: Vec<VSlot> = super_class.as_ref().map_or(vec![], |s| {
            s.vtable
                .iter()
                .map(|v| VSlot {
                    name: v.name.clone(),
                    desc: v.desc.clone(),
                    target: v.target,
                    from_interface: v.from_interface,
                    package: v.package.clone(),
                })
                .collect()
        });
        let package = spec.name.rfind('/').map_or("", |i| &spec.name[..i]).to_string();
        let mut own: Vec<usize> = vec![];
        if !is_interface {
            // The final methods of the class library (not those of class
            // files) are only called directly.
            let library_final = |m: &MethodInfo| spec.file.is_none() && m.access & cf::ACC_FINAL != 0;
            for (i, m) in spec.methods.iter().enumerate().filter(|(_, m)| m.is_virtual() && !library_final(m)) {
                let target = (!matches!(m.body, Body::Abstract)).then_some((id, i));
                let private_to_package = m.access & (cf::ACC_PUBLIC | cf::ACC_PROTECTED) == 0;
                let overridden: Vec<usize> = (0..vtable.len())
                    .filter(|&k| {
                        let v = &vtable[k];
                        v.name == m.name && v.desc == m.desc && v.package.as_ref().is_none_or(|p| *p == package)
                    })
                    .collect();
                if overridden.is_empty() {
                    own.push(vtable.len());
                    vtable.push(VSlot {
                        name: m.name.clone(),
                        desc: m.desc.clone(),
                        target,
                        from_interface: false,
                        package: private_to_package.then(|| package.clone()),
                    });
                }
                for k in overridden {
                    vtable[k].target = target;
                    vtable[k].from_interface = false;
                    if !private_to_package {
                        vtable[k].package = None;
                    }
                    own.push(k);
                }
            }
            // The methods of interfaces: a slot each, with the default
            // method that is the most specific (JVMS 5.4.3.3).
            let mut seen: HashSet<(&str, &str)> = HashSet::new();
            for i in supers.iter().filter(|s| s.is_interface()) {
                for m in i.methods.iter().filter(|m| m.is_virtual()) {
                    if !seen.insert((&m.name, &m.desc)) {
                        continue;
                    }
                    let slot = vtable.iter().rposition(|v| v.name == m.name && v.desc == m.desc);
                    if slot.is_some_and(|k| !vtable[k].from_interface) {
                        continue;
                    }
                    let target = most_specific(&supers, &m.name, &m.desc);
                    match slot {
                        Some(k) => vtable[k].target = target,
                        None => vtable.push(VSlot {
                            name: m.name.clone(),
                            desc: m.desc.clone(),
                            target,
                            from_interface: true,
                            package: None,
                        }),
                    }
                }
            }
        }
        let has_clinit = spec.methods.iter().any(|m| m.name == "<clinit>");
        let from_jdk = spec.file.is_some_and(|file| file >= self.input.len());
        let needs_init = !(from_jdk && crate::subst::zero_initializer(&spec.name, self.threads))
            && (has_clinit
                || !is_interface
                    && (super_class.as_ref().is_some_and(|s| s.needs_init)
                        || supers.iter().any(|s| s.is_interface() && s.has_defaults() && s.has_clinit())));
        let info = Rc::new(ClassInfo {
            id,
            name: spec.name,
            access: spec.access,
            super_class,
            interfaces,
            element,
            element_class,
            file: spec.file,
            library: spec.library,
            fields,
            methods: spec.methods,
            instance_size,
            statics_size,
            vtable,
            supers,
            needs_init,
        });
        debug_assert_eq!(info.id, self.classes.borrow().len());
        self.ids.borrow_mut().insert(info.name.clone(), info.id);
        self.classes.borrow_mut().push(info.clone());
        Ok(info)
    }

    /// Method resolution (JVMS 5.4.3.3 and 5.4.3.4): the class and its
    /// superclasses, then the superinterfaces.
    pub fn find_method(&self, class: &Rc<ClassInfo>, name: &str, desc: &str) -> Option<(Rc<ClassInfo>, usize)> {
        let mut c = Some(class);
        while let Some(k) = c {
            if let Some(m) = k.method(name, desc) {
                return Some((k.clone(), m));
            }
            c = k.super_class.as_ref();
        }
        if let Some((id, m)) = most_specific(&class.supers, name, desc) {
            return Some((self.class_by_id(id), m));
        }
        class.supers.iter().filter(|s| s.is_interface()).find_map(|s| s.method(name, desc).map(|m| (s.clone(), m)))
    }

    /// Field resolution (JVMS 5.4.3.2): the class, its superinterfaces, its
    /// superclass.
    pub fn find_field(&self, class: &Rc<ClassInfo>, name: &str, desc: &str) -> Option<(Rc<ClassInfo>, usize)> {
        let ty = descriptor::field_type(desc)?;
        let own =
            |c: &Rc<ClassInfo>| c.fields.iter().position(|f| f.name == name && f.ty == ty).map(|i| (c.clone(), i));
        own(class)
            .or_else(|| class.interfaces.iter().find_map(|i| self.find_field(i, name, desc)))
            .or_else(|| class.super_class.as_ref().and_then(|s| self.find_field(s, name, desc)))
    }

    /// Adds to an error in a class of the JDK the functions through which
    /// the program reaches the one that was being built.
    fn with_path(&self, e: Error) -> Error {
        let asked_by = self.asked_by.borrow();
        let mut at = self.building.borrow().clone();
        let mut path = vec![];
        while let Some(by) = asked_by.get(&at).filter(|by| path.len() < 12 && !by.is_empty()) {
            path.push(by.clone());
            at = by.clone();
        }
        if path.is_empty() {
            return e;
        }
        Error::new(format!("{e}\n  reached from {}", path.join("\n  from ")))
    }

    /// Asks for the function `name`, built by `make` if nothing asked for
    /// it before.
    pub fn request(&self, name: &str, make: impl for<'x> FnOnce(&'x World<'x>) -> Result<Function, Error> + 'static) {
        if self.known.borrow_mut().insert(name.to_string()) {
            self.queue.borrow_mut().push((name.to_string(), Box::new(make)));
            if self.jdk.is_some() {
                self.asked_by.borrow_mut().insert(name.to_string(), self.building.borrow().clone());
            }
        }
    }

    /// The function of a method, which is generated.
    pub fn method_fn(&self, class: &Rc<ClassInfo>, index: usize) -> String {
        let name = class.method_symbol(index);
        let class = class.clone();
        self.request(&name, move |w| crate::translate::method(w, &class, index));
        name
    }

    /// Notes that a virtual call names `name` and `desc`.
    pub fn call_virtual(&self, name: &str, desc: &str) {
        self.called.borrow_mut().insert((name.to_string(), desc.to_string()));
    }

    /// The number of `name` and `desc` in the tables of interface methods.
    pub fn selector(&self, name: &str, desc: &str) -> u32 {
        self.call_virtual(name, desc);
        let mut selectors = self.selectors.borrow_mut();
        let next = selectors.len() as u32 + 1;
        *selectors.entry((name.to_string(), desc.to_string())).or_insert(next)
    }

    /// Adds a data object; `false` if one of this name was added before.
    pub fn add_data(&self, data: Data) -> bool {
        if !self.data_names.borrow_mut().insert(data.name.clone()) {
            return false;
        }
        self.data.borrow_mut().push(data);
        true
    }

    pub fn has_data(&self, name: &str) -> bool {
        self.data_names.borrow().contains(name)
    }

    /// The symbol of the `String` of a constant: the same for equal texts.
    pub fn string(&self, units: &[u16]) -> String {
        if let Some(s) = self.strings.borrow().get(units) {
            return s.clone();
        }
        let name = format!("jvm.str.{}", self.strings.borrow().len());
        self.strings.borrow_mut().insert(units.to_vec(), name.clone());
        // The `String`, then its `char[]`.
        let mut bytes = vec![0u8; 32];
        bytes::put_u32(self.order(), &mut bytes, 24, units.len() as u32);
        for &u in units {
            bytes::u16(self.order(), &mut bytes, u);
        }
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let relocs = vec![
            Reloc { offset: 0, symbol: "java/lang/String.$class".into(), addend: 0, form: RelocForm::Abs64 },
            Reloc { offset: 8, symbol: name.clone(), addend: 16, form: RelocForm::Abs64 },
            Reloc { offset: 16, symbol: "[C.$class".into(), addend: 0, form: RelocForm::Abs64 },
        ];
        if let Err(e) = self.class("java/lang/String").and_then(|_| self.class("[C")) {
            self.fail(e);
        }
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
        name
    }

    pub fn str(&self, text: &str) -> String {
        self.string(&text.encode_utf16().collect::<Vec<u16>>())
    }

    /// Generates every function asked for, and those they ask for.
    pub fn run(&self) -> Result<(), Error> {
        // For one thread, the translation goes on after an error, to find
        // whether the program starts threads: it is then translated again
        // for several, and the error may not be one there.
        let mut first = None;
        loop {
            loop {
                let next = self.queue.borrow_mut().pop();
                let Some((name, make)) = next else { break };
                if self.wants_threads.get()
                    && let Some(e) = first.take()
                {
                    return Err(e);
                }
                self.building.replace(name);
                let made = make(self);
                let error = self.error.borrow_mut().take();
                let f = match (made, error) {
                    (Ok(f), None) => f,
                    (Err(e), _) | (_, Some(e)) if self.threads => return Err(self.with_path(e)),
                    (Err(e), _) | (_, Some(e)) => {
                        first.get_or_insert(self.with_path(e));
                        continue;
                    }
                };
                self.functions.borrow_mut().push(f);
            }
            // The virtual methods the calls seen so far may reach.
            self.building.replace("a call through a table of methods".into());
            let mut i = 0;
            while i < self.classes.borrow().len() {
                let c = self.class_by_id(i);
                i += 1;
                for v in c.vtable.iter().filter(|_| self.dispatches(&c)) {
                    if let Some((id, m)) = v.target
                        && self.called.borrow().contains(&(v.name.clone(), v.desc.clone()))
                    {
                        self.method_fn(&self.class_by_id(id), m);
                    }
                }
                if self.enum_values.get() && is_enum(&c) {
                    crate::runtime::enum_values_fn(self, &c);
                }
            }
            // What gives the references the collector cleared to their
            // queues, once the program has references (see `gc`).
            if self.loaded(REFERENCE).is_some() {
                self.helper("ref.drain");
            }
            self.build_waiting();
            if self.queue.borrow().is_empty() {
                self.stub_waiting();
                if self.queue.borrow().is_empty() {
                    return first.map_or(Ok(()), Err);
                }
            }
        }
    }

    /// The module: the functions generated, the descriptors and the static
    /// fields of the classes loaded.
    pub fn finish(self) -> Result<Module, Error> {
        // The classes the descriptors refer to are loaded before any is
        // written.
        self.class("java/lang/String")?;
        self.class("[C")?;
        // So are those the static fields of the library refer to.
        let mut next = 0;
        while next < self.classes.borrow().len() {
            let c = self.class_by_id(next);
            c.fields.iter().filter_map(|f| f.init).for_each(|init| drop(init(&self)));
            next += 1;
        }
        let class_class = self.loaded("java/lang/Class");
        let count = self.classes.borrow().len();
        for i in 0..count {
            let c = self.class_by_id(i);
            self.class_data(&c, class_class.is_some())?;
        }
        debug_assert_eq!(count, self.classes.borrow().len());
        if let Some(e) = self.error.borrow_mut().take() {
            return Err(e);
        }
        let mut functions = std::mem::take(&mut *self.functions.borrow_mut());
        crate::gc::finish(&self, &mut functions)?;
        functions.sort_by(|a, b| (a.name != "main").cmp(&(b.name != "main")).then_with(|| a.name.cmp(&b.name)));
        let mut data = self.data.into_inner();
        data.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Module { functions, data, ..Default::default() })
    }

    fn class_data(&self, c: &Rc<ClassInfo>, class_class: bool) -> Result<(), Error> {
        let ptr = |bytes: &mut Vec<u8>, relocs: &mut Vec<Reloc>, symbol: Option<String>| {
            if let Some(symbol) = symbol {
                relocs.push(Reloc { offset: bytes.len() as u32, symbol, addend: 0, form: RelocForm::Abs64 });
            }
            bytes.extend_from_slice(&[0; 8]);
        };
        let called = self.called.borrow();
        let is_called = |v: &VSlot| called.contains(&(v.name.clone(), v.desc.clone()));
        // A class the program makes no object of has an empty table.
        let dispatches = self.dispatches(c);
        let target = |v: &VSlot| {
            v.target.filter(|_| dispatches && is_called(v)).map(|(id, m)| self.class_by_id(id).method_symbol(m))
        };

        // The supertypes. Arrays are also `Cloneable` and `Serializable`.
        let mut supers: Vec<String> = c.supers.iter().map(|s| s.symbol()).collect();
        if c.is_array() {
            for name in ["java/lang/Cloneable", "java/io/Serializable"] {
                supers.extend(self.loaded(name).map(|s| s.symbol()));
            }
        }
        let (mut bytes, mut relocs) = (vec![], vec![]);
        bytes::u64(self.order(), &mut bytes, supers.len() as u64);
        for s in supers {
            ptr(&mut bytes, &mut relocs, Some(s));
        }
        let supers_symbol = format!("{}.$supers", c.name);
        self.add_data(Data {
            name: supers_symbol.clone(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs,
        });

        // The interface methods of the classes that have instances.
        let mut itable = None;
        if !c.is_interface() && c.access & cf::ACC_ABSTRACT == 0 {
            let mut entries: Vec<(u32, String)> = self
                .selectors
                .borrow()
                .iter()
                .filter_map(|((name, desc), &n)| Some((n, target(&c.vtable[c.vslot(name, desc)?])?)))
                .collect();
            entries.sort();
            if !entries.is_empty() {
                let (mut bytes, mut relocs) = (vec![], vec![]);
                bytes::u64(self.order(), &mut bytes, entries.len() as u64);
                for (n, symbol) in entries {
                    bytes::u64(self.order(), &mut bytes, n as u64);
                    ptr(&mut bytes, &mut relocs, Some(symbol));
                }
                let name = format!("{}.$itable", c.name);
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
                itable = Some(name);
            }
        }

        // The fields of reference type, those of the superclasses too, but
        // the referent of a `Reference`.
        let mut offsets: Vec<u32> = vec![];
        let mut k = Some(c);
        while let Some(class) = k {
            let weak = |f: &FieldInfo| class.name == REFERENCE && f.name == REFERENT;
            offsets.extend(class.fields.iter().filter(|f| !f.is_static && f.ty.is_ref() && !weak(f)).map(|f| f.offset));
            k = class.super_class.as_ref();
        }
        offsets.sort_unstable();
        let mut refs = None;
        if !offsets.is_empty() && !c.is_array() && !c.is_interface() {
            let mut bytes = vec![];
            bytes::u32(self.order(), &mut bytes, offsets.len() as u32);
            for o in offsets {
                bytes::u32(self.order(), &mut bytes, o);
            }
            let name = format!("{}.$refs", c.name);
            self.add_data(Data {
                name: name.clone(),
                linkage: Linkage::Local,
                writable: false,
                align: 4,
                bytes,
                zeros: 0,
                section: None,
                relocs: vec![],
            });
            refs = Some(name);
        }

        let (mut bytes, mut relocs) = (vec![], vec![]);
        ptr(&mut bytes, &mut relocs, class_class.then(|| "java/lang/Class.$class".to_string()));
        ptr(&mut bytes, &mut relocs, Some(self.str(&descriptor::dotted(&c.name))));
        ptr(&mut bytes, &mut relocs, c.super_class.as_ref().map(|s| s.symbol()));
        let mut flags = 0;
        let below = |name: &str| !c.is_interface() && self.loaded(name).is_some_and(|r| c.is_subclass_of(&r));
        for (on, flag) in [
            (c.is_interface(), FLAG_INTERFACE),
            (c.is_array(), FLAG_ARRAY),
            (c.library, FLAG_LIBRARY),
            (c.access & cf::ACC_ABSTRACT != 0, FLAG_ABSTRACT),
            (PRIMITIVES.contains(&&*c.name), FLAG_PRIMITIVE),
            (below(REFERENCE), FLAG_REFERENCE),
            (below("java/lang/ref/SoftReference"), FLAG_SOFT),
        ] {
            if on {
                flags |= flag;
            }
        }
        bytes::u32(self.order(), &mut bytes, flags as u32);
        let size = match &c.element {
            Some(e) => e.storage().bytes(),
            None => c.instance_size.next_multiple_of(8),
        };
        bytes::u32(self.order(), &mut bytes, size);
        ptr(&mut bytes, &mut relocs, c.element_class.as_ref().map(|e| e.symbol()));
        ptr(&mut bytes, &mut relocs, Some(supers_symbol));
        ptr(&mut bytes, &mut relocs, itable);
        let values = (self.enum_values.get() && is_enum(c)).then(|| crate::runtime::enum_values_fn(self, c));
        ptr(&mut bytes, &mut relocs, values);
        ptr(&mut bytes, &mut relocs, refs);
        let array = if c.is_array() { format!("[{}", c.name) } else { format!("[L{};", c.name) };
        ptr(&mut bytes, &mut relocs, self.loaded(&array).map(|a| a.symbol()));
        debug_assert_eq!(bytes.len(), CLASS_VTABLE as usize);
        for v in &c.vtable {
            ptr(&mut bytes, &mut relocs, target(v));
        }
        self.add_data(Data {
            name: c.symbol(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs,
        });

        // The static fields, with the constants the class file gives them.
        if c.is_array() || (c.statics_size == STATICS_START && !c.needs_init) {
            return Ok(());
        }
        let mut bytes = vec![0u8; c.statics_size.next_multiple_of(8) as usize];
        let mut relocs = vec![];
        for f in c.fields.iter().filter(|f| f.is_static) {
            let at = f.offset as usize;
            if f.ty.is_ref() {
                self.root(&c.statics_symbol(), f.offset, 1);
            }
            if let Some(init) = f.init {
                relocs.push(Reloc { offset: f.offset, symbol: init(self), addend: 0, form: RelocForm::Abs64 });
            }
            let (Some(index), Some(file)) = (f.constant, c.file) else { continue };
            let class = self.file(file)?;
            let value: u64 = match (class.constant(index)?, &f.ty) {
                (cf::Constant::Integer(x), JType::Boolean | JType::Byte | JType::Char | JType::Short | JType::Int) => {
                    *x as u64
                }
                (cf::Constant::Long(x), JType::Long) => *x as u64,
                (cf::Constant::Float(x), JType::Float) => x.to_bits() as u64,
                (cf::Constant::Double(x), JType::Double) => x.to_bits(),
                (cf::Constant::String(s), JType::Ref(_)) => {
                    relocs.push(Reloc {
                        offset: f.offset,
                        symbol: self.string(&class.utf16(*s)?),
                        addend: 0,
                        form: RelocForm::Abs64,
                    });
                    0
                }
                _ => {
                    return Err(Error::new(format!(
                        "{}.{}: the constant value does not have the type of the field",
                        descriptor::dotted(&c.name),
                        f.name
                    )));
                }
            };
            let n = f.ty.storage().bytes() as usize;
            bytes::put_sized(self.order(), &mut bytes, at, n, value);
        }
        self.add_data(Data {
            name: c.statics_symbol(),
            linkage: Linkage::Local,
            writable: true,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs,
        });
        Ok(())
    }
}

/// Whether the class is an enum with the `values` method javac writes.
pub(crate) fn is_enum(c: &ClassInfo) -> bool {
    c.access & cf::ACC_ENUM != 0 && c.method("values", &format!("()[L{};", c.name)).is_some()
}

/// The parameters and the result of a method in the IR, the receiver first.
pub(crate) fn ir_signature(desc: &str, is_static: bool) -> (Vec<Type>, Option<Type>) {
    let (params, ret) = descriptor::method_type(desc).expect("checked when the class was read");
    let mut types: Vec<Type> = if is_static { vec![] } else { vec![Type::Ptr] };
    types.extend(params.iter().map(|p| p.stack()));
    (types, (ret != JType::Void).then(|| ret.stack()))
}
