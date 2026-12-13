//! `invokedynamic` call sites, resolved when the program is translated.
//!
//! - `StringConcatFactory.makeConcatWithConstants` and `makeConcat` (string
//!   concatenation as javac writes it since Java 9): the recipe is
//!   expanded into appends to a `StringBuilder`.
//! - `LambdaMetafactory.metafactory` (lambdas and method references): the
//!   call site gets a class of its own that implements the interface,
//!   holds the captured values in fields, and whose method calls the
//!   implementation, converting arguments and result as the metafactory
//!   specifies (casts, boxing, unboxing, widening).
//! - `ObjectMethods.bootstrap` (the `toString`, `equals` and `hashCode`
//!   javac gives a record): the code is written at the call site, from
//!   the fields of the record the bootstrap arguments list.
//! - `SwitchBootstraps.typeSwitch` (a `switch` over patterns): a chain of
//!   tests, for labels that are classes or strings.
//!
//! Any other bootstrap method is an error that names it.

use crate::Error;
use crate::classfile::{self as cf, Constant};
use crate::descriptor::{self, JType};
use crate::emit::{Fb, V};
use crate::translate::Tx;
use crate::world::*;
use ryvex_ir::Type;
use std::rc::Rc;

use Type::{F32, F64, I32, I64, Ptr};

type Res<T> = Result<T, Error>;

/// What the method of the class of a lambda does.
pub(crate) struct Lambda {
    captures: Vec<JType>,
    /// The parameters and the result of the interface method, erased.
    sam: (Vec<JType>, JType),
    /// The same for this call site (`instantiatedMethodType`).
    instantiated: (Vec<JType>, JType),
    /// The kind of the method handle of the implementation (JVMS 5.4.3.5).
    kind: u8,
    class: String,
    name: String,
    desc: String,
}

pub(crate) fn call_site(tx: &mut Tx<'_>, index: u16) -> Res<()> {
    let file = tx.file;
    let Constant::InvokeDynamic(bootstrap, nat) = tx.at(file.constant(index))? else {
        return tx.err("invokedynamic of a constant that is not a call site");
    };
    let (name, desc) = tx.at(file.name_and_type(*nat))?;
    let Some(bootstrap) = file.bootstrap_methods.get(*bootstrap as usize) else {
        return tx.err("invokedynamic of a bootstrap method the class does not have");
    };
    let Constant::MethodHandle(_, member) = tx.at(file.constant(bootstrap.method))? else {
        return tx.err("a bootstrap method is not a method handle");
    };
    let (class, method, _, _) = tx.at(file.member_ref(*member))?;
    let Some((params, ret)) = descriptor::method_type(&desc) else {
        return tx.err(format!("bad call site descriptor {desc}"));
    };
    match (class.as_str(), method.as_str()) {
        ("java/lang/invoke/StringConcatFactory", "makeConcatWithConstants") => {
            let Some(Constant::String(recipe)) = bootstrap.arguments.first().map(|&a| file.constant(a)).transpose()?
            else {
                return tx.err("string concatenation without a recipe");
            };
            let recipe = tx.at(file.utf16(*recipe))?;
            concat(tx, &params, &recipe, &bootstrap.arguments[1..])
        }
        ("java/lang/invoke/StringConcatFactory", "makeConcat") => concat(tx, &params, &vec![1; params.len()], &[]),
        ("java/lang/invoke/LambdaMetafactory", "metafactory" | "altMetafactory") => {
            lambda(tx, &name, &params, &ret, &bootstrap.arguments)
        }
        ("java/lang/runtime/ObjectMethods", "bootstrap") => record_method(tx, &name, &bootstrap.arguments),
        ("java/lang/runtime/SwitchBootstraps", "typeSwitch") => type_switch(tx, &bootstrap.arguments),
        _ => tx.err(format!(
            "invokedynamic with the bootstrap method {}.{method} is not supported",
            descriptor::dotted(&class)
        )),
    }
}

/// Appends to the `StringBuilder` `sb` what `String.valueOf` gives for a
/// value of type `ty`.
fn append<'a>(tx: &mut Tx<'a>, sb: V<'a>, v: V<'a>, ty: &JType) -> Res<()> {
    let f = tx.f;
    match ty {
        JType::Boolean => f.h("sb_str", &[sb, f.select(v.ne(0), f.lit("true"), f.lit("false"))]),
        JType::Char => f.h("sb_char", &[sb, v]),
        JType::Byte | JType::Short | JType::Int => f.h("sb_long", &[sb, v.long()]),
        JType::Long => f.h("sb_long", &[sb, v]),
        JType::Float => f.h("sb_float", &[sb, v]),
        JType::Double => f.h("sb_double", &[sb, v]),
        JType::Ref(name) if name == "java/lang/String" => f.h("sb_str", &[sb, v]),
        JType::Ref(_) => {
            let symbol = tx.w.helper("to_string");
            let s = tx.call(&symbol, &[v], Some(Ptr))?;
            f.h("sb_str", &[sb, s])
        }
        JType::Void => return tx.err("string concatenation of a void value"),
    };
    Ok(())
}

/// String concatenation: in the recipe, U+0001 stands for the next
/// argument, U+0002 for the next constant, anything else for itself.
fn concat(tx: &mut Tx<'_>, params: &[JType], recipe: &[u16], constants: &[u16]) -> Res<()> {
    let f = tx.f;
    let file = tx.file;
    let mut args = vec![];
    for p in params.iter().rev() {
        args.push(tx.pop(p.stack())?);
    }
    args.reverse();
    let sb = f.h("sb_new", &[]);
    let (mut next_arg, mut next_constant) = (0, 0);
    let mut text: Vec<u16> = vec![];
    let flush = |text: &mut Vec<u16>| {
        if !text.is_empty() {
            f.h("sb_str", &[sb, f.addr(f.w.string(text))]);
            text.clear();
        }
    };
    for &unit in recipe {
        match unit {
            1 => {
                flush(&mut text);
                let Some(&v) = args.get(next_arg) else {
                    return tx.err("the recipe of a string concatenation takes more arguments than it has");
                };
                append(tx, sb, v, &params[next_arg])?;
                next_arg += 1;
            }
            2 => {
                let constant = constants.get(next_constant).map(|&c| file.constant(c)).transpose();
                next_constant += 1;
                match tx.at(constant)? {
                    Some(Constant::String(s)) => text.extend(tx.at(file.utf16(*s))?),
                    Some(Constant::Integer(x)) => text.extend(x.to_string().encode_utf16()),
                    Some(Constant::Long(x)) => text.extend(x.to_string().encode_utf16()),
                    _ => return tx.err("string concatenation with a constant that is not a string or an integer"),
                }
            }
            _ => text.push(unit),
        }
    }
    flush(&mut text);
    if next_arg != args.len() {
        return tx.err("the recipe of a string concatenation does not take every argument");
    }
    tx.push(f.h("sb_string", &[sb]));
    Ok(())
}

/// The bits of a float or a double, every NaN giving the same.
fn float_bits(v: V<'_>) -> V<'_> {
    let f = v.f;
    if v.ty() == F32 {
        f.select(v.fune(v), f.i32(0x7fc0_0000), v.bitcast(I32))
    } else {
        f.select(v.fune(v), f.i64(0x7ff8_0000_0000_0000), v.bitcast(I64))
    }
}

/// A static method of `java.util.Objects`, called with the handlers of
/// the call site.
fn objects_call<'a>(tx: &mut Tx<'a>, name: &str, desc: &str, args: &[V<'a>]) -> Res<V<'a>> {
    let class = tx.load_class("java/util/Objects")?;
    let Some((owner, m)) = tx.w.find_method(&class, name, desc) else {
        return tx.err(format!("the class library has no method java.util.Objects.{name}{desc}"));
    };
    let symbol = tx.w.method_fn(&owner, m);
    tx.call(&symbol, args, Some(I32))
}

/// The methods javac gives a record through `ObjectMethods.bootstrap`.
/// The arguments are the class, the names of the components separated by
/// `;`, and a method handle that reads the field of each component.
///
/// - `toString` is `Name[a=1, b=2]`, with the simple name of the class.
/// - `equals` holds for a record of the same class whose components are
///   equal: primitives by value (floats as `Float.compare` sees them),
///   references by `Objects.equals`.
/// - `hashCode` is `31 * h + hash(component)` over the components, from 0,
///   each hash being the one of the box of a primitive or
///   `Objects.hashCode`. The specification leaves the combination open;
///   this is what OpenJDK computes.
fn record_method(tx: &mut Tx<'_>, name: &str, arguments: &[u16]) -> Res<()> {
    let f = tx.f;
    let file = tx.file;
    let (Some(&class_at), Some(Constant::String(names))) =
        (arguments.first(), arguments.get(1).map(|&a| file.constant(a)).transpose()?)
    else {
        return tx.err("a record method without the class and the names of the components");
    };
    let record = tx.at(file.class_name(class_at))?;
    let names = String::from_utf16_lossy(&tx.at(file.utf16(*names))?);
    let names: Vec<&str> = names.split(';').filter(|n| !n.is_empty()).collect();
    let mut components = vec![];
    for &getter in &arguments[2..] {
        let Constant::MethodHandle(1, member) = tx.at(file.constant(getter))? else {
            return tx.err("a record component that is not read from a field");
        };
        let (owner, field, desc, _) = tx.at(file.member_ref(*member))?;
        let owner = tx.load_class(&owner)?;
        let Some((holder, at)) = tx.w.find_field(&owner, &field, &desc) else {
            return tx.err(format!("no field {field} in the record {}", descriptor::dotted(&owner.name)));
        };
        components.push((holder.fields[at].offset as i32, holder.fields[at].ty.clone()));
    }
    if names.len() != components.len() {
        return tx.err("a record with as many names as components is expected");
    }
    fn read<'a>(object: V<'a>, (offset, ty): &(i32, JType)) -> V<'a> {
        let v = object.load(ty.storage(), *offset);
        if ty.unsigned() { v.zext(ty.stack()) } else { v.sext(ty.stack()) }
    }
    match name {
        "toString" => {
            let this = tx.pop(Ptr)?;
            let simple =
                record.rsplit(['/', '$']).next().unwrap_or(&record).trim_start_matches(|c: char| c.is_ascii_digit());
            let sb = f.h("sb_new", &[]);
            f.h("sb_str", &[sb, f.lit(&format!("{simple}["))]);
            for (i, (component, name)) in components.iter().zip(&names).enumerate() {
                f.h("sb_str", &[sb, f.lit(&format!("{}{name}=", if i == 0 { "" } else { ", " }))]);
                append(tx, sb, read(this, component), &component.1)?;
            }
            f.h("sb_char", &[sb, f.i32(']' as i64)]);
            tx.push(f.h("sb_string", &[sb]));
        }
        "hashCode" => {
            let this = tx.pop(Ptr)?;
            let mut hash = f.i32(0);
            for component in &components {
                let v = read(this, component);
                let h = match &component.1 {
                    JType::Boolean => f.select(v.ne(0), f.i32(1231), f.i32(1237)),
                    JType::Long => (v ^ v.lshr(32)).int(),
                    JType::Float => float_bits(v),
                    JType::Double => {
                        let bits = float_bits(v);
                        (bits ^ bits.lshr(32)).int()
                    }
                    JType::Ref(_) => objects_call(tx, "hashCode", "(Ljava/lang/Object;)I", &[v])?,
                    _ => v,
                };
                hash = hash * 31 + h;
            }
            tx.push(hash);
        }
        "equals" => {
            let other = tx.pop(Ptr)?;
            let this = tx.pop(Ptr)?;
            let result = f.var(I32);
            let done = f.block();
            // Goes on if `c` holds; the answer is no otherwise.
            let require = |c: V<'_>| {
                let next = f.block();
                f.br(c, next, done);
                f.switch_to(next);
            };
            require(other.ne(0));
            require(other.load(Ptr, 0).eq(this.load(Ptr, 0)));
            for component in &components {
                let (a, b) = (read(this, component), read(other, component));
                let same = match &component.1 {
                    JType::Float | JType::Double => float_bits(a).eq(float_bits(b)),
                    JType::Ref(_) => {
                        let desc = "(Ljava/lang/Object;Ljava/lang/Object;)Z";
                        objects_call(tx, "equals", desc, &[a, b])?.ne(0)
                    }
                    _ => a.eq(b),
                };
                require(same);
            }
            result.set(f.i32(1));
            f.jump(done);
            f.switch_to(done);
            tx.push(result.get());
        }
        _ => return tx.err(format!("the record method {name} is not supported")),
    }
    Ok(())
}

/// `SwitchBootstraps.typeSwitch`: the call site takes the value and the
/// index of the first label to try, and gives the index of the first
/// label that matches from there, the number of labels if none does, or
/// -1 for null. A class matches its instances, a string its equals.
fn type_switch(tx: &mut Tx<'_>, labels: &[u16]) -> Res<()> {
    let f = tx.f;
    let file = tx.file;
    let restart = tx.pop(I32)?;
    let target = tx.pop(Ptr)?;
    let result = f.var_of(f.i32(-1));
    let done = f.block();
    let first = f.block();
    f.br(target.eq(0), done, first);
    f.switch_to(first);
    result.set(f.i32(labels.len() as i64));
    for (i, &label) in labels.iter().enumerate() {
        let matches = match tx.at(file.constant(label))? {
            Constant::Class(_) => {
                let class = tx.at(file.class_name(label))?;
                let class = tx.load_class(&class)?;
                f.h("instanceof", &[target, f.addr(class.symbol())]).ne(0)
            }
            Constant::String(text) => {
                let text = f.addr(f.w.string(&tx.at(file.utf16(*text))?));
                let is_string = target.load(Ptr, 0).eq(f.class_ptr("java/lang/String"));
                // Only a string is compared: the helper reads its text.
                let (test, no, join) = (f.block(), f.block(), f.block());
                f.br(is_string, test, no);
                f.switch_to(test);
                let equal = f.h("str_equal", &[target, text]);
                let from_test = f.current();
                f.jump(join);
                f.switch_to(no);
                let zero = f.i32(0);
                f.jump(join);
                f.switch_to(join);
                let phi = f.phi(join, I32);
                f.set_phi(phi, vec![(from_test, equal.v), (no, zero.v)]);
                f.wrap(phi).ne(0)
            }
            _ => return tx.err("a switch over patterns with a label that is not a class or a string"),
        };
        let (found, next) = (f.block(), f.block());
        f.br(matches & restart.sle(i as i64), found, next);
        f.switch_to(found);
        result.set(f.i32(i as i64));
        f.jump(done);
        f.switch_to(next);
    }
    f.jump(done);
    f.switch_to(done);
    tx.push(result.get());
    Ok(())
}

fn lambda(tx: &mut Tx<'_>, name: &str, captures: &[JType], interface: &JType, arguments: &[u16]) -> Res<()> {
    let f = tx.f;
    let file = tx.file;
    let method_type = |tx: &Tx<'_>, at: usize| -> Res<(Vec<JType>, JType)> {
        let Some(Constant::MethodType(d)) = arguments.get(at).map(|&a| file.constant(a)).transpose()? else {
            return tx.err("a lambda without the types of its method");
        };
        let desc = file.utf8(*d)?;
        descriptor::method_type(&desc).ok_or_else(|| tx.error(format!("bad method type {desc}")))
    };
    let sam = method_type(tx, 0)?;
    let instantiated = method_type(tx, 2)?;
    let Some(Constant::MethodHandle(kind, member)) = arguments.get(1).map(|&a| file.constant(a)).transpose()? else {
        return tx.err("a lambda without an implementation");
    };
    let (class, impl_name, desc_of_impl, _) = tx.at(file.member_ref(*member))?;
    if !(5..=9).contains(kind) {
        return tx.err(format!("a lambda implemented by a method handle of kind {kind} is not supported"));
    }
    let JType::Ref(interface) = interface else {
        return tx.err("a lambda that is not an object");
    };
    let sam_desc = match arguments.first().map(|&a| file.constant(a)).transpose()? {
        Some(Constant::MethodType(d)) => tx.at(file.utf8(*d))?,
        _ => unreachable!("read above"),
    };
    let interface_class = tx.load_class(interface)?;
    if !interface_class.is_interface() {
        return tx.err(format!("a lambda of {}, which is not an interface", descriptor::dotted(interface)));
    }
    // `altMetafactory` (JDK, `LambdaMetafactory`): flags, then the marker
    // interfaces if the flag 2 is set, then the types of the bridge
    // methods if the flag 4 is set, each list after its length.
    let mut interfaces = vec![interface.clone()];
    let mut methods = vec![(sam_desc, sam)];
    if arguments.len() > 3 {
        let integer = |tx: &Tx<'_>, at: usize| match arguments.get(at).map(|&a| file.constant(a)).transpose() {
            Ok(Some(Constant::Integer(x))) if *x >= 0 => Ok(*x as usize),
            _ => tx.err("a lambda with malformed flags"),
        };
        let flags = integer(tx, 3)?;
        let mut at = 4;
        if flags & 1 != 0 {
            interfaces.push("java/io/Serializable".into());
        }
        if flags & 2 != 0 {
            let count = integer(tx, at)?;
            for &marker in arguments.get(at + 1..at + 1 + count).unwrap_or(&[]) {
                let marker = tx.at(file.class_name(marker))?;
                tx.load_class(&marker)?;
                interfaces.push(marker);
            }
            at += 1 + count;
        }
        if flags & 4 != 0 {
            let count = integer(tx, at)?;
            for bridge in at + 1..at + 1 + count {
                let ty = method_type(tx, bridge)?;
                let Some(Constant::MethodType(d)) = arguments.get(bridge).map(|&a| file.constant(a)).transpose()?
                else {
                    unreachable!("read above")
                };
                methods.push((tx.at(file.utf8(*d))?, ty));
            }
        }
    }
    methods.dedup_by(|a, b| a.0 == b.0);
    let methods = methods
        .into_iter()
        .map(|(desc, sam)| MethodInfo {
            name: name.to_string(),
            desc,
            access: cf::ACC_PUBLIC,
            body: Body::Lambda(Rc::new(Lambda {
                captures: captures.to_vec(),
                sam,
                instantiated: instantiated.clone(),
                kind: *kind,
                class: class.clone(),
                name: impl_name.clone(),
                desc: desc_of_impl.clone(),
            })),
        })
        .collect();
    let spec = ClassSpec {
        name: format!("{}$$Lambda${}", tx.class.name, tx.w.fresh()),
        access: cf::ACC_FINAL | 0x1000,
        super_name: Some("java/lang/Object".into()),
        interfaces,
        fields: captures
            .iter()
            .enumerate()
            .map(|(i, ty)| FieldInfo {
                name: format!("arg${i}"),
                ty: ty.clone(),
                is_static: false,
                offset: 0,
                constant: None,
                init: None,
            })
            .collect(),
        methods,
        file: None,
        library: false,
    };
    let class = tx.at(tx.w.define(spec))?;
    let mut values = vec![];
    for c in captures.iter().rev() {
        values.push(tx.pop(c.stack())?);
    }
    values.reverse();
    let object = f.h("new", &[f.addr(class.symbol())]);
    for (field, v) in class.fields.iter().zip(values) {
        object.store(field.offset as i32, v.trunc(field.ty.storage()));
    }
    tx.push(object);
    Ok(())
}

/// The class that boxes a primitive type, and its method that unboxes.
fn box_of(ty: &JType) -> Option<(&'static str, &'static str)> {
    Some(match ty {
        JType::Boolean => ("java/lang/Boolean", "booleanValue"),
        JType::Byte => ("java/lang/Byte", "byteValue"),
        JType::Char => ("java/lang/Character", "charValue"),
        JType::Short => ("java/lang/Short", "shortValue"),
        JType::Int => ("java/lang/Integer", "intValue"),
        JType::Long => ("java/lang/Long", "longValue"),
        JType::Float => ("java/lang/Float", "floatValue"),
        JType::Double => ("java/lang/Double", "doubleValue"),
        _ => return None,
    })
}

/// The primitive type a class boxes.
fn unboxed(class: &str) -> Option<JType> {
    [JType::Boolean, JType::Byte, JType::Char, JType::Short, JType::Int, JType::Long, JType::Float, JType::Double]
        .into_iter()
        .find(|t| box_of(t).is_some_and(|b| b.0 == class))
}

/// Converts `v` from the type `from` to the type `to`: widening of
/// primitives, boxing, unboxing (of the box `from` is, or else of the box
/// of `to`), or nothing between references.
fn adapt<'a>(f: &'a Fb<'a>, v: V<'a>, from: &JType, to: &JType) -> Res<V<'a>> {
    let bad = || {
        Error::new(format!("a lambda converts {} to {}, which is not supported", from.descriptor(), to.descriptor()))
    };
    Ok(match (from, to) {
        (_, JType::Void) => v,
        (JType::Ref(_), JType::Ref(_)) => v,
        (JType::Ref(class), _) => {
            let inner = unboxed(class).unwrap_or_else(|| to.clone());
            let (boxed, method) = box_of(&inner).ok_or_else(bad)?;
            let object = if unboxed(class).is_some() {
                v
            } else {
                f.h("checkcast", &[v, f.class_ptr(boxed)]);
                v
            };
            f.null_check(object);
            let value = f.scall(boxed, method, &format!("(){}", inner.descriptor()), &[object]);
            adapt(f, value, &inner, to)?
        }
        (_, JType::Ref(_)) => {
            let (boxed, _) = box_of(from).ok_or_else(bad)?;
            f.scall(boxed, "valueOf", &format!("({})L{boxed};", from.descriptor()), &[v])
        }
        _ => match (from.stack(), to.stack()) {
            (a, b) if a == b => v,
            (I32, I64) => v.long(),
            (I32 | I64, F32 | F64) => v.to_float(to.stack()),
            (F32, F64) => v.fext(),
            _ => return Err(bad()),
        },
    })
}

/// Builds the method of the class of a lambda.
pub(crate) fn lambda_body(f: &Fb<'_>, class: &Rc<ClassInfo>, l: &Lambda) -> Res<()> {
    let w = f.w;
    let this = f.param(0);
    let fail = |msg: String| Error::new(format!("lambda in {}: {msg}", descriptor::dotted(&class.name)));
    let target = w.class(&l.class)?;
    let shown = format!("{}.{}{}", descriptor::dotted(&l.class), l.name, l.desc);
    if l.kind == 6
        && let Some(why) = w.machine_math(&l.class, &l.name, &l.desc)?
    {
        return Err(fail(format!("{shown} is not supported: {why}")));
    }
    let found = w.find_method(&target, &l.name, &l.desc);
    // A method a class of the library lacks: the one of the JDK.
    let of_jdk = match (&found, l.kind) {
        (Some(_), _) => None,
        (None, 6) => w.jdk_static(&target, &l.name, &l.desc)?,
        (None, 5 | 7 | 9) => w.jdk_instance(&target, &l.name, &l.desc)?,
        _ => None,
    };
    let (impl_params, impl_ret) = descriptor::method_type(&l.desc).expect("checked by the parser");
    // What the implementation takes: its receiver, if it has one, first.
    let mut wanted: Vec<JType> = vec![];
    if matches!(l.kind, 5 | 7 | 9) {
        wanted.push(JType::Ref(l.class.clone()));
    }
    wanted.extend(impl_params);
    if wanted.len() != l.captures.len() + l.sam.0.len() || l.sam.0.len() != l.instantiated.0.len() {
        return Err(fail("the implementation does not take the captured values and the parameters".into()));
    }
    let mut args: Vec<V> = vec![];
    for (field, ty) in class.fields.iter().zip(&l.captures) {
        let v = this.load(ty.storage(), field.offset as i32);
        args.push(if ty.unsigned() { v.zext(ty.stack()) } else { v.sext(ty.stack()) });
    }
    for (i, (sam, inst)) in l.sam.0.iter().zip(&l.instantiated.0).enumerate() {
        let mut v = f.param(1 + i);
        let to = &wanted[args.len()];
        // An erased parameter is cast to its type at this call site.
        let from = if sam.is_ref() { inst } else { sam };
        if let (JType::Ref(_), JType::Ref(name)) = (sam, to)
            && sam != to
            && name != "java/lang/Object"
            && let Ok(c) = w.class(name)
        {
            f.h("checkcast", &[v, f.addr(c.symbol())]);
        }
        v = adapt(f, v, from, to)?;
        args.push(v);
    }
    let ret = (impl_ret != JType::Void).then(|| impl_ret.stack());
    let init = |c: &Rc<ClassInfo>| {
        if c.needs_init {
            f.jcall(&w.init_fn(c), &[], None);
        }
    };
    let (result, result_type) = match (found, of_jdk) {
        (_, Some(symbol)) => {
            if l.kind == 6 {
                init(&target);
            } else {
                f.null_check(args[0]);
            }
            (f.jcall(&symbol, &args, ret), impl_ret)
        }
        (None, None) => return Err(fail(format!("{shown} is not in the program"))),
        (Some((owner, m)), None) => match l.kind {
            6 => {
                init(&owner);
                (f.jcall(&w.method_fn(&owner, m), &args, ret), impl_ret)
            }
            8 => {
                if let Some(why) = crate::subst::no_instances(&owner, w.threads).filter(|_| owner.library) {
                    f.unsupported(why);
                    return Ok(());
                }
                init(&owner);
                // A constructor reference makes objects of the class as
                // `new` does: their methods are reached through tables.
                w.instantiate(&owner);
                let object = f.h("new", &[f.addr(owner.symbol())]);
                args.insert(0, object);
                f.jcall(&w.method_fn(&owner, m), &args, None);
                (object, JType::Ref(l.class.clone()))
            }
            _ => {
                f.null_check(args[0]);
                let direct = l.kind == 7
                    || owner.methods[m].access & (cf::ACC_PRIVATE | cf::ACC_FINAL) != 0
                    || owner.access & cf::ACC_FINAL != 0;
                let r = if direct {
                    f.jcall(&w.method_fn(&owner, m), &args, ret)
                } else {
                    let object_class = args[0].load(Ptr, 0);
                    let function = if owner.is_interface() && target.is_interface() {
                        let selector = w.selector(&l.name, &l.desc);
                        f.h("itable", &[object_class, f.i64(selector as i64)])
                    } else {
                        let Some(slot) = target.vslot(&l.name, &l.desc) else {
                            return Err(fail(format!("{}{} is not a virtual method", l.name, l.desc)));
                        };
                        w.call_virtual(&l.name, &l.desc);
                        object_class.load(Ptr, CLASS_VTABLE + 8 * slot as i32)
                    };
                    f.jcall_ind(function, &args, ret)
                };
                (r, impl_ret)
            }
        },
    };
    match &l.sam.1 {
        JType::Void => f.ret_void(),
        to => {
            if result_type == JType::Void {
                return Err(fail("the implementation gives no result".into()));
            }
            // A result the interface erases is unboxed as this call site
            // types it.
            let via = if result_type.is_ref() && !to.is_ref() && unboxed_name(&result_type).is_none() {
                &l.instantiated.1
            } else {
                &result_type
            };
            if via != &result_type
                && let JType::Ref(name) = via
            {
                f.h("checkcast", &[result, f.class_ptr(name)]);
            }
            f.ret(adapt(f, result, via, to)?);
        }
    }
    Ok(())
}

fn unboxed_name(ty: &JType) -> Option<JType> {
    match ty {
        JType::Ref(name) => unboxed(name),
        _ => None,
    }
}
