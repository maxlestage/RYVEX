//! `Object`, `Class`, `System`, `Enum`, `Record` and the interfaces.
//!
//! - `Object.hashCode` is derived from the address of the object, which
//!   never moves; `Object.toString` prints it as the JVM does
//!   (`Name@hex`), with other digits than a JVM would give.
//! - `Object.clone` copies arrays and the objects of `Cloneable` classes.
//! - A `Class` is the descriptor of its class (see `world`).
//! - `System.arraycopy` checks what the JVM checks and gives its messages.
//! - The interfaces of `java.util.function` have their abstract method
//!   only, not their default methods.

use crate::classfile::{ACC_ABSTRACT, ACC_FINAL};
use crate::emit::{Fb, V, map};
use crate::world::*;
use ryvex_ir::{Data, Linkage, Reloc, RelocForm, Type};

use Type::{I32, I64, Ptr};

const OBJECT: &str = "java/lang/Object";
const STRING_DESC: &str = "()Ljava/lang/String;";

/// The interfaces with one abstract method: name, method, descriptor.
const INTERFACES: &[(&str, &str, &str)] = &[
    ("java/lang/Runnable", "run", "()V"),
    ("java/lang/Comparable", "compareTo", "(Ljava/lang/Object;)I"),
    ("java/lang/Iterable", "iterator", "()Ljava/util/Iterator;"),
    ("java/lang/AutoCloseable", "close", "()V"),
    ("java/util/Comparator", "compare", "(Ljava/lang/Object;Ljava/lang/Object;)I"),
    ("java/util/function/Function", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;"),
    ("java/util/function/BiFunction", "apply", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"),
    ("java/util/function/Supplier", "get", "()Ljava/lang/Object;"),
    ("java/util/function/Consumer", "accept", "(Ljava/lang/Object;)V"),
    ("java/util/function/BiConsumer", "accept", "(Ljava/lang/Object;Ljava/lang/Object;)V"),
    ("java/util/function/Predicate", "test", "(Ljava/lang/Object;)Z"),
    ("java/util/function/BiPredicate", "test", "(Ljava/lang/Object;Ljava/lang/Object;)Z"),
    ("java/util/function/BooleanSupplier", "getAsBoolean", "()Z"),
    ("java/util/function/IntFunction", "apply", "(I)Ljava/lang/Object;"),
    ("java/util/function/IntPredicate", "test", "(I)Z"),
    ("java/util/function/IntUnaryOperator", "applyAsInt", "(I)I"),
    ("java/util/function/IntBinaryOperator", "applyAsInt", "(II)I"),
    ("java/util/function/IntSupplier", "getAsInt", "()I"),
    ("java/util/function/IntConsumer", "accept", "(I)V"),
    ("java/util/function/IntToLongFunction", "applyAsLong", "(I)J"),
    ("java/util/function/IntToDoubleFunction", "applyAsDouble", "(I)D"),
    ("java/util/function/ToIntFunction", "applyAsInt", "(Ljava/lang/Object;)I"),
    ("java/util/function/ToIntBiFunction", "applyAsInt", "(Ljava/lang/Object;Ljava/lang/Object;)I"),
    ("java/util/function/LongFunction", "apply", "(J)Ljava/lang/Object;"),
    ("java/util/function/LongPredicate", "test", "(J)Z"),
    ("java/util/function/LongUnaryOperator", "applyAsLong", "(J)J"),
    ("java/util/function/LongBinaryOperator", "applyAsLong", "(JJ)J"),
    ("java/util/function/LongSupplier", "getAsLong", "()J"),
    ("java/util/function/LongConsumer", "accept", "(J)V"),
    ("java/util/function/LongToIntFunction", "applyAsInt", "(J)I"),
    ("java/util/function/LongToDoubleFunction", "applyAsDouble", "(J)D"),
    ("java/util/function/ToLongFunction", "applyAsLong", "(Ljava/lang/Object;)J"),
    ("java/util/function/ToLongBiFunction", "applyAsLong", "(Ljava/lang/Object;Ljava/lang/Object;)J"),
    ("java/util/function/DoubleFunction", "apply", "(D)Ljava/lang/Object;"),
    ("java/util/function/DoublePredicate", "test", "(D)Z"),
    ("java/util/function/DoubleUnaryOperator", "applyAsDouble", "(D)D"),
    ("java/util/function/DoubleBinaryOperator", "applyAsDouble", "(DD)D"),
    ("java/util/function/DoubleSupplier", "getAsDouble", "()D"),
    ("java/util/function/DoubleConsumer", "accept", "(D)V"),
    ("java/util/function/DoubleToIntFunction", "applyAsInt", "(D)I"),
    ("java/util/function/DoubleToLongFunction", "applyAsLong", "(D)J"),
    ("java/util/function/ToDoubleFunction", "applyAsDouble", "(Ljava/lang/Object;)D"),
    ("java/util/function/ToDoubleBiFunction", "applyAsDouble", "(Ljava/lang/Object;Ljava/lang/Object;)D"),
];

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    if let Some(&(_, method, desc)) = INTERFACES.iter().find(|i| i.0 == name) {
        return Some(ClassSpec::interface(name).abstract_method(method, desc));
    }
    if PRIMITIVES.contains(&name) {
        return Some(ClassSpec::new(name, "").access(ACC_FINAL | ACC_ABSTRACT));
    }
    Some(match name {
        OBJECT => ClassSpec::new(name, "")
            .method("<init>", "()V", |f| f.ret_void())
            .method("toString", STRING_DESC, object_to_string)
            .method("hashCode", "()I", |f| f.ret(identity_hash(f.param(0))))
            .method("equals", "(Ljava/lang/Object;)Z", |f| f.ret(f.param(0).eq(f.param(1)).zext(I32)))
            .method("getClass", "()Ljava/lang/Class;", |f| {
                f.class_ptr("java/lang/Class");
                f.ret(f.param(0).load(Ptr, 0))
            })
            .method("clone", "()Ljava/lang/Object;", object_clone),
        "java/lang/Class" => ClassSpec::new(name, OBJECT)
            .access(ACC_FINAL)
            .method("getName", STRING_DESC, |f| f.ret(f.param(0).load(Ptr, CLASS_NAME)))
            .method("getSimpleName", STRING_DESC, class_simple_name)
            .method("toString", STRING_DESC, class_to_string)
            .method("isInterface", "()Z", |f| f.ret(f.param(0).load(I32, CLASS_FLAGS) & FLAG_INTERFACE))
            .method("isArray", "()Z", |f| f.ret((f.param(0).load(I32, CLASS_FLAGS) & FLAG_ARRAY).lshr(1)))
            .method("isPrimitive", "()Z", |f| f.ret((f.param(0).load(I32, CLASS_FLAGS) & FLAG_PRIMITIVE).lshr(4)))
            .method("getComponentType", "()Ljava/lang/Class;", |f| {
                let class = f.param(0);
                f.if_((class.load(I32, CLASS_FLAGS) & FLAG_ARRAY).eq(0), || f.ret(f.null()));
                let element = class.load(Ptr, CLASS_ELEM);
                f.if_(element.eq(0), || f.unsupported("the class of a primitive type (Class.getComponentType)"));
                f.ret(element)
            })
            .method("newInstance", "()Ljava/lang/Object;", |f| {
                f.unsupported("making an object of a class known when the program runs (Class.newInstance)")
            })
            .method("getGenericInterfaces", "()[Ljava/lang/reflect/Type;", |f| {
                f.unsupported("the types a class was declared with (Class.getGenericInterfaces)")
            })
            .method("getSuperclass", "()Ljava/lang/Class;", |f| {
                let class = f.param(0);
                let interface = (class.load(I32, CLASS_FLAGS) & FLAG_INTERFACE).ne(0);
                f.ret(f.select(interface, f.null(), class.load(Ptr, CLASS_SUPER)))
            })
            // Assertions are disabled, as they are in `java` by default.
            .method("desiredAssertionStatus", "()Z", |f| f.ret(f.i32(0))),
        // What a trace would be made of; none is ever made.
        "java/lang/StackTraceElement" => ClassSpec::new(name, OBJECT)
            .access(ACC_FINAL)
            .implements(&["java/io/Serializable"])
            .field("declaringClass", "Ljava/lang/String;")
            .field("methodName", "Ljava/lang/String;")
            .field("fileName", "Ljava/lang/String;")
            .field("lineNumber", "I")
            .method("<init>", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I)V", |f| {
                let this = f.param(0);
                for (i, field) in ["declaringClass", "methodName", "fileName", "lineNumber"].iter().enumerate() {
                    f.put(this, "java/lang/StackTraceElement", field, f.param(i + 1));
                }
                f.ret_void()
            })
            .method("getClassName", STRING_DESC, |f| {
                f.ret(f.get(f.param(0), "java/lang/StackTraceElement", "declaringClass"))
            })
            .method("getMethodName", STRING_DESC, |f| {
                f.ret(f.get(f.param(0), "java/lang/StackTraceElement", "methodName"))
            })
            .method("getFileName", STRING_DESC, |f| f.ret(f.get(f.param(0), "java/lang/StackTraceElement", "fileName")))
            .method("getLineNumber", "()I", |f| f.ret(f.get(f.param(0), "java/lang/StackTraceElement", "lineNumber"))),
        // The locales a program names to say "none": text is changed the
        // same way for all of them.
        "java/util/Locale" => ClassSpec::new(name, OBJECT)
            .access(ACC_FINAL)
            .static_field("ROOT", "Ljava/util/Locale;", |w| constant(w, "jvm.locale.root", "java/util/Locale", 0))
            .static_field("ENGLISH", "Ljava/util/Locale;", |w| constant(w, "jvm.locale.english", "java/util/Locale", 1))
            .static_field("US", "Ljava/util/Locale;", |w| constant(w, "jvm.locale.us", "java/util/Locale", 2))
            // The default locale, of every category, is `US`: the one
            // `java` has where the system names none, and the one whose
            // formats `java.util.Formatter` knows without the locale data.
            .static_method("getDefault", "()Ljava/util/Locale;", |f| {
                f.ret(f.addr(constant(f.w, "jvm.locale.us", "java/util/Locale", 2)))
            })
            .static_method("getDefault", "(Ljava/util/Locale$Category;)Ljava/util/Locale;", |f| {
                f.ret(f.addr(constant(f.w, "jvm.locale.us", "java/util/Locale", 2)))
            })
            .method("equals", "(Ljava/lang/Object;)Z", |f| f.ret(f.param(0).eq(f.param(1)).zext(I32))),
        "java/lang/System" => ClassSpec::new(name, OBJECT)
            .access(ACC_FINAL)
            .static_field("out", "Ljava/io/PrintStream;", |w| stream(w, "jvm.stdout", 1))
            .static_field("err", "Ljava/io/PrintStream;", |w| stream(w, "jvm.stderr", 2))
            .static_method("exit", "(I)V", |f| {
                f.sys_exit(f.param(0));
                f.trap()
            })
            .static_method("identityHashCode", "(Ljava/lang/Object;)I", |f| f.ret(identity_hash(f.param(0))))
            .static_method("lineSeparator", STRING_DESC, |f| f.ret(f.lit("\n")))
            .static_method("gc", "()V", |f| {
                f.h("gc.run", &[]);
                f.ret_void()
            })
            .static_method("nanoTime", "()J", |f| {
                let (seconds, nanos) = clock(f, 1);
                f.ret(seconds * 1_000_000_000 + nanos)
            })
            .static_method("currentTimeMillis", "()J", |f| {
                let (seconds, nanos) = clock(f, 0);
                f.ret(seconds * 1000 + nanos.sdiv(1_000_000))
            })
            .static_method("arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V", arraycopy),
        // One object, a constant; the memory is the heap, whose size is
        // fixed. What is free counts whole pages only.
        "java/lang/Runtime" => ClassSpec::new(name, OBJECT)
            .static_method("getRuntime", "()Ljava/lang/Runtime;", |f| {
                f.ret(f.addr(constant(f.w, "jvm.runtime", "java/lang/Runtime", 0)))
            })
            .method("gc", "()V", |f| {
                f.h("gc.run", &[]);
                f.ret_void()
            })
            .method("maxMemory", "()J", |f| f.ret(f.i64(f.w.options.heap_bytes as i64)))
            .method("totalMemory", "()J", |f| f.ret(f.i64(f.w.options.heap_bytes as i64)))
            .method("freeMemory", "()J", |f| f.ret(f.h("gc.free_bytes", &[])))
            .method("availableProcessors", "()I", |f| f.ret(f.i32(1)))
            .method("exit", "(I)V", |f| {
                f.sys_exit(f.param(1));
                f.trap()
            })
            .method("halt", "(I)V", |f| {
                f.sys_exit(f.param(1));
                f.trap()
            }),
        "java/lang/Enum" => ClassSpec::new(name, OBJECT)
            .access(ACC_ABSTRACT)
            .implements(&["java/lang/Comparable"])
            .field("name", "Ljava/lang/String;")
            .field("ordinal", "I")
            .method("<init>", "(Ljava/lang/String;I)V", |f| {
                f.put(f.param(0), ENUM, "name", f.param(1));
                f.put(f.param(0), ENUM, "ordinal", f.param(2));
                f.ret_void()
            })
            .method("name", STRING_DESC, |f| f.ret(f.get(f.param(0), ENUM, "name")))
            .method("toString", STRING_DESC, |f| f.ret(f.get(f.param(0), ENUM, "name")))
            .method("ordinal", "()I", |f| f.ret(f.get(f.param(0), ENUM, "ordinal")))
            .method("equals", "(Ljava/lang/Object;)Z", |f| f.ret(f.param(0).eq(f.param(1)).zext(I32)))
            .method("hashCode", "()I", |f| f.ret(identity_hash(f.param(0))))
            .method("compareTo", "(Ljava/lang/Enum;)I", enum_compare)
            .method("compareTo", "(Ljava/lang/Object;)I", enum_compare)
            .method("getDeclaringClass", "()Ljava/lang/Class;", |f| {
                // The class of a constant with a body extends its enum.
                f.class_ptr("java/lang/Class");
                let class = f.param(0).load(Ptr, 0);
                let parent = class.load(Ptr, CLASS_SUPER);
                f.ret(f.select(parent.eq(f.class_ptr(ENUM)), class, parent))
            })
            .static_method("valueOf", "(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/Enum;", enum_value_of)
            // The constants of an enum class, null for another class: what
            // `EnumMap` and `EnumSet` of the JDK ask `JavaLangAccess` for.
            .static_method("$constants", ENUM_CONSTANTS, |f| {
                f.w.enum_values.set(true);
                let class = f.param(0);
                f.null_check(class);
                let values = class.load(Ptr, CLASS_ENUM);
                f.if_(values.eq(0), || f.ret(f.null()));
                f.ret(f.jcall_ind(values, &[], Some(Ptr)))
            }),
        "java/lang/Record" => {
            ClassSpec::new(name, OBJECT).access(ACC_ABSTRACT).method("<init>", "()V", |f| f.ret_void())
        }
        "java/lang/Cloneable" | "java/io/Serializable" => ClassSpec::interface(name),
        "java/io/Closeable" => {
            ClassSpec::interface(name).implements(&["java/lang/AutoCloseable"]).abstract_method("close", "()V")
        }
        "java/lang/Appendable" => ClassSpec::interface(name)
            .abstract_method("append", "(Ljava/lang/CharSequence;)Ljava/lang/Appendable;")
            .abstract_method("append", "(Ljava/lang/CharSequence;II)Ljava/lang/Appendable;")
            .abstract_method("append", "(C)Ljava/lang/Appendable;"),
        "java/lang/CharSequence" => ClassSpec::interface(name)
            .abstract_method("length", "()I")
            .abstract_method("charAt", "(I)C")
            .abstract_method("toString", STRING_DESC)
            .abstract_method("subSequence", "(II)Ljava/lang/CharSequence;"),
        "java/util/Objects" => objects(),
        "java/util/Iterator" => {
            ClassSpec::interface(name).abstract_method("hasNext", "()Z").abstract_method("next", "()Ljava/lang/Object;")
        }
        "java/util/function/UnaryOperator" => ClassSpec::interface(name).implements(&["java/util/function/Function"]),
        "java/util/function/BinaryOperator" => {
            ClassSpec::interface(name).implements(&["java/util/function/BiFunction"])
        }
        _ => return None,
    })
}

/// `java.util.Objects`: the null checks `javac` itself calls, and the
/// helpers for `equals`, `hashCode` and `toString`.
fn objects() -> ClassSpec {
    const NPE: &str = "java/lang/NullPointerException";
    ClassSpec::new("java/util/Objects", OBJECT)
        .access(ACC_FINAL)
        .static_method("requireNonNull", "(Ljava/lang/Object;)Ljava/lang/Object;", |f| {
            f.null_check(f.param(0));
            f.ret(f.param(0))
        })
        .static_method("requireNonNull", "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;", |f| {
            f.if_(f.param(0).eq(0), || f.throw_new(NPE, f.param(1)));
            f.ret(f.param(0))
        })
        .static_method("requireNonNullElse", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", |f| {
            f.if_(f.param(0).ne(0), || f.ret(f.param(0)));
            f.if_(f.param(1).eq(0), || f.throw_new(NPE, f.lit("defaultObj")));
            f.ret(f.param(1))
        })
        .static_method("checkIndex", "(II)I", crate::subst::check_index)
        .static_method("checkFromToIndex", "(III)I", crate::subst::check_from_to)
        .static_method("checkFromIndexSize", "(III)I", crate::subst::check_from_size)
        .static_method("isNull", "(Ljava/lang/Object;)Z", |f| f.ret(f.param(0).eq(0).zext(I32)))
        .static_method("nonNull", "(Ljava/lang/Object;)Z", |f| f.ret(f.param(0).ne(0).zext(I32)))
        .static_method("equals", "(Ljava/lang/Object;Ljava/lang/Object;)Z", |f| {
            let (a, b) = (f.param(0), f.param(1));
            f.if_(a.eq(b), || f.ret(f.i32(1)));
            f.if_(a.eq(0), || f.ret(f.i32(0)));
            f.ret(f.vcall(OBJECT, "equals", "(Ljava/lang/Object;)Z", &[a, b]))
        })
        .static_method("hashCode", "(Ljava/lang/Object;)I", |f| {
            f.if_(f.param(0).eq(0), || f.ret(f.i32(0)));
            f.ret(f.vcall(OBJECT, "hashCode", "()I", &[f.param(0)]))
        })
        .static_method("hash", "([Ljava/lang/Object;)I", |f| {
            let values = f.param(0);
            f.if_(values.eq(0), || f.ret(f.i32(0)));
            let (hash, i) = (f.var_of(f.i32(1)), f.var(I32));
            f.while_(
                || i.get().slt(f.len(values)),
                || {
                    let v = f.data(values).index(i.get(), 8).load(Ptr, 0);
                    let h = f.var(I32);
                    f.if_(v.ne(0), || h.set(f.vcall(OBJECT, "hashCode", "()I", &[v])));
                    hash.set(hash.get() * 31 + h.get());
                    i.add(1);
                },
            );
            f.ret(hash.get())
        })
        .static_method("toString", "(Ljava/lang/Object;)Ljava/lang/String;", |f| f.ret(f.h("to_string", &[f.param(0)])))
        .static_method("toString", "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;", |f| {
            f.if_(f.param(0).eq(0), || f.ret(f.param(1)));
            f.ret(f.vcall(OBJECT, "toString", STRING_DESC, &[f.param(0)]))
        })
}

const ENUM: &str = "java/lang/Enum";

/// The hash code of an object that does not define its own.
fn identity_hash(object: V<'_>) -> V<'_> {
    let bits = object.bitcast(I64);
    (bits.lshr(4) ^ bits.lshr(36)).int()
}

fn object_to_string(f: &Fb) {
    let this = f.param(0);
    let sb = f.h("sb_new", &[]);
    f.h("sb_str", &[sb, this.load(Ptr, 0).load(Ptr, CLASS_NAME)]);
    f.h("sb_char", &[sb, f.i32('@' as i64)]);
    let hash = f.vcall(OBJECT, "hashCode", "()I", &[this]);
    f.h("sb_radix", &[sb, hash.zext(I64), f.i32(4)]);
    f.ret(f.h("sb_string", &[sb]));
}

/// `Object.clone`: a copy of an array, or of an object whose class
/// implements `Cloneable`.
fn object_clone(f: &Fb) {
    let this = f.param(0);
    let class = this.load(Ptr, 0);
    let size = f.var(I64);
    f.if_else(
        (class.load(I32, CLASS_FLAGS) & FLAG_ARRAY).ne(0),
        || size.set(f.len(this).zext(I64) * class.load(I32, CLASS_SIZE).zext(I64) + ARRAY_DATA as i64),
        || {
            f.if_(f.h("subtype", &[class, f.class_ptr("java/lang/Cloneable")]).eq(0), || {
                f.throw_new("java/lang/CloneNotSupportedException", class.load(Ptr, CLASS_NAME))
            });
            size.set(class.load(I32, CLASS_SIZE).zext(I64));
        },
    );
    let copy = f.h("alloc", &[size.get()]);
    f.h("copy", &[copy, this, size.get()]);
    f.ret(copy);
}

/// `Class.getSimpleName`: the name after the package, the enclosing
/// classes and the number of a local class; `[]` for each dimension of an
/// array class.
fn class_simple_name(f: &Fb) {
    let class = f.var_of(f.param(0));
    let dims = f.var(I32);
    let is_array = map(|c| (c.load(I32, CLASS_FLAGS) & FLAG_ARRAY).ne(0));
    f.while_(
        || is_array(class.get()) & class.get().load(Ptr, CLASS_ELEM).ne(0),
        || {
            class.set(class.get().load(Ptr, CLASS_ELEM));
            dims.add(1);
        },
    );
    let sb = f.h("sb_new", &[]);
    let name = class.get().load(Ptr, CLASS_NAME);
    let (data, len) = (f.str_data(name), f.str_len(name));
    f.if_else(
        is_array(class.get()),
        || {
            // An array of primitives: `[I`.
            let c = f.unit(data, f.i32(1));
            let mut text = f.lit("boolean");
            for (letter, word) in [
                ('B', "byte"),
                ('C', "char"),
                ('S', "short"),
                ('I', "int"),
                ('J', "long"),
                ('F', "float"),
                ('D', "double"),
            ] {
                text = f.select(c.eq(letter as i64), f.lit(word), text);
            }
            f.h("sb_str", &[sb, text]);
            dims.add(1);
        },
        || {
            let (start, i) = (f.var(I32), f.var(I32));
            f.while_(
                || i.get().slt(len),
                || {
                    let c = f.unit(data, i.get());
                    i.add(1);
                    f.if_(c.eq('.' as i64) | c.eq('$' as i64), || start.set(i.get()));
                },
            );
            f.while_(|| start.get().slt(len) & (f.unit(data, start.get()) - '0' as i64).ult(10), || start.add(1));
            f.h("sb_chars", &[sb, data.index(start.get(), 2), len - start.get()]);
        },
    );
    f.while_(
        || dims.get().sgt(0),
        || {
            f.h("sb_str", &[sb, f.lit("[]")]);
            dims.add(-1);
        },
    );
    f.ret(f.h("sb_string", &[sb]));
}

fn class_to_string(f: &Fb) {
    let class = f.param(0);
    let sb = f.h("sb_new", &[]);
    let flags = class.load(I32, CLASS_FLAGS);
    let kind = f.select((flags & FLAG_INTERFACE).ne(0), f.lit("interface "), f.lit("class "));
    f.h("sb_str", &[sb, f.select((flags & FLAG_PRIMITIVE).ne(0), f.lit(""), kind)]);
    f.h("sb_str", &[sb, class.load(Ptr, CLASS_NAME)]);
    f.ret(f.h("sb_string", &[sb]));
}

/// The class of a primitive type, for the `TYPE` of the class that boxes
/// values of the descriptor `desc`.
pub(super) fn primitive_type(desc: &str) -> fn(&World<'_>) -> String {
    fn of(w: &World<'_>, name: &str) -> String {
        match w.class(name) {
            Ok(class) => class.symbol(),
            Err(e) => {
                w.fail(e);
                String::new()
            }
        }
    }
    match desc {
        "Z" => |w| of(w, "boolean"),
        "B" => |w| of(w, "byte"),
        "C" => |w| of(w, "char"),
        "S" => |w| of(w, "short"),
        "I" => |w| of(w, "int"),
        "J" => |w| of(w, "long"),
        "F" => |w| of(w, "float"),
        _ => |w| of(w, "double"),
    }
}

/// The `PrintStream` of a file descriptor: a static object.
fn stream(w: &World<'_>, name: &str, fd: u8) -> String {
    constant(w, name, "java/io/PrintStream", fd as u32)
}

/// An object of `class` that is a constant of the module: 16 bytes, with
/// `word` after its class.
fn constant(w: &World<'_>, name: &str, class: &str, word: u32) -> String {
    if let Err(e) = w.class(class) {
        w.fail(e);
    }
    if !w.has_data(name) {
        let mut bytes = vec![0u8; 16];
        crate::bytes::put_u32(w.order(), &mut bytes, 8, word);
        w.add_data(Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs: vec![Reloc { offset: 0, symbol: format!("{class}.$class"), addend: 0, form: RelocForm::Abs64 }],
        });
    }
    name.into()
}

/// The clock `id` of the system: seconds and nanoseconds.
fn clock<'a>(f: &'a Fb<'a>, id: i64) -> (crate::emit::V<'a>, crate::emit::V<'a>) {
    let time = f.slot(16, 8);
    f.push(ryvex_ir::Inst::Sys(ryvex_ir::SysOp::Clock, vec![f.i32(id).v, time.v]), Some(I64));
    (time.load(I64, 0), time.load(I64, 8))
}

fn enum_compare(f: &Fb) {
    let (this, other) = (f.param(0), f.param(1));
    f.null_check(other);
    f.h("checkcast", &[other, f.class_ptr(ENUM)]);
    f.ret(f.get(this, ENUM, "ordinal") - f.get(other, ENUM, "ordinal"));
}

/// `Enum.$constants(Class)`.
pub(crate) const ENUM_CONSTANTS: &str = "(Ljava/lang/Class;)[Ljava/lang/Enum;";

/// `Enum.valueOf`: looks the name up among the constants the enum gives
/// through its descriptor.
fn enum_value_of(f: &Fb) {
    f.w.enum_values.set(true);
    let (class, name) = (f.param(0), f.param(1));
    f.null_check(class);
    f.if_(name.eq(0), || f.throw_new("java/lang/NullPointerException", f.lit("Name is null")));
    let values = class.load(Ptr, CLASS_ENUM);
    let sb = f.h("sb_new", &[]);
    f.if_(values.eq(0), || {
        f.h("sb_str", &[sb, class.load(Ptr, CLASS_NAME)]);
        f.h("sb_str", &[sb, f.lit(" is not an enum class")]);
        f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[sb]))
    });
    let constants = f.jcall_ind(values, &[], Some(Ptr));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(f.len(constants)),
        || {
            let c = f.data(constants).index(i.get(), 8).load(Ptr, 0);
            f.if_(f.h("str_equal", &[f.get(c, ENUM, "name"), name]).ne(0), || f.ret(c));
            i.add(1);
        },
    );
    // The message names the class as the source does: `Outer.Inner`.
    f.h("sb_str", &[sb, f.lit("No enum constant ")]);
    let class_name = class.load(Ptr, CLASS_NAME);
    let k = f.var(I32);
    f.while_(
        || k.get().slt(f.str_len(class_name)),
        || {
            let c = f.unit(f.str_data(class_name), k.get());
            f.h("sb_char", &[sb, f.select(c.eq('$' as i64), f.i32('.' as i64), c)]);
            k.add(1);
        },
    );
    f.h("sb_char", &[sb, f.i32('.' as i64)]);
    f.h("sb_str", &[sb, name]);
    f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[sb]));
}

/// The name of an array type in the messages of `arraycopy`: `int[`,
/// `object array[`.
fn array_kind<'a>(f: &'a Fb<'a>, sb: V<'a>, class: V<'a>) {
    let name = class.load(Ptr, CLASS_NAME);
    let c = f.unit(f.str_data(name), f.i32(1));
    let mut text = f.lit("object array[");
    for (letter, word) in [
        ('Z', "boolean["),
        ('B', "byte["),
        ('C', "char["),
        ('S', "short["),
        ('I', "int["),
        ('J', "long["),
        ('F', "float["),
        ('D', "double["),
    ] {
        text = f.select(c.eq(letter as i64), f.lit(word), text);
    }
    f.h("sb_str", &[sb, text]);
}

/// `System.arraycopy`, with the checks and the messages of the JVM.
fn arraycopy(f: &Fb) {
    let (src, src_pos, dst, dst_pos, len) = (f.param(0), f.param(1), f.param(2), f.param(3), f.param(4));
    f.null_check(src);
    f.null_check(dst);
    let (sc, dc) = (src.load(Ptr, 0), dst.load(Ptr, 0));
    let is_array = map(|c| (c.load(I32, CLASS_FLAGS) & FLAG_ARRAY).ne(0));
    let sb = f.h("sb_new", &[]);
    let text = |s: &str| {
        f.h("sb_str", &[sb, f.lit(s)]);
    };
    let number = |v: V| {
        f.h("sb_long", &[sb, v.long()]);
    };
    let fail = |class: &str| f.throw_new(class, f.h("sb_string", &[sb]));
    const STORE: &str = "java/lang/ArrayStoreException";
    const INDEX: &str = "java/lang/ArrayIndexOutOfBoundsException";
    // The name of an array class as the messages write it: `int[]`,
    // `java.lang.String[]`.
    let type_name = |class: V| {
        let elem = class.load(Ptr, CLASS_ELEM);
        f.if_else(
            elem.ne(0),
            || {
                f.h("sb_str", &[sb, elem.load(Ptr, CLASS_NAME)]);
                text("[");
            },
            || array_kind(f, sb, class),
        );
        text("]");
    };
    f.if_(is_array(sc).not(), || {
        text("arraycopy: source type ");
        f.h("sb_str", &[sb, sc.load(Ptr, CLASS_NAME)]);
        text(" is not an array");
        fail(STORE)
    });
    f.if_(is_array(dc).not(), || {
        text("arraycopy: destination type ");
        f.h("sb_str", &[sb, dc.load(Ptr, CLASS_NAME)]);
        text(" is not an array");
        fail(STORE)
    });
    let (se, de) = (sc.load(Ptr, CLASS_ELEM), dc.load(Ptr, CLASS_ELEM));
    // Arrays of primitives must have the same type; an array of
    // references does not go into an array of primitives.
    f.if_((se.eq(0) | de.eq(0)) & sc.ne(dc), || {
        text("arraycopy: type mismatch: can not copy ");
        f.if_else(se.ne(0), || text("object array[]"), || type_name(sc));
        text(" into ");
        f.if_else(de.ne(0), || text("object array[]"), || type_name(dc));
        fail(STORE)
    });
    let bounds = |what: &str, pos: V, class: V, array: V| {
        f.if_(pos.slt(0), || {
            text("arraycopy: ");
            text(what);
            text(" index ");
            number(pos);
            text(" out of bounds for ");
            array_kind(f, sb, class);
            number(f.len(array));
            text("]");
            fail(INDEX)
        });
    };
    bounds("source", src_pos, sc, src);
    bounds("destination", dst_pos, dc, dst);
    f.if_(len.slt(0), || {
        text("arraycopy: length ");
        number(len);
        text(" is negative");
        fail(INDEX)
    });
    let last = |what: &str, pos: V, class: V, array: V| {
        let end = pos.long() + len.long();
        f.if_(end.sgt(f.len(array).long()), || {
            text("arraycopy: last ");
            text(what);
            text(" index ");
            f.h("sb_long", &[sb, end]);
            text(" out of bounds for ");
            array_kind(f, sb, class);
            number(f.len(array));
            text("]");
            fail(INDEX)
        });
    };
    last("source", src_pos, sc, src);
    last("destination", dst_pos, dc, dst);
    let size = sc.load(I32, CLASS_SIZE).zext(I64);
    let from = f.data(src).offset(src_pos.long() * size);
    let to = f.data(dst).offset(dst_pos.long() * size);
    // References that may not all fit the destination are checked one by
    // one; those before the first that does not fit are copied.
    f.if_(se.ne(0) & f.h("subtype", &[se, de]).eq(0), || {
        let i = f.var(I64);
        f.while_(
            || i.get().slt(len.long()),
            || {
                let element = from.offset(i.get() * 8).load(Ptr, 0);
                f.if_(element.ne(0) & f.h("subtype", &[element.load(Ptr, 0), de]).eq(0), || {
                    f.if_else(
                        f.h("subtype", &[de, se]).eq(0),
                        || {
                            text("arraycopy: type mismatch: can not copy ");
                            type_name(sc);
                            text(" into ");
                            type_name(dc);
                        },
                        || {
                            text("arraycopy: element type mismatch: can not cast one of the elements of ");
                            type_name(sc);
                            text(" to the type of the destination array, ");
                            f.h("sb_str", &[sb, de.load(Ptr, CLASS_NAME)]);
                        },
                    );
                    fail(STORE)
                });
                to.offset(i.get() * 8).store(0, element);
                i.add(1);
            },
        );
        f.ret_void();
    });
    f.h("move", &[to, from, len.long() * size]);
    f.ret_void();
}
