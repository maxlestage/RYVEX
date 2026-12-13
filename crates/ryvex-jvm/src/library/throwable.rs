//! `Throwable`, the exceptions and the errors.
//!
//! A `Throwable` holds its message, its cause and the exceptions it
//! suppressed. It has no stack trace: `printStackTrace` prints what
//! `java` prints without the lines of the frames, `getStackTrace` is not
//! there.

use crate::emit::Fb;
use crate::world::*;
use ryvex_ir::Type;

use Type::{I32, Ptr};

const THROWABLE: &str = "java/lang/Throwable";

/// The classes and their superclasses.
const CLASSES: &[(&str, &str)] = &[
    ("java/lang/Exception", THROWABLE),
    ("java/lang/Error", THROWABLE),
    ("java/lang/RuntimeException", "java/lang/Exception"),
    ("java/lang/ArithmeticException", "java/lang/RuntimeException"),
    ("java/lang/ArrayStoreException", "java/lang/RuntimeException"),
    ("java/lang/ClassCastException", "java/lang/RuntimeException"),
    ("java/lang/IllegalArgumentException", "java/lang/RuntimeException"),
    ("java/lang/IllegalStateException", "java/lang/RuntimeException"),
    ("java/lang/IndexOutOfBoundsException", "java/lang/RuntimeException"),
    ("java/lang/NegativeArraySizeException", "java/lang/RuntimeException"),
    ("java/lang/NullPointerException", "java/lang/RuntimeException"),
    ("java/lang/UnsupportedOperationException", "java/lang/RuntimeException"),
    ("java/lang/NumberFormatException", "java/lang/IllegalArgumentException"),
    ("java/lang/ArrayIndexOutOfBoundsException", "java/lang/IndexOutOfBoundsException"),
    ("java/lang/StringIndexOutOfBoundsException", "java/lang/IndexOutOfBoundsException"),
    ("java/lang/CloneNotSupportedException", "java/lang/Exception"),
    ("java/lang/InterruptedException", "java/lang/Exception"),
    ("java/lang/ReflectiveOperationException", "java/lang/Exception"),
    ("java/lang/ClassNotFoundException", "java/lang/ReflectiveOperationException"),
    ("java/io/IOException", "java/lang/Exception"),
    ("java/io/UncheckedIOException", "java/lang/RuntimeException"),
    ("java/util/NoSuchElementException", "java/lang/RuntimeException"),
    ("java/util/ConcurrentModificationException", "java/lang/RuntimeException"),
    ("java/util/EmptyStackException", "java/lang/RuntimeException"),
    ("java/lang/AssertionError", "java/lang/Error"),
    ("java/lang/VirtualMachineError", "java/lang/Error"),
    ("java/lang/OutOfMemoryError", "java/lang/VirtualMachineError"),
    ("java/lang/StackOverflowError", "java/lang/VirtualMachineError"),
    ("java/lang/LinkageError", "java/lang/Error"),
    ("java/lang/ExceptionInInitializerError", "java/lang/LinkageError"),
    ("java/lang/NoClassDefFoundError", "java/lang/LinkageError"),
    ("java/lang/IncompatibleClassChangeError", "java/lang/LinkageError"),
    ("java/lang/AbstractMethodError", "java/lang/IncompatibleClassChangeError"),
    ("java/lang/NoSuchFieldError", "java/lang/IncompatibleClassChangeError"),
    ("java/lang/NoSuchMethodError", "java/lang/IncompatibleClassChangeError"),
    ("java/lang/MatchException", "java/lang/RuntimeException"),
];

/// The exceptions with a constructor that takes an index, and the start
/// of the message it makes.
const INDEXED: [(&str, &str); 3] = [
    ("java/lang/IndexOutOfBoundsException", "Index out of range: "),
    ("java/lang/ArrayIndexOutOfBoundsException", "Array index out of range: "),
    ("java/lang/StringIndexOutOfBoundsException", "String index out of range: "),
];

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    let parent = if name == THROWABLE { "java/lang/Object" } else { CLASSES.iter().find(|c| c.0 == name)?.1 };
    let mut spec = ClassSpec::new(name, parent)
        .method("<init>", "()V", |f| f.ret_void())
        .method("<init>", "(Ljava/lang/String;)V", |f| {
            f.put(f.param(0), THROWABLE, "message", f.param(1));
            f.ret_void()
        })
        .method("<init>", "(Ljava/lang/String;Ljava/lang/Throwable;)V", |f| {
            f.put(f.param(0), THROWABLE, "message", f.param(1));
            f.put(f.param(0), THROWABLE, "cause", f.param(2));
            f.ret_void()
        })
        .method("<init>", "(Ljava/lang/Throwable;)V", init_cause);
    // The constructors that take the index.
    if INDEXED.iter().any(|c| c.0 == name) {
        spec = spec.method("<init>", "(I)V", |f| {
            let text = INDEXED.iter().find(|c| c.0 == f.class).map_or("", |c| c.1);
            let sb = f.h("sb_new", &[]);
            f.h("sb_str", &[sb, f.lit(text)]);
            f.h("sb_long", &[sb, f.param(1).long()]);
            f.put(f.param(0), THROWABLE, "message", f.h("sb_string", &[sb]));
            f.ret_void()
        });
    }
    if name == THROWABLE {
        spec = spec
            .implements(&["java/io/Serializable"])
            .field("message", "Ljava/lang/String;")
            .field("cause", "Ljava/lang/Throwable;")
            .field("suppressed", "[Ljava/lang/Throwable;")
            .method("getMessage", "()Ljava/lang/String;", |f| f.ret(f.get(f.param(0), THROWABLE, "message")))
            .method("getLocalizedMessage", "()Ljava/lang/String;", |f| {
                f.ret(f.vcall(THROWABLE, "getMessage", "()Ljava/lang/String;", &[f.param(0)]))
            })
            .method("getCause", "()Ljava/lang/Throwable;", |f| f.ret(f.get(f.param(0), THROWABLE, "cause")))
            .method("initCause", "(Ljava/lang/Throwable;)Ljava/lang/Throwable;", |f| {
                f.put(f.param(0), THROWABLE, "cause", f.param(1));
                f.ret(f.param(0))
            })
            .method("fillInStackTrace", "()Ljava/lang/Throwable;", |f| f.ret(f.param(0)))
            // No stack is recorded: the trace has no elements.
            .method("getStackTrace", "()[Ljava/lang/StackTraceElement;", |f| {
                f.ret(f.h("array", &[f.class_ptr("[Ljava/lang/StackTraceElement;"), f.i32(0)]))
            })
            .method("setStackTrace", "([Ljava/lang/StackTraceElement;)V", |f| {
                f.null_check(f.param(1));
                f.ret_void()
            })
            .method("addSuppressed", "(Ljava/lang/Throwable;)V", add_suppressed)
            .method("getSuppressed", "()[Ljava/lang/Throwable;", get_suppressed)
            .method("toString", "()Ljava/lang/String;", to_string)
            .method("printStackTrace", "()V", |f| {
                f.h("trace", &[f.param(0)]);
                f.ret_void()
            })
            .method("printStackTrace", "(Ljava/io/PrintStream;)V", |f| {
                let stream = f.param(1);
                f.null_check(stream);
                f.h("trace_to", &[f.param(0), f.get(stream, "java/io/PrintStream", "fd")]);
                f.ret_void()
            });
    }
    if name == "java/lang/AssertionError" {
        // `assert condition : detail` gives the detail as an `Object`.
        spec = spec.method("<init>", "(Ljava/lang/Object;)V", |f| {
            let detail = f.param(1);
            f.put(f.param(0), THROWABLE, "message", f.h("to_string", &[detail]));
            f.if_(detail.ne(0) & f.h("instanceof", &[detail, f.class_ptr(THROWABLE)]).ne(0), || {
                f.put(f.param(0), THROWABLE, "cause", detail)
            });
            f.ret_void()
        });
        for desc in ["(Z)V", "(C)V", "(I)V", "(J)V", "(F)V", "(D)V"] {
            spec = spec.method("<init>", desc, |f| {
                let class = match f.method.1.as_bytes()[1] {
                    b'Z' => "java/lang/Boolean",
                    b'C' => "java/lang/Character",
                    b'I' => "java/lang/Integer",
                    b'J' => "java/lang/Long",
                    b'F' => "java/lang/Float",
                    _ => "java/lang/Double",
                };
                let desc = format!("({})Ljava/lang/String;", &f.method.1[1..2]);
                f.put(f.param(0), THROWABLE, "message", f.scall(class, "toString", &desc, &[f.param(1)]));
                f.ret_void()
            });
        }
    }
    Some(spec)
}

/// `Throwable(Throwable cause)`: the message is the text of the cause.
fn init_cause(f: &Fb) {
    let (this, cause) = (f.param(0), f.param(1));
    f.put(this, THROWABLE, "cause", cause);
    f.if_(cause.ne(0), || f.put(this, THROWABLE, "message", f.h("to_string", &[cause])));
    f.ret_void();
}

/// `Throwable.toString`: the name of the class, then `: ` and the message
/// if there is one.
fn to_string(f: &Fb) {
    let this = f.param(0);
    let name = this.load(Ptr, 0).load(Ptr, CLASS_NAME);
    let message = f.vcall(THROWABLE, "getLocalizedMessage", "()Ljava/lang/String;", &[this]);
    f.if_(message.eq(0), || f.ret(name));
    let sb = f.h("sb_new", &[]);
    f.h("sb_str", &[sb, name]);
    f.h("sb_str", &[sb, f.lit(": ")]);
    f.h("sb_str", &[sb, message]);
    f.ret(f.h("sb_string", &[sb]));
}

/// `Throwable.addSuppressed`: the array grows by one each time.
fn add_suppressed(f: &Fb) {
    let (this, other) = (f.param(0), f.param(1));
    f.if_(other.eq(this), || {
        f.throw_new("java/lang/IllegalArgumentException", f.lit("Self-suppression not permitted"))
    });
    f.if_(other.eq(0), || f.throw_new("java/lang/NullPointerException", f.lit("Cannot suppress a null exception.")));
    let old = f.get(this, THROWABLE, "suppressed");
    let n = f.var(I32);
    f.if_(old.ne(0), || n.set(f.len(old)));
    let list = f.h("array", &[f.class_ptr("[Ljava/lang/Throwable;"), n.get() + 1]);
    f.if_(old.ne(0), || {
        f.h("copy", &[f.data(list), f.data(old), n.get().long() * 8]);
    });
    f.data(list).index(n.get(), 8).store(0, other);
    f.put(this, THROWABLE, "suppressed", list);
    f.ret_void();
}

/// `Throwable.getSuppressed`: a copy of the array.
fn get_suppressed(f: &Fb) {
    let old = f.get(f.param(0), THROWABLE, "suppressed");
    let n = f.var(I32);
    f.if_(old.ne(0), || n.set(f.len(old)));
    let list = f.h("array", &[f.class_ptr("[Ljava/lang/Throwable;"), n.get()]);
    f.if_(old.ne(0), || {
        f.h("copy", &[f.data(list), f.data(old), n.get().long() * 8]);
    });
    f.ret(list);
}
