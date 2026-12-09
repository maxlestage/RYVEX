//! `PrintStream`, for `System.out` and `System.err`.
//!
//! Each `print` and `println` is one write to the file descriptor (more
//! for long texts), in UTF-8: nothing is buffered, so nothing is lost when
//! the program ends, however it ends.

use crate::emit::Fb;
use crate::world::*;
use ryvex_ir::Type;

use Type::I16;

const PRINT_STREAM: &str = "java/io/PrintStream";

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    if name != PRINT_STREAM {
        return None;
    }
    let mut spec = ClassSpec::new(name, "java/lang/Object")
        .implements(&["java/io/Closeable"])
        .field("fd", "I")
        .method("println", "()V", print)
        .method("flush", "()V", |f| f.ret_void())
        .method("close", "()V", |f| f.ret_void());
    // `printf` and `format`: the text of `String.format`, which the
    // `Formatter` of the JDK makes.
    for name in ["printf", "format"] {
        spec = spec.method(name, "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintStream;", formatted).method(
            name,
            "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintStream;",
            formatted,
        );
    }
    for ty in ["Z", "C", "I", "J", "F", "D", "[C", "Ljava/lang/String;", "Ljava/lang/Object;"] {
        let desc = format!("({ty})V");
        spec = spec.method("print", &desc, print).method("println", &desc, print);
    }
    Some(spec)
}

/// `printf(format, arguments)` and `printf(locale, format, arguments)`.
fn formatted(f: &Fb) {
    let text = if f.method.1.starts_with("(Ljava/util/Locale;") {
        let desc = "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;";
        f.scall("java/lang/String", "format", desc, &[f.param(1), f.param(2), f.param(3)])
    } else {
        let desc = "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;";
        f.scall("java/lang/String", "format", desc, &[f.param(1), f.param(2)])
    };
    let fd = f.get(f.param(0), PRINT_STREAM, "fd");
    f.h("write_chars", &[fd, f.str_data(text), f.str_len(text), f.i32(0)]);
    f.ret(f.param(0))
}

/// `print` and `println` of every type: the text `String.valueOf` gives.
fn print(f: &Fb) {
    let newline = f.i32((f.method.0 == "println") as i64);
    let fd = f.get(f.param(0), PRINT_STREAM, "fd");
    let buffer = f.slot(64, 2);
    let write = |data, len| {
        f.h("write_chars", &[fd, data, len, newline]);
        f.ret_void()
    };
    let string = |s| write(f.str_data(s), f.str_len(s));
    let desc = f.method.1.clone();
    if desc == "()V" {
        return write(buffer, f.i32(0));
    }
    let v = f.param(1);
    match &desc[1..desc.len() - 2] {
        "Z" => string(f.select(v.ne(0), f.lit("true"), f.lit("false"))),
        "C" => {
            buffer.store(0, v.trunc(I16));
            write(buffer, f.i32(1))
        }
        "I" => write(buffer, f.h("long_chars", &[buffer, v.long()])),
        "J" => write(buffer, f.h("long_chars", &[buffer, v])),
        "F" => write(buffer, f.h("float_chars", &[buffer, v])),
        "D" => write(buffer, f.h("double_chars", &[buffer, v])),
        "[C" => {
            f.null_check(v);
            write(f.data(v), f.len(v))
        }
        "Ljava/lang/String;" => string(f.select(v.eq(0), f.lit("null"), v)),
        _ => string(f.h("to_string", &[v])),
    }
}
