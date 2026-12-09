//! `String`, `StringBuilder`, `StringBuffer` and `Character`.
//!
//! Text is UTF-16, as Java defines it: a `String` holds a `char[]` of its
//! own. Indices and lengths count code units, as in Java.
//!
//! What needs the tables of Unicode is limited to ASCII: the case
//! conversions and the classes of characters (`Character.isLetter`...)
//! throw `UnsupportedOperationException` when they meet a character
//! above U+007F, rather than give an answer that may differ from Java's.

use crate::classfile::ACC_FINAL;
use crate::emit::{Fb, V};
use crate::runtime::{Helper, java, plain, quiet};
use crate::world::*;
use ryvex_ir::Type;

use Type::{I8, I16, I32, I64, Ptr};

const STRING: &str = "java/lang/String";
const SB: &str = "java/lang/StringBuilder";
const OBJECT: &str = "java/lang/Object";
pub(super) const SIOOBE: &str = "java/lang/StringIndexOutOfBoundsException";
const TO_STRING: &str = "()Ljava/lang/String;";
/// `String.$ascii(bytes, charset)`.
pub(crate) const ASCII: &str = "([BLjava/nio/charset/Charset;)Ljava/lang/String;";
/// `String.join(prefix, suffix, delimiter, elements, size)`.
pub(crate) const JOIN: &str =
    "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;I)Ljava/lang/String;";

pub(super) const HELPERS: &[Helper] = &[
    plain("str_equal", &[Ptr, Ptr], Some(I32), str_equal),
    plain("str_index_of", &[Ptr, Ptr, I32], Some(I32), str_index_of),
    plain("str_concat", &[Ptr, Ptr], Some(Ptr), str_concat),
    quiet("throw_string_index", &[I32, I32], Some(Ptr), throw_string_index),
    quiet("throw_string_range", &[I32, I32, I32], Some(Ptr), throw_string_range),
    java("char_sequence", &[Ptr], Some(Ptr), char_sequence),
    java("ascii", &[I32], None, ascii),
];

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    Some(match name {
        STRING => string(),
        SB | "java/lang/StringBuffer" => builder(name),
        "java/lang/Character" => character(),
        _ => return None,
    })
}

fn string() -> ClassSpec {
    let mut spec = ClassSpec::new(STRING, OBJECT)
        .access(ACC_FINAL)
        .implements(&["java/lang/CharSequence", "java/lang/Comparable", "java/io/Serializable"])
        .field("value", "[C")
        .method("<init>", "()V", |f| {
            f.put(f.param(0), STRING, "value", f.h("array", &[f.class_ptr("[C"), f.i32(0)]));
            f.ret_void()
        })
        .method("<init>", "(Ljava/lang/String;)V", |f| {
            f.null_check(f.param(1));
            f.put(f.param(0), STRING, "value", f.param(1).load(Ptr, 8));
            f.ret_void()
        })
        .method("<init>", "([C)V", |f| {
            f.null_check(f.param(1));
            let copy = copy_chars(f, f.data(f.param(1)), f.len(f.param(1)));
            f.put(f.param(0), STRING, "value", copy);
            f.ret_void()
        })
        .method("<init>", "([CII)V", |f| {
            let (chars, offset, count) = (f.param(1), f.param(2), f.param(3));
            f.null_check(chars);
            let len = f.len(chars);
            f.if_(offset.slt(0) | count.slt(0) | (offset.long() + count.long()).sgt(len.long()), || {
                let message = f.h("sb_new", &[]);
                for (text, v) in
                    [("Range [", offset), (", ", offset), (" + ", count), (") out of bounds for length ", len)]
                {
                    f.h("sb_str", &[message, f.lit(text)]);
                    f.h("sb_long", &[message, v.long()]);
                }
                f.throw_new(SIOOBE, f.h("sb_string", &[message]))
            });
            let copy = copy_chars(f, f.data(chars).index(offset, 2), count);
            f.put(f.param(0), STRING, "value", copy);
            f.ret_void()
        })
        .method("length", "()I", |f| f.ret(f.str_len(f.param(0))))
        .method("isEmpty", "()Z", |f| f.ret(f.str_len(f.param(0)).eq(0).zext(I32)))
        .method("charAt", "(I)C", |f| {
            let (s, i) = (f.param(0), f.param(1));
            check_index(f, i, f.str_len(s));
            f.ret(f.unit(f.str_data(s), i))
        })
        .method("toString", TO_STRING, |f| f.ret(f.param(0)))
        .method("subSequence", "(II)Ljava/lang/CharSequence;", substring)
        .method("equals", "(Ljava/lang/Object;)Z", |f| {
            let (a, b) = (f.param(0), f.param(1));
            f.if_(b.eq(0), || f.ret(f.i32(0)));
            f.if_(b.load(Ptr, 0).ne(f.class_ptr(STRING)), || f.ret(f.i32(0)));
            f.ret(f.h("str_equal", &[a, b]))
        })
        .method("hashCode", "()I", |f| {
            let (data, len) = (f.str_data(f.param(0)), f.str_len(f.param(0)));
            let (h, i) = (f.var(I32), f.var(I32));
            f.while_(
                || i.get().slt(len),
                || {
                    h.set(h.get() * 31 + f.unit(data, i.get()));
                    i.add(1);
                },
            );
            f.ret(h.get())
        })
        .method("compareTo", "(Ljava/lang/String;)I", compare_to)
        .method("compareTo", "(Ljava/lang/Object;)I", |f| {
            f.h("checkcast", &[f.param(1), f.class_ptr(STRING)]);
            compare_to(f)
        })
        .method("equalsIgnoreCase", "(Ljava/lang/String;)Z", equals_ignore_case)
        .method("compareToIgnoreCase", "(Ljava/lang/String;)I", compare_to_ignore_case)
        .method("concat", "(Ljava/lang/String;)Ljava/lang/String;", |f| {
            f.null_check(f.param(1));
            f.if_(f.str_len(f.param(1)).eq(0), || f.ret(f.param(0)));
            f.ret(f.h("str_concat", &[f.param(0), f.param(1)]))
        })
        .method("substring", "(I)Ljava/lang/String;", substring)
        .method("substring", "(II)Ljava/lang/String;", substring)
        .method("indexOf", "(I)I", index_of_char)
        .method("indexOf", "(II)I", index_of_char)
        .method("indexOf", "(Ljava/lang/String;)I", |f| {
            f.null_check(f.param(1));
            f.ret(f.h("str_index_of", &[f.param(0), f.param(1), f.i32(0)]))
        })
        .method("indexOf", "(Ljava/lang/String;I)I", |f| {
            f.null_check(f.param(1));
            f.ret(f.h("str_index_of", &[f.param(0), f.param(1), f.param(2)]))
        })
        // Within `[begin, end)`: the first occurrence from `begin` ends
        // before any other does.
        .method("indexOf", "(Ljava/lang/String;II)I", |f| {
            let (s, p, begin, end) = (f.param(0), f.param(1), f.param(2), f.param(3));
            let len = f.str_len(s);
            f.if_(begin.slt(0) | begin.sgt(end) | end.sgt(len), || {
                f.throw(f.h("throw_string_range", &[begin, end, len]))
            });
            f.null_check(p);
            let found = f.h("str_index_of", &[s, p, begin]);
            f.ret(f.select(found.sge(0) & (found + f.str_len(p)).sle(end), found, f.i32(-1)))
        })
        .method("indexOf", "(III)I", |f| {
            let (s, c, begin, end) = (f.param(0), f.param(1), f.param(2), f.param(3));
            let len = f.str_len(s);
            f.if_(begin.slt(0) | begin.sgt(end) | end.sgt(len), || {
                f.throw(f.h("throw_string_range", &[begin, end, len]))
            });
            let found = f.scall(STRING, "indexOf", "(II)I", &[s, c, begin]);
            let units = f.select(c.uge(0x10000), f.i32(2), f.i32(1));
            f.ret(f.select(found.sge(0) & (found + units).sle(end), found, f.i32(-1)))
        })
        .method("lastIndexOf", "(I)I", last_index_of_char)
        .method("contains", "(Ljava/lang/CharSequence;)Z", |f| {
            let other = f.h("char_sequence", &[f.param(1)]);
            f.ret(f.h("str_index_of", &[f.param(0), other, f.i32(0)]).sge(0).zext(I32))
        })
        .method("startsWith", "(Ljava/lang/String;)Z", |f| starts_with(f, f.i32(0)))
        .method("startsWith", "(Ljava/lang/String;I)Z", |f| starts_with(f, f.param(2)))
        .method("endsWith", "(Ljava/lang/String;)Z", |f| {
            f.null_check(f.param(1));
            starts_with(f, f.str_len(f.param(0)) - f.str_len(f.param(1)))
        })
        .method("trim", TO_STRING, trim)
        .method("toCharArray", "()[C", |f| f.ret(copy_chars(f, f.str_data(f.param(0)), f.str_len(f.param(0)))))
        .method("getChars", "(II[CI)V", |f| {
            let (s, begin, end, dst, at) = (f.param(0), f.param(1), f.param(2), f.param(3), f.param(4));
            let len = f.str_len(s);
            f.if_(begin.slt(0) | begin.sgt(end) | end.sgt(len), || {
                f.throw(f.h("throw_string_range", &[begin, end, len]))
            });
            f.null_check(dst);
            let (count, room) = (end - begin, f.len(dst));
            f.if_((at | count).slt(0) | count.sgt(room - at), || {
                let message = f.h("sb_new", &[]);
                for (text, v) in [("Range [", at), (", ", at), (" + ", count), (") out of bounds for length ", room)] {
                    f.h("sb_str", &[message, f.lit(text)]);
                    f.h("sb_long", &[message, v.long()]);
                }
                f.throw_new(SIOOBE, f.h("sb_string", &[message]))
            });
            f.h("move", &[f.data(dst).index(at, 2), f.str_data(s).index(begin, 2), count.long() * 2]);
            f.ret_void()
        })
        .method("toUpperCase", TO_STRING, change_case)
        .method("toLowerCase", TO_STRING, change_case)
        .method("toUpperCase", "(Ljava/util/Locale;)Ljava/lang/String;", change_case)
        .method("toLowerCase", "(Ljava/util/Locale;)Ljava/lang/String;", change_case)
        .method("regionMatches", "(ILjava/lang/String;II)Z", region_matches)
        .method("regionMatches", "(ZILjava/lang/String;II)Z", region_matches)
        .method("lastIndexOf", "(Ljava/lang/String;)I", |f| last_index_of(f, f.str_len(f.param(0))))
        .method("lastIndexOf", "(Ljava/lang/String;I)I", |f| last_index_of(f, f.param(2)))
        .method("replace", "(CC)Ljava/lang/String;", replace_char)
        .method("replace", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;", replace)
        .method("repeat", "(I)Ljava/lang/String;", repeat)
        .method("codePointAt", "(I)I", |f| {
            let (s, i) = (f.param(0), f.param(1));
            let (data, len) = (f.str_data(s), f.str_len(s));
            check_index(f, i, len);
            let c = f.unit(data, i);
            f.if_(((c & 0xfc00).eq(0xd800)) & (i + 1).slt(len), || {
                let d = f.unit(data, i + 1);
                f.if_((d & 0xfc00).eq(0xdc00), || f.ret(surrogate_pair(c, d)));
            });
            f.ret(c)
        })
        .method("codePointBefore", "(I)I", |f| {
            let (s, i) = (f.param(0), f.param(1) - 1);
            let (data, len) = (f.str_data(s), f.str_len(s));
            check_index(f, i, len);
            let d = f.unit(data, i);
            f.if_(((d & 0xfc00).eq(0xdc00)) & i.sgt(0), || {
                let c = f.unit(data, i - 1);
                f.if_((c & 0xfc00).eq(0xd800), || f.ret(surrogate_pair(c, d)));
            });
            f.ret(d)
        })
        .method("codePointCount", "(II)I", |f| {
            let (s, begin, end) = (f.param(0), f.param(1), f.param(2));
            let (data, len) = (f.str_data(s), f.str_len(s));
            f.if_(begin.slt(0) | begin.sgt(end) | end.sgt(len), || {
                let message = f.h("sb_new", &[]);
                for (text, v) in [("Range [", begin), (", ", end), (") out of bounds for length ", len)] {
                    f.h("sb_str", &[message, f.lit(text)]);
                    f.h("sb_long", &[message, v.long()]);
                }
                f.throw_new("java/lang/IndexOutOfBoundsException", f.h("sb_string", &[message]))
            });
            let (count, i) = (f.var_of(end - begin), f.var_of(begin));
            f.while_(
                || (i.get() + 1).slt(end),
                || {
                    let pair =
                        (f.unit(data, i.get()) & 0xfc00).eq(0xd800) & (f.unit(data, i.get() + 1) & 0xfc00).eq(0xdc00);
                    f.if_(pair, || {
                        count.add(-1);
                        i.add(1);
                    });
                    i.add(1);
                },
            );
            f.ret(count.get())
        })
        .static_method("valueOf", "(Ljava/lang/Object;)Ljava/lang/String;", |f| f.ret(f.h("to_string", &[f.param(0)])))
        .static_method("valueOf", "([C)Ljava/lang/String;", |f| {
            f.null_check(f.param(0));
            f.ret(f.h("string_of_chars", &[f.data(f.param(0)), f.len(f.param(0))]))
        })
        // `join(prefix, suffix, delimiter, elements, size)`, of the JDK:
        // what `join` over an `Iterable` and `StringJoiner` end in, the
        // elements being strings that are not null.
        .static_method("join", JOIN, |f| {
            let (prefix, suffix, between, items, size) = (f.param(0), f.param(1), f.param(2), f.param(3), f.param(4));
            let sb = f.h("sb_new", &[]);
            f.h("sb_str", &[sb, prefix]);
            let i = f.var(I32);
            f.while_(
                || i.get().slt(size),
                || {
                    f.if_(i.get().sgt(0), || {
                        f.h("sb_str", &[sb, between]);
                    });
                    f.h("sb_str", &[sb, f.data(items).index(i.get(), 8).load(Ptr, 0)]);
                    i.add(1);
                },
            );
            f.h("sb_str", &[sb, suffix]);
            f.ret(f.h("sb_string", &[sb]))
        })
        .static_method("join", "(Ljava/lang/CharSequence;[Ljava/lang/CharSequence;)Ljava/lang/String;", |f| {
            let (between, items) = (f.h("char_sequence", &[f.param(0)]), f.param(1));
            f.null_check(items);
            let sb = f.h("sb_new", &[]);
            let i = f.var(I32);
            f.while_(
                || i.get().slt(f.len(items)),
                || {
                    f.if_(i.get().sgt(0), || {
                        f.h("sb_str", &[sb, between]);
                    });
                    let item = f.data(items).index(i.get(), 8).load(Ptr, 0);
                    f.if_else(
                        item.eq(0),
                        || {
                            f.h("sb_str", &[sb, f.lit("null")]);
                        },
                        || {
                            f.h("sb_str", &[sb, f.h("char_sequence", &[item])]);
                        },
                    );
                    i.add(1);
                },
            );
            f.ret(f.h("sb_string", &[sb]))
        })
        .method("contentEquals", "(Ljava/lang/CharSequence;)Z", |f| {
            f.ret(f.h("str_equal", &[f.param(0), f.h("char_sequence", &[f.param(1)])]))
        })
        .method("contentEquals", "(Ljava/lang/StringBuffer;)Z", |f| {
            f.ret(f.h("str_equal", &[f.param(0), f.h("char_sequence", &[f.param(1)])]))
        })
        // The text of bytes the JDK writes digits into, and a charset
        // (`ISO_8859_1`) for them, which it gives `JavaLangAccess`: only
        // ASCII, which every charset it passes reads the same.
        .static_method("$ascii", ASCII, |f| {
            let bytes = f.param(0);
            f.null_check(bytes);
            let len = f.len(bytes);
            let chars = f.h("new_array", &[f.class_ptr("[C"), len]);
            let i = f.var(I32);
            f.while_(
                || i.get().slt(len),
                || {
                    let b = f.data(bytes).index(i.get(), 1).load(I8, 0).zext(I32);
                    f.if_(b.uge(0x80), || f.unsupported("bytes beyond ASCII made a string inside the JDK"));
                    f.data(chars).index(i.get(), 2).store(0, b.trunc(I16));
                    i.add(1);
                },
            );
            f.ret(f.h("string_of_chars", &[f.data(chars), len]))
        })
        // The units of UTF-16 the JDK writes into arrays of bytes, two
        // bytes each in the order of the machine, which it reads and
        // writes through `JavaLangAccess` (the digits of numbers, JDK 25).
        .static_method("$getUTF16Char", "([BI)C", |f| {
            let unit = utf16_unit(f, f.param(0), f.param(1));
            f.ret(unit.load(I16, 0).zext(I32))
        })
        .static_method("$putUTF16Char", "([BII)V", |f| {
            let unit = utf16_unit(f, f.param(0), f.param(1));
            unit.store(0, f.param(2).trunc(I16));
            f.ret_void()
        })
        // `String(bytes, coder)` of the JDK: Latin-1 (0) or the units of
        // UTF-16 in the order of the machine (1), as its code writes them.
        .method("<init>", "([BB)V", |f| {
            let (bytes, coder) = (f.param(1), f.param(2));
            f.null_check(bytes);
            let len = f.select(coder.eq(0), f.len(bytes), f.len(bytes).lshr(1));
            let chars = f.h("new_array", &[f.class_ptr("[C"), len]);
            f.if_else(
                coder.eq(0),
                || {
                    let i = f.var(I32);
                    f.while_(
                        || i.get().slt(len),
                        || {
                            let b = f.data(bytes).index(i.get(), 1).load(I8, 0).zext(I16);
                            f.data(chars).index(i.get(), 2).store(0, b);
                            i.add(1);
                        },
                    );
                },
                || {
                    f.h("copy", &[f.data(chars), f.data(bytes), len.long() * 2]);
                },
            );
            f.put(f.param(0), STRING, "value", chars);
            f.ret_void()
        })
        // `String(codePoints, offset, count)`.
        .method("<init>", "([III)V", |f| {
            let (points, offset, count) = (f.param(1), f.param(2), f.param(3));
            f.null_check(points);
            let len = f.len(points);
            f.if_(offset.slt(0) | count.slt(0) | (offset.long() + count.long()).sgt(len.long()), || {
                let message = f.h("sb_new", &[]);
                for (text, v) in
                    [("Range [", offset), (", ", offset), (" + ", count), (") out of bounds for length ", len)]
                {
                    f.h("sb_str", &[message, f.lit(text)]);
                    f.h("sb_long", &[message, v.long()]);
                }
                f.throw_new(SIOOBE, f.h("sb_string", &[message]))
            });
            let sb = f.h("sb_new", &[]);
            let i = f.var(I32);
            f.while_(
                || i.get().slt(count),
                || {
                    let c = f.data(points).index(offset + i.get(), 4).load(I32, 0);
                    f.if_(c.ugt(0x10ffff), || {
                        let text = f.scall("java/lang/Integer", "toString", "(I)Ljava/lang/String;", &[c]);
                        f.throw_new("java/lang/IllegalArgumentException", text)
                    });
                    f.if_else(
                        c.ult(0x10000),
                        || {
                            f.h("sb_char", &[sb, c]);
                        },
                        || {
                            f.h("sb_char", &[sb, (c - 0x10000).lshr(10) + 0xd800]);
                            f.h("sb_char", &[sb, (c & 0x3ff) + 0xdc00]);
                        },
                    );
                    i.add(1);
                },
            );
            let text = f.h("sb_string", &[sb]);
            f.put(f.param(0), STRING, "value", f.get(text, STRING, "value"));
            f.ret_void()
        })
        .static_method("valueOf", "([CII)Ljava/lang/String;", |f| {
            let s = f.h("new", &[f.class_ptr(STRING)]);
            f.scall(STRING, "<init>", "([CII)V", &[s, f.param(0), f.param(1), f.param(2)]);
            f.ret(s)
        })
        .static_method("copyValueOf", "([CII)Ljava/lang/String;", |f| {
            let s = f.h("new", &[f.class_ptr(STRING)]);
            f.scall(STRING, "<init>", "([CII)V", &[s, f.param(0), f.param(1), f.param(2)]);
            f.ret(s)
        })
        .static_method("copyValueOf", "([C)Ljava/lang/String;", |f| {
            f.null_check(f.param(0));
            f.ret(f.h("string_of_chars", &[f.data(f.param(0)), f.len(f.param(0))]))
        });
    for ty in ["Z", "C", "I", "J", "F", "D"] {
        spec = spec.static_method("valueOf", &format!("({ty})Ljava/lang/String;"), value_of_primitive);
    }
    super::charsets::methods(spec)
}

/// `String.valueOf` of a primitive: the `toString` of its box, which has
/// the same descriptor.
fn value_of_primitive(f: &Fb) {
    let class = match &f.method.1[1..2] {
        "Z" => "java/lang/Boolean",
        "C" => "java/lang/Character",
        "I" => "java/lang/Integer",
        "J" => "java/lang/Long",
        "F" => "java/lang/Float",
        _ => "java/lang/Double",
    };
    f.ret(f.scall(class, "toString", &f.method.1, &[f.param(0)]))
}

/// A new `char[]` holding `len` code units copied from `data`.
fn copy_chars<'a>(f: &'a Fb<'a>, data: V<'a>, len: V<'a>) -> V<'a> {
    let array = f.h("array", &[f.class_ptr("[C"), len]);
    f.h("copy", &[f.data(array), data, len.long() * 2]);
    array
}

/// Throws `StringIndexOutOfBoundsException` unless `0 <= i < len`.
fn check_index<'a>(f: &'a Fb<'a>, i: V<'a>, len: V<'a>) {
    f.if_(i.uge(len), || f.throw(f.h("throw_string_index", &[i, len])));
}

/// Throws `StringIndexOutOfBoundsException` unless `0 <= begin <= end <=
/// len`.
fn check_range<'a>(f: &'a Fb<'a>, begin: V<'a>, end: V<'a>, len: V<'a>) {
    f.if_(begin.slt(0) | begin.sgt(end) | end.sgt(len), || f.throw(f.h("throw_string_range", &[begin, end, len])));
}

fn throw_string_index(f: &Fb) {
    let sb = f.h("sb_new", &[]);
    f.h("sb_str", &[sb, f.lit("Index ")]);
    f.h("sb_long", &[sb, f.param(0).long()]);
    f.h("sb_str", &[sb, f.lit(" out of bounds for length ")]);
    f.h("sb_long", &[sb, f.param(1).long()]);
    f.ret(f.exception(SIOOBE, f.h("sb_string", &[sb])));
}

/// `(begin, end, length) -> exception`: `Range [2, 1) out of bounds for
/// length 3`.
fn throw_string_range(f: &Fb) {
    let sb = f.h("sb_new", &[]);
    for (text, i) in [("Range [", 0), (", ", 1), (") out of bounds for length ", 2)] {
        f.h("sb_str", &[sb, f.lit(text)]);
        f.h("sb_long", &[sb, f.param(i).long()]);
    }
    f.ret(f.exception(SIOOBE, f.h("sb_string", &[sb])));
}

/// `(a, b) -> i32`: whether two `String`s hold the same text.
fn str_equal(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.if_(a.eq(b), || f.ret(f.i32(1)));
    let len = f.str_len(a);
    f.if_(len.ne(f.str_len(b)), || f.ret(f.i32(0)));
    let (da, db) = (f.str_data(a), f.str_data(b));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(len),
        || {
            f.if_(f.unit(da, i.get()).ne(f.unit(db, i.get())), || f.ret(f.i32(0)));
            i.add(1);
        },
    );
    f.ret(f.i32(1));
}

/// `(text, pattern, from) -> index`: `String.indexOf(String, int)`.
fn str_index_of(f: &Fb) {
    let (s, p) = (f.param(0), f.param(1));
    let (n, m) = (f.str_len(s), f.str_len(p));
    let (ds, dp) = (f.str_data(s), f.str_data(p));
    // The start is brought into the text: an empty pattern is found at
    // the end when the search starts after it.
    let from = f.select(f.param(2).slt(0), f.i32(0), f.param(2));
    let i = f.var_of(f.select(from.sgt(n), n, from));
    f.while_(
        || i.get().sle(n - m),
        || {
            let k = f.var(I32);
            f.while_(
                || k.get().slt(m),
                || {
                    f.if_(f.unit(ds, i.get() + k.get()).ne(f.unit(dp, k.get())), || f.break_());
                    k.add(1);
                },
            );
            f.if_(k.get().eq(m), || f.ret(i.get()));
            i.add(1);
        },
    );
    f.ret(f.i32(-1));
}

fn str_concat(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    let sb = f.h("sb_new", &[]);
    f.h("sb_reserve", &[sb, f.str_len(a) + f.str_len(b)]);
    f.h("sb_str", &[sb, a]);
    f.h("sb_str", &[sb, b]);
    f.ret(f.h("sb_string", &[sb]));
}

/// `(sequence) -> String`: the text of a `CharSequence`, which is not
/// null.
fn char_sequence(f: &Fb) {
    let s = f.param(0);
    f.null_check(s);
    f.if_(s.load(Ptr, 0).eq(f.class_ptr(STRING)), || f.ret(s));
    let text = f.vcall(OBJECT, "toString", TO_STRING, &[s]);
    f.null_check(text);
    f.ret(text);
}

/// `(character)`: throws unless the character is in ASCII, where the
/// library knows the classes and the cases of characters.
fn ascii(f: &Fb) {
    f.if_(f.param(0).uge(0x80), || {
        f.throw_new(
            "java/lang/UnsupportedOperationException",
            f.lit("the case and the class of characters above U+007F are not supported"),
        )
    });
    f.ret_void();
}

fn compare_to(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.null_check(b);
    let (la, lb) = (f.str_len(a), f.str_len(b));
    let (da, db) = (f.str_data(a), f.str_data(b));
    let n = f.select(la.slt(lb), la, lb);
    let i = f.var(I32);
    f.while_(
        || i.get().slt(n),
        || {
            let (x, y) = (f.unit(da, i.get()), f.unit(db, i.get()));
            f.if_(x.ne(y), || f.ret(x - y));
            i.add(1);
        },
    );
    f.ret(la - lb);
}

/// The lower case of an ASCII letter; the other characters unchanged.
fn lower(c: V<'_>) -> V<'_> {
    c.f.select((c - 'A' as i64).ult(26), c + 32, c)
}

/// Throws the `IllegalArgumentException` of `Character.toChars` unless
/// `c` is a code point.
fn valid_code_point<'a>(f: &'a Fb<'a>, c: V<'a>) {
    f.if_(c.ugt(0x10ffff), || {
        let message = f.h("sb_new", &[]);
        f.h("sb_str", &[message, f.lit("Not a valid Unicode code point: 0x")]);
        let hex = f.scall("java/lang/Integer", "toHexString", "(I)Ljava/lang/String;", &[c]);
        f.h("sb_str", &[message, f.scall(STRING, "toUpperCase", TO_STRING, &[hex])]);
        f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[message]))
    });
}

/// Appends the code point `c` to the builder `sb`: one or two units.
fn append_code_point<'a>(f: &'a Fb<'a>, sb: V<'a>, c: V<'a>) {
    f.if_else(
        c.ult(0x10000),
        || {
            f.h("sb_char", &[sb, c]);
        },
        || {
            f.h("sb_char", &[sb, (c - 0x10000).lshr(10) + 0xd800]);
            f.h("sb_char", &[sb, (c & 0x3ff) + 0xdc00]);
        },
    );
}

/// Throws the `IllegalArgumentException` of `repeat` for a count below 0.
fn negative_count<'a>(f: &'a Fb<'a>, count: V<'a>) {
    f.if_(count.slt(0), || {
        let message = f.h("sb_new", &[]);
        f.h("sb_str", &[message, f.lit("count is negative: ")]);
        f.h("sb_long", &[message, count.long()]);
        f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[message]))
    });
}

/// The address of the unit `index` of UTF-16 in the array of bytes
/// `bytes`, which has it.
fn utf16_unit<'a>(f: &'a Fb<'a>, bytes: V<'a>, index: V<'a>) -> V<'a> {
    f.null_check(bytes);
    check_index(f, index, f.len(bytes).lshr(1));
    f.data(bytes).index(index, 2)
}

/// The code point of a high and a low surrogate.
fn surrogate_pair<'a>(high: V<'a>, low: V<'a>) -> V<'a> {
    ((high - 0xd800) << 10) + (low - 0xdc00) + 0x10000
}

fn upper(c: V<'_>) -> V<'_> {
    c.f.select((c - 'a' as i64).ult(26), c - 32, c)
}

fn equals_ignore_case(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.if_(b.eq(0), || f.ret(f.i32(0)));
    let len = f.str_len(a);
    f.if_(len.ne(f.str_len(b)), || f.ret(f.i32(0)));
    let (da, db) = (f.str_data(a), f.str_data(b));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(len),
        || {
            let (x, y) = (f.unit(da, i.get()), f.unit(db, i.get()));
            f.if_(x.ne(y), || {
                f.h("ascii", &[x | y]);
                f.if_(lower(x).ne(lower(y)), || f.ret(f.i32(0)));
            });
            i.add(1);
        },
    );
    f.ret(f.i32(1));
}

/// `compareToIgnoreCase`: the first pair of units that differ in their
/// lower case, else the lengths.
fn compare_to_ignore_case(f: &Fb) {
    let (a, b) = (f.param(0), f.param(1));
    f.null_check(b);
    let (la, lb) = (f.str_len(a), f.str_len(b));
    let n = f.select(la.slt(lb), la, lb);
    let (da, db) = (f.str_data(a), f.str_data(b));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(n),
        || {
            let (x, y) = (f.unit(da, i.get()), f.unit(db, i.get()));
            f.if_(x.ne(y), || {
                f.h("ascii", &[x | y]);
                f.if_(lower(x).ne(lower(y)), || f.ret(lower(x) - lower(y)));
            });
            i.add(1);
        },
    );
    f.ret(la - lb);
}

/// `substring(begin)`, `substring(begin, end)` and `subSequence`.
fn substring(f: &Fb) {
    let s = f.param(0);
    let len = f.str_len(s);
    let begin = f.param(1);
    let end = if f.method.1.starts_with("(II)") { f.param(2) } else { len };
    check_range(f, begin, end, len);
    f.if_(begin.eq(0) & end.eq(len), || f.ret(s));
    f.ret(f.h("string_of_chars", &[f.str_data(s).index(begin, 2), end - begin]));
}

/// `indexOf(int)` and `indexOf(int, int)`: a code point above U+FFFF is
/// looked for as its two surrogates.
fn index_of_char(f: &Fb) {
    let (s, c) = (f.param(0), f.param(1));
    let (data, len) = (f.str_data(s), f.str_len(s));
    let from = if f.method.1 == "(II)I" { f.param(2) } else { f.i32(0) };
    let i = f.var_of(f.select(from.slt(0), f.i32(0), from));
    f.if_(c.ult(0x10000), || {
        f.while_(
            || i.get().slt(len),
            || {
                f.if_(f.unit(data, i.get()).eq(c), || f.ret(i.get()));
                i.add(1);
            },
        );
        f.ret(f.i32(-1));
    });
    f.if_(c.ugt(0x10ffff), || f.ret(f.i32(-1)));
    let high = (c - 0x10000).lshr(10) + 0xd800;
    let low = ((c - 0x10000) & 0x3ff) + 0xdc00;
    f.while_(
        || i.get().slt(len - 1),
        || {
            f.if_(f.unit(data, i.get()).eq(high) & f.unit(data, i.get() + 1).eq(low), || f.ret(i.get()));
            i.add(1);
        },
    );
    f.ret(f.i32(-1));
}

fn last_index_of_char(f: &Fb) {
    let (s, c) = (f.param(0), f.param(1));
    let data = f.str_data(s);
    let i = f.var_of(f.str_len(s) - 1);
    f.if_(c.uge(0x10000), || {
        f.throw_new("java/lang/UnsupportedOperationException", f.lit("String.lastIndexOf of a code point above U+FFFF"))
    });
    f.while_(
        || i.get().sge(0),
        || {
            f.if_(f.unit(data, i.get()).eq(c), || f.ret(i.get()));
            i.add(-1);
        },
    );
    f.ret(f.i32(-1));
}

/// `lastIndexOf(text, from)`; the text is `param(1)`.
fn last_index_of<'a>(f: &'a Fb<'a>, from: V<'a>) {
    let (s, p) = (f.param(0), f.param(1));
    f.null_check(p);
    let m = f.str_len(p);
    let last = f.str_len(s) - m;
    let at = f.var_of(f.select(from.slt(last), from, last));
    let (ds, dp) = (f.str_data(s), f.str_data(p));
    f.while_(
        || at.get().sge(0),
        || {
            let i = f.var(I32);
            let here = ds.index(at.get(), 2);
            f.while_(|| i.get().slt(m) & f.unit(here, i.get()).eq(f.unit(dp, i.get())), || i.add(1));
            f.if_(i.get().eq(m), || f.ret(at.get()));
            at.add(-1);
        },
    );
    f.ret(f.i32(-1));
}

/// `regionMatches`, with the choice of ignoring the case first or without
/// it.
fn region_matches(f: &Fb) {
    let choice = usize::from(f.method.1.starts_with("(Z"));
    let (s, other) = (f.param(0), f.param(2 + choice));
    let (at, from, len) = (f.param(1 + choice), f.param(3 + choice), f.param(4 + choice));
    f.null_check(other);
    let room = |text| f.str_len(text).sext(I64) - len.sext(I64);
    let outside = at.slt(0) | at.sext(I64).sgt(room(s)) | from.slt(0) | from.sext(I64).sgt(room(other));
    f.if_(outside, || f.ret(f.i32(0)));
    let (da, db) = (f.str_data(s).index(at, 2), f.str_data(other).index(from, 2));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(len),
        || {
            let (x, y) = (f.unit(da, i.get()), f.unit(db, i.get()));
            f.if_(x.ne(y), || {
                if choice == 0 {
                    f.ret(f.i32(0));
                } else {
                    f.if_(f.param(1).eq(0), || f.ret(f.i32(0)));
                    f.h("ascii", &[x | y]);
                    f.if_(lower(x).ne(lower(y)), || f.ret(f.i32(0)));
                }
            });
            i.add(1);
        },
    );
    f.ret(f.i32(1));
}

/// `startsWith(prefix, offset)`; the prefix is `param(1)`.
fn starts_with<'a>(f: &'a Fb<'a>, offset: V<'a>) {
    let (s, p) = (f.param(0), f.param(1));
    f.null_check(p);
    let m = f.str_len(p);
    f.if_(offset.slt(0) | offset.sgt(f.str_len(s) - m), || f.ret(f.i32(0)));
    let (ds, dp) = (f.str_data(s).index(offset, 2), f.str_data(p));
    let i = f.var(I32);
    f.while_(
        || i.get().slt(m),
        || {
            f.if_(f.unit(ds, i.get()).ne(f.unit(dp, i.get())), || f.ret(f.i32(0)));
            i.add(1);
        },
    );
    f.ret(f.i32(1));
}

/// `trim`: without the characters up to U+0020 at both ends.
fn trim(f: &Fb) {
    let s = f.param(0);
    let (data, len) = (f.str_data(s), f.str_len(s));
    let (start, end) = (f.var(I32), f.var_of(len));
    f.while_(|| start.get().slt(end.get()) & f.unit(data, start.get()).ule(' ' as i64), || start.add(1));
    f.while_(|| start.get().slt(end.get()) & f.unit(data, end.get() - 1).ule(' ' as i64), || end.add(-1));
    f.if_(start.get().eq(0) & end.get().eq(len), || f.ret(s));
    f.ret(f.h("string_of_chars", &[data.index(start.get(), 2), end.get() - start.get()]));
}

/// `toUpperCase` and `toLowerCase`, of ASCII text.
fn change_case(f: &Fb) {
    let s = f.param(0);
    let (data, len) = (f.str_data(s), f.str_len(s));
    let to_upper = f.method.0 == "toUpperCase";
    let array = f.h("array", &[f.class_ptr("[C"), len]);
    let i = f.var(I32);
    f.while_(
        || i.get().slt(len),
        || {
            let c = f.unit(data, i.get());
            f.h("ascii", &[c]);
            let changed = if to_upper { upper(c) } else { lower(c) };
            f.data(array).index(i.get(), 2).store(0, changed.trunc(I16));
            i.add(1);
        },
    );
    f.ret(f.h("string_of_chars", &[f.data(array), len]));
}

fn replace_char(f: &Fb) {
    let (s, from, to) = (f.param(0), f.param(1), f.param(2));
    let (data, len) = (f.str_data(s), f.str_len(s));
    let array = f.h("array", &[f.class_ptr("[C"), len]);
    let i = f.var(I32);
    f.while_(
        || i.get().slt(len),
        || {
            let c = f.unit(data, i.get());
            f.data(array).index(i.get(), 2).store(0, f.select(c.eq(from), to, c).trunc(I16));
            i.add(1);
        },
    );
    f.ret(f.h("string_of_chars", &[f.data(array), len]));
}

/// `replace(target, replacement)`: every occurrence, from the start; an
/// empty target matches before each character and at the end.
fn replace(f: &Fb) {
    let s = f.param(0);
    let target = f.h("char_sequence", &[f.param(1)]);
    let with = f.h("char_sequence", &[f.param(2)]);
    let (data, len, m) = (f.str_data(s), f.str_len(s), f.str_len(target));
    let sb = f.h("sb_new", &[]);
    let at = f.var(I32);
    f.loop_(|| {
        let found = f.h("str_index_of", &[s, target, at.get()]);
        f.if_(found.slt(0), || f.break_());
        f.h("sb_chars", &[sb, data.index(at.get(), 2), found - at.get()]);
        f.h("sb_str", &[sb, with]);
        at.set(found + m);
        f.if_(m.eq(0), || {
            f.if_(found.sge(len), || f.ret(f.h("sb_string", &[sb])));
            f.h("sb_char", &[sb, f.unit(data, found)]);
            at.set(found + 1);
        });
    });
    f.h("sb_chars", &[sb, data.index(at.get(), 2), len - at.get()]);
    f.ret(f.h("sb_string", &[sb]));
}

fn repeat(f: &Fb) {
    let (s, count) = (f.param(0), f.param(1));
    let sb = f.h("sb_new", &[]);
    f.if_(count.slt(0), || {
        f.h("sb_str", &[sb, f.lit("count is negative: ")]);
        f.h("sb_long", &[sb, count.long()]);
        f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[sb]))
    });
    let i = f.var(I32);
    f.while_(
        || i.get().slt(count),
        || {
            f.h("sb_str", &[sb, s]);
            i.add(1);
        },
    );
    f.ret(f.h("sb_string", &[sb]));
}

/// `StringBuilder`, and `StringBuffer`, which has the same fields.
fn builder(name: &str) -> ClassSpec {
    let this = format!("L{name};");
    let mut spec = ClassSpec::new(name, OBJECT)
        .access(ACC_FINAL)
        .implements(&["java/lang/CharSequence", "java/lang/Appendable", "java/io/Serializable"])
        .field("value", "[C")
        .field("count", "I")
        .method("<init>", "()V", |f| {
            f.put(f.param(0), SB, "value", f.h("array", &[f.class_ptr("[C"), f.i32(16)]));
            f.ret_void()
        })
        .method("<init>", "(I)V", |f| {
            f.put(f.param(0), SB, "value", f.h("new_array", &[f.class_ptr("[C"), f.param(1)]));
            f.ret_void()
        })
        .method("<init>", "(Ljava/lang/String;)V", |f| {
            f.null_check(f.param(1));
            f.put(f.param(0), SB, "value", f.h("array", &[f.class_ptr("[C"), f.str_len(f.param(1)) + 16]));
            f.h("sb_str", &[f.param(0), f.param(1)]);
            f.ret_void()
        })
        .method("<init>", "(Ljava/lang/CharSequence;)V", |f| {
            let s = f.h("char_sequence", &[f.param(1)]);
            f.put(f.param(0), SB, "value", f.h("array", &[f.class_ptr("[C"), f.str_len(s) + 16]));
            f.h("sb_str", &[f.param(0), s]);
            f.ret_void()
        })
        .method("toString", TO_STRING, |f| f.ret(f.h("sb_string", &[f.param(0)])))
        .method("length", "()I", |f| f.ret(f.get(f.param(0), SB, "count")))
        .method("isEmpty", "()Z", |f| f.ret(f.get(f.param(0), SB, "count").eq(0).zext(I32)))
        .method("charAt", "(I)C", |f| {
            let (sb, i) = (f.param(0), f.param(1));
            check_index(f, i, f.get(sb, SB, "count"));
            f.ret(f.unit(f.data(f.get(sb, SB, "value")), i))
        })
        .method("setCharAt", "(IC)V", |f| {
            let (sb, i) = (f.param(0), f.param(1));
            check_index(f, i, f.get(sb, SB, "count"));
            f.data(f.get(sb, SB, "value")).index(i, 2).store(0, f.param(2).trunc(I16));
            f.ret_void()
        })
        .method("subSequence", "(II)Ljava/lang/CharSequence;", builder_substring)
        .method("substring", "(II)Ljava/lang/String;", builder_substring)
        .method("substring", "(I)Ljava/lang/String;", builder_substring)
        .method("setLength", "(I)V", set_length)
        .method("indexOf", "(Ljava/lang/String;)I", |f| {
            f.null_check(f.param(1));
            f.ret(f.h("str_index_of", &[f.h("sb_string", &[f.param(0)]), f.param(1), f.i32(0)]))
        });
    let returning = |args: &str| format!("({args}){this}");
    for ty in
        ["Ljava/lang/String;", "Ljava/lang/Object;", "Ljava/lang/CharSequence;", "[C", "Z", "C", "I", "J", "F", "D"]
    {
        spec = spec.method("append", &returning(ty), append);
    }
    for ty in ["Ljava/lang/StringBuffer;", "Ljava/lang/StringBuilder;"] {
        spec = spec.method("append", &returning(ty), append);
    }
    for ty in ["Ljava/lang/String;", "Ljava/lang/Object;", "C", "I", "J", "Z", "F", "D"] {
        spec = spec.method("insert", &returning(&format!("I{ty}")), insert);
    }
    spec = spec.method("append", &returning("Ljava/lang/CharSequence;II"), append_range);
    spec = spec.method("appendCodePoint", &returning("I"), |f| {
        valid_code_point(f, f.param(1));
        append_code_point(f, f.param(0), f.param(1));
        f.ret(f.param(0))
    });
    // `repeat(codePoint, count)` and `repeat(sequence, count)`.
    spec = spec.method("repeat", &returning("II"), |f| {
        let (sb, c, count) = (f.param(0), f.param(1), f.param(2));
        negative_count(f, count);
        f.if_(count.eq(0), || f.ret(sb));
        valid_code_point(f, c);
        let i = f.var(I32);
        f.while_(
            || i.get().slt(count),
            || {
                append_code_point(f, sb, c);
                i.add(1);
            },
        );
        f.ret(sb)
    });
    spec = spec.method("repeat", &returning("Ljava/lang/CharSequence;I"), |f| {
        let (sb, s, count) = (f.param(0), f.param(1), f.param(2));
        negative_count(f, count);
        let text = f.var_of(f.lit("null"));
        f.if_(s.ne(0), || text.set(f.h("char_sequence", &[s])));
        let i = f.var(I32);
        f.while_(
            || i.get().slt(count),
            || {
                f.h("sb_str", &[sb, text.get()]);
                i.add(1);
            },
        );
        f.ret(sb)
    });
    // `append(chars, offset, length)`.
    spec = spec.method("append", &returning("[CII"), |f| {
        let (sb, chars, offset, count) = (f.param(0), f.param(1), f.param(2), f.param(3));
        f.null_check(chars);
        let (end, len) = (offset + count, f.len(chars));
        f.if_(offset.slt(0) | offset.sgt(end) | end.sgt(len), || {
            let message = f.h("sb_new", &[]);
            for (text, v) in [("Range [", offset), (", ", end), (") out of bounds for length ", len)] {
                f.h("sb_str", &[message, f.lit(text)]);
                f.h("sb_long", &[message, v.long()]);
            }
            f.throw_new("java/lang/IndexOutOfBoundsException", f.h("sb_string", &[message]))
        });
        f.h("sb_chars", &[sb, f.data(chars).index(offset, 2), count]);
        f.ret(sb)
    });
    // The same through `Appendable`, whose methods return it.
    for ty in ["Ljava/lang/CharSequence;", "C"] {
        spec = spec.method("append", &format!("({ty})Ljava/lang/Appendable;"), append);
    }
    spec = spec.method("append", "(Ljava/lang/CharSequence;II)Ljava/lang/Appendable;", append_range);
    spec.method("reverse", &returning(""), reverse)
        .method("deleteCharAt", &returning("I"), |f| {
            let (sb, i) = (f.param(0), f.param(1));
            let count = f.get(sb, SB, "count");
            check_index(f, i, count);
            let at = f.data(f.get(sb, SB, "value")).index(i, 2);
            f.h("move", &[at, at.offset(2), (count - i - 1).long() * 2]);
            f.put(sb, SB, "count", count - 1);
            f.ret(sb)
        })
        .method("delete", &returning("II"), |f| {
            let (sb, start) = (f.param(0), f.param(1));
            let count = f.get(sb, SB, "count");
            let end = f.select(f.param(2).sgt(count), count, f.param(2));
            check_range(f, start, end, count);
            let data = f.data(f.get(sb, SB, "value"));
            f.h("move", &[data.index(start, 2), data.index(end, 2), (count - end).long() * 2]);
            f.put(sb, SB, "count", count - (end - start));
            f.ret(sb)
        })
}

/// The text `String.valueOf` gives for the parameter `at` of the method
/// being built, whose type is the descriptor `ty`; `null` for a null
/// reference.
fn text_of<'a>(f: &'a Fb<'a>, at: usize, ty: &str) -> V<'a> {
    let v = f.param(at);
    match ty {
        "Z" => f.select(v.ne(0), f.lit("true"), f.lit("false")),
        "C" => f.scall("java/lang/Character", "toString", "(C)Ljava/lang/String;", &[v]),
        "I" => f.scall("java/lang/Integer", "toString", "(I)Ljava/lang/String;", &[v]),
        "J" => f.scall("java/lang/Long", "toString", "(J)Ljava/lang/String;", &[v]),
        "F" => f.scall("java/lang/Float", "toString", "(F)Ljava/lang/String;", &[v]),
        "D" => f.scall("java/lang/Double", "toString", "(D)Ljava/lang/String;", &[v]),
        "Ljava/lang/String;" => f.select(v.eq(0), f.lit("null"), v),
        _ => f.h("to_string", &[v]),
    }
}

/// `append` of every type.
fn append(f: &Fb) {
    let (sb, v) = (f.param(0), f.param(1));
    let desc = f.method.1.clone();
    let ty = &desc[1..desc.find(')').expect("a method descriptor")];
    match ty {
        "C" => f.h("sb_char", &[sb, v]),
        "I" => f.h("sb_long", &[sb, v.long()]),
        "J" => f.h("sb_long", &[sb, v]),
        "F" => f.h("sb_float", &[sb, v]),
        "D" => f.h("sb_double", &[sb, v]),
        "[C" => {
            f.null_check(v);
            f.h("sb_chars", &[sb, f.data(v), f.len(v)])
        }
        _ => f.h("sb_str", &[sb, text_of(f, 1, ty)]),
    };
    f.ret(sb);
}

/// `append(sequence, start, end)`: a part of a `CharSequence`, or of
/// `null` as text.
fn append_range(f: &Fb) {
    let (sb, s, start, end) = (f.param(0), f.param(1), f.param(2), f.param(3));
    let text = f.var_of(f.lit("null"));
    f.if_(s.ne(0), || text.set(f.h("char_sequence", &[s])));
    let len = f.str_len(text.get());
    f.if_(start.slt(0) | start.sgt(end) | end.sgt(len), || {
        let message = f.h("sb_new", &[]);
        for (text, v) in [("Range [", start), (", ", end), (") out of bounds for length ", len)] {
            f.h("sb_str", &[message, f.lit(text)]);
            f.h("sb_long", &[message, v.long()]);
        }
        f.throw_new("java/lang/IndexOutOfBoundsException", f.h("sb_string", &[message]))
    });
    f.h("sb_chars", &[sb, f.str_data(text.get()).index(start, 2), end - start]);
    f.ret(sb);
}

/// `insert(offset, value)` of the types `append` takes.
fn insert(f: &Fb) {
    let (sb, offset) = (f.param(0), f.param(1));
    let desc = f.method.1.clone();
    let text = text_of(f, 2, &desc[2..desc.find(')').expect("a method descriptor")]);
    let count = f.get(sb, SB, "count");
    check_range(f, offset, count, count);
    let n = f.str_len(text);
    f.h("sb_reserve", &[sb, n]);
    let at = f.data(f.get(sb, SB, "value")).index(offset, 2);
    f.h("move", &[at.index(n, 2), at, (count - offset).long() * 2]);
    f.h("copy", &[at, f.str_data(text), n.long() * 2]);
    f.put(sb, SB, "count", count + n);
    f.ret(sb);
}

fn builder_substring(f: &Fb) {
    let sb = f.param(0);
    let count = f.get(sb, SB, "count");
    let begin = f.param(1);
    let end = if f.method.1.starts_with("(II)") { f.param(2) } else { count };
    check_range(f, begin, end, count);
    f.ret(f.h("string_of_chars", &[f.data(f.get(sb, SB, "value")).index(begin, 2), end - begin]));
}

/// `setLength`: cuts the text, or fills it with U+0000.
fn set_length(f: &Fb) {
    let (sb, len) = (f.param(0), f.param(1));
    f.if_(len.slt(0), || {
        let message = f.h("sb_new", &[]);
        f.h("sb_str", &[message, f.lit("String index out of range: ")]);
        f.h("sb_long", &[message, len.long()]);
        f.throw_new(SIOOBE, f.h("sb_string", &[message]))
    });
    let count = f.get(sb, SB, "count");
    f.if_(len.sgt(count), || {
        f.h("sb_reserve", &[sb, len - count]);
        let data = f.data(f.get(sb, SB, "value"));
        let i = f.var_of(count);
        f.while_(
            || i.get().slt(len),
            || {
                data.index(i.get(), 2).store(0, f.iconst(I16, 0));
                i.add(1);
            },
        );
    });
    f.put(sb, SB, "count", len);
    f.ret_void();
}

/// `reverse`: the code units in the opposite order, the two halves of a
/// surrogate pair kept in theirs.
fn reverse(f: &Fb) {
    let sb = f.param(0);
    let data = f.data(f.get(sb, SB, "value"));
    let count = f.get(sb, SB, "count");
    let (i, k) = (f.var(I32), f.var_of(count - 1));
    let swap = |a: V, b: V| {
        let (pa, pb) = (data.index(a, 2), data.index(b, 2));
        let t = pa.load(I16, 0);
        pa.store(0, pb.load(I16, 0));
        pb.store(0, t);
    };
    f.while_(
        || i.get().slt(k.get()),
        || {
            swap(i.get(), k.get());
            i.add(1);
            k.add(-1);
        },
    );
    // A pair is now low then high: it is put back in order.
    i.set(f.i32(0));
    f.while_(
        || i.get().slt(count - 1),
        || {
            let (low, high) = (f.unit(data, i.get()), f.unit(data, i.get() + 1));
            f.if_((low & 0xfc00).eq(0xdc00) & (high & 0xfc00).eq(0xd800), || {
                swap(i.get(), i.get() + 1);
                i.add(1);
            });
            i.add(1);
        },
    );
    f.ret(sb);
}

fn character() -> ClassSpec {
    const CHARACTER: &str = "java/lang/Character";
    let mut spec = ClassSpec::new(CHARACTER, OBJECT)
        .access(ACC_FINAL)
        .implements(&["java/lang/Comparable", "java/io/Serializable"])
        .static_field("TYPE", "Ljava/lang/Class;", super::lang::primitive_type("C"))
        .field("value", "C")
        .method("<init>", "(C)V", |f| {
            f.put(f.param(0), CHARACTER, "value", f.param(1).trunc(I16));
            f.ret_void()
        })
        .static_method("valueOf", "(C)Ljava/lang/Character;", |f| {
            f.ret(super::numbers::boxed(f, CHARACTER, f.param(0).zext(I64)))
        })
        .method("charValue", "()C", |f| f.ret(f.get(f.param(0), CHARACTER, "value").zext(I32)))
        .method("hashCode", "()I", |f| f.ret(f.get(f.param(0), CHARACTER, "value").zext(I32)))
        .method("equals", "(Ljava/lang/Object;)Z", |f| {
            let (a, b) = (f.param(0), f.param(1));
            f.if_(b.eq(0), || f.ret(f.i32(0)));
            f.if_(b.load(Ptr, 0).ne(f.class_ptr(CHARACTER)), || f.ret(f.i32(0)));
            f.ret(f.get(a, CHARACTER, "value").eq(f.get(b, CHARACTER, "value")).zext(I32))
        })
        .method("compareTo", "(Ljava/lang/Character;)I", |f| {
            f.null_check(f.param(1));
            f.ret(f.get(f.param(0), CHARACTER, "value").zext(I32) - f.get(f.param(1), CHARACTER, "value").zext(I32))
        })
        .method("compareTo", "(Ljava/lang/Object;)I", |f| {
            f.null_check(f.param(1));
            f.h("checkcast", &[f.param(1), f.class_ptr(CHARACTER)]);
            f.ret(f.get(f.param(0), CHARACTER, "value").zext(I32) - f.get(f.param(1), CHARACTER, "value").zext(I32))
        })
        .method("toString", TO_STRING, |f| {
            let buffer = f.slot(8, 2);
            buffer.store(0, f.get(f.param(0), CHARACTER, "value"));
            f.ret(f.h("string_of_chars", &[buffer, f.i32(1)]))
        })
        .static_method("toString", "(C)Ljava/lang/String;", |f| {
            let buffer = f.slot(8, 2);
            buffer.store(0, f.param(0).trunc(I16));
            f.ret(f.h("string_of_chars", &[buffer, f.i32(1)]))
        })
        .static_method("compare", "(CC)I", |f| f.ret(f.param(0) - f.param(1)))
        .static_method("hashCode", "(C)I", |f| f.ret(f.param(0)));
    // The classes and the cases of ASCII characters, for a `char` and for
    // a code point.
    for ty in ["C", "I"] {
        let test = |args: &str| format!("({args})Z");
        spec = spec
            .static_method("isDigit", &test(ty), |f| ascii_test(f, |c| (c - '0' as i64).ult(10)))
            .static_method("isLetter", &test(ty), |f| ascii_test(f, |c| ((c | 32) - 'a' as i64).ult(26)))
            .static_method("isLetterOrDigit", &test(ty), |f| {
                ascii_test(f, |c| ((c | 32) - 'a' as i64).ult(26) | (c - '0' as i64).ult(10))
            })
            .static_method("isAlphabetic", &test(ty), |f| ascii_test(f, |c| ((c | 32) - 'a' as i64).ult(26)))
            .static_method("isUpperCase", &test(ty), |f| ascii_test(f, |c| (c - 'A' as i64).ult(26)))
            .static_method("isLowerCase", &test(ty), |f| ascii_test(f, |c| (c - 'a' as i64).ult(26)))
            .static_method("isWhitespace", &test(ty), |f| ascii_test(f, |c| (c - 9).ult(5) | (c - 28).ult(5)))
            .static_method("toUpperCase", &format!("({ty}){ty}"), |f| {
                f.h("ascii", &[f.param(0)]);
                f.ret(upper(f.param(0)))
            })
            .static_method("toLowerCase", &format!("({ty}){ty}"), |f| {
                f.h("ascii", &[f.param(0)]);
                f.ret(lower(f.param(0)))
            });
    }
    spec.static_method("getNumericValue", "(C)I", numeric_value)
        .static_method("digit", "(CI)I", |f| {
            let (c, radix) = (f.param(0), f.param(1));
            f.h("ascii", &[c]);
            let value = digit_value(c);
            f.ret(f.select((radix - 2).ugt(34) | value.uge(radix), f.i32(-1), value))
        })
        .static_method("isSurrogate", "(C)Z", |f| f.ret((f.param(0) & 0xf800).eq(0xd800).zext(I32)))
}

/// A test of the class of an ASCII character, as an `int`.
fn ascii_test(f: &Fb, test: impl FnOnce(V) -> V) {
    f.h("ascii", &[f.param(0)]);
    f.ret(test(f.param(0)).zext(I32));
}

/// The value of an ASCII digit or letter as a digit (`a` is 10), or a
/// value no radix reaches.
pub(super) fn digit_value(c: V<'_>) -> V<'_> {
    let f = c.f;
    let letter = (c | 32) - 'a' as i64;
    let digit = c - '0' as i64;
    f.select(digit.ult(10), digit, f.select(letter.ult(26), letter + 10, f.i32(99)))
}

fn numeric_value(f: &Fb) {
    let c = f.param(0);
    f.h("ascii", &[c]);
    let value = digit_value(c);
    f.ret(f.select(value.eq(99), f.i32(-1), value));
}
