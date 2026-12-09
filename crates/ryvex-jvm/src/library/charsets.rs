//! Text as bytes: `String.getBytes` and the constructors of `String` from
//! bytes, in the charsets every JDK has: UTF-8 (the default, as in `java`
//! since Java 18), ISO-8859-1, US-ASCII, UTF-16, UTF-16BE and UTF-16LE.
//!
//! A charset is given as a `Charset` of the JDK (`StandardCharsets.UTF_8`),
//! which is known by its name, or as a name, which is looked up as
//! `Charset.forName` does, without regard to case and with the aliases of
//! the JDK. Another charset ends the program: the tables of the others
//! are not here, and whether the JDK has a charset of a given name is
//! not known.
//!
//! What cannot be encoded is replaced as the JDK replaces it: by `?` (a
//! surrogate pair by one), and by U+FFFD in UTF-16. Bytes that are not
//! well formed are decoded as U+FFFD, as many as the decoders of the JDK
//! give (`String.decodeUTF8_UTF16` for UTF-8: a sequence cut short is one,
//! a surrogate written in three bytes is one, a byte that cannot start a
//! sequence is one).

use super::text::SIOOBE;
use crate::emit::{Fb, V, Var};
use crate::runtime::{Helper, java};
use crate::world::ClassSpec;
use ryvex_ir::Type::{I8, I16, I32, Ptr};

const STRING: &str = "java/lang/String";
const CHARSET: &str = "java/nio/charset/Charset";

// The charsets, by number.
const UTF_8: i64 = 0;
const ISO_8859_1: i64 = 1;
const US_ASCII: i64 = 2;
const UTF_16: i64 = 3;
// 4 is UTF-16BE, which is what is not UTF-16 or UTF-16LE.
const UTF_16LE: i64 = 5;

/// The names of the charsets, with the aliases of the JDK, by number.
const NAMES: [&[&str]; 6] = [
    &["UTF-8", "UTF8", "unicode-1-1-utf-8"],
    &[
        "ISO-8859-1",
        "iso-ir-100",
        "ISO_8859-1",
        "latin1",
        "l1",
        "IBM819",
        "cp819",
        "csISOLatin1",
        "819",
        "IBM-819",
        "ISO8859_1",
        "ISO_8859-1:1987",
        "ISO_8859_1",
        "8859_1",
        "ISO8859-1",
    ],
    &[
        "US-ASCII",
        "iso-ir-6",
        "ANSI_X3.4-1986",
        "ISO_646.irv:1991",
        "ASCII",
        "ISO646-US",
        "us",
        "IBM367",
        "cp367",
        "csASCII",
        "default",
        "646",
        "iso_646.irv:1983",
        "ANSI_X3.4-1968",
        "ascii7",
    ],
    &["UTF-16", "UTF_16", "utf16", "unicode", "UnicodeBig"],
    &["UTF-16BE", "UTF_16BE", "ISO-10646-UCS-2", "X-UTF-16BE", "UnicodeBigUnmarked"],
    &["UTF-16LE", "UTF_16LE", "X-UTF-16LE", "UnicodeLittleUnmarked"],
];

const OTHER: &str = "a charset other than UTF-8, ISO-8859-1, US-ASCII and UTF-16 (String.getBytes, new String)";

pub(super) const HELPERS: &[Helper] = &[
    java("charset_named", &[Ptr], Some(I32), charset_named),
    java("str_encode", &[Ptr, I32], Some(Ptr), encode),
    java("str_decode", &[Ptr, I32, I32, I32], Some(Ptr), decode),
];

/// The methods of `String` this module has.
pub(super) fn methods(spec: ClassSpec) -> ClassSpec {
    let mut spec = spec
        .method("getBytes", "()[B", |f| f.ret(f.h("str_encode", &[f.param(0), f.i32(UTF_8)])))
        .method("getBytes", "(Ljava/nio/charset/Charset;)[B", |f| {
            let charset = of_charset(f, f.param(1));
            f.ret(f.h("str_encode", &[f.param(0), charset]))
        })
        .method("getBytes", "(Ljava/lang/String;)[B", |f| {
            let charset = f.h("charset_named", &[f.param(1)]);
            f.ret(f.h("str_encode", &[f.param(0), charset]))
        });
    // The constructors, with all the bytes or a range of them, and with
    // the default charset, a `Charset` or a name.
    for range in ["", "II"] {
        for charset in ["", "Ljava/nio/charset/Charset;", "Ljava/lang/String;"] {
            spec = spec.method("<init>", &format!("([B{range}{charset})V"), construct);
        }
    }
    spec
}

/// `new String(bytes[, offset, length][, charset])`.
fn construct(f: &Fb) {
    let desc = f.method.1.clone();
    let (this, bytes) = (f.param(0), f.param(1));
    let ranged = desc.starts_with("([BII");
    let at = if ranged { 4 } else { 2 };
    let charset = if desc.contains("Charset;") {
        of_charset(f, f.param(at))
    } else if desc.contains("String;") {
        f.h("charset_named", &[f.param(at)])
    } else {
        f.i32(UTF_8)
    };
    f.null_check(bytes);
    let (offset, length) = if ranged { (f.param(2), f.param(3)) } else { (f.i32(0), f.len(bytes)) };
    if ranged {
        let size = f.len(bytes);
        f.if_((offset | length).slt(0) | length.sgt(size - offset), || {
            let message = f.h("sb_new", &[]);
            for (text, v) in
                [("Range [", offset), (", ", offset), (" + ", length), (") out of bounds for length ", size)]
            {
                f.h("sb_str", &[message, f.lit(text)]);
                f.h("sb_long", &[message, v.long()]);
            }
            f.throw_new(SIOOBE, f.h("sb_string", &[message]))
        });
    }
    let text = f.h("str_decode", &[bytes, offset, length, charset]);
    f.put(this, STRING, "value", f.get(text, STRING, "value"));
    f.ret_void()
}

/// The number of the charset of a `Charset` object, from its name; the
/// end of the program for another one.
fn of_charset<'a>(f: &'a Fb<'a>, charset: V<'a>) -> V<'a> {
    f.null_check(charset);
    let name = f.get(charset, CHARSET, "name");
    let number = f.var_of(f.i32(-1));
    for (n, names) in NAMES.iter().enumerate() {
        f.if_(f.h("str_equal", &[name, f.lit(names[0])]).ne(0), || number.set(f.i32(n as i64)));
    }
    f.if_(number.get().slt(0), || f.unsupported(OTHER));
    number.get()
}

/// `(name) -> charset`: the number of the charset of a name, as
/// `Charset.forName` finds it; a null name throws, as in the JDK.
fn charset_named(f: &Fb) {
    let name = f.param(0);
    f.null_check(name);
    for (n, names) in NAMES.iter().enumerate() {
        for alias in names.iter() {
            let same = f.scall(STRING, "equalsIgnoreCase", "(Ljava/lang/String;)Z", &[name, f.lit(alias)]);
            f.if_(same.ne(0), || f.ret(f.i32(n as i64)));
        }
    }
    f.unsupported(OTHER)
}

/// `Charset.forName(name)`, for the charsets of `StandardCharsets`.
pub(crate) fn charset_for_name(f: &Fb) {
    let number = f.h("charset_named", &[f.param(0)]);
    for (n, field) in ["UTF_8", "ISO_8859_1", "US_ASCII", "UTF_16", "UTF_16BE", "UTF_16LE"].iter().enumerate() {
        f.if_(number.eq(n as i64), || f.ret(f.get_static("java/nio/charset/StandardCharsets", field, Ptr)));
    }
    f.trap()
}

/// Whether a unit of UTF-16 is a high (`0xd800`) or a low (`0xdc00`)
/// surrogate.
fn surrogate<'a>(c: V<'a>, kind: i64) -> V<'a> {
    (c & 0xfc00).eq(kind)
}

/// `(string, charset) -> bytes`: the bytes of the text, in two passes:
/// the first counts them, the second writes them.
fn encode(f: &Fb) {
    let (s, charset) = (f.param(0), f.param(1));
    let count = f.var(I32);
    encode_units(f, s, charset, &|_| count.add(1));
    let bytes = f.h("array", &[f.class_ptr("[B"), count.get()]);
    let at = f.var(I32);
    encode_units(f, s, charset, &|b| {
        f.data(bytes).index(at.get(), 1).store(0, b.trunc(I8));
        at.add(1);
    });
    f.ret(bytes)
}

/// Gives `emit` the bytes of the text of `s` in `charset`, in order.
fn encode_units<'a>(f: &'a Fb<'a>, s: V<'a>, charset: V<'a>, emit: &dyn Fn(V<'a>)) {
    let (data, len) = (f.str_data(s), f.str_len(s));
    let i = f.var(I32);
    // A surrogate pair at `i`, as a code point; 0 if there is none.
    let pair = || {
        let c = f.unit(data, i.get());
        let point = f.var(I32);
        f.if_(surrogate(c, 0xd800) & (i.get() + 1).slt(len), || {
            let d = f.unit(data, i.get() + 1);
            f.if_(surrogate(d, 0xdc00), || point.set(((c - 0xd800) << 10) + (d - 0xdc00) + 0x10000));
        });
        point.get()
    };
    let byte = |b: i64| emit(f.i32(b));
    let sixes = |c: V<'a>, lead: i64, count: i64| {
        emit(c.lshr(6 * count) | lead);
        for k in (0..count).rev() {
            emit((c.lshr(6 * k) & 0x3f) | 0x80);
        }
    };
    let utf8 = || {
        f.while_(
            || i.get().slt(len),
            || {
                let c = f.unit(data, i.get());
                f.if_(c.ult(0x80), || {
                    emit(c);
                    i.add(1);
                    f.continue_()
                });
                f.if_(c.ult(0x800), || {
                    sixes(c, 0xc0, 1);
                    i.add(1);
                    f.continue_()
                });
                f.if_(surrogate(c, 0xd800) | surrogate(c, 0xdc00), || {
                    let point = pair();
                    f.if_else(
                        point.ne(0),
                        || {
                            sixes(point, 0xf0, 3);
                            i.add(2);
                        },
                        || {
                            byte('?' as i64);
                            i.add(1);
                        },
                    );
                    f.continue_()
                });
                sixes(c, 0xe0, 2);
                i.add(1);
            },
        );
    };
    let one_byte = || {
        let limit = f.select(charset.eq(US_ASCII), f.i32(0x80), f.i32(0x100));
        f.while_(
            || i.get().slt(len),
            || {
                let c = f.unit(data, i.get());
                f.if_else(
                    c.ult(limit),
                    || emit(c),
                    || {
                        f.if_(pair().ne(0), || i.add(1));
                        byte('?' as i64);
                    },
                );
                i.add(1);
            },
        );
    };
    // UTF-16: big-endian with a mark of the order first, unless there is
    // nothing to write.
    let utf16 = || {
        let little = charset.eq(UTF_16LE);
        let unit = |u: V<'a>| {
            let (first, second) = (u.lshr(8) & 0xff, u & 0xff);
            emit(f.select(little, second, first));
            emit(f.select(little, first, second));
        };
        f.if_(charset.eq(UTF_16) & len.sgt(0), || unit(f.i32(0xfeff)));
        f.while_(
            || i.get().slt(len),
            || {
                let c = f.unit(data, i.get());
                f.if_(surrogate(c, 0xd800) | surrogate(c, 0xdc00), || {
                    f.if_else(
                        pair().ne(0),
                        || {
                            unit(c);
                            unit(f.unit(data, i.get() + 1));
                            i.add(2);
                        },
                        || {
                            unit(f.i32(0xfffd));
                            i.add(1);
                        },
                    );
                    f.continue_()
                });
                unit(c);
                i.add(1);
            },
        );
    };
    f.if_else(charset.eq(UTF_8), utf8, || f.if_else(charset.eq(ISO_8859_1) | charset.eq(US_ASCII), one_byte, utf16));
}

/// `(bytes, offset, length, charset) -> string`: the text of the bytes,
/// decoded into a `char[]` that holds as many units as there are bytes
/// and one more, which is then copied.
fn decode<'a>(f: &'a Fb<'a>) {
    let (bytes, offset, length, charset) = (f.param(0), f.param(1), f.param(2), f.param(3));
    let chars = f.h("array", &[f.class_ptr("[C"), length + 1]);
    let count = f.var(I32);
    let put = |c: V<'a>| {
        f.data(chars).index(count.get(), 2).store(0, c.trunc(I16));
        count.add(1);
    };
    let i = f.var_of(offset);
    let end = offset + length;
    let byte = |at: V<'a>| f.data(bytes).index(at, 1).load(I8, 0).zext(I32);
    f.if_(charset.eq(UTF_8), || utf8(f, i, end, &byte, &put));
    f.if_(charset.eq(ISO_8859_1) | charset.eq(US_ASCII), || {
        let limit = f.select(charset.eq(US_ASCII), f.i32(0x80), f.i32(0x100));
        f.while_(
            || i.get().slt(end),
            || {
                let b = byte(i.get());
                put(f.select(b.ult(limit), b, f.i32(0xfffd)));
                i.add(1);
            },
        );
    });
    f.if_(charset.uge(UTF_16), || utf16(f, i, end, charset, &byte, &put));
    f.ret(f.h("string_of_chars", &[f.data(chars), count.get()]))
}

const REPLACEMENT: i64 = 0xfffd;

/// UTF-8, as the JDK decodes it (`String.decodeUTF8_UTF16`).
fn utf8<'a>(f: &'a Fb<'a>, i: Var<'a>, end: V<'a>, byte: &dyn Fn(V<'a>) -> V<'a>, put: &dyn Fn(V<'a>)) {
    let cont = |b: V<'a>| (b & 0xc0).eq(0x80);
    let bad = || put(f.i32(REPLACEMENT));
    f.while_(
        || i.get().slt(end),
        || {
            let b1 = byte(i.get());
            i.add(1);
            f.if_(b1.ult(0x80), || {
                put(b1);
                f.continue_()
            });
            // Two bytes: C2 to DF.
            f.if_((b1 - 0xc2).ult(0x1e), || {
                f.if_(i.get().slt(end), || {
                    let b2 = byte(i.get());
                    f.if_else(
                        cont(b2),
                        || {
                            put(((b1 & 0x1f) << 6) | (b2 & 0x3f));
                            i.add(1);
                        },
                        bad,
                    );
                    f.continue_()
                });
                bad();
                f.break_()
            });
            // Three bytes: E0 to EF; E0 is followed by A0 to BF.
            let wrong_second = |b2: V<'a>| (b1.eq(0xe0) & (b2 & 0xe0).eq(0x80)) | cont(b2).not();
            f.if_((b1 & 0xf0).eq(0xe0), || {
                f.if_((i.get() + 1).slt(end), || {
                    let (b2, b3) = (byte(i.get()), byte(i.get() + 1));
                    let second = wrong_second(b2);
                    f.if_(second | cont(b3).not(), || {
                        bad();
                        f.if_(second.not(), || i.add(1));
                        f.continue_()
                    });
                    let c = ((b1 & 0xf) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
                    put(f.select((c & 0xf800).eq(0xd800), f.i32(REPLACEMENT), c));
                    i.add(2);
                    f.continue_()
                });
                bad();
                f.if_(i.get().slt(end), || f.if_(wrong_second(byte(i.get())), || f.continue_()));
                f.break_()
            });
            // Four bytes: F0 to F4 (F5 to F7 are read as far as the JDK
            // reads them); F0 is followed by 90 to BF, F4 by 80 to 8F.
            let wrong_second = |b2: V<'a>| {
                b1.ugt(0xf4)
                    | (b1.eq(0xf0) & (b2 - 0x90).uge(0x30))
                    | (b1.eq(0xf4) & (b2 & 0xf0).ne(0x80))
                    | cont(b2).not()
            };
            f.if_((b1 & 0xf8).eq(0xf0), || {
                f.if_((i.get() + 2).slt(end), || {
                    let (b2, b3, b4) = (byte(i.get()), byte(i.get() + 1), byte(i.get() + 2));
                    let point = ((b1 & 7) << 18) | ((b2 & 0x3f) << 12) | ((b3 & 0x3f) << 6) | (b4 & 0x3f);
                    let wrong = cont(b2).not() | cont(b3).not() | cont(b4).not() | (point - 0x10000).uge(0x100000);
                    f.if_(wrong, || {
                        bad();
                        f.if_(wrong_second(b2).not(), || {
                            i.add(1);
                            f.if_(cont(b3), || i.add(1));
                        });
                        f.continue_()
                    });
                    put(((point - 0x10000).lshr(10)) + 0xd800);
                    put((point & 0x3ff) + 0xdc00);
                    i.add(3);
                    f.continue_()
                });
                // Cut short: one replacement for what is there.
                let wrong = f.var_of(b1.ugt(0xf4));
                f.if_(i.get().slt(end), || f.if_(wrong_second(byte(i.get())), || wrong.set(f.i8(1))));
                f.if_(wrong.get().ne(0), || {
                    bad();
                    f.continue_()
                });
                i.add(1);
                bad();
                f.if_(i.get().slt(end), || f.if_(cont(byte(i.get())).not(), || f.continue_()));
                f.break_()
            });
            bad();
        },
    );
}

/// UTF-16 in the order of `charset`; for `UTF-16`, the order a mark at
/// the start gives, big-endian without one. A high surrogate that is not
/// followed by a low one is replaced with the unit after it, as the JDK
/// does.
fn utf16<'a>(
    f: &'a Fb<'a>,
    i: Var<'a>,
    end: V<'a>,
    charset: V<'a>,
    byte: &dyn Fn(V<'a>) -> V<'a>,
    put: &dyn Fn(V<'a>),
) {
    let little = f.var_of(charset.eq(UTF_16LE));
    f.if_(charset.eq(UTF_16) & (i.get() + 1).slt(end), || {
        let (first, second) = (byte(i.get()), byte(i.get() + 1));
        f.if_(first.eq(0xfe) & second.eq(0xff), || i.add(2));
        f.if_(first.eq(0xff) & second.eq(0xfe), || {
            little.set(f.i8(1));
            i.add(2);
        });
    });
    let unit = |at: V<'a>| {
        let (first, second) = (byte(at), byte(at + 1));
        f.select(little.get().ne(0), first | (second << 8), (first << 8) | second)
    };
    f.while_(
        || (i.get() + 1).slt(end),
        || {
            let c = unit(i.get());
            f.if_(surrogate(c, 0xd800), || {
                f.if_((i.get() + 3).slt(end), || {
                    let d = unit(i.get() + 2);
                    f.if_else(
                        surrogate(d, 0xdc00),
                        || {
                            put(c);
                            put(d);
                        },
                        || put(f.i32(REPLACEMENT)),
                    );
                    i.add(4);
                    f.continue_()
                });
                put(f.i32(REPLACEMENT));
                i.set(end);
                f.break_()
            });
            put(f.select(surrogate(c, 0xdc00), f.i32(REPLACEMENT), c));
            i.add(2);
        },
    );
    f.if_(i.get().slt(end), || put(f.i32(REPLACEMENT)));
}
