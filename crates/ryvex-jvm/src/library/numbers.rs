//! The boxes of the primitive types: `Byte`, `Short`, `Integer`, `Long`,
//! `Float`, `Double`, `Boolean`, and `Number`.
//!
//! - `valueOf` of an integer type keeps one object per value from -128 to
//!   127, as the JVM does, so that `==` on such boxes gives what it gives
//!   in Java. The objects are made when first asked for.
//! - `parseInt` and `parseLong` read ASCII digits and letters only: a
//!   character above U+007F, which may be a digit of another script for
//!   Java, throws `UnsupportedOperationException`.
//! - Numbers are not read from text as floats: `Double.parseDouble` and
//!   `Float.parseFloat` are not in the library.

use super::math::{fmax, fmin};
use super::text::digit_value;
use crate::classfile::{ACC_ABSTRACT, ACC_FINAL};
use crate::emit::{Fb, V};
use crate::runtime::{Helper, java, plain};
use crate::world::*;
use ryvex_ir::{Data, Linkage, Reloc, Type};

use Type::{F32, F64, I8, I16, I32, I64, Ptr};

const OBJECT: &str = "java/lang/Object";
const NUMBER: &str = "java/lang/Number";
const BOOLEAN: &str = "java/lang/Boolean";
const TO_STRING: &str = "()Ljava/lang/String;";
const NFE: &str = "java/lang/NumberFormatException";

/// The boxes of the numbers and the descriptor of what each holds.
const BOXES: [(&str, &str); 6] = [
    ("java/lang/Byte", "B"),
    ("java/lang/Short", "S"),
    ("java/lang/Integer", "I"),
    ("java/lang/Long", "J"),
    ("java/lang/Float", "F"),
    ("java/lang/Double", "D"),
];

pub(super) const HELPERS: &[Helper] = &[
    plain("box", &[Ptr, I64, I32, Ptr], Some(Ptr), box_value),
    plain("sb_radix", &[Ptr, I64, I32], None, sb_radix),
    plain("radix_string", &[I64, I32], Some(Ptr), radix_string),
    java("parse", &[Ptr, I32, I64], Some(I64), parse),
];

pub(super) fn class(name: &str) -> Option<ClassSpec> {
    if let Some(&(class, prim)) = BOXES.iter().find(|b| b.0 == name) {
        return Some(number_box(class, prim));
    }
    Some(match name {
        NUMBER => ClassSpec::new(name, OBJECT)
            .access(ACC_ABSTRACT)
            .implements(&["java/io/Serializable"])
            .method("<init>", "()V", |f| f.ret_void())
            .abstract_method("intValue", "()I")
            .abstract_method("longValue", "()J")
            .abstract_method("floatValue", "()F")
            .abstract_method("doubleValue", "()D")
            .method("byteValue", "()B", |f| f.ret(convert(f.vcall(NUMBER, "intValue", "()I", &[f.param(0)]), "B")))
            .method("shortValue", "()S", |f| f.ret(convert(f.vcall(NUMBER, "intValue", "()I", &[f.param(0)]), "S"))),
        BOOLEAN => boolean(),
        _ => return None,
    })
}

/// The descriptor of the primitive type the class of the method being
/// built boxes.
fn prim(f: &Fb) -> &'static str {
    BOXES.iter().find(|b| b.0 == f.class).expect("a method of a box").1
}

/// The value in a box of the class of the method being built, as the JVM
/// has it on its stack.
fn unbox<'a>(f: &'a Fb<'a>, object: V<'a>) -> V<'a> {
    let v = f.get(object, &f.class, "value");
    if matches!(v.ty(), I8 | I16) { v.sext(I32) } else { v }
}

/// A value of the stack as it is stored in a field of type `prim`.
fn stored<'a>(v: V<'a>, prim: &str) -> V<'a> {
    match prim {
        "B" | "Z" => v.trunc(I8),
        "S" | "C" => v.trunc(I16),
        _ => v,
    }
}

/// The conversion of a number to the primitive type `to`, as a cast of
/// Java does it (JLS 5.1.2, 5.1.3).
fn convert<'a>(v: V<'a>, to: &str) -> V<'a> {
    let from = v.ty();
    match to {
        "B" => convert(v, "I").trunc(I8).sext(I32),
        "S" => convert(v, "I").trunc(I16).sext(I32),
        "I" if from.is_float() => v.to_int(I32),
        "I" => v.int(),
        "J" if from.is_float() => v.to_int(I64),
        "J" => v.long(),
        "F" if from == F64 => v.ftrunc(),
        "F" if from == F32 => v,
        "F" => v.to_float(F32),
        _ if from == F32 => v.fext(),
        _ if from == F64 => v,
        _ => v.to_float(F64),
    }
}

/// The bits of a float, every NaN giving the same (`floatToIntBits`,
/// `doubleToLongBits`).
fn bits(v: V<'_>) -> V<'_> {
    let f = v.f;
    if v.ty() == F32 {
        f.select(v.fune(v), f.i32(0x7fc0_0000), v.bitcast(I32))
    } else {
        f.select(v.fune(v), f.i64(0x7ff8_0000_0000_0000), v.bitcast(I64))
    }
}

/// `hashCode` of a value.
fn hash(v: V<'_>) -> V<'_> {
    let v = if v.ty().is_float() { bits(v) } else { v };
    if v.ty() == I64 { (v ^ v.lshr(32)).int() } else { v }
}

/// `compare` of two values of the type `prim`.
fn compare<'a>(a: V<'a>, b: V<'a>, prim: &str) -> V<'a> {
    let f = a.f;
    let order = |a: V<'a>, b: V<'a>| f.select(a.slt(b), f.i32(-1), a.ne(b).zext(I32));
    match prim {
        "B" | "S" => a - b,
        "I" | "J" => order(a, b),
        _ => f.select(a.folt(b), f.i32(-1), f.select(a.fogt(b), f.i32(1), order(bits(a), bits(b)))),
    }
}

/// The text of a number: `String.valueOf`.
fn text<'a>(f: &'a Fb<'a>, v: V<'a>) -> V<'a> {
    let buffer = f.slot(64, 2);
    let n = match v.ty() {
        F32 => f.h("float_chars", &[buffer, v]),
        F64 => f.h("double_chars", &[buffer, v]),
        _ => f.h("long_chars", &[buffer, v.long()]),
    };
    f.h("string_of_chars", &[buffer, n])
}

/// A box of an integer type or a `Character` holding `value`: the one
/// kept for a small value.
pub(super) fn boxed<'a>(f: &'a Fb<'a>, class: &str, value: V<'a>) -> V<'a> {
    let (offset, ty) = f.field_at(class, "value");
    debug_assert_eq!(offset, 8);
    let cache = format!("jvm.cache.{class}");
    f.w.root(&cache, 0, 256);
    f.w.add_data(Data {
        name: cache.clone(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: vec![0; 256 * 8],
        zeros: 0,
        section: None,
        relocs: vec![],
    });
    f.h("box", &[f.class_ptr(class), value, f.i32(ty.bytes() as i64), f.addr(cache)])
}

/// `(class, value, size, cache) -> box`: `size` is the size of the field
/// in bytes, `cache` the table of the boxes of -128 to 127.
fn box_value(f: &Fb) {
    let (class, value, size, cache) = (f.param(0), f.param(1), f.param(2), f.param(3));
    let cached = (value + 128).ult(256);
    f.if_(cached, || {
        let kept = cache.offset((value + 128) * 8).load(Ptr, 0);
        f.if_(kept.ne(0), || f.ret(kept));
    });
    let object = f.h("new", &[class]);
    f.if_(size.eq(1), || object.store(8, value.trunc(I8)));
    f.if_(size.eq(2), || object.store(8, value.trunc(I16)));
    f.if_(size.eq(4), || object.store(8, value.int()));
    f.if_(size.eq(8), || object.store(8, value));
    f.if_(cached, || cache.offset((value + 128) * 8).store(0, object));
    f.ret(object);
}

fn value_of(f: &Fb) {
    let v = f.param(0);
    if v.ty().is_float() {
        let object = f.h("new", &[f.class_ptr(&f.class)]);
        f.put(object, &f.class, "value", v);
        f.ret(object)
    } else {
        f.ret(boxed(f, &f.class, v.long()))
    }
}

fn equals(f: &Fb) {
    let (this, other) = (f.param(0), f.param(1));
    f.if_(other.eq(0), || f.ret(f.i32(0)));
    f.if_(other.load(Ptr, 0).ne(this.load(Ptr, 0)), || f.ret(f.i32(0)));
    let (a, b) = (unbox(f, this), unbox(f, other));
    let same = if a.ty().is_float() { bits(a).eq(bits(b)) } else { a.eq(b) };
    f.ret(same.zext(I32));
}

fn compare_to(f: &Fb) {
    let (this, other) = (f.param(0), f.param(1));
    f.null_check(other);
    if f.method.1 == "(Ljava/lang/Object;)I" {
        f.h("checkcast", &[other, f.class_ptr(&f.class)]);
    }
    f.ret(compare(unbox(f, this), unbox(f, other), prim(f)));
}

fn number_box(class: &'static str, p: &'static str) -> ClassSpec {
    let object = format!("L{class};");
    let mut spec = ClassSpec::new(class, NUMBER)
        .access(ACC_FINAL)
        .implements(&["java/lang/Comparable"])
        .static_field("TYPE", "Ljava/lang/Class;", super::lang::primitive_type(p))
        .field("value", p)
        .method("<init>", &format!("({p})V"), |f| {
            f.put(f.param(0), &f.class, "value", stored(f.param(1), prim(f)));
            f.ret_void()
        })
        .static_method("valueOf", &format!("({p}){object}"), value_of)
        .method("toString", TO_STRING, |f| f.ret(text(f, unbox(f, f.param(0)))))
        .static_method("toString", &format!("({p})Ljava/lang/String;"), |f| f.ret(text(f, f.param(0))))
        .method("hashCode", "()I", |f| f.ret(hash(unbox(f, f.param(0)))))
        .static_method("hashCode", &format!("({p})I"), |f| f.ret(hash(f.param(0))))
        .method("equals", "(Ljava/lang/Object;)Z", equals)
        .method("compareTo", &format!("({object})I"), compare_to)
        .method("compareTo", "(Ljava/lang/Object;)I", compare_to)
        .static_method("compare", &format!("({p}{p})I"), |f| f.ret(compare(f.param(0), f.param(1), prim(f))));
    for (name, to) in [
        ("byteValue", "B"),
        ("shortValue", "S"),
        ("intValue", "I"),
        ("longValue", "J"),
        ("floatValue", "F"),
        ("doubleValue", "D"),
    ] {
        spec = spec.method(name, &format!("(){to}"), |f| {
            let to = f.method.1[2..].to_string();
            f.ret(convert(unbox(f, f.param(0)), &to))
        });
    }
    match p {
        "I" | "J" => integers(spec, p, &object),
        "F" | "D" => floats(spec, p),
        _ => spec,
    }
}

/// The smallest value of the integer type of the first parameter or of
/// the result of the method being built.
fn min_value(f: &Fb) -> i64 {
    if prim(f) == "I" { i32::MIN as i64 } else { i64::MIN }
}

/// What `Integer` and `Long` have beyond the other boxes; `p` is `I` or
/// `J`.
fn integers(spec: ClassSpec, p: &str, object: &str) -> ClassSpec {
    let parse_name = if p == "I" { "parseInt" } else { "parseLong" };
    let unary = format!("({p}){p}");
    let binary = format!("({p}{p}){p}");
    let count = format!("({p})I");
    let string = format!("({p})Ljava/lang/String;");
    let rotate = format!("({p}I){p}");
    let spec =
        if p == "I" { spec.static_method("toUnsignedLong", "(I)J", |f| f.ret(f.param(0).zext(I64))) } else { spec };
    spec.static_method(parse_name, &format!("(Ljava/lang/String;){p}"), |f| {
        let v = f.h("parse", &[f.param(0), f.i32(10), f.i64(min_value(f))]);
        f.ret(convert(v, prim(f)))
    })
    .static_method(parse_name, &format!("(Ljava/lang/String;I){p}"), |f| {
        let v = f.h("parse", &[f.param(0), f.param(1), f.i64(min_value(f))]);
        f.ret(convert(v, prim(f)))
    })
    .static_method("valueOf", &format!("(Ljava/lang/String;){object}"), |f| {
        let v = f.h("parse", &[f.param(0), f.i32(10), f.i64(min_value(f))]);
        f.ret(boxed(f, &f.class, v))
    })
    .static_method("valueOf", &format!("(Ljava/lang/String;I){object}"), |f| {
        let v = f.h("parse", &[f.param(0), f.param(1), f.i64(min_value(f))]);
        f.ret(boxed(f, &f.class, v))
    })
    .static_method("toString", &format!("({p}I)Ljava/lang/String;"), |f| {
        f.ret(f.h("radix_string", &[f.param(0).long(), f.param(1)]))
    })
    .static_method("toHexString", &string, |f| unsigned_string(f, 4))
    .static_method("toOctalString", &string, |f| unsigned_string(f, 3))
    .static_method("toBinaryString", &string, |f| unsigned_string(f, 1))
    .static_method("max", &binary, |f| f.ret(f.select(f.param(0).sge(f.param(1)), f.param(0), f.param(1))))
    .static_method("min", &binary, |f| f.ret(f.select(f.param(0).sle(f.param(1)), f.param(0), f.param(1))))
    .static_method("sum", &binary, |f| f.ret(f.param(0) + f.param(1)))
    .static_method("signum", &count, |f| {
        let v = f.param(0);
        f.ret(f.select(v.slt(0), f.i32(-1), v.ne(0).zext(I32)))
    })
    .static_method("bitCount", &count, bit_count)
    .static_method("numberOfLeadingZeros", &count, |f| {
        let v = f.var_of(f.param(0));
        let n = f.var_of(f.i32(v.get().ty().bits() as i64));
        f.while_(
            || v.get().ne(0),
            || {
                v.set(v.get().lshr(1));
                n.add(-1);
            },
        );
        f.ret(n.get())
    })
    .static_method("numberOfTrailingZeros", &count, |f| {
        let v = f.var_of(f.param(0));
        let bits = v.get().ty().bits() as i64;
        f.if_(v.get().eq(0), || f.ret(f.i32(bits)));
        let n = f.var(I32);
        f.while_(
            || (v.get() & 1).eq(0),
            || {
                v.set(v.get().lshr(1));
                n.add(1);
            },
        );
        f.ret(n.get())
    })
    .static_method("highestOneBit", &unary, |f| {
        let v = f.var_of(f.param(0));
        let mut by = 1;
        while by < v.get().ty().bits() as i64 {
            v.set(v.get() | v.get().lshr(by));
            by *= 2;
        }
        f.ret(v.get() - v.get().lshr(1))
    })
    .static_method("lowestOneBit", &unary, |f| f.ret(f.param(0) & f.param(0).neg()))
    .static_method("reverse", &unary, |f| {
        let v = f.var_of(f.param(0));
        let r = f.var(v.get().ty());
        let i = f.var(I32);
        f.while_(
            || i.get().slt(r.get().ty().bits() as i64),
            || {
                r.set((r.get() << 1) | (v.get() & 1));
                v.set(v.get().lshr(1));
                i.add(1);
            },
        );
        f.ret(r.get())
    })
    .static_method("reverseBytes", &unary, |f| {
        let v = f.var_of(f.param(0));
        let r = f.var(v.get().ty());
        let i = f.var(I32);
        f.while_(
            || i.get().slt(r.get().ty().bytes() as i64),
            || {
                r.set((r.get() << 8) | (v.get() & 255));
                v.set(v.get().lshr(8));
                i.add(1);
            },
        );
        f.ret(r.get())
    })
    .static_method("rotateLeft", &rotate, |f| rotate_by(f, false))
    .static_method("rotateRight", &rotate, |f| rotate_by(f, true))
    .static_method("divideUnsigned", &binary, |f| {
        f.if_(f.param(1).eq(0), || f.throw(f.h("throw_arith", &[])));
        f.ret(f.param(0).udiv(f.param(1)))
    })
    .static_method("remainderUnsigned", &binary, |f| {
        f.if_(f.param(1).eq(0), || f.throw(f.h("throw_arith", &[])));
        f.ret(f.param(0).urem(f.param(1)))
    })
    .static_method("compareUnsigned", &format!("({p}{p})I"), |f| {
        let (a, b) = (f.param(0), f.param(1));
        f.ret(f.select(a.ult(b), f.i32(-1), a.ne(b).zext(I32)))
    })
}

/// `toHexString` and the like: the value read as unsigned, in the radix
/// `2^shift`.
fn unsigned_string(f: &Fb, shift: i64) {
    let sb = f.h("sb_new", &[]);
    f.h("sb_radix", &[sb, f.param(0).zext(I64), f.i32(shift)]);
    f.ret(f.h("sb_string", &[sb]));
}

fn bit_count(f: &Fb) {
    let v = f.var_of(f.param(0).zext(I64));
    let n = f.var(I32);
    f.while_(
        || v.get().ne(0),
        || {
            v.set(v.get() & (v.get() - 1));
            n.add(1);
        },
    );
    f.ret(n.get());
}

fn rotate_by(f: &Fb, right: bool) {
    let v = f.param(0);
    let mask = v.ty().bits() as i64 - 1;
    let by = if right { f.param(1).neg() } else { f.param(1) };
    let (left, back) = ((by & mask).zext(v.ty()), (by.neg() & mask).zext(v.ty()));
    f.ret((v << left) | v.lshr(back));
}

/// What `Float` and `Double` have beyond the other boxes; `p` is `F` or
/// `D`.
fn floats(spec: ClassSpec, p: &str) -> ClassSpec {
    let test = format!("({p})Z");
    let binary = format!("({p}{p}){p}");
    let (int, to_bits, raw_bits, from_bits) = if p == "F" {
        ("I", "floatToIntBits", "floatToRawIntBits", "intBitsToFloat")
    } else {
        ("J", "doubleToLongBits", "doubleToRawLongBits", "longBitsToDouble")
    };
    fn infinite(v: V<'_>) -> V<'_> {
        let b = v.bitcast(if v.ty() == F32 { I32 } else { I64 });
        if v.ty() == F32 { (b & 0x7fff_ffff).eq(0x7f80_0000) } else { (b & i64::MAX).eq(0x7ff0_0000_0000_0000) }
    }
    spec.static_method("isNaN", &test, |f| f.ret(f.param(0).fune(f.param(0)).zext(I32)))
        .method("isNaN", "()Z", |f| {
            let v = unbox(f, f.param(0));
            f.ret(v.fune(v).zext(I32))
        })
        .static_method("isInfinite", &test, |f| f.ret(infinite(f.param(0)).zext(I32)))
        .method("isInfinite", "()Z", |f| f.ret(infinite(unbox(f, f.param(0))).zext(I32)))
        .static_method("isFinite", &test, |f| {
            let v = f.param(0);
            f.ret((v.foeq(v) & infinite(v).not()).zext(I32))
        })
        .static_method(to_bits, &format!("({p}){int}"), |f| f.ret(bits(f.param(0))))
        .static_method(raw_bits, &format!("({p}){int}"), |f| {
            let v = f.param(0);
            f.ret(v.bitcast(if v.ty() == F32 { I32 } else { I64 }))
        })
        .static_method(from_bits, &format!("({int}){p}"), |f| {
            let v = f.param(0);
            f.ret(v.bitcast(if v.ty() == I32 { F32 } else { F64 }))
        })
        .static_method("max", &binary, |f| f.ret(fmax(f.param(0), f.param(1))))
        .static_method("min", &binary, |f| f.ret(fmin(f.param(0), f.param(1))))
        .static_method("sum", &binary, |f| f.ret(f.param(0).fadd(f.param(1))))
}

/// `(sb, value, shift)`: appends `value`, read as unsigned, in the radix
/// `2^shift`.
fn sb_radix(f: &Fb) {
    let (sb, shift) = (f.param(0), f.param(2).zext(I64));
    let v = f.var_of(f.param(1));
    let buffer = f.slot(128, 2);
    let at = f.var_of(f.i64(64));
    let mask = (f.i64(1) << shift) - 1;
    f.loop_(|| {
        at.add(-1);
        let d = v.get() & mask;
        let c = f.select(d.ult(10), d + '0' as i64, d + ('a' as i64 - 10));
        buffer.offset(at.get() * 2).store(0, c.trunc(I16));
        v.set(v.get().lshr(shift));
        f.if_(v.get().eq(0), || f.break_());
    });
    f.h("sb_chars", &[sb, buffer.offset(at.get() * 2), (f.i64(64) - at.get()).int()]);
    f.ret_void();
}

/// `(value, radix) -> String`: `Long.toString(long, int)`; a radix out of
/// range is 10.
fn radix_string(f: &Fb) {
    let (value, radix) = (f.param(0), f.param(1));
    let radix = f.select((radix - 2).ugt(34), f.i64(10), radix.long());
    let negative = value.slt(0);
    let v = f.var_of(f.select(negative, value.neg(), value));
    let buffer = f.slot(136, 2);
    let at = f.var_of(f.i64(68));
    f.loop_(|| {
        at.add(-1);
        let d = v.get().urem(radix);
        let c = f.select(d.ult(10), d + '0' as i64, d + ('a' as i64 - 10));
        buffer.offset(at.get() * 2).store(0, c.trunc(I16));
        v.set(v.get().udiv(radix));
        f.if_(v.get().eq(0), || f.break_());
    });
    f.if_(negative, || {
        at.add(-1);
        buffer.offset(at.get() * 2).store(0, f.iconst(I16, '-' as i64));
    });
    f.ret(f.h("string_of_chars", &[buffer.offset(at.get() * 2), (f.i64(68) - at.get()).int()]));
}

/// `(text, radix, min) -> value`: `parseInt` and `parseLong`, `min` being
/// the smallest value of the type. The number is built negative, so that
/// the smallest value needs no special case.
fn parse(f: &Fb) {
    let (s, radix, min) = (f.param(0), f.param(1), f.param(2));
    f.if_(s.eq(0), || f.throw_new(NFE, f.lit("Cannot parse null string")));
    for (out, text) in
        [(radix.slt(2), " less than Character.MIN_RADIX"), (radix.sgt(36), " greater than Character.MAX_RADIX")]
    {
        f.if_(out, || {
            let sb = f.h("sb_new", &[]);
            f.h("sb_str", &[sb, f.lit("radix ")]);
            f.h("sb_long", &[sb, radix.long()]);
            f.h("sb_str", &[sb, f.lit(text)]);
            f.throw_new(NFE, f.h("sb_string", &[sb]))
        });
    }
    let (data, len) = (f.str_data(s), f.str_len(s));
    let bad = f.block();
    let fail_if = |c: V| {
        let next = f.block();
        f.br(c, bad, next);
        f.switch_to(next);
    };
    fail_if(len.eq(0));
    let first = f.unit(data, f.i32(0));
    let negative = first.eq('-' as i64);
    let signed = negative | first.eq('+' as i64);
    fail_if(signed & len.eq(1));
    let i = f.var_of(signed.zext(I32));
    let limit = f.select(negative, min, min + 1);
    let wide = radix.long();
    let before_multiply = limit.sdiv(wide);
    let result = f.var(I64);
    f.while_(
        || i.get().slt(len),
        || {
            let c = f.unit(data, i.get());
            // The digits of other scripts are digits for Java.
            f.h("ascii", &[c]);
            let digit = digit_value(c);
            fail_if(digit.uge(radix));
            fail_if(result.get().slt(before_multiply));
            let shifted = result.get() * wide;
            fail_if(shifted.slt(limit + digit.long()));
            result.set(shifted - digit.long());
            i.add(1);
        },
    );
    f.ret(f.select(negative, result.get(), result.get().neg()));
    f.switch_to(bad);
    let sb = f.h("sb_new", &[]);
    f.h("sb_str", &[sb, f.lit("For input string: \"")]);
    f.h("sb_str", &[sb, s]);
    f.h("sb_char", &[sb, f.i32('"' as i64)]);
    f.if_(radix.ne(10), || {
        f.h("sb_str", &[sb, f.lit(" under radix ")]);
        f.h("sb_long", &[sb, radix.long()]);
    });
    f.throw_new(NFE, f.h("sb_string", &[sb]));
}

/// The `Boolean` of a value: one of two static objects.
fn boolean_object(w: &World<'_>, value: bool) -> String {
    if let Err(e) = w.class(BOOLEAN) {
        w.fail(e);
    }
    let name = if value { "jvm.true" } else { "jvm.false" };
    let mut bytes = vec![0u8; 16];
    bytes[8] = value as u8;
    w.add_data(Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes,
        zeros: 0,
        section: None,
        relocs: vec![Reloc {
            offset: 0,
            symbol: format!("{BOOLEAN}.$class"),
            addend: 0,
            form: ryvex_ir::RelocForm::Abs64,
        }],
    });
    name.into()
}

fn boolean() -> ClassSpec {
    fn value<'a>(f: &'a Fb<'a>, object: V<'a>) -> V<'a> {
        f.get(object, BOOLEAN, "value").zext(I32)
    }
    fn object<'a>(f: &'a Fb<'a>, v: V<'a>) -> V<'a> {
        f.select(v.ne(0), f.addr(boolean_object(f.w, true)), f.addr(boolean_object(f.w, false)))
    }
    fn parse<'a>(f: &'a Fb<'a>, s: V<'a>) -> V<'a> {
        let result = f.var(I32);
        f.if_(s.ne(0), || {
            let desc = "(Ljava/lang/String;)Z";
            result.set(f.scall("java/lang/String", "equalsIgnoreCase", desc, &[s, f.lit("true")]));
        });
        result.get()
    }
    fn text<'a>(f: &'a Fb<'a>, v: V<'a>) -> V<'a> {
        f.select(v.ne(0), f.lit("true"), f.lit("false"))
    }
    ClassSpec::new(BOOLEAN, OBJECT)
        .access(ACC_FINAL)
        .implements(&["java/lang/Comparable", "java/io/Serializable"])
        .static_field("TYPE", "Ljava/lang/Class;", super::lang::primitive_type("Z"))
        .field("value", "Z")
        .static_field("TRUE", "Ljava/lang/Boolean;", |w| boolean_object(w, true))
        .static_field("FALSE", "Ljava/lang/Boolean;", |w| boolean_object(w, false))
        .method("<init>", "(Z)V", |f| {
            f.put(f.param(0), BOOLEAN, "value", f.param(1).trunc(I8));
            f.ret_void()
        })
        .static_method("valueOf", "(Z)Ljava/lang/Boolean;", |f| f.ret(object(f, f.param(0))))
        .static_method("valueOf", "(Ljava/lang/String;)Ljava/lang/Boolean;", |f| f.ret(object(f, parse(f, f.param(0)))))
        .static_method("parseBoolean", "(Ljava/lang/String;)Z", |f| f.ret(parse(f, f.param(0))))
        .method("booleanValue", "()Z", |f| f.ret(value(f, f.param(0))))
        .method("toString", TO_STRING, |f| f.ret(text(f, value(f, f.param(0)))))
        .static_method("toString", "(Z)Ljava/lang/String;", |f| f.ret(text(f, f.param(0))))
        .method("hashCode", "()I", |f| f.ret(f.select(value(f, f.param(0)).ne(0), f.i32(1231), f.i32(1237))))
        .static_method("hashCode", "(Z)I", |f| f.ret(f.select(f.param(0).ne(0), f.i32(1231), f.i32(1237))))
        .method("equals", "(Ljava/lang/Object;)Z", |f| {
            let (this, other) = (f.param(0), f.param(1));
            f.if_(other.eq(0), || f.ret(f.i32(0)));
            f.if_(other.load(Ptr, 0).ne(this.load(Ptr, 0)), || f.ret(f.i32(0)));
            f.ret(value(f, this).eq(value(f, other)).zext(I32))
        })
        .method("compareTo", "(Ljava/lang/Boolean;)I", |f| {
            f.null_check(f.param(1));
            f.ret(value(f, f.param(0)) - value(f, f.param(1)))
        })
        .method("compareTo", "(Ljava/lang/Object;)I", |f| {
            f.null_check(f.param(1));
            f.h("checkcast", &[f.param(1), f.class_ptr(BOOLEAN)]);
            f.ret(value(f, f.param(0)) - value(f, f.param(1)))
        })
        .static_method("compare", "(ZZ)I", |f| f.ret(f.param(0) - f.param(1)))
        .static_method("logicalAnd", "(ZZ)Z", |f| f.ret(f.param(0) & f.param(1)))
        .static_method("logicalOr", "(ZZ)Z", |f| f.ret(f.param(0) | f.param(1)))
        .static_method("logicalXor", "(ZZ)Z", |f| f.ret(f.param(0) ^ f.param(1)))
}
