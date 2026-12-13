//! The access to memory of the JDK: `jdk.internal.misc.Unsafe` and the
//! `VarHandle`s of fields and of array elements, behind its atomics
//! (`java.util.concurrent.atomic`), `java.util.Random`,
//! `ConcurrentHashMap` and `ThreadLocal`.
//!
//! In a program that starts no thread (with threads, these are the
//! atomic operations of the machine, see `threads`, and an order of
//! memory is sequentially consistent), an atomic operation is a load, and a store
//! when it changes the memory, with nothing between them; the orders of
//! memory (`Volatile`, `Acquire`, `Release`, `Opaque`) and the fences
//! change nothing. A reference is stored as the bytecode stores one: the
//! collector does not move objects and finds the references of an object
//! from its class (see `gc`), so that one stored this way is seen at the
//! next collection, and the address of a field (an object and an offset
//! in it) stands for the object in the roots of a frame.
//!
//! - `Unsafe`: the methods of the forms `getInt(Object, long)`,
//!   `putReferenceRelease`, `compareAndSetLong`, `compareAndExchangeInt`,
//!   `weakCompareAndSetIntPlain`, `getAndAddLong`, `getAndSetReference`,
//!   `getAndBitwiseOrInt`... for every type, the object being an object
//!   of the heap and the offset one `objectFieldOffset` gave, or an
//!   offset in an array from `arrayBaseOffset` and `arrayIndexScale`.
//!   `objectFieldOffset` of a class and a name that are constants (or of
//!   the `Field` that `getDeclaredField` gives for them) is the offset of
//!   the field, found when the code is translated (see `translate`).
//!   `staticFieldBase` and `staticFieldOffset` of the `Field` it gives
//!   for a static field are the statics of its class (initialized) and
//!   the offset of the field in them (`ForkJoinPool.poolIds`).
//! - `VarHandle`: `MethodHandles.Lookup.findVarHandle` of constants is an
//!   object made when the code is translated, which holds the offset of
//!   the field; `MethodHandles.arrayElementVarHandle` one that holds that
//!   of the first element. Their access modes (`get`, `setRelease`,
//!   `compareAndSet`, `getAndAdd`...) are translated where they are
//!   called, from the descriptor of the call: one coordinate is an object
//!   (a field), two an array and an index (an element, with the checks of
//!   an array).
//!
//! The rest of `Unsafe` (the memory outside the heap, `park`, the classes
//! it defines) is cut, and so is the rest of `java.lang.invoke`.

use crate::descriptor::{self, JType};
use crate::emit::{Fb, V};
use ryvex_ir::Type::{self, F32, F64, I8, I16, I32, I64, Ptr};

/// What an access does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Get,
    Put,
    /// `compareAndSet`, `weakCompareAndSet`: whether the value was the
    /// expected one, and then replaced.
    CompareAndSet,
    /// `compareAndExchange`: the value that was there.
    CompareAndExchange,
    GetAndAdd,
    GetAndSet,
    GetAndOr,
    GetAndAnd,
    GetAndXor,
}

impl Op {
    /// The values an access takes after the place it reads or writes.
    pub fn values(self) -> usize {
        match self {
            Op::Get => 0,
            Op::CompareAndSet | Op::CompareAndExchange => 2,
            _ => 1,
        }
    }
}

/// The orders of memory an access may name, which are all the same here.
const MODES: [&str; 6] = ["", "Volatile", "Acquire", "Release", "Opaque", "Plain"];

/// The operation the name of a method begins with, and the rest of the
/// name; `store` is the word for a store (`put` for `Unsafe`, `set` for
/// `VarHandle`).
fn op<'n>(name: &'n str, store: &str) -> Option<(Op, &'n str)> {
    let ops = [
        ("getAndBitwiseOr", Op::GetAndOr),
        ("getAndBitwiseAnd", Op::GetAndAnd),
        ("getAndBitwiseXor", Op::GetAndXor),
        ("getAndAdd", Op::GetAndAdd),
        ("getAndSet", Op::GetAndSet),
        ("compareAndSet", Op::CompareAndSet),
        ("weakCompareAndSet", Op::CompareAndSet),
        ("compareAndExchange", Op::CompareAndExchange),
        ("get", Op::Get),
        (store, Op::Put),
    ];
    ops.into_iter().find_map(|(prefix, op)| name.strip_prefix(prefix).map(|rest| (op, rest)))
}

/// The access a method of `Unsafe` does on an object and an offset, and
/// the type it reads or writes: `getIntVolatile(Object, long)` and the
/// like. Not the forms that take an address only.
pub(crate) fn unsafe_access(name: &str, desc: &str) -> Option<(Op, JType)> {
    const TYPES: [(&str, JType); 8] = [
        ("Int", JType::Int),
        ("Long", JType::Long),
        ("Boolean", JType::Boolean),
        ("Byte", JType::Byte),
        ("Short", JType::Short),
        ("Char", JType::Char),
        ("Float", JType::Float),
        ("Double", JType::Double),
    ];
    let (op, rest) = op(name, "put")?;
    let (ty, mode) = match rest.strip_prefix("Reference") {
        Some(mode) => (JType::Ref("java/lang/Object".into()), mode),
        None => TYPES.into_iter().find_map(|(word, ty)| rest.strip_prefix(word).map(|mode| (ty, mode)))?,
    };
    let (params, _) = descriptor::method_type(desc)?;
    let fits = MODES.contains(&mode)
        && desc.starts_with("(Ljava/lang/Object;J")
        && params.len() == 2 + op.values()
        && params[2..].iter().all(|p| p.stack() == ty.stack());
    fits.then_some((op, ty))
}

/// The access an access mode of a `VarHandle` does (`getAcquire`,
/// `compareAndSet`...).
pub(crate) fn handle_access(name: &str) -> Option<Op> {
    let (op, mode) = op(name, "set")?;
    MODES.contains(&mode).then_some(op)
}

/// The type of the value an access reads or writes, from the
/// descriptor of the call: its result for `get`, the last parameter for
/// the others.
pub(crate) fn value_type(op: Op, params: &[JType], ret: &JType) -> Option<JType> {
    match op {
        Op::Get => Some(ret.clone()).filter(|t| *t != JType::Void),
        _ => params.last().cloned(),
    }
}

/// Does the access `op` to a value of type `ty` at `at`, with `values`
/// (the expected value first for a comparison); gives what it reads,
/// none for a store.
pub(crate) fn access<'a>(f: &'a Fb<'a>, op: Op, ty: &JType, at: V<'a>, values: &[V<'a>]) -> Option<V<'a>> {
    let storage = ty.storage();
    // The bits in memory: floats are compared and exchanged as integers,
    // as `Unsafe` does (`floatToRawIntBits`).
    let bits = match storage {
        F32 => I32,
        F64 => I64,
        t => t,
    };
    let to_bits = |v: V<'a>| if storage.is_float() { v.bitcast(bits) } else { v.trunc(storage) };
    let from_bits = |v: V<'a>| -> V<'a> { if storage.is_float() { v.bitcast(storage) } else { widen(v, ty) } };
    if f.w.threads {
        // The operation is made whatever it is; a store has no value.
        let value = atomic(f, op, bits, at, values, to_bits, from_bits);
        return (op != Op::Put).then_some(value);
    }
    if op == Op::Put {
        at.store(0, to_bits(values[0]));
        return None;
    }
    let old = at.load(bits, 0);
    if op == Op::Get {
        return Some(from_bits(old));
    }
    let store = |v: V<'a>| at.store(0, v);
    Some(match op {
        Op::CompareAndSet | Op::CompareAndExchange => {
            let same = old.eq(to_bits(values[0]));
            f.if_(same, || store(to_bits(values[1])));
            if op == Op::CompareAndSet { same.zext(I32) } else { from_bits(old) }
        }
        Op::GetAndSet => {
            store(to_bits(values[0]));
            from_bits(old)
        }
        Op::GetAndAdd if storage.is_float() => {
            store(to_bits(from_bits(old).fadd(values[0])));
            from_bits(old)
        }
        Op::GetAndAdd => {
            store(old + to_bits(values[0]));
            from_bits(old)
        }
        Op::GetAndOr | Op::GetAndAnd | Op::GetAndXor => {
            let x = to_bits(values[0]);
            store(match op {
                Op::GetAndOr => old | x,
                Op::GetAndAnd => old & x,
                _ => old ^ x,
            });
            from_bits(old)
        }
        Op::Get | Op::Put => unreachable!("done above"),
    })
}

/// [`access`] with threads: the operations of `ryvex_codegen::threads`;
/// those it has not (the bitwise ones, the sum of floats) are loops of
/// compare and swap. Gives what it reads (anything for a store).
fn atomic<'a>(
    f: &'a Fb<'a>,
    op: Op,
    bits: Type,
    at: V<'a>,
    values: &[V<'a>],
    to_bits: impl Fn(V<'a>) -> V<'a>,
    from_bits: impl Fn(V<'a>) -> V<'a>,
) -> V<'a> {
    use crate::threads::{cas, load, rmw, store};
    let size = match bits {
        I8 => 1,
        I16 => 2,
        I32 => 4,
        _ => 8,
    };
    // An `i64` of the helpers to the bits of the value, and back.
    let narrow = |v: V<'a>| if bits == Ptr { v.bitcast(Ptr) } else { v.trunc(bits) };
    let wide = |v: V<'a>| if bits == Ptr { v.bitcast(I64) } else { v.zext(I64) };
    match op {
        Op::Get => from_bits(narrow(load(f, size, at))),
        Op::Put => {
            store(f, size, at, wide(to_bits(values[0])));
            f.null()
        }
        Op::CompareAndSet | Op::CompareAndExchange => {
            let expected = wide(to_bits(values[0]));
            let old = cas(f, size, at, expected, wide(to_bits(values[1])));
            let old = wide(narrow(old));
            if op == Op::CompareAndSet { old.eq(expected).zext(I32) } else { from_bits(narrow(old)) }
        }
        Op::GetAndSet => from_bits(narrow(rmw(f, "swap", size, at, wide(to_bits(values[0]))))),
        Op::GetAndAdd if !bits_are_float(values[0]) => {
            from_bits(narrow(rmw(f, "add", size, at, wide(to_bits(values[0])))))
        }
        _ => {
            let old = f.var(bits);
            f.loop_(|| {
                let seen = narrow(load(f, size, at));
                old.set(seen);
                let x = to_bits(values[0]);
                let new = match op {
                    Op::GetAndOr => seen | x,
                    Op::GetAndAnd => seen & x,
                    Op::GetAndXor => seen ^ x,
                    _ => to_bits(from_bits(seen).fadd(values[0])),
                };
                let was = narrow(cas(f, size, at, wide(seen), wide(new)));
                f.if_(was.eq(seen), || f.break_());
            });
            from_bits(old.get())
        }
    }
}

fn bits_are_float(v: V<'_>) -> bool {
    v.ty().is_float()
}

/// A value read from memory as the operand stack has it.
fn widen<'a>(v: V<'a>, ty: &JType) -> V<'a> {
    match v.ty() {
        I8 | I16 if ty.unsigned() => v.zext(I32),
        I8 | I16 => v.sext(I32),
        _ => v,
    }
}

/// The body of a method of `Unsafe` that [`unsafe_access`] knows: the
/// object and the offset are its first parameters after the receiver.
pub(crate) fn unsafe_body(f: &Fb) {
    let (name, desc) = f.method.clone();
    let Some((op, ty)) = unsafe_access(&name, &desc) else { unreachable!("only for the accesses unsafe_access knows") };
    let at = f.param(1).offset(f.param(2));
    let values: Vec<V> = (0..op.values()).map(|i| f.param(3 + i)).collect();
    match access(f, op, &ty, at, &values) {
        Some(v) => f.ret(v),
        None => f.ret_void(),
    }
}

/// The size of the elements of the arrays of `class`, `0` for a class
/// that is no array.
pub(crate) fn element_size(class: &str) -> i64 {
    match descriptor::element(class).map(|e| e.storage()) {
        Some(I8) => 1,
        Some(I16) => 2,
        Some(I32 | F32) => 4,
        Some(Type::I64 | F64 | Ptr) => 8,
        _ => 0,
    }
}
