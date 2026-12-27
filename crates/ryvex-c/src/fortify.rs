//! What `_FORTIFY_SOURCE` needs once the module is optimized, as clang
//! and LLVM do it.
//!
//! The size of an object that the parser could not compute from the
//! source (`__builtin_object_size` and `__builtin_dynamic_object_size`,
//! [`crate::parse`]) is a call of [`OBJECT_SIZE`], with the pointer and
//! the type (0 to 2, plus 4 for the dynamic one). Once the optimizer has
//! seen through the variables and inlined what it inlines, [`resolve`]
//! follows the pointer to the object it points into, as `llvm.objectsize`
//! does: a variable of the frame, a variable of the module, memory of
//! `alloca`, or of `malloc`, `calloc`, `realloc`, `reallocarray`,
//! `aligned_alloc`, `memalign` and `valloc` given a constant size, at a
//! constant offset, and for `select` and `phi` the largest of those it can
//! be (the smallest for type 2). The dynamic size also takes a variable
//! offset into the object and a variable size of `malloc` and `alloca`,
//! computed where the call was. What it cannot follow has the size of
//! "unknown": -1, and 0 for type 2. Without optimization the code is as the
//! parser made it, and only what it holds directly is found.
//!
//! `__builtin_constant_p` of what the parser cannot tell is a call of
//! [`CONSTANT_P`], 1 once the sizes are known if its argument is then a
//! constant (the headers call a function without the check when the
//! length is known to fit), 0 without optimization, as clang has it.
//!
//! [`resolve`] then makes the calls of the checking functions of the C
//! library a call of the function without the check where the check
//! cannot fail, as LLVM's simplifier of library calls does from `-O1` on
//! when the builtins are allowed: the size of the object is unknown, or at
//! least the length copied (or the length of a constant string with its
//! terminator); the `printf` family only with a flag of 0.

use ryvex_ir::{BinOp, CastOp, DataLayout, Function, ICond, Inst, Module, Type, Value, Wrap};
use ryvex_opt::Level;
use std::collections::HashMap;

/// The function whose calls the parser leaves for the size of an object.
pub const OBJECT_SIZE: &str = "__ryvex_object_size";

/// The function whose calls the parser leaves for `__builtin_constant_p`
/// of what it cannot tell: 1 if its argument is a constant once the
/// module is optimized and the sizes of objects known, as LLVM's
/// `llvm.is.constant`; 0 without optimization.
pub const CONSTANT_P: &str = "__ryvex_constant_p";

/// What the symbols of the calls of the functions with the attribute `error`
/// start with.
const REFUSED: &str = "__ryvex_refused.";

/// The symbol of the call `n` of a function with the attribute `error`
/// ([`crate::ast::Unit::refused`]).
pub fn refused(n: usize) -> String {
    format!("{REFUSED}{n}")
}

/// The calls of functions with the attribute `error` that are left in an
/// optimized module, by their number, in order. Without optimization, those
/// that no path of the program reaches (`if (0)`) are first taken out of the
/// functions that have one, as GCC and clang leave them out.
pub fn left(m: &mut Module, level: Level) -> Vec<usize> {
    let calls = |f: &Function| -> Vec<usize> {
        let of = |&v: &Value| match f.inst(v) {
            Inst::Call(s, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) => {
                s.strip_prefix(REFUSED)?.parse().ok()
            }
            _ => None,
        };
        f.blocks.iter().flat_map(|b| &b.insts).filter_map(of).collect()
    };
    if level == Level::O0 {
        for f in m.functions.iter_mut().filter(|f| !calls(f).is_empty()) {
            ryvex_opt::fold::run(f);
            ryvex_opt::simplify_cfg::run(f);
        }
    }
    let mut out: Vec<usize> = m.functions.iter().flat_map(calls).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The size of an object: known, or a value of the function.
#[derive(Clone, Copy, Debug)]
enum Size {
    Known(u64),
    Value(Value),
}

/// The object a pointer points into: its size, and the offset of the
/// pointer in it, a constant plus values (each added or subtracted).
#[derive(Clone, Debug)]
struct Within {
    size: Size,
    offset: i64,
    values: Vec<(Value, bool)>,
}

struct Tracer<'a> {
    data: &'a HashMap<String, u64>,
    pointer_bits: u32,
    /// The smallest of the objects a pointer may point into (type 2), else
    /// the largest.
    min: bool,
    /// The sizes and offsets may be values of the function.
    dynamic: bool,
}

/// The bits of a type of integer or address.
fn bits(t: Type, pointer_bits: u32) -> u32 {
    if t == Type::Ptr { pointer_bits } else { t.bits() }
}

fn mask(width: u32) -> u64 {
    if width >= 64 { u64::MAX } else { (1u64 << width) - 1 }
}

/// The value of a constant integer, sign-extended from its width.
fn constant(f: &Function, v: Value, pointer_bits: u32) -> Option<i64> {
    match f.inst(v) {
        Inst::Iconst(k) => {
            let w = bits(f.ty(v)?, pointer_bits);
            Some(if w >= 64 { *k as i64 } else { ((*k << (64 - w)) as i64) >> (64 - w) })
        }
        Inst::Copy(x) | Inst::Cast(CastOp::Sext | CastOp::Bitcast, x) => constant(f, *x, pointer_bits),
        Inst::Cast(CastOp::Zext, x) => {
            let k = constant(f, *x, pointer_bits)? as u64;
            Some((k & mask(bits(f.ty(*x)?, pointer_bits))) as i64)
        }
        _ => None,
    }
}

impl Tracer<'_> {
    fn unsigned(&self, f: &Function, v: Value) -> Option<u64> {
        let k = constant(f, v, self.pointer_bits)? as u64;
        Some(k & mask(bits(f.ty(v)?, self.pointer_bits)))
    }

    /// A size an allocation gives: a constant, or a value when dynamic.
    fn size_of(&self, f: &Function, v: Value) -> Option<Size> {
        match self.unsigned(f, v) {
            Some(k) => Some(Size::Known(k)),
            None if self.dynamic => Some(Size::Value(v)),
            None => None,
        }
    }

    fn trace(&self, f: &Function, v: Value, depth: u32) -> Option<Within> {
        if depth > 40 {
            return None;
        }
        let known = |size| Some(Within { size: Size::Known(size), offset: 0, values: vec![] });
        match f.inst(v) {
            Inst::Slot { size, .. } => known(u64::from(*size)),
            Inst::Alloca(n, _) => Some(Within { size: self.size_of(f, *n)?, offset: 0, values: vec![] }),
            Inst::Addr(sym) => known(*self.data.get(sym)?),
            Inst::Call(name, args, false) => {
                let size = match (name.as_str(), args.as_slice()) {
                    ("malloc" | "valloc", [n]) => self.size_of(f, *n)?,
                    ("realloc" | "aligned_alloc" | "memalign", [_, n]) => self.size_of(f, *n)?,
                    ("calloc", [a, b]) | ("reallocarray", [_, a, b]) => {
                        Size::Known(self.unsigned(f, *a)?.checked_mul(self.unsigned(f, *b)?)?)
                    }
                    _ => return None,
                };
                Some(Within { size, offset: 0, values: vec![] })
            }
            Inst::Copy(x) | Inst::Cast(CastOp::Bitcast, x) => self.trace(f, *x, depth + 1),
            Inst::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) => {
                let (base, other) = match self.trace(f, *a, depth + 1) {
                    Some(w) => (w, *b),
                    None if *op == BinOp::Add => (self.trace(f, *b, depth + 1)?, *a),
                    None => return None,
                };
                let mut w = base;
                let sub = *op == BinOp::Sub;
                match constant(f, other, self.pointer_bits) {
                    Some(k) => w.offset = if sub { w.offset.checked_sub(k)? } else { w.offset.checked_add(k)? },
                    None if self.dynamic => w.values.push((other, sub)),
                    None => return None,
                }
                Some(w)
            }
            Inst::Select(_, a, b) => self.either(f, &[*a, *b], depth),
            Inst::Phi(incoming) => {
                let values: Vec<Value> = incoming.iter().map(|(_, x)| *x).filter(|x| *x != v).collect();
                self.either(f, &values, depth)
            }
            _ => None,
        }
    }

    /// The object behind any of the values: what is left of the largest
    /// (the smallest for type 2), when all are known.
    fn either(&self, f: &Function, values: &[Value], depth: u32) -> Option<Within> {
        let mut out: Option<u64> = None;
        for &x in values {
            let w = self.trace(f, x, depth + 1)?;
            let left = left_static(&w)?;
            out = Some(match out {
                None => left,
                Some(o) if self.min => o.min(left),
                Some(o) => o.max(left),
            });
        }
        Some(Within { size: Size::Known(out?), offset: 0, values: vec![] })
    }
}

/// The bytes left after the pointer, when they are constant.
fn left_static(w: &Within) -> Option<u64> {
    match w.size {
        Size::Known(size) if w.values.is_empty() => {
            Some(if w.offset < 0 { 0 } else { size.saturating_sub(w.offset as u64) })
        }
        _ => None,
    }
}

/// The calls of the checking functions that become calls of the function
/// without the check: the function, the argument with the size of the
/// object, that with the length copied, that with a string copied, that
/// with the flag of the `printf` family.
type Fold = (&'static str, usize, Option<usize>, Option<usize>, Option<usize>);

fn fold_of(name: &str) -> Option<Fold> {
    Some(match name {
        "__memcpy_chk" => ("memcpy", 3, Some(2), None, None),
        "__mempcpy_chk" => ("mempcpy", 3, Some(2), None, None),
        "__memmove_chk" => ("memmove", 3, Some(2), None, None),
        "__memset_chk" => ("memset", 3, Some(2), None, None),
        "__memccpy_chk" => ("memccpy", 4, Some(3), None, None),
        "__strcpy_chk" => ("strcpy", 2, None, Some(1), None),
        "__stpcpy_chk" => ("stpcpy", 2, None, Some(1), None),
        "__strncpy_chk" => ("strncpy", 3, Some(2), None, None),
        "__stpncpy_chk" => ("stpncpy", 3, Some(2), None, None),
        "__strcat_chk" => ("strcat", 2, None, None, None),
        "__strncat_chk" => ("strncat", 3, None, None, None),
        "__strlcpy_chk" => ("strlcpy", 3, None, None, None),
        "__strlcat_chk" => ("strlcat", 3, None, None, None),
        "__strlen_chk" => ("strlen", 1, None, Some(0), None),
        "__snprintf_chk" => ("snprintf", 3, Some(1), None, Some(2)),
        "__vsnprintf_chk" => ("vsnprintf", 3, Some(1), None, Some(2)),
        "__sprintf_chk" => ("sprintf", 2, None, None, Some(1)),
        "__vsprintf_chk" => ("vsprintf", 2, None, None, Some(1)),
        _ => return None,
    })
}

/// The length of the constant string a pointer points to, its terminator
/// included.
fn string_length(f: &Function, v: Value, strings: &HashMap<String, Vec<u8>>, pointer_bits: u32) -> Option<u64> {
    let (sym, offset) = match f.inst(v) {
        Inst::Addr(sym) => (sym, 0),
        Inst::Copy(x) | Inst::Cast(CastOp::Bitcast, x) => return string_length(f, *x, strings, pointer_bits),
        Inst::Bin(BinOp::Add, a, b, _) => match (f.inst(*a), constant(f, *b, pointer_bits)) {
            (Inst::Addr(sym), Some(k)) if k >= 0 => (sym, k as usize),
            _ => return None,
        },
        _ => return None,
    };
    let bytes = strings.get(sym)?.get(offset..)?;
    Some(bytes.iter().position(|&b| b == 0)? as u64 + 1)
}

/// Gives every call of [`OBJECT_SIZE`] its value, then makes the checks
/// that cannot fail calls of the functions without them (from `-O1` on,
/// with `builtins`). The functions that changed are optimized again. The
/// table of the functions with variable arguments the module calls
/// (`variadic`, see [`crate::Compiled::variadic`]) gets the functions
/// without the check.
pub fn resolve(m: &mut Module, variadic: &mut Vec<(String, usize)>, level: Level, layout: DataLayout, builtins: bool) {
    let data: HashMap<String, u64> = m.data.iter().map(|d| (d.name.clone(), d.size())).collect();
    let strings: HashMap<String, Vec<u8>> = m
        .data
        .iter()
        .filter(|d| !d.writable && d.relocs.is_empty())
        .map(|d| (d.name.clone(), d.bytes.clone()))
        .collect();
    let pointer_bits = layout.pointer_bits();
    for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty()) {
        if object_sizes(f, &data, pointer_bits) {
            ryvex_opt::optimize_function_for(f, level, layout);
        }
        if constants(f) {
            ryvex_opt::optimize_function_for(f, level, layout);
        }
        if level != Level::O0 && builtins && unchecked(f, &strings, pointer_bits, variadic) {
            ryvex_opt::optimize_function_for(f, level, layout);
        }
    }
}

/// The calls of [`CONSTANT_P`] become 1 or 0. C does not evaluate their
/// argument: what computed it alone, a read or a division that would stop
/// the program too, is removed.
fn constants(f: &mut Function) -> bool {
    let mut unused = vec![];
    for b in 0..f.blocks.len() {
        for i in 0..f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[i];
            if let Inst::Call(name, args, _) = f.inst(v)
                && name == CONSTANT_P
            {
                let known = args.first().is_some_and(|&a| matches!(f.inst(a), Inst::Iconst(_) | Inst::Fconst(_)));
                unused.extend(args.iter().copied());
                *f.inst_mut(v) = Inst::Iconst(known as u64);
            }
        }
    }
    if unused.is_empty() {
        return false;
    }
    let mut uses = vec![0usize; f.insts.len()];
    for block in &f.blocks {
        for &v in &block.insts {
            f.inst(v).for_each_arg(|a| uses[a.index()] += 1);
        }
        if let Some(a) = block.term.arg() {
            uses[a.index()] += 1;
        }
    }
    let mut removed = vec![false; f.insts.len()];
    while let Some(v) = unused.pop() {
        let inst = f.inst(v);
        if uses[v.index()] > 0 || removed[v.index()] || inst.has_side_effects() || matches!(inst, Inst::Param(_)) {
            continue;
        }
        removed[v.index()] = true;
        inst.for_each_arg(|a| {
            uses[a.index()] -= 1;
            unused.push(a);
        });
    }
    for block in &mut f.blocks {
        block.insts.retain(|v| !removed[v.index()]);
    }
    true
}

fn object_sizes(f: &mut Function, data: &HashMap<String, u64>, pointer_bits: u32) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        if !f.blocks[b].insts.iter().any(|&v| matches!(f.inst(v), Inst::Call(n, ..) if n == OBJECT_SIZE)) {
            continue;
        }
        let insts = std::mem::take(&mut f.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if let Inst::Call(name, args, _) = f.inst(v)
                && name == OBJECT_SIZE
                && let [p, kind] = args[..]
            {
                let kind = constant(f, kind, pointer_bits).unwrap_or(0);
                let tracer = Tracer { data, pointer_bits, min: kind & 2 != 0, dynamic: kind & 4 != 0 };
                let ty = f.value_type(v);
                let width = bits(ty, pointer_bits);
                let unknown = if tracer.min { 0 } else { mask(width) };
                let inst = match tracer.trace(f, p, 0) {
                    Some(w) => match left_static(&w) {
                        Some(left) => Inst::Iconst(left & mask(width)),
                        None => match dynamic_left(f, &w, ty, &mut out) {
                            Some(left) => Inst::Copy(left),
                            None => Inst::Iconst(unknown),
                        },
                    },
                    None => Inst::Iconst(unknown),
                };
                *f.inst_mut(v) = inst;
                changed = true;
            }
            out.push(v);
        }
        f.blocks[b].insts = out;
    }
    changed
}

/// The bytes left after a pointer at a variable offset, or in an object of
/// a variable size, computed before the call: `size - offset`, or 0 past
/// the end. `None` where the values are not of the type of the size.
fn dynamic_left(f: &mut Function, w: &Within, ty: Type, out: &mut Vec<Value>) -> Option<Value> {
    // An offset of another type is an `i32` sign-extended to an `i64` or
    // to an address (on the targets of 32-bit addresses).
    let mut values = vec![];
    for &(x, sub) in &w.values {
        let x = match f.inst(x) {
            _ if f.ty(x) == Some(ty) => x,
            Inst::Cast(CastOp::Sext, y) if f.ty(*y) == Some(ty) => *y,
            _ => return None,
        };
        values.push((x, sub));
    }
    let push = |f: &mut Function, inst: Inst, out: &mut Vec<Value>| {
        let t = if matches!(inst, Inst::Icmp(..)) { Type::I8 } else { ty };
        let v = f.add_inst(inst, Some(t));
        out.push(v);
        v
    };
    let size = match w.size {
        Size::Known(k) => push(f, Inst::Iconst(k & mask(ty.bits())), out),
        Size::Value(x) if f.ty(x) == Some(ty) => x,
        Size::Value(_) => return None,
    };
    let mut offset = push(f, Inst::Iconst(w.offset as u64 & mask(ty.bits())), out);
    for (x, sub) in values {
        offset = push(f, Inst::Bin(if sub { BinOp::Sub } else { BinOp::Add }, offset, x, Wrap::NONE), out);
    }
    let past = push(f, Inst::Icmp(ICond::Ugt, offset, size), out);
    let left = push(f, Inst::Bin(BinOp::Sub, size, offset, Wrap::NONE), out);
    let zero = push(f, Inst::Iconst(0), out);
    Some(push(f, Inst::Select(past, zero, left), out))
}

fn unchecked(
    f: &mut Function,
    strings: &HashMap<String, Vec<u8>>,
    pointer_bits: u32,
    variadic: &mut Vec<(String, usize)>,
) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        for i in 0..f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[i];
            let Inst::Call(name, args, false) = f.inst(v) else { continue };
            let Some((plain, size_at, len_at, str_at, flag_at)) = fold_of(name) else { continue };
            let Some(&objsize) = args.get(size_at) else { continue };
            if let Some(flag) = flag_at
                && args.get(flag).and_then(|&x| constant(f, x, pointer_bits)) != Some(0)
            {
                continue;
            }
            let Some(width) = f.ty(objsize).map(|t| bits(t, pointer_bits)) else { continue };
            let Some(size) = constant(f, objsize, pointer_bits).map(|k| k as u64 & mask(width)) else { continue };
            let fits = size == mask(width)
                || match (len_at, str_at) {
                    (Some(l), _) => args
                        .get(l)
                        .and_then(|&x| constant(f, x, pointer_bits))
                        .is_some_and(|n| size >= n as u64 & mask(width)),
                    (None, Some(s)) => {
                        args.get(s).and_then(|&x| string_length(f, x, strings, pointer_bits)).is_some_and(|n| size >= n)
                    }
                    (None, None) => false,
                };
            if !fits {
                continue;
            }
            let old = name.clone();
            let kept: Vec<Value> = args
                .iter()
                .enumerate()
                .filter(|(k, _)| *k != size_at && Some(*k) != flag_at)
                .map(|(_, x)| *x)
                .collect();
            // The named arguments of `snprintf` and `sprintf` are those of
            // their checking functions but the flag and the size.
            if let Some(i) = variadic.iter().position(|(n, _)| *n == old)
                && !variadic.iter().any(|(n, _)| n == plain)
            {
                let named = variadic[i].1.saturating_sub(2);
                variadic.push((plain.to_string(), named));
                variadic.sort();
            }
            *f.inst_mut(v) = Inst::Call(plain.to_string(), kept, false);
            changed = true;
        }
    }
    changed
}
