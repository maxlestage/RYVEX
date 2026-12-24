//! The lowering of a signature by clang, compared with that of ryvex-c,
//! without running anything: what clang's LLVM IR says each parameter of
//! the callee becomes (registers of each kind, the address of a copy, a
//! copy on the stack) against the classes of `ryvex_c::abi`.
//!
//! clang writes the C convention of the target in the types of the IR of a
//! function: a structure in two registers is two parameters, one passed
//! on the stack is a pointer marked `byval`, one passed by reference a bare
//! pointer, a result in memory a first pointer marked `sret`. Its
//! parameters keep their names (`-fno-discard-value-names`), which tells
//! which C parameter each belongs to.

use super::explain::Signature;
use ryvex_c::abi::{self, Class, Conv, Pass};
use ryvex_c::types::{Type, Types};
use ryvex_ir::Type as T;
use std::collections::HashMap;

/// The kind of a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Int,
    Float,
}

/// What a parameter or the result becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    Nothing,
    /// In registers (or the stack words that stand for them), one value of
    /// each kind after the other.
    Values(Vec<Kind>),
    /// The address of a copy.
    Reference,
    /// A copy on the stack.
    StackCopy,
    /// A result written through the address the caller gives.
    Memory,
    /// A result in st0, the top of the stack of x87.
    St0,
}

impl std::fmt::Display for Shape {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Shape::Nothing => write!(f, "nothing"),
            Shape::Values(kinds) => {
                let names: Vec<&str> =
                    kinds.iter().map(|k| if *k == Kind::Int { "integer" } else { "float" }).collect();
                write!(f, "{} value{} ({})", kinds.len(), if kinds.len() == 1 { "" } else { "s" }, names.join(", "))
            }
            Shape::Reference => write!(f, "the address of a copy"),
            Shape::StackCopy => write!(f, "a copy on the stack"),
            Shape::Memory => write!(f, "in memory (sret)"),
            Shape::St0 => write!(f, "in st0"),
        }
    }
}

/// A type of the LLVM IR.
#[derive(Clone, Debug, PartialEq)]
enum LType {
    Void,
    Int(u32),
    Float(u32),
    Ptr,
    Vector(u64, Box<LType>),
    Array(u64, Box<LType>),
    Struct(Vec<LType>, bool),
    Named(String),
}

/// Reads a type at the start of `s`, and moves past it.
fn parse_type(s: &mut &str) -> Option<LType> {
    *s = s.trim_start();
    let word_end =
        s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '%')).unwrap_or(s.len());
    let word = &s[..word_end];
    let t = if let Some(rest) = s.strip_prefix("<{") {
        *s = rest;
        let fields = parse_list(s, "}>")?;
        LType::Struct(fields, true)
    } else if let Some(rest) = s.strip_prefix('{') {
        *s = rest;
        LType::Struct(parse_list(s, "}")?, false)
    } else if let Some(rest) = s.strip_prefix('[').or_else(|| s.strip_prefix('<')) {
        let vector = s.starts_with('<');
        *s = rest.trim_start();
        let n_end = s.find(|c: char| !c.is_ascii_digit())?;
        let n: u64 = s[..n_end].parse().ok()?;
        *s = s[n_end..].trim_start().strip_prefix('x')?;
        let e = parse_type(s)?;
        *s = s.trim_start().strip_prefix(if vector { '>' } else { ']' })?;
        if vector { LType::Vector(n, Box::new(e)) } else { LType::Array(n, Box::new(e)) }
    } else {
        let t = match word {
            "void" => LType::Void,
            "ptr" => LType::Ptr,
            "half" | "bfloat" => LType::Float(2),
            "float" => LType::Float(4),
            "double" => LType::Float(8),
            "x86_fp80" => LType::Float(10),
            "fp128" | "ppc_fp128" => LType::Float(16),
            w if w.starts_with('%') => LType::Named(w[1..].to_string()),
            w if w.starts_with('i') && w.len() > 1 && w[1..].chars().all(|c| c.is_ascii_digit()) => {
                LType::Int(w[1..].parse().ok()?)
            }
            _ => return None,
        };
        *s = &s[word_end..];
        t
    };
    Some(t)
}

fn parse_list(s: &mut &str, end: &str) -> Option<Vec<LType>> {
    let mut out = vec![];
    loop {
        *s = s.trim_start();
        if let Some(rest) = s.strip_prefix(end) {
            *s = rest;
            return Some(out);
        }
        out.push(parse_type(s)?);
        *s = s.trim_start();
        if let Some(rest) = s.strip_prefix(',') {
            *s = rest;
        }
    }
}

/// The named types of a module of the IR: `%struct.pair = type { ... }`.
fn named_types(ir: &str) -> HashMap<String, LType> {
    let mut out = HashMap::new();
    for line in ir.lines() {
        if let Some((name, rest)) = line.split_once(" = type ")
            && let Some(name) = name.strip_prefix('%')
        {
            let mut s = rest;
            if let Some(t) = parse_type(&mut s) {
                out.insert(name.to_string(), t);
            }
        }
    }
    out
}

/// Size and alignment, as the IR lays a type out in memory.
fn layout(t: &LType, named: &HashMap<String, LType>) -> (u64, u64) {
    match t {
        LType::Void => (0, 1),
        LType::Int(bits) => {
            let bytes = u64::from(bits.div_ceil(8)).next_power_of_two();
            (bytes, bytes.min(8))
        }
        LType::Float(n) => (u64::from(*n), u64::from(*n).min(8)),
        LType::Ptr => (8, 8),
        LType::Vector(n, e) => {
            let size = n * layout(e, named).0;
            (size, size.next_power_of_two().min(16))
        }
        LType::Array(n, e) => {
            let (size, align) = layout(e, named);
            (n * size.next_multiple_of(align), align)
        }
        LType::Struct(fields, packed) => {
            let (mut size, mut align) = (0u64, 1u64);
            for f in fields {
                let (s, a) = layout(f, named);
                let a = if *packed { 1 } else { a };
                size = size.next_multiple_of(a) + s;
                align = align.max(a);
            }
            (size.next_multiple_of(align), align)
        }
        LType::Named(n) => named.get(n).map_or((0, 1), |t| layout(t, named)),
    }
}

/// The scalars of a type with their offsets and sizes: a vector counts as
/// one value, the elements of an array and the fields of a structure as one
/// each.
fn scalars(t: &LType, at: u64, named: &HashMap<String, LType>, out: &mut Vec<(Kind, u64, u64)>) {
    match t {
        LType::Void => {}
        LType::Int(_) | LType::Ptr => out.push((Kind::Int, at, layout(t, named).0)),
        LType::Float(_) => out.push((Kind::Float, at, layout(t, named).0)),
        LType::Vector(_, e) => {
            let kind = if matches!(**e, LType::Float(_)) { Kind::Float } else { Kind::Int };
            out.push((kind, at, layout(t, named).0));
        }
        LType::Array(n, e) => {
            let (size, align) = layout(e, named);
            for i in 0..*n {
                scalars(e, at + i * size.next_multiple_of(align), named, out);
            }
        }
        LType::Struct(fields, packed) => {
            let mut off = 0u64;
            for f in fields {
                let (s, a) = layout(f, named);
                off = off.next_multiple_of(if *packed { 1 } else { a });
                scalars(f, at + off, named, out);
                off += s;
            }
        }
        LType::Named(n) => {
            if let Some(t) = named.get(n) {
                scalars(t, at, named, out);
            }
        }
    }
}

/// The scalars of a C type, with their offsets and sizes (every member of
/// a union).
fn c_scalars(t: &Type, at: u64, types: &Types, out: &mut Vec<(u64, u64)>) {
    match t {
        Type::Record(id) => {
            for f in &types.record(*id).fields {
                c_scalars(&f.ty, at + f.offset, types, out);
            }
        }
        Type::Array(e, n) => {
            let size = types.size(e);
            for i in 0..n.unwrap_or(0) {
                c_scalars(e, at + i * size, types, out);
            }
        }
        t => out.push((at, types.size(t))),
    }
}

/// The values of the IR parameters that make one C argument: one each,
/// or (`by_word`, SPARC's `inreg` pieces of 32 bits) one for each
/// doubleword of the C type, a float one when the only scalars of the C
/// type in it are floats of clang's.
fn values_of(parts: &[LType], c: &Type, types: &Types, named: &HashMap<String, LType>, by_word: bool) -> Vec<Kind> {
    let mut leaves = vec![];
    let whole = LType::Struct(parts.to_vec(), false);
    scalars(&whole, 0, named, &mut leaves);
    if !by_word {
        return leaves.into_iter().map(|l| l.0).collect();
    }
    let mut members = vec![];
    c_scalars(c, 0, types, &mut members);
    let real = |(_, at, size): &(Kind, u64, u64)| members.iter().any(|(o, s)| *o < at + size && o + s > *at);
    let words = leaves.iter().map(|l| l.1 + l.2).max().unwrap_or(0).div_ceil(8);
    (0..words)
        .map(|w| {
            let inside: Vec<&(Kind, u64, u64)> =
                leaves.iter().filter(|l| l.1 < w * 8 + 8 && l.1 + l.2 > w * 8 && real(l)).collect();
            if !inside.is_empty() && inside.iter().all(|l| l.0 == Kind::Float) { Kind::Float } else { Kind::Int }
        })
        .collect()
}

/// A parameter of a function of the IR.
struct Param {
    ty: LType,
    attributes: String,
    name: String,
}

/// Splits a list at its commas, those inside brackets aside.
fn split_top(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0, vec![]);
    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out.into_iter().map(str::trim).filter(|p| !p.is_empty()).collect()
}

/// The function `name` of a module of the IR: its result type, with the
/// attributes before it, and its parameters.
fn function(ir: &str, name: &str) -> Option<(LType, String, Vec<Param>)> {
    let line = ir.lines().find(|l| l.starts_with("define ") && l.contains(&format!("@{name}(")))?;
    let (head, rest) = line.split_once(&format!("@{name}("))?;
    // The result: the first word of the head that is a type.
    let mut ret = None;
    let mut s = head.strip_prefix("define")?;
    while !s.trim().is_empty() {
        let mut probe = s;
        if let Some(t) = parse_type(&mut probe) {
            ret = Some(t);
            break;
        }
        let t = s.trim_start();
        s = t.find(' ').map_or("", |i| &t[i..]);
    }
    // The parameters end at the parenthesis that closes the list.
    let mut depth = 1;
    let end = rest.char_indices().find_map(|(i, c)| {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(i)
    })?;
    let params = split_top(&rest[..end])
        .into_iter()
        .filter(|p| *p != "...")
        .filter_map(|p| {
            let mut s = p;
            let ty = parse_type(&mut s)?;
            let name = s.split_whitespace().last().filter(|w| w.starts_with('%')).unwrap_or("").to_string();
            Some(Param { ty, attributes: s.to_string(), name })
        })
        .collect();
    Some((ret?, head.to_string(), params))
}

/// What clang made of the callee: the shape of each named parameter and
/// of the result. `None` when the IR could not be read. On i386 an
/// aggregate clang passes as its members, each a word or two of the stack,
/// is a copy on the stack as one passed `byval` is. A `long double` of 128
/// bits is one `fp128` of the IR, which the backend passes as its two
/// doublewords: in float registers on MIPS64 and SPARC64, in integer
/// registers on RISC-V 64 and LoongArch, and whole in a vector register on
/// AArch64, which ryvex-c gives as two `f64` (a homogeneous aggregate of
/// them too, an array of `fp128` in the IR); on RISC-V 32 by the address
/// of a copy, and a result through a hidden address; on s390x clang's IR
/// itself has the address of a copy, and a result in memory (`sret`). The 80 bits of x87
/// are one `x86_fp80`, which the backend puts on the stack, and returns in
/// st0. A vector the IR keeps a vector is in a vector register on x86-64
/// and AArch64 (ryvex-c gives one of 16 bytes as two `f64`, or as a vector
/// on macOS and Windows), and passed by the address of a copy on Windows on x86-64.
pub fn clang_shapes(ir: &str, sig: &Signature, types: &Types, conv: Conv) -> Option<(Vec<Shape>, Shape)> {
    let (sparc, i386) = (conv == Conv::V9, conv == Conv::I386);
    let quad = if matches!(conv, Conv::N64 | Conv::V9 | Conv::Aapcs64) { Kind::Float } else { Kind::Int };
    let named = named_types(ir);
    // AArch64: each `fp128` of an aggregate is two values of ryvex-c.
    let halves = |shape: Vec<Kind>, parts: &[LType]| {
        if conv != Conv::Aapcs64 || !types.quad {
            return shape;
        }
        let mut leaves = vec![];
        scalars(&LType::Struct(parts.to_vec(), false), 0, &named, &mut leaves);
        if leaves.len() != shape.len() {
            return shape;
        }
        leaves.iter().flat_map(|l| if l.2 == 16 && l.0 == Kind::Float { vec![quad; 2] } else { vec![l.0] }).collect()
    };
    let (ret, head, params) = function(ir, "abi_callee")?;
    let mut groups: Vec<Vec<&Param>> = vec![vec![]; sig.params.len()];
    let mut sret = false;
    // The last C parameter given a value, and the one that takes the
    // values clang leaves without a name.
    let (mut last, mut open) = (0, None);
    for p in &params {
        if p.attributes.contains("sret(") || p.name == "%agg.result" {
            sret = true;
            continue;
        }
        // %a3, %a3.coerce, %a3.coerce0... RISC-V and LoongArch leave the
        // floats of a structure they take apart without names (%0, %1):
        // they belong to the parameter after the last one named, as many
        // as its C type has scalars.
        let base = p.name.trim_start_matches('%').split('.').next().unwrap_or("");
        let i = match base.strip_prefix('a').and_then(|n| n.parse::<usize>().ok()) {
            Some(i) => {
                open = None;
                i
            }
            None if base.chars().all(|c| c.is_ascii_digit()) => {
                let full = |i: usize| {
                    let mut scalars = vec![];
                    sig.params.get(i - 1).inspect(|t| c_scalars(t, 0, types, &mut scalars));
                    groups.get(i - 1).is_none_or(|g| g.len() >= scalars.len())
                };
                let i = match open {
                    Some(i) if !full(i) => i,
                    _ => last + 1,
                };
                open = Some(i);
                i
            }
            None => return None,
        };
        last = i;
        groups.get_mut(i.checked_sub(1)?)?.push(p);
    }
    let shapes = groups
        .iter()
        .zip(&sig.params)
        .map(|(group, c)| match &group[..] {
            [] => Shape::Nothing,
            [p] if p.ty == LType::Ptr && p.attributes.contains("byval(") => Shape::StackCopy,
            _ if i386 && c.is_record() => Shape::StackCopy,
            // s390x: clang's IR has the address of a copy of a `long
            // double` too.
            [p] if p.ty == LType::Ptr && (c.is_record() || c.is_wide_int() || c.is_vector() || types.is_quad(c)) => {
                Shape::Reference
            }
            // A vector the IR keeps a vector: in a vector register, which
            // ryvex-c gives as the `f64` of each doubleword.
            [p] if c.is_vector() && in_vector_register(&p.ty, conv) => vector_values(&p.ty, &named),
            // Windows on x86-64: the backend passes a vector of the IR by
            // the address of a copy, but one of a lone element, which is
            // that element.
            [p] if c.is_vector() && conv == Conv::Win64 => match &p.ty {
                LType::Vector(1, e) => {
                    Shape::Values(vec![if matches!(**e, LType::Float(_)) { Kind::Float } else { Kind::Int }])
                }
                LType::Vector(..) => Shape::Reference,
                _ => Shape::Values(values_of(std::slice::from_ref(&p.ty), c, types, &named, false)),
            },
            // An `__int128` is one `i128` of the IR, a `_BitInt` as wide an
            // integer of its bits, which the backend passes as its two
            // doublewords.
            [p] if matches!(p.ty, LType::Int(65..=128)) => Shape::Values(vec![Kind::Int; 2]),
            // The 80 bits of x87: the backend puts them on the stack.
            [p] if p.ty == LType::Float(10) && types.x87 => Shape::StackCopy,
            // RISC-V 32: the backend passes it by the address of a copy.
            [p] if p.ty == LType::Float(16) && types.quad && conv == Conv::Ilp32d => Shape::Reference,
            [p] if p.ty == LType::Float(16) && types.quad => Shape::Values(vec![quad; 2]),
            // MIPS64: clang writes the doubleword that brings it to an even
            // place as an `i64` before it, which ryvex-c's signature has
            // among its pads.
            [pad, p]
                if p.ty == LType::Float(16)
                    && types.quad
                    && pad.ty == LType::Int(64)
                    && !pad.name.starts_with("%a") =>
            {
                Shape::Values(vec![quad; 2])
            }
            // MIPS64: the same doubleword before a vector aligned to 16.
            [pad, ps @ ..]
                if conv == Conv::N64 && c.is_vector() && pad.ty == LType::Int(64) && !pad.name.starts_with("%a") =>
            {
                let parts: Vec<LType> = ps.iter().map(|p| p.ty.clone()).collect();
                Shape::Values(values_of(&parts, c, types, &named, false))
            }
            ps => {
                let by_word = sparc && ps.iter().any(|p| p.attributes.contains("inreg"));
                let parts: Vec<LType> = ps.iter().map(|p| p.ty.clone()).collect();
                Shape::Values(halves(values_of(&parts, c, types, &named, by_word), &parts))
            }
        })
        .collect();
    let result = if sret {
        Shape::Memory
    } else if ret == LType::Void {
        Shape::Nothing
    } else if matches!(ret, LType::Int(65..=128)) {
        Shape::Values(vec![Kind::Int; 2])
    } else if conv == Conv::Win64 && sig.ret.is_int128() && ret == LType::Vector(2, Box::new(LType::Int(64))) {
        // Windows on x86-64: an `__int128` comes back whole in xmm0, a
        // vector of the IR, which ryvex-c gives as the two `f64` of its
        // doublewords.
        Shape::Values(vec![Kind::Float; 2])
    } else if sig.ret.is_vector()
        && conv == Conv::Win64
        && matches!(&ret, LType::Vector(1, e) if matches!(**e, LType::Int(_)))
    {
        // Windows on x86-64: a vector of a lone integer is that integer.
        Shape::Values(vec![Kind::Int])
    } else if sig.ret.is_vector()
        && (in_vector_register(&ret, conv) || conv == Conv::Win64 && matches!(ret, LType::Vector(..)))
    {
        vector_values(&ret, &named)
    } else if ret == LType::Float(10) && types.x87 {
        Shape::St0
    } else if ret == LType::Float(16) && types.quad && conv == Conv::Ilp32d {
        // RISC-V 32: the backend returns it through a hidden address.
        Shape::Memory
    } else if ret == LType::Float(16) && types.quad {
        Shape::Values(vec![quad; 2])
    } else {
        let by_word = sparc && head.contains("inreg");
        let parts = std::slice::from_ref(&ret);
        Shape::Values(halves(values_of(parts, &sig.ret, types, &named, by_word), parts))
    };
    Some((shapes, result))
}

/// Whether a value of the IR is a vector that the backend of the target
/// passes in a vector register: x86-64 System V and AArch64 (Windows on
/// x86-64 returns one there, and passes one by reference).
fn in_vector_register(t: &LType, conv: Conv) -> bool {
    matches!(t, LType::Vector(..)) && matches!(conv, Conv::SysV | Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64)
}

/// A vector of the IR in a vector register: one float value for each
/// doubleword (one for a smaller vector).
fn vector_values(t: &LType, named: &HashMap<String, LType>) -> Shape {
    let size = layout(t, named).0;
    Shape::Values(vec![Kind::Float; size.div_ceil(8) as usize])
}

/// A vector of the IR is two values, as [`vector_values`] counts it.
fn kinds(values: impl Iterator<Item = T>) -> Shape {
    let of = |t: T| match t {
        T::Vector(_) => vec![Kind::Float; 2],
        t if t.is_float() => vec![Kind::Float],
        _ => vec![Kind::Int],
    };
    Shape::Values(values.flat_map(of).collect())
}

fn shape_of(c: &Class) -> Shape {
    match c {
        Class::Ignore => Shape::Nothing,
        Class::Scalar(t) => kinds([*t].into_iter()),
        Class::Pieces(p) => kinds(p.iter().map(|x| x.0)),
        Class::Narrow(_) | Class::Right(_) => Shape::Values(vec![Kind::Int]),
        Class::Stack(_) => Shape::StackCopy,
        Class::Indirect => Shape::Reference,
        Class::X87 => Shape::St0,
    }
}

/// What ryvex-c makes of the named parameters and of the result of a
/// signature, in the terms clang's IR has. Where clang leaves to its
/// backend what happens when registers run out (AArch64, PowerPC, MIPS,
/// SPARC, s390x, Windows), each parameter is taken alone; where it decides
/// it in the IR (x86-64 System V, RISC-V, LoongArch), in its place in the
/// list. On i386 every aggregate is a copy on the stack, in words. `None` for a function with variable arguments of Windows on ARM64,
/// whose named parameters ryvex-c passes as integers where clang leaves
/// that to its backend.
pub fn ryvex_shapes(sig: &Signature, conv: Conv, types: &Types) -> Option<(Vec<Shape>, Shape)> {
    if sig.variadic && conv == Conv::WinArm64 {
        return None;
    }
    let named = sig.variadic.then_some(sig.params.len());
    let mapped = abi::signature(&sig.params, &sig.ret, conv, types, named, false);
    if conv == Conv::AapcsVfp {
        return Some(arm_shapes(sig, &mapped, types));
    }
    let in_place = matches!(conv, Conv::SysV | Conv::Lp64d | Conv::La64 | Conv::Ilp32d);
    // x86-64: an aggregate that finds no register of the kinds it wants
    // has its pieces on the stack one after the other, which is the copy
    // clang puts there.
    let (mut ints, mut floats) = (6 - usize::from(mapped.sret), 8);
    let params = sig
        .params
        .iter()
        .zip(&mapped.params)
        .map(|(t, c)| {
            if conv == Conv::I386 && t.is_record() && *c != Class::Ignore {
                return Shape::StackCopy;
            }
            // A word of the stack of the IR, a `half` of clang there.
            if conv == Conv::I386 && t.is_half() {
                return Shape::Values(vec![Kind::Float]);
            }
            // The 80 bits of x87 are on the stack, whatever registers are
            // left.
            if types.is_x87(t) {
                return Shape::StackCopy;
            }
            if !in_place {
                return shape_of(&abi::classify(t, conv, types, Pass::Named).0);
            }
            if conv == Conv::SysV {
                let values: Vec<T> = match c {
                    Class::Scalar(t) => vec![*t],
                    Class::Pieces(p) => p.iter().map(|x| x.0).collect(),
                    Class::Indirect => vec![T::Ptr],
                    _ => vec![],
                };
                let need_f = values.iter().filter(|t| t.is_float()).count();
                let need_i = values.len() - need_f;
                let fits = need_i <= ints && need_f <= floats;
                // A vector of 16 bytes takes one register, and stays a
                // value of the IR, which the backend puts on the stack when
                // no register is left. A smaller one without the registers
                // it wants is a copy on the stack, or, when no integer
                // register is left, the integer of its bytes.
                if t.is_vector() {
                    if abi::quad_members(t, conv, types) > 0 {
                        floats -= floats.min(1);
                        return shape_of(c);
                    }
                    if fits {
                        ints -= need_i;
                        floats -= need_f;
                        return shape_of(c);
                    }
                    return if ints == 0 { Shape::Values(vec![Kind::Int]) } else { Shape::StackCopy };
                }
                let none_left = (need_i == 0 || ints == 0) && (need_f == 0 || floats == 0);
                // An `__int128` that finds no two registers is on the
                // stack as its two doublewords, as the `i128` of clang, and
                // leaves the registers to the parameters after it.
                if t.is_int128() {
                    if fits {
                        ints -= need_i;
                    }
                    return shape_of(c);
                }
                ints -= need_i.min(ints);
                floats -= need_f.min(floats);
                if matches!(c, Class::Pieces(_)) && !fits && none_left {
                    return Shape::StackCopy;
                }
            }
            shape_of(c)
        })
        .collect();
    let result = match &mapped.ret {
        Class::Indirect => Shape::Memory,
        // i686: in xmm0, the second value of the result.
        _ if conv == Conv::I386 && sig.ret.is_half() => Shape::Values(vec![Kind::Float]),
        c => shape_of(c),
    };
    Some((params, result))
}

/// ARMv7: clang's IR keeps a float a float wherever it travels (the
/// backend of LLVM puts it on the stack, or in core registers for a function
/// with variable arguments), passes a homogeneous aggregate as its members,
/// any other aggregate as an array of `i32`, or of `i64` when it is aligned
/// to 8 (the words of ryvex-c two by two), one of more than 64 bytes `byval`
/// (a copy on the stack, whose first words LLVM puts in the core registers
/// left, as the words of ryvex-c are), and an aggregate result of at most 4
/// bytes as an integer.
fn arm_shapes(sig: &Signature, mapped: &abi::Sig, types: &Types) -> (Vec<Shape>, Shape) {
    let float_kind = |t: &Type| if t.is_float() { Kind::Float } else { Kind::Int };
    let hfa = |t: &Type| if sig.variadic { None } else { abi::arm_hfa(t, types) };
    let params = sig
        .params
        .iter()
        .zip(&mapped.params)
        .map(|(t, c)| match c {
            Class::Ignore => Shape::Nothing,
            Class::Scalar(_) => Shape::Values(vec![float_kind(t)]),
            Class::Pieces(_) => match hfa(t) {
                Some((_, n)) => Shape::Values(vec![Kind::Float; n as usize]),
                None if types.size(t) > 64 => Shape::StackCopy,
                None => {
                    let unit = if types.align(t) >= 8 { 8 } else { 4 };
                    Shape::Values(vec![Kind::Int; types.size(t).div_ceil(unit) as usize])
                }
            },
            c => shape_of(c),
        })
        .collect();
    let result = match &mapped.ret {
        Class::Indirect => Shape::Memory,
        Class::Ignore => Shape::Nothing,
        Class::Scalar(_) => Shape::Values(vec![float_kind(&sig.ret)]),
        Class::Pieces(_) => match hfa(&sig.ret) {
            Some((_, n)) => Shape::Values(vec![Kind::Float; n as usize]),
            None => Shape::Values(vec![Kind::Int]),
        },
        c => shape_of(c),
    };
    (params, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_of_the_ir() {
        let mut s = "{ <2 x float>, float } @f";
        let t = parse_type(&mut s).unwrap();
        assert_eq!(s, " @f");
        let named = HashMap::new();
        let mut out = vec![];
        scalars(&t, 0, &named, &mut out);
        assert_eq!(out, [(Kind::Float, 0, 8), (Kind::Float, 8, 4)]);
        let mut s = "[3 x i64] %a1.coerce";
        assert_eq!(parse_type(&mut s), Some(LType::Array(3, Box::new(LType::Int(64)))));
        let named = named_types("%struct.dd = type { double, double }\n");
        assert_eq!(layout(&LType::Named("struct.dd".into()), &named), (16, 8));
    }

    #[test]
    fn parameters_are_grouped_by_name() {
        let ir = "%struct.lll = type { i64, i64, i64 }\n\
                  define dso_local { double, double } @abi_callee(double %a1.coerce0, double %a1.coerce1, \
                  ptr noundef byval(%struct.lll) align 8 %a2, i8 noundef signext %a3) #0 {\n";
        let (ret, _, params) = function(ir, "abi_callee").unwrap();
        assert_eq!(ret, LType::Struct(vec![LType::Float(8), LType::Float(8)], false));
        let names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["%a1.coerce0", "%a1.coerce1", "%a2", "%a3"]);
        assert!(!params[1].attributes.contains("byval(") && params[2].attributes.contains("byval("));
    }
}
