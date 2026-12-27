//! The two C files of a check: a callee with the signature, which compares
//! every argument it receives with the values the caller passes and returns
//! a known value, and a caller, whose `main` makes the call and returns
//! which of them differ.
//!
//! The types of the signature are written again from the layout ryvex-c
//! gave them (every structure and union under a name of its own), with
//! static assertions on their sizes, alignments and offsets: both compilers
//! must lay them out as ryvex-c did, or the program does not compile.

use super::explain::Signature;
use ryvex_c::types::{IntKind, Type, Types};
use std::fmt::Write;

/// The two sides of a check.
pub struct Program {
    pub caller: String,
    pub callee: String,
}

/// What `main` returns, read back: 0 when everything arrived as sent;
/// else 1 + the number of the first argument that arrived wrong (the
/// arguments are numbered from 1, the result after them), plus 128 when
/// another one did too.
pub fn failure(status: i32, sig: &Signature) -> String {
    let count = sig.params.len() + sig.extra.len();
    let which = (status & 127) as usize - 1;
    let first = match which {
        i if i == count + 1 => "the result".to_string(),
        i if i <= sig.params.len() => format!("p{i}"),
        i => format!("...{}", i - sig.params.len()),
    };
    let more = if status & 128 != 0 { " and more" } else { "" };
    format!("{first}{more} arrived wrong")
}

/// A scalar of an argument, by the expression that reads it.
struct Leaf {
    path: String,
    ty: Type,
    /// The width of a bit-field.
    width: Option<u32>,
}

/// Writes C types and values.
struct Writer<'a> {
    types: &'a Types,
    /// `long` has 32 bits (Windows, i686, RISC-V 32): ryvex-c's 64-bit
    /// `long` is written `long long`.
    llp64: bool,
}

impl Writer<'_> {
    fn record_name(&self, id: u32) -> String {
        let kind = if self.types.record(id).union { "union" } else { "struct" };
        format!("{kind} abi_r{id}")
    }

    fn base(&self, t: &Type) -> String {
        match t {
            Type::Void => "void".into(),
            Type::Int(k, signed, _) => {
                let name = match k {
                    IntKind::Bool => return "_Bool".into(),
                    IntKind::Char => return if *signed { "signed char" } else { "unsigned char" }.into(),
                    IntKind::Short => "short",
                    IntKind::Int => "int",
                    IntKind::Long32 => "long",
                    IntKind::Long if self.llp64 => "long long",
                    IntKind::Long => "long",
                    IntKind::LongLong => "long long",
                    IntKind::Int128 => "__int128",
                    IntKind::BitInt(n) => &format!("_BitInt({n})"),
                };
                if *signed { name.into() } else { format!("unsigned {name}") }
            }
            Type::Float => "float".into(),
            Type::Half(true) => "__fp16".into(),
            Type::Half(false) => "_Float16".into(),
            // `long double` is the `double` of ryvex-c but on the targets
            // where it is the binary128 of IEEE 754.
            Type::Double(true) if self.types.quad => "long double".into(),
            Type::Double(_) => "double".into(),
            Type::Record(id) => self.record_name(*id),
            Type::Vector(e, _, _) => format!("{} __attribute__((vector_size({})))", self.base(e), self.types.size(t)),
            _ => "int".into(),
        }
    }

    /// A declaration of `inner` with type `t` (an abstract declarator when
    /// `inner` is empty).
    fn declare(&self, t: &Type, inner: &str) -> String {
        match t {
            Type::Ptr(p) => {
                let star = format!("*{inner}");
                match &**p {
                    Type::Array(..) | Type::Func(_) => self.declare(p, &format!("({star})")),
                    _ => self.declare(p, &star),
                }
            }
            Type::Array(e, n) => self.declare(e, &format!("{inner}[{}]", n.map(|n| n.to_string()).unwrap_or_default())),
            Type::Func(f) => {
                let mut params: Vec<String> = f.params.iter().map(|p| self.declare(p, "")).collect();
                if f.variadic {
                    params.push("...".into());
                } else if params.is_empty() && f.prototyped {
                    params.push("void".into());
                }
                self.declare(&f.ret, &format!("{inner}({})", params.join(", ")))
            }
            Type::Const(t) => format!("const {}", self.declare(t, inner)),
            Type::Volatile(t) => format!("volatile {}", self.declare(t, inner)),
            Type::Atomic(t) if inner.is_empty() => format!("_Atomic({})", self.declare(t, "")),
            Type::Atomic(t) => format!("_Atomic({}) {inner}", self.declare(t, "")),
            base if inner.is_empty() => self.base(base),
            base => format!("{} {inner}", self.base(base)),
        }
    }

    /// The structures and unions a type reaches, those it holds by value
    /// after their members' (`defined`), every one in `declared`.
    fn collect(&self, t: &Type, by_value: bool, declared: &mut Vec<u32>, defined: &mut Vec<u32>) {
        match t {
            Type::Ptr(p) | Type::Const(p) | Type::Volatile(p) | Type::Atomic(p) => {
                self.collect(p, false, declared, defined)
            }
            Type::Array(e, _) => self.collect(e, by_value, declared, defined),
            Type::Func(f) => {
                self.collect(&f.ret, false, declared, defined);
                for p in &f.params {
                    self.collect(p, false, declared, defined);
                }
            }
            Type::Record(id) => {
                if !declared.contains(id) {
                    declared.push(*id);
                }
                // A structure only pointed to needs no definition.
                if by_value && !defined.contains(id) {
                    for f in &self.types.record(*id).fields {
                        self.collect(&f.ty, true, declared, defined);
                    }
                    defined.push(*id);
                }
            }
            _ => {}
        }
    }

    fn field_name(j: usize, f: &ryvex_c::types::Field) -> String {
        f.name.as_deref().map_or_else(|| format!("abi_m{j}"), str::to_string)
    }

    /// The definition of a structure or union laid out as ryvex-c did, and
    /// the assertions that check it.
    fn definition(&self, id: u32) -> String {
        let r = self.types.record(id);
        let name = self.record_name(id);
        // Where the members would be with no attribute; unknown after a
        // bit-field, whose units may share bytes.
        let mut natural = Some(0u64);
        let mut packed = false;
        let mut aligned = vec![None; r.fields.len()];
        let mut max_align = 1;
        for (j, f) in r.fields.iter().enumerate() {
            let align = self.types.align(&f.ty);
            if f.bits.is_some() {
                // The type of a bit-field aligns its structure, unless packed.
                if f.bits.is_some_and(|b| b.1 > 0) {
                    max_align = max_align.max(align);
                }
                natural = None;
                continue;
            }
            max_align = max_align.max(align);
            let Some(at) = natural.map(|n| if r.union { 0 } else { n.next_multiple_of(align) }) else {
                natural = Some(f.offset + self.types.size(&f.ty));
                continue;
            };
            if f.offset < at {
                packed = true;
            } else if f.offset > at {
                // `_Alignas` on the member.
                let mut a = align;
                while f.offset.is_multiple_of(a * 2) && a * 2 <= r.align {
                    a *= 2;
                }
                aligned[j] = Some(a);
            }
            natural = Some(f.offset + self.types.size(&f.ty));
        }
        // A packed structure whose members all are where they would be
        // anyway: only its alignment says so.
        packed |= r.align < max_align;
        let mut text = String::new();
        if packed {
            let _ = writeln!(text, "#pragma pack(push, {})", r.align);
        }
        let _ = writeln!(text, "{name} {{");
        for (j, f) in r.fields.iter().enumerate() {
            let member = match f.bits {
                Some((_, width)) if f.name.is_none() => format!("{} : {width}", self.declare(&f.ty, "")),
                Some((_, width)) => format!("{} : {width}", self.declare(&f.ty, &Self::field_name(j, f))),
                None => self.declare(&f.ty, &Self::field_name(j, f)),
            };
            let attribute = aligned[j].map(|a| format!(" __attribute__((aligned({a})))")).unwrap_or_default();
            let _ = writeln!(text, "    {member}{attribute};");
        }
        let over = !packed && r.align > max_align;
        let attribute = if over { format!(" __attribute__((aligned({})))", r.align) } else { String::new() };
        let _ = writeln!(text, "}}{attribute};");
        if packed {
            let _ = writeln!(text, "#pragma pack(pop)");
        }
        let _ = writeln!(
            text,
            "_Static_assert(sizeof({name}) == {} && _Alignof({name}) == {}, \"layout\");",
            r.size, r.align
        );
        for (j, f) in r.fields.iter().enumerate() {
            if f.bits.is_none() {
                let field = Self::field_name(j, f);
                let _ =
                    writeln!(text, "_Static_assert(__builtin_offsetof({name}, {field}) == {}, \"offset\");", f.offset);
            }
        }
        text
    }

    /// The declarations of every structure and union of a signature.
    fn declarations(&self, sig: &Signature) -> String {
        let (mut declared, mut defined) = (vec![], vec![]);
        for t in sig.params.iter().chain(&sig.extra).chain([&sig.ret]) {
            self.collect(t, true, &mut declared, &mut defined);
        }
        let mut text = String::new();
        for id in &declared {
            let _ = writeln!(text, "{};", self.record_name(*id));
        }
        for id in defined {
            text += &self.definition(id);
        }
        text
    }

    /// The scalars of a value: every member of a structure, the first of a
    /// union, the elements of an array (64 at most).
    fn leaves(&self, t: &Type, path: &str, out: &mut Vec<Leaf>) {
        match t {
            Type::Record(id) => {
                let r = self.types.record(*id);
                for (j, f) in r.fields.iter().enumerate() {
                    let member = format!("{path}.{}", Self::field_name(j, f));
                    match f.bits {
                        Some(_) if f.name.is_none() => continue,
                        Some((_, width)) => out.push(Leaf { path: member, ty: f.ty.clone(), width: Some(width) }),
                        None => self.leaves(&f.ty, &member, out),
                    }
                    if r.union {
                        break;
                    }
                }
            }
            Type::Array(e, n) => {
                for i in 0..n.unwrap_or(0).min(64) {
                    self.leaves(e, &format!("{path}[{i}]"), out);
                }
            }
            // A vector: each element, by its subscript.
            Type::Vector(e, n, _) => {
                for i in 0..*n {
                    out.push(Leaf { path: format!("{path}[{i}]"), ty: (**e).clone(), width: None });
                }
            }
            Type::Int(..) | Type::Half(_) | Type::Float | Type::Double(_) | Type::Ptr(_) => {
                out.push(Leaf { path: path.to_string(), ty: t.clone(), width: None })
            }
            _ => {}
        }
    }

    /// A value for the scalar number `k` of the program, as C writes it:
    /// integers that fill their width (a negative one for some signed
    /// types, to see their extension), floats that are exact.
    fn value(&self, leaf: &Leaf, k: u64) -> String {
        let mixed = k.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1_e995_1234_5678;
        match &leaf.ty {
            Type::Int(IntKind::Bool, _, _) => "1".into(),
            // Its two halves; negative for odd numbers when signed, the
            // highest bit set when not.
            Type::Int(IntKind::Int128, signed, _) => {
                let low = mixed.rotate_left(17) ^ k;
                let high = if *signed && k.is_multiple_of(2) { mixed >> 1 } else { mixed | 1 << 63 };
                let v = format!("((unsigned __int128){high:#x}ULL << 64 | {low:#x}ULL)");
                if *signed { format!("((__int128){v})") } else { format!("({v})") }
            }
            // The low bits of the same, in the width of the type.
            t @ Type::Int(IntKind::BitInt(_), signed, _) if t.is_wide_bitint() => {
                let low = mixed.rotate_left(17) ^ k;
                let high = if *signed && k.is_multiple_of(2) { mixed >> 1 } else { mixed | 1 << 63 };
                let name = self.declare(t, "");
                format!("(({name})((unsigned __int128){high:#x}ULL << 64 | {low:#x}ULL))")
            }
            Type::Int(_, true, _) if leaf.width == Some(1) => "0".into(),
            Type::Int(_, signed, _) => {
                let bits = leaf.width.unwrap_or_else(|| self.types.size(&leaf.ty) as u32 * 8);
                let suffix = if bits > 32 { "LL" } else { "" };
                if *signed {
                    // Below the largest value; negative for odd numbers but in
                    // bit-fields, whose signedness the two compilers may see
                    // otherwise.
                    let magnitude = (mixed % ((1u64 << (bits - 1)) - 1)).max(1);
                    if k % 2 == 1 && leaf.width.is_none() {
                        format!("(-{magnitude}{suffix})")
                    } else {
                        format!("{magnitude}{suffix}")
                    }
                } else {
                    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
                    // The highest bit set, to see a zero extension.
                    let v = (mixed | 1u64 << (bits - 1)) & mask;
                    format!("{v:#x}U{suffix}")
                }
            }
            // Exact up to 1024 values.
            Type::Half(_) => format!("{:?}", ((k % 1024) as f64 + 1.0) * if k % 2 == 1 { -1.25 } else { 1.25 }),
            Type::Float => format!("{:?}f", (k as f64 + 1.0) * if k % 2 == 1 { -1.25 } else { 1.25 }),
            Type::Double(long) => {
                let suffix = if *long && self.types.quad { "L" } else { "" };
                format!("{:?}{suffix}", (k as f64 + 1.0) * if k % 2 == 1 { -2.125 } else { 2.125 })
            }
            t => format!("(({}){:#x})", self.declare(t, ""), 0x1000 + 16 * k),
        }
    }
}

/// Whether two values of `n` bytes differ, byte by byte.
const ABI_DIFFERS: &str = "\nstatic int abi_differs(const void *a, const void *b, int n) {
    const unsigned char *x = a, *y = b;
    for (int i = 0; i < n; i++)
        if (x[i] != y[i]) return 1;
    return 0;
}

";

/// The two files of a check of a signature, with the layout of `types`.
/// `llp64`: the target is Windows, where `long` has 32 bits.
pub fn program(sig: &Signature, types: &Types, llp64: bool) -> Program {
    let w = Writer { types, llp64: llp64 || types.ilp32 };
    let declarations = w.declarations(sig);
    let all: Vec<&Type> = sig.params.iter().chain(&sig.extra).collect();
    let returns = !sig.ret.is_void();
    let mut k = 0u64;
    // The values of each argument and of the result: (path, value, and its
    // type where it is compared byte by byte).
    let bytes = |t: &Type| (types.is_quad(t) && !types.x87 || t.is_half()).then(|| w.declare(t, ""));
    let mut values = |t: &Type, name: &str| -> Vec<(String, String, Option<String>)> {
        let mut leaves = vec![];
        w.leaves(t, name, &mut leaves);
        leaves
            .iter()
            .map(|l| {
                k += 1;
                (l.path.clone(), w.value(l, k), bytes(&l.ty))
            })
            .collect()
    };
    let args: Vec<Vec<(String, String, Option<String>)>> =
        all.iter().enumerate().map(|(i, t)| values(t, &format!("a{}", i + 1))).collect();
    let result = values(&sig.ret, "r");
    let any_bytes = args.iter().chain([&result]).flatten().any(|v| v.2.is_some());
    let params: Vec<String> =
        sig.params.iter().enumerate().map(|(i, t)| w.declare(t, &format!("a{}", i + 1))).collect();
    let mut list = params.clone();
    if sig.variadic {
        list.push("...".into());
    } else if list.is_empty() {
        list.push("void".into());
    }
    let head = w.declare(&sig.ret, &format!("abi_callee({})", list.join(", ")));
    // A `long double` of 128 bits and a float of 16 bits are compared byte
    // by byte: their comparisons call functions of the compiler's library,
    // which the programs of the check are not linked with.
    // That of x87 is compared with `!=`, which the machine does.
    let compare = |text: &mut String, values: &[(String, String, Option<String>)], index: usize| {
        for (path, value, bytes) in values {
            if let Some(name) = bytes {
                let _ = writeln!(
                    text,
                    "    {{ {name} abi_v = {value}; if (abi_differs(&{path}, &abi_v, sizeof abi_v)) abi_seen({index}); }}"
                );
            } else {
                let _ = writeln!(text, "    if ({path} != {value}) abi_seen({index});");
            }
        }
    };
    let set = |text: &mut String, values: &[(String, String, Option<String>)]| {
        for (path, value, _) in values {
            let _ = writeln!(text, "    {path} = {value};");
        }
    };

    let mut callee = String::from("/* The callee of a check of `ryvex abi`. */\n");
    if sig.variadic {
        callee += "#include <stdarg.h>\n";
    }
    callee += &declarations;
    callee += "void abi_seen(int which);\n";
    callee += if any_bytes { ABI_DIFFERS } else { "\n" };
    let _ = writeln!(callee, "{head} {{");
    if sig.variadic && !sig.extra.is_empty() {
        let _ = writeln!(callee, "    va_list ap;\n    va_start(ap, a{});", sig.params.len());
        for (j, t) in sig.extra.iter().enumerate() {
            let i = sig.params.len() + j + 1;
            let _ = writeln!(callee, "    {} = va_arg(ap, {});", w.declare(t, &format!("a{i}")), w.declare(t, ""));
        }
        callee += "    va_end(ap);\n";
    }
    for (i, values) in args.iter().enumerate() {
        compare(&mut callee, values, i + 1);
    }
    if returns {
        let _ = writeln!(callee, "    {};", w.declare(&sig.ret, "r"));
        set(&mut callee, &result);
        callee += "    return r;\n";
    }
    callee += "}\n";

    let mut caller =
        String::from("/* The caller of a check of `ryvex abi`: main returns the arguments that differ. */\n");
    caller += &declarations;
    if any_bytes {
        caller += ABI_DIFFERS;
    }
    let _ = writeln!(caller, "{head};\n");
    caller += "static int abi_first = -1, abi_more;\n\n";
    caller += "void abi_seen(int which) {\n    if (abi_first < 0) abi_first = which;\n    \
               else if (which != abi_first) abi_more = 1;\n    if (which < abi_first) abi_first = which;\n}\n\n";
    if llp64 {
        // What the objects of clang for Windows name when they use floats.
        caller += "int _fltused = 0x9875;\n\n";
    }
    caller += "int main(void) {\n";
    for (i, (t, values)) in all.iter().zip(&args).enumerate() {
        let _ = writeln!(caller, "    {};", w.declare(t, &format!("a{}", i + 1)));
        set(&mut caller, values);
    }
    let names: Vec<String> = (1..=all.len()).map(|i| format!("a{i}")).collect();
    if returns {
        let _ = writeln!(caller, "    {} = abi_callee({});", w.declare(&sig.ret, "r"), names.join(", "));
        compare(&mut caller, &result, all.len() + 1);
    } else {
        let _ = writeln!(caller, "    abi_callee({});", names.join(", "));
    }
    caller += "    if (abi_first < 0) return 0;\n";
    caller += "    return (abi_first < 126 ? abi_first + 1 : 127) | (abi_more ? 128 : 0);\n}\n";
    Program { caller, callee }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_c::types::{DOUBLE, FuncType, INT, LONG, Member, Packing, Record};
    use std::rc::Rc;

    fn record(types: &mut Types, members: Vec<(&str, Type)>, packing: Packing) -> Type {
        let id = types.records.len() as u32;
        types.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = members.into_iter().map(|(n, t)| Member::new(Some(n.into()), t)).collect();
        types.layout(id, members, packing);
        Type::Record(id)
    }

    #[test]
    fn declarators() {
        let types = Types::default();
        let w = Writer { types: &types, llp64: false };
        let f = Type::Func(Rc::new(FuncType {
            ret: INT,
            params: vec![DOUBLE],
            variadic: true,
            prototyped: true,
            conv: ryvex_ir::Conv::C,
        }));
        assert_eq!(w.declare(&Type::ptr(f), "p"), "int (*p)(double, ...)");
        assert_eq!(w.declare(&Type::Array(Rc::new(LONG), Some(3)), "a"), "long a[3]");
        assert_eq!(w.declare(&Type::ptr(Type::Array(Rc::new(INT), Some(2))), ""), "int (*)[2]");
        let windows = Writer { types: &types, llp64: true };
        assert_eq!(windows.declare(&LONG, "x"), "long long x");
    }

    #[test]
    fn a_packed_structure_is_written_packed() {
        let mut types = Types::default();
        let packed = Packing { packed: true, ..Packing::default() };
        let t = record(&mut types, vec![("c", Type::char_type(true)), ("d", DOUBLE)], packed);
        let w = Writer { types: &types, llp64: false };
        let text = w.definition(0);
        assert!(
            text.starts_with("#pragma pack(push, 1)\nstruct abi_r0 {\n    signed char c;\n    double d;\n}"),
            "{text}"
        );
        assert!(text.contains("sizeof(struct abi_r0) == 9"), "{text}");
        let sig = Signature { name: "f".into(), ret: t.clone(), params: vec![t, INT], variadic: false, extra: vec![] };
        let p = program(&sig, &types, false);
        assert!(p.callee.contains("struct abi_r0 abi_callee(struct abi_r0 a1, int a2) {"), "{}", p.callee);
        assert!(p.callee.contains("if (a1.d != "), "{}", p.callee);
        assert!(p.caller.contains("struct abi_r0 r = abi_callee(a1, a2);"), "{}", p.caller);
    }

    #[test]
    fn variable_arguments_are_read_with_va_arg() {
        let types = Types::default();
        let sig =
            Signature { name: "f".into(), ret: Type::Void, params: vec![INT], variadic: true, extra: vec![DOUBLE] };
        let p = program(&sig, &types, false);
        assert!(p.callee.contains("void abi_callee(int a1, ...) {"), "{}", p.callee);
        assert!(p.callee.contains("double a2 = va_arg(ap, double);"), "{}", p.callee);
        assert!(p.caller.contains("abi_callee(a1, a2);"), "{}", p.caller);
        assert_eq!(failure(2, &sig), "p1 arrived wrong");
        assert_eq!(failure(3 | 128, &sig), "...1 and more arrived wrong");
        assert_eq!(failure(4, &sig), "the result arrived wrong");
    }
}
