//! The stack protector a function of LLVM IR asks for, as the backend of
//! LLVM decides it (its pass `StackProtector`, on the IR once optimized):
//! the level from the attributes of the function, `ssp`
//! (`-fstack-protector`), `sspstrong` (`-fstack-protector-strong`) and
//! `sspreq` (`-fstack-protector-all`), and what its frame holds from its
//! `alloca`s ([`ryvex_ir::Holds`]):
//!
//! - an `alloca` of a number of elements known when the program runs (an
//!   array of variable length, `alloca()`), or of a constant number of them
//!   that is at least the size of a buffer (`"stack-protector-buffer-size"`,
//!   8 unless the function says otherwise): every level;
//! - an `alloca` of fewer elements: `sspstrong`;
//! - an array of `i8` of at least that size, alone or in a structure (in
//!   structures in structures too, not in arrays): every level;
//! - any other array, alone or in a structure: `sspstrong`;
//! - with `sspstrong`, a local whose address is taken: stored somewhere,
//!   given to a call (but `llvm.lifetime.*` and those of the debugger),
//!   made an integer, compared, read or written beyond its bytes, or
//!   moved by a `getelementptr` whose offset is not a constant or is
//!   outside it, and so on through the `getelementptr`, `bitcast`,
//!   `select` and phis that move it.
//!
//! RYVEX's stack protector then protects the functions so marked once its
//! optimizer is done ([`ryvex_codegen::stack_protector::protect_module`]),
//! after its inliner gave each caller what it inlined
//! ([`ryvex_ir::StackProtect::inlined`]).

use crate::Error;
use crate::layout::Layout;
use crate::llvm::{Const, Function, Inst, InstKind, Module, Operand, Ty, Typed};
use ryvex_codegen::{Target, stack_protector};
use ryvex_ir::{Holds, StackProtect, StackProtector};
use std::collections::{HashMap, HashSet};

/// The size of a buffer, by default.
const BUFFER_SIZE: u64 = 8;

/// The level a function asks for by its attributes.
pub fn level(m: &Module, f: &Function) -> StackProtector {
    if f.has_attr(m, "sspreq") {
        StackProtector::All
    } else if f.has_attr(m, "sspstrong") {
        StackProtector::Strong
    } else if f.has_attr(m, "ssp") {
        StackProtector::Basic
    } else {
        StackProtector::Off
    }
}

/// Whether the stack protector is to be read for a module: a function it
/// defines asks for one, for a target where RYVEX has one. A module whose
/// flags place the canary elsewhere than clang places it by default
/// (`-mstack-protector-guard=`, `-reg=`, `-offset=`, `-symbol=`) is
/// refused then: RYVEX reads it where clang does by default.
pub fn wanted(m: &Module, target: Target) -> Result<bool, Error> {
    let asked = m.functions.iter().any(|f| !f.is_declaration() && level(m, f) != StackProtector::Off);
    if !asked || stack_protector::guard(target).is_none() {
        return Ok(false);
    }
    if let Some((flag, value)) = m.flags.iter().find(|(k, _)| k.starts_with("stack-protector-guard")) {
        return Err(Error::new(
            0,
            format!(
                "the module flag \"{flag}\" = \"{value}\" (-m{flag}=): RYVEX reads the canary of the stack protector \
                 where clang reads it by default for {}",
                target.name()
            ),
        ));
    }
    Ok(true)
}

/// What a function defined in `m` asks of the stack protector: its level
/// and what its frame holds.
pub fn of(lay: &Layout, m: &Module, f: &Function) -> StackProtect {
    let buffer = f.string_attr(m, "stack-protector-buffer-size").and_then(|s| s.parse().ok()).unwrap_or(BUFFER_SIZE);
    StackProtect { level: level(m, f), holds: holds(lay, f, buffer) }
}

/// What the frame of a function holds, by its `alloca`s, in their order.
fn holds(lay: &Layout, f: &Function, buffer: u64) -> Holds {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    // The instructions that use each named value, each once.
    let mut users: HashMap<&str, Vec<&Inst>> = HashMap::new();
    for i in insts() {
        for name in locals(&i.kind) {
            let list = users.entry(name).or_default();
            if list.last().is_none_or(|&k| !std::ptr::eq(k, i)) {
                list.push(i);
            }
        }
    }
    let taken = Taken { lay, users: &users };
    let mut visited = HashSet::new();
    let mut out = Holds::Nothing;
    for i in insts() {
        let InstKind::Alloca { ty, count, .. } = &i.kind else { continue };
        let these = match count.as_ref().map(|c| &c.value) {
            // An array allocation: a constant number of elements, or not.
            Some(Operand::Const(Const::Int(n))) if *n != 1 => {
                if *n as u128 >= buffer as u128 {
                    Holds::Buffers
                } else {
                    Holds::Arrays
                }
            }
            Some(Operand::Const(Const::Int(_))) | None => {
                let mut large = false;
                if protectable_array(lay, ty, &mut large, false, buffer) {
                    Holds::Buffers
                } else if protectable_array(lay, ty, &mut large, true, buffer) {
                    Holds::Arrays
                } else if out == Holds::Nothing
                    && let Some(name) = &i.name
                    && let Ok(size) = lay.size(ty)
                    && taken.address_taken(name, size, &mut visited)
                {
                    Holds::Arrays
                } else {
                    Holds::Nothing
                }
            }
            Some(_) => Holds::Buffers,
        };
        out = out.max(these);
        if out == Holds::Buffers {
            break;
        }
    }
    out
}

/// `ContainsProtectableArray` of LLVM: whether a type is an array that
/// the level protects (`strong`, or not), or a structure with one; `large`
/// when it is an array of at least `buffer` bytes. Outside Darwin (where
/// RYVEX has no stack protector), an array of other elements than `i8`
/// only with `strong`, in a structure or not.
fn protectable_array(lay: &Layout, ty: &Ty, large: &mut bool, strong: bool, buffer: u64) -> bool {
    let Ok(resolved) = lay.resolve(ty) else { return false };
    match resolved {
        Ty::Array(_, elem) => {
            let bytes = matches!(lay.resolve(elem), Ok(Ty::Int(8)));
            if !bytes && !strong {
                return false;
            }
            if lay.size(resolved).is_ok_and(|s| s >= buffer) {
                *large = true;
                return true;
            }
            strong
        }
        Ty::Struct(fields, _) => {
            let mut found = false;
            for field in fields {
                if protectable_array(lay, field, large, strong, buffer) {
                    if *large {
                        return true;
                    }
                    found = true;
                }
            }
            found
        }
        _ => false,
    }
}

/// The local values an instruction reads.
fn locals<'k>(kind: &'k InstKind) -> Vec<&'k str> {
    let mut out = vec![];
    let mut op = |o: &'k Operand| {
        if let Operand::Local(n) = o {
            out.push(n.as_str());
        }
    };
    match kind {
        InstKind::Bin { a, b, .. } | InstKind::Icmp { a, b, .. } | InstKind::Fcmp { a, b, .. } => {
            op(a);
            op(b);
        }
        InstKind::FNeg { a, .. } => op(a),
        InstKind::Cast { value, .. } | InstKind::Freeze(value) => op(&value.value),
        InstKind::Select { cond, a, b } => [cond, a, b].into_iter().for_each(|t| op(&t.value)),
        InstKind::Alloca { count, .. } => count.iter().for_each(|t| op(&t.value)),
        InstKind::Load { ptr, .. } => op(&ptr.value),
        InstKind::Store { value, ptr, .. } => [value, ptr].into_iter().for_each(|t| op(&t.value)),
        InstKind::Gep { base, indices, .. } => std::iter::once(base).chain(indices).for_each(|t| op(&t.value)),
        InstKind::Phi { incoming, .. } => incoming.iter().for_each(|(o, _)| op(o)),
        InstKind::Call { callee, args, .. } => {
            op(callee);
            args.iter().for_each(|a| op(&a.value));
        }
        InstKind::ExtractValue { agg, .. } => op(&agg.value),
        InstKind::InsertValue { agg, value, .. } => [agg, value].into_iter().for_each(|t| op(&t.value)),
        InstKind::ExtractElement { vector, index } => [vector, index].into_iter().for_each(|t| op(&t.value)),
        InstKind::InsertElement { vector, value, index } => {
            [vector, value, index].into_iter().for_each(|t| op(&t.value))
        }
        InstKind::ShuffleVector { a, b, mask } => [a, b, mask].into_iter().for_each(|t| op(&t.value)),
        InstKind::AtomicRmw { ptr, value, .. } => [ptr, value].into_iter().for_each(|t| op(&t.value)),
        InstKind::CmpXchg { ptr, cmp, new, .. } => [ptr, cmp, new].into_iter().for_each(|t| op(&t.value)),
        InstKind::VaArg { list, .. } => op(&list.value),
        InstKind::CatchPad { args, .. } => args.iter().for_each(|t| op(&t.value)),
        InstKind::Fence { .. }
        | InstKind::LandingPad { .. }
        | InstKind::CleanupPad { .. }
        | InstKind::Unsupported(_) => {}
    }
    out
}

/// `HasAddressTaken` of LLVM, over the users of the values of a function.
struct Taken<'a, 'm> {
    lay: &'a Layout<'m>,
    users: &'a HashMap<&'a str, Vec<&'a Inst>>,
}

/// Whether an operand is the value named.
fn is(t: &Typed, name: &str) -> bool {
    matches!(&t.value, Operand::Local(n) if n == name)
}

impl Taken<'_, '_> {
    /// Whether the address `name`, of `size` bytes, is taken by what uses
    /// it. `visited`: the phis already followed, for every local of the
    /// function, as LLVM follows each once.
    fn address_taken(&self, name: &str, size: u64, visited: &mut HashSet<*const Inst>) -> bool {
        let Some(users) = self.users.get(name) else { return false };
        // A read or a write beyond the bytes of the local.
        let beyond = |ty: &Ty| !self.lay.store_size(ty).is_ok_and(|s| s <= size);
        for &user in users {
            // The value the user makes, followed with the bytes left.
            let follow = |visited: &mut HashSet<*const Inst>, size: u64| -> bool {
                user.name.as_deref().is_some_and(|r| self.address_taken(r, size, visited))
            };
            let taken = match &user.kind {
                InstKind::Load { ty, .. } => beyond(ty),
                InstKind::Store { value, .. } | InstKind::AtomicRmw { value, .. } => {
                    is(value, name) || beyond(&value.ty)
                }
                InstKind::CmpXchg { cmp, new, .. } => is(new, name) || beyond(&cmp.ty),
                InstKind::Cast { op, .. } if op == "bitcast" || op == "addrspacecast" => follow(visited, size),
                InstKind::Select { .. } => follow(visited, size),
                InstKind::Phi { .. } => visited.insert(user) && follow(visited, size),
                InstKind::Gep { source, base, indices, .. } if is(base, name) => match self.offset(source, indices) {
                    Some(offset) if offset < size => follow(visited, size - offset),
                    _ => true,
                },
                InstKind::Call { callee, .. } => !matches!(callee, Operand::Const(Const::Global(g))
                    if g.starts_with("llvm.lifetime.") || g.starts_with("llvm.dbg.") || g == "llvm.pseudoprobe"),
                _ => true,
            };
            if taken {
                return true;
            }
        }
        false
    }

    /// The constant offset in bytes of a `getelementptr`, if its indices
    /// are constants and it is not negative.
    fn offset(&self, source: &Ty, indices: &[Typed]) -> Option<u64> {
        let mut off: i128 = 0;
        let mut cur = source.clone();
        for (k, idx) in indices.iter().enumerate() {
            let Operand::Const(Const::Int(i)) = &idx.value else { return None };
            let bits = match self.lay.resolve(&idx.ty).ok()? {
                Ty::Int(b) => *b,
                _ => return None,
            };
            let i = crate::consts::sign_ext(*i, bits);
            if k == 0 {
                off += i * self.lay.size(source).ok()? as i128;
                continue;
            }
            match self.lay.resolve(&cur).ok()?.clone() {
                Ty::Struct(..) => {
                    let (o, t) = self.lay.element(&cur, u64::try_from(i).ok()?).ok()?;
                    off += o as i128;
                    cur = t;
                }
                Ty::Array(_, e) | Ty::Vector(_, e) => {
                    off += i * self.lay.size(&e).ok()? as i128;
                    cur = (*e).clone();
                }
                _ => return None,
            }
        }
        u64::try_from(off).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::{Arch, Os};
    use ryvex_ir::Inline;

    fn linux() -> Target {
        Target::new(Arch::X86_64, Os::Linux)
    }

    /// The module of one function `@f` whose body is `body`, with the
    /// attributes `attrs` in its group; and `@g` without attributes.
    fn module(attrs: &str, body: &str) -> String {
        format!(
            "target triple = \"x86_64-unknown-linux-gnu\"
declare void @keep(ptr)
declare void @llvm.lifetime.start.p0(i64, ptr)
define i32 @f(i64 %n, i1 %c) #0 {{
{body}
  ret i32 0
}}
define i32 @g() {{
  %x = alloca [16 x i8]
  call void @keep(ptr %x)
  ret i32 0
}}
attributes #0 = {{ nounwind {attrs} uwtable \"stack-protector-buffer-size\"=\"8\" }}
"
        )
    }

    fn asked(attrs: &str, body: &str) -> [&'static str; 2] {
        let m = crate::import_for(&module(attrs, body), linux()).unwrap_or_else(|e| panic!("{body}: {e}")).module;
        m.function("f").unwrap().protect.words()
    }

    /// What the frame holds, by the rules of LLVM.
    #[test]
    fn what_the_frame_holds() {
        let holds = |body: &str| asked("sspstrong", body)[1];
        for (body, want) in [
            ("%x = alloca i32\n  store i32 1, ptr %x\n  %v = load i32, ptr %x", "nothing"),
            ("%x = alloca [8 x i8]", "buffers"),
            ("%x = alloca [7 x i8]", "arrays"),
            ("%x = alloca [2 x i32]", "arrays"),
            ("%x = alloca [2 x [8 x i8]]", "arrays"),
            ("%x = alloca { i32, [12 x i8] }", "buffers"),
            ("%x = alloca { i32, { i8, [9 x i8] } }", "buffers"),
            ("%x = alloca { i32, [2 x i16] }", "arrays"),
            ("%x = alloca <4 x i32>", "nothing"),
            ("%x = alloca i8, i64 %n", "buffers"),
            ("%x = alloca i8, i64 16", "buffers"),
            ("%x = alloca i32, i64 4", "arrays"),
            ("%x = alloca i32, i64 1", "nothing"),
            // The address taken: given to a call, but `llvm.lifetime.*`.
            ("%x = alloca i32\n  call void @keep(ptr %x)", "arrays"),
            ("%x = alloca i32\n  call void @llvm.lifetime.start.p0(i64 4, ptr %x)", "nothing"),
            ("%x = alloca i32\n  %i = ptrtoint ptr %x to i64", "arrays"),
            ("%x = alloca ptr\n  store ptr %x, ptr %x", "arrays"),
            ("%x = alloca i32\n  %v = load i64, ptr %x", "arrays"),
            ("%x = alloca i32\n  %b = icmp eq ptr %x, null", "arrays"),
            // Through a getelementptr: inside, beyond, or not known.
            ("%x = alloca i64\n  %p = getelementptr i8, ptr %x, i64 4\n  %v = load i32, ptr %p", "nothing"),
            ("%x = alloca i64\n  %p = getelementptr i8, ptr %x, i64 6\n  %v = load i32, ptr %p", "arrays"),
            ("%x = alloca i64\n  %p = getelementptr i8, ptr %x, i64 8", "arrays"),
            ("%x = alloca i64\n  %p = getelementptr i8, ptr %x, i64 %n", "arrays"),
            (
                "%x = alloca { i32, i32 }\n  %p = getelementptr { i32, i32 }, ptr %x, i32 0, i32 1\n  store i32 1, ptr %p",
                "nothing",
            ),
            // Through a select.
            ("%x = alloca i32\n  %p = select i1 %c, ptr %x, ptr null\n  call void @keep(ptr %p)", "arrays"),
            ("%x = alloca i32\n  %p = select i1 %c, ptr %x, ptr null\n  %v = load i32, ptr %p", "nothing"),
        ] {
            assert_eq!(holds(body), want, "{body}");
        }
    }

    /// The level, from the attributes in a group or with the function; a
    /// buffer of the size the function says; nothing asked without any.
    #[test]
    fn the_level_of_the_attributes() {
        let body = "%x = alloca [7 x i8]";
        assert_eq!(asked("ssp", body), ["basic", "arrays"]);
        assert_eq!(asked("sspstrong", body), ["strong", "arrays"]);
        assert_eq!(asked("sspreq", body), ["all", "arrays"]);
        assert_eq!(asked("", body), ["off", "nothing"]);
        let smaller = module("ssp", body).replace("\"8\"", "\"4\"");
        let m = crate::import_for(&smaller, linux()).unwrap().module;
        assert_eq!(m.function("f").unwrap().protect.words(), ["basic", "buffers"]);
        // @g asks for nothing, but holds what it holds for those it is
        // inlined in.
        assert_eq!(m.function("g").unwrap().protect.words(), ["off", "buffers"]);
        let inline = module("", body).replace("i1 %c) #0 {", "i1 %c) sspstrong {");
        let m = crate::import_for(&inline, linux()).unwrap().module;
        assert_eq!(m.function("f").unwrap().protect.words(), ["strong", "arrays"]);
        // No effect for a target without a stack protector of RYVEX.
        let windows = module("sspreq", body).replace("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc");
        let m = crate::import_for(&windows, Target::new(Arch::X86_64, Os::Windows)).unwrap().module;
        assert_eq!(m.function("f").unwrap().protect, StackProtect::default());
    }

    /// A canary placed elsewhere than by default is refused.
    #[test]
    fn a_canary_placed_elsewhere_is_refused() {
        let text = format!(
            "{}!llvm.module.flags = !{{!0, !1}}\n!0 = !{{i32 1, !\"wchar_size\", i32 4}}\n\
             !1 = !{{i32 1, !\"stack-protector-guard\", !\"global\"}}\n",
            module("sspstrong", "%x = alloca [8 x i8]")
        );
        let e = crate::import_for(&text, linux()).map(|_| ()).expect_err("the guard");
        assert!(e.to_string().contains("\"stack-protector-guard\" = \"global\""), "{e}");
        let parsed = crate::parse(&text).unwrap();
        assert_eq!(parsed.flag("wchar_size"), Some("4"));
        // Without the stack protector, the flag says nothing.
        assert!(crate::import_for(&text.replace("sspstrong", ""), linux()).is_ok());
    }

    /// `noinline`, `alwaysinline` and `inlinehint` tell the inliner; not `noinline`
    /// with `optnone` (-O0).
    #[test]
    fn what_the_inliner_is_told() {
        let inline = |attrs: &str| {
            let m = crate::import_for(&module(attrs, ""), linux()).unwrap().module;
            m.function("f").unwrap().inline
        };
        assert_eq!(inline("noinline"), Inline::Never);
        assert_eq!(inline("alwaysinline"), Inline::Always);
        assert_eq!(inline("inlinehint"), Inline::Hint);
        assert_eq!(inline("noinline inlinehint"), Inline::Never);
        assert_eq!(inline("noinline optnone"), Inline::Auto);
        assert_eq!(inline(""), Inline::Auto);
        // But one that asks for the address of its frame.
        let frame =
            module("noinline optnone", "").replacen("{\n", "{\n  %frame = call ptr @llvm.frameaddress.p0(i32 0)\n", 1)
                + "\ndeclare ptr @llvm.frameaddress.p0(i32)\n";
        let m = crate::import_for(&frame, linux()).unwrap().module;
        assert_eq!(m.function("f").unwrap().inline, Inline::Never);
    }
}
