//! What the fortified headers of the C libraries (`_FORTIFY_SOURCE`) need
//! of the parser, as clang has it:
//!
//! - `__builtin_object_size` and `__builtin_dynamic_object_size`: computed
//!   here where clang's front-end computes them (the object is a variable,
//!   a string or a compound literal, or a member reached through a pointer
//!   for types 1 and 3, at a constant offset), else left to
//!   [`crate::fortify`], which computes them once the module is optimized,
//!   as LLVM does (`llvm.objectsize`), with a call of
//!   [`crate::fortify::OBJECT_SIZE`]; an argument with side effects has
//!   the size of "unknown" (-1, 0 for types 2 and 3);
//! - the builtins of the checking functions (`__builtin___memcpy_chk`...),
//!   calls of the functions of the C library (`__memcpy_chk`), or of the
//!   function without the check for `memcpy`, `memmove` and `memset` when
//!   the length is a constant within the size of the object;
//! - clang's overloading of C functions (`overloadable`), with its
//!   `enable_if`, the parameters with `pass_object_size(N)` (the caller
//!   passes the size of the object after the pointer, a `size_t`, and the
//!   symbol is that of C++ for the types with `U17pass_object_size<N>`), and
//!   the diagnostics of a call (`diagnose_if` with "error", `unavailable`,
//!   GCC's `error`), the conditions read with the arguments of the call;
//! - `gnu_inline`: an `extern inline` definition is a local copy of the
//!   function that the calls by name reach, the function itself being the
//!   one of the library.

use super::*;
use crate::fortify::{CONSTANT_P, OBJECT_SIZE};

/// What the attributes of a function say beyond [`Attrs`]: the conditions
/// of a call, and what a call of it is refused with.
#[derive(Clone, Debug, Default)]
pub(super) struct FnExtra {
    /// `enable_if(cond, msg)`: the tokens of each condition.
    pub enable_if: Vec<(usize, usize)>,
    /// `diagnose_if(cond, msg, "error")`: the tokens of the condition and
    /// the message. Those of "warning" are read and left.
    pub errors_if: Vec<((usize, usize), String)>,
    /// `unavailable`, with its message.
    pub unavailable: Option<String>,
    /// GCC's `error(msg)`.
    pub error: Option<String>,
    /// The names of the parameters, which the conditions read.
    pub names: Vec<Option<Rc<str>>>,
}

impl FnExtra {
    pub fn is_empty(&self) -> bool {
        self.enable_if.is_empty() && self.errors_if.is_empty() && self.unavailable.is_none() && self.error.is_none()
    }

    pub fn merge(&mut self, o: FnExtra) {
        self.enable_if.extend(o.enable_if);
        self.errors_if.extend(o.errors_if);
        self.unavailable = self.unavailable.take().or(o.unavailable);
        self.error = self.error.take().or(o.error);
        if !o.names.is_empty() {
            self.names = o.names;
        }
    }
}

/// A function of a name that has several (clang's `overloadable`), or
/// whose calls pass more than their arguments (`pass_object_size`) or
/// depend on them (`enable_if`).
#[derive(Clone, Debug)]
pub(super) struct Overload {
    pub sym: Rc<str>,
    /// Its type as declared.
    pub ty: Rc<FuncType>,
    /// What its calls pass: a `size_t` after each parameter with
    /// `pass_object_size`.
    pub abi: Rc<FuncType>,
    pub pos: Vec<Option<(u8, bool)>>,
    pub extra: FnExtra,
}

/// A function a call may reach, and how well each argument fits it.
struct Candidate {
    sym: Rc<str>,
    ty: Rc<FuncType>,
    abi: Rc<FuncType>,
    pos: Vec<Option<(u8, bool)>>,
    extra: FnExtra,
    ranks: Vec<u8>,
}

impl Candidate {
    /// Better than `o`, as clang ranks C overloads: no argument converted
    /// worse and one better; else a function with `enable_if` before one
    /// without, then one with `pass_object_size` before one without.
    fn better(&self, o: &Candidate) -> bool {
        if self.ranks.iter().zip(&o.ranks).any(|(a, b)| a > b) {
            return false;
        }
        if self.ranks != o.ranks {
            return true;
        }
        let (e, oe) = (!self.extra.enable_if.is_empty(), !o.extra.enable_if.is_empty());
        if e != oe {
            return e;
        }
        self.pos.iter().any(Option::is_some) && !o.pos.iter().any(Option::is_some)
    }
}

/// Whether the size a caller passes for `pass_object_size(from)` is the
/// one `__builtin_object_size(p, to)` asks, as clang has it.
fn compatible_sizes(from: u8, to: u8) -> bool {
    from == to || (from == 0 && to == 1) || (from == 3 && to == 2)
}

/// Whether evaluating an expression does more than read.
pub(super) fn has_side_effects(e: &Expr) -> bool {
    use ExprKind::*;
    match &e.kind {
        Int(_) | Float(_) | Quad(_) | Str(_) | Local(_) | Global(_) => false,
        Unary(_, a) | Member(a, _) | Deref(a) | Addr(a) | Cast(a) | Decay(a) | Splat(a) | ConvertVector(a) => {
            has_side_effects(a)
        }
        Binary(_, a, b) | PtrAdd(a, b, _) | PtrDiff(a, b, _) | LogAnd(a, b) | LogOr(a, b) | Comma(a, b) => {
            has_side_effects(a) || has_side_effects(b)
        }
        Shuffle(a, b, _) | Complex(a, b) => has_side_effects(a) || has_side_effects(b),
        Cond(c, a, b) => has_side_effects(c) || has_side_effects(a) || has_side_effects(b),
        Builtin(op, args) => {
            matches!(
                op,
                crate::ast::Builtin::Overflow(_) | crate::ast::Builtin::Carry(_) | crate::ast::Builtin::Prefetch { .. }
            ) || args.iter().any(has_side_effects)
        }
        // What the parser leaves to the optimized module only reads.
        Call(callee, _, args) => {
            !matches!(&callee.kind, Decay(g) if matches!(&g.kind, Global(s) if **s == *OBJECT_SIZE || **s == *CONSTANT_P))
                || args.iter().any(has_side_effects)
        }
        _ => true,
    }
}

/// Where a pointer points, as clang's front-end follows it for the size
/// of an object: the size of the whole object if known, the offset in it
/// (from where the object starts, or from the base when it is not known),
/// the innermost subobject (a member, or the array of an element: its
/// start, its size, and whether it is an array at the end of its
/// structure), whether that subobject is still what the pointer points
/// into (no arithmetic through a pointer of another type), and the type
/// it points to.
#[derive(Clone, Debug)]
struct Place {
    whole: Option<u64>,
    offset: i64,
    sub: Option<(i64, u64, bool)>,
    valid: bool,
    ty: Option<Type>,
}

impl Parser {
    // --- Attributes ---

    /// The attributes of fortification that take arguments, after their
    /// name; false for the other names, nothing read.
    pub(super) fn fortify_attribute(&mut self, name: &str) -> Result<bool> {
        match name {
            "pass_object_size" | "pass_dynamic_object_size" => {
                self.pos += 1;
                let e = self.cond_expr()?;
                match consteval::int(&e, &self.types) {
                    Some(n @ 0..=3) => self.pos_attr = Some((n as u8, name == "pass_dynamic_object_size")),
                    _ => return err(e.loc, format!("the argument of {name} is a constant from 0 to 3")),
                }
                self.expect(")")?;
            }
            "enable_if" => {
                self.pos += 1;
                let cond = self.skip_argument()?;
                self.expect(",")?;
                self.string_literal()?;
                self.expect(")")?;
                self.decl_extra.enable_if.push(cond);
            }
            "diagnose_if" => {
                self.pos += 1;
                let cond = self.skip_argument()?;
                self.expect(",")?;
                let msg = self.message()?;
                self.expect(",")?;
                let loc = self.loc();
                let kind = self.message()?;
                self.expect(")")?;
                match kind.as_str() {
                    "error" => self.decl_extra.errors_if.push((cond, msg)),
                    "warning" => {}
                    _ => return err(loc, "the kind of diagnose_if is \"error\" or \"warning\""),
                }
            }
            "unavailable" | "error" | "warning" => {
                self.pos += 1;
                let msg = if self.is(")") { String::new() } else { self.message()? };
                self.expect(")")?;
                match name {
                    "unavailable" => self.decl_extra.unavailable = Some(msg),
                    "error" => self.decl_extra.error = Some(msg),
                    _ => {}
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// A string literal, as text.
    fn message(&mut self) -> Result<String> {
        let (bytes, _) = self.string_literal()?;
        Ok(String::from_utf8_lossy(&bytes[..bytes.len().saturating_sub(1)]).into_owned())
    }

    /// The tokens of an argument of an attribute, up to the `,` or `)`
    /// that ends it, skipped: where they start and end.
    fn skip_argument(&mut self) -> Result<(usize, usize)> {
        let start = self.pos;
        let mut depth = 0;
        loop {
            if self.at_end() {
                return err(self.loc(), "expected ')' at the end of the file");
            }
            let t = self.peek();
            if depth == 0 && (t.is(",") || t.is(")")) {
                return Ok((start, self.pos));
            }
            if t.is("(") || t.is("[") || t.is("{") {
                depth += 1;
            } else if t.is(")") || t.is("]") || t.is("}") {
                depth -= 1;
            }
            self.pos += 1;
        }
    }

    // --- Declarations ---

    /// Whether a declaration of a function is one of overloads.
    pub(super) fn is_overload(&self, attrs: &Attrs, params: &[Param], extra: &FnExtra) -> bool {
        attrs.overloadable || params.iter().any(|p| p.pos.is_some()) || !extra.enable_if.is_empty()
    }

    /// Declares a function of overloads, and defines it when its body
    /// follows (`define`): true then.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn overload_decl(
        &mut self,
        name: &Rc<str>,
        asm_name: Option<Rc<str>>,
        (f, ret_quals): (&Rc<FuncType>, Qualifiers),
        params: Vec<Param>,
        storage: Storage,
        attrs: Attrs,
        mut extra: FnExtra,
        define: bool,
        loc: Loc,
    ) -> Result<bool> {
        let pos: Vec<Option<(u8, bool)>> =
            if f.prototyped { params.iter().map(|p| p.pos).collect() } else { vec![None; f.params.len()] };
        extra.names = params.iter().map(|p| p.name.clone()).collect();
        let sym = match asm_name {
            Some(s) => s,
            None if attrs.overloadable => {
                let local_sym = self.mangle(name, f, &pos, true);
                let declared = self.overloads.get(name).is_some_and(|l| l.iter().any(|o| *o.sym == *local_sym));
                if storage == Storage::Static || declared {
                    local_sym.into()
                } else {
                    self.mangle(name, f, &pos, false).into()
                }
            }
            None => name.clone(),
        };
        let mut abi_params = vec![];
        for (t, p) in f.params.iter().zip(pos.iter().chain(std::iter::repeat(&None))) {
            abi_params.push(t.clone());
            if p.is_some() {
                abi_params.push(self.size_type());
            }
        }
        let abi = Rc::new(FuncType { params: abi_params, ..(**f).clone() });
        let list = self.overloads.entry(name.clone()).or_default();
        match list.iter_mut().find(|o| o.sym == sym) {
            Some(o) => o.extra.merge(extra),
            None => list.push(Overload { sym: sym.clone(), ty: f.clone(), abi: abi.clone(), pos, extra }),
        }
        self.unit.func_types.insert(sym.clone(), abi.clone());
        if storage == Storage::Static {
            self.static_functions_insert(&sym);
        }
        if attrs.hint != Inline::Auto {
            self.hints.insert(sym.clone(), attrs.hint);
        }
        self.say_visibility(&sym, attrs.hidden);
        self.align_code(&sym, attrs.align, loc)?;
        if !define {
            return Ok(false);
        }
        // An inline definition that is not `extern` is the unit's own, as
        // for the other functions (C17 6.7.4).
        let storage = if storage == Storage::None && attrs.inline { Storage::Static } else { storage };
        self.function_def(name.clone(), sym, (abi, ret_quals), params, storage, loc, false)?;
        Ok(true)
    }

    /// The symbol of an overloaded function: its name as C++ mangles it
    /// with the types of its parameters, those with `pass_object_size`
    /// marked as clang marks them, and an `L` for one of internal
    /// linkage.
    fn mangle(&self, name: &str, f: &FuncType, pos: &[Option<(u8, bool)>], local: bool) -> String {
        let mut out = format!("_Z{}{}{name}", if local { "L" } else { "" }, name.len());
        let mut seen: Vec<String> = vec![];
        if f.params.is_empty() && !f.variadic {
            out.push('v');
        }
        for (i, t) in f.params.iter().enumerate() {
            out.push_str(&self.mangled_type(t, &mut seen));
            if let Some(Some((n, dynamic))) = pos.get(i) {
                let q = if *dynamic { format!("pass_dynamic_object_size{n}") } else { format!("pass_object_size{n}") };
                out.push_str(&format!("U{}{q}", q.len()));
            }
        }
        if f.variadic {
            out.push('z');
        }
        out
    }

    /// The mangling of a type, with the substitutions of the types already
    /// given.
    fn mangled_type(&self, t: &Type, seen: &mut Vec<String>) -> String {
        let builtin = match t {
            Type::Void => Some("v"),
            Type::Int(IntKind::Bool, _, _) => Some("b"),
            Type::Int(IntKind::Char, _, PLAIN_CHAR) => Some("c"),
            Type::Int(IntKind::Char, true, _) => Some("a"),
            Type::Int(IntKind::Char, false, _) => Some("h"),
            Type::Int(IntKind::Short, s, _) => Some(if *s { "s" } else { "t" }),
            Type::Int(IntKind::Int, s, _) => Some(if *s { "i" } else { "j" }),
            Type::Int(IntKind::Long32 | IntKind::Long, s, _) => Some(if *s { "l" } else { "m" }),
            Type::Int(IntKind::LongLong, s, _) => Some(if *s { "x" } else { "y" }),
            Type::Int(IntKind::Int128, s, _) => Some(if *s { "n" } else { "o" }),
            Type::Float => Some("f"),
            Type::Double(false) => Some("d"),
            Type::Double(true) => Some("e"),
            _ => None,
        };
        let sub = |s: String, seen: &mut Vec<String>| -> String {
            match seen.iter().position(|x| *x == s) {
                Some(0) => "S_".into(),
                Some(i) => format!("S{}_", base36(i - 1)),
                None => {
                    seen.push(s.clone());
                    s
                }
            }
        };
        match (builtin, t) {
            (Some(b), _) => b.to_string(),
            (None, Type::Ptr(to)) => {
                let below = self.mangled_type(to, seen);
                sub(format!("P{below}"), seen)
            }
            // The qualifiers of a type are one part of its name, `volatile`
            // before `const`.
            (None, Type::Const(_) | Type::Volatile(_)) => {
                let cv = t.cv();
                let to = self.mangled_type(t.unqualified(), seen);
                let (v, k) = (if cv.volatile { "V" } else { "" }, if cv.constant { "K" } else { "" });
                sub(format!("{v}{k}{to}"), seen)
            }
            (None, Type::Aligned(to, _)) => self.mangled_type(to, seen),
            (None, Type::Record(_)) if let Some(part) = t.complex_part() => {
                let part = self.mangled_type(part, seen);
                sub(format!("C{part}"), seen)
            }
            (None, Type::Record(id)) => match &self.types.record(*id).tag {
                Some(tag) => sub(format!("{}{tag}", tag.len()), seen),
                None => "v".into(),
            },
            (None, Type::Array(e, n)) => {
                let e = self.mangled_type(e, seen);
                sub(format!("A{}_{e}", n.map(|n| n.to_string()).unwrap_or_default()), seen)
            }
            (None, Type::Func(f)) => {
                let mut s = String::from("F");
                s.push_str(&self.mangled_type(&f.ret, seen));
                for p in &f.params {
                    s.push_str(&self.mangled_type(p, seen));
                }
                if f.params.is_empty() {
                    s.push('v');
                }
                s.push('E');
                sub(s, seen)
            }
            (None, Type::Vector(e, n, _)) => {
                let e = self.mangled_type(e, seen);
                sub(format!("Dv{n}_{e}"), seen)
            }
            (None, _) => "v".into(),
        }
    }

    // --- Calls ---

    /// A call of a name with overloads, or whose function says what a call
    /// of it is refused with (the name read, the `(` next): the function
    /// chosen for the arguments, with the sizes of objects it asks. `None`
    /// for the other names, nothing read.
    pub(super) fn resolved_call(&mut self, name: &Rc<str>, loc: Loc) -> Result<Option<Expr>> {
        let plain = match self.lookup(name) {
            Some(Sym::Global(sym, Type::Func(f))) => Some((sym.clone(), f.clone())),
            None => None,
            Some(_) => return Ok(None),
        };
        let overloads = self.overloads.get(name).cloned().unwrap_or_default();
        let plain_extra = plain.as_ref().and_then(|(s, _)| self.fn_extra.get(s).cloned());
        if overloads.is_empty() && plain_extra.is_none() {
            return Ok(None);
        }
        self.expect("(")?;
        let mut args = vec![];
        if !self.eat(")") {
            loop {
                let a = self.assign_expr()?;
                args.push(self.rvalue(a));
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(")")?;
        }
        let plain_sym = plain.as_ref().map(|(s, _)| s.clone());
        let mut cands = vec![];
        if let Some((sym, f)) = plain
            && !overloads.iter().any(|o| o.sym == sym)
        {
            cands.push(Candidate {
                sym,
                ty: f.clone(),
                abi: f,
                pos: vec![],
                extra: plain_extra.unwrap_or_default(),
                ranks: vec![],
            });
        }
        for o in overloads {
            cands.push(Candidate { sym: o.sym, ty: o.ty, abi: o.abi, pos: o.pos, extra: o.extra, ranks: vec![] });
        }
        let mut viable = vec![];
        for mut c in cands {
            let Some(ranks) = self.ranks(&c.ty, &args) else { continue };
            c.ranks = ranks;
            let conv = self.converted(&c.ty, &args)?;
            let mut enabled = true;
            for &cond in &c.extra.enable_if {
                if self.condition(cond, &c.extra.names, &conv)?.is_none_or(|v| v == 0) {
                    enabled = false;
                }
            }
            if enabled {
                viable.push(c);
            }
        }
        let best = viable.iter().position(|c| viable.iter().all(|o| std::ptr::eq(c, o) || c.better(o)));
        let Some(best) = best else {
            if viable.is_empty() {
                return err(loc, format!("no matching function for call to '{name}'"));
            }
            return err(loc, format!("call to '{name}' is ambiguous"));
        };
        let c = viable.swap_remove(best);
        let conv = self.converted(&c.ty, &args)?;
        if let Some(msg) = &c.extra.unavailable {
            let sep = if msg.is_empty() { "" } else { ": " };
            return err(loc, format!("call to unavailable function '{name}'{sep}{msg}"));
        }
        for (cond, msg) in &c.extra.errors_if {
            if self.condition(*cond, &c.extra.names, &conv)?.is_some_and(|v| v != 0) {
                return err(loc, msg.clone());
            }
        }
        // Refused once the module is optimized, if the call is still there.
        let mut refused = None;
        if let Some(msg) = &c.extra.error {
            refused = Some(crate::fortify::refused(self.unit.refused.len()).into());
            self.unit.refused.push((loc, format!("call to '{name}' declared with 'error' attribute: {msg}")));
        }
        let mut passed = vec![];
        for (i, a) in conv.into_iter().enumerate() {
            let pos = c.pos.get(i).copied().flatten();
            let size = pos.map(|(n, dynamic)| self.object_size(&a, n, dynamic, loc));
            passed.push(a);
            passed.extend(size);
        }
        let copy = self.gnu_copies.get(name).filter(|_| Some(&c.sym) == plain_sym.as_ref()).cloned();
        let sym = refused.or(copy).unwrap_or(c.sym);
        let callee = Expr::new(ExprKind::Global(sym), Type::Func(c.abi.clone()), loc);
        self.finish_call(self.rvalue(callee), c.abi, passed, loc).map(Some)
    }

    /// How well each argument fits a function, as clang ranks conversions
    /// (0 none, 1 a promotion, 2 a conversion, 3 through the variable
    /// arguments, or between pointers to other types); `None` if they do
    /// not.
    fn ranks(&self, f: &FuncType, args: &[Expr]) -> Option<Vec<u8>> {
        if f.prototyped && (args.len() < f.params.len() || (!f.variadic && args.len() > f.params.len())) {
            return None;
        }
        let mut out = vec![];
        for (i, a) in args.iter().enumerate() {
            let Some(p) = f.params.get(i).filter(|_| f.prototyped) else {
                out.push(3);
                continue;
            };
            let null = matches!(a.kind, ExprKind::Int(0)) && a.ty.is_integer();
            let rank = match (&a.ty, p) {
                (a, p) if a == p => 0,
                (Type::Ptr(x), Type::Ptr(y)) if x == y => 0,
                (Type::Ptr(x), Type::Ptr(y)) if x.is_void() || y.is_void() => 2,
                (Type::Ptr(_), Type::Ptr(_)) => 3,
                (_, Type::Ptr(_)) if null => 2,
                (Type::Int(k, _, _), Type::Int(IntKind::Int, true, _)) if *k < IntKind::Int => 1,
                (Type::Float, Type::Double(false)) => 1,
                (a, p) if a.is_arith() && p.is_arith() => 2,
                (a, p) if a.is_vector() && self.lax_vector(a, p) => 2,
                _ => return None,
            };
            out.push(rank);
        }
        Some(out)
    }

    /// The arguments converted to the types of the parameters of a
    /// function, and those past them promoted.
    fn converted(&self, f: &FuncType, args: &[Expr]) -> Result<Vec<Expr>> {
        let mut out = vec![];
        for (i, a) in args.iter().enumerate() {
            out.push(match f.params.get(i).filter(|_| f.prototyped) {
                Some(p) => self.assign_conv(a.clone(), p, "argument passing")?,
                None => self.promote_arg(a.clone()),
            });
        }
        Ok(out)
    }

    /// The value of a condition of an attribute, its parameters being the
    /// arguments of the call: `None` when it is not a constant.
    fn condition(
        &mut self,
        (start, end): (usize, usize),
        names: &[Option<Rc<str>>],
        args: &[Expr],
    ) -> Result<Option<i64>> {
        let saved = self.pos;
        let sizes = std::mem::take(&mut self.pending_sizes);
        self.scopes.push(Scope::default());
        for (n, a) in names.iter().zip(args) {
            if let Some(n) = n {
                self.declare(n.clone(), Sym::Arg(a.clone()));
            }
        }
        self.pos = start;
        let e = self.assign_expr();
        let at = self.pos;
        self.scopes.pop();
        self.pos = saved;
        self.pending_sizes = sizes;
        let e = e?;
        if at != end {
            return err(e.loc, "unexpected tokens after the condition of an attribute");
        }
        Ok(consteval::int(&e, &self.types))
    }

    // --- Builtins ---

    /// `__builtin_object_size`, `__builtin_dynamic_object_size`,
    /// `__builtin_strlen`, and the builtins of the checking functions
    /// (after their name); `None` for the other names, nothing read.
    pub(super) fn fortify_builtin(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        match name {
            "__builtin_object_size" | "__builtin_dynamic_object_size" => {
                self.expect("(")?;
                let e = self.assign_expr()?;
                let e = self.rvalue(e);
                self.expect(",")?;
                let t = self.assign_expr()?;
                self.expect(")")?;
                let Some(t @ 0..=3) = consteval::int(&t, &self.types) else {
                    return err(t.loc, format!("the type of {name} is a constant from 0 to 3"));
                };
                if !e.ty.is_pointer() {
                    return err(e.loc, format!("the argument of {name} is a pointer"));
                }
                return Ok(Some(self.object_size(&e, t as u8, name.contains("dynamic"), loc)));
            }
            "__builtin_strlen" if self.is("(") => {
                self.pos += 1;
                let s = self.assign_expr()?;
                self.expect(")")?;
                if let Some(n) = self.literal_length(&s) {
                    return Ok(Some(Expr::int(n as u128, self.size_type(), loc)));
                }
                let callee = self.library_function("strlen", loc).expect("strlen is known");
                let f = callee.ty.func().cloned().expect("a function");
                return self.finish_call(self.rvalue(callee), f, vec![s], loc).map(Some);
            }
            _ => {}
        }
        let Some(base) = name.strip_prefix("__builtin___").and_then(|b| b.strip_suffix("_chk")) else {
            return Ok(None);
        };
        let Some(f) = self.checking_function(base) else { return Ok(None) };
        self.expect("(")?;
        let mut args = vec![];
        if !self.eat(")") {
            loop {
                args.push(self.assign_expr()?);
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(")")?;
        }
        let chk: Rc<str> = format!("__{base}_chk").into();
        let callee = match self.lookup(&chk) {
            Some(Sym::Global(sym, ty @ Type::Func(_))) => Expr::new(ExprKind::Global(sym.clone()), ty.clone(), loc),
            _ => {
                self.unit.func_types.entry(chk.clone()).or_insert_with(|| f.clone());
                Expr::new(ExprKind::Global(chk), Type::Func(f.clone()), loc)
            }
        };
        let ft = callee.ty.func().cloned().expect("a function");
        let call = self.finish_call(self.rvalue(callee), ft, args, loc)?;
        // `memcpy`, `memmove` and `memset` without the check when the length
        // is a constant within the size of the object, as clang does.
        if let ExprKind::Call(_, _, args) = &call.kind
            && matches!(base, "memcpy" | "memmove" | "memset")
            && let [_, _, n, size] = &args[..]
            && let (Some(n), Some(size)) = (consteval::eval(n, &self.types), consteval::eval(size, &self.types))
            && let (consteval::Const::Int(n), consteval::Const::Int(size)) = (n, size)
            && (n & self.size_mask()) <= (size & self.size_mask())
        {
            let plain = self.library_function(base, loc).expect("known");
            let pf = plain.ty.func().cloned().expect("a function");
            let args = args[..3].to_vec();
            return self.finish_call(self.rvalue(plain), pf, args, loc).map(Some);
        }
        Ok(Some(call))
    }

    fn size_mask(&self) -> u128 {
        if self.size_of(&self.size_type()) == 4 { u32::MAX as u128 } else { u64::MAX as u128 }
    }

    /// The length of a string literal a pointer points to, without the
    /// terminator: `None` if not one, or with a null character inside.
    pub(super) fn literal_length(&self, e: &Expr) -> Option<u64> {
        Some(self.literal_bytes(e)?.iter().position(|&b| b == 0)? as u64)
    }

    /// The bytes of a string literal from where a pointer points to in it,
    /// the terminator included.
    pub(super) fn literal_bytes(&self, e: &Expr) -> Option<&[u8]> {
        let mut e = e;
        let mut offset = 0u64;
        loop {
            match &e.kind {
                ExprKind::Cast(x) | ExprKind::Decay(x) => e = x,
                ExprKind::PtrAdd(x, i, 1) => {
                    offset += u64::try_from(consteval::int(i, &self.types)?).ok()?;
                    e = x;
                }
                ExprKind::Str(id) => {
                    let s = &self.unit.strings[*id as usize];
                    if s.elem != 1 {
                        return None;
                    }
                    return s.bytes.get(offset as usize..);
                }
                _ => return None,
            }
        }
    }

    /// The type of the checking function of the C library of a builtin
    /// (`__memcpy_chk` for `__builtin___memcpy_chk`).
    fn checking_function(&mut self, base: &str) -> Option<Rc<FuncType>> {
        let p = Type::ptr(Type::Void);
        let s = Type::ptr(self.char_type());
        let z = self.size_type();
        let va = match self.va_list_type() {
            Type::Array(e, _) => Type::Ptr(e),
            t => t,
        };
        let (ret, params, variadic) = match base {
            "memcpy" | "memmove" | "mempcpy" => (p.clone(), vec![p.clone(), p, z.clone(), z], false),
            "memset" => (p.clone(), vec![p, INT, z.clone(), z], false),
            "memccpy" => (p.clone(), vec![p.clone(), p, INT, z.clone(), z], false),
            "strcpy" | "stpcpy" | "strcat" => (s.clone(), vec![s.clone(), s, z], false),
            "strncpy" | "stpncpy" | "strncat" => (s.clone(), vec![s.clone(), s, z.clone(), z], false),
            "strlcpy" | "strlcat" => (z.clone(), vec![s.clone(), s, z.clone(), z], false),
            "snprintf" => (INT, vec![s.clone(), z.clone(), INT, z, s], true),
            "sprintf" => (INT, vec![s.clone(), INT, z, s], true),
            "vsnprintf" => (INT, vec![s.clone(), z.clone(), INT, z, s, va], false),
            "vsprintf" => (INT, vec![s.clone(), INT, z, s, va], false),
            "printf" => (INT, vec![INT, s], true),
            "fprintf" => (INT, vec![p, INT, s], true),
            "vprintf" => (INT, vec![INT, s, va], false),
            "vfprintf" => (INT, vec![p, INT, s, va], false),
            _ => return None,
        };
        Some(Rc::new(FuncType { ret, params, variadic, prototyped: true, conv: self.own_convention(variadic) }))
    }

    /// `__builtin_constant_p(e)`: 1 for a constant of the front-end (of the
    /// addresses, only that of a string literal), 0 for
    /// an expression with side effects or of a type other than an integer
    /// or a pointer, and where C wants a constant (`case`, the condition of
    /// `__builtin_choose_expr`...); else whether it is one once the module is
    /// optimized ([`crate::fortify`]), as clang has it from `-O1` on.
    pub(super) fn constant_p(&mut self, e: Expr, loc: Loc) -> Expr {
        let e = self.rvalue(e);
        if e.ty.is_complex() {
            return Expr::int(crate::complex::parts(&e, &self.types).is_some().into(), INT, loc);
        }
        match consteval::eval(&e, &self.types) {
            Some(consteval::Const::Addr(symbol, offset)) => {
                let literal = offset == 0 && symbol.starts_with(".L.str.");
                return Expr::int(literal.into(), INT, loc);
            }
            Some(_) => return Expr::int(1, INT, loc),
            None => {}
        }
        let scalar = (e.ty.is_integer() && !e.ty.is_wide_int()) || e.ty.is_pointer();
        if has_side_effects(&e) || !scalar || self.fctx.is_none() || self.wants_constant {
            return Expr::int(0, INT, loc);
        }
        let f = Rc::new(FuncType {
            ret: INT,
            params: vec![e.ty.clone()],
            variadic: false,
            prototyped: true,
            conv: self.own_convention(false),
        });
        let callee = self.rvalue(Expr::new(ExprKind::Global(CONSTANT_P.into()), Type::Func(f.clone()), loc));
        Expr::new(ExprKind::Call(Box::new(callee), f, vec![e]), INT, loc)
    }

    // --- Sizes of objects ---

    /// `__builtin_object_size(e, ty)` (`__builtin_dynamic_object_size`
    /// with `dynamic`), a `size_t`: see the module.
    pub(super) fn object_size(&mut self, e: &Expr, ty: u8, dynamic: bool, loc: Loc) -> Expr {
        let size_t = self.size_type();
        let mut inner = e;
        while let ExprKind::Cast(x) = &inner.kind {
            inner = x;
        }
        // A parameter with `pass_object_size`: the size its caller passed.
        if let ExprKind::Local(id) = inner.kind
            && let Some(ctx) = &self.fctx
            && let Some(&(_, hidden, n)) = ctx.sizes.iter().find(|s| s.0 == id)
            && compatible_sizes(n, ty)
        {
            return Expr::new(ExprKind::Local(hidden), size_t, loc);
        }
        let unknown = if ty & 2 != 0 { 0 } else { self.size_mask() };
        if has_side_effects(e) {
            return Expr::int(unknown, size_t, loc);
        }
        if let Some(size) = self.pointee_place(e).and_then(|p| self.size_left(&p, ty)) {
            return Expr::int(size as u128, size_t, loc);
        }
        if ty == 3 || self.fctx.is_none() {
            return Expr::int(unknown, size_t, loc);
        }
        let f = Rc::new(FuncType {
            ret: size_t.clone(),
            params: vec![Type::ptr(Type::Void), INT],
            variadic: false,
            prototyped: true,
            conv: self.own_convention(false),
        });
        self.unit.func_types.entry(OBJECT_SIZE.into()).or_insert_with(|| f.clone());
        let callee = self.rvalue(Expr::new(ExprKind::Global(OBJECT_SIZE.into()), Type::Func(f.clone()), loc));
        let p = self.cast(e.clone(), &Type::ptr(Type::Void));
        let kind = Expr::int(u128::from(ty | (dynamic as u8) << 2), INT, loc);
        Expr::new(ExprKind::Call(Box::new(callee), f, vec![p, kind]), size_t, loc)
    }

    /// The bytes left after the place, as clang's front-end computes them.
    fn size_left(&self, p: &Place, ty: u8) -> Option<u64> {
        let end = if ty & 1 == 0 || !p.valid || p.sub.is_none() {
            if ty == 3 && !p.valid {
                return None;
            }
            i64::try_from(p.whole?).ok()?
        } else {
            let (start, size, trailing) = p.sub?;
            if ty == 1 && p.whole.is_none() && trailing {
                return None;
            }
            start + i64::try_from(size).ok()?
        };
        Some(if p.offset < 0 || end <= p.offset { 0 } else { (end - p.offset) as u64 })
    }

    /// Where a pointer points, when the front-end knows.
    fn pointee_place(&self, p: &Expr) -> Option<Place> {
        match &p.kind {
            ExprKind::Cast(x) if x.ty.is_pointer() => self.pointee_place(x),
            // A flexible member has what its object has after it.
            ExprKind::Addr(x) | ExprKind::Decay(x) if matches!(x.ty, Type::Array(_, None)) => {
                let pl = self.object_place(x).filter(|pl| pl.whole.is_some())?;
                Some(Place { sub: None, valid: false, ty: None, ..pl })
            }
            ExprKind::Addr(x) => {
                let mut pl = self.object_place(x)?;
                pl.ty = Some(x.ty.clone());
                Some(pl)
            }
            ExprKind::Decay(x) if matches!(x.ty, Type::Array(..)) => {
                let mut pl = self.object_place(x)?;
                let Type::Array(elem, Some(_)) = &x.ty else { return None };
                let size = self.types.size(&x.ty);
                let trailing = pl.sub.is_some_and(|s| s.0 == pl.offset && s.1 == size && s.2);
                pl.sub = Some((pl.offset, size, trailing));
                pl.ty = Some((**elem).clone());
                Some(pl)
            }
            ExprKind::PtrAdd(q, i, scale) => {
                let k = consteval::int(i, &self.types)?;
                let mut pl = self.pointee_place(q)?;
                if pl.ty.as_ref() != q.ty.pointee() {
                    pl.valid = false;
                }
                pl.offset = pl.offset.checked_add(k.checked_mul(i64::try_from(*scale).ok()?)?)?;
                Some(pl)
            }
            _ => None,
        }
    }

    /// Where an object (an lvalue) is.
    fn object_place(&self, x: &Expr) -> Option<Place> {
        let whole = |size: Option<u64>| Some(Place { whole: size, offset: 0, sub: None, valid: true, ty: None });
        let complete = |t: &Type| {
            (self.types.is_complete(t) && !t.is_variably_modified() && !t.is_func()).then(|| self.types.size(t))
        };
        match &x.kind {
            ExprKind::Local(id) | ExprKind::CompoundLocal(id, _) => {
                let ctx = self.fctx.as_ref()?;
                whole(Some(complete(&ctx.locals.get(*id as usize)?.ty)?))
            }
            // With the elements its initializer gives a flexible member.
            ExprKind::Global(sym) => {
                let size = complete(&x.ty)?;
                let init = self.globals.get(sym).and_then(|g| self.unit.globals[g.index].init.as_ref());
                whole(Some(init.map_or(size, |init| init.extent(size, &self.types))))
            }
            ExprKind::Str(id) => whole(Some(self.unit.strings[*id as usize].bytes.len() as u64)),
            ExprKind::Member(b, f) if f.bits.is_none() => {
                let mut pl = self.object_place(b)?;
                pl.offset = pl.offset.checked_add(i64::try_from(f.offset).ok()?)?;
                let trailing = match &b.ty {
                    Type::Record(id) => {
                        let r = self.types.record(*id);
                        f.ty.is_array() && !r.union && !r.fields.iter().any(|g| g.offset > f.offset)
                    }
                    _ => false,
                };
                pl.sub = Some((pl.offset, self.types.size(&f.ty), trailing));
                pl.ty = Some(f.ty.clone());
                Some(pl)
            }
            ExprKind::Deref(p) => match self.pointee_place(p) {
                // An object read as one of another type (a structure at the
                // start of an array of characters): its members say nothing
                // of the bytes there are, as with clang.
                Some(mut pl) => {
                    pl.valid &= pl.ty.as_ref() == p.ty.pointee();
                    Some(pl)
                }
                None => Some(Place { whole: None, offset: 0, sub: None, valid: true, ty: p.ty.pointee().cloned() }),
            },
            _ => None,
        }
    }
}

/// A number in base 36, as the substitutions of C++ write them.
fn base36(mut n: usize) -> String {
    let digits = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = vec![];
    loop {
        out.push(digits[n % 36]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).expect("digits")
}
