//! Expressions: parsed by precedence and checked as they are built, with the
//! conversions of C made explicit.

use super::*;
use crate::consteval::Const;
use crate::pp::unescape_wide;

pub(super) fn mk(kind: ExprKind, ty: Type, loc: Loc) -> Expr {
    Expr::new(kind, ty, loc)
}

pub(super) fn bx(e: Expr) -> Box<Expr> {
    Box::new(e)
}

/// The precedence of a binary operator, and the operator.
fn binary_op(t: &Token) -> Option<(u8, &'static str)> {
    if t.kind != Kind::Punct {
        return None;
    }
    Some(match &*t.text {
        "||" => (1, "||"),
        "&&" => (2, "&&"),
        "|" => (3, "|"),
        "^" => (4, "^"),
        "&" => (5, "&"),
        "==" => (6, "=="),
        "!=" => (6, "!="),
        "<" => (7, "<"),
        ">" => (7, ">"),
        "<=" => (7, "<="),
        ">=" => (7, ">="),
        "<<" => (8, "<<"),
        ">>" => (8, ">>"),
        "+" => (9, "+"),
        "-" => (9, "-"),
        "*" => (10, "*"),
        "/" => (10, "/"),
        "%" => (10, "%"),
        _ => return None,
    })
}

fn arith_op(op: &str) -> Option<BinOp> {
    Some(match op {
        "+" => BinOp::Add,
        "-" => BinOp::Sub,
        "*" => BinOp::Mul,
        "/" => BinOp::Div,
        "%" => BinOp::Rem,
        "<<" => BinOp::Shl,
        ">>" => BinOp::Shr,
        "&" => BinOp::And,
        "|" => BinOp::Or,
        "^" => BinOp::Xor,
        "==" => BinOp::Eq,
        "!=" => BinOp::Ne,
        "<" => BinOp::Lt,
        "<=" => BinOp::Le,
        ">" => BinOp::Gt,
        ">=" => BinOp::Ge,
        _ => return None,
    })
}

/// The type the integer promotions give the value of a bit-field, when it
/// is not that of its member: `int` for one of `unsigned int` or of a wider
/// type narrower than `int` (32 bits on every target), which holds all its
/// values (C17 6.3.1.1p2: `-1 < s.f` is true), and `int` or `unsigned int`
/// for one of 32 bits of a wider type (`long f : 32`), as clang and GCC do.
/// A wider one has the type of its member, and so has a `_BitInt` (C23
/// 6.3.1.1p2). The value of an assignment to a bit-field, of `++` or `--`
/// before one and of a comma that ends with one is promoted as it is, as
/// with clang, and that of a statement expression, as with GCC; what is not
/// computed with has the type of the member (`typeof((0, s.f))`).
fn promoted_bit_field(e: &Expr) -> Option<Type> {
    let f = match &e.kind {
        ExprKind::Member(_, f) => f,
        ExprKind::Assign(x, _)
        | ExprKind::CompoundAssign(_, x, ..)
        | ExprKind::IncDec(true, _, x, _)
        | ExprKind::Comma(_, x) => return promoted_bit_field(x),
        ExprKind::StmtExpr(stmts) => {
            let Some(Stmt::Expr(x)) = stmts.last() else { return None };
            return promoted_bit_field(x);
        }
        _ => return None,
    };
    let Type::Int(kind, signed, _) = &e.ty else { return None };
    let (_, width) = f.bits?;
    let ty = match width {
        _ if *kind < IntKind::Int || matches!(kind, IntKind::BitInt(_)) => return None,
        0..32 => INT,
        32 => Type::int(IntKind::Int, *signed),
        _ => return None,
    };
    (ty != e.ty).then_some(ty)
}

/// Whether a pointer is a null pointer constant (C17 6.3.2.3p3): an integer
/// constant 0 cast to `void *`, without qualifiers.
fn is_null_constant(e: &Expr) -> bool {
    matches!(e.kind, ExprKind::Int(0)) && matches!(&e.ty, Type::Ptr(t) if matches!(**t, Type::Void))
}

/// What [`Parser::assign_conv`] is told of for the arguments of a call.
const ARGUMENT: &str = "argument passing";

impl Parser {
    // --- Conversions ---

    /// An expression used for its value: arrays and functions decay to
    /// pointers; a bit-field is promoted ([`promoted_bit_field`]); an
    /// `_Atomic` object is read, as a value of the type inside.
    pub(super) fn rvalue(&self, e: Expr) -> Expr {
        if let Some(ty) = promoted_bit_field(&e) {
            return self.cast(e, &ty);
        }
        match &e.ty {
            Type::Atomic(t) => {
                let (ty, loc) = ((**t).clone(), e.loc);
                mk(ExprKind::Atomic(AtomicOp::Load, Some(bx(e)), vec![]), ty, loc)
            }
            // The elements of a const or volatile array are so; those of an
            // array declared with the name of a type aligned below its type
            // are pointed to as that name ([`Type::Aligned`]).
            Type::Array(elem, _) | Type::Vla(elem, _) if e.cv() != Cv::NONE || !self.named_align_of(&e).is_none() => {
                let below = self.types.named_below(elem, self.named_align_of(&e));
                let ty = Type::ptr_to_aligned((**elem).clone(), e.cv(), below);
                let loc = e.loc;
                mk(ExprKind::Decay(bx(e)), ty, loc)
            }
            Type::Array(..) | Type::Vla(..) | Type::Func(_) => {
                let ty = e.ty.decay();
                let loc = e.loc;
                mk(ExprKind::Decay(bx(e)), ty, loc)
            }
            _ => e,
        }
    }

    /// As [`Parser::rvalue`], but a bit-field keeps the type of its member.
    fn unpromoted(&self, e: Expr) -> Expr {
        if promoted_bit_field(&e).is_some() { e } else { self.rvalue(e) }
    }

    /// Converts a value to a type, folding constants. Between two types that
    /// only differ by `const` or by their enumerations, the value is the same
    /// and has the type asked.
    pub(super) fn cast(&self, e: Expr, to: &Type) -> Expr {
        if &e.ty == to {
            return Expr { ty: to.clone(), ..e };
        }
        if let ExprKind::Int(v) = e.kind
            && (to.is_integer() || to.is_pointer())
        {
            let v = if e.ty.is_integer() || e.ty.is_pointer() {
                consteval::normalize(v, to, &self.types)
            } else {
                return mk(ExprKind::Cast(bx(e.clone())), to.clone(), e.loc);
            };
            return Expr::int(v, to.clone(), e.loc);
        }
        // A constant `float` made a `double`, or one rounded to a `float`,
        // as clang folds them (a NaN keeps its sign).
        if let ExprKind::Float(f) = e.kind
            && matches!(e.ty, Type::Float | Type::Double(false) | Type::Half(_))
            && matches!(*to, Type::Float | Type::Double(false) | Type::Half(_))
        {
            let r = if f.is_nan() || (e.ty == DOUBLE && *to == DOUBLE) { f } else { consteval::rounded(f, to) };
            // Where the environment of floats is accessed, a rounding is
            // done when the program runs.
            if r == f || f.is_nan() || !self.computed_at_run() {
                return mk(ExprKind::Float(r), to.clone(), e.loc);
            }
        }
        let loc = e.loc;
        mk(ExprKind::Cast(bx(e)), to.clone(), loc)
    }

    /// A value of type `_Float16` in an operation: a `float`
    /// ([`Builtin::HalfIn`]).
    fn half_in(&self, e: Expr) -> Expr {
        let loc = e.loc;
        match e.kind {
            ExprKind::Float(_) => self.cast(e, &Type::Float),
            _ => mk(ExprKind::Builtin(Builtin::HalfIn, vec![e]), Type::Float, loc),
        }
    }

    /// The operands and the type an operation of arithmetic on `ty` is done
    /// in: `float` for `_Float16`.
    fn operands(&self, a: Expr, b: Expr, ty: &Type) -> (Expr, Expr) {
        let (a, b) = (self.cast(a, ty), self.cast(b, ty));
        if ty.is_half() { (self.half_in(a), self.half_in(b)) } else { (a, b) }
    }

    /// The conversion of an assignment (and of arguments, returns and
    /// initializers).
    pub(super) fn assign_conv(&self, e: Expr, to: &Type, what: &str) -> Result<Expr> {
        let e = self.rvalue(e);
        self.check_conversion(&e, to.value(), what)?;
        self.assign_unsaid(e, to, what)
    }

    /// [`Parser::assign_conv`], but nothing is said of the pointers
    /// converted: the values of the atomic builtins of GCC, which converts
    /// them so.
    pub(super) fn assign_unsaid(&self, e: Expr, to: &Type, what: &str) -> Result<Expr> {
        let (e, to) = (self.rvalue(e), to.value());
        let bad = || {
            err(
                e.loc,
                format!("incompatible types in {what}: '{}' to '{}'", self.types.name(&e.ty), self.types.name(to)),
            )
        };
        match to {
            t if t.is_complex() || e.ty.is_complex() => {
                if t.is_number() && e.ty.is_number() {
                    Ok(self.cast_complex(e, to))
                } else {
                    bad()
                }
            }
            Type::Record(id) => match &e.ty {
                Type::Record(eid) if eid == id => Ok(e),
                _ if what == ARGUMENT && self.types.transparent.contains(id) => {
                    self.transparent_argument(e.clone(), to, *id).map_or_else(bad, Ok)
                }
                _ => bad(),
            },
            Type::Vector(..) => {
                if self.lax_vector(&e.ty, to) {
                    Ok(self.cast(e, to))
                } else {
                    bad()
                }
            }
            t if t.is_arith() => {
                if e.ty.is_arith() || (t.is_integer() && e.ty.is_pointer()) {
                    Ok(self.cast(e, to))
                } else {
                    bad()
                }
            }
            Type::Ptr(_) => {
                // Other pointers are converted, as GCC did before its version
                // 14; a call by this one would be wrong.
                if self.types.differ_by_convention(&e.ty, to) {
                    let functions = "one is for functions 'ms_abi', the other for functions 'sysv_abi'";
                    err(e.loc, format!("incompatible pointers in {what}: {functions}"))
                } else if e.ty.is_pointer() || e.ty.is_integer() {
                    Ok(self.cast(e, to))
                } else {
                    bad()
                }
            }
            _ => bad(),
        }
    }

    /// The argument `e` of a function of the processor. RYVEX has the
    /// pointers of these as pointers to `void`, whatever their headers say
    /// they point to: no more is said of another pointer.
    pub(super) fn intrinsic_argument(&self, e: Expr, to: &Type) -> Result<Expr> {
        let e = self.rvalue(e);
        if to.is_pointer() && e.ty.is_pointer() {
            self.assign_unsaid(e, to, ARGUMENT)
        } else {
            self.assign_conv(e, to, ARGUMENT)
        }
    }

    /// Says what there is to say of the conversion of the value `e` to `to`,
    /// where one of them is a pointer ([`crate::conversions`]).
    fn check_conversion(&self, e: &Expr, to: &Type, what: &str) -> Result<()> {
        let kind = match (to, &e.ty) {
            // Any pointer is true or false; `nullptr` is no integer.
            (Type::Int(IntKind::Bool, ..), Type::Ptr(_)) => None,
            (Type::Int(..), Type::Ptr(_)) => Some(conversions::Kind::Integers),
            (Type::Ptr(_), Type::Int(..)) => {
                (!matches!(e.kind, ExprKind::Int(0))).then_some(conversions::Kind::Integers)
            }
            (Type::Ptr(_), Type::Ptr(_)) if is_null_constant(e) || self.is_nullptr_type(&e.ty) => None,
            (Type::Ptr(x), Type::Ptr(y)) => self.types.pointers_differ(x, y),
            _ => None,
        };
        let Some(kind) = kind else { return Ok(()) };
        let problem = match kind {
            conversions::Kind::Pointers | conversions::Kind::Functions => {
                format!("incompatible pointer types in {what}")
            }
            conversions::Kind::Integers if to.is_pointer() => format!("integer to pointer without a cast in {what}"),
            conversions::Kind::Integers => format!("pointer to integer without a cast in {what}"),
            conversions::Kind::Qualifiers => format!("qualifiers discarded in {what}"),
            conversions::Kind::Nameless => unreachable!("no conversion"),
        };
        self.say(kind, e.loc, || format!("{problem}: '{}' to '{}'", self.types.name(&e.ty), self.types.name(to)))
    }

    /// Says `text` of the place `loc`, where there is to be something said of
    /// its kind: an error or a warning.
    pub(super) fn say(&self, kind: conversions::Kind, loc: Loc, text: impl Fn() -> String) -> Result<()> {
        // What the pragmas before the last token read say, or the options.
        let before = self.diagnostics.partition_point(|(at, ..)| *at < self.pos);
        let said = before.checked_sub(1).map_or(self.dialect.conversions, |i| self.diagnostics[i].1);
        let say = said.of(kind);
        if say == Say::Nothing {
            return Ok(());
        }
        if self.system_files.get(self.said_lines.place(loc).file as usize).copied().unwrap_or(false) {
            self.unsaid.set(true);
            return Ok(());
        }
        let text = format!("{} [{}]", text(), kind.option());
        if say == Say::Error {
            return err(loc, text);
        }
        let said = (loc, text);
        let mut warnings = self.warnings.borrow_mut();
        if !warnings.contains(&said) {
            warnings.push(said);
        }
        Ok(())
    }

    /// The argument `e` of a parameter of the type `to`, a transparent
    /// union, by the first member it may be assigned to: a pointer to `void`
    /// and a null pointer constant to any pointer, another to one that
    /// points to a compatible type, `const` or not, or to `void`, as clang
    /// has it. None where there is no such member.
    fn transparent_argument(&self, e: Expr, to: &Type, id: u32) -> Option<Expr> {
        let null = matches!(e.kind, ExprKind::Int(0)) && (e.ty.is_integer() || is_null_constant(&e));
        let takes = |f: &Field| match (f.ty.unqualified(), e.ty.unqualified()) {
            (Type::Ptr(_), _) if null => true,
            (Type::Ptr(x), Type::Ptr(y)) => {
                let (to, from) = (x.unqualified(), y.unqualified());
                from.is_void()
                    || (x.cv().or(y.cv()) == x.cv())
                        && (to.is_void() && !from.is_func() || self.types.compatible(to, from))
            }
            (t, of) => t.is_arith() && of.is_arith(),
        };
        let member = self.types.record(id).fields.iter().find(|f| takes(f))?;
        let ty = member.ty.value().clone();
        Some(self.union_of(self.cast(e, &ty), to))
    }

    /// The value of the union `ty` whose member of the type of `e` is `e`.
    fn union_of(&self, e: Expr, ty: &Type) -> Expr {
        let loc = e.loc;
        let whole = e.ty.is_aggregate_value();
        let kind = if whole { InitKind::Copy(e) } else { InitKind::Scalar(e, None) };
        mk(ExprKind::Union(Box::new(Init { items: vec![InitItem { offset: 0, kind }] })), ty.clone(), loc)
    }

    /// Whether a value of type `from` becomes a vector of type `to` without
    /// a cast, its bytes kept: a vector of the same size whose elements are
    /// those of `to` but for their sign, or any vector of integers of the
    /// same size where `to` is one, as clang has it.
    pub(super) fn lax_vector(&self, from: &Type, to: &Type) -> bool {
        let (Some((a, n)), Some((b, m))) = (from.vector(), to.vector()) else { return false };
        if self.types.size(from) != self.types.size(to) {
            return false;
        }
        a.is_integer() && b.is_integer()
            || n == m && a.is_float() == b.is_float() && self.types.size(a) == self.types.size(b)
    }

    /// The vector of signed integers a comparison of vectors of type `vty`
    /// gives: of their number, each of the size of theirs.
    fn mask_type(&self, vty: &Type) -> Type {
        let (elem, n) = vty.vector().expect("a vector");
        let kind = match self.types.size(elem) {
            1 => IntKind::Char,
            2 => IntKind::Short,
            4 => IntKind::Int,
            _ if self.long32() => IntKind::LongLong,
            _ => IntKind::Long,
        };
        self.types.vector_of(Type::int(kind, true), n)
    }

    /// An operand of an operation on vectors of type `vty`: a vector of its
    /// size whose elements differ from its own by their sign at most (taken
    /// as `vty`), or a scalar converted to the type of its elements and
    /// given to every element ([`ExprKind::Splat`]). A float does not
    /// become an integer element, and a scalar whose value may not be one of
    /// the elements' type is refused, but for the count of a shift.
    fn vector_operand(&self, e: Expr, vty: &Type, op: &str) -> Result<Expr> {
        let (elem, n) = vty.vector().expect("a vector");
        let bad = |e: &Expr| {
            err(e.loc, format!("invalid operand of '{op}' on '{}': '{}'", self.types.name(vty), self.types.name(&e.ty)))
        };
        if let Some((other, m)) = e.ty.vector() {
            if e.ty == *vty {
                return Ok(e);
            }
            let same = m == n && other.is_float() == elem.is_float() && self.types.size(other) == self.types.size(elem);
            return if same { Ok(self.cast(e, vty)) } else { bad(&e) };
        }
        if !e.ty.is_arith() || e.ty.is_float() && elem.is_integer() {
            return bad(&e);
        }
        if !matches!(op, "<<" | ">>" | "<<=" | ">>=") && !self.keeps_value(&e, elem) {
            let (from, to) = (self.types.name(&e.ty), self.types.name(elem));
            return err(
                e.loc,
                format!(
                    "a '{from}' as every element of a '{}' may lose a part of its value: convert it to '{to}'",
                    self.types.name(vty)
                ),
            );
        }
        let loc = e.loc;
        let s = self.cast(e, elem);
        Ok(mk(ExprKind::Splat(bx(s)), vty.clone(), loc))
    }

    /// Whether a scalar is one of the values of `elem`, the type of the
    /// elements of a vector: a constant by its value, another by its type,
    /// as GCC and clang have it. What one of the two alone takes is taken:
    /// an `unsigned` for elements that are `int`, a `long double`.
    fn keeps_value(&self, e: &Expr, elem: &Type) -> bool {
        let bits = |t: &Type| 8 * self.types.size(t);
        // What an integer of the type of the elements, or of its bits, holds.
        let digits = match elem {
            Type::Half(_) => 11,
            Type::Float => 24,
            Type::Double(_) => 53,
            t => bits(t),
        };
        let Some(value) = consteval::eval(e, &self.types) else {
            return if e.ty.is_integer() {
                let sign = u64::from(elem.is_float() && e.ty.is_signed());
                e.ty.is_bool() || bits(&e.ty) - sign <= digits
            } else {
                self.types.is_quad(&e.ty) || bits(&e.ty) <= bits(elem)
            };
        };
        let kept = |to: &Type, from: &Type| {
            let there = consteval::cast(value.clone(), from, to, &self.types);
            there.and_then(|v| consteval::cast(v, to, from, &self.types)).is_some_and(|v| same(&v, &value))
        };
        if kept(elem, &e.ty) {
            return true;
        }
        // An element of the other sign holds it: 200 where they are `char`.
        match value {
            Const::Int(v) if elem.is_integer() && (e.ty.is_signed() || v >> 127 == 0) => {
                (-(1i128 << (bits(elem) - 1))..1i128 << bits(elem)).contains(&(v as i128))
            }
            _ => false,
        }
    }

    /// An operation on vectors, one of the operands at least being one:
    /// element by element, a scalar operand in every element. A comparison
    /// gives a vector of signed integers ([`Parser::mask_type`]).
    fn vector_binary(&self, op: &str, a: Expr, b: Expr, loc: Loc) -> Result<Expr> {
        if op == "&&" || op == "||" {
            return err(loc, format!("'{op}' on vectors is not supported in C"));
        }
        let bop = arith_op(op).expect("a binary operator");
        let vty = if a.ty.is_vector() { a.ty.clone() } else { b.ty.clone() };
        let a = self.vector_operand(a, &vty, op)?;
        let b = self.vector_operand(b, &vty, op)?;
        let (elem, _) = vty.vector().expect("a vector");
        let integer_only = matches!(bop, BinOp::Rem | BinOp::Shl | BinOp::Shr | BinOp::And | BinOp::Or | BinOp::Xor);
        if integer_only && !elem.is_integer() {
            return err(loc, format!("invalid operands to '{op}': vectors of '{}'", self.types.name(elem)));
        }
        let rty = if bop.is_comparison() { self.mask_type(&vty) } else { vty };
        Ok(mk(ExprKind::Binary(bop, bx(a), bx(b)), rty, loc))
    }

    /// The default argument promotions.
    pub(super) fn promote_arg(&self, e: Expr) -> Expr {
        let e = self.rvalue(e);
        match &e.ty {
            // clang passes a `_Float16` as it is.
            Type::Float | Type::Half(true) => self.cast(e, &DOUBLE),
            t if t.is_integer() => {
                let p = promote(t);
                self.cast(e, &p)
            }
            _ => e,
        }
    }

    pub(super) fn is_lvalue(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Local(_) | ExprKind::Deref(_) | ExprKind::Str(_) | ExprKind::CompoundLocal(..) => true,
            ExprKind::Global(_) => !e.ty.is_func(),
            ExprKind::Member(b, _) => Self::is_lvalue(b),
            _ => false,
        }
    }

    fn check_assignable(&self, e: &Expr, what: &str) -> Result<()> {
        if !Self::is_lvalue(e) || e.ty.is_array() || e.ty.is_func() {
            return err(e.loc, format!("the operand of {what} is not a modifiable lvalue"));
        }
        if !self.types.is_complete(&e.ty) {
            return err(e.loc, format!("{what} of an incomplete type"));
        }
        if e.constant {
            return err(e.loc, format!("{what} of a const object"));
        }
        if let Some(name) = self.const_member(&e.ty) {
            return err(e.loc, format!("{what} of a '{}', whose member '{name}' is const", self.types.name(&e.ty)));
        }
        Ok(())
    }

    /// The name of a member declared `const` of a structure or union, or of a
    /// member of it that is one, at any depth: an object of that type is not
    /// assigned whole (C17 6.3.2.1p1). Not of the elements of an array, which
    /// clang does not look at.
    fn const_member(&self, t: &Type) -> Option<Rc<str>> {
        let Type::Record(id) = t.value() else { return None };
        self.types.record(*id).fields.iter().find_map(|f| match f.quals.constant & 1 {
            0 => self.const_member(&f.ty),
            _ => Some(f.name.clone().unwrap_or_default()),
        })
    }

    pub(super) fn elem_size(&self, ptr: &Type) -> u64 {
        match ptr.pointee() {
            Some(t) if t.is_void() || t.is_func() => 1,
            Some(t) => self.types.size(t),
            None => 1,
        }
    }

    /// The size of what a pointer points to when it is an array of
    /// variable length: its hidden local, as a value of the type of the
    /// differences of pointers.
    fn elem_size_at_run(&self, ptr: &Type, loc: Loc) -> Option<Expr> {
        let Some(Type::Vla(_, id)) = ptr.pointee() else { return None };
        let local = mk(ExprKind::Local(*id), self.size_type(), loc);
        Some(self.cast(local, &self.ptrdiff_type()))
    }

    /// An index scaled by the size of what a pointer points to, when only
    /// the program knows it: the index times it, and 1 for the scale.
    fn scaled(&self, ptr: &Type, i: Expr, size: u64) -> (Expr, u64) {
        match self.elem_size_at_run(ptr, i.loc) {
            Some(s) => {
                let (ty, loc) = (i.ty.clone(), i.loc);
                (mk(ExprKind::Binary(BinOp::Mul, bx(i), bx(s)), ty, loc), 1)
            }
            None => (i, size),
        }
    }

    /// The evaluation of an expression only its type is asked of, when it
    /// does something: C evaluates the operands of `sizeof` and `typeof`
    /// whose type has a variable length.
    pub(super) fn evaluated(&mut self, e: Expr) -> Option<Expr> {
        if !super::fortify::has_side_effects(&e) {
            return None;
        }
        let loc = e.loc;
        let e = self.rvalue(e);
        Some(mk(ExprKind::Cast(bx(e)), Type::Void, loc))
    }

    /// Evaluates the sizes of the types read since `mark` before `e`.
    pub(super) fn with_sizes(&mut self, mark: usize, e: Expr) -> Expr {
        let sizes: Vec<Expr> = self.pending_sizes.drain(mark..).collect();
        sizes.into_iter().rev().fold(e, |e, size| {
            let (ty, loc) = (e.ty.clone(), e.loc);
            mk(ExprKind::Comma(bx(size), bx(e)), ty, loc)
        })
    }

    // --- Expressions by precedence ---

    /// An expression whose value is not used, but for what computing it
    /// does: the read of an `_Atomic` object is done.
    pub(super) fn expr_unused(&mut self) -> Result<Expr> {
        let e = self.expr()?;
        Ok(if e.ty.is_atomic() { self.rvalue(e) } else { e })
    }

    /// Whether the floating operations here are done when the program runs:
    /// in a function, where `#pragma STDC FENV_ACCESS` is `ON`. (The
    /// initializers of static objects are constants all the same, which
    /// [`consteval`] computes.)
    fn computed_at_run(&self) -> bool {
        self.fenv && self.fctx.is_some()
    }

    pub(super) fn expr(&mut self) -> Result<Expr> {
        let mut e = self.assign_expr()?;
        while self.is(",") {
            if e.ty.is_atomic() {
                e = self.rvalue(e);
            }
            let loc = self.loc();
            self.pos += 1;
            let r = self.assign_expr()?;
            let r = self.unpromoted(r);
            let ty = r.ty.clone();
            e = self.within_height(mk(ExprKind::Comma(bx(e), bx(r)), ty, loc))?;
        }
        Ok(e)
    }

    /// The expression, unless its tree is higher than what goes down it has
    /// the stack for: a chain of operators is as high as it is long.
    fn within_height(&self, e: Expr) -> Result<Expr> {
        if e.height > MAX_HEIGHT {
            return err(e.loc, format!("an expression of more than {MAX_HEIGHT} operators in a row"));
        }
        Ok(e)
    }

    pub(super) fn assign_expr(&mut self) -> Result<Expr> {
        self.nested(Parser::assign_expr_within)
    }

    fn assign_expr_within(&mut self) -> Result<Expr> {
        let lhs = self.cond_expr()?;
        if self.at_end() || self.peek().kind != Kind::Punct {
            return Ok(lhs);
        }
        let optext = self.peek().text.clone();
        let op = optext.clone();
        let loc = self.loc();
        let compound = match &*op {
            "=" => None,
            "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => {
                Some(arith_op(&op[..op.len() - 1]).expect("an operator"))
            }
            _ => return Ok(lhs),
        };
        self.pos += 1;
        let rhs = self.assign_expr()?;
        self.check_assignable(&lhs, "an assignment")?;
        let ty = lhs.ty.value().clone();
        let Some(op) = compound else {
            let rhs = self.assign_conv(rhs, &ty, "assignment")?;
            if lhs.ty.is_atomic() {
                return Ok(mk(ExprKind::Atomic(AtomicOp::Store, Some(bx(lhs)), vec![rhs]), ty, loc));
            }
            return Ok(mk(ExprKind::Assign(bx(lhs), bx(rhs)), ty, loc));
        };
        let rhs = self.rvalue(rhs);
        if ty.is_vector() {
            let rhs = self.vector_operand(rhs, &ty, &optext)?;
            let (elem, _) = ty.vector().expect("a vector");
            let integer_only = matches!(op, BinOp::Rem | BinOp::Shl | BinOp::Shr | BinOp::And | BinOp::Or | BinOp::Xor);
            if integer_only && !elem.is_integer() {
                return err(loc, format!("invalid operands to '{optext}'"));
            }
            return Ok(mk(ExprKind::CompoundAssign(op, bx(lhs), bx(rhs), ty.clone(), 0), ty, loc));
        }
        if ty.is_pointer() && matches!(op, BinOp::Add | BinOp::Sub) {
            if !rhs.ty.is_integer() {
                return err(rhs.loc, "invalid operand of pointer arithmetic");
            }
            let size = self.elem_size(&ty);
            let index = self.ptrdiff_type();
            let rhs = self.cast(rhs, &index);
            let (rhs, size) = self.scaled(&ty, rhs, size);
            return Ok(Self::updated(op, lhs, rhs, (index, size), false, loc));
        }
        if ty.is_complex() || rhs.ty.is_complex() {
            return self.complex_assign(op, lhs, rhs, loc);
        }
        let integer_only = matches!(op, BinOp::Rem | BinOp::Shl | BinOp::Shr | BinOp::And | BinOp::Or | BinOp::Xor);
        if !ty.is_arith() || !rhs.ty.is_arith() || integer_only && (!ty.is_integer() || !rhs.ty.is_integer()) {
            return err(loc, format!("invalid operands to '{optext}'"));
        }
        // The value of the place, promoted (see `promoted_bit_field`).
        let value_ty = promoted_bit_field(&lhs).unwrap_or_else(|| ty.clone());
        let comp = if matches!(op, BinOp::Shl | BinOp::Shr) { promote(&value_ty) } else { common(&value_ty, &rhs.ty) };
        let rhs = self.cast(rhs, &comp);
        let (rhs, comp) = if comp.is_half() { (self.half_in(rhs), Type::Float) } else { (rhs, comp) };
        Ok(Self::updated(op, lhs, rhs, (comp, 0), false, loc))
    }

    /// `lhs op= rhs`, the operation in the type `comp`, or on a pointer
    /// scaled by `scale` ([`ExprKind::CompoundAssign`]); on an `_Atomic`
    /// object, one atomic operation, whose value is that from before it with
    /// `old`.
    pub(super) fn updated(op: BinOp, lhs: Expr, rhs: Expr, (comp, scale): (Type, u64), old: bool, loc: Loc) -> Expr {
        let ty = lhs.ty.value().clone();
        if lhs.ty.is_atomic() {
            let op = AtomicOp::Update { op: UpdateOp::Arith(op), comp, scale, old };
            return mk(ExprKind::Atomic(op, Some(bx(lhs)), vec![rhs]), ty, loc);
        }
        mk(ExprKind::CompoundAssign(op, bx(lhs), bx(rhs), comp, scale), ty, loc)
    }

    pub(super) fn cond_expr(&mut self) -> Result<Expr> {
        // `a ? b : c ? d : e`, as many as there are, without going deeper.
        let mut choices = vec![];
        let mut e = loop {
            let c = self.binary(1)?;
            if !self.is("?") {
                break c;
            }
            let loc = self.loc();
            self.pos += 1;
            let c = self.rvalue(c);
            if !c.ty.is_scalar_or_complex() {
                return err(c.loc, "the condition of '?:' must be a scalar");
            }
            // GNU `a ?: b`: `a` is evaluated once, kept in a local.
            let (c, a) = if !self.is(":") {
                (c, self.expr()?)
            } else if self.fctx.is_none() || consteval::eval(&c, &self.types).is_some() {
                (c.clone(), c)
            } else {
                let (ty, loc) = (c.ty.clone(), c.loc);
                let kept =
                    mk(ExprKind::Local(self.add_local(".cond".into(), ty.clone(), 1, false, loc)), ty.clone(), loc);
                (mk(ExprKind::Assign(bx(kept.clone()), bx(c)), ty, loc), kept)
            };
            self.expect(":")?;
            choices.push((c, a, loc));
        };
        for (c, a, loc) in choices.into_iter().rev() {
            e = self.choice(c, a, e, loc)?;
            e = self.within_height(e)?;
        }
        Ok(e)
    }

    /// `c ? a : b`.
    fn choice(&self, c: Expr, a: Expr, b: Expr, loc: Loc) -> Result<Expr> {
        let c = self.as_condition(c);
        let (a, b) = (self.rvalue(a), self.rvalue(b));
        if a.ty != b.ty && (a.ty.is_complex() || b.ty.is_complex()) && a.ty.is_number() && b.ty.is_number() {
            let Some(ty) = common_complex(&a.ty, &b.ty) else {
                return err(loc, "_Complex _Float16 is not supported");
            };
            let (a, b) = (self.cast_complex(a, &ty), self.cast_complex(b, &ty));
            return Ok(mk(ExprKind::Cond(bx(c), bx(a), bx(b)), ty, loc));
        }
        let ty = if a.ty.is_arith() && b.ty.is_arith() {
            common(&a.ty, &b.ty)
        } else if a.ty.is_void() || b.ty.is_void() {
            Type::Void
        } else if a.ty.is_pointer() && b.ty.is_pointer() {
            // A null pointer constant takes the type of the other.
            if self.is_nullptr_type(&a.ty) || is_null_constant(&a) {
                b.ty.clone()
            } else if self.is_nullptr_type(&b.ty) || is_null_constant(&b) {
                a.ty.clone()
            } else {
                self.types.common_pointer(&a.ty, &b.ty)
            }
        } else if a.ty.is_pointer() && b.ty.is_integer() {
            a.ty.clone()
        } else if b.ty.is_pointer() && a.ty.is_integer() {
            b.ty.clone()
        } else if a.ty.is_aggregate_value() && a.ty == b.ty {
            a.ty.clone()
        } else {
            return err(loc, "the operands of '?:' have incompatible types");
        };
        let (a, b) =
            if ty.is_void() || ty.is_aggregate_value() { (a, b) } else { (self.cast(a, &ty), self.cast(b, &ty)) };
        // Of integer constants: a constant itself, that may be the 0 of a
        // null pointer.
        if let (ExprKind::Int(c), ExprKind::Int(_), ExprKind::Int(_)) = (&c.kind, &a.kind, &b.kind)
            && ty.is_integer()
        {
            return Ok(if *c != 0 { a } else { b });
        }
        Ok(mk(ExprKind::Cond(bx(c), bx(a), bx(b)), ty, loc))
    }

    fn binary(&mut self, min: u8) -> Result<Expr> {
        let mut lhs = self.cast_expr()?;
        loop {
            if self.at_end() {
                return Ok(lhs);
            }
            let Some((prec, op)) = binary_op(self.peek()) else { return Ok(lhs) };
            if prec < min {
                return Ok(lhs);
            }
            let loc = self.loc();
            self.pos += 1;
            let rhs = self.binary(prec + 1)?;
            lhs = self.binary_expr(op, lhs, rhs, loc)?;
            lhs = self.within_height(lhs)?;
        }
    }

    /// Checks and builds a binary operation.
    pub(super) fn binary_expr(&self, op: &str, a: Expr, b: Expr, loc: Loc) -> Result<Expr> {
        let (a, b) = (self.rvalue(a), self.rvalue(b));
        if a.ty.is_vector() || b.ty.is_vector() {
            return self.vector_binary(op, a, b, loc);
        }
        let msg = format!("invalid operands to '{op}' ('{}' and '{}')", self.types.name(&a.ty), self.types.name(&b.ty));
        let invalid = || err(loc, msg.clone());
        match op {
            "&&" | "||" => {
                let (a, b) = (self.as_condition(a), self.as_condition(b));
                if !a.ty.is_scalar() || !b.ty.is_scalar() {
                    return invalid();
                }
                let k = if op == "&&" { ExprKind::LogAnd(bx(a), bx(b)) } else { ExprKind::LogOr(bx(a), bx(b)) };
                return Ok(mk(k, INT, loc));
            }
            "+" | "-" if a.ty.is_pointer() || b.ty.is_pointer() => {
                if op == "-" && a.ty.is_pointer() && b.ty.is_pointer() {
                    let size = self.elem_size(&a.ty);
                    if let Some(s) = self.elem_size_at_run(&a.ty, loc) {
                        let bytes = mk(ExprKind::PtrDiff(bx(a), bx(b), 1), self.ptrdiff_type(), loc);
                        return Ok(mk(ExprKind::Binary(BinOp::Div, bx(bytes), bx(s)), self.ptrdiff_type(), loc));
                    }
                    return Ok(mk(ExprKind::PtrDiff(bx(a), bx(b), size), self.ptrdiff_type(), loc));
                }
                let (p, i) = if a.ty.is_pointer() { (a, b) } else { (b, a) };
                if !i.ty.is_integer() || (op == "-" && !p.ty.is_pointer()) {
                    return invalid();
                }
                if op == "-" && i.ty.is_pointer() {
                    return invalid();
                }
                let size = self.elem_size(&p.ty);
                let index = self.ptrdiff_type();
                let mut i = self.cast(i, &index);
                if op == "-" {
                    let l = i.loc;
                    i = mk(ExprKind::Unary(UnOp::Neg, bx(i)), index, l);
                }
                let ty = p.ty.clone();
                let (i, size) = self.scaled(&ty, i, size);
                return Ok(mk(ExprKind::PtrAdd(bx(p), bx(i), size), ty, loc));
            }
            _ => {}
        }
        let bop = arith_op(op).expect("a binary operator");
        if a.ty.is_complex() || b.ty.is_complex() {
            return self.complex_binary(bop, a, b, loc).map_or_else(invalid, Ok);
        }
        if bop.is_comparison() && (a.ty.is_pointer() || b.ty.is_pointer()) {
            let (a, b) = if a.ty.is_pointer() && (b.ty.is_pointer() || b.ty.is_integer()) {
                let ty = a.ty.clone();
                (a, self.cast(b, &ty))
            } else if b.ty.is_pointer() && a.ty.is_integer() {
                let ty = b.ty.clone();
                (self.cast(a, &ty), b)
            } else {
                return invalid();
            };
            return Ok(mk(ExprKind::Binary(bop, bx(a), bx(b)), INT, loc));
        }
        if !a.ty.is_arith() || !b.ty.is_arith() {
            return invalid();
        }
        let integer_only = matches!(bop, BinOp::Rem | BinOp::Shl | BinOp::Shr | BinOp::And | BinOp::Or | BinOp::Xor);
        if integer_only && (!a.ty.is_integer() || !b.ty.is_integer()) {
            return invalid();
        }
        if matches!(bop, BinOp::Shl | BinOp::Shr) {
            let ty = promote(&a.ty);
            let a = self.cast(a, &ty);
            let b = self.cast(b, &ty);
            return Ok(self.fold(mk(ExprKind::Binary(bop, bx(a), bx(b)), ty, loc)));
        }
        let ty = common(&a.ty, &b.ty);
        if ty.is_half() {
            // Compared as they are once rounded.
            if bop.is_comparison() {
                let (a, b) = (self.cast(a, &ty), self.cast(b, &ty));
                let (a, b) = (self.cast(a, &Type::Float), self.cast(b, &Type::Float));
                return Ok(self.fold(mk(ExprKind::Binary(bop, bx(a), bx(b)), INT, loc)));
            }
            let (a, b) = self.operands(a, b, &ty);
            let r = self.fold(mk(ExprKind::Binary(bop, bx(a), bx(b)), Type::Float, loc));
            return Ok(mk(ExprKind::Builtin(Builtin::HalfOf, vec![r]), ty, loc));
        }
        let a = self.cast(a, &ty);
        let b = self.cast(b, &ty);
        let rty = if bop.is_comparison() { INT } else { ty };
        Ok(self.fold(mk(ExprKind::Binary(bop, bx(a), bx(b)), rty, loc)))
    }

    /// Folds an operation on integer constants into a constant; and one of
    /// arithmetic on constants of type `float` or `double`, as clang folds
    /// them wherever they are ([`consteval::arith_float`]): `NAN`, which
    /// is `(0.0f / 0.0f)` without `__GNUC__`, is then the positive NaN of
    /// clang, not the negative one x86 computes. Not where the environment
    /// of floats is accessed ([`Parser::computed_at_run`]).
    fn fold(&self, e: Expr) -> Expr {
        if e.ty.is_integer()
            && let ExprKind::Binary(_, a, b) | ExprKind::LogAnd(a, b) | ExprKind::LogOr(a, b) = &e.kind
            && matches!(a.kind, ExprKind::Int(_))
            && matches!(b.kind, ExprKind::Int(_))
            && let Some(consteval::Const::Int(v)) = consteval::eval(&e, &self.types)
        {
            return Expr::int(v, e.ty.clone(), e.loc);
        }
        if matches!(e.ty, Type::Float | Type::Double(false))
            && !self.computed_at_run()
            && let ExprKind::Binary(op, a, b) = &e.kind
            && let (ExprKind::Float(x), ExprKind::Float(y)) = (&a.kind, &b.kind)
            && a.ty == e.ty
            && b.ty == e.ty
            && let Some(r) = consteval::arith_float(*op, *x, *y, e.ty == Type::Float)
        {
            return mk(ExprKind::Float(r), e.ty.clone(), e.loc);
        }
        e
    }

    fn cast_expr(&mut self) -> Result<Expr> {
        if self.is("(") && self.type_start_at(1) {
            let mark = self.pending_sizes.len();
            let e = self.nested(Parser::cast_expr_typed)?;
            return Ok(self.with_sizes(mark, e));
        }
        self.unary()
    }

    /// A cast or a compound literal, from its `(`.
    fn cast_expr_typed(&mut self) -> Result<Expr> {
        {
            let loc = self.loc();
            self.pos += 1;
            let (ty, quals) = self.qualified_type_name()?;
            self.expect(")")?;
            if self.is("{") {
                let lit = self.compound_literal(ty, quals, loc)?;
                return self.postfix_ops(lit);
            }
            // A cast gives a value.
            let ty = ty.value().clone();
            let e = self.cast_expr()?;
            let e = self.rvalue(e);
            if ty.is_void() {
                return Ok(mk(ExprKind::Cast(bx(e)), Type::Void, loc));
            }
            if ty.is_vector() || e.ty.is_vector() {
                // The same bytes, between vectors and integers of one size.
                let fits = |t: &Type| t.is_vector() || t.is_integer() && !t.is_bool();
                if !fits(&ty) || !fits(&e.ty) || self.types.size(&ty) != self.types.size(&e.ty) {
                    return err(
                        loc,
                        format!(
                            "cannot cast '{}' to '{}': a vector is cast to a vector or an integer of its size",
                            self.types.name(&e.ty),
                            self.types.name(&ty)
                        ),
                    );
                }
                return Ok(mk(ExprKind::Cast(bx(e)), ty, loc));
            }
            if (ty.is_complex() || e.ty.is_complex()) && ty.is_number() && e.ty.is_number() {
                if Self::is_lvalue(&e) && e.ty == ty {
                    return Ok(mk(ExprKind::Cast(bx(e)), ty, loc));
                }
                return Ok(Expr { loc, constant: false, ..self.cast_complex(e, &ty) });
            }
            let ok = (ty.is_scalar() && e.ty.is_scalar() && !(ty.is_float() && e.ty.is_pointer()))
                && !(ty.is_pointer() && e.ty.is_float());
            if !ok {
                if ty.is_record() && e.ty == ty {
                    return Ok(e);
                }
                // The cast to a union of GNU C, of the type of a member.
                if let Type::Record(id) = ty
                    && self.types.record(id).union
                {
                    let of = |f: &Field| f.bits.is_none() && self.types.compatible(f.ty.value(), &e.ty);
                    if self.types.record(id).fields.iter().any(of) {
                        return Ok(Expr { loc, ..self.union_of(e, &ty) });
                    }
                }
                return err(loc, format!("cannot cast '{}' to '{}'", self.types.name(&e.ty), self.types.name(&ty)));
            }
            // A cast gives a value, not the object it reads; and `(void *)`
            // makes a null pointer constant of an integer only.
            let pointer = e.ty.is_pointer() && matches!(e.kind, ExprKind::Int(0)) && ty == Type::ptr(Type::Void);
            // One to `_Float16` rounds to it.
            let rounded = matches!(e.kind, ExprKind::Builtin(Builtin::HalfOf, _));
            if pointer || (Self::is_lvalue(&e) || rounded) && e.ty == ty {
                return Ok(mk(ExprKind::Cast(bx(e)), ty, loc));
            }
            let mut c = self.cast(e, &ty);
            (c.loc, c.constant) = (loc, false);
            Ok(c)
        }
    }

    pub(super) fn type_start_at(&self, k: usize) -> bool {
        match self.peek_at(k) {
            Some(t) => t.kind == Kind::Ident && DECL_START.contains(&&*t.text) || self.is_typedef_name(t),
            None => false,
        }
    }

    /// A compound literal, from its braces: an object of the type `ty`,
    /// qualified and aligned as its type name says (`quals`).
    fn compound_literal(&mut self, ty: Type, quals: Quals, loc: Loc) -> Result<Expr> {
        let named = quals.align;
        if ty.is_vla() {
            return err(loc, "a compound literal of variable length");
        }
        if self.fctx.is_none() {
            let sym = self.fresh(".L.compound");
            let (init, ty) = self.initializer(ty)?;
            let init = self.constant_initializer(init)?;
            self.unit.globals.push(GlobalVar {
                name: sym.clone(),
                ty: ty.clone(),
                linkage: Linkage::Local,
                align: 1,
                init: Some(init),
                loc,
                readonly: quals.constant,
                volatile: quals.volatile,
                quals: quals.chain(),
            });
            self.globals.insert(sym.clone(), GlobalState { index: self.unit.globals.len() - 1, defined: true });
            if !named.is_none() {
                self.unit.named_aligns.insert(sym.clone(), named);
                self.type_aligns.insert(sym.clone(), named);
            }
            return Ok(mk(ExprKind::Global(sym), ty, loc).qualified(quals.cv()));
        }
        let id = self.add_local(".compound".into(), ty.clone(), 1, quals.volatile, loc);
        let (init, ty) = self.initializer(ty)?;
        self.check_extent(&init, &ty, loc)?;
        let local = &mut self.fctx().locals[id as usize];
        local.ty = ty.clone();
        local.named_align = named;
        local.quals = quals.chain();
        if !named.is_none() {
            self.fctx().type_aligns.insert(id, named);
        }
        Ok(mk(ExprKind::CompoundLocal(id, Box::new(init)), ty, loc).qualified(quals.cv()))
    }

    fn unary(&mut self) -> Result<Expr> {
        self.nested(Parser::unary_within)
    }

    fn unary_within(&mut self) -> Result<Expr> {
        let loc = self.loc();
        if self.at_end() {
            return err(loc, "expected an expression at the end of the file");
        }
        let t = self.peek().clone();
        if t.kind == Kind::Punct {
            match &*t.text {
                "++" | "--" => {
                    self.pos += 1;
                    let e = if self.is("(") && self.type_start_at(1) {
                        // A compound literal, an object as another is; a
                        // cast gives none.
                        let at = self.loc();
                        self.pos += 1;
                        let (ty, quals) = self.qualified_type_name()?;
                        self.expect(")")?;
                        if !self.is("{") {
                            return err(at, format!("the operand of '{}' is not a modifiable lvalue", t.text));
                        }
                        let lit = self.compound_literal(ty, quals, at)?;
                        self.postfix_ops(lit)?
                    } else {
                        self.unary()?
                    };
                    return self.inc_dec(e, true, &*t.text == "++", loc);
                }
                "&" => {
                    self.pos += 1;
                    // The object of a `constexpr` name (C23), which
                    // stands for its value elsewhere.
                    if let Some(e) = self.constexpr_object() {
                        return self.address_of(e, loc);
                    }
                    let e = self.cast_expr()?;
                    return self.address_of(e, loc);
                }
                "*" => {
                    self.pos += 1;
                    let e = self.cast_expr()?;
                    return self.deref(e, loc);
                }
                "+" | "-" | "~" => {
                    self.pos += 1;
                    let e = self.cast_expr()?;
                    let e = self.rvalue(e);
                    if let Some((elem, _)) = e.ty.vector() {
                        if &*t.text == "~" && !elem.is_integer() {
                            return err(loc, "invalid operand to unary '~': a vector of floats");
                        }
                        let ty = e.ty.clone();
                        return Ok(match &*t.text {
                            "+" => e,
                            "-" => mk(ExprKind::Unary(UnOp::Neg, bx(e)), ty, loc),
                            _ => mk(ExprKind::Unary(UnOp::BitNot, bx(e)), ty, loc),
                        });
                    }
                    if e.ty.is_complex() {
                        return Ok(self.complex_unary(&t.text, e, loc));
                    }
                    let ok = if &*t.text == "~" { e.ty.is_integer() } else { e.ty.is_arith() };
                    if !ok {
                        return err(loc, format!("invalid operand to unary '{}'", t.text));
                    }
                    let ty = if e.ty == Type::Half(true) { Type::Float } else { promote(&e.ty) };
                    let e = self.cast(e, &ty);
                    if ty.is_half() && !matches!(e.kind, ExprKind::Float(_)) {
                        // A value, not the object it reads; what an operation
                        // computes beyond 16 bits is kept.
                        if &*t.text == "+" {
                            return Ok(if Self::is_lvalue(&e) {
                                mk(ExprKind::Cast(bx(e)), ty, loc)
                            } else {
                                Expr { constant: false, ..e }
                            });
                        }
                        let x = self.half_in(e);
                        let minus = mk(ExprKind::Unary(UnOp::Neg, bx(x)), Type::Float, loc);
                        return Ok(mk(ExprKind::Builtin(Builtin::HalfOf, vec![minus]), ty, loc));
                    }
                    return Ok(match &*t.text {
                        // A value, not the object it reads.
                        "+" if Self::is_lvalue(&e) => mk(ExprKind::Cast(bx(e)), ty, loc),
                        "+" => Expr { constant: false, ..e },
                        "-" => match e.kind {
                            ExprKind::Int(v) => {
                                Expr::int(consteval::normalize(v.wrapping_neg(), &ty, &self.types), ty, loc)
                            }
                            ExprKind::Float(f) => mk(ExprKind::Float(-f), ty, loc),
                            ExprKind::Quad(q) => mk(ExprKind::Quad(quad::neg(q, self.types.quad_format(&ty))), ty, loc),
                            _ => mk(ExprKind::Unary(UnOp::Neg, bx(e)), ty, loc),
                        },
                        _ => match e.kind {
                            ExprKind::Int(v) => Expr::int(consteval::normalize(!v, &ty, &self.types), ty, loc),
                            _ => mk(ExprKind::Unary(UnOp::BitNot, bx(e)), ty, loc),
                        },
                    });
                }
                "!" => {
                    self.pos += 1;
                    let e = self.cast_expr()?;
                    let e = self.rvalue(e);
                    // On a vector, as in C++: whether each element is zero.
                    if e.ty.is_vector() {
                        let zero = Expr::int(0, INT, loc);
                        return self.vector_binary("==", e, zero, loc);
                    }
                    if e.ty.is_complex() {
                        return Ok(self.complex_unary("!", e, loc));
                    }
                    if !e.ty.is_scalar() {
                        return err(loc, "invalid operand to '!'");
                    }
                    if let ExprKind::Int(v) = e.kind {
                        return Ok(Expr::int((v == 0) as u128, INT, loc));
                    }
                    return Ok(mk(ExprKind::Unary(UnOp::LogNot, bx(e)), INT, loc));
                }
                "&&" => return self.label_address(),
                _ => {}
            }
        }
        if t.kind == Kind::Ident {
            match &*t.text {
                "sizeof" => {
                    self.pos += 1;
                    let mark = self.pending_sizes.len();
                    let mut operand = None;
                    let ty = if self.is("(") && self.type_start_at(1) {
                        self.pos += 1;
                        let (ty, quals) = self.qualified_type_name()?;
                        self.expect(")")?;
                        if self.is("{") {
                            let lit = self.compound_literal(ty, quals, loc)?;
                            operand.insert(self.postfix_ops(lit)?).ty.clone()
                        } else {
                            ty
                        }
                    } else {
                        operand.insert(self.unary()?).ty.clone()
                    };
                    let size = match &ty {
                        Type::Void | Type::Func(_) => 1,
                        t if !self.types.is_complete(t) => {
                            return err(loc, format!("sizeof of an incomplete type '{}'", self.types.name(t)));
                        }
                        Type::Vla(..) => {
                            let mut size = self.size_expr(&ty, loc);
                            // C evaluates the operand, which may compute the
                            // size (a cast, a statement expression).
                            if let Some(e) = operand.and_then(|e| self.evaluated(e)) {
                                size = mk(ExprKind::Comma(bx(e), bx(size)), self.size_type(), loc);
                            }
                            return Ok(self.with_sizes(mark, size));
                        }
                        t => self.types.size(t),
                    };
                    self.pending_sizes.truncate(mark);
                    return Ok(Expr::int(size as u128, self.size_type(), loc));
                }
                "__real__" | "__imag__" => {
                    self.pos += 1;
                    let e = self.cast_expr()?;
                    return self.part_of(e, &*t.text == "__imag__", loc);
                }
                "_Alignof" => {
                    self.pos += 1;
                    let mark = self.pending_sizes.len();
                    let align = if self.is("(") && self.type_start_at(1) {
                        self.pos += 1;
                        let (ty, quals) = self.qualified_type_name()?;
                        self.expect(")")?;
                        self.types.named_align(&ty, quals.align)
                    } else {
                        let e = self.unary()?;
                        self.align_of_expr(&e)
                    };
                    // Nothing of the operand is evaluated.
                    self.pending_sizes.truncate(mark);
                    return Ok(Expr::int(align as u128, self.size_type(), loc));
                }
                _ => {}
            }
        }
        let e = self.primary()?;
        self.postfix_ops(e)
    }

    /// The object a `constexpr` name designates when it is the whole of
    /// the operand of `&`, read; none otherwise.
    fn constexpr_object(&mut self) -> Option<Expr> {
        if !self.is_ident() || ["[", "(", ".", "->", "++", "--"].iter().any(|op| self.is_at(1, op)) {
            return None;
        }
        let t = self.peek().clone();
        let Some(Sym::Constexpr(object, _)) = self.lookup(&t.text) else { return None };
        let e = match &**object {
            Sym::Local(id, ty) => mk(ExprKind::Local(*id), ty.clone(), t.loc),
            Sym::Global(sym, ty) => mk(ExprKind::Global(sym.clone()), ty.clone(), t.loc),
            _ => return None,
        };
        self.pos += 1;
        Some(Expr { constant: true, ..e })
    }

    pub(super) fn address_of(&self, e: Expr, loc: Loc) -> Result<Expr> {
        if let ExprKind::Member(_, f) = &e.kind
            && f.bits.is_some()
        {
            return err(loc, "cannot take the address of a bit-field");
        }
        if !Self::is_lvalue(&e) && !e.ty.is_func() {
            return err(loc, "cannot take the address of an rvalue");
        }
        // The address of an object declared with the name of a type aligned
        // below its type is a pointer to that name ([`Type::Aligned`]).
        let below = self.types.named_below(&e.ty, self.named_align_of(&e));
        let ty = Type::ptr_to_aligned(e.ty.clone(), e.cv(), below);
        // `&*p` is `p`.
        if let ExprKind::Deref(p) = e.kind {
            return Ok(self.cast(*p, &ty));
        }
        Ok(mk(ExprKind::Addr(bx(e)), ty, loc))
    }

    pub(super) fn deref(&self, e: Expr, loc: Loc) -> Result<Expr> {
        let e = self.rvalue(e);
        let Type::Ptr(to) = &e.ty else {
            return err(loc, format!("indirection of a '{}', not a pointer", self.types.name(&e.ty)));
        };
        let (to, cv) = (to.unqualified().clone(), e.ty.pointee_cv());
        Ok(mk(ExprKind::Deref(bx(e)), to, loc).qualified(cv))
    }

    fn inc_dec(&self, e: Expr, prefix: bool, inc: bool, loc: Loc) -> Result<Expr> {
        self.check_assignable(&e, if inc { "'++'" } else { "'--'" })?;
        // A vector, as GCC has it: each element, by `+=` or `-=`, the
        // value before it kept for the postfix form.
        if e.ty.is_vector() {
            let ty = e.ty.clone();
            let op = if inc { BinOp::Add } else { BinOp::Sub };
            let one = self.vector_operand(Expr::int(1, INT, loc), &ty, "++")?;
            if prefix {
                return Ok(mk(ExprKind::CompoundAssign(op, bx(e), bx(one), ty.clone(), 0), ty, loc));
            }
            return err(loc, "the postfix '++' and '--' of a vector are not supported");
        }
        if e.ty.is_atomic() {
            return self.atomic_inc_dec(e, prefix, inc, loc);
        }
        if e.ty.is_complex() {
            let ty = e.ty.clone();
            return Ok(mk(ExprKind::IncDec(prefix, inc, bx(e), 1), ty, loc));
        }
        if !e.ty.is_scalar() {
            return err(loc, "invalid operand to '++' or '--'");
        }
        let step = if e.ty.is_pointer() { self.elem_size(&e.ty) } else { 1 };
        let ty = e.ty.clone();
        // A pointer to arrays of variable length moves by `+=` (and back
        // by the same size after it).
        if let Some(s) = self.elem_size_at_run(&e.ty, loc) {
            let op = if inc { BinOp::Add } else { BinOp::Sub };
            let index = self.ptrdiff_type();
            let moved = mk(ExprKind::CompoundAssign(op, bx(e), bx(s.clone()), index.clone(), 1), ty.clone(), loc);
            if prefix {
                return Ok(moved);
            }
            let back = if inc { mk(ExprKind::Unary(UnOp::Neg, bx(s)), index, loc) } else { s };
            return Ok(mk(ExprKind::PtrAdd(bx(moved), bx(back), 1), ty, loc));
        }
        Ok(mk(ExprKind::IncDec(prefix, inc, bx(e), step), ty, loc))
    }

    fn postfix_ops(&mut self, mut e: Expr) -> Result<Expr> {
        loop {
            e = self.within_height(e)?;
            let loc = self.loc();
            if self.eat("[") {
                let i = self.expr()?;
                self.expect("]")?;
                if let Some((elem, _)) = e.ty.vector() {
                    // An element of a vector: in its bytes, as in an array.
                    let i = self.rvalue(i);
                    if !i.ty.is_integer() {
                        return err(i.loc, "the subscript of a vector is not an integer");
                    }
                    let cv = e.cv();
                    let to = Type::ptr_to(elem.clone(), cv);
                    let addr = mk(ExprKind::Addr(bx(e.clone())), Type::ptr_to(e.ty.clone(), cv), loc);
                    let first = mk(ExprKind::Cast(bx(addr)), to, loc);
                    let sum = self.binary_expr("+", first, i, loc)?;
                    e = self.deref(sum, loc)?;
                    continue;
                }
                let sum = self.binary_expr("+", e, i, loc)?;
                if !sum.ty.is_pointer() {
                    return err(loc, "subscript of a value that is neither an array nor a pointer");
                }
                e = self.deref(sum, loc)?;
                continue;
            }
            if self.eat("(") {
                e = self.call(e, loc)?;
                continue;
            }
            if self.is(".") || self.is("->") {
                let arrow = self.is("->");
                self.pos += 1;
                let (name, nloc) = self.ident()?;
                if arrow {
                    e = self.deref(e, loc)?;
                }
                let Type::Record(id) = e.ty else {
                    return err(
                        nloc,
                        format!("member '{name}' of a '{}', not a structure or union", self.types.name(&e.ty)),
                    );
                };
                if !self.types.record(id).complete {
                    return err(nloc, format!("member of an incomplete type '{}'", self.types.name(&e.ty)));
                }
                let Some(path) = self.types.find_field(id, &name) else {
                    return err(nloc, format!("no member named '{name}' in '{}'", self.types.name(&e.ty)));
                };
                for f in path {
                    let ty = f.ty.clone();
                    // GCC only warns of a write to a bit-field declared
                    // `const`, where clang refuses it: it is accepted.
                    let constant = f.quals.constant & 1 != 0 && f.bits.is_none();
                    let cv = e.cv().or(Cv { constant, volatile: f.volatile });
                    e = mk(ExprKind::Member(bx(e), f), ty, nloc).qualified(cv);
                }
                continue;
            }
            if self.is("++") || self.is("--") {
                let inc = self.is("++");
                self.pos += 1;
                e = self.inc_dec(e, false, inc, loc)?;
                continue;
            }
            return Ok(e);
        }
    }

    fn call(&mut self, callee: Expr, loc: Loc) -> Result<Expr> {
        // `alloca`, which the C library declares and does not define.
        if matches!(&callee.kind, ExprKind::Global(s) if &**s == "alloca") && callee.ty.is_func() {
            return self.alloca(false, true, loc);
        }
        let callee = self.rvalue(callee);
        let Some(f) = callee.ty.func().cloned() else {
            return err(loc, format!("called object of type '{}' is not a function", self.types.name(&callee.ty)));
        };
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
        self.finish_call(callee, f, args, loc)
    }

    pub(super) fn finish_call(&self, callee: Expr, f: Rc<FuncType>, args: Vec<Expr>, loc: Loc) -> Result<Expr> {
        if f.prototyped && (args.len() < f.params.len() || (!f.variadic && args.len() > f.params.len())) {
            return err(
                loc,
                format!(
                    "too {} arguments to function call: expected {}{}, have {}",
                    if args.len() < f.params.len() { "few" } else { "many" },
                    f.params.len(),
                    if f.variadic { " or more" } else { "" },
                    args.len()
                ),
            );
        }
        let mut conv = vec![];
        for (i, a) in args.into_iter().enumerate() {
            match f.params.get(i).filter(|_| f.prototyped) {
                Some(p) => conv.push(self.assign_conv(a, p, ARGUMENT)?),
                None => {
                    let mut a = self.promote_arg(a);
                    if a.ty.is_half() && f.variadic && self.types.half_varargs_double {
                        a = self.cast(a, &DOUBLE);
                    }
                    if a.ty.is_void() {
                        return err(a.loc, "a void value as an argument");
                    }
                    conv.push(a)
                }
            }
        }
        if !f.ret.is_void() && !self.types.is_complete(&f.ret) {
            return err(loc, "the function returns an incomplete type");
        }
        let ty = f.ret.clone();
        if let Some(name) = symbol_of(&callee).filter(|s| self.symbols.interrupts.contains_key(*s)) {
            return err(
                loc,
                format!("'{name}' is 'interrupt': the processor calls it, and it goes back to what it stopped"),
            );
        }
        Ok(mk(ExprKind::Call(bx(callee), f, conv), ty, loc))
    }

    // --- Primary expressions ---

    pub(super) fn primary(&mut self) -> Result<Expr> {
        let loc = self.loc();
        let t = self.peek().clone();
        match t.kind {
            Kind::Number => {
                self.pos += 1;
                self.number(&t)
            }
            Kind::Char => {
                self.pos += 1;
                let Some(mut v) = crate::pp::char_value(&t.text) else { return err(loc, "invalid character constant") };
                let ty = match t.text.as_bytes()[0] {
                    b'L' => self.wchar_type(),
                    // `char8_t` (C23).
                    b'u' if t.text.starts_with("u8") => Type::int(IntKind::Char, false),
                    b'u' => Type::int(IntKind::Short, false),
                    b'U' => UINT,
                    _ => INT,
                };
                if !self.char_signed
                    && t.text.starts_with('\'')
                    && crate::pp::unescape(&t.text.as_bytes()[1..t.text.len() - 1]).len() == 1
                {
                    // One character where `char` is unsigned is not
                    // negative.
                    v &= 0xff;
                }
                Ok(Expr::int(consteval::normalize(v as u64 as u128, &ty, &self.types), ty, loc))
            }
            Kind::Str => {
                // `L"..."` has elements of `wchar_t`; `u"..."` of
                // `char16_t` and `U"..."` of `char32_t`, both unsigned.
                let parts = self.toks[self.pos..].iter().take_while(|t| t.kind == Kind::Str);
                let wide = parts.clone().any(|t| t.text.starts_with('L'));
                let utf8 = parts.clone().any(|t| t.text.starts_with("u8"));
                let (bytes, elem) = self.string_literal()?;
                let ety = match elem {
                    // `char8_t` (C23).
                    1 if utf8 && self.c23 => Type::char_type(false),
                    1 => self.char_type(),
                    _ if wide && self.types.size(&self.wchar_type()) == elem as u64 => self.wchar_type(),
                    2 => Type::int(IntKind::Short, false),
                    _ => UINT,
                };
                let n = bytes.len() as u64 / elem as u64;
                self.unit.strings.push(StrLit { bytes, elem });
                let id = self.unit.strings.len() as u32 - 1;
                Ok(mk(ExprKind::Str(id), Type::Array(Rc::new(ety), Some(n)), loc))
            }
            Kind::Punct if t.is("(") => {
                if self.is_at(1, "{") {
                    return self.stmt_expr();
                }
                self.pos += 1;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(e)
            }
            Kind::Ident | Kind::Name => {
                if &*t.text == "_Generic" {
                    return self.generic();
                }
                if self.c23 {
                    match &*t.text {
                        "true" | "false" => {
                            self.pos += 1;
                            return Ok(Expr::int((&*t.text == "true") as u128, BOOL, loc));
                        }
                        "nullptr" => {
                            self.pos += 1;
                            return Ok(Expr::int(0, self.nullptr_type().expect("C23"), loc));
                        }
                        _ => {}
                    }
                }
                if !self.is_ident() {
                    return err(loc, format!("expected an expression before '{}'", t.text));
                }
                self.pos += 1;
                let name = t.text.clone();
                if self.is("(") {
                    // An overloaded function, or one whose calls are
                    // checked; a function with a local copy of its
                    // `extern inline` definition (`gnu_inline`).
                    if let Some(call) = self.resolved_call(&name, loc)? {
                        return Ok(call);
                    }
                    if let Some(Sym::Global(_, ty)) = self.lookup(&name)
                        && let Some(copy) = self.gnu_copies.get(&name)
                    {
                        return Ok(mk(ExprKind::Global(copy.clone()), ty.clone(), loc));
                    }
                }
                match self.lookup(&name).cloned() {
                    Some(Sym::Local(id, ty)) => {
                        if id == u32::MAX {
                            // The length of an array parameter, which
                            // becomes a pointer: not evaluated.
                            if self.in_params > 0 {
                                return Ok(mk(ExprKind::Local(id), ty, loc));
                            }
                            return err(loc, format!("'{name}' is a parameter of a prototype"));
                        }
                        let cv = self.fctx.as_ref().map_or(Cv::NONE, |f| {
                            let l = &f.locals[id as usize];
                            Cv { constant: l.quals.constant & 1 != 0, volatile: l.volatile }
                        });
                        Ok(mk(ExprKind::Local(id), ty, loc).qualified(cv))
                    }
                    Some(Sym::Global(sym, ty)) => {
                        if let Some(e) = self.declared_function(&name, &sym, loc)? {
                            return Ok(e);
                        }
                        if let Some(attribute) = self.missing_of.get(&sym)
                            // (What it calls keeps more registers than it asks.)
                            && &**attribute != "aarch64_vector_pcs"
                        {
                            return err(
                                loc,
                                format!("'{name}' has the attribute '{attribute}', which is not supported"),
                            );
                        }
                        self.uses_symbol(&name, &sym);
                        let cv = self.globals.get(&sym).map_or(Cv::NONE, |g| {
                            let g = &self.unit.globals[g.index];
                            Cv { constant: g.quals.constant & 1 != 0, volatile: g.volatile }
                        });
                        Ok(mk(ExprKind::Global(sym), ty, loc).qualified(cv))
                    }
                    Some(Sym::Register(register, ty)) => Ok(mk(ExprKind::Register(register), ty, loc)),
                    Some(Sym::Enum(v, ty)) => {
                        Ok(Expr::int(consteval::normalize(v as u64 as u128, &ty, &self.types), ty, loc))
                    }
                    Some(Sym::Typedef(..)) => err(loc, format!("unexpected type name '{name}'")),
                    Some(Sym::Arg(e)) => Ok(Expr { loc, ..e }),
                    // A value that `typeof` still sees as a `const` object.
                    Some(Sym::Constexpr(_, value)) => Ok(Expr { loc, constant: true, ..value }),
                    None => {
                        if let Some(e) = self.intrinsic(&name, loc)? {
                            return Ok(e);
                        }
                        if let Some(e) = self.windows_function(&name, loc)? {
                            return Ok(e);
                        }
                        match self.neon(&name, loc)? {
                            Some(e) => Ok(e),
                            None => self.builtin(&name, loc),
                        }
                    }
                }
            }
            _ => {
                if self.at_end() {
                    return err(loc, "expected an expression at the end of the file");
                }
                err(loc, format!("expected an expression before '{}'", t.text))
            }
        }
    }

    /// `wchar_t`: 16 bits on Windows or by `-fshort-wchar`, a signed int on macOS; on Linux and
    /// FreeBSD, an int that AArch64 and ARMv7 make unsigned.
    pub(super) fn wchar_type(&self) -> Type {
        match (self.os, self.arch) {
            _ if self.dialect.short_wchar => Type::int(IntKind::Short, false),
            (Os::Windows, _) => Type::int(IntKind::Short, false),
            (Os::Linux | Os::Freebsd(_), Arch::Aarch64 | Arch::Armv7) => UINT,
            _ => INT,
        }
    }

    fn number(&self, t: &Token) -> Result<Expr> {
        // An imaginary constant of GNU C (`1.0i`, `2.0fj`): the suffix `i`
        // or `j` among the others.
        let digits = t.text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        let hex = t.text.len() > 1 && t.text.as_bytes()[1].eq_ignore_ascii_case(&b'x');
        let digits = if hex && !t.text.contains(['p', 'P']) {
            t.text.trim_end_matches(|c: char| c.is_ascii_alphabetic() && !c.is_ascii_hexdigit())
        } else {
            digits
        };
        let suffix = &t.text[digits.len()..];
        if let Some(at) = suffix.find(['i', 'j', 'I', 'J']) {
            let rest: String = suffix[..at].chars().chain(suffix[at + 1..].chars()).collect();
            let im = self.number(&Token { text: format!("{digits}{rest}").into(), ..t.clone() })?;
            let Some(ty) = Type::complex(&im.ty) else {
                return err(t.loc, format!("invalid imaginary constant '{}'", t.text));
            };
            let zero = self.cast(Expr::int(0, INT, t.loc), &im.ty);
            return Ok(mk(ExprKind::Complex(bx(zero), bx(im)), ty, t.loc));
        }
        let text = &*t.text;
        let lower = text.to_ascii_lowercase().replace('\'', "");
        let hex = lower.starts_with("0x");
        let is_float = if hex { lower.contains('.') || lower.contains('p') } else { lower.contains(['.', 'e']) };
        if !is_float && (lower.ends_with("wb") || lower.ends_with("wbu")) {
            // A constant of `_BitInt` (C23): of the least width that holds
            // it, with its sign for `wb`.
            let (body, unsigned) = match lower.strip_suffix("uwb").or_else(|| lower.strip_suffix("wbu")) {
                Some(b) => (b, true),
                None => (&lower[..lower.len() - 2], false),
            };
            let Some((v, _, 0)) = crate::pp::parse_wide_int(body) else {
                return err(t.loc, format!("invalid integer constant '{text}'"));
            };
            let n = (128 - v.leading_zeros()).max(1) + u32::from(!unsigned);
            let most = self.types.bitint_maxwidth();
            if n > most {
                let message = format!("'{text}' needs a _BitInt of more than {most} bits, which is not supported");
                return err(t.loc, message);
            }
            let ty = Type::int(IntKind::BitInt(n as u8), !unsigned);
            return Ok(Expr::int(v, ty, t.loc));
        }
        if !is_float {
            let Some((v, _, longs)) = crate::pp::parse_int(text) else {
                return err(t.loc, format!("invalid integer constant '{text}'"));
            };
            let unsigned = lower.trim_start_matches("0x").contains('u');
            let decimal = !text.starts_with('0') || text == "0" || lower.starts_with("0u") || lower.starts_with("0l");
            let fits_int = v <= i32::MAX as u64;
            let fits_uint = v <= u32::MAX as u64;
            let fits_long = v <= i64::MAX as u64;
            let long_kind = if longs == 2 { IntKind::LongLong } else { IntKind::Long };
            let ty = if self.long32() {
                // The first type that holds the value: int, a 32-bit long,
                // long long; their unsigned types for a `u` suffix, and for
                // a constant that is not decimal.
                let fits = |bits: u32, signed: bool| bits - signed as u32 == 64 || v >> (bits - signed as u32) == 0;
                let candidates = [(IntKind::Int, 32, 0), (IntKind::Long32, 32, 1), (IntKind::LongLong, 64, 2)];
                let mut ty = Type::int(IntKind::LongLong, false);
                'found: for (kind, bits, min_longs) in candidates {
                    if longs > min_longs {
                        continue;
                    }
                    for signed in [true, false] {
                        if signed && unsigned || !signed && !unsigned && decimal {
                            continue;
                        }
                        if fits(bits, signed) {
                            ty = Type::int(kind, signed);
                            break 'found;
                        }
                    }
                }
                ty
            } else if unsigned {
                if longs == 0 && fits_uint { UINT } else { Type::int(long_kind, false) }
            } else if longs == 0 && fits_int {
                INT
            } else if longs == 0 && !decimal && fits_uint {
                UINT
            } else if fits_long {
                Type::int(long_kind, true)
            } else {
                Type::int(long_kind, false)
            };
            return Ok(Expr::int(consteval::normalize(v as u128, &ty, &self.types), ty, t.loc));
        }
        let (body, ty) = if let Some(b) = lower.strip_suffix("f16") {
            if !self.types.half {
                return err(
                    t.loc,
                    format!("invalid suffix 'f16' on floating constant '{text}': no _Float16 on this target"),
                );
            }
            (b, HALF)
        } else if let Some(b) = lower.strip_suffix("f128").or_else(|| lower.strip_suffix('q')) {
            if !self.types.float128 {
                return err(
                    t.loc,
                    format!("invalid suffix on floating constant '{text}': no _Float128 on this target"),
                );
            }
            (b, Type::Float128)
        } else if let Some(b) = lower.strip_suffix("f64x").or_else(|| lower.strip_suffix('w')) {
            (b, Type::Double(true))
        } else if let Some(b) = ["f64", "f32x"].iter().find_map(|s| lower.strip_suffix(s)) {
            (b, DOUBLE)
        } else if let Some(b) = lower.strip_suffix("f32") {
            (b, Type::Float)
        } else if let Some(b) = lower.strip_suffix('f') {
            (b, Type::Float)
        } else if let Some(b) = lower.strip_suffix('l') {
            (b, Type::Double(true))
        } else {
            (&lower[..], DOUBLE)
        };
        if self.types.is_quad(&ty) {
            // The value exactly, rounded once to the 113 bits (64 for x87).
            let Some(q) = quad::parse(body, self.types.quad_format(&ty)) else {
                return err(t.loc, format!("invalid floating constant '{text}'"));
            };
            return Ok(mk(ExprKind::Quad(q), ty, t.loc));
        }
        if ty == HALF {
            let Some(bits) = quad::parse(body, quad::HALF) else {
                return err(t.loc, format!("invalid floating constant '{text}'"));
            };
            return Ok(mk(ExprKind::Float(half::to_f64(bits as u16)), ty, t.loc));
        }
        // Rounded once to the type: a hexadecimal one exactly, denormal
        // numbers too.
        let v = match (hex, ty == Type::Float) {
            (true, true) => quad::parse(body, quad::SINGLE).map(|b| f64::from(f32::from_bits(b as u32))),
            (true, false) => quad::parse(body, quad::DOUBLE).map(|b| f64::from_bits(b as u64)),
            (false, true) => body.parse::<f32>().ok().map(f64::from),
            (false, false) => body.parse::<f64>().ok(),
        };
        let Some(v) = v else { return err(t.loc, format!("invalid floating constant '{text}'")) };
        Ok(mk(ExprKind::Float(v), ty, t.loc))
    }

    /// Adjacent string literals, joined: the bytes with the terminator, and
    /// the size of an element.
    pub(super) fn string_literal(&mut self) -> Result<(Vec<u8>, u32)> {
        let loc = self.loc();
        let mut parts = vec![];
        while !self.at_end() && self.peek().kind == Kind::Str {
            parts.push(self.next().text);
        }
        if parts.is_empty() {
            return err(loc, "expected a string literal");
        }
        let wide = self.types.size(&self.wchar_type()) as u32;
        let prefix_of = |s: &str| -> u32 {
            if s.starts_with("u8") {
                1
            } else {
                match s.as_bytes()[0] {
                    b'L' => wide,
                    b'U' => 4,
                    b'u' => 2,
                    _ => 1,
                }
            }
        };
        let elem = parts.iter().map(|p| prefix_of(p)).max().unwrap_or(1);
        let mut bytes = vec![];
        for p in &parts {
            let start = p.find('"').expect("a quote") + 1;
            let inner = &p[start..p.len() - 1];
            if elem == 1 {
                bytes.extend(crate::pp::unescape(inner.as_bytes()));
            } else {
                // Each element in the byte order of the target.
                for u in unescape_wide(inner, elem) {
                    if self.types.big_endian {
                        bytes.extend_from_slice(&u.to_be_bytes()[4 - elem as usize..]);
                    } else {
                        bytes.extend_from_slice(&u.to_le_bytes()[..elem as usize]);
                    }
                }
            }
        }
        bytes.extend(std::iter::repeat_n(0, elem as usize));
        Ok((bytes, elem))
    }

    fn stmt_expr(&mut self) -> Result<Expr> {
        let loc = self.expect("(")?;
        if self.fctx.is_none() {
            return err(loc, "a statement expression outside a function");
        }
        // The sizes pending belong to the expression around this one, which
        // computes them where it is, evaluated or not.
        let sizes = std::mem::take(&mut self.pending_sizes);
        let ctx = self.fctx();
        ctx.statements += 1;
        ctx.within.push(Within::Statements(ctx.statements));
        let Stmt::Block(mut stmts) = self.compound_stmt()? else { unreachable!("a block") };
        self.fctx().within.pop();
        self.pending_sizes = sizes;
        self.expect(")")?;
        // The value is that of the last statement, labeled or not.
        while let Some(Stmt::Seq(labeled)) = stmts.last_mut()
            && matches!(labeled.first(), Some(Stmt::Label(..)))
        {
            let labeled = std::mem::take(labeled);
            stmts.pop();
            stmts.extend(labeled);
        }
        let ty = match stmts.last_mut() {
            Some(Stmt::Expr(e)) => {
                let v = self.unpromoted(e.clone());
                *e = v;
                e.ty.clone()
            }
            _ => Type::Void,
        };
        Ok(mk(ExprKind::StmtExpr(stmts), ty, loc))
    }

    fn generic(&mut self) -> Result<Expr> {
        let loc = self.expect("_Generic")?;
        self.expect("(")?;
        let c = self.assign_expr()?;
        // A bit-field has the type it is declared with, as with clang.
        let c = self.unpromoted(c);
        let mut chosen = None;
        let mut default = None;
        let mut before: Vec<(Type, Cv, bool)> = vec![];
        while self.eat(",") {
            if self.is("default") {
                if default.is_some() {
                    return err(self.loc(), "two default associations in one _Generic");
                }
                self.pos += 1;
                self.expect(":")?;
                default = Some(self.assign_expr()?);
                continue;
            }
            // A value has no qualifiers of its own: a type that has some
            // is never that of one.
            let at = self.loc();
            // `_Float32` is a type of its own for GCC, and `float` here: of
            // the two, the association of `float` is the one.
            let word = self.float_names.contains(&self.pos);
            let (ty, quals) = self.qualified_type_name()?;
            let same = before.iter().position(|(t, cv, _)| *cv == quals.cv() && self.types.compatible(t, &ty));
            if let Some(i) = same
                && (word || before[i].2)
            {
                self.expect(":")?;
                let e = self.assign_expr()?;
                if !word {
                    if quals.cv() == Cv::NONE && !quals.restrict && self.types.compatible(&ty, &c.ty) {
                        chosen = Some(e);
                    }
                    before[i].2 = false;
                }
                continue;
            }
            if same.is_some() {
                let name = self.types.name(&ty);
                return err(at, format!("two associations of _Generic have compatible types, the second '{name}'"));
            }
            before.push((ty.clone(), quals.cv(), word));
            let of_value = quals.cv() == Cv::NONE && !quals.restrict;
            self.expect(":")?;
            let e = self.assign_expr()?;
            if chosen.is_none() && of_value && self.types.compatible(&ty, &c.ty) {
                chosen = Some(e);
            }
        }
        self.expect(")")?;
        match chosen.or(default) {
            Some(e) => Ok(e),
            None => err(loc, format!("no association of _Generic matches '{}'", self.types.name(&c.ty))),
        }
    }

    /// Builtins, and the names that are not declared.
    fn builtin(&mut self, name: &str, loc: Loc) -> Result<Expr> {
        let name = match name.strip_suffix('q') {
            Some(n) if crate::has::is_quad_builtin(name, Target::new(self.arch, self.os)) => &format!("{n}f128"),
            _ => name,
        };
        match name {
            "__func__" | "__FUNCTION__" | "__PRETTY_FUNCTION__" => {
                // Out of the functions, what GCC gives.
                let of_file = if name == "__PRETTY_FUNCTION__" { "top level" } else { "" };
                let mut bytes = self.fctx.as_ref().map_or(of_file, |ctx| &*ctx.name).as_bytes().to_vec();
                bytes.push(0);
                let n = bytes.len() as u64;
                self.unit.strings.push(StrLit { bytes, elem: 1 });
                let id = self.unit.strings.len() as u32 - 1;
                let name = mk(ExprKind::Str(id), Type::Array(Rc::new(self.char_type()), Some(n)), loc);
                // `static const char __func__[]`.
                return Ok(Expr { constant: true, ..name });
            }
            "__builtin_va_arg_pack" | "__builtin_va_arg_pack_len" => {
                self.expect("(")?;
                self.expect(")")?;
                match &mut self.fctx {
                    Some(ctx) if ctx.variadic => ctx.packs = ctx.packs.or(Some(loc)),
                    _ => return err(loc, format!("'{name}' in a function without variable arguments")),
                }
                let kind = if name.ends_with("_len") { ExprKind::VaArgPackLen } else { ExprKind::VaArgPack };
                return Ok(mk(kind, INT, loc));
            }
            "__builtin_ms_va_start"
            | "__builtin_ms_va_end"
            | "__builtin_ms_va_copy"
            | "__builtin_sysv_va_start"
            | "__builtin_sysv_va_end"
            | "__builtin_sysv_va_copy"
                if self.arch != Arch::X86_64
                    || self.os == Os::Macos
                    || self.os == Os::Windows && name.starts_with("__builtin_sysv") =>
            {
                return err(loc, format!("'{name}' is not supported on this target"));
            }
            "__builtin_va_start"
            | "__builtin_va_end"
            | "__builtin_va_copy"
            | "__builtin_va_arg"
            | "__builtin_ms_va_start"
            | "__builtin_ms_va_end"
            | "__builtin_ms_va_copy"
            | "__builtin_sysv_va_start"
            | "__builtin_sysv_va_end"
            | "__builtin_sysv_va_copy" => {
                self.expect("(")?;
                let ap = self.assign_expr()?;
                // The list of the convention of Windows in the code of a
                // system that has another: a `char *`
                // (`__builtin_ms_va_list`).
                let ms_list = self.is_ms_list(&ap.ty);
                let operation = match name.strip_prefix("__builtin_").unwrap_or(name) {
                    n if n.starts_with("ms_") || n.starts_with("sysv_") => {
                        let (convention, operation) = n.split_once('_').expect("found");
                        // Every list of a target of Windows is one of its
                        // convention.
                        let ms = convention == "ms";
                        if ms && self.os != Os::Windows && !ms_list || !ms && ms_list {
                            let name = if ms { "__builtin_ms_va_list" } else { "__builtin_sysv_va_list" };
                            return err(ap.loc, format!("a list of the type '{name}' is expected"));
                        }
                        operation
                    }
                    n => n,
                };
                let out = match operation {
                    "va_start" => {
                        if self.eat(",") {
                            self.assign_expr()?;
                        }
                        if !self.fctx.as_ref().is_some_and(|f| f.variadic) {
                            return err(loc, "va_start in a function without variable arguments");
                        }
                        let ms = self.fctx.as_ref().is_some_and(|f| f.conv == ryvex_ir::Conv::Win64);
                        if ms != ms_list {
                            return err(
                                ap.loc,
                                if ms {
                                    "a function 'ms_abi' starts a '__builtin_ms_va_list', not a 'va_list'"
                                } else {
                                    "a '__builtin_ms_va_list' is started in a function 'ms_abi' only"
                                },
                            );
                        }
                        mk(ExprKind::VaStart(bx(ap)), Type::Void, loc)
                    }
                    "va_end" => {
                        let ap = self.rvalue(ap);
                        mk(ExprKind::Cast(bx(ap)), Type::Void, loc)
                    }
                    "va_copy" => {
                        self.expect(",")?;
                        let src = self.assign_expr()?;
                        if self.is_ms_list(&src.ty) != ms_list {
                            return err(src.loc, "va_copy between the lists of two conventions");
                        }
                        mk(ExprKind::VaCopy(bx(ap), bx(src)), Type::Void, loc)
                    }
                    _ => {
                        self.expect(",")?;
                        let mark = self.pending_sizes.len();
                        let ty = self.type_name()?.value().clone();
                        let record = ty.is_record() && self.types.is_complete(&ty);
                        if !ty.is_scalar() && !record && !ty.is_vector() {
                            return err(loc, "va_arg of a type that is not a scalar or a structure");
                        }
                        // The structures passed by address where the C
                        // convention has them by value cannot be read, nor a
                        // `long double` where C has another type for it, nor
                        // a vector.
                        let conv = if ms_list {
                            Some(crate::abi::Conv::Win64)
                        } else {
                            crate::abi::Conv::of(Target::new(self.arch, self.os))
                        };
                        if let Some(what) = conv.and_then(|c| crate::abi::va_arg_refused(&ty, c, &self.types)) {
                            return err(loc, format!("va_arg of {what} is not supported"));
                        }
                        let e = if ty == HALF && self.types.half_varargs_double {
                            self.cast(mk(ExprKind::VaArg(bx(ap)), DOUBLE, loc), &HALF)
                        } else {
                            mk(ExprKind::VaArg(bx(ap)), ty, loc)
                        };
                        self.with_sizes(mark, e)
                    }
                };
                self.expect(")")?;
                return Ok(out);
            }
            "__builtin_shufflevector" => {
                self.expect("(")?;
                let a = self.assign_expr()?;
                self.expect(",")?;
                let b = self.assign_expr()?;
                let (a, b) = (self.rvalue(a), self.rvalue(b));
                let Some((elem, n)) = a.ty.vector() else {
                    return err(a.loc, "the operands of __builtin_shufflevector are vectors");
                };
                if b.ty != a.ty {
                    return err(b.loc, "the two vectors of __builtin_shufflevector have one type");
                }
                let mut picks = vec![];
                while self.eat(",") {
                    let e = self.assign_expr()?;
                    match consteval::int(&e, &self.types) {
                        Some(k) if (-1..2 * n as i64).contains(&k) => picks.push(k),
                        _ => {
                            return err(
                                e.loc,
                                "an index of __builtin_shufflevector is a constant of the elements, or -1",
                            );
                        }
                    }
                }
                self.expect(")")?;
                if !picks.len().is_power_of_two() {
                    return err(loc, "__builtin_shufflevector gives a number of elements that is a power of two");
                }
                let ty = self.types.vector_of(elem.clone(), picks.len() as u32);
                return Ok(mk(ExprKind::Shuffle(bx(a), bx(b), picks), ty, loc));
            }
            "__builtin_convertvector" => {
                self.expect("(")?;
                let v = self.assign_expr()?;
                self.expect(",")?;
                let ty = self.type_name()?;
                self.expect(")")?;
                let v = self.rvalue(v);
                match (v.ty.vector(), ty.vector()) {
                    (Some((_, n)), Some((_, m))) if n == m => {}
                    _ => return err(loc, "__builtin_convertvector converts a vector to one of as many elements"),
                }
                return Ok(mk(ExprKind::ConvertVector(bx(v)), ty, loc));
            }
            "__builtin_offsetof" => {
                self.expect("(")?;
                let ty = self.type_name()?;
                self.expect(",")?;
                let mut off = 0u64;
                // What the indices the program computes add, as GCC and
                // clang have them.
                let mut more: Option<Expr> = None;
                let size = self.size_type();
                let sum = |a: Expr, b: Expr| mk(ExprKind::Binary(BinOp::Add, bx(a), bx(b)), size.clone(), loc);
                let mut cur = ty;
                let mut first = true;
                loop {
                    if first || self.eat(".") {
                        first = false;
                        let (m, mloc) = self.ident()?;
                        let Type::Record(id) = cur else { return err(mloc, "offsetof of a non-structure") };
                        let Some(path) = self.types.find_field(id, &m) else {
                            return err(mloc, format!("no member named '{m}'"));
                        };
                        for f in &path {
                            off += f.offset;
                        }
                        cur = path.last().expect("found").ty.clone();
                    } else if self.eat("[") {
                        let e = self.expr()?;
                        self.expect("]")?;
                        let Some(elem) = cur.pointee().cloned() else { return err(e.loc, "subscript of a non-array") };
                        let bytes = self.types.size(&elem);
                        match consteval::int(&e, &self.types) {
                            Some(i) => off = off.wrapping_add((i as u64).wrapping_mul(bytes)),
                            None if e.ty.is_integer() => {
                                let index = self.cast(self.rvalue(e), &size);
                                let bytes = Expr::int(bytes as u128, size.clone(), loc);
                                let by = mk(ExprKind::Binary(BinOp::Mul, bx(index), bx(bytes)), size.clone(), loc);
                                more = Some(match more {
                                    Some(m) => sum(m, by),
                                    None => by,
                                });
                            }
                            None => return err(e.loc, "the index of offsetof is not an integer"),
                        }
                        cur = elem;
                    } else {
                        break;
                    }
                }
                self.expect(")")?;
                let known = Expr::int(off as u128, size.clone(), loc);
                return Ok(match more {
                    Some(m) => sum(m, known),
                    None => known,
                });
            }
            "__builtin_expect" | "__builtin_expect_with_probability" => {
                self.expect("(")?;
                // `long __builtin_expect(long, long)`: the value, converted.
                let long = Type::int(self.long_kind(), true);
                let e = self.assign_expr()?;
                let mut e = self.assign_conv(e, &long, "argument passing")?;
                while self.eat(",") {
                    let expected = self.assign_expr()?;
                    if consteval::eval(&expected, &self.types).is_none() {
                        e = mk(ExprKind::Comma(bx(self.rvalue(expected)), bx(e)), long.clone(), loc);
                    }
                }
                self.expect(")")?;
                return Ok(e);
            }
            // An address is what the processor returns to, on every target.
            "__builtin_extract_return_addr" | "__builtin_frob_return_addr" => {
                self.expect("(")?;
                let e = self.assign_expr()?;
                let e = self.assign_conv(e, &Type::Ptr(Rc::new(Type::Void)), "argument passing")?;
                self.expect(")")?;
                return Ok(e);
            }
            "__builtin_types_compatible_p" => {
                self.expect("(")?;
                let mark = self.pending_sizes.len();
                let a = self.type_name()?;
                self.expect(",")?;
                let b = self.type_name()?;
                self.pending_sizes.truncate(mark);
                self.expect(")")?;
                return Ok(Expr::int(self.types.compatible(&a, &b) as u128, INT, loc));
            }
            "__builtin_constant_p" => {
                self.expect("(")?;
                let e = self.assign_expr()?;
                self.expect(")")?;
                return Ok(self.constant_p(e, loc));
            }
            "__builtin_unreachable" | "__builtin_trap" => {
                self.expect("(")?;
                self.expect(")")?;
                let kind = if name == "__builtin_trap" { ExprKind::Trap } else { ExprKind::Unreachable };
                return Ok(mk(kind, Type::Void, loc));
            }
            "__builtin_huge_val"
            | "__builtin_inf"
            | "__builtin_huge_valf"
            | "__builtin_inff"
            | "__builtin_huge_vall"
            | "__builtin_infl"
            | "__builtin_inff16"
            | "__builtin_huge_valf16"
            | "__builtin_nan"
            | "__builtin_nanf16"
            | "__builtin_nansf16"
            | "__builtin_nanf"
            | "__builtin_nanl"
            | "__builtin_nans"
            | "__builtin_nansf"
            | "__builtin_nansl"
            | "__builtin_huge_valf128"
            | "__builtin_inff128"
            | "__builtin_nanf128"
            | "__builtin_nansf128" => {
                self.expect("(")?;
                // The payload of a NaN: the integer of its string, as
                // strtoull reads it in base 0 (none where it reads none).
                let mut payload = 0;
                if !self.is(")") {
                    let e = self.assign_expr()?;
                    if let ExprKind::Str(id) = e.kind {
                        let bytes = &self.unit.strings[id as usize].bytes;
                        let text: String = bytes.iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
                        payload = nan_payload(&text);
                    }
                }
                self.expect(")")?;
                // `__builtin_inf` and `__builtin_huge_val` are of `double`,
                // as `__builtin_nan`; their names end in `f` and `l` too.
                let ty = match name {
                    "__builtin_inf" | "__builtin_huge_val" | "__builtin_nan" | "__builtin_nans" => DOUBLE,
                    _ if name.ends_with("f16") && self.types.half => HALF,
                    _ if name.ends_with("f16") => return err(loc, "no _Float16 on this target"),
                    _ if name.ends_with("f128") && self.types.float128 => Type::Float128,
                    _ if name.ends_with("f128") => return err(loc, "no _Float128 on this target"),
                    _ if name.ends_with('f') => Type::Float,
                    _ => Type::Double(true),
                };
                if name == "__builtin_nansf16" {
                    return err(loc, "a signaling NaN of type _Float16 is not supported");
                }
                if !name.contains("nan") {
                    return Ok(mk(ExprKind::Float(f64::INFINITY), ty, loc));
                }
                let signaling = name.starts_with("__builtin_nans");
                // The tree has the constants of `float` as a `double`, and to
                // convert a signaling NaN makes it quiet: its bits.
                if signaling && ty == Type::Float {
                    let bits = Expr::int(quad::signaling_nan(payload, quad::SINGLE), UINT, loc);
                    let items = vec![InitItem { offset: 0, kind: InitKind::Scalar(bits, None) }];
                    return Ok(mk(ExprKind::Union(Box::new(Init { items })), ty, loc));
                }
                if self.types.is_quad(&ty) {
                    let f = self.types.quad_format(&ty);
                    let v = if signaling { quad::signaling_nan(payload, f) } else { quad::nan(payload, f) };
                    return Ok(mk(ExprKind::Quad(v), ty, loc));
                }
                if signaling {
                    let v = f64::from_bits(quad::signaling_nan(payload, quad::DOUBLE) as u64);
                    return Ok(mk(ExprKind::Float(v), ty, loc));
                }
                let v = if ty.is_half() {
                    half::to_f64(0x7e00 | (payload as u16 & 0x1ff))
                } else if ty == Type::Float {
                    f64::from(f32::from_bits(0x7fc0_0000 | (payload as u32 & 0x3f_ffff)))
                } else {
                    f64::from_bits(0x7ff8_0000_0000_0000 | (payload as u64 & 0x7_ffff_ffff_ffff))
                };
                return Ok(mk(ExprKind::Float(v), ty, loc));
            }
            "__ryvex_write" => {
                self.expect("(")?;
                let mut args = vec![];
                for (i, ty) in [INT, Type::ptr(Type::Void), LONG].iter().enumerate() {
                    if i > 0 {
                        self.expect(",")?;
                    }
                    let a = self.assign_expr()?;
                    args.push(self.assign_conv(a, ty, "argument passing")?);
                }
                self.expect(")")?;
                return Ok(mk(ExprKind::SysWrite(args), LONG, loc));
            }
            "__builtin_alloca"
            | "__builtin_alloca_uninitialized"
            | "__builtin_alloca_with_align"
            | "__builtin_alloca_with_align_uninitialized" => {
                self.expect("(")?;
                return self.alloca(name.contains("with_align"), !name.ends_with("uninitialized"), loc);
            }
            "alloca" if self.is("(") => {
                self.pos += 1;
                return self.alloca(false, true, loc);
            }
            "__ryvex_exit" => {
                self.expect("(")?;
                let a = self.assign_expr()?;
                let a = self.assign_conv(a, &INT, "argument passing")?;
                self.expect(")")?;
                return Ok(mk(ExprKind::SysExit(bx(a)), Type::Void, loc));
            }
            _ => {}
        }
        if let Some(e) = self.fortify_builtin(name, loc)? {
            return Ok(e);
        }
        if let Some(e) = self.computed_builtin(name, loc)? {
            return Ok(e);
        }
        if let Some(e) = self.atomic_builtin(name, loc)? {
            return Ok(e);
        }
        if let Some(e) = self.other_builtin(name, loc)? {
            return Ok(e);
        }
        // A function of the C library, by the name of the builtin.
        if let Some(base) = name.strip_prefix("__builtin_")
            && let Some(e) = self.library_function(base, loc)
        {
            if !self.is("(") {
                return err(loc, "builtin functions must be directly called");
            }
            return Ok(e);
        }
        if self.is("(") && !name.starts_with("__builtin_") && !self.c23 {
            return self.implicit_function(name, loc);
        }
        if self.is("(") {
            return err(loc, format!("call to undeclared function '{name}'"));
        }
        err(loc, format!("use of undeclared identifier '{name}'"))
    }
}

impl Parser {
    /// The arguments of `alloca` (after its `(`): the size, and with
    /// `align`, the alignment in bits, a constant. Its memory may be `made`
    /// zero, or a pattern ([`crate::Options::fill_locals`]).
    fn alloca(&mut self, align: bool, made: bool, loc: Loc) -> Result<Expr> {
        if self.fctx.is_none() {
            return err(loc, "alloca outside a function");
        }
        let size = self.assign_expr()?;
        let size = self.assign_conv(size, &self.size_type(), "argument passing")?;
        let mut bytes = 16;
        if align {
            self.expect(",")?;
            let a = self.assign_expr()?;
            match consteval::int(&a, &self.types) {
                Some(bits) if bits >= 8 && (bits as u64).is_power_of_two() && bits <= 4096 * 8 => {
                    bytes = (bits as u64 / 8).max(16);
                }
                _ => {
                    return err(
                        a.loc,
                        "the alignment of __builtin_alloca_with_align is not a power of 2 of 8 to 32768 bits",
                    );
                }
            }
        }
        self.expect(")")?;
        let fill = self.dialect.fill_locals.filter(|_| made);
        Ok(mk(ExprKind::Alloca(bx(size), bytes, fill), Type::ptr(Type::Void), loc))
    }

    /// The builtins computed in place, see [`Builtin`]; `None` for other
    /// names.
    fn computed_builtin(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        let Some(base) = name.strip_prefix("__builtin_") else { return Ok(None) };
        let long = self.long_kind();
        let int_suffix = |b: &str, f: &str| -> Option<IntKind> {
            match b.strip_prefix(f)? {
                "" => Some(IntKind::Int),
                "l" => Some(long),
                "ll" => Some(IntKind::Long),
                _ => None,
            }
        };
        let mut found = None;
        for (f, op) in [
            ("popcount", Builtin::Popcount),
            ("clz", Builtin::Clz),
            ("ctz", Builtin::Ctz),
            ("ffs", Builtin::Ffs),
            ("parity", Builtin::Parity),
        ] {
            if let Some(kind) = int_suffix(base, f) {
                let signed = op == Builtin::Ffs;
                found = Some((op, vec![Type::int(kind, !signed)], INT));
            }
        }
        if let Some(bits) = base.strip_prefix("bswap") {
            let kind = match bits {
                "16" => IntKind::Short,
                "32" => IntKind::Int,
                "64" => self.int64_kind(),
                _ => return Ok(None),
            };
            let t = Type::int(kind, false);
            found = Some((Builtin::Bswap, vec![t.clone()], t));
        }
        match base {
            "fabs" => found = Some((Builtin::Fabs, vec![DOUBLE], DOUBLE)),
            "fabsl" => found = Some((Builtin::Fabs, vec![Type::Double(true)], Type::Double(true))),
            "fabsf" => found = Some((Builtin::Fabs, vec![Type::Float], Type::Float)),
            "fabsf128" if self.types.float128 => {
                found = Some((Builtin::Fabs, vec![Type::Float128], Type::Float128));
            }
            "fabsf16" if self.types.half => found = Some((Builtin::Fabs, vec![HALF], HALF)),
            _ => {}
        }
        if let Some((op, params, ret)) = found {
            self.expect("(")?;
            let a = self.assign_expr()?;
            self.expect(")")?;
            let a = self.assign_conv(a, &params[0], "argument passing")?;
            return Ok(Some(mk(ExprKind::Builtin(op, vec![a]), ret, loc)));
        }
        // The comparisons that raise no exception for a NaN: those of the
        // operators, which raise none here but where the environment of
        // floats is accessed.
        let quiet = match base {
            "isgreater" => Some(BinOp::Gt),
            "isgreaterequal" => Some(BinOp::Ge),
            "isless" => Some(BinOp::Lt),
            "islessequal" => Some(BinOp::Le),
            _ => None,
        };
        let op = match base {
            _ if quiet.is_some() => Builtin::Unordered,
            "isunordered" => Builtin::Unordered,
            "isnan" => Builtin::Is(FloatClass::Nan),
            "islessgreater" => Builtin::LessGreater,
            "isinf" => Builtin::Is(FloatClass::Infinite),
            "isinf_sign" => Builtin::IsInfSign,
            "isfinite" => Builtin::Is(FloatClass::Finite),
            "isnormal" => Builtin::Is(FloatClass::Normal),
            "issubnormal" => Builtin::Is(FloatClass::Subnormal),
            "iszero" => Builtin::Is(FloatClass::Zero),
            "signbit" | "signbitf" | "signbitl" => Builtin::Is(FloatClass::Negative),
            "fpclassify" => Builtin::FpClassify,
            "add_overflow" => Builtin::Overflow(BinOp::Add),
            "sub_overflow" => Builtin::Overflow(BinOp::Sub),
            "mul_overflow" => Builtin::Overflow(BinOp::Mul),
            _ => return Ok(None),
        };
        self.expect("(")?;
        let mut args = vec![self.assign_expr()?];
        while self.eat(",") {
            args.push(self.assign_expr()?);
        }
        self.expect(")")?;
        let mut args: Vec<Expr> = args.into_iter().map(|a| self.rvalue(a)).collect();
        let want = match op {
            Builtin::Overflow(_) => 3,
            Builtin::FpClassify => 6,
            Builtin::LessGreater | Builtin::Unordered => 2,
            _ => 1,
        };
        if args.len() != want {
            return err(loc, format!("'{name}' takes {want} arguments"));
        }
        if let Builtin::Overflow(_) = op {
            let ok = |t: &Type| t.is_integer() && !t.is_bool();
            let res = args[2].ty.pointee().cloned();
            if !ok(&args[0].ty) || !ok(&args[1].ty) || !res.as_ref().is_some_and(ok) {
                return err(loc, format!("'{name}' wants two integers and a pointer to an integer"));
            }
            if args[2].ty.pointee_cv().constant {
                return err(args[2].loc, format!("'{name}' would write a const object"));
            }
            if let Some(wide) = args[..2].iter().map(|a| &a.ty).chain(&res).find(|t| t.is_wide_int()) {
                return err(loc, format!("'{name}' on {} is not supported", self.types.name(wide)));
            }
            return Ok(Some(mk(ExprKind::Builtin(op, args), BOOL, loc)));
        }
        if args.iter().any(|a| !a.ty.is_arith()) {
            return err(loc, format!("'{name}' wants floating arguments"));
        }
        // The five values `__builtin_fpclassify` chooses from come before
        // the float; they are kept after it.
        let mut classes = vec![];
        if op == Builtin::FpClassify {
            for a in args.drain(..5) {
                classes.push(self.assign_conv(a, &INT, "argument passing")?);
            }
        }
        // Those of `_Float16` alone tell its classes; any other is a `float` at
        // least.
        let half = args.iter().all(|a| a.ty.is_half());
        let mut ty = args.iter().fold(if half { HALF } else { Type::Float }, |t, a| common(&t, &a.ty));
        if quiet.is_some() || matches!(op, Builtin::LessGreater | Builtin::Unordered) {
            ty = common(&ty, &Type::Float);
        }
        ty = match base {
            "signbitf" => Type::Float,
            "signbitl" => Type::Double(true),
            _ if !ty.is_float() => DOUBLE,
            _ => ty,
        };
        args = args.into_iter().map(|a| self.cast(a, &ty)).collect();
        if let Some(op) = quiet {
            let b = args.pop().expect("two operands");
            let a = args.pop().expect("two operands");
            if self.computed_at_run() && !self.types.is_quad(&ty) {
                return Ok(Some(mk(ExprKind::Builtin(Builtin::Quiet(op), vec![a, b]), INT, loc)));
            }
            return Ok(Some(mk(ExprKind::Binary(op, bx(a), bx(b)), INT, loc)));
        }
        args.extend(classes);
        Ok(Some(mk(ExprKind::Builtin(op, args), INT, loc)))
    }
}

/// Parses a hexadecimal floating constant, without its `0x` prefix check
/// done: `0x1.8p3`.
/// The integer of the string of `__builtin_nan`, read as strtoull reads it
/// in base 0 (hexadecimal after 0x, octal after 0), as far as its digits
/// go.
fn nan_payload(text: &str) -> u128 {
    let text = text.trim();
    let (digits, radix) = match text.get(..2) {
        Some("0x" | "0X") => (&text[2..], 16),
        _ if text.starts_with('0') => (text, 8),
        _ => (text, 10),
    };
    digits
        .chars()
        .map_while(|c| c.to_digit(radix))
        .fold(0u128, |v, d| v.wrapping_mul(u128::from(radix)).wrapping_add(u128::from(d)))
}

/// Whether two constants of one type are the same number, or both no number.
fn same(a: &Const, b: &Const) -> bool {
    match (a, b) {
        (Const::Float(x), Const::Float(y)) => x == y || x.is_nan() && y.is_nan(),
        _ => a == b,
    }
}

/// The function that a call names, if it names one.
fn symbol_of(callee: &Expr) -> Option<&Rc<str>> {
    match &callee.kind {
        ExprKind::Global(name) if callee.ty.is_func() => Some(name),
        ExprKind::Decay(e) | ExprKind::Addr(e) => symbol_of(e),
        _ => None,
    }
}
