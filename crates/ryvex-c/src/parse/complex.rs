//! The `_Complex` numbers: their operations and their conversions, as the
//! tree has them ([`crate::complex`]), and the builtins on them.

use super::expr::{bx, mk};
use super::fortify::has_side_effects;
use super::*;

impl Parser {
    /// A number converted to the `_Complex` type `to`: a real one has the
    /// imaginary part zero.
    fn to_complex(&self, e: Expr, to: &Type) -> Expr {
        let part = to.complex_part().expect("a _Complex type");
        let loc = e.loc;
        if e.ty.is_complex() {
            return if e.ty == *to { e } else { mk(ExprKind::Cast(bx(e)), to.clone(), loc) };
        }
        let zero = self.cast(Expr::int(0, INT, loc), part);
        mk(ExprKind::Complex(bx(self.cast(e, part)), bx(zero)), to.clone(), loc)
    }

    /// A number converted to the type `to`, `_Complex` one of them or both:
    /// a real type has the real part (C17 6.3.1.7), `_Bool` whether any of
    /// the two is not zero.
    pub(super) fn cast_complex(&self, e: Expr, to: &Type) -> Expr {
        if to.is_complex() {
            return self.to_complex(e, to);
        }
        let loc = e.loc;
        if to.is_bool() {
            return self.cast(self.nonzero(e, BinOp::Ne), to);
        }
        let re = self.part(e, false);
        // A value, not the object it reads.
        if re.ty == *to { mk(ExprKind::Cast(bx(re)), to.clone(), loc) } else { self.cast(re, to) }
    }

    /// The real or the imaginary part of a `_Complex` number: an object when
    /// the number is one, not a `const` one whatever the number is, as GCC
    /// and clang have it.
    fn part(&self, e: Expr, imaginary: bool) -> Expr {
        let field = self.types.part_field(&e.ty, imaginary);
        let (ty, loc) = (field.ty.clone(), e.loc);
        let cv = Cv { constant: false, ..e.cv() };
        mk(ExprKind::Member(bx(e), field), ty, loc).qualified(cv)
    }

    /// `e != 0`, or `e == 0`, of a `_Complex` number.
    fn nonzero(&self, e: Expr, op: BinOp) -> Expr {
        let loc = e.loc;
        let zero = self.cast(Expr::int(0, INT, loc), e.ty.complex_part().expect("a _Complex type"));
        mk(ExprKind::Binary(op, bx(e), bx(zero)), INT, loc)
    }

    /// A value as a condition: whether a `_Complex` number is not zero, any
    /// other value as it is.
    pub(super) fn as_condition(&self, e: Expr) -> Expr {
        if e.ty.is_complex() { self.nonzero(e, BinOp::Ne) } else { e }
    }

    /// An operand of an operation in the `_Complex` type `ty`: a real one
    /// stays real, converted to the type of the parts.
    fn complex_operand(&self, e: Expr, ty: &Type) -> Expr {
        if e.ty.is_complex() {
            self.to_complex(e, ty)
        } else {
            self.cast(e, ty.complex_part().expect("a _Complex type"))
        }
    }

    /// `a op b`, one of them at least a `_Complex` number, the other a
    /// number: `+`, `-`, `*`, `/`, `==` and `!=`.
    pub(super) fn complex_binary(&self, op: BinOp, a: Expr, b: Expr, loc: Loc) -> Option<Expr> {
        if !a.ty.is_number() || !b.ty.is_number() {
            return None;
        }
        let ty = common_complex(&a.ty, &b.ty)?;
        let rty = match op {
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => ty.clone(),
            BinOp::Eq | BinOp::Ne => INT,
            _ => return None,
        };
        self.needs_functions(op, a.ty.is_complex(), b.ty.is_complex(), &ty);
        let (a, b) = (self.complex_operand(a, &ty), self.complex_operand(b, &ty));
        Some(mk(ExprKind::Binary(op, bx(a), bx(b)), rty, loc))
    }

    /// `lhs op= rhs`, one of them at least a `_Complex` number.
    pub(super) fn complex_assign(&self, op: BinOp, lhs: Expr, rhs: Expr, loc: Loc) -> Result<Expr> {
        let ty = lhs.ty.value().clone();
        let arithmetic = matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div);
        if !arithmetic || !ty.is_number() || !rhs.ty.is_number() {
            return err(loc, "invalid operands of an assignment of a _Complex number");
        }
        let Some(comp) = common_complex(&ty, &rhs.ty) else {
            return err(loc, "_Complex _Float16 is not supported");
        };
        self.needs_functions(op, ty.is_complex(), rhs.ty.is_complex(), &comp);
        let rhs = self.complex_operand(rhs, &comp);
        Ok(Self::updated(op, lhs, rhs, (comp, 0), false, loc))
    }

    /// Remembers which functions of [`crate::complex::own_functions`] the
    /// unit needs, where the C library has none.
    fn needs_functions(&self, op: BinOp, a: bool, b: bool, ty: &Type) {
        let part = ty.complex_part().expect("a _Complex type");
        let called = b && (op == BinOp::Div || a && op == BinOp::Mul);
        if self.os == Os::Windows && called && part.is_float() && !self.dialect.limited_range {
            let (double, float) = self.complex_functions.get();
            let is_float = *part == Type::Float;
            self.complex_functions.set((double || !is_float, float || is_float));
        }
    }

    /// The functions of the products and the quotients the unit needs,
    /// defined at its end.
    pub(super) fn define_complex_functions(&mut self) -> Result<()> {
        let (double, float) = self.complex_functions.take();
        for (needed, float) in [(double, false), (float, true)] {
            if !needed {
                continue;
            }
            self.define(&crate::complex::own_functions(float))?;
        }
        // What the functions themselves compute needs no others.
        self.complex_functions.take();
        Ok(())
    }

    /// Reads declarations of RYVEX, in C, after those of the unit.
    pub(super) fn define(&mut self, source: &str) -> Result<()> {
        self.read_from(source, self.loc());
        while !self.at_end() {
            self.external_decl()?;
        }
        Ok(())
    }

    /// Reads the tokens of `source` from here on, all at `loc`.
    pub(super) fn read_from(&mut self, source: &str, loc: Loc) {
        let mut tokens = crate::lex::tokenize(source, loc.file, crate::lex::Syntax::default());
        tokens.iter_mut().for_each(|t| t.loc = loc);
        self.toks = tokens;
        self.pos = 0;
    }

    /// The unary operators `+`, `-`, `~` (the conjugate, of GNU C) and `!`
    /// on a `_Complex` number.
    pub(super) fn complex_unary(&self, op: &str, e: Expr, loc: Loc) -> Expr {
        let ty = e.ty.clone();
        match op {
            "+" => mk(ExprKind::Cast(bx(e)), ty, loc),
            "-" => mk(ExprKind::Unary(UnOp::Neg, bx(e)), ty, loc),
            "~" => mk(ExprKind::Unary(UnOp::BitNot, bx(e)), ty, loc),
            _ => Expr { loc, ..self.nonzero(e, BinOp::Eq) },
        }
    }

    /// `__real__ e` and `__imag__ e`: a part, an object when `e` is one. A
    /// real number is its own real part, and has the imaginary part zero.
    pub(super) fn part_of(&self, e: Expr, imaginary: bool, loc: Loc) -> Result<Expr> {
        // One of an `_Atomic` number is a value: the number is read whole.
        let e = if e.ty.is_atomic() && e.ty.value().is_complex() { self.rvalue(e) } else { e };
        if e.ty.is_complex() {
            return Ok(Expr { loc, ..self.part(e, imaginary) });
        }
        let ty = e.ty.value().clone();
        if !ty.is_arith() {
            let name = self.types.name(&ty);
            return err(loc, format!("a part of a '{name}', not a number"));
        }
        if !imaginary {
            return Ok(e);
        }
        let zero = self.cast(Expr::int(0, INT, loc), &ty);
        let effects = has_side_effects(&e);
        Ok(if effects { mk(ExprKind::Comma(bx(e), bx(zero)), ty, loc) } else { zero })
    }

    /// The builtins on `_Complex` numbers computed in place: the number of
    /// two parts, its parts and its conjugate. `None` for other names.
    pub(super) fn complex_builtin(&mut self, base: &str, loc: Loc) -> Result<Option<Expr>> {
        if base == "complex" {
            let args = self.some_arguments("__builtin_complex", 2, 2, loc)?;
            let [re, im] = <[Expr; 2]>::try_from(args).expect("two arguments");
            if !re.ty.is_float() || re.ty != im.ty {
                return err(loc, "the arguments of __builtin_complex are two floats of one type");
            }
            let ty = Type::complex(&re.ty).expect("a float");
            return Ok(Some(mk(ExprKind::Complex(bx(re), bx(im)), ty, loc)));
        }
        let of = |name: &str| match base.strip_prefix(name)? {
            "" => Some(DOUBLE),
            "f" => Some(Type::Float),
            "l" => Some(Type::Double(true)),
            _ => None,
        };
        for name in ["creal", "cimag", "conj"] {
            let Some(part) = of(name).filter(|_| self.is("(")) else { continue };
            let mut args = self.some_arguments(&format!("__builtin_{base}"), 1, 1, loc)?;
            let ty = Type::complex(&part).expect("a float");
            let z = self.assign_conv(args.remove(0), &ty, "argument passing")?;
            return Ok(Some(match name {
                "conj" => self.complex_unary("~", z, loc),
                // A value, not the object it reads.
                _ => mk(ExprKind::Cast(bx(self.part(z, name == "cimag"))), part, loc),
            }));
        }
        Ok(None)
    }

    /// The value of the initializer of a `_Complex` object, after its `{`:
    /// two parts, `{re, im}`, as clang has it, or one value, as that of a
    /// scalar. None, nothing read, when it is no expression.
    pub(super) fn complex_braces(&mut self, ty: &Type) -> Result<Option<Expr>> {
        let part = ty.complex_part().expect("a _Complex type");
        if self.is("}") || self.is("{") || self.is(".") {
            return Ok(None);
        }
        let re = self.assign_expr()?;
        // Read once: a statement expression may have a label in it.
        if !self.eat(",") || self.is("}") {
            self.expect("}")?;
            return Ok(Some(self.assign_conv(re, ty, "initialization")?));
        }
        let re = self.assign_conv(re, part, "initialization")?;
        let im = self.assign_expr()?;
        let im = self.assign_conv(im, part, "initialization")?;
        // Extra elements are ignored, as those of a scalar are.
        while self.eat(",") && !self.is("}") {
            self.assign_expr()?;
        }
        let loc = self.expect("}")?;
        Ok(Some(mk(ExprKind::Complex(bx(re), bx(im)), ty.clone(), loc)))
    }
}
