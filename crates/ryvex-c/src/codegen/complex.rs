//! The `_Complex` numbers: each operation is one on the two parts, held as
//! the values of their type are; in memory they are the two members of a
//! structure, which is how a call gives and takes one ([`crate::complex`]).

use super::*;

/// The real and the imaginary part, each of the type of the parts.
type Parts = [RV; 2];

impl FnGen<'_> {
    /// The expressions that compute on `_Complex` numbers; `None` for the
    /// others, and for those that only say where one is.
    pub(super) fn expr_complex(&mut self, e: &Expr) -> Result<Option<RV>> {
        if let ExprKind::Member(z, f) = &e.kind
            && z.ty.is_complex()
            && !designates(z)
        {
            let parts = self.parts(z)?;
            return Ok(Some(parts[usize::from(f.offset != 0)]));
        }
        // `x += z`: the value is a real number.
        if let ExprKind::CompoundAssign(op, l, r, comp, _) = &e.kind
            && comp.is_complex()
            && !e.ty.is_complex()
        {
            return self.update_real(*op, l, r, comp, e.loc).map(Some);
        }
        let Some(part) = e.ty.complex_part() else { return Ok(None) };
        let computed = matches!(
            e.kind,
            ExprKind::Complex(..)
                | ExprKind::Unary(..)
                | ExprKind::Binary(..)
                | ExprKind::Cast(_)
                | ExprKind::Assign(..)
                | ExprKind::CompoundAssign(..)
                | ExprKind::IncDec(..)
                | ExprKind::Cond(..)
        );
        if !computed {
            return Ok(None);
        }
        let parts = self.parts(e)?;
        Ok(Some(RV::Mem(self.spill_parts(parts, part))))
    }

    /// The parts of a value of a `_Complex` type.
    pub(super) fn parts(&mut self, e: &Expr) -> Result<Parts> {
        let Some(part) = e.ty.complex_part() else { return err(e.loc, "internal error: expected a _Complex number") };
        Ok(match &e.kind {
            ExprKind::Complex(re, im) => [self.part(re)?, self.part(im)?],
            ExprKind::Cast(x) => match x.ty.complex_part() {
                Some(from) => {
                    let parts = self.parts(x)?;
                    self.convert_parts(parts, from, part, e.loc)?
                }
                None => {
                    let re = self.part(x)?;
                    [self.convert(re, &x.ty, part, e.loc)?, self.zero_part(part, e.loc)?]
                }
            },
            ExprKind::Unary(op, x) => {
                let [re, im] = self.parts(x)?;
                let re = if *op == UnOp::Neg { self.neg_part(re, part, e.loc)? } else { re };
                [re, self.neg_part(im, part, e.loc)?]
            }
            ExprKind::Binary(op, a, b) => {
                let x = self.operand(a)?;
                let y = self.operand(b)?;
                self.complex_arith(*op, x, y, &e.ty, e.loc)?
            }
            ExprKind::Comma(a, b) => {
                self.expr(a)?;
                self.parts(b)?
            }
            ExprKind::Assign(l, r) => {
                let parts = self.parts(r)?;
                let lv = self.lvalue(l)?;
                self.store_parts(parts, lv, part)?;
                parts
            }
            ExprKind::CompoundAssign(op, l, r, comp, _) => {
                let to = comp.complex_part().expect("a _Complex type");
                let y = self.operand(r)?;
                let lv = self.lvalue(l)?;
                let old = self.load_parts(lv, part);
                let [re, im] = self.convert_parts(old, part, to, e.loc)?;
                let new = self.complex_arith(*op, (re, Some(im)), y, comp, e.loc)?;
                let new = self.convert_parts(new, to, part, e.loc)?;
                self.store_parts(new, lv, part)?;
                new
            }
            // One more or one less of the real part.
            ExprKind::IncDec(prefix, inc, x, _) => {
                let lv = self.lvalue(x)?;
                let [re, im] = self.load_parts(lv, part);
                let one = self.iconst(T::I32, 1);
                let one = self.convert(RV::Val(one), &crate::types::INT, part, e.loc)?;
                let op = if *inc { ast::BinOp::Add } else { ast::BinOp::Sub };
                let new = [self.part_arith(op, re, one, part, e.loc)?, im];
                self.store_parts(new, lv, part)?;
                if *prefix { new } else { [re, im] }
            }
            ExprKind::Cond(c, a, b) => match self.known_truth(c) {
                Some(true) => self.parts(a)?,
                Some(false) => self.parts(b)?,
                None => {
                    let (tb, fb, end) = (self.new_block(), self.new_block(), self.new_block());
                    self.cond_branch(c, tb, fb)?;
                    let at = self.parts_slot(part);
                    for (block, x) in [(tb, a), (fb, b)] {
                        self.switch_to(block);
                        let parts = self.parts(x)?;
                        self.store_parts(parts, at, part)?;
                        self.jump(end);
                    }
                    self.switch_to(end);
                    self.load_parts(at, part)
                }
            },
            _ if designates(e) => {
                let lv = self.lvalue(e)?;
                self.load_parts(lv, part)
            }
            _ => {
                let base = self.mem(e)?;
                self.load_parts(plain(base), part)
            }
        })
    }

    /// Whether two numbers, one at least `_Complex`, are equal, or are not:
    /// an `i8`.
    pub(super) fn compare_complex(&mut self, op: ast::BinOp, a: &Expr, b: &Expr) -> Result<Value> {
        let part = a.ty.complex_part().or(b.ty.complex_part()).expect("a _Complex operand");
        let ((a_re, a_im), (b_re, b_im)) = (self.operand(a)?, self.operand(b)?);
        let (a_im, b_im) = (self.or_zero(a_im, part, a.loc)?, self.or_zero(b_im, part, a.loc)?);
        let re = self.compare_parts(op, a_re, b_re, part, a.loc)?;
        let im = self.compare_parts(op, a_im, b_im, part, a.loc)?;
        Ok(self.bin(if op == ast::BinOp::Eq { IrBin::And } else { IrBin::Or }, re, im))
    }

    fn compare_parts(&mut self, op: ast::BinOp, x: RV, y: RV, part: &Type, loc: Loc) -> Result<Value> {
        Ok(match (x, y) {
            (RV::Wide(x), RV::Wide(y)) => self.quad_compare(op, x, y, self.types.is_x87(part)),
            (RV::Val(x), RV::Val(y)) if part.is_float() => self.fcmp(fcond(op), x, y),
            (RV::Val(x), RV::Val(y)) => self.icmp(icond(op, part.is_signed()), x, y),
            _ => return err(loc, "internal error: expected a part of a _Complex number"),
        })
    }

    /// `l op= r` where `l` is a real number and `r` a `_Complex` one: the
    /// real part of the result.
    fn update_real(&mut self, op: ast::BinOp, l: &Expr, r: &Expr, comp: &Type, loc: Loc) -> Result<RV> {
        let (ty, part) = (l.ty.value(), comp.complex_part().expect("a _Complex type"));
        let y = self.operand(r)?;
        let lv = self.lvalue(l)?;
        let wide = self.types.is_pair(ty);
        let old = if wide { RV::Wide(self.load_wide_of(lv, ty)) } else { RV::Val(self.load_lv(lv, ty)) };
        let old = self.convert(old, ty, part, loc)?;
        let new = self.complex_arith(op, (old, None), y, comp, loc)?;
        Ok(match self.real_of(new, part, ty, loc)? {
            RV::Wide(p) => {
                self.store_wide(p, lv);
                RV::Wide(p)
            }
            RV::Val(v) => {
                self.store_lv(lv, v, ty);
                RV::Val(self.assigned(lv, v, ty))
            }
            _ => return err(loc, "internal error: expected a scalar value"),
        })
    }

    /// A `_Complex` number converted to the real type `ty`: its real part,
    /// or for `_Bool` whether one of the two is not zero.
    pub(super) fn real_of(&mut self, [re, im]: Parts, part: &Type, ty: &Type, loc: Loc) -> Result<RV> {
        let re = self.convert(re, part, ty, loc)?;
        if !ty.is_bool() {
            return Ok(re);
        }
        let im = self.convert(im, part, ty, loc)?;
        let (re, im) = (self.rv_scalar(re, loc)?, self.rv_scalar(im, loc)?);
        Ok(RV::Val(self.bin(IrBin::Or, re, im)))
    }

    // --- The parts ---

    /// A scalar, a `long double` of 128 bits as its two words.
    fn part(&mut self, e: &Expr) -> Result<RV> {
        if self.types.is_pair(&e.ty) { Ok(RV::Wide(self.wide(e)?)) } else { Ok(RV::Val(self.rval(e)?)) }
    }

    /// An operand of an operation: the real part, and the imaginary one but
    /// for a real number.
    pub(super) fn operand(&mut self, e: &Expr) -> Result<(RV, Option<RV>)> {
        if e.ty.is_complex() {
            let [re, im] = self.parts(e)?;
            return Ok((re, Some(im)));
        }
        Ok((self.part(e)?, None))
    }

    fn zero_part(&mut self, part: &Type, loc: Loc) -> Result<RV> {
        let zero = self.iconst(T::I32, 0);
        self.convert(RV::Val(zero), &crate::types::INT, part, loc)
    }

    fn or_zero(&mut self, v: Option<RV>, part: &Type, loc: Loc) -> Result<RV> {
        v.map_or_else(|| self.zero_part(part, loc), Ok)
    }

    pub(super) fn convert_parts(&mut self, [re, im]: Parts, from: &Type, to: &Type, loc: Loc) -> Result<Parts> {
        if from == to {
            return Ok([re, im]);
        }
        Ok([self.convert(re, from, to, loc)?, self.convert(im, from, to, loc)?])
    }

    fn neg_part(&mut self, v: RV, part: &Type, loc: Loc) -> Result<RV> {
        match v {
            RV::Wide(p) => Ok(RV::Wide(self.quad_neg(p, self.types.is_x87(part)))),
            RV::Val(v) => {
                let t = self.ty(v);
                let op = if part.is_float() { IrUn::FNeg } else { IrUn::Neg };
                Ok(RV::Val(self.push(Inst::Unary(op, v), Some(t))))
            }
            _ => err(loc, "internal error: expected a part of a _Complex number"),
        }
    }

    /// An operation on two parts: of integers, one that wraps, done in the
    /// type they are promoted to.
    fn part_arith(&mut self, op: ast::BinOp, x: RV, y: RV, part: &Type, loc: Loc) -> Result<RV> {
        let (RV::Val(a), RV::Val(b)) = (x, y) else { return self.arith_rv(op, x, y, part, loc) };
        if part.is_float() {
            return self.arith_rv(op, x, y, part, loc);
        }
        let ty = promote(part);
        let (a, b) = (self.conv(a, part, &ty), self.conv(b, part, &ty));
        let r = self.arith(op, a, b, &ty);
        Ok(RV::Val(self.conv(r, &ty, part)))
    }

    /// Room for the two parts.
    fn parts_slot(&mut self, part: &Type) -> LV {
        let size = self.types.size(part);
        plain(self.slot((2 * size).next_multiple_of(8), self.types.align(part)))
    }

    pub(super) fn spill_parts(&mut self, parts: Parts, part: &Type) -> Value {
        let at = self.parts_slot(part);
        self.store_parts(parts, at, part).expect("two parts");
        at.base
    }

    pub(super) fn load_parts(&mut self, lv: LV, part: &Type) -> Parts {
        let size = self.types.size(part) as i64;
        [0, size].map(|off| {
            let lv = LV { off: lv.off + off, ..lv };
            if self.types.is_pair(part) {
                RV::Wide(self.load_wide_of(lv, part))
            } else {
                RV::Val(self.load_lv(lv, part))
            }
        })
    }

    pub(super) fn store_parts(&mut self, parts: Parts, lv: LV, part: &Type) -> Result<()> {
        let size = self.types.size(part) as i64;
        for (off, v) in [0, size].into_iter().zip(parts) {
            let lv = LV { off: lv.off + off, ..lv };
            match v {
                RV::Wide(p) => self.store_wide(p, lv),
                RV::Val(v) => self.store_lv(lv, v, part),
                _ => return err(Loc::default(), "internal error: expected a part of a _Complex number"),
            }
        }
        Ok(())
    }

    // --- Arithmetic ---

    /// `x op y`, the parts of the operands being of the type of those of
    /// `ty`.
    pub(super) fn complex_arith(
        &mut self,
        op: ast::BinOp,
        (a, b): (RV, Option<RV>),
        (c, d): (RV, Option<RV>),
        ty: &Type,
        loc: Loc,
    ) -> Result<Parts> {
        use ast::BinOp::{Add, Div, Mul, Sub};
        let part = ty.complex_part().expect("a _Complex type");
        // The plain formulas, which find no infinite result among NaNs.
        let formulas = part.is_integer() || self.unit.limited_range;
        let mut arith = |op, x, y| self.part_arith(op, x, y, part, loc);
        Ok(match (op, b, d) {
            (Add | Sub, Some(b), Some(d)) => [arith(op, a, c)?, arith(op, b, d)?],
            (Add | Sub, Some(b), None) => [arith(op, a, c)?, b],
            (Add, None, Some(d)) => [arith(op, a, c)?, d],
            (Sub, None, Some(d)) => {
                let re = arith(op, a, c)?;
                [re, self.neg_part(d, part, loc)?]
            }
            (Mul, None, Some(d)) => [arith(op, a, c)?, arith(op, a, d)?],
            (Mul | Div, Some(b), None) => [arith(op, a, c)?, arith(op, b, c)?],
            (Mul, Some(b), Some(d)) => {
                let (ac, bd) = (arith(Mul, a, c)?, arith(Mul, b, d)?);
                let (ad, bc) = (arith(Mul, a, d)?, arith(Mul, b, c)?);
                let r = [arith(Sub, ac, bd)?, arith(Add, ad, bc)?];
                if formulas {
                    return Ok(r);
                }
                self.or_library(r, [a, b, c, d], ty, loc)?
            }
            (Div, b, Some(d)) => {
                if !formulas {
                    let b = self.or_zero(b, part, loc)?;
                    return self.call_complex("div", [a, b, c, d], ty, loc);
                }
                let (cc, dd) = (arith(Mul, c, c)?, arith(Mul, d, d)?);
                let den = arith(Add, cc, dd)?;
                let (ac, ad) = (arith(Mul, a, c)?, arith(Mul, a, d)?);
                let (re, im) = match b {
                    Some(b) => {
                        let (bd, bc) = (arith(Mul, b, d)?, arith(Mul, b, c)?);
                        (arith(Add, ac, bd)?, arith(Sub, bc, ad)?)
                    }
                    None => (ac, self.neg_part(ad, part, loc)?),
                };
                [self.part_arith(Div, re, den, part, loc)?, self.part_arith(Div, im, den, part, loc)?]
            }
            _ => return err(loc, "internal error: an operation on _Complex numbers"),
        })
    }

    /// The product `r` of `(a, b)` and `(c, d)`, or when both its parts are
    /// NaN that of the library, which finds the infinite ones.
    fn or_library(&mut self, r: Parts, operands: [RV; 4], ty: &Type, loc: Loc) -> Result<Parts> {
        let part = ty.complex_part().expect("a _Complex type");
        let (again, both, end) = (self.new_block(), self.new_block(), self.new_block());
        let at = self.parts_slot(part);
        self.store_parts(r, at, part)?;
        let nan = self.compare_parts(ast::BinOp::Ne, r[0], r[0], part, loc)?;
        self.term(Term::Br(nan, both, end));
        self.switch_to(both);
        let nan = self.compare_parts(ast::BinOp::Ne, r[1], r[1], part, loc)?;
        self.term(Term::Br(nan, again, end));
        self.switch_to(again);
        let r = self.call_complex("mul", operands, ty, loc)?;
        self.store_parts(r, at, part)?;
        self.jump(end);
        self.switch_to(end);
        Ok(self.load_parts(at, part))
    }

    /// Calls `__muldc3`, `__divdc3` or that of another type of parts, of
    /// the library of the compiler, or the function of the unit that takes
    /// its place ([`crate::complex::own_functions`]).
    fn call_complex(&mut self, op: &str, operands: [RV; 4], ty: &Type, loc: Loc) -> Result<Parts> {
        let part = ty.complex_part().expect("a _Complex type");
        let own = crate::complex::own_name(op, part);
        let name = if self.defined.contains(&*own) { own } else { crate::complex::library_name(op, part, self.types) };
        let fty = FuncType {
            ret: ty.clone(),
            params: vec![part.clone(); 4],
            variadic: false,
            prototyped: true,
            conv: ryvex_ir::Conv::C,
        };
        let vals = operands.map(|v| (v, part.clone(), false)).to_vec();
        match self.call_values(Ok(name.into()), Rc::new(fty), vals, ty, &[], loc)? {
            RV::Mem(base) => Ok(self.load_parts(plain(base), part)),
            _ => err(loc, "internal error: a _Complex result"),
        }
    }

    // --- Calls ---

    /// The type of the parts of `t` when the convention of the target passes
    /// a `_Complex` argument of that type, a `variable` one or not, as two
    /// ([`abi::complex_apart`]).
    pub(super) fn apart(&self, t: &Type, variable: bool) -> Option<&'static Type> {
        t.complex_part().filter(|part| abi::complex_apart(part, self.conv, variable))
    }

    /// A function type and the arguments of a call of it, with two
    /// parameters and two arguments for each that [`Self::apart`] tells.
    ///
    /// On MIPS64, clang gives the two parts of a `_Complex float` two places
    /// and counts one: an argument aligned to 16 bytes after it is not where
    /// its alignment says. A call of a function of another module (or by a
    /// pointer, `external`) with one is refused.
    #[allow(clippy::type_complexity)]
    pub(super) fn with_apart(
        &mut self,
        fty: Rc<FuncType>,
        vals: Vec<(RV, Type, bool)>,
        external: bool,
        loc: Loc,
    ) -> Result<(Rc<FuncType>, Vec<(RV, Type, bool)>)> {
        if !vals.iter().any(|v| self.apart(&v.1, v.2).is_some()) {
            return Ok((fty, vals));
        }
        let mut out = vec![];
        let mut odd = false;
        for (v, t, variable) in vals {
            if self.conv == Conv::N64 && external {
                if odd && self.types.align(&t) >= 16 {
                    return err(
                        loc,
                        "cannot call a function of another module: an argument aligned to 16 bytes after a _Complex \
                         float does not follow the C convention of MIPS64 in RYVEX",
                    );
                }
                odd ^= self.apart(&t, variable).is_some_and(|part| *part == Type::Float);
            }
            match (self.apart(&t, variable), v) {
                (Some(part), RV::Mem(base)) => {
                    let parts = self.load_parts(plain(base), part);
                    out.extend(parts.map(|v| (v, part.clone(), variable)));
                }
                _ => out.push((v, t, variable)),
            }
        }
        Ok((Rc::new(FuncType { params: self.params_apart(&fty.params), ..(*fty).clone() }), out))
    }

    /// The parameters of a function as the convention has them, two for
    /// each that [`Self::apart`] tells.
    pub(super) fn params_apart(&self, params: &[Type]) -> Vec<Type> {
        abi::params_apart(params, self.conv)
    }

    /// The `_Complex` result of a call whose convention is not that of a
    /// structure; `None` for the others.
    pub(super) fn complex_result(&mut self, results: &[Value], sig: &abi::Sig, ty: &Type) -> Option<RV> {
        let part = ty.complex_part()?;
        if sig.ret == Class::X87 {
            // The real part in st0, then the imaginary one, which is in st0
            // once the first is stored.
            let out = self.slot(32, 16);
            let im = self.ptr_add_const(out, 16);
            self.x87_call(X87::Result, vec![out], None);
            self.x87_call(X87::Result, vec![im], None);
            return Some(RV::Mem(out));
        }
        if !abi::complex_results(part, self.conv) {
            return None;
        }
        let parts = [0, 1].map(|i| RV::Val(self.resize_param(results[i], part)));
        Some(RV::Mem(self.spill_parts(parts, part)))
    }

    /// Returns a `_Complex` number where the convention does not return it
    /// as a structure; false for the others, nothing done.
    pub(super) fn return_complex(&mut self, e: &Expr) -> Result<bool> {
        let Some(part) = e.ty.complex_part() else { return Ok(false) };
        let class = self.ret_class.clone();
        if class == Class::X87 {
            // The real part, loaded last, is in st0, the other in st1.
            let src = self.mem(e)?;
            let im = self.ptr_add_const(src, 16);
            self.x87_call(X87::Return, vec![im], None);
            self.x87_call(X87::Return, vec![src], None);
            self.term(Term::Ret(None));
            return Ok(true);
        }
        let Class::Pieces(pieces) = class else { return Ok(false) };
        if !abi::complex_results(part, self.conv) {
            return Ok(false);
        }
        let [RV::Val(re), RV::Val(im)] = self.parts(e)? else {
            return err(e.loc, "internal error: a _Complex integer");
        };
        let (re, im) = (self.widen_arg(re, part, pieces[0].0), self.widen_arg(im, part, pieces[1].0));
        self.push(Inst::RetExtra(1, im), None);
        self.term(Term::Ret(Some(re)));
        Ok(true)
    }

    /// The next variable argument, of a `_Complex` type whose parts are two
    /// arguments; `None` for another type.
    pub(super) fn va_arg_complex(&mut self, addr: Value, ty: &Type) -> Option<RV> {
        let part = self.apart(ty, true)?;
        let parts = [(); 2].map(|()| match self.va_arg_words(addr, part) {
            RV::Mem(p) => RV::Wide(self.load_wide_of(plain(p), part)),
            v => v,
        });
        Some(RV::Mem(self.spill_parts(parts, part)))
    }
}

/// The place at an address.
pub(super) fn plain(base: Value) -> LV {
    LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 }
}

/// Whether an expression says where an object is.
fn designates(e: &Expr) -> bool {
    matches!(
        e.kind,
        ExprKind::Local(_)
            | ExprKind::Global(_)
            | ExprKind::Deref(_)
            | ExprKind::CompoundLocal(..)
            | ExprKind::Member(..)
    )
}
