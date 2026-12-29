//! The builtins of GCC and clang that stand for something a program could
//! write otherwise:
//!
//! - the functions of the C library a compiler knows with no declaration,
//!   under their name with `__builtin_` before it (`__builtin_printf`,
//!   `__builtin_malloc`): a call of the function, with the prototype of the
//!   C library ([`PLAIN`], [`MATH`]); the same prototypes serve a function
//!   called without a declaration, where the edition of C allows it;
//! - the ones on the bits of integers (`__builtin_clrsb`,
//!   `__builtin_rotateleft32`, `__builtin_addc`...) and the overflows with a
//!   type in their name (`__builtin_sadd_overflow`);
//! - `__builtin_choose_expr`, `__builtin_classify_type`,
//!   `__builtin_prefetch`, `__builtin_assume`, `__builtin_assume_aligned`,
//!   the alignments (`__builtin_align_up`...), and the addresses of the
//!   frame of the function and of what it returns to, at level 0 only;
//! - what the processor of x86 has (`__builtin_cpu_supports`...), see
//!   [`crate::cpuid`].

use super::expr::{bx, mk};
use super::fortify::has_side_effects;
use super::*;
use crate::cpuid;

/// Functions of the C library by prototype: the result, `:`, then the
/// parameters. `v` is `void`, `i` `int`, `l` `long`, `L` `long long`, `z`
/// `size_t`, `p` `void *`, `P` `const void *`, `s` `char *`, `S` `const char
/// *`, `c` `wchar_t`, `w` `wchar_t *`, `W` `const wchar_t *`, `V` `va_list`,
/// `F` `FILE *` (a `void *` here), and `.` the variable arguments.
const PLAIN: &[(&str, &str)] = &[
    ("v:", "abort"),
    ("v:i", "exit _exit _Exit"),
    ("p:z", "malloc"),
    ("p:zz", "calloc"),
    ("p:pz", "realloc"),
    ("v:p", "free"),
    ("i:i", "abs putchar toupper tolower isalnum isalpha isblank iscntrl isdigit isgraph islower"),
    ("i:i", "isprint ispunct isspace isupper isxdigit"),
    ("l:l", "labs"),
    ("L:L", "llabs"),
    ("p:pPz", "memcpy memmove mempcpy"),
    ("p:piz", "memset"),
    ("p:Piz", "memchr memrchr"),
    ("p:pPiz", "memccpy"),
    ("i:PPz", "memcmp bcmp"),
    ("v:Ppz", "bcopy"),
    ("v:pz", "bzero"),
    ("v:pp", "__clear_cache"),
    ("s:sS", "strcpy stpcpy strcat"),
    ("s:sSz", "strncpy stpncpy strncat"),
    ("z:sSz", "strlcpy strlcat"),
    ("s:Si", "strchr strrchr index rindex"),
    ("s:SS", "strstr strpbrk"),
    ("z:SS", "strspn strcspn"),
    ("i:SS", "strcmp strcasecmp"),
    ("i:SSz", "strncmp strncasecmp"),
    ("z:S", "strlen"),
    ("s:S", "strdup"),
    ("s:Sz", "strndup"),
    ("z:W", "wcslen"),
    ("i:WW", "wcscmp"),
    ("i:WWz", "wcsncmp wmemcmp"),
    ("w:Wc", "wcschr"),
    ("w:Wcz", "wmemchr"),
    ("w:wWz", "wmemcpy wmemmove"),
    ("i:S", "puts"),
    ("i:S.", "printf scanf"),
    ("i:sS.", "sprintf"),
    ("i:szS.", "snprintf"),
    ("i:SS.", "sscanf"),
    ("i:SV", "vprintf vscanf"),
    ("i:sSV", "vsprintf"),
    ("i:szSV", "vsnprintf"),
    ("i:SSV", "vsscanf"),
    ("i:FS.", "fprintf fscanf"),
    ("i:FSV", "vfprintf vfscanf"),
    ("i:iF", "fputc putc"),
    ("i:SF", "fputs"),
    ("z:PzzF", "fwrite"),
];

/// Those of `<math.h>`, each in three: on `double`, on `float` with `f` at
/// the end of its name and on `long double` with `l`. `x` is that type, `X`
/// a pointer to it, `C` the `_Complex` type of parts of it, `q` a `long
/// double`, `I` an `int *`, the others as in [`PLAIN`]. Those of
/// `<complex.h>` are here too.
const MATH: &[(&str, &str)] = &[
    ("x:x", "acos acosh asin asinh atan atanh cbrt cos cosh erf erfc exp exp10 exp2 expm1 lgamma log log10"),
    ("x:x", "log1p log2 logb significand sin sinh sqrt tan tanh tgamma"),
    ("x:x", "ceil floor nearbyint rint round roundeven trunc"),
    ("x:xx", "atan2 copysign fdim fmax fmaximum_num fmin fminimum_num fmod hypot nextafter pow remainder"),
    ("x:xxx", "fma"),
    ("x:xq", "nexttoward"),
    ("x:xi", "ldexp scalbn"),
    ("x:xl", "scalbln"),
    ("x:xI", "frexp"),
    ("x:xX", "modf"),
    ("x:xxI", "remquo"),
    ("i:x", "ilogb"),
    ("l:x", "lrint lround"),
    ("L:x", "llrint llround"),
    ("v:xXX", "sincos"),
    ("x:C", "cabs carg"),
    ("C:C", "cacos cacosh casin casinh catan catanh ccos ccosh cexp clog cproj csin csinh csqrt ctan ctanh"),
    ("C:CC", "cpow"),
];

/// The prototype of `name` in a table.
fn prototype(table: &[(&'static str, &str)], name: &str) -> Option<&'static str> {
    table.iter().find(|(_, names)| names.split(' ').any(|n| n == name)).map(|p| p.0)
}

/// The prototype of a function of `<math.h>` that there is on `_Float128`
/// too, with `f128` at the end of its name, and on the other types of
/// TS 18661-3.
fn quad_prototype(name: &str) -> Option<&'static str> {
    prototype(MATH, name).filter(|_| !matches!(name, "nexttoward" | "significand"))
}

/// Whether `name` is a function of `<math.h>` that there is on `_Float128`,
/// `_Float64` and the like.
pub(crate) fn is_quad_function(name: &str) -> bool {
    quad_prototype(name).is_some()
}

/// The functions of `<math.h>` that have a builtin on `_Float16`, whose name
/// ends in `f16`.
pub(crate) const HALF_NAMES: &str = "acos asin atan cos cosh exp exp10 exp2 log log10 log2 sin sinh sqrt tan tanh \
     ceil floor rint round roundeven trunc atan2 copysign fmax fmaximum_num fmin fminimum_num fmod pow ldexp frexp fma";

/// Whether `name` is a function of the C library the compiler knows, that
/// `__builtin_` in front of it names too.
pub(crate) fn library_name(name: &str) -> bool {
    prototype(PLAIN, name).is_some()
        || prototype(MATH, name).is_some()
        || name.strip_suffix(['f', 'l']).is_some_and(|n| prototype(MATH, n).is_some())
}

impl Parser {
    /// The type of the function `name` of the C library, for one the
    /// compiler knows.
    pub(super) fn library_type(&mut self, name: &str) -> Option<Rc<FuncType>> {
        let (signature, x) = if let Some(s) = prototype(PLAIN, name) {
            (s, DOUBLE)
        } else if let Some(s) = prototype(MATH, name) {
            (s, DOUBLE)
        } else if let Some(s) = name.strip_suffix('f').and_then(|n| prototype(MATH, n)) {
            (s, Type::Float)
        } else if let Some(s) = name.strip_suffix("f128").and_then(quad_prototype).filter(|_| self.types.float128) {
            (s, Type::Float128)
        } else {
            (name.strip_suffix('l').and_then(|n| prototype(MATH, n))?, Type::Double(true))
        };
        let (ret, list) = signature.split_once(':')?;
        let variadic = list.ends_with('.');
        let ret = self.letter_type(ret.chars().next()?, &x);
        let params = list.trim_end_matches('.').chars().map(|c| self.letter_type(c, &x)).collect();
        Some(Rc::new(FuncType { ret, params, variadic, prototyped: true, conv: self.own_convention(variadic) }))
    }

    /// The type a letter of [`PLAIN`] or [`MATH`] stands for.
    fn letter_type(&mut self, letter: char, x: &Type) -> Type {
        let constant = |t: Type| Type::ptr(Type::Const(Rc::new(t)));
        match letter {
            'v' => Type::Void,
            'l' => Type::int(self.long_kind(), true),
            'L' => Type::int(IntKind::LongLong, true),
            'z' => self.size_type(),
            'p' | 'F' => Type::ptr(Type::Void),
            'P' => constant(Type::Void),
            's' => Type::ptr(self.char_type()),
            'S' => constant(self.char_type()),
            'c' => self.wchar_type(),
            'w' => Type::ptr(self.wchar_type()),
            'W' => constant(self.wchar_type()),
            'V' => self.va_list_type().decay(),
            'x' => x.clone(),
            'X' => Type::ptr(x.clone()),
            'C' => Type::complex(x).expect("a floating type"),
            'q' => Type::Double(true),
            'I' => Type::ptr(INT),
            _ => INT,
        }
    }

    /// The function of the C library that `__builtin_` and `base` name, as
    /// the unit declares it, or as the compiler knows it. The unit does not
    /// know its own name for it: it may still declare one.
    pub(super) fn library_function(&mut self, base: &str, loc: Loc) -> Option<Expr> {
        let known = self.library_type(base);
        if let Some(Sym::Global(sym, ty)) = self.lookup(base).cloned()
            && let Type::Func(f) = &ty
        {
            let ty = match known {
                Some(k) if !f.prototyped => Type::Func(k),
                _ => ty,
            };
            self.uses_symbol(base, &sym);
            return Some(mk(ExprKind::Global(sym), ty, loc));
        }
        let f = known?;
        // Where `long double` is a `double`, the C library may still have
        // it wider (that of PowerPC64 has 128 bits): the function on
        // `double` computes the same.
        let on_double = base.strip_suffix('l').filter(|_| self.types.size(&Type::Double(true)) == 8);
        let on_double = on_double.filter(|n| prototype(MATH, n).is_some());
        let name: Rc<str> = on_double.unwrap_or(base).into();
        self.uses_symbol(base, &name);
        self.unit.func_types.entry(name.clone()).or_insert_with(|| f.clone());
        Some(mk(ExprKind::Global(name), Type::Func(f), loc))
    }

    /// The function `name`, called without a declaration: declared here for
    /// the rest of the unit with the type the C library gives it, else as
    /// `int name()`, as C89 has it (GCC and clang too, for the editions
    /// before C99; those after have none).
    pub(super) fn implicit_function(&mut self, name: &str, loc: Loc) -> Result<Expr> {
        if !self.dialect.implicit_functions {
            return err(
                loc,
                format!(
                    "call to undeclared function '{name}'; ISO C99 and later do not support implicit function declarations"
                ),
            );
        }
        // The streams of <stdio.h> have a type of their own there.
        let stream = prototype(PLAIN, name).is_some_and(|s| s.contains('F'));
        let known = self.library_type(name).filter(|_| !stream);
        let f = known.unwrap_or_else(|| {
            Rc::new(FuncType {
                ret: INT,
                params: vec![],
                variadic: false,
                prototyped: false,
                conv: self.own_convention(false),
            })
        });
        let name: Rc<str> = name.into();
        self.declare_function(&name, &name, f.clone(), loc)?;
        self.uses_symbol(&name, &name);
        Ok(mk(ExprKind::Global(name), Type::Func(f), loc))
    }

    /// The arguments of a builtin, from its `(`, as values.
    fn arguments(&mut self) -> Result<Vec<Expr>> {
        self.expect("(")?;
        let mut args = vec![];
        while !self.eat(")") {
            if !args.is_empty() {
                self.expect(",")?;
            }
            let a = self.assign_expr()?;
            args.push(self.rvalue(a));
        }
        Ok(args)
    }

    /// [`Parser::arguments`], from `least` to `most` of them.
    pub(super) fn some_arguments(&mut self, name: &str, least: usize, most: usize, loc: Loc) -> Result<Vec<Expr>> {
        let args = self.arguments()?;
        if args.len() < least {
            return err(loc, format!("too few arguments to '{name}'"));
        }
        if args.len() > most {
            return err(loc, format!("too many arguments to '{name}'"));
        }
        Ok(args)
    }

    /// An argument that must be a constant from 0 to `most`.
    fn level(&self, name: &str, e: &Expr, most: i64) -> Result<i64> {
        match consteval::int(e, &self.types) {
            Some(n) if (0..=most).contains(&n) => Ok(n),
            Some(n) => err(e.loc, format!("argument value {n} is outside the valid range [0, {most}]")),
            None => err(e.loc, format!("argument to '{name}' must be a constant integer")),
        }
    }

    /// `e` after the side effects of the others.
    fn after(&self, effects: Vec<Expr>, e: Expr) -> Expr {
        effects.into_iter().filter(has_side_effects).rev().fold(e, |e, before| {
            let (ty, loc) = (e.ty.clone(), e.loc);
            mk(ExprKind::Comma(bx(before), bx(e)), ty, loc)
        })
    }

    /// Those of `<math.h>` on `_Float16`, `__builtin_sqrtf16` and the others
    /// clang has: the function on `float`, whose result is rounded. The one
    /// that rounds once what it computes with two operations is done in
    /// `double`, where the product is exact and enough of the sum is kept.
    /// Their type is `_Float16`, as GCC has them; clang 21 has `__fp16`.
    fn half_builtin(&mut self, base: &str, loc: Loc) -> Result<Option<Expr>> {
        let known = |n: &&str| self.types.half && HALF_NAMES.split_whitespace().any(|k| k == *n);
        let Some(base) = base.strip_suffix("f16").filter(known) else { return Ok(None) };
        let f = self.library_function(&format!("{base}f"), loc).expect("a function of the library");
        let on = f.ty.func().cloned().expect("a function");
        if !self.is("(") {
            return err(loc, "builtin functions must be directly called");
        }
        let mut args = self.some_arguments(base, on.params.len(), on.params.len(), loc)?;
        // On the bits: as a `float`, a NaN may lose its payload, and on RISC-V
        // the sign it is given.
        if base == "copysign" {
            for a in &mut args {
                *a = self.assign_conv(a.clone(), &HALF, "argument passing")?;
            }
            return Ok(Some(mk(ExprKind::Builtin(Builtin::HalfCopysign, args), HALF, loc)));
        }
        for (a, to) in args.iter_mut().zip(&on.params) {
            let own = if *to == Type::Float { HALF } else { to.clone() };
            *a = self.cast(self.assign_conv(a.clone(), &own, "argument passing")?, to);
        }
        let r = if base == "fma" {
            let wide: Vec<Expr> = args.iter().map(|a| self.cast(a.clone(), &DOUBLE)).collect();
            let [a, b, c] = wide.try_into().expect("three of them");
            self.binary_expr("+", self.binary_expr("*", a, b, loc)?, c, loc)?
        } else {
            self.finish_call(self.rvalue(f), on, args, loc)?
        };
        Ok(Some(self.cast(r, &HALF)))
    }

    /// What `strcmp`, `strncmp` or `memcmp` gives of literals: -1, 0 or 1.
    fn compared(&self, base: &str, args: &[Expr]) -> Option<i64> {
        let (a, b) = (self.literal_bytes(args.first()?)?, self.literal_bytes(args.get(1)?)?);
        let most = match (base, args) {
            ("strcmp", [_, _]) => usize::MAX,
            ("strncmp" | "memcmp", [_, _, n]) => usize::try_from(consteval::int(n, &self.types)?).ok()?,
            _ => return None,
        };
        for i in 0..most {
            let (x, y) = (a.get(i)?, b.get(i)?);
            if x != y {
                return Some(if x < y { -1 } else { 1 });
            }
            if *x == 0 && base != "memcmp" {
                break;
            }
        }
        Some(0)
    }

    /// The other builtins of this module; `None` for other names.
    pub(super) fn other_builtin(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        let Some(base) = name.strip_prefix("__builtin_") else { return Ok(None) };
        if let Some(e) = self.bit_builtin(name, base, loc)? {
            return Ok(Some(e));
        }
        if let Some(e) = self.complex_builtin(base, loc)? {
            return Ok(Some(e));
        }
        if let Some(e) = self.half_builtin(base, loc)? {
            return Ok(Some(e));
        }
        if let Some(e) = self.gnu_builtin(base, loc)? {
            return Ok(Some(e));
        }
        let nothing = |p: &Parser| p.cast(Expr::int(0, INT, loc), &Type::Void);
        let pointer = Type::ptr(Type::Void);
        Ok(Some(match base {
            // The library's, as clang calls it, then nothing: the function
            // does not return.
            "abort" | "exit" if self.is("(") => {
                let args = self.arguments()?;
                let callee = self.library_function(base, loc).expect("a function of the library");
                let f = callee.ty.func().cloned().expect("a function");
                let call = self.finish_call(self.rvalue(callee), f, args, loc)?;
                mk(ExprKind::Comma(bx(call), bx(mk(ExprKind::Trap, Type::Void, loc))), Type::Void, loc)
            }
            // Of two literals, a constant (the Linux kernel chooses code by
            // the text of an operator).
            "strcmp" | "strncmp" | "memcmp" if self.is("(") => {
                let args = self.arguments()?;
                if let Some(n) = self.compared(base, &args) {
                    return Ok(Some(Expr::int(n as u128, INT, loc)));
                }
                let callee = self.library_function(base, loc).expect("a function of the library");
                let f = callee.ty.func().cloned().expect("a function");
                self.finish_call(self.rvalue(callee), f, args, loc)?
            }
            // Never a call, as with GCC and clang.
            "isdigit" | "isascii" | "toascii" if self.is("(") => {
                let mut args = self.some_arguments(name, 1, 1, loc)?;
                let c = self.assign_conv(args.remove(0), &INT, "argument passing")?;
                let int = |n: u128, ty: Type| Expr::int(n, ty, loc);
                if base == "toascii" {
                    return self.binary_expr("&", c, int(0x7f, INT), loc).map(Some);
                }
                let (first, count) = if base == "isdigit" { (48, 10) } else { (0, 128) };
                let from = self.binary_expr("-", self.cast(c, &UINT), int(first, UINT), loc)?;
                self.binary_expr("<", from, int(count, UINT), loc)?
            }
            "cpu_init" | "cpu_supports" | "cpu_is" if self.is("(") => return self.cpu_builtin(base, loc).map(Some),
            // The operand chosen by a constant, as it is written: its type
            // and what it refers to are those of the whole.
            "choose_expr" => {
                self.expect("(")?;
                let c = self.as_constant(Self::assign_expr)?;
                self.expect(",")?;
                let a = self.assign_expr()?;
                self.expect(",")?;
                let b = self.assign_expr()?;
                self.expect(")")?;
                let Some(chosen) = consteval::int(&c, &self.types) else {
                    return err(c.loc, "'__builtin_choose_expr' requires a constant expression");
                };
                if chosen != 0 { a } else { b }
            }
            "classify_type" => {
                self.expect("(")?;
                let e = self.assign_expr()?;
                self.expect(")")?;
                // The classes of GCC, with those clang gives to `_Bool` and
                // to the vectors in C. The argument is not evaluated.
                let class = match self.rvalue(e).ty.unqualified() {
                    Type::Void => 0,
                    t if t.is_bool() => 4,
                    t if t.is_integer() => 1,
                    Type::Ptr(_) => 5,
                    t if t.is_float() => 8,
                    t if t.is_complex() => 9,
                    Type::Record(id) => {
                        if self.types.record(*id).union {
                            13
                        } else {
                            12
                        }
                    }
                    _ => 19,
                };
                Expr::int(class, INT, loc)
            }
            // A hint, passed on to the processors that have a baseline
            // instruction for it, one that never faults.
            "prefetch" => {
                let args = self.some_arguments(name, 1, 3, loc)?;
                let place = self.assign_unsaid(args[0].clone(), &pointer, "argument passing")?;
                let mut levels = [0, 3];
                for ((a, most), level) in args[1..].iter().zip([1, 3]).zip(&mut levels) {
                    *level = self.level(name, a, most)?;
                }
                if matches!(self.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64) {
                    let op = Builtin::Prefetch { write: levels[0] == 1, level: levels[1] as u8 };
                    mk(ExprKind::Builtin(op, vec![place]), Type::Void, loc)
                } else {
                    let e = nothing(self);
                    self.after(args, e)
                }
            }
            // What the program promises; nothing is evaluated, as with
            // clang.
            "assume" => {
                self.some_arguments(name, 1, 1, loc)?;
                nothing(self)
            }
            "assume_aligned" => {
                let mut args = self.some_arguments(name, 2, 3, loc)?;
                let p = self.assign_unsaid(args.remove(0), &pointer, "argument passing")?;
                match consteval::int(&args[0], &self.types) {
                    Some(n) if n > 0 && (n as u64).is_power_of_two() => {}
                    _ => return err(args[0].loc, "requested alignment is not a power of 2"),
                }
                self.after(args, p)
            }
            "unpredictable" => {
                let mut args = self.some_arguments(name, 1, 1, loc)?;
                self.assign_conv(args.remove(0), &Type::int(self.long_kind(), true), "argument passing")?
            }
            "is_aligned" | "align_up" | "align_down" => return self.alignment(name, loc).map(Some),
            "return_address" | "frame_address" => {
                let args = self.some_arguments(name, 1, 1, loc)?;
                let callers = self.level(name, &args[0], 0xffff)? != 0;
                if self.fctx.is_none() {
                    return err(loc, format!("'{name}' outside a function"));
                }
                let op = if base == "return_address" { Builtin::ReturnAddress } else { Builtin::FrameAddress };
                mk(ExprKind::Builtin(op, if callers { args } else { vec![] }), pointer, loc)
            }
            "setjmp" | "longjmp" => {
                // The backends of these two write them in the place of the
                // call ([`ryvex_ir::SETJMP`]).
                if !matches!(self.arch, Arch::X86_64 | Arch::Aarch64) {
                    return err(loc, format!("'{name}' is not supported on this target (x86-64 and AArch64 have it)"));
                }
                let set = base == "setjmp";
                let n = if set { 1 } else { 2 };
                let mut args = self.some_arguments(name, n, n, loc)?;
                if !set && consteval::int(&args[1], &self.types) != Some(1) {
                    return err(args[1].loc, format!("the second argument of '{name}' must be the constant 1"));
                }
                args.truncate(1);
                let (sym, ret) = if set { (ryvex_ir::SETJMP, INT) } else { (ryvex_ir::LONGJMP, Type::Void) };
                let f = Rc::new(FuncType {
                    ret,
                    params: vec![pointer],
                    variadic: false,
                    prototyped: true,
                    conv: self.own_convention(false),
                });
                self.unit.func_types.entry(sym.into()).or_insert_with(|| f.clone());
                let callee = mk(ExprKind::Global(sym.into()), Type::Func(f.clone()), loc);
                let call = self.finish_call(self.rvalue(callee), f, args, loc)?;
                if set {
                    call
                } else {
                    mk(ExprKind::Comma(bx(call), bx(mk(ExprKind::Trap, Type::Void, loc))), Type::Void, loc)
                }
            }
            "powi" | "powif" | "powil" => {
                // Computed by the library of the compiler (libgcc).
                let (t, sym) = match base {
                    "powi" => (DOUBLE, "__powidf2"),
                    "powif" => (Type::Float, "__powisf2"),
                    _ => match self.types.quad_format(&Type::Double(true)) {
                        _ if self.types.size(&Type::Double(true)) == 8 => (Type::Double(true), "__powidf2"),
                        f if f == crate::quad::X87 => (Type::Double(true), "__powixf2"),
                        _ => (Type::Double(true), "__powitf2"),
                    },
                };
                let f = Rc::new(FuncType {
                    ret: t.clone(),
                    params: vec![t, INT],
                    variadic: false,
                    prototyped: true,
                    conv: self.own_convention(false),
                });
                self.unit.func_types.entry(sym.into()).or_insert_with(|| f.clone());
                mk(ExprKind::Global(sym.into()), Type::Func(f), loc)
            }
            _ => return Ok(None),
        }))
    }

    /// `__builtin_cpu_init`, `__builtin_cpu_supports` and
    /// `__builtin_cpu_is`: 1 or 0, by the functions of [`cpuid`].
    fn cpu_builtin(&mut self, base: &str, loc: Loc) -> Result<Expr> {
        if !matches!(self.arch, Arch::X86_64 | Arch::I686) {
            return err(loc, format!("'__builtin_{base}' is there on x86 only: ask the system what the processor has"));
        }
        self.cpu_functions = true;
        self.expect("(")?;
        if base == "cpu_init" {
            self.expect(")")?;
            return self.cpu_call("__ryvex_cpu_init", &[], loc);
        }
        let at = self.loc();
        if self.peek().kind != Kind::Str {
            return err(at, format!("the argument of '__builtin_{base}' is a string literal"));
        }
        let (text, _) = self.string_literal()?;
        self.expect(")")?;
        let name = String::from_utf8_lossy(&text[..text.len() - 1]).into_owned();
        if base == "cpu_is" {
            let Some((word, first, last)) = cpuid::is(&name) else {
                return err(at, format!("{name:?} is not a processor of x86 that '__builtin_cpu_is' knows"));
            };
            return self.cpu_call("__ryvex_cpu_is", &[word as u32, first, last], loc);
        }
        let Some(words) = cpuid::supports(&name) else {
            return err(at, format!("{name:?} is not an extension of x86 that '__builtin_cpu_supports' knows"));
        };
        let mut all = None;
        for (word, bits) in words {
            let has = self.cpu_call("__ryvex_cpu_has", &[word as u32, bits], loc)?;
            all = Some(match all {
                Some(before) => self.binary_expr("&", before, has, loc)?,
                None => has,
            });
        }
        Ok(all.expect("a word at least"))
    }

    /// A call of a function of [`cpuid`], which gives an `int`.
    fn cpu_call(&mut self, name: &str, args: &[u32], loc: Loc) -> Result<Expr> {
        let word = Type::int(IntKind::Int, false);
        let params = vec![word.clone(); args.len()];
        let f = Rc::new(FuncType { ret: INT, params, variadic: false, prototyped: true, conv: ryvex_ir::Conv::C });
        let args = args.iter().map(|&n| Expr::int(n.into(), word.clone(), loc)).collect();
        let callee = mk(ExprKind::Global(name.into()), Type::Func(f.clone()), loc);
        self.finish_call(self.rvalue(callee), f, args, loc)
    }

    /// `__builtin_is_aligned(p, n)`, `__builtin_align_up` and
    /// `__builtin_align_down`: a pointer or an integer, rounded to a
    /// multiple of the power of two `n`, or whether it is one.
    fn alignment(&mut self, name: &str, loc: Loc) -> Result<Expr> {
        let args = self.some_arguments(name, 2, 2, loc)?;
        let (x, n) = (args[0].clone(), args[1].clone());
        if !x.ty.is_pointer() && !x.ty.is_integer() || x.ty.is_wide_int() || !n.ty.is_integer() {
            return err(loc, format!("'{name}' wants a pointer or an integer, and an alignment"));
        }
        match consteval::int(&n, &self.types) {
            Some(k) if k > 0 && (k as u64).is_power_of_two() => {}
            None if !has_side_effects(&n) => {}
            Some(_) => return err(n.loc, "requested alignment is not a power of 2"),
            None => return err(n.loc, format!("side effects in the alignment of '{name}' are not supported")),
        }
        let word = Type::int(IntKind::LongLong, false);
        let binary = |op, a, b| mk(ExprKind::Binary(op, bx(a), bx(b)), word.clone(), loc);
        let ty = x.ty.clone();
        let (x, n) = (self.cast(x, &word), self.cast(n, &word));
        let mask = binary(BinOp::Sub, n, Expr::int(1, word.clone(), loc));
        if name.ends_with("is_aligned") {
            let rest = binary(BinOp::And, x, mask);
            let zero = Expr::int(0, word.clone(), loc);
            return Ok(self.cast(mk(ExprKind::Binary(BinOp::Eq, bx(rest), bx(zero)), INT, loc), &BOOL));
        }
        let x = if name.ends_with("align_up") { binary(BinOp::Add, x, mask.clone()) } else { x };
        let high = mk(ExprKind::Unary(UnOp::BitNot, bx(mask)), word.clone(), loc);
        Ok(self.cast(binary(BinOp::And, x, high), &ty))
    }

    /// The builtins on the bits of an integer, but those of
    /// [`Parser::computed_builtin`].
    fn bit_builtin(&mut self, name: &str, base: &str, loc: Loc) -> Result<Option<Expr>> {
        // The kind that the letters at the end of a name say.
        let long = self.long_kind();
        let kind = |suffix: &str| match suffix {
            "b" => Some(IntKind::Char),
            "s" => Some(IntKind::Short),
            "" => Some(IntKind::Int),
            "l" => Some(long),
            "ll" => Some(IntKind::LongLong),
            _ => None,
        };
        let by_bits = |bits: &str, p: &Parser| match bits {
            "8" => Some(IntKind::Char),
            "16" => Some(IntKind::Short),
            "32" => Some(IntKind::Int),
            "64" => Some(p.int64_kind()),
            _ => None,
        };
        let unsigned = |k: IntKind| if k == IntKind::Char { Type::char_type(false) } else { Type::int(k, false) };
        // `n` operands of one type.
        let mut found = None;
        if let Some(k) = base.strip_prefix("clrsb").and_then(kind).filter(|k| *k >= IntKind::Int) {
            found = Some((Builtin::Clrsb, 1, Type::int(k, true), INT));
        }
        match base {
            "abs" => found = Some((Builtin::Abs, 1, INT, INT)),
            "labs" => found = Some((Builtin::Abs, 1, Type::int(long, true), Type::int(long, true))),
            "llabs" => {
                let t = Type::int(IntKind::LongLong, true);
                found = Some((Builtin::Abs, 1, t.clone(), t));
            }
            "clzs" => found = Some((Builtin::Clz, 1, unsigned(IntKind::Short), INT)),
            "ctzs" => found = Some((Builtin::Ctz, 1, unsigned(IntKind::Short), INT)),
            _ => {}
        }
        for (prefix, op, count) in [
            ("bitreverse", Builtin::Bitreverse, 1),
            ("rotateleft", Builtin::Rotate { left: true }, 2),
            ("rotateright", Builtin::Rotate { left: false }, 2),
        ] {
            if let Some(k) = base.strip_prefix(prefix).and_then(|b| by_bits(b, self)) {
                found = Some((op, count, unsigned(k), unsigned(k)));
            }
        }
        if let Some((op, count, t, ret)) = found {
            if !self.is("(") {
                return Ok(None);
            }
            let mut args = self.some_arguments(name, count, count, loc)?;
            for a in &mut args {
                *a = self.assign_conv(a.clone(), &t, "argument passing")?;
            }
            return Ok(Some(mk(ExprKind::Builtin(op, args), ret, loc)));
        }
        // On any type without a sign; the second operand is the result for
        // a zero.
        if let "clzg" | "ctzg" | "popcountg" = base {
            let mut args = vec![];
            self.expect("(")?;
            // Not promoted: the bits counted are those of the type.
            args.push(self.assign_expr()?);
            if base != "popcountg" && self.eat(",") {
                let other = self.assign_expr()?;
                args.push(self.assign_conv(other, &INT, "argument passing")?);
            }
            self.expect(")")?;
            let t = args[0].ty.value().clone();
            if !t.is_integer() || t.is_signed() || t.is_bool() || t.is_wide_int() {
                return err(loc, format!("'{name}' wants an unsigned integer, not '{}'", self.types.name(&t)));
            }
            args[0] = self.assign_conv(args[0].clone(), &t, "argument passing")?;
            let op = match base {
                "clzg" => Builtin::Clz,
                "ctzg" => Builtin::Ctz,
                _ => Builtin::Popcount,
            };
            return Ok(Some(mk(ExprKind::Builtin(op, args), INT, loc)));
        }
        // `__builtin_addc(a, b, carry, &carry_out)`.
        for (prefix, op) in [("addc", BinOp::Add), ("subc", BinOp::Sub)] {
            if let Some(k) = base.strip_prefix(prefix).and_then(kind) {
                let t = unsigned(k);
                let mut args = self.some_arguments(name, 4, 4, loc)?;
                for (i, a) in args.iter_mut().enumerate() {
                    let to = if i < 3 { t.clone() } else { Type::ptr(t.clone()) };
                    *a = self.assign_conv(a.clone(), &to, "argument passing")?;
                }
                return Ok(Some(mk(ExprKind::Builtin(Builtin::Carry(op), args), t, loc)));
            }
        }
        // `__builtin_sadd_overflow(a, b, &r)`: the operands converted to
        // the type of the name, as the arguments of a function.
        let Some(rest) = base.strip_suffix("_overflow") else { return Ok(None) };
        let (signed, rest) = match rest.split_at_checked(1) {
            Some(("s", r)) => (true, r),
            Some(("u", r)) => (false, r),
            _ => return Ok(None),
        };
        for (word, op) in [("add", BinOp::Add), ("sub", BinOp::Sub), ("mul", BinOp::Mul)] {
            if let Some(k) = rest.strip_prefix(word).and_then(kind).filter(|k| *k >= IntKind::Int) {
                let t = Type::int(k, signed);
                let mut args = self.some_arguments(name, 3, 3, loc)?;
                for (i, a) in args.iter_mut().enumerate() {
                    let to = if i < 2 { t.clone() } else { Type::ptr(t.clone()) };
                    *a = self.assign_conv(a.clone(), &to, "argument passing")?;
                }
                return Ok(Some(mk(ExprKind::Builtin(Builtin::Overflow(op), args), BOOL, loc)));
            }
        }
        Ok(None)
    }
}
