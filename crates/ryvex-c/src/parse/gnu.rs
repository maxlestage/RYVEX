//! Builtins of GCC written in C: each is a text ([`TEXTS`]) that the parser
//! reads in place of the call, with the arguments of the call in it.
//!
//! An argument is evaluated once, in an object of a statement expression,
//! or is written where the text uses it when it is a constant: what it
//! gives is then a constant expression too. `__builtin_shuffle` and
//! `__builtin_clear_padding` read their types, and are written here.

use super::expr::{bx, mk};
use super::fortify::has_side_effects;
use super::*;
use crate::lex;

/// The builtins, without `__builtin_`: the number of arguments, the
/// declarations before the value, and the value. `$1`, `$2`... are the
/// arguments, converted by the declarations of `v1`, `v2`...; `$W` the bits
/// of the first.
const TEXTS: &[(&str, usize, &str)] = &[
    ("stdc_leading_zeros", 1, "(unsigned)__builtin_clzg($1, $W)"),
    ("stdc_leading_ones", 1, "(unsigned)__builtin_clzg((__typeof__($1))~$1, $W)"),
    ("stdc_trailing_zeros", 1, "(unsigned)__builtin_ctzg($1, $W)"),
    ("stdc_trailing_ones", 1, "(unsigned)__builtin_ctzg((__typeof__($1))~$1, $W)"),
    ("stdc_first_leading_zero", 1, "(unsigned)__builtin_clzg((__typeof__($1))~$1, -1) + 1u"),
    ("stdc_first_leading_one", 1, "(unsigned)__builtin_clzg($1, -1) + 1u"),
    ("stdc_first_trailing_zero", 1, "(unsigned)__builtin_ctzg((__typeof__($1))~$1, -1) + 1u"),
    ("stdc_first_trailing_one", 1, "(unsigned)__builtin_ctzg($1, -1) + 1u"),
    ("stdc_count_zeros", 1, "(unsigned)__builtin_popcountg((__typeof__($1))~$1)"),
    ("stdc_count_ones", 1, "(unsigned)__builtin_popcountg($1)"),
    ("stdc_has_single_bit", 1, "(_Bool)(__builtin_popcountg($1) == 1)"),
    ("stdc_bit_width", 1, "(unsigned)($W - __builtin_clzg($1, $W))"),
    ("stdc_bit_floor", 1, "(__typeof__($1))($1 ? (__typeof__($1))1 << ($W - 1 - __builtin_clzg($1, 0)) : 0)"),
    (
        "stdc_bit_ceil",
        1,
        "(__typeof__($1))($1 <= 1 ? (__typeof__($1))1 : (__typeof__($1))((__typeof__($1))1 << ($W - 1 - \
         __builtin_clzg((__typeof__($1))($1 - 1), 0))) << 1)",
    ),
    ("ffsg", 1, "__builtin_ffsll((long long)$1)"),
    ("parityg", 1, "__builtin_parityll((unsigned long long)$1)"),
    ("clrsbg", 1, "__builtin_clrsbll((long long)$1) - (64 - $W)"),
    (
        "bswap128",
        1,
        "(unsigned __int128)__builtin_bswap64((unsigned long long)(unsigned __int128)$1) << 64 | \
         __builtin_bswap64((unsigned long long)((unsigned __int128)$1 >> 64))",
    ),
    ("finite", 1, "__builtin_isfinite((double)$1)"),
    ("finitef", 1, "__builtin_isfinite((float)$1)"),
    ("finitel", 1, "__builtin_isfinite((long double)$1)"),
    ("isinff", 1, "__builtin_isinf((float)$1)"),
    ("isinfl", 1, "__builtin_isinf((long double)$1)"),
    ("isnanf", 1, "__builtin_isnan((float)$1)"),
    ("isnanl", 1, "__builtin_isnan((long double)$1)"),
    ("iseqsig", 2, "($1 <= $2) & ($1 >= $2)"),
    ("extend_pointer", 1, "(unsigned long long)(unsigned long)$1"),
];

/// Those on the bits of an integer of any type without a sign.
const UNSIGNED: &str = "stdc_";

/// Whether `__builtin_` and `name` is a builtin of this module.
pub(crate) fn is_gnu_builtin(name: &str, target: Target) -> bool {
    match name {
        "add_overflow_p"
        | "sub_overflow_p"
        | "mul_overflow_p"
        | "shuffle"
        | "clear_padding"
        | "issignaling"
        | "speculation_safe_value"
        | "alloca_with_align_and_max"
        | "FUNCTION" => true,
        "thread_pointer" => thread_pointer(target).is_some(),
        "bswap128" => target.arch.pointer_bits() == 64,
        _ => TEXTS.iter().any(|t| t.0 == name),
    }
}

/// The instruction that gives the address the thread-local variables are
/// placed by.
fn thread_pointer(target: Target) -> Option<&'static str> {
    if matches!(target.os, Os::Windows | Os::Macos) {
        return None;
    }
    Some(match target.arch {
        Arch::X86_64 => "mov %%fs:0, %0",
        Arch::I686 => "mov %%gs:0, %0",
        Arch::Aarch64 => "mrs %0, tpidr_el0",
        Arch::Riscv64 | Arch::Riscv32 => "mv %0, tp",
        _ => return None,
    })
}

impl Parser {
    /// The builtins of this module; `None` for other names.
    pub(super) fn gnu_builtin(&mut self, base: &str, loc: Loc) -> Result<Option<Expr>> {
        if !self.is("(") || !is_gnu_builtin(base, self.target()) {
            return Ok(None);
        }
        let name = format!("__builtin_{base}");
        match base {
            "shuffle" => return self.gnu_shuffle(&name, loc).map(Some),
            "clear_padding" => return self.clear_padding(&name, loc).map(Some),
            _ => {}
        }
        let args = self.argument_tokens()?;
        let count = |least: usize, most: usize| match args.len() {
            n if n < least => err(loc, format!("too few arguments to '{name}'")),
            n if n > most => err(loc, format!("too many arguments to '{name}'")),
            _ => Ok(()),
        };
        Ok(Some(match base {
            "FUNCTION" => {
                count(0, 0)?;
                self.read_as("__FUNCTION__", &[], loc)?
            }
            "thread_pointer" => {
                count(0, 0)?;
                let text = thread_pointer(self.target()).expect("looked at above");
                self.read_as(&format!("({{ void *__p; __asm__(\"{text}\" : \"=r\"(__p)); __p; }})"), &[], loc)?
            }
            "alloca_with_align_and_max" => {
                count(3, 3)?;
                self.read_as("__builtin_alloca_with_align($1, $2)", &args, loc)?
            }
            // The value, once nothing before is left to be decided: what the
            // processor does ahead of a branch does not go further.
            "speculation_safe_value" => {
                count(1, 2)?;
                let stop = match self.arch {
                    Arch::X86_64 | Arch::I686 => "lfence",
                    Arch::Aarch64 => "dsb sy\\n\\tisb",
                    _ => "",
                };
                let other = if args.len() == 2 { "(void)($2); " } else { "" };
                let text = format!(
                    "({{ __typeof__($1) __v = ($1); {other}__asm__ volatile(\"{stop}\" : : : \"memory\"); __v; }})"
                );
                self.read_as(&text, &args, loc)?
            }
            "add_overflow_p" | "sub_overflow_p" | "mul_overflow_p" => {
                count(3, 3)?;
                let op = &base[..3];
                let all = [self.read_as("$1", &args, loc)?, self.read_as("$2", &args, loc)?];
                let to = self.read_as("$3", &args, loc)?.ty.value().clone();
                if let Some(over) = self.overflows(op, &all, &to) {
                    return Ok(Some(Expr::int(over.into(), BOOL, loc)));
                }
                let text = format!("({{ __typeof__($3) __r; __builtin_{op}_overflow($1, $2, &__r); }})");
                self.read_as(&text, &args, loc)?
            }
            "issignaling" => {
                count(1, 1)?;
                let e = self.read_as("$1", &args, loc)?;
                let ty = e.ty.value().clone();
                let text = match &ty {
                    t if !t.is_float() => return err(loc, format!("'{name}' wants a floating type")),
                    t if self.types.is_x87(t) => {
                        "({ union { long double f; struct { unsigned long long m; unsigned short e; } b; } __u; __u.f = ($1); \
                         ((__u.b.e & 0x7fff) == 0x7fff && __u.b.m << 1 && !(__u.b.m >> 62 & 1)) + 0; })"
                    }
                    // In two words: a target of 32 bits has none of 128.
                    t if self.types.is_quad(t) && self.arch.byte_order() == ryvex_ir::ByteOrder::Big => {
                        "({ union { __typeof__($1) f; struct { unsigned long long h, l; } b; } __u; __u.f = ($1); \
                         ((__u.b.h >> 47 & 0xffff) == 0xfffe && (__u.b.h << 17 | __u.b.l)) + 0; })"
                    }
                    t if self.types.is_quad(t) => {
                        "({ union { __typeof__($1) f; struct { unsigned long long l, h; } b; } __u; __u.f = ($1); \
                         ((__u.b.h >> 47 & 0xffff) == 0xfffe && (__u.b.h << 17 | __u.b.l)) + 0; })"
                    }
                    t if t.is_half() => {
                        "({ union { _Float16 f; unsigned short b; } __u; __u.f = ($1); \
                         ((__u.b ^ 0x200) & 0x7fff) > 0x7e00; })"
                    }
                    Type::Float => {
                        "({ union { float f; unsigned b; } __u; __u.f = ($1); \
                         ((__u.b ^ 0x400000) & 0x7fffffff) > 0x7fc00000; })"
                    }
                    _ => {
                        "({ union { double f; unsigned long long b; } __u; __u.f = ($1); \
                         ((__u.b ^ 0x8000000000000ull) & 0x7fffffffffffffffull) > 0x7ff8000000000000ull; })"
                    }
                };
                self.read_as(text, &args, loc)?
            }
            _ => {
                let &(_, n, text) = TEXTS.iter().find(|t| t.0 == base).expect("looked at above");
                count(n, n)?;
                let first = self.read_as("$1", &args, loc)?;
                let ty = first.ty.value().clone();
                if base.starts_with(UNSIGNED)
                    && (!ty.is_integer() || ty.is_signed() || ty.is_bool() || ty.is_wide_int())
                {
                    return err(loc, format!("'{name}' wants an unsigned integer, not '{}'", self.types.name(&ty)));
                }
                if base.ends_with("sbg") || matches!(base, "ffsg" | "parityg") {
                    let signed = base != "parityg";
                    if !ty.is_integer() || ty.is_signed() != signed || ty.is_bool() || ty.is_wide_int() {
                        let kind = if signed { "a signed" } else { "an unsigned" };
                        return err(loc, format!("'{name}' wants {kind} integer, not '{}'", self.types.name(&ty)));
                    }
                }
                let text = text.replace("$W", &format!("{}", self.types.size(&ty) * 8));
                let mut constant = consteval::eval(&first, &self.types).is_some();
                if n == 2 {
                    let second = self.read_as("$2", &args, loc)?;
                    constant &= consteval::eval(&second, &self.types).is_some();
                }
                if constant {
                    self.read_as(&format!("({text})"), &args, loc)?
                } else {
                    let mut whole = String::from("({ ");
                    let mut text = text;
                    for i in 1..=n {
                        whole += &format!("__typeof__(($1){}) __v{i} = (${i}); ", if n == 2 { " + ($2)" } else { "" });
                        text = text.replace(&format!("${i}"), &format!("__v{i}"));
                    }
                    self.read_as(&format!("{whole}{text}; }})"), &args, loc)?
                }
            }
        }))
    }

    fn target(&self) -> Target {
        Target::new(self.arch, self.os)
    }

    /// The tokens of the arguments of a call, from its `(`, after which the
    /// parser is.
    fn argument_tokens(&mut self) -> Result<Vec<Vec<Token>>> {
        let loc = self.loc();
        self.expect("(")?;
        let mut args = vec![vec![]];
        let mut depth = 0u32;
        loop {
            if self.at_end() {
                return err(loc, "expected ')'");
            }
            let t = self.next();
            match &*t.text {
                _ if t.kind != Kind::Punct => {}
                ")" if depth == 0 => break,
                "," if depth == 0 => {
                    args.push(vec![]);
                    continue;
                }
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                _ => {}
            }
            args.last_mut().expect("one at least").push(t);
        }
        if args.len() == 1 && args[0].is_empty() {
            args.clear();
        }
        match args.iter().any(|a| a.is_empty()) {
            true => err(loc, "expected an expression"),
            false => Ok(args),
        }
    }

    /// The expression a text is, `$1`, `$2`... being the arguments: an
    /// expression with its own parentheses.
    fn read_as(&mut self, text: &str, args: &[Vec<Token>], loc: Loc) -> Result<Expr> {
        let mut toks = vec![];
        let own = |text: &str, toks: &mut Vec<Token>| {
            for mut t in lex::tokenize(text, 0, lex::Syntax::default()) {
                if t.kind == Kind::Eof {
                    continue;
                }
                t.loc = loc;
                if t.kind == Kind::Ident
                    && let Some(word) = gnu_word(&t.text)
                {
                    t.text = word.into();
                }
                toks.push(t);
            }
        };
        let mut parts = text.split('$');
        own(parts.next().unwrap_or(""), &mut toks);
        let mark = |s: &str| Token { kind: Kind::Punct, text: s.into(), loc, ..Token::eof(loc) };
        for part in parts {
            let i = usize::from(part.as_bytes()[0] - b'1');
            toks.push(mark("("));
            toks.extend(args[i].iter().cloned());
            toks.push(mark(")"));
            own(&part[1..], &mut toks);
        }
        let (toks, pos) = (std::mem::replace(&mut self.toks, toks), std::mem::take(&mut self.pos));
        let out = self.assign_expr();
        let whole = self.at_end();
        (self.toks, self.pos) = (toks, pos);
        let out = out?;
        if whole { Ok(out) } else { err(loc, "expected ')'") }
    }

    /// Whether an operation on two constants gives a number `to` does not
    /// hold: what `__builtin_add_overflow_p` gives of them.
    fn overflows(&self, op: &str, args: &[Expr; 2], to: &Type) -> Option<bool> {
        let of = |e: &Expr| {
            if !e.ty.is_integer() || has_side_effects(e) {
                return None;
            }
            let v = consteval::int128(e, &self.types)?;
            // Nor a number of 128 bits without a sign that is no `i128`.
            (v >= 0 || e.ty.is_signed()).then_some(v)
        };
        let (a, b) = (of(&args[0])?, of(&args[1])?);
        let r = match op {
            "add" => a.checked_add(b)?,
            "sub" => a.checked_sub(b)?,
            _ => a.checked_mul(b)?,
        };
        (to.is_integer() && !to.is_bool()).then(|| consteval::normalize(r as u128, to, &self.types) != r as u128)
    }

    /// `__builtin_shuffle(a, mask)` and `__builtin_shuffle(a, b, mask)`: the
    /// elements the mask says, modulo their number.
    fn gnu_shuffle(&mut self, name: &str, loc: Loc) -> Result<Expr> {
        let mark = self.pos;
        let args = self.some_arguments(name, 2, 3, loc)?;
        let (vectors, mask) = args.split_at(args.len() - 1);
        let Some((elem, n)) = vectors[0].ty.vector() else {
            return err(loc, format!("the operands of '{name}' are vectors"));
        };
        let same = vectors.iter().all(|v| v.ty == vectors[0].ty);
        let fits = |(e, m): (&Type, u32)| m == n && e.is_integer() && self.types.size(e) == self.types.size(elem);
        if !same || !mask[0].ty.vector().is_some_and(fits) {
            return err(
                loc,
                format!("'{name}' wants vectors of one type, and a mask of as many integers of the size of an element"),
            );
        }
        let total = i64::from(n) * vectors.len() as i64;
        if let Some(picks) = self.vector_constant(&mask[0]) {
            let picks = picks.into_iter().map(|k| k & (total - 1)).collect();
            let second = vectors.last().expect("one or two").clone();
            return Ok(mk(
                ExprKind::Shuffle(bx(vectors[0].clone()), bx(second), picks),
                vectors[0].ty.value().clone(),
                loc,
            ));
        }
        self.pos = mark;
        let tokens = self.argument_tokens()?;
        let text = if vectors.len() == 1 {
            format!(
                "({{ __typeof__($1) __a = $1, __r; __typeof__($2) __m = $2; \
                 for (int __i = 0; __i < {n}; __i++) __r[__i] = __a[__m[__i] & {}]; __r; }})",
                n - 1
            )
        } else {
            format!(
                "({{ union {{ __typeof__($1) v[2]; __typeof__(($1)[0]) e[{total}]; }} __a = {{ {{ $1, $2 }} }}; \
                 __typeof__($1) __r; __typeof__($3) __m = $3; \
                 for (int __i = 0; __i < {n}; __i++) __r[__i] = __a.e[__m[__i] & {}]; __r; }})",
                total - 1
            )
        };
        self.read_as(&text, &tokens, loc)
    }

    /// The elements of a vector written `(v4si){1, 2, 3, 0}`, all constant.
    fn vector_constant(&self, e: &Expr) -> Option<Vec<i64>> {
        let (elem, n) = e.ty.vector()?;
        let size = self.types.size(elem);
        let init = match &e.kind {
            ExprKind::CompoundLocal(_, init) => init,
            ExprKind::Cast(x) if x.ty.vector().is_some() => return self.vector_constant(x),
            _ => return None,
        };
        let mut out = vec![0; n as usize];
        for item in &init.items {
            let InitKind::Scalar(x, None) = &item.kind else { return None };
            *out.get_mut((item.offset / size) as usize)? = consteval::int(x, &self.types)?;
        }
        Some(out)
    }

    /// `__builtin_clear_padding(p)`: zero in the bits of the object at `p`
    /// that hold nothing of its value.
    fn clear_padding(&mut self, name: &str, loc: Loc) -> Result<Expr> {
        let mut args = self.some_arguments(name, 1, 1, loc)?;
        let p = args.remove(0);
        let Some(of) = p.ty.pointee().cloned() else {
            return err(loc, format!("'{name}' wants a pointer"));
        };
        let bytes = self.types.size(&of);
        if bytes == 0 {
            return Ok(self.cast(p, &Type::Void));
        }
        if bytes > 1 << 16 {
            return err(loc, format!("'{name}' of an object of more than 65536 bytes is not supported"));
        }
        let mut held = vec![0u8; bytes as usize];
        self.held(&of, 0, &mut held);
        let mut text = String::from("({ unsigned char *__p = (unsigned char *)$1; ");
        let mut at = 0;
        while at < held.len() {
            let run = held[at..].iter().take_while(|h| **h == 0).count();
            if run > 0 {
                text += &format!("__builtin_memset(__p + {at}, 0, {run}); ");
                at += run;
                continue;
            }
            if held[at] != 0xff {
                text += &format!("__p[{at}] &= {}; ", held[at]);
            }
            at += 1;
        }
        text += "(void)0; })";
        // The pointer as it was read above: its tokens are behind.
        let end = self.pos - 1;
        let mut start = end;
        let mut depth = 0i32;
        while start > 0 {
            let t = &self.toks[start - 1];
            depth += i32::from(t.is(")")) - i32::from(t.is("("));
            if depth < 0 {
                break;
            }
            start -= 1;
        }
        let tokens = vec![self.toks[start..end].to_vec()];
        self.read_as(&text, &tokens, loc)
    }

    /// Marks in `held` the bits that an object of type `t` at `at` has its
    /// value in.
    fn held(&self, t: &Type, at: u64, held: &mut [u8]) {
        let mut all = |from: u64, n: u64| held[from as usize..(from + n) as usize].fill(0xff);
        match t.value() {
            Type::Array(e, Some(n)) => {
                let size = self.types.size(e);
                for i in 0..*n {
                    self.held(e, at + i * size, held);
                }
            }
            Type::Record(id) => {
                for f in &self.types.record(*id).fields {
                    match (f.bits, f.unit) {
                        (Some(_), _) if f.name.is_none() => {}
                        (Some(_), Some(u)) => {
                            for bit in u.low..u.low + u.width {
                                let byte = u64::from(bit / 8);
                                let byte = if self.types.big_endian { u64::from(u.bytes) - 1 - byte } else { byte };
                                held[(at + u.offset + byte) as usize] |= 1 << (bit % 8);
                            }
                        }
                        (Some(_), None) => {}
                        // A flexible array has nothing here.
                        _ if matches!(f.ty.value(), Type::Array(_, None)) => {}
                        _ => self.held(&f.ty, at + f.offset, held),
                    }
                }
            }
            t if t.is_complex() => {
                let part = t.complex_part().expect("a _Complex type");
                self.held(part, at, held);
                self.held(part, at + self.types.size(part), held);
            }
            t if self.types.is_x87(t) => all(at, 10),
            t => all(at, self.types.size(t)),
        }
    }
}
