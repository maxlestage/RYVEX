//! What is said of the conversions that assignments, arguments, initializers
//! and `return` make without a cast, where C asks for one: between pointers
//! to types that are not compatible, between pointers and integers, and to
//! a pointer that forgets a qualifier.
//!
//! They were taken in silence, as old compilers took them, and are most
//! often an error of the program. GCC 14 refuses the first two kinds; clang
//! 21 refuses pointers to functions and integers, and warns of the other
//! pointers. RYVEX refuses what both refuse and warns of the rest, so that a
//! program one of them compiles is compiled. The options of both say
//! otherwise ([`Asked::flag`]), and so do the editions before C99, as in
//! GCC. Neither says anything of what their own headers and those of the
//! system do. Pointers to integers that differ by their sign alone are of
//! `-Wpointer-sign`, which says nothing here.
//!
//! What is said of a declaration in a structure that declares no member
//! (`int;`, `struct S;`) is chosen in the same way.

use crate::types::{PLAIN_CHAR, Type, Types};

/// What is said of a kind of conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Say {
    Nothing,
    Warning,
    Error,
}

/// The kinds of conversions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Between pointers to types that are not compatible, but two functions.
    Pointers,
    /// Between pointers to functions that are not compatible.
    Functions,
    /// Between a pointer and an integer, but a null pointer constant.
    Integers,
    /// To a pointer that lacks a qualifier of what it points to.
    Qualifiers,
    /// No conversion: a declaration that declares nothing.
    Nameless,
}

impl Kind {
    /// The option that names it, in GCC and in clang.
    pub fn option(self) -> &'static str {
        match self {
            Kind::Pointers | Kind::Functions => "-Wincompatible-pointer-types",
            Kind::Integers => "-Wint-conversion",
            Kind::Qualifiers => "-Wdiscarded-qualifiers",
            Kind::Nameless => "-Wmissing-declarations",
        }
    }
}

/// What is said of each [`Kind`], in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Conversions([Say; 5]);

impl Default for Conversions {
    fn default() -> Conversions {
        Asked::default().conversions(false)
    }
}

impl Conversions {
    pub fn of(self, kind: Kind) -> Say {
        self.0[kind as usize]
    }

    /// A letter for each kind, for the key of the unit.
    pub fn key(self) -> [u8; 5] {
        self.0.map(|s| match s {
            Say::Nothing => b'n',
            Say::Warning => b'w',
            Say::Error => b'e',
        })
    }

    /// What has that key.
    pub fn of_key(key: [u8; 5]) -> Option<Conversions> {
        let mut out = [Say::Nothing; 5];
        for (said, letter) in out.iter_mut().zip(key) {
            *said = match letter {
                b'n' => Say::Nothing,
                b'w' => Say::Warning,
                b'e' => Say::Error,
                _ => return None,
            };
        }
        Some(Conversions(out))
    }
}

/// What the options of a command ask, in their order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// What is asked of each kind by its name.
    each: [Option<Say>; 5],
    /// The kinds that `-Werror` leaves warnings (`-Wno-error=NAME`).
    never_errors: [bool; 5],
    /// `-Werror`.
    errors: bool,
    /// `-w`.
    quiet: bool,
    /// `-fpermissive`.
    permissive: bool,
    /// `-pedantic-errors`.
    pedantic_errors: bool,
}

impl Asked {
    /// Reads an option if it is about these conversions.
    pub fn flag(&mut self, option: &str) {
        use Kind::*;
        match option {
            "-w" => self.quiet = true,
            "-Werror" => self.errors = true,
            "-Wno-error" => self.errors = false,
            "-fpermissive" => self.permissive = true,
            "-fno-permissive" => self.permissive = false,
            "-pedantic-errors" | "-Werror=pedantic" => self.pedantic_errors = true,
            "-Wno-everything" => self.each = [Some(Say::Nothing); 5],
            _ => {}
        }
        // The kinds of a name; clang has the qualifiers in the pointers for
        // what makes less of them, GCC never.
        let kinds = |name: &str, less: bool| -> &'static [Kind] {
            match name {
                "incompatible-pointer-types" if less => &[Pointers, Functions, Qualifiers],
                "incompatible-pointer-types" => &[Pointers, Functions],
                "incompatible-function-pointer-types" => &[Functions],
                "int-conversion" => &[Integers],
                "discarded-qualifiers" | "incompatible-pointer-types-discards-qualifiers" => &[Qualifiers],
                "missing-declarations" => &[Nameless],
                _ => &[],
            }
        };
        if let Some(name) = option.strip_prefix("-Wno-error=") {
            for &k in kinds(name, true) {
                self.never_errors[k as usize] = true;
                let each = &mut self.each[k as usize];
                *each = Some(if *each == Some(Say::Nothing) { Say::Nothing } else { Say::Warning });
            }
        } else if let Some(name) = option.strip_prefix("-Werror=") {
            for &k in kinds(name, false) {
                self.never_errors[k as usize] = false;
                self.each[k as usize] = Some(Say::Error);
            }
        } else if let Some(name) = option.strip_prefix("-Wno-") {
            for &k in kinds(name, true) {
                self.each[k as usize] = Some(Say::Nothing);
            }
        } else if let Some(name) = option.strip_prefix("-W") {
            for &k in kinds(name, false) {
                let each = &mut self.each[k as usize];
                if *each == Some(Say::Nothing) {
                    *each = Some(Say::Warning);
                }
            }
        }
    }

    /// Whether there are to be no warnings (`-w`).
    pub fn quiet(&self) -> bool {
        self.quiet
    }

    /// What is said of each kind, with `c89` in an edition before C99.
    pub fn conversions(&self, c89: bool) -> Conversions {
        let permissive = (self.permissive || c89) && !self.pedantic_errors;
        let say = |kind: Kind| {
            let i = kind as usize;
            let refused = matches!(kind, Kind::Functions | Kind::Integers) && !permissive;
            match self.each[i].unwrap_or(if refused { Say::Error } else { Say::Warning }) {
                Say::Warning if self.quiet => Say::Nothing,
                Say::Warning if (self.errors || self.pedantic_errors) && !self.never_errors[i] => Say::Error,
                say => say,
            }
        };
        use Kind::*;
        Conversions([say(Pointers), say(Functions), say(Integers), say(Qualifiers), say(Nameless)])
    }
}

impl Types {
    /// What there is to say of the conversion without a cast of a pointer
    /// to `from` to a pointer to `to` (C17 6.5.16.1).
    pub fn pointers_differ(&self, to: &Type, from: &Type) -> Option<Kind> {
        let (x, y) = (to.unqualified(), from.unqualified());
        let same = match (x, y) {
            // A pointer to `void` and one to a function are converted in
            // silence, as every system asks; -pedantic is not read.
            (Type::Void, _) | (_, Type::Void) => true,
            (Type::Func(_), Type::Func(_)) => return (!self.compatible(x, y)).then_some(Kind::Functions),
            _ => self.compatible(x, y) || differ_by_sign(x, y),
        };
        if !same {
            return Some(Kind::Pointers);
        }
        let more = !y.is_func() && !x.is_func() && to.cv().or(from.cv()) != to.cv();
        more.then_some(Kind::Qualifiers)
    }
}

/// Whether two types are integers of one kind, one with a sign and the other
/// without, or the three kinds of `char`: what `-Wpointer-sign` is for. An
/// enumeration is its own integer type and no other. So are vectors of
/// them, whose alignment counts no more than that of another type.
fn differ_by_sign(x: &Type, y: &Type) -> bool {
    match (x, y) {
        (Type::Int(k, _, e), Type::Int(l, _, f)) => k == l && [e, f].iter().all(|w| matches!(**w, 0 | PLAIN_CHAR)),
        (Type::Vector(e, n, _), Type::Vector(f, m, _)) => n == m && (e == f || differ_by_sign(e, f)),
        _ => false,
    }
}
