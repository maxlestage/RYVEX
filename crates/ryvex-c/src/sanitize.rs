//! `-fsanitize=`: a program that finds its own undefined behavior.
//!
//! The lowering ([`crate::codegen`]) puts a test before each operation that
//! C leaves undefined for some values: where it fails, the program calls the
//! function that GCC and clang call there (`__ubsan_handle_add_overflow`...,
//! with the same descriptions of the place, of the types and of the
//! values), which says what happened and goes on, or stops, as
//! `-fno-sanitize-recover=` asks; or it stops at once
//! (`-fsanitize-trap=`), as a kernel wants it. The functions are in
//! [`RUNTIME`], C compiled for the target with the program; those of
//! libubsan do as well.

use ryvex_ir::{Callee, Inst, Linkage, Module};

/// The C source of the functions the tests call.
pub const RUNTIME: &str = include_str!("sanitize/runtime.c");

/// Kinds of undefined behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Checks(pub u32);

/// The names of clang and GCC, and whether `undefined` has them.
const NAMES: &[(&str, Checks, bool)] = &[
    ("signed-integer-overflow", Checks::SIGNED_OVERFLOW, true),
    ("integer-divide-by-zero", Checks::DIVIDE, true),
    ("shift-base", Checks::SHIFT_BASE, true),
    ("shift-exponent", Checks::SHIFT_EXPONENT, true),
    ("null", Checks::NULL, true),
    ("alignment", Checks::ALIGNMENT, true),
    ("array-bounds", Checks::BOUNDS, true),
    ("bool", Checks::BOOL, true),
    ("unreachable", Checks::UNREACHABLE, true),
    ("vla-bound", Checks::VLA_BOUND, true),
    ("pointer-overflow", Checks::POINTER_OVERFLOW, true),
    ("float-cast-overflow", Checks::FLOAT_CAST, true),
    ("builtin", Checks::BUILTIN, true),
    // What C does not have, or leaves defined.
    ("enum", Checks(0), true),
    ("return", Checks(0), true),
    ("vptr", Checks(0), true),
    ("function", Checks(0), true),
    ("float-divide-by-zero", Checks::FLOAT_DIVIDE, false),
    ("unsigned-integer-overflow", Checks::UNSIGNED_OVERFLOW, false),
    // Groups.
    ("shift", Checks(Checks::SHIFT_BASE.0 | Checks::SHIFT_EXPONENT.0), true),
    ("bounds", Checks::BOUNDS, true),
    ("bounds-strict", Checks(Checks::BOUNDS.0 | Checks::BOUNDS_STRICT.0), false),
];

/// Those of `undefined` that RYVEX does not look for.
const UNKNOWN: &[&str] = &["object-size", "nonnull-attribute", "returns-nonnull-attribute"];

impl Checks {
    pub const NONE: Checks = Checks(0);
    pub const ALL: Checks = Checks(u32::MAX);
    pub const SIGNED_OVERFLOW: Checks = Checks(1);
    pub const UNSIGNED_OVERFLOW: Checks = Checks(1 << 1);
    pub const DIVIDE: Checks = Checks(1 << 2);
    pub const SHIFT_BASE: Checks = Checks(1 << 3);
    pub const SHIFT_EXPONENT: Checks = Checks(1 << 4);
    pub const NULL: Checks = Checks(1 << 5);
    pub const ALIGNMENT: Checks = Checks(1 << 6);
    /// An index of an array of a known size; the last member of a structure
    /// may have more elements than its type says, but with
    /// [`Checks::BOUNDS_STRICT`].
    pub const BOUNDS: Checks = Checks(1 << 7);
    pub const BOUNDS_STRICT: Checks = Checks(1 << 8);
    pub const BOOL: Checks = Checks(1 << 9);
    pub const UNREACHABLE: Checks = Checks(1 << 10);
    pub const VLA_BOUND: Checks = Checks(1 << 11);
    pub const POINTER_OVERFLOW: Checks = Checks(1 << 12);
    pub const FLOAT_CAST: Checks = Checks(1 << 13);
    pub const FLOAT_DIVIDE: Checks = Checks(1 << 14);
    pub const BUILTIN: Checks = Checks(1 << 15);

    /// Whether some of `these` are there.
    pub fn has(self, these: Checks) -> bool {
        self.0 & these.0 != 0
    }

    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    pub fn with(self, more: Checks) -> Checks {
        Checks(self.0 | more.0)
    }

    pub fn without(self, less: Checks) -> Checks {
        Checks(self.0 & !less.0)
    }

    /// Those that a list of names says, as `-fsanitize=` takes it: an error
    /// for one that RYVEX does not have. `any` takes `all`, and the names of
    /// other sanitizers, which take nothing away.
    pub fn parse(list: &str, any: bool) -> Result<Checks, String> {
        let mut of = Checks::NONE;
        for name in list.split(',') {
            of = of.with(match NAMES.iter().find(|n| n.0 == name) {
                Some(n) => n.1,
                None if name == "undefined" => NAMES.iter().filter(|n| n.2).fold(Checks::NONE, |all, n| all.with(n.1)),
                None if any && name == "all" => Checks::ALL,
                None if any => Checks::NONE,
                None if UNKNOWN.contains(&name) => {
                    return Err(format!("RYVEX does not look for '{name}' ('undefined' leaves it aside)"));
                }
                None => return Err(format!("RYVEX has no sanitizer '{name}' (it has 'undefined' and its parts)")),
            });
        }
        Ok(of)
    }
}

/// What a program looks for, and what it does where it finds it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sanitize {
    pub checks: Checks,
    /// Those that stop the program at once, without a word.
    pub trap: Checks,
    /// Those that stop it once said.
    pub fatal: Checks,
}

impl Sanitize {
    /// Whether the program needs the functions of [`RUNTIME`].
    pub fn speaks(self) -> bool {
        !self.checks.without(self.trap).is_none()
    }

    /// What tells two of them apart in the code.
    pub fn key(self) -> String {
        format!("-fsanitize={:x} {:x} {:x}\0", self.checks.0, self.trap.0 & self.checks.0, self.fatal.0 & self.checks.0)
    }
}

/// The names and the lines of the places of a unit, for what is said of
/// them.
#[derive(Clone, Debug, Default)]
pub struct Places {
    pub files: Vec<String>,
    pub lines: crate::diag::Lines,
}

impl Places {
    /// The name of the file, the line and the column of a place.
    pub fn of(&self, loc: crate::diag::Loc) -> (&str, u32, u32) {
        let loc = self.lines.place(loc);
        (self.files.get(loc.file as usize).map_or("", String::as_str), loc.line, loc.col)
    }
}

/// Adds the functions of [`RUNTIME`], compiled, to a program that is a
/// single module: their own symbols get names that no program has.
pub fn join(program: &mut Module, mut tests: Module) {
    let local = |l: Linkage| l.is_local();
    let functions = tests.functions.iter().filter(|f| local(f.linkage)).map(|f| f.name.clone());
    let own: Vec<String> =
        functions.chain(tests.data.iter().filter(|d| local(d.linkage)).map(|d| d.name.clone())).collect();
    let rename = |s: &mut String| {
        if own.contains(s) {
            *s = format!("ubsan.own.{s}");
        }
    };
    for f in &mut tests.functions {
        rename(&mut f.name);
        for d in &mut f.insts {
            if let Inst::Call(s, ..) | Inst::Addr(s) | Inst::CallAs(_, Callee::Symbol(s), ..) = &mut d.inst {
                rename(s);
            }
        }
    }
    for d in &mut tests.data {
        rename(&mut d.name);
        d.relocs.iter_mut().for_each(|r| rename(&mut r.symbol));
    }
    program.functions.extend(tests.functions);
    program.data.extend(tests.data);
}
