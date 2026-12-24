//! The functions of `<immintrin.h>` and of the other headers of the vectors
//! of x86 (`<emmintrin.h>`, `<smmintrin.h>`...), and those of `<intrin.h>`
//! for Windows. The headers declare the types and the macros; the functions
//! are known to the compiler, one line of a table each ([`table`]), so that
//! a unit that includes the headers reads a few lines, not thousands.
//!
//! The parser gives a call of one its [`Row`]
//! ([`crate::ast::ExprKind::Intrinsic`]) after checking that the function
//! being compiled may use the extensions it needs, as GCC and clang do; the
//! code generator makes operations of the IR of it, or one instruction of
//! inline assembly.
//!
//! Those of `<arm_neon.h>` and of `<arm_acle.h>` are made so too: [`neon`].

pub mod neon;
mod table;

use ryvex_codegen::cpu::Features;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The type of a parameter or of a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Void,
    /// A vector of 16 or 32 bytes: `__m128` and `__m256` for `'f'`,
    /// `__m128d` and `__m256d` for `'d'`, `__m128i` and `__m256i` for `'x'`.
    Vector {
        elem: char,
        wide: bool,
    },
    /// `__m64`.
    Mmx,
    /// An integer of so many bytes, 0 for those of a `size_t`.
    Int {
        bytes: u8,
        signed: bool,
    },
    Float,
    Double,
    /// The address of memory that is read, or written.
    Pointer {
        written: bool,
    },
    /// An `int` that is a constant from 0 to this one.
    Constant(u8),
}

impl Kind {
    /// The bytes of a vector, 0 for the others.
    pub fn vector_bytes(self) -> u64 {
        match self {
            Kind::Vector { wide, .. } => 16 << u32::from(wide),
            _ => 0,
        }
    }
}

/// What computes a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    /// An instruction.
    Instruction(Instruction),
    /// An operation of its own ([`crate::codegen`]), with the words after
    /// it.
    Verb(&'static str, Vec<&'static str>),
    /// An expression of other functions of the table.
    Expression(&'static str),
}

/// The instruction of a function: see [`table`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub name: &'static str,
    /// The parameters that are its sources, in the order of the manuals of
    /// Intel.
    pub sources: Vec<usize>,
    /// `!`: the first source is the destination too, in the encoding of SSE
    /// for an instruction that has one of VEX.
    pub tied: bool,
    /// `~`: it has no encoding of VEX.
    pub legacy: bool,
}

/// A function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub name: &'static str,
    /// The extension it needs besides SSE2, empty for none, and what that
    /// one implies.
    pub extension: &'static str,
    pub needs: Features,
    /// Only x86-64 has it.
    pub wide_only: bool,
    /// Only `<intrin.h>` declares it.
    pub windows: bool,
    pub ret: Kind,
    pub params: Vec<Kind>,
    pub how: How,
}

/// The name the headers declare as a type to say that these functions are
/// known, and the one `<intrin.h>` adds.
pub const MARKER: &str = "__ryvex_x86_functions";
pub const WINDOWS_MARKER: &str = "__ryvex_windows_functions";

/// The function of this name: `windows`, `<intrin.h>` was included, whose
/// functions come first.
pub fn find(name: &str, windows: bool) -> Option<&'static Row> {
    let (all, own) = rows();
    if windows && let Some(row) = own.get(name) {
        return Some(row);
    }
    all.get(name)
}

type Rows = HashMap<&'static str, Row>;

/// The functions of the table by name, and apart those of `<intrin.h>`.
fn rows() -> &'static (Rows, Rows) {
    static ROWS: OnceLock<(Rows, Rows)> = OnceLock::new();
    ROWS.get_or_init(|| {
        let (mut all, mut own) = (HashMap::new(), HashMap::new());
        for row in read(table::TABLE) {
            let rows = if row.windows { &mut own } else { &mut all };
            rows.insert(row.name, row);
        }
        (all, own)
    })
}

/// The rows of the table, in its order. A mistake in it stops the compiler
/// at the first function used, which the tests see.
fn read(table: &'static str) -> Vec<Row> {
    let mut rows = vec![];
    let (mut extension, mut needs, mut wide_only, mut windows) = ("", Features::BASELINE, false, false);
    for line in table.lines().filter(|l| !l.is_empty()) {
        if let Some(section) = line.strip_prefix('[') {
            (extension, needs, wide_only, windows) = ("", Features::BASELINE, false, false);
            for word in section.trim_end_matches(']').split_whitespace() {
                match word {
                    "x86-64" => wide_only = true,
                    "windows" => windows = true,
                    // Every processor of x86 that RYVEX compiles for.
                    "sse" | "sse2" => {}
                    _ => {
                        extension = word;
                        needs = needs.with(Features::named(word).expect("an extension of the table"));
                    }
                }
            }
            continue;
        }
        let mut words = line.splitn(3, ' ');
        let (Some(name), Some(types), Some(how)) = (words.next(), words.next(), words.next()) else {
            panic!("the line '{line}' of the table");
        };
        let mut types = kinds(types).into_iter();
        let ret = types.next().expect("a type of the result");
        let params: Vec<Kind> = types.collect();
        let how = lowering(how, &params);
        rows.push(Row { name, extension, needs, wide_only, windows, ret, params, how });
    }
    rows
}

/// The types of a line.
fn kinds(text: &str) -> Vec<Kind> {
    let mut chars = text.chars().peekable();
    let mut kinds = vec![];
    while let Some(c) = chars.next() {
        let int = |bytes, signed| Kind::Int { bytes, signed };
        kinds.push(match c {
            'v' => Kind::Void,
            'f' | 'd' | 'x' => Kind::Vector { elem: c, wide: false },
            'F' | 'D' | 'X' => Kind::Vector { elem: c.to_ascii_lowercase(), wide: true },
            'm' => Kind::Mmx,
            'i' => int(4, true),
            'u' => int(4, false),
            'l' => int(8, true),
            'U' => int(8, false),
            's' => int(2, true),
            'w' => int(2, false),
            'c' => int(1, true),
            't' => int(1, false),
            'z' => int(0, false),
            'g' => Kind::Float,
            'h' => Kind::Double,
            'p' => Kind::Pointer { written: false },
            'P' => Kind::Pointer { written: true },
            'n' => {
                let mut most = String::new();
                while let Some(d) = chars.next_if(char::is_ascii_digit) {
                    most.push(d);
                }
                Kind::Constant(if most.is_empty() { 255 } else { most.parse().expect("a number of the table") })
            }
            _ => panic!("the type '{c}' of the table"),
        });
    }
    kinds
}

/// What computes a function, from the end of its line.
fn lowering(text: &'static str, params: &[Kind]) -> How {
    if let Some(expression) = text.strip_prefix('=') {
        return How::Expression(expression);
    }
    let mut words = text.split(' ');
    let first = words.next().unwrap_or_default();
    if let Some(verb) = first.strip_prefix(':') {
        return How::Verb(verb, words.collect());
    }
    let sources = match words.next() {
        Some(letters) => letters.bytes().map(|c| usize::from(c - b'a')).collect(),
        None => (0..params.len()).collect(),
    };
    let name = first.trim_start_matches('~').trim_end_matches('!');
    How::Instruction(Instruction { name, sources, tied: first.ends_with('!'), legacy: first.starts_with('~') })
}

/// The functions of the table that need `needs` at most, for the tests.
#[doc(hidden)]
pub fn all() -> Vec<Row> {
    read(table::TABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every line is read, no name is there twice, and an expression names
    /// functions of the table, with their parameters.
    #[test]
    fn the_table() {
        let rows = all();
        assert!(rows.len() > 850, "{} functions", rows.len());
        let mut seen = std::collections::HashSet::new();
        for row in &rows {
            assert!(seen.insert((row.name, row.windows)), "'{}' twice", row.name);
            match &row.how {
                How::Expression(text) => {
                    for name in text.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| w.starts_with('_')) {
                        let used = find(name, false).unwrap_or_else(|| panic!("{}: no '{name}'", row.name));
                        assert!(row.needs.has(used.needs), "{}: '{name}' needs more", row.name);
                    }
                }
                How::Instruction(i) => assert!(i.sources.iter().all(|&s| s < row.params.len()), "{}", row.name),
                How::Verb(..) => {}
            }
        }
    }
}
