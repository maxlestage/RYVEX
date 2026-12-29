//! What the assemblers of every architecture share: the statements of a
//! text, its labels and its expressions, the directives of data, and the
//! layout of the code once the size of each instruction is known.

use crate::Code;
use crate::riscv::Field;
use ryvex_codegen::{CodeReloc, RelocKind};
use std::cell::Cell;
use std::collections::HashMap;

/// An error, with the statement it is about.
pub type Result<T> = std::result::Result<T, String>;

/// A sum: a number, plus the address of a symbol, minus that of another.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Expr {
    pub number: i64,
    pub plus: Option<String>,
    pub minus: Option<String>,
    /// What stands for the symbol added, when it is not its address: the
    /// `GOTPCREL` of `x@GOTPCREL`, the `lo12` of `:lo12:x`.
    pub how: Option<&'static str>,
}

/// An expression as it is written, computed once the places of the labels
/// are known.
#[derive(Clone, Debug, PartialEq)]
pub enum Tree {
    Number(i64),
    /// A symbol, and what stands for it (see [`Expr::how`]).
    Symbol(String, Option<&'static str>),
    /// `-`, `~` or `!` before a value.
    Unary(char, Box<Tree>),
    Binary(&'static str, Box<Tree>, Box<Tree>),
}

impl Expr {
    pub fn number(number: i64) -> Expr {
        Expr { number, ..Expr::default() }
    }

    /// The value, when no symbol is part of it.
    pub fn constant(&self) -> Option<i64> {
        (self.plus.is_none() && self.minus.is_none()).then_some(self.number)
    }
}

/// How the value of an expression is written in an instruction, or in data.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FixKind {
    /// A number of 1, 2, 4 or 8 bytes, least significant byte first.
    Abs(u8),
    /// x86: 4 bytes, the distance from the end of the instruction, `after`
    /// bytes past the field. `call`: of a call or a jump.
    Rel32 { after: u8, call: bool },
    /// x86: 1 byte, the same, at the end of the instruction.
    Rel8,
    /// x86: 2 bytes, the same: code of 16 bits.
    Rel16,
    /// AArch64: the distance in words, in 26 bits at bit 0 (`b`, `bl`).
    Branch26 { call: bool },
    /// In 19 bits at bit 5 (`b.eq`, `cbz`, `ldr` of a literal).
    Branch19,
    /// In 14 bits at bit 5 (`tbz`).
    Branch14,
    /// The distance of what `ldr` reads, as that of `Branch19`.
    Literal,
    /// AArch64 `adr`: the distance in bytes.
    Adr,
    /// AArch64 `adrp`: the distance in pages.
    AdrPage,
    /// AArch64 `add`: the low 12 bits of an address.
    AddLo12,
    /// x86-64: 4 bytes the processor extends to 8 with their sign.
    Signed32,
    /// AArch64 `ldr`, `str`: the low 12 bits of an address, counted in
    /// accesses of 1 << n bytes.
    LoadLo12(u8),
    /// AArch64 `movz`, `movk`, `movn`: 16 bits at bit 5.
    Move16,
    /// RISC-V: a field of an instruction. True: the linker may then change
    /// the code there, for a shorter one.
    Riscv(Field, bool),
    /// RISC-V, in `.eh_frame`: a distance that the linker writes, in 1, 2 or
    /// 4 bytes, or in the six low bits of a byte for 0.
    Step(u8),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fix {
    /// From the start of the bytes of its item.
    pub at: usize,
    pub kind: FixKind,
    pub value: Expr,
}

/// One of the forms of a branch: its bytes, and the field of the distance.
#[derive(Clone, Debug, PartialEq)]
pub struct Form {
    pub bytes: Vec<u8>,
    pub at: usize,
    pub field: Field,
}

impl Form {
    /// Whether this form reaches `to` when it is at `place`.
    pub fn reaches(&self, place: i64, to: i64) -> bool {
        let (first, past) = self.field.reach();
        (first..past).contains(&(to - place - self.at as i64))
    }
}

/// A piece of the code.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Bytes(Vec<u8>, Vec<Fix>),
    /// A jump of x86 to a label of the text: `short` with a distance of one
    /// byte where it reaches, `long` with one of four otherwise.
    Jump {
        short: Vec<u8>,
        long: Vec<u8>,
        /// The long distance is of two bytes: code of 16 bits.
        half: bool,
        to: Expr,
    },
    /// A branch of RISC-V: the first of its forms that reaches, the last one
    /// where the distance is not known.
    Branch {
        forms: Vec<Form>,
        to: Expr,
    },
    Label(String),
    /// Bytes up to a multiple of `to`, unless they are more than `max`: the
    /// pattern `fill`, or what does nothing there, the first of its bytes
    /// `apart` from the others where a prefix may be before it (on RISC-V,
    /// without instructions of 16 bits: [`Syntax::padding`]).
    Align {
        to: u32,
        fill: Option<Vec<u8>>,
        max: u32,
        apart: bool,
    },
    /// `count` times a pattern, once the count is known.
    Space {
        count: Tree,
        fill: Vec<u8>,
    },
    /// Bytes up to the place `to` of the section.
    Org {
        to: Tree,
        fill: u8,
    },
    /// A number of LEB128, as short as it can be.
    Leb {
        value: Tree,
        signed: bool,
    },
    /// A number of `size` bytes, computed from distances: `(1f - .) / 8`.
    Number {
        value: Tree,
        size: u8,
    },
}

/// Where a label is among the pieces whose sizes are known: labels of the
/// same run are at a distance known as they are read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Place {
    pub run: u32,
    pub offset: i64,
}

/// What a file of assembly knows of its symbols while it is read, that a
/// statement in a function does not have.
#[derive(Default)]
pub struct Names {
    /// The symbols that are numbers, by `.set`.
    pub numbers: HashMap<String, i64>,
    pub places: HashMap<String, Place>,
    /// The names `.req` gives to registers.
    pub registers: HashMap<String, String>,
    /// The numbers and addresses that `ldr x0, =value` reads, not written
    /// yet in this section.
    pub literals: Vec<Literal>,
    /// How many of them the file had.
    pub literals_seen: u32,
    /// Where the statement being read starts, and its number, which names
    /// that place where the text has a `.`.
    pub here: Place,
    pub statement: u32,
    pub dot: Cell<bool>,
}

/// What `ldr x0, =value` reads: its label and its bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct Literal {
    pub label: String,
    pub size: u8,
    pub value: Expr,
}

/// What an architecture gives to [`assemble`].
pub trait Syntax {
    /// Encodes an instruction, `text` without its labels. Its prefixes may
    /// come alone (`lock` before the instruction of the next statement).
    fn instruction(&mut self, text: &str, src: &mut Source) -> Result<()>;
    /// Whether what follows is a comment to the end of the line.
    fn comment(&self, rest: &str, start_of_line: bool) -> bool;
    /// `n` bytes of instructions that do nothing.
    fn nops(&self, n: usize) -> Vec<u8>;
    /// The `n` bytes of an alignment of the code, `apart` as it has it.
    fn padding(&self, n: usize, apart: bool) -> Vec<u8> {
        let first = usize::from(apart && n > 0);
        [self.nops(first), self.nops(n - first)].concat()
    }
    /// The bytes of `.word`.
    fn word(&self) -> u8;
    /// Whether `.align n` counts in powers of two.
    fn align_is_power(&self) -> bool;
    /// Does a directive of a file that only this machine has; false for one
    /// it does not know.
    fn directive(&mut self, _word: &str, _args: &str, _src: &mut Source) -> Result<bool> {
        Ok(false)
    }
    /// The same for a statement in a function.
    fn directive_inside(&mut self, _word: &str, _args: &str, _src: &mut Source) -> Result<bool> {
        Ok(false)
    }
    /// Whether a name may stand for this register (`state = %rdi`).
    fn is_register(&self, _text: &str) -> bool {
        false
    }
    /// Whether `.inst` gives the bits of an instruction.
    fn has_inst(&self) -> bool {
        false
    }
    /// The bytes that every instruction starts at a multiple of.
    fn code_align(&self) -> u32 {
        1
    }
    /// How many bytes an alignment of the code to `to` may need, when the
    /// linker is to choose among them: it may make the code before shorter.
    fn loose_align(&self, _to: u32) -> Option<u32> {
        None
    }
    /// What a file says of itself in a section of attributes.
    fn attributes(&self) -> Option<Vec<u8>> {
        None
    }
    /// Whether the text has instructions of 16 bits (RISC-V).
    fn has_short(&self) -> bool {
        false
    }
}

/// The text being read.
#[derive(Default)]
pub struct Source {
    pub items: Vec<Item>,
    /// How many times each label of digits was defined.
    numbered: HashMap<u32, u32>,
    /// The symbols the text makes visible to other modules.
    pub global: Vec<String>,
    /// Those of a whole file, not of a statement in a function.
    pub names: Option<Names>,
}

/// What `@` asks for after a symbol of x86, as [`Expr::how`] has it.
const AFTER_AT: [&str; 21] = [
    "PLT",
    "GOTPCREL",
    "GOT",
    "GOTOFF",
    "GOTTPOFF",
    "TPOFF",
    "DTPOFF",
    "TLSGD",
    "TLSLD",
    "TLSLDM",
    "TLSDESC",
    "TLSCALL",
    "NTPOFF",
    "INDNTPOFF",
    "GOTNTPOFF",
    "LDO",
    "SIZE",
    "PLTOFF",
    "GOTPLT",
    "TPOFF32",
    "DTPOFF32",
];

impl Source {
    /// The empty text of a file.
    pub fn of_file() -> Source {
        Source { names: Some(Names::default()), ..Source::default() }
    }

    pub fn bytes(&mut self, bytes: Vec<u8>, fixes: Vec<Fix>) {
        self.items.push(Item::Bytes(bytes, fixes));
    }

    /// The name of a label as the items have it: `1f` and `1b` are the next
    /// and the last `1:`.
    fn label(&self, name: &str) -> Result<String> {
        let digits = name.len() - 1;
        if let Some(n) = name.get(..digits).and_then(|d| d.parse::<u32>().ok()) {
            let seen = self.numbered.get(&n).copied().unwrap_or(0);
            return match &name[digits..] {
                "f" => Ok(format!("{n}#{}", seen + 1)),
                "b" if seen > 0 => Ok(format!("{n}#{seen}")),
                "b" => Err(format!("no label {n}: before {name}")),
                _ => Err(format!("{name} is no number and no label")),
            };
        }
        Ok(name.to_string())
    }

    /// The next label `n:`, as the items have it.
    pub fn define_number(&mut self, n: u32) -> String {
        let k = self.numbered.entry(n).or_insert(0);
        *k += 1;
        format!("{n}#{k}")
    }

    /// Reads an expression: numbers, symbols, the operators of GNU as and
    /// parentheses.
    pub fn tree(&self, text: &str) -> Result<Tree> {
        let mut p = ExprParser { src: self, text: text.as_bytes(), pos: 0 };
        let e = p.sum(0)?;
        p.space();
        if p.pos != p.text.len() {
            return Err(format!("cannot read {:?}", text.trim()));
        }
        Ok(e)
    }

    /// Reads an expression that adds at most one symbol and takes away at
    /// most one.
    pub fn expr(&self, text: &str) -> Result<Expr> {
        self.linear(&self.tree(text)?)
    }

    /// The distance from `b` to `a`, when nothing whose size may change is
    /// between them.
    fn distance(&self, a: &str, b: &str) -> Option<i64> {
        let (a, b) = (self.place(a)?, self.place(b)?);
        (a.run == b.run).then_some(a.offset - b.offset)
    }

    /// Where a label read before is.
    fn place(&self, name: &str) -> Option<Place> {
        let names = self.names.as_ref()?;
        if name.starts_with(".#") { Some(names.here) } else { names.places.get(name).copied() }
    }

    /// The place an expression names: a label and a number.
    pub fn place_of(&self, e: &Expr) -> Option<Place> {
        let (Some(plus), None, None) = (&e.plus, &e.minus, e.how) else { return None };
        let place = self.place(plus)?;
        Some(Place { offset: place.offset + e.number, ..place })
    }

    /// The sum an expression comes to with what is known as it is read.
    pub fn linear(&self, tree: &Tree) -> Result<Expr> {
        Ok(match tree {
            Tree::Number(n) => Expr::number(*n),
            Tree::Symbol(name, how) => Expr { plus: Some(name.clone()), how: *how, ..Expr::default() },
            Tree::Unary('-', a) => combine("-", Expr::default(), self.linear(a)?)?,
            Tree::Unary(op, a) => match (self.linear(a)?.constant(), op) {
                (Some(n), '~') => Expr::number(!n),
                (Some(n), _) => Expr::number(i64::from(n == 0)),
                _ => return Err(format!("{op} of an address")),
            },
            Tree::Binary(op, a, b) => {
                let (mut a, mut b) = (self.linear(a)?, self.linear(b)?);
                // Two labels at a known distance are a number.
                if matches!(*op, "+" | "-") && a.how.is_none() && b.how.is_none() {
                    let (plus, minus) =
                        if *op == "+" { (&mut b.plus, &mut b.minus) } else { (&mut b.minus, &mut b.plus) };
                    for (x, y) in [(&mut a.plus, minus), (plus, &mut a.minus)] {
                        if let (Some(p), Some(m)) = (&x, &y)
                            && let Some(d) = self.distance(p, m)
                        {
                            a.number = a.number.wrapping_add(d);
                            (*x, *y) = (None, None);
                        }
                    }
                }
                combine(op, a, b)?
            }
        })
    }

    /// As [`Source::expr`], a number alone.
    pub fn number(&self, text: &str) -> Result<i64> {
        self.expr(text)?.constant().ok_or_else(|| format!("{:?} is not a number", text.trim()))
    }

    /// Whether a label of the text has this name so far, or is of the kind
    /// that no other module sees (`.L`, digits).
    pub fn is_local(name: &str) -> bool {
        name.starts_with(".L") || name.contains('#')
    }
}

struct ExprParser<'a> {
    src: &'a Source,
    text: &'a [u8],
    pos: usize,
}

impl ExprParser<'_> {
    fn space(&mut self) {
        while self.text.get(self.pos).is_some_and(|c| c.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.space();
        self.text.get(self.pos).copied()
    }

    /// The operator that comes next, with its precedence, as gas has them.
    fn operator(&mut self) -> Option<(&'static str, u8)> {
        self.peek()?;
        let rest = &self.text[self.pos..];
        const OPERATORS: [(&str, u8); 21] = [
            ("<<", 6),
            (">>", 6),
            ("||", 1),
            ("&&", 2),
            ("==", 3),
            ("!=", 3),
            ("<>", 3),
            ("<=", 3),
            (">=", 3),
            ("<", 3),
            (">", 3),
            ("*", 6),
            ("/", 6),
            ("%", 6),
            ("|", 5),
            ("&", 5),
            ("^", 5),
            ("!", 5),
            ("+", 4),
            ("-", 4),
            ("", 0),
        ];
        OPERATORS.into_iter().find(|(op, _)| rest.starts_with(op.as_bytes())).filter(|o| o.1 > 0)
    }

    fn sum(&mut self, level: u8) -> Result<Tree> {
        let mut a = self.unary()?;
        while let Some((op, prec)) = self.operator() {
            if prec <= level {
                break;
            }
            self.pos += op.len();
            let b = self.sum(prec)?;
            a = Tree::Binary(op, Box::new(a), Box::new(b));
        }
        Ok(a)
    }

    fn unary(&mut self) -> Result<Tree> {
        let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$' | b'@') || !c.is_ascii();
        match self.peek() {
            Some(c @ (b'-' | b'~' | b'!')) => {
                self.pos += 1;
                Ok(Tree::Unary(char::from(c), Box::new(self.unary()?)))
            }
            Some(b'+') => {
                self.pos += 1;
                self.unary()
            }
            Some(open @ (b'(' | b'[')) => {
                self.pos += 1;
                let e = self.sum(0)?;
                if self.peek() != Some(if open == b'(' { b')' } else { b']' }) {
                    return Err("a parenthesis is not closed".into());
                }
                self.pos += 1;
                Ok(e)
            }
            Some(b'\'') => {
                let mut c = self.text.get(self.pos + 1).copied().ok_or("a character is missing")?;
                self.pos += 2;
                if c == b'\\' {
                    let e = self.text.get(self.pos).copied().ok_or("a character is missing")?;
                    self.pos += 1;
                    c = match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'b' => 8,
                        b'f' => 12,
                        b'\\' | b'\'' | b'"' => e,
                        _ => return Err("an escaped character that is not known".into()),
                    };
                }
                if self.text.get(self.pos) == Some(&b'\'') {
                    self.pos += 1;
                }
                Ok(Tree::Number(c.into()))
            }
            Some(b'"') => {
                let rest = std::str::from_utf8(&self.text[self.pos..]).expect("cut at an ASCII byte");
                let (name, after) = rest.split_at(end_of_string(rest)?);
                let how = after.strip_prefix('@').map(|h| &h[..h.bytes().take_while(|&c| word(c)).count()]);
                self.pos += name.len() + how.map_or(0, |h| h.len() + 1);
                let (name, names) = (quoted_name(name)?, self.src.names.as_ref());
                let how = match how {
                    None => None,
                    Some(h) => match after_at(h).filter(|_| names.is_some()) {
                        None => return Err(format!("the relocation of {name}@{h} is not known")),
                        how => how,
                    },
                };
                match names.filter(|_| how.is_none()).and_then(|n| n.numbers.get(&name)) {
                    Some(n) => Ok(Tree::Number(*n)),
                    None => Ok(Tree::Symbol(name, how)),
                }
            }
            Some(c) if word(c) => {
                let from = self.pos;
                while self.text.get(self.pos).is_some_and(|&c| word(c)) {
                    self.pos += 1;
                }
                let w = std::str::from_utf8(&self.text[from..self.pos]).expect("cut at an ASCII byte");
                if c.is_ascii_digit()
                    && let Some(n) = number(w)
                {
                    return Ok(Tree::Number(n));
                }
                let names = self.src.names.as_ref();
                let (w, how) = match (w.split_once('@'), names) {
                    (None, _) => (w, None),
                    (Some((w, how)), Some(_)) if let Some(how) = after_at(how) => (w, Some(how)),
                    _ => return Err(format!("the relocation of {w} is not known")),
                };
                if w == "." || w == "$" {
                    let Some(names) = names.filter(|_| how.is_none() && w == ".") else {
                        return Err("the address of the instruction itself is not known here".into());
                    };
                    names.dot.set(true);
                    return Ok(Tree::Symbol(format!(".#{}", names.statement), None));
                }
                if let Some(n) = names.filter(|_| how.is_none()).and_then(|n| n.numbers.get(w)) {
                    return Ok(Tree::Number(*n));
                }
                Ok(Tree::Symbol(self.src.label(w)?, how))
            }
            _ => Err(format!("cannot read {:?}", String::from_utf8_lossy(self.text).trim())),
        }
    }
}

/// The name of [`AFTER_AT`] that is `how` in any case.
fn after_at(how: &str) -> Option<&'static str> {
    AFTER_AT.into_iter().find(|h| h.eq_ignore_ascii_case(how))
}

/// A number: decimal, `0x`, `0b`, octal after a `0`; up to 64 bits, signed
/// or not.
fn number(w: &str) -> Option<i64> {
    let lower = w.to_ascii_lowercase();
    // The suffixes of C, which macros leave: `U`, `L`, `UL`, `LL`, `ULL`.
    let lower = ["ull", "ll", "ul", "l", "u"].iter().find_map(|s| lower.strip_suffix(s)).unwrap_or(&lower);
    let (digits, radix) = if let Some(h) = lower.strip_prefix("0x") {
        (h, 16)
    } else if let Some(b) = lower.strip_prefix("0b").filter(|b| !b.is_empty()) {
        (b, 2)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (&lower[1..], 8)
    } else {
        (lower, 10)
    };
    u64::from_str_radix(digits, radix).ok().map(|n| n as i64)
}

/// What is said of an expression that no relocation gives.
const SEVERAL: &str = "an expression of several symbols";

fn combine(op: &str, a: Expr, b: Expr) -> Result<Expr> {
    let several = || Err(SEVERAL.to_string());
    match op {
        "+" | "-" => {
            let (plus, minus) = if op == "+" { (b.plus, b.minus) } else { (b.minus, b.plus) };
            let one = |x: Option<String>, y: Option<String>| match (x, y) {
                (Some(_), Some(_)) => several().map(|_| None),
                (x, y) => Ok(x.or(y)),
            };
            let number = if op == "+" { a.number.wrapping_add(b.number) } else { a.number.wrapping_sub(b.number) };
            // `x@GOT` is added alone.
            if a.how.is_some() && b.how.is_some() || op == "-" && b.how.is_some() {
                return several();
            }
            let how = a.how.or(b.how);
            let (plus, minus) = (one(a.plus, plus)?, one(a.minus, minus)?);
            if plus.is_some() && plus == minus && how.is_none() {
                return Ok(Expr::number(number));
            }
            Ok(Expr { number, plus, minus, how })
        }
        _ => {
            let (Some(x), Some(y)) = (a.constant(), b.constant()) else { return several() };
            Ok(Expr::number(compute(op, x, y)?))
        }
    }
}

/// The value of an operator between two numbers, as GNU as has it: what is
/// true is -1, but for `&&` and `||`, which give 1.
pub fn compute(op: &str, x: i64, y: i64) -> Result<i64> {
    let truth = |b: bool| -i64::from(b);
    Ok(match op {
        "+" => x.wrapping_add(y),
        "-" => x.wrapping_sub(y),
        "*" => x.wrapping_mul(y),
        "/" | "%" if y == 0 => return Err("a division by zero".into()),
        "/" => x.wrapping_div(y),
        "%" => x.wrapping_rem(y),
        "<<" if (0..64).contains(&y) => x << y,
        ">>" if (0..64).contains(&y) => ((x as u64) >> y) as i64,
        "<<" | ">>" => 0,
        "|" => x | y,
        "&" => x & y,
        "^" => x ^ y,
        "!" => x | !y,
        "==" => truth(x == y),
        "!=" | "<>" => truth(x != y),
        "<" => truth(x < y),
        ">" => truth(x > y),
        "<=" => truth(x <= y),
        ">=" => truth(x >= y),
        "&&" => i64::from(x != 0 && y != 0),
        _ => i64::from(x != 0 || y != 0),
    })
}

/// Cuts the operands of an instruction at the commas outside parentheses,
/// brackets, braces and strings.
pub fn split_operands(text: &str) -> Vec<&str> {
    let mut out = vec![];
    let (mut depth, mut from, mut quoted) = (0i32, 0, false);
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            // What an escape or a character is does not count.
            '\\' if quoted => {
                chars.next();
            }
            '\'' if !quoted => {
                if chars.next().is_some_and(|e| e.1 == '\\') {
                    chars.next();
                }
                // The quote after a character may be left out.
                chars.next_if(|e| e.1 == '\'');
            }
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(text[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    let last = text[from..].trim();
    if !last.is_empty() || !out.is_empty() {
        out.push(last);
    }
    out
}

/// A statement of a text, and the line it starts at.
#[derive(Clone, Debug, PartialEq)]
pub struct Statement {
    pub text: String,
    pub line: u32,
}

/// The statements of a text, comments left out: cut at the ends of lines
/// and at `;`. With `markers`, what a preprocessor says of the place of a
/// line (`# 12 "file"`) is a statement too.
pub fn statements(text: &str, syntax: &dyn Syntax, markers: bool) -> Result<Vec<Statement>> {
    let mut out = vec![];
    let mut now = Statement { text: String::new(), line: 1 };
    let mut rest = text;
    let mut line = 1;
    let (mut quoted, mut line_start) = (false, true);
    while let Some(c) = rest.chars().next() {
        if quoted {
            now.text.push(c);
            rest = &rest[c.len_utf8()..];
            line += u32::from(c == '\n');
            if c == '\\' {
                if let Some(e) = rest.chars().next() {
                    now.text.push(e);
                    rest = &rest[e.len_utf8()..];
                    line += u32::from(e == '\n');
                }
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        let empty = now.text.trim_start().is_empty();
        if empty {
            now.line = line;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            let end = after.find("*/").ok_or("a comment is not closed")?;
            now.text.push(' ');
            line += after[..end].matches('\n').count() as u32;
            rest = &after[end + 2..];
            continue;
        }
        if syntax.comment(rest, line_start && empty) {
            let end = rest.find('\n').unwrap_or(rest.len());
            if markers && line_start && empty && is_marker(&rest[..end]) {
                now.text = rest[..end].to_string();
            }
            rest = &rest[end..];
            continue;
        }
        rest = &rest[c.len_utf8()..];
        match c {
            '\n' | ';' => {
                out.push(std::mem::replace(&mut now, Statement { text: String::new(), line }));
                line_start = c == '\n';
                line += u32::from(line_start);
            }
            // A character, which may be a quote or a mark of a comment.
            '\'' => {
                now.text.push(c);
                let mut left = if rest.starts_with('\\') { 2 } else { 1 };
                while left > 0
                    && let Some(e) = rest.chars().next().filter(|e| *e != '\n')
                {
                    now.text.push(e);
                    rest = &rest[e.len_utf8()..];
                    left -= 1;
                }
                if let Some(after) = rest.strip_prefix('\'') {
                    now.text.push('\'');
                    rest = after;
                }
            }
            _ => {
                quoted = c == '"';
                now.text.push(c);
            }
        }
    }
    if quoted {
        return Err("a string is not closed".into());
    }
    out.push(now);
    out.retain_mut(|s| {
        if s.text.trim().len() != s.text.len() {
            s.text = s.text.trim().to_string();
        }
        !s.text.is_empty()
    });
    Ok(out)
}

/// `# 12 "file"`, what a preprocessor writes.
fn is_marker(line: &str) -> bool {
    let rest = line[1..].trim_start();
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    line.starts_with('#') && digits > 0 && rest[digits..].trim_start().starts_with('"')
}

/// Reads a text into its items.
pub fn read(text: &str, syntax: &mut dyn Syntax) -> Result<Source> {
    let mut src = Source::default();
    for Statement { text: statement, .. } in statements(text, syntax, false)? {
        let at = |e: String| format!("{statement:?}: {e}");
        let mut rest = &statement[..];
        while let Some((name, after)) = label_of(rest).map_err(at)? {
            let name = match name {
                LabelName::Number(n) => src.define_number(n),
                LabelName::Name(name) => name,
            };
            if src.items.iter().any(|i| matches!(i, Item::Label(l) if *l == name)) {
                return Err(at(format!("the label {name} is defined twice")));
            }
            src.items.push(Item::Label(name));
            rest = after.trim_start();
        }
        if rest.is_empty() {
            continue;
        }
        if rest.starts_with('.') {
            directive(rest, syntax, &mut src).map_err(at)?;
        } else {
            syntax.instruction(rest, &mut src).map_err(at)?;
        }
    }
    syntax.instruction("", &mut src).map_err(|e| format!("at the end: {e}"))?;
    Ok(src)
}

/// The name of a label: `1:`, that may be there several times, or any other.
pub enum LabelName {
    Number(u32),
    Name(String),
}

/// The label a statement begins with, and what follows its colon.
pub fn label_of(text: &str) -> Result<Option<(LabelName, &str)>> {
    let quoted = text.starts_with('"');
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$') || !c.is_ascii();
    let end = if quoted { end_of_string(text)? } else { text.find(|c| !part(c)).unwrap_or(0) };
    let (name, after) = text.split_at(end);
    let Some(after) = after.trim_start().strip_prefix(':').filter(|a| end > 0 && !a.starts_with(':')) else {
        return Ok(None);
    };
    let name = match name.parse::<u32>() {
        Ok(n) => LabelName::Number(n),
        Err(_) if quoted => LabelName::Name(quoted_name(name)?),
        Err(_) => LabelName::Name(name.to_string()),
    };
    Ok(Some((name, after)))
}

/// Where the string a text starts with ends.
pub fn end_of_string(text: &str) -> Result<usize> {
    let mut chars = text.char_indices();
    if chars.next().map(|c| c.1) != Some('"') {
        return Err("a string is missing".into());
    }
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => return Ok(at + 1),
            _ => {}
        }
    }
    Err("a string is not closed".into())
}

/// The name of a symbol written in quotes, of any characters. `#` is for the
/// labels that have no name of their own.
pub fn quoted_name(text: &str) -> Result<String> {
    let name = String::from_utf8(string(text)?).map_err(|_| "a name that is not text")?;
    if name.is_empty() || name == "." || name.contains(['#', '\0']) {
        return Err(format!("the name {text} is not supported for a symbol"));
    }
    Ok(name)
}

/// The bytes of each number of a directive of data.
pub fn data_size(word: &str, syntax: &dyn Syntax) -> Option<u8> {
    Some(match word {
        ".byte" => 1,
        ".short" | ".hword" | ".2byte" | ".value" => 2,
        ".half" if syntax.word() == 4 => 2,
        ".word" => syntax.word(),
        ".long" | ".int" | ".4byte" => 4,
        ".inst" if syntax.has_inst() => 4,
        ".quad" | ".8byte" | ".xword" | ".dword" => 8,
        _ => return None,
    })
}

fn directive(text: &str, syntax: &mut dyn Syntax, src: &mut Source) -> Result<()> {
    let (word, args) = text.split_at(text.find(|c: char| c.is_whitespace() || c == '(').unwrap_or(text.len()));
    let args = args.trim_start();
    let operands = split_operands(args);
    if let Some(size) = data_size(word, syntax) {
        return data(&operands, size, src);
    }
    match word {
        ".p2align" | ".balign" | ".align" => {
            let n = operands.first().map_or(Ok(0), |n| src.number(n))?;
            let power = word == ".p2align" || word == ".align" && syntax.align_is_power();
            let to = if power && (0..=16).contains(&n) {
                1 << n
            } else if power {
                0
            } else {
                n.max(1)
            };
            if !(1..=65536).contains(&to) || !u32::is_power_of_two(to as u32) {
                return Err("an alignment that is not a power of two up to 65536".into());
            }
            let fill = match operands.get(1).filter(|o| !o.is_empty()) {
                Some(f) => Some(vec![src.number(f)? as u8]),
                None => None,
            };
            let max = operands.get(2).map_or(Ok(i64::from(u32::MAX)), |m| src.number(m))?;
            let max = u32::try_from(max).map_err(|_| "a bad number of bytes")?;
            src.items.push(Item::Align { to: to as u32, fill, max, apart: false });
            Ok(())
        }
        ".ascii" | ".asciz" | ".string" => {
            for o in &operands {
                let mut bytes = string(o)?;
                if word != ".ascii" {
                    bytes.push(0);
                }
                ryvex_codegen::listing::string(&bytes);
                src.bytes(bytes, vec![]);
            }
            Ok(())
        }
        ".skip" | ".space" | ".zero" => {
            let n = operands.first().map_or(Ok(0), |n| src.number(n))?;
            let fill = operands.get(1).map_or(Ok(0), |n| src.number(n))?;
            if !(0..=1 << 20).contains(&n) {
                return Err("too many bytes".into());
            }
            src.bytes(vec![fill as u8; n as usize], vec![]);
            Ok(())
        }
        ".globl" | ".global" => {
            src.global.extend(operands.iter().map(|o| o.to_string()));
            Ok(())
        }
        // They say something to a debugger or to the linker of a function
        // that is one all the same.
        ".text" if args.is_empty() => Ok(()),
        _ if syntax.directive_inside(word, args, src)? => Ok(()),
        _ => Err(format!("the directive {word} is not supported in inline assembly")),
    }
}

/// Numbers of `size` bytes, one after the other.
pub fn data(operands: &[&str], size: u8, src: &mut Source) -> Result<()> {
    if operands.is_empty() {
        return Err("a value is missing".into());
    }
    for o in operands {
        let value = match src.expr(o) {
            // More than a relocation says: a number once the file is read.
            Err(e) if e == SEVERAL && src.names.is_some() => {
                let value = src.tree(o)?;
                src.items.push(Item::Number { value, size });
                continue;
            }
            value => value?,
        };
        let mut bytes = vec![0; size as usize];
        let mut fixes = vec![];
        match value.constant() {
            Some(n) => {
                if !fits(n, size) {
                    return Err(format!("{o} does not fit {size} bytes"));
                }
                bytes.copy_from_slice(&n.to_le_bytes()[..size as usize]);
            }
            None => fixes.push(Fix { at: 0, kind: FixKind::Abs(size), value }),
        }
        src.bytes(bytes, fixes);
    }
    Ok(())
}

/// Whether a number is one of `size` bytes, with a sign or not.
pub fn fits(n: i64, size: u8) -> bool {
    size >= 8 || n >> (8 * size) == 0 || n >> (8 * size - 1) == -1
}

/// The bytes of a string of a directive.
pub fn string(text: &str) -> Result<Vec<u8>> {
    let inner = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).ok_or("a string is missing")?;
    let mut out = vec![];
    let mut bytes = inner.bytes().peekable();
    while let Some(c) = bytes.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        match bytes.next() {
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'r') => out.push(b'\r'),
            Some(b'b') => out.push(8),
            Some(b'f') => out.push(12),
            Some(b'x' | b'X') => {
                let mut n = None;
                while let Some(d) = bytes.peek().and_then(|d| char::from(*d).to_digit(16)) {
                    bytes.next();
                    n = Some(n.unwrap_or(0) * 16 % 256 + d);
                }
                out.push(n.ok_or("\\x without a digit")? as u8);
            }
            Some(c @ (b'\\' | b'"')) => out.push(c),
            Some(c @ b'0'..=b'7') => {
                let mut n = u32::from(c - b'0');
                for _ in 0..2 {
                    if let Some(d) = bytes.next_if(|d| (b'0'..=b'7').contains(d)) {
                        n = n * 8 + u32::from(d - b'0');
                    }
                }
                out.push(n as u8);
            }
            _ => return Err("an escape of a string is not known".into()),
        }
    }
    Ok(out)
}

/// Lays out the items from `base`, the offset of the code in its function,
/// and resolves what names a label.
pub fn layout(src: &Source, base: u32, syntax: &dyn Syntax) -> Result<Code> {
    let jumps = src.items.iter().filter(|i| matches!(i, Item::Jump { .. } | Item::Branch { .. })).count();
    // The form each jump has so far: of x86, 0 short and 1 long.
    let mut chosen = vec![0; jumps];
    loop {
        // The place of each item, with the jumps as long as they are so far.
        let (mut at, mut j) = (base, 0);
        let mut places = Vec::with_capacity(src.items.len());
        let mut labels: HashMap<&str, u32> = HashMap::new();
        for item in &src.items {
            places.push(at);
            match item {
                Item::Bytes(b, _) => at += b.len() as u32,
                Item::Jump { short, long, half, .. } => {
                    at += if chosen[j] > 0 { long.len() + if *half { 2 } else { 4 } } else { short.len() + 1 } as u32;
                    j += 1;
                }
                Item::Branch { forms, .. } => {
                    at += forms[chosen[j]].bytes.len() as u32;
                    j += 1;
                }
                Item::Label(name) => {
                    labels.insert(name, at);
                }
                Item::Align { to, max, .. } => {
                    let pad = at.next_multiple_of(*to) - at;
                    at += if pad > *max { 0 } else { pad };
                }
                Item::Space { .. } | Item::Org { .. } | Item::Leb { .. } | Item::Number { .. } => {
                    unreachable!("of a file alone")
                }
            }
        }
        // A jump that does not reach is made long, and all is laid out
        // again.
        let (mut j, mut grown) = (0, false);
        for (item, &place) in src.items.iter().zip(&places) {
            let (Item::Jump { to, .. } | Item::Branch { to, .. }) = item else { continue };
            let label = to.plus.as_deref().filter(|_| to.minus.is_none()).and_then(|l| labels.get(l));
            let label = label.map(|&l| i64::from(l) + to.number);
            let (reaches, last) = match item {
                Item::Branch { forms, .. } => {
                    (label.is_some_and(|l| forms[chosen[j]].reaches(place.into(), l)), forms.len() - 1)
                }
                Item::Jump { short, .. } => {
                    let end = i64::from(place) + short.len() as i64 + 1;
                    (label.is_some_and(|l| i8::try_from(l - end).is_ok()), 1)
                }
                _ => unreachable!("only jumps"),
            };
            if chosen[j] < last && !reaches {
                chosen[j] += 1;
                grown = true;
            }
            j += 1;
        }
        if !grown {
            return finish(src, base, syntax, &places, &labels, &chosen);
        }
    }
}

fn finish(
    src: &Source,
    base: u32,
    syntax: &dyn Syntax,
    places: &[u32],
    labels: &HashMap<&str, u32>,
    chosen: &[usize],
) -> Result<Code> {
    let aligned = src.items.iter().map(|i| if let Item::Align { to, .. } = i { *to } else { 1 });
    let mut code = Code { align: aligned.max().unwrap_or(1), ..Code::default() };
    let mut j = 0;
    // The place each `auipc` of RISC-V counts from, for the instruction that
    // takes the rest of the distance.
    let mut uppers: HashMap<u32, &Expr> = HashMap::new();
    for (item, &place) in src.items.iter().zip(places) {
        if let Item::Bytes(_, fixes) = item
            && let [Fix { at: 0, kind: FixKind::Riscv(Field::High, _), value }] = &fixes[..]
        {
            uppers.insert(place, value);
        }
    }
    for (item, &place) in src.items.iter().zip(places) {
        // What an alignment left before the item.
        debug_assert_eq!(code.bytes.len() as u32 + base, place);
        match item {
            Item::Bytes(bytes, fixes) => {
                let from = code.bytes.len();
                code.bytes.extend_from_slice(bytes);
                for fix in fixes {
                    if let FixKind::Riscv(field, _) = fix.kind {
                        resolve_riscv(&mut code, from + fix.at, field, &fix.value, base, labels, &uppers)?;
                    } else {
                        resolve(&mut code, from + fix.at, fix, base, labels)?;
                    }
                }
            }
            Item::Jump { short, long, half, to } => {
                let (bytes, kind, size) = if chosen[j] > 0 && *half {
                    (long, FixKind::Rel16, 2)
                } else if chosen[j] > 0 {
                    (long, FixKind::Rel32 { after: 0, call: true }, 4)
                } else {
                    (short, FixKind::Rel8, 1)
                };
                code.bytes.extend_from_slice(bytes);
                let at = code.bytes.len();
                code.bytes.extend(std::iter::repeat_n(0, size));
                resolve(&mut code, at, &Fix { at: 0, kind, value: to.clone() }, base, labels)?;
                j += 1;
            }
            Item::Branch { forms, to } => {
                let form = &forms[chosen[j]];
                let at = code.bytes.len() + form.at;
                code.bytes.extend_from_slice(&form.bytes);
                resolve_riscv(&mut code, at, form.field, to, base, labels, &uppers)?;
                j += 1;
            }
            Item::Label(name) => {
                if !Source::is_local(name) {
                    code.labels.push((name.clone(), place - base));
                }
            }
            Item::Align { to, fill, max, .. } => {
                let pad = place.next_multiple_of(*to) - place;
                if pad <= *max {
                    match fill {
                        Some(x) => code.bytes.extend(x.iter().cycle().take(pad as usize)),
                        None => code.bytes.extend(syntax.nops(pad as usize)),
                    }
                }
            }
            Item::Space { .. } | Item::Org { .. } | Item::Leb { .. } | Item::Number { .. } => {
                unreachable!("of a file alone")
            }
        }
    }
    Ok(code)
}

/// Writes a field of an instruction of RISC-V, or its relocation.
fn resolve_riscv(
    code: &mut Code,
    at: usize,
    field: Field,
    value: &Expr,
    base: u32,
    labels: &HashMap<&str, u32>,
    uppers: &HashMap<u32, &Expr>,
) -> Result<()> {
    let here = base + at as u32;
    let (name, how) = (value.plus.as_deref(), value.how);
    let label = name.and_then(|n| labels.get(n)).copied();
    let unknown = |name: &str| {
        let how = how.map_or("the address".into(), |h| format!("%{h}"));
        Err(format!("{how} of {name} cannot be written there"))
    };
    let mut write =
        |value: i64| -> Result<()> { write_known(&mut code.bytes, at, FixKind::Riscv(field, false), value, 0) };
    let distance = |l: u32, from: u32| i64::from(l) + value.number - i64::from(from);
    match (how, name, label) {
        // A number alone.
        (Some("hi" | "lo"), None, _) => return write(value.number),
        (_, None, _) => return Err("the address of a symbol is wanted".into()),
        (Some("pcrel_hi") | None, _, Some(l)) => return write(distance(l, here)),
        // The rest of the distance that an `auipc` of this text has.
        (Some("pcrel_lo"), Some(_), Some(l)) => {
            let upper = uppers.get(&l).copied().ok_or("%pcrel_lo is not of the label of an auipc")?;
            let to = upper.plus.as_deref().unwrap_or_default();
            if let Some(&target) = labels.get(to).filter(|_| upper.how == Some("pcrel_hi")) {
                return write(i64::from(target) + upper.number - i64::from(l));
            }
            let kind = if field == Field::Low { RelocKind::RvPcrelLo12I } else { RelocKind::RvPcrelLo12S };
            // The relocation is to the `auipc`, that its addend tells.
            code.relocs.push(CodeReloc { offset: at as u32, kind, symbol: to.into(), addend: i64::from(l - base) });
            return Ok(());
        }
        (_, Some(name), Some(_)) => return unknown(name),
        (_, Some(_), None) => {}
    }
    let name = name.expect("just seen");
    let kind = match (field, how) {
        (Field::Call, None) => RelocKind::RvCall,
        (Field::Jump, None) => RelocKind::RvJal,
        (Field::High, Some("pcrel_hi")) => RelocKind::RvPcrelHi20,
        (Field::High, Some("got_pcrel_hi")) => RelocKind::RvGotHi20,
        (Field::High, Some("hi")) => RelocKind::RvHi20,
        (Field::Low, Some("lo")) => RelocKind::RvLo12I,
        (Field::LowStore, Some("lo")) => RelocKind::RvLo12S,
        (Field::High, Some("tprel_hi")) => RelocKind::RvTprelHi20,
        (Field::Low, Some("tprel_lo")) => RelocKind::RvTprelLo12I,
        (Field::High, Some("tls_ie_pcrel_hi")) => RelocKind::RvTlsGotHi20,
        (Field::High, Some("tls_gd_pcrel_hi")) => RelocKind::RvTlsGdHi20,
        // A mark that only a linker that changes the code reads.
        (Field::Mark, Some("tprel_add")) => return Ok(()),
        _ => return unknown(name),
    };
    code.relocs.push(CodeReloc { offset: at as u32, kind, symbol: name.into(), addend: value.number });
    Ok(())
}

/// Writes the value of a fix, or the relocation of the symbol it names.
fn resolve(code: &mut Code, at: usize, fix: &Fix, base: u32, labels: &HashMap<&str, u32>) -> Result<()> {
    let place = |name: &Option<String>| match name {
        None => Ok(None),
        Some(n) => match labels.get(n.as_str()) {
            Some(&l) => Ok(Some(i64::from(l))),
            None => Err(String::new()),
        },
    };
    let here = i64::from(base) + at as i64;
    let relative = !matches!(fix.kind, FixKind::Abs(_) | FixKind::AddLo12 | FixKind::AdrPage);
    let known = match (place(&fix.value.plus), place(&fix.value.minus)) {
        (Err(e), _) | (_, Err(e)) if !e.is_empty() => return Err(e),
        // A distance from this place, or between two labels.
        (Ok(Some(p)), Ok(None)) if relative => Some(p + fix.value.number),
        (Ok(Some(p)), Ok(Some(m))) if !relative => Some(p - m + fix.value.number),
        (Ok(None), Ok(None)) if matches!(fix.kind, FixKind::Abs(_)) => Some(fix.value.number),
        _ => None,
    };
    if let Some(value) = known {
        return write_known(&mut code.bytes, at, fix.kind, value, here);
    }
    // A symbol of the module or of another.
    let (Some(symbol), None) = (&fix.value.plus, &fix.value.minus) else {
        return Err("the distance between two symbols is not known here".into());
    };
    if labels.contains_key(symbol.as_str()) {
        return Err(format!("the address of the label {symbol} is not known here"));
    }
    let (kind, addend) = match fix.kind {
        FixKind::Abs(8) => (RelocKind::Abs64, 0),
        FixKind::Abs(4) => (RelocKind::Abs32, 0),
        FixKind::Rel32 { call: true, .. } => (RelocKind::Call32, -4),
        FixKind::Rel32 { after, .. } => (RelocKind::PcRel32, -4 - i64::from(after)),
        FixKind::Branch26 { .. } => (RelocKind::A64Call26, 0),
        FixKind::AdrPage => (RelocKind::A64AdrPage21, 0),
        FixKind::AddLo12 => (RelocKind::A64AddLo12, 0),
        _ => return Err(format!("the address of {symbol} cannot be written there")),
    };
    code.relocs.push(CodeReloc {
        offset: at as u32,
        kind,
        symbol: symbol.clone(),
        addend: fix.value.number.wrapping_add(addend),
    });
    Ok(())
}

/// Writes at `at` of `bytes`, whose address is `here`, a value that is
/// known: an address of the same section where the kind is a distance, a
/// number elsewhere.
pub fn write_known(bytes: &mut [u8], at: usize, kind: FixKind, value: i64, here: i64) -> Result<()> {
    const FAR: &str = "a label too far away";
    // A distance in words, in `bits` bits.
    let words = |bits: u32| -> Result<u32> {
        let (distance, w) = (value - here, (value - here) >> 2);
        if distance & 3 != 0 || w < -(1 << (bits - 1)) || w >= 1 << (bits - 1) {
            return Err(FAR.into());
        }
        Ok(w as u32 & ((1 << bits) - 1))
    };
    // The bits to add to the instruction.
    let added = match kind {
        FixKind::Abs(n) => {
            let n = n as usize;
            if n < 8 && (value >> (8 * n) != 0 && value >> (8 * n - 1) != -1) {
                return Err(format!("a value that does not fit {n} bytes"));
            }
            bytes[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
            return Ok(());
        }
        FixKind::Signed32 => {
            let n = i32::try_from(value).map_err(|_| "a value that does not fit 4 bytes with a sign")?;
            bytes[at..at + 4].copy_from_slice(&n.to_le_bytes());
            return Ok(());
        }
        FixKind::Rel32 { after, .. } => {
            let d = i32::try_from(value - (here + 4 + i64::from(after))).map_err(|_| FAR)?;
            bytes[at..at + 4].copy_from_slice(&d.to_le_bytes());
            return Ok(());
        }
        FixKind::Rel16 => {
            let d = i16::try_from(value - (here + 2)).map_err(|_| FAR)?;
            bytes[at..at + 2].copy_from_slice(&d.to_le_bytes());
            return Ok(());
        }
        FixKind::Rel8 => {
            bytes[at] = i8::try_from(value - (here + 1)).map_err(|_| FAR)? as u8;
            return Ok(());
        }
        FixKind::Branch26 { .. } => words(26)?,
        FixKind::Branch19 | FixKind::Literal => words(19)? << 5,
        FixKind::Branch14 => words(14)? << 5,
        FixKind::Adr => {
            let d = value - here;
            if !(-(1 << 20)..1 << 20).contains(&d) {
                return Err(FAR.into());
            }
            (d as u32 & 3) << 29 | (d as u32 >> 2 & 0x7ffff) << 5
        }
        FixKind::AddLo12 if (0..1 << 12).contains(&value) => (value as u32) << 10,
        FixKind::Move16 if (0..1 << 16).contains(&value) => (value as u32) << 5,
        FixKind::AddLo12 | FixKind::Move16 => return Err("a number that does not fit the instruction".into()),
        FixKind::LoadLo12(_) | FixKind::AdrPage => {
            return Err("the page of a label is not known here".into());
        }
        FixKind::Step(_) => return Err("a distance the linker knows is not known here".into()),
        // The caller has counted the distance.
        FixKind::Riscv(field, _) => {
            let bits = field.bits(value - here)?;
            for (b, a) in bytes[at..].iter_mut().zip(bits.to_le_bytes()).take(field.size()) {
                *b |= a;
            }
            return Ok(());
        }
    };
    for (b, a) in bytes[at..at + 4].iter_mut().zip(added.to_le_bytes()) {
        *b |= a;
    }
    Ok(())
}
