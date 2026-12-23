//! What the assemblers of every architecture share: the statements of a
//! text, its labels and its expressions, the directives of data, and the
//! layout of the code once the size of each instruction is known.

use crate::Code;
use ryvex_codegen::{CodeReloc, RelocKind};
use std::collections::HashMap;

/// An error, with the statement it is about.
pub type Result<T> = std::result::Result<T, String>;

/// A sum: a number, plus the address of a symbol, minus that of another.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Expr {
    pub number: i64,
    pub plus: Option<String>,
    pub minus: Option<String>,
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
    /// AArch64: the distance in words, in 26 bits at bit 0 (`b`, `bl`).
    Branch26,
    /// In 19 bits at bit 5 (`b.eq`, `cbz`, `ldr` of a literal).
    Branch19,
    /// In 14 bits at bit 5 (`tbz`).
    Branch14,
    /// AArch64 `adr`: the distance in bytes.
    Adr,
    /// AArch64 `adrp`: the distance in pages.
    AdrPage,
    /// AArch64 `add`: the low 12 bits of an address.
    AddLo12,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fix {
    /// From the start of the bytes of its item.
    pub at: usize,
    pub kind: FixKind,
    pub value: Expr,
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
        to: Expr,
    },
    Label(String),
    /// Bytes up to a multiple of `to`, unless they are more than `max`.
    Align {
        to: u32,
        fill: Option<u8>,
        max: u32,
    },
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
    /// The bytes of `.word`.
    fn word(&self) -> u8;
    /// Whether `.align n` counts in powers of two.
    fn align_is_power(&self) -> bool;
}

/// The text being read.
#[derive(Default)]
pub struct Source {
    pub items: Vec<Item>,
    /// How many times each label of digits was defined.
    numbered: HashMap<u32, u32>,
    /// The symbols the text makes visible to other modules.
    pub global: Vec<String>,
}

impl Source {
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

    /// Reads an expression: numbers, symbols, `+ - * / % << >> & | ^ ~` and
    /// parentheses, of which at most one symbol is added and one taken
    /// away.
    pub fn expr(&self, text: &str) -> Result<Expr> {
        let mut p = ExprParser { src: self, text: text.as_bytes(), pos: 0 };
        let e = p.sum(0)?;
        p.space();
        if p.pos != p.text.len() {
            return Err(format!("cannot read {:?}", text.trim()));
        }
        Ok(e)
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
        [("<<", 3), (">>", 3), ("*", 3), ("/", 3), ("%", 3), ("|", 2), ("&", 2), ("^", 2), ("+", 1), ("-", 1)]
            .into_iter()
            .find(|(op, _)| rest.starts_with(op.as_bytes()))
    }

    fn sum(&mut self, level: u8) -> Result<Expr> {
        let mut a = self.unary()?;
        while let Some((op, prec)) = self.operator() {
            if prec <= level {
                break;
            }
            self.pos += op.len();
            let b = self.sum(prec)?;
            a = combine(op, a, b)?;
        }
        Ok(a)
    }

    fn unary(&mut self) -> Result<Expr> {
        let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$' | b'@');
        match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                let e = self.unary()?;
                combine("-", Expr::default(), e)
            }
            Some(b'+') => {
                self.pos += 1;
                self.unary()
            }
            Some(b'~') => {
                self.pos += 1;
                let e = self.unary()?;
                e.constant().map(|n| Expr::number(!n)).ok_or_else(|| "~ of an address".into())
            }
            Some(b'(') => {
                self.pos += 1;
                let e = self.sum(0)?;
                if self.peek() != Some(b')') {
                    return Err("a parenthesis is not closed".into());
                }
                self.pos += 1;
                Ok(e)
            }
            Some(b'\'') => {
                let c = self.text.get(self.pos + 1).copied().ok_or("a character is missing")?;
                self.pos += 2;
                if self.text.get(self.pos) == Some(&b'\'') {
                    self.pos += 1;
                }
                if c == b'\\' { Err("an escaped character".into()) } else { Ok(Expr::number(c as i64)) }
            }
            Some(c) if word(c) => {
                let from = self.pos;
                while self.text.get(self.pos).is_some_and(|&c| word(c)) {
                    self.pos += 1;
                }
                let w = std::str::from_utf8(&self.text[from..self.pos]).expect("ASCII");
                if c.is_ascii_digit()
                    && let Some(n) = number(w)
                {
                    return Ok(Expr::number(n));
                }
                if w.contains('@') {
                    return Err(format!("the relocation of {w} is not known"));
                }
                if w == "." || w == "$" {
                    return Err("the address of the instruction itself is not known here".into());
                }
                Ok(Expr { plus: Some(self.src.label(w)?), ..Expr::default() })
            }
            _ => Err(format!("cannot read {:?}", String::from_utf8_lossy(self.text).trim())),
        }
    }
}

/// A number: decimal, `0x`, `0b`, octal after a `0`; up to 64 bits, signed
/// or not.
fn number(w: &str) -> Option<i64> {
    let lower = w.to_ascii_lowercase();
    // The suffixes of C, which macros leave.
    let (digits, radix) = if let Some(h) = lower.strip_prefix("0x") {
        (h, 16)
    } else if let Some(b) = lower.strip_prefix("0b").filter(|b| !b.is_empty()) {
        (b, 2)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (&lower[1..], 8)
    } else {
        (&lower[..], 10)
    };
    u64::from_str_radix(digits, radix).ok().map(|n| n as i64)
}

fn combine(op: &str, a: Expr, b: Expr) -> Result<Expr> {
    let several = || Err("an expression of several symbols".to_string());
    match op {
        "+" | "-" => {
            let (plus, minus) = if op == "+" { (b.plus, b.minus) } else { (b.minus, b.plus) };
            let one = |x: Option<String>, y: Option<String>| match (x, y) {
                (Some(_), Some(_)) => several().map(|_| None),
                (x, y) => Ok(x.or(y)),
            };
            let number = if op == "+" { a.number.wrapping_add(b.number) } else { a.number.wrapping_sub(b.number) };
            let (plus, minus) = (one(a.plus, plus)?, one(a.minus, minus)?);
            if plus.is_some() && plus == minus {
                return Ok(Expr::number(number));
            }
            Ok(Expr { number, plus, minus })
        }
        _ => {
            let (Some(x), Some(y)) = (a.constant(), b.constant()) else { return several() };
            let n = match op {
                "*" => x.wrapping_mul(y),
                "/" | "%" if y == 0 => return Err("a division by zero".into()),
                "/" => x.wrapping_div(y),
                "%" => x.wrapping_rem(y),
                "<<" if (0..64).contains(&y) => x << y,
                ">>" if (0..64).contains(&y) => ((x as u64) >> y) as i64,
                "<<" | ">>" => 0,
                "|" => x | y,
                "&" => x & y,
                _ => x ^ y,
            };
            Ok(Expr::number(n))
        }
    }
}

/// Cuts the operands of an instruction at the commas outside parentheses,
/// brackets, braces and strings.
pub fn split_operands(text: &str) -> Vec<&str> {
    let mut out = vec![];
    let (mut depth, mut from, mut quoted) = (0i32, 0, false);
    for (i, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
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

/// The statements of a text, comments left out: cut at the ends of lines
/// and at `;`.
fn statements(text: &str, syntax: &dyn Syntax) -> Result<Vec<String>> {
    let mut out = vec![];
    let mut now = String::new();
    let mut rest = text;
    let (mut quoted, mut line_start) = (false, true);
    while let Some(c) = rest.chars().next() {
        if quoted {
            now.push(c);
            rest = &rest[c.len_utf8()..];
            if c == '\\' {
                if let Some(e) = rest.chars().next() {
                    now.push(e);
                    rest = &rest[e.len_utf8()..];
                }
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            let end = after.find("*/").ok_or("a comment is not closed")?;
            now.push(' ');
            rest = &after[end + 2..];
            continue;
        }
        if syntax.comment(rest, line_start && now.trim().is_empty()) {
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
            continue;
        }
        rest = &rest[c.len_utf8()..];
        match c {
            '\n' | ';' => {
                out.push(std::mem::take(&mut now));
                line_start = c == '\n';
            }
            _ => {
                quoted = c == '"';
                now.push(c);
            }
        }
    }
    if quoted {
        return Err("a string is not closed".into());
    }
    out.push(now);
    Ok(out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
}

/// Reads a text into its items.
pub fn read(text: &str, syntax: &mut dyn Syntax) -> Result<Source> {
    let mut src = Source::default();
    for statement in statements(text, syntax)? {
        let at = |e: String| format!("{statement:?}: {e}");
        let mut rest = &statement[..];
        while let Some((name, after)) = label_of(rest) {
            let name = match name.parse::<u32>() {
                Ok(n) => {
                    let k = src.numbered.entry(n).or_insert(0);
                    *k += 1;
                    format!("{n}#{k}")
                }
                Err(_) => name.to_string(),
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

/// The label a statement begins with, and what follows its colon.
fn label_of(text: &str) -> Option<(&str, &str)> {
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')))?;
    let after = text[end..].trim_start().strip_prefix(':')?;
    (end > 0 && !after.starts_with(':')).then_some((&text[..end], after))
}

fn directive(text: &str, syntax: &dyn Syntax, src: &mut Source) -> Result<()> {
    let (word, args) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let operands = split_operands(args);
    let size = match word {
        ".byte" => 1,
        ".short" | ".hword" | ".2byte" | ".value" => 2,
        ".word" => syntax.word(),
        ".long" | ".int" | ".4byte" | ".inst" => 4,
        ".quad" | ".8byte" | ".xword" | ".dword" => 8,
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
                Some(f) => Some(src.number(f)? as u8),
                None => None,
            };
            let max = operands.get(2).map_or(Ok(i64::from(u32::MAX)), |m| src.number(m))?;
            let max = u32::try_from(max).map_err(|_| "a bad number of bytes")?;
            src.items.push(Item::Align { to: to as u32, fill, max });
            return Ok(());
        }
        ".ascii" | ".asciz" | ".string" => {
            for o in &operands {
                let mut bytes = string(o)?;
                if word != ".ascii" {
                    bytes.push(0);
                }
                src.bytes(bytes, vec![]);
            }
            return Ok(());
        }
        ".skip" | ".space" | ".zero" => {
            let n = operands.first().map_or(Ok(0), |n| src.number(n))?;
            let fill = operands.get(1).map_or(Ok(0), |n| src.number(n))?;
            if !(0..=1 << 20).contains(&n) {
                return Err("too many bytes".into());
            }
            src.bytes(vec![fill as u8; n as usize], vec![]);
            return Ok(());
        }
        ".globl" | ".global" => {
            src.global.extend(operands.iter().map(|o| o.to_string()));
            return Ok(());
        }
        // They say something to a debugger or to the linker of a function
        // that is one all the same.
        ".text" if args.is_empty() => return Ok(()),
        _ => return Err(format!("the directive {word} is not supported in inline assembly")),
    };
    if operands.is_empty() {
        return Err("a value is missing".into());
    }
    for o in operands {
        let value = src.expr(o)?;
        let mut bytes = vec![0; size as usize];
        let mut fixes = vec![];
        match value.constant() {
            Some(n) => {
                if size < 8 && (n >> (8 * size) != 0 && n >> (8 * size - 1) != -1) {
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

/// The bytes of a string of a directive.
fn string(text: &str) -> Result<Vec<u8>> {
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
    let jumps = src.items.iter().filter(|i| matches!(i, Item::Jump { .. })).count();
    let mut long = vec![false; jumps];
    loop {
        // The place of each item, with the jumps as long as they are so far.
        let (mut at, mut j) = (base, 0);
        let mut places = Vec::with_capacity(src.items.len());
        let mut labels: HashMap<&str, u32> = HashMap::new();
        for item in &src.items {
            places.push(at);
            match item {
                Item::Bytes(b, _) => at += b.len() as u32,
                Item::Jump { short, long: l, .. } => {
                    at += if long[j] { l.len() + 4 } else { short.len() + 1 } as u32;
                    j += 1;
                }
                Item::Label(name) => {
                    labels.insert(name, at);
                }
                Item::Align { to, max, .. } => {
                    let pad = at.next_multiple_of(*to) - at;
                    at += if pad > *max { 0 } else { pad };
                }
            }
        }
        // A jump that does not reach is made long, and all is laid out
        // again.
        let (mut j, mut grown) = (0, false);
        for (item, &place) in src.items.iter().zip(&places) {
            let Item::Jump { short, to, .. } = item else { continue };
            let to_local = to.plus.as_deref().filter(|_| to.minus.is_none()).and_then(|l| labels.get(l));
            let reaches = to_local.is_some_and(|&l| {
                let end = i64::from(place) + short.len() as i64 + 1;
                i8::try_from(i64::from(l) + to.number - end).is_ok()
            });
            if !long[j] && !reaches {
                long[j] = true;
                grown = true;
            }
            j += 1;
        }
        if !grown {
            return finish(src, base, syntax, &places, &labels, &long);
        }
    }
}

fn finish(
    src: &Source,
    base: u32,
    syntax: &dyn Syntax,
    places: &[u32],
    labels: &HashMap<&str, u32>,
    long: &[bool],
) -> Result<Code> {
    let mut code = Code { bytes: vec![], relocs: vec![], labels: vec![] };
    let mut j = 0;
    for (item, &place) in src.items.iter().zip(places) {
        // What an alignment left before the item.
        debug_assert_eq!(code.bytes.len() as u32 + base, place);
        match item {
            Item::Bytes(bytes, fixes) => {
                let from = code.bytes.len();
                code.bytes.extend_from_slice(bytes);
                for fix in fixes {
                    resolve(&mut code, from + fix.at, fix, base, labels)?;
                }
            }
            Item::Jump { short, long: l, to } => {
                let (bytes, kind, size) =
                    if long[j] { (l, FixKind::Rel32 { after: 0, call: true }, 4) } else { (short, FixKind::Rel8, 1) };
                code.bytes.extend_from_slice(bytes);
                let at = code.bytes.len();
                code.bytes.extend(std::iter::repeat_n(0, size));
                resolve(&mut code, at, &Fix { at: 0, kind, value: to.clone() }, base, labels)?;
                j += 1;
            }
            Item::Label(name) => {
                if !Source::is_local(name) {
                    code.labels.push((name.clone(), place - base));
                }
            }
            Item::Align { to, fill, max } => {
                let pad = place.next_multiple_of(*to) - place;
                if pad <= *max {
                    match fill {
                        Some(x) => code.bytes.extend(std::iter::repeat_n(*x, pad as usize)),
                        None => code.bytes.extend(syntax.nops(pad as usize)),
                    }
                }
            }
        }
    }
    Ok(code)
}

/// Writes the value of a fix, or the relocation of the symbol it names.
fn resolve(code: &mut Code, at: usize, fix: &Fix, base: u32, labels: &HashMap<&str, u32>) -> Result<()> {
    let place = |name: &Option<String>| match name {
        None => Ok(None),
        Some(n) => match labels.get(n.as_str()) {
            Some(&l) => Ok(Some(i64::from(l))),
            None if Source::is_local(n) => {
                Err(format!("the label {} is not defined in this assembly", n.split('#').next().unwrap_or(n)))
            }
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
    let word = |code: &Code| u32::from_le_bytes(code.bytes[at..at + 4].try_into().expect("4 bytes"));
    let put = |code: &mut Code, w: u32| code.bytes[at..at + 4].copy_from_slice(&w.to_le_bytes());
    // A distance in words, in `bits` bits.
    let words = |distance: i64, bits: u32| -> Result<u32> {
        let w = distance >> 2;
        if distance & 3 != 0 || w < -(1 << (bits - 1)) || w >= 1 << (bits - 1) {
            return Err("a label too far away".into());
        }
        Ok(w as u32 & ((1 << bits) - 1))
    };
    if let Some(value) = known {
        match fix.kind {
            FixKind::Abs(n) => {
                let n = n as usize;
                if n < 8 && (value >> (8 * n) != 0 && value >> (8 * n - 1) != -1) {
                    return Err(format!("a value that does not fit {n} bytes"));
                }
                code.bytes[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
            }
            FixKind::Rel32 { after, .. } => {
                let d = i32::try_from(value - (here + 4 + i64::from(after))).map_err(|_| "a label too far away")?;
                code.bytes[at..at + 4].copy_from_slice(&d.to_le_bytes());
            }
            FixKind::Rel8 => {
                code.bytes[at] = i8::try_from(value - (here + 1)).map_err(|_| "a label too far away")? as u8;
            }
            FixKind::Branch26 => {
                let w = word(code) | words(value - here, 26)?;
                put(code, w);
            }
            FixKind::Branch19 => {
                let w = word(code) | words(value - here, 19)? << 5;
                put(code, w);
            }
            FixKind::Branch14 => {
                let w = word(code) | words(value - here, 14)? << 5;
                put(code, w);
            }
            FixKind::Adr => {
                let d = value - here;
                if !(-(1 << 20)..1 << 20).contains(&d) {
                    return Err("a label too far away".into());
                }
                let d = d as u32;
                let w = word(code) | (d & 3) << 29 | (d >> 2 & 0x7ffff) << 5;
                put(code, w);
            }
            FixKind::AdrPage | FixKind::AddLo12 => return Err("the page of a label is not known here".into()),
        }
        return Ok(());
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
        FixKind::Branch26 => (RelocKind::A64Call26, 0),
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
