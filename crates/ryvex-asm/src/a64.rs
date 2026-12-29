//! The assembler of AArch64: the instructions that headers and programs
//! write in inline assembly. An instruction it does not know, an operand it
//! is not sure of, are refused.

mod extensions;
mod half;
mod memory;
mod neon;
pub mod relocations;
mod single;
mod system;

use crate::source::{Expr, Fix, FixKind, Literal, Result, Source, Syntax, split_operands};

/// The width of a register: a general one of 32 or 64 bits, or the part of a
/// vector register that a scalar instruction uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    W,
    X,
    B,
    H,
    S,
    D,
    Q,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reg {
    width: Width,
    n: u32,
    /// The stack pointer, which has the number of the register of zeros.
    sp: bool,
}

/// The lanes of a vector: the logarithm of their bytes, and whether they
/// fill the register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lanes {
    size: u32,
    full: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Offset,
    Pre,
    Post,
}

#[derive(Clone, Debug, PartialEq)]
enum Index {
    Number(i64),
    /// A register, how it is extended (the `option` of the encodings) and
    /// shifted.
    Reg(Reg, u32, Option<u32>),
    /// `:lo12:symbol`.
    Low(Expr),
    /// `#2, mul vl`: a number of vectors of SVE.
    Vectors(i64),
}

#[derive(Clone, Debug, PartialEq)]
enum Op {
    Reg(Reg),
    Vec(u32, Lanes),
    /// One lane: the register, the logarithm of its bytes, its number.
    Lane(u32, u32, u32),
    /// Four bytes of a vector, `v2.4b[1]`.
    Four(u32, u32),
    /// The first register of a list, how many, and the lane of each.
    List(u32, u32, Lanes, Option<u32>),
    Imm(Expr),
    Float(f64),
    /// `lsl #n`, `uxtw #n`: the name, the number if there is one.
    Shift(&'static str, Option<u32>),
    Mem(Reg, Index, Mode),
    /// `:lo12:symbol`.
    Low(Expr),
    /// A name: a condition, a kind of barrier, a system register, a label.
    Name(String),
}

const SHIFTS: [&str; 4] = ["lsl", "lsr", "asr", "ror"];
const EXTENDS: [&str; 8] = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"];

const CONDITIONS: [(&str, u32); 18] = [
    ("eq", 0),
    ("ne", 1),
    ("cs", 2),
    ("hs", 2),
    ("cc", 3),
    ("lo", 3),
    ("mi", 4),
    ("pl", 5),
    ("vs", 6),
    ("vc", 7),
    ("hi", 8),
    ("ls", 9),
    ("ge", 10),
    ("lt", 11),
    ("gt", 12),
    ("le", 13),
    ("al", 14),
    ("nv", 15),
];

/// The number of a condition as `b.` names it.
pub fn condition(name: &str) -> Option<u32> {
    CONDITIONS.iter().find(|c| c.0 == name).map(|c| c.1)
}

fn wrong<T>() -> Result<T> {
    Err("operands that this instruction does not take, or that this assembler does not know for it".into())
}

fn register(text: &str) -> Option<Reg> {
    let name = text.to_ascii_lowercase();
    let reg = |width, n, sp| Some(Reg { width, n, sp });
    match name.as_str() {
        "sp" => return reg(Width::X, 31, true),
        "wsp" => return reg(Width::W, 31, true),
        "xzr" => return reg(Width::X, 31, false),
        "wzr" => return reg(Width::W, 31, false),
        "lr" => return reg(Width::X, 30, false),
        "fp" => return reg(Width::X, 29, false),
        _ => {}
    }
    let digits = name.get(1..).filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))?;
    let n: u32 = digits.parse().ok()?;
    let (width, end) = match name.as_bytes()[0] {
        b'w' => (Width::W, 30),
        b'x' => (Width::X, 30),
        b'b' => (Width::B, 31),
        b'h' => (Width::H, 31),
        b's' => (Width::S, 31),
        b'd' => (Width::D, 31),
        b'q' => (Width::Q, 31),
        _ => return None,
    };
    (n <= end).then_some(Reg { width, n, sp: false })
}

/// `v3.16b`, `v3.d[1]`, `v3.4s[1]`.
fn vector(text: &str) -> Option<Op> {
    let text = text.to_ascii_lowercase();
    let (name, rest) = text.strip_prefix('v')?.split_once('.')?;
    let n: u32 = name.parse().ok().filter(|n| *n < 32)?;
    let (lanes, index) = match rest.split_once('[') {
        Some((l, i)) => (l, Some(i.strip_suffix(']')?.trim().trim_start_matches('#').parse::<u32>().ok()?)),
        None => (rest, None),
    };
    if let Some(i) = index {
        if lanes == "4b" {
            return (i < 4).then_some(Op::Four(n, i));
        }
        let size =
            ["b", "h", "s", "d"].iter().position(|s| lanes.trim_start_matches(|c: char| c.is_ascii_digit()) == *s)?;
        return (i < 16 >> size).then_some(Op::Lane(n, size as u32, i));
    }
    Some(Op::Vec(n, self::lanes(lanes)?))
}

fn lanes(text: &str) -> Option<Lanes> {
    const NAMES: [(&str, u32, bool); 9] = [
        ("8b", 0, false),
        ("16b", 0, true),
        ("4h", 1, false),
        ("8h", 1, true),
        ("2s", 2, false),
        ("4s", 2, true),
        ("1d", 3, false),
        ("2d", 3, true),
        ("1q", 4, true),
    ];
    NAMES.iter().find(|l| l.0 == text).map(|l| Lanes { size: l.1, full: l.2 })
}

fn shift(text: &str, src: &Source) -> Result<Option<Op>> {
    let end = text.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(text.len());
    let word = text[..end].to_ascii_lowercase();
    let Some(name) = SHIFTS.iter().chain(&EXTENDS).chain(&["msl"]).find(|s| **s == word) else { return Ok(None) };
    let rest = text[end..].trim();
    if rest.is_empty() {
        return Ok(Some(Op::Shift(name, None)));
    }
    let n = src.number(rest.strip_prefix('#').unwrap_or(rest))?;
    let n = u32::try_from(n).ok().filter(|n| *n < 64).ok_or("a bad shift")?;
    Ok(Some(Op::Shift(name, Some(n))))
}

/// A list of vector registers: `{v0.16b, v1.16b}`, `{v0.16b-v3.16b}`.
fn list(text: &str) -> Result<Op> {
    let end = text.rfind('}').ok_or("a list of registers is not closed")?;
    let index = match text[end + 1..].trim() {
        "" => None,
        i => {
            let i = i.strip_prefix('[').and_then(|i| i.strip_suffix(']')).ok_or("a bad list of registers")?;
            Some(i.trim().trim_start_matches('#').parse::<u32>().map_err(|_| "a bad lane")?)
        }
    };
    let one = |t: &str| {
        let t = t.trim();
        match vector(t) {
            Some(Op::Vec(n, l)) => Ok((n, l)),
            // With a lane after the list: `{v0.s}[1]`.
            _ if index.is_some() => {
                let (n, l) = t.strip_prefix('v').and_then(|t| t.split_once('.')).ok_or("a bad list of registers")?;
                let size = ["b", "h", "s", "d"].iter().position(|s| *s == l).ok_or("a bad list of registers")?;
                let n = n.parse().ok().filter(|n| *n < 32).ok_or("a bad list of registers")?;
                Ok((n, Lanes { size: size as u32, full: true }))
            }
            _ => Err("a bad list of registers".to_string()),
        }
    };
    let inner = &text[1..end];
    if let Some((a, b)) = inner.split_once('-') {
        let ((a, l), (b, m)) = (one(a)?, one(b)?);
        let count = (b + 32 - a) % 32 + 1;
        return if l == m && count <= 4 { Ok(Op::List(a, count, l, index)) } else { wrong() };
    }
    let regs = inner.split(',').map(one).collect::<Result<Vec<_>>>()?;
    let (first, l) = regs[0];
    if regs.len() > 4 || regs.iter().enumerate().any(|(i, r)| *r != ((first + i as u32) % 32, l)) {
        return wrong();
    }
    if index.is_some_and(|i| i >= 16 >> l.size) {
        return wrong();
    }
    Ok(Op::List(first, regs.len() as u32, l, index))
}

fn operand(text: &str, src: &Source) -> Result<Op> {
    if text.is_empty() {
        return Err("an operand is missing".into());
    }
    if let Some(r) = register(text) {
        return Ok(Op::Reg(r));
    }
    if let Some(v) = vector(text) {
        return Ok(v);
    }
    if text.starts_with('{') {
        return list(text);
    }
    if text.starts_with('[') {
        return address(text, src);
    }
    if let Some(s) = shift(text, src)? {
        return Ok(s);
    }
    let number = text.strip_prefix('#').map(str::trim);
    let t = number.unwrap_or(text);
    if t.starts_with(':') {
        return relocations::operand(t, src);
    }
    if t.contains('.') && t.trim_start_matches('-').starts_with(|c: char| c.is_ascii_digit()) {
        return t.parse().map(Op::Float).map_err(|_| format!("no number {t}"));
    }
    if number.is_some() || t.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '(' | '~' | '+' | '\'')) {
        // `1f` and `1b` are labels, which only a jump takes.
        let e = src.expr(t);
        return match e {
            Ok(e) => Ok(Op::Imm(e)),
            Err(e) => Err(e),
        };
    }
    Ok(Op::Name(t.to_string()))
}

/// `[x0]`, `[x0, #8]`, `[x0, #8]!`, `[x0, x1, lsl #3]`.
fn address(text: &str, src: &Source) -> Result<Op> {
    let (inner, mode) = match text.strip_suffix('!') {
        Some(t) => (t.trim_end(), Mode::Pre),
        None => (text, Mode::Offset),
    };
    let inner =
        inner.strip_prefix('[').and_then(|t| t.strip_suffix(']')).ok_or_else(|| format!("no address {text}"))?;
    let parts = split_operands(inner);
    let base = match parts.first().and_then(|b| register(b)) {
        Some(r) if r.width == Width::X && (r.sp || r.n != 31) => r,
        _ => return Err(format!("no address {text}")),
    };
    let index = match parts[1..] {
        [] => Index::Number(0),
        [n] if register(n).is_none() => match operand(n, src)? {
            Op::Imm(e) if let Some(n) = e.constant() => Index::Number(n),
            Op::Low(e) => Index::Low(e),
            _ => return Err(format!("no address {text}")),
        },
        [n, scale] if mode == Mode::Offset && scale.to_ascii_lowercase().split_whitespace().eq(["mul", "vl"]) => {
            Index::Vectors(src.number(n.strip_prefix('#').unwrap_or(n))?)
        }
        [r, ..] if mode == Mode::Offset && parts.len() <= 3 => {
            let r = register(r).filter(|r| matches!(r.width, Width::W | Width::X) && !r.sp).ok_or("a bad index")?;
            let (option, by) = match parts.get(2) {
                None if r.width == Width::X => (3, None),
                None => return wrong(),
                Some(s) => match (shift(s, src)?, r.width) {
                    (Some(Op::Shift("lsl", Some(n))), Width::X) => (3, Some(n)),
                    (Some(Op::Shift("sxtx", n)), Width::X) => (7, n),
                    (Some(Op::Shift("uxtw", n)), Width::W) => (2, n),
                    (Some(Op::Shift("sxtw", n)), Width::W) => (6, n),
                    _ => return wrong(),
                },
            };
            Index::Reg(r, option, by)
        }
        _ => return Err(format!("no address {text}")),
    };
    Ok(Op::Mem(base, index, mode))
}

/// A general register, and 1 when it is of 64 bits.
fn general(op: &Op) -> Result<(u32, u32)> {
    match op {
        Op::Reg(Reg { width: Width::W, n, sp: false }) => Ok((*n, 0)),
        Op::Reg(Reg { width: Width::X, n, sp: false }) => Ok((*n, 1)),
        _ => wrong(),
    }
}

/// The numbers of general registers that are all of one size, and 1 when
/// it is 64 bits.
fn generals<const N: usize>(ops: &[Op]) -> Result<([u32; N], u32)> {
    if ops.len() != N {
        return wrong();
    }
    let mut out = [0; N];
    let sf = general(&ops[0])?.1;
    for (o, op) in out.iter_mut().zip(ops) {
        let (n, s) = general(op)?;
        if s != sf {
            return wrong();
        }
        *o = n;
    }
    Ok((out, sf))
}

fn number(op: &Op) -> Result<i64> {
    match op {
        Op::Imm(e) => e.constant().ok_or_else(|| "a number is wanted".into()),
        _ => wrong(),
    }
}

/// An immediate from 0 to `max`.
fn up_to(op: &Op, max: u32) -> Result<u32> {
    let n = number(op)?;
    u32::try_from(n).ok().filter(|n| *n <= max).ok_or_else(|| format!("the number {n} is not from 0 to {max}"))
}

/// Whether a logical instruction on `size` bits (32 or 64) takes `value`.
pub(crate) fn is_logical(value: u64, size: u8) -> bool {
    bitmask(value, (size == 64) as u32).is_some()
}

/// The fields `N:immr:imms` of an immediate of the logical instructions.
fn bitmask(value: u64, sf: u32) -> Option<u32> {
    let value = if sf == 0 { value & 0xffff_ffff | value << 32 } else { value };
    if value == 0 || value == u64::MAX {
        return None;
    }
    // The shortest element that repeats.
    let mut size = 64;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if value & mask != value >> half & mask {
            break;
        }
        size = half;
    }
    let mask = if size == 64 { u64::MAX } else { (1 << size) - 1 };
    let element = value & mask;
    // The element is a run of ones, rotated.
    let ones = element.count_ones();
    let rotated = |r: u32| (element >> r | element << (size - r)) & mask;
    let r = (0..size).find(|&r| (if r == 0 { element } else { rotated(r) }) == (1u64 << ones) - 1)?;
    let immr = (size - r) % size;
    let imms = (!(size * 2 - 1) & 0x3f) | (ones - 1);
    let n = (size == 64) as u32;
    Some(n << 12 | immr << 6 | imms)
}

/// Writes a branch or an address to a label or a symbol.
fn to_label(word: u32, kind: FixKind, op: &Op, src: &mut Source) -> Result<()> {
    let value = match op {
        Op::Name(n) => src.expr(n)?,
        Op::Imm(e) if e.plus.is_some() && e.minus.is_none() => e.clone(),
        _ => return Err("a label is wanted".into()),
    };
    src.bytes(word.to_le_bytes().to_vec(), vec![Fix { at: 0, kind, value }]);
    Ok(())
}

/// The operands with the names of `.req` replaced; nothing when there are
/// none.
fn renamed(text: &str, src: &Source) -> Option<String> {
    let names = &src.names.as_ref()?.registers;
    if names.is_empty() {
        return None;
    }
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let end = rest.find(|next| word(next) != word(c)).unwrap_or(rest.len());
        let (piece, after) = rest.split_at(end);
        // What follows a point is a part of a name or the lanes of a vector.
        let whole = word(c) && !out.ends_with('.');
        out.push_str(names.get(piece).filter(|_| whole).map_or(piece, String::as_str));
        rest = after;
    }
    Some(out)
}

/// `ldr x0, =value`: a load of the value from where the file has it.
fn literal(name: &str, register: &str, value: &str, src: &mut Source) -> Result<()> {
    let r = self::register(register).filter(|r| !r.sp).ok_or("a register is wanted")?;
    let (word, size): (u32, u8) = match (name, r.width) {
        ("ldr", Width::W) => (0x1800_0000, 4),
        ("ldr", Width::X) => (0x5800_0000, 8),
        ("ldr", Width::S) => (0x1c00_0000, 4),
        ("ldr", Width::D) => (0x5c00_0000, 8),
        ("ldrsw", Width::X) => (0x9800_0000, 4),
        _ => return wrong(),
    };
    let value = src.expr(value)?;
    let names = src.names.as_mut().expect("those of a file");
    let label = match names.literals.iter().find(|l| l.size == size && l.value == value) {
        Some(known) => known.label.clone(),
        None => {
            names.literals_seen += 1;
            let label = format!(".#p{}", names.literals_seen);
            names.literals.push(Literal { label: label.clone(), size, value });
            label
        }
    };
    let value = Expr { plus: Some(label), ..Expr::default() };
    src.bytes((word | r.n).to_le_bytes().to_vec(), vec![Fix { at: 0, kind: FixKind::Literal, value }]);
    Ok(())
}

pub struct A64 {
    /// A whole file is read, not a statement in a function.
    pub file: bool,
}

impl Syntax for A64 {
    fn instruction(&mut self, text: &str, src: &mut Source) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let name = word.to_ascii_lowercase();
        let rest = self.file.then(|| renamed(rest, src)).flatten();
        let rest = rest.as_deref().unwrap_or(text[word.len()..].trim_start());
        let texts = split_operands(rest);
        if self.file {
            if let Some(register) = rest.strip_prefix(".req").filter(|r| r.starts_with(char::is_whitespace)) {
                let names = src.names.as_mut().expect("those of a file");
                names.registers.insert(word.to_string(), register.trim().to_string());
                return Ok(());
            }
            if let ("ldr" | "ldrsw", [register, value]) = (name.as_str(), &texts[..])
                && let Some(value) = value.strip_prefix('=')
            {
                return literal(&name, register, value, src);
            }
        }
        let ops = texts.into_iter().map(|o| operand(o, src)).collect::<Result<Vec<_>>>()?;
        if relocations::encode(&name, &ops, src)? {
            return Ok(());
        }
        if let Some(cc) =
            name.strip_prefix("b.").or(name.strip_prefix('b').filter(|c| c.len() == 2)).and_then(condition)
        {
            let [to] = &ops[..] else { return wrong() };
            return to_label(0x5400_0000 | cc, FixKind::Branch19, to, src);
        }
        match (name.as_str(), &ops[..]) {
            ("b", [to]) => return to_label(0x1400_0000, FixKind::Branch26 { call: false }, to, src),
            ("bl", [to]) => return to_label(0x9400_0000, FixKind::Branch26 { call: true }, to, src),
            ("cbz" | "cbnz", [r, to]) => {
                let (n, sf) = general(r)?;
                let word = 0x3400_0000 | sf << 31 | ((name == "cbnz") as u32) << 24 | n;
                return to_label(word, FixKind::Branch19, to, src);
            }
            ("tbz" | "tbnz", [r, bit, to]) => {
                let (n, sf) = general(r)?;
                let bit = up_to(bit, 31 + 32 * sf)?;
                let word = 0x3600_0000 | (bit >> 5) << 31 | (bit & 31) << 19 | ((name == "tbnz") as u32) << 24 | n;
                return to_label(word, FixKind::Branch14, to, src);
            }
            // A distance from the instruction.
            ("adr", [r, Op::Imm(e)]) if let Some(n) = e.constant() => {
                if !(-(1 << 20)..1 << 20).contains(&n) {
                    return Err("a distance too long".into());
                }
                let n = n as u32;
                let word = 0x1000_0000 | x(r)? | (n & 3) << 29 | (n >> 2 & 0x7_ffff) << 5;
                src.bytes(word.to_le_bytes().to_vec(), vec![]);
                return Ok(());
            }
            ("adr", [r, to]) => return to_label(0x1000_0000 | x(r)?, FixKind::Adr, to, src),
            ("adrp", [r, to]) => return to_label(0x9000_0000 | x(r)?, FixKind::AdrPage, to, src),
            ("ldr" | "ldrsw", [Op::Reg(r), to])
                if matches!(to, Op::Name(_)) || matches!(to, Op::Imm(e) if e.plus.is_some()) =>
            {
                let word = match (name.as_str(), r.width) {
                    ("ldr", Width::W) => 0x1800_0000,
                    ("ldr", Width::X) => 0x5800_0000,
                    ("ldr", Width::S) => 0x1c00_0000,
                    ("ldr", Width::D) => 0x5c00_0000,
                    ("ldr", Width::Q) => 0x9c00_0000,
                    ("ldrsw", Width::X) => 0x9800_0000,
                    _ => return wrong(),
                };
                if r.sp {
                    return wrong();
                }
                return to_label(word | r.n, FixKind::Literal, to, src);
            }
            _ => {}
        }
        let tries = [extensions::encode, integer, memory::encode, system::encode, neon::float, neon::encode];
        for t in tries {
            if let Some(word) = t(&name, &ops)? {
                src.bytes(word.to_le_bytes().to_vec(), vec![]);
                return Ok(());
            }
        }
        Err(format!("the instruction {word} is not known to the assembler of RYVEX"))
    }

    fn directive_inside(&mut self, word: &str, _: &str, _: &mut Source) -> Result<bool> {
        Ok(matches!(word, ".arch" | ".cpu" | ".arch_extension"))
    }

    fn directive(&mut self, word: &str, args: &str, src: &mut Source) -> Result<bool> {
        match word {
            // Which processors have the instructions: all are read.
            ".arch" | ".cpu" | ".arch_extension" => {}
            ".unreq" => {
                src.names.as_mut().and_then(|n| n.registers.remove(args)).ok_or("no .req gave this name")?;
            }
            // The mark of the call through the descriptor of a variable,
            // which comes next.
            ".tlsdesccall" => {
                let value = Expr { how: Some("tlsdesccall"), ..src.expr(args)? };
                src.bytes(vec![], vec![Fix { at: 0, kind: FixKind::Abs(0), value }]);
            }
            ".inst" => {
                for o in split_operands(args) {
                    let word = u32::try_from(src.number(o)?).map_err(|_| "an instruction has 32 bits")?;
                    src.bytes(word.to_le_bytes().to_vec(), vec![]);
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn comment(&self, rest: &str, start: bool) -> bool {
        rest.starts_with("//") || start && rest.starts_with('#')
    }

    fn nops(&self, n: usize) -> Vec<u8> {
        let mut out = vec![0; n % 4];
        for _ in 0..n / 4 {
            out.extend(0xd503_201fu32.to_le_bytes());
        }
        out
    }

    fn word(&self) -> u8 {
        4
    }

    fn align_is_power(&self) -> bool {
        true
    }

    fn has_inst(&self) -> bool {
        true
    }

    fn code_align(&self) -> u32 {
        4
    }
}

/// The number of a general register of 64 bits.
fn x(op: &Op) -> Result<u32> {
    match general(op)? {
        (n, 1) => Ok(n),
        _ => wrong(),
    }
}

/// The number of a general register of 32 bits.
fn w(op: &Op) -> Result<u32> {
    match general(op)? {
        (n, 0) => Ok(n),
        _ => wrong(),
    }
}

/// Whether a register is that of zeros.
fn zero(r: &Reg) -> bool {
    r.n == 31 && !r.sp
}

fn is_general(r: &Reg) -> Option<u32> {
    match r.width {
        Width::W => Some(0),
        Width::X => Some(1),
        _ => None,
    }
}

/// The shift of the last operand, `lsl #0` when there is none.
fn shifted(ops: &[Op], sf: u32, rotate: bool) -> Result<u32> {
    match ops {
        [] => Ok(0),
        [Op::Shift(name, Some(n))] if *n < 32 + 32 * sf => {
            let kind = SHIFTS.iter().position(|s| s == name).ok_or("a bad shift")? as u32;
            if kind == 3 && !rotate { wrong() } else { Ok(kind << 22 | n << 10) }
        }
        _ => wrong(),
    }
}

/// The instructions of integers. Nothing when the name is none of them.
fn integer(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let zr = Op::Reg(Reg { width: Width::X, n: 31, sp: false });
    // The register of zeros of the size of an operand.
    let zero_like = |op: &Op| match op {
        Op::Reg(r) => Op::Reg(Reg { width: r.width, n: 31, sp: false }),
        _ => zr.clone(),
    };
    let word = match name {
        "add" | "adds" | "sub" | "subs" => add(name.starts_with("sub") as u32, name.ends_with('s') as u32, ops)?,
        "cmp" | "cmn" => {
            let [a, ..] = ops else { return wrong() };
            let mut all = vec![zero_like(a)];
            all.extend_from_slice(ops);
            add((name == "cmp") as u32, 1, &all)?
        }
        "neg" | "negs" if !matches!(ops.first(), Some(Op::Vec(..) | Op::Reg(Reg { width: Width::D, .. }))) => {
            let [d, rest @ ..] = ops else { return wrong() };
            let Some(Op::Reg(_)) = rest.first() else { return wrong() };
            let mut all = vec![d.clone(), zero_like(d)];
            all.extend_from_slice(rest);
            add(1, (name == "negs") as u32, &all)?
        }
        "adc" | "adcs" | "sbc" | "sbcs" | "ngc" | "ngcs" => {
            let base = [("adc", 0x1a00_0000), ("adcs", 0x3a00_0000), ("sbc", 0x5a00_0000), ("sbcs", 0x7a00_0000)];
            let (name, ops) = match name.strip_prefix("ngc") {
                Some(s) => {
                    let [d, m] = ops else { return wrong() };
                    (format!("sbc{s}"), vec![d.clone(), zero_like(d), m.clone()])
                }
                None => (name.to_string(), ops.to_vec()),
            };
            let ([d, n, m], sf) = generals(&ops)?;
            base.iter().find(|b| b.0 == name).expect("one").1 | sf << 31 | m << 16 | n << 5 | d
        }
        "and" | "orr" | "eor" | "ands" | "bic" | "orn" | "eon" | "bics" | "tst" | "mvn" => {
            if matches!(ops.first(), Some(Op::Vec(..))) {
                return Ok(None);
            }
            if name == "mvn" && !matches!(ops.get(1), Some(Op::Reg(_))) {
                return wrong();
            }
            let (name, ops) = match (name, ops) {
                ("tst", [a, ..]) => ("ands", [&[zero_like(a)], ops].concat()),
                ("mvn", [d, rest @ ..]) => ("orn", [&[d.clone(), zero_like(d)], rest].concat()),
                _ => (name, ops.to_vec()),
            };
            logical(name, &ops)?
        }
        "mov" => match ops {
            [Op::Reg(d), Op::Reg(n)] if let (Some(a), Some(b)) = (is_general(d), is_general(n)) => {
                if a != b {
                    return wrong();
                }
                if d.sp || n.sp {
                    if zero(d) || zero(n) {
                        return wrong();
                    }
                    0x1100_0000 | a << 31 | n.n << 5 | d.n
                } else {
                    0x2a00_03e0 | a << 31 | n.n << 16 | d.n
                }
            }
            [Op::Reg(d), Op::Imm(_)] if let Some(sf) = is_general(d) => {
                let v = number(&ops[1])?;
                if sf == 0 && !(-(1 << 31)..1 << 32).contains(&v) {
                    return Err(format!("{v} does not fit a register of 32 bits"));
                }
                let v = if sf == 0 { v as u64 & 0xffff_ffff } else { v as u64 };
                let mask = if sf == 0 { 0xffff_ffff } else { u64::MAX };
                let wide = |v: u64| (0..2 + 2 * sf).find(|h| v & !(0xffff << (16 * h)) == 0);
                if let (Some(h), false) = (wide(v), d.sp) {
                    0x5280_0000 | sf << 31 | h << 21 | ((v >> (16 * h)) as u32) << 5 | d.n
                } else if let (Some(h), false) = (wide(!v & mask), d.sp) {
                    0x1280_0000 | sf << 31 | h << 21 | (((!v & mask) >> (16 * h)) as u32) << 5 | d.n
                } else {
                    let Some(b) = bitmask(v, sf).filter(|_| !zero(d)) else {
                        return Err(format!("the number {v} is not one that mov takes"));
                    };
                    0x3200_03e0 | sf << 31 | b << 10 | d.n
                }
            }
            _ => return Ok(None),
        },
        "movz" | "movk" | "movn" => {
            let [d, n, rest @ ..] = ops else { return wrong() };
            let (d, sf) = general(d)?;
            let hw = match rest {
                [] => 0,
                [Op::Shift("lsl", Some(s))] if s % 16 == 0 && *s < 32 + 32 * sf => s / 16,
                _ => return wrong(),
            };
            let base = match name {
                "movz" => 0x5280_0000,
                "movk" => 0x7280_0000,
                _ => 0x1280_0000,
            };
            base | sf << 31 | hw << 21 | up_to(n, 0xffff)? << 5 | d
        }
        "lsl" | "lsr" | "asr" | "ror" | "lslv" | "lsrv" | "asrv" | "rorv" => {
            let [d, n, by] = ops else { return wrong() };
            let kind = SHIFTS.iter().position(|s| name.starts_with(s)).expect("one") as u32;
            let ([d, n], sf) = generals(&[d.clone(), n.clone()])?;
            match by {
                Op::Reg(_) => {
                    let (m, s) = general(by)?;
                    if s != sf {
                        return wrong();
                    }
                    0x1ac0_2000 | sf << 31 | m << 16 | kind << 10 | n << 5 | d
                }
                _ if name.len() == 4 => return wrong(),
                _ => {
                    let bits = 32 + 32 * sf;
                    let k = up_to(by, bits - 1)?;
                    let field = |base: u32, r: u32, s: u32| base | sf << 31 | sf << 22 | r << 16 | s << 10 | n << 5 | d;
                    match kind {
                        0 => field(0x5300_0000, (bits - k) % bits, bits - 1 - k),
                        1 => field(0x5300_0000, k, bits - 1),
                        2 => field(0x1300_0000, k, bits - 1),
                        _ => field(0x1380_0000, n, k),
                    }
                }
            }
        }
        "ubfm" | "sbfm" | "bfm" | "ubfx" | "sbfx" | "bfxil" | "ubfiz" | "sbfiz" | "bfi" => {
            let [d, n, a, b] = ops else { return wrong() };
            let ([d, n], sf) = generals(&[d.clone(), n.clone()])?;
            let bits = 32 + 32 * sf;
            let base = match name.as_bytes()[0] {
                b'u' => 0x5300_0000,
                b's' => 0x1300_0000,
                _ => 0x3300_0000,
            };
            let (r, s) = if name.ends_with("fm") {
                (up_to(a, bits - 1)?, up_to(b, bits - 1)?)
            } else {
                let lsb = up_to(a, bits - 1)?;
                let width = up_to(b, bits - lsb)?;
                if width == 0 {
                    return wrong();
                }
                if name.ends_with('x') || name == "bfxil" {
                    (lsb, lsb + width - 1)
                } else {
                    ((bits - lsb) % bits, width - 1)
                }
            };
            base | sf << 31 | sf << 22 | r << 16 | s << 10 | n << 5 | d
        }
        "uxtb" | "uxth" | "sxtb" | "sxth" | "sxtw" | "uxtw" => {
            let [d, n] = ops else { return wrong() };
            let ((d, sf), (n, own)) = (general(d)?, general(n)?);
            // The source of a signed one may be named whole when the result is.
            if own > sf || own == 1 && name.starts_with('u') {
                return wrong();
            }
            let s = match name.as_bytes()[3] {
                b'b' => 7,
                b'h' => 15,
                _ => 31,
            };
            if name.starts_with('u') {
                if name == "uxtw" {
                    if sf == 0 {
                        return wrong();
                    }
                    return Ok(Some(0xd340_7c00 | n << 5 | d));
                }
                // The high half is cleared by the form of 32 bits.
                return Ok(Some(0x5300_0000 | s << 10 | n << 5 | d));
            }
            if s == 31 && sf == 0 {
                return wrong();
            }
            0x1300_0000 | sf << 31 | sf << 22 | s << 10 | n << 5 | d
        }
        "extr" => {
            let [d, n, m, lsb] = ops else { return wrong() };
            let ([d, n, m], sf) = generals(&[d.clone(), n.clone(), m.clone()])?;
            0x1380_0000 | sf << 31 | sf << 22 | m << 16 | up_to(lsb, 31 + 32 * sf)? << 10 | n << 5 | d
        }
        "madd" | "msub" | "mul" | "mneg" => {
            if matches!(ops.first(), Some(Op::Vec(..))) {
                return Ok(None);
            }
            let short = matches!(name, "mul" | "mneg");
            let ([d, n, m], sf) = generals(ops.get(..3).unwrap_or(&[]))?;
            let a = match ops.get(3) {
                None if short => 31,
                Some(a) if !short && ops.len() == 4 => {
                    let (a, s) = general(a)?;
                    if s != sf {
                        return wrong();
                    }
                    a
                }
                _ => return wrong(),
            };
            0x1b00_0000 | sf << 31 | m << 16 | (matches!(name, "msub" | "mneg") as u32) << 15 | a << 10 | n << 5 | d
        }
        "smaddl" | "smsubl" | "umaddl" | "umsubl" | "smull" | "umull" | "smnegl" | "umnegl" => {
            if matches!(ops.first(), Some(Op::Vec(..))) {
                return Ok(None);
            }
            let (short, sub) =
                (name.ends_with("ull") || name.ends_with("negl"), name.contains("sub") || name.contains("neg"));
            let (d, n, m, a) = match ops {
                [d, n, m] if short => (x(d)?, w(n)?, w(m)?, 31),
                [d, n, m, a] if !short => (x(d)?, w(n)?, w(m)?, x(a)?),
                _ => return wrong(),
            };
            0x9b20_0000 | (name.starts_with('u') as u32) << 23 | m << 16 | (sub as u32) << 15 | a << 10 | n << 5 | d
        }
        "smulh" | "umulh" => {
            let ([d, n, m], 1) = generals(ops)? else { return wrong() };
            (if name == "smulh" { 0x9b40_7c00 } else { 0x9bc0_7c00 }) | m << 16 | n << 5 | d
        }
        "udiv" | "sdiv" => {
            let ([d, n, m], sf) = generals(ops)?;
            0x1ac0_0800 | sf << 31 | m << 16 | ((name == "sdiv") as u32) << 10 | n << 5 | d
        }
        "crc32b" | "crc32h" | "crc32w" | "crc32x" | "crc32cb" | "crc32ch" | "crc32cw" | "crc32cx" => {
            let [d, n, m] = ops else { return wrong() };
            let size = "bhwx".find(&name[name.len() - 1..]).expect("one") as u32;
            let wide = size == 3;
            let m = if wide { x(m)? } else { w(m)? };
            let c = (name.len() == 7) as u32;
            0x1ac0_4000 | (wide as u32) << 31 | m << 16 | c << 12 | size << 10 | w(n)? << 5 | w(d)?
        }
        "rbit" | "rev" | "rev16" | "rev32" | "clz" | "cls" | "rev64" => {
            if matches!(ops.first(), Some(Op::Vec(..))) {
                return Ok(None);
            }
            let ([d, n], sf) = generals(ops)?;
            let op = match name {
                "rbit" => 0,
                "rev16" => 1,
                "rev32" if sf == 1 => 2,
                "rev" | "rev64" if sf == 1 => 3,
                "rev" => 2,
                "clz" => 4,
                "cls" => 5,
                _ => return wrong(),
            };
            0x5ac0_0000 | sf << 31 | op << 10 | n << 5 | d
        }
        "csel" | "csinc" | "csinv" | "csneg" | "cset" | "csetm" | "cinc" | "cinv" | "cneg" => {
            let (cc, regs) = match ops {
                [regs @ .., Op::Name(cc)] => (condition(&cc.to_ascii_lowercase()).ok_or("no condition")?, regs),
                _ => return wrong(),
            };
            let short = !name.starts_with("cs") || name.starts_with("cset");
            if short && cc >= 14 {
                return wrong();
            }
            let (d, n, m, sf) = match regs {
                [d] if name.starts_with("cset") => {
                    let (d, sf) = general(d)?;
                    (d, 31, 31, sf)
                }
                [_, _] if name.starts_with('c') && short && !name.starts_with("cset") => {
                    let ([d, n], sf) = generals(regs)?;
                    (d, n, n, sf)
                }
                [_, _, _] if !short => {
                    let ([d, n, m], sf) = generals(regs)?;
                    (d, n, m, sf)
                }
                _ => return wrong(),
            };
            let base = match name {
                "csel" => 0x1a80_0000,
                "csinc" | "cset" | "cinc" => 0x1a80_0400,
                "csinv" | "csetm" | "cinv" => 0x5a80_0000,
                _ => 0x5a80_0400,
            };
            base | sf << 31 | m << 16 | (cc ^ short as u32) << 12 | n << 5 | d
        }
        "ccmp" | "ccmn" => {
            let [n, m, flags, Op::Name(cc)] = ops else { return wrong() };
            let (n, sf) = general(n)?;
            let cc = condition(&cc.to_ascii_lowercase()).ok_or("no condition")?;
            let (m, imm) = match m {
                Op::Imm(_) => (up_to(m, 31)?, 0x800),
                _ => {
                    let (m, s) = general(m)?;
                    if s != sf {
                        return wrong();
                    }
                    (m, 0)
                }
            };
            let base = if name == "ccmp" { 0x7a40_0000 } else { 0x3a40_0000 };
            base | sf << 31 | m << 16 | cc << 12 | imm | n << 5 | up_to(flags, 15)?
        }
        "br" | "blr" => {
            let [n] = ops else { return wrong() };
            (if name == "br" { 0xd61f_0000 } else { 0xd63f_0000 }) | x(n)? << 5
        }
        "ret" => match ops {
            [] => 0xd65f_03c0,
            [n] => 0xd65f_0000 | x(n)? << 5,
            _ => return wrong(),
        },
        _ => return Ok(None),
    };
    Ok(Some(word))
}

/// `add` and `sub`: of an immediate, of a shifted register, of an extended
/// one.
fn add(sub: u32, flags: u32, ops: &[Op]) -> Result<u32> {
    let [Op::Reg(d), Op::Reg(n), by, rest @ ..] = ops else { return add_other(sub, flags, ops) };
    let (Some(sf), Some(own)) = (is_general(d), is_general(n)) else { return add_other(sub, flags, ops) };
    if sf != own || d.sp && flags == 1 {
        return wrong();
    }
    let base = sf << 31 | sub << 30 | flags << 29 | n.n << 5 | d.n;
    match by {
        Op::Imm(_) => {
            if zero(n) || zero(d) && flags == 0 {
                return wrong();
            }
            let v = number(by)?;
            // The opposite operation of the opposite number.
            let (v, base) = if v < 0 { (-v, base ^ 1 << 30) } else { (v, base) };
            let (v, sh) = match rest {
                [] if v < 1 << 12 => (v, 0),
                [] if v & 0xfff == 0 && v < 1 << 24 => (v >> 12, 1),
                [Op::Shift("lsl", Some(s @ (0 | 12)))] if v < 1 << 12 => (v, s / 12),
                _ => return Err("a number that does not fit the instruction".into()),
            };
            Ok(base | 0x1100_0000 | sh << 22 | (v as u32) << 10)
        }
        Op::Reg(m) => {
            let Some(own) = is_general(m).filter(|_| !m.sp) else { return wrong() };
            let extend = match rest {
                [Op::Shift(e, by)] if let Some(k) = EXTENDS.iter().position(|x| x == e) => {
                    Some((k as u32, by.unwrap_or(0)))
                }
                // With the stack pointer only the extended form is there.
                [] if d.sp || n.sp => Some((2 + sf, 0)),
                [Op::Shift("lsl", Some(k))] if d.sp || n.sp => Some((2 + sf, *k)),
                _ => None,
            };
            if let Some((option, by)) = extend {
                let wide = option & 3 == 3;
                if zero(n) || zero(d) && flags == 0 || by > 4 || wide != (own == 1) || own > sf {
                    return wrong();
                }
                return Ok(base | 0x0b20_0000 | m.n << 16 | option << 13 | by << 10);
            }
            if own != sf || d.sp || n.sp {
                return wrong();
            }
            Ok(base | 0x0b00_0000 | m.n << 16 | shifted(rest, sf, false)?)
        }
        _ => wrong(),
    }
}

/// The forms of `add` and `sub` on vectors.
fn add_other(sub: u32, flags: u32, ops: &[Op]) -> Result<u32> {
    if flags == 1 {
        return wrong();
    }
    let name = if sub == 1 { "sub" } else { "add" };
    match neon::three(name, ops)? {
        Some(word) => Ok(word),
        None => single::encode(name, ops)?.map_or_else(wrong, Ok),
    }
}

fn logical(name: &str, ops: &[Op]) -> Result<u32> {
    let [Op::Reg(d), Op::Reg(n), by, rest @ ..] = ops else { return wrong() };
    let (Some(sf), Some(own)) = (is_general(d), is_general(n)) else { return wrong() };
    if sf != own || n.sp {
        return wrong();
    }
    let (opc, not) = match name {
        "and" => (0, 0),
        "bic" => (0, 1),
        "orr" => (1, 0),
        "orn" => (1, 1),
        "eor" => (2, 0),
        "eon" => (2, 1),
        "ands" => (3, 0),
        _ => (3, 1),
    };
    let base = sf << 31 | opc << 29 | n.n << 5 | d.n;
    match by {
        Op::Imm(_) if rest.is_empty() => {
            if opc != 3 && zero(d) || opc == 3 && d.sp {
                return wrong();
            }
            let v = number(by)?;
            if sf == 0 && !(-(1 << 31)..1 << 32).contains(&v) {
                return Err(format!("{v} does not fit a register of 32 bits"));
            }
            let v = if not == 1 { !v } else { v } as u64;
            let v = if sf == 0 { v & 0xffff_ffff } else { v };
            let b = bitmask(v, sf).ok_or("a number that a logical instruction does not take")?;
            Ok(base | 0x1200_0000 | b << 10)
        }
        Op::Reg(m) if !d.sp && !m.sp && is_general(m) == Some(sf) => {
            Ok(base | 0x0a00_0000 | not << 21 | m.n << 16 | shifted(rest, sf, true)?)
        }
        _ => wrong(),
    }
}
