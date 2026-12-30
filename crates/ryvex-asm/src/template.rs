//! The operands of a statement written in its text, as GNU C says: `%0`,
//! `%w1`, and `%%` for a percent sign. The registers are known by then.

use crate::Machine;
use crate::riscv::names;

/// What stands for an operand in the text.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    /// A general register by its number in the encodings, and the bytes of
    /// the type of the operand.
    Int { n: u8, size: u8 },
    /// A register of floats and vectors.
    Vector { n: u8, size: u8 },
    /// A constant of the code: a number, plus the address of a symbol.
    Const { number: i64, symbol: Option<String> },
    /// Memory at a register plus an offset.
    Mem { base: u8, offset: i64 },
    /// Memory at a symbol plus an offset.
    Symbol { name: String, offset: i64 },
}

/// The name of a general register of x86 of `size` bytes; `h` for the second
/// byte.
fn x86_int(n: u8, size: u8) -> String {
    const LOW: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    match (n, size) {
        (0..4, 1) => format!("{}l", &LOW[n as usize][..1]),
        (4..8, 1) => format!("{}l", LOW[n as usize]),
        (0..8, 2) => LOW[n as usize].into(),
        (0..8, 4) => format!("e{}", LOW[n as usize]),
        (0..8, _) => format!("r{}", LOW[n as usize]),
        (_, 1) => format!("r{n}b"),
        (_, 2) => format!("r{n}w"),
        (_, 4) => format!("r{n}d"),
        _ => format!("r{n}"),
    }
}

fn sum(symbol: &str, offset: i64) -> String {
    // `$s4main` of Swift would be a number.
    let symbol = if symbol.starts_with('$') { format!("\"{symbol}\"") } else { crate::naked::quoted(symbol) };
    if offset == 0 { symbol } else { format!("{symbol}{offset:+}") }
}

fn x86(machine: Machine, intel: bool, op: &Operand, modifier: Option<char>) -> Option<String> {
    let mark = if intel { "" } else { "%" };
    let word = if machine == Machine::X86_64 { 8 } else { 4 };
    let whole = |n: u8| format!("{mark}{}", x86_int(n, word));
    let address = |base: u8, offset: i64| {
        let base = whole(base);
        match (intel, offset) {
            (true, 0) => format!("[{base}]"),
            (true, _) => format!("[{base}{offset:+}]"),
            (false, 0) => format!("({base})"),
            (false, _) => format!("{offset}({base})"),
        }
    };
    let global = |name: &str, offset: i64| {
        let at = sum(name, offset);
        match (intel, machine) {
            (true, Machine::X86_64) => format!("[rip+{at}]"),
            (true, _) => format!("[{at}]"),
            (false, Machine::X86_64) => format!("{at}(%rip)"),
            (false, _) => at,
        }
    };
    Some(match (op, modifier) {
        (_, Some('z')) => {
            let size = match op {
                Operand::Int { size, .. } => size,
                // The size of memory is not known here.
                _ => return None,
            };
            match size {
                1 => "b",
                2 => "w",
                4 => "l",
                _ => "q",
            }
            .into()
        }
        (Operand::Int { n, size }, None) => {
            format!("{mark}{}", x86_int(*n, if *size > 8 { return None } else { *size }))
        }
        (Operand::Int { n, .. }, Some(m)) => match m {
            'b' => format!("{mark}{}", x86_int(*n, 1)),
            'w' => format!("{mark}{}", x86_int(*n, 2)),
            'k' => format!("{mark}{}", x86_int(*n, 4)),
            'q' if word == 8 => format!("{mark}{}", x86_int(*n, 8)),
            // The register of 32 bits is the widest there.
            'q' => format!("{mark}{}", x86_int(*n, 4)),
            'h' if *n < 4 => format!("{mark}{}h", &x86_int(*n, 2)[..1]),
            'V' => x86_int(*n, word),
            'a' => address(*n, 0),
            _ => return None,
        },
        (Operand::Vector { n, size }, None) => format!("{mark}{}mm{n}", if *size > 16 { 'y' } else { 'x' }),
        (Operand::Vector { n, .. }, Some('x')) => format!("{mark}xmm{n}"),
        (Operand::Vector { n, .. }, Some('t')) => format!("{mark}ymm{n}"),
        (Operand::Const { number, symbol }, m) => {
            let plain = |number: i64| match symbol {
                Some(s) => sum(s, number),
                None => number.to_string(),
            };
            match m {
                None | Some('b' | 'w' | 'k' | 'q') if intel && symbol.is_some() => format!("offset {}", plain(*number)),
                None | Some('b' | 'w' | 'k' | 'q') if intel => plain(*number),
                None | Some('b' | 'w' | 'k' | 'q') => format!("${}", plain(*number)),
                Some('c' | 'P' | 'p' | 'l') => plain(*number),
                Some('n') if symbol.is_none() => number.wrapping_neg().to_string(),
                Some('a') => match symbol {
                    Some(s) => global(s, *number),
                    None => plain(*number),
                },
                _ => return None,
            }
        }
        // The modifiers of registers say nothing of memory.
        (Operand::Mem { base, offset }, None | Some('b' | 'w' | 'k' | 'q' | 'h' | 'P' | 'a' | 'x' | 't')) => {
            address(*base, *offset)
        }
        (Operand::Mem { base, offset }, Some('H')) => address(*base, *offset + 8),
        (Operand::Symbol { name, offset }, None | Some('b' | 'w' | 'k' | 'q' | 'h' | 'P' | 'a' | 'x' | 't')) => {
            global(name, *offset)
        }
        (Operand::Symbol { name, offset }, Some('H')) => global(name, *offset + 8),
        _ => return None,
    })
}

fn a64(op: &Operand, modifier: Option<char>) -> Option<String> {
    let int = |letter: char, n: u8| match n {
        31 => if letter == 'x' { "sp" } else { "wsp" }.to_string(),
        _ => format!("{letter}{n}"),
    };
    let address = |base: u8, offset: i64| match offset {
        0 => format!("[{}]", int('x', base)),
        _ => format!("[{}, #{offset}]", int('x', base)),
    };
    Some(match (op, modifier) {
        (Operand::Int { n, .. }, None | Some('x')) => int('x', *n),
        (Operand::Int { n, .. }, Some('w')) => int('w', *n),
        (Operand::Int { n, .. }, Some('a')) => address(*n, 0),
        (Operand::Vector { n, .. }, None) => format!("v{n}"),
        (Operand::Vector { n, .. }, Some(m @ ('b' | 'h' | 's' | 'd' | 'q'))) => format!("{m}{n}"),
        // The register of zeros stands for the constant 0.
        (Operand::Const { number: 0, symbol: None }, Some(m @ ('w' | 'x'))) => format!("{m}zr"),
        // The letter of a register says nothing of a number.
        (Operand::Const { number, symbol: None }, None | Some('c' | 'w' | 'x')) => number.to_string(),
        (Operand::Const { number, symbol: None }, Some('n')) => number.wrapping_neg().to_string(),
        (Operand::Const { number, symbol: Some(s) }, None | Some('c' | 'a')) => sum(s, *number),
        (Operand::Mem { base, offset }, None | Some('a' | 'w' | 'x')) => address(*base, *offset),
        _ => return None,
    })
}

fn riscv(op: &Operand, modifier: Option<char>) -> Option<String> {
    Some(match (op, modifier) {
        // `add%i2`: the letter of an instruction that takes a number.
        (Operand::Int { .. } | Operand::Vector { .. }, Some('i')) => String::new(),
        (Operand::Const { .. }, Some('i')) => "i".into(),
        (Operand::Int { n, .. }, None | Some('z')) => names::INTEGERS[*n as usize].into(),
        (Operand::Vector { n, .. }, None | Some('z')) => names::of_float(*n),
        (Operand::Int { n, .. } | Operand::Vector { n, .. }, Some('N')) => n.to_string(),
        // The register of zeros stands for the constant 0.
        (Operand::Const { number: 0, symbol: None }, Some('z')) => "zero".into(),
        (Operand::Const { number, symbol: None }, None | Some('c' | 'z')) => number.to_string(),
        (Operand::Const { number, symbol: None }, Some('n')) => number.wrapping_neg().to_string(),
        (Operand::Const { number, symbol: Some(s) }, None | Some('c' | 'a' | 'z')) => sum(s, *number),
        (Operand::Mem { base, offset }, None) => format!("{offset}({})", names::INTEGERS[*base as usize]),
        (Operand::Int { n, .. }, Some('a')) => format!("0({})", names::INTEGERS[*n as usize]),
        _ => return None,
    })
}

/// The label in the text of a statement that stands for the one of this
/// number among those of the program it may jump to (`asm goto`).
pub fn goto_label(n: usize) -> String {
    format!(".Lryvex_goto{n}")
}

/// What follows the text of a statement that may jump to `labels` labels of
/// the program: the operand `selector`, a register of 32 bits, says where
/// it went, 0 past its end, or the number of the label plus one. The code
/// after the statement goes there.
pub fn goto_end(machine: Machine, intel: bool, selector: usize, labels: usize) -> String {
    let set = |n: usize| match (machine, intel) {
        (Machine::Aarch64, _) => format!("\n\tmov %w{selector}, #{n}"),
        (Machine::Riscv64 | Machine::Riscv32, _) => format!("\n\tli %{selector}, {n}"),
        (_, true) => format!("\n\tmov %k{selector}, {n}"),
        _ => format!("\n\tmovl ${n}, %k{selector}"),
    };
    let end = match machine {
        Machine::X86_64 | Machine::I686 => "\n\tjmp .Lryvex_end",
        Machine::Aarch64 => "\n\tb .Lryvex_end",
        Machine::Riscv64 | Machine::Riscv32 => "\n\tj .Lryvex_end",
    };
    let mut text = set(0);
    for n in 0..labels {
        text += &format!("{end}\n{}:{}", goto_label(n), set(n + 1));
    }
    text + ryvex_ir::Asm::GOTO_END
}

/// What follows the text of a statement whose output `n` is a condition of
/// the flags after it (`=@ccz`). RISC-V has no flags, nor such an output.
pub fn flag(machine: Machine, condition: &str, n: usize) -> String {
    if machine.is_x86() { format!("\n\tset{condition} %b{n}") } else { format!("\n\tcset %w{n}, {condition}") }
}

/// One piece of a template.
pub enum Piece<'a> {
    Text(&'a str),
    /// An operand, with the letter before its number.
    Operand(usize, Option<char>),
}

/// Cuts a template at its operands. `%%` and the other escapes are texts.
pub fn pieces(template: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut out = vec![];
    let mut rest = template;
    while let Some(at) = rest.find('%') {
        if at > 0 {
            out.push(Piece::Text(&rest[..at]));
        }
        rest = &rest[at + 1..];
        let c = rest.chars().next().ok_or("the assembly ends with a %")?;
        match c {
            '%' | '{' | '|' | '}' => {
                out.push(Piece::Text(&rest[..1]));
                rest = &rest[1..];
                continue;
            }
            // A number no other statement has: the labels of a statement
            // are its own here, so that any will do.
            '=' => {
                out.push(Piece::Text("0"));
                rest = &rest[1..];
                continue;
            }
            _ => {}
        }
        let modifier = c.is_ascii_alphabetic().then_some(c);
        let digits = &rest[modifier.is_some() as usize..];
        let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
        let n = digits[..end].parse().map_err(|_| format!("the assembly has %{c} without an operand"))?;
        out.push(Piece::Operand(n, modifier));
        rest = &digits[end..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    Ok(out)
}

/// The text of a template with its operands in it.
pub fn expand(machine: Machine, intel: bool, template: &str, operands: &[Operand]) -> Result<String, String> {
    let mut out = String::new();
    for piece in pieces(template)? {
        match piece {
            Piece::Text(t) => out.push_str(t),
            Piece::Operand(n, modifier) => {
                let op =
                    operands.get(n).ok_or_else(|| format!("the assembly names the operand {n}, which is not there"))?;
                let text = match machine {
                    Machine::X86_64 | Machine::I686 => x86(machine, intel, op, modifier),
                    Machine::Aarch64 => a64(op, modifier),
                    Machine::Riscv64 | Machine::Riscv32 => riscv(op, modifier),
                };
                out += &text.ok_or_else(|| {
                    let m = modifier.map_or(String::new(), String::from);
                    format!("the operand %{m}{n} of the assembly cannot be written so")
                })?;
            }
        }
    }
    Ok(out)
}

/// A text in the syntax of Intel without the dollars before its numbers,
/// which LLVM reads there as if they were not (`int $$0x29`, as the standard
/// library of Rust stops a program of Windows).
pub fn without_dollars(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (before, dollars) = rest.split_at(at);
        out.push_str(before);
        rest = dollars.trim_start_matches('$');
        let in_word = out.ends_with(|c: char| c.is_ascii_alphanumeric() || "_.$@".contains(c));
        if in_word || !rest.starts_with(|c: char| c.is_ascii_digit()) {
            out.push_str(&dollars[..dollars.len() - rest.len()]);
        }
    }
    out + rest
}

/// The syntax of AT&T, or of Intel, of a text for x86 that has both:
/// `{att|intel}`. The escapes `%{`, `%|` and `%}` are left as they are.
pub fn dialect(template: &str, intel: bool) -> Result<String, String> {
    let mut out = String::new();
    // The number of the alternative being read, inside braces.
    let mut inside: Option<usize> = None;
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        let keep = inside.is_none_or(|n| n == intel as usize);
        match c {
            '%' => {
                let next = chars.next();
                if keep {
                    out.push(c);
                    out.extend(next);
                }
            }
            '{' if inside.is_none() => inside = Some(0),
            '{' => return Err("the assembly has braces in braces".into()),
            '|' if let Some(n) = inside => inside = Some(n + 1),
            '}' if inside.is_some() => inside = None,
            _ if keep => out.push(c),
            _ => {}
        }
    }
    if inside.is_some() { Err("a brace of the assembly is not closed".into()) } else { Ok(out) }
}

#[cfg(test)]
mod tests {
    use super::{Machine, Operand, expand, without_dollars};

    /// The names of Swift start with a dollar, those of others have spaces.
    #[test]
    fn names_that_are_no_words() {
        for (name, want) in [
            ("word", "incq word+8(%rip)"),
            ("$s4mainWL", "incq \"$s4mainWL\"+8(%rip)"),
            ("two words", "incq \"two words\"+8(%rip)"),
        ] {
            let at = Operand::Symbol { name: name.into(), offset: 8 };
            assert_eq!(expand(Machine::X86_64, false, "incq %0", &[at]).unwrap(), want);
        }
    }

    #[test]
    fn a_number_of_intel_has_no_dollar() {
        assert_eq!(without_dollars("int $$0x29\nmov eax, $5"), "int 0x29\nmov eax, 5");
        for same in ["call a$1", "mov eax, $x", "nop", "$"] {
            assert_eq!(without_dollars(same), same);
        }
    }
}
