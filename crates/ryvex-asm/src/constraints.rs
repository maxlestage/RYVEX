//! The constraints of the operands: those of GNU C (`"=&r"`, `"+m"`,
//! `"0"`, `"cI"`), and those LLVM writes (`"=&{ax}"`, `"=*m"`, `"imr"`).

use crate::Machine;
use ryvex_ir::{AsmClass, AsmPlace};

/// The numbers a constraint takes for a constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub min: i64,
    pub max: i64,
    /// The address of a symbol too.
    pub symbol: bool,
}

impl Range {
    const ANY: Range = Range { min: i64::MIN, max: i64::MAX, symbol: true };

    pub fn has(&self, n: i64) -> bool {
        (self.min..=self.max).contains(&n)
    }
}

/// What an operand may be. Several fields may be there: `"rmi"`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Choice {
    pub register: Option<AsmPlace>,
    pub memory: bool,
    pub constants: Vec<Range>,
    /// The register, or the place, of the output of this number.
    pub tied: Option<u32>,
    /// An output that is a condition of the flags after the statement
    /// (`=@ccz`).
    pub flag: Option<String>,
    /// Two registers of x86 for a value of twice the size (`A`).
    pub pair: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Constraint {
    pub output: bool,
    /// An output that is read too (`+`).
    pub read: bool,
    pub early: bool,
    /// Its address is an argument (`*m` of LLVM).
    pub indirect: bool,
    /// The alternatives, of which all the operands take the same one.
    pub choices: Vec<Choice>,
}

/// Reads a constraint of GNU C.
pub fn gnu(machine: Machine, text: &str) -> Result<Constraint, String> {
    read(machine, text, ',')
}

/// Reads one of the constraints of LLVM, a clobber left out.
pub fn llvm(machine: Machine, text: &str) -> Result<Constraint, String> {
    read(machine, text, '|')
}

fn read(machine: Machine, text: &str, comma: char) -> Result<Constraint, String> {
    let unknown = |what: &str| format!("the constraint {what:?} of an operand of the assembly is not supported");
    let mut c = Constraint { output: false, read: false, early: false, indirect: false, choices: vec![] };
    let mut choice = Choice::default();
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        let whole = rest;
        rest = &rest[ch.len_utf8()..];
        let place = |choice: &mut Choice, p: AsmPlace| {
            // The first of several, but a class of many over one register.
            let better = matches!((&choice.register, &p), (Some(AsmPlace::Fixed(_)), AsmPlace::Class(_)));
            if choice.register.is_none() || better {
                choice.register = Some(p);
            }
        };
        match ch {
            '=' => c.output = true,
            '+' => {
                c.output = true;
                c.read = true;
            }
            '&' => c.early = true,
            '*' if comma == '|' => c.indirect = true,
            // Two operands that may change places, and what guides the
            // choice between alternatives.
            '%' | '*' | '?' | '!' | ' ' | '\t' => {}
            // A comment up to the next alternative.
            '#' => rest = &rest[rest.find(comma).unwrap_or(rest.len())..],
            _ if ch == comma => c.choices.push(std::mem::take(&mut choice)),
            '0'..='9' => {
                let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
                choice.tied = Some(whole[..end + 1].parse().map_err(|_| unknown(text))?);
                rest = &rest[end..];
            }
            '{' => {
                let end = rest.find('}').ok_or_else(|| unknown(text))?;
                let name = &rest[..end];
                rest = &rest[end + 1..];
                if let Some(cc) = name.strip_prefix("@cc") {
                    choice.flag = Some(cc.to_string());
                    continue;
                }
                if crate::assign::register(machine, name).is_none() {
                    return Err(unknown(text));
                }
                place(&mut choice, AsmPlace::Fixed(name.to_string()));
            }
            '@' => {
                let cc = rest.strip_prefix("cc").ok_or_else(|| unknown(text))?;
                choice.flag = Some(cc.to_string());
                rest = "";
            }
            'm' | 'o' | 'V' | '<' | '>' => choice.memory = true,
            'i' | 'n' | 's' => {
                let symbol = ch != 'n';
                choice.constants.push(Range { symbol, ..Range::ANY });
            }
            'g' | 'X' => {
                place(&mut choice, AsmPlace::Class(AsmClass::Int));
                choice.memory = true;
                choice.constants.push(Range::ANY);
            }
            'r' | 'p' => place(&mut choice, AsmPlace::Class(AsmClass::Int)),
            _ => {
                // A letter that begins one of several: `Yz`, `^Yz`.
                let letters = whole.trim_start_matches('^');
                let used =
                    if machine.is_x86() { x86(machine, letters, &mut choice) } else { a64(letters, &mut choice) };
                let used = used.ok_or_else(|| unknown(text))?;
                rest = &letters[used..];
            }
        }
    }
    c.choices.push(choice);
    let empty = |c: &Choice| {
        c.register.is_none() && !c.memory && c.constants.is_empty() && c.tied.is_none() && c.flag.is_none() && !c.pair
    };
    if c.choices.iter().any(empty) {
        return Err(unknown(text));
    }
    Ok(c)
}

/// The letters of x86 at the start of a text: how many are used.
fn x86(machine: Machine, text: &str, c: &mut Choice) -> Option<usize> {
    let fixed = |n: &str| Some(AsmPlace::Fixed(n.into()));
    let range = |min, max| Some(Range { min, max, symbol: false });
    let first = text.chars().next()?;
    let (place, constant) = match first {
        'a' => (fixed("eax"), None),
        'b' => (fixed("ebx"), None),
        'c' => (fixed("ecx"), None),
        'd' => (fixed("edx"), None),
        'S' => (fixed("esi"), None),
        'D' => (fixed("edi"), None),
        // Those with a name for their low byte.
        'q' if machine == Machine::I686 => (Some(AsmPlace::Class(AsmClass::Byte)), None),
        'q' => (Some(AsmPlace::Class(AsmClass::Int)), None),
        'Q' => (Some(AsmPlace::Class(AsmClass::Byte)), None),
        'R' => (Some(AsmPlace::Class(AsmClass::Legacy)), None),
        'l' => (Some(AsmPlace::Class(AsmClass::Int)), None),
        'x' | 'v' => (Some(AsmPlace::Class(AsmClass::Vector)), None),
        'Y' => {
            let place = match text.as_bytes().get(1)? {
                b'z' | b'0' => fixed("xmm0"),
                b'i' | b't' | b'2' => Some(AsmPlace::Class(AsmClass::Vector)),
                _ => return None,
            };
            c.register = c.register.take().or(place);
            return Some(2);
        }
        'I' => (None, range(0, 31)),
        'J' => (None, range(0, 63)),
        'K' => (None, range(-128, 127)),
        'M' => (None, range(0, 3)),
        'N' => (None, range(0, 255)),
        'O' => (None, range(0, 127)),
        'e' => (None, Some(Range { min: i64::from(i32::MIN), max: i64::from(i32::MAX), symbol: true })),
        'Z' => (None, range(0, i64::from(u32::MAX))),
        'A' => {
            c.pair = true;
            return Some(1);
        }
        _ => return None,
    };
    if let Some(p) = place {
        let better = matches!((&c.register, &p), (Some(AsmPlace::Fixed(_)), AsmPlace::Class(_)));
        if c.register.is_none() || better {
            c.register = Some(p);
        }
    }
    c.constants.extend(constant);
    Some(1)
}

/// The letters of AArch64.
fn a64(text: &str, c: &mut Choice) -> Option<usize> {
    let class = |c: AsmClass| Some(AsmPlace::Class(c));
    let range = |min, max| Some(Range { min, max, symbol: false });
    let (place, constant) = match text.chars().next()? {
        'w' => (class(AsmClass::Vector), None),
        'x' => (class(AsmClass::VectorLow), None),
        'y' => (class(AsmClass::VectorFirst), None),
        'Q' => {
            c.memory = true;
            return Some(1);
        }
        'U' if text.starts_with("Ump") => {
            c.memory = true;
            return Some(3);
        }
        'I' => (None, range(0, 4095)),
        'J' => (None, range(-4095, -1)),
        'Z' => (None, range(0, 0)),
        'S' => (None, Some(Range { min: 0, max: -1, symbol: true })),
        // The immediates of the logical instructions and of `mov`: which
        // numbers they are is a rule, not a range, so that a register is
        // taken where there is a choice.
        'K' | 'L' | 'M' | 'N' => {
            if c.register.is_none() && !text[1..].contains('r') {
                c.constants.push(Range { symbol: false, ..Range::ANY });
            }
            return Some(1);
        }
        _ => return None,
    };
    if c.register.is_none() {
        c.register = place;
    }
    c.constants.extend(constant);
    Some(1)
}
