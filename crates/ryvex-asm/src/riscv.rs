//! The assembler of RISC-V, of 64 bits and of 32: what a processor of Linux
//! has (`rv64gc`), and the extensions that `.option arch` asks for. The
//! vectors, and what this module does not know, are refused.

pub mod compress;
mod insn;
pub mod names;
mod numbers;
mod table;

use crate::source::{Expr, Fix, FixKind, Form, Item, Result, Source, Syntax, split_operands};
use names::Set;
use numbers::Step;
use std::collections::HashMap;
use std::sync::OnceLock;
use table::{On, ROWS, Row, WITH_NUMBER};

/// The kind of the section `.riscv.attributes`.
pub const ATTRIBUTES: u32 = 0x7000_0003;

/// The part of an instruction that the address of a symbol goes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// The distance of `beq`, of `jal`, of `c.beqz`, of `c.j`.
    Branch,
    Jump,
    ShortBranch,
    ShortJump,
    /// `auipc` and `jalr`, one after the other.
    Call,
    /// The upper 20 bits, of `lui` and `auipc`.
    High,
    /// The low 12 bits, of `addi` and of a load, and of a store.
    Low,
    LowStore,
    /// Nothing in the instruction: a mark for the linker, on the `add` of
    /// the thread pointer, and on the call of a descriptor.
    Mark,
    /// The bytes an alignment may need.
    Align,
}

impl Field {
    /// The distances that fit: the first one, and the first one past them.
    pub fn reach(self) -> (i64, i64) {
        let bits = match self {
            Field::ShortBranch => 8,
            Field::ShortJump => 11,
            Field::Branch => 12,
            Field::Jump => 20,
            _ => 31,
        };
        (-(1 << bits), 1 << bits)
    }

    pub fn is_jump(self) -> bool {
        matches!(self, Field::Branch | Field::Jump | Field::ShortBranch | Field::ShortJump | Field::Call)
    }

    /// The bits of a value, to add to those of the instruction. Of `Call`,
    /// those of its two instructions.
    pub fn bits(self, value: i64) -> Result<u64> {
        let far = || Err("a label too far away".to_string());
        let part = |from: u32, n: u32, to: u32| (value as u64 >> from & ((1 << n) - 1)) << to;
        let (first, past) = self.reach();
        if self.is_jump() && self != Field::Call {
            if !(first..past).contains(&value) {
                return far();
            }
            if value & 1 != 0 {
                return Err("a label at an odd place".into());
            }
        }
        let high = |v: i64| -> Result<u64> {
            let upper = v.wrapping_add(0x800) >> 12;
            // The register gets 32 bits with their sign.
            if !(-0x8_0000..0x8_0000).contains(&upper) {
                return Err("a value that does not fit 32 bits".into());
            }
            Ok((upper as u64 & 0xf_ffff) << 12)
        };
        Ok(match self {
            Field::Branch => part(12, 1, 31) | part(5, 6, 25) | part(1, 4, 8) | part(11, 1, 7),
            Field::Jump => part(20, 1, 31) | part(1, 10, 21) | part(11, 1, 20) | part(12, 8, 12),
            Field::ShortBranch => part(8, 1, 12) | part(3, 2, 10) | part(6, 2, 5) | part(1, 2, 3) | part(5, 1, 2),
            Field::ShortJump => {
                let low = part(5, 1, 2) | part(1, 3, 3) | part(7, 1, 6) | part(6, 1, 7) | part(10, 1, 8);
                low | part(8, 2, 9) | part(4, 1, 11) | part(11, 1, 12)
            }
            Field::Call => high(value)? | part(0, 12, 52),
            Field::High => high(value)?,
            Field::Low => part(0, 12, 20),
            Field::LowStore => part(5, 7, 25) | part(0, 5, 7),
            Field::Mark | Field::Align => 0,
        })
    }

    /// How many bytes hold those bits.
    pub fn size(self) -> usize {
        match self {
            Field::ShortBranch | Field::ShortJump => 2,
            Field::Call => 8,
            Field::Mark | Field::Align => 0,
            _ => 4,
        }
    }
}

/// What `%...(symbol)` asks for, the instructions that take it, and its
/// relocation. Of those of `Low`, that of a store is the next one but for
/// the descriptors.
const ASKED: [(&str, Field, u32); 15] = [
    ("hi", Field::High, 26),
    ("pcrel_hi", Field::High, 23),
    ("got_pcrel_hi", Field::High, 20),
    ("tls_ie_pcrel_hi", Field::High, 21),
    ("tls_gd_pcrel_hi", Field::High, 22),
    ("tprel_hi", Field::High, 29),
    ("tlsdesc_hi", Field::High, 62),
    ("lo", Field::Low, 27),
    ("pcrel_lo", Field::Low, 24),
    ("tprel_lo", Field::Low, 30),
    ("tlsdesc_load_lo", Field::Low, 63),
    ("tlsdesc_add_lo", Field::Low, 64),
    ("tprel_add", Field::Mark, 32),
    ("tlsdesc_call", Field::Mark, 65),
    ("align", Field::Align, 43),
];

/// The relocation of a field.
pub fn relocation(field: Field, how: Option<&str>) -> Option<u32> {
    match (field, how) {
        (Field::Branch, None) => Some(16),
        (Field::Jump, None | Some("PLT")) => Some(17),
        (Field::ShortBranch, None) => Some(44),
        (Field::ShortJump, None) => Some(45),
        (Field::Call, None | Some("PLT")) => Some(19),
        (Field::Align, None) => Some(43),
        (Field::LowStore, how) => match how? {
            "lo" => Some(28),
            "pcrel_lo" => Some(25),
            "tprel_lo" => Some(31),
            _ => None,
        },
        (_, how) => ASKED.iter().find(|a| Some(a.0) == how && a.1 == field).map(|a| a.2),
    }
}

/// Who reads the instructions: what decides whether the linker may make the
/// code shorter, and whether the instructions are made short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// A statement in a function, or the assembly of a unit in another
    /// language: what is around has counted its bytes.
    Inside,
    /// A whole file.
    File,
}

/// What `.option` chooses.
#[derive(Clone, Debug)]
struct State {
    set: Set,
    /// Instructions get their form of 16 bits where they have one.
    short: bool,
    /// The linker may change the code.
    loose: bool,
    /// `la` reads the address from a table.
    pic: bool,
}

pub struct Riscv {
    rv32: bool,
    place: Use,
    now: State,
    saved: Vec<State>,
    /// How many `auipc` this module wrote a label for.
    labels: u32,
    /// What `.attribute` says, by its number.
    attributes: Vec<(u32, Attribute)>,
    /// The short instructions were allowed somewhere.
    had_short: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Attribute {
    Number(u64),
    Text(String),
}

fn wrong<T>() -> Result<T> {
    Err("operands that this instruction does not take, or that this assembler does not know for it".into())
}

/// The rows of a name.
fn rows(name: &str) -> &'static [usize] {
    static BY_NAME: OnceLock<HashMap<&str, Vec<usize>>> = OnceLock::new();
    let all = BY_NAME.get_or_init(|| {
        let mut all: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, r) in ROWS.iter().enumerate() {
            all.entry(r.name).or_default().push(i);
        }
        all
    });
    all.get(name).map_or(&[], |v| v)
}

fn register(text: &str) -> Result<u32> {
    names::integer(text).ok_or_else(|| format!("{text:?} is no integer register"))
}

fn float(text: &str) -> Result<u32> {
    names::float(text).ok_or_else(|| format!("{text:?} is no register of numbers with a point"))
}

/// `8(sp)`: the offset, and the register.
fn memory(text: &str) -> Option<(&str, u32)> {
    let inner = text.strip_suffix(')')?;
    let open = inner.rfind('(')?;
    let register = names::integer(inner[open + 1..].trim())?;
    Some((inner[..open].trim(), register))
}

/// `%hi(name + 4)`: what is asked, and of what.
fn asked(text: &str, src: &Source) -> Result<Option<(&'static str, Field, Expr)>> {
    let Some(rest) = text.trim().strip_prefix('%') else { return Ok(None) };
    let unknown = || format!("the relocation {text} is not known");
    let (name, rest) = rest.split_once('(').ok_or_else(unknown)?;
    let inner = rest.strip_suffix(')').ok_or_else(unknown)?;
    let &(how, field, _) = ASKED.iter().find(|a| a.0 == name.trim() && a.1 != Field::Align).ok_or_else(unknown)?;
    let mut e = src.expr(inner)?;
    if e.how.is_some() || e.minus.is_some() || e.plus.is_none() && !matches!(how, "hi" | "lo") {
        return Err(format!("{text} is not the address of a symbol"));
    }
    if how == "pcrel_lo" && e.number != 0 {
        return Err("%pcrel_lo is of the label of an auipc, with nothing added".into());
    }
    e.how = Some(how);
    Ok(Some((how, field, e)))
}

/// An instruction being made, with the symbol it names.
struct Made {
    word: u32,
    fix: Option<(Field, Expr)>,
}

impl Riscv {
    pub fn new(rv32: bool, place: Use) -> Riscv {
        let file = place == Use::File;
        // As the code of the unit it is in, or as the build says of a file.
        let short = ryvex_codegen::cpu::compressed();
        let set = names::usual(rv32);
        let set = if short { set } else { names::without(set, names::C | names::ZCA) };
        let now = State { set, short, loose: file, pic: true };
        Riscv { rv32, place, now, saved: vec![], labels: 0, attributes: vec![], had_short: short }
    }

    fn has(&self, any_of: Set) -> bool {
        // `pause` is nothing for the processors that do not know it, and
        // programs have it in their loops that wait.
        let hint = self.place == Use::Inside && any_of == names::ZIHINTPAUSE;
        any_of == 0 || hint || self.now.set & any_of != 0
    }

    /// Refuses what needs an extension that is not there.
    fn wants(&self, any_of: Set) -> Result<()> {
        if self.has(any_of) {
            return Ok(());
        }
        let names: Vec<_> = names::names(any_of).collect();
        Err(format!("this needs the extension {} (.option arch, +{})", names.join(" or "), names[0]))
    }

    /// Writes an instruction, short where that is asked and possible.
    fn put(&self, word: u32, src: &mut Source) {
        let short = compress::forms(word, self.now.set, self.rv32);
        match short.first().filter(|_| self.now.short) {
            Some((_, s)) => src.bytes(s.to_le_bytes().to_vec(), vec![]),
            None => src.bytes(word.to_le_bytes().to_vec(), vec![]),
        }
    }

    /// Writes an instruction with the symbol it names. The linker may change
    /// it but where it reads a table or calls what describes a variable of a
    /// thread, as clang has it.
    fn put_with(&self, made: Made, src: &mut Source) {
        let Some((field, value)) = made.fix else { return self.put(made.word, src) };
        let tables = ["got_pcrel_hi", "tls_ie_pcrel_hi", "tls_gd_pcrel_hi"];
        let table = value.how.is_some_and(|h| tables.contains(&h) || h.starts_with("tlsdesc"));
        let fix = Fix { at: 0, kind: FixKind::Riscv(field, self.now.loose && !table), value };
        src.bytes(made.word.to_le_bytes().to_vec(), vec![fix]);
    }

    /// `auipc` of a symbol, then an instruction that takes the rest of the
    /// address, whose bits and field are given.
    fn pair(&mut self, how: &'static str, e: Expr, by: u32, then: u32, field: Field, src: &mut Source) {
        self.labels += 1;
        let label = format!("pcrel#{}", self.labels);
        src.items.push(Item::Label(label.clone()));
        let value = Expr { how: Some(how), ..e };
        self.put_with(Made { word: 0x17 | by << 7, fix: Some((Field::High, value)) }, src);
        let low = Expr { plus: Some(label), how: Some("pcrel_lo"), ..Expr::default() };
        self.put_with(Made { word: then | by << 15, fix: Some((field, low)) }, src);
    }

    /// The address of a symbol, that `la` and the others want.
    fn address(&self, text: &str, src: &Source) -> Result<Expr> {
        let e = src.expr(text)?;
        if e.plus.is_none() || e.minus.is_some() || e.how.is_some() {
            return Err(format!("{text:?} is not the address of a symbol"));
        }
        Ok(e)
    }

    /// Where a jump goes: a symbol, maybe with `@plt`.
    fn target(&self, text: &str, src: &Source) -> Result<Expr> {
        let bare = text.strip_suffix("@plt").or(text.strip_suffix("@PLT")).unwrap_or(text);
        let e = src.expr(bare)?;
        if e.plus.is_none() && e.minus.is_none() {
            // An address for GNU as, a distance for clang.
            return Err(format!("{text:?} is a number: write the place it goes to as a label, or as . + n"));
        }
        if e.minus.is_some() || e.how.is_some() {
            return Err(format!("{text:?} is not the address of a symbol"));
        }
        Ok(e)
    }

    /// A branch to a label: short where `short` allows it, plain, or around
    /// a jump.
    fn branch(&self, word: u32, to: Expr, short: bool, src: &mut Source) {
        let form = |bytes: Vec<u8>, at, field| Form { bytes, at, field };
        let mut forms = vec![];
        let of = |w: u32| compress::branch(w, self.now.set).filter(|_| short);
        // The form of 16 bits, and what it becomes, have the zero last.
        let first = word >> 15 & 31;
        let word = if of(word).is_some() && first == 0 { word & !(31 << 20) | (word >> 20 & 31) << 15 } else { word };
        if let Some(s) = of(word) {
            forms.push(form(s.to_le_bytes().to_vec(), 0, Field::ShortBranch));
        }
        forms.push(form(word.to_le_bytes().to_vec(), 0, Field::Branch));
        // The opposite one, over a jump.
        let not = word ^ 1 << 12;
        let mut long = match of(not) {
            Some(s) => (s | Field::ShortBranch.bits(6).expect("near") as u16).to_le_bytes().to_vec(),
            None => (not | Field::Branch.bits(8).expect("near") as u32).to_le_bytes().to_vec(),
        };
        let at = long.len();
        long.extend(0x6fu32.to_le_bytes());
        forms.push(form(long, at, Field::Jump));
        src.items.push(Item::Branch { forms, to });
    }

    /// `jal`, or `c.j` and `c.jal`.
    fn jump(&self, rd: u32, to: Expr, may_be_short: bool, src: &mut Source) {
        let mut forms = vec![];
        let short = match rd {
            0 => Some(0xa001u16),
            1 if self.rv32 => Some(0x2001),
            _ => None,
        };
        if let Some(s) = short.filter(|_| may_be_short && self.has(names::ZCA)) {
            forms.push(Form { bytes: s.to_le_bytes().to_vec(), at: 0, field: Field::ShortJump });
        }
        let word = 0x6f | rd << 7;
        forms.push(Form { bytes: word.to_le_bytes().to_vec(), at: 0, field: Field::Jump });
        src.items.push(Item::Branch { forms, to });
    }

    /// `auipc` and `jalr`, through the register `by`.
    fn call(&self, link: u32, by: u32, text: &str, src: &mut Source) -> Result<()> {
        let value = self.target(text, src)?;
        let mut bytes = (0x17 | by << 7).to_le_bytes().to_vec();
        bytes.extend((0x67 | by << 15 | link << 7).to_le_bytes());
        src.bytes(bytes, vec![Fix { at: 0, kind: FixKind::Riscv(Field::Call, self.now.loose), value }]);
        Ok(())
    }

    fn number_into(&self, rd: u32, n: i64, src: &mut Source) {
        let mut from = 0;
        for step in numbers::steps(n, self.rv32) {
            let imm = |i: i32| (i as u32) << 20;
            let word = match step {
                Step::Upper(u) => u << 12 | 0x37,
                Step::Add(i) => imm(i) | from << 15 | 0x13,
                Step::AddWord(i) => imm(i) | from << 15 | 0x1b,
                Step::Left(n) => n << 20 | from << 15 | 0x1013,
                Step::Right(n) => n << 20 | from << 15 | 0x5013,
                Step::Flip => imm(-1) | from << 15 | 0x4013,
            };
            self.put(word | rd << 7, src);
            from = rd;
        }
    }

    /// A number between two bounds, both allowed.
    fn within(&self, text: &str, low: i64, high: i64, src: &Source) -> Result<i64> {
        let n = src.number(text)?;
        if n < low || n > high {
            return Err(format!("{text} is not between {low} and {high}"));
        }
        Ok(n)
    }

    /// The 12 bits of a number or of a part of an address.
    fn low(&self, text: &str, field: Field, src: &Source, made: &mut Made) -> Result<()> {
        if let Some((how, of, e)) = asked(text, src)? {
            if of != Field::Low || relocation(field, Some(how)).is_none() {
                return Err(format!("%{how} is not for this instruction"));
            }
            made.fix = Some((field, e));
            return Ok(());
        }
        let n = if text.is_empty() { 0 } else { self.within(text, -2048, 2047, src)? };
        made.word |= field.bits(n)? as u32;
        Ok(())
    }

    /// One operand of a row.
    fn operand(&self, letter: char, text: &str, made: &mut Made, src: &Source) -> Result<()> {
        let w = &mut made.word;
        match letter {
            'd' => *w |= register(text)? << 7,
            's' => *w |= register(text)? << 15,
            't' => *w |= register(text)? << 20,
            'D' => *w |= float(text)? << 7,
            'S' => *w |= float(text)? << 15,
            'T' => *w |= float(text)? << 20,
            'R' => *w |= float(text)? << 27,
            'o' => *w |= float(text)? << 15 | float(text)? << 20,
            'i' => self.low(text, Field::Low, src, made)?,
            'x' => *w |= (self.within(text, 0, if self.rv32 { 31 } else { 63 }, src)? as u32) << 20,
            '5' => *w |= (self.within(text, 0, 31, src)? as u32) << 20,
            'u' => match asked(text, src)? {
                Some((how, Field::High, e)) if (*w & 0x7f == 0x37) == matches!(how, "hi" | "tprel_hi") => {
                    made.fix = Some((Field::High, e));
                }
                Some((how, ..)) => return Err(format!("%{how} is not for this instruction")),
                None => *w |= (self.within(text, 0, 0xf_ffff, src)? as u32) << 12,
            },
            'm' | 'w' => {
                let (offset, base) = memory(text).ok_or_else(|| format!("{text:?} is no offset(register)"))?;
                *w |= base << 15;
                self.low(offset, if letter == 'm' { Field::Low } else { Field::LowStore }, src, made)?;
            }
            '0' | 'l' => {
                let (offset, base) = memory(text).ok_or_else(|| format!("{text:?} is no (register)"))?;
                *w |= base << 15;
                let n = if offset.is_empty() && letter == '0' { 0 } else { self.within(offset, -2048, 2047, src)? };
                if letter == '0' && n != 0 || n % 32 != 0 {
                    return Err(format!("the offset of {text} is not one this instruction takes"));
                }
                // The five low bits say which instruction it is.
                *w |= Field::LowStore.bits(n)? as u32;
            }
            'r' | 'e' => {
                *w |= names::rounding(text).ok_or_else(|| format!("{text:?} is no rounding mode"))? << 12;
            }
            'c' => {
                let n = match names::csr(text, self.rv32) {
                    Some(n) => n,
                    None if text.starts_with(|c: char| c.is_ascii_digit() || c == '(') => {
                        self.within(text, 0, 0xfff, src)? as u32
                    }
                    None => match src.number(text) {
                        Ok(n @ 0..=0xfff) => n as u32,
                        _ => return Err(format!("the register {text} of the system is not known")),
                    },
                };
                *w |= n << 20;
            }
            'z' => *w |= (self.within(text, 0, 31, src)? as u32) << 15,
            '2' => *w |= (self.within(text, 0, 3, src)? as u32) << 30,
            'n' => *w |= (self.within(text, 0, 10, src)? as u32) << 20,
            _ => unreachable!("no such letter"),
        }
        Ok(())
    }

    /// An instruction of the table.
    fn row(&mut self, row: &Row, operands: &[&str], src: &mut Source) -> Result<()> {
        self.wants(row.any_of)?;
        let mut made = Made { word: row.bits, fix: None };
        let mut given = operands.iter();
        for letter in row.operands.chars() {
            match (letter, given.next()) {
                // The mode of the processor, or none.
                ('r', None) => made.word |= 7 << 12,
                ('e', None) => {}
                (_, None) => return wrong(),
                ('b', Some(o)) => {
                    let to = self.target(o, src)?;
                    if given.next().is_some() {
                        return wrong();
                    }
                    self.branch(made.word, to, self.now.short, src);
                    return Ok(());
                }
                (_, Some(o)) => self.operand(letter, o, &mut made, src)?,
            }
        }
        if given.next().is_some() {
            return wrong();
        }
        self.put_with(made, src);
        Ok(())
    }

    /// The instruction of a name, for these operands.
    fn named(&mut self, name: &str, operands: &[&str], src: &mut Source) -> Result<bool> {
        // `add a0, a0, 5` is `addi`.
        let name = match (WITH_NUMBER.iter().find(|w| w.0 == name), operands.last()) {
            (Some((_, other)), Some(last)) if operands.len() > 1 && names::integer(last).is_none() => other,
            _ => name,
        };
        let on = if self.rv32 { On::Only32 } else { On::Only64 };
        let all = rows(name);
        if let Some(&i) = all.iter().find(|&&i| ROWS[i].on == On::Both || ROWS[i].on == on) {
            self.row(&ROWS[i], operands, src)?;
            return Ok(true);
        }
        if !all.is_empty() {
            let bits = if self.rv32 { 64 } else { 32 };
            return Err(format!("{name} is an instruction of the machines of {bits} bits"));
        }
        // The order of an atomic instruction.
        for (end, bits) in [(".aqrl", 3), (".aq", 2), (".rl", 1)] {
            let Some(row) = name.strip_suffix(end).and_then(|n| rows(n).first()).map(|&i| &ROWS[i]) else { continue };
            if row.bits & 0x7f != 0x2f || row.on != On::Both && row.on != on {
                continue;
            }
            self.row(&Row { bits: row.bits | bits << 25, ..*row }, operands, src)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// `fence rw, w`.
    fn fence(&self, operands: &[&str], src: &mut Source) -> Result<()> {
        let set = |text: &str| -> Result<u32> {
            let mut bits = 0u32;
            for c in text.chars() {
                let bit = "wroi".find(c).map(|i| 1 << i).unwrap_or(0);
                // In the order i, o, r, w.
                if bit == 0 || bits != 0 && bit >= bits.isolate_lowest_one() {
                    return Err(format!("{text:?} is no part of iorw"));
                }
                bits |= bit;
            }
            if bits == 0 { wrong() } else { Ok(bits) }
        };
        let (before, after) = match operands {
            [] => (15, 15),
            [p, s] => (set(p)?, set(s)?),
            _ => return wrong(),
        };
        self.put(before << 24 | after << 20 | 0x0f, src);
        Ok(())
    }

    /// `jalr` and `jr`, however their operands are written.
    fn through(&mut self, name: &str, operands: &[&str], src: &mut Source) -> Result<()> {
        // The last operand may be a mark for the linker.
        let (operands, mark) = match operands {
            [rest @ .., last] if last.starts_with("%tlsdesc_call") => (rest, asked(last, src)?),
            _ => (operands, None),
        };
        let plain = |t: &str| names::integer(t);
        let (rd, base, offset) = match *operands {
            _ if name == "jr" => match *operands {
                [o] => match (plain(o), memory(o)) {
                    (Some(r), _) => (0, r, ""),
                    (_, Some((offset, r))) => (0, r, offset),
                    _ => return wrong(),
                },
                [r, offset] => (0, register(r)?, offset),
                _ => return wrong(),
            },
            [o] => match (plain(o), memory(o)) {
                (Some(r), _) => (1, r, ""),
                (_, Some((offset, r))) => (1, r, offset),
                _ => return wrong(),
            },
            [a, b] => match (plain(b), memory(b)) {
                (Some(r), _) => (register(a)?, r, ""),
                (_, Some((offset, r))) => (register(a)?, r, offset),
                _ => (1, register(a)?, b),
            },
            [a, b, offset] => (register(a)?, register(b)?, offset),
            _ => return wrong(),
        };
        let mut made = Made { word: 0x67 | rd << 7 | base << 15, fix: None };
        self.low(offset, Field::Low, src, &mut made)?;
        if let Some((_, field, e)) = mark {
            if made.fix.is_some() {
                return wrong();
            }
            made.fix = Some((field, e));
        }
        self.put_with(made, src);
        Ok(())
    }

    /// The instructions that stand for others, or that are written in more
    /// than one way. False: `name` is none of them.
    fn special(&mut self, name: &str, operands: &[&str], src: &mut Source) -> Result<bool> {
        let shifts = |by: u32, right: u32| (by << 20 | 0x1013, by << 20 | right);
        let bits = if self.rv32 { 32 } else { 64 };
        const LOGICAL: u32 = 0x5013;
        const SIGNED: u32 = 0x4000_5013;
        match (name, operands) {
            ("li", [rd, n]) => {
                let (rd, n) = (register(rd)?, src.number(n)?);
                if self.rv32 && i32::try_from(n).is_err() && u32::try_from(n).is_err() {
                    return Err(format!("{n} does not fit 32 bits"));
                }
                self.number_into(rd, n, src);
            }
            ("la" | "lla" | "lga" | "la.tls.ie" | "la.tls.gd", [rd, symbol]) => {
                let rd = register(rd)?;
                if name != "lga"
                    && !name.starts_with("la.")
                    && let Some(n) = src.expr(symbol)?.constant()
                {
                    if i32::try_from(n).is_err() && !(self.rv32 && u32::try_from(n).is_ok()) {
                        return Err(format!("{symbol} is too far to be an address there"));
                    }
                    self.number_into(rd, n, src);
                    return Ok(true);
                }
                let e = self.address(symbol, src)?;
                // A word of the table, `ld` or `lw`.
                let load = if self.rv32 { 0x2003 } else { 0x3003 };
                let (how, then) = match name {
                    "lla" => ("pcrel_hi", 0x13),
                    "la" if !self.now.pic => ("pcrel_hi", 0x13),
                    "la.tls.ie" => ("tls_ie_pcrel_hi", load),
                    "la.tls.gd" => ("tls_gd_pcrel_hi", 0x13),
                    _ => ("got_pcrel_hi", load),
                };
                self.pair(how, e, rd, then | rd << 7, Field::Low, src);
            }
            ("call", [symbol]) => self.call(1, 1, symbol, src)?,
            ("call", [rd, symbol]) => {
                let rd = register(rd)?;
                self.call(rd, rd, symbol, src)?;
            }
            ("tail", [symbol]) => self.call(0, 6, symbol, src)?,
            ("jump", [symbol, by]) => self.call(0, register(by)?, symbol, src)?,
            ("j", [to]) => {
                let to = self.target(to, src)?;
                self.jump(0, to, self.now.short, src);
            }
            ("jal", [to]) => {
                let to = self.target(to, src)?;
                self.jump(1, to, self.now.short, src);
            }
            ("jal", [rd, to]) => {
                let (rd, to) = (register(rd)?, self.target(to, src)?);
                self.jump(rd, to, self.now.short, src);
            }
            // The short one is no form of the long one, which writes to a
            // register that cannot be written.
            ("unimp", []) if self.now.short => src.bytes(vec![0; 2], vec![]),
            ("jalr" | "jr", _) => self.through(name, operands, src)?,
            ("fence", _) => self.fence(operands, src)?,
            ("sfence.vma" | "hfence.vvma" | "hfence.gvma", _) => {
                let word = match name {
                    "sfence.vma" => 0x1200_0073,
                    "hfence.vvma" => 0x2200_0073,
                    _ => 0x6200_0073,
                };
                if name != "sfence.vma" {
                    self.wants(names::H)?;
                }
                let (a, b) = match operands {
                    [] => (0, 0),
                    [a] => (register(a)?, 0),
                    [a, b] => (register(a)?, register(b)?),
                    _ => return wrong(),
                };
                self.put(word | a << 15 | b << 20, src);
            }
            // What the instruction does, for the linker.
            ("add", [rd, a, b, mark]) => {
                let Some((_, Field::Mark, e)) = asked(mark, src)?.filter(|m| m.0 == "tprel_add") else {
                    return wrong();
                };
                let word = 0x33 | register(rd)? << 7 | register(a)? << 15 | register(b)? << 20;
                self.put_with(Made { word, fix: Some((Field::Mark, e)) }, src);
            }
            ("fscsr" | "fssr" | "fsrm" | "fsflags", _) => {
                self.wants(names::F)?;
                let csr = match name {
                    "fsflags" => 1,
                    "fsrm" => 2,
                    _ => 3,
                };
                let (rd, rs) = match operands {
                    [rs] => (0, register(rs)?),
                    [rd, rs] => (register(rd)?, register(rs)?),
                    _ => return wrong(),
                };
                self.put(csr << 20 | rs << 15 | 1 << 12 | rd << 7 | 0x73, src);
            }
            ("fsrmi" | "fsflagsi", _) => {
                self.wants(names::F)?;
                let (rd, n) = match operands {
                    [n] => (0, n),
                    [rd, n] => (register(rd)?, n),
                    _ => return wrong(),
                };
                let n = self.within(n, 0, 31, src)? as u32;
                self.put(if name == "fsrmi" { 2 } else { 1 } << 20 | n << 15 | 5 << 12 | rd << 7 | 0x73, src);
            }
            ("sext.b" | "sext.h" | "zext.h" | "zext.w", [rd, rs]) if name != "zext.w" || !self.rv32 => {
                let (rd, rs) = (register(rd)?, register(rs)?);
                let one = match name {
                    "sext.b" => (names::ZBB, 0x6040_1013),
                    "sext.h" => (names::ZBB, 0x6050_1013),
                    "zext.h" if self.rv32 => (names::ZBB | names::ZBKB, 0x0800_4033),
                    "zext.h" => (names::ZBB | names::ZBKB, 0x0800_403b),
                    _ => (names::ZBA, 0x0800_003b),
                };
                if self.has(one.0) {
                    self.put(one.1 | rd << 7 | rs << 15, src);
                    return Ok(true);
                }
                let (left, right) = match name {
                    "sext.b" => shifts(bits - 8, SIGNED),
                    "sext.h" => shifts(bits - 16, SIGNED),
                    "zext.h" => shifts(bits - 16, LOGICAL),
                    _ => shifts(32, LOGICAL),
                };
                self.put(left | rd << 7 | rs << 15, src);
                self.put(right | rd << 7 | rd << 15, src);
            }
            // A load or a store of a symbol.
            (_, [r, symbol, rest @ ..]) if rows(name).len() == 1 => {
                let row = &ROWS[rows(name)[0]];
                let store = match row.operands {
                    "dm" | "Dm" => false,
                    "tw" | "Tw" => true,
                    _ => return Ok(false),
                };
                if memory(symbol).is_some() || symbol.trim().starts_with('%') {
                    return Ok(false);
                }
                if row.on == On::Only64 && self.rv32 {
                    return Ok(false);
                }
                self.wants(row.any_of)?;
                let e = self.address(symbol, src)?;
                let point = row.operands.starts_with(['D', 'T']);
                let r = if point { float(r)? } else { register(r)? };
                let by = match rest {
                    [] if !store && !point => r,
                    [by] if store || point => register(by)?,
                    _ => return Err("a register to compute the address in is the last operand".into()),
                };
                let (at, field) = if store { (20, Field::LowStore) } else { (7, Field::Low) };
                self.pair("pcrel_hi", e, by, row.bits | r << at, field, src);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// An instruction written in its form of 16 bits, `name` without `c.`.
    fn short(&mut self, name: &str, operands: &[&str], src: &mut Source) -> Result<()> {
        self.wants(names::ZCA)?;
        let write = |s: u16, src: &mut Source| src.bytes(s.to_le_bytes().to_vec(), vec![]);
        match (name, operands) {
            ("nop", []) => {
                write(0x0001, src);
            }
            ("ebreak", []) => {
                write(0x9002, src);
            }
            ("unimp", []) => {
                write(0, src);
            }
            // As clang has them: long all the same where they do not reach.
            ("j", [to]) => {
                let to = self.target(to, src)?;
                self.jump(0, to, true, src);
            }
            ("jal", [to]) if self.rv32 => {
                let to = self.target(to, src)?;
                self.jump(1, to, true, src);
            }
            ("beqz" | "bnez", [r, to]) => {
                let r = register(r)?;
                if !(8..16).contains(&r) {
                    return Err("this instruction takes the registers x8 to x15".into());
                }
                let word = if name == "beqz" { 0x63 } else { 0x1063 };
                let to = self.target(to, src)?;
                self.branch(word | r << 15, to, true, src);
            }
            _ => {
                let word = self.long_of(name, operands, src)?;
                let forms = compress::forms(word, self.now.set, self.rv32);
                let Some((_, bits)) = forms.iter().find(|f| f.0 == name) else {
                    return Err("operands that the form of 16 bits does not have".into());
                };
                write(*bits, src);
            }
        }
        self.had_short = true;
        Ok(())
    }

    /// The instruction of 32 bits that does what `c.name` does.
    fn long_of(&self, name: &str, operands: &[&str], src: &Source) -> Result<u32> {
        let row = |name: &str| rows(name).first().map(|&i| &ROWS[i]);
        // The two operands of most of them are three.
        let (long, all): (&str, Vec<&str>) = match (name, operands) {
            ("add" | "sub" | "xor" | "or" | "and" | "subw" | "addw" | "mul", [d, t]) => (name, vec![d, d, t]),
            ("addi" | "addiw" | "andi" | "slli" | "srli" | "srai", [d, n]) => (name, vec![d, d, n]),
            ("addi16sp", [sp, n]) if register(sp)? == 2 => ("addi", vec![sp, sp, n]),
            ("addi4spn", [d, sp, n]) if register(sp)? == 2 => ("addi", vec![d, sp, n]),
            ("li", [d, n]) => ("addi", vec![d, "zero", n]),
            ("mv", [_, _]) => (name, operands.to_vec()),
            ("lui", [d, n]) => {
                let n = src.number(n)?;
                if !(1..32).contains(&n) && !(0xf_ffe0..=0xf_ffff).contains(&n) {
                    return wrong();
                }
                return Ok(0x37 | register(d)? << 7 | (n as u32) << 12);
            }
            ("jr", [r]) => return Ok(0x67 | register(r)? << 15),
            ("jalr", [r]) => return Ok(0x67 | 1 << 7 | register(r)? << 15),
            ("lwsp" | "ldsp" | "flwsp" | "fldsp" | "swsp" | "sdsp" | "fswsp" | "fsdsp", [_, _]) => {
                (&name[..name.len() - 2], operands.to_vec())
            }
            ("lw" | "ld" | "flw" | "fld" | "sw" | "sd" | "fsw" | "fsd", [_, _]) => (name, operands.to_vec()),
            ("lbu" | "lhu" | "lh" | "sb" | "sh", [_, _]) => (name, operands.to_vec()),
            ("not" | "zext.b", [d]) => (name, vec![d, d]),
            ("sext.b" | "sext.h" | "zext.h" | "zext.w", [d]) if name != "zext.w" || !self.rv32 => {
                self.wants(if name == "zext.w" { names::ZBA } else { names::ZBB })?;
                let word = match name {
                    "sext.b" => 0x6040_1013,
                    "sext.h" => 0x6050_1013,
                    "zext.h" if self.rv32 => 0x0800_4033,
                    "zext.h" => 0x0800_403b,
                    _ => 0x0800_003b,
                };
                let d = register(d)?;
                return Ok(word | d << 7 | d << 15);
            }
            _ => return Err(format!("the instruction c.{name} is not known to the assembler of RYVEX")),
        };
        let row = row(long).ok_or("an instruction that is not known")?;
        self.wants(row.any_of)?;
        if row.on != On::Both && (row.on == On::Only64) == self.rv32 {
            return Err(format!("c.{name} is not an instruction of this machine"));
        }
        if row.operands.len() != all.len() {
            return wrong();
        }
        let mut made = Made { word: row.bits, fix: None };
        for (letter, o) in row.operands.chars().zip(all) {
            self.operand(letter, o, &mut made, src)?;
        }
        if made.fix.is_some() {
            return Err("the form of 16 bits does not take a part of an address".into());
        }
        Ok(made.word)
    }

    /// `.option`.
    fn option(&mut self, args: &str) -> Result<()> {
        let operands = split_operands(args);
        match operands[..] {
            ["push"] => self.saved.push(self.now.clone()),
            ["pop"] => self.now = self.saved.pop().ok_or("no .option push before it")?,
            ["rvc"] => {
                self.now.set = names::closed(self.now.set | names::C, self.rv32);
                self.now.short = true;
            }
            ["norvc"] => {
                self.now.set = names::without(self.now.set, names::C | names::ZCA);
                self.now.short = false;
            }
            // Out of a whole file, the distances are already counted.
            ["relax"] => self.now.loose = self.place == Use::File,
            ["norelax"] => self.now.loose = false,
            ["pic"] => self.now.pic = true,
            ["nopic"] => self.now.pic = false,
            ["arch", ref changes @ ..] if !changes.is_empty() => {
                let had = self.now.set;
                for change in changes {
                    let unknown = || format!("the extension {change} is not known to the assembler of RYVEX");
                    if let Some(name) = change.strip_prefix('+') {
                        self.now.set |= names::extension(name.trim()).ok_or_else(unknown)?;
                        self.now.set = names::closed(self.now.set, self.rv32);
                    } else if let Some(name) = change.strip_prefix('-') {
                        let gone = names::extension(name.trim()).ok_or_else(unknown)?;
                        self.now.set = names::without(self.now.set, gone);
                    } else {
                        self.now.set = names::architecture(change, self.rv32)?;
                    }
                }
                if self.now.set & names::ZCA != had & names::ZCA {
                    self.now.short = self.now.set & names::ZCA != 0;
                }
            }
            _ => return Err(format!(".option {args} is not known to the assembler of RYVEX")),
        }
        self.had_short |= self.now.short;
        Ok(())
    }

    /// `.attribute`: what the file says of itself to the linker.
    fn attribute(&mut self, args: &str, src: &Source) -> Result<()> {
        const TAGS: [(&str, u32); 6] = [
            ("stack_align", 4),
            ("arch", 5),
            ("unaligned_access", 6),
            ("priv_spec", 8),
            ("priv_spec_minor", 10),
            ("priv_spec_revision", 12),
        ];
        let operands = split_operands(args);
        let [tag, value] = operands[..] else { return Err("a name and a value are wanted".into()) };
        let name = tag.strip_prefix("Tag_RISCV_").unwrap_or(tag);
        let tag = match TAGS.iter().find(|t| t.0 == name) {
            Some(t) => t.1,
            None => u32::try_from(src.number(tag)?).map_err(|_| "a bad number of an attribute")?,
        };
        let value = if tag % 2 == 1 {
            let text = crate::source::string(value)?;
            Attribute::Text(String::from_utf8(text).map_err(|_| "a text that is not one")?)
        } else {
            Attribute::Number(u64::try_from(src.number(value)?).map_err(|_| "a value below zero")?)
        };
        let value = match value {
            Attribute::Text(arch) if tag == 5 => {
                let set = names::architecture(&arch, self.rv32)?;
                self.now.set = set;
                self.now.short = set & names::ZCA != 0 && self.place == Use::File;
                self.had_short |= self.now.short;
                Attribute::Text(names::described(set, self.rv32))
            }
            value => value,
        };
        self.attributes.retain(|a| a.0 != tag);
        self.attributes.push((tag, value));
        Ok(())
    }
}

impl Syntax for Riscv {
    fn instruction(&mut self, text: &str, src: &mut Source) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let (name, args) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        // The name MIPS has for it, which older files have here too.
        let name = if name == "move" { "mv" } else { name };
        let operands = split_operands(args);
        if let Some(short) = name.strip_prefix("c.") {
            return self.short(short, &operands, src);
        }
        // `pack x, x, zero` has the bits of `zext.h`, and stays long as clang
        // leaves it.
        let set = self.now.set;
        if matches!(name, "pack" | "packw") {
            self.now.set &= !names::ZCB;
        }
        let done = self.special(name, &operands, src).and_then(|done| Ok(done || self.named(name, &operands, src)?));
        if matches!(name, "pack" | "packw") {
            self.now.set = set;
        }
        if done? {
            return Ok(());
        }
        if name.starts_with('v') || matches!(name, "th.vsetvli") {
            return Err(format!("{name}: the vector extension is not known to the assembler of RYVEX"));
        }
        Err(format!("the instruction {name} is not known to the assembler of RYVEX, or not with these operands"))
    }

    fn comment(&self, rest: &str, _: bool) -> bool {
        rest.starts_with('#') || rest.starts_with("//")
    }

    fn nops(&self, n: usize) -> Vec<u8> {
        // What is no whole instruction, then one of 16 bits, then the
        // others.
        let mut out = vec![0; n % 2];
        if n % 4 >= 2 {
            out.extend(1u16.to_le_bytes());
        }
        while out.len() < n {
            out.extend(0x13u32.to_le_bytes());
        }
        out
    }

    fn padding(&self, n: usize, apart: bool) -> Vec<u8> {
        if apart { [vec![0; n % 4], self.nops(n / 4 * 4)].concat() } else { self.nops(n) }
    }

    fn word(&self) -> u8 {
        4
    }

    fn align_is_power(&self) -> bool {
        true
    }

    fn directive(&mut self, word: &str, args: &str, src: &mut Source) -> Result<bool> {
        match word {
            ".option" => self.option(args)?,
            ".attribute" => self.attribute(args, src)?,
            ".insn" => self.insn(args, src)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn directive_inside(&mut self, word: &str, args: &str, src: &mut Source) -> Result<bool> {
        if matches!(word, ".option" | ".insn") { self.directive(word, args, src) } else { Ok(false) }
    }

    fn code_align(&self) -> u32 {
        if self.has(names::ZCA) { 2 } else { 4 }
    }

    fn loose_align(&self, to: u32) -> Option<u32> {
        let least = self.code_align();
        (self.now.loose && to > least).then(|| to - least)
    }

    fn attributes(&self) -> Option<Vec<u8>> {
        if self.place != Use::File {
            return None;
        }
        // The instructions first, the others in the order of the text.
        let mut all = self.attributes.clone();
        if !all.iter().any(|a| a.0 == 5) {
            let usual = names::closed(names::USUAL, self.rv32);
            all.push((5, Attribute::Text(names::described(usual, self.rv32))));
        }
        all.sort_by_key(|a| a.0 != 5);
        let leb = |mut n: u64, out: &mut Vec<u8>| {
            while n >= 0x80 {
                out.push(n as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        };
        let mut inner = vec![];
        for (tag, value) in &all {
            leb((*tag).into(), &mut inner);
            match value {
                Attribute::Number(n) => leb(*n, &mut inner),
                Attribute::Text(t) => {
                    inner.extend(t.as_bytes());
                    inner.push(0);
                }
            }
        }
        // The version, then the part of the vendor, then that of the file.
        let mut out = vec![b'A'];
        out.extend((4 + 6 + 5 + inner.len() as u32).to_le_bytes());
        out.extend(b"riscv\0");
        out.push(1);
        out.extend((5 + inner.len() as u32).to_le_bytes());
        out.extend(inner);
        Some(out)
    }

    fn has_short(&self) -> bool {
        self.had_short
    }
}
