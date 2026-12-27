//! `.insn`: an instruction given by its bits, or by its format and its
//! fields.

use super::{Field, Made, Riscv, memory, names, wrong};
use crate::source::{Form, Item, Result, Source, split_operands};

/// The names of the opcodes.
const OPCODES: [(&str, u32); 26] = [
    ("LOAD", 0x03),
    ("LOAD_FP", 0x07),
    ("CUSTOM_0", 0x0b),
    ("MISC_MEM", 0x0f),
    ("OP_IMM", 0x13),
    ("AUIPC", 0x17),
    ("OP_IMM_32", 0x1b),
    ("STORE", 0x23),
    ("STORE_FP", 0x27),
    ("CUSTOM_1", 0x2b),
    ("AMO", 0x2f),
    ("OP", 0x33),
    ("LUI", 0x37),
    ("OP_32", 0x3b),
    ("MADD", 0x43),
    ("MSUB", 0x47),
    ("NMSUB", 0x4b),
    ("NMADD", 0x4f),
    ("OP_FP", 0x53),
    ("OP_V", 0x57),
    ("CUSTOM_2", 0x5b),
    ("BRANCH", 0x63),
    ("JALR", 0x67),
    ("JAL", 0x6f),
    ("SYSTEM", 0x73),
    ("CUSTOM_3", 0x7b),
];

/// A register of either kind.
fn any(text: &str) -> Result<u32> {
    names::integer(text).or_else(|| names::float(text)).ok_or_else(|| format!("{text:?} is no register"))
}

/// One of x8 to x15, as three bits have it.
fn small(text: &str) -> Result<u32> {
    match any(text)? {
        r @ 8..=15 => Ok(r - 8),
        _ => Err(format!("{text}: one of the registers 8 to 15 is wanted")),
    }
}

impl Riscv {
    /// A number of some bits, without a sign.
    fn bits(&self, text: &str, bits: u32, src: &Source) -> Result<u32> {
        Ok(self.within(text, 0, (1 << bits) - 1, src)? as u32)
    }

    fn opcode(&self, text: &str, src: &Source) -> Result<u32> {
        if let Some(o) = OPCODES.iter().find(|o| o.0 == text) {
            return Ok(o.1);
        }
        let n = self.bits(text, 7, src)?;
        if n & 3 != 3 { Err(format!("{text} is no opcode of 32 bits")) } else { Ok(n) }
    }

    pub(super) fn insn(&mut self, args: &str, src: &mut Source) -> Result<()> {
        let (kind, rest) = args.split_once(char::is_whitespace).unwrap_or((args, ""));
        let kind = kind.to_ascii_lowercase();
        if kind.starts_with(|c: char| c.is_ascii_digit()) || rest.is_empty() {
            return self.raw(&split_operands(args), src);
        }
        let o = split_operands(rest);
        if kind.starts_with('c') {
            self.wants(names::ZCA)?;
            return self.insn16(&kind, &o, src);
        }
        let mut made = Made { word: 0, fix: None };
        let word = |o: &[&str]| Ok::<u32, String>(self.opcode(o[0], src)? | self.bits(o[1], 3, src)? << 12);
        match (&kind[..], &o[..]) {
            ("r", [_, _, f7, d, s, t]) => {
                made.word = word(&o)? | self.bits(f7, 7, src)? << 25 | any(d)? << 7 | any(s)? << 15 | any(t)? << 20;
            }
            ("r" | "r4", [_, _, f2, d, s, t, r]) => {
                let f2 = self.bits(f2, 2, src)?;
                made.word = word(&o)? | f2 << 25 | any(d)? << 7 | any(s)? << 15 | any(t)? << 20 | any(r)? << 27;
            }
            ("i", [_, _, d, s, n]) => {
                made.word = word(&o)? | any(d)? << 7 | any(s)? << 15;
                self.low(n, Field::Low, src, &mut made)?;
            }
            ("i", [_, _, d, at]) => {
                let (offset, base) = memory(at).ok_or("offset(register) is wanted")?;
                made.word = word(&o)? | any(d)? << 7 | base << 15;
                self.low(offset, Field::Low, src, &mut made)?;
            }
            ("s", [_, _, t, at]) => {
                let (offset, base) = memory(at).ok_or("offset(register) is wanted")?;
                made.word = word(&o)? | any(t)? << 20 | base << 15;
                self.low(offset, Field::LowStore, src, &mut made)?;
            }
            ("b" | "sb", [_, _, s, t, to]) => {
                let word = word(&o)? | any(s)? << 15 | any(t)? << 20;
                let to = self.target(to, src)?;
                // Only this one: what its opposite is, is not known.
                let forms = vec![Form { bytes: word.to_le_bytes().to_vec(), at: 0, field: Field::Branch }];
                src.items.push(Item::Branch { forms, to });
                return Ok(());
            }
            ("u", [op, d, n]) => {
                let n = self.within(n, -0x8_0000, 0xf_ffff, src)? as u32;
                made.word = self.opcode(op, src)? | any(d)? << 7 | n << 12;
            }
            ("j" | "uj", [op, d, to]) => {
                let word = self.opcode(op, src)? | any(d)? << 7;
                let to = self.target(to, src)?;
                let forms = vec![Form { bytes: word.to_le_bytes().to_vec(), at: 0, field: Field::Jump }];
                src.items.push(Item::Branch { forms, to });
                return Ok(());
            }
            _ => return Err(format!("the format {kind:?} of .insn is not known, or not with these operands")),
        }
        if made.fix.is_some() {
            self.put_with(made, src);
        } else {
            // As it was asked for, never shorter.
            src.bytes(made.word.to_le_bytes().to_vec(), vec![]);
        }
        Ok(())
    }

    /// The formats of 16 bits.
    fn insn16(&self, kind: &str, o: &[&str], src: &mut Source) -> Result<()> {
        let [op, rest @ ..] = o else { return wrong() };
        let op = self.bits(op, 2, src)?;
        if op == 3 {
            return Err("3 is no opcode of 16 bits".into());
        }
        let f3 = |t: &str| Ok::<u32, String>(self.bits(t, 3, src)? << 13);
        let part = |n: u32, from: u32, bits: u32, to: u32| (n >> from & ((1 << bits) - 1)) << to;
        let word = match (kind, rest) {
            ("cr", [f4, d, t]) => self.bits(f4, 4, src)? << 12 | any(d)? << 7 | any(t)? << 2,
            ("ci", [f, d, n]) => {
                let n = self.within(n, -32, 31, src)? as u32;
                f3(f)? | any(d)? << 7 | part(n, 5, 1, 12) | part(n, 0, 5, 2)
            }
            ("ciw", [f, d, n]) => f3(f)? | small(d)? << 2 | self.bits(n, 8, src)? << 5,
            ("css", [f, t, n]) => f3(f)? | any(t)? << 2 | self.bits(n, 6, src)? << 7,
            ("cl" | "cs", [f, r, at]) => {
                let (offset, base) = memory(at).ok_or("offset(register) is wanted")?;
                if !(8..16).contains(&base) {
                    return Err("one of the registers 8 to 15 is wanted".into());
                }
                let n = if offset.is_empty() { 0 } else { self.bits(offset, 5, src)? };
                f3(f)? | small(r)? << 2 | (base - 8) << 7 | part(n, 2, 3, 10) | part(n, 0, 2, 5)
            }
            ("ca", [f6, f2, d, t]) => {
                self.bits(f6, 6, src)? << 10 | self.bits(f2, 2, src)? << 5 | small(d)? << 7 | small(t)? << 2
            }
            ("cb" | "cj", [f, rest @ .., to]) => {
                let (word, field) = match (kind, rest) {
                    ("cb", [s]) => (f3(f)? | small(s)? << 7, Field::ShortBranch),
                    ("cj", []) => (f3(f)?, Field::ShortJump),
                    _ => return wrong(),
                };
                let to = self.target(to, src)?;
                let forms = vec![Form { bytes: ((word | op) as u16).to_le_bytes().to_vec(), at: 0, field }];
                src.items.push(Item::Branch { forms, to });
                return Ok(());
            }
            _ => return Err(format!("the format {kind:?} of .insn is not known, or not with these operands")),
        };
        src.bytes(((word | op) as u16).to_le_bytes().to_vec(), vec![]);
        Ok(())
    }

    /// `.insn 0x13`, `.insn 4, 0x13`: the length is in the bits themselves.
    fn raw(&self, operands: &[&str], src: &mut Source) -> Result<()> {
        let (size, value) = match operands {
            [value] => (None, value),
            [size, value] => (Some(src.number(size)?), value),
            _ => return wrong(),
        };
        let n = src.number(value)?;
        let own = if n & 3 != 3 {
            2
        } else if n & 0x1f != 0x1f {
            4
        } else {
            return Err("an instruction of more than 4 bytes".into());
        };
        if size.is_some_and(|s| s != own) || n < 0 || n >> (8 * own) != 0 {
            return Err(format!("{value} is no instruction of {} bytes", size.unwrap_or(own)));
        }
        if own == 2 {
            self.wants(names::ZCA)?;
        }
        src.bytes(n.to_le_bytes()[..own as usize].to_vec(), vec![]);
        Ok(())
    }
}
