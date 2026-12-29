//! What the text asks the linker for, `:got_lo12:name`, and the
//! instructions that take it: a page of the address, twelve bits of it, or
//! sixteen.

use super::{Index, Mode, Op, Reg, Width, general, memory, wrong, zero};
use crate::source::{Fix, FixKind, Result, Source};

/// The groups of 16 bits: of an address, of a variable of threads.
const GROUPS: [(&str, u32); 25] = [
    ("abs_g0", 0),
    ("abs_g0_nc", 0),
    ("abs_g0_s", 0),
    ("abs_g1", 1),
    ("abs_g1_nc", 1),
    ("abs_g1_s", 1),
    ("abs_g2", 2),
    ("abs_g2_nc", 2),
    ("abs_g2_s", 2),
    ("abs_g3", 3),
    ("prel_g0", 0),
    ("prel_g0_nc", 0),
    ("prel_g1", 1),
    ("prel_g1_nc", 1),
    ("prel_g2", 2),
    ("prel_g2_nc", 2),
    ("prel_g3", 3),
    ("tprel_g0", 0),
    ("tprel_g0_nc", 0),
    ("tprel_g1", 1),
    ("tprel_g1_nc", 1),
    ("tprel_g2", 2),
    ("dtprel_g0_nc", 0),
    ("dtprel_g1", 1),
    ("dtprel_g2", 2),
];

/// The others: pages and parts of pages.
const PARTS: [&str; 20] = [
    "lo12",
    "pg_hi21",
    "pg_hi21_nc",
    "got",
    "got_lo12",
    "gotpage_lo15",
    "gottprel",
    "gottprel_lo12",
    "tlsdesc",
    "tlsdesc_lo12",
    "tlsgd",
    "tlsgd_lo12",
    "tlsldm",
    "tlsldm_lo12_nc",
    "tprel_hi12",
    "tprel_lo12",
    "tprel_lo12_nc",
    "dtprel_hi12",
    "dtprel_lo12",
    "dtprel_lo12_nc",
];

/// The name of a text `:name:rest`, and the rest.
fn asked(text: &str) -> Option<(&'static str, &str)> {
    let (name, rest) = text.strip_prefix(':')?.split_once(':')?;
    let name = name.trim().to_ascii_lowercase();
    let known = GROUPS.iter().map(|g| g.0).chain(PARTS).find(|n| *n == name)?;
    Some((known, rest))
}

/// Reads `:lo12:name+8`. Out of a file, that one alone.
pub(super) fn operand(text: &str, src: &Source) -> Result<Op> {
    let unknown = || format!("the relocation {text} is not known");
    let (how, rest) = asked(text).ok_or_else(unknown)?;
    let mut e = src.expr(rest)?;
    if src.names.is_none() {
        return if how == "lo12" { Ok(Op::Low(e)) } else { Err(unknown()) };
    }
    // The 16 bits of a number (`:abs_g1:0x12345678`) are written here.
    let of_number = e.plus.is_none() && how.starts_with("abs_g");
    if e.plus.is_none() && !of_number || e.minus.is_some() || e.how.is_some() {
        return Err(unknown());
    }
    e.how = Some(how);
    Ok(Op::Low(e))
}

/// Encodes an instruction with such an operand. Nothing when it has none.
pub(super) fn encode(name: &str, ops: &[Op], src: &mut Source) -> Result<bool> {
    let whole = |r: &Reg| matches!(r.width, Width::X | Width::W);
    let (word, kind, value) = match (name, ops) {
        ("adrp", [r, Op::Low(e)]) => (0x9000_0000 | super::x(r)?, FixKind::AdrPage, e),
        ("adr", [r, Op::Low(e)]) => (0x1000_0000 | super::x(r)?, FixKind::Adr, e),
        ("ldr", [r @ Op::Reg(_), Op::Low(e)]) => (0x5800_0000 | super::x(r)?, FixKind::Literal, e),
        // The distance of two labels, one of which comes later.
        ("mov", [d, Op::Imm(e)]) if src.names.is_some() && e.minus.is_some() => {
            let (d, sf) = general(d)?;
            (0x5280_0000 | sf << 31 | d, FixKind::Move16, e)
        }
        ("add" | "sub", [Op::Reg(d), Op::Reg(n), Op::Imm(e)])
            if whole(d) && d.width == n.width && src.names.is_some() && e.minus.is_some() =>
        {
            if zero(d) || zero(n) {
                return wrong();
            }
            let (sf, sub) = (u32::from(d.width == Width::X), u32::from(name == "sub"));
            (0x1100_0000 | sf << 31 | sub << 30 | n.n << 5 | d.n, FixKind::AddLo12, e)
        }
        ("add", [Op::Reg(d), Op::Reg(n), Op::Low(e), shift @ ..]) if whole(d) && d.width == n.width => {
            if zero(d) || zero(n) || src.names.is_none() && d.width == Width::W {
                return wrong();
            }
            let high = e.how.is_some_and(|h| h.ends_with("_hi12"));
            match shift {
                // The shift of this one alone may be left out.
                [] if !high || e.how == Some("tprel_hi12") => {}
                [Op::Shift("lsl", Some(0))] if !high => {}
                [Op::Shift("lsl", Some(12))] if high => {}
                _ => return wrong(),
            }
            let sf = u32::from(d.width == Width::X);
            (0x1100_0000 | sf << 31 | u32::from(high) << 22 | n.n << 5 | d.n, FixKind::AddLo12, e)
        }
        ("movz" | "movk" | "movn", [d, Op::Low(e)]) => {
            let (d, sf) = general(d)?;
            let how = e.how.unwrap_or("");
            let group = GROUPS.iter().find(|g| g.0 == how).ok_or("a group of 16 bits is wanted")?.1;
            if group > 1 + 2 * sf || name == "movk" && how.ends_with("_s") {
                return wrong();
            }
            let base = match name {
                "movz" => 0x5280_0000,
                "movk" => 0x7280_0000,
                _ => 0x1280_0000,
            };
            if e.plus.is_none() {
                // With a sign, the inverse of what is below zero.
                let signed = how.ends_with("_s");
                let below = signed && e.number < 0;
                let (base, number) = if below { (0x1280_0000, !e.number) } else { (base, e.number) };
                if !how.ends_with("_nc") && group < 3 && number as u64 >> (16 * group + 16) != 0 {
                    return Err("a number that does not fit the instruction".into());
                }
                let bits = (number as u64 >> (16 * group)) as u32 & 0xffff;
                src.bytes((base | sf << 31 | group << 21 | bits << 5 | d).to_le_bytes().to_vec(), vec![]);
                return Ok(true);
            }
            (base | sf << 31 | group << 21 | d, FixKind::Move16, e)
        }
        (_, [first, Op::Mem(base, Index::Low(e), Mode::Offset)]) if src.names.is_some() => {
            let known = [first.clone(), Op::Mem(*base, Index::Number(0), Mode::Offset)];
            // The form whose offset counts accesses.
            let word = memory::encode(name, &known)?.filter(|w| w & 0x3b00_0000 == 0x3900_0000);
            let word = word.ok_or("this instruction takes no part of an address")?;
            let quad = word >> 26 & 1 == 1 && word >> 23 & 1 == 1;
            (word, FixKind::LoadLo12(if quad { 4 } else { (word >> 30) as u8 }), e)
        }
        _ => return Ok(false),
    };
    src.bytes(word.to_le_bytes().to_vec(), vec![Fix { at: 0, kind, value: value.clone() }]);
    Ok(true)
}

/// The relocation of ELF of a fix that asks for `how`; `None` for one that
/// has no such relocation.
pub fn number(kind: FixKind, how: Option<&str>) -> Option<u32> {
    // The loads and stores: of 1, 2, 4, 8 and 16 bytes.
    let of_size = |list: [u32; 4], n: u8| list.get(usize::from(n)).copied();
    let Some(how) = how else {
        return Some(match kind {
            FixKind::Abs(8) => 257,
            FixKind::Abs(4) => 258,
            FixKind::Abs(2) => 259,
            FixKind::Literal => 273,
            FixKind::Adr => 274,
            FixKind::AdrPage => 275,
            FixKind::Branch14 => 279,
            FixKind::Branch19 => 280,
            FixKind::Branch26 { call } => 282 + u32::from(call),
            _ => return None,
        });
    };
    Some(match (kind, how) {
        (FixKind::AdrPage, "pg_hi21") => 275,
        (FixKind::AdrPage, "pg_hi21_nc") => 276,
        (FixKind::AdrPage, "got") => 311,
        (FixKind::AdrPage, "tlsgd") => 513,
        (FixKind::AdrPage, "tlsldm") => 518,
        (FixKind::AdrPage, "gottprel") => 541,
        (FixKind::AdrPage, "tlsdesc") => 562,
        (FixKind::Adr, "tlsgd") => 512,
        (FixKind::Adr, "tlsldm") => 517,
        (FixKind::Adr, "tlsdesc") => 561,
        (FixKind::AddLo12, "lo12") => 277,
        (FixKind::AddLo12, "tlsgd_lo12") => 514,
        (FixKind::AddLo12, "tlsldm_lo12_nc") => 519,
        (FixKind::AddLo12, "dtprel_hi12") => 528,
        (FixKind::AddLo12, "dtprel_lo12") => 529,
        (FixKind::AddLo12, "dtprel_lo12_nc") => 530,
        (FixKind::AddLo12, "tprel_hi12") => 549,
        (FixKind::AddLo12, "tprel_lo12") => 550,
        (FixKind::AddLo12, "tprel_lo12_nc") => 551,
        (FixKind::AddLo12, "tlsdesc_lo12") => 564,
        (FixKind::LoadLo12(4), "lo12") => 299,
        (FixKind::LoadLo12(n), "lo12") => of_size([278, 284, 285, 286], n)?,
        (FixKind::LoadLo12(3), "got_lo12") => 312,
        (FixKind::LoadLo12(3), "gotpage_lo15") => 313,
        (FixKind::LoadLo12(3), "gottprel_lo12") => 542,
        (FixKind::LoadLo12(3), "tlsdesc_lo12") => 563,
        (FixKind::LoadLo12(n), "dtprel_lo12") => of_size([531, 533, 535, 537], n)?,
        (FixKind::LoadLo12(n), "dtprel_lo12_nc") => of_size([532, 534, 536, 538], n)?,
        (FixKind::LoadLo12(n), "tprel_lo12") => of_size([552, 554, 556, 558], n)?,
        (FixKind::LoadLo12(n), "tprel_lo12_nc") => of_size([553, 555, 557, 559], n)?,
        (FixKind::Literal, "got") => 309,
        (FixKind::Literal, "gottprel") => 543,
        (FixKind::Literal, "tlsdesc") => 560,
        (FixKind::Abs(0), "tlsdesccall") => 569,
        (FixKind::Move16, _) => match how {
            "abs_g0" => 263,
            "abs_g0_nc" => 264,
            "abs_g1" => 265,
            "abs_g1_nc" => 266,
            "abs_g2" => 267,
            "abs_g2_nc" => 268,
            "abs_g3" => 269,
            "abs_g0_s" => 270,
            "abs_g1_s" => 271,
            "abs_g2_s" => 272,
            "prel_g0" => 287,
            "prel_g0_nc" => 288,
            "prel_g1" => 289,
            "prel_g1_nc" => 290,
            "prel_g2" => 291,
            "prel_g2_nc" => 292,
            "prel_g3" => 293,
            "dtprel_g2" => 523,
            "dtprel_g1" => 524,
            "dtprel_g0_nc" => 527,
            "tprel_g2" => 544,
            "tprel_g1" => 545,
            "tprel_g1_nc" => 546,
            "tprel_g0" => 547,
            "tprel_g0_nc" => 548,
            _ => return None,
        },
        _ => return None,
    })
}
