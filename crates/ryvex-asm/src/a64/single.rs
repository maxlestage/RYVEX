//! The vector instructions of AArch64 on one lane, in a scalar register
//! (`sqadd h0, h1, h2`), and those of the versions after ARMv8.0: the
//! products of `sqrdmlah`, the sums of products of bytes, the complex
//! numbers, SHA-512 and SHA-3.

use super::neon::{Fit, NARROW, fits, float_of, lane, q, scalar};
use super::{Lanes, Op, Result, Width, number, up_to, wrong};

/// The lanes an instruction of one lane takes: a bit for each of 1, 2, 4
/// and 8 bytes.
const ALL: u32 = 15;
const MIDDLE: u32 = 6;
const LONG: u32 = 8;
const FLOATS: u32 = 12;
/// Those of 16 bits too, by a number: the others are in [`super::half`].
const HALVES: u32 = 14;

/// The instructions of three and two vectors that have a form of one lane.
const ONE: [(&str, u32); 73] = [
    ("sqadd", ALL),
    ("uqadd", ALL),
    ("sqsub", ALL),
    ("uqsub", ALL),
    ("sqshl", ALL),
    ("uqshl", ALL),
    ("sqrshl", ALL),
    ("uqrshl", ALL),
    ("sshl", LONG),
    ("ushl", LONG),
    ("srshl", LONG),
    ("urshl", LONG),
    ("add", LONG),
    ("sub", LONG),
    ("cmgt", LONG),
    ("cmge", LONG),
    ("cmhi", LONG),
    ("cmhs", LONG),
    ("cmeq", LONG),
    ("cmle", LONG),
    ("cmlt", LONG),
    ("cmtst", LONG),
    ("sqdmulh", MIDDLE),
    ("sqrdmulh", MIDDLE),
    ("sqrdmlah", MIDDLE),
    ("sqrdmlsh", MIDDLE),
    ("fmulx", FLOATS),
    ("frecps", FLOATS),
    ("frsqrts", FLOATS),
    ("fabd", FLOATS),
    ("fcmeq", FLOATS),
    ("fcmge", FLOATS),
    ("fcmgt", FLOATS),
    ("fcmle", FLOATS),
    ("fcmlt", FLOATS),
    ("facge", FLOATS),
    ("facgt", FLOATS),
    ("suqadd", ALL),
    ("usqadd", ALL),
    ("sqabs", ALL),
    ("sqneg", ALL),
    ("abs", LONG),
    ("neg", LONG),
    ("frecpe", FLOATS),
    ("frsqrte", FLOATS),
    ("scvtf", HALVES),
    ("ucvtf", HALVES),
    ("fcvtns", FLOATS),
    ("fcvtnu", FLOATS),
    ("fcvtms", FLOATS),
    ("fcvtmu", FLOATS),
    ("fcvtas", FLOATS),
    ("fcvtau", FLOATS),
    ("fcvtps", FLOATS),
    ("fcvtpu", FLOATS),
    ("fcvtzs", HALVES),
    ("fcvtzu", HALVES),
    // By one lane of a vector.
    ("fmla", FLOATS),
    ("fmls", FLOATS),
    ("fmul", FLOATS),
    // By a number.
    ("sshr", LONG),
    ("ushr", LONG),
    ("ssra", LONG),
    ("usra", LONG),
    ("srshr", LONG),
    ("urshr", LONG),
    ("srsra", LONG),
    ("ursra", LONG),
    ("sri", LONG),
    ("shl", LONG),
    ("sli", LONG),
    ("sqshlu", ALL),
    ("sqdmull", 0),
];

/// The bits that make a form of vectors one of a lane.
const SINGLE: u32 = 0x5000_0000;

/// The size of the lane a scalar register holds.
fn size_of(op: &Op) -> Option<(u32, u32)> {
    let Op::Reg(r) = op else { return None };
    let size = match r.width {
        Width::B => 0,
        Width::H => 1,
        Width::S => 2,
        Width::D => 3,
        _ => return None,
    };
    Some((r.n, size))
}

/// An instruction whose first operand is a scalar register.
pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let Some((d, size)) = ops.first().and_then(size_of) else { return Ok(None) };
    if let Some(word) = narrow(name, d, size, &ops[1..])? {
        return Ok(Some(word));
    }
    if let Some(word) = pairwise(name, d, size, &ops[1..]) {
        return Ok(Some(word));
    }
    if let Some(op) = ["sqdmlal", "sqdmlsl", "sqdmull"].iter().position(|s| *s == name) {
        let [_, n, m] = ops else { return wrong() };
        let Some(own) = size.checked_sub(1).filter(|s| matches!(s, 1 | 2)) else { return wrong() };
        let Some(n) = scalar(n, own) else { return wrong() };
        return Ok(Some(match m {
            Op::Lane(m, s, i) if *s == own => {
                let op = [0x3, 0x7, 0xb][op];
                0x5f00_0000 | own << 22 | lane(*m, own, *i)? | op << 12 | n << 5 | d
            }
            m => {
                let Some(m) = scalar(m, own) else { return wrong() };
                0x5e20_0000 | own << 22 | m << 16 | [0x9, 0xb, 0xd][op] << 12 | n << 5 | d
            }
        }));
    }
    if name == "frecpx" {
        let ([_, n], true) = (ops, size >= 2) else { return wrong() };
        let Some(n) = scalar(n, size) else { return wrong() };
        return Ok(Some(0x5ea1_f800 | (size - 2) << 22 | n << 5 | d));
    }
    if name == "fcvtxn" {
        let ([_, n], 2) = (ops, size) else { return wrong() };
        let Some(n) = scalar(n, 3) else { return wrong() };
        return Ok(Some(0x7e61_6800 | n << 5 | d));
    }
    let Some(&(_, sizes)) = ONE.iter().find(|o| o.0 == name) else { return Ok(None) };
    if sizes >> size & 1 == 0 {
        return wrong();
    }
    // The same instruction of vectors, of which one lane is computed.
    let lanes = Lanes { size, full: size == 3 };
    let mut vectors = vec![];
    for op in ops {
        vectors.push(match op {
            Op::Reg(_) => match scalar(op, size) {
                Some(n) => Op::Vec(n, lanes),
                None => return wrong(),
            },
            Op::Vec(..) | Op::List(..) => return wrong(),
            other => other.clone(),
        });
    }
    if matches!((name, &vectors[..]), ("fmla" | "fmls" | "fmul", [_, _, Op::Vec(..)])) {
        return Ok(None);
    }
    if vectors.len() == 3 && matches!(vectors[2], Op::Vec(..)) && by_number_only(name) {
        return wrong();
    }
    let word = super::neon::encode(name, &vectors)?;
    Ok(word.map(|w| w | SINGLE))
}

fn by_number_only(name: &str) -> bool {
    matches!(name, "sshr" | "ushr" | "ssra" | "usra" | "srshr" | "urshr" | "srsra" | "ursra" | "sri" | "sli" | "shl")
}

/// Into a lane half as wide.
fn narrow(name: &str, d: u32, size: u32, ops: &[Op]) -> Result<Option<u32>> {
    let moves = [("sqxtn", 0, 0x14), ("uqxtn", 1, 0x14), ("sqxtun", 1, 0x12)];
    if let Some(&(_, u, op)) = moves.iter().find(|m| m.0 == name) {
        let ([n], true) = (ops, size < 3) else { return wrong() };
        let Some(n) = scalar(n, size + 1) else { return wrong() };
        return Ok(Some(0x5e20_0800 | u << 29 | size << 22 | op << 12 | n << 5 | d));
    }
    if (name.starts_with("sq") || name.starts_with("uq"))
        && let Some(&(_, u, op)) = NARROW.iter().find(|m| m.0 == name)
    {
        let ([n, by], true) = (ops, size < 3) else { return wrong() };
        let (Some(n), bits) = (scalar(n, size + 1), 8 << size) else { return wrong() };
        let k = up_to(by, bits)?;
        if k == 0 {
            return wrong();
        }
        return Ok(Some(0x5f00_0400 | u << 29 | (2 * bits - k) << 16 | op << 11 | n << 5 | d));
    }
    Ok(None)
}

/// Of the two lanes of a vector of floats.
fn pairwise(name: &str, d: u32, size: u32, ops: &[Op]) -> Option<u32> {
    let (_, op, second) =
        *[("faddp", 0xd, 0), ("fmaxp", 0xf, 0), ("fminp", 0xf, 1), ("fmaxnmp", 0xc, 0), ("fminnmp", 0xc, 1)]
            .iter()
            .find(|p| p.0 == name)?;
    match ops {
        [Op::Vec(n, l)] if l.size == size && size >= 2 && l.full == (size == 3) => {
            Some(0x7e30_0800 | second << 23 | (size - 2) << 22 | op << 12 | n << 5 | d)
        }
        _ => None,
    }
}

/// The instructions of vectors the tables of [`super::neon`] do not hold.
pub fn more(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    // Comparisons of floats with zero.
    const FLOAT_ZERO: [(&str, u32, u32); 5] =
        [("fcmgt", 0, 0x0c), ("fcmge", 1, 0x0c), ("fcmeq", 0, 0x0d), ("fcmle", 1, 0x0d), ("fcmlt", 0, 0x0e)];
    if let (Some(&(_, u, op)), [Op::Vec(d, l), Op::Vec(n, a), zero]) = (FLOAT_ZERO.iter().find(|m| m.0 == name), ops)
        && !matches!(zero, Op::Vec(..))
    {
        let good = l == a && float_of(zero) == Some(0.0);
        let Some(size) = fits(Fit::Float(1), *l).filter(|_| good) else { return wrong() };
        return Ok(Some(q(*l) | u << 29 | 0x0e20_0800 | size << 22 | op << 12 | n << 5 | d));
    }
    // Sums of pairs into lanes twice as wide.
    const PAIRS: [(&str, u32, u32); 4] =
        [("saddlp", 0, 0x02), ("uaddlp", 1, 0x02), ("sadalp", 0, 0x06), ("uadalp", 1, 0x06)];
    if let Some(&(_, u, op)) = PAIRS.iter().find(|m| m.0 == name) {
        return match ops {
            [Op::Vec(d, l), Op::Vec(n, a)] if l.full == a.full && a.size < 3 && l.size == a.size + 1 => {
                Ok(Some(q(*a) | u << 29 | 0x0e20_0800 | a.size << 22 | op << 12 | n << 5 | d))
            }
            _ => wrong(),
        };
    }
    // Of the four floats to one.
    const ACROSS: [(&str, u32, u32); 4] =
        [("fmaxnmv", 0, 0xc), ("fminnmv", 1, 0xc), ("fmaxv", 0, 0xf), ("fminv", 1, 0xf)];
    if let Some(&(_, second, op)) = ACROSS.iter().find(|m| m.0 == name) {
        return match ops {
            [d, Op::Vec(n, Lanes { size: 2, full: true })] if let Some(d) = scalar(d, 2) => {
                Ok(Some(0x6e30_0800 | second << 23 | op << 12 | n << 5 | d))
            }
            _ => wrong(),
        };
    }
    let (base, high) = match name.strip_suffix('2') {
        Some(b) if name != "sha512h2" => (b, true),
        _ => (name, false),
    };
    // Between floats of two sizes.
    if let Some(op) = ["fcvtn", "fcvtl", "fcvtxn"].iter().position(|s| *s == base) {
        let [Op::Vec(d, l), Op::Vec(n, a)] = ops else { return wrong() };
        let (thin, wide) = if op == 1 { (a, l) } else { (l, a) };
        let sizes = matches!((thin.size, wide.size), (1, 2) | (2, 3)) && !(op == 2 && thin.size == 1);
        if !sizes || !wide.full || thin.full != high {
            return wrong();
        }
        let word = [0x0e21_6800, 0x0e21_7800, 0x2e21_6800][op];
        return Ok(Some((high as u32) << 30 | word | (thin.size - 1) << 22 | n << 5 | d));
    }
    if base == "shll" {
        let [Op::Vec(d, l), Op::Vec(n, a), by] = ops else { return wrong() };
        if a.size > 2 || a.full != high || !l.full || l.size != a.size + 1 || number(by) != Ok(8 << a.size) {
            return wrong();
        }
        return Ok(Some(q(*a) | 0x2e21_3800 | a.size << 22 | n << 5 | d));
    }
    // The high halves of sums and of differences.
    const HALVES: [(&str, u32, u32); 4] =
        [("addhn", 0, 0x4), ("raddhn", 1, 0x4), ("subhn", 0, 0x6), ("rsubhn", 1, 0x6)];
    if let Some(&(_, u, op)) = HALVES.iter().find(|m| m.0 == base) {
        return match ops {
            [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)]
                if a == b && a.full && l.full == high && l.size < 3 && a.size == l.size + 1 =>
            {
                Ok(Some(q(*l) | u << 29 | 0x0e20_0000 | l.size << 22 | m << 16 | op << 12 | n << 5 | d))
            }
            _ => wrong(),
        };
    }
    // The doubled products, which saturate.
    if let Some(op) = ["sqdmlal", "sqdmlsl", "sqdmull"].iter().position(|s| *s == base) {
        let [Op::Vec(d, l), Op::Vec(n, a), m] = ops else { return wrong() };
        if !l.full || a.full != high || !matches!(a.size, 1 | 2) || l.size != a.size + 1 {
            return wrong();
        }
        let start = q(*a) | a.size << 22 | n << 5 | d;
        return Ok(Some(match m {
            Op::Vec(m, b) if a == b => start | 0x0e20_0000 | m << 16 | [0x9, 0xb, 0xd][op] << 12,
            Op::Lane(m, s, i) if *s == a.size => {
                start | 0x0f00_0000 | lane(*m, a.size, *i)? | [0x3, 0x7, 0xb][op] << 12
            }
            _ => return wrong(),
        }));
    }
    if matches!(name, "sqrdmlah" | "sqrdmlsh") {
        let [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)] = ops else { return Ok(None) };
        if l != a || l != b || !matches!(l.size, 1 | 2) {
            return wrong();
        }
        let op = 0x2e00_8400 | ((name == "sqrdmlsh") as u32) << 11;
        return Ok(Some(q(*l) | op | l.size << 22 | m << 16 | n << 5 | d));
    }
    if let Some(word) = dot(name, ops)? {
        return Ok(Some(word));
    }
    if let Some(word) = complex(name, ops)? {
        return Ok(Some(word));
    }
    let two = |op: &Op| match op {
        Op::Vec(n, Lanes { size: 3, full: true }) => Some(*n),
        _ => None,
    };
    let word = match (name, ops) {
        ("sha512h" | "sha512h2", [d, n, m]) => match (scalar(d, 4), scalar(n, 4), two(m)) {
            (Some(d), Some(n), Some(m)) => 0xce60_8000 | m << 16 | ((name == "sha512h2") as u32) << 10 | n << 5 | d,
            _ => return wrong(),
        },
        ("sha512su1" | "rax1", [d, n, m]) => match (two(d), two(n), two(m)) {
            (Some(d), Some(n), Some(m)) => 0xce60_8800 | m << 16 | ((name == "rax1") as u32) << 10 | n << 5 | d,
            _ => return wrong(),
        },
        ("xar", [d, n, m, by]) => match (two(d), two(n), two(m)) {
            (Some(d), Some(n), Some(m)) => 0xce80_0000 | m << 16 | up_to(by, 63)? << 10 | n << 5 | d,
            _ => return wrong(),
        },
        _ => return Ok(None),
    };
    Ok(Some(word))
}

/// The sums of four products of bytes, the products of matrices of bytes.
fn dot(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let word = match (name, ops) {
        ("smmla" | "ummla" | "usmmla", [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)]) => {
            if *l != (Lanes { size: 2, full: true }) || a != b || *a != (Lanes { size: 0, full: true }) {
                return wrong();
            }
            let word = match name {
                "smmla" => 0x4e80_a400,
                "ummla" => 0x6e80_a400,
                _ => 0x4e80_ac00,
            };
            word | m << 16 | n << 5 | d
        }
        ("sdot" | "udot" | "usdot" | "sudot", [Op::Vec(d, l), Op::Vec(n, a), m]) => {
            if l.size != 2 || a.size != 0 || a.full != l.full {
                return wrong();
            }
            let start = q(*l) | n << 5 | d;
            match m {
                Op::Vec(m, b) if a == b && name != "sudot" => {
                    let word = match name {
                        "sdot" => 0x0e80_9400,
                        "udot" => 0x2e80_9400,
                        _ => 0x0e80_9c00,
                    };
                    start | word | m << 16
                }
                Op::Four(m, i) => {
                    let word = match name {
                        "sdot" => 0x0f80_e000,
                        "udot" => 0x2f80_e000,
                        "usdot" => 0x0f80_f000,
                        _ => 0x0f00_f000,
                    };
                    start | word | lane(*m, 2, *i)?
                }
                _ => return wrong(),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(word))
}

/// The operations on complex numbers, turned by a multiple of 90 degrees.
fn complex(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let (turned, by) = match (name, ops) {
        ("fcadd" | "fcmla", [o @ .., by]) => (o, number(by)?),
        _ => return Ok(None),
    };
    let [Op::Vec(d, l), Op::Vec(n, a), m] = turned else { return wrong() };
    let good = l == a && (l.size == 1 || l.size == 2 || l.size == 3 && l.full);
    let start = q(*l) | l.size << 22 | n << 5 | d;
    Ok(Some(match (name, m, by) {
        ("fcadd", Op::Vec(m, b), 90 | 270) if good && b == a => {
            start | 0x2e00_e400 | m << 16 | ((by == 270) as u32) << 12
        }
        ("fcmla", Op::Vec(m, b), 0 | 90 | 180 | 270) if good && b == a => {
            start | 0x2e00_c400 | m << 16 | (by as u32 / 90) << 11
        }
        // The lane is a number of two floats: the third is the half of the
        // whole vector.
        ("fcmla", Op::Lane(m, 2, i), 0 | 90 | 180 | 270) if good && l.size == 2 && l.full && *i < 2 => {
            start | 0x2f00_1000 | m << 16 | i << 11 | (by as u32 / 90) << 13
        }
        _ => return wrong(),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::neon::{BY_LANE, MISC, SAME, ZERO};
    use super::*;

    #[test]
    fn the_tables() {
        for (name, _) in ONE.iter().take(57) {
            let known = SAME.iter().any(|s| s.0 == *name)
                || MISC.iter().any(|s| s.0 == *name)
                || ZERO.iter().any(|s| s.0 == *name)
                || BY_LANE.iter().any(|s| s.0 == *name)
                || matches!(*name, "fcmle" | "fcmlt");
            assert!(known, "{name}");
        }
    }
}
