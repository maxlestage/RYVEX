//! The floating-point and vector instructions of AArch64, those of AES and
//! SHA included.

use super::memory::list_address;
use super::{Lanes, Op, Reg, Result, Width, condition, general, number, up_to, wrong};

/// The field of the type of a scalar float instruction.
fn kind(r: &Reg) -> Option<u32> {
    match r.width {
        Width::S => Some(0),
        Width::D => Some(1),
        Width::H => Some(3),
        _ => None,
    }
}

/// The numbers of scalar float registers of one type, and the field of it.
fn floats<const N: usize>(ops: &[Op]) -> Option<([u32; N], u32)> {
    let mut out = [0; N];
    let mut own = None;
    if ops.len() != N {
        return None;
    }
    for (o, op) in out.iter_mut().zip(ops) {
        let Op::Reg(r) = op else { return None };
        let k = kind(r)?;
        if own.is_some_and(|o| o != k) {
            return None;
        }
        own = Some(k);
        *o = r.n;
    }
    Some((out, own?))
}

/// The eight bits of a float that an instruction writes.
fn imm8(x: f64) -> Result<u32> {
    let bits = x.to_bits();
    let exp = (bits >> 52 & 0x7ff) as i64 - 1023;
    if bits & 0xffff_ffff_ffff != 0 || !(-3..=4).contains(&exp) {
        return Err(format!("the number {x} is not one that fmov takes"));
    }
    let e = ((exp + 3) as u32) ^ 4;
    Ok(((bits >> 63) as u32 * 128) | (e << 4) | (bits >> 48 & 15) as u32)
}

/// A float written, as `#1.0` or as a whole number.
pub fn float_of(op: &Op) -> Option<f64> {
    match op {
        Op::Float(x) => Some(*x),
        Op::Imm(e) => e.constant().map(|n| n as f64),
        _ => None,
    }
}

/// The scalar floating-point instructions.
pub fn float(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    const TWO: [&str; 9] = ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"];
    const ONE: [(&str, u32); 15] = [
        ("fmov", 0),
        ("fabs", 1),
        ("fneg", 2),
        ("fsqrt", 3),
        ("frintn", 8),
        ("frintp", 9),
        ("frintm", 10),
        ("frintz", 11),
        ("frinta", 12),
        ("frintx", 14),
        ("frinti", 15),
        ("frint32z", 16),
        ("frint32x", 17),
        ("frint64z", 18),
        ("frint64x", 19),
    ];
    if let (Some(k), Some(([d, n, m], t))) = (TWO.iter().position(|x| *x == name), floats(ops)) {
        return Ok(Some(0x1e20_0800 | t << 22 | m << 16 | (k as u32) << 12 | n << 5 | d));
    }
    if let (Some(&(_, k)), Some(([d, n], t))) = (ONE.iter().find(|x| x.0 == name), floats(ops)) {
        if k >= 16 && t > 1 {
            return wrong();
        }
        return Ok(Some(0x1e20_4000 | t << 22 | k << 15 | n << 5 | d));
    }
    Ok(Some(match (name, ops) {
        ("fmadd" | "fmsub" | "fnmadd" | "fnmsub", _) => {
            let Some(([d, n, m, a], t)) = floats(ops) else { return wrong() };
            let (o1, o0) = (name.starts_with("fn") as u32, name.ends_with("sub") as u32);
            0x1f00_0000 | t << 22 | o1 << 21 | m << 16 | o0 << 15 | a << 10 | n << 5 | d
        }
        ("fcmp" | "fcmpe", [Op::Reg(n), m]) => {
            let Some(t) = kind(n) else { return wrong() };
            let base = 0x1e20_2000 | t << 22 | n.n << 5 | ((name == "fcmpe") as u32) << 4;
            match m {
                Op::Reg(m) if kind(m) == Some(t) => base | m.n << 16,
                m if float_of(m) == Some(0.0) => base | 8,
                _ => return wrong(),
            }
        }
        ("fccmp" | "fccmpe", [n, m, flags, Op::Name(cc)]) => {
            let Some(([n, m], t)) = floats(&[n.clone(), m.clone()]) else { return wrong() };
            let cc = condition(&cc.to_ascii_lowercase()).ok_or("no condition")?;
            let e = ((name == "fccmpe") as u32) << 4;
            0x1e20_0400 | t << 22 | m << 16 | cc << 12 | n << 5 | e | up_to(flags, 15)?
        }
        ("fcsel", [regs @ .., Op::Name(cc)]) => {
            let Some(([d, n, m], t)) = floats(regs) else { return wrong() };
            let cc = condition(&cc.to_ascii_lowercase()).ok_or("no condition")?;
            0x1e20_0c00 | t << 22 | m << 16 | cc << 12 | n << 5 | d
        }
        ("fcvt", [Op::Reg(d), Op::Reg(n)]) => match (kind(d), kind(n)) {
            (Some(to), Some(from)) if to != from => 0x1e22_4000 | from << 22 | to << 15 | n.n << 5 | d.n,
            _ => return wrong(),
        },
        ("fmov", [Op::Reg(d), Op::Lane(n, 3, 1)]) if d.width == Width::X && !d.sp => 0x9eae_0000 | n << 5 | d.n,
        ("fmov", [Op::Lane(d, 3, 1), Op::Reg(n)]) if n.width == Width::X && !n.sp => 0x9eaf_0000 | n.n << 5 | d,
        ("fmov", [Op::Reg(d), Op::Reg(n)]) if !d.sp && !n.sp => {
            let (word, sizes) = match (kind(d), kind(n)) {
                (Some(t), None) => (0x1e27_0000 | t << 22, (d.width, n.width)),
                (None, Some(t)) => (0x1e26_0000 | t << 22, (n.width, d.width)),
                _ => return wrong(),
            };
            let sf = match sizes {
                (Width::S | Width::H, Width::W) => 0,
                (Width::D | Width::H, Width::X) => 1,
                _ => return wrong(),
            };
            word | sf << 31 | n.n << 5 | d.n
        }
        ("fmov", [Op::Reg(d), imm]) if kind(d).is_some() && float_of(imm).is_some() => {
            let (t, x) = (kind(d).unwrap_or(0), float_of(imm).unwrap_or(0.0));
            if x == 0.0 {
                // From the register of zeros.
                let sf = (d.width == Width::D) as u32;
                return Ok(Some(0x1e27_03e0 | sf << 31 | t << 22 | d.n));
            }
            0x1e20_1000 | t << 22 | imm8(x)? << 13 | d.n
        }
        ("fjcvtzs", [d, Op::Reg(n)]) if n.width == Width::D => match general(d)? {
            (d, 0) => 0x1e7e_0000 | n.n << 5 | d,
            _ => return wrong(),
        },
        ("scvtf" | "ucvtf", [Op::Reg(d), n]) if general(n).is_ok() => {
            let (Some(t), (n, sf)) = (kind(d), general(n)?) else { return wrong() };
            0x1e22_0000 | sf << 31 | t << 22 | ((name == "ucvtf") as u32) << 16 | n << 5 | d.n
        }
        // Of fixed point: `#n` bits after the point.
        ("scvtf" | "ucvtf", [Op::Reg(d), n, bits @ Op::Imm(_)]) if general(n).is_ok() => {
            let (Some(t), (n, sf)) = (kind(d), general(n)?) else { return wrong() };
            0x1e02_0000 | sf << 31 | t << 22 | ((name == "ucvtf") as u32) << 16 | after(bits, sf)? | n << 5 | d.n
        }
        ("fcvtzs" | "fcvtzu", [d, Op::Reg(n), bits @ Op::Imm(_)]) if general(d).is_ok() => {
            let (Some(t), (d, sf)) = (kind(n), general(d)?) else { return wrong() };
            0x1e18_0000 | sf << 31 | t << 22 | ((name == "fcvtzu") as u32) << 16 | after(bits, sf)? | n.n << 5 | d
        }
        (_, [d, Op::Reg(n)]) if name.len() == 6 && name.starts_with("fcvt") && general(d).is_ok() => {
            let (Some(t), (d, sf)) = (kind(n), general(d)?) else { return wrong() };
            let unsigned = match name.as_bytes()[5] {
                b's' => 0,
                b'u' => 1,
                _ => return Ok(None),
            };
            let mode = match name.as_bytes()[4] {
                b'n' => 0,
                b'p' => 1 << 19,
                b'm' => 2 << 19,
                b'z' => 3 << 19,
                b'a' => 4 << 16,
                _ => return Ok(None),
            };
            0x1e20_0000 | sf << 31 | t << 22 | mode | unsigned << 16 | n.n << 5 | d
        }
        _ => return Ok(None),
    }))
}

/// The field of the bits after the point of an integer of 32 bits, or of 64.
fn after(bits: &Op, sf: u32) -> Result<u32> {
    match up_to(bits, 32 << sf)? {
        0 => wrong(),
        n => Ok((64 - n) << 10),
    }
}

/// Which lanes an instruction takes.
#[derive(Clone, Copy, PartialEq)]
pub enum Fit {
    /// Of 1, 2, 4 and 8 bytes (never one lane of 8).
    All,
    /// Not of 8 bytes.
    Small,
    /// Of 2 or 4 bytes.
    Middle,
    /// Of bytes alone, whatever the operation.
    Bytes,
    /// Floats of 4 or 8 bytes: the bit added to the size field.
    Float(u32),
    /// Of 4 bytes, with the bit of floats.
    Four,
}

pub fn fits(fit: Fit, l: Lanes) -> Option<u32> {
    if l.size == 3 && !l.full || l.size > 3 {
        return None;
    }
    match fit {
        Fit::All => Some(l.size),
        Fit::Small => (l.size < 3).then_some(l.size),
        Fit::Middle => (l.size == 1 || l.size == 2).then_some(l.size),
        Fit::Bytes => (l.size == 0).then_some(0),
        Fit::Four => (l.size == 2).then_some(2),
        Fit::Float(bit) => (l.size >= 2).then(|| (l.size - 2) | (bit << 1)),
    }
}

/// Three vectors of the same lanes: the bit `U`, the opcode, the size of
/// those that are of bytes alone.
pub const SAME: [(&str, u32, u32, Fit, u32); 77] = [
    ("shadd", 0, 0x00, Fit::Small, 0),
    ("uhadd", 1, 0x00, Fit::Small, 0),
    ("sqadd", 0, 0x01, Fit::All, 0),
    ("uqadd", 1, 0x01, Fit::All, 0),
    ("srhadd", 0, 0x02, Fit::Small, 0),
    ("urhadd", 1, 0x02, Fit::Small, 0),
    ("and", 0, 0x03, Fit::Bytes, 0),
    ("bic", 0, 0x03, Fit::Bytes, 1),
    ("orr", 0, 0x03, Fit::Bytes, 2),
    ("orn", 0, 0x03, Fit::Bytes, 3),
    ("eor", 1, 0x03, Fit::Bytes, 0),
    ("bsl", 1, 0x03, Fit::Bytes, 1),
    ("bit", 1, 0x03, Fit::Bytes, 2),
    ("bif", 1, 0x03, Fit::Bytes, 3),
    ("shsub", 0, 0x04, Fit::Small, 0),
    ("uhsub", 1, 0x04, Fit::Small, 0),
    ("sqsub", 0, 0x05, Fit::All, 0),
    ("uqsub", 1, 0x05, Fit::All, 0),
    ("cmgt", 0, 0x06, Fit::All, 0),
    ("cmhi", 1, 0x06, Fit::All, 0),
    ("cmge", 0, 0x07, Fit::All, 0),
    ("cmhs", 1, 0x07, Fit::All, 0),
    ("sshl", 0, 0x08, Fit::All, 0),
    ("ushl", 1, 0x08, Fit::All, 0),
    ("sqshl", 0, 0x09, Fit::All, 0),
    ("uqshl", 1, 0x09, Fit::All, 0),
    ("srshl", 0, 0x0a, Fit::All, 0),
    ("urshl", 1, 0x0a, Fit::All, 0),
    ("sqrshl", 0, 0x0b, Fit::All, 0),
    ("uqrshl", 1, 0x0b, Fit::All, 0),
    ("smax", 0, 0x0c, Fit::Small, 0),
    ("umax", 1, 0x0c, Fit::Small, 0),
    ("smin", 0, 0x0d, Fit::Small, 0),
    ("umin", 1, 0x0d, Fit::Small, 0),
    ("sabd", 0, 0x0e, Fit::Small, 0),
    ("uabd", 1, 0x0e, Fit::Small, 0),
    ("saba", 0, 0x0f, Fit::Small, 0),
    ("uaba", 1, 0x0f, Fit::Small, 0),
    ("add", 0, 0x10, Fit::All, 0),
    ("sub", 1, 0x10, Fit::All, 0),
    ("cmtst", 0, 0x11, Fit::All, 0),
    ("cmeq", 1, 0x11, Fit::All, 0),
    ("mla", 0, 0x12, Fit::Small, 0),
    ("mls", 1, 0x12, Fit::Small, 0),
    ("mul", 0, 0x13, Fit::Small, 0),
    ("pmul", 1, 0x13, Fit::Bytes, 0),
    ("smaxp", 0, 0x14, Fit::Small, 0),
    ("umaxp", 1, 0x14, Fit::Small, 0),
    ("sminp", 0, 0x15, Fit::Small, 0),
    ("uminp", 1, 0x15, Fit::Small, 0),
    ("sqdmulh", 0, 0x16, Fit::Middle, 0),
    ("sqrdmulh", 1, 0x16, Fit::Middle, 0),
    ("addp", 0, 0x17, Fit::All, 0),
    ("fmla", 0, 0x19, Fit::Float(0), 0),
    ("fmls", 0, 0x19, Fit::Float(1), 0),
    ("fadd", 0, 0x1a, Fit::Float(0), 0),
    ("fsub", 0, 0x1a, Fit::Float(1), 0),
    ("faddp", 1, 0x1a, Fit::Float(0), 0),
    ("fabd", 1, 0x1a, Fit::Float(1), 0),
    ("fmul", 1, 0x1b, Fit::Float(0), 0),
    ("fcmeq", 0, 0x1c, Fit::Float(0), 0),
    ("fcmge", 1, 0x1c, Fit::Float(0), 0),
    ("fcmgt", 1, 0x1c, Fit::Float(1), 0),
    ("fmax", 0, 0x1e, Fit::Float(0), 0),
    ("fmin", 0, 0x1e, Fit::Float(1), 0),
    ("fmaxnm", 0, 0x18, Fit::Float(0), 0),
    ("fdiv", 1, 0x1f, Fit::Float(0), 0),
    ("fminnm", 0, 0x18, Fit::Float(1), 0),
    ("fmaxnmp", 1, 0x18, Fit::Float(0), 0),
    ("fminnmp", 1, 0x18, Fit::Float(1), 0),
    ("fmulx", 0, 0x1b, Fit::Float(0), 0),
    ("facge", 1, 0x1d, Fit::Float(0), 0),
    ("facgt", 1, 0x1d, Fit::Float(1), 0),
    ("fmaxp", 1, 0x1e, Fit::Float(0), 0),
    ("fminp", 1, 0x1e, Fit::Float(1), 0),
    ("frecps", 0, 0x1f, Fit::Float(0), 0),
    ("frsqrts", 0, 0x1f, Fit::Float(1), 0),
];

/// Three vectors of the same lanes.
pub fn three(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let Some(&(_, u, op, fit, own)) = SAME.iter().find(|s| s.0 == name) else { return Ok(None) };
    match ops {
        [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)] if l == a && l == b => {
            let Some(size) = fits(fit, *l) else { return wrong() };
            let size = if fit == Fit::Bytes { own } else { size };
            Ok(Some(q(*l) | u << 29 | 0x0e20_0400 | size << 22 | m << 16 | op << 11 | n << 5 | d))
        }
        _ => Ok(None),
    }
}

pub fn q(l: Lanes) -> u32 {
    (l.full as u32) << 30
}

/// Two vectors: `U`, the opcode, the lanes, the size of those of bytes.
pub const MISC: [(&str, u32, u32, Fit, u32); 44] = [
    ("rev64", 0, 0x00, Fit::Small, 0),
    ("rev16", 0, 0x01, Fit::Bytes, 0),
    ("cls", 0, 0x04, Fit::Small, 0),
    ("clz", 1, 0x04, Fit::Small, 0),
    ("cnt", 0, 0x05, Fit::Bytes, 0),
    ("not", 1, 0x05, Fit::Bytes, 0),
    ("mvn", 1, 0x05, Fit::Bytes, 0),
    ("rbit", 1, 0x05, Fit::Bytes, 1),
    ("abs", 0, 0x0b, Fit::All, 0),
    ("neg", 1, 0x0b, Fit::All, 0),
    ("fabs", 0, 0x0f, Fit::Float(1), 0),
    ("fneg", 1, 0x0f, Fit::Float(1), 0),
    ("fsqrt", 1, 0x1f, Fit::Float(1), 0),
    ("scvtf", 0, 0x1d, Fit::Float(0), 0),
    ("ucvtf", 1, 0x1d, Fit::Float(0), 0),
    ("fcvtzs", 0, 0x1b, Fit::Float(1), 0),
    ("fcvtzu", 1, 0x1b, Fit::Float(1), 0),
    ("fcvtns", 0, 0x1a, Fit::Float(0), 0),
    ("fcvtnu", 1, 0x1a, Fit::Float(0), 0),
    ("fcvtps", 0, 0x1a, Fit::Float(1), 0),
    ("fcvtpu", 1, 0x1a, Fit::Float(1), 0),
    ("fcvtms", 0, 0x1b, Fit::Float(0), 0),
    ("fcvtmu", 1, 0x1b, Fit::Float(0), 0),
    ("fcvtas", 0, 0x1c, Fit::Float(0), 0),
    ("fcvtau", 1, 0x1c, Fit::Float(0), 0),
    ("frecpe", 0, 0x1d, Fit::Float(1), 0),
    ("frsqrte", 1, 0x1d, Fit::Float(1), 0),
    ("frintn", 0, 0x18, Fit::Float(0), 0),
    ("frintp", 0, 0x18, Fit::Float(1), 0),
    ("frintm", 0, 0x19, Fit::Float(0), 0),
    ("frintz", 0, 0x19, Fit::Float(1), 0),
    ("frinta", 1, 0x18, Fit::Float(0), 0),
    ("frintx", 1, 0x19, Fit::Float(0), 0),
    ("frinti", 1, 0x19, Fit::Float(1), 0),
    ("frint32z", 0, 0x1e, Fit::Float(0), 0),
    ("frint32x", 1, 0x1e, Fit::Float(0), 0),
    ("frint64z", 0, 0x1f, Fit::Float(0), 0),
    ("frint64x", 1, 0x1f, Fit::Float(0), 0),
    ("urecpe", 0, 0x1c, Fit::Four, 0),
    ("ursqrte", 1, 0x1c, Fit::Four, 0),
    ("suqadd", 0, 0x03, Fit::All, 0),
    ("usqadd", 1, 0x03, Fit::All, 0),
    ("sqabs", 0, 0x07, Fit::All, 0),
    ("sqneg", 1, 0x07, Fit::All, 0),
];

/// Comparisons with zero: `U`, the opcode.
pub const ZERO: [(&str, u32, u32); 5] =
    [("cmgt", 0, 0x08), ("cmge", 1, 0x08), ("cmeq", 0, 0x09), ("cmle", 1, 0x09), ("cmlt", 0, 0x0a)];

/// Of all the lanes to one: `U`, the opcode, whether the result is wider.
const ACROSS: [(&str, u32, u32, bool); 7] = [
    ("saddlv", 0, 0x03, true),
    ("uaddlv", 1, 0x03, true),
    ("smaxv", 0, 0x0a, false),
    ("umaxv", 1, 0x0a, false),
    ("sminv", 0, 0x1a, false),
    ("uminv", 1, 0x1a, false),
    ("addv", 0, 0x1b, false),
];

/// Three vectors, the first of lanes twice as wide: the opcode, whether the
/// second is as wide too.
const LONG: [(&str, u32, bool); 9] = [
    ("addl", 0x0, false),
    ("addw", 0x1, true),
    ("subl", 0x2, false),
    ("subw", 0x3, true),
    ("abal", 0x5, false),
    ("abdl", 0x7, false),
    ("mlal", 0x8, false),
    ("mlsl", 0xa, false),
    ("mull", 0xc, false),
];

/// Shifts by a number, to the right or to the left: `U`, the opcode.
const BY: [(&str, u32, u32, bool); 18] = [
    ("sshr", 0, 0x00, true),
    ("ushr", 1, 0x00, true),
    ("ssra", 0, 0x02, true),
    ("usra", 1, 0x02, true),
    ("srshr", 0, 0x04, true),
    ("urshr", 1, 0x04, true),
    ("srsra", 0, 0x06, true),
    ("ursra", 1, 0x06, true),
    ("sri", 1, 0x08, true),
    ("shl", 0, 0x0a, false),
    ("sli", 1, 0x0a, false),
    ("sqshlu", 1, 0x0c, false),
    ("sqshl", 0, 0x0e, false),
    ("uqshl", 1, 0x0e, false),
    // Between floats and numbers with bits after the point.
    ("scvtf", 0, 0x1c, true),
    ("ucvtf", 1, 0x1c, true),
    ("fcvtzs", 0, 0x1f, true),
    ("fcvtzu", 1, 0x1f, true),
];

/// Shifts to the right into lanes half as wide.
pub const NARROW: [(&str, u32, u32); 8] = [
    ("shrn", 0, 0x10),
    ("rshrn", 0, 0x11),
    ("sqshrun", 1, 0x10),
    ("sqrshrun", 1, 0x11),
    ("sqshrn", 0, 0x12),
    ("uqshrn", 1, 0x12),
    ("sqrshrn", 0, 0x13),
    ("uqrshrn", 1, 0x13),
];

const PERMUTE: [(&str, u32); 6] = [("uzp1", 1), ("trn1", 2), ("zip1", 3), ("uzp2", 5), ("trn2", 6), ("zip2", 7)];

/// By one lane of a vector: `U`, the opcode, whether of floats.
pub const BY_LANE: [(&str, u32, u32, bool); 11] = [
    ("mul", 0, 0x8, false),
    ("mla", 1, 0x0, false),
    ("mls", 1, 0x4, false),
    ("fmla", 0, 0x1, true),
    ("fmls", 0, 0x5, true),
    ("fmul", 0, 0x9, true),
    ("fmulx", 1, 0x9, true),
    ("sqdmulh", 0, 0xc, false),
    ("sqrdmulh", 0, 0xd, false),
    ("sqrdmlah", 1, 0xd, false),
    ("sqrdmlsh", 1, 0xf, false),
];

/// AES and SHA of two vector registers: the word, the names of the lanes.
const CRYPTO: [(&str, u32, u32); 7] = [
    ("aese", 0x4e28_4800, 0),
    ("aesd", 0x4e28_5800, 0),
    ("aesmc", 0x4e28_6800, 0),
    ("aesimc", 0x4e28_7800, 0),
    ("sha1su1", 0x5e28_1800, 2),
    ("sha256su0", 0x5e28_2800, 2),
    ("sha512su0", 0xcec0_8000, 3),
];

/// Whether an instruction computes with floats and has a form of 16 bits
/// that is as the others.
pub fn neon_float(name: &str) -> bool {
    let of = |fit: Fit| matches!(fit, Fit::Float(_));
    let (same, two) = (SAME.iter().find(|s| s.0 == name), MISC.iter().find(|m| m.0 == name));
    let last = !name.starts_with("frint32") && !name.starts_with("frint64");
    last && (same.is_some_and(|s| of(s.3))
        || two.is_some_and(|m| of(m.3))
        || matches!(name, "frecpx" | "fcmle" | "fcmlt" | "fmaxnmv" | "fminnmv" | "fmaxv" | "fminv"))
}

/// The scalar register of `size`, the logarithm of its bytes.
pub fn scalar(op: &Op, size: u32) -> Option<u32> {
    let width = [Width::B, Width::H, Width::S, Width::D, Width::Q][size as usize];
    match op {
        Op::Reg(r) if r.width == width => Some(r.n),
        _ => None,
    }
}

pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if let Some(word) = super::half::encode(name, ops)? {
        return Ok(Some(word));
    }
    if let Some(word) = super::single::encode(name, ops)? {
        return Ok(Some(word));
    }
    if let Some(word) = super::single::more(name, ops)? {
        return Ok(Some(word));
    }
    if let Some(word) = three(name, ops)? {
        return Ok(Some(word));
    }
    if let (Some(&(_, u, op, fit, own)), [Op::Vec(d, l), Op::Vec(n, a)]) = (MISC.iter().find(|m| m.0 == name), ops) {
        let Some(size) = fits(fit, *l).filter(|_| l == a) else { return wrong() };
        let size = if fit == Fit::Bytes { own } else { size };
        return Ok(Some(q(*l) | u << 29 | 0x0e20_0800 | size << 22 | op << 12 | n << 5 | d));
    }
    if let (Some(&(_, u, op)), [Op::Vec(d, l), Op::Vec(n, a), zero]) = (ZERO.iter().find(|m| m.0 == name), ops)
        && !matches!(zero, Op::Vec(..))
    {
        let Some(size) = fits(Fit::All, *l).filter(|_| l == a && number(zero) == Ok(0)) else { return wrong() };
        return Ok(Some(q(*l) | u << 29 | 0x0e20_0800 | size << 22 | op << 12 | n << 5 | d));
    }
    if let (Some(&(_, u, op, wider)), [d, Op::Vec(n, l)]) = (ACROSS.iter().find(|m| m.0 == name), ops) {
        let Some(d) = scalar(d, l.size + wider as u32) else { return wrong() };
        if l.size > 2 || l.size == 2 && !l.full {
            return wrong();
        }
        return Ok(Some(q(*l) | u << 29 | 0x0e30_0800 | l.size << 22 | op << 12 | n << 5 | d));
    }
    // The names with a `2` at the end work on the high half.
    let (base, high) = match name.strip_suffix('2') {
        Some(b) if !PERMUTE.iter().any(|p| p.0 == name) => (b, true),
        _ => (name, false),
    };
    let half = |l: &Lanes| l.full == high && l.size < 3;
    let twice = |a: &Lanes, b: &Lanes| a.full && a.size == b.size + 1;
    if let Some((u, &(_, op, wide))) = match base.split_at_checked(1) {
        Some((s @ ("s" | "u"), rest)) => LONG.iter().find(|l| l.0 == rest).map(|l| ((s == "u") as u32, l)),
        _ => None,
    } {
        let [Op::Vec(d, dl), Op::Vec(n, nl), m] = ops else { return wrong() };
        return match m {
            Op::Vec(m, ml) if half(ml) && twice(dl, ml) && if wide { nl == dl } else { nl == ml } => {
                Ok(Some(q(*ml) | u << 29 | 0x0e20_0000 | ml.size << 22 | m << 16 | op << 12 | n << 5 | d))
            }
            // By one lane.
            Op::Lane(m, size, i) if matches!(op, 0x8 | 0xa | 0xc) && half(nl) && twice(dl, nl) && *size == nl.size => {
                let op = match op {
                    0x8 => 0x2,
                    0xa => 0x6,
                    _ => 0xa,
                };
                Ok(Some(q(*nl) | u << 29 | 0x0f00_0000 | *size << 22 | lane(*m, *size, *i)? | op << 12 | n << 5 | d))
            }
            _ => wrong(),
        };
    }
    if let (Some(&(_, u, op, right)), [d, n, by]) = (BY.iter().find(|m| m.0 == name), ops) {
        let (size, full, d, n, one) = match (d, n) {
            (Op::Vec(d, l), Op::Vec(n, a)) if l == a && (l.size < 3 || l.full) && l.size < 4 => {
                (l.size, q(*l), *d, *n, 0)
            }
            _ => match (scalar(d, 3), scalar(n, 3)) {
                (Some(d), Some(n)) => (3, 1 << 30, d, n, 1 << 28),
                _ => return wrong(),
            },
        };
        if op >= 0x1c && size < 1 {
            return wrong();
        }
        let bits = 8 << size;
        let k = up_to(by, bits)?;
        if right && k == 0 || !right && k == bits {
            return wrong();
        }
        let imm = if right { 2 * bits - k } else { bits + k };
        return Ok(Some(full | one | u << 29 | 0x0f00_0400 | imm << 16 | op << 11 | n << 5 | d));
    }
    if let Some(&(_, u, op)) = NARROW.iter().find(|m| m.0 == base) {
        let [Op::Vec(d, l), Op::Vec(n, a), by] = ops else { return wrong() };
        let bits = 8 << l.size;
        let k = up_to(by, bits)?;
        if !half(l) || !twice(a, l) || k == 0 {
            return wrong();
        }
        return Ok(Some(q(*l) | u << 29 | 0x0f00_0400 | (2 * bits - k) << 16 | op << 11 | n << 5 | d));
    }
    if let (Some(&(_, op)), [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)]) = (PERMUTE.iter().find(|m| m.0 == name), ops)
    {
        let Some(size) = fits(Fit::All, *l).filter(|_| l == a && l == b) else { return wrong() };
        return Ok(Some(q(*l) | 0x0e00_0800 | size << 22 | m << 16 | op << 12 | n << 5 | d));
    }
    if let (Some(&(_, u, op, float)), [Op::Vec(d, l), Op::Vec(n, a), Op::Lane(m, size, i)]) =
        (BY_LANE.iter().find(|m| m.0 == name), ops)
    {
        let good = if float { l.size == 2 || l.size == 3 && l.full } else { l.size == 1 || l.size == 2 };
        if l != a || *size != l.size || !good {
            return wrong();
        }
        return Ok(Some(q(*l) | u << 29 | 0x0f00_0000 | l.size << 22 | lane(*m, *size, *i)? | op << 12 | n << 5 | d));
    }
    if let (Some(&(_, word, size)), [Op::Vec(d, l), Op::Vec(n, a)]) = (CRYPTO.iter().find(|m| m.0 == name), ops) {
        if l != a || *l != (Lanes { size, full: true }) {
            return wrong();
        }
        return Ok(Some(word | n << 5 | d));
    }
    if name.starts_with("sha") {
        return sha(name, ops);
    }
    if let Some(word) = list(name, ops)? {
        return Ok(Some(word));
    }
    copies(name, ops)
}

/// The fields of a lane in the instructions by one lane.
pub fn lane(m: u32, size: u32, i: u32) -> Result<u32> {
    match size {
        1 if m < 16 => Ok((i & 1) << 20 | (i >> 1 & 1) << 21 | (i >> 2) << 11 | m << 16),
        2 => Ok((i & 1) << 21 | (i >> 1) << 11 | m << 16),
        3 => Ok(i << 11 | m << 16),
        _ => wrong(),
    }
}

fn sha(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let four = |op: &Op| match op {
        Op::Vec(n, Lanes { size: 2, full: true }) => Some(*n),
        _ => None,
    };
    let word = match (name, ops) {
        ("sha1h", [d, n]) => match (scalar(d, 2), scalar(n, 2)) {
            (Some(d), Some(n)) => 0x5e28_0800 | n << 5 | d,
            _ => return wrong(),
        },
        ("sha1c" | "sha1p" | "sha1m", [d, n, m]) => match (scalar(d, 4), scalar(n, 2), four(m)) {
            (Some(d), Some(n), Some(m)) => {
                let op = "cpm".find(&name[4..]).expect("one") as u32;
                0x5e00_0000 | m << 16 | op << 12 | n << 5 | d
            }
            _ => return wrong(),
        },
        ("sha256h" | "sha256h2", [d, n, m]) => match (scalar(d, 4), scalar(n, 4), four(m)) {
            (Some(d), Some(n), Some(m)) => 0x5e00_4000 | m << 16 | ((name == "sha256h2") as u32) << 12 | n << 5 | d,
            _ => return wrong(),
        },
        ("sha1su0" | "sha256su1", [d, n, m]) => match (four(d), four(n), four(m)) {
            (Some(d), Some(n), Some(m)) => {
                (if name == "sha1su0" { 0x5e00_3000 } else { 0x5e00_6000 }) | m << 16 | n << 5 | d
            }
            _ => return wrong(),
        },
        _ => return Ok(None),
    };
    Ok(Some(word))
}

/// Loads and stores of whole vectors, of lanes and of copies.
fn list(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let (load, rest) = match name.strip_prefix("ld").map(|r| (1, r)).or(name.strip_prefix("st").map(|r| (0, r))) {
        Some(x) => x,
        None => return Ok(None),
    };
    let (count, copy) = match (rest, load) {
        ("1" | "2" | "3" | "4", _) => (rest.as_bytes()[0] - b'0', false),
        ("1r" | "2r" | "3r" | "4r", 1) => (rest.as_bytes()[0] - b'0', true),
        _ => return Ok(None),
    };
    let count = u32::from(count);
    let [Op::List(t, regs, l, index), address @ ..] = ops else { return wrong() };
    if !(*regs == count || count == 1 && index.is_none() && !copy) || l.size > 3 {
        return wrong();
    }
    if copy || index.is_some() {
        let size = l.size;
        let (n, post) = list_address(address, count << size)?;
        let post = post.map_or(0, |m| 1 << 23 | m << 16);
        // Of one lane, its number is spread over three fields.
        let (full, op, s, sz) = match index {
            None => (l.full as u32, 6, 0, size),
            Some(_) if copy => return wrong(),
            Some(i) => match size {
                0 => (i >> 3, 0, i >> 2 & 1, i & 3),
                1 => (i >> 2, 2, i >> 1 & 1, (i & 1) << 1),
                2 => (i >> 1, 4, i & 1, 0),
                _ => (*i, 4, 0, 1),
            },
        };
        let (r, more) = ((count - 1) & 1, (count - 1) >> 1);
        return Ok(Some(
            0x0d00_0000
                | full << 30
                | post
                | load << 22
                | r << 21
                | (op | more) << 13
                | s << 12
                | sz << 10
                | n << 5
                | t,
        ));
    }
    // One lane of eight bytes is for `ld1` and `st1` alone.
    if l.size == 3 && !l.full && count != 1 {
        return wrong();
    }
    let op = match (count, regs) {
        (1, 1) => 7,
        (1, 2) => 10,
        (1, 3) => 6,
        (1, _) => 2,
        (2, _) => 8,
        (3, _) => 4,
        _ => 0,
    };
    let (n, post) = list_address(address, regs * if l.full { 16 } else { 8 })?;
    let post = post.map_or(0, |m| 1 << 23 | m << 16);
    Ok(Some(q(*l) | 0x0c00_0000 | post | load << 22 | op << 12 | l.size << 10 | n << 5 | t))
}

/// Copies between lanes and registers, constants, tables, narrowing.
fn copies(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let place = |size: u32, i: u32| (i << 1 | 1) << size;
    // The general register that has a lane of this size.
    let general_of = |op: &Op, size: u32| match general(op) {
        Ok((n, sf)) if sf == (size == 3) as u32 => Some(n),
        _ => None,
    };
    Ok(Some(match (name, ops) {
        ("dup", [Op::Vec(d, l), Op::Lane(n, size, i)]) if l.size == *size && (l.size < 3 || l.full) => {
            q(*l) | 0x0e00_0400 | place(*size, *i) << 16 | n << 5 | d
        }
        ("dup", [Op::Vec(d, l), n]) if l.size < 3 || l.full => {
            let Some(n) = general_of(n, l.size) else { return wrong() };
            q(*l) | 0x0e00_0c00 | place(l.size, 0) << 16 | n << 5 | d
        }
        ("dup" | "mov", [d @ Op::Reg(_), Op::Lane(n, size, i)]) if let Some(d) = scalar(d, *size) => {
            0x5e00_0400 | place(*size, *i) << 16 | n << 5 | d
        }
        ("umov" | "mov", [d @ Op::Reg(_), Op::Lane(n, size, i)]) if name == "umov" || *size >= 2 => {
            let Some(d) = general_of(d, *size) else { return wrong() };
            ((*size == 3) as u32) << 30 | 0x0e00_3c00 | place(*size, *i) << 16 | n << 5 | d
        }
        ("smov", [d, Op::Lane(n, size, i)]) => {
            let (d, sf) = general(d)?;
            if *size > 1 + sf {
                return wrong();
            }
            sf << 30 | 0x0e00_2c00 | place(*size, *i) << 16 | n << 5 | d
        }
        ("ins" | "mov", [Op::Lane(d, size, i), Op::Lane(n, own, j)]) if size == own => {
            0x6e00_0400 | place(*size, *i) << 16 | (j << size) << 11 | n << 5 | d
        }
        ("ins" | "mov", [Op::Lane(d, size, i), n]) => {
            let Some(n) = general_of(n, *size) else { return wrong() };
            0x4e00_1c00 | place(*size, *i) << 16 | n << 5 | d
        }
        ("mov", [Op::Vec(d, l), Op::Vec(n, a)]) if l == a && l.size == 0 => q(*l) | 0x0ea0_1c00 | n << 16 | n << 5 | d,
        ("ext", [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b), i]) if l == a && l == b && l.size == 0 => {
            q(*l) | 0x2e00_0000 | m << 16 | up_to(i, if l.full { 15 } else { 7 })? << 11 | n << 5 | d
        }
        ("tbl" | "tbx", [Op::Vec(d, l), Op::List(n, count, Lanes { size: 0, full: true }, None), Op::Vec(m, b)])
            if l == b && l.size == 0 =>
        {
            q(*l) | 0x0e00_0000 | m << 16 | (count - 1) << 13 | ((name == "tbx") as u32) << 12 | n << 5 | d
        }
        ("rev32", [Op::Vec(d, l), Op::Vec(n, a)]) if l == a && l.size < 2 => {
            q(*l) | 0x2e20_0800 | l.size << 22 | n << 5 | d
        }
        ("addp", [d, Op::Vec(n, Lanes { size: 3, full: true })]) if let Some(d) = scalar(d, 3) => {
            0x5ef1_b800 | n << 5 | d
        }
        ("sxtl" | "uxtl" | "sxtl2" | "uxtl2" | "sshll" | "ushll" | "sshll2" | "ushll2", _) => {
            let (d, l, n, a, k) = match ops {
                [Op::Vec(d, l), Op::Vec(n, a)] if name.contains('x') => (d, l, n, a, 0),
                [Op::Vec(d, l), Op::Vec(n, a), by] if !name.contains('x') && a.size < 3 => {
                    (d, l, n, a, up_to(by, (8 << a.size) - 1)?)
                }
                _ => return wrong(),
            };
            if a.size > 2 || a.full != name.ends_with('2') || !l.full || l.size != a.size + 1 {
                return wrong();
            }
            let u = name.starts_with('u') as u32;
            q(*a) | u << 29 | 0x0f00_a400 | ((8 << a.size) + k) << 16 | n << 5 | d
        }
        (
            "xtn" | "xtn2" | "sqxtn" | "sqxtn2" | "uqxtn" | "uqxtn2" | "sqxtun" | "sqxtun2",
            [Op::Vec(d, l), Op::Vec(n, a)],
        ) => {
            if l.size > 2 || l.full != name.ends_with('2') || !a.full || a.size != l.size + 1 {
                return wrong();
            }
            let (u, op) = match name.trim_end_matches('2') {
                "xtn" => (0, 0x12),
                "sqxtun" => (1, 0x12),
                "sqxtn" => (0, 0x14),
                _ => (1, 0x14),
            };
            q(*l) | u << 29 | 0x0e20_0800 | l.size << 22 | op << 12 | n << 5 | d
        }
        ("pmull" | "pmull2", [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b)])
            if a == b && a.full == name.ends_with('2') && l.full && matches!((l.size, a.size), (1, 0) | (4, 3)) =>
        {
            q(*a) | 0x0e20_e000 | a.size << 22 | m << 16 | n << 5 | d
        }
        ("eor3" | "bcax", [Op::Vec(d, l), Op::Vec(n, a), Op::Vec(m, b), Op::Vec(c, e)])
            if [a, b, e] == [l; 3] && l.size == 0 && l.full =>
        {
            0xce00_0000 | ((name == "bcax") as u32) << 21 | m << 16 | c << 10 | n << 5 | d
        }
        ("movi" | "mvni" | "orr" | "bic", [Op::Vec(d, l), imm @ Op::Imm(_), rest @ ..]) => {
            let u = matches!(name, "mvni" | "bic") as u32;
            // On the bits that are there, for the two last ones.
            let on = matches!(name, "orr" | "bic") as u32;
            let word = |cmode: u32, op: u32, imm: u32| {
                q(*l) | op << 29 | 0x0f00_0400 | (imm >> 5) << 16 | cmode << 12 | (imm & 31) << 5 | d
            };
            let by = match rest {
                [] => 0,
                // The bits that come in are ones.
                [Op::Shift("msl", Some(n @ (8 | 16)))] if l.size == 2 && on == 0 => {
                    return Ok(Some(word(12 | n >> 4, u, up_to(imm, 255)?)));
                }
                [Op::Shift("lsl", Some(n))] if n % 8 == 0 => n / 8,
                _ => return wrong(),
            };
            match l.size {
                0 if u + on == 0 && rest.is_empty() => word(14, 0, up_to(imm, 255)?),
                1 if by < 2 => word(8 | by << 1 | on, u, up_to(imm, 255)?),
                2 if by < 4 => word(by << 1 | on, u, up_to(imm, 255)?),
                // Each byte is 0 or 255.
                3 if l.full && u + on == 0 && rest.is_empty() => word(14, 1, bytes(number(imm)? as u64)?),
                _ => return wrong(),
            }
        }
        ("movi", [d, imm]) if let Some(d) = scalar(d, 3) => {
            let imm = bytes(number(imm)? as u64)?;
            0x2f00_e400 | (imm >> 5) << 16 | (imm & 31) << 5 | d
        }
        ("fmov", [Op::Vec(d, l), imm]) if l.size == 1 => {
            let Some(x) = float_of(imm) else { return wrong() };
            let imm = imm8(x)?;
            q(*l) | 0x0f00_fc00 | (imm >> 5) << 16 | (imm & 31) << 5 | d
        }
        ("fmov", [Op::Vec(d, l), imm]) if l.size == 2 || l.size == 3 && l.full => {
            let Some(x) = float_of(imm) else { return wrong() };
            let imm = imm8(x)?;
            q(*l) | (l.size - 2) << 29 | 0x0f00_f400 | (imm >> 5) << 16 | (imm & 31) << 5 | d
        }
        _ => return Ok(None),
    }))
}

/// One bit for each byte of a number whose bytes are 0 or 255.
fn bytes(n: u64) -> Result<u32> {
    let mut out = 0;
    for (i, b) in n.to_le_bytes().into_iter().enumerate() {
        match b {
            0 => {}
            255 => out |= 1 << i,
            _ => return Err("a number whose bytes are not 0 or 255".into()),
        }
    }
    Ok(out)
}
