//! The choices made on each lane of vectors, as the vectorizer writes them:
//! `b ^ (mask & (a ^ b))` is `a` where the mask is ones and `b` where it is
//! zeros. A backend that has an instruction for it, or for the least or the
//! greatest of two integers, uses that one in place of the four.

use ryvex_ir::{BinOp, CastOp, Function, ICond, Inst, Lane, Value, vector};

/// `mask ? a : b` on each bit, in the instruction found, and what it is made
/// of: the exclusive or, then the `and`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blend {
    pub mask: Value,
    pub a: Value,
    pub b: Value,
    pub made: [Value; 2],
}

/// The least or the greatest of the integers of two vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinMax {
    pub lane: Lane,
    pub greatest: bool,
    pub signed: bool,
    pub a: Value,
    pub b: Value,
}

/// The choice that an instruction makes, when it is one.
pub fn blend(f: &Function, v: Value) -> Option<Blend> {
    let Inst::VBin(BinOp::Xor, x, y) = *f.inst(v) else { return None };
    let of = |b: Value, and: Value| {
        let Inst::VBin(BinOp::And, p, q) = *f.inst(and) else { return None };
        let with = |mask: Value, xor: Value| {
            let Inst::VBin(BinOp::Xor, c, d) = *f.inst(xor) else { return None };
            let a = if d == b {
                c
            } else if c == b {
                d
            } else {
                return None;
            };
            Some(Blend { mask, a, b, made: [xor, and] })
        };
        with(p, q).or_else(|| with(q, p))
    };
    of(x, y).or_else(|| of(y, x))
}

/// The least or the greatest that a choice is, by the comparison that is
/// its mask.
pub fn min_max(f: &Function, c: Blend) -> Option<MinMax> {
    let Inst::VIcmp(cond, x, y) = *f.inst(c.mask) else { return None };
    let lane = f.ty(x)?.lane()?;
    // `cond(a, b) ? a : b`.
    let cond = match (x, y) {
        _ if (x, y) == (c.a, c.b) => cond,
        _ if (x, y) == (c.b, c.a) => cond.swap(),
        _ => return None,
    };
    let (greatest, signed) = match cond {
        ICond::Slt | ICond::Sle => (false, true),
        ICond::Sgt | ICond::Sge => (true, true),
        ICond::Ult | ICond::Ule => (false, false),
        ICond::Ugt | ICond::Uge => (true, false),
        ICond::Eq | ICond::Ne => return None,
    };
    Some(MinMax { lane, greatest, signed, a: c.a, b: c.b })
}

/// `a - b` where `a` is the greater, 0 elsewhere, of unsigned lanes
/// (`psubusb`, `uqsub`), and what it is made of: the difference, then the
/// comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saturated {
    pub lane: Lane,
    pub a: Value,
    pub b: Value,
    pub made: [Value; 2],
}

/// The subtraction that stops at 0 that an instruction makes, when it is
/// one: `(a >= b) & (a - b)`.
pub fn saturated(f: &Function, v: Value) -> Option<Saturated> {
    let Inst::VBin(BinOp::And, x, y) = *f.inst(v) else { return None };
    let of = |mask: Value, sub: Value| {
        let (Inst::VIcmp(cond, p, q), Inst::VBin(BinOp::Sub, a, b)) = (f.inst(mask), f.inst(sub)) else {
            return None;
        };
        let (a, b) = (*a, *b);
        let greater = match cond {
            ICond::Ugt | ICond::Uge => (*p, *q) == (a, b),
            ICond::Ult | ICond::Ule => (*p, *q) == (b, a),
            _ => false,
        };
        greater.then(|| Some(Saturated { lane: f.ty(a)?.lane()?, a, b, made: [sub, mask] })).flatten()
    };
    of(x, y).or_else(|| of(y, x))
}

/// The instructions of a block that its subtractions that stop at 0 leave
/// out, those that `taken` says the backend makes whole.
pub fn saturated_left_out(
    f: &Function,
    insts: &[Value],
    uses: &[u32],
    taken: &dyn Fn(Saturated) -> bool,
) -> Vec<Value> {
    let mut out = vec![];
    for s in insts.iter().filter_map(|&v| saturated(f, v)) {
        let once = |x: Value| uses[x.index()] == 1 && insts.contains(&x);
        if once(s.made[0]) && taken(s) {
            out.extend(s.made.into_iter().filter(|&m| once(m)));
        }
    }
    out
}

/// The difference without its sign (`uabd`): two subtractions that stop at
/// 0, of which one is 0. The two numbers, and all it is made of.
pub fn apart(f: &Function, v: Value) -> Option<(Lane, [Value; 2], Vec<Value>)> {
    let Inst::VBin(BinOp::Or, p, q) = *f.inst(v) else { return None };
    let (x, y) = (saturated(f, p)?, saturated(f, q)?);
    let made = [p, q].into_iter().chain(x.made).chain(y.made).collect();
    ((x.a, x.b) == (y.b, y.a)).then_some((x.lane, [x.a, x.b], made))
}

/// Half the sum of two unsigned numbers, or of the sum and 1 (`pavgb`,
/// `uhadd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mean {
    pub lane: Lane,
    pub up: bool,
    pub a: Value,
    pub b: Value,
    pub made: Vec<Value>,
}

/// The mean that an operation ends: `(a | b) - ((a ^ b) >> 1)` or
/// `(a & b) + ((a ^ b) >> 1)`. The shift is one of lanes of 16 bits: the
/// bits that would go from a byte to the one below are cleared before it.
pub fn mean(f: &Function, v: Value) -> Option<Mean> {
    let (up, both, half) = match *f.inst(v) {
        Inst::VBin(BinOp::Sub, both, half) => (true, both, half),
        Inst::VBin(BinOp::Add, both, half) => (false, both, half),
        _ => return None,
    };
    let lane = f.ty(v)?.lane()?;
    let mut made = vec![both, half];
    let mut under = |x: Value| match *f.inst(x) {
        Inst::Cast(CastOp::Bitcast, y) => {
            made.push(y);
            y
        }
        _ => x,
    };
    let Inst::VBin(BinOp::LShr, x, k) = *f.inst(under(half)) else { return None };
    if f.ty(x)?.lane()? != Lane::I16 || !matches!(f.inst(k), Inst::Iconst(1)) {
        return None;
    }
    let mut xor = x;
    if lane == Lane::I8 {
        let cleared = under(x);
        made.push(x);
        let Inst::VBin(BinOp::And, y, m) = *f.inst(cleared) else { return None };
        let high = vector::from_lanes(lane, (0..lane.count()).map(|_| 0xfe));
        if !matches!(f.inst(m), Inst::VConst(c) if *c == vector::to_bytes(high)) {
            return None;
        }
        xor = y;
    }
    let Inst::VBin(BinOp::Xor, a, b) = *f.inst(xor) else { return None };
    made.push(xor);
    if f.ty(a)?.lane()? != lane {
        return None;
    }
    match *f.inst(both) {
        Inst::VBin(BinOp::Or, p, q) if up && [(p, q), (q, p)].contains(&(a, b)) => {}
        Inst::VBin(BinOp::And, p, q) if !up && [(p, q), (q, p)].contains(&(a, b)) => {}
        _ => return None,
    }
    matches!(lane, Lane::I8 | Lane::I16).then_some(Mean { lane, up, a, b, made })
}

/// The instructions of a block that a choice which `taken` says the
/// backend makes whole leaves out: read only there, and made in the block.
/// `taken` says whether the comparison is left out too. An instruction left
/// out is no choice of its own: what it reads is made for the one that
/// leaves it out.
pub fn left_out(
    f: &Function,
    insts: &[Value],
    uses: &[u32],
    taken: &dyn Fn(Blend) -> Option<bool>,
) -> Vec<(Value, Vec<Value>)> {
    let mut out: Vec<(Value, Vec<Value>)> = vec![];
    for &v in insts.iter().rev() {
        let once = |x: Value| uses[x.index()] == 1 && insts.contains(&x);
        if let Some(c) = blend(f, v)
            && !out.iter().any(|(_, made)| made.contains(&v))
            && c.made.iter().all(|&m| once(m))
            && let Some(compared) = taken(c)
        {
            let mut made = c.made.to_vec();
            if compared && once(c.mask) {
                made.push(c.mask);
            }
            out.push((v, made));
        }
    }
    out
}

/// A program that writes the choices between two vectors by each
/// comparison of integers, in each lane, with the operands of the choice in
/// both orders, and by a mask that is no comparison: what a test runs and
/// compares with the interpreter.
#[doc(hidden)]
pub fn sample_program() -> String {
    use std::fmt::Write;
    // Two vectors of 16 bytes, with the ends of each lane and equal lanes.
    let a = "\\x00\\x80\\xff\\x7f\\x01\\x00\\x00\\x80\\xff\\xff\\xff\\xff\\x05\\x80\\x7f\\x00";
    let b = "\\x01\\x7f\\xff\\x80\\x00\\x00\\x00\\x80\\x00\\x00\\x00\\x00\\x05\\x7f\\x80\\xff";
    let conds = ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"];
    let mut body = String::new();
    let (mut n, mut at) = (10, 0);
    for (lane, x, y) in [("i8x16", 2, 3), ("i16x8", 4, 5), ("i32x4", 6, 7), ("i64x2", 8, 9)] {
        for c in conds.iter().chain(&["none"]) {
            for (a, b) in [(x, y), (y, x)] {
                let mask = match *c {
                    "none" => format!("vor v{x}, v{y}"),
                    c => format!("vicmp {c} v{x}, v{y}"),
                };
                writeln!(body, "  v{n}:{lane} = {mask}").unwrap();
                writeln!(body, "  v{}:{lane} = vxor v{a}, v{b}", n + 1).unwrap();
                writeln!(body, "  v{}:{lane} = vand v{n}, v{}", n + 2, n + 1).unwrap();
                writeln!(body, "  v{}:{lane} = vxor v{b}, v{}", n + 3, n + 2).unwrap();
                writeln!(body, "  store v{}, v1+{at}", n + 3).unwrap();
                n += 4;
                at += 16;
            }
        }
    }
    let mut text = format!(
        "data mut @in align 16 = \"{a}{b}\"
data mut @out align 16 = zeroes {at}
export fn @main() -> i32 {{
b0:
  v0:ptr = addr @in
  v1:ptr = addr @out
"
    );
    for (k, lane) in ["i8x16", "i16x8", "i32x4", "i64x2"].iter().enumerate() {
        let v = 2 + 2 * k;
        writeln!(text, "  v{v}:{lane} = load v0\n  v{}:{lane} = load v0+16", v + 1).unwrap();
    }
    text += &body;
    writeln!(text, "  v{n}:i32 = iconst 1\n  v{}:i64 = iconst {at}", n + 1).unwrap();
    writeln!(text, "  v{}:i64 = sys write(v{n}, v1, v{})", n + 2, n + 1).unwrap();
    writeln!(text, "  v{}:i32 = iconst 0\n  ret v{}\n}}", n + 3, n + 3).unwrap();
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn found() {
        let text = |cond: &str, last: &str| {
            format!(
                "export fn @f(i32x4, i32x4) -> i32x4 {{
b0:
  v0:i32x4 = param 0
  v1:i32x4 = param 1
  v2:i32x4 = vicmp {cond} v0, v1
  v3:i32x4 = vxor v0, v1
  v4:i32x4 = vand v2, v3
  v5:i32x4 = vxor {last}, v4
  ret v5
}}
"
            )
        };
        let of = |cond: &str, last: &str| {
            let m = ryvex_ir::parse::module(&text(cond, last)).expect("the text");
            let f = &m.functions[0];
            let v = f.blocks[0].insts[5];
            let c = blend(f, v)?;
            let taken = left_out(f, &f.blocks[0].insts, &f.use_counts(), &|_| Some(true));
            assert_eq!(taken.len(), 1);
            assert_eq!(taken[0].1.len(), 3);
            min_max(f, c).map(|m| (m.greatest, m.signed))
        };
        assert_eq!(of("slt", "v1"), Some((false, true)));
        assert_eq!(of("slt", "v0"), Some((true, true)));
        assert_eq!(of("uge", "v1"), Some((true, false)));
        assert_eq!(of("ugt", "v0"), Some((false, false)));
        assert_eq!(of("eq", "v0"), None);
    }

    #[test]
    fn subtractions_that_stop_at_0() {
        let of = |cond: &str, twice: bool| {
            let text = format!(
                "export fn @f(i16x8, i16x8) -> i16x8 {{
b0:
  v0:i16x8 = param 0
  v1:i16x8 = param 1
  v2:i16x8 = vicmp {cond} v0, v1
  v3:i16x8 = vsub v0, v1
  v4:i16x8 = vand v2, v3
  v5:i16x8 = vadd v4, {}
  ret v5
}}
",
                if twice { "v3" } else { "v4" }
            );
            let m = ryvex_ir::parse::module(&text).expect("the text");
            let f = &m.functions[0];
            saturated_left_out(f, &f.blocks[0].insts, &f.use_counts(), &|_| true).len()
        };
        assert_eq!([of("uge", false), of("ugt", false)], [2, 2]);
        assert_eq!(of("uge", true), 0);
        assert!(["ule", "ult", "sge", "sgt", "eq"].iter().all(|c| of(c, false) == 0));
    }

    /// The means and the differences without their signs of the sample
    /// program of [`crate::pairs`].
    #[test]
    fn means_and_differences() {
        let m = ryvex_ir::parse::module(&crate::pairs::sample_program()).expect("the text");
        let f = &m.functions[0];
        let insts = &f.blocks[0].insts;
        let of = |lane: Lane, up: bool| {
            insts.iter().filter_map(|&v| mean(f, v)).filter(|m| (m.lane, m.up) == (lane, up)).count()
        };
        assert_eq!([of(Lane::I8, true), of(Lane::I8, false)], [8, 8]);
        assert_eq!([of(Lane::I16, true), of(Lane::I16, false)], [8, 8]);
        let apart = insts.iter().filter_map(|&v| apart(f, v)).filter(|a| a.0 == Lane::I16).count();
        assert_eq!(apart, 8);
        assert_eq!(insts.iter().filter_map(|&v| crate::pairs::bytes(f, v)).count(), 16);
    }

    /// `v7 ^ v8 & (v7 ^ v5)`, whose `v7 ^ v5` is a choice too when `v5`
    /// is an `and`: it is left out, and `v5` is not.
    #[test]
    fn a_choice_in_a_choice() {
        let text = "export fn @f(i32x4, i32x4) -> i32x4 {
b0:
  v0:i32x4 = param 0
  v1:i32x4 = param 1
  v7:i32x4 = vadd v0, v1
  v8:i32x4 = vsub v0, v1
  v4:i32x4 = vxor v0, v7
  v5:i32x4 = vand v8, v4
  v9:i32x4 = vxor v7, v5
  v10:i32x4 = vand v1, v9
  v11:i32x4 = vxor v7, v10
  ret v11
}
";
        let m = ryvex_ir::parse::module(text).expect("the text");
        let f = &m.functions[0];
        let insts = &f.blocks[0].insts;
        assert!(blend(f, insts[6]).is_some() && blend(f, insts[8]).is_some());
        let taken = left_out(f, insts, &f.use_counts(), &|_| Some(false));
        assert_eq!(taken, [(insts[8], vec![insts[6], insts[7]])]);
    }
}
