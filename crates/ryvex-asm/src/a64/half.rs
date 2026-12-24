//! The vector instructions of AArch64 on floats of 16 bits (the extension
//! `fp16`): those of 32 bits with other fields around the same opcode.

use super::neon::{lane, neon_float, q, scalar};
use super::{Lanes, Op, Result, Width, wrong};

const HALVES: u32 = 1;

/// An instruction whose first operand is of floats of 16 bits, or of
/// integers of 16 bits made from them or that they are made from.
pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if !neon_float(name) {
        return Ok(None);
    }
    match (name, ops) {
        ("fmaxnmv" | "fminnmv" | "fmaxv" | "fminv", [d, Op::Vec(n, l)]) if l.size == HALVES => {
            let Some(d) = scalar(d, HALVES) else { return wrong() };
            let op = if name.ends_with("nmv") { 0xc } else { 0xf };
            let least = name.starts_with("fmin") as u32;
            return Ok(Some(q(*l) | 0x0e30_0800 | least << 23 | op << 12 | n << 5 | d));
        }
        // One of the two lanes of a register, which is not written here.
        (_, [Op::Reg(_), Op::Vec(..)]) => return Ok(None),
        // One by a number is with the shifts.
        (_, [_, _, Op::Imm(_)]) if !name.starts_with("fcm") => return Ok(None),
        _ => {}
    }
    match ops.first() {
        Some(Op::Vec(_, l)) if l.size == HALVES => {}
        Some(Op::Reg(r)) if r.width == Width::H => {}
        _ => return Ok(None),
    }
    // The same of 32 bits.
    let mut by = None;
    let mut registers = 0;
    let mut wide = vec![];
    for op in ops {
        wide.push(match op {
            Op::Vec(n, l) if l.size == HALVES => Op::Vec(*n, Lanes { size: 2, ..*l }),
            Op::Reg(r) if r.width == Width::H => {
                let mut r = *r;
                r.width = Width::S;
                Op::Reg(r)
            }
            Op::Lane(m, HALVES, i) => {
                by = Some(lane(*m, HALVES, *i)?);
                Op::Lane(0, 2, 0)
            }
            Op::Vec(..) | Op::Reg(_) | Op::Lane(..) | Op::List(..) => return wrong(),
            other => other.clone(),
        });
        registers += u32::from(matches!(op, Op::Vec(..) | Op::Reg(_)));
    }
    let Some(word) = super::neon::encode(name, &wide)? else { return Ok(None) };
    Ok(Some(match (by, registers) {
        (Some(by), _) => word & !(3 << 22) | by,
        (None, 3) => word & !(1 << 21 | 3 << 14) | 1 << 22,
        _ => word | 0xb << 19,
    }))
}
