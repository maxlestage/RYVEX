//! The flags of a result, in place of its comparison with zero.
//!
//! `sub w0, w0, #1; cmp w0, #0; b.gt` is `subs w0, w0, #1; b.gt`: an addition
//! or a subtraction that sets the flags leaves those of its result, N and Z.
//! V is not that of the comparison, which is never set: where the result may
//! overflow, only the conditions that read N or Z alone are kept, `lt` as
//! `mi` and `ge` as `pl`; where the program says that it does not
//! ([`Inst::CmpZero`]), all those of numbers with a sign.

use crate::inst::*;
use ryvex_codegen::flags::{Flagged, Flags};
use ryvex_codegen::regalloc::{Access, MachInst, Reg, VBlock};

/// The condition an instruction reads.
fn read(i: &mut Inst) -> Option<&mut Cond> {
    match i {
        Inst::BCond { cond, .. }
        | Inst::Cset { cond, .. }
        | Inst::Csel { cond, .. }
        | Inst::Csx { cond, .. }
        | Inst::FCsel { cond, .. }
        | Inst::Ccmp { cond, .. }
        | Inst::CcmpImm { cond, .. }
        | Inst::FCcmp { cond, .. } => Some(cond),
        _ => None,
    }
}

/// The condition that says of the flags of the result what `cond` says of
/// those of its comparison with zero. `exact`: it did not overflow.
fn of_result(cond: Cond, exact: bool) -> Option<Cond> {
    match cond {
        Cond::Eq | Cond::Ne | Cond::Mi | Cond::Pl => Some(cond),
        Cond::Lt => Some(Cond::Mi),
        Cond::Ge => Some(Cond::Pl),
        Cond::Gt | Cond::Le if exact => Some(cond),
        _ => None,
    }
}

/// The same with the flags, for what writes `r` in this width.
fn with_flags(i: &Inst, r: Reg, w: bool) -> Option<Inst> {
    match *i {
        Inst::AddImm { sub, wide, dst, a, imm } if dst == r && wide == w => {
            Some(Inst::AddsImm { sub, wide, dst, a, imm })
        }
        Inst::Alu { op: op @ (AluOp::Add | AluOp::Sub), wide, dst, a, b } if dst == r && wide == w => {
            let op = if op == AluOp::Add { AluOp::Adds } else { AluOp::Subs };
            Some(Inst::Alu { op, wide, dst, a, b })
        }
        _ => None,
    }
}

/// Leaves out the comparisons with zero of a result computed before in the
/// block, nothing between the two reading or writing the flags. Those of a
/// block are read in it alone: this comes before
/// [`ryvex_codegen::flags::repeated_comparisons`].
pub fn compared(blocks: &mut [VBlock<Inst>]) {
    for block in blocks {
        let insts = &mut block.insts;
        for at in 0..insts.len() {
            let (wide, r, exact) = match insts[at] {
                Inst::CmpImm { wide, a, imm: 0 } => (wide, a, false),
                Inst::CmpZero { wide, a } => (wide, a, true),
                _ => continue,
            };
            let Some((from, inst)) = made(&mut insts[..at], r, wide) else { continue };
            let Some(conds) = readers(insts, at, exact) else { continue };
            for (i, cond) in conds {
                *read(&mut insts[i]).expect("a condition") = cond;
            }
            insts[from] = inst;
            insts[at] = Inst::Merged;
        }
    }
}

/// The last instruction that writes `r`, with the flags.
fn made(before: &mut [Inst], r: Reg, wide: bool) -> Option<(usize, Inst)> {
    for (i, inst) in before.iter_mut().enumerate().rev() {
        let mut writes = false;
        inst.regs(&mut |x, access| writes |= *x == r && access != Access::Use);
        if writes {
            return with_flags(inst, r, wide).map(|with| (i, with));
        }
        if inst.flags() != Flags::Kept || read(inst).is_some() {
            return None;
        }
    }
    None
}

/// Those that read the flags of the comparison at `at` of a block, each with
/// its new condition; `None` when one has none.
fn readers(insts: &mut [Inst], at: usize, exact: bool) -> Option<Vec<(usize, Cond)>> {
    let mut out = vec![];
    for (i, inst) in insts.iter_mut().enumerate().skip(at + 1) {
        if let Some(cond) = read(inst) {
            out.push((i, of_result(*cond, exact)?));
        }
        if inst.flags() != Flags::Kept {
            return Some(out);
        }
    }
    Some(out)
}
