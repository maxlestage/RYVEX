//! The calls that may become jumps.
//!
//! A call after which a function only returns what the call gives needs no
//! return address of its own: the function gives its frame back and jumps,
//! and what it called returns to its caller. That is right when what is
//! called reaches nothing of the frame, which [`Function::siblings`] says of
//! a function: the optimizer finds it out, and the backends that know how
//! write the jumps ([`ends`]).

use crate::{BinOp, Block, Function, Inst, Siblings, Term, Value};

/// Whether an instruction makes no code, or its code is that of the return
/// or of the call before it.
fn silent(inst: &Inst) -> bool {
    matches!(inst, Inst::Nop | Inst::Debug(..) | Inst::Result(..) | Inst::RetExtra(..) | Inst::Phi(_))
}

/// The call that ends the block `b` when the function then returns what it
/// gives, if anything: right there, or in a block that does only that.
pub fn ends(f: &Function, b: Block) -> Option<Value> {
    let block = f.block(b);
    let call = *block.insts.iter().rev().find(|&&v| !silent(f.inst(v)))?;
    if !matches!(f.inst(call), Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..)) {
        return None;
    }
    // The block that returns, and what a value of it is when `b` goes there.
    let (last, from) = match block.term {
        Term::Ret(_) => (b, None),
        Term::Jump(to) if to != b => (to, Some(b)),
        _ => return None,
    };
    let last = f.block(last);
    if from.is_some() && !last.insts.iter().all(|&v| silent(f.inst(v))) {
        return None;
    }
    let is = |v: Value| match (f.inst(v), from) {
        (Inst::Phi(list), Some(b)) => list.iter().find(|(from, _)| *from == b).map_or(v, |e| e.1),
        _ => v,
    };
    let Term::Ret(result) = last.term else { return None };
    let extra = last.insts.iter().filter_map(|&v| match f.inst(v) {
        Inst::RetExtra(n, x) => Some((*n, is(*x))),
        _ => None,
    });
    let first = result.is_none_or(|x| is(x) == call);
    let mut extra = extra.map(|(n, x)| *f.inst(x) == Inst::Result(call, n));
    (first && extra.all(|same| same)).then_some(call)
}

/// Whether `v` is an address in a slot of the frame, as far as the
/// instructions that compute it say so: one that a backend made once the
/// optimizer had looked at the others.
pub fn in_frame(f: &Function, v: Value) -> bool {
    let mut v = v;
    loop {
        v = match f.inst(v) {
            Inst::Slot { .. } | Inst::Alloca(..) | Inst::StackArgs(_) | Inst::StackSave => return true,
            Inst::Copy(x) | Inst::Cast(_, x) => *x,
            Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or, x, y, _) => {
                if in_frame(f, *y) {
                    return true;
                }
                *x
            }
            Inst::Select(_, x, y) => {
                if in_frame(f, *y) {
                    return true;
                }
                *x
            }
            _ => return false,
        }
    }
}

/// The call that ends the block `b` ([`ends`]), if the function is one of
/// those whose calls may be jumps and nothing it gives is in the frame:
/// what a backend may write as one, where the arguments are in registers.
pub fn jump(f: &Function, b: Block) -> Option<Value> {
    let call = (f.siblings == Siblings::May).then(|| ends(f, b))??;
    let mut args = true;
    f.inst(call).for_each_arg(|a| args &= !in_frame(f, a));
    args.then_some(call)
}
