//! Renumbering of values, so that the arena of a function holds only what its
//! blocks use.
//!
//! Passes leave behind instructions that are no longer in any block. This one
//! first removes unreachable blocks, then numbers the placed instructions in
//! the order they appear in the blocks, and drops the others.

use crate::simplify_cfg::remove_unreachable;
use ryvex_ir::{Function, Inst, InstData, TypeTag, Value};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = remove_unreachable(f);
    let n = f.insts.len();
    let mut placed = vec![false; n];
    for b in &f.blocks {
        for &v in &b.insts {
            placed[v.index()] = true;
        }
    }
    // A mark for a debugger that names a value no longer placed forgets it.
    crate::util::forget_removed(f, |x| !placed[x.index()]);
    // A value still named but not placed (which only a broken function has) is
    // kept, as a nop of its type, so that the names stay meaningful.
    let mut keep = placed.clone();
    for b in &f.blocks {
        for &v in &b.insts {
            f.inst(v).for_each_arg(|a| keep[a.index()] = true);
        }
        if let Some(a) = b.term.arg() {
            keep[a.index()] = true;
        }
    }
    // Placed values first, in the order of the blocks, then the others.
    let order = f
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter().map(|v| v.index()))
        .chain((0..n).filter(|&i| keep[i] && !placed[i]));
    let mut new_index: Vec<Option<Value>> = vec![None; n];
    let mut insts: Vec<InstData> = Vec::with_capacity(n);
    for i in order {
        new_index[i] = Some(Value(insts.len() as u32));
        let data = &f.insts[i];
        let (inst, tag, align, hint) = if placed[i] {
            (data.inst.clone(), data.tag, data.align, data.hint)
        } else {
            (Inst::Nop, TypeTag::NONE, 0, 0)
        };
        insts.push(InstData { inst, ty: data.ty, tag, align, hint });
    }
    if new_index.iter().enumerate().all(|(i, x)| *x == Some(Value(i as u32))) {
        return changed;
    }
    let map = |v: &mut Value| *v = new_index[v.index()].expect("kept");
    for data in &mut insts {
        data.inst.map_args(map);
    }
    for b in &mut f.blocks {
        for v in &mut b.insts {
            map(v);
        }
        b.term.map_arg(map);
    }
    f.insts = insts;
    changed = true;
    changed
}
