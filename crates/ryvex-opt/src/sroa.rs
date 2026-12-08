//! Scalar replacement of slots.
//!
//! Front-ends keep small aggregates in frame slots: a pair of words for a
//! slice, three for a vector, a value next to a flag. Such a slot is read and
//! written field by field, at constant offsets, and `mem2reg` cannot promote
//! it as a whole. This pass splits it.
//!
//! First, constant additions to an address are folded into the offset of the
//! loads and stores that use it: `v2 = add v1, 8; load v2` becomes
//! `load v1+8`. Then a slot whose address is only ever the address operand of
//! loads and stores, at offsets inside the slot, where any two accesses either
//! are the same (offset and type) or do not overlap, is replaced by one slot
//! per field, each read and written at offset 0. A slot read with a type
//! smaller than the slot (an `i32` in 8 bytes) is one field too. The new slots
//! sit where the old one was, so they are zeroed when it was: a field never
//! written reads zero, as the bytes of the old slot did.

use crate::util::remove_marked;
use ryvex_ir::{BinOp, Function, Inst, Type, Value};

/// Folds `add p, k` (with `k` an integer constant) into the offsets of the
/// loads and stores whose address it is. Returns whether something changed.
fn fold_addresses(f: &mut Function) -> bool {
    let mut changed = false;
    let values: Vec<Value> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    for v in values {
        loop {
            let (addr, off) = match f.inst(v) {
                Inst::Load(a, off) => (*a, *off),
                Inst::Store(_, a, off) => (*a, *off),
                _ => break,
            };
            let Some((base, k)) = constant_add(f, addr) else { break };
            let Some(off) = i32::try_from(k).ok().and_then(|k| off.checked_add(k)) else { break };
            match &mut f.insts[v.index()].inst {
                Inst::Load(a, o) => (*a, *o) = (base, off),
                Inst::Store(_, a, o) => (*a, *o) = (base, off),
                _ => unreachable!(),
            }
            changed = true;
        }
    }
    if changed {
        remove_unused_additions(f);
    }
    changed
}

/// Removes the constant additions to an address that nothing uses any more,
/// so that they do not count as uses of a slot.
fn remove_unused_additions(f: &mut Function) {
    let mut used = vec![false; f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            f.inst(v).for_each_arg(|a| used[a.index()] = true);
        }
        if let Some(a) = b.term.arg() {
            used[a.index()] = true;
        }
    }
    let mut dead = vec![false; f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            dead[v.index()] = !used[v.index()] && constant_add(f, v).is_some();
        }
    }
    remove_marked(f, &dead);
}

/// `Some((p, k))` when `v` is `add p, k` or `add k, p`, a pointer plus an
/// integer constant (read as signed).
fn constant_add(f: &Function, v: Value) -> Option<(Value, i64)> {
    if f.ty(v) != Some(Type::Ptr) {
        return None;
    }
    let Inst::Bin(BinOp::Add, a, b) = f.inst(v) else { return None };
    let konst = |x: Value| match f.inst(x) {
        Inst::Iconst(k) => Some(*k as i64),
        _ => None,
    };
    match (konst(*a), konst(*b)) {
        (_, Some(k)) => Some((*a, k)),
        (Some(k), None) => Some((*b, k)),
        (None, None) => None,
    }
}

/// How a slot is accessed: the distinct (offset, type) pairs, or `None` when
/// it cannot be split.
fn fields(f: &Function, slot: Value, size: u32) -> Option<Vec<(i32, Type)>> {
    let mut fields: Vec<(i32, Type)> = vec![];
    let mut use_of = |off: i32, ty: Type| -> bool {
        let end = off as i64 + ty.bytes() as i64;
        if off < 0 || end > size as i64 {
            return false;
        }
        if fields.contains(&(off, ty)) {
            return true;
        }
        // Any other field must not overlap this one.
        let overlaps = fields.iter().any(|&(o, t)| (off as i64) < o as i64 + t.bytes() as i64 && (o as i64) < end);
        if overlaps {
            return false;
        }
        fields.push((off, ty));
        true
    };
    for b in &f.blocks {
        for &v in &b.insts {
            let fine = match f.inst(v) {
                Inst::Load(a, off) if *a == slot => match f.ty(v) {
                    Some(t) => use_of(*off, t),
                    None => false,
                },
                Inst::Store(x, a, off) if *a == slot && *x != slot => use_of(*off, f.value_type(*x)),
                inst => {
                    let mut used = false;
                    inst.for_each_arg(|a| used |= a == slot);
                    !used
                }
            };
            if !fine {
                return None;
            }
        }
        if b.term.arg() == Some(slot) {
            return None;
        }
    }
    Some(fields)
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = fold_addresses(f);
    let slots: Vec<(usize, usize, Value, u32, u32)> = f
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(bi, b)| b.insts.iter().enumerate().map(move |(i, &v)| (bi, i, v)))
        .filter_map(|(bi, i, v)| match f.inst(v) {
            Inst::Slot { size, align } => Some((bi, i, v, *size, *align)),
            _ => None,
        })
        .collect();
    // Splits, from the last slot of each block to the first, so that the
    // positions of the ones still to split stay valid.
    for &(bi, i, slot, size, align) in slots.iter().rev() {
        let Some(mut fields) = fields(f, slot, size) else { continue };
        // Already one field filling the slot at offset 0: `mem2reg` takes it.
        if fields.is_empty() || (fields.len() == 1 && fields[0].0 == 0 && fields[0].1.bytes() == size) {
            continue;
        }
        fields.sort_by_key(|&(o, t)| (o, t.bytes()));
        let new: Vec<Value> = fields
            .iter()
            .map(|&(off, t)| {
                // The field keeps the alignment it had inside the old slot.
                let natural = t.bytes().max(1);
                let inherited = if off == 0 { align } else { 1u32 << (off as u32).trailing_zeros().min(31) };
                let a = natural.min(inherited.max(1)).min(align.max(1)).max(1);
                f.add_inst(Inst::Slot { size: t.bytes(), align: a }, Some(Type::Ptr))
            })
            .collect();
        let at = |o: i32, t: Type| new[fields.iter().position(|&x| x == (o, t)).expect("a field")];
        for b in 0..f.blocks.len() {
            for k in 0..f.blocks[b].insts.len() {
                let v = f.blocks[b].insts[k];
                let replaced = match f.inst(v) {
                    Inst::Load(a, off) if *a == slot => Some(Inst::Load(at(*off, f.value_type(v)), 0)),
                    Inst::Store(x, a, off) if *a == slot => Some(Inst::Store(*x, at(*off, f.value_type(*x)), 0)),
                    _ => None,
                };
                if let Some(inst) = replaced {
                    f.insts[v.index()].inst = inst;
                }
            }
        }
        // The new slots take the place of the old one, which is now unused.
        let insts = &mut f.blocks[bi].insts;
        insts.splice(i..=i, new);
        changed = true;
    }
    changed
}
