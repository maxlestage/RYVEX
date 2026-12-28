//! Loads from read-only data at known offsets become constants.
//!
//! A `load` whose address is `addr @d` (the offset in the instruction), where
//! `@d` is data of the module that is not writable, and that no other module
//! may replace ([`ryvex_ir::Linkage::Weak`]), reads bytes known now: the
//! load is replaced by an integer, float or vector constant of those bytes (in the
//! byte order of the target: little-endian for [`run`], the one given to
//! [`run_for`]), unless the bytes hold a relocation (an address, known only at
//! link time), lie outside the object, or are a NaN. Tables of constants made
//! by front-ends (masks, lookup tables, the lanes of vector constants) are
//! read this way, and what follows them can be folded in turn.
//!
//! A `switch` on a value read in such a table, at an index known only when
//! the program runs, is made a `switch` on the index (`labels.rs`).

use crate::util::{const_inst, float_of};
use ryvex_ir::{ByteOrder, Data, Inst, Module, Type};
use std::collections::HashMap;

/// Runs the pass over every function of the module, for a little-endian
/// target. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    run_for(m, ByteOrder::Little)
}

/// [`run`], for a target of the byte order given.
pub fn run_for(m: &mut Module, order: ByteOrder) -> bool {
    let constant = |d: &&Data| !d.writable && d.linkage.is_final();
    let data: HashMap<&str, &Data> = m.data.iter().filter(constant).map(|d| (d.name.as_str(), d)).collect();
    if data.is_empty() {
        return false;
    }
    let mut changed = false;
    for f in &mut m.functions {
        let loads: Vec<_> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
        changed |= crate::labels::run(f, &data, order);
        for v in loads {
            let Inst::Load(a, off) = *f.inst(v) else { continue };
            let Inst::Addr(name) = f.inst(a) else { continue };
            let (Some(d), Some(ty)) = (data.get(name.as_str()), f.ty(v)) else { continue };
            // A vector: its lanes, each in the byte order of the target.
            if ty.is_vector() {
                let (start, size) = (usize::try_from(off).ok(), ty.bytes() as usize);
                let bytes = start.and_then(|s| d.bytes.get(s..s + size));
                let relocs = start.is_some_and(|s| {
                    d.relocs.iter().any(|r| (r.offset as usize) < s + size && s < (r.offset + r.form.bytes()) as usize)
                });
                if let Some(bytes) = bytes.filter(|_| !relocs) {
                    let x = ryvex_ir::vector::from_memory(bytes, ty, order);
                    *f.inst_mut(v) = Inst::VConst(ryvex_ir::vector::to_bytes(x));
                    changed = true;
                }
                continue;
            }
            let Some(bits) = read(d, off, ty, order) else { continue };
            if ty.is_float() && float_of(ty, bits).is_nan() {
                continue;
            }
            if let Some(inst) = const_inst(ty, bits) {
                *f.inst_mut(v) = inst;
                changed = true;
            }
        }
    }
    changed
}

/// The bits of a `ty` at `off` in `d`, if they are known bytes.
pub(crate) fn read(d: &Data, off: i32, ty: Type, order: ByteOrder) -> Option<u64> {
    if ty == Type::Ptr {
        return None;
    }
    let size = ty.bytes() as usize;
    let start = usize::try_from(off).ok()?;
    let end = start.checked_add(size)?;
    let bytes = d.bytes.get(start..end)?;
    if d.relocs.iter().any(|r| (r.offset as usize) < end && start < (r.offset + r.form.bytes()) as usize) {
        return None;
    }
    Some(order.read(bytes))
}
