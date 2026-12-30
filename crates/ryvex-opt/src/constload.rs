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
//! read this way, and what follows them can be folded in turn. A pointer
//! read in one is the address it holds: a function of a table of
//! operations (`static const struct ops o = { .open = f };`) is then called
//! by its name ([`crate::direct`]).
//!
//! The address of a symbol is not null, but where the module says that no
//! module may define it ([`Module::weak_refs`]): `f == NULL` is known here.
//!
//! A `switch` on a value read in such a table, at an index known only when
//! the program runs, is made a `switch` on the index (`labels.rs`).

use crate::util::{const_inst, float_of, mask, pointer_bits};
use ryvex_ir::{
    BinOp, ByteOrder, CastOp, Data, Function, ICond, Inst, Module, Reloc, RelocForm, Term, Type, Value, Wrap,
};
use std::collections::{HashMap, HashSet};

/// Runs the pass over every function of the module, for a little-endian
/// target. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    run_for(m, ByteOrder::Little)
}

/// [`run`], for a target of the byte order given.
pub fn run_for(m: &mut Module, order: ByteOrder) -> bool {
    let constant = |d: &&Data| !d.writable && d.linkage.is_final();
    let data: HashMap<&str, &Data> = m.data.iter().filter(constant).map(|d| (d.name.as_str(), d)).collect();
    let absent: HashSet<&str> = m.weak_refs.iter().map(String::as_str).collect();
    let mut changed = false;
    for f in &mut m.functions {
        changed |= not_null(f, &absent);
        if data.is_empty() {
            continue;
        }
        let loads: Vec<_> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
        changed |= crate::labels::run(f, &data, order);
        // The addresses with an addend: the value of each, and its place.
        let mut further: Vec<(Value, Value)> = vec![];
        for v in loads {
            let Inst::Load(a, off) = *f.inst(v) else { continue };
            let Some((name, start)) = place(f, a) else { continue };
            let Some(off) = start.checked_add(off.into()).and_then(|o| i32::try_from(o).ok()) else { continue };
            let (Some(d), Some(ty)) = (data.get(name), f.ty(v)) else { continue };
            if ty == Type::Ptr {
                match pointer(d, off, order) {
                    Some(Pointer::Null) => *f.inst_mut(v) = Inst::Iconst(0),
                    Some(Pointer::To(symbol, 0)) => *f.inst_mut(v) = Inst::Addr(symbol.to_string()),
                    Some(Pointer::To(symbol, addend)) => {
                        let start = f.add_inst(Inst::Addr(symbol.to_string()), Some(Type::Ptr));
                        let bytes = f.add_inst(Inst::Iconst(addend as u64 & mask(Type::Ptr)), Some(Type::Ptr));
                        *f.inst_mut(v) = Inst::Bin(BinOp::Add, start, bytes, Wrap::NONE);
                        further.extend([(v, start), (v, bytes)]);
                    }
                    None => continue,
                }
                changed = true;
                continue;
            }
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
        if !further.is_empty() {
            for b in &mut f.blocks {
                let before = |v: Value| further.iter().filter(move |x| x.0 == v).map(|x| x.1);
                b.insts = b.insts.iter().flat_map(|&v| before(v).chain([v])).collect();
            }
        }
    }
    changed
}

/// The symbol an address is that of, and the bytes from it, through the
/// arithmetic of an index that became known.
fn place(f: &Function, mut v: Value) -> Option<(&str, i64)> {
    let wide = |t: Type| t == Type::Ptr || t.bits() == pointer_bits();
    let mut bytes = 0i64;
    for _ in 0..16 {
        match f.inst(v) {
            Inst::Addr(name) => return Some((name, bytes)),
            Inst::Copy(x) => v = *x,
            Inst::Cast(CastOp::Bitcast, x) if wide(f.value_type(*x)) && wide(f.value_type(v)) => v = *x,
            Inst::Bin(BinOp::Add, x, k, _) => {
                let Inst::Iconst(n) = *f.inst(*k) else { return None };
                // The bytes, signed on the bits of an address.
                let unused = 64 - pointer_bits();
                bytes = bytes.checked_add((n << unused) as i64 >> unused)?;
                v = *x;
            }
            _ => return None,
        }
    }
    None
}

/// The comparisons of the address of a symbol with 0, and the branches on
/// one, but those of the symbols `absent`, become what they give.
fn not_null(f: &mut Function, absent: &HashSet<&str>) -> bool {
    let mut changed = false;
    for v in f.blocks.iter().flat_map(|b| &b.insts).copied().collect::<Vec<_>>() {
        let Inst::Icmp(c @ (ICond::Eq | ICond::Ne), a, b) = *f.inst(v) else { continue };
        let zero = |v: Value| matches!(f.inst(v), Inst::Iconst(0));
        let address = if zero(b) { a } else { b };
        if (zero(a) || zero(b)) && place(f, address).is_some_and(|(name, n)| n >= 0 && !absent.contains(name)) {
            *f.inst_mut(v) = Inst::Iconst((c == ICond::Ne) as u64);
            changed = true;
        }
    }
    for b in f.block_ids() {
        let Term::Br(c, yes, no) = f.block(b).term else { continue };
        if place(f, c).is_some_and(|(name, n)| n >= 0 && !absent.contains(name)) {
            let one = f.add_inst(Inst::Iconst(1), Some(Type::I8));
            f.block_mut(b).insts.push(one);
            f.block_mut(b).term = Term::Br(one, yes, no);
            changed = true;
        }
    }
    changed
}

/// What a field of the size of a pointer holds.
enum Pointer<'a> {
    Null,
    To(&'a str, i64),
}

/// The pointer at `off` in `d`: a null one, or the address a relocation
/// writes there, of the size of those of the target.
fn pointer(d: &Data, off: i32, order: ByteOrder) -> Option<Pointer<'_>> {
    let (start, size) = (usize::try_from(off).ok()?, pointer_bits() as usize / 8);
    let bytes = d.bytes.get(start..start.checked_add(size)?)?;
    let within = |r: &&Reloc| (r.offset as usize) < start + size && start < (r.offset + r.form.bytes()) as usize;
    let mut relocs = d.relocs.iter().filter(within);
    match (relocs.next(), relocs.next()) {
        (None, _) => (order.read(bytes) == 0).then_some(Pointer::Null),
        (Some(r), None) => {
            let form = if size == 8 { RelocForm::Abs64 } else { RelocForm::Abs32 };
            (r.offset as usize == start && r.form == form).then_some(Pointer::To(&r.symbol, r.addend))
        }
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    /// A row of a table of pointers, whose place in it became known; what
    /// is null and what is not.
    #[test]
    fn pointers_of_tables_and_null() {
        let text = "
            data @row align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @f, 8: @d+4 }
            data mut @d align 8 = \"\\x01\\x00\\x00\\x00\\x02\\x00\\x00\\x00\"
            extern weak @maybe
            fn @f() -> i32 { b0: v0:i32 = iconst 1 ret v0 }
            export fn @main() -> i32 {
            b0:
              v0:ptr = addr @row
              v1:i64 = bitcast v0
              v2:i64 = iconst 8
              v3:i64 = add v1, v2
              v4:ptr = bitcast v3
              v5:ptr = load v4
              v6:ptr = load v4+8
              v7:ptr = load v0
              v8:ptr = load v0+4
              v9:ptr = iconst 0
              v10:ptr = addr @f
              v11:i8 = icmp eq v10, v9
              v12:ptr = addr @maybe
              v13:i8 = icmp ne v12, v9
              v14:i8 = icmp ne v9, v4
              v15:i32 = load v5
              ret v15
            }";
        let mut m = parse::module(text).unwrap();
        util_run(&mut m, 64);
        verify::module(&m).unwrap();
        let f = m.function("main").unwrap();
        let inst = |n: u32| f.inst(Value(n)).clone();
        assert_eq!((inst(7), inst(6)), (Inst::Addr("f".into()), Inst::Iconst(0)));
        let Inst::Bin(BinOp::Add, start, bytes, _) = inst(5) else { panic!("{f}") };
        assert_eq!((f.inst(start), f.inst(bytes)), (&Inst::Addr("d".into()), &Inst::Iconst(4)));
        // Half of two pointers is none.
        assert!(matches!(inst(8), Inst::Load(..)));
        assert_eq!((inst(11), inst(14)), (Inst::Iconst(0), Inst::Iconst(1)));
        assert!(matches!(inst(13), Inst::Icmp(..)));
        // The fields are not as wide as the pointers of the target.
        let mut m = parse::module(text).unwrap();
        util_run(&mut m, 32);
        assert!(matches!(m.function("main").unwrap().inst(Value(7)), Inst::Load(..)));
    }

    fn util_run(m: &mut Module, bits: u32) {
        assert!(crate::util::with_pointer_bits(bits, || run(m)));
    }
}
