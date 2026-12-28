//! A `switch` on what a table of constants holds becomes one on the index
//! in the table.
//!
//! An interpreter written with labels as values (`goto *next[*pc++]`) reads
//! the number of a label in a table, then branches on the number: the
//! backend makes a second table of that `switch`, and reads both. As the
//! first one is known here (data that is not writable and that no other
//! module may replace, as for [`crate::constload`], which runs this), each
//! index has its block, and the `switch` reads the index itself.
//!
//! The value of the `switch` is such a load, or phis of loads of the same
//! table alone (each instruction of the interpreter reads the next one, and
//! they meet at the `switch`): they become phis of the indices. An index must
//! be known to be small, by its type or by a mask: `i << 3` is then the place
//! of the entry `i` and of no other. An index after the end of the table,
//! which no program may read, goes where a number of no label goes.

use crate::util::{drop_phi_entries_if_no_edge, pointer_mask, unique_succs};
use ryvex_ir::analysis::possible_bits;
use ryvex_ir::{BinOp, Block, ByteOrder, CastOp, Data, Function, Inst, Term, Type, Value};
use std::collections::HashMap;

/// The fewest cases of a `switch` this is done for: with fewer, comparisons
/// are written, which are better on the few numbers of the labels.
const FEWEST: usize = 5;
/// The most entries looked at, and the most for each case.
const MOST: u64 = 1024;
const MOST_FOR_A_CASE: u64 = 8;

/// A table: entries of the type `ty`, of `size` bytes each, from `start` on in
/// the data `name`.
#[derive(Clone, PartialEq)]
struct Place {
    name: String,
    start: i64,
    size: u64,
    ty: Type,
}

/// Runs on a function, with the constant data of its module by name. Returns
/// whether it changed.
pub(crate) fn run(f: &mut Function, data: &HashMap<&str, &Data>, order: ByteOrder) -> bool {
    let mut changed = false;
    for b in f.block_ids().collect::<Vec<_>>() {
        let Term::Switch(x, cases, default) = &f.block(b).term else { continue };
        if cases.len() < FEWEST {
            continue;
        }
        let (x, default) = (*x, *default);
        let Some((place, phis, loads)) = table_of(f, x) else { continue };
        let Some(d) = data.get(place.name.as_str()) else { continue };
        // The greatest index there may be.
        let Some(last) = loads.values().map(|&i| possible_bits(f, i, 8)).reduce(|a, b| a | b) else { continue };
        if last >= MOST.min(MOST_FOR_A_CASE * cases.len() as u64) {
            continue;
        }
        let to = |k: u64| cases.iter().find(|c| c.0 == k).map_or(default, |c| c.1);
        let Some(blocks) = blocks_of(d, &place, last, order, to, default) else { continue };
        let index = write_indices(f, x, &phis, &loads);
        let before = unique_succs(f, b);
        let cases = blocks.into_iter().enumerate().filter(|e| e.1 != default).map(|(i, to)| (i as u64, to)).collect();
        f.block_mut(b).term = Term::Switch(index, cases, default);
        for to in before {
            drop_phi_entries_if_no_edge(f, to, b);
        }
        changed = true;
    }
    changed
}

/// `v` without the bitcasts between integers of 64 bits and pointers.
fn plain(f: &Function, mut v: Value) -> Value {
    while let Inst::Cast(CastOp::Bitcast, x) = *f.inst(v)
        && f.ty(x).is_some_and(|t| t.is_int() && t.bits() == 64)
        && f.ty(v).is_some_and(|t| t.is_int() && t.bits() == 64)
    {
        v = x;
    }
    v
}

/// The table all the loads `x` comes from read, the phis between them and
/// `x`, and the index of each load.
fn table_of(f: &Function, x: Value) -> Option<(Place, Vec<Value>, HashMap<Value, Value>)> {
    let mut place: Option<Place> = None;
    let (mut phis, mut loads) = (vec![], HashMap::new());
    let mut todo = vec![plain(f, x)];
    while let Some(v) = todo.pop() {
        if phis.contains(&v) || loads.contains_key(&v) {
            continue;
        }
        match f.inst(v) {
            Inst::Phi(incoming) => {
                phis.push(v);
                todo.extend(incoming.iter().map(|e| plain(f, e.1)));
            }
            Inst::Load(..) => {
                let (p, index) = load_of(f, v)?;
                if place.as_ref().is_some_and(|q| *q != p) {
                    return None;
                }
                place = Some(p);
                loads.insert(v, index);
            }
            _ => return None,
        }
    }
    Some((place?, phis, loads))
}

/// The table and the index of the load `v`: `[@name + (index << k) + n]`,
/// of values of `1 << k` bytes.
fn load_of(f: &Function, v: Value) -> Option<(Place, Value)> {
    let Inst::Load(addr, start) = *f.inst(v) else { return None };
    let ty = f.ty(v).filter(|t| t.is_int())?;
    // A `ptr` takes 8 bytes of memory where it has 64 bits.
    if pointer_mask() != u64::MAX {
        return None;
    }
    let Inst::Bin(BinOp::Add, a, b, _) = *f.inst(plain(f, addr)) else { return None };
    let (a, b) = (plain(f, a), plain(f, b));
    let (base, scaled) = if matches!(f.inst(a), Inst::Addr(_)) { (a, b) } else { (b, a) };
    let Inst::Addr(name) = f.inst(base) else { return None };
    let Inst::Bin(BinOp::Shl, index, k, _) = *f.inst(scaled) else { return None };
    let Inst::Iconst(k) = *f.inst(k) else { return None };
    let size = u64::from(ty.bytes());
    if k > 3 || 1 << k != size || f.ty(index).is_none_or(|t| t != Type::I64) {
        return None;
    }
    Some((Place { name: name.clone(), start: start.into(), size, ty }, index))
}

/// The block of each index up to `last`, `block` giving that of a number. An
/// index out of the table goes `nowhere`, as a number of no label; an entry that is not known
/// (an address) says nothing of the others.
fn blocks_of(
    d: &Data,
    place: &Place,
    last: u64,
    order: ByteOrder,
    block: impl Fn(u64) -> Block,
    nowhere: Block,
) -> Option<Vec<Block>> {
    let ty = if place.ty == Type::Ptr { Type::I64 } else { place.ty };
    (0..=last)
        .map(|i| {
            let at = place.start + (i * place.size) as i64;
            let bytes = d.bytes.len() as u64;
            if at < 0 || at as u64 + place.size > bytes.saturating_add(d.zeros) {
                return Some(nowhere);
            }
            if at as u64 >= bytes && d.relocs.is_empty() {
                return Some(block(0));
            }
            let k = crate::constload::read(d, i32::try_from(at).ok()?, ty, order)?;
            Some(block(k))
        })
        .collect()
}

/// The index `x` was read at: that of its load, or a phi for each of `phis`.
fn write_indices(f: &mut Function, x: Value, phis: &[Value], loads: &HashMap<Value, Value>) -> Value {
    let mut index = loads.clone();
    for &phi in phis {
        index.insert(phi, f.add_inst(Inst::Phi(vec![]), Some(Type::I64)));
    }
    for &phi in phis {
        let Inst::Phi(incoming) = f.inst(phi) else { unreachable!("a phi") };
        let new = incoming.iter().map(|&(p, x)| (p, index[&plain(f, x)])).collect();
        *f.inst_mut(index[&phi]) = Inst::Phi(new);
    }
    for b in f.block_ids().collect::<Vec<_>>() {
        let here: Vec<Value> = f.block(b).insts.iter().filter(|v| phis.contains(v)).map(|v| index[v]).collect();
        f.block_mut(b).insts.splice(0..0, here);
    }
    index[&plain(f, x)]
}
