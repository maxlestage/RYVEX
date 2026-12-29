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
use ryvex_ir::{BinOp, CastOp, DebugValue, Function, Inst, Type, Value};

/// Folds `add p, k` (with `k` an integer constant) into the offsets of the
/// loads and stores whose address it is. Returns whether something changed.
fn fold_addresses(f: &mut Function) -> bool {
    let mut changed = false;
    let values: Vec<Value> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    // How many times each value is read otherwise than as the address of a
    // load or a store.
    let mut others = f.use_counts();
    let uses = others.clone();
    for &v in &values {
        if let Inst::Load(a, _) | Inst::Store(_, a, _) = *f.inst(v) {
            others[a.index()] -= 1;
        }
    }
    // The number `v` is the address of, where it is one for accesses alone.
    let gone = |f: &Function, v: Value| {
        others[v.index()] == 0 && matches!(*f.inst(v), Inst::Cast(CastOp::Bitcast, x) if uses[x.index()] == 1)
    };
    for v in values {
        loop {
            let (addr, off) = match f.inst(v) {
                Inst::Load(a, off) => (*a, *off),
                Inst::Store(_, a, off) => (*a, *off),
                _ => break,
            };
            let Some((base, k)) = constant_add(f, addr).or_else(|| through_casts(f, addr, gone(f, addr))) else {
                break;
            };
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
/// and the casts around them, so that they do not count as uses of a slot.
fn remove_unused_additions(f: &mut Function) {
    let mut uses = f.use_counts();
    let mut dead = vec![false; f.insts.len()];
    let moves = |f: &Function, v: Value| {
        let constant = |x: Value| matches!(f.inst(x), Inst::Iconst(_));
        match *f.inst(v) {
            Inst::Bin(BinOp::Add, a, b, _) => constant(a) || constant(b),
            Inst::Cast(CastOp::Bitcast, _) => true,
            _ => false,
        }
    };
    let mut todo: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().filter(|&v| moves(f, v)).collect();
    while let Some(v) = todo.pop() {
        if uses[v.index()] > 0 || std::mem::replace(&mut dead[v.index()], true) {
            continue;
        }
        f.inst(v).for_each_arg(|a| {
            uses[a.index()] -= 1;
            if moves(f, a) {
                todo.push(a);
            }
        });
    }
    remove_marked(f, &dead);
}

/// `Some((p, k))` when `v` is the address `p` moved by a constant as a
/// number: `bitcast (add (bitcast p), k)`, an element of an array whose index
/// became known. Not when the sum stays there for others to read, unless
/// `anyway` or `p` is in a slot: `p` may not be live any more.
fn through_casts(f: &Function, v: Value, anyway: bool) -> Option<(Value, i64)> {
    let cast = |v: Value| match *f.inst(v) {
        Inst::Cast(CastOp::Bitcast, a) => Some(a),
        _ => None,
    };
    if f.ty(v) != Some(Type::Ptr) {
        return None;
    }
    let number = cast(v)?;
    let Inst::Bin(BinOp::Add, a, b, _) = *f.inst(number) else { return None };
    let konst = |x: Value| match f.inst(x) {
        Inst::Iconst(k) => Some(f.value_type(x).sext(*k)),
        _ => None,
    };
    let (p, k) = match (konst(a), konst(b)) {
        (_, Some(k)) => (a, k),
        (Some(k), None) => (b, k),
        (None, None) => return None,
    };
    let p = cast(p).filter(|&p| f.ty(p) == Some(Type::Ptr))?;
    let mut base = p;
    while let Some((b, _)) = constant_add(f, base) {
        base = b;
    }
    (anyway || matches!(f.inst(base), Inst::Slot { .. }) || through_casts(f, base, false).is_some()).then_some((p, k))
}

/// `Some((p, k))` when `v` is `add p, k` or `add k, p`, a pointer plus an
/// integer constant (read as signed).
fn constant_add(f: &Function, v: Value) -> Option<(Value, i64)> {
    if f.ty(v) != Some(Type::Ptr) {
        return None;
    }
    let Inst::Bin(BinOp::Add, a, b, _) = f.inst(v) else { return None };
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

/// The instructions that use each slot, in the order of the blocks and of
/// the instructions in them (an instruction once, however many times it
/// names the slot), and whether a terminator uses it. Gathered in one walk
/// of the function, so that each slot is then checked and rewritten through
/// its own uses only: a function with many slots is not walked once per slot.
struct Uses {
    /// The index of each slot in `users`, by value.
    slot: Vec<Option<u32>>,
    users: Vec<Vec<Value>>,
    in_term: Vec<bool>,
}

impl Uses {
    fn new(f: &Function, slots: &[Value]) -> Uses {
        let mut slot = vec![None; f.insts.len()];
        for (k, &s) in slots.iter().enumerate() {
            slot[s.index()] = Some(k as u32);
        }
        let mut users: Vec<Vec<Value>> = vec![vec![]; slots.len()];
        let mut in_term = vec![false; slots.len()];
        for b in &f.blocks {
            for &v in &b.insts {
                f.inst(v).for_each_arg(|a| {
                    if let Some(k) = slot[a.index()] {
                        let list = &mut users[k as usize];
                        if list.last() != Some(&v) {
                            list.push(v);
                        }
                    }
                });
            }
            if let Some(k) = b.term.arg().and_then(|a| slot[a.index()]) {
                in_term[k as usize] = true;
            }
        }
        Uses { slot, users, in_term }
    }

    /// The instructions that use `slot`, and whether a terminator does.
    fn of(&self, slot: Value) -> (&[Value], bool) {
        let k = self.slot[slot.index()].expect("a slot") as usize;
        (&self.users[k], self.in_term[k])
    }
}

/// Whether two accesses are of one field: of one type, or both of vectors of
/// one size, whatever their lanes, which `mem2reg` reads and writes as
/// vectors of one type.
fn one_field(a: Type, b: Type) -> bool {
    a == b || a.is_vector() && b.is_vector() && a.bytes() == b.bytes()
}

/// How a slot is accessed: the distinct (offset, type) pairs, or `None` when
/// it cannot be split. `users` are the instructions that use the slot, in
/// the order of the function; `in_term`, whether a terminator uses it.
fn fields(f: &Function, slot: Value, size: u32, users: &[Value], in_term: bool) -> Option<Vec<(i32, Type)>> {
    if in_term {
        return None;
    }
    let mut fields: Vec<(i32, Type)> = vec![];
    let mut use_of = |off: i32, ty: Type| -> bool {
        let end = off as i64 + ty.bytes() as i64;
        if off < 0 || end > size as i64 {
            return false;
        }
        if fields.iter().any(|&(o, t)| o == off && one_field(t, ty)) {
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
    for &v in users {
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
    Some(fields)
}

/// Replaces the fills of a slot by a `memset` too large to be written as
/// words (those go first, [`crate::memops`]) with a store of each field it
/// covers, where the slot is only read and written field by field otherwise:
/// a structure cleared as a whole on a path, which then is its fields as if
/// it had been cleared one by one. No other byte of it is ever read. Returns
/// whether something changed.
fn split_fills(f: &mut Function) -> bool {
    let konst = |f: &Function, v: Value| match f.inst(v) {
        Inst::Iconst(k) => Some(*k),
        _ => None,
    };
    // The slot, the byte and the size of a fill whose result nothing reads.
    let fill = |f: &Function, v: Value| {
        let Inst::Call(name, args, _) = f.inst(v) else { return None };
        let [a, byte, n] = args[..] else { return None };
        let Inst::Slot { size, .. } = *f.inst(a) else { return None };
        let n = konst(f, n)?;
        (name == "memset" && n <= size.into()).then_some((a, konst(f, byte)? as u8, n as i64))
    };
    let mut fills: Vec<Value> = vec![];
    for (b, data) in f.blocks.iter().enumerate() {
        let ends = f.invoke_call(ryvex_ir::Block(b as u32));
        fills.extend(data.insts.iter().copied().filter(|&v| Some(v) != ends && fill(f, v).is_some()));
    }
    if fills.is_empty() {
        return false;
    }
    let counts = f.use_counts();
    fills.retain(|v| counts[v.index()] == 0);
    let mut slots: Vec<Value> = fills.iter().filter_map(|&v| fill(f, v)).map(|(a, ..)| a).collect();
    slots.sort_unstable();
    slots.dedup();
    let uses = Uses::new(f, &slots);
    let mut stores: std::collections::HashMap<Value, Vec<Value>> = std::collections::HashMap::new();
    for slot in slots {
        let Inst::Slot { size, .. } = *f.inst(slot) else { continue };
        let (users, in_term) = uses.of(slot);
        let (those, others): (Vec<Value>, Vec<Value>) = users.iter().partition(|v| fills.contains(v));
        let Some(fields) = fields(f, slot, size, &others, in_term) else { continue };
        // Each is wholly in a fill or out of it, and its type has a constant
        // that is this byte everywhere.
        let whole = |&v: &Value| {
            let (_, byte, n) = fill(f, v).expect("a fill");
            fields.iter().all(|&(o, t)| {
                let (from, to) = (i64::from(o), i64::from(o) + i64::from(t.bytes()));
                from >= n || to <= n && (t.is_int() || byte == 0 && matches!(t, Type::Ptr | Type::F32 | Type::F64))
            })
        };
        if !those.iter().all(whole) {
            continue;
        }
        for v in those {
            let (_, byte, n) = fill(f, v).expect("a fill");
            let mut new = vec![];
            for &(o, t) in fields.iter().filter(|x| i64::from(x.0) < n) {
                let zero = match t {
                    Type::F32 | Type::F64 => Inst::Fconst(0.0),
                    _ => Inst::Iconst(u64::from_ne_bytes([byte; 8]) & t.mask()),
                };
                let zero = f.add_inst(zero, Some(t));
                new.extend([zero, f.add_inst(Inst::Store(zero, slot, o), None)]);
            }
            stores.insert(v, new);
        }
    }
    if stores.is_empty() {
        return false;
    }
    let mut dead = vec![false; f.insts.len()];
    for b in 0..f.blocks.len() {
        if f.blocks[b].insts.iter().any(|v| stores.contains_key(v)) {
            for v in std::mem::take(&mut f.blocks[b].insts) {
                f.blocks[b].insts.push(v);
                if let Some(new) = stores.remove(&v) {
                    dead[v.index()] = true;
                    f.blocks[b].insts.extend(new);
                }
            }
        }
    }
    remove_marked(f, &dead);
    true
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = fold_addresses(f);
    changed |= split_fills(f);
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
    if slots.is_empty() {
        return changed;
    }
    // Splitting a slot only rewrites its own loads and stores: the uses of
    // the others stay where they are.
    let uses = Uses::new(f, &slots.iter().map(|s| s.2).collect::<Vec<_>>());
    // The marks for a debugger that put a variable in a slot, by slot.
    let mut marks: std::collections::HashMap<Value, Vec<Value>> = std::collections::HashMap::new();
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::Debug(_, DebugValue::Addr(a)) = f.inst(v) {
            marks.entry(*a).or_default().push(v);
        }
    }
    // Splits, from the last slot of each block to the first, so that the
    // positions of the ones still to split stay valid.
    for &(bi, i, slot, size, align) in slots.iter().rev() {
        let (users, in_term) = uses.of(slot);
        let Some(mut fields) = fields(f, slot, size, users, in_term) else { continue };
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
        let at = |o: i32, t: Type| new[fields.iter().position(|&x| x.0 == o && one_field(x.1, t)).expect("a field")];
        for &v in users {
            let replaced = match f.inst(v) {
                Inst::Load(a, off) if *a == slot => Some(Inst::Load(at(*off, f.value_type(v)), 0)),
                Inst::Store(x, a, off) if *a == slot => Some(Inst::Store(*x, at(*off, f.value_type(*x)), 0)),
                _ => None,
            };
            if let Some(inst) = replaced {
                f.insts[v.index()].inst = inst;
            }
        }
        // A variable in the slot starts in its field at offset 0 (all of it
        // when it is no larger: what a debugger checks).
        let first = fields.iter().position(|&(o, _)| o == 0).map(|k| new[k]);
        for &m in marks.get(&slot).into_iter().flatten() {
            if let Inst::Debug(var, _) = *f.inst(m) {
                let what = first.map_or(DebugValue::Declared, DebugValue::Addr);
                f.insts[m.index()].inst = Inst::Debug(var, what);
            }
        }
        // The new slots take the place of the old one, which is now unused.
        let insts = &mut f.blocks[bi].insts;
        insts.splice(i..=i, new);
        changed = true;
    }
    changed
}
