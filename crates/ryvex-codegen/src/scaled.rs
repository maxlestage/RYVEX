//! The scaling of an index, made by each of the additions that read it.
//!
//! `limit[n]` and `base[n]` share the `n * 4` of their addresses. A processor
//! that adds a register shifted (`mov eax, [rbx + rcx * 4]`, `ldr w0, [x1,
//! x2, lsl #2]`) computes each address from `n` itself: when additions alone
//! read the shift, each gets one of its own, right before it, which the
//! backend makes part of it. The shift, and the register it was in, are gone.

use ryvex_ir::{BinOp, CastOp, Function, Inst, Type, Value};

/// Gives each addition the shift it reads. `sizes`: whether a memory operand
/// scales its index by the size of what it accesses alone (AArch64), so that
/// the shift stays where an access of another size reads the sum.
pub fn apart(f: &mut Function, sizes: bool) {
    let shift = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Bin(BinOp::Shl, _, k, _) if f.ty(v) == Some(Type::I64) => match *f.inst(k) {
            Inst::Iconst(k @ 1..=3) => Some(k as u32),
            _ => None,
        },
        _ => None,
    };
    let all = || f.blocks.iter().flat_map(|b| &b.insts).copied();
    let shifts: Vec<Value> = all().filter(|&v| shift(f, v).is_some()).collect();
    if shifts.is_empty() {
        return;
    }
    // The shift each value is: itself, or the `ptr` of its bits.
    let mut of: Vec<Option<Value>> = vec![None; f.insts.len()];
    // The shift that a sum adds, its other operand not one.
    let mut added: Vec<Option<Value>> = vec![None; f.insts.len()];
    let mut stays = vec![false; f.insts.len()];
    for &v in &shifts {
        of[v.index()] = Some(v);
    }
    for v in all() {
        if let Inst::Cast(CastOp::Bitcast, x) = *f.inst(v)
            && f.ty(v) == Some(Type::Ptr)
            && of[x.index()] == Some(x)
        {
            of[v.index()] = Some(x);
        }
    }
    for v in all() {
        if of[v.index()].is_some_and(|x| x != v) {
            continue;
        }
        let sum = matches!(f.inst(v), Inst::Bin(BinOp::Add, ..)) && matches!(f.ty(v), Some(Type::I64 | Type::Ptr));
        let mut read = vec![];
        f.inst(v).for_each_arg(|a| read.extend(of[a.index()]));
        match read[..] {
            [x] if sum => added[v.index()] = Some(x),
            _ => read.iter().for_each(|x| stays[x.index()] = true),
        }
    }
    for x in f.blocks.iter().filter_map(|b| b.term.arg()).filter_map(|x| of[x.index()]) {
        stays[x.index()] = true;
    }
    if sizes {
        // The address of an access, through the `ptr` of a sum of integers.
        let sum = |a: Value| match *f.inst(a) {
            Inst::Cast(CastOp::Bitcast, x) => added[x.index()],
            _ => added[a.index()],
        };
        for v in all() {
            let (a, t) = match *f.inst(v) {
                Inst::Load(a, 0) => (a, f.value_type(v)),
                Inst::Store(x, a, 0) => (a, f.value_type(x)),
                _ => continue,
            };
            if let Some(x) = sum(a)
                && shift(f, x).is_some_and(|k| t.bytes() != 1 << k)
            {
                stays[x.index()] = true;
            }
        }
    }
    // That of one addition is with it already.
    let mut sums = vec![0; f.insts.len()];
    added.iter().flatten().for_each(|x| sums[x.index()] += 1);
    shifts.iter().for_each(|x| stays[x.index()] |= sums[x.index()] < 2);
    if shifts.iter().all(|x| stays[x.index()]) {
        return;
    }
    for b in f.block_ids().collect::<Vec<_>>() {
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut insts = Vec::with_capacity(old.len());
        for v in old {
            let gone = |x: Value| !stays[x.index()];
            if of.get(v.index()).is_some_and(|x| x.is_some_and(gone)) {
                continue;
            }
            if let Some(x) = added.get(v.index()).copied().flatten().filter(|&x| gone(x)) {
                let mut own = f.add_inst(f.inst(x).clone(), Some(Type::I64));
                insts.push(own);
                let mut as_ptr = false;
                f.inst(v).for_each_arg(|a| as_ptr |= of[a.index()].is_some() && a != x);
                if as_ptr {
                    own = f.add_inst(Inst::Cast(CastOp::Bitcast, own), Some(Type::Ptr));
                    insts.push(own);
                }
                f.inst_mut(v).map_args(|a| {
                    if of.get(a.index()).is_some_and(|x| x.is_some()) {
                        *a = own;
                    }
                });
            }
            insts.push(v);
        }
        f.block_mut(b).insts = insts;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(body: &str, sizes: bool) -> String {
        let mut m = ryvex_ir::parse::module(&format!("fn @f(ptr, ptr, i64) -> i64 {{\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  v2:i64 = param 2\n  v3:i64 = iconst 2\n  v4:i64 = shl v2, v3\n{body}}}\n")).unwrap();
        apart(&mut m.functions[0], sizes);
        ryvex_ir::verify::function(&m.functions[0]).unwrap();
        m.functions[0].to_string()
    }

    /// Two arrays read at one index: each address shifts it itself.
    #[test]
    fn each_sum_has_its_shift() {
        let two = "  v5:ptr = bitcast v4\n  v6:ptr = add v0, v5\n  v7:ptr = add v5, v1\n  v8:i32 = load v6\n  v9:i32 = load v7\n  v10:i32 = add v8, v9\n  v11:i64 = zext v10\n  ret v11\n";
        for sizes in [false, true] {
            assert_eq!(after(two, sizes).matches(" = shl ").count(), 2);
        }
        // Bytes at four times the index: AArch64 has no such operand.
        let bytes = two.replace("v9:i32 = load v7", "v12:i8 = load v7\n  v9:i32 = zext v12");
        assert_eq!(after(&bytes, false).matches(" = shl ").count(), 2);
        assert_eq!(after(&bytes, true).matches(" = shl ").count(), 1);
    }

    /// The shift something else reads too is computed anyway.
    #[test]
    fn a_shift_read_elsewhere_stays() {
        let body = "  v5:ptr = bitcast v4\n  v6:ptr = add v0, v5\n  v7:ptr = add v1, v5\n  v8:i64 = load v6\n  store v8, v7\n  ret v4\n";
        assert_eq!(after(body, false).matches(" = shl ").count(), 1);
        let twice = "  v5:i64 = add v4, v4\n  v6:i64 = add v5, v4\n  ret v6\n";
        assert_eq!(after(twice, false).matches(" = shl ").count(), 1);
    }
}
