//! The counts of shifts, of which a shift of 32 or 64 bits reads the low 5
//! or 6 bits alone: its count is taken modulo its width.
//!
//! What only changes the bits above is left out: a mask that keeps the low
//! ones (`x << (n & 63)`), the addition of a multiple of the width. And
//! `x >> (64 - n)` is a shift by `-n`, `x >> (63 - n)` one by `~n`: no
//! constant to put in a register first. All this through the conversions of
//! the count, which keep the bits read: C counts in `int` what it shifts in
//! 64 bits.
//!
//! It runs once the rest is done, for `64 - n` says more to the passes that
//! compare numbers.

use crate::util::int_const;
use ryvex_ir::{BinOp, CastOp, Function, Inst, Type, UnOp, Value, Wrap};
use std::cmp::Ordering;
use std::collections::HashMap;

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let uses = f.use_counts();
    // The new counts, each with the instructions it needs: they go where the
    // one replaced is computed, which may be before a loop.
    let mut made: HashMap<(Value, u32), Value> = HashMap::new();
    let mut after: HashMap<Value, Vec<Value>> = HashMap::new();
    let masks = inverted_masks(f, &uses);
    let shifts: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
    // How many shifts of 32 bits, and of 64, take each value as their count.
    let mut counted = [vec![0; f.insts.len()], vec![0; f.insts.len()]];
    for &v in &shifts {
        if let Inst::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, _, n, _) = *f.inst(v)
            && let Some(ty @ (Type::I32 | Type::I64)) = f.ty(v)
        {
            counted[(ty == Type::I64) as usize][n.index()] += 1;
        }
    }
    for v in shifts {
        let Inst::Bin(op @ (BinOp::Shl | BinOp::LShr | BinOp::AShr), x, n, wrap) = *f.inst(v) else { continue };
        let Some(ty @ (Type::I32 | Type::I64)) = f.ty(v) else { continue };
        let count = match made.get(&(n, ty.bits())) {
            Some(&count) => count,
            None => {
                let alone = counted[(ty == Type::I64) as usize][n.index()] == uses[n.index()];
                let Some((from, turned)) = simpler(f, n, ty.bits() as u64, &uses, alone) else { continue };
                let new = after.entry(n).or_default();
                let mut add = |inst, ty| {
                    new.push(f.add_inst(inst, Some(ty)));
                    new[new.len() - 1]
                };
                let mut count = from.0;
                if let Some(op) = turned {
                    count = add(Inst::Unary(op, count), from.1);
                }
                // The backends leave out this conversion of a count, and one
                // of the sign asks nothing of the register it reads.
                match from.1.bits().cmp(&ty.bits()) {
                    Ordering::Less => count = add(Inst::Cast(CastOp::Sext, count), ty),
                    Ordering::Equal => {}
                    Ordering::Greater => count = add(Inst::Cast(CastOp::Trunc, count), ty),
                }
                made.insert((n, ty.bits()), count);
                count
            }
        };
        *f.inst_mut(v) = Inst::Bin(op, x, count, wrap);
    }
    if made.is_empty() {
        return masks;
    }
    for b in f.block_ids() {
        if f.block(b).insts.iter().any(|v| after.contains_key(v)) {
            let old = std::mem::take(&mut f.block_mut(b).insts);
            let new = old.into_iter().flat_map(|v| std::iter::once(v).chain(after.remove(&v).unwrap_or_default()));
            f.block_mut(b).insts = new.collect();
        }
    }
    // What computed the counts before.
    crate::dce::run(f);
    true
}

/// The mask of the `n` low bits, `(1 << n) - 1`, that an `and` alone reads,
/// becomes `~(-1 << n)`: as many instructions, but the processors that have
/// `x & ~y` make the `not` with the `and`. Whether there was one.
fn inverted_masks(f: &mut Function, uses: &[u32]) -> bool {
    let mut minus: Vec<Value> = vec![];
    for b in f.block_ids() {
        for at in 0..f.block(b).insts.len() {
            let Inst::Bin(BinOp::And, x, y, _) = *f.inst(f.block(b).insts[at]) else { continue };
            for less in [x, y] {
                let Some(ty @ (Type::I32 | Type::I64)) = f.ty(less) else { continue };
                if uses[less.index()] == 1
                    && let Inst::Bin(op @ (BinOp::Add | BinOp::Sub), shl, k, _) = *f.inst(less)
                    && int_const(f, k) == Some(if op == BinOp::Add { ty.mask() } else { 1 })
                    && uses[shl.index()] == 1
                    && let Inst::Bin(BinOp::Shl, one, n, _) = *f.inst(shl)
                    && int_const(f, one) == Some(1)
                    && int_const(f, n).is_none()
                {
                    let ones = match minus.iter().find(|&&v| f.ty(v) == Some(ty)) {
                        Some(&v) => v,
                        None => {
                            let v = f.add_inst(Inst::Iconst(ty.mask()), Some(ty));
                            minus.push(v);
                            v
                        }
                    };
                    *f.inst_mut(shl) = Inst::Bin(BinOp::Shl, ones, n, Wrap::NONE);
                    *f.inst_mut(less) = Inst::Unary(UnOp::Not, shl);
                }
            }
        }
    }
    crate::util::insert_in_entry(f, &minus);
    !minus.is_empty()
}

/// What the count `n` of a shift of `width` bits is the same as, modulo the
/// width: a value, itself or its `neg` or its `not`, that takes fewer
/// instructions (`alone`: only such shifts read `n`). None where there is
/// nothing to leave out.
fn simpler(f: &Function, n: Value, width: u64, uses: &[u32], mut alone: bool) -> Option<((Value, Type), Option<UnOp>)> {
    let low = width - 1;
    let plain = |x: Value, turned| Some(((x, f.ty(x)?), turned));
    let (mut x, mut found) = (n, None);
    loop {
        // Whether nothing else reads what was passed over.
        alone &= x == n || uses[x.index()] == 1;
        if let Some(y) = converted(f, x) {
            x = y;
        } else if let Some(y) = same(f, x, low) {
            x = y;
            found = plain(x, None);
        } else {
            break;
        }
    }
    if !alone {
        return found;
    }
    match *f.inst(x) {
        Inst::Bin(BinOp::Sub, k, y, _) => match int_const(f, k)? & low {
            0 => plain(through(f, y, low).0, Some(UnOp::Neg)),
            k if k == low => plain(through(f, y, low).0, Some(UnOp::Not)),
            _ => found,
        },
        Inst::Unary(op @ (UnOp::Neg | UnOp::Not), y) => match through(f, y, low) {
            (y, true) => plain(y, Some(op)),
            _ => found,
        },
        _ => found,
    }
}

/// What an integer wide enough to count the bits of a shift is made of, by
/// a conversion.
fn converted(f: &Function, x: Value) -> Option<Value> {
    let Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, y) = *f.inst(x) else { return None };
    matches!(f.ty(y), Some(Type::I8 | Type::I16 | Type::I32 | Type::I64)).then_some(y)
}

/// What has the same bits as `x` where `low` has its own: under a mask that
/// keeps them, or the addition of a multiple of the width.
fn same(f: &Function, x: Value, low: u64) -> Option<Value> {
    match *f.inst(x) {
        Inst::Bin(BinOp::And, y, m, _) => (int_const(f, m)? & low == low).then_some(y),
        Inst::Bin(BinOp::Add | BinOp::Sub, y, k, _) => (int_const(f, k)? & low == 0).then_some(y),
        _ => None,
    }
}

/// `x`, or the integer of 32 bits or more that has its low bits and that it
/// is made of; and whether that leaves out more than conversions.
fn through(f: &Function, x: Value, low: u64) -> (Value, bool) {
    let (mut from, mut less) = ((x, false), false);
    let mut x = x;
    while let Some(y) = converted(f, x).or_else(|| same(f, x, low)) {
        less |= converted(f, x).is_none();
        x = y;
        if matches!(f.ty(x), Some(Type::I32 | Type::I64)) {
            from = (x, less);
        }
    }
    from
}

#[cfg(test)]
mod tests {
    use ryvex_ir::{interp, parse, verify};

    /// Runs the pass on `body`, of `v0:i64` and `v1:i32`, checks that the
    /// function gives the same as before, and gives its text if it changed.
    fn after(body: &str) -> Option<String> {
        let text = format!("fn @f(i64, i32) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i32 = param 1\n{body}}}\n");
        let before = parse::module(&text).unwrap();
        let mut m = before.clone();
        let changed = super::run(&mut m.functions[0]);
        verify::function(&m.functions[0]).unwrap();
        for n in [0u64, 1, 31, 32, 33, 63, 64, 200, 0xffff_ffff] {
            let run = |m: &_| interp::run(m, "f", &[0x8123_4567_89ab_cdef, n], 100).unwrap().code;
            assert_eq!(run(&m), run(&before), "by {n}: {}", m.functions[0]);
        }
        changed.then(|| m.functions[0].to_string())
    }

    #[test]
    fn a_mask_and_whole_turns_are_left_out() {
        let of = |count: &str| after(&format!("{count}  v5:i64 = shl v0, v4\n  ret v5\n"));
        // Under a conversion.
        let masked = of("  v2:i32 = iconst 63\n  v3:i32 = and v1, v2\n  v4:i64 = sext v3\n").unwrap();
        assert!(masked.contains(":i64 = sext v1\n"), "{masked}");
        of("  v2:i32 = iconst 128\n  v3:i32 = add v1, v2\n  v4:i64 = zext v3\n").unwrap();
        // This one takes bits that count, and this sum changes them.
        assert_eq!(of("  v2:i32 = iconst 31\n  v3:i32 = and v1, v2\n  v4:i64 = zext v3\n"), None);
        assert_eq!(of("  v2:i32 = iconst 32\n  v3:i32 = add v1, v2\n  v4:i64 = zext v3\n"), None);
    }

    #[test]
    fn what_is_left_of_the_width_is_the_opposite() {
        let of = |k: u32, op: &str, more: &str| {
            let count = format!("  v2:i32 = iconst {k}\n  v3:i32 = sub v2, v1\n  v4:i64 = zext v3\n");
            after(&format!("{count}  v5:i64 = {op} v0, v4\n{more}"))
        };
        assert!(of(64, "lshr", "  ret v5\n").unwrap().contains(":i32 = neg v1\n"));
        assert!(of(63, "ashr", "  ret v5\n").unwrap().contains(":i32 = not v1\n"));
        assert_eq!(of(32, "lshr", "  ret v5\n"), None);
        // Of a count under a mask, its opposite under another.
        let masked = "  v2:i32 = iconst 63\n  v3:i32 = and v1, v2\n  v4:i32 = neg v3\n  v5:i32 = and v4, v2\n";
        let opposite = after(&format!("{masked}  v6:i64 = zext v5\n  v7:i64 = shl v0, v6\n  ret v7\n")).unwrap();
        assert!(opposite.contains("neg v1") && !opposite.contains("and"), "{opposite}");
        // The difference stays where something else reads it.
        assert_eq!(of(64, "lshr", "  v6:i64 = add v5, v4\n  ret v6\n"), None);
        // Two shifts read it: `x << (64 - n) >> (64 - n)`.
        assert!(of(64, "shl", "  v6:i64 = lshr v5, v4\n  ret v6\n").unwrap().contains(":i32 = neg v1\n"));
    }

    #[test]
    fn a_shift_of_32_bits() {
        let of = |k: u32| {
            after(&format!(
                "  v2:i32 = iconst {k}\n  v3:i32 = sub v2, v1\n  v4:i32 = trunc v0\n  v5:i32 = lshr v4, v3\n  \
                 v6:i64 = zext v5\n  ret v6\n"
            ))
        };
        assert!(of(32).unwrap().contains("neg v1"));
        assert!(of(31).unwrap().contains("not v1"));
        assert_eq!(of(16), None);
    }
}
