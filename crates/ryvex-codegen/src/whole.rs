//! Copies of 16 bytes made of two words.
//!
//! A front-end copies a structure by integers, as the optimizer does a
//! `memcpy` of a few bytes: each may then be known, or never go to memory.
//! Those that still do when the code is written go two by two through one
//! register of vectors: one load and one store rather than two of each.

use ryvex_ir::{Function, Inst, Lane, Type, Value};

/// How far the parts of a copy are looked for, in instructions.
const NEAR: usize = 32;
/// How far before a copy a store of a part of what it reads is looked for:
/// a processor gives a load what a store that has not reached memory yet
/// wrote, but not what two of them did.
const RECENT: usize = 48;

/// Bytes read or written: an address, an offset from it, how many.
#[derive(Clone, Copy)]
struct Bytes(Value, i64, i64);

impl Bytes {
    /// Whether the two may have a byte in common.
    fn meet(self, other: Bytes, f: &Function) -> bool {
        let slots = |a: Value, b: Value| matches!((f.inst(a), f.inst(b)), (Inst::Slot { .. }, Inst::Slot { .. }));
        if self.0 != other.0 {
            return !slots(self.0, other.0);
        }
        self.overlaps(other)
    }

    /// Whether the two, at one address, have a byte in common.
    fn overlaps(self, other: Bytes) -> bool {
        self.0 == other.0 && self.1 < other.1 + other.2 && other.1 < self.1 + self.2
    }
}

/// What a load or a store touches, and whether it is a store.
fn touched(f: &Function, v: Value) -> Option<(Bytes, bool)> {
    match *f.inst(v) {
        Inst::Load(a, off) => Some((Bytes(a, off.into(), f.ty(v)?.bytes().into()), false)),
        Inst::Store(x, a, off) => Some((Bytes(a, off.into(), f.ty(x)?.bytes().into()), true)),
        _ => None,
    }
}

/// A word copied: its load and its store, by their places in the block.
struct Word {
    load: usize,
    store: usize,
    from: Bytes,
    to: Bytes,
}

/// The word that the `at`-th of the instructions `insts` writes, if it is
/// one that a load near before it read for it alone.
fn word(f: &Function, insts: &[Value], at: usize, uses: &[u32]) -> Option<Word> {
    let Inst::Store(x, ..) = *f.inst(insts[at]) else { return None };
    if f.ty(x) != Some(Type::I64) || uses.get(x.index()) != Some(&1) || !matches!(f.inst(x), Inst::Load(..)) {
        return None;
    }
    let load = (at.saturating_sub(NEAR)..at).rev().find(|&i| insts[i] == x)?;
    let plain = |v: Value| f.hint(v).is_none();
    (plain(x) && plain(insts[at])).then_some(())?;
    Some(Word { load, store: at, from: touched(f, x)?.0, to: touched(f, insts[at])?.0 })
}

/// Whether `a` and `b`, `a` written first, are the two halves of 16 bytes
/// that one load and one store may copy at the places of the first load and
/// of the last store: nothing between writes what is read, nor reads or
/// writes what is written.
fn one_copy(f: &Function, insts: &[Value], a: &Word, b: &Word) -> bool {
    let next = b.from.1 - a.from.1;
    if a.from.0 != b.from.0 || a.to.0 != b.to.0 || next.abs() != 8 || b.to.1 - a.to.1 != next {
        return false;
    }
    let (first, last) = (a.load.min(b.load), b.store);
    let later = if a.load < b.load { b } else { a };
    (first..=last).all(|i| {
        let v = insts[i];
        if [a.load, a.store, b.load, b.store].contains(&i) {
            // The first half may be written over the second, not yet read.
            return !(i == a.store && a.store < b.load && a.to.meet(b.from, f));
        }
        match touched(f, v) {
            Some((bytes, store)) => {
                !(store && i < later.load && bytes.meet(later.from, f)) && !(i > a.store && bytes.meet(a.to, f))
            }
            None => !f.inst(v).has_side_effects() || f.inst(v).is_debug(),
        }
    })
}

/// Whether a store shortly before the `at`-th instruction wrote a part of
/// the 16 bytes from `from` alone.
fn just_written(f: &Function, insts: &[Value], at: usize, from: Bytes) -> bool {
    insts[at.saturating_sub(RECENT)..at].iter().any(|&v| match touched(f, v) {
        Some((bytes, true)) => bytes.2 < 16 && bytes.overlaps(from),
        _ => false,
    })
}

/// Makes one copy of each two words that are copied side by side, for a
/// target whose vectors of 16 bytes are loaded and stored at any address.
pub fn copies(f: &mut Function) {
    let mut uses: Option<Vec<u32>> = None;
    for b in 0..f.blocks.len() {
        let mut at = 0;
        while at < f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[at];
            at += 1;
            if !matches!(f.inst(v), Inst::Store(..)) {
                continue;
            }
            let uses = uses.get_or_insert_with(|| f.use_counts());
            let insts = &f.blocks[b].insts;
            let Some(second) = word(f, insts, at - 1, uses) else { continue };
            let pair = (at.saturating_sub(NEAR)..at - 1)
                .rev()
                .filter_map(|i| word(f, insts, i, uses))
                .find(|first| one_copy(f, insts, first, &second));
            let Some(first) = pair else { continue };
            let low = if first.from.1 < second.from.1 { &first } else { &second };
            let place = first.load.min(second.load);
            let from = Bytes(low.from.0, low.from.1, 16);
            if just_written(f, insts, place, from) {
                continue;
            }
            let align = |x: usize, y: usize| {
                let of = |i: usize| f.align(insts[i]).unwrap_or(8);
                of(x).min(of(y)).min(8)
            };
            let aligns = (align(first.load, second.load), align(first.store, second.store));
            let (Ok(off), Ok(to)) = (i32::try_from(low.from.1), i32::try_from(low.to.1)) else { continue };
            let address = low.to.0;
            let (last, gone) = (second.store, [first.load, second.load, first.store]);
            let whole = f.add_inst(Inst::Load(from.0, off), Some(Type::Vector(Lane::I64)));
            f.set_align(whole, aligns.0);
            let store = f.add_inst(Inst::Store(whole, address, to), None);
            f.set_align(store, aligns.1);
            let insts = &mut f.blocks[b].insts;
            insts[last] = store;
            insts[place] = whole;
            let mut i = 0;
            insts.retain(|_| {
                i += 1;
                i - 1 == place || !gone.contains(&(i - 1))
            });
            at -= 2;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;

    /// What `body` is once its copies are made, between `v0` and `v1`, two
    /// slots of 64 bytes the first of which has bytes, and `v2`, the first
    /// at an address that nothing says to be its own; and how many vectors
    /// it loads. What it does is the same.
    fn after(body: &str) -> (usize, String) {
        let mut text = String::from(
            "fn @same(ptr) -> ptr {\nb0:\n  v0:ptr = param 0\n  ret v0\n}\n\nfn @main() -> i64 {\nb0:\n  v0:ptr = slot 64, 8\n  v1:ptr = slot 64, 8\n  v2:ptr = call @same(v0)\n",
        );
        for k in 0..8u64 {
            let bytes = (k + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) as i64;
            text += &format!("  v{}:i64 = iconst {bytes}\n  store v{0}, v2+{}\n", 10 + k, 8 * k);
            text += &format!("  store v{}, v1+{}\n", 10 + k, 56 - 8 * k);
        }
        // So that the copies are not right after the stores.
        for k in 0..RECENT {
            text += &format!("  v{}:i64 = iconst {k}\n", 100 + k);
        }
        text += body;
        text += "  v80:i64 = iconst 0\n";
        for (i, (base, k)) in [0, 1].into_iter().flat_map(|v| (0..8).map(move |k| (v, k))).enumerate() {
            let (n, x) = (200 + 4 * i, if i == 0 { 80 } else { 200 + 4 * i - 1 });
            text += &format!("  v{n}:i64 = load v{base}+{}\n  v{}:i64 = iconst 31\n", 8 * k, n + 1);
            text += &format!("  v{}:i64 = mul v{x}, v{}\n  v{}:i64 = add v{0}, v{n}\n", n + 2, n + 1, n + 3);
        }
        text += "  ret v263\n}\n";
        let mut m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let before = interp::run(&m, "main", &[], 5000).unwrap().code;
        copies(&mut m.functions[1]);
        ryvex_ir::verify::function(&m.functions[1]).unwrap();
        assert_eq!(interp::run(&m, "main", &[], 5000).unwrap().code, before, "{body}\n{m}");
        let f = &m.functions[1];
        let vector = |v: &Value| matches!(f.inst(*v), Inst::Load(..)) && f.ty(*v) == Some(Type::Vector(Lane::I64));
        (f.blocks[0].insts.iter().filter(|v| vector(v)).count(), f.to_string())
    }

    #[test]
    fn two_words_are_one_copy() {
        // Loads then stores, in both orders, and four words.
        let together = "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1\n  store v21, v1+8\n";
        let (n, text) = after(together);
        assert_eq!(n, 1, "{text}");
        assert!(text.contains(":i64x2 = load v2 align 8"), "{text}");
        for (body, n) in [
            ("  v20:i64 = load v2+8\n  v21:i64 = load v2\n  store v21, v1+16\n  store v20, v1+24\n", 1),
            ("  v20:i64 = load v2+8 align 1\n  v21:i64 = load v2\n  store v20, v1+24\n  store v21, v1+16 align 2\n", 1),
            (
                "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  v22:i64 = load v2+16\n  v23:i64 = load v2+24\n  store v20, v1\n  store v21, v1+8\n  store v22, v1+16\n  store v23, v1+24\n",
                2,
            ),
            // Over itself: what is read is read before.
            ("  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v2+8\n  store v21, v2+16\n", 1),
            // One after the other, of two slots.
            ("  v20:i64 = load v0+32\n  store v20, v1\n  v21:i64 = load v0+40\n  store v21, v1+8\n", 1),
            // With something between that has nothing to do with it.
            (
                "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  v22:i64 = load v2+32\n  store v20, v1\n  store v22, v1+40\n  store v21, v1+8\n",
                1,
            ),
        ] {
            let (got, text) = after(body);
            assert_eq!(got, n, "{text}");
        }
    }

    #[test]
    fn what_may_change_stays() {
        for body in [
            // The first store may write what the second load reads.
            "  v20:i64 = load v2\n  store v20, v2+8\n  v21:i64 = load v2+8\n  store v21, v2+16\n",
            "  v20:i64 = load v2\n  store v20, v1\n  v21:i64 = load v2+8\n  store v21, v1+8\n",
            // A store between the loads, or something between the stores
            // that reads the first half, or writes it.
            "  v20:i64 = load v2\n  store v10, v0+8\n  v21:i64 = load v2+8\n  store v20, v1\n  store v21, v1+8\n",
            "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1\n  v22:i64 = load v1+4 align 4\n  store v21, v1+8\n  store v22, v1+48\n",
            "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1\n  store v11, v1\n  store v21, v1+8\n",
            // A call between.
            "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1\n  v22:ptr = call @same(v1)\n  store v21, v1+8\n",
            // A word read again, two that are not side by side.
            "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1\n  store v21, v1+8\n  store v20, v1+32\n",
            "  v20:i64 = load v2\n  v21:i64 = load v2+16\n  store v20, v1\n  store v21, v1+8\n",
            "  v20:i64 = load v2\n  v21:i64 = load v2+8\n  store v20, v1+8\n  store v21, v1\n",
            // Written just before, by halves.
            "  store v12, v0+8\n  v20:i64 = load v0\n  v21:i64 = load v0+8\n  store v20, v1\n  store v21, v1+8\n",
        ] {
            let (got, text) = after(body);
            assert_eq!(got, 0, "{text}");
        }
    }
}
