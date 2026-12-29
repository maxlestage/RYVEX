//! A word loaded whole of which the program reads the halves alone.
//!
//! A structure of two `int`, given by value or copied, is one `i64`: its
//! members are then `trunc x` and `x >> 32`. Where nothing else reads the
//! word, each half is a load of its own, which the instruction that reads it
//! may do itself: two loads rather than one, a copy and a shift, and none for
//! a half that nothing reads.
//!
//! So is a byte, or 16 bits, that one instruction alone takes from an integer
//! it loads: `x & 255`, `x >> 24`, `(x >> 8) & 255` ([`bytes`]).

use ryvex_ir::{BinOp, ByteOrder, CastOp, DebugValue, Function, ICond, Inst, Type, Value, Wrap};

/// What reads a word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Read {
    Low,
    High,
}

/// Loads the halves of the words that `f` reads by halves, for a target of
/// 64-bit registers and the byte order given.
pub fn apart(f: &mut Function, order: ByteOrder) {
    let known = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Iconst(k) => Some(k),
        _ => None,
    };
    let read = |f: &Function, u: Value, x: Value| -> Option<Read> {
        match *f.inst(u) {
            Inst::Cast(CastOp::Trunc, _) => Some(Read::Low),
            Inst::Bin(BinOp::And, y, k, _) if y == x && known(f, k)? >> 32 == 0 => Some(Read::Low),
            Inst::Bin(BinOp::LShr | BinOp::AShr, y, k, _) if y == x && (32..64).contains(&known(f, k)?) => {
                Some(Read::High)
            }
            _ => None,
        }
    };
    let all: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
    let mut word = vec![false; f.insts.len()];
    for &v in &all {
        word[v.index()] = matches!(*f.inst(v), Inst::Load(_, off) if off <= i32::MAX - 4)
            && f.ty(v) == Some(Type::I64)
            && f.hint(v).is_none();
    }
    if !word.contains(&true) {
        return;
    }
    let mut halves = vec![[false; 2]; f.insts.len()];
    for &u in &all {
        f.inst(u).for_each_arg(|x| match read(f, u, x) {
            Some(half) => halves[x.index()][half as usize] = true,
            None => word[x.index()] = false,
        });
        // A mark for a debugger wants the whole value.
        if let Inst::Debug(_, DebugValue::Value(x)) = f.inst(u) {
            word[x.index()] = false;
        }
    }
    for x in f.blocks.iter().filter_map(|b| b.term.arg()) {
        word[x.index()] = false;
    }
    let mut loaded: Vec<[Option<Value>; 2]> = vec![[None; 2]; f.insts.len()];
    for b in f.block_ids().collect::<Vec<_>>() {
        if !f.block(b).insts.iter().any(|v| word[v.index()] && halves[v.index()] != [false; 2]) {
            continue;
        }
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut insts = Vec::with_capacity(old.len());
        for v in old {
            let read = halves[v.index()];
            if !word[v.index()] || read == [false; 2] {
                insts.push(v);
                continue;
            }
            let Inst::Load(a, off) = *f.inst(v) else { unreachable!("a load") };
            for half in [Read::Low, Read::High] {
                if !read[half as usize] {
                    continue;
                }
                let second = (half == Read::High) == (order == ByteOrder::Little);
                let x = f.add_inst(Inst::Load(a, off + if second { 4 } else { 0 }), Some(Type::I32));
                if let Some(align) = f.align(v).filter(|&k| k < 4) {
                    f.set_align(x, align);
                }
                insts.push(x);
                loaded[v.index()][half as usize] = Some(x);
            }
        }
        f.block_mut(b).insts = insts;
    }
    if loaded.iter().all(|x| *x == [None; 2]) {
        return;
    }
    // What read the word reads the half, extended where it wants an `i64`.
    let mut same = vec![];
    for b in f.block_ids().collect::<Vec<_>>() {
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut insts = Vec::with_capacity(old.len());
        for v in old {
            let half = |x: Value, half: Read| loaded.get(x.index()).and_then(|l| l[half as usize]);
            let new = match *f.inst(v) {
                Inst::Cast(CastOp::Trunc, x) if let Some(low) = half(x, Read::Low) => {
                    if f.ty(v) == Some(Type::I32) {
                        same.push((v, low));
                        continue;
                    }
                    Some(Inst::Cast(CastOp::Trunc, low))
                }
                Inst::Bin(BinOp::And, x, k, _) if let Some(low) = half(x, Read::Low) => {
                    if known(f, k) == Some(0xffff_ffff) {
                        Some(Inst::Cast(CastOp::Zext, low))
                    } else {
                        let wide = f.add_inst(Inst::Cast(CastOp::Zext, low), Some(Type::I64));
                        insts.push(wide);
                        Some(Inst::Bin(BinOp::And, wide, k, Wrap::NONE))
                    }
                }
                Inst::Bin(op @ (BinOp::LShr | BinOp::AShr), x, k, _) if let Some(high) = half(x, Read::High) => {
                    let cast = Inst::Cast(if op == BinOp::LShr { CastOp::Zext } else { CastOp::Sext }, high);
                    match known(f, k).expect("a constant") - 32 {
                        0 => Some(cast),
                        k => {
                            let wide = f.add_inst(cast, Some(Type::I64));
                            let by = f.add_inst(Inst::Iconst(k), Some(Type::I64));
                            insts.extend([wide, by]);
                            Some(Inst::Bin(op, wide, by, Wrap::NONE))
                        }
                    }
                }
                _ => None,
            };
            if let Some(new) = new {
                *f.inst_mut(v) = new;
            }
            insts.push(v);
        }
        f.block_mut(b).insts = insts;
    }
    replace(f, &same);
}

/// Puts the second value of each pair where the first is read: the first is
/// made no more, and no second is a first.
fn replace(f: &mut Function, same: &[(Value, Value)]) {
    if same.is_empty() {
        return;
    }
    let mut by: Vec<Value> = (0..f.insts.len() as u32).map(Value).collect();
    for &(v, x) in same {
        by[v.index()] = x;
    }
    let all: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
    for v in all {
        f.inst_mut(v).map_args(|x| *x = by[x.index()]);
    }
    for b in &mut f.blocks {
        b.term.map_arg(|x| *x = by[x.index()]);
    }
}

/// The bits that `v` takes from an integer loaded for it alone.
struct Part {
    /// The load.
    from: Value,
    /// The lowest bit, a multiple of 8, and how many: 8 or 16.
    low: u32,
    bits: u32,
    signed: bool,
    /// What is between the two, read there alone.
    between: Vec<Value>,
}

/// What `v` takes from a load, if that is a byte or two that it says.
/// `alone` says whether a value is read once.
fn part(f: &Function, v: Value, alone: &dyn Fn(Value) -> bool) -> Option<Part> {
    let known = |v: Value| match *f.inst(v) {
        Inst::Iconst(k) => u32::try_from(k).ok(),
        _ => None,
    };
    let int = |v: Value| f.ty(v).filter(|t| t.is_int()).map(|t| t.bits());
    let (mut x, mut low, bits, signed) = match *f.inst(v) {
        Inst::Bin(BinOp::And, x, k, _) => match known(k)? {
            0xff => (x, 0, 8, false),
            0xffff => (x, 0, 16, false),
            _ => return None,
        },
        Inst::Cast(CastOp::Trunc, x) => (x, 0, int(v)?, false),
        Inst::Bin(op @ (BinOp::LShr | BinOp::AShr), x, k, _) => {
            let k = known(k)?;
            (x, k, int(v)?.checked_sub(k)?, op == BinOp::AShr)
        }
        _ => return None,
    };
    if !matches!(bits, 8 | 16) || !low.is_multiple_of(8) {
        return None;
    }
    let mut between = vec![];
    // Down to the load: the bits are `low..low + bits` of `x`.
    loop {
        if !alone(x) || low + bits > int(x)? {
            return None;
        }
        match *f.inst(x) {
            Inst::Load(_, off) if off <= i32::MAX - 8 && f.hint(x).is_none() => {
                return (int(x)? > bits).then_some(Part { from: x, low, bits, signed, between });
            }
            Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, y) => {
                between.push(x);
                x = y;
            }
            Inst::Bin(BinOp::LShr | BinOp::AShr, y, k, _) => {
                let k = known(k)?;
                if !k.is_multiple_of(8) || k >= int(x)? {
                    return None;
                }
                low += k;
                between.push(x);
                x = y;
            }
            _ => return None,
        }
    }
}

/// Loads alone the byte, or the 16 bits, that one instruction takes from an
/// integer that nothing else reads. `odd`: whether the target reads 16 bits at
/// an odd address, as they are in the middle of the integer.
pub fn bytes(f: &mut Function, order: ByteOrder, odd: bool) {
    let all: Vec<Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
    let mut uses: Option<Vec<u32>> = None;
    let mut parts = vec![];
    for &v in &all {
        if !matches!(f.inst(v), Inst::Bin(BinOp::And | BinOp::LShr | BinOp::AShr, ..) | Inst::Cast(CastOp::Trunc, _)) {
            continue;
        }
        let uses = uses.get_or_insert_with(|| {
            let mut uses = f.use_counts();
            // A mark for a debugger wants the whole value.
            for &v in &all {
                if let Inst::Debug(_, DebugValue::Value(x)) = f.inst(v) {
                    uses[x.index()] += 2;
                }
            }
            uses
        });
        if let Some(part) = part(f, v, &|x| uses[x.index()] == 1)
            && (odd || part.low.is_multiple_of(part.bits))
        {
            parts.push((v, part));
        }
    }
    if parts.is_empty() {
        return;
    }
    let mut gone = vec![false; f.insts.len()];
    for v in parts.iter().flat_map(|(_, part)| &part.between) {
        gone[v.index()] = true;
    }
    let mut loads = vec![None; f.insts.len()];
    let (mut taken, mut same) = (vec![], vec![]);
    // One may be between another and the load.
    for (v, part) in parts.into_iter().filter(|(v, _)| !gone[v.index()]) {
        let Inst::Load(a, off) = *f.inst(part.from) else { unreachable!("a load") };
        let whole = f.ty(part.from).expect("a value").bits();
        let first = if order == ByteOrder::Little { part.low } else { whole - part.low - part.bits };
        let ty = if part.bits == 8 { Type::I8 } else { Type::I16 };
        let x = f.add_inst(Inst::Load(a, off + (first / 8) as i32), Some(ty));
        if part.bits == 16 && (first % 16 != 0 || f.align(part.from).is_some_and(|k| k < 2)) {
            f.set_align(x, 1);
        }
        loads[part.from.index()] = Some(x);
        if !part.signed {
            taken.push((v, x));
        }
        if f.ty(v) == Some(ty) {
            same.push((v, x));
        } else {
            *f.inst_mut(v) = Inst::Cast(if part.signed { CastOp::Sext } else { CastOp::Zext }, x);
        }
    }
    for (v, _) in &same {
        gone[v.index()] = true;
    }
    for b in f.block_ids().collect::<Vec<_>>() {
        let insts = &mut f.block_mut(b).insts;
        insts.retain(|v| !gone.get(v.index()).is_some_and(|&gone| gone));
        for v in insts {
            if let Some(Some(x)) = loads.get(v.index()) {
                *v = *x;
            }
        }
    }
    replace(f, &same);
    let uses = uses.expect("counted");
    taken.retain(|(v, _)| uses[v.index()] == 1 && matches!(f.inst(*v), Inst::Cast(CastOp::Zext, _)));
    compared(f, &taken);
}

/// Compares itself a byte, or 16 bits, `(v, x)` that a comparison with a
/// constant alone reads, `v` as an integer with zeros above `x`: a processor
/// may compare it where it is in memory.
fn compared(f: &mut Function, taken: &[(Value, Value)]) {
    if taken.is_empty() {
        return;
    }
    let mut part_of = vec![None; f.insts.len()];
    for &(v, x) in taken {
        part_of[v.index()] = Some(x);
    }
    for b in f.block_ids().collect::<Vec<_>>() {
        let mut i = 0;
        while let Some(&u) = f.block(b).insts.get(i) {
            i += 1;
            let Inst::Icmp(cond, v, k) = *f.inst(u) else { continue };
            let Some(Some(x)) = part_of.get(v.index()).copied() else { continue };
            let (Inst::Iconst(k), Some(ty)) = (f.inst(k).clone(), f.ty(x)) else { continue };
            if k > ty.mask() {
                continue;
            }
            // Neither is negative.
            let cond = match cond {
                ICond::Slt => ICond::Ult,
                ICond::Sle => ICond::Ule,
                ICond::Sgt => ICond::Ugt,
                ICond::Sge => ICond::Uge,
                cond => cond,
            };
            let k = f.add_inst(Inst::Iconst(k), Some(ty));
            *f.inst_mut(u) = Inst::Icmp(cond, x, k);
            f.block_mut(b).insts.insert(i - 1, k);
            f.block_mut(b).insts.retain(|&y| y != v);
            i -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;

    /// The loads of `body`, a `main` that has the word 0x81828384_05060708 at
    /// `v0`, once its halves are apart; it returns what it did.
    fn after(body: &str) -> (usize, String) {
        let text = format!(
            "fn @main() -> i64 {{\nb0:\n  v0:ptr = slot 16, 8\n  v1:i64 = iconst -9114578090645354744\n  store v1, v0+8\n  v2:i64 = load v0+8 align 2\n  v3:i64 = iconst 32\n  v4:i64 = iconst 40\n  v5:i64 = iconst 65535\n{body}}}\n"
        );
        let mut m = ryvex_ir::parse::module(&text).unwrap();
        let before = interp::run(&m, "main", &[], 1000).unwrap().code;
        apart(&mut m.functions[0], ByteOrder::Little);
        ryvex_ir::verify::function(&m.functions[0]).unwrap();
        assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, before, "{m}");
        let f = &m.functions[0];
        let loads = f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count();
        (loads, f.to_string())
    }

    #[test]
    fn each_half_is_loaded_alone() {
        let both = "  v6:i32 = trunc v2\n  v7:i64 = lshr v2, v3\n  v8:i64 = sext v6\n  v9:i64 = add v7, v8\n  ret v9\n";
        let (loads, text) = after(both);
        assert_eq!(loads, 2);
        assert!(text.contains(":i32 = load v0+8 align 2") && text.contains(":i32 = load v0+12 align 2"), "{text}");
        for (body, loads) in [
            // One half, or some of its bits.
            ("  v6:i64 = ashr v2, v3\n  ret v6\n", 1),
            ("  v6:i64 = ashr v2, v4\n  ret v6\n", 1),
            ("  v6:i64 = lshr v2, v4\n  v7:i64 = and v2, v5\n  v8:i64 = xor v6, v7\n  ret v8\n", 2),
            ("  v6:i8 = trunc v2\n  v7:i64 = sext v6\n  ret v7\n", 1),
        ] {
            let (n, text) = after(body);
            assert_eq!(n, loads, "{text}");
            assert!(!text.contains(":i64 = load"), "{text}");
        }
    }

    /// A word that something reads whole is loaded whole.
    #[test]
    fn a_word_read_whole_stays() {
        for body in [
            "  v6:i32 = trunc v2\n  v7:i64 = zext v6\n  v8:i64 = add v7, v2\n  ret v8\n",
            "  v6:i32 = trunc v2\n  v7:i64 = zext v6\n  store v2, v0\n  ret v7\n",
            "  v6:i64 = iconst 31\n  v7:i64 = lshr v2, v6\n  ret v7\n",
            "  ret v2\n",
        ] {
            assert!(after(body).1.contains("v2:i64 = load"), "{body}");
        }
    }

    /// The high half comes first where the bytes are in the other order.
    #[test]
    fn the_first_half_is_that_of_the_target() {
        let text = "fn @f(ptr) -> i64 {\nb0:\n  v0:ptr = param 0\n  v1:i64 = load v0\n  v2:i64 = iconst 32\n  v3:i64 = lshr v1, v2\n  ret v3\n}\n";
        for (order, at) in [(ByteOrder::Little, "load v0+4"), (ByteOrder::Big, "load v0\n")] {
            let mut m = ryvex_ir::parse::module(text).unwrap();
            apart(&mut m.functions[0], order);
            assert!(m.to_string().contains(at), "{m}");
        }
    }

    /// What `body` is once its loads are of the bytes it takes, in a `main`
    /// with 0x81828384_05060708 at `v0+8`, in both byte orders: the loads,
    /// but that of the word.
    fn taken(body: &str, odd: bool) -> Vec<String> {
        let text = format!(
            "fn @main() -> i64 {{\nb0:\n  v0:ptr = slot 16, 8\n  v1:i64 = iconst -9114578090645354744\n  store v1, v0+8\n  v2:i64 = iconst 8\n  v3:i64 = iconst 255\n  v4:i64 = iconst 48\n  v5:i32 = iconst 24\n  v6:i32 = iconst 65535\n  v7:i32 = iconst 8\n{body}}}\n"
        );
        let mut out = vec![];
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            let layout = ryvex_ir::DataLayout::new(order, 8);
            let before = interp::run_in(layout, &m, "main", &[], 1000).unwrap().code;
            bytes(&mut m.functions[0], order, odd);
            ryvex_ir::verify::function(&m.functions[0]).unwrap();
            assert_eq!(interp::run_in(layout, &m, "main", &[], 1000).unwrap().code, before, "{m}");
            out.extend(
                m.to_string()
                    .lines()
                    .filter_map(|l| l.split_once("= load "))
                    .map(|(v, a)| format!("{} {a}", v.trim().split_once(':').expect("a type").1.trim())),
            );
        }
        out
    }

    #[test]
    fn the_bytes_that_are_taken_are_loaded_alone() {
        for (body, little, big) in [
            ("  v10:i64 = load v0+8\n  v11:i64 = and v10, v3\n  ret v11\n", "i8 v0+8", "i8 v0+15"),
            (
                "  v10:i64 = load v0+8\n  v11:i64 = lshr v10, v2\n  v12:i64 = and v11, v3\n  ret v12\n",
                "i8 v0+9",
                "i8 v0+14",
            ),
            (
                "  v10:i64 = load v0+8 align 1\n  v11:i64 = ashr v10, v4\n  ret v11\n",
                "i16 v0+14 align 1",
                "i16 v0+8 align 1",
            ),
            (
                "  v10:i32 = load v0+12\n  v11:i32 = lshr v10, v5\n  v12:i64 = zext v11\n  ret v12\n",
                "i8 v0+15",
                "i8 v0+12",
            ),
            (
                "  v10:i32 = load v0+12\n  v11:i32 = and v10, v6\n  v12:i64 = zext v11\n  ret v12\n",
                "i16 v0+12",
                "i16 v0+14",
            ),
            (
                "  v10:i32 = load v0+8\n  v11:i32 = lshr v10, v7\n  v12:i16 = trunc v11\n  v13:i64 = sext v12\n  ret v13\n",
                "i16 v0+9 align 1",
                "i16 v0+9 align 1",
            ),
            // Compared where it is.
            (
                "  v10:i32 = load v0+8\n  v11:i32 = lshr v10, v7\n  v12:i32 = iconst 255\n  v13:i32 = and v11, v12\n  v14:i32 = iconst 6\n  v15:i8 = icmp sgt v13, v14\n  v16:i64 = zext v15\n  ret v16\n",
                "i8 v0+9",
                "i8 v0+10",
            ),
            // The shift alone, then a byte of what it gives.
            (
                "  v10:i64 = load v0+8\n  v11:i64 = lshr v10, v4\n  v12:i64 = and v11, v3\n  ret v12\n",
                "i8 v0+14",
                "i8 v0+9",
            ),
        ] {
            assert_eq!(taken(body, true), [little, big], "{body}");
            // Where a processor refuses an odd address, the word stays.
            if little == "i16 v0+9 align 1" {
                assert_eq!(taken(body, false), ["i32 v0+8", "i32 v0+8"], "{body}");
            } else {
                assert_eq!(taken(body, false), [little, big], "{body}");
            }
        }
    }

    #[test]
    fn an_integer_read_twice_is_loaded_whole() {
        for body in [
            "  v10:i64 = load v0+8\n  v11:i64 = and v10, v3\n  v12:i64 = add v10, v11\n  ret v12\n",
            // A bit apart, and what the shift gives above the integer.
            "  v10:i64 = load v0+8\n  v11:i64 = iconst 9\n  v12:i64 = lshr v10, v11\n  v13:i64 = and v12, v3\n  ret v13\n",
            "  v10:i32 = load v0+8\n  v11:i32 = lshr v10, v5\n  v12:i64 = zext v11\n  v13:i64 = add v12, v12\n  v14:i32 = and v10, v6\n  v15:i64 = zext v14\n  v16:i64 = add v13, v15\n  ret v16\n",
        ] {
            assert!(taken(body, true).iter().all(|l| l.starts_with("i64") || l.starts_with("i32")), "{body}");
        }
    }
}
