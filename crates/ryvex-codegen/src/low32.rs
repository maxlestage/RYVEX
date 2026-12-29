//! Operations on the bits of two words that have nothing above their low 32.
//!
//! `x & mask[i]`, `x` a word and `mask` a table of 32-bit integers, needs
//! the low half of `x` alone. Written on 32 bits, the instruction may read
//! the table itself, and it leaves zeros above its result, on the processors
//! whose operations of 32 bits do.

use ryvex_ir::{BinOp, CastOp, Function, Inst, Type, Value, Wrap};

/// Makes of 32 bits the `and`, `or` and `xor` of 64 whose result has none
/// above.
pub fn narrow(f: &mut Function) {
    let mut uses: Option<Vec<u32>> = None;
    let mut gone = std::collections::HashSet::new();
    for b in f.block_ids().collect::<Vec<_>>() {
        let mut i = 0;
        while let Some(&v) = f.block(b).insts.get(i) {
            i += 1;
            let Inst::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor), x, y, _) = *f.inst(v) else { continue };
            if f.ty(v) != Some(Type::I64) || x == y {
                continue;
            }
            // What an operand is the extension of.
            let low = |x: Value| match *f.inst(x) {
                Inst::Cast(CastOp::Zext, c) if f.ty(c).is_some_and(|t| t.bits() <= 32) => Some(c),
                _ => None,
            };
            let uses = uses.get_or_insert_with(|| f.use_counts());
            // Read there alone, it needs no copy to be cut.
            let dies =
                |x: Value| uses.get(x.index()) == Some(&1) && !matches!(f.inst(x), Inst::Iconst(_) | Inst::Load(..));
            let good = match (low(x), low(y)) {
                (Some(_), Some(_)) => true,
                (Some(_), None) => op == BinOp::And && dies(y),
                (None, Some(_)) => op == BinOp::And && dies(x),
                (None, None) => false,
            };
            if !good {
                continue;
            }
            let mut half = |f: &mut Function, x: Value, c: Option<Value>| {
                let inst = match c {
                    Some(c) if f.ty(c) == Some(Type::I32) => return c,
                    Some(c) => Inst::Cast(CastOp::Zext, c),
                    None => Inst::Cast(CastOp::Trunc, x),
                };
                let new = f.add_inst(inst, Some(Type::I32));
                f.block_mut(b).insts.insert(i - 1, new);
                i += 1;
                new
            };
            let (cx, cy) = (low(x), low(y));
            for (x, _) in [(x, cx), (y, cy)].into_iter().filter(|x| x.1.is_some()) {
                if let Some(n) = uses.get_mut(x.index()) {
                    *n -= 1;
                    if *n == 0 {
                        gone.insert(x);
                    }
                }
            }
            let (x, y) = (half(f, x, cx), half(f, y, cy));
            let new = f.add_inst(Inst::Bin(op, x, y, Wrap::NONE), Some(Type::I32));
            f.block_mut(b).insts.insert(i - 1, new);
            i += 1;
            *f.inst_mut(v) = Inst::Cast(CastOp::Zext, new);
        }
    }
    // Extensions that nothing reads any more: what they read may be read in
    // memory by the operation alone.
    if !gone.is_empty() {
        for b in &mut f.blocks {
            b.insts.retain(|v| !gone.contains(v));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;

    /// What `narrow` does of `body`, which has `v0` and `v1` (words), `v2`
    /// (32 bits) and `v3` (8): the operations of 32 bits and of 64.
    fn after(body: &str) -> (usize, usize) {
        let text = format!(
            "fn @f(i64, i64, i32, i32) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  v2:i32 = param 2\n  v90:i32 = param 3\n  v3:i8 = trunc v90\n  v4:i64 = zext v2\n  v5:i64 = zext v3\n{body}}}\n"
        );
        let mut m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let args = [0x8182_8384_f586_8788, 0x7f00_ff00_7788_99aa, 0xf0f3_3c5a, 0xc7];
        let run = |m: &ryvex_ir::Module| interp::run(m, "f", &args, 1000).unwrap().code;
        let before = run(&m);
        narrow(&mut m.functions[0]);
        ryvex_ir::verify::function(&m.functions[0]).unwrap();
        assert_eq!(run(&m), before, "{m}");
        let f = &m.functions[0];
        let count = |t: Type| {
            let of = |v: &&Value| {
                matches!(f.inst(**v), Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor, ..)) && f.ty(**v) == Some(t)
            };
            f.blocks.iter().flat_map(|b| &b.insts).filter(of).count()
        };
        (count(Type::I32), count(Type::I64))
    }

    #[test]
    fn what_has_nothing_above_is_of_32_bits() {
        for (body, n) in [
            ("  v6:i64 = and v4, v5\n  ret v6\n", (1, 0)),
            ("  v6:i64 = or v5, v4\n  v7:i64 = xor v6, v5\n  ret v7\n", (2, 0)),
            // A word that is read there alone.
            ("  v6:i64 = add v0, v1\n  v7:i64 = and v6, v4\n  ret v7\n", (1, 0)),
            ("  v6:i64 = add v0, v1\n  v7:i64 = and v4, v6\n  ret v7\n", (1, 0)),
            // Read again, or with bits above.
            ("  v6:i64 = and v0, v4\n  v7:i64 = add v6, v0\n  ret v7\n", (0, 1)),
            ("  v6:i64 = add v0, v1\n  v7:i64 = or v6, v4\n  ret v7\n", (0, 1)),
            ("  v6:i64 = and v0, v1\n  ret v6\n", (0, 1)),
        ] {
            assert_eq!(after(body), n, "{body}");
        }
    }
}
