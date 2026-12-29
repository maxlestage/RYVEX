//! The high half of a product of two `i64` (`umulh`, `smulh`), for a
//! processor that has no instruction for it: four products of the halves of
//! 32 bits, whose sums with their carries are the 64 bits wanted; the signed
//! one is the unsigned one less each factor where the other is negative.

use crate::int128::{self, Emit};
use ryvex_ir::{BinOp, Function, Inst, Type, Value, Wrap};
use std::borrow::Cow;

struct Out<'a> {
    f: &'a mut Function,
    out: &'a mut Vec<Value>,
}

impl Emit for Out<'_> {
    fn emit(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        let v = self.f.add_inst(inst, ty);
        self.out.push(v);
        v
    }

    fn type_of(&self, v: Value) -> Type {
        self.f.value_type(v)
    }
}

/// The function without those that are not `native`; the signed one is
/// computed from an unsigned one that is.
pub fn expand<'a>(f: &'a Function, native: &dyn Fn(BinOp) -> bool) -> Cow<'a, Function> {
    let high = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Bin(op, a, b, _) if op.is_high() && !native(op) => Some((op == BinOp::SMulH, a, b)),
        _ => None,
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| high(f, v).is_some()) {
        return Cow::Borrowed(f);
    }
    let mut g = f.clone();
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if let Some((signed, x, y)) = high(&g, v) {
                let mut e = Out { f: &mut g, out: &mut out };
                let mut h = match native(BinOp::UMulH) {
                    true => int128::mulhu(&mut e, x, y),
                    false => int128::mulhu_of_halves(&mut e, x, y),
                };
                let mut less = None;
                if signed {
                    let top = e.emit(Inst::Iconst(63), Some(Type::I64));
                    let mut bin = |op, a, b| e.emit(Inst::Bin(op, a, b, Wrap::NONE), Some(Type::I64));
                    let (sx, sy) = (bin(BinOp::AShr, x, top), bin(BinOp::AShr, y, top));
                    let (kx, ky) = (bin(BinOp::And, sx, y), bin(BinOp::And, sy, x));
                    h = bin(BinOp::Sub, h, kx);
                    less = Some(ky);
                }
                // The last operation takes the place of the instruction.
                *g.inst_mut(v) = match less {
                    Some(k) => Inst::Bin(BinOp::Sub, h, k, Wrap::NONE),
                    None => {
                        let last = out.pop().expect("a sum");
                        g.inst(last).clone()
                    }
                };
            }
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    Cow::Owned(g)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::builder::Builder;

    /// The expansion computes what [`BinOp::eval_int`] says.
    #[test]
    fn high_halves_of_products() {
        let some = [0, 1, 2, 3, 0xffff_ffff, 1 << 32, (1 << 32) + 1, i64::MAX as u64, 1 << 63, u64::MAX, u64::MAX - 1];
        for op in [BinOp::UMulH, BinOp::SMulH] {
            let mut f = Function::new("f", vec![Type::I64, Type::I64], Some(Type::I64));
            let mut b = Builder::new(&mut f);
            let [x, y] = b.params()[..] else { panic!("two parameters") };
            let r = b.bin(op, x, y);
            b.ret(Some(r));
            let g = expand(&f, &|_| false).into_owned();
            ryvex_ir::verify::function(&g).unwrap();
            assert!(!format!("{g}").contains("mulh"));
            for x in some {
                for y in some {
                    let want = op.eval_int(Type::I64, x, y).unwrap();
                    let exact = if op == BinOp::UMulH {
                        ((u128::from(x) * u128::from(y)) >> 64) as u64
                    } else {
                        ((i128::from(x as i64) * i128::from(y as i64)) >> 64) as u64
                    };
                    assert_eq!(want, exact);
                    // Computed from the values, one after the other.
                    let mut known = std::collections::HashMap::new();
                    for &v in &g.blocks[0].insts {
                        let n = match *g.inst(v) {
                            Inst::Param(i) => [x, y][i as usize],
                            Inst::Iconst(n) => n,
                            Inst::Bin(op, a, b, _) => op.eval_int(Type::I64, known[&a], known[&b]).unwrap(),
                            ref other => panic!("{other:?}"),
                        };
                        known.insert(v, n);
                    }
                    let last = g.blocks[0].insts.last().unwrap();
                    assert_eq!(known[last], want, "{op} {x:#x} {y:#x}");
                }
            }
        }
    }
}
