//! Values known not to be 0 where they are read: `bsf` and `bsr`, which
//! leave their result as it was for 0, need no other value before them there
//! (`while (m) { i = __builtin_ctz(m); ...; m &= m - 1; }`).

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};

/// How far the operands of phis and the branches before are looked at.
const DEPTH: u32 = 4;
/// How many blocks with one predecessor are gone up.
const UP: usize = 16;

/// Whether the integer `x` is known not to be 0 in the block `at` of `f`: a
/// constant, a value with such a bit, or one that every way to the block
/// tested.
pub fn nonzero(f: &Function, cfg: &Cfg, x: Value, at: Block) -> bool {
    known(f, cfg, x, at, DEPTH)
}

/// `x` without the extensions and the copies of bits, which are 0 when it
/// is.
fn bare(f: &Function, mut x: Value) -> Value {
    let int = |v: Value| f.ty(v).is_some_and(|t| t.is_int() || t == Type::Ptr);
    while let Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Bitcast, y) | Inst::Copy(y) = *f.inst(x)
        && int(x)
        && int(y)
    {
        x = y;
    }
    x
}

fn known(f: &Function, cfg: &Cfg, x: Value, at: Block, depth: u32) -> bool {
    let x = bare(f, x);
    match *f.inst(x) {
        Inst::Iconst(k) => return f.ty(x).is_some_and(|t| k & t.mask() != 0),
        Inst::Bin(BinOp::Or, a, b, _) if depth > 0 => {
            let bit = |v: Value| matches!(*f.inst(bare(f, v)), Inst::Iconst(k) if k & f.value_type(x).mask() != 0);
            if bit(a) || bit(b) {
                return true;
            }
        }
        _ => {}
    }
    // The branches that lead here and nowhere else.
    let mut b = at;
    for _ in 0..UP {
        let [p] = cfg.preds[b.index()][..] else { break };
        if edge(f, p, b, x) {
            return true;
        }
        b = p;
    }
    // A phi of the block reached, each value on its way in.
    depth > 0
        && matches!(f.inst(x), Inst::Phi(_))
        && f.block(b).insts.contains(&x)
        && matches!(f.inst(x), Inst::Phi(incoming) if incoming.iter().all(|&(p, y)| {
            // Itself, by a way back: as it was.
            y == x || edge(f, p, b, bare(f, y)) || known(f, cfg, y, p, depth - 1)
        }))
}

/// Whether the branch from `p` to `b` is taken only when `x` is not 0.
fn edge(f: &Function, p: Block, b: Block, x: Value) -> bool {
    let Term::Br(mut c, yes, no) = f.block(p).term else { return false };
    if yes == no {
        return false;
    }
    let mut taken = yes == b;
    loop {
        c = bare(f, c);
        if c == x {
            return taken;
        }
        let Inst::Icmp(cond @ (ICond::Eq | ICond::Ne), a, z) = *f.inst(c) else { return false };
        if !matches!(f.inst(z), Inst::Iconst(0)) {
            return false;
        }
        taken ^= cond == ICond::Eq;
        c = a;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_branches_say() {
        let f = ryvex_ir::parse::function(
            "fn @f(i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i8 = icmp ne v0, v1
  v3:i32 = param 1
  br v2, b1, b3
b1:
  v4:i64 = phi [b0: v0], [b2: v7]
  v5:i64 = iconst 1
  v6:i64 = sub v4, v5
  v7:i64 = and v4, v6
  br v3, b2, b3
b2:
  v8:i64 = zext v3
  br v7, b1, b3
b3:
  v9:i64 = phi [b0: v0], [b1: v4], [b2: v7]
  v10:i64 = or v9, v5
  ret v10
}
",
        );
        // (`v5` does not reach b3 by b0: only read here.)
        let f = f.unwrap();
        let cfg = Cfg::new(&f);
        let at = |v: u32, b: u32| nonzero(&f, &cfg, Value(v), Block(b));
        assert!(at(4, 1) && at(4, 2) && at(8, 2) && at(3, 2) && at(10, 3) && at(5, 1));
        assert!(!at(0, 0) && !at(0, 3) && !at(3, 1) && !at(7, 2) && !at(9, 3) && !at(6, 1) && !at(1, 1));
    }
}
