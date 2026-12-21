//! The fast-math flag `contract`: an `fmul contract` whose only use is an
//! `fadd contract` or `fsub contract` of the same block becomes, with it,
//! one `fmuladd` of the IR ([`ryvex_ir::FmaOp::MulAdd`]), as LLVM's
//! selection of instructions fuses them: `vfmadd231sd` and its family on
//! x86-64 with FMA, `fmadd` on AArch64, and a multiplication then an
//! addition where the target has no such instruction (x86-64 without
//! FMA), as LLVM computes them there. Scalars and vectors alike (`fmul
//! contract <2 x double>`).
//!
//! As LLVM's `DAGCombiner` does it: both instructions carry the flag (or
//! `fast`, which has it); the product is read once, by the sum; the left
//! operand of the sum is tried first; `a * b - c` is `fmuladd(a, b, -c)`
//! and `c - a * b` is `fmuladd(-a, b, c)`, the negations taken in by the
//! instructions (`vfmsub`, `vfnmadd`).
//!
//! Clang writes the flag with `-ffp-contract=fast` and `-ffast-math`
//! (within an expression, `-ffp-contract=on` gives `llvm.fmuladd`
//! instead); rustc on the algebraic operations of floats
//! (`f64::algebraic_add`...). LLVM fuses none at `-O0` on x86-64 and
//! AArch64, where it selects the instructions without combining them; the
//! import, which knows no level, fuses them at every level.

use ryvex_ir::{BinOp, CastOp, DebugValue, FmaOp, Function, Inst, Type, UnOp, Value};

/// Contracts the products and the sums of `f` among `marked` (the values
/// of the instructions with the flag). Gives whether it changed it.
pub fn contract(f: &mut Function, marked: &[Value]) -> bool {
    if marked.is_empty() {
        return false;
    }
    let mut may = vec![false; f.insts.len()];
    for v in marked {
        may[v.index()] = true;
    }
    let uses = f.use_counts();
    let mut block_of = vec![u32::MAX; f.insts.len()];
    for (b, data) in f.blocks.iter().enumerate() {
        for &v in &data.insts {
            block_of[v.index()] = b as u32;
        }
    }
    let float = |t: Type| t.lane().map_or(t, |l| l.ty()).is_float();
    let mut gone = std::collections::HashSet::new();
    for b in 0..f.blocks.len() {
        let insts = std::mem::take(&mut f.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            let (sub, l, r) = match *f.inst(v) {
                Inst::Bin(op @ (BinOp::FAdd | BinOp::FSub), l, r, _)
                | Inst::VBin(op @ (BinOp::FAdd | BinOp::FSub), l, r)
                    if may[v.index()] && float(f.value_type(v)) =>
                {
                    (op == BinOp::FSub, l, r)
                }
                _ => {
                    out.push(v);
                    continue;
                }
            };
            // The factors of `x`, a product with the flag of this block
            // read only here.
            let product = |f: &Function, x: Value| match *f.inst(x) {
                Inst::Bin(BinOp::FMul, p, q, _) | Inst::VBin(BinOp::FMul, p, q)
                    if may[x.index()]
                        && block_of[x.index()] == b as u32
                        && uses[x.index()] == 1
                        && !gone.contains(&x)
                        && f.value_type(x) == f.value_type(v) =>
                {
                    Some((p, q))
                }
                _ => None,
            };
            let (p, q, c, negate_p, negate_c, mul) = if let Some((p, q)) = product(f, l) {
                (p, q, r, false, sub, l)
            } else if let Some((p, q)) = product(f, r) {
                (p, q, l, sub, false, r)
            } else {
                out.push(v);
                continue;
            };
            let t = f.value_type(v);
            let p = if negate_p { negation(f, &mut out, p, t) } else { p };
            let c = if negate_c { negation(f, &mut out, c, t) } else { c };
            *f.inst_mut(v) = Inst::Fma(FmaOp::MulAdd, p, q, c);
            gone.insert(mul);
            out.push(v);
        }
        f.blocks[b].insts = out;
    }
    if gone.is_empty() {
        return false;
    }
    for data in &mut f.blocks {
        data.insts.retain(|v| !gone.contains(v));
    }
    // A variable a debugger showed as the product is no longer known.
    for d in &mut f.insts {
        if let Inst::Debug(_, value) = &mut d.inst
            && matches!(value, DebugValue::Value(x) if gone.contains(x))
        {
            *value = DebugValue::Unknown;
        }
    }
    true
}

/// `-x` of type `t`, put in `out`: `fneg` of a scalar; of a vector, its sign
/// bits flipped, as the import computes `fneg` of vectors (which the
/// backends take into the multiplication-addition, see
/// `ryvex_codegen::fma::operands`).
fn negation(f: &mut Function, out: &mut Vec<Value>, x: Value, t: Type) -> Value {
    let mut push = |f: &mut Function, inst: Inst, ty: Type| {
        let v = f.add_inst(inst, Some(ty));
        out.push(v);
        v
    };
    let Some(lane) = t.lane() else {
        return push(f, Inst::Unary(UnOp::FNeg, x), t);
    };
    let it = t.with_lane(lane.int());
    let sign = 1u64 << (lane.bits() - 1);
    let mask = push(f, ryvex_ir::vector::constant(lane.int(), (0..t.lanes()).map(|_| sign)), it);
    let bits = push(f, Inst::Cast(CastOp::Bitcast, x), it);
    let flipped = push(f, Inst::VBin(BinOp::Xor, bits, mask), it);
    push(f, Inst::Cast(CastOp::Bitcast, flipped), t)
}
