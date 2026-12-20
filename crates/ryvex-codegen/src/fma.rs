//! The multiplication-additions of floats ([`Inst::Fma`]) for a backend
//! whose target has no fused instruction for them: `fma` becomes a call to
//! `fma` (`fmaf`) of the C library, which rounds once as the instruction
//! would, and `fmuladd` a multiplication then an addition, as clang computes
//! `llvm.fmuladd` there (see [`expand`]).

use ryvex_ir::{BinOp, FmaOp, Function, Inst, Type, UnOp, Value};

/// The function with each multiplication-addition whose type `native` says
/// the target does not fuse replaced by what computes it: `fma` by a call
/// to `fma` (`fmaf` for an `f32`), `fmuladd` by an `fmul` then an `fadd`
/// (the values keep their numbers; the product where the last of its
/// factors is computed), or an `fsub` where a factor or the
/// addend is a negation read only there, which is then left out: `c - a *
/// b` and `a * b - c`, as clang computes `llvm.fmuladd` of such operands
/// without the instruction. Those `native` keeps stay, for the backend's
/// instruction (`vfmadd231sd`, `fmadd`, `madbr`...), whatever their
/// operation. A function without such an instruction is given back as it
/// is.
pub fn expand<'a>(f: &'a Function, native: &dyn Fn(Type) -> bool) -> std::borrow::Cow<'a, Function> {
    let todo = |f: &Function, v| matches!(f.inst(v), Inst::Fma(..)) && !native(f.value_type(v));
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| todo(f, v)) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    // The way each `fmuladd` is computed, and the negations it takes in.
    let uses = g.use_counts();
    let negation = |x: Value| match *g.inst(x) {
        Inst::Unary(UnOp::FNeg, y) if uses[x.index()] == 1 => Some(y),
        _ => None,
    };
    let mut plans = std::collections::HashMap::new();
    let mut dropped = std::collections::HashSet::new();
    for &v in g.blocks.iter().flat_map(|b| &b.insts) {
        let Inst::Fma(FmaOp::MulAdd, a, b, c) = *g.inst(v) else { continue };
        if !todo(&g, v) {
            continue;
        }
        let plan = match (negation(a), negation(b), negation(c)) {
            (Some(y), None, _) if a != b => {
                dropped.insert(a);
                Plan::Minus(y, b, c)
            }
            (None, Some(y), _) if a != b => {
                dropped.insert(b);
                Plan::Minus(a, y, c)
            }
            (None, None, Some(z)) if c != a && c != b => {
                dropped.insert(c);
                Plan::Less(a, b, z)
            }
            _ => Plan::Plus,
        };
        plans.insert(v, plan);
    }
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if dropped.contains(&v) {
                continue;
            }
            if todo(&g, v) {
                let Inst::Fma(op, a, x, c) = *g.inst(v) else { unreachable!() };
                let t = g.value_type(v);
                // The product right after the last of its factors computed in
                // the block (after the phis and the parameters, which come
                // first), as a multiplication of the source would be: a load
                // between them may still be its operand in memory (`mulsd`).
                // Not before a call, across which it would have to be kept.
                let mut product = |g: &mut Function, a: Value, x: Value| {
                    let m = g.add_inst(Inst::Bin(BinOp::FMul, a, x), Some(t));
                    let phis = out.iter().take_while(|&&y| matches!(g.inst(y), Inst::Phi(_) | Inst::Param(_))).count();
                    let after = |k: Option<usize>| k.map_or(0, |k| k + 1);
                    let factor = out.iter().rposition(|&y| y == a || y == x);
                    let call = out.iter().rposition(|&y| g.inst(y).is_call());
                    let at = if factor.is_some() { after(factor).max(after(call)).max(phis) } else { out.len() };
                    out.insert(at, m);
                    m
                };
                *g.inst_mut(v) = match (op, plans.get(&v)) {
                    (FmaOp::Fused, _) => {
                        Inst::Call(if t == Type::F32 { "fmaf" } else { "fma" }.into(), vec![a, x, c], false)
                    }
                    (_, Some(&Plan::Minus(a, x, c))) => Inst::Bin(BinOp::FSub, c, product(&mut g, a, x)),
                    (_, Some(&Plan::Less(a, x, z))) => Inst::Bin(BinOp::FSub, product(&mut g, a, x), z),
                    _ => Inst::Bin(BinOp::FAdd, product(&mut g, a, x), c),
                };
            }
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    std::borrow::Cow::Owned(g)
}

/// How an `fmuladd` is computed without the instruction.
enum Plan {
    /// `a * b + c`.
    Plus,
    /// `c - a * b`: (a, b, c).
    Minus(Value, Value, Value),
    /// `a * b - z`: (a, b, z).
    Less(Value, Value, Value),
}

/// The negations of floats among the operands of the multiplication-
/// additions of a block (`insts`) that the fused instruction can make
/// itself (`fmsub`, and with `product` `fnmadd`...): each read once, there,
/// and computed in the block. `uses` counts the reads of each value.
/// `product` is for the targets whose instructions negate the product
/// (x86-64, AArch64, RISC-V); those of POWER and LoongArch that do negate
/// the result, whose zero has the other sign (`-(x - x)` is `-0`, `-x + x`
/// is `+0`): there only the addend is taken.
pub fn negations(f: &Function, insts: &[Value], uses: &[u32], product: bool) -> Vec<Value> {
    let mut out = vec![];
    if !insts.iter().any(|&v| matches!(f.inst(v), Inst::Fma(..))) {
        return out;
    }
    let here: std::collections::HashSet<Value> = insts.iter().copied().collect();
    for &v in insts {
        if let Inst::Fma(_, a, b, c) = *f.inst(v) {
            let operands = if product { &[a, b, c][..] } else { &[c][..] };
            for &x in operands {
                if matches!(f.inst(x), Inst::Unary(UnOp::FNeg, _)) && uses[x.index()] == 1 && here.contains(&x) {
                    out.push(x);
                }
            }
        }
    }
    out
}

/// The operands `(a, b, c)` of the multiplication-addition `a * b + c`
/// that `v` is, with the negations the instruction makes (`taken`, see
/// [`negations`]) taken off, and whether the product, then the addend, is
/// negated.
pub fn operands(f: &Function, v: Value, taken: &[bool]) -> ([Value; 3], bool, bool) {
    let Inst::Fma(_, a, b, c) = *f.inst(v) else { panic!("{v} is not a multiplication-addition") };
    let negated = |x: Value| match *f.inst(x) {
        Inst::Unary(UnOp::FNeg, y) if taken[x.index()] => (y, true),
        _ => (x, false),
    };
    let ((a, na), (b, nb), (c, nc)) = (negated(a), negated(b), negated(c));
    ([a, b, c], na != nb, nc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{interp, parse, verify};

    /// Without the instruction: `fma` calls the C library, `fmuladd` is a
    /// product then a sum, or a difference where a factor or the addend is
    /// a negation read only there, which is left out; with it, all stay.
    #[test]
    fn expanded_without_the_instruction() {
        let text = "export fn @f(f64, f64, f64, f32) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f32 = param 3
  v4:f64 = fma v0, v1, v2
  v5:f32 = fma v3, v3, v3
  v6:f64 = fneg v0
  v7:f64 = fmuladd v6, v1, v2
  v8:f64 = fneg v2
  v9:f64 = fmuladd v0, v1, v8
  v10:f64 = fneg v1
  v11:f64 = fmuladd v10, v10, v2
  v12:f64 = fmuladd v0, v1, v2
  v13:f64 = fadd v7, v9
  v14:f64 = fadd v13, v11
  v15:f64 = fadd v14, v12
  v16:f64 = fadd v15, v4
  v17:f64 = fpext v5
  v18:f64 = fadd v16, v17
  ret v18
}
";
        let m = parse::module(text).unwrap();
        let f = &m.functions[0];
        assert!(matches!(expand(f, &|_| true), std::borrow::Cow::Borrowed(_)));
        let g = expand(f, &|_| false).into_owned();
        verify::function(&g).unwrap();
        let printed = g.to_string();
        assert!(printed.contains("call @fma(v0, v1, v2)") && printed.contains("call @fmaf(v3, v3, v3)"), "{printed}");
        assert!(printed.contains("v7:f64 = fsub v2, v") && printed.contains("v9:f64 = fsub v"), "{printed}");
        assert!(!printed.contains("= fneg v0") && !printed.contains("= fneg v2"), "{printed}");
        // (-x) * (-x): both factors the one negation, kept.
        assert!(printed.contains("v10:f64 = fneg v1") && printed.contains("v11:f64 = fadd v"), "{printed}");
        assert!(!printed.contains("fmuladd") && !printed.contains("= fma "), "{printed}");
        // `fmuladd` in two operations, as the interpreter computes it, but
        // `fma` called: the same value, the calls aside.
        let args = [2.5f64.to_bits(), 3.25f64.to_bits(), (-1.0f64).to_bits(), 1.5f32.to_bits() as u64];
        let mut both = m.clone();
        both.functions[0] = g;
        for name in ["fma", "fmaf"] {
            let t = if name == "fma" { "f64" } else { "f32" };
            both.functions.push(
                parse::function(&format!(
                    "fn @{name}({t}, {t}, {t}) -> {t} {{\nb0:\n  v0:{t} = param 0\n  v1:{t} = param 1\n  v2:{t} = param 2\n  v3:{t} = fma v0, v1, v2\n  ret v3\n}}"
                ))
                .unwrap(),
            );
        }
        let run = |m: &ryvex_ir::Module| interp::run(m, "f", &args, 1000).unwrap().code;
        assert_eq!(run(&both), run(&m));
    }
}
