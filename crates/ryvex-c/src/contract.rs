//! The contraction of `-ffp-contract=fast` once the module is optimized: a
//! product of floats whose only use is a sum or a difference of the same
//! block (or a negation of such a product, itself used once there, or of
//! its negation...) becomes one `fmuladd` of the IR with it, whichever statements they come
//! from, as LLVM's selection of instructions fuses the products and the
//! sums marked `contract` on x86-64 and AArch64: `double t = a * b; return
//! t + c;` is one `vfmadd213sd` with FMA, one `fmadd` on AArch64. A target
//! without the instruction computes it as before, a multiplication then an
//! addition ([`ryvex_ir::FmaOp::MulAdd`]).
//!
//! With `-ffp-contract=fast` every function is, whatever its pragmas say;
//! with `fast-honor-pragmas`, those that are all under `fast`, and before
//! the optimizer those of them that the inliner could bring other code
//! (see [`fast_functions`]). The front-end leaves the products under
//! `fast` of these functions to this pass, and contracts within an
//! expression those that a pragma makes `on`.

use ryvex_codegen::Arch;
use ryvex_ir::{BinOp, DebugValue, FmaOp, Function, Inst, Module, Type, UnOp, Value};
use std::collections::{HashMap, HashSet};

/// The functions of the unit (`unit`: by name, whether all of their code
/// is under `-ffp-contract=fast`) that are under `fast`, sorted, each with
/// whether it calls or names no function of the unit that is not, at any
/// depth: the inliner cannot then bring it code that a pragma keeps apart,
/// and it is contracted once optimized. One that does is contracted before
/// the optimizer, within its expressions only.
pub fn fast_functions(m: &Module, unit: &[(String, bool)]) -> Vec<(String, bool)> {
    let fast: HashMap<&str, bool> = unit.iter().map(|(n, f)| (n.as_str(), *f)).collect();
    let defined: HashMap<&str, &Function> =
        m.functions.iter().filter(|f| !f.blocks.is_empty()).map(|f| (f.name.as_str(), f)).collect();
    fn named(f: &Function) -> Vec<&str> {
        let insts = f.blocks.iter().flat_map(|b| &b.insts).map(|&v| f.inst(v));
        insts
            .filter_map(|i| match i {
                Inst::Call(name, ..) | Inst::Addr(name) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(name), ..) => {
                    Some(name.as_str())
                }
                _ => None,
            })
            .collect()
    }
    let mut out = vec![];
    for (name, _) in unit.iter().filter(|(_, f)| *f) {
        let mut seen = HashSet::from([name.as_str()]);
        let mut work = vec![name.as_str()];
        let mut clean = true;
        while let Some(n) = work.pop() {
            let Some(f) = defined.get(n) else { continue };
            for callee in named(f) {
                if defined.contains_key(callee) && seen.insert(callee) {
                    // The helpers the front-end adds (the accesses of
                    // volatile objects...) are none of the unit's.
                    clean &= fast.get(callee).copied().unwrap_or(true);
                    work.push(callee);
                }
            }
        }
        out.push((name.clone(), clean));
    }
    out.sort();
    out
}

/// Whether the selection of instructions of LLVM fuses a product of
/// `fast` with each sum of its block it is an operand of, whatever its
/// other uses (RISC-V and POWER), not only one used once.
pub fn aggressive(arch: Arch) -> bool {
    matches!(arch, Arch::Riscv64 | Arch::Riscv32 | Arch::Ppc64le | Arch::Ppc64)
}

/// Whether LLVM contracts the products of `fast` at -O0 too, within their
/// expressions (where the values of the variables do not reach): the
/// targets it selects the instructions of with no fast path (RISC-V,
/// LoongArch, s390x); x86-64, AArch64 and POWER contract none there.
pub fn at_o0(arch: Arch) -> bool {
    matches!(arch, Arch::Riscv64 | Arch::Riscv32 | Arch::Loongarch64 | Arch::S390x)
}

/// Contracts the products of a function with the sums and differences
/// that are their only use in the same block, or any of their uses there
/// with `aggressive` ([`aggressive`]). Gives whether it changed it.
pub fn contract(f: &mut Function, aggressive: bool) -> bool {
    let mut uses = f.use_counts();
    let mut block_of = vec![u32::MAX; f.insts.len()];
    for (b, data) in f.blocks.iter().enumerate() {
        for &v in &data.insts {
            block_of[v.index()] = b as u32;
        }
    }
    let float = |t: Option<Type>| matches!(t, Some(Type::F32 | Type::F64));
    let mut touched = vec![];
    for b in 0..f.blocks.len() {
        let insts = std::mem::take(&mut f.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            // The factors of `x`, if it is a product of this block used
            // once (or at all with `aggressive`), or a negation of one used
            // once (then `true`), or of its negation...; and the negations.
            let product = |f: &Function, x: Value, uses: &[u32]| -> Option<(Value, Value, bool, Vec<Value>, Value)> {
                let (mut x, mut neg, mut negations) = (x, false, vec![]);
                loop {
                    if block_of[x.index()] != b as u32 || !float(f.ty(x)) || uses[x.index()] == 0 {
                        return None;
                    }
                    match *f.inst(x) {
                        Inst::Bin(BinOp::FMul, p, q, _) if aggressive || uses[x.index()] == 1 => {
                            return Some((p, q, neg, negations, x));
                        }
                        Inst::Unary(UnOp::FNeg, m) if uses[x.index()] == 1 => {
                            negations.push(x);
                            (x, neg) = (m, !neg);
                        }
                        _ => return None,
                    }
                }
            };
            let Inst::Bin(op @ (BinOp::FAdd | BinOp::FSub), l, r, _) = *f.inst(v) else {
                out.push(v);
                continue;
            };
            if !float(f.ty(v)) {
                out.push(v);
                continue;
            }
            let sub = op == BinOp::FSub;
            let t = f.value_type(v);
            // The left operand first, as LLVM does.
            let (p, q, negate_p, negate_c, c, negations, mul) =
                if let Some((p, q, neg, negations, mul)) = product(f, l, &uses) {
                    (p, q, neg, sub, r, negations, mul)
                } else if let Some((p, q, neg, negations, mul)) = product(f, r, &uses) {
                    (p, q, sub != neg, false, l, negations, mul)
                } else {
                    out.push(v);
                    continue;
                };
            let mut negated = |f: &mut Function, x: Value| {
                let n = f.add_inst(Inst::Unary(UnOp::FNeg, x), Some(t));
                out.push(n);
                n
            };
            let p = if negate_p { negated(f, p) } else { p };
            let c = if negate_c { negated(f, c) } else { c };
            *f.inst_mut(v) = Inst::Fma(FmaOp::MulAdd, p, q, c);
            // The product is read once less (by the first negation, or
            // the sum), the negations no more.
            for &n in &negations {
                uses[n.index()] = 0;
            }
            uses[mul.index()] -= 1;
            touched.extend(negations);
            touched.push(mul);
            out.push(v);
        }
        f.blocks[b].insts = out;
    }
    let gone: HashSet<Value> = touched.iter().copied().filter(|v| uses[v.index()] == 0).collect();
    if touched.is_empty() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{interp, parse, verify};

    const TEXT: &str = "
export fn @kept(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fmul v0, v1
  v4:f64 = fsub v2, v3
  ret v4
}

export fn @negated(f32, f32, f32) -> f32 {
b0:
  v0:f32 = param 0
  v1:f32 = param 1
  v2:f32 = param 2
  v3:f32 = fmul v0, v1
  v4:f32 = fneg v3
  v5:f32 = fsub v4, v2
  ret v5
}

export fn @twice(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fmul v0, v1
  v4:f64 = fadd v3, v2
  v5:f64 = fsub v3, v2
  v6:f64 = fmul v4, v5
  ret v6
}

export fn @apart(f64, f64, f64, i8) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:i8 = param 3
  v4:f64 = fmul v0, v1
  br v3, b1, b2
b1:
  v5:f64 = fadd v4, v2
  ret v5
b2:
  ret v2
}
";

    fn fmas(f: &Function) -> usize {
        f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Fma(..))).count()
    }

    /// A product used once by a sum of its block is contracted, its sign
    /// and that of the addend taken in; not one used twice (but with
    /// `aggressive`), nor one of another block. The interpreter computes `fmuladd` in two operations:
    /// the results are those of the code before.
    #[test]
    fn products_used_once_in_their_block() {
        let before = parse::module(TEXT).unwrap();
        let mut m = before.clone();
        let changed: Vec<bool> = m.functions.iter_mut().map(|f| contract(f, false)).collect();
        verify::module(&m).unwrap();
        assert_eq!(changed, [true, true, false, false]);
        assert_eq!(m.functions.iter().map(fmas).collect::<Vec<_>>(), [1, 1, 0, 0]);
        // `-(a * b) - c`: no product nor negation of it left.
        assert_eq!(m.functions[1].blocks[0].insts.len(), 6, "{m}");
        // On RISC-V and POWER, a product used twice is fused with both.
        let mut m = before.clone();
        let changed: Vec<bool> = m.functions.iter_mut().map(|f| contract(f, true)).collect();
        verify::module(&m).unwrap();
        assert_eq!(changed, [true, true, true, false]);
        assert_eq!(m.functions.iter().map(fmas).collect::<Vec<_>>(), [1, 1, 2, 0]);
        assert_eq!(m.functions[2].blocks[0].insts.len(), 7, "{m}");
        let f64s = |x: f64| x.to_bits();
        for (name, args) in [
            ("kept", vec![f64s(1.5), f64s(-2.25), f64s(0.75)]),
            ("negated", vec![(2.5f32).to_bits() as u64, (3.0f32).to_bits() as u64, (-1.0f32).to_bits() as u64]),
        ] {
            let want = interp::run(&before, name, &args, 1000).unwrap().code;
            assert_eq!(interp::run(&m, name, &args, 1000).unwrap().code, want, "{name}");
        }
    }

    /// Of a module, the functions under `fast` that reach none outside.
    #[test]
    fn only_functions_that_reach_none_apart() {
        let text = "
fn @off(f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = fmul v0, v0
  ret v1
}

export fn @calls_off(f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = call @off(v0)
  ret v1
}

export fn @alone(f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = call @sin(v0)
  ret v1
}
";
        let m = parse::module(text).unwrap();
        let unit = [("off".to_string(), false), ("calls_off".to_string(), true), ("alone".to_string(), true)];
        assert_eq!(fast_functions(&m, &unit), [("alone".to_string(), true), ("calls_off".to_string(), false)]);
    }
}
