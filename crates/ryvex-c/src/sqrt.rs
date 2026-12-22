//! The square roots of the C library computed in place, as clang computes
//! them from -O1 on where the processor has the instruction ([`in_place`]):
//! a call to `sqrt` or `sqrtf` (or to `__builtin_sqrt`, `__builtin_sqrtf`)
//! becomes the instruction of the processor (`sqrtsd` on x86-64 and i686,
//! `fsqrt` on AArch64, `fsqrt.d` on RISC-V, `vsqrt.f64` on ARMv7...).
//!
//! With `errno` set by the functions of mathematics (`-fmath-errno`, the
//! default on Linux and Windows, as with clang), `sqrt` of a negative
//! number sets it to `EDOM`: the call stays for the operands below zero
//! and the NaNs, after a comparison, and the instruction gives the result
//! of the others; where the operand cannot be below zero (a square, a sum
//! of squares, an absolute value...), the instruction alone, as LLVM does
//! (`cannotBeOrderedLessThanZero`). Without (`-fno-math-errno`,
//! `-ffast-math`, the default on Android, macOS and FreeBSD), the
//! instruction alone.
//!
//! It runs on the optimized module, where the operands are values and not
//! loads of variables; the functions where a call became an instruction
//! are optimized again, without the call that the optimizer had to take
//! for a write to memory.

use ryvex_codegen::Arch;
use ryvex_ir::{BinOp, CastOp, FCond, Function, Inst, Module, Term, Type, UnOp, Value};

/// Whether the square roots of an architecture are computed in place:
/// where its processor has the instruction, as clang 21 does, not on
/// WebAssembly (whose C library is not that of a system) nor on 32-bit
/// ARM without VFP ([`ryvex_codegen::arm`]), whose floats the functions of
/// the run-time ABI compute.
pub fn in_place(arch: Arch) -> bool {
    match arch {
        Arch::Wasm32 => false,
        Arch::Armv7 => ryvex_codegen::arm::current().vfp,
        _ => true,
    }
}

/// The calls to the square roots of the C library in the module, when it
/// does not define them itself: those whose operand cannot be below zero
/// (all without `errno`) become the instruction, and `reoptimize` is given
/// each function where one did; with `errno`, the others then become the
/// instruction and the call for the operands below zero.
pub fn expand(m: &mut Module, errno: bool, reoptimize: impl Fn(&mut Function)) {
    let defined = |name: &str| m.function(name).is_some_and(|f| !f.blocks.is_empty());
    let names: Vec<&str> = ["sqrt", "sqrtf"].into_iter().filter(|n| !defined(n)).collect();
    if names.is_empty() {
        return;
    }
    // Where the rounding mode and the exceptions are read, they stay the
    // calls the program makes.
    for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty() && !f.strict_float) {
        let mut changed = false;
        for v in calls(f, &names) {
            let Inst::Call(_, ref args, _) = *f.inst(v) else { unreachable!() };
            let x = args[0];
            if !errno || never_below_zero(f, x, 8) {
                *f.inst_mut(v) = Inst::Unary(UnOp::FSqrt, x);
                changed = true;
            }
        }
        if changed {
            reoptimize(f);
        }
        if errno {
            // The calls left, each of a block of its own once split.
            let mut slow = vec![];
            while let Some(v) = calls(f, &names).into_iter().find(|v| !slow.contains(v)) {
                split(f, v);
                slow.push(v);
            }
        }
    }
}

/// The calls of `f` to one of `names`, of a float to a float of its type.
fn calls(f: &Function, names: &[&str]) -> Vec<Value> {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .copied()
        .filter(|&v| match f.inst(v) {
            Inst::Call(name, args, false) if names.contains(&name.as_str()) && args.len() == 1 => {
                let t = if name == "sqrt" { Type::F64 } else { Type::F32 };
                f.ty(v) == Some(t) && f.ty(args[0]) == Some(t)
            }
            _ => false,
        })
        .collect()
}

/// `r = call sqrt(x)` in block `b` becomes
///
/// ```text
/// b:    ...; s = fsqrt x; c = fcmp oge x, 0; br c, join, slow
/// slow: r = call sqrt(x); jump join
/// join: r' = phi [b: s], [slow: r]; the rest of b
/// ```
///
/// and every use of `r` reads `r'`.
fn split(f: &mut Function, v: Value) {
    let b = f.block_ids().find(|&b| f.block(b).insts.contains(&v)).expect("a call of a block");
    let Inst::Call(_, ref args, _) = *f.inst(v) else { unreachable!() };
    let x = args[0];
    let t = f.value_type(v);
    let r = f.add_inst(Inst::Phi(vec![]), Some(t));
    f.replace_uses(v, r);
    let at = f.block(b).insts.iter().position(|&y| y == v).expect("in the block");
    let rest = f.block_mut(b).insts.split_off(at + 1);
    f.block_mut(b).insts.pop();
    let s = f.add_inst(Inst::Unary(UnOp::FSqrt, x), Some(t));
    let zero = f.add_inst(Inst::Fconst(0.0), Some(t));
    let c = f.add_inst(Inst::Fcmp(FCond::Ge, x, zero), Some(Type::I8));
    let (slow, join) = (f.add_block(), f.add_block());
    *f.inst_mut(r) = Inst::Phi(vec![(b, s), (slow, v)]);
    let term = std::mem::replace(&mut f.block_mut(b).term, Term::Br(c, join, slow));
    f.block_mut(b).insts.extend([s, zero, c]);
    f.block_mut(slow).insts.push(v);
    f.block_mut(slow).term = Term::Jump(join);
    // The successors of `b` are those of `join` now.
    for succ in term.successors() {
        let phis: Vec<Value> = f.block(succ).insts.clone();
        for p in phis {
            if let Inst::Phi(incoming) = f.inst_mut(p) {
                for (from, _) in incoming.iter_mut().filter(|(from, _)| *from == b) {
                    *from = join;
                }
            }
        }
    }
    let join_data = f.block_mut(join);
    join_data.insts.push(r);
    join_data.insts.extend(rest);
    join_data.term = term;
}

/// Whether `x` is never below zero: zero or above, or a NaN (`-0.0` is
/// not below zero, and the square root of a NaN sets no `errno`), as far
/// as `depth` instructions show it.
fn never_below_zero(f: &Function, x: Value, depth: u32) -> bool {
    if depth == 0 {
        return false;
    }
    let above = |y: Value| never_below_zero(f, y, depth - 1);
    match *f.inst(x) {
        Inst::Fconst(c) => c >= 0.0 || c.is_nan(),
        // A square, a product or a sum of such values; not a quotient,
        // as `1.0 / -0.0` is minus infinity.
        Inst::Bin(BinOp::FMul, a, b, _) if a == b => true,
        Inst::Bin(BinOp::FMul | BinOp::FAdd, a, b, _) => above(a) && above(b),
        // `a * b + c`, fused or not: a square or a product of such values,
        // plus such a value (`dx * dx + dy * dy` contracted).
        Inst::Fma(_, a, b, c) => (a == b || above(a) && above(b)) && above(c),
        Inst::Unary(UnOp::FSqrt, _) => true,
        Inst::Cast(CastOp::UIToF, _) => true,
        Inst::Cast(CastOp::FExt | CastOp::FTrunc, a) | Inst::Copy(a) => above(a),
        Inst::Select(_, a, b) => above(a) && above(b),
        Inst::Call(ref name, _, false) if matches!(name.as_str(), "sqrt" | "sqrtf" | "fabs" | "fabsf") => true,
        // An absolute value: the sign bit cleared.
        Inst::Cast(CastOp::Bitcast, i) => match *f.inst(i) {
            Inst::Bin(BinOp::And, a, m, _) | Inst::Bin(BinOp::And, m, a, _) if f.ty(a) == f.ty(i) => {
                let bits = f.ty(i).map_or(0, |t| t.bits());
                matches!(*f.inst(m), Inst::Iconst(k) if bits > 0 && k >> (bits - 1) & 1 == 0)
            }
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    fn module(text: &str) -> Module {
        parse::module(text).unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn insts(f: &Function) -> Vec<String> {
        f.blocks.iter().flat_map(|b| &b.insts).map(|&v| format!("{:?}", f.inst(v))).collect()
    }

    /// A sum of squares: the instruction alone, with `errno` too, and the
    /// function optimized again; an operand that may be below zero: the
    /// call after a comparison, or the instruction alone without `errno`.
    #[test]
    fn square_roots_in_place() {
        let text = "export fn @hyp(f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = fmul v0, v0
  v3:f64 = fmul v1, v1
  v4:f64 = fadd v2, v3
  v5:f64 = call @sqrt(v4)
  ret v5
}

export fn @root(f32) -> f32 {
b0:
  v0:f32 = param 0
  v1:f32 = call @sqrtf(v0)
  v2:f32 = fadd v1, v1
  ret v2
}
";
        let mut m = module(text);
        let again = std::cell::RefCell::new(vec![]);
        expand(&mut m, true, |f| again.borrow_mut().push(f.name.clone()));
        assert_eq!(*again.borrow(), ["hyp"]);
        ryvex_ir::verify::module(&m).unwrap();
        let hyp = &m.functions[0];
        assert!(insts(hyp).iter().any(|i| i.contains("FSqrt")));
        assert!(!insts(hyp).iter().any(|i| i.contains("Call")));
        let root = &m.functions[1];
        assert_eq!(root.blocks.len(), 3);
        assert!(matches!(root.blocks[0].term, Term::Br(..)));
        assert!(insts(root).iter().any(|i| i.contains("Fcmp(Ge")));
        assert!(insts(root).iter().any(|i| i.contains("Call(\"sqrtf\"")));
        // The result is read through the phi of the block that joins.
        assert!(matches!(root.blocks[2].term, Term::Ret(Some(_))));
        // The same sum contracted (`-ffp-contract=on`): known as well.
        let mut m =
            module(&text.replace("v3:f64 = fmul v1, v1\n  v4:f64 = fadd v2, v3", "v4:f64 = fmuladd v1, v1, v2"));
        expand(&mut m, true, |_| {});
        assert!(!insts(&m.functions[0]).iter().any(|i| i.contains("Call")));
        let mut m = module(text);
        expand(&mut m, false, |_| {});
        assert!(m.functions.iter().all(|f| f.blocks.len() == 1 && !insts(f).iter().any(|i| i.contains("Call"))));
        // A module that defines `sqrt`: its calls stay.
        let mut m = module(&format!("{text}\nexport fn @sqrt(f64) -> f64 {{\nb0:\n  v0:f64 = param 0\n  ret v0\n}}\n"));
        expand(&mut m, false, |_| {});
        assert!(insts(&m.functions[0]).iter().any(|i| i.contains("Call(\"sqrt\"")));
        assert!(!insts(&m.functions[1]).iter().any(|i| i.contains("Call")));
    }

    /// Where the processor has the instruction, as clang 21: not on
    /// WebAssembly, nor on 32-bit ARM without VFP.
    #[test]
    fn the_architectures_that_compute_them_in_place() {
        use ryvex_codegen::arm::{Level, Profile};
        for arch in [Arch::X86_64, Arch::I686, Arch::Aarch64, Arch::Riscv64, Arch::Riscv32, Arch::S390x, Arch::Armv7] {
            assert!(in_place(arch), "{arch:?}");
        }
        assert!(!in_place(Arch::Wasm32));
        let soft = Profile { level: Level::V5te, vfp: false, hard_float: false };
        assert!(!ryvex_codegen::arm::with(soft, || in_place(Arch::Armv7)));
    }
}
