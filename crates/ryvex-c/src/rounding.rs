//! The roundings, the signs, the smaller and the greater of the C library
//! computed in place, as clang computes them (`llvm.floor`,
//! `llvm.copysign`, `llvm.minnum`...): a call to `floor`, `ceil`, `trunc`,
//! `round`, `roundeven`, `rint` or `nearbyint` (or their `f` for `float`,
//! or `__builtin_floor`...) becomes the rounding of the IR (`ffloor`,
//! `fceil`, `ftrunc`, `fround`, `fnearest`, and `frint` for `rint` and
//! `nearbyint`, in the rounding mode of the processor, which `fesetround`
//! changes: see [`ryvex_ir::UnOp`]), which each backend computes with its
//! instruction (`roundsd` with SSE4.1, `frintm`...) or an exact sequence;
//! `fabs` and `copysign` (and `fabsf`, `copysignf`) become operations on
//! the bits of the numbers, `andps` and `orps` on x86-64; `fmin` and `fmax`
//! (`fminf`, `fmaxf`) a comparison and choices, the other number where one
//! is a NaN (`minsd` and a test of NaN on x86-64); `fma` (`fmaf`) the fused
//! multiplication-addition of the IR, rounded once, an instruction where
//! the target has one (`vfmadd231sd` with FMA, `fmadd`...), a call to `fma`
//! elsewhere ([`ryvex_codegen::fma`]).
//!
//! None of these functions sets `errno`, so the result is the one of the
//! call whatever the options say of it. It runs before the optimizer,
//! which then sees operations without effects in place of calls, which it
//! had to keep in their order with the accesses to memory.

use ryvex_ir::{BinOp, CastOp, FCond, FmaOp, Function, Inst, Module, Type, UnOp, Value, Wrap};

/// What a function of the C library becomes.
#[derive(Clone, Copy)]
enum Op {
    Round(UnOp),
    Fabs,
    Copysign,
    /// `fmax` when true, else `fmin`.
    MinMax(bool),
    Fma,
}

/// The function of that name, and the type of its operands and result.
fn op(name: &str) -> Option<(Op, Type)> {
    let (base, t) = match name.strip_suffix('f') {
        Some(b) => (b, Type::F32),
        None => (name, Type::F64),
    };
    let op = match base {
        "floor" => Op::Round(UnOp::FFloor),
        "ceil" => Op::Round(UnOp::FCeil),
        "trunc" => Op::Round(UnOp::FTrunc),
        "round" => Op::Round(UnOp::FRound),
        "roundeven" => Op::Round(UnOp::FNearest),
        "rint" | "nearbyint" => Op::Round(UnOp::FRint),
        "fabs" => Op::Fabs,
        "copysign" => Op::Copysign,
        "fmin" => Op::MinMax(false),
        "fmax" => Op::MinMax(true),
        "fma" => Op::Fma,
        _ => return None,
    };
    Some((op, t))
}

/// The calls of the module to those functions, when it does not define
/// them itself and they have the types of `<math.h>`, become the operations.
pub fn expand(m: &mut Module) {
    let defined: Vec<String> = m.functions.iter().filter(|f| !f.blocks.is_empty()).map(|f| f.name.clone()).collect();
    // Where the rounding mode and the exceptions are read, they stay the
    // calls the program makes.
    for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty() && !f.strict_float) {
        for b in 0..f.blocks.len() {
            let insts = std::mem::take(&mut f.blocks[b].insts);
            let mut out = Vec::with_capacity(insts.len());
            for v in insts {
                if let Some((op, args)) = call(f, v, &defined) {
                    expand_call(f, v, op, &args, &mut out);
                }
                out.push(v);
            }
            f.blocks[b].insts = out;
        }
    }
}

/// The operation a call is, and its operands, if it is one of those.
fn call(f: &Function, v: Value, defined: &[String]) -> Option<(Op, Vec<Value>)> {
    let Inst::Call(name, args, false) = f.inst(v) else { return None };
    let (op, t) = op(name)?;
    let arity = match op {
        Op::Copysign | Op::MinMax(_) => 2,
        Op::Fma => 3,
        _ => 1,
    };
    let typed = f.ty(v) == Some(t) && args.len() == arity && args.iter().all(|&a| f.ty(a) == Some(t));
    (typed && !defined.contains(name)).then(|| (op, args.clone()))
}

/// Makes `v` the operation, the instructions it needs pushed before it.
fn expand_call(f: &mut Function, v: Value, op: Op, args: &[Value], out: &mut Vec<Value>) {
    let t = f.value_type(v);
    let it = if t == Type::F32 { Type::I32 } else { Type::I64 };
    let sign = 1u64 << (it.bits() - 1);
    let mut push = |f: &mut Function, inst: Inst, ty: Type| {
        let x = f.add_inst(inst, Some(ty));
        out.push(x);
        x
    };
    let mut masked = |f: &mut Function, x: Value, mask: u64| {
        let bits = push(f, Inst::Cast(CastOp::Bitcast, x), it);
        let k = push(f, Inst::Iconst(mask), it);
        push(f, Inst::Bin(BinOp::And, bits, k, Wrap::NONE), it)
    };
    *f.inst_mut(v) = match op {
        Op::Round(u) => Inst::Unary(u, args[0]),
        Op::Fma => Inst::Fma(FmaOp::Fused, args[0], args[1], args[2]),
        Op::Fabs => Inst::Cast(CastOp::Bitcast, masked(f, args[0], !sign & it.mask())),
        Op::Copysign => {
            let magnitude = masked(f, args[0], !sign & it.mask());
            let s = masked(f, args[1], sign);
            let or = f.add_inst(Inst::Bin(BinOp::Or, magnitude, s, Wrap::NONE), Some(it));
            out.push(or);
            Inst::Cast(CastOp::Bitcast, or)
        }
        // `isnan(x) ? y : y < x ? y : x` (`>` for `fmax`), as the importer
        // computes `llvm.minnum`; two zeros give `x`, as the C library may.
        Op::MinMax(max) => {
            let (x, y) = (args[0], args[1]);
            let mut push = |f: &mut Function, inst: Inst, ty: Type| {
                let v = f.add_inst(inst, Some(ty));
                out.push(v);
                v
            };
            let c = push(f, Inst::Fcmp(if max { FCond::Gt } else { FCond::Lt }, y, x), Type::I8);
            let m = push(f, Inst::Select(c, y, x), t);
            let nan = push(f, Inst::Fcmp(FCond::Ne, x, x), Type::I8);
            Inst::Select(nan, y, m)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{interp, parse, verify};

    /// Each function of a module that calls them, on edge values, computes
    /// what Rust's own functions do, without a call left; a module that
    /// defines `floor` keeps its calls.
    #[test]
    fn roundings_and_signs_in_place() {
        let names = [
            "floor",
            "ceil",
            "trunc",
            "round",
            "roundeven",
            "rint",
            "nearbyint",
            "fabs",
            "copysign",
            "fmin",
            "fmax",
            "fma",
        ];
        let values = [
            0.0f64,
            -0.0,
            0.5,
            -0.5,
            1.5,
            -1.5,
            2.5,
            -2.5,
            4503599627370495.5,
            1e300,
            -1e300,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.49999999999999994,
            -7.0,
        ];
        let reference = |name: &str, x: f64, y: f64, float: bool| -> f64 {
            match name {
                "fma" if float => (x as f32).mul_add(y as f32, x as f32) as f64,
                "fma" => x.mul_add(y, x),
                "floor" => x.floor(),
                "ceil" => x.ceil(),
                "trunc" => x.trunc(),
                "round" => x.round(),
                "fabs" => x.abs(),
                "copysign" => x.copysign(y),
                "fmin" if x.is_nan() => y,
                "fmin" => {
                    if y < x {
                        y
                    } else {
                        x
                    }
                }
                "fmax" if x.is_nan() => y,
                "fmax" => {
                    if y > x {
                        y
                    } else {
                        x
                    }
                }
                _ => x.round_ties_even(),
            }
        };
        for float in [false, true] {
            let (t, suffix) = if float { ("f32", "f") } else { ("f64", "") };
            for base in names {
                let name = format!("{base}{suffix}");
                let two = matches!(base, "copysign" | "fmin" | "fmax");
                let three = base == "fma";
                let mut text = "export fn @main() -> i64 {\nb0:\n".to_string();
                let mut n = 0;
                let mut want = vec![];
                let mut acc = None;
                for (i, &x) in values.iter().enumerate() {
                    let y = values[(i + 3) % values.len()];
                    let (x, y) = if float { (x as f32 as f64, y as f32 as f64) } else { (x, y) };
                    let r = reference(base, x, y, float);
                    let r = if float { (r as f32).to_bits() as u64 } else { r.to_bits() };
                    want.push(r);
                    let it = if float { "i32" } else { "i64" };
                    text.push_str(&format!("  v{n}:{t} = fconst {x:?}\n  v{}:{t} = fconst {y:?}\n", n + 1));
                    let args = if three {
                        format!("v{n}, v{}, v{n}", n + 1)
                    } else if two {
                        format!("v{n}, v{}", n + 1)
                    } else {
                        format!("v{n}")
                    };
                    text.push_str(&format!("  v{}:{t} = call @{name}({args})\n", n + 2));
                    text.push_str(&format!("  v{}:{it} = bitcast v{}\n", n + 3, n + 2));
                    let wide = if float {
                        text.push_str(&format!("  v{}:i64 = zext v{}\n", n + 4, n + 3));
                        n + 4
                    } else {
                        text.push_str(&format!("  v{}:i64 = copy v{}\n", n + 4, n + 3));
                        n + 4
                    };
                    // The sum of the bits, each multiplied by its index.
                    text.push_str(&format!("  v{}:i64 = iconst {}\n", n + 5, i + 1));
                    text.push_str(&format!("  v{}:i64 = mul v{wide}, v{}\n", n + 6, n + 5));
                    let sum = match acc {
                        None => n + 6,
                        Some(a) => {
                            text.push_str(&format!("  v{}:i64 = add v{a}, v{}\n", n + 7, n + 6));
                            n + 7
                        }
                    };
                    acc = Some(sum);
                    n += 8;
                }
                text.push_str(&format!("  ret v{}\n}}\n", acc.unwrap()));
                let expected =
                    want.iter().enumerate().fold(0u64, |s, (i, &r)| s.wrapping_add(r.wrapping_mul(i as u64 + 1)));
                let mut m = parse::module(&text).unwrap_or_else(|e| panic!("{e:?}\n{text}"));
                expand(&mut m);
                verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{text}"));
                let main = m.function("main").unwrap();
                let calls =
                    main.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(main.inst(v), Inst::Call(..)));
                assert_eq!(calls.count(), 0, "{name}");
                let out = interp::run(&m, "main", &[], 1_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(out.code as u64, expected, "{name}");
            }
        }
        // A module that defines `floor`: its calls stay.
        let text = "fn @floor(f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  ret v0\n}\n\nexport fn @main() -> f64 {\nb0:\n  v0:f64 = fconst 1.5\n  v1:f64 = call @floor(v0)\n  ret v1\n}\n";
        let mut m = parse::module(text).unwrap();
        expand(&mut m);
        let main = m.function("main").unwrap();
        assert!(main.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(main.inst(v), Inst::Call(..))));
    }
}
