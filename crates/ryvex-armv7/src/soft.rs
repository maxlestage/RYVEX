//! Floats without VFP ([`ryvex_codegen::arm::Profile::vfp`] false: ARMv4T,
//! ARMv5, `-mfloat-abi=soft`), as clang computes them there: the function
//! is rewritten before its instructions are selected, each `f32` an `i32`
//! of its bits and each `f64` an `i64`, each operation on floats a call of
//! the run-time ABI of ARM (`__aeabi_dadd`, `__aeabi_fcmplt`,
//! `__aeabi_i2d`, `__aeabi_d2lz`...), which libgcc and compiler-rt have
//! and [`crate::aeabi`] writes in the IR; the square root calls `sqrt` (or
//! `sqrtf`) of the C library, as clang does. The convention of soft float
//! passes floats as the integers of their bits ([`crate::lower`]), so the
//! function keeps it with its callers and its callees: its parameters and
//! its results are those integers.
//!
//! A negation flips the sign bit; a bitcast between a float and the integer
//! of its size is a copy. The roundings to an integer were made of
//! additions and comparisons before ([`ryvex_codegen::rounding`]).
//!
//! The divisions of integers of 32 bits or fewer, which ARMv7 computes in
//! `f64`, call the functions [`UDIV32`] and [`SDIV32`] the backend adds to
//! the module ([`div32_functions`]): bit by bit, 32 steps.

use ryvex_codegen::{Error, Result};
use ryvex_ir::{BinOp, CastOp, FCond, Function, ICond, Inst as I, InstData, Type, UnOp, Value, Wrap};

/// `(a: i32, b: i32, rem: i32) -> i32`: the quotient of `a` by `b`, or the
/// remainder when `rem` is not 0, unsigned; `b` is not 0 (the caller traps
/// first).
pub const UDIV32: &str = "__ryvex_armv7_udiv32";

/// The same, signed (`MIN / -1` trapped by the caller); calls [`UDIV32`].
pub const SDIV32: &str = "__ryvex_armv7_sdiv32";

/// The integer type of the bits of a float type; other types as they are.
fn bits(t: Type) -> Type {
    match t {
        Type::F32 => Type::I32,
        Type::F64 => Type::I64,
        t => t,
    }
}

/// The function of the run-time ABI of ARM for an operation on two floats.
fn arith(op: BinOp, double: bool) -> &'static str {
    match (op, double) {
        (BinOp::FAdd, true) => "__aeabi_dadd",
        (BinOp::FSub, true) => "__aeabi_dsub",
        (BinOp::FMul, true) => "__aeabi_dmul",
        (BinOp::FDiv, true) => "__aeabi_ddiv",
        (BinOp::FAdd, false) => "__aeabi_fadd",
        (BinOp::FSub, false) => "__aeabi_fsub",
        (BinOp::FMul, false) => "__aeabi_fmul",
        (BinOp::FDiv, false) => "__aeabi_fdiv",
        _ => unreachable!("an operation on floats"),
    }
}

/// The comparison of the run-time ABI that gives 1 when `c` holds (or, for
/// `une`, when it does not), and whether its result is the negation.
fn comparison(c: FCond, double: bool) -> (&'static str, bool) {
    let (d, f, negated) = match c {
        FCond::Eq => ("__aeabi_dcmpeq", "__aeabi_fcmpeq", false),
        FCond::Ne => ("__aeabi_dcmpeq", "__aeabi_fcmpeq", true),
        FCond::Lt => ("__aeabi_dcmplt", "__aeabi_fcmplt", false),
        FCond::Le => ("__aeabi_dcmple", "__aeabi_fcmple", false),
        FCond::Gt => ("__aeabi_dcmpgt", "__aeabi_fcmpgt", false),
        FCond::Ge => ("__aeabi_dcmpge", "__aeabi_fcmpge", false),
    };
    (if double { d } else { f }, negated)
}

/// The function of the C library for an operation on one float, should one
/// be left: the square root, and the roundings to an integer
/// ([`ryvex_codegen::rounding`] expands them before).
fn libm(op: UnOp, double: bool) -> &'static str {
    let (d, f) = match op {
        UnOp::FSqrt => ("sqrt", "sqrtf"),
        UnOp::FFloor => ("floor", "floorf"),
        UnOp::FCeil => ("ceil", "ceilf"),
        UnOp::FTrunc => ("trunc", "truncf"),
        UnOp::FRound => ("round", "roundf"),
        // In the default rounding mode, `rint` rounds to the nearest, ties
        // to even, as `fnearest` does.
        _ => ("rint", "rintf"),
    };
    if double { d } else { f }
}

/// Whether a function has floats: what [`soften`] rewrites.
pub fn has_floats(f: &Function) -> bool {
    f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_float())
        || f.insts.iter().any(|d| d.ty.is_some_and(Type::is_float) || matches!(d.inst, I::Fcmp(..)))
}

/// The function with its floats as integers and their operations as calls
/// (see the module); the function itself when it has no float.
pub fn soften(f: &Function) -> Result<std::borrow::Cow<'_, Function>> {
    if !has_floats(f) {
        return Ok(std::borrow::Cow::Borrowed(f));
    }
    let mut g = f.clone();
    for t in g.params.iter_mut().chain(&mut g.ret).chain(&mut g.extra_rets) {
        *t = bits(*t);
    }
    let push = |g: &mut Function, inst: I, ty: Type| -> Value { g.add_inst(inst, Some(ty)) };
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            let InstData { inst, ty, .. } = g.insts[v.index()].clone();
            let ty = ty.map(bits);
            let new = match inst {
                I::Fconst(x) => match ty {
                    Some(Type::I32) => I::Iconst(u64::from((x as f32).to_bits())),
                    _ => I::Iconst(x.to_bits()),
                },
                I::Bin(op, a, b, _) if op.is_float() => {
                    I::Call(arith(op, f.value_type(v) == Type::F64).into(), vec![a, b], false)
                }
                I::Unary(UnOp::FNeg, a) => {
                    let t = ty.expect("typed");
                    let sign = push(&mut g, I::Iconst(1 << (t.bits() - 1)), t);
                    out.push(sign);
                    I::Bin(BinOp::Xor, a, sign, Wrap::NONE)
                }
                I::Unary(op, a) if op.is_float() => {
                    I::Call(libm(op, f.value_type(v) == Type::F64).into(), vec![a], false)
                }
                I::Fcmp(c, a, b) => {
                    let (name, negated) = comparison(c, f.value_type(a) == Type::F64);
                    let call = push(&mut g, I::Call(name.into(), vec![a, b], false), Type::I32);
                    let zero = push(&mut g, I::Iconst(0), Type::I32);
                    out.extend([call, zero]);
                    I::Icmp(if negated { ICond::Eq } else { ICond::Ne }, call, zero)
                }
                I::Cast(op, a) => {
                    let (from, to) = (f.value_type(a), f.value_type(v));
                    match cast(&mut g, &mut out, op, from, to, a)? {
                        Some(inst) => inst,
                        None => inst,
                    }
                }
                // Floats among the operands of the others are passed on as
                // their bits: stores, calls, returns, phis, selects.
                inst => inst,
            };
            let InstData { tag, align, hint, site, .. } = g.insts[v.index()];
            g.insts[v.index()] = InstData { inst: new, ty, tag, align, hint, site };
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    // The instructions no block holds keep their place, as integers too.
    for d in &mut g.insts {
        d.ty = d.ty.map(bits);
    }
    Ok(std::borrow::Cow::Owned(g))
}

/// A conversion from `from` to `to` (one of them a float) as the call of
/// the run-time ABI, the integers of fewer than 32 bits extended before or
/// truncated after; `None` when it has no float.
fn cast(g: &mut Function, out: &mut Vec<Value>, op: CastOp, from: Type, to: Type, a: Value) -> Result<Option<I>> {
    let call = |name: &str| I::Call(name.into(), vec![a], false);
    let narrow = |t: Type| matches!(t, Type::I8 | Type::I16);
    Ok(Some(match op {
        // A pointer has half the bits of an `f64`: with it, a bitcast between
        // it and the `i64` of the float, whose upper half is then 0.
        CastOp::Bitcast if from == Type::Ptr && to == Type::F64 || from == Type::F64 && to == Type::Ptr => {
            I::Cast(CastOp::Bitcast, a)
        }
        CastOp::Bitcast if from.is_float() || to.is_float() => I::Copy(a),
        CastOp::FExt => call("__aeabi_f2d"),
        CastOp::FTrunc => call("__aeabi_d2f"),
        CastOp::SIToF | CastOp::UIToF => {
            let signed = op == CastOp::SIToF && from != Type::Ptr;
            let double = to == Type::F64;
            let x = if narrow(from) {
                let ext = if signed { CastOp::Sext } else { CastOp::Zext };
                let x = g.add_inst(I::Cast(ext, a), Some(Type::I32));
                out.push(x);
                x
            } else {
                a
            };
            let name = match (from == Type::I64, signed, double) {
                (false, true, true) => "__aeabi_i2d",
                (false, false, true) => "__aeabi_ui2d",
                (false, true, false) => "__aeabi_i2f",
                (false, false, false) => "__aeabi_ui2f",
                (true, true, true) => "__aeabi_l2d",
                (true, false, true) => "__aeabi_ul2d",
                (true, true, false) => "__aeabi_l2f",
                (true, false, false) => "__aeabi_ul2f",
            };
            I::Call(name.into(), vec![x], false)
        }
        CastOp::FToSI | CastOp::FToUI => {
            let double = from == Type::F64;
            // A narrow integer from the signed conversion, whose range
            // holds it, clamped to its own (as `ssat` and `usat` do on
            // ARMv7); an address from the unsigned one of 32 bits.
            let signed = op == CastOp::FToSI && to != Type::Ptr || narrow(to);
            let name = match (to == Type::I64, signed, double) {
                (false, true, true) => "__aeabi_d2iz",
                (false, false, true) => "__aeabi_d2uiz",
                (false, true, false) => "__aeabi_f2iz",
                (false, false, false) => "__aeabi_f2uiz",
                (true, true, true) => "__aeabi_d2lz",
                (true, false, true) => "__aeabi_d2ulz",
                (true, true, false) => "__aeabi_f2lz",
                (true, false, false) => "__aeabi_f2ulz",
            };
            if narrow(to) {
                let x = g.add_inst(call(name), Some(Type::I32));
                out.push(x);
                let bits = to.bits();
                let (lo, hi) = match op {
                    CastOp::FToSI => (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1),
                    _ => (0, (1i64 << bits) - 1),
                };
                let mut push = |inst: I, ty: Type| {
                    let v = g.add_inst(inst, Some(ty));
                    out.push(v);
                    v
                };
                let lo = push(I::Iconst(lo as u64 & 0xffff_ffff), Type::I32);
                let hi = push(I::Iconst(hi as u64), Type::I32);
                let below = push(I::Icmp(ICond::Slt, x, lo), Type::I8);
                let x = push(I::Select(below, lo, x), Type::I32);
                let above = push(I::Icmp(ICond::Sgt, x, hi), Type::I8);
                let x = push(I::Select(above, hi, x), Type::I32);
                I::Cast(CastOp::Trunc, x)
            } else {
                call(name)
            }
        }
        CastOp::Zext | CastOp::Sext | CastOp::Trunc if !from.is_float() && !to.is_float() => return Ok(None),
        CastOp::Bitcast => return Ok(None),
        _ => return Err(Error(format!("the conversion {op} from {from} to {to} without VFP"))),
    }))
}

/// The functions [`UDIV32`] and [`SDIV32`].
pub fn div32_functions() -> Vec<Function> {
    let text =
        format!("{UNSIGNED}\n{SIGNED}").replace("@UDIV", &format!("@{UDIV32}")).replace("@SDIV", &format!("@{SDIV32}"));
    ryvex_ir::parse::module(&text).expect("the divisions of 32 bits parse").functions
}

/// Restoring division: the dividend shifted out of `n` from the top, the
/// bits of the quotient shifted in from the bottom; the remainder `r`
/// takes each bit of the dividend, and gives `b` back when it holds it
/// (its bit 31, shifted out, counts: `b` may be above 2^31).
const UNSIGNED: &str = "fn @UDIV(i32, i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i32 = iconst 0
  v4:i32 = iconst 32
  v5:i32 = iconst 1
  v6:i32 = iconst 31
  jump b1
b1:
  v7:i32 = phi [b0: v0], [b1: v20]
  v8:i32 = phi [b0: v3], [b1: v17]
  v9:i32 = phi [b0: v4], [b1: v21]
  v10:i32 = lshr v8, v6
  v11:i32 = shl v8, v5
  v12:i32 = lshr v7, v6
  v13:i32 = or v11, v12
  v14:i8 = icmp uge v13, v1
  v15:i8 = trunc v10
  v16:i8 = or v14, v15
  v22:i32 = sub v13, v1
  v17:i32 = select v16, v22, v13
  v18:i32 = zext v16
  v19:i32 = shl v7, v5
  v20:i32 = or v19, v18
  v21:i32 = sub v9, v5
  v23:i8 = icmp ne v21, v3
  br v23, b1, b2
b2:
  v24:i8 = icmp ne v2, v3
  v25:i32 = select v24, v17, v20
  ret v25
}";

/// The magnitudes divided, the sign put back: that of the dividend for the
/// remainder, of the two for the quotient.
const SIGNED: &str = "fn @SDIV(i32, i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i32 = iconst 0
  v4:i8 = icmp slt v0, v3
  v5:i8 = icmp slt v1, v3
  v6:i32 = neg v0
  v7:i32 = neg v1
  v8:i32 = select v4, v6, v0
  v9:i32 = select v5, v7, v1
  v10:i32 = call @UDIV(v8, v9, v2)
  v11:i8 = icmp ne v2, v3
  v12:i8 = xor v4, v5
  v13:i8 = select v11, v4, v12
  v14:i32 = neg v10
  v15:i32 = select v13, v14, v10
  ret v15
}";

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;

    #[test]
    fn divisions_of_32_bits() {
        let m = ryvex_ir::Module { functions: div32_functions(), ..Default::default() };
        ryvex_ir::verify::module(&m).unwrap();
        let run = |name: &str, a: u32, b: u32, rem: u32| -> u32 {
            interp::run(&m, name, &[a as u64, b as u64, rem as u64], 100_000).unwrap().code as u32
        };
        let values =
            [0u32, 1, 2, 3, 7, 10, 255, 0x7fff_ffff, 0x8000_0000, 0x8000_0001, 0xffff_fffe, 0xffff_ffff, 12345];
        for &a in &values {
            for &b in values.iter().filter(|&&b| b != 0) {
                assert_eq!(run(UDIV32, a, b, 0), a / b, "{a} / {b}");
                assert_eq!(run(UDIV32, a, b, 1), a % b, "{a} % {b}");
                let (sa, sb) = (a as i32, b as i32);
                if sa == i32::MIN && sb == -1 {
                    continue;
                }
                assert_eq!(run(SDIV32, a, b, 0) as i32, sa / sb, "{sa} / {sb}");
                assert_eq!(run(SDIV32, a, b, 1) as i32, sa % sb, "{sa} % {sb}");
            }
        }
    }

    #[test]
    fn floats_become_calls() {
        let f = ryvex_ir::parse::function(
            "fn @f(f64, f32, i32) -> f64 {
b0:
  v0:f64 = param 0
  v1:f32 = param 1
  v2:i32 = param 2
  v3:f64 = fpext v1
  v4:f64 = fadd v0, v3
  v5:f64 = sitofp v2
  v6:f64 = fmul v4, v5
  v7:i8 = fcmp olt v6, v0
  v8:f64 = fconst 1.5
  v9:f64 = fneg v8
  v10:f64 = select v7, v9, v6
  ret v10
}",
        )
        .unwrap();
        let g = soften(&f).unwrap();
        ryvex_ir::verify::function(&g).unwrap();
        assert!(!has_floats(&g));
        let calls: Vec<&str> = g
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter_map(|&v| match g.inst(v) {
                I::Call(name, ..) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(calls, ["__aeabi_f2d", "__aeabi_dadd", "__aeabi_i2d", "__aeabi_dmul", "__aeabi_dcmplt"]);
        assert_eq!((g.params.clone(), g.ret), (vec![Type::I64, Type::I32, Type::I32], Some(Type::I64)));
    }
}
