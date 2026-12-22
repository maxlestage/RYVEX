//! What the instruction sets of 32 bits cannot do on a 64-bit integer kept
//! in a pair of registers, written in the IR: the backends of i686 and
//! RISC-V 32 add these functions to a module that needs them, under names of
//! their own, local to it, and call them.
//!
//! - Division: `(a: i64, b: i64, rem: i32) -> i64` gives the quotient, or
//!   the remainder when `rem` is not 0, unsigned or signed. Both trap on a
//!   division by zero, the signed one also on `MIN / -1`, as the IR wants.
//!   When both operands hold in 32 bits, one division of 32 bits does it;
//!   when the divisor holds in 16 bits, four do it, on the dividend taken 16
//!   bits at a time (the remainder of each step and the next 16 bits hold in
//!   32); otherwise the quotient is found bit by bit (restoring division, 64
//!   steps).
//! - Conversions, for an instruction set that converts floats from and to
//!   integers of 32 bits only (RISC-V 32): `(x: i64, unsigned: i32) -> f64`
//!   and `-> f32`, rounded once, in the rounding mode in force; `(x: f64,
//!   unsigned: i32) -> i64` as Rust's `as`: towards zero, saturating, NaN
//!   giving 0. They are made of conversions of 32 bits, exact products by
//!   2^32 and one rounding. In a module with a function that reads the
//!   environment of floats ([`Function::strict_float`]), they are marked as
//!   it is, and the last one raises the inexact exception for a number with
//!   a fraction only, where the other way of computing it raises it for the
//!   halves of an integer too.

use ryvex_ir::{Function, Module, parse};

/// The names a backend gives the functions of this module.
#[derive(Clone, Copy, Debug)]
pub struct Names {
    pub udivmod: &'static str,
    pub sdivmod: &'static str,
    /// `(i64, i32) -> f64`.
    pub to_f64: &'static str,
    /// `(i64, i32) -> f32`.
    pub to_f32: &'static str,
    /// `(f64, i32) -> i64`.
    pub from_f64: &'static str,
}

/// A function of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Helper {
    UDivMod,
    SDivMod,
    ToF64,
    ToF32,
    FromF64,
}

impl Names {
    pub fn name(&self, h: Helper) -> &'static str {
        match h {
            Helper::UDivMod => self.udivmod,
            Helper::SDivMod => self.sdivmod,
            Helper::ToF64 => self.to_f64,
            Helper::ToF32 => self.to_f32,
            Helper::FromF64 => self.from_f64,
        }
    }

    /// The function `h`, under its name, for a module that reads the
    /// environment of floats if `strict`. The signed division calls the
    /// unsigned one.
    pub fn function(&self, h: Helper, strict: bool) -> Function {
        let text = match h {
            Helper::UDivMod => UNSIGNED,
            Helper::SDivMod => SIGNED,
            Helper::ToF64 => TO_F64,
            Helper::ToF32 => TO_F32,
            Helper::FromF64 if strict => FROM_F64_STRICT,
            Helper::FromF64 => FROM_F64,
        };
        let text =
            text.replace("@UDIVMOD", &format!("@{}", self.udivmod)).replace("@NAME", &format!("@{}", self.name(h)));
        let mut f = parse::function(&text).expect("the functions of 64-bit integers parse");
        f.strict_float = strict && matches!(h, Helper::ToF64 | Helper::ToF32 | Helper::FromF64);
        f
    }

    /// The module with the functions of `needed` its functions call (and
    /// those these call), each added once; `None` when it needs none or has
    /// them all.
    pub fn add_to(&self, module: &Module, needed: &[Helper]) -> Option<Module> {
        let mut wanted: Vec<Helper> = needed.to_vec();
        if wanted.contains(&Helper::SDivMod) && !wanted.contains(&Helper::UDivMod) {
            wanted.push(Helper::UDivMod);
        }
        let missing: Vec<Helper> = wanted.into_iter().filter(|&h| module.function(self.name(h)).is_none()).collect();
        if missing.is_empty() {
            return None;
        }
        let strict = module.functions.iter().any(|f| f.strict_float);
        let mut m = module.clone();
        let mut added = vec![];
        for h in missing {
            if !added.contains(&h) {
                m.functions.push(self.function(h, strict));
                added.push(h);
            }
        }
        Some(m)
    }
}

const UNSIGNED: &str = "fn @NAME(i64, i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i32 = param 2
  v3:i64 = iconst 0
  v4:i32 = iconst 0
  v5:i8 = icmp ne v2, v4
  v6:i8 = icmp eq v1, v3
  br v6, b1, b2
b1:
  trap
b2:
  v7:i64 = iconst 4294967295
  v8:i8 = icmp ule v0, v7
  v9:i8 = icmp ule v1, v7
  v10:i8 = and v8, v9
  br v10, b3, b4
b3:
  v11:i32 = trunc v0
  v12:i32 = trunc v1
  v13:i32 = udiv v11, v12
  v14:i32 = urem v11, v12
  v15:i32 = select v5, v14, v13
  v16:i64 = zext v15
  ret v16
b4:
  v40:i64 = iconst 65535
  v41:i8 = icmp ule v1, v40
  br v41, b7, b8
b7:
  v42:i32 = trunc v1
  v43:i64 = iconst 48
  v44:i64 = lshr v0, v43
  v45:i32 = trunc v44
  v46:i32 = udiv v45, v42
  v47:i32 = urem v45, v42
  v48:i32 = iconst 16
  v49:i64 = iconst 32
  v50:i64 = lshr v0, v49
  v51:i32 = trunc v50
  v52:i32 = iconst 65535
  v53:i32 = and v51, v52
  v54:i32 = shl v47, v48
  v55:i32 = or v54, v53
  v56:i32 = udiv v55, v42
  v57:i32 = urem v55, v42
  v58:i32 = trunc v0
  v59:i32 = lshr v58, v48
  v60:i32 = shl v57, v48
  v61:i32 = or v60, v59
  v62:i32 = udiv v61, v42
  v63:i32 = urem v61, v42
  v64:i32 = and v58, v52
  v65:i32 = shl v63, v48
  v66:i32 = or v65, v64
  v67:i32 = udiv v66, v42
  v68:i32 = urem v66, v42
  v69:i32 = shl v46, v48
  v70:i32 = or v69, v56
  v71:i32 = shl v62, v48
  v72:i32 = or v71, v67
  v73:i64 = zext v70
  v74:i64 = shl v73, v49
  v75:i64 = zext v72
  v76:i64 = or v74, v75
  v77:i64 = zext v68
  v78:i64 = select v5, v77, v76
  ret v78
b8:
  v17:i32 = iconst 64
  v18:i64 = iconst 63
  v19:i64 = iconst 1
  v20:i32 = iconst 1
  jump b5
b5:
  v21:i64 = phi [b8: v0], [b5: v33]
  v22:i64 = phi [b8: v3], [b5: v32]
  v23:i32 = phi [b8: v17], [b5: v34]
  v24:i64 = lshr v22, v18
  v25:i64 = shl v22, v19
  v26:i64 = lshr v21, v18
  v27:i64 = or v25, v26
  v28:i64 = shl v21, v19
  v29:i8 = icmp uge v27, v1
  v30:i8 = trunc v24
  v31:i8 = or v29, v30
  v35:i64 = sub v27, v1
  v32:i64 = select v31, v35, v27
  v36:i64 = zext v31
  v33:i64 = or v28, v36
  v34:i32 = sub v23, v20
  v37:i8 = icmp ne v34, v4
  br v37, b5, b6
b6:
  v38:i64 = select v5, v32, v33
  ret v38
}";

const SIGNED: &str = "fn @NAME(i64, i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i32 = param 2
  v3:i64 = iconst 0
  v4:i64 = iconst 18446744073709551615
  v5:i64 = iconst 9223372036854775808
  v6:i8 = icmp eq v0, v5
  v7:i8 = icmp eq v1, v4
  v8:i8 = and v6, v7
  br v8, b1, b2
b1:
  trap
b2:
  v9:i8 = icmp slt v0, v3
  v10:i8 = icmp slt v1, v3
  v11:i64 = neg v0
  v12:i64 = neg v1
  v13:i64 = select v9, v11, v0
  v14:i64 = select v10, v12, v1
  v15:i64 = call @UDIVMOD(v13, v14, v2)
  v16:i32 = iconst 0
  v17:i8 = icmp ne v2, v16
  v18:i8 = xor v9, v10
  v19:i8 = select v17, v9, v18
  v20:i64 = neg v15
  v21:i64 = select v19, v20, v15
  ret v21
}";

/// The upper half converted as signed or unsigned, times 2^32 (exact), plus
/// the lower half (exact): one rounding, in the addition.
const TO_F64: &str = "fn @NAME(i64, i32) -> f64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = iconst 32
  v3:i64 = lshr v0, v2
  v4:i32 = trunc v3
  v5:i32 = trunc v0
  v6:f64 = uitofp v4
  v7:f64 = sitofp v4
  v8:i32 = iconst 0
  v9:i8 = icmp ne v1, v8
  v10:f64 = select v9, v6, v7
  v11:f64 = fconst 4294967296.0
  v12:f64 = fmul v10, v11
  v13:f64 = uitofp v5
  v14:f64 = fadd v12, v13
  ret v14
}";

/// The magnitude, made exact in an `f64` (above 2^53, its 11 low bits are
/// replaced by one bit that keeps whether they were 0, below the place
/// where an `f32` rounds), then the sign, before the one rounding to `f32`:
/// the modes that round up or down look at it.
const TO_F32: &str = "fn @NAME(i64, i32) -> f32 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = iconst 0
  v3:i8 = icmp slt v0, v2
  v4:i32 = iconst 0
  v5:i8 = icmp eq v1, v4
  v6:i8 = and v3, v5
  v7:i64 = neg v0
  v8:i64 = select v6, v7, v0
  v9:i64 = iconst 9007199254740991
  v10:i8 = icmp ugt v8, v9
  v11:i64 = iconst 2047
  v12:i64 = and v8, v11
  v13:i8 = icmp ne v12, v2
  v14:i64 = zext v13
  v15:i64 = iconst 11
  v16:i64 = shl v14, v15
  v17:i64 = iconst 18446744073709549568
  v18:i64 = and v8, v17
  v19:i64 = or v18, v16
  v20:i64 = select v10, v19, v8
  v21:i64 = iconst 32
  v22:i64 = lshr v20, v21
  v23:i32 = trunc v22
  v24:i32 = trunc v20
  v25:f64 = uitofp v23
  v26:f64 = fconst 4294967296.0
  v27:f64 = fmul v25, v26
  v28:f64 = uitofp v24
  v29:f64 = fadd v27, v28
  v30:f64 = fneg v29
  v31:f64 = select v6, v30, v29
  v32:f32 = fptrunc v31
  ret v32
}";

/// The magnitude in two halves: its upper half `floor(|x| / 2^32)` (exact),
/// its lower half what is left (exact, below 2^32), each converted towards
/// zero; then the sign, and the bounds of the type.
const FROM_F64: &str = "fn @NAME(f64, i32) -> i64 {
b0:
  v0:f64 = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i8 = icmp ne v1, v2
  v4:f64 = fconst 0.0
  v5:i8 = fcmp olt v0, v4
  v6:f64 = fneg v0
  v7:f64 = select v5, v6, v0
  v8:f64 = fconst 2.3283064365386963e-10
  v9:f64 = fmul v7, v8
  v10:i32 = fptoui v9
  v11:f64 = uitofp v10
  v12:f64 = fconst 4294967296.0
  v13:f64 = fmul v11, v12
  v14:f64 = fsub v7, v13
  v15:i32 = fptoui v14
  v16:i64 = zext v10
  v17:i64 = iconst 32
  v18:i64 = shl v16, v17
  v19:i64 = zext v15
  v20:i64 = or v18, v19
  v21:i64 = neg v20
  v22:i64 = select v5, v21, v20
  v23:f64 = fconst 9223372036854775808.0
  v24:i8 = fcmp oge v0, v23
  v25:i64 = iconst 9223372036854775807
  v26:i64 = select v24, v25, v22
  v27:f64 = fneg v23
  v28:i8 = fcmp ole v0, v27
  v29:i64 = iconst 9223372036854775808
  v30:i64 = select v28, v29, v26
  v31:f64 = fconst 18446744073709551616.0
  v32:i8 = fcmp oge v0, v31
  v33:i64 = iconst 18446744073709551615
  v34:i64 = select v32, v33, v22
  v35:f64 = fconst 1.0
  v36:i8 = fcmp olt v0, v35
  v37:i64 = iconst 0
  v38:i64 = select v36, v37, v34
  v39:i64 = select v3, v38, v30
  v40:i8 = fcmp oeq v0, v0
  v41:i64 = select v40, v39, v37
  ret v41
}";

/// The same without an operation that is inexact when the conversion is
/// exact: the bits of the mantissa shifted to their place. What the shift
/// loses is a fraction: 0.5 is then converted, which is inexact (its result,
/// 0, is part of the sum, so that it is computed); not when the number is
/// out of range, an invalid operation and no more, which the caller raises.
const FROM_F64_STRICT: &str = "fn @NAME(f64, i32) -> i64 {
b0:
  v0:f64 = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i8 = icmp ne v1, v2
  v4:i64 = bitcast v0
  v5:i64 = iconst 0
  v6:i8 = icmp slt v4, v5
  v7:i64 = iconst 52
  v8:i64 = lshr v4, v7
  v9:i64 = iconst 2047
  v10:i64 = and v8, v9
  v11:i64 = iconst 4503599627370495
  v12:i64 = and v4, v11
  v13:i64 = iconst 4503599627370496
  v14:i64 = or v12, v13
  v15:i64 = iconst 1075
  v16:i64 = iconst 63
  v17:i64 = sub v10, v15
  v18:i64 = and v17, v16
  v19:i64 = shl v14, v18
  v20:i64 = sub v15, v10
  v21:i64 = and v20, v16
  v22:i64 = lshr v14, v21
  v23:i64 = shl v22, v21
  v24:i8 = icmp ne v23, v14
  v25:i64 = iconst 1023
  v26:i8 = icmp ult v10, v25
  v27:i64 = select v26, v5, v22
  v28:i64 = iconst 1
  v29:i64 = shl v4, v28
  v30:i8 = icmp ne v29, v5
  v31:i8 = select v26, v30, v24
  v32:i8 = icmp uge v10, v15
  v33:i64 = select v32, v19, v27
  v34:i8 = iconst 0
  v35:i8 = select v32, v34, v31
  v36:i64 = neg v33
  v37:i64 = select v6, v36, v33
  v38:i64 = iconst 1086
  v39:i8 = icmp uge v10, v38
  v40:i64 = iconst 9223372036854775807
  v41:i64 = iconst 9223372036854775808
  v42:i64 = select v6, v41, v40
  v43:i64 = select v39, v42, v37
  v44:i64 = iconst 1087
  v45:i8 = icmp uge v10, v44
  v46:i64 = iconst 18446744073709551615
  v47:i64 = select v45, v46, v33
  v48:i64 = select v6, v5, v47
  v49:i64 = select v3, v48, v43
  v50:i64 = iconst 18437736874454810624
  v51:i8 = icmp ugt v29, v50
  v52:i64 = select v51, v5, v49
  v53:i8 = icmp eq v26, v34
  v54:i8 = and v3, v6
  v55:i8 = and v53, v54
  v56:i8 = select v55, v34, v35
  v57:f64 = fconst 0.5
  v58:f64 = fconst 0.0
  v59:f64 = select v56, v57, v58
  v60:i32 = fptoui v59
  v61:i64 = zext v60
  v62:i64 = or v52, v61
  ret v62
}";

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp;

    const NAMES: Names = Names {
        udivmod: "t_udivmod",
        sdivmod: "t_sdivmod",
        to_f64: "t_to_f64",
        to_f32: "t_to_f32",
        from_f64: "t_from_f64",
    };

    fn module() -> Module {
        let all = [Helper::UDivMod, Helper::SDivMod, Helper::ToF64, Helper::ToF32, Helper::FromF64];
        let m = NAMES.add_to(&Module::default(), &all).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        assert!(NAMES.add_to(&m, &all).is_none());
        m
    }

    fn run(m: &Module, name: &str, args: &[u64]) -> u64 {
        interp::run(m, name, args, 1_000_000).unwrap().code as u64
    }

    fn values() -> Vec<i64> {
        let mut v = vec![0, 1, -1, 2, 7, -7, i64::MAX, i64::MIN, i64::MIN + 1, 1 << 53, (1 << 53) + 1, (1 << 53) - 1];
        v.extend([(1 << 24) + 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000, -0x8000_0000]);
        v.extend([0x0020_0000_2000_0801, 0x0020_0000_1000_0000, 0x7fff_ff80_0000_0001, -0x7fff_ff80_0000_0001]);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..1000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            v.push(seed as i64);
            v.push((seed >> (seed % 64)) as i64);
            v.push(-((seed >> (seed % 64)) as i64));
        }
        v
    }

    #[test]
    fn they_divide() {
        let m = module();
        let cases: [(i64, i64); 15] = [
            (7, 2),
            (-7, 2),
            (7, -2),
            (-7, -2),
            (i64::MAX, 3),
            (i64::MIN, 7),
            (1 << 40, (1 << 33) + 5),
            (-1, 1),
            (123_456_789_012_345, -98_765),
            (5, 1 << 50),
            (u64::MAX as i64, 10),
            (-1234567890123456789, 7),
            (0x7654_3210_fedc_ba98, 0xffff),
            (0x1_0000_0000, 0x1_0000),
            (i64::MIN, -1 << 16),
        ];
        for (a, b) in cases {
            for rem in [0u64, 1] {
                let s = run(&m, "t_sdivmod", &[a as u64, b as u64, rem]);
                let want = if rem == 0 { a / b } else { a % b };
                assert_eq!(s as i64, want, "{a} sdivmod {b} ({rem})");
                let u = run(&m, "t_udivmod", &[a as u64, b as u64, rem]);
                let (ua, ub) = (a as u64, b as u64);
                assert_eq!(u, if rem == 0 { ua / ub } else { ua % ub }, "{a} udivmod {b} ({rem})");
            }
        }
        // Divisors of every size.
        let v = values();
        for (i, &a) in v.iter().enumerate().take(600) {
            let b = v[(i * 7 + 3) % v.len()] >> (i % 60);
            if b == 0 || (a == i64::MIN && b == -1) {
                continue;
            }
            let (ua, ub) = (a as u64, b as u64);
            assert_eq!(run(&m, "t_udivmod", &[ua, ub, 0]), ua / ub, "{a} udiv {b}");
            assert_eq!(run(&m, "t_udivmod", &[ua, ub, 1]), ua % ub, "{a} urem {b}");
            assert_eq!(run(&m, "t_sdivmod", &[ua, ub, 0]) as i64, a / b, "{a} sdiv {b}");
            assert_eq!(run(&m, "t_sdivmod", &[ua, ub, 1]) as i64, a % b, "{a} srem {b}");
        }
    }

    /// As Rust's `as`, for many values, near the places where `f32` and
    /// `f64` round.
    #[test]
    fn they_convert_integers_to_floats() {
        let m = module();
        // The interpreter returns the bits of a float.
        for x in values() {
            assert_eq!(run(&m, "t_to_f64", &[x as u64, 0]), (x as f64).to_bits(), "{x} as f64");
            assert_eq!(run(&m, "t_to_f64", &[x as u64, 1]), (x as u64 as f64).to_bits(), "{x} as u64 as f64");
            assert_eq!(run(&m, "t_to_f32", &[x as u64, 0]) as u32, (x as f32).to_bits(), "{x} as f32");
            assert_eq!(run(&m, "t_to_f32", &[x as u64, 1]) as u32, (x as u64 as f32).to_bits(), "{x} as u64 as f32");
        }
    }

    #[test]
    fn they_convert_floats_to_integers() {
        // Those of a module that reads the environment of floats too.
        let mut strict = Module::default();
        strict.functions.push(parse::function("fn @reader() strictfp {\nb0:\n  ret\n}").unwrap());
        let strict = NAMES.add_to(&strict, &[Helper::FromF64, Helper::ToF64, Helper::UDivMod]).unwrap();
        ryvex_ir::verify::module(&strict).unwrap();
        let marked = |m: &Module, name: &str| m.function(name).unwrap().strict_float;
        assert!(marked(&strict, "t_from_f64") && marked(&strict, "t_to_f64") && !marked(&strict, "t_udivmod"));
        let m = module();
        assert!(!marked(&m, "t_from_f64"));
        let mut xs: Vec<f64> = vec![0.0, -0.0, 0.5, -0.5, 1.0, -1.0, 0.999, -0.999, 1e300, -1e300, f64::NAN];
        xs.extend([f64::INFINITY, f64::NEG_INFINITY, 2f64.powi(63), -(2f64.powi(63))]);
        xs.extend([2f64.powi(64), 2f64.powi(64) - 2048.0, 4294967296.0, 4294967295.5, -4294967296.5]);
        xs.extend([f64::MIN_POSITIVE, 123456789.75, -98765432109.25]);
        for x in values() {
            xs.push(x as f64);
            xs.push(x as f64 * 0.37);
            xs.push(f64::from_bits(x as u64));
        }
        for x in xs {
            for m in [&m, &strict] {
                assert_eq!(run(m, "t_from_f64", &[x.to_bits(), 0]) as i64, x as i64, "{x} as i64");
                assert_eq!(run(m, "t_from_f64", &[x.to_bits(), 1]), x as u64, "{x} as u64");
            }
        }
    }
}
