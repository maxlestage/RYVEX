//! Floats of 16 bits (binary16 of IEEE 754: `_Float16` and `__fp16` of C,
//! `half` of LLVM), which the IR has no type for: a front end keeps the 16
//! bits of such a value in an integer, computes in `f32`, and converts with
//! what is here.
//!
//! The sum, the difference, the product and the quotient of two of them, and
//! the square root of one, are those of `f32` rounded to 16 bits: rounding
//! first to 24 bits changes nothing, because 24 is at least twice 11 plus
//! two. A product plus a number, rounded once, is not: it is computed in
//! `f64` (see [`FUSED`]).
//!
//! The conversions are functions of the IR ([`Helper`]), local to the module
//! that needs them, where the processor has no instruction for them
//! ([`from_float`], [`to_float`]). They are computed with the arithmetic of
//! `f64`, so in the rounding mode in force:
//!
//! - `(x: f64) -> i32`, the bits of `x` rounded once: with `e` the exponent
//!   of `x`, at least that of the least normal number (-14), the sum of `x`
//!   and of `2^(e + 42)` of its sign has the bits of the result at its end,
//!   since a float of 64 bits of that size counts by `2^(e - 10)`, as a float
//!   of 16 bits of the exponent `e` does. `x` may be an `f32` or an integer
//!   that `f64` has exactly. A NaN keeps its sign and the first bits of what
//!   it carries, and becomes quiet;
//! - `(bits: i32) -> f32`, exact: the exponent moved, a number without the
//!   leading bit made from its integer.
//!
//! In a function that reads the environment of floats
//! ([`Function::strict_float`]), they raise the exceptions of the operation:
//! inexact by the sum itself, overflow and underflow by a product that has
//! them, invalid for a NaN that signals.

use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, Function, Type, Value, parse};

/// A function of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Helper {
    /// `(f64) -> i32`: the bits of a float of 16 bits.
    FromF64,
    /// `(i32) -> f32`: the value of the bits of one (the low 16).
    ToF32,
}

/// The type a fused multiplication-addition of floats of 16 bits is computed
/// in, then rounded to 16 bits. The product is exact there, of 22 bits. The
/// sum is exact too, unless its terms are far apart: either the product is
/// below `2^-30` of the third number, and the sum is next to that float of
/// 16 bits, far from the middle of two; or it is at least `2^28`, where every
/// sum is above the largest float of 16 bits.
pub const FUSED: Type = Type::F64;

impl Helper {
    /// The name of the function in a module: one that C cannot spell.
    pub fn name(self) -> &'static str {
        match self {
            Helper::FromF64 => "half.from_f64",
            Helper::ToF32 => "half.to_f32",
        }
    }

    /// The function, for a module with a function that reads the environment
    /// of floats if `strict`.
    pub fn function(self, strict: bool) -> Function {
        let text = match (self, strict) {
            (Helper::FromF64, false) => FROM_F64,
            (Helper::FromF64, true) => FROM_F64_STRICT,
            (Helper::ToF32, false) => TO_F32,
            (Helper::ToF32, true) => TO_F32_STRICT,
        };
        let mut f = parse::function(text).expect("the functions of floats of 16 bits parse");
        f.strict_float = strict;
        f
    }
}

/// What the processor converts floats of 16 bits with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Native {
    /// `fcvt` of AArch64, on every processor of it.
    Aarch64,
    /// `vcvtph2ps` and `vcvtps2ph` of x86 with F16C, from and to `f32` only.
    F16c,
}

/// A conversion by the instructions of the processor, on registers of floats.
fn instruction(template: &str, value: Value, from: Type, to: Type, strict: bool) -> Asm {
    let place = || AsmPlace::Class(AsmClass::Vector);
    debug_assert!(from.is_float());
    Asm {
        template: template.into(),
        intel: false,
        // Where the mode of rounding is read and the exceptions are, at its
        // place in the order of the program.
        volatile: strict,
        memory: false,
        anywhere: !strict,
        operands: vec![
            AsmOperand::Out { ty: to, place: place(), early: false },
            AsmOperand::In { value, place: place() },
        ],
        clobbers: vec![],
    }
}

/// The instruction that rounds a float of type `from` to 16 bits, which an
/// `f32` has in its low half (the high half is not said), if there is one.
pub fn from_float(native: Option<Native>, value: Value, from: Type, strict: bool) -> Option<Asm> {
    let template = match (native?, from) {
        (Native::Aarch64, Type::F32) => "fcvt %h0, %s1",
        (Native::Aarch64, Type::F64) => "fcvt %h0, %d1",
        // In the mode of rounding of the processor. It converts the four
        // floats of the register: where the exceptions are read, the three
        // that are not of the program are made zeros before.
        (Native::F16c, Type::F32) if strict => "vinsertps $14, %1, %1, %0\n\tvcvtps2ph $4, %0, %0",
        (Native::F16c, Type::F32) => "vcvtps2ph $4, %1, %0",
        _ => return None,
    };
    Some(instruction(template, value, from, Type::F32, strict))
}

/// The instruction that gives the value, as an `f32` or an `f64`, of the
/// float of 16 bits in the low half of the `f32` `value`, if there is one.
pub fn to_float(native: Option<Native>, value: Value, to: Type, strict: bool) -> Option<Asm> {
    let template = match (native?, to) {
        (Native::Aarch64, Type::F32) => "fcvt %s0, %h1",
        (Native::Aarch64, Type::F64) => "fcvt %d0, %h1",
        // The low four, as above.
        (Native::F16c, Type::F32) if strict => "vpsllq $48, %1, %0\n\tvpsrlq $48, %0, %0\n\tvcvtph2ps %0, %0",
        (Native::F16c, Type::F32) => "vcvtph2ps %1, %0",
        _ => return None,
    };
    Some(instruction(template, value, Type::F32, to, strict))
}

/// The bits of `x` rounded to a float of 16 bits, computed by the program
/// that builds (to nearest, to even), as [`Helper::FromF64`] computes them.
pub fn from_f64(x: f64) -> u16 {
    let bits = x.to_bits();
    let sign = (bits >> 48) as u16 & 0x8000;
    let e = (bits >> 52) & 0x7ff;
    if x.is_nan() {
        return sign | 0x7e00 | ((bits >> 42) & 0x1ff) as u16;
    }
    if e > 1023 + 15 {
        return sign | 0x7c00;
    }
    let e = e.max(1023 - 14);
    let unit = f64::from_bits((e + 42) << 52);
    sign | ((((x.abs() + unit).to_bits() & 0xfff) + ((e - 1009) << 10)) as u16)
}

/// The value of the float of 16 bits of these bits, exact, a NaN made quiet.
pub fn to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let (e, m) = (u64::from(bits >> 10) & 31, u64::from(bits) & 0x3ff);
    let magnitude = match e {
        0 => (m as f64 / 16_777_216.0).to_bits(),
        31 if m != 0 => 0x7ff8 << 48 | m << 42,
        31 => 0x7ff << 52,
        _ => (e + 1008) << 52 | m << 42,
    };
    f64::from_bits(sign | magnitude)
}

const FROM_F64: &str = "fn @half.from_f64(f64) -> i32 {
b0:
  v0:f64 = param 0
  v1:i64 = bitcast v0
  v2:i64 = iconst 32
  v3:i64 = lshr v1, v2
  v4:i32 = trunc v3
  v5:i32 = iconst 20
  v6:i32 = lshr v4, v5
  v7:i32 = iconst 2047
  v8:i32 = and v6, v7
  v9:i32 = iconst 16
  v10:i32 = lshr v4, v9
  v11:i32 = iconst 32768
  v12:i32 = and v10, v11
  v13:i32 = iconst 1038
  v14:i8 = icmp ugt v8, v13
  br v14, b1, b2
b1:
  v15:i8 = fcmp oeq v0, v0
  v16:i32 = iconst 31744
  v17:i64 = iconst 42
  v18:i64 = lshr v1, v17
  v19:i32 = trunc v18
  v20:i32 = iconst 511
  v21:i32 = and v19, v20
  v22:i32 = iconst 32256
  v23:i32 = or v21, v22
  v24:i32 = select v15, v16, v23
  v25:i32 = or v24, v12
  ret v25
b2:
  v26:i32 = iconst 1009
  v27:i8 = icmp ugt v8, v26
  v28:i32 = select v27, v8, v26
  v29:i32 = iconst 42
  v30:i32 = add v28, v29
  v31:i32 = shl v30, v5
  v32:i32 = shl v12, v9
  v33:i32 = or v31, v32
  v34:i64 = zext v33
  v35:i64 = shl v34, v2
  v36:f64 = bitcast v35
  v37:f64 = fadd v0, v36
  v38:i64 = bitcast v37
  v39:i32 = trunc v38
  v40:i32 = iconst 4095
  v41:i32 = and v39, v40
  v42:i32 = sub v28, v26
  v43:i32 = iconst 10
  v44:i32 = shl v42, v43
  v45:i32 = add v41, v44
  v46:i32 = or v45, v12
  ret v46
}";

/// [`FROM_F64`] with the exceptions: an overflow is a product of two numbers
/// near the largest, whose result, an infinity or the largest `f64` as the
/// mode of rounding has it, tells which of the infinity and the largest float
/// of 16 bits it is; an underflow, of a result that is not a normal number
/// and not exact, a product near the least; a NaN goes through the sum, which
/// raises the exception of one that signals.
const FROM_F64_STRICT: &str = "fn @half.from_f64(f64) -> i32 {
b0:
  v0:f64 = param 0
  v1:i64 = bitcast v0
  v2:i64 = iconst 32
  v3:i64 = lshr v1, v2
  v4:i32 = trunc v3
  v5:i32 = iconst 20
  v6:i32 = lshr v4, v5
  v7:i32 = iconst 2047
  v8:i32 = and v6, v7
  v9:i32 = iconst 16
  v10:i32 = lshr v4, v9
  v11:i32 = iconst 32768
  v12:i32 = and v10, v11
  v13:i32 = iconst 1038
  v14:i8 = icmp ugt v8, v13
  br v14, b1, b2
b1:
  v15:i8 = icmp eq v8, v7
  br v15, b3, b4
b2:
  v26:i32 = iconst 1009
  v27:i8 = icmp ugt v8, v26
  v28:i32 = select v27, v8, v26
  v29:i32 = iconst 42
  v30:i32 = add v28, v29
  v31:i32 = shl v30, v5
  v32:i32 = shl v12, v9
  v33:i32 = or v31, v32
  v34:i64 = zext v33
  v35:i64 = shl v34, v2
  v36:f64 = bitcast v35
  v37:f64 = fadd v0, v36
  v38:i64 = bitcast v37
  v39:i32 = trunc v38
  v40:i32 = iconst 4095
  v41:i32 = and v39, v40
  v42:i32 = sub v28, v26
  v43:i32 = iconst 10
  v44:i32 = shl v42, v43
  v45:i32 = add v41, v44
  v46:i32 = or v45, v12
  v47:i32 = iconst 31744
  v48:i8 = icmp uge v45, v47
  br v48, b4, b5
b3:
  v49:i64 = iconst 4503599627370495
  v50:i64 = and v1, v49
  v51:i64 = iconst 0
  v52:i8 = icmp eq v50, v51
  br v52, b6, b7
b6:
  v53:i32 = iconst 31744
  v54:i32 = or v53, v12
  ret v54
b7:
  v55:f64 = fadd v0, v0
  v56:i64 = bitcast v55
  v57:i64 = iconst 52
  v58:i64 = lshr v56, v57
  v59:i32 = trunc v58
  v60:i32 = iconst 31
  v61:i32 = and v59, v60
  v62:i32 = iconst 10
  v63:i32 = shl v61, v62
  v64:i64 = iconst 42
  v65:i64 = lshr v1, v64
  v66:i32 = trunc v65
  v67:i32 = iconst 1023
  v68:i32 = and v66, v67
  v69:i32 = iconst 512
  v70:i32 = or v68, v69
  v71:i32 = or v70, v63
  v72:i32 = or v71, v12
  ret v72
b4:
  v73:i64 = iconst 9218868437227405311
  v74:i64 = zext v12
  v75:i64 = iconst 48
  v76:i64 = shl v74, v75
  v77:i64 = or v73, v76
  v78:f64 = bitcast v77
  v79:f64 = fconst 2.0
  v80:f64 = fmul v78, v79
  v81:i64 = bitcast v80
  v82:i64 = iconst 1
  v83:i64 = and v81, v82
  v84:i32 = trunc v83
  v85:i32 = iconst 31744
  v86:i32 = sub v85, v84
  v87:i32 = or v86, v12
  ret v87
b5:
  v88:i32 = iconst 1009
  v89:i8 = icmp uge v8, v88
  br v89, b9, b8
b8:
  v90:f64 = fsub v37, v36
  v91:i8 = fcmp oeq v90, v0
  br v91, b9, b10
b10:
  v92:f64 = fconst 2.2250738585072014e-308
  v93:f64 = fmul v92, v92
  v94:i64 = bitcast v93
  v95:i64 = iconst 62
  v96:i64 = lshr v94, v95
  v97:i32 = trunc v96
  v98:i32 = or v46, v97
  ret v98
b9:
  ret v46
}";

const TO_F32: &str = "fn @half.to_f32(i32) -> f32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 32767
  v2:i32 = and v0, v1
  v3:i32 = iconst 32768
  v4:i32 = and v0, v3
  v5:i32 = iconst 16
  v6:i32 = shl v4, v5
  v7:i32 = iconst 1024
  v8:i8 = icmp ult v2, v7
  br v8, b1, b2
b1:
  v9:f32 = sitofp v2
  v10:f32 = fconst 5.9604644775390625e-8
  v11:f32 = fmul v9, v10
  v12:i32 = bitcast v11
  v13:i32 = or v12, v6
  v14:f32 = bitcast v13
  ret v14
b2:
  v15:i32 = iconst 13
  v16:i32 = shl v2, v15
  v17:i32 = iconst 939524096
  v18:i32 = add v16, v17
  v19:i32 = iconst 31744
  v20:i8 = icmp uge v2, v19
  v21:i32 = add v18, v17
  v22:i32 = select v20, v21, v18
  v23:i8 = icmp ugt v2, v19
  v24:i32 = iconst 4194304
  v25:i32 = or v22, v24
  v26:i32 = select v23, v25, v22
  v27:i32 = or v26, v6
  v28:f32 = bitcast v27
  ret v28
}";

/// [`TO_F32`], a NaN that signals raising the exception.
const TO_F32_STRICT: &str = "fn @half.to_f32(i32) -> f32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 32767
  v2:i32 = and v0, v1
  v3:i32 = iconst 32768
  v4:i32 = and v0, v3
  v5:i32 = iconst 16
  v6:i32 = shl v4, v5
  v7:i32 = iconst 1024
  v8:i8 = icmp ult v2, v7
  br v8, b1, b2
b1:
  v9:f32 = sitofp v2
  v10:f32 = fconst 5.9604644775390625e-8
  v11:f32 = fmul v9, v10
  v12:i32 = bitcast v11
  v13:i32 = or v12, v6
  v14:f32 = bitcast v13
  ret v14
b2:
  v15:i32 = iconst 13
  v16:i32 = shl v2, v15
  v17:i32 = iconst 939524096
  v18:i32 = add v16, v17
  v19:i32 = iconst 31744
  v20:i8 = icmp uge v2, v19
  v21:i32 = add v18, v17
  v22:i32 = select v20, v21, v18
  v23:i32 = or v22, v6
  v24:f32 = bitcast v23
  v25:i8 = icmp ugt v2, v19
  br v25, b3, b4
b3:
  v26:f32 = fadd v24, v24
  v27:i32 = bitcast v26
  v28:i32 = iconst 2143289344
  v29:i32 = and v27, v28
  v30:i32 = or v29, v23
  v31:i32 = iconst 4194304
  v32:i32 = or v30, v31
  v33:f32 = bitcast v32
  ret v33
b4:
  ret v24
}";

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, interp};

    fn module(strict: bool) -> Module {
        let mut m = Module::default();
        m.functions.extend([Helper::FromF64, Helper::ToF32].map(|h| h.function(strict)));
        ryvex_ir::verify::module(&m).unwrap();
        m
    }

    fn run(m: &Module, h: Helper, arg: u64) -> u32 {
        interp::run(m, h.name(), &[arg], 1000).unwrap().code as u32
    }

    /// The value of a float of 16 bits, from its fields, in a way of its own.
    fn value(bits: u16) -> f64 {
        let (e, m) = (i32::from(bits >> 10 & 31), f64::from(bits & 1023));
        let v = match e {
            0 => m * 2f64.powi(-24),
            31 if m == 0.0 => f64::INFINITY,
            31 => f64::NAN,
            _ => (m + 1024.0) * 2f64.powi(e - 25),
        };
        if bits >> 15 == 1 { -v } else { v }
    }

    /// One in 13, and those next to where the exponent changes: every one is
    /// converted by the programs of the tests of the front ends.
    fn some() -> impl Iterator<Item = u16> {
        (0..=u16::MAX).filter(|b| b % 13 == 0 || (b & 1023).wrapping_add(1) % 1024 < 3)
    }

    #[test]
    fn they_go_and_come_back() {
        for strict in [false, true] {
            let m = module(strict);
            for bits in some() {
                let v = value(bits);
                let single = f32::from_bits(run(&m, Helper::ToF32, bits.into()));
                let wide = to_f64(bits);
                if v.is_nan() {
                    // Quiet, with what it carries.
                    let want = u32::from(bits >> 15) << 31 | 0x7fc0_0000 | u32::from(bits & 1023) << 13;
                    assert_eq!(single.to_bits(), want, "{bits:#x}");
                    assert_eq!(wide.to_bits(), f64::from(single).to_bits(), "{bits:#x}");
                } else {
                    assert_eq!(wide.to_bits(), v.to_bits(), "{bits:#x}");
                    assert_eq!(f64::from(single).to_bits(), v.to_bits(), "{bits:#x}");
                }
                let back = bits | if v.is_nan() { 0x200 } else { 0 };
                assert_eq!(from_f64(wide), back);
                assert_eq!(run(&m, Helper::FromF64, wide.to_bits()), back.into(), "{bits:#x}");
            }
        }
    }

    /// Between two that follow each other: the middle to the even one, what is
    /// next to it to the nearer one, however close; the last to an infinity.
    #[test]
    fn a_middle_goes_to_the_even_one() {
        for strict in [false, true] {
            let m = module(strict);
            for bits in some().filter(|b| *b < 0x7c00) {
                let (low, high) = (value(bits), if bits == 0x7bff { 65536.0 } else { value(bits + 1) });
                let middle = (low + high) / 2.0;
                let next = |k: i64| f64::from_bits((middle.to_bits() as i64 + k) as u64);
                let even = bits + (bits & 1);
                for (x, want) in [(middle, even), (next(-1), bits), (next(1), bits + 1), (next(1 << 29), bits + 1)] {
                    assert_eq!(from_f64(x), want, "{x:e}");
                    assert_eq!(run(&m, Helper::FromF64, x.to_bits()), want.into(), "{x:e}");
                    assert_eq!(run(&m, Helper::FromF64, (-x).to_bits()), u32::from(want | 0x8000), "{x:e}");
                }
            }
            for x in [65536.0, 1e300, f64::MAX, f64::INFINITY] {
                assert_eq!(run(&m, Helper::FromF64, x.to_bits()), 0x7c00);
            }
            for x in [f64::MIN_POSITIVE, 5e-324, 1e-30] {
                assert_eq!(run(&m, Helper::FromF64, x.to_bits()), 0);
            }
        }
    }
}
