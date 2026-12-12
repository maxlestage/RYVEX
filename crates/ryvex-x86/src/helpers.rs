//! The division of 64-bit integers, which 32-bit x86 has no instruction
//! for, written in the IR and compiled with the functions that call it.
//!
//! `(a: i64, b: i64, rem: i32) -> i64` gives the quotient, or the remainder
//! when `rem` is not 0. Both trap on a division by zero, the signed one also
//! on `MIN / -1`, as the IR wants. When both operands hold in 32 bits, one
//! `div` does it; otherwise the quotient is found bit by bit (restoring
//! division, 64 steps).

use crate::lower::{SDIVMOD, UDIVMOD};
use ryvex_ir::{BinOp, Function, Inst, Module, Type, parse};

const UNSIGNED: &str = "fn @__ryvex_i686_udivmod(i64, i64, i32) -> i64 {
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
  v17:i32 = iconst 64
  v18:i64 = iconst 63
  v19:i64 = iconst 1
  v20:i32 = iconst 1
  jump b5
b5:
  v21:i64 = phi [b4: v0], [b5: v33]
  v22:i64 = phi [b4: v3], [b5: v32]
  v23:i32 = phi [b4: v17], [b5: v34]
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

const SIGNED: &str = "fn @__ryvex_i686_sdivmod(i64, i64, i32) -> i64 {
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
  v15:i64 = call @__ryvex_i686_udivmod(v13, v14, v2)
  v16:i32 = iconst 0
  v17:i8 = icmp ne v2, v16
  v18:i8 = xor v9, v10
  v19:i8 = select v17, v9, v18
  v20:i64 = neg v15
  v21:i64 = select v19, v20, v15
  ret v21
}";

/// Whether a function divides 64-bit integers.
fn divides(f: &Function) -> bool {
    f.insts.iter().any(|d| {
        matches!(d.inst, Inst::Bin(BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem, ..))
            && d.ty == Some(Type::I64)
    })
}

/// The module with the division functions its functions call, if any
/// (local to it); `None` when it needs none.
pub fn with_helpers(module: &Module) -> Option<Module> {
    if !module.functions.iter().any(divides) {
        return None;
    }
    let mut m = module.clone();
    for (name, text) in [(UDIVMOD, UNSIGNED), (SDIVMOD, SIGNED)] {
        if m.function(name).is_none() {
            m.functions.push(parse::function(text).expect("the division functions parse"));
        }
    }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn they_are_valid_and_divide() {
        let mut m = Module::default();
        m.functions.push(parse::function(UNSIGNED).unwrap());
        m.functions.push(parse::function(SIGNED).unwrap());
        ryvex_ir::verify::module(&m).unwrap();
        let cases: [(i64, i64); 10] = [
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
        ];
        for (a, b) in cases {
            for rem in [0u64, 1] {
                let run =
                    |name: &str, args: &[u64]| ryvex_ir::interp::run(&m, name, args, 1_000_000).unwrap().code as u64;
                let s = run(SDIVMOD, &[a as u64, b as u64, rem]);
                let want = if rem == 0 { a / b } else { a % b };
                assert_eq!(s as i64, want, "{a} sdivmod {b} ({rem})");
                let u = run(UDIVMOD, &[a as u64, b as u64, rem]);
                let (ua, ub) = (a as u64, b as u64);
                assert_eq!(u, if rem == 0 { ua / ub } else { ua % ub }, "{a} udivmod {b} ({rem})");
            }
        }
    }
}
