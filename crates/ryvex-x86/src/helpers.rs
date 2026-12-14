//! The division of 64-bit integers, which 32-bit x86 has no instruction
//! for: the functions of [`ryvex_codegen::int64`], written in the IR and
//! compiled with the functions that call them.

use crate::lower::{SDIVMOD, UDIVMOD};
use ryvex_codegen::int64::{Helper, Names};
use ryvex_ir::{BinOp, Function, Inst, Module, Type};

/// The names of the functions of [`ryvex_codegen::int64`] on i686 (only
/// the divisions are called).
pub const NAMES: Names = Names {
    udivmod: UDIVMOD,
    sdivmod: SDIVMOD,
    to_f64: "__ryvex_i686_i64_to_f64",
    to_f32: "__ryvex_i686_i64_to_f32",
    from_f64: "__ryvex_i686_f64_to_i64",
};

/// Whether a function divides 64-bit integers, in the lanes of a vector
/// too, which are computed lane by lane.
fn divides(f: &Function) -> bool {
    f.insts.iter().any(|d| {
        let op = match d.inst {
            Inst::Bin(op, ..) | Inst::VBin(op, ..) => op,
            _ => return false,
        };
        matches!(op, BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem)
            && d.ty.map(|t| t.lane().map_or(t, |l| l.ty())) == Some(Type::I64)
    })
}

/// The module with the division functions its functions call, if any
/// (local to it); `None` when it needs none.
pub fn with_helpers(module: &Module) -> Option<Module> {
    if !module.functions.iter().any(divides) {
        return None;
    }
    NAMES.add_to(module, &[Helper::UDivMod, Helper::SDivMod])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn they_are_valid_and_divide() {
        let m = NAMES.add_to(&Module::default(), &[Helper::SDivMod]).unwrap();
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
