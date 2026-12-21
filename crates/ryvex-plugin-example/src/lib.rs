//! An example plugin of RYVEX, built as a `cdylib` and loaded at run time
//! with `ryvex_sdk::plugin::Registry::load_plugin`.
//!
//! Its passes reduce operations by a power of two to cheaper ones:
//!
//! - `mul_to_shl`: `mul x, 2^k` (or `mul 2^k, x`) becomes `shl x, k`;
//! - `udiv_to_lshr`: `udiv x, 2^k` becomes `lshr x, k`, and `urem x, 2^k`
//!   becomes `and x, 2^k - 1`.
//!
//! The constant they need is a new `iconst` placed right before the
//! instruction they rewrite; the old constant is left to `dce`.
//!
//! With the feature `test-passes`, two more passes misbehave on purpose:
//! `break_ir` leaves an ill-typed constant and `panic` panics. With the
//! feature `foreign-abi`, the plugin claims to be built by another compiler.
//! Both serve the tests of the loader.

use ryvex_sdk::ir::{BinOp, Function, Inst, Value, Wrap};
use ryvex_sdk::plugin::{Pass, Plugin};

/// The exponent `k` if `v` is the constant `2^k`, `k >= 1`.
fn power_of_two(f: &Function, v: Value) -> Option<u32> {
    match f.inst(v) {
        Inst::Iconst(c) if *c > 1 && c.is_power_of_two() => Some(c.trailing_zeros()),
        _ => None,
    }
}

/// Rewrites, in every block, the binary operations `rewrite` gives a new form
/// for: `(operation, operand, constant)`. The constant is a new `iconst`
/// placed before the instruction.
fn rewrite_bins(
    f: &mut Function,
    rewrite: impl Fn(&Function, BinOp, Value, Value) -> Option<(BinOp, Value, u64)>,
) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let mut i = 0;
        while i < f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[i];
            if let Inst::Bin(op, x, y, _) = *f.inst(v)
                && let Some((new_op, operand, constant)) = rewrite(f, op, x, y)
            {
                let ty = f.value_type(v);
                let c = f.add_inst(Inst::Iconst(constant & ty.mask()), Some(ty));
                f.blocks[b].insts.insert(i, c);
                *f.inst_mut(v) = Inst::Bin(new_op, operand, c, Wrap::NONE);
                changed = true;
                i += 1;
            }
            i += 1;
        }
    }
    changed
}

/// `mul x, 2^k` to `shl x, k`.
pub struct MulToShl;

impl Pass for MulToShl {
    fn name(&self) -> &str {
        "mul_to_shl"
    }

    fn description(&self) -> &str {
        "multiplications by a power of two become left shifts"
    }

    fn run(&self, f: &mut Function) -> bool {
        rewrite_bins(f, |f, op, x, y| {
            if op != BinOp::Mul {
                return None;
            }
            if let Some(k) = power_of_two(f, y) {
                Some((BinOp::Shl, x, k as u64))
            } else {
                power_of_two(f, x).map(|k| (BinOp::Shl, y, k as u64))
            }
        })
    }
}

/// `udiv x, 2^k` to `lshr x, k`; `urem x, 2^k` to `and x, 2^k - 1`.
pub struct UdivToLshr;

impl Pass for UdivToLshr {
    fn name(&self) -> &str {
        "udiv_to_lshr"
    }

    fn description(&self) -> &str {
        "unsigned divisions and remainders by a power of two become shifts and masks"
    }

    fn run(&self, f: &mut Function) -> bool {
        rewrite_bins(f, |f, op, x, y| {
            let k = power_of_two(f, y)?;
            match op {
                BinOp::UDiv => Some((BinOp::LShr, x, k as u64)),
                BinOp::URem => Some((BinOp::And, x, (1u64 << k) - 1)),
                _ => None,
            }
        })
    }
}

/// Leaves an `iconst` of a float type in the entry block: the verifier
/// rejects it.
#[cfg(feature = "test-passes")]
pub struct BreakIr;

#[cfg(feature = "test-passes")]
impl Pass for BreakIr {
    fn name(&self) -> &str {
        "break_ir"
    }

    fn run(&self, f: &mut Function) -> bool {
        let c = f.add_inst(Inst::Iconst(1), Some(ryvex_sdk::ir::Type::F64));
        f.blocks[0].insts.push(c);
        true
    }
}

/// Panics.
#[cfg(feature = "test-passes")]
pub struct Panic;

#[cfg(feature = "test-passes")]
impl Pass for Panic {
    fn name(&self) -> &str {
        "panic"
    }

    fn run(&self, f: &mut Function) -> bool {
        panic!("the panic pass ran on @{}", f.name)
    }
}

/// The plugin: its name, version and passes.
#[derive(Default)]
pub struct Example;

impl Plugin for Example {
    fn name(&self) -> &str {
        "example"
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn passes(&self) -> Vec<Box<dyn Pass>> {
        #[allow(unused_mut)]
        let mut passes: Vec<Box<dyn Pass>> = vec![Box::new(MulToShl), Box::new(UdivToLshr)];
        #[cfg(feature = "test-passes")]
        passes.extend([Box::new(BreakIr) as Box<dyn Pass>, Box::new(Panic)]);
        passes
    }
}

#[cfg(not(feature = "foreign-abi"))]
ryvex_sdk::export_plugin!(Example);

/// The entry point, with a descriptor that names another compiler.
#[cfg(feature = "foreign-abi")]
#[unsafe(no_mangle)]
pub extern "C" fn ryvex_plugin_v1() -> *const ryvex_sdk::plugin::PluginDescriptor {
    use ryvex_sdk::plugin::{PluginDescriptor, RawStr};
    use std::sync::OnceLock;

    struct Foreign(PluginDescriptor);
    // SAFETY: the descriptor is only read; it points into static data.
    unsafe impl Send for Foreign {}
    // SAFETY: as above.
    unsafe impl Sync for Foreign {}

    static FOREIGN: OnceLock<Foreign> = OnceLock::new();
    fn make() -> Box<dyn Plugin> {
        Box::new(Example)
    }
    let real = ryvex_sdk::plugin::export(make);
    if real.is_null() {
        return real;
    }
    // SAFETY: a descriptor made by the SDK of this library, alive for its whole life.
    let mut d = unsafe { *real };
    d.rustc_version = RawStr::new("rustc 0.0.0-foreign (0000000 1970-01-01)");
    &FOREIGN.get_or_init(|| Foreign(d)).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_sdk::ir::parse;

    const SRC: &str = "\
export fn @f(i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = iconst 8
  v3:i64 = mul v0, v2
  v4:i64 = iconst 4
  v5:i64 = udiv v3, v4
  v6:i64 = iconst 16
  v7:i64 = urem v5, v6
  v8:i32 = iconst 3
  v9:i32 = mul v1, v8
  v10:i64 = zext v9
  v11:i64 = add v7, v10
  ret v11
}
";

    #[test]
    fn rewrites_powers_of_two_only() {
        let mut f = parse::function(SRC).unwrap();
        assert!(MulToShl.run(&mut f));
        assert!(UdivToLshr.run(&mut f));
        ryvex_sdk::ir::verify::function(&f).unwrap();
        let text = f.to_string();
        assert!(text.contains("shl v0"), "{text}");
        assert!(text.contains("lshr v3"), "{text}");
        assert!(text.contains("and v5"), "{text}");
        assert!(text.contains("mul v1, v8"), "{text}");
        assert!(!MulToShl.run(&mut f));
        assert!(!UdivToLshr.run(&mut f));
    }
}
