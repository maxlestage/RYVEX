//! The functions whose last calls may be jumps ([`ryvex_ir::siblings`]).
//!
//! Such a jump gives the frame back before the function called starts. No
//! address of the frame may then be anywhere: the addresses of the slots
//! are only used to read and write them, as the C library does to copy and
//! compare what they hold. A function that `setjmp` may bring back, one
//! that moves the stack or reads the arguments it was given there, and one
//! of the unwinder of Windows keep their calls.

use ryvex_ir::siblings::ends;
use ryvex_ir::{BinOp, Conv, Function, Inst, Module, Siblings, Value};

/// What a call of a function of the C library, or of an access of a
/// volatile object, does with an address it is given besides reading and
/// writing there: nothing (`Some(false)`), or it gives it back.
fn gives_back(name: &str) -> Option<bool> {
    match name {
        "memcpy" | "memmove" | "memset" => Some(true),
        "memcmp" | "bcmp" | "strlen" => Some(false),
        _ if name.starts_with("volatile.") => Some(false),
        _ => None,
    }
}

/// Whether an address of a slot goes anywhere but to a read or a write, or
/// to one of the calls that end the function.
fn leaks(f: &Function) -> bool {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts).copied();
    let mut inside = vec![false; f.insts.len()];
    let mut new: Vec<Value> = insts().filter(|&v| matches!(f.inst(v), Inst::Slot { .. })).collect();
    if new.is_empty() {
        return false;
    }
    new.iter().for_each(|v| inside[v.index()] = true);
    let mut uses = vec![vec![]; f.insts.len()];
    insts().for_each(|v| f.inst(v).for_each_arg(|a| uses[a.index()].push(v)));
    let mut given = vec![false; f.insts.len()];
    f.blocks.iter().filter_map(|b| b.term.arg()).for_each(|a| given[a.index()] = true);
    let last: Vec<Value> = f.block_ids().filter_map(|b| ends(f, b)).collect();
    while let Some(a) = new.pop() {
        if given[a.index()] {
            return true;
        }
        for &v in &uses[a.index()] {
            let is_address = match f.inst(v) {
                Inst::Load(..) | Inst::Icmp(..) | Inst::Debug(..) => false,
                Inst::Store(x, ..) if *x != a => false,
                Inst::Copy(_) | Inst::Cast(..) | Inst::Phi(_) | Inst::Select(..) => true,
                Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or, ..) => true,
                Inst::Call(name, ..) if !last.contains(&v) => match gives_back(name) {
                    Some(address) => address,
                    None => return true,
                },
                _ => return true,
            };
            if is_address && !std::mem::replace(&mut inside[v.index()], true) {
                new.push(v);
            }
        }
    }
    false
}

/// Whether a call that ends the function may be a jump.
fn may_jump(f: &Function) -> bool {
    !f.blocks.is_empty()
        && !f.strict_float
        && !matches!(f.conv, Conv::Swift)
        && f.funclet.is_none()
        && f.funclets.is_none()
        && f.block_ids().any(|b| ends(f, b).is_some())
        && !f.uses_dynamic_stack()
        && f.stack_args().is_none()
        && !f.calls_returns_twice()
        && !leaks(f)
}

/// Says it of each function of a module.
pub fn run(m: &mut Module) {
    for f in &mut m.functions {
        settle(f);
    }
}

/// Says it of one.
pub(crate) fn settle(f: &mut Function) {
    if f.siblings != Siblings::Never {
        f.siblings = if may_jump(f) { Siblings::May } else { Siblings::Unknown };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    /// Which functions keep their calls: those whose frame a function they
    /// called may reach, by an address stored, given, or given back by one
    /// that copies.
    #[test]
    fn frames_that_nothing_reaches() {
        let body = |insts: &str, end: &str| {
            let text = format!(
                "extern fixed @g\nexport fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:ptr = slot 16, 8\n  \
                 v2:i64 = iconst 8\n{insts}  {end}\n}}\n"
            );
            let mut m = parse::module(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
            run(&mut m);
            assert_eq!(parse::module(&m.to_string()).unwrap(), m);
            assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
            m.functions[0].siblings == Siblings::May
        };
        let last = |insts: &str| body(&format!("{insts}  v9:i64 = call @g(v0)\n"), "ret v9");
        assert!(last(""));
        assert!(last("  store v0, v1\n  v3:i64 = load v1+8\n"));
        assert!(last("  v3:ptr = call @memset(v1, v2, v2)\n  v4:i32 = call @memcmp(v1, v1, v2)\n"));
        assert!(!last("  v3:ptr = call @memset(v1, v2, v2)\n  store v3, v0\n"));
        assert!(!last("  store v1, v0\n"));
        assert!(!last("  call @h(v1)\n"));
        assert!(!last("  v3:ptr = add v1, v2\n  call @h(v3)\n"));
        assert!(!body("  v9:i64 = call @strlen(v1)\n", "ret v9"));
        // Not the last thing the function does, or not what it gives.
        assert!(!body("  v9:i64 = call @g(v0)\n  store v2, v1\n", "ret v9"));
        assert!(!body("  v9:i64 = call @g(v0)\n", "ret v0"));
        assert!(!body("  v9:i64 = call @g(v0)\n  v10:i64 = add v9, v2\n", "ret v10"));
    }

    /// Through a block that only returns, each with its value.
    #[test]
    fn blocks_that_return_for_others() {
        let f = parse::function(
            "fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  br v0, b1, b2
b1:
  v1:i32 = call @g(v0)
  jump b3
b2:
  v2:i32 = call @h(v0)
  jump b3
b3:
  v3:i32 = phi [b1: v1], [b2: v0]
  ret v3
}
",
        )
        .unwrap();
        let of = |b: u32| ends(&f, ryvex_ir::Block(b));
        assert_eq!([of(0), of(1), of(2), of(3)], [None, Some(Value(1)), None, None]);
        assert!(may_jump(&f));
    }
}
