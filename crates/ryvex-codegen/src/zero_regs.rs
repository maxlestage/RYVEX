//! The general registers a function made use of, and that its caller does not
//! expect back, made 0 before it returns: `-fzero-call-used-regs=` of GCC and
//! clang. What it computed is not left there for who comes next, and there
//! is less for one who chains the ends of functions together. The backends
//! of x86-64, i686 and AArch64 do it, as in clang.
//!
//! Which registers is per thread ([`scoped`]), as the red zone
//! ([`crate::red_zone`]) is; [`key`] is part of the key of the code kept by
//! an incremental build ([`crate::reuse`]): nothing without the option.

use crate::regalloc::{MachInst, Reg, VBlock};
use std::cell::Cell;

/// The registers made 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Which {
    /// Those the code of the function names only, or all.
    pub used: bool,
    /// Those of the arguments only.
    pub args: bool,
}

impl Which {
    /// The value of the option; `Err` for what is not a choice, or one that
    /// RYVEX does not make. `skip` is no register.
    pub fn named(name: &str) -> Result<Option<Which>, String> {
        let which = |used, args| Ok(Some(Which { used, args }));
        match name {
            "skip" => Ok(None),
            "used-gpr" => which(true, false),
            "used-gpr-arg" => which(true, true),
            "all-gpr" => which(false, false),
            "all-gpr-arg" => which(false, true),
            "used" | "used-arg" | "all" | "all-arg" | "leafy" | "leafy-gpr" | "leafy-arg" | "leafy-gpr-arg" => {
                Err("RYVEX makes the general registers 0 (skip, used-gpr, used-gpr-arg, all-gpr or all-gpr-arg)".into())
            }
            _ => Err("no such choice".into()),
        }
    }

    /// The name of the option.
    pub fn name(self) -> &'static str {
        match (self.used, self.args) {
            (true, false) => "used-gpr",
            (true, true) => "used-gpr-arg",
            (false, false) => "all-gpr",
            (false, true) => "all-gpr-arg",
        }
    }
}

thread_local! {
    static CURRENT: Cell<Option<Which>> = const { Cell::new(None) };
}

/// The registers the functions compiled on this thread make 0: none unless
/// [`scoped`] says otherwise.
pub fn current() -> Option<Which> {
    CURRENT.with(Cell::get)
}

/// `which` for the code compiled on this thread until the value returned is
/// dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(which: Option<Which>) -> Scope {
    Scope(CURRENT.with(|c| c.replace(which)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(Option<Which>);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none without the option.
pub fn key() -> Vec<u8> {
    current().map_or(vec![], |w| w.name().as_bytes().to_vec())
}

/// After allocation: writes `zero(r)` before each instruction that returns
/// (`returns`), for the registers of the option that it does not give a
/// result in. `call_used`: the general registers a function may leave
/// changed; `args`: those of the arguments. A no-op without the option.
pub fn before_returns<I: MachInst + Clone>(
    blocks: &mut [VBlock<I>],
    call_used: &[u8],
    args: &[u8],
    returns: impl Fn(&I) -> bool,
    zero: impl Fn(Reg) -> I,
) {
    let Some(which) = current() else { return };
    let named = |inst: &I| {
        let mut mask = 0u128;
        inst.clone().regs(&mut |r, _| {
            if !r.is_virt() {
                mask |= 1 << r.num();
            }
        });
        mask
    };
    let used = blocks.iter().flat_map(|b| &b.insts).fold(0, |all, i| all | named(i));
    let registers: Vec<u8> = (call_used.iter().copied())
        .filter(|&r| (!which.used || used & 1 << r != 0) && (!which.args || args.contains(&r)))
        .collect();
    for b in blocks {
        let Some(at) = b.insts.iter().position(&returns) else { continue };
        let results = named(&b.insts[at]);
        let zeros = registers.iter().filter(|&&r| results & 1 << r == 0).map(|&r| zero(Reg::phys(r)));
        let zeros: Vec<I> = zeros.collect();
        b.insts.splice(at..at, zeros);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_choices_and_their_names() {
        for name in ["used-gpr", "used-gpr-arg", "all-gpr", "all-gpr-arg"] {
            assert_eq!(Which::named(name).unwrap().unwrap().name(), name);
        }
        assert_eq!(Which::named("skip"), Ok(None));
        assert!(Which::named("all").is_err() && Which::named("some").is_err());
        assert!(current().is_none() && key().is_empty());
        {
            let _scope = scoped(Which::named("used-gpr").unwrap());
            assert_eq!(key(), b"used-gpr");
            std::thread::spawn(|| assert!(current().is_none())).join().unwrap();
        }
        assert!(current().is_none());
    }
}
