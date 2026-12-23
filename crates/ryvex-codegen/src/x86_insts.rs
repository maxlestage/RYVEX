//! The breakpoint of x86-64 and i686, which the IR has nothing for: a
//! function that the backends of the two targets (and the JIT) add to the
//! object of a module that calls it, local to it. [`BREAKPOINT`], `int3`,
//! has no argument and no result: it stops the program under a debugger and
//! lets it go on, and ends it with `SIGTRAP` without one
//! (`__builtin_debugtrap()` of clang). The trap of the IR never returns.

use crate::CompiledFunction;
use ryvex_ir::{Inst, Linkage, Module};

/// The function of a breakpoint.
pub const BREAKPOINT: &str = "__ryvex_breakpoint";

/// The function, if the module calls it and does not define it.
pub fn functions(module: &Module) -> Vec<CompiledFunction> {
    let calls = |i: &Inst| matches!(i, Inst::Call(name, ..) if name == BREAKPOINT);
    let called = module.functions.iter().flat_map(|f| &f.insts).any(|d| calls(&d.inst));
    if !called || module.defines(BREAKPOINT) {
        return vec![];
    }
    vec![CompiledFunction {
        name: BREAKPOINT.into(),
        linkage: Linkage::Local,
        code: vec![0xcc, 0xc3],
        relocs: vec![],
        align: 16,
        thumb: false,
    }]
}
