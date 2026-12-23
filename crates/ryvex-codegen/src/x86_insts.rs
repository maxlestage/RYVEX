//! Instructions of x86-64 and i686 that the IR has nothing for, and that
//! real programs write in inline assembly of one line. Each is a function,
//! which the backends of the two targets (and the JIT) add to the object of
//! a module that calls it, local to it:
//!
//! - [`BREAKPOINT`], `int3`, with no argument and no result: it stops the
//!   program under a debugger and lets it go on, and ends it with `SIGTRAP`
//!   without one (`__builtin_debugtrap()` of clang, `asm("int3")` of the
//!   test libraries of C++). The trap of the IR never returns.
//! - [`Special`]: `cpuid`, `xgetbv`, `rdtsc` and `rdtscp`, whose operands
//!   are registers of their own. The argument is the address of four 32-bit
//!   integers, for eax, ebx, ecx and edx: eax and ecx are read there, and
//!   the four written there after the instruction.
//!
//! They follow the convention of System V, that of ELF objects.

use crate::CompiledFunction;
use ryvex_ir::{Inst, Linkage, Module};

/// The function of a breakpoint.
pub const BREAKPOINT: &str = "__ryvex_breakpoint";

/// An instruction whose operands are in eax, ebx, ecx and edx.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    Cpuid,
    Xgetbv,
    Rdtsc,
    Rdtscp,
}

impl Special {
    pub const ALL: [Special; 4] = [Special::Cpuid, Special::Xgetbv, Special::Rdtsc, Special::Rdtscp];

    pub fn mnemonic(self) -> &'static str {
        match self {
            Special::Cpuid => "cpuid",
            Special::Xgetbv => "xgetbv",
            Special::Rdtsc => "rdtsc",
            Special::Rdtscp => "rdtscp",
        }
    }

    /// The name of its function.
    pub fn function(self) -> &'static str {
        match self {
            Special::Cpuid => "__ryvex_cpuid",
            Special::Xgetbv => "__ryvex_xgetbv",
            Special::Rdtsc => "__ryvex_rdtsc",
            Special::Rdtscp => "__ryvex_rdtscp",
        }
    }

    /// Its registers, in the order of the four integers: whether it reads
    /// it, and whether it writes it.
    pub fn uses(self) -> [(bool, bool); 4] {
        const NO: (bool, bool) = (false, false);
        const READ: (bool, bool) = (true, false);
        const WRITTEN: (bool, bool) = (false, true);
        const BOTH: (bool, bool) = (true, true);
        match self {
            Special::Cpuid => [BOTH, WRITTEN, BOTH, WRITTEN],
            Special::Xgetbv => [WRITTEN, NO, READ, WRITTEN],
            Special::Rdtsc => [WRITTEN, NO, NO, WRITTEN],
            Special::Rdtscp => [WRITTEN, NO, WRITTEN, WRITTEN],
        }
    }

    fn code(self, wide: bool) -> Vec<u8> {
        let instruction: &[u8] = match self {
            Special::Cpuid => &[0x0f, 0xa2],
            Special::Xgetbv => &[0x0f, 0x01, 0xd0],
            Special::Rdtsc => &[0x0f, 0x31],
            Special::Rdtscp => &[0x0f, 0x01, 0xf9],
        };
        // The address is in rdi on x86-64, on the stack on i686, whose edi
        // is the caller's: push rbx; push edi, mov edi, [esp + 12].
        let mut code = vec![0x53];
        if !wide {
            code.extend([0x57, 0x8b, 0x7c, 0x24, 0x0c]);
        }
        // mov eax, [rdi]; mov ecx, [rdi + 8].
        code.extend([0x8b, 0x07, 0x8b, 0x4f, 0x08]);
        code.extend(instruction);
        // mov [rdi], eax; mov [rdi + 4], ebx; mov [rdi + 8], ecx;
        // mov [rdi + 12], edx.
        code.extend([0x89, 0x07, 0x89, 0x5f, 0x04, 0x89, 0x4f, 0x08, 0x89, 0x57, 0x0c]);
        if !wide {
            code.push(0x5f);
        }
        code.extend([0x5b, 0xc3]);
        code
    }
}

/// Those of the functions the module calls and does not define, for x86-64
/// (`wide`) or i686.
pub fn functions(module: &Module, wide: bool) -> Vec<CompiledFunction> {
    let called = |f: &str| {
        let calls = |i: &Inst| matches!(i, Inst::Call(name, ..) if name == f);
        module.functions.iter().flat_map(|f| &f.insts).any(|d| calls(&d.inst)) && !module.defines(f)
    };
    let compiled = |name: &str, code: Vec<u8>| CompiledFunction {
        name: name.into(),
        linkage: Linkage::Local,
        code,
        relocs: vec![],
        align: 16,
        thumb: false,
    };
    let mut out = vec![];
    if called(BREAKPOINT) {
        out.push(compiled(BREAKPOINT, vec![0xcc, 0xc3]));
    }
    for special in Special::ALL {
        if called(special.function()) {
            out.push(compiled(special.function(), special.code(wide)));
        }
    }
    out
}
