//! The RYVEX SDK: the stable entry point for programs built on RYVEX.
//!
//! The SDK gathers the crates of RYVEX behind a few modules, so that a program
//! depends on one crate and on one set of names:
//!
//! - [`ir`]: the SSA intermediate representation, its [`Builder`](ir::Builder),
//!   its text format ([`ir::parse`], [`ir::print`]), the verifier
//!   ([`ir::verify`]) and the reference interpreter ([`ir::interp`]);
//! - [`opt`]: the optimizer, its levels and its passes;
//! - [`codegen`]: what the backends share (the architectures, objects, ELF);
//! - [`backend`]: the x86-64, AArch64, RISC-V, LoongArch, PowerPC, MIPS, s390x,
//!   SPARC and WebAssembly backends;
//! - [`jit`](mod@jit): compiling a module into the memory of the running process;
//! - [`plugin`]: passes of your own, in the program or in a plugin library
//!   loaded at run time.
//!
//! Above them, a small facade covers what most programs do: [`parse`] and
//! [`verify`] a module, [`interpret`] it, compile it with a [`Compiler`], or
//! run it in the JIT with [`jit()`]. Every function of the facade returns the
//! one [`Error`] of the SDK.
//!
//! # Example
//!
//! A function built with the [`Builder`](ir::Builder), optimized, interpreted
//! and compiled for AArch64:
//!
//! ```
//! use ryvex_sdk::prelude::*;
//!
//! // export fn @main() -> i64: 6 * 7, through a function of one parameter.
//! let mut times7 = Function::new("times7", vec![Type::I64], Some(Type::I64));
//! let mut b = Builder::new(&mut times7);
//! let x = b.params()[0];
//! let seven = b.iconst(Type::I64, 7);
//! let r = b.bin(BinOp::Mul, x, seven);
//! b.ret(Some(r));
//!
//! let mut main = Function::new("main", vec![], Some(Type::I64));
//! let mut b = Builder::new(&mut main);
//! let six = b.iconst(Type::I64, 6);
//! let r = b.call("times7", vec![six], Some(Type::I64));
//! b.ret(Some(r));
//!
//! let module = Module { functions: vec![times7, main], data: vec![], ..Default::default() };
//! ryvex_sdk::verify(&module)?;
//! assert_eq!(ryvex_sdk::interpret(&module, "main", &[])?.code, 42);
//!
//! let elf = Compiler::new().opt(Level::O2).target(Arch::Aarch64).compile(&module)?;
//! assert_eq!(&elf[..4], b"\x7fELF");
//! # Ok::<(), ryvex_sdk::Error>(())
//! ```
//!
//! # Stability
//!
//! The names re-exported here are the ones RYVEX keeps stable within a minor
//! version of the SDK ([`VERSION`]). The crates behind them may change more
//! freely: depend on `ryvex-sdk`, not on them.

mod compiler;
mod error;
pub mod plugin;

pub use compiler::{Compiler, Output, interpret, jit, parse, verify};
pub use error::{Error, Result};

/// The version of the SDK.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The intermediate representation: types, instructions, functions, modules,
/// and the tools on them.
pub mod ir {
    pub use ryvex_ir::{
        Alias, BinOp, Block, BlockData, Builder, CastOp, Data, Error, FCond, FmaOp, Function, ICond, Inst, InstData,
        Linkage, Module, Reloc, RelocForm, Result, SysOp, Term, Type, UnOp, Value, Wrap,
    };
    pub use ryvex_ir::{analysis, builder, interp, parse, print, verify};
}

/// The optimizer: levels, the whole pipeline, and each pass alone.
pub mod opt {
    pub use ryvex_opt::{
        FUNCTION_PASSES, Level, Pass as FunctionPass, optimize, optimize_for, optimize_function, optimize_function_for,
    };
    pub use ryvex_opt::{
        aliases, compact, dce, fold, globaldce, gvn, inline, licm, mem2reg, sccp, simplify_cfg, unroll,
    };
}

/// What the backends share: architectures, the object model, ELF files.
pub mod codegen {
    pub use ryvex_codegen::{
        Abi, Arch, Backend, CodeReloc, CompiledFunction, Error, Object, Os, RelocKind, Result, Target,
    };
    pub use ryvex_codegen::{elf, runtime};
}

/// The backends, one module per architecture.
pub mod backend {
    use ryvex_codegen::{Arch, Backend};

    /// x86-64: System V calls, Linux executables.
    pub mod x64 {
        pub use ryvex_x64::{X64, compile_executable, compile_function};
    }

    /// AArch64: AAPCS64 calls, Linux executables.
    pub mod a64 {
        pub use ryvex_a64::{A64, compile_executable, compile_function};
    }

    /// RISC-V 64 (RV64GC): LP64D calls, Linux executables.
    pub mod rv64 {
        pub use ryvex_rv64::{Rv64, compile_executable, compile_function};
    }

    /// LoongArch64 (LA64): LP64D calls, Linux executables.
    pub mod la64 {
        pub use ryvex_la64::{La64, compile_executable, compile_function};
    }

    /// PowerPC64 (POWER8 and later), little-endian and big-endian: ELFv2
    /// calls, Linux executables. The functions without a byte order are
    /// those of the little-endian target. [`Ppc64Elfv1`](ryvex_ppc64::Ppc64Elfv1)
    /// writes objects of big-endian PowerPC64 in the ELFv1 of glibc, for GNU
    /// ld.
    pub mod ppc64 {
        pub use ryvex_ppc64::{
            Ppc64, Ppc64Elfv1, Ppc64be, compile_executable, compile_executable_in, compile_function,
            compile_function_in,
        };
    }

    /// MIPS64 (release 2), little-endian and big-endian: n64 calls, Linux
    /// executables. The functions without a byte order are those of the
    /// little-endian target.
    pub mod mips64 {
        pub use ryvex_mips64::{
            Mips64, Mips64el, compile_executable, compile_executable_in, compile_function, compile_function_in,
        };
    }

    /// s390x (z/Architecture, big-endian): the calls of its ELF ABI, Linux
    /// executables.
    pub mod s390x {
        pub use ryvex_s390x::{S390x, compile_executable, compile_function};
    }

    /// SPARC64 (SPARC V9, big-endian): the calls of its ELF ABI, Linux
    /// executables.
    pub mod sparc64 {
        pub use ryvex_sparc64::{Sparc64, compile_executable, compile_function};
    }

    /// WebAssembly: `.wasm` modules.
    pub mod wasm {
        pub use ryvex_wasm::compile_module;
    }

    /// The backend that compiles a module into an [`Object`](ryvex_codegen::Object)
    /// for `arch`; `None` for WebAssembly, which writes whole modules only
    /// ([`wasm::compile_module`]).
    pub fn for_arch(arch: Arch) -> Option<&'static dyn Backend> {
        match arch {
            Arch::X86_64 => Some(&ryvex_x64::X64),
            Arch::Aarch64 => Some(&ryvex_a64::A64),
            Arch::Riscv64 => Some(&ryvex_rv64::Rv64),
            Arch::Loongarch64 => Some(&ryvex_la64::La64),
            Arch::Ppc64le => Some(&ryvex_ppc64::Ppc64),
            Arch::Mips64el => Some(&ryvex_mips64::Mips64el),
            Arch::S390x => Some(&ryvex_s390x::S390x),
            Arch::Mips64 => Some(&ryvex_mips64::Mips64),
            Arch::Ppc64 => Some(&ryvex_ppc64::Ppc64be),
            Arch::Sparc64 => Some(&ryvex_sparc64::Sparc64),
            Arch::I686 => Some(&ryvex_x86::I686),
            Arch::Riscv32 => Some(&ryvex_rv32::Rv32),
            Arch::Armv7 => Some(&ryvex_armv7::Armv7),
            Arch::Wasm32 => None,
        }
    }
}

/// The just-in-time compiler: a module becomes machine code in the memory
/// of this process, on x86-64 hosts and on AArch64 Linux
/// ([`host_supported`](jit::host_supported)).
pub mod jit {
    pub use ryvex_jit::{Error, Jit, JitBuilder, host_supported};
}

/// What most programs use, in one `use ryvex_sdk::prelude::*`.
pub mod prelude {
    pub use crate::codegen::Arch;
    pub use crate::ir::{
        BinOp, Block, Builder, CastOp, FCond, Function, ICond, Inst, Module, Term, Type, UnOp, Value, Wrap,
    };
    pub use crate::opt::Level;
    pub use crate::plugin::{FnPass, Pass, Plugin, Registry};
    pub use crate::{Compiler, Error, Output};
}
