//! The facade: parse, verify, interpret, compile and JIT a module in one call.

use crate::plugin::{FnPass, Origin, Pass, Registry, run_checked};
use crate::{Error, Result};
use ryvex_codegen::Arch;
use ryvex_ir::interp::Outcome;
use ryvex_ir::{ByteOrder, Module};
use ryvex_jit::Jit;
use ryvex_opt::Level;
use std::sync::Arc;

/// Instructions the interpreter runs at most in [`interpret`].
const FUEL: u64 = 1_000_000_000;

/// Reads a module in the text format and verifies it.
///
/// ```
/// let m = ryvex_sdk::parse("export fn @one() -> i64 {\nb0:\n  v0:i64 = iconst 1\n  ret v0\n}\n")?;
/// assert_eq!(m.functions[0].name, "one");
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
pub fn parse(text: &str) -> Result<Module> {
    let m = ryvex_ir::parse::module(text)?;
    ryvex_ir::verify::module(&m)?;
    Ok(m)
}

/// Checks that a module is well formed.
pub fn verify(module: &Module) -> Result<()> {
    Ok(ryvex_ir::verify::module(module)?)
}

/// Runs `entry` in the reference interpreter with integer arguments (the bits
/// of floats for float parameters), within a budget of a billion instructions.
///
/// ```
/// let m = ryvex_sdk::parse("export fn @inc(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1\n  v2:i64 = add v0, v1\n  ret v2\n}\n")?;
/// assert_eq!(ryvex_sdk::interpret(&m, "inc", &[41])?.code, 42);
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
pub fn interpret(module: &Module, entry: &str, args: &[u64]) -> Result<Outcome> {
    ryvex_ir::verify::module(module)?;
    Ok(ryvex_ir::interp::run(module, entry, args, FUEL)?)
}

/// Compiles a module, as it is, into the memory of this process (x86-64
/// hosts and AArch64 Linux). Use [`Compiler::jit`] to optimize it first.
///
/// ```
/// let m = ryvex_sdk::parse("export fn @twice(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = add v0, v0\n  ret v1\n}\n")?;
/// if ryvex_sdk::jit::host_supported() {
///     let jit = ryvex_sdk::jit(&m)?;
///     // SAFETY: @twice takes an i64 and returns an i64.
///     let twice: extern "C" fn(i64) -> i64 = unsafe { jit.get("twice") }.unwrap();
///     assert_eq!(twice(21), 42);
/// }
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
pub fn jit(module: &Module) -> Result<Jit> {
    ryvex_ir::verify::module(module)?;
    Ok(Jit::new(module)?)
}

/// What [`Compiler::compile`] writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Output {
    /// A static Linux executable; the module defines `main`.
    #[default]
    Executable,
    /// A relocatable ELF object, for a system linker.
    Object,
}

/// Compiles modules: optimizes them at a [`Level`], runs passes of your own
/// (or of plugins) after the optimizer, then generates code for an [`Arch`].
///
/// Every pass of your own is checked: the verifier runs after it on each
/// function, and a pass that breaks the IR or panics is reported by name.
///
/// ```
/// use ryvex_sdk::prelude::*;
///
/// let m = ryvex_sdk::parse("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 6\n  v1:i64 = iconst 7\n  v2:i64 = mul v0, v1\n  ret v2\n}\n")?;
/// let exe = Compiler::new().opt(Level::O2).target(Arch::Riscv64).compile(&m)?;
/// assert_eq!(&exe[..4], b"\x7fELF");
/// let wasm = Compiler::new().target(Arch::Wasm32).compile(&m)?;
/// assert_eq!(&wasm[..4], b"\0asm");
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
#[derive(Clone)]
pub struct Compiler {
    level: Level,
    arch: Arch,
    output: Output,
    passes: Vec<(Arc<dyn Pass>, Origin)>,
}

impl Default for Compiler {
    fn default() -> Compiler {
        Compiler::new()
    }
}

impl std::fmt::Debug for Compiler {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let passes: Vec<&str> = self.passes.iter().map(|p| p.0.name()).collect();
        f.debug_struct("Compiler")
            .field("level", &self.level)
            .field("arch", &self.arch)
            .field("output", &self.output)
            .field("passes", &passes)
            .finish()
    }
}

impl Compiler {
    /// `O2`, for the architecture of this machine (x86-64 when RYVEX does not
    /// know it), writing an executable.
    pub fn new() -> Compiler {
        Compiler {
            level: Level::O2,
            arch: Arch::host().unwrap_or(Arch::X86_64),
            output: Output::Executable,
            passes: vec![],
        }
    }

    /// How hard the optimizer works.
    pub fn opt(mut self, level: Level) -> Compiler {
        self.level = level;
        self
    }

    /// The architecture to generate code for.
    pub fn target(mut self, arch: Arch) -> Compiler {
        self.arch = arch;
        self
    }

    /// An executable or an object; WebAssembly always gives a `.wasm` module.
    pub fn output(mut self, output: Output) -> Compiler {
        self.output = output;
        self
    }

    /// Adds a pass of the program, run on every function after the optimizer,
    /// after the passes added before it.
    pub fn pass(mut self, pass: impl Pass + 'static) -> Compiler {
        self.passes.push((Arc::new(pass), Origin::Program));
        self
    }

    /// Adds passes of a registry by name (passes of plugins included), in this
    /// order, after the passes added before.
    pub fn passes_from<S: AsRef<str>>(mut self, registry: &Registry, names: &[S]) -> Result<Compiler> {
        for name in names {
            let name = name.as_ref();
            let (pass, origin) = registry.get(name).ok_or_else(|| registry.unknown(name))?;
            self.passes.push((pass, origin.clone()));
        }
        Ok(self)
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// Verifies the module, optimizes it for the data layout of the target
    /// (its byte order, the width of its pointers), then runs the passes
    /// added, each one checked by the verifier.
    pub fn optimize(&self, module: &mut Module) -> Result<()> {
        ryvex_ir::verify::module(module)?;
        let layout = self.arch.data_layout();
        ryvex_opt::optimize_for(module, self.level, layout);
        // The `gvn` of the registry is the one of 64-bit little-endian
        // targets.
        let gvn = ryvex_opt::function_passes_for(layout)
            .into_iter()
            .find(|p| p.0 == "gvn")
            .map(|(name, run)| FnPass::new(name, run));
        for (pass, origin) in &self.passes {
            let other = layout != ryvex_ir::DataLayout::LP64 && *origin == Origin::Builtin && pass.name() == "gvn";
            let pass: &dyn Pass = match &gvn {
                Some(gvn) if other => gvn,
                _ => pass.as_ref(),
            };
            for f in &mut module.functions {
                run_checked(pass, origin, f)?;
            }
        }
        if !self.passes.is_empty() {
            ryvex_ir::verify::module(module)?;
        }
        Ok(())
    }

    /// Optimizes a copy of the module and compiles it: an executable or an
    /// object (see [`Output`]), or a `.wasm` module for WebAssembly.
    pub fn compile(&self, module: &Module) -> Result<Vec<u8>> {
        let mut m = module.clone();
        self.optimize(&mut m)?;
        let _layout = ryvex_codegen::layout::scoped(self.layout());
        let bytes = match (self.arch, self.output) {
            (Arch::X86_64, Output::Executable) => ryvex_x64::compile_executable(&m)?,
            (Arch::Aarch64, Output::Executable) => ryvex_a64::compile_executable(&m)?,
            (Arch::Riscv64, Output::Executable) => ryvex_rv64::compile_executable(&m)?,
            (Arch::Loongarch64, Output::Executable) => ryvex_la64::compile_executable(&m)?,
            (Arch::Ppc64le, Output::Executable) => ryvex_ppc64::compile_executable(&m)?,
            (Arch::Mips64el, Output::Executable) => ryvex_mips64::compile_executable(&m)?,
            (Arch::S390x, Output::Executable) => ryvex_s390x::compile_executable(&m)?,
            (Arch::Mips64, Output::Executable) => ryvex_mips64::compile_executable_in(ByteOrder::Big, &m)?,
            (Arch::Ppc64, Output::Executable) => ryvex_ppc64::compile_executable_in(ByteOrder::Big, &m)?,
            (Arch::Sparc64, Output::Executable) => ryvex_sparc64::compile_executable(&m)?,
            (Arch::I686, Output::Executable) => ryvex_x86::compile_executable(&m)?,
            (Arch::Riscv32, Output::Executable) => ryvex_rv32::compile_executable(&m)?,
            (Arch::Armv7, Output::Executable) => ryvex_armv7::compile_executable(&m)?,
            (Arch::Wasm32, _) => ryvex_wasm::compile_module(&m)?,
            (arch, Output::Object) => {
                let backend = crate::backend::for_arch(arch).expect("every native architecture has a backend");
                ryvex_codegen::elf::write_object(&backend.compile(&m)?)?
            }
        };
        Ok(bytes)
    }

    /// Optimizes a copy of the module and compiles it into the memory of this
    /// process (x86-64 hosts and AArch64 Linux; the target is not used).
    pub fn jit(&self, module: &Module) -> Result<Jit> {
        let mut m = module.clone();
        self.optimize(&mut m)?;
        Ok(Jit::new(&m)?)
    }

    /// The machine code of a module for the target, before linking.
    pub fn object(&self, module: &Module) -> Result<ryvex_codegen::Object> {
        let mut m = module.clone();
        self.optimize(&mut m)?;
        let backend = crate::backend::for_arch(self.arch)
            .ok_or_else(|| Error::Codegen(format!("{} has no object form", self.arch.name())))?;
        Ok(ryvex_codegen::layout::with(self.layout(), || backend.compile(&m))?)
    }

    /// The layout of the code at the level of the optimizer: the loops
    /// aligned unless at `O0` (see [`ryvex_codegen::layout`]).
    fn layout(&self) -> ryvex_codegen::layout::Layout {
        let level = match self.level {
            Level::O0 => 0,
            Level::O1 => 1,
            Level::O2 => 2,
        };
        ryvex_codegen::layout::Layout::for_level(level, None).expect("no option")
    }
}
