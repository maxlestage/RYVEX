//! The backends RYVEX has, by architecture.

use ryvex_codegen::{Arch, Backend, Error, Result};
use ryvex_ir::Module;

/// Compiles a module: a static executable, or with `object` a relocatable
/// object; a `.wasm` module for WebAssembly.
pub fn compile(m: &Module, arch: Arch, object: bool) -> Result<Vec<u8>> {
    match (arch, object) {
        (Arch::X86_64, false) => ryvex_x64::compile_executable(m),
        (Arch::X86_64, true) => ryvex_codegen::elf::write_object(&ryvex_x64::X64.compile(m)?),
        (a, _) => Err(Error(format!("the {} backend is not in this build of ryvex", a.name()))),
    }
}
