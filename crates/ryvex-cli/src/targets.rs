//! The backends RYVEX has, by architecture.

use ryvex_codegen::{Arch, Backend, Result};
use ryvex_ir::Module;

/// Compiles a module: a static executable, or with `object` a relocatable
/// object; a `.wasm` module for WebAssembly.
pub fn compile(m: &Module, arch: Arch, object: bool) -> Result<Vec<u8>> {
    match (arch, object) {
        (Arch::X86_64, false) => ryvex_x64::compile_executable(m),
        (Arch::X86_64, true) => ryvex_codegen::elf::write_object(&ryvex_x64::X64.compile(m)?),
        (Arch::Aarch64, false) => ryvex_a64::compile_executable(m),
        (Arch::Aarch64, true) => ryvex_codegen::elf::write_object(&ryvex_a64::A64.compile(m)?),
        (Arch::Riscv64, false) => ryvex_rv64::compile_executable(m),
        (Arch::Riscv64, true) => ryvex_codegen::elf::write_object(&ryvex_rv64::Rv64.compile(m)?),
        (Arch::Wasm32, _) => ryvex_wasm::compile_module(m),
    }
}
