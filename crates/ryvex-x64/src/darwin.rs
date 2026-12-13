//! macOS on x86-64: the System V calling convention, as on Linux, `al`
//! included before calls that may take variable arguments. What changes:
//!
//! - The address of a symbol the module does not define is read from the
//!   global offset table: the symbol may be in another image (libSystem),
//!   and Mach-O has no copy of a variable of a library in the executable.
//! - `sys` operations call libSystem, and the program starts at `main` (see
//!   [`ryvex_codegen::darwin`]).

use crate::inst::Inst;
use crate::{X64, compile_function_with, defined_symbols};
use ryvex_codegen::{Arch, Backend, Error, Object, Os, Result, ld64, macho};
use ryvex_ir::Module;

/// Compiles a module for macOS.
pub fn compile(module: &Module) -> Result<Object> {
    if let Some(f) = module.functions.iter().find(|f| f.uses_swift()) {
        return Err(Error(format!(
            "@{}: the Swift convention is compiled for x86-64 Linux only, not for macOS",
            f.name
        )));
    }
    for f in &module.functions {
        ryvex_codegen::unwind::refuse(f, "macOS")?;
    }
    let module = ryvex_codegen::darwin::prepare(module)?;
    let defined = defined_symbols(&module);
    // The code of each function is kept between builds.
    let reuse = ryvex_codegen::reuse::Reuse::new(&module, "x86_64-macos");
    let functions = module
        .functions
        .iter()
        .map(|f| {
            reuse.plain(f, || {
                compile_function_with(f, &|name| defined.contains(name), &|lowered| {
                    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
                        if let Inst::LeaSym { dst, sym } = inst
                            && !defined.contains(sym.as_str())
                        {
                            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
                        }
                    }
                })
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Object { arch: Arch::X86_64, os: Os::Macos, functions, data: module.data.clone() })
}

/// Compiles a module that defines `main` into an executable for macOS on
/// x86-64: the object is written by RYVEX, and linked with libSystem by
/// `ld64.lld` (see [`ryvex_codegen::ld64`]).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    if module.function("main").is_none() {
        return Err(Error("no main function".into()));
    }
    let obj = X64.compile_for(module, Os::Macos)?;
    ld64::link_executable(Arch::X86_64, &[macho::write_object(&obj)?])
}
