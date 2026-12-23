//! macOS on x86-64: the System V calling convention, as on Linux, `al`
//! included before calls that may take variable arguments. What changes:
//!
//! - The address of a symbol the module does not define is read from the
//!   global offset table: the symbol may be in another image (libSystem),
//!   and Mach-O has no copy of a variable of a library in the executable.
//! - `sys` operations call libSystem, and the program starts at `main` (see
//!   [`ryvex_codegen::darwin`]).
//! - The unwinding tables are those of Mach-O ([`ryvex_codegen::macho_unwind`]):
//!   an entry of compact unwinding information per function. The frame of
//!   every function is one the `RBP_FRAME` mode describes: rbp pushed, then
//!   the registers saved at rbp - 8, rbp - 16... (at most five, rbx and r12
//!   to r15), the encoding giving their number and order.

use crate::inst::Inst;
use crate::{X64, compile_function_unwind, defined_symbols};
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
    let lowered = ryvex_codegen::weak::addresses_in_memory(module);
    let module = ryvex_codegen::darwin::prepare(&lowered)?;
    let defined = defined_symbols(&module);
    // The definitions the linker takes one of, whose address is read from
    // the global offset table: that of another image of the process may be
    // the one of the program.
    let shared = ryvex_codegen::weak::shared(&module);
    // The code of each function is kept between builds, with what the
    // unwinder needs of it.
    let reuse = ryvex_codegen::reuse::Reuse::new(&module, "x86_64-macos");
    let callees = crate::lower::Callees::of(&module);
    let (functions, unwind): (Vec<_>, Vec<_>) = module
        .functions
        .iter()
        .map(|f| {
            reuse.unwinding(f, || {
                compile_function_unwind(
                    f,
                    &|name| defined.contains(name),
                    &callees,
                    &|lowered| {
                        for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
                            if let Inst::LeaSym { dst, sym } = inst
                                && (!defined.contains(sym.as_str()) || shared.contains(sym.as_str()))
                            {
                                *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
                            }
                        }
                    },
                    Os::Macos,
                )
            })
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let mut data = module.data.clone();
    data.extend(ryvex_codegen::macho_unwind::tables(Arch::X86_64, &functions, &unwind)?);
    let mut functions = functions;
    functions.extend(crate::helpers::sysv_calls(&module));
    functions.extend(crate::helpers::atomics(&module));
    functions.extend(crate::helpers::tls_functions_of(&module, crate::helpers::tls_access_macos));
    Ok(Object::of(&module, Arch::X86_64, Os::Macos, functions, data))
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
