//! The RYVEX debugger.
//!
//! Four parts:
//!
//! - [`Debugger`]: source-level debugging of a `.ry-ir` file on the reference
//!   interpreter, driven by a line-oriented command protocol (`break`, `run`,
//!   `step`, `next`, `finish`, `print`, `backtrace`, `x`, `list`...). [`repl`]
//!   puts it on a terminal.
//! - [`dwarf`]: DWARF information for the native executables of every ELF
//!   backend (x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 and MIPS64
//!   in both byte orders, s390x, SPARC64, i686, RISC-V 32, ARMv7), so that a
//!   debugger shows the lines of the `.ry-ir` file: a writer of
//!   `.debug_line`, `.debug_info`, `.debug_abbrev`, `.debug_str`,
//!   `.debug_line_str`, `.debug_loclists` and `.debug_frame` for both ELF
//!   classes and byte orders, and [`native::executable_with`], which
//!   compiles a module with any backend and adds them from the map of the
//!   code each backend gives ([`ryvex_codegen::srcmap`]). The values of the
//!   IR are variables: a debugger prints `v7` where it is, in a register
//!   or a spill slot; the call frame information lets it find each caller.
//! - [`object`]: DWARF 5 for the relocatable objects of a C compiler
//!   (`ryvex cc -g`, on every ELF backend): the lines, the functions, their
//!   parameters and variables (in the frame, or over ranges of the code in
//!   `.debug_loclists`), the variables of the unit and their C types, and
//!   `.debug_frame` for the objects without `.eh_frame`, with the
//!   relocations the linker of the system resolves.
//! - [`metadata`]: the debugging information of the metadata of LLVM IR, or of
//!   a front-end that writes the same, with the places of the code of RYVEX.
//!   It and `ryvex cc -g` read the marks for a debugger that the optimizer
//!   keeps in the functions the same way ([`marks`]).
//!
//! [`lines`] finds the line of every instruction in the text, which the parser
//! of the IR does not keep.

pub mod dwarf;
pub mod elf;
pub mod engine;
pub mod lines;
pub mod marks;
pub mod metadata;
pub mod native;
pub mod object;
pub mod session;
pub mod tree;

pub use lines::LineMap;
pub use session::Debugger;

use ryvex_ir::Module;
use std::io::{self, BufRead, Write};

/// Runs the debugger on a terminal: reads commands from `input` until `quit`
/// or the end of the input, and writes what they print to `output`.
///
/// `source` is the text `module` was read from; it gives the lines.
pub fn repl(module: &Module, source: &str, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut d = Debugger::new(module, source);
    let insts: usize = module.functions.iter().map(|f| f.size()).sum();
    writeln!(
        output,
        "RYVEX debugger: {} functions, {insts} instructions. \"help\" lists the commands.",
        module.functions.len()
    )?;
    if let Some(why) = &d.mismatch {
        writeln!(output, "(the text does not match the module: {why}; some functions have no lines)")?;
    }
    let mut lines = input.lines();
    loop {
        write!(output, "(ryvex) ")?;
        output.flush()?;
        let Some(line) = lines.next() else {
            writeln!(output)?;
            break;
        };
        let out = d.command(&line?);
        output.write_all(out.as_bytes())?;
        if d.quit_requested() {
            break;
        }
    }
    output.flush()
}
