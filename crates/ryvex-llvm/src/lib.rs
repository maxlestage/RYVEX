//! LLVM IR for RYVEX: reads textual LLVM IR (`.ll`) and translates it into a
//! module of the RYVEX IR, so that every language with an LLVM front-end (C
//! and C++ through clang, Rust, Swift, Zig, Fortran...) is compiled by RYVEX's
//! own optimizer and backends. LLVM's code generator is not used.
//!
//! The front-ends that write LLVM IR have already lowered their calling
//! conventions for one target (`byval`, `sret`, `{ i64, i64 }` results, the
//! layout of `va_list`): the IR is imported for that target only, the one its
//! `target triple` names.
//!
//! ```text
//! clang -O2 -S -emit-llvm prog.c -o prog.ll
//! swiftc -O -emit-ir prog.swift -o prog.ll
//! ```
//!
//! Swift (x86-64 only): functions and calls `swiftcc` become those of the
//! Swift convention of the IR ([`ryvex_ir::Conv::Swift`]), where the context
//! (`swiftself`) and the error (`swifterror`) have registers of their own.
//! The tables of the Swift runtime keep their sections and their relative
//! pointers (32-bit distances, [`ryvex_ir::RelocForm::Rel32`]); the address of
//! a symbol of the Swift libraries is read from an object of the module. The
//! object links with `swiftc prog.o -Xclang-linker -no-pie`. Asynchronous
//! functions (`swifttailcc`, `swiftasync`) are refused.
//!
//! Exceptions (C++, Rust with `panic=unwind`): `invoke`, `landingpad`,
//! `resume`, the `personality` of a function and `llvm.eh.typeid.for` become
//! the calls that may unwind of the IR ([`ryvex_ir::Term::Invoke`],
//! [`ryvex_ir::Inst::LandingPad`]). A phi of a landing block becomes a slot
//! of the frame, written before each call that unwinds to the block. The
//! backends for x86-64, AArch64 and RISC-V Linux write the tables the
//! unwinder of the system reads. The funclets of Windows (`catchswitch`,
//! `catchpad`, `cleanuppad`...) are refused.
//!
//! An `alloca` of a size known only when the program runs takes its memory
//! from `malloc`, and gives it back at `llvm.stackrestore` and when its
//! function returns or resumes an exception; a function an exception leaves
//! without a landing pad does not give it back.
//!
//! ```no_run
//! let text = std::fs::read_to_string("prog.ll").unwrap();
//! let module = ryvex_llvm::import(&text, ryvex_llvm::Arch::X86_64).unwrap();
//! ```
//!
//! Values: `i1` is an `i8` holding 0 or 1; integers of other widths up to 64
//! bits live in the next RYVEX integer, their upper bits cleared; `i128` is a
//! pair of `i64`. Aggregates and vectors are taken apart into their scalar
//! elements (leaves), which `extractvalue`, `insertvalue`, `extractelement`...
//! pick and replace; in memory they have the layout of the target.

pub mod layout;
pub mod llvm;
pub mod translate;

mod abi;
mod consts;
mod intrinsics;
mod lexer;
mod parser;

pub use ryvex_codegen::Arch;

use std::fmt;

/// An error, with the line of the text it is about (0 when it is about the
/// module as a whole).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub line: u32,
    pub message: String,
}

impl Error {
    pub fn new(line: u32, message: impl Into<String>) -> Error {
        Error { line, message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.line > 0 { write!(f, "line {}: {}", self.line, self.message) } else { f.write_str(&self.message) }
    }
}

impl std::error::Error for Error {}

/// Parses the text of a module of LLVM IR.
pub fn parse(text: &str) -> Result<llvm::Module, Error> {
    parser::parse(text)
}

/// Translates a module of LLVM IR into the RYVEX IR, for `target`.
pub fn translate(module: &llvm::Module, target: Arch) -> Result<ryvex_ir::Module, Error> {
    translate::module(module, target)
}

/// Parses and translates: [`parse`], then [`translate`].
pub fn import(text: &str, target: Arch) -> Result<ryvex_ir::Module, Error> {
    translate(&parse(text)?, target)
}

/// The architecture a target triple names (`x86_64-unknown-linux-gnu`...).
pub fn triple_arch(triple: &str) -> Option<Arch> {
    let arch = triple.split('-').next()?;
    match arch {
        "x86_64" | "amd64" => Some(Arch::X86_64),
        "aarch64" | "arm64" => Some(Arch::Aarch64),
        "riscv64" => Some(Arch::Riscv64),
        "wasm32" => Some(Arch::Wasm32),
        _ => None,
    }
}
