//! The assembler of RYVEX, for inline assembly: what the backends of x86-64,
//! i686 and AArch64 make of [`ryvex_ir::Asm`].
//!
//! - [`constraints`] reads the constraints of GNU C and those LLVM writes.
//!   The front-ends choose with it what each operand is in the IR.
//! - [`assign`] gives a register to each operand of a statement.
//! - [`template`] writes the operands in the text.
//! - [`statement`] does it for a statement of the IR, for the backends.
//! - [`assemble`] encodes the text: bytes, and relocations to the symbols it
//!   names.
//!
//! Real headers and programs use a small part of the instructions there
//! are. Those are here, by tables; any other is refused by its name, as is
//! an operand an instruction does not take. The tests compare the bytes of
//! thousands of forms with those of the assemblers of the system.

pub mod assign;
pub mod constraints;
pub mod statement;
pub mod template;

mod a64;
mod source;
mod x86;

use ryvex_codegen::{Arch, CodeReloc};
use source::Syntax;

/// The machines whose assembly is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    I686,
    Aarch64,
}

impl Machine {
    pub fn of(arch: Arch) -> Option<Machine> {
        match arch {
            Arch::X86_64 => Some(Machine::X86_64),
            Arch::I686 => Some(Machine::I686),
            Arch::Aarch64 => Some(Machine::Aarch64),
            _ => None,
        }
    }

    pub fn is_x86(self) -> bool {
        self != Machine::Aarch64
    }
}

/// Whether `name` is a condition of the flags (`z` or `ae` on x86, `eq` or
/// `cs` on AArch64).
pub fn is_condition(machine: Machine, name: &str) -> bool {
    if machine.is_x86() { x86::condition(name).is_some() } else { a64::condition(name).is_some() }
}

/// The code of a text.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Code {
    pub bytes: Vec<u8>,
    /// From the start of the bytes.
    pub relocs: Vec<CodeReloc>,
    /// The labels another module could name (not `.L...` nor digits), and
    /// where they are.
    pub labels: Vec<(String, u32)>,
}

/// Encodes a text without operands left in it, that will be at the offset
/// `base` of its function (which the alignments of the text count from).
pub fn assemble(machine: Machine, intel: bool, text: &str, base: u32) -> Result<Code, String> {
    let mut syntax: Box<dyn Syntax> = match machine {
        Machine::X86_64 => Box::new(x86::X86::new(true, intel)),
        Machine::I686 => Box::new(x86::X86::new(false, intel)),
        Machine::Aarch64 => Box::new(a64::A64),
    };
    let src = source::read(text, &mut *syntax)?;
    source::layout(&src, base, &*syntax)
}
