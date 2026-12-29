//! The assembler of RYVEX, for inline assembly: what the backends of x86-64,
//! i686, AArch64 and RISC-V make of [`ryvex_ir::Asm`].
//!
//! - [`constraints`] reads the constraints of GNU C and those LLVM writes.
//!   The front-ends choose with it what each operand is in the IR.
//! - [`assign`] gives a register to each operand of a statement.
//! - [`template`] writes the operands in the text.
//! - [`statement`] does it for a statement of the IR, for the backends.
//! - [`assemble`] encodes the text: bytes, and relocations to the symbols it
//!   names.
//! - [`apart`] does it for a statement that writes in other sections.
//! - [`mod@file`] assembles a whole file, or the `asm("...")` that a C unit
//!   has out of its functions, into an [`object`] of ELF.
//!
//! Real headers and programs use a small part of the instructions there
//! are. Those are here, by tables; any other is refused by its name, as is
//! an operand an instruction does not take. The tests compare the bytes of
//! thousands of forms with those of the assemblers of the system.

pub mod apart;
pub mod assign;
pub mod constraints;
pub mod gotos;
pub mod interrupt;
pub mod naked;
pub mod statement;
pub mod template;

mod a64;
pub mod file;
pub mod object;
mod riscv;
mod source;
mod x86;

pub use riscv::Field as RiscvField;
use ryvex_codegen::cpu::{Features, current};
use ryvex_codegen::{Arch, CodeReloc};
use source::{Source, Syntax};
use std::collections::HashSet;

/// The machines whose assembly is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    I686,
    Aarch64,
    Riscv64,
    Riscv32,
}

impl Machine {
    pub fn of(arch: Arch) -> Option<Machine> {
        match arch {
            Arch::X86_64 => Some(Machine::X86_64),
            Arch::I686 => Some(Machine::I686),
            Arch::Aarch64 => Some(Machine::Aarch64),
            Arch::Riscv64 => Some(Machine::Riscv64),
            Arch::Riscv32 => Some(Machine::Riscv32),
            _ => None,
        }
    }

    pub fn is_x86(self) -> bool {
        matches!(self, Machine::X86_64 | Machine::I686)
    }

    pub fn is_riscv(self) -> bool {
        matches!(self, Machine::Riscv64 | Machine::Riscv32)
    }

    /// The bytes of an address.
    pub fn word(self) -> u32 {
        if matches!(self, Machine::I686 | Machine::Riscv32) { 4 } else { 8 }
    }
}

pub use x86::half::{Moved, half};

/// The form of 16 bits of an instruction of RISC-V, if it has one, on a
/// processor of Linux.
pub fn riscv_short(word: u32, rv32: bool) -> Option<u16> {
    let set = riscv::names::usual(rv32);
    riscv::compress::forms(word, set, rv32).first().map(|f| f.1)
}

/// The form of 16 bits of a branch of RISC-V, for a distance to fill in.
pub fn riscv_short_branch(word: u32) -> Option<u16> {
    riscv::compress::branch(word, riscv::names::ZCA)
}

/// Whether `name` is a condition of the flags (`z` or `ae` on x86, `eq` or
/// `cs` on AArch64). RISC-V has none.
pub fn is_condition(machine: Machine, name: &str) -> bool {
    match machine {
        Machine::X86_64 | Machine::I686 => x86::condition(name).is_some(),
        Machine::Aarch64 => a64::condition(name).is_some(),
        Machine::Riscv64 | Machine::Riscv32 => false,
    }
}

/// Who reads the instructions of a machine: those of a whole file, or those
/// of a statement in a function. `part`: those of the file are a part of a
/// unit in another language.
fn syntax_of(machine: Machine, intel: bool, file: bool, part: bool) -> Box<dyn Syntax> {
    match machine {
        Machine::Aarch64 => Box::new(a64::A64 { file }),
        Machine::Riscv64 | Machine::Riscv32 => {
            let place = if file && !part { riscv::Use::File } else { riscv::Use::Inside };
            Box::new(riscv::Riscv::new(machine == Machine::Riscv32, place))
        }
        _ => {
            let x86 = x86::X86::new(machine == Machine::X86_64, intel, file);
            let of_c = !file || part;
            let half = machine == Machine::I686 && of_c && current().has(Features::HALF);
            Box::new(if half { x86.half() } else { x86 })
        }
    }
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
    /// The largest alignment it asks for, which its function must have.
    pub align: u32,
}

/// Encodes a text without operands left in it, that will be at the offset
/// `base` of its function (which the alignments of the text count from).
pub fn assemble(machine: Machine, intel: bool, text: &str, base: u32) -> Result<Code, String> {
    assemble_with(machine, intel, text, base, &HashSet::new())
}

/// As [`assemble`], for a text whose operands name symbols: `known` tells
/// those that the text does not define though their names are of the kind of
/// its own labels (`.L.str.0`, the data of a string).
pub(crate) fn assemble_with(
    machine: Machine,
    intel: bool,
    text: &str,
    base: u32,
    known: &HashSet<String>,
) -> Result<Code, String> {
    let mut syntax = syntax_of(machine, intel, false, false);
    let code = source::read(text, &mut *syntax).and_then(|src| source::layout(&src, base, &*syntax));
    let code = match code {
        Err(_) if apart::is_for_file(text) => return apart::inside(machine, intel, text, base, known),
        code => code?,
    };
    match code.relocs.iter().find(|r| Source::is_local(&r.symbol) && !known.contains(&r.symbol)) {
        Some(r) => {
            let name = r.symbol.split('#').next().unwrap_or(&r.symbol);
            Err(format!("the label {name} is not defined in this assembly"))
        }
        None => Ok(code),
    }
}
