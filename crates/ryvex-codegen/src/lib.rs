//! What every RYVEX backend shares: the object model (machine code,
//! relocations, data), the register allocator, the preparation of the IR for
//! instruction selection, and the writers of ELF objects and executables.

pub mod elf;
pub mod prepare;
pub mod regalloc;
pub mod runtime;

use ryvex_ir::{Data, Linkage};

/// The instruction sets RYVEX generates code for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
    Wasm32,
}

impl Arch {
    pub const ALL: [Arch; 4] = [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Wasm32];

    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
            Arch::Riscv64 => "riscv64",
            Arch::Wasm32 => "wasm32",
        }
    }

    pub fn from_name(s: &str) -> Option<Arch> {
        match s {
            "x86_64" | "x86-64" | "amd64" => Some(Arch::X86_64),
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            "riscv64" | "riscv64gc" => Some(Arch::Riscv64),
            "wasm32" | "wasm" => Some(Arch::Wasm32),
            _ => None,
        }
    }

    /// The architecture of the machine running this program.
    pub fn host() -> Option<Arch> {
        Arch::from_name(std::env::consts::ARCH)
    }
}

/// How the address of a symbol is written into code or data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelocKind {
    /// 8 bytes: the absolute address.
    Abs64,
    /// 4 bytes: the address minus the address of the field (x86-64
    /// `lea [rip + ...]`; the addend usually is -4).
    PcRel32,
    /// 4 bytes, as `PcRel32`, of an x86-64 `call`: the symbol is a function,
    /// which a system linker may reach through a PLT entry.
    Call32,
    /// AArch64 `bl`: 26 bits of words, relative.
    A64Call26,
    /// AArch64 `adrp`: the 4 KiB page, relative, 21 bits.
    A64AdrPage21,
    /// AArch64 `add` after `adrp`: the low 12 bits.
    A64AddLo12,
    /// RISC-V `auipc` + `jalr` pair for a call.
    RvCall,
    /// RISC-V `auipc`: the high 20 bits of a relative address.
    RvPcrelHi20,
    /// RISC-V `addi` after `auipc`: the low 12 bits; the symbol of the
    /// relocation is the `auipc`, located by its offset in `addend`.
    RvPcrelLo12I,
}

/// A place in code or data that receives the address of a symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeReloc {
    pub offset: u32,
    pub kind: RelocKind,
    pub symbol: String,
    pub addend: i64,
}

/// A function in machine code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledFunction {
    pub name: String,
    pub linkage: Linkage,
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub align: u32,
}

/// A module in machine code, ready for an object file or the linker.
#[derive(Clone, Debug, PartialEq)]
pub struct Object {
    pub arch: Arch,
    pub functions: Vec<CompiledFunction>,
    pub data: Vec<Data>,
}

impl Object {
    pub fn code_size(&self) -> usize {
        self.functions.iter().map(|f| f.code.len()).sum()
    }
}

/// An error of code generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<ryvex_ir::Error> for Error {
    fn from(e: ryvex_ir::Error) -> Error {
        Error(e.message)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A backend: compiles a whole module to machine code.
pub trait Backend {
    fn arch(&self) -> Arch;
    fn compile(&self, module: &ryvex_ir::Module) -> Result<Object>;
}

/// Appends little-endian integers to code.
pub trait Emit {
    fn u8(&mut self, x: u8);
    fn u16(&mut self, x: u16);
    fn u32(&mut self, x: u32);
    fn u64(&mut self, x: u64);
}

impl Emit for Vec<u8> {
    fn u8(&mut self, x: u8) {
        self.push(x)
    }
    fn u16(&mut self, x: u16) {
        self.extend_from_slice(&x.to_le_bytes())
    }
    fn u32(&mut self, x: u32) {
        self.extend_from_slice(&x.to_le_bytes())
    }
    fn u64(&mut self, x: u64) {
        self.extend_from_slice(&x.to_le_bytes())
    }
}
