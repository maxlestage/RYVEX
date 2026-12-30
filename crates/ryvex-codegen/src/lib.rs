//! What every RYVEX backend shares: the object model (machine code,
//! relocations, data), the register allocator, the preparation of the IR for
//! instruction selection, and the writers of ELF objects and executables.
//!
//! # The width of a pointer
//!
//! Most architectures have 64-bit addresses; i686, RISC-V 32 and ARMv7 have
//! 32-bit ones: [`Arch::pointer_bits`] says which, and [`Arch::data_layout`] gives what
//! the interpreter and the optimizer are told of the memory of the target
//! (its byte order, and that a `ptr` takes 4 bytes there; see
//! [`ryvex_ir::DataLayout`]). The IR is the same for every target: a module
//! laid out for 64-bit pointers (8-byte fields, [`ryvex_ir::RelocForm::Abs64`]
//! in its data) runs on these, where each 8-byte field holds the 4 bytes of
//! an address and 4 zeros. Their object files and executables are of class
//! 32 (`ELFCLASS32`): for i686, `EM_386` and `R_386_*` relocations in `.rel`
//! sections, the addends in the bytes they patch; for RISC-V 32, `EM_RISCV`
//! and the `R_RISCV_*` relocations of RISC-V 64 in `.rela` sections; for
//! ARMv7, `EM_ARM` and `R_ARM_*` relocations in `.rel` sections, the addends
//! in the bytes or the fields of the instructions they patch. [`elf`] writes
//! and links them as those of the 64-bit targets.
//!
//! WebAssembly is apart: its addresses are 32 bits, but its backend keeps the
//! 8 bytes of the IR for a `ptr` in memory (it widens and narrows them at
//! loads and stores), so that its layout is that of the 64-bit targets.
//!
//! An `i64` does not fit a register of i686, RISC-V 32 or ARMv7: their
//! backends keep one in a pair of 32-bit registers, and call functions they
//! add to the object for what the instruction set cannot do on such pairs
//! (division, and on RISC-V 32 and ARMv7 the conversions between `i64` and
//! floats; see [`int64`]).

pub mod aapcs64;
pub mod android;
pub mod apart;
pub mod archive;
pub mod arm;
pub mod asm;
pub mod atomics;
pub mod bits;
pub mod blend;
pub mod branch_protection;
pub mod coff;
pub mod cpu;
pub mod cut;
pub mod darwin;
pub mod divconst;
pub mod elf;
pub mod fields;
pub mod flags;
pub mod fma;
pub mod frame;
pub mod frame_pointer;
pub mod freebsd;
pub mod half;
pub mod halves;
pub mod int128;
pub mod int64;
pub mod layout;
pub mod ld64;
pub mod linkopt;
pub mod listing;
pub mod low32;
pub mod macho;
pub mod macho_unwind;
pub mod mingw;
pub mod msvcrt;
pub mod nonzero;
pub mod opt_goal;
pub mod overalign;
pub mod overflow;
pub mod pairs;
pub mod pe;
pub mod pic;
pub mod prepare;
pub mod products;
pub mod quad;
pub mod realign;
pub mod red_zone;
pub mod regalloc;
pub mod reread;
pub mod results;
pub mod reuse;
pub mod rounding;
pub mod runtime;
pub mod s390x_quad;
pub mod scaled;
pub mod speculation;
pub mod srcmap;
pub mod stack_probes;
pub mod stack_protector;
pub mod switches;
pub mod sysv;
pub mod threads;
pub mod thumb;
pub mod tls;
pub mod unaligned;
pub mod unwind;
pub mod wasm;
pub mod weak;
pub mod whole;
pub mod windows;
pub mod x86_insts;
pub mod x87;
pub mod zero_regs;

use ryvex_ir::{Addressing, Alias, ByteOrder, Data, DataLayout, Ifunc, Linkage, Selects, Used, Vectors};

/// The instruction sets RYVEX generates code for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
    Loongarch64,
    /// PowerPC64, little-endian, with the ELFv2 conventions.
    Ppc64le,
    Wasm32,
    /// MIPS64 release 2, little-endian, with the n64 conventions.
    Mips64el,
    /// IBM z/Architecture, big-endian.
    S390x,
    /// MIPS64 release 2, big-endian, with the n64 conventions.
    Mips64,
    /// PowerPC64, big-endian, with the ELFv2 conventions.
    Ppc64,
    /// SPARC V9, big-endian, with the conventions of its 64-bit ABI.
    Sparc64,
    /// 32-bit x86 (the P6 generation, with SSE2): the System V i386
    /// conventions, 32-bit addresses.
    I686,
    /// RISC-V of 32 bits (RV32IMAFD): the ILP32D conventions, 32-bit
    /// addresses.
    Riscv32,
    /// ARMv7-A in the A32 instruction set, with VFPv3-D16: the AAPCS-VFP
    /// conventions (hard float, EABI), 32-bit addresses.
    Armv7,
}

impl Arch {
    pub const ALL: [Arch; 14] = [
        Arch::X86_64,
        Arch::Aarch64,
        Arch::Riscv64,
        Arch::Loongarch64,
        Arch::Ppc64le,
        Arch::Wasm32,
        Arch::Mips64el,
        Arch::S390x,
        Arch::Mips64,
        Arch::Ppc64,
        Arch::Sparc64,
        Arch::I686,
        Arch::Riscv32,
        Arch::Armv7,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
            Arch::Riscv64 => "riscv64",
            Arch::Loongarch64 => "loongarch64",
            Arch::Ppc64le => "ppc64le",
            Arch::Wasm32 => "wasm32",
            Arch::Mips64el => "mips64el",
            Arch::S390x => "s390x",
            Arch::Mips64 => "mips64",
            Arch::Ppc64 => "ppc64",
            Arch::Sparc64 => "sparc64",
            Arch::I686 => "i686",
            Arch::Riscv32 => "riscv32",
            Arch::Armv7 => "armv7",
        }
    }

    pub fn from_name(s: &str) -> Option<Arch> {
        match s {
            "x86_64" | "x86-64" | "amd64" => Some(Arch::X86_64),
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            "riscv64" | "riscv64gc" => Some(Arch::Riscv64),
            "loongarch64" | "la64" => Some(Arch::Loongarch64),
            "ppc64le" | "powerpc64le" => Some(Arch::Ppc64le),
            "wasm32" | "wasm" => Some(Arch::Wasm32),
            "mips64el" | "mips64le" => Some(Arch::Mips64el),
            "s390x" | "systemz" => Some(Arch::S390x),
            "mips64" | "mips64eb" => Some(Arch::Mips64),
            "ppc64" | "powerpc64" => Some(Arch::Ppc64),
            "sparc64" | "sparcv9" => Some(Arch::Sparc64),
            "i686" | "i586" | "i486" | "i386" | "x86" => Some(Arch::I686),
            "riscv32" | "riscv32gc" | "riscv32imafd" | "riscv32imafdc" => Some(Arch::Riscv32),
            // `arm` alone is ARMv4T for clang ([`arm`]): a name of RYVEX
            // says the version.
            "armv7" | "armv7a" | "armv7l" | "armv7hl" | "armhf" => Some(Arch::Armv7),
            // Thumb-2 is a mode of the same architecture (`crate::thumb`).
            "thumbv7" | "thumbv7a" | "thumbv7l" | "thumbv7hl" => Some(Arch::Armv7),
            _ => None,
        }
    }

    /// The architecture of the machine running this program.
    pub fn host() -> Option<Arch> {
        match std::env::consts::ARCH {
            // One name for both byte orders.
            "powerpc64" if cfg!(target_endian = "little") => Some(Arch::Ppc64le),
            "mips64" if cfg!(target_endian = "little") => Some(Arch::Mips64el),
            // Every 32-bit ARM: the code of ARMv7-A, which RYVEX writes by
            // default.
            "arm" => Some(Arch::Armv7),
            name => Arch::from_name(name),
        }
    }

    /// The order of the bytes of a value in the memory of the architecture,
    /// and of the fields of its object files.
    pub fn byte_order(self) -> ByteOrder {
        match self {
            Arch::S390x | Arch::Mips64 | Arch::Ppc64 | Arch::Sparc64 => ByteOrder::Big,
            _ => ByteOrder::Little,
        }
    }

    /// The bits of an address of the architecture, which a `ptr` holds and
    /// takes in memory: 32 on i686, RISC-V 32 and ARMv7, 64 elsewhere. WebAssembly counts as 64:
    /// its addresses are 32 bits, but a `ptr` keeps its 8 bytes in memory
    /// there.
    pub fn pointer_bits(self) -> u32 {
        match self {
            Arch::I686 | Arch::Riscv32 | Arch::Armv7 => 32,
            _ => 64,
        }
    }

    /// The addresses the loads and stores of the architecture compute in
    /// their operands, as its backend writes them: a scaled index on x86-64,
    /// i686, AArch64 and ARMv7, a constant alone elsewhere.
    pub fn addressing(self) -> Addressing {
        match self {
            Arch::X86_64 | Arch::I686 | Arch::Aarch64 | Arch::Armv7 => Addressing::Indexed,
            _ => Addressing::Offset,
        }
    }

    /// How the backend of the architecture chooses between two values,
    /// which decides the branches the optimizer turns into `select`s:
    /// `csel` and `ccmp` on AArch64; branches elsewhere. x86-64 has `cmov`,
    /// but its backend tests the result of a comparison made apart
    /// (`setcc`, `test`, then `cmov`), which costs more than the branch
    /// it would replace: sorting.c ran 4.6 % more instructions with its
    /// small branches made `select`s.
    pub fn selects(self) -> Selects {
        match self {
            Arch::Aarch64 => Selects::Compares,
            _ => Selects::Branches,
        }
    }

    /// The vectors the optimizer may compute the loops with: those every
    /// processor of the architecture has, when the backend writes their
    /// operations as instructions (the others compute them lane by lane, or
    /// have vectors that only some processors do); none where the code may
    /// not use their registers ([`cpu::Features::NO_SSE`]).
    pub fn vectors(self) -> Vectors {
        match self {
            Arch::X86_64 | Arch::Aarch64 if cpu::current().has(cpu::Features::NO_SSE) => Vectors::None,
            Arch::X86_64 => Vectors::Sse2,
            Arch::Aarch64 => Vectors::Neon,
            _ => Vectors::None,
        }
    }

    /// What the interpreter and the optimizer are told of the memory of the
    /// architecture: its byte order, the width of a `ptr`, what its
    /// accesses compute ([`Arch::addressing`]), how it chooses between
    /// values ([`Arch::selects`]) and its vectors ([`Arch::vectors`]).
    pub fn data_layout(self) -> DataLayout {
        DataLayout::new(self.byte_order(), self.pointer_bits() / 8)
            .with_addressing(self.addressing())
            .with_selects(self.selects())
            .with_vectors(self.vectors())
            .with_typed_calls(self == Arch::Wasm32)
            .with_given(match self {
                Arch::Aarch64 | Arch::Riscv64 | Arch::Riscv32 => 8,
                Arch::X86_64 => 6,
                _ => 0,
            })
            .with_any_address(!matches!(
                self,
                Arch::Riscv64 | Arch::Riscv32 | Arch::Mips64 | Arch::Mips64el | Arch::Sparc64
            ))
    }
}

/// The operating systems RYVEX generates code for: each has its object
/// format, its calling conventions and its way of naming symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Os {
    /// ELF objects and executables, the System V conventions.
    #[default]
    Linux,
    /// PE/COFF objects, the Windows conventions.
    Windows,
    /// Mach-O objects, the Darwin conventions.
    Macos,
    /// ELF objects and executables and the System V conventions of the
    /// architecture, as on Linux, but the system of FreeBSD: its mark in
    /// the header of an ELF file (`ELFOSABI_FREEBSD`), its C library and
    /// its loader, which a program reaches the kernel through ([`freebsd`]).
    /// The number is the major version of the release the triple names
    /// (`x86_64-unknown-freebsd15.1`: 15), 0 when it names none.
    Freebsd(u16),
}

impl Os {
    pub const ALL: [Os; 4] = [Os::Linux, Os::Windows, Os::Macos, Os::Freebsd(0)];

    pub fn name(self) -> &'static str {
        match self {
            Os::Linux => "linux",
            Os::Windows => "windows",
            Os::Macos => "macos",
            Os::Freebsd(_) => "freebsd",
        }
    }

    pub fn from_name(s: &str) -> Option<Os> {
        match s {
            "linux" => Some(Os::Linux),
            // `mingw32` of MinGW-w64's triples, its digits taken off.
            "windows" | "win32" | "win64" | "mingw" => Some(Os::Windows),
            "macos" | "macosx" | "darwin" => Some(Os::Macos),
            "freebsd" => Some(Os::Freebsd(0)),
            _ => None,
        }
    }

    /// Whether the system has ELF objects and the System V conventions of
    /// each architecture, which RYVEX generates the same code for: Linux
    /// and FreeBSD.
    pub fn elf(self) -> bool {
        matches!(self, Os::Linux | Os::Freebsd(_))
    }

    /// The operating system of the machine running this program.
    pub fn host() -> Option<Os> {
        Os::from_name(std::env::consts::OS)
    }
}

/// The conventions of a target beyond its architecture and its system,
/// where its architecture on its system has more than one that RYVEX
/// generates code for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Abi {
    /// The one RYVEX follows for the architecture and the system: ELFv2 on
    /// PowerPC64, the only one elsewhere.
    #[default]
    Standard,
    /// ELFv1, that of glibc on big-endian PowerPC64 (clang's
    /// `powerpc64-linux-gnu`): function descriptors in `.opd`, a `nop`
    /// after each call (`ryvex_ppc64::Ppc64Elfv1`). Objects only, for GNU
    /// ld: RYVEX does not link them itself.
    Elfv1,
    /// Android, a Linux whose C library is bionic (clang's
    /// `aarch64-linux-android21`): ELF and the System V conventions of the
    /// architecture, but a `long double` that is the binary128 of IEEE 754
    /// on x86-64 too (a `double` on i686), the floats of ARMv7 passed as
    /// soft float has them ([`Target::softfp`]), executables of position
    /// linked against bionic and loaded by `/system/bin/linker64` (or
    /// `linker` on ARMv7 and i686), and thread-local variables emulated
    /// (`__emutls_get_address`) below API level 29, those of ELF from it on
    /// ([`tls`]). The number is
    /// the API level the triple names (the oldest release the program runs
    /// on), 0 when it names none, as clang reads `aarch64-linux-android`
    /// ([`Target::android_api`]).
    Android(u16),
}

/// What code is generated for: an instruction set on an operating system,
/// with its conventions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub arch: Arch,
    pub os: Os,
    pub abi: Abi,
}

impl Target {
    pub const fn new(arch: Arch, os: Os) -> Target {
        Target { arch, os, abi: Abi::Standard }
    }

    /// Big-endian PowerPC64 Linux with the ELFv1 conventions of glibc.
    pub const PPC64_ELFV1: Target = Target { arch: Arch::Ppc64, os: Os::Linux, abi: Abi::Elfv1 };

    /// Android on an architecture, for an API level (0 for none said).
    pub const fn android(arch: Arch, api: u16) -> Target {
        Target { arch, os: Os::Linux, abi: Abi::Android(api) }
    }

    /// Whether the target is Android.
    pub fn is_android(self) -> bool {
        matches!(self.abi, Abi::Android(_))
    }

    /// The API level of an Android target, when its name says one
    /// (`aarch64-linux-android21`); `None` for the other targets and for
    /// `aarch64-linux-android`, which clang compiles for without one: its
    /// headers then declare every function of bionic, and its
    /// thread-local variables are emulated.
    pub fn android_api(self) -> Option<u16> {
        match self.abi {
            Abi::Android(api) if api > 0 => Some(api),
            _ => None,
        }
    }

    /// FreeBSD on an architecture, for the major version of a release (0
    /// for none said).
    pub const fn freebsd(arch: Arch, version: u16) -> Target {
        Target { arch, os: Os::Freebsd(version), abi: Abi::Standard }
    }

    /// Whether the target is FreeBSD.
    pub fn is_freebsd(self) -> bool {
        matches!(self.os, Os::Freebsd(_))
    }

    /// Whether thread-local variables are emulated, as clang does for
    /// Android below API level 29 (and for `aarch64-linux-android`, which
    /// names no level): each is reached through `__emutls_get_address`
    /// of the compiler's library, given the address of its control
    /// variable `__emutls_v.NAME`, whose initial bytes are in
    /// `__emutls_t.NAME`.
    pub fn emulated_tls(self) -> bool {
        matches!(self.abi, Abi::Android(api) if api < 29)
    }

    /// Whether thread-local variables are those of ELF (`.tdata`,
    /// `.tbss`), each reached through a function of the object that
    /// computes its address in the running thread ([`tls`]): Android from
    /// API level 29 on, as clang has it there, Linux and FreeBSD on every
    /// architecture.
    pub fn elf_tls(self) -> bool {
        match self.abi {
            Abi::Android(api) => api >= 29,
            _ => matches!(self.os, Os::Linux | Os::Freebsd(_)) && self.arch != Arch::Wasm32,
        }
    }

    /// Whether the system itself gives each thread its copy of the
    /// thread-local variables, and the backend writes how a program reaches
    /// it ([`tls`]): ELF ([`Target::elf_tls`]), Windows (`_tls_index` and the
    /// section `.tls`) and macOS (the descriptors of `__DATA,__thread_vars`),
    /// on x86-64 and AArch64.
    pub fn native_tls(self) -> bool {
        self.elf_tls()
            || (matches!(self.os, Os::Windows | Os::Macos) && matches!(self.arch, Arch::X86_64 | Arch::Aarch64))
    }

    /// Whether the calls pass floats in the core registers and on the stack,
    /// as the base standard of the AAPCS has them (`ryvex_armv7::Armv7Softfp`):
    /// the `armeabi-v7a` of Android (clang's `-mfloat-abi=softfp` there), and
    /// Linux where the processor of the thread says so ([`arm::current`]:
    /// `arm-linux-gnueabi`, `-mfloat-abi=softfp` or `soft`), not the hard
    /// float of `gnueabihf`. The code computes floats with VFP where the
    /// processor has it, with the functions of the run-time ABI of ARM
    /// otherwise.
    pub fn softfp(self) -> bool {
        self.arch == Arch::Armv7 && (self.is_android() || !arm::current().hard_float)
    }

    /// `x86_64-linux`, `aarch64-macos`, `ppc64-elfv1-linux`,
    /// `aarch64-linux-android21`, `x86_64-freebsd15`, `wasm32` (which has
    /// no operating system)...
    pub fn name(self) -> String {
        match (self.arch, self.abi, self.os) {
            (Arch::Wasm32, ..) => self.arch.name().into(),
            (_, _, Os::Freebsd(0)) => format!("{}-freebsd", self.arch.name()),
            (_, _, Os::Freebsd(version)) => format!("{}-freebsd{version}", self.arch.name()),
            (_, Abi::Elfv1, _) => format!("{}-elfv1-{}", self.arch.name(), self.os.name()),
            (_, Abi::Android(0), _) => format!("{}-{}-android", self.arch.name(), self.os.name()),
            (_, Abi::Android(api), _) => format!("{}-{}-android{api}", self.arch.name(), self.os.name()),
            (_, Abi::Standard, _) => format!("{}-{}", self.arch.name(), self.os.name()),
        }
    }

    /// Reads a target: an architecture alone (`aarch64`, on Linux), an
    /// architecture and a system (`x86_64-windows`, `arm64-macos`), or a
    /// triple as compilers write them (`x86_64-pc-windows-msvc`,
    /// `arm64-apple-macosx14.0`, `riscv64gc-unknown-linux-gnu`).
    ///
    /// Big-endian PowerPC64 is ELFv2 (`ppc64`, `ppc64-linux`,
    /// `powerpc64-linux-musl`, `ppc64-elfv2`) but where the name says ELFv1
    /// (`ppc64-elfv1`) or glibc, as clang reads its triples:
    /// `powerpc64-linux-gnu` and `powerpc64-unknown-linux-gnu` are ELFv1.
    ///
    /// Android is a Linux: `aarch64-linux-android`, with the API level
    /// after the word as clang has it (`aarch64-linux-android21`,
    /// `x86_64-unknown-linux-android35`, `armv7a-linux-androideabi24`).
    ///
    /// FreeBSD is named with the version of its release or without, as
    /// clang reads it (`x86_64-unknown-freebsd15.1`, `aarch64-freebsd`):
    /// its major version is kept.
    pub fn parse(s: &str) -> Option<Target> {
        // The name of the architecture with a dash is not `x86` and a vendor.
        let (name, rest) = match s.strip_prefix("x86-64") {
            Some(rest) if rest.is_empty() || rest.starts_with('-') => ("x86_64", rest),
            _ => s.split_at(s.find('-').unwrap_or(s.len())),
        };
        let arch = Arch::from_name(name)?;
        let parts = rest.split('-').skip(1);
        let (mut os, mut abi, mut gnu) = (None, None, false);
        for part in parts {
            // A version may follow the name of the system: macosx14.0.
            let word = part.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
            if let Some(found) = Os::from_name(word) {
                os = Some(found);
            }
            if word == "freebsd" {
                let release = &part[word.len()..];
                let major = release.split('.').next().unwrap_or("");
                os = Some(Os::Freebsd(if major.is_empty() { 0 } else { major.parse().ok()? }));
            } else if word.starts_with("freebsd") {
                return None;
            }
            if matches!(word, "android" | "androideabi") {
                let level = &part[word.len()..];
                abi = Some(Abi::Android(if level.is_empty() { 0 } else { level.parse().ok()? }));
            } else if word.starts_with("android") {
                // Not a misspelled Android read as a plain Linux.
                return None;
            }
            match part {
                "elfv1" => abi = Some(Abi::Elfv1),
                "elfv2" => abi = Some(Abi::Standard),
                "gnu" => gnu = true,
                // The soft-float convention of ARM Linux: a profile of
                // [`arm`], which `ryvex cc` reads from the triple, not a
                // target of its own.
                "gnueabi" | "eabi" => return None,
                _ => {}
            }
        }
        let os = os.unwrap_or_default();
        if matches!(abi, Some(Abi::Android(_))) && (os != Os::Linux || arch == Arch::Wasm32) {
            return None;
        }
        if matches!(os, Os::Freebsd(_)) && (abi.is_some() || arch == Arch::Wasm32) {
            return None;
        }
        let ppc64 = arch == Arch::Ppc64 && os == Os::Linux;
        let abi = match abi {
            Some(Abi::Elfv1) if !ppc64 => return None,
            Some(abi) => abi,
            None if ppc64 && gnu => Abi::Elfv1,
            None => Abi::Standard,
        };
        Some(Target { arch, os, abi })
    }

    /// The machine running this program.
    pub fn host() -> Option<Target> {
        if std::env::consts::OS == "android" {
            return Some(Target::android(Arch::host()?, 0));
        }
        Some(Target::new(Arch::host()?, Os::host()?))
    }
}

/// How the address of a symbol is written into code or data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelocKind {
    /// 8 bytes: the absolute address.
    Abs64,
    /// 4 bytes: the absolute address, which must fit (i686, whose
    /// addresses are 32 bits: an `R_386_32`).
    Abs32,
    /// 4 bytes: the address minus the address of the field (x86-64
    /// `lea [rip + ...]`; the addend usually is -4).
    PcRel32,
    /// 4 bytes, as `PcRel32`, of an x86-64 `mov` that reads the address of
    /// the symbol from the global offset table the linker builds (Mach-O).
    GotPcRel32,
    /// 4 bytes, as `PcRel32`, of an x86-64 `call`: the symbol is a function,
    /// which a system linker may reach through a PLT entry.
    Call32,
    /// AArch64 `bl`: 26 bits of words, relative.
    A64Call26,
    /// AArch64 `adrp`: the 4 KiB page, relative, 21 bits.
    A64AdrPage21,
    /// AArch64 `add` after `adrp`: the low 12 bits.
    A64AddLo12,
    /// AArch64 `adrp` to the page of the entry of the global offset table
    /// that holds the address of the symbol (Mach-O).
    A64GotPage21,
    /// AArch64 `ldr` after that `adrp`: the low 12 bits of the entry.
    A64GotLo12,
    /// RISC-V `auipc` + `jalr` pair for a call.
    RvCall,
    /// RISC-V `auipc`: the high 20 bits of a relative address.
    RvPcrelHi20,
    /// RISC-V `addi` after `auipc`: the low 12 bits; the symbol of the
    /// relocation is the `auipc`, located by its offset in `addend`.
    RvPcrelLo12I,
    /// LoongArch `bl`: 26 bits of words, relative.
    LaB26,
    /// LoongArch `pcalau12i`: the 4 KiB page, relative, 20 bits (the page of
    /// the address plus 0x800, for the signed 12 bits added after).
    LaPcalaHi20,
    /// LoongArch `addi.d` after `pcalau12i`: the low 12 bits.
    LaPcalaLo12,
    /// PowerPC `bl` from code without a TOC pointer: 24 bits of words,
    /// relative.
    PpcRel24,
    /// PowerPC `addis`: the upper 16 bits of a relative address (of the
    /// address plus 0x8000, for the signed 16 bits added after).
    PpcRel16Ha,
    /// PowerPC `addi` after `addis`: the low 16 bits of a relative address.
    PpcRel16Lo,
    /// AArch64 `add ..., lsl #12`: bits 12 to 23 of the offset of a
    /// thread-local variable from the thread pointer, in an executable (the
    /// local-exec model). Only written to ELF objects.
    A64TlsLeHi12,
    /// AArch64 `add` after it: the low 12 bits of that offset.
    A64TlsLeLo12,
    /// RISC-V `lui`: the high 20 bits of the offset of a thread-local
    /// variable from the thread pointer (local-exec). Only written to ELF
    /// objects.
    RvTprelHi20,
    /// RISC-V `addi` after it: the low 12 bits of that offset.
    RvTprelLo12I,
    /// LoongArch `lu12i.w`: bits 12 to 31 of the offset of a thread-local
    /// variable from the thread pointer (local-exec). Only written to ELF
    /// objects.
    LaTlsLeHi20,
    /// LoongArch `ori` after it: the low 12 bits of that offset.
    LaTlsLeLo12,
    /// PowerPC `addis`: the upper 16 bits of the offset of a thread-local
    /// variable from the thread pointer (of the offset plus 0x8000, for the
    /// signed 16 bits added after), in an executable (local-exec). Only
    /// written to ELF objects.
    PpcTprel16Ha,
    /// PowerPC `addi` after it: the low 16 bits of that offset.
    PpcTprel16Lo,
    /// MIPS `jal`: 26 bits of words of the absolute address, which is in
    /// the 256 MiB region of the instruction that follows.
    MipsCall26,
    /// MIPS `lui`: bits 48 to 63 of an absolute address (of the address plus
    /// 0x8000_8000_8000, for the three signed 16 bits added after).
    MipsHighest,
    /// MIPS `daddiu` after that `lui`: bits 32 to 47 (of the address plus
    /// 0x8000_8000).
    MipsHigher,
    /// MIPS `daddiu` after a shift by 16: bits 16 to 31 (of the address plus
    /// 0x8000).
    MipsHi16,
    /// MIPS `daddiu` after a second shift by 16: the low 16 bits.
    MipsLo16,
    /// z/Architecture `larl`: 4 bytes, the address minus the address of the
    /// field, in halfwords (the addend usually is 2: the field is 2 bytes
    /// into the instruction the address is relative to).
    S390Pc32Dbl,
    /// z/Architecture `brasl`: as `S390Pc32Dbl`; the symbol is a function,
    /// which a system linker may reach through a PLT entry.
    S390Plt32Dbl,
    /// SPARC `call`: 30 bits of words, relative.
    SparcCall30,
    /// SPARC `sethi`: bits 22 to 43 of an absolute address, which is below
    /// 16 TiB.
    SparcH44,
    /// SPARC `or` after that `sethi`: bits 12 to 21.
    SparcM44,
    /// SPARC `or` after a shift by 12: the low 12 bits.
    SparcL44,
    /// ARM `bl`: 24 bits of words, relative to the address of the
    /// instruction plus 8 (the addend usually is -8).
    ArmCall,
    /// ARM `movw`: the low 16 bits of an absolute address.
    ArmMovwAbs,
    /// ARM `movt` after it: the high 16 bits.
    ArmMovtAbs,
    /// 4 bytes of the unwinding tables of ARM: the address minus the
    /// address of the field, in its 31 low bits, the high bit kept
    /// (`R_ARM_PREL31`).
    ArmPrel31,
    /// No bytes: the symbol is only needed (`R_ARM_NONE`).
    ArmNone,
    /// The references of the body of a WebAssembly function to its module,
    /// kept with the body ([`reuse`]) and written when the module is put
    /// together: unlike the others, each inserts its bytes at its offset
    /// instead of patching bytes there, the LEB128 integers of WebAssembly
    /// being as long as their values. Never written to an object file.
    ///
    /// The index of the function `symbol`, as an unsigned LEB128: the
    /// function of the module of that name, else the import of `env`.
    WasmFunction,
    /// The index of the import of `env` named `symbol` (`write`, `exit`: a
    /// host function, which a function of the module of the same name does
    /// not hide), as an unsigned LEB128.
    WasmImport,
    /// The index of the function type `symbol` writes (`i32,i64:i32`, the
    /// parameters, then the results), as an unsigned LEB128: the type
    /// section gets it at its first use.
    WasmType,
    /// The address of `symbol` plus the addend, as the signed LEB128 of an
    /// `i32.const`: the address of a data object in linear memory, or the
    /// slot of a function in the table.
    WasmAddress,
    /// The lowest address of the stack, as the signed LEB128 of an
    /// `i32.const`; no symbol. In an object of WebAssembly, the index of the
    /// global that is the stack pointer, `__stack_pointer`.
    WasmStackBottom,
    /// The instruction that reads result `addend` (from 1), of the wasm
    /// type `symbol` (`i32`, `f64`), of a function called through the
    /// table: a `global.get` of the global that holds it, or the constant
    /// zero when no function of the module gives such a result.
    WasmResultGlobal,
    /// RISC-V `auipc` to the entry of the global offset table that holds
    /// the address of the symbol (`R_RISCV_GOT_HI20`), read by an `ld`
    /// whose [`RelocKind::RvPcrelLo12I`] names that `auipc`
    /// (position-independent code, see [`pic`]). Only written to ELF
    /// objects.
    RvGotHi20,
    /// LoongArch `pcalau12i` to the page of the entry of the global offset
    /// table that holds the address of the symbol (`R_LARCH_GOT_PC_HI20`).
    /// Only written to ELF objects.
    LaGotHi20,
    /// LoongArch `ld.d` of that entry: its low 12 bits
    /// (`R_LARCH_GOT_PC_LO12`).
    LaGotLo12,
    /// z/Architecture `lgrl`: 4 bytes, the address of the entry of the
    /// global offset table that holds the address of the symbol, relative,
    /// in halfwords (`R_390_GOTENT`; the addend usually is 2). Only written
    /// to ELF objects.
    S390GotEnt,
    /// PowerPC64 `addis`: the high adjusted 16 bits of the offset, from the
    /// TOC pointer, of the entry of the global offset table that holds the
    /// address of the symbol (`R_PPC64_GOT16_HA`). Only written to ELF
    /// objects.
    PpcGot16Ha,
    /// PowerPC64 `ld` of that entry: the low 16 bits of the offset, a
    /// multiple of 4 (`R_PPC64_GOT16_LO_DS`).
    PpcGot16LoDs,
    /// 4 bytes: the address minus the address the image is loaded at, an
    /// address relative to the image of PE/COFF (`IMAGE_REL_AMD64_ADDR32NB`,
    /// `IMAGE_REL_ARM64_ADDR32NB`): the handler of a function in its
    /// unwinding information on Windows.
    ImageRel32,
    /// i386 `mov reg, [ebx + disp32]`: 4 bytes, the offset, from the global
    /// offset table, of the entry that holds the address of the symbol
    /// (`R_386_GOT32X`, which the linker may turn into a `lea` of
    /// [`RelocKind::I386GotOff`], as that of RYVEX does).
    I386Got32X,
    /// i386: 4 bytes, the address of the symbol minus that of the global
    /// offset table (`R_386_GOTOFF`).
    I386GotOff,
    /// i386: 4 bytes, the address of the global offset table relative to
    /// the place (`R_386_GOTPC`, against `_GLOBAL_OFFSET_TABLE_`).
    I386GotPc,
    /// i386: 4 bytes, an absolute address in the function the relocation is
    /// in, whose symbol it names: that of its table of jumps, or what the
    /// entries of the table count from. Written as [`RelocKind::Abs32`]; it
    /// tells the linker that the function reaches itself only, and that its
    /// address is not kept.
    I386Own32,
    /// i386 `call rel32` through the PLT entry of the symbol when another
    /// module defines it (`R_386_PLT32`).
    I386Plt32,
    /// ARM: 4 bytes of data in the code, the address of the entry of the
    /// global offset table that holds the address of the symbol, relative
    /// to the place (`R_ARM_GOT_PREL`). Only written to ELF objects, as
    /// the two that follow.
    ArmGotPrel,
    /// ARM `movw`: the low 16 bits of the address relative to the place
    /// (`R_ARM_MOVW_PREL_NC`).
    ArmMovwPrel,
    /// ARM `movt`: the high 16 bits of the address relative to the place
    /// (`R_ARM_MOVT_PREL`).
    ArmMovtPrel,
    /// MIPS `lui` of the prologue of position-independent code: the high
    /// adjusted 16 bits of the address of `$gp` minus that of the function
    /// (`R_MIPS_GPREL16`, `R_MIPS_SUB` and `R_MIPS_HI16` in one record of
    /// n64, against the function). Only written to ELF objects, as the
    /// five that follow.
    MipsGpHi16,
    /// MIPS `daddiu` of that prologue: the low 16 bits (`R_MIPS_GPREL16`,
    /// `R_MIPS_SUB`, `R_MIPS_LO16`).
    MipsGpLo16,
    /// MIPS `ld` from `$gp` of the entry of the global offset table that
    /// holds the address of the symbol (`R_MIPS_GOT_DISP`).
    MipsGotDisp,
    /// MIPS `ld` from `$gp` of the entry of the page of the symbol
    /// (`R_MIPS_GOT_PAGE`), to which [`RelocKind::MipsGotOfst`] adds the
    /// rest.
    MipsGotPage,
    /// MIPS `daddiu`: the offset of the symbol in its page
    /// (`R_MIPS_GOT_OFST`).
    MipsGotOfst,
    /// MIPS `ld` of the address of a function to call from its entry of
    /// the global offset table, which the dynamic linker may bind lazily
    /// (`R_MIPS_CALL16`).
    MipsCall16,
    /// SPARC `sethi`: the high 22 bits of the address relative to the place
    /// (`R_SPARC_PC22`). Only written to ELF objects, as the four that
    /// follow.
    SparcPc22,
    /// SPARC: the low 10 bits of the address relative to the place
    /// (`R_SPARC_PC10`).
    SparcPc10,
    /// SPARC `sethi`: the high 22 bits of the offset of the entry of the
    /// global offset table that holds the address of the symbol
    /// (`R_SPARC_GOT22`).
    SparcGot22,
    /// SPARC: the low 10 bits of that offset (`R_SPARC_GOT10`).
    SparcGot10,
    /// SPARC `call`, through the PLT entry of the symbol when another
    /// module defines it (`R_SPARC_WPLT30`).
    SparcWplt30,
    /// x86-64: 4 bytes, the offset of a thread-local variable from the
    /// thread pointer, of a `lea` after `mov rax, fs:0` (the local-exec
    /// model, `R_X86_64_TPOFF32`). Only written to ELF objects, as the
    /// twenty-three that follow, which reach thread-local variables
    /// ([`tls`]).
    X64TpOff32,
    /// x86-64 `add rax, [rip + ...]`: 4 bytes, the address of the entry of
    /// the global offset table that holds that offset, relative (the
    /// initial-exec model, `R_X86_64_GOTTPOFF`; the addend usually is -4).
    X64GotTpOff,
    /// x86-64 `lea rdi, [rip + ...]` before a call of `__tls_get_addr`:
    /// the entry of the global offset table that describes the variable,
    /// relative (the general-dynamic model, `R_X86_64_TLSGD`).
    X64TlsGd,
    /// As [`RelocKind::X64TlsGd`], for the block of the module the variable
    /// is in (the local-dynamic model, `R_X86_64_TLSLD`).
    X64TlsLd,
    /// x86-64 `lea rax, [rax + ...]` after that call: 4 bytes, the offset of
    /// the variable in the block of its module (`R_X86_64_DTPOFF32`).
    X64DtpOff32,
    /// AArch64 `adrp` to the page of the entry of the global offset table
    /// that holds the offset of a thread-local variable from the thread
    /// pointer (initial-exec, `R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21`).
    A64TlsIePage21,
    /// AArch64 `ldr` of that entry: its low 12 bits
    /// (`R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC`).
    A64TlsIeLo12,
    /// AArch64 `adrp` to the page of the descriptor of a thread-local
    /// variable in the global offset table (TLSDESC, the general-dynamic
    /// model of AArch64: `R_AARCH64_TLSDESC_ADR_PAGE21`).
    A64TlsDescPage21,
    /// AArch64 `ldr` of the function of that descriptor: its low 12 bits
    /// (`R_AARCH64_TLSDESC_LD64_LO12`).
    A64TlsDescLo12,
    /// AArch64 `add` of the address of that descriptor: its low 12 bits
    /// (`R_AARCH64_TLSDESC_ADD_LO12`).
    A64TlsDescAddLo12,
    /// AArch64 `blr` of that function, which gives the offset of the
    /// variable from the thread pointer (`R_AARCH64_TLSDESC_CALL`).
    A64TlsDescCall,
    /// RISC-V `auipc` to the entry of the global offset table that holds
    /// the offset of a thread-local variable from the thread pointer,
    /// read by an `ld` whose [`RelocKind::RvPcrelLo12I`] names that
    /// `auipc` (initial-exec, `R_RISCV_TLS_GOT_HI20`).
    RvTlsGotHi20,
    /// RISC-V `auipc` to the descriptor of a thread-local variable in the
    /// global offset table (TLSDESC, `R_RISCV_TLSDESC_HI20`).
    RvTlsDescHi20,
    /// RISC-V `ld` of the function of that descriptor
    /// (`R_RISCV_TLSDESC_LOAD_LO12`); as for [`RelocKind::RvPcrelLo12I`],
    /// the symbol is the `auipc`, located by its offset in `addend`, as
    /// for the two that follow.
    RvTlsDescLoadLo12,
    /// RISC-V `addi` of the address of that descriptor
    /// (`R_RISCV_TLSDESC_ADD_LO12`).
    RvTlsDescAddLo12,
    /// RISC-V `jalr t0` of that function, which gives the offset of the
    /// variable from the thread pointer (`R_RISCV_TLSDESC_CALL`).
    RvTlsDescCall,
    /// ARM: 4 bytes of data in the code, the offset of a thread-local
    /// variable from the thread pointer (local-exec, `R_ARM_TLS_LE32`).
    /// Only written to ELF objects, as the seven that follow.
    ArmTlsLe32,
    /// ARM: 4 bytes of data in the code, the address of the entry of the
    /// global offset table that holds that offset, relative to the place
    /// (initial-exec, `R_ARM_TLS_IE32`).
    ArmTlsIe32,
    /// ARM: 4 bytes of data in the code, the address of the entry of the
    /// global offset table that describes the variable for
    /// `__tls_get_addr`, relative to the place (general-dynamic,
    /// `R_ARM_TLS_GD32`).
    ArmTlsGd32,
    /// i386 `lea eax, [eax + ...]` after `mov eax, gs:0`: 4 bytes, the
    /// offset of a thread-local variable from the thread pointer, negative
    /// (local-exec, `R_386_TLS_LE`).
    I386TlsLe,
    /// i386 `add eax, [reg + ...]`: 4 bytes, the offset, from the global
    /// offset table, of the entry that holds that offset (initial-exec,
    /// `R_386_TLS_GOTIE`).
    I386TlsGotIe,
    /// i386 `lea eax, [ebx*1 + ...]` before a call of `___tls_get_addr`:
    /// 4 bytes, the offset, from the global offset table, of the entry that
    /// describes the variable (general-dynamic, `R_386_TLS_GD`).
    I386TlsGd,
    /// As [`RelocKind::I386TlsGd`], `lea eax, [ebx + ...]`, for the block
    /// of the module the variable is in (local-dynamic, `R_386_TLS_LDM`).
    I386TlsLdm,
    /// i386 `lea eax, [eax + ...]` after that call: 4 bytes, the offset of
    /// the variable in the block of its module (`R_386_TLS_LDO_32`).
    I386TlsLdo32,
    /// Thumb-2 `bl`: 4 bytes in two halfwords, 24 bits of halfwords,
    /// relative to the address of the instruction plus 4 (the addend
    /// usually is -4; `R_ARM_THM_CALL`). A linker makes it a `blx` when the
    /// function called is A32 code, as [`RelocKind::ArmCall`] is made a
    /// `blx` for Thumb code.
    ThmCall,
    /// Thumb-2 `movw`: the low 16 bits of an absolute address, the bit of
    /// Thumb set for a function of Thumb code (`R_ARM_THM_MOVW_ABS_NC`).
    ThmMovwAbs,
    /// Thumb-2 `movt` after it: the high 16 bits (`R_ARM_THM_MOVT_ABS`).
    ThmMovtAbs,
    /// Thumb-2 `movw`: the low 16 bits of the address relative to the place
    /// (`R_ARM_THM_MOVW_PREL_NC`). Only written to ELF objects, as the one
    /// that follows.
    ThmMovwPrel,
    /// Thumb-2 `movt`: the high 16 bits of the address relative to the
    /// place (`R_ARM_THM_MOVT_PREL`).
    ThmMovtPrel,
    /// RISC-V `auipc` to the entry of the global offset table that
    /// describes a thread-local variable for `__tls_get_addr`
    /// (general-dynamic, `R_RISCV_TLS_GD_HI20`), completed by an `addi`
    /// whose [`RelocKind::RvPcrelLo12I`] names that `auipc`.
    RvTlsGdHi20,
    /// RISC-V `jal`: 20 bits of a distance in 2 bytes (inline assembly).
    RvJal,
    /// RISC-V `lui`: the high 20 bits of an address below 2 GiB (inline
    /// assembly, as those that follow).
    RvHi20,
    /// The low 12 bits of that address, in `addi` or a load.
    RvLo12I,
    /// The same, in a store.
    RvLo12S,
    /// RISC-V, a store after `auipc`: as [`RelocKind::RvPcrelLo12I`].
    RvPcrelLo12S,
    /// No relocation: what a statement of inline assembly writes in other
    /// sections, which `symbol` holds ([`apart`]).
    Apart,
    /// One of the relocations of thread-local variables of LoongArch64,
    /// PowerPC64, s390x, MIPS64 and SPARC64. Only written to ELF objects.
    Tls(tls::Reloc),
}

impl RelocKind {
    /// Every kind but those of [`RelocKind::Tls`], in the order of
    /// [`RelocKind::index`].
    pub const ALL: [RelocKind; 111] = [
        RelocKind::Abs64,
        RelocKind::PcRel32,
        RelocKind::GotPcRel32,
        RelocKind::Call32,
        RelocKind::A64Call26,
        RelocKind::A64AdrPage21,
        RelocKind::A64AddLo12,
        RelocKind::A64GotPage21,
        RelocKind::A64GotLo12,
        RelocKind::RvCall,
        RelocKind::RvPcrelHi20,
        RelocKind::RvPcrelLo12I,
        RelocKind::LaB26,
        RelocKind::LaPcalaHi20,
        RelocKind::LaPcalaLo12,
        RelocKind::PpcRel24,
        RelocKind::PpcRel16Ha,
        RelocKind::PpcRel16Lo,
        RelocKind::A64TlsLeHi12,
        RelocKind::A64TlsLeLo12,
        RelocKind::RvTprelHi20,
        RelocKind::RvTprelLo12I,
        RelocKind::LaTlsLeHi20,
        RelocKind::LaTlsLeLo12,
        RelocKind::PpcTprel16Ha,
        RelocKind::PpcTprel16Lo,
        RelocKind::MipsCall26,
        RelocKind::MipsHighest,
        RelocKind::MipsHigher,
        RelocKind::MipsHi16,
        RelocKind::MipsLo16,
        RelocKind::S390Pc32Dbl,
        RelocKind::S390Plt32Dbl,
        RelocKind::SparcCall30,
        RelocKind::SparcH44,
        RelocKind::SparcM44,
        RelocKind::SparcL44,
        RelocKind::Abs32,
        RelocKind::ArmCall,
        RelocKind::ArmMovwAbs,
        RelocKind::ArmMovtAbs,
        RelocKind::ArmPrel31,
        RelocKind::ArmNone,
        RelocKind::WasmFunction,
        RelocKind::WasmImport,
        RelocKind::WasmType,
        RelocKind::WasmAddress,
        RelocKind::WasmStackBottom,
        RelocKind::WasmResultGlobal,
        RelocKind::ImageRel32,
        RelocKind::RvGotHi20,
        RelocKind::LaGotHi20,
        RelocKind::LaGotLo12,
        RelocKind::S390GotEnt,
        RelocKind::PpcGot16Ha,
        RelocKind::PpcGot16LoDs,
        RelocKind::I386Got32X,
        RelocKind::I386GotOff,
        RelocKind::I386GotPc,
        RelocKind::I386Plt32,
        RelocKind::ArmGotPrel,
        RelocKind::ArmMovwPrel,
        RelocKind::ArmMovtPrel,
        RelocKind::MipsGpHi16,
        RelocKind::MipsGpLo16,
        RelocKind::MipsGotDisp,
        RelocKind::MipsGotPage,
        RelocKind::MipsGotOfst,
        RelocKind::MipsCall16,
        RelocKind::SparcPc22,
        RelocKind::SparcPc10,
        RelocKind::SparcGot22,
        RelocKind::SparcGot10,
        RelocKind::SparcWplt30,
        RelocKind::X64TpOff32,
        RelocKind::X64GotTpOff,
        RelocKind::X64TlsGd,
        RelocKind::X64TlsLd,
        RelocKind::X64DtpOff32,
        RelocKind::A64TlsIePage21,
        RelocKind::A64TlsIeLo12,
        RelocKind::A64TlsDescPage21,
        RelocKind::A64TlsDescLo12,
        RelocKind::A64TlsDescAddLo12,
        RelocKind::A64TlsDescCall,
        RelocKind::RvTlsGotHi20,
        RelocKind::RvTlsDescHi20,
        RelocKind::RvTlsDescLoadLo12,
        RelocKind::RvTlsDescAddLo12,
        RelocKind::RvTlsDescCall,
        RelocKind::ArmTlsLe32,
        RelocKind::ArmTlsIe32,
        RelocKind::ArmTlsGd32,
        RelocKind::I386TlsLe,
        RelocKind::I386TlsGotIe,
        RelocKind::I386TlsGd,
        RelocKind::I386TlsLdm,
        RelocKind::I386TlsLdo32,
        RelocKind::ThmCall,
        RelocKind::ThmMovwAbs,
        RelocKind::ThmMovtAbs,
        RelocKind::ThmMovwPrel,
        RelocKind::ThmMovtPrel,
        RelocKind::RvTlsGdHi20,
        RelocKind::I386Own32,
        RelocKind::RvJal,
        RelocKind::RvHi20,
        RelocKind::RvLo12I,
        RelocKind::RvLo12S,
        RelocKind::RvPcrelLo12S,
        RelocKind::Apart,
    ];

    /// The kind of the number [`RelocKind::index`] gives.
    pub fn of_index(index: u8) -> Option<RelocKind> {
        let at = index as usize;
        let tls = |n: usize| tls::Reloc::ALL.get(n).map(|&r| RelocKind::Tls(r));
        RelocKind::ALL.get(at).copied().or_else(|| tls(at.checked_sub(RelocKind::ALL.len())?))
    }

    /// A number of its own, for the machine code kept between builds (see
    /// [`reuse`]).
    pub fn index(self) -> u8 {
        match self {
            RelocKind::Tls(r) => RelocKind::ALL.len() as u8 + r as u8,
            RelocKind::Abs64 => 0,
            RelocKind::PcRel32 => 1,
            RelocKind::GotPcRel32 => 2,
            RelocKind::Call32 => 3,
            RelocKind::A64Call26 => 4,
            RelocKind::A64AdrPage21 => 5,
            RelocKind::A64AddLo12 => 6,
            RelocKind::A64GotPage21 => 7,
            RelocKind::A64GotLo12 => 8,
            RelocKind::RvCall => 9,
            RelocKind::RvPcrelHi20 => 10,
            RelocKind::RvPcrelLo12I => 11,
            RelocKind::LaB26 => 12,
            RelocKind::LaPcalaHi20 => 13,
            RelocKind::LaPcalaLo12 => 14,
            RelocKind::PpcRel24 => 15,
            RelocKind::PpcRel16Ha => 16,
            RelocKind::PpcRel16Lo => 17,
            RelocKind::A64TlsLeHi12 => 18,
            RelocKind::A64TlsLeLo12 => 19,
            RelocKind::RvTprelHi20 => 20,
            RelocKind::RvTprelLo12I => 21,
            RelocKind::LaTlsLeHi20 => 22,
            RelocKind::LaTlsLeLo12 => 23,
            RelocKind::PpcTprel16Ha => 24,
            RelocKind::PpcTprel16Lo => 25,
            RelocKind::MipsCall26 => 26,
            RelocKind::MipsHighest => 27,
            RelocKind::MipsHigher => 28,
            RelocKind::MipsHi16 => 29,
            RelocKind::MipsLo16 => 30,
            RelocKind::S390Pc32Dbl => 31,
            RelocKind::S390Plt32Dbl => 32,
            RelocKind::SparcCall30 => 33,
            RelocKind::SparcH44 => 34,
            RelocKind::SparcM44 => 35,
            RelocKind::SparcL44 => 36,
            RelocKind::Abs32 => 37,
            RelocKind::ArmCall => 38,
            RelocKind::ArmMovwAbs => 39,
            RelocKind::ArmMovtAbs => 40,
            RelocKind::ArmPrel31 => 41,
            RelocKind::ArmNone => 42,
            RelocKind::WasmFunction => 43,
            RelocKind::WasmImport => 44,
            RelocKind::WasmType => 45,
            RelocKind::WasmAddress => 46,
            RelocKind::WasmStackBottom => 47,
            RelocKind::WasmResultGlobal => 48,
            RelocKind::ImageRel32 => 49,
            RelocKind::RvGotHi20 => 50,
            RelocKind::LaGotHi20 => 51,
            RelocKind::LaGotLo12 => 52,
            RelocKind::S390GotEnt => 53,
            RelocKind::PpcGot16Ha => 54,
            RelocKind::PpcGot16LoDs => 55,
            RelocKind::I386Got32X => 56,
            RelocKind::I386GotOff => 57,
            RelocKind::I386GotPc => 58,
            RelocKind::I386Plt32 => 59,
            RelocKind::ArmGotPrel => 60,
            RelocKind::ArmMovwPrel => 61,
            RelocKind::ArmMovtPrel => 62,
            RelocKind::MipsGpHi16 => 63,
            RelocKind::MipsGpLo16 => 64,
            RelocKind::MipsGotDisp => 65,
            RelocKind::MipsGotPage => 66,
            RelocKind::MipsGotOfst => 67,
            RelocKind::MipsCall16 => 68,
            RelocKind::SparcPc22 => 69,
            RelocKind::SparcPc10 => 70,
            RelocKind::SparcGot22 => 71,
            RelocKind::SparcGot10 => 72,
            RelocKind::SparcWplt30 => 73,
            RelocKind::X64TpOff32 => 74,
            RelocKind::X64GotTpOff => 75,
            RelocKind::X64TlsGd => 76,
            RelocKind::X64TlsLd => 77,
            RelocKind::X64DtpOff32 => 78,
            RelocKind::A64TlsIePage21 => 79,
            RelocKind::A64TlsIeLo12 => 80,
            RelocKind::A64TlsDescPage21 => 81,
            RelocKind::A64TlsDescLo12 => 82,
            RelocKind::A64TlsDescAddLo12 => 83,
            RelocKind::A64TlsDescCall => 84,
            RelocKind::RvTlsGotHi20 => 85,
            RelocKind::RvTlsDescHi20 => 86,
            RelocKind::RvTlsDescLoadLo12 => 87,
            RelocKind::RvTlsDescAddLo12 => 88,
            RelocKind::RvTlsDescCall => 89,
            RelocKind::ArmTlsLe32 => 90,
            RelocKind::ArmTlsIe32 => 91,
            RelocKind::ArmTlsGd32 => 92,
            RelocKind::I386TlsLe => 93,
            RelocKind::I386TlsGotIe => 94,
            RelocKind::I386TlsGd => 95,
            RelocKind::I386TlsLdm => 96,
            RelocKind::I386TlsLdo32 => 97,
            RelocKind::ThmCall => 98,
            RelocKind::ThmMovwAbs => 99,
            RelocKind::ThmMovtAbs => 100,
            RelocKind::ThmMovwPrel => 101,
            RelocKind::ThmMovtPrel => 102,
            RelocKind::RvTlsGdHi20 => 103,
            RelocKind::I386Own32 => 104,
            RelocKind::RvJal => 105,
            RelocKind::RvHi20 => 106,
            RelocKind::RvLo12I => 107,
            RelocKind::RvLo12S => 108,
            RelocKind::RvPcrelLo12S => 109,
            RelocKind::Apart => 110,
        }
    }

    /// Whether the relocation reaches a thread-local variable: its symbol
    /// is then one (`STT_TLS`), but for the RISC-V ones that name an
    /// `auipc` ([`RelocKind::names_auipc`]).
    pub fn is_thread_local(self) -> bool {
        if let RelocKind::Tls(r) = self {
            return r.names_variable();
        }
        matches!(
            self,
            RelocKind::A64TlsLeHi12
                | RelocKind::A64TlsLeLo12
                | RelocKind::RvTprelHi20
                | RelocKind::RvTprelLo12I
                | RelocKind::LaTlsLeHi20
                | RelocKind::LaTlsLeLo12
                | RelocKind::PpcTprel16Ha
                | RelocKind::PpcTprel16Lo
                | RelocKind::X64TpOff32
                | RelocKind::X64GotTpOff
                | RelocKind::X64TlsGd
                | RelocKind::X64TlsLd
                | RelocKind::X64DtpOff32
                | RelocKind::A64TlsIePage21
                | RelocKind::A64TlsIeLo12
                | RelocKind::A64TlsDescPage21
                | RelocKind::A64TlsDescLo12
                | RelocKind::A64TlsDescAddLo12
                | RelocKind::A64TlsDescCall
                | RelocKind::RvTlsGotHi20
                | RelocKind::RvTlsGdHi20
                | RelocKind::RvTlsDescHi20
                | RelocKind::ArmTlsLe32
                | RelocKind::ArmTlsIe32
                | RelocKind::ArmTlsGd32
                | RelocKind::I386TlsLe
                | RelocKind::I386TlsGotIe
                | RelocKind::I386TlsGd
                | RelocKind::I386TlsLdm
                | RelocKind::I386TlsLdo32
        )
    }

    /// The relocations of ARM that fill a word of data among the
    /// instructions (an address of the GOT, of a thread-local variable, of
    /// a symbol where the processor has no `movw`), which the code reads
    /// and never runs.
    pub fn is_word_in_code(self) -> bool {
        matches!(
            self,
            RelocKind::ArmGotPrel
                | RelocKind::ArmTlsLe32
                | RelocKind::ArmTlsIe32
                | RelocKind::ArmTlsGd32
                | RelocKind::Abs32
                | RelocKind::PcRel32
        )
    }

    /// The RISC-V relocations whose symbol is the `auipc` they complete,
    /// at the offset in the function their addend holds.
    pub fn names_auipc(self) -> bool {
        matches!(
            self,
            RelocKind::RvPcrelLo12I
                | RelocKind::RvPcrelLo12S
                | RelocKind::RvTlsDescLoadLo12
                | RelocKind::RvTlsDescAddLo12
                | RelocKind::RvTlsDescCall
        )
    }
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
    /// The alignment of the code in memory: that of the backend, or more
    /// when the function asks for it ([`CompiledFunction::aligned_as`]).
    pub align: u32,
    /// Whether the code is in the Thumb-2 instruction set of ARMv7
    /// ([`thumb`]); that of the other functions of ARMv7 is in A32.
    pub thumb: bool,
}

impl CompiledFunction {
    /// Aligns the code as the function it was compiled from asks
    /// ([`ryvex_ir::Function::code_align`]), never below the alignment of
    /// the backend.
    pub fn aligned_as(&mut self, f: &ryvex_ir::Function) {
        self.align = self.align.max(f.code_align);
    }
}

/// A module in machine code, ready for an object file or the linker.
#[derive(Clone, Debug, PartialEq)]
pub struct Object {
    pub arch: Arch,
    /// The system whose conventions the code follows.
    pub os: Os,
    pub functions: Vec<CompiledFunction>,
    pub data: Vec<Data>,
    /// What the module says of its symbols besides.
    pub symbols: Symbols,
}

/// What a module says of its symbols besides their code and their data: most
/// say nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Symbols {
    /// The symbols the object names that no other may define
    /// ([`ryvex_ir::Module::weak_refs`]).
    pub weak_refs: Vec<String>,
    /// The other names of its functions and of its data.
    pub aliases: Vec<Alias>,
    /// The functions the loader chooses.
    pub ifuncs: Vec<Ifunc>,
    /// The section of each function that names one
    /// ([`ryvex_ir::Function::section`]).
    pub sections: Vec<(String, String)>,
    /// The definitions something outside may use
    /// ([`ryvex_ir::Module::used`]).
    pub used: Vec<Used>,
    /// The functions with instructions that do nothing at their start, and
    /// how many are before it ([`ryvex_ir::Entry`]).
    pub patchable: Vec<(String, u16)>,
}

impl Symbols {
    /// Those of a module.
    pub fn of(module: &ryvex_ir::Module) -> Symbols {
        Symbols {
            weak_refs: module.weak_refs.clone(),
            aliases: module.aliases.clone(),
            ifuncs: module.ifuncs.clone(),
            sections: module.functions.iter().filter_map(|f| Some((f.name.clone(), f.section.clone()?))).collect(),
            used: module.used.clone(),
            patchable: module
                .functions
                .iter()
                .filter(|f| f.entry.patchable())
                .map(|f| (f.name.clone(), f.entry.before))
                .collect(),
        }
    }
}

impl Object {
    /// The object of a module, once compiled: its code and its data as the
    /// backend gives them, the functions that ask for an alignment so
    /// aligned, its weak symbols and its aliases.
    pub fn of(
        module: &ryvex_ir::Module,
        arch: Arch,
        os: Os,
        mut functions: Vec<CompiledFunction>,
        data: Vec<Data>,
    ) -> Object {
        // Small code: no space between the functions. (The constants of
        // x86-64 are aligned in theirs.)
        let small = matches!(opt_goal::current(), Some(opt_goal::Goal::Size | opt_goal::Goal::AggressiveSize));
        if small && arch == Arch::I686 {
            functions.iter_mut().for_each(|f| f.align = 1);
        }
        let asking = module.functions.iter().filter(|f| f.code_align != 0).map(|f| (f.name.as_str(), f));
        let asking: std::collections::HashMap<&str, &ryvex_ir::Function> = asking.collect();
        if !asking.is_empty() {
            for code in &mut functions {
                if let Some(f) = asking.get(code.name.as_str()) {
                    code.aligned_as(f);
                }
            }
        }
        Object { arch, os, functions, data, symbols: Symbols::of(module) }
    }

    /// Whether `name` is defined in the object, in one way or another.
    pub fn defines(&self, name: &str) -> bool {
        self.functions.iter().any(|f| f.name == name)
            || self.data.iter().any(|d| d.name == name)
            || self.symbols.aliases.iter().any(|a| a.name == name)
            || self.symbols.ifuncs.iter().any(|i| i.name == name)
    }

    /// Refuses the functions the loader chooses ([`Ifunc`]), those with room
    /// at their start ([`Symbols::patchable`]) and what inline assembly
    /// writes in other sections ([`apart`]), for what writes or
    /// links something else than the ELF objects of a system linker.
    pub fn no_ifuncs(&self, by: &str) -> Result<()> {
        if let Some((name, _)) = self.symbols.patchable.first() {
            return Err(Error(format!(
                "@{name}: the list of the functions with instructions left at their start is not supported by {by}"
            )));
        }
        match self.symbols.ifuncs.first() {
            Some(i) => {
                Err(Error(format!("@{}: a function the loader chooses (`ifunc`) is not supported by {by}", i.name)))
            }
            None if apart::is_in(self) => {
                Err(Error(format!("inline assembly that writes in other sections is not supported by {by}")))
            }
            None => Ok(()),
        }
    }

    /// The section the function `name` asks for, if it names one.
    pub fn section_of(&self, name: &str) -> Option<&str> {
        self.symbols.sections.iter().find(|(f, _)| f == name).map(|(_, s)| s.as_str())
    }

    /// Whether the linker keeps the definition `name` though nothing reaches
    /// it.
    pub fn retains(&self, name: &str) -> bool {
        self.symbols.used.iter().any(|u| u.retain && u.symbol == name)
    }

    /// Whether `name` is a symbol that nothing may define.
    pub fn may_be_absent(&self, name: &str) -> bool {
        self.symbols.weak_refs.iter().any(|w| w == name)
    }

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
    /// Compiles a module for Linux.
    fn compile(&self, module: &ryvex_ir::Module) -> Result<Object>;
    /// Compiles a module for an operating system, with its calling
    /// conventions. A backend that only knows Linux refuses the others but
    /// FreeBSD, on the architectures RYVEX compiles for there, whose code is
    /// that of Linux once its requests to the system call the C library
    /// ([`freebsd::compile`]).
    fn compile_for(&self, module: &ryvex_ir::Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
            Os::Freebsd(_) if freebsd::supported(self.arch()) => freebsd::compile(self, module, os),
            _ => Err(Error(format!("{} code is not generated for {} yet", self.arch().name(), os.name()))),
        }
    }
}

/// Writes the relocatable object file of the object's system: ELF for Linux
/// and FreeBSD, PE/COFF for Windows, Mach-O for macOS.
pub fn write_object(obj: &Object) -> Result<Vec<u8>> {
    match obj.os {
        Os::Linux | Os::Freebsd(_) => elf::write_object(obj),
        Os::Windows => coff::write_object(obj),
        Os::Macos => macho::write_object(obj),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_of_relocation_has_its_number() {
        for (i, k) in RelocKind::ALL.iter().enumerate() {
            assert_eq!(k.index() as usize, i, "{k:?}");
        }
        for &r in tls::Reloc::ALL {
            assert_eq!(RelocKind::of_index(RelocKind::Tls(r).index()), Some(RelocKind::Tls(r)));
        }
    }

    #[test]
    fn targets_are_read_from_short_names_and_triples() {
        let t = |s: &str| Target::parse(s).map(Target::name);
        assert_eq!(t("aarch64").as_deref(), Some("aarch64-linux"));
        assert_eq!(t("x86_64-windows").as_deref(), Some("x86_64-windows"));
        assert_eq!(t("arm64-macos").as_deref(), Some("aarch64-macos"));
        assert_eq!(t("x86_64-pc-windows-msvc").as_deref(), Some("x86_64-windows"));
        assert_eq!(t("x86_64-w64-mingw32").as_deref(), Some("x86_64-windows"));
        assert_eq!(t("aarch64-w64-mingw32").as_deref(), Some("aarch64-windows"));
        assert_eq!(t("aarch64-pc-windows-gnullvm").as_deref(), Some("aarch64-windows"));
        assert_eq!(t("arm64-apple-macosx14.0").as_deref(), Some("aarch64-macos"));
        assert_eq!(t("x86_64-apple-darwin").as_deref(), Some("x86_64-macos"));
        assert_eq!(t("riscv64gc-unknown-linux-gnu").as_deref(), Some("riscv64-linux"));
        assert_eq!(t("loongarch64-unknown-linux-gnu").as_deref(), Some("loongarch64-linux"));
        assert_eq!(t("powerpc64le-unknown-linux-gnu").as_deref(), Some("ppc64le-linux"));
        assert_eq!(t("mips64el-unknown-linux-gnuabi64").as_deref(), Some("mips64el-linux"));
        assert_eq!(t("mips64-unknown-linux-gnuabi64").as_deref(), Some("mips64-linux"));
        assert_eq!(t("s390x-unknown-linux-gnu").as_deref(), Some("s390x-linux"));
        assert_eq!(t("s390x-ibm-linux-gnu").as_deref(), Some("s390x-linux"));
        assert_eq!(t("wasm32").as_deref(), Some("wasm32"));
        assert_eq!(t("i686-unknown-linux-gnu").as_deref(), Some("i686-linux"));
        assert_eq!(t("i386").as_deref(), Some("i686-linux"));
        assert_eq!(t("riscv32-unknown-linux-gnu").as_deref(), Some("riscv32-linux"));
        assert_eq!(t("riscv32gc-linux").as_deref(), Some("riscv32-linux"));
        assert_eq!(t("armv7-unknown-linux-gnueabihf").as_deref(), Some("armv7-linux"));
        // `arm` is ARMv4T for clang: `ryvex cc` reads it ([`arm`]).
        assert_eq!(t("arm-linux"), None);
        assert_eq!(t("armv7a-linux-gnueabi"), None);
        assert_eq!(t("armhf-linux").as_deref(), Some("armv7-linux"));
        assert_eq!(t("sparc-linux"), None);
        // Big-endian PowerPC64: ELFv1 where clang's triple has glibc.
        assert_eq!(t("ppc64").as_deref(), Some("ppc64-linux"));
        assert_eq!(t("powerpc64-linux").as_deref(), Some("ppc64-linux"));
        assert_eq!(t("powerpc64-unknown-linux-musl").as_deref(), Some("ppc64-linux"));
        assert_eq!(t("ppc64-elfv2").as_deref(), Some("ppc64-linux"));
        assert_eq!(t("powerpc64-linux-gnu-elfv2").as_deref(), Some("ppc64-linux"));
        assert_eq!(t("ppc64-elfv1").as_deref(), Some("ppc64-elfv1-linux"));
        assert_eq!(t("ppc64-elfv1-linux").as_deref(), Some("ppc64-elfv1-linux"));
        assert_eq!(t("powerpc64-linux-gnu").as_deref(), Some("ppc64-elfv1-linux"));
        assert_eq!(t("powerpc64-unknown-linux-gnu").as_deref(), Some("ppc64-elfv1-linux"));
        assert_eq!(Target::parse("x86-64"), Target::parse("x86_64"));
        assert_eq!(Target::parse("x86-64-windows"), Target::parse("x86_64-windows"));
        assert_eq!(Target::parse("x86-linux").map(|t| t.arch), Some(Arch::I686));
        assert_eq!(Target::parse("powerpc64-linux-gnu"), Some(Target::PPC64_ELFV1));
        assert_eq!(t("powerpc64le-linux-gnu").as_deref(), Some("ppc64le-linux"));
        assert_eq!(t("ppc64le-elfv1"), None);
        assert_eq!(t("x86_64-elfv1"), None);
        // Android: a Linux, with the API level of the triple.
        assert_eq!(t("aarch64-linux-android").as_deref(), Some("aarch64-linux-android"));
        assert_eq!(t("aarch64-linux-android21").as_deref(), Some("aarch64-linux-android21"));
        assert_eq!(t("x86_64-unknown-linux-android35").as_deref(), Some("x86_64-linux-android35"));
        assert_eq!(t("armv7a-linux-androideabi24").as_deref(), Some("armv7-linux-android24"));
        assert_eq!(t("riscv64-linux-android"), Some("riscv64-linux-android".into()));
        assert_eq!(t("aarch64-android21").as_deref(), Some("aarch64-linux-android21"));
        assert_eq!(t("aarch64-windows-android"), None);
        assert_eq!(t("aarch64-linux-androidx"), None);
        let android = Target::parse("aarch64-linux-android21").unwrap();
        assert_eq!(android, Target::android(Arch::Aarch64, 21));
        assert!(android.is_android() && android.emulated_tls());
        assert_eq!(android.android_api(), Some(21));
        assert_eq!(Target::parse(&android.name()), Some(android));
        let plain = Target::parse("aarch64-linux-android").unwrap();
        assert!(plain.emulated_tls() && plain.android_api().is_none());
        assert!(!Target::android(Arch::X86_64, 29).emulated_tls());
        assert!(!Target::new(Arch::Aarch64, Os::Linux).is_android());
        // FreeBSD: the major version of the release of the triple.
        assert_eq!(t("x86_64-unknown-freebsd15.1").as_deref(), Some("x86_64-freebsd15"));
        assert_eq!(t("amd64-freebsd").as_deref(), Some("x86_64-freebsd"));
        assert_eq!(t("aarch64-unknown-freebsd14").as_deref(), Some("aarch64-freebsd14"));
        assert_eq!(t("riscv64-freebsd15").as_deref(), Some("riscv64-freebsd15"));
        assert_eq!(t("x86_64-unknown-freebsdx"), None);
        assert_eq!(t("wasm32-freebsd"), None);
        assert_eq!(t("aarch64-freebsd-android21"), None);
        let freebsd = Target::parse("aarch64-unknown-freebsd15.1").unwrap();
        assert_eq!(freebsd, Target::freebsd(Arch::Aarch64, 15));
        assert!(freebsd.is_freebsd() && freebsd.os.elf() && !freebsd.is_android() && !freebsd.emulated_tls());
        assert_eq!(Target::parse(&freebsd.name()), Some(freebsd));
        assert_eq!(Target::parse("x86_64-freebsd").map(|t| t.os), Some(Os::Freebsd(0)));
        assert!(Os::Linux.elf() && !Os::Macos.elf() && !Os::Windows.elf());
    }
}
