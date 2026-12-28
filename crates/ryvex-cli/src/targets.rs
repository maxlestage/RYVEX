//! The backends RYVEX has, by architecture.

use ryvex_codegen::{Abi, Arch, Backend, Error, Os, Result, Target};
use ryvex_ir::Module;

/// Compiles a module: a static executable, or with `object` a relocatable
/// object; a `.wasm` module for WebAssembly.
pub fn compile(m: &Module, arch: Arch, object: bool) -> Result<Vec<u8>> {
    ryvex_codegen::threads::check(m, Target::new(arch, Os::Linux), !object)?;
    match (arch, object) {
        (Arch::X86_64, false) => ryvex_x64::compile_executable(m),
        (Arch::X86_64, true) => ryvex_codegen::elf::write_object(&ryvex_x64::X64.compile(m)?),
        (Arch::Aarch64, false) => ryvex_a64::compile_executable(m),
        (Arch::Aarch64, true) => ryvex_codegen::elf::write_object(&ryvex_a64::A64.compile(m)?),
        (Arch::Riscv64, false) => ryvex_rv64::compile_executable(m),
        (Arch::Riscv64, true) => ryvex_codegen::elf::write_object(&ryvex_rv64::Rv64.compile(m)?),
        (Arch::Loongarch64, false) => ryvex_la64::compile_executable(m),
        (Arch::Loongarch64, true) => ryvex_codegen::elf::write_object(&ryvex_la64::La64.compile(m)?),
        (Arch::Ppc64le, false) => ryvex_ppc64::compile_executable(m),
        (Arch::Ppc64le, true) => ryvex_codegen::elf::write_object(&ryvex_ppc64::Ppc64.compile(m)?),
        (Arch::Mips64el, false) => ryvex_mips64::compile_executable(m),
        (Arch::Mips64el, true) => ryvex_codegen::elf::write_object(&ryvex_mips64::Mips64el.compile(m)?),
        (Arch::S390x, false) => ryvex_s390x::compile_executable(m),
        (Arch::S390x, true) => ryvex_codegen::elf::write_object(&ryvex_s390x::S390x.compile(m)?),
        (Arch::Mips64, false) => ryvex_mips64::compile_executable_in(ryvex_ir::ByteOrder::Big, m),
        (Arch::Mips64, true) => ryvex_codegen::elf::write_object(&ryvex_mips64::Mips64.compile(m)?),
        (Arch::Ppc64, false) => ryvex_ppc64::compile_executable_in(ryvex_ir::ByteOrder::Big, m),
        (Arch::Ppc64, true) => ryvex_codegen::elf::write_object(&ryvex_ppc64::Ppc64be.compile(m)?),
        (Arch::Sparc64, false) => ryvex_sparc64::compile_executable(m),
        (Arch::Sparc64, true) => ryvex_codegen::elf::write_object(&ryvex_sparc64::Sparc64.compile(m)?),
        (Arch::I686, false) => ryvex_x86::compile_executable(m),
        (Arch::I686, true) => ryvex_codegen::elf::write_object(&ryvex_x86::I686.compile(m)?),
        (Arch::Riscv32, false) => ryvex_rv32::compile_executable(m),
        (Arch::Riscv32, true) => ryvex_codegen::elf::write_object(&ryvex_rv32::Rv32.compile(m)?),
        (Arch::Armv7, false) => ryvex_armv7::compile_executable(m),
        (Arch::Armv7, true) => ryvex_codegen::elf::write_object(&ryvex_armv7::Armv7.compile(m)?),
        // A module of LLVM IR has objects; one of the IR of RYVEX is whole.
        (Arch::Wasm32, true) if ryvex_codegen::wasm::current().c => ryvex_wasm::compile_object(m),
        (Arch::Wasm32, _) => ryvex_wasm::compile_module(m),
    }
}

/// Compiles the functions of a module for a target, as an object would
/// hold them, without writing the object: what a worker of a distributed
/// build does ([`crate::dist`]). For WebAssembly, the bodies of the
/// functions, with their references to the module (no object is written of
/// them: the module is put together from them).
pub fn compile_functions(m: &Module, target: Target) -> Result<ryvex_codegen::Object> {
    let (os, arch) = (target.os, target.arch);
    if target.abi == Abi::Elfv1 {
        return ryvex_ppc64::Ppc64Elfv1.compile(m);
    }
    match (os, arch) {
        (_, Arch::Wasm32) => Ok(ryvex_codegen::Object {
            arch,
            os,
            functions: ryvex_wasm::compile_functions(m)?,
            data: vec![],
            symbols: Default::default(),
        }),
        (Os::Macos | Os::Windows | Os::Freebsd(_), Arch::X86_64) => ryvex_x64::X64.compile_for(m, os),
        (Os::Macos | Os::Windows | Os::Freebsd(_), Arch::Aarch64) => ryvex_a64::A64.compile_for(m, os),
        (Os::Freebsd(_), Arch::Riscv64) => ryvex_rv64::Rv64.compile_for(m, os),
        (Os::Linux, Arch::X86_64) => ryvex_x64::X64.compile(m),
        (Os::Linux, Arch::Aarch64) => ryvex_a64::A64.compile(m),
        (Os::Linux, Arch::Riscv64) => ryvex_rv64::Rv64.compile(m),
        (Os::Linux, Arch::Loongarch64) => ryvex_la64::La64.compile(m),
        (Os::Linux, Arch::Ppc64le) => ryvex_ppc64::Ppc64.compile(m),
        (Os::Linux, Arch::Ppc64) => ryvex_ppc64::Ppc64be.compile(m),
        (Os::Linux, Arch::Mips64el) => ryvex_mips64::Mips64el.compile(m),
        (Os::Linux, Arch::Mips64) => ryvex_mips64::Mips64.compile(m),
        (Os::Linux, Arch::S390x) => ryvex_s390x::S390x.compile(m),
        (Os::Linux, Arch::Sparc64) => ryvex_sparc64::Sparc64.compile(m),
        (Os::Linux, Arch::I686) => ryvex_x86::I686.compile(m),
        (Os::Linux, Arch::Riscv32) => ryvex_rv32::Rv32.compile(m),
        (Os::Linux, Arch::Armv7) if target.softfp() => ryvex_armv7::Armv7Softfp.compile(m),
        (Os::Linux, Arch::Armv7) => ryvex_armv7::Armv7.compile(m),
        _ => Err(Error(format!("{} is not a target RYVEX generates code for yet", target.name()))),
    }
}

/// Compiles a module for a target: an architecture on an operating system.
/// Linux gets ELF and RYVEX's own static executables; macOS gets Mach-O, its
/// executables linked by `ld64.lld` against libSystem; Windows, on x86-64
/// and ARM64, gets COFF objects and PE32+ executables RYVEX links itself,
/// against kernel32 (and bcrypt for random bytes) only. Big-endian
/// PowerPC64 in ELFv1 gets objects only, for GNU ld. The objects for
/// Android have code of position at the least, as Android loads its
/// executables (clang's -fPIE there). FreeBSD gets ELF objects, linked by
/// `ld.lld` with its base system ([`crate::crosslink`]).
pub fn compile_for(m: &Module, target: Target, object: bool) -> Result<Vec<u8>> {
    ryvex_codegen::threads::check(m, target, !object)?;
    let position = ryvex_codegen::pic::current();
    if object && target.is_android() && position.model == ryvex_codegen::pic::Model::Static {
        let pie = ryvex_codegen::pic::Position { model: ryvex_codegen::pic::Model::Pie, ..(*position).clone() };
        return ryvex_codegen::pic::with(pie, || compile_for(m, target, object));
    }
    if target.abi == Abi::Elfv1 {
        return match object {
            true => ryvex_codegen::elf::write_object(&ryvex_ppc64::Ppc64Elfv1.compile(m)?),
            false => Err(Error(elfv1_executables(target))),
        };
    }
    // ARMv7 Android passes floating-point values in the integer registers
    // (`armeabi-v7a`, softfp).
    if target.softfp() && object {
        return ryvex_codegen::elf::write_object(&ryvex_armv7::Armv7Softfp.compile(m)?);
    }
    match (target.os, target.arch, object) {
        (_, Arch::Wasm32, _) | (Os::Linux, _, _) => compile(m, target.arch, object),
        (Os::Freebsd(_), _, true) => ryvex_codegen::write_object(&compile_functions(m, target)?),
        (Os::Freebsd(_), _, false) => Err(Error(format!(
            "{}: RYVEX writes objects for FreeBSD (ryvex cc -c, ryvex ir build --object); its executables are \
             linked by ld.lld with the C library of its base system (ryvex cc links them so)",
            target.name()
        ))),
        (Os::Macos, Arch::Aarch64, true) => ryvex_codegen::write_object(&ryvex_a64::A64.compile_for(m, Os::Macos)?),
        (Os::Macos, Arch::X86_64, true) => ryvex_codegen::write_object(&ryvex_x64::X64.compile_for(m, Os::Macos)?),
        (Os::Macos, Arch::Aarch64, false) => ryvex_a64::darwin::compile_executable(m),
        (Os::Macos, Arch::X86_64, false) => ryvex_x64::darwin::compile_executable(m),
        (Os::Windows, Arch::X86_64, true) => ryvex_codegen::write_object(&ryvex_x64::X64.compile_for(m, Os::Windows)?),
        (Os::Windows, Arch::X86_64, false) => ryvex_x64::win64::compile_executable(m),
        (Os::Windows, Arch::Aarch64, true) => ryvex_codegen::write_object(&ryvex_a64::A64.compile_for(m, Os::Windows)?),
        (Os::Windows, Arch::Aarch64, false) => ryvex_a64::windows::compile_executable(m),
        _ => Err(Error(format!("{} is not a target RYVEX generates code for yet", target.name()))),
    }
}

/// Why RYVEX writes no executable for a target of ELFv1: its objects are
/// linked by GNU ld, with the C library of the system.
pub fn elfv1_executables(target: Target) -> String {
    format!(
        "{}: RYVEX writes objects of PowerPC64 ELFv1 (ryvex ir build --object, ryvex cc -c) and does not link them: \
         link them with GNU ld (powerpc64-linux-gnu-ld, or the cc of a big-endian PowerPC64 glibc); the executables \
         RYVEX links itself are ELFv2 (--target ppc64)",
        target.name()
    )
}
