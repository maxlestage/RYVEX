//! FreeBSD: what RYVEX does there besides what it does on Linux.
//!
//! FreeBSD has ELF objects and executables and, on each architecture, the
//! System V conventions of Linux there: the code of a function is the same
//! on both, and so are the relocations of its object. What differs is the
//! system around it:
//!
//! - the header of each ELF file says FreeBSD (`ELFOSABI_FREEBSD`, 9), as
//!   clang writes it; the start file `crt1.o` of the base system adds the
//!   note that tells the kernel which release the program was built for
//!   (`.note.tag`, `NT_FREEBSD_ABI_TAG`);
//! - a program reaches the kernel through the C library of the base system
//!   (`libc.so.7` or `libc.a`, with `libsys` since FreeBSD 15), not by
//!   system calls of its own: the `sys` operations of the IR call its
//!   functions, as on macOS ([`crate::darwin::prepare_for`]), the number of
//!   an error read where `__error()` says the thread keeps it;
//! - executables are linked by `ld.lld` with the start files, the C
//!   library and the compiler's library (`libgcc.a`, which is compiler-rt
//!   there) of the base system, and loaded by `/libexec/ld-elf.so.1`.
//!
//! The base system of the target is a directory laid out as the root of a
//! FreeBSD (`usr/include`, `usr/lib`, `lib`, `libexec`): the `--sysroot` of
//! a command, else, under the directory `$RYVEX_FREEBSD_SYSROOT` names, the
//! one named as FreeBSD names the architecture (`amd64`, `aarch64`,
//! `riscv64`), or that directory itself; `/` on a FreeBSD host.
//!
//! RYVEX compiles for FreeBSD on x86-64, AArch64 and RISC-V 64, where its
//! conventions are those of Linux ([`supported`]); the `long double` there
//! is that of Linux too (the 80-bit type of x87 on x86-64, the binary128
//! of IEEE 754 on the others). Its PowerPC64 has a `long double` of 64
//! bits in ELFv2, on both byte orders, which RYVEX does not have for
//! little-endian PowerPC64.

use crate::darwin::System;
use crate::{Arch, Backend, Object, Os, Result, Target};
use ryvex_ir::Module;
use std::path::{Path, PathBuf};

/// The mark of FreeBSD in the header of an ELF file (`EI_OSABI`).
pub const ELFOSABI_FREEBSD: u8 = 9;

/// The dynamic loader of FreeBSD, which its executables name.
pub const INTERPRETER: &str = "/libexec/ld-elf.so.1";

/// The C library of FreeBSD, for the `sys` operations of the IR: the
/// numbers of its clocks (`<sys/_clock_id.h>`).
pub const SYSTEM: System = System { name: "FreeBSD", library: "the C library", clocks: [0, 4, 15, 14] };

/// The version of FreeBSD clang defines `__FreeBSD__` to when the triple
/// names none (`x86_64-unknown-freebsd`).
pub const UNNAMED_VERSION: u16 = 8;

/// Whether RYVEX compiles for FreeBSD on an architecture.
pub fn supported(arch: Arch) -> bool {
    matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64)
}

/// Why RYVEX does not compile for FreeBSD on an architecture, if it does
/// not.
pub fn refused(arch: Arch) -> Option<String> {
    match arch {
        _ if supported(arch) => None,
        Arch::Ppc64 | Arch::Ppc64le => Some(
            "the PowerPC64 of FreeBSD has a `long double` of 64 bits and conventions of its own beside those \
             of Linux: RYVEX compiles for FreeBSD on x86_64, aarch64 and riscv64"
                .into(),
        ),
        _ => Some(format!("RYVEX compiles for FreeBSD on x86_64, aarch64 and riscv64, not on {}", arch.name())),
    }
}

/// The name FreeBSD gives the architecture (`uname -p`, `MACHINE_ARCH`):
/// that of the directory of its base system under `$RYVEX_FREEBSD_SYSROOT`.
pub fn machine_arch(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "amd64",
        Arch::Aarch64 => "aarch64",
        Arch::Riscv64 => "riscv64",
        Arch::Ppc64 => "powerpc64",
        Arch::Ppc64le => "powerpc64le",
        Arch::I686 => "i386",
        Arch::Armv7 => "armv7",
        a => a.name(),
    }
}

/// The triple of clang for the target: `x86_64-unknown-freebsd15`,
/// `aarch64-unknown-freebsd` when it names no version.
pub fn triple(target: Target) -> String {
    let arch = match target.arch {
        Arch::Ppc64le => "powerpc64le",
        Arch::Ppc64 => "powerpc64",
        a => a.name(),
    };
    match target.os {
        Os::Freebsd(0) => format!("{arch}-unknown-freebsd"),
        Os::Freebsd(version) => format!("{arch}-unknown-freebsd{version}"),
        _ => format!("{arch}-unknown-freebsd"),
    }
}

/// The version of FreeBSD a target is compiled for, as clang reads its
/// triple: that of the triple, else 8.
pub fn version(target: Target) -> u16 {
    match target.os {
        Os::Freebsd(0) => UNNAMED_VERSION,
        Os::Freebsd(version) => version,
        _ => 0,
    }
}

/// Whether a directory is the root of a base system: it has headers.
fn is_root(dir: &Path) -> bool {
    dir.join("usr/include/sys/cdefs.h").is_file()
}

/// The base system of a target, for its headers and its libraries: the
/// directory that `$RYVEX_FREEBSD_SYSROOT` names, or the one of the
/// architecture there; `/` on a FreeBSD host. Why there is none.
pub fn sysroot(target: Target) -> std::result::Result<PathBuf, String> {
    if let Some(why) = refused(target.arch) {
        return Err(format!("{}: {why}", target.name()));
    }
    if let Some(dir) = std::env::var_os("RYVEX_FREEBSD_SYSROOT").filter(|d| !d.is_empty()).map(PathBuf::from) {
        let own = dir.join(machine_arch(target.arch));
        if is_root(&own) {
            return Ok(own);
        }
        if is_root(&dir) {
            return Ok(dir);
        }
        return Err(format!(
            "{}: RYVEX_FREEBSD_SYSROOT names {}, which has no base system of FreeBSD (usr/include) for {} \
             (in {}, or in itself)",
            target.name(),
            dir.display(),
            target.arch.name(),
            own.display()
        ));
    }
    if std::env::consts::OS == "freebsd" && is_root(Path::new("/")) {
        return Ok(PathBuf::from("/"));
    }
    Err(format!(
        "{}: no base system of FreeBSD (--sysroot DIR, or RYVEX_FREEBSD_SYSROOT naming a directory with the \
         files of base.txz for {}, or with one such directory for each architecture: amd64, aarch64, riscv64)",
        target.name(),
        machine_arch(target.arch)
    ))
}

/// The directories of the headers of the base system under its root.
pub fn include_dirs(root: &Path) -> Vec<PathBuf> {
    vec![root.join("usr/include")]
}

/// Compiles a module for FreeBSD with a backend of Linux: its requests to
/// the system call the C library ([`crate::darwin::prepare_for`]), the
/// object says FreeBSD.
pub fn compile<B: Backend + ?Sized>(backend: &B, module: &Module, os: Os) -> Result<Object> {
    let prepared = crate::darwin::prepare_for(module, &SYSTEM)?;
    let mut object = backend.compile(&prepared)?;
    object.os = os;
    Ok(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_freebsd() {
        let x64 = Target::freebsd(Arch::X86_64, 15);
        assert_eq!(triple(x64), "x86_64-unknown-freebsd15");
        assert_eq!(triple(Target::freebsd(Arch::Aarch64, 0)), "aarch64-unknown-freebsd");
        assert_eq!(version(x64), 15);
        assert_eq!(version(Target::freebsd(Arch::Riscv64, 0)), 8);
        assert_eq!(machine_arch(Arch::X86_64), "amd64");
        assert!(supported(Arch::Riscv64) && !supported(Arch::Ppc64) && !supported(Arch::I686));
        assert!(refused(Arch::Ppc64le).unwrap().contains("long double"));
        let err = sysroot(Target::freebsd(Arch::I686, 15)).unwrap_err();
        assert!(err.starts_with("i686-freebsd15: "), "{err}");
    }

    #[test]
    fn requests_to_the_system_call_the_c_library() {
        let m = ryvex_ir::parse::module(
            r#"
data mut @buf align 8 = zeroes 16
export fn @main() -> i32 {
b0:
  v0:ptr = addr @buf
  v1:i32 = iconst 1
  v2:i64 = sys clock(v1, v0)
  ret v1
}
"#,
        )
        .unwrap();
        let p = crate::darwin::prepare_for(&m, &SYSTEM).unwrap();
        ryvex_ir::verify::module(&p).unwrap();
        let clock = p.function(crate::darwin::CLOCK).unwrap();
        let constants: Vec<u64> = clock
            .insts
            .iter()
            .filter_map(|i| match i.inst {
                ryvex_ir::Inst::Iconst(c) if i.ty == Some(ryvex_ir::Type::I32) => Some(c),
                _ => None,
            })
            .collect();
        // The clocks of FreeBSD: CLOCK_MONOTONIC is 4, the times of the
        // process and of the thread 15 and 14.
        for c in [4, 15, 14] {
            assert!(constants.contains(&c), "{constants:?}");
        }
        assert!(!constants.contains(&6) && !constants.contains(&16), "{constants:?}");
    }
}
