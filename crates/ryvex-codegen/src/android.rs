//! Android: the files of its native development kit (the NDK) that the
//! compilation and the linking of a program for it need, found where the
//! NDK was unpacked.
//!
//! The NDK is the directory that `$ANDROID_NDK_ROOT` names (else
//! `$ANDROID_NDK_HOME`, else `$ANDROID_NDK`), as its own tools and the
//! build systems that use it name it. Its clang, its linker and the files
//! of its system are in `toolchains/llvm/prebuilt/HOST` (`linux-x86_64`
//! on an x86-64 Linux); the system is its `sysroot`:
//!
//! - the headers of bionic, the C library of Android, in `usr/include`,
//!   and those that depend on the architecture in `usr/include/TRIPLE`;
//! - for each API level, the start files of an executable
//!   (`crtbegin_dynamic.o`, `crtend_android.o`) and the shared libraries a
//!   program is linked against (`libc.so`, `libm.so`, `libdl.so`) in
//!   `usr/lib/TRIPLE/LEVEL`; the static C library (`libc.a`, `libm.a`) and
//!   the start file of a static executable (`crtbegin_static.o`) in
//!   `usr/lib/TRIPLE`;
//! - beside it, in `lib/clang/VERSION/lib/linux`, the library of the
//!   compiler (`libclang_rt.builtins-ARCH-android.a`: the arithmetic of
//!   the binary128 `long double`, `__emutls_get_address`) and, in
//!   `lib/clang/VERSION/lib/linux/ARCH`, `libunwind.a`.
//!
//! RYVEX compiles for Android on AArch64, x86-64, RISC-V 64, ARMv7 and
//! i686, whose conventions are those of Linux there, but for:
//!
//! - the `long double` of x86-64, the binary128 of IEEE 754 (that of
//!   i686 is a `double`);
//! - the 32-bit ARM of `armeabi-v7a`, whose calls pass floats in the core
//!   registers and on the stack as the base standard of the AAPCS has them
//!   (`-mfloat-abi=softfp` of clang: VFP instructions, the convention of
//!   soft float), not in those of VFP as on Linux ([`Target::softfp`]);
//! - the canary of the stack protector, read from a slot of the thread
//!   block where bionic keeps it but on ARMv7 ([`crate::stack_protector`]).
//!
//! Its thread-local variables are emulated below API level 29; from it on
//! they are those of ELF on AArch64, x86-64 and RISC-V 64 only
//! ([`elf_tls_supported`]).

use crate::{Arch, Target};
use ryvex_ir::{Data, Reloc, RelocForm};
use std::path::{Path, PathBuf};

/// Whether RYVEX compiles for Android on an architecture.
pub fn supported(arch: Arch) -> bool {
    matches!(arch, Arch::Aarch64 | Arch::X86_64 | Arch::Riscv64 | Arch::Armv7 | Arch::I686)
}

/// Why RYVEX does not compile for Android on an architecture, if it does
/// not.
pub fn refused(arch: Arch) -> Option<String> {
    (!supported(arch)).then(|| {
        format!("RYVEX compiles for Android on aarch64, x86_64, riscv64, armv7 and i686, not on {}", arch.name())
    })
}

/// Whether the thread-local variables of ELF (Android from API level 29)
/// are compiled for an architecture: AArch64, x86-64 and RISC-V 64, whose
/// backends write the accesses of each model ([`crate::tls`]). ARMv7 and
/// i686 have the emulated ones only (below API level 29).
pub fn elf_tls_supported(arch: Arch) -> bool {
    matches!(arch, Arch::Aarch64 | Arch::X86_64 | Arch::Riscv64)
}

/// Why a thread-local variable is refused for a target: Android from API
/// level 29 on ARMv7 and i686 ([`elf_tls_supported`]).
pub fn elf_tls_refused(target: Target) -> Option<String> {
    (target.elf_tls() && !elf_tls_supported(target.arch)).then(|| {
        format!(
            "{}: the thread-local variables of ELF (Android from API level 29) are compiled for aarch64, x86_64 \
             and riscv64; on {} RYVEX has the emulated ones of the API levels below 29 \
             (__emutls_get_address): target an API level below 29 (the program runs on the later ones)",
            target.name(),
            target.arch.name()
        )
    })
}

/// The name of the architecture in the library of the compiler
/// (`libclang_rt.builtins-ARCH-android.a`): `arm` for ARMv7.
fn builtins_arch(arch: Arch) -> &'static str {
    match arch {
        Arch::Armv7 => "arm",
        a => a.name(),
    }
}

/// The directory of the libraries of clang for an architecture
/// (`libunwind.a`): `arm` for ARMv7, `i386` for i686.
fn clang_arch_dir(arch: Arch) -> &'static str {
    match arch {
        Arch::Armv7 => "arm",
        Arch::I686 => "i386",
        a => a.name(),
    }
}

/// The largest page the linker aligns the segments of an executable to,
/// as the clang of the NDK asks it: 16 KiB on the 64-bit architectures
/// (Android 15 has such pages), 4 KiB on ARMv7; nothing on i686 (the 4 KiB
/// of the linker).
pub fn max_page_size(arch: Arch) -> Option<u32> {
    match arch {
        Arch::Armv7 => Some(4096),
        Arch::I686 => None,
        _ => Some(16384),
    }
}

/// The name of the architecture in the directories of the NDK:
/// `aarch64-linux-android`...
pub fn triple(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64-linux-android",
        Arch::Riscv64 => "riscv64-linux-android",
        Arch::Armv7 => "arm-linux-androideabi",
        Arch::I686 => "i686-linux-android",
        _ => "aarch64-linux-android",
    }
}

/// The dynamic loader of Android, which the executables name.
pub fn interpreter(arch: Arch) -> &'static str {
    if arch.pointer_bits() == 64 { "/system/bin/linker64" } else { "/system/bin/linker" }
}

/// The directory of the NDK the environment names, if it has the
/// toolchain of LLVM.
pub fn ndk() -> Option<PathBuf> {
    ["ANDROID_NDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|dir| dir.join("toolchains/llvm/prebuilt").is_dir())
}

/// The toolchain of an NDK: `toolchains/llvm/prebuilt/HOST`, the one
/// directory there that has a sysroot.
pub fn toolchain(ndk: &Path) -> Option<PathBuf> {
    let prebuilt = ndk.join("toolchains/llvm/prebuilt");
    let mut hosts: Vec<PathBuf> = std::fs::read_dir(&prebuilt)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("sysroot/usr/include").is_dir())
        .collect();
    hosts.sort();
    // The one of this machine first, when there are several.
    let own = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let at = hosts.iter().position(|p| p.file_name().is_some_and(|n| n.to_string_lossy() == own));
    Some(hosts.swap_remove(at.unwrap_or(0)))
}

/// The files of Android for a target, found in an NDK.
#[derive(Clone, Debug)]
pub struct Ndk {
    /// `toolchains/llvm/prebuilt/HOST`.
    pub toolchain: PathBuf,
    pub target: Target,
}

impl Ndk {
    /// The NDK of the environment ([`ndk`]), for an Android target; why
    /// there is none.
    pub fn find(target: Target) -> Result<Ndk, String> {
        if let Some(why) = refused(target.arch) {
            return Err(format!("{}: {why}", target.name()));
        }
        let missing = || {
            format!(
                "{}: no Android NDK (ANDROID_NDK_ROOT names the directory where it was unpacked, \
                 which has toolchains/llvm/prebuilt)",
                target.name()
            )
        };
        let toolchain = ndk().as_deref().and_then(toolchain).ok_or_else(missing)?;
        Ok(Ndk { toolchain, target })
    }

    /// The system of Android: `sysroot`.
    pub fn sysroot(&self) -> PathBuf {
        self.toolchain.join("sysroot")
    }

    /// The directories of the headers of bionic, in the order clang reads
    /// them: those of the architecture, then the others.
    pub fn include_dirs(&self) -> Vec<PathBuf> {
        let usr = self.sysroot().join("usr/include");
        vec![usr.join(triple(self.target.arch)), usr]
    }

    /// `usr/lib/TRIPLE`: the static C library, and the directories of the
    /// API levels.
    pub fn arch_lib_dir(&self) -> PathBuf {
        self.sysroot().join("usr/lib").join(triple(self.target.arch))
    }

    /// The API levels the NDK has for the architecture, in order.
    pub fn api_levels(&self) -> Vec<u16> {
        let mut levels: Vec<u16> = std::fs::read_dir(self.arch_lib_dir())
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().join("crtbegin_dynamic.o").is_file())
                    .filter_map(|e| e.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        levels.sort_unstable();
        levels
    }

    /// The directory of the start files and shared libraries of the API
    /// level of the target, or, when its name says none, of the oldest the
    /// NDK has (the level its build systems take by default).
    pub fn api_lib_dir(&self) -> Result<PathBuf, String> {
        let levels = self.api_levels();
        let level = match self.target.android_api() {
            Some(api) if levels.contains(&api) => api,
            Some(api) => {
                return Err(format!(
                    "{}: the NDK has no API level {api} for {} (it has {})",
                    self.target.name(),
                    triple(self.target.arch),
                    levels.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                ));
            }
            None => *levels
                .first()
                .ok_or_else(|| format!("{}: no API level in {}", self.target.name(), self.arch_lib_dir().display()))?,
        };
        Ok(self.arch_lib_dir().join(level.to_string()))
    }

    /// The directory of the libraries of clang: `lib/clang/VERSION/lib/linux`
    /// of the newest version.
    pub fn clang_lib_dir(&self) -> Option<PathBuf> {
        let mut versions: Vec<PathBuf> = std::fs::read_dir(self.toolchain.join("lib/clang"))
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path().join("lib/linux")))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort_by_key(|p| {
            let v = p.parent().and_then(Path::parent).and_then(Path::file_name);
            v.map(|n| n.to_string_lossy().split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>())
        });
        versions.pop()
    }

    /// `libclang_rt.builtins-ARCH-android.a`: the functions a compiler
    /// calls (the arithmetic of a binary128 `long double`,
    /// `__emutls_get_address`).
    pub fn builtins(&self) -> Option<PathBuf> {
        let arch = builtins_arch(self.target.arch);
        let file = self.clang_lib_dir()?.join(format!("libclang_rt.builtins-{arch}-android.a"));
        file.is_file().then_some(file)
    }

    /// The directory of `libunwind.a` for the architecture.
    pub fn unwind_dir(&self) -> Option<PathBuf> {
        let dir = self.clang_lib_dir()?.join(clang_arch_dir(self.target.arch));
        dir.join("libunwind.a").is_file().then_some(dir)
    }

    /// The clang of the NDK: `bin/clang`.
    pub fn clang(&self) -> PathBuf {
        self.toolchain.join("bin").join(if cfg!(windows) { "clang.exe" } else { "clang" })
    }

    /// The linker of the NDK: `bin/ld.lld`.
    pub fn linker(&self) -> PathBuf {
        self.toolchain.join("bin").join(if cfg!(windows) { "ld.lld.exe" } else { "ld.lld" })
    }
}

/// The function of the compiler's library that gives the address of a
/// thread-local variable in the running thread, where they are emulated.
pub const EMUTLS_GET_ADDRESS: &str = "__emutls_get_address";

/// A thread-local variable where they are emulated, as clang writes it:
/// its control variable `__emutls_v.NAME`, of the linkage of the variable
/// (four words: its size, its alignment, a word the library keeps, and the
/// address of its initial bytes or 0 for zeros), and those bytes,
/// `__emutls_t.NAME`, read-only.
pub fn emulated_tls(d: Data, pointer: u32) -> Vec<Data> {
    let zeros = d.bytes.iter().all(|&b| b == 0) && d.relocs.is_empty();
    let size = d.bytes.len() as u64 + d.zeros;
    let words = |v: [u64; 4]| -> Vec<u8> {
        v.iter().flat_map(|w| w.to_le_bytes()[..pointer as usize].to_vec()).collect::<Vec<u8>>()
    };
    let control = emutls_control(&d.name);
    let template = format!("__emutls_t.{}", d.name);
    let form = if pointer == 4 { RelocForm::Abs32 } else { RelocForm::Abs64 };
    let mut out = vec![Data {
        name: control,
        linkage: d.linkage,
        writable: true,
        align: pointer,
        bytes: words([size, u64::from(d.align), 0, 0]),
        zeros: 0,
        section: None,
        relocs: if zeros {
            vec![]
        } else {
            vec![Reloc { offset: 3 * pointer, symbol: template.clone(), addend: 0, form }]
        },
    }];
    if !zeros {
        out.push(Data { name: template, writable: false, section: None, ..d });
    }
    out
}

/// The control variable of a thread-local variable where they are
/// emulated: what [`EMUTLS_GET_ADDRESS`] is given.
pub fn emutls_control(name: &str) -> String {
    format!("__emutls_v.{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_android() {
        assert_eq!(triple(Arch::Aarch64), "aarch64-linux-android");
        assert_eq!(triple(Arch::X86_64), "x86_64-linux-android");
        assert_eq!(triple(Arch::Armv7), "arm-linux-androideabi");
        assert_eq!(interpreter(Arch::Aarch64), "/system/bin/linker64");
        assert_eq!(interpreter(Arch::I686), "/system/bin/linker");
        assert!(supported(Arch::Riscv64) && supported(Arch::Armv7) && supported(Arch::I686));
        assert!(!supported(Arch::Loongarch64) && refused(Arch::Loongarch64).unwrap().contains("loongarch64"));
        assert!(refused(Arch::X86_64).is_none() && refused(Arch::Armv7).is_none());
        assert_eq!((builtins_arch(Arch::Armv7), builtins_arch(Arch::I686)), ("arm", "i686"));
        assert_eq!((clang_arch_dir(Arch::Armv7), clang_arch_dir(Arch::I686)), ("arm", "i386"));
        assert_eq!(max_page_size(Arch::Armv7), Some(4096));
        let err = Ndk::find(Target::android(Arch::Loongarch64, 21)).unwrap_err();
        assert!(err.starts_with("loongarch64-linux-android21: "), "{err}");
        // ELF TLS: refused on the 32-bit architectures, emulated below 29.
        assert!(elf_tls_refused(Target::android(Arch::Armv7, 29)).unwrap().contains("below 29"));
        assert!(elf_tls_refused(Target::android(Arch::I686, 21)).is_none());
        assert!(elf_tls_refused(Target::android(Arch::X86_64, 29)).is_none());
    }
}
