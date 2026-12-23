//! Executables for macOS, linked by `ld64.lld`, the Mach-O linker of LLVM.
//!
//! RYVEX writes Mach-O objects itself (see [`crate::macho`]) but not yet the
//! executables: those hold what the loader of macOS wants (the bindings to
//! libSystem, a signature on Apple Silicon), which `ld64.lld` writes on any
//! system. No SDK of macOS is needed: the linker only has to know which
//! symbols libSystem gives, and reads them from a text stub written here;
//! those of the C++ runtime (`___gxx_personality_v0`, `___cxa_*`, the
//! mangled names), from a stub of libc++, which re-exports libc++abi.
//! `___cxa_atexit`, which the destructors of C are given to, is in
//! libSystem; `___dso_handle`, the image they belong to, the linker
//! defines.
//!
//! The linker also builds `__TEXT,__unwind_info`, the table the unwinder of
//! macOS reads, from the entries of `__LD,__compact_unwind` of the objects
//! (see [`crate::macho_unwind`]): their encodings in pages, the
//! personalities through `__got`, the language-specific data; it keeps
//! `__TEXT,__eh_frame` for the functions in the `DWARF` mode.

use crate::macho::{self, CPU_TYPE_ARM64, CPU_TYPE_X86_64};
use crate::{Arch, Error, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

/// The lowest version of macOS the executables run on, as the objects say.
pub const PLATFORM_VERSION: &str = "11.0";

/// A directory of its own for one link, removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<TempDir> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("ryvex-ld64-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).map_err(|e| Error(format!("{}: {e}", path.display())))?;
        Ok(TempDir(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The name of an architecture for `-arch` and in text stubs.
fn arch_name(arch: Arch) -> Result<&'static str> {
    match arch {
        Arch::Aarch64 => Ok("arm64"),
        Arch::X86_64 => Ok("x86_64"),
        a => Err(Error(format!("no macOS on {}", a.name()))),
    }
}

/// A text stub of libSystem (`libSystem.tbd`) that exports `symbols`, named
/// as objects name them (`_printf`). The linker binds them to
/// `/usr/lib/libSystem.B.dylib`; whether that library has them is only known
/// when the program is loaded.
pub fn libsystem_stub(symbols: &[String]) -> String {
    // The linker itself asks for the function that binds symbols lazily.
    let all: Vec<&str> = symbols.iter().map(|s| s.as_str()).chain(["dyld_stub_binder"]).collect();
    text_stub("/usr/lib/libSystem.B.dylib", all)
}

/// Whether a symbol is one of the C++ runtime of macOS, in libc++ or in
/// libc++abi (which libc++ re-exports), not in libSystem: the personality,
/// the functions of the C++ ABI and every mangled name. `_Unwind_Resume`
/// is in libSystem, whose libunwind it re-exports, and so are
/// `___cxa_atexit` and `___cxa_finalize`, of its C library.
pub fn in_libcxx(symbol: &str) -> bool {
    let libsystem = ["___cxa_atexit", "___cxa_finalize"];
    symbol.starts_with("__Z")
        || (symbol.starts_with("___cxa_") && !libsystem.contains(&symbol))
        || symbol == "___gxx_personality_v0"
}

/// The symbol of the image itself, which the linker defines.
pub const DSO_HANDLE: &str = "___dso_handle";

/// A text stub of libc++ (`libc++.tbd`) that exports `symbols`.
pub fn libcxx_stub(symbols: &[String]) -> String {
    text_stub("/usr/lib/libc++.1.dylib", symbols.iter().map(|s| s.as_str()).collect())
}

/// A text stub (`.tbd`, version 4) of the library `install_name` for both
/// architectures of macOS.
fn text_stub(install_name: &str, mut all: Vec<&str>) -> String {
    all.sort();
    all.dedup();
    let quoted: Vec<String> = all.iter().map(|s| format!("'{}'", s.replace('\'', "''"))).collect();
    format!(
        "--- !tapi-tbd\n\
         tbd-version:     4\n\
         targets:         [ x86_64-macos, arm64-macos ]\n\
         install-name:    '{install_name}'\n\
         current-version: 1\n\
         exports:\n\
         \x20 - targets:         [ x86_64-macos, arm64-macos ]\n\
         \x20   symbols:         [ {} ]\n\
         ...\n",
        quoted.join(", ")
    )
}

/// The symbols a set of objects needs from libSystem: those none defines
/// and the linker does not.
pub fn needed_symbols(objects: &[Vec<u8>]) -> Result<Vec<String>> {
    let infos = objects.iter().map(|o| macho::read(o)).collect::<Result<Vec<_>>>()?;
    let defined: std::collections::HashSet<&str> = infos
        .iter()
        .flat_map(|i| &i.symbols)
        .filter(|s| s.is_external() && s.is_defined())
        .map(|s| s.name.as_str())
        .collect();
    let mut needed: Vec<String> = infos
        .iter()
        .flat_map(|i| i.undefined())
        .filter(|s| !defined.contains(s) && *s != DSO_HANDLE)
        .map(String::from)
        .collect();
    needed.sort();
    needed.dedup();
    Ok(needed)
}

/// Runs a linker on objects, with a stub of libSystem for what they need,
/// and one of libc++ for what they need of the C++ runtime.
fn link_with(linker: &Path, arch: Arch, objects: &[Vec<u8>]) -> Result<Vec<u8>> {
    let dir = TempDir::new()?;
    let io = |e: std::io::Error| Error(format!("{}: {e}", dir.0.display()));
    let (cxx, system): (Vec<String>, Vec<String>) = needed_symbols(objects)?.into_iter().partition(|s| in_libcxx(s));
    std::fs::write(dir.0.join("libSystem.tbd"), libsystem_stub(&system)).map_err(io)?;
    let mut cmd = Command::new(linker);
    cmd.current_dir(&dir.0);
    cmd.args(["-arch", arch_name(arch)?, "-platform_version", "macos", PLATFORM_VERSION, PLATFORM_VERSION]);
    cmd.args(["-L.", "-lSystem", "-o", "a.out"]);
    if !cxx.is_empty() {
        std::fs::write(dir.0.join("libc++.tbd"), libcxx_stub(&cxx)).map_err(io)?;
        cmd.arg("-lc++");
    }
    for (i, o) in objects.iter().enumerate() {
        let name = format!("{i}.o");
        std::fs::write(dir.0.join(&name), o).map_err(io)?;
        cmd.arg(name);
    }
    let out = cmd.output().map_err(|e| Error(format!("{}: {e}", linker.display())))?;
    let messages = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(Error(format!("{} failed:\n{}", linker.display(), messages.trim_end())));
    }
    // What the linker warns about would be found on a Mac at the earliest.
    if !messages.trim().is_empty() {
        return Err(Error(format!("{} warns:\n{}", linker.display(), messages.trim_end())));
    }
    std::fs::read(dir.0.join("a.out")).map_err(io)
}

/// A Mach-O object that only defines `_main`, which returns 0.
fn probe_object(arch: Arch) -> Result<Vec<u8>> {
    let code = match arch {
        // mov w0, #0; ret
        Arch::Aarch64 => vec![0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        // xor eax, eax; ret
        _ => vec![0x31, 0xc0, 0xc3],
    };
    let main = crate::CompiledFunction {
        name: "main".into(),
        linkage: ryvex_ir::Linkage::Export,
        code,
        relocs: vec![],
        align: 16,
        thumb: false,
    };
    macho::write_object(&crate::Object {
        arch,
        os: crate::Os::Macos,
        functions: vec![main],
        data: vec![],
        symbols: Default::default(),
    })
}

/// The linker: `ld64.lld`, or with the version in its name as some systems
/// install it (`ld64.lld-18`); `RYVEX_LD64` names another. Some builds of
/// LLD refuse to link for macOS: the first that links a small program is
/// taken. `None` when the machine has none.
pub fn linker() -> Option<&'static Path> {
    static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
    FOUND
        .get_or_init(|| {
            let mut names: Vec<PathBuf> = std::env::var_os("RYVEX_LD64").map(PathBuf::from).into_iter().collect();
            names.push("ld64.lld".into());
            names.extend((13..=30).rev().map(|v| PathBuf::from(format!("ld64.lld-{v}"))));
            let probe = probe_object(Arch::Aarch64).ok()?;
            names.into_iter().find(|n| link_with(n, Arch::Aarch64, std::slice::from_ref(&probe)).is_ok())
        })
        .as_deref()
}

/// Links Mach-O objects, one of which defines `_main`, into an executable
/// for macOS that takes the other symbols it needs from libSystem.
pub fn link_executable(arch: Arch, objects: &[Vec<u8>]) -> Result<Vec<u8>> {
    let cputype = if arch_name(arch)? == "arm64" { CPU_TYPE_ARM64 } else { CPU_TYPE_X86_64 };
    for o in objects {
        if macho::read(o)?.cputype != cputype {
            return Err(Error(format!("an object is not for {}", arch.name())));
        }
    }
    let linker = linker().ok_or_else(|| {
        Error("no ld64.lld that links for macOS on this machine (RYVEX_LD64 names one); the objects are written without it".into())
    })?;
    link_with(linker, arch, objects)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{Info, read};

    #[test]
    fn the_stub_lists_what_the_objects_need() {
        let stub = libsystem_stub(&["_write".into(), "_exit".into(), "_write".into()]);
        assert!(stub.starts_with("--- !tapi-tbd\ntbd-version:     4\n"), "{stub}");
        assert!(stub.contains("install-name:    '/usr/lib/libSystem.B.dylib'\n"), "{stub}");
        assert!(stub.contains("    symbols:         [ '_exit', '_write', 'dyld_stub_binder' ]\n"), "{stub}");
        assert!(stub.ends_with("...\n"));
        let stub = libcxx_stub(&["___gxx_personality_v0".into(), "__ZTIi".into()]);
        assert!(stub.contains("install-name:    '/usr/lib/libc++.1.dylib'\n"), "{stub}");
        assert!(stub.contains("    symbols:         [ '__ZTIi', '___gxx_personality_v0' ]\n"), "{stub}");
        assert!(["___cxa_throw", "__ZTIi", "___gxx_personality_v0"].into_iter().all(in_libcxx));
        assert!(!["__Unwind_Resume", "_printf", "_rust_eh_personality", "___cxa_atexit"].into_iter().any(in_libcxx));
    }

    #[test]
    fn symbols_defined_by_another_object_are_not_asked_to_libsystem() {
        use crate::{CodeReloc, CompiledFunction, Object, Os, RelocKind};
        let function = |name: &str, callee: &str| CompiledFunction {
            name: name.into(),
            linkage: ryvex_ir::Linkage::Export,
            code: vec![0x00, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6],
            relocs: vec![CodeReloc { offset: 0, kind: RelocKind::A64Call26, symbol: callee.into(), addend: 0 }],
            align: 16,
            thumb: false,
        };
        let object = |f| {
            macho::write_object(&Object {
                arch: Arch::Aarch64,
                os: Os::Macos,
                functions: vec![f],
                data: vec![],
                symbols: Default::default(),
            })
            .unwrap()
        };
        let objects = [object(function("main", "helper")), object(function("helper", "puts"))];
        assert_eq!(needed_symbols(&objects).unwrap(), ["_puts"]);
    }

    /// The smallest program, linked for both architectures: the executable
    /// names its entry, libSystem and, on arm64, carries a signature.
    #[test]
    fn links_a_program_for_macos() {
        if linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: skipped");
            return;
        }
        const MH_EXECUTE: u32 = 2;
        const LC_MAIN: u32 = 0x8000_0028;
        const LC_LOAD_DYLIB: u32 = 0xc;
        const LC_CODE_SIGNATURE: u32 = 0x1d;
        for arch in [Arch::Aarch64, Arch::X86_64] {
            let exe = link_executable(arch, &[probe_object(arch).unwrap()]).unwrap();
            let info: Info = read(&exe).unwrap();
            assert_eq!(info.filetype, MH_EXECUTE);
            assert_eq!(info.cputype, if arch == Arch::Aarch64 { CPU_TYPE_ARM64 } else { CPU_TYPE_X86_64 });
            assert!(info.commands.contains(&LC_MAIN) && info.commands.contains(&LC_LOAD_DYLIB));
            assert_eq!(info.build_version, Some((1, macho::MIN_MACOS)));
            assert!(arch != Arch::Aarch64 || info.commands.contains(&LC_CODE_SIGNATURE));
            assert!(info.symbols.iter().any(|s| s.name == "_main" && s.is_defined()));
        }
        // An object of the other architecture is refused before the linker runs.
        let e = link_executable(Arch::X86_64, &[probe_object(Arch::Aarch64).unwrap()]).unwrap_err();
        assert!(e.0.contains("x86_64"), "{e}");
        assert!(link_executable(Arch::Riscv64, &[]).is_err());
    }
}
