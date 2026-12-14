//! The files of a MinGW-w64 toolchain a program is linked with, as clang's
//! driver for MinGW finds and orders them: the start files of the C
//! run-time (`crt2.o`, `crtbegin.o`, `crtend.o`), the C++ library, the
//! libraries of mingw-w64 (`libmingw32.a`, `libmingwex.a`, `libmoldname.a`),
//! the import libraries of the system (`libmsvcrt.a`, `libkernel32.a`...)
//! and the library of the compiler, with its unwinder.
//!
//! Two kinds of toolchains are read:
//!
//! - GCC's (the packages `g++-mingw-w64-x86-64-win32` and
//!   `mingw-w64-x86-64-dev` of Debian and Ubuntu, those of Fedora): the C
//!   run-time and the import libraries in `TRIPLE/lib` of the root, the
//!   files of GCC in `lib/gcc/TRIPLE/VERSION` (`crtbegin.o`, `libgcc.a`,
//!   `libgcc_eh.a` with the unwinder, `libstdc++.a`);
//! - LLVM's (llvm-mingw, MSYS2's `clang64` and `clangarm64`): everything in
//!   `lib` (or `TRIPLE/lib`), with `libc++.a` (libc++abi in it),
//!   `libunwind.a` and the builtins of compiler-rt
//!   (`libclang_rt.builtins-ARCH.a`, under `lib/clang/VERSION/lib/windows`
//!   in MSYS2).
//!
//! The root is the one a command names, else `$RYVEX_CROSS_ROOT/usr`, else
//! `/usr`; the libraries are looked for in `ROOT/TRIPLE/lib`, then
//! `ROOT/lib`, then `ROOT/TRIPLE/sys-root/mingw/lib` (Fedora), the first
//! that has `crt2.o`. The libraries are those of a static link
//! (`clang++ -static`): the program needs no DLL of GCC or of LLVM, only
//! those of Windows (`msvcrt.dll`, `kernel32.dll`...).

use crate::Arch;
use std::path::{Path, PathBuf};

/// The triple of MinGW-w64 for an architecture, as its toolchains name
/// their directories: `x86_64-w64-mingw32`, `aarch64-w64-mingw32`.
pub fn triple(arch: Arch) -> Option<&'static str> {
    match arch {
        Arch::X86_64 => Some("x86_64-w64-mingw32"),
        Arch::Aarch64 => Some("aarch64-w64-mingw32"),
        _ => None,
    }
}

/// Whether a triple names the conventions of MinGW rather than those of
/// Microsoft: `x86_64-w64-mingw32`, `x86_64-w64-windows-gnu` (as clang
/// writes it in LLVM IR), and the triples of rustc, `x86_64-pc-windows-gnu`
/// and `aarch64-pc-windows-gnullvm`.
pub fn is_mingw_triple(triple: &str) -> bool {
    let mut parts = triple.split('-').skip(1);
    let windows = |p: &str| p == "windows" || p == "win32";
    parts.clone().any(|p| p.starts_with("mingw"))
        || (parts.clone().any(windows) && parts.any(|p| matches!(p, "gnu" | "gnullvm")))
}

/// The library of the compiler, with its unwinder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Runtime {
    /// GCC's: the directory of `libgcc.a`, `libgcc_eh.a`, `libstdc++.a`
    /// and of its own `crtbegin.o` and `crtend.o`.
    Gcc(PathBuf),
    /// LLVM's: the builtins of compiler-rt; libunwind and libc++ are with
    /// the libraries of mingw-w64.
    Llvm(PathBuf),
}

/// A MinGW-w64 toolchain for an architecture.
#[derive(Clone, Debug)]
pub struct Sysroot {
    pub arch: Arch,
    /// The root it was found under.
    pub root: PathBuf,
    /// The directory of `crt2.o` and of the libraries of mingw-w64.
    pub lib: PathBuf,
    pub runtime: Runtime,
}

/// The libraries clang's driver for MinGW links after `libmingw32.a` and
/// the library of the compiler, in its order: those of mingw-w64 and of
/// the system.
const SYSTEM: [&str; 7] = ["moldname", "mingwex", "msvcrt", "advapi32", "shell32", "user32", "kernel32"];

impl Sysroot {
    /// The toolchain for `arch` under `root`, or under the default roots
    /// (`$RYVEX_CROSS_ROOT/usr`, `/usr`); why there is none.
    pub fn find(arch: Arch, root: Option<&Path>) -> Result<Sysroot, String> {
        let triple = triple(arch).ok_or_else(|| format!("MinGW-w64 is for x86_64 and aarch64, not {}", arch.name()))?;
        let roots: Vec<PathBuf> = match root {
            Some(r) => vec![r.to_path_buf()],
            None => {
                let mut roots = vec![];
                if let Some(cross) = std::env::var_os("RYVEX_CROSS_ROOT") {
                    roots.push(Path::new(&cross).join("usr"));
                }
                roots.push(PathBuf::from("/usr"));
                roots
            }
        };
        let mut why = vec![];
        for root in &roots {
            match Sysroot::under(arch, triple, root) {
                Ok(s) => return Ok(s),
                Err(e) => why.push(e),
            }
        }
        let asked = if root.is_some() { "" } else { " (--mingw ROOT, or RYVEX_CROSS_ROOT naming a root with usr/)" };
        Err(format!("no MinGW-w64 toolchain for {triple}: {}{asked}", why.join("; ")))
    }

    fn under(arch: Arch, triple: &str, root: &Path) -> Result<Sysroot, String> {
        let candidates =
            [root.join(triple).join("lib"), root.join("lib"), root.join(triple).join("sys-root/mingw/lib")];
        let lib = candidates
            .iter()
            .find(|d| d.join("crt2.o").is_file())
            .ok_or_else(|| format!("no crt2.o in {} or {}", candidates[0].display(), candidates[1].display()))?
            .clone();
        if let Some(gcc) = gcc_dir(root, triple) {
            return Ok(Sysroot { arch, root: root.to_path_buf(), lib, runtime: Runtime::Gcc(gcc) });
        }
        let arch_name = arch.name();
        let builtins = format!("libclang_rt.builtins-{arch_name}.a");
        let mut found = vec![lib.join(&builtins)];
        for dir in [lib.join("clang"), root.join("lib/clang")] {
            let mut versions = versions(&dir);
            versions.reverse();
            for v in versions {
                found.push(v.join("lib/windows").join(&builtins));
                found.push(v.join(format!("lib/{arch_name}-w64-windows-gnu/libclang_rt.builtins.a")));
            }
        }
        match found.into_iter().find(|p| p.is_file()) {
            Some(b) => Ok(Sysroot { arch, root: root.to_path_buf(), lib, runtime: Runtime::Llvm(b) }),
            None => Err(format!(
                "{} has the C run-time of mingw-w64 but neither the libgcc of GCC (lib/gcc/{triple}) nor the \
                 builtins of compiler-rt ({builtins})",
                lib.display()
            )),
        }
    }

    /// The directories of the libraries, in the order they are searched:
    /// those of `-L`, then GCC's, then those of mingw-w64.
    pub fn search_dirs(&self, extra: &[PathBuf]) -> Vec<PathBuf> {
        let mut dirs = extra.to_vec();
        if let Runtime::Gcc(gcc) = &self.runtime {
            dirs.push(gcc.clone());
        }
        dirs.push(self.lib.clone());
        dirs
    }

    /// The file of `-lNAME` (`-l:FILE` names the file itself), as a static
    /// link finds it: `libNAME.a`, `NAME.lib`, then the import libraries
    /// `libNAME.dll.a` and `NAME.dll.a`, in each directory in turn.
    pub fn library(&self, name: &str, extra: &[PathBuf]) -> Option<PathBuf> {
        let files: Vec<String> = match name.strip_prefix(':') {
            Some(file) => vec![file.to_string()],
            None => {
                vec![format!("lib{name}.a"), format!("{name}.lib"), format!("lib{name}.dll.a"), format!("{name}.dll.a")]
            }
        };
        self.search_dirs(extra).iter().find_map(|d| files.iter().map(|f| d.join(f)).find(|p| p.is_file()))
    }

    /// The start files before the objects: `crt2.o`, `crtbegin.o`.
    pub fn start_files(&self) -> Vec<PathBuf> {
        vec![self.lib.join("crt2.o"), self.crt("crtbegin.o")]
    }

    /// The start file after everything: `crtend.o`.
    pub fn end_file(&self) -> PathBuf {
        self.crt("crtend.o")
    }

    /// GCC's `crtbegin.o` and `crtend.o` when it has them, else those of
    /// mingw-w64.
    fn crt(&self, name: &str) -> PathBuf {
        match &self.runtime {
            Runtime::Gcc(gcc) if gcc.join(name).is_file() => gcc.join(name),
            _ => self.lib.join(name),
        }
    }

    /// The name of the C++ library: `stdc++` with GCC, `c++` with LLVM.
    pub fn cxx_library(&self) -> &'static str {
        match self.runtime {
            Runtime::Gcc(_) => "stdc++",
            Runtime::Llvm(_) => "c++",
        }
    }

    /// The libraries after the objects (and the C++ library), in the order
    /// of clang's driver: `libmingw32.a`, the library of the compiler and
    /// its unwinder (`libgcc.a` and `libgcc_eh.a`, or the builtins of
    /// compiler-rt and `libunwind.a`), then those of mingw-w64 and of
    /// Windows. Each must be there.
    pub fn libraries(&self) -> Result<Vec<PathBuf>, String> {
        let need =
            |name: &str| self.library(name, &[]).ok_or_else(|| format!("no lib{name}.a in {}", self.lib.display()));
        let mut files = vec![need("mingw32")?];
        match &self.runtime {
            Runtime::Gcc(_) => {
                files.push(need("gcc")?);
                files.push(need("gcc_eh")?);
            }
            Runtime::Llvm(builtins) => {
                files.push(builtins.clone());
                files.push(need("unwind")?);
            }
        }
        for name in SYSTEM {
            files.push(need(name)?);
        }
        Ok(files)
    }

    /// The files of a link, in the order of clang's driver: the start
    /// files, `inputs` (the objects and the libraries of the command), the
    /// C++ library when `cxx` asks it, the other libraries, `crtend.o`.
    pub fn link_files(&self, inputs: &[PathBuf], cxx: bool) -> Result<Vec<PathBuf>, String> {
        let mut files = self.start_files();
        files.extend(inputs.iter().cloned());
        if cxx {
            files.push(self.cxx()?);
        }
        files.extend(self.libraries()?);
        files.push(self.end_file());
        Ok(files)
    }

    /// The C++ library, static: `libstdc++.a` or `libc++.a`.
    pub fn cxx(&self) -> Result<PathBuf, String> {
        let name = self.cxx_library();
        self.library(&format!(":lib{name}.a"), &[]).ok_or_else(|| {
            let dir = match &self.runtime {
                Runtime::Gcc(gcc) => gcc,
                Runtime::Llvm(_) => &self.lib,
            };
            format!("no lib{name}.a, the C++ library of the toolchain, in {}", dir.display())
        })
    }
}

/// The subdirectories of a directory named by versions (`13-win32`,
/// `21.1.0`), oldest first: by the numbers they start with, those of the
/// threads of Windows (`-win32`) after the others of the same numbers.
fn versions(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return vec![] };
    let mut found: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    let key = |p: &PathBuf| {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let (numbers, rest) = name.split_once('-').unwrap_or((&name, ""));
        let numbers: Vec<u32> = numbers.split('.').map(|n| n.parse().unwrap_or(0)).collect();
        (numbers, rest == "win32", name.clone())
    };
    found.sort_by_key(key);
    found
}

/// The newest directory of GCC's files for the triple: under
/// `ROOT/lib/gcc/TRIPLE`, or beside a root that is the directory of the
/// triple (`/usr/x86_64-w64-mingw32`: `/usr/lib/gcc/x86_64-w64-mingw32`).
fn gcc_dir(root: &Path, triple: &str) -> Option<PathBuf> {
    let mut bases = vec![root.join("lib/gcc").join(triple)];
    if let Some(parent) = root.parent() {
        bases.push(parent.join("lib/gcc").join(triple));
    }
    bases.iter().find_map(|b| versions(b).into_iter().rev().find(|v| v.join("libgcc.a").is_file()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_triples_of_mingw() {
        for t in [
            "x86_64-w64-mingw32",
            "aarch64-w64-mingw32",
            "x86_64-w64-windows-gnu",
            "x86_64-pc-windows-gnu",
            "aarch64-pc-windows-gnullvm",
            "x86_64-pc-windows-gnullvm",
        ] {
            assert!(is_mingw_triple(t), "{t}");
        }
        for t in [
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "x86_64-windows",
            "x86_64-linux-gnu",
            "x86_64-pc-cygwin",
        ] {
            assert!(!is_mingw_triple(t), "{t}");
        }
        assert_eq!(triple(Arch::X86_64), Some("x86_64-w64-mingw32"));
        assert_eq!(triple(Arch::Riscv64), None);
    }

    #[test]
    fn the_newest_version_and_the_threads_of_windows() {
        let dir = std::env::temp_dir().join(format!("ryvex-mingw-versions-{}", std::process::id()));
        for v in ["9-win32", "13-posix", "13-win32", "12.2.0"] {
            std::fs::create_dir_all(dir.join(v)).unwrap();
        }
        let names: Vec<String> =
            versions(&dir).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(names, ["9-win32", "12.2.0", "13-posix", "13-win32"]);
    }

    #[test]
    fn a_root_without_a_toolchain_says_why() {
        let dir = std::env::temp_dir().join(format!("ryvex-mingw-empty-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("x86_64-w64-mingw32/lib")).unwrap();
        let e = Sysroot::find(Arch::X86_64, Some(&dir)).unwrap_err();
        assert!(e.contains("no MinGW-w64 toolchain for x86_64-w64-mingw32: no crt2.o in"), "{e}");
        std::fs::write(dir.join("x86_64-w64-mingw32/lib/crt2.o"), b"").unwrap();
        let e = Sysroot::find(Arch::X86_64, Some(&dir)).unwrap_err();
        assert!(e.contains("neither the libgcc of GCC"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(Sysroot::find(Arch::Riscv64, Some(&dir)).unwrap_err().contains("not riscv64"));
    }
}
