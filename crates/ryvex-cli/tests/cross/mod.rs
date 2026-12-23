//! What the tests of `ryvex ir build` on other Linux targets share: a
//! directory of their own, the targets, and for each the clang++, the linker
//! and the QEMU that make and run a program for it.
//!
//! The cross toolchains are Debian's (`libstdc++-13-dev-ARCH-cross`,
//! `libc6-dev-ARCH-cross`), under `/usr` or `$RYVEX_CROSS_ROOT/usr`; what is
//! missing is said and skipped.

// Each test program uses a part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for a test, removed when the test ends.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn works(tool: &str, args: &[&str]) -> bool {
    Command::new(tool).args(args).output().is_ok_and(|o| o.status.success())
}

/// Runs a tool in `dir`, which must succeed: what it prints.
pub fn tool(dir: &TempDir, command: &mut Command) -> String {
    let out = command.current_dir(&dir.0).output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(out.status.success(), "{command:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `ryvex ir build ARGS` in `dir`: what it says.
pub fn ir_build(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    let out = command.args(["ir", "build"]).args(args).current_dir(&dir.0).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

pub fn build(dir: &TempDir, args: &[&str]) {
    let (done, said) = ir_build(dir, args);
    assert!(done, "ryvex ir build {args:?}: {said}");
}

pub fn readelf(dir: &TempDir, args: &[&str]) -> String {
    tool(dir, Command::new("readelf").args(args))
}

/// A Linux target: its triple, its QEMU (none for this host), what clang
/// needs for its code and its links, and whether the `ld` of its binutils
/// links rather than ld.lld.
pub struct Machine {
    pub triple: &'static str,
    pub qemu: Option<&'static str>,
    pub flags: &'static [&'static str],
    pub link: &'static [&'static str],
    pub gnu_ld: bool,
    /// Whether its thread-local variables are compiled.
    pub threads: bool,
}

pub const fn machine(triple: &'static str, qemu: &'static str) -> Machine {
    Machine { triple, qemu: Some(qemu), flags: &[], link: &[], gnu_ld: false, threads: false }
}

pub const HOST: Machine = Machine { qemu: None, threads: true, ..machine("x86_64-linux-gnu", "") };
pub const AARCH64: Machine = Machine { threads: true, ..machine("aarch64-linux-gnu", "qemu-aarch64") };
pub const RISCV64: Machine = Machine { threads: true, ..machine("riscv64-linux-gnu", "qemu-riscv64") };
pub const LOONGARCH64: Machine = machine("loongarch64-linux-gnu", "qemu-loongarch64");
pub const PPC64LE: Machine =
    Machine { link: &["-Wl,--no-power10-stubs"], ..machine("powerpc64le-linux-gnu", "qemu-ppc64le") };
pub const PPC64: Machine = Machine { gnu_ld: true, ..machine("powerpc64-linux-gnu", "qemu-ppc64") };
pub const MIPS64EL: Machine =
    Machine { link: &["-Wl,-z,execstack"], ..machine("mips64el-linux-gnuabi64", "qemu-mips64el") };
pub const MIPS64: Machine = Machine { link: &["-Wl,-z,execstack"], ..machine("mips64-linux-gnuabi64", "qemu-mips64") };
pub const S390X: Machine = Machine { flags: &["-march=z196"], ..machine("s390x-linux-gnu", "qemu-s390x") };
pub const SPARC64: Machine = Machine { gnu_ld: true, ..machine("sparc64-linux-gnu", "qemu-sparc64") };
pub const I686: Machine = Machine { threads: true, ..machine("i686-linux-gnu", "qemu-i386") };
pub const ARMV7: Machine = Machine {
    flags: &["-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard"],
    threads: true,
    ..machine("arm-linux-gnueabihf", "qemu-arm")
};

/// What compiles, links and runs for a target.
pub struct Cross {
    pub m: &'static Machine,
    pub clang: &'static str,
    pub usr: PathBuf,
    /// The options of clang++ for the code, and for the links.
    pub code: Vec<String>,
    pub link: Vec<String>,
    pub ld_libs: Option<PathBuf>,
}

/// A clang++ that makes code for the target `flags` name. That of clang 21
/// has no SPARC, that of LLVM 18 is Ubuntu's.
pub fn clang_for(flags: &[&str], dir: &TempDir) -> Option<&'static str> {
    std::fs::write(dir.0.join("probe.cpp"), "int f() { return 1; }\n").unwrap();
    ["clang++", "clang++-21", "clang++-20", "clang++-19", "clang++-18"].into_iter().find(|c| {
        let args = ["-c", "probe.cpp", "-o", "probe.o"];
        Command::new(c).args(flags).args(args).current_dir(&dir.0).output().is_ok_and(|o| o.status.success())
    })
}

impl Cross {
    pub fn find(m: &'static Machine, dir: &TempDir) -> Option<Cross> {
        let skip = |what: String| {
            eprintln!("{}: skipped: no {what}", m.triple);
            None
        };
        if let Some(qemu) = m.qemu.filter(|q| !works(q, &["--version"])) {
            return skip(qemu.to_string());
        }
        if m.qemu.is_none() && !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
            return skip("host of x86-64 Linux".into());
        }
        if !works("ld.lld", &["--version"]) || !works("readelf", &["--version"]) {
            return skip("ld.lld or readelf".into());
        }
        let target = format!("--target={}", m.triple);
        let Some(clang) = clang_for(&[&target], dir) else { return skip("clang++ for it".into()) };
        let root = PathBuf::from(std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into()));
        let usr = root.join("usr");
        let mut code = vec![target, "-std=c++17".into(), "-w".into()];
        let mut link = vec![];
        let mut ld_libs = None;
        if m.qemu.is_some() {
            let system = usr.join(m.triple);
            if !usr.join("lib/gcc-cross").join(m.triple).is_dir()
                || !system.join("lib/libstdc++.so.6").exists()
                || !system.join("include/linux/errno.h").exists()
            {
                return skip(format!("shared C++ library of it under {} (or RYVEX_CROSS_ROOT)", usr.display()));
            }
            code.push(format!("--gcc-toolchain={}", usr.display()));
            code.push(format!("--sysroot={}", root.display()));
        }
        if m.gnu_ld {
            let ld = usr.join("bin").join(format!("{}-ld", m.triple));
            if !ld.is_file() {
                return skip(format!("{} (binutils of the target)", ld.display()));
            }
            link.push(format!("--ld-path={}", ld.display()));
            ld_libs = Some(usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH))).filter(|d| d.is_dir());
        } else {
            link.push("-fuse-ld=lld".into());
        }
        code.extend(m.flags.iter().map(|f| f.to_string()));
        code.extend(m.threads.then(|| "-DTHREADS".to_string()));
        link.extend(m.link.iter().map(|f| f.to_string()));
        Some(Cross { m, clang, usr, code, link, ld_libs })
    }

    /// clang++ for the target, in `dir`.
    pub fn clang(&self, dir: &TempDir, args: &[&str]) {
        let mut command = Command::new(self.clang);
        command.args(&self.code).args(args);
        if !args.iter().any(|a| matches!(*a, "-S" | "-c")) {
            command.args(&self.link);
        }
        if let Some(libs) = &self.ld_libs {
            command.env("LD_LIBRARY_PATH", libs);
        }
        tool(dir, &mut command);
    }

    /// What a program of `dir` prints, with the libraries of `dir`, and its
    /// status.
    pub fn run(&self, dir: &TempDir, exe: &str) -> (Option<i32>, String) {
        let libs = dir.0.display();
        let mut command = match self.m.qemu {
            Some(qemu) => {
                let mut c = Command::new(qemu);
                c.arg("-L").arg(self.usr.join(self.m.triple)).arg("-E").arg(format!("LD_LIBRARY_PATH={libs}"));
                c.arg(dir.0.join(exe));
                c
            }
            None => {
                let mut c = Command::new(dir.0.join(exe));
                c.env("LD_LIBRARY_PATH", &dir.0);
                c
            }
        };
        let out = command.current_dir(&dir.0).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    }
}
