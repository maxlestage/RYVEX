//! Languages whose compilers write C and call the C compiler they are told
//! (Nim, Vala, Cython, Chicken, Gambit, COBOL, Standard ML, Common Lisp), and
//! one that writes LLVM IR (Crystal): each builds its sample with `ryvex cc`
//! or `ryvex ir build`, and the program prints what it must. Three others
//! (OCaml, Free Pascal, GHC) make the machine code themselves, in assembly
//! that `ryvex cc` assembles.
//!
//! The compilers are the packages of Debian; the ones that are missing are
//! said and skipped.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod cross;

use cross::{TempDir, tool, works};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A directory with the samples and a `ryvex-cc` that counts its calls.
struct Bench {
    dir: TempDir,
    cc: PathBuf,
}

impl Bench {
    /// `None` when `compiler` is not there, which is said.
    fn new(name: &str, compiler: &str, version: &[&str]) -> Option<Bench> {
        if !works(compiler, version) {
            eprintln!("skipped: no {compiler}");
            return None;
        }
        let dir = TempDir::new(&format!("languages-{name}"));
        for entry in std::fs::read_dir(samples()).unwrap() {
            let path = entry.unwrap().path();
            std::fs::copy(&path, dir.0.join(path.file_name().unwrap())).unwrap();
        }
        let cc = dir.0.join("ryvex-cc");
        let (calls, ryvex) = (dir.0.join("calls"), env!("CARGO_BIN_EXE_ryvex"));
        let script =
            format!("#!/bin/sh\necho call >> '{}'\nexec '{ryvex}' cc --compiler ryvex \"$@\"\n", calls.display());
        std::fs::write(&cc, script).unwrap();
        std::fs::set_permissions(&cc, std::fs::Permissions::from_mode(0o755)).unwrap();
        Some(Bench { dir, cc })
    }

    fn cc(&self) -> &str {
        self.cc.to_str().unwrap()
    }

    /// Runs the compiler of the language, which must call `ryvex-cc`.
    fn build(&self, program: &str, args: &[&str]) {
        let calls = self.dir.0.join("calls");
        let _ = std::fs::remove_file(&calls);
        self.tool(program, args);
        assert!(calls.exists(), "{program} {args:?} called another C compiler");
    }

    fn tool(&self, program: &str, args: &[&str]) -> String {
        // Whatever the language of the system: what is not ASCII is printed
        // as the locale says by some (`É` or `?` by GLib).
        tool(&self.dir, Command::new(program).args(args).env("LC_ALL", "C").stdin(Stdio::null()))
    }

    /// The program prints the text of `tests/languages/NAME.out`.
    fn prints(&self, printed: &str, name: &str) {
        let want = std::fs::read_to_string(samples().join(format!("{name}.out"))).unwrap();
        assert_eq!(printed, want, "{name}");
    }

    /// The same of the program `./made`, then removes it.
    fn runs(&self, name: &str) {
        let made = self.dir.0.join("made");
        self.prints(&self.tool(made.to_str().unwrap(), &[]), name);
        std::fs::remove_file(made).unwrap();
    }
}

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/languages")
}

#[test]
fn nim() {
    let Some(b) = Bench::new("nim", "nim", &["--version"]) else { return };
    let (exe, linker) = (format!("--gcc.exe:{}", b.cc()), format!("--gcc.linkerexe:{}", b.cc()));
    for options in [&[][..], &["-d:release"], &["-d:release", "--gc:orc"]] {
        let mut args = vec!["c", "--hints:off", "-f", "--nimcache:cache", "--cc:gcc", &exe, &linker, "-o:made"];
        args.extend(options);
        args.push("sample.nim");
        b.build("nim", &args);
        b.runs("nim");
    }
}

#[test]
fn vala() {
    let Some(b) = Bench::new("vala", "valac", &["--version"]) else { return };
    let cc = format!("--cc={}", b.cc());
    for level in ["-O0", "-O2"] {
        b.build("valac", &[&cc, "-X", "-lm", "-X", level, "-o", "made", "sample.vala"]);
        b.runs("vala");
    }
}

/// A module of Python.
#[test]
fn cython() {
    let Some(b) = Bench::new("cython", "cython3", &["--version"]) else { return };
    // The versions of Python the Cython of Debian knows.
    let include = "import sysconfig; print(sysconfig.get_paths()['include'], end='')";
    let has = |python: &&str| {
        works(python, &["-c", include]) && Path::new(&b.tool(python, &["-c", include])).join("Python.h").exists()
    };
    let Some(python) = ["python3.12", "python3.11", "python3"].into_iter().find(has) else {
        eprintln!("skipped: no headers of Python");
        return;
    };
    let include = format!("-I{}", b.tool(python, &["-c", include]));
    b.tool("cython3", &["sample.pyx"]);
    for level in ["-O0", "-O2"] {
        b.build(b.cc(), &["-shared", "-fPIC", level, &include, "sample.c", "-o", "sample.so"]);
        b.prints(&b.tool(python, &["-c", "import sample; print(sample.run())"]), "cython");
    }
}

/// Scheme, by a compiler that never returns from its functions: they call
/// one another until the stack is full.
#[test]
fn chicken() {
    let Some(b) = Bench::new("chicken", "csc", &["-version"]) else { return };
    for level in ["-O0", "-O3"] {
        b.build("csc", &["-cc", b.cc(), "-ld", b.cc(), level, "chicken.scm", "-o", "made"]);
        b.runs("chicken");
    }
}

#[test]
fn gambit() {
    let Some(b) = Bench::new("gambit", "gsc", &["-v"]) else { return };
    // It calls `gcc`, the first of the PATH.
    std::fs::create_dir(b.dir.0.join("bin")).unwrap();
    std::os::unix::fs::symlink(&b.cc, b.dir.0.join("bin/gcc")).unwrap();
    let path = format!("PATH={}:{}", b.dir.0.join("bin").display(), std::env::var("PATH").unwrap());
    b.build("env", &[&path, "gsc", "-exe", "-o", "made", "gambit.scm"]);
    b.runs("gambit");
}

#[test]
fn cobol() {
    let Some(b) = Bench::new("cobol", "cobc", &["--version"]) else { return };
    for options in [&[][..], &["-O2"], &["-debug"]] {
        // The compiler is told by the environment.
        let args = [&["COB_CC=./ryvex-cc", "cobc", "-x", "-o", "made"], options, &["sample.cob"]].concat();
        b.build("env", &args);
        b.runs("cobol");
    }
}

#[test]
fn standard_ml() {
    let Some(b) = Bench::new("sml", "mlton", &[]) else { return };
    b.build("mlton", &["-cc", b.cc(), "-codegen", "c", "-output", "made", "sample.sml"]);
    b.runs("sml");
}

#[test]
fn common_lisp() {
    let Some(b) = Bench::new("lisp", "ecl", &["--version"]) else { return };
    let cc = format!("(setf c::*cc* \"{}\")", b.cc());
    let object = "(compile-file \"sample.lisp\" :output-file \"sample.o\" :system-p t)";
    let program = "(c:build-program \"made\" :lisp-files (list \"sample.o\"))";
    let mut args = vec!["--norc"];
    for form in ["(require 'cmp)", &cc, object, program, "(ext:quit)"] {
        args.extend(["--eval", form]);
    }
    b.build("ecl", &args);
    b.runs("lisp");
}

#[test]
fn ocaml() {
    let Some(b) = Bench::new("ocaml", "ocamlopt", &["-version"]) else { return };
    b.tool("ocamlopt", &["-S", "-c", "sample.ml"]);
    std::fs::remove_file(b.dir.0.join("sample.o")).unwrap();
    b.build(b.cc(), &["-c", "sample.s", "-o", "sample.o"]);
    b.tool("ocamlopt", &["sample.cmx", "-o", "made"]);
    b.runs("ocaml");
}

/// Free Pascal calls `as` and `ld` of a directory it is told.
#[test]
fn pascal() {
    let Some(b) = Bench::new("pascal", "fpc", &["-iV"]) else { return };
    let bin = b.dir.0.join("bin");
    std::fs::create_dir(&bin).unwrap();
    // `as --64 -o sample.o sample.s`.
    let script = format!("#!/bin/sh\nshift\nexec '{}' -c \"$@\"\n", b.cc());
    std::fs::write(bin.join("as"), script).unwrap();
    std::fs::set_permissions(bin.join("as"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let ld = ["/usr/bin/ld.bfd", "/usr/bin/ld"].into_iter().find(|l| Path::new(l).exists()).unwrap();
    for name in ["ld", "ld.bfd"] {
        std::os::unix::fs::symlink(ld, bin.join(name)).unwrap();
    }
    let bin = format!("-FD{}", bin.display());
    for level in ["-O-", "-O3"] {
        b.build("fpc", &["-v0", "-Aas", &bin, level, "sample.pas", "-omade"]);
        b.runs("pascal");
    }
}

#[test]
fn haskell() {
    let Some(b) = Bench::new("haskell", "ghc", &["--version"]) else { return };
    for level in ["-O0", "-O2"] {
        let own = ["-pgmc", b.cc(), "-pgma", b.cc(), "-pgml", b.cc()];
        b.build("ghc", &[&["-v0", "-fforce-recomp", level], &own[..], &["haskell.hs", "-o", "made"]].concat());
        b.runs("haskell");
    }
}

/// Its compiler writes LLVM IR: numbers of 65 and of 129 bits for the sums
/// that overflow, its own exceptions, fibers.
#[test]
fn crystal() {
    let Some(b) = Bench::new("crystal", "crystal", &["--version"]) else { return };
    let target = ["--cross-compile", "--target", "x86_64-linux-gnu"];
    let link = b.tool("crystal", &[&["build", "sample.cr", "--emit", "llvm-ir", "-o", "sample"], &target[..]].concat());
    // `cc sample.o -o sample -rdynamic -L... -l...`
    let libraries: Vec<&str> = link.split_whitespace().skip_while(|w| *w != "-o").skip(2).collect();
    for level in ["-O0", "-O2"] {
        b.tool(
            env!("CARGO_BIN_EXE_ryvex"),
            &["ir", "build", "sample.ll", level, "-fPIE", "--object", "-o", "sample.o"],
        );
        b.tool("cc", &[&["sample.o", "-o", "made"], &libraries[..]].concat());
        b.runs("crystal");
    }
}
