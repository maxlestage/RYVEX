//! What LLVM IR says of symbols, in the objects of macOS and of Windows.
//!
//! - macOS: the hidden symbols are private external ones, as `llvm-nm`
//!   reads them and as `ld64.lld` leaves them out of what a library exports;
//! - Windows, with the names of Microsoft: a C++ program with RTTI, whose
//!   tables have addresses relative to the image, names inside private data
//!   and COMDAT sections of which the linker takes the largest. Its two
//!   modules are compiled by RYVEX and by clang in the four ways, linked by
//!   `lld-link` and run under wine, where they must print the same. There
//!   is no header of Microsoft here, so the program includes none; the
//!   runtime is `msvcrt.dll`, which wine has. For ARM64 the program is
//!   linked, not run.
//!
//! The tools that are missing are said and what needs them is skipped.

mod cross;

use cross::{TempDir, build, ir_build, tool, works};
use std::path::Path;
use std::process::{Command, Stdio};

fn missing(tools: &[&str]) -> bool {
    // Those that start: llvm-dlltool has no option that succeeds alone.
    let starts = |t: &&&str| Command::new(t).arg("--version").output().is_ok();
    let absent: Vec<_> = tools.iter().filter(|t| !starts(t)).collect();
    if !absent.is_empty() {
        eprintln!("skipped: no {absent:?}");
    }
    !absent.is_empty()
}

const HIDDEN: &str = r#"
@seen = global i32 1
@table = hidden global i32 2
@other = external hidden global i32
define i32 @open() {
  %a = load i32, ptr @table
  %b = load i32, ptr @other
  %c = call i32 @inner()
  %d = call i32 @once()
  %e = add i32 %a, %b
  %f = add i32 %c, %d
  %g = add i32 %e, %f
  ret i32 %g
}
define hidden i32 @inner() noinline {
  ret i32 3
}
define linkonce_odr hidden i32 @once() noinline {
  ret i32 4
}
define internal i32 @own() noinline {
  ret i32 5
}
@keep = global ptr @own
"#;

#[test]
fn hidden_symbols_are_private_external_ones_of_macos() {
    if missing(&["llvm-nm", "clang"]) {
        return;
    }
    let dir = TempDir::new("ir-hidden-macos");
    std::fs::write(dir.0.join("a.ll"), HIDDEN).unwrap();
    std::fs::write(dir.0.join("b.c"), "__attribute__((visibility(\"hidden\"))) int other = 7;\n").unwrap();
    for (target, triple, arch) in
        [("aarch64-macos", "arm64-apple-macos13", "arm64"), ("x86_64-macos", "x86_64-apple-macos13", "x86_64")]
    {
        build(&dir, &["a.ll", "--object", "--target", target, "-o", "a.o"]);
        let read = tool(&dir, Command::new("llvm-nm").args(["-m", "a.o"]));
        let line = |s: &str| {
            let name = format!(" {s}");
            read.lines().find(|l| l.ends_with(&name)).unwrap_or_else(|| panic!("no {s}: {read}")).to_string()
        };
        assert!(line("_table").contains(" private external "), "{read}");
        assert!(line("_inner").contains(" private external "), "{read}");
        assert!(line("_once").contains(" weak private external "), "{read}");
        assert!(line("_other").contains("(undefined) external"), "{read}");
        for s in ["_open", "_seen", "_keep"] {
            assert!(line(s).contains(" external ") && !line(s).contains("private"), "{read}");
        }
        // Another object of the library reaches them, and gives its own.
        tool(&dir, Command::new("clang").args([&format!("--target={triple}"), "-c", "b.c", "-o", "b.o"]));
        let platform = ["-dylib", "-arch", arch, "-platform_version", "macos", "13.0", "13.0"];
        // An lld may be built without macOS.
        let linked = ["ld64.lld", "ld64.lld-18"].into_iter().any(|lld| {
            let mut link = Command::new(lld);
            link.args(platform).args(["a.o", "b.o", "-o", "lib.dylib"]).current_dir(&dir.0);
            let Ok(out) = link.output() else { return false };
            let said = String::from_utf8_lossy(&out.stderr);
            let able = !said.contains("does not support linking for platform");
            assert!(out.status.success() || !able, "{link:?}: {said}");
            able
        });
        if !linked {
            eprintln!("{target}: no ld64.lld for macOS: not linked");
            continue;
        }
        let exported = tool(&dir, Command::new("llvm-nm").args(["-gjU", "lib.dylib"]));
        let mut exported: Vec<&str> = exported.lines().collect();
        exported.sort();
        assert_eq!(exported, ["_keep", "_open", "_seen"], "{target}");
    }
}

fn wine() -> Option<&'static str> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]))
}

/// Runs a program under wine: what it prints, and its status. The output
/// goes to a file: the server wine starts keeps the pipes it is given open.
/// A run that wine itself fails (`wine client error`, when the machine is
/// loaded) is run again, up to two times.
fn run_wine(dir: &TempDir, wine: &str, exe: &str) -> (String, Option<i32>) {
    let mut outcome = run_wine_once(dir, wine, exe);
    for _ in 0..2 {
        let errors = std::fs::read(dir.0.join("stderr")).unwrap();
        if !String::from_utf8_lossy(&errors).contains("wine client error") {
            break;
        }
        outcome = run_wine_once(dir, wine, exe);
    }
    outcome
}

fn run_wine_once(dir: &TempDir, wine: &str, exe: &str) -> (String, Option<i32>) {
    let out = dir.0.join("stdout");
    let status = Command::new(wine)
        .arg(dir.0.join(exe))
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).unwrap())
        .stderr(std::fs::File::create(dir.0.join("stderr")).unwrap())
        .env("WINEDEBUG", "-all")
        // Wine 9 stops at once when TMPDIR is set.
        .env_remove("TMPDIR")
        .status()
        .unwrap();
    (String::from_utf8_lossy(&std::fs::read(&out).unwrap()).into_owned(), status.code())
}

/// The functions of `msvcrt.dll` the program and its runtime call.
const IMPORTS: &str =
    "LIBRARY msvcrt.dll\nEXPORTS\nprintf\nexit\nmalloc\nfree\n__RTDynamicCast\n__RTtypeid\n_purecall\n";

#[test]
fn a_cxx_program_of_the_abi_of_microsoft_has_its_rtti() {
    if missing(&["clang", "clang++", "lld-link", "llvm-dlltool"]) {
        return;
    }
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ir_cxx");
    let program = sources.join("microsoft.cpp");
    let wine = wine();
    for (triple, machine, target) in [
        ("x86_64-pc-windows-msvc", "i386:x86-64", "x86_64-windows"),
        ("aarch64-pc-windows-msvc", "arm64", "aarch64-windows"),
    ] {
        let dir = TempDir::new(&format!("ir-microsoft-{target}"));
        std::fs::write(dir.0.join("m.def"), IMPORTS).unwrap();
        tool(&dir, Command::new("llvm-dlltool").args(["-m", machine, "-d", "m.def", "-l", "m.lib"]));
        let to = format!("--target={triple}");
        tool(&dir, Command::new("clang").args([&to, "-O1", "-c", "-o", "rt.obj"]).arg(sources.join("runtime.c")));
        // The last: constructors inlined by clang, whose uses of the tables
        // RYVEX leaves as they are written.
        for (level, ours) in [("-O0", "-O0"), ("-O2", "-O2"), ("-O2", "-O0")] {
            for (name, define) in [("main", "-DMAIN"), ("other", "-DOTHER")] {
                let clang = || {
                    let mut c = Command::new("clang++");
                    c.args([&to, "-std=c++17", "-fno-exceptions", "-w", level, define]).arg(&program);
                    c
                };
                tool(&dir, clang().args(["-c", "-o", &format!("{name}.clang.obj")]));
                let ll = format!("{name}.ll");
                tool(&dir, clang().args(["-S", "-emit-llvm", "-o", &ll]));
                build(&dir, &[&ll, ours, "--object", "--target", target, "-o", &format!("{name}.ryvex.obj")]);
            }
            let mut expected = None;
            for (a, b) in [("clang", "clang"), ("ryvex", "ryvex"), ("clang", "ryvex"), ("ryvex", "clang")] {
                let exe = format!("{a}-{b}.exe");
                let mut link = Command::new("lld-link");
                link.args(["/subsystem:console", "/entry:entry", "/opt:ref", &format!("/out:{exe}")]);
                link.args([&format!("main.{a}.obj"), &format!("other.{b}.obj"), "rt.obj", "m.lib"]);
                tool(&dir, &mut link);
                let Some(wine) = wine.filter(|_| target == "x86_64-windows") else {
                    eprintln!("{target}: {exe} linked, not run");
                    continue;
                };
                let got = run_wine(&dir, wine, &exe);
                let expected = expected.get_or_insert_with(|| got.clone());
                assert_eq!((&got, got.1), (&*expected, Some(7)), "{level} {ours}: {a} and {b}");
                assert!(got.0.contains(".?AUC@@ .?AUC@@"), "{}", got.0);
            }
        }
    }
}

#[test]
fn the_choices_of_comdats_not_read_are_refused() {
    let dir = TempDir::new("ir-comdat-refused");
    for selection in ["exactmatch", "samesize", "largest"] {
        let text = format!("$x = comdat {selection}\n@x = linkonce_odr global i32 5, comdat\n");
        std::fs::write(dir.0.join("x.ll"), text).unwrap();
        let (done, said) = ir_build(&dir, &["x.ll", "--object", "--target", "x86_64-windows", "-o", "x.obj"]);
        assert!(!done && said.contains(&format!("@x: `comdat {selection}` is not supported there")), "{said}");
        let text = format!("$f = comdat {selection}\ndefine linkonce_odr i32 @f() comdat {{\n  ret i32 5\n}}\n");
        std::fs::write(dir.0.join("f.ll"), text).unwrap();
        let (done, said) = ir_build(&dir, &["f.ll", "--object", "--target", "x86_64-windows", "-o", "f.obj"]);
        assert!(!done && said.contains(&format!("$f: `comdat {selection}` is not supported for code")), "{said}");
    }
}
