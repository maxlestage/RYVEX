//! `-fsanitize=undefined`: a program that leaves C's rules says where, and
//! what happened, as one of clang does, whose messages `sanitize/a.txt` and
//! `sanitize/a_cpp.txt` keep (without the columns and the addresses).
//!
//! - `sanitize/a.c` with `ryvex cc`, at -O0 and -O2: it goes on after each
//!   of them, and stops where nothing can follow.
//! - The program that stops at the first one (`-fno-sanitize-recover=`,
//!   `UBSAN_OPTIONS`), without a word (`-fsanitize-trap=`), or looks for
//!   some of them alone.
//! - The units of a program with and without tests, a library.
//! - `sanitize/a.cpp` with `ryvex c++`, whose tests are those of clang++.
//! - What is refused, by its name.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cli-sanitize-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn run(&self, program: &str) -> Output {
        Command::new(self.0.join(program)).current_dir(&self.0).env_remove("UBSAN_OPTIONS").output().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a tool is here; a failure where every tool must be (`CI`).
fn have(tool: &str) -> bool {
    let found = cfg!(all(target_arch = "x86_64", target_os = "linux"))
        && Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !found && std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
        panic!("{tool} is not here (CI is set: every tool must be there)");
    }
    if !found {
        eprintln!("{tool}: skipped: not here");
    }
    found
}

fn ryvex(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap()
}

fn build(dir: &TempDir, args: &[&str]) {
    let out = ryvex(dir, args);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn said(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// What was said of the undefined behavior, without the columns and the
/// addresses.
fn messages(out: &Output) -> String {
    let mut all = String::new();
    for line in said(out).lines().filter(|l| l.contains("runtime error")) {
        let (place, what) = line.split_once(": ").unwrap();
        all.push_str(place.rsplit_once(':').unwrap().0);
        all.push(':');
        for word in what.split(' ') {
            all.push(' ');
            all.push_str(if word.starts_with("0x") { "ADDR" } else { word });
        }
        all.push('\n');
    }
    all
}

fn source(dir: &TempDir, name: &str) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sanitize").join(name);
    std::fs::copy(from, dir.0.join(name)).unwrap();
}

#[test]
fn a_program_of_c_says_what_it_does_wrong() {
    if !have("gcc") {
        return;
    }
    let dir = TempDir::new("c");
    source(&dir, "a.c");
    for options in [&["-O0"][..], &["-O2"], &["-O2", "-static"]] {
        build(&dir, &[&["cc", "-w", "-fsanitize=undefined", "a.c", "-o", "a"], options].concat());
        let out = dir.run("a");
        assert_eq!(messages(&out), include_str!("sanitize/a.txt"), "{options:?}");
        assert_eq!((String::from_utf8_lossy(&out.stdout), out.status.code()), ("done\n".into(), Some(1)));
    }
}

/// `sum` overflows, then `shift` is too large; the status is 0 where the
/// program goes on.
const TWO: &str = r#"
#include <stdio.h>
#include <limits.h>
__attribute__((noinline)) int sum(int a, int b) { return a + b; }
__attribute__((noinline)) int shift(int a, int b) { return a << b; }
__attribute__((noinline, no_sanitize("undefined"))) int quiet(int a, int b) { return a + b; }
int main(void) {
  int a = sum(INT_MAX, 1), b = quiet(INT_MAX, 1);
  puts(a == b ? "on" : "?"); fflush(stdout);
  shift(1, 32 + (a != b));
  puts("end");
  return 0;
}
"#;

#[test]
fn a_program_goes_on_or_stops_as_asked() {
    if !have("gcc") {
        return;
    }
    let dir = TempDir::new("ways");
    dir.write("two.c", TWO);
    let of = |options: &[&str], environment: &str| {
        build(&dir, &[&["cc", "-O2", "two.c", "-o", "two"], options].concat());
        let mut program = Command::new(dir.0.join("two"));
        let out = program.env("UBSAN_OPTIONS", environment).output().unwrap();
        let kinds: Vec<bool> =
            said(&out).lines().filter(|l| l.contains("two.c:")).map(|l| l.contains("shift")).collect();
        (kinds, String::from_utf8_lossy(&out.stdout).replace('\n', " "), out.status.code())
    };
    let both = |s: &str| (vec![false, true], s.to_string(), Some(0));
    assert_eq!(of(&["-fsanitize=undefined"], ""), both("on end "));
    assert_eq!(of(&["-fsanitize=undefined"], "halt_on_error=1"), (vec![false], String::new(), Some(1)));
    let stops = ["-fsanitize=undefined", "-fno-sanitize-recover=shift"];
    assert_eq!(of(&stops, ""), (vec![false, true], "on ".into(), Some(1)));
    assert_eq!(of(&["-fsanitize=undefined", "-fno-sanitize-recover=undefined"], "").0, [false]);
    assert_eq!(of(&["-fsanitize=shift"], ""), (vec![true], "on end ".into(), Some(0)));
    let less = ["-fsanitize=undefined", "-fno-sanitize=shift"];
    assert_eq!(of(&less, ""), (vec![false], "on end ".into(), Some(0)));
    // Without a word, by a signal.
    let trap = ["-fsanitize=undefined", "-fsanitize-trap=undefined"];
    assert_eq!(of(&trap, ""), (vec![], String::new(), None));
    assert_eq!(of(&["-fsanitize=shift", "-fsanitize-trap=all"], ""), (vec![], "on ".into(), None));
    // Neither does the object need a function then.
    build(&dir, &["cc", "-O2", "-fsanitize=undefined", "-fsanitize-trap=undefined", "-c", "two.c", "-o", "two.o"]);
    let object = std::fs::read(dir.0.join("two.o")).unwrap();
    assert!(!object.windows(7).any(|w| w == b"__ubsan"));
}

/// Two units with tests, one without, and a library with its own.
#[test]
fn the_units_of_a_program() {
    if !have("gcc") {
        return;
    }
    let dir = TempDir::new("units");
    dir.write("one.c", "int one(int a) { return a * 65536; }\n");
    dir.write("two.c", "int two(int a) { return a / 0x10 + (a << 1); }\n");
    dir.write("lib.c", "int lib(int *p) { return *p; }\n");
    dir.write(
        "main.c",
        "int one(int), two(int), lib(int *);\nint main(void) {\n  char b[8] = {0};\n  \
         one(40000); two(0x7fffffff); lib((int *)(b + 1));\n  return 0;\n}\n",
    );
    let ub = "-fsanitize=undefined";
    build(&dir, &["cc", ub, "-c", "one.c", "-o", "one.o"]);
    build(&dir, &["cc", "-O2", "-c", "two.c", "-o", "two.o"]);
    build(&dir, &["cc", ub, "-fPIC", "-shared", "lib.c", "-o", "liblib.so"]);
    build(&dir, &["cc", ub, "main.c", "one.o", "two.o", "-L.", "-llib", "-Wl,-rpath,.", "-o", "main"]);
    let out = dir.run("main");
    assert_eq!(
        messages(&out),
        "one.c:1: runtime error: signed integer overflow: 40000 * 65536 cannot be represented in type 'int'\n\
         lib.c:1: runtime error: load of misaligned address ADDR for type 'int', which requires 4 byte alignment\n"
    );
    assert!(out.status.success());
}

#[test]
fn a_program_of_cpp_says_what_it_does_wrong() {
    if !have("clang++") {
        return;
    }
    let dir = TempDir::new("cpp");
    source(&dir, "a.cpp");
    for level in ["-O0", "-O2"] {
        build(&dir, &["c++", "-w", level, "-fsanitize=undefined", "a.cpp", "-o", "a"]);
        let out = dir.run("a");
        assert_eq!(messages(&out), include_str!("sanitize/a_cpp.txt"), "{level}");
        assert!(String::from_utf8_lossy(&out.stdout).ends_with("caught 5\n"), "{level}: {out:?}");
        assert_eq!(out.status.code(), Some(0), "{level}");
    }
}

#[test]
fn what_is_not_looked_for_is_refused() {
    let dir = TempDir::new("refused");
    dir.write("a.c", "int a;\n");
    dir.write("a.cpp", "int a;\n");
    let cases = [
        ("cc", "address", "address"),
        ("cc", "thread", "thread"),
        ("cc", "undefined,object-size", "object-size"),
        ("c++", "address", "address"),
        ("c++", "undefined,vptr", "vptr"),
        ("c++", "function", "function"),
    ];
    for (driver, names, said_of) in cases {
        let file = if driver == "cc" { "a.c" } else { "a.cpp" };
        let out = ryvex(&dir, &[driver, "--compiler=ryvex", &format!("-fsanitize={names}"), "-c", file]);
        let text = said(&out);
        assert!(!out.status.success() && text.contains(&format!("'{said_of}'")), "{driver} {names}: {text}");
    }
}
