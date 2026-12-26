//! `ryvex fuzz`: against the interpreter, and against LLVM (clang). A
//! generated C program is printed, built by `ryvex cc` and run; a few seeds
//! are compared with clang on x86-64, and one file with `--file`. Skipped
//! where x86-64 Linux executables do not run, or where clang or ld.lld are
//! missing.

use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fuzz-{name}-{}", std::process::id()));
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

fn ryvex() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    c.env("RYVEX_CACHE", "off");
    c
}

fn x86_64_linux() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// The program of a seed is always the same; `ryvex cc` builds it into a
/// static executable that writes a checksum after each call of its `main`.
#[test]
fn a_generated_c_program_builds_and_runs() {
    let first = ryvex().args(["fuzz", "--emit-c", "7"]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let again = ryvex().args(["fuzz", "--emit-c", "7"]).output().unwrap();
    assert_eq!(first.stdout, again.stdout, "not deterministic");
    let text = String::from_utf8_lossy(&first.stdout);
    assert!(text.contains("int main(void)") && text.contains("/* seed 7 */"), "{text}");
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("cc");
    let src = dir.0.join("seed7.c");
    std::fs::write(&src, &first.stdout).unwrap();
    let exe = dir.0.join("seed7");
    let cc = ryvex().args(["cc", "-O2"]).arg(&src).arg("-o").arg(&exe).output().unwrap();
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    let run = Command::new(&exe).output().unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(out.lines().last().is_some_and(|l| l.starts_with("aa 99 ")), "{out}");
}

/// Against the interpreter: a few programs on x86-64.
#[test]
fn against_the_interpreter() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let out = ryvex().args(["fuzz", "--seeds", "0..3", "--target", "x86_64", "--levels", "2"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("3 programs, 0 skipped, 0 failing"), "{text}");
}

/// `--time` ends the run against the interpreter too, and the options that
/// this mode does not have are refused, not left aside.
#[test]
fn the_time_of_a_run_against_the_interpreter() {
    let seeds = ["fuzz", "--seeds", "0..1000000", "--batch", "2", "--target", "x86_64", "--levels", "2"];
    let out = ryvex().args(seeds).args(["--time", "0"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    let programs: u64 = text.split(' ').next().unwrap().parse().expect("the number of programs");
    assert!(programs <= 2, "{text}");
    for option in [&["--out", "there"][..], &["--budget", "3"], &["--no-import"], &["--file", "a.c"]] {
        let out = ryvex().args(["fuzz", "--seeds", "0..1"]).args(option).output().unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && text.contains("is for --against llvm"), "{option:?}: {text}");
    }
}

/// Against LLVM: a few seeds, then one file, on x86-64.
#[test]
fn against_llvm() {
    if !x86_64_linux() || !have("clang") || !have("ld.lld") {
        eprintln!("skipped: no x86-64 Linux, clang or ld.lld here");
        return;
    }
    let dir = TempDir::new("llvm");
    let out = ryvex()
        .args(["fuzz", "--against", "llvm", "--seeds", "0..4", "--target", "x86_64", "--levels", "2", "--out"])
        .arg(&dir.0)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("x86_64 ryvex cc -O2: 4 programs agree"), "{text}");
    assert!(text.contains("x86_64 clang -O2 -emit-llvm + ryvex -O2: 4 programs agree"), "{text}");

    let src = dir.0.join("seed11.c");
    let c = ryvex().args(["fuzz", "--emit-c", "11"]).output().unwrap();
    std::fs::write(&src, &c.stdout).unwrap();
    let out =
        ryvex().args(["fuzz", "--against", "llvm", "--file"]).arg(&src).args(["--target", "x86_64"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("clang -O0 -fsanitize=undefined") && !text.contains("DIFFERS"), "{text}");
}
