//! `ryvex ir bench`: the interpreter, the native executable of this machine
//! and the JIT run a program and agree on its status.
//!
//! On x86-64 Linux, `ryvex` built for aarch64-unknown-linux-musl (by
//! rust-lld) runs under qemu-aarch64 in user mode: the executable it builds
//! is that of AArch64, which the kernel of an x86-64 machine refuses to
//! start (qemu-user does not follow the `exec` of a program it runs, unless
//! binfmt_misc hands it AArch64 executables), where one of x86-64 would
//! run. Skipped, with a message, where qemu-aarch64 or the target of Rust
//! is missing.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const AARCH64: &str = "aarch64-unknown-linux-musl";

/// The sum of i*i mod 7 for i below 1000 (2 001), which the status keeps
/// modulo 256: 209.
const PROGRAM: &str = r#"
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 1000
  v3:i64 = iconst 7
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b2: v6]
  v5:i64 = phi [b0: v0], [b2: v9]
  v10:i8 = icmp slt v4, v2
  br v10, b2, b3
b2:
  v7:i64 = mul v4, v4
  v8:i64 = urem v7, v3
  v9:i64 = add v5, v8
  v6:i64 = add v4, v1
  jump b1
b3:
  ret v5
}
"#;

/// A file of its own for a test, removed when the test ends.
struct TempFile(PathBuf);

impl TempFile {
    fn new(name: &str, text: &str) -> TempFile {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bench-{name}-{}.ry-ir", std::process::id()));
        std::fs::write(&p, text).unwrap();
        TempFile(p)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The rows of the table `ryvex ir bench` prints: name and status.
fn rows(stdout: &str) -> Vec<(String, i64)> {
    stdout
        .lines()
        .skip(2)
        .map(|l| {
            let (name, rest) = l.trim().split_at(16);
            let status = rest.split_whitespace().last().unwrap().parse().unwrap();
            (name.trim().to_string(), status)
        })
        .collect()
}

#[test]
fn bench_runs_the_executable_of_this_machine() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let file = TempFile::new("host", PROGRAM);
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(["ir", "bench"])
        .arg(&file.0)
        .args(["--runs", "2"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    let mut names: Vec<&str> = vec!["interpreter", "native -O0", "native -O2"];
    let jit = cfg!(target_arch = "x86_64") || cfg!(target_arch = "aarch64");
    if jit {
        names.push("JIT -O2");
    }
    let rows = rows(&stdout);
    assert_eq!(rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), names, "{stdout}");
    assert!(rows.iter().all(|r| r.1 == 209), "{stdout}");
}

/// `ryvex` for AArch64, built once.
fn ryvex_aarch64() -> Result<PathBuf, String> {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        return Err("the host is not x86-64 Linux".into());
    }
    if !Command::new("qemu-aarch64").arg("--version").output().is_ok_and(|o| o.status.success()) {
        return Err("qemu-aarch64 is missing".into());
    }
    let installed = Command::new("rustc").args(["--print", "target-libdir", "--target", AARCH64]).output();
    let libdir = installed.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if libdir.is_empty() || !Path::new(&libdir).is_dir() {
        return Err(format!("the Rust target {AARCH64} is not installed"));
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(AARCH64);
    let out = Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args(["build", "-q", "-p", "ryvex-cli", "--bin", "ryvex", "--target", AARCH64, "--manifest-path"])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", &dir)
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "ryvex for {AARCH64}: {}", String::from_utf8_lossy(&out.stderr));
    Ok(dir.join(AARCH64).join("debug/ryvex"))
}

#[test]
fn bench_on_aarch64_builds_the_executable_of_aarch64() {
    let ryvex = match ryvex_aarch64() {
        Ok(exe) => exe,
        Err(why) => {
            eprintln!("skipped: {why}");
            return;
        }
    };
    let file = TempFile::new("aarch64", PROGRAM);
    let out = Command::new("qemu-aarch64")
        .arg(&ryvex)
        .args(["ir", "bench"])
        .arg(&file.0)
        .args(["--runs", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        // binfmt_misc runs AArch64 executables here: the whole table, the
        // JIT of AArch64 included.
        let stdout = String::from_utf8_lossy(&out.stdout);
        let rows = rows(&stdout);
        let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(names, ["interpreter", "native -O0", "native -O2", "JIT -O2"], "{stdout}");
        assert!(rows.iter().all(|r| r.1 == 209), "{stdout}");
        return;
    }
    // The executable of AArch64 was built and handed to the kernel, which
    // does not start it (ENOEXEC): one of x86-64 would have run.
    assert!(stderr.contains("cannot run the executable of aarch64"), "{stderr}");
    assert!(stderr.contains("Exec format error") || stderr.contains("os error 8"), "{stderr}");
}
