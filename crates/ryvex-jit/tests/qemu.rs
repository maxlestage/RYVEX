//! On x86-64 Linux, the tests of the JIT and of hot reload again on AArch64
//! Linux: built for aarch64-unknown-linux-musl (statically, linked by
//! rust-lld) and run under qemu-aarch64 in user mode. Skipped, with a
//! message, where qemu-aarch64 or the target of Rust is missing; on an
//! AArch64 host the tests run natively.

use std::path::Path;
use std::process::{Command, Stdio};

const TARGET: &str = "aarch64-unknown-linux-musl";

#[test]
fn the_tests_pass_on_aarch64_under_qemu() {
    if ryvex_codegen::Arch::host() != Some(ryvex_codegen::Arch::X86_64) || !cfg!(target_os = "linux") {
        return;
    }
    if !Command::new("qemu-aarch64").arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: qemu-aarch64 is missing");
        return;
    }
    let installed = Command::new("rustc").args(["--print", "target-libdir", "--target", TARGET]).output();
    let libdir = installed.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if libdir.is_empty() || !Path::new(&libdir).is_dir() {
        eprintln!("skipped: the Rust target {TARGET} is not installed");
        return;
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let out = Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args(["test", "-p", "ryvex-jit", "--target", TARGET, "--test", "jit", "--test", "hot", "--manifest-path"])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", Path::new(env!("CARGO_TARGET_TMPDIR")).join(TARGET))
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER", "qemu-aarch64")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    // Every test of the two files ran, none was left out.
    let passed: usize = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("test result: ok. "))
        .filter_map(|l| l.split(' ').next()?.parse::<usize>().ok())
        .sum();
    let written = [include_str!("jit.rs"), include_str!("hot.rs")].iter().map(|t| t.matches("#[test]").count()).sum();
    assert_eq!(passed, written, "{stdout}");
    for name in ["calls_back_into_the_host", "swaps_a_function_while_the_program_runs"] {
        assert!(stdout.contains(&format!("test {name} ... ok")), "{stdout}");
    }
}
