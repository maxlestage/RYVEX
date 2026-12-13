//! On x86-64 Linux, the tests of the API again on AArch64 Linux, where the
//! JIT also runs: built for aarch64-unknown-linux-musl (statically, linked
//! by rust-lld) and run under qemu-aarch64 in user mode. Skipped, with a
//! message, where qemu-aarch64 or the target of Rust is missing; on an
//! AArch64 host the tests run natively.

use std::path::Path;
use std::process::{Command, Stdio};

const TARGET: &str = "aarch64-unknown-linux-musl";

#[test]
fn the_api_and_its_jit_work_on_aarch64_under_qemu() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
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
        .args(["test", "-p", "ryvex-capi", "--target", TARGET, "--test", "api", "--manifest-path"])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", Path::new(env!("CARGO_TARGET_TMPDIR")).join(TARGET))
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER", "qemu-aarch64")
        // The objects of PowerPC64 ELFv1 are linked by the tools of this
        // host, which the tests run here already do.
        .env_remove("RYVEX_CROSS_ROOT")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    // Every test of the file ran. The JIT tests check, on AArch64 Linux,
    // that ryvex_jit_create succeeds and that the code it maps computes.
    let passed: usize = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("test result: ok. "))
        .filter_map(|l| l.split(' ').next()?.parse::<usize>().ok())
        .sum();
    assert_eq!(passed, include_str!("api.rs").matches("#[test]").count(), "{stdout}");
    for name in ["the_jit_calls_functions_of_the_host", "every_instruction_agrees_with_rust"] {
        assert!(stdout.contains(&format!("test {name} ... ok")), "{stdout}");
    }
}
