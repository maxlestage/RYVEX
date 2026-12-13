//! `ryvex ir jit --watch`: a program runs in the JIT, its file is edited,
//! and the function that changed is swapped in while it runs (x86-64 and
//! AArch64 Linux hosts; elsewhere the test does nothing).
//!
//! On x86-64 Linux the same runs again on AArch64: `ryvex` built for
//! aarch64-unknown-linux-musl (statically, linked by rust-lld), under
//! qemu-aarch64 in user mode, its JIT compared with the interpreter and with
//! the JIT of x86-64. Skipped, with a message, where qemu-aarch64 or the
//! target of Rust is missing.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hot-{name}-{}", std::process::id()));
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

const PROGRAM: &str = r#"
; Writes what @step returns, a letter, every 20 ms, until it has written
; three b (or a thousand letters).
data @pause align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x2d\x31\x01\x00\x00\x00\x00"
data mut @ch align 1 = zeroes 1

fn @step() -> i64 {
b0:
  v0:i64 = iconst 97
  ret v0
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 98
  v4:i64 = iconst 3
  v5:i64 = iconst 1000
  v20:ptr = addr @ch
  v21:i32 = iconst 1
  jump b1
b1:
  v6:i64 = phi [b0: v0], [b2: v7]
  v8:i64 = phi [b0: v0], [b2: v9]
  v10:i8 = icmp slt v8, v4
  v11:i8 = icmp slt v6, v5
  v12:i8 = and v10, v11
  br v12, b2, b3
b2:
  v13:i64 = call @step()
  v14:i8 = trunc v13
  store v14, v20
  v15:i64 = sys write(v21, v20, v2)
  v16:i8 = icmp eq v13, v3
  v17:i64 = zext v16
  v9:i64 = add v8, v17
  v7:i64 = add v6, v2
  v18:ptr = addr @pause
  v19:i64 = sys sleep(v18)
  jump b1
b3:
  ret v8
}
"#;

/// Whether the JIT of `ryvex` runs here.
fn jit_here() -> bool {
    matches!(ryvex_codegen::Arch::host(), Some(ryvex_codegen::Arch::X86_64 | ryvex_codegen::Arch::Aarch64))
        && cfg!(target_os = "linux")
}

#[test]
fn watch_swaps_the_function_that_changed() {
    if !jit_here() {
        return;
    }
    watch(Command::new(env!("CARGO_BIN_EXE_ryvex")), "watch");
}

/// Runs [`PROGRAM`] with `ryvex ir jit --watch` (`ryvex` is the command
/// that starts it), and edits its file after the first letter.
fn watch(mut ryvex: Command, name: &str) {
    let dir = TempDir::new(name);
    let file = dir.0.join("letters.ry-ir");
    std::fs::write(&file, PROGRAM).unwrap();
    let mut child = ryvex
        .args(["ir", "jit", "--watch"])
        .arg(&file)
        .args(["--poll", "10"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program runs: it wrote its first letter.
    let mut stdout = child.stdout.take().unwrap();
    let mut first = [0u8];
    stdout.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"a");
    // @step returns b from now on; the program stops after three.
    std::fs::write(&file, PROGRAM.replace("iconst 97", "iconst 98")).unwrap();
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{rest}\n{stderr}");
    let letters = format!("a{rest}");
    assert!(letters.ends_with("abbb") && letters.trim_start_matches('a') == "bbb", "{letters}\n{stderr}");
    assert!(stderr.contains("reload 1: 1 function compiled again"), "{stderr}");
    assert!(stderr.contains("@step changed: its own code changed"), "{stderr}");
}

const AARCH64: &str = "aarch64-unknown-linux-musl";

/// `ryvex` built for AArch64 Linux, in a directory of its own (built once
/// per run of the tests, again only when RYVEX changed), or why it is not.
/// A build that fails fails the test.
fn ryvex_aarch64() -> Result<&'static Path, &'static str> {
    static BUILT: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let built = BUILT.get_or_init(|| {
        if ryvex_codegen::Arch::host() != Some(ryvex_codegen::Arch::X86_64) || !cfg!(target_os = "linux") {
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
    });
    built.as_deref().map_err(|e| e.as_str())
}

/// `ryvex` for AArch64 under qemu-aarch64, or None after saying why not.
fn under_qemu() -> Option<Command> {
    match ryvex_aarch64() {
        Ok(exe) => {
            let mut c = Command::new("qemu-aarch64");
            c.arg(exe);
            Some(c)
        }
        Err(why) => {
            eprintln!("skipped: {why}");
            None
        }
    }
}

#[test]
fn watch_swaps_the_function_that_changed_on_aarch64() {
    let Some(ryvex) = under_qemu() else { return };
    watch(ryvex, "watch-aarch64");
}

/// What a program wrote and its status.
fn output(mut c: Command) -> (String, Option<i32>) {
    let out = c.stdin(Stdio::null()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{stderr}");
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// The JIT of AArch64 runs programs as the interpreter and the JIT of x86-64
/// do: calls, recursion, data and its relocations (absolute and relative),
/// 64 MiB of zeros, square roots and the requests to the system, at -O0 and
/// -O2.
#[test]
fn the_jit_of_aarch64_runs_as_the_interpreter() {
    let Some(_) = under_qemu() else { return };
    let dir = TempDir::new("jit-aarch64");
    let fib = dir.0.join("fib.ry-ir");
    std::fs::write(&fib, FIB).unwrap();
    let system = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-ir/tests/system.ry-ir");
    for (file, want) in [(&fib, "6765\n"), (&system, "")] {
        let mut run = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        run.args(["ir", "run"]).arg(file);
        let reference = output(run);
        if !want.is_empty() {
            assert_eq!(reference.0, want);
        }
        let mut x86 = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        x86.args(["ir", "jit"]).arg(file);
        assert_eq!(output(x86), reference, "{}: the JIT of x86-64", file.display());
        for level in ["-O0", "-O2"] {
            let mut a64 = under_qemu().unwrap();
            a64.args(["ir", "jit"]).arg(file).arg(level);
            assert_eq!(output(a64), reference, "{}: the JIT of AArch64 at {level}", file.display());
        }
    }
}

/// Prints fib(20) with the digits of @digits, through a table of functions
/// in the data and a call to the runtime (@memcpy); returns 20.
const FIB: &str = r#"
data @digits align 1 = "0123456789"
data @table align 8 = zeroes 16 { 0: @fib, 8: @put }
data mut @out align 8 = zeroes 32

fn @fib(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 2
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @fib(v4)
  v6:i64 = sub v0, v1
  v7:i64 = call @fib(v6)
  v8:i64 = add v5, v7
  ret v8
}

; Writes the digits of a positive number, then a new line.
fn @put(i64) {
b0:
  v0:i64 = param 0
  v1:ptr = slot 24, 8
  v2:i64 = bitcast v1
  v3:i64 = iconst 23
  v4:i64 = iconst 10
  v5:i64 = iconst 1
  v6:i64 = add v2, v3
  v7:ptr = bitcast v6
  v8:i8 = iconst 10
  store v8, v7
  jump b1
b1:
  v9:i64 = phi [b0: v0], [b1: v10]
  v11:i64 = phi [b0: v3], [b1: v12]
  v10:i64 = udiv v9, v4
  v13:i64 = urem v9, v4
  v14:ptr = addr @digits
  v15:i64 = bitcast v14
  v16:i64 = add v15, v13
  v17:ptr = bitcast v16
  v18:i8 = load v17
  v12:i64 = sub v11, v5
  v19:i64 = add v2, v12
  v20:ptr = bitcast v19
  store v18, v20
  v21:i64 = iconst 0
  v22:i8 = icmp ne v10, v21
  br v22, b1, b2
b2:
  v23:i64 = add v2, v12
  v24:ptr = bitcast v23
  v25:ptr = addr @out
  v26:i64 = iconst 24
  v27:i64 = sub v26, v12
  v28:ptr = call @memcpy(v25, v24, v27)
  v29:i32 = iconst 1
  v30:i64 = sys write(v29, v25, v27)
  ret
}

export fn @main() -> i64 {
b0:
  v0:ptr = addr @table
  v1:ptr = load v0
  v2:ptr = load v0+8
  v3:i64 = iconst 20
  v4:i64 = call_ind v1(v3)
  call_ind v2(v4)
  ret v3
}
"#;
