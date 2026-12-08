//! Compiles programs of the IR to AArch64 executables, runs them under
//! `qemu-aarch64`, and compares with the interpreter.

use ryvex_ir::{interp, parse, verify};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-aarch64";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-a64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have_qemu() -> bool {
    let ok = Command::new(QEMU).arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {QEMU}: skipped");
    }
    ok
}

/// What the interpreter gives for `main`.
fn expected(name: &str, m: &ryvex_ir::Module) -> interp::Outcome {
    verify::module(m).unwrap_or_else(|e| panic!("{name}: {e}"));
    // Deep recursion needs more stack than a test thread has.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run(m, "main", &[], 200_000_000))
            .unwrap()
            .join()
            .unwrap()
    })
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Runs an executable under qemu.
fn run(path: &Path) -> Output {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(QEMU).arg(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

fn compare(name: &str, out: &Output, want: &interp::Outcome) {
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
}

fn check(name: &str, text: &str) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let want = expected(name, &m);
    let exe = ryvex_a64::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    if !have_qemu() {
        return;
    }
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    compare(name, &run(&path), &want);
}

/// The function that prints a signed integer and a new line, from arith.
fn with_print(text: &str) -> String {
    let arith = include_str!("../../ryvex-x64/tests/arith.ry-ir");
    let start = arith.find("data @nl").expect("print in arith");
    let end = arith.find("fn @many").expect("print in arith");
    format!("{}\n{text}", &arith[start..end])
}

#[test]
fn hello() {
    check(
        "hello",
        r#"
data @msg align 1 = "Hello from RYVEX AArch64\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 25
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = iconst 42
  ret v4
}
"#,
    );
}

#[test]
fn ir_sample() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
}

#[test]
fn arithmetic() {
    check("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir"));
}

#[test]
fn several_results() {
    check(
        "pairs",
        r#"
fn @divmod(i64, i64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sdiv v0, v1
  v3:i64 = srem v0, v1
  retx 1, v3
  ret v2
}

fn @mixed(f64) -> (i64, f64) {
b0:
  v0:f64 = param 0
  v1:i64 = fptosi v0
  v2:f64 = fadd v0, v0
  retx 1, v2
  ret v1
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 47
  v1:i64 = iconst 10
  v2:i64 = call @divmod(v0, v1)
  v3:i64 = result v2, 1
  v4:i64 = iconst 100
  v5:i64 = mul v2, v4
  v6:i64 = add v5, v3
  v7:f64 = fconst 2.5
  v8:i64 = call @mixed(v7)
  v9:f64 = result v8, 1
  v10:i64 = fptosi v9
  v11:i64 = add v6, v10
  v12:i64 = add v11, v8
  ret v12
}
"#,
    );
}

/// Narrow integers: wrapping, signed division, shifts modulo the width,
/// signed comparisons, conversions that clamp.
#[test]
fn narrow_integers() {
    check("narrow", &with_print(include_str!("narrow.ry-ir")));
}

/// Frames over 4 KiB and over 64 KiB, offsets that fit no immediate, many
/// values alive at once (spilled), across calls.
#[test]
fn large_frames_and_spills() {
    check("frames", &with_print(include_str!("frames.ry-ir")));
}

/// Arguments on the stack, of every type, and calls through pointers.
#[test]
fn stack_arguments() {
    check("stackargs", &with_print(include_str!("stackargs.ry-ir")));
}

/// Floats: comparisons with NaN, conversions, selects, bit casts.
#[test]
fn floats() {
    check("floats", &with_print(include_str!("floats.ry-ir")));
}

/// Deep recursion, each frame with a slot, and `sys exit`.
#[test]
fn recursion() {
    check("recursion", &with_print(include_str!("recursion.ry-ir")));
}

/// A division by zero stops the program (A64 alone would give 0).
#[test]
fn division_by_zero_traps() {
    let m = parse::module(
        r#"
fn @div(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = udiv v0, v1
  ret v2
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:i32 = iconst 0
  v2:i32 = call @div(v0, v1)
  ret v2
}
"#,
    )
    .unwrap();
    assert!(interp::run(&m, "main", &[], 1000).is_err());
    let exe = ryvex_a64::compile_executable(&m).unwrap();
    if !have_qemu() {
        return;
    }
    let dir = TempDir::new("divzero");
    let path = dir.0.join("divzero");
    std::fs::write(&path, exe).unwrap();
    let out = run(&path);
    assert_eq!(out.status.code(), None, "the program was not stopped: {:?}", out.status);
}

/// The object file, with the entry and the runtime, linked by `ld.lld`.
#[test]
fn object_file_links_with_lld() {
    if Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("no ld.lld: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    let mut m = parse::module(include_str!("../../ryvex-ir/tests/sample.ry-ir")).unwrap();
    let want = expected("object", &m);
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = ryvex_a64::A64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_a64::start(true));
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    let dir = TempDir::new("object");
    std::fs::write(dir.0.join("sample.o"), bytes).unwrap();
    let exe = dir.0.join("sample");
    let st = Command::new("ld.lld")
        .args(["-static", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(dir.0.join("sample.o"))
        .status()
        .unwrap();
    assert!(st.success());
    if !have_qemu() {
        return;
    }
    compare("object", &run(&exe), &want);
}
