//! `ryvex ir tune`: a small program tuned on x86-64 with a tiny budget; the
//! pipeline it writes rebuilds, with `ryvex ir build --passes`, a program
//! that writes and returns what the interpreter does, and `ryvex ir opt
//! --passes` reads it too. Skipped where x86-64 Linux executables do not run.

use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tune-{name}-{}", std::process::id()));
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

/// Writes "tuned\n" and returns the sum of i * 3 mod 5 for i below 300 000,
/// modulo 256, through a slot in memory (work for mem2reg) and a helper to
/// inline.
const PROGRAM: &str = "\
data @text align 1 = \"tuned\\n\"

fn @step(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 3
  v2:i64 = mul v0, v1
  v3:i64 = iconst 5
  v4:i64 = urem v2, v3
  ret v4
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 0
  store v1, v0
  v2:i64 = iconst 300000
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b2: v8]
  v5:i8 = icmp slt v4, v2
  br v5, b2, b3
b2:
  v6:i64 = call @step(v4)
  v9:i64 = load v0
  v10:i64 = add v9, v6
  store v10, v0
  v8:i64 = add v4, v3
  jump b1
b3:
  v11:ptr = addr @text
  v12:i32 = iconst 1
  v13:i64 = iconst 6
  v14:i64 = sys write(v12, v11, v13)
  v15:i64 = load v0
  ret v15
}
";

fn ryvex() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    c.env("RYVEX_CACHE", "off");
    c
}

fn x86_64_linux() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

#[test]
fn a_tuned_pipeline_rebuilds_the_same_program() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("rebuild");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let passes = dir.0.join("prog.passes");

    // What the interpreter makes of it.
    let run = ryvex().args(["ir", "run"]).arg(&src).output().unwrap();
    assert_eq!(run.stdout, b"tuned\n", "{}", String::from_utf8_lossy(&run.stderr));
    let expected = run.status.code();

    let tune = ryvex()
        .args(["ir", "tune"])
        .arg(&src)
        .args(["--target", "x86_64", "--budget", "4", "--runs", "2", "--seed", "3", "-o"])
        .arg(&passes)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&tune.stdout);
    assert!(tune.status.success(), "{text}\n{}", String::from_utf8_lossy(&tune.stderr));
    assert!(text.contains("-O1") && text.contains("-O2") && text.contains("vs -O2"), "{text}");
    let written = std::fs::read_to_string(&passes).unwrap();
    assert!(written.starts_with("# ryvex ir tune") && written.contains("\npasses "), "{written}");

    let exe = dir.0.join("prog");
    let build =
        ryvex().args(["ir", "build"]).arg(&src).arg("--passes").arg(&passes).arg("-o").arg(&exe).output().unwrap();
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    let out = Command::new(&exe).output().unwrap();
    assert_eq!(out.stdout, b"tuned\n");
    assert_eq!(out.status.code(), expected);

    // ryvex ir opt reads it as well, and the module it prints runs the same.
    let opt = ryvex().args(["ir", "opt"]).arg(&src).arg("--passes").arg(&passes).output().unwrap();
    assert!(opt.status.success(), "{}", String::from_utf8_lossy(&opt.stderr));
    let optimized = dir.0.join("opt.ry-ir");
    std::fs::write(&optimized, &opt.stdout).unwrap();
    let again = ryvex().args(["ir", "run"]).arg(&optimized).output().unwrap();
    assert_eq!((again.stdout, again.status.code()), (b"tuned\n".to_vec(), expected));
}

#[test]
fn bad_pipelines_and_options_are_refused() {
    let dir = TempDir::new("refused");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let bad = dir.0.join("bad.passes");
    std::fs::write(&bad, "rounds 2\npasses fold vectorize\n").unwrap();
    let build = ryvex().args(["ir", "build"]).arg(&src).arg("--passes").arg(&bad).output().unwrap();
    let err = String::from_utf8_lossy(&build.stderr);
    assert!(!build.status.success() && err.contains("unknown pass \"vectorize\""), "{err}");
    let tune = ryvex().args(["ir", "tune"]).arg(&src).args(["--budget", "2", "--time", "1"]).output().unwrap();
    assert!(!tune.status.success() && String::from_utf8_lossy(&tune.stderr).contains("choose one"));
    let tune = ryvex().args(["ir", "tune"]).arg(&src).args(["--target", "x86_64-windows"]).output().unwrap();
    assert!(!tune.status.success() && String::from_utf8_lossy(&tune.stderr).contains("Linux executables"));
}
