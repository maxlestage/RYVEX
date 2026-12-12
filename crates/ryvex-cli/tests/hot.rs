//! `ryvex ir jit --watch`: a program runs in the JIT, its file is edited,
//! and the function that changed is swapped in while it runs (x86-64 Linux
//! hosts; elsewhere the test does nothing).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

#[test]
fn watch_swaps_the_function_that_changed() {
    if ryvex_codegen::Arch::host() != Some(ryvex_codegen::Arch::X86_64) || !cfg!(target_os = "linux") {
        return;
    }
    let dir = TempDir::new("watch");
    let file = dir.0.join("letters.ry-ir");
    std::fs::write(&file, PROGRAM).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(["ir", "jit", "--watch"])
        .arg(&file)
        .args(["--poll", "10"])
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
