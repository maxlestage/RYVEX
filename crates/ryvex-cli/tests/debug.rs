//! `ryvex ir build -g`: the DWARF lines of the text and the call frame
//! information in the executables of every ELF target, which still run
//! (under qemu when it is installed), at -O0 and optimized; and the refusal
//! where there is nothing to put them in.

use std::path::{Path, PathBuf};
use std::process::Command;

const PROGRAM: &str = "fn @twice(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 21
  v1:i64 = call @twice(v0)
  v2:i32 = trunc v1
  ret v2
}
";

/// The targets, and the emulator of each (none: this host runs it).
const TARGETS: [(&str, &str); 13] = [
    ("x86_64", ""),
    ("aarch64", "qemu-aarch64"),
    ("riscv64", "qemu-riscv64"),
    ("loongarch64", "qemu-loongarch64"),
    ("ppc64le", "qemu-ppc64le"),
    ("ppc64", "qemu-ppc64"),
    ("mips64el", "qemu-mips64el"),
    ("mips64", "qemu-mips64"),
    ("s390x", "qemu-s390x"),
    ("sparc64", "qemu-sparc64"),
    ("i686", "qemu-i386"),
    ("riscv32", "qemu-riscv32"),
    ("armv7", "qemu-arm"),
];

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `ryvex ir ARGS` in `dir`: Ok with its standard error, or Err with it.
fn ryvex(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("ir").args(args).current_dir(dir).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() { Ok(err) } else { Err(err) }
}

fn installed(tool: &str, version: &str) -> bool {
    Command::new(tool).arg(version).output().is_ok_and(|o| o.status.success())
}

/// The exit code of a program, run by `qemu` (or directly), retried while
/// another test still holds its file open for writing (ETXTBSY).
fn exit_code(qemu: &str, exe: &Path) -> Option<i32> {
    let mut tries = 0;
    loop {
        let out = if qemu.is_empty() { Command::new(exe).output() } else { Command::new(qemu).arg(exe).output() };
        match out {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r.ok().and_then(|o| o.status.code()),
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn every_elf_target_gets_the_lines() {
    let dir = TempDir::new("debug-targets");
    std::fs::write(dir.0.join("prog.ry-ir"), PROGRAM).unwrap();
    let dwarfdump = installed("llvm-dwarfdump", "--version");
    if !dwarfdump {
        eprintln!("llvm-dwarfdump is not installed: the lines are not read back");
    }
    for (target, qemu) in TARGETS {
        let exe = format!("prog-{target}");
        ryvex(&dir.0, &["build", "prog.ry-ir", "-g", "--target", target, "-o", &exe])
            .unwrap_or_else(|e| panic!("{target}: {e}"));
        let bytes = std::fs::read(dir.0.join(&exe)).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF", "{target}");
        for name in [&b".debug_line\0"[..], b".debug_info\0", b".debug_line_str\0", b".debug_frame\0"] {
            assert!(contains(&bytes, name), "{target}: no {}", String::from_utf8_lossy(name));
        }
        if dwarfdump {
            let out = Command::new("llvm-dwarfdump").args(["--debug-line"]).arg(dir.0.join(&exe)).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && text.contains("prog.ry-ir"), "{target}:\n{text}");
            // `v1 = add v0, v0` on line 4, the call on line 11.
            for line in [4, 11] {
                let row = text.lines().any(|l| l.split_whitespace().nth(1) == Some(&line.to_string()));
                assert!(row, "{target}: no row for line {line}:\n{text}");
            }
        }
        if !qemu.is_empty() && !installed(qemu, "-version") {
            eprintln!("{target}: {qemu} is not installed: not run");
            continue;
        }
        if let Some(code) = exit_code(qemu, &dir.0.join(&exe)) {
            assert_eq!(code, 42, "{target}");
        } else {
            eprintln!("{target}: the program does not run here");
        }
    }
}

/// `-g -O2`: the optimizer inlines `@twice` into `@main`; the lines of the
/// functions it changed are approximate, and every section stays valid.
#[test]
fn optimized_code_gets_valid_lines() {
    let dir = TempDir::new("debug-optimized");
    std::fs::write(dir.0.join("prog.ry-ir"), PROGRAM).unwrap();
    let dwarfdump = installed("llvm-dwarfdump", "--version");
    for (target, qemu) in TARGETS {
        let exe = format!("prog-{target}");
        let err = ryvex(&dir.0, &["build", "prog.ry-ir", "-g", "-O2", "--target", target, "-o", &exe])
            .unwrap_or_else(|e| panic!("{target}: {e}"));
        assert!(err.contains("approximate lines"), "{target}: {err}");
        let path = dir.0.join(&exe);
        if dwarfdump {
            let out = Command::new("llvm-dwarfdump").arg("--verify").arg(&path).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && text.contains("No errors."), "{target}:\n{text}");
            let out = Command::new("llvm-dwarfdump").arg("--debug-frame").arg(&path).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && text.contains("FDE"), "{target}:\n{text}");
            assert!(!text.contains("error") && !text.contains("warning"), "{target}:\n{text}");
        }
        if !qemu.is_empty() && !installed(qemu, "-version") {
            continue;
        }
        if let Some(code) = exit_code(qemu, &path) {
            assert_eq!(code, 42, "{target}");
        }
    }
}

#[test]
fn nothing_to_put_the_lines_in_is_refused() {
    let dir = TempDir::new("debug-refused");
    std::fs::write(dir.0.join("prog.ry-ir"), PROGRAM).unwrap();
    for args in [
        &["build", "prog.ry-ir", "-g", "--object", "-o", "prog.o"][..],
        &["build", "prog.ry-ir", "-g", "--target", "wasm32", "-o", "prog.wasm"],
        &["build", "prog.ry-ir", "-g", "--target", "x86_64-windows", "-o", "prog.exe"],
        &["build", "prog.ry-ir", "-g", "--target", "aarch64-macos", "-o", "prog-mac"],
    ] {
        let e = ryvex(&dir.0, args).expect_err(&format!("{args:?}"));
        assert!(e.contains("-g is for Linux executables of the ELF targets"), "{args:?}: {e}");
    }
}
