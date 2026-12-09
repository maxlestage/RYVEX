//! `ryvex ir` for the targets whose bytes are not in the order of this
//! host: `run`, `opt` and `build` follow `--target` at every level of the
//! optimizer. The executables run under qemu, when it is installed.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The low byte of the 16 bits at offset 2 of eight bytes: 3 where the
/// least significant byte comes first, 4 where it comes last.
const PROGRAM: &str = r#"
data @k align 8 = "\x01\x02\x03\x04\x05\x06\x07\x08"

export fn @main() -> i32 {
b0:
  v0:ptr = addr @k
  v1:i16 = load v0+2
  v2:i32 = zext v1
  v3:i32 = iconst 255
  v4:i32 = and v2, v3
  ret v4
}
"#;

/// The targets, with what the program returns on each.
const TARGETS: [(&str, i32); 7] =
    [("x86_64", 3), ("aarch64", 3), ("mips64el", 3), ("mips64", 4), ("s390x", 4), ("ppc64", 4), ("sparc64", 4)];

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

/// `ryvex ir ARGS` in `dir`: its standard output and its exit code.
fn ryvex(dir: &Path, args: &[&str]) -> (String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("ir").args(args).current_dir(dir).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// The exit code of an executable of `target`, or `None` when nothing runs
/// it here.
fn execute(dir: &Path, exe: &str, target: &str) -> Option<i32> {
    let host = std::env::consts::ARCH == target;
    let qemu = format!("qemu-{target}");
    if !host && !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
        return None;
    }
    let mut cmd = if host { Command::new(dir.join(exe)) } else { Command::new(&qemu) };
    if !host {
        cmd.arg(dir.join(exe));
    }
    Some(cmd.output().unwrap().status.code().expect("the program ends"))
}

/// Checks `file` with every command, on every target: `want` gives what it
/// returns there.
fn check(dir: &Path, file: &str, want: impl Fn(i32) -> i32) -> usize {
    let mut ran = 0;
    for (target, code) in TARGETS {
        let code = want(code);
        for level in ["-O0", "-O1", "-O2"] {
            let (_, got) = ryvex(dir, &["run", file, "--target", target, level]);
            assert_eq!(got, Some(code), "ir run {file} --target {target} {level}");
            let exe = format!("{file}-{target}{level}");
            let (_, built) = ryvex(dir, &["build", file, "--target", target, level, "-o", &exe]);
            assert_eq!(built, Some(0), "ir build {file} --target {target} {level}");
            if let Some(got) = execute(dir, &exe, target) {
                assert_eq!(got, code, "{file} built for {target} at {level}");
                ran += 1;
            }
        }
    }
    ran
}

#[test]
fn run_opt_and_build_follow_the_byte_order_of_the_target() {
    let dir = TempDir::new("byte-order");
    std::fs::write(dir.0.join("k.ry-ir"), PROGRAM).unwrap();
    let ran = check(&dir.0, "k.ry-ir", |code| code);
    assert!(ran > 0, "no executable ran");
    // The optimizer reads the constant bytes as the target does.
    for (target, code) in TARGETS {
        let (text, status) = ryvex(&dir.0, &["opt", "k.ry-ir", "--target", target]);
        assert_eq!(status, Some(0));
        assert!(text.contains(&format!("v0:i32 = iconst {code}\n  ret v0")), "{target}: {text}");
    }
    // Without a target, the order is this host's.
    let host = if cfg!(target_endian = "big") { 4 } else { 3 };
    for level in ["-O0", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "k.ry-ir", level]).1, Some(host));
    }
}

/// The memory of a WebAssembly module is little-endian on every target:
/// the program, compiled to a module, returns 3 everywhere.
#[test]
fn webassembly_keeps_its_byte_order() {
    let dir = TempDir::new("wasm-byte-order");
    std::fs::write(dir.0.join("k.ry-ir"), PROGRAM).unwrap();
    // As written: the optimizer would leave a constant and no load.
    let (_, built) = ryvex(&dir.0, &["build", "k.ry-ir", "--target", "wasm32", "-O0", "-o", "k.wasm"]);
    assert_eq!(built, Some(0));
    let ran = check(&dir.0, "k.wasm", |_| 3);
    assert!(ran > 0, "no executable ran");
}

/// A Java program is compiled for every target, its data in the byte
/// order of each: what it writes and its status are those of `java`.
#[test]
fn java_follows_the_byte_order_of_the_target() {
    let tool = |name: &str| {
        let mut c = Command::new(name);
        c.env_remove("JAVA_TOOL_OPTIONS").env_remove("_JAVA_OPTIONS").env_remove("JDK_JAVA_OPTIONS");
        c
    };
    if !["javac", "java"].iter().all(|t| tool(t).arg("-version").output().is_ok_and(|o| o.status.success())) {
        eprintln!("java on the targets: skipped, javac and java are needed");
        return;
    }
    let dir = TempDir::new("java-byte-order");
    let text = "public class Hello {
        static final long[] TABLE = {0x0102030405060708L, -2};
        static char[] letters = {'h', '\\u00e9', 'l'};
        public static void main(String[] args) {
            StringBuilder b = new StringBuilder();
            for (char c : letters) b.append(c);
            System.out.println(b + \" \" + TABLE[0] + \" \" + (short) TABLE[0] + \" \" + \"n\\u00e9\".hashCode() + \" \" + 1.5f + \" \"
                + Double.doubleToLongBits(0.1) + \" \" + new int[] {7}[0] + \" \" + Integer.valueOf(300));
            System.exit(41);
        }
    }";
    std::fs::write(dir.0.join("Hello.java"), text).unwrap();
    assert!(tool("javac").args(["-encoding", "UTF-8", "Hello.java"]).current_dir(&dir.0).status().unwrap().success());
    let java =
        tool("java").args(["-Dstdout.encoding=UTF-8", "-cp", ".", "Hello"]).current_dir(&dir.0).output().unwrap();
    let want = (String::from_utf8_lossy(&java.stdout).into_owned(), Some(41));
    assert_eq!(java.status.code(), want.1);
    let mut ran = 0;
    for (target, _) in TARGETS {
        assert_eq!(ryvex(&dir.0, &["run", "Hello.class", "--target", target]), want, "ir run for {target}");
        let exe = format!("hello-{target}");
        let (_, built) = ryvex(&dir.0, &["build", "Hello.class", "--target", target, "--heap", "4m", "-o", &exe]);
        assert_eq!(built, Some(0), "ir build for {target}");
        let host = std::env::consts::ARCH == target;
        let qemu = format!("qemu-{target}");
        if !host && !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
            continue;
        }
        let out = if host {
            Command::new(dir.0.join(&exe)).output()
        } else {
            Command::new(&qemu).arg(dir.0.join(&exe)).output()
        };
        let out = out.unwrap();
        assert_eq!((String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code()), want, "built for {target}");
        ran += 1;
    }
    assert!(ran > 0, "no executable ran");
}
