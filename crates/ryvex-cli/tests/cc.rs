//! `ryvex cc` for the systems other than Linux: what it writes for each
//! target, the options that only they have, and what it refuses. The
//! Windows program also runs, under wine when it is installed; the
//! executables of macOS are linked when `ld64.lld` is.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HELLO: &str = r#"
int printf(const char *, ...);
int main(int argc, char **argv) {
    printf("hello %d %s\n", argc, argc > 1 ? argv[1] : "nobody");
    return 40 + argc;
}
"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `ryvex cc` in a directory.
fn cc(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap()
}

fn done(dir: &TempDir, args: &[&str]) {
    let out = cc(dir, args);
    assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// What `ryvex cc` says when it refuses.
fn refused(dir: &TempDir, args: &[&str]) -> String {
    let out = cc(dir, args);
    assert!(!out.status.success(), "ryvex cc {args:?} is accepted");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Wine, where it is installed: in the path, or where Debian puts it.
fn wine() -> Option<&'static str> {
    let found = ["wine64", "wine", "/usr/lib/wine/wine64"]
        .into_iter()
        .find(|w| Command::new(w).arg("--version").output().is_ok_and(|o| o.status.success()));
    if found.is_none() {
        eprintln!("no wine: the program is not run");
    }
    found
}

#[test]
fn windows_objects_and_programs() {
    let dir = TempDir::new("windows");
    dir.write("hello.c", HELLO);
    // An object: COFF for x86-64, named after the file.
    done(&dir, &["hello.c", "--target", "x86_64-windows", "-c"]);
    let object = dir.read("hello.obj");
    assert_eq!(object[..2], [0x64, 0x86], "the machine of a COFF object");
    // A program: PE32+, named a.exe, or as asked.
    done(&dir, &["hello.c", "--target", "x86_64-windows", "-O2"]);
    done(&dir, &["hello.c", "--target", "x86_64-pc-windows-msvc", "-o", "named.exe"]);
    for name in ["a.exe", "named.exe"] {
        let exe = dir.read(name);
        assert_eq!(&exe[..2], b"MZ", "{name}");
        let pe = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
        assert_eq!(&exe[pe..pe + 6], b"PE\0\0\x64\x86", "{name}");
    }
    if let Some(wine) = wine() {
        // What the program prints goes to a file: the server of wine would
        // hold a pipe open after the program has ended. Wine 9 stops at
        // once when TMPDIR is set.
        let printed = std::fs::File::create(dir.0.join("printed")).unwrap();
        let status = Command::new(wine)
            .args(["a.exe", "you"])
            .current_dir(&dir.0)
            .stdout(printed)
            .stderr(std::process::Stdio::null())
            .env("WINEDEBUG", "-all")
            .env_remove("TMPDIR")
            .status()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&dir.read("printed")).replace('\r', ""), "hello 2 you\n");
        assert_eq!(status.code(), Some(42));
    }

    // A function msvcrt.dll does not have is refused when the program is
    // linked, and taken from the library that has it when it is named.
    dir.write("round.c", "double round(double);\nint main(void) { return (int)round(2.5); }\n");
    let message = refused(&dir, &["round.c", "--target", "x86_64-windows"]);
    assert!(message.contains("undefined symbol round: msvcrt.dll does not have it"), "{message}");
    done(&dir, &["round.c", "--target", "x86_64-windows", "--import", "ucrtbase.dll:round", "-o", "round.exe"]);
    assert_eq!(&dir.read("round.exe")[..2], b"MZ");
    for spec in ["ucrtbase.dll", "ucrtbase.dll:", ":round"] {
        let message = refused(&dir, &["round.c", "--target", "x86_64-windows", "--import", spec]);
        assert!(message.contains("NAME.dll:FUNCTION,... expected"), "{message}");
    }
    let message = refused(&dir, &["round.c", "--target", "x86_64-windows", "-c", "--import", "ucrtbase.dll:round"]);
    assert!(message.contains("--import is for the executables of Windows"), "{message}");
    // An object needs no main; a program does.
    dir.write("part.c", "int part(int a) { return a + 1; }\n");
    done(&dir, &["part.c", "--target", "x86_64-windows", "-c"]);
    assert!(refused(&dir, &["part.c", "--target", "x86_64-windows"]).contains("no main function"));
}

#[test]
fn macos_objects_and_programs() {
    let dir = TempDir::new("macos");
    dir.write("hello.c", HELLO);
    for (target, cpu) in
        [("aarch64-macos", 0x0100_000cu32), ("arm64-apple-macos11", 0x0100_000c), ("x86_64-macos", 0x0100_0007)]
    {
        // An object: Mach-O for the processor, named after the file.
        done(&dir, &["hello.c", "--target", target, "-c"]);
        let object = dir.read("hello.o");
        assert_eq!(object[..4], 0xfeed_facfu32.to_le_bytes(), "{target}");
        assert_eq!(object[4..8], cpu.to_le_bytes(), "{target}");
        assert_eq!(object[12..16], 1u32.to_le_bytes(), "{target}: MH_OBJECT");
        // The symbols of C have their leading underscore, once.
        let names = String::from_utf8_lossy(&object);
        assert!(names.contains("\0_main\0") && names.contains("\0_printf\0") && !names.contains("__main"), "{target}");
        if ryvex_codegen::ld64::linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: no executable for {target}");
            continue;
        }
        done(&dir, &["hello.c", "--target", target, "-O2", "-o", "hello"]);
        let exe = dir.read("hello");
        assert_eq!(exe[..4], 0xfeed_facfu32.to_le_bytes(), "{target}");
        assert_eq!(exe[4..8], cpu.to_le_bytes(), "{target}");
        assert_eq!(exe[12..16], 2u32.to_le_bytes(), "{target}: MH_EXECUTE");
    }
    dir.write("part.c", "int part(int a) { return a + 1; }\n");
    assert!(refused(&dir, &["part.c", "--target", "aarch64-macos"]).contains("no main function"));
}

/// The headers of Linux on this machine are not those of another system:
/// only `-I` and `--sysroot` say where its headers are.
#[test]
fn headers_of_other_systems() {
    let dir = TempDir::new("headers");
    dir.write("uses.c", "#include <unistd.h>\nint main(void) { return 0; }\n");
    dir.write("own.c", "#include <stddef.h>\n#include <stdint.h>\n#include <own.h>\nint main(void) { return OWN; }\n");
    dir.write("sdk/usr/include/own.h", "#define OWN (int)sizeof(long)\n");
    dir.write("elsewhere/own.h", "#define OWN 7\n");
    for target in ["x86_64-windows", "aarch64-macos", "x86_64-macos"] {
        if Path::new("/usr/include/unistd.h").exists() {
            let message = refused(&dir, &["uses.c", "--target", target, "-c"]);
            assert!(message.contains("unistd.h"), "{target}: {message}");
        }
        let message = refused(&dir, &["own.c", "--target", target, "-c"]);
        assert!(message.contains("own.h"), "{target}: {message}");
        done(&dir, &["own.c", "--target", target, "-c", "--sysroot", "sdk"]);
        done(&dir, &["own.c", "--target", target, "-c", "-I", "elsewhere"]);
    }
}

#[test]
fn targets_without_a_c_compiler_are_refused() {
    let dir = TempDir::new("targets");
    dir.write("hello.c", HELLO);
    for target in ["aarch64-windows", "riscv64-macos", "riscv64-windows"] {
        let message = refused(&dir, &["hello.c", "--target", target, "-c"]);
        assert!(message.contains("ryvex cc does not compile for"), "{target}: {message}");
    }
    assert!(refused(&dir, &["hello.c", "--target", "vax-vms"]).contains("unknown target"));
    // Linux is as before: ELF, and the name of the file.
    done(&dir, &["hello.c", "--target", "aarch64", "-c"]);
    assert_eq!(&dir.read("hello.o")[..4], b"\x7fELF");
}
