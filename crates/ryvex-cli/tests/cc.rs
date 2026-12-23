//! `ryvex cc` for the systems other than Linux: what it writes for each
//! target, the options that only they have, the headers of the C library
//! it finds with no directory given, and what it refuses. The Windows
//! programs also run, under wine when it is installed; the executables of
//! macOS are linked when `ld64.lld` is, and never run, as are those of
//! FreeBSD with its base system (`RYVEX_FREEBSD_SYSROOT`). And for Linux on the
//! architectures that have no C library on this machine: a program that
//! needs none runs under qemu, one that needs it is an object or refused.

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
        assert_eq!(run_wine(wine, &dir, "a.exe"), ("hello 2 you\n".to_string(), Some(42)));
    }

    // A function msvcrt.dll does not have is refused when the program is
    // linked, and taken from the library that has it when it is named.
    dir.write("cbrt.c", "double cbrt(double);\nint main(void) { return (int)cbrt(8.5); }\n");
    let message = refused(&dir, &["cbrt.c", "--target", "x86_64-windows"]);
    assert!(message.contains("undefined symbol cbrt: msvcrt.dll does not have it"), "{message}");
    done(&dir, &["cbrt.c", "--target", "x86_64-windows", "--import", "ucrtbase.dll:cbrt", "-o", "cbrt.exe"]);
    assert_eq!(&dir.read("cbrt.exe")[..2], b"MZ");
    for spec in ["ucrtbase.dll", "ucrtbase.dll:", ":cbrt"] {
        let message = refused(&dir, &["cbrt.c", "--target", "x86_64-windows", "--import", spec]);
        assert!(message.contains("NAME.dll:FUNCTION,... expected"), "{message}");
    }
    let message = refused(&dir, &["cbrt.c", "--target", "x86_64-windows", "-c", "--import", "ucrtbase.dll:cbrt"]);
    assert!(message.contains("--import is for the executables of Windows"), "{message}");
    // An object needs no main; a program does.
    dir.write("part.c", "int part(int a) { return a + 1; }\n");
    done(&dir, &["part.c", "--target", "x86_64-windows", "-c"]);
    assert!(refused(&dir, &["part.c", "--target", "x86_64-windows"]).contains("no main function"));
}

/// Windows on ARM64: the same files for the other machine, which nothing
/// here runs.
#[test]
fn windows_on_arm64_objects_and_programs() {
    let dir = TempDir::new("windows-arm64");
    dir.write("hello.c", HELLO);
    done(&dir, &["hello.c", "--target", "aarch64-windows", "-c"]);
    assert_eq!(dir.read("hello.obj")[..2], [0x64, 0xaa], "the machine of a COFF object");
    done(&dir, &["hello.c", "--target", "aarch64-pc-windows-msvc", "-O2"]);
    let exe = dir.read("a.exe");
    let pe = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(&exe[pe..pe + 6], b"PE\0\0\x64\xaa");
    dir.write("cbrt.c", "double cbrt(double);\nint main(void) { return (int)cbrt(8.5); }\n");
    let message = refused(&dir, &["cbrt.c", "--target", "aarch64-windows"]);
    assert!(message.contains("undefined symbol cbrt: msvcrt.dll does not have it"), "{message}");
    done(&dir, &["cbrt.c", "--target", "aarch64-windows", "--import", "ucrtbase.dll:cbrt", "-o", "cbrt.exe"]);
    assert_eq!(&dir.read("cbrt.exe")[..2], b"MZ");
    dir.write("library.c", LIBRARY);
    done(&dir, &["library.c", "--target", "aarch64-windows", "-o", "library.exe"]);
    let library = String::from_utf8_lossy(&dir.read("library.exe")).into_owned();
    for name in ["msvcrt.dll", "printf", "strtol", "_vsnprintf"] {
        assert!(library.contains(&format!("{name}\0")), "no {name}");
    }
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

/// FreeBSD: objects with its header (`ELFOSABI_FREEBSD`) whatever is
/// installed; with its base system (`RYVEX_FREEBSD_SYSROOT`, or
/// `--sysroot`) and `ld.lld`, executables linked with its C library,
/// dynamic ones for `/libexec/ld-elf.so.1` and static ones, never run.
#[test]
fn freebsd_objects_and_programs() {
    let dir = TempDir::new("freebsd");
    dir.write("hello.c", HELLO);
    let root = std::env::var_os("RYVEX_FREEBSD_SYSROOT").map(PathBuf::from);
    let lld = Command::new("ld.lld").arg("--version").output().is_ok_and(|o| o.status.success());
    for (target, machine, dir_name) in [
        ("x86_64-unknown-freebsd15.1", 62u16, "amd64"),
        ("amd64-freebsd", 62, "amd64"),
        ("aarch64-unknown-freebsd15.1", 183, "aarch64"),
    ] {
        done(&dir, &["hello.c", "--target", target, "-c"]);
        let object = dir.read("hello.o");
        assert_eq!(object[..4], *b"\x7fELF", "{target}");
        assert_eq!(object[7], 9, "{target}: ELFOSABI_FREEBSD");
        assert_eq!(object[16..20], [1, 0, machine as u8, (machine >> 8) as u8], "{target}: ET_REL");
        let Some(root) = root.as_ref().filter(|_| lld) else {
            eprintln!("no RYVEX_FREEBSD_SYSROOT or no ld.lld: no executable for {target}");
            continue;
        };
        // The base system of the architecture, named by `--sysroot` too.
        let sysroot = format!("--sysroot={}", root.join(dir_name).display());
        for (args, dynamic) in [(&["-O2"][..], true), (&["-static"][..], false), (&[sysroot.as_str()][..], true)] {
            done(&dir, &[&["hello.c", "--target", target, "-o", "hello"][..], args].concat());
            let exe = dir.read("hello");
            assert_eq!(exe[7], 9, "{target} {args:?}");
            assert_eq!(exe[16], 2, "{target} {args:?}: ET_EXEC");
            let text = String::from_utf8_lossy(&exe);
            assert_eq!(text.contains("/libexec/ld-elf.so.1\0"), dynamic, "{target} {args:?}");
            assert!(text.contains("FreeBSD\0"), "{target} {args:?}: the notes of FreeBSD");
        }
    }
    let why = refused(&dir, &["hello.c", "--target", "powerpc64-unknown-freebsd15.1", "-c"]);
    assert!(why.contains("FreeBSD"), "{why}");
    let why = refused(&dir, &["hello.c", "--target", "x86_64-unknown-freebsd15.1-android", "-c"]);
    assert!(!why.is_empty());
}

/// The headers of Linux on this machine are not those of another system:
/// a header RYVEX does not have for it is only found where `-I` and
/// `--sysroot` say.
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

/// A program that uses the C library as C17 has it: two functions
/// `msvcrt.dll` lacks among them, which the headers of Windows define.
const LIBRARY: &str = r#"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char text[32];
    int n = snprintf(text, sizeof text, "%s-%ld", argc > 1 ? argv[1] : "nobody", lround(2.5));
    printf("%s %d %d %.2f\n", text, n, (int)strlen(text), sqrt(2.0));
    return (int)strtol("7", NULL, 10);
}
"#;

/// Runs a program of Windows with one argument: what it prints and its
/// status. What it prints goes to a file: the server of wine would hold a
/// pipe open after the program has ended. Wine 9 stops at once when TMPDIR
/// is set. A run that wine itself fails (`wine client error`, when the
/// machine is loaded) is run again, up to two times.
fn run_wine(wine: &str, dir: &TempDir, exe: &str) -> (String, Option<i32>) {
    let mut outcome = run_wine_once(wine, dir, exe);
    for _ in 0..2 {
        if !String::from_utf8_lossy(&dir.read("errors")).contains("wine client error") {
            break;
        }
        outcome = run_wine_once(wine, dir, exe);
    }
    outcome
}

fn run_wine_once(wine: &str, dir: &TempDir, exe: &str) -> (String, Option<i32>) {
    let printed = std::fs::File::create(dir.0.join("printed")).unwrap();
    let status = Command::new(wine)
        .args([exe, "you"])
        .current_dir(&dir.0)
        .stdout(printed)
        .stderr(std::fs::File::create(dir.0.join("errors")).unwrap())
        .env("WINEDEBUG", "-all")
        .env_remove("TMPDIR")
        .status()
        .unwrap();
    (String::from_utf8_lossy(&dir.read("printed")).replace('\r', ""), status.code())
}

/// The headers of the C library of Windows and of macOS are part of RYVEX:
/// a program that includes them compiles with no `-I` and no `--sysroot`.
#[test]
fn the_c_library_needs_no_directory_of_headers() {
    let dir = TempDir::new("library");
    dir.write("library.c", LIBRARY);
    for level in ["-O0", "-O2"] {
        done(&dir, &["library.c", "--target", "x86_64-windows", level, "-o", "library.exe"]);
        assert_eq!(&dir.read("library.exe")[..2], b"MZ");
        if let Some(wine) = wine() {
            assert_eq!(run_wine(wine, &dir, "library.exe"), ("you-3 5 5 1.41\n".to_string(), Some(7)), "{level}");
        }
    }
    for target in ["aarch64-macos", "x86_64-macos"] {
        done(&dir, &["library.c", "--target", target, "-c"]);
        let object = dir.read("library.o");
        let names = String::from_utf8_lossy(&object);
        for name in ["_snprintf", "_lround", "_printf", "_strlen", "_strtol"] {
            assert!(names.contains(&format!("\0{name}\0")), "{target}: no {name}");
        }
        if ryvex_codegen::ld64::linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: no executable for {target}");
            continue;
        }
        done(&dir, &["library.c", "--target", target, "-O2", "-o", "library"]);
        assert_eq!(dir.read("library")[12..16], 2u32.to_le_bytes(), "{target}: MH_EXECUTE");
    }
    // Other headers, in a directory given as that of the system, replace
    // them all.
    dir.write("sdk/usr/include/stdio.h", "int puts(const char *);\n");
    dir.write("puts.c", "#include <stdio.h>\nint main(void) { return puts(\"\"); }\n");
    for target in ["x86_64-windows", "aarch64-macos", "x86_64-macos"] {
        done(&dir, &["puts.c", "--target", target, "-c", "--sysroot", "sdk"]);
        let message = refused(&dir, &["library.c", "--target", target, "-c", "--sysroot", "sdk"]);
        assert!(message.contains("math.h"), "{target}: {message}");
    }
}

/// `--print-headers` writes the headers RYVEX has for a target, and needs
/// no C file: those of the compiler for Linux, those of the C library too
/// for the other systems.
#[test]
fn the_headers_are_written_where_asked() {
    let dir = TempDir::new("print");
    let has = |name: &str| dir.0.join(name).exists();
    done(&dir, &["--print-headers", "linux"]);
    assert!(has("linux/stddef.h") && has("linux/stdarg.h") && !has("linux/stdio.h"));
    done(&dir, &["--print-headers", "windows", "--target", "x86_64-windows"]);
    done(&dir, &["--target", "aarch64-macos", "--print-headers", "macos"]);
    for system in ["windows", "macos"] {
        for name in ["stddef.h", "stdio.h", "math.h", "setjmp.h", "wchar.h", "tgmath.h"] {
            assert!(has(&format!("{system}/{name}")), "{system}/{name}");
        }
    }
    assert!(String::from_utf8_lossy(&dir.read("windows/stdio.h")).contains("__iob_func"));
    assert!(String::from_utf8_lossy(&dir.read("macos/stdio.h")).contains("__stdoutp"));
    assert!(refused(&dir, &["--print-headers"]).contains("--print-headers needs a value"));
    // Written where the headers of a system are looked for, they serve as
    // such.
    dir.write("library.c", LIBRARY);
    for target in ["x86_64-windows", "x86_64-macos"] {
        done(&dir, &["--print-headers", "sdk/usr/include", "--target", target]);
        done(&dir, &["library.c", "--target", target, "-c", "--sysroot", "sdk"]);
    }
}

/// A program that needs no C library, and says what the headers say of the
/// target: the byte order of `<endian.h>`, the sign of `char`.
const BARE: &str = r#"
#include <endian.h>
#include <limits.h>

static void put(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    __ryvex_write(1, s, n);
}

int main(void) {
    unsigned one = 1;
    _Static_assert(BYTE_ORDER == __BYTE_ORDER && BIG_ENDIAN != LITTLE_ENDIAN, "byte orders");
    put(BYTE_ORDER == BIG_ENDIAN ? "big" : "little");
    put(CHAR_MIN < 0 ? " signed" : " unsigned");
    put((char)-1 < 0 ? " signed\n" : " unsigned\n");
    return *(unsigned char *)&one == (BYTE_ORDER == LITTLE_ENDIAN) ? 40 + (int)htobe16(1) % 255 : 1;
}
"#;

/// Linux on the architectures whose C library this machine does not have:
/// the headers of the host stand in, with the byte order of the target; a
/// program that uses nothing from the library is a static executable, which
/// runs under qemu; one that uses it is an object with `-c`, and refused
/// with the reason otherwise when the C library of the target is missing.
#[test]
fn linux_on_other_architectures() {
    if !Path::new("/usr/include/endian.h").exists() {
        eprintln!("no headers of a C library: skipped");
        return;
    }
    let dir = TempDir::new("cross");
    dir.write("bare.c", BARE);
    dir.write("hello.c", HELLO);
    // (target, e_machine, big-endian, what the program prints, its status)
    let targets = [
        ("loongarch64", 258, false, "little signed signed\n", 41),
        ("ppc64le", 21, false, "little unsigned unsigned\n", 41),
        ("mips64el", 8, false, "little signed signed\n", 41),
        ("mips64", 8, true, "big signed signed\n", 41),
        ("s390x", 22, true, "big unsigned unsigned\n", 41),
        ("ppc64", 21, true, "big unsigned unsigned\n", 41),
        ("sparc64", 43, true, "big signed signed\n", 41),
    ];
    for (target, machine, big, printed, status) in targets {
        if ryvex_host() == Some(target) {
            continue;
        }
        for level in ["-O0", "-O2"] {
            done(&dir, &["bare.c", "--target", target, level, "-o", "bare"]);
            let exe = dir.read("bare");
            assert_eq!(&exe[..6], [0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }], "{target}");
            let half = [exe[18], exe[19]];
            assert_eq!(if big { u16::from_be_bytes(half) } else { u16::from_le_bytes(half) }, machine, "{target}");
            let qemu = format!("qemu-{target}");
            if Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
                let out = Command::new(&qemu).arg(dir.0.join("bare")).output().unwrap();
                assert_eq!(String::from_utf8_lossy(&out.stdout), printed, "{target} {level}");
                assert_eq!(out.status.code(), Some(status), "{target} {level}");
            } else {
                eprintln!("no {qemu}: the program is not run");
            }
        }
        done(&dir, &["hello.c", "--target", target, "-c"]);
        assert_eq!(&dir.read("hello.o")[..4], b"\x7fELF");
        // Without the C library of the target (a root of its system that
        // has none), the reason; with it, `tests/pic_cross.rs` links.
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["cc", "hello.c", "--target", target])
            .env("RYVEX_CROSS_ROOT", &dir.0)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{target}: linked without a C library");
        let message = String::from_utf8_lossy(&out.stderr);
        assert!(message.contains("hello.c uses the C library (printf)"), "{target}: {message}");
        assert!(message.contains("no C library of the target"), "{target}: {message}");
        assert!(message.contains(&format!("link the object with the C library of {target}")), "{target}: {message}");
    }
}

/// The architecture of this machine, as a target of `ryvex cc` names it.
fn ryvex_host() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "loongarch64" => Some("loongarch64"),
        "powerpc64" if cfg!(target_endian = "little") => Some("ppc64le"),
        "mips64" => Some(if cfg!(target_endian = "little") { "mips64el" } else { "mips64" }),
        "s390x" => Some("s390x"),
        "powerpc64" => Some("ppc64"),
        "sparc64" => Some("sparc64"),
        _ => None,
    }
}

#[test]
fn targets_without_a_c_compiler_are_refused() {
    let dir = TempDir::new("targets");
    dir.write("hello.c", HELLO);
    for target in ["riscv64-macos", "riscv64-windows"] {
        let message = refused(&dir, &["hello.c", "--target", target, "-c"]);
        assert!(message.contains("ryvex cc does not compile for"), "{target}: {message}");
    }
    assert!(refused(&dir, &["hello.c", "--target", "vax-vms"]).contains("unknown target"));
    // Linux is as before: ELF, and the name of the file.
    done(&dir, &["hello.c", "--target", "aarch64", "-c"]);
    assert_eq!(&dir.read("hello.o")[..4], b"\x7fELF");
}

/// With `RYVEX_CROSS_ROOT`, where the libraries of a target are found, its
/// headers are taken there too, before those of this machine, whose
/// structures are not those of the target: Debian's cross packages
/// (`usr/TRIPLE/include`), under either name of i686, and a system unpacked
/// whole (`usr/include/TRIPLE`). Those of another target are not, nor those
/// of a root without the headers of the kernel, which the C library reads,
/// nor those of ELFv1, all that glibc has for big-endian PowerPC64, for a
/// program of ELFv2.
#[test]
fn the_headers_of_a_target_come_from_the_root_of_its_libraries() {
    let dir = TempDir::new("cross-headers");
    dir.write("where.c", "#include <where.h>\nint found[WHERE == EXPECTED ? 1 : -1];\n");
    dir.write("root/usr/riscv64-linux-gnu/include/where.h", "#define WHERE 1\n");
    dir.write("root/usr/i686-linux-gnu/include/where.h", "#define WHERE 2\n");
    dir.write("root/usr/include/s390x-linux-gnu/bits/any.h", "");
    dir.write("root/usr/include/s390x-linux-gnu/where.h", "#define WHERE 3\n");
    dir.write("root/usr/include/where.h", "#define WHERE 4\n");
    dir.write("root/usr/powerpc64-linux-gnu/include/where.h", "#define WHERE 5\n");
    dir.write("root/usr/loongarch64-linux-gnu/include/where.h", "#define WHERE 6\n");
    let whole = ["riscv64-linux-gnu/include", "i686-linux-gnu/include", "powerpc64-linux-gnu/include", "include"];
    for include in whole {
        dir.write(&format!("root/usr/{include}/linux/limits.h"), "");
    }
    let compile = |target: &str, expected: u32| {
        Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["cc", "where.c", "-c", "-o", "where.o", "--target", target, &format!("-DEXPECTED={expected}")])
            .env("RYVEX_CROSS_ROOT", dir.0.join("root"))
            .current_dir(&dir.0)
            .output()
            .unwrap()
    };
    for (target, expected) in [("riscv64", 1), ("i686", 2), ("s390x", 3), ("powerpc64-linux-gnu", 5)] {
        let out = compile(target, expected);
        assert!(out.status.success(), "{target}: {}", String::from_utf8_lossy(&out.stderr));
    }
    for (target, other) in [("mips64el", 4), ("ppc64", 5), ("loongarch64", 6)] {
        let out = compile(target, other);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains("'where.h' file not found"), "{target}: {said}");
    }
}
