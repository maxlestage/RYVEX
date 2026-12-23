//! Big-endian PowerPC64 with the ELFv1 convention of glibc, from the
//! command line: `ryvex ir build --object` for a file of the RYVEX IR
//! (`--target ppc64-elfv1`) and for clang's LLVM IR (whose data layout says
//! ELFv1), and `ryvex cc -c --target powerpc64-linux-gnu`, write objects
//! that the `ld` of the cross binutils links statically with glibc; the
//! programs run under qemu-ppc64. RYVEX does not link them itself. Among
//! them, functions with variable arguments given 40 and 100 of them, from
//! clang's LLVM IR, call and are called by clang's objects.
//!
//! The C library, its headers and `binutils-powerpc64-linux-gnu` are those
//! of Debian's cross packages, under `/usr` or `$RYVEX_CROSS_ROOT/usr`; the
//! tests are skipped, with a message, where something is missing.

use std::path::{Path, PathBuf};
use std::process::Command;

const TRIPLE: &str = "powerpc64-linux-gnu";

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn works(tool: &str, args: &[&str]) -> bool {
    Command::new(tool).args(args).output().is_ok_and(|o| o.status.success())
}

/// What links and runs the programs: clang drives the `ld` of the cross
/// binutils against the C library of the target.
struct Cross {
    clang: &'static str,
    usr: PathBuf,
    /// Where the `ld` unpacked under `RYVEX_CROSS_ROOT` finds its own
    /// libraries (libbfd).
    env: Vec<(String, String)>,
}

impl Cross {
    /// The tools, or `None` after saying what is missing.
    fn find(dir: &TempDir) -> Option<Cross> {
        let root = std::env::var("RYVEX_CROSS_ROOT").ok();
        let usr = Path::new(root.as_deref().unwrap_or("/")).join("usr");
        let missing = if !works("qemu-ppc64", &["--version"]) {
            Some("qemu-ppc64".to_string())
        } else if !usr.join(TRIPLE).join("lib/libc.a").exists() || !usr.join("lib/gcc-cross").join(TRIPLE).is_dir() {
            Some(format!(
                "the C library of {TRIPLE} under {} (libc6-dev-ppc64-cross, or RYVEX_CROSS_ROOT)",
                usr.display()
            ))
        } else if !usr.join("bin").join(format!("{TRIPLE}-ld")).exists() {
            Some(format!("{TRIPLE}-ld (binutils-{TRIPLE})"))
        } else {
            None
        };
        if let Some(what) = missing {
            eprintln!("skipped: no {what}");
            return None;
        }
        let probe = dir.path("probe.c");
        std::fs::write(&probe, "int f(void) { return 1; }\n").unwrap();
        let target = format!("--target={TRIPLE}");
        let object = dir.path("probe.o");
        let object = object.to_str().unwrap();
        let clang = ["clang", "clang-21", "clang-20", "clang-19", "clang-18"]
            .into_iter()
            .find(|c| works(c, &[&target, "-c", probe.to_str().unwrap(), "-o", object]));
        let Some(clang) = clang else {
            eprintln!("skipped: no clang generates code for {TRIPLE}");
            return None;
        };
        let mut env = vec![];
        let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
        if root.is_some() && libs.is_dir() {
            let mut path = libs.display().to_string();
            if let Ok(old) = std::env::var("LD_LIBRARY_PATH") {
                path = format!("{path}:{old}");
            }
            env.push(("LD_LIBRARY_PATH".to_string(), path));
        }
        Some(Cross { clang, usr, env })
    }

    /// Links objects statically with glibc, by GNU ld.
    fn link(&self, objects: &[&Path], exe: &Path) {
        let out = Command::new(self.clang)
            .arg(format!("--target={TRIPLE}"))
            .arg(format!("--gcc-toolchain={}", self.usr.display()))
            .arg(format!("--sysroot={}", self.usr.join(TRIPLE).display()))
            .arg("-static")
            .arg(format!("--ld-path={}", self.usr.join("bin").join(format!("{TRIPLE}-ld")).display()))
            .args(objects)
            .arg("-o")
            .arg(exe)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .output()
            .unwrap();
        assert!(out.status.success(), "the link of {}: {}", exe.display(), String::from_utf8_lossy(&out.stderr));
    }

    /// What a program prints under qemu-ppc64, and its status.
    fn run(&self, exe: &Path) -> (String, Option<i32>) {
        let out = Command::new("qemu-ppc64").arg("-L").arg(self.usr.join(TRIPLE)).arg(exe).output().unwrap();
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
    }

    /// An object of clang for a C file, for the target.
    fn object(&self, c: &Path, out: &Path, flags: &[&str]) {
        let built = Command::new(self.clang)
            .arg(format!("--target={TRIPLE}"))
            .args(flags)
            .args(["-O1", "-w", "-c"])
            .arg(c)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap();
        assert!(built.status.success(), "clang: {}", String::from_utf8_lossy(&built.stderr));
    }

    /// The text of clang's LLVM IR for a C file, for the target.
    fn llvm_ir(&self, c: &Path, out: &Path, flags: &[&str]) {
        let built = Command::new(self.clang)
            .arg(format!("--target={TRIPLE}"))
            .arg(format!("--sysroot={}", self.usr.join(TRIPLE).display()))
            .args(flags)
            .args(["-O1", "-w", "-S", "-emit-llvm"])
            .arg(c)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap();
        assert!(built.status.success(), "clang: {}", String::from_utf8_lossy(&built.stderr));
    }
}

/// `ryvex ARGS` in `dir`: what it wrote on stderr, and whether it succeeded.
fn ryvex(dir: &TempDir, args: &[&str]) -> (String, bool) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap();
    (String::from_utf8_lossy(&out.stderr).into_owned(), out.status.success())
}

/// The flags of the ELF header of an object: 1 for ELFv1, 2 for ELFv2.
fn elf_flags(object: &Path) -> u32 {
    let bytes = std::fs::read(object).unwrap();
    assert_eq!(&bytes[..6], b"\x7fELF\x02\x02", "a big-endian ELF64 object");
    u32::from_be_bytes(bytes[48..52].try_into().unwrap())
}

/// A pointer to a function in data (the address of its descriptor), a call
/// through it, and a call to the C library.
const PROGRAM: &str = r#"
data @msg align 1 = "hi from the IR\x00"
data @table align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @square }

fn @square(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = mul v0, v0
  ret v1
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = call @puts(v0)
  v2:ptr = addr @table
  v3:ptr = load v2
  v4:i64 = iconst 7
  v5:i64 = call_ind v3(v4)
  v6:i32 = trunc v5
  ret v6
}
"#;

#[test]
fn the_ir_is_built_as_objects_of_elfv1_for_gnu_ld() {
    let dir = TempDir::new("elfv1-ir");
    let Some(cross) = Cross::find(&dir) else { return };
    std::fs::write(dir.path("prog.ry-ir"), PROGRAM).unwrap();
    for level in ["-O0", "-O2"] {
        let object = format!("prog{level}.o");
        let (said, ok) =
            ryvex(&dir, &["ir", "build", "prog.ry-ir", "--target", "ppc64-elfv1", level, "--object", "-o", &object]);
        assert!(ok && said.contains("(ppc64-elfv1-linux)"), "{said}");
        assert_eq!(elf_flags(&dir.path(&object)), 1);
        let exe = dir.path(&format!("prog{level}"));
        cross.link(&[&dir.path(&object)], &exe);
        assert_eq!(cross.run(&exe), ("hi from the IR\n".to_string(), Some(49)), "{level}");
    }
    // RYVEX links ELFv2 executables only.
    let (said, ok) = ryvex(&dir, &["ir", "build", "prog.ry-ir", "--target", "ppc64-elfv1", "-o", "prog"]);
    assert!(!ok && said.contains("does not link them") && said.contains("GNU ld"), "{said}");
    let (said, ok) = ryvex(&dir, &["ir", "build", "prog.ry-ir", "--target", "ppc64", "--object", "-o", "v2.o"]);
    assert!(ok && said.contains("(ppc64-linux)"), "{said}");
    assert_eq!(elf_flags(&dir.path("v2.o")), 2);
}

/// Structures by value and in results (in memory in ELFv1, even of two
/// floats), a `float` alone in a structure, pointers to functions given to
/// the C library and taken back from it, `div_t` from the C library.
const C_PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct pt { float x, y; };
struct one { float v; };
struct big { long a, b, c; };
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
struct pt mid(struct pt a, struct pt b, struct one k) {
    struct pt r = { (a.x + b.x) * k.v, (a.y + b.y) * k.v };
    return r;
}
struct big make(long a) { struct big r = { a, a * 2, a * 3 }; return r; }
int (*pick(int k))(const void *, const void *) { return k ? cmp : 0; }
int main(void) {
    int v[] = { 5, 3, 9, 1, 7 };
    qsort(v, 5, sizeof v[0], pick(1));
    for (int i = 0; i < 5; i++) printf("%d ", v[i]);
    struct pt m = mid((struct pt){1, 2}, (struct pt){3, 6}, (struct one){0.5f});
    struct big b = make(7);
    div_t d = div(17, 5);
    char buf[64];
    snprintf(buf, sizeof buf, "%.1f %.1f %ld %ld %ld %d %d", m.x, m.y, b.a, b.b, b.c, d.quot, d.rem);
    puts(buf);
    /* A variable of the C library, which the linker copies in the program. */
    fputs("out\n", stdout);
    printf("%g\n", strtod("2.5", 0));
#ifdef WITH_LONG_DOUBLE
    printf("%Lg\n", (long double)1.25);
#endif
    return (int)strlen(buf);
}
"#;

const C_OUTPUT: &str = "1 3 5 7 9 2.0 4.0 7 14 21 3 2\nout\n2.5\n";

#[test]
fn c_and_llvm_ir_are_built_as_objects_of_elfv1_for_gnu_ld() {
    let dir = TempDir::new("elfv1-c");
    let Some(cross) = Cross::find(&dir) else { return };
    let c = dir.path("prog.c");
    std::fs::write(&c, C_PROGRAM).unwrap();
    // The headers of the C library of the target: those of the sysroot.
    std::fs::create_dir_all(dir.path("sysroot/usr")).unwrap();
    std::os::unix::fs::symlink(cross.usr.join(TRIPLE).join("include"), dir.path("sysroot/usr/include")).unwrap();
    // ryvex cc: the triple of glibc is ELFv1, as for clang. Its `long
    // double` is the 64-bit `double`, which the C library takes when the
    // compiler says so.
    for level in ["-O0", "-O2"] {
        let object = format!("cc{level}.o");
        let args = ["cc", "prog.c", "-c", level, "--target", TRIPLE, "--sysroot", "sysroot", "-DWITH_LONG_DOUBLE"];
        let (said, ok) = ryvex(&dir, &[&args[..], &["-o", &object]].concat());
        assert!(ok, "{said}");
        assert_eq!(elf_flags(&dir.path(&object)), 1);
        let exe = dir.path(&format!("cc{level}"));
        cross.link(&[&dir.path(&object)], &exe);
        assert_eq!(cross.run(&exe), (format!("{C_OUTPUT}1.25\n"), Some(19)), "ryvex cc {level}");
    }
    // Linked by ryvex cc itself: GNU ld, with the C library of the root.
    let (said, ok) =
        ryvex(&dir, &["cc", "prog.c", "--target", TRIPLE, "--sysroot", "sysroot", "-static", "-o", "linked"]);
    assert!(ok, "{said}");
    assert_eq!(cross.run(&dir.path("linked")), (C_OUTPUT.to_string(), Some(19)), "ryvex cc -static");
    // clang's IR: its data layout says ELFv1 (`Fi64`), and the object is
    // for that convention without --target.
    cross.llvm_ir(&c, &dir.path("prog.ll"), &[]);
    let (said, ok) = ryvex(&dir, &["ir", "build", "prog.ll", "--object", "-o", "ll.o"]);
    assert!(ok && said.contains("(ppc64-elfv1-linux)"), "{said}");
    assert_eq!(elf_flags(&dir.path("ll.o")), 1);
    cross.link(&[&dir.path("ll.o")], &dir.path("ll"));
    assert_eq!(cross.run(&dir.path("ll")), (C_OUTPUT.to_string(), Some(19)), "the LLVM IR of clang");
    let (said, ok) = ryvex(&dir, &["ir", "build", "prog.ll", "-o", "ll-exe"]);
    assert!(ok && said.contains("(ppc64-elfv1-linux, linked by a cross linker)"), "{said}");
    assert_eq!(cross.run(&dir.path("ll-exe")), (C_OUTPUT.to_string(), Some(19)), "linked by RYVEX's cross linker");
    // ELFv2: the IR for musl has another data layout (`Fn32`); that of
    // -mabi=elfv2 for the triple of glibc has the same as ELFv1, and is
    // built for ELFv2 with --target ppc64.
    let bare = dir.path("bare.c");
    std::fs::write(&bare, "struct pt { float x, y; };\nfloat sum(struct pt p) { return p.x + p.y; }\n").unwrap();
    let musl = format!("--target={}", TRIPLE.replace("gnu", "musl"));
    cross.llvm_ir(&bare, &dir.path("musl.ll"), &[&musl]);
    cross.llvm_ir(&bare, &dir.path("v2.ll"), &["-mabi=elfv2"]);
    for (ll, target) in [("musl.ll", None), ("v2.ll", Some("ppc64"))] {
        let mut args = vec!["ir", "build", ll, "--object", "-o", "v2.o"];
        args.extend(target.map(|t| ["--target", t]).iter().flatten());
        let (said, ok) = ryvex(&dir, &args);
        assert!(ok && said.contains("(ppc64-linux)"), "{ll}: {said}");
        assert_eq!(elf_flags(&dir.path("v2.o")), 2, "{ll}");
    }
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types (`long`, `int`, `double`, structures of 8 and 16 bytes, `long
/// double` as a `double`), most on the stack, after named parameters some
/// of which are on the stack too: the two sides of `abi/many_variable.c`
/// of ryvex-c, which call each other, their own side and through pointers.
/// One side is clang's LLVM IR for ELFv1 built by `ryvex ir build
/// --object`, the other clang's object, in both orders, then both by
/// RYVEX: the program prints what it prints with both sides by clang.
#[test]
fn many_variable_arguments_of_llvm_ir_for_elfv1() {
    let dir = TempDir::new("elfv1-many");
    let Some(cross) = Cross::find(&dir) else { return };
    let abi = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/abi");
    cross.object(&abi.join("bare_support.c"), &dir.path("support.o"), &[]);
    let sides: [&[&str]; 2] = [&["-DSIDE_A", "-DWIDE=double"], &["-DWIDE=double"]];
    let mut by_clang = vec![];
    let mut by_ryvex = vec![];
    for (i, defines) in sides.iter().enumerate() {
        let object = dir.path(&format!("{i}.clang.o"));
        cross.object(&abi.join("many_variable.c"), &object, defines);
        by_clang.push(object);
        let ll = format!("{i}.ll");
        cross.llvm_ir(&abi.join("many_variable.c"), &dir.path(&ll), defines);
        let built = format!("{i}.ryvex.o");
        let (said, ok) = ryvex(&dir, &["ir", "build", &ll, "--object", "-o", &built]);
        assert!(ok && said.contains("(ppc64-elfv1-linux)"), "{said}");
        by_ryvex.push(dir.path(&built));
    }
    let support = dir.path("support.o");
    let run = |a: &Path, b: &Path, name: &str| {
        let exe = dir.path(name);
        cross.link(&[&support, a, b], &exe);
        cross.run(&exe)
    };
    let want = run(&by_clang[0], &by_clang[1], "cc");
    let lines = want.0.lines().count();
    assert!(lines >= 52, "{lines} lines: {want:?}");
    assert_eq!(want.1, Some((lines % 100 + 1) as i32));
    for (a, b) in [(true, false), (false, true), (true, true)] {
        let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
        let name = format!("{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
        assert_eq!(run(pick(a, 0), pick(b, 1), &name), want, "{name}: side A by RYVEX: {a}, side B by RYVEX: {b}");
    }
}
