//! `ryvex cc` as the C compiler of a build: the command line of GCC and
//! clang (`make CC="ryvex cc"`, or a link named `cc` to the executable).
//! The project of `tests/cc_project` (a Makefile, several directories, a
//! static library made with `ar`, the rules of the headers written by the
//! compiler) is built by RYVEX and by the system's C compiler, and the
//! programs agree; then the options one by one: what they do, and what is
//! refused with its name. `-g` is read by gdb or lldb when one is
//! installed; the checks of autoconf are asked one by one, and the projects
//! of `tests/autoconf_project` and `tests/cmake_project` are configured,
//! built and tested when autoconf and automake, or CMake, are installed.
//!
//! With `RYVEX_TOOLCHAIN_SRC` naming a directory that holds the sources of
//! real projects (zlib, `zlib-*`; Lua 5.4, `lua-5.4*`, with its tests
//! `lua-5.4*-tests` beside; GNU sed, `sed-*`; SQLite, `sqlite-autoconf-*`),
//! they are built the same two ways and their own tests run; without it
//! that test says so and passes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-ccdriver-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether this machine links what RYVEX compiles: Linux, an architecture
/// RYVEX has, a system C compiler, `make` and `ar`.
fn can_build() -> bool {
    let found = |prog: &str| Command::new(prog).arg("--version").output().is_ok_and(|o| o.status.success());
    let ok = cfg!(target_os = "linux")
        && matches!(std::env::consts::ARCH, "x86_64" | "aarch64" | "riscv64")
        && found("cc")
        && found("make")
        && found("ar");
    if !ok {
        eprintln!("skipped: no system C compiler, make or ar to link and build with");
    }
    ok
}

fn cc(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(RYVEX).arg("cc").args(args).current_dir(&dir.0).output().unwrap()
}

fn done(dir: &TempDir, args: &[&str]) -> String {
    let out = cc(dir, args);
    assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn refused(dir: &TempDir, args: &[&str]) -> String {
    let out = cc(dir, args);
    assert!(!out.status.success(), "ryvex cc {args:?} is accepted");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Runs a program of the directory: its exit code and what it wrote.
fn run(dir: &TempDir, exe: &str) -> (i32, String) {
    let out = Command::new(dir.path(exe)).current_dir(&dir.0).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Copies a directory, all of it, each file with its time of modification:
/// the generated files of autotools stay newer than their sources, and
/// `make` does not ask for `aclocal` and `automake` again.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_dir(&entry.path(), &target);
        } else if kind.is_symlink() {
            let link = std::fs::read_link(entry.path()).unwrap();
            std::os::unix::fs::symlink(link, &target).unwrap();
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
            let modified = entry.metadata().unwrap().modified().unwrap();
            std::fs::File::open(&target).unwrap().set_modified(modified).unwrap();
        }
    }
}

/// Runs `make` in a directory: whether it succeeded, and what it wrote.
fn make(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let out = Command::new("make")
        .args(args)
        .envs(env.iter().copied())
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS")
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cc_project")
}

/// The project built by `make CC="ryvex cc"` and by `make CC=cc`: the same
/// output; the rules of `-MMD -MP` rebuild what an edit of a header
/// concerns, and nothing else.
#[test]
fn a_makefile_project_builds_as_with_the_system_compiler() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("project");
    let (ours, theirs) = (dir.path("ryvex"), dir.path("system"));
    copy_dir(&project(), &ours);
    copy_dir(&project(), &theirs);
    let cc = format!("{RYVEX} cc");
    let (ok, log) = make(&ours, &["-j2", &format!("CC={cc}")], &[]);
    assert!(ok, "{log}");
    let (ok, log) = make(&theirs, &["-j2", "CC=cc"], &[]);
    assert!(ok, "{log}");
    let output = |d: &Path| {
        let out = Command::new(d.join("demo")).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let want = output(&theirs);
    assert_eq!(output(&ours), want);
    assert!(want.starts_with("hello from demo 3 (C 199901)\n"), "{want}");
    // The rules of make: the headers of the project, not those of the
    // system (-MMD), and an empty rule for each (-MP).
    let rule = std::fs::read_to_string(ours.join("main.d")).unwrap();
    assert!(rule.starts_with("main.o: main.c config.h include/shapes.h"), "{rule}");
    assert!(rule.contains("include/table.h") && rule.contains("\ninclude/text.h:\n"), "{rule}");
    assert!(!rule.contains("/usr/"), "{rule}");
    let rule = std::fs::read_to_string(ours.join("lib/shape.d")).unwrap();
    assert!(rule.contains("lib/private.h"), "{rule}");
    // Up to date; an edit of table.h rebuilds the objects that read it.
    let (ok, log) = make(&ours, &["-q", &format!("CC={cc}"), "demo"], &[]);
    assert!(ok, "{log}");
    let header = ours.join("include/table.h");
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
    std::fs::File::options().append(true).open(&header).unwrap().set_modified(later).unwrap();
    let (ok, log) = make(&ours, &[&format!("CC={cc}")], &[]);
    assert!(ok, "{log}");
    assert!(log.contains("-o lib/table.o") && log.contains("-o main.o"), "{log}");
    assert!(!log.contains("-o lib/shape.o") && !log.contains("-o lib/text.o"), "{log}");
    assert_eq!(output(&ours), want);

    // A link named cc to RYVEX is `ryvex cc`, the first `cc` of the path
    // too: the program is still linked by the system's compiler, not by
    // RYVEX again.
    let bin = dir.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(RYVEX, bin.join("cc")).unwrap();
    let version = Command::new(bin.join("cc")).arg("--version").output().unwrap();
    let version = String::from_utf8_lossy(&version.stdout).into_owned();
    assert!(version.lines().next().unwrap().contains("RYVEX"), "{version}");
    let (ok, log) = make(&ours, &["clean"], &[]);
    assert!(ok, "{log}");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let (ok, log) = make(&ours, &["-j2", "CC=cc"], &[("PATH", &path)]);
    assert!(ok, "{log}");
    assert_eq!(output(&ours), want);
    let rule = std::fs::read_to_string(ours.join("main.d")).unwrap();
    assert!(rule.contains("include/table.h"), "{rule}");
}

/// `-E`, `-P`, `-D`, `-U`, `-include`, `-iquote`, `-isystem`, `-idirafter`,
/// `-std=`, `-ffreestanding`, `-Wp,`: what the preprocessor gets.
#[test]
fn the_options_of_the_preprocessor() {
    let dir = TempDir::new("pp");
    dir.write("quoted/q.h", "#define FROM_QUOTE 1\n");
    dir.write("sys/s.h", "#define FROM_ISYSTEM 2\n");
    dir.write("after/a.h", "#define FROM_AFTER 3\n");
    dir.write("pre.h", "#define FROM_INCLUDE 4\n");
    dir.write(
        "m.c",
        "#include \"q.h\"\n#include <s.h>\n#include <a.h>\n\
         int v[] = { FROM_QUOTE, FROM_ISYSTEM, FROM_AFTER, FROM_INCLUDE, ONE, TWO };\n\
         long version = __STDC_VERSION__;\n#ifdef __STRICT_ANSI__\nint strict;\n#endif\n\
         int hosted = __STDC_HOSTED__;\n#ifdef GONE\nint gone;\n#endif\n",
    );
    let flags = [
        "-E",
        "-P",
        "-iquote",
        "quoted",
        "-isystem",
        "sys",
        "-idirafter",
        "after",
        "-include",
        "pre.h",
        "-DONE=1",
        "-Wp,-DTWO=2",
        "-DGONE",
        "-UGONE",
        "-std=c11",
        "-ffreestanding",
        "m.c",
    ];
    let text = done(&dir, &flags);
    assert!(text.contains("int v[] = { 1, 2, 3, 4, 1, 2 };"), "{text}");
    assert!(text.contains("long version = 201112L;") && text.contains("int strict;"), "{text}");
    assert!(text.contains("int hosted = 0;") && !text.contains("gone"), "{text}");
    assert!(!text.contains("# "), "-P writes no line markers: {text}");
    // gnu99: no __STRICT_ANSI__; line markers name the files; -o.
    done(&dir, &["-E", "-std=gnu99", "-iquote", "quoted", "-Isys", "-Iafter", "-include", "pre.h", "m.c", "-o", "m.i"]);
    let text = dir.read("m.i");
    assert!(text.contains("long version = 199901L;") && !text.contains("strict"), "{text}");
    assert!(text.contains("# 4 \"m.c\""), "{text}");
    // Without -iquote, <q.h> is not found where only "q.h" may be.
    dir.write("angle.c", "#include <q.h>\n");
    let e = refused(&dir, &["-E", "-iquote", "quoted", "angle.c"]);
    assert!(e.contains("'q.h' file not found"), "{e}");
    // The output of -E compiles again.
    if can_build() {
        dir.write(
            "hello.c",
            "#include <stdio.h>\n#define SAY(x) puts(#x)\nint main(void) { SAY(hi there); return 3; }\n",
        );
        done(&dir, &["-E", "hello.c", "-o", "hello.i"]);
        done(&dir, &["hello.i", "-o", "hello"]);
        assert_eq!(run(&dir, "hello"), (3, "hi there\n".to_string()));
    }
}

/// `-M`, `-MM`, `-MD`, `-MMD`, `-MF`, `-MT`, `-MQ`, `-MP`.
#[test]
fn rules_of_make() {
    let dir = TempDir::new("deps");
    dir.write("inc/x.h", "#include <stddef.h>\n#include <stdio.h>\nint x(void);\n");
    dir.write("a.c", "#include \"inc/x.h\"\nint main(void) { return x(); }\n");
    let rule = done(&dir, &["-MM", "a.c"]);
    assert_eq!(rule, "a.o: a.c inc/x.h\n");
    let rule = done(&dir, &["-M", "a.c"]);
    assert!(rule.starts_with("a.o: a.c inc/x.h") && rule.contains("stdio.h"), "{rule}");
    assert!(!rule.contains("stddef.h"), "the headers of RYVEX are no files: {rule}");
    let rule = done(&dir, &["-MM", "-MT", "out/a.o", "-MQ", "$(X) y", "-MP", "a.c"]);
    assert_eq!(rule, "out/a.o $$(X)\\ y: a.c inc/x.h\n\ninc/x.h:\n");
    done(&dir, &["-MM", "-MF", "a.dep", "a.c"]);
    assert_eq!(dir.read("a.dep"), "a.o: a.c inc/x.h\n");
    // With -c: the object, and the rule beside it (-MD), or where -MF says.
    done(&dir, &["-c", "-MMD", "a.c", "-o", "objs-a.o"]);
    assert_eq!(dir.read("objs-a.d"), "objs-a.o: a.c inc/x.h\n");
    done(&dir, &["-c", "-MD", "-MF", "full.d", "a.c"]);
    assert!(dir.read("full.d").starts_with("a.o: a.c inc/x.h") && dir.read("full.d").contains("stdio.h"));
    done(&dir, &["-c", "-Wp,-MMD,wp.d", "a.c"]);
    assert_eq!(dir.read("wp.d"), "a.o: a.c inc/x.h\n");
    assert!(refused(&dir, &["-M", "-MG", "a.c"]).contains("-MG"));
}

/// Objects, archives, `-l`, `-L`, `-Wl,`, `-pthread`, the standard input,
/// `@file`, several files at once.
#[test]
fn linking_objects_archives_and_libraries() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("link");
    dir.write("one.c", "int one(void) { return 1; }\n");
    dir.write("two.c", "int two(void) { return 2; }\n");
    dir.write(
        "main.c",
        "#include <math.h>\n#include <pthread.h>\n#include <stdio.h>\nint one(void); int two(void);\n\
         static void *work(void *p) { *(int *)p = one() + two(); return 0; }\n\
         int main(void) { pthread_t t; int r = 0; pthread_create(&t, 0, work, &r); pthread_join(t, 0);\n\
         printf(\"%d %.3f\\n\", r, sqrt(2.0)); return r; }\n",
    );
    done(&dir, &["-c", "one.c", "two.c"]);
    let ar = Command::new("ar").args(["rcs", "libnum.a", "two.o"]).current_dir(&dir.0).status().unwrap();
    assert!(ar.success());
    done(&dir, &["-O2", "main.c", "one.o", "-L.", "-lnum", "-lm", "-pthread", "-Wl,--as-needed", "-o", "prog"]);
    assert_eq!(run(&dir, "prog"), (3, "3 1.414\n".to_string()));
    // Several C files and an archive at once.
    done(&dir, &["main.c", "one.c", "libnum.a", "-lm", "-pthread", "-o", "prog2"]);
    assert_eq!(run(&dir, "prog2").0, 3);
    // The standard input, with -x c, and a response file.
    let mut child = Command::new(RYVEX)
        .args(["cc", "-x", "c", "-", "-o", "fromstdin"])
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"int main(void) { return 42; }\n").unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(run(&dir, "fromstdin").0, 42);
    dir.write("args.rsp", "-O1 'main.c' one.o\n\"libnum.a\" -lm -pthread -o prog3\n");
    done(&dir, &["@args.rsp"]);
    assert_eq!(run(&dir, "prog3").0, 3);
    // -c with several files and one -o is refused, as GCC does.
    assert!(refused(&dir, &["-c", "one.c", "two.c", "-o", "x.o"]).contains("-o names one object"));
}

/// What configure scripts ask, and what is refused with its name.
#[test]
fn queries_and_refusals() {
    let dir = TempDir::new("queries");
    let version = done(&dir, &["--version"]);
    let first = version.lines().next().unwrap();
    assert!(first.contains("RYVEX") && first.contains("GCC and Clang"), "{version}");
    let machine = done(&dir, &["-dumpmachine"]);
    assert!(machine.trim().contains("-linux-gnu") || !cfg!(target_os = "linux"), "{machine}");
    assert_eq!(done(&dir, &["--target=aarch64-linux-gnu", "-dumpmachine"]), "aarch64-linux-gnu\n");
    assert_eq!(done(&dir, &["-target", "x86_64-apple-darwin", "-dumpmachine"]), "x86_64-apple-darwin\n");
    assert_eq!(done(&dir, &["-dumpversion"]).trim(), env!("CARGO_PKG_VERSION"));
    assert!(cc(&dir, &["-v"]).status.success());
    // The linker says which one it is, as GHC asks, and nothing is built.
    if cfg!(target_os = "linux") && can_build() {
        assert!(done(&dir, &["-Wl,--version"]).contains("ld"));
        assert!(!dir.path("a.out").exists());
    }
    dir.write("a.c", "int main(void) { return 0; }\n");
    for (args, named) in [
        (&["-static-pie", "a.c"][..], "-static-pie"),
        (&["--target=x86_64-apple-darwin", "-shared", "a.c"], "-shared"),
        (&["-fvisibility=secret", "a.c"], "-fvisibility=secret"),
        (&["-fsanitize=address", "a.c"], "-fsanitize=address"),
        (&["-mavx512f", "a.c"], "-mavx512f"),
        (&["-std=c2y", "a.c"], "-std=c2y"),
        (&["-S", "a.c", "a.c", "-o", "both.s"], "-S"),
        (&["-frobnicate", "a.c"], "-frobnicate"),
        (&["--target=x86_64-pc-cygwin", "a.c"], "Cygwin"),
        (&["--mingw", "/nowhere", "a.c"], "--mingw: the root of MinGW-w64 is for the targets of Windows"),
        (&["-x", "c++", "a.c"], "-x c++"),
        (&["start.s"], "start.s"),
        (&["a.c", "-Wa,-adhln"], "-Wa,-adhln"),
    ] {
        let e = refused(&dir, args);
        assert!(e.contains(named), "{args:?}: {e}");
    }
    // Accepted, with no effect on what RYVEX does.
    done(
        &dir,
        &[
            "-c",
            "a.c",
            "-o",
            "a.o",
            "-O3",
            "-Os",
            "-Og",
            "-g3",
            "-ggdb",
            "-Wall",
            "-Werror",
            "-Wno-unused",
            "-w",
            "-pedantic",
            "-fno-common",
            "-ffunction-sections",
            "-fdata-sections",
            "-fstack-protector-strong",
            "-fno-strict-aliasing",
            "-fwrapv",
            "-march=native",
            "-mtune=generic",
            "-pipe",
            "-Wa,--noexecstack",
            "-fdiagnostics-color=always",
            "-Wl,-z,relro",
        ],
    );
    assert!(dir.path("a.o").exists());
    // -fsyntax-only writes nothing.
    done(&dir, &["-fsyntax-only", "a.c"]);
    assert!(!dir.path("a.out").exists());
}

/// `-std=c23` and its other names: C23 and its `__STDC_VERSION__`;
/// `gnu17` by default, as with clang, where its words are names. `-S`: the
/// assembly of the object for the targets of ELF (`cc_assembly.rs` assembles
/// it), the module of the IR, which `ryvex ir` reads, for the others.
#[test]
fn c23_and_listings() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("c23");
    dir.write(
        "c23.c",
        "#include <stdio.h>\n\
         constexpr int N = 3;\n\
         enum e : unsigned char { A = 255 };\n\
         int main(void) {\n\
             bool b = true;\n\
             int *p = nullptr;\n\
             auto x = N * 2;\n\
             [[maybe_unused]] int a[N] = {};\n\
             printf(\"%ld %d %d %d %zu\\n\", __STDC_VERSION__, b, p == nullptr, x, sizeof(enum e));\n\
             return 0;\n\
         }\n",
    );
    for std in ["-std=c23", "-std=gnu23", "-std=c2x", "-std=gnu2x", "-std=iso9899:2024"] {
        done(&dir, &[std, "c23.c", "-o", "c23"]);
        assert_eq!(run(&dir, "c23"), (0, "202311 1 1 6 1\n".into()), "{std}");
    }
    assert!(refused(&dir, &["c23.c", "-o", "c23"]).contains("constexpr"));
    dir.write("old.c", "typedef int bool;\nint f(a) int a; { return a; }\nint main() { bool t = 0; return f(t); }\n");
    done(&dir, &["old.c", "-o", "old"]);
    assert_eq!(run(&dir, "old").0, 0);
    assert!(refused(&dir, &["-std=c23", "old.c", "-o", "old"]).contains("bool"));
    let macros = done(&dir, &["-std=c23", "-dM", "-E", "-x", "c", "/dev/null"]);
    assert!(macros.contains("#define __STDC_VERSION__ 202311L") && macros.contains("__STRICT_ANSI__"));
    let macros = done(&dir, &["-std=gnu23", "-dM", "-E", "-x", "c", "/dev/null"]);
    assert!(macros.contains("#define __STDC_VERSION__ 202311L") && !macros.contains("__STRICT_ANSI__"));
    let macros = done(&dir, &["-dM", "-E", "-x", "c", "/dev/null"]);
    assert!(macros.contains("#define __STDC_VERSION__ 201710L"));

    // -S: FILE.s, -o, the standard output, every target: assembly for
    // those of ELF, the IR for the others.
    dir.write("sq.c", "int sq(int x) { return x * x; }\nint main(void) { return sq(3) - 9; }\n");
    done(&dir, &["-S", "-O2", "sq.c"]);
    let listing = dir.read("sq.s");
    assert!(listing.starts_with("/*\n * sq.c, for ") && listing.contains("\t.globl\tsq\n"), "{listing}");
    for target in ["aarch64-linux-gnu", "riscv32-linux-gnu", "s390x-linux-gnu", "mips64el-linux-gnuabi64"] {
        let text = done(&dir, &[&format!("--target={target}"), "-S", "-g", "sq.c", "-o", "-"]);
        let assembly = !target.starts_with("mips");
        assert_eq!(text.contains("\t.section\t.debug_info,"), assembly, "{target}: {text}");
        assert_eq!(text.contains("export fn @sq"), !assembly, "{target}: {text}");
    }
    for target in ["x86_64-windows-msvc", "aarch64-apple-darwin"] {
        done(&dir, &[&format!("--target={target}"), "-S", "-O1", "sq.c", "-o", "sq.ry-ir"]);
        assert!(dir.read("sq.ry-ir").starts_with("; sq.c, for "), "{target}");
        let out = Command::new(RYVEX).args(["ir", "check"]).arg(dir.path("sq.ry-ir")).output().unwrap();
        assert!(out.status.success(), "{target}: {}", String::from_utf8_lossy(&out.stderr));
    }
    done(&dir, &["-S", "-std=c23", "c23.c", "sq.c"]);
    assert!(dir.path("c23.s").exists() && dir.path("sq.s").exists());
}

const SHARED_LIB: &str = r#"#include <stdio.h>
#include <string.h>
int counter = 1;
/* Run when the library is loaded. */
__attribute__((constructor)) static void setup(void) { counter = 5; }
static int hidden_static = 7;
__attribute__((visibility("hidden"))) int helper(int x) { return x * 2; }
static int (*fp)(int) = helper;
const char *const names[] = {"zero", "one", "two"};
int lib_add(int a, int b) { counter++; return a + b + hidden_static + fp(1); }
const char *lib_name(int i) { return names[i]; }
int lib_strlen(const char *s) { return (int)strlen(s); }
int *lib_counter(void) { return &counter; }
int (*lib_fn(void))(int, int) { return lib_add; }
void lib_print(const char *s) { printf("lib: %s %d\n", s, counter); fflush(stdout); }
"#;

const SHARED_MAIN: &str = r#"#include <stdio.h>
int lib_add(int, int);
const char *lib_name(int);
int lib_strlen(const char *);
int *lib_counter(void);
int (*lib_fn(void))(int, int);
void lib_print(const char *);
extern int counter;
int main(void) {
    int sum = lib_add(1, 2);
    printf("%d %s %d %d\n", sum, lib_name(2), lib_strlen("hello"), *lib_counter());
    int same = lib_fn() == lib_add;
    int more = lib_fn()(3, 4);
    printf("%d %d %d\n", counter, same, more);
    lib_print("x");
    return 0;
}
"#;

const SHARED_DLOPEN: &str = r#"#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { printf("dlopen: %s\n", dlerror()); return 1; }
    int (*add)(int, int) = (int (*)(int, int))dlsym(h, "lib_add");
    const char *(*name)(int) = (const char *(*)(int))dlsym(h, "lib_name");
    int *counter = (int *)dlsym(h, "counter");
    void *helper = dlsym(h, "helper");
    int sum = add(2, 3);
    printf("%d %s %d %s\n", sum, name(1), *counter, helper ? "visible" : "hidden");
    return dlclose(h);
}
"#;

/// What `readelf` says of a file.
fn readelf(dir: &TempDir, args: &[&str]) -> String {
    let out = Command::new("readelf").args(args).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "readelf {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Runs a program of the directory with its libraries beside it.
fn run_with_libs(dir: &TempDir, exe: &str, args: &[&str]) -> (i32, String) {
    let out =
        Command::new(dir.path(exe)).args(args).env("LD_LIBRARY_PATH", &dir.0).current_dir(&dir.0).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Shared libraries and executables of position (-fPIC, -shared, -pie,
/// visibility): a library of RYVEX used by a program of the system's
/// compiler and the other way round, opened by dlopen, without relocations
/// of the text, and a program of position that ASLR moves.
#[test]
fn shared_libraries_and_executables_of_position() {
    if !can_build() || !installed("readelf") {
        eprintln!("skipped: needs the system's C compiler and readelf");
        return;
    }
    if std::env::consts::ARCH != "x86_64" {
        eprintln!("skipped: checked on x86-64");
        return;
    }
    let dir = TempDir::new("shared");
    dir.write("lib.c", SHARED_LIB);
    dir.write("main.c", SHARED_MAIN);
    dir.write("dl.c", SHARED_DLOPEN);
    let want = "12 two 5 6\n7 1 16\nlib: x 7\n";
    // The relocations the linkers expect of position-independent code.
    done(&dir, &["-fPIC", "-O2", "-c", "lib.c", "-o", "lib.o"]);
    let relocs = readelf(&dir, &["-rW", "lib.o"]);
    for (kind, symbol) in
        [("R_X86_64_REX_GOTPCRELX", "counter"), ("R_X86_64_PLT32", "printf"), ("R_X86_64_REX_GOTPCRELX", "stdout")]
    {
        assert!(relocs.lines().any(|l| l.contains(kind) && l.contains(symbol)), "{kind} {symbol}:\n{relocs}");
    }
    assert!(!relocs.contains("R_X86_64_32"), "{relocs}");
    let symbols = readelf(&dir, &["-sW", "lib.o"]);
    assert!(symbols.lines().any(|l| l.contains("HIDDEN") && l.ends_with(" helper")), "{symbols}");
    // A library of RYVEX, a program of cc.
    done(&dir, &["-shared", "lib.o", "-o", "libryvex.so"]);
    let dynamic = readelf(&dir, &["-dW", "libryvex.so"]);
    assert!(!dynamic.contains("TEXTREL"), "{dynamic}");
    let exported = readelf(&dir, &["--dyn-syms", "-W", "libryvex.so"]);
    assert!(exported.contains(" lib_add") && !exported.contains(" helper"), "{exported}");
    let gcc = Command::new("cc").args(["main.c", "-L.", "-lryvex", "-o", "main_cc"]).current_dir(&dir.0).status();
    assert!(gcc.unwrap().success());
    assert_eq!(run_with_libs(&dir, "main_cc", &[]), (0, want.to_string()));
    // A library of cc, a program of position of RYVEX.
    let lib = Command::new("cc").args(["-fPIC", "-shared", "lib.c", "-o", "libcc.so"]).current_dir(&dir.0).status();
    assert!(lib.unwrap().success());
    done(&dir, &["-pie", "-O2", "main.c", "-L.", "-lcc", "-o", "main_pie"]);
    let header = readelf(&dir, &["-hW", "main_pie"]);
    assert!(header.contains("DYN"), "{header}");
    assert!(!readelf(&dir, &["-dW", "main_pie"]).contains("TEXTREL"));
    assert_eq!(run_with_libs(&dir, "main_pie", &[]), (0, want.to_string()));
    // -shared compiles its C files as -fPIC; -fvisibility=hidden hides
    // what the attributes do not show.
    done(&dir, &["-shared", "-fvisibility=hidden", "lib.c", "-o", "libhidden.so"]);
    let exported = readelf(&dir, &["--dyn-syms", "-W", "libhidden.so"]);
    assert!(!exported.contains(" lib_add") && !exported.contains(" counter"), "{exported}");
    // dlopen and dlsym, from programs of both.
    done(&dir, &["dl.c", "-ldl", "-o", "dl_ryvex"]);
    let gcc = Command::new("cc").args(["dl.c", "-ldl", "-o", "dl_cc"]).current_dir(&dir.0).status();
    assert!(gcc.unwrap().success());
    for exe in ["dl_ryvex", "dl_cc"] {
        for lib in ["./libryvex.so", "./libcc.so"] {
            assert_eq!(run_with_libs(&dir, exe, &[lib]), (0, "14 one 6 hidden\n".to_string()), "{exe} {lib}");
        }
    }
    // Constructors and destructors.
    dir.write(
        "init.c",
        "#include <stdio.h>\nstatic int ready;\n__attribute__((constructor(101))) static void setup(void) { ready = 42; }\n\
         __attribute__((destructor)) static void done(void) { printf(\"bye\\n\"); }\n\
         int main(void) { printf(\"%d\\n\", ready); return 0; }\n",
    );
    done(&dir, &["-pie", "init.c", "-o", "init"]);
    assert_eq!(run(&dir, "init"), (0, "42\nbye\n".to_string()));
    // ASLR moves a program of position at each run, where the system
    // randomizes.
    dir.write("where.c", "#include <stdio.h>\nint main(void) { printf(\"%p\\n\", (void *)main); return 0; }\n");
    done(&dir, &["-pie", "where.c", "-o", "where"]);
    let randomized = std::fs::read_to_string("/proc/sys/kernel/randomize_va_space").is_ok_and(|s| s.trim() != "0");
    let places: std::collections::HashSet<String> = (0..4).map(|_| run(&dir, "where").1).collect();
    if randomized {
        assert!(places.len() > 1, "{places:?}");
    }
}

/// `-ftls-model=`: the variables of a thread have that model, or the better
/// one they would have without it.
#[test]
fn the_model_of_thread_local_variables() {
    let dir = TempDir::new("tls_model");
    dir.write(
        "t.c",
        "_Thread_local int g; static _Thread_local int s; extern _Thread_local int e;\n\
         int *fg(void) { return &g; }\nint *fs(void) { return &s; }\nint *fe(void) { return &e; }\n",
    );
    if !installed("readelf") {
        eprintln!("skipped: no readelf");
        return;
    }
    // The model of `g`, of `s` and of `e`.
    let models = |options: &[&str]| {
        let mut args = vec!["-c", "-O1", "--target=x86_64-linux-gnu", "t.c", "-o", "t.o"];
        args.extend(options);
        done(&dir, &args);
        let relocs = readelf(&dir, &["-rW", "t.o"]);
        let found =
            ["TLSGD", "TLSLD", "GOTTPOFF", "TPOFF32"].map(|k| relocs.matches(&format!("R_X86_64_{k} ")).count());
        assert!(!relocs.contains("TLSDESC"), "{relocs}");
        found
    };
    let (global, dynamic, initial, local) = (
        "-ftls-model=global-dynamic",
        "-ftls-model=local-dynamic",
        "-ftls-model=initial-exec",
        "-ftls-model=local-exec",
    );
    assert_eq!(models(&["-fPIC"]), [2, 1, 0, 0]);
    assert_eq!(models(&["-fPIC", global]), [2, 1, 0, 0]);
    assert_eq!(models(&["-fPIC", dynamic]), [0, 3, 0, 0]);
    assert_eq!(models(&["-fPIC", initial]), [0, 0, 3, 0]);
    assert_eq!(models(&["-fPIC", local]), [0, 0, 0, 3]);
    assert_eq!(models(&["-fPIC", local, global]), [2, 1, 0, 0]);
    for better in [global, dynamic, initial] {
        assert_eq!(models(&["-fPIE", better]), [0, 0, 1, 2], "{better}");
    }
    assert_eq!(models(&[local]), [0, 0, 0, 3]);
    let said = refused(&dir, &["-c", "-ftls-model=fast", "t.c"]);
    assert!(said.contains("-ftls-model=fast") && said.contains("initial-exec"), "{said}");
}

/// `.hidden name` in the assembly of a function hides the symbol, as the
/// attribute does, where the statement is reached.
#[test]
fn symbols_hidden_by_the_assembly_of_a_function() {
    let dir = TempDir::new("asm_hidden");
    dir.write(
        "a.c",
        "int seen = 1, away = 2; extern int other;\n__attribute__((visibility(\"default\"))) int both = 3;\n\
         static inline void in(void) { __asm__ volatile(\".hidden away\"); }\n\
         int f(int x) {\n  __asm__(\".hidden other\\n\\t.hidden both\"); in();\n  \
         if (0) __asm__(\".hidden seen\");\n  if (x && 0) __asm__(\".hidden seen\");\n  \
         return seen + away + other + both;\n  __asm__(\".hidden seen\");\n}\n",
    );
    dir.write("main.c", "int other = 4; int f(int); int main(void) { return f(1); }\n");
    if !installed("readelf") {
        eprintln!("skipped: no readelf");
        return;
    }
    for target in ["x86_64", "i686", "aarch64", "riscv64", "s390x", "powerpc64le"] {
        for level in ["-O0", "-O2"] {
            let target = format!("--target={target}-linux-gnu");
            done(&dir, &["-c", "-fPIC", level, &target, "a.c", "-o", "a.o"]);
            let symbols = readelf(&dir, &["-sW", "a.o"]);
            for (name, how) in
                [("away", "HIDDEN"), ("other", "HIDDEN"), ("both", "HIDDEN"), ("seen", "DEFAULT"), ("f", "DEFAULT")]
            {
                let line = symbols.lines().find(|l| l.ends_with(&format!(" {name}"))).unwrap_or_default();
                assert!(line.contains(how), "{target} {level} {name}:\n{symbols}");
            }
        }
    }
    if can_build() {
        for level in ["-O0", "-O2"] {
            done(&dir, &[level, "a.c", "main.c", "-o", "main"]);
            assert_eq!(run(&dir, "main"), (10, String::new()), "{level}");
        }
    }
    // What is not ELF has no such directive, and what is not a name is not
    // guessed.
    let said = refused(&dir, &["-c", "--target=x86_64-windows", "a.c"]);
    assert!(said.contains(".hidden is not supported"), "{said}");
    dir.write("b.c", "int f(int x) { __asm__(\".hidden %0\" :: \"r\"(x)); return x; }\n");
    let said = refused(&dir, &["-c", "b.c"]);
    assert!(said.contains(".hidden is not supported"), "{said}");
}

/// The address of a function of a shared library is one address, that the
/// library, `dlsym` and the program see, in an executable of a fixed
/// address too, whether it is only taken or also called; and data of the
/// library is one object.
#[test]
fn a_function_of_a_shared_library_has_one_address() {
    if !can_build() || std::env::consts::ARCH != "x86_64" {
        eprintln!("skipped: needs the system's C compiler for x86-64");
        return;
    }
    let dir = TempDir::new("addresses");
    dir.write(
        "lib.c",
        "int table[4] = {1, 2, 3, 4};\nint hook(int x) { return x + 1; }\nint both(int x) { return x + 2; }\n\
         int is_hook(int (*f)(int)) { return f == hook; }\nint is_both(int (*f)(int)) { return f == both; }\n\
         int is_table(int *p) { return p == table && table[2] == 30; }\n",
    );
    dir.write(
        "main.c",
        "#include <dlfcn.h>\n#include <stdio.h>\nextern int table[4];\nint hook(int), both(int);\n\
         int is_hook(int (*)(int)), is_both(int (*)(int)), is_table(int *);\n\
         int main(void) {\n  int (*p)(const char *, ...) = printf;\n  table[2] = 30;\n  \
         printf(\"%d %d %d %d %d\\n\", is_hook(hook), is_both(both), both(5), is_table(table),\n         \
         (void *)p == dlsym(RTLD_DEFAULT, \"printf\"));\n  return 0;\n}\n",
    );
    let lib = Command::new("cc").args(["-fPIC", "-shared", "lib.c", "-o", "libone.so"]).current_dir(&dir.0).status();
    assert!(lib.unwrap().success());
    for level in ["-O0", "-O2"] {
        for position in [&["-no-pie"][..], &["-pie"], &["-fPIC", "-pie"]] {
            let mut args = vec![level, "-D_GNU_SOURCE", "main.c", "-L.", "-lone", "-ldl", "-o", "one"];
            args.extend(position);
            done(&dir, &args);
            let got = run_with_libs(&dir, "one", &[]);
            assert_eq!(got, (0, "1 1 7 1 1\n".to_string()), "{level} {position:?}");
        }
    }
}

/// The symbols of a shared library and of its program, `symbols_shared.c`,
/// each of them by RYVEX, at -O0 and -O2, or by the system's compiler or
/// clang: weak definitions of the library the program replaces or not, what
/// the library asks of a program that may not have it, other names, a
/// section read between its two symbols, a constructor placed in
/// `.init_array`.
#[test]
fn symbols_of_a_shared_library() {
    if !can_build() || !installed("readelf") || std::env::consts::ARCH != "x86_64" {
        eprintln!("skipped: needs the system's C compiler for x86-64 and readelf");
        return;
    }
    let dir = TempDir::new("symbols");
    dir.write("sides.c", include_str!("symbols_shared.c"));
    let compilers: Vec<&str> = ["cc", "clang"].into_iter().filter(|c| installed(c)).collect();
    let build = |compiler: &str, args: &[&str]| {
        let out = Command::new(compiler).args(args).current_dir(&dir.0).output().unwrap();
        assert!(out.status.success(), "{compiler} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    let library = ["-DLIBRARY", "-fPIC", "-shared", "sides.c", "-o"];
    let mut libraries = vec![];
    for level in ["-O0", "-O2"] {
        let name = format!("ryvex{level}");
        done(&dir, &[&[level], &library[..], &[&format!("lib{name}.so")]].concat());
        assert!(!readelf(&dir, &["-dW", &format!("lib{name}.so")]).contains("TEXTREL"));
        let symbols = readelf(&dir, &["--dyn-syms", "-W", &format!("lib{name}.so")]);
        for (symbol, bind) in [("hook", "WEAK"), ("level", "WEAK"), ("callback", "WEAK"), ("other", "GLOBAL")] {
            let found = symbols.lines().any(|l| l.split_whitespace().nth(7) == Some(symbol) && l.contains(bind));
            assert!(found, "{symbol} {bind}:\n{symbols}");
        }
        libraries.push(name);
    }
    for compiler in &compilers {
        build(compiler, &[&["-O2"], &library[..], &[&format!("lib{compiler}.so")]].concat());
        libraries.push(compiler.to_string());
    }
    let mut programs = 0;
    for side in ["-DWEAK", "-DSTRONG"] {
        let mut want = None;
        for library in libraries.iter().rev() {
            let link = format!("-l{library}");
            let args = [side, "sides.c", "-L.", &link, "-o", "program"];
            let mut check = |who: &str| {
                let got = run_with_libs(&dir, "program", &[]);
                let want = want.get_or_insert_with(|| got.clone());
                assert_eq!(got, *want, "{side}, the library by {library}, the program by {who}");
                programs += 1;
            };
            for compiler in &compilers {
                build(compiler, &args);
                check(compiler);
            }
            for mode in [["-O0", "-no-pie"], ["-O2", "-no-pie"], ["-O0", "-pie"], ["-O2", "-pie"]] {
                done(&dir, &[&mode[..], &args].concat());
                check(&format!("ryvex {mode:?}"));
            }
        }
        let first = if side == "-DSTRONG" {
            "hook 101, level 44\ncallback 1001, setting 55, weakref 1002\n"
        } else {
            "hook 2, level 3\ncallback -1, setting -1, weakref -1\n"
        };
        let (status, text) = want.unwrap();
        assert!(status == 0 && text.starts_with(first) && text.contains("records 3: 636\nplaced 6\n"), "{text}");
    }
    eprintln!("the symbols of a shared library: {programs} programs print the same");
}

/// Position-independent code for AArch64: the relocations of the global
/// offset table, and a shared library that `ld.lld` links without
/// relocations of the text.
#[test]
fn aarch64_position_independent_code() {
    if !installed("readelf") || !installed("ld.lld") {
        return;
    }
    let dir = TempDir::new("pic-a64");
    dir.write("lib.c", SHARED_LIB);
    done(&dir, &["--target=aarch64-linux-gnu", "-fPIC", "-O2", "-c", "lib.c", "-o", "lib.o"]);
    let relocs = readelf(&dir, &["-rW", "lib.o"]);
    for (kind, symbol) in [
        ("R_AARCH64_ADR_GOT_PAGE", "counter"),
        ("R_AARCH64_LD64_GOT_LO12_NC", "counter"),
        ("R_AARCH64_ADR_GOT_PAGE", "stdout"),
        ("R_AARCH64_CALL26", "printf"),
    ] {
        assert!(relocs.lines().any(|l| l.contains(kind) && l.contains(symbol)), "{kind} {symbol}:\n{relocs}");
    }
    assert!(!relocs.contains("R_AARCH64_ABS64") || relocs.contains(".rela.data.rel.ro"), "{relocs}");
    let lld = Command::new("ld.lld").args(["-shared", "lib.o", "-o", "lib.so"]).current_dir(&dir.0).output().unwrap();
    assert!(lld.status.success(), "{}", String::from_utf8_lossy(&lld.stderr));
    assert!(!readelf(&dir, &["-dW", "lib.so"]).contains("TEXTREL"));
    let exported = readelf(&dir, &["--dyn-syms", "-W", "lib.so"]);
    assert!(exported.contains(" lib_add") && !exported.contains(" helper"), "{exported}");
}

/// Real projects, when `RYVEX_TOOLCHAIN_SRC` names where their sources are:
/// zlib (`./configure --static`, `make test`, and minigzip of each build on
/// the other's output), Lua 5.4 (`make linux`, then its test suite), GNU
/// sed (its `configure` of autoconf, `make check`: the same results as the
/// build by the system's compiler, test by test) and SQLite, the archive
/// `sqlite-autoconf-*` (`./configure --disable-shared --enable-all`, then
/// its shell on `tests/sqlite.sql`: the same output).
#[test]
fn real_projects_from_ryvex_toolchain_src() {
    let Some(src) = std::env::var_os("RYVEX_TOOLCHAIN_SRC") else {
        eprintln!(
            "skipped: RYVEX_TOOLCHAIN_SRC names no directory with the sources of zlib (zlib-*), Lua 5.4 \
             (lua-5.4.*, its tests in lua-5.4.*-tests), GNU sed (sed-*) or SQLite (sqlite-autoconf-*)"
        );
        return;
    };
    if !can_build() {
        return;
    }
    let src = PathBuf::from(src);
    let mut names: Vec<String> = std::fs::read_dir(&src)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let zlib = names.iter().find(|n| n.starts_with("zlib-"));
    let lua = names.iter().find(|n| n.starts_with("lua-5.4") && !n.ends_with("-tests"));
    let lua_tests = names.iter().find(|n| n.starts_with("lua-5.4") && n.ends_with("-tests"));
    let sed = names.iter().find(|n| n.starts_with("sed-"));
    let sqlite = names.iter().find(|n| n.starts_with("sqlite-autoconf-"));
    assert!(
        zlib.is_some() || lua.is_some() || sed.is_some() || sqlite.is_some(),
        "no zlib-*, lua-5.4*, sed-* or sqlite-autoconf-* in {}",
        src.display()
    );
    let dir = TempDir::new("real");
    let ryvex_cc = format!("{RYVEX} cc");
    if let Some(zlib) = zlib {
        let builds = [("ryvex", ryvex_cc.as_str()), ("system", "cc")];
        for (name, cc) in builds {
            let tree = dir.path(&format!("zlib-{name}"));
            copy_dir(&src.join(zlib), &tree);
            let configure = Command::new("./configure")
                .arg("--static")
                .env("CC", cc)
                .current_dir(&tree)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(configure.status.success(), "{}", String::from_utf8_lossy(&configure.stdout));
            let (ok, log) = make(&tree, &["-j2", "test"], &[]);
            assert!(ok, "zlib with {cc}: {log}");
            assert!(log.contains("*** zlib test OK ***") && log.contains("*** zlib 64-bit test OK ***"), "{log}");
            eprintln!("zlib built by {cc}: make test OK");
        }
        // The same bytes from both builds, at every level and strategy, and
        // each reads what the other wrote.
        let data: Vec<u8> = (0..400_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 % 61 + b' ').collect();
        let text = std::fs::read(src.join(zlib).join("deflate.c")).unwrap();
        let minigzip = |build: &str, args: &[&str], input: &[u8]| -> Vec<u8> {
            let mut child = Command::new(dir.path(&format!("zlib-{build}/minigzip")))
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let input = input.to_vec();
            let writer = std::thread::spawn(move || {
                use std::io::Write;
                stdin.write_all(&input).unwrap();
            });
            let out = child.wait_with_output().unwrap();
            writer.join().unwrap();
            assert!(out.status.success());
            out.stdout
        };
        let mut compared = 0;
        for input in [&data, &text] {
            for level in ["-1", "-6", "-9"] {
                for strategy in [None, Some("-f"), Some("-h"), Some("-r")] {
                    let args: Vec<&str> = [level].into_iter().chain(strategy).collect();
                    let ours = minigzip("ryvex", &args, input);
                    assert_eq!(ours, minigzip("system", &args, input), "minigzip {args:?}");
                    assert_eq!(&minigzip("system", &["-d"], &ours), input);
                    compared += 1;
                }
            }
        }
        eprintln!("zlib: {compared} compressions, the same bytes from both builds");
    }
    if let Some(lua) = lua {
        let builds = [("ryvex", format!("{ryvex_cc} -std=gnu99")), ("system", "cc -std=gnu99".to_string())];
        for (name, cc) in &builds {
            let tree = dir.path(&format!("lua-{name}"));
            copy_dir(&src.join(lua), &tree);
            let (ok, log) = make(&tree, &["-j2", "linux", &format!("CC={cc}")], &[]);
            assert!(ok, "Lua with {cc}: {log}");
            let Some(tests) = lua_tests else { continue };
            let suite = dir.path(&format!("lua-tests-{name}"));
            copy_dir(&src.join(tests), &suite);
            let out = Command::new(tree.join("src/lua"))
                .args(["-e", "_U=true", "all.lua"])
                .current_dir(&suite)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&out.stdout);
            let files = log.matches("***** FILE '").count();
            assert!(out.status.success() && log.contains("final OK"), "Lua by {cc}: {log}");
            eprintln!("Lua built by {cc}: its test suite passes ({files} files)");
        }
    }
    if let Some(sed) = sed {
        // The results of each test, by name: some are skipped or fail the
        // same way whatever the compiler (as root, for one).
        let mut results = vec![];
        for (name, cc) in [("ryvex", ryvex_cc.as_str()), ("system", "cc")] {
            let tree = dir.path(&format!("sed-{name}"));
            copy_dir(&src.join(sed), &tree);
            let (ok, log) = tool(&tree, "./configure", &[&format!("CC={cc}")], &[]);
            assert!(ok, "sed with {cc}: {log}");
            let (ok, log) = make(&tree, &["-j2"], &[]);
            assert!(ok, "sed with {cc}: {log}");
            let (_, log) = make(&tree, &["-k", "-j2", "check"], &[]);
            let mut lines: Vec<String> = log
                .lines()
                .filter(|l| {
                    ["PASS: ", "FAIL: ", "SKIP: ", "XFAIL: ", "XPASS: ", "ERROR: "].iter().any(|p| l.starts_with(p))
                })
                .map(str::to_string)
                .collect();
            lines.sort();
            let passed = lines.iter().filter(|l| l.starts_with("PASS: ")).count();
            assert!(passed > 100, "sed with {cc}: {log}");
            eprintln!("sed built by {cc}: make check, {passed} tests pass of {}", lines.len());
            results.push(lines);
        }
        assert_eq!(results[0], results[1]);
    }
    if let Some(sqlite) = sqlite {
        let script = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sqlite.sql")).unwrap();
        let mut outputs = vec![];
        for (name, cc) in [("ryvex", ryvex_cc.as_str()), ("system", "cc")] {
            let tree = dir.path(&format!("sqlite-{name}"));
            copy_dir(&src.join(sqlite), &tree);
            let (ok, log) = tool(&tree, "./configure", &["--disable-shared", "--enable-all"], &[("CC", cc)]);
            assert!(ok, "SQLite with {cc}: {log}");
            let (ok, log) = make(&tree, &["-j2", "sqlite3"], &[]);
            assert!(ok, "SQLite with {cc}: {log}");
            let mut child = Command::new(tree.join("sqlite3"))
                .arg("test.db")
                .current_dir(&tree)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(&script).unwrap();
            }
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "SQLite by {cc}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(text.contains("integrity_check\nok\n"), "{text}");
            eprintln!("SQLite built by {cc}: the script, {} lines of output", text.lines().count());
            outputs.push(text);
        }
        let (ours, theirs) = (outputs[0].lines(), outputs[1].lines());
        for (n, (a, b)) in ours.zip(theirs).enumerate() {
            assert_eq!(a, b, "SQLite: line {} of the output", n + 1);
        }
        assert_eq!(outputs[0].len(), outputs[1].len());
    }
}

/// Whether a debugger runs here: gdb, else lldb.
fn debugger() -> Option<&'static str> {
    ["gdb", "lldb"].into_iter().find(|d| Command::new(d).arg("--version").output().is_ok_and(|o| o.status.success()))
}

/// `-g`: the objects of x86-64 Linux get the DWARF of their lines, their
/// functions, the parameters and variables of each in its frame, the
/// variables of the unit and their C types; a debugger stops on a line of
/// a C file, prints the variables and the backtrace, with an object made
/// with `-c` and a file compiled and linked at once, a function of a header
/// on the lines of the header.
#[test]
fn debugging_information_with_g() {
    if !can_build() || std::env::consts::ARCH != "x86_64" {
        return;
    }
    let dir = TempDir::new("g");
    dir.write(
        "inc/util.h",
        "static inline int twice(int x)\n{\n    int t = x + x;\n    return t;\n}\nint sum(const int *a, int n);\n",
    );
    dir.write(
        "sum.c",
        "#include \"inc/util.h\"\n\
         static int square(int v)\n{\n    int r = v * v;\n    return r;\n}\n\
         int sum(const int *a, int n)\n{\n    int s = 0;\n    for (int i = 0; i < n; i++) {\n        \
         s += square(a[i]);\n    }\n    return twice(s);\n}\n",
    );
    dir.write(
        "main.c",
        "#include <stdio.h>\n#include \"inc/util.h\"\n\
         struct point { int x; int y; };\n\
         struct node { struct node *next; double value; unsigned flags : 3; char name[8]; };\n\
         long total = 5;\n\
         int main(int argc, char **argv)\n{\n    int nums[4] = {1, 2, 3, 4};\n    \
         struct point p = {3, 4};\n    struct node nd = {0, 2.5, 5, \"abc\"};\n    static int calls;\n    \
         calls++;\n    int s = sum(nums, 4);\n    total += s + p.x + nd.flags;\n    \
         printf(\"%d %ld %s\\n\", s, total, argv[0] + argc - argc);\n    return 0;\n}\n",
    );
    done(&dir, &["-g", "-c", "sum.c", "-o", "sum.o"]);
    // The sections, and the lines of the object, from the start of each
    // function (the linker gives the addresses).
    let object = std::fs::read(dir.path("sum.o")).unwrap();
    for name in [".debug_info", ".debug_abbrev", ".debug_line", ".debug_str", ".debug_line_str"] {
        let section = ryvex_codegen::elf::section(&object, name).unwrap();
        assert!(section.is_some_and(|s| !s.is_empty()), "{name}");
    }
    // Without -g, none.
    done(&dir, &["-c", "sum.c", "-o", "plain.o"]);
    let plain = std::fs::read(dir.path("plain.o")).unwrap();
    assert!(ryvex_codegen::elf::section(&plain, ".debug_info").unwrap().is_none());
    done(&dir, &["-g", "main.c", "sum.o", "-o", "prog"]);
    let (code, out) = run(&dir, "prog");
    assert_eq!(code, 0);
    assert!(out.starts_with("60 73 "), "{out}");
    let Some(debugger) = debugger() else {
        eprintln!("skipped: no gdb or lldb to read the debugging information with");
        return;
    };
    let commands: &[&str] = if debugger == "gdb" {
        &[
            "break sum.c:11",
            "run",
            "info locals",
            "print a[2]",
            "whatis a",
            "break twice",
            "delete 1",
            "continue",
            "bt",
            "info locals",
            "up 2",
            "print nums",
            "print p",
            "print nd",
            "print calls",
            "print total",
            "ptype nd",
        ]
    } else {
        &[
            "breakpoint set --file sum.c --line 11",
            "run",
            "frame variable",
            "breakpoint delete 1",
            "breakpoint set --name twice",
            "continue",
            "bt",
            "frame variable",
            "up 2",
            "frame variable nums p nd",
        ]
    };
    let mut cmd = Command::new(debugger);
    cmd.arg("--batch");
    for c in commands {
        cmd.arg(if debugger == "gdb" { "-ex" } else { "-o" }).arg(c);
    }
    let out = cmd.arg(dir.path("prog")).current_dir(&dir.0).stdin(Stdio::null()).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    // A container may refuse to trace processes: then nothing stops.
    if !text.contains("sum.c:11") && (text.contains("ptrace") || text.contains("not permitted")) {
        eprintln!("skipped: {debugger} cannot trace a process here: {text}");
        return;
    }
    // Stopped on line 11 of sum.c, in sum, with its variables.
    assert!(text.contains("sum.c:11"), "{text}");
    assert!(text.contains("s = 0") && text.contains("i = 0"), "{text}");
    // `const` in the type the parameter points to.
    assert!(debugger != "gdb" || text.contains("type = const int *"), "{text}");
    // twice, on the lines of the header, called by sum, called by main.
    assert!(text.contains("util.h:3"), "{text}");
    assert!(text.contains("sum.c:13") && text.contains("main.c:13"), "{text}");
    assert!(text.contains("x=30") || text.contains("x = 30"), "{text}");
    // The variables of main, with their C types.
    assert!(text.contains("{1, 2, 3, 4}") || text.contains("[3] = 4)"), "{text}");
    assert!(text.contains("x = 3") && text.contains("y = 4"), "{text}");
    assert!(text.contains("value = 2.5") && text.contains("flags = 5"), "{text}");
    if debugger == "gdb" {
        assert!(text.contains("$1 = 3"), "a[2]: {text}");
        assert!(text.contains("unsigned int flags : 3;") && text.contains("char name[8];"), "{text}");
        assert!(text.contains("= 1\n") && text.contains("= 5\n"), "calls, total: {text}");
    }
}

/// The text `-E` writes keeps what `#pragma weak` says: compiled again, it
/// gives the same program, with a function that may be absent and one that
/// has another name.
#[test]
fn the_preprocessed_text_keeps_the_weak_symbols() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("weak-text");
    let source = r#"#define ABSENT nowhere
int printf(const char *, ...);
int nowhere(void);
int other(void);
int here(void) { return 41; }
int main(void) {
    printf("%d %d\n", nowhere ? nowhere() : 1, other());
    return 0;
}
#pragma weak ABSENT
#pragma weak other = here
"#;
    dir.write("weak.c", source);
    done(&dir, &["-E", "weak.c", "-o", "again.c"]);
    for (file, exe) in [("weak.c", "weak"), ("again.c", "again")] {
        done(&dir, &[file, "-o", exe]);
        assert_eq!(run(&dir, exe), (0, "1 41\n".to_string()), "{file}");
    }
}

/// What the lexer reads otherwise from an edition of C to another, as clang
/// does (the lines wanted are what its programs write): the trigraphs, in
/// the editions of ISO before C23 or with `-trigraphs`, the digraphs, in all
/// but the C89 of ISO, and `//` before a `*`, which divides in the C89 and
/// C94 of ISO. The text of `-E`, read again in the same edition, gives the
/// same program, with what `#pragma pack` said.
#[test]
fn the_lexer_of_each_edition() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("editions");
    let source = r#"int printf(const char *, ...);
#pragma pack(push, 2)
struct packed { char c; int n; };
#pragma pack(pop)
struct plain { char c; int n; };
int main(void) {
    int n = 8 //* a comment, or the end of the line */ 2
        ;
    printf("%s %d ", "??=" "??(???)", (int)sizeof("??/n")); /* ??/ */
    printf("%d %d %d\n", n, (int)sizeof(struct packed), (int)sizeof(struct plain));
    return 0; // a comment of one line, in every edition
}
"#;
    dir.write("lexer.c", source);
    let digraphs = r#"%:define PASTE(a, b) a %:%: b
%:define SPELL(x) %:x
int printf(const char *, ...);
int main(void) <%
    int a<:2:> = <% 4, 5 %>, PASTE(o, ne) = a<:1:>;
    printf("%d %s\n", one, SPELL(<: # %: :>));
    return 0;
%>
"#;
    dir.write("digraphs.c", digraphs);
    let (gnu, iso) = ("??=??(???) 5 8 6 8\n", "#[?] 2 8 6 8\n");
    let cases: [(&[&str], &str, bool); 10] = [
        (&["-std=gnu89"], gnu, true),
        (&["-ansi"], "#[?] 2 4 6 8\n", false),
        (&["-std=iso9899:199409"], "#[?] 2 4 6 8\n", true),
        (&["-std=c99"], iso, true),
        (&["-std=c17"], iso, true),
        (&[], gnu, true),
        (&["-std=gnu17", "-trigraphs"], iso, true),
        (&["-std=c17", "-fno-trigraphs"], gnu, true),
        (&["-std=c23"], gnu, true),
        (&["-std=c23", "-trigraphs"], iso, true),
    ];
    let with = |std: &[&'static str], more: &[&'static str]| [std, more].concat();
    for (std, wanted, digraphs) in cases {
        done(&dir, &with(std, &["lexer.c", "-o", "lexer"]));
        assert_eq!(run(&dir, "lexer"), (0, wanted.to_string()), "{std:?}");
        done(&dir, &with(std, &["-E", "lexer.c", "-o", "again.c"]));
        done(&dir, &with(std, &["again.c", "-o", "again"]));
        assert_eq!(run(&dir, "again"), (0, wanted.to_string()), "{std:?}, from the text of -E");
        if digraphs {
            done(&dir, &with(std, &["digraphs.c", "-o", "digraphs"]));
            assert_eq!(run(&dir, "digraphs"), (0, "5 <: # %: :>\n".to_string()), "{std:?}");
            done(&dir, &with(std, &["-E", "digraphs.c", "-o", "again.c"]));
            done(&dir, &with(std, &["again.c", "-o", "again"]));
            assert_eq!(run(&dir, "again"), (0, "5 <: # %: :>\n".to_string()), "{std:?}, from the text of -E");
        } else {
            refused(&dir, &with(std, &["-c", "digraphs.c"]));
        }
    }
}

/// What the checks of an autoconf `configure` ask of `$CC`, in their
/// order and with their programs: the version, the default output, the
/// suffixes, GNU C (no), the C89 program (an old-style definition, a call
/// of an undeclared function), `-c` with `-o`, the dependency style
/// `gcc3`, the preprocessor (`-E`, a missing header failing), the headers,
/// the functions (by their link), the declarations, the sizes (an array of
/// negative size is an error), the macros (`-dM -E`) and the questions
/// passed to the system compiler (`-print-prog-name=ld`).
#[test]
fn the_probes_of_autoconf() {
    let dir = TempDir::new("probes");
    let status = |args: &[&str]| cc(&dir, args).status.success();
    // checking for C compiler version: each is run, its output logged.
    assert!(status(&["--version"]) && status(&["-v"]));
    assert!(!status(&["-V"]) && !status(&["-qversion"]));
    // checking whether the compiler supports GNU C: as clang does, since
    // RYVEX has __GNUC__ by default; not when it is asked to leave it out,
    // nor for the Windows of the Microsoft compiler.
    dir.write("gnu.c", "int main(void) {\n#ifndef __GNUC__\n       choke me\n#endif\n  return 0;\n}\n");
    assert!(status(&["-c", "gnu.c"]) && !status(&["-fgnuc-version=0", "-c", "gnu.c"]));
    let gnu = ["x86_64-linux-gnu", "aarch64-linux-android30", "aarch64-apple-darwin", "x86_64-unknown-freebsd14"];
    for (target, has) in gnu.map(|t| (t, true)).into_iter().chain([
        ("x86_64-w64-mingw32", true),
        ("aarch64-pc-windows-gnullvm", true),
        ("x86_64-windows", false),
        ("aarch64-pc-windows-msvc", false),
    ]) {
        assert_eq!(status(&["--target", target, "-c", "gnu.c"]), has, "{target}");
    }
    assert!(status(&["--target", "x86_64-windows", "-fgnuc-version=4.2.1", "-c", "gnu.c"]));
    // The C89 program of autoconf 2.71, in part: an old-style definition,
    // with a parameter of a type that arguments are promoted from.
    dir.write(
        "c89.c",
        "#include <stdarg.h>\n#include <stdio.h>\nstruct stat;\n\
         static char *e (p, i)\n     char **p;\n     int i;\n{\n  return p[i];\n}\n\
         static double half (x, c) float x; char c; { return x / 2 + c; }\n\
         static char *f (char * (*g) (char **, int), char **p, ...)\n{\n  char *s;\n  va_list v;\n  \
         va_start (v,p);\n  s = g (p, va_arg (v,int));\n  va_end (v);\n  return s;\n}\n\
         int test (int i, double x);\nint pairnames (int, char **, int *(*)(struct buf *, struct stat *, int), int, int);\n\
         int main (int argc, char **argv)\n{\n  char *names[] = { \"a\", \"bc\" };\n  \
         printf (\"%s %g\\n\", f (e, names, 1), half (5.0f, 2));\n  return argc < 1 || argv[0] == 0;\n}\n",
    );
    assert!(status(&["-c", "-g", "c89.c"]));
    // A function called without a declaration is `int f()` in C89 or when
    // the build allows it, and an error in the later editions, as with
    // clang since 16 and GCC since 14; never a builtin.
    dir.write(
        "implicit.c",
        "int main(void) { return undeclared_function(2); }\nint undeclared_function(int x) { return x - 2; }\n",
    );
    assert!(!status(&["-c", "implicit.c"]));
    assert!(status(&["-std=gnu89", "-c", "implicit.c"]) && status(&["-ansi", "-c", "implicit.c"]));
    assert!(status(&["-Wno-implicit-function-declaration", "-c", "implicit.c"]));
    assert!(status(&["-Wno-error=implicit-function-declaration", "-c", "implicit.c"]));
    dir.write("int.c", "static x = 2;\nmain() { return x - 2; }\n");
    assert!(!status(&["-c", "int.c"]));
    assert!(status(&["-std=c89", "-c", "int.c"]) && status(&["-Wno-implicit-int", "-c", "int.c"]));
    dir.write("builtin.c", "int main(void) { return __builtin_no_such_thing(2); }\n");
    assert!(!status(&["-std=gnu89", "-c", "builtin.c"]));
    // checking whether cc understands -c and -o together.
    dir.write("conftest.c", "int main (void) { return 0; }\n");
    assert!(status(&["-c", "conftest.c", "-o", "conftest2.o"]) && dir.path("conftest2.o").exists());
    // checking dependency style: gcc3 (depcomp).
    dir.write("sub/conftst1.h", "#define ONE 1\n");
    dir.write("sub/conftest.c", "#include \"conftst1.h\"\nint x = ONE;\n");
    assert!(status(&[
        "-MT",
        "sub/conftest.o",
        "-MD",
        "-MP",
        "-MF",
        "sub/conftest.TPo",
        "-c",
        "-o",
        "sub/conftest.o",
        "sub/conftest.c"
    ]));
    let rule = dir.read("sub/conftest.TPo");
    assert!(rule.starts_with("sub/conftest.o: sub/conftest.c sub/conftst1.h"), "{rule}");
    assert!(rule.contains("\nsub/conftst1.h:\n"), "{rule}");
    // checking how to run the C preprocessor: a valid program passes, a
    // missing header fails.
    dir.write("cpp.c", "#include <limits.h>\n\t\t     Syntax error\n");
    assert!(status(&["-E", "cpp.c"]));
    dir.write("missing.c", "#include <ac_nonexistent.h>\n");
    assert!(!status(&["-E", "missing.c"]));
    // AC_CHECK_HEADER, AC_CHECK_DECL, AC_CHECK_SIZEOF (as a cross
    // compilation bisects it: by compiling only).
    dir.write(
        "hdr.c",
        "#include <stdio.h>\n#include <sys/types.h>\n#include <unistd.h>\nint main(void) { return 0; }\n",
    );
    assert!(status(&["-c", "hdr.c"]));
    let decl = |name: &str| {
        let text = format!(
            "#include <string.h>\nint main (void)\n{{\n#ifndef {name}\n  (void) {name};\n#endif\n  return 0;\n}}\n"
        );
        dir.write("decl.c", &text);
        status(&["-c", "decl.c"])
    };
    assert!(decl("strdup") && !decl("no_such_declaration"));
    let fits = |bound: u32| {
        let text = format!(
            "int main (void)\n{{\n  static int test_array [1 - 2 * !(((long int) (sizeof (long))) <= {bound})];\n  \
             test_array [0] = 0;\n  return test_array [0];\n}}\n"
        );
        dir.write("size.c", &text);
        status(&["-c", "size.c"])
    };
    let size_of_long = if cfg!(target_pointer_width = "64") { 8 } else { 4 };
    assert!(fits(size_of_long) && !fits(size_of_long - 1));
    // The macros: those of C17, and __GNUC__ of a recent GCC.
    let macros = done(&dir, &["-dM", "-E", "conftest.c"]);
    assert!(
        macros.contains("#define __STDC_VERSION__ 201710L\n") && macros.contains("#define __STDC__ 1\n"),
        "{macros}"
    );
    assert!(macros.contains("#define __GNUC__ 14\n") && !macros.contains("__clang__"), "{macros}");
    // Those of GCC when they are asked for, the last version given.
    let macros = done(&dir, &["-dM", "-E", "-O1", "-fgnuc-version=9", "-fgnuc-version=4.2.1", "conftest.c"]);
    for (name, value) in
        [("__GNUC__", 4), ("__GNUC_MINOR__", 2), ("__GNUC_PATCHLEVEL__", 1), ("__GNUC_STDC_INLINE__", 1)]
    {
        assert!(macros.contains(&format!("#define {name} {value}\n")), "{macros}");
    }
    assert!(!macros.contains("__NO_INLINE__") && !macros.contains("__GNUC_GNU_INLINE__"), "{macros}");
    let macros = done(&dir, &["-dM", "-E", "-std=gnu89", "-fgnuc-version=4.2", "conftest.c"]);
    assert!(macros.contains("__NO_INLINE__ 1") && macros.contains("__GNUC_GNU_INLINE__ 1"), "{macros}");
    let macros = done(&dir, &["-dM", "-E", "-fgnuc-version=4.2.1", "-fgnuc-version=0", "conftest.c"]);
    assert!(!macros.contains("__GNUC"), "{macros}");
    assert!(!status(&["-fgnuc-version=new", "-c", "conftest.c"]));
    let macros = done(&dir, &["-dM", "-E", "-DWANTED=2", "-std=c99", "conftest.c"]);
    assert!(macros.contains("#define WANTED 2\n") && macros.contains("#define __STDC_VERSION__ 199901L\n"), "{macros}");
    if !can_build() {
        return;
    }
    // checking whether the C compiler works, for C compiler default output
    // file name (a.out), for suffix of executables, whether we are cross
    // compiling (the program runs).
    assert!(status(&["conftest.c"]) && dir.path("a.out").exists());
    assert!(status(&["-o", "conftest", "-g", "c89.c"]));
    assert_eq!(run(&dir, "conftest"), (0, "bc 4.5\n".to_string()));
    // AC_CHECK_FUNC: the declaration of autoconf, linked.
    let func = |name: &str| {
        let text = format!(
            "#define {name} innocuous_{name}\n#include <limits.h>\n#undef {name}\nchar {name} ();\n\
             int main (void)\n{{\nreturn {name} ();\n  ;\n  return 0;\n}}\n"
        );
        dir.write("func.c", &text);
        status(&["-o", "func", "func.c"])
    };
    assert!(func("strdup") && func("pthread_create") && !func("no_such_function_anywhere"));
    // The questions of libtool, asked of the system compiler.
    let ld = done(&dir, &["-print-prog-name=ld"]);
    assert!(ld.trim().ends_with("ld"), "{ld}");
}

/// Runs a program in a directory, without the flags of an outer `make`:
/// whether it succeeded, and what it wrote.
fn tool(dir: &Path, prog: &str, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let out = Command::new(prog)
        .args(args)
        .envs(env.iter().copied())
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS")
        .env_remove("CFLAGS")
        .env_remove("CPPFLAGS")
        .env_remove("LDFLAGS")
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// Whether a program of the system answers `--version`.
fn installed(prog: &str) -> bool {
    let found = Command::new(prog).arg("--version").output().is_ok_and(|o| o.status.success());
    if !found {
        eprintln!("skipped: no {prog}");
    }
    found
}

/// The project of `tests/autoconf_project`, made by `autoreconf -i`, then
/// configured with CC="ryvex cc" and with the system's compiler (out of
/// the tree), built and tested (`make check`): the same `config.h`, the
/// same output. RYVEX passes the checks of `AC_PROG_CC` as a compiler of
/// GNU C (it defines `__GNUC__`), the dependency style is `gcc3`.
#[test]
fn an_autoconf_project() {
    if !can_build() || !installed("autoreconf") || !installed("automake") {
        return;
    }
    let dir = TempDir::new("autoconf");
    let src = dir.path("src");
    copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/autoconf_project"), &src);
    let (ok, log) = tool(&src, "autoreconf", &["-i"], &[]);
    assert!(ok, "{log}");
    let ryvex_cc = format!("{RYVEX} cc");
    let mut outputs = vec![];
    for (name, cc) in [("ryvex", ryvex_cc.as_str()), ("system", "cc")] {
        let build = dir.path(name);
        std::fs::create_dir_all(&build).unwrap();
        let (ok, log) = tool(&build, "../src/configure", &[&format!("CC={cc}")], &[]);
        assert!(ok, "{name}: {log}");
        if name == "ryvex" {
            // The words of autoconf 2.70 and later, then those of 2.69.
            let gnu = ["whether the compiler supports GNU C... yes", "whether we are using the GNU C compiler... yes"];
            assert!(gnu.iter().any(|g| log.contains(g)), "{log}");
            assert!(log.contains("dependency style of ") && log.contains("... gcc3"), "{log}");
            assert!(log.contains("understands -c and -o together... yes"), "{log}");
        }
        let (ok, log) = make(&build, &["-j2"], &[]);
        assert!(ok, "{name}: {log}");
        let (ok, log) = make(&build, &["check"], &[]);
        assert!(ok && log.contains("# PASS:  1") && log.contains("# FAIL:  0"), "{name}: {log}");
        let out = Command::new(build.join("probe")).arg("x").output().unwrap();
        assert!(out.status.success(), "{name}");
        outputs
            .push((std::fs::read_to_string(build.join("config.h")).unwrap(), String::from_utf8(out.stdout).unwrap()));
    }
    assert_eq!(outputs[0], outputs[1]);
    assert!(outputs[0].1.contains("functions and headers as expected\n"), "{}", outputs[0].1);
    // The rules of make the compiler wrote (depcomp, gcc3).
    let deps = std::fs::read_to_string(dir.path("ryvex/src/.deps/probe.Po")).unwrap();
    assert!(deps.contains("src/probe.h") && deps.contains("config.h"), "{deps}");
}

/// The project of `tests/cmake_project`, configured by CMake with
/// CC="ryvex cc" and with the system's compiler, built and tested
/// (`ctest`): the same `config.h`, the same output. CMake compiles its
/// source of identification and finds GCC 14.2, whose options it gives:
/// those of the standard of C, of the features the project asks for, of its
/// precompiled headers, of the visibility. The project requires C11.
#[test]
fn a_cmake_project() {
    if !can_build() || !installed("cmake") || !installed("ctest") {
        return;
    }
    let dir = TempDir::new("cmake");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cmake_project");
    let src = src.to_str().unwrap();
    let ryvex_cc = format!("{RYVEX} cc");
    let mut outputs = vec![];
    for (name, cc) in [("ryvex", ryvex_cc.as_str()), ("system", "cc")] {
        let (ok, log) = tool(&dir.0, "cmake", &["-S", src, "-B", name, "-G", "Unix Makefiles"], &[("CC", cc)]);
        assert!(ok, "{name}: {log}");
        if name == "ryvex" {
            assert!(log.contains("The C compiler identification is GNU 14.2.0"), "{log}");
            assert!(log.contains("Detecting C compiler ABI info - done"), "{log}");
            assert!(log.contains("Looking for no_such_function - not found"), "{log}");
            assert!(log.contains("Performing Test INT_IS_32_BITS - Success"), "{log}");
        }
        let build = dir.path(name);
        let (ok, log) = tool(&build, "cmake", &["--build", ".", "-j", "2"], &[]);
        assert!(ok, "{name}: {log}");
        let (ok, log) = tool(&build, "ctest", &["--output-on-failure"], &[]);
        assert!(ok && log.contains("100% tests passed"), "{name}: {log}");
        let out = Command::new(build.join("probe_main")).arg("x").output().unwrap();
        assert!(out.status.success(), "{name}");
        outputs
            .push((std::fs::read_to_string(build.join("config.h")).unwrap(), String::from_utf8(out.stdout).unwrap()));
    }
    assert_eq!(outputs[0], outputs[1]);
    assert!(
        outputs[0].0.contains("#define HAVE_STRDUP 1") && outputs[0].0.contains("/* #undef HAVE_NO_SUCH_FUNCTION */")
    );
}

/// A header to precompile (`-x c-header`, `FILE.h`) is checked, the rule of
/// make is that of its mark, and a file that includes it reads the header.
#[test]
fn headers_to_precompile() {
    let dir = TempDir::new("precompiled");
    dir.write("deep.h", "enum { DEEP = 3 };\n");
    dir.write("all.h", "#include \"deep.h\"\nstatic inline int all(void) { return DEEP; }\n");
    dir.write("wrong.h", "int f(;\n");
    dir.write("use.c", "int main(void) { return all(); }\n");
    let status = |a: &[&str]| cc(&dir, a).status.success();
    assert!(status(&["-O2", "all.h"]) && dir.path("all.h.gch").exists());
    done(&dir, &["-O2", "-x", "c-header", "all.h", "-MD", "-MT", "x.gch", "-MF", "x.d", "-o", "x.gch"]);
    assert!(dir.path("x.gch").exists());
    let rule = dir.read("x.d");
    assert!(rule.starts_with("x.gch: all.h") && rule.contains("deep.h"), "{rule}");
    assert!(status(&["-Winvalid-pch", "-include", "all.h", "-c", "use.c"]));
    assert!(!status(&["-x", "c-header", "wrong.h"]) && !dir.path("wrong.h.gch").exists());
    assert!(status(&["-fsyntax-only", "deep.h"]) && !dir.path("deep.h.gch").exists());
    assert!(!status(&["deep.h", "use.c"]) && !status(&["-S", "deep.h"]));
}

/// A signal ends a compilation at once, whatever it is at: here it waits for
/// its source.
#[cfg(unix)]
#[test]
fn a_signal_ends_a_compilation() {
    let dir = TempDir::new("signal");
    for signal in ["-TERM", "-INT", "-HUP"] {
        let mut child = Command::new(RYVEX)
            .args(["cc", "-c", "-x", "c", "-", "-o", "a.o"])
            .current_dir(&dir.0)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        // Once it is reading, whose handlers are in place by then.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(child.try_wait().unwrap().is_none(), "{signal}: it did not wait");
        assert!(Command::new("kill").args([signal, &child.id().to_string()]).status().unwrap().success());
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if start.elapsed().as_secs() > 20 {
                let _ = child.kill();
                panic!("{signal}: it goes on");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(!status.success(), "{signal}");
    }
    assert!(!dir.path("a.o").exists());
}

/// `-fcommon`: the definitions without a value of several objects are one
/// variable, that with a value where there is one, as large and as aligned
/// as the largest. Without it they are several definitions.
#[test]
fn common_symbols() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("common");
    dir.write(
        "one.c",
        "int shared; int valued; long wide[4]; char big; static int own; int zero = 0;\n\
         int other(void);\n\
         int main(void) {\n\
             shared = 4; big = 1; own = 2; wide[3] = 5;\n\
             return other() == 4 + 7 + 5 && own == 2 && zero == 0 ? 0 : 1;\n\
         }\n",
    );
    dir.write(
        "two.c",
        "int shared; int valued = 7; long wide[4]; static int own = 9; _Alignas(64) char big;\n\
         int other(void) { return ((unsigned long)&big & 63) + shared + valued + (int)wide[3] + (own != 9); }\n",
    );
    for level in ["-O0", "-O2"] {
        for file in ["one", "two"] {
            done(&dir, &[level, "-fcommon", "-c", &format!("{file}.c"), "-o", &format!("{file}.o")]);
        }
        done(&dir, &["one.o", "two.o", "-o", "common"]);
        assert_eq!(run(&dir, "common").0, 0, "{level}");
    }
    let symbols = readelf(&dir, &["-sW", "one.o"]);
    let row = |name: &str| symbols.lines().find(|l| l.ends_with(&format!(" {name}"))).unwrap_or_default().to_string();
    for name in ["shared", "valued", "wide", "big"] {
        assert!(row(name).contains(" COM "), "{name}: {symbols}");
    }
    assert!(!row("own").contains(" COM ") && !row("zero").contains(" COM "), "{symbols}");
    let e = refused(&dir, &["one.c", "two.c", "-o", "common"]);
    assert!(e.contains("shared"), "{e}");
    refused(&dir, &["-fcommon", "-fno-common", "one.c", "two.c", "-o", "common"]);
    let e = refused(&dir, &["-fcommon", "--target=x86_64-windows", "-c", "one.c", "-o", "one.obj"]);
    assert!(e.contains("-fcommon"), "{e}");
}

/// The inline definitions of C99 (the lines wanted are what C says, and what
/// the programs of clang and GCC write with optimization): the address of a
/// function is that of its external definition, which a declaration after an
/// inline one may make of it.
#[test]
fn inline_definitions_of_c99() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("inline");
    dir.write(
        "f.h",
        "inline int add(int a, int b) { return a + b; }\n\
         inline int count(void) { return add(1, 1); }\n\
         int (*add_elsewhere(void))(int, int);\n",
    );
    dir.write(
        "main.c",
        "#include \"f.h\"\n\
         int printf(const char *, ...);\n\
         static int (*const held)(int, int) = add;\n\
         int main(void) {\n\
             int (*p)(int, int) = add;\n\
             printf(\"%d %d %d %d\\n\", p == add_elsewhere(), held == p, add(1, 2), count() + p(3, 4));\n\
             return 0;\n\
         }\n",
    );
    dir.write(
        "f.c",
        "#include \"f.h\"\n\
         extern int add(int, int);\n\
         int count(void);\n\
         int (*add_elsewhere(void))(int, int) { return add; }\n",
    );
    for level in ["-O0", "-O2"] {
        done(&dir, &[level, "main.c", "f.c", "-o", "inline"]);
        assert_eq!(run(&dir, "inline"), (0, "1 1 3 9\n".into()), "{level}");
    }
    // The address of a function nothing defines but inline: none, as with
    // GCC and clang; its calls are fine.
    dir.write("call.c", "inline int f(void) { return 0; }\nint main(void) { return f(); }\n");
    done(&dir, &["call.c", "-o", "call"]);
    assert_eq!(run(&dir, "call").0, 0);
    dir.write(
        "address.c",
        "inline int f(void) { return 0; }\nint main(void) { int (*volatile p)(void) = f; return p(); }\n",
    );
    refused(&dir, &["address.c", "-o", "address"]);
}

/// The words that are keywords in some editions only: `inline` and
/// `restrict` since C99 (GNU has `inline` in C89 too), `asm` and `typeof` in
/// the editions of GNU (`typeof` in C23). Their GNU spellings are keywords
/// everywhere.
#[test]
fn keywords_of_each_edition() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("keywords");
    let common = "static __inline__ int one(const char *__restrict p) { __typeof__(*p) c = *p; return c; }\n\
                  static __inline int two(void) __asm__(\"other_name\");\n\
                  static __inline int two(void) { return 2; }\n";
    let plain = |word: &str| {
        let body = "struct s { int WORD; } v; int WORD = 3;\n\
             int main(void) { int typed = WORD; v.WORD = one(\"\"); { typedef char WORD; WORD c = 1; typed += c; }\n\
             goto WORD; WORD: return typed + two() + v.WORD - 6; }\n";
        common.to_string() + &body.replace("WORD", word)
    };
    let editions = ["-std=c89", "-std=gnu89", "-std=c99", "-std=gnu99", "-std=c17", "-std=gnu17", "-std=c23"];
    let names = [
        ("inline", &["-std=c89"][..]),
        ("restrict", &["-std=c89", "-std=gnu89"]),
        ("asm", &["-std=c89", "-std=c99", "-std=c17", "-std=c23"]),
        ("typeof", &["-std=c89", "-std=c99", "-std=c17"]),
    ];
    for (word, where_plain) in names {
        dir.write("word.c", &plain(word));
        for std in editions {
            if where_plain.contains(&std) {
                done(&dir, &[std, "word.c", "-o", "word"]);
                assert_eq!(run(&dir, "word").0, 0, "{word} {std}");
            } else {
                refused(&dir, &[std, "word.c", "-o", "word"]);
            }
        }
    }
}

/// The products and the quotients of `_Complex` numbers: those of Annex G by
/// default, by the functions of libgcc, the plain formulas with
/// `-fcx-limited-range` or `-ffast-math`, which call none, as with clang.
#[test]
fn the_range_of_complex_numbers() {
    if !can_build() {
        return;
    }
    let dir = TempDir::new("complex-range");
    let text = "typedef double _Complex dc;\n\
                __attribute__((noinline)) dc times(dc a, dc b) { return a * b; }\n\
                __attribute__((noinline)) dc over(dc a, dc b) { return a / b; }\n\
                int main(void) {\n\
                    double inf = __builtin_inf(), nan = __builtin_nan(\"\");\n\
                    dc p = times(__builtin_complex(inf, nan), 1 + 1i), q = over(1 + 2i, 3 - 4i);\n\
                    dc big = over(__builtin_complex(1e300, 1e300), __builtin_complex(1e300, 1e300));\n\
                    return (__real__ p == inf) + 2 * (__real__ big == 1) + 4 * (q == __builtin_complex(-0.2, 0.4));\n\
                }\n";
    dir.write("range.c", text);
    let full = [&[][..], &["-ffast-math", "-fno-fast-math"], &["-fcx-limited-range", "-fno-cx-limited-range"]];
    for (sets, wanted) in [(&full[..], 7), (&[&["-fcx-limited-range"][..], &["-ffast-math"]], 4)] {
        for options in sets {
            for level in ["-O0", "-O2"] {
                done(&dir, &[options, &[level, "range.c", "-o", "range"][..]].concat());
                assert_eq!(run(&dir, "range").0, wanted, "{options:?} {level}");
                done(&dir, &[options, &[level, "-S", "range.c", "-o", "range.s"][..]].concat());
                let assembly = std::fs::read_to_string(dir.path("range.s")).unwrap();
                assert_eq!(assembly.contains("__divdc3"), wanted == 7, "{options:?} {level}");
            }
        }
    }
}

/// The headers of the C library of this machine, read for a target that
/// has none here: it is said once for a command, and not for a unit that
/// reads none that depends on the architecture.
#[test]
fn the_headers_of_another_architecture() {
    let triples = ["riscv64-linux-gnu", "s390x-linux-gnu", "loongarch64-linux-gnu"];
    let here = |t: &str| {
        [format!("/usr/include/{t}"), format!("/usr/{t}/include")].iter().any(|d| std::path::Path::new(d).is_dir())
    };
    let own = format!("/usr/include/{}-linux-gnu", std::env::consts::ARCH);
    let foreign = triples.iter().find(|t| !t.starts_with(std::env::consts::ARCH) && !here(t));
    let (Some(triple), true) = (foreign, std::path::Path::new(&own).join("bits/setjmp.h").is_file()) else {
        eprintln!("skipped: no header of the C library in {own}, or those of the other targets are here");
        return;
    };
    let dir = TempDir::new("foreign");
    dir.write("a.c", "#include <setjmp.h>\nunsigned long a = sizeof(jmp_buf);\n");
    dir.write("b.c", "#include <stdio.h>\nint b(void) { return puts(\"b\"); }\n");
    let said = |args: &[&str]| -> String {
        let root = dir.path("root");
        let out = Command::new(RYVEX).arg("cc").args(args).env("RYVEX_CROSS_ROOT", &root).current_dir(&dir.0).output();
        let out = out.unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {err}");
        err
    };
    let target = format!("--target={triple}");
    let words = format!("warning: the headers of the C library for {triple} are not on this machine: {own}/");
    let both = said(&["-c", &target, "a.c", "b.c"]);
    assert_eq!((both.matches(&words).count(), both.lines().count()), (1, 1), "{both}");
    assert!(said(&["-E", &target, "a.c", "-o", "a.i"]).starts_with(&words));
    assert_eq!(said(&["-c", "-w", &target, "a.c", "b.c"]), "");
    assert_eq!(said(&["-c", "a.c", "b.c"]), "");
    dir.write("d.c", "#include <stddef.h>\n#include <stdarg.h>\nsize_t d(void *p) { return sizeof p; }\n");
    assert_eq!(said(&["-c", &target, "d.c"]), "");
    // Those of x86-64 are those of i686.
    if std::env::consts::ARCH == "x86_64" && !here("i386-linux-gnu") {
        assert_eq!(said(&["-c", "--target=i686-linux-gnu", "a.c"]), "");
    }
}
