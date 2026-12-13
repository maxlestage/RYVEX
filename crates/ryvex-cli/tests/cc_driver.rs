//! `ryvex cc` as the C compiler of a build: the command line of GCC and
//! clang (`make CC="ryvex cc"`, or a link named `cc` to the executable).
//! The project of `tests/cc_project` (a Makefile, several directories, a
//! static library made with `ar`, the rules of the headers written by the
//! compiler) is built by RYVEX and by the system's C compiler, and the
//! programs agree; then the options one by one: what they do, and what is
//! refused with its name. `-g` is read by gdb or lldb when one is
//! installed.
//!
//! With `RYVEX_TOOLCHAIN_SRC` naming a directory that holds the sources of
//! real projects (zlib, `zlib-*`; Lua 5.4, `lua-5.4*`, with its tests
//! `lua-5.4*-tests` beside), they are built the same two ways and their own
//! tests run; without it that test says so and passes.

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

/// Copies a directory, all of it.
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
    dir.write("a.c", "int main(void) { return 0; }\n");
    for (args, named) in [
        (&["-S", "a.c"][..], "-S"),
        (&["-shared", "a.c"], "-shared"),
        (&["-pie", "a.c"], "-pie"),
        (&["-fsanitize=address", "a.c"], "-fsanitize=address"),
        (&["-mavx2", "a.c"], "-mavx2"),
        (&["-std=c23", "a.c"], "-std=c23"),
        (&["-frobnicate", "a.c"], "-frobnicate"),
        (&["--target=x86_64", "-funsigned-char", "a.c"], "-funsigned-char"),
        (&["--target=x86_64-w64-mingw32", "a.c"], "MinGW"),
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
            "-fPIC",
            "-fno-common",
            "-fvisibility=hidden",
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

/// Real projects, when `RYVEX_TOOLCHAIN_SRC` names where their sources are:
/// zlib (`./configure --static`, `make test`, and minigzip of each build on
/// the other's output) and Lua 5.4 (`make linux`, then its test suite).
#[test]
fn real_projects_from_ryvex_toolchain_src() {
    let Some(src) = std::env::var_os("RYVEX_TOOLCHAIN_SRC") else {
        eprintln!(
            "skipped: RYVEX_TOOLCHAIN_SRC names no directory with the sources of zlib (zlib-*) or Lua 5.4 \
             (lua-5.4.*, its tests in lua-5.4.*-tests)"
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
    assert!(zlib.is_some() || lua.is_some(), "no zlib-* or lua-5.4* in {}", src.display());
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
