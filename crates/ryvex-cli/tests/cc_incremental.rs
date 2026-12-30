//! Incremental builds of C: `ryvex cc` with a cache that outlives the
//! command. The front-end keeps the module of each preprocessed unit, the
//! optimizer and the backends the work of each function; an edit of one
//! function compiles that function again and reuses the rest, an edit of a
//! header, of a macro given by `-D`, of the level or of the target compiles
//! what it changes. Every object and executable is the same, byte for byte,
//! as a clean build, and runs (x86-64 and i686 natively; AArch64, RISC-V and
//! ARMv7 under qemu, when it is installed; macOS and Windows are compared,
//! not run). The default keeps nothing, and `ryvex clean`
//! destroys what a lifetime kept.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ccincr-{name}-{}", std::process::id()));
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

/// How many functions of their own the program has.
const FUNCTIONS: usize = 16;

/// The header: a macro, and a function every unit inlines.
fn header(shift: u32) -> String {
    format!(
        "#ifndef SCALE\n#define SCALE 3\n#endif\n\
         static inline unsigned mix(unsigned a, unsigned b) {{ return (a * 31u) ^ (b + SCALE) ^ (a >> {shift}); }}\n\
         unsigned unit_run(unsigned seed);\n"
    )
}

/// A unit of functions that keep code of their own (`noinline`); `factor`
/// is in the body of `work5`, the function the tests edit.
fn unit(factor: u32) -> String {
    let mut s = String::from("#include \"prog.h\"\n");
    for k in 0..FUNCTIONS {
        let f = if k == 5 { factor } else { k as u32 + 2 };
        s.push_str(&format!(
            "__attribute__((noinline)) unsigned work{k}(unsigned x) {{\n    unsigned acc = x;\n    \
             for (unsigned i = 0; i < {}u; i++) acc = mix(acc, i * {f}u);\n    return acc;\n}}\n",
            20 + k
        ));
    }
    s.push_str("unsigned unit_run(unsigned seed) {\n    unsigned acc = seed;\n");
    for k in 0..FUNCTIONS {
        s.push_str(&format!("    acc = work{k}(acc);\n"));
    }
    s.push_str("    return acc;\n}\n");
    s
}

/// The program in one file, with no C library: it writes its result in
/// decimal.
const MAIN: &str = "#include \"prog.h\"\n\
static void put(unsigned v) {\n    char b[12];\n    int n = 12;\n    b[--n] = '\\n';\n    \
do { b[--n] = (char)('0' + v % 10); v /= 10; } while (v);\n    __ryvex_write(1, b + n, 12 - n);\n}\n\
int main(void) {\n    put(unit_run(7));\n    return 0;\n}\n";

/// The result of the program, computed here.
fn expected(factor: u32, shift: u32, scale: u32) -> String {
    let mix = |a: u32, b: u32| (a.wrapping_mul(31)) ^ (b.wrapping_add(scale)) ^ (a >> shift);
    let mut acc = 7u32;
    for k in 0..FUNCTIONS as u32 {
        let f = if k == 5 { factor } else { k + 2 };
        for i in 0..20 + k {
            acc = mix(acc, i.wrapping_mul(f));
        }
    }
    format!("{acc}\n")
}

/// `ryvex ARGS` in `dir`, with `home` as `RYVEX_HOME`: its stderr.
fn ryvex(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(args)
        .current_dir(dir)
        .env("RYVEX_HOME", home)
        .env_remove("RYVEX_CACHE")
        .env_remove("RYVEX_EXPLAIN")
        .env_remove("RYVEX_CACHE_MAX")
        .env_remove("RYVEX_CACHE_USES")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "ryvex {args:?}:\n{err}");
    err
}

/// Runs an executable of `arch`: natively on this host, else under qemu.
/// `None` when nothing here runs it.
/// i686 runs natively on x86-64 too; macOS and Windows executables are
/// compared, not run.
fn execute(exe: &Path, arch: &str) -> Option<String> {
    let here = std::env::consts::ARCH;
    let host = cfg!(target_os = "linux") && (here == arch || (arch == "i686" && here == "x86_64"));
    let qemu = match arch {
        "i686" => "qemu-i386".to_string(),
        "armv7" => "qemu-arm".to_string(),
        _ => format!("qemu-{arch}"),
    };
    let out = match host.then(|| Command::new(exe).output()) {
        Some(Ok(out)) => out,
        _ if !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) => return None,
        _ => Command::new(&qemu).arg(exe).output().unwrap(),
    };
    assert!(out.status.success(), "{} failed: {:?}", exe.display(), out.status);
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The numbers of the line of what a build of `file` reused:
/// (machine code reused, compiled).
fn reuse_counts(stderr: &str, file: &str) -> (usize, usize) {
    let line = stderr
        .lines()
        .find(|l| l.contains(&format!("cc {file}:")) && l.contains("machine code:"))
        .unwrap_or_else(|| panic!("{stderr}"));
    let code = &line[line.find("machine code:").unwrap()..];
    let numbers: Vec<usize> = code
        .split(|c: char| !c.is_ascii_digit())
        .filter(|w| !w.is_empty())
        .take(2)
        .map(|w| w.parse().unwrap())
        .collect();
    (numbers[0], numbers[1])
}

/// The entries of the store of a home.
fn entries(home: &Path) -> usize {
    let Ok(shards) = std::fs::read_dir(home.join("store")) else { return 0 };
    shards.flatten().map(|s| std::fs::read_dir(s.path()).map(|e| e.count()).unwrap_or(0)).sum()
}

/// Writes the program in one file, `prog.c`, and its header.
fn write_program(d: &Path, factor: u32, shift: u32) {
    std::fs::write(d.join("prog.h"), header(shift)).unwrap();
    std::fs::write(d.join("prog.c"), format!("{}{}", unit(factor), &MAIN["#include \"prog.h\"\n".len()..])).unwrap();
}

/// Builds `prog.c` with the cache (`--explain`), then without it in a home
/// of its own: the two are the same, byte for byte. Gives the stderr of the
/// incremental build.
fn both(d: &Path, home: &Path, args: &[&str], out: &str) -> String {
    let mut cached = vec!["cc", "prog.c", "-o", out, "--cache", "ttl=10m", "--explain"];
    cached.extend_from_slice(args);
    let err = ryvex(d, home, &cached);
    let clean_out = format!("{out}.clean");
    let mut clean = vec!["cc", "prog.c", "-o", &clean_out];
    clean.extend_from_slice(args);
    let clean_home = d.join("clean-home");
    ryvex(d, &clean_home, &clean);
    assert_eq!(entries(&clean_home), 0, "a build with the default policy keeps nothing");
    let (a, b) = (std::fs::read(d.join(out)).unwrap(), std::fs::read(d.join(&clean_out)).unwrap());
    assert!(a == b, "{out}: the incremental build differs from the clean one\n{err}");
    err
}

fn edits(arch: &str) {
    let dir = TempDir::new(arch);
    let d = &dir.0;
    let home = d.join("home");
    let target = ["--target", arch];
    let run = |exe: &str, want: String| {
        if let Some(got) = execute(&d.join(exe), arch) {
            assert_eq!(got, want, "{exe}");
        }
    };
    write_program(d, 7, 4);
    for level in ["-O0", "-O2"] {
        let args = [target[0], target[1], level];
        let err = both(d, &home, &args, "first");
        // The module of the front-end is that of every level.
        let front_end = if level == "-O0" { "parsed and lowered" } else { "reused" };
        assert!(err.contains(&format!("front-end: {front_end}")), "{err}");
        run("first", expected(7, 4, 3));
        // Nothing changed: everything is reused, the front-end included.
        let err = both(d, &home, &args, "again");
        assert!(err.contains("front-end: reused"), "{err}");
        assert_eq!(reuse_counts(&err, "prog.c").1, 0, "{err}");
        // The object, too.
        let obj = [target[0], target[1], level, "-c"];
        both(d, &home, &obj, "prog.o");
    }
    // One function edited: at -O0 it alone is compiled again.
    write_program(d, 9, 4);
    let err = both(d, &home, &[target[0], target[1], "-O0"], "edited0");
    assert!(err.contains("@work5"), "the predictor names the function: {err}");
    let (reused, compiled) = reuse_counts(&err, "prog.c");
    assert!(compiled == 1 && reused >= FUNCTIONS, "{err}");
    run("edited0", expected(9, 4, 3));
    let err = both(d, &home, &[target[0], target[1], "-O2"], "edited2");
    let (reused, compiled) = reuse_counts(&err, "prog.c");
    assert!(compiled <= 3 && reused >= FUNCTIONS - 2, "{err}");
    run("edited2", expected(9, 4, 3));
    both(d, &home, &[target[0], target[1], "-O2", "-c"], "edited.o");
    // The header: every function that inlines it.
    write_program(d, 9, 5);
    let err = both(d, &home, &[target[0], target[1], "-O2"], "header");
    assert!(err.contains("sources edited since the last build: prog.h"), "{err}");
    run("header", expected(9, 5, 3));
    // A macro given on the command line.
    let err = both(d, &home, &[target[0], target[1], "-O2", "-DSCALE=11"], "macro");
    assert!(err.contains("options of the preprocessor changed: -DSCALE=11"), "{err}");
    run("macro", expected(9, 5, 11));
    // Back to the build before: all of it is still in the cache.
    let err = both(d, &home, &[target[0], target[1], "-O2"], "back");
    assert_eq!(reuse_counts(&err, "prog.c").1, 0, "{err}");
    // Another level: what -O2 kept is not the code of -O1.
    let err = both(d, &home, &[target[0], target[1], "-O1"], "level");
    assert!(err.contains("no earlier build of this file"), "{err}");
    run("level", expected(9, 5, 3));
}

#[test]
fn c_edits_recompile_only_what_they_touch_x86_64() {
    edits("x86_64");
}

#[test]
fn c_edits_recompile_only_what_they_touch_aarch64() {
    edits("aarch64");
}

#[test]
fn c_edits_recompile_only_what_they_touch_riscv64() {
    edits("riscv64");
}

#[test]
fn c_edits_recompile_only_what_they_touch_i686() {
    edits("i686");
}

#[test]
fn c_edits_recompile_only_what_they_touch_riscv32() {
    edits("riscv32");
}

#[test]
fn c_edits_recompile_only_what_they_touch_armv7() {
    edits("armv7");
}

/// macOS and Windows keep the code of each function too: their objects and
/// executables (linked by ld64.lld, or by RYVEX against kernel32) are those
/// of clean builds.
#[test]
fn c_edits_recompile_only_what_they_touch_macos_and_windows() {
    for target in ["x86_64-macos", "aarch64-macos", "x86_64-windows", "aarch64-windows"] {
        if target.ends_with("macos") && ryvex_codegen::ld64::linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: {target} is not built");
            continue;
        }
        edits(target);
    }
}

/// With `-g`, what a debugger is told of the code of each function is kept
/// with it: the objects are those of clean builds, the code of what did not
/// change is taken again, and a line added above it compiles nothing.
#[test]
fn c_edits_recompile_only_what_they_touch_with_debug_information() {
    for arch in ["x86_64", "aarch64", "riscv64", "i686", "armv7", "s390x"] {
        let dir = TempDir::new(&format!("debug-{arch}"));
        let d = &dir.0;
        let home = d.join("home");
        for level in ["-O0", "-O2"] {
            let args = ["--target", arch, level, "-c", "-g"];
            write_program(d, 7, 4);
            // The code of a build without -g is not taken: it has no map.
            both(d, &home, &args[..4], "plain.o");
            let err = both(d, &home, &args, "first.o");
            let (reused, compiled) = reuse_counts(&err, "prog.c");
            assert!(reused == 0 && compiled >= FUNCTIONS, "{arch} {level}: {err}");
            let err = both(d, &home, &args, "again.o");
            assert_eq!(reuse_counts(&err, "prog.c"), (compiled, 0), "{arch} {level}: {err}");
            write_program(d, 9, 4);
            let err = both(d, &home, &args, "edited.o");
            assert!(reuse_counts(&err, "prog.c").1 <= 3, "{arch} {level}: {err}");
            write_program(d, 7, 4);
            let source = std::fs::read_to_string(d.join("prog.c")).unwrap();
            std::fs::write(d.join("prog.c"), format!("// a line\n{source}")).unwrap();
            let err = both(d, &home, &args, "moved.o");
            assert_eq!(reuse_counts(&err, "prog.c"), (compiled, 0), "{arch} {level}: {err}");
            let moved = |o: &str| std::fs::read(d.join(o)).unwrap();
            assert!(moved("moved.o") != moved("again.o"), "{arch} {level}: the lines did not move");
        }
    }
}

/// The object of a unit that did not change is taken whole, the optimizer
/// not run (it would tell its times); not that of other options, nor, with
/// `-g`, that of other lines.
#[test]
fn an_object_is_kept_whole() {
    let dir = TempDir::new("whole");
    let d = &dir.0;
    let home = d.join("home");
    write_program(d, 7, 4);
    let build = |options: &str, keep: bool, out: &str| {
        let mut words = vec!["cc", "prog.c", "-c", "-O2", "-o", out];
        words.extend(options.split_whitespace());
        words.extend(keep.then_some(["--cache", "ttl=10m"]).into_iter().flatten());
        let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        c.args(&words).current_dir(d).env("RYVEX_HOME", &home).env("RYVEX_TIME_PASSES", "1");
        let done = c.env_remove("RYVEX_CACHE").env_remove("RYVEX_EXPLAIN").output().unwrap();
        let said = String::from_utf8_lossy(&done.stderr).into_owned();
        assert!(done.status.success(), "{words:?}: {said}");
        (std::fs::read(d.join(out)).unwrap(), said)
    };
    // Whether the optimizer ran, for an object that is the one of a clean build.
    let optimized = |options: &str| {
        let (kept, said) = build(options, true, "kept.o");
        assert!(kept == build(options, false, "clean.o").0, "{options}: another object");
        !said.is_empty()
    };
    let all = ["", "-g", "-fPIC", "-fno-strict-aliasing", "-fsanitize=undefined", "--target aarch64", "-DSCALE=11"];
    // The module optimized without `-fPIC` is the one with it.
    for options in all {
        assert_eq!(optimized(options), options != "-fPIC", "{options}");
    }
    for options in all {
        assert!(!optimized(options), "{options}");
    }
    // A line more: the places that `-g` and the checks tell are others.
    let source = std::fs::read_to_string(d.join("prog.c")).unwrap();
    std::fs::write(d.join("prog.c"), format!("// a line\n{source}")).unwrap();
    for options in all {
        let places = options == "-g" || options == "-fsanitize=undefined";
        assert_eq!(optimized(options), places, "{options}");
    }
    write_program(d, 9, 4);
    assert!(optimized("") && optimized("-g"));
}

/// Another target does not take the work of the first: the same unit for
/// RISC-V 64 after x86-64 is the clean build of RISC-V 64.
#[test]
fn a_target_change_invalidates() {
    let dir = TempDir::new("target");
    let d = &dir.0;
    let home = d.join("home");
    write_program(d, 7, 4);
    both(d, &home, &["--target", "x86_64", "-O2", "-c"], "x.o");
    let err = both(d, &home, &["--target", "riscv64", "-O2", "-c"], "r.o");
    assert!(err.contains("front-end: parsed and lowered"), "{err}");
    let err = both(d, &home, &["--target", "aarch64", "-O2", "-c"], "a.o");
    assert!(err.contains("front-end: parsed and lowered"), "{err}");
}

/// A program of several files linked by the C compiler of this system: an
/// edit of one file reuses the whole of the others, the front-end included.
#[test]
fn several_files_x86_64() {
    let cc_works = Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success());
    if std::env::consts::ARCH != "x86_64" || !cfg!(target_os = "linux") || !cc_works {
        eprintln!("skipped: needs an x86-64 Linux host with cc");
        return;
    }
    let dir = TempDir::new("several");
    let d = &dir.0;
    let home = d.join("home");
    std::fs::write(d.join("prog.h"), header(4)).unwrap();
    std::fs::write(d.join("work.c"), unit(7)).unwrap();
    std::fs::write(
        d.join("main.c"),
        MAIN.replace("__ryvex_write", "write")
            .replace("#include \"prog.h\"\n", "#include \"prog.h\"\n#include <unistd.h>\n"),
    )
    .unwrap();
    let build = |out: &str| {
        let err = ryvex(d, &home, &["cc", "-O2", "main.c", "work.c", "-o", out, "--cache", "ttl=10m", "--explain"]);
        let clean = format!("{out}.clean");
        ryvex(d, &d.join("clean-home"), &["cc", "-O2", "main.c", "work.c", "-o", &clean]);
        assert!(std::fs::read(d.join(out)).unwrap() == std::fs::read(d.join(&clean)).unwrap(), "{out}");
        err
    };
    build("first");
    assert_eq!(execute(&d.join("first"), "x86_64").unwrap(), expected(7, 4, 3));
    std::fs::write(d.join("work.c"), unit(9)).unwrap();
    let err = build("edited");
    assert_eq!(execute(&d.join("edited"), "x86_64").unwrap(), expected(9, 4, 3));
    let main_line = err.lines().find(|l| l.contains("cc main.c:")).unwrap_or_else(|| panic!("{err}"));
    assert!(main_line.contains("front-end: reused"), "{err}");
    assert_eq!(reuse_counts(&err, "main.c").1, 0, "{err}");
    let work_line = err.lines().find(|l| l.contains("cc work.c:")).unwrap_or_else(|| panic!("{err}"));
    assert!(work_line.contains("front-end: parsed and lowered"), "{err}");
    // Each file to its own object, as make would ask.
    ryvex(d, &home, &["cc", "-O2", "-c", "main.c", "work.c", "--cache", "ttl=10m"]);
    assert!(d.join("main.o").exists() && d.join("work.o").exists());
}

/// The default policy keeps nothing; `ryvex clean` destroys what a lifetime
/// kept.
#[test]
fn c_caches_are_ephemeral_by_default() {
    let dir = TempDir::new("ephemeral");
    let d = &dir.0;
    let home = d.join("home");
    write_program(d, 7, 4);
    ryvex(d, &home, &["cc", "-O2", "prog.c", "-o", "a"]);
    assert_eq!(entries(&home), 0);
    let err = ryvex(d, &home, &["cc", "-O2", "prog.c", "-o", "a", "--explain"]);
    assert!(err.contains("keeps nothing"), "{err}");
    ryvex(d, &home, &["cc", "-O2", "prog.c", "-o", "a", "--cache", "ttl=10m"]);
    assert!(entries(&home) > 0);
    ryvex(d, &home, &["clean"]);
    assert_eq!(entries(&home), 0);
}

/// `-fwrapv` and `-fno-strict-overflow` make signed arithmetic wrap: the
/// optimizer no longer takes `x + 1 > x` for true, nor a counter for one
/// that cannot pass the highest `int`. Without them (and with
/// `-fno-wrapv`, `-fstrict-overflow`) an overflow does not happen, as with
/// GCC and clang. The choice is part of what the optimized module of a unit
/// is kept under: one cache serves both.
#[test]
fn signed_arithmetic_wraps_when_asked() {
    let dir = TempDir::new("wrapv");
    let d = &dir.0;
    let home = d.join("home");
    std::fs::write(
        d.join("wrap.c"),
        "__attribute__((noinline)) int above(int x) { return x + 1 > x; }\n\
         __attribute__((noinline)) int turns(int from) {\n    int n = 0;\n    \
         for (int i = from; i > 0 && n < 5; i += 0x40000000) n++;\n    return n;\n}\n\
         static void put(long v) {\n    char b[2] = { (char)('0' + v), '\\n' };\n    __ryvex_write(1, b, 2);\n}\n\
         int main(void) {\n    put(above(0x7fffffff));\n    put(turns(1));\n    return 0;\n}\n",
    )
    .unwrap();
    let flags = [
        ("-fwrapv", "wrapv", Some("0\n2\n")),
        ("-fno-strict-overflow", "loose", Some("0\n2\n")),
        ("-fno-wrapv", "strict", None),
        ("-fstrict-overflow", "default", None),
    ];
    for level in ["-O0", "-O1", "-O2"] {
        for (flag, out, want) in flags {
            let out = format!("{out}{level}");
            let err = ryvex(d, &home, &["cc", level, flag, "wrap.c", "-o", &out, "--cache", "ttl=10m", "--explain"]);
            let clean = format!("{out}.clean");
            ryvex(d, &d.join("clean-home"), &["cc", level, flag, "wrap.c", "-o", &clean]);
            assert!(std::fs::read(d.join(&out)).unwrap() == std::fs::read(d.join(&clean)).unwrap(), "{out}:\n{err}");
            if let (Some(want), Some(got)) = (want, execute(&d.join(&out), std::env::consts::ARCH)) {
                assert_eq!(got, want, "{flag} {level}");
            }
        }
    }
    // The promise is used where it is given: `x + 1 > x` is 1 at -O2.
    if let Some(got) = execute(&d.join("strict-O2"), std::env::consts::ARCH) {
        assert!(got.starts_with("1\n"), "-fno-wrapv -O2: {got}");
    }
}

/// The rules of C on types are part of what a unit's optimized module is
/// kept under: the same unit built with `-fstrict-aliasing` (the default)
/// then with `-fno-strict-aliasing` in one cache is optimized again, and
/// each build gives what a clean one does. The program reads a `long`
/// written through a pointer to a `double` that is the same: with the rules,
/// the read gives what was stored before (as clang -O2 gives), without them
/// what the `double` wrote.
#[test]
fn c_caches_keep_the_rules_of_aliasing_apart() {
    let dir = TempDir::new("aliasing");
    let d = &dir.0;
    let home = d.join("home");
    std::fs::write(
        d.join("pun.c"),
        "__attribute__((noinline)) long through(long *p, double *q) { *p = 1; *q = 0.0; return *p; }\n\
         static void put(long v) {\n    char b[2] = { (char)('0' + v), '\\n' };\n    __ryvex_write(1, b, 2);\n}\n\
         int main(void) {\n    union { long l; double d; } u;\n    put(through(&u.l, &u.d));\n    return 0;\n}\n",
    )
    .unwrap();
    for (flag, out, want) in [("-fstrict-aliasing", "strict", "1\n"), ("-fno-strict-aliasing", "loose", "0\n")] {
        let err = ryvex(d, &home, &["cc", "-O2", flag, "pun.c", "-o", out, "--cache", "ttl=10m", "--explain"]);
        let clean = format!("{out}.clean");
        ryvex(d, &d.join("clean-home"), &["cc", "-O2", flag, "pun.c", "-o", &clean]);
        assert!(std::fs::read(d.join(out)).unwrap() == std::fs::read(d.join(&clean)).unwrap(), "{out}:\n{err}");
        if let Some(got) = execute(&d.join(out), std::env::consts::ARCH) {
            assert_eq!(got, want, "{flag}");
        }
    }
}

/// What a unit says of its symbols is in the keys: a function made weak (by
/// an attribute, then by a pragma, which no token of the unit shows), placed
/// in a section, kept or given another name, with the same body, in one
/// cache. Each object is the one of a clean build, and none is that of the
/// edit before; the first text again gives its object again.
#[test]
fn c_caches_follow_the_symbols() {
    let dir = TempDir::new("symbols");
    let d = &dir.0;
    let home = d.join("home");
    let unit = |before: &str, after: &str| {
        format!(
            "{before}\nint value(int x);\nint value(int x) {{ return x * 3 + 1; }}\n{after}\n\
             static int spare(int x) {{ return x - 9; }}\nint total = 5;\n\
             int user(int x) {{ return value(x) + value(2) + total + (value ? 1 : 2); }}\n"
        )
    };
    let edits = [
        ("plain", unit("", "")),
        ("weak", unit("int value(int x) __attribute__((weak));", "")),
        ("a pragma", unit("#pragma weak value", "")),
        ("a pragma of the variable", unit("#pragma weak total", "")),
        ("an alias by a pragma", unit("#pragma weak other = value", "")),
        ("an alias", unit("", "int other(int) __attribute__((alias(\"value\")));")),
        ("a section", unit("int value(int x) __attribute__((section(\"here\")));", "")),
        ("another section", unit("int value(int x) __attribute__((section(\"there\")));", "")),
        ("kept", unit("", "static int spare(int x) __attribute__((used));")),
        ("kept by the linker", unit("", "static int spare(int x) __attribute__((used, retain));")),
        ("plain", unit("", "")),
    ];
    for flags in [&["-O0"][..], &["-O2"], &["-O2", "-fPIC"]] {
        let mut last = vec![];
        let mut first = vec![];
        for (what, text) in &edits {
            std::fs::write(d.join("unit.c"), text).unwrap();
            let build = |home: &Path, out: &str, more: &[&str]| {
                ryvex(d, home, &[&["cc", "-c", "unit.c", "-o", out], flags, more].concat());
                std::fs::read(d.join(out)).unwrap()
            };
            let object = build(&home, "unit.o", &["--cache", "ttl=10m"]);
            assert!(object == build(&d.join("clean-home"), "clean.o", &[]), "{flags:?}: {what}");
            // Again, all of it from the cache.
            assert!(object == build(&home, "again.o", &["--cache", "ttl=10m"]), "{flags:?}: {what}, again");
            // The pragma says what the attribute did.
            assert_eq!(object == last, *what == "a pragma", "{flags:?}: {what}");
            if first.is_empty() {
                first = object.clone();
            }
            last = object;
        }
        assert!(last == first, "{flags:?}");
    }
}

/// The warnings of a unit are said each time it is compiled, as with GCC:
/// what is kept of it does not hide them, and the headers of the system
/// have none, whichever unit of the same text was compiled before.
#[test]
fn the_warnings_are_said_again() {
    let root = std::env::temp_dir().join(format!("ryvex-cli-warnings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("inc")).unwrap();
    let write = |name: &str, text: &str| std::fs::write(root.join(name), text).unwrap();
    let home = root.join("home");
    let cc =
        |args: &[&str]| ryvex(&root, &home, &[&["cc", "-c", "a.c", "-o", "a.o", "--cache", "ttl=10m"], args].concat());
    let warning = "incompatible pointer types in return: 'char *' to 'int *' [-Wincompatible-pointer-types]";
    write("inc/h.h", "static inline int *h(char *p) { return p; }\n");
    write("a.c", "#include <h.h>\nint *f(char *p) { return h(p); }\n");
    // A header of the system, then the same one as a header of the program.
    for _ in 0..2 {
        let said = cc(&["-isystem", "inc"]);
        assert!(!said.contains("warning"), "{said}");
    }
    for _ in 0..2 {
        let said = cc(&["-Iinc"]);
        assert_eq!(said.matches(&format!("inc/h.h:1:40: warning: {warning}")).count(), 1, "{said}");
    }
    let said = cc(&["-Iinc", "-Wno-incompatible-pointer-types"]);
    assert!(!said.contains("warning"), "{said}");
    write("inc/h.h", "#pragma GCC system_header\nstatic inline int *h(char *p) { return p; }\n");
    let said = cc(&["-Iinc"]);
    assert!(!said.contains("warning"), "{said}");
    // What a header of the system includes is of the system, found by -I,
    // beside it or by its whole name; read by the program too, before or
    // after, it is of the program.
    let text = |f: &str| format!("static inline int *{f}(const int *p) {{ return p; }}\n");
    write("inc/plain.h", &text("F"));
    write("inc/beside.h", &text("beside"));
    write("inc/whole.h", &text("whole"));
    let includes = "#define F plain\n#include <plain.h>\n#undef F\n#include \"beside.h\"\n";
    let whole = root.join("inc/whole.h");
    let marked = format!("#pragma GCC system_header\n{includes}#include \"{}\"\n", whole.display());
    write("inc/h.h", &marked);
    write("a.c", "#include <h.h>\n");
    let said = cc(&["-Iinc"]);
    assert!(!said.contains("warning"), "{said}");
    let own = "#define F own\n#include <plain.h>\n#undef F\n";
    for unit in [format!("{own}#include <h.h>\n"), format!("#include <h.h>\n{own}")] {
        write("a.c", &unit);
        let said = cc(&["-Iinc"]);
        assert!(said.contains("inc/plain.h:1:") && said.contains("[-Wdiscarded-qualifiers]"), "{said}");
        assert!(!said.contains("beside.h") && !said.contains("whole.h"), "{said}");
    }
    // The text of -E keeps the pragmas that count.
    write(
        "a.c",
        "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wunused\"\n\
         #pragma GCC diagnostic ignored \"-Wint-conversion\"\nint *f(long p) { return p; }\n\
         #pragma GCC diagnostic pop\nint *g(char *p) { return p; }\n",
    );
    ryvex(&root, &home, &["cc", "-E", "a.c", "-o", "b.i"]);
    let text = std::fs::read_to_string(root.join("b.i")).unwrap();
    let pragmas: Vec<&str> = text.lines().filter(|l| l.starts_with("#pragma")).collect();
    let want = ["push", "ignored \"-Wint-conversion\"", "pop"].map(|p| format!("#pragma GCC diagnostic {p}"));
    assert_eq!(pragmas, want);
    let said = ryvex(&root, &home, &["cc", "-c", "-x", "c", "b.i", "-o", "b.o"]);
    assert_eq!(said.matches("warning").count(), 1, "{said}");
    std::fs::remove_dir_all(&root).unwrap();
}
