//! The binary optimizer of the static linker (`--link-opt`, `--gc-sections`,
//! `--icf`, `--order`, `ryvex link-opt`): every executable it makes must
//! behave as the one linked without it (what it prints, its status), on
//! every Linux architecture, natively on this machine's and under the
//! `qemu` of the others (skipped, with a message, when it is missing). The
//! functions and data it leaves out or folds are counted from what it
//! reports.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-linkopt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p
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

fn ryvex(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).stdin(std::process::Stdio::null()).output().unwrap()
}

/// Runs ryvex, which must succeed; what it wrote on the standard error.
fn done(args: &[&str]) -> String {
    let out = ryvex(args);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "ryvex {}: {err}", args.join(" "));
    err
}

/// What ryvex says when it refuses.
fn refused(args: &[&str]) -> String {
    let out = ryvex(args);
    assert!(!out.status.success(), "ryvex {} is accepted", args.join(" "));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The functions removed and folded, as the report of the linker says.
fn counts(report: &str) -> (usize, usize) {
    let line = report.lines().find(|l| l.contains("ryvex link-opt:")).unwrap_or_else(|| panic!("{report}"));
    let number = |after: &str| -> usize {
        let at = line.find(after).unwrap_or_else(|| panic!("{line}"));
        let before = line[..at].trim_end();
        before[before.rfind(' ').map_or(0, |i| i + 1)..].parse().unwrap()
    };
    (number(" removed ("), number(" folded ("))
}

/// The targets of Linux RYVEX links static executables for, and how to run
/// them here: directly on this machine's, under qemu for the others.
fn runner(target: &str) -> Option<Option<String>> {
    let native = match target {
        "x86_64" => cfg!(target_arch = "x86_64"),
        "aarch64" => cfg!(target_arch = "aarch64"),
        _ => false,
    } && cfg!(target_os = "linux");
    if native {
        return Some(None);
    }
    let qemu = match target {
        "i686" => "qemu-i386".to_string(),
        "riscv32" => "qemu-riscv32".to_string(),
        "armv7" => "qemu-arm".to_string(),
        "ppc64le" => "qemu-ppc64le".to_string(),
        _ => format!("qemu-{target}"),
    };
    if Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
        Some(Some(qemu))
    } else {
        eprintln!("no {qemu}: the programs for {target} are not run");
        None
    }
}

/// What a program prints and its status.
fn run(runner: &Option<String>, exe: &Path) -> (Vec<u8>, Option<i32>) {
    let mut tries = 0;
    loop {
        let mut cmd = match runner {
            Some(q) => {
                let mut c = Command::new(q);
                c.arg(exe);
                c
            }
            None => Command::new(exe),
        };
        match cmd.output() {
            // Another test may still hold the file open for writing.
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!("{}: {e}", exe.display()),
            Ok(o) => return (o.stdout, o.status.code()),
        }
    }
}

const TARGETS: [&str; 10] =
    ["x86_64", "aarch64", "riscv64", "loongarch64", "ppc64le", "ppc64", "mips64el", "mips64", "s390x", "sparc64"];

/// Functions that are not `static` stay in the module (another object could
/// call them) even once inlined everywhere or never called: the linker,
/// which sees the whole program, leaves them out. `same_a` and `same_b` are
/// identical and only called: they fold. `twin_a` and `twin_b` are identical
/// too, but the program compares their addresses: they stay apart.
const PROGRAM: &str = r#"
static char buf[256];
static int len;
static void put(const char *s) { while (*s) buf[len++] = *s++; }
static void num(long v) {
    char t[24]; int n = 0;
    unsigned long u = v < 0 ? -(unsigned long)v : (unsigned long)v;
    do t[n++] = (char)('0' + u % 10); while (u /= 10);
    if (v < 0) buf[len++] = '-';
    while (n) buf[len++] = t[--n];
}
int never_called(int x) { return x * 31 + 7; }
const char never_read[] = "a table nobody reads, in a function nobody calls";
int reads_the_table(int i) { return never_read[i]; }
long same_a(long n) { long s = 0; for (long i = 0; i < n; i++) s += i * i ^ (s >> 3); return s; }
long same_b(long n) { long s = 0; for (long i = 0; i < n; i++) s += i * i ^ (s >> 3); return s; }
long twin_a(long x) { return x * 3 + 1; }
long twin_b(long x) { return x * 3 + 1; }
long (*volatile pick)(long) = twin_a;
int main(void) {
    num(same_a(100) + same_b(200)); put("\n");
    num(pick(14)); put(" ");
    num(pick == twin_b); put(" ");
    long (*other)(long) = twin_b;
    num(other == twin_a); put("\n");
    __ryvex_write(1, buf, len);
    return 42;
}
"#;

#[test]
fn dead_and_identical_functions_on_every_target() {
    let dir = TempDir::new("targets");
    let src = dir.write("program.c", PROGRAM);
    let src = src.to_str().unwrap();
    for target in TARGETS {
        let runner = runner(target);
        for level in ["-O0", "-O2"] {
            let plain = dir.path(&format!("{target}{level}"));
            let opt = dir.path(&format!("{target}{level}-opt"));
            done(&["cc", src, level, "--target", target, "-o", plain.to_str().unwrap()]);
            let report = done(&["cc", src, level, "--target", target, "--link-opt", "-o", opt.to_str().unwrap()]);
            let (removed, folded) = counts(&report);
            // never_called and reads_the_table (and the table); at -O0 one
            // of same_a and same_b folds into the other, at -O2 both are
            // inlined into main and left out.
            assert!(removed >= 2, "{target} {level}: {report}");
            if level == "-O0" {
                assert_eq!(folded, 1, "{target} {level}: {report}");
            } else {
                assert!(removed >= 4, "{target} {level}: {report}");
            }
            assert!(report.contains("1 removed (49 bytes)"), "{target} {level}: the table: {report}");
            let (before, after) = (std::fs::metadata(&plain).unwrap().len(), std::fs::metadata(&opt).unwrap().len());
            assert!(after < before, "{target} {level}: {before} -> {after} bytes");
            if let Some(runner) = &runner {
                let want = run(runner, &plain);
                assert_eq!(run(runner, &opt), want, "{target} {level}");
                // The two functions whose addresses are compared stay apart.
                assert!(String::from_utf8_lossy(&want.0).ends_with("43 0 0\n"), "{target} {level}: {want:?}");
                assert_eq!(want.1, Some(42));
            }
        }
    }
}

/// Random C programs of `ryvex fuzz`, with their functions `static` (as
/// written) and exported (the linker leaves out those the optimizer
/// inlined), at -O0 and -O2, linked as written, with all the
/// optimizations and with the order of a profile: they print the same
/// checksums.
#[test]
fn random_programs_run_the_same() {
    let dir = TempDir::new("random");
    let mut removed = 0;
    for (target, seeds) in [("x86_64", 0..12u64), ("aarch64", 0..4), ("riscv64", 0..4)] {
        let Some(runner) = runner(target) else { continue };
        for seed in seeds {
            let text = String::from_utf8(ryvex(&["fuzz", "--emit-c", &seed.to_string()]).stdout).unwrap();
            let exported: String = text
                .lines()
                .map(|l| match l.strip_prefix("static ") {
                    Some(rest) if rest.contains('(') && !rest[..rest.find('(').unwrap()].contains('=') => rest,
                    _ => l,
                })
                .collect::<Vec<_>>()
                .join("\n");
            for (name, text) in [("static", &text), ("exported", &exported)] {
                let src = dir.write(&format!("{name}{seed}.c"), text);
                for level in ["-O0", "-O2"] {
                    let exe = |v: &str| dir.path(&format!("{target}-{name}{seed}{level}-{v}"));
                    let build = |v: &str, extra: &[&str]| {
                        let out = exe(v);
                        let mut args = vec!["cc", src.to_str().unwrap(), level, "--target", target];
                        args.extend_from_slice(extra);
                        args.extend(["-o", out.to_str().unwrap()]);
                        done(&args)
                    };
                    build("plain", &[]);
                    let report = build("all", &["--link-opt"]);
                    removed += counts(&report).0;
                    build("profile", &["--gc-sections", "--icf", "--order", "profile"]);
                    let want = run(&runner, &exe("plain"));
                    for v in ["all", "profile"] {
                        assert_eq!(run(&runner, &exe(v)), want, "{target} seed {seed} {name} {level} {v}");
                    }
                }
            }
        }
    }
    if runner("x86_64").is_some() {
        assert!(removed > 0, "nothing was left out");
    }
}

/// An executable linked with `--emit-relocs` keeps its code and
/// relocations: `ryvex link-opt` optimizes it after the link, as the build
/// with the options would have, on files of each class and byte order; and
/// again with the order a list of names gives.
#[test]
fn the_executable_is_optimized_after_linking() {
    let dir = TempDir::new("after");
    let src = dir.write("program.c", PROGRAM);
    let ir = dir.write(
        "dead.ry-ir",
        "export fn @unused(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = add v0, v0\n  ret v1\n}\n\
         export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 7\n  ret v0\n}\n",
    );
    for (target, file) in [
        ("x86_64", &src),
        ("s390x", &src),
        ("mips64el", &src),
        ("i686", &ir),
        ("riscv32", &ir),
        ("armv7", &ir),
        ("ppc64", &src),
        ("x86_64", &ir),
    ] {
        let p = |name: &str| dir.path(&format!("{target}-{name}")).to_str().unwrap().to_string();
        let command = if file == &ir { vec!["ir", "build"] } else { vec!["cc"] };
        let build = |extra: &[&str], out: &str| {
            let mut args = command.clone();
            args.extend([file.to_str().unwrap(), "--target", target]);
            args.extend_from_slice(extra);
            args.extend(["-o", out]);
            done(&args)
        };
        build(&["--emit-relocs"], &p("kept"));
        build(&["--link-opt", "--emit-relocs"], &p("direct"));
        let report = done(&["link-opt", &p("kept"), "-o", &p("after")]);
        assert!(counts(&report).0 >= 1, "{target}: {report}");
        assert_eq!(std::fs::read(p("after")).unwrap(), std::fs::read(p("direct")).unwrap(), "{target}");
        // Again, from what it kept, in the order of a list.
        std::fs::write(p("order"), "main\nunused\n").unwrap();
        let report = done(&["link-opt", &p("after"), "--order-file", &p("order"), "-o", &p("listed")]);
        assert!(report.contains("order: list"), "{report}");
        if let Some(runner) = runner(target) {
            let want = run(&runner, Path::new(&p("kept")));
            assert_eq!(run(&runner, Path::new(&p("after"))), want, "{target}");
            assert_eq!(run(&runner, Path::new(&p("listed"))), want, "{target}");
        }
        // Without what the linker got, nothing can be done.
        build(&[], &p("plain"));
        let e = refused(&["link-opt", &p("plain"), "-o", &p("never")]);
        assert!(e.contains("--emit-relocs"), "{e}");
    }
}

/// The constructors of a table of `.ctors`, which run from its last to its
/// first, run so again however many times the executable is linked again.
#[test]
fn constructors_keep_their_order_when_linked_again() {
    let dir = TempDir::new("ctors");
    let step = |name: &str, n: u32| {
        format!(
            "fn @{name}() {{\nb0:\n  v0:ptr = addr @log\n  v1:i32 = load v0\n  v2:i32 = iconst 10\n  \
             v3:i32 = mul v1, v2\n  v4:i32 = iconst {n}\n  v5:i32 = add v3, v4\n  store v5, v0\n  ret\n}}\n"
        )
    };
    let text = format!(
        "data mut @log align 4 = zeroes 4\n\
         data mut @tab section \".ctors\" align 8 = zeroes 16 {{ 0: @a, 8: @b }}\n{}{}\
         export fn @main() -> i32 {{\nb0:\n  v0:ptr = addr @log\n  v1:i32 = load v0\n  ret v1\n}}\n",
        step("a", 1),
        step("b", 2)
    );
    let ir = dir.write("ctors.ry-ir", &text);
    for target in ["x86_64", "s390x"] {
        let p = |name: &str| dir.path(&format!("{target}-{name}")).to_str().unwrap().to_string();
        done(&["ir", "build", ir.to_str().unwrap(), "--target", target, "--emit-relocs", "-o", &p("0")]);
        for k in 0..3 {
            done(&["link-opt", &p(&k.to_string()), "-o", &p(&(k + 1).to_string())]);
        }
        let Some(runner) = runner(target) else { continue };
        for k in 0..4 {
            assert_eq!(run(&runner, Path::new(&p(&k.to_string()))).1, Some(21), "{target}: linked again {k} times");
        }
    }
}

/// The options apply where RYVEX links the executable itself.
#[test]
fn what_the_linker_of_ryvex_does_not_link_is_refused() {
    let dir = TempDir::new("refused");
    let src = dir.write("program.c", PROGRAM);
    let src = src.to_str().unwrap();
    let out = dir.path("out");
    let out = out.to_str().unwrap();
    let e = refused(&["cc", src, "-c", "--link-opt", "-o", out]);
    assert!(e.contains("-c writes an object"), "{e}");
    let e = refused(&["cc", src, "--target", "x86_64-windows", "--gc-sections", "-o", out]);
    assert!(e.contains("x86_64-windows"), "{e}");
    let e = refused(&["cc", src, "--order", "sideways", "-o", out]);
    assert!(e.contains("input, callgraph or profile"), "{e}");
    if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        // A program that uses the C library is linked by the C compiler of
        // the system, with tables of unwinding RYVEX would have to follow.
        let libc = dir.write("libc.c", "int puts(const char *);\nint main(void) { return puts(\"hi\") < 0; }\n");
        let e = refused(&["cc", libc.to_str().unwrap(), "--gc-sections", "-o", out]);
        assert!(e.contains("uses the C library"), "{e}");
        // Given as a C compiler passes it to its linker, the option goes to
        // the system's (`make CC="ryvex cc"`).
        done(&["cc", libc.to_str().unwrap(), "-Wl,--gc-sections", "-o", out]);
        let ran = std::process::Command::new(out).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "hi\n");
    }
    let ir = dir.write("m.ry-ir", "export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 0\n  ret v0\n}\n");
    let e = refused(&["ir", "build", ir.to_str().unwrap(), "--object", "--icf", "-o", out]);
    assert!(e.contains("--object"), "{e}");
}

/// i386, at a fixed address and in position-independent code, whose global
/// offset table the linker does without: two identical functions with tables
/// of jumps, which name themselves, are one, two that give their own
/// addresses are not.
#[test]
fn i686_with_and_without_pic() {
    let dir = TempDir::new("i686");
    let table = |name: &str| {
        let cases: String =
            (0..12).map(|k| format!("case {k}: g {}= {}; break;", "^+"[k % 2..][..1].to_owned(), 5 * k + 3)).collect();
        format!("int {name}(int x) {{ switch (x) {{ {cases} }} return g * 3; }}\n")
    };
    let text = format!(
        "int g; static int k = 5; extern int far[3]; int far[3] = {{ 1, 2, 3 }};\n\
         {}{}void *me(void) {{ return me; }}\nvoid *you(void) {{ return you; }}\n\
         int main(int argc, char **argv) {{\n  int s = 0;\n\
         for (int i = 0; i < 14; i++) s = s * 7 + ta(i + argc - 1) + tb(i);\n\
         k += argc; far[argc] += k; int *p = far;\n\
         if (me() == you()) return 101;\n  if (p[1] + k != 14) return 102;\n\
         return s & 63;\n}}\n",
        table("ta"),
        table("tb"),
    );
    let c = dir.write("t.c", &text);
    let c = c.to_str().unwrap();
    let mut seen = vec![];
    for options in [&[][..], &["-fPIC"], &["--icf"], &["-fPIC", "--icf"], &["-fPIC", "--icf", "--gc-sections"]] {
        for level in ["-O0", "-O2"] {
            let exe = dir.path("t");
            let mut args = vec!["cc", level, "-fno-inline", "--target", "i686", c, "-o", exe.to_str().unwrap()];
            args.extend(options);
            let report = done(&args);
            if options.contains(&"--icf") {
                assert_eq!(counts(&report).1, 1, "{args:?}: {report}");
            }
            if let Some(q) = runner("i686") {
                seen.push((run(&q, &exe), args.join(" ")));
            }
        }
    }
    // What the program computes.
    let (mut g, mut s) = (0i32, 0i32);
    let mut turn = |x: i32| {
        let n = 5 * x + 3;
        g = if x >= 12 {
            g
        } else if x % 2 == 0 {
            g ^ n
        } else {
            g + n
        };
        g * 3
    };
    for i in 0..14 {
        s = s.wrapping_mul(7).wrapping_add(turn(i)).wrapping_add(turn(i));
    }
    for (out, args) in &seen {
        assert_eq!(out.1, Some(s & 63), "{args}");
    }
}
