//! What the functions start with for a tracer: `-fpatchable-function-entry=`
//! and the attribute of the same name, on x86-64 and AArch64, and `-pg
//! -mfentry` on x86-64. The programs read the list of the addresses
//! themselves, as the kernel of Linux does, without a C library.
//!
//! A test whose tools are missing says so and is skipped, unless `CI` is
//! set: there it fails.

use std::path::PathBuf;
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-entries-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        Command::new(program).args(args).current_dir(&self.0).output().unwrap()
    }

    /// Runs what must succeed.
    fn made(&self, program: &str, args: &[&str]) {
        let out = self.run(program, args);
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ryvex(&self, args: &[&str]) {
        self.made(env!("CARGO_BIN_EXE_ryvex"), &[&["cc"], args].concat());
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tools: &[&str]) -> bool {
    let missing = tools.iter().find(|t| !Command::new(t).arg("--version").output().is_ok_and(|o| o.status.success()));
    if let Some(tool) = missing {
        if std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
            panic!("{tool} is not here (CI is set: every tool must be there)");
        }
        eprintln!("{tool}: skipped: not here");
    }
    missing.is_none()
}

/// What ends a program, on the two architectures.
const END: &str = r#"
__attribute__((noreturn)) static void end(int status) {
#ifdef __aarch64__
  register long x8 __asm__("x8") = 94, x0 __asm__("x0") = status;
  __asm__ volatile("svc 0" : : "r"(x8), "r"(x0));
#else
  __asm__ volatile("syscall" : : "a"(231L), "D"((long)status) : "rcx", "r11");
#endif
  for (;;) ;
}
"#;

/// Its status is 0 where the list holds the functions it should, in the
/// section of each, and their first instructions do nothing.
const LIST: &str = r#"
typedef unsigned char byte;
extern byte *__start___patchable_function_entries[], *__stop___patchable_function_entries[];
#ifdef __aarch64__
#define UNIT 4
static int nothing(const byte *p) { return *(const unsigned *)p == 0xd503201f; }
#else
#define UNIT 1
static int nothing(const byte *p) { return *p == 0x90 || *p == 0x66 && p[1] == 0x90; }
#endif
#define ALONE __attribute__((noinline))
ALONE int one(int x) { return x + 1; }
static ALONE __attribute__((patchable_function_entry(0))) int none(int x) { return x + 2; }
ALONE __attribute__((section("other"), patchable_function_entry(3, 1))) int two(int x) { return x + 3; }
inline ALONE int copy(int x) { return x + 4; }
extern int copy(int);
static int named(const byte *p, void *f, int before) { return p == (byte *)f - before * UNIT; }
__attribute__((patchable_function_entry(0, 0))) void _start(void) {
  int n = 0, found = 0, idle = 1;
  for (byte **p = __start___patchable_function_entries; p < __stop___patchable_function_entries; p++, n++) {
    found += named(*p, one, 2) + 16 * named(*p, copy, 2) + 256 * named(*p, two, 1);
    idle &= nothing(*p);
  }
  idle &= nothing((byte *)one) && !nothing((byte *)none);
  if (one(1) + none(1) + two(1) + copy(1) != 14) end(1);
  // `nothing`, `named` and `end` may be in the list, or be nowhere else than
  // where they are called.
  end(found != 0x111 ? 2 : !idle ? 3 : n < 3 || n > 6 ? 4 : 0);
}
"#;

#[test]
fn the_list_of_the_instructions_left_at_the_start() {
    if !have(&["qemu-aarch64", "ld.lld"]) {
        return;
    }
    let dir = TempDir::new("list");
    dir.write("a.c", &format!("{END}{LIST}"));
    for target in ["x86_64-linux-gnu", "aarch64-linux-gnu"] {
        for level in ["-O0", "-O1", "-O2", "-Os"] {
            // With the mark of a place that a call by a register may go to,
            // the instructions are after it.
            let triple = format!("--target={target}");
            let option = "-fpatchable-function-entry=4,2";
            let common = [&triple, level, option, "-ffreestanding", "-fno-stack-protector", "-c", "a.c", "-o", "a.o"];
            dir.ryvex(&common);
            // What nothing reaches is left out, and its address with it.
            dir.made("ld.lld", &["-z", "nostart-stop-gc", "--gc-sections", "a.o", "-o", "a"]);
            let out = if target.starts_with("x86") { dir.run("./a", &[]) } else { dir.run("qemu-aarch64", &["./a"]) };
            assert_eq!(out.status.code(), Some(0), "{target} {level}");
        }
    }
}

/// `__fentry__` is called first, but by the functions that are not to be
/// watched: here it counts.
#[test]
fn a_call_before_everything() {
    if !have(&["ld.lld"]) || !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        return;
    }
    let dir = TempDir::new("fentry");
    let program = r#"
int calls;
__asm__(".globl __fentry__\n__fentry__: incl calls(%rip)\n ret");
#define QUIET __attribute__((no_instrument_function, noinline))
__attribute__((noinline)) int sum(int a, int b, int c, int d, int e, int f, int g) { return a + b + c + d + e + f + g; }
QUIET int quiet(int a) { return a; }
__attribute__((noinline)) int in_turn(int n) { return n ? in_turn(n - 1) + 1 : quiet(0); }
QUIET void _start(void) {
  __asm__("and $-16, %rsp");
  int s = sum(1, 2, 3, 4, 5, 6, 7);
  int after = calls;
  end(s != 28 || after != 1 ? 1 : quiet(3) != 3 || calls != 1 ? 2 : 0);
}
"#;
    dir.write(
        "a.c",
        &format!("{}{program}", END.replace("static void", "__attribute__((no_instrument_function)) static void")),
    );
    for level in ["-O0", "-O2"] {
        for more in ["-fcf-protection=none", "-fcf-protection=branch"] {
            let options = ["-pg", "-mfentry", level, more, "-ffreestanding", "-fno-stack-protector"];
            dir.ryvex(&[&options[..], &["-c", "a.c", "-o", "a.o"]].concat());
            dir.made("ld.lld", &["a.o", "-o", "a"]);
            assert_eq!(dir.run("./a", &[]).status.code(), Some(0), "{level} {more}");
        }
    }
}

/// What cannot be done is refused, by its name.
#[test]
fn refused_where_it_is_not_there() {
    let dir = TempDir::new("refused");
    dir.write("a.c", "int f(int a) { return a; }\n");
    let refused = |options: &[&str]| {
        let out = dir.run(env!("CARGO_BIN_EXE_ryvex"), &[&["cc", "-c", "a.c", "-o", "a.o"], options].concat());
        assert!(!out.status.success(), "{options:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(refused(&["-pg"]).contains("-mfentry"));
    assert!(refused(&["-pg", "-mfentry", "--target=aarch64-linux-gnu"]).contains("x86-64"));
    assert!(refused(&["-fpatchable-function-entry=1,2"]).contains("how many instructions"));
    for target in ["riscv64-linux-gnu", "x86_64-windows-gnu", "aarch64-apple-darwin"] {
        let why = refused(&["-fpatchable-function-entry=2", &format!("--target={target}")]);
        assert!(why.contains("-fpatchable-function-entry"), "{target}: {why}");
    }
}
