//! The options that the distributions of Linux build their packages with, and
//! those that say how a program is watched: variables made a pattern,
//! registers made 0 before a return, functions that call when they begin and
//! end, `-fhardened`, the files of options of Fedora, `-save-temps`.

use std::path::PathBuf;
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-hardening-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have_gcc() -> bool {
    let found = cfg!(all(target_arch = "x86_64", target_os = "linux"))
        && Command::new("gcc").arg("--version").output().is_ok_and(|o| o.status.success());
    if !found && std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
        panic!("gcc is not here (CI is set: every tool must be there)");
    }
    if !found {
        eprintln!("gcc: skipped: not here");
    }
    found
}

fn build(dir: &TempDir, compiler: &str, args: &[&str]) {
    let mut command = Command::new(if compiler == "ryvex" { env!("CARGO_BIN_EXE_ryvex") } else { compiler });
    if compiler == "ryvex" {
        command.arg("cc");
    }
    let out = command.args(args).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "{compiler} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn run(dir: &TempDir, program: &str) -> Output {
    Command::new(dir.0.join(program)).current_dir(&dir.0).output().unwrap()
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Every byte of the variables without a value is that of GCC, but a `_Bool`,
/// which is 0, and one that says `uninitialized`.
#[test]
fn variables_made_a_pattern() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("pattern");
    dir.write(
        "a.c",
        r#"
#include <stdio.h>
#include <string.h>
#define HIDE(p) __asm__ volatile("" : : "r"(p) : "memory")
struct s { char c; long l[5]; double d; };
union u { int i; char c[30]; };
__attribute__((noinline)) void dirty(void) { char t[4096]; memset(t, 0x5a, sizeof t); HIDE(t); }
__attribute__((noinline)) int all(const void *p, size_t n) {
  int k = 0; for (size_t i = 0; i < n; i++) k += ((const unsigned char *)p)[i] != 0xfe; return k;
}
__attribute__((noinline)) int fixed(void) {
  int i; float f; struct s s; union u u; char a[300]; volatile short v; void *p; _Bool b; int given = 5;
  HIDE(&i); HIDE(&f); HIDE(&s); HIDE(&u); HIDE(a); HIDE(&p); HIDE(&b); HIDE(&given);
  int bad = all(&i, sizeof i) + all(&f, sizeof f) + all(&s, sizeof s) + all(&u, sizeof u) + all(a, sizeof a);
  for (int turn = 0; turn < 2; turn++) { long in; HIDE(&in); bad += in != (long)0xfefefefefefefefe; in = 7; HIDE(&in); }
  return bad + (v != (short)0xfefe) + all(&p, sizeof p) + (b != 0) + (given != 5);
}
__attribute__((noinline)) int in_register(int n) { unsigned x; if (n > 100) x = n; return x == 0xfefefefe; }
__attribute__((noinline)) int sized(int n) {
  int a[n]; char *m = __builtin_alloca(n * 3);
  HIDE(a); HIDE(m);
  return all(a, sizeof a) + all(m, n * 3);
}
__attribute__((noinline)) int left(void) { __attribute__((uninitialized)) char a[300]; HIDE(a); return all(a, 300); }
int main(void) {
  dirty(); int x = fixed(); dirty(); int y = sized(40); dirty(); int z = left();
  printf("%d %d %d %d\n", x, y, z > 200, in_register(1));
}
"#,
    );
    for level in ["-O0", "-O1", "-O2"] {
        build(&dir, "ryvex", &[level, "-ftrivial-auto-var-init=pattern", "a.c", "-o", "a"]);
        assert_eq!(text(&run(&dir, "a")), "0 0 1 1\n", "{level}");
    }
}

/// `-finstrument-functions`: the same calls as with GCC, in the same order,
/// on every way out, with the address of the function and that of its
/// return.
#[test]
fn functions_that_call_when_they_begin_and_end() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("instrumented");
    dir.write(
        "a.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
#define ALONE __attribute__((noinline))
#define NOT __attribute__((no_instrument_function))
struct big { long l[6]; };
int main(void);
ALONE static int many(int n) { switch (n) { case 0: return 10; case 1: goto out; default: break; }
  for (int i = 0; ; i++) if (i * i > n) return i;
out: return 11; }
ALONE static void nothing(int n) { if (n) return; }
ALONE static struct big whole(int n) { struct big b = {{n, 1, 2, 3, 4, 5}}; return b; }
ALONE static double sized(int n) { double a[n]; for (int i = 0; i < n; i++) a[i] = i; return a[n - 1]; }
ALONE static int down(int n) { return n ? down(n - 1) + 1 : 0; }
ALONE NOT static int quiet(int n) { return n * 3; }
static inline NOT ALONE int before(int n) { return n - 1; }
ALONE static void back(void **at) { *at = __builtin_return_address(0); }
static void *last;
NOT static const char *name(void *f) {
  return f == (void *)many ? "many" : f == (void *)nothing ? "nothing" : f == (void *)whole ? "whole"
    : f == (void *)sized ? "sized" : f == (void *)down ? "down" : f == (void *)back ? "back"
    : f == (void *)main ? "main" : "?";
}
NOT void __cyg_profile_func_enter(void *f, void *from) { printf("> %s\n", name(f)); if (f != (void *)main) last = from; }
NOT void __cyg_profile_func_exit(void *f, void *from) { printf("< %s %d\n", name(f), from == last); }
int main(void) {
  int s = many(0) + many(1) + many(50) + quiet(4) + before(5) + down(2);
  nothing(0); nothing(1);
  void *at; back(&at);
  printf("%d %d\n", s, at == last);
  struct big b = whole(9);
  printf("%ld %g\n", b.l[0] + b.l[5], sized(6));
  if (s) exit(3);
  return 0;
}
"#,
    );
    for level in ["-O0", "-O2"] {
        let args = [level, "-finstrument-functions", "a.c", "-o"];
        build(&dir, "gcc", &[&args[..], &["wanted"]].concat());
        build(&dir, "ryvex", &[&args[..], &["got"]].concat());
        let (wanted, got) = (run(&dir, "wanted"), run(&dir, "got"));
        assert!(text(&wanted).lines().count() > 20);
        assert_eq!((text(&got), got.status.code()), (text(&wanted), wanted.status.code()), "{level}");
    }
}

/// `-fzero-call-used-regs=`: what a function computed is in no register that
/// its caller may read, but its result.
#[test]
#[cfg(target_arch = "x86_64")]
fn registers_made_zero_before_a_return() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("zero-registers");
    dir.write(
        "f.c",
        r#"
long mix(long a, long b, long c) { return (a * b + c) ^ (a >> 3); }
void put(long *p, long a, long b) { *p = a / (b | 1); }
__int128 wide(__int128 a, __int128 b) { return a * b; }
long early(long a, long b, long c) { if (a > b) return c; return mix(a, b, c) + a; }
"#,
    );
    // Calls `f` with every register it may change set, and gives them after.
    dir.write(
        "main.c",
        r#"
#include <stdio.h>
extern void mix(void), put(void), wide(void), early(void);
static long out;
static unsigned long after[9];
__attribute__((noinline)) static void call(void (*f)(void), long a, long b, long c, long d) {
  __asm__ volatile(
    "movq %5, %%rbx\n\tmovq $-1, %%rax\n\tmovq %%rax, %%r8\n\tmovq %%rax, %%r9\n\tmovq %%rax, %%r10\n\t"
    "movq %%rax, %%r11\n\tsubq $128, %%rsp\n\tcall *%0\n\taddq $128, %%rsp\n\t"
    "movq %%rax, (%%rbx)\n\tmovq %%rcx, 8(%%rbx)\n\tmovq %%rdx, 16(%%rbx)\n\tmovq %%rsi, 24(%%rbx)\n\t"
    "movq %%rdi, 32(%%rbx)\n\tmovq %%r8, 40(%%rbx)\n\tmovq %%r9, 48(%%rbx)\n\tmovq %%r10, 56(%%rbx)\n\t"
    "movq %%r11, 64(%%rbx)"
    : "+r"(f), "+D"(a), "+S"(b), "+d"(c), "+c"(d) : "r"(after)
    : "rax", "rbx", "r8", "r9", "r10", "r11", "memory", "cc");
}
int main(void) {
  void (*all[])(void) = {mix, put, wide, early};
  for (int k = 0; k < 4; k++) {
    if (k == 1) call(all[k], (long)&out, 900, 7, -1); else call(all[k], 100, 9, 77, -1);
    /* rax, but of put; rdx, of wide: the result. */
    for (int i = 0; i < 9; i++) {
      int result = i == 0 && k != 1 || i == 2 && k == 2;
      printf("%c", result ? 'r' : after[i] == 0 ? '0' : after[i] == -1ul ? '.' : 'x');
    }
    printf(" %ld\n", k == 1 ? out : (long)after[0]);
  }
}
"#,
    );
    for level in ["-O0", "-O2"] {
        let mut outs = vec![];
        for choice in ["skip", "used-gpr", "used-gpr-arg", "all-gpr"] {
            let option = format!("-fzero-call-used-regs={choice}");
            build(&dir, "ryvex", &["-c", level, &option, "f.c", "-o", "f.o"]);
            build(&dir, "gcc", &["-no-pie", "main.c", "f.o", "-o", "a"]);
            outs.push(text(&run(&dir, "a")));
        }
        let results = |out: &str| out.lines().map(|l| l.split(' ').nth(1).unwrap().to_string()).collect::<Vec<_>>();
        for out in &outs {
            assert_eq!(results(out), results(&outs[0]), "{level}");
        }
        assert!(outs[0].contains('x'), "{level}: something is left without the option: {}", outs[0]);
        assert!(!outs[1].contains('x'), "{level}: {}", outs[1]);
        // The six of the arguments, rax and r10, r11 left out.
        assert!(outs[2].lines().all(|l| !l[1..7].contains('x')), "{level}: {}", outs[2]);
        assert!(outs[3].lines().all(|l| l[..9].chars().all(|c| matches!(c, 'r' | '0'))), "{level}: {}", outs[3]);
    }
    // `xor ecx, ecx; xor edx, edx` and `mov w1, 0; mov w2, 0`, by their bytes.
    dir.write("g.c", "int g(int a, int b, int c) { return a * b + c; }\n");
    for (target, zeros) in
        [("i686-linux-gnu", "0x31,0xc9,0x31,0xd2"), ("aarch64-linux-gnu", ".inst\t0x52800001\n\t.inst\t0x52800002")]
    {
        let target = format!("--target={target}");
        for (choice, there) in [("used-gpr", true), ("skip", false)] {
            let option = format!("-fzero-call-used-regs={choice}");
            build(&dir, "ryvex", &["-S", "-O2", &target, &option, "g.c", "-o", "g.s"]);
            let assembly = std::fs::read_to_string(dir.0.join("g.s")).unwrap();
            assert_eq!(assembly.contains(zeros), there, "{target} {choice}: {assembly}");
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(["cc", "-c", "--target=riscv64-linux-gnu", "-fzero-call-used-regs=used-gpr", "f.c"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("riscv64"));
}

/// `-fhardened` and the files of options of Fedora make an executable of
/// position whose buffers are checked.
#[test]
fn programs_hardened_as_the_distributions_do() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("hardened");
    dir.write(
        "a.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
__attribute__((noinline)) int left(void) { int t[8]; __asm__ volatile("" : : "r"(t) : "memory"); return t[3]; }
int main(int argc, char **argv) {
  char b[8]; printf("%d\n", left()); fflush(stdout);
  memset(b, 'a', argc > 1 ? atoi(argv[1]) : 8); __asm__ volatile("" : : "r"(b) : "memory");
  return b[0] != 'a';
}
"#,
    );
    let kind = |name: &str| std::fs::read(dir.0.join(name)).unwrap()[16];
    build(&dir, "ryvex", &["-O2", "-fhardened", "a.c", "-o", "hard"]);
    assert_eq!((kind("hard"), text(&run(&dir, "hard"))), (3, "0\n".to_string()));
    let over = Command::new(dir.0.join("hard")).arg("30").output().unwrap();
    assert!(over.status.code().is_none(), "stopped by the check of the buffer");
    // What the command says wins.
    build(&dir, "ryvex", &["-fno-pie", "-no-pie", "-O2", "-fhardened", "a.c", "-o", "fixed"]);
    assert_eq!(kind("fixed"), 2);
    let specs = ["cc1", "ld"].map(|n| format!("-specs=/usr/lib/rpm/redhat/redhat-hardened-{n}"));
    let annobin = "-specs=/usr/lib/rpm/redhat/redhat-annobin-cc1";
    build(&dir, "ryvex", &["-O2", &specs[0], annobin, "-c", "a.c", "-o", "a.o"]);
    build(&dir, "ryvex", &["-O2", &specs[0], &specs[1], annobin, "a.o", "-o", "packaged"]);
    assert_eq!((kind("packaged"), run(&dir, "packaged").status.code()), (3, Some(0)));
}

/// `-save-temps`: the text after the preprocessor and the assembly are kept,
/// and each makes the same program.
#[test]
fn what_the_compilation_goes_through_is_kept() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("save-temps");
    dir.write("a.c", "#include \"b.h\"\nint main(void) { return THREE + two(); }\n");
    dir.write("b.h", "#define THREE 3\nint two(void);\n");
    dir.write("two.c", "int two(void) { return 2; }\n");
    std::fs::create_dir(dir.0.join("out")).unwrap();
    let there = |name: &str| dir.0.join(name).exists();
    build(&dir, "ryvex", &["-O2", "-save-temps", "-MD", "a.c", "two.c", "-o", "out/both"]);
    for name in ["a.i", "a.s", "a.o", "two.i", "two.s", "two.o"] {
        assert!(there(name), "{name}");
    }
    assert_eq!(run(&dir, "out/both").status.code(), Some(5));
    build(&dir, "ryvex", &["a.s", "two.i", "-o", "again"]);
    assert_eq!(run(&dir, "again").status.code(), Some(5));
    build(&dir, "ryvex", &["-c", "-save-temps=obj", "two.c", "-o", "out/deux.o"]);
    assert!(there("out/two.i") && there("out/two.s") && there("out/deux.o") && !there("out/two.o"));
}
