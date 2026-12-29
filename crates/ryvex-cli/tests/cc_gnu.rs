//! What GNU C has beyond the standard and clang, by `ryvex cc`: each program
//! of `tests/gnu` prints what it prints built by GCC, at every level.
//!
//! A test whose tools are missing says so and is skipped, unless `CI` is
//! set: there it fails.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-gnu-{name}-{}", std::process::id()));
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

/// Whether this machine runs the programs of the tests, and has GCC.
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

fn source(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gnu").join(name).display().to_string()
}

/// `ryvex cc` with these arguments in a directory: whether it succeeds, and
/// what it says.
fn ryvex(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Builds with RYVEX or with GCC what must build.
fn build(dir: &TempDir, compiler: &str, args: &[&str]) {
    let (done, said) = if compiler == "ryvex" {
        ryvex(dir, args)
    } else {
        let out = Command::new(compiler).arg("-w").args(args).current_dir(&dir.0).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    assert!(done, "{compiler} {args:?}: {said}");
}

fn run(dir: &TempDir, program: &str, args: &[&str]) -> Output {
    Command::new(dir.0.join(program)).args(args).current_dir(&dir.0).output().unwrap()
}

/// Refused, with this in the message.
fn refused(dir: &TempDir, text: &str, args: &[&str], message: &str) {
    dir.write("refused.c", text);
    let (done, said) = ryvex(dir, &[&["-c", "refused.c", "-o", "refused.o"], args].concat());
    assert!(!done && said.contains(message), "{text}\nwants {message:?}, says: {said}");
}

fn accepted(dir: &TempDir, text: &str, args: &[&str]) {
    dir.write("accepted.c", text);
    build(dir, "ryvex", &[&["-c", "accepted.c", "-o", "accepted.o"], args].concat());
}

/// The program `tests/gnu/NAME.c` prints what it prints built by GCC.
fn as_with_gcc(name: &str, libraries: &[&str]) {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new(name);
    let file = source(&format!("{name}.c"));
    build(&dir, "gcc", &[&["-O2", &file, "-o", "gcc"], libraries].concat());
    let want = run(&dir, "gcc", &[]);
    assert!(want.status.success());
    for options in [&["-O0"][..], &["-O1"], &["-O2"], &["-O2", "-g"], &["-O0", "-g"]] {
        build(&dir, "ryvex", &[options, &[&file, "-o", "ryvex"], libraries].concat());
        let got = run(&dir, "ryvex", &[]);
        assert_eq!(String::from_utf8_lossy(&got.stdout), String::from_utf8_lossy(&want.stdout), "{options:?}");
        assert!(got.status.success());
    }
}

#[test]
fn variable_arguments_handed_whole() {
    as_with_gcc("pack", &[]);
}

/// `__float128`, and the types of TS 18661-3 with the functions of glibc.
#[test]
fn floats_of_128_bits() {
    as_with_gcc("float128", &[]);
    as_with_gcc("float_types", &["-lm"]);
}

/// Functions of RYVEX on `__float128` called by GCC, and the other way.
#[test]
fn floats_of_128_bits_between_compilers() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("float128-sides");
    let file = source("float128.c");
    build(&dir, "gcc", &["-O2", &file, "-o", "gcc"]);
    let want = run(&dir, "gcc", &[]);
    for level in ["-O0", "-O2"] {
        for (one, other) in [("ryvex", "gcc"), ("gcc", "ryvex")] {
            build(&dir, one, &[level, "-DSIDE=1", "-c", &file, "-o", "functions.o"]);
            build(&dir, other, &[level, "-DSIDE=2", "-c", &file, "-o", "main.o"]);
            build(&dir, "gcc", &["functions.o", "main.o", "-o", "sides"]);
            let got = run(&dir, "sides", &[]);
            let what = format!("the functions by {one}, the program by {other}, {level}");
            assert_eq!(String::from_utf8_lossy(&got.stdout), String::from_utf8_lossy(&want.stdout), "{what}");
        }
    }
}

/// Where no type of 128 bits has its functions, it is refused by its name.
#[test]
fn floats_of_128_bits_where_they_are_not() {
    let dir = TempDir::new("float128-refused");
    refused(&dir, "__float128 x;\n", &["--target=i686-linux-gnu"], "__float128");
    accepted(&dir, "__float128 x = 1.5Q; _Float32 y = 1; _Float64x z = 2.5f64x;\n", &[]);
}

#[test]
fn variable_arguments_handed_whole_where_they_cannot_be() {
    let dir = TempDir::new("pack-refused");
    let head = "int printf(const char *, ...);\nstatic inline __attribute__((always_inline)) int f(const char *s, ...)";
    let whole = "uses its variable arguments as a whole: it can only be called, by its name";
    let to = format!("{head} {{ return printf(s, __builtin_va_arg_pack()); }}\n");
    refused(&dir, &format!("{to}int (*p)(const char *, ...) = f;\n"), &[], whole);
    refused(&dir, &format!("{to}void *g(void) {{ return f; }}\n"), &[], whole);
    let last = "'__builtin_va_arg_pack()' is only the last argument of a call, a variable one";
    let called = |body: &str| format!("{head} {{ {body} }}\nint g(void) {{ return f(\"\", 1); }}\n");
    refused(&dir, &called("return printf(s, __builtin_va_arg_pack(), 1);"), &[], last);
    refused(&dir, &called("return __builtin_va_arg_pack();"), &[], last);
    refused(&dir, &called("int h(int); return h(__builtin_va_arg_pack());"), &[], last);
    let start = "__builtin_va_list a; __builtin_va_start(a, s); return __builtin_va_arg_pack_len();";
    refused(&dir, &called(start), &[], "va_start in a function that uses its variable arguments as a whole");
    refused(&dir, "int f(int a) { return __builtin_va_arg_pack_len(); }\n", &[], "without variable arguments");
    let alone = "int f(int a, ...) { return __builtin_va_arg_pack_len(); }\n";
    refused(&dir, alone, &[], "is for a function every call of which is inlined");
    refused(&dir, &called("return f(s, 1, __builtin_va_arg_pack());"), &[], "too many calls of 'f'");
    accepted(&dir, &called("return f(s, __builtin_va_arg_pack());"), &[]);
}

/// A call of a function with the attribute `error` is refused when the
/// optimizer leaves it.
#[test]
fn calls_that_must_go() {
    let dir = TempDir::new("error");
    let head = "void bad(void) __attribute__((error(\"must go\")));\n";
    let message = "error: call to 'bad' declared with 'error' attribute: must go";
    let check = "static inline __attribute__((always_inline)) int check(int n) { if (n > 4) bad(); return n; }\n";
    for level in ["-O0", "-O1", "-O2"] {
        refused(&dir, &format!("{head}void f(void) {{ bad(); }}\n"), &[level], &format!("refused.c:2:16: {message}"));
        accepted(&dir, &format!("{head}void f(void) {{ if (0) bad(); }}\n"), &[level]);
        accepted(&dir, &format!("{head}void f(void) {{ if (sizeof(int) != 4) bad(); }}\n"), &[level]);
        accepted(&dir, &format!("{head}static inline void f(void) {{ bad(); }}\n"), &[level]);
        refused(&dir, &format!("{head}{check}int f(void) {{ return check(5); }}\n"), &[level], message);
        refused(&dir, &format!("{head}{check}int f(int n) {{ return check(n); }}\n"), &[level], message);
        if level != "-O0" {
            accepted(&dir, &format!("{head}{check}int f(void) {{ return check(4); }}\n"), &[level]);
        }
    }
}

/// `_FORTIFY_SOURCE` with the headers of the C library of this machine: the
/// calls within their objects do what they do, and those past them stop the
/// program where GCC's stop it. (`stpcpy` after another: GCC follows its
/// result, RYVEX does not.)
#[test]
fn fortified_calls() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("fortify");
    let mut stopped = [0, 0];
    for (i, define) in ["-D_FORTIFY_SOURCE=2", "-D_FORTIFY_SOURCE=3"].into_iter().enumerate() {
        build(&dir, "gcc", &["-O2", define, &source("fortify.c"), "-o", "gcc"]);
        for level in ["-O1", "-O2"] {
            build(&dir, "ryvex", &[level, define, &source("fortify.c"), "-o", "ryvex"]);
            for case in 0..16 {
                let case = case.to_string();
                let (want, got) = (run(&dir, "gcc", &[&case]), run(&dir, "ryvex", &[&case]));
                assert!(want.status.success() && got.status.success(), "{define} {level}, case {case}: {got:?}");
                assert_eq!(got.stdout, want.stdout, "{define} {level}, case {case}");
                let (want, got) = (run(&dir, "gcc", &[&case, "past"]), run(&dir, "ryvex", &[&case, "past"]));
                let caught = !got.status.success();
                assert!(caught == !want.status.success() || case == "14", "{define} {level}, case {case}: {got:?}");
                if caught {
                    let said = String::from_utf8_lossy(&got.stderr).into_owned();
                    assert!(said.contains("***"), "{define} {level}, case {case}: {said}");
                    stopped[i] += 1;
                }
            }
        }
        let open = |args: &str| format!("#include <fcntl.h>\nint f(const char *p) {{ return open({args}); }}\n");
        for level in ["-O1", "-O2"] {
            refused(&dir, &open("p, O_CREAT"), &[level, define], "in second argument needs 3 arguments");
            refused(&dir, &open("p, O_RDONLY, 0, 0"), &[level, define], "either with 2 or 3 arguments, not more");
            accepted(&dir, &open("p, O_CREAT, 0600"), &[level, define]);
            accepted(&dir, &open("p, O_RDONLY"), &[level, define]);
        }
    }
    // The level 3 sees the objects whose size the program computes.
    assert!(stopped[1] > stopped[0], "{stopped:?}");
}

/// The options the packages of Ubuntu are built with: with them glibc has
/// inline definitions of `pread` and of `pread64`, one symbol of the object
/// (`pread64`), and of others.
#[test]
fn two_names_of_one_function() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("two-names");
    dir.write(
        "a.c",
        "#include <fcntl.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
         int main(void) {\n  char a[4] = {0}, b[4] = {0};\n  int f = open(\"a.c\", O_RDONLY);\n  \
         if (pread(f, a, 3, 1) != 3 || pread64(f, b, 3, 10) != 3) return 1;\n  \
         printf(\"%s %s\\n\", a, b);\n  volatile size_t n = 9;\n  fflush(stdout);\n  \
         return pread(f, a, n, 0) == 0;\n}\n",
    );
    let options = ["-D_GNU_SOURCE", "-D_FILE_OFFSET_BITS=64", "-D_FORTIFY_SOURCE=2", "-g", "-O2", "a.c", "-o", "a"];
    for compiler in ["ryvex", "gcc"] {
        build(&dir, compiler, &options);
        let ran = run(&dir, "a", &[]);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "inc fcn\n", "{compiler}");
        // The buffer has 4 bytes, not 9: the program is stopped.
        assert_eq!(ran.status.code(), None, "{compiler}");
    }
    // The same name twice is still refused.
    let twice = "extern inline __attribute__((gnu_inline)) int f(void) { return 1; }\n";
    refused(&dir, &twice.repeat(2), &["-c"], "redefinition of 'f'");
}

/// `-ftrivial-auto-var-init=zero`: what the functions before left on the
/// stack is seen in no variable, but in those that say `uninitialized`.
#[test]
fn variables_made_zero() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("made-zero");
    dir.write(
        "a.c",
        r#"
#include <alloca.h>
#include <stdio.h>
#include <string.h>
#define HIDE(p) __asm__ volatile("" : : "r"(p) : "memory")
struct s { char c; long l[5]; double d; };
__attribute__((noinline)) void dirty(void) { char t[4096]; memset(t, 0x5a, sizeof t); HIDE(t); }
__attribute__((noinline)) int not_zero(const void *p, size_t n) {
  int k = 0; for (size_t i = 0; i < n; i++) k += ((const char *)p)[i] != 0; return k;
}
__attribute__((noinline)) int fixed(void) {
  int i; long double x; struct s s; char a[300]; volatile short v; void *p; _Complex float z;
  HIDE(&i); HIDE(&s); HIDE(a); HIDE(&p); HIDE(&z);
  for (int turn = 0; turn < 2; turn++) { long in; HIDE(&in); if (in) return 9; in = 7; HIDE(&in); }
  return i + (x != 0) + not_zero(&s, sizeof s) + not_zero(a, sizeof a) + v + (p != 0) + not_zero(&z, sizeof z);
}
__attribute__((noinline)) int sized(int n) {
  int a[n]; char *m = alloca(n * 3), *b = __builtin_alloca(n);
  HIDE(a); HIDE(m); HIDE(b);
  return not_zero(a, sizeof a) + not_zero(m, n * 3) + not_zero(b, n);
}
__attribute__((noinline)) int left(void) { __attribute__((uninitialized)) char a[300]; HIDE(a); return not_zero(a, 300); }
int main(void) {
  dirty(); int x = fixed(); dirty(); int y = sized(40); dirty(); int z = left();
  printf("%d %d %d\n", x, y, z > 200);
}
"#,
    );
    for level in ["-O0", "-O1", "-O2"] {
        build(&dir, "ryvex", &[level, "-ftrivial-auto-var-init=zero", "a.c", "-o", "a"]);
        let ran = run(&dir, "a", &[]);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "0 0 1\n", "{level}");
    }
    build(&dir, "ryvex", &["-O0", "a.c", "-o", "a"]);
    assert_ne!(String::from_utf8_lossy(&run(&dir, "a", &[]).stdout), "0 0 1\n", "without the option");
}

/// `-fstack-clash-protection`: functions with large frames, near the end of
/// a stack, stop at the guard page of 4096 bytes instead of writing in the
/// memory below it.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_guard_page_is_never_passed() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("guard");
    dir.write(
        "a.c",
        r#"
#define _GNU_SOURCE
#include <alloca.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#define BELOW (1 << 20)
#define STACK (1 << 18)
static char *low;
static sigjmp_buf back;
static volatile int stopped;
#define HIDE(p) __asm__ volatile("" : : "r"(p) : "memory")
/* Each writes at the bottom of its frame alone. */
#define FRAME(n) __attribute__((noinline)) int f##n(int k) { char t[n]; HIDE(t); t[k] = 1; HIDE(t); return t[k]; }
FRAME(4096) FRAME(5000) FRAME(16384) FRAME(20480) FRAME(65536) FRAME(300000)
__attribute__((noinline)) int fa(int k) { char *t = alloca(300000 + k); HIDE(t); t[k] = 1; HIDE(t); return t[k]; }
static int (*const all[])(int) = {f4096, f5000, f16384, f20480, f65536, f300000, fa};
static void fault(int s, siginfo_t *i, void *c) {
  char *at = i->si_addr;
  stopped = at >= low + BELOW && at < low + BELOW + 4096 ? 1 : 2;
  siglongjmp(back, s);
}
/* Goes down to the end of the stack in small steps, then calls f. */
__attribute__((noinline)) int down(int (*f)(int), int n) {
  volatile char t[200]; t[0] = n;
  if (f(0) != 1) return 9;
  return down(f, n + 1) + t[0];
}
static void *run(void *p) {
  static char alt[65536];
  stack_t s = {.ss_sp = alt, .ss_size = sizeof alt};
  sigaltstack(&s, 0);
  for (int i = 0; i < 7; i++) {
    stopped = 0;
    if (!sigsetjmp(back, 1)) down(all[i], 0);
    int written = 0;
    for (int k = 0; k < BELOW; k++) written += low[k];
    memset(low, 0, BELOW);
    printf("%d%s ", stopped, written ? "!" : "");
  }
  puts("");
  return 0;
}
int main(void) {
  struct sigaction a = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO | SA_ONSTACK};
  sigaction(SIGSEGV, &a, 0);
  low = mmap(0, BELOW + 4096 + STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(low + BELOW, 4096, PROT_NONE);
  pthread_attr_t at; pthread_t t;
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, low + BELOW + 4096, STACK);
  pthread_create(&t, &at, run, 0);
  pthread_join(t, 0);
}
"#,
    );
    for level in ["-O0", "-O2", "-O2 -fno-omit-frame-pointer"] {
        let mut options: Vec<&str> = level.split(' ').collect();
        options.extend(["-fstack-clash-protection", "a.c", "-o", "a", "-pthread"]);
        build(&dir, "ryvex", &options);
        let ran = run(&dir, "a", &[]);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "1 1 1 1 1 1 1 \n", "{level}");
    }
    build(&dir, "ryvex", &["-O2", "a.c", "-o", "a", "-pthread"]);
    let without = String::from_utf8_lossy(&run(&dir, "a", &[]).stdout).into_owned();
    assert!(without.contains('!'), "the guard page is passed without the option: {without}");
}

/// The code of a kernel: no register of SSE in it, whose values are those
/// of the program interrupted, and an error where a float is computed.
#[test]
fn code_without_sse() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("no-sse");
    dir.write(
        "a.c",
        r#"
#include <stdarg.h>
struct s { long a[9]; };
void copy(struct s *a, const struct s *b) { *a = *b; }
void clear(struct s *a) { *a = (struct s){0}; }
void ones(unsigned *a) { for (int i = 0; i < 64; i++) a[i]++; }
long sum(const int *a, int n) { long s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
long all(int n, ...) {
  va_list l; long s = 0; va_start(l, n);
  while (n--) s = s * 10 + va_arg(l, int);
  va_end(l); return s;
}
#ifdef __SSE2__
#error SSE2
#endif
"#,
    );
    dir.write(
        "main.c",
        r#"
#include <stdio.h>
struct s { long a[9]; };
void copy(struct s *, const struct s *); void clear(struct s *); void ones(unsigned *);
long sum(const int *, int); long all(int, ...);
int main(void) {
  struct s x = {{1, 2, 3, 4, 5, 6, 7, 8, 9}}, y; unsigned u[64] = {41}; int v[50];
  copy(&y, &x); clear(&x); ones(u); for (int i = 0; i < 50; i++) v[i] = i - 9;
  printf("%ld %ld %u %u %ld %ld\n", y.a[8], x.a[8], u[0], u[63], sum(v, 50), all(8, 1, 2, 3, 4, 5, 6, 7, 8));
}
"#,
    );
    // Where the kernels are, at the end of the addresses.
    dir.write(
        "high.c",
        "extern int e[], f(int); static int s[9]; int (*p(void))(int) { return f; }\n\
         int g(int i) { return e[i] + s[i]; } void _start(void) { s[2] = f(1); }\n",
    );
    dir.write("other.c", "int e[9]; int f(int x) { return e[x]; }\n");
    #[cfg(target_arch = "x86_64")]
    {
        for file in ["high.c", "other.c"] {
            build(&dir, "ryvex", &["-O2", "-mcmodel=kernel", "-mno-red-zone", "-mno-sse", "-c", file]);
        }
        let place = ["-nostdlib", "-static", "-no-pie", "-Wl,-Ttext=0xffffffff81000000"];
        build(&dir, "gcc", &[&place[..], &["high.o", "other.o", "-o", "high"]].concat());
    }
    dir.write("f.c", "double half(double x) { return x / 2; }\n");
    dir.write("t.c", "__attribute__((target(\"general-regs-only\"))) void f(double *p) { *p += 1; }\n");
    for level in ["-O0", "-O1", "-O2"] {
        build(&dir, "ryvex", &[level, "--target=x86_64-linux-gnu", "-mno-sse", "-c", "a.c", "-o", "a.o"]);
        let code = Command::new("objdump").args(["-d", "a.o"]).current_dir(&dir.0).output().unwrap();
        let code = String::from_utf8_lossy(&code.stdout).into_owned();
        assert!(code.contains("<sum>") && !code.contains("%xmm") && !code.contains("%st"), "{level}: {code}");
        #[cfg(target_arch = "x86_64")]
        {
            build(&dir, "gcc", &["main.c", "a.o", "-o", "a"]);
            let ran = run(&dir, "a", &[]);
            assert_eq!(String::from_utf8_lossy(&ran.stdout), "9 0 42 1 775 12345678\n", "{level}");
        }
        for (file, option) in [("f.c", "-mgeneral-regs-only"), ("t.c", "-Wall")] {
            let (fine, e) = ryvex(&dir, &[level, "--target=x86_64-linux-gnu", option, "-c", file, "-o", "f.o"]);
            assert!(!fine && e.contains("registers that its options exclude"), "{e}");
        }
    }
}

/// `ifunc`: objects of RYVEX and of GCC, each calling the other's, in
/// executables of fixed address and of position, static ones, and through a
/// shared library.
/// `wchar_t` of 16 bits (`-fshort-wchar`), whose strings a program of EFI
/// gives to its firmware, and the macros alone of a file (`-imacros`).
#[test]
fn short_wchar_and_the_macros_of_a_file() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("wchar");
    dir.write("m.h", "#pragma once\n#define TWICE(x) ((x) * 2)\nint not_here(void) { return syntax error; }\n");
    dir.write("i.h", "enum { SEEN = TWICE(4) };\n");
    dir.write(
        "w.c",
        r#"#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
static const wchar_t text[] = L"a\u00e9\u20ac\U0001f600";
static const wchar_t *const both = L"x" L"yz";
int main(void) {
    printf("%zu %zu %d %d %lld %d\n", sizeof(wchar_t), sizeof L"abc", (wchar_t)-1 > 0, L'\xffff' > 0,
           (long long)__WCHAR_MAX__, SEEN);
    for (size_t i = 0; i < sizeof text / sizeof *text; i++) printf("%x ", text[i]);
    printf("%d %d\n", both[2], _Generic(L'a', unsigned short: 1, int: 2, default: 3));
}
"#,
    );
    for wide in ["-fno-short-wchar", "-fshort-wchar"] {
        let options = [wide, "-w", "-include", "i.h", "-imacros", "m.h", "w.c", "-o"];
        build(&dir, "gcc", &[&options[..], &["wanted"]].concat());
        let wanted = run(&dir, "wanted", &[]);
        for level in ["-O0", "-O2"] {
            build(&dir, "ryvex", &[&options[..], &["w", level]].concat());
            assert_eq!(run(&dir, "w", &[]), wanted, "{wide} {level}");
        }
    }
}

#[test]
fn functions_the_loader_chooses() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("ifunc");
    let (chosen, uses) = (source("ifunc.c"), source("ifunc_uses.c"));
    let want = "6 22 18\n6 3 11 77\n20 11 22\n1\n";
    let mut programs = 0;
    for level in ["-O0", "-O2"] {
        for (position, links) in [
            ("-fno-pic", &["-no-pie", "-static"][..]),
            ("-fPIC", &["-pie", "-no-pie", "-static", "-static-pie", "-shared"]),
            ("-fPIE", &["-pie", "-static"]),
        ] {
            for compiler in ["ryvex", "gcc"] {
                build(&dir, compiler, &[level, position, "-c", &chosen, "-o", &format!("chosen.{compiler}.o")]);
                build(&dir, compiler, &[level, position, "-c", &uses, "-o", &format!("uses.{compiler}.o")]);
            }
            for link in links {
                for (by, from) in [("ryvex", "ryvex"), ("ryvex", "gcc"), ("gcc", "ryvex")] {
                    let (chosen, uses) = (format!("chosen.{by}.o"), format!("uses.{from}.o"));
                    if *link == "-shared" {
                        build(&dir, "gcc", &["-shared", &chosen, "-o", "libchosen.so"]);
                        build(&dir, "gcc", &[&uses, "./libchosen.so", "-Wl,-rpath,$ORIGIN", "-o", "program"]);
                    } else {
                        build(&dir, "gcc", &[link, &chosen, &uses, "-o", "program"]);
                    }
                    // The addresses GCC gives in its own object are not
                    // always those of the others.
                    let (args, want) = match by {
                        "ryvex" => (&["same"][..], format!("{want}1 1 1 1\n1\n")),
                        _ => (&[][..], want.to_string()),
                    };
                    let got = run(&dir, "program", args);
                    let what = format!("{by} called by {from}, {level} {position} {link}");
                    assert_eq!(String::from_utf8_lossy(&got.stdout), want, "{what}: {:?}", got.status);
                    programs += 1;
                }
            }
        }
    }
    assert_eq!(programs, 54);
}

/// The directory of the C library of a target, under `/usr` or
/// `$RYVEX_CROSS_ROOT/usr`, where QEMU and clang are here too.
fn cross(triple: &str, qemu: &str) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("RYVEX_CROSS_ROOT").unwrap_or("/".into()));
    let sysroot = root.join("usr").join(triple);
    let works = |tool: &str| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    let here = sysroot.join("lib/libc.so.6").is_file() && works(qemu) && works("clang");
    if !here {
        eprintln!("{triple}: skipped: no C library, QEMU or clang");
    }
    here.then_some(sysroot)
}

/// The same for the other architectures that have them, under QEMU, against
/// clang.
#[test]
fn functions_the_loader_chooses_elsewhere() {
    let dir = TempDir::new("ifunc-cross");
    let (chosen, uses) = (source("ifunc.c"), source("ifunc_uses.c"));
    for (triple, qemu) in [
        ("aarch64-linux-gnu", "qemu-aarch64"),
        ("arm-linux-gnueabihf", "qemu-arm"),
        ("riscv64-linux-gnu", "qemu-riscv64"),
        ("s390x-linux-gnu", "qemu-s390x"),
    ] {
        let Some(sysroot) = cross(triple, qemu) else { continue };
        let to = format!("--target={triple}");
        for (level, position) in [("-O0", "-fno-pic"), ("-O2", "-fno-pic"), ("-O0", "-fPIC"), ("-O2", "-fPIC")] {
            let options = [level, position, &to];
            build(&dir, "ryvex", &[&options[..], &["-c", &chosen, "-o", "chosen.o"]].concat());
            build(&dir, "ryvex", &[&options[..], &["-c", &uses, "-o", "uses.ryvex.o"]].concat());
            build(&dir, "clang", &[&options[..], &["-c", &uses, "-o", "uses.clang.o"]].concat());
            let links = if position == "-fPIC" {
                &["-pie", "-no-pie", "-static", "-shared"][..]
            } else {
                &["-no-pie", "-static"]
            };
            for (link, by) in links.iter().flat_map(|l| [(l, "uses.ryvex.o"), (l, "uses.clang.o")]) {
                if *link == "-shared" {
                    build(&dir, "ryvex", &[&to, "-shared", "chosen.o", "-o", "libchosen.so"]);
                    build(&dir, "ryvex", &[&to, by, "./libchosen.so", "-Wl,-rpath,$ORIGIN", "-o", "program"]);
                } else {
                    build(&dir, "ryvex", &[&to, link, "chosen.o", by, "-o", "program"]);
                }
                let mut command = Command::new(qemu);
                let got =
                    command.arg("-L").arg(&sysroot).args(["./program", "same"]).current_dir(&dir.0).output().unwrap();
                let want = "6 22 18\n6 3 11 77\n20 11 22\n1\n1 1 1 1\n1\n";
                assert_eq!(
                    String::from_utf8_lossy(&got.stdout),
                    want,
                    "{triple} {level} {position} {link} {by}: {got:?}"
                );
            }
        }
    }
}

#[test]
fn functions_the_loader_chooses_refused() {
    let dir = TempDir::new("ifunc-refused");
    let r = "static void *r(void) { return 0; }\n";
    let f = "int f(int) __attribute__((ifunc(\"r\")));\n";
    refused(&dir, f, &[], "'r', the resolver of 'f', is not a function the unit defines");
    refused(&dir, &format!("void *r(void);\n{f}"), &[], "is not a function the unit defines");
    refused(&dir, &format!("int r;\n{f}"), &[], "is not a function that returns a pointer");
    refused(&dir, &format!("int r(void) {{ return 0; }}\n{f}"), &[], "is not a function that returns a pointer");
    refused(&dir, &format!("{r}{f}int f(int x) {{ return x; }}\n"), &[], "'f' is defined, and");
    refused(&dir, &format!("{r}int x __attribute__((ifunc(\"r\")));\n"), &[], "is for a function");
    let two = "int f(int) __attribute__((ifunc(\"q\")));\n";
    refused(&dir, &format!("{r}{f}{two}"), &[], "'f' was declared with the resolver 'r'");
    refused(
        &dir,
        &format!("{r}{f}int g(int) __attribute__((alias(\"f\")));\n"),
        &[],
        "another name of 'f', an 'ifunc'",
    );
    for target in ["i686", "mips64el", "x86_64-windows", "x86_64-macos", "x86_64-freebsd"] {
        let wanted = "the attribute 'ifunc' is not supported on this target";
        refused(&dir, &format!("{r}{f}"), &["--target", target], wanted);
    }
    // Declared twice the same, weak, and by the text of the IR.
    accepted(&dir, &format!("{r}{f}{f}int f(int) __attribute__((weak));\nint g(void) {{ return f(1); }}\n"), &["-O2"]);
}

/// `cleanup` with `-fexceptions`: the exceptions of C++ that go through the
/// functions of RYVEX, and the ends of threads, clean what those of GCC
/// clean.
#[test]
fn variables_cleaned_by_exceptions() {
    if !have_gcc() {
        return;
    }
    let dir = TempDir::new("cleanup");
    build(&dir, "g++", &["-O1", "-c", &source("cleanup_throws.cpp"), "-o", "throws.o"]);
    let (cleanup, threads) = (source("cleanup.c"), source("cleanup_threads.c"));
    let programs = |compiler: &str, options: &[&str]| {
        build(&dir, compiler, &[options, &["-fexceptions", "-c", &cleanup, "-o", "cleanup.o"]].concat());
        build(&dir, compiler, &[options, &["-fexceptions", "-c", &threads, "-o", "threads.o"]].concat());
        build(&dir, "g++", &["-no-pie", "cleanup.o", "throws.o", "-o", "cleanup"]);
        build(&dir, "gcc", &["-no-pie", "threads.o", "-o", "threads", "-lpthread"]);
        ["cleanup", "threads"].map(|p| {
            let out = run(&dir, p, &[]);
            assert!(out.status.success(), "{compiler} {options:?}: {p}: {out:?}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        })
    };
    let want = programs("gcc", &["-O1"]);
    assert!(want[0].contains("throws double 1.5") && want[1].matches("done").count() == 6, "{want:?}");
    for options in [&["-O0"][..], &["-O1"], &["-O2"], &["-O2", "-fPIC"], &["-O2", "-g"], &["-O0", "-g"]] {
        let got = programs("ryvex", options);
        assert_eq!(got[0], want[0], "{options:?}");
        assert_eq!(got[1], want[1], "{options:?}");
    }
    let clean = "void f(int *);\nvoid h(void);\nvoid g(void) { int x __attribute__((cleanup(f))); h(); }\n";
    let wanted = "the attribute 'cleanup' is not supported with -fexceptions on this target";
    refused(&dir, clean, &["-fexceptions", "--target", "aarch64-macos"], wanted);
    // A call that gives its registers through memory, which no unwinder
    // walks.
    let pointer =
        clean.replace("void h(void);", "extern int (*h)(const char *, ...);").replace("h();", "h(\"\", (four){1});");
    let pointer = format!("typedef int four __attribute__((vector_size(16)));\n{pointer}");
    let wanted = "passes or returns such a type in the scope of a variable with the attribute 'cleanup'";
    refused(&dir, &pointer, &["-fexceptions"], wanted);
    accepted(&dir, &pointer, &[]);
    // Nothing is said of exceptions without the option.
    accepted(&dir, clean, &["--target", "aarch64-macos"]);
}

/// The threads that end in the scope of a `cleanup`, under QEMU.
#[test]
fn variables_cleaned_by_the_end_of_a_thread_elsewhere() {
    let dir = TempDir::new("cleanup-cross");
    let done = "done 2\ndone 3\ndone 4\ndone 5\npushed one\ndone 1\nleft\n";
    let want = format!("{done}pushed two\ndone 50\n1\n");
    for (triple, qemu) in [
        ("aarch64-linux-gnu", "qemu-aarch64"),
        ("arm-linux-gnueabihf", "qemu-arm"),
        ("riscv64-linux-gnu", "qemu-riscv64"),
        ("powerpc64le-linux-gnu", "qemu-ppc64le"),
        ("s390x-linux-gnu", "qemu-s390x"),
        ("mips64el-linux-gnuabi64", "qemu-mips64el"),
        ("sparc64-linux-gnu", "qemu-sparc64"),
    ] {
        let Some(sysroot) = cross(triple, qemu) else { continue };
        // Those of the host stand in for them otherwise, with another
        // buffer for pthread_cleanup_push.
        if !sysroot.join("include/linux/limits.h").is_file() {
            eprintln!("{triple}: skipped: its headers are not whole");
            continue;
        }
        let (to, threads) = (format!("--target={triple}"), source("cleanup_threads.c"));
        for level in ["-O0", "-O2"] {
            build(&dir, "ryvex", &[&to, level, "-fexceptions", "-c", &threads, "-o", "threads.o"]);
            build(&dir, "ryvex", &[&to, "-static", "threads.o", "-o", "threads"]);
            let got = Command::new(qemu).arg("./threads").current_dir(&dir.0).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&got.stdout), want, "{triple} {level}: {got:?}");
        }
    }
}

/// What GCC gives of the name of the function, where there is one or not.
#[test]
fn names_of_functions() {
    let dir = TempDir::new("names");
    let text = "extern int puts(const char *);\nconst char *a = __PRETTY_FUNCTION__, *b = __FUNCTION__;\n\
                int f(int x) { puts(__func__); puts(__FUNCTION__); return puts(__PRETTY_FUNCTION__); }\n\
                int main(void) { f(1); puts(a); puts(b); return sizeof __PRETTY_FUNCTION__ - 5; }\n";
    dir.write("names.c", text);
    if !have_gcc() {
        return;
    }
    for compiler in ["gcc", "ryvex"] {
        build(&dir, compiler, &["names.c", "-o", compiler]);
        let out = run(&dir, compiler, &[]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "f\nf\nf\ntop level\n\n", "{compiler}");
    }
}

/// The macros that GCC and clang define for MinGW-w64: its headers do not.
#[test]
fn macros_of_mingw() {
    let dir = TempDir::new("mingw");
    let all = "#if !defined __MINGW32__ || !defined __MINGW64__ || !defined __WIN32__ || !defined __MSVCRT__\n#error names\n#endif\n";
    let of_programs = "#if !defined WIN32 || !defined WIN64 || !defined WINNT\n#error names of programs\n#endif\n";
    for target in ["x86_64-w64-mingw32", "aarch64-w64-mingw32"] {
        accepted(&dir, &format!("{all}{of_programs}int x;\n"), &["--target", target]);
        accepted(&dir, &format!("{all}int WIN32;\n"), &["--target", target, "-std=c17"]);
        refused(&dir, all, &["--target", target, "-U__MINGW32__"], "names");
    }
    for target in ["x86_64-windows", "x86_64-linux"] {
        refused(&dir, all, &["--target", target], "names");
        accepted(&dir, "int WIN32, __MINGW32__;\n", &["--target", target]);
    }
}
