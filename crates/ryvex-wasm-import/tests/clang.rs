//! C programs compiled to WebAssembly by clang (`--target=wasm32`,
//! freestanding, with hand-written WASI imports), then to native code by
//! RYVEX. They must print and return what the same C compiled natively by
//! clang gives, and what Node.js gives on the `.wasm`. The imported modules
//! also run on AArch64, RISC-V 64 and MIPS64 (both byte orders) and on s390x,
//! big-endian PowerPC64 and SPARC64 under qemu, when present; for the
//! big-endian ones the module is imported again, its accesses to the memory
//! reversing the bytes.
//!
//! Skipped, with a message, when clang cannot target wasm32 (no `wasm-ld`).

mod common;

use common::*;
use ryvex_codegen::Arch;
use ryvex_wasm_import::{Options, import};
use std::path::Path;
use std::process::Command;

/// Output without a C library: `fd_write` of WASI in wasm, `write` natively.
const PRELUDE: &str = r#"
#ifdef __wasm__
struct iov { const void *buf; unsigned long len; };
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
int fd_write(int fd, const struct iov *iovs, int n, int *written);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
_Noreturn void proc_exit(int code);
static void out(const char *s, int n) { struct iov v = { s, (unsigned long)n }; int w; fd_write(1, &v, 1, &w); }
static _Noreturn void quit(int code) { proc_exit(code); }
#else
long write(int fd, const void *buf, unsigned long n);
_Noreturn void _exit(int code);
static void out(const char *s, int n) { write(1, s, (unsigned long)n); }
static _Noreturn void quit(int code) { _exit(code); }
#endif
typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
static int len(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void put(const char *s) { out(s, len(s)); }
static void put_int(i64 x) {
    char b[24]; int i = 23; b[i] = 0;
    u64 u = x < 0 ? -(u64)x : (u64)x;
    do { b[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    if (x < 0) b[--i] = '-';
    put(b + i);
}
static void put_hex(u64 x) {
    char b[17]; b[16] = 0;
    for (int i = 15; i >= 0; i--) { b[i] = "0123456789abcdef"[x & 15]; x >>= 4; }
    put(b);
}
/* A double with 6 decimals, without the C library. */
static void put_double(double d) {
    if (d != d) { put("nan"); return; }
    if (d < 0) { put("-"); d = -d; }
    if (d > 1e18) { put("big"); return; }
    u64 i = (u64)d;
    u64 f = (u64)((d - (double)i) * 1000000.0 + 0.5);
    if (f >= 1000000) { i++; f -= 1000000; }
    put_int((i64)i); put(".");
    char b[7]; for (int k = 5; k >= 0; k--) { b[k] = (char)('0' + f % 10); f /= 10; } b[6] = 0;
    put(b);
}
static void nl(void) { put("\n"); }
"#;

const PROGRAMS: &[(&str, &str)] = &[
    (
        "loops",
        r#"
static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
static int ack(int m, int n) { return m == 0 ? n + 1 : n == 0 ? ack(m - 1, 1) : ack(m - 1, ack(m, n - 1)); }
static int collatz(u64 n) { int s = 0; while (n != 1) { n = n & 1 ? 3 * n + 1 : n / 2; s++; } return s; }
static char sieve[10000];
int main(void) {
    for (int i = 0; i < 25; i += 3) { put_int(fib(i)); put(" "); }
    nl();
    put_int(ack(2, 3)); put(" "); put_int(ack(3, 3)); nl();
    int best = 0, arg = 0;
    for (int i = 1; i < 3000; i++) { int c = collatz((u64)i); if (c > best) { best = c; arg = i; } }
    put_int(arg); put(" "); put_int(best); nl();
    int count = 0;
    for (int i = 2; i < 10000; i++) {
        if (!sieve[i]) { count++; for (int j = 2 * i; j < 10000; j += i) sieve[j] = 1; }
    }
    put_int(count); nl();
    return count % 256;
}
"#,
    ),
    (
        "structs",
        r#"
struct point { int x, y; double w; };
struct rect { struct point a, b; char name[8]; };
static struct rect rects[16];
static int cmp_area(const struct rect *p, const struct rect *q) {
    long long a = (long long)(p->b.x - p->a.x) * (p->b.y - p->a.y);
    long long b = (long long)(q->b.x - q->a.x) * (q->b.y - q->a.y);
    return a < b ? -1 : a > b;
}
static int cmp_name(const struct rect *p, const struct rect *q) {
    for (int i = 0; i < 8; i++) if (p->name[i] != q->name[i]) return p->name[i] - q->name[i];
    return 0;
}
static void sort(struct rect *v, int n, int (*cmp)(const struct rect *, const struct rect *)) {
    for (int i = 1; i < n; i++) {
        struct rect t = v[i];
        int j = i - 1;
        while (j >= 0 && cmp(&v[j], &t) > 0) { v[j + 1] = v[j]; j--; }
        v[j + 1] = t;
    }
}
static struct point mid(struct rect r) {
    struct point p = { (r.a.x + r.b.x) / 2, (r.a.y + r.b.y) / 2, (r.a.w + r.b.w) / 2 };
    return p;
}
int main(void) {
    u32 seed = 12345;
    for (int i = 0; i < 16; i++) {
        seed = seed * 1103515245u + 12345u;
        struct rect r;
        r.a.x = (int)(seed >> 16) % 100; r.a.y = (int)(seed >> 8) % 100; r.a.w = i * 0.25;
        r.b.x = r.a.x + (int)(seed % 50) + 1; r.b.y = r.a.y + (int)((seed >> 4) % 50) + 1; r.b.w = i * 1.5;
        for (int k = 0; k < 7; k++) r.name[k] = (char)('a' + (seed >> (k * 3)) % 26);
        r.name[7] = 0;
        rects[i] = r;
    }
    int (*cmps[2])(const struct rect *, const struct rect *) = { cmp_area, cmp_name };
    for (int c = 0; c < 2; c++) {
        sort(rects, 16, cmps[c]);
        for (int i = 0; i < 16; i += 5) {
            struct point m = mid(rects[i]);
            put(rects[i].name); put(" "); put_int(m.x); put(","); put_int(m.y); put(" "); put_double(m.w); nl();
        }
    }
    return rects[3].name[0];
}
"#,
    ),
    (
        "floats",
        r#"
static double my_exp(double x) { double s = 1, t = 1; for (int i = 1; i < 30; i++) { t *= x / i; s += t; } return s; }
static double my_sin(double x) { double s = 0, t = x; for (int i = 1; i < 20; i++) { s += t; t *= -x * x / ((2 * i) * (2 * i + 1)); } return s; }
static volatile double vals[] = { 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 3.7, -3.7, 1e9 + 0.5, -0.0, 123456.789 };
static volatile float fvals[] = { 0.5f, -1.25f, 2.5f, 1e7f + 1, -3.75f, 16777217.0f };
int main(void) {
    for (int i = 0; i < 11; i++) {
        double v = vals[i];
        put_double(__builtin_floor(v)); put(" "); put_double(__builtin_ceil(v)); put(" ");
        put_double(__builtin_trunc(v)); put(" "); put_double(__builtin_rint(v)); put(" ");
        put_double(__builtin_sqrt(v < 0 ? -v : v)); put(" "); put_int((i64)v); nl();
    }
    for (int i = 0; i < 6; i++) {
        float f = fvals[i];
        put_double(__builtin_sqrtf(f < 0 ? -f : f)); put(" "); put_double(__builtin_floorf(f)); put(" ");
        put_double(f < 1.0f ? f : 1.0f); put(" "); put_double(f > -1.0 ? (double)f : -1.0); put(" ");
        put_double(__builtin_copysign(2.0, f)); put(" "); put_int((int)f); put(" "); put_int((i64)(unsigned)(f * f < 4e9f ? f * f : 1.0f)); nl();
    }
    put_double(my_exp(1.0)); put(" "); put_double(my_sin(1.0)); put(" "); put_double(my_exp(-2.5)); nl();
    double acc = 0;
    for (int i = 1; i <= 1000; i++) acc += 1.0 / ((double)i * i);
    put_double(acc); nl();
    float facc = 0;
    for (int i = 1; i <= 1000; i++) facc += 1.0f / (float)i;
    put_double(facc); nl();
    u64 bits; double d = -1.0 / 3.0; __builtin_memcpy(&bits, &d, 8); put_hex(bits); nl();
    return (int)(acc * 100);
}
"#,
    ),
    (
        "bits",
        r#"
static volatile u64 xs[] = { 0, 1, 0x80000000ull, 0xdeadbeefcafebabeull, 0xffffffffffffffffull, 0x0000f00000000000ull, 12345 };
static u64 rotl(u64 x, int k) { return (x << (k & 63)) | (x >> ((64 - k) & 63)); }
int main(void) {
    for (int i = 0; i < 7; i++) {
        u64 x = xs[i];
        u32 y = (u32)x;
        put_int(__builtin_popcountll(x)); put(" ");
        put_int(x ? __builtin_clzll(x) : 64); put(" ");
        put_int(x ? __builtin_ctzll(x) : 64); put(" ");
        put_int(__builtin_popcount(y)); put(" ");
        put_int(y ? __builtin_clz(y) : 32); put(" ");
        put_hex(rotl(x, 13)); put(" "); put_hex(rotl(x, 64 - 7)); put(" ");
        put_hex(x * 0x9e3779b97f4a7c15ull); put(" ");
        put_int((i64)x / 7); put(" "); put_int((i64)(x % 1000003)); put(" ");
        put_int((int)y >> 3); put(" "); put_int((signed char)x); put(" "); put_int((short)x); nl();
    }
    u64 h = 1469598103934665603ull;
    const char *s = "the quick brown fox jumps over the lazy dog";
    for (int i = 0; s[i]; i++) { h ^= (unsigned char)s[i]; h *= 1099511628211ull; }
    put_hex(h); nl();
    return (int)(h & 0x7f);
}
"#,
    ),
    (
        "dispatch",
        r#"
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
static int dvd(int a, int b) { return b ? a / b : 0; }
static int (*const ops[])(int, int) = { add, sub, mul, dvd };
static const char *name(int k) {
    switch (k) {
    case 0: return "zero"; case 1: return "one"; case 2: return "two"; case 3: return "three";
    case 4: return "four"; case 5: return "five"; case 6: return "six"; case 7: return "seven";
    case 10: return "ten"; case 12: return "twelve"; default: return "many";
    }
}
static char buf[4096];
int main(void) {
    int acc = 7;
    for (int i = 0; i < 40; i++) {
        acc = ops[i % 4](acc, i + 1);
        if (i % 9 == 0) { put_int(acc); put(" "); }
    }
    nl();
    for (int k = 0; k < 14; k++) { put(name(k)); put(" "); }
    nl();
    __builtin_memset(buf, 'x', sizeof buf);
    __builtin_memcpy(buf + 100, "hello, world", 12);
    __builtin_memmove(buf + 104, buf + 100, 12);
    buf[116] = 0;
    put(buf + 98); nl();
    int sum = 0;
    for (int i = 0; i < 4096; i++) sum += buf[i];
    put_int(sum); nl();
    if (acc == 12345) quit(1);
    quit(sum & 0x3f);
}
"#,
    ),
    (
        "strings",
        r#"
static char text[] = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor";
static void reverse(char *s, int n) { for (int i = 0, j = n - 1; i < j; i++, j--) { char t = s[i]; s[i] = s[j]; s[j] = t; } }
int main(void) {
    int n = len(text);
    reverse(text, n);
    int start = 0;
    for (int i = 0; i <= n; i++) {
        if (text[i] == ' ' || text[i] == 0) { reverse(text + start, i - start); start = i + 1; }
    }
    put(text); nl();
    int counts[26] = { 0 };
    for (int i = 0; i < n; i++) { char c = text[i] | 32; if (c >= 'a' && c <= 'z') counts[c - 'a']++; }
    for (int c = 0; c < 26; c++) if (counts[c]) { char b[2] = { (char)('a' + c), 0 }; put(b); put_int(counts[c]); }
    nl();
    return counts[4];
}
"#,
    ),
];

fn wasm_ld_present() -> bool {
    let out = Command::new("clang").args(["--target=wasm32", "--print-prog-name=wasm-ld"]).output();
    let Ok(out) = out else { return false };
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Path::new(&path).exists() || have("wasm-ld")
}

fn clang(args: &[&str]) -> Result<(), String> {
    let out = Command::new("clang").args(args).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(())
}

#[test]
fn c_programs() {
    if !have("clang") || !wasm_ld_present() {
        eprintln!("clang cannot target wasm32 here (no clang or no wasm-ld): skipped");
        return;
    }
    let dir = TempDir::new("clang");
    let node = node();
    let mut checked = 0;
    for (name, body) in PROGRAMS {
        let src = dir.path(&format!("{name}.c"));
        std::fs::write(&src, format!("{PRELUDE}\n{body}")).unwrap();
        let src = src.to_str().unwrap();
        // The reference: the same C, natively.
        let native = dir.path(&format!("{name}-native"));
        clang(&["-O1", "-w", "-o", native.to_str().unwrap(), src, "-lm"]).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = run_executable(&dir.path(&format!("{name}-ref")), &std::fs::read(&native).unwrap(), None);
        assert!(want.code.is_some(), "{name}: the native reference crashed");
        for opt in ["-O0", "-O2", "-Os"] {
            let wasm_path = dir.path(&format!("{name}{opt}.wasm"));
            clang(&[
                "--target=wasm32",
                opt,
                "-w",
                "-nostdlib",
                "-fno-builtin",
                "-Wl,--no-entry",
                "-Wl,--export-all",
                "-o",
                wasm_path.to_str().unwrap(),
                src,
            ])
            .unwrap_or_else(|e| panic!("{name}{opt}: {e}"));
            let wasm = std::fs::read(&wasm_path).unwrap();
            if let Some(node) = &node {
                let (stdout, code) = run_node(node, &dir, &format!("{name}{opt}"), &wasm);
                assert_eq!(
                    (String::from_utf8_lossy(&stdout), code),
                    (String::from_utf8_lossy(&want.stdout), want.code),
                    "{name}{opt}: Node.js disagrees with clang"
                );
            }
            let m = import(&wasm, &Options::default()).unwrap_or_else(|e| panic!("{name}{opt}: {e}"));
            let got = interpret(&m, 2_000_000_000).unwrap_or_else(|e| panic!("{name}{opt}: interpreter: {e}"));
            assert_eq!(
                (String::from_utf8_lossy(&got.stdout), (got.code & 0xff) as i32),
                (String::from_utf8_lossy(&want.stdout), want.code.unwrap()),
                "{name}{opt} in the interpreter"
            );
            for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Mips64el] {
                let Some(ran) = run_native(&dir, &format!("{name}{opt}"), &m, arch) else { continue };
                assert_eq!(
                    (String::from_utf8_lossy(&ran.stdout), ran.code),
                    (String::from_utf8_lossy(&want.stdout), want.code),
                    "{name}{opt} on {}",
                    arch.name()
                );
                checked += 1;
            }
            let mut optimized = m.clone();
            ryvex_opt::optimize(&mut optimized, ryvex_opt::Level::O2);
            let ran = run_native(&dir, &format!("{name}{opt}-O2"), &optimized, Arch::X86_64).unwrap();
            assert_eq!(
                (String::from_utf8_lossy(&ran.stdout), ran.code),
                (String::from_utf8_lossy(&want.stdout), want.code),
                "{name}{opt}, optimized by RYVEX"
            );
            let (stdout, code) = (&want.stdout, want.code.unwrap());
            check_big_endian(&dir, &format!("{name}{opt}"), &wasm, &Options::default(), 2_000_000_000, (stdout, code));
        }
    }
    assert!(checked > 0);
}

/// A WASI-style command: `_start` calls `main` and gives its status to
/// `proc_exit`; the memory grows at run time.
#[test]
fn c_command_with_memory_growth() {
    if !have("clang") || !wasm_ld_present() {
        eprintln!("clang cannot target wasm32 here: skipped");
        return;
    }
    let dir = TempDir::new("clang-start");
    let body = r#"
extern unsigned char __heap_base;
static unsigned char *heap;
static unsigned long heap_end;
static void *alloc(unsigned long n) {
    if (!heap) { heap = &__heap_base; heap_end = __builtin_wasm_memory_size(0) * 65536ul; }
    unsigned char *p = heap;
    heap += (n + 15) & ~15ul;
    while ((unsigned long)heap > heap_end) {
        if (__builtin_wasm_memory_grow(0, 1) == (unsigned long)-1) { put("out of memory\n"); quit(3); }
        heap_end += 65536;
    }
    return p;
}
int main(void) {
    i64 total = 0;
    for (int round = 0; round < 40; round++) {
        int n = 1000 + round * 997;
        int *v = alloc((unsigned long)n * sizeof(int));
        for (int i = 0; i < n; i++) v[i] = i * round;
        for (int i = 0; i < n; i += 7) total += v[i];
    }
    put("total "); put_int(total); put(" pages "); put_int((i64)__builtin_wasm_memory_size(0)); nl();
    return (int)(total % 200);
}
void _start(void) { quit(main()); }
"#;
    let src = dir.path("grow.c");
    std::fs::write(&src, format!("{PRELUDE}\n{body}")).unwrap();
    let wasm_path = dir.path("grow.wasm");
    clang(&[
        "--target=wasm32",
        "-O2",
        "-w",
        "-nostdlib",
        "-fno-builtin",
        "-Wl,--entry=_start",
        "-o",
        wasm_path.to_str().unwrap(),
        src.to_str().unwrap(),
    ])
    .unwrap();
    let wasm = std::fs::read(&wasm_path).unwrap();
    let node = node().expect("node");
    let (want_out, want_code) = run_node(&node, &dir, "grow", &wasm);
    assert!(want_code.is_some(), "Node.js traps");
    let m = import(&wasm, &Options::default()).unwrap();
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Mips64el] {
        let Some(ran) = run_native(&dir, "grow", &m, arch) else { continue };
        assert_eq!(
            (String::from_utf8_lossy(&ran.stdout), ran.code),
            (String::from_utf8_lossy(&want_out), want_code),
            "on {}",
            arch.name()
        );
    }
    check_big_endian(&dir, "grow", &wasm, &Options::default(), 2_000_000_000, (&want_out, want_code.unwrap()));
    // With a reservation too small, memory.grow fails as wasm allows.
    let small = import(&wasm, &Options { memory_growth_pages: 2, ..Options::default() }).unwrap();
    let ran = run_native(&dir, "grow-small", &small, Arch::X86_64).unwrap();
    assert_eq!((String::from_utf8_lossy(&ran.stdout).as_ref(), ran.code), ("out of memory\n", Some(3)));
}
