//! What the optimizer keeps of a C program, and what the front-end accepts
//! of GNU C, checked on the IR at -O2 for every Linux target:
//!
//! - every read and every write of a `volatile` object stays, in the order
//!   of the program, none merged with another: each is a call of a function
//!   of the module that is never inlined;
//! - `__attribute__((noinline))` keeps the calls of a function, and
//!   `always_inline` has a large one inlined;
//! - objects defined `const` are read-only data, those that hold addresses
//!   too (`tests/c/readonly.c` shows the writes fault);
//! - the rules of C on types (`-fstrict-aliasing`, the default): a read
//!   that only stores of another type or to other members of its structure
//!   follow leaves its loop, not one through a union, a character type or
//!   in a unit that names `_Atomic` or `may_alias`, nor any with `-fno-strict-aliasing`;
//! - attributes and labels of asm where the headers of the GNU C library put
//!   them, and those headers with `_FILE_OFFSET_BITS=64`, whose functions
//!   are then renamed by labels of asm;
//! - `fma` and `fmaf` are the `fma` of the IR (a call with `-fno-builtin`),
//!   and a product of floats (or its negation) that is an operand of a sum
//!   or a difference is one `fmuladd` with it (`-ffp-contract=on`), not one
//!   kept in a variable or converted first, none with `-ffp-contract=off`;
//!   `#pragma STDC FP_CONTRACT` changes it to the end of its block, and
//!   `-ffp-contract=fast` contracts a product kept in a variable too, from
//!   -O1 on;
//! - the members of packed structures say the alignment they have
//!   ([`ryvex_ir::Function::align`]), through pointers, in arrays and in
//!   structures aligned to 2, and the copies of an aligned structure that
//!   is a member of a packed one are of bytes; the other accesses say
//!   nothing, on every target. A call of `memcpy`, `memmove` or `memset`
//!   says the alignment of the types of its pointers, which its copy
//!   inlined heeds;
//! - the sums, differences and products of signed integers (of `int` and
//!   wider) promise not to wrap (`nsw`, as clang marks them), not those of
//!   unsigned ones, of narrower types or of vectors; a loop indexed by an
//!   `int` then extends no index at each turn on a 64-bit target;
//! - the operations on `_Atomic` objects and those of the atomic builtins
//!   are calls the optimizer neither removes, merges nor moves across the
//!   accesses of memory around them;
//! - where `#pragma STDC FENV_ACCESS` is `ON`, the operations on floats are
//!   those of the program, none computed by the compiler;
//! - a local declared without a value in a loop, or after a label, keeps
//!   nothing from one turn to the next, so no phi carries it; one whose
//!   address is taken is written by the program only.

use ryvex_c::{Arch, FpContract, Level, Options};
use ryvex_ir::{FmaOp, Function, Inst, Module, Value};

const ARCHS: [Arch; 8] = [
    Arch::X86_64,
    Arch::Aarch64,
    Arch::Riscv64,
    Arch::Loongarch64,
    Arch::Ppc64le,
    Arch::Mips64el,
    Arch::Mips64,
    Arch::S390x,
];

fn compile(src: &str, arch: Arch, level: Level) -> Module {
    let mut options = Options::new(arch, level);
    // The headers of RYVEX only: the tests need no C library.
    options.system_include_dirs = Some(vec![]);
    ryvex_c::compile_str("test.c", src, &options).unwrap_or_else(|e| panic!("{}: {e}", arch.name()))
}

fn function<'a>(m: &'a Module, name: &str) -> &'a Function {
    m.function(name).unwrap_or_else(|| panic!("no function {name}:\n{m}"))
}

/// The accesses of volatile objects in a function, in the order of its
/// blocks: `load`, `copy`, or `store` with the constant written when it is
/// one.
fn accesses(m: &Module, name: &str) -> Vec<String> {
    let f = function(m, name);
    let mut out = vec![];
    for b in f.block_ids() {
        for &v in &f.blocks[b.index()].insts {
            let Inst::Call(callee, args, _) = f.inst(v) else { continue };
            let Some(what) = callee.strip_prefix("volatile.") else { continue };
            let what = what.split('.').next().unwrap();
            out.push(match (what, f.inst(args[0])) {
                ("store", Inst::Iconst(k)) => format!("store {k}"),
                (w, _) => w.to_string(),
            });
        }
    }
    out
}

fn calls(f: &Function, callee: &str) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Call(c, ..) if c == callee)).count()
}

const VOLATILE: &str = r#"
volatile int a, b;
struct regs { volatile unsigned ctrl; unsigned plain; volatile unsigned short bits : 4; };

void stores(void) { a = 1; a = 2; b = 3; a = 4; }
int loads(void) { return a + a + b; }
void read_alone(void) { a; b; }
int through(volatile int *p) { *p = 5; *p = 6; return *p - *p; }
void members(struct regs *r) { r->ctrl = 7; r->plain = 1; r->plain = 2; r->ctrl = 8; }
void bit_field(struct regs *r) { r->bits = 3; }
int local(void) { volatile int x = 9; x = 10; return x; }
void poke(void) { *(volatile unsigned char *)0x1000 = 11; *(volatile unsigned char *)0x1000 = 12; }
int wait(void) { int n = 0; while (!a) n++; return n; }
void element(volatile long *v) { v[1] = 13; v[1] = 14; }
struct regs copy(volatile struct regs *r) { return *r; }
int increment(void) { return ++a; }
int compound(void) { b += 3; return b; }
int joined(int c) { if (c) a = 1; else a = 2; return a; }

int plain_a;
int plain_loads(void) { return plain_a + plain_a; }
int plain_joined(int c) { if (c) plain_a = 1; else plain_a = 2; return plain_a; }
"#;

#[test]
fn volatile_accesses_stay_in_order() {
    for arch in ARCHS {
        for level in [Level::O0, Level::O2] {
            let m = compile(VOLATILE, arch, level);
            let at = |name: &str| (accesses(&m, name), format!("{} {level:?}: {name}", arch.name()));
            let check = |name: &str, want: &[&str]| {
                let (got, what) = at(name);
                assert_eq!(got, want, "{what}:\n{m}");
            };
            check("stores", &["store 1", "store 2", "store 3", "store 4"]);
            check("loads", &["load", "load", "load"]);
            check("read_alone", &["load", "load"]);
            check("through", &["store 5", "store 6", "load", "load"]);
            check("members", &["store 7", "store 8"]);
            // The unit of the bit-field is read, then written.
            check("bit_field", &["load", "store"]);
            check("local", &["store 9", "store 10", "load"]);
            check("poke", &["store 11", "store 12"]);
            check("element", &["store 13", "store 14"]);
            check("copy", &["copy"]);
            check("increment", &["load", "store"]);
            check("compound", &["load", "store", "load"]);
            // Written on each side of an `if`, read again after it.
            let (mut got, what) = at("joined");
            got.sort();
            // One store of what each side writes, once optimized.
            let whole: &[&str] = if level == Level::O0 { &["load", "store 1", "store 2"] } else { &["load", "store"] };
            assert_eq!(got, whole, "{what}");
            // The loop reads the flag each time: the read is in the loop.
            let (got, what) = at("wait");
            assert_eq!(got, ["load"], "{what}");
            let f = function(&m, "wait");
            assert!(f.blocks.len() > 1, "{what}: the loop is gone:\n{f}");
            // Never inlined: each access stays a call.
            let store = m.functions.iter().find(|f| f.name.starts_with("volatile.store")).expect("a store");
            assert_eq!(store.inline, ryvex_ir::Inline::Never);
            assert_eq!(store.linkage, ryvex_ir::Linkage::Local);
            if level == Level::O2 {
                // What is not volatile is still optimized.
                let f = function(&m, "plain_loads");
                let loads = f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..)));
                assert_eq!(loads.count(), 1, "{}: plain_loads:\n{f}", arch.name());
                // What each side of an `if` wrote is not read again.
                let f = function(&m, "plain_joined");
                let loads = f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..)));
                assert_eq!(loads.count(), 0, "{}: plain_joined:\n{f}", arch.name());
            }
        }
    }
}

/// The module of the IR prints and reads back with its marks.
#[test]
fn volatile_accesses_survive_the_text_of_the_ir() {
    let m = compile(VOLATILE, Arch::X86_64, Level::O2);
    let text = m.to_string();
    assert!(text.contains(" noinline {"), "{text}");
    let back = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e}:\n{text}"));
    assert_eq!(accesses(&back, "stores"), accesses(&m, "stores"));
}

#[test]
fn what_attributes_say_to_the_inliner() {
    let mut body = String::new();
    for i in 0..60 {
        body += &format!("    x = x * {} + {i};\n", i + 3);
    }
    let src = format!(
        "static int __attribute__((noinline)) small(int x) {{ return x + 1; }}
         __attribute__((__noinline__)) static int small2(int x) {{ return x * 3; }}
         static inline __attribute__((always_inline)) int large(int x) {{
{body}    return x;
         }}
         static int large2(int x) {{
{body}    return x;
         }}
         int f(int x) {{ return small(x) + small(x + 1) + small2(x) + small2(x); }}
         int g(int x) {{ return large(x) + large(x + 1) + large2(x) + large2(x + 1); }}"
    );
    for arch in ARCHS {
        let m = compile(&src, arch, Level::O2);
        let (f, g) = (function(&m, "f"), function(&m, "g"));
        assert_eq!((calls(f, "small"), calls(f, "small2")), (2, 2), "{}:\n{m}", arch.name());
        assert_eq!((calls(g, "large"), calls(g, "large2")), (0, 2), "{}:\n{m}", arch.name());
    }
}

/// `inline` inlines a function that is a little too big without it, also when
/// a declaration alone says it; `-fno-inline` and `noinline` win.
#[test]
fn inline_is_a_hint() {
    let body: String = (0..25).map(|i| format!("x = x * {} + {i};\n", i + 3)).collect();
    let src = format!(
        "static inline int asked(int x) {{ {body} return x; }}
         static inline int before(int x);
         static int before(int x) {{ {body} return x; }}
         static int plain(int x) {{ {body} return x; }}
         __attribute__((noinline)) static inline int never(int x) {{ {body} return x; }}
         int f(int x) {{ return asked(x) + asked(x + 1) + before(x) + before(x + 1); }}
         int g(int x) {{ return plain(x) + plain(x + 1) + never(x) + never(x + 1); }}"
    );
    for arch in ARCHS {
        let m = compile(&src, arch, Level::O2);
        let (f, g) = (function(&m, "f"), function(&m, "g"));
        assert_eq!((calls(f, "asked"), calls(f, "before")), (0, 0), "{}:\n{m}", arch.name());
        assert_eq!((calls(g, "plain"), calls(g, "never")), (2, 2), "{}:\n{m}", arch.name());
    }
}

/// A function defined without a prototype, called with arguments it does not
/// name, as GCC and clang let it be: the program compiles.
#[test]
fn more_arguments_than_an_old_function_has() {
    let src = "int none() { return 8; } int two(a, b) int a, b; { return a - b; }
        int main(void) { return none(1, 2L) + two(3, 1) + none(); }";
    for arch in ARCHS {
        for level in [Level::O0, Level::O2] {
            let m = compile(src, arch, level);
            ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{}: {e}\n{m}", arch.name()));
        }
    }
}

#[test]
fn const_objects_are_read_only() {
    let src = r#"
        static int twice(int x) { return 2 * x; }
        const int answer = 42;
        const char text[] = "text";
        const struct { int a; long b; } pair = { 1, 2 };
        typedef const short cshort;
        cshort through_typedef = 3;
        const int zeros[8];
        const volatile int both = 4;
        int (*const chosen)(int) = twice;
        const char *const names[] = { "a", "b" };
        int f(void) { static const long table[2] = { 5, 6 }; return (int)table[1] + chosen(1); }

        const char *pointer_to_const = "x";
        int plain = 1;
        volatile int changing = 2;
        int g(void) { static long counter; return (int)++counter; }
    "#;
    let read_only = ["answer", "text", "pair", "through_typedef", "zeros", "both", "chosen", "names"];
    let writable = ["pointer_to_const", "plain", "changing"];
    for arch in ARCHS {
        let m = compile(src, arch, Level::O0);
        let data = |name: &str| m.data.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}:\n{m}"));
        for name in read_only {
            assert!(!data(name).writable, "{}: {name} is writable", arch.name());
        }
        for name in writable {
            assert!(data(name).writable, "{}: {name} is read-only", arch.name());
        }
        // The static locals: the constant table, the counter.
        let statics: Vec<(bool, usize)> = m
            .data
            .iter()
            .filter(|d| d.name.contains("table") || d.name.contains("counter"))
            .map(|d| (d.writable, d.bytes.len()))
            .collect();
        assert!(statics.contains(&(false, 16)) && statics.iter().any(|s| s.0), "{}: {statics:?}", arch.name());
        assert_eq!(data("names").relocs.len(), 2);
    }
}

/// The places of the headers of the GNU C library, and some others GCC
/// accepts.
const GNU: &str = r#"
extern int renamed(const char *__restrict __s, ...) __asm__("real_name") __attribute__((__format__(__printf__, 1, 2)));
extern int both_orders(int) __attribute__((__nothrow__)) __asm__("other_name");
extern int after_params(int __x) __attribute__((__const__)) __attribute__((__nothrow__, __leaf__));
extern char *copy(char *__restrict __dest, const char *__restrict __src) __attribute__((__nonnull__(1, 2)));
int __attribute__((noinline)) before_name(int x) { return x + 1; }
__attribute__((__always_inline__)) static __inline int first(int x) { return x * 2; }
static __inline__ int declared(int x) __attribute__((__unused__));
static __inline__ int declared(int x) { return x - 1; }
int aligned __attribute__((aligned(16))) = 3;
int __attribute__((aligned(8))) two = 4, three __attribute__((unused)) = 5;
__extension__ typedef long long wide;
__extension__ long long big = 1LL << 40;
struct __attribute__((packed)) packed { char c; int i; } packed = { 1, 2 };
struct member { char c; int i __attribute__((packed)); } __attribute__((aligned(4)));
typedef int aligned_int __attribute__((aligned(4)));
void (*handler)(int) __attribute__((unused));
int unused_parameter(int a, int b __attribute__((unused)));
int unused_parameter(int a __attribute__((unused)), int b) { return b; }
void stop(void) __attribute__((__noreturn__));
int (*__attribute__((unused)) pointer)(int) = before_name;
int restricted(int *__restrict p, int *__restrict__ q) { return *p + *q; }
int expression(void) { return __extension__ ({ int t = 3; t * 2; }); }
__attribute__((visibility("default"))) int visible(void) { return 1; }
char buffer[10] __asm__("buffer_name");
int fall(int x) {
    switch (x) {
    case 1: x++; __attribute__((fallthrough));
    case 2: x++;
    }
    return x;
}
int use(void) {
    char out[4];
    copy(out, "ab");
    return renamed("%d", 1) + both_orders(2) + after_params(3) + first(4) + declared(5) + buffer[0] + aligned
        + (int)sizeof(struct packed) + _Alignof(struct member) + (int)sizeof(wide) + (int)(big >> 40)
        + unused_parameter(1, 2) + pointer(1) + restricted(&two, &three) + expression() + visible() + fall(1);
}
"#;

#[test]
fn gnu_attributes_and_labels_of_asm() {
    for arch in ARCHS {
        let m = compile(GNU, arch, Level::O0);
        let names = ryvex_c::external_symbols(&m);
        for sym in ["real_name", "other_name", "after_params", "copy"] {
            assert!(names.iter().any(|n| n == sym), "{}: {sym} in {names:?}", arch.name());
        }
        assert!(!names.iter().any(|n| n == "renamed" || n == "both_orders"), "{}: {names:?}", arch.name());
        assert!(m.data.iter().any(|d| d.name == "buffer_name"), "{}", arch.name());
        let data = |name: &str| m.data.iter().find(|d| d.name == name).unwrap();
        assert_eq!((data("aligned").align, data("packed").bytes.len()), (16, 5), "{}", arch.name());
        assert_eq!(function(&m, "before_name").inline, ryvex_ir::Inline::Never);
    }
}

/// The headers of the GNU C library of the host with large files: the
/// functions are declared with labels of asm (`__REDIRECT`), two names with
/// one symbol (`stat` and `stat64`).
#[test]
fn headers_of_the_c_library_with_labels_of_asm() {
    if !std::path::Path::new("/usr/include/glob.h").exists() || Arch::host() != Some(Arch::X86_64) {
        eprintln!("no headers of the GNU C library: skipped");
        return;
    }
    let src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <glob.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
int use(void) {
    struct stat st;
    glob_t g;
    int n = 0;
    sscanf("1", "%d", &n);
    n += stat("/", &st) + glob("*", 0, 0, &g) + open("/", O_RDONLY) + (int)lseek(0, 0, 0);
#ifdef _GNU_SOURCE
    struct stat64 st64;
    n += stat64("/", &st64);
#endif
    return n;
}
"#;
    for defines in [&["_FILE_OFFSET_BITS=64"][..], &["_GNU_SOURCE", "_FILE_OFFSET_BITS=64", "_TIME_BITS=64"]] {
        let mut options = Options::new(Arch::X86_64, Level::O0);
        for d in defines {
            options.define(d);
        }
        let m = ryvex_c::compile_str("large.c", src, &options).unwrap_or_else(|e| panic!("{defines:?}: {e}"));
        let names = ryvex_c::external_symbols(&m);
        for sym in ["stat64", "glob64", "lseek64", "open64"] {
            assert!(names.iter().any(|n| n == sym), "{defines:?}: {sym} in {names:?}");
        }
        // The scanf of C99 or C23, as the version of the library says.
        assert!(names.iter().any(|n| n.starts_with("__isoc") && n.ends_with("_sscanf")), "{defines:?}: {names:?}");
        assert!(!names.iter().any(|n| n == "stat" || n == "glob" || n == "lseek"), "{defines:?}: {names:?}");
    }
}

const ALIASING: &str = r#"
struct body { double x, vx, mass; };
union both { double d; long l; };
void step(struct body *b, struct body *c, int n) { for (int i = 0; i < n; i++) b->vx += c->x * c->mass; }
void count(long *p, double *q, int n) { for (int i = 0; i < n; i++) *p += (long)*q; }
void same(double *p, double *q, int n) { for (int i = 0; i < n; i++) *p += *q; }
void chars(char *p, double *q, int n) { for (int i = 0; i < n; i++) *p += (char)*q; }
void through(union both *u, int n) { for (int i = 0; i < n; i++) u->l += (long)u->d; }
"#;

/// The loads left in the loops of a function.
fn loads_in_loops(m: &Module, name: &str) -> usize {
    let f = function(m, name);
    let cfg = ryvex_ir::analysis::Cfg::new(f);
    let loops = ryvex_ir::analysis::loops(&cfg, &ryvex_ir::analysis::DomTree::new(&cfg));
    let mut blocks: Vec<_> = loops.iter().flat_map(|l| l.blocks.iter().copied()).collect();
    blocks.sort();
    blocks.dedup();
    blocks.iter().flat_map(|&b| &f.block(b).insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count()
}

/// `T *restrict p`: a parameter `noalias` of the IR, whose reads leave the
/// loops that write elsewhere, whatever the types.
#[test]
fn restrict_moves_reads_out_of_loops() {
    const SRC: &str = "struct s { long a, b, c; };
        void scale(int n, int *v, const int *restrict by) { for (int i = 0; i < n; i++) *v += *by; }
        void plain(int n, int *v, const int *by) { for (int i = 0; i < n; i++) *v += *by; }
        int written(int n, int *restrict v) { int s = 0; for (int i = 0; i < n; i++) { v[i & 1] = i; s += v[0]; } return s; }
        struct s after_the_result(struct s x, const long *__restrict p, char *__restrict__ q) { x.a = *p; *q = 1; return x; }
        long old(n, p) int n; long *restrict p; { return p[n]; }
        void pointed(int *restrict *p) { **p = 1; }";
    for arch in ARCHS {
        let m = compile(SRC, arch, Level::O2);
        let loads = (loads_in_loops(&m, "scale"), loads_in_loops(&m, "plain"));
        assert_eq!(loads, (0, 2), "{}:\n{m}", arch.name());
        assert!(loads_in_loops(&m, "written") > 0, "{}:\n{m}", arch.name());
        let m = compile(SRC, arch, Level::O0);
        let names = |name: &str| function(&m, name).noalias.len();
        let all = ["scale", "plain", "written", "after_the_result", "old", "pointed"].map(names);
        assert_eq!(all, [1, 0, 1, 2, 1, 0], "{}:\n{m}", arch.name());
    }
}

#[test]
fn type_based_aliasing_moves_reads_out_of_loops() {
    for arch in ARCHS {
        let m = compile(ALIASING, arch, Level::O2);
        let left = |name| loads_in_loops(&m, name);
        let what = format!("{}:\n{m}", arch.name());
        // c->x and c->mass are read once, and so is b->vx: from then on it is
        // what the turn before wrote.
        assert_eq!(left("step"), 0, "{what}");
        assert_eq!(left("count"), 0, "{what}");
        assert_eq!(left("same"), 2, "{what}");
        assert_eq!(left("chars"), 2, "{what}");
        assert_eq!(left("through"), 2, "{what}");
        // The text of the IR keeps the tags.
        let text = m.to_string();
        assert!(text.contains(" typed f64 in "), "{text}");
        assert_eq!(ryvex_ir::parse::module(&text).unwrap().to_string(), text);
        let mut options = Options::new(arch, Level::O2);
        options.system_include_dirs = Some(vec![]);
        options.strict_aliasing = false;
        let m = ryvex_c::compile_str("test.c", ALIASING, &options).unwrap();
        for (name, n) in [("step", 3), ("count", 2), ("same", 2), ("chars", 2), ("through", 2)] {
            assert_eq!(loads_in_loops(&m, name), n, "{name} with -fno-strict-aliasing, {}:\n{m}", arch.name());
        }
        let tagged = m.functions.iter().flat_map(|f| f.insts.iter().map(|d| d.tag)).any(|t| !t.is_none());
        assert!(!tagged, "{m}");
    }
    // A unit that names `_Atomic` has no tags.
    let m = compile(&format!("_Atomic int flag;\n{ALIASING}"), Arch::X86_64, Level::O2);
    assert_eq!(loads_in_loops(&m, "count"), 2, "{m}");
    // Nor one with a type that may reach any object.
    let m = compile(&format!("typedef int __attribute__((__may_alias__)) any;\n{ALIASING}"), Arch::X86_64, Level::O2);
    assert_eq!(loads_in_loops(&m, "count"), 2, "{m}");
}

/// The multiplication-additions of each function of a module: `fma` and
/// `fmuladd` of the IR, and the calls to `fma` and `fmaf`.
fn multiplication_additions(m: &Module, name: &str) -> (usize, usize, usize) {
    let f = function(m, name);
    let insts: Vec<&Inst> = f.blocks.iter().flat_map(|b| &b.insts).map(|&v| f.inst(v)).collect();
    let count = |op| insts.iter().filter(|i| matches!(i, Inst::Fma(o, ..) if *o == op)).count();
    (count(ryvex_ir::FmaOp::Fused), count(ryvex_ir::FmaOp::MulAdd), calls(f, "fma") + calls(f, "fmaf"))
}

#[test]
fn fma_and_the_contraction_of_products() {
    let src = r#"
double fma(double, double, double);
float fmaf(float, float, float);
double explicit(double a, double b, double c) { return fma(a, b, c) + __builtin_fma(a, c, b); }
float explicit_float(float a, float b, float c) { return fmaf(a, b, c); }
double sum(double a, double b, double c) { return a * b + c; }
double difference(double a, double b, double c) { return c - a * b; }
float product_minus(float a, float b, float c) { return (a * b) - c; }
double accumulate(const double *x, const double *y, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) s += x[i] * y[i];
    return s;
}
double kept(double a, double b, double c) { double t = a * b; return t + c; }
double converted(float a, float b, double c) { return a * b + c; }
double quotient(double a, double b, double c) { return a / b + c; }
double negated_sum(double a, double b, double c) { return -(a * b) + c; }
float negated_difference(float a, float b, float c) { return -(a * b) - c; }
double plus_negated(double a, double b, double c) { return c + -(a * b); }
double minus_negated(double a, double b, double c) { return c - -(a * b); }
float accumulate_negated(float s, float a, float b) { s -= -(a * b); return s; }
double twice_negated(double a, double b, double c) { return -(-(a * b)) + c; }
"#;
    for arch in ARCHS {
        for level in [Level::O0, Level::O2] {
            let m = compile(src, arch, level);
            let at = |name| multiplication_additions(&m, name);
            assert_eq!(at("explicit"), (2, 0, 0), "{}", arch.name());
            assert_eq!(at("explicit_float"), (1, 0, 0), "{}", arch.name());
            for name in [
                "sum",
                "difference",
                "product_minus",
                "accumulate",
                "negated_sum",
                "negated_difference",
                "plus_negated",
                "minus_negated",
                "accumulate_negated",
            ] {
                assert_eq!(at(name), (0, 1, 0), "{name} on {}", arch.name());
            }
            // Through one negation only, as clang.
            for name in ["kept", "converted", "quotient", "twice_negated"] {
                assert_eq!(at(name), (0, 0, 0), "{name} on {}", arch.name());
            }
        }
    }
    // -ffp-contract=off, -fno-builtin.
    let mut options = Options::new(Arch::Aarch64, Level::O2);
    options.system_include_dirs = Some(vec![]);
    options.fp_contract = FpContract::Off;
    options.builtins = false;
    let m = ryvex_c::compile_str("test.c", src, &options).unwrap();
    assert_eq!(multiplication_additions(&m, "sum"), (0, 0, 0));
    assert_eq!(multiplication_additions(&m, "explicit"), (0, 0, 2));
    // `c - a * b` is `fmuladd(-a, b, c)`: the sign of a zero is that of the
    // difference (the interpreter computes `fmuladd` in two operations).
    let m = compile(
        "int main(void) { volatile double a = 2, b = 3, c = 6; double r = c - a * b; return 1 / r > 0; }",
        Arch::X86_64,
        Level::O0,
    );
    assert_eq!(ryvex_ir::interp::run(&m, "main", &[], 1_000_000).unwrap().code, 1);
}

/// The vectors of GCC (`vector_size`) of floats are contracted as clang
/// contracts them (`llvm.fmuladd.v2f64`...): `a * b + c`, `c - a * b`,
/// `-(a * b) + c`, a scalar addend made a vector, `s += a * b` and `s -= a
/// * b`, one `fmuladd` of the vectors of the IR, or of each element where
/// the target has no such vector (those of 32 bytes but on x86-64); not a
/// product kept in a variable, nor with `-ffp-contract=off`.
#[test]
fn contraction_of_vectors() {
    let src = r#"
typedef double d2 __attribute__((vector_size(16)));
typedef float f4 __attribute__((vector_size(16)));
typedef double d4 __attribute__((vector_size(32)));
typedef float f2 __attribute__((vector_size(8)));
d2 sum(d2 a, d2 b, d2 c) { return a * b + c; }
f4 difference(f4 a, f4 b, f4 c) { return c - a * b; }
d2 negated(d2 a, d2 b, d2 c) { return -(a * b) + c; }
d2 scalar(d2 a, d2 b, double c) { return a * b + c; }
void accumulate(d2 *s, d2 a, d2 b) { *s += a * b; }
void subtract(f4 *s, f4 a, f4 b) { *s -= a * b; }
void wide(d4 *s, const d4 *a, const d4 *b) { *s = *a * *b + *s; }
void small(f2 *s, f2 a, f2 b) { *s = a * b - *s; }
d2 kept(d2 a, d2 b, d2 c) { d2 t = a * b; return t + c; }
"#;
    let vector_fmas = |m: &Module, name: &str| {
        let f = function(m, name);
        let fmas =
            f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Fma(FmaOp::MulAdd, ..)));
        let (vectors, scalars): (Vec<Value>, Vec<Value>) = fmas.partition(|&&v| f.value_type(v).is_vector());
        (vectors.len(), scalars.len())
    };
    for arch in ARCHS {
        for level in [Level::O0, Level::O2] {
            let m = compile(src, arch, level);
            for name in ["sum", "difference", "negated", "scalar", "accumulate", "subtract"] {
                assert_eq!(vector_fmas(&m, name), (1, 0), "{name} on {}", arch.name());
            }
            let wide = if arch == Arch::X86_64 { (1, 0) } else { (0, 4) };
            assert_eq!(vector_fmas(&m, "wide"), wide, "wide on {}", arch.name());
            let small = if matches!(arch, Arch::X86_64 | Arch::Aarch64) { (1, 0) } else { (0, 2) };
            assert_eq!(vector_fmas(&m, "small"), small, "small on {}", arch.name());
            assert_eq!(vector_fmas(&m, "kept"), (0, 0), "kept on {}", arch.name());
        }
    }
    let m = compile_contract(src, Arch::X86_64, Level::O2, FpContract::Off).unwrap();
    assert_eq!(vector_fmas(&m, "sum"), (0, 0));
    // `c - a * b` of vectors: -a * b + c, rounded as the interpreter
    // computes `fmuladd` (in two operations), the sign of a zero that of the
    // difference.
    let m = compile(
        "typedef double d2 __attribute__((vector_size(16)));
int main(void) {
    volatile double x = 2, y = 3, z = 6;
    d2 a = {x, 1.5}, b = {y, 2}, c = {z, 0.25};
    d2 r = c - a * b;
    return (1 / r[0] > 0) + 2 * (r[1] == -2.75);
}",
        Arch::X86_64,
        Level::O0,
    );
    assert_eq!(ryvex_ir::interp::run(&m, "main", &[], 1_000_000).unwrap().code, 3);
}

fn compile_contract(src: &str, arch: Arch, level: Level, contract: FpContract) -> Result<Module, String> {
    let mut options = Options::new(arch, level);
    options.system_include_dirs = Some(vec![]);
    options.fp_contract = contract;
    ryvex_c::compile_str("test.c", src, &options).map_err(|e| e.to_string())
}

/// `#pragma STDC FP_CONTRACT` and `#pragma clang fp contract`, at file
/// scope and at the start of a compound statement, as clang reads them:
/// to the end of the block, or of the unit; `DEFAULT` is the command line.
/// `-ffp-contract=fast` contracts, from -O1 on, a product kept in a
/// variable too, whatever the pragmas say; `fast-honor-pragmas` where they
/// say nothing else; none at -O0 on x86-64, within expressions on RISC-V.
#[test]
fn pragmas_and_fast_contraction() {
    let src = r#"
double off_in_body(double a, double b, double c) {
#pragma STDC FP_CONTRACT OFF
    return a * b + c;
}
double inner_block(double a, double b, double c) {
#pragma STDC FP_CONTRACT OFF
    double x = a * b + c;
    {
#pragma STDC FP_CONTRACT ON
        x += a * b;
    }
    return x + a * b;
}
#pragma STDC FP_CONTRACT OFF
double off_at_file_scope(double a, double b, double c) { return a * b + c; }
double back_to_default(double a, double b, double c) {
#pragma STDC FP_CONTRACT DEFAULT
    return a * b + c;
}
#pragma clang fp contract(on)
double on_again(double a, double b, double c) { return a * b + c; }
double statement_expression(double a, double b, double c) {
    double r = ({
#pragma clang fp contract(off)
        a * b + c;
    });
    return r + a * b;
}
#pragma STDC FP_CONTRACT DEFAULT
double kept(double a, double b, double c) { double t = a * b; return t + c; }
"#;
    let at = |m: &Module, name| multiplication_additions(m, name).1;
    for contract in [FpContract::On, FpContract::Off] {
        let m = compile_contract(src, Arch::X86_64, Level::O2, contract).unwrap();
        let on = usize::from(contract == FpContract::On);
        let want = [
            ("off_in_body", 0),
            ("inner_block", 1),
            ("off_at_file_scope", 0),
            ("back_to_default", on),
            ("on_again", 1),
            ("statement_expression", 1),
            ("kept", 0),
        ];
        for (name, n) in want {
            assert_eq!(at(&m, name), n, "{name} with {}", contract.name());
        }
    }
    // `fast`: every function from -O1 on, none at -O0 but those a pragma
    // makes `on`, within expressions.
    let m = compile_contract(src, Arch::X86_64, Level::O2, FpContract::Fast).unwrap();
    for name in ["off_in_body", "off_at_file_scope", "back_to_default", "on_again", "kept"] {
        assert_eq!(at(&m, name), 1, "{name} with fast");
    }
    // The products of `a * b` of the code `off` are one, used twice.
    assert_eq!(at(&m, "inner_block"), 1);
    let m = compile_contract(src, Arch::X86_64, Level::O0, FpContract::Fast).unwrap();
    let want = [("off_in_body", 0), ("inner_block", 1), ("on_again", 1), ("statement_expression", 1), ("kept", 0)];
    for (name, n) in want {
        assert_eq!(at(&m, name), n, "{name} with fast at -O0");
    }
    // RISC-V contracts within expressions at -O0.
    let m = compile_contract(src, Arch::Riscv64, Level::O0, FpContract::Fast).unwrap();
    let want = [("off_in_body", 1), ("inner_block", 3), ("statement_expression", 2), ("kept", 0)];
    for (name, n) in want {
        assert_eq!(at(&m, name), n, "{name} with fast at -O0 on RISC-V");
    }
    // `fast-honor-pragmas`: those the pragmas leave `fast`.
    let m = compile_contract(src, Arch::X86_64, Level::O2, FpContract::FastHonorPragmas).unwrap();
    let want = [("off_in_body", 0), ("off_at_file_scope", 0), ("back_to_default", 1), ("kept", 1)];
    for (name, n) in want {
        assert_eq!(at(&m, name), n, "{name} with fast-honor-pragmas");
    }
    // A function all `fast` that calls one a pragma keeps apart: its own
    // products contracted, not those the inliner brings it.
    let calls = r#"
#pragma STDC FP_CONTRACT OFF
static double apart(double a, double b) { return a * b + 1.0; }
#pragma STDC FP_CONTRACT DEFAULT
double caller(double a, double b, double c) {
#pragma clang fp contract(fast)
    double t = apart(a, b) + c * c;
    return t + c;
}
"#;
    let m = compile_contract(calls, Arch::X86_64, Level::O2, FpContract::On).unwrap();
    assert_eq!(at(&m, "caller"), 1, "{m}");
    // Elsewhere, an error, as with clang.
    let misplaced = "double f(double a) {\n  double x = a;\n#pragma STDC FP_CONTRACT OFF\n  return x * a + a;\n}\n";
    let e = compile_contract(misplaced, Arch::X86_64, Level::O0, FpContract::On).unwrap_err();
    assert!(e.contains("at the start of a compound statement") && e.contains(":3:"), "{e}");
}

/// The alignment each load and store of a function says, by type: `(type,
/// alignment)`, 0 for none.
fn alignments(m: &Module, name: &str) -> Vec<(String, u32)> {
    let f = function(m, name);
    let mut out = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        let t = match *f.inst(v) {
            Inst::Load(..) => f.value_type(v),
            Inst::Store(x, ..) => f.value_type(x),
            _ => continue,
        };
        out.push((t.to_string(), f.align(v).unwrap_or(0)));
    }
    out.sort();
    out
}

#[test]
fn members_of_packed_structures_say_their_alignment() {
    let src = r#"
struct __attribute__((packed)) odd { char c; short s; int i; long long l; double d; void *p; };
struct __attribute__((packed, aligned(2))) even { char c, pad; int i; long long l; };
struct point { int x, y; };
struct __attribute__((packed)) holder { char c; struct point pt; int tail[2]; };
struct plain { char c; int i; long long l; };
long long read_odd(struct odd *o) { return o->s + o->i + o->l + (long long)o->d + (o->p != 0); }
void write_odd(struct odd *o, int k) { o->i = k; o->l = k; o->d = k; o->p = o; }
long long read_even(struct even *e, int k) { return e[k].i + e[k].l; }
void copy_point(struct holder *h, struct point *q) { h->pt = *q; }
int tail(struct holder *h, int k) { return h->tail[k]; }
long long read_plain(struct plain *p) { return p->c + p->i + p->l; }
int read_volatile(volatile struct odd *o) { return o->i; }
"#;
    for arch in ARCHS {
        let m = compile(src, arch, Level::O0);
        let a = |name: &str| alignments(&m, name);
        let said = |name: &str| a(name).into_iter().filter(|(_, x)| *x != 0).collect::<Vec<_>>();
        let n = arch.name();
        let s = |t: &str, x: u32| (t.to_string(), x);
        assert!(said("read_odd").contains(&s("i16", 1)), "{n}: {:?}", a("read_odd"));
        for t in ["i32", "i64", "f64", "ptr"] {
            assert!(said("read_odd").contains(&s(t, 1)), "{n} {t}: {:?}", a("read_odd"));
            assert!(said("write_odd").contains(&s(t, 1)), "{n} {t}: {:?}", a("write_odd"));
        }
        assert_eq!(said("read_even"), [s("i32", 2), s("i64", 2)], "{n}");
        // The members of `point` copied in one word that says its
        // alignment where the processor takes it so, as clang copies them,
        // one byte at a time on RISC-V.
        if arch == Arch::Riscv64 {
            assert!(a("copy_point").iter().all(|(t, _)| t == "i8" || t == "ptr"), "{n}: {:?}", a("copy_point"));
        } else {
            assert_eq!(said("copy_point"), [s("i64", 1), s("i64", 1)], "{n}: {:?}", a("copy_point"));
        }
        assert_eq!(said("tail"), [s("i32", 1)], "{n}");
        assert!(said("read_plain").is_empty(), "{n}: {:?}", a("read_plain"));
        // A volatile one in a function of its own, which says it too.
        assert_eq!(said("volatile.load.i32.align1"), [s("i32", 1)], "{n}");
    }
}

/// What a pointer to a name of a type aligned below its type points to
/// says that alignment, as GCC and clang lower it (zstd reads memory so);
/// an object or a member of such a name is aligned as it says, and its
/// accesses say it, as do those of a variable an attribute aligns below its
/// type; its address, and that of an array of them, is a pointer to the
/// name, which a call of memcpy heeds. The constant bytes and the members
/// an initializer writes at an odd place of a local say theirs too, as do
/// the pieces of a packed structure returned in registers.
#[test]
fn names_of_types_aligned_below_their_types_say_it() {
    let src = r#"
typedef unsigned u32a __attribute__((aligned(1)));
typedef __attribute__((aligned(1))) unsigned long long u64a;
typedef u64a u64b;
typedef unsigned short u16a __attribute__((aligned(2)));
unsigned read32(const void *p) { return *(const u32a *)p; }
unsigned long long read64(const void *p, int k) { return ((const u64b *)p)[k]; }
void write64(void *p, unsigned long long v) { *(u64a *)p = v; }
unsigned read16(const u16a *p) { return *p; }
unsigned plain(const unsigned *p) { return *p; }
int layout(void) { return (int)sizeof(u32a) * 100 + (int)_Alignof(struct { char c; u32a x; }) * 10 + (int)_Alignof(u32a[2]); }
int local(void) { u32a x = 3; x += 2; return (int)x; }
u32a g = 5;
u64b ga[4];
unsigned attr __attribute__((aligned(2)));
struct members { char c; u32a x; u16a h; u32a arr[2]; } gm;
unsigned global(int k) { ga[k] = g; return g + (unsigned)ga[k] + attr; }
unsigned member(struct members *m) { m->x += m->arr[1]; return m->h; }
void *memcpy(void *, const void *, unsigned long);
void copy_in(const void *p) { memcpy(&g, p, 4); memcpy(gm.arr, p, 8); memcpy(&gm.h, p, 2); }
struct __attribute__((packed)) one { char c; int i; };
struct named { char c; char name[12]; };
int init(void) { struct one o = {1, 2}; struct named n = {3, "abcdefghijk"}; return o.i + n.name[4]; }
struct __attribute__((packed)) pf { float a; double b; };
struct pf give(double x) { struct pf v = {1, x}; return v; }
"#;
    for arch in ARCHS {
        let m = compile(src, arch, Level::O0);
        let said = |name: &str| alignments(&m, name).into_iter().filter(|(_, x)| *x != 0).collect::<Vec<_>>();
        let n = arch.name();
        let s = |t: &str, x: u32| (t.to_string(), x);
        assert_eq!(said("read32"), [s("i32", 1)], "{n}");
        assert_eq!(said("read64"), [s("i64", 1)], "{n}");
        assert_eq!(said("write64"), [s("i64", 1)], "{n}");
        assert!(said("read16").is_empty(), "{n}: {:?}", said("read16"));
        assert!(said("plain").is_empty(), "{n}: {:?}", said("plain"));
        assert!(said("layout").is_empty(), "{n}: {:?}", said("layout"));
        let f = function(&m, "layout");
        let constants = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
            Inst::Iconst(k) => Some(*k),
            _ => None,
        });
        assert!(constants.collect::<Vec<_>>().contains(&411), "{n}: {f}");
        assert_eq!(said("local"), vec![s("i32", 1); 4], "{n}");
        // g and ga, and attr (2).
        assert_eq!(said("global"), [s("i32", 1), s("i32", 1), s("i32", 2), s("i64", 1), s("i64", 1)], "{n}");
        // m->x at 1 (read and written) and an element of m->arr; m->h,
        // at 6 of a structure aligned to 2, says nothing.
        assert_eq!(said("member"), vec![s("i32", 1); 3], "{n}");
        let f = function(&m, "copy_in");
        let copies: Vec<u32> = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| f.call_align(v)).collect();
        assert_eq!(copies, [1, 1, 1], "{n}");
        // The member at 1, and the bytes of the name from 1 on.
        assert!(said("init").contains(&s("i32", 1)), "{n}: {:?}", alignments(&m, "init"));
        assert!(said("init").contains(&s("i64", 1)), "{n}: {:?}", alignments(&m, "init"));
    }
    // The double at 4 of a structure MIPS64 returns in float registers.
    for arch in [Arch::Mips64el, Arch::Mips64] {
        let m = compile(src, arch, Level::O0);
        let said = alignments(&m, "give").into_iter().filter(|(_, x)| *x != 0).collect::<Vec<_>>();
        assert!(said.contains(&("f64".to_string(), 4)), "{}: {said:?}", arch.name());
    }
}

/// The names of structures and unions aligned below or above their types:
/// what a pointer to one points to, an element of an array of them, a
/// variable of one and one an attribute aligns below its structure say the
/// alignment of the name; `__typeof__` of a variable of such a name keeps
/// it. The zeros an initializer writes in a local go by pieces of its
/// alignment, not of that of its type: bytes below it (none wider than the
/// processor takes there), words above it. Each access says an alignment
/// where it has one below its size, never a hint (`Function::hint`), which
/// is no promise.
#[test]
fn names_of_records_aligned_below_or_above_their_types_say_it() {
    let src = r#"
struct pair { int a; char b; };
typedef struct pair pair1 __attribute__((aligned(1)));
typedef struct pair pair16 __attribute__((aligned(16)));
typedef unsigned u32a __attribute__((aligned(1)));
int through(pair1 *p) { return p->a; }
int element(pair1 *p, int k) { return p[k].a; }
pair1 g;
struct pair gattr __attribute__((aligned(1)));
pair16 graised;
int globals(void) { return g.a + gattr.a + graised.a; }
int zero_low(char k) { pair1 x = {.b = k}; pair1 *p = &x; return p->a; }
int zero_high(char k) { pair16 x = {.b = k}; return x.a; }
int zero_attr(char k) { struct pair x __attribute__((aligned(1))) = {.b = k}; return x.a; }
u32a v;
unsigned typed(void) { __typeof__(v) w = v; w += 1; return w; }
int layout(void) { return (int)_Alignof(pair1) * 100 + (int)_Alignof(pair16) * 10 + (int)sizeof(pair16) / 8; }
"#;
    for arch in ARCHS {
        let m = compile(src, arch, Level::O0);
        let said = |name: &str| alignments(&m, name).into_iter().filter(|(_, x)| *x != 0).collect::<Vec<_>>();
        let n = arch.name();
        let s = |t: &str, x: u32| (t.to_string(), x);
        assert_eq!(said("through"), [s("i32", 1)], "{n}");
        assert_eq!(said("element"), [s("i32", 1)], "{n}");
        // g and gattr; graised says nothing.
        assert_eq!(said("globals"), [s("i32", 1), s("i32", 1)], "{n}");
        // w, read and written, and v.
        assert!(
            said("typed").len() >= 3 && said("typed").iter().all(|a| *a == s("i32", 1)),
            "{n}: {:?}",
            said("typed")
        );
        for name in ["zero_low", "zero_attr"] {
            let all = alignments(&m, name);
            // The zeros by bytes, the member written at 4 and read through
            // the pointer at 0 saying their alignment.
            assert!(all.iter().all(|(t, a)| t == "i8" || t == "ptr" || *a == 1), "{n} {name}: {all:?}");
            assert!(all.contains(&s("i32", 1)), "{n} {name}: {all:?}");
        }
        // What C knows of an object is a promise: no access only hints it.
        for f in &m.functions {
            assert!(f.blocks.iter().flat_map(|b| &b.insts).all(|&v| f.hint(v).is_none()), "{n}: {f}");
        }
        // The zeros in one word, which says nothing.
        let high = alignments(&m, "zero_high");
        assert!(high.contains(&s("i64", 0)) && !high.iter().any(|(_, a)| *a != 0), "{n}: {high:?}");
        let f = function(&m, "layout");
        let constants = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
            Inst::Iconst(k) => Some(*k),
            _ => None,
        });
        assert!(constants.collect::<Vec<_>>().contains(&261), "{n}: {f}");
    }
}

#[test]
fn copies_of_memory_say_the_alignment_of_their_pointers() {
    let src = r#"
void *memcpy(void *, const void *, unsigned long);
void *memset(void *, int, unsigned long);
void typed(long long *l, double *d) { memcpy(l, d, sizeof *l); }
void bytes(long long *l, const char *p) { memcpy(l, p + 1, sizeof *l); }
void fill(int *p) { memset(p, 0, 8); }
"#;
    for arch in ARCHS {
        let n = arch.name();
        let m = compile(src, arch, Level::O0);
        let said = |name: &str| {
            let f = function(&m, name);
            f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| f.call_align(v))
        };
        assert_eq!((said("typed"), said("bytes"), said("fill")), (Some(8), Some(1), Some(4)), "{n}");
        // Inlined: one aligned load, or bytes.
        let m = compile(src, arch, Level::O2);
        assert_eq!(alignments(&m, "typed"), [("i64".to_string(), 0), ("i64".to_string(), 0)], "{n}");
        assert!(alignments(&m, "bytes").contains(&("i64".to_string(), 1)), "{n}: {:?}", alignments(&m, "bytes"));
        assert_eq!(alignments(&m, "fill"), [("i64".to_string(), 4)], "{n}");
    }
}

/// A vector member of a packed structure, read, written and copied whole
/// (an `f64` for one of 8 bytes), says its alignment; one of an aligned
/// structure says nothing.
#[test]
fn vectors_in_packed_structures_say_their_alignment() {
    let src = r#"
typedef int v4si __attribute__((vector_size(16)));
typedef short v4hi __attribute__((vector_size(8)));
struct __attribute__((packed)) pv { char c; v4si v; v4hi h; };
struct aligned_v { char c; v4si v; v4hi h; };
v4si get(struct pv *p) { return p->v + p->v; }
void put(struct pv *p, v4si x) { p->v = x * x; }
v4hi half(struct pv *p) { v4hi h = p->h; return h + h; }
void put_half(struct pv *p, v4hi x) { p->h = x; }
v4si plain(struct aligned_v *p, v4si x) { p->v = x; p->h = p->h + p->h; return p->v + p->v; }
v4si take(v4si x) { return x; }
v4si pass(struct pv *p) { return take(p->v); }
"#;
    for arch in ARCHS {
        let n = arch.name();
        let m = compile(src, arch, Level::O0);
        // (An argument or a result of AArch64 goes through its two words,
        // aligned as they are: 8 bytes.)
        let said = |name: &str| {
            alignments(&m, name).into_iter().filter(|(t, x)| *x != 0 && (t != "i32x4" || *x != 8)).collect::<Vec<_>>()
        };
        let s = |t: &str, x: u32| (t.to_string(), x);
        // A vector of the IR only where the target computes it whole.
        if function(&m, "get").to_string().contains("i32x4 = load") {
            assert_eq!(said("get"), [s("i32x4", 1), s("i32x4", 1)], "{n}: {}", function(&m, "get"));
            assert_eq!(said("put"), [s("i32x4", 1)], "{n}: {}", function(&m, "put"));
        }
        if function(&m, "half").to_string().contains("vsplat") {
            assert_eq!(said("half"), [s("f64", 1)], "{n}: {}", function(&m, "half"));
            assert_eq!(said("put_half"), [s("f64", 1)], "{n}: {}", function(&m, "put_half"));
        }
        assert!(said("plain").is_empty(), "{n}: {}", function(&m, "plain"));
        // The copy of a vector given as an argument: whole or in two words
        // where the processor takes them misaligned, in bytes on RISC-V.
        let pass = alignments(&m, "pass");
        let bytes = pass.iter().filter(|(t, _)| t == "i8").count();
        if arch == Arch::Riscv64 {
            assert_eq!(bytes, 32, "{n}: {}", function(&m, "pass"));
        } else {
            assert_eq!(bytes, 0, "{n}: {}", function(&m, "pass"));
            let whole = pass.contains(&s("i32x4", 1));
            assert!(whole || pass.contains(&s("i64", 1)), "{n}: {}", function(&m, "pass"));
        }
    }
}

/// The flags of C arithmetic at -O0, as the front-end writes them, and a
/// loop over an array indexed by an `int` at -O2: its counter is one of 64
/// bits, no `sext` of it at each turn (that of the `int` read stays).
#[test]
fn signed_arithmetic_does_not_wrap() {
    let src = "int f(int a, int b) { return a * b + 1; }
unsigned g(unsigned a, unsigned b) { return a * b + 1; }
long h(long a) { a++; return a - 3; }
short k(short s) { s++; return s; }
typedef int v4 __attribute__((vector_size(16)));
v4 vec(v4 x, v4 y) { return x + y; }
long sum(const int *p, int n) { long s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
long diff(const int *p, int n) { long s = 0; for (int i = 0; i + 1 < n; i++) s += p[i + 1] - (long)p[i]; return s; }
";
    for arch in ARCHS {
        let m = compile(src, arch, Level::O0);
        let text = |name: &str| function(&m, name).to_string();
        assert!(text("f").contains(" = mul nsw ") && text("f").contains(" = add nsw "), "{}", text("f"));
        assert!(!text("g").contains("nsw") && !text("g").contains("nuw"), "{}", text("g"));
        assert!(text("h").contains(":i64 = add nsw ") && text("h").contains(":i64 = sub nsw "), "{}", text("h"));
        // `s++` of a `short` is a sum of `int`s: it does not wrap there.
        assert!(text("k").contains(":i32 = add nsw "), "{}", text("k"));
        assert!(!text("vec").contains("nsw"), "{}", text("vec"));
        let m = compile(src, arch, Level::O2);
        for f in [function(&m, "sum"), function(&m, "diff")] {
            let loops = ryvex_ir::analysis::loops(
                &ryvex_ir::analysis::Cfg::new(f),
                &ryvex_ir::analysis::DomTree::new(&ryvex_ir::analysis::Cfg::new(f)),
            );
            let sext_in_loops = loops
            .iter()
            .flat_map(|l| &l.blocks)
            .flat_map(|&b| &f.block(b).insts)
            .filter(|&&v| matches!(*f.inst(v), Inst::Cast(ryvex_ir::CastOp::Sext, x) if !matches!(f.inst(x), Inst::Load(..))))
            .count();
            assert!(!loops.is_empty(), "{}: {f}", arch.name());
            assert_eq!(sext_in_loops, 0, "{}: {f}", arch.name());
        }
    }
}

const ATOMICS: &str = r#"
#include <stdatomic.h>
_Atomic int x, y;
static _Atomic _Bool full;
static int message;
int reads(void) { return x + x + y; }
void read_alone(void) { x; y, (void)0; (void)x; }
void writes(void) { x = 1; x = 1; y = 2; x = 3; }
int receive(void) { while (!full) {} return message; }
void send(int v) { message = v; full = 1; message = v + 1; full = 0; message = v + 2; }
int around(void) { int a = message; int b = x; return a + b * 0 + message; }
int wait_for(int *p) { int n = 0; while (atomic_load_explicit(&x, memory_order_relaxed) == 0) n += *p; return n; }
int updates(void) { x++; x += 2; x -= 3; return --x; }
int loops(void) { x *= 3; x |= 1; return x /= 5; }
int fences(void) { int a = message; atomic_thread_fence(memory_order_acquire); a += message;
                   atomic_signal_fence(memory_order_seq_cst); return a + message; }
void builtins(int *p, long *q) { __atomic_fetch_add(p, 1, 0); __sync_fetch_and_add(q, 1); __sync_synchronize();
                                 __atomic_store_n(p, 1, 0); }
_Bool swap(int *expected) { return atomic_compare_exchange_weak(&x, expected, 5); }
int locals(void) { _Atomic int a = 4; a++; return a; }
"#;

/// The calls of atomic operations in a function and its accesses of
/// `message`, in the order of its blocks: `load_4`, `add_4`..., `read` and
/// `write`.
fn atomics(m: &Module, name: &str) -> Vec<String> {
    let f = function(m, name);
    let of_message = |a: Value| matches!(f.inst(a), Inst::Addr(s) if s == "message");
    let mut out = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        match f.inst(v) {
            Inst::Call(callee, ..) => {
                out.extend(callee.strip_prefix("__ryvex_atomic_").map(String::from));
            }
            Inst::Load(a, 0) if of_message(*a) => out.push("read".into()),
            Inst::Store(_, a, 0) if of_message(*a) => out.push("write".into()),
            _ => {}
        }
    }
    out
}

/// Every operation on an `_Atomic` object is a call, which the optimizer
/// neither removes, merges, nor moves across another or across an access of
/// memory that another thread may see; never a plain access.
#[test]
fn atomic_operations_stay_as_written() {
    for arch in ARCHS {
        for level in [Level::O0, Level::O1, Level::O2] {
            let m = compile(ATOMICS, arch, level);
            let what = format!("{} at {level:?}:\n{m}", arch.name());
            let of = |name| atomics(&m, name).join(" ");
            assert_eq!(of("reads"), "load_4 load_4 load_4", "{what}");
            assert_eq!(of("read_alone"), "load_4 load_4 load_4", "{what}");
            assert_eq!(of("writes"), "store_4 store_4 store_4 store_4", "{what}");
            assert_eq!(of("receive"), "load_1 read", "{what}");
            assert_eq!(of("send"), "write store_1 write store_1 write", "{what}");
            assert_eq!(of("around"), "read load_4 read", "{what}");
            assert_eq!(of("updates"), "add_4 add_4 add_4 add_4", "{what}");
            assert_eq!(of("loops"), ["load_4 cas_4"; 3].join(" "), "{what}");
            // The weaker orders, where the operations are in place; a fence
            // of one thread is no instruction anywhere.
            let weaker = ryvex_codegen::atomics::in_place(arch);
            let fences = if weaker { "read order read read" } else { "read fence read read" };
            assert_eq!(of("fences"), fences, "{what}");
            let builtins = if weaker { "add_4 add_8 fence put_4" } else { "add_4 add_8 fence store_4" };
            assert_eq!(of("builtins"), builtins, "{what}");
            assert_eq!(of("swap"), "cas_4", "{what}");
            assert_eq!(of("locals"), "add_4 load_4", "{what}");
            // What another thread may write is read again at each turn.
            assert_eq!(loads_in_loops(&m, "wait_for"), if level == Level::O0 { 3 } else { 1 }, "{what}");
            // No plain access of the objects themselves.
            for f in &m.functions {
                for &v in f.blocks.iter().flat_map(|b| &b.insts) {
                    if let Inst::Load(a, _) | Inst::Store(_, a, _) = f.inst(v)
                        && let Inst::Addr(s) = f.inst(*a)
                    {
                        assert!(!["x", "y", "full"].contains(&s.as_str()), "{what}");
                    }
                }
            }
        }
    }
}

/// With `-frounding-math`, the same from the start of the unit until a
/// pragma, and the key of the unit says it.
#[test]
fn the_rounding_mode_of_the_program() {
    let src = r#"
double at_start = 1.0 / 3.0;
double computed(void) { static double inner = 2.0 / 3.0; return 1.0 / 3.0 + inner; }
double infinite(void) { return -1 / 0.0; }
long integers(long *p) { long s = 0; for (int i = 0; i < 4; i++) s += p[i]; return s; }
#pragma STDC FENV_ACCESS OFF
double after(void) { return 1.0 / 3.0; }
#pragma STDC FENV_ACCESS DEFAULT
double last(void) { return 1.0 / 3.0; }
"#;
    let divisions = |f: &ryvex_ir::Function| {
        let insts = f.blocks.iter().flat_map(|b| &b.insts);
        insts.filter(|&&v| matches!(f.inst(v), Inst::Bin(ryvex_ir::BinOp::FDiv, ..))).count()
    };
    for level in [Level::O0, Level::O2] {
        let mut options = Options::new(Arch::Riscv64, level);
        options.system_include_dirs = Some(vec![]);
        let without = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap().key();
        let m = ryvex_c::compile_str("t.c", src, &options).unwrap();
        assert_eq!(divisions(function(&m, "computed")), 0, "{level:?}:\n{m}");
        options.rounding_math = true;
        assert_ne!(ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap().key(), without);
        let m = ryvex_c::compile_str("t.c", src, &options).unwrap();
        for (name, count) in [("computed", 1), ("infinite", 1), ("after", 0), ("last", 0)] {
            let f = function(&m, name);
            assert_eq!((divisions(f), f.strict_float), (count, count == 1), "{name} at {level:?}:\n{m}");
        }
        // Without floats, it is optimized as any other.
        assert!(!function(&m, "integers").strict_float, "{level:?}:\n{m}");
    }
}

/// Where `#pragma STDC FENV_ACCESS` is `ON`, the operations of a function
/// are done as written, at every level, also those nothing reads; elsewhere
/// they are computed by the compiler.
#[test]
fn the_environment_of_floats() {
    let src = r#"
int fetestexcept(int);
double folded(void) { return 1.0 / 3.0; }
#pragma STDC FENV_ACCESS ON
static inline double add(double a, double b) { return a + b; }
static double at_compile_time = 1.0 / 3.0;
double constant(void) { static double inner = 2.0 / 3.0; return 1.0 / 3.0 + at_compile_time + inner; }
int unused(double a, double b) { a / b; int f = fetestexcept(4); (void)(a / b); return f; }
double call(double a) { return add(a, a) + add(a, a); }
float narrow(void) { return 0.1; }
double exact(void) { return 0.5f; }
#pragma STDC FENV_ACCESS OFF
double after(double a) { return a * (1.0 / 4.0); }
double inside(double a, int n) {
    if (n) {
#pragma STDC FENV_ACCESS ON
        return a * (1.0 / 4.0);
    }
    return 1.0 / 8.0;
}
#pragma STDC FENV_ACCESS DEFAULT
double last(void) { return 1.0 / 3.0; }
"#;
    for arch in ARCHS {
        for level in [Level::O0, Level::O2] {
            let m = compile(src, arch, level);
            let what = format!("{} at {level:?}:\n{m}", arch.name());
            let of = |name: &str, op: ryvex_ir::BinOp| {
                let f = function(&m, name);
                let insts = f.blocks.iter().flat_map(|b| &b.insts);
                insts.filter(|&&v| matches!(f.inst(v), Inst::Bin(o, ..) if *o == op)).count()
            };
            use ryvex_ir::BinOp::{FAdd, FDiv};
            for name in ["constant", "unused", "call", "narrow", "exact", "inside"] {
                assert!(function(&m, name).strict_float, "{name}, {what}");
            }
            for name in ["folded", "after", "last"] {
                assert!(!function(&m, name).strict_float, "{name}, {what}");
                assert_eq!(of(name, FDiv), 0, "{name}, {what}");
            }
            assert_eq!((of("constant", FDiv), of("constant", FAdd)), (1, 2), "{what}");
            assert_eq!(of("unused", FDiv), 2, "{what}");
            assert_eq!((calls(function(&m, "call"), "add"), of("call", FAdd)), (2, 1), "{what}");
            assert_eq!(of("inside", FDiv), 1, "{what}");
            let casts = |name: &str| {
                let f = function(&m, name);
                f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Cast(..))).count()
            };
            assert_eq!((casts("narrow"), casts("exact")), (1, 0), "{what}");
        }
    }
}

/// The values the turns of a loop carry, and the constants stored.
#[test]
fn locals_without_a_value_begin_again() {
    let src = "
        int get(void);
        void put(int), fill(int *);
        void turns(void) { for (;;) { int x; if (get()) x = get(); if (get()) put(x); } }
        void labels(void) { again:; int x; if (get()) x = get(); if (get()) put(x); goto again; }
        void kept(void) { int x = 0; for (;;) { if (get()) x = get(); if (get()) put(x); } }
        void taken(void) { for (;;) { int x; fill(&x); put(x); } }
    ";
    for arch in ARCHS {
        let m = compile(src, arch, Level::O2);
        let count = |name: &str, what: fn(&Inst) -> bool| {
            let f = function(&m, name);
            f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| what(f.inst(v))).count()
        };
        let phis = |name| count(name, |i| matches!(i, Inst::Phi(_)));
        // `x` read or not, in one turn.
        assert_eq!((phis("turns"), phis("labels")), (1, 1), "{}:\n{m}", arch.name());
        assert_eq!(phis("kept"), 2, "{}:\n{m}", arch.name());
        assert_eq!(count("taken", |i| matches!(i, Inst::Store(..))), 0, "{}:\n{m}", arch.name());
    }
}

/// The qualifiers before a function type are of what it returns, which has
/// none (C17 6.7.6.3p5), as GCC reads them: a pointer to such a function
/// matches with and without them.
#[test]
fn qualifiers_of_a_result_are_not_of_the_function() {
    let src = "const int g(int);
        _Static_assert(_Generic(&g, const int (*)(int): 1, default: 0), \"\");
        _Static_assert(_Generic(g, int (*)(int): 1, default: 0), \"\");
        _Static_assert(__builtin_types_compatible_p(const int (int), int (int)), \"\");
        _Static_assert(!__builtin_types_compatible_p(const int *(int), int *(int)), \"\");
        int f(void) { return 0; }";
    compile(src, Arch::X86_64, Level::O0);
}

/// The functions on `long double` of the C library of PowerPC64 take 128
/// bits: where `long double` is a `double`, `__builtin_fmodl` calls `fmod`,
/// and a function the program declares itself is the one it names.
#[test]
fn functions_on_a_long_double_of_64_bits_are_those_on_double() {
    let src = "long double f(long double x, long double y) { return __builtin_fmodl(x, y); }";
    let own = "long double fmodl(long double, long double);
        long double f(long double x, long double y) { return __builtin_fmodl(x, y); }";
    let calls = |src: &str, arch: Arch, name: &str| {
        let text = compile(src, arch, Level::O0).to_string();
        text.contains(&format!("@{name}("))
    };
    for arch in [Arch::Ppc64le, Arch::Ppc64] {
        assert!(calls(src, arch, "fmod") && !calls(src, arch, "fmodl"), "{arch:?}");
        assert!(calls(own, arch, "fmodl"), "{arch:?}");
    }
    assert!(calls(src, Arch::X86_64, "fmodl"));
}

/// A bit-field that ends a comma or a statement expression keeps the type of
/// its member where nothing computes with it, as clang has it (GCC has types
/// of the width of the bit-field), and is promoted where something does.
#[test]
fn bit_fields_keep_the_type_of_their_member() {
    let src = "struct s { unsigned a : 3; unsigned long long w : 3; } s;
        #define IS(e, t) _Static_assert(__builtin_types_compatible_p(__typeof__(e), t), #e)
        void f(void) {
            IS((0, s.a), unsigned); IS(({ s.a; }), unsigned); IS(({ s.w; }), unsigned long long);
            IS((s.w, s.w), unsigned long long); IS(({ (0, s.w); }), unsigned long long);
            IS((0, s.a) + 0, int); IS(+({ s.a; }), int); IS(({ s.w; }) - 1, int);
            IS(1 ? ({ s.a; }) : s.a, int);
        }";
    compile(src, Arch::X86_64, Level::O0);
}

/// The functions of other modules whose calls say no number of vector
/// registers on x86-64: those called with a prototype, never otherwise.
#[test]
fn functions_without_variable_arguments() {
    let src = "
        int printf(const char *, ...); int old(); int both(int); int f(int); double pow(double, double); static int in(int);
        int named(int) __asm__(\"other_name\"); __attribute__((weak)) int w(int x) { return x; }
        static int in(int x) { return x; }
        int g(int x) {
            printf(\"%d\", x);
            return old(x) + both(x) + ((int (*)(int, ...))both)(x, 1) + f(x) + (int)pow(x, x) + in(x) + named(x) + w(x);
        }";
    for level in [Level::O0, Level::O2] {
        assert_eq!(compile(src, Arch::X86_64, level).fixed, ["f", "other_name", "pow", "w"]);
    }
}

/// Two local functions with the same code are one at `-O2`, but with
/// `-fno-ipa-icf`, and but for those whose addresses the program reads; the
/// lines of a debugger change nothing.
#[test]
fn functions_that_are_the_same_are_one() {
    let src = "typedef __SIZE_TYPE__ size_t;
static __attribute__((noinline)) int first(int *p, unsigned n) { int s = 0; while (n--) s += p[n] * 3; return s; }

static __attribute__((noinline)) int second(int *q, unsigned n) { int s = 0; while (n--) s += q[n] * 3; return s; }
static __attribute__((noinline)) int third(int *q, unsigned n) { int s = 0; while (n--) s += q[n] * 3; return s; }
int use(int *p, int *q) { return first(p, 9) - second(q, 9); }
int same(int *p, void *f) { return ((void *)third == f) + third(p, 2); }
";
    let names = |merges: bool, level: Level, debug: bool| {
        let mut options = Options::new(Arch::X86_64, level);
        options.system_include_dirs = Some(vec![]);
        options.merge_functions = merges;
        let m = if debug {
            let read = ryvex_c::preprocess_unit_str("test.c", src, &options).unwrap();
            let (mut unit, _) = ryvex_c::lower_debug(read).unwrap();
            ryvex_c::optimize_unit(&mut unit, &options).unwrap();
            unit.module
        } else {
            ryvex_c::compile_str("test.c", src, &options).unwrap()
        };
        m.functions.iter().filter(|f| f.linkage.is_local()).map(|f| f.name.clone()).collect::<Vec<_>>()
    };
    for debug in [false, true] {
        assert_eq!(names(true, Level::O2, debug), ["third"], "{debug}");
        assert_eq!(names(false, Level::O2, debug), ["first", "second", "third"], "{debug}");
        assert_eq!(names(true, Level::O1, debug).len(), 3, "{debug}");
    }
}
