//! `ryvex abi`: where the arguments and the result of C functions travel
//! on each target, and `--check`, which builds them by ryvex-c and by
//! clang and runs them where it can.
//!
//! The explanations need no tool. The checks need clang, and `ld.lld` and
//! qemu for Linux, `lld-link` for Windows (wine to run the programs of x86-64),
//! `ld64.lld` for macOS: without them the command says what it could not
//! do, and the tests accept it, with a message.

use std::process::Command;

const PAIR: &str = "struct dd { double a, b; }; struct dd two_doubles(struct dd x);";
const THREE: &str = "struct lll { long a, b, c; }; struct lll three_longs(struct lll x, long n);";
const MIXED: &str = "struct mix { int i; float f; double d; }; struct mix mixed(struct mix m, float f, char c);";
const PRINTF: &str = "int say(const char *format, ...);";
const WIDE: &str =
    "__int128 f(long a, __int128 b, long c, long d, long e, long f2, __int128 g, int h, unsigned __int128 i);";
/// AArch64: a packed structure of 13 bytes, in integer registers.
const PACKED: &str = "struct __attribute__((packed)) pk { char c; int i; long long l; }; \
                      struct pk packed(struct pk a, int n, struct pk b);";
/// AArch64: homogeneous aggregates when the float registers run out, on
/// the stack with their own bytes, and returned in float registers.
const LATE_FLOATS: &str = "struct f3 { float a, b, c; }; struct d3 { double a, b, c; }; \
                           struct f3 late(double, double, double, double, double, double, struct f3 x, int n, \
                           struct f3 y, float z, struct d3 w);";
const FOUR_FLOATS: &str = "struct f4 { float a[2]; struct { float b, c; } d; }; struct f4 four(struct f4 x, long n);";
/// x86-64: packed structures with members out of their alignment (the
/// class MEMORY, whole on the stack while registers are left), one whose
/// members are all in place (in registers), one whose bit-fields reach its
/// second eightbyte.
const PACKED_X86: &str = "typedef long long i64; struct __attribute__((packed)) pd { short a; double b; short c; }; \
                          struct __attribute__((packed)) pf { char a; float b; }; \
                          struct __attribute__((packed)) pa { int a; int b; }; \
                          struct __attribute__((packed)) pb { signed char a; int b : 20; signed char c; i64 d : 40; }; \
                          struct pd mixed(i64 a, i64 b, i64 c, struct pd x, i64 e, struct pf y, struct pa z, \
                          double f, struct pb w, i64 g);";
/// A structure of the class MEMORY aligned to 16 bytes, which RYVEX passes
/// on the stack at a multiple of 16 bytes, as C does, after an argument
/// on the stack that leaves it at an odd word.
const ALIGNED16: &str = "struct __attribute__((aligned(16))) a32 { long a, b, c; }; \
                         struct a32 aligned(long a, long b, long c, long d, long e, long f, long g, struct a32 x, \
                         long n);";
/// The same aligned to 32 bytes, which RYVEX passes by reference on x86-64.
const ALIGNED32: &str = "struct __attribute__((aligned(32))) a32 { long a, b, c; }; \
                         struct a32 aligned(struct a32 x, long n);";

/// Vectors of GCC: of 16 bytes (whole in a vector register on x86-64 and
/// AArch64), of 8 and 4 bytes, past the vector registers of x86-64.
const VECTORS: &str = "typedef float v4f __attribute__((vector_size(16))); \
                       typedef int v2i __attribute__((vector_size(8))); \
                       typedef signed char v4c __attribute__((vector_size(4))); \
                       typedef long long v2l __attribute__((vector_size(16))); \
                       v4f vectors(v4f a, int k, v2i b, v4c c, double d, v2l e, v4f f, v4f g, v4f h, v4f i, \
                       v4f j, v4f k2, v4f l, v2i m);";

/// `ryvex abi ARGS`: its standard output, its errors and its exit code.
fn abi(args: &[&str]) -> (String, String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("abi").args(args).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (text(&out.stdout), text(&out.stderr), out.status.code())
}

/// The explanation of a source for a target, which must be given.
fn explained(target: &str, source: &str, more: &[&str]) -> String {
    let mut args = vec!["--target", target, "-e", source];
    args.extend(more);
    let (out, err, code) = abi(&args);
    assert_eq!(code, Some(0), "ryvex abi {args:?}: {err}");
    out
}

fn has(text: &str, wanted: &[&str]) {
    for w in wanted {
        assert!(text.contains(w), "no {w:?} in:\n{text}");
    }
}

/// `_Complex` numbers have rules of their own on many targets, which the
/// command does not describe: it says so.
#[test]
fn complex_numbers_are_not_described() {
    for source in ["void f(_Complex double z);", "struct s { int n; _Complex float z[2]; }; struct s f(int);"] {
        let (_, err, code) = abi(&["--target", "x86_64", "-e", source]);
        assert!(err.contains("f takes or returns _Complex numbers"), "{err}");
        assert_eq!(code, Some(1));
    }
}

#[test]
fn two_doubles_travel_in_float_registers() {
    has(
        &explained("x86_64", PAIR, &[]),
        &[
            "x86_64-linux (System V AMD64)",
            "p1      struct dd  16 bytes, align 8",
            "bytes 0-7 in xmm0, bytes 8-15 in xmm1",
        ],
    );
    has(
        &explained("aarch64", PAIR, &[]),
        &["homogeneous float aggregate in registers: bytes 0-7 in d0, bytes 8-15 in d1"],
    );
    has(&explained("riscv64", PAIR, &[]), &["bytes 0-7 in fa0, bytes 8-15 in fa1"]);
    // Windows: by reference, the result through an address in rcx.
    has(
        &explained("x86_64-windows", PAIR, &[]),
        &[
            "by reference: the address of a copy the caller makes: rdx",
            "the caller passes the address of the result in rcx, returned in rax",
        ],
    );
}

#[test]
fn three_longs_go_to_memory() {
    // x86-64: the class MEMORY, copied to the stack, as RYVEX does.
    let out = explained("x86_64", THREE, &[]);
    has(
        &out,
        &[
            "aggregate of the class MEMORY: its bytes copied to the stack: 24 bytes at stack+0",
            "p2      long        8 bytes, align 8   integer: rsi",
            "address of the result in rdi",
        ],
    );
    assert!(!out.contains("note:"), "{out}");
    has(
        &explained("aarch64", THREE, &[]),
        &["by reference: the address of a copy the caller makes: x0", "result in x8"],
    );
    has(&explained("riscv64", THREE, &[]), &["copy the caller makes: a1", "result in a0"]);
    // `long` has 32 bits on Windows: twelve bytes, still by reference.
    has(
        &explained("x86_64-windows", THREE, &[]),
        &["struct lll  12 bytes, align 4", "copy the caller makes: rdx", "integer: r8"],
    );
}

#[test]
fn a_mixed_structure_takes_both_kinds_of_registers() {
    has(
        &explained("x86_64", MIXED, &[]),
        &["bytes 0-7 in rdi, bytes 8-15 in xmm0", "floating point: xmm1", "integer: rsi"],
    );
    has(&explained("aarch64", MIXED, &[]), &["bytes 0-7 in x0, bytes 8-15 in x1", "floating point: s0"]);
    has(
        &explained("riscv64", MIXED, &[]),
        &["bytes 0-7 in a0, bytes 8-15 in a1", "floating point: fa0", "integer: a2"],
    );
    has(
        &explained("x86_64-windows", MIXED, &[]),
        &["copy the caller makes: rdx", "floating point: xmm2", "integer: r9"],
    );
    // SPARC64 has the float and the integer of the first doubleword in one
    // register, which RYVEX says it does not do.
    has(&explained("sparc64", MIXED, &[]), &["bytes 8-15 in %d2", "floating point: %f5", "note: RYVEX does not pass"]);
}

#[test]
fn packed_structures_and_late_floats_on_arm64() {
    // A packed structure of 13 bytes: x0 and x1, as an argument and a
    // result, whatever the system.
    for target in ["aarch64", "aarch64-macos", "aarch64-windows"] {
        let out = explained(target, PACKED, &[]);
        has(
            &out,
            &[
                "p1      struct pk  13 bytes, align 1  aggregate in registers: bytes 0-7 in x0, bytes 8-12 in x1",
                "p3      struct pk  13 bytes, align 1  aggregate in registers: bytes 0-7 in x3, bytes 8-12 in x4",
                "result  struct pk  13 bytes, align 1  aggregate in registers: bytes 0-7 in x0, bytes 8-12 in x1",
            ],
        );
        assert!(!out.contains("note:"), "{target}:\n{out}");
    }
    // Three floats when two float registers are left: their 12 bytes on
    // the stack, 8 bytes aligned on Linux and Windows, at their own
    // alignment on macOS, and no later float in a register.
    for (target, places) in [
        (
            "aarch64",
            ["12 bytes at stack+0", "12 bytes at stack+16", "floating point: stack+32", "24 bytes at stack+40"],
        ),
        (
            "aarch64-windows",
            ["12 bytes at stack+0", "12 bytes at stack+16", "floating point: stack+32", "24 bytes at stack+40"],
        ),
        (
            "aarch64-macos",
            ["12 bytes at stack+0", "12 bytes at stack+12", "floating point: stack+24", "24 bytes at stack+32"],
        ),
    ] {
        let out = explained(target, LATE_FLOATS, &[]);
        has(&out, &places);
        has(
            &out,
            &[
                "p7      struct f3  12 bytes, align 4  homogeneous float aggregate on the stack",
                "p8      int",
                "integer: x0",
                "result  struct f3  12 bytes, align 4  homogeneous float aggregate in registers: bytes 0-3 in s0, \
                 bytes 4-7 in s1, bytes 8-11 in s2",
            ],
        );
        assert!(!out.contains("note:"), "{target}:\n{out}");
    }
    let out = explained("aarch64", FOUR_FLOATS, &[]);
    has(&out, &["result  struct f4  16 bytes, align 4  homogeneous float aggregate in registers: bytes 0-3 in s0"]);
    assert!(!out.contains("note:"), "{out}");
}

#[test]
fn variable_arguments() {
    let va = ["--va", "double, struct dd, float"];
    let source = format!("{PAIR} {PRINTF}");
    has(
        &explained("x86_64", &source, &va),
        &["...1    double", "floating point: xmm0", "bytes 0-7 in xmm1, bytes 8-15 in xmm2", "al holds an upper bound"],
    );
    // A float is promoted to a double.
    has(&explained("x86_64", &source, &va), &["...3    double"]);
    // Apple Silicon: every variable argument on the stack.
    has(&explained("aarch64-macos", &source, &va), &["pointer: x0", "variable: on the stack: stack+0"]);
    // Windows: a double in the integer register of its position, and in
    // its xmm register.
    has(&explained("x86_64-windows", &source, &va), &["rdx and a copy in xmm1", "copy the caller makes: r8"]);
    has(&explained("riscv64", &source, &va), &["its bits in an integer register or word", "a1"]);
    // Without --va, the rule.
    has(&explained("aarch64", PRINTF, &[]), &["...     where named arguments of their types would go"]);
}

#[test]
fn every_target_in_a_table() {
    let (out, err, code) = abi(&["--all-targets", "-e", PAIR]);
    assert_eq!(code, Some(0), "{err}");
    let rows: Vec<&str> =
        out.lines().filter(|l| l.contains("-linux ") || l.contains("-macos ") || l.contains("-windows ")).collect();
    assert_eq!(rows.len(), 17, "{out}");
    has(
        &out,
        &[
            "target             p1",
            "mips64-linux       $f12+$f13    $f0+$f2",
            "i686-linux         stack+4(16)  mem(&stack+0)",
            "riscv32-linux      fa0+fa1      fa0+fa1",
            "armv7-linux        d0+d1        d0+d1",
            "x86_64-windows     &rdx         mem(&rcx)",
        ],
    );
}

#[test]
fn int128_travels_as_two_doublewords() {
    has(
        &explained("x86_64", WIDE, &[]),
        &[
            "p2      __int128           16 bytes, align 16  integer of 128 bits, as its two doublewords in registers: \
             bytes 0-7 in rsi, bytes 8-15 in rdx",
            "p7      __int128           16 bytes, align 16  integer of 128 bits, as its two doublewords on the stack, \
             at a multiple of 16 bytes: 16 bytes at stack+16",
            "p8      int                4 bytes, align 4    integer: stack+32",
            "result  __int128           16 bytes, align 16  integer of 128 bits, as its two doublewords in registers: \
             bytes 0-7 in rax, bytes 8-15 in rdx",
        ],
    );
    has(&explained("aarch64", "void f(long a, __int128 b);", &[]), &["an even pair of registers: bytes 0-7 in x2"]);
    has(
        &explained("x86_64-windows", "__int128 f(__int128 b);", &[]),
        &["by reference: the address of a copy the caller makes: rcx", "integer of 128 bits, as its two doublewords"],
    );
    assert!(!explained("x86_64-windows", "__int128 f(__int128 b);", &[]).contains("note: RYVEX does not pass"));
}

#[test]
fn ryvex_c_and_clang_agree_on_int128() {
    for target in ["x86_64", "aarch64", "riscv64", "s390x", "aarch64-macos"] {
        let Some((out, code)) = check(target, WIDE) else { continue };
        assert_eq!(code, Some(0), "{target}:\n{out}");
        has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
        assert!(!out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
    }
    // Windows on x86-64: the arguments by reference, the result whole in
    // xmm0.
    let void = WIDE.replacen("__int128 f", "void f", 1);
    for signature in [void.as_str(), WIDE, "__int128 f(__int128 b);"] {
        if let Some((out, code)) = check("x86_64-windows", signature) {
            assert_eq!(code, Some(0), "{signature}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            assert!(!out.contains("DIFFER") && !out.contains("FAILED") && !out.contains("DISAGREE"), "{out}");
        }
    }
}

/// `_BitInt` of more than 64 bits: as an `__int128`, but whole on the stack
/// at a multiple of 8 bytes on x86-64, and returned in memory by Windows.
#[test]
fn wide_bit_integers_travel_as_clang_passes_them() {
    let f = "_BitInt(100) f(long a, _BitInt(100) b, long c, long d, unsigned _BitInt(128) e, int f, _BitInt(65) g);";
    has(
        &explained("x86_64", f, &[]),
        &[
            "p2      _BitInt(100)           16 bytes, align 8  integer of 65 to 128 bits, as its two doublewords in \
             registers: bytes 0-7 in rsi, bytes 8-15 in rdx",
            "p5      unsigned _BitInt(128)  16 bytes, align 8  aggregate on the stack: too few registers left for all \
             of it: 16 bytes at stack+0",
            "p6      int                    4 bytes, align 4   integer: r9",
        ],
    );
    for target in ["x86_64", "aarch64", "riscv64", "ppc64le", "mips64", "s390x", "aarch64-macos", "x86_64-windows"] {
        let Some((out, code)) = check(target, f) else { continue };
        assert_eq!(code, Some(0), "{target}:\n{out}");
        has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
        assert!(!out.contains("DIFFER") && !out.contains("FAILED") && !out.contains("DISAGREE"), "{target}:\n{out}");
    }
    let (_, err, code) = abi(&["--target", "i686", "-e", f]);
    assert_eq!(code, Some(1));
    assert!(err.contains("a _BitInt of more than 64 bits is not supported on this target"), "{err}");
}

/// A long double between other values: binary128 where the C compilers
/// of the target have it.
const QUAD: &str = "long double f(int a, long double b, double c, long double d);";

#[test]
fn long_double_travels_as_binary128() {
    let pair = "long double (binary128 of IEEE 754), as its two doublewords in registers: ";
    has(
        &explained("riscv64", QUAD, &[]),
        &[
            &format!("p2      long double  16 bytes, align 16  {pair}bytes 0-7 in a1, bytes 8-15 in a2"),
            "p3      double       8 bytes, align 8    floating point: fa0",
            &format!("result  long double  16 bytes, align 16  {pair}bytes 0-7 in a0, bytes 8-15 in a1"),
            "ryvex-c calls the functions of libgcc (__addtf3 and the others) for its arithmetic, as clang does",
        ],
    );
    has(
        &explained("mips64el", QUAD, &[]),
        &[
            &format!("{pair}bytes 0-7 in $f14, bytes 8-15 in $f15"),
            &format!("{pair}bytes 0-7 in $f18, bytes 8-15 in $f19"),
            &format!("{pair}bytes 0-7 in $f0, bytes 8-15 in $f2"),
        ],
    );
    has(
        &explained("sparc64", QUAD, &[]),
        &[
            &format!("{pair}bytes 0-7 in %d4, bytes 8-15 in %d6"),
            "p3      double       8 bytes, align 8    floating point: %d8",
            &format!("{pair}bytes 0-7 in %d12, bytes 8-15 in %d14"),
            "ryvex-c calls the _Qp_ functions of the C library for its arithmetic, as clang does",
        ],
    );
}

/// The 80-bit long double of x87 on x86-64 and i686 Linux: on the stack
/// whatever registers are left (at a multiple of 16 bytes on x86-64), a
/// structure that holds one too, the result in st0, a structure of a lone
/// one as well on x86-64.
const X87: &str = "struct one { long double v; }; struct mix { char c; long double v; }; \
                   long double f(int a, long double b, double c, struct one d, struct mix e, long double g, long h);";

#[test]
fn long_double_of_x87() {
    let x87 = "long double (80-bit extended of x87)";
    let out = explained("x86_64", X87, &[]);
    has(
        &out,
        &[
            "p1      int          4 bytes, align 4    integer: rdi",
            &format!(
                "p2      long double  16 bytes, align 16  {x87} on the stack, at a multiple of 16 bytes: 16 bytes at stack+0"
            ),
            "p3      double       8 bytes, align 8    floating point: xmm0",
            "p4      struct one   16 bytes, align 16  aggregate of the class MEMORY: its bytes copied to the stack: 16 bytes at stack+16",
            "p5      struct mix   32 bytes, align 16  aggregate of the class MEMORY: its bytes copied to the stack: 32 bytes at stack+32",
            &format!(
                "p6      long double  16 bytes, align 16  {x87} on the stack, at a multiple of 16 bytes: 16 bytes at stack+64"
            ),
            "p7      long         8 bytes, align 8    integer: rsi",
            &format!("result  long double  16 bytes, align 16  {x87}: st0"),
            "long double: the 80-bit extended type of x87, as the C compilers of this system have it",
        ],
    );
    assert!(!out.contains("note: RYVEX does not pass"), "{out}");
    has(
        &explained("x86_64", "struct one { long double v; }; struct one f(void);", &[]),
        &[&format!("aggregate of a lone {x87}, as its member: st0")],
    );
    has(
        &explained("i686", X87, &[]),
        &[
            &format!("p2      long double  12 bytes, align 4  {x87}: its 12 bytes on the stack: 12 bytes at stack+4"),
            "p3      double       8 bytes, align 4   floating point: stack+16:stack+20",
            "p4      struct one   12 bytes, align 4  aggregate: its bytes copied to the stack: 12 bytes at stack+24",
            &format!("result  long double  12 bytes, align 4  {x87}: st0"),
        ],
    );
    // macOS on x86-64 keeps the double of the machine.
    has(
        &explained("x86_64-macos", "long double f(long double b);", &[]),
        &["p1      long double  8 bytes, align 8  floating point: xmm0", "the 80 bits of x87"],
    );
}

#[test]
fn ryvex_c_and_clang_agree_on_long_double_of_x87() {
    let va = "long double f(int n, ...); long double g(void) { return f(3, 1.5L, 2, 2.5L, 3.0, 4.5L); }";
    for target in ["x86_64", "i686"] {
        for source in [X87, va, "struct one { long double v; }; struct one f(struct one a, long double b);"] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            has(&out, &["caller ryvex -O2  callee clang      ok", "ryvex-c and clang agree (executed"]);
        }
    }
}

/// Homogeneous aggregates of long double, a structure with one among
/// other members, and long doubles past the vector registers of AArch64.
const QUAD_RECORDS: &str = "struct two { long double a, b; }; struct mixed { char c; long double v; }; \
                            struct two f(int a, long double b, double c, struct two d, struct mixed e, \
                            long double g, long double h, long double i, long double j, long double k);";

#[test]
fn long_double_of_aarch64_and_riscv32() {
    let whole = "long double (binary128 of IEEE 754), whole in a vector register";
    let hfa = "homogeneous aggregate of long double (binary128 of IEEE 754), each whole in a vector register";
    has(
        &explained("aarch64", QUAD_RECORDS, &[]),
        &[
            &format!("p2      long double   16 bytes, align 16  {whole}: q0"),
            "p3      double        8 bytes, align 8    floating point: d1",
            &format!("p4      struct two    32 bytes, align 16  {hfa}: bytes 0-15 in q2, bytes 16-31 in q3"),
            "p5      struct mixed  32 bytes, align 16  by reference: the address of a copy the caller makes: x1",
            &format!("p9      long double   16 bytes, align 16  {whole}: q7"),
            "p10     long double   16 bytes, align 16  long double (binary128 of IEEE 754), whole on the stack at a \
             multiple of 16 bytes: too few vector registers left: 16 bytes at stack+0",
            &format!("result  struct two    32 bytes, align 16  {hfa}: bytes 0-15 in q0, bytes 16-31 in q1"),
            "ryvex-c calls the functions of libgcc (__addtf3 and the others) for its arithmetic, as clang does",
        ],
    );
    let reference = "by reference: the address of a copy the caller makes";
    has(
        &explained("riscv32", QUAD_RECORDS, &[]),
        &[
            "p1      int           4 bytes, align 4    integer: a1",
            &format!("p2      long double   16 bytes, align 16  {reference}: a2"),
            &format!("p4      struct two    32 bytes, align 16  {reference}: a3"),
            &format!("p9      long double   16 bytes, align 16  {reference}: stack+0"),
            "result  struct two    32 bytes, align 16  in memory (sret): the caller passes the address of the result in a0",
        ],
    );
    for target in ["aarch64", "riscv32", "s390x"] {
        let out = explained(target, QUAD, &[]);
        assert!(!out.contains("does not pass this signature as the C convention does"), "{target}:\n{out}");
    }
}

/// s390x: a binary128 long double of 16 bytes aligned to 8, by the address
/// of a copy as every value of more than 8 bytes, a structure that holds
/// one too, and returned in memory.
#[test]
fn long_double_of_s390x() {
    let reference = "by reference: the address of a copy the caller makes";
    let out = explained("s390x", QUAD_RECORDS, &[]);
    has(
        &out,
        &[
            "p1      int           4 bytes, align 4   integer: r3",
            &format!("p2      long double   16 bytes, align 8  {reference}: r4"),
            "p3      double        8 bytes, align 8   floating point: f0",
            &format!("p4      struct two    32 bytes, align 8  {reference}: r5"),
            &format!("p5      struct mixed  24 bytes, align 8  {reference}: r6"),
            &format!("p6      long double   16 bytes, align 8  {reference}: stack+160"),
            &format!("p10     long double   16 bytes, align 8  {reference}: stack+192"),
            "result  struct two    32 bytes, align 8  in memory (sret): the caller passes the address of the result in r2",
            "ryvex-c computes with the instructions of the processor for it",
        ],
    );
    assert!(!out.contains("does not pass this signature as the C convention does"), "{out}");
    has(
        &explained("s390x", "struct one { long double v; }; struct one f(long double a);", &[]),
        &[
            &format!("p1      long double  16 bytes, align 8  {reference}: r3"),
            "result  struct one   16 bytes, align 8  in memory (sret): the caller passes the address of the result in r2",
        ],
    );
}

#[test]
fn ryvex_c_and_clang_agree_on_long_double_of_aarch64_riscv32_and_s390x() {
    let va = "long double f(int n, ...); long double g(void) { return f(3, 1.5L, 2, 2.5L, 3.0, 4.5L); }";
    let one = "struct one { long double v; }; struct one f(struct one a, long double b);";
    for target in ["aarch64", "riscv32", "s390x"] {
        let sources: &[&str] = if target == "s390x" { &[QUAD, QUAD_RECORDS, va, one] } else { &[QUAD, QUAD_RECORDS] };
        for &source in sources {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            has(&out, &["caller ryvex -O2  callee clang      ok", "ryvex-c and clang agree (executed"]);
        }
    }
}

#[test]
fn ryvex_c_and_clang_agree_on_long_double() {
    // On SPARC64 the source has no variable arguments: clang 18 reads a
    // variable long double at the next place, not at the even one where
    // its callers and GCC put it.
    for target in ["riscv64", "loongarch64", "mips64el", "mips64", "sparc64"] {
        let Some((out, code)) = check(target, QUAD) else { continue };
        assert_eq!(code, Some(0), "{target}:\n{out}");
        has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
        assert!(!out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
    }
}

#[test]
fn vectors_travel_as_clang_passes_them() {
    let out = explained("x86_64", VECTORS, &[]);
    has(
        &out,
        &[
            "vector of 16 bytes, whole in a vector register: xmm0",
            "vector in registers: bytes 0-7 in xmm1",
            "vector in registers: bytes 0-3 in rsi",
            "vector of 16 bytes, whole on the stack at a multiple of 16 bytes: too few vector registers left",
        ],
    );
    for target in ["aarch64", "aarch64-macos", "aarch64-windows"] {
        let out = explained(target, VECTORS, &[]);
        has(&out, &["vector of 16 bytes, whole in a vector register: q0", "vector in registers: bytes 0-7 in d1"]);
        assert!(!out.contains("note: RYVEX does not pass"), "{target}:\n{out}");
    }
    let pairs =
        "typedef float v4f __attribute__((vector_size(16))); struct p { v4f a, b; }; struct p f(struct p, struct p);";
    let out = explained("aarch64-macos", pairs, &[]);
    has(&out, &["homogeneous aggregate of vectors in registers: bytes 0-15 in q2, bytes 16-31 in q3"]);
    let out = explained("x86_64-windows", VECTORS, &[]);
    has(
        &out,
        &["by reference: the address of a copy the caller makes: rcx", "vector, whole in a vector register: xmm0"],
    );
    let out = explained("riscv64", VECTORS, &[]);
    has(&out, &["vector in registers: bytes 0-7 in a0, bytes 8-15 in a1"]);
    // Where clang wants vector registers RYVEX does not use: a note.
    for target in ["i686", "ppc64le"] {
        let out = explained(target, VECTORS, &[]);
        has(&out, &["note: RYVEX does not pass this signature as the C convention does (a vector"]);
    }
    // `va_arg` reads a vector where clang's caller puts it, but where calls
    // refuse it.
    let va = "typedef float v4f __attribute__((vector_size(16))); int f(int, ...);";
    for target in ["x86_64", "aarch64", "riscv64", "x86_64-windows"] {
        let out = explained(target, va, &["--va", "v4f"]);
        assert!(!out.contains("va_arg does not read"), "{target}:\n{out}");
    }
    let out = explained("ppc64le", va, &["--va", "v4f"]);
    has(
        &out,
        &["RYVEX: va_arg does not read float __attribute__((vector_size(16))) (a vector of 16 bytes passed by value"],
    );
}

#[test]
fn ryvex_c_and_clang_agree_on_vectors() {
    for target in ["x86_64", "aarch64", "riscv64", "x86_64-windows", "aarch64-macos", "aarch64-windows"] {
        let Some((out, code)) = check(target, VECTORS) else { continue };
        assert_eq!(code, Some(0), "{target}:\n{out}");
        has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
        assert!(!out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
    }
}

/// `_Float16`: the low part of a float register, or two bytes of memory.
const HALVES: &str = "struct h { _Float16 a; }; struct h3 { _Float16 a[3]; }; struct hf { _Float16 a; float b; }; \
                      struct h7 { _Float16 a[7]; }; struct ih { int i; _Float16 a; };
                      _Float16 f(_Float16, struct h, struct h3, int, struct hf, _Float16, struct h7, struct ih, _Float16);";

#[test]
fn floats_of_16_bits() {
    has(
        &explained("x86_64", HALVES, &[]),
        &[
            "p1      _Float16   2 bytes, align 2   floating point: xmm0",
            "aggregate in registers: bytes 0-5 in xmm2",
            "aggregate in registers: bytes 0-7 in xmm5, bytes 8-13 in xmm6",
            "result  _Float16   2 bytes, align 2   floating point: xmm0",
        ],
    );
    // The members of a homogeneous aggregate, one in each register.
    has(
        &explained("aarch64", HALVES, &[]),
        &["homogeneous float aggregate in registers: bytes 0-1 in s2, bytes 2-3 in s3, bytes 4-5 in s4"],
    );
    // i686 returns it in a register of SSE, not in that of x87.
    has(
        &explained("i686", HALVES, &[]),
        &["6 bytes at stack+8", "result  _Float16   2 bytes, align 2   floating point: xmm0"],
    );
    has(&explained("riscv64", HALVES, &[]), &["floating point: fa0", "bytes 0-3 in fa2, bytes 4-7 in fa3"]);
    let (_, err, code) = abi(&["--target", "mips64", "-e", "_Float16 f(void);"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("_Float16"), "{err}");
}

#[test]
fn ryvex_c_and_clang_agree_on_floats_of_16_bits() {
    let result = "struct hf { _Float16 a; float b; }; struct hf f(struct hf, _Float16, _Float16);";
    for target in ["x86_64", "i686", "aarch64", "riscv64", "riscv32", "armv7", "loongarch64", "x86_64-windows"] {
        for source in [HALVES, result] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            assert!(!out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
        }
    }
}

#[test]
fn what_is_refused() {
    let (_, err, code) = abi(&["--target", "i686", "-e", "__int128 f(__int128 a);"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("__int128 is not supported on this target"), "{err}");
    let (_, err, code) = abi(&["-e", "int f();"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("without a prototype"), "{err}");
    let (_, err, code) = abi(&["--target", "wasm32", "-e", PAIR]);
    assert_eq!(code, Some(1));
    assert!(err.contains("no calling convention for wasm32"), "{err}");
    let (_, err, _) = abi(&["-e", PAIR, "nothing"]);
    assert!(err.contains("no function nothing is declared"), "{err}");
}

#[test]
fn the_help_names_the_command() {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("help").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("abi [--target T | --all-targets] [--check] FILE.c [FUNC]"));
    let (out, _, code) = abi(&["--help"]);
    assert_eq!(code, Some(0));
    has(&out, &["--all-targets", "--check", "--va TYPES"]);
}

/// A check of a source on a target: what it printed, and whether it ran
/// the programs. `None` when the tools are missing (with a message).
fn check(target: &str, source: &str) -> Option<(String, Option<i32>)> {
    let (out, err, code) = abi(&["--check", "--target", target, "-e", source]);
    assert!(err.is_empty() || code == Some(1), "{err}");
    if out.contains("check: not done") || out.contains("programs: not built") {
        eprintln!("{target}: the tools of the check are missing: skipped\n{out}");
        return None;
    }
    Some((out, code))
}

#[test]
fn ryvex_c_and_clang_agree_on_linux() {
    for target in ["x86_64", "aarch64", "riscv64"] {
        for source in [PAIR, MIXED, PRINTF] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            if out.contains("not executed") {
                eprintln!("{target}: linked only: {out}");
                has(&out, &["the programs link"]);
            } else {
                has(&out, &["caller ryvex -O2  callee clang      ok", "ryvex-c and clang agree (executed"]);
            }
        }
    }
}

#[test]
fn ryvex_c_and_clang_agree_on_arm64_packed_structures_and_late_floats() {
    // Linux: run under qemu, each side by ryvex-c at -O0 and -O2 and by
    // clang. macOS and Windows: the lowerings compared, the programs
    // linked.
    for target in ["aarch64", "aarch64-macos", "aarch64-windows"] {
        for source in [PACKED, LATE_FLOATS, FOUR_FLOATS] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            assert!(!out.contains("note:") && !out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
            if target != "aarch64" {
                has(&out, &["compared only: the lowerings agree and the programs link"]);
            } else if out.contains("not executed") {
                eprintln!("{target}: linked only: {out}");
                has(&out, &["the programs link"]);
            } else {
                has(
                    &out,
                    &[
                        "caller ryvex -O0  callee clang      ok",
                        "caller clang      callee ryvex -O2  ok",
                        "ryvex-c and clang agree (executed",
                    ],
                );
            }
        }
    }
}

/// x86-64: the packed structures with a member out of its alignment go to
/// the stack, and the integers after them take the registers left; the
/// others travel in registers.
#[test]
fn packed_structures_on_x86_64() {
    let out = explained("x86_64", PACKED, &[]);
    has(
        &out,
        &[
            "p1      struct pk  13 bytes, align 1  aggregate of the class MEMORY: its bytes copied to the stack: \
             13 bytes at stack+0",
            "p2      int        4 bytes, align 4   integer: rsi",
            "13 bytes at stack+16",
            "the caller passes the address of the result in rdi, returned in rax",
        ],
    );
    assert!(!out.contains("note:"), "{out}");
    let out = explained("x86_64", PACKED_X86, &[]);
    has(
        &out,
        &[
            "p4      struct pd  12 bytes, align 1  aggregate of the class MEMORY: its bytes copied to the stack: \
             12 bytes at stack+0",
            "p5      long long  8 bytes, align 8   integer: r8",
            "p6      struct pf  5 bytes, align 1   aggregate of the class MEMORY: its bytes copied to the stack: \
             5 bytes at stack+16",
            "p7      struct pa  8 bytes, align 1   aggregate in registers: bytes 0-7 in r9",
            "p8      double     8 bytes, align 8   floating point: xmm0",
            "p9      struct pb  10 bytes, align 1  aggregate on the stack: too few registers left for all of it: \
             10 bytes at stack+24",
            "p10     long long  8 bytes, align 8   integer: stack+40",
        ],
    );
    assert!(!out.contains("note:"), "{out}");
}

#[test]
fn ryvex_c_and_clang_agree_on_packed_and_large_structures() {
    // Run natively on x86-64 and under qemu elsewhere, each side by
    // ryvex-c at -O0 and -O2 and by clang.
    for target in ["x86_64", "aarch64", "riscv64"] {
        for source in [PACKED, PACKED_X86, THREE] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            assert!(!out.contains("note:") && !out.contains("DIFFER") && !out.contains("FAILED"), "{target}:\n{out}");
            if out.contains("not executed") {
                eprintln!("{target}: linked only: {out}");
                has(&out, &["the programs link"]);
            } else {
                has(&out, &["caller ryvex -O0  callee clang      ok", "ryvex-c and clang agree (executed"]);
            }
        }
    }
}

#[test]
fn a_disagreement_is_found_and_announced() {
    // ryvex-c passes a structure of the class MEMORY aligned to 32 bytes
    // by reference on x86-64, and says so; one aligned to 16 as C does.
    if let Some((out, code)) = check("x86_64", ALIGNED16) {
        assert_eq!(code, Some(0), "{out}");
        has(&out, &["p8      struct a32", "32 bytes at stack+16", "ryvex-c and clang agree (executed"]);
    }
    let Some((out, code)) = check("x86_64", ALIGNED32) else { return };
    assert_eq!(code, Some(1), "{out}");
    has(
        &out,
        &[
            "p1: clang a copy on the stack, ryvex-c the address of a copy",
            "FAILED: ryvex-c does not compile the caller",
            "ryvex-c and clang DISAGREE, as the notes above say",
        ],
    );
}

#[test]
fn macos_and_windows_on_arm64_are_compared_not_run() {
    for target in ["aarch64-macos", "x86_64-macos"] {
        let Some((out, code)) = check(target, MIXED) else { continue };
        assert_eq!(code, Some(0), "{out}");
        has(&out, &["linked (not run)", "compared only", "not executed: macOS programs never run here"]);
    }
    if let Some((out, code)) = check("aarch64-windows", PAIR) {
        assert_eq!(code, Some(0), "{out}");
        has(&out, &["linked by lld-link, not executed: nothing runs Windows on ARM64 programs here"]);
    }
}

#[test]
fn windows_on_x86_64_runs_under_wine() {
    let Some((out, code)) = check("x86_64-windows", &format!("{MIXED} {PRINTF}")) else { return };
    assert_eq!(code, Some(0), "{out}");
    if out.contains("no wine") {
        eprintln!("no wine: the programs are linked, not run");
        has(&out, &["linked by lld-link, not executed: no wine on this machine"]);
    } else {
        has(&out, &["ryvex-c and clang agree (executed under"]);
    }
}

#[test]
fn the_targets_of_32_bits() {
    // i686: every argument on the stack, every aggregate returned through
    // a hidden pointer the function takes off the stack.
    has(
        &explained("i686", PAIR, &[]),
        &[
            "i686-linux (System V i386)",
            "p1      struct dd  16 bytes, align 4  aggregate: its bytes copied to the stack: 16 bytes at stack+4",
            "the address of the result in stack+0, returned in eax",
        ],
    );
    has(
        &explained("i686", THREE, &[]),
        &["struct lll  12 bytes, align 4", "long        4 bytes, align 4   integer: stack+16"],
    );
    // RISC-V 32: two doubles in float registers; more than 8 bytes of
    // integers by reference.
    has(&explained("riscv32", PAIR, &[]), &["riscv32-linux (RISC-V ILP32D)", "bytes 0-7 in fa0, bytes 8-15 in fa1"]);
    has(&explained("riscv32", THREE, &[]), &["copy the caller makes: a1", "integer: a2", "result in a0"]);
    // A long long in a pair of registers; variable ones of 8 bytes in an
    // even pair, the odd register before them left empty.
    has(
        &explained("riscv32", "int f(int a, long long b, ...);", &["--va", "int, long long, double"]),
        &["integer: a1:a2", "integer: a3", "integer: a4:a5", "a6:a7"],
    );
    has(
        &explained("i686", "long long f(int a, long long b, double c);", &[]),
        &["stack+4:stack+8", "stack+12:stack+16", "eax:edx"],
    );
}

#[test]
fn armv7_hard_float() {
    // Homogeneous aggregates in float registers, a float filling the hole
    // a double leaves, a long long in an even pair.
    has(
        &explained("armv7", PAIR, &[]),
        &[
            "armv7-linux (AAPCS-VFP, the hard-float EABI)",
            "p1      struct dd  16 bytes, align 8  homogeneous float aggregate in registers: bytes 0-7 in d0, bytes 8-15 in d1",
        ],
    );
    has(
        &explained(
            "armv7",
            "struct t3 { float a, b, c; }; struct t3 g(double a, float b, struct t3 c, float d, long long e, int f);",
            &[],
        ),
        &[
            "floating point: d0",
            "floating point: s2",
            "bytes 0-3 in s3",
            "integer: r0:r1",
            "integer: r2",
            "in s0, bytes 4-7 in s1",
        ],
    );
    // Other aggregates in words, from an even register when aligned to 8,
    // split with the stack; a result of more than 4 bytes in memory.
    has(
        &explained("armv7", THREE, &[]),
        &["bytes 0-3 in r1, bytes 4-7 in r2, bytes 8-11 in r3", "integer: stack+0", "address of the result in r0"],
    );
    has(
        &explained("armv7", MIXED, &[]),
        &["bytes 0-3 in r2, bytes 4-7 in r3, bytes 8-11 in stack+0", "floating point: s0", "p3      char"],
    );
    // Variable arguments: the base standard for the whole call.
    has(
        &explained("armv7", "int f(int a, long long b, ...);", &["--va", "int, long long, double"]),
        &["integer: r2:r3", "integer: stack+8:stack+12", "stack+16:stack+20", "the base standard"],
    );
}

#[test]
fn ryvex_c_and_clang_agree_on_the_targets_of_32_bits() {
    let va = "int f(const char *format, ...); int g(void) { return f(\"\", 1, 2LL, 3.0, 4, 5LL, 6.0, 7LL); }";
    let structs = "struct s { char c; long long l; }; struct t { float a, b; }; struct p { double x; int y; }; \
                   struct p f(struct p, long long, float, struct s, double, char, struct t, int, long long);";
    for target in ["i686", "riscv32", "armv7"] {
        for source in [PAIR, THREE, MIXED, PRINTF, va, structs] {
            let Some((out, code)) = check(target, source) else { continue };
            assert_eq!(code, Some(0), "{target}:\n{out}");
            has(&out, &["lowering: clang's IR passes every parameter and the result as ryvex-c's classes do"]);
            if out.contains("not executed") {
                eprintln!("{target}: linked only: {out}");
                has(&out, &["the programs link"]);
            } else {
                has(&out, &["caller ryvex -O2  callee clang      ok", "ryvex-c and clang agree (executed"]);
            }
        }
    }
}
