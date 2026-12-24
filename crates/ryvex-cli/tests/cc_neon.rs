//! The functions of `<arm_neon.h>`, and those of `<arm_acle.h>` that need an
//! extension: programs made from the table of the compiler call each on many
//! values, with every constant operand, and print a number for what it gave.
//! The programs of `ryvex cc` for AArch64 Linux, at `-O0` and `-O2`, print
//! what those of clang print, under QEMU. A few functions of the table are
//! compiled for the other systems too.
//!
//! What a program does with the types, the structures and the barriers is
//! in programs that check themselves (`tests/simd/neon.c`), and how vectors
//! cross calls is compared with the objects of clang. The tests are skipped,
//! with a message, when the tools are missing.
//!
//! `RYVEX_NEON_PROGRAM=DIRECTORY` leaves the programs there.

mod cross;

use cross::{AARCH64, Cross, TempDir};
use ryvex_c::simd::neon::{Elem, Kind, Row, all};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::process::Command;

/// The extensions of the programs: every one that the functions need.
const MARCH: &str = "-march=armv8.6-a+aes+sha2+sha3+fp16";

/// A program: its name, and whether a function is in it.
type Part = (&'static str, fn(&str) -> bool);

/// A function is in the first program that takes it.
const PARTS: [Part; 5] = [
    ("casts", |n| n.starts_with("vreinterpret")),
    ("memory", |n| n.starts_with("vld") || n.starts_with("vst")),
    ("products", |n| n.starts_with("vm") || n.starts_with("vqd") || n.starts_with("vqrd") || n.starts_with("vf")),
    ("shifts", |n| ["vsh", "vqsh", "vrsh", "vqrsh", "vsr", "vrsr", "vsl", "vcvt"].iter().any(|s| n.starts_with(s))),
    ("others", |_| true),
];

fn c_type(kind: Kind) -> String {
    match kind {
        Kind::Void => "void".into(),
        Kind::Pointer { written: true, .. } => "void *".into(),
        Kind::Pointer { .. } => "const void *".into(),
        Kind::Lane(_) | Kind::Constant(..) => "int".into(),
        kind => kind.type_name().expect("a type"),
    }
}

/// The bytes of the floats of a result, whose NaNs may be those of any
/// operand; 0 for the others.
fn nans(row: &Row) -> u32 {
    let (Kind::Scalar(e) | Kind::Vector(e, _) | Kind::Several(e, ..)) = row.ret else { return 0 };
    let moved = ["vld", "vreinterpret", "vget", "vset", "vdup", "vcopy", "vcreate", "vmov", "vbsl", "vrev", "vcombine"]
        .iter()
        .chain(&["vext", "vzip", "vuzp", "vtrn"])
        .any(|n| row.name.starts_with(n));
    if e.is_float() && !moved { e.bits / 8 } else { 0 }
}

/// The part of the program for a function: `t_NAME`.
fn part(row: &Row, out: &mut String) {
    let mut args = vec![];
    let mut constants = vec![];
    let mut written = false;
    // The loops: over the values of one parameter, or of two.
    let mut free = 0;
    for (k, &p) in row.params.iter().enumerate() {
        let index = match free {
            0 => "i".to_string(),
            1 => "j".to_string(),
            _ => format!("(i * 7 + j * 5 + {k}) % N"),
        };
        match p {
            Kind::Lane(n) => constants.push((k, (0..n).collect::<Vec<u32>>())),
            Kind::Constant(low, high) => {
                let some = |n: &u32| high < 32 || *n < 9 || *n > high - 3 || [15, 16, 17, 31, 32, 33, 47].contains(n);
                constants.push((k, (low..=high).filter(some).collect()));
            }
            _ => free += 1,
        }
        args.push(match p {
            Kind::Pointer { written: true, .. } => {
                written = true;
                "written + 3".to_string()
            }
            Kind::Pointer { .. } => format!("V[0] + {index} * 13"),
            Kind::Scalar(Elem { bits: 64, kind: 'f' }) => format!("V[{index}] + 8"),
            Kind::Scalar(e) if !e.is_float() => format!("&I[{index}]"),
            _ => format!("V[{index}]"),
        });
    }
    // The constants tried, together when there are two.
    let mut calls: Vec<Vec<(usize, u32)>> = vec![vec![]];
    for (k, tried) in &constants {
        calls = calls.iter().flat_map(|c| tried.iter().map(move |&n| [&c[..], &[(*k, n)]].concat())).collect();
    }
    // Its constants the parameters of a function that becomes a part of this
    // one, with `LATER`.
    let mut name = row.name.clone();
    if !constants.is_empty() {
        name = format!("later_{name}");
        let params: Vec<String> = row.params.iter().enumerate().map(|(k, &p)| format!("{} a{k}", c_type(p))).collect();
        let given: Vec<String> = (0..params.len()).map(|k| format!("a{k}")).collect();
        let (ret, params, given) = (c_type(row.ret), params.join(", "), given.join(", "));
        let give = if row.ret == Kind::Void { "" } else { "return " };
        writeln!(out, "#ifdef LATER\nstatic inline __attribute__((always_inline)) {ret} {name}({params}) {{").unwrap();
        writeln!(out, "    {give}{}({given});\n}}\n#else\n#define {name} {}\n#endif", row.name, row.name).unwrap();
    }
    writeln!(out, "static void t{}(void) {{", row.name).unwrap();
    for (c, call) in calls.iter().enumerate() {
        // Fewer pairs of values for each of many constants.
        let second = match (free, calls.len()) {
            (0 | 1, _) => format!("j = {c} % N, m = 0; m < 1; m++"),
            (_, 1) => "j = 0; j < N; j++".into(),
            (_, 2..=8) => format!("j = (i * 5 + {c}) % N, m = 0; m < 3; m++, j = (j + 11) % N"),
            _ => format!("j = (i * 5 + {c}) % N, m = 0; m < 1; m++"),
        };
        let first = if free == 0 { "i = 0; i < 1" } else { "i = 0; i < N" };
        write!(out, "    for (int {first}; i++) for (int {second}) {{").unwrap();
        let mut given = vec![];
        for (k, a) in args.iter().enumerate() {
            if let Some((_, n)) = call.iter().find(|c| c.0 == k) {
                given.push(n.to_string());
                continue;
            }
            let t = c_type(row.params[k]);
            if let Kind::Pointer { .. } = row.params[k] {
                write!(out, " {t} a{k} = {a};").unwrap();
            } else {
                write!(out, " {t} a{k}; memcpy(&a{k}, {a}, sizeof a{k});").unwrap();
            }
            given.push(format!("a{k}"));
        }
        if written {
            write!(out, " memset(written, 0xa5, sizeof written);").unwrap();
        }
        let call = format!("{name}({})", given.join(", "));
        if row.ret == Kind::Void {
            write!(out, " {call};").unwrap();
        } else {
            write!(out, " {} r = {call}; add(&r, sizeof r, {});", c_type(row.ret), nans(row)).unwrap();
        }
        if written {
            write!(out, " add(written, sizeof written, 0);").unwrap();
        }
        out.push_str(" }\n");
    }
    out.push_str("}\n");
}

/// The program for these functions.
fn program(rows: &[&Row]) -> String {
    let mut out = String::from(
        r#"#include <arm_neon.h>
#include <arm_acle.h>
#include <arm_fp16.h>
#include <stdio.h>
#include <string.h>
#define N 24
typedef unsigned long long u64;
static _Alignas(32) unsigned char V[N + 4][32], written[96];
static __uint128_t I[N];
static u64 hash;
static int show;
/* What a function gave, its NaNs made one. */
static __attribute__((noinline)) void add(const void *p, int size, int lane) {
    unsigned char b[128];
    memcpy(b, p, size);
    for (int i = 0; lane && i < size; i += lane) {
        __fp16 h; float f; double d;
        memcpy(&h, b + i, 2);
        if (lane == 2) d = h;
        else if (memcpy(&f, b + i, 4), lane == 8) memcpy(&d, b + i, 8);
        else d = f;
        if (d != d) memset(b + i, 0x7f, lane);
    }
    for (int i = 0; i < size; i++) {
        if (show) printf("%s%02x", i % 4 ? "" : " ", b[i]);
        hash = (hash ^ b[i]) * 0x100000001b3ull;
    }
    if (show) puts("");
}
static void values(void) {
    static const unsigned f[] = {0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc00001, 0xffc12345,
        0x7f7fffff, 0xff7fffff, 1, 0x80000001, 0x007fffff, 0x3f000000, 0x40200000, 0xc0600000, 0x4f000000, 0xcf000000,
        0x4eff0000, 0x3dcccccd, 0x7fa00001, 0x4b000001, 0x42c80000, 0x3effffff};
    static const u64 d[] = {0, 1ull << 63, 0x3ff0000000000000, 0xbff0000000000000, 0x7ff0000000000000, 0xfff0000000000000,
        0x7ff8000000000001, 0xfff8000012345678, 0x7fefffffffffffff, 1, 0x800fffffffffffff, 0x3fe0000000000000,
        0x4004000000000000, 0x41dfffffffc00000, 0xc1e0000000000000, 0x3fb999999999999a, 0x7ff4000000000001,
        0x47efffffe0000000, 0x47efffffffffffff, 0x3690000000000000, 0xc059000000000000, 0x3ff0000000000001,
        0x4330000000000001, 0x43e0000000000000};
    static const unsigned short h[] = {0, 0x8000, 0x3c00, 0xbc00, 0x7c00, 0xfc00, 0x7e01, 0xfd23, 0x7bff, 0xfbff, 1, 0x8001,
        0x3ff, 0x400, 0x3800, 0x4100, 0xc300, 0x2e66, 0x7800, 0xf800, 0x5640, 0x37ff, 0x7801, 0x4500};
    static const u64 n[] = {0, 1, ~0ull, 0x8000000000000000, 0x7fffffffffffffff, 0x80000000, 0x7fffffff, 0xffffffff,
        2, 3, 5, 8, 15, 16, 17, 31, 32, 63, 64, 0xdeadbeefcafebabe, 0x0123456789abcdef, 0x8080, 0xff01, 0xfffffffffffffff0};
    u64 r = 88172645463325252ull;
    for (int i = 0; i < N; i++) I[i] = (__uint128_t)n[(i * 7 + 2) % N] << 64 | n[i];
    for (int i = 0; i < N + 4; i++)
        for (int k = 0; k < 32; k++) {
            r ^= r << 13, r ^= r >> 7, r ^= r << 17;
            V[i][k] = r >> 24;
        }
    for (int i = 0; i < 6; i++) memcpy(V[i], f + 4 * i, 16), memcpy(V[i] + 16, f + (4 * i + 6) % 20, 16);
    for (int i = 0; i < 8; i++) memcpy(V[6 + i], d + 2 * i, 16), memcpy(V[6 + i] + 16, d + 2 * i + 8, 16);
    /* Bytes at their ends, small numbers of lanes and of shifts. */
    static const unsigned char ends[] = {0, 1, 0x7f, 0x80, 0xff, 0x81, 2, 0xfe};
    for (int k = 0; k < 32; k++) {
        V[14][k] = ends[k % 8], V[15][k] = ends[k / 2 % 8], V[16][k] = k % 2 ? 0x80 : 0, V[17][k] = k % 2 ? 0x7f : 0xff;
        V[18][k] = k * 7 % 32, V[19][k] = k * 5 % 66, V[20][k] = k % 4 ? 0 : k + 1, V[21][k] = k % 8 ? 0 : 3 * k;
        V[22][k] = -(k % 9), V[23][k] = k % 2 ? 0 : k + 3;
    }
    memcpy(V[21], h, 32), memcpy(V[22], h + 8, 32), memcpy(V[23] + 16, h, 16);
}
"#,
    );
    for row in rows {
        part(row, &mut out);
    }
    out.push_str("static const struct { const char *name; void (*f)(void); } T[] = {\n");
    for row in rows {
        writeln!(out, "    {{\"{0}\", t{0}}},", row.name).unwrap();
    }
    out.push_str(
        r#"};
int main(int argc, char **argv) {
    values();
    show = argc > 1;
    for (unsigned i = 0; i < sizeof T / sizeof *T; i++) {
        if (show && strcmp(argv[1], T[i].name)) continue;
        hash = 0xcbf29ce484222325ull;
        T[i].f();
        printf("%s %016llx\n", T[i].name, hash);
    }
    return 0;
}
"#,
    );
    out
}

/// The numbers a program printed, by function.
fn numbers(out: &str) -> BTreeMap<&str, &str> {
    out.lines().filter_map(|l| l.split_once(' ')).collect()
}

/// The functions whose numbers are not those of `wanted`.
fn differ(what: &str, got: &str, wanted: &str, count: usize) {
    let (got, wanted) = (numbers(got), numbers(wanted));
    assert_eq!((got.len(), wanted.len()), (count, count), "{what}");
    let bad: Vec<&&str> = got.keys().filter(|n| wanted[**n] != got[**n]).collect();
    assert!(bad.is_empty(), "{what}: {} of {count} functions differ: {bad:?}", bad.len());
}

fn ryvex(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn builds(dir: &TempDir, args: &[&str]) {
    let (done, said) = ryvex(dir, args);
    assert!(done, "ryvex cc {args:?}: {said}");
}

/// The functions clang makes otherwise than the documents of Arm:
/// `simd/neon_fp16.c` is on them.
const NOT_AS_CLANG: [&str; 13] = [
    "vcvtah_s16_f16",
    "vcvth_n_f16_s32",
    "vcvth_n_f16_s64",
    "vcvth_n_f16_u32",
    "vcvth_n_f16_u64",
    "vcvth_n_s32_f16",
    "vcvth_n_s64_f16",
    "vcvth_n_u32_f16",
    "vcvth_n_u64_f16",
    "vcvth_s16_f16",
    "vcvtmh_s16_f16",
    "vcvtnh_s16_f16",
    "vcvtph_s16_f16",
];

/// The rows of the program `n` of [`PARTS`].
fn rows(n: usize) -> Vec<&'static Row> {
    let of = |name: &str| PARTS.iter().position(|p| p.1(name)) == Some(n);
    all().into_iter().filter(|r| of(&r.name) && !NOT_AS_CLANG.contains(&&*r.name)).collect()
}

fn every_function(n: usize) {
    let name = PARTS[n].0;
    let dir = TempDir::new(&format!("neon-{name}"));
    let rows = rows(n);
    let source = program(&rows);
    if let Some(d) = std::env::var_os("RYVEX_NEON_PROGRAM") {
        std::fs::write(std::path::Path::new(&d).join(format!("{name}.c")), &source).unwrap();
    }
    std::fs::write(dir.0.join("p.c"), source).unwrap();
    let Some(c) = Cross::find(&AARCH64, &dir) else {
        // They are compiled at least.
        return builds(&dir, &["--target", "aarch64-macos", MARCH, "-O1", "-c", "p.c", "-o", "p.o"]);
    };
    c.clang(
        &dir,
        &["-x", "c", "-std=gnu17", MARCH, "-O1", "-w", "-ffp-contract=off", "-c", "p.c", "-o", "reference.o"],
    );
    builds(&dir, &["--target", "aarch64", "reference.o", "-o", "reference"]);
    let (status, wanted) = c.run(&dir, "reference");
    assert_eq!(status, Some(0), "clang");
    for (level, later) in [("-O0", "-ULATER"), ("-O2", "-ULATER"), ("-O1", "-DLATER"), ("-O2", "-DLATER")] {
        builds(&dir, &["--target", "aarch64", MARCH, level, later, "-ffp-contract=off", "p.c", "-o", "p"]);
        let (status, out) = c.run(&dir, "p");
        assert_eq!(status, Some(0), "{level} {later}");
        differ(&format!("{name} {level} {later}, against clang"), &out, &wanted, rows.len());
    }
}

#[test]
fn every_function_of_casts() {
    every_function(0);
}

#[test]
fn every_function_of_memory() {
    every_function(1);
}

#[test]
fn every_function_of_products() {
    every_function(2);
}

#[test]
fn every_function_of_shifts_and_conversions() {
    every_function(3);
}

#[test]
fn every_other_function() {
    every_function(4);
}

/// The programs that check themselves.
const SELF: &str = include_str!("simd/neon.c");
const ABI: &str = include_str!("simd/neon_abi.c");

/// The other systems of AArch64, and what a program needs of them: their C
/// library is not here, the functions are compiled alone.
const OTHERS: [&str; 4] = ["aarch64-macos", "aarch64-windows", "aarch64-freebsd", "aarch64-android"];

#[test]
fn what_programs_do_with_the_headers() {
    let dir = TempDir::new("neon-self");
    std::fs::write(dir.0.join("neon.c"), SELF).unwrap();
    let Some(c) = Cross::find(&AARCH64, &dir) else { return };
    for level in ["-O0", "-O1", "-O2"] {
        builds(&dir, &["--target", "aarch64", "-march=armv8-a+crc", level, "neon.c", "-o", "self"]);
        assert_eq!(c.run(&dir, "self"), (Some(0), "0 bad\n".into()), "{level}");
    }
}

#[test]
fn what_the_documents_say_of_a_float_of_16_bits() {
    let dir = TempDir::new("neon-fp16");
    std::fs::write(dir.0.join("fp16.c"), include_str!("simd/neon_fp16.c")).unwrap();
    let options = ["--target", "aarch64", "-march=armv8.2-a+fp16"];
    let Some(c) = Cross::find(&AARCH64, &dir) else {
        return builds(&dir, &[&options[..], &["-ffreestanding", "-c", "fp16.c", "-o", "fp16.o"]].concat());
    };
    for level in ["-O0", "-O2"] {
        builds(&dir, &[&options[..], &[level, "fp16.c", "-o", "fp16"]].concat());
        assert_eq!(c.run(&dir, "fp16"), (Some(0), "good\n".into()), "{level}");
    }
}

/// Vectors and structures of them between the functions of RYVEX and those
/// of clang.
#[test]
fn vectors_cross_calls_as_with_clang() {
    let dir = TempDir::new("neon-abi");
    std::fs::write(dir.0.join("abi.c"), ABI).unwrap();
    for target in OTHERS {
        let part = ["-DCALLED", "-O2", "-c", "abi.c", "-o", "other.o"];
        if ["aarch64-macos", "aarch64-windows"].contains(&target) {
            // Their variable arguments have no vector yet, and say so.
            let (done, said) = ryvex(&dir, &[&["--target", target][..], &part].concat());
            assert!(!done && said.contains("vector"), "{target}: {said}");
        } else {
            builds(&dir, &[&["--target", target][..], &part].concat());
        }
    }
    let Some(c) = Cross::find(&AARCH64, &dir) else { return };
    let mut wanted: Option<String> = None;
    for level in ["-O0", "-O2"] {
        for part in ["CALLED", "CALLS"] {
            let define = format!("-D{part}");
            let from = ["abi.c", level, &define, "-ffp-contract=off", "-c", "-o"];
            c.clang(&dir, &[&["-x", "c", "-std=gnu17"], &from[..], &[&format!("clang-{part}.o")]].concat());
            let object = format!("ryvex-{part}.o");
            builds(&dir, &[&["--target", "aarch64"], &from[..], &[&object]].concat());
        }
        for (called, calls) in [("clang", "clang"), ("ryvex", "clang"), ("clang", "ryvex"), ("ryvex", "ryvex")] {
            let objects = [format!("{called}-CALLED.o"), format!("{calls}-CALLS.o")];
            builds(&dir, &["--target", "aarch64", &objects[0], &objects[1], "-o", "abi"]);
            let (status, out) = c.run(&dir, "abi");
            assert_eq!(status, Some(0), "{level}: {calls} calls {called}");
            let wanted = wanted.get_or_insert_with(|| out.clone());
            assert_eq!(&out, wanted, "{level}: {calls} calls {called}");
        }
    }
}

/// What a program is told when it uses a function it may not, or in a way
/// that would give something else than the instruction; the macros of the
/// extensions, which are those of what is enabled.
#[test]
fn what_is_refused() {
    let dir = TempDir::new("neon-refused");
    let compile = |target: &str, options: &[&str], code: &str| {
        let code = format!("#include <arm_neon.h>\n#include <arm_acle.h>\n{code}\n");
        std::fs::write(dir.0.join("r.c"), code).unwrap();
        ryvex(&dir, &[&["--target", target, "-c", "r.c", "-o", "r.o"], options].concat())
    };
    let refused = |target: &str, options: &[&str], code: &str, why: &str| {
        let (done, said) = compile(target, options, code);
        assert!(!done && said.contains(why), "{code}\n{why}: {said}");
    };
    let accepted = |target: &str, options: &[&str], code: &str| {
        let (done, said) = compile(target, options, code);
        assert!(done, "{target} {options:?}: {code}\n{said}");
    };
    let a64 = "aarch64";
    // An extension that was not asked for, by an option or by an attribute.
    let aes = "uint8x16_t f(uint8x16_t a, uint8x16_t b) { return vaeseq_u8(a, b); }";
    refused(a64, &[], aes, "'vaeseq_u8' needs aes");
    accepted(a64, &["-march=armv8-a+crypto"], aes);
    accepted(a64, &["-march=armv8-a+aes"], aes);
    accepted("aarch64-macos", &[], aes);
    refused(a64, &["-march=armv8-a+crypto+noaes"], aes, "'vaeseq_u8' needs aes");
    accepted(a64, &[], &format!("__attribute__((target(\"+crypto\"))) {aes}"));
    accepted(a64, &[], &format!("__attribute__((target(\"arch=armv8.2-a+aes\"))) {aes}"));
    let crc = "uint32_t f(uint32_t a, uint8_t b) { return __crc32b(a, b); }";
    refused(a64, &[], crc, "'__crc32b' needs crc");
    accepted(a64, &["-march=armv8-a+crc"], crc);
    accepted(a64, &["-march=armv8.1-a"], crc);
    accepted(a64, &["-mcpu=cortex-a72"], crc);
    let dot = "int32x4_t f(int32x4_t a, int8x16_t b, int8x16_t c) { return vdotq_s32(a, b, c); }";
    refused(a64, &["-march=armv8.2-a"], dot, "'vdotq_s32' needs dotprod");
    accepted(a64, &["-march=armv8.2-a+dotprod"], dot);
    refused(a64, &[], "__attribute__((target(\"+avx2\"))) int f(void) { return 0; }", "avx2");
    // A function that must be put in its caller, which may not use its
    // instructions.
    let always = "__attribute__((always_inline, target(\"+crc\"))) static inline int g(int a) { return a; }";
    refused(a64, &[], &format!("{always} int f(int a) {{ return g(a); }}"), "crc");
    accepted(a64, &["-march=armv8-a+crc"], &format!("{always} int f(int a) {{ return g(a); }}"));
    // Operands that the instruction holds.
    refused(a64, &[], "int f(int32x4_t a) { return vgetq_lane_s32(a, 4); }", "from 0 to 3, not 4");
    refused(a64, &[], "int f(int32x4_t a, int n) { return vgetq_lane_s32(a, n); }", "must be a constant");
    refused(a64, &[], "int32x4_t f(int32x4_t a) { return vshrq_n_s32(a, 0); }", "from 1 to 32, not 0");
    // The same for a parameter, once the function is a part of its callers.
    let inline = "static inline __attribute__((always_inline))";
    for (call, good, bad) in [
        ("vgetq_lane_s32(a, n)", 3, 4),
        ("vgetq_lane_s32(a, n)", 0, -1),
        ("vget_lane_s32(vget_low_s32(a), n)", 1, 2),
        ("vshrq_n_s32(a, n)[0]", 32, 33),
        ("vshrq_n_s32(a, n)[0]", 1, 0),
        ("vextq_s32(a, a, n)[0]", 3, 4),
        ("vmulq_laneq_s32(a, a, n)[0]", 2, 5),
        ("vsetq_lane_s32(7, a, n)[0]", 3, 4),
        ("vdupq_laneq_s32(a, n)[0]", 3, 4),
        ("vcopyq_laneq_s32(a, 1, a, n)[0]", 3, 4),
        ("vst1q_lane_s32(&x, a, n), x", 3, 4),
    ] {
        let code = |n: i32| {
            format!(
                "{inline} int g(int32x4_t a, int n) {{ int x; return {call}; }} int f(int32x4_t a) {{ return g(a, {n}); }}"
            )
        };
        accepted(a64, &["-O2"], &code(good));
        refused(a64, &["-O2"], &code(bad), "is not one of the constants");
        refused(a64, &["-O2"], &code(good).replace(&format!("g(a, {good})"), "g(a, a[0])"), "must be a constant");
    }
    // They are not functions of a library.
    refused(a64, &[], "int32x4_t (*f)(int32x4_t, int32x4_t) = vaddq_s32;", "it can only be called");
    refused(a64, &[], "int32x4_t f(int32x4_t a) { return vaddq_s32(a); }", "takes 2 arguments, not 1");
    refused(a64, &[], "int32x4_t f(int32x4_t a) { return vaddq_s32(a, 3); }", "argument passing");
    // The operations on floats of 16 bits; their moves need nothing.
    let half = "float16x4_t f(float16x4_t a, float16x4_t b) { return vadd_f16(a, b); }";
    refused(a64, &[], half, "'vadd_f16' needs fp16");
    accepted(a64, &["-march=armv8.2-a+fp16"], half);
    accepted(a64, &["-march=armv9-a"], half);
    accepted("aarch64-macos", &[], half);
    let turned = "float16x4_t f(float16x4_t a, float16x4_t b) { return vcadd_rot90_f16(a, b); }";
    refused(a64, &["-march=armv8.2-a+fp16"], turned, "'vcadd_rot90_f16' needs fp16+fcma");
    accepted(a64, &["-march=armv8.3-a+fp16"], turned);
    accepted(a64, &[], "float16x4_t f(float32x4_t a) { return vrev64_f16(vcvt_f16_f32(a)); }");
    // Those that RYVEX does not have.
    refused(a64, &["-march=armv8.6-a+bf16"], "void f(void) { vbfdotq_f32(); }", "vbfdotq_f32");
    // The headers are those of AArch64.
    refused("x86_64", &[], "int x;", "arm_neon.h");
    // A function of the program that has one of the names is the program's.
    accepted(a64, &[], "static int __crc32b(int x) { return x; } int f(void) { return __crc32b(3); }");
    // The macros.
    let has = |name: &str, yes: bool| format!("#if{}def {name}\n#error {name}\n#endif\n", if yes { "n" } else { "" });
    let all = [
        "CRC32",
        "AES",
        "SHA2",
        "CRYPTO",
        "SHA3",
        "DOTPROD",
        "MATMUL_INT8",
        "QRDMX",
        "ATOMICS",
        "COMPLEX",
        "FP16_VECTOR_ARITHMETIC",
    ];
    for (target, options, on) in [
        (a64, "", &[][..]),
        (a64, "-march=armv8-a+crc", &["CRC32"]),
        (a64, "-march=armv8-a+crypto", &["AES", "SHA2", "CRYPTO"]),
        (a64, "-march=armv8.1-a", &["CRC32", "QRDMX", "ATOMICS"]),
        (a64, "-march=armv8-a+fp16", &["FP16_VECTOR_ARITHMETIC"]),
        (a64, "-march=armv8.2-a+dotprod+i8mm", &["CRC32", "QRDMX", "ATOMICS", "DOTPROD", "MATMUL_INT8"]),
    ] {
        let mut code = has("__ARM_NEON", true);
        for name in all {
            code += &has(&format!("__ARM_FEATURE_{name}"), on.contains(&name));
        }
        let options = if options.is_empty() { vec![] } else { vec![options] };
        accepted(target, &options, &(code + "int x;"));
    }
}

/// Every function of the table on the other systems.
#[test]
fn the_other_systems_have_them() {
    let dir = TempDir::new("neon-systems");
    let all = all();
    let mut code = String::from("#include <arm_neon.h>\n#include <arm_acle.h>\n#include <arm_fp16.h>\n");
    for (i, row) in all.iter().enumerate().step_by(11) {
        let mut params = vec![];
        let mut given = vec![];
        for (k, &p) in row.params.iter().enumerate() {
            match p {
                Kind::Lane(_) => given.push("0".to_string()),
                Kind::Constant(low, _) => given.push(low.to_string()),
                p => {
                    params.push(format!("{} a{k}", c_type(p)));
                    given.push(format!("a{k}"));
                }
            }
        }
        let give = if row.ret == Kind::Void { "" } else { "return " };
        let (ret, params, given) = (c_type(row.ret), params.join(", "), given.join(", "));
        writeln!(code, "{ret} f{i}({params}) {{ {give}{}({given}); }}", row.name).unwrap();
    }
    std::fs::write(dir.0.join("a.c"), code).unwrap();
    for target in OTHERS {
        for level in ["-O0", "-O2"] {
            builds(&dir, &["--target", target, MARCH, level, "-c", "a.c", "-o", "a.o"]);
        }
    }
}
