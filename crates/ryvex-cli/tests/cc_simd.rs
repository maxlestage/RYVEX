//! The functions of the vectors of x86 (`<immintrin.h>` and the headers it
//! includes): a program made from the table of the compiler calls each on
//! many values, with every constant operand, and prints a number for what it
//! gave. The programs of `ryvex cc`, at `-O0` and `-O2`, for the processors
//! of SSE and those of AVX2, on x86-64, i686 and Windows (under Wine), print
//! what those of clang and gcc print.
//!
//! What has no value to compare (`_mm_pause`, `_mm_malloc`, the time stamp,
//! the functions of `<intrin.h>`) is in programs that check themselves
//! (`tests/simd`). The tests are skipped, with a message, when the tools or
//! the processor are missing.
//!
//! `RYVEX_SIMD_ALL=1` calls the functions of 256 constants with all of them,
//! where a few dozen are tried otherwise.

mod cross;

use cross::{Cross, HOST, I686, TempDir, works};
use ryvex_c::simd::{How, Kind, Row, all};
use ryvex_codegen::cpu::Features;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs::File;
use std::path::Path;
use std::process::Command;

/// The extensions of the programs of SSE and of AVX2, as options that the
/// three compilers have.
const SSE: &str = "-msse4.2 -mpopcnt -maes -mpclmul";
const AVX: &str = "-mavx2 -mfma -mf16c -mbmi -mbmi2 -mlzcnt -mpopcnt -maes -mpclmul";
/// Those that few processors had for long.
const MORE: &str = "-msha -madx -mmovbe -mcrc32";

/// Parts of the names of the functions that a compiler does not have, or not
/// in a version still used.
const NOT_IN_CLANG: &[&str] = &["si64x_s", "_si64x", "__pause"];
const NOT_IN_GCC: &[&str] = &["_bextr2_u", "_loadbe_", "_storebe_", "_mm_tzcnt_", "_mulx_u32"];

/// The functions whose result is not a value to compare.
fn left_out(row: &Row) -> bool {
    let name = row.name;
    row.windows
        || name.contains("undefined")
        || row.extension == "fsgsbase"
        || ["_mm_getcsr", "_mm_setcsr", "_mm_monitor", "_mm_mwait", "_mm256_zeroall", "_mm256_zeroupper"]
            .contains(&name)
        || ["_mm_empty", "_m_empty", "__rdtsc", "__rdtscp", "__rdpmc", "_xgetbv", "_xsetbv"].contains(&name)
        || name.starts_with("_rdrand")
        || name.starts_with("_rdseed")
}

fn c_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Void => "void",
        Kind::Vector { elem: 'f', wide: false } => "__m128",
        Kind::Vector { elem: 'd', wide: false } => "__m128d",
        Kind::Vector { wide: false, .. } => "__m128i",
        Kind::Vector { elem: 'f', .. } => "__m256",
        Kind::Vector { elem: 'd', .. } => "__m256d",
        Kind::Vector { .. } => "__m256i",
        Kind::Mmx => "__m64",
        Kind::Float => "float",
        Kind::Double => "double",
        Kind::Int { bytes: 1, .. } => "unsigned char",
        Kind::Int { bytes: 2, .. } => "unsigned short",
        Kind::Int { bytes: 4, .. } => "unsigned",
        Kind::Int { bytes: 8, .. } => "unsigned long long",
        Kind::Int { .. } => "size_t",
        Kind::Pointer { .. } => "void *",
        Kind::Constant(_) => "int",
    }
}

/// The bytes of a lane whose NaNs may be those of either operand, and
/// whether it is the lowest alone: 0 for a function that says which NaN it
/// gives.
fn nans(row: &Row) -> (u8, bool) {
    let commutes = ["_add_", "_mul_", "madd", "msub"].iter().any(|w| row.name.contains(w));
    match row.name.rsplit('_').next() {
        Some("ps") if commutes => (4, false),
        Some("pd") if commutes => (8, false),
        Some("ss") if commutes => (4, true),
        Some("sd") if commutes => (8, true),
        _ => (0, false),
    }
}

/// The constants tried of those from 0 to `most`.
fn constants(most: u8) -> Vec<u8> {
    let every = std::env::var_os("RYVEX_SIMD_ALL").is_some();
    let some = |n: &u8| {
        every
            || most < 64
            || *n < 20
            || [27, 31, 32, 33, 48, 57, 63, 64, 65, 78, 85, 114, 127, 128, 129, 147, 170, 177, 216, 228, 238, 254, 255]
                .contains(n)
    };
    (0..=most).filter(some).collect()
}

/// The part of the program for a function: `t_NAME`.
fn part(row: &Row, out: &mut String) {
    let gather = matches!(row.how, How::Verb("gather", _));
    let verb = if let How::Verb(v, _) = row.how { v } else { "" };
    let scans = row.name.starts_with("_bit_scan") || row.name.starts_with("__bs") && !row.name.contains("swap");
    let mut args = vec![];
    let mut constant = None;
    let mut written = false;
    // The loops: over the values of one parameter, or of two.
    let mut free = 0;
    for (k, &p) in row.params.iter().enumerate() {
        let index = match free {
            0 => "i".to_string(),
            1 => "j".to_string(),
            _ => format!("(i * 7 + j * 5 + {k}) % N"),
        };
        let wide = |w: bool| if w { 32 } else { 16 };
        args.push(match p {
            Kind::Vector { wide: w, .. }
                if gather && Some(k) == row.params.len().checked_sub(if row.params.len() == 5 { 3 } else { 2 }) =>
            {
                let table = if row.name.contains("i32gather") { "ids32" } else { "ids64" };
                free += 1;
                format!("({}){{0}}, memcpy(&a{k}, {table} + {index} % 4, {})", c_type(p), wide(w))
            }
            Kind::Vector { wide: w, .. } => {
                free += 1;
                format!("({}){{0}}, memcpy(&a{k}, V[{index}], {})", c_type(p), wide(w))
            }
            Kind::Mmx => {
                free += 1;
                format!("({}){{0}}, memcpy(&a{k}, V[{index}], 8)", c_type(p))
            }
            Kind::Float => {
                free += 1;
                format!("0, memcpy(&a{k}, V[{index}] + 4, 4)")
            }
            Kind::Double => {
                free += 1;
                format!("0, memcpy(&a{k}, V[{index}] + 8, 8)")
            }
            Kind::Int { .. } => {
                free += 1;
                if scans { format!("I[{index}] | 16") } else { format!("I[{index}]") }
            }
            Kind::Pointer { written: true } => {
                written = true;
                let apart = if ["storeu", "store2", "storelane", "maskmove"].contains(&verb) { 3 } else { 0 };
                format!("written + {apart} + {}", 32 * k)
            }
            Kind::Pointer { .. } => {
                let aligned = verb == "load" || row.name.contains("_loadr_") || row.name.contains("_stream_");
                free += 1;
                match (gather, aligned) {
                    (true, _) => "V[8]".into(),
                    (_, true) => format!("V[{index}]"),
                    _ => format!("V[0] + {index} * 13"),
                }
            }
            Kind::Constant(most) => {
                constant = Some((k, most));
                String::new()
            }
            Kind::Void => unreachable!("a parameter"),
        });
    }
    let mut calls: Vec<Option<i64>> = vec![None];
    let mut at = usize::MAX;
    if let Some((k, most)) = constant {
        calls = constants(most).into_iter().map(|n| Some(i64::from(n))).collect();
        at = k;
    }
    if verb == "prefetch" {
        calls = vec![Some(0), Some(1), Some(2), Some(3)];
    }
    if gather {
        calls = [1, 2, 4, 8].map(Some).to_vec();
        at = row.params.len() - 1;
    }
    if verb == "shift" {
        // Counts the compiler knows, besides those it does not.
        calls.extend([-1, 0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 65, 255, 256, i64::from(i32::MIN)].map(Some));
        at = 1;
    }
    let (lane, low) = nans(row);
    // Its constant the parameter of a function that becomes a part of this
    // one, with `LATER`.
    let mut name = row.name.to_string();
    if constant.is_some() {
        name = format!("later{name}");
        let params: Vec<String> = row.params.iter().enumerate().map(|(k, &p)| format!("{} a{k}", c_type(p))).collect();
        let given: Vec<String> = (0..params.len()).map(|k| format!("a{k}")).collect();
        let (ret, params, given) = (c_type(row.ret), params.join(", "), given.join(", "));
        let give = if row.ret == Kind::Void { "" } else { "return " };
        writeln!(out, "#ifdef LATER\nstatic inline __attribute__((always_inline)) {ret} {name}({params}) {{").unwrap();
        writeln!(out, "    {give}{}({given});\n}}\n#else\n#define {name} {}\n#endif", row.name, row.name).unwrap();
    }
    writeln!(out, "static void t{}(void) {{", row.name).unwrap();
    for (c, &call) in calls.iter().enumerate() {
        // Fewer pairs of values for each of many constants.
        let second = match (free, calls.len()) {
            (0 | 1, _) => format!("j = {c} % N; j < {c} % N + 1"),
            (_, 1) => "j = 0; j < N".into(),
            _ => format!("j = (i * 5 + {c}) % N, m = 0; m < 2; m++, j = (j + 11) % N"),
        };
        let second = if second.contains("; m++") { format!("int {second}") } else { format!("int {second}; j++") };
        let first = if free == 0 { "i = 0; i < 1" } else { "i = 0; i < N" };
        write!(out, "    for (int {first}; i++) for ({second}) {{").unwrap();
        let mut given = vec![];
        for (k, a) in args.iter().enumerate() {
            if let (true, Some(n)) = (k == at, call) {
                given.push(format!("{n}"));
                continue;
            }
            match a.split_once(", memcpy") {
                Some((zero, copy)) => write!(out, " {} a{k} = {zero}; memcpy{copy};", c_type(row.params[k])).unwrap(),
                None => write!(out, " {} a{k} = {a};", c_type(row.params[k])).unwrap(),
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
            // The high half that a cast adds is not said.
            let half = row.name.starts_with("_mm256_cast") && c_type(row.params[0]).len() < c_type(row.ret).len();
            let half = half || row.name.starts_with("_mm256_cast") && row.name.contains("128_");
            let size = if half { "16" } else { "sizeof r" };
            write!(out, " {} r = {call}; add(&r, {size}, {lane}, {});", c_type(row.ret), u8::from(low)).unwrap();
        }
        if written {
            write!(out, " add(written, sizeof written, 0, 0);").unwrap();
        }
        out.push_str(" }\n");
    }
    out.push_str("}\n");
}

/// The program for these functions.
fn program(rows: &[Row]) -> String {
    let mut out = String::from(
        r#"#include <x86intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define N 24
typedef unsigned long long u64;
#ifdef _MSC_VER
#error the others
#endif
static _Alignas(32) unsigned char V[N + 2][32], written[128];
static u64 I[N], hash;
static int show;
static int ids32[16] = {3, -5, 0, 7, 1, 1, -8, 12, 2, 9, -1, 4, 6, 11, -3, 5};
static long long ids64[8] = {2, -4, 7, 0, 5, -1, 3, 9};
/* What a function gave, its NaNs made one where any of its operands may give
   its own. */
static __attribute__((noinline)) void add(const void *p, int size, int lane, int low) {
    unsigned char b[128];
    memcpy(b, p, size);
    for (int i = 0; lane && i < (low ? lane : size); i += lane) {
        float f; double d;
        memcpy(&f, b + i, 4);
        if (lane == 8) memcpy(&d, b + i, 8); else d = f;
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
    static const u64 n[] = {0, 1, ~0ull, 0x8000000000000000, 0x7fffffffffffffff, 0x80000000, 0x7fffffff, 0xffffffff,
        2, 3, 5, 8, 15, 16, 17, 31, 32, 63, 64, 0xdeadbeefcafebabe, 0x0123456789abcdef, 0x8080, 0xff01, 0xfffffffffffffff0};
    u64 r = 88172645463325252ull;
    memcpy(I, n, sizeof I);
    for (int i = 0; i < N + 2; i++)
        for (int k = 0; k < 32; k++) {
            r ^= r << 13, r ^= r >> 7, r ^= r << 17;
            V[i][k] = r >> 24;
        }
    for (int i = 0; i < 6; i++) memcpy(V[i], f + 4 * i, 16), memcpy(V[i] + 16, f + (4 * i + 6) % 20, 16);
    for (int i = 0; i < 8; i++) memcpy(V[6 + i], d + 2 * i, 16), memcpy(V[6 + i] + 16, d + 2 * i + 8, 16);
    /* Bytes, words and doublewords at their ends, and equal ones. */
    static const unsigned char ends[] = {0, 1, 0x7f, 0x80, 0xff, 0x81, 2, 0xfe};
    for (int k = 0; k < 32; k++) {
        V[14][k] = ends[k % 8], V[15][k] = ends[k / 2 % 8], V[16][k] = k % 2 ? 0x80 : 0, V[17][k] = k % 2 ? 0x7f : 0xff;
        V[18][k] = "a string, and one more of 32 .."[k], V[19][k] = "a stripe\0and one"[k % 16], V[20][k] = k % 4 ? 0 : k + 1;
        V[21][k] = k % 8 ? 0 : 3 * k;
    }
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
fn numbers(out: &str) -> BTreeMap<String, String> {
    out.lines().filter_map(|l| l.split_once(' ')).map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).collect()
}

/// The functions whose numbers are not those of `wanted`.
fn differ(what: &str, got: &str, wanted: &str, but: &[&str]) {
    let (got, wanted) = (numbers(got), numbers(wanted));
    assert!(!got.is_empty(), "{what}: no number");
    let other = |n: &&String| wanted.get(*n).is_some_and(|w| *w != got[*n]) && !but.iter().any(|b| n.contains(b));
    let bad: Vec<&String> = got.keys().filter(other).collect();
    assert!(bad.is_empty(), "{what}: {} of {} functions differ: {bad:?}", bad.len(), got.len());
    let both = got.keys().filter(|n| wanted.contains_key(*n)).count();
    assert!(both * 10 > got.len() * 9, "{what}: {both} functions compared of {}", got.len());
}

/// The functions that a set of options allows, and the options.
fn rows(options: &str, i686: bool) -> Vec<Row> {
    let mut cpu = Features::BASELINE;
    for o in options.split(' ') {
        cpu = cpu.option(o).expect("an option of x86").expect("an extension");
    }
    all().into_iter().filter(|r| !left_out(r) && cpu.has(r.needs) && !(i686 && r.wide_only)).collect()
}

/// The options the processor of this machine can run, `MORE` with those of
/// AVX2 if it has them all.
fn kinds() -> Vec<String> {
    let Some(native) = Features::native() else { return vec![] };
    let can = |options: &str| {
        options.split(' ').all(|o| Features::named(o.trim_start_matches("-m")).is_some_and(|f| native.has(f)))
    };
    let more = format!("{AVX} {MORE}");
    let mut kinds = vec![];
    if can(SSE) {
        kinds.push(if can(MORE) { format!("{SSE} {MORE}") } else { SSE.into() });
    }
    if can(&more) {
        kinds.push(more);
    } else if can(AVX) {
        kinds.push(AVX.into());
    }
    if kinds.is_empty() {
        eprintln!("skipped: this processor has no SSE4.2");
    }
    kinds
}

fn ryvex(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn builds(dir: &TempDir, args: &[&str]) {
    let (done, said) = ryvex(dir, args);
    assert!(done, "ryvex cc {args:?}: {said}");
}

fn split(options: &str) -> Vec<&str> {
    options.split(' ').filter(|o| !o.is_empty()).collect()
}

/// What the program of clang prints, or that of gcc: the reference.
fn reference(dir: &TempDir, compiler: &str, options: &str, not: &[&str]) -> Option<String> {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !works(compiler, &["--version"]) {
        eprintln!("{compiler}: skipped: not here");
        return None;
    }
    let rows: Vec<Row> = rows(options, false).into_iter().filter(|r| !not.iter().any(|n| r.name.contains(n))).collect();
    std::fs::write(dir.0.join("reference.c"), program(&rows)).unwrap();
    let mut command = Command::new(compiler);
    // Of a compiler older than one of the functions, nothing is compared.
    let args = ["-O1", "-w", "-ffp-contract=off", "reference.c", "-o", compiler];
    let out = command.args(split(options)).args(args).current_dir(&dir.0).output().unwrap();
    if !out.status.success() {
        eprintln!("{compiler}: skipped: {}", String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or_default());
        return None;
    }
    let out = Command::new(dir.0.join(compiler)).output().unwrap();
    assert!(out.status.success(), "{compiler}");
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn references(dir: &TempDir, options: &str) -> Vec<(&'static str, String)> {
    let all = [("clang", NOT_IN_CLANG), ("gcc", NOT_IN_GCC)];
    all.into_iter().filter_map(|(c, not)| Some((c, reference(dir, c, options, not)?))).collect()
}

#[test]
fn every_function_on_x86_64() {
    let dir = TempDir::new("simd");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    for options in kinds() {
        let wanted = references(&dir, &options);
        std::fs::write(dir.0.join("p.c"), program(&rows(&options, false))).unwrap();
        for (level, later) in [("-O0", "-ULATER"), ("-O2", "-ULATER"), ("-O2", "-DLATER")] {
            let mut args = vec!["--target", "x86_64", level, later, "p.c", "-o", "p"];
            args.extend(split(&options));
            builds(&dir, &args);
            let (status, out) = c.run(&dir, "p");
            assert_eq!(status, Some(0), "{level} {later} {options}");
            for (compiler, wanted) in &wanted {
                differ(&format!("{level} {later} {options}, against {compiler}"), &out, wanted, &[]);
            }
        }
    }
}

#[test]
fn every_function_on_i686() {
    let dir = TempDir::new("simd-i686");
    let Some(c) = Cross::find(&I686, &dir) else { return };
    for options in kinds() {
        let wanted = references(&dir, &options);
        std::fs::write(dir.0.join("p.c"), program(&rows(&options, true))).unwrap();
        // Code of any position has a register less.
        for (level, place) in [("-O0", "-fPIC"), ("-O2", "-fno-pic"), ("-O2", "-DLATER")] {
            let mut args = vec!["--target", "i686", level, place, "p.c", "-o", "p"];
            args.extend(split(&options));
            builds(&dir, &args);
            // By the processor itself if the kernel runs programs of i686:
            // QEMU has approximations of `rcpps` and signs of the NaN it
            // makes that are its own.
            let system = c.usr.join(c.m.triple).join("lib");
            let own = Command::new(system.join("ld-linux.so.2"))
                .arg("--library-path")
                .arg(&system)
                .arg("./p")
                .current_dir(&dir.0)
                .output();
            let (out, but): (_, &[&str]) = match own {
                Ok(o) if o.status.success() => (String::from_utf8_lossy(&o.stdout).into_owned(), &[]),
                _ => {
                    let (status, out) = c.run(&dir, "p");
                    assert_eq!(status, Some(0), "i686 {level} {options}");
                    (out, &["rcp", "rsqrt", "_sub_p", "_sub_s", "_div_", "_addsub_", "_hadd_p", "_hsub_p", "_dp_"])
                }
            };
            for (compiler, wanted) in &wanted {
                differ(&format!("i686 {level} {options}, against {compiler}"), &out, wanted, but);
            }
        }
    }
}

/// Wine, where it is installed: in the path, or where Debian puts it.
fn wine() -> Option<&'static str> {
    let found = ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]));
    if found.is_none() {
        eprintln!("no wine: the program is not run");
    }
    found
}

/// Runs a program of Windows: what it prints, which goes to a file: the
/// server of wine would hold a pipe open after the program has ended. Wine 9
/// stops at once when TMPDIR is set. A run that wine itself fails (`wine
/// client error`, when the machine is loaded) is run again, up to two times.
fn run_wine(dir: &TempDir, wine: &str, exe: &str) -> String {
    let (printed, errors) = (dir.0.join("printed"), dir.0.join("errors"));
    let read = |p: &Path| String::from_utf8_lossy(&std::fs::read(p).unwrap()).into_owned();
    for left in (0..3).rev() {
        let mut run = Command::new(wine);
        run.arg(exe).env("WINEDEBUG", "-all").env_remove("TMPDIR").current_dir(&dir.0);
        run.stdout(File::create(&printed).unwrap()).stderr(File::create(&errors).unwrap());
        if run.status().unwrap().success() {
            break;
        }
        let said = read(&errors);
        assert!(left > 0 && said.contains("wine client error"), "{exe}: {said}");
    }
    read(&printed).replace('\r', "")
}

#[test]
fn every_function_on_windows() {
    let dir = TempDir::new("simd-windows");
    let wine = wine();
    for options in kinds() {
        let wanted = references(&dir, &options);
        std::fs::write(dir.0.join("p.c"), program(&rows(&options, false))).unwrap();
        for level in ["-O0", "-O2"] {
            let mut args = vec!["--target", "x86_64-windows", level, "p.c", "-o", "p.exe"];
            args.extend(split(&options));
            builds(&dir, &args);
            let Some(wine) = wine else { continue };
            let out = run_wine(&dir, wine, "p.exe");
            for (compiler, wanted) in &wanted {
                differ(&format!("Windows {level} {options}, against {compiler}"), &out, wanted, &[]);
            }
        }
    }
}

/// The programs that check themselves.
const SELF: &str = include_str!("simd/x86.c");
const INTRIN: &str = include_str!("simd/intrin.c");
const INTERLOCKED: &str = include_str!("simd/interlocked.c");

#[test]
fn what_programs_do_with_the_headers() {
    let dir = TempDir::new("simd-self");
    std::fs::write(dir.0.join("x86.c"), SELF).unwrap();
    std::fs::write(dir.0.join("intrin.c"), INTRIN).unwrap();
    let machines = [("x86_64", Cross::find(&HOST, &dir)), ("i686", Cross::find(&I686, &dir))];
    let wine = wine();
    for level in ["-O0", "-O1", "-O2"] {
        for (target, c) in &machines {
            let Some(c) = c else { continue };
            builds(&dir, &["--target", target, level, "x86.c", "-o", "self"]);
            assert_eq!(c.run(&dir, "self"), (Some(0), "0 bad\n".into()), "{target} {level}");
        }
        // <xmmintrin.h> alone has the functions of SSE2, as with GCC and
        // clang, unless the processor has none.
        std::fs::write(
            dir.0.join("sse.c"),
            "#include <xmmintrin.h>\n__m128i f(void) { return _mm_setzero_si128(); }\n",
        )
        .unwrap();
        builds(&dir, &["--target", "x86_64", level, "-c", "sse.c", "-o", "sse.o"]);
        for source in ["x86.c", "intrin.c"] {
            builds(&dir, &["--target", "x86_64-windows", level, source, "-o", "self.exe"]);
            if let Some(wine) = wine {
                assert_eq!(run_wine(&dir, wine, "self.exe"), "0 bad\n", "{source} on Windows {level}");
            }
        }
    }
}

/// F16C converts four floats: the three that are not of the program raise no
/// exception where they are read.
#[test]
fn a_float_of_16_bits_alone_raises_exceptions() {
    let dir = TempDir::new("simd-half");
    std::fs::write(dir.0.join("half.c"), include_str!("simd/half_strict.c")).unwrap();
    for (target, c) in [("x86_64", Cross::find(&HOST, &dir)), ("i686", Cross::find(&I686, &dir))] {
        let Some(c) = c else { continue };
        for level in ["-O0", "-O2"] {
            builds(&dir, &["--target", target, "-mf16c", level, "half.c", "-o", "half", "-lm"]);
            assert_eq!(c.run(&dir, "half"), (Some(0), "0 errors\n".into()), "{target} {level}");
        }
    }
}

/// Those of Windows are functions: a program declares them, with a header or
/// without, takes their address, or has its own.
#[test]
fn the_functions_of_windows_a_program_declares() {
    let dir = TempDir::new("simd-interlocked");
    std::fs::write(dir.0.join("p.c"), INTERLOCKED).unwrap();
    let wine = wine();
    for (level, header) in [("-O0", "-UHEADER"), ("-O2", "-UHEADER"), ("-O0", "-DHEADER"), ("-O2", "-DHEADER")] {
        for target in ["x86_64-windows", "x86_64-w64-mingw32"] {
            // (The run-time of MinGW may not be there: an object alone.)
            let whole = target == "x86_64-windows";
            let out: &[&str] = if whole { &["-o", "p.exe"] } else { &["-c", "-o", "p.o"] };
            builds(&dir, &[&["--target", target, level, header, "p.c"], out].concat());
            if let (Some(wine), true) = (wine, whole) {
                assert_eq!(run_wine(&dir, wine, "p.exe"), "0 bad\n", "{level} {header}");
            }
        }
    }
    // ARM64 has the same, those with an order in their name, and the sum.
    let code = "long _InterlockedAdd_acq(long volatile *, long);
unsigned char _InterlockedCompareExchange128(__int64 volatile *, __int64, __int64, __int64 *);
long f(long *p) { return _InterlockedAdd_acq(p, 3); }
int g(__int64 *p, __int64 *old) { return _InterlockedCompareExchange128(p, 1, 2, old); }\n";
    std::fs::write(dir.0.join("arm.c"), code).unwrap();
    builds(&dir, &["--target", "aarch64-windows", "-O2", "-c", "arm.c", "-o", "arm.o"]);
    let object = std::fs::read(dir.0.join("arm.o")).unwrap();
    assert!(!object.windows(12).any(|w| w == b"_Interlocked"), "a function of ARM64 is left to another module");
    // On Linux they are functions like any other.
    std::fs::write(dir.0.join("linux.c"), code.replace("__int64", "long long")).unwrap();
    builds(&dir, &["--target", "x86_64", "-c", "linux.c", "-o", "linux.o"]);
    let object = std::fs::read(dir.0.join("linux.o")).unwrap();
    assert!(object.windows(12).any(|w| w == b"_Interlocked"));
    // A definition after a call that had the compiler's.
    let code = "unsigned char _BitScanForward(unsigned long *, unsigned long);
int f(unsigned long *n) { return _BitScanForward(n, 3); }
unsigned char _BitScanForward(unsigned long *n, unsigned long x) { return 7; }\n";
    std::fs::write(dir.0.join("late.c"), code).unwrap();
    let (done, said) = ryvex(&dir, &["--target", "x86_64-windows", "-c", "late.c", "-o", "late.o"]);
    assert!(!done && said.contains("is a function of the compiler, called as such before this definition"), "{said}");
}

/// What a program is told when it uses a function it may not, or in a way
/// that would give something else than the instruction.
/// `#pragma GCC target`, `push_options`, `pop_options` and `reset_options`,
/// from the source and from the text of `-E`; and what is refused.
#[test]
fn the_pragmas_of_the_extensions() {
    let dir = TempDir::new("simd-pragma");
    std::fs::write(dir.0.join("pragma.c"), include_str!("simd/pragma.c")).unwrap();
    // Printed by the program of gcc 14.
    let wanted = (Some(0), "20384 77 30 5 16 128023199 5\n".to_string());
    if let Some(c) = Cross::find(&HOST, &dir) {
        for level in ["-O0", "-O2"] {
            builds(&dir, &["--target", "x86_64", level, "-o", "p", "pragma.c"]);
            assert_eq!(c.run(&dir, "p"), wanted, "{level}");
            builds(&dir, &["--target", "x86_64", level, "-E", "-o", "p.i", "pragma.c"]);
            builds(&dir, &["--target", "x86_64", level, "-o", "q", "p.i"]);
            assert_eq!(c.run(&dir, "q"), wanted, "{level}, from the text of -E");
        }
    }
    let said = |target: &str, code: &str| {
        std::fs::write(dir.0.join("r.c"), code).unwrap();
        ryvex(&dir, &["--target", target, "-c", "r.c", "-o", "r.o"])
    };
    let refused = |target: &str, code: &str, why: &str| {
        let (done, text) = said(target, code);
        assert!(!done && text.contains(why), "{target}: {code}\n{why}: {text}");
    };
    let accepted = |target: &str, code: &str| {
        let (done, text) = said(target, code);
        assert!(done, "{target}: {code}\n{text}");
    };
    let head = "#include <immintrin.h>\n";
    let avx = "__m256i f(__m256i a) { return _mm256_add_epi32(a, a); }";
    for target in ["x86_64", "i686", "x86_64-windows"] {
        // Those of Windows ask for nothing.
        if target != "x86_64-windows" {
            refused(target, &format!("{head}{avx}"), "needs avx2");
            refused(
                target,
                &format!(
                    "{head}#pragma GCC push_options\n#pragma GCC target(\"avx2\")\n#pragma GCC pop_options\n{avx}"
                ),
                "needs avx2",
            );
            refused(
                target,
                &format!(
                    "{head}#pragma clang attribute push(__attribute__((target(\"avx2\"))), apply_to=function)\n#pragma clang attribute pop\n{avx}"
                ),
                "needs avx2",
            );
        }
        accepted(target, &format!("{head}#pragma GCC target(\"avx2\")\n{avx}"));
        accepted(target, &format!("{head}#pragma GCC target(\"arch=haswell\")\n{avx}"));
        // That of clang, which leaves the macros as they are.
        accepted(
            target,
            &format!(
                "{head}#pragma clang attribute push(__attribute__((target(\"avx2\"))), apply_to = function)\n#ifdef __AVX2__\n#error\n#endif\n{avx}\n#pragma clang attribute pop\n"
            ),
        );
        refused(target, "#pragma GCC target(\"avx9\")\nint x;", "avx9");
        refused(target, "void f(void) {\n#pragma GCC target(\"avx2\")\n}", "between the declarations of the file");
    }
    // A function with the extensions is not put in one without.
    refused(
        "x86_64",
        "#pragma GCC push_options\n#pragma GCC target(\"avx2\")\nstatic inline __attribute__((always_inline)) int g(int a) { return a; }\n#pragma GCC pop_options\nint f(int a) { return g(a); }",
        "avx2",
    );
    // The strings of AArch64.
    let crc = "unsigned f(unsigned a) { return __crc32w(a, a); }";
    let arm = "#include <arm_acle.h>\n";
    accepted(
        "aarch64",
        &format!("#pragma GCC target(\"+crc\")\n#ifndef __ARM_FEATURE_CRC32\n#error\n#endif\n{arm}{crc}"),
    );
    refused("aarch64", "#pragma GCC target(\"avx2\")\nint x;", "avx2");
    // Another processor has none of these.
    accepted("riscv64", "#pragma GCC target(\"anything\")\nint x;");
}

#[test]
fn what_is_refused() {
    let dir = TempDir::new("simd-refused");
    let refused = |target: &str, options: &[&str], code: &str, why: &str| {
        std::fs::write(dir.0.join("r.c"), format!("#include <immintrin.h>\n{code}\n")).unwrap();
        let mut args = vec!["--target", target, "-c", "r.c", "-o", "r.o"];
        args.extend(options);
        let (done, said) = ryvex(&dir, &args);
        assert!(!done && said.contains(why), "{code}\n{why}: {said}");
    };
    let accepted = |target: &str, options: &[&str], code: &str| {
        std::fs::write(dir.0.join("a.c"), format!("#include <immintrin.h>\n{code}\n")).unwrap();
        let mut args = vec!["--target", target, "-c", "a.c", "-o", "a.o"];
        args.extend(options);
        builds(&dir, &args);
    };
    let x64 = "x86_64";
    // An extension that was not asked for, by an option or by an attribute.
    let shuffle = "__m128i f(__m128i a) { return _mm_shuffle_epi8(a, a); }";
    refused(x64, &[], shuffle, "'_mm_shuffle_epi8' needs ssse3");
    accepted(x64, &["-mssse3"], shuffle);
    accepted(x64, &["-mavx"], shuffle);
    accepted(x64, &[], &format!("__attribute__((target(\"sse4.1\"))) {shuffle}"));
    refused(x64, &["-mavx2"], &format!("__attribute__((target(\"no-ssse3\"))) {shuffle}"), "needs ssse3");
    refused(x64, &[], "__attribute__((target(\"avx9\"))) int f(void) { return 0; }", "avx9");
    // What the system keeps, with XSAVE, which AVX comes with.
    let kept = "unsigned long long f(void) { _xsetbv(0, 7); return _xgetbv(0); }";
    for target in [x64, "i686"] {
        refused(target, &[], kept, "'_xsetbv' needs xsave");
        refused(target, &[], &kept.replace("_xsetbv(0, 7);", ""), "'_xgetbv' needs xsave");
        refused(target, &["-msse4.2"], kept, "needs xsave");
        refused(target, &["-mavx", "-mno-xsave"], kept, "needs xsave");
        accepted(target, &["-mxsave"], kept);
        accepted(target, &["-mavx"], kept);
        accepted(target, &["-march=haswell"], kept);
        accepted(target, &[], &format!("__attribute__((target(\"xsave\"))) {kept}"));
        accepted(target, &[], &format!("__attribute__((target(\"avx\"))) {kept}"));
    }
    accepted("x86_64-windows", &[], kept);
    // A function that must be put in its caller, which may not use its
    // instructions.
    let always = "__attribute__((always_inline, target(\"avx2\"))) static inline int g(int a) { return a; }";
    refused(x64, &[], &format!("{always} int f(int a) {{ return g(a); }}"), "avx2");
    accepted(x64, &["-mavx2"], &format!("{always} int f(int a) {{ return g(a); }}"));
    // Operands that the instruction holds.
    refused(x64, &[], "__m128i f(__m128i a) { return _mm_shuffle_epi32(a, 256); }", "from 0 to 255, not 256");
    refused(x64, &[], "__m128i f(__m128i a, int n) { return _mm_shuffle_epi32(a, n); }", "must be a constant");
    refused(x64, &[], "__m128i f(__m128i a) { return _mm_shuffle_epi32(a, -129); }", "from 0 to 255, not -129");
    refused(
        x64,
        &["-mavx2"],
        "__m128i f(int *p, __m128i i) { return _mm_i32gather_epi32(p, i, 3); }",
        "is 1, 2, 4 or 8",
    );
    refused(
        x64,
        &["-O2", "-mavx2"],
        "static inline __attribute__((always_inline)) __m128i g(int *p, __m128i i, int n) {
             return _mm_i32gather_epi32(p, i, n);
         }
         __m128i f(int *p, __m128i i) { return g(p, i, 3); }",
        "is not one of the constants",
    );
    // A lane that is a parameter is not masked in silence.
    let inline = "static inline __attribute__((always_inline))";
    for (call, good, bad) in [
        ("_mm_extract_epi8(_mm256_castsi256_si128(a), n)", 15, 16),
        ("_mm_extract_epi16(_mm256_castsi256_si128(a), n)", 7, 8),
        ("_mm_extract_epi32(_mm256_castsi256_si128(a), n)", 3, 4),
        ("_mm_extract_epi64(_mm256_castsi256_si128(a), n)", 1, 2),
        ("_mm_cvtsi128_si32(_mm_insert_epi8(_mm256_castsi256_si128(a), 1, n))", 0, 16),
        ("_mm256_extract_epi8(a, n)", 31, 32),
        ("_mm256_extract_epi16(a, n)", 15, 16),
        ("_mm256_extract_epi32(a, n)", 7, 8),
        ("_mm256_extract_epi64(a, n)", 3, -1),
        ("_mm256_extract_epi8(_mm256_insert_epi8(a, 1, n), 0)", 31, 32),
        ("_mm256_extract_epi8(_mm256_insert_epi64(a, 1, n), 0)", 3, 4),
        ("(_mm_prefetch(&a, n), 0)", 3, 8),
        ("_mm_cvtsi128_si32(_mm_shuffle_epi32(_mm256_castsi256_si128(a), n))", 255, 256),
    ] {
        let code = |n: &str| {
            format!(
                "{inline} int g(__m256i a, int n) {{ return {call}; }} int f(__m256i a, int k) {{ return g(a, {n}); }}"
            )
        };
        accepted(x64, &["-O2", "-mavx2"], &code(&good.to_string()));
        refused(x64, &["-O2", "-mavx2"], &code(&bad.to_string()), "is not one of the constants");
        refused(x64, &["-O2", "-mavx2"], &code("k"), "must be a constant");
    }
    // The bits that the instruction does not read may be set.
    accepted(x64, &["-msse4.1"], "__m128i f(__m128i a) { return _mm_mpsadbw_epu8(a, a, 0xf7); }");
    accepted(
        x64,
        &["-mf16c"],
        "__m128i f(__m256 a) { return _mm256_cvtps_ph(a, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC); }",
    );
    // They are not functions of a library.
    refused(x64, &[], "__m128 (*f)(__m128, __m128) = _mm_add_ps;", "it can only be called");
    refused(x64, &[], "__m128 f(__m128 a) { return _mm_add_ps(a); }", "takes 2 arguments, not 1");
    refused(x64, &[], "int f(int a) { return _mm_cvtsi128_si32(a); }", "argument passing");
    refused("i686", &["-msse2"], "long long f(__m128i a) { return _mm_cvtsi128_si64(a); }", "of x86-64, not of i686");
    // The registers of MMX are those of the x87, which RYVEX uses otherwise.
    refused(x64, &[], "__m64 f(__m64 a, __m64 b) { return _mm_add_pi8(a, b); }", "_mm_add_pi8");
    // The headers are those of x86.
    refused("aarch64", &[], "int x;", "immintrin.h");
    // A function of the program that has one of the names is the program's.
    accepted(
        x64,
        &[],
        "static int _mm_popcnt_u32(unsigned x) { return (int)x; } int f(void) { return _mm_popcnt_u32(3); }",
    );
}
