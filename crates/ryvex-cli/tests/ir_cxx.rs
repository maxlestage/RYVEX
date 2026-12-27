//! Programs of C++ through LLVM IR, `ryvex ir build`, that use what real
//! projects use and small tests forget: the streams of libstdc++, whose
//! header has an assembly directive of the module, `long double` on x86-64
//! and i686, and breakpoints. Each program prints the same as the one of
//! clang++, compiled at -O0 and -O2 by both.
//!
//! The programs for i686 need `libstdc++-13-dev-i386-cross` under `/usr`
//! or `$RYVEX_CROSS_ROOT/usr`, and run on this host; what is missing is
//! said and skipped.

mod cross;

use cross::{AARCH64, ARMV7, Cross, HOST, I686, RISCV64, TempDir, build, tool};
use std::path::PathBuf;
use std::process::Command;

/// The options of clang++ for this host.
fn here() -> Option<Vec<String>> {
    let clang = Command::new("clang++").arg("--version").output().is_ok_and(|o| o.status.success());
    if !clang || !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        eprintln!("skipped: no clang++, or not a host of x86-64 Linux");
        return None;
    }
    Some(vec![])
}

/// The options of clang++ for i686, and its links without a dynamic linker
/// of i686.
fn i686() -> Option<Vec<String>> {
    here()?;
    let root = PathBuf::from(std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into()));
    let usr = root.join("usr");
    if !usr.join("lib/gcc-cross/i686-linux-gnu/13/libstdc++.a").exists() {
        eprintln!("skipped: no C++ library of i686 under {} (or RYVEX_CROSS_ROOT)", usr.display());
        return None;
    }
    Some(vec![
        "--target=i686-linux-gnu".into(),
        format!("--gcc-toolchain={}", usr.display()),
        format!("--sysroot={}", root.display()),
        "-static".into(),
        "-fuse-ld=lld".into(),
    ])
}

/// Compiles a program by clang++ and by RYVEX at each level, and compares
/// what the two print; `links` are more options of the links.
fn same(name: &str, source: &str, flags: Option<Vec<String>>, links: &[&[&str]]) {
    let Some(flags) = flags else { return };
    let dir = TempDir::new(name);
    std::fs::write(dir.0.join("p.cpp"), source).unwrap();
    let clang = |args: &[&str]| {
        tool(
            &dir,
            Command::new("clang++").args(&flags).args(["-std=c++17", "-Wno-unused-command-line-argument"]).args(args),
        )
    };
    for level in ["-O0", "-O2"] {
        clang(&[level, "p.cpp", "-o", "theirs"]);
        let expected = tool(&dir, &mut Command::new(dir.0.join("theirs")));
        assert!(!expected.is_empty());
        clang(&[level, "-S", "-emit-llvm", "p.cpp", "-o", "p.ll"]);
        for ours in ["-O0", "-O2"] {
            let mut ryvex = Command::new(env!("CARGO_BIN_EXE_ryvex"));
            tool(&dir, ryvex.args(["ir", "build", "p.ll", ours, "--object", "-o", "p.o"]));
            for link in links {
                clang(&[&["p.o", "-o", "ours"], *link].concat());
                let got = tool(&dir, &mut Command::new(dir.0.join("ours")));
                assert_eq!(got, expected, "clang++ {level}, RYVEX {ours}, {link:?}");
            }
        }
    }
}

const STREAMS: &str = include_str!("ir_cxx/streams.cpp");
const LONG_DOUBLE: &str = include_str!("ir_cxx/long_double.cpp");

/// With the shared C++ library and with the static one, where the directive
/// is what brings the initialization.
#[test]
fn the_streams_of_libstdcxx() {
    same("ir-streams", STREAMS, here(), &[&[], &["-static"]]);
}

#[test]
fn the_streams_of_libstdcxx_on_i686() {
    same("ir-streams-i686", STREAMS, i686(), &[&[]]);
}

#[test]
fn long_double_here() {
    same("ir-ld", LONG_DOUBLE, here(), &[&[]]);
}

#[test]
fn long_double_on_i686() {
    same("ir-ld-i686", LONG_DOUBLE, i686(), &[&[]]);
}

/// A breakpoint stops the program, which goes on.
const BREAKPOINTS: &str = r#"
#include <csignal>
#include <cstdio>
static volatile int hits;
int main() {
  std::signal(SIGTRAP, [](int) { hits = hits + 1; });
  asm("int3");
  std::printf("%d\n", hits);
  __builtin_debugtrap();
  asm volatile("int $3\n");
  std::printf("%d\n", hits);
}
"#;

#[test]
fn breakpoints() {
    same("ir-int3", BREAKPOINTS, here(), &[&[]]);
}

#[test]
fn breakpoints_on_i686() {
    same("ir-int3-i686", BREAKPOINTS, i686(), &[&[]]);
}

/// Integers between 65 and 127 bits, as the comparisons of the bits of a
/// `long double` have; and what is refused of `long double`.
const ODD: &str = r#"
#include <cstdio>
#include <initializer_list>
typedef _BitInt(80) S;
typedef unsigned _BitInt(80) U;
typedef _BitInt(101) T;
static void show(U x) { std::printf("%04x%016llx ", (unsigned)(x >> 64), (unsigned long long)x); }
template <class I> __attribute__((noinline)) void all(I a, I b) {
  for (I r : {I(a + b), I(a - b), I(a * b), I(a & b), I(a | b), I(a ^ b), I(~a), I(-b),
                I(a < b ? b : a), I(a < b ? a : b)}) show((U)r);
  for (unsigned s : {0u, 1u, 33u, 64u, 79u}) { show((U)(a << s)); show((U)(a >> s)); }
  if (b) { show((U)(a / b)); show((U)(a % b)); }
  std::printf("%d%d%d%d%d%d\n", a < b, a <= b, a > b, a >= b, a == b, a != b);
}
int main() {
  const S s[] = {0, 1, -1, (S)1 << 79, ((S)0x1234 << 64) + 77, -(((S)0x4321 << 40) + 5)};
  for (S a : s) for (S b : s) { if (a == s[3] && b == -1) continue; all<S>(a, b); all<U>(a, b); all<T>(a, b); }
}
"#;

#[test]
fn integers_of_two_words() {
    same("ir-odd", ODD, here(), &[&[]]);
}

/// Integers of 128 bits from and to `long double`, by libgcc.
const WIDE: &str = r#"
#include <cstdio>
typedef long double L;
typedef __int128 I;
typedef unsigned __int128 U;
static void show(I x) { std::printf("%016llx%016llx\n", (unsigned long long)(x >> 64), (unsigned long long)x); }
int main() {
  volatile L a = -1.25e30L, b = 3.3e38L, c = -7.9L;
  volatile I n = -((I)1 << 100) - 12345;
  volatile U u = ~(U)0;
  show((I)a);
  show((I)c);
  show((I)(U)b);
  std::printf("%.25Lg %.25Lg %.25Lg\n", (L)n, (L)u, (L)(I)c);
}
"#;

#[test]
fn long_double_and_integers_of_128_bits() {
    same("ir-ld-128", WIDE, here(), &[&[]]);
}

/// The masks of signs of vectors, which clang -O0 leaves as intrinsics.
const MASKS: &str = r#"
#include <cstdio>
#include <emmintrin.h>
int main() {
  volatile unsigned char seed = 7;
  unsigned char bytes[16];
  for (int turn = 0; turn < 20; turn++) {
    for (int i = 0; i < 16; i++) bytes[i] = seed = (unsigned char)(seed * 29 + 11);
    __m128i v = _mm_loadu_si128((__m128i *)bytes);
    std::printf("%x %x ", _mm_movemask_epi8(v), _mm_movemask_epi8(_mm_cmpgt_epi8(v, _mm_set1_epi8(3))));
    std::printf("%x %x\n", _mm_movemask_ps(_mm_castsi128_ps(v)), _mm_movemask_pd(_mm_castsi128_pd(v)));
  }
}
"#;

#[test]
fn masks_of_the_signs_of_vectors() {
    same("ir-masks", MASKS, here(), &[&[]]);
}

#[test]
fn what_is_refused_of_long_double() {
    let dir = TempDir::new("ir-ld-refused");
    let refused = |triple: &str, body: &str| {
        std::fs::write(dir.0.join("p.ll"), format!("target triple = \"{triple}\"\n{body}\n")).unwrap();
        let args = ["ir", "build", "p.ll", "--object", "-o", "p.o"];
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap();
        assert!(!out.status.success(), "{triple}: {body}");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains("x86_fp80"), "{said}");
    };
    let linux = "x86_64-unknown-linux-gnu";
    refused(linux, "define { x86_fp80, x86_fp80 } @f() {\n  ret { x86_fp80, x86_fp80 } zeroinitializer\n}");
    refused(linux, "define <2 x x86_fp80> @f(<2 x x86_fp80> %x) {\n  ret <2 x x86_fp80> %x\n}");
    let add = "define void @f(ptr %p) {\n  %x = load x86_fp80, ptr %p\n  %y = fadd x86_fp80 %x, %x\n  \
               store x86_fp80 %y, ptr %p\n  ret void\n}";
    refused("x86_64-w64-windows-gnu", add);
    refused("x86_64-apple-macosx11.0.0", add);
}

/// The inline assembly that headers have: barriers, which keep the values
/// of their operands, hints, fences, and the instructions of x86 with
/// registers of their own.
const ASM: &str = r#"
#include <cpuid.h>
#include <cstdio>
#include <x86intrin.h>
struct Two { int a, b; };
template <class T> void keep(T const &v) { asm volatile("" : : "r,m"(v) : "memory"); }
template <class T> void changed(T &v) { asm volatile("" : "+m,r"(v) : : "memory"); }
__attribute__((noinline)) static int spin(int *p) {
  int before = *p;
  asm volatile("" : : : "memory");
  asm volatile("rep; nop");
  asm volatile("pause\n\t" ::: "memory");
  asm volatile("mfence" ::: "memory");
  return before + *p;
}
// An output in memory, tied to the value of an input: clang -O2 writes that
// value nowhere else. One of another width, and a structure.
__attribute__((noinline)) static long held(long x) {
  long y;
  asm volatile("" : "=rm"(y) : "0"(x));
  return y;
}
__attribute__((noinline)) static short halves(short x) {
  short y;
  int z;
  asm volatile("" : "=&rm"(y), "=a"(z) : "a"((long)x << 16 | 6), "0"(x));
  return y + z;
}
__attribute__((noinline)) static int both(int x) {
  Two t{x, x + 1};
  asm volatile("" : "+rm"(t) : : "memory");
  return t.a * t.b;
}
int main() {
  std::printf("%ld %d %d\n", held(70), halves(8), both(6));
  int x = 5, y = 7, z, w = 11;
  asm volatile("" : "+r"(x));
  asm("" : "=r"(z) : "0"(y + 1));
  asm("" : "+r"(x), "+r"(y), "+m"(w));
  double d = 2.5;
  asm("" : "+x"(d));
  int c;
  asm("" : "=a"(c) : "a"(9));
  Two t{3, 4};
  keep(t); changed(t); keep(w); changed(w); changed(d);
  std::printf("%d %d %d %d %g %d %d %d %d\n", x, y, z, w, d, c, t.a, t.b, spin(&x));
  unsigned a, b, cx, dx;
  __cpuid(0, a, b, cx, dx);
  char vendor[13] = {0};
  __builtin_memcpy(vendor, &b, 4); __builtin_memcpy(vendor + 4, &dx, 4); __builtin_memcpy(vendor + 8, &cx, 4);
  std::printf("%u %s\n", a, vendor);
#ifdef __x86_64__
  if (__get_cpuid_count(7, 0, &a, &b, &cx, &dx)) std::printf("%x %x %x\n", b, cx, dx);
#endif
  unsigned eax = 1, ebx, ecx = 0, edx;
  asm volatile("cpuid\n\t" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
  std::printf("%x %x %x\n", eax, ecx & ~(1u << 27), edx);
  if (ecx >> 27 & 1) {
    unsigned lo, hi;
    asm volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    std::printf("%x %x\n", lo, hi);
  }
  unsigned long long first, second;
  unsigned lo, hi, aux;
  asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
  first = (unsigned long long)hi << 32 | lo;
  asm volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
  second = (unsigned long long)hi << 32 | lo;
  std::printf("%d\n", second > first && second - first < 1000000000);
}
"#;

#[test]
fn inline_assembly_of_headers() {
    same("ir-asm", ASM, here(), &[&[]]);
}

#[test]
fn inline_assembly_of_headers_on_i686() {
    same("ir-asm-i686", ASM, i686(), &[&[]]);
}

/// What the assembler of RYVEX does not know, and any statement but an
/// empty one for a target it does not know, is refused, with its text.
#[test]
fn inline_assembly_that_is_refused() {
    let dir = TempDir::new("ir-asm-refused");
    let x86 = "x86_64-unknown-linux-gnu";
    for (triple, asm, why) in [
        (x86, "asm sideeffect \"frobnicate $0\", \"=r,0\"", "frobnicate"),
        (x86, "asm sideeffect \"movl $1, $0\", \"=t,0\"", "constraint"),
        (x86, "asm sideeffect \"nop\", \"=r,0,~{r99}\"", "r99"),
        (x86, "asm sideeffect \"movl ${1:Z}, $0\", \"=r,r\"", "%Z1"),
        (x86, "asm sideeffect \"movl $2, $0\", \"=r,r\"", "2"),
        (x86, "asm sideeffect \"nop\", \"=*m,r\"", "inline assembly"),
        (x86, "asm sideeffect unwind \"call f\", \"=r,0\"", "not supported"),
        ("aarch64-unknown-linux-gnu", "asm sideeffect \"movl $1, $0\", \"=r,r\"", "movl"),
        ("riscv64-unknown-linux-gnu", "asm sideeffect \"movl $1, $0\", \"=r,r\"", "movl"),
        ("loongarch64-unknown-linux-gnu", "asm sideeffect \"nop\", \"=r,0\"", "not supported: \"nop\""),
        ("loongarch64-unknown-linux-gnu", "asm sideeffect \"\", \"={$r5},r\"", "{$r5}"),
    ] {
        let ll = format!(
            "target triple = \"{triple}\"\ndefine void @f() {{\n  %x = call i32 {asm}(i32 1)\n  ret void\n}}\n"
        );
        std::fs::write(dir.0.join("p.ll"), ll).unwrap();
        let args = ["ir", "build", "p.ll", "--object", "-o", "p.o"];
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && said.contains(why), "{asm}: {said}");
    }
}

/// The constants keep the bits of their NaNs, those of `float` too.
const NANS: &str = r#"
#include <cstdio>
#include <cstring>
#include <limits>
typedef std::numeric_limits<float> F;
typedef std::numeric_limits<double> D;
typedef float V __attribute__((vector_size(16)));
template <class I, class T> I bits(const T &x) { I i; std::memcpy(&i, &x, sizeof i); return i; }
float f[] = {F::signaling_NaN(), -F::signaling_NaN(), F::quiet_NaN(), __builtin_nanf("0x12345"), F::infinity()};
double d[] = {D::signaling_NaN(), D::quiet_NaN(), __builtin_nan("0x123456789"), D::denorm_min()};
__attribute__((noinline)) float one(int i) { return i ? F::signaling_NaN() : __builtin_nansf("77"); }
__attribute__((noinline)) double other(int i) { return i ? D::signaling_NaN() : -D::quiet_NaN(); }
__attribute__((noinline)) V all() { return V{F::signaling_NaN(), 1, F::quiet_NaN(), __builtin_nansf("5")}; }
int main() {
  for (float x : f) std::printf("%x ", bits<unsigned>(x));
  for (double x : d) std::printf("%llx ", bits<unsigned long long>(x));
  std::printf("%x %x %llx %llx\n", bits<unsigned>(one(0)), bits<unsigned>(one(1)), bits<unsigned long long>(other(0)),
              bits<unsigned long long>(other(1)));
  V v = all();
  for (int i = 0; i < 4; i++) std::printf("%x ", ((unsigned *)&v)[i]);
}
"#;

#[test]
fn the_bits_of_nans() {
    same("ir-nans", NANS, here(), &[&[]]);
}

/// An exception of C++ that goes through a function of C with a variable to
/// clean up (`__attribute__((cleanup))`): on ARM its cleanup ends by
/// `_Unwind_Resume`, not by the function of the C++ library, whose
/// personality did not see the exception. The cleanups of Rust end so too.
#[test]
fn an_exception_goes_through_the_cleanups_of_c() {
    const C: &str = "extern int log_of; void raise(int);
static void clean(int *p) { log_of = log_of * 10 + *p; }
void through(int n) {
  int a __attribute__((cleanup(clean))) = n;
  { int b __attribute__((cleanup(clean))) = n + 1; raise(n); }
  if (n < 3) through(n + 1);
}\n";
    const CXX: &str = "#include <cstdio>
extern \"C\" { int log_of = 0; void through(int); void raise(int n) { if (n == 3) throw n * 5; } }
int main() {
  try { through(1); } catch (int e) { std::printf(\"%d %d\\n\", e, log_of); return 0; }
  return 1;
}\n";
    for m in [&HOST, &AARCH64, &ARMV7, &RISCV64, &I686] {
        let dir = TempDir::new(&format!("ir-cleanups-{}", m.triple));
        let Some(cross) = Cross::find(m, &dir) else { continue };
        std::fs::write(dir.0.join("c.c"), C).unwrap();
        std::fs::write(dir.0.join("main.cpp"), CXX).unwrap();
        cross.clang(&dir, &["-c", "-O1", "main.cpp", "-o", "main.o"]);
        for level in ["-O0", "-O2"] {
            // The options of the machines are those of C++.
            cross.clang(&dir, &["-x", "c", "-std=c17", "-fexceptions", level, "-S", "-emit-llvm", "c.c", "-o", "c.ll"]);
            build(&dir, &["c.ll", level, "--object", "-o", "c.o"]);
            cross.clang(&dir, &["main.o", "c.o", "-o", "p"]);
            let got = cross.run(&dir, "p");
            assert_eq!(got, (Some(0), "15 234321\n".to_string()), "{} {level}", m.triple);
        }
    }
}
