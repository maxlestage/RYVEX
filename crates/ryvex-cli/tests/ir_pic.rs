//! Shared libraries and programs of position from LLVM IR, `ryvex ir build`
//! with `-fPIC`, `-fPIE`, `-shared`, `-pie` and what the flags `PIC Level`
//! and `PIE Level` of the IR say.
//!
//! `sides_shared.cpp` is a C++ library and its program, with exceptions,
//! templates and inline variables that the two share: one side by RYVEX
//! from the IR of clang++, the other by clang++, both ways, linked by the
//! linkers of the system with the shared C++ library of each target and
//! run under QEMU. RISC-V 32 and the ELFv2 of big-endian PowerPC64 have no
//! C++ library here: `BARE` uses none, and ld.lld links it. The libraries of
//! Rust are `unwind.rs` of the importer in a `cdylib`, and one without
//! `std` for the other architectures rustc has here.
//!
//! What makes and runs the programs is in `cross`.

mod cross;

use cross::*;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The library and the program of `sides_shared.cpp` on a target, the IR of
/// clang++ and RYVEX at each of `levels`.
fn cpp_sides(m: &'static Machine, levels: &[(&str, &str)]) {
    let dir = TempDir::new(&format!("ir-pic-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    std::fs::write(dir.0.join("sides.cpp"), include_str!("sides_shared.cpp")).unwrap();
    cross.clang(&dir, &["-O1", "-fPIC", "-shared", "-DLIBRARY", "sides.cpp", "-o", "libtheirs.so"]);
    cross.clang(&dir, &["-O1", "-fPIE", "-pie", "sides.cpp", "-L.", "-ltheirs", "-o", "theirs"]);
    let want = cross.run(&dir, "theirs");
    assert!(want.0 == Some(0) && want.1.ends_with("out of range\n"), "{}: {want:?}", m.triple);
    for &(clang, ryvex) in levels {
        let what = format!("{} {clang} {ryvex}", m.triple);
        cross.clang(&dir, &[clang, "-fPIC", "-DLIBRARY", "-S", "-emit-llvm", "sides.cpp", "-o", "library.ll"]);
        cross.clang(&dir, &[clang, "-fPIE", "-S", "-emit-llvm", "sides.cpp", "-o", "program.ll"]);
        // The flags of the IR say what the code is for.
        build(&dir, &["library.ll", ryvex, "--object", "-o", "library.o"]);
        cross.clang(&dir, &["-shared", "library.o", "-o", "libours.so"]);
        assert!(!readelf(&dir, &["-dW", "libours.so"]).contains("TEXTREL"), "{what}");
        let symbols = readelf(&dir, &["-sW", "library.o"]);
        let seen = |name: &str, how: &str| symbols.lines().any(|l| l.ends_with(name) && l.contains(how));
        assert!(seen(" _Z6answerv", " HIDDEN ") && seen(" _Z7guardedv", " PROTECTED "), "{what}: {symbols}");
        cross.clang(&dir, &["-O1", "-fPIE", "-pie", "sides.cpp", "-L.", "-lours", "-o", "program"]);
        assert_eq!(cross.run(&dir, "program"), want, "{what}: the library by RYVEX");
        build(&dir, &["program.ll", ryvex, "--object", "-o", "program.o"]);
        cross.clang(&dir, &["-pie", "program.o", "-L.", "-ltheirs", "-o", "program"]);
        assert!(readelf(&dir, &["-hW", "program"]).contains("DYN"), "{what}");
        assert!(!readelf(&dir, &["-dW", "program"]).contains("TEXTREL"), "{what}");
        assert_eq!(cross.run(&dir, "program"), want, "{what}: the program by RYVEX");
        cross.clang(&dir, &["-pie", "program.o", "-L.", "-lours", "-o", "program"]);
        assert_eq!(cross.run(&dir, "program"), want, "{what}: both by RYVEX");
    }
}

const DIAGONAL: &[(&str, &str)] = &[("-O0", "-O0"), ("-O2", "-O2")];

#[test]
fn a_cpp_library_and_its_program_here() {
    cpp_sides(&HOST, &[("-O0", "-O0"), ("-O0", "-O2"), ("-O2", "-O0"), ("-O2", "-O2")]);
}

#[test]
fn a_cpp_library_and_its_program_on_aarch64() {
    cpp_sides(&AARCH64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_riscv64() {
    cpp_sides(&RISCV64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_loongarch64() {
    cpp_sides(&LOONGARCH64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_ppc64le() {
    cpp_sides(&PPC64LE, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_ppc64_elfv1() {
    cpp_sides(&PPC64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_mips64el() {
    cpp_sides(&MIPS64EL, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_mips64() {
    cpp_sides(&MIPS64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_s390x() {
    cpp_sides(&S390X, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_sparc64() {
    cpp_sides(&SPARC64, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_i686() {
    cpp_sides(&I686, DIAGONAL);
}

#[test]
fn a_cpp_library_and_its_program_on_armv7() {
    cpp_sides(&ARMV7, DIAGONAL);
}

/// C++ without its library: a hierarchy with a hidden class, templates and
/// inline variables of the library and the program, pointers to members,
/// a pure virtual call. With `-DLIBRARY`, the library.
const BARE: &str = r#"
struct Shape {
    virtual int area() const = 0;
    virtual int sides() const { return 0; }
    int twice() const { return 2 * area(); }
};
inline int seen = 5;
template <class T> struct Counted {
    static T count;
    static T next() { return count += 3; }
};
template <class T> T Counted<T>::count = 4;
extern int shared;
extern const char *const names[];
struct Square : Shape {
    int side;
    explicit Square(int s) : side(s) {}
    int area() const override;
    int sides() const override;
};
const Shape *shape_of(int which);
int library_side();
__attribute__((visibility("hidden"))) int secret();
#ifdef LIBRARY
extern "C" void __cxa_pure_virtual() { __builtin_trap(); }
int shared = 1;
const char *const names[] = {"zero", "one", "two"};
int Square::area() const { return side * side; }
int Square::sides() const { return 4; }
namespace {
struct Line : Shape { int area() const override { return shared; } };
}
static Square square(6);
static Line line;
static const Shape *const shapes[] = {&square, &line};
const Shape *shape_of(int which) { return shapes[which]; }
int secret() { return 100; }
int library_side() { shared++; seen++; return Counted<int>::next() + secret(); }
#else
struct Big : Square {
    Big() : Square(9) {}
    int sides() const override { return 5; }
};
extern "C" int main() {
    int r = 0;
    Big big;
    const Shape *s = &big;
    int (Shape::*m)() const = &Shape::sides;
    if (s->twice() != 162 || (s->*m)() != 5) r |= 1;
    if ((shape_of(0)->*m)() != 4 || shape_of(0)->twice() != 72) r |= 2;
    int before = shape_of(1)->area();
    if (library_side() != 107 || Counted<int>::next() != 10) r |= 4;
    if (seen != 6 || shared != before + 1 || shape_of(1)->twice() != 4) r |= 8;
    if (names[2][0] != 't') r |= 16;
    return 42 + r;
}
#endif
"#;

/// [`BARE`] for a target without a C++ library here: the library is shared
/// (ld.lld finds no relocation of the text), the program of position links
/// to it, and the two are linked in an executable without a system, which
/// runs. Clang optimizes from -O1 on, which builds the objects of the library
/// at compile time: there is no start file to run their constructors.
fn bare(ryvex: &str, clang: &str, flags: &[&str], qemu: &str, start: &str) {
    let dir = TempDir::new(&format!("ir-pic-bare-{ryvex}"));
    let target = format!("--target={clang}");
    let all: Vec<&str> = [target.as_str()].iter().chain(flags).copied().collect();
    let have = works(qemu, &["--version"]) && works("ld.lld", &["--version"]) && works("readelf", &["--version"]);
    let (true, Some(cc)) = (have, clang_for(&all, &dir)) else {
        eprintln!("{ryvex}: skipped: no {qemu}, ld.lld, readelf or clang++ for {clang}");
        return;
    };
    std::fs::write(dir.0.join("start.cpp"), format!("__asm__(\"{}\");\n", start.escape_default())).unwrap();
    std::fs::write(dir.0.join("bare.cpp"), BARE).unwrap();
    let clang = |args: &[&str]| {
        let common = ["-ffreestanding", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics", "-std=c++17"];
        tool(&dir, Command::new(cc).args(&all).args(common).args(args));
    };
    let lld = |args: &[&str]| tool(&dir, Command::new("ld.lld").args(args));
    clang(&["-c", "start.cpp", "-o", "start.o"]);
    for (from, level) in [("-O1", "-O0"), ("-O2", "-O2")] {
        clang(&[from, "-fPIC", "-DLIBRARY", "-S", "-emit-llvm", "bare.cpp", "-o", "library.ll"]);
        clang(&[from, "-fPIE", "-S", "-emit-llvm", "bare.cpp", "-o", "program.ll"]);
        for side in ["library", "program"] {
            build(&dir, &[&format!("{side}.ll"), "--target", ryvex, level, "--object", "-o", &format!("{side}.o")]);
        }
        lld(&["-shared", "library.o", "-o", "library.so"]);
        lld(&["-pie", "program.o", "library.so", "-o", "program_pie"]);
        for file in ["library.so", "program_pie"] {
            assert!(!readelf(&dir, &["-dW", file]).contains("TEXTREL"), "{ryvex} {level} {file}");
        }
        let symbols = readelf(&dir, &["--dyn-syms", "-W", "library.so"]);
        assert!(symbols.contains("library_side") && !symbols.contains("secret"), "{symbols}");
        lld(&["-static", "start.o", "program.o", "library.o", "-o", "program"]);
        let status = Command::new(qemu).arg(dir.0.join("program")).status().unwrap();
        assert_eq!(status.code(), Some(42), "{ryvex} {level}");
    }
}

#[test]
fn cpp_of_position_on_riscv32() {
    let flags = ["-march=rv32imafd", "-mabi=ilp32d", "-mno-relax"];
    let start = ".globl _start\n_start:\n call main\n li a7, 93\n ecall\n";
    bare("riscv32", "riscv32-unknown-linux-gnu", &flags, "qemu-riscv32", start);
}

#[test]
fn cpp_of_position_on_ppc64_elfv2() {
    let start = ".globl _start\n_start:\n stdu 1, -128(1)\n bl main\n nop\n li 0, 1\n sc\n";
    bare("ppc64", "powerpc64-linux-gnu", &["-mabi=elfv2"], "qemu-ppc64", start);
}

/// `unwind.rs` of the importer, panics that unwind through destructors and
/// are caught, in a shared library: its code by RYVEX from the IR of rustc,
/// the library linked by rustc with the standard library, called by a
/// program in C. Its output is that of the same library by rustc alone.
#[test]
fn a_rust_library_with_panics_here() {
    if !works("rustc", &["--version"]) || !works("cc", &["--version"]) || !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: no rustc or cc for x86-64");
        return;
    }
    let dir = TempDir::new("ir-pic-rust");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/rust/unwind.rs");
    let source = source.to_str().unwrap();
    std::fs::write(
        dir.0.join("shared.rs"),
        "unsafe extern \"C\" { fn ryvex_entry() -> i32; }\n\
         #[unsafe(no_mangle)]\npub extern \"C\" fn rust_side() -> i32 { unsafe { ryvex_entry() } }\n",
    )
    .unwrap();
    std::fs::write(dir.0.join("main.c"), "int rust_side(void);\nint main(void) { return rust_side(); }\n").unwrap();
    let host = Cross { m: &HOST, clang: "", usr: PathBuf::new(), code: vec![], link: vec![], ld_libs: None };
    for level in ["0", "2"] {
        let opt = format!("-Copt-level={level}");
        let rustc = |args: &[&str]| {
            tool(&dir, Command::new("rustc").args(["--edition=2024", &opt, "-Ccodegen-units=1"]).args(args))
        };
        rustc(&["--crate-type=lib", "--emit=llvm-ir", source, "-o", "unwind.ll"]);
        rustc(&["--crate-type=lib", "--emit=obj", source, "-o", "theirs.o"]);
        let run = |object: &str| {
            rustc(&["--crate-type=cdylib", &format!("-Clink-arg={object}"), "shared.rs", "-o", "libshared.so"]);
            tool(&dir, Command::new("cc").args(["main.c", "-L.", "-lshared", "-o", "program"]));
            assert!(!readelf(&dir, &["-dW", "libshared.so"]).contains("TEXTREL"));
            host.run(&dir, "program")
        };
        let want = run("theirs.o");
        assert!(want.0 == Some(10) && want.1.contains("outer: string failed at 1"), "the reference: {want:?}");
        for ryvex in ["-O0", "-O2"] {
            build(&dir, &["unwind.ll", ryvex, "--object", "-o", "ours.o"]);
            assert_eq!(run("ours.o"), want, "opt-level={level} {ryvex}");
        }
    }
}

/// A Rust library without `std`: trait objects, generic functions, slices
/// with their checks, statics, functions given to C and called back.
const NO_STD: &str = r#"#![no_std]
use core::sync::atomic::{AtomicU32, Ordering};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// `core` names it in its tables; nothing unwinds here.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

trait Shape {
    fn area(&self) -> u64;
    fn name(&self) -> &'static str;
}
struct Square(u64);
struct Circle(f64);
impl Shape for Square {
    fn area(&self) -> u64 {
        self.0 * self.0
    }
    fn name(&self) -> &'static str {
        "square"
    }
}
impl Shape for Circle {
    fn area(&self) -> u64 {
        (self.0 * self.0 * 3.0) as u64
    }
    fn name(&self) -> &'static str {
        "circle!"
    }
}

static SHAPES: [&(dyn Shape + Sync); 3] = [&Square(3), &Circle(2.5), &Square(10)];
static CALLS: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static LIMITS: [i32; 3] = [-7, 11, 1 << 20];

fn sum<T: Copy, R: core::iter::Sum<R>>(of: &[T], f: impl Fn(T) -> R) -> R {
    of.iter().map(|&x| f(x)).sum()
}

#[unsafe(no_mangle)]
pub extern "C" fn areas() -> u64 {
    CALLS.fetch_add(1, Ordering::SeqCst);
    sum(&SHAPES, |s| s.area() * s.name().len() as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn mapped(data: *mut i32, n: usize, f: extern "C" fn(i32) -> i32) -> i64 {
    CALLS.fetch_add(1, Ordering::SeqCst);
    let data = unsafe { core::slice::from_raw_parts_mut(data, n) };
    for i in 0..n {
        data[i] = f(data[n - 1 - i]) + LIMITS[i % 3];
    }
    sum(data, |x| x as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn calls() -> u32 {
    CALLS.load(Ordering::SeqCst)
}
"#;

const NO_STD_MAIN: &str = r#"#include <stdio.h>
#include <stdint.h>
uint64_t areas(void);
int64_t mapped(int *, size_t, int (*)(int));
uint32_t calls(void);
extern const int LIMITS[3];
static int three(int x) { return 3 * x; }
int main(void) {
    int data[] = {1, 2, 3, 4, 5};
    printf("%d\n", (int)areas());
    printf("%d\n", (int)mapped(data, 5, three));
    printf("%d %d %d %d %d\n", data[0], data[1], data[2], data[3], data[4]);
    printf("%d %d %d\n", LIMITS[0], LIMITS[1], (int)calls());
    return 0;
}
"#;

/// [`NO_STD`] in a shared library for a target rustc knows, linked with
/// `core` and called by a program of clang with the C library of the system.
fn rust_library(m: &'static Machine, rust: &str) {
    let dir = TempDir::new(&format!("ir-pic-rust-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    let libdir = Command::new("rustc").args(["--print=target-libdir", "--target", rust]).output();
    let libdir = libdir.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let mut core: Vec<String> = match std::fs::read_dir(&libdir) {
        Ok(files) if !libdir.is_empty() => files
            .map(|f| f.unwrap().path().to_str().unwrap().to_string())
            .filter(|p| p.ends_with(".rlib") && (p.contains("/libcore-") || p.contains("/libcompiler_builtins-")))
            .collect(),
        _ => {
            eprintln!("skipped: the Rust target {rust} is not installed");
            return;
        }
    };
    core.sort_by_key(|p| p.contains("compiler_builtins"));
    std::fs::write(dir.0.join("shapes.rs"), NO_STD).unwrap();
    std::fs::write(dir.0.join("main.c"), NO_STD_MAIN).unwrap();
    for (rustc, ryvex) in DIAGONAL {
        let opt = format!("-Copt-level={}", &rustc[2..]);
        let args = ["--edition=2024", "-Cpanic=abort", "-Ccodegen-units=1", "--target", rust, "--crate-type=lib"];
        let emit = ["--emit=llvm-ir", "shapes.rs", "-o", "shapes.ll", &opt];
        tool(&dir, Command::new("rustc").args(args).args(emit));
        build(&dir, &["shapes.ll", ryvex, "--object", "-o", "shapes.o"]);
        let mut link = vec!["-shared", "-nostdlib", "-Wl,--gc-sections", "shapes.o", "-o", "libshapes.so"];
        link.extend(core.iter().map(String::as_str));
        cross.clang(&dir, &link);
        assert!(!readelf(&dir, &["-dW", "libshapes.so"]).contains("TEXTREL"), "{rust}");
        cross.clang(&dir, &["-x", "c", "-std=c11", "main.c", "-x", "none", "-L.", "-lshapes", "-o", "program"]);
        let want = "780\n1048713\n8 23 1048585 62 35\n-7 11 2\n";
        assert_eq!(cross.run(&dir, "program"), (Some(0), want.to_string()), "{rust} {rustc} {ryvex}");
    }
}

#[test]
fn a_rust_library_without_std() {
    rust_library(&HOST, "x86_64-unknown-linux-gnu");
}

#[test]
fn a_rust_library_without_std_on_aarch64() {
    rust_library(&AARCH64, "aarch64-unknown-linux-musl");
}

#[test]
fn a_rust_library_without_std_on_riscv64() {
    rust_library(&RISCV64, "riscv64gc-unknown-linux-musl");
}

#[test]
fn a_rust_library_without_std_on_loongarch64() {
    rust_library(&LOONGARCH64, "loongarch64-unknown-linux-musl");
}

#[test]
fn a_rust_library_without_std_on_ppc64le() {
    rust_library(&PPC64LE, "powerpc64le-unknown-linux-musl");
}

/// A library in C, with a table of addresses, a hidden function and one of
/// its own it calls through a symbol that a program may define too.
const C_LIB: &str = r#"#include <stdio.h>
#include <string.h>
int counter = 40;
int hook(int x) { return x + 1; }
__attribute__((visibility("hidden"))) int twice(int x) { return 2 * x; }
static int (*const table[])(int) = {hook, twice};
const char *const names[] = {"zero", "one", "two"};
int through(int i, int x) { counter++; return table[i](x) + hook(x); }
const char *name(int i) { return i < 3 ? names[i] : strerror(0); }
"#;

const C_MAIN: &str = r#"#include <stdio.h>
extern int counter;
extern const char *const names[];
int hook(int);
int through(int, int);
const char *name(int);
#ifdef HOOK
int hook(int x) { return x + 1000; }
#endif
int main(void) {
    int (*h)(int) = hook;
    printf("%d %d %d\n", through(0, 1), through(1, 5), h(3));
    printf("%d %s %s %s\n", counter, names[2], name(1), stdout ? "out" : "");
    return names[0] == name(0) ? 0 : 1;
}
"#;

/// `ryvex ir build -shared`, `-pie` and neither: the command links the IR
/// itself, for this host with `cc` and for the others with the C library of
/// each and ld.lld. The kind of each file is what was asked, whatever the
/// IR was made for; the functions the program defines take the place of
/// those of the library.
fn c_links(m: &'static Machine) {
    let dir = TempDir::new(&format!("ir-pic-links-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    std::fs::write(dir.0.join("lib.c"), C_LIB).unwrap();
    std::fs::write(dir.0.join("main.c"), C_MAIN).unwrap();
    std::fs::write(dir.0.join("alone.c"), format!("{C_LIB}\n{}", C_MAIN.replace("#ifdef HOOK", "#if 0"))).unwrap();
    let emit = |model: &str, args: &[&str]| {
        let c = ["-x", "c", "-std=gnu17", "-O1", "-fsemantic-interposition", model, "-S", "-emit-llvm"];
        cross.clang(&dir, &[&c[..], args].concat());
    };
    let kind = |file: &str| {
        let header = readelf(&dir, &["-hW", file]);
        let dynamic = readelf(&dir, &["-dW", file]);
        assert!(!dynamic.contains("TEXTREL"), "{} {file}", m.triple);
        let program = readelf(&dir, &["-lW", file]).contains("INTERP");
        (header.contains("DYN"), program)
    };
    let want = "4 16 4\n42 two one out\n";
    // What the IR says, and nothing in the options.
    emit("-fno-pic", &["alone.c", "-o", "alone.ll"]);
    for level in ["-O0", "-O2"] {
        for (option, position) in [("-no-pie", false), ("-pie", true)] {
            build(&dir, &["alone.ll", level, option, "-o", "alone"]);
            // MIPS64 has no other executables with a C library.
            assert_eq!(kind("alone"), (position, true), "{} {level} {option}", m.triple);
            assert_eq!(cross.run(&dir, "alone"), (Some(0), want.into()), "{} {level} {option}", m.triple);
        }
        // The library, from IR made for a fixed address too: -shared asks
        // for the code of a library.
        for model in ["-fno-pic", "-fPIC"] {
            emit(model, &["lib.c", "-o", "lib.ll"]);
            build(&dir, &["lib.ll", level, "-shared", "-o", "libours.so"]);
            assert_eq!(kind("libours.so"), (true, false), "{} {level}", m.triple);
            let hooked = "2002 1015 1003\n42 two one out\n";
            // Only the IR of a library says a program may replace `hook`.
            let hook = if model == "-fPIC" { ("-DHOOK", hooked) } else { ("-UHOOK", want) };
            for (hook, want) in [("-UHOOK", want), hook] {
                cross.clang(
                    &dir,
                    &[
                        "-x",
                        "c",
                        "-std=gnu17",
                        hook,
                        "-fPIE",
                        "-pie",
                        "main.c",
                        "-x",
                        "none",
                        "-L.",
                        "-lours",
                        "-o",
                        "program",
                    ],
                );
                let ran = cross.run(&dir, "program");
                assert_eq!(ran, (Some(0), want.into()), "{} {level} {model} {hook}", m.triple);
            }
        }
    }
}

#[test]
fn a_library_and_programs_linked_by_the_command() {
    c_links(&HOST);
}

#[test]
fn a_library_and_programs_linked_by_the_command_for_aarch64() {
    c_links(&AARCH64);
}

#[test]
fn a_library_and_programs_linked_by_the_command_for_ppc64le() {
    c_links(&PPC64LE);
}

#[test]
fn a_library_and_programs_linked_by_the_command_for_s390x() {
    c_links(&S390X);
}

/// The other names of a function and of a variable of a library, whose
/// addresses a program of fixed address has too: ld.lld gives each name of
/// a function an entry of the PLT of the program, where the library must
/// find it.
fn names_of_a_library(m: &'static Machine) {
    let dir = TempDir::new(&format!("ir-pic-names-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    let lib = "int f(void) { return 7; }\nint g(void) __attribute__((alias(\"f\")));\n\
               int v = 5;\nextern int w __attribute__((alias(\"v\")));\n\
               int (*const table[])(void) = {f, g};\n\
               void *address(int i) { return i == 0 ? (void *)f : i == 1 ? (void *)g : i == 2 ? &v : &w; }\n\
               int all(void) { return f() + g() + v + w; }\n";
    let main = "extern int v, w;\nint f(void), g(void), all(void);\nvoid *address(int);\n\
                extern int (*const table[])(void);\nint main(void) {\n  \
                int same = (address(0) == (void *)f) | (address(1) == (void *)g) << 1 | (address(2) == &v) << 2 |\n    \
                (address(3) == &w) << 3 | (table[0] == f) << 4 | (table[1] == g) << 5;\n  \
                return all() == 24 ? same : 100;\n}\n";
    std::fs::write(dir.0.join("lib.c"), lib).unwrap();
    std::fs::write(dir.0.join("main.c"), main).unwrap();
    let c = ["-x", "c", "-std=gnu17", "-O1"];
    cross.clang(&dir, &[&c[..], &["-fPIC", "-S", "-emit-llvm", "lib.c", "-o", "lib.ll"]].concat());
    for level in ["-O0", "-O2"] {
        build(&dir, &["lib.ll", level, "--object", "-o", "lib.o"]);
        cross.clang(&dir, &["-shared", "lib.o", "-o", "libours.so"]);
        let main = ["-fno-pic", "-no-pie", "main.c", "-x", "none", "-L.", "-lours", "-o", "program"];
        cross.clang(&dir, &[&c[..], &main].concat());
        assert_eq!(cross.run(&dir, "program").0, Some(63), "{} {level}", m.triple);
    }
}

#[test]
fn the_names_of_a_library() {
    for m in [&HOST, &AARCH64, &ARMV7] {
        names_of_a_library(m);
    }
}

/// What the flag "SemanticInterposition" of LLVM IR asks (clang writes it
/// with -fsemantic-interposition): a function another module may replace is
/// not inlined, nor its result assumed, in the library that defines it.
#[test]
fn definitions_another_module_may_replace() {
    let dir = TempDir::new("ir-pic-interposed");
    let Some(cross) = Cross::find(&HOST, &dir) else { return };
    std::fs::write(
        dir.0.join("lib.c"),
        "int limit = 3;\nint answer(void) { return 41; }\nint ask(void) { return answer() + limit; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.0.join("main.c"),
        "int limit = 100;\nint answer(void) { return 1; }\nint ask(void);\nint main(void) { return ask(); }\n",
    )
    .unwrap();
    let c = ["-x", "c", "-std=gnu17", "-O2", "-fPIC", "-S", "-emit-llvm", "lib.c", "-o", "lib.ll"];
    for (option, want) in [("-fsemantic-interposition", 101), ("-fno-semantic-interposition", 41 + 100)] {
        cross.clang(&dir, &[&[option], &c[..]].concat());
        build(&dir, &["lib.ll", "-O2", "-shared", "-o", "libours.so"]);
        cross.clang(&dir, &["-x", "c", "-std=gnu17", "main.c", "-x", "none", "-L.", "-lours", "-o", "program"]);
        assert_eq!(cross.run(&dir, "program").0, Some(want), "{option}");
    }
}

/// What has no code of position, and what the options cannot do together,
/// is refused with the reason.
#[test]
fn refusals() {
    let dir = TempDir::new("ir-pic-refusals");
    let ll = "define i32 @f(i32 %x) {\n  %y = add i32 %x, 1\n  ret i32 %y\n}\n";
    std::fs::write(dir.0.join("f.ll"), ll).unwrap();
    std::fs::write(dir.0.join("f.ry-ir"), "export fn @f() -> i32 {\nb0:\n  v0:i32 = iconst 1\n  ret v0\n}\n").unwrap();
    std::fs::write(
        dir.0.join("cxx.ll"),
        format!("{ll}declare ptr @_Znwm(i64)\ndefine ptr @g() {{\n  %p = call ptr @_Znwm(i64 8)\n  ret ptr %p\n}}\n"),
    )
    .unwrap();
    let cases: [(&[&str], &str); 6] = [
        (&["f.ll", "-shared", "--object"], "-fPIC makes one"),
        (&["f.ll", "-shared", "--target", "x86_64-windows"], "for Linux, FreeBSD and Android"),
        (&["f.ll", "-pie", "--target", "arm64-apple-macosx14.0"], "for Linux, FreeBSD and Android"),
        (&["f.ry-ir", "-shared", "-g"], "fixed address"),
        (&["f.ry-ir", "-shared", "--gc-sections"], "linker of the system"),
        (&["cxx.ll", "-shared", "--target", "aarch64"], "use --object"),
    ];
    for (args, why) in cases {
        let args = [args, &["-o", "out"]].concat();
        let (done, said) = ir_build(&dir, &args);
        assert!(!done && said.contains(why), "{args:?}: {said}");
    }
}
