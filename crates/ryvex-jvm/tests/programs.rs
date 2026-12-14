//! Java programs, compiled with `javac`, imported, and run in the
//! interpreter, optimized, and as executables: each must write what
//! `java` writes and end with its status.

mod common;

use common::{BIG_ENDIAN, HEAP, differential, differential_with, program, source};
use ryvex_codegen::Arch;

/// The differential test of a program, which also runs as an executable
/// of the other machines, under qemu, where qemu is installed.
fn everywhere(name: &str) {
    let text = source(name);
    differential(
        name,
        name,
        &[(&format!("{name}.java"), &text)],
        HEAP,
        &[
            Arch::Aarch64,
            Arch::Riscv64,
            Arch::Loongarch64,
            Arch::Ppc64le,
            Arch::Mips64el,
            Arch::Mips64,
            Arch::S390x,
            Arch::Ppc64,
            Arch::Sparc64,
        ],
    );
}

/// The differential test of a program compiled for Java 8, whose class
/// files differ: strings are concatenated through `StringBuilder`, nested
/// classes reach private members through accessor methods, `getClass` is
/// the null check, and a `switch` over strings or enums is written
/// otherwise. It runs on this machine and the big-endian targets.
fn java_8(name: &str) {
    let text = source(name);
    let sources = [(&*format!("{name}.java"), &*text)];
    differential_with(&format!("{name}-8"), name, &sources, HEAP, BIG_ENDIAN, &["--release", "8", "-Xlint:-options"]);
}

macro_rules! programs {
    ($($test:ident => $run:ident($name:literal),)*) => {
        $(
            #[test]
            fn $test() {
                $run($name);
            }
        )*
    };
}

programs! {
    hello => everywhere("Hello"),
    arith => program("Arith"),
    operands => everywhere("Operands"),
    bytecodes => program("Bytecodes"),
    floats => everywhere("Floats"),
    math => everywhere("MathTest"),
    arrays => program("Arrays"),
    objects => program("Objects"),
    class_init => program("ClassInit"),
    init_failure => program("InitFailure"),
    enums => program("Enums"),
    records => everywhere("Records"),
    strings => everywhere("Strings"),
    boxing => program("Boxing"),
    lambdas => program("Lambdas"),
    exceptions => everywhere("Exceptions"),
    uncaught => everywhere("Uncaught"),
    uncaught_custom => program("UncaughtCustom"),
    uncaught_index => program("UncaughtIndex"),
    uncaught_suppressed => program("UncaughtSuppressed"),
    exit => program("Exit"),
    queens => everywhere("Queens"),
    collections => program("Collections"),
    matrix => program("Matrix"),
    word_frequency => program("WordFrequency"),
    interpreter => program("Interpreter"),
    classes => program("Classes"),
    boxing_of_java_8 => java_8("Boxing"),
    exceptions_of_java_8 => java_8("Exceptions"),
    interpreter_of_java_8 => java_8("Interpreter"),
    lambdas_of_java_8 => java_8("Lambdas"),
    objects_of_java_8 => java_8("Objects"),
}

/// Millions of floats and doubles as text, and the exact operations of
/// `Math` on a million doubles, each result folded into a hash that the
/// program prints: the executable of this machine against `java`. Too
/// long for the interpreter, and the strings need a heap of 1 GiB.
#[test]
#[ignore = "writes an executable of 1 GiB; run with --ignored"]
fn sweep() {
    use common::*;
    if !have_jdk("Sweep") || Arch::host() != Some(Arch::X86_64) {
        return;
    }
    let dir = TempDir::new("Sweep");
    let classes = parse(&javac(&dir, &[("Sweep.java", &source("Sweep"))]));
    let want = java(&dir, "Sweep", &[]);
    let mut m = ryvex_jvm::import(&classes, "Sweep", &ryvex_jvm::Options { heap_bytes: 1 << 30, ..Default::default() })
        .unwrap();
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    let ran = run_executable(&dir.path("sweep"), &executable(&m, Arch::X86_64), None);
    assert_eq!(ran, want);
    eprint!("{}", String::from_utf8_lossy(&want.stdout));
}
