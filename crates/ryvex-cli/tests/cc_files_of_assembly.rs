//! Files of assembly given to `ryvex cc`: `FILE.S`, which the preprocessor
//! reads first, and `FILE.s`.
//!
//! - the programs of `tests/asm/files` link the object of RYVEX with C and
//!   C++ and check themselves: calls and variables of other modules,
//!   variables of threads, tables, an exception and a trace that go through
//!   a function of the file;
//! - `unit.c` has assembly out of its functions;
//! - the options of the command line, and what is refused.
//!
//! The tests are skipped, with a message, when the tools are missing.

mod cross;

use cross::{AARCH64, Cross, HOST, I686, Machine, RISCV64, TempDir};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn source(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/asm/files").join(name).display().to_string()
}

/// Whether it is done, what is on the standard output, and the errors.
fn ryvex(dir: &TempDir, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
    (out.status.success(), text(out.stdout), text(out.stderr))
}

fn done(dir: &TempDir, args: &[&str]) -> String {
    let (done, out, said) = ryvex(dir, args);
    assert!(done, "{args:?}: {said}");
    assert_eq!(said, "", "{args:?}");
    out
}

fn refused(dir: &TempDir, args: &[&str], wanted: &str) {
    let (done, _, said) = ryvex(dir, args);
    assert!(!done && said.contains(wanted), "{args:?}: {said}\nwanted: {wanted}");
}

fn checks(c: &Cross, dir: &TempDir, exe: &str, what: &str) {
    let (status, out) = c.run(dir, exe);
    assert_eq!((status, out.lines().last()), (Some(0), Some("0 bad")), "{what}: {out}");
}

fn programs(m: &'static Machine, target: &str) {
    let dir = TempDir::new(&format!("asm-files-{target}"));
    let Some(c) = Cross::find(m, &dir) else { return };
    let (file, main) = (source(&format!("{target}.S")), source("main.c"));
    for pic in [&[][..], &["-fPIC"]] {
        let mut args = vec!["--target", target, &file, &main, "-o", "p"];
        args.extend(pic);
        done(&dir, &args);
        checks(&c, &dir, "p", &format!("{target} {pic:?}"));
    }
    done(&dir, &["--target", target, "-c", &file, "-o", "f.o"]);
    c.clang(&dir, &["-O1", "f.o", &source("unwind.cpp"), "-o", "u"]);
    checks(&c, &dir, "u", &format!("{target}: unwinding"));
    // The text the preprocessor gives is a file of assembly too.
    let text = done(&dir, &["--target", target, "-E", &file]);
    std::fs::write(dir.0.join("text.s"), text).unwrap();
    done(&dir, &["--target", target, "-c", "text.s"]);
    let read = |name: &str| std::fs::read(dir.0.join(name)).unwrap();
    assert!(read("f.o") == read("text.o"), "{target}: not the same object without the preprocessor");
}

#[test]
fn programs_on_x86_64() {
    programs(&HOST, "x86_64");
}

#[test]
fn programs_on_aarch64() {
    programs(&AARCH64, "aarch64");
}

#[test]
fn programs_on_i686() {
    programs(&I686, "i686");
}

#[test]
fn programs_on_riscv64() {
    programs(&RISCV64, "riscv64");
}

/// What the preprocessor does differently for the assembler, and which file
/// it reads.
#[test]
fn the_preprocessor_of_assembly() {
    let dir = TempDir::new("asm-files-pp");
    let write = |name: &str, text: &str| std::fs::write(dir.0.join(name), text).unwrap();
    write(
        "a.S",
        "#define NAME(x) x ## _end\n#define CAT(a, b) a##b\n#define REG(n) %r##n\n#define N 5\n#define S .4s\n\
         # a comment, it's one: NAME(1)\n#\n  # iffy: not one of C\n\
         NAME(f): mov $N, REG(ax); mov $1000, %rcx // N\n CAT(.L,x) CAT(%,rax) CAT(1,(a)) v1.S N\n\
         1: .ascii \"/* N */\" /* N */ .long 'N, N\n.byte '\"'\n#ifdef __ASSEMBLER__\nyes L\"N\" u8\"N\"\n#endif\n\
         #ifdef __STDC_VERSION__\nno\n#endif\n#if 0\nit's\n#endif\n",
    );
    let text = done(&dir, &["--target", "x86_64", "-E", "-P", "a.S"]);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "f_end: mov $5, %rax; mov $1000, %rcx",
            ".Lx %rax 1(a) v1..4s 5",
            "1: .ascii \"/* N */\" .long 'N, N",
            ".byte '\"'",
            "yes L\"N\" u8\"N\"",
        ]
    );
    // The place of a mistake is the one of the file, macros or not.
    write("bad.S", "#define THREE nop; \\\n  nop\n\n\nTHREE\n#include \"bad.inc\"\n");
    write("bad.inc", "nop\n\nTHREE; wrong %eax\n");
    refused(&dir, &["--target", "x86_64", "-c", "bad.S"], "bad.inc:3: error: \"wrong %eax\": the instruction wrong");
    // `.s` is not read by the preprocessor, but `-x` says what a file is.
    write("b.s", "# define N 1\n#ifdef N\n.byte 1 # here\n");
    done(&dir, &["--target", "x86_64", "-c", "b.s"]);
    refused(&dir, &["--target", "x86_64", "-c", "-x", "assembler-with-cpp", "b.s"], "#ifdef");
    write("c.txt", "#define N 1\n.byte N\n");
    done(&dir, &["--target", "x86_64", "-c", "-x", "assembler-with-cpp", "c.txt", "-o", "c.o", "-MD", "-MF", "c.d"]);
    assert_eq!(std::fs::read_to_string(dir.0.join("c.d")).unwrap(), "c.o: c.txt\n");
    write("d.S", "#include \"names.h\"\n.byte FIRST\n");
    let include = format!("-I{}", source(""));
    done(&dir, &["--target", "x86_64", "-c", "d.S", &include, "-MMD"]);
    let rule = std::fs::read_to_string(dir.0.join("d.d")).unwrap();
    assert!(rule.starts_with("d.o: d.S") && rule.contains("names.h"), "{rule}");
}

#[test]
fn the_command_line() {
    let dir = TempDir::new("asm-files-line");
    let write = |name: &str, text: &str| std::fs::write(dir.0.join(name), text).unwrap();
    let read = |name: &str| std::fs::read(dir.0.join(name)).unwrap();
    write("a.s", "nop\n");
    done(&dir, &["--target", "x86_64", "-c", "a.s"]);
    let object = read("a.o");
    // From the standard input.
    let mut child = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(["cc", "--target", "x86_64", "-c", "-x", "assembler", "-", "-o", "in.o"])
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"nop\n").unwrap();
    assert!(child.wait().unwrap().success());
    assert!(read("in.o") == object);
    // Options of GNU as.
    for options in [
        "-Wa,--64",
        "-Wa,--fatal-warnings,-march=generic64+avx",
        "-Wa,-I,.,-I.,--defsym,x=1,--defsym,y=0x10",
        "-Wa,-g,--gdwarf-5",
    ] {
        done(&dir, &["--target", "x86_64", "-c", "a.s", options]);
    }
    done(&dir, &["--target", "x86_64", "-c", "a.s", "-Wa,--noexecstack"]);
    assert!(String::from_utf8_lossy(&read("a.o")).contains(".note.GNU-stack"));
    write("sym.s", ".if SIZE != 16\n.error \"no\"\n.endif\n");
    done(&dir, &["--target", "x86_64", "-c", "sym.s", "-Xassembler", "--defsym", "-Xassembler", "SIZE=0x10"]);
    for (args, wanted) in [
        (&["-Wa,-mbranches-within-32B-boundaries"][..], "-Wa,-mbranches-within-32B-boundaries: the assembler"),
        (&["-Wa,--32"], "-Wa,--32"),
        (&["-Wa,-I"], "-Wa,-I needs a value"),
        (&["-Wa,--defsym,x"], "NAME=NUMBER"),
        (&["--target", "loongarch64"], "RYVEX has no assembler for loongarch64-linux"),
        (&["--target", "x86_64-windows"], "RYVEX has no assembler for x86_64-windows"),
        (&["-S"], "-S of a file that is assembly"),
    ] {
        let args = [&["--target", "x86_64", "-c", "a.s"][..], args].concat();
        refused(&dir, &args, wanted);
    }
    refused(&dir, &["-E", "a.s"], "the preprocessor does not read this file");
    refused(&dir, &["-c", "none.s"], "cannot read none.s");
    refused(&dir, &["-c", "a.asm"], "RYVEX assembles the syntax of GNU as alone");
}

/// `asm("...")` out of the functions of a C unit.
fn units(m: &'static Machine, target: &str) {
    let dir = TempDir::new(&format!("asm-units-{target}"));
    let Some(c) = Cross::find(m, &dir) else { return };
    let unit = source("unit.c");
    for options in [&["-O0"][..], &["-O2"], &["-O2", "-g"], &["-O1", "-ffunction-sections"]] {
        // Alone it is a program of one unit, linked with the C library.
        done(&dir, &[&["--target", target, &unit, "-o", "p"], options].concat());
        checks(&c, &dir, "p", &format!("{target} {options:?}"));
        done(&dir, &[&["--target", target, "-c", &unit, "-o", "u.o"], options].concat());
        c.clang(&dir, &["-no-pie", "u.o", "-o", "u"]);
        checks(&c, &dir, "u", &format!("{target} {options:?}, linked by clang"));
    }
    // The listing has the whole object.
    done(&dir, &["--target", target, "-O1", "-S", &unit, "-o", "u.s"]);
    done(&dir, &["--target", target, "u.s", "-o", "p"]);
    checks(&c, &dir, "p", &format!("{target}: the listing"));
}

#[test]
fn units_on_x86_64() {
    units(&HOST, "x86_64");
}

#[test]
fn units_on_aarch64() {
    units(&AARCH64, "aarch64");
}

#[test]
fn units_on_i686() {
    units(&I686, "i686");
}

#[test]
fn units_on_riscv64() {
    units(&RISCV64, "riscv64");
}

/// What `-S` writes is read back, with the names it puts in quotes: those of
/// the places of functions that another module may replace.
#[test]
fn listings_are_read_back() {
    let dir = TempDir::new("asm-files-listings");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    let text = "#include <stdio.h>\n\
        static int seen;\n\
        static void add(int *p) { seen += *p; }\n\
        __attribute__((weak)) int f(int (*g)(int), int x) { int v __attribute__((cleanup(add))) = x; return g(x) + v; }\n\
        static int twice(int x) { return 2 * x; }\n\
        int main(void) { int r = f(twice, 5); printf(\"%d\\n0 bad\\n\", r); return r != 15 || seen != 5; }\n";
    std::fs::write(dir.0.join("l.c"), text).unwrap();
    for options in [&["-O0"][..], &["-O2", "-fPIC", "-fexceptions"], &["-O2", "-g"]] {
        let of = |rest: &[&'static str]| [options, rest].concat();
        done(&dir, &of(&["-S", "l.c", "-o", "l.s"]));
        done(&dir, &["l.s", "-o", "l"]);
        checks(&c, &dir, "l", &format!("{options:?}"));
    }
    done(&dir, &["-O2", "-fPIC", "-fexceptions", "-S", "l.c", "-o", "l.s"]);
    let listing = std::fs::read_to_string(dir.0.join("l.s")).unwrap();
    assert!(listing.contains("\".Lf$local\":"), "{listing}");
}

/// The versions that `.symver` gives to what a library defines.
#[test]
fn versions_of_a_library() {
    let dir = TempDir::new("asm-units-versions");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    let write = |name: &str, text: &str| std::fs::write(dir.0.join(name), text).unwrap();
    write(
        "lib.c",
        "int old_f(void) { return 1; }\nint new_f(void) { return 2; }\n\
         asm(\".symver old_f, f@V_1\");\nasm(\".symver new_f, f@@V_2\");\n",
    );
    write("map", "V_1 { global: f; local: *; };\nV_2 { global: f; } V_1;\n");
    done(&dir, &["-shared", "-fPIC", "lib.c", "-o", "libf.so", "-Wl,--version-script=map"]);
    write(
        "main.c",
        "int puts(const char *);\nint f(void);\nint first(void);\nasm(\".symver first, f@V_1\");\n\
         int main(void) {\n    puts(f() == 2 && first() == 1 ? \"0 bad\" : \"1 bad\");\n    return 0;\n}\n",
    );
    done(&dir, &["main.c", "libf.so", "-Wl,-rpath,.", "-o", "p"]);
    checks(&c, &dir, "p", "versions");
}

/// What is refused in a unit, and where it is.
#[test]
fn mistakes_of_a_unit() {
    let dir = TempDir::new("asm-units-mistakes");
    for (text, wanted) in [
        ("int x;\nasm(\"nop\\n\"\n    \"frob %eax\");\n", "u.c:3: error: \"frob %eax\": the instruction frob"),
        ("asm(\".wrong\");\n", "u.c:1: error: \".wrong\""),
        ("int f(void) { return 1; }\nasm(\"f: ret\");\n", "u.c: the symbol f is defined twice"),
        ("asm(L\"nop\");\n", "a wide string"),
        ("asm(\"nop\" : : \"i\"(1));\n", "expected"),
    ] {
        std::fs::write(dir.0.join("u.c"), text).unwrap();
        refused(&dir, &["--target", "x86_64", "-c", "u.c"], wanted);
    }
    std::fs::write(dir.0.join("u.c"), "asm(\"nop\");\n").unwrap();
    refused(&dir, &["--target", "x86_64", "-S", "-emit-ir", "u.c"], "which is not in the IR");
    for target in ["loongarch64", "x86_64-windows", "aarch64-macos"] {
        refused(&dir, &["--target", target, "-c", "u.c"], "top-level asm is not supported there: 'nop'");
    }
}
