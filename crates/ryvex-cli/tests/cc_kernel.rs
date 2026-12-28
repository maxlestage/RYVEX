//! What the sources of Linux ask of a C compiler (`tests/kernel`), in
//! programs that check themselves and that a system runs as any other: the
//! sections written from inline assembly, the C of GNU and of Microsoft it
//! is written in, functions whose arguments are in registers on i686, the
//! code of 16 bits that starts the machine; then what the options of a
//! kernel change in the code, read back by `objdump`.
//!
//! The tests are skipped, with a message, when the tools are missing.

mod cross;

use cross::{AARCH64, Cross, HOST, I686, Machine, RISCV64, TempDir, tool, works};
use std::path::Path;
use std::process::Command;

const LEVELS: [&str; 4] = ["-O0", "-O1", "-O2", "-Os"];

fn source(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/kernel").join(name).display().to_string()
}

fn cc(dir: &TempDir, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// The last line of a program that ends well.
fn says(c: &Cross, dir: &TempDir, wanted: &str, what: &str) {
    let (status, out) = c.run(dir, "p");
    assert_eq!((status, out.lines().last()), (Some(0), Some(wanted)), "{what}: {out}");
}

/// The program of `file`, and of the other half of it with -DOTHER.
fn program(m: &'static Machine, target: &str, file: &str, options: &[&str], other: bool) {
    let dir = TempDir::new(&format!("kernel-{target}-{file}"));
    let Some(c) = Cross::find(m, &dir) else { return };
    let file = source(file);
    for level in LEVELS {
        for pic in [&[][..], &["-fPIC"]] {
            // Without the passes that see which calls are never made.
            let whole: &[&str] = if matches!(level, "-O0" | "-O1") { &["-DNOWHERE"] } else { &[] };
            let given = [&["--target", target, level, &file], options, whole, pic].concat();
            cc(&dir, &[&given[..], &["-c", "-o", "p.o"]].concat());
            let mut objects = vec!["--target", target, "p.o", "-o", "p"];
            if other {
                cc(&dir, &[&given[..], &["-DOTHER", "-c", "-o", "other.o"]].concat());
                objects.push("other.o");
            }
            cc(&dir, &objects);
            says(&c, &dir, "0 bad", &format!("{target} {level} {pic:?}"));
        }
    }
}

const FOUR: [(&Machine, &str); 4] = [(&HOST, "x86_64"), (&I686, "i686"), (&AARCH64, "aarch64"), (&RISCV64, "riscv64")];

#[test]
fn sections_written_by_the_statements() {
    for (m, target) in FOUR {
        program(m, target, "sections.c", &[], false);
    }
}

#[test]
fn the_language_of_a_kernel() {
    for (m, target) in FOUR {
        program(m, target, "language.c", &["-fms-anonymous-structs"], false);
        program(m, target, "enumerations.c", &[], false);
    }
}

#[test]
fn names_hidden_kept_and_dropped() {
    for (m, target) in FOUR {
        program(m, target, "symbols.c", &[], true);
    }
}

/// The paths after a function that does not return, where it is said to have
/// a result.
#[test]
fn functions_without_a_return() {
    let dir = TempDir::new("kernel-noreturn");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    let file = source("noreturn.c");
    for level in LEVELS {
        cc(&dir, &[level, &file, "-c", "-o", "p.o"]);
        cc(&dir, &[level, "-DOTHER", &file, "-c", "-o", "other.o"]);
        cc(&dir, &["p.o", "other.o", "-o", "p"]);
        says(&c, &dir, "3 7 1 9 0", level);
        for (given, wanted) in [("1", 41), ("2", 42), ("9", 43)] {
            let status = Command::new(dir.0.join("p")).arg(given).output().unwrap().status;
            assert_eq!(status.code(), Some(wanted), "{level} {given}");
        }
    }
}

/// `regparm(3)`, by the attribute of each function or by the option, each
/// half of the program by RYVEX or by clang.
#[test]
fn arguments_in_the_registers_of_i686() {
    let dir = TempDir::new("kernel-registers");
    let Some(c) = Cross::find(&I686, &dir) else { return };
    let files = [source("registers.c"), source("registers_calls.c")];
    for how in [&[][..], &["-DOPTION", "-mregparm=3"]] {
        for level in ["-O0", "-O2", "-Os"] {
            for (k, file) in files.iter().enumerate() {
                cc(&dir, &[&["--target", "i686", level, "-c", file, "-o", &format!("r{k}.o")], how].concat());
                c.clang(
                    &dir,
                    &[&["-x", "c", "-std=gnu11", "-fno-pic", level, "-c", file, "-o", &format!("c{k}.o")], how]
                        .concat(),
                );
            }
            for (one, two) in [("r0.o", "r1.o"), ("c0.o", "r1.o"), ("r0.o", "c1.o")] {
                cc(&dir, &["--target", "i686", "-static", one, two, "-o", "p"]);
                says(&c, &dir, "0 bad", &format!("{how:?} {level} {one} {two}"));
            }
        }
    }
}

/// The C of `-m16`, run in a segment of 16 bits, beside the same of 32 bits.
#[test]
fn code_of_16_bits() {
    let dir = TempDir::new("kernel-half");
    let Some(c) = Cross::find(&I686, &dir) else { return };
    let (half, calls) = (source("half.c"), source("half_calls.c"));
    for level in LEVELS {
        for registers in [&[][..], &["-mregparm=3"]] {
            cc(&dir, &[&["-m16", "-DNEAR", level, "-c", &half, "-o", "half.o"], registers].concat());
            let whole = ["--target", "i686", "-Dhalf=half_of_32", level, "-c", &half, "-o", "whole.o"];
            cc(&dir, &whole);
            cc(&dir, &["--target", "i686", "-static", &calls, "half.o", "whole.o", "-o", "p"]);
            let (status, out) = c.run(&dir, "p");
            if out.starts_with("no segments") {
                eprintln!("skipped: {out}");
                return;
            }
            assert_eq!((status, &out[..]), (Some(0), "the same\n"), "{level} {registers:?}");
        }
    }
}

/// The code of `options.c`, with its relocations.
fn code(dir: &TempDir, options: &[&str]) -> String {
    let file = source("options.c");
    cc(dir, &[&["-O2", "-c", &file, "-o", "o.o"], options].concat());
    tool(dir, Command::new("objdump").args(["-dr", "--no-show-raw-insn", "o.o"]))
}

fn sections(dir: &TempDir) -> String {
    tool(dir, Command::new("objdump").args(["-h", "o.o"]))
}

/// The lines of one function.
fn of<'a>(code: &'a str, name: &str) -> &'a str {
    let start = code.find(&format!("<{name}>:")).unwrap_or_else(|| panic!("no {name} in {code}"));
    code[start..].split("\n\n").next().unwrap()
}

#[test]
fn options_of_the_code_of_a_kernel() {
    if !works("objdump", &["--version"]) {
        eprintln!("skipped: no objdump");
        return;
    }
    let dir = TempDir::new("kernel-options");
    // Nothing of a table that a linker of shared libraries fills, and the
    // operand of a statement is the memory of the variable itself.
    let plain = code(&dir, &[]);
    assert!(plain.contains("GOTPCRELX"), "{plain}");
    let kernel = code(&dir, &["-mcmodel=kernel"]);
    assert!(!kernel.contains("GOT"), "{kernel}");
    for code in [&plain, &kernel] {
        let idle = of(code, "idle");
        assert!(idle.contains("call   *0x0(%rip)") && idle.contains("R_X86_64_PC32\tops+0x4"), "{idle}");
    }
    assert!(of(&plain, "endbr").contains("$0x5e1f00c,"), "{plain}");
    // The value that a stack is checked with.
    let strong = "-fstack-protector-strong";
    let by_name = ["-mstack-protector-guard-reg=gs", "-mstack-protector-guard-symbol=__ref_guard"];
    let guarded = code(&dir, &[&[strong, "-mstack-protector-guard=tls"], &by_name[..]].concat());
    let guard = of(&guarded, "guard");
    assert!(guard.matches("%gs:").count() == 2 && guard.matches("__ref_guard").count() == 2, "{guard}");
    let guarded = code(&dir, &[strong, "-mstack-protector-guard=global"]);
    let guard = of(&guarded, "guard");
    assert!(!guard.contains("%fs:") && guard.matches("__stack_chk_guard").count() == 2, "{guard}");
    // The jumps by registers and the returns through functions of the kernel.
    let thunks = ["-mindirect-branch=thunk-extern", "-mfunction-return=thunk-extern", "-mindirect-branch-cs-prefix"];
    let thunked = code(&dir, &thunks);
    assert!(thunked.contains("__x86_indirect_thunk_r") && thunked.contains("__x86_return_thunk"), "{thunked}");
    assert!(!thunked.lines().any(|l| l.ends_with("\tret")), "{thunked}");
    let hard = code(&dir, &["-mharden-sls=all"]);
    let lines: Vec<&str> = hard.lines().collect();
    assert!(lines.windows(2).all(|w| !w[0].ends_with("\tret") || w[1].ends_with("int3")), "{hard}");
    // A function stays one.
    assert!(!of(&plain, "calls_small").contains("\tcall"), "{plain}");
    assert!(of(&code(&dir, &["-fno-inline"]), "calls_small").matches("small").count() >= 3);
}

#[test]
fn tables_and_zeros_of_an_object() {
    if !works("objdump", &["--version"]) {
        eprintln!("skipped: no objdump");
        return;
    }
    let dir = TempDir::new("kernel-tables");
    code(&dir, &[]);
    let plain = sections(&dir);
    assert!(plain.contains(".eh_frame") && !plain.contains(".debug_frame"), "{plain}");
    // The variables of zeros take no bytes of the file.
    let zeros = plain.lines().find(|l| l.contains(" .bss ")).unwrap();
    assert_eq!(zeros.split_whitespace().nth(2), Some("000001a0"), "{plain}");
    assert!(std::fs::metadata(dir.0.join("o.o")).unwrap().len() < 8000);
    code(&dir, &["-fno-asynchronous-unwind-tables"]);
    let none = sections(&dir);
    assert!(!none.contains("_frame"), "{none}");
    code(&dir, &["-fno-asynchronous-unwind-tables", "-g"]);
    let debug = sections(&dir);
    assert!(!debug.contains(".eh_frame") && debug.contains(".debug_frame"), "{debug}");
}
