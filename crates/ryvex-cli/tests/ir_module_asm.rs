//! The assembly a module of LLVM IR has out of its functions (`module asm`):
//! what `asm("...")` of C, `global_asm!` and the naked functions of Rust
//! become. Its functions call those of the module, local ones too, and are
//! called by them. The programs print the same as those of clang, and those
//! for other architectures run under QEMU.
//!
//! What is missing (clang, a C library of the target, an emulator) is said
//! and skipped.

mod cross;

use cross::{AARCH64, Cross, HOST, I686, Machine, RISCV64, TempDir, build, ir_build, tool, works};
use std::process::Command;

/// A function in assembly between two of C (`through` calls `local`, which
/// no other file sees), one that the program sees by another name, data that
/// both write, and a symbol of the module's own in its section.
const PROGRAM: &str = r#"
extern int printf(const char *, ...);
__attribute__((used)) static int local(int x) { return 3 * x + 1; }
static int base __attribute__((used)) = 40;
int through(int x);
int other_name(int x);
extern int table[4], hidden_here __attribute__((visibility("hidden")));
extern int absent(void) __attribute__((weak));
asm(".text\n.globl through\n.type through, %function\nthrough:\n" BODY "\n.size through, . - through\n"
    ".globl other_name\n.set other_name, through\n"
    ".data\n.globl table\n.balign 16\ntable:\n.rept 4\n.long 7\n.endr\n.type table, %object\n.size table, 16\n"
    ".globl hidden_here\n.hidden hidden_here\n.balign 4\nhidden_here: .long 11\n.text\n");
asm(".weak absent");
int main(void) {
  table[2] += through(5);
  int (*volatile p)(int) = other_name;
  printf("%d %d %d %d\n", table[0], table[2], p(-4), p == through);
  printf("%d %d %d\n", hidden_here, base, absent ? 1 : 0);
  return table[2] - 23;
}
"#;

/// `through`: a tail call of `local`.
fn body(m: &Machine) -> &'static str {
    match m.triple {
        "aarch64-linux-gnu" => "b local",
        "riscv64-linux-gnu" => "tail local",
        _ => "jmp local",
    }
}

fn runs_on(m: &'static Machine) {
    let dir = TempDir::new(&format!("ir-masm-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    std::fs::write(dir.0.join("p.c"), PROGRAM).unwrap();
    let asm = format!("-DBODY=\"{}\"", body(m));
    for level in ["-O0", "-O2"] {
        for (model, link) in [("-fno-pic", "-no-pie"), ("-fPIC", "-pie")] {
            let c = ["-x", "c", "-std=gnu17", asm.as_str(), level, model, "p.c"];
            cross.clang(&dir, &[&c[..], &["-S", "-emit-llvm", "-o", "p.ll"]].concat());
            let text = std::fs::read_to_string(dir.0.join("p.ll")).unwrap();
            assert!(text.contains("module asm"), "{text}");
            cross.clang(&dir, &[&c[..], &["-c", "-o", "theirs.o"]].concat());
            cross.clang(&dir, &["theirs.o", link, "-o", "theirs"]);
            let expected = cross.run(&dir, "./theirs");
            assert_eq!(expected, (Some(0), "7 23 -11 1\n11 40 0\n".to_string()), "{}", m.triple);
            for ours in ["-O0", "-O2"] {
                build(&dir, &["p.ll", ours, "--object", "-o", "p.o"]);
                cross.clang(&dir, &["p.o", link, "-o", "ours"]);
                assert_eq!(cross.run(&dir, "./ours"), expected, "{} {level} {model}, RYVEX {ours}", m.triple);
            }
        }
    }
}

#[test]
fn on_x86_64() {
    runs_on(&HOST);
}

#[test]
fn on_i686() {
    runs_on(&I686);
}

#[test]
fn on_aarch64() {
    runs_on(&AARCH64);
}

#[test]
fn on_riscv64() {
    runs_on(&RISCV64);
}

/// What rustc writes of `global_asm!` with symbols and a number, and of a
/// naked function, for LLVM 23, linked into a program by RYVEX.
#[test]
fn global_assembly_and_a_naked_function_of_rust() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !works("cc", &["--version"]) {
        eprintln!("skipped: no C compiler, or not a host of x86-64 Linux");
        return;
    }
    let dir = TempDir::new("ir-masm-rust");
    std::fs::write(dir.0.join("p.ll"), include_str!("ir_module_asm/rust.ll")).unwrap();
    for level in ["-O0", "-O1", "-O2"] {
        for model in ["-no-pie", "-pie"] {
            build(&dir, &["p.ll", level, model, "-o", "p"]);
            assert_eq!(tool(&dir, &mut Command::new(dir.0.join("p"))), "60\n", "{level} {model}");
        }
    }
}

/// Functions of C++ that are assembly alone: one of a class that both files
/// define, one of a template, and one an exception goes through, whose
/// frame its text describes.
const NAKED: &str = r#"
extern "C" int printf(const char *, ...);
struct Box {
  int n;
  __attribute__((naked, noinline)) static int inline_one(int x) { asm(INLINE_ONE); }
};
template <int N> __attribute__((naked, noinline)) int number() { asm(NUMBER : : "i"(N)); }
int hop(int x);
#ifdef OTHER
// (In the file of its calls, clang takes it for one that throws nothing.)
__attribute__((naked)) int hop(int x) { asm(HOP); }
int (*from_other())(int) { return Box::inline_one; }
int other() { return Box::inline_one(4) + number<30>(); }
#else
int (*from_other())(int);
int other();
extern "C" __attribute__((used)) int thrower(int x) {
  if (x > 2) throw x;
  return x;
}
int main() {
  printf("%d %d %d\n", other(), number<5>(), from_other() == Box::inline_one);
  int got = hop(2);
  try {
    got += hop(40);
  } catch (int x) {
    got += x + 100;
  }
  printf("%d\n", got);
}
#endif
"#;

#[test]
fn naked_functions_of_cxx() {
    let x86 = [
        r#"-DINLINE_ONE="leal 1(%rdi,%rdi), %eax\n\tret""#,
        r#"-DNUMBER="movl %0, %%eax\n\tret""#,
        r#"-DHOP="pushq %rbx\n\t.cfi_adjust_cfa_offset 8\n\tcall thrower\n\tpopq %rbx\n\t.cfi_adjust_cfa_offset -8\n\tret""#,
    ];
    let arm = [
        r#"-DINLINE_ONE="add w0, w0, w0\n\tadd w0, w0, #1\n\tret""#,
        r#"-DNUMBER="mov w0, %0\n\tret""#,
        r#"-DHOP="stp x29, x30, [sp, #-16]!\n\t.cfi_def_cfa_offset 16\n\t.cfi_offset 29, -16\n\t.cfi_offset 30, -8\n\tbl thrower\n\tldp x29, x30, [sp], #16\n\tret""#,
    ];
    for (m, texts) in [(&HOST, x86), (&AARCH64, arm)] {
        let dir = TempDir::new(&format!("ir-naked-{}", m.triple));
        let Some(cross) = Cross::find(m, &dir) else { continue };
        std::fs::write(dir.0.join("p.cpp"), NAKED).unwrap();
        for level in ["-O0", "-O2"] {
            for (name, define) in [("a", "-DMAIN"), ("b", "-DOTHER")] {
                let c = [&texts[..], &[level, "-fPIC", define, "p.cpp"]].concat();
                cross.clang(&dir, &[&c[..], &["-S", "-emit-llvm", "-o", &format!("{name}.ll")]].concat());
                cross.clang(&dir, &[&c[..], &["-c", "-o", &format!("{name}.clang.o")]].concat());
                build(&dir, &[&format!("{name}.ll"), level, "--object", "-o", &format!("{name}.o")]);
            }
            // The copy of either file may stay.
            for objects in [["a.o", "b.o"], ["a.clang.o", "b.o"], ["a.o", "b.clang.o"]] {
                cross.clang(&dir, &[&objects[..], &["-pie", "-o", "p"]].concat());
                let wanted = (Some(0), "39 5 1\n142\n".to_string());
                assert_eq!(cross.run(&dir, "./p"), wanted, "{} {level} {objects:?}", m.triple);
            }
        }
    }
}

/// A mistake is told with its line; the module that has code in assembly is
/// not run by the interpreter, which would not have it, nor written as RYVEX
/// IR; the targets without an assembler, and the objects that are not of
/// ELF, say so.
#[test]
fn what_is_refused() {
    let dir = TempDir::new("ir-masm-refused");
    let write = |triple: &str, asm: &str| {
        let text = format!("target triple = \"{triple}\"\n{asm}\ndefine i32 @main() {{\n  ret i32 0\n}}\n");
        std::fs::write(dir.0.join("p.ll"), text).unwrap();
    };
    let linux = "x86_64-unknown-linux-gnu";
    let object = ["p.ll", "--object", "-o", "p.o"];
    write(linux, "module asm \"nop\"\nmodule asm \"frobnicate %eax\"");
    let (ok, said) = ir_build(&dir, &object);
    assert!(!ok && said.contains("p.ll: module asm:2: error: ") && said.contains("frobnicate"), "{said}");
    write(linux, "module asm \"main: nop\"");
    let (ok, said) = ir_build(&dir, &object);
    assert!(!ok && said.contains("the symbol main is defined twice"), "{said}");
    write(linux, "module asm \"f: nop\"");
    for command in [&["ir", "run", "p.ll"][..], &["ir", "opt", "p.ll"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(command).current_dir(&dir.0).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains("module-level inline assembly"), "{command:?}: {said}");
    }
    for triple in ["loongarch64-unknown-linux-gnu", "x86_64-w64-windows-gnu", "arm64-apple-macosx11.0.0"] {
        write(triple, "module asm \"f: nop\"");
        let (ok, said) = ir_build(&dir, &object);
        assert!(!ok && said.contains("module-level inline assembly is not supported for"), "{triple}: {said}");
    }
}
