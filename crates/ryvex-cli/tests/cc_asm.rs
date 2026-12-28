//! Inline assembly: programs that check themselves (`tests/asm`), on
//! x86-64, i686, AArch64 and RISC-V.
//!
//! - `ryvex cc` compiles them at every level, position-independent or not;
//! - clang writes their LLVM IR, with its constraints, that `ryvex ir
//!   build` compiles; `asm!` of Rust comes the same way from rustc;
//! - what is out of reach is refused, with the instruction, the constraint
//!   or the text in the message, and never compiled to something else: the
//!   architectures without an assembler among them, which take an empty
//!   statement only.
//!
//! The tests are skipped, with a message, when the tools are missing.

mod cross;

use cross::{
    AARCH64, Cross, HOST, I686, LOONGARCH64, MIPS64EL, Machine, PPC64LE, RISCV64, S390X, TempDir, tool, works,
};
use std::path::Path;
use std::process::Command;

fn source(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/asm").join(name).display().to_string()
}

fn ryvex(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn checks(c: &Cross, dir: &TempDir, exe: &str, what: &str) {
    let (status, out) = c.run(dir, exe);
    assert_eq!((status, out.lines().last()), (Some(0), Some("0 bad")), "{what}: {out}");
}

/// The program `file` for a target, by the front-end of RYVEX, then from
/// the IR of clang.
fn program(m: &'static Machine, target: &str, file: &str) {
    let dir = TempDir::new(&format!("asm-{target}-{file}"));
    let Some(c) = Cross::find(m, &dir) else { return };
    let file = source(file);
    for level in ["-O0", "-O1", "-O2"] {
        for pic in [&[][..], &["-fPIC"]] {
            let mut args = vec!["cc", "--target", target, level, &file, "-o", "p"];
            args.extend(pic);
            let (done, said) = ryvex(&dir, &args);
            assert!(done, "{args:?}: {said}");
            checks(&c, &dir, "p", &format!("{target} {level} {pic:?}"));
        }
    }
    // clang++ is what `Cross` has; the casts of the outputs are of the
    // headers of GCC.
    for from in ["-O0", "-O2"] {
        let mut args = vec!["-x", "c", "-std=gnu11", "-fheinous-gnu-extensions", from, "-S", "-emit-llvm", &file];
        args.extend(["-o", "p.ll"]);
        if target == "i686" {
            args.push("-msse2");
        }
        c.clang(&dir, &args);
        for level in ["-O0", "-O2"] {
            cross::build(&dir, &["p.ll", level, "-o", "q"]);
            checks(&c, &dir, "q", &format!("{target}: clang {from}, RYVEX {level}"));
        }
    }
}

#[test]
fn c_on_x86_64() {
    program(&HOST, "x86_64", "x86_64.c");
}

#[test]
fn c_on_aarch64() {
    program(&AARCH64, "aarch64", "aarch64.c");
}

#[test]
fn c_on_i686() {
    program(&I686, "i686", "i686.c");
}

#[test]
fn c_on_riscv64() {
    program(&RISCV64, "riscv64", "riscv.c");
}

#[test]
fn naked_functions() {
    for (m, target) in [(&HOST, "x86_64"), (&I686, "i686"), (&AARCH64, "aarch64"), (&RISCV64, "riscv64")] {
        program(m, target, "naked.c");
    }
}

#[test]
fn functions_the_processor_calls() {
    for (m, target) in [(&HOST, "x86_64"), (&RISCV64, "riscv64")] {
        program(m, target, "interrupt.c");
    }
}

/// Without a C library nor a linker of the system: the program is linked by
/// RYVEX, as the same one for 64 bits is here.
#[test]
fn c_on_riscv_alone() {
    let dir = TempDir::new("asm-riscv32");
    for bits in ["32", "64"] {
        let (target, qemu) = (format!("riscv{bits}"), format!("qemu-riscv{bits}"));
        if !works(&qemu, &["--version"]) {
            eprintln!("skipped: no {qemu}");
            continue;
        }
        // With the instructions of 16 bits around the statements, and
        // without.
        let march = ["gc", "g"].map(|set| format!("-march=rv{bits}{set}"));
        for (level, march) in ["-O0", "-O1", "-O2"].iter().flat_map(|l| march.iter().map(move |m| (l, m))) {
            let file = source("riscv.c");
            let (done, said) = ryvex(&dir, &["cc", "--target", &target, march, "-DALONE", level, &file, "-o", "p"]);
            assert!(done, "{target}: {said}");
            let out = tool(&dir, Command::new(&qemu).arg("./p"));
            assert_eq!(out.trim(), "0 bad", "{target} {level} {march}");
        }
    }
}

/// The integers of 32 bits of RISC-V 64: a caller extends those of C, and
/// leaves anything above those of a structure with a float and the bits of a
/// `_BitInt`.
#[test]
fn words_of_the_callers_of_riscv64() {
    let dir = TempDir::new("asm-words");
    let Some(c) = Cross::find(&RISCV64, &dir) else { return };
    let file = source("riscv_words.c");
    let units = ["PIECE", "BITS", "RESULT", "CALLER"].map(|part| {
        std::fs::write(dir.0.join(part.to_lowercase() + ".c"), format!("#define {part}\n#include \"{file}\"\n"))
            .unwrap();
        part.to_lowercase() + ".c"
    });
    for level in ["-O0", "-O2"] {
        let units = units.each_ref().map(|u| u.as_str());
        let (done, said) = ryvex(&dir, &[&["cc", "--target", "riscv64", level], &units[..], &["-o", "words"]].concat());
        assert!(done, "{said}");
        assert_eq!(c.run(&dir, "words"), (Some(0), String::new()), "{level}");
    }
}

#[test]
fn rust() {
    let file = source("rust.rs");
    for (m, triple) in [
        (&HOST, "x86_64-unknown-linux-gnu"),
        (&AARCH64, "aarch64-unknown-linux-musl"),
        (&RISCV64, "riscv64gc-unknown-linux-musl"),
    ] {
        let dir = TempDir::new(&format!("asm-rust-{triple}"));
        let Some(c) = Cross::find(m, &dir) else { continue };
        for from in ["0", "2"] {
            let level = format!("-Copt-level={from}");
            let args = [
                "--edition",
                "2021",
                &level,
                "-Coverflow-checks=off",
                "-Cpanic=abort",
                "--emit=llvm-ir",
                "--target",
                triple,
                &file,
            ];
            let out = Command::new("rustc").args(args).args(["-o", "r.ll"]).current_dir(&dir.0).output();
            if !out.is_ok_and(|o| o.status.success()) {
                eprintln!("{triple}: skipped: no rustc for it");
                break;
            }
            for level in ["-O0", "-O2"] {
                cross::build(&dir, &["r.ll", level, "-o", "r"]);
                checks(&c, &dir, "r", &format!("{triple}: rustc {from}, RYVEX {level}"));
            }
        }
    }
}

/// An input that must be in the memory of an output, where GCC has none but
/// the same object: the object starts with its value, once the other inputs
/// are read, one of which is what the object held.
#[test]
fn an_input_in_the_memory_of_an_output() {
    let dir = TempDir::new("asm-memory");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    let text = r#"
#include <stdio.h>
__attribute__((noinline)) int add(int x, int y) { asm("addl %2, %0" : "=m"(x) : "0"(y), "r"(x)); return x; }
int main(void) { printf("%d bad\n", add(3, 4) != 7); return 0; }
"#;
    std::fs::write(dir.0.join("m.c"), text).unwrap();
    for level in ["-O0", "-O2"] {
        let (done, said) = ryvex(&dir, &["cc", "--target", "x86_64", level, "m.c", "-o", "m"]);
        assert!(done, "{said}");
        checks(&c, &dir, "m", level);
    }
}

/// On AArch64, x15 holds the offset of what is far in the frame, a thing of
/// functions with thousands of values: an operand in it is loaded after the
/// others and stored before them. So is one in t3 on RISC-V.
#[test]
fn a_register_of_the_assembler_in_a_large_frame() {
    let text = "add %0, %1, %2, lsl #1\\n\\tadd %0, %0, %3, lsl #2\\n\\tmov %1, %0";
    far_operands(&AARCH64, "aarch64", ["x15", "x9", "x17"], text);
    let text = "slli %0, %2, 1\\n\\tadd %0, %0, %1\\n\\tslli %1, %3, 2\\n\\tadd %0, %0, %1\\n\\tmv %1, %0";
    far_operands(&RISCV64, "riscv64", ["t3", "t1", "t6"], text);
}

/// The registers `p`, `q` and `r` of a statement in a large frame, whose
/// `text` gives `p + 2 * q + 4 * r`, and in `p` too.
fn far_operands(m: &'static Machine, target: &str, [p, q, r]: [&str; 3], asm: &str) {
    let dir = TempDir::new(&format!("asm-far-{target}"));
    let Some(c) = Cross::find(m, &dir) else { return };
    const VALUES: usize = 5000;
    let each = |f: &dyn Fn(usize) -> String| (0..VALUES).map(f).collect::<String>();
    let mut text = format!(
        "#include <stdio.h>
unsigned long g[{VALUES}];
__attribute__((noinline)) unsigned long f(void) {{
    unsigned long s = 0;
{}    asm volatile(\"\" : : : \"memory\");
",
        each(&|i| format!("    unsigned long a{i} = g[{i}] * {}ul;\n", i % 97 + 3))
    );
    // The last values are the farthest: `p` is given one of them, among
    // others that are as far.
    let mut wanted: Vec<u64> = (0..VALUES as u64).map(|i| (i * 7919 + 1) * (i % 97 + 3)).collect();
    let mut sum = 0u64;
    for k in VALUES - 10..VALUES {
        let (x, y) = (k - 100, k - 50);
        text += &format!(
            "    {{ register unsigned long p asm(\"{p}\") = a{k}, q asm(\"{q}\") = a{x}, r asm(\"{r}\") = a{y}, o;
      asm volatile(\"{asm}\"
          : \"=&r\"(o), \"+r\"(p), \"+r\"(q), \"+r\"(r));
      s = s * 31 + o; a{k} = p; a{y} = q + r; }}
"
        );
        let o = wanted[k].wrapping_add(wanted[x] << 1).wrapping_add(wanted[y] << 2);
        sum = sum.wrapping_mul(31).wrapping_add(o);
        (wanted[k], wanted[y]) = (o, wanted[x].wrapping_add(wanted[y]));
    }
    let sum = wanted.iter().zip(0..).fold(sum, |s, (&a, i)| s.wrapping_add(a.wrapping_mul(i % 13 + 1)));
    text += &format!(
        "{}    return s;
}}
int main(void) {{
    for (int i = 0; i < {VALUES}; i++) g[i] = i * 7919ul + 1;
    printf(\"%d bad\\n\", f() != {sum}ul);
    return 0;
}}
",
        each(&|i| format!("    s += a{i} * {};\n", i % 13 + 1))
    );
    std::fs::write(dir.0.join("f.c"), text).unwrap();
    for level in ["-O0", "-O1", "-O2"] {
        let (done, said) = ryvex(&dir, &["cc", "--target", target, level, "f.c", "-o", "f"]);
        assert!(done, "{said}");
        checks(&c, &dir, "f", level);
    }
}

/// An instruction by one lane of 16 bits takes it from `v0` to `v15` alone,
/// which `w` does not say: compilers give it one of these while there are.
#[test]
fn one_lane_of_16_bits_with_many_vectors() {
    let dir = TempDir::new("asm-lane");
    let Some(c) = Cross::find(&AARCH64, &dir) else { return };
    let all = |f: &dyn Fn(usize) -> String| (0..24).map(f).collect::<String>();
    let text = format!(
        "#include <stdio.h>
typedef short v8 __attribute__((vector_size(16)));
v8 p[24];
__attribute__((noinline)) v8 f(void) {{
    v8 r = p[0];
{}{}    return r;
}}
int main(void) {{
    short wanted = 3;
    for (int i = 0; i < 24; i++) for (int k = 0; k < 8; k++) p[i][k] = k ? 1000 : 2 * i + 3;
    for (int i = 0; i < 24; i++) wanted *= 2 * i + 3;
    for (int i = 0; i < 24; i++) wanted += 2 * i + 3;
    printf(\"%d bad\\n\", f()[0] != wanted);
    return 0;
}}
",
        all(&|i| format!("    v8 a{i} = p[{i}];\n"))
            + &all(&|i| format!("    asm(\"mul %0.8h, %1.8h, %2.h[0]\" : \"=w\"(r) : \"w\"(r), \"w\"(a{i}));\n")),
        all(&|i| format!("    r += a{i};\n"))
    );
    std::fs::write(dir.0.join("f.c"), text).unwrap();
    for level in ["-O0", "-O1", "-O2"] {
        let (done, said) = ryvex(&dir, &["cc", "--target", "aarch64", level, "f.c", "-o", "f"]);
        assert!(done, "{said}");
        checks(&c, &dir, "f", level);
    }
}

/// A statement behind a test of the processor runs only where the test is
/// passed, even in a loop where it gives the same at each turn.
#[test]
fn a_statement_behind_a_test() {
    let dir = TempDir::new("asm-test");
    let Some(c) = Cross::find(&HOST, &dir) else { return };
    let text = "#include <stdio.h>
typedef int v4 __attribute__((vector_size(16)));
__attribute__((noinline)) v4 f(v4 a, int has, int n) {
    v4 s = {0};
    for (int i = 0; i < n; i++) {
        v4 r = a;
        if (has) asm(\"ud2\" : \"=x\"(r) : \"x\"(a));
        s += r;
    }
    return s;
}
int main(void) {
    v4 s = f((v4){1, 2, 3, 4}, 0, 10);
    printf(\"%d bad\\n\", s[0] != 10 || s[3] != 40);
    return 0;
}
";
    std::fs::write(dir.0.join("f.c"), text).unwrap();
    for level in ["-O0", "-O1", "-O2"] {
        let (done, said) = ryvex(&dir, &["cc", level, "f.c", "-o", "f"]);
        assert!(done, "{said}");
        checks(&c, &dir, "f", level);
    }
}

/// An empty statement on the targets without an assembler, where the same
/// program prints what clang's does.
#[test]
fn barriers_on_the_other_targets() {
    let text = r#"
#include <stdio.h>
#define launder(x) ({ __typeof__(x) y; asm("" : "=r"(y) : "0"(x)); y; })
static int plus(int x) { asm("" : "+r"(x)); asm volatile("" ::: "memory"); return x + 1; }
static double kept(double x) { asm volatile("" : "+m"(x) : : "memory"); return x; }
static long all(long *p, short s) {
    asm("" : : "r"(p), "m"(*p), "i"(4), "rm"(s));
    asm volatile("" : "+g"(s), "=m"(*p) : "m"(*p));
    return *p + s;
}
int main(int argc, char **argv) {
    long v = 40;
    char *text = launder((char *)"text");
    printf("%d %g %ld %s %d\n", plus(argc), kept(2.5), all(&v, -3), text, launder(argc) == argc);
    return 0;
}
"#;
    for m in [&RISCV64, &LOONGARCH64, &PPC64LE, &MIPS64EL, &S390X] {
        let target = m.triple.split('-').next().unwrap().replace("powerpc64le", "ppc64le");
        let dir = TempDir::new(&format!("asm-empty-{target}"));
        let Some(c) = Cross::find(m, &dir) else { continue };
        std::fs::write(dir.0.join("e.c"), text).unwrap();
        for level in ["-O0", "-O2"] {
            let (done, said) = ryvex(&dir, &["cc", "--target", &target, level, "e.c", "-o", "e"]);
            assert!(done, "{target}: {said}");
            assert_eq!(c.run(&dir, "e"), (Some(0), "2 2.5 37 text 1\n".into()), "{target} {level}");
        }
    }
}

/// What the compiler says of a program with this in a function of an `int
/// x`, which it must refuse.
fn refusal(dir: &TempDir, target: &str, body: &str) -> String {
    std::fs::write(dir.0.join("bad.c"), format!("int g; int f(int x) {{ {body}; return x; }}\n")).unwrap();
    let (done, said) = ryvex(dir, &["cc", "--target", target, "-c", "bad.c", "-o", "bad.o"]);
    assert!(!done, "{target}: {body} is compiled");
    said
}

#[test]
fn what_is_out_of_reach_is_refused() {
    let dir = TempDir::new("asm-refused");
    for (body, why) in [
        // The instruction is in the message.
        (r#"asm("frobnicate %0" : "+r"(x))"#, "frobnicate"),
        (r#"asm("addl %0" : "+r"(x))"#, "addl"),
        (r#"asm("movl %0, %%rax" : : "r"(x) : "rax")"#, "movl"),
        (r#"asm(".frobnicate 1")"#, ".frobnicate"),
        (r#"asm("jmp 1f")"#, "the label 1 is not defined"),
        (r#"asm("addl %2, %0" : "+r"(x))"#, "operand 2"),
        (r#"asm("addl %[no], %0" : "+r"(x))"#, "no"),
        (r#"asm("nop" : "=t"(x))"#, "constraint"),
        (r#"asm("nop" : "=r"(x) : : "r99")"#, "r99"),
        (r#"asm("nop" : "=a"(x) : : "eax")"#, "clobbers"),
        (r#"asm("nop" : : "a"(x), "a"(1))"#, "two operands"),
        (r#"asm("nop" : "r"(x))"#, "'='"),
        (r#"asm("nop" : "=r"(x + 1))"#, "lvalue"),
        (r#"asm("movl %1, %0" : "=r"(x) : "I"(400))"#, "\"I\""),
        (r#"asm("movl %1, %0" : "=r"(x) : "i"(x))"#, "constant"),
        (r#"struct { int a[5]; } s; asm("nop" : "=r"(s))"#, "constraint"),
        (r#"asm("nop" : "=@ccwhat"(x))"#, "what"),
    ] {
        let said = refusal(&dir, "x86_64", body);
        assert!(said.contains(why), "{body}: {said}");
    }
    for (body, why) in [
        (r#"asm("frobnicate %w0" : "+r"(x))"#, "frobnicate"),
        (r#"asm("add %w0, %w0, #5000" : "+r"(x))"#, "add"),
        (r#"asm("mov x18, x18" : : : "x99")"#, "x99"),
    ] {
        let said = refusal(&dir, "aarch64", body);
        assert!(said.contains(why), "{body}: {said}");
    }
    for (body, why) in [
        (r#"asm("frobnicate %0" : "+r"(x))"#, "frobnicate"),
        (r#"asm("addi %0, %0, 5000" : "+r"(x))"#, "5000"),
        (r#"asm("addi %0, %0, %1" : "+r"(x) : "i"(2048))"#, "2048"),
        (r#"asm("addi %0, %0, %1" : "+r"(x) : "I"(2048))"#, "\"I\""),
        (r#"asm("vadd.vv v0, v0, v0")"#, "vector"),
        (r#"asm("nop" : "=vr"(x))"#, "constraint"),
        (r#"asm("sh1add %0, %0, %0" : "+r"(x))"#, "zba"),
        (r#"asm("li s0, 0" : : : "s0")"#, "s0"),
        (r#"asm("j 1f")"#, "the label 1 is not defined"),
        (r#"asm("nop" : : : "t9")"#, "t9"),
        (r#"asm("nop" : "=@cceq"(x))"#, "eq"),
        (r#"asm(".frobnicate 1")"#, ".frobnicate"),
        (r#"register int r asm("zero"); asm("li %0, 1" : "=r"(r)); x = r"#, "zero"),
    ] {
        for target in ["riscv64", "riscv32"] {
            let said = refusal(&dir, target, body);
            assert!(said.contains(why), "{target}: {body}: {said}");
        }
    }
    let said = refusal(&dir, "riscv32", r#"struct { int a[5]; } y; asm("li %0, 1" : "=r"(y))"#);
    assert!(said.contains("constraint"), "{said}");
    for target in ["loongarch64", "ppc64le", "mips64", "s390x", "sparc64", "armv7"] {
        let said = refusal(&dir, target, r#"asm("nop" : "+r"(x))"#);
        assert!(said.contains("inline assembly") && said.contains("nop"), "{target}: {said}");
        let said = refusal(&dir, target, r#"register long r asm("r5"); asm("" : "=r"(r)); x = r"#);
        assert!(said.contains("inline assembly"), "{target}: {said}");
    }
    for (text, why) in [
        ("asm(\".globl a\");", "top-level asm"),
        ("asm(\".ident \\\"a\\\"; .globl a\");", "top-level asm"),
        ("void f(void) {} asm(\".symver f, g@V1\");", "'f', which the unit defines"),
        ("void *memcpy(void *, const void *, long); asm(\".symver memcpy, memcpy@V1\");", "a function RYVEX knows"),
        ("register long r asm(\"r12\"); int main(void) { return 0; }", "'r12' for the whole program"),
        ("register int r asm(\"rsp\"); int main(void) { return 0; }", "the size of one"),
        ("register long r asm(\"rsp\"); int main(void) { r = 1; }", "lvalue"),
        ("register long r asm(\"rsp\"); long *f(void) { return &r; }", "rvalue"),
        ("__attribute__((naked)) int f(void) { asm(\"nop\"); return 1; }", "'f' is 'naked', and has something else"),
        ("__attribute__((naked)) int f(int a) { asm(\"mov %0, %%eax\" :: \"r\"(a)); }", "is not a constant"),
        ("__attribute__((naked)) void f(void) { asm(\"nop\"); }", "the attribute 'naked' is not supported"),
        ("__attribute__((interrupt)) void f(void *p) {}", "'f': a function that the processor calls would change"),
        ("__attribute__((interrupt)) int f(void *p) { return 0; }", "'f' is 'interrupt': it gives no result"),
        ("__attribute__((interrupt)) void f(int x) {}", "its parameters are a pointer, then"),
        (
            "__attribute__((interrupt)) void f(void *p); void g(void) { f(0); }",
            "'f' is 'interrupt': the processor calls",
        ),
        ("__attribute__((no_caller_saved_registers)) void f(void) {}", "'no_caller_saved_registers' is not supported"),
    ] {
        std::fs::write(dir.0.join("top.c"), text).unwrap();
        // Where there is no assembler that reads the text.
        let without = text.contains("asm(\".") || text.contains("void) { asm(\"nop\"); }");
        let target = if without { "loongarch64" } else { "x86_64" };
        let (done, said) = ryvex(&dir, &["cc", "--target", target, "-c", "top.c", "-o", "top.o"]);
        assert!(!done && said.contains(why), "{text}: {said}");
    }
}

/// The statements are where the program has them, once each, whatever the
/// optimizer does around them.
#[test]
fn statements_stay_in_their_order() {
    if !works("objdump", &["--version"]) || !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: no objdump for x86-64");
        return;
    }
    let dir = TempDir::new("asm-order");
    let text = r#"
static inline void out(int port, int v) { asm volatile("outb %b0, %w1" : : "a"(v), "d"(port)); }
extern int g;
void f(void) { asm volatile("cli"); g = 1; out(5, g); asm volatile("mfence" ::: "memory"); g = 2; out(5, 3); asm volatile("sti"); }
unsigned once(unsigned x) { unsigned unused; asm("bsf %1, %0" : "=r"(unused) : "r"(x)); return x; }
"#;
    std::fs::write(dir.0.join("o.c"), text).unwrap();
    let (done, said) = ryvex(&dir, &["cc", "--target", "x86_64", "-O2", "-c", "o.c", "-o", "o.o"]);
    assert!(done, "{said}");
    let code = tool(&dir, Command::new("objdump").args(["-d", "--no-show-raw-insn", "o.o"]));
    let names = ["cli", "out", "mfence", "sti", "bsf"];
    let found: Vec<&str> =
        code.lines().filter_map(|l| l.split('\t').nth(1)?.split(' ').next()).filter(|w| names.contains(w)).collect();
    assert_eq!(found, ["cli", "out", "mfence", "out", "sti"], "{code}");
}

/// A constant that is known only once its function is inlined is held to the
/// range of its constraint, as one the program writes: `imulq` would take
/// the low bits of a number that does not fit, or the assembler another
/// form.
#[test]
fn the_ranges_of_constants_after_inlining() {
    let dir = TempDir::new("asm-ranges");
    // The target, the constraint, an instruction, what it takes, what it
    // does not.
    let sum = "add %w0, %w0, %1";
    let and = "and %w0, %w0, %1";
    type Case<'a> = (&'a str, &'a str, &'a str, &'a [i64], &'a [i64]);
    let cases: [Case; 21] = [
        ("x86_64", "I", "shll %1, %0", &[0, 31], &[32, -1]),
        ("x86_64", "J", "shlq %1, %q0", &[0, 63], &[64, -1]),
        ("x86_64", "K", "addl %1, %0", &[-128, 127], &[128, -129]),
        ("x86_64", "L", "andl %1, %0", &[255, 65535], &[254, 65536]),
        ("x86_64", "M", "shll %1, %0", &[0, 3], &[4, -1]),
        ("x86_64", "N", "addl %1, %0", &[0, 255], &[256, -1]),
        ("x86_64", "O", "addl %1, %0", &[0, 127], &[128, -1]),
        ("x86_64", "e", "addq %1, %q0", &[-2147483648, 2147483647], &[2147483648, -2147483649]),
        ("x86_64", "Z", "movl %1, %0", &[0, 4294967295], &[4294967296, -1]),
        ("i686", "I", "shll %1, %0", &[0, 31], &[32, -1]),
        ("i686", "K", "addl %1, %0", &[-128, 127], &[128, -129]),
        ("i686", "N", "addl %1, %0", &[0, 255], &[256, -1]),
        ("riscv64", "I", "addi %0, %0, %1", &[0, 2047, -2048], &[2048, -2049]),
        ("riscv64", "J", "add %0, %0, %z1", &[0], &[1, -1]),
        ("riscv32", "K", "csrwi fflags, %1", &[0, 31], &[32, -1]),
        ("aarch64", "I", sum, &[0, 4095, 4096, 0xfff000], &[4097, -1]),
        ("aarch64", "J", "sub %w0, %w0, #%n1", &[-1, -4095, -4096, 0], &[1, -4097]),
        ("aarch64", "K", and, &[1, 0xff, 0x55555555], &[0, 5]),
        ("aarch64", "L", "and %x0, %x0, %1", &[1, 0xff, 0x5555555555555555], &[0, 5]),
        ("aarch64", "M", "mov %w0, %1", &[0, 0xffff, 0xffff0000], &[0x12345678]),
        ("aarch64", "N", "mov %x0, %1", &[0, 0xffff00000000, -1], &[0x12345678]),
    ];
    for (target, constraint, text, good, bad) in cases {
        let compile = |level: &str, k: i64| {
            let source = format!(
                "static inline __attribute__((always_inline)) int f(int x, long long k) {{\n  \
                 asm(\"{text}\" : \"+r\"(x) : \"{constraint}\"(k));\n  return x;\n}}\n\
                 int g(int x) {{ return f(x, {k}ll); }}\n"
            );
            std::fs::write(dir.0.join("k.c"), source).unwrap();
            ryvex(&dir, &["cc", "--target", target, level, "-c", "k.c", "-o", "k.o"])
        };
        for level in ["-O1", "-O2"] {
            for &k in good {
                let (done, said) = compile(level, k);
                assert!(done, "{target} {level} {constraint} {k}: {said}");
            }
            for &k in bad {
                let (done, said) = compile(level, k);
                assert!(!done, "{target} {level} {constraint} {k}: accepted");
                assert!(
                    said.contains(&k.to_string()) || said.contains("constant"),
                    "{target} {constraint} {k}: {said}"
                );
            }
        }
    }
}

/// What programs and headers have at file scope that says something of
/// symbols (`.symver`, as <stdlib.h> of FreeBSD), of the object (`.ident`,
/// as `__FBSDID`) or of a register.
#[test]
fn assembly_at_file_scope() {
    let stack = |register: &str| {
        format!(
            "int puts(const char *);\n__asm__(\".ident\\t\\\"$A: b.c; d $\\\"\");\n__asm__(\"\");\n\
             void unused(void);\n__asm__(\".symver unused, other@V_1.0\");\n\
             register const char *stack __asm__(\"{register}\");\n\
             __attribute__((noinline)) static long below(int n) {{\n    volatile char room[256];\n    \
             room[n] = 1;\n    return (const char *)room - stack;\n}}\n\
             int main(void) {{\n    long far = below(3);\n    puts(far >= 0 && far < 4096 ? \"0 bad\" : \"1 bad\");\n    \
             return 0;\n}}\n"
        )
    };
    for (machine, target, register) in
        [(&HOST, "x86_64", "rsp"), (&I686, "i686", "%esp"), (&AARCH64, "aarch64", "sp"), (&RISCV64, "riscv64", "sp")]
    {
        let dir = TempDir::new(&format!("asm-top-{target}"));
        let Some(c) = Cross::find(machine, &dir) else { continue };
        std::fs::write(dir.0.join("top.c"), stack(register)).unwrap();
        for level in ["-O0", "-O2"] {
            let (done, said) = ryvex(&dir, &["cc", "--target", target, level, "top.c", "-o", "p"]);
            assert!(done, "{target}: {said}");
            checks(&c, &dir, "p", &format!("{target} {level}"));
        }
    }
    // The `realpath` of glibc 2.0 refuses a null second argument, which
    // that of glibc 2.3 takes.
    let dir = TempDir::new("asm-symver");
    let glibc = Cross::find(&HOST, &dir).is_some() && cfg!(all(target_arch = "x86_64", target_env = "gnu"));
    if !glibc {
        eprintln!("skipping: the old version of a function of glibc for x86-64");
        return;
    }
    let text = "int puts(const char *);\nchar *realpath(const char *, char *);\n\
                char *old(const char *, char *);\n__asm__(\".symver old, realpath@GLIBC_2.2.5\");\n\
                char *(*const table[])(const char *, char *) = {realpath, old};\n\
                int main(void) {\n    int good = realpath(\"/\", 0) && !old(\"/\", 0) && table[0](\"/\", 0) && \
                !table[1](\"/\", 0);\n    puts(good ? \"0 bad\" : \"1 bad\");\n    return 0;\n}\n";
    std::fs::write(dir.0.join("old.c"), text).unwrap();
    for level in ["-O0", "-O2"] {
        let (done, said) = ryvex(&dir, &["cc", level, "old.c", "-o", "p"]);
        assert!(done, "{said}");
        let out = Command::new(dir.0.join("p")).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0 bad", "{level}");
    }
}
