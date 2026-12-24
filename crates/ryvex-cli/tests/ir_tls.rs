//! Thread-local variables of LLVM IR on Linux: `tls_sides.c`, a library and
//! its program that each define variables the other uses, from five threads.
//! One side is made by RYVEX from the IR of clang and the other by clang,
//! both ways, in every position clang makes code for: a shared library linked
//! to the program or opened while its threads run (the dynamic models), a
//! program of position or of a fixed address (local-exec and initial-exec),
//! and the objects of a library linked into a static program, where the
//! linker turns the dynamic models into the others.
//!
//! What makes and runs the programs is in `cross`.

mod cross;

use cross::*;
use std::process::Command;

fn sides(m: &'static Machine) {
    let dir = TempDir::new(&format!("ir-tls-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    std::fs::write(dir.0.join("sides.c"), include_str!("tls_sides.c")).unwrap();
    // The C of clang, not its C++.
    let clang = |args: &[&str]| {
        let mut all = vec!["-x", "c", "-std=gnu11"];
        if !args.contains(&"sides.c") {
            all.clear();
        }
        all.extend(args);
        cross.clang(&dir, &all);
    };
    let link = |args: &[&str]| cross.clang(&dir, &[args, &["-lpthread", "-ldl", "-lm"]].concat());
    // Each part: its name, the options of clang.
    let parts: [(&str, &[&str]); 5] = [
        ("library", &["-fPIC", "-DLIBRARY"]),
        ("inside", &["-fPIE", "-DLIBRARY"]),
        ("pie", &["-fPIE"]),
        ("fixed", &["-fno-pic"]),
        ("host", &["-fPIE", "-DHOST=\"libside.so\""]),
    ];
    for (name, flags) in parts {
        clang(&[&["-O1", "-c"], flags, &["sides.c", "-o", &format!("{name}-clang.o")]].concat());
        for (clang_level, ryvex) in [("-O0", "-O0"), ("-O2", "-O2")] {
            let ll = format!("{name}{ryvex}.ll");
            clang(&[&[clang_level, "-S", "-emit-llvm"], flags, &["sides.c", "-o", &ll]].concat());
            build(&dir, &[&ll, ryvex, "--object", "-o", &format!("{name}{ryvex}.o")]);
        }
    }
    // Every program: who makes the library, who makes the program.
    let mut linked: Option<String> = None;
    let mut opened: Option<String> = None;
    for (lib, prog) in [
        ("-clang", "-clang"),
        ("-O0", "-clang"),
        ("-clang", "-O0"),
        ("-O2", "-clang"),
        ("-clang", "-O2"),
        ("-O2", "-O2"),
    ] {
        let what = format!("{}: library{lib}, program{prog}", m.triple);
        link(&["-shared", &format!("library{lib}.o"), "-o", "libside.so"]);
        assert!(!readelf(&dir, &["-dW", "libside.so"]).contains("TEXTREL"), "{what}");
        let mut programs = vec![("pie", vec!["-pie"], "libside.so"), ("fixed", vec!["-no-pie"], "libside.so")];
        // Of a LoongArch variable that one object reaches by the general
        // dynamic model and another by initial-exec, ld.lld 18 rounds the page
        // of one slot by the address of the other, and the program reads
        // beside the table (seen with objects of clang only): the objects of
        // the library are linked into the program for code of its own there.
        let mixed = !m.triple.starts_with("loongarch64");
        for object in ["library", "inside"].into_iter().filter(|&o| mixed || o == "inside") {
            programs.push(("pie", vec!["-pie"], object));
            programs.push(("fixed", vec!["-no-pie"], object));
            programs.push(("fixed", vec!["-static"], object));
        }
        for (name, how, other) in programs {
            let other = if other.ends_with(".so") { other.to_string() } else { format!("{other}{lib}.o") };
            link(&[&how[..], &[&format!("{name}{prog}.o"), &other, "-o", "program"]].concat());
            let got = cross.run(&dir, "program");
            let want = linked.get_or_insert_with(|| got.1.clone());
            assert_eq!(got, (Some(0), want.clone()), "{what}: {name} {how:?} {other}");
        }
        link(&["-pie", "-rdynamic", &format!("host{prog}.o"), "-o", "host"]);
        let got = cross.run(&dir, "host");
        let want = opened.get_or_insert_with(|| got.1.clone());
        assert_eq!(got, (Some(0), want.clone()), "{what}: opened");
    }
    // All the addresses of the threads differ, and the variables of each
    // thread start from their values.
    for said in [linked.unwrap(), opened.unwrap()] {
        assert!(said.starts_with("0: 118607 119210 ") && said.ends_with("\n30 9\n"), "{}: {said}", m.triple);
    }
}

#[test]
fn thread_locals_here() {
    sides(&HOST);
}

#[test]
fn thread_locals_on_aarch64() {
    sides(&AARCH64);
}

#[test]
fn thread_locals_on_riscv64() {
    sides(&RISCV64);
}

#[test]
fn thread_locals_on_loongarch64() {
    sides(&LOONGARCH64);
}

#[test]
fn thread_locals_on_ppc64le() {
    sides(&PPC64LE);
}

#[test]
fn thread_locals_on_ppc64_elfv1() {
    sides(&PPC64);
}

#[test]
fn thread_locals_on_mips64el() {
    sides(&MIPS64EL);
}

#[test]
fn thread_locals_on_mips64() {
    sides(&MIPS64);
}

#[test]
fn thread_locals_on_s390x() {
    sides(&S390X);
}

#[test]
fn thread_locals_on_sparc64() {
    sides(&SPARC64);
}

#[test]
fn thread_locals_on_i686() {
    sides(&I686);
}

#[test]
fn thread_locals_on_armv7() {
    sides(&ARMV7);
}

/// Variables of a library and of its program, then a start that gives the
/// only thread its block, for a target without a C library here.
const BARE: &str = r#"
extern _Thread_local int in_library, in_program;
extern _Thread_local long zeros[5];
int library_side(int);
#ifdef LIBRARY
_Thread_local int in_library = 10;
_Thread_local long zeros[5];
static _Thread_local int own = 3;
__attribute__((visibility("hidden"))) _Thread_local short hidden = -7;
int library_side(int x) {
    zeros[x] += in_program;
    in_library += x;
    hidden++;
    return (own += 2) * 100 + hidden;
}
#elif defined(PROGRAM)
_Thread_local int in_program = 21;
static _Thread_local volatile char own[3] = "ab";
int main(void) {
    int r = 0;
    if (library_side(2) != 494 || library_side(4) != 695) r |= 1;
    if (in_library != 16 || zeros[2] != 21 || zeros[4] != 21 || zeros[1] != 0) r |= 2;
    in_program = 5;
    library_side(1);
    if (zeros[1] != 5 || own[1] != 'b' || own[2] != 0) r |= 4;
    return 42 + r;
}
#elif defined(__riscv)
/* Two threads, one after the other: main sees the first values in each. */
extern const char __ehdr_start[];
static char blocks[2][4096] __attribute__((aligned(128)));
int main(void);
/* The blocks of a static program are all of its module, 1; the offsets
   the linker writes are from 0x800 bytes into the block. */
void *__tls_get_addr(unsigned long *variable) {
    char *pointer;
    __asm__("mv %0, tp" : "=r"(pointer));
    if (variable[0] != 1) __builtin_trap();
    return pointer + variable[1] + 0x800;
}
int start(void) {
    /* The program headers of 32 bits, of which one (type 7) is the block. */
    const char *header = __ehdr_start + *(const int *)(__ehdr_start + 28);
    while (*(const int *)header != 7)
        header += 32;
    const char *first = *(const char *const *)(header + 8);
    int said[2];
    for (int thread = 0; thread < 2; thread++) {
        for (int i = 0; i < *(const int *)(header + 16); i++)
            ((volatile char *)blocks[thread])[i] = first[i];
        __asm__ volatile("mv tp, %0" : : "r"(blocks[thread]) : "memory");
        said[thread] = main();
    }
    return said[0] == said[1] ? said[0] : 1;
}
__asm__(".globl _start\n_start:\n call start\n li a7, 93\n ecall\n");
#else
extern const char __ehdr_start[];
static char block[4096] __attribute__((aligned(128)));
int main(void);
int start(void) {
    /* The program headers, of which one (type 7) is the block. */
    const char *header = __ehdr_start + *(const long *)(__ehdr_start + 32);
    while (*(const int *)header != 7)
        header += 56;
    const char *first = *(const char *const *)(header + 16);
    for (long i = 0; i < *(const long *)(header + 32); i++)
        ((volatile char *)block)[i] = first[i];
    register char *pointer __asm__("r13") = block + 0x7000;
    __asm__ volatile("" : : "r"(pointer));
    return main();
}
__asm__(".globl _start\n_start:\n addis 2, 12, .TOC.-_start@ha\n addi 2, 2, .TOC.-_start@l\n"
        " stdu 1, -128(1)\n bl start\n nop\n li 0, 1\n sc\n");
#endif
"#;

/// Big-endian PowerPC64 with the ELFv2 convention, which has no C library
/// here: the library of the dynamic models and the program are linked in an
/// executable without a system, where ld.lld makes them local-exec, which
/// runs; and the library is shared, its relocations those of clang.
#[test]
fn thread_locals_on_ppc64_elfv2() {
    let dir = TempDir::new("ir-tls-bare");
    let flags = ["--target=powerpc64-linux-gnu", "-mabi=elfv2"];
    let have = works("qemu-ppc64", &["--version"]) && works("ld.lld", &["--version"]);
    let (true, Some(cc)) = (have && works("readelf", &["--version"]), clang_for(&flags, &dir)) else {
        eprintln!("skipped: no qemu-ppc64, ld.lld, readelf or clang for it");
        return;
    };
    std::fs::write(dir.0.join("bare.c"), BARE).unwrap();
    let clang = |args: &[&str]| {
        let common = ["-ffreestanding", "-w", "-x", "c", "bare.c"];
        tool(&dir, Command::new(cc).args(flags).args(args).args(common));
    };
    let lld = |args: &[&str]| tool(&dir, Command::new("ld.lld").args(args));
    let relocations = |file: &str| -> Vec<String> {
        let said = readelf(&dir, &["-rW", file]);
        let mut all: Vec<String> = said
            .lines()
            .filter(|l| l.contains("R_PPC64"))
            .map(|l| l.split_whitespace().skip(2).collect::<Vec<_>>().join(" "))
            .collect();
        all.sort();
        all
    };
    clang(&["-O1", "-c", "-o", "start.o"]);
    clang(&["-O1", "-fPIC", "-DLIBRARY", "-c", "-o", "clang.o"]);
    lld(&["-shared", "clang.o", "-o", "clang.so"]);
    for level in ["-O0", "-O2"] {
        clang(&[level, "-fPIC", "-DLIBRARY", "-S", "-emit-llvm", "-o", "library.ll"]);
        clang(&[level, "-fPIE", "-DPROGRAM", "-S", "-emit-llvm", "-o", "program.ll"]);
        for side in ["library", "program"] {
            build(&dir, &[&format!("{side}.ll"), "--target", "ppc64", level, "--object", "-o", &format!("{side}.o")]);
        }
        for library in ["library.o", "clang.o"] {
            // The stubs of ld.lld are for POWER10 unless told otherwise.
            lld(&["-static", "--no-power10-stubs", "start.o", "program.o", library, "-o", "program"]);
            let status = Command::new("qemu-ppc64").arg(dir.0.join("program")).status().unwrap();
            assert_eq!(status.code(), Some(42), "{level} {library}");
        }
        lld(&["-shared", "library.o", "-o", "library.so"]);
        assert_eq!(relocations("library.so"), relocations("clang.so"), "{level}");
    }
}

/// The interpreter has one thread: a thread-local variable is as any other
/// there, one that the module does not define is refused by its own name.
#[test]
fn the_interpreter_has_one_thread() {
    let dir = TempDir::new("ir-tls-run");
    let run = |file: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(["ir", "run", file]).current_dir(&dir.0).output();
        let out = out.unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let main = "
define i32 @main() {
  %p = call ptr @llvm.threadlocal.address.p0(ptr @x)
  %v = load i32, ptr %p
  %w = add i32 %v, 2
  store i32 %w, ptr %p
  %q = call ptr @llvm.threadlocal.address.p0(ptr @x)
  %r = load i32, ptr %q
  ret i32 %r
}
declare ptr @llvm.threadlocal.address.p0(ptr)
";
    std::fs::write(dir.0.join("here.ll"), format!("@x = thread_local global i32 5{main}")).unwrap();
    assert_eq!(run("here.ll").0, Some(7), "{}", run("here.ll").1);
    std::fs::write(dir.0.join("away.ll"), format!("@x = external thread_local global i32{main}")).unwrap();
    let (code, said) = run("away.ll");
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("the thread-local variable @x is not defined") && !said.contains("__ryvex"), "{said}");
}

/// RISC-V 32, which has no C library here either, from C (`ryvex cc`) and
/// from LLVM IR: the library and the program in an executable without a
/// system, whose two threads each have their variables, `__tls_get_addr`
/// being its own; the same library shared, and the program of position linked
/// to it (initial-exec), with the relocations of those of clang.
#[test]
fn thread_locals_on_riscv32() {
    let dir = TempDir::new("ir-tls-rv32");
    let flags = ["--target=riscv32-unknown-linux-gnu", "-march=rv32imafd", "-mabi=ilp32d", "-mno-relax"];
    let have = works("qemu-riscv32", &["--version"]) && works("ld.lld", &["--version"]);
    let (true, Some(cc)) = (have && works("readelf", &["--version"]), clang_for(&flags, &dir)) else {
        eprintln!("skipped: no qemu-riscv32, ld.lld, readelf or clang for it");
        return;
    };
    std::fs::write(dir.0.join("bare.c"), BARE).unwrap();
    let clang = |args: &[&str]| {
        let common = ["-ffreestanding", "-w", "-x", "c", "bare.c"];
        tool(&dir, Command::new(cc).args(flags).args(args).args(common));
    };
    let lld = |args: &[&str]| tool(&dir, Command::new("ld.lld").args(args));
    // The kinds and the symbols of the relocations, in the objects (those of
    // thread-local variables, each once: an access is a function here) and in
    // what is linked from them.
    let relocations = |file: &str| -> Vec<String> {
        let said = readelf(&dir, &["-rW", file]);
        let tls = said.lines().filter(|l| l.contains("R_RISCV_") && (l.contains("TLS") || l.contains("TPREL")));
        // A variable without a name outside has only its offset there.
        let mut all: Vec<String> = tls.map(|l| l.split_whitespace().skip(2).collect::<Vec<_>>().join(" ")).collect();
        all.sort();
        all.dedup();
        all
    };
    let models = |file: &str| readelf(&dir, &["-rW", file]);
    let sides: [(&str, &[&str]); 2] = [("library", &["-fPIC", "-DLIBRARY"]), ("program", &["-fPIE", "-DPROGRAM"])];
    clang(&["-O1", "-fno-pic", "-c", "-o", "start.o"]);
    for (side, options) in sides {
        clang(&[&["-O1"], options, &["-c", "-o", &format!("{side}-clang.o")]].concat());
    }
    clang(&["-O1", "-fPIE", "-DLIBRARY", "-c", "-o", "inside-clang.o"]);
    lld(&["-shared", "library-clang.o", "-o", "clang.so"]);
    lld(&["-pie", "--allow-shlib-undefined", "program-clang.o", "clang.so", "-o", "clang.pie"]);
    for level in ["-O0", "-O2"] {
        for (side, options) in sides {
            let ll = format!("{side}.ll");
            clang(&[&[level], options, &["-S", "-emit-llvm", "-o", &ll]].concat());
            build(&dir, &[&ll, "--target", "riscv32", level, "--object", "-o", &format!("{side}-ir.o")]);
            let c = ["cc", "--target=riscv32", level, "-c", "bare.c", "-o"];
            let mut ryvex = Command::new(env!("CARGO_BIN_EXE_ryvex"));
            tool(&dir, ryvex.args(c).arg(format!("{side}-c.o")).args(options));
        }
        for side in ["ir", "c"] {
            let (library, program) = (format!("library-{side}.o"), format!("program-{side}.o"));
            // Through `__tls_get_addr` in the library, from the table of
            // offsets in the program and from tp for its own.
            let said = models(&library);
            assert!(said.contains("R_RISCV_TLS_GD_HI20") && said.contains("__tls_get_addr"), "{side}:\n{said}");
            let said = models(&program);
            for (kind, name) in [("TLS_GOT_HI20", "in_library"), ("TPREL_HI20", "in_program"), ("TPREL_LO12_I", "own")]
            {
                assert!(said.lines().any(|l| l.contains(kind) && l.contains(name)), "{side}: {kind} {name}\n{said}");
            }
            for (l, p) in [(&library[..], &program[..]), ("library-clang.o", &program), (&library, "program-clang.o")] {
                lld(&["-static", "start.o", p, l, "-o", "program"]);
                let status = Command::new("qemu-riscv32").arg(dir.0.join("program")).status().unwrap();
                assert_eq!(status.code(), Some(42), "{level} {l} {p}");
            }
            lld(&["-static", "start.o", &program, "inside-clang.o", "-o", "program"]);
            let status = Command::new("qemu-riscv32").arg(dir.0.join("program")).status().unwrap();
            assert_eq!(status.code(), Some(42), "{level} {side}: in one program");
            lld(&["-shared", &library, "-o", "library.so"]);
            assert_eq!(relocations("library.so"), relocations("clang.so"), "{level} {side}");
            lld(&["-pie", "--allow-shlib-undefined", &program, "library.so", "-o", "program.pie"]);
            assert_eq!(relocations("program.pie"), relocations("clang.pie"), "{level} {side}");
            assert!(!relocations("program.pie").is_empty() && !relocations("library.so").is_empty());
        }
    }
}
