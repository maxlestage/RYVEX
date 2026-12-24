//! C for Windows on ARM64. No machine runs it here, and wine runs no ARM64
//! code, so:
//!
//! - the calling convention between ryvex-c and clang is executed under
//!   qemu, on Linux: the two sides of `abi/abi.c`, of `abi/registers.c`
//!   and of the others of `abi` that suit it compiled by ryvex-c for Windows on ARM64 (at -O0 and -O2) and by clang
//!   for `aarch64-pc-windows-msvc`, in the four combinations. The code of
//!   each is that of Windows; only its container changes: the objects of
//!   RYVEX are written as ELF, without their unwinding information, and the
//!   assembly clang writes for Windows is assembled for Linux, without its
//!   directives of COFF. The two sides need nothing of a system: the
//!   program around them is that of Linux, whose convention is the same
//!   for the functions without variable arguments. Whatever compiles a
//!   side, the program prints the same;
//! - the objects of ryvex-c are linked by `lld-link` with those of clang
//!   and the C library imported from `msvcrt.dll`, and every program of
//!   `tests/c` that suits Windows is compiled and linked by RYVEX, then read
//!   by `llvm-readobj` and `llvm-objdump`: none of them is run.
//!
//! The tests are skipped, with a message, when a tool is missing.

use ryvex_c::{Arch, Level, Options, Os, Target};
use ryvex_codegen::{Backend, Object, coff, elf, msvcrt, pe, windows};
use ryvex_ir::{Linkage, parse};
use std::path::{Path, PathBuf};
use std::process::Command;

const LEVELS: [Level; 2] = [Level::O0, Level::O2];

/// The programs of `tests/c` that are not compiled for Windows.
const NOT_FOR_WINDOWS: [&str; 4] = ["externs.c", "gnu_attributes.c", "readonly.c", "volatile.c"];

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-c-winarm-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a tool is installed (`llvm-dlltool` knows no `--version`).
fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

/// Whether the tools are there; says which one is missing.
fn tools(test: &str, needed: &[&str]) -> bool {
    match needed.iter().find(|t| !have(t)) {
        Some(missing) => {
            eprintln!("{test}: no {missing}: skipped");
            false
        }
        None => true,
    }
}

/// Runs a command that must succeed; what it printed.
fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

fn options(os: Os, level: Level, defines: &[&str]) -> Options {
    let mut options = Options::for_target(Target::new(Arch::Aarch64, os), level);
    for d in defines {
        options.define(d);
    }
    options
}

/// A C file compiled by ryvex-c for Windows on ARM64.
fn compiled(path: &Path, level: Level, defines: &[&str]) -> ryvex_ir::Module {
    ryvex_c::compile(path, &options(Os::Windows, level, defines)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The object of a module for Windows on ARM64, as `ryvex cc -c` writes it.
fn object(m: &ryvex_ir::Module) -> Object {
    let obj = ryvex_a64::A64.compile_for(m, Os::Windows).unwrap();
    assert_eq!((obj.arch, obj.os), (Arch::Aarch64, Os::Windows));
    obj
}

/// The code of Windows on ARM64 in an ELF object: the same functions and
/// data, without the unwinding information.
fn as_elf(mut obj: Object) -> Vec<u8> {
    obj.data.retain(|d| !coff::is_unwind(d));
    obj.os = Os::Linux;
    elf::write_object(&obj).unwrap()
}

/// The assembly clang writes for Windows on ARM64, for an assembler of
/// Linux: the instructions are the same, the directives that describe
/// symbols for COFF and the sections of debugging are left out, and the
/// constants of `.rdata` go to `.rodata`, local to their object.
fn assembly_for_linux(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with(".section") && t.contains("debug$") {
            break;
        }
        if t.starts_with(".section") && t.contains(".rdata") {
            out.push_str("\t.section\t.rodata,\"a\"\n");
            continue;
        }
        // Zeros of this object alone, with their alignment.
        if let Some(zeros) = t.strip_prefix(".lcomm") {
            let name = zeros.trim_start().split(',').next().unwrap_or_default();
            out.push_str(&format!("\t.local\t{name}\n\t.comm{zeros}\n"));
            continue;
        }
        let coff = [".def", ".scl", ".type", ".endef", ".addrsig", ".seh_"].iter().any(|d| t.starts_with(d));
        // The symbol that tells the linker of Windows what the object has;
        // the constants each object has in a COMDAT of its own, local here.
        let constant = t.starts_with(".globl") && (t.contains("__xmm@") || t.contains("__real@"));
        if coff || constant || t.contains("@feat.00") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// What the Linux side of the programs runs on: the entry, `write`, `exit`,
/// `memcpy` and the like, as `tests/cross.rs` has them.
fn system() -> Vec<u8> {
    let mut system = parse::module(
        r#"
export fn @write(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = sys write(v0, v1, v2)
  ret v3
}

export fn @exit(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}
"#,
    )
    .unwrap();
    ryvex_codegen::runtime::link_into(&mut system).unwrap();
    let mut obj = ryvex_a64::A64.compile(&system).unwrap();
    for f in &mut obj.functions {
        f.linkage = Linkage::Export;
    }
    obj.functions.insert(0, ryvex_a64::start(true));
    elf::write_object(&obj).unwrap()
}

/// One side of a file by clang for Windows on ARM64, as an ELF object. The
/// pages of the memory it takes are not touched by a function of a library
/// of Windows (`__chkstk`), which Linux does not need.
fn by_clang(dir: &TempDir, path: &Path, name: &str, defines: &[&str]) -> Vec<u8> {
    let s = dir.path(&format!("{name}.s"));
    run(Command::new("clang")
        .args(["--target=aarch64-pc-windows-msvc", "-O1", "-ffreestanding", "-fno-stack-protector"])
        .args(["-fno-jump-tables", "-mno-stack-arg-probe", "-w", "-S"])
        .args(defines.iter().map(|d| format!("-D{d}")))
        .arg(path)
        .arg("-o")
        .arg(&s));
    let linux = dir.write(&format!("{name}.linux.s"), assembly_for_linux(&std::fs::read_to_string(&s).unwrap()));
    let o = dir.path(&format!("{name}.o"));
    run(Command::new("clang").args(["--target=aarch64-linux-gnu", "-c"]).arg(linux).arg("-o").arg(&o));
    std::fs::read(o).unwrap()
}

/// Links ELF objects with `ld.lld` and runs the program under qemu: what it
/// printed and its status.
fn run_qemu(dir: &TempDir, name: &str, objects: &[&[u8]]) -> (String, Option<i32>) {
    let mut lld = Command::new("ld.lld");
    for (i, o) in objects.iter().enumerate() {
        lld.arg(dir.write(&format!("{name}.{i}.o"), o));
    }
    let program = dir.path(name);
    run(lld.arg("-o").arg(&program));
    let out = Command::new("qemu-aarch64").arg(&program).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

fn who(ryvex: bool) -> &'static str {
    if ryvex { "ryvex-c" } else { "clang" }
}

/// The two sides of a file by both compilers, in the four combinations;
/// the number of checks of a run.
fn both_ways(file: &str, least: usize) -> usize {
    let dir = TempDir::new(&format!("qemu-{file}"));
    let path = root().join("abi").join(file);
    // clang does not split a structure between x7 and the stack, which its
    // own functions expect (see the file).
    let sides: [&[&str]; 2] = [&["SIDE_A", "WIDE=double", "NO_SPLIT"], &["WIDE=double", "NO_SPLIT"]];
    let system = system();
    // The program around the sides is that of Linux.
    let support = |level| {
        let c = ryvex_c::compile(&root().join("abi/bare_support.c"), &options(Os::Linux, level, &[])).unwrap();
        elf::write_object(&ryvex_a64::A64.compile(&c).unwrap()).unwrap()
    };
    let by_clang = [0, 1].map(|i| by_clang(&dir, &path, &format!("side{i}"), sides[i]));
    let (wanted, status) = run_qemu(&dir, "cc", &[&system, &support(Level::O0), &by_clang[0], &by_clang[1]]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{file}: {lines} lines:\n{wanted}");
    assert_eq!(status, Some((lines % 100 + 1) as i32), "{file}");
    for level in LEVELS {
        let by_ryvex = sides.map(|defines| as_elf(object(&compiled(&path, level, defines))));
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
            let name = format!("{level:?}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let (got, code) = run_qemu(&dir, &name, &[&system, &support(level), pick(a, 0), pick(b, 1)]);
            let differing: Vec<(&str, &str)> = got.lines().zip(wanted.lines()).filter(|(g, w)| g != w).collect();
            assert!(
                got == wanted,
                "{file} at {level:?}: side A by {}, side B by {}: {} lines for {}; got, wanted: {:?}",
                who(a),
                who(b),
                got.lines().count(),
                lines,
                &differing[..differing.len().min(8)]
            );
            assert_eq!(code, status, "{file} {name}");
        }
    }
    lines
}

/// The convention of Windows on ARM64 between ryvex-c and clang, executed:
/// structures of every size and kind as arguments and results, scalars in
/// registers and on the stack, variable arguments (every one in an integer
/// register or a word of the stack, the named ones too), lists of
/// arguments, calls through addresses.
#[test]
fn ryvex_c_and_clang_call_each_other_with_the_convention_of_windows_on_arm64() {
    if !tools("calls between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("abi.c", 600) + both_ways("registers.c", 640);
    eprintln!("{checks} checks, each in both directions at -O0 and -O2");
}

/// `__int128` with the convention of Windows on ARM64: an even pair of
/// registers, or 16 bytes of the stack at a multiple of 16, named; in the
/// functions with variable arguments, at an even place of their words.
#[test]
fn ryvex_c_and_clang_pass_int128_with_the_convention_of_windows_on_arm64() {
    if !tools("calls between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("int128.c", 120);
    // `_BitInt` of 100 bits, the same way.
    let checks = checks + both_ways("bitint.c", 120);
    eprintln!("{checks} checks of __int128 and _BitInt, each in both directions at -O0 and -O2");
}

/// The vectors of GCC (`vector_size`) with the convention of Windows on
/// ARM64 (`abi/vectors.c`): of 8 bytes in a `d` register, smaller ones
/// in an integer register, larger ones by the address of a copy and in
/// memory (those of 16 bytes, whole in a `q` register, are refused).
#[test]
fn ryvex_c_and_clang_pass_vectors_with_the_convention_of_windows_on_arm64() {
    if !tools("vectors between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("vectors.c", 100);
    eprintln!("{checks} checks of vectors, each in both directions at -O0 and -O2");
}

/// `_Complex` numbers (`abi/complex.c`): the floating ones in two vector
/// registers, the others as structures of their size.
#[test]
fn ryvex_c_and_clang_pass_complex_numbers_with_the_convention_of_windows_on_arm64() {
    if !tools("complex numbers between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("complex.c", 1000);
    eprintln!("{checks} checks of _Complex numbers, each in both directions at -O0 and -O2");
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types, most on the stack, after named parameters some of which are on
/// the stack too (`abi/many_variable.c`).
#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_with_the_convention_of_windows_on_arm64() {
    if !tools("many variable arguments between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("many_variable.c", 52);
    eprintln!("{checks} checks of many variable arguments, each in both directions at -O0 and -O2");
}

/// Functions that take memory of the stack while they run
/// (`abi/moving_stack.c`): the arguments of their calls at the stack
/// pointer, floats kept over the calls, results in memory.
#[test]
fn ryvex_c_and_clang_call_each_other_above_a_stack_that_moves_on_arm64() {
    if !tools("a stack that moves, between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("moving_stack.c", 370);
    eprintln!("{checks} checks of memory of the stack, each in both directions at -O0 and -O2");
}

/// `__builtin_setjmp` and `__builtin_longjmp` through frames of the shape of
/// Windows (`abi/builtin_setjmp.c`).
#[test]
fn ryvex_c_and_clang_come_back_to_each_other_on_arm64() {
    if !tools("__builtin_setjmp between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("builtin_setjmp.c", 240);
    eprintln!("{checks} checks of __builtin_setjmp, each in both directions at -O0 and -O2");
}

/// `_Float16` (`abi/half.c`, but the variable ones, on which clang 21 stops
/// for this target), and the values and the operations of
/// `abi/half_values.c`.
#[test]
fn ryvex_c_and_clang_have_the_floats_of_16_bits_of_windows_on_arm64() {
    if !tools("_Float16 between ryvex-c and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways("half.c", 500) + both_ways("half_values.c", 20);
    eprintln!("{checks} checks of _Float16, each in both directions at -O0 and -O2");
}

/// A structure among variable arguments that finds one integer register
/// left: its first half goes in x7, the other on the stack, where the
/// function reads it with `va_arg` as clang compiles it. clang passes it
/// whole on the stack, so only ryvex-c calls here.
#[test]
fn a_structure_is_split_between_x7_and_the_stack() {
    if !tools("a split structure", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let dir = TempDir::new("split");
    let callee = dir.write(
        "callee.c",
        "#include <stdarg.h>
struct d2 { double a, b; };
long long take(int n, ...) {
    va_list ap;
    va_start(ap, n);
    long long h = n;
    for (int i = 0; i < 6; i++) h = h * 3 + va_arg(ap, long long);
    struct d2 d = va_arg(ap, struct d2);
    h = h * 3 + (long long)(d.a * 4);
    h = h * 3 + (long long)(d.b * 4);
    h = h * 3 + va_arg(ap, int);
    va_end(ap);
    return h;
}
",
    );
    let caller = dir.write(
        "caller.c",
        "struct d2 { double a, b; };
long long take(int, ...);
int main(void) {
    struct d2 d = {1.5, 2.25};
    long long h = 2;
    for (int i = 1; i <= 6; i++) h = h * 3 + i;
    h = (((h * 3 + 6) * 3 + 9) * 3) + 7;
    return take(2, 1LL, 2LL, 3LL, 4LL, 5LL, 6LL, d, 7) == h ? 42 : 1;
}
",
    );
    let system = system();
    let callee = by_clang(&dir, &callee, "callee", &[]);
    for level in LEVELS {
        let caller = as_elf(object(&compiled(&caller, level, &[])));
        let (_, status) = run_qemu(&dir, &format!("split-{level:?}"), &[&system, &caller, &callee]);
        assert_eq!(status, Some(42), "{level:?}");
    }
}

/// The entry of the programs `lld-link` links, as the one RYVEX gives its
/// own (see `ryvex_codegen::msvcrt`), with the marks around the tables of
/// constructors and destructors.
const START: &str = "
int __getmainargs(int *, char ***, char ***, int, int *);
unsigned _set_output_format(unsigned);
void exit(int);
int main(int, char **, char **);
int _fltused = 0x9875;
typedef void (*structor)(void);
void _initterm(const structor *, const structor *);
int atexit(void (*)(void));
__attribute__((section(\".CRT$XCA\"), used)) static const structor xc_a = 0;
__attribute__((section(\".CRT$XCZ\"), used)) static const structor xc_z = 0;
__attribute__((section(\".CRT$XTA\"), used)) static const structor xt_a = 0;
__attribute__((section(\".CRT$XTZ\"), used)) static const structor xt_z = 0;
static void terminators(void) { _initterm(&xt_a, &xt_z); }
void start(void) {
    int argc, mode = 0;
    char **argv, **env;
    _set_output_format(1);
    __getmainargs(&argc, &argv, &env, 0, &mode);
    atexit(terminators);
    _initterm(&xc_a, &xc_z);
    exit(main(argc, argv, env));
}
";

/// What clang and `lld-link` link with: the headers of RYVEX in a
/// directory, the entry, and import libraries for `msvcrt.dll` and
/// `kernel32.dll` made from the tables of RYVEX.
struct Reference {
    dir: TempDir,
}

impl Reference {
    fn new(name: &str) -> Reference {
        let dir = TempDir::new(name);
        let mut def = format!("LIBRARY {}\nEXPORTS\n", msvcrt::DLL);
        for f in msvcrt::functions() {
            def += &format!("{f}\n");
        }
        for v in msvcrt::variables() {
            def += &format!("{v} DATA\n");
        }
        let def = dir.write("msvcrt.def", def);
        run(Command::new("llvm-dlltool").args(["-m", "arm64", "-d"]).arg(def).arg("-l").arg(dir.path("msvcrt.lib")));
        // What the code of RYVEX writes and reads with.
        let def = format!("LIBRARY {}\nEXPORTS\n{}\n", windows::KERNEL32, windows::KERNEL32_FUNCTIONS.join("\n"));
        let def = dir.write("kernel32.def", def);
        run(Command::new("llvm-dlltool").args(["-m", "arm64", "-d"]).arg(def).arg("-l").arg(dir.path("kernel32.lib")));
        std::fs::create_dir(dir.path("include")).unwrap();
        for (name, text) in ryvex_c::builtin_headers(Os::Windows) {
            dir.write(&format!("include/{name}"), text);
        }
        let reference = Reference { dir };
        let start = reference.dir.write("start.c", START);
        reference.clang(&start, "start.obj", &[]);
        reference
    }

    /// Compiles a C file with clang for Windows on ARM64, with the headers
    /// of RYVEX.
    fn clang(&self, source: &Path, out: &str, defines: &[&str]) -> PathBuf {
        let out = self.dir.path(out);
        run(Command::new("clang")
            .args(["--target=aarch64-pc-windows-msvc", "-O1", "-ffreestanding", "-fno-builtin", "-w"])
            .args(["-c", "-nostdinc", "-I"])
            .arg(self.dir.path("include"))
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(source)
            .arg("-o")
            .arg(&out));
        out
    }

    /// Links objects with `lld-link`, the entry and the C library.
    fn link(&self, objects: &[PathBuf], out: &str) -> PathBuf {
        let out = self.dir.path(out);
        let mut cmd = Command::new("lld-link");
        cmd.args(["/nologo", "/machine:arm64", "/subsystem:console", "/entry:start", "/nodefaultlib"]);
        cmd.arg(format!("/out:{}", out.display())).args(objects);
        cmd.args(["start.obj", "msvcrt.lib", "kernel32.lib"].map(|f| self.dir.path(f)));
        run(&mut cmd);
        out
    }
}

/// Reads a file of Windows on ARM64 with `llvm-readobj` and `llvm-objdump`,
/// which must find nothing wrong in it: its headers, its imports, its
/// unwinding information, its code. What `llvm-readobj` printed.
fn read(file: &Path) -> String {
    let out =
        Command::new("llvm-readobj").args(["--file-headers", "--coff-imports", "--unwind"]).arg(file).output().unwrap();
    let (printed, errors) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && errors.is_empty(), "llvm-readobj {}: {errors}", file.display());
    assert!(printed.contains("IMAGE_FILE_MACHINE_ARM64 (0xAA64)"), "{}: {printed}", file.display());
    assert!(printed.contains("UnwindInformation"), "{}: {printed}", file.display());
    let out = Command::new("llvm-objdump").arg("-d").arg(file).output().unwrap();
    let (code, errors) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && errors.is_empty(), "llvm-objdump {}: {errors}", file.display());
    assert!(!code.contains("<unknown>"), "{}: an instruction llvm-objdump does not know", file.display());
    printed.into_owned()
}

/// The objects of ryvex-c with those of clang: `lld-link` resolves every
/// symbol of one in the other, and reads their unwinding information.
#[test]
fn objects_of_ryvex_c_link_with_those_of_clang() {
    if !tools("objects for lld-link", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let reference = Reference::new("link");
    let abi = root().join("abi/abi.c");
    let support = reference.clang(&root().join("abi/windows_support.c"), "support.obj", &[]);
    let sides = [&["SIDE_A"][..], &[]];
    let by_clang = [0, 1].map(|i| reference.clang(&abi, &format!("{i}.clang.obj"), sides[i]));
    for level in LEVELS {
        let by_ryvex = [0, 1].map(|i| {
            let bytes = ryvex_codegen::write_object(&object(&compiled(&abi, level, sides[i]))).unwrap();
            let obj = reference.dir.write(&format!("{i}.{level:?}.obj"), bytes);
            read(&obj);
            obj
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!("{}{}-{level:?}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            read(&reference.link(&[pick(a, 0), pick(b, 1), support.clone()], &name));
        }
        // Everything by RYVEX, its linker included.
        let mut program = compiled(&root().join("abi/windows_support.c"), level, &[]);
        msvcrt::add_start(&mut program).unwrap();
        let objects =
            [object(&program), object(&compiled(&abi, level, sides[0])), object(&compiled(&abi, level, sides[1]))];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let printed = read(&reference.dir.write(&format!("ryvex-{level:?}.exe"), exe));
        assert!(printed.contains("Name: msvcrt.dll") && printed.contains("Symbol: printf"), "{printed}");
    }
}

/// Every program of `tests/c` that suits Windows, compiled by ryvex-c at
/// -O0 and -O2: linked by RYVEX, and its object by `lld-link` with the
/// entry of clang. Read, not run.
#[test]
fn programs_compile_and_link_for_windows_on_arm64() {
    if !tools("programs for Windows on ARM64", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let reference = Reference::new("programs");
    let mut programs: Vec<PathBuf> = ["c", "windows/c"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root().join(dir)).unwrap().map(|e| e.unwrap().path()))
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .filter(|p| !NOT_FOR_WINDOWS.iter().any(|name| p.ends_with(name)))
        .collect();
    programs.sort();
    assert!(programs.len() > 20, "{programs:?}");
    for path in &programs {
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        for level in LEVELS {
            let module = compiled(path, level, &[]);
            let exe = ryvex_a64::windows::compile_c_executable(&module, &[])
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            read(&reference.dir.write(&format!("{stem}-{level:?}.exe"), exe));
            let obj = ryvex_codegen::write_object(&object(&module)).unwrap();
            let obj = reference.dir.write(&format!("{stem}-{level:?}.obj"), obj);
            read(&reference.link(&[obj], &format!("{stem}-{level:?}-lld.exe")));
        }
    }
    eprintln!("{} programs at -O0 and -O2", programs.len());
}

/// The constructors and destructors of `windows/c/constructors.c`: the
/// sections of an object of ryvex-c are those of clang's for the same
/// source (names, characteristics, one address each relocated to the same
/// function); its two halves, each by ryvex-c or by clang, link with the
/// marks of the entry; and both by RYVEX, its linker included, import what
/// calls the tables.
#[test]
fn constructors_and_destructors_for_windows_on_arm64() {
    if !tools("constructors on ARM64", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let reference = Reference::new("structors");
    let source = root().join("windows/c/constructors.c");
    let want = structor_sections(&reference.clang(&source, "whole.clang.obj", &[]));
    assert_eq!(want.len(), 8, "{want:?}");
    assert!(want.iter().all(|w| w.3.iter().all(|r| r.starts_with("IMAGE_REL_ARM64_ADDR64 "))), "{want:?}");
    let halves = [&["FIRST"][..], &["SECOND"]];
    let by_clang = [0, 1].map(|i| reference.clang(&source, &format!("{i}.clang.obj"), halves[i]));
    for level in LEVELS {
        let bytes = ryvex_codegen::write_object(&object(&compiled(&source, level, &[]))).unwrap();
        let got = structor_sections(&reference.dir.write(&format!("whole-{level:?}.obj"), bytes));
        assert_eq!(got, want, "{level:?}");
        let modules = halves.map(|defines| compiled(&source, level, defines));
        let by_ryvex = [0, 1].map(|i| {
            let bytes = ryvex_codegen::write_object(&object(&modules[i])).unwrap();
            reference.dir.write(&format!("{i}.{level:?}.obj"), bytes)
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, half: usize| if ryvex { by_ryvex[half].clone() } else { by_clang[half].clone() };
            let name = format!("{}{}-{level:?}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            read(&reference.link(&[pick(a, 0), pick(b, 1)], &name));
        }
        let mut first = modules[0].clone();
        msvcrt::add_tables(&mut first).unwrap();
        msvcrt::add_start(&mut first).unwrap();
        let objects = [object(&first), object(&modules[1])];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let printed = read(&reference.dir.write(&format!("ryvex-{level:?}.exe"), exe));
        for symbol in ["atexit", "_initterm"] {
            assert!(printed.contains(&format!("Symbol: {symbol} ")), "{level:?}: {printed}");
        }
    }
}

/// The sections of `.CRT$X...` of an object, as `llvm-readobj` reads them:
/// name, characteristics, size, and the relocations (type and symbol) in
/// their order, the sections of one name merged (clang writes one for each
/// function), sorted by name.
fn structor_sections(object: &Path) -> Vec<(String, String, u64, Vec<String>)> {
    let out = Command::new("llvm-readobj").args(["--sections", "--relocations"]).arg(object).output().unwrap();
    assert!(out.status.success(), "llvm-readobj: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found: Vec<(String, String, u64, Vec<String>)> = vec![];
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(name) = line.strip_prefix("Name: ").filter(|n| n.starts_with(".CRT$X")) else { continue };
        let name = name.split(' ').next().unwrap().to_string();
        let (mut size, mut flags) = (0, String::new());
        for line in lines.by_ref() {
            if let Some(s) = line.strip_prefix("RawDataSize: ") {
                size = s.parse().unwrap();
            } else if let Some(c) = line.strip_prefix("Characteristics [ ") {
                flags = c.to_string();
                break;
            }
        }
        found.push((name, flags, size, vec![]));
    }
    // The relocations, by section: `Section (n) name {`, then one per line,
    // with those of the first section of the name.
    let mut current: Option<usize> = None;
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Section (") {
            let name = rest.split(' ').nth(1).unwrap_or("");
            current = found.iter().position(|f| f.0 == name);
        } else if line == "}" {
            current = None;
        } else if let Some(i) = current {
            let fields: Vec<&str> = line.split_whitespace().collect();
            found[i].3.push(format!("{} {}", fields[1], fields[2]));
        }
    }
    let mut merged: Vec<(String, String, u64, Vec<String>)> = vec![];
    for f in found {
        match merged.iter_mut().find(|m| m.0 == f.0) {
            Some(m) => {
                m.2 += f.2;
                m.3.extend(f.3);
            }
            None => merged.push(f),
        }
    }
    merged.sort_by(|a, b| a.0.cmp(&b.0));
    merged
}
