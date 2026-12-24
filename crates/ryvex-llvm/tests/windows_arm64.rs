//! LLVM IR for Windows on ARM64 (`aarch64-pc-windows-msvc`, and the triples
//! of MinGW). No machine runs it here, and wine runs no ARM64 code, so:
//!
//! - the calling convention between the importer and clang is executed
//!   under qemu, on Linux: the two sides of `abi/abi.c`, of
//!   `abi/registers.c` and of `abi/many_variable.c` (40 and 100 variable
//!   arguments of mixed types) of the tests of ryvex-c, and of
//!   `tests/linked/vectors8.c` (vectors of 8 bytes and homogeneous
//!   aggregates of vectors), one imported from the IR
//!   clang writes for `aarch64-pc-windows-msvc` (at -O0, and at -O2 with the
//!   optimizer of RYVEX) and the other compiled by clang for the same
//!   triple, in the four combinations. The code of each is that of Windows;
//!   only its container changes: the objects of RYVEX are written as ELF,
//!   without their unwinding information, and the assembly clang writes for
//!   Windows is assembled for Linux, without its directives of COFF. The
//!   program around the two sides is that of Linux, whose convention is the
//!   same for the functions without variable arguments. Whatever compiles a
//!   side, the program prints the same;
//! - the objects of the importer are linked by `lld-link /machine:arm64`
//!   with those of clang and the C library imported from `msvcrt.dll`, and
//!   every program of `tests/c` and `tests/libc` of ryvex-c that suits
//!   Windows is imported and linked by RYVEX against `msvcrt.dll`, as `ryvex
//!   ir build` does, and its object by `lld-link`: each file is read by
//!   `llvm-readobj` and `llvm-objdump`, none is run;
//! - thread-local variables (`linked/thread_locals.c`): the two sides by the
//!   importer and by clang, linked by `lld-link`, and by RYVEX; the code of
//!   these images is executed under qemu by a program of Linux
//!   (`linked/windows_threads.c`) that places the sections of an image and
//!   gives it threads as the loader of Windows would;
//! - the C++ programs that throw (`tests/cpp/exceptions`), whose IR clang++
//!   writes for `aarch64-w64-mingw32` (`invoke`, `landingpad`,
//!   `__gxx_personality_seh0`), imported and compiled with and without the
//!   optimizer of RYVEX: the functions with landing pads have in `.xdata`
//!   that handler and the language-specific data of the Itanium ABI after
//!   it, compared with what clang++ writes for the same program (the same
//!   functions have a handler, the same one; the data has the same
//!   encodings, the same type table and the same clauses for each landing
//!   pad; every call of RYVEX is in its call-site table), and every
//!   function of both objects is unwound at each of its instructions by a
//!   simulator of the unwinder of the system (see
//!   `ryvex-codegen/tests/common/windows_arm64.rs`). With the libc++ of
//!   MinGW for ARM64, the objects are linked by `lld-link`, with no symbol
//!   left undefined, and so are those of the program in two objects, one of
//!   RYVEX and one of clang++, each way. Nothing runs them;
//! - the C++ programs of `tests/cpp` and `tests/cpp/exceptions`, imported
//!   the same way, linked with libc++ both by `lld-link` and by the linker
//!   of RYVEX (`ryvex_codegen::mingw`): the two images have the same
//!   sections, directories and imports, and as many functions in `.pdata`;
//! - the panics of Rust (`tests/rust/unwind.rs`), whose IR rustc writes for
//!   `aarch64-pc-windows-gnullvm` with `rust_eh_personality`, the same way:
//!   compared with rustc's object, unwound, and linked by rustc with its
//!   standard library when the target and the library of MinGW are there.
//!   Its `abort` (`brk #0xF003`, `__fastfail` with the code in w0) is that
//!   instruction in the objects of RYVEX as in rustc's;
//! - what is refused, and how it is said (these need no tool).
//!
//! The tests that need tools are skipped, with a message, when one is
//! missing; the link by RYVEX fails instead when `CI` is set. `RYVEX_LLVM_ONLY=name` builds only the programs whose file name
//! contains `name`.

#[path = "../../ryvex-codegen/tests/common/windows_arm64.rs"]
mod unwinding;

#[path = "../../ryvex-codegen/tests/common/pe_summary.rs"]
mod pe_summary;

use ryvex_codegen::{Arch, Object, Os, Target, coff, elf, msvcrt, pe, windows};
use ryvex_ir::{Inst, Linkage, Module, Type, parse, verify};
use std::path::{Path, PathBuf};
use std::process::Command;

const MSVC: &str = "aarch64-pc-windows-msvc";

/// The levels of clang, and whether the optimizer of RYVEX runs after it.
const LEVELS: [(&str, bool); 2] = [("-O0", false), ("-O2", true)];

/// The programs of `tests/c` and `tests/libc` of ryvex-c that are not built for Windows.
const NOT_FOR_WINDOWS: [(&str, &str); 8] = [
    (
        "complex_h.c",
        "the program of clang multiplies _Complex numbers with compiler-rt, which msvcrt.dll does not have",
    ),
    ("externs.c", "uses the variables of POSIX (optind, environ)"),
    ("int128_arith.c", "the program of clang divides __int128 with compiler-rt, which msvcrt.dll does not have"),
    ("gnu_attributes.c", "uses the headers of the GNU C library and its functions of large files"),
    ("readonly.c", "writes in child processes of POSIX (fork, waitpid)"),
    ("rounding.c", "the program of clang calls trunc, round, roundeven and copysign, which msvcrt.dll does not have"),
    ("volatile.c", "waits for the signals of the timers of POSIX"),
    ("vectors.c", "clang's IR has vectors the importer refuses: of 64 bytes as arguments, of i1 in memory"),
];

/// What the importer refuses of these programs: the file, the level, and
/// what it says. Without optimization clang multiplies two `long long`
/// with a check of overflow in 65 bits. Labels are stored through a
/// parameter and given to a function. The IR of clang without optimization
/// for one conditional expression of `vla_sizeof.c` reads in both cases the
/// length computed in one of them.
const REFUSED: [(&str, &str, &str); 4] = [
    ("builtins.c", "-O0", "i65"),
    ("label_values.c", "-O0", "of a label"),
    ("label_values.c", "-O2", "of a label"),
    ("vla_sizeof.c", "-O0", "where it is not defined on every path"),
];

/// The entry of the programs `lld-link` links, as the one RYVEX gives its
/// own.
const START: &str = "
int __getmainargs(int *, char ***, char ***, int, int *);
unsigned _set_output_format(unsigned);
void exit(int);
int main(int, char **, char **);
int _fltused = 0x9875;
void start(void) {
    int argc, mode = 0;
    char **argv, **env;
    _set_output_format(1);
    __getmainargs(&argc, &argv, &env, 0, &mode);
    exit(main(argc, argv, env));
}
";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-llvm-winarm-{name}-{}", std::process::id()));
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

/// The tests of ryvex-c, whose C programs these tests compile too.
fn c_tests() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests")
}

fn target() -> Target {
    Target::new(Arch::Aarch64, Os::Windows)
}

/// A module of LLVM IR imported for Windows on ARM64; optimized by RYVEX
/// with `optimize`.
fn imported(text: &str, optimize: bool) -> Result<Module, String> {
    let mut module = ryvex_llvm::import_for(text, target()).map_err(|e| e.to_string())?.module;
    verify::module(&module).map_err(|e| format!("verify: {e}"))?;
    if optimize {
        ryvex_opt::optimize(&mut module, ryvex_opt::Level::O2);
        verify::module(&module).map_err(|e| format!("verify after the optimizer: {e}"))?;
    }
    Ok(module)
}

/// The object of an imported module, as `ryvex ir build --object` writes
/// it.
fn object(m: &Module) -> Object {
    let obj = ryvex_a64::windows::compile(m, &ryvex_a64::windows::variadic()).unwrap();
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
/// constants of `.rdata` go to `.rodata`, weak where COMDAT shares them
/// between objects (`__real@`, `__xmm@`).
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
        // The symbol that tells the linker of Windows what the object has.
        if coff || t.contains("@feat.00") {
            continue;
        }
        if let Some(name) = t.strip_prefix(".globl")
            && ["__real@", "__xmm@"].iter().any(|p| name.trim_start().trim_start_matches('"').starts_with(p))
        {
            out.push_str(&format!("\t.weak{name}\n"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Where clang finds the headers RYVEX has for Windows, and no other; what
/// it needs to link with `lld-link`.
struct Clang {
    dir: TempDir,
}

impl Clang {
    fn new(name: &str) -> Clang {
        let dir = TempDir::new(name);
        std::fs::create_dir(dir.path("include")).unwrap();
        for (name, text) in ryvex_c::builtin_headers(Os::Windows) {
            dir.write(&format!("include/{name}"), text);
        }
        Clang { dir }
    }

    /// Runs clang for a triple of Windows on ARM64 on a C file, with the
    /// headers of RYVEX. The names of POSIX the programs without a C
    /// library use are those of `msvcrt.dll`.
    fn clang(&self, triple: &str, source: &Path, out: &str, flags: &[&str], defines: &[&str]) -> PathBuf {
        let out = self.dir.path(out);
        run(Command::new("clang")
            .arg(format!("--target={triple}"))
            .args(["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w", "-Dwrite=_write"])
            .args(flags)
            .args(["-nostdinc", "-I"])
            .arg(self.dir.path("include"))
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(source)
            .arg("-o")
            .arg(&out));
        out
    }

    /// The LLVM IR clang writes for a C file.
    fn ir(&self, triple: &str, source: &Path, level: &str, defines: &[&str]) -> String {
        let ll = self.clang(triple, source, "program.ll", &[level, "-S", "-emit-llvm"], defines);
        std::fs::read_to_string(ll).unwrap()
    }

    /// The entry, and import libraries for `msvcrt.dll` and `kernel32.dll`
    /// made from the tables of RYVEX.
    fn for_linking(&self) {
        let mut def = format!("LIBRARY {}\nEXPORTS\n", msvcrt::DLL);
        for f in msvcrt::functions() {
            def += &format!("{f}\n");
        }
        for v in msvcrt::variables() {
            def += &format!("{v} DATA\n");
        }
        let def = self.dir.write("msvcrt.def", def);
        run(Command::new("llvm-dlltool")
            .args(["-m", "arm64", "-d"])
            .arg(def)
            .arg("-l")
            .arg(self.dir.path("msvcrt.lib")));
        let def = format!("LIBRARY {}\nEXPORTS\n{}\n", windows::KERNEL32, windows::KERNEL32_FUNCTIONS.join("\n"));
        let def = self.dir.write("kernel32.def", def);
        run(Command::new("llvm-dlltool")
            .args(["-m", "arm64", "-d"])
            .arg(def)
            .arg("-l")
            .arg(self.dir.path("kernel32.lib")));
        let start = self.dir.write("start.c", START);
        self.clang(MSVC, &start, "start.obj", &["-O1", "-c"], &[]);
    }

    /// Links objects with `lld-link`, the entry and the C library: every
    /// symbol must be found.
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

/// What the Linux side of the programs runs on: the entry, `write`, `exit`,
/// `memcpy` and the like.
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
    let mut obj = ryvex_codegen::Backend::compile(&ryvex_a64::A64, &system).unwrap();
    for f in &mut obj.functions {
        f.linkage = Linkage::Export;
    }
    obj.functions.insert(0, ryvex_a64::start(true));
    elf::write_object(&obj).unwrap()
}

/// The program around the two sides, for Linux, by ryvex-c.
fn bare_support() -> Vec<u8> {
    let options = ryvex_c::Options::for_target(Target::new(Arch::Aarch64, Os::Linux), ryvex_c::Level::O0);
    let c = ryvex_c::compile(&c_tests().join("abi/bare_support.c"), &options).unwrap();
    elf::write_object(&ryvex_codegen::Backend::compile(&ryvex_a64::A64, &c).unwrap()).unwrap()
}

/// One side of a file by clang for Windows on ARM64, as an ELF object.
fn by_clang(dir: &TempDir, path: &Path, name: &str, defines: &[&str]) -> Vec<u8> {
    let s = dir.path(&format!("{name}.s"));
    run(Command::new("clang")
        .args(["--target=aarch64-pc-windows-msvc", "-O1", "-ffreestanding", "-fno-stack-protector"])
        .args(["-fno-jump-tables", "-w", "-S"])
        .args(defines.iter().map(|d| format!("-D{d}")))
        .arg(path)
        .arg("-o")
        .arg(&s));
    let linux = dir.write(&format!("{name}.linux.s"), assembly_for_linux(&std::fs::read_to_string(&s).unwrap()));
    let o = dir.path(&format!("{name}.o"));
    run(Command::new("clang").args(["--target=aarch64-linux-gnu", "-c"]).arg(linux).arg("-o").arg(&o));
    std::fs::read(o).unwrap()
}

/// One side of a file imported from the IR clang writes for Windows on
/// ARM64, as an ELF object.
fn by_ryvex(dir: &TempDir, path: &Path, level: &str, optimize: bool, defines: &[&str]) -> Vec<u8> {
    let ll = dir.path("side.ll");
    run(Command::new("clang")
        .args(["--target=aarch64-pc-windows-msvc", level, "-ffreestanding", "-fno-stack-protector"])
        .args(["-w", "-S", "-emit-llvm"])
        .args(defines.iter().map(|d| format!("-D{d}")))
        .arg(path)
        .arg("-o")
        .arg(&ll));
    let module = imported(&std::fs::read_to_string(&ll).unwrap(), optimize)
        .unwrap_or_else(|e| panic!("{} at {level} {defines:?}: {e}", path.display()));
    as_elf(object(&module))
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
    if ryvex { "the importer" } else { "clang" }
}

/// The sides of the files of the convention: `long double` is a `double`
/// on Windows on ARM64 for both compilers; clang does not split a
/// structure between x7 and the stack, which its own functions with
/// variable arguments expect (see `abi.c`).
const SIDES: [&[&str]; 2] = [&["SIDE_A", "WIDE=double", "NO_SPLIT"], &["WIDE=double", "NO_SPLIT"]];

/// The two sides of a file by clang and by the importer, in the four
/// combinations; the number of checks of a run.
fn both_ways(path: &Path, least: usize) -> usize {
    let file = path.file_name().unwrap().to_string_lossy().into_owned();
    let dir = TempDir::new(&format!("qemu-{file}"));
    let (system, support) = (system(), bare_support());
    let by_clang = [0, 1].map(|i| by_clang(&dir, path, &format!("side{i}"), SIDES[i]));
    let (wanted, status) = run_qemu(&dir, "cc", &[&system, &support, &by_clang[0], &by_clang[1]]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{file}: {lines} lines:\n{wanted}");
    assert_eq!(status, Some((lines % 100 + 1) as i32), "{file}");
    for (level, optimize) in LEVELS {
        let by_ryvex = SIDES.map(|defines| by_ryvex(&dir, path, level, optimize, defines));
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
            let name = format!("{level}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let (got, code) = run_qemu(&dir, &name, &[&system, &support, pick(a, 0), pick(b, 1)]);
            let differing: Vec<(&str, &str)> = got.lines().zip(wanted.lines()).filter(|(g, w)| g != w).collect();
            assert!(
                got == wanted,
                "{file} at {level}: side A by {}, side B by {}: {} lines for {}; got, wanted: {:?}",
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

/// The convention of Windows on ARM64 between the importer and clang,
/// executed: structures of every size and kind as arguments and results
/// (HFAs in v0 to v3, large ones through x8), scalars in registers and on
/// the stack, variable arguments (every one in an integer register or a
/// word of the stack, the named ones too, floats as their bits), lists of
/// arguments, calls through addresses and without a prototype.
#[test]
fn the_importer_and_clang_call_each_other_on_windows_on_arm64() {
    if !tools("calls between the importer and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let abi = c_tests().join("abi");
    let checks = both_ways(&abi.join("abi.c"), 600) + both_ways(&abi.join("registers.c"), 640);
    eprintln!("{checks} checks, each in both directions at -O0 and -O2");
}

/// `half` between the importer and clang (`abi/half.c`, but the variable
/// ones, on which clang 21 stops for this target), and the values and the
/// operations of `abi/half_values.c`.
#[test]
fn the_importer_and_clang_have_the_floats_of_16_bits_of_windows_on_arm64() {
    if !tools("half between the importer and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let abi = c_tests().join("abi");
    let checks = both_ways(&abi.join("half.c"), 500) + both_ways(&abi.join("half_values.c"), 20);
    eprintln!("{checks} checks of half, each in both directions at -O0 and -O2");
}

/// Vectors of 8 bytes in `d` registers and homogeneous aggregates of
/// vectors in vector registers, as AAPCS64 places them and Windows on
/// ARM64 too for the functions without variable arguments
/// (`tests/linked/vectors8.c` of the importer, without its function with
/// variable arguments, which clang calls and reads differently there).
#[test]
fn the_importer_and_clang_pass_short_vectors_on_windows_on_arm64() {
    if !tools("short vectors between the importer and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked/vectors8.c");
    let checks = both_ways(&vectors, 188);
    eprintln!("{checks} checks of short vectors, each in both directions at -O0 and -O2");
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types, most on the stack, after named parameters some of which are on
/// the stack too (`abi/many_variable.c`): the function saves x0 to x7
/// right below its arguments on the stack and reads as many as it was
/// given.
#[test]
fn the_importer_and_clang_pass_many_variable_arguments_on_windows_on_arm64() {
    if !tools("many variable arguments between the importer and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let checks = both_ways(&c_tests().join("abi/many_variable.c"), 52);
    eprintln!("{checks} checks of many variable arguments, each in both directions at -O0 and -O2");
}

/// More of the functions with variable arguments, as clang writes them for
/// Windows on ARM64: `__int128`s (at an even register, or at a multiple of
/// 16 bytes of the stack, where clang's `va_arg` finds them too), named
/// floats in integer registers, structures of floats as integers, large
/// structures through an address and returned through x8, calls to a
/// function of the same file and through an address.
const VARIABLE: &str = r#"
#include <stdarg.h>
#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif
typedef unsigned long long u64;
void check(u64 value);
struct f3 { float a, b, c; };
struct d4 { double a, b, c, d; };
struct big { long long a, b, c; };
typedef u64 (*named_function)(float, double, int, ...);
u64 THEIRS(wide)(int, ...);
u64 THEIRS(named)(float, double, int, ...);
struct d4 THEIRS(hfa)(struct f3, double, struct d4);
named_function THEIRS(pick)(void);
struct big THEIRS(made)(double, ...);

u64 MINE(wide)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    for (int i = 0; i < n; i++) {
        h = h * 31 + (u64)va_arg(ap, int);
        __int128 x = va_arg(ap, __int128);
        h = h * 31 + (u64)x + (u64)(x >> 64) * 7;
        h = h * 31 + (u64)(long long)(va_arg(ap, double) * 4);
    }
    va_end(ap);
    return h;
}

u64 MINE(named)(float f, double d, int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)(long long)(f * 8) * 31 + (u64)(long long)(d * 8) + (u64)n;
    struct f3 s = va_arg(ap, struct f3);
    h = h * 31 + (u64)(long long)((s.a + s.b * 2 + s.c * 3) * 4);
    struct d4 q = va_arg(ap, struct d4);
    h = h * 31 + (u64)(long long)((q.a + q.b * 2 + q.c * 3 + q.d * 4) * 4);
    h = h * 31 + (u64)(long long)(va_arg(ap, double) * 16);
    struct big b = va_arg(ap, struct big);
    h = h * 31 + (u64)(b.a + b.b * 2 + b.c * 3);
    h = h * 31 + (u64)va_arg(ap, long long);
    va_end(ap);
    return h;
}

struct d4 MINE(hfa)(struct f3 s, double d, struct d4 q) {
    struct d4 r = {s.a + d, s.b + q.b, s.c * q.c, q.d - d};
    return r;
}

named_function MINE(pick)(void) { return MINE(named); }

struct big MINE(made)(double d, ...) {
    va_list ap;
    va_start(ap, d);
    struct big b;
    b.a = (long long)(d * 4) + va_arg(ap, int);
    __int128 x = va_arg(ap, __int128);
    b.b = (long long)x * 3 + (long long)(x >> 64);
    b.c = (long long)(va_arg(ap, double) * 8);
    va_end(ap);
    return b;
}

void MINE(run)(long long k) {
    double half = (double)k / 2;
    __int128 big = ((__int128)(k * 3) << 64) | (unsigned long long)(k * 5);
    check(THEIRS(wide)(0));
    check(THEIRS(wide)(1, (int)k, big, half));
    check(THEIRS(wide)(3, (int)k, big, half, (int)k + 1, big + 1, half + 1, (int)k + 2, big - 1, half + 2));
    check(MINE(wide)(2, (int)k, big, half, (int)k + 1, big * 3, half - 1));
    struct f3 s = {(float)k, (float)k / 4, 1.5f};
    struct d4 q = {half, half + 1, half * 3, -half};
    struct big b = {k, k * 7, -k};
    check(THEIRS(named)((float)k / 8, half, 7, s, q, half + 0.25, b, k - 11));
    check(THEIRS(pick)()((float)k, -half, -1, s, q, half, b, k));
    check(MINE(named)(1.5f, half, 2, s, q, half, b, k));
    struct big m = THEIRS(made)(half, (int)k, big, half * 3);
    check((u64)(m.a + m.b * 5 + m.c * 7));
    struct d4 r = THEIRS(hfa)(s, half, q);
    check((u64)(long long)((r.a + r.b * 2 + r.c * 3 + r.d * 4) * 8));
}
"#;

#[test]
fn the_importer_and_clang_call_functions_with_variable_arguments_on_windows_on_arm64() {
    if !tools("variable arguments between the importer and clang", &["clang", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let dir = TempDir::new("variable");
    let path = dir.write("variable_abi.c", VARIABLE);
    let checks = both_ways(&path, 18);
    eprintln!("{checks} checks of variable arguments, each in both directions at -O0 and -O2");
}

/// The objects of the importer with those of clang: `lld-link` resolves
/// every symbol of one in the other and in `msvcrt.dll`, and reads their
/// unwinding information. Then the two sides and the program around them
/// all imported, linked by RYVEX.
#[test]
fn objects_of_the_importer_link_with_those_of_clang() {
    if !tools("objects for lld-link", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let clang = Clang::new("link");
    clang.for_linking();
    let abi = c_tests().join("abi/abi.c");
    let support_c = c_tests().join("abi/windows_support.c");
    let sides = [&["SIDE_A"][..], &[]];
    let compiled = ["-O1", "-c"];
    let by_clang = [0, 1].map(|i| clang.clang(MSVC, &abi, &format!("{i}.clang.obj"), &compiled, sides[i]));
    let support = clang.clang(MSVC, &support_c, "support.obj", &compiled, &[]);
    for (level, optimize) in LEVELS {
        let modules = [0, 1].map(|i| {
            imported(&clang.ir(MSVC, &abi, level, sides[i]), optimize)
                .unwrap_or_else(|e| panic!("side {i} at {level}: {e}"))
        });
        let by_ryvex = [0, 1].map(|i| {
            let bytes = ryvex_codegen::write_object(&object(&modules[i])).unwrap();
            let obj = clang.dir.write(&format!("{i}{level}.obj"), bytes);
            read(&obj);
            obj
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!("{}{}{level}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            read(&clang.link(&[pick(a, 0), pick(b, 1), support.clone()], &name));
        }
        // Everything imported, linked by RYVEX.
        let mut program = imported(&clang.ir(MSVC, &support_c, level, &[]), optimize).unwrap();
        msvcrt::add_start(&mut program).unwrap();
        let objects = [object(&program), object(&modules[0]), object(&modules[1])];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let printed = read(&clang.dir.write(&format!("ryvex{level}.exe"), exe));
        assert!(printed.contains("Name: msvcrt.dll") && printed.contains("Symbol: printf"), "{printed}");
    }
}

/// What the C library of Microsoft brings for thread-local variables: the
/// marks around their first values, the index and the directory.
const TLS_SUPPORT: &str = r#"
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
unsigned _tls_index;
__declspec(allocate(".tls")) char _tls_start;
__declspec(allocate(".tls$ZZZ")) char _tls_end;
const struct {
    void *start, *end, *index, *functions;
    unsigned zeros, flags;
} _tls_used = {&_tls_start, &_tls_end, &_tls_index, 0, 0, 0};
/* What `main` calls first for MinGW. */
void __main(void) {}
"#;

/// Thread-local variables, defined and reached by both sides, in images of
/// `lld-link` and of RYVEX: their code is executed under qemu, for three
/// threads.
#[test]
fn thread_local_variables_are_those_of_clang() {
    if !tools("thread-local variables", &["clang", "lld-link", "llvm-dlltool", "ld.lld", "qemu-aarch64"]) {
        return;
    }
    let linked = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked");
    let path = linked.join("thread_locals.c");
    let clang = Clang::new("thread-locals");
    let loader = clang.dir.path("loader");
    run(Command::new("clang")
        .args(["--target=aarch64-linux-gnu", "-O1", "-ffreestanding", "-ffixed-x18", "-nostdlib", "-static"])
        .args(["-fno-stack-protector", "-fuse-ld=lld", "-w"])
        .arg(linked.join("windows_threads.c"))
        .arg("-o")
        .arg(&loader));
    let execute = |exe: &Path| {
        let input = std::fs::File::open(exe).unwrap();
        let out = Command::new("qemu-aarch64").arg(&loader).stdin(input).output().unwrap();
        assert!(out.status.success(), "{}: {:?}", exe.display(), out.status);
        String::from_utf8(out.stdout).unwrap()
    };
    let link = |objects: &[PathBuf]| {
        let exe = clang.dir.path("threads.exe");
        let mut cmd = Command::new("lld-link");
        cmd.args(["/nologo", "/subsystem:console", "/entry:probe", "/nodefaultlib", "/machine:arm64"]);
        cmd.arg(format!("/out:{}", exe.display())).args(objects);
        run(&mut cmd);
        execute(&exe)
    };
    let support = clang.dir.write("tls.c", TLS_SUPPORT);
    let support = clang.clang(MSVC, &support, "tls.obj", &["-O1", "-c"], &[]);
    let sides = [&["BARE", "SIDE_A"][..], &["BARE"]];
    for triple in [MSVC, MINGW] {
        let by_clang = [0, 1].map(|i| clang.clang(triple, &path, &format!("{i}.clang.obj"), &["-O1", "-c"], sides[i]));
        let want = link(&[by_clang[0].clone(), by_clang[1].clone(), support.clone()]);
        assert_eq!(want.lines().collect::<std::collections::HashSet<_>>().len(), 4, "{want}");
        for (level, optimize) in LEVELS {
            let objects = [0, 1].map(|i| {
                let module = imported(&clang.ir(triple, &path, level, sides[i]), optimize);
                object(&module.unwrap_or_else(|e| panic!("side {i} at {level}: {e}")))
            });
            let by_ryvex = [0, 1].map(|i| {
                clang.dir.write(&format!("{i}{level}.obj"), ryvex_codegen::write_object(&objects[i]).unwrap())
            });
            for (a, b) in [(&by_ryvex, &by_clang), (&by_clang, &by_ryvex), (&by_ryvex, &by_ryvex)] {
                let got = link(&[a[0].clone(), b[1].clone(), support.clone()]);
                assert_eq!(got, want, "{triple} {level}: {a:?} {b:?}");
            }
            let exe = pe::link_executable_with(&objects, "probe", &[]).unwrap();
            assert_eq!(execute(&clang.dir.write("ryvex.exe", exe)), want, "{triple} {level}: linked by RYVEX");
        }
    }
}

/// The C files of directories of the tests of ryvex-c, sorted.
fn sources(dirs: &[&str]) -> Vec<PathBuf> {
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut all = vec![];
    for dir in dirs {
        let mut found: Vec<PathBuf> = std::fs::read_dir(c_tests().join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "c"))
            .filter(|p| !NOT_FOR_WINDOWS.iter().any(|(name, _)| p.ends_with(name)))
            .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
            .collect();
        found.sort();
        all.extend(found);
    }
    all
}

/// Every C program of the tests of ryvex-c that suits Windows, imported
/// from the IR of clang at -O0 and -O2: linked by RYVEX against
/// `msvcrt.dll` as `ryvex ir build` does, and its object by `lld-link` with
/// the entry of clang, no symbol left undefined. Read, not run.
#[test]
fn programs_are_imported_and_linked_for_windows_on_arm64() {
    if !tools("programs for Windows on ARM64", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let clang = Clang::new("programs");
    clang.for_linking();
    let (mut builds, mut refused) = (0, 0);
    for path in sources(&["c", "windows/c", "libc"]) {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        for (level, optimize) in LEVELS {
            let module = match imported(&clang.ir(MSVC, &path, level, &[]), optimize) {
                Ok(m) => m,
                Err(e) => {
                    match REFUSED.iter().find(|(f, l, _)| *f == file && *l == level) {
                        Some((_, _, what)) if e.contains(what) => refused += 1,
                        _ => panic!("{file} at {level}: {e}"),
                    }
                    continue;
                }
            };
            let exe = ryvex_a64::windows::compile_c_executable(&module, &[])
                .unwrap_or_else(|e| panic!("{file} at {level}: {e}"));
            let printed = read(&clang.dir.write(&format!("{stem}{level}.exe"), exe));
            assert!(printed.contains("Name: msvcrt.dll"), "{file}: {printed}");
            let obj = ryvex_codegen::write_object(&object(&module)).unwrap();
            let obj = clang.dir.write(&format!("{stem}{level}.obj"), obj);
            read(&clang.link(&[obj], &format!("{stem}{level}-lld.exe")));
            builds += 1;
        }
    }
    if std::env::var("RYVEX_LLVM_ONLY").is_err() {
        assert!(builds >= 80 && refused == REFUSED.len(), "{builds} builds, {refused} refused");
    }
    eprintln!("{builds} programs imported and linked twice");
}

/// The triples of MinGW name the same convention, where `long double` is a
/// `double` too: the programs of the C library are imported and linked.
#[test]
fn the_triples_of_mingw_for_arm64_are_read() {
    for triple in ["aarch64-w64-windows-gnu", "aarch64-pc-windows-gnu", "aarch64-w64-mingw32", "arm64-pc-windows-msvc"]
    {
        assert_eq!(ryvex_llvm::triple_target(triple), Some(target()), "{triple}");
        // Those of MinGW (and rustc's gnullvm) name its run-time, which
        // `ryvex ir build` links a program that unwinds with.
        assert_eq!(ryvex_codegen::mingw::sysroot::is_mingw_triple(triple), !triple.ends_with("msvc"), "{triple}");
    }
    assert!(ryvex_codegen::mingw::sysroot::is_mingw_triple("aarch64-pc-windows-gnullvm"));
    if !tools("the triples of MinGW", &["clang", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let clang = Clang::new("mingw");
    for triple in ["aarch64-w64-windows-gnu", "aarch64-w64-mingw32"] {
        for name in ["stdio_h", "stdlib_h", "math_h", "long_double"] {
            let path = c_tests().join(format!("libc/{name}.c"));
            let module = imported(&clang.ir(triple, &path, "-O2", &[]), true)
                .unwrap_or_else(|e| panic!("{name} for {triple}: {e}"));
            let exe = ryvex_a64::windows::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
            read(&clang.dir.write(&format!("{name}-{triple}.exe"), exe));
        }
    }
}

/// The calls of a module, by name: the types of their arguments.
fn calls(m: &Module, function: &str, callee: &str) -> Vec<Vec<Type>> {
    let f = m.function(function).unwrap();
    f.insts
        .iter()
        .filter_map(|i| match &i.inst {
            Inst::Call(name, args, _) if name == callee => Some(args.iter().map(|&a| f.ty(a).unwrap()).collect()),
            _ => None,
        })
        .collect()
}

/// What the IR of a function with variable arguments becomes: every
/// argument of a call to one in an integer, floats as their bits; such a
/// function takes its named floats so, and its variable arguments in the
/// registers left, then reads those of the stack. The address of a large
/// result stays the `sret` argument, in x8; an `inreg` one is a pointer
/// like the others.
#[test]
fn functions_with_variable_arguments_take_integers() {
    let text = "
target datalayout = \"e-m:w-p270:32:32-p271:32:32-p272:64:64-p:64:64-i32:32-i64:64-i128:128-n32:64-S128-Fn32\"
target triple = \"aarch64-pc-windows-msvc19.33.0\"
%struct.big = type { i64, i64, i64 }
declare i32 @printf(ptr, ...)
declare void @take(i32, double, float, ...)
declare void @made(ptr sret(%struct.big))
declare void @method(ptr inreg sret(%struct.big))
define double @named(double %d, ...) {
  ret double %d
}
define void @caller(ptr %s, double %d, float %f) {
  %1 = call i32 (ptr, ...) @printf(ptr %s, double %d, i32 3, [2 x i64] [i64 1, i64 2])
  call void (i32, double, float, ...) @take(i32 1, double %d, float %f, double %d, float %f)
  %b = alloca %struct.big
  call void @made(ptr sret(%struct.big) %b)
  call void @method(ptr inreg sret(%struct.big) %b)
  ret void
}
";
    let m = imported(text, false).unwrap();
    let ints = |n: usize| -> Vec<Type> { vec![Type::I64; n] };
    assert_eq!(calls(&m, "caller", "printf"), [[vec![Type::Ptr], ints(1), vec![Type::I32], ints(2)].concat()]);
    assert_eq!(calls(&m, "caller", "take"), [[vec![Type::I32], ints(4)].concat()]);
    // A named double in x0, then x1 to x7, saved right below the words of
    // the stack, which it reads from their address.
    let named = m.function("named").unwrap();
    assert_eq!(named.params, ints(8));
    assert_eq!(named.stack_args(), Some(56));
    let f = m.function("caller").unwrap();
    let sret: Vec<bool> = f
        .insts
        .iter()
        .filter_map(|i| match &i.inst {
            Inst::Call(name, _, sret) if name == "made" || name == "method" => Some(*sret),
            _ => None,
        })
        .collect();
    assert_eq!(sret, [true, false]);
}

/// What a module for Windows on ARM64 is refused for, and how it is said.
#[test]
fn what_is_refused_says_why() {
    // Division of an `i128`, and its conversions to floats, are functions
    // of a compiler's library, which a program linked with msvcrt.dll does
    // not have.
    let division = "
target triple = \"aarch64-pc-windows-msvc\"
define i64 @third(ptr %x) {
  %v = load i128, ptr %x
  %q = sdiv i128 %v, 3
  %r = trunc i128 %q to i64
  ret i64 %r
}
";
    let e = imported(division, false).expect_err("__divti3");
    assert!(e.contains("calls @__divti3 of a compiler's library, which a Windows program does not have"), "{e}");
    let float = "
target triple = \"aarch64-pc-windows-msvc\"
define double @wide(i128 %x) {
  %f = sitofp i128 %x to double
  ret double %f
}
";
    let e = imported(float, false).expect_err("__floattidf");
    assert!(e.contains("calls @__floattidf of a compiler's library"), "{e}");
    // An `i128` alone is in two registers, as clang passes it.
    let pair = "
target triple = \"aarch64-pc-windows-msvc\"
define i128 @twice(i128 %x) {
  %r = add i128 %x, %x
  ret i128 %r
}
";
    let m = imported(pair, true).unwrap();
    assert_eq!(m.function("twice").unwrap().params, [Type::I64, Type::I64]);
    // The exceptions of Windows (funclets, which SEH uses too) are refused
    // by the importer; the Itanium ones of DWARF by the code generation,
    // which compiles those of MinGW (see `cpp_exceptions_for_windows_on_arm64`).
    let funclets = "
target triple = \"aarch64-pc-windows-msvc\"
declare i32 @__CxxFrameHandler3(...)
declare void @may_throw()
define i32 @main() personality ptr @__CxxFrameHandler3 {
entry:
  invoke void @may_throw() to label %done unwind label %dispatch
dispatch:
  %cs = catchswitch within none [label %handler] unwind to caller
handler:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  catchret from %cp to label %done
done:
  ret i32 0
}
";
    let e = imported(funclets, false).expect_err("funclets");
    assert!(e.contains("are compiled for x86-64 Windows only, not for aarch64-windows"), "{e}");
    let itanium = "
target triple = \"aarch64-pc-windows-msvc\"
declare i32 @__gxx_personality_v0(...)
declare void @may_throw()
define i32 @main() personality ptr @__gxx_personality_v0 {
entry:
  invoke void @may_throw() to label %done unwind label %pad
pad:
  %lp = landingpad { ptr, i32 } cleanup
  ret i32 1
done:
  ret i32 0
}
";
    let m = imported(itanium, false).unwrap();
    let e = ryvex_a64::windows::compile(&m, &ryvex_a64::windows::variadic()).map(|_| ()).expect_err("unwinding");
    assert!(e.0.contains("the personality @__gxx_personality_v0 is not a handler of the exceptions of Windows"), "{e}");
    let m = imported(&itanium.replace("__gxx_personality_v0", "__gxx_personality_seh0"), false).unwrap();
    let obj = object(&m);
    let main = unwinding::functions(&ryvex_codegen::write_object(&obj).unwrap()).remove(0);
    assert_eq!((main.name.as_str(), main.handler()), ("main", Some("__gxx_personality_seh0")));
    // A module is imported for the system it was compiled for.
    let small = "
target triple = \"aarch64-pc-windows-msvc\"
define i32 @main() {
  ret i32 0
}
";
    assert!(imported(small, true).is_ok());
    let e = ryvex_llvm::import_for(small, Target::new(Arch::Aarch64, Os::Linux)).map(|_| ()).expect_err("for Linux");
    assert!(e.to_string().contains("its calling conventions are not those of aarch64-linux"), "{e}");
}

/// `__fastfail` in inline assembly, as the standard library of Rust writes
/// it for Windows on ARM64, is its instruction, the code in w0; so is
/// another `brk`, that the assembler of RYVEX encodes, and this one for
/// another system.
#[test]
fn fastfail_is_its_instruction() {
    let abort = |triple: &str, asm: &str, constraints: &str| {
        format!(
            "
target triple = \"{triple}\"
define void @abort_now() {{
  call void asm sideeffect \"{asm}\", \"{constraints}\"(i32 7)
  unreachable
}}
"
        )
    };
    let gnullvm = "aarch64-pc-windows-gnullvm";
    for (asm, constraints) in [("brk 0xF003", "{w0},~{cc},~{memory}"), ("brk #0xf003", "{x0}")] {
        let m = imported(&abort(gnullvm, asm, constraints), false).unwrap();
        assert_eq!(calls(&m, "abort_now", ryvex_codegen::windows::FASTFAIL), [vec![Type::I32]]);
        let obj = object(&m);
        let code = &obj.functions.iter().find(|f| f.name == "abort_now").unwrap().code;
        // mov w0, #7 (or x0), then brk #0xF003; no call.
        assert!(has_word(code, FASTFAIL_WORD), "{code:x?}");
        assert!(obj.functions.iter().all(|f| f.relocs.iter().all(|r| r.symbol != "__fastfail")));
    }
    for (asm, constraints, word) in [("brk 0xF000", "{w0}", 0xd43e_0000), ("brk 0xF003", "{w1}", FASTFAIL_WORD)] {
        let m = imported(&abort(gnullvm, asm, constraints), false).unwrap();
        assert!(calls(&m, "abort_now", ryvex_codegen::windows::FASTFAIL).is_empty());
        let obj = object(&m);
        assert!(has_word(&obj.functions[0].code, word), "{asm}: {:x?}", obj.functions[0].code);
    }
    let e = imported(&abort(gnullvm, "udf 0", ""), false).expect_err("an argument for no constraint");
    assert!(e.contains("inline assembly is not supported"), "{e}");
    let linux = abort("aarch64-unknown-linux-gnu", "brk 0xF003", "{w0}");
    let m = ryvex_llvm::import_for(&linux, Target::new(Arch::Aarch64, Os::Linux)).unwrap().module;
    assert!(calls(&m, "abort_now", ryvex_codegen::windows::FASTFAIL).is_empty());
}

/// The triple of MinGW for ARM64.
const MINGW: &str = "aarch64-w64-mingw32";

/// The C++ programs that throw, of the tests of exceptions.
fn cpp_exceptions() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cpp/exceptions")
}

/// The flags a program asks for in its first line: `// flags: -std=c++14`.
fn flags_of(src: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(src).unwrap();
    let first = text.lines().next().unwrap_or("");
    first.strip_prefix("// flags:").map(|f| f.split_whitespace().map(String::from).collect()).unwrap_or_default()
}

/// The C++ library of MinGW-w64 for ARM64 and what a program needs with it:
/// libc++ (libc++abi and libunwind in it), the C run-time and the headers of
/// mingw-w64, the builtins of compiler-rt. Those of the packages of MSYS2
/// for `clangarm64` (`mingw-w64-clang-aarch64-libc++`, `-libunwind`,
/// `-headers-git`, `-crt-git`, `-compiler-rt`), unpacked as the root of
/// that environment is (`include`, `lib`), at
/// `$RYVEX_CROSS_ROOT/usr/aarch64-w64-mingw32` or `/usr/aarch64-w64-mingw32`.
struct Mingw {
    root: PathBuf,
    builtins: PathBuf,
    /// `alloca.h`, which MinGW does not have: its `alloca` is in
    /// `<malloc.h>`.
    include: PathBuf,
}

impl Mingw {
    fn find(dir: &TempDir) -> Option<Mingw> {
        let base = std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into());
        let root = Path::new(&base).join("usr").join(MINGW);
        let lib = root.join("lib");
        let have = ["include/c++/v1/exception", "lib/libc++.a", "lib/crt2.o", "lib/libmingwex.a"];
        if let Some(missing) = have.iter().find(|f| !root.join(f).exists()) {
            eprintln!("no {} for {MINGW}: not linked (the libc++ of MSYS2's clangarm64, or RYVEX_CROSS_ROOT)", missing);
            return None;
        }
        let clang = std::fs::read_dir(lib.join("clang")).ok()?;
        let builtins =
            clang.map(|e| e.unwrap().path().join("lib/windows/libclang_rt.builtins-aarch64.a")).find(|p| p.exists())?;
        let include = dir.path("include");
        std::fs::create_dir_all(&include).unwrap();
        std::fs::write(include.join("alloca.h"), "#include <malloc.h>\n").unwrap();
        Some(Mingw { root, builtins, include })
    }

    /// The flags of clang++ for the library.
    fn flags(&self) -> Vec<String> {
        let sysroot = format!("--sysroot={}", self.root.display());
        let include = format!("-I{}", self.include.display());
        // The libc++ of MSYS2 warns of any clang older than its own.
        vec![sysroot, "-stdlib=libc++".into(), "-Wno-#warnings".into(), include]
    }

    /// The files of a link with the C++ library of MinGW, in the order
    /// clang++'s driver of MinGW gives them: the C run-time, the objects,
    /// the libraries.
    fn files(&self, objects: &[&Path]) -> Vec<PathBuf> {
        let lib = self.root.join("lib");
        let mut files = vec![lib.join("crt2.o"), lib.join("crtbegin.o")];
        files.extend(objects.iter().map(|o| o.to_path_buf()));
        files.extend([lib.join("libc++.a"), lib.join("libmingw32.a"), self.builtins.clone()]);
        for l in ["unwind", "moldname", "mingwex", "msvcrt", "advapi32", "shell32", "user32", "kernel32"] {
            files.push(lib.join(format!("lib{l}.a")));
        }
        files.push(lib.join("crtend.o"));
        files
    }

    /// `lld-link` as clang++'s driver of MinGW runs it.
    fn lld_link(&self, files: &[PathBuf], exe: &Path) -> Command {
        let mut cmd = Command::new("lld-link");
        cmd.args(["-lldmingw", "-machine:arm64", "-subsystem:console", "-auto-import", "-runtime-pseudo-reloc"]);
        cmd.args(["-alternatename:__image_base__=__ImageBase", "-nologo"]);
        cmd.arg(format!("-out:{}", exe.display())).args(files);
        cmd
    }

    /// Links objects with the C++ library of MinGW, as clang++'s driver of
    /// MinGW does, by `lld-link`: every symbol must be found.
    fn link(&self, objects: &[&Path], exe: &Path) {
        // The symbols are kept, as the driver of MinGW keeps them, so that
        // llvm-readobj names the handlers.
        run(self.lld_link(&self.files(objects), exe).arg("-debug:dwarf"));
    }

    /// Links objects with the C++ library of MinGW by RYVEX
    /// ([`ryvex_codegen::mingw`]).
    fn link_ryvex(&self, objects: &[&Path], exe: &Path) -> Result<ryvex_codegen::mingw::Linked, String> {
        let files = self.files(objects);
        let bytes: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
        let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
        let inputs: Vec<ryvex_codegen::mingw::Input> =
            names.iter().zip(&bytes).map(|(name, bytes)| ryvex_codegen::mingw::Input { name, bytes }).collect();
        let linked = ryvex_codegen::mingw::link(&inputs, &Default::default()).map_err(|e| e.0)?;
        std::fs::write(exe, &linked.image).unwrap();
        Ok(linked)
    }
}

/// Runs clang++ for MinGW on ARM64 on a program of the tests: its flags,
/// then those of the library if there is one, then `args`.
fn clang_mingw(mingw: Option<&Mingw>, src: &Path, args: &[&str]) {
    let mut cmd = Command::new("clang++");
    cmd.arg(format!("--target={MINGW}")).arg("-fno-stack-protector");
    if let Some(m) = mingw {
        cmd.args(m.flags());
    }
    cmd.args(flags_of(src)).arg(src).args(args);
    run(&mut cmd);
}

/// The IR of a program by clang++ for MinGW on ARM64, imported as it is
/// and optimized by RYVEX.
fn import_mingw(mingw: Option<&Mingw>, dir: &TempDir, src: &Path, level: &str) -> Result<[Module; 2], String> {
    let ll = dir.path("program.ll");
    clang_mingw(mingw, src, &[level, "-S", "-emit-llvm", "-o", ll.to_str().unwrap()]);
    let text = std::fs::read_to_string(&ll).unwrap();
    Ok([imported(&text, false)?, imported(&text, true)?])
}

/// Every function of an object unwound by the simulator at each of its
/// instructions; the number of instructions.
fn walk_all(who: &str, functions: &[unwinding::Function]) -> Result<u32, String> {
    let mut n = 0;
    for f in functions {
        n += unwinding::walk(f).map_err(|e| format!("{who}: {e}"))?.instructions;
    }
    Ok(n)
}

/// What the tests of the C++ programs counted.
#[derive(Default, Debug)]
struct Counts {
    objects: usize,
    handlers: usize,
    compared: usize,
    /// Handlers of RYVEX without its optimizer that clang++ does not write.
    kept: usize,
    instructions: u32,
    linked: usize,
}

/// The functions of an object that have a handler, and its name.
fn handled(all: &[unwinding::Function]) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> =
        all.iter().filter_map(|f| Some((f.name.clone(), f.handler()?.to_string()))).collect();
    h.sort();
    h
}

/// The objects of RYVEX for a module, imported as it is and optimized,
/// against the object `who` (clang++ or rustc) wrote from the same IR:
/// every function unwound by the simulator; the handler `personality` for
/// the functions with landing pads and for no other; every call in the
/// call-site table; without the optimizer, the same functions with a
/// handler as `who`, and the same data for each. `link` links an object
/// into an executable, when it can, whose handlers `llvm-readobj` must
/// name.
#[allow(clippy::too_many_arguments)]
fn compare_objects(
    who: &str,
    personality: &str,
    theirs: &[unwinding::Function],
    modules: &[Module; 2],
    dir: &TempDir,
    stem: &str,
    n: &mut Counts,
    link: &dyn Fn(&Path, &Path) -> bool,
) -> Result<(), String> {
    if handled(theirs).is_empty() {
        return Err(format!("{who} wrote no handler"));
    }
    let mut extra = vec![];
    for (what, m) in [("", &modules[0]), ("-opt", &modules[1])] {
        let obj = object(m);
        let file = ryvex_codegen::write_object(&obj).map_err(|e| e.0)?;
        let o = dir.write(&format!("{stem}{what}.obj"), &file);
        read(&o);
        let ours = unwinding::functions(&file);
        if ours.len() != m.functions.len() {
            return Err(format!("RYVEX{what}: {} entries for {} functions", ours.len(), m.functions.len()));
        }
        n.instructions += walk_all(&format!("RYVEX{what}"), &ours)?;
        n.objects += 1;
        // The handler for the functions with landing pads and for no other.
        let landing = |f: &&ryvex_ir::Function| f.blocks.iter().any(|b| matches!(b.term, ryvex_ir::Term::Invoke(..)));
        let mut want: Vec<(String, String)> =
            m.functions.iter().filter(landing).map(|f| (f.name.clone(), personality.into())).collect();
        want.sort();
        let got = handled(&ours);
        if got != want {
            return Err(format!("RYVEX{what}: handlers {got:?}, want {want:?}"));
        }
        for f in &ours {
            let unwinding::Info::Full(record) = &f.info else { continue };
            if record.handler.is_none() {
                continue;
            }
            n.handlers += 1;
            let lsda = unwinding::lsda(record).map_err(|e| format!("RYVEX{what} {}: {e}", f.name))?;
            let uncovered = unwinding::uncovered_calls(f, &lsda);
            if !uncovered.is_empty() {
                return Err(format!("RYVEX{what} {}: calls out of the call-site table at {uncovered:x?}", f.name));
            }
            // The functions of `who` are those of the module as imported.
            if !what.is_empty() {
                continue;
            }
            let theirs = theirs.iter().find(|t| t.name == f.name).ok_or(format!("{}: not in {who}'s", f.name))?;
            // A landing pad that clang++ drops at -O0 and RYVEX keeps
            // without its optimizer: that of a branch on
            // `llvm.is.constant`, false for both (libc++'s `operator[]`).
            // The optimized module must have no handler for it.
            let their_record = match &theirs.info {
                unwinding::Info::Full(r) if r.handler.is_some() => r,
                _ => {
                    extra.push(f.name.clone());
                    n.kept += 1;
                    continue;
                }
            };
            let their_lsda = unwinding::lsda(their_record).map_err(|e| format!("{who} {}: {e}", f.name))?;
            // The order of the type table is that of the first clauses of
            // RYVEX, and LLVM takes those of each landing pad backwards:
            // the same types, and the same clauses for each pad.
            let sorted = |l: &unwinding::Lsda| {
                let mut types = l.types.clone();
                types.sort();
                (l.encodings, types, l.pads.clone())
            };
            let (mine, other) = (sorted(&lsda), sorted(&their_lsda));
            if mine != other {
                return Err(format!("{}: the data of RYVEX {mine:?}, of {who} {other:?}", f.name));
            }
            n.compared += 1;
        }
        if what.is_empty() {
            let kept: Vec<(String, String)> = got.iter().filter(|(f, _)| !extra.contains(f)).cloned().collect();
            if kept != handled(theirs) {
                return Err(format!("the functions with a handler: {got:?}, {who}: {:?}", handled(theirs)));
            }
        } else if let Some((f, _)) = got.iter().find(|(f, _)| extra.contains(f)) {
            return Err(format!("RYVEX{what} {f}: a handler that {who} does not write"));
        }
        let exe = dir.path(&format!("{stem}{what}.exe"));
        if link(&o, &exe) {
            let printed = read(&exe);
            let routines = printed.matches(&format!("Routine: {personality}")).count();
            if routines < got.len() {
                return Err(format!("RYVEX{what}: {routines} handlers in the executable for {}", got.len()));
            }
            n.linked += 1;
        }
    }
    Ok(())
}

/// One program at one level: the object of clang++ and those of RYVEX, the
/// language-specific data compared, every function unwound, the objects
/// linked when the library is there.
fn cpp_program(mingw: Option<&Mingw>, dir: &TempDir, src: &Path, level: &str, n: &mut Counts) -> Result<(), String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    let modules = import_mingw(mingw, dir, src, level)?;
    let theirs_o = dir.path(&format!("{name}{level}-clang.o"));
    clang_mingw(mingw, src, &[level, "-c", "-o", theirs_o.to_str().unwrap()]);
    let theirs = unwinding::functions(&std::fs::read(&theirs_o).unwrap());
    n.instructions += walk_all("clang++", &theirs)?;
    if let Some(m) = mingw {
        m.link(&[&theirs_o], &dir.path(&format!("{name}{level}-clang.exe")));
    }
    let link = |o: &Path, exe: &Path| match mingw {
        Some(m) => {
            m.link(&[o], exe);
            true
        }
        None => false,
    };
    compare_objects("clang++", "__gxx_personality_seh0", &theirs, &modules, dir, &format!("{name}{level}"), n, &link)
}

/// The C++ programs that throw (`tests/cpp/exceptions`) for Windows on
/// ARM64, with the conventions of MinGW, at `-O0` and `-O2`, RYVEX without
/// and with its optimizer: the IR of `clang++ --target=aarch64-w64-mingw32`
/// imported and compiled, its `.xdata` and `.pdata` compared with those of
/// clang++'s object and walked by the simulator, and the objects linked by
/// `lld-link` with libc++ when it is there. Without it, only `noheader.cpp`,
/// which includes no header, is built, and nothing is linked. No program
/// runs: no machine here runs Windows on ARM64.
#[test]
fn cpp_exceptions_for_windows_on_arm64() {
    if !tools("C++ exceptions for Windows on ARM64", &["clang++", "lld-link", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let dir = TempDir::new("cpp");
    let mingw = Mingw::find(&dir);
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(cpp_exceptions())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "cpp"))
        .filter(|p| mingw.is_some() || p.ends_with("noheader.cpp"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    sources.sort();
    let mut n = Counts::default();
    let mut failures = vec![];
    for src in &sources {
        let name = src.file_name().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            match cpp_program(mingw.as_ref(), &dir, src, level, &mut n) {
                Ok(()) => eprintln!("ok   {name} {level}"),
                Err(e) => {
                    eprintln!("FAIL {name} {level}: {e}");
                    failures.push(format!("{name} {level}: {e}"));
                }
            }
        }
    }
    // A program in two objects, one of RYVEX and one of clang++, each way.
    if let Some(mingw) = mingw.as_ref().filter(|_| "cross".contains(&only)) {
        let (outer, inner) = (cpp_exceptions().join("cross/outer.cpp"), cpp_exceptions().join("cross/inner.cpp"));
        for level in ["-O0", "-O2"] {
            for (ours, theirs) in [(&outer, &inner), (&inner, &outer)] {
                let stem = ours.file_stem().unwrap().to_string_lossy().into_owned();
                let other = dir.path(&format!("{stem}{level}-other.o"));
                clang_mingw(Some(mingw), theirs, &[level, "-c", "-o", other.to_str().unwrap()]);
                let modules = import_mingw(Some(mingw), &dir, ours, level).unwrap();
                for (what, m) in [("", &modules[0]), ("-opt", &modules[1])] {
                    let file = ryvex_codegen::write_object(&object(m)).unwrap();
                    walk_all(&format!("{stem}{level}{what}"), &unwinding::functions(&file)).unwrap();
                    let o = dir.write(&format!("{stem}{level}{what}.obj"), file);
                    mingw.link(&[&o, &other], &dir.path(&format!("{stem}{level}{what}.exe")));
                    n.linked += 1;
                }
            }
        }
    }
    eprintln!("{n:?}");
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    assert!(n.handlers > 0 && n.compared > 0, "{n:?}");
    if mingw.is_some() && only.is_empty() {
        assert_eq!(n.objects, 4 * sources.len(), "{n:?}");
        assert_eq!(n.linked, n.objects + 8, "{n:?}");
    }
}

/// Whether the tests run in continuous integration, where every tool must
/// be there.
fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

/// A test that cannot run: skipped with a message, or failed in CI.
fn skip(test: &str, why: &str) {
    if in_ci() {
        panic!("{test}: {why} (CI is set: every tool must be there)");
    }
    eprintln!("{test}: {why}: skipped");
}

/// The C++ programs (`tests/cpp` and `tests/cpp/exceptions`) imported from
/// the IR of clang++ for `aarch64-w64-mingw32`, at `-O0` and `-O2`, without
/// and with the optimizer of RYVEX, compiled, and linked with libc++ both by
/// `lld-link` and by the linker of RYVEX: the two images have the same
/// sections, directories and imports, and as many functions in `.pdata`.
/// Nothing runs them.
#[test]
fn cpp_programs_of_the_importer_linked_by_ryvex() {
    let test = "C++ of the importer linked by RYVEX for Windows on ARM64";
    if let Some(missing) = ["clang++", "lld-link"].iter().find(|t| !have(t)) {
        return skip(test, &format!("no {missing}"));
    }
    let dir = TempDir::new("ryvex-link");
    let Some(mingw) = Mingw::find(&dir) else { return skip(test, "no libc++ of MinGW for ARM64") };
    // The files `ryvex ir build` and `ryvex cc` link a program of MinGW
    // with are these, in this order.
    let toolchain = ryvex_codegen::mingw::sysroot::Sysroot::find(Arch::Aarch64, Some(&mingw.root)).unwrap();
    let program = dir.path("program.obj");
    assert_eq!(toolchain.link_files(std::slice::from_ref(&program), true).unwrap(), mingw.files(&[&program]));
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut sources: Vec<PathBuf> = [cpp_exceptions(), cpp_exceptions().join("..")]
        .iter()
        .flat_map(|d| std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()))
        .filter(|p| p.extension().is_some_and(|e| e == "cpp"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    sources.sort();
    let mut failures = vec![];
    let mut compared = 0;
    for src in &sources {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut check = || -> Result<(), String> {
                let modules = import_mingw(Some(&mingw), &dir, src, level)?;
                for (what, m) in [("", &modules[0]), ("-opt", &modules[1])] {
                    let file = ryvex_codegen::write_object(&object(m)).map_err(|e| e.0)?;
                    let o = dir.write(&format!("{name}{level}{what}.obj"), file);
                    let (lld, ours) = (dir.path("lld.exe"), dir.path("ryvex.exe"));
                    run(&mut mingw.lld_link(&mingw.files(&[&o]), &lld));
                    mingw.link_ryvex(&[&o], &ours)?;
                    let (want, got) = (std::fs::read(&lld).unwrap(), std::fs::read(&ours).unwrap());
                    let (want, got) = (pe_summary::summary(&want), pe_summary::summary(&got));
                    if got != want {
                        return Err(format!("RYVEX{what}: {got:?}\nlld-link: {want:?}"));
                    }
                    compared += 1;
                }
                Ok(())
            };
            match check() {
                Ok(()) => eprintln!("ok   {name}.cpp {level}"),
                Err(e) => {
                    eprintln!("FAIL {name}.cpp {level}: {e}");
                    failures.push(format!("{name}.cpp {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    assert!(compared > 0);
    eprintln!("{compared} images linked by RYVEX, as by lld-link");
}

/// `brk #0xF003`: `__fastfail` of Windows on ARM64.
const FASTFAIL_WORD: u32 = 0xd43e_0060;

/// Whether a file has an instruction.
fn has_word(file: &[u8], word: u32) -> bool {
    file.windows(4).any(|w| w == word.to_le_bytes())
}

/// The panics of Rust for Windows on ARM64 (`aarch64-pc-windows-gnullvm`,
/// `-C panic=unwind`): rustc writes `invoke` and `landingpad` with
/// `rust_eh_personality`, as for MinGW. The IR of `tests/rust/unwind.rs`
/// at opt-level 0 and 2 is imported and compiled with and without the
/// optimizer of RYVEX, and compared with the object rustc writes as the C++
/// programs are with clang++'s; with the library of MinGW for ARM64, rustc
/// links each object with `unwind_main.rs` and its standard library
/// (`clang` with `lld` as linker). Nothing runs them. Skipped when rustc
/// has not that target.
#[test]
fn rust_panics_for_windows_on_arm64() {
    const RUST: &str = "aarch64-pc-windows-gnullvm";
    if !tools("Rust panics for Windows on ARM64", &["rustc", "clang", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let libdir = Command::new("rustc").args(["--print", "target-libdir", "--target", RUST]).output();
    let libdir = libdir.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if libdir.is_empty() || !Path::new(&libdir).is_dir() {
        eprintln!("the Rust target {RUST} is not installed: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust");
    let (library, main) = (src.join("unwind.rs"), src.join("unwind_main.rs"));
    let dir = TempDir::new("rust");
    let mingw = Mingw::find(&dir);
    let mut n = Counts::default();
    for level in ["0", "2"] {
        let opt_level = format!("opt-level={level}");
        let common =
            ["--edition", "2024", "--target", RUST, "-C", "panic=unwind", "-C", &opt_level, "-C", "codegen-units=1"];
        let emit = |kind: &str, out: &Path| {
            let mut cmd = Command::new("rustc");
            cmd.args(common).args(["--crate-type=lib", kind]).arg(&library).arg("-o").arg(out);
            run(&mut cmd);
        };
        let (ll, theirs_o) = (dir.path(&format!("unwind{level}.ll")), dir.path(&format!("unwind{level}-rustc.o")));
        emit("--emit=llvm-ir", &ll);
        emit("--emit=obj", &theirs_o);
        let text = std::fs::read_to_string(&ll).unwrap();
        assert!(text.contains("personality ptr @rust_eh_personality") && !text.contains("cleanuppad"));
        // `std::process::abort` is `__fastfail` on Windows, in inline
        // assembly (`brk 0xF003`, the code in w0): the instruction is in
        // the objects of RYVEX as in rustc's.
        assert!(text.contains("asm sideeffect \"brk 0xF003\", \"{w0},"), "opt-level={level}: no __fastfail");
        let modules = [imported(&text, false).unwrap(), imported(&text, true).unwrap()];
        for m in &modules {
            let file = ryvex_codegen::write_object(&object(m)).unwrap();
            assert!(has_word(&file, FASTFAIL_WORD), "opt-level={level}: no brk #0xF003 in the object of RYVEX");
        }
        assert!(has_word(&std::fs::read(&theirs_o).unwrap(), FASTFAIL_WORD));
        let theirs = unwinding::functions(&std::fs::read(&theirs_o).unwrap());
        n.instructions += walk_all("rustc", &theirs).unwrap();
        // rustc's driver of MinGW: clang, for that target, with lld, the
        // library of MinGW as its root, compiler-rt and libunwind.
        let link = |o: &Path, exe: &Path| {
            let Some(m) = &mingw else { return false };
            let clang = m.builtins.ancestors().nth(3).unwrap();
            let mut cmd = Command::new("rustc");
            cmd.args(common).args(["-C", "linker=clang"]);
            for arg in [
                format!("--target={MINGW}"),
                format!("--sysroot={}", m.root.display()),
                "-fuse-ld=lld".into(),
                "-rtlib=compiler-rt".into(),
                format!("-resource-dir={}", clang.display()),
                o.display().to_string(),
            ] {
                cmd.arg("-C").arg(format!("link-arg={arg}"));
            }
            cmd.arg(&main).arg("-o").arg(exe);
            run(&mut cmd);
            true
        };
        if link(&theirs_o, &dir.path(&format!("unwind{level}-rustc.exe"))) {
            n.linked += 1;
        }
        let stem = format!("unwind{level}");
        compare_objects("rustc", "rust_eh_personality", &theirs, &modules, &dir, &stem, &mut n, &link)
            .unwrap_or_else(|e| panic!("opt-level={level}: {e}"));
    }
    eprintln!("{n:?}");
    assert!(n.handlers > 0 && n.compared > 0, "{n:?}");
    if mingw.is_some() {
        assert_eq!(n.linked, n.objects + 2, "{n:?}");
    }
}
