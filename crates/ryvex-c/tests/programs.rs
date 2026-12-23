//! C programs compiled by ryvex-c at -O0 and -O2, compiled to objects by the
//! backends, linked by the system's C compiler, run, and compared with the
//! same programs compiled by `cc -O0` alone: what they print and their exit
//! status. The programs that need no C library also run as static
//! executables of RYVEX and in its interpreter, and, for the other
//! architectures (AArch64, RISC-V, LoongArch64, PowerPC64 and MIPS64 in
//! both byte orders, s390x, SPARC64), under the `qemu` of each. On i686
//! (run natively on an x86-64 host), RISC-V 32 and ARMv7, whose `long` and
//! pointers have 32 bits, the reference is the program compiled by clang
//! for the target, linked by `ld.lld` without a C library; i686 runs them
//! with the stack realigned too (`-mstackrealign`), ARMv7 in Thumb-2 too
//! (`-mthumb`, against clang's `-mthumb`, and linked with the objects of
//! clang in the other set). The older versions of 32-bit ARM
//! ([`ryvex_codegen::arm`]) run too, against clang for the same triple, on
//! the processor qemu emulates for each, which refuses what it does not
//! have: `arm-linux-gnueabi` (ARMv4T, soft float) on the TI925T,
//! `armv5te-linux-gnueabi` on the ARM926EJ-S, `armv6-linux-gnueabihf`
//! (VFPv2) on the ARM1136JF-S, `arm-linux-gnueabihf` (ARMv6KZ) on the
//! ARM1176JZF-S; without VFP, the functions of floats of the run-time ABI
//! that clang's programs and RYVEX's call are those RYVEX writes
//! ([`ryvex_armv7::softfloat`]). The tests are skipped, with a message,
//! when the tools are missing.
//!
//! The programs are those of `tests/c` and `tests/real`, and those of
//! `crates/ryvex-llvm/tests/c`, written for clang (which evaluates arguments
//! from left to right): clang is their reference. Those of `tests/c23` are
//! read as C23 (`-std=c23`), those of `tests/c89` as C89 (`-std=gnu89`),
//! with clang's as their reference; on x86-64 those of C23 are compared
//! with GCC's too where it compiles them (`-std=c2x`: GCC 13 has no
//! `_BitInt`, `#embed` nor `<stdckdint.h>`).
//!
//! `RYVEX_C_ONLY=name` runs only the programs whose file name contains
//! `name`.

use ryvex_c::{Arch, Level, Options};
use ryvex_codegen::arm::Profile;
use ryvex_codegen::{Backend, elf};
use ryvex_ir::{Inst, Module, interp};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-c-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn works(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success())
}

fn run_tool(cmd: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{cmd} {}:\n{}", args.join(" "), String::from_utf8_lossy(&out.stderr)))
    }
}

/// What a program printed and its exit status.
type Outcome = (String, i32);

/// Runs an executable, under an emulator if one is given. Retries while
/// another test holds the file open for writing (ETXTBSY).
fn run_exe(emulator: Option<&str>, path: &Path) -> Result<Outcome, String> {
    run_exe_on(emulator, None, path)
}

/// [`run_exe`], qemu emulating the processor `cpu` (`-cpu`) when one is
/// given.
fn run_exe_on(emulator: Option<&str>, cpu: Option<&str>, path: &Path) -> Result<Outcome, String> {
    let mut tries = 0;
    loop {
        let mut cmd = match emulator {
            Some(e) => {
                let mut c = Command::new(e);
                if let Some(cpu) = cpu {
                    c.args(["-cpu", cpu]);
                }
                c.arg(path);
                c
            }
            None => Command::new(path),
        };
        match cmd.output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(o) => return Ok((String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))),
        }
    }
}

fn write_exe(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

fn compare(what: &str, got: &Outcome, want: &Outcome) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{what}: got status {} and output\n{}\nwant status {} and output\n{}",
            got.1, got.0, want.1, want.0
        ))
    }
}

/// A program, its name in the results, the compiler of its reference and
/// the edition of C it is written in (`-std=`).
struct Program {
    path: PathBuf,
    name: String,
    reference: &'static str,
    std: &'static str,
}

/// The programs that compute with integers of more than 64 bits, `__int128`
/// or `_BitInt`, which the targets of 32 bits do not have: refused there (see
/// `int128_is_refused_on_32_bit_targets`).
const WIDE_ONLY: &[&str] = &["int128_arith", "llvm-int128", "c23-bitint_wide"];

fn programs() -> Vec<Program> {
    let only = std::env::var("RYVEX_C_ONLY").unwrap_or_default();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = vec![];
    let dirs = [
        (root.join("tests/c"), "", "cc", "gnu17"),
        (root.join("tests/real"), "real-", "cc", "gnu17"),
        (root.join("tests/c23"), "c23-", "clang", "c23"),
        (root.join("tests/c89"), "c89-", "clang", "gnu89"),
        (root.join("../ryvex-llvm/tests/c"), "llvm-", "clang", "gnu17"),
    ];
    for (dir, prefix, reference, std) in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut v: Vec<PathBuf> = entries
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "c"))
            .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
            .collect();
        v.sort();
        for path in v {
            let name = format!("{prefix}{}", path.file_stem().unwrap().to_string_lossy());
            out.push(Program { path, name, reference, std });
        }
    }
    out
}

/// The program compiled by its reference compiler, run. The reference is
/// asked for the edition of the program, the C17 of GNU but for those of
/// C23: a compiler that defaults to C23 (GCC 15 and later) reads `int f();`
/// as a prototype without parameters and refuses the old-style definitions
/// of the tests.
fn reference(p: &Program, dir: &TempDir) -> Result<Outcome, String> {
    let exe = dir.path(&format!("{}.ref", p.name));
    let src = p.path.to_str().unwrap();
    let std = format!("-std={}", p.std);
    run_tool(p.reference, &[&std, "-O0", "-w", src, "-o", exe.to_str().unwrap(), "-lm"])?;
    run_exe(None, &exe)
}

/// The options of ryvex-c for a program: its edition of C.
fn options(p: &Program, arch: Arch, level: Level) -> Options {
    let mut o = Options::new(arch, level);
    if p.std == "gnu89" {
        o.standard = ryvex_c::Standard::C89;
    }
    if p.std == "c23" {
        o.standard = ryvex_c::Standard::C23;
    }
    o
}

fn compile(p: &Program, arch: Arch, level: Level) -> Result<Module, String> {
    ryvex_c::compile(&p.path, &options(p, arch, level)).map_err(|e| format!("ryvex-c:\n{e}"))
}

/// A program of C23 compiled by GCC (`-std=c2x`, which GCC 13 reads too)
/// and run, when GCC compiles it: none when it does not (GCC 13 has no
/// `_BitInt`, `#embed` nor `<stdckdint.h>`).
fn gcc_c23(p: &Program, dir: &TempDir) -> Option<Result<Outcome, String>> {
    let exe = dir.path(&format!("{}.gcc", p.name));
    let src = p.path.to_str().unwrap();
    run_tool("gcc", &["-std=c2x", "-O0", "-w", src, "-o", exe.to_str().unwrap(), "-lm"]).ok()?;
    Some(run_exe(None, &exe))
}

/// The functions of the C library the interpreter knows.
const INTERP_BUILTINS: &[&str] = &[
    "memcpy", "memmove", "memset", "memcmp", "bcmp", "malloc", "calloc", "realloc", "free", "write", "putchar", "exit",
    "_exit", "abort",
];

/// The call of System V through an image of its registers
/// (`ryvex_codegen::sysv`), which the interpreter makes too.
const SYSV_CALL: &str = "__ryvex_sysv_call";

/// Whether the module only calls functions the interpreter provides.
fn interpretable(m: &Module) -> bool {
    let mut ok = true;
    for f in &m.functions {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Call(name, ..) | Inst::Addr(name) = f.inst(v)
                && !m.defines(name)
                && !INTERP_BUILTINS.contains(&name.as_str())
                && name != SYSV_CALL
            {
                ok = false;
            }
        }
    }
    for d in &m.data {
        ok &= d.relocs.iter().all(|r| m.defines(&r.symbol));
    }
    ok
}

/// Runs `main` in the interpreter, on a thread with a large stack for the
/// deep recursion of the interpreter.
fn interpret(m: &Module) -> Result<Outcome, String> {
    let m = m.clone();
    let o = std::thread::Builder::new()
        .stack_size(1 << 28)
        .spawn(move || interp::run(&m, "main", &[], 4_000_000_000))
        .unwrap()
        .join()
        .map_err(|_| "the interpreter panicked".to_string())?
        .map_err(|e| format!("interpreter: {e}"))?;
    Ok((String::from_utf8_lossy(&o.stdout).into_owned(), (o.code & 0xff) as i32))
}

const LEVELS: [(Level, &str); 2] = [(Level::O0, "O0"), (Level::O2, "O2")];

/// The program on x86-64: linked with `cc`, and also as a static executable
/// and interpreted when it can be. Returns what was checked.
fn check_x86_64(p: &Program, dir: &TempDir) -> Result<String, String> {
    let want = reference(p, dir)?;
    let mut notes = String::new();
    if p.std == "c23" {
        match gcc_c23(p, dir) {
            Some(gcc) => {
                compare("gcc -std=c2x", &gcc?, &want)?;
                notes.push_str(" gcc");
            }
            None => notes.push_str(" (not compiled by gcc)"),
        }
    }
    for (level, lname) in LEVELS {
        let m = compile(p, Arch::X86_64, level)?;
        let obj = ryvex_x64::X64.compile(&m).map_err(|e| format!("{lname}: x86-64 backend: {e}"))?;
        let bytes = elf::write_object(&obj).map_err(|e| format!("{lname}: object: {e}"))?;
        let o = dir.path(&format!("{}.{lname}.o", p.name));
        let exe = dir.path(&format!("{}.{lname}", p.name));
        std::fs::write(&o, bytes).unwrap();
        run_tool("cc", &["-no-pie", o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-lm"])?;
        compare(&format!("{lname}, linked by cc"), &run_exe(None, &exe)?, &want)?;
        notes.push_str(&format!(" {lname}"));
        if ryvex_c::is_freestanding(&m) {
            let bytes = ryvex_x64::compile_executable(&m).map_err(|e| format!("{lname}: executable: {e}"))?;
            let exe = dir.path(&format!("{}.{lname}.static", p.name));
            write_exe(&exe, &bytes)?;
            compare(&format!("{lname}, static executable"), &run_exe(None, &exe)?, &want)?;
            notes.push_str("+static");
        }
        if interpretable(&m) {
            compare(&format!("{lname}, interpreter"), &interpret(&m)?, &want)?;
            notes.push_str("+interp");
        }
    }
    Ok(notes)
}

/// Runs `check` on every program, several at a time, and fails with the
/// list of the programs that failed.
fn run_all(what: &str, check: impl Fn(&Program, &TempDir) -> Result<String, String> + Sync) {
    let dir = TempDir::new(what);
    let programs = programs();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = programs.get(i) else { break };
                    let r = check(p, &dir);
                    results.lock().unwrap().push((p.name.clone(), r));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by(|a, b| a.0.cmp(&b.0));
    let mut failed = vec![];
    for (name, r) in &results {
        match r {
            Ok(notes) => eprintln!("{what}: {name}:{notes} ok"),
            Err(e) => {
                eprintln!("{what}: {name}: FAILED\n{e}");
                failed.push(name.clone());
            }
        }
    }
    assert!(failed.is_empty(), "{what}: {} of {} programs failed: {failed:?}", failed.len(), results.len());
}

#[test]
fn c_programs_on_x86_64() {
    if Arch::host() != Some(Arch::X86_64) || !works("cc", &["--version"]) {
        eprintln!("skipped: needs an x86-64 host with cc");
        return;
    }
    let clang = works("clang", &["--version"]);
    run_all("x86-64", |p, dir| {
        if p.reference == "clang" && !clang {
            return Ok(" skipped (no clang)".into());
        }
        check_x86_64(p, dir)
    });
}

/// Every program for a processor of x86-64-v3 (SSE4.1, SSE4.2, AVX in the
/// encodings of VEX, AVX2, the vectors of 32 bytes in ymm registers), and
/// those of vectors and of roundings (`roundsd` from SSE4.1 on) with
/// `-mssse3`, `-msse4.1` and `-mavx` alone (the encodings of SSE; of VEX,
/// the integers of 32 bytes by halves), as far as this processor has them:
/// what they print is that of the reference, and that of clang with the
/// same option at -O0 and -O2 for those programs.
#[test]
fn c_programs_on_x86_64_with_extensions() {
    use ryvex_codegen::cpu::{self, Features};
    let Some(native) = Features::native().filter(|_| Arch::host() == Some(Arch::X86_64)) else {
        eprintln!("skipped: needs an x86-64 host");
        return;
    };
    if !works("cc", &["--version"]) {
        eprintln!("skipped: needs cc");
        return;
    }
    let clang = works("clang", &["--version"]);
    let runs = [
        ("-mssse3", Features::BASELINE.with(Features::SSSE3), false),
        ("-msse4.1", Features::BASELINE.with(Features::SSE4_1), false),
        ("-mavx", Features::BASELINE.with(Features::AVX), false),
        ("-march=x86-64-v3", Features::X86_64_V3, true),
    ];
    for (flag, features, all) in runs {
        if !native.has(features) {
            eprintln!("{flag}: skipped, this processor does not have it");
            continue;
        }
        run_all(&format!("x86-64{flag}"), |p, dir| {
            let vectors = p.name.starts_with("simd") || matches!(p.name.as_str(), "vectors" | "rounding");
            if !all && !vectors {
                return Ok(" (not of vectors)".into());
            }
            if p.reference == "clang" && !clang {
                return Ok(" skipped (no clang)".into());
            }
            let want = reference(p, dir)?;
            let mut notes = String::new();
            for (level, lname) in LEVELS {
                // The front-end too: with AVX, the vectors of 32 bytes cross
                // calls in ymm registers.
                let m = cpu::with(features, || compile(p, Arch::X86_64, level))?;
                let obj = cpu::with(features, || ryvex_x64::X64.compile(&m))
                    .map_err(|e| format!("{lname}: x86-64 backend: {e}"))?;
                let bytes = elf::write_object(&obj).map_err(|e| format!("{lname}: object: {e}"))?;
                let o = dir.path(&format!("{}{flag}.{lname}.o", p.name));
                let exe = dir.path(&format!("{}{flag}.{lname}", p.name));
                std::fs::write(&o, bytes).unwrap();
                run_tool("cc", &["-no-pie", o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-lm"])?;
                compare(&format!("{lname} {flag}"), &run_exe(None, &exe)?, &want)?;
                notes.push_str(&format!(" {lname}"));
                if vectors && clang {
                    let src = p.path.to_str().unwrap();
                    let exe = dir.path(&format!("{}{flag}.{lname}.clang", p.name));
                    let level = format!("-{lname}");
                    run_tool("clang", &[flag, &level, "-std=gnu17", "-w", src, "-o", exe.to_str().unwrap(), "-lm"])?;
                    compare(&format!("clang {level} {flag}"), &run_exe(None, &exe)?, &want)?;
                    notes.push_str("+clang");
                }
            }
            Ok(notes)
        });
    }
}

/// Two objects that call the same atomic operations, each with its own copy
/// of the functions the backend adds, linked by the linker of the system,
/// at a fixed address and in position-independent code: four threads
/// update the objects of both.
#[test]
fn objects_with_the_same_atomic_operations_link_together() {
    use ryvex_codegen::pic::{self, Model, Position};
    if Arch::host() != Some(Arch::X86_64) || !works("cc", &["--version"]) {
        eprintln!("skipped: needs an x86-64 host with cc");
        return;
    }
    let units = [
        "#include <pthread.h>\n#include <stdio.h>\n\
         extern _Atomic long shared; extern _Atomic unsigned short narrow; void bump(void); static _Atomic long here;\n\
         static void *work(void *arg) { for (int i = 0; i < 100000; i++) { bump(); here += 2; shared++; narrow *= 5; }\n\
         return arg; }\n\
         int main(void) { pthread_t t[4]; for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, work, 0);\n\
         for (int i = 0; i < 4; i++) pthread_join(t[i], 0);\n\
         printf(\"%ld %ld %d\\n\", shared, here, narrow); return 0; }\n",
        "_Atomic long shared; _Atomic unsigned short narrow = 1; void bump(void) { shared += 3; narrow *= 3; }\n",
    ];
    // The product of the odd numbers, modulo 2^16, in any order.
    let product = (0..400_000).fold(1u16, |p, _| p.wrapping_mul(15));
    let want = (format!("1600000 800000 {product}\n"), 0);
    let dir = TempDir::new("two-objects");
    for (model, flag) in [(Model::Static, "-no-pie"), (Model::Pie, "-pie"), (Model::Pic, "-pie")] {
        for (level, lname) in LEVELS {
            let what = format!("{model:?} {lname}");
            let exe = dir.path(&what.replace(' ', "-"));
            let mut args = vec![flag.to_string()];
            for (i, source) in units.iter().enumerate() {
                let m = ryvex_c::compile_str("t.c", source, &Options::new(Arch::X86_64, level)).unwrap();
                let obj = pic::with(Position::new(model, []), || ryvex_x64::X64.compile(&m)).unwrap();
                let path = dir.path(&format!("{i}.o"));
                std::fs::write(&path, elf::write_object(&obj).unwrap()).unwrap();
                args.push(path.to_str().unwrap().into());
            }
            args.extend(["-o", exe.to_str().unwrap(), "-lpthread"].map(String::from));
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run_tool("cc", &args).and_then(|()| compare(&what, &run_exe(None, &exe)?, &want)).unwrap();
        }
    }
}

/// `ryvex-llvm/tests/linked/main.c`, compiled by ryvex-c, linked with
/// `library.c` compiled by `cc`: float variable arguments to the C library
/// and to functions compiled by `cc` (which read `%al`), a variadic function
/// of the program called back by the library, `stdout` and `stderr`.
#[test]
fn linked_with_a_library_compiled_by_cc() {
    if Arch::host() != Some(Arch::X86_64) || !works("cc", &["--version"]) {
        eprintln!("skipped: needs an x86-64 host with cc");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/linked");
    let (main_c, library_c) = (src.join("main.c"), src.join("library.c"));
    let dir = TempDir::new("linked");
    let reference = dir.path("reference");
    run_tool(
        "cc",
        &["-O0", "-w", main_c.to_str().unwrap(), library_c.to_str().unwrap(), "-o", reference.to_str().unwrap()],
    )
    .unwrap();
    let want = run_exe(None, &reference).unwrap();
    let library = dir.path("library.o");
    run_tool("cc", &["-O0", "-c", library_c.to_str().unwrap(), "-o", library.to_str().unwrap()]).unwrap();
    for (level, lname) in LEVELS {
        let m = ryvex_c::compile(&main_c, &Options::new(Arch::X86_64, level)).unwrap_or_else(|e| panic!("{e}"));
        let obj = ryvex_x64::X64.compile(&m).unwrap();
        let o = dir.path(&format!("main.{lname}.o"));
        std::fs::write(&o, elf::write_object(&obj).unwrap()).unwrap();
        let exe = dir.path(&format!("main.{lname}"));
        run_tool("cc", &["-no-pie", o.to_str().unwrap(), library.to_str().unwrap(), "-o", exe.to_str().unwrap()])
            .unwrap();
        compare(lname, &run_exe(None, &exe).unwrap(), &want).unwrap_or_else(|e| panic!("{e}"));
    }
}

/// glibc's `<link.h>` declares the registers the dynamic linker gives an
/// audit module as vectors of GCC: by `vector_size` for GCC 4 and later,
/// by the vector mode `V4SF` for the others, ryvex-c among them. The
/// program, compiled by ryvex-c and linked by `cc`, prints the layout of
/// those structures and calls `dl_iterate_phdr`, as the program of `cc`.
#[test]
fn the_vectors_of_link_h_have_the_layout_of_gcc() {
    if Arch::host() != Some(Arch::X86_64) || !works("cc", &["--version"]) {
        eprintln!("skipped: needs an x86-64 host with cc");
        return;
    }
    let dir = TempDir::new("link-h");
    let src = dir.path("link.c");
    std::fs::write(
        &src,
        r#"#define _GNU_SOURCE
#include <link.h>
#include <stddef.h>
#include <stdio.h>

static int count(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    *(int *)data += info->dlpi_phnum > 0;
    return 0;
}

int main(void) {
    int n = 0;
    dl_iterate_phdr(count, &n);
    La_x86_64_regs regs = {0};
    regs.lr_xmm[3][2] = 1.5f;
    printf("%d %zu %zu %zu %zu %zu\n", n > 0, sizeof(La_x86_64_regs), sizeof(La_x86_64_xmm),
           _Alignof(La_x86_64_xmm), offsetof(La_x86_64_regs, lr_vector), sizeof(La_x86_64_retval));
    printf("%g %zu\n", (double)regs.lr_xmm[3][2], sizeof(La_x86_64_vector));
    return 0;
}
"#,
    )
    .unwrap();
    let p = Program { path: src, name: "link".into(), reference: "cc", std: "gnu17" };
    let want = reference(&p, &dir).unwrap();
    assert!(want.0.starts_with("1 768 16 16 "), "{want:?}");
    for (level, lname) in LEVELS {
        let m = compile(&p, Arch::X86_64, level).unwrap_or_else(|e| panic!("{e}"));
        let obj = ryvex_x64::X64.compile(&m).unwrap();
        let o = dir.path(&format!("link.{lname}.o"));
        std::fs::write(&o, elf::write_object(&obj).unwrap()).unwrap();
        let exe = dir.path(&format!("link.{lname}"));
        run_tool("cc", &["-no-pie", o.to_str().unwrap(), "-o", exe.to_str().unwrap()]).unwrap();
        compare(lname, &run_exe(None, &exe).unwrap(), &want).unwrap_or_else(|e| panic!("{e}"));
    }
}

/// `ryvex-llvm/tests/linked/results.c`, compiled by ryvex-c for AArch64,
/// linked by `ld.lld` with `results_library.c` compiled by clang: structures
/// larger than 16 bytes returned across the two modules, whose address goes
/// in x8. A static executable without C library, run under `qemu-aarch64`;
/// the program checks its results and exits with 0.
#[test]
fn aarch64_structures_returned_through_x8() {
    let tools = [("clang", "--version"), ("ld.lld", "--version"), ("qemu-aarch64", "--version")];
    if tools.iter().any(|(t, a)| !works(t, &[a])) {
        eprintln!("skipped: needs clang, ld.lld and qemu-aarch64");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/linked");
    let dir = TempDir::new("aarch64-sret");
    let library = dir.path("library.o");
    let flags = ["--target=aarch64-linux-gnu", "-march=armv8-a", "-ffreestanding", "-fno-stack-protector", "-O1"];
    let lib_src = src.join("results_library.c");
    let mut args = flags.to_vec();
    args.extend(["-c", lib_src.to_str().unwrap(), "-o", library.to_str().unwrap()]);
    run_tool("clang", &args).unwrap();
    for (level, lname) in LEVELS {
        let mut m = ryvex_c::compile(&src.join("results.c"), &Options::new(Arch::Aarch64, level))
            .unwrap_or_else(|e| panic!("{e}"));
        // The memory functions the code of clang may call.
        for mut f in ryvex_codegen::runtime::module().functions {
            if !m.defines(&f.name) {
                f.linkage = ryvex_ir::Linkage::Export;
                m.functions.push(f);
            }
        }
        let mut obj = ryvex_a64::A64.compile(&m).unwrap();
        obj.functions.insert(0, ryvex_a64::start(true));
        let o = dir.path(&format!("results.{lname}.o"));
        std::fs::write(&o, elf::write_object(&obj).unwrap()).unwrap();
        let exe = dir.path(&format!("results.{lname}"));
        let (o, lib, exe_s) = (o.to_str().unwrap(), library.to_str().unwrap(), exe.to_str().unwrap());
        run_tool("ld.lld", &["-static", "-e", "_start", o, lib, "-o", exe_s]).unwrap();
        let (_, status) = run_exe(Some("qemu-aarch64"), &exe).unwrap();
        assert_eq!(status, 0, "{lname}: the check that failed");
    }
}

/// The program for another target: objects at each level; static
/// executables under qemu for the programs that need no C library, and
/// programs linked by the cross compiler of the target when it is installed.
fn check_cross(p: &Program, arch: Arch, dir: &TempDir) -> Result<String, String> {
    let (triple, qemu) = match arch {
        Arch::Aarch64 => ("aarch64-linux-gnu", "qemu-aarch64"),
        Arch::Loongarch64 => ("loongarch64-linux-gnu", "qemu-loongarch64"),
        Arch::Ppc64le => ("powerpc64le-linux-gnu", "qemu-ppc64le"),
        Arch::Mips64el => ("mips64el-linux-gnuabi64", "qemu-mips64el"),
        Arch::Mips64 => ("mips64-linux-gnuabi64", "qemu-mips64"),
        Arch::S390x => ("s390x-linux-gnu", "qemu-s390x"),
        Arch::Ppc64 => ("powerpc64-linux-gnu", "qemu-ppc64"),
        Arch::Sparc64 => ("sparc64-linux-gnu", "qemu-sparc64"),
        _ => ("riscv64-linux-gnu", "qemu-riscv64"),
    };
    let have_qemu = works(qemu, &["--version"]);
    let cross_cc = format!("{triple}-gcc");
    let have_cc = works(&cross_cc, &["--version"]);
    let want = if works(p.reference, &["--version"]) { Some(reference(p, dir)?) } else { None };
    let mut notes = String::new();
    for (level, lname) in LEVELS {
        let m = compile(p, arch, level)?;
        let obj = match arch {
            Arch::Aarch64 => ryvex_a64::A64.compile(&m),
            Arch::Loongarch64 => ryvex_la64::La64.compile(&m),
            Arch::Ppc64le => ryvex_ppc64::Ppc64.compile(&m),
            Arch::Mips64el => ryvex_mips64::Mips64el.compile(&m),
            Arch::Mips64 => ryvex_mips64::Mips64.compile(&m),
            Arch::S390x => ryvex_s390x::S390x.compile(&m),
            Arch::Ppc64 => ryvex_ppc64::Ppc64be.compile(&m),
            Arch::Sparc64 => ryvex_sparc64::Sparc64.compile(&m),
            _ => ryvex_rv64::Rv64.compile(&m),
        }
        .map_err(|e| format!("{lname}: backend: {e}"))?;
        let bytes = elf::write_object(&obj).map_err(|e| format!("{lname}: object: {e}"))?;
        let o = dir.path(&format!("{}.{lname}.o", p.name));
        std::fs::write(&o, bytes).unwrap();
        notes.push_str(&format!(" {lname}:object"));
        let Some(want) = &want else { continue };
        if ryvex_c::is_freestanding(&m) && have_qemu {
            let bytes = match arch {
                Arch::Aarch64 => ryvex_a64::compile_executable(&m),
                Arch::Loongarch64 => ryvex_la64::compile_executable(&m),
                Arch::Ppc64le => ryvex_ppc64::compile_executable(&m),
                Arch::Mips64el | Arch::Mips64 => ryvex_mips64::compile_executable_in(arch.byte_order(), &m),
                Arch::S390x => ryvex_s390x::compile_executable(&m),
                Arch::Ppc64 => ryvex_ppc64::compile_executable_in(ryvex_ir::ByteOrder::Big, &m),
                Arch::Sparc64 => ryvex_sparc64::compile_executable(&m),
                _ => ryvex_rv64::compile_executable(&m),
            }
            .map_err(|e| format!("{lname}: executable: {e}"))?;
            let exe = dir.path(&format!("{}.{lname}.static", p.name));
            write_exe(&exe, &bytes)?;
            compare(&format!("{lname}, static executable under {qemu}"), &run_exe(Some(qemu), &exe)?, want)?;
            notes.push_str("+qemu");
        } else if have_cc && have_qemu {
            let exe = dir.path(&format!("{}.{lname}", p.name));
            run_tool(&cross_cc, &["-static", o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-lm"])?;
            compare(&format!("{lname}, linked by {cross_cc}, under {qemu}"), &run_exe(Some(qemu), &exe)?, want)?;
            notes.push_str("+linked");
        }
    }
    Ok(notes)
}

#[test]
fn c_programs_for_aarch64() {
    run_all("aarch64", |p, dir| check_cross(p, Arch::Aarch64, dir));
}

#[test]
fn c_programs_for_riscv64() {
    run_all("riscv64", |p, dir| check_cross(p, Arch::Riscv64, dir));
}

#[test]
fn c_programs_for_loongarch64() {
    run_all("loongarch64", |p, dir| check_cross(p, Arch::Loongarch64, dir));
}

#[test]
fn c_programs_for_ppc64le() {
    run_all("ppc64le", |p, dir| check_cross(p, Arch::Ppc64le, dir));
}

#[test]
fn c_programs_for_mips64el() {
    run_all("mips64el", |p, dir| check_cross(p, Arch::Mips64el, dir));
}

#[test]
fn c_programs_for_mips64() {
    run_all("mips64", |p, dir| check_cross(p, Arch::Mips64, dir));
}

#[test]
fn c_programs_for_s390x() {
    run_all("s390x", |p, dir| check_cross(p, Arch::S390x, dir));
}

#[test]
fn c_programs_for_ppc64() {
    run_all("ppc64", |p, dir| check_cross(p, Arch::Ppc64, dir));
}

#[test]
fn c_programs_for_sparc64() {
    run_all("sparc64", |p, dir| check_cross(p, Arch::Sparc64, dir));
}

/// The programs whose output depends on a `long` of 64 bits: compiled
/// only, for the targets of 32 bits. None now: `varargs` printed a
/// `long long` with `%ld`, and prints it with `%lld`.
const LP64_ONLY: &[&str] = &[];

/// The programs that shift an `unsigned long` by up to 63 bits: undefined
/// where it has 32. i686 and RISC-V 32 take the count modulo 32, as the IR
/// does, but a shift by a register of ARM gives 0 from 32 on, which the
/// program of clang does: compiled only, for ARMv7.
const WIDE_SHIFTS: &[&str] = &["sieve"];

/// The programs that call the functions of mathematics of the C library,
/// which clang's program for a target of 32 bits has nowhere to take from
/// (RYVEX computes them in place): their output, the same on every target,
/// is compared with the one of the program of the system's compiler.
const HOST_REFERENCE: &[&str] = &["rounding"];

/// A target of 32-bit pointers: how clang names it and runs its programs.
struct Target32 {
    arch: Arch,
    triple: &'static str,
    flags: &'static [&'static str],
    /// None: this host runs the programs itself.
    qemu: Option<&'static str>,
    /// The processor qemu emulates (`-cpu`), its own by default.
    cpu: Option<&'static str>,
    /// The version of 32-bit ARM and its floats, by its name
    /// ([`ryvex_codegen::arm::Profile::name`]); the default elsewhere.
    arm: &'static str,
}

impl Target32 {
    fn profile(&self) -> Profile {
        Profile::parse_name(self.arm).expect("a profile")
    }

    /// The backend of the target, for the profile of the thread.
    fn compile(&self, m: &ryvex_ir::Module) -> ryvex_codegen::Result<ryvex_codegen::Object> {
        match self.arch {
            Arch::I686 => ryvex_x86::I686.compile(m),
            Arch::Armv7 if !self.profile().hard_float => ryvex_armv7::Armv7Softfp.compile(m),
            Arch::Armv7 => ryvex_armv7::Armv7.compile(m),
            _ => ryvex_rv32::Rv32.compile(m),
        }
    }
}

/// The default profile of ARM, which the targets but ARM have.
const DEFAULT_ARM: &str = "armv7-a+vfp-hf";

const I686: Target32 = Target32 {
    arch: Arch::I686,
    triple: "i686-linux-gnu",
    flags: &["-fno-pic"],
    qemu: if cfg!(all(target_arch = "x86_64", target_os = "linux")) { None } else { Some("qemu-i386") },
    cpu: None,
    arm: DEFAULT_ARM,
};
const RISCV32: Target32 = Target32 {
    arch: Arch::Riscv32,
    triple: "riscv32-unknown-linux-gnu",
    flags: &["-fno-pic", "-mno-relax", "-march=rv32imafd", "-mabi=ilp32d"],
    qemu: Some("qemu-riscv32"),
    cpu: None,
    arm: DEFAULT_ARM,
};
const ARMV7: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "armv7-unknown-linux-gnueabihf",
    flags: &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm"],
    qemu: Some("qemu-arm"),
    cpu: None,
    arm: DEFAULT_ARM,
};
/// ARMv7 with the programs of clang (the reference, the C library of the
/// tests) in Thumb-2.
const ARMV7_THUMB: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "armv7-unknown-linux-gnueabihf",
    flags: &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-mthumb"],
    qemu: Some("qemu-arm"),
    cpu: None,
    arm: DEFAULT_ARM,
};

/// The older versions of 32-bit ARM, as clang reads their triples, on the
/// processors of qemu that have no more than they do. clang is told the
/// version and the unit of floats too: that of Debian and Ubuntu reads
/// `arm-linux-gnueabi` as ARMv5TE and `arm-linux-gnueabihf` as ARMv7-A.
const ARMV4T: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "arm-linux-gnueabi",
    flags: &["-fno-pic", "-marm", "-march=armv4t", "-mfloat-abi=soft"],
    qemu: Some("qemu-arm"),
    cpu: Some("ti925t"),
    arm: "armv4t",
};
const ARMV5TE: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "armv5te-linux-gnueabi",
    flags: &["-fno-pic", "-marm", "-march=armv5te", "-mfloat-abi=soft"],
    qemu: Some("qemu-arm"),
    cpu: Some("arm926"),
    arm: "armv5te",
};
const ARMV6: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "armv6-linux-gnueabihf",
    flags: &["-fno-pic", "-marm", "-march=armv6", "-mfpu=vfpv2", "-mfloat-abi=hard"],
    qemu: Some("qemu-arm"),
    cpu: Some("arm1136"),
    arm: "armv6+vfp-hf",
};
const ARMV6KZ: Target32 = Target32 {
    arch: Arch::Armv7,
    triple: "arm-linux-gnueabihf",
    flags: &["-fno-pic", "-marm", "-march=armv6kz", "-mfpu=vfpv2", "-mfloat-abi=hard"],
    qemu: Some("qemu-arm"),
    cpu: Some("arm1176"),
    arm: "armv6kz+vfp-hf",
};

/// What a program of clang needs without a C library, built by RYVEX: the
/// entry, `write` (whose size is an `unsigned long` of 32 bits), the memory
/// functions and those of 64-bit integers clang calls (those of compiler-rt
/// or libgcc; on ARMv7, those of the run-time ABI of ARM).
fn support32(t: &Target32) -> Vec<u8> {
    let arch = t.arch;
    let mut text = String::from(
        "export fn @write(i32, ptr, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
         v2:i32 = param 2\n  v3:i64 = zext v2\n  v4:i64 = sys write(v0, v1, v3)\n  v5:i32 = trunc v4\n  ret v5\n}\n",
    );
    for (name, op) in [("__divdi3", "sdiv"), ("__udivdi3", "udiv"), ("__moddi3", "srem"), ("__umoddi3", "urem")] {
        text += &format!(
            "export fn @{name}(i64, i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
             v2:i64 = {op} v0, v1\n  ret v2\n}}\n"
        );
    }
    let conversions = [
        ("__fixsfdi", "f32", "fptosi", "i64"),
        ("__fixdfdi", "f64", "fptosi", "i64"),
        ("__fixunssfdi", "f32", "fptoui", "i64"),
        ("__fixunsdfdi", "f64", "fptoui", "i64"),
        ("__floatdisf", "i64", "sitofp", "f32"),
        ("__floatdidf", "i64", "sitofp", "f64"),
        ("__floatundisf", "i64", "uitofp", "f32"),
        ("__floatundidf", "i64", "uitofp", "f64"),
    ];
    for (name, from, op, to) in conversions {
        text += &format!(
            "export fn @{name}({from}) -> {to} {{\nb0:\n  v0:{from} = param 0\n  v1:{to} = {op} v0\n  ret v1\n}}\n"
        );
    }
    let mut m = ryvex_ir::parse::module(&text).unwrap();
    if arch == Arch::Armv7 {
        m.functions.retain(|f| f.name == "write");
        m.functions.extend(ryvex_armv7::aeabi().functions);
        // Without VFP, the square roots both compilers call.
        if t.profile().soft_float() {
            m.functions.extend(ryvex_armv7::softfloat::sqrt_functions());
        }
    }
    for mut f in ryvex_codegen::runtime::module_32().functions {
        f.linkage = ryvex_ir::Linkage::Export;
        m.functions.push(f);
    }
    let mut obj = t.compile(&m).unwrap();
    let start = match arch {
        Arch::I686 => ryvex_x86::start(true),
        Arch::Armv7 => ryvex_armv7::start(true),
        _ => ryvex_rv32::start(true),
    };
    obj.functions.insert(0, start);
    elf::write_object(&obj).unwrap()
}

/// The program for a target of 32-bit pointers: objects at each level, run
/// and compared with the program compiled by clang for the target. Those
/// that need no C library are static executables of RYVEX; those of
/// ryvex-llvm (whose reference is clang) are linked with the small C
/// library of its tests, compiled by clang (`libc`), their `main` renamed
/// `test_main` as it wants.
fn check_32(p: &Program, t: &Target32, support: &Path, libc: &Path, dir: &TempDir) -> Result<String, String> {
    let name = t.arch.name();
    if WIDE_ONLY.contains(&p.name.as_str()) {
        return Ok(" skipped (no __int128 on a target of 32 bits)".into());
    }
    let with_libc = p.name.starts_with("llvm-");
    let runs =
        !LP64_ONLY.contains(&p.name.as_str()) && !(t.arch == Arch::Armv7 && WIDE_SHIFTS.contains(&p.name.as_str()));
    let mut want = None;
    if HOST_REFERENCE.contains(&p.name.as_str()) {
        want = Some(reference(p, dir)?);
    }
    let mut notes = String::new();
    // The program by clang, linked with what it needs.
    let reference = |extra: &[&str]| -> Result<Outcome, String> {
        let o = dir.path(&format!("{}.{name}.clang.o", p.name));
        let exe = dir.path(&format!("{}.{name}.clang", p.name));
        let target = format!("--target={}", t.triple);
        let std = format!("-std={}", p.std);
        let mut args = vec![target.as_str(), std.as_str()];
        args.extend(t.flags);
        args.extend(["-O0", "-w", "-ffreestanding", "-fno-stack-protector", "-fno-math-errno", "-c"]);
        args.extend(extra);
        args.extend([p.path.to_str().unwrap(), "-o", o.to_str().unwrap()]);
        run_tool("clang", &args)?;
        let mut objects = vec![support.to_str().unwrap(), o.to_str().unwrap()];
        objects.extend(with_libc.then(|| libc.to_str().unwrap()));
        run_tool("ld.lld", &[&objects[..], &["-o", exe.to_str().unwrap()]].concat())?;
        run_exe_on(t.qemu, t.cpu, &exe)
    };
    let how = t.qemu.map_or("natively".to_string(), |q| format!("under {q}"));
    let how = match t.cpu {
        Some(cpu) => format!("{how} -cpu {cpu}"),
        None => how,
    };
    for (level, lname) in LEVELS {
        let mut options = options(p, t.arch, level);
        if with_libc {
            options.define("main=test_main");
        }
        let m = ryvex_c::compile(&p.path, &options).map_err(|e| format!("ryvex-c:\n{e}"))?;
        let obj = t.compile(&m).map_err(|e| format!("{lname}: backend: {e}"))?;
        let bytes = elf::write_object(&obj).map_err(|e| format!("{lname}: object: {e}"))?;
        notes.push_str(&format!(" {lname}:object"));
        if !runs {
            continue;
        }
        if with_libc {
            if want.is_none() {
                want = Some(reference(&["-Dmain=test_main"])?);
            }
            let o = dir.path(&format!("{}.{lname}.{name}.o", p.name));
            let exe = dir.path(&format!("{}.{lname}.{name}", p.name));
            std::fs::write(&o, bytes).unwrap();
            let objects = [support.to_str().unwrap(), o.to_str().unwrap(), libc.to_str().unwrap()];
            run_tool("ld.lld", &[&objects[..], &["-o", exe.to_str().unwrap()]].concat())?;
            let what = format!("{lname}, linked with the C library of the tests, {how}");
            compare(&what, &run_exe_on(t.qemu, t.cpu, &exe)?, want.as_ref().expect("set"))?;
            notes.push_str("+libc");
            continue;
        }
        if !ryvex_c::is_freestanding(&m) {
            continue;
        }
        if want.is_none() {
            want = Some(reference(&[])?);
        }
        let bytes = match t.arch {
            Arch::I686 => ryvex_x86::compile_executable(&m),
            Arch::Armv7 => ryvex_armv7::compile_executable(&m),
            _ => ryvex_rv32::compile_executable(&m),
        }
        .map_err(|e| format!("{lname}: executable: {e}"))?;
        let exe = dir.path(&format!("{}.{lname}.{name}.static", p.name));
        write_exe(&exe, &bytes)?;
        let ran = run_exe_on(t.qemu, t.cpu, &exe)?;
        compare(&format!("{lname}, static executable {how}"), &ran, want.as_ref().expect("set"))?;
        notes.push_str("+run");
    }
    Ok(notes)
}

fn programs_32(t: &Target32) {
    programs_32_named(t, t.arch.name(), false, false)
}

/// The same, the backend realigning the stack in every function (of the
/// programs and of what they need) when `realign` says so, and writing the
/// programs in Thumb-2 when `thumb` says so (what they need, in the set of
/// clang's objects: `-mthumb` in the flags of the target, or A32).
fn programs_32_named(t: &Target32, name: &str, realign: bool, thumb: bool) {
    use ryvex_codegen::realign::with;
    let clang_thumb = t.flags.contains(&"-mthumb");
    let tools = ["clang", "ld.lld"].into_iter().chain(t.qemu);
    if let Some(missing) = tools.into_iter().find(|tool| !works(tool, &["--version"])) {
        eprintln!("skipped: no {missing}");
        return;
    }
    let dir = TempDir::new(&format!("{name}-support"));
    let support = dir.path("support.o");
    let support_code = with(realign, || {
        ryvex_codegen::thumb::with(clang_thumb, || ryvex_codegen::arm::with(t.profile(), || support32(t)))
    });
    std::fs::write(&support, support_code).unwrap();
    let libc = dir.path("libc.o");
    let libc_c = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/freestanding/libc.c");
    let target = format!("--target={}", t.triple);
    let mut args = vec![target.as_str()];
    args.extend(t.flags);
    args.extend(["-O2", "-w", "-ffreestanding", "-fno-stack-protector", "-fno-math-errno", "-c"]);
    // Without VFP, the counts of bits of libgcc and the square root are in
    // what RYVEX writes for the programs ([`ryvex_armv7::softfloat`]): those
    // of the C library of the tests under other names (its `sqrt`, made of
    // `__builtin_sqrt`, would call itself there).
    if t.arch == Arch::Armv7 && t.profile().soft_float() {
        args.extend(["-D__clzsi2=__tests_clzsi2", "-D__clzdi2=__tests_clzdi2", "-Dsqrt=__tests_sqrt"]);
    }
    args.extend([libc_c.to_str().unwrap(), "-o", libc.to_str().unwrap()]);
    run_tool("clang", &args).unwrap();
    run_all(name, |p, d| {
        with(realign, || {
            ryvex_codegen::thumb::with(thumb, || {
                ryvex_codegen::arm::with(t.profile(), || check_32(p, t, &support, &libc, d))
            })
        })
    });
}

#[test]
fn c_programs_for_i686() {
    programs_32(&I686);
}

/// Every program with the stack realigned by every function
/// (`-mstackrealign`, [`ryvex_codegen::realign`]): the frames found from
/// ebp and esi, the arguments read from ebp.
#[test]
fn c_programs_for_i686_with_the_stack_realigned() {
    programs_32_named(&I686, "i686-stackrealign", true, false);
}

#[test]
fn c_programs_for_riscv32() {
    programs_32(&RISCV32);
}

#[test]
fn c_programs_for_armv7() {
    programs_32(&ARMV7);
}

/// Every program in Thumb-2 (`-mthumb`, [`ryvex_codegen::thumb`]), against
/// clang's `-mthumb`, its C library of the tests in Thumb-2 too.
#[test]
fn c_programs_for_armv7_thumb() {
    programs_32_named(&ARMV7_THUMB, "armv7-thumb", false, true);
}

/// The programs in Thumb-2 linked with the C library of the tests that
/// clang wrote in A32 (and what they need, by RYVEX, in A32), and the
/// programs in A32 with clang's in Thumb-2: every call between them
/// changes the set (`blx`, the returns by `bx lr` and `pop {pc}`).
#[test]
fn c_programs_for_armv7_mixed() {
    programs_32_named(&ARMV7, "armv7-thumb-arm", false, true);
    programs_32_named(&ARMV7_THUMB, "armv7-arm-thumb", false, false);
}

/// The older versions of 32-bit ARM, against clang for the same triple, on
/// the processors of qemu that refuse what they do not have.
#[test]
fn c_programs_for_armv4t() {
    programs_32_named(&ARMV4T, "armv4t", false, false);
}

#[test]
fn c_programs_for_armv5te() {
    programs_32_named(&ARMV5TE, "armv5te", false, false);
}

#[test]
fn c_programs_for_armv6() {
    programs_32_named(&ARMV6, "armv6", false, false);
}

#[test]
fn c_programs_for_armv6kz() {
    programs_32_named(&ARMV6KZ, "armv6kz", false, false);
}

/// `__int128` is refused with a diagnostic on the targets of 32 bits, as
/// clang and GCC refuse it there, not miscompiled.
#[test]
fn int128_is_refused_on_32_bit_targets() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/int128_arith.c");
    for arch in [Arch::I686, Arch::Riscv32, Arch::Armv7] {
        let e = ryvex_c::compile(&path, &Options::new(arch, Level::O0)).unwrap_err();
        assert!(e.to_string().contains("__int128 is not supported on this target"), "{}: {e}", arch.name());
    }
}
