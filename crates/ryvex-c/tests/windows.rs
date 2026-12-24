//! C for Windows on x86-64, run under wine:
//!
//! - programs compiled by ryvex-c at -O0 and -O2 and linked by RYVEX, the
//!   C library imported from `msvcrt.dll`, against the same programs
//!   compiled by clang for Windows and linked by `lld-link` with the same
//!   library: what they print and their exit status;
//! - the C library through the headers RYVEX has for it: the programs of
//!   `tests/libc`, one for each header, print what C says they must (the
//!   text beside each, which is what the system compiler and the C library
//!   of Linux print for the same program), compiled by ryvex-c with no
//!   directory of headers, and compiled by clang with the same headers
//!   written to a directory;
//! - the calling convention between ryvex-c and clang: the two sides of
//!   `abi/abi.c`, of `abi/int128.c`, of `abi/vectors.c`, of
//!   `abi/complex.c` and of `abi/moving_stack.c`, compiled by
//!   one and the other in the four combinations, linked by `lld-link`,
//!   and both by ryvex-c linked by RYVEX. Whatever compiles a side, the program prints the same;
//! - constructors and destructors of several priorities
//!   (`windows/c/constructors.c`), in two objects compiled by one and the
//!   other and linked by `lld-link`, and both by ryvex-c linked by RYVEX:
//!   they run in the order of those of clang; their sections are those of
//!   clang's objects;
//! - what an executable imports, and what is refused when it is linked
//!   (these need no tool).
//!
//! No test runs on Windows itself. The tests that run programs are skipped,
//! with a message, without clang, `lld-link`, `llvm-dlltool` or wine.
//!
//! The headers are those RYVEX has for Windows: ryvex-c finds them itself,
//! and clang reads them, and no other header, in a directory they are
//! written to ([`ryvex_c::builtin_headers`]).
//!
//! `RYVEX_C_ONLY=name` runs only the programs whose file name contains
//! `name`.

use ryvex_c::{Arch, Level, Options, Os, Target};
use ryvex_codegen::{Backend, Object, msvcrt, pe, windows};
use ryvex_x64::{X64, win64};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const LEVELS: [Level; 2] = [Level::O0, Level::O2];

/// The newer C library of Windows, for the test of a function taken from
/// another library than `msvcrt.dll`.
const UCRT: &str = "ucrtbase.dll";

/// The programs of `tests/c` that are not run for Windows.
const NOT_FOR_WINDOWS: [(&str, &str); 8] = [
    ("externs.c", "uses the variables of POSIX (optind, environ)"),
    ("floats.c", "converts to long a number that does not fit in its 32 bits: any result is right"),
    ("int_arith.c", "shifts a long by more than its 32 bits: any result is right"),
    ("int128_arith.c", "the program of clang divides __int128 with compiler-rt, which msvcrt.dll does not have"),
    ("gnu_attributes.c", "uses the headers of the GNU C library and its functions of large files"),
    ("readonly.c", "writes in child processes of POSIX (fork, waitpid)"),
    ("rounding.c", "the program of clang calls trunc, round, roundeven and copysign, which msvcrt.dll does not have"),
    ("volatile.c", "waits for the signals of the timers of POSIX"),
];

/// The entry of the programs `lld-link` links, as the one RYVEX gives its
/// own (see `ryvex_codegen::msvcrt`): around the tables of constructors and
/// destructors, the marks the C library of Microsoft has. `_fltused` is what
/// the objects of the Microsoft convention name when they use floats.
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

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-c-windows-{name}-{}", std::process::id()));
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

/// Whether a tool is installed (`llvm-dlltool` knows no `--version`, and
/// fails on it).
fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

/// Wine, where it is installed: in the path, or where Debian puts it.
fn wine() -> Option<PathBuf> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| have(w)).map(PathBuf::from)
}

/// Wine, if the tools that build the programs of reference are there too;
/// says which one is missing.
fn tools(test: &str) -> Option<PathBuf> {
    if let Some(missing) = ["clang", "lld-link", "llvm-dlltool"].into_iter().find(|t| !have(t)) {
        eprintln!("{test}: no {missing}: skipped");
        return None;
    }
    let wine = wine();
    if wine.is_none() {
        eprintln!("{test}: no wine: skipped");
    }
    wine
}

/// Runs a command that must succeed.
fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// What a program printed, on its output and for errors, and its status.
type Outcome = (String, String, Option<i32>);

/// Runs a Windows program in its directory, with two arguments. One at a
/// time: the first run sets wine up. A run that wine itself fails (`wine
/// client error`, when the machine is loaded) is run again, up to two times.
fn run_wine(wine: &Path, exe: &Path) -> Outcome {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut outcome = run_wine_once(wine, exe);
    for _ in 0..2 {
        if !outcome.1.contains("wine client error") {
            break;
        }
        outcome = run_wine_once(wine, exe);
    }
    outcome
}

fn run_wine_once(wine: &Path, exe: &Path) -> Outcome {
    // What the program prints goes to files: the server wine starts on its
    // first run inherits a pipe, and holds it open for seconds after the
    // program has ended.
    let (stdout, stderr) = (exe.with_extension("stdout"), exe.with_extension("stderr"));
    let file = |path: &Path| std::fs::File::create(path).unwrap();
    // Wine 9 stops at once when TMPDIR is set.
    let status = Command::new(wine)
        .arg(exe)
        .args(["one", "two words"])
        .current_dir(exe.parent().unwrap())
        .stdin(std::process::Stdio::null())
        .stdout(file(&stdout))
        .stderr(file(&stderr))
        .env("WINEDEBUG", "-all")
        .env_remove("TMPDIR")
        .status()
        .unwrap();
    // The C library ends its lines with a carriage return, `WriteFile` does
    // not; and what wine says of its own set-up is not the program's.
    let text = |path: &Path| -> String {
        let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).replace('\r', "");
        text.lines().filter(|l| !l.starts_with("wine: ")).map(|l| format!("{l}\n")).collect()
    };
    (text(&stdout), text(&stderr), status.code())
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

/// A C file compiled by ryvex-c for Windows, with the headers it has.
fn compiled(path: &Path, level: Level, defines: &[&str]) -> ryvex_ir::Module {
    let mut options = Options::for_target(Target::new(Arch::X86_64, Os::Windows), level);
    for d in defines {
        options.define(d);
    }
    ryvex_c::compile(path, &options).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn compiled_text(text: &str) -> Result<ryvex_ir::Module, String> {
    let options = Options::for_target(Target::new(Arch::X86_64, Os::Windows), Level::O2);
    ryvex_c::compile_str("test.c", text, &options).map_err(|e| e.to_string())
}

fn object(m: &ryvex_ir::Module) -> Object {
    let obj = X64.compile_for(m, Os::Windows).unwrap();
    assert_eq!(obj.os, Os::Windows);
    obj
}

/// The functions that compute the products and the quotients of complex
/// numbers for clang, over those of ryvex-c.
const CALLED: &str = "
#define PASS(name, own, type) \
    type _Complex name(type a, type b, type c, type d) { return own(a, b, c, d); }
PASS(__muldc3, __ryvex_muldc3_, double)
PASS(__divdc3, __ryvex_divdc3_, double)
PASS(__mulsc3, __ryvex_mulsc3_, float)
PASS(__divsc3, __ryvex_divsc3_, float)
";

/// What clang and `lld-link` build the programs of reference with: the
/// headers of RYVEX in a directory, the entry, and an import library for
/// `msvcrt.dll` made from the tables of RYVEX.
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
        run(Command::new("llvm-dlltool")
            .args(["-m", "i386:x86-64", "-d"])
            .arg(def)
            .arg("-l")
            .arg(dir.path("msvcrt.lib")));
        std::fs::create_dir(dir.path("include")).unwrap();
        for (name, text) in ryvex_c::builtin_headers(Os::Windows) {
            dir.write(&format!("include/{name}"), text);
        }
        let reference = Reference { dir };
        let start = reference.dir.write("start.c", START);
        reference.clang(&start, "start.obj", "-O1", &[]);
        // The products and quotients of complex numbers, which clang calls
        // in a library: those ryvex-c defines, under its names.
        let text = [false, true].map(ryvex_c::complex::own_functions).concat();
        let functions = reference.dir.write("complex.c", text.replace("static ", "").replace("c3(", "c3_(") + CALLED);
        reference.clang(&functions, "complex.obj", "-O1", &[]);
        // The conversions of floats of 16 bits, which it calls too.
        let halves = compiled(&root().join("abi/half_support.c"), Level::O2, &[]);
        reference.dir.write("halves.obj", ryvex_codegen::write_object(&object(&halves)).unwrap());
        reference
    }

    /// Compiles a C file with clang for Windows. It reads no header but
    /// those of RYVEX; a large frame is not probed by a function of a
    /// library the program does not have; and the names of POSIX the
    /// programs without a C library use are those of `msvcrt.dll`.
    fn clang(&self, source: &Path, out: &str, level: &str, defines: &[&str]) -> PathBuf {
        let out = self.dir.path(out);
        run(Command::new("clang")
            .args(["--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-builtin", "-mno-stack-arg-probe", "-w"])
            .args(["-Dwrite=_write", level, "-c", "-nostdinc", "-I"])
            .arg(self.dir.path("include"))
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(source)
            .arg("-o")
            .arg(&out));
        out
    }

    /// Links objects into a program, with the entry and the C library. Its
    /// stack is as large as the one RYVEX gives, and all there from the
    /// start: what clang compiled above does not touch its pages in order.
    fn link(&self, objects: &[PathBuf], out: &str) -> PathBuf {
        let out = self.dir.path(out);
        let mut cmd = Command::new("lld-link");
        cmd.args(["/nologo", "/subsystem:console", "/entry:start", "/nodefaultlib", "/stack:8388608,8388608"]);
        cmd.arg(format!("/out:{}", out.display())).args(objects);
        cmd.args(["start.obj", "complex.obj", "halves.obj", "msvcrt.lib"].map(|f| self.dir.path(f)));
        run(&mut cmd);
        out
    }
}

/// The programs of `tests/c` that suit Windows, and those written for it.
fn programs() -> Vec<PathBuf> {
    let only = std::env::var("RYVEX_C_ONLY").unwrap_or_default();
    let mut all = vec![];
    for dir in ["c", "windows/c"] {
        let mut found: Vec<PathBuf> = std::fs::read_dir(root().join(dir))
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

/// Whole programs: compiled by ryvex-c and linked by RYVEX, they print and
/// return what the programs of clang and `lld-link` do.
#[test]
fn programs_run_like_those_of_clang() {
    let Some(wine) = tools("programs") else { return };
    let reference = Reference::new("programs");
    let mut failures = vec![];
    let mut runs = 0;
    for path in programs() {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let object = reference.clang(&path, &format!("{name}.ref.obj"), "-O0", &[]);
        let want = run_wine(&wine, &reference.link(&[object], &format!("{name}.ref.exe")));
        assert!(!want.0.is_empty(), "{name}: the program of reference prints nothing: {want:?}");
        for level in LEVELS {
            let module = compiled(&path, level, &[]);
            let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
            let got = run_wine(&wine, &reference.dir.write(&format!("{name}-{level:?}.exe"), exe));
            runs += 1;
            if got != want {
                failures.push(format!("{name} at {level:?}: got {got:?}\nwant {want:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {runs} runs differ:\n{}", failures.len(), failures.join("\n"));
    if std::env::var("RYVEX_C_ONLY").is_err() {
        assert!(runs >= 40, "{runs} runs");
    }
}

/// The programs of `tests/libc`, one for each header of the C library and
/// one for `long double`: the name, the file, and the text it must print.
fn library_programs() -> Vec<(String, PathBuf, String)> {
    let only = std::env::var("RYVEX_C_ONLY").unwrap_or_default();
    let mut found: Vec<PathBuf> = std::fs::read_dir(root().join("libc"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    found.sort();
    let text = |p: &Path| std::fs::read_to_string(p.with_extension("out")).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    found.into_iter().map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), p.clone(), text(&p))).collect()
}

/// The C library of Windows through the headers of RYVEX, which ryvex-c
/// finds with no directory given: each program prints what C says, with
/// nothing imported but `msvcrt.dll`. The functions the library lacks are
/// those the headers define.
#[test]
fn the_c_library_does_what_c_says() {
    let Some(wine) = wine() else {
        eprintln!("the C library: no wine: skipped");
        return;
    };
    let dir = TempDir::new("libc");
    let mut failures = vec![];
    let mut runs = 0;
    for (name, path, want) in library_programs() {
        for level in LEVELS {
            let module = compiled(&path, level, &[]);
            let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
            let (printed, errors, status) = run_wine(&wine, &dir.write(&format!("{name}-{level:?}.exe"), exe));
            runs += 1;
            if printed != want || status != Some(0) {
                failures
                    .push(format!("{name} at {level:?}: status {status:?}, {errors}\ngot\n{printed}\nwant\n{want}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {runs} runs differ:\n{}", failures.len(), failures.join("\n"));
    if std::env::var("RYVEX_C_ONLY").is_err() {
        assert!(runs >= 36, "{runs} runs");
    }
}

/// The same headers serve another compiler: the programs compiled by clang,
/// which reads them in a directory and no other header, print the same.
#[test]
fn the_headers_of_the_c_library_serve_clang() {
    let Some(wine) = tools("the headers with clang") else { return };
    let reference = Reference::new("libc-clang");
    let mut failures = vec![];
    for (name, path, want) in library_programs() {
        let object = reference.clang(&path, &format!("{name}.obj"), "-O1", &[]);
        let (printed, errors, status) = run_wine(&wine, &reference.link(&[object], &format!("{name}.exe")));
        if printed != want || status != Some(0) {
            failures.push(format!("{name}: status {status:?}, {errors}\ngot\n{printed}\nwant\n{want}"));
        }
    }
    assert!(failures.is_empty(), "{} programs differ:\n{}", failures.len(), failures.join("\n"));
}

/// Memory of the stack taken when the program runs (`windows/stack.c`): every
/// page is touched in its order, as the system wants, so that the lowest one
/// may be the first the program writes; `longjmp` leaves such functions and
/// comes back to one; and what does not fit is an overflow of the stack,
/// not an access anywhere.
#[test]
fn memory_of_the_stack_is_taken_page_by_page() {
    let Some(wine) = wine() else {
        eprintln!("memory of the stack: no wine: skipped");
        return;
    };
    let dir = TempDir::new("stack");
    let source = root().join("windows/stack.c");
    for level in LEVELS {
        let system = ["AddVectoredExceptionHandler", "ExitProcess", "GetStdHandle", "WriteFile"];
        let kernel32 = pe::Dll { name: windows::KERNEL32, functions: &system };
        let exe = win64::compile_c_executable(&compiled(&source, level, &[]), &[kernel32]).unwrap();
        let (printed, errors, status) = run_wine(&wine, &dir.write(&format!("stack-{level:?}.exe"), exe));
        let want = "pages 180 180 180\nafter a large frame 7\njumps 190 45\nback 6 with 12 34 56\noverflow c00000fd\n";
        assert_eq!((printed.as_str(), status), (want, Some(9)), "{level:?}: {errors}");
    }
}

/// The functions the loader calls when the program and its threads start and
/// end (`windows/thread_calls.c`), in the order of their sections
/// (`.CRT$XLB` before `.CRT$XLC`), whatever that of the program: they read
/// the variables of the thread that ends, as the destructors of the
/// `thread_local` variables of Rust do.
#[test]
fn the_loader_calls_the_functions_of_the_threads() {
    let Some(wine) = wine() else {
        eprintln!("functions of the threads: no wine: skipped");
        return;
    };
    let dir = TempDir::new("threads");
    let source = root().join("windows/thread_calls.c");
    let system = ["CloseHandle", "CreateThread", "GetStdHandle", "WaitForSingleObject", "WriteFile"];
    let kernel32 = pe::Dll { name: windows::KERNEL32, functions: &system };
    // The reasons: 1 the program starts, 2 a thread starts, 3 a thread ends,
    // 0 the program ends; and the variable of the thread that ends. Wine 9
    // does not call those of an executable when the program ends (seen with
    // one of clang and lld-link too), Windows does.
    let calls = |first: i32, second: i32| {
        format!("b1 c1 d1 main 1\nb2 c2 d2 thread 5\nb3:{first} c3 d3 b2 c2 d2 thread 6\nb3:{second} c3 d3 ends\n")
    };
    for level in LEVELS {
        for (defines, want) in [(&[][..], calls(105, 106)), (&["NO_VARIABLE"][..], calls(0, 0))] {
            let exe = win64::compile_c_executable(&compiled(&source, level, defines), &[kernel32]).unwrap();
            let name = format!("threads-{level:?}-{}.exe", defines.len());
            let (printed, errors, status) = run_wine(&wine, &dir.write(&name, exe));
            let printed = printed.strip_suffix("b0:0 c0 d0 \n").unwrap_or(&printed).to_string();
            assert_eq!((printed, status), (want, Some(0)), "{level:?} {defines:?}: {errors}");
        }
    }
}

/// An assertion that fails tells where on the error stream, and the program
/// ends as `abort` ends it; with `NDEBUG` it is not even computed.
#[test]
fn a_failed_assertion_aborts() {
    let Some(wine) = wine() else {
        eprintln!("assertions: no wine: skipped");
        return;
    };
    let dir = TempDir::new("assert");
    let source = dir.write(
        "failing.c",
        "#include <assert.h>
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argv;
    printf(\"before\\n\");
    fflush(stdout);
    assert(argc == 100 && \"never\");
    printf(\"after\\n\");
    return 0;
}
",
    );
    for level in LEVELS {
        let exe = win64::compile_c_executable(&compiled(&source, level, &[]), &[]).unwrap();
        let (printed, errors, status) = run_wine(&wine, &dir.write(&format!("failing-{level:?}.exe"), exe));
        assert_eq!(printed, "before\n", "{level:?}");
        assert!(errors.contains("Assertion failed: argc == 100 && \"never\""), "{level:?}: {errors}");
        assert!(errors.contains("failing.c, line 7"), "{level:?}: {errors}");
        assert_eq!(status, Some(3), "{level:?}");
        let exe = win64::compile_c_executable(&compiled(&source, level, &["NDEBUG"]), &[]).unwrap();
        let (printed, _, status) = run_wine(&wine, &dir.write(&format!("quiet-{level:?}.exe"), exe));
        assert_eq!((printed.as_str(), status), ("before\nafter\n", Some(0)), "{level:?}");
    }
}

/// The convention of Windows between ryvex-c and clang, in both directions
/// and at both levels: structures of every size and kind as arguments and
/// results (in a register when they have 1, 2, 4 or 8 bytes, through an
/// address otherwise), scalars of every type in registers and on the stack,
/// variable arguments, lists of arguments, calls through addresses.
#[test]
fn ryvex_c_and_clang_call_each_other_with_the_convention_of_windows() {
    let Some(wine) = tools("calls between ryvex-c and clang") else { return };
    both_ways(&wine, "abi", 600);
}

/// `__int128` between ryvex-c and clang, in both directions and at both
/// levels: arguments by the address of a copy, named and variable, and
/// results whole in xmm0, as clang (since LLVM 18) and GCC return them.
#[test]
fn ryvex_c_and_clang_pass_int128_with_the_convention_of_windows() {
    let Some(wine) = tools("__int128 between ryvex-c and clang") else { return };
    both_ways(&wine, "int128", 100);
}

/// `_BitInt` of 100 bits between ryvex-c and clang: arguments and
/// structures of one by the address of a copy, results in memory.
#[test]
fn ryvex_c_and_clang_pass_bit_integers_with_the_convention_of_windows() {
    let Some(wine) = tools("_BitInt between ryvex-c and clang") else { return };
    both_ways(&wine, "bitint", 120);
}

/// The vectors of GCC (`vector_size`) of 2 to 16 bytes between ryvex-c
/// and clang, in both directions and at both levels (`abi/vectors.c`):
/// arguments by the address of a copy aligned to 16 bytes, those of one
/// element as that element, results in xmm0 (whole at 16 bytes), one of
/// one 64-bit integer in rax.
#[test]
fn ryvex_c_and_clang_pass_vectors_with_the_convention_of_windows() {
    let Some(wine) = tools("vectors between ryvex-c and clang") else { return };
    both_ways(&wine, "vectors", 100);
}

/// `_Complex` numbers with the convention of Windows between ryvex-c and
/// clang, in both directions and at both levels (`abi/complex.c`): those of
/// 8 bytes or less in an integer register, the others by address.
#[test]
fn ryvex_c_and_clang_pass_complex_numbers_with_the_convention_of_windows() {
    let Some(wine) = tools("complex numbers between ryvex-c and clang") else { return };
    both_ways(&wine, "complex", 1000);
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types, most on the stack, after named parameters, between ryvex-c and
/// clang in both directions and at both levels (`abi/many_variable.c`).
#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_with_the_convention_of_windows() {
    let Some(wine) = tools("many variable arguments between ryvex-c and clang") else { return };
    both_ways(&wine, "many_variable", 50);
}

/// Functions that take memory of the stack while they run, between ryvex-c
/// and clang in both directions and at both levels (`abi/moving_stack.c`):
/// arguments on the stack, floats kept over the calls, results in memory.
#[test]
fn ryvex_c_and_clang_call_each_other_above_a_stack_that_moves() {
    let Some(wine) = tools("a stack that moves, between ryvex-c and clang") else { return };
    both_ways(&wine, "moving_stack", 370);
}

/// `_Atomic _Complex` numbers of 16 bytes at most
/// (`linux/atomic_complex.c`), those of 16 by the instruction of the
/// processor: the program prints what the one clang compiles for Linux does.
#[test]
fn atomic_complex_numbers_on_windows() {
    let Some(wine) = tools("atomic _Complex numbers") else { return };
    let source = root().join("linux/atomic_complex.c");
    let dir = TempDir::new("atomic-complex");
    let reference = dir.path("reference");
    let mut clang = Command::new("clang");
    clang.args(["-std=gnu17", "-w", "-O1", "-DALONE"]).arg(&source).arg("-o").arg(&reference);
    run(clang.args(["-latomic", "-lm"]));
    let want = String::from_utf8(Command::new(&reference).output().unwrap().stdout).unwrap();
    assert!(want.lines().count() > 220, "{want}");
    for level in LEVELS {
        let exe = win64::compile_c_executable(&compiled(&source, level, &["ALONE"]), &[]).unwrap();
        let (printed, errors, status) = run_wine(&wine, &dir.write(&format!("{level:?}.exe"), exe));
        assert_eq!((printed.as_str(), status), (want.as_str(), Some(0)), "{level:?}: {errors}");
    }
}

/// `__builtin_setjmp` and `__builtin_longjmp` (`abi/builtin_setjmp.c`), in
/// functions that keep xmm6 to xmm15 for their callers too: at both levels,
/// the program prints what it does compiled by clang with `setjmp` and
/// `longjmp`. (Those builtins of clang lose the frame on this target.)
#[test]
fn builtin_setjmp_comes_back_on_windows() {
    let Some(wine) = tools("__builtin_setjmp") else { return };
    let reference = Reference::new("builtin_setjmp");
    let abi = root().join("abi/builtin_setjmp.c");
    let support = root().join("abi/windows_support.c");
    let by_clang = [("a.obj", &["PLAIN", "SIDE_A"][..]), ("b.obj", &["PLAIN"])]
        .map(|(name, defines)| reference.clang(&abi, name, "-O1", defines));
    let around = reference.clang(&support, "support.obj", "-O1", &[]);
    let [a, b] = by_clang;
    let want = run_wine(&wine, &reference.link(&[a, b, around], "cc.exe"));
    let printed = want.0.lines().count();
    assert!(printed > 240, "{printed} lines: {want:?}");
    for (one, other) in [(Level::O0, Level::O0), (Level::O2, Level::O2), (Level::O0, Level::O2)] {
        let mut program = compiled(&support, one, &[]);
        msvcrt::add_start(&mut program).unwrap();
        let sides = [compiled(&abi, one, &["SIDE_A"]), compiled(&abi, other, &[])];
        let objects = [object(&program), object(&sides[0]), object(&sides[1])];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let got = run_wine(&wine, &reference.dir.write(&format!("{one:?}-{other:?}.exe"), exe));
        assert_eq!(got, want, "side A at {one:?}, side B at {other:?}");
    }
}

/// `_Float16` between ryvex-c and clang (`abi/half.c`): a variable one in the
/// register of floats and in that of integers, and the values and the
/// operations of `abi/half_values.c`.
#[test]
fn ryvex_c_and_clang_have_the_floats_of_16_bits_of_windows() {
    let Some(wine) = tools("_Float16 between ryvex-c and clang") else { return };
    both_ways(&wine, "half", 527);
    both_ways(&wine, "half_values", 19);
}

/// The two sides of `abi/{name}.c`, compiled by ryvex-c and by clang in
/// the four combinations, linked by `lld-link`, and both by ryvex-c linked
/// by RYVEX: what each prints, more than `lines` lines, must be the same.
fn both_ways(wine: &Path, name: &str, lines: usize) {
    let reference = Reference::new(name);
    let abi = root().join(format!("abi/{name}.c"));
    let support = root().join("abi/windows_support.c");
    let sides = [&["SIDE_A"][..], &[]];
    let by_clang =
        [reference.clang(&abi, "a.clang.obj", "-O1", sides[0]), reference.clang(&abi, "b.clang.obj", "-O1", sides[1])];
    let around = reference.clang(&support, "support.obj", "-O1", &[]);
    // Both sides by clang: what the others must print.
    let want = run_wine(wine, &reference.link(&[by_clang[0].clone(), by_clang[1].clone(), around.clone()], "cc.exe"));
    let printed = want.0.lines().count();
    assert!(printed > lines, "{printed} lines: {want:?}");
    assert_eq!(want.2, Some((printed % 100 + 1) as i32));
    for level in LEVELS {
        let modules = sides.map(|defines| compiled(&abi, level, defines));
        let by_ryvex = ["a", "b"].map(|side| format!("{side}.{level:?}.obj"));
        let by_ryvex = [0, 1]
            .map(|i| reference.dir.write(&by_ryvex[i], ryvex_codegen::write_object(&object(&modules[i])).unwrap()));
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!("{}{}-{level:?}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let got = run_wine(wine, &reference.link(&[pick(a, 0), pick(b, 1), around.clone()], &name));
            assert_eq!(got, want, "{name}: side A by {}, side B by {}", who(a), who(b));
        }
        // Everything by RYVEX, its linker included: three objects, the
        // entry in the one that has `main`.
        let mut program = compiled(&support, level, &[]);
        msvcrt::add_start(&mut program).unwrap();
        let objects = [object(&program), object(&modules[0]), object(&modules[1])];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let got = run_wine(wine, &reference.dir.write(&format!("ryvex-{level:?}.exe"), exe));
        assert_eq!(got, want, "all by RYVEX at {level:?}");
    }
}

/// What `windows/c/constructors.c` prints: the constructors by priority,
/// those of one priority in the order of the objects, `main`, the function
/// a constructor gave `atexit`, then the destructors by priority.
const STRUCTORS: &str = "\
second: constructor 101
first: constructor 150
second: constructor 200
first: constructor 400
first: constructor
second: constructor
second: constructor 65535
main: 1111 steps
atexit: given by a constructor
second: destructor 200
first: destructor 300
first: destructor, -1 steps
second: destructor
";

/// Constructors and destructors of several priorities in two objects, each
/// compiled by ryvex-c or by clang, linked by `lld-link`, and both by
/// ryvex-c linked by RYVEX: they run in the order they run in the program
/// of clang, at both levels.
#[test]
fn constructors_and_destructors_run_in_the_order_of_clang() {
    let Some(wine) = tools("constructors and destructors") else { return };
    let reference = Reference::new("structors");
    let source = root().join("windows/c/constructors.c");
    let halves = [&["FIRST"][..], &["SECOND"]];
    let by_clang = [0, 1].map(|i| reference.clang(&source, &format!("{i}.clang.obj"), "-O1", halves[i]));
    let want = run_wine(&wine, &reference.link(&by_clang, "cc.exe"));
    assert_eq!(want, (STRUCTORS.to_string(), String::new(), Some(0)));
    for level in LEVELS {
        let modules = halves.map(|defines| compiled(&source, level, defines));
        let by_ryvex = [0, 1].map(|i| {
            let bytes = ryvex_codegen::write_object(&object(&modules[i])).unwrap();
            reference.dir.write(&format!("{i}.{level:?}.obj"), bytes)
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, half: usize| if ryvex { by_ryvex[half].clone() } else { by_clang[half].clone() };
            let name = format!("{}{}-{level:?}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let got = run_wine(&wine, &reference.link(&[pick(a, 0), pick(b, 1)], &name));
            assert_eq!(got, want, "{name}: the first half by {}, the second by {}", who(a), who(b));
        }
        // Both by RYVEX, its linker included: the entry is in the object of
        // `main`, the marks of the tables too.
        let mut first = modules[0].clone();
        msvcrt::add_tables(&mut first).unwrap();
        msvcrt::add_start(&mut first).unwrap();
        let objects = [object(&first), object(&modules[1])];
        let exports: Vec<&str> = msvcrt::functions().collect();
        let dlls = [pe::Dll { name: msvcrt::DLL, functions: &exports }];
        let exe = pe::link_executable_with(&objects, msvcrt::START, &dlls).unwrap();
        let got = run_wine(&wine, &reference.dir.write(&format!("ryvex-{level:?}.exe"), exe));
        assert_eq!(got, want, "all by RYVEX at {level:?}");
        // Whole, in one module: the program of `ryvex cc`.
        let exe = win64::compile_c_executable(&compiled(&source, level, &[]), &[]).unwrap();
        let got = run_wine(&wine, &reference.dir.write(&format!("whole-{level:?}.exe"), exe));
        assert_eq!(got, want, "whole by RYVEX at {level:?}");
    }
}

/// The sections of the constructors and destructors of an object of
/// ryvex-c are those of clang's for the same source: the same names, the
/// same characteristics, one address each, relocated to the same functions.
#[test]
fn constructors_and_destructors_are_in_the_sections_of_clang() {
    if ["clang", "llvm-readobj"].iter().any(|t| !have(t)) {
        eprintln!("the sections of constructors: no clang or llvm-readobj: skipped");
        return;
    }
    let reference = Reference::new("structor-sections");
    let source = root().join("windows/c/constructors.c");
    let want = structor_sections(&reference.clang(&source, "clang.obj", "-O1", &[]));
    assert_eq!(want.len(), 8, "{want:?}");
    for level in LEVELS {
        let bytes = ryvex_codegen::write_object(&object(&compiled(&source, level, &[]))).unwrap();
        let got = structor_sections(&reference.dir.write(&format!("{level:?}.obj"), bytes));
        assert_eq!(got, want, "{level:?}");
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

fn who(ryvex: bool) -> &'static str {
    if ryvex { "ryvex-c" } else { "clang" }
}

/// The libraries an executable imports and the symbols it takes from each,
/// as `llvm-readobj` reads them; `None`, with a message, without it.
fn imports(name: &str, exe: &[u8]) -> Option<Vec<(String, Vec<String>)>> {
    if !have("llvm-readobj") {
        eprintln!("{name}: no llvm-readobj: the imports are not read");
        return None;
    }
    let dir = TempDir::new(name);
    let out = Command::new("llvm-readobj").arg("--coff-imports").arg(dir.write("program.exe", exe)).output().unwrap();
    assert!(out.status.success() && out.stderr.is_empty(), "llvm-readobj: {}", String::from_utf8_lossy(&out.stderr));
    let mut found: Vec<(String, Vec<String>)> = vec![];
    for line in String::from_utf8_lossy(&out.stdout).lines().map(str::trim) {
        if let Some(dll) = line.strip_prefix("Name: ") {
            found.push((dll.to_string(), vec![]));
        } else if let Some(symbol) = line.strip_prefix("Symbol: ") {
            let symbol = symbol.split(' ').next().unwrap().to_string();
            found.last_mut().expect("a library").1.push(symbol);
        }
    }
    for (_, symbols) in &mut found {
        symbols.sort();
    }
    Some(found)
}

/// An executable imports what its module uses and nothing else: from
/// `msvcrt.dll`, from the libraries it is given, and from `kernel32.dll`
/// for the requests to the system.
#[test]
fn an_executable_imports_what_the_program_uses() {
    let hello = compiled_text("int printf(const char *, ...);\nint main(void) { printf(\"hi\\n\"); return 3; }\n");
    let exe = win64::compile_c_executable(&hello.unwrap(), &[]).unwrap();
    assert_eq!(&exe[..2], b"MZ");
    if let Some(found) = imports("imports-hello", &exe) {
        let wanted = ["__getmainargs", "_set_output_format", "exit", "printf"].map(String::from).to_vec();
        assert_eq!(found, [(msvcrt::DLL.to_string(), wanted)]);
    }

    // A function `msvcrt.dll` does not have, from the library that has it;
    // a variable, through the address the loader writes; a request to the
    // system.
    let text = "
double cbrt(double);
double sqrt(double);
__declspec(dllimport) extern int _fmode;
int main(int argc, char **argv) {
    __ryvex_write(1, \"x\", 1);
    return (int)(cbrt(8.5) + sqrt(argc)) + _fmode;
}
";
    let module = compiled_text(text).unwrap();
    let ucrt = [pe::Dll { name: UCRT, functions: &["cbrt"] }];
    let exe = win64::compile_c_executable(&module, &ucrt).unwrap();
    if let Some(found) = imports("imports-several", &exe) {
        let names = |symbols: &[&str]| symbols.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            found,
            [
                (UCRT.to_string(), names(&["cbrt"])),
                (msvcrt::DLL.to_string(), names(&["__getmainargs", "_fmode", "_set_output_format", "exit", "sqrt"])),
                (windows::KERNEL32.to_string(), names(&["GetStdHandle", "WriteFile"])),
            ]
        );
    }
    // Without that library the function is refused, here and not when the
    // program is loaded.
    let refused = win64::compile_c_executable(&module, &[]).unwrap_err().0;
    assert!(refused.contains("cbrt") && refused.contains(msvcrt::DLL), "{refused}");
}

/// What cannot be linked is told when the program is linked.
#[test]
fn symbols_no_library_has_are_refused() {
    let link =
        |text: &str| win64::compile_c_executable(&compiled_text(text).unwrap(), &[]).map(|_| ()).map_err(|e| e.0);
    let unknown = link("int frobnicate(int);\nint main(void) { return frobnicate(1); }\n").unwrap_err();
    assert_eq!(unknown, "undefined symbol frobnicate: msvcrt.dll does not have it");
    let data = link("extern int missing;\nint main(void) { return missing; }\n").unwrap_err();
    assert_eq!(data, "undefined symbol missing: msvcrt.dll does not have it");
    // In the initializer of a variable too.
    let pointed = link("int frobnicate(int);\nint (*f)(int) = frobnicate;\nint main(void) { return f(1); }\n");
    assert_eq!(pointed.unwrap_err(), "undefined symbol frobnicate: msvcrt.dll does not have it");
    // One that may be absent, and another name of a function of the program.
    link(
        "int frobnicate(int) __attribute__((weak));\nint one(void) { return 1; }\n\
         int other(void) __attribute__((alias(\"one\")));\n\
         int main(void) { return frobnicate ? frobnicate(1) : other(); }\n",
    )
    .unwrap();
    // The functions of C99 `msvcrt.dll` lacks.
    for name in ["snprintf", "strtoll", "round"] {
        let refused = link(&format!("int {name}();\nint main(void) {{ return {name}(); }}\n")).unwrap_err();
        assert!(refused.starts_with(&format!("undefined symbol {name}:")), "{refused}");
    }
    // A variable of the library is only reached through the address the
    // loader writes for it.
    let plain = link("extern int _fmode;\nint main(void) { return _fmode; }\n").unwrap_err();
    assert_eq!(plain, "_fmode is a variable of msvcrt.dll: it must be declared with __declspec(dllimport)");
    link("__declspec(dllimport) extern int _fmode;\nint main(void) { return _fmode; }\n").unwrap();
    // That address is not known before the program is loaded.
    let constant = compiled_text("__declspec(dllimport) extern int _fmode;\nint *p = &_fmode;\n").unwrap_err();
    assert!(constant.contains("the address of '_fmode', a variable of a library, is not constant"), "{constant}");
    // A program has a `main` the entry can call.
    assert_eq!(link("int f(void) { return 1; }\n").unwrap_err(), "no main function");
    let odd = link("int main(long long a) { return (int)a; }\n").unwrap_err();
    assert!(odd.starts_with("main takes"), "{odd}");
    link("void exit(int);\nvoid main(void) { exit(3); }\n").unwrap();
    link("int main(int argc, char **argv, char **envp) { return argc + (argv != envp); }\n").unwrap();
}

/// The names of the tables of `msvcrt.dll` are exported by the library of
/// the wine installed here, when its file is found and `llvm-readobj` is
/// there to read it.
#[test]
fn the_table_of_msvcrt_names_what_the_library_exports() {
    let directories = [
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows",
        "/usr/lib/wine/x86_64-windows",
        "/usr/lib64/wine/x86_64-windows",
        "/usr/local/lib/wine/x86_64-windows",
        "/opt/wine-stable/lib/wine/x86_64-windows",
        "/opt/wine-devel/lib/wine/x86_64-windows",
        "/opt/wine-staging/lib/wine/x86_64-windows",
    ];
    let Some(dll) = directories.iter().map(|d| Path::new(d).join(msvcrt::DLL)).find(|p| p.is_file()) else {
        eprintln!("no msvcrt.dll of wine in the directories known: skipped");
        return;
    };
    if !have("llvm-readobj") {
        eprintln!("no llvm-readobj: skipped");
        return;
    }
    let out = Command::new("llvm-readobj").arg("--coff-exports").arg(&dll).output().unwrap();
    assert!(out.status.success(), "llvm-readobj: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let exported: std::collections::HashSet<&str> =
        text.lines().filter_map(|l| l.trim().strip_prefix("Name: ")).collect();
    assert!(exported.len() > 1000, "{} exports in {}", exported.len(), dll.display());
    let missing: Vec<&str> = msvcrt::functions().chain(msvcrt::variables()).filter(|n| !exported.contains(n)).collect();
    assert!(missing.is_empty(), "{} does not export {missing:?}", dll.display());
}
