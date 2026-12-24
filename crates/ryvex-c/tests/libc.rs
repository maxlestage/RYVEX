//! The headers of the C library RYVEX has for Windows (`msvcrt.dll`) and
//! macOS (libSystem), without running anything for those systems:
//!
//! - a header of Windows declares no function and no variable the library
//!   does not export: what it adds to the library, it defines;
//! - every header compiles alone, twice, and with all the others, for each
//!   target;
//! - the types and the constants are those of the system: sizes, offsets
//!   and values, as ryvex-c and as clang compute them;
//! - clang reads the headers written to a directory, and no other header,
//!   without a warning;
//! - the programs of `tests/libc`, one for each header, print on Linux the
//!   text beside them, compiled by ryvex-c with the headers of the system:
//!   the text the tests of Windows compare with is what C says.
//!
//! The programs themselves run for Windows in `windows.rs` and are linked
//! for macOS in `macos.rs`. The tests that need clang or `cc` are skipped,
//! with a message, without them.

use ryvex_c::{Arch, Level, Options, Os, Target, parse, pp};
use ryvex_codegen::{Backend, elf, msvcrt};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

const WINDOWS: Target = Target::new(Arch::X86_64, Os::Windows);
const MACOS_ARM: Target = Target::new(Arch::Aarch64, Os::Macos);
const MACOS_INTEL: Target = Target::new(Arch::X86_64, Os::Macos);
const TARGETS: [Target; 3] = [WINDOWS, MACOS_ARM, MACOS_INTEL];

/// The headers of C17 RYVEX does not have: threads and the characters of
/// Unicode.
const ABSENT: [&str; 2] = ["threads.h", "uchar.h"];

/// The headers of C17.
const C17: [&str; 29] = [
    "assert.h",
    "complex.h",
    "ctype.h",
    "errno.h",
    "fenv.h",
    "float.h",
    "inttypes.h",
    "iso646.h",
    "limits.h",
    "locale.h",
    "math.h",
    "setjmp.h",
    "signal.h",
    "stdalign.h",
    "stdarg.h",
    "stdatomic.h",
    "stdbool.h",
    "stddef.h",
    "stdint.h",
    "stdio.h",
    "stdlib.h",
    "stdnoreturn.h",
    "string.h",
    "tgmath.h",
    "threads.h",
    "time.h",
    "uchar.h",
    "wchar.h",
    "wctype.h",
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-c-libc-{name}-{}", std::process::id()));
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

fn have(tool: &str) -> bool {
    let ok = Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {tool}: skipped");
    }
    ok
}

/// The names of every header RYVEX has for a system.
fn names(os: Os) -> Vec<&'static str> {
    ryvex_c::builtin_headers(os).map(|(name, _)| name).collect()
}

/// A source that includes headers, in the order given.
fn including<'a>(headers: impl IntoIterator<Item = &'a str>) -> String {
    headers.into_iter().map(|h| format!("#include <{h}>\n")).collect()
}

/// The name of a target for clang.
fn clang_target(target: Target) -> &'static str {
    match (target.os, target.arch) {
        (Os::Windows, _) => "--target=x86_64-pc-windows-msvc",
        (_, Arch::Aarch64) => "--target=arm64-apple-macos11",
        _ => "--target=x86_64-apple-macos11",
    }
}

/// The headers of a system written to a directory, for clang.
fn written(dir: &TempDir, os: Os) -> PathBuf {
    let include = dir.path(&format!("include-{}", os.name()));
    std::fs::create_dir_all(&include).unwrap();
    for (name, text) in ryvex_c::builtin_headers(os) {
        std::fs::write(include.join(name), text).unwrap();
    }
    include
}

/// What clang says of a source it only checks, with the headers of RYVEX
/// and no other: nothing when all is well, every warning being an error.
fn clang_checks(target: Target, include: &Path, source: &Path, options: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("clang");
    cmd.args([clang_target(target), "-std=c17", "-fsyntax-only", "-nostdinc", "-Wall", "-Wextra", "-Werror"]);
    if target.os == Os::Windows {
        // clang knows `_setjmp` with one parameter, the one of the 32-bit
        // library; the 64-bit one takes the frame too.
        cmd.arg("-Wno-incompatible-library-redeclaration");
    }
    let out = cmd.args(options).arg("-I").arg(include).arg(source).output().unwrap();
    if out.status.success() && out.stderr.is_empty() {
        Ok(())
    } else {
        Err(format!("clang for {}, {}:\n{}", target.name(), source.display(), String::from_utf8_lossy(&out.stderr)))
    }
}

/// The functions a source declares without defining them, and the
/// variables it imports from a library.
fn declared(source: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let options = Options::for_target(WINDOWS, Level::O0);
    let mut pp = pp::Preprocessor::new(&options);
    let tokens = pp.run("all.c", None, Rc::from(source), &options).unwrap_or_else(|e| panic!("{}", e.render(&pp.map)));
    let unit = parse::parse_for(tokens, WINDOWS)
        .unwrap_or_else(|e| panic!("{}", e.iter().map(|e| e.render(&pp.map).to_string()).collect::<String>()));
    let defined: BTreeSet<&str> = unit.functions.iter().map(|f| &*f.name).collect();
    let functions = unit.func_types.keys().filter(|f| !defined.contains(&***f)).map(|f| f.to_string()).collect();
    (functions, unit.dllimports.iter().map(|v| v.to_string()).collect())
}

/// Every function a header of Windows declares and does not define is one
/// `msvcrt.dll` exports, and so is every variable: no program that compiles
/// with these headers names what the library lacks, but for the 24 functions
/// on complex numbers of MinGW-w64, which the linker refuses with the reason
/// when the libraries of MinGW-w64 are not there. Each header alone, then all
/// together.
#[test]
fn the_headers_of_windows_declare_only_what_the_library_exports() {
    let headers = names(Os::Windows);
    let mut sources: Vec<String> = headers.iter().map(|h| including([*h])).collect();
    sources.push(including(headers.iter().copied()));
    let (mut functions, mut variables) = (BTreeSet::new(), BTreeSet::new());
    for source in &sources {
        let (f, v) = declared(source);
        functions.extend(f);
        variables.extend(v);
    }
    let (of_mingw, missing): (Vec<&String>, Vec<&String>) =
        functions.iter().filter(|f| !msvcrt::has_function(f)).partition(|f| msvcrt::complex_of_mingw(f));
    assert!(missing.is_empty(), "declared and not exported by msvcrt.dll: {missing:?}");
    assert_eq!(of_mingw.len(), 24, "{of_mingw:?}");
    // The check does check: a function of C99 the library lacks is seen.
    let (lacking, _) = declared("double fma(double, double, double);\nint used(void) { return 0; }\n");
    assert_eq!(lacking.iter().collect::<Vec<_>>(), ["fma"]);
    assert!(!msvcrt::has_function("fma"));
    let missing: Vec<&String> = variables.iter().filter(|v| !msvcrt::has_variable(v)).collect();
    assert!(missing.is_empty(), "imported and not exported by msvcrt.dll: {missing:?}");
    // The check saw the declarations: those of C89 at least.
    assert!(functions.len() >= 250, "{} functions", functions.len());
    for known in ["printf", "malloc", "strtod", "_setjmp", "longjmp", "wcslen", "_errno", "__iob_func", "_vsnprintf"] {
        assert!(functions.contains(known), "{known} is not declared");
    }
    // And what the library lacks is defined, or not there at all.
    for defined in ["snprintf", "strtoll", "round", "lrint", "fesetround", "iswblank", "strtoimax", "timespec_get"] {
        assert!(!functions.contains(defined), "{defined} is only declared");
        assert!(!msvcrt::has_function(defined), "{defined} is exported: declare it");
    }
}

/// Each header compiles alone, read twice, and with all the others in both
/// orders, for every target; an empty program that includes them all needs
/// nothing from the C library.
#[test]
fn every_header_compiles_for_every_target() {
    for target in TARGETS {
        let options = Options::for_target(target, Level::O0);
        let headers = names(target.os);
        let compile = |what: &str, source: &str| {
            let source = format!("{source}int main(void) {{ return 0; }}\n");
            ryvex_c::compile_str("headers.c", &source, &options)
                .unwrap_or_else(|e| panic!("{what} for {}: {e}", target.name()))
        };
        for h in &headers {
            compile(h, &including([*h, *h]));
        }
        let all = compile("all the headers", &including(headers.iter().copied()));
        compile("all the headers, the last first", &including(headers.iter().rev().copied()));
        assert_eq!(ryvex_c::external_symbols(&all), [] as [&str; 0], "{}", target.name());
    }
}

/// The names of the headers: all of C17 but two, the same for Windows and
/// macOS; Linux has those of the compiler only, its C library has its own.
#[test]
fn the_headers_are_those_of_c17() {
    for os in [Os::Windows, Os::Macos] {
        let names = names(os);
        for h in C17 {
            assert_eq!(names.contains(&h), !ABSENT.contains(&h), "{h} for {}", os.name());
        }
        let unique: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "a header twice for {}", os.name());
        assert!(ryvex_c::libc_headers(os).iter().all(|(name, text)| names.contains(name) && !text.is_empty()));
    }
    assert_eq!(names(Os::Windows), names(Os::Macos));
    assert!(ryvex_c::libc_headers(Os::Linux).is_empty());
    let linux = names(Os::Linux);
    assert!(linux.contains(&"stddef.h") && !linux.contains(&"stdio.h"), "{linux:?}");
}

/// A directory of headers given for the system (`--sysroot`) replaces those
/// of RYVEX for the C library, and leaves those of the compiler.
#[test]
fn a_directory_of_system_headers_replaces_those_of_the_c_library() {
    let dir = TempDir::new("sysroot");
    dir.write("stdio.h", "#define FROM_THE_DIRECTORY 42\n");
    let source = "#include <stddef.h>\n#include <stdio.h>\nint v = FROM_THE_DIRECTORY; size_t n;\n";
    for target in TARGETS {
        let mut options = Options::for_target(target, Level::O0);
        assert!(ryvex_c::compile_str("own.c", source, &options).is_err(), "{}", target.name());
        options.system_include_dirs = Some(vec![dir.0.clone()]);
        ryvex_c::compile_str("own.c", source, &options).unwrap_or_else(|e| panic!("{}: {e}", target.name()));
        let lost = ryvex_c::compile_str("lost.c", "#include <stdlib.h>\n", &options);
        assert!(lost.is_err(), "{}: stdlib.h found without its directory", target.name());
    }
}

/// What both systems agree on.
const LAYOUT: &str = r#"
#define SAME(what, value) _Static_assert((what) == (value), #what)
#define SIZE(type, size) _Static_assert(sizeof(type) == (size), #type)
SIZE(size_t, 8); SIZE(time_t, 8); SIZE(fpos_t, 8); SIZE(sig_atomic_t, 4);
SIZE(div_t, 8); SIZE(lldiv_t, 16); SIZE(imaxdiv_t, 16); SIZE(struct timespec, 16);
SIZE(wctrans_t, 4);
SAME(EOF, -1); SAME(SEEK_SET, 0); SAME(SEEK_CUR, 1); SAME(SEEK_END, 2);
SAME(EXIT_SUCCESS, 0); SAME(EXIT_FAILURE, 1); SAME(FOPEN_MAX, 20);
SAME(EDOM, 33); SAME(ERANGE, 34); SAME(ENOENT, 2); SAME(EINVAL, 22);
SAME(SIGINT, 2); SAME(SIGILL, 4); SAME(SIGFPE, 8); SAME(SIGSEGV, 11); SAME(SIGTERM, 15);
SAME(LC_ALL, 0); SAME(LC_TIME, 5); SAME(TIME_UTC, 1);
SAME(offsetof(struct tm, tm_sec), 0); SAME(offsetof(struct tm, tm_isdst), 32);
SAME(offsetof(struct lconv, decimal_point), 0); SAME(offsetof(struct lconv, grouping), 16);
SAME(offsetof(struct timespec, tv_nsec), 8);
SAME(FE_ALL_EXCEPT, FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW | FE_UNDERFLOW | FE_INEXACT);
SAME(FE_TONEAREST, 0);
SAME(sizeof(INT64_C(1)), 8); SAME(sizeof(PRId64) > 2, 1);
SAME(FP_NAN != FP_INFINITE && FP_ZERO != FP_NORMAL && FP_SUBNORMAL != FP_NORMAL, 1);
"#;

/// The C library of Windows: `long` has 32 bits, a wide character 16, and
/// the constants are those of `msvcrt.dll`.
const LAYOUT_WINDOWS: &str = r#"
SIZE(jmp_buf, 256); SAME(_Alignof(jmp_buf), 16);
SIZE(FILE, 48); SIZE(struct tm, 36); SIZE(struct lconv, 88);
SIZE(clock_t, 4); SIZE(ldiv_t, 8); SIZE(mbstate_t, 4); SIZE(va_list, 8);
SIZE(wchar_t, 2); SIZE(wint_t, 2); SIZE(wctype_t, 2); SIZE(fenv_t, 8); SIZE(fexcept_t, 4);
SAME(WEOF, 0xffff); SAME(WCHAR_MAX, 0xffff); SAME(WCHAR_MIN, 0);
SAME(RAND_MAX, 0x7fff); SAME(BUFSIZ, 512); SAME(CLOCKS_PER_SEC, 1000);
SAME(FILENAME_MAX, 260); SAME(L_tmpnam, 260); SAME(TMP_MAX, 32767);
SAME(_IOFBF, 0); SAME(_IOLBF, 0x40); SAME(_IONBF, 4);
SAME(EILSEQ, 42); SAME(SIGABRT, 22);
SAME(FE_INEXACT, 1); SAME(FE_INVALID, 0x10); SAME(FE_TOWARDZERO, 0x300);
"#;

/// libSystem: the types of BSD, and a `jmp_buf` for each processor.
const LAYOUT_MACOS: &str = r#"
#ifdef __aarch64__
SIZE(jmp_buf, 192); SIZE(sigjmp_buf, 196); SIZE(va_list, 8);
SAME(FE_INVALID, 1); SAME(FE_INEXACT, 0x10); SAME(FE_TOWARDZERO, 0xc00000);
#else
SIZE(jmp_buf, 148); SIZE(sigjmp_buf, 152); SIZE(va_list, 24);
SAME(FE_INVALID, 1); SAME(FE_INEXACT, 0x20); SAME(FE_TOWARDZERO, 0xc00);
#endif
SAME(_Alignof(jmp_buf), 4);
SIZE(struct tm, 56); SIZE(struct lconv, 96); SIZE(mbstate_t, 128);
SAME(offsetof(struct tm, tm_gmtoff), 40); SAME(offsetof(struct tm, tm_zone), 48);
SIZE(clock_t, 8); SIZE(ldiv_t, 16);
SIZE(wchar_t, 4); SIZE(wint_t, 4); SIZE(wctype_t, 4); SIZE(fenv_t, 16); SIZE(fexcept_t, 2);
SAME(WEOF, -1); SAME(WCHAR_MAX, 0x7fffffff); SAME(WCHAR_MIN, -WCHAR_MAX - 1);
SAME(RAND_MAX, 0x7fffffff); SAME(BUFSIZ, 1024); SAME(CLOCKS_PER_SEC, 1000000);
SAME(FILENAME_MAX, 1024); SAME(L_tmpnam, 1024);
SAME(_IOFBF, 0); SAME(_IOLBF, 1); SAME(_IONBF, 2);
SAME(EILSEQ, 92); SAME(SIGABRT, 6); SAME(EAGAIN, 35); SAME(ENOSYS, 78);
SAME(sizeof(stdin), 8);
"#;

/// The source of the checks of a target.
fn layout(target: Target) -> String {
    let own = if target.os == Os::Windows { LAYOUT_WINDOWS } else { LAYOUT_MACOS };
    format!("{}{LAYOUT}{own}", including(names(target.os)))
}

/// The types and the constants of the headers are those the C library of
/// each system was built with, for ryvex-c and for clang alike.
#[test]
fn types_and_constants_are_those_of_the_system() {
    for target in TARGETS {
        let options = Options::for_target(target, Level::O0);
        ryvex_c::compile_str("layout.c", &layout(target), &options)
            .unwrap_or_else(|e| panic!("{}: {e}", target.name()));
        // The checks do check.
        let wrong = format!("{}SIZE(struct tm, 44);\n", layout(target));
        assert!(ryvex_c::compile_str("layout.c", &wrong, &options).is_err(), "{}", target.name());
    }
    if !have("clang") {
        return;
    }
    let dir = TempDir::new("layout");
    for target in TARGETS {
        let source = dir.write(&format!("layout-{}.c", target.name()), layout(target));
        clang_checks(target, &written(&dir, target.os), &source, &[]).unwrap_or_else(|e| panic!("{e}"));
    }
}

/// Another compiler reads the headers: clang, given their directory and no
/// other, checks each one alone and all together without a warning, and
/// the programs of `tests/libc` too.
#[test]
fn clang_reads_the_headers() {
    if !have("clang") {
        return;
    }
    let dir = TempDir::new("clang");
    let mut failures = vec![];
    let mut checks = 0;
    for target in TARGETS {
        let include = written(&dir, target.os);
        let headers = names(target.os);
        let mut sources: Vec<PathBuf> =
            headers.iter().map(|h| dir.write(&format!("only-{h}.c"), including([*h, *h]))).collect();
        sources.push(dir.write("all.c", including(headers.iter().copied())));
        sources.push(dir.write("reversed.c", including(headers.iter().rev().copied())));
        for source in sources {
            checks += 1;
            failures.extend(clang_checks(target, &include, &source, &[]).err());
        }
        // One program asks `snprintf` for less than the text, to see what
        // it does then.
        for (_, program, _) in library_programs() {
            checks += 1;
            failures.extend(clang_checks(target, &include, &program, &["-Wno-format-truncation"]).err());
        }
    }
    assert!(failures.is_empty(), "{} of {checks} checks:\n{}", failures.len(), failures.join("\n"));
    assert!(checks >= 3 * (26 + 2 + 17), "{checks} checks");
}

/// The programs of `tests/libc`: the name, the file, and the text it must
/// print.
fn library_programs() -> Vec<(String, PathBuf, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/libc");
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    found.sort();
    let text = |p: &Path| std::fs::read_to_string(p.with_extension("out")).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    found.into_iter().map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), p.clone(), text(&p))).collect()
}

/// A command whose program finds every signal of C as C says it is when a
/// program starts: a shell without job control runs a job in the background
/// (`cargo test &` in a script) with SIGINT ignored, which each program it
/// starts inherits, and `signal(SIGINT, f)` gives `SIG_IGN` there.
fn with_default_signals(command: &mut Command) -> &mut Command {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe extern "C" {
            fn signal(number: i32, handler: usize) -> usize;
        }
        // SIGINT, SIGILL, SIGABRT, SIGFPE, SIGSEGV and SIGTERM.
        let reset = || {
            for number in [2, 4, 6, 8, 11, 15] {
                // SAFETY: SIG_DFL is 0, and `signal` may be called between
                // `fork` and `exec`.
                unsafe { signal(number, 0) };
            }
            Ok(())
        };
        // SAFETY: the closure only calls `signal`.
        unsafe { command.pre_exec(reset) };
    }
    command
}

/// The texts the programs must print are not those of one C library: on
/// Linux, with the headers and the library of the system, the programs
/// compiled by ryvex-c print them too.
#[test]
fn the_programs_print_the_same_on_linux() {
    let cc = Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success());
    if !cfg!(target_os = "linux") || Arch::host() != Some(Arch::X86_64) || !cc {
        eprintln!("the programs on Linux: skipped, needs Linux on x86-64 with cc");
        return;
    }
    let dir = TempDir::new("linux");
    let mut failures = vec![];
    let mut runs = 0;
    for (name, path, want) in library_programs() {
        for level in [Level::O0, Level::O2] {
            let what = format!("{name} at {level:?}");
            let module =
                ryvex_c::compile(&path, &Options::new(Arch::X86_64, level)).unwrap_or_else(|e| panic!("{what}: {e}"));
            let object = elf::write_object(&ryvex_x64::X64.compile(&module).unwrap()).unwrap();
            let object = dir.write(&format!("{name}-{level:?}.o"), object);
            let exe = dir.path(&format!("{name}-{level:?}"));
            let linked =
                Command::new("cc").arg("-no-pie").arg(&object).arg("-o").arg(&exe).arg("-lm").output().unwrap();
            assert!(linked.status.success(), "{what}: {}", String::from_utf8_lossy(&linked.stderr));
            let mut program = Command::new(&exe);
            program.args(["one", "two words"]).current_dir(&dir.0);
            let out = with_default_signals(&mut program).output().unwrap();
            runs += 1;
            let printed = String::from_utf8_lossy(&out.stdout);
            if printed != want || out.status.code() != Some(0) {
                failures.push(format!("{what}: {:?}\ngot\n{printed}\nwant\n{want}", out.status));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {runs} runs differ:\n{}", failures.len(), failures.join("\n"));
    assert!(runs >= 30, "{runs} runs");
}
