//! LLVM IR for Windows on x86-64, run under wine. The C programs are those
//! of the tests of ryvex-c; clang compiles them to LLVM IR for
//! `x86_64-pc-windows-msvc` with the headers RYVEX has for Windows, the IR
//! is imported, and RYVEX links the executable, the C library imported from
//! `msvcrt.dll`, as `ryvex ir build` does:
//!
//! - whole programs, without optimization and with the optimizers of clang
//!   and of RYVEX, print and return what the same programs compiled by
//!   ryvex-c do;
//! - the programs of the C library (`tests/libc`, one for each header)
//!   print what C says they must: the text beside each;
//! - the calling convention between the importer and clang: the two sides
//!   of `abi/abi.c`, of `abi/int128.c` and of `abi/many_variable.c` (40 and
//!   100 variable arguments of mixed types), and of `tests/linked/vectors.c`
//!   (vectors of 8, 16 and 32 bytes as arguments, named and variable, and
//!   as results in xmm0 and xmm1, for the triples of Microsoft and of
//!   MinGW), one imported from the IR and the other
//!   compiled by clang to an object, in the four combinations, linked by
//!   `lld-link`. Whatever compiles a side, the program prints the same;
//! - thread-local variables (`linked/thread_locals.c`), in several threads:
//!   the two sides by the importer and by clang, in the four combinations,
//!   linked by `lld-link` with the directory a C library brings, and by
//!   RYVEX, which writes its own; and the whole program in one module;
//! - the triples of MinGW, whose `long double` has 80 bits: refused as soon
//!   as a program computes with one;
//! - what is refused, and how it is said (these need no tool).
//!
//! No test runs on Windows itself. The tests that run programs are skipped,
//! with a message, without clang, `lld-link`, `llvm-dlltool` or wine.
//!
//! `RYVEX_LLVM_ONLY=name` runs only the programs whose file name contains
//! `name`.

use ryvex_codegen::{Arch, Backend, Os, Target, msvcrt};
use ryvex_ir::{Module, verify};
use ryvex_x64::{X64, win64};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const MSVC: &str = "x86_64-pc-windows-msvc";

/// The levels of clang, and whether the optimizer of RYVEX runs after it.
const LEVELS: [(&str, bool); 2] = [("-O0", false), ("-O2", true)];

/// The programs of `tests/c` and `tests/libc` of ryvex-c that are not run for Windows.
const NOT_FOR_WINDOWS: [(&str, &str); 16] = [
    ("alloca.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
    (
        "complex_h.c",
        "the program of clang multiplies _Complex numbers with compiler-rt, which msvcrt.dll does not have",
    ),
    ("externs.c", "uses the variables of POSIX (optind, environ)"),
    ("floats.c", "converts to long a number that does not fit in its 32 bits: any result is right"),
    ("int_arith.c", "shifts a long by more than its 32 bits: any result is right"),
    ("int128_arith.c", "the program of clang divides __int128 with compiler-rt, which msvcrt.dll does not have"),
    ("gnu_attributes.c", "uses the headers of the GNU C library and its functions of large files"),
    ("overaligned.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
    ("readonly.c", "writes in child processes of POSIX (fork, waitpid)"),
    ("rounding.c", "the program of clang calls trunc, round, roundeven and copysign, which msvcrt.dll does not have"),
    ("volatile.c", "waits for the signals of the timers of POSIX"),
    ("vectors.c", "clang's IR has vectors the importer refuses: of 64 bytes as arguments, of i1 in memory"),
    ("vla.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
    ("vla_jumps.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
    ("vla_labels.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
    ("vla_sizeof.c", "takes memory from the stack when it runs, which the backends for Windows refuse"),
];

/// What the importer refuses of these programs: the file, the level, and
/// what it says. Without optimization clang multiplies two `long long`
/// with a check of overflow in 65 bits. Labels are stored through a
/// parameter and given to a function.
const REFUSED: [(&str, &str, &str); 3] =
    [("builtins.c", "-O0", "i65"), ("label_values.c", "-O0", "of a label"), ("label_values.c", "-O2", "of a label")];

/// The entry of the programs `lld-link` links, as the one RYVEX gives its
/// own. `_fltused` is what the objects of the Microsoft convention name
/// when they use floats.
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
        let p = std::env::temp_dir().join(format!("ryvex-llvm-windows-{name}-{}", std::process::id()));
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

/// Wine, if the tools named are there too; says which one is missing.
fn tools(test: &str, needed: &[&str]) -> Option<PathBuf> {
    if let Some(missing) = needed.iter().find(|t| !have(t)) {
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

/// The tests of ryvex-c, whose C programs these tests compile too.
fn c_tests() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests")
}

/// A module of LLVM IR imported for Windows; optimized by RYVEX with
/// `optimize`.
fn imported(text: &str, optimize: bool) -> Result<Module, String> {
    let target = Target::new(Arch::X86_64, Os::Windows);
    let mut module = ryvex_llvm::import_for(text, target).map_err(|e| e.to_string())?.module;
    verify::module(&module).map_err(|e| format!("verify: {e}"))?;
    if optimize {
        ryvex_opt::optimize(&mut module, ryvex_opt::Level::O2);
        verify::module(&module).map_err(|e| format!("verify after the optimizer: {e}"))?;
    }
    Ok(module)
}

/// A directory where clang finds the headers RYVEX has for Windows, and no
/// other.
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

    /// Runs clang for a Windows triple on a C file. A large frame is not
    /// probed by a function of a library the program does not have; and the
    /// names of POSIX the programs without a C library use are those of
    /// `msvcrt.dll`.
    fn clang(&self, triple: &str, source: &Path, out: &str, flags: &[&str], defines: &[&str]) -> PathBuf {
        let out = self.dir.path(out);
        run(Command::new("clang")
            .arg(format!("--target={triple}"))
            .args(["-ffreestanding", "-fno-builtin", "-mno-stack-arg-probe", "-w", "-Dwrite=_write"])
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

    /// What is needed to link the objects of clang: the entry, and an
    /// import library for `msvcrt.dll` made from the tables of RYVEX.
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
            .args(["-m", "i386:x86-64", "-d"])
            .arg(def)
            .arg("-l")
            .arg(self.dir.path("msvcrt.lib")));
        let start = self.dir.write("start.c", START);
        self.clang(MSVC, &start, "start.obj", &["-O1", "-c"], &[]);
    }

    /// Links objects into a program, with the entry and the C library.
    fn link(&self, objects: &[PathBuf], out: &str) -> PathBuf {
        let out = self.dir.path(out);
        let mut cmd = Command::new("lld-link");
        cmd.args(["/nologo", "/subsystem:console", "/entry:start", "/nodefaultlib"]);
        cmd.arg(format!("/out:{}", out.display())).args(objects);
        cmd.args(["start.obj", "msvcrt.lib"].map(|f| self.dir.path(f)));
        run(&mut cmd);
        out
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

fn all_of_them() -> bool {
    std::env::var("RYVEX_LLVM_ONLY").is_err()
}

/// Whole programs: imported from the IR of clang and linked by RYVEX, they
/// print and return what the programs ryvex-c compiles do.
#[test]
fn programs_run_like_those_of_ryvex_c() {
    let Some(wine) = tools("programs", &["clang"]) else { return };
    let clang = Clang::new("programs");
    let (mut failures, mut refused, mut runs) = (vec![], 0, 0);
    for path in sources(&["c", "windows/c"]) {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let options = ryvex_c::Options::for_target(Target::new(Arch::X86_64, Os::Windows), ryvex_c::Level::O0);
        let module = ryvex_c::compile(&path, &options).unwrap_or_else(|e| panic!("{name}: {e}"));
        let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = run_wine(&wine, &clang.dir.write(&format!("{name}.ref.exe"), exe));
        assert!(!want.0.is_empty(), "{name}: the program of reference prints nothing: {want:?}");
        for (level, optimize) in LEVELS {
            let module = match imported(&clang.ir(MSVC, &path, level, &[]), optimize) {
                Ok(m) => m,
                Err(e) => {
                    match REFUSED.iter().find(|(f, l, _)| *f == file && *l == level) {
                        Some((_, _, what)) if e.contains(what) => refused += 1,
                        _ => failures.push(format!("{name} at {level}: {e}")),
                    }
                    continue;
                }
            };
            let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name} at {level}: {e}"));
            let got = run_wine(&wine, &clang.dir.write(&format!("{name}{level}.exe"), exe));
            runs += 1;
            if got != want {
                failures.push(format!("{name} at {level}: got {got:?}\nwant {want:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {runs} runs differ:\n{}", failures.len(), failures.join("\n"));
    if all_of_them() {
        assert!(runs >= 38 && refused == REFUSED.len(), "{runs} runs, {refused} refused");
    }
}

/// The C library of Windows through the headers of RYVEX: each program,
/// compiled by clang and imported, prints what C says, with nothing
/// imported but `msvcrt.dll`.
#[test]
fn programs_of_the_c_library_print_what_c_says() {
    let Some(wine) = tools("the C library", &["clang"]) else { return };
    let clang = Clang::new("libc");
    let (mut failures, mut runs) = (vec![], 0);
    for path in sources(&["libc"]) {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let want = std::fs::read_to_string(path.with_extension("out")).unwrap();
        for (level, optimize) in LEVELS {
            let module = imported(&clang.ir(MSVC, &path, level, &[]), optimize)
                .unwrap_or_else(|e| panic!("{name} at {level}: {e}"));
            let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name} at {level}: {e}"));
            let (printed, errors, status) = run_wine(&wine, &clang.dir.write(&format!("{name}{level}.exe"), exe));
            runs += 1;
            if printed != want || status != Some(0) {
                failures.push(format!("{name} at {level}: status {status:?}, {errors}\ngot\n{printed}\nwant\n{want}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {runs} runs differ:\n{}", failures.len(), failures.join("\n"));
    if all_of_them() {
        assert!(runs >= 34, "{runs} runs");
    }
}

/// The convention of Windows between the importer and clang, in both
/// directions: structures of every size and kind as arguments and results
/// (in a register when they have 1, 2, 4 or 8 bytes, through an address
/// otherwise), scalars of every type in registers and on the stack,
/// variable arguments, lists of arguments, calls through addresses.
#[test]
fn the_importer_and_clang_call_each_other_with_the_convention_of_windows() {
    let Some(wine) = tools("calls between the importer and clang", &["clang", "lld-link", "llvm-dlltool"]) else {
        return;
    };
    both_ways(&wine, &c_tests().join("abi/abi.c"), 600, MSVC);
}

/// `i128` between the importer and clang, in both directions: arguments by
/// the address of a copy, and results whole in xmm0 (`<2 x i64>` in the IR
/// of clang), with and without the optimizers.
#[test]
fn the_importer_and_clang_pass_i128_with_the_convention_of_windows() {
    let Some(wine) = tools("i128 between the importer and clang", &["clang", "lld-link", "llvm-dlltool"]) else {
        return;
    };
    both_ways(&wine, &c_tests().join("abi/int128.c"), 100, MSVC);
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types (`long`, `int`, `double`, structures of 8 and 16 bytes, `long
/// double`, a `double` there), most on the stack, after named parameters
/// some of which are on the stack too, between the importer and clang in
/// both directions (`abi/many_variable.c`): the function reads them from
/// its arguments on the stack, as many as it was given.
#[test]
fn the_importer_and_clang_pass_many_variable_arguments_with_the_convention_of_windows() {
    let Some(wine) =
        tools("many variable arguments between the importer and clang", &["clang", "lld-link", "llvm-dlltool"])
    else {
        return;
    };
    both_ways(&wine, &c_tests().join("abi/many_variable.c"), 51, MSVC);
}

/// Vectors between the importer and clang, in both directions, for the
/// triples of Microsoft and of MinGW: results of 16 bytes or fewer whole in
/// xmm0, of 32 bytes in xmm0 and xmm1, of floats, doubles and integers of
/// each size; arguments, named (beyond the four registers too) and
/// variable, by the addresses of copies of their 16 bytes;
/// `tests/linked/vectors.c`.
#[test]
fn the_importer_and_clang_pass_vectors_with_the_convention_of_windows() {
    let Some(wine) = tools("vectors between the importer and clang", &["clang", "lld-link", "llvm-dlltool"]) else {
        return;
    };
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked/vectors.c");
    for triple in [MSVC, "x86_64-w64-windows-gnu"] {
        both_ways(&wine, &vectors, 100, triple);
    }
}

/// The two sides of a C file written as `abi/abi.c` of ryvex-c, one
/// imported from the IR of clang for `triple` and the other compiled by
/// clang to an object, in the four combinations, linked by `lld-link` with
/// `abi/windows_support.c`: what each prints, more than `lines` lines,
/// must be the same.
fn both_ways(wine: &Path, abi: &Path, lines: usize, triple: &str) {
    let clang = Clang::new(&abi.file_stem().unwrap().to_string_lossy());
    clang.for_linking();
    let abi = abi.to_path_buf();
    let sides = [&["SIDE_A"][..], &[]];
    let object = ["-O1", "-c"];
    let by_clang = [
        clang.clang(triple, &abi, "a.clang.obj", &object, sides[0]),
        clang.clang(triple, &abi, "b.clang.obj", &object, sides[1]),
    ];
    let around = clang.clang(MSVC, &c_tests().join("abi/windows_support.c"), "support.obj", &object, &[]);
    // Both sides by clang: what the others must print.
    let want = run_wine(wine, &clang.link(&[by_clang[0].clone(), by_clang[1].clone(), around.clone()], "cc.exe"));
    let printed = want.0.lines().count();
    assert!(printed > lines, "{printed} lines: {want:?}");
    assert_eq!(want.2, Some((printed % 100 + 1) as i32));
    for (level, optimize) in LEVELS {
        let by_ryvex = [0, 1].map(|i| {
            let module = imported(&clang.ir(triple, &abi, level, sides[i]), optimize)
                .unwrap_or_else(|e| panic!("side {i} at {level}: {e}"));
            let object = X64.compile_for(&module, Os::Windows).unwrap();
            clang.dir.write(&format!("{i}{level}.obj"), ryvex_codegen::write_object(&object).unwrap())
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!("{}{}{level}.exe", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let got = run_wine(wine, &clang.link(&[pick(a, 0), pick(b, 1), around.clone()], &name));
            let who = |ryvex: bool| if ryvex { "RYVEX" } else { "clang" };
            assert_eq!(got, want, "{name}: side A by {}, side B by {}", who(a), who(b));
        }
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

/// Thread-local variables, defined and reached by both sides, by five
/// threads: linked by `lld-link` and by RYVEX.
#[test]
fn thread_local_variables_are_those_of_clang() {
    let Some(wine) = tools("thread-local variables", &["clang", "lld-link", "llvm-dlltool"]) else { return };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked/thread_locals.c");
    for triple in [MSVC, "x86_64-w64-windows-gnu"] {
        let clang = Clang::new("thread-locals");
        clang.for_linking();
        let support = clang.dir.write("tls.c", TLS_SUPPORT);
        let support = clang.clang(MSVC, &support, "tls.obj", &["-O1", "-c"], &[]);
        let sides = [&["SIDE_A"][..], &[]];
        let by_clang = [0, 1].map(|i| clang.clang(triple, &path, &format!("{i}.clang.obj"), &["-O1", "-c"], sides[i]));
        let objects = [by_clang[0].clone(), by_clang[1].clone(), support.clone()];
        let want = run_wine(&wine, &clang.link(&objects, "cc.exe"));
        let whole = want.0.ends_with("\n0 shared, the first has 1520 27\n") && want.0.lines().count() == 6;
        assert!(whole && want.2 == Some(3), "{want:?}");
        for (level, optimize) in LEVELS {
            // By the importer, then by ryvex-c, whose `long double` is that of
            // Microsoft for both triples.
            for importer in [true, false] {
                let compile = |defines: &[&str]| {
                    if !importer {
                        let level = if optimize { ryvex_c::Level::O2 } else { ryvex_c::Level::O0 };
                        let target = Target::new(Arch::X86_64, Os::Windows);
                        let mut options = ryvex_c::Options::for_target(target, level);
                        defines.iter().for_each(|d| options.define(d));
                        return ryvex_c::compile(&path, &options).unwrap_or_else(|e| panic!("{defines:?}: {e}"));
                    }
                    let module = imported(&clang.ir(triple, &path, level, defines), optimize);
                    module.unwrap_or_else(|e| panic!("{defines:?} at {level}: {e}"))
                };
                let by_ryvex = [0, 1].map(|i| {
                    let object = X64.compile_for(&compile(sides[i]), Os::Windows).unwrap();
                    clang.dir.write(&format!("{i}{level}.obj"), ryvex_codegen::write_object(&object).unwrap())
                });
                for (a, b) in [(&by_ryvex, &by_clang), (&by_clang, &by_ryvex), (&by_ryvex, &by_ryvex)] {
                    let exe = clang.link(&[a[0].clone(), b[1].clone(), support.clone()], "mixed.exe");
                    assert_eq!(run_wine(&wine, &exe), want, "{triple} {level}: {a:?} {b:?}");
                }
                // One module, linked by RYVEX, which has no C library to bring
                // the directory.
                let exe = win64::compile_c_executable(&compile(&["WHOLE"]), &[]).unwrap();
                assert_eq!(run_wine(&wine, &clang.dir.write("whole.exe", exe)), want, "{triple} {level}: whole");
            }
        }
    }
}

/// The triples of MinGW name the same convention: programs compiled for
/// them run the same. Their `long double` has 80 bits, which RYVEX has no
/// floats for: a program that computes with one is refused, and told why.
#[test]
fn the_triples_of_mingw_are_read() {
    let Some(wine) = tools("the triples of MinGW", &["clang"]) else { return };
    let clang = Clang::new("mingw");
    let mut runs = 0;
    for triple in ["x86_64-w64-windows-gnu", "x86_64-pc-windows-gnu", "x86_64-w64-mingw32"] {
        assert_eq!(ryvex_llvm::triple_target(triple), Some(Target::new(Arch::X86_64, Os::Windows)));
        for name in ["stdio_h", "stdlib_h", "math_h", "string_h"] {
            let path = c_tests().join(format!("libc/{name}.c"));
            let want = std::fs::read_to_string(path.with_extension("out")).unwrap();
            let module = imported(&clang.ir(triple, &path, "-O2", &[]), true)
                .unwrap_or_else(|e| panic!("{name} for {triple}: {e}"));
            let exe = win64::compile_c_executable(&module, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
            let (printed, errors, status) = run_wine(&wine, &clang.dir.write(&format!("{name}-{triple}.exe"), exe));
            assert!(printed == want && status == Some(0), "{name} for {triple}: {status:?}, {errors}\n{printed}");
            runs += 1;
        }
        let long_double = clang.ir(triple, &c_tests().join("libc/long_double.c"), "-O0", &[]);
        let refusal = imported(&long_double, false).expect_err("long double of 80 bits");
        assert!(refusal.contains("x86_fp80 (the `long double` of C for this target) is not supported"), "{refusal}");
    }
    assert_eq!(runs, 12);
}

/// The triples of MinGW name Windows, and the run-time of MinGW-w64 that
/// `ryvex ir build` links a program that unwinds with; those of Microsoft
/// name Windows only.
#[test]
fn the_triples_of_mingw_name_its_run_time() {
    use ryvex_codegen::mingw::sysroot::{is_mingw_triple, triple};
    for t in ["x86_64-w64-mingw32", "x86_64-w64-windows-gnu", "x86_64-pc-windows-gnu", "x86_64-pc-windows-gnullvm"] {
        assert_eq!(ryvex_llvm::triple_target(t), Some(Target::new(Arch::X86_64, Os::Windows)), "{t}");
        assert_eq!(Target::parse(t), Some(Target::new(Arch::X86_64, Os::Windows)), "{t}");
        assert!(is_mingw_triple(t), "{t}");
    }
    assert!(!is_mingw_triple(MSVC));
    assert_eq!(triple(Arch::X86_64), Some("x86_64-w64-mingw32"));
}

/// What a module for Windows is refused for, and the systems its triple
/// names.
#[test]
fn what_is_refused_says_why() {
    let windows = Some(Target::new(Arch::X86_64, Os::Windows));
    assert_eq!(ryvex_llvm::triple_target(MSVC), windows);
    assert_eq!(ryvex_llvm::triple_target("x86_64-unknown-windows-msvc19.40.0"), windows);
    assert_eq!(ryvex_llvm::triple_target("x86_64-unknown-linux-gnu"), Some(Target::new(Arch::X86_64, Os::Linux)));
    // Cygwin has a `long` of 64 bits and a C library of its own.
    assert_eq!(ryvex_llvm::triple_target("x86_64-pc-cygwin"), None);
    let cygwin = "target triple = \"x86_64-pc-cygwin\"\n";
    let e = ryvex_llvm::import_for(cygwin, Target::new(Arch::X86_64, Os::Windows)).map(|_| ()).expect_err("cygwin");
    assert!(e.to_string().contains("LLVM IR is imported for Linux, FreeBSD, Windows and macOS, not for cygwin"), "{e}");
    // The exceptions of the Microsoft C++ library.
    let funclets = "
target triple = \"x86_64-pc-windows-msvc\"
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
    assert!(e.contains("`catchswitch` is not supported: the exceptions of Windows with funclets"), "{e}");
    // The `long double` of MinGW.
    let wide = "
target triple = \"x86_64-w64-windows-gnu\"
define x86_fp80 @twice(x86_fp80 %x) {
  %r = fadd x86_fp80 %x, %x
  ret x86_fp80 %r
}
";
    let e = imported(wide, false).expect_err("x86_fp80");
    assert!(e.contains("x86_fp80 (the `long double` of C for this target) is not supported"), "{e}");
    // The division of an `i128` is a function of a compiler's library,
    // which msvcrt.dll does not have.
    let division = "
target triple = \"x86_64-pc-windows-msvc\"
define i64 @third(ptr %x) {
  %v = load i128, ptr %x
  %q = sdiv i128 %v, 3
  %r = trunc i128 %q to i64
  ret i64 %r
}
";
    let e = imported(division, false).expect_err("__divti3");
    // A vector of 16 bytes comes back whole in xmm0, as clang returns an
    // `__int128`, a smaller one too, and one of 32 bytes in xmm0 and xmm1;
    // an `i128` of the IR itself in rax and rdx, as the backend of LLVM
    // returns it. A vector argument is the address of a copy of each of its
    // 16 bytes; one of 16 bytes of the lanes of the IR is a vector of the IR,
    // whose address the backend passes.
    use ryvex_ir::Lane;
    use ryvex_ir::Type::{F64, I64, Ptr, Vector};
    for (result, want, params) in [
        ("<2 x i64>", &[Vector(Lane::I64)][..], &[Vector(Lane::I64)][..]),
        ("<4 x float>", &[Vector(Lane::F32)], &[Vector(Lane::F32)]),
        ("<2 x float>", &[F64; 2], &[Ptr]),
        ("<4 x double>", &[F64; 4], &[Ptr; 2]),
        ("<1 x double>", &[F64], &[F64]),
        ("i128", &[I64; 2], &[Ptr]),
    ] {
        let text = format!(
            "target triple = \"x86_64-pc-windows-msvc\"\ndefine {result} @twice(ptr %x) {{\n  %v = load {result}, ptr %x\n  \
             ret {result} %v\n}}\ndefine {result} @same({result} %v) {{\n  ret {result} %v\n}}\n"
        );
        let m = imported(&text, false).unwrap_or_else(|e| panic!("{result}: {e}"));
        let f = m.function("twice").unwrap();
        assert_eq!((f.ret, &f.extra_rets[..]), (Some(want[0]), &want[1..]), "{result}");
        if result != "i128" {
            assert_eq!(m.function("same").unwrap().params, params, "{result}");
        }
        if result == "i128" || !params.contains(&Ptr) && !params[0].is_vector() {
            continue;
        }
        // A variable argument is passed as a named one: a vector of 16
        // bytes of the lanes of the IR whole, which the backend passes by
        // address, as clang passes an `__m128` among `...`.
        let text = format!(
            "target triple = \"x86_64-pc-windows-msvc\"\ndeclare void @sum(i32, ...)\ndefine void @give(ptr %x) {{\n  \
             %v = load {result}, ptr %x\n  call void (i32, ...) @sum(i32 1, {result} %v, double 1.0)\n  ret void\n}}\n"
        );
        let m = imported(&text, false).unwrap_or_else(|e| panic!("{result}: {e}"));
        let f = m.function("give").unwrap();
        let args = f
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .find_map(|&v| match f.inst(v) {
                ryvex_ir::Inst::Call(name, args, _) if name == "sum" => Some(args.clone()),
                _ => None,
            })
            .expect("the call");
        let types: Vec<ryvex_ir::Type> = args.iter().map(|&a| f.value_type(a)).collect();
        assert_eq!(types[1..1 + params.len()], *params, "{result} among the variable arguments");
    }
    let wider = "target triple = \"x86_64-pc-windows-msvc\"\ndefine void @f(<16 x float> %v) {\n  ret void\n}\n";
    let refusal = imported(wider, false).expect_err("a vector of 64 bytes");
    let why = "a vector of 64 bytes (<16 x float>) on Windows is not supported: 32 bytes at most";
    assert!(refusal.contains(why), "{refusal}");
    assert!(e.contains("calls @__divti3 of a compiler's library, which a Windows program does not have"), "{e}");
    // A module is imported for the system it was compiled for.
    let small = "
target triple = \"x86_64-pc-windows-msvc\"
define i32 @main() {
  ret i32 0
}
";
    assert!(imported(small, true).is_ok());
    let e = ryvex_llvm::import_for(small, Target::new(Arch::X86_64, Os::Linux)).map(|_| ()).expect_err("for Linux");
    assert!(e.to_string().contains("its calling conventions are not those of x86_64-linux"), "{e}");
    let arm = small.replace("x86_64", "aarch64");
    let e = ryvex_llvm::import_for(&arm, Target::new(Arch::X86_64, Os::Windows)).map(|_| ()).expect_err("arm64");
    assert!(e.to_string().contains("its calling conventions are not those of x86_64"), "{e}");
}
