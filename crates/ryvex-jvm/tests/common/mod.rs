//! Shared test tools: compiling Java with `javac`, running the program
//! with `java`, and running what the importer makes of it in the
//! interpreter and as executables.

#![allow(dead_code)]

use ryvex_codegen::Arch;
use ryvex_ir::{ByteOrder, Module, interp};
use ryvex_jvm::{Class, Options};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// A directory of its own for a test, removed when the test ends.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ryvex-jvm-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A command of the JDK, without the options the environment adds (they
/// make the tools print a line on their standard error), in the locale `C`
/// whatever the environment has: the programs of RYVEX have the default
/// locale of `java` there (`en_US`), while `LANG=C.UTF-8`, as on the
/// runners of GitHub, gives `java` the locale `en`.
pub fn jdk(tool: &str) -> Command {
    let mut c = Command::new(tool);
    c.env_remove("JAVA_TOOL_OPTIONS").env_remove("_JAVA_OPTIONS").env_remove("JDK_JAVA_OPTIONS");
    c.env("LC_ALL", "C");
    c
}

fn have(tool: &str) -> bool {
    jdk(tool).arg("-version").output().is_ok_and(|o| o.status.success())
}

/// Whether `javac` and `java` are there; says so when they are not.
pub fn have_jdk(test: &str) -> bool {
    static FOUND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let found = *FOUND.get_or_init(|| have("javac") && have("java"));
    if !found {
        eprintln!("{test}: skipped, javac and java are needed");
    }
    found
}

/// Whether the tests run in continuous integration: `CI` is set (GitHub
/// Actions sets it to `true`), to anything but nothing, `0` or `false`.
pub fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

/// A test that cannot run, for `why`: it says so and passes, skipped. In
/// CI, where what the tests need is installed, it fails instead: a test
/// that passes there has run.
pub fn cannot_run(test: &str, why: impl std::fmt::Display) {
    assert!(!in_ci(), "{test}: cannot run, and CI is set: {why}");
    eprintln!("{test}: skipped, {why}");
}

/// The JDK of this machine, if its classes can be used: that of the
/// `javac` of the `PATH`, or else of `JAVA_HOME` ([`ryvex_jvm::Jdk::find`]).
/// Without one, the test is skipped, or fails in CI ([`cannot_run`]).
pub fn usable_jdk(test: &str) -> Option<ryvex_jvm::Jdk> {
    if !have_jdk(test) {
        return None;
    }
    let Some(jdk) = ryvex_jvm::Jdk::find() else {
        cannot_run(test, "no JDK is found from javac or from JAVA_HOME");
        return None;
    };
    match jdk.usable() {
        Ok(()) => Some(jdk),
        Err(e) => {
            cannot_run(test, e);
            None
        }
    }
}

/// The qemu that runs executables of `arch` on this host, if one is needed
/// and present: `Some(None)` runs them directly.
pub fn runner(arch: Arch) -> Option<Option<&'static str>> {
    if Arch::host() == Some(arch) {
        return Some(None);
    }
    let q = match arch {
        Arch::Aarch64 => "qemu-aarch64",
        Arch::Riscv64 => "qemu-riscv64",
        Arch::Loongarch64 => "qemu-loongarch64",
        Arch::Ppc64le => "qemu-ppc64le",
        Arch::Mips64el => "qemu-mips64el",
        Arch::Mips64 => "qemu-mips64",
        Arch::S390x => "qemu-s390x",
        Arch::Ppc64 => "qemu-ppc64",
        Arch::Sparc64 => "qemu-sparc64",
        Arch::X86_64 => "qemu-x86_64",
        _ => return None,
    };
    Command::new(q).arg("--version").output().is_ok_and(|o| o.status.success()).then_some(Some(q))
}

/// What a program wrote and how it ended.
#[derive(Clone, PartialEq, Eq)]
pub struct Ran {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The exit status, or `None` when a signal stopped it.
    pub code: Option<i32>,
}

impl std::fmt::Debug for Ran {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "status {:?}\n--- stdout\n{}--- stderr\n{}",
            self.code,
            String::from_utf8_lossy(&self.stdout),
            String::from_utf8_lossy(&self.stderr)
        )
    }
}

/// Compiles Java sources (file name and text) and gives the class files.
pub fn javac(dir: &TempDir, sources: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    javac_with(dir, sources, &[])
}

/// [`javac`] with more options (`--release 8`).
pub fn javac_with(dir: &TempDir, sources: &[(&str, &str)], options: &[&str]) -> Vec<(String, Vec<u8>)> {
    let src = dir.path("src");
    let out = dir.path("classes");
    std::fs::create_dir_all(&src).unwrap();
    let mut cmd = jdk("javac");
    cmd.arg("-nowarn").args(options).arg("-d").arg(&out);
    for (name, text) in sources {
        std::fs::write(src.join(name), text).unwrap();
        cmd.arg(src.join(name));
    }
    let done = cmd.output().unwrap();
    assert!(done.status.success(), "javac: {}", String::from_utf8_lossy(&done.stderr));
    let mut files = vec![];
    class_files(&out, &mut files);
    files.sort();
    files.into_iter().map(|p| (p.to_string_lossy().into_owned(), std::fs::read(&p).unwrap())).collect()
}

fn class_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            class_files(&path, into);
        } else if path.extension().is_some_and(|e| e == "class") {
            into.push(path);
        }
    }
}

/// Runs the compiled program with `java`, writing UTF-8 whatever the
/// locale is, and without the descriptions of the code a
/// `NullPointerException` carries by default. The frames of a stack trace
/// are taken out of what it wrote on its standard error: the importer
/// does not keep them.
pub fn java(dir: &TempDir, main: &str, options: &[&str]) -> Ran {
    java_on(dir.path("classes").as_os_str(), main, options)
}

/// [`java`] with a class path.
pub fn java_on(class_path: &std::ffi::OsStr, main: &str, options: &[&str]) -> Ran {
    let out = jdk("java")
        .args(options)
        .arg("-XX:-ShowCodeDetailsInExceptionMessages")
        .arg("-Dstdout.encoding=UTF-8")
        .arg("-Dstderr.encoding=UTF-8")
        .arg("-Xss16m")
        .arg("-cp")
        .arg(class_path)
        .arg(main)
        .output()
        .unwrap();
    let mut stderr = vec![];
    for line in out.stderr.split_inclusive(|&b| b == b'\n') {
        let tabs = line.iter().take_while(|&&b| b == b'\t').count();
        let frame = tabs > 0 && (line[tabs..].starts_with(b"at ") || line[tabs..].starts_with(b"... "));
        if !frame {
            stderr.extend_from_slice(line);
        }
    }
    Ran { stdout: out.stdout, stderr, code: out.status.code() }
}

/// Compiles a module to an executable of `arch`.
pub fn executable(m: &Module, arch: Arch) -> Vec<u8> {
    let r = match arch {
        Arch::X86_64 => ryvex_x64::compile_executable(m),
        Arch::Aarch64 => ryvex_a64::compile_executable(m),
        Arch::Riscv64 => ryvex_rv64::compile_executable(m),
        Arch::Loongarch64 => ryvex_la64::compile_executable(m),
        Arch::Ppc64le => ryvex_ppc64::compile_executable(m),
        Arch::Mips64el | Arch::Mips64 => ryvex_mips64::compile_executable_in(arch.byte_order(), m),
        Arch::S390x => ryvex_s390x::compile_executable(m),
        Arch::Ppc64 => ryvex_ppc64::compile_executable_in(arch.byte_order(), m),
        Arch::Sparc64 => ryvex_sparc64::compile_executable(m),
        _ => panic!("no executables of {} in these tests", arch.name()),
    };
    r.unwrap_or_else(|e| panic!("{}: {e}", arch.name()))
}

/// Writes an executable and runs it (under `qemu` if given).
pub fn run_executable(path: &Path, bytes: &[u8], qemu: Option<&str>) -> Ran {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut tries = 0;
    let out = loop {
        let mut cmd = match qemu {
            Some(q) => {
                let mut c = Command::new(q);
                c.arg(path);
                c
            }
            None => Command::new(path),
        };
        match cmd.output() {
            // Another test may fork while the file is still open for writing.
            Err(e) if e.raw_os_error() == Some(26) && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    };
    Ran { stdout: out.stdout, stderr: out.stderr, code: out.status.code() }
}

/// Runs `main` in the interpreter, on a thread with a large stack.
pub fn interpret(m: &Module, fuel: u64) -> Ran {
    interpret_in(ByteOrder::Little, m, fuel)
}

/// [`interpret`], with memory in the byte order the module was made for.
pub fn interpret_in(order: ByteOrder, m: &Module, fuel: u64) -> Ran {
    let out = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run_in(order, m, "main", &[], fuel))
            .unwrap()
            .join()
            .unwrap()
    });
    let out = out.unwrap_or_else(|e| panic!("the interpreter: {e}"));
    Ran { stdout: out.stdout, stderr: out.stderr, code: Some(out.code as i32) }
}

/// The classes of class files.
pub fn parse(files: &[(String, Vec<u8>)]) -> Vec<Class> {
    files.iter().map(|(name, bytes)| ryvex_jvm::parse_class(bytes).unwrap_or_else(|e| panic!("{name}: {e}"))).collect()
}

/// The big-endian targets of the programs that run on more than this
/// machine: s390x, PowerPC64 (ELFv2, as the threads have it) and SPARC64.
pub const BIG_ENDIAN: &[Arch] = &[Arch::S390x, Arch::Ppc64, Arch::Sparc64];

/// The heap the test programs get: executables hold it in their file.
pub const HEAP: u64 = 4 << 20;

pub const FUEL: u64 = 2_000_000_000;

/// Totals over the tests of a process: programs, lines compared with
/// `java`, and runs (a program runs several ways).
pub static PROGRAMS: AtomicU64 = AtomicU64::new(0);
pub static LINES: AtomicU64 = AtomicU64::new(0);
pub static RUNS: AtomicU64 = AtomicU64::new(0);

/// The first line at which two texts differ, for a failure message.
fn difference(what: &str, got: &[u8], want: &[u8]) -> Option<String> {
    let (got, want) = (String::from_utf8_lossy(got), String::from_utf8_lossy(want));
    let (mut g, mut w) = (got.lines(), want.lines());
    for n in 1.. {
        match (g.next(), w.next()) {
            (None, None) => break,
            (a, b) if a == b => {}
            (a, b) => return Some(format!("{what}, line {n}:\n  got  {a:?}\n  java {b:?}")),
        }
    }
    (got != want).then(|| format!("{what}: the ends of the lines differ"))
}

fn same(name: &str, how: &str, got: &Ran, want: &Ran) {
    if let Some(d) = difference("stdout", &got.stdout, &want.stdout) {
        panic!("{name}, {how}: {d}\n--- stderr\n{}", String::from_utf8_lossy(&got.stderr));
    }
    if let Some(d) = difference("stderr", &got.stderr, &want.stderr) {
        panic!("{name}, {how}: {d}");
    }
    assert_eq!(got.code, want.code, "{name}, {how}: the exit status");
    RUNS.fetch_add(1, Ordering::Relaxed);
}

/// The differential test: compiles the sources, runs the main class with
/// `java`, then imports the classes and runs the module in the
/// interpreter, optimized in the interpreter, and as an executable of
/// this machine and of each of `others` that can run here; everything
/// the program wrote and its exit status must be what `java` gave.
pub fn differential(name: &str, main: &str, sources: &[(&str, &str)], heap: u64, others: &[Arch]) {
    differential_with(name, main, sources, heap, others, &[]);
}

/// [`differential`] with options for `javac`.
pub fn differential_with(
    name: &str,
    main: &str,
    sources: &[(&str, &str)],
    heap: u64,
    others: &[Arch],
    javac_options: &[&str],
) {
    let options = Options { heap_bytes: heap, ..Options::default() };
    differential_options(name, main, sources, &options, others, javac_options, &[]);
}

/// [`differential`] with the options of the importer, of `javac` and of
/// `java`.
pub fn differential_options(
    name: &str,
    main: &str,
    sources: &[(&str, &str)],
    options: &Options,
    others: &[Arch],
    javac_options: &[&str],
    java_options: &[&str],
) {
    if !have_jdk(name) {
        return;
    }
    let dir = TempDir::new(name);
    let classes = parse(&javac_with(&dir, sources, javac_options));
    let want = java(&dir, main, java_options);
    let import = |byte_order| {
        let options = Options { byte_order, ..options.clone() };
        ryvex_jvm::import(&classes, main, &options).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    every_way(name, &dir, &import, &want, others);
}

/// The differential test of `tests/java/<name>.java` with the classes of
/// `jdk` behind those of the class library.
pub fn differential_jdk(test: &str, name: &str, options: &Options, jdk: &ryvex_jvm::Jdk, others: &[Arch]) {
    let dir = TempDir::new(test);
    let classes = parse(&javac(&dir, &[(&format!("{name}.java"), &source(name))]));
    let want = java(&dir, name, &[]);
    let import = |byte_order| {
        let options = Options { byte_order, ..options.clone() };
        ryvex_jvm::import_with(&classes, name, &options, Some(jdk)).unwrap_or_else(|e| panic!("{test}: {e}"))
    };
    every_way(test, &dir, &import, &want, others);
}

/// Runs the module `import` makes for a byte order in the interpreter,
/// optimized in the interpreter, and as an executable of this machine
/// and of each of `others` that can run here; all must do what `java`
/// did. The module for big-endian targets is made, and run optimized in
/// an interpreter of that order, when one of `others` is such a target,
/// whether its executables can run here or not.
pub fn every_way(name: &str, dir: &TempDir, import: &dyn Fn(ByteOrder) -> Module, want: &Ran, others: &[Arch]) {
    let host = Arch::host().filter(|a| *a != Arch::Wasm32);
    let mut ways = 0;
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let arches: Vec<Arch> = host.iter().chain(others).copied().filter(|a| a.byte_order() == order).collect();
        if order == ByteOrder::Big && arches.is_empty() {
            continue;
        }
        let said = if order == ByteOrder::Big { ", big-endian" } else { "" };
        let mut m = import(order);
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{name}{said}: {e}"));
        // The slowest way, once: big-endian is interpreted optimized only.
        if order == ByteOrder::Little {
            same(name, "interpreter", &interpret_in(order, &m, FUEL), want);
            ways += 1;
        }
        ryvex_opt::optimize_for(&mut m, ryvex_opt::Level::O2, order);
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{name}, optimized{said}: {e}"));
        same(name, &format!("optimized, interpreter{said}"), &interpret_in(order, &m, FUEL), want);
        ways += 1;
        for arch in arches {
            if let Some(qemu) = runner(arch) {
                let exe = executable(&m, arch);
                let ran = run_executable(&dir.path(&format!("{name}-{}", arch.name())), &exe, qemu);
                same(name, arch.name(), &ran, want);
                ways += 1;
            }
        }
    }
    let lines = want.stdout.iter().chain(&want.stderr).filter(|&&b| b == b'\n').count() as u64;
    PROGRAMS.fetch_add(1, Ordering::Relaxed);
    LINES.fetch_add(lines, Ordering::Relaxed);
    eprintln!("{name}: {lines} lines and the exit status {:?} are those of java, {ways} ways", want.code);
}

/// The text of a test program: `tests/java/<name>.java`.
pub fn source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/java").join(format!("{name}.java"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The differential test of `tests/java/<name>.java`, whose main class
/// has the name of the file, on this machine and the big-endian targets.
pub fn program(name: &str) {
    let text = source(name);
    differential(name, name, &[(&format!("{name}.java"), &text)], HEAP, BIG_ENDIAN);
}

/// A class file written by hand, for the tests that must run without a
/// JDK: `class Tiny { public static void main(String[] a) {
/// System.out.println("hi"); } }`, as version 52 (Java 8).
pub fn tiny_class() -> Vec<u8> {
    fn utf8(out: &mut Vec<u8>, text: &str) {
        out.push(1);
        out.extend((text.len() as u16).to_be_bytes());
        out.extend(text.as_bytes());
    }
    fn pair(out: &mut Vec<u8>, tag: u8, a: u16, b: u16) {
        out.push(tag);
        out.extend(a.to_be_bytes());
        out.extend(b.to_be_bytes());
    }
    fn one(out: &mut Vec<u8>, tag: u8, a: u16) {
        out.push(tag);
        out.extend(a.to_be_bytes());
    }
    let mut c = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
    c.extend(22u16.to_be_bytes());
    utf8(&mut c, "Tiny"); // 1
    one(&mut c, 7, 1); // 2: class Tiny
    utf8(&mut c, "java/lang/Object"); // 3
    one(&mut c, 7, 3); // 4
    utf8(&mut c, "main"); // 5
    utf8(&mut c, "([Ljava/lang/String;)V"); // 6
    utf8(&mut c, "Code"); // 7
    utf8(&mut c, "java/lang/System"); // 8
    one(&mut c, 7, 8); // 9
    utf8(&mut c, "out"); // 10
    utf8(&mut c, "Ljava/io/PrintStream;"); // 11
    pair(&mut c, 12, 10, 11); // 12: out, its type
    pair(&mut c, 9, 9, 12); // 13: the field System.out
    utf8(&mut c, "hi"); // 14
    one(&mut c, 8, 14); // 15: the string "hi"
    utf8(&mut c, "java/io/PrintStream"); // 16
    one(&mut c, 7, 16); // 17
    utf8(&mut c, "println"); // 18
    utf8(&mut c, "(Ljava/lang/String;)V"); // 19
    pair(&mut c, 12, 18, 19); // 20
    pair(&mut c, 10, 17, 20); // 21: the method PrintStream.println
    // Access (public, super), this, super, no interfaces, no fields.
    c.extend([0, 0x21, 0, 2, 0, 4, 0, 0, 0, 0]);
    // One method: public static main, with one attribute, Code.
    c.extend([0, 1, 0, 9, 0, 5, 0, 6, 0, 1, 0, 7]);
    // getstatic #13; ldc #15; invokevirtual #21; return.
    let code = [0xb2, 0, 13, 0x12, 15, 0xb6, 0, 21, 0xb1];
    c.extend((12 + code.len() as u32).to_be_bytes());
    c.extend([0, 2, 0, 1]);
    c.extend((code.len() as u32).to_be_bytes());
    c.extend(code);
    // No handlers, no attributes of the code; no attributes of the class.
    c.extend([0, 0, 0, 0, 0, 0]);
    c
}
