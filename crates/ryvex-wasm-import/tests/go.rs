//! Go programs, compiled by the Go toolchain to WebAssembly modules for WASI
//! (`GOOS=wasip1 GOARCH=wasm go build`), then to native executables by
//! RYVEX: each must write the same standard output and standard error, and
//! exit with the same code, as the program compiled natively by Go, for
//! x86-64, and under qemu for AArch64, RISC-V, LoongArch64, PowerPC64,
//! MIPS64 (both byte orders) and s390x. The other big-endian targets,
//! PowerPC64 and SPARC64, are minutes more of qemu each: they run when the
//! environment variable `RYVEX_GO_ALL_TARGETS` is set.
//!
//! Two of them are also built for Windows (run by wine, where it is
//! installed) and for macOS: there the executable is linked and read, and
//! its code runs on Linux with a libSystem made of system calls.
//!
//! The programs are in `tests/go/`. The runtime of Go comes with each of
//! them (its scheduler, its garbage collector, a few megabytes of
//! WebAssembly), so these tests also are the large modules of the suite.
//!
//! Skipped, with a message, when `go` is not installed.

mod common;
#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod macos;

use common::*;
use ryvex_codegen::{Arch, Backend, Os};
use ryvex_ir::ByteOrder;
use ryvex_wasm_import::{Options, import};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The `go` command, if there is one.
fn go() -> Option<PathBuf> {
    ["go", "/usr/local/go/bin/go"]
        .into_iter()
        .find(|c| Command::new(c).arg("version").output().is_ok_and(|o| o.status.success()))
        .map(PathBuf::from)
}

/// Builds a program with Go, natively or as a WASI module. The build cache
/// is kept with the other files of the tests, for the next runs; one build
/// at a time, so that the standard library is compiled once.
fn go_build(go: &Path, source: &Path, out: &Path, wasm: bool) {
    static ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = Path::new(env!("CARGO_TARGET_TMPDIR")).join("go");
    let mut cmd = Command::new(go);
    cmd.args(["build", "-o"]).arg(out).arg(source);
    cmd.env("GOCACHE", cache.join("cache")).env("GOPATH", cache.join("path"));
    cmd.env("GOTOOLCHAIN", "local").env("GOPROXY", "off").env("GOFLAGS", "").env("CGO_ENABLED", "0");
    if wasm {
        cmd.env("GOOS", "wasip1").env("GOARCH", "wasm");
    } else {
        cmd.env_remove("GOOS").env_remove("GOARCH");
    }
    let o = cmd.output().expect("go runs");
    assert!(o.status.success(), "go build {}: {}", source.display(), String::from_utf8_lossy(&o.stderr));
}

/// One run of a program: its arguments, its environment, its input.
#[derive(Clone, Default)]
struct Run {
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: Vec<u8>,
}

fn run(args: &[&str]) -> Run {
    Run { args: args.iter().map(|a| a.to_string()).collect(), ..Run::default() }
}

impl Run {
    fn env(mut self, name: &str, value: &str) -> Run {
        self.env.push((name.into(), value.into()));
        self
    }

    fn stdin(mut self, bytes: &[u8]) -> Run {
        self.stdin = bytes.to_vec();
        self
    }
}

/// What a run gave.
#[derive(Debug, PartialEq, Eq)]
struct Output {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

/// The time the processors gave to a process so far, where the system says
/// it (`/proc` of Linux, in its hundredths of a second).
fn computed(pid: u32) -> Option<Duration> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // After the name of the program, which may have spaces: the state, then
    // ten numbers, then the times of the program and of the kernel for it.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    Some(Duration::from_millis((next()? + next()?) * 10))
}

/// Runs an executable (under `qemu` if given) with nothing in its
/// environment but what the run says; stopped after two minutes of computing.
fn execute(exe: &Path, qemu: Option<&str>, run: &Run) -> Output {
    let mut cmd = match qemu {
        Some(q) => {
            let mut c = Command::new(q);
            c.arg(exe);
            c
        }
        None => Command::new(exe),
    };
    cmd.args(&run.args).env_clear().envs(run.env.iter().cloned());
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut tries = 0;
    let mut child = loop {
        match cmd.spawn() {
            // Another test may fork while the file is still open for writing.
            Err(e) if e.raw_os_error() == Some(26) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            r => break r.unwrap_or_else(|e| panic!("{}: {e}", exe.display())),
        }
    };
    let mut input = child.stdin.take().expect("piped");
    let bytes = run.stdin.clone();
    let writer = std::thread::spawn(move || {
        // A program that does not read its input closes it: not an error.
        let _ = input.write_all(&bytes);
    });
    let (mut out, mut err) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let read_out = std::thread::spawn(move || {
        let mut s = vec![];
        std::io::Read::read_to_end(&mut out, &mut s).map(|_| s)
    });
    let read_err = std::thread::spawn(move || {
        let mut s = vec![];
        std::io::Read::read_to_end(&mut err, &mut s).map(|_| s)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("the program is waited for") {
            break s;
        }
        // A program that does not end is one that computes for long: those
        // of eight processors run at once, for several tests, and the time
        // that passes says how loaded the machine is.
        let limit = |time: Duration, seconds: u64| time > Duration::from_secs(seconds);
        if computed(child.id()).is_some_and(|t| limit(t, 120)) || limit(start.elapsed(), 1200) {
            let _ = child.kill();
            panic!("{} {:?} does not end", exe.display(), run.args);
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    writer.join().expect("the input is written");
    let text = |r: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| {
        String::from_utf8_lossy(&r.join().expect("read").expect("read")).into_owned()
    };
    Output { stdout: text(read_out), stderr: unplaced(&text(read_err)), code: status.code() }
}

/// The text without the offsets in machine code that end the lines of a Go
/// stack trace (` +0x1d4`): the only thing that tells two compilations of a
/// program apart when it panics.
fn unplaced(s: &str) -> String {
    s.lines()
        .map(|l| match l.rfind(" +0x") {
            Some(i) if l[i + 4..].bytes().all(|b| b.is_ascii_hexdigit()) => &l[..i],
            _ => l,
        })
        .flat_map(|l| [l, "\n"])
        .collect()
}

/// Builds `tests/go/NAME.go` with Go and with RYVEX and compares every run.
/// `expect` is a part of the standard output of the first run: what the
/// programs agree on is not nothing. Returns false when Go is missing.
fn check(name: &str, expect: &str, runs: &[Run]) -> bool {
    let Some(go) = go() else {
        eprintln!("skipped: go is not installed");
        return false;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go").join(format!("{name}.go"));
    let dir = TempDir::new(&format!("go-{name}"));
    let (native, wasm) = (dir.path("native"), dir.path("program.wasm"));
    go_build(&go, &source, &native, false);
    go_build(&go, &source, &wasm, true);
    let reference: Vec<Output> = runs.iter().map(|r| execute(&native, None, r)).collect();
    assert!(reference[0].stdout.contains(expect), "{name}: the native program wrote {:?}", reference[0].stdout);

    // As `ryvex ir build` does: WASI on the process, and the whole of the
    // wasm32 address space to grow in, which the executable does not hold.
    // The memory of WebAssembly is little-endian: for the big-endian targets
    // the module is imported again, its loads and stores reversing the bytes.
    let bytes = std::fs::read(&wasm).unwrap();
    let import_in = |order: ByteOrder| {
        let options = Options { system: true, memory_growth_pages: 65536, byte_order: order, ..Options::default() };
        let mut m = import(&bytes, &options).unwrap_or_else(|e| panic!("{name}: {e}"));
        let memory = m.data_object("__wasm_memory").expect("a memory");
        assert_eq!(memory.size(), 4 << 30, "{name}: 4 GiB are reserved");
        ryvex_opt::optimize_for(&mut m, ryvex_opt::Level::O2, order);
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{name}: after the optimizer: {e}"));
        m
    };
    let little = import_in(ByteOrder::Little);
    let big_endian: &[Arch] =
        if std::env::var_os("RYVEX_GO_ALL_TARGETS").is_some() { &BIG_ENDIAN } else { &[Arch::Mips64, Arch::S390x] };
    let big = big_endian.iter().any(|&a| runner(a).is_some()).then(|| import_in(ByteOrder::Big));

    let mut ran = 0;
    std::thread::scope(|s| {
        let mut threads = vec![];
        let archs = [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Loongarch64, Arch::Ppc64le, Arch::Mips64el];
        for arch in archs.into_iter().chain(big_endian.iter().copied()) {
            let Some(qemu) = runner(arch) else {
                eprintln!("{name}: no way to run {} executables here", arch.name());
                continue;
            };
            ran += 1;
            let m = if arch.byte_order() == ByteOrder::Big { big.as_ref().expect("imported") } else { &little };
            let (dir, reference) = (&dir, &reference);
            threads.push(s.spawn(move || {
                let exe = executable(m, arch);
                assert!(exe.len() < 64 << 20, "{name}: {} bytes for {}", exe.len(), arch.name());
                let path = dir.path(&format!("program-{}", arch.name()));
                std::fs::write(&path, &exe).unwrap();
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                for (r, want) in runs.iter().zip(reference) {
                    let got = execute(&path, qemu, r);
                    assert_eq!(&got, want, "{name} {:?} on {}", r.args, arch.name());
                }
            }));
        }
        for t in threads {
            if let Err(e) = t.join() {
                std::panic::resume_unwind(e);
            }
        }
    });
    assert!(ran > 0, "{name}: nothing ran");
    true
}

/// Imports a program as `ryvex ir build` does for a system.
fn import_for(wasm: &Path, os: Os) -> ryvex_ir::Module {
    let bytes = std::fs::read(wasm).unwrap();
    let options = Options {
        system: true,
        memory_growth_pages: if os == Os::Windows { 16384 } else { 65536 },
        memory_image: os == Os::Macos,
        ..Options::default()
    };
    let mut m = import(&bytes, &options).unwrap_or_else(|e| panic!("{}: {e}", os.name()));
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{}: after the optimizer: {e}", os.name()));
    m
}

fn write_executable(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Wine, if it is installed.
fn wine() -> Option<PathBuf> {
    ["wine64", "wine", "/usr/lib/wine/wine64"]
        .into_iter()
        .find(|w| Command::new(w).arg("--version").output().is_ok())
        .map(PathBuf::from)
}

/// Runs a Windows program without arguments under wine; one at a time: the
/// first run sets wine up. A run that wine itself fails (`wine client
/// error`, when the machine is loaded) is run again, up to two times.
fn execute_wine(wine: &Path, exe: &Path) -> Output {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    // Wine 9 stops at once when TMPDIR is set.
    let run = || Command::new(wine).arg(exe).env("WINEDEBUG", "-all").env_remove("TMPDIR").output().unwrap();
    let mut out = run();
    for _ in 0..2 {
        if !String::from_utf8_lossy(&out.stderr).contains("wine client error") {
            break;
        }
        out = run();
    }
    // What wine says of its own set-up on the first run is not the program's.
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr: String = stderr.lines().filter(|l| !l.starts_with("wine: ")).flat_map(|l| [l, "\n"]).collect();
    Output { stdout: String::from_utf8_lossy(&out.stdout).into_owned(), stderr, code: out.status.code() }
}

/// `write` and `exit` of libSystem, made of the system calls of Linux, for
/// the code compiled for macOS that runs here.
const WRITE_AND_EXIT: &str = r#"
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
"#;

/// A Linux executable made of the code of a module compiled for macOS on
/// `arch`, of the entry of RYVEX's Linux executables, and of the functions
/// of libSystem that code calls, which make the system calls of Linux here.
fn macos_code_on_linux(m: &ryvex_ir::Module, arch: Arch) -> Vec<u8> {
    let parse = |text: &str| ryvex_ir::parse::module(text).unwrap();
    let (first, others, program) = match arch {
        Arch::Aarch64 => {
            let b = ryvex_a64::A64;
            let mut first = b.compile(&parse(WRITE_AND_EXIT)).unwrap();
            first.functions.insert(0, ryvex_a64::start(true));
            (first, b.compile(&parse(macos::LIBSYSTEM_ON_LINUX)).unwrap(), b.compile_for(m, Os::Macos).unwrap())
        }
        _ => {
            let b = ryvex_x64::X64;
            let mut first = b.compile(&parse(WRITE_AND_EXIT)).unwrap();
            first.functions.insert(0, ryvex_x64::start(true));
            (first, b.compile(&parse(macos::LIBSYSTEM_ON_LINUX)).unwrap(), b.compile_for(m, Os::Macos).unwrap())
        }
    };
    assert_eq!(program.os, Os::Macos);
    ryvex_codegen::elf::link_executable(&[first, others, program], "_start").unwrap()
}

/// Programs for Windows and for macOS. On Windows the entry of the image
/// has no arguments to give: the programs here take none. The Windows
/// executable is one RYVEX links, with `kernel32.dll` and `bcrypt.dll`, and
/// its memory may grow to 1 GiB (an image holds 2 GiB at most). The macOS
/// executable is linked by `ld64.lld`; this machine cannot run it, so its
/// code runs on Linux, the functions it expects from libSystem made of
/// system calls: the program then copies the first bytes of its memory when
/// it starts, and reserves the 4 GiB of wasm32 as zeros no file holds.
#[test]
fn programs_for_windows_and_macos() {
    let Some(go) = go() else {
        eprintln!("skipped: go is not installed");
        return;
    };
    let wine = wine();
    if wine.is_none() {
        eprintln!("no wine: the Windows programs are linked, not run");
    }
    for name in ["hello", "goroutines"] {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go").join(format!("{name}.go"));
        let dir = TempDir::new(&format!("go-systems-{name}"));
        let (native, wasm) = (dir.path("native"), dir.path("program.wasm"));
        go_build(&go, &source, &native, false);
        go_build(&go, &source, &wasm, true);
        let want = execute(&native, None, &run(&[]));
        assert!(!want.stdout.is_empty() && want.code == Some(0), "{name}: {want:?}");

        // Windows.
        let m = import_for(&wasm, Os::Windows);
        assert!(m.data_object("__wasm_memory").expect("a memory").size() <= 1100 << 20);
        let exe = ryvex_x64::win64::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(exe.len() < 64 << 20, "{name}: {} bytes for Windows", exe.len());
        assert_eq!(&exe[..2], b"MZ");
        if let Some(wine) = &wine {
            let path = dir.path("program.exe");
            write_executable(&path, &exe);
            assert_eq!(execute_wine(wine, &path), want, "{name} on Windows");
        }
        // The 4 GiB of the Linux programs make no Windows image.
        let large = import_for(&wasm, Os::Linux);
        let e = ryvex_x64::win64::compile_executable(&large).unwrap_err();
        assert!(e.0.contains("larger than 2 GiB"), "{name}: {e}");

        // macOS.
        let m = import_for(&wasm, Os::Macos);
        let memory = m.data_object("__wasm_memory").expect("a memory");
        assert!(memory.bytes.is_empty() && memory.size() == 4 << 30, "{name}: the memory is zeros only");
        assert!(m.data_object("__wasm_memory_image").is_some_and(|d| !d.writable && !d.bytes.is_empty()));
        for arch in [Arch::Aarch64, Arch::X86_64] {
            if macos::have_linker() {
                let exe = match arch {
                    Arch::Aarch64 => ryvex_a64::darwin::compile_executable(&m),
                    _ => ryvex_x64::darwin::compile_executable(&m),
                };
                let exe = exe.unwrap_or_else(|e| panic!("{name}: {} for macOS: {e}", arch.name()));
                assert!(exe.len() < 64 << 20, "{name}: {} bytes for macOS on {}", exe.len(), arch.name());
                let linked = macos::Linked::new(exe);
                assert_eq!(linked.info.filetype, 2, "an executable");
                let memory = linked.address("__wasm_memory").expect("the memory");
                assert_eq!(linked.section_of(memory), Some("__bss"), "{name}: {}", arch.name());
                let needs: Vec<&str> = linked.info.undefined().collect();
                assert!(needs.contains(&"_write") && needs.contains(&"_clock_gettime"), "{name}: {needs:?}");
            }
            let Some(qemu) = runner(arch) else {
                eprintln!("{name}: no way to run {} code here", arch.name());
                continue;
            };
            let path = dir.path(&format!("macos-{}", arch.name()));
            write_executable(&path, &macos_code_on_linux(&m, arch));
            assert_eq!(execute(&path, qemu, &run(&[])), want, "{name}: the code for macOS on {}", arch.name());
        }
    }
}

#[test]
fn hello_world() {
    check("hello", "hello, world\n", &[run(&[])]);
}

#[test]
fn goroutines_and_channels() {
    check("goroutines", "2 3 5 7 11 13", &[run(&[])]);
}

#[test]
fn maps_slices_strings_sort_strconv() {
    check("collections", "[1 2 3 4 5 6 7 8 9]", &[run(&[])]);
}

#[test]
fn closures_defer_panic_recover() {
    // The second run ends in a panic nobody recovers: the message and the
    // stack of the goroutine on the standard error, and the exit code 2.
    let done = check(
        "closures",
        "recovered: runtime error: index out of range [5] with length 0",
        &[run(&[]), run(&["panic"])],
    );
    if done {
        assert_eq!(unplaced("main.main()\n\t/tmp/x.go:12 +0x1d4\nexit\n"), "main.main()\n\t/tmp/x.go:12\nexit\n");
    }
}

#[test]
fn prime_sieve() {
    check("sieve", "664579 9999991 3203324994356\n", &[run(&[])]);
}

#[test]
fn nbody_floating_point() {
    check("nbody", "-0.169075164\n", &[run(&[])]);
}

#[test]
fn json_encode_and_decode() {
    check("json", r#"{"name":"Ada","age":36,"#, &[run(&[])]);
}

#[test]
fn arguments_environment_stdin_exit_codes() {
    // Three megabytes of input: more than a pipe holds, read in pieces.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let large: Vec<u8> = (0..3_000_000)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    check(
        "process",
        "arguments: 0\n",
        &[
            run(&[]),
            run(&["env"]),
            run(&["env", "an argument with spaces", "", "unicode: é世"])
                .env("RYVEX_GREETING", "bonjour le monde")
                .env("RYVEX_B", "2")
                .env("RYVEX_A", "")
                .env("OTHER", "not listed"),
            run(&["lines"]).stdin(b"first line 10\nsecond 20 and 30\n\nlast without newline 2"),
            run(&["lines"]),
            run(&["bytes"]).stdin(&large),
            run(&["bytes"]),
            run(&["exit", "0"]),
            run(&["exit", "3"]),
            run(&["exit", "255"]),
            run(&["open"]),
            run(&["nope"]),
        ],
    );
}
