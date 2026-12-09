//! C++ programs that throw: clang++ writes their LLVM IR (with `invoke`,
//! `landingpad` and `resume`), RYVEX imports, optimizes and compiles it with
//! its unwinding tables, `c++` links it with the C++ runtime, and the
//! unwinder of the system does the rest. What each program prints, its
//! status or the signal that ends it are compared with the same program
//! compiled by clang++ alone. The tests are skipped, with a message, when
//! the tools are missing.
//!
//! `RYVEX_LLVM_ONLY=name` runs only the programs whose file name contains
//! `name`.

use ryvex_codegen::{Arch, Backend};
use ryvex_ir::{Module, verify};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-eh-{name}-{}", std::process::id()));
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

/// Runs a tool: what it wrote on its standard error.
fn run_tool(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() { Ok(stderr) } else { Err(format!("{cmd} {}:\n{stderr}", args.join(" "))) }
}

/// How a program ended: what it printed, its status, the signal that killed it.
#[derive(Debug, PartialEq)]
struct Outcome {
    stdout: String,
    code: Option<i32>,
    signal: Option<i32>,
}

/// The output of a command, which is killed after a minute and stopped
/// after 16 MiB of output: a program whose tables are wrong may loop where
/// it should have failed, and print all the while.
fn output_within(cmd: &mut Command) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    fn all(pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut bytes = vec![];
            let _ = pipe.take(16 << 20).read_to_end(&mut bytes);
            bytes
        })
    }
    let (stdout, stderr) = (all(child.stdout.take().unwrap()), all(child.stderr.take().unwrap()));
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > std::time::Duration::from_secs(60) {
            child.kill()?;
            break child.wait()?;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    };
    Ok(std::process::Output { status, stdout: stdout.join().unwrap(), stderr: stderr.join().unwrap() })
}

/// Runs an executable. Retries while another test holds the file open for
/// writing (ETXTBSY).
fn run_exe(path: &Path) -> Result<Outcome, String> {
    let mut tries = 0;
    loop {
        match output_within(&mut Command::new(path)) {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(o) => {
                return Ok(Outcome {
                    stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                    code: o.status.code(),
                    signal: o.status.signal(),
                });
            }
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cpp/exceptions")
}

/// The flags a program asks for in its first line: `// flags: -std=c++14`.
fn flags_of(src: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(src).unwrap();
    let first = text.lines().next().unwrap_or("");
    first.strip_prefix("// flags:").map(|f| f.split_whitespace().map(String::from).collect()).unwrap_or_default()
}

const FLAGS: [&str; 1] = ["-fno-stack-protector"];

/// The LLVM IR clang++ writes for a program at `level`, imported: as it is
/// and optimized by RYVEX.
fn import(src: &Path, level: &str, dir: &TempDir) -> Result<(Module, Module), String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    let ll = dir.path(&format!("{name}{level}.ll"));
    let flags = flags_of(src);
    let mut args: Vec<&str> = FLAGS.to_vec();
    args.extend(flags.iter().map(String::as_str));
    args.extend([level, "-S", "-emit-llvm", src.to_str().unwrap(), "-o", ll.to_str().unwrap()]);
    run_tool("clang++", &args)?;
    let text = std::fs::read_to_string(&ll).unwrap();
    let m = ryvex_llvm::import(&text, ryvex_llvm::Arch::X86_64).map_err(|e| format!("import: {e}"))?;
    verify::module(&m).map_err(|e| format!("verify: {e}"))?;
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
    Ok((m, opt))
}

/// Compiles a module to an x86-64 object file.
fn object(m: &Module, path: &Path) -> Result<(), String> {
    let obj = ryvex_x64::X64.compile(m).map_err(|e| format!("x64: {e}"))?;
    let bytes = ryvex_codegen::elf::write_object(&obj).map_err(|e| format!("object: {e}"))?;
    std::fs::write(path, bytes).map_err(|e| e.to_string())
}

/// Compiles a source with clang++ alone, to an object or an executable.
fn clang(src: &Path, level: &str, extra: &[&str], out: &Path) -> Result<(), String> {
    let flags = flags_of(src);
    let mut args: Vec<&str> = FLAGS.to_vec();
    args.extend(flags.iter().map(String::as_str));
    args.extend([level, src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    args.extend(extra);
    run_tool("clang++", &args).map(|_| ())
}

/// Links objects with the C++ runtime. A linker that cannot read the
/// unwinding tables says so, and goes on without them: that is an error here.
fn link(objects: &[&Path], exe: &Path) -> Result<(), String> {
    let mut args: Vec<&str> = objects.iter().map(|o| o.to_str().unwrap()).collect();
    args.extend(["-o", exe.to_str().unwrap(), "-no-pie", "-lm"]);
    let stderr = run_tool("c++", &args)?;
    if stderr.contains("eh_frame") || stderr.contains("gcc_except_table") {
        return Err(format!("the linker on the unwinding tables:\n{stderr}"));
    }
    Ok(())
}

/// The tools that read the tables read those of an object without a
/// complaint, and find one entry per function.
fn check_tables(object: &Path, functions: usize) -> Result<(), String> {
    let o = object.to_str().unwrap();
    for (tool, args) in [("llvm-dwarfdump", ["--eh-frame", o]), ("readelf", ["--debug-dump=frames", o])] {
        if !works(tool, &["--version"]) {
            continue;
        }
        let out = Command::new(tool).args(args).output().map_err(|e| format!("{tool}: {e}"))?;
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let complaint = stderr.lines().find(|l| {
            let l = l.to_lowercase();
            l.contains("error") || l.contains("warning")
        });
        if !out.status.success() || complaint.is_some() {
            return Err(format!("{tool} on {o}: {}", complaint.unwrap_or("failed")));
        }
        let entries = stdout.lines().filter(|l| l.contains(" FDE cie=")).count();
        if entries != functions {
            return Err(format!("{tool} on {o}: {entries} entries for {functions} functions"));
        }
    }
    Ok(())
}

fn tools() -> bool {
    if !works("clang++", &["--version"]) || !works("c++", &["--version"]) {
        eprintln!("clang++ or c++ is missing: skipped");
        return false;
    }
    true
}

/// One program at one level of clang: RYVEX without and with its optimizer.
fn check_program(src: &Path, level: &str, dir: &TempDir) -> Result<(), String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    let (plain, opt) = import(src, level, dir)?;
    let reference = dir.path(&format!("{name}{level}-ref"));
    clang(src, level, &["-lm"], &reference)?;
    let want = run_exe(&reference)?;
    for (what, m) in [("", &plain), ("-opt", &opt)] {
        let o = dir.path(&format!("{name}{level}{what}.o"));
        object(m, &o)?;
        check_tables(&o, m.functions.len())?;
        let exe = dir.path(&format!("{name}{level}{what}"));
        link(&[&o], &exe)?;
        let got = run_exe(&exe)?;
        if got != want {
            return Err(format!("RYVEX{what}: got {got:?}, want {want:?}"));
        }
    }
    Ok(())
}

/// Every program of `tests/cpp/exceptions`: throw and catch by value, by
/// reference, by base class, catch-all, rethrow, nested try blocks,
/// destructors through several frames, the exceptions and the containers
/// of the standard library, `noexcept` and uncaught exceptions (SIGABRT),
/// exception specifications, `dynamic_cast` and `typeid`, large and
/// dynamic frames, a calculator with a recursive-descent parser.
#[test]
fn cpp_programs_with_exceptions() {
    if !tools() {
        return;
    }
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(root())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "cpp"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    sources.sort();
    assert!(!sources.is_empty() || !only.is_empty());
    let dir = TempDir::new("programs");
    let mut failures = vec![];
    for src in sources {
        let name = src.file_name().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            match check_program(&src, level, &dir) {
                Ok(()) => eprintln!("ok   {name} {level}"),
                Err(e) => {
                    eprintln!("FAIL {name} {level}: {e}");
                    failures.push(format!("{name} {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// `tests/cpp/exceptions/cross`: a program in two objects, one compiled by
/// RYVEX and the other by clang++, each way. Exceptions thrown by the code
/// of one are caught by the code of the other, through frames of both that
/// keep values in the registers a callee preserves: the unwinder restores
/// them from what the tables of each frame say.
#[test]
fn exceptions_between_objects_of_ryvex_and_of_clang() {
    if !tools() {
        return;
    }
    let (outer, inner) = (root().join("cross/outer.cpp"), root().join("cross/inner.cpp"));
    let dir = TempDir::new("cross");
    for level in ["-O0", "-O2"] {
        let reference = dir.path(&format!("reference{level}"));
        clang(&outer, level, &[inner.to_str().unwrap()], &reference).unwrap();
        let want = run_exe(&reference).unwrap();
        assert_eq!(want.code, Some(0), "the reference");
        for (ours, theirs) in [(&outer, &inner), (&inner, &outer)] {
            let name = ours.file_stem().unwrap().to_string_lossy().into_owned();
            let other = dir.path(&format!("{name}{level}-other.o"));
            clang(theirs, level, &["-c"], &other).unwrap();
            let (plain, opt) = import(ours, level, &dir).unwrap();
            for (what, m) in [("", &plain), ("-opt", &opt)] {
                let o = dir.path(&format!("{name}{level}{what}.o"));
                object(m, &o).unwrap();
                let exe = dir.path(&format!("{name}{level}{what}"));
                link(&[&o, &other], &exe).unwrap();
                assert_eq!(run_exe(&exe).unwrap(), want, "{name}.cpp by RYVEX{what}, clang {level}");
            }
        }
    }
}

/// The names of the functions of each backtrace gdb printed: the frames
/// `#n` between two `---` lines.
fn backtraces(output: &str) -> Vec<Vec<String>> {
    let mut all = vec![];
    let mut current: Option<Vec<String>> = None;
    for line in output.lines() {
        if line.starts_with("---") {
            all.extend(current.replace(vec![]));
        } else if let (Some(frames), true) = (&mut current, line.starts_with('#')) {
            // `#1  0x0000000000401234 in walk_level3 ()` or `#0  walk_leaf ()`.
            let words: Vec<&str> = line.split_whitespace().collect();
            let name = match words.iter().position(|&w| w == "in") {
                Some(i) => words.get(i + 1),
                None => words.get(1),
            };
            frames.push(name.unwrap_or(&"?").to_string());
        }
    }
    all.extend(current);
    all
}

/// `tests/cpp/exceptions/debug/backtrace.cpp` under gdb, which walks the
/// stack with the unwinding tables: stopped at the first instruction of
/// `walk_level2` and of `walk_leaf`, then after each instruction of their prologues,
/// of their bodies and of the epilogues that follow, the backtrace names
/// every frame down to `main`. The same is asked of the executable of
/// clang++, to know that gdb can do it here.
#[test]
fn gdb_walks_the_stack_at_every_instruction() {
    if !tools() {
        return;
    }
    if !works("gdb", &["--version"]) {
        eprintln!("gdb is missing: skipped");
        return;
    }
    let src = root().join("debug/backtrace.cpp");
    let dir = TempDir::new("gdb");
    let reference = dir.path("reference");
    clang(&src, "-O1", &["-no-pie"], &reference).unwrap();
    let (plain, _) = import(&src, "-O1", &dir).unwrap();
    let o = dir.path("backtrace.o");
    object(&plain, &o).unwrap();
    let exe = dir.path("backtrace");
    link(&[&o], &exe).unwrap();
    let chain = ["walk_leaf", "walk_level3", "walk_level2", "walk_level1", "main"];
    let mut script = vec!["-batch", "-nx", "-ex", "break *walk_level2", "-ex", "break *walk_leaf", "-ex", "run"];
    for _ in 0..12 {
        script.extend(["-ex", "echo ---\\n", "-ex", "bt", "-ex", "stepi"]);
    }
    script.extend(["-ex", "continue"]);
    for _ in 0..70 {
        script.extend(["-ex", "echo ---\\n", "-ex", "bt", "-ex", "stepi"]);
    }
    let walk = |exe: &Path| -> Result<usize, String> {
        let out = output_within(Command::new("gdb").args(&script).arg(exe)).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let all = backtraces(&text);
        if all.len() != 82 {
            return Err(format!("{} backtraces:\n{text}\n{}", all.len(), String::from_utf8_lossy(&out.stderr)));
        }
        for (i, frames) in all.iter().enumerate() {
            let names: Vec<&str> = frames.iter().map(String::as_str).collect();
            // At a breakpoint, the frames down to `main`; after a call or
            // a return, more or fewer of the chain.
            let stop = match i {
                0 => Some(&chain[2..]),
                12 => Some(&chain[..]),
                _ => None,
            };
            if names.is_empty() || !chain.ends_with(&names) || stop.is_some_and(|s| s != names) {
                return Err(format!("backtrace {i}: {names:?}\n{text}"));
            }
            // Back in `main`: what it calls next is not of the program.
            if i > 12 && names == ["main"] {
                break;
            }
        }
        Ok(all.iter().filter(|f| f.len() == chain.len()).count())
    };
    if let Err(e) = walk(&reference) {
        eprintln!("gdb cannot walk the stack of the executable of clang++ here: skipped\n{e}");
        return;
    }
    let inside = walk(&exe).unwrap_or_else(|e| panic!("the executable of RYVEX: {e}"));
    // Every instruction of `walk_leaf` was one of the stops.
    assert!(inside >= 8, "{inside} stops in walk_leaf");
}

/// Where a Rust program is built for and how it runs there: the triple of
/// rustc (the host without one), the architecture, its backend, its emulator.
type Target<'a> = (Option<&'a str>, Arch, &'a dyn Backend, Option<&'a str>);

/// `tests/rust/unwind.rs`: a Rust library built with `panic=unwind`, whose
/// panics are caught by `catch_unwind` after the destructors of the frames
/// they cross. rustc writes its LLVM IR, RYVEX compiles it, rustc links the
/// object with `unwind_main.rs` and the standard library, whose unwinder
/// and personality (`rust_eh_personality`) read the tables of RYVEX. What
/// the program prints is compared with the same library compiled by rustc.
fn rust_panics(target: Target) {
    let (triple, arch, backend, emulator) = target;
    if !works("rustc", &["--version"]) {
        eprintln!("rustc is missing: skipped");
        return;
    }
    let mut cross: Vec<&str> = vec![];
    if let Some(t) = triple {
        let installed = Command::new("rustc").args(["--print", "target-libdir", "--target", t]).output();
        let libdir = installed.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        if libdir.is_empty() || !Path::new(&libdir).is_dir() {
            eprintln!("the Rust target {t} is not installed: skipped");
            return;
        }
        cross.extend(["--target", t, "-C", "linker=rust-lld"]);
        if arch == Arch::Riscv64 {
            // This target links to a shared C library unless told otherwise.
            cross.extend(["-C", "target-feature=+crt-static"]);
        }
    }
    if let Some(e) = emulator
        && !works(e, &["--version"])
    {
        eprintln!("{e} is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust");
    let (library, main) = (src.join("unwind.rs"), src.join("unwind_main.rs"));
    let dir = TempDir::new(&format!("rust-{}", arch.name()));
    let run = |exe: &Path| -> Outcome {
        match emulator {
            Some(e) => {
                let o = output_within(Command::new(e).arg(exe)).unwrap();
                Outcome {
                    stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                    code: o.status.code(),
                    signal: o.status.signal(),
                }
            }
            None => run_exe(exe).unwrap(),
        }
    };
    for level in ["0", "2"] {
        let opt_level = format!("opt-level={level}");
        let mut common = vec!["--edition", "2024", "-C", "panic=unwind", "-C", &opt_level, "-C", "codegen-units=1"];
        common.extend(&cross);
        let emit = |kind: &str, out: &Path| {
            let mut args = common.clone();
            args.extend(["--crate-type=lib", kind, library.to_str().unwrap(), "-o", out.to_str().unwrap()]);
            run_tool("rustc", &args).unwrap();
        };
        // rustc links: the object is one more file for its linker.
        let link = |object: &Path, exe: &Path| {
            let arg = format!("link-arg={}", object.display());
            let mut args = common.clone();
            args.extend(["-C", "relocation-model=static", "-C", &arg, main.to_str().unwrap()]);
            args.extend(["-o", exe.to_str().unwrap()]);
            run_tool("rustc", &args).unwrap();
        };
        let (ll, reference_o) = (dir.path(&format!("unwind{level}.ll")), dir.path(&format!("reference{level}.o")));
        emit("--emit=llvm-ir", &ll);
        emit("--emit=obj", &reference_o);
        let reference = dir.path(&format!("reference{level}"));
        link(&reference_o, &reference);
        let want = run(&reference);
        assert!(want.stdout.contains("outer: string failed at 1") && want.code == Some(10), "the reference: {want:?}");
        let text = std::fs::read_to_string(&ll).unwrap();
        let plain = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("import: {e}"));
        verify::module(&plain).unwrap();
        let mut opt = plain.clone();
        ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
        verify::module(&opt).unwrap();
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let obj = backend.compile(m).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
            let o = dir.path(&format!("unwind{level}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            check_tables(&o, m.functions.len()).unwrap();
            let exe = dir.path(&format!("unwind{level}{what}"));
            link(&o, &exe);
            assert_eq!(run(&exe), want, "{}: opt-level={level}, RYVEX{what}", arch.name());
        }
    }
}

#[test]
fn rust_panics_that_unwind() {
    rust_panics((None, Arch::X86_64, &ryvex_x64::X64, None));
}

/// The same for AArch64, linked statically by rust-lld with the C library
/// and the unwinder the target comes with, run under qemu-aarch64.
#[test]
fn rust_panics_that_unwind_on_aarch64() {
    rust_panics((Some("aarch64-unknown-linux-musl"), Arch::Aarch64, &ryvex_a64::A64, Some("qemu-aarch64")));
}

/// The same for RISC-V, under qemu-riscv64.
#[test]
fn rust_panics_that_unwind_on_riscv64() {
    rust_panics((Some("riscv64gc-unknown-linux-musl"), Arch::Riscv64, &ryvex_rv64::Rv64, Some("qemu-riscv64")));
}

/// What `llvm-dwarfdump --eh-frame` says of an object: the rules every
/// function starts from (the instructions of the first common entry), and
/// how many functions have a table of landing pads.
fn frames_summary(object: &Path) -> (Vec<String>, usize) {
    let out = Command::new("llvm-dwarfdump").args(["--eh-frame", object.to_str().unwrap()]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let first = text.split(" FDE cie=").next().unwrap_or("");
    let initial = first
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("DW_CFA_") && *l != "DW_CFA_nop:" || l.starts_with("Return address column"))
        .map(String::from)
        .collect();
    (initial, text.matches("LSDA Address:").count())
}

/// `tests/cpp/exceptions/noheader.cpp` for AArch64 and RISC-V. No C++
/// library for these targets is installed where the tests run, so nothing
/// is executed here (the same file runs on x86-64 with the other programs,
/// and `rust_panics_that_unwind_on_*` run these backends under qemu): the
/// IR of clang++ is imported and compiled, the tools read the tables
/// without a complaint and find an entry per function, and the tables agree
/// with those of the object clang++ itself writes on what they must: the
/// rules every function starts from, the register of the return address,
/// the functions that have landing pads.
#[test]
fn cpp_exceptions_for_aarch64_and_riscv64() {
    if !works("clang++", &["--version"]) || !works("llvm-dwarfdump", &["--version"]) {
        eprintln!("clang++ or llvm-dwarfdump is missing: skipped");
        return;
    }
    let src = root().join("noheader.cpp");
    let dir = TempDir::new("cross-tables");
    let targets: [(&[&str], Arch, &dyn Backend); 2] = [
        (&["--target=aarch64-linux-gnu", "-march=armv8-a"], Arch::Aarch64, &ryvex_a64::A64),
        (&["--target=riscv64-linux-gnu", "-march=rv64gc"], Arch::Riscv64, &ryvex_rv64::Rv64),
    ];
    for (target, arch, backend) in targets {
        for level in ["-O0", "-O2"] {
            let name = format!("{}{level}", arch.name());
            let (ll, theirs) = (dir.path(&format!("{name}.ll")), dir.path(&format!("{name}-clang.o")));
            let mut args: Vec<&str> = target.to_vec();
            args.extend([level, "-fno-stack-protector", src.to_str().unwrap()]);
            let mut emit = args.clone();
            emit.extend(["-S", "-emit-llvm", "-o", ll.to_str().unwrap()]);
            if let Err(e) = run_tool("clang++", &emit) {
                eprintln!("clang++ does not compile for {}: skipped\n{e}", arch.name());
                continue;
            }
            args.extend(["-c", "-o", theirs.to_str().unwrap()]);
            run_tool("clang++", &args).unwrap();
            let text = std::fs::read_to_string(&ll).unwrap();
            let plain = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{name}: import: {e}"));
            verify::module(&plain).unwrap();
            let mut opt = plain.clone();
            ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
            verify::module(&opt).unwrap();
            let (initial, with_pads) = frames_summary(&theirs);
            assert!(with_pads >= 1 && initial.len() == 2, "{name}: clang++: {initial:?}, {with_pads}");
            for (what, m) in [("", &plain), ("-opt", &opt)] {
                let obj = backend.compile(m).unwrap_or_else(|e| panic!("{name}: {e}"));
                let o = dir.path(&format!("{name}{what}.o"));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                check_tables(&o, m.functions.len()).unwrap();
                let ours = frames_summary(&o);
                assert_eq!(ours.0, initial, "{name}{what}: the rules at the entry of a function");
                let landing =
                    |f: &&ryvex_ir::Function| f.blocks.iter().any(|b| matches!(b.term, ryvex_ir::Term::Invoke(..)));
                assert_eq!(ours.1, m.functions.iter().filter(landing).count(), "{name}{what}");
                // The functions of clang++ are those of the module as imported.
                if what.is_empty() {
                    assert_eq!(ours.1, with_pads, "{name}: functions with landing pads");
                }
            }
        }
    }
}
