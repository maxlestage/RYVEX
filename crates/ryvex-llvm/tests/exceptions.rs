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

use ryvex_codegen::{Arch, Backend, Os};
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
    run_tool_in(cmd, args, &[])
}

/// [`run_tool`], with variables of the environment.
fn run_tool_in(cmd: &str, args: &[&str], env: &[(String, String)]) -> Result<String, String> {
    let mut command = Command::new(cmd);
    command.args(args).envs(env.iter().map(|(k, v)| (k, v)));
    let out = command.output().map_err(|e| format!("{cmd}: {e}"))?;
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

/// Runs a Windows executable under wine, in its directory. What it prints
/// goes to files: the server wine starts on its first run inherits the
/// pipes it is given, and holds them open for seconds after the program has
/// ended. Killed after two minutes. A run that wine itself fails (`wine
/// client error`, when the machine is loaded) is run again, up to two times.
fn run_wine(wine: &str, exe: &Path) -> Result<Outcome, String> {
    let (out, err) = (exe.with_extension("stdout"), exe.with_extension("stderr"));
    let file = |p: &Path| std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()));
    for attempt in 0..3 {
        // Wine 9 stops at once when TMPDIR is set.
        let mut child = Command::new(wine)
            .arg(exe)
            .current_dir(exe.parent().unwrap())
            .stdin(std::process::Stdio::null())
            .stdout(file(&out)?)
            .stderr(file(&err)?)
            .env("WINEDEBUG", "-all")
            .env_remove("TMPDIR")
            .spawn()
            .map_err(|e| format!("{wine}: {e}"))?;
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if start.elapsed() > std::time::Duration::from_secs(120) {
                child.kill().map_err(|e| e.to_string())?;
                break child.wait().map_err(|e| e.to_string())?;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let errors = String::from_utf8_lossy(&std::fs::read(&err).unwrap_or_default()).into_owned();
        if errors.contains("wine client error") && attempt < 2 {
            continue;
        }
        let stdout = String::from_utf8_lossy(&std::fs::read(&out).map_err(|e| e.to_string())?).into_owned();
        return Ok(Outcome { stdout, code: status.code(), signal: status.signal() });
    }
    unreachable!("the last attempt returns")
}

/// What `llvm-readobj --unwind` says of the functions of a COFF object: for
/// each, in order, its name and the handler of its unwinding information,
/// if any.
fn coff_unwinding(object: &Path) -> Result<Vec<(String, Option<String>)>, String> {
    let out = Command::new("llvm-readobj")
        .args(["--unwind", object.to_str().unwrap()])
        .output()
        .map_err(|e| format!("llvm-readobj: {e}"))?;
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() || !stderr.trim().is_empty() {
        return Err(format!("llvm-readobj --unwind on {}: {stderr}", object.display()));
    }
    let mut functions: Vec<(String, Option<String>)> = vec![];
    for line in stdout.lines().map(str::trim) {
        // `StartAddress: main (0xC)`, `Handler: __gxx_personality_seh0 (0x18)`.
        let name = |rest: &str| rest.split_whitespace().next().unwrap_or("").to_string();
        if let Some(rest) = line.strip_prefix("StartAddress: ") {
            functions.push((name(rest), None));
        } else if let Some(rest) = line.strip_prefix("Handler: ") {
            let f = functions.last_mut().ok_or("a handler before any function")?;
            f.1 = Some(name(rest));
        }
    }
    Ok(functions)
}

/// The functions of an object that the unwinding tables describe: all but
/// those the backend adds for the atomic operations and for the addresses of
/// thread-local variables, which no exception crosses.
/// The index of ARM has an entry for these too, and the code of a function
/// of ELFv1 has its name after `.L.`.
fn described(obj: &ryvex_codegen::Object) -> usize {
    let helper = |f: &&ryvex_codegen::CompiledFunction| {
        let name = f.name.strip_prefix(".L.").unwrap_or(&f.name);
        let added = ryvex_codegen::threads::is_helper(name) || ryvex_codegen::tls::variable_of(name).is_some();
        obj.arch != Arch::Armv7 && added
    };
    obj.functions.len() - obj.functions.iter().filter(helper).count()
}

/// The unwinding information of a COFF object of RYVEX, as llvm-readobj
/// reads it: an entry per function; a handler, `__gxx_personality_seh0`,
/// for each function of the module with landing pads and for no other.
fn check_coff_tables(object: &Path, obj: &ryvex_codegen::Object, m: &Module) -> Result<(), String> {
    if !works("llvm-readobj", &["--version"]) {
        return Ok(());
    }
    let functions = coff_unwinding(object)?;
    let n = described(obj);
    if functions.len() != n {
        return Err(format!("{}: {} entries for {n} functions", object.display(), functions.len()));
    }
    let landing = |f: &&ryvex_ir::Function| f.blocks.iter().any(|b| matches!(b.term, ryvex_ir::Term::Invoke(..)));
    let mut want: Vec<&str> = m.functions.iter().filter(landing).map(|f| f.name.as_str()).collect();
    let mut got: Vec<&str> = functions.iter().filter(|f| f.1.is_some()).map(|f| f.0.as_str()).collect();
    want.sort_unstable();
    got.sort_unstable();
    if got != want || functions.iter().any(|f| f.1.as_ref().is_some_and(|h| h != "__gxx_personality_seh0")) {
        return Err(format!("{}: handlers {functions:?}, want them for {want:?}", object.display()));
    }
    Ok(())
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
    if std::fs::read(object).map_err(|e| e.to_string())?.get(18) == Some(&40) {
        return check_arm_tables(o, functions);
    }
    for (tool, args) in [("llvm-dwarfdump", ["--eh-frame", o]), ("readelf", ["--debug-dump=frames", o])] {
        if !works(tool, &["--version"]) {
            continue;
        }
        let out = Command::new(tool).args(args).output().map_err(|e| format!("{tool}: {e}"))?;
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        // The tools do not apply the relative relocations of s390x and of
        // MIPS (R_390_PC32, R_MIPS_PC32) in an object, those of clang++
        // either: they read the entries without them.
        let complaint = stderr.lines().find(|l| {
            let l = l.to_lowercase();
            let unapplied =
                l.contains("failed to compute relocation") || l.contains("unable to apply unsupported reloc");
            (l.contains("error") || l.contains("warning")) && !unapplied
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

/// The same for the index of ARM (EM_ARM), which `llvm-readelf --unwind`
/// decodes: an entry per function, read without a complaint.
fn check_arm_tables(o: &str, functions: usize) -> Result<(), String> {
    if !works("llvm-readelf", &["--version"]) {
        return Ok(());
    }
    let out = Command::new("llvm-readelf").args(["--unwind", o]).output().map_err(|e| format!("llvm-readelf: {e}"))?;
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() || !stderr.trim().is_empty() {
        return Err(format!("llvm-readelf --unwind on {o}: {stderr}"));
    }
    let entries = stdout.matches("Entry {").count();
    if entries != functions {
        return Err(format!("llvm-readelf --unwind on {o}: {entries} entries for {functions} functions"));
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
        check_tables(&o, ryvex_codegen::prepare::compiled(m, Arch::X86_64).count())?;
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
/// they cross.
fn rust_panics(target: Target) {
    rust_library(target, "unwind", &["0", "2"], "outer: string failed at 1", 10);
}

/// `tests/rust/threads.rs`: threads, `thread_local!`, channels, locks,
/// atomics, `HashMap` with its random keys, a panic in a thread, from the
/// standard library of the target. With "z" the search in a `HashMap` is a
/// function of its own.
fn rust_threads(target: Target) {
    rust_library(target, "threads", &["0", "2", "z"], "joined: Some(\"index out of bounds", 0);
}

/// A Rust library built with `panic=unwind`. rustc writes its LLVM IR, RYVEX
/// compiles it, rustc links the object with its `_main.rs` and the standard
/// library, whose unwinder and personality (`rust_eh_personality`) read the
/// tables of RYVEX. What the program prints, `line` among it, and its exit
/// code are compared with the same library compiled by rustc.
fn rust_library(target: Target, name: &str, levels: &[&str], line: &str, code: i32) {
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
        match arch {
            // These targets link to a shared C library unless told
            // otherwise.
            Arch::Riscv64 | Arch::Loongarch64 => cross.extend(["-C", "target-feature=+crt-static"]),
            // No stub of POWER10: the emulator may be an older machine.
            Arch::Ppc64le => cross.extend(["-C", "link-arg=--no-power10-stubs"]),
            _ => {}
        }
    }
    if let Some(e) = emulator
        && !works(e, &["--version"])
    {
        eprintln!("{e} is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust");
    let (library, main) = (src.join(format!("{name}.rs")), src.join(format!("{name}_main.rs")));
    let dir = TempDir::new(&format!("rust-{name}-{}", arch.name()));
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
    for level in levels {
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
        let (ll, reference_o) = (dir.path(&format!("library{level}.ll")), dir.path(&format!("reference{level}.o")));
        emit("--emit=llvm-ir", &ll);
        emit("--emit=obj", &reference_o);
        let reference = dir.path(&format!("reference{level}"));
        link(&reference_o, &reference);
        let want = run(&reference);
        assert!(want.stdout.contains(line) && want.code == Some(code), "the reference: {want:?}");
        let text = std::fs::read_to_string(&ll).unwrap();
        let plain = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("import: {e}"));
        verify::module(&plain).unwrap();
        let mut opt = plain.clone();
        ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
        verify::module(&opt).unwrap();
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let obj = backend.compile(m).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
            let o = dir.path(&format!("library{level}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            check_tables(&o, described(&obj)).unwrap();
            let exe = dir.path(&format!("library{level}{what}"));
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

/// The wait of a channel is inline assembly there.
#[test]
fn rust_threads_on_riscv64() {
    rust_threads((Some("riscv64gc-unknown-linux-musl"), Arch::Riscv64, &ryvex_rv64::Rv64, Some("qemu-riscv64")));
}

#[test]
fn rust_panics_that_unwind_on_loongarch64() {
    rust_panics((
        Some("loongarch64-unknown-linux-musl"),
        Arch::Loongarch64,
        &ryvex_la64::La64,
        Some("qemu-loongarch64"),
    ));
}

#[test]
fn rust_panics_that_unwind_on_ppc64le() {
    rust_panics((Some("powerpc64le-unknown-linux-musl"), Arch::Ppc64le, &ryvex_ppc64::Ppc64, Some("qemu-ppc64le")));
}

#[test]
fn rust_threads_with_the_standard_library() {
    rust_threads((None, Arch::X86_64, &ryvex_x64::X64, None));
}

#[test]
fn rust_threads_with_the_standard_library_on_aarch64() {
    rust_threads((Some("aarch64-unknown-linux-musl"), Arch::Aarch64, &ryvex_a64::A64, Some("qemu-aarch64")));
}

#[test]
fn rust_threads_with_the_standard_library_on_loongarch64() {
    rust_threads((
        Some("loongarch64-unknown-linux-musl"),
        Arch::Loongarch64,
        &ryvex_la64::La64,
        Some("qemu-loongarch64"),
    ));
}

#[test]
fn rust_threads_with_the_standard_library_on_ppc64le() {
    rust_threads((Some("powerpc64le-unknown-linux-musl"), Arch::Ppc64le, &ryvex_ppc64::Ppc64, Some("qemu-ppc64le")));
}

/// What `llvm-dwarfdump --eh-frame` says of an object: the rules every
/// function starts from (the row of the first common entry, which its
/// instructions give, and the register of the return address), and how
/// many functions have a table of landing pads.
fn frames_summary(object: &Path) -> (Vec<String>, usize) {
    let out = Command::new("llvm-dwarfdump").args(["--eh-frame", object.to_str().unwrap()]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let first = text.split(" FDE cie=").next().unwrap_or("");
    let initial = first
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("CFA=") || l.starts_with("Return address column"))
        .map(String::from)
        .collect();
    (initial, text.matches("LSDA Address:").count())
}

/// The clang++ that generates code for a target (`--target=...` first in
/// `flags`): `clang++`, or one of a version of its own where the code
/// generator of `clang++` lacks the target (SPARC in some builds).
fn clang_for(flags: &[&str], dir: &TempDir) -> Option<&'static str> {
    let empty = dir.path("empty.cpp");
    std::fs::write(&empty, "").unwrap();
    let out = dir.path("empty.o");
    let mut args = flags.to_vec();
    args.extend(["-c", empty.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    ["clang++", "clang++-21", "clang++-20", "clang++-19", "clang++-18"].into_iter().find(|cc| works(cc, &args))
}

/// The same for ARM, from `llvm-readelf --unwind`: no rules to start from,
/// and the functions with landing pads are those of the generic model (an
/// entry of `.ARM.extab` that names the personality, with its data).
fn arm_summary(object: &Path) -> (Vec<String>, usize) {
    let out = Command::new("llvm-readelf").args(["--unwind", object.to_str().unwrap()]).output().unwrap();
    (vec![], String::from_utf8_lossy(&out.stdout).matches("Model: Generic").count())
}

/// `tests/cpp/exceptions/noheader.cpp` for AArch64, RISC-V, LoongArch64,
/// PowerPC64 (little-endian, and big-endian in ELFv2 and in ELFv1), s390x,
/// MIPS64 (both byte orders), SPARC64, i686 and ARMv7, without running it
/// (the same file runs on x86-64 with the other programs;
/// `rust_panics_that_unwind_on_*` run four other targets under qemu,
/// `cpp_programs_with_exceptions_on_*` the others where their C++ library
/// is installed): the IR of clang++ is
/// imported and compiled, the tools read the tables without a complaint and
/// find an entry per function, and the tables agree with those of the
/// object clang++ itself writes on what they must: the rules every function
/// starts from, the register of the return address, the functions that
/// have landing pads (on ARM, which has no rules of DWARF to start from,
/// those of its generic model).
#[test]
fn cpp_exception_tables_of_other_targets() {
    if !works("clang++", &["--version"])
        || !works("llvm-dwarfdump", &["--version"])
        || !works("llvm-readelf", &["--version"])
    {
        eprintln!("clang++, llvm-dwarfdump or llvm-readelf is missing: skipped");
        return;
    }
    let src = root().join("noheader.cpp");
    let dir = TempDir::new("cross-tables");
    let armv7: &[&str] =
        &["--target=armv7a-linux-gnueabihf", "-mfpu=vfpv3-d16", "-mfloat-abi=hard", "-marm", "-fno-pic"];
    let targets: [(&[&str], Arch, &dyn Backend); 12] = [
        (&["--target=aarch64-linux-gnu", "-march=armv8-a"], Arch::Aarch64, &ryvex_a64::A64),
        (&["--target=riscv64-linux-gnu", "-march=rv64gc"], Arch::Riscv64, &ryvex_rv64::Rv64),
        (&["--target=loongarch64-linux-gnu"], Arch::Loongarch64, &ryvex_la64::La64),
        (&["--target=powerpc64le-linux-gnu"], Arch::Ppc64le, &ryvex_ppc64::Ppc64),
        (&["--target=powerpc64-linux-gnu", "-mabi=elfv2"], Arch::Ppc64, &ryvex_ppc64::Ppc64be),
        (&["--target=powerpc64-linux-gnu"], Arch::Ppc64, &ryvex_ppc64::Ppc64Elfv1),
        (&["--target=s390x-linux-gnu", "-march=z196"], Arch::S390x, &ryvex_s390x::S390x),
        (&["--target=mips64-linux-gnuabi64"], Arch::Mips64, &ryvex_mips64::Mips64),
        (&["--target=mips64el-linux-gnuabi64"], Arch::Mips64el, &ryvex_mips64::Mips64el),
        (&["--target=sparc64-linux-gnu"], Arch::Sparc64, &ryvex_sparc64::Sparc64),
        (&["--target=i686-linux-gnu", "-fno-pic"], Arch::I686, &ryvex_x86::I686),
        (armv7, Arch::Armv7, &ryvex_armv7::Armv7),
    ];
    let summary = |arch: Arch, o: &Path| if arch == Arch::Armv7 { arm_summary(o) } else { frames_summary(o) };
    for (target, arch, backend) in targets {
        let Some(cc) = clang_for(target, &dir) else {
            eprintln!("no clang++ generates code for {}: skipped", arch.name());
            continue;
        };
        // Big-endian PowerPC64 twice: in ELFv1, the default of clang++ for
        // glibc, and in ELFv2.
        let abi = if target.contains(&"-mabi=elfv2") { "-elfv2" } else { "" };
        for level in ["-O0", "-O2"] {
            let name = format!("{}{abi}{level}", arch.name());
            let (ll, theirs) = (dir.path(&format!("{name}.ll")), dir.path(&format!("{name}-clang.o")));
            let mut args: Vec<&str> = target.to_vec();
            args.extend([level, "-fno-stack-protector", src.to_str().unwrap()]);
            let mut emit = args.clone();
            emit.extend(["-S", "-emit-llvm", "-o", ll.to_str().unwrap()]);
            if let Err(e) = run_tool(cc, &emit) {
                eprintln!("{cc} does not compile for {}: skipped\n{e}", arch.name());
                continue;
            }
            args.extend(["-c", "-o", theirs.to_str().unwrap()]);
            run_tool(cc, &args).unwrap();
            let text = std::fs::read_to_string(&ll).unwrap();
            let plain = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{name}: import: {e}"));
            verify::module(&plain).unwrap();
            let mut opt = plain.clone();
            ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, arch.data_layout());
            verify::module(&opt).unwrap();
            let (initial, with_pads) = summary(arch, &theirs);
            let rules = if arch == Arch::Armv7 { 0 } else { 2 };
            assert!(with_pads >= 1 && initial.len() == rules, "{name}: clang++: {initial:?}, {with_pads}");
            for (what, m) in [("", &plain), ("-opt", &opt)] {
                let obj = backend.compile(m).unwrap_or_else(|e| panic!("{name}: {e}"));
                let o = dir.path(&format!("{name}{what}.o"));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                check_tables(&o, ryvex_codegen::prepare::compiled(m, arch).count()).unwrap();
                let ours = summary(arch, &o);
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

/// The types the unwinding information of a COFF object names: the
/// targets of the 64-bit addresses in its `.xdata` sections (the type
/// tables of the language-specific data), sorted.
fn coff_types(object: &Path) -> Vec<String> {
    let out = Command::new("llvm-objdump").args(["-r", object.to_str().unwrap()]).output().unwrap();
    let mut types = vec![];
    let mut in_xdata = false;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("RELOCATION RECORDS FOR [") {
            in_xdata = rest.starts_with(".xdata");
        } else if in_xdata && line.contains("IMAGE_REL_AMD64_ADDR64") {
            types.extend(line.split_whitespace().nth(2).map(String::from));
        }
    }
    types.sort();
    types
}

/// `tests/cpp/exceptions/noheader.cpp` for x86-64 Windows in the
/// conventions of MinGW, without running it (`cpp_programs_with_exceptions_
/// on_mingw` does, where the libraries of MinGW are installed): the IR of
/// clang++ is imported and compiled, llvm-readobj reads the unwinding
/// information of every function, and the object agrees with the one
/// clang++ writes: the same functions have a handler, the same one
/// (`__gxx_personality_seh0`), and their type tables name the same types.
#[test]
fn cpp_exception_tables_of_mingw() {
    if !works("llvm-readobj", &["--version"]) || !works("llvm-objdump", &["--version"]) {
        eprintln!("llvm-readobj or llvm-objdump is missing: skipped");
        return;
    }
    let dir = TempDir::new("mingw-tables");
    let target = ["--target=x86_64-w64-mingw32"];
    let Some(cc) = clang_for(&target, &dir) else {
        eprintln!("no clang++ generates code for x86_64-w64-mingw32: skipped");
        return;
    };
    let src = root().join("noheader.cpp");
    for level in ["-O0", "-O2"] {
        let (ll, theirs) = (dir.path(&format!("noheader{level}.ll")), dir.path(&format!("noheader{level}-clang.o")));
        let mut args = target.to_vec();
        args.extend([level, "-fno-stack-protector", src.to_str().unwrap()]);
        let mut emit = args.clone();
        emit.extend(["-S", "-emit-llvm", "-o", ll.to_str().unwrap()]);
        run_tool(cc, &emit).unwrap();
        args.extend(["-c", "-o", theirs.to_str().unwrap()]);
        run_tool(cc, &args).unwrap();
        let text = std::fs::read_to_string(&ll).unwrap();
        let plain = ryvex_llvm::import_for(&text, ryvex_codegen::Target::new(Arch::X86_64, Os::Windows))
            .unwrap_or_else(|e| panic!("noheader{level}: import: {e}"))
            .module;
        verify::module(&plain).unwrap();
        let mut opt = plain.clone();
        ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
        verify::module(&opt).unwrap();
        let handlers = |o: &Path| -> Vec<(String, Option<String>)> {
            let mut all: Vec<_> = coff_unwinding(o).unwrap().into_iter().filter(|f| f.1.is_some()).collect();
            all.sort();
            all
        };
        let want = handlers(&theirs);
        assert!(!want.is_empty(), "noheader{level}: clang++ wrote no handler");
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let o = dir.path(&format!("noheader{level}{what}.o"));
            let obj = MINGW.object(m, &o).unwrap();
            check_coff_tables(&o, &obj, m).unwrap();
            // The functions of clang++ are those of the module as imported.
            if what.is_empty() {
                assert_eq!(handlers(&o), want, "noheader{level}: the functions with a handler");
                assert_eq!(coff_types(&o), coff_types(&theirs), "noheader{level}: the types caught");
            }
        }
    }
}

/// A Linux target other than the host whose C++ programs run here: clang++
/// compiles for it and links statically (with ld.lld, or the `ld` of
/// Debian's `binutils-TRIPLE`) against the C and C++ libraries of a cross
/// toolchain, those of Debian's packages
/// `libstdc++-13-dev-ARCH-cross`, `libgcc-13-dev-ARCH-cross` and
/// `libc6-dev-ARCH-cross`, found under `/usr` (`usr/lib/gcc-cross/TRIPLE`
/// and `usr/TRIPLE`), or under `$RYVEX_CROSS_ROOT/usr` where they were
/// unpacked elsewhere. The unwinder is that of libgcc (`libgcc_eh.a`), the
/// personality that of libstdc++.
struct Cross {
    arch: Arch,
    /// Linux, or Windows with the conventions of MinGW-w64 (see [`MINGW`]).
    os: Os,
    triple: &'static str,
    /// What clang++ needs besides the triple and the libraries.
    flags: &'static [&'static str],
    /// What the static link needs: the C library of MIPS asks for an
    /// executable stack, PowerPC64 for the stubs of POWER9.
    link: &'static [&'static str],
    /// Whether the link is by the `ld` of the cross binutils
    /// (`usr/bin/TRIPLE-ld`) rather than by ld.lld, which does not know the
    /// relocations of the thread-local variables of the C library of
    /// SPARC64, nor the ELFv1 of big-endian PowerPC64, and drops the
    /// `.pdata` of the template instantiations of MinGW's libstdc++.a.
    gnu_ld: bool,
    backend: &'static dyn Backend,
}

/// How the programs of a cross target are built here.
struct Toolchain {
    /// The clang++ that generates code for the target ([`clang_for`]).
    clang: &'static str,
    /// Its flags for the target and its libraries.
    flags: Vec<String>,
    /// The flags of a static link, after the objects.
    link: Vec<String>,
    /// The environment of clang++: where a cross `ld` unpacked under
    /// `RYVEX_CROSS_ROOT` finds its own libraries.
    env: Vec<(String, String)>,
}

const S390X: Cross = Cross {
    arch: Arch::S390x,
    os: Os::Linux,
    triple: "s390x-linux-gnu",
    flags: &["-march=z196"],
    link: &[],
    gnu_ld: false,
    backend: &ryvex_s390x::S390x,
};
const MIPS64: Cross = Cross {
    arch: Arch::Mips64,
    os: Os::Linux,
    triple: "mips64-linux-gnuabi64",
    flags: &[],
    link: &["-Wl,-z,execstack"],
    gnu_ld: false,
    backend: &ryvex_mips64::Mips64,
};
const MIPS64EL: Cross = Cross {
    arch: Arch::Mips64el,
    os: Os::Linux,
    triple: "mips64el-linux-gnuabi64",
    flags: &[],
    link: &["-Wl,-z,execstack"],
    gnu_ld: false,
    backend: &ryvex_mips64::Mips64el,
};
const SPARC64: Cross = Cross {
    arch: Arch::Sparc64,
    os: Os::Linux,
    triple: "sparc64-linux-gnu",
    flags: &[],
    link: &[],
    gnu_ld: true,
    backend: &ryvex_sparc64::Sparc64,
};
const I686: Cross = Cross {
    arch: Arch::I686,
    os: Os::Linux,
    triple: "i686-linux-gnu",
    flags: &["-fno-pic"],
    link: &[],
    gnu_ld: false,
    backend: &ryvex_x86::I686,
};
/// ARMv7-A with VFPv3-D16 in the A32 instructions, as the backend compiles
/// it, for the libraries of Debian's armhf.
const ARMV7: Cross = Cross {
    arch: Arch::Armv7,
    os: Os::Linux,
    triple: "arm-linux-gnueabihf",
    flags: &["-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard", "-marm", "-fno-pic"],
    link: &[],
    gnu_ld: false,
    backend: &ryvex_armv7::Armv7,
};
/// [`ARMV7`] with the code of clang++ in Thumb-2 (`-mthumb`), as the
/// libraries of Debian's armhf are.
const ARMV7_THUMB: Cross = Cross {
    arch: Arch::Armv7,
    os: Os::Linux,
    triple: "arm-linux-gnueabihf",
    flags: &["-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard", "-mthumb", "-fno-pic"],
    link: &[],
    gnu_ld: false,
    backend: &ryvex_armv7::Armv7,
};
/// Little-endian PowerPC64, ELFv2 as its C library. A call of RYVEX,
/// which keeps no TOC, goes to a function that wants one through a stub of
/// the linker: one without the instructions of POWER10, which qemu-ppc64le
/// does not emulate by default.
const PPC64LE: Cross = Cross {
    arch: Arch::Ppc64le,
    os: Os::Linux,
    triple: "powerpc64le-linux-gnu",
    flags: &[],
    link: &["-Wl,--no-power10-stubs"],
    gnu_ld: false,
    backend: &ryvex_ppc64::Ppc64,
};
/// Big-endian PowerPC64 with glibc: the ELFv1 conventions, with function
/// descriptors, which ld.lld does not link.
const PPC64: Cross = Cross {
    arch: Arch::Ppc64,
    os: Os::Linux,
    triple: "powerpc64-linux-gnu",
    flags: &[],
    link: &[],
    gnu_ld: true,
    backend: &ryvex_ppc64::Ppc64Elfv1,
};
/// x86-64 Windows, the conventions of MinGW-w64, run under wine: the
/// libstdc++ and libgcc (`libgcc_eh.a`, whose unwinder raises the exceptions
/// of Windows) of Ubuntu's packages `g++-mingw-w64-x86-64-win32`,
/// `gcc-mingw-w64-x86-64-win32` and `mingw-w64-x86-64-dev`, found under
/// `usr/lib/gcc/x86_64-w64-mingw32` and `usr/x86_64-w64-mingw32`. The
/// static link is by the `ld` of `binutils-mingw-w64-x86-64`: ld.lld drops
/// the `.pdata$` sections of the functions libstdc++.a instantiates (COMDAT
/// sections without a symbol, as these objects have them), and an exception
/// thrown in one (`std::string::replace` in stdlib.cpp) then crashes the
/// program, built by clang++ as by RYVEX. The stack is of 8 MiB, as on
/// Linux: frames.cpp needs more than the 2 MiB of Windows programs.
const MINGW: Cross = Cross {
    arch: Arch::X86_64,
    os: Os::Windows,
    triple: "x86_64-w64-mingw32",
    flags: &[],
    link: &["-Wl,--stack,8388608"],
    gnu_ld: true,
    backend: &ryvex_x64::X64,
};
const LOONGARCH64: Cross = Cross {
    arch: Arch::Loongarch64,
    os: Os::Linux,
    triple: "loongarch64-linux-gnu",
    flags: &[],
    link: &[],
    gnu_ld: false,
    backend: &ryvex_la64::La64,
};

impl Cross {
    /// The name of the target in what the tests print.
    fn name(&self) -> String {
        match self.os {
            Os::Windows => format!("{}-windows", self.arch.name()),
            _ => self.arch.name().to_string(),
        }
    }

    /// The file name of an executable.
    fn exe(&self, name: &str) -> String {
        if self.os == Os::Windows { format!("{name}.exe") } else { name.to_string() }
    }

    /// Compiles a module for the target to an object file at `path`.
    fn object(&self, m: &Module, path: &Path) -> Result<ryvex_codegen::Object, String> {
        let obj = self.backend.compile_for(m, self.os).map_err(|e| format!("{}: {e}", self.name()))?;
        std::fs::write(path, ryvex_codegen::write_object(&obj).map_err(|e| e.0)?).unwrap();
        Ok(obj)
    }

    /// The clang++, the flags and the linker for the target and its
    /// libraries, if they are installed; says what is missing.
    fn toolchain(&self, dir: &TempDir) -> Option<Toolchain> {
        let target = format!("--target={}", self.triple);
        let Some(clang) = clang_for(&[&target], dir) else {
            eprintln!("no clang++ generates code for {}: skipped", self.triple);
            return None;
        };
        let root = std::env::var("RYVEX_CROSS_ROOT").ok();
        let usr = Path::new(root.as_deref().unwrap_or("/")).join("usr");
        let windows = self.os == Os::Windows;
        let gcc = usr.join(if windows { "lib/gcc" } else { "lib/gcc-cross" }).join(self.triple);
        if !gcc.is_dir() || !usr.join(self.triple).join("lib").is_dir() {
            let packages = if windows {
                "g++-mingw-w64-x86-64-win32 and mingw-w64-x86-64-dev"
            } else {
                "libstdc++-13-dev-ARCH-cross and libc6-dev-ARCH-cross"
            };
            eprintln!(
                "no C++ library for {} under {}: skipped ({packages}, or RYVEX_CROSS_ROOT)",
                self.triple,
                usr.display()
            );
            return None;
        }
        let mut flags = vec![target];
        if windows {
            // The driver of MinGW finds the libraries and the headers from
            // the root itself. frames.cpp includes <alloca.h>, which MinGW
            // does not have: its `alloca` is in <malloc.h>.
            flags.push(format!("--sysroot={}", usr.display()));
            let include = dir.path("include");
            std::fs::create_dir_all(&include).unwrap();
            std::fs::write(include.join("alloca.h"), "#include <malloc.h>\n").unwrap();
            flags.push(format!("-I{}", include.display()));
        } else {
            flags.push(format!("--gcc-toolchain={}", usr.display()));
            flags.push(format!("--sysroot={}", usr.join(self.triple).display()));
        }
        flags.extend(self.flags.iter().map(|f| f.to_string()));
        let mut link = vec!["-static".to_string()];
        let mut env = vec![];
        if self.gnu_ld {
            let ld = usr.join("bin").join(format!("{}-ld", self.triple));
            if !ld.exists() {
                eprintln!("no {} (binutils-{}): skipped", ld.display(), self.triple);
                return None;
            }
            link.push(format!("--ld-path={}", ld.display()));
            // Unpacked rather than installed, it finds its libraries
            // (libbfd) beside those of the C++ library.
            let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
            if root.is_some() && libs.is_dir() {
                let mut path = libs.into_os_string().into_string().unwrap();
                if let Ok(old) = std::env::var("LD_LIBRARY_PATH") {
                    path = format!("{path}:{old}");
                }
                env.push(("LD_LIBRARY_PATH".to_string(), path));
            }
        } else {
            if !works("ld.lld", &["--version"]) {
                eprintln!("ld.lld is missing: skipped");
                return None;
            }
            link.push("-fuse-ld=lld".into());
        }
        link.extend(self.link.iter().map(|f| f.to_string()));
        Some(Toolchain { clang, flags, link, env })
    }

    /// The emulator: none for i686 on an x86-64 host, which runs it itself;
    /// wine for Windows.
    fn emulator(&self) -> Option<&'static str> {
        if self.os == Os::Windows {
            return ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]));
        }
        match self.arch {
            Arch::I686 if cfg!(all(target_arch = "x86_64", target_os = "linux")) => None,
            Arch::I686 => Some("qemu-i386"),
            Arch::S390x => Some("qemu-s390x"),
            Arch::Sparc64 => Some("qemu-sparc64"),
            Arch::Mips64 => Some("qemu-mips64"),
            Arch::Armv7 => Some("qemu-arm"),
            Arch::Ppc64le => Some("qemu-ppc64le"),
            Arch::Ppc64 => Some("qemu-ppc64"),
            Arch::Loongarch64 => Some("qemu-loongarch64"),
            _ => Some("qemu-mips64el"),
        }
    }

    fn run(&self, exe: &Path) -> Result<Outcome, String> {
        let Some(e) = self.emulator() else { return run_exe(exe) };
        if self.os == Os::Windows {
            return run_wine(e, exe);
        }
        let o = output_within(Command::new(e).arg(exe)).map_err(|err| format!("{e}: {err}"))?;
        Ok(Outcome {
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            code: o.status.code(),
            signal: o.status.signal(),
        })
    }
}

/// Runs clang++ for a cross target: its flags, then the program's own
/// flags and `args`.
fn cross_clang(tc: &Toolchain, src: &Path, args: &[&str]) -> Result<(), String> {
    let mut all: Vec<&str> = tc.flags.iter().map(String::as_str).collect();
    all.extend(FLAGS);
    let own = flags_of(src);
    all.extend(own.iter().map(String::as_str));
    all.extend(args);
    run_tool_in(tc.clang, &all, &tc.env).map(|_| ())
}

/// The IR of a program for a cross target, imported, as it is and
/// optimized for the target.
fn cross_import(
    target: &Cross,
    tc: &Toolchain,
    src: &Path,
    level: &str,
    dir: &TempDir,
) -> Result<(Module, Module), String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    let ll = dir.path(&format!("{name}{level}.ll"));
    cross_clang(tc, src, &[level, "-S", "-emit-llvm", src.to_str().unwrap(), "-o", ll.to_str().unwrap()])?;
    let text = std::fs::read_to_string(&ll).unwrap();
    let m = ryvex_llvm::import_for(&text, ryvex_codegen::Target::new(target.arch, target.os))
        .map_err(|e| format!("import: {e}"))?
        .module;
    verify::module(&m).map_err(|e| format!("verify: {e}"))?;
    let mut opt = m.clone();
    ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, target.arch.data_layout());
    verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
    Ok((m, opt))
}

/// Links objects for a cross target, statically, with the C++ runtime.
fn cross_link(tc: &Toolchain, objects: &[&Path], exe: &Path) -> Result<(), String> {
    let mut args: Vec<&str> = tc.flags.iter().map(String::as_str).collect();
    args.extend(objects.iter().map(|o| o.to_str().unwrap()));
    args.extend(["-lm", "-o", exe.to_str().unwrap()]);
    args.extend(tc.link.iter().map(String::as_str));
    let stderr = run_tool_in(tc.clang, &args, &tc.env)?;
    if stderr.contains("eh_frame") || stderr.contains("gcc_except_table") {
        return Err(format!("the linker on the unwinding tables:\n{stderr}"));
    }
    Ok(())
}

/// The programs of `tests/cpp/exceptions` and of its `cross` directory on a
/// cross target, the IR of clang++ at `-O0` and `-O2`, RYVEX without and
/// with its optimizer: what each prints and how it ends is what the build
/// of clang++ alone at `-O0` gives. Not at `-O2`: there clang++ describes
/// each float register a MIPS64 function saves as two (`$f24` saved, and
/// `$f25` 8 bytes above), and a `$f25` the caller keeps a value in comes
/// back wrong after an exception (`parser.cpp` prints another total). The
/// objects of RYVEX are also read by `llvm-dwarfdump`.
fn cpp_programs_on(target: &Cross) {
    match target.emulator() {
        Some(e) if !works(e, &["--version"]) => {
            eprintln!("{e} is missing: skipped");
            return;
        }
        None if target.os == Os::Windows => {
            eprintln!("wine is missing: skipped");
            return;
        }
        _ => {}
    }
    // Each set of ARMv7 in a directory of its own: those of clang++ and of
    // RYVEX ([`ryvex_codegen::thumb`]).
    let sets = match (target.flags.contains(&"-mthumb"), ryvex_codegen::thumb::current()) {
        (false, false) => "",
        (true, true) => "-thumb",
        (false, true) => "-arm-thumb",
        (true, false) => "-thumb-arm",
    };
    let dir = TempDir::new(&format!("cross-{}{sets}", target.triple));
    let Some(tc) = target.toolchain(&dir) else { return };
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(root())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "cpp"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    sources.sort();
    let mut failures = vec![];
    let mut runs = 0;
    for src in &sources {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut check = || -> Result<(), String> {
                let (plain, opt) = cross_import(target, &tc, src, level, &dir)?;
                // The reference: compiled and linked by clang++ alone.
                let reference = dir.path(&target.exe(&format!("{name}-ref")));
                let mut args: Vec<&str> = vec!["-O0", src.to_str().unwrap(), "-lm", "-o"];
                args.push(reference.to_str().unwrap());
                args.extend(tc.link.iter().map(String::as_str));
                if !reference.exists() {
                    cross_clang(&tc, src, &args)?;
                }
                let want = target.run(&reference)?;
                for (what, m) in [("", &plain), ("-opt", &opt)] {
                    let o = dir.path(&format!("{name}{level}{what}.o"));
                    let obj = target.object(m, &o)?;
                    if target.os == Os::Windows {
                        check_coff_tables(&o, &obj, m)?;
                    } else {
                        check_tables(&o, described(&obj))?;
                    }
                    let exe = dir.path(&target.exe(&format!("{name}{level}{what}")));
                    cross_link(&tc, &[&o], &exe)?;
                    let got = target.run(&exe)?;
                    runs += 1;
                    if got != want {
                        return Err(format!("RYVEX{what}: got {got:?}, want {want:?}"));
                    }
                }
                Ok(())
            };
            match check() {
                Ok(()) => eprintln!("ok   {} {name}.cpp {level}", target.name()),
                Err(e) => {
                    eprintln!("FAIL {} {name}.cpp {level}: {e}", target.name());
                    failures.push(format!("{name}.cpp {level}: {e}"));
                }
            }
        }
    }
    // A program in two objects, one of RYVEX and one of clang++, each way.
    let (outer, inner) = (root().join("cross/outer.cpp"), root().join("cross/inner.cpp"));
    for level in ["-O0", "-O2"] {
        if !"cross".contains(&only) {
            break;
        }
        let mut check = || -> Result<(), String> {
            let reference = dir.path(&target.exe("cross-ref"));
            let mut args = vec!["-O0", outer.to_str().unwrap(), inner.to_str().unwrap()];
            args.extend(["-o", reference.to_str().unwrap()]);
            args.extend(tc.link.iter().map(String::as_str));
            if !reference.exists() {
                cross_clang(&tc, &outer, &args)?;
            }
            let want = target.run(&reference)?;
            if want.code != Some(0) {
                return Err(format!("the reference: {want:?}"));
            }
            for (ours, theirs) in [(&outer, &inner), (&inner, &outer)] {
                let name = ours.file_stem().unwrap().to_string_lossy().into_owned();
                let other = dir.path(&format!("{name}{level}-other.o"));
                cross_clang(&tc, theirs, &[level, "-c", theirs.to_str().unwrap(), "-o", other.to_str().unwrap()])?;
                let (plain, opt) = cross_import(target, &tc, ours, level, &dir)?;
                for (what, m) in [("", &plain), ("-opt", &opt)] {
                    let o = dir.path(&format!("{name}{level}{what}.o"));
                    target.object(m, &o)?;
                    let exe = dir.path(&target.exe(&format!("{name}{level}{what}")));
                    cross_link(&tc, &[&o, &other], &exe)?;
                    let got = target.run(&exe)?;
                    runs += 1;
                    if got != want {
                        return Err(format!("{name}.cpp by RYVEX{what}: got {got:?}, want {want:?}"));
                    }
                }
            }
            Ok(())
        };
        match check() {
            Ok(()) => eprintln!("ok   {} cross {level}", target.name()),
            Err(e) => {
                eprintln!("FAIL {} cross {level}: {e}", target.name());
                failures.push(format!("cross {level}: {e}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}: {} failures:\n{}", target.name(), failures.len(), failures.join("\n"));
    eprintln!("{}: {runs} executables of RYVEX ran", target.name());
}

/// The programs on s390x, under qemu-s390x.
#[test]
fn cpp_programs_with_exceptions_on_s390x() {
    cpp_programs_on(&S390X);
}

/// The programs on big-endian MIPS64, under qemu-mips64.
#[test]
fn cpp_programs_with_exceptions_on_mips64() {
    cpp_programs_on(&MIPS64);
}

/// The programs on little-endian MIPS64, under qemu-mips64el.
#[test]
fn cpp_programs_with_exceptions_on_mips64el() {
    cpp_programs_on(&MIPS64EL);
}

/// The programs on SPARC64, under qemu-sparc64.
#[test]
fn cpp_programs_with_exceptions_on_sparc64() {
    cpp_programs_on(&SPARC64);
}

/// The programs on i686, run by the host when it is x86-64.
#[test]
fn cpp_programs_with_exceptions_on_i686() {
    cpp_programs_on(&I686);
}

/// The programs on ARMv7, under qemu-arm: the unwinding tables of ARM.
#[test]
fn cpp_programs_with_exceptions_on_armv7() {
    cpp_programs_on(&ARMV7);
}

/// The same with the code of RYVEX in Thumb-2 (the IR of clang++
/// `-mthumb`), then in Thumb-2 with clang++'s in A32: the unwinder of
/// libgcc walks the frames of Thumb functions from the same tables, an
/// exception crossing from one set to the other.
#[test]
fn cpp_programs_with_exceptions_on_armv7_in_thumb() {
    ryvex_codegen::thumb::with(true, || cpp_programs_on(&ARMV7_THUMB));
    ryvex_codegen::thumb::with(true, || cpp_programs_on(&ARMV7));
}

/// The programs on little-endian PowerPC64, under qemu-ppc64le.
#[test]
fn cpp_programs_with_exceptions_on_ppc64le() {
    cpp_programs_on(&PPC64LE);
}

/// The programs on big-endian PowerPC64, ELFv1, under qemu-ppc64.
#[test]
fn cpp_programs_with_exceptions_on_ppc64() {
    cpp_programs_on(&PPC64);
}

/// The programs on LoongArch64, under qemu-loongarch64.
#[test]
fn cpp_programs_with_exceptions_on_loongarch64() {
    cpp_programs_on(&LOONGARCH64);
}

/// The programs on x86-64 Windows, MinGW-w64, under wine.
#[test]
fn cpp_programs_with_exceptions_on_mingw() {
    cpp_programs_on(&MINGW);
}
