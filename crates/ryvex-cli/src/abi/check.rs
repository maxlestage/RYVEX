//! `ryvex abi --check`: a signature between ryvex-c and clang.
//!
//! The two files of [`csrc::program`], a caller and a callee, are compiled
//! by clang and by ryvex-c (at -O0 and -O2) and linked in every combination:
//! each compiler calls the other's function and is called by it. Where the
//! program can run here, it runs and says which argument arrived wrong:
//! natively on the target of this machine, under qemu for the other Linux
//! targets, under wine for Windows on x86-64 when it is installed. Where it
//! cannot (macOS, Windows on ARM64), the objects are only linked, and the
//! output says so. On every target the lowering of the callee by clang is
//! also read in its LLVM IR and compared with the classes of ryvex-c
//! ([`lowering`]).

use super::explain::Signature;
use super::{csrc, lowering};
use ryvex_c::abi::Conv;
use ryvex_c::types::Types;
use ryvex_codegen::{Abi, Arch, Backend, Os, Target, elf};
use ryvex_ir::Linkage;
use ryvex_opt::Level;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What a check found.
pub struct Report {
    pub text: String,
    /// A combination ran and an argument or the result arrived wrong, or
    /// the lowerings differ.
    pub disagree: bool,
    /// A line for the table of every target.
    pub summary: String,
}

/// A directory of the check, removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new(target: Target) -> Result<TempDir, String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ryvex-abi-{}-{}-{n}", std::process::id(), target.name()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        Ok(TempDir(dir))
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> Result<PathBuf, String> {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How clang names a target, and what it needs besides.
fn triple(target: Target) -> (&'static str, &'static [&'static str]) {
    match (target.os, target.arch) {
        (Os::Windows, Arch::Aarch64) => ("aarch64-pc-windows-msvc", &["-fno-builtin", "-mno-stack-arg-probe"]),
        (Os::Windows, _) => ("x86_64-pc-windows-msvc", &["-fno-builtin", "-mno-stack-arg-probe"]),
        (Os::Macos, Arch::Aarch64) => ("arm64-apple-macos11", &[]),
        (Os::Macos, _) => ("x86_64-apple-macos11", &[]),
        // FreeBSD: its triple, the code of Linux there.
        (Os::Freebsd(_), Arch::Aarch64) => ("aarch64-unknown-freebsd15", &["-fno-pic"]),
        (Os::Freebsd(_), Arch::Riscv64) => ("riscv64-unknown-freebsd15", &["-fno-pic", "-mno-relax"]),
        (Os::Freebsd(_), _) => ("x86_64-unknown-freebsd15", &["-fno-pic"]),
        (_, Arch::Aarch64) => ("aarch64-linux-gnu", &["-fno-pic"]),
        (_, Arch::Riscv64) => ("riscv64-linux-gnu", &["-fno-pic", "-mno-relax"]),
        (_, Arch::Loongarch64) => ("loongarch64-linux-gnu", &["-fno-pic"]),
        (_, Arch::Ppc64le) => ("powerpc64le-linux-gnu", &["-fno-pic"]),
        // ELFv1, that of glibc, and a 64-bit `long double`.
        (_, Arch::Ppc64) if target.abi == Abi::Elfv1 => ("powerpc64-linux-gnu", &["-fno-pic", "-mlong-double-64"]),
        // ELFv2 and a 64-bit `long double`, as on musl.
        (_, Arch::Ppc64) => ("powerpc64-linux-gnu", &["-fno-pic", "-mabi=elfv2", "-mlong-double-64"]),
        (_, Arch::Mips64el) => ("mips64el-linux-gnuabi64", &["-mcpu=mips64r2"]),
        (_, Arch::Mips64) => ("mips64-linux-gnuabi64", &["-mcpu=mips64r2"]),
        // The z196 of RYVEX: with the vector facility, which some builds
        // of clang assume by default, vectors go in vector registers.
        (_, Arch::S390x) => ("s390x-linux-gnu", &["-march=z196"]),
        (_, Arch::Sparc64) => ("sparc64-linux-gnu", &["-fno-pic"]),
        (_, Arch::I686) => ("i686-linux-gnu", &["-fno-pic"]),
        (_, Arch::Riscv32) => {
            ("riscv32-unknown-linux-gnu", &["-fno-pic", "-mno-relax", "-march=rv32imafd", "-mabi=ilp32d"])
        }
        (_, Arch::Armv7) => {
            ("armv7-unknown-linux-gnueabihf", &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm"])
        }
        _ => ("x86_64-linux-gnu", &["-fno-pic"]),
    }
}

/// A clang that compiles for the target, among those installed.
fn find_clang(target: Target, dir: &TempDir) -> Option<&'static str> {
    let (triple, flags) = triple(target);
    let source = dir.write("probe.c", "int f(void) { return 1; }\n").ok()?;
    ["clang", "clang-22", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"].into_iter().find(|c| {
        Command::new(c)
            .arg(format!("--target={triple}"))
            .args(flags)
            .args(["-c", "-w"])
            .arg(&source)
            .arg("-o")
            .arg(dir.0.join("probe.o"))
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdin(Stdio::null()).output().is_ok_and(|o| o.status.success())
}

/// The first line of what a failed command said.
fn first_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|l| l.contains("error")).or_else(|| text.lines().next()).unwrap_or("");
    line.trim().to_string()
}

/// Compiles a file with clang: an object, or with `ir` the LLVM IR.
fn clang(clang: &str, target: Target, dir: &TempDir, source: &str, ir: bool) -> Result<Vec<u8>, String> {
    let (triple, flags) = triple(target);
    let out = dir.0.join(format!("{source}.clang.{}", if ir { "ll" } else { "o" }));
    let mut cmd = Command::new(clang);
    cmd.arg(format!("--target={triple}")).args(flags).args(["-ffreestanding", "-fno-stack-protector", "-w"]);
    if ir {
        cmd.args(["-O0", "-S", "-emit-llvm", "-fno-discard-value-names", "-Xclang", "-disable-O0-optnone"]);
    } else {
        cmd.args(["-O1", "-c"]);
    }
    let result = cmd.arg(dir.0.join(source)).arg("-o").arg(&out).stdin(Stdio::null()).output();
    let result = result.map_err(|e| format!("{clang}: {e}"))?;
    if !result.status.success() {
        return Err(format!("{clang}: {}", first_line(&result.stderr)));
    }
    std::fs::read(&out).map_err(|e| format!("{}: {e}", out.display()))
}

/// Compiles a file with ryvex-c: an object for the target.
fn ryvex(target: Target, name: &str, source: &str, level: Level) -> Result<Vec<u8>, String> {
    let options = ryvex_c::Options::for_target(target, level);
    let compiled = ryvex_c::compile_str_unit(name, source, &options)
        .map_err(|d| d.to_string().lines().next().unwrap_or("").to_string())?;
    let object = if target.os.elf() {
        crate::targets::compile_for(&compiled.module, target, true)
    } else {
        crate::cc::compile_for(&compiled, target, true, &[])
    };
    object.map_err(|e| e.0)
}

/// The backend of a Linux architecture, for a module of the IR.
fn backend(arch: Arch, m: &ryvex_ir::Module) -> ryvex_codegen::Result<ryvex_codegen::Object> {
    match arch {
        Arch::X86_64 => ryvex_x64::X64.compile(m),
        Arch::Aarch64 => ryvex_a64::A64.compile(m),
        Arch::Riscv64 => ryvex_rv64::Rv64.compile(m),
        Arch::Loongarch64 => ryvex_la64::La64.compile(m),
        Arch::Ppc64le => ryvex_ppc64::Ppc64.compile(m),
        Arch::Ppc64 => ryvex_ppc64::Ppc64be.compile(m),
        Arch::Mips64el => ryvex_mips64::Mips64el.compile(m),
        Arch::Mips64 => ryvex_mips64::Mips64.compile(m),
        Arch::S390x => ryvex_s390x::S390x.compile(m),
        Arch::Sparc64 => ryvex_sparc64::Sparc64.compile(m),
        Arch::I686 => ryvex_x86::I686.compile(m),
        Arch::Riscv32 => ryvex_rv32::Rv32.compile(m),
        Arch::Armv7 => ryvex_armv7::Armv7.compile(m),
        Arch::Wasm32 => Err(ryvex_codegen::Error(format!("no C for {}", arch.name()))),
    }
}

/// The entry of a Linux program: calls `main`, exits with what it returned.
fn start(arch: Arch) -> ryvex_codegen::CompiledFunction {
    match arch {
        Arch::Aarch64 => ryvex_a64::start(true),
        Arch::Riscv64 => ryvex_rv64::start(true),
        Arch::Loongarch64 => ryvex_la64::start(true),
        Arch::Ppc64le => ryvex_ppc64::start(true),
        Arch::Ppc64 => ryvex_ppc64::start_in(ryvex_ir::ByteOrder::Big, true),
        Arch::Mips64el => ryvex_mips64::start_in(ryvex_ir::ByteOrder::Little, true),
        Arch::Mips64 => ryvex_mips64::start_in(ryvex_ir::ByteOrder::Big, true),
        Arch::S390x => ryvex_s390x::start(true),
        Arch::Sparc64 => ryvex_sparc64::start(true),
        Arch::I686 => ryvex_x86::start(true),
        Arch::Riscv32 => ryvex_rv32::start(true),
        Arch::Armv7 => ryvex_armv7::start(true),
        _ => ryvex_x64::start(true),
    }
}

/// What the programs need besides the two sides, which no C library gives
/// them: the copies of memory a compiler may call (the runtime of RYVEX,
/// with the `size_t` of 32 bits of the C library on i686, RISC-V 32 and
/// ARMv7), the run-time ABI of ARM on ARMv7, and on Linux the entry.
fn support(target: Target) -> Result<Option<Vec<u8>>, String> {
    let mut rt = if target.arch.data_layout().pointer_bytes == 4 {
        ryvex_codegen::runtime::module_32()
    } else {
        ryvex_codegen::runtime::module()
    };
    if target.arch == Arch::Armv7 {
        rt.functions.extend(ryvex_armv7::aeabi().functions);
    }
    for f in &mut rt.functions {
        f.linkage = Linkage::Export;
    }
    let e = |e: ryvex_codegen::Error| e.0;
    match target.os {
        Os::Macos => Ok(None),
        Os::Windows => {
            let obj = if target.arch == Arch::Aarch64 {
                ryvex_a64::A64.compile_for(&rt, Os::Windows)
            } else {
                ryvex_x64::X64.compile_for(&rt, Os::Windows)
            };
            Ok(Some(ryvex_codegen::write_object(&obj.map_err(e)?).map_err(e)?))
        }
        // The programs of FreeBSD call nothing of its system: they run
        // on Linux, whose convention is the same.
        Os::Linux | Os::Freebsd(_) => {
            let mut obj = backend(target.arch, &rt).map_err(e)?;
            obj.functions.insert(0, start(target.arch));
            Ok(Some(elf::write_object(&obj).map_err(e)?))
        }
    }
}

/// How the programs of a target are linked and run.
enum Runner {
    /// Linked by `ld.lld`, run natively (`None`) or under an emulator.
    Linux(Option<String>),
    /// Linked by `ld.lld`, not run: what is missing.
    LinuxLinkOnly(String),
    /// Linked by `lld-link`, run under wine when it is there.
    Windows(Option<String>),
    /// Linked by `ld64.lld` (through RYVEX's driver), never run here.
    Macos,
}

/// Wine, where it is installed: in the path, or where Debian puts it.
fn wine() -> Option<String> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| have(w)).map(str::to_string)
}

fn runner(target: Target) -> Result<Runner, String> {
    if target.abi == Abi::Elfv1 {
        return Err("the objects of ELFv1 are linked by GNU ld with the C library of the target, not here".into());
    }
    match target.os {
        Os::Linux | Os::Freebsd(_) => {
            if !have("ld.lld") {
                return Err("no ld.lld to link the programs".into());
            }
            // x86-64 Linux runs the programs of i386 itself.
            let host = Target::host();
            let linux = Target::new(target.arch, Os::Linux);
            if host == Some(linux) || (target.arch == Arch::I686 && host == Some(Target::new(Arch::X86_64, Os::Linux)))
            {
                return Ok(Runner::Linux(None));
            }
            let qemu = match target.arch {
                Arch::I686 => "qemu-i386".to_string(),
                Arch::Armv7 => "qemu-arm".to_string(),
                arch => format!("qemu-{}", arch.name()),
            };
            Ok(if have(&qemu) { Runner::Linux(Some(qemu)) } else { Runner::LinuxLinkOnly(format!("no {qemu}")) })
        }
        Os::Windows => {
            if !have("lld-link") {
                return Err("no lld-link to link the programs".into());
            }
            Ok(Runner::Windows(if target.arch == Arch::X86_64 { wine() } else { None }))
        }
        Os::Macos => {
            if ryvex_codegen::ld64::linker().is_none() {
                return Err("no ld64.lld that links for macOS".into());
            }
            Ok(Runner::Macos)
        }
    }
}

/// Runs a program, at most `seconds`: its status, `None` when a signal
/// ended it.
fn run(cmd: &mut Command, seconds: u64) -> Result<Option<i32>, String> {
    run_with(cmd, seconds, Stdio::null())
}

/// As [`run`], with its output for errors.
fn run_with(cmd: &mut Command, seconds: u64, errors: Stdio) -> Result<Option<i32>, String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors)
        .spawn()
        .map_err(|e| format!("cannot run {cmd:?}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status.code());
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("did not end within {seconds} seconds"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What wine says when it loses its server, which happens on a loaded
/// machine: the program did not run, or not to its end.
const WINE_LOST: &str = "wine client error";

/// Runs a Windows program under wine, in its directory, at most `seconds`.
/// A run that wine itself fails ([`WINE_LOST`]) is run again, up to two
/// times, and is an error after that: its status is not one the program
/// gave. Any other failure is told as it is, the first time.
fn run_wine(wine: &str, exe: &Path, seconds: u64) -> Result<Option<i32>, String> {
    let dir = exe.parent().ok_or("a program without a directory")?;
    // To a file: the server wine starts on its first run holds a pipe open.
    let errors = exe.with_extension("stderr");
    for _ in 0..3 {
        let file = std::fs::File::create(&errors).map_err(|e| format!("{}: {e}", errors.display()))?;
        // Wine 9 stops at once when TMPDIR is set; its first run sets up its
        // prefix, which takes a while.
        let mut cmd = Command::new(wine);
        cmd.arg(exe).current_dir(dir).env("WINEDEBUG", "-all").env_remove("TMPDIR");
        let status = run_with(&mut cmd, seconds, file.into())?;
        let said = std::fs::read(&errors).map_err(|e| format!("{}: {e}", errors.display()))?;
        if status == Some(0) || !String::from_utf8_lossy(&said).contains(WINE_LOST) {
            return Ok(status);
        }
    }
    Err(format!("wine lost its server three times ({WINE_LOST})"))
}

/// Who compiles a side.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Clang,
    Ryvex(Level),
}

impl By {
    fn name(self) -> String {
        match self {
            By::Clang => "clang".into(),
            By::Ryvex(level) => format!("ryvex {}", level_flag(level)),
        }
    }
}

fn level_flag(level: Level) -> &'static str {
    match level {
        Level::O0 => "-O0",
        Level::O1 => "-O1",
        _ => "-O2",
    }
}

/// What linking and running one combination gave.
enum Outcome {
    Agree,
    Linked,
    Differ(String),
    Failed(String),
}

/// Checks a signature on a target against clang.
/// `notes` are those of the explanation: a disagreement they announce is
/// said to be.
pub fn check(target: Target, types: &Types, sig: &Signature, notes: &[String]) -> Result<Report, String> {
    let not_checked = |why: String| Report {
        text: format!("check: not done on {}: {why}\n", target.name()),
        disagree: false,
        summary: format!("not checked: {why}"),
    };
    let Some(conv) = Conv::of(target) else { return Ok(not_checked("no C convention".into())) };
    let dir = TempDir::new(target)?;
    let program = csrc::program(sig, types, target.os == Os::Windows);
    dir.write("caller.c", &program.caller)?;
    dir.write("callee.c", &program.callee)?;
    let Some(cc) = find_clang(target, &dir) else {
        return Ok(not_checked(format!("no clang that compiles for {}", triple(target).0)));
    };
    let mut text = format!("check on {} against {cc} --target={}:\n", target.name(), triple(target).0);
    let mut disagree = false;

    // The lowering of the callee by clang, read in its IR.
    let ir = clang(cc, target, &dir, "callee.c", true)
        .map_err(|e| format!("clang does not compile the callee written for the check: {e}"))?;
    let ir = String::from_utf8_lossy(&ir);
    let theirs = lowering::clang_shapes(&ir, sig, types, conv);
    let ours = lowering::ryvex_shapes(sig, conv, types);
    let lowering_line: String;
    match (theirs, ours) {
        (Some((their_params, their_result)), Some((our_params, our_result))) => {
            let mut differences = vec![];
            let labels = (1..=sig.params.len()).map(|i| format!("p{i}")).chain(["result".to_string()]);
            let pairs = their_params.iter().chain([&their_result]).zip(our_params.iter().chain([&our_result]));
            for (label, (theirs, ours)) in labels.zip(pairs) {
                if theirs != ours {
                    differences.push(format!("{label}: clang {theirs}, ryvex-c {ours}"));
                }
            }
            if differences.is_empty() {
                lowering_line = "same".into();
                text += "  lowering: clang's IR passes every parameter and the result as ryvex-c's classes do\n";
            } else {
                disagree = true;
                lowering_line = "differs".into();
                text += "  lowering: clang's IR and ryvex-c's classes differ:\n";
                for d in differences {
                    text += &format!("    {d}\n");
                }
            }
        }
        (None, _) => {
            lowering_line = "not compared".into();
            text += "  lowering: clang's IR of the callee could not be read: not compared\n";
        }
        (_, None) => {
            lowering_line = "not compared".into();
            text += "  lowering: not compared (the named parameters of a function with variable arguments are \
                     integers in ryvex-c's mapping on Windows on ARM64, where clang leaves them to its backend)\n"
        }
    }

    let runner = match runner(target) {
        Ok(r) => r,
        Err(why) => {
            text += &format!("  programs: not built: {why}\n");
            let summary = format!("lowering {lowering_line}; programs not built: {why}");
            return Ok(Report { text, disagree, summary });
        }
    };
    let support = support(target)?;
    let sides = [By::Clang, By::Ryvex(Level::O0), By::Ryvex(Level::O2)];
    // The object of each side by each compiler.
    let object = |by: By, file: &str, source: &str| match by {
        By::Clang => clang(cc, target, &dir, file, false),
        By::Ryvex(level) => ryvex(target, file, source, level),
    };
    let callers: Vec<Result<Vec<u8>, String>> =
        sides.iter().map(|by| object(*by, "caller.c", &program.caller)).collect();
    let callees: Vec<Result<Vec<u8>, String>> =
        sides.iter().map(|by| object(*by, "callee.c", &program.callee)).collect();
    if let (Err(e), _) | (_, Err(e)) = (&callers[0], &callees[0]) {
        return Err(format!("clang does not compile the program written for the check: {e}"));
    }
    let combinations = [(0, 0), (1, 0), (0, 1), (1, 1), (2, 0), (0, 2), (2, 2)];
    let mut rows = vec![];
    let mut executed = 0;
    let mut reference_failed = false;
    for (n, (a, b)) in combinations.into_iter().enumerate() {
        let name = format!("{n}.{}", if target.os == Os::Windows { "exe" } else { "out" });
        let outcome = match (&callers[a], &callees[b]) {
            (Err(e), _) => Outcome::Failed(format!("ryvex-c does not compile the caller: {e}")),
            (_, Err(e)) => Outcome::Failed(format!("ryvex-c does not compile the callee: {e}")),
            (Ok(caller), Ok(callee)) => {
                let objects: Vec<&[u8]> =
                    [caller.as_slice(), callee.as_slice()].into_iter().chain(support.as_deref()).collect();
                match link_and_run(target, &runner, &dir, &name, &objects) {
                    Ok(None) => Outcome::Linked,
                    Ok(Some(Ok(Some(0)))) => {
                        executed += 1;
                        Outcome::Agree
                    }
                    Ok(Some(Ok(Some(status)))) => {
                        executed += 1;
                        Outcome::Differ(csrc::failure(status, sig))
                    }
                    Ok(Some(Ok(None))) => Outcome::Failed("ended by a signal".into()),
                    Ok(Some(Err(e))) | Err(e) => Outcome::Failed(e),
                }
            }
        };
        let reference = (a, b) == (0, 0);
        let word = match &outcome {
            Outcome::Agree => "ok: every argument and the result arrived as sent".to_string(),
            Outcome::Linked => "linked (not run)".to_string(),
            Outcome::Differ(what) => format!("DIFFER: {what}"),
            Outcome::Failed(e) => format!("FAILED: {e}"),
        };
        if !matches!(outcome, Outcome::Agree | Outcome::Linked) {
            if reference {
                reference_failed = true;
            } else {
                disagree = true;
            }
        }
        let note = if reference { "  (the reference: both sides by clang)" } else { "" };
        rows.push((format!("caller {:<10} callee {:<10}", sides[a].name(), sides[b].name()), format!("{word}{note}")));
    }
    for (who, what) in rows {
        text += &format!("  {who} {what}\n");
    }
    let how = match &runner {
        Runner::Linux(None) => "executed natively".to_string(),
        Runner::Linux(Some(qemu)) => format!("executed under {qemu}"),
        Runner::LinuxLinkOnly(why) => format!("linked by ld.lld, not executed: {why}"),
        Runner::Windows(Some(wine)) => format!("executed under {wine}"),
        Runner::Windows(None) if target.arch == Arch::X86_64 => {
            "linked by lld-link, not executed: no wine on this machine".to_string()
        }
        Runner::Windows(None) => {
            "linked by lld-link, not executed: nothing runs Windows on ARM64 programs here".to_string()
        }
        Runner::Macos => "linked by ld64.lld, not executed: macOS programs never run here".to_string(),
    };
    // What the explanation says itself of RYVEX on this signature.
    let known = notes.iter().any(|n| n.starts_with("RYVEX"));
    let verdict = if reference_failed {
        disagree = true;
        format!("the reference program built by clang alone does not pass: the check itself is wrong ({how})")
    } else if disagree && known {
        format!("ryvex-c and clang DISAGREE, as the notes above say ({how})")
    } else if disagree {
        format!("ryvex-c and clang DISAGREE ({how})")
    } else if executed > 0 {
        format!("ryvex-c and clang agree ({how})")
    } else if lowering_line == "same" {
        format!("compared only: the lowerings agree and the programs link ({how})")
    } else {
        format!("the programs link; nothing else compared ({how})")
    };
    text += &format!("  verdict: {verdict}\n");
    let summary = format!("lowering {lowering_line}; {verdict}");
    Ok(Report { text, disagree, summary })
}

/// Links the objects of a program, and runs it where it can: `None` when
/// it is only linked, else what running it gave.
#[allow(clippy::type_complexity)]
fn link_and_run(
    target: Target,
    runner: &Runner,
    dir: &TempDir,
    name: &str,
    objects: &[&[u8]],
) -> Result<Option<Result<Option<i32>, String>>, String> {
    let ext = if target.os == Os::Windows { "obj" } else { "o" };
    let files: Vec<PathBuf> = objects
        .iter()
        .enumerate()
        .map(|(i, o)| dir.write(&format!("{name}.{i}.{ext}"), o))
        .collect::<Result<_, _>>()?;
    let exe = dir.0.join(name);
    let linked = |cmd: &mut Command| -> Result<(), String> {
        let out = cmd.stdin(Stdio::null()).output().map_err(|e| format!("{cmd:?}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("the link fails: {}", first_line(&[out.stdout, out.stderr].concat())))
        }
    };
    match runner {
        Runner::Linux(_) | Runner::LinuxLinkOnly(_) => {
            let extra: &[&str] =
                if matches!(target.arch, Arch::Ppc64 | Arch::Ppc64le) { &["--no-power10-stubs"] } else { &[] };
            linked(Command::new("ld.lld").args(&files).args(extra).arg("-o").arg(&exe))?;
            Ok(match runner {
                Runner::Linux(None) => Some(run(&mut Command::new(&exe), 30)),
                Runner::Linux(Some(qemu)) => Some(run(Command::new(qemu).arg(&exe), 30)),
                _ => None,
            })
        }
        Runner::Windows(wine) => {
            let machine = if target.arch == Arch::Aarch64 { "/machine:arm64" } else { "/machine:x64" };
            linked(
                Command::new("lld-link")
                    .args(["/nologo", "/subsystem:console", "/entry:main", "/nodefaultlib", machine])
                    .arg(format!("/out:{}", exe.display()))
                    .args(&files),
            )?;
            Ok(wine.as_ref().map(|wine| run_wine(wine, &exe, 180)))
        }
        Runner::Macos => {
            let objects: Vec<Vec<u8>> = objects.iter().map(|o| o.to_vec()).collect();
            let exe_bytes = ryvex_codegen::ld64::link_executable(target.arch, &objects)
                .map_err(|e| format!("the link fails: {}", e.0))?;
            dir.write(name, exe_bytes)?;
            Ok(None)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A program in the place of wine, which writes a line at each run: what
    /// it does is `body`, where `$n` is the number of the run. What
    /// [`run_wine`] says, and how many runs it took.
    fn with(name: &str, body: &str) -> (Result<Option<i32>, String>, usize) {
        let dir = std::env::temp_dir().join(format!("ryvex-abi-wine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wine = dir.join("wine");
        let runs = dir.join("runs");
        let text = format!("#!/bin/sh\necho >> '{0}'\nn=$(wc -l < '{0}')\n{body}\n", runs.display());
        std::fs::write(&wine, text).unwrap();
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Another test may fork while the file is still open for writing:
        // running it then fails for a moment (ETXTBSY).
        let mut got = run_wine(wine.to_str().unwrap(), &dir.join("a.exe"), 60);
        while matches!(&got, Err(e) if e.contains("Text file busy")) {
            std::thread::sleep(Duration::from_millis(5));
            got = run_wine(wine.to_str().unwrap(), &dir.join("a.exe"), 60);
        }
        let count = std::fs::read(&runs).unwrap().len();
        let _ = std::fs::remove_dir_all(&dir);
        (got, count)
    }

    /// Only a run that wine itself fails is run again.
    #[test]
    fn a_lost_server_of_wine_is_no_failure_of_the_program() {
        let lost = "echo 'wine client error:0: sendmsg: Broken pipe' >&2; exit 1";
        assert_eq!(with("first", &format!("[ $n = 1 ] && {{ {lost}; }}\nexit 0")), (Ok(Some(0)), 2));
        // The status of the program is told, after a lost server too.
        assert_eq!(with("then", &format!("[ $n = 1 ] && {{ {lost}; }}\nexit 3")), (Ok(Some(3)), 2));
        let (got, runs) = with("always", lost);
        assert!(got.unwrap_err().contains("wine lost its server"));
        assert_eq!(runs, 3);
        // Another failure is not run again, whatever is said of it.
        assert_eq!(with("fails", "echo 'wine: Unhandled page fault' >&2; exit 5"), (Ok(Some(5)), 1));
        assert_eq!(with("killed", "kill -9 $$"), (Ok(None), 1));
    }
}
