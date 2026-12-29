//! RYVEX against LLVM: the random C programs of [`crate::cprog`] built by
//! clang and by RYVEX for the same Linux target, run natively or under
//! qemu-user, must print the same.
//!
//! For each target, a batch of programs is built:
//!
//! - by clang at `-O0` and `-O2` (the references), linked by `ld.lld` with
//!   a support object of RYVEX (the entry, `write`, `memcpy` and the like:
//!   there is no C library of the other targets here);
//! - by `ryvex cc` (the front-end `ryvex-c`, then RYVEX's optimizer and
//!   backend) at each level asked;
//! - by clang to LLVM IR at each level asked (`-S -emit-llvm`), imported by
//!   `ryvex-llvm` and compiled by RYVEX at that level: LLVM's front-end and
//!   optimizer with RYVEX's import and code generation.
//!
//! A build by clang with `-fsanitize=undefined -fsanitize-trap=undefined`
//! runs natively on x86-64 too: it must not trap, and since what the
//! programs print does not depend on the target, it is a reference for
//! every target. When the references disagree (clang at `-O0` and `-O2`,
//! clang for the target and on x86-64, or the sanitizer traps, or clang
//! refuses the program), the generator is wrong, or LLVM is, not RYVEX:
//! it is reported apart, reduced the same way. When they
//! agree and a build of RYVEX differs, the program is reduced (by
//! [`crate::cprog::reduce`]: the references must still agree and the build
//! still differ in the same way), the interpreter of RYVEX tells which
//! part is wrong (the front-end or the import, when it runs the module
//! before optimization wrong; the optimizer, when it runs the optimized
//! module wrong; else the backend), the module of RYVEX is reduced too by
//! the reducer of [`crate::reduce`] when it has the guards it needs, and
//! both are written as reproductions.

use crate::cprog::{self, Program};
use crate::run::{Target, V3};
use crate::{Behavior, FUEL, Stage, catching, par_map};

use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::{Arch, Backend, Os};
use ryvex_ir::{ByteOrder, Linkage, Module, parse};
use ryvex_opt::Level;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A Linux target as clang and `ld.lld` name it.
#[derive(Debug)]
pub struct Machine {
    /// The name of its [`Target`].
    pub name: &'static str,
    pub arch: Arch,
    pub triple: &'static str,
    /// What clang needs besides the triple.
    pub cflags: &'static [&'static str],
    /// What `ld.lld` needs.
    pub lflags: &'static [&'static str],
}

const fn machine(
    name: &'static str,
    arch: Arch,
    triple: &'static str,
    cflags: &'static [&'static str],
    lflags: &'static [&'static str],
) -> Machine {
    Machine { name, arch, triple, cflags, lflags }
}

/// The Linux targets, x86-64 first. Big-endian PowerPC64 follows ELFv2
/// with a `long double` of 64 bits, as RYVEX does; the code of clang wants
/// a TOC pointer on PowerPC, which the linker gives each call without the
/// instructions of POWER10 that qemu lacks. RISC-V 64 is built for RV64GC:
/// the clang of recent distributions defaults to RVA23 and vectorizes with
/// instructions of the V extension RYVEX does not import. RISC-V 32 has the ILP32D
/// convention, ARMv7 the hard-float EABI (AAPCS-VFP) in the A32 instruction
/// set. The last one is x86-64 again, of `-march=x86-64-v3`.
pub static MACHINES: [Machine; 14] = [
    machine("x86_64", Arch::X86_64, "x86_64-linux-gnu", &["-fno-pic"], &[]),
    machine("aarch64", Arch::Aarch64, "aarch64-linux-gnu", &["-fno-pic"], &[]),
    machine(
        "riscv64",
        Arch::Riscv64,
        "riscv64-linux-gnu",
        &["-fno-pic", "-mno-relax", "-march=rv64gc", "-mabi=lp64d"],
        &[],
    ),
    machine("loongarch64", Arch::Loongarch64, "loongarch64-linux-gnu", &["-fno-pic"], &[]),
    machine("powerpc64le", Arch::Ppc64le, "powerpc64le-linux-gnu", &["-fno-pic"], &["--no-power10-stubs"]),
    machine(
        "powerpc64",
        Arch::Ppc64,
        "powerpc64-linux-gnu",
        &["-fno-pic", "-mabi=elfv2", "-mlong-double-64"],
        &["--no-power10-stubs"],
    ),
    machine("mips64el", Arch::Mips64el, "mips64el-linux-gnuabi64", &["-mcpu=mips64r2"], &[]),
    machine("mips64", Arch::Mips64, "mips64-linux-gnuabi64", &["-mcpu=mips64r2"], &[]),
    machine("s390x", Arch::S390x, "s390x-linux-gnu", &[], &[]),
    machine("sparc64", Arch::Sparc64, "sparc64-linux-gnu", &["-fno-pic"], &[]),
    machine("i686", Arch::I686, "i686-linux-gnu", &["-fno-pic"], &[]),
    machine(
        "riscv32",
        Arch::Riscv32,
        "riscv32-unknown-linux-gnu",
        &["-fno-pic", "-mno-relax", "-march=rv32imafd", "-mabi=ilp32d"],
        &[],
    ),
    machine(
        "armv7",
        Arch::Armv7,
        "armv7-unknown-linux-gnueabihf",
        &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm"],
        &[],
    ),
    machine(V3, Arch::X86_64, "x86_64-linux-gnu", &["-fno-pic", "-march=x86-64-v3"], &[]),
];

impl Machine {
    pub fn by_name(name: &str) -> Option<&'static Machine> {
        let name = match name {
            "x86-64" | "amd64" => "x86_64",
            "arm64" => "aarch64",
            "ppc64le" => "powerpc64le",
            "ppc64" => "powerpc64",
            "loong64" => "loongarch64",
            "i386" | "x86" => "i686",
            "arm" | "armv7l" | "armhf" => "armv7",
            n => n,
        };
        MACHINES.iter().find(|m| m.name == name)
    }

    pub fn target(&self) -> &'static Target {
        Target::by_name(self.name).expect("every machine is a target")
    }

    pub fn is_host(&self) -> bool {
        self.target().is_host()
    }

    /// Whether its pointers have 32 bits (i686, RISC-V 32, ARMv7): `long` and
    /// `size_t` too.
    pub fn ilp32(&self) -> bool {
        self.arch.pointer_bits() == 32
    }

    /// The backend of RYVEX for it.
    pub(crate) fn backend(&self, m: &Module) -> ryvex_codegen::Result<ryvex_codegen::Object> {
        match self.arch {
            Arch::X86_64 if self.name == V3 => cpu::with(Features::X86_64_V3, || ryvex_x64::X64.compile(m)),
            Arch::X86_64 => ryvex_x64::X64.compile(m),
            Arch::Aarch64 => ryvex_a64::A64.compile(m),
            Arch::Riscv64 => ryvex_rv64::Rv64.compile(m),
            Arch::Loongarch64 => ryvex_la64::La64.compile(m),
            Arch::Ppc64le => ryvex_ppc64::Ppc64.compile(m),
            Arch::Ppc64 => ryvex_ppc64::Ppc64be.compile(m),
            Arch::Mips64el => ryvex_mips64::Mips64el.compile(m),
            Arch::Mips64 => ryvex_mips64::Mips64.compile(m),
            Arch::S390x => ryvex_s390x::S390x.compile(m),
            Arch::I686 => ryvex_x86::I686.compile(m),
            Arch::Riscv32 => ryvex_rv32::Rv32.compile(m),
            Arch::Armv7 => ryvex_armv7::Armv7.compile(m),
            _ => ryvex_sparc64::Sparc64.compile(m),
        }
    }

    /// The entry of a program whose `main` returns its status.
    pub(crate) fn start(&self) -> ryvex_codegen::CompiledFunction {
        match self.arch {
            Arch::X86_64 => ryvex_x64::start(true),
            Arch::Aarch64 => ryvex_a64::start(true),
            Arch::Riscv64 => ryvex_rv64::start(true),
            Arch::Loongarch64 => ryvex_la64::start(true),
            Arch::Ppc64le => ryvex_ppc64::start(true),
            Arch::Ppc64 => ryvex_ppc64::start_in(ByteOrder::Big, true),
            Arch::Mips64el => ryvex_mips64::start_in(ByteOrder::Little, true),
            Arch::Mips64 => ryvex_mips64::start_in(ByteOrder::Big, true),
            Arch::S390x => ryvex_s390x::start(true),
            Arch::I686 => ryvex_x86::start(true),
            Arch::Riscv32 => ryvex_rv32::start(true),
            Arch::Armv7 => ryvex_armv7::start(true),
            _ => ryvex_sparc64::start(true),
        }
    }

    /// What the programs of clang are linked with: the entry, which calls
    /// `main` and exits with what it returns, `write` as a request to the
    /// system, and the functions of the runtime of RYVEX (`memcpy`...). On
    /// the targets of 32 bits, `write` and the runtime take a `size_t` of 32
    /// bits, and the functions of 64-bit integers clang calls there (those
    /// of compiler-rt or libgcc; on ARMv7, those of its run-time ABI,
    /// [`ryvex_armv7::aeabi`]) are written in the IR.
    fn support(&self) -> Result<Vec<u8>, String> {
        let mut system = if self.ilp32() { system32() } else { system() };
        if self.arch == Arch::Armv7 {
            system.functions.retain(|f| !f.name.starts_with("__"));
            system.functions.extend(ryvex_armv7::aeabi().functions);
        }
        let rt = if self.ilp32() { ryvex_codegen::runtime::module_32() } else { ryvex_codegen::runtime::module() };
        for f in rt.functions {
            if !system.defines(&f.name) {
                system.functions.push(f);
            }
        }
        let e = |e: ryvex_codegen::Error| format!("the support object: {}", e.0);
        let mut obj = self.backend(&system).map_err(e)?;
        for f in &mut obj.functions {
            f.linkage = Linkage::Export;
        }
        obj.functions.insert(0, self.start());
        // The system call that takes the pages of the programs away.
        obj.functions.extend(crate::pages::machine_code(self.arch));
        ryvex_codegen::elf::write_object(&obj).map_err(e)
    }
}

/// `write` and `exit` as requests to the system.
pub(crate) fn system() -> Module {
    parse::module(
        "export fn @write(i32, ptr, i64) -> i64 {\n\
         b0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  v2:i64 = param 2\n  v3:i64 = sys write(v0, v1, v2)\n  ret v3\n}\n\
         export fn @exit(i32) {\nb0:\n  v0:i32 = param 0\n  sys exit(v0)\n  trap\n}\n",
    )
    .expect("the system functions parse")
}

/// [`system`] for a target of 32 bits, `write` taking and giving an `int`
/// (its `size_t` and `long`), and the division and conversions of 64-bit
/// integers that clang calls there.
fn system32() -> Module {
    let mut text = String::from(
        "export fn @write(i32, ptr, i32) -> i32 {\n\
         b0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  v2:i32 = param 2\n  v3:i64 = zext v2\n  \
         v4:i64 = sys write(v0, v1, v3)\n  v5:i32 = trunc v4\n  ret v5\n}\n\
         export fn @exit(i32) {\nb0:\n  v0:i32 = param 0\n  sys exit(v0)\n  trap\n}\n",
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
    parse::module(&text).expect("the system functions of 32 bits parse")
}

/// How a program is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// clang alone, at a level.
    Clang(Level),
    /// clang at -O0 with the sanitizer of undefined behavior (traps).
    Sanitized,
    /// `ryvex cc`: ryvex-c, ryvex-opt and the backend.
    RyvexC(Level),
    /// clang to LLVM IR at a level, imported by ryvex-llvm, compiled by
    /// RYVEX at that level.
    Imported(Level),
}

fn flag(level: Level) -> &'static str {
    match level {
        Level::O0 => "-O0",
        Level::O1 => "-O1",
        _ => "-O2",
    }
}

impl Build {
    pub fn name(&self) -> String {
        match self {
            Build::Clang(l) => format!("clang {}", flag(*l)),
            Build::Sanitized => "clang -O0 -fsanitize=undefined on x86_64".into(),
            Build::RyvexC(l) => format!("ryvex cc {}", flag(*l)),
            Build::Imported(l) => format!("clang {0} -emit-llvm + ryvex {0}", flag(*l)),
        }
    }

    /// A name for files.
    fn slug(&self) -> String {
        match self {
            Build::Clang(l) => format!("clang{}", flag(*l)),
            Build::Sanitized => "ubsan".into(),
            Build::RyvexC(l) => format!("ryvex-cc{}", flag(*l)),
            Build::Imported(l) => format!("ryvex-ll{}", flag(*l)),
        }
    }
}

/// A directory removed at the end.
pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(what: &str) -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ryvex-fuzz-llvm-{}-{what}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn first_error(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|l| l.contains("error")).or_else(|| text.lines().next()).unwrap_or("");
    line.trim().to_string()
}

/// The tools a target needs: a clang that compiles for it, `ld.lld`, and
/// what runs its programs.
#[derive(Clone, Debug)]
pub struct Tools {
    pub clang: String,
    pub(crate) support: Vec<u8>,
}

/// The clangs tried, the newest first.
const CLANGS: [&str; 7] = ["clang", "clang-22", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"];

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdin(Stdio::null()).output().is_ok_and(|o| o.status.success())
}

impl Tools {
    /// The tools of a machine, or why it cannot be checked here.
    pub fn find(m: &Machine) -> Result<Tools, String> {
        if !have("ld.lld") {
            return Err("no ld.lld".into());
        }
        let t = m.target();
        if !t.available() {
            return Err(format!("no {}", t.runner));
        }
        let dir = TempDir::new("probe");
        let src = dir.0.join("probe.c");
        std::fs::write(&src, "int f(void) { return 1; }\n").map_err(|e| e.to_string())?;
        let clang = CLANGS
            .into_iter()
            .find(|c| {
                Command::new(c)
                    .arg(format!("--target={}", m.triple))
                    .args(m.cflags)
                    .args(["-c", "-w"])
                    .arg(&src)
                    .arg("-o")
                    .arg(dir.0.join("probe.o"))
                    .stdin(Stdio::null())
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
            .ok_or_else(|| format!("no clang that compiles for {}", m.triple))?;
        let support = catching("support", || m.support()).and_then(|r| r)?;
        Ok(Tools { clang: clang.to_string(), support })
    }

    /// The version of its clang, for the report.
    pub fn clang_version(&self) -> String {
        Command::new(&self.clang)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string())
            .unwrap_or_default()
    }
}

/// What building a program gave.
#[derive(Clone, Debug)]
enum Built {
    Exe(Vec<u8>),
    /// The compiler refused the program, or failed: why.
    Failed(String),
}

/// clang with the flags of the programs.
pub(crate) fn clang_command(tools: &Tools, m: &Machine, level: Level) -> Command {
    let mut cmd = Command::new(&tools.clang);
    cmd.arg(format!("--target={}", m.triple))
        .args(m.cflags)
        .arg(flag(level))
        .arg(format!("-D{}", crate::pages::DEFINE))
        .args(["-ffreestanding", "-fno-stack-protector", "-ffp-contract=off", "-w"])
        .stdin(Stdio::null());
    cmd
}

pub(crate) fn run_tool(cmd: &mut Command) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if out.status.success() { Ok(()) } else { Err(first_error(&[out.stdout, out.stderr].concat())) }
}

/// An executable built by clang: the object of the program linked with the
/// support object.
fn by_clang(tools: &Tools, m: &Machine, source: &str, build: Build, dir: &Path) -> Result<Vec<u8>, String> {
    let src = dir.join("prog.c");
    std::fs::write(&src, source).map_err(|e| e.to_string())?;
    let obj = dir.join(format!("{}.o", build.slug()));
    let mut cmd = match build {
        Build::Sanitized => {
            let mut c = clang_command(tools, m, Level::O0);
            c.args(["-fsanitize=undefined", "-fsanitize-trap=undefined"]);
            c
        }
        Build::Clang(level) => clang_command(tools, m, level),
        _ => unreachable!("not a build of clang"),
    };
    run_tool(cmd.arg("-c").arg(&src).arg("-o").arg(&obj)).map_err(|e| format!("clang: {e}"))?;
    let support = dir.join(format!("support-{}.o", m.name));
    if !support.exists() {
        std::fs::write(&support, &tools.support).map_err(|e| e.to_string())?;
    }
    let exe = dir.join(build.slug());
    run_tool(Command::new("ld.lld").arg(&support).arg(&obj).args(m.lflags).arg("-o").arg(&exe).stdin(Stdio::null()))
        .map_err(|e| format!("ld.lld: {e}"))?;
    let bytes = std::fs::read(&exe).map_err(|e| e.to_string());
    let _ = std::fs::remove_file(&exe);
    let _ = std::fs::remove_file(&obj);
    bytes
}

/// The module of RYVEX a build makes, before or after its optimizer
/// (`level`): ryvex-c's, or the import of clang's LLVM IR.
fn ryvex_module(
    tools: &Tools,
    m: &Machine,
    source: &str,
    build: Build,
    level: Level,
    dir: &Path,
) -> Result<Module, String> {
    match build {
        Build::RyvexC(_) => {
            let options = ryvex_c::Options::for_target(ryvex_codegen::Target::new(m.arch, Os::Linux), level);
            let source = format!("#define {} 1\n{source}", crate::pages::DEFINE);
            let c = catching("ryvex-c", || ryvex_c::compile_str_unit("fuzz.c", &source, &options))?;
            c.map(|c| c.module).map_err(|d| format!("ryvex-c refuses: {}", d.to_string().lines().next().unwrap_or("")))
        }
        Build::Imported(l) => {
            let src = dir.join("prog.c");
            std::fs::write(&src, source).map_err(|e| e.to_string())?;
            let ll = dir.join(format!("{}.ll", build.slug()));
            let mut cmd = clang_command(tools, m, l);
            run_tool(cmd.args(["-S", "-emit-llvm"]).arg(&src).arg("-o").arg(&ll))
                .map_err(|e| format!("clang -emit-llvm: {e}"))?;
            let text = std::fs::read_to_string(&ll).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&ll);
            let mut module = catching("ryvex-llvm", || ryvex_llvm::import(&text, m.arch))?
                .map_err(|e| format!("ryvex-llvm refuses clang's IR: {e}"))?;
            // `write` and `exit`; the functions of 64-bit integers the
            // backend calls come with its executable.
            let mut system = if m.ilp32() { system32() } else { system() };
            system.functions.retain(|f| !f.name.starts_with("__"));
            for f in system.functions {
                if !module.defines(&f.name) {
                    module.functions.push(f);
                }
            }
            if level != Level::O0 {
                module = crate::optimized(&module, level, m.arch.data_layout())?;
            }
            Ok(module)
        }
        _ => unreachable!("not a build of RYVEX"),
    }
}

fn build(tools: &Tools, m: &Machine, source: &str, b: Build, dir: &Path) -> Built {
    let r = match b {
        Build::Clang(_) | Build::Sanitized => by_clang(tools, m, source, b, dir),
        Build::RyvexC(level) | Build::Imported(level) => {
            ryvex_module(tools, m, source, b, level, dir).and_then(|module| {
                match catching("backend", || m.target().compile(&module)) {
                    Ok(Ok(exe)) => Ok(exe),
                    Ok(Err(e)) => Err(format!("backend: {e}")),
                    Err(e) => Err(e),
                }
            })
        }
    };
    match r {
        Ok(exe) => Built::Exe(exe),
        Err(e) => Built::Failed(e),
    }
}

/// Builds and runs a program.
fn behave(tools: &Tools, m: &Machine, source: &str, b: Build, dir: &Path, limit: Duration) -> Behavior {
    match build(tools, m, source, b, dir) {
        Built::Exe(exe) => {
            let (stdout, status) = m.target().run(&exe, limit);
            Behavior { stdout, status: status.map_err(|e| format!("run: {e}")) }
        }
        Built::Failed(e) => Behavior { stdout: vec![], status: Err(format!("build: {e}")) },
    }
}

/// What kind of difference: the same kind is kept while reducing.
fn class(b: &Behavior) -> String {
    match &b.status {
        Ok(_) => "ended".into(),
        Err(e) if e.starts_with("build: ") => {
            // The part that failed, without the details.
            e.split(':').take(2).collect::<Vec<_>>().join(":")
        }
        Err(e) => e.split(':').next().unwrap_or(e).to_string(),
    }
}

/// Whether the references agree: what clang does at -O0, unless they do
/// not (the generator is wrong then: why).
fn reference(
    tools: &Tools,
    host: Option<&Tools>,
    m: &Machine,
    source: &str,
    dir: &Path,
    limit: Duration,
) -> Result<Behavior, String> {
    let o0 = behave(tools, m, source, Build::Clang(Level::O0), dir, limit);
    if o0.status.is_err() {
        return Err(format!("clang -O0: {}", o0));
    }
    let o2 = behave(tools, m, source, Build::Clang(Level::O2), dir, limit);
    if o2 != o0 {
        return Err(format!("clang -O0 and -O2 differ: {o0} / {o2}"));
    }
    if let Some(host_tools) = host {
        let x86 = &MACHINES[0];
        let ub = behave(host_tools, x86, source, Build::Sanitized, dir, limit);
        if ub.status.is_err() {
            return Err(format!("clang -fsanitize=undefined on {}: {ub}", x86.name));
        }
        // What the programs print does not depend on the target (they never
        // read the bytes of a wider object): clang on x86-64 is a reference
        // for every target, which tells a fault of LLVM for one target.
        if ub != o0 {
            return Err(format!("clang for {} and clang on {} differ: {o0} / {ub}", m.name, x86.name));
        }
    }
    Ok(o0)
}

/// Who is wrong when RYVEX differs from clang.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Culprit {
    /// The references disagree: the program is not defined (the
    /// generator is wrong), or clang is.
    Generator,
    /// A build of RYVEX: where the interpreter of RYVEX places it.
    Ryvex(String),
}

/// A difference found.
#[derive(Clone, Debug)]
pub struct Finding {
    /// The seeds of the program (several when only a batch was seen to fail).
    pub seeds: Vec<u64>,
    pub machine: &'static str,
    pub build: Build,
    pub culprit: Culprit,
    /// What clang does, and what the build does.
    pub expected: Option<Behavior>,
    pub actual: Behavior,
    /// The program, reduced when it was.
    pub source: String,
    /// The reproductions written.
    pub files: Vec<PathBuf>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let seeds: Vec<String> = self.seeds.iter().map(|s| s.to_string()).collect();
        match &self.culprit {
            Culprit::Generator => writeln!(
                f,
                "seed {} on {}: the references disagree, the generator or LLVM (not RYVEX): {}",
                seeds.join(", "),
                self.machine,
                self.actual
            )?,
            Culprit::Ryvex(place) => {
                writeln!(
                    f,
                    "seed {} on {}: {} differs from clang ({place})",
                    seeds.join(", "),
                    self.machine,
                    self.build.name()
                )?;
                if let Some(e) = &self.expected {
                    writeln!(f, "  clang:  {e}")?;
                }
                writeln!(f, "  {}: {}", self.build.name(), self.actual)?;
            }
        }
        for file in &self.files {
            writeln!(f, "  reproduction: {}", file.display())?;
        }
        Ok(())
    }
}

/// What to check.
#[derive(Clone, Debug)]
pub struct Options {
    pub seeds: std::ops::Range<u64>,
    pub machines: Vec<&'static Machine>,
    /// The levels of the builds of RYVEX.
    pub levels: Vec<Level>,
    /// Programs per executable.
    pub batch: usize,
    pub jobs: usize,
    /// Whether failing programs are reduced, and within how many tries.
    pub reduce: bool,
    pub budget: usize,
    /// Whether the LLVM IR of clang is imported and built by RYVEX too.
    pub imported: bool,
    /// Where reproductions are written (none: not written).
    pub out: Option<PathBuf>,
    /// No new batch is started after this.
    pub time: Option<Duration>,
    /// How long an executable may run.
    pub limit: Duration,
}

impl Options {
    /// The options for `count` seeds from 0 on x86-64 and AArch64, changed
    /// by the environment as [`crate::Options::from_env`] is
    /// (`RYVEX_FUZZ_SEEDS`, `RYVEX_FUZZ_START`, `RYVEX_FUZZ_TARGETS`,
    /// `RYVEX_FUZZ_LEVELS`, `RYVEX_FUZZ_JOBS`, `RYVEX_FUZZ_BATCH`,
    /// `RYVEX_FUZZ_REDUCE=0`).
    pub fn from_env(count: u64) -> Options {
        let var = |name: &str| std::env::var(name).ok().filter(|s| !s.is_empty());
        let num = |name: &str| var(name).and_then(|s| s.parse::<u64>().ok());
        let start = num("RYVEX_FUZZ_START").unwrap_or(0);
        let count = num("RYVEX_FUZZ_SEEDS").unwrap_or(count);
        let machines = match var("RYVEX_FUZZ_TARGETS") {
            Some(list) => list.split(',').filter_map(|n| Machine::by_name(n.trim())).collect(),
            None => vec![&MACHINES[0], &MACHINES[1]],
        };
        let levels = var("RYVEX_FUZZ_LEVELS").map_or(vec![Level::O0, Level::O2], |l| parse_levels(&l));
        let jobs = std::thread::available_parallelism().map_or(2, |n| n.get());
        Options {
            seeds: start..start + count,
            machines,
            levels,
            batch: num("RYVEX_FUZZ_BATCH").unwrap_or(16).max(1) as usize,
            jobs: num("RYVEX_FUZZ_JOBS").map_or(jobs, |j| j.max(1) as usize),
            reduce: var("RYVEX_FUZZ_REDUCE").is_none_or(|v| v != "0"),
            budget: 400,
            imported: true,
            out: None,
            time: None,
            limit: Duration::from_secs(60),
        }
    }

    /// The builds of RYVEX compared with clang.
    pub fn builds(&self) -> Vec<Build> {
        let mut builds = vec![];
        for &l in &self.levels {
            builds.push(Build::RyvexC(l));
            if self.imported {
                builds.push(Build::Imported(l));
            }
        }
        builds
    }
}

/// Levels written `0,2` or `O0,O2`.
pub fn parse_levels(list: &str) -> Vec<Level> {
    list.split(',')
        .filter_map(|l| match l.trim().trim_start_matches(['-']).trim_start_matches(['O', 'o']) {
            "0" => Some(Level::O0),
            "1" => Some(Level::O1),
            "2" | "3" => Some(Level::O2),
            _ => None,
        })
        .collect()
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Report {
    /// The programs generated.
    pub programs: u64,
    /// The seeds checked: the range, cut short by the time.
    pub checked: std::ops::Range<u64>,
    /// The programs compared with clang, by target and build.
    pub runs: BTreeMap<String, u64>,
    /// The targets left out, and why.
    pub skipped: Vec<(String, String)>,
    /// The clang of each target.
    pub clangs: BTreeMap<String, String>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn ryvex_bugs(&self) -> usize {
        self.findings.iter().filter(|f| matches!(f.culprit, Culprit::Ryvex(_))).count()
    }

    pub fn generator_bugs(&self) -> usize {
        self.findings.iter().filter(|f| f.culprit == Culprit::Generator).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(
            f,
            "seeds {}..{}: {} programs; {} differences of RYVEX, {} of the generator",
            self.checked.start,
            self.checked.end,
            self.programs,
            self.ryvex_bugs(),
            self.generator_bugs()
        )?;
        for (m, clang) in &self.clangs {
            writeln!(f, "  {m}: {clang}")?;
        }
        for (what, n) in &self.runs {
            writeln!(f, "  {what}: {n} programs agree with clang -O0 and -O2")?;
        }
        for (m, why) in &self.skipped {
            writeln!(f, "  {m}: not checked ({why})")?;
        }
        Ok(())
    }
}

/// The programs of a batch whose lines differ between two outputs: each
/// line starts with the two letters of its program.
fn differing(n: usize, a: &[u8], b: &[u8]) -> Vec<usize> {
    let lines = |out: &[u8]| {
        let mut by: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for line in String::from_utf8_lossy(out).lines() {
            let l = line.as_bytes();
            if l.len() >= 2 && l[0].is_ascii_lowercase() && l[1].is_ascii_lowercase() {
                let p = (l[0] - b'a') as usize * 26 + (l[1] - b'a') as usize;
                by.entry(p).or_default().push(line.to_string());
            }
        }
        by
    };
    let (a, b) = (lines(a), lines(b));
    (0..n).filter(|p| a.get(p) != b.get(p)).collect()
}

/// Checks the programs of `opts.seeds` on every machine of `opts`.
pub fn fuzz(opts: &Options) -> Report {
    let started = Instant::now();
    let mut report = Report { checked: opts.seeds.start..opts.seeds.start, ..Report::default() };
    let host = Tools::find(&MACHINES[0]).ok().filter(|_| MACHINES[0].is_host());
    let mut machines: Vec<(&'static Machine, Tools)> = vec![];
    for &m in &opts.machines {
        match Tools::find(m) {
            Ok(t) => {
                report.clangs.insert(m.name.to_string(), t.clang_version());
                machines.push((m, t));
            }
            Err(why) => {
                eprintln!("ryvex fuzz --against llvm: {}: not checked ({why})", m.name);
                report.skipped.push((m.name.to_string(), why));
            }
        }
    }
    if machines.is_empty() {
        return report;
    }
    let builds = opts.builds();
    let seeds: Vec<u64> = opts.seeds.clone().collect();
    for chunk in seeds.chunks(opts.batch) {
        if opts.time.is_some_and(|t| started.elapsed() > t) {
            break;
        }
        let programs: Vec<Program> = chunk.iter().map(|&s| cprog::generate(s)).collect();
        report.programs += programs.len() as u64;
        report.checked.end = chunk.last().map_or(report.checked.end, |s| s + 1);
        let refs: Vec<&Program> = programs.iter().collect();
        let source = cprog::render(&refs);
        // The sanitized build (the longest), and every build of every
        // machine.
        let mut jobs: Vec<(usize, Build)> = vec![];
        if host.is_some() {
            jobs.push((machines.len(), Build::Sanitized));
        }
        for i in 0..machines.len() {
            jobs.push((i, Build::Clang(Level::O0)));
            jobs.push((i, Build::Clang(Level::O2)));
            jobs.extend(builds.iter().map(|&b| (i, b)));
        }
        let mut results = par_map(&jobs, opts.jobs, |&(i, b)| {
            let (m, tools) = machines.get(i).map_or_else(
                || (&MACHINES[0], host.as_ref().expect("the tools of this machine")),
                |(m, tools)| (*m, tools),
            );
            let dir = TempDir::new(m.name);
            behave(tools, m, &source, b, &dir.0, opts.limit)
        });
        let sanitized = host.is_some().then(|| {
            jobs.remove(0);
            results.remove(0)
        });
        // The programs to look at one by one: those whose references
        // disagree (the generator), those a build of RYVEX makes differ.
        let mut suspects: Vec<(usize, Option<Build>, usize)> = vec![];
        for i in 0..machines.len() {
            let get = |b: Build| &results[jobs.iter().position(|j| *j == (i, b)).expect("a job")];
            let (o0, o2) = (get(Build::Clang(Level::O0)), get(Build::Clang(Level::O2)));
            let all = || (0..programs.len()).collect::<Vec<usize>>();
            let mut bad_refs = vec![];
            if o0.status.is_err() || o2.status.is_err() {
                bad_refs = all();
            } else if o0 != o2 {
                bad_refs = differing(programs.len(), &o0.stdout, &o2.stdout);
            }
            // The output does not depend on the target: clang with the
            // sanitizer on x86-64 is a reference for each.
            if let Some(ub) = &sanitized
                && ub != o0
            {
                let which = differing(programs.len(), &o0.stdout, &ub.stdout);
                bad_refs.extend(if ub.status.is_err() || which.is_empty() { all() } else { which });
            }
            bad_refs.sort();
            bad_refs.dedup();
            suspects.extend(bad_refs.iter().map(|&p| (i, None, p)));
            for &b in &builds {
                let got = get(b);
                if got == o0 {
                    continue;
                }
                let mut which = differing(programs.len(), &o0.stdout, &got.stdout);
                if which.is_empty() || got.status.is_err() {
                    which = all();
                }
                suspects.extend(which.into_iter().filter(|p| !bad_refs.contains(p)).map(|p| (i, Some(b), p)));
            }
        }
        // Each alone, reduced.
        let found: Vec<Option<Finding>> = par_map(&suspects, opts.jobs, |&(i, b, p)| {
            let (m, tools) = &machines[i];
            check_one(tools, host.as_ref(), m, &programs[p], b, opts)
        });
        let mut new: Vec<Finding> = vec![];
        for f in found.into_iter().flatten() {
            let same = |g: &Finding| {
                g.seeds == f.seeds
                    && g.machine == f.machine
                    && (g.culprit == Culprit::Generator) == (f.culprit == Culprit::Generator)
                    && (f.culprit == Culprit::Generator || g.build == f.build)
            };
            if !new.iter().any(same) {
                eprint!("{f}");
                new.push(f);
            }
        }
        // A build whose batch differs while no program alone does.
        for (i, (m, _)) in machines.iter().enumerate() {
            for &b in &builds {
                let get = |b: Build| &results[jobs.iter().position(|j| *j == (i, b)).expect("a job")];
                let found =
                    new.iter().any(|f| f.machine == m.name && (f.build == b || f.culprit == Culprit::Generator));
                if get(b) != get(Build::Clang(Level::O0)) && !found {
                    let mut f = Finding {
                        seeds: chunk.to_vec(),
                        machine: m.name,
                        build: b,
                        culprit: Culprit::Ryvex("the batch differs, no program alone does".into()),
                        expected: Some(get(Build::Clang(Level::O0)).clone()),
                        actual: get(b).clone(),
                        source: source.clone(),
                        files: vec![],
                    };
                    if let Some(dir) = &opts.out {
                        f.files = write_reproduction(dir, &f, None);
                    }
                    eprint!("{f}");
                    new.push(f);
                }
            }
        }
        // The programs that agree, by machine and build.
        for (m, _) in &machines {
            for &b in &builds {
                let bad = chunk
                    .iter()
                    .filter(|&&seed| {
                        new.iter().any(|f| {
                            f.machine == m.name
                                && f.seeds.contains(&seed)
                                && (f.build == b || f.culprit == Culprit::Generator)
                        })
                    })
                    .count();
                *report.runs.entry(format!("{} {}", m.name, b.name())).or_default() += (programs.len() - bad) as u64;
            }
        }
        report.findings.extend(new);
        eprintln!(
            "ryvex fuzz --against llvm: seeds {}..{} checked, {:.0?}",
            report.checked.start,
            report.checked.end,
            started.elapsed()
        );
    }
    report
}

/// What the generator did wrong, for its kind: the part before the details.
fn reason(why: &str) -> &str {
    why.split(':').next().unwrap_or(why)
}

/// A program alone on a machine: a finding when the references disagree
/// (the generator), or when they agree and the build (if any) does not;
/// reduced while it stays so.
fn check_one(
    tools: &Tools,
    host: Option<&Tools>,
    m: &'static Machine,
    p: &Program,
    b: Option<Build>,
    opts: &Options,
) -> Option<Finding> {
    let dir = TempDir::new(m.name);
    let text = p.text();
    let reduce = |fails: &mut dyn FnMut(&str) -> bool| {
        if opts.reduce { cprog::reduce(p, |q| fails(&q.text()), opts.budget) } else { p.clone() }
    };
    let want = match reference(tools, host, m, &text, &dir.0, opts.limit) {
        Ok(want) => want,
        Err(why) => {
            let kind = reason(&why).to_string();
            let program = reduce(&mut |text| {
                reference(tools, host, m, text, &dir.0, opts.limit).is_err_and(|w| reason(&w) == kind)
            });
            let source = program.text();
            let why = reference(tools, host, m, &source, &dir.0, opts.limit).err().unwrap_or(why);
            let mut f = Finding {
                seeds: vec![p.seed],
                machine: m.name,
                build: b.unwrap_or(Build::Clang(Level::O2)),
                culprit: Culprit::Generator,
                expected: None,
                actual: Behavior { stdout: vec![], status: Err(why) },
                source,
                files: vec![],
            };
            if let Some(dir) = &opts.out {
                f.files = write_reproduction(dir, &f, None);
            }
            return Some(f);
        }
    };
    let b = b?;
    let got = behave(tools, m, &text, b, &dir.0, opts.limit);
    if got == want {
        return None;
    }
    let kind = class(&got);
    let program = reduce(&mut |text| {
        let Ok(want) = reference(tools, host, m, text, &dir.0, opts.limit) else { return false };
        let got = behave(tools, m, text, b, &dir.0, opts.limit);
        got != want && class(&got) == kind
    });
    let source = program.text();
    let expected = reference(tools, host, m, &source, &dir.0, opts.limit).unwrap_or(want);
    let actual = behave(tools, m, &source, b, &dir.0, opts.limit);
    let (place, module) = locate(tools, m, &source, b, &expected, &dir.0, opts);
    let mut f = Finding {
        seeds: vec![p.seed],
        machine: m.name,
        build: b,
        culprit: Culprit::Ryvex(place),
        expected: Some(expected),
        actual,
        source,
        files: vec![],
    };
    if let Some(dir) = &opts.out {
        f.files = write_reproduction(dir, &f, module.as_ref());
    }
    Some(f)
}

/// Where the interpreter of RYVEX places a difference, and the module of
/// RYVEX reduced when the difference is past the front-end.
fn locate(
    tools: &Tools,
    m: &'static Machine,
    source: &str,
    b: Build,
    want: &Behavior,
    dir: &Path,
    opts: &Options,
) -> (String, Option<Module>) {
    let (front, level) = match b {
        Build::RyvexC(l) => ("ryvex-c", l),
        Build::Imported(l) => ("ryvex-llvm", l),
        _ => return ("not a build of RYVEX".into(), None),
    };
    let module = match ryvex_module(tools, m, source, b, Level::O0, dir) {
        Ok(module) => module,
        Err(e) => return (format!("{front}: {e}"), None),
    };
    let layout = m.arch.data_layout();
    let interpret = |module: &Module| match crate::interpret(module, layout, FUEL) {
        Ok(b) => b,
        Err(e) => Behavior { stdout: vec![], status: Err(format!("interpreter: {e}")) },
    };
    let before = interpret(&module);
    if before != *want {
        return (
            format!("the interpreter of RYVEX runs the module of {front} wrong before any optimization: {front}"),
            None,
        );
    }
    if level != Level::O0 {
        match crate::optimized(&module, level, layout) {
            Ok(o) if interpret(&o) != *want => {
                return (
                    format!(
                        "the interpreter runs the module of {front} right, and wrong after ryvex-opt {}: the optimizer",
                        flag(level)
                    ),
                    reduced(&module, m, level, opts),
                );
            }
            Err(e) => return (format!("ryvex-opt: {e}"), None),
            _ => {}
        }
    }
    let after = if level == Level::O0 { "" } else { " and after ryvex-opt" };
    (
        format!("the interpreter runs the module of {front} right{after}: the backend for {}", m.name),
        reduced(&module, m, level, opts),
    )
}

/// The module reduced by the reducer of the IR programs, when it has the
/// guards that keep a reduction defined.
fn reduced(module: &Module, m: &'static Machine, level: Level, opts: &Options) -> Option<Module> {
    if !opts.reduce || !crate::reduce::guarded(module) {
        return None;
    }
    Some(crate::reduce_for(module, Stage::Native(m.target(), level), opts.limit.min(Duration::from_secs(10))))
}

/// Writes a finding: the C program, with what it does in a comment, and the
/// module of RYVEX when there is one. The paths written.
fn write_reproduction(dir: &Path, f: &Finding, module: Option<&Module>) -> Vec<PathBuf> {
    let _ = std::fs::create_dir_all(dir);
    let what = if f.culprit == Culprit::Generator { "generator".to_string() } else { f.build.slug() };
    let stem = format!("seed-{}-{}-{what}", f.seeds[0], f.machine);
    let m = Machine::by_name(f.machine).expect("a machine");
    let mut head = String::from("/* ryvex fuzz --against llvm\n");
    let seeds: Vec<String> = f.seeds.iter().map(|s| s.to_string()).collect();
    head += &format!("   seed {}, target {}\n", seeds.join(", "), f.machine);
    match &f.culprit {
        Culprit::Generator => {
            head += "   the references disagree: the generator is wrong, or LLVM is, not RYVEX\n";
            head += &format!("   {}\n", f.actual.to_string().replace("*/", "* /"));
        }
        Culprit::Ryvex(place) => {
            head += &format!("   {} differs from clang -O0 and -O2: {place}\n", f.build.name());
            if let Some(e) = &f.expected {
                head += &format!("   clang:  {}\n", e.to_string().replace("*/", "* /"));
            }
            head += &format!("   {}: {}\n", f.build.name(), f.actual.to_string().replace("*/", "* /"));
        }
    }
    let level = match f.build {
        Build::RyvexC(l) | Build::Imported(l) | Build::Clang(l) => flag(l),
        Build::Sanitized => "-O0",
    };
    let run = if m.is_host() { "./prog".to_string() } else { format!("{} prog", m.target().runner) };
    head += &format!(
        "   again: ryvex fuzz --against llvm --file {stem}.c --target {}\n\
         \x20  or:    ryvex cc {stem}.c --target {} {level} -o prog && {run}\n*/\n",
        f.machine, f.machine
    );
    let c = dir.join(format!("{stem}.c"));
    let mut files = vec![];
    if std::fs::write(&c, format!("{head}{}", f.source)).is_ok() {
        files.push(c);
    }
    if let Some(module) = module {
        let ir = dir.join(format!("{stem}.ry-ir"));
        let text = format!(
            "; ryvex fuzz --against llvm: the module of RYVEX of {stem}.c, reduced\n\
             ; ryvex ir build {stem}.ry-ir --target {} {level}, then run it: it differs from ryvex ir run\n{module}",
            f.machine
        );
        if std::fs::write(&ir, text).is_ok() {
            files.push(ir);
        }
    }
    files
}

/// A C file of the programs (a reproduction, or any program that writes
/// with `write` and needs no C library) built by clang and by RYVEX on a
/// machine: what each build does, the references first.
pub fn compare_file(source: &str, m: &'static Machine, opts: &Options) -> Result<Vec<(Build, Behavior)>, String> {
    let tools = Tools::find(m)?;
    let host = Tools::find(&MACHINES[0]).ok().filter(|_| MACHINES[0].is_host());
    let dir = TempDir::new(m.name);
    let mut builds = vec![Build::Clang(Level::O0), Build::Clang(Level::O2)];
    if host.is_some() {
        builds.push(Build::Sanitized);
    }
    builds.extend(opts.builds());
    Ok(builds
        .into_iter()
        .map(|b| {
            let got = match (b, &host) {
                (Build::Sanitized, Some(h)) => behave(h, &MACHINES[0], source, b, &dir.0, opts.limit),
                _ => behave(&tools, m, source, b, &dir.0, opts.limit),
            };
            (b, got)
        })
        .collect())
}
