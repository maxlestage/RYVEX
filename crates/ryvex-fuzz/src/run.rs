//! The backends the programs are compiled by, and how their executables run:
//! natively on the machine that runs the tests when it is the target,
//! under qemu-user otherwise; WebAssembly modules in Node.js.

use crate::llvm::Machine;
use crate::pages;
use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::runtime;
use ryvex_ir::{ByteOrder, DataLayout, Module, Selects};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A Linux target of RYVEX, or WebAssembly.
pub struct Target {
    pub name: &'static str,
    /// What runs its executables: a qemu-user emulator, or `node`.
    pub runner: &'static str,
    /// Its byte order and the width of its pointers, which the interpreter
    /// and the optimizer are told.
    pub layout: DataLayout,
    compile: fn(&Module) -> Result<Vec<u8>, String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

const fn target(
    name: &'static str,
    runner: &'static str,
    layout: DataLayout,
    compile: fn(&Module) -> Result<Vec<u8>, String>,
) -> Target {
    Target { name, runner, layout, compile }
}

const LITTLE: DataLayout = DataLayout::LP64;
const BIG: DataLayout = DataLayout::LP64_BIG;
/// AArch64, whose small branches the optimizer makes `select`s (`csel`,
/// `ccmp`).
const A64: DataLayout = DataLayout::LP64.with_selects(Selects::Compares);

/// Every Linux target, x86-64 first, and WebAssembly. The 32-bit targets
/// (RISC-V 32, ARMv7, i686) are checked against the interpreter of 32-bit
/// pointers; an x86-64 Linux host runs the programs of i686 itself. The last
/// one is x86-64 again, for the processors of `-march=x86-64-v3`.
pub static TARGETS: [Target; 15] = [
    target("x86_64", "qemu-x86_64", LITTLE, |m| ryvex_x64::compile_executable(m).map_err(|e| e.to_string())),
    target("aarch64", "qemu-aarch64", A64, |m| ryvex_a64::compile_executable(m).map_err(|e| e.to_string())),
    target("riscv64", "qemu-riscv64", LITTLE, |m| ryvex_rv64::compile_executable(m).map_err(|e| e.to_string())),
    target("loongarch64", "qemu-loongarch64", LITTLE, |m| ryvex_la64::compile_executable(m).map_err(|e| e.to_string())),
    target("powerpc64le", "qemu-ppc64le", LITTLE, |m| ryvex_ppc64::compile_executable(m).map_err(|e| e.to_string())),
    target("powerpc64", "qemu-ppc64", BIG, |m| {
        ryvex_ppc64::compile_executable_in(ByteOrder::Big, m).map_err(|e| e.to_string())
    }),
    target("mips64el", "qemu-mips64el", LITTLE, |m| ryvex_mips64::compile_executable(m).map_err(|e| e.to_string())),
    target("mips64", "qemu-mips64", BIG, |m| {
        ryvex_mips64::compile_executable_in(ByteOrder::Big, m).map_err(|e| e.to_string())
    }),
    target("s390x", "qemu-s390x", BIG, |m| ryvex_s390x::compile_executable(m).map_err(|e| e.to_string())),
    target("sparc64", "qemu-sparc64", BIG, |m| ryvex_sparc64::compile_executable(m).map_err(|e| e.to_string())),
    target("riscv32", "qemu-riscv32", DataLayout::ILP32, |m| {
        ryvex_rv32::compile_executable(m).map_err(|e| e.to_string())
    }),
    target("armv7", "qemu-arm", DataLayout::ILP32, |m| ryvex_armv7::compile_executable(m).map_err(|e| e.to_string())),
    target("i686", "qemu-i386", DataLayout::ILP32, |m| ryvex_x86::compile_executable(m).map_err(|e| e.to_string())),
    target("wasm32", "node", LITTLE, |m| ryvex_wasm::compile_module(&with_host_read(m)).map_err(|e| e.to_string())),
    target(V3, "qemu-x86_64", LITTLE, |m| {
        cpu::with(Features::X86_64_V3, || ryvex_x64::compile_executable(m)).map_err(|e| e.to_string())
    }),
];

/// The name of x86-64 with what `-march=x86-64-v3` has: AVX2, BMI and more.
pub(crate) const V3: &str = "x86_64_v3";

/// The name of the host function that reads the input in WebAssembly, which
/// has no `sys read`.
const HOST_READ: &str = "fuzz_read";

/// A copy of a module whose `sys read` are calls of [`HOST_READ`], which the
/// harness of Node.js provides: it reads nothing.
fn with_host_read(m: &Module) -> Module {
    let mut m = m.clone();
    for f in &mut m.functions {
        for d in &mut f.insts {
            if let ryvex_ir::Inst::Sys(ryvex_ir::SysOp::Read, args) = &d.inst {
                d.inst = ryvex_ir::Inst::Call(HOST_READ.into(), args.clone(), false);
            }
        }
    }
    m
}

/// Runs a WebAssembly module with Node.js: `node harness.js file.wasm`
/// calls `main` with the host functions, prints what the program wrote and
/// exits with its status (what `main` returned, or what it gave to `exit`,
/// modulo 256); a trap exits with 100.
const HARNESS: &str = r#"'use strict';
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
class Exit { constructor(code) { this.code = code; } }
const chunks = [];
let memory = null;
const env = {
  write(fd, ptr, len) {
    const n = Number(len);
    const data = Buffer.from(new Uint8Array(memory.buffer, ptr >>> 0, n));
    if (fd === 1) chunks.push(data);
    else if (fd === 2) process.stderr.write(data);
    else return -9n;
    return BigInt(n);
  },
  exit(code) { throw new Exit(code); },
  protect(ptr, how) { return ptr; },
  fuzz_read(fd, ptr, len) { return fd === 0 ? 0n : -9n; },
};
function flush() {
  const out = Buffer.concat(chunks);
  let off = 0;
  while (off < out.length) off += fs.writeSync(1, out, off);
}
let status;
try {
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), { env });
  memory = instance.exports.memory;
  let r = instance.exports.main();
  if (Array.isArray(r)) r = r[0];
  if (typeof r === 'bigint') status = Number(r & 0xffn);
  else status = r === undefined ? 0 : (r | 0) & 0xff;
} catch (e) {
  if (e instanceof Exit) {
    status = e.code & 0xff;
  } else {
    flush();
    console.error('trap: ' + ((e && e.stack) || e));
    process.exit(100);
  }
}
flush();
process.exitCode = status;
"#;

/// The harness, written once.
fn harness() -> &'static Path {
    static FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let file = scratch().join(format!("harness-{}.js", std::process::id()));
        std::fs::write(&file, HARNESS).expect("the harness of Node.js is written");
        file
    })
}

/// What the `compile_executable` of a backend does, with `protect` in
/// machine code beside the module.
fn link_with_protect(machine: &Machine, m: &Module) -> ryvex_codegen::Result<Vec<u8>> {
    let mut module = m.clone();
    if machine.ilp32() {
        runtime::link_into_32(&mut module)?
    } else {
        runtime::link_into(&mut module)?
    }
    let entry = runtime::add_startup(&mut module, machine.arch.pointer_bits() / 8)?;
    let mut obj = machine.backend(&module)?;
    obj.functions.insert(0, runtime::start_calling(machine.start(), entry));
    obj.functions.extend(pages::machine_code(machine.arch));
    ryvex_codegen::elf::link_executable(&[obj], &machine.start().name)
}

impl Target {
    pub fn by_name(name: &str) -> Option<&'static Target> {
        TARGETS.iter().find(|t| t.name == name)
    }

    /// Whether the machine running this is the target: its executables run
    /// without qemu.
    pub fn is_host(&self) -> bool {
        cfg!(target_os = "linux")
            && self.runner.starts_with("qemu-")
            && self.name.trim_end_matches("le").trim_end_matches("_v3") == std::env::consts::ARCH
            && (self.layout.order == ByteOrder::Little) == cfg!(target_endian = "little")
            && self.layout.pointer_bytes as usize == std::mem::size_of::<usize>()
    }

    /// Whether the machine running this runs its executables itself: the
    /// target, or i686 on x86-64 Linux.
    pub fn native(&self) -> bool {
        if self.name == V3 {
            return self.is_host() && Features::native().is_some_and(|f| f.has(Features::X86_64_V3));
        }
        self.is_host() || (self.name == "i686" && cfg!(all(target_os = "linux", target_arch = "x86_64")))
    }

    /// Whether its executables can run here: those of `x86_64_v3` on such a
    /// processor alone.
    pub fn available(&self) -> bool {
        let flag = if self.runner == "node" { "--version" } else { "-version" };
        self.native()
            || self.name != V3 && Command::new(self.runner).arg(flag).output().is_ok_and(|o| o.status.success())
    }

    /// The executable (or the module of WebAssembly) of a program; one that
    /// calls `protect` without defining it is given the system call (see
    /// [`crate::pages`]).
    pub fn compile(&self, m: &Module) -> Result<Vec<u8>, String> {
        match Machine::by_name(self.name) {
            Some(machine) if pages::wants(m) => link_with_protect(machine, m).map_err(|e| e.to_string()),
            _ => (self.compile)(m),
        }
    }

    /// Runs an executable, killed after `limit`: what it wrote, and its
    /// exit status or how it ended otherwise.
    pub fn run(&self, exe: &[u8], limit: Duration) -> (Vec<u8>, Result<u8, String>) {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let file = scratch().join(format!("{}-{}-{n}", self.name, std::process::id()));
        if let Err(e) = write_executable(&file, exe) {
            return (vec![], Err(format!("cannot write {}: {e}", file.display())));
        }
        let r = self.spawn_and_wait(&file, limit);
        let _ = std::fs::remove_file(&file);
        r
    }

    fn spawn_and_wait(&self, file: &Path, limit: Duration) -> (Vec<u8>, Result<u8, String>) {
        let mut cmd = if self.native() { Command::new(file) } else { Command::new(self.runner) };
        if self.runner == "node" {
            cmd.arg(harness());
        }
        if !self.native() {
            cmd.arg(file);
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        // Another thread may fork while the file is still open for writing:
        // running it then fails with ETXTBSY for a moment.
        let mut tries = 0;
        let mut child = loop {
            match cmd.spawn() {
                Err(e) if e.raw_os_error() == Some(26) && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return (vec![], Err(format!("cannot run: {e}"))),
                Ok(c) => break c,
            }
        };
        let mut stdout = child.stdout.take().expect("piped");
        let reader = std::thread::spawn(move || {
            let mut out = vec![];
            let _ = stdout.read_to_end(&mut out);
            out
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if start.elapsed() > limit => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("timed out".to_string());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                Err(e) => break Err(e.to_string()),
            }
        };
        let out = reader.join().unwrap_or_default();
        let status = status.and_then(|s| match s.code() {
            Some(c) => Ok(c as u8),
            None => Err(format!("{s}")),
        });
        (out, status)
    }
}

/// The directory the executables are written to.
fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join("ryvex-fuzz");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn write_executable(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(file, bytes)?;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))
}
