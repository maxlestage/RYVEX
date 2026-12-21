//! Shared test tools: temporary directories, running executables natively
//! and under qemu, running wasm in Node.js, and a small encoder of wasm
//! binaries.

#![allow(dead_code)]

use ryvex_codegen::Arch;
use ryvex_ir::{ByteOrder, Module, interp};
use ryvex_wasm_import::Options;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for a test, removed when the test ends.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ryvex-wasm-import-{name}-{}-{n}", std::process::id()));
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

/// Whether a command runs (with `--version`).
pub fn have(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().is_ok_and(|o| o.status.success())
}

pub fn node() -> Option<PathBuf> {
    ["/opt/node22/bin/node", "node"].into_iter().find(|c| have(c)).map(PathBuf::from)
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
        Arch::X86_64 => "qemu-x86_64",
        Arch::Loongarch64 => "qemu-loongarch64",
        Arch::Ppc64le => "qemu-ppc64le",
        Arch::Mips64el => "qemu-mips64el",
        Arch::Mips64 => "qemu-mips64",
        Arch::S390x => "qemu-s390x",
        Arch::Ppc64 => "qemu-ppc64",
        Arch::Sparc64 => "qemu-sparc64",
        // Not a target of these tests.
        Arch::Wasm32 | Arch::I686 | Arch::Riscv32 | Arch::Armv7 => return None,
    };
    have(q).then_some(Some(q))
}

/// How a program ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    pub stdout: Vec<u8>,
    /// The exit status, or `None` when a signal stopped it.
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

impl Ran {
    pub fn trapped(&self) -> bool {
        self.signal.is_some()
    }
}

/// Compiles a module to an executable of `arch`.
pub fn executable(m: &Module, arch: Arch) -> Vec<u8> {
    let r = match arch {
        Arch::X86_64 => ryvex_x64::compile_executable(m),
        Arch::Aarch64 => ryvex_a64::compile_executable(m),
        Arch::Riscv64 => ryvex_rv64::compile_executable(m),
        Arch::Loongarch64 => ryvex_la64::compile_executable(m),
        Arch::Ppc64le => ryvex_ppc64::compile_executable(m),
        Arch::Mips64el => ryvex_mips64::compile_executable(m),
        Arch::Mips64 => ryvex_mips64::compile_executable_in(ryvex_ir::ByteOrder::Big, m),
        Arch::S390x => ryvex_s390x::compile_executable(m),
        Arch::Ppc64 => ryvex_ppc64::compile_executable_in(ryvex_ir::ByteOrder::Big, m),
        Arch::Sparc64 => ryvex_sparc64::compile_executable(m),
        // Not a target of these tests.
        Arch::Wasm32 | Arch::I686 | Arch::Riscv32 | Arch::Armv7 => unreachable!(),
    };
    r.unwrap_or_else(|e| panic!("{}: {e}", arch.name()))
}

/// Writes an executable and runs it (under `qemu` if given).
pub fn run_executable(path: &Path, bytes: &[u8], qemu: Option<&str>) -> Ran {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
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
    Ran { stdout: out.stdout, code: out.status.code(), signal: out.status.signal() }
}

/// Compiles a module for `arch` and runs it; `None` if it cannot run here.
pub fn run_native(dir: &TempDir, name: &str, m: &Module, arch: Arch) -> Option<Ran> {
    let qemu = runner(arch)?;
    let exe = executable(m, arch);
    Some(run_executable(&dir.path(&format!("{name}-{}", arch.name())), &exe, qemu))
}

/// Runs `main` in the interpreter, on a thread with a large stack.
pub fn interpret(m: &Module, fuel: u64) -> ryvex_ir::Result<interp::Outcome> {
    interpret_in(ByteOrder::Little, m, fuel)
}

/// As [`interpret`], the memory in a byte order.
pub fn interpret_in(order: ByteOrder, m: &Module, fuel: u64) -> ryvex_ir::Result<interp::Outcome> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run_in(order, m, "main", &[], fuel))
            .unwrap()
            .join()
            .unwrap()
    })
}

/// The big-endian targets. The memory of WebAssembly is little-endian: a
/// module is imported again for them, with loads and stores that reverse
/// the bytes.
pub const BIG_ENDIAN: [Arch; 4] = [Arch::Mips64, Arch::S390x, Arch::Ppc64, Arch::Sparc64];

/// Imports a module for the big-endian targets and checks that it writes
/// `stdout` and ends with `code` in the interpreter, whose memory is then
/// big-endian, and on each of these targets that runs here, as imported and
/// optimized.
pub fn check_big_endian(dir: &TempDir, name: &str, wasm: &[u8], options: &Options, fuel: u64, want: (&[u8], i32)) {
    let options = Options { byte_order: ByteOrder::Big, ..options.clone() };
    let m = ryvex_wasm_import::import(wasm, &options).unwrap_or_else(|e| panic!("{name}, big-endian: {e}"));
    let same = |what: &str, stdout: &[u8], code: Option<i32>| {
        assert!(
            stdout == want.0 && code == Some(want.1),
            "{name} {what}: {:?} and {code:?}, not {:?} and {}",
            String::from_utf8_lossy(stdout),
            String::from_utf8_lossy(want.0),
            want.1
        );
    };
    if !options.system {
        let got = interpret_in(ByteOrder::Big, &m, fuel).unwrap_or_else(|e| panic!("{name}: interpreter: {e}"));
        same("in the big-endian interpreter", &got.stdout, Some((got.code & 0xff) as i32));
    }
    let mut optimized = m.clone();
    ryvex_opt::optimize_for(&mut optimized, ryvex_opt::Level::O2, ByteOrder::Big);
    ryvex_ir::verify::module(&optimized).unwrap_or_else(|e| panic!("{name}: after the optimizer: {e}"));
    for arch in BIG_ENDIAN {
        for (m, how) in [(&m, ""), (&optimized, "-O2")] {
            let Some(ran) = run_native(dir, &format!("{name}{how}"), m, arch) else { continue };
            same(&format!("{how} on {}", arch.name()), &ran.stdout, ran.code);
        }
    }
}

/// Runs a wasm module in Node.js: calls the export `main` (or `_start`),
/// with `env.write`, `env.exit`, `env.putchar` and the WASI functions
/// RYVEX implements. Prints what the program wrote and exits with its status;
/// a trap exits with 100.
pub const NODE_HARNESS: &str = r#"'use strict';
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
class Exit { constructor(code) { this.code = code; } }
const chunks = [];
let memory = null;
const mem = () => new DataView(memory.buffer);
const out = (fd, data) => { if (fd === 1) chunks.push(Buffer.from(data)); else if (fd === 2) process.stderr.write(data); };
const env = {
  write(fd, ptr, len) {
    const n = Number(len);
    out(fd, new Uint8Array(memory.buffer, ptr >>> 0, n));
    return BigInt(n);
  },
  exit(code) { throw new Exit(code); },
  putchar(c) { chunks.push(Buffer.from([c & 0xff])); return c; },
};
const wasi = {
  fd_write(fd, iovs, n, nwritten) {
    if (fd !== 1 && fd !== 2) return 8;
    let total = 0;
    for (let i = 0; i < n; i++) {
      const p = mem().getUint32(iovs + 8 * i, true), l = mem().getUint32(iovs + 8 * i + 4, true);
      out(fd, new Uint8Array(memory.buffer, p, l).slice());
      total += l;
    }
    mem().setUint32(nwritten, total, true);
    return 0;
  },
  proc_exit(code) { throw new Exit(code); },
  args_sizes_get(a, b) { mem().setUint32(a, 0, true); mem().setUint32(b, 0, true); return 0; },
  args_get() { return 0; },
  environ_sizes_get(a, b) { mem().setUint32(a, 0, true); mem().setUint32(b, 0, true); return 0; },
  environ_get() { return 0; },
  clock_time_get(id, prec, out) { mem().setBigUint64(out, 0n, true); return 0; },
  random_get(buf, len) { for (let i = 0; i < len; i++) mem().setUint8(buf + i, 0); return 0; },
  fd_close() { return 0; },
  fd_seek() { return 70; },
  fd_fdstat_get(fd, p) { mem().setUint8(p, 2); return 0; },
  fd_prestat_get() { return 8; },
  fd_prestat_dir_name() { return 8; },
  sched_yield() { return 0; },
};
function flush() {
  const all = Buffer.concat(chunks);
  let off = 0;
  while (off < all.length) off += fs.writeSync(1, all, off);
}
let status = 0;
try {
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), { env, wasi_snapshot_preview1: wasi });
  memory = instance.exports.memory;
  const e = instance.exports;
  let r;
  if (e._start) r = e._start();
  else if (e.main) r = e.main.length === 2 ? e.main(0, 0) : e.main();
  if (Array.isArray(r)) r = r[0];
  if (typeof r === 'bigint') status = Number(r & 0xffn);
  else status = r === undefined ? 0 : (r | 0) & 0xff;
} catch (e) {
  if (e instanceof Exit) {
    status = e.code & 0xff;
  } else {
    flush();
    console.error('trap: ' + e);
    process.exit(100);
  }
}
flush();
process.exitCode = status;
"#;

/// What a wasm module does in Node.js: stdout, and the status (`None` for a
/// trap).
pub fn run_node(node: &Path, dir: &TempDir, name: &str, wasm: &[u8]) -> (Vec<u8>, Option<i32>) {
    let harness = dir.path("harness.js");
    if !harness.exists() {
        std::fs::write(&harness, NODE_HARNESS).unwrap();
    }
    let file = dir.path(&format!("{name}.wasm"));
    std::fs::write(&file, wasm).unwrap();
    let out = Command::new(node).arg(&harness).arg(&file).output().unwrap();
    let code = out.status.code();
    if code == Some(100) {
        return (out.stdout, None);
    }
    (out.stdout, code)
}

/// Appends an unsigned LEB128 integer.
pub fn uleb(out: &mut Vec<u8>, mut x: u64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Appends a signed LEB128 integer.
pub fn sleb(out: &mut Vec<u8>, mut x: i64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if (x == 0 && b & 0x40 == 0) || (x == -1 && b & 0x40 != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

pub const I32: u8 = 0x7f;
pub const I64: u8 = 0x7e;
pub const F32: u8 = 0x7d;
pub const F64: u8 = 0x7c;
pub const FUNCREF: u8 = 0x70;
pub const EXTERNREF: u8 = 0x6f;

/// The code of a function, written instruction by instruction.
#[derive(Clone, Debug, Default)]
pub struct Code(pub Vec<u8>);

impl From<Vec<u8>> for Code {
    fn from(v: Vec<u8>) -> Code {
        Code(v)
    }
}

impl Code {
    pub fn new() -> Code {
        Code(vec![])
    }

    pub fn op(&mut self, b: u8) -> &mut Code {
        self.0.push(b);
        self
    }

    pub fn u(&mut self, x: u64) -> &mut Code {
        uleb(&mut self.0, x);
        self
    }

    pub fn i32(&mut self, x: i32) -> &mut Code {
        self.0.push(0x41);
        sleb(&mut self.0, x as i64);
        self
    }

    pub fn i64(&mut self, x: i64) -> &mut Code {
        self.0.push(0x42);
        sleb(&mut self.0, x);
        self
    }

    pub fn f32(&mut self, bits: u32) -> &mut Code {
        self.0.push(0x43);
        self.0.extend_from_slice(&bits.to_le_bytes());
        self
    }

    pub fn f64(&mut self, bits: u64) -> &mut Code {
        self.0.push(0x44);
        self.0.extend_from_slice(&bits.to_le_bytes());
        self
    }

    pub fn get(&mut self, l: u32) -> &mut Code {
        self.op(0x20).u(l as u64)
    }

    pub fn set(&mut self, l: u32) -> &mut Code {
        self.op(0x21).u(l as u64)
    }

    pub fn tee(&mut self, l: u32) -> &mut Code {
        self.op(0x22).u(l as u64)
    }

    pub fn call(&mut self, f: u32) -> &mut Code {
        self.op(0x10).u(f as u64)
    }

    /// A load or store with alignment 0 and an offset.
    pub fn mem(&mut self, op: u8, offset: u32) -> &mut Code {
        self.op(op).u(0).u(offset as u64)
    }

    /// A load or store with the log2 of an alignment and an offset.
    pub fn mem_aligned(&mut self, op: u8, align: u32, offset: u32) -> &mut Code {
        self.op(op).u(align as u64).u(offset as u64)
    }

    /// `block`, `loop` or `if` with a block type byte (0x40 for none).
    pub fn begin(&mut self, op: u8, bt: u8) -> &mut Code {
        self.op(op).op(bt)
    }

    pub fn end(&mut self) -> &mut Code {
        self.op(0x0b)
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// A module, built piece by piece.
#[derive(Default)]
pub struct Wasm {
    types: Vec<(Vec<u8>, Vec<u8>)>,
    imports: Vec<(String, String, u32)>,
    funcs: Vec<(u32, Vec<u8>, Vec<u8>)>,
    exports: Vec<(String, u8, u32)>,
    pub memory: Option<(u32, Option<u32>)>,
    pub table: Option<(u8, u32, Option<u32>)>,
    globals: Vec<(u8, bool, Vec<u8>)>,
    elems: Vec<Vec<u8>>,
    data: Vec<Vec<u8>>,
    pub start: Option<u32>,
    pub data_count: bool,
}

impl Wasm {
    pub fn new() -> Wasm {
        Wasm::default()
    }

    pub fn ty(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let t = (params.to_vec(), results.to_vec());
        if let Some(i) = self.types.iter().position(|x| *x == t) {
            return i as u32;
        }
        self.types.push(t);
        self.types.len() as u32 - 1
    }

    /// A type that is never shared, even with an equal one (for tests of
    /// the structural equality of signatures).
    pub fn ty_new(&mut self, params: &[u8], results: &[u8]) -> u32 {
        self.types.push((params.to_vec(), results.to_vec()));
        self.types.len() as u32 - 1
    }

    pub fn import(&mut self, module: &str, name: &str, params: &[u8], results: &[u8]) -> u32 {
        assert!(self.funcs.is_empty(), "imports come first");
        let t = self.ty(params, results);
        self.imports.push((module.into(), name.into(), t));
        self.imports.len() as u32 - 1
    }

    /// Defines a function; `locals` lists the type of each local after the
    /// parameters. Returns its index.
    pub fn func(&mut self, params: &[u8], results: &[u8], locals: &[u8], code: &Code) -> u32 {
        let t = self.ty(params, results);
        self.func_typed(t, locals, code)
    }

    pub fn func_typed(&mut self, t: u32, locals: &[u8], code: &Code) -> u32 {
        let mut l = vec![];
        uleb(&mut l, locals.len() as u64);
        for &x in locals {
            l.push(1);
            l.push(x);
        }
        let mut c = code.0.clone();
        c.push(0x0b);
        self.funcs.push((t, l, c));
        self.imports.len() as u32 + self.funcs.len() as u32 - 1
    }

    /// The index the next function defined will have.
    pub fn next_func(&self) -> u32 {
        (self.imports.len() + self.funcs.len()) as u32
    }

    pub fn export(&mut self, name: &str, func: u32) {
        self.exports.push((name.into(), 0, func));
    }

    pub fn export_memory(&mut self) {
        self.exports.push(("memory".into(), 2, 0));
    }

    pub fn global(&mut self, ty: u8, mutable: bool, init: &Code) -> u32 {
        let mut e = init.0.clone();
        e.push(0x0b);
        self.globals.push((ty, mutable, e));
        self.globals.len() as u32 - 1
    }

    /// An active element segment of functions in table 0.
    pub fn elem(&mut self, offset: i32, funcs: &[u32]) {
        let mut s = vec![0];
        Code::new().i32(offset).end().0.iter().for_each(|&b| s.push(b));
        uleb(&mut s, funcs.len() as u64);
        for &f in funcs {
            uleb(&mut s, f as u64);
        }
        self.elems.push(s);
    }

    /// An element segment in any encoding, written by the caller.
    pub fn elem_raw(&mut self, bytes: Vec<u8>) {
        self.elems.push(bytes);
    }

    /// An active data segment in memory 0.
    pub fn data(&mut self, offset: i32, bytes: &[u8]) {
        let mut s = vec![0];
        Code::new().i32(offset).end().0.iter().for_each(|&b| s.push(b));
        uleb(&mut s, bytes.len() as u64);
        s.extend_from_slice(bytes);
        self.data.push(s);
    }

    pub fn passive_data(&mut self, bytes: &[u8]) {
        let mut s = vec![1];
        uleb(&mut s, bytes.len() as u64);
        s.extend_from_slice(bytes);
        self.data.push(s);
    }

    pub fn finish(&self) -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        let section = |out: &mut Vec<u8>, id: u8, body: Vec<u8>| {
            out.push(id);
            uleb(out, body.len() as u64);
            out.extend_from_slice(&body);
        };
        let vec = |items: &[Vec<u8>]| {
            let mut s = vec![];
            uleb(&mut s, items.len() as u64);
            items.iter().for_each(|i| s.extend_from_slice(i));
            s
        };
        let name = |s: &mut Vec<u8>, n: &str| {
            uleb(s, n.len() as u64);
            s.extend_from_slice(n.as_bytes());
        };
        let types: Vec<Vec<u8>> = self
            .types
            .iter()
            .map(|(p, r)| {
                let mut s = vec![0x60];
                uleb(&mut s, p.len() as u64);
                s.extend_from_slice(p);
                uleb(&mut s, r.len() as u64);
                s.extend_from_slice(r);
                s
            })
            .collect();
        section(&mut out, 1, vec(&types));
        if !self.imports.is_empty() {
            let items: Vec<Vec<u8>> = self
                .imports
                .iter()
                .map(|(m, n, t)| {
                    let mut s = vec![];
                    name(&mut s, m);
                    name(&mut s, n);
                    s.push(0);
                    uleb(&mut s, *t as u64);
                    s
                })
                .collect();
            section(&mut out, 2, vec(&items));
        }
        let funcs: Vec<Vec<u8>> = self
            .funcs
            .iter()
            .map(|f| {
                let mut s = vec![];
                uleb(&mut s, f.0 as u64);
                s
            })
            .collect();
        section(&mut out, 3, vec(&funcs));
        if let Some((elem, min, max)) = self.table {
            let mut s = vec![1, elem, max.is_some() as u8];
            uleb(&mut s, min as u64);
            if let Some(m) = max {
                uleb(&mut s, m as u64);
            }
            section(&mut out, 4, s);
        }
        if let Some((min, max)) = self.memory {
            let mut s = vec![1, max.is_some() as u8];
            uleb(&mut s, min as u64);
            if let Some(m) = max {
                uleb(&mut s, m as u64);
            }
            section(&mut out, 5, s);
        }
        if !self.globals.is_empty() {
            let items: Vec<Vec<u8>> = self
                .globals
                .iter()
                .map(|(t, m, e)| {
                    let mut s = vec![*t, *m as u8];
                    s.extend_from_slice(e);
                    s
                })
                .collect();
            section(&mut out, 6, vec(&items));
        }
        if !self.exports.is_empty() {
            let items: Vec<Vec<u8>> = self
                .exports
                .iter()
                .map(|(n, k, i)| {
                    let mut s = vec![];
                    name(&mut s, n);
                    s.push(*k);
                    uleb(&mut s, *i as u64);
                    s
                })
                .collect();
            section(&mut out, 7, vec(&items));
        }
        if let Some(s) = self.start {
            let mut b = vec![];
            uleb(&mut b, s as u64);
            section(&mut out, 8, b);
        }
        if !self.elems.is_empty() {
            section(&mut out, 9, vec(&self.elems));
        }
        if self.data_count {
            let mut b = vec![];
            uleb(&mut b, self.data.len() as u64);
            section(&mut out, 12, b);
        }
        let bodies: Vec<Vec<u8>> = self
            .funcs
            .iter()
            .map(|(_, l, c)| {
                let mut s = vec![];
                uleb(&mut s, (l.len() + c.len()) as u64);
                s.extend_from_slice(l);
                s.extend_from_slice(c);
                s
            })
            .collect();
        section(&mut out, 10, vec(&bodies));
        if !self.data.is_empty() {
            section(&mut out, 11, vec(&self.data));
        }
        out
    }
}
