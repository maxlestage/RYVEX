//! Compiles programs of the IR to WebAssembly, runs them with Node.js, and
//! compares what they print and their exit status with the interpreter.
//!
//! The tests are skipped, with a message, when `node` cannot be found.

use ryvex_ir::{interp, parse, verify};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Runs a module in Node.js. `node harness.js run file.wasm` instantiates it
/// with the host functions, calls `main`, prints what the program wrote to
/// stdout and exits with its status (what `main` returned, or what it gave to
/// `exit`, modulo 256); a trap exits with 100. `node harness.js validate
/// file.wasm` exits with 0 if `WebAssembly.validate` accepts the binary.
const HARNESS: &str = r#"'use strict';
const fs = require('fs');
const [mode, file] = process.argv.slice(2);
const bytes = fs.readFileSync(file);
if (mode === 'validate') {
  const ok = WebAssembly.validate(bytes);
  if (!ok) {
    try { new WebAssembly.Module(bytes); } catch (e) { console.error(String(e)); }
  }
  process.exit(ok ? 0 : 1);
}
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
  putchar(c) { chunks.push(Buffer.from([c & 0xff])); return c; },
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

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-wasm-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The Node.js program, if there is one.
fn node() -> Option<PathBuf> {
    for candidate in ["node", "/opt/node22/bin/node"] {
        if Command::new(candidate).arg("--version").output().is_ok_and(|o| o.status.success()) {
            return Some(PathBuf::from(candidate));
        }
    }
    None
}

/// Writes the binary and the harness in `dir`, and runs the harness.
fn node_run(node: &Path, dir: &TempDir, mode: &str, wasm: &[u8]) -> Output {
    let file = dir.0.join("program.wasm");
    let harness = dir.0.join("harness.js");
    std::fs::write(&file, wasm).unwrap();
    std::fs::write(&harness, HARNESS).unwrap();
    Command::new(node).arg(&harness).arg(mode).arg(&file).output().unwrap()
}

/// Parses and verifies a program, then compiles it.
fn build(name: &str, text: &str) -> (ryvex_ir::Module, Vec<u8>) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let wasm = ryvex_wasm::compile_module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    (m, wasm)
}

/// Runs `main` with the interpreter, on a thread with room for deep recursion.
fn interpret(m: &ryvex_ir::Module) -> ryvex_ir::Result<interp::Outcome> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn_scoped(s, || interp::run(m, "main", &[], 50_000_000))
            .unwrap()
            .join()
            .unwrap()
    })
}

/// Runs a program in Node.js and with the interpreter: same output, same status.
fn check(name: &str, text: &str) {
    let Some(node) = node() else {
        eprintln!("{name}: node is not installed: skipped");
        return;
    };
    let (m, wasm) = build(name, text);
    let want = interpret(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let dir = TempDir::new(name);
    let valid = node_run(&node, &dir, "validate", &wasm);
    assert!(valid.status.success(), "{name}: invalid binary: {}", String::from_utf8_lossy(&valid.stderr));
    let out = node_run(&node, &dir, "run", &wasm);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&want.stdout),
        "{name}: stdout (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some((want.code & 0xff) as i32),
        "{name}: exit status (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A program the interpreter stops with an error must trap in WebAssembly.
fn check_trap(name: &str, text: &str) {
    let Some(node) = node() else {
        eprintln!("{name}: node is not installed: skipped");
        return;
    };
    let (m, wasm) = build(name, text);
    assert!(interpret(&m).is_err(), "{name}: the interpreter should stop");
    let dir = TempDir::new(name);
    let out = node_run(&node, &dir, "run", &wasm);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(100), "{name}: should trap ({err})");
    assert!(err.contains("RuntimeError"), "{name}: {err}");
}

/// `@put(i64)`: prints a signed integer and a new line.
const PUT: &str = r#"
fn @put(i64) {
b0:
  v0:i64 = param 0
  v1:ptr = slot 24, 1
  v2:i64 = iconst 0
  v3:i8 = icmp slt v0, v2
  v4:i64 = neg v0
  v5:i64 = select v3, v4, v0
  v6:i64 = bitcast v1
  v7:i64 = iconst 23
  v8:i64 = add v6, v7
  v9:ptr = bitcast v8
  v10:i8 = iconst 10
  store v10, v9
  v11:i64 = iconst 10
  v12:i64 = iconst 48
  v13:i64 = iconst 1
  jump b1
b1:
  v14:i64 = phi [b0: v5], [b1: v16]
  v15:i64 = phi [b0: v7], [b1: v20]
  v16:i64 = udiv v14, v11
  v17:i64 = urem v14, v11
  v18:i64 = add v17, v12
  v19:i8 = trunc v18
  v20:i64 = sub v15, v13
  v21:i64 = add v6, v20
  v22:ptr = bitcast v21
  store v19, v22
  v23:i8 = icmp ne v16, v2
  br v23, b1, b2
b2:
  br v3, b3, b4
b3:
  v24:i64 = sub v20, v13
  v25:i64 = add v6, v24
  v26:ptr = bitcast v25
  v27:i8 = iconst 45
  store v27, v26
  jump b4
b4:
  v28:i64 = phi [b2: v20], [b3: v24]
  v29:i64 = add v6, v28
  v30:ptr = bitcast v29
  v31:i64 = iconst 24
  v32:i64 = sub v31, v28
  v33:i32 = iconst 1
  v34:i64 = sys write(v33, v30, v32)
  ret
}
"#;

/// A program and `@put`.
fn with_put(text: &str) -> String {
    format!("{PUT}\n{text}")
}

#[test]
fn hello() {
    check(
        "hello",
        r#"
data @msg align 1 = "Hello from RYVEX wasm32\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 24
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = iconst 42
  ret v4
}
"#,
    );
}

/// The Swift convention is compiled for x86-64 only, and the requests to
/// the system other than `write` and `exit` have no host function.
#[test]
fn swift_convention_and_other_requests_are_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = ryvex_wasm::compile_module(&m).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
    let m = parse::module(include_str!("../../ryvex-ir/tests/system.ry-ir")).unwrap();
    let e = ryvex_wasm::compile_module(&m).unwrap_err();
    assert!(e.0.contains("has no host function in WebAssembly"), "{}", e.0);
}

/// A function that unwinds is compiled for Linux on x86-64, AArch64,
/// RISC-V 64, LoongArch64, PowerPC64, MIPS64, s390x, SPARC64, i686 and
/// ARMv7, for Windows on x86-64 and ARM64 and for macOS.
#[test]
fn unwinding_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/unwind.ry-ir")).unwrap();
    let e = ryvex_wasm::compile_module(&m).unwrap_err();
    assert!(
        e.0.contains(
            "unwinding is compiled for Linux on x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64, MIPS64, s390x, \
             SPARC64, i686 and ARMv7, for Windows on x86-64 and ARM64 and for macOS, not for WebAssembly"
        ),
        "{}",
        e.0
    );
}

#[test]
fn ir_sample() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
}

/// WebAssembly has no linker here: the definitions of the module are those
/// of the program, and a symbol that nothing defines is at the address 0.
#[test]
fn weak_symbols_and_other_names() {
    check(
        "weak",
        "extern weak @absent
export alias @other = @answer
alias @inside = @words+8
once data mut @words align 8 = \"\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x00\\x00\\x00\\x00\\x00\\x00\"

weak fn @answer() -> i64 {
b0:
  v0:i64 = iconst 40
  ret v0
}

export fn @main() -> i64 {
b0:
  v0:ptr = addr @absent
  v1:ptr = iconst 0
  v2:i8 = icmp ne v0, v1
  br v2, b1, b2
b1:
  v3:i64 = call @absent()
  ret v3
b2:
  v4:i64 = call @other()
  v5:ptr = addr @inside
  v6:i64 = load v5
  v7:i64 = add v4, v6
  ret v7
}
",
    );
}

#[test]
fn arithmetic() {
    check("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir"));
}

#[test]
fn loops_in_loops() {
    check(
        "loops",
        &with_put(
            r#"
; Two nested loops; the inner one also leaves early.
fn @nested(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 3
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b5: v20]
  v5:i64 = phi [b0: v1], [b5: v21]
  v6:i8 = icmp slt v4, v0
  br v6, b2, b6
b2:
  jump b3
b3:
  v7:i64 = phi [b2: v1], [b4: v12]
  v8:i64 = phi [b2: v5], [b4: v11]
  v9:i8 = icmp slt v7, v4
  br v9, b4, b5
b4:
  v10:i64 = mul v4, v7
  v11:i64 = add v8, v10
  v12:i64 = add v7, v2
  v13:i64 = mul v12, v12
  v14:i64 = mul v4, v3
  v15:i8 = icmp sgt v13, v14
  br v15, b5, b3
b5:
  v16:i64 = phi [b3: v8], [b4: v11]
  v20:i64 = add v4, v2
  v21:i64 = add v16, v4
  jump b1
b6:
  ret v5
}

; A loop with two back edges.
fn @collatz(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 2
  v4:i64 = iconst 3
  jump b1
b1:
  v5:i64 = phi [b0: v0], [b2: v12], [b3: v14]
  v6:i64 = phi [b0: v1], [b2: v10], [b3: v10]
  v7:i8 = icmp ugt v5, v2
  v10:i64 = add v6, v2
  br v7, b4, b5
b4:
  v8:i64 = and v5, v2
  v9:i8 = icmp eq v8, v1
  br v9, b2, b3
b2:
  v12:i64 = udiv v5, v3
  jump b1
b3:
  v13:i64 = mul v5, v4
  v14:i64 = add v13, v2
  jump b1
b5:
  ret v6
}

; Three levels: for i, for j, for k, counting the triples whose sum is odd.
fn @triple(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b6: v30]
  v4:i64 = phi [b0: v1], [b6: v20]
  v5:i8 = icmp ult v3, v0
  br v5, b2, b9
b2:
  jump b3
b3:
  v6:i64 = phi [b2: v1], [b7: v31]
  v7:i64 = phi [b2: v4], [b7: v21]
  v8:i8 = icmp ult v6, v3
  br v8, b4, b6
b4:
  jump b5
b5:
  v9:i64 = phi [b4: v1], [b8: v32]
  v10:i64 = phi [b4: v7], [b8: v22]
  v11:i8 = icmp ult v9, v6
  br v11, b8, b7
b8:
  v12:i64 = add v3, v6
  v13:i64 = add v12, v9
  v14:i64 = and v13, v2
  v22:i64 = add v10, v14
  v32:i64 = add v9, v2
  jump b5
b7:
  v21:i64 = copy v10
  v31:i64 = add v6, v2
  jump b3
b6:
  v20:i64 = copy v7
  v30:i64 = add v3, v2
  jump b1
b9:
  ret v4
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 10
  v1:i64 = call @nested(v0)
  call @put(v1)
  v2:i64 = iconst 40
  v3:i64 = call @nested(v2)
  call @put(v3)
  v4:i64 = iconst 27
  v5:i64 = call @collatz(v4)
  call @put(v5)
  v6:i64 = iconst 97
  v7:i64 = call @collatz(v6)
  call @put(v7)
  v8:i64 = iconst 12
  v9:i64 = call @triple(v8)
  call @put(v9)
  v10:i32 = trunc v9
  ret v10
}
"#,
        ),
    );
}

#[test]
fn irreducible_control_flow() {
    check(
        "irreducible",
        &with_put(
            r#"
; A cycle b1 <-> b2 entered at either block: no block dominates the other.
fn @irr(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 3
  v4:i64 = and v0, v2
  v5:i8 = icmp eq v4, v1
  br v5, b1, b2
b1:
  v6:i64 = phi [b0: v0], [b2: v12]
  v7:i64 = phi [b0: v1], [b2: v13]
  v8:i64 = sub v6, v3
  v9:i64 = add v7, v2
  v10:i8 = icmp sgt v8, v1
  br v10, b2, b3
b2:
  v11:i64 = phi [b0: v0], [b1: v8]
  v14:i64 = phi [b0: v1], [b1: v9]
  v12:i64 = sub v11, v2
  v13:i64 = add v14, v3
  v15:i8 = icmp sgt v12, v1
  br v15, b1, b3
b3:
  v16:i64 = phi [b1: v9], [b2: v13]
  v17:i64 = phi [b1: v8], [b2: v12]
  v18:i64 = iconst 1000
  v19:i64 = mul v16, v18
  v20:i64 = add v19, v17
  ret v20
}

; Irreducible, with a switch inside the cycle and a loop after it.
fn @irr2(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  v2:i32 = iconst 1
  v3:i32 = iconst 5
  v4:i8 = icmp ult v0, v3
  br v4, b1, b2
b1:
  v5:i32 = phi [b0: v0], [b2: v10], [b4: v12]
  v6:i32 = urem v5, v3
  switch v6, [0: b3, 1: b2, 2: b4], b3
b2:
  v7:i32 = phi [b0: v0], [b1: v5]
  v10:i32 = add v7, v3
  v11:i32 = iconst 50
  v20:i8 = icmp ugt v10, v11
  br v20, b3, b1
b4:
  v12:i32 = add v5, v2
  jump b1
b3:
  v13:i32 = phi [b1: v5], [b2: v10]
  jump b5
b5:
  v14:i32 = phi [b3: v13], [b5: v15]
  v15:i32 = sub v14, v2
  v16:i8 = icmp sgt v15, v3
  br v16, b5, b6
b6:
  ret v15
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 20
  v1:i64 = call @irr(v0)
  call @put(v1)
  v2:i64 = iconst 21
  v3:i64 = call @irr(v2)
  call @put(v3)
  v4:i64 = iconst 2
  v5:i64 = call @irr(v4)
  call @put(v5)
  v6:i32 = iconst 0
  jump b1
b1:
  v7:i32 = phi [b0: v6], [b1: v11]
  v8:i32 = call @irr2(v7)
  v9:i64 = zext v8
  call @put(v9)
  v10:i32 = iconst 1
  v11:i32 = add v7, v10
  v12:i32 = iconst 12
  v13:i8 = icmp slt v11, v12
  br v13, b1, b2
b2:
  ret v8
}
"#,
        ),
    );
}

#[test]
fn switch() {
    check(
        "switch",
        &with_put(
            r#"
; Dense cases, several cases to a block, the default also a case target.
fn @sw(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 100
  switch v0, [0: b1, 1: b2, 2: b1, 3: b3, 5: b4, 6: b2], b4
b1:
  v2:i32 = iconst 10
  jump b4
b2:
  v3:i32 = iconst 20
  jump b4
b3:
  v4:i32 = iconst 3
  ret v4
b4:
  v5:i32 = phi [b0: v1], [b1: v2], [b2: v3]
  v6:i32 = add v5, v0
  ret v6
}

; Sparse cases on an i8.
fn @sw8(i8) -> i8 {
b0:
  v0:i8 = param 0
  switch v0, [255: b1, 128: b2, 7: b3], b4
b1:
  v1:i8 = iconst 1
  ret v1
b2:
  v2:i8 = iconst 2
  ret v2
b3:
  v3:i8 = iconst 3
  ret v3
b4:
  ret v0
}

; Dense cases on an i64 away from zero.
fn @sw64(i64) -> i64 {
b0:
  v0:i64 = param 0
  switch v0, [1000000000000: b1, 1000000000001: b2, 1000000000003: b1], b3
b1:
  v1:i64 = iconst 1
  ret v1
b2:
  v2:i64 = iconst 2
  ret v2
b3:
  v3:i64 = iconst 3
  ret v3
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst -2
  jump b1
b1:
  v1:i32 = phi [b0: v0], [b1: v5]
  v2:i32 = call @sw(v1)
  v3:i64 = sext v2
  call @put(v3)
  v4:i32 = iconst 1
  v5:i32 = add v1, v4
  v6:i32 = iconst 10
  v7:i8 = icmp slt v5, v6
  br v7, b1, b2
b2:
  v10:i8 = iconst -1
  v11:i8 = call @sw8(v10)
  v12:i64 = sext v11
  call @put(v12)
  v13:i8 = iconst -128
  v14:i8 = call @sw8(v13)
  v15:i64 = sext v14
  call @put(v15)
  v16:i8 = iconst 7
  v17:i8 = call @sw8(v16)
  v18:i64 = sext v17
  call @put(v18)
  v19:i8 = iconst -9
  v20:i8 = call @sw8(v19)
  v21:i64 = sext v20
  call @put(v21)
  v30:i64 = iconst 999999999999
  jump b3
b3:
  v31:i64 = phi [b2: v30], [b3: v35]
  v32:i64 = call @sw64(v31)
  call @put(v32)
  v33:i64 = iconst 1
  v35:i64 = add v31, v33
  v36:i64 = iconst 1000000000005
  v37:i8 = icmp slt v35, v36
  br v37, b3, b4
b4:
  ret v2
}
"#,
        ),
    );
}

#[test]
fn recursion() {
    check(
        "recursion",
        &with_put(
            r#"
fn @ack(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i8 = icmp eq v0, v2
  br v4, b1, b2
b1:
  v5:i64 = add v1, v3
  ret v5
b2:
  v6:i64 = sub v0, v3
  v7:i8 = icmp eq v1, v2
  br v7, b3, b4
b3:
  v8:i64 = call @ack(v6, v3)
  ret v8
b4:
  v9:i64 = sub v1, v3
  v10:i64 = call @ack(v0, v9)
  v11:i64 = call @ack(v6, v10)
  ret v11
}

fn @is_even(i32) -> i8 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  v3:i8 = iconst 1
  ret v3
b2:
  v4:i32 = iconst 1
  v5:i32 = sub v0, v4
  v6:i8 = call @is_odd(v5)
  ret v6
}

fn @is_odd(i32) -> i8 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  v3:i8 = iconst 0
  ret v3
b2:
  v4:i32 = iconst 1
  v5:i32 = sub v0, v4
  v6:i8 = call @is_even(v5)
  ret v6
}

fn @sum_to(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  ret v1
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @sum_to(v4)
  v6:i64 = add v5, v0
  ret v6
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 2
  v1:i64 = iconst 3
  v2:i64 = call @ack(v0, v1)
  call @put(v2)
  v3:i32 = iconst 1001
  v4:i8 = call @is_even(v3)
  v5:i64 = zext v4
  call @put(v5)
  v6:i32 = iconst 2000
  v7:i8 = call @is_even(v6)
  v8:i64 = zext v7
  call @put(v8)
  v9:i64 = iconst 3000
  v10:i64 = call @sum_to(v9)
  call @put(v10)
  v11:i32 = trunc v2
  ret v11
}
"#,
        ),
    );
}

#[test]
fn indirect_calls() {
    check(
        "call_ind",
        &with_put(
            r#"
data mut @ops align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @add2, 8: @sub2, 16: @mul2 }

fn @add2(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = add v0, v1
  ret v2
}

fn @sub2(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sub v0, v1
  ret v2
}

fn @mul2(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = mul v0, v1
  ret v2
}

; Calls a function given by address, twice.
fn @twice(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = call_ind v0(v1, v1)
  v3:i64 = call_ind v0(v2, v1)
  ret v3
}

fn @show(i64) {
b0:
  v0:i64 = param 0
  call @put(v0)
  ret
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @ops
  v1:i64 = bitcast v0
  v2:i64 = iconst 0
  v3:i64 = iconst 7
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b1: v9]
  v5:i64 = add v1, v4
  v6:ptr = bitcast v5
  v7:ptr = load v6
  v8:i64 = call_ind v7(v3, v4)
  call @put(v8)
  v10:i64 = iconst 8
  v9:i64 = add v4, v10
  v11:i64 = iconst 24
  v12:i8 = icmp ult v9, v11
  br v12, b1, b2
b2:
  v13:ptr = addr @mul2
  v14:i64 = call @twice(v13, v3)
  call @put(v14)
  v15:ptr = load v0+8
  v16:i64 = call @twice(v15, v3)
  call @put(v16)
  v17:ptr = addr @show
  v18:i64 = iconst -12345
  call_ind v17(v18)
  ; the table holds addresses that can be rewritten
  store v13, v0
  v19:ptr = load v0
  v20:i64 = call_ind v19(v3, v3)
  call @put(v20)
  v21:i32 = trunc v14
  ret v21
}
"#,
        ),
    );
}

/// Calls through a pointer that take no result, to functions that give
/// one, several or none: a `call_indirect` of the callee's signature would
/// trap; the second table holds functions that drop the results.
#[test]
fn indirect_calls_without_a_result() {
    check(
        "call_ind_void",
        &with_put(
            r#"
data mut @total align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00"
data mut @fns align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @bump, 8: @halves }

; Adds its argument to @total and gives the new total.
fn @bump(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @total
  v2:i64 = load v1
  v3:i64 = add v2, v0
  store v3, v1
  ret v3
}

; Three results: an f64, an i32 and an i8.
fn @halves(i64) -> (f64, i32, i8) {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 100
  v2:i64 = call @bump(v1)
  v3:f64 = sitofp v0
  v4:i32 = trunc v0
  v5:i8 = iconst 1
  retx 1, v4
  retx 2, v5
  ret v3
}

fn @scale(i32, f32) -> f32 {
b0:
  v0:i32 = param 0
  v1:f32 = param 1
  v2:i64 = sext v0
  v3:i64 = call @bump(v2)
  v4:f32 = fadd v1, v1
  ret v4
}

fn @quiet(i64) {
b0:
  v0:i64 = param 0
  v1:i64 = call @bump(v0)
  ret
}

; Never called through a pointer.
fn @direct() -> i64 {
b0:
  v0:i64 = iconst 2
  ret v0
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @fns
  v1:ptr = load v0
  v2:ptr = load v0+8
  v3:ptr = addr @scale
  v4:ptr = addr @quiet
  v5:i64 = iconst 5
  call_ind v1(v5)
  call_ind v2(v5)
  v6:i32 = iconst 7
  v7:f32 = fconst 1.5
  call_ind v3(v6, v7)
  v8:i64 = iconst 1000
  call_ind v4(v8)
  ; The same functions with their results.
  v9:i64 = call_ind v1(v5)
  call @put(v9)
  v10:f64 = call_ind v2(v5)
  v11:i32 = result v10, 1
  v12:i64 = fptosi v10
  call @put(v12)
  v13:i64 = sext v11
  call @put(v13)
  v14:f32 = call_ind v3(v6, v7)
  v15:i64 = fptosi v14
  call @put(v15)
  v16:i64 = call @direct()
  call @put(v16)
  v17:ptr = addr @total
  v18:i64 = load v17
  call @put(v18)
  v19:i32 = trunc v18
  ret v19
}
"#,
        ),
    );
}

#[test]
fn slots_in_recursion() {
    check(
        "slots",
        &with_put(
            r#"
; Each call keeps its argument in its frame across the recursive call.
fn @deep(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  store v0, v1
  v2:i64 = iconst 0
  v3:i8 = icmp eq v0, v2
  br v3, b1, b2
b1:
  ret v2
b2:
  v4:i64 = iconst 1
  v5:i64 = sub v0, v4
  v6:i64 = call @deep(v5)
  v7:i64 = load v1
  v8:i64 = add v6, v7
  store v8, v1+8
  v9:i64 = load v1+8
  ret v9
}

; A frame with two slots, one aligned to 64, and three returns.
fn @leaf(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 40, 8
  v2:ptr = slot 8, 64
  v3:i64 = bitcast v2
  v4:i64 = iconst 63
  v5:i64 = and v3, v4
  store v0, v1+32
  v6:i64 = load v1+32
  v7:i64 = iconst 3
  v8:i64 = urem v6, v7
  switch v8, [0: b1, 1: b2], b3
b1:
  ret v5
b2:
  v9:i64 = load v1
  ret v9
b3:
  v10:i64 = add v6, v5
  ret v10
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 2000
  v1:i64 = call @deep(v0)
  call @put(v1)
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 100000
  jump b1
b1:
  ; 100000 calls: a frame not given back would overflow the stack
  v5:i64 = phi [b0: v2], [b1: v8]
  v6:i64 = phi [b0: v2], [b1: v9]
  v7:i64 = call @leaf(v5)
  v8:i64 = add v5, v3
  v9:i64 = add v6, v7
  v10:i8 = icmp ult v8, v4
  br v10, b1, b2
b2:
  call @put(v9)
  v11:i64 = call @deep(v0)
  call @put(v11)
  v12:i32 = trunc v11
  ret v12
}
"#,
        ),
    );
}

#[test]
fn narrow_integers_and_conversions() {
    check(
        "narrow",
        &(with_put(
            r#"
fn @show16(i16) {
b0:
  v0:i16 = param 0
  v1:i64 = sext v0
  call @put(v1)
  ret
}

export fn @main() -> i32 {
b0:
  v0:i16 = iconst 300
  v1:i16 = mul v0, v0
  call @show16(v1)
  v2:i8 = iconst -128
  v3:i8 = iconst 9
  v4:i8 = ashr v2, v3
  v5:i16 = sext v4
  call @show16(v5)
  v6:i16 = iconst -30000
  v7:i16 = iconst 7
  v8:i16 = sdiv v6, v7
  call @show16(v8)
  v9:i16 = srem v6, v7
  call @show16(v9)
  v10:i16 = udiv v6, v7
  v11:i64 = zext v10
  call @put(v11)
  v12:i32 = iconst -7
  v13:i32 = iconst 3
  v14:i32 = srem v12, v13
  v15:i64 = sext v14
  call @put(v15)
  v16:i16 = neg v7
  call @show16(v16)
  v17:i8 = not v3
  v18:i64 = zext v17
  call @put(v18)
  v19:i16 = shl v7, v0
  call @show16(v19)
  v20:i16 = lshr v6, v7
  call @show16(v20)
  v21:f32 = fconst 1.0
  v22:f32 = fconst 3.0
  v23:f32 = fdiv v21, v22
  v24:f64 = fpext v23
  v25:f64 = fconst 1000000.0
  v26:f64 = fmul v24, v25
  v27:i64 = fptosi v26
  call @put(v27)
  v28:f64 = fconst -10000000000.0
  v29:i16 = fptosi v28
  call @show16(v29)
  v30:f64 = fconst 70000.0
  v31:i16 = fptoui v30
  v32:i64 = zext v31
  call @put(v32)
  v33:f64 = fconst -3.0
  v34:i8 = fptoui v33
  v35:i64 = zext v34
  call @put(v35)
  v36:f32 = fconst 100.75
  v37:i8 = fptosi v36
  v38:i64 = sext v37
  call @put(v38)
  v39:f32 = fneg v36
  v40:i8 = fptosi v39
  v41:i64 = sext v40
  call @put(v41)
  v42:i8 = iconst -5
  v43:f64 = sitofp v42
  v44:f64 = uitofp v42
  v45:f64 = fadd v43, v44
  v46:i64 = fptosi v45
  call @put(v46)
  v47:i64 = bitcast v45
  v48:i64 = iconst 52
  v49:i64 = lshr v47, v48
  call @put(v49)
"#,
        ) + NARROW_TAIL),
    );
}

/// The end of the `main` of the `narrow` program: memory of every width, negative offsets,
/// selects on wide conditions, float comparisons and rounding.
const NARROW_TAIL: &str = r#"  v50:f32 = fptrunc v45
  v51:f64 = fpext v50
  v52:i64 = fptosi v51
  call @put(v52)
  v53:ptr = slot 32, 8
  v54:i64 = bitcast v53
  v55:i64 = iconst 16
  v56:i64 = add v54, v55
  v57:ptr = bitcast v56
  v58:i16 = iconst 65535
  store v58, v57-2
  v59:i8 = load v57-1
  v60:i64 = zext v59
  call @put(v60)
  v61:i32 = load v57-4
  v62:i64 = zext v61
  call @put(v62)
  store v53, v57
  v63:ptr = load v57
  v64:i8 = icmp eq v63, v53
  v65:i64 = zext v64
  call @put(v65)
  store v50, v53
  v66:f32 = load v53
  v67:i32 = bitcast v66
  v68:i64 = zext v67
  call @put(v68)
  v69:i64 = iconst 4294967296
  v70:i64 = iconst 11
  v71:i64 = iconst 22
  v72:i64 = select v69, v70, v71
  call @put(v72)
  v73:i64 = iconst -1
  v74:f32 = uitofp v73
  v75:f64 = fpext v74
  v76:i64 = fptoui v75
  call @put(v76)
  v77:i16 = iconst 40000
  v78:i16 = iconst 1
  v79:i8 = icmp slt v77, v78
  v80:i8 = icmp ult v77, v78
  v81:i64 = zext v79
  v82:i64 = zext v80
  call @put(v81)
  call @put(v82)
  v83:i64 = sext v77
  call @put(v83)
  v84:i32 = zext v77
  v85:i64 = sext v84
  call @put(v85)
  v86:f64 = fconst 0.0
  v87:f64 = fdiv v86, v86
  v88:i16 = fptosi v87
  call @show16(v88)
  v89:i8 = fcmp ole v87, v87
  v90:i8 = fcmp oge v45, v86
  v91:i8 = add v89, v90
  v92:i64 = zext v91
  call @put(v92)
  v93:i32 = iconst 7
  ret v93
}
"#;

#[test]
fn several_results() {
    check(
        "pairs",
        r#"
fn @divmod(i64, i64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sdiv v0, v1
  v3:i64 = srem v0, v1
  retx 1, v3
  ret v2
}

fn @mixed(f64) -> (i64, f64) {
b0:
  v0:f64 = param 0
  v1:i64 = fptosi v0
  v2:f64 = fadd v0, v0
  retx 1, v2
  ret v1
}

fn @three(i32) -> (i32, i8, f32) {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  v3:i32 = neg v0
  v4:f32 = fconst 0.5
  retx 2, v4
  retx 1, v2
  ret v3
b2:
  v5:f32 = fconst 1.5
  retx 1, v2
  retx 2, v5
  ret v0
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 47
  v1:i64 = iconst 10
  v2:i64 = call @divmod(v0, v1)
  v3:i64 = result v2, 1
  v4:i64 = iconst 100
  v5:i64 = mul v2, v4
  v6:i64 = add v5, v3
  v7:f64 = fconst 2.5
  v8:i64 = call @mixed(v7)
  v9:f64 = result v8, 1
  v10:i64 = fptosi v9
  v11:i64 = add v6, v10
  v12:i64 = add v11, v8
  v13:ptr = addr @divmod
  v14:i64 = iconst 9
  v15:i64 = call_ind v13(v1, v14)
  v16:i64 = result v15, 1
  v17:i64 = add v12, v16
  v18:i32 = iconst -6
  v19:i32 = call @three(v18)
  v20:i8 = result v19, 1
  v21:f32 = result v19, 2
  v22:f32 = fconst 4.0
  v23:f32 = fmul v21, v22
  v24:i64 = fptosi v23
  v25:i64 = zext v20
  v26:i64 = sext v19
  v27:i64 = add v17, v24
  v28:i64 = add v27, v25
  v29:i64 = add v28, v26
  ret v29
}
"#,
    );
}

#[test]
fn exit_from_a_nested_call() {
    check(
        "exit",
        &with_put(
            r#"
fn @stop(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 5
  call @put(v0)
  v1:i32 = iconst 300
  call @stop(v1)
  v2:i32 = iconst 1
  ret v2
}
"#,
        ),
    );
}

#[test]
fn traps() {
    check_trap(
        "div_zero",
        r#"
export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:i32 = iconst 0
  v2:i32 = sdiv v0, v1
  ret v2
}
"#,
    );
    check_trap(
        "srem_overflow",
        r#"
export fn @main() -> i32 {
b0:
  v0:i32 = iconst -2147483648
  v1:i32 = iconst -1
  v2:i32 = srem v0, v1
  ret v2
}
"#,
    );
    check_trap(
        "sdiv8_overflow",
        r#"
export fn @main() -> i32 {
b0:
  v0:i8 = iconst -128
  v1:i8 = iconst -1
  v2:i8 = sdiv v0, v1
  v3:i32 = zext v2
  ret v3
}
"#,
    );
    check_trap(
        "trap",
        r#"
export fn @main() -> i32 {
b0:
  trap
}
"#,
    );
}

/// Every program above gives a binary `WebAssembly.validate` accepts, and an
/// undefined function becomes an import.
#[test]
fn binaries_validate() {
    let Some(node) = node() else {
        eprintln!("node is not installed: skipped");
        return;
    };
    let text = with_put(
        r#"
export fn @main() -> i32 {
b0:
  v0:i64 = iconst 16
  v1:ptr = call @malloc(v0)
  v2:i64 = iconst 3
  store v2, v1
  v3:ptr = addr @put
  call_ind v3(v2)
  v4:i32 = iconst 65
  v5:i32 = call @putchar(v4)
  ret v5
}
"#,
    );
    let (_, wasm) = build("imports", &text);
    let dir = TempDir::new("validate");
    let out = node_run(&node, &dir, "validate", &wasm);
    assert!(out.status.success(), "invalid binary: {}", String::from_utf8_lossy(&out.stderr));
    // A binary that is not one is refused: the check checks.
    let out = node_run(&node, &dir, "validate", &wasm[..wasm.len() / 2]);
    assert!(!out.status.success());
}

/// Programs `ryvex-fuzz` found compiled wrong, reduced: each file of
/// `tests/regressions` says what went wrong.
#[test]
fn regressions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    assert!(!files.is_empty());
    for file in files {
        let name = file.file_stem().unwrap().to_string_lossy().into_owned();
        check(&name, &std::fs::read_to_string(&file).unwrap());
    }
}

/// `ctz`, `clz` and `bswap` on edge values and in a loop.
#[test]
fn operations_on_bits() {
    check("bits", include_str!("../../ryvex-ir/tests/bits.ry-ir"));
}

/// The roundings of floats to integers on edge values, of `f64` and `f32`,
/// scalar and in vectors, and the bits of floats put together as
/// `copysign` and `fabs` are written.
#[test]
fn roundings_of_floats() {
    check("roundings", include_str!("../../ryvex-ir/tests/roundings.ry-ir"));
}

/// The multiplication-additions of floats: WebAssembly has no fused one, so
/// that `fma` and `fmaf` are those of RYVEX's runtime, in the module (none
/// imported), rounded once as the interpreter computes them, and `fmuladd`
/// is a multiplication then an addition, which runs as the interpreter
/// computes it.
#[test]
fn multiplication_additions_in_the_module() {
    let text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let (_, wasm) = build("fma", text);
    let named = |s: &[u8]| wasm.windows(s.len()).any(|w| w == s);
    assert!(!named(b"\x03env\x03fma\x00") && !named(b"\x03env\x04fmaf\x00"));
    check("fma", text);
    let fmuladd: String = text.lines().map(|l| l.replace(" = fma v", " = fmuladd v") + "\n").collect();
    check("fmuladd", &fmuladd);
    // Of vectors, lane by lane.
    check("fma-vectors", include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir"));
}
