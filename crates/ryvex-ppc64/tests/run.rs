//! Compiles programs of the IR to executables, as they are and optimized,
//! runs them under `qemu-ppc64le`, and compares with the interpreter.

use ryvex_ir::{Module, interp, parse, verify};
use ryvex_opt::Level;
use std::fmt::Write;
use std::path::PathBuf;
use std::process::Command;

const QEMU: &str = "qemu-ppc64le";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-ppc64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have_qemu() -> bool {
    let ok = Command::new(QEMU).arg("-version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {QEMU}: skipped");
    }
    ok
}

/// Writes an executable in a directory of its own and runs it under qemu.
fn run_exe(name: &str, exe: &[u8]) -> std::process::Output {
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(QEMU).arg(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// Compiles a module as `compile` says and compares its run with `want`.
fn check_exe(name: &str, m: &Module, want: &interp::Outcome, compile: impl Fn(&Module) -> Vec<u8>) {
    let exe = compile(m);
    if !have_qemu() {
        return;
    }
    let out = run_exe(name, &exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
}

fn compile(name: &str, m: &Module) -> Vec<u8> {
    ryvex_ppc64::compile_executable(m).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Runs a program as it is written.
fn check_plain(name: &str, text: &str) -> (Module, interp::Outcome) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
    check_exe(name, &m, &want, |m| compile(name, m));
    (m, want)
}

/// Runs a program as it is written, then optimized at O2.
fn check(name: &str, text: &str) {
    let (mut m, want) = check_plain(name, text);
    ryvex_opt::optimize(&mut m, Level::O2);
    let name = format!("{name}-O2");
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    check_exe(&name, &m, &want, |m| compile(&name, m));
}

/// `@print(i64)`: a signed integer in decimal and a new line.
const PRINT: &str = r#"
data @nl align 1 = "\n"
data @minus align 1 = "-"

fn @print(i64) {
b0:
  v0:i64 = param 0
  v1:ptr = slot 32, 8
  v2:i64 = iconst 0
  v3:i8 = icmp slt v0, v2
  br v3, b1, b2
b1:
  v4:ptr = addr @minus
  v5:i32 = iconst 1
  v6:i64 = iconst 1
  v7:i64 = sys write(v5, v4, v6)
  jump b2
b2:
  v9:i64 = neg v0
  v8:i64 = select v3, v9, v0
  v10:i64 = iconst 32
  v11:i64 = iconst 10
  v12:i64 = iconst 48
  v13:i64 = iconst 1
  v14:i64 = bitcast v1
  jump b3
b3:
  v15:i64 = phi [b2: v8], [b3: v17]
  v16:i64 = phi [b2: v10], [b3: v18]
  v17:i64 = udiv v15, v11
  v19:i64 = urem v15, v11
  v20:i64 = add v19, v12
  v21:i8 = trunc v20
  v18:i64 = sub v16, v13
  v22:i64 = add v14, v18
  v23:ptr = bitcast v22
  store v21, v23
  v24:i8 = icmp ne v17, v2
  br v24, b3, b4
b4:
  v25:i64 = add v14, v18
  v26:ptr = bitcast v25
  v27:i64 = sub v10, v18
  v28:i32 = iconst 1
  v29:i64 = sys write(v28, v26, v27)
  v30:ptr = addr @nl
  v31:i64 = sys write(v28, v30, v13)
  ret
}
"#;

/// Writes the body of a function line by line, numbering values.
struct Gen {
    text: String,
    next: u32,
}

impl Gen {
    fn new() -> Gen {
        Gen { text: String::new(), next: 0 }
    }

    /// `vN:ty = rhs`, giving vN.
    fn val(&mut self, ty: &str, rhs: &str) -> String {
        let v = format!("v{}", self.next);
        self.next += 1;
        writeln!(self.text, "  {v}:{ty} = {rhs}").unwrap();
        v
    }

    /// A float constant; for `f32`, the `f64` rounded by `fptrunc`.
    fn fconst(&mut self, ty: &str, x: &str) -> String {
        let d = self.val("f64", &format!("fconst {x}"));
        if ty == "f32" { self.val("f32", &format!("fptrunc {d}")) } else { d }
    }

    fn line(&mut self, s: &str) {
        writeln!(self.text, "  {s}").unwrap();
    }

    fn label(&mut self, s: &str) {
        writeln!(self.text, "{s}:").unwrap();
    }

    /// Prints an integer value of type `ty`, sign- then zero-extended.
    fn print(&mut self, ty: &str, v: &str) {
        if ty == "i64" {
            self.line(&format!("call @print({v})"));
        } else {
            let s = self.val("i64", &format!("sext {v}"));
            self.line(&format!("call @print({s})"));
            let z = self.val("i64", &format!("zext {v}"));
            self.line(&format!("call @print({z})"));
        }
    }
}

#[test]
fn hello() {
    check(
        "hello",
        r#"
data @msg align 1 = "Hello from RYVEX ppc64le\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 29
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = iconst 42
  ret v4
}
"#,
    );
}

#[test]
fn ir_sample() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
}

/// Zeros that no file holds, relative addresses in data, square roots and
/// the requests to the system besides `write` and `exit`.
#[test]
fn reserved_zeros_relative_addresses_and_the_system() {
    let text = include_str!("../../ryvex-ir/tests/system.ry-ir");
    let m = parse::module(text).unwrap();
    let exe = ryvex_ppc64::compile_executable(&m).unwrap();
    assert!(exe.len() < 128 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
    check("system", text);
}

/// The Swift convention is compiled for x86-64 only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = ryvex_ppc64::compile_executable(&m).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
}

/// A function that unwinds is compiled for x86-64, AArch64 and RISC-V Linux.
#[test]
fn unwinding_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/unwind.ry-ir")).unwrap();
    let e = ryvex_ppc64::compile_executable(&m).unwrap_err();
    assert!(e.0.contains("unwinding is compiled for x86-64, AArch64 and RISC-V Linux, not for PowerPC"), "{}", e.0);
}

#[test]
fn arithmetic() {
    check("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir"));
}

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
  ret v12
}
"#,
    );
}

const INT_TYPES: [(&str, u32); 4] = [("i8", 8), ("i16", 16), ("i32", 32), ("i64", 64)];
const BIN_OPS: [&str; 12] = ["add", "sub", "mul", "sdiv", "udiv", "srem", "urem", "and", "or", "xor", "shl", "lshr"];
const CONDS: [&str; 10] = ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"];

/// Every integer operation and comparison at every width, on registers (in a
/// function of two parameters) and on immediates (constants in `main`).
#[test]
fn integers_of_every_width() {
    let samples: [i64; 8] = [0, 1, -1, 7, -100, 300, 70000, -3_000_000_000];
    let mut text = String::from(PRINT);
    for (ty, _) in INT_TYPES {
        let mut g = Gen::new();
        let a = g.val(ty, "param 0");
        let b = g.val(ty, "param 1");
        for op in BIN_OPS.iter().chain(&["ashr"]) {
            let r = g.val(ty, &format!("{op} {a}, {b}"));
            g.print(ty, &r);
        }
        for c in CONDS {
            let r = g.val("i8", &format!("icmp {c} {a}, {b}"));
            let s = g.val(ty, &format!("select {r}, {a}, {b}"));
            g.print(ty, &s);
            g.print("i8", &r);
        }
        for op in ["neg", "not"] {
            let r = g.val(ty, &format!("{op} {a}"));
            g.print(ty, &r);
        }
        g.line("ret");
        writeln!(text, "fn @ops_{ty}({ty}, {ty}) {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    for (ty, bits) in INT_TYPES {
        let fits = |x: i64| bits == 64 || (x >> (bits - 1)) == 0 || (x >> (bits - 1)) == -1;
        for &x in &samples {
            for &y in &samples {
                if y == 0 || !fits(x) || !fits(y) {
                    continue;
                }
                let min = if bits == 64 { i64::MIN } else { -(1i64 << (bits - 1)) };
                if x == min && y == -1 {
                    continue;
                }
                let va = g.val(ty, &format!("iconst {x}"));
                let vb = g.val(ty, &format!("iconst {y}"));
                g.line(&format!("call @ops_{ty}({va}, {vb})"));
                // With a constant second operand: the immediate forms.
                for op in BIN_OPS.iter().chain(&["ashr"]) {
                    let r = g.val(ty, &format!("{op} {va}, {vb}"));
                    g.print(ty, &r);
                }
                for c in CONDS {
                    let r = g.val("i8", &format!("icmp {c} {va}, {vb}"));
                    g.print("i8", &r);
                }
            }
        }
    }
    let ret = g.val("i32", "iconst 3");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check("widths", &text);
}

/// Conversions between every pair of types, through registers.
#[test]
fn conversions() {
    let mut text = String::from(PRINT);
    let ints = ["i8", "i16", "i32", "i64"];
    // Integer to integer and to float.
    for (i, from) in ints.iter().enumerate() {
        let mut g = Gen::new();
        let x = g.val(from, "param 0");
        for to in &ints[i + 1..] {
            let z = g.val(to, &format!("zext {x}"));
            g.print(to, &z);
            let s = g.val(to, &format!("sext {x}"));
            g.print(to, &s);
        }
        for to in &ints[..i] {
            let t = g.val(to, &format!("trunc {x}"));
            g.print(to, &t);
        }
        for f in ["f32", "f64"] {
            for op in ["sitofp", "uitofp"] {
                let c = g.val(f, &format!("{op} {x}"));
                let (bits_ty, bits) = if f == "f32" {
                    ("i32", g.val("i32", &format!("bitcast {c}")))
                } else {
                    ("i64", g.val("i64", &format!("bitcast {c}")))
                };
                g.print(bits_ty, &bits);
            }
        }
        g.line("ret");
        writeln!(text, "fn @from_{from}({from}) {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    // Float to integer, saturating.
    for f in ["f32", "f64"] {
        let mut g = Gen::new();
        let x = g.val(f, "param 0");
        for to in ints {
            for op in ["fptosi", "fptoui"] {
                let c = g.val(to, &format!("{op} {x}"));
                g.print(to, &c);
            }
        }
        let other = if f == "f32" { "f64" } else { "f32" };
        let op = if f == "f32" { "fpext" } else { "fptrunc" };
        let y = g.val(other, &format!("{op} {x}"));
        let z = g.val("i64", &format!("fptosi {y}"));
        g.print("i64", &z);
        g.line("ret");
        writeln!(text, "fn @to_int_{f}({f}) {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    for x in [0i64, 1, -1, 127, 128, -129, 255, 256, 32767, -32768, 65535, 2147483647, -2147483648, 4294967295] {
        for (ty, bits) in INT_TYPES {
            if bits == 64 || (x >> (bits - 1)) == 0 || (x >> (bits - 1)) == -1 || (bits < 64 && x >> bits == 0) {
                let v = g.val(ty, &format!("iconst {x}"));
                g.line(&format!("call @from_{ty}({v})"));
            }
        }
    }
    let v = g.val("i64", "iconst -9223372036854775808");
    g.line(&format!("call @from_i64({v})"));
    let v = g.val("i64", "iconst 9223372036854775807");
    g.line(&format!("call @from_i64({v})"));
    let floats = [
        "0.0",
        "-0.0",
        "0.5",
        "-0.5",
        "1.0",
        "-1.0",
        "127.9",
        "128.0",
        "-128.5",
        "-129.0",
        "200.7",
        "255.5",
        "256.0",
        "-7.9",
        "32767.5",
        "40000.0",
        "65535.9",
        "70000.0",
        "-40000.0",
        "2147483647.0",
        "3000000000.0",
        "-3000000000.0",
        "5000000000.0",
        "1e19",
        "-1e19",
        "1.8e19",
        "9.3e18",
        "1e300",
        "-1e300",
        "inf",
        "-inf",
    ];
    for x in floats {
        for f in ["f32", "f64"] {
            let v = g.fconst(f, x);
            g.line(&format!("call @to_int_{f}({v})"));
        }
    }
    for f in ["f32", "f64"] {
        let n = g.fconst(f, "NaN");
        g.line(&format!("call @to_int_{f}({n})"));
    }
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check("conversions", &text);
}

/// Float arithmetic and comparisons, NaN included (printed through
/// comparisons only: the bits of a NaN differ between machines).
#[test]
fn floats() {
    let mut text = String::from(PRINT);
    for f in ["f32", "f64"] {
        let ity = if f == "f32" { "i32" } else { "i64" };
        let mut g = Gen::new();
        let a = g.val(f, "param 0");
        let b = g.val(f, "param 1");
        let c = g.val("i8", &format!("fcmp oeq {a}, {a}"));
        let d = g.val("i8", &format!("fcmp oeq {b}, {b}"));
        let both = g.val("i8", &format!("and {c}, {d}"));
        for op in ["fadd", "fsub", "fmul", "fdiv"] {
            let r = g.val(f, &format!("{op} {a}, {b}"));
            let ok = g.val("i8", &format!("fcmp oeq {r}, {r}"));
            let bits = g.val(ity, &format!("bitcast {r}"));
            let zero = g.val(ity, "iconst 0");
            // NaN results print as 0, and a flag.
            let shown = g.val(ity, &format!("select {ok}, {bits}, {zero}"));
            g.print(ity, &shown);
            g.print("i8", &ok);
        }
        let n = g.val(f, &format!("fneg {a}"));
        let nbits = g.val(ity, &format!("bitcast {n}"));
        let zero = g.val(ity, "iconst 0");
        let shown = g.val(ity, &format!("select {c}, {nbits}, {zero}"));
        g.print(ity, &shown);
        for cond in ["oeq", "une", "olt", "ole", "ogt", "oge"] {
            let r = g.val("i8", &format!("fcmp {cond} {a}, {b}"));
            g.print("i8", &r);
            let s = g.val(f, &format!("select {r}, {a}, {b}"));
            let ok = g.val("i8", &format!("fcmp oeq {s}, {s}"));
            let sb = g.val(ity, &format!("bitcast {s}"));
            let shown = g.val(ity, &format!("select {ok}, {sb}, {zero}"));
            g.print(ity, &shown);
        }
        g.print("i8", &both);
        g.line("ret");
        writeln!(text, "fn @float_{f}({f}, {f}) {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    let values = ["0.0", "-0.0", "1.5", "-2.25", "3.0", "1e10", "-7.125", "0.1", "inf", "-inf", "NaN"];
    for x in values {
        for y in values {
            for f in ["f32", "f64"] {
                let a = g.fconst(f, x);
                let b = g.fconst(f, y);
                g.line(&format!("call @float_{f}({a}, {b})"));
            }
        }
    }
    let ret = g.val("i32", "iconst 1");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check("floats", &text);
}

/// Many values alive at once, across calls: spills of both classes.
#[test]
fn heavy_spilling() {
    let mut text = String::from(PRINT);
    text.push_str("fn @id(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}\n");
    let mut g = Gen::new();
    let n = g.val("i64", "param 0");
    let x = g.val("f64", "param 1");
    let w = g.val("i32", "param 2");
    let mut ints = vec![];
    let mut floats = vec![];
    let mut words = vec![];
    for i in 1..=40 {
        let k = g.val("i64", &format!("iconst {}", i * 7919));
        let m = g.val("i64", &format!("mul {n}, {k}"));
        ints.push(g.val("i64", &format!("xor {m}, {k}")));
        let fk = g.val("f64", &format!("fconst {}.5", i));
        floats.push(g.val("f64", &format!("fmul {x}, {fk}")));
        let wk = g.val("i32", &format!("iconst {}", (i * 100_000_007i64) as i32));
        words.push(g.val("i32", &format!("mul {w}, {wk}")));
    }
    // A call while everything is alive.
    let id = g.val("i64", &format!("call @id({n})"));
    let mut acc = id;
    let mut facc = x.clone();
    let mut wacc = w.clone();
    for i in 0..40 {
        let op = ["add", "sub", "xor", "mul"][i % 4];
        acc = g.val("i64", &format!("{op} {acc}, {}", ints[i]));
        let fop = ["fadd", "fsub", "fadd", "fmul"][i % 4];
        facc = g.val("f64", &format!("{fop} {facc}, {}", floats[i]));
        wacc = g.val("i32", &format!("{op} {wacc}, {}", words[i]));
        if i % 10 == 9 {
            g.line(&format!("call @print({acc})"));
        }
    }
    let fi = g.val("i64", &format!("fptosi {facc}"));
    g.line(&format!("call @print({fi})"));
    g.print("i32", &wacc);
    // Two in memory in one comparison, a select of three.
    let c = g.val("i8", &format!("icmp ult {}, {}", ints[0], ints[39]));
    let s = g.val("i64", &format!("select {c}, {}, {}", ints[1], ints[38]));
    g.line(&format!("call @print({s})"));
    let s2 = g.val("f64", &format!("select {c}, {}, {}", floats[1], floats[38]));
    let s3 = g.val("i64", &format!("fptosi {s2}"));
    g.line(&format!("call @print({s3})"));
    g.line(&format!("ret {acc}"));
    writeln!(text, "fn @spill(i64, f64, i32) -> i64 {{\nb0:\n{}}}\n", g.text).unwrap();
    text.push_str(
        r#"
export fn @main() -> i32 {
b0:
  v0:i64 = iconst 123456789
  v1:f64 = fconst 0.75
  v2:i32 = iconst -77
  v3:i64 = call @spill(v0, v1, v2)
  call @print(v3)
  v4:i32 = iconst 0
  ret v4
}
"#,
    );
    check("spilling", &text);
}

/// Slots far from the frame pointer, offsets beyond 16 bits, and spills
/// below a large frame.
#[test]
fn large_frames() {
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let n = g.val("i64", "param 0");
    let big = g.val("ptr", "slot 100000, 16");
    let small = g.val("ptr", "slot 24, 8");
    let mut kept = vec![];
    for (i, (ty, off)) in
        [("i64", 0), ("i32", 2044), ("i16", 2046), ("i8", 2048), ("i64", 4096), ("i32", 50000), ("i64", 99992)]
            .iter()
            .enumerate()
    {
        let k = g.val("i64", &format!("iconst {}", (i as i64 + 3) * -1_000_003));
        let m = g.val("i64", &format!("mul {n}, {k}"));
        let v = if *ty == "i64" { m } else { g.val(ty, &format!("trunc {m}")) };
        g.line(&format!("store {v}, {big}+{off}"));
        kept.push((ty.to_string(), off));
    }
    let f = g.val("f64", "fconst 2.5");
    g.line(&format!("store {f}, {big}+70000"));
    let f32v = g.val("f32", "fconst -1.25");
    g.line(&format!("store {f32v}, {big}+70008"));
    g.line(&format!("store {n}, {small}+16"));
    // Many values alive: their spills are below the big slot.
    let mut vals = vec![];
    for i in 0..30 {
        let k = g.val("i64", &format!("iconst {}", i + 1));
        vals.push(g.val("i64", &format!("add {n}, {k}")));
    }
    g.line(&format!("call @print({n})"));
    let mut acc = g.val("i64", "iconst 0");
    for v in &vals {
        acc = g.val("i64", &format!("add {acc}, {v}"));
    }
    g.line(&format!("call @print({acc})"));
    for (ty, off) in kept {
        let v = g.val(&ty, &format!("load {big}+{off}"));
        g.print(&ty, &v);
    }
    // Through an address computed far in the slot, with a negative offset.
    let base = g.val("i64", &format!("bitcast {big}"));
    let d = g.val("i64", "iconst 52000");
    let p = g.val("i64", &format!("add {base}, {d}"));
    let pp = g.val("ptr", &format!("bitcast {p}"));
    let v = g.val("i32", &format!("load {pp}-2000"));
    g.print("i32", &v);
    let lf = g.val("f64", &format!("load {big}+70000"));
    let li = g.val("i64", &format!("fptosi {lf}"));
    g.line(&format!("call @print({li})"));
    let lf32 = g.val("f32", &format!("load {big}+70008"));
    let lf64 = g.val("f64", &format!("fpext {lf32}"));
    let four = g.val("f64", "fconst 4.0");
    let lm = g.val("f64", &format!("fmul {lf64}, {four}"));
    let li2 = g.val("i64", &format!("fptosi {lm}"));
    g.line(&format!("call @print({li2})"));
    let s = g.val("i64", &format!("load {small}+16"));
    g.line(&format!("call @print({s})"));
    g.line("ret");
    writeln!(text, "fn @frame(i64) {{\nb0:\n{}}}\n", g.text).unwrap();
    text.push_str(
        r#"
export fn @main() -> i32 {
b0:
  v0:i64 = iconst 987654321
  call @frame(v0)
  v1:i32 = iconst 7
  ret v1
}
"#,
    );
    check("frames", &text);
}

/// Arguments on the stack, floats too once f1 to f13 are taken, every
/// type; direct and indirect calls.
#[test]
fn stack_arguments() {
    // The sum of the arguments, each weighted by its place: with 10, as the
    // other backends test it, it leaves the range of `i64` and saturates;
    // with 3 it does not.
    stack_arguments_weighted("stack-args", "10.0");
    stack_arguments_weighted("stack-args-3", "3.0");
}

fn stack_arguments_weighted(name: &str, weight: &str) {
    let types = [
        "i8", "f64", "i16", "f32", "i32", "f64", "i64", "f64", "f64", "f32", "i8", "f64", "f64", "f64", "f32", "i16",
        "i32", "i64", "f64", "i64", "f32", "i32", "i8", "f64", "f32", "f64", "f32", "i16",
    ];
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let params: Vec<String> = types.iter().enumerate().map(|(i, t)| g.val(t, &format!("param {i}"))).collect();
    let mut acc = g.val("f64", "fconst 0.0");
    let ten = g.val("f64", &format!("fconst {weight}"));
    for (p, t) in params.iter().zip(types) {
        let x = match t {
            "f64" => p.clone(),
            "f32" => g.val("f64", &format!("fpext {p}")),
            _ => g.val("f64", &format!("sitofp {p}")),
        };
        let m = g.val("f64", &format!("fmul {acc}, {ten}"));
        acc = g.val("f64", &format!("fadd {m}, {x}"));
    }
    let r = g.val("i64", &format!("fptosi {acc}"));
    g.line(&format!("ret {r}"));
    writeln!(text, "fn @many({}) -> i64 {{\nb0:\n{}}}\n", types.join(", "), g.text).unwrap();
    let mut g = Gen::new();
    let mut args = vec![];
    for (i, t) in types.iter().enumerate() {
        let v = match *t {
            "f64" | "f32" => g.val(t, &format!("fconst {}.0", i % 7)),
            _ => g.val(t, &format!("iconst {}", (i as i64 % 9) - 4)),
        };
        args.push(v);
    }
    let r = g.val("i64", &format!("call @many({})", args.join(", ")));
    g.line(&format!("call @print({r})"));
    let p = g.val("ptr", "addr @many");
    let r2 = g.val("i64", &format!("call_ind {p}({})", args.join(", ")));
    g.line(&format!("call @print({r2})"));
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check(name, &text);
}

/// Loads and stores of every type at offsets that are not multiples of 4,
/// which the instructions for 64 bits and for sign-extended 32 bits do not
/// take, near and far.
#[test]
fn offsets_of_every_kind() {
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let n = g.val("i64", "param 0");
    let big = g.val("ptr", "slot 80000, 1");
    let places = [
        ("i64", 1),
        ("i32", 13),
        ("i16", 21),
        ("i8", 23),
        ("i64", 30),
        ("i32", 39),
        ("i64", 32766),
        ("i32", 32771),
        ("i64", 40001),
        ("i32", 50002),
        ("i16", 60003),
        ("i8", 79999),
    ];
    for (i, (ty, off)) in places.iter().enumerate() {
        let k = g.val("i64", &format!("iconst {}", (i as i64 + 5) * -1_000_033));
        let m = g.val("i64", &format!("mul {n}, {k}"));
        let v = if *ty == "i64" { m } else { g.val(ty, &format!("trunc {m}")) };
        g.line(&format!("store {v}, {big}+{off}"));
    }
    let f = g.val("f64", "fconst -6.5");
    g.line(&format!("store {f}, {big}+101"));
    g.line(&format!("store {f}, {big}+70001"));
    let f32v = g.val("f32", "fconst 3.75");
    g.line(&format!("store {f32v}, {big}+111"));
    g.line(&format!("store {f32v}, {big}+70011"));
    for (ty, off) in places {
        let v = g.val(ty, &format!("load {big}+{off}"));
        g.print(ty, &v);
    }
    // The same places from the other side: negative offsets.
    let base = g.val("i64", &format!("bitcast {big}"));
    let d = g.val("i64", "iconst 70000");
    let p = g.val("i64", &format!("add {base}, {d}"));
    let end = g.val("ptr", &format!("bitcast {p}"));
    for (ty, off) in places {
        let v = g.val(ty, &format!("load {end}{:+}", off - 70000));
        g.print(ty, &v);
    }
    for off in [101, 70001] {
        let x = g.val("f64", &format!("load {big}+{off}"));
        let y = g.val("f32", &format!("load {big}+{}", off + 10));
        let y = g.val("f64", &format!("fpext {y}"));
        let m = g.val("f64", &format!("fmul {x}, {y}"));
        let i = g.val("i64", &format!("fptosi {m}"));
        g.line(&format!("call @print({i})"));
    }
    g.line("ret");
    writeln!(text, "fn @places(i64) {{\nb0:\n{}}}\n", g.text).unwrap();
    text.push_str(
        r#"
export fn @main() -> i32 {
b0:
  v0:i64 = iconst 123456789
  call @places(v0)
  v1:i32 = iconst 3
  ret v1
}
"#,
    );
    check("offsets", &text);
}

/// A slot starts filled with zeros each time its instruction runs, whatever
/// an earlier call left on the stack: slots of every size, the small ones
/// by a few stores, the others by a loop, with the bytes left over.
#[test]
fn slots_start_filled_with_zeros() {
    let sizes = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 64, 65, 71, 72, 79, 200, 1001, 70003];
    let mut text = String::from(PRINT);
    text.push_str(
        r#"
fn @fill(ptr, i64, i8) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i8 = param 2
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v5:i64 = bitcast v0
  jump b1
b1:
  v6:i64 = phi [b0: v3], [b2: v10]
  v7:i8 = icmp ult v6, v1
  br v7, b2, b3
b2:
  v8:i64 = add v5, v6
  v9:ptr = bitcast v8
  store v2, v9
  v10:i64 = add v6, v4
  jump b1
b3:
  ret
}

fn @sum(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = bitcast v0
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b2: v12]
  v6:i64 = phi [b0: v2], [b2: v11]
  v7:i8 = icmp ult v5, v1
  br v7, b2, b3
b2:
  v8:i64 = add v4, v5
  v9:ptr = bitcast v8
  v10:i8 = load v9
  v13:i64 = zext v10
  v11:i64 = add v6, v13
  v12:i64 = add v5, v3
  jump b1
b3:
  ret v6
}
"#,
    );
    // Leaves bytes that are not zero where the frames of the next calls go.
    let mut g = Gen::new();
    let s = g.val("ptr", "slot 80000, 16");
    let n = g.val("i64", "iconst 80000");
    let x = g.val("i8", "iconst 165");
    g.line(&format!("call @fill({s}, {n}, {x})"));
    let r = g.val("i64", &format!("call @sum({s}, {n})"));
    g.line(&format!("ret {r}"));
    writeln!(text, "fn @dirty() -> i64 {{\nb0:\n{}}}\n", g.text).unwrap();
    // Reads each slot before it writes it, twice: the second time, its own
    // bytes of the first are there.
    let mut g = Gen::new();
    let turn = g.val("i64", "param 0");
    let x = g.val("i8", "iconst 90");
    let mut total = g.val("i64", "iconst 0");
    for size in sizes {
        let s = g.val("ptr", &format!("slot {size}, 1"));
        let n = g.val("i64", &format!("iconst {size}"));
        let r = g.val("i64", &format!("call @sum({s}, {n})"));
        total = g.val("i64", &format!("add {total}, {r}"));
        g.line(&format!("call @fill({s}, {n}, {x})"));
        let r = g.val("i64", &format!("call @sum({s}, {n})"));
        let r = g.val("i64", &format!("mul {r}, {turn}"));
        total = g.val("i64", &format!("add {total}, {r}"));
    }
    g.line(&format!("ret {total}"));
    writeln!(text, "fn @fresh(i64) -> i64 {{\nb0:\n{}}}\n", g.text).unwrap();
    text.push_str(
        r#"
export fn @main() -> i32 {
b0:
  v0:i64 = call @dirty()
  call @print(v0)
  v1:i64 = iconst 1
  v2:i64 = call @fresh(v1)
  call @print(v2)
  v3:i64 = call @dirty()
  v4:i64 = iconst 2
  v5:i64 = call @fresh(v4)
  call @print(v5)
  v6:i32 = iconst 0
  ret v6
}
"#,
    );
    check("zeros", &text);
}

/// A system call the kernel refuses gives the number of its error, negative.
#[test]
fn a_refused_system_call_gives_its_error() {
    check(
        "ebadf",
        &format!(
            "{PRINT}{}",
            r#"
data @msg align 1 = "lost\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 77
  v2:i64 = iconst 5
  v3:i64 = sys write(v1, v0, v2)
  call @print(v3)
  v4:i32 = iconst 1
  v5:i64 = sys write(v4, v0, v2)
  call @print(v5)
  v6:i32 = iconst 0
  ret v6
}
"#
        ),
    );
}

/// A function that calls others saves the TOC pointer of its caller in the
/// header of its frame and gives it back: a C function it calls may have
/// replaced it with its own. One that calls nothing leaves it alone.
#[test]
fn the_toc_pointer_is_given_back() {
    let m = parse::module(
        r#"
fn @leaf(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}

fn @caller(i64, ptr) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = param 1
  v2:i64 = call @leaf(v0)
  v3:i64 = call_ind v1(v2)
  ret v3
}
"#,
    )
    .unwrap();
    let code = |name: &str| words(&ryvex_ppc64::compile_function(m.function(name).unwrap()).unwrap().code);
    // `std r2, 24(r1)` and `ld r2, 24(r1)`.
    let (save, restore) = (0xf841_0018, 0xe841_0018);
    let caller = code("caller");
    assert_eq!(caller.iter().filter(|&&w| w == save).count(), 1);
    assert_eq!(caller.iter().filter(|&&w| w == restore).count(), 1);
    let (saved, restored) =
        (caller.iter().position(|&w| w == save).unwrap(), caller.iter().position(|&w| w == restore).unwrap());
    // Around the calls: `bl`, and `bctrl` with the address in r12 too.
    let bl = caller.iter().position(|&w| w >> 26 == 18 && w & 3 == 1).unwrap();
    let bctrl = caller.iter().position(|&w| w == 0x4e80_0421).unwrap();
    assert!(saved < bl && bl < bctrl && bctrl < restored, "{caller:08x?}");
    assert_eq!(caller[bctrl - 1], 0x7d89_03a6, "mtctr r12: {caller:08x?}");
    // Nothing else names r2.
    let leaf = code("leaf");
    assert!(!leaf.iter().any(|&w| w == save || w == restore), "{leaf:08x?}");
}

/// f30 and f31, which hold values in memory while an instruction reads or
/// writes them, belong to the caller as f14 to f29 do: a function that has
/// floats in memory saves them and gives them back.
#[test]
fn float_registers_for_values_in_memory_are_given_back() {
    // More floats alive across a call than f14 to f29 hold.
    let mut g = Gen::new();
    let x = g.val("f64", "param 0");
    let mut vals = vec![];
    for i in 0..24 {
        let k = g.val("f64", &format!("fconst {i}.5"));
        vals.push(g.val("f64", &format!("fadd {x}, {k}")));
    }
    let mut acc = g.val("f64", "call @id(v0)");
    for v in &vals {
        acc = g.val("f64", &format!("fadd {acc}, {v}"));
    }
    g.line(&format!("ret {acc}"));
    let text = format!(
        "fn @id(f64) -> f64 {{\nb0:\n  v0:f64 = param 0\n  ret v0\n}}\n\nfn @sum(f64) -> f64 {{\nb0:\n{}}}\n",
        g.text
    );
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let code = |name: &str| words(&ryvex_ppc64::compile_function(m.function(name).unwrap()).unwrap().code);
    // `stfd fN, d(r31)` and `lfd fN, d(r31)`, for any `d`.
    let count = |code: &[u32], op: u32, n: u32| {
        code.iter().filter(|&&w| w & 0xffff_0000 == op | (n << 21) | (31 << 16)).count()
    };
    let (stfd, lfd) = (0xd800_0000, 0xc800_0000);
    let sum = code("sum");
    let ret = sum.iter().position(|&w| w == 0x4e80_0020).unwrap();
    assert_eq!(sum.iter().filter(|&&w| w == 0x4e80_0020).count(), 1);
    assert!(count(&sum, lfd, 30) >= 2, "{sum:08x?}");
    for n in [30, 31] {
        if count(&sum, lfd, n) + count(&sum, stfd, n) == 0 {
            continue;
        }
        // Saved once at the entry, before anything is reloaded into it, and
        // read back last.
        let first_store = sum.iter().position(|&w| w & 0xffff_0000 == stfd | (n << 21) | (31 << 16)).unwrap();
        let first_load = sum.iter().position(|&w| w & 0xffff_0000 == lfd | (n << 21) | (31 << 16)).unwrap();
        let last_load = sum[..ret].iter().rposition(|&w| w & 0xffff_0000 == lfd | (n << 21) | (31 << 16)).unwrap();
        assert!(first_store < first_load && first_load < last_load, "f{n}: {sum:08x?}");
        assert_eq!(sum[first_store] & 0xffff, sum[last_load] & 0xffff, "f{n}: {sum:08x?}");
    }
    // A function without floats in memory leaves them alone.
    let id = code("id");
    assert_eq!(count(&id, stfd, 30) + count(&id, stfd, 31) + count(&id, lfd, 30) + count(&id, lfd, 31), 0);
}

/// `i16` and `i32` through memory, phis and switches.
#[test]
fn narrow_memory_and_switches() {
    check(
        "narrow",
        &format!(
            "{PRINT}{}",
            r#"
fn @kind(i32) -> i16 {
b0:
  v0:i32 = param 0
  switch v0, [0: b1, -1: b2, 2147483647: b3, -2147483648: b4], b5
b1:
  v1:i16 = iconst 10
  ret v1
b2:
  v2:i16 = iconst -11
  ret v2
b3:
  v3:i16 = iconst 30000
  ret v3
b4:
  v4:i16 = iconst -30000
  ret v4
b5:
  v5:i16 = trunc v0
  ret v5
}

fn @sum16(i16) -> i16 {
b0:
  v0:i16 = param 0
  v1:ptr = slot 64, 2
  v2:i16 = iconst 0
  v3:i16 = iconst 1
  v4:i16 = iconst 7919
  jump b1
b1:
  v5:i16 = phi [b0: v2], [b2: v9]
  v6:i16 = phi [b0: v0], [b2: v10]
  v7:i16 = iconst 32
  v8:i8 = icmp ult v5, v7
  br v8, b2, b3
b2:
  v10:i16 = mul v6, v4
  v11:i64 = zext v5
  v12:i64 = iconst 2
  v13:i64 = mul v11, v12
  v14:i64 = bitcast v1
  v15:i64 = add v14, v13
  v16:ptr = bitcast v15
  store v10, v16
  v9:i16 = add v5, v3
  jump b1
b3:
  v17:i16 = load v1+62
  v18:i16 = load v1+2
  v19:i16 = sub v17, v18
  v20:i16 = sdiv v19, v4
  v21:i16 = ashr v17, v3
  v22:i16 = lshr v17, v3
  v23:i16 = add v20, v21
  v24:i16 = xor v23, v22
  ret v24
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst 0
  v1:i32 = iconst -1
  v2:i32 = iconst 2147483647
  v3:i32 = iconst -2147483648
  v4:i32 = iconst 123456
  v5:i16 = call @kind(v0)
  v6:i16 = call @kind(v1)
  v7:i16 = call @kind(v2)
  v8:i16 = call @kind(v3)
  v9:i16 = call @kind(v4)
  v10:i64 = sext v5
  v11:i64 = sext v6
  v12:i64 = sext v7
  v13:i64 = sext v8
  v14:i64 = zext v9
  call @print(v10)
  call @print(v11)
  call @print(v12)
  call @print(v13)
  call @print(v14)
  v15:i16 = iconst -12345
  v16:i16 = call @sum16(v15)
  v17:i64 = sext v16
  call @print(v17)
  v18:i64 = zext v16
  call @print(v18)
  v19:i32 = zext v16
  ret v19
}
"#
        ),
    );
}

/// A loop whose body is `adds` instructions long: beyond the reach of a
/// conditional branch for a few tens of thousands.
fn far_branches(name: &str, adds: usize) -> String {
    let mut g = Gen::new();
    let n = g.val("i64", "param 0");
    let zero = g.val("i64", "iconst 0");
    let one = g.val("i64", "iconst 1");
    let three = g.val("i64", "iconst 3");
    g.line("jump b1");
    g.label("b1");
    let i_at = g.next;
    let acc_at = g.next + 1;
    let last_acc = g.next + 2 + adds as u32;
    let next_i = last_acc + 1;
    g.next += 2;
    g.text.push_str(&format!("  v{i_at}:i64 = phi [b0: {zero}], [b2: v{next_i}]\n"));
    g.text.push_str(&format!("  v{acc_at}:i64 = phi [b0: {zero}], [b2: v{last_acc}]\n"));
    let c = g.val("i8", &format!("icmp slt v{i_at}, {n}"));
    g.line(&format!("br {c}, b2, b3"));
    g.label("b2");
    let mut acc = format!("v{acc_at}");
    for k in 0..adds {
        acc = g.val("i64", &format!("{} {acc}, {}", if k % 2 == 0 { "add" } else { "xor" }, three));
    }
    assert_eq!(acc, format!("v{last_acc}"), "{name}");
    let ni = g.val("i64", &format!("add v{i_at}, {one}"));
    assert_eq!(ni, format!("v{next_i}"), "{name}");
    g.line("jump b1");
    g.label("b3");
    g.line(&format!("ret v{acc_at}"));
    format!(
        "{PRINT}fn @spin(i64) -> i64 {{\nb0:\n{}}}\n
export fn @main() -> i32 {{
b0:
  v0:i64 = iconst 3
  v1:i64 = call @spin(v0)
  call @print(v1)
  v2:i32 = trunc v1
  ret v2
}}
",
        g.text
    )
}

fn words(code: &[u8]) -> Vec<u32> {
    code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
}

/// `b` (not `bl`), and `bctr`, which only ends the far form of a jump.
fn is_b(w: u32) -> bool {
    w >> 26 == 18 && w & 3 == 0
}

fn is_bctr(w: u32) -> bool {
    w == 0x4e80_0420
}

/// The jump back to the head of the loop is beyond the reach of a
/// conditional branch, within that of `b`.
#[test]
fn loops_beyond_32_kib() {
    let text = far_branches("far32k", 40_000);
    let m = parse::module(&text).unwrap();
    let spin = ryvex_ppc64::compile_function(m.function("spin").unwrap()).unwrap();
    assert!(spin.code.len() > 1 << 15);
    assert!(!words(&spin.code).iter().any(|&w| is_bctr(w)), "nothing is beyond the reach of `b`");
    check_plain("far32k", &text);
}

/// The forms of jumps that functions beyond 32 KiB and 32 MiB need, on
/// programs of an ordinary size: every jump between blocks written as an
/// inverted branch over a `b`, then through the count register.
#[test]
fn long_forms_of_jumps() {
    let far = far_branches("forms", 3000);
    let programs = [
        ("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir")),
        ("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir")),
        ("spin", far.as_str()),
    ];
    for (name, text) in programs {
        let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = interp::run(&m, "main", &[], 50_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
        for form in [1, 2] {
            let name = format!("{name}-form{form}");
            check_exe(&name, &m, &want, |m| {
                let mut m = m.clone();
                ryvex_codegen::runtime::link_into(&mut m).unwrap();
                let mut functions = vec![ryvex_ppc64::start(m.function("main").unwrap().ret.is_some())];
                for f in &m.functions {
                    functions.push(ryvex_ppc64::compile_function_with_jumps(f, form).unwrap());
                }
                let obj = ryvex_codegen::Object {
                    arch: ryvex_codegen::Arch::Ppc64le,
                    os: ryvex_codegen::Os::Linux,
                    functions,
                    data: m.data.clone(),
                };
                ryvex_codegen::elf::link_executable(&[obj], "_start").unwrap()
            });
            let pairs: usize = m
                .functions
                .iter()
                .map(|f| ryvex_ppc64::compile_function_with_jumps(f, form).unwrap())
                .map(|c| words(&c.code).iter().filter(|&&w| is_bctr(w)).count())
                .sum();
            assert!(pairs > 0, "{name}");
        }
    }
}

/// The jumps of a large function take their long forms, and only those.
#[test]
fn jump_forms_grow_as_needed() {
    let mut text = String::from("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 0\n");
    text.push_str("  v2:i8 = icmp eq v0, v1\n  br v2, b1, b2\nb1:\n");
    let count = 40_000;
    let mut last = 0;
    for i in 0..count {
        writeln!(text, "  v{}:i64 = add {}, v0", i + 3, if i == 0 { "v0".into() } else { format!("v{}", i + 2) })
            .unwrap();
        last = i + 3;
    }
    writeln!(text, "  ret v{last}\nb2:").unwrap();
    for i in 0..count {
        writeln!(
            text,
            "  v{}:i64 = sub {}, v0",
            last + i + 1,
            if i == 0 { "v0".into() } else { format!("v{}", last + i) }
        )
        .unwrap();
    }
    writeln!(text, "  ret v{}\n}}", last + count).unwrap();
    let f = parse::function(&text).unwrap();
    let c = ryvex_ppc64::compile_function(&f).unwrap();
    // A conditional branch over one of the two blocks: an inverted branch
    // over a `b`.
    let code = words(&c.code);
    assert_eq!(code.iter().filter(|&&w| is_b(w)).count(), 1);
    // Nothing needs a jump through the count register.
    assert!(!code.iter().any(|&w| is_bctr(w)));
}

/// A relocatable object for a system linker: PowerPC64, the ELFv2 ABI.
#[test]
fn object_file() {
    use ryvex_codegen::Backend;
    let m = parse::module(include_str!("../../ryvex-x64/tests/arith.ry-ir")).unwrap();
    let obj = ryvex_ppc64::Ppc64.compile(&m).unwrap();
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 21);
    assert_eq!(u32::from_le_bytes(bytes[48..52].try_into().unwrap()), 2);
}

/// Division by zero and `min / -1` stop the program, as the IR says.
#[test]
fn division_traps() {
    if !have_qemu() {
        return;
    }
    // argc is 1: the divisor is argc - 1 = 0, or argc - 2 = -1.
    for (name, ty, op, k, a) in [
        ("udiv0", "i64", "udiv", 1, "5"),
        ("srem0", "i32", "srem", 1, "5"),
        ("sdiv_min64", "i64", "sdiv", 2, "-9223372036854775808"),
        ("sdiv_min32", "i32", "sdiv", 2, "-2147483648"),
        ("srem_min8", "i8", "srem", 2, "-128"),
    ] {
        let text = format!(
            "export fn @main(i32, ptr) -> i32 {{
b0:
  v0:i32 = param 0
  v1:{ty} = trunc v0
  v2:{ty} = iconst {k}
  v3:{ty} = sub v1, v2
  v4:{ty} = iconst {a}
  v5:{ty} = {op} v4, v3
  v6:i32 = iconst 0
  ret v6
}}
"
        )
        .replace("v1:i32 = trunc v0", "v1:i32 = copy v0")
        .replace("v1:i64 = trunc v0", "v1:i64 = sext v0");
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
        let out = run_exe(name, &compile(name, &m));
        // Killed by a signal (qemu reports it as a status above 128).
        assert!(
            out.status.code().is_none_or(|c| c > 128),
            "{name}: {:?} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The same divisions with operands that do not trap give their results, and
/// a `trap` stops the program.
#[test]
fn divisions_next_to_the_traps_and_trap() {
    check(
        "neartraps",
        &format!(
            "{PRINT}{}",
            r#"
data mut @one align 4 = "\x01\x00\x00\x00"

export fn @main() -> i32 {
b0:
  v20:ptr = addr @one
  v0:i32 = load v20
  v1:i64 = sext v0
  v2:i64 = iconst -9223372036854775808
  v3:i64 = iconst 2
  v4:i64 = sub v1, v3
  v5:i64 = iconst -9223372036854775807
  v6:i64 = sdiv v5, v4
  call @print(v6)
  v7:i64 = srem v2, v3
  call @print(v7)
  v8:i32 = iconst -2147483647
  v9:i32 = iconst 2
  v10:i32 = sub v0, v9
  v11:i32 = sdiv v8, v10
  v12:i64 = sext v11
  call @print(v12)
  v13:i8 = trunc v0
  v14:i8 = iconst 2
  v15:i8 = sub v13, v14
  v16:i8 = iconst -127
  v17:i8 = sdiv v16, v15
  v18:i64 = sext v17
  call @print(v18)
  v19:i32 = iconst 0
  ret v19
}
"#
        ),
    );
    if !have_qemu() {
        return;
    }
    let m = parse::module("export fn @main() -> i32 {\nb0:\n  trap\n}\n").unwrap();
    verify::module(&m).unwrap();
    let out = run_exe("trap", &compile("trap", &m));
    assert!(out.status.code().is_none_or(|c| c > 128), "{:?}", out.status);
}

/// A relocatable object of the backend, linked into an executable by
/// `ld.lld` rather than by RYVEX, and run under qemu: the linker resolves the
/// calls, the addresses of data and the pointers in data.
#[test]
fn object_linked_by_lld() {
    if Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("no ld.lld: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    // A table of pointers to a function and to data: absolute relocations.
    let text = format!(
        "{PRINT}{}",
        r#"
data @table align 8 = zeroes 16 { 0: @twice, 8: @seven }
data @seven align 8 = "\x07\x00\x00\x00\x00\x00\x00\x00"

fn @twice(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @table
  v1:ptr = load v0
  v2:ptr = load v0+8
  v3:i64 = load v2
  v4:i64 = call_ind v1(v3)
  call @print(v4)
  v5:i64 = call @twice(v4)
  call @print(v5)
  v6:i32 = trunc v5
  ret v6
}
"#
    );
    let mut m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let want = interp::run(&m, "main", &[], 1_000_000).unwrap();
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = ryvex_ppc64::Ppc64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_ppc64::start(true));
    let dir = TempDir::new("lld");
    std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    let out = Command::new("ld.lld").current_dir(&dir.0).args(["program.o", "-o", "program"]).output().unwrap();
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("unknown") {
        eprintln!("ld.lld does not know this architecture: skipped");
        return;
    }
    assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    if !have_qemu() {
        return;
    }
    let out = Command::new(QEMU).arg(dir.0.join("program")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{:?}", out.status);
}

/// A variable and a function of a shared library, reached by an object of
/// the backend in an executable linked by `ld.lld`: the variable by its
/// address (the linker copies it into the executable), the function by a
/// call (through the PLT). No loader of this architecture runs the result
/// here: `readelf` checks the dynamic relocations.
#[test]
fn symbols_of_a_shared_library() {
    let tools = ["ld.lld", "readelf"];
    if tools.iter().any(|t| Command::new(t).arg("--version").output().is_err()) {
        eprintln!("no ld.lld or readelf: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    let library = r#"
export data @counter align 8 = "\x05\x00\x00\x00\x00\x00\x00\x00"
export fn @bump(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @counter
  v2:i64 = load v1
  v3:i64 = add v2, v0
  store v3, v1
  ret v3
}
"#;
    let program = r#"
export fn @main() -> i64 {
b0:
  v0:ptr = addr @counter
  v1:i64 = load v0
  v2:i64 = call @bump(v1)
  v3:i64 = load v0
  ret v3
}
"#;
    let dir = TempDir::new("shared");
    for (name, text) in [("library", library), ("program", program)] {
        let obj = ryvex_ppc64::Ppc64.compile(&parse::module(text).unwrap()).unwrap();
        std::fs::write(dir.0.join(format!("{name}.o")), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    }
    // The library is not position-independent: -Bsymbolic binds its own
    // symbols within it.
    let lld = |args: &[&str]| {
        let out = Command::new("ld.lld").current_dir(&dir.0).args(args).output().unwrap();
        assert!(out.status.success(), "ld.lld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    lld(&["-shared", "-Bsymbolic", "library.o", "-o", "library.so"]);
    for pie in ["--no-pie", "-pie"] {
        lld(&[pie, "-e", "main", "--dynamic-linker", "/lib/ld.so", "program.o", "library.so", "-o", "program"]);
        let out = Command::new("readelf").current_dir(&dir.0).args(["-rW", "program"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let reloc = |sym: &str| {
            text.lines()
                .find(|l| l.split_whitespace().nth(4) == Some(sym))
                .and_then(|l| l.split_whitespace().nth(2))
                .unwrap_or_else(|| panic!("{pie}: no dynamic relocation of {sym}:\n{text}"))
                .to_string()
        };
        assert!(reloc("counter").ends_with("_COPY"), "{pie}:\n{text}");
        assert!(reloc("bump").ends_with("_JMP_SLOT"), "{pie}:\n{text}");
    }
}

/// Compiles `c.c` of a directory into `c.o` with a C compiler that knows
/// the target, among those installed; false when none does.
fn compile_c(dir: &TempDir) -> bool {
    let args = ["--target=powerpc64le-linux-gnu", "-O1", "-ffreestanding", "-fno-pic", "-c", "c.c", "-o", "c.o"];
    ["clang", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"]
        .into_iter()
        .any(|c| Command::new(c).current_dir(&dir.0).args(args).output().is_ok_and(|o| o.status.success()))
}

/// The calling convention against a C compiler's: functions of each side
/// call those of the other with arguments in integer and float registers
/// (a float takes the place of an integer register), the rest on the stack,
/// floats too once f1 to f13 are taken, and structures of two fields
/// returned in two registers. The C functions use a TOC pointer, which the
/// code of the backend does not have: the linker gives each call what the
/// callee needs to compute its own. The objects are linked by `ld.lld` and
/// run under qemu.
#[test]
fn calls_between_c_and_the_backend() {
    if Command::new("ld.lld").arg("--version").output().is_err() || !have_qemu() {
        eprintln!("no ld.lld: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    let types = [
        "i32", "f64", "i64", "f32", "i32", "f64", "i64", "f64", "f64", "f32", "i32", "f64", "f64", "f64", "f32", "i64",
        "i32", "i64", "f64", "i64", "f32", "i32", "i64", "f64", "f32", "f64", "f32", "i32",
    ];
    let c_type = |t: &str| match t {
        "i32" => "int",
        "i64" => "long",
        "f32" => "float",
        _ => "double",
    };
    let value = |i: usize, t: &str| match t {
        "f64" | "f32" => format!("{}.0", i % 7),
        _ => format!("{}", (i as i64 % 9) - 4),
    };
    // The same sum in C and in the IR: acc = acc * 3 + argument.
    let params: Vec<String> = types.iter().enumerate().map(|(i, t)| format!("{} a{i}", c_type(t))).collect();
    let sum: String = (0..types.len()).map(|i| format!("  acc = acc * 3.0 + (double)a{i};\n")).collect();
    let args: Vec<String> = types.iter().enumerate().map(|(i, t)| value(i, t)).collect();
    let c = format!(
        "long ry_many({0});
long c_many({0}) {{
  double acc = 0.0;
{sum}  return (long)acc;
}}
long c_calls_ry(void) {{ return ry_many({1}); }}
struct long_double {{ long n; double x; }};
struct long_double c_long_double(long n, double x) {{ struct long_double r = {{ n + 1, x * 0.5 }}; return r; }}
struct double_double {{ double x, y; }};
struct double_double c_double_double(double x) {{ struct double_double r = {{ x + 1.0, x * 4.0 }}; return r; }}
struct long_long {{ long a, b; }};
struct long_long c_long_long(long a) {{ struct long_long r = {{ a - 1, a * 3 }}; return r; }}
struct float_int {{ float f; int i; }};
struct float_int c_float_int(float f, int i) {{ struct float_int r = {{ f * 2.0f, i - 7 }}; return r; }}
struct long_double ry_long_double(long n, double x);
long c_reads_ry(void) {{ struct long_double r = ry_long_double(40, 2.5); return r.n * 1000 + (long)(r.x * 10.0); }}
long counter = 7;
static long calls;
long c_counts(long by) {{ calls += 1; counter += by; return counter * 100 + calls; }}
",
        params.join(", "),
        args.join(", ")
    );
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let ps: Vec<String> = types.iter().enumerate().map(|(i, t)| g.val(t, &format!("param {i}"))).collect();
    let mut acc = g.val("f64", "fconst 0.0");
    let three = g.val("f64", "fconst 3.0");
    for (p, t) in ps.iter().zip(types) {
        let x = match t {
            "f64" => p.clone(),
            "f32" => g.val("f64", &format!("fpext {p}")),
            _ => g.val("f64", &format!("sitofp {p}")),
        };
        let m = g.val("f64", &format!("fmul {acc}, {three}"));
        acc = g.val("f64", &format!("fadd {m}, {x}"));
    }
    let r = g.val("i64", &format!("fptosi {acc}"));
    g.line(&format!("ret {r}"));
    writeln!(text, "export fn @ry_many({}) -> i64 {{\nb0:\n{}}}\n", types.join(", "), g.text).unwrap();
    text.push_str(
        r#"
export fn @ry_long_double(i64, f64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:f64 = param 1
  v2:i64 = iconst 2
  v3:i64 = add v0, v2
  v4:f64 = fadd v1, v1
  v5:i64 = bitcast v4
  retx 1, v5
  ret v3
}
"#,
    );
    let mut g = Gen::new();
    let vals: Vec<String> = types
        .iter()
        .enumerate()
        .map(|(i, t)| g.val(t, &format!("{} {}", if t.starts_with('f') { "fconst" } else { "iconst" }, value(i, t))))
        .collect();
    let vals = vals.join(", ");
    let r = g.val("i64", &format!("call @ry_many({vals})"));
    g.line(&format!("call @print({r})"));
    let r = g.val("i64", &format!("call @c_many({vals})"));
    g.line(&format!("call @print({r})"));
    let p = g.val("ptr", "addr @c_many");
    let r = g.val("i64", &format!("call_ind {p}({vals})"));
    g.line(&format!("call @print({r})"));
    let r = g.val("i64", "call @c_calls_ry()");
    g.line(&format!("call @print({r})"));
    // Structures of two fields: the second comes as the result 1. One of
    // floats alone comes in float registers; any other in r3 and r4, as the
    // bytes it has in memory.
    let n = g.val("i64", "iconst 41");
    let x = g.val("f64", "fconst 7.0");
    let ten = g.val("f64", "fconst 10.0");
    let a = g.val("i64", &format!("call @c_long_double({n}, {x})"));
    let b = g.val("i64", &format!("result {a}, 1"));
    let b = g.val("f64", &format!("bitcast {b}"));
    g.line(&format!("call @print({a})"));
    let b = g.val("f64", &format!("fmul {b}, {ten}"));
    let b = g.val("i64", &format!("fptosi {b}"));
    g.line(&format!("call @print({b})"));
    let a = g.val("f64", &format!("call @c_double_double({x})"));
    let b = g.val("f64", &format!("result {a}, 1"));
    for v in [a, b] {
        let i = g.val("i64", &format!("fptosi {v}"));
        g.line(&format!("call @print({i})"));
    }
    let a = g.val("i64", &format!("call @c_long_long({n})"));
    let b = g.val("i64", &format!("result {a}, 1"));
    g.line(&format!("call @print({a})"));
    g.line(&format!("call @print({b})"));
    let f = g.val("f32", &format!("fptrunc {x}"));
    let i = g.val("i32", "iconst 5");
    // 8 bytes in r3: the float below the integer.
    let both = g.val("i64", &format!("call @c_float_int({f}, {i})"));
    let a = g.val("i32", &format!("trunc {both}"));
    let a = g.val("f32", &format!("bitcast {a}"));
    let a = g.val("i64", &format!("fptosi {a}"));
    g.line(&format!("call @print({a})"));
    let half = g.val("i64", "iconst 32");
    let b = g.val("i64", &format!("ashr {both}, {half}"));
    g.line(&format!("call @print({b})"));
    let r = g.val("i64", "call @c_reads_ry()");
    g.line(&format!("call @print({r})"));
    // A variable of the C side, which its functions reach through their
    // TOC pointer, after calls by name and through a pointer.
    let by = g.val("i64", "iconst 5");
    let r = g.val("i64", &format!("call @c_counts({by})"));
    g.line(&format!("call @print({r})"));
    let p = g.val("ptr", "addr @c_counts");
    let r = g.val("i64", &format!("call_ind {p}({by})"));
    g.line(&format!("call @print({r})"));
    let p = g.val("ptr", "addr @counter");
    let r = g.val("i64", &format!("load {p}"));
    g.line(&format!("call @print({r})"));
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();

    let mut m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = ryvex_ppc64::Ppc64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_ppc64::start(true));
    let dir = TempDir::new("clang");
    std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    std::fs::write(dir.0.join("c.c"), c).unwrap();
    if !compile_c(&dir) {
        eprintln!("no clang for powerpc64le: skipped");
        return;
    }
    // The pieces of code the linker adds for the calls to C functions, in
    // the instructions of processors before POWER10.
    let args = ["--no-power10-stubs", "program.o", "c.o", "-o", "program"];
    let out = Command::new("ld.lld").current_dir(&dir.0).args(args).output().unwrap();
    assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(QEMU).arg(dir.0.join("program")).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 16, "{stdout}");
    // The sum, by each side and across both.
    assert!(lines[0].len() > 10 && lines[1..4].iter().all(|l| l == &lines[0]), "{stdout}");
    let rest = ["42", "35", "8", "28", "40", "123", "14", "-2", "42050", "1201", "1702", "17"];
    assert_eq!(lines[4..], rest, "{stdout}");
}
