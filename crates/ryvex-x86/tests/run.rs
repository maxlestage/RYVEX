//! Compiles programs of the IR to i686 executables, runs them under
//! `qemu-i386` (or directly on a host that runs 32-bit x86 programs), and
//! compares with the interpreter, with the memory of 32-bit pointers. Each
//! program runs as written (-O0) and optimized for the target (-O2), and
//! both again with the stack realigned in every function (`-mstackrealign`,
//! [`ryvex_codegen::realign`]).

use ryvex_ir::{DataLayout, Module, interp, parse, verify};
use ryvex_opt::Level;
use std::fmt::Write;
use std::path::PathBuf;
use std::process::Command;

const QEMU: &str = "qemu-i386";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-x86-{name}-{}", std::process::id()));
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

/// Runs a program, again while another test forks with the file still
/// open for writing (ETXTBSY for a moment); `None` when the host cannot
/// execute it (ENOEXEC).
fn output(cmd: &mut Command) -> Option<std::process::Output> {
    let mut tries = 0;
    loop {
        match cmd.output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) if e.raw_os_error() == Some(8) => return None,
            r => return Some(r.unwrap()),
        }
    }
}

/// Writes an executable and runs it: under qemu-i386 when it is installed,
/// and directly when this host runs 32-bit x86 programs.
fn run(dir: &TempDir, name: &str, exe: &[u8]) -> Vec<(&'static str, std::process::Output)> {
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut runs = vec![];
    if have_qemu() {
        runs.extend(output(Command::new(QEMU).arg(&path)).map(|o| ("qemu", o)));
    }
    if matches!(std::env::consts::ARCH, "x86" | "x86_64") {
        runs.extend(output(&mut Command::new(&path)).map(|o| ("native", o)));
    }
    runs
}

fn check(name: &str, text: &str) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let want = interp::run_in(DataLayout::ILP32, &m, "main", &[], 50_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut optimized = m.clone();
    ryvex_opt::optimize_for(&mut optimized, Level::O2, DataLayout::ILP32);
    verify::module(&optimized).unwrap_or_else(|e| panic!("{name} (-O2): {e}"));
    let programs: [(&str, &Module, bool); 4] = [
        ("O0", &m, false),
        ("O2", &optimized, false),
        ("O0-stackrealign", &m, true),
        ("O2-stackrealign", &optimized, true),
    ];
    let exes: Vec<(&str, Vec<u8>)> = programs
        .iter()
        .map(|&(level, m, realign)| {
            let exe = ryvex_codegen::realign::with(realign, || ryvex_x86::compile_executable(m));
            (level, exe.unwrap_or_else(|e| panic!("{name} -{level}: {e}")))
        })
        .collect();
    let dir = TempDir::new(name);
    for (level, exe) in exes {
        for (how, out) in run(&dir, &format!("{name}-{level}"), &exe) {
            let (got, expected) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
            if got != expected {
                let line = got.lines().zip(expected.lines()).take_while(|(a, b)| a == b).count();
                let around = |s: &str| s.lines().skip(line.saturating_sub(2)).take(5).collect::<Vec<_>>().join(" | ");
                panic!(
                    "{name} -{level} ({how}): stdout differs from line {} on: {} instead of {} ({:?})",
                    line + 1,
                    around(&got),
                    around(&expected),
                    out.status
                );
            }
            assert_eq!(
                out.status.code(),
                Some((want.code & 0xff) as i32),
                "{name} -{level} ({how}): exit status ({:?})",
                out.status
            );
        }
    }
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
data @msg align 1 = "Hello from RYVEX i686\n\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 23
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
    let exe = ryvex_x86::compile_executable(&m).unwrap();
    assert!(exe.len() < 64 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
    check("system", text);
}

/// The Swift convention is compiled for x86-64 only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = ryvex_x86::compile_executable(&m).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
}

/// A request to the system that clears esi (`sys sleep`) in a function
/// that moves esp, whose frame is found from esi when the stack is
/// realigned: the values kept in the frame and the memory of the stack are
/// read back after it.
#[test]
fn the_system_in_a_frame_that_moves() {
    check(
        "sleep_dynamic",
        &format!(
            r#"{PRINT}
data @pause align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\xe8\x03\x00\x00\x00\x00\x00\x00"
export fn @main() -> i32 {{
b0:
  v0:i64 = iconst 40
  v1:ptr = alloca v0, 16
  v2:i64 = iconst 123456
  store v2, v1+8
  v3:ptr = slot 8, 8
  v4:i64 = iconst -77
  store v4, v3
  v5:ptr = addr @pause
  v7:i64 = sys sleep(v5)
  call @print(v7)
  v8:i64 = load v1+8
  call @print(v8)
  v9:i64 = load v3
  call @print(v9)
  v10:i64 = add v8, v9
  call @print(v10)
  v11:i32 = trunc v10
  ret v11
}}
"#
        ),
    );
}

/// Division and remainder by constants of every kind, of every width.
#[test]
fn division_by_constants() {
    check("divconst", &ryvex_codegen::divconst::sample_program());
}

/// Slots aligned beyond the stack, in frames that move it.
#[test]
fn slots_aligned_beyond_the_stack() {
    check("overalign", ryvex_codegen::overalign::SAMPLE);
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

/// Slots far from the stack pointer, offsets beyond 8 bits, and spills
/// above a large frame.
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

/// Many arguments of every type on the stack; direct and indirect calls.
#[test]
fn stack_arguments() {
    let types = [
        "i8", "f64", "i16", "f32", "i32", "f64", "i64", "f64", "f64", "f32", "i8", "f64", "f64", "f64", "f32", "i16",
        "i32", "i64", "f64", "i64", "f32", "i32", "i8",
    ];
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let params: Vec<String> = types.iter().enumerate().map(|(i, t)| g.val(t, &format!("param {i}"))).collect();
    let mut acc = g.val("f64", "fconst 0.0");
    let ten = g.val("f64", "fconst 10.0");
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
    check("stack-args", &text);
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

/// A loop whose body is `adds` instructions long: the jumps over it take
/// their 32-bit forms.
fn far_branches(name: &str, adds: usize) {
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
    assert_eq!(acc, format!("v{last_acc}"));
    let ni = g.val("i64", &format!("add v{i_at}, {one}"));
    assert_eq!(ni, format!("v{next_i}"));
    g.line("jump b1");
    g.label("b3");
    g.line(&format!("ret v{acc_at}"));
    let text = format!(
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
    );
    check(name, &text);
}

#[test]
fn branches_beyond_128_bytes() {
    far_branches("far", 3000);
}

/// A relocatable object for a system linker: ELF32, i386, with `.rel`
/// relocations.
#[test]
fn object_file() {
    use ryvex_codegen::Backend;
    let m = parse::module(include_str!("../../ryvex-x64/tests/arith.ry-ir")).unwrap();
    let obj = ryvex_x86::I686.compile(&m).unwrap();
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    assert_eq!(&bytes[..6], b"\x7fELF\x01\x01");
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 3);
    assert_eq!(u16::from_le_bytes([bytes[40], bytes[41]]), 52);
}

/// Division by zero and `min / -1` stop the program, as the IR says.
#[test]
fn division_traps() {
    // argc is 1: the divisor is argc - 1 = 0, or argc - 2 = -1.
    for (name, ty, op, k, a) in [
        ("udiv0", "i64", "udiv", 1, "5"),
        ("srem0", "i32", "srem", 1, "5"),
        ("sdiv_min64", "i64", "sdiv", 2, "-9223372036854775808"),
        ("sdiv_min32", "i32", "sdiv", 2, "-2147483648"),
        ("srem_min8", "i8", "srem", 2, "-128"),
        ("sdiv_min16", "i16", "sdiv", 2, "-32768"),
        ("srem_min64", "i64", "srem", 2, "-9223372036854775808"),
        ("urem0", "i64", "urem", 1, "1099511627776"),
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
        let exe = ryvex_x86::compile_executable(&m).unwrap();
        let dir = TempDir::new(name);
        for (how, out) in run(&dir, name, &exe) {
            // Killed by a signal (qemu reports it as a status above 128).
            assert!(
                out.status.code().is_none_or(|c| c > 128),
                "{name} ({how}): {:?} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// A `ptr` is a 32-bit address: 4 bytes in memory, arithmetic modulo 2^32,
/// never negative, and 0 after a shift by 32 or more.
#[test]
fn pointers_of_32_bits() {
    check(
        "pointers",
        &format!(
            "{PRINT}{}",
            r#"
data @text align 4 = "abcdefgh"
data mut @table align 8 = zeroes 16 { 0: @text+1, 8: @text+6 }

fn @show(ptr) {
b0:
  v0:ptr = param 0
  v1:i64 = bitcast v0
  call @print(v1)
  ret
}

fn @shifts(ptr, ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = shl v0, v1
  call @show(v2)
  v3:ptr = lshr v0, v1
  call @show(v3)
  v4:ptr = ashr v0, v1
  call @show(v4)
  ret
}

export fn @main() -> i32 {
b0:
  ; through memory: 4 bytes each
  v0:ptr = slot 16, 4
  v1:ptr = addr @text
  store v1, v0
  v2:ptr = addr @table
  v3:ptr = load v2
  store v3, v0+4
  v4:i32 = load v0+4
  v5:ptr = load v0
  v6:i8 = load v5+3
  v7:i64 = zext v6
  call @print(v7)
  v8:ptr = load v0+4
  v9:i8 = load v8
  v10:i64 = zext v9
  call @print(v10)
  v11:ptr = load v2+8
  v12:i8 = load v11
  v13:i64 = zext v12
  call @print(v13)
  v14:i64 = bitcast v3
  v15:i32 = trunc v14
  v16:i8 = icmp eq v4, v15
  v17:i64 = zext v16
  call @print(v17)
  ; arithmetic modulo 2^32, unsigned
  v20:ptr = iconst 4294967280
  v21:ptr = iconst 32
  v22:ptr = add v20, v21
  call @show(v22)
  v23:ptr = sub v21, v20
  call @show(v23)
  v24:ptr = mul v20, v21
  call @show(v24)
  v25:ptr = sdiv v20, v21
  call @show(v25)
  v26:ptr = srem v20, v21
  call @show(v26)
  v27:i8 = icmp slt v20, v21
  v28:i64 = zext v27
  call @print(v28)
  v29:i8 = icmp sgt v20, v21
  v30:i64 = zext v29
  call @print(v30)
  v31:ptr = iconst 4
  call @shifts(v20, v31)
  v32:ptr = iconst 33
  call @shifts(v20, v32)
  v33:ptr = iconst 70
  call @shifts(v20, v33)
  v34:ptr = ashr v20, v31
  call @show(v34)
  v35:ptr = shl v20, v32
  call @show(v35)
  ; conversions
  v36:f64 = sitofp v20
  v37:i64 = fptosi v36
  call @print(v37)
  v38:f64 = fconst 3000000000.5
  v39:ptr = fptoui v38
  call @show(v39)
  v40:i64 = iconst -1
  v41:ptr = bitcast v40
  call @show(v41)
  v42:f64 = bitcast v20
  v43:i64 = bitcast v42
  call @print(v43)
  switch v20, [4294967280: b1, 18446744073709551600: b2], b2
b1:
  v44:i32 = iconst 1
  ret v44
b2:
  v45:i32 = iconst 2
  ret v45
}
"#
        ),
    );
}

/// Results beyond eax, edx and ecx: the floats and the integers in xmm0 to
/// xmm5 (eight results fill them, an `i64` in one); and a structure returned
/// through an address the callee takes off the stack.
#[test]
fn results_in_xmm_registers_and_sret() {
    let mut text = String::from(PRINT);
    let mut types = vec![];
    let mut g = Gen::new();
    let x = g.val("i64", "param 0");
    let y = g.val("f64", "param 1");
    let mut values = vec![];
    for i in 0..8 {
        let (ty, v) = match i % 4 {
            0 => {
                let k = g.val("i64", &format!("iconst {}", i * 1_000_000_007i64));
                ("i64", g.val("i64", &format!("mul {x}, {k}")))
            }
            1 => {
                let k = g.val("f64", &format!("fconst {i}.25"));
                ("f64", g.val("f64", &format!("fmul {y}, {k}")))
            }
            2 => {
                let t = g.val("i32", &format!("trunc {x}"));
                let k = g.val("i32", &format!("iconst {}", i * 3));
                ("i32", g.val("i32", &format!("add {t}, {k}")))
            }
            _ => {
                let t = g.val("f32", &format!("fptrunc {y}"));
                ("f32", g.val("f32", &format!("fadd {t}, {t}")))
            }
        };
        types.push(ty);
        values.push(v);
    }
    for (i, v) in values.iter().enumerate().skip(1) {
        g.line(&format!("retx {i}, {v}"));
    }
    g.line(&format!("ret {}", values[0]));
    writeln!(text, "fn @many(i64, f64) -> ({}) {{\nb0:\n{}}}\n", types.join(", "), g.text).unwrap();
    text.push_str(
        r#"
fn @make(sret ptr, i32, i64, f64) {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i64 = param 2
  v3:f64 = param 3
  store v2, v0
  store v1, v0+8
  store v3, v0+12
  ret
}
"#,
    );
    let mut g = Gen::new();
    let x = g.val("i64", "iconst -123456789123");
    let y = g.val("f64", "fconst 1.5");
    let r = g.val(types[0], &format!("call @many({x}, {y})"));
    let mut results = vec![r];
    for (i, ty) in types.iter().enumerate().skip(1) {
        results.push(g.val(ty, &format!("result {}, {i}", results[0])));
    }
    for (v, ty) in results.iter().zip(&types) {
        match *ty {
            "f64" | "f32" => {
                let w = if *ty == "f32" { g.val("f64", &format!("fpext {v}")) } else { v.clone() };
                let k = g.val("f64", "fconst 1000.0");
                let m = g.val("f64", &format!("fmul {w}, {k}"));
                let i = g.val("i64", &format!("fptosi {m}"));
                g.print("i64", &i);
            }
            _ => g.print(ty, v),
        }
    }
    let s = g.val("ptr", "slot 20, 8");
    let a = g.val("i32", "iconst -7");
    g.line(&format!("call @make(sret {s}, {a}, {x}, {y})"));
    let f = g.val("ptr", "addr @make");
    let s2 = g.val("ptr", "slot 20, 8");
    g.line(&format!("call_ind {f}(sret {s2}, {a}, {x}, {y})"));
    for slot in [&s, &s2] {
        let l = g.val("i64", &format!("load {slot}"));
        g.print("i64", &l);
        let l = g.val("i32", &format!("load {slot}+8"));
        g.print("i32", &l);
        let l = g.val("f64", &format!("load {slot}+12"));
        let l = g.val("i64", &format!("fptosi {l}"));
        g.print("i64", &l);
    }
    let ret = g.val("i32", "iconst 5");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check("xmm-results", &text);
}

/// A function of results `types` (made from its parameters), then callers
/// that read only the value of its call, the first two results, all of them,
/// or only the value of a call through its address, each with a full frame
/// around the call: a slot, and more values live across it than registers.
/// What they print shows whether the results unread overwrote anything.
fn unread_results(types: &[&str]) -> String {
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let a = g.val("i32", "param 0");
    let b = g.val("i64", "param 1");
    let c = g.val("f64", "param 2");
    let mut values = vec![];
    for (i, ty) in types.iter().enumerate() {
        let k = (i as i64 + 1) * 1_000_000_007;
        values.push(match *ty {
            "i64" => {
                let k = g.val("i64", &format!("iconst {k}"));
                g.val("i64", &format!("mul {b}, {k}"))
            }
            "f64" => {
                let k = g.val("f64", &format!("fconst {i}.25"));
                g.val("f64", &format!("fmul {c}, {k}"))
            }
            "f32" => {
                let t = g.val("f32", &format!("fptrunc {c}"));
                g.val("f32", &format!("fadd {t}, {t}"))
            }
            ty => {
                let k = g.val("i32", &format!("iconst {}", k % 1000));
                let s = g.val("i32", &format!("add {a}, {k}"));
                if ty == "i32" { s } else { g.val(ty, &format!("trunc {s}")) }
            }
        });
    }
    for (i, v) in values.iter().enumerate().skip(1) {
        g.line(&format!("retx {i}, {v}"));
    }
    g.line(&format!("ret {}", values[0]));
    writeln!(text, "fn @many(i32, i64, f64) -> ({}) noinline {{\nb0:\n{}}}\n", types.join(", "), g.text).unwrap();
    // An integer of 64 bits from a value, a float times 1000.
    let widen = |g: &mut Gen, ty: &str, v: &str| match ty {
        "i64" => v.to_string(),
        "f32" | "f64" => {
            let w = if ty == "f32" { g.val("f64", &format!("fpext {v}")) } else { v.to_string() };
            let k = g.val("f64", "fconst 1000.0");
            let m = g.val("f64", &format!("fmul {w}, {k}"));
            g.val("i64", &format!("fptosi {m}"))
        }
        _ => g.val("i64", &format!("sext {v}")),
    };
    let callers = [("first", 1, false), ("two", 2, false), ("all", types.len(), false), ("through", 1, true)];
    for (name, read, indirect) in callers {
        let mut g = Gen::new();
        let p = g.val("i64", "param 0");
        let s = g.val("ptr", "slot 64, 8");
        for k in 0..8 {
            let m = g.val("i64", &format!("iconst {}", 3 * k + 1));
            let x = g.val("i64", &format!("mul {p}, {m}"));
            g.line(&format!("store {x}, {s}+{}", 8 * k));
        }
        let mut live = vec![];
        for k in 0..12 {
            let m = g.val("i64", &format!("iconst {}", 1000 * k + 13));
            live.push(("i64", g.val("i64", &format!("xor {p}, {m}"))));
        }
        let pf = g.val("f64", &format!("sitofp {p}"));
        for k in 0..6 {
            let m = g.val("f64", &format!("fconst {k}.5"));
            live.push(("f64", g.val("f64", &format!("fadd {pf}, {m}"))));
        }
        let a = g.val("i32", &format!("trunc {p}"));
        let call = if indirect {
            let f = g.val("ptr", "addr @many");
            format!("call_ind {f}({a}, {p}, {pf})")
        } else {
            format!("call @many({a}, {p}, {pf})")
        };
        let r = g.val(types[0], &call);
        let mut results = vec![(types[0], r.clone())];
        for (i, &ty) in types.iter().enumerate().take(read).skip(1) {
            results.push((ty, g.val(ty, &format!("result {r}, {i}"))));
        }
        let mut sum = g.val("i64", "iconst 0");
        let m = g.val("i64", "iconst 31");
        for &(ty, ref v) in results.iter().chain(&live) {
            let w = widen(&mut g, ty, v);
            let x = g.val("i64", &format!("mul {sum}, {m}"));
            sum = g.val("i64", &format!("add {x}, {w}"));
        }
        for k in 0..8 {
            let l = g.val("i64", &format!("load {s}+{}", 8 * k));
            let x = g.val("i64", &format!("mul {sum}, {m}"));
            sum = g.val("i64", &format!("add {x}, {l}"));
        }
        for (ty, v) in &results {
            let w = widen(&mut g, ty, v);
            g.print("i64", &w);
        }
        g.line(&format!("ret {sum}"));
        writeln!(text, "fn @{name}(i64) -> i64 noinline {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    let mut live: Vec<String> = (0..6).map(|k| g.val("i64", &format!("iconst {}", 7919 * k + 3))).collect();
    for (k, (name, ..)) in callers.iter().enumerate() {
        let x = g.val("i64", &format!("iconst {}", 987_654_321 - 123_456_789 * k as i64));
        let r = g.val("i64", &format!("call @{name}({x})"));
        g.print("i64", &r);
        let y = g.val("i64", &format!("add {r}, {}", live[k]));
        live.push(y);
    }
    for v in &live {
        g.print("i64", v);
    }
    let z = g.val("i32", "iconst 7");
    g.line(&format!("ret {z}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    text
}

/// Callers that read none of the further results of a call, or only some:
/// results beyond eax, edx and ecx went on the stack, where such a caller
/// left no room for them, and overwrote its slots and saved registers.
#[test]
fn unread_results_overwrite_nothing() {
    check("unread-ints", &unread_results(&["i32", "i64", "f64", "i8", "i64", "f32", "i64", "i16"]));
    check("unread-i64", &unread_results(&["i64"; 7]));
    check("unread-words", &unread_results(&["i32", "i32", "i32", "i64", "i16", "i64", "i64", "i8", "i64"]));
    check("unread-floats", &unread_results(&["f64", "f64", "f32", "f64", "i16", "f64", "f64", "i8", "f64"]));
}

/// Results that the registers cannot hold are refused: a caller that reads
/// only the first ones could not leave room for the others.
#[test]
fn too_many_results_are_refused() {
    let compile = |text: &str| {
        let m = parse::module(text).unwrap();
        verify::module(&m).unwrap();
        ryvex_x86::compile_executable(&m)
    };
    // Seven floats: st0 and six XMM registers; not after an integer.
    compile(&unread_results(&["f64"; 7])).unwrap();
    let e = compile(&unread_results(&["i32", "f64", "f64", "f64", "f64", "f64", "f64", "f64"])).expect_err("7 floats");
    assert!(e.to_string().contains("@many: more results than the registers of i686 hold"), "{e}");
    compile(&unread_results(&["i64"; 7])).unwrap();
    let e = compile(&unread_results(&["i64"; 8])).expect_err("eight i64");
    assert!(e.to_string().contains("more results than the registers of i686 hold"), "{e}");
    // A caller that reads more results than the registers hold, of a
    // function it does not define.
    let reads: String = (1..=8).map(|i| format!("  v{i}:i64 = result v0, {i}\n")).collect();
    let m = parse::module(&format!("fn @f() -> i32 {{\nb0:\n  v0:i32 = call @g()\n{reads}  ret v0\n}}\n")).unwrap();
    let e = ryvex_x86::compile_function(&m.functions[0]).expect_err("eight i64 read");
    assert_eq!(e.to_string(), "@f: v0 reads more results than the registers of i686 hold");
}

/// 64-bit integers: carries between the halves, shifts by a variable count
/// across 32, products and quotients of large values, in a loop.
#[test]
fn integers_of_64_bits() {
    check(
        "i64",
        &format!(
            "{PRINT}{}",
            r#"
fn @mix(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = mul v0, v1
  v3:i64 = iconst 63
  v4:i64 = and v1, v3
  v5:i64 = shl v0, v4
  v6:i64 = lshr v2, v4
  v7:i64 = ashr v2, v4
  v8:i64 = xor v5, v6
  v9:i64 = add v8, v7
  v10:i64 = iconst 1
  v11:i64 = or v1, v10
  v12:i64 = udiv v9, v11
  v13:i64 = srem v9, v11
  v14:i64 = sub v12, v13
  v15:i8 = icmp ult v14, v9
  v16:i64 = select v15, v14, v9
  ret v16
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 40
  v3:i64 = iconst 6364136223846793005
  v4:i64 = iconst 1442695040888963407
  jump b1
b1:
  v5:i64 = phi [b0: v0], [b2: v12]
  v6:i64 = phi [b0: v3], [b2: v10]
  v7:i8 = icmp slt v5, v2
  br v7, b2, b3
b2:
  v8:i64 = mul v6, v3
  v9:i64 = add v8, v4
  v10:i64 = call @mix(v9, v5)
  call @print(v10)
  v12:i64 = add v5, v1
  jump b1
b3:
  v13:i32 = trunc v6
  ret v13
}
"#
        ),
    );
}

/// A module whose functions unwind: R_386_PC32 in the tables, R_386_32 in
/// the objects of 4 bytes that hold addresses.
#[test]
fn unwinding_tables() {
    use ryvex_codegen::Backend;
    let m = parse::module(include_str!("../../ryvex-ir/tests/unwind.ry-ir")).unwrap();
    check_tables(&ryvex_x86::I686.compile(&m).unwrap(), 4, "R_386_PC32", "R_386_32");
}

/// The tables of unwinding in the object of a module, written out and read
/// back by `llvm-readelf` when it is there: an entry of `.eh_frame` per
/// function, a table of landing pads per function that has some, the
/// addresses of the personality and of the types in objects of `slot`
/// bytes; the tables are relocated by `relative` and these objects by
/// `absolute`. The executables RYVEX links have no unwinder: such programs
/// run in the tests of `ryvex-llvm`, linked with the C++ library.
fn check_tables(obj: &ryvex_codegen::Object, slot: usize, relative: &str, absolute: &str) {
    let section = |name: &str| obj.data.iter().filter(|d| d.section.as_deref() == Some(name)).count();
    let frames = obj.data.iter().find(|d| d.section.as_deref() == Some(".eh_frame")).expect("an .eh_frame");
    let described = frames.relocs.iter().filter(|r| obj.functions.iter().any(|f| f.name == r.symbol)).count();
    assert_eq!((section(".eh_frame"), described), (1, obj.functions.len()));
    // @guarded and @main have landing pads; @write_all has a personality
    // but none.
    assert_eq!(section(".gcc_except_table"), 2);
    let slots: Vec<_> = obj.data.iter().filter(|d| d.name.starts_with("DW.ref.")).collect();
    assert_eq!(slots.len(), 3);
    assert!(slots.iter().all(|d| d.writable && d.bytes.len() == slot && d.align as usize == slot));
    let dir = TempDir::new("tables");
    let path = dir.0.join("unwind.o");
    std::fs::write(&path, ryvex_codegen::elf::write_object(obj).unwrap()).unwrap();
    let Ok(out) = Command::new("llvm-readelf").arg("-r").arg(&path).output() else {
        eprintln!("llvm-readelf is missing: the relocations are not read");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let (mut section, mut seen) = ("", 0);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            section = rest.split('\'').next().unwrap();
        } else if line.starts_with("0000") {
            // MIPS64 gives three types: the first, then none.
            let kind = line.split_whitespace().nth(2).unwrap().split('/').next().unwrap();
            if section.ends_with(".eh_frame") || section.ends_with(".gcc_except_table") {
                assert_eq!(kind, relative, "{section}: {line}");
                seen += 1;
            } else if section.ends_with(".data") {
                assert_eq!(kind, absolute, "{section}: {line}");
                seen += 1;
            }
        }
    }
    // A function each, the personality, the two tables of landing pads,
    // the two types of @guarded, the three objects.
    assert_eq!(seen, obj.functions.len() + 1 + 2 + 2 + 3, "{text}");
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

/// The multiplication-additions of floats: i686 has no fused multiplication-addition, so that `fma` and
/// `fmaf` of the C library compute `fma`, and a multiplication then an
/// addition `fmuladd`, which runs as the interpreter computes it.
#[test]
fn multiplication_additions_call_the_c_library() {
    use ryvex_codegen::Backend;
    let text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let m = parse::module(text).unwrap();
    let obj = ryvex_x86::I686.compile(&m).unwrap();
    let called: Vec<&str> = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str()).collect();
    assert!(called.contains(&"fma") && called.contains(&"fmaf"), "{called:?}");
    // `fmuladd` alone: the products of the file are exact there.
    let fmuladd: String = text.lines().map(|l| l.replace(" = fma v", " = fmuladd v") + "\n").collect();
    check("fmuladd", &fmuladd);
    // Of vectors, lane by lane: a call per lane of `fma`.
    let text = include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir");
    let obj = ryvex_x86::I686.compile(&parse::module(text).unwrap()).unwrap();
    let called = obj.functions.iter().flat_map(|f| &f.relocs).filter(|r| r.symbol == "fma" || r.symbol == "fmaf");
    assert_eq!(called.count(), 4 * (2 + 4) + 2 * (4 + 8) + 7 * (2 + 4 + 4 + 8) + 4 + 8);
    check("fma-vectors", text);
}

/// The operations of floats read their operands from memory: a load read
/// once by the addition after it in its block (`addsd d, [s + 8i + 40]`),
/// and the loads out of the loop that the loop reads again
/// (`ryvex_codegen::reread`): `s->hi` of `x > hi` (`ucomisd x, [hi]`),
/// `s->lo` of `lo < x`, of `lo == x`, of `x - lo` (`subsd d, [lo]`) and
/// of `lo + 1.25` after the loop (`addsd d, [lo]`), `s->k` of `k * t`
/// (`mulsd d, [k]`); few integers are live in the loop, whose memory
/// operands find `s` in its register. The loop after it writes `s->lo`,
/// loaded again before the next one.
#[test]
fn operands_of_floats_in_memory() {
    let text = format!(
        "{PRINT}{}",
        r#"
data mut @s align 8 = zeroes 104
export fn @main() -> i32 {
b0:
  v1:ptr = addr @s
  v2:ptr = iconst 0
  v3:ptr = iconst 1
  v4:ptr = iconst 8
  v5:ptr = iconst 3
  v6:f64 = fconst 2.5
  v7:ptr = iconst 4
  v8:f64 = fconst 0
  v9:f64 = fconst 0.75
  v50:f64 = fconst 6
  v51:f64 = fconst 1.25
  store v6, v1 typed f64 in 1 at 0 to 8
  store v50, v1+8 typed f64 in 1 at 8 to 16
  store v9, v1+16 typed f64 in 1 at 16 to 24
  jump b1
b1:
  v10:ptr = phi [b0: v2], [b3: v30]
  v11:f64 = phi [b0: v8], [b3: v24]
  v12:f64 = load v1 typed f64 in 1 at 0 to 8
  v13:f64 = load v1+8 typed f64 in 1 at 8 to 16
  v14:f64 = load v1+16 typed f64 in 1 at 16 to 24
  jump b2
b2:
  v15:ptr = phi [b1: v2], [b2: v21]
  v16:f64 = phi [b1: v11], [b2: v24]
  v17:ptr = shl v15, v5
  v19:ptr = add v1, v17
  v20:f64 = load v19+32 typed f64
  v53:f64 = load v19+40 typed f64
  v43:f64 = fsub v20, v12
  v44:f64 = fmul v14, v43
  v45:f64 = fadd v44, v53
  v40:i8 = fcmp ogt v20, v13
  v46:f64 = select v40, v45, v51
  v41:i8 = fcmp olt v12, v20
  v47:f64 = select v41, v46, v9
  v42:i8 = fcmp oeq v12, v20
  v48:f64 = select v42, v6, v47
  v24:f64 = fadd v16, v48
  v21:ptr = add v15, v3
  v25:i8 = icmp ult v21, v4
  br v25, b2, b3
b3:
  v26:f64 = fadd v12, v51
  store v26, v1 typed f64 in 1 at 0 to 8
  v27:ptr = shl v10, v5
  v29:ptr = add v1, v27
  v52:f64 = fmul v26, v6
  store v52, v29+32 typed f64
  v30:ptr = add v10, v3
  v31:i8 = icmp ult v30, v7
  br v31, b1, b4
b4:
  v54:f64 = fmul v24, v51
  v32:i64 = fptosi v54
  call @print(v32)
  v33:i32 = trunc v32
  ret v33
}
"#
    );
    check("float-memory", &text);
    let m = parse::module(&text).unwrap();
    let obj = ryvex_codegen::Backend::compile(&ryvex_x86::I686, &m).unwrap();
    let code = &obj.functions.iter().find(|f| f.name == "main").expect("main").code;
    // An instruction of SSE on a memory operand: the prefix, 0F, the
    // opcode, a ModRM byte whose mode is not 3 and whose base is not esp
    // (the conversion of the result compares with a constant of the
    // frame).
    let count = |prefix: u8, op: u8| {
        code.windows(4).filter(|w| w[..3] == [prefix, 0x0f, op] && w[3] >> 6 != 3 && w[3] & 7 != 4).count()
    };
    assert_eq!(count(0x66, 0x2e), 3, "ucomisd {code:02x?}");
    assert_eq!(count(0xf2, 0x5c), 1, "subsd {code:02x?}");
    assert_eq!(count(0xf2, 0x59), 1, "mulsd {code:02x?}");
    assert_eq!(count(0xf2, 0x58), 2, "addsd {code:02x?}");
}

/// The bits of a value compared with 0 ([`ryvex_codegen::bits`]), as the
/// interpreter has them.
#[test]
fn bits_compared_with_zero() {
    check("tested_bits", &ryvex_codegen::bits::sample_program());
}

/// `x & mask` read only by what compares it with 0 is not made: `test`. (The
/// bytes are those of llvm-mc.)
#[test]
fn bits_are_tested_without_an_and() {
    let code = |ty: &str, mask: &str, cond: &str| {
        let text = format!(
            "export fn @f({ty}, {ty}) -> i8 {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = {mask}\n  v2:{ty} = and v0, v1\n  \
             v3:{ty} = iconst 0\n  v4:i8 = icmp {cond} v2, v3\n  ret v4\n}}\n"
        );
        ryvex_x86::compile_function(&parse::module(&text).unwrap().functions[0]).unwrap().code
    };
    let cases: [(&str, &str, &str, &[u8]); 5] = [
        // test al, 0x80; sete
        ("i32", "iconst 128", "eq", &[0xf6, 0xc0, 0x80, 0x0f, 0x94]),
        // test eax, 0x80; setl: the sign is bit 31, not that of the byte.
        ("i32", "iconst 128", "slt", &[0xf7, 0xc0, 0x80, 0, 0, 0, 0x0f, 0x9c]),
        // Of the low half, of the high half.
        ("i64", "iconst 1", "ne", &[0xf6, 0xc0, 1, 0x0f, 0x95]),
        ("i64", "iconst 4294967296", "ne", &[0xf6, 0xc0, 1, 0x0f, 0x95]),
        // test eax, ecx; setne
        ("i32", "param 1", "ne", &[0x85, 0xc8, 0x0f, 0x95]),
    ];
    for (ty, mask, cond, want) in cases {
        let code = code(ty, mask, cond);
        assert!(code.windows(want.len()).any(|w| w == want), "{ty} {mask} {cond}: {code:02x?}");
    }
}
