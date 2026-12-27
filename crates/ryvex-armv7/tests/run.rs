//! Compiles programs of the IR to ARMv7 executables, runs them under
//! `qemu-arm`, and compares with the interpreter, with the memory of
//! 32-bit pointers. Each program runs as written (-O0) and optimized for the
//! target (-O2). The programs of `bench` run too. Each one runs three ways:
//! in A32, in Thumb-2, and with its functions in one set and the other by
//! turns, which call each other.
//!
//! Each also runs in A32 for the older processors ([`ryvex_codegen::arm`]),
//! on the processor qemu emulates for each, which refuses what it does
//! not have: ARMv4T without VFP on the TI925T, ARMv5TE without VFP on the
//! ARM926EJ-S, ARMv6 with VFPv2 on the ARM1136JF-S (the hard-float
//! convention, and the soft-float one), ARMv6KZ on the ARM1176JZF-S, and
//! ARMv7-A without VFP (`-mfloat-abi=soft`) on the Cortex-A8. Without VFP,
//! the functions of the run-time ABI are those RYVEX writes
//! ([`ryvex_armv7::softfloat`]); a function whose results would be in the
//! registers of VFP is refused there.

use ryvex_codegen::arm::Profile;
use ryvex_ir::{DataLayout, Module, interp, parse, verify};
use ryvex_opt::Level;
use std::fmt::Write;
use std::path::PathBuf;
use std::process::Command;

const QEMU: &str = "qemu-arm";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-armv7-{name}-{}", std::process::id()));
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

/// Writes an executable and runs it under qemu-arm, when it is
/// installed.
fn run(dir: &TempDir, name: &str, exe: &[u8]) -> Vec<(&'static str, std::process::Output)> {
    run_on(dir, name, exe, None)
}

/// The older processors each program runs on too: a name, the profile of
/// the code, the processor of qemu.
fn older() -> Vec<(&'static str, Profile, &'static str)> {
    let p = |name: &str| Profile::parse_name(name).unwrap();
    vec![
        ("armv4t", p("armv4t"), "ti925t"),
        ("armv5te", p("armv5te"), "arm926"),
        ("armv6", p("armv6+vfp-hf"), "arm1136"),
        ("armv6-softfp", p("armv6+vfp"), "arm1136"),
        ("armv6kz", p("armv6kz+vfp-hf"), "arm1176"),
        ("armv7-soft", p("armv7-a"), "cortex-a8"),
    ]
}

/// [`run`] on a processor of qemu (`-cpu`).
fn run_on(dir: &TempDir, name: &str, exe: &[u8], cpu: Option<&str>) -> Vec<(&'static str, std::process::Output)> {
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut runs = vec![];
    if have_qemu() {
        let mut cmd = Command::new(QEMU);
        if let Some(cpu) = cpu {
            cmd.args(["-cpu", cpu]);
        }
        runs.extend(output(cmd.arg(&path)).map(|o| ("qemu", o)));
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
    let programs: [(&str, &Module); 2] = [("O0", &m), ("O2", &optimized)];
    let mut exes: Vec<(String, Vec<u8>, Option<&str>)> = vec![];
    for (level, m) in programs {
        let a32 = ryvex_armv7::compile_executable(m).unwrap_or_else(|e| panic!("{name} -{level}: {e}"));
        let thumb = ryvex_codegen::thumb::with(true, || ryvex_armv7::compile_executable(m))
            .unwrap_or_else(|e| panic!("{name} -{level} -mthumb: {e}"));
        let mixed = mixed_executable(m).unwrap_or_else(|e| panic!("{name} -{level} (mixed): {e}"));
        exes.push((level.to_string(), a32, None));
        exes.push((format!("{level}-thumb"), thumb, None));
        exes.push((format!("{level}-mixed"), mixed, None));
        for (tag, profile, cpu) in older() {
            match ryvex_codegen::arm::with(profile, || ryvex_armv7::compile_executable(m)) {
                Ok(exe) => exes.push((format!("{level}-{tag}"), exe, Some(cpu))),
                // Results beyond r0 to r3 are in the registers of VFP.
                Err(e) if !profile.hard_float && e.0.contains("more results than the registers") => {}
                Err(e) => panic!("{name} -{level} ({tag}): {e}"),
            }
        }
    }
    let dir = TempDir::new(name);
    for (level, exe, cpu) in exes {
        for (how, out) in run_on(&dir, &format!("{name}-{level}"), &exe, cpu) {
            let level = &level;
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

/// The executable of [`ryvex_armv7::compile_executable`] with the functions
/// of the program in A32 and in Thumb-2 by turns (`_start`, in A32, calls a
/// `main` in Thumb-2): two objects the linker joins, the calls between them
/// made `blx` where they change the set.
fn mixed_executable(m: &Module) -> ryvex_codegen::Result<Vec<u8>> {
    use ryvex_codegen::Backend;
    let mut module = m.clone();
    ryvex_codegen::runtime::link_into_32(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 4)?;
    let main_at = module.functions.iter().position(|f| f.name == "main").unwrap();
    let returns = module.functions[main_at].ret.is_some();
    // Each object calls functions of the other.
    for f in &mut module.functions {
        f.linkage = ryvex_ir::Linkage::Export;
    }
    for d in &mut module.data {
        d.linkage = ryvex_ir::Linkage::Export;
    }
    let (mut arm, mut thumb) = (module.clone(), module);
    arm.functions =
        arm.functions.into_iter().enumerate().filter(|(i, _)| (i + main_at) % 2 == 1).map(|f| f.1).collect();
    thumb.functions =
        thumb.functions.into_iter().enumerate().filter(|(i, _)| (i + main_at) % 2 == 0).map(|f| f.1).collect();
    thumb.data.clear();
    let mut a = ryvex_armv7::Armv7.compile(&arm)?;
    let t = ryvex_codegen::thumb::with(true, || ryvex_armv7::Armv7.compile(&thumb))?;
    assert!(t.functions.iter().all(|f| f.thumb));
    a.functions.insert(0, ryvex_codegen::runtime::start_calling(ryvex_armv7::start(returns), entry));
    ryvex_codegen::elf::link_executable(&[a, t], "_start")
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
data @msg align 1 = "Hello from RYVEX armv7\n"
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
    let exe = ryvex_armv7::compile_executable(&m).unwrap();
    assert!(exe.len() < 64 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
    check("system", text);
}

/// The Swift convention is compiled for x86-64 only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = ryvex_armv7::compile_executable(&m).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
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

/// A loop whose body is `adds` instructions long: a `b` reaches 32 MiB, so
/// the branches of a body of a few megabytes are of the one form there is.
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
    // The branch back to the loop: a `b` of more than the body.
    let m = parse::module(&text).unwrap();
    let spin = ryvex_armv7::compile_function(m.function("spin").unwrap()).unwrap();
    let longest = spin
        .code
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .filter(|w| w & 0x0f00_0000 == 0x0a00_0000)
        .map(|w| ((w << 8) as i32 >> 6).unsigned_abs())
        .max()
        .unwrap();
    assert!(longest as usize > spin.code.len() / 2, "{name}: {longest} in {}", spin.code.len());
    check(name, &text);
}

#[test]
fn branches_beyond_4_kib() {
    far_branches("far4k", 3000);
}

#[test]
fn branches_beyond_1_mib() {
    far_branches("far1m", 100_000);
}

/// A relocatable object for a system linker: ELF32, EM_ARM, version 5 of the
/// EABI with hard floats, `.rel` relocations.
#[test]
fn object_file() {
    use ryvex_codegen::Backend;
    let m = parse::module(include_str!("../../ryvex-x64/tests/arith.ry-ir")).unwrap();
    let obj = ryvex_armv7::Armv7.compile(&m).unwrap();
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    assert_eq!(&bytes[..6], b"\x7fELF\x01\x01");
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 40);
    assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 0x0500_0400);
    assert_eq!(u16::from_le_bytes([bytes[40], bytes[41]]), 52);
    assert!(ryvex_codegen::elf::section(&bytes, ".rel.text").unwrap().is_some());
    // The build attributes say what the code is: `llvm-objdump` reads
    // Thumb-2 with no `--triple`.
    let t = ryvex_codegen::thumb::with(true, || ryvex_armv7::Armv7.compile(&m)).unwrap();
    let dir = TempDir::new("object");
    let path = dir.0.join("thumb.o");
    std::fs::write(&path, ryvex_codegen::elf::write_object(&t).unwrap()).unwrap();
    let Ok(out) = Command::new("llvm-readelf").arg("-A").arg(&path).output() else {
        eprintln!("llvm-readelf is missing: the attributes are not decoded");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in ["Description: ARM v7", "Description: Thumb-2", "Description: VFPv3-D16", "Description: AAPCS VFP"] {
        assert!(text.contains(line), "{line}: {text}");
    }
    let Ok(out) = Command::new("llvm-objdump").arg("-d").arg(&path).output() else { return };
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && !text.contains("<unknown>") && text.contains("\tbx\tlr"), "{text}");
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
        let dir = TempDir::new(name);
        let mut exes = vec![(String::new(), ryvex_armv7::compile_executable(&m).unwrap(), None)];
        for (tag, profile, cpu) in older() {
            let exe = ryvex_codegen::arm::with(profile, || ryvex_armv7::compile_executable(&m)).unwrap();
            exes.push((format!("-{tag}"), exe, Some(cpu)));
        }
        for (tag, exe, cpu) in exes {
            for (how, out) in run_on(&dir, &format!("{name}{tag}"), &exe, cpu) {
                // Killed by a signal (qemu reports it as a status above 128).
                assert!(
                    out.status.code().is_none_or(|c| c > 128),
                    "{name}{tag} ({how}): {:?} {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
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

/// Results beyond r0 to r3: the integers left in the `d` registers with
/// the floats (eleven results fill them); and a structure returned through
/// an address the callee takes off the stack.
#[test]
fn results_in_the_d_registers_and_sret() {
    let mut text = String::from(PRINT);
    let mut types = vec![];
    let mut g = Gen::new();
    let x = g.val("i64", "param 0");
    let y = g.val("f64", "param 1");
    let mut values = vec![];
    for i in 0..11 {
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
    check("many-results", &text);
}

/// Results that the registers cannot hold are refused: a caller that reads
/// only the first ones could not reserve the place of the others.
#[test]
fn too_many_results_are_refused() {
    let mut body = String::new();
    for i in 0..9 {
        writeln!(body, "  v{i}:f64 = fconst {i}.5").unwrap();
    }
    for i in 1..9 {
        writeln!(body, "  retx {i}, v{i}").unwrap();
    }
    let types = ["f64"; 9].join(", ");
    let text = format!(
        "fn @nine() -> ({types}) {{\nb0:\n{body}  ret v0\n}}\n\nexport fn @main() -> i32 {{\nb0:\n  v0:f64 = call @nine()\n  v1:i32 = iconst 0\n  ret v1\n}}\n"
    );
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let e = ryvex_armv7::compile_executable(&m).expect_err("nine f64 results");
    assert!(e.to_string().contains("more results than the registers of ARMv7 hold"), "{e}");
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

/// A module whose functions unwind: an entry of the index of ARM per
/// function, those without landing pads in the compact model (in the index
/// itself when their instructions fit in it), those with landing pads with
/// the personality and their data in `.ARM.extab`; the addresses of the
/// types in objects of 4 bytes. `llvm-readelf --unwind` decodes the tables
/// when it is there, the relocations are those of ARM. The executables
/// RYVEX links have no unwinder: such programs run in the tests of
/// `ryvex-llvm`, linked with the C++ library.
#[test]
fn unwinding_tables() {
    // @half divides by 3: a division by 2 would be shifts, no call.
    let program = include_str!("../../ryvex-ir/tests/unwind.ry-ir").replace("v1:i64 = iconst 2", "v1:i64 = iconst 3");
    let m = parse::module(&program).unwrap();
    use ryvex_codegen::Backend;
    let obj = ryvex_armv7::Armv7.compile(&m).unwrap();
    let section = |name: &str| obj.data.iter().filter(|d| d.section.as_deref() == Some(name)).collect::<Vec<_>>();
    let (index, extab) = (section(".ARM.exidx"), section(".ARM.extab"));
    assert_eq!((index.len(), extab.len()), (1, 1));
    // Two words per function, the first one to the function.
    assert_eq!(index[0].bytes.len(), 8 * obj.functions.len());
    let to_functions: Vec<&str> = index[0]
        .relocs
        .iter()
        .filter(|r| r.offset % 8 == 0 && r.form == ryvex_ir::RelocForm::Prel31)
        .map(|r| r.symbol.as_str())
        .collect();
    let names: Vec<&str> = obj.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(to_functions, names);
    // @may_throw and @write_all call nothing: nothing is unwound from them.
    // @half saves fp and lr alone around the call of the division of `i64`:
    // its instructions fit in the index, with the first compact routine.
    // The division saves all of them: its own are in `.ARM.extab`, with the
    // second one.
    let word = |name: &str| {
        let i = names.iter().position(|n| *n == name).unwrap();
        u32::from_le_bytes(index[0].bytes[8 * i + 4..8 * i + 8].try_into().unwrap())
    };
    assert_eq!((word("may_throw"), word("write_all")), (1, 1));
    let routines: Vec<&str> =
        index[0].relocs.iter().filter(|r| r.form == ryvex_ir::RelocForm::Needs).map(|r| r.symbol.as_str()).collect();
    let compact = ["__aeabi_unwind_cpp_pr0", "__aeabi_unwind_cpp_pr1"];
    assert_eq!(routines, compact, "@half and the division it calls");
    let personality = extab[0].relocs.iter().filter(|r| r.symbol == "__gxx_personality_v0").count();
    assert_eq!(personality, 2, "@guarded and @main");
    let slots: Vec<_> = obj.data.iter().filter(|d| d.name.starts_with("DW.ref.")).collect();
    assert_eq!(slots.len(), 2, "_ZTIi and _ZTId");
    assert!(slots.iter().all(|d| d.writable && d.bytes.len() == 4 && d.align == 4));
    let dir = TempDir::new("tables");
    let path = dir.0.join("unwind.o");
    std::fs::write(&path, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    let Ok(out) = Command::new("llvm-readelf").arg("-r").arg("--unwind").arg(&path).output() else {
        eprintln!("llvm-readelf is missing: the tables are not decoded");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    let count = |what: &str| text.matches(what).count();
    assert_eq!(count("Entry {"), obj.functions.len(), "{text}");
    assert_eq!((count("Model: CantUnwind"), count("Model: Generic"), count("PersonalityIndex: 1")), (3, 2, 1));
    assert_eq!(count("PersonalityIndex: 0"), 1);
    // @half: `vsp = fp`, then fp and lr. The division: `vsp = fp`, down to
    // r4, then all the registers in one mask.
    assert!(text.contains("0x9B      ; vsp = r11\n          0x84 0x80 ; pop {fp, lr}"), "{text}");
    let all = "0x84 0xFF ; pop {r4, r5, r6, r7, r8, r9, r10, fp, lr}";
    let down = "0x9B      ; vsp = r11\n          0x46      ; vsp = vsp - 28";
    assert!(text.contains(&format!("{down}\n          {all}")), "{text}");
    let (mut section, mut seen) = ("", 0);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            section = rest.split('\'').next().unwrap();
        } else if line.starts_with("0000") {
            let kind = line.split_whitespace().nth(2).unwrap();
            let allowed: &[&str] = match section {
                ".rel.ARM.exidx" => &["R_ARM_PREL31", "R_ARM_NONE"],
                ".rel.ARM.extab" => &["R_ARM_PREL31", "R_ARM_REL32"],
                ".rel.data" => &["R_ARM_ABS32"],
                _ => continue,
            };
            assert!(allowed.contains(&kind), "{section}: {line}");
            seen += 1;
        }
    }
    // Two words per function but one for those that call nothing and for
    // @half, the routines, the personality twice, the four types of @guarded (two of
    // its lists of exception specifications), the two objects.
    assert_eq!(seen, 2 * obj.functions.len() - 4 + 2 + 2 + 4 + 2, "{text}");
}

/// The programs of `bench`: with their large counts divided by 1000 against
/// the interpreter; then as they are, beyond what the interpreter runs in
/// time, the same at -O0 and -O2 (and, for the loop, the sum it computes).
#[test]
fn bench_programs() {
    let dir_of = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir_of)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "ry-ir"))
        .collect();
    files.sort();
    assert!(!files.is_empty());
    for file in files {
        let name = file.file_stem().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&file).unwrap();
        let small: String = text
            .lines()
            .map(|l| match l.split_once("iconst ") {
                Some((head, n)) if n.trim().parse::<u64>().is_ok_and(|n| n >= 1_000_000) => {
                    format!("{head}iconst {}", n.trim().parse::<u64>().unwrap() / 1000)
                }
                _ => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        check(&format!("bench-{name}-small"), &small);
        if !have_qemu() {
            continue;
        }
        let m = parse::module(&text).unwrap();
        let mut optimized = m.clone();
        ryvex_opt::optimize_for(&mut optimized, Level::O2, DataLayout::ILP32);
        let dir = TempDir::new(&format!("bench-{name}"));
        let mut statuses = vec![];
        for (level, m) in [("O0", &m), ("O2", &optimized)] {
            let exe = ryvex_armv7::compile_executable(m).unwrap();
            for (_, out) in run(&dir, &format!("{name}-{level}"), &exe) {
                statuses.push((level, out.status.code()));
            }
        }
        assert!(statuses.windows(2).all(|w| w[0].1 == w[1].1), "{name}: {statuses:?}");
        if name == "loop" {
            let sum: u64 = (0..50_000_000u64).map(|i| i * i % 7).sum();
            assert_eq!(statuses[0].1, Some((sum & 0xff) as i32), "{name}");
        }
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

/// The multiplication-additions of floats: VFPv3 has no fused multiplication-addition (`vfma` is of VFPv4), so that `fma` and
/// `fmaf` of the C library compute `fma`, and a multiplication then an
/// addition `fmuladd`, which runs as the interpreter computes it.
#[test]
fn multiplication_additions_call_the_c_library() {
    use ryvex_codegen::Backend;
    let text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let m = parse::module(text).unwrap();
    let obj = ryvex_armv7::Armv7.compile(&m).unwrap();
    let called: Vec<&str> = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str()).collect();
    assert!(called.contains(&"fma") && called.contains(&"fmaf"), "{called:?}");
    // `fmuladd` alone: the products of the file are exact there.
    let fmuladd: String = text.lines().map(|l| l.replace(" = fma v", " = fmuladd v") + "\n").collect();
    // Without VFP, `fma` and `fmaf` are called all the same, their floats
    // as integers, and `fmuladd` is a product and a sum of the run-time ABI.
    let armv4t = Profile::parse_name("armv4t").unwrap();
    let soft = |m: &Module| ryvex_codegen::arm::with(armv4t, || ryvex_armv7::Armv7Softfp.compile(m)).unwrap();
    let calls = |obj: &ryvex_codegen::Object| -> Vec<String> {
        obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.clone()).collect()
    };
    let called = calls(&soft(&m));
    assert!(called.iter().any(|c| c == "fma") && called.iter().any(|c| c == "fmaf"), "{called:?}");
    let called = calls(&soft(&parse::module(&fmuladd).unwrap()));
    for f in ["__aeabi_dmul", "__aeabi_dadd", "__aeabi_fmul", "__aeabi_fadd"] {
        assert!(called.iter().any(|c| c == f), "{f}: {called:?}");
    }
    check("fmuladd", &fmuladd);
    // Of vectors, lane by lane: a call per lane of `fma`.
    let text = include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir");
    let obj = ryvex_armv7::Armv7.compile(&parse::module(text).unwrap()).unwrap();
    let called = obj.functions.iter().flat_map(|f| &f.relocs).filter(|r| r.symbol == "fma" || r.symbol == "fmaf");
    assert_eq!(called.count(), 4 * (2 + 4) + 2 * (4 + 8) + 7 * (2 + 4 + 4 + 8) + 4 + 8);
    check("fma-vectors", text);
}

/// Floats in memory and products accumulated: `vldr` and `vstr` at the
/// offsets they hold and beyond, the accesses the IR says are misaligned
/// (`align 1`, `align 2`) and those whose alignment is only hinted through
/// the core registers; `c + a * b`, `a * b + c`, `c - a * b` and `a * b -
/// c` as `vmla`, `vmls` and `vnmls`, which round the product as `vmul` does.
#[test]
fn floats_in_memory_and_accumulated_products() {
    let mut text = String::from(PRINT);
    text.push_str("data mut @buf align 8 = zeroes 2304\n\n");
    let mut g = Gen::new();
    let base = g.val("ptr", "addr @buf");
    let mut k = 0;
    for f in ["f64", "f32"] {
        let ity = if f == "f32" { "i32" } else { "i64" };
        let places = [
            ("0", ""),
            ("8", ""),
            ("1016", ""),
            ("1020", " align 4"),
            ("1024", ""),
            ("2052", " align 4"),
            ("1", " align 1"),
            ("1034", " align 2"),
            ("1043", " hint 8"),
        ];
        for (off, how) in places {
            k += 1;
            let x = g.fconst(f, &format!("{k}.375"));
            g.line(&format!("store {x}, {base}+{off}{how}"));
            let back = g.val(f, &format!("load {base}+{off}{how}"));
            let bits = g.val(ity, &format!("bitcast {back}"));
            g.print(ity, &bits);
        }
        // Through an address computed far from the base.
        let far = g.val("ptr", "iconst 2056");
        let p = g.val("ptr", &format!("add {base}, {far}"));
        let x = g.fconst(f, "-6.5");
        g.line(&format!("store {x}, {p}"));
        let back = g.val(f, &format!("load {p}"));
        let bits = g.val(ity, &format!("bitcast {back}"));
        g.print(ity, &bits);
    }
    g.line("ret");
    writeln!(text, "fn @memory() {{\nb0:\n{}}}\n", g.text).unwrap();
    for f in ["f32", "f64"] {
        let ity = if f == "f32" { "i32" } else { "i64" };
        let mut g = Gen::new();
        let (a, b, c) = (g.val(f, "param 0"), g.val(f, "param 1"), g.val(f, "param 2"));
        for form in ["c+ab", "ab+c", "c-ab", "ab-c", "a+aa"] {
            let m =
                if form == "a+aa" { g.val(f, &format!("fmul {a}, {a}")) } else { g.val(f, &format!("fmul {a}, {b}")) };
            let r = match form {
                "c+ab" => g.val(f, &format!("fadd {c}, {m}")),
                "ab+c" => g.val(f, &format!("fadd {m}, {c}")),
                "c-ab" => g.val(f, &format!("fsub {c}, {m}")),
                "ab-c" => g.val(f, &format!("fsub {m}, {c}")),
                _ => g.val(f, &format!("fadd {a}, {m}")),
            };
            // A NaN prints as 0 (its sign and payload are the machine's).
            let ok = g.val("i8", &format!("fcmp oeq {r}, {r}"));
            let bits = g.val(ity, &format!("bitcast {r}"));
            let zero = g.val(ity, "iconst 0");
            let shown = g.val(ity, &format!("select {ok}, {bits}, {zero}"));
            g.print(ity, &shown);
        }
        // A product read twice is computed once.
        let m = g.val(f, &format!("fmul {b}, {c}"));
        let s = g.val(f, &format!("fadd {a}, {m}"));
        let t = g.val(f, &format!("fsub {s}, {m}"));
        let ok = g.val("i8", &format!("fcmp oeq {t}, {t}"));
        let bits = g.val(ity, &format!("bitcast {t}"));
        let zero = g.val(ity, "iconst 0");
        let shown = g.val(ity, &format!("select {ok}, {bits}, {zero}"));
        g.print(ity, &shown);
        g.line("ret");
        writeln!(text, "fn @acc_{f}({f}, {f}, {f}) {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    g.line("call @memory()");
    let values = ["0.1", "-3.75", "1e300", "7.0", "-0.0", "1e-310"];
    for x in values {
        for y in values {
            for z in ["0.3", "-1e300", "-0.0"] {
                for f in ["f32", "f64"] {
                    let (a, b, c) = (g.fconst(f, x), g.fconst(f, y), g.fconst(f, z));
                    g.line(&format!("call @acc_{f}({a}, {b}, {c})"));
                }
            }
        }
    }
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    // The instructions: `vmla`, `vmls` or `vnmls` for each product read
    // once, `vldr` for the aligned loads (those at 1024 and beyond from an
    // address computed; not those of the constants, from pc).
    use ryvex_codegen::Backend;
    let obj = ryvex_armv7::Armv7.compile(&parse::module(&text).unwrap()).unwrap();
    let words = |name: &str| -> Vec<u32> {
        let f = obj.functions.iter().find(|f| f.name == name).unwrap();
        f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    };
    let accumulated = |w: &u32| w & 0x0fa0_0e10 == 0x0e00_0a00;
    assert_eq!(words("acc_f64").iter().filter(|w| accumulated(w)).count(), 5);
    assert_eq!(words("acc_f32").iter().filter(|w| accumulated(w)).count(), 5);
    let vldr =
        words("memory").iter().filter(|&&w| w & 0x0f30_0e00 == 0x0d10_0a00 && w & 0x000f_0000 != 0x000f_0000).count();
    assert_eq!(vldr, 2 * 7, "the aligned loads");
    check("float-memory", &text);
}

/// A function of a hundred thousand instructions, half of its values in
/// memory, and one of as many constants: the time to compile them goes with
/// their length, in both instruction sets (it took minutes, each value
/// looking at all the others).
#[test]
fn a_long_function_does_not_take_a_long_time() {
    use ryvex_codegen::Backend;
    use std::fmt::Write;
    let mut text = String::from("export fn @f(ptr, ptr) {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n");
    let mut v = 2;
    for k in 0..4000 {
        // Sixteen values live at once, then a truncation of each stored.
        for i in 0..16 {
            writeln!(text, "  v{}:i32 = load v0+{}", v + i, 4 * i).unwrap();
        }
        for i in 0..16 {
            let (x, t) = (v + i, v + 16 + i);
            writeln!(text, "  v{t}:i8 = trunc v{x}\n  store v{t}, v1+{}", (k + i) % 256).unwrap();
        }
        v += 32;
    }
    text.push_str("  ret\n}\n");
    // As many constants of two instructions, each another number.
    text.push_str("export fn @g(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n");
    for k in 0..60_000u32 {
        let (c, sum) = (2 * k + 1, 2 * k + 2);
        let n = (k + 1).wrapping_mul(0x9e37_79b1) as i32;
        writeln!(text, "  v{c}:i32 = iconst {n}\n  v{sum}:i32 = xor v{}, v{c}", 2 * k).unwrap();
    }
    text.push_str("  ret v120000\n}\n");
    let m = ryvex_ir::parse::module(&text).unwrap();
    for thumb in [false, true] {
        let start = std::time::Instant::now();
        ryvex_codegen::thumb::with(thumb, || ryvex_armv7::Armv7.compile(&m)).unwrap();
        let time = start.elapsed();
        assert!(time < std::time::Duration::from_secs(20), "{time:?}, thumb: {thumb}");
    }
}
