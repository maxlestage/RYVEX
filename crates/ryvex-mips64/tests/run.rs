//! Compiles programs of the IR to executables for both byte orders of the
//! architecture, as they are and optimized, runs them under `qemu-mips64el`
//! and `qemu-mips64`, and compares with the interpreter of each order.

use ryvex_codegen::Arch;
use ryvex_ir::{ByteOrder, Module, interp, parse, verify};
use ryvex_opt::Level;
use std::fmt::Write;
use std::path::PathBuf;
use std::process::Command;

/// One of the two targets of the backend.
#[derive(Clone, Copy)]
struct Target {
    arch: Arch,
    qemu: &'static str,
    /// As a C compiler names it.
    triple: &'static str,
}

const TARGETS: [Target; 2] = [
    Target { arch: Arch::Mips64el, qemu: "qemu-mips64el", triple: "mips64el-linux-gnuabi64" },
    Target { arch: Arch::Mips64, qemu: "qemu-mips64", triple: "mips64-linux-gnuabi64" },
];

impl Target {
    fn name(self) -> &'static str {
        self.arch.name()
    }

    fn order(self) -> ByteOrder {
        self.arch.byte_order()
    }

    fn big(self) -> bool {
        self.order() == ByteOrder::Big
    }

    /// The object of a module.
    fn object(self, m: &Module) -> ryvex_codegen::Object {
        use ryvex_codegen::Backend;
        let obj = if self.big() { ryvex_mips64::Mips64.compile(m) } else { ryvex_mips64::Mips64el.compile(m) };
        obj.unwrap_or_else(|e| panic!("{}: {e}", self.name()))
    }

    /// What the interpreter of the byte order makes of a program.
    fn interpret(self, name: &str, m: &Module) -> interp::Outcome {
        interp::run_in(self.order(), m, "main", &[], 50_000_000)
            .unwrap_or_else(|e| panic!("{name} on {}: {e}", self.name()))
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-mips64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have_qemu(t: Target) -> bool {
    let ok = Command::new(t.qemu).arg("-version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {}: skipped", t.qemu);
    }
    ok
}

/// Writes an executable in a directory of its own and runs it under qemu.
fn run_exe(t: Target, name: &str, exe: &[u8]) -> std::process::Output {
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(t.qemu).arg(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// Compiles a module as `compile` says and compares its run with `want`.
fn check_exe(t: Target, name: &str, m: &Module, want: &interp::Outcome, compile: impl Fn(&Module) -> Vec<u8>) {
    let exe = compile(m);
    if !have_qemu(t) {
        return;
    }
    let on = t.name();
    let out = run_exe(t, name, &exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name} on {on}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name} on {on}: exit status ({:?})", out.status);
}

fn compile(t: Target, name: &str, m: &Module) -> Vec<u8> {
    ryvex_mips64::compile_executable_in(t.order(), m).unwrap_or_else(|e| panic!("{name} on {}: {e}", t.name()))
}

/// Runs a program as it is written on both targets; what the interpreter
/// of each makes of it.
fn check_plain(name: &str, text: &str) -> (Module, [interp::Outcome; 2]) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let wants = TARGETS.map(|t| {
        let want = t.interpret(name, &m);
        check_exe(t, name, &m, &want, |m| compile(t, name, m));
        want
    });
    (m, wants)
}

/// Runs a program as it is written, then optimized at O2 for each target.
fn check(name: &str, text: &str) {
    let (m, wants) = check_plain(name, text);
    let name = format!("{name}-O2");
    for (t, want) in TARGETS.into_iter().zip(&wants) {
        let mut m = m.clone();
        ryvex_opt::optimize_for(&mut m, Level::O2, t.order());
        verify::module(&m).unwrap_or_else(|e| panic!("{name} on {}: {e}", t.name()));
        check_exe(t, &name, &m, want, |m| compile(t, &name, m));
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
data @msg align 1 = "Hello from RYVEX on a MIPS64\n"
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

/// Four objects 16 KiB apart: one of them lies in the upper half of a
/// 64 KiB page, where the low half of its address is negative and the high
/// half makes up for it. Each object holds its own address, written by an
/// absolute relocation, to compare with the address the code builds.
#[test]
fn addresses_in_both_halves_of_a_page() {
    let mut text = String::from(PRINT);
    for k in 0..4 {
        text += &format!("data @d{k} align 8 = zeroes 16384 {{ 0: @d{k} }}\n");
    }
    text += "export fn @main() -> i32 {\nb0:\n";
    for k in 0..4 {
        let v = 10 * k;
        text += &format!(
            "  v{a}:ptr = addr @d{k}\n  v{b}:ptr = load v{a}\n  v{c}:i8 = icmp eq v{a}, v{b}\n  v{d}:i64 = zext v{c}\n  call @print(v{d})\n",
            a = v,
            b = v + 1,
            c = v + 2,
            d = v + 3
        );
    }
    text += "  v90:i32 = iconst 0\n  ret v90\n}\n";
    let (_, wants) = check_plain("halves", &text);
    for want in wants {
        assert_eq!(String::from_utf8_lossy(&want.stdout), "1\n1\n1\n1\n");
    }
}

#[test]
fn ir_sample() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
}

/// The program of the IR's own tests for reserved zeros, relative
/// addresses, square roots and the requests to the system. Its `sleep`
/// reads a pause that the file holds as the little-endian targets read it:
/// `big` gives it as the big-endian ones do.
fn system_program(big: bool) -> String {
    let text = include_str!("../../ryvex-ir/tests/system.ry-ir");
    let little = r#""\x00\x00\x00\x00\x00\x00\x00\x00\x40\x42\x0f\x00\x00\x00\x00\x00""#;
    assert_eq!(text.matches(little).count(), 1, "the pause of system.ry-ir");
    if big {
        text.replace(little, r#""\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0f\x42\x40""#)
    } else {
        text.into()
    }
}

/// Zeros that no file holds, relative addresses in data, square roots and
/// the requests to the system besides `write` and `exit`: on each target,
/// in an executable of the backend, as written and optimized, then in an
/// object linked by `ld.lld` (the objects that are only zeros in `.bss`,
/// the section an object names, the relative addresses as relocations of 32 bits).
#[test]
fn reserved_zeros_relative_addresses_and_the_system() {
    for t in TARGETS {
        let text = system_program(t.big());
        let m = parse::module(&text).unwrap();
        verify::module(&m).unwrap();
        let exe = compile(t, "system", &m);
        assert!(exe.len() < 128 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
        let want = t.interpret("system", &m);
        check_exe(t, "system", &m, &want, |m| compile(t, "system", m));
        let mut optimized = m.clone();
        ryvex_opt::optimize_for(&mut optimized, Level::O2, t.order());
        verify::module(&optimized).unwrap();
        check_exe(t, "system-O2", &optimized, &want, |m| compile(t, "system-O2", m));
        if Command::new("ld.lld").arg("--version").output().is_err() || !have_qemu(t) {
            eprintln!("no ld.lld: skipped");
            continue;
        }
        let mut linked = m.clone();
        ryvex_codegen::runtime::link_into(&mut linked).unwrap();
        let mut obj = t.object(&linked);
        obj.functions.insert(0, ryvex_mips64::start_in(t.order(), true));
        let object = ryvex_codegen::elf::write_object(&obj).unwrap();
        let dir = TempDir::new("system-lld");
        std::fs::write(dir.0.join("program.o"), object).unwrap();
        let out = Command::new("ld.lld").current_dir(&dir.0).args(["program.o", "-o", "program"]).output().unwrap();
        assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
        let out = Command::new(t.qemu).arg(dir.0.join("program")).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{}", t.name());
        assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{}: {:?}", t.name(), out.status);
    }
}

/// The Swift convention is compiled for x86-64 only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    for t in TARGETS {
        let e = ryvex_mips64::compile_executable_in(t.order(), &m).unwrap_err();
        assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
    }
}

/// A module whose functions unwind, for both byte orders: R_MIPS_PC32 in
/// the tables, R_MIPS_64 in the objects that hold addresses.
#[test]
fn unwinding_tables() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/unwind.ry-ir")).unwrap();
    for t in TARGETS {
        check_tables(&t.object(&m), 8, "R_MIPS_PC32", "R_MIPS_64");
    }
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

/// Slots far from the frame pointer, offsets beyond 12 bits, and spills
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

/// Arguments on the stack, floats in integer registers once the float
/// registers are taken, every type; direct and indirect calls.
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
        "i32", "i64", "f64", "i64", "f32", "i32", "i8",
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

/// Values of every type read and written at addresses that are not
/// multiples of their size, which the processor refuses in one
/// instruction, the accesses saying so (`align 1`): through a pointer,
/// near and far from it, with the destination of a load its own base; and
/// at aligned places of a slot and of data, in one instruction.
#[test]
fn misaligned_loads_and_stores() {
    let mut text = String::from(PRINT);
    text.push_str("data mut @words align 8 = zeroes 64\n");
    let mut g = Gen::new();
    let p = g.val("ptr", "param 0");
    let seed = g.val("i64", "param 1");
    let mut loaded = vec![];
    let offsets = [1, 3, 5, 7, 9, 13, 21, 37, 40001, 70003];
    for (i, off) in offsets.into_iter().enumerate() {
        for (j, ty) in ["i16", "i32", "i64", "f32", "f64"].into_iter().enumerate() {
            let k =
                g.val("i64", &format!("iconst {}", 0x0123_4567_89ab_cdefi64 + (i * 5 + j) as i64 * 0x1111_1111_1111));
            let x = g.val("i64", &format!("mul {seed}, {k}"));
            let v = match ty {
                "i64" => x,
                "f64" => g.val("f64", &format!("sitofp {x}")),
                "f32" => g.val("f32", &format!("sitofp {x}")),
                _ => g.val(ty, &format!("trunc {x}")),
            };
            let at = off + 100 * j;
            g.line(&format!("store {v}, {p}+{at} align 1"));
            loaded.push((ty, at));
        }
    }
    for (ty, at) in loaded {
        let v = g.val(ty, &format!("load {p}+{at} align 1"));
        let shown = match ty {
            "f32" => g.val("i32", &format!("bitcast {v}")),
            "f64" => g.val("i64", &format!("bitcast {v}")),
            _ => v,
        };
        g.print(
            if ty == "f32" {
                "i32"
            } else if ty == "f64" {
                "i64"
            } else {
                ty
            },
            &shown,
        );
    }
    // A pointer read through itself, at an odd address.
    let q = g.val("i64", &format!("bitcast {p}"));
    g.line(&format!("store {q}, {p}+1 align 1"));
    let back = g.val("ptr", &format!("load {p}+1 align 1"));
    let back = g.val("ptr", &format!("load {back}+1 align 1"));
    let same = g.val("i8", &format!("icmp eq {back}, {p}"));
    g.print("i8", &same);
    g.line("ret");
    writeln!(text, "fn @odd(ptr, i64) {{\nb0:\n{}}}\n", g.text).unwrap();
    let mut g = Gen::new();
    let big = g.val("ptr", "slot 80000, 1");
    let seed = g.val("i64", "iconst 7919");
    g.line(&format!("call @odd({big}, {seed})"));
    // Aligned places: a slot and a data object, at offsets that are
    // multiples of the size.
    let slot = g.val("ptr", "slot 64, 8");
    let data = g.val("ptr", "addr @words");
    for base in [&slot, &data] {
        for (ty, off) in [("i16", 2), ("i32", 4), ("i64", 8), ("i16", 22), ("i32", 28), ("i64", 40)] {
            let k = g.val(ty, &format!("iconst {}", -1234 - off));
            g.line(&format!("store {k}, {base}+{off}"));
        }
        let f = g.val("f64", "fconst -2.5");
        g.line(&format!("store {f}, {base}+48"));
        for (ty, off) in [("i16", 2), ("i32", 4), ("i64", 8), ("i16", 22), ("i32", 28), ("i64", 40), ("i64", 48)] {
            let v = g.val(ty, &format!("load {base}+{off}"));
            g.print(ty, &v);
        }
        // And at odd offsets of them.
        let k = g.val("i64", "iconst 81985529216486895");
        g.line(&format!("store {k}, {base}+17 align 1"));
        let v = g.val("i32", &format!("load {base}+19 align 1"));
        g.print("i32", &v);
        let v = g.val("i16", &format!("load {base}+23 align 1"));
        g.print("i16", &v);
    }
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    check("misaligned", &text);
    // The same accesses hinting an alignment they do not have.
    check("misaligned-hint", &text.replace(" align 1\n", " hint 8\n"));
    // One instruction where the address is known to be aligned or the
    // access says nothing of it (taken to be aligned, as clang takes it),
    // two where it says less than the size or only hints it.
    let m = parse::module(
        "data @d align 8 = zeroes 16
fn @f(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:ptr = addr @d
  v2:i64 = load v1+8
  v3:i64 = load v0+8 align 1
  v4:i64 = add v2, v3
  v5:i64 = load v0+16
  v6:i64 = add v4, v5
  v7:i64 = load v0+24 hint 8
  v8:i64 = add v6, v7
  ret v8
}
",
    )
    .unwrap();
    for t in TARGETS {
        let c = ryvex_mips64::compile_function_of_in(t.order(), &m, m.function("f").unwrap()).unwrap();
        let code = words(t, &c.code);
        let count = |op: u32| code.iter().filter(|&&w| w >> 26 == op).count();
        assert_eq!((count(0x37), count(0x1b), count(0x1a)), (4, 2, 2), "ld (with those of the epilogue), ldr, ldl");
    }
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

fn words(t: Target, code: &[u8]) -> Vec<u32> {
    code.chunks(4).map(|w| t.order().read(w) as u32).collect()
}

/// `bal` over one instruction, which only starts the long form of a jump.
fn is_bal(w: u32) -> bool {
    w == 0x0411_0001
}

/// The jump back to the head of the loop is beyond the reach of a branch:
/// it takes the long form.
#[test]
fn loops_beyond_128_kib() {
    let text = far_branches("far128k", 40_000);
    let m = parse::module(&text).unwrap();
    for t in TARGETS {
        let spin = ryvex_mips64::compile_function_in(t.order(), m.function("spin").unwrap()).unwrap();
        assert!(spin.code.len() > 1 << 17);
        assert_eq!(words(t, &spin.code).iter().filter(|&&w| is_bal(w)).count(), 1);
    }
    check_plain("far128k", &text);
}

/// The form of jumps that functions beyond 128 KiB need, on programs of an
/// ordinary size: every jump between blocks computed from the address of
/// its instruction, the conditional ones as an inverted branch over that.
#[test]
fn long_forms_of_jumps() {
    for t in TARGETS {
        long_forms_of_jumps_on(t)
    }
}

fn long_forms_of_jumps_on(t: Target) {
    let far = far_branches("forms", 3000);
    let programs = [
        ("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir")),
        ("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir")),
        ("spin", far.as_str()),
    ];
    for (name, text) in programs {
        let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = t.interpret(name, &m);
        let name = format!("{name}-long");
        check_exe(t, &name, &m, &want, |m| {
            let mut m = m.clone();
            ryvex_codegen::runtime::link_into(&mut m).unwrap();
            let mut functions = vec![ryvex_mips64::start_in(t.order(), m.function("main").unwrap().ret.is_some())];
            for f in &m.functions {
                functions.push(ryvex_mips64::compile_function_with_jumps_in(t.order(), f, 1).unwrap());
            }
            let obj = ryvex_codegen::Object {
                arch: t.arch,
                os: ryvex_codegen::Os::Linux,
                functions,
                data: m.data.clone(),
                symbols: Default::default(),
            };
            ryvex_codegen::elf::link_executable(&[obj], ryvex_mips64::START).unwrap()
        });
        let pairs: usize = m
            .functions
            .iter()
            .map(|f| ryvex_mips64::compile_function_with_jumps_in(t.order(), f, 1).unwrap())
            .map(|c| words(t, &c.code).iter().filter(|&&w| is_bal(w)).count())
            .sum();
        assert!(pairs > 0, "{name}");
    }
}

/// The jumps of a large function take their long forms, and only those.
#[test]
fn jump_forms_grow_as_needed() {
    for t in TARGETS {
        jump_forms_grow_as_needed_on(t)
    }
}

fn jump_forms_grow_as_needed_on(t: Target) {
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
    let c = ryvex_mips64::compile_function_in(t.order(), &f).unwrap();
    // A conditional branch over one of the two blocks: an inverted branch
    // over the long form of a jump, the only one.
    let code = words(t, &c.code);
    assert_eq!(code.iter().filter(|&&w| is_bal(w)).count(), 1);
}

/// A relocatable object for a system linker: MIPS, release 2 of MIPS64,
/// code that sets `$t9` for position-independent callees.
#[test]
fn object_file() {
    for t in TARGETS {
        object_file_on(t)
    }
}

fn object_file_on(t: Target) {
    let m = parse::module(include_str!("../../ryvex-x64/tests/arith.ry-ir")).unwrap();
    let bytes = ryvex_codegen::elf::write_object(&t.object(&m)).unwrap();
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4..6], [2, if t.big() { 2 } else { 1 }], "64 bits, the byte order");
    assert_eq!(t.order().read(&bytes[18..20]), 8);
    assert_eq!(t.order().read(&bytes[48..52]), 0x8000_0004);
}

/// Division by zero and `min / -1` stop the program, as the IR says.
#[test]
fn division_traps() {
    for t in TARGETS {
        division_traps_on(t)
    }
}

fn division_traps_on(t: Target) {
    if !have_qemu(t) {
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
        let out = run_exe(t, name, &compile(t, name, &m));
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
data mut @one align 1 = "\x01"

export fn @main() -> i32 {
b0:
  v20:ptr = addr @one
  v21:i8 = load v20
  v0:i32 = sext v21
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
    let m = parse::module("export fn @main() -> i32 {\nb0:\n  trap\n}\n").unwrap();
    verify::module(&m).unwrap();
    for t in TARGETS {
        if !have_qemu(t) {
            continue;
        }
        let out = run_exe(t, "trap", &compile(t, "trap", &m));
        assert!(out.status.code().is_none_or(|c| c > 128), "{:?}", out.status);
    }
}

/// A relocatable object of the backend, linked into an executable by
/// `ld.lld` rather than by RYVEX, and run under qemu: the linker resolves the
/// calls, the addresses of data and the pointers in data.
#[test]
fn object_linked_by_lld() {
    for t in TARGETS {
        object_linked_by_lld_on(t)
    }
}

fn object_linked_by_lld_on(t: Target) {
    if Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("no ld.lld: skipped");
        return;
    }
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
    let want = t.interpret("lld", &m);
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = t.object(&m);
    obj.functions.insert(0, ryvex_mips64::start_in(t.order(), true));
    let dir = TempDir::new("lld");
    std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    let out = Command::new("ld.lld").current_dir(&dir.0).args(["program.o", "-o", "program"]).output().unwrap();
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("unknown") {
        eprintln!("ld.lld does not know this architecture: skipped");
        return;
    }
    assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    if !have_qemu(t) {
        return;
    }
    let out = Command::new(t.qemu).arg(dir.0.join("program")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{:?}", out.status);
}

/// A variable and a function of a shared library (position-independent C),
/// reached by an object of the backend in an executable linked by `ld.lld`
/// at a fixed address: the variable by its address (the linker copies it
/// into the executable), the function by a call (through the PLT). No
/// loader of this architecture runs the result here: `readelf` checks the
/// dynamic relocations. Not as a position-independent executable: the code
/// of the backend holds absolute addresses.
#[test]
fn symbols_of_a_shared_library() {
    for t in TARGETS {
        symbols_of_a_shared_library_on(t)
    }
}

fn symbols_of_a_shared_library_on(t: Target) {
    let tools = ["ld.lld", "readelf"];
    if tools.iter().any(|t| Command::new(t).arg("--version").output().is_err()) {
        eprintln!("no ld.lld or readelf: skipped");
        return;
    }
    let library = "long counter = 5;\nlong bump(long x) { counter += x; return counter; }\n";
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
    let obj = t.object(&parse::module(program).unwrap());
    std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    std::fs::write(dir.0.join("c.c"), library).unwrap();
    if !compile_c(t, &dir, &["-fPIC"]) {
        eprintln!("no clang for {}: skipped", t.name());
        return;
    }
    let lld = |args: &[&str]| Command::new("ld.lld").current_dir(&dir.0).args(args).output().unwrap();
    let out = lld(&["-shared", "c.o", "-o", "library.so"]);
    assert!(out.status.success(), "ld.lld -shared: {}", String::from_utf8_lossy(&out.stderr));
    let out =
        lld(&["--no-pie", "-e", "main", "--dynamic-linker", "/lib/ld.so", "program.o", "library.so", "-o", "program"]);
    assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new("readelf").current_dir(&dir.0).args(["-rW", "program"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let reloc = |sym: &str| {
        text.lines()
            .find(|l| l.split_whitespace().nth(4) == Some(sym))
            .and_then(|l| l.split_whitespace().nth(2))
            .unwrap_or_else(|| panic!("no dynamic relocation of {sym}:\n{text}"))
            .to_string()
    };
    assert!(reloc("counter").ends_with("_COPY"), "{text}");
    assert!(reloc("bump").ends_with("_JUMP_SLOT"), "{text}");
}

/// Compiles `c.c` of a directory into `c.o` with a C compiler that knows
/// the target, among those installed; false when none does.
fn compile_c(t: Target, dir: &TempDir, more: &[&str]) -> bool {
    let target = format!("--target={}", t.triple);
    let args = [target.as_str(), "-mcpu=mips64r2", "-O1", "-ffreestanding", "-c", "c.c", "-o", "c.o"];
    ["clang", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"]
        .into_iter()
        .any(|c| Command::new(c).current_dir(&dir.0).args(args).args(more).output().is_ok_and(|o| o.status.success()))
}

/// The calling convention against a C compiler's: functions of each side
/// call those of the other, by name and through pointers, with arguments in
/// integer and float registers by their position and the rest on the stack,
/// floats among them, and structures of two fields returned in two
/// registers. The C code is compiled position-independent, as it is unless
/// asked otherwise (the linker then gives the calls of the backend stubs
/// that set `$t9`), then without those conventions. The objects are linked
/// by `ld.lld` and run under qemu.
#[test]
fn calls_between_c_and_the_backend() {
    for t in TARGETS {
        calls_between_c_and_the_backend_on(t)
    }
}

fn calls_between_c_and_the_backend_on(t: Target) {
    if Command::new("ld.lld").arg("--version").output().is_err() || !have_qemu(t) {
        eprintln!("no ld.lld: skipped");
        return;
    }
    let types = [
        "i32", "f64", "i64", "f32", "i32", "f64", "i64", "f64", "f64", "f32", "i32", "f64", "f64", "f64", "f32", "i64",
        "i32", "i64", "f64", "i64", "f32", "i32", "i64",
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
struct three {{ long a, b, c; }};
struct three c_three(long a) {{ struct three r = {{ a, a + 1, a + 2 }}; return r; }}
long c_apply(long (*f)(long, double), long n, double x) {{ return f(n, x) + 1; }}
long (*c_pointer(void))({0}) {{ return ry_many; }}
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
    // A structure of an integer and a float comes back in v0 and v1, the
    // float by its bits.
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

fn @ry_callback(i64, f64) -> i64 {
b0:
  v0:i64 = param 0
  v1:f64 = param 1
  v2:i64 = fptosi v1
  v3:i64 = mul v0, v2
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
    // A pointer to a function of the backend, as C gives it.
    let p = g.val("ptr", "call @c_pointer()");
    let r = g.val("i64", &format!("call_ind {p}({vals})"));
    g.line(&format!("call @print({r})"));
    // Structures of two fields: the second comes as the result 1.
    let n = g.val("i64", "iconst 41");
    let x = g.val("f64", "fconst 7.0");
    let ten = g.val("f64", "fconst 10.0");
    let a = g.val("i64", &format!("call @c_long_double({n}, {x})"));
    let b = g.val("i64", &format!("result {a}, 1"));
    g.line(&format!("call @print({a})"));
    let b = g.val("f64", &format!("bitcast {b}"));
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
    // A float and an integer of 4 bytes each: as they lie in memory, in
    // v0. The float, which comes first, is the low half of the register on
    // the little-endian target and the high half on the other.
    let f = g.val("f32", &format!("fptrunc {x}"));
    let i = g.val("i32", "iconst 5");
    let both = g.val("i64", &format!("call @c_float_int({f}, {i})"));
    let k = g.val("i64", "iconst 32");
    let high = g.val("i64", &format!("ashr {both}, {k}"));
    let low = g.val("i32", &format!("trunc {both}"));
    let low = g.val("i64", &format!("sext {low}"));
    let (first, second) = if t.big() { (high, low) } else { (low, high) };
    let first = g.val("i32", &format!("trunc {first}"));
    let a = g.val("f32", &format!("bitcast {first}"));
    let a = g.val("i64", &format!("fptosi {a}"));
    g.line(&format!("call @print({a})"));
    g.line(&format!("call @print({second})"));
    let r = g.val("i64", "call @c_reads_ry()");
    g.line(&format!("call @print({r})"));
    // A larger structure, written where the first argument says.
    let s = g.val("ptr", "slot 24, 8");
    let r = g.val("ptr", &format!("call @c_three(sret {s}, {n})"));
    let same = g.val("i8", &format!("icmp eq {r}, {s}"));
    g.print("i8", &same);
    let last = g.val("i64", &format!("load {s}+16"));
    g.line(&format!("call @print({last})"));
    // A function of the backend called by C through a pointer.
    let cb = g.val("ptr", "addr @ry_callback");
    let r = g.val("i64", &format!("call @c_apply({cb}, {n}, {x})"));
    g.line(&format!("call @print({r})"));
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();

    let mut m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = t.object(&m);
    obj.functions.insert(0, ryvex_mips64::start_in(t.order(), true));
    // Without the conventions of position-independent code, a C compiler
    // reaches small data through `$gp`, which only the entry of a C
    // program sets: `-G0` asks for none.
    for abi in [&[][..], &["-mno-abicalls", "-G0"]] {
        let dir = TempDir::new("clang");
        std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
        std::fs::write(dir.0.join("c.c"), &c).unwrap();
        if !compile_c(t, &dir, abi) {
            eprintln!("no clang for {}: skipped", t.name());
            return;
        }
        let out =
            Command::new("ld.lld").current_dir(&dir.0).args(["program.o", "c.o", "-o", "program"]).output().unwrap();
        assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
        let out = Command::new(t.qemu).arg(dir.0.join("program")).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{abi:?}: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 18, "{abi:?}: {stdout}");
        // The sum, by each side and across both.
        assert!(lines[0].len() > 10 && lines[1..5].iter().all(|l| l == &lines[0]), "{abi:?}: {stdout}");
        assert_eq!(
            lines[5..],
            ["42", "35", "8", "28", "40", "123", "14", "-2", "42050", "1", "1", "43", "288"],
            "{abi:?}: {stdout}"
        );
    }
}

/// The C side of [`byte_order_as_c_has_it`].
const BYTE_ORDER_C: &str = r#"
typedef unsigned long u64;
typedef unsigned u32;
typedef unsigned short u16;
typedef unsigned char u8;
#define copy __builtin_memcpy
static u64 mix(u64 h, u64 x) { return h * 31 + x; }
static const u8 table[24] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                              0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8 };
static const u8 *const ptrs[2] = { table, table + 18 };

/* The parts of a value, read where it lies. */
long c_pun(long x) {
  u8 b[16];
  u32 a, c, g, k;
  u16 d;
  double f = (double)x;
  copy(b, &x, 8);
  copy(b + 8, &f, 8);
  copy(&a, b, 4);
  copy(&c, b + 4, 4);
  copy(&d, b + 2, 2);
  copy(&g, b + 8, 4);
  copy(&k, b + 12, 4);
  return (long)mix(mix(mix(mix(mix(mix(0, a), c), d), b[7]), g), k);
}

/* Narrow reads inside a wider value just written. */
long c_narrow(u8 *p, long x) {
  u32 w = (u32)x;
  u16 s, t = (u16)(x >> 8);
  copy(p, &w, 4);
  copy(&s, p + 2, 2);
  copy(p + 8, &t, 2);
  return (long)mix(mix(mix(mix(0, p[0]), p[3]), s), p[9]);
}

/* Constants read from a table. */
long c_table(long i) {
  u16 a, e, v;
  short d;
  u32 b;
  u64 c;
  copy(&a, table + 1, 2);
  copy(&b, table + 4, 4);
  copy(&c, table + 8, 8);
  copy(&d, table + 16, 2);
  copy(&e, table + 22, 2);
  copy(&v, table + (i & 7), 2);
  return (long)mix(mix(mix(mix(mix(mix(0, a), b), c), (u64)(long)d), e), v);
}

/* A record of fields of every width, copied, then read by other widths. */
long c_record(long x) {
  u8 a[16], b[16];
  u8 f0 = (u8)x;
  u16 f2 = (u16)(x >> 8), r2;
  u32 f4 = (u32)(x >> 16), r3, r4;
  u64 r1;
  a[1] = 0;
  copy(a, &f0, 1);
  copy(a + 2, &f2, 2);
  copy(a + 4, &f4, 4);
  copy(a + 8, &x, 8);
  copy(b, a, 16);
  copy(&r1, b, 8);
  copy(&r2, b + 6, 2);
  copy(&r3, b + 12, 4);
  b[1] = b[2] = b[3] = 0xa5;
  copy(&r4, b, 4);
  return (long)mix(mix(mix(mix(0, r1), r2), r3), r4);
}

/* Addresses the linker wrote in data: what they point to, and the two ends
   of one of them (its low bits, which do not depend on where the program
   is loaded, are at one end or the other). */
long c_reloc(void) {
  const u8 *volatile const *p = (const u8 *volatile const *)ptrs;
  const u8 *first = p[0], *second = p[1];
  const u8 *bytes = (const u8 *)ptrs;
  u16 a, b;
  copy(&a, first + 2, 2);
  copy(&b, second, 2);
  return (long)mix(mix(mix(mix(mix(0, a), b), bytes[8] & 7), bytes[15] & 7), (u64)(second - first));
}
"#;

/// The IR side: the same functions, by loads and stores.
const BYTE_ORDER_IR: &str = r#"
data mut @seed align 8 = "\x01\x23\x45\x67\x89\xab\xcd\xef"
data @table align 8 = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8"
data @ptrs align 8 = zeroes 16 { 0: @table, 8: @table+18 }

fn @mix(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 31
  v3:i64 = mul v0, v2
  v4:i64 = add v3, v1
  ret v4
}

fn @ry_pun(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  store v0, v1
  v2:i32 = load v1
  v3:i32 = load v1+4
  v4:i16 = load v1+2
  v5:i8 = load v1+7
  v6:f64 = sitofp v0
  store v6, v1+8
  v7:i32 = load v1+8
  v8:f32 = load v1+12
  v9:i32 = bitcast v8
  v10:i64 = iconst 0
  v11:i64 = zext v2
  v12:i64 = call @mix(v10, v11)
  v13:i64 = zext v3
  v14:i64 = call @mix(v12, v13)
  v15:i64 = zext v4
  v16:i64 = call @mix(v14, v15)
  v17:i64 = zext v5
  v18:i64 = call @mix(v16, v17)
  v19:i64 = zext v7
  v20:i64 = call @mix(v18, v19)
  v21:i64 = zext v9
  v22:i64 = call @mix(v20, v21)
  ret v22
}

fn @ry_narrow(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i32 = trunc v1
  store v2, v0
  v3:i8 = load v0
  v4:i8 = load v0+3
  v5:i16 = load v0+2
  v6:i64 = iconst 8
  v7:i64 = lshr v1, v6
  v8:i16 = trunc v7
  store v8, v0+8
  v9:i8 = load v0+9
  v10:i64 = iconst 0
  v11:i64 = zext v3
  v12:i64 = call @mix(v10, v11)
  v13:i64 = zext v4
  v14:i64 = call @mix(v12, v13)
  v15:i64 = zext v5
  v16:i64 = call @mix(v14, v15)
  v17:i64 = zext v9
  v18:i64 = call @mix(v16, v17)
  ret v18
}

fn @ry_table(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @table
  v2:i16 = load v1+1 align 1
  v3:i32 = load v1+4
  v4:i64 = load v1+8
  v5:i16 = load v1+16
  v6:i16 = load v1+22
  v7:i64 = iconst 7
  v8:i64 = and v0, v7
  v30:i64 = bitcast v1
  v31:i64 = add v30, v8
  v9:ptr = bitcast v31
  v10:i16 = load v9 align 1
  v11:i64 = iconst 0
  v12:i64 = zext v2
  v13:i64 = call @mix(v11, v12)
  v14:i64 = zext v3
  v15:i64 = call @mix(v13, v14)
  v16:i64 = call @mix(v15, v4)
  v17:i64 = sext v5
  v18:i64 = call @mix(v16, v17)
  v19:i64 = zext v6
  v20:i64 = call @mix(v18, v19)
  v21:i64 = zext v10
  v22:i64 = call @mix(v20, v21)
  ret v22
}

fn @ry_record(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  v2:ptr = slot 16, 8
  v3:i8 = trunc v0
  v4:i64 = iconst 8
  v5:i64 = lshr v0, v4
  v6:i16 = trunc v5
  v7:i64 = iconst 16
  v8:i64 = lshr v0, v7
  v9:i32 = trunc v8
  store v3, v1
  store v6, v1+2
  store v9, v1+4
  store v0, v1+8
  v10:ptr = call @memcpy(v2, v1, v7)
  v11:i64 = load v2
  v12:i16 = load v2+6
  v13:i32 = load v2+12
  v14:i64 = iconst 1
  v30:i64 = bitcast v2
  v31:i64 = add v30, v14
  v15:ptr = bitcast v31
  v16:i32 = iconst 165
  v17:i64 = iconst 3
  v18:ptr = call @memset(v15, v16, v17)
  v19:i32 = load v2
  v20:i64 = iconst 0
  v21:i64 = call @mix(v20, v11)
  v22:i64 = zext v12
  v23:i64 = call @mix(v21, v22)
  v24:i64 = zext v13
  v25:i64 = call @mix(v23, v24)
  v26:i64 = zext v19
  v27:i64 = call @mix(v25, v26)
  ret v27
}

fn @ry_reloc() -> i64 {
b0:
  v0:ptr = addr @ptrs
  v1:ptr = load v0
  v2:ptr = load v0+8
  v3:i16 = load v1+2
  v4:i16 = load v2
  v5:i8 = load v0+8
  v6:i8 = load v0+15
  v7:i8 = iconst 7
  v8:i8 = and v6, v7
  v22:i8 = and v5, v7
  v9:i64 = bitcast v1
  v10:i64 = bitcast v2
  v11:i64 = sub v10, v9
  v12:i64 = iconst 0
  v13:i64 = zext v3
  v14:i64 = call @mix(v12, v13)
  v15:i64 = zext v4
  v16:i64 = call @mix(v14, v15)
  v17:i64 = zext v22
  v18:i64 = call @mix(v16, v17)
  v19:i64 = zext v8
  v20:i64 = call @mix(v18, v19)
  v21:i64 = call @mix(v20, v11)
  ret v21
}
"#;

/// `main` of the programs of [`byte_order_as_c_has_it`]: prints what each
/// function of the IR gives and, with `c`, what its C twin gives after it.
fn byte_order_main(c: bool) -> String {
    let mut g = Gen::new();
    let seed = g.val("ptr", "addr @seed");
    let seed = g.val("i64", &format!("load {seed}"));
    let buf = g.val("ptr", "slot 16, 8");
    for (name, args) in [
        ("pun", seed.clone()),
        ("narrow", format!("{buf}, {seed}")),
        ("table", seed.clone()),
        ("record", seed.clone()),
        ("reloc", String::new()),
    ] {
        for side in if c { &["ry", "c"][..] } else { &["ry"][..] } {
            let r = g.val("i64", &format!("call @{side}_{name}({args})"));
            g.line(&format!("call @print({r})"));
        }
    }
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    format!("{PRINT}{BYTE_ORDER_IR}\nexport fn @main() -> i32 {{\nb0:\n{}}}\n", g.text)
}

/// Links the object of a module with C code compiled for the target, runs
/// the program under qemu and gives what it printed; `None` without a C
/// compiler for the target.
fn run_with_c(t: Target, name: &str, m: &Module, c: &str) -> Option<String> {
    let mut m = m.clone();
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = t.object(&m);
    obj.functions.insert(0, ryvex_mips64::start_in(t.order(), true));
    let dir = TempDir::new(name);
    std::fs::write(dir.0.join("program.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    std::fs::write(dir.0.join("c.c"), c).unwrap();
    if !compile_c(t, &dir, &[]) {
        eprintln!("no clang for {}: skipped", t.name());
        return None;
    }
    let out = Command::new("ld.lld").current_dir(&dir.0).args(["program.o", "c.o", "-o", "program"]).output().unwrap();
    assert!(out.status.success(), "{name}: ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(t.qemu).arg(dir.0.join("program")).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{name} on {}: {:?}", t.name(), out.status);
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Programs whose results depend on the order of bytes in memory: the
/// parts of a value read where it lies, narrow reads inside a wider store,
/// constants read from data, a record of fields of every width copied and
/// filled, addresses the linker wrote in data. Each is written in the IR
/// and in C: on each of the two targets, as written and optimized, the IR
/// gives what the interpreter gives for a memory of that byte order, and
/// what the C compiler's code gives on the same machine.
#[test]
fn byte_order_as_c_has_it() {
    let text = byte_order_main(false);
    check("byteorder", &text);
    let plain = parse::module(&text).unwrap();
    let lines = |out: &[u8]| String::from_utf8_lossy(out).lines().map(str::to_string).collect::<Vec<_>>();
    let wants = TARGETS.map(|t| lines(&t.interpret("byteorder", &plain).stdout));
    // Every one of them tells the two orders apart.
    assert!(wants[0].len() == 5 && wants[0].iter().zip(&wants[1]).all(|(l, b)| l != b), "{wants:?}");
    let m = parse::module(&byte_order_main(true)).unwrap();
    verify::module(&m).unwrap();
    for (t, want) in TARGETS.into_iter().zip(&wants) {
        if Command::new("ld.lld").arg("--version").output().is_err() || !have_qemu(t) {
            eprintln!("no ld.lld: skipped");
            continue;
        }
        let mut optimized = m.clone();
        ryvex_opt::optimize_for(&mut optimized, Level::O2, t.order());
        for (name, m) in [("byteorder-c", &m), ("byteorder-c-O2", &optimized)] {
            let on = t.name();
            let Some(stdout) = run_with_c(t, name, m, BYTE_ORDER_C) else { break };
            let got = lines(stdout.as_bytes());
            assert_eq!(got.len(), 10, "{name} on {on}: {stdout}");
            for (i, pair) in got.chunks(2).enumerate() {
                assert_eq!(pair[0], pair[1], "{name} on {on}: the IR and C differ on function {i}: {stdout}");
                assert_eq!(pair[0], want[i], "{name} on {on}: the interpreter differs on function {i}: {stdout}");
            }
        }
    }
}

/// Results beyond the registers of the convention (ten integer and twelve float
/// registers) are refused, not written where a caller that reads only the first
/// ones has nothing for them.
#[test]
fn too_many_results_are_refused() {
    // `ints` integer results, then `floats` float ones.
    let types = |ints: usize, floats: usize| -> Vec<&str> {
        std::iter::repeat_n("i64", ints).chain(std::iter::repeat_n("f64", floats)).collect()
    };
    let value = |t: &str| if t == "f64" { "v1" } else { "v0" };
    // The function, and a caller that reads them all.
    let function = |t: &[&str]| {
        let extra: String = (1..t.len()).map(|i| format!("  retx {i}, {}\n", value(t[i]))).collect();
        let body = format!("  v0:i64 = iconst 1\n  v1:f64 = fconst 1.5\n{extra}  ret {}\n", value(t[0]));
        format!("fn @many() -> ({}) {{\nb0:\n{body}}}\n", t.join(", "))
    };
    let caller = |t: &[&str]| {
        let reads: String = (1..t.len()).map(|i| format!("  v{i}:{} = result v0, {i}\n", t[i])).collect();
        format!("fn @f() -> {0} {{\nb0:\n  v0:{0} = call @g()\n{reads}  ret v0\n}}\n", t[0])
    };
    let compile = |text: String| ryvex_mips64::compile_function(&parse::function(&text).unwrap());
    compile(function(&types(10, 12))).unwrap();
    compile(caller(&types(10, 12))).unwrap();
    for t in [types(11, 0), types(1, 13)] {
        let e = compile(function(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@many: more results than the registers of MIPS64 hold");
        let e = compile(caller(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@f: v0 reads more results than the registers of MIPS64 hold");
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

/// The multiplication-additions of floats: `madd.d` of MIPS64 Release 2 rounds the product, so that `fma` and
/// `fmaf` of the C library compute `fma`, and a multiplication then an
/// addition `fmuladd`, which runs as the interpreter computes it.
#[test]
fn multiplication_additions_call_the_c_library() {
    use ryvex_codegen::Backend;
    let text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let m = parse::module(text).unwrap();
    let obj = ryvex_mips64::Mips64el.compile(&m).unwrap();
    let called: Vec<&str> = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str()).collect();
    assert!(called.contains(&"fma") && called.contains(&"fmaf"), "{called:?}");
    // `fmuladd` alone: the products of the file are exact there.
    let fmuladd: String = text.lines().map(|l| l.replace(" = fma v", " = fmuladd v") + "\n").collect();
    check("fmuladd", &fmuladd);
    // Of vectors, lane by lane: a call per lane of `fma`.
    let text = include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir");
    let obj = ryvex_mips64::Mips64el.compile(&parse::module(text).unwrap()).unwrap();
    let called = obj.functions.iter().flat_map(|f| &f.relocs).filter(|r| r.symbol == "fma" || r.symbol == "fmaf");
    assert_eq!(called.count(), 4 * (2 + 4) + 2 * (4 + 8) + 7 * (2 + 4 + 4 + 8) + 4 + 8);
    check("fma-vectors", text);
}
