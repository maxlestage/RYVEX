//! Compiles programs of the IR to AArch64 executables, runs them under
//! `qemu-aarch64`, and compares with the interpreter.

use ryvex_ir::{interp, parse, verify};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-aarch64";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-a64-{name}-{}", std::process::id()));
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
    let ok = Command::new(QEMU).arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {QEMU}: skipped");
    }
    ok
}

/// What the interpreter gives for `main`.
fn expected(name: &str, m: &ryvex_ir::Module) -> interp::Outcome {
    verify::module(m).unwrap_or_else(|e| panic!("{name}: {e}"));
    // Deep recursion needs more stack than a test thread has.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run(m, "main", &[], 200_000_000))
            .unwrap()
            .join()
            .unwrap()
    })
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Runs an executable under qemu.
fn run(path: &Path) -> Output {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(QEMU).arg(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

fn compare(name: &str, out: &Output, want: &interp::Outcome) {
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
}

fn check(name: &str, text: &str) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let want = expected(name, &m);
    let exe = ryvex_a64::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    if !have_qemu() {
        return;
    }
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    compare(name, &run(&path), &want);
}

/// The function that prints a signed integer and a new line, from arith.
fn with_print(text: &str) -> String {
    let arith = include_str!("../../ryvex-x64/tests/arith.ry-ir");
    let start = arith.find("data @nl").expect("print in arith");
    let end = arith.find("fn @many").expect("print in arith");
    format!("{}\n{text}", &arith[start..end])
}

#[test]
fn hello() {
    check(
        "hello",
        r#"
data @msg align 1 = "Hello from RYVEX AArch64\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 25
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
    let exe = ryvex_a64::compile_executable(&m).unwrap();
    assert!(exe.len() < 64 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
    check("system", text);
}

/// The Swift convention is compiled for x86-64 only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = ryvex_a64::compile_executable(&m).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
}

/// Divisions and remainders by constants of every width, signed and
/// unsigned: multiplications and shifts instead of divisions.
#[test]
fn division_by_constants() {
    check("divconst", &ryvex_codegen::divconst::sample_program());
}

/// The choices on the lanes of vectors: `smin`, `umax` and the like for
/// the least and the greatest, `bsl` for the others.
#[test]
fn choices_on_vectors() {
    use ryvex_codegen::Backend;
    let text = ryvex_codegen::blend::sample_program();
    check("blend", &text);
    let obj = ryvex_a64::A64.compile(&parse::module(&text).unwrap()).unwrap();
    let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
    let words: Vec<u32> = main.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    let count = |mask: u32, word: u32| words.iter().filter(|&&w| w & mask == word).count();
    // Of each of 3 lanes: 8 comparisons of each kind, in both orders.
    for word in [0x4e20_6400, 0x4e20_6c00, 0x6e20_6400, 0x6e20_6c00] {
        assert_eq!(count(0xff20_fc00, word), 3 * 4, "{word:08x}");
    }
    // The others: the equalities, those of `i64`, and the masks.
    assert_eq!(count(0xffe0_fc00, 0x6e60_1c00), 3 * 4 + 2 * 10 + 4 * 2);
}

/// What one instruction computes of vectors: `uqsub`, `uabd`, `urhadd`,
/// `uaddlp`, and `smull` with `addp`, and what they leave out only when
/// nothing else reads it.
#[test]
fn sums_and_means_of_vectors() {
    use ryvex_codegen::Backend;
    let text = ryvex_codegen::pairs::sample_program();
    check("sums", &text);
    let obj = ryvex_a64::A64.compile(&parse::module(&text).unwrap()).unwrap();
    let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
    let words: Vec<u32> = main.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    for (word, name, least) in [
        (0x6e20_2c00, "uqsub", 3 * 4 * 4),
        (0x6e20_7400, "uabd", 3 * 4),
        (0x6e20_1400, "urhadd", 2 * 4),
        (0x6e20_0400, "uhadd", 2 * 4),
        (0x6e20_2800, "uaddlp", 3 * 4),
        (0x4e20_2800, "saddlp", 3 * 4),
        (0x0e20_c000, "smull", 4),
        (0x4e20_bc00, "addp", 4),
    ] {
        let count = words.iter().filter(|&&w| w & 0xff20_fc00 == word).count();
        assert!(count >= least, "{name}: {count}");
    }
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

/// Narrow integers: wrapping, signed division, shifts modulo the width,
/// signed comparisons, conversions that clamp.
#[test]
fn narrow_integers() {
    check("narrow", &with_print(include_str!("narrow.ry-ir")));
}

/// Frames over 4 KiB and over 64 KiB, offsets that fit no immediate, many
/// values alive at once (spilled), across calls.
#[test]
fn large_frames_and_spills() {
    check("frames", &with_print(include_str!("frames.ry-ir")));
}

/// Arguments on the stack, of every type, and calls through pointers.
#[test]
fn stack_arguments() {
    check("stackargs", &with_print(include_str!("stackargs.ry-ir")));
}

/// Floats: comparisons with NaN, conversions, selects, bit casts.
#[test]
fn floats() {
    check("floats", &with_print(include_str!("floats.ry-ir")));
}

/// Deep recursion, each frame with a slot, and `sys exit`.
#[test]
fn recursion() {
    check("recursion", &with_print(include_str!("recursion.ry-ir")));
}

/// A division by zero stops the program (A64 alone would give 0).
#[test]
fn division_by_zero_traps() {
    let m = parse::module(
        r#"
fn @div(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = udiv v0, v1
  ret v2
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:i32 = iconst 0
  v2:i32 = call @div(v0, v1)
  ret v2
}
"#,
    )
    .unwrap();
    assert!(interp::run(&m, "main", &[], 1000).is_err());
    let exe = ryvex_a64::compile_executable(&m).unwrap();
    if !have_qemu() {
        return;
    }
    let dir = TempDir::new("divzero");
    let path = dir.0.join("divzero");
    std::fs::write(&path, exe).unwrap();
    let out = run(&path);
    assert_eq!(out.status.code(), None, "the program was not stopped: {:?}", out.status);
}

/// The object file, with the entry and the runtime, linked by `ld.lld`.
#[test]
fn object_file_links_with_lld() {
    if Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("no ld.lld: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    let mut m = parse::module(include_str!("../../ryvex-ir/tests/sample.ry-ir")).unwrap();
    let want = expected("object", &m);
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    let mut obj = ryvex_a64::A64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_a64::start(true));
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    let dir = TempDir::new("object");
    std::fs::write(dir.0.join("sample.o"), bytes).unwrap();
    let exe = dir.0.join("sample");
    let st = Command::new("ld.lld")
        .args(["-static", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(dir.0.join("sample.o"))
        .status()
        .unwrap();
    assert!(st.success());
    if !have_qemu() {
        return;
    }
    compare("object", &run(&exe), &want);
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
        let obj = ryvex_a64::A64.compile(&parse::module(text).unwrap()).unwrap();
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
        assert!(reloc("bump").ends_with("_JUMP_SLOT"), "{pie}:\n{text}");
    }
}

/// `sret`: the address of the result travels in x8, the eight argument
/// registers keep the other arguments.
#[test]
fn results_through_x8() {
    let text = r#"
fn @make(sret ptr, i64, i64, i64, i64, i64, i64, i64, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = param 2
  v3:i64 = param 3
  v4:i64 = param 4
  v5:i64 = param 5
  v6:i64 = param 6
  v7:i64 = param 7
  v8:i64 = param 8
  v9:i64 = add v1, v8
  store v9, v0
  v10:i64 = mul v2, v7
  store v10, v0+8
  v11:i64 = sub v6, v3
  v12:i64 = add v11, v4
  v13:i64 = add v12, v5
  store v13, v0+16
  ret
}

export fn @main() -> i32 {
b0:
  v0:ptr = slot 24, 8
  v1:i64 = iconst 1
  v2:i64 = iconst 2
  v3:i64 = iconst 3
  v4:i64 = iconst 4
  v5:i64 = iconst 5
  v6:i64 = iconst 6
  v7:i64 = iconst 7
  v8:i64 = iconst 8
  call @make(sret v0, v1, v2, v3, v4, v5, v6, v7, v8)
  v9:i64 = load v0
  v10:i64 = load v0+8
  v11:i64 = load v0+16
  v12:ptr = addr @make
  call_ind v12(sret v0, v8, v7, v6, v5, v4, v3, v2, v1)
  v13:i64 = load v0
  v14:i64 = load v0+8
  v15:i64 = load v0+16
  v16:i64 = mul v9, v13
  v17:i64 = add v16, v10
  v18:i64 = add v17, v14
  v19:i64 = add v18, v11
  v20:i64 = add v19, v15
  v21:i32 = trunc v20
  ret v21
}
"#;
    use ryvex_codegen::Backend;
    let m = parse::module(text).unwrap();
    let obj = ryvex_a64::A64.compile(&m).unwrap();
    let words = |name: &str| -> Vec<u32> {
        let f = obj.functions.iter().find(|f| f.name == name).unwrap();
        f.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
    };
    // The callee reads x8 (`mov xN, x8` or `str xN, [x8, #k]`); the caller
    // sets it (`mov x8, xM`).
    let reads_x8 = |w: u32| w & 0xffff_ffe0 == 0xaa08_03e0 || w & 0xffc0_03e0 == 0xf900_0100;
    assert!(words("make").into_iter().any(reads_x8), "make reads x8");
    assert!(words("main").iter().filter(|&&w| w & 0xffe0_ffff == 0xaa00_03e8).count() >= 2, "main sets x8");
    check("sret", text);
}

/// Results beyond the registers of the convention (x0 to x7, v0 to v7) are
/// refused, not written where a caller that reads only the first ones has
/// nothing for them.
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
    let compile = |text: String| ryvex_a64::compile_function(&parse::function(&text).unwrap());
    compile(function(&types(8, 8))).unwrap();
    compile(caller(&types(8, 8))).unwrap();
    for t in [types(9, 0), types(1, 9)] {
        let e = compile(function(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@many: more results than the registers of AArch64 hold");
        let e = compile(caller(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@f: v0 reads more results than the registers of AArch64 hold");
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

/// The multiplication-additions of floats on edge values, rounded once
/// (fmadd, fmsub, fnmsub, fnmadd), and `fmuladd` where its product is exact: what the
/// interpreter prints.
#[test]
fn fused_multiplication_additions() {
    check("fma", include_str!("../../ryvex-ir/tests/fma.ry-ir"));
}

/// The multiplication-additions of vectors of floats, lane by lane: `fmla
/// v.2d` and `fmla v.4s` (those of 32 bytes by halves), rounded once, with
/// no call, `fmls` of a negated factor; what the interpreter prints.
#[test]
fn fused_multiplication_additions_of_vectors() {
    use ryvex_codegen::Backend;
    let text = include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir");
    let obj = ryvex_a64::A64.compile(&parse::module(text).unwrap()).unwrap();
    let f = obj.functions.iter().find(|f| f.name == "vectors").unwrap();
    assert!(!f.relocs.iter().any(|r| r.symbol == "fma" || r.symbol == "fmaf"));
    let words: Vec<u32> = f.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    let count = |word: u32| words.iter().filter(|&&w| w & 0xffe0_fc00 == word).count();
    // Of each lane: 8 of 16 bytes and 4 of 32 bytes (8 halves) of the
    // loads, 7 more of 16 bytes and 7 of 32 bytes (14 halves), 2 halves in
    // the loop; of them, 2 of 16 bytes and 2 of 32 bytes with a negated
    // factor (`fmls`).
    for (fmla, fmls) in [(0x4e60_cc00, 0x4ee0_cc00), (0x4e20_cc00, 0x4ea0_cc00)] {
        assert_eq!((count(fmla), count(fmls)), (8 + 8 + 7 + 14 + 2 - 6, 2 + 4), "{fmla:08x}");
    }
    check("fma-vectors", text);
}

/// Writes IR: values and blocks numbered in order.
struct Gen {
    text: String,
    values: u32,
    blocks: u32,
}

impl Gen {
    fn new() -> Gen {
        Gen { text: String::new(), values: 0, blocks: 1 }
    }

    fn line(&mut self, s: &str) {
        self.text.push_str("  ");
        self.text.push_str(s);
        self.text.push('\n');
    }

    fn val(&mut self, ty: &str, rhs: &str) -> String {
        let v = format!("v{}", self.values);
        self.values += 1;
        self.line(&format!("{v}:{ty} = {rhs}"));
        v
    }

    fn print(&mut self, ty: &str, v: &str) {
        let x = match ty {
            "i64" => v.to_string(),
            "i32" | "i16" | "i8" => self.val("i64", &format!("sext {v}")),
            _ => self.val("i64", &format!("fptosi {v}")),
        };
        self.line(&format!("call @print({x})"));
    }

    fn label(&mut self) -> String {
        self.blocks += 1;
        format!("b{}", self.blocks - 1)
    }

    fn start(&mut self, label: &str) {
        self.text.push_str(&format!("{label}:\n"));
    }

    /// Prints 1 where `c` holds, else 0, through a branch on it.
    fn branch(&mut self, c: &str) {
        let (yes, no, join) = (self.label(), self.label(), self.label());
        self.line(&format!("br {c}, {yes}, {no}"));
        for (b, k) in [(&yes, 1), (&no, 0)] {
            self.start(b);
            let x = self.val("i64", &format!("iconst {k}"));
            self.line(&format!("call @print({x})"));
            self.line(&format!("jump {join}"));
        }
        self.start(&join);
    }
}

/// Loads and stores of neighbouring bytes (`ldp`, `stp`) with what keeps
/// them apart (an access of the same bytes between, a store through
/// another base that is the same memory), the additions to a base that
/// a load or a store writes back, the tests of a bit or a sign that
/// branches make (`tbz`, `cbz`), bitmask immediates, truncations of an
/// `i64` that only 32-bit instructions read, products added to integers
/// (`madd`, `msub`), comparisons that set the flags of a selection or a
/// branch (NaN too), counts of shifts taken modulo by the code, float
/// constants (`fmov`, `movi`) and shifted immediates: what the
/// interpreter prints.
#[test]
fn pairs_tests_of_bits_and_immediates() {
    use ryvex_codegen::Backend;
    use std::fmt::Write;
    let mut text = with_print("data mut @buf align 16 = \"\" zeroes 512\n\n");
    // Pairs, and the accesses between that keep them apart.
    let mut g = Gen::new();
    let (p, q, n) = (g.val("ptr", "param 0"), g.val("ptr", "param 1"), g.val("i64", "param 2"));
    let twice = g.val("i64", &format!("add {n}, {n}"));
    g.line(&format!("store {n}, {p}+0"));
    g.line(&format!("store {twice}, {p}+8"));
    let a = g.val("i64", &format!("load {p}+0"));
    let b = g.val("i64", &format!("load {p}+8"));
    let d = g.val("i64", &format!("sub {b}, {a}"));
    g.print("i64", &d);
    // A store of the bytes of the second load between the two.
    let a = g.val("i64", &format!("load {p}+8"));
    g.line(&format!("store {a}, {p}+16"));
    let b = g.val("i64", &format!("load {p}+16"));
    let s = g.val("i64", &format!("add {a}, {b}"));
    g.print("i64", &s);
    // A store through the other base, of the same memory.
    let a = g.val("i64", &format!("load {p}+16"));
    let k = g.val("i64", "iconst 77");
    g.line(&format!("store {k}, {q}+24"));
    let b = g.val("i64", &format!("load {p}+24"));
    let s = g.val("i64", &format!("add {a}, {b}"));
    g.print("i64", &s);
    // A store, a load of its bytes, the next store.
    let k = g.val("i64", "iconst 3");
    g.line(&format!("store {k}, {p}+32"));
    let a = g.val("i64", &format!("load {p}+32"));
    let s = g.val("i64", &format!("add {a}, {k}"));
    g.line(&format!("store {s}, {p}+40"));
    let b = g.val("i64", &format!("load {p}+40"));
    g.print("i64", &b);
    // A store, a store of the same bytes through the other base, the next.
    for (k, at) in [(11, format!("{p}+48")), (12, format!("{q}+48")), (13, format!("{p}+56"))] {
        let k = g.val("i64", &format!("iconst {k}"));
        g.line(&format!("store {k}, {at}"));
    }
    let a = g.val("i64", &format!("load {p}+48"));
    let b = g.val("i64", &format!("load {p}+56"));
    let s = g.val("i64", &format!("mul {a}, {b}"));
    g.print("i64", &s);
    // Floats of 8 and 4 bytes, integers of 4, offsets down and up,
    // vectors of 16 bytes.
    for (ty, size, int) in [("f64", 8, "i64"), ("f32", 4, "i32"), ("i32", 4, "i32"), ("f64x2", 16, "")] {
        let base = 64 + 64 * (size / 4);
        let x = match ty {
            "f64x2" => g.val(ty, &format!("load {p}+0")),
            "i32" => g.val(ty, &format!("trunc {n}")),
            _ => g.val(ty, &format!("sitofp {n}")),
        };
        let op = |name: &str| match ty {
            "i32" => name.to_string(),
            "f64x2" => format!("vf{name}"),
            _ => format!("f{name}"),
        };
        let y = g.val(ty, &format!("{} {x}, {x}", op("add")));
        g.line(&format!("store {y}, {p}+{}", base + size));
        g.line(&format!("store {x}, {p}+{base}"));
        let a = g.val(ty, &format!("load {p}+{base}"));
        let m = g.val(ty, &format!("{} {a}, {a}", op("mul")));
        let b = g.val(ty, &format!("load {p}+{}", base + size));
        let s = g.val(ty, &format!("{} {m}, {b}", op("sub")));
        if ty == "f64x2" {
            for lane in 0..2 {
                let e = g.val("f64", &format!("vextract {s}, {lane}"));
                let bits = g.val("i64", &format!("bitcast {e}"));
                g.print("i64", &bits);
            }
        } else if ty == "i32" {
            g.print(ty, &s);
        } else {
            let bits = g.val(int, &format!("bitcast {s}"));
            g.print(int, &bits);
        }
    }
    g.line("ret");
    writeln!(text, "fn @pairs(ptr, ptr, i64) {{\nb0:\n{}}}\n", g.text).unwrap();
    // Write-backs: a sum through a pointer that advances after each load,
    // a fill through one that advances before each store.
    writeln!(
        text,
        "fn @sum(ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:ptr = iconst 8
  v4:i64 = iconst 1
  jump b1
b1:
  v5:ptr = phi [b0: v0], [b1: v8]
  v6:i64 = phi [b0: v2], [b1: v9]
  v7:i64 = phi [b0: v1], [b1: v10]
  v11:i64 = load v5+0
  v8:ptr = add v5, v3
  v9:i64 = add v6, v11
  v10:i64 = sub v7, v4
  v12:i8 = icmp ne v10, v2
  br v12, b1, b2
b2:
  ret v9
}}

fn @fill(ptr, i64) {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:ptr = iconst 8
  v4:i64 = iconst 3
  jump b1
b1:
  v5:ptr = phi [b0: v0], [b1: v7]
  v6:i64 = phi [b0: v2], [b1: v8]
  v9:i64 = mul v6, v4
  store v9, v5+8
  v7:ptr = add v5, v3
  v8:i64 = add v6, v4
  v10:i8 = icmp slt v8, v1
  br v10, b1, b2
b2:
  ret
}}
"
    )
    .unwrap();
    // Tests of bits and signs, immediates, truncations, products,
    // comparisons, shifts, constants.
    let mut g = Gen::new();
    let (x, y, f) = (g.val("i64", "param 0"), g.val("i32", "param 1"), g.val("f64", "param 2"));
    for k in [0u32, 5, 31, 32, 63] {
        let m = g.val("i64", &format!("iconst {}", 1u64 << k));
        let c = g.val("i64", &format!("and {x}, {m}"));
        g.branch(&c);
        let zero = g.val("i64", "iconst 0");
        let c = g.val("i64", &format!("and {m}, {x}"));
        let c = g.val("i8", &format!("icmp eq {c}, {zero}"));
        g.branch(&c);
    }
    for k in [3u32, 31] {
        let t = g.val("i32", &format!("trunc {x}"));
        let m = g.val("i32", &format!("iconst {}", 1u64 << k));
        let c = g.val("i32", &format!("and {t}, {m}"));
        let zero = g.val("i32", "iconst 0");
        let c = g.val("i8", &format!("icmp ne {c}, {zero}"));
        g.branch(&c);
    }
    for (ty, v) in [("i64", x.clone()), ("i32", y.clone())] {
        for narrow in ["", "i16", "i8"] {
            let (ty, v) =
                if narrow.is_empty() { (ty, v.clone()) } else { (narrow, g.val(narrow, &format!("trunc {v}"))) };
            let zero = g.val(ty, "iconst 0");
            for c in ["slt", "sge", "eq", "ne"] {
                let c = g.val("i8", &format!("icmp {c} {v}, {zero}"));
                g.branch(&c);
            }
        }
    }
    // Bitmask immediates, of each width, of either side.
    for (ty, k) in [
        ("i64", "-8"),
        ("i64", "6148914691236517205"),
        ("i64", "4294901760"),
        ("i32", "65280"),
        ("i32", "-2"),
        ("i16", "4080"),
        ("i8", "-16"),
        ("i64", "5"),
    ] {
        let v = if ty == "i64" { x.clone() } else { g.val(ty, &format!("trunc {x}")) };
        let k = g.val(ty, &format!("iconst {k}"));
        for op in ["and", "or", "xor"] {
            let r = g.val(ty, &format!("{op} {v}, {k}"));
            g.print(ty, &r);
            let r = g.val(ty, &format!("{op} {k}, {v}"));
            g.print(ty, &r);
        }
    }
    // Truncations read in 32 bits, and one that an extension of zeros reads.
    let t = g.val("i32", &format!("trunc {x}"));
    let u = g.val("i32", &format!("add {t}, {y}"));
    g.print("i32", &u);
    let s = g.val("i64", &format!("sext {t}"));
    g.print("i64", &s);
    let z = g.val("i64", &format!("zext {t}"));
    g.print("i64", &z);
    let h = g.val("f64", &format!("sitofp {t}"));
    g.print("f64", &h);
    let c = g.val("i8", &format!("icmp slt {t}, {y}"));
    g.branch(&c);
    // Products added and subtracted, of 64, 32 and 8 bits.
    for ty in ["i64", "i32", "i8"] {
        let (a, b) = if ty == "i64" {
            (x.clone(), g.val("i64", &format!("sext {y}")))
        } else {
            (g.val(ty, &format!("trunc {x}")), if ty == "i32" { y.clone() } else { g.val(ty, &format!("trunc {y}")) })
        };
        let m = g.val(ty, &format!("mul {a}, {b}"));
        let s = g.val(ty, &format!("add {m}, {b}"));
        g.print(ty, &s);
        let m = g.val(ty, &format!("mul {a}, {a}"));
        let s = g.val(ty, &format!("sub {b}, {m}"));
        g.print(ty, &s);
        let minus7 = g.val(ty, "iconst -7");
        let r = g.val(ty, &format!("srem {a}, {minus7}"));
        g.print(ty, &r);
        let seven = g.val(ty, "iconst 7");
        let r = g.val(ty, &format!("urem {a}, {seven}"));
        let r = if ty == "i64" { r } else { g.val("i64", &format!("zext {r}")) };
        g.print("i64", &r);
    }
    let k = g.val("i8", &format!("fcmp oeq {f}, {f}"));
    g.branch(&k);
    g.line("ret");
    writeln!(text, "fn @tests(i64, i32, f64) {{\nb0:\n{}}}\n", g.text).unwrap();
    // Floats compared, NaN among them; shifts; constants.
    let mut g = Gen::new();
    let (a, b, n) = (g.val("f64", "param 0"), g.val("f64", "param 1"), g.val("i64", "param 2"));
    for c in ["oeq", "une", "olt", "ole", "ogt", "oge"] {
        let k = g.val("i8", &format!("fcmp {c} {a}, {b}"));
        g.branch(&k);
        let k = g.val("i8", &format!("fcmp {c} {a}, {b}"));
        let one = g.val("i64", "iconst 1");
        let two = g.val("i64", "iconst 2");
        let s = g.val("i64", &format!("select {k}, {one}, {two}"));
        g.print("i64", &s);
        let s = g.val("f64", &format!("select {k}, {a}, {b}"));
        let s = g.val("i64", &format!("bitcast {s}"));
        g.print("i64", &s);
        let k = g.val("i8", &format!("icmp {} {n}, {one}", if c == "olt" { "slt" } else { "ugt" }));
        let s = g.val("i64", &format!("select {k}, {n}, {two}"));
        g.print("i64", &s);
    }
    let t = g.val("i32", &format!("trunc {n}"));
    for (ty, mask) in [("i64", 63), ("i32", 31), ("i64", 127)] {
        let count = g.val("i32", &format!("iconst {mask}"));
        let count = g.val("i32", &format!("and {t}, {count}"));
        let count = if ty == "i64" { g.val("i64", &format!("zext {count}")) } else { count };
        let v = if ty == "i64" { g.val("i64", "iconst -81985529216486896") } else { g.val("i32", "iconst -19088744") };
        for op in ["shl", "lshr", "ashr"] {
            let r = g.val(ty, &format!("{op} {v}, {count}"));
            g.print(ty, &r);
        }
    }
    for c in ["0.0", "-0.0", "0.5", "-31.0", "1e10", "100.25"] {
        for ty in ["f64", "f32"] {
            let k = g.val(ty, &format!("fconst {c}"));
            let int = if ty == "f64" { "i64" } else { "i32" };
            let bits = g.val(int, &format!("bitcast {k}"));
            g.print(int, &bits);
        }
    }
    for k in ["4096", "16773120", "20480", "-4096"] {
        let c = g.val("i64", &format!("iconst {k}"));
        let s = g.val("i64", &format!("add {n}, {c}"));
        g.print("i64", &s);
        let s = g.val("i64", &format!("sub {n}, {c}"));
        g.print("i64", &s);
        let c = g.val("i8", &format!("icmp ugt {n}, {c}"));
        g.branch(&c);
    }
    g.line("ret");
    writeln!(text, "fn @floats(f64, f64, i64) {{\nb0:\n{}}}\n", g.text).unwrap();
    // main: each with values on both sides of the tests.
    let mut g = Gen::new();
    let buf = g.val("ptr", "addr @buf");
    let five = g.val("i64", "iconst 5");
    g.line(&format!("call @pairs({buf}, {buf}, {five})"));
    let ten = g.val("i64", "iconst 10");
    let off = g.val("ptr", "iconst 256");
    let at = g.val("ptr", &format!("add {buf}, {off}"));
    g.line(&format!("call @fill({at}, {ten})"));
    let s = g.val("i64", &format!("call @sum({at}, {ten})"));
    g.print("i64", &s);
    for (x, y, f) in [
        ("0", "0", "1.5"),
        ("-1", "-1", "-2.25"),
        ("-9223372036854775807", "2147483647", "0.0"),
        ("2147483681", "-2147483648", "1e300"),
        ("6442450975", "-7", "-0.0"),
        ("-4294967296", "40", "3.0"),
    ] {
        let (x, y, f) = (
            g.val("i64", &format!("iconst {x}")),
            g.val("i32", &format!("iconst {y}")),
            g.val("f64", &format!("fconst {f}")),
        );
        g.line(&format!("call @tests({x}, {y}, {f})"));
    }
    let values = ["1.0", "-1.0", "0.0", "-0.0", "NaN", "inf"];
    for (i, a) in values.iter().enumerate() {
        for b in values {
            let (a, b) = (g.val("f64", &format!("fconst {a}")), g.val("f64", &format!("fconst {b}")));
            let n = g.val("i64", &format!("iconst {}", [0, 1, 2, 70, -3, 4096][i]));
            g.line(&format!("call @floats({a}, {b}, {n})"));
        }
    }
    let ret = g.val("i32", "iconst 0");
    g.line(&format!("ret {ret}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    // The instructions: pairs, write-backs and tests of bits are there.
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let obj = ryvex_a64::A64.compile(&m).unwrap();
    let words = |name: &str| -> Vec<u32> {
        let f = obj.functions.iter().find(|f| f.name == name).unwrap();
        f.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
    };
    let count = |name: &str, mask: u32, word: u32| words(name).iter().filter(|&&w| w & mask == word).count();
    // ldp and stp (signed offset), of any size.
    assert!(count("pairs", 0x3bc0_0000, 0x2940_0000) >= 4, "ldp");
    assert!(count("pairs", 0x3bc0_0000, 0x2900_0000) >= 4, "stp");
    // ldr [x], #imm and str [x, #imm]!
    assert_eq!(count("sum", 0xffe0_0c00, 0xf840_0400), 1, "ldr x, [x], #8");
    assert_eq!(count("fill", 0xffe0_0c00, 0xf800_0c00), 1, "str x, [x, #8]!");
    assert!(count("tests", 0x7e00_0000, 0x3600_0000) >= 15, "tbz, tbnz");
    check("neighbours", &text);
}

/// Choices of a value by `csel`, `csinc`, `csinv`, `csneg` and `fcsel`,
/// on comparisons joined by `and` and `or` (`cmp` then `ccmp`, `ccmn` for
/// small negative constants, `fccmp` with NaNs, the narrow signed integers
/// extended first), several choices reading one comparison, branches on
/// such conditions, comparisons with negative constants (`cmn`), and
/// choices on one bit (`tst`).
const CHOICES: &str = "
fn @t32(i32, i32) -> i64 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = iconst 1
  v3:i32 = iconst -5
  v4:i32 = iconst 7
  v5:i32 = iconst 0
  v6:i8 = icmp slt v0, v1
  v7:i8 = icmp ne v1, v3
  v8:i8 = and v6, v7
  v9:i32 = add v0, v2
  v10:i32 = select v8, v1, v9
  v11:i8 = icmp ugt v0, v4
  v12:i8 = or v11, v6
  v13:i32 = not v1
  v14:i32 = select v12, v13, v0
  v15:i32 = sub v5, v0
  v16:i32 = select v6, v10, v15
  v17:i32 = select v6, v14, v5
  v18:i32 = select v6, v2, v4
  v19:i32 = xor v16, v17
  v20:i32 = add v19, v18
  v21:i64 = sext v20
  v22:i64 = sext v10
  v23:i64 = iconst 1000
  v24:i64 = mul v22, v23
  v25:i64 = add v21, v24
  ret v25
}
fn @t8(i8, i8) -> i64 {
b0:
  v0:i8 = param 0
  v1:i8 = param 1
  v2:i8 = iconst -3
  v3:i8 = icmp slt v0, v1
  v4:i8 = icmp sgt v1, v2
  v5:i8 = and v3, v4
  v6:i8 = icmp sle v0, v2
  v7:i8 = or v5, v6
  v8:i64 = iconst 11
  v9:i64 = iconst 22
  v10:i64 = select v7, v8, v9
  v11:i16 = sext v0
  v12:i16 = sext v1
  v13:i8 = icmp sge v11, v12
  v14:i8 = and v13, v4
  v15:i64 = select v14, v9, v8
  v16:i64 = add v10, v15
  ret v16
}
fn @tf(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:f64 = sitofp v0
  v3:f64 = sitofp v1
  v4:f64 = fconst 0.0
  v5:i64 = iconst 3
  v20:f64 = fdiv v4, v4
  v21:i8 = icmp eq v0, v5
  v22:f64 = select v21, v20, v2
  v6:i8 = fcmp olt v22, v3
  v7:i8 = fcmp une v22, v4
  v8:i8 = and v6, v7
  v9:f64 = select v8, v22, v3
  v10:i8 = fcmp oge v3, v22
  v11:i8 = or v10, v7
  v12:f64 = fconst 2.5
  v13:f64 = select v11, v12, v9
  v14:f64 = fadd v9, v13
  v15:i8 = fcmp oeq v14, v14
  v16:f64 = select v15, v14, v4
  v17:i64 = fptosi v16
  ret v17
}
fn @tb(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 3
  v4:i64 = iconst -7
  v5:i64 = iconst -4096
  v6:i8 = icmp slt v0, v2
  v7:i8 = icmp sgt v1, v3
  v8:i8 = or v6, v7
  br v8, b1, b2
b1:
  v9:i8 = icmp eq v0, v4
  v10:i8 = icmp ne v1, v5
  v11:i8 = and v9, v10
  br v11, b3, b4
b2:
  v12:i8 = icmp sge v1, v5
  v13:i64 = select v12, v0, v1
  v14:i64 = add v13, v13
  v15:i64 = select v12, v14, v3
  br v12, b3, b4
b3:
  v16:i64 = phi [b1: v3], [b2: v15]
  ret v16
b4:
  v17:i64 = iconst 9
  ret v17
}
fn @tt(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 4
  v3:i64 = and v0, v2
  v4:i64 = select v3, v0, v1
  v5:i64 = iconst 4294967296
  v6:i64 = add v1, v5
  v7:i64 = and v6, v5
  v8:i64 = iconst 0
  v9:i8 = icmp eq v7, v8
  v10:i64 = iconst 1
  v11:i64 = add v4, v10
  v12:i64 = select v9, v4, v11
  ret v12
}
";

#[test]
fn conditional_selections_and_comparisons() {
    let pairs: [(i64, i64); 12] = [
        (1, 2),
        (2, 1),
        (5, 5),
        (-3, 7),
        (7, -3),
        (0, 0),
        (-5, -5),
        (9, -5),
        (-7, 4),
        (-7, -4096),
        (3, 1),
        (-128, 127),
    ];
    let mut main = String::from("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n");
    let mut n = 1;
    let mut acc = 0;
    for (a, b) in pairs {
        for (name, t) in [("t32", "i32"), ("t8", "i8"), ("tf", "i64"), ("tb", "i64"), ("tt", "i64")] {
            let (ka, kb) = match t {
                "i8" => ((a as i8) as i64, (b as i8) as i64),
                _ => (a, b),
            };
            main.push_str(&format!(
                "  v{n}:{t} = iconst {ka}\n  v{}:{t} = iconst {kb}\n  v{}:i64 = call @{name}(v{n}, v{})\n  \
                 call @print(v{})\n  v{}:i64 = xor v{acc}, v{}\n",
                n + 1,
                n + 2,
                n + 1,
                n + 2,
                n + 4,
                n + 2,
            ));
            acc = n + 4;
            n += 5;
        }
    }
    main.push_str(&format!("  ret v{acc}\n}}\n"));
    let text = with_print(&format!("{CHOICES}\n{main}"));
    // The code has the instructions the choices are for.
    let m = parse::module(&text).unwrap();
    let words: Vec<u32> = ["t32", "t8", "tf", "tb", "tt"]
        .iter()
        .flat_map(|name| {
            let code = ryvex_a64::compile_function(m.function(name).unwrap()).unwrap().code;
            code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>()
        })
        .collect();
    let has = |mask: u32, bits: u32| words.iter().any(|w| w & mask == bits);
    assert!(has(0x7fe0_0c00, 0x7a40_0000), "ccmp of registers");
    assert!(has(0x7fe0_0c00, 0x3a40_0800), "ccmn of an immediate");
    assert!(has(0xffa0_0c00, 0x1e20_0400), "fccmp");
    assert!(has(0x7fe0_0c00, 0x1a80_0400), "csinc");
    assert!(has(0x7fe0_0c00, 0x5a80_0000), "csinv");
    assert!(has(0x7fe0_0c00, 0x5a80_0400), "csneg");
    assert!(has(0x7f80_001f, 0x3100_001f), "cmn");
    assert!(has(0x7f80_001f, 0x7200_001f), "tst");
    check("choices", &text);
}

/// The accesses of volatile objects are made in place, in their order, and
/// never two at once: no `ldp`, no `stp`, no call.
#[test]
fn volatile_accesses_are_not_paired() {
    use ryvex_codegen::Backend;
    let text = "fn @volatile.load.i64(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  ret v1
}

export fn @f(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:ptr = iconst 8
  v3:ptr = add v0, v2
  v4:i64 = call @volatile.load.i64(v0)
  v5:i64 = call @volatile.load.i64(v3)
  v6:i64 = load v0+16
  v7:i64 = load v0+24
  v8:i64 = add v4, v5
  v9:i64 = add v6, v7
  v10:i64 = add v8, v9
  store v1, v0
  ret v10
}
";
    let m = ryvex_ir::parse::module(text).unwrap();
    let object = ryvex_a64::A64.compile(&m).unwrap();
    let code = &object.functions.iter().find(|f| f.name == "f").unwrap().code;
    let words: Vec<u32> = code.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
    // ldr x, [x, #0]: two; ldp x, x, [x, #16]: the others; bl: none.
    assert_eq!(words.iter().filter(|&&w| w & 0xffff_fc00 == 0xf940_0000).count(), 2, "{words:x?}");
    assert_eq!(words.iter().filter(|&&w| w & 0xffff_8000 == 0xa941_0000).count(), 1, "{words:x?}");
    assert!(words.iter().all(|&w| w >> 26 != 0b100101), "{words:x?}");
}

/// The bits of a value compared with 0 ([`ryvex_codegen::bits`]), as the
/// interpreter has them.
#[test]
fn bits_compared_with_zero() {
    check("tested_bits", &ryvex_codegen::bits::sample_program());
}

/// `x & mask` read only by a comparison with 0 is not made: `tst`, then what
/// reads the flags. (The words are those of llvm-mc.)
#[test]
fn bits_are_tested_without_an_and() {
    let words = |ty: &str, mask: &str, cond: &str| -> Vec<u32> {
        let text = format!(
            "export fn @f({ty}, {ty}) -> i8 {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = {mask}\n  v2:{ty} = and v0, v1\n  \
             v3:{ty} = iconst 0\n  v4:i8 = icmp {cond} v2, v3\n  ret v4\n}}\n"
        );
        let f = ryvex_a64::compile_function(&parse::module(&text).unwrap().functions[0]).unwrap();
        f.code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
    };
    // tst w0, #0xff0; tst x0, #0xff0; tst w0, w1; tst x0, x1
    for (ty, mask, cond, want) in [
        ("i32", "iconst 4080", "eq", 0x721c_1c1f),
        ("i64", "iconst 4080", "sgt", 0xf27c_1c1f),
        ("i32", "param 1", "ne", 0x6a01_001f),
        ("i64", "param 1", "slt", 0xea01_001f),
    ] {
        assert!(words(ty, mask, cond).contains(&want), "{ty} {mask} {cond}: {:08x?}", words(ty, mask, cond));
    }
    // The order of integers without a sign reads the carry, which `tst`
    // clears and a comparison with 0 sets: `and`, then `cmp`.
    assert!(!words("i32", "param 1", "ugt").contains(&0x6a01_001f));
}

/// Bits taken, extended or shifted by the instruction that reads them, and
/// narrow values whose bits above nothing reads: the results are those of
/// the interpreter, in the instructions counted here (but the prologue, the
/// epilogue and the moves of the results).
#[test]
fn bits_extensions_and_shifts_in_one_instruction() {
    // (name, body of a function of v0:i64 and v1:i64 whose last value is
    // given back as an i64, instructions).
    let cases: &[(&str, &str, usize)] = &[
        // ubfx x9, x0, #16, #8; add x0, x1, x9
        (
            "field",
            "v2:i64 = iconst 16\nv3:i64 = lshr v0, v2\nv4:i64 = iconst 255\nv5:i64 = and v3, v4\nv6:i64 = add v1, v5",
            2,
        ),
        // ubfx x9, x0, #24, #8; eor x0, x1, x9
        (
            "field8",
            "v2:i64 = iconst 24\nv3:i64 = lshr v0, v2\nv4:i8 = trunc v3\nv5:i64 = zext v4\nv6:i64 = xor v1, v5",
            2,
        ),
        // lsr x9, x0, #52; eor x0, x1, x9: the truncation is nothing.
        (
            "small",
            "v2:i64 = iconst 52\nv3:i64 = lshr v0, v2\nv4:i32 = trunc v3\nv5:i64 = zext v4\nv6:i64 = xor v1, v5",
            2,
        ),
        // and w9, w0, #0x7f; eor x0, x1, x9
        (
            "low7",
            "v2:i32 = trunc v0\nv3:i32 = iconst 127\nv4:i32 = and v2, v3\nv5:i64 = zext v4\nv6:i64 = xor v1, v5",
            2,
        ),
        // The same through two truncations, each of which could be made with
        // the one before it: what a part of an instruction reads is made.
        (
            "low5",
            "v2:i32 = trunc v0\nv3:i8 = trunc v2\nv4:i8 = iconst 31\nv5:i8 = and v3, v4\nv6:i64 = zext v5\nv7:i64 = xor v1, v6",
            2,
        ),
        (
            "low5_of_a_sum",
            "v2:i64 = add v0, v1\nv3:i32 = trunc v2\nv4:i8 = trunc v3\nv5:i8 = iconst 31\nv6:i8 = and v4, v5\nv7:i64 = zext v6\nv8:i64 = xor v1, v7",
            3,
        ),
        // add x0, x1, w0, sxtw / sxtw #3 / uxtb #4 / sxth; sub x0, x1, w0, uxth
        ("sxtw", "v2:i32 = trunc v0\nv3:i64 = sext v2\nv4:i64 = add v1, v3", 1),
        (
            "sxtw3",
            "v2:i32 = trunc v0\nv3:i64 = sext v2\nv4:i64 = iconst 3\nv5:i64 = shl v3, v4\nv6:i64 = add v5, v1",
            1,
        ),
        (
            "uxtb4",
            "v2:i64 = iconst 255\nv3:i64 = and v0, v2\nv4:i64 = iconst 4\nv5:i64 = shl v3, v4\nv6:i64 = add v1, v5",
            1,
        ),
        ("uxth", "v2:i16 = trunc v0\nv3:i64 = zext v2\nv4:i64 = sub v1, v3", 1),
        ("uxtw", "v2:i64 = iconst 4294967295\nv3:i64 = and v0, v2\nv4:i64 = sub v1, v3", 1),
        // The extension is the first operand of a subtraction: two.
        ("first", "v2:i32 = trunc v0\nv3:i64 = sext v2\nv4:i64 = sub v3, v1", 2),
        // eor x0, x1, x0, lsr #7 / orr lsl #9 / and asr #3 / sub asr #63
        ("lsr", "v2:i64 = iconst 7\nv3:i64 = lshr v0, v2\nv4:i64 = xor v3, v1", 1),
        ("lsl", "v2:i64 = iconst 9\nv3:i64 = shl v0, v2\nv4:i64 = or v1, v3", 1),
        ("asr", "v2:i64 = iconst 3\nv3:i64 = ashr v0, v2\nv4:i64 = and v3, v1", 1),
        ("asr63", "v2:i64 = iconst 63\nv3:i64 = ashr v0, v2\nv4:i64 = sub v1, v3", 1),
        // Of 32 bits: add w9, w1, w0, asr #5; sxtw x0, w9
        (
            "asr32",
            "v2:i32 = trunc v0\nv3:i32 = trunc v1\nv4:i32 = iconst 5\nv5:i32 = ashr v2, v4\nv6:i32 = add v3, v5\nv7:i64 = sext v6",
            2,
        ),
        // The product and the extension, one of the two: 2 and not 3.
        ("both", "v2:i32 = trunc v0\nv3:i64 = sext v2\nv4:i64 = mul v0, v1\nv5:i64 = add v4, v3", 2),
        // mov x9, #0xff00ff00ff00ff00; eor x0, x0, x9 are one `eor`; a sum:
        // orr x9, xzr, #0xff00ff00ff00ff; add x0, x0, x9
        ("mask", "v2:i64 = iconst 71777214294589695\nv3:i64 = add v0, v2", 2),
        // Sums of bytes, sign-extended once at the end.
        (
            "bytes",
            "v2:i8 = trunc v0\nv3:i8 = trunc v1\nv4:i8 = add v2, v3\nv5:i8 = iconst 3\nv6:i8 = mul v4, v5\nv7:i8 = xor v6, v3\nv8:i64 = sext v7",
            5,
        ),
        // An order without signs reads all the register: both cleared.
        (
            "order",
            "v2:i8 = trunc v0\nv3:i8 = trunc v1\nv4:i8 = add v2, v3\nv5:i8 = icmp ult v4, v3\nv6:i64 = zext v5",
            5,
        ),
    ];
    let values: [i64; 9] = [0, 1, -1, 0x7f, 0x80, 0xffff_8000, i64::MIN, 0x1234_5678_9abc_def0, -0x1234_5678_9abc_def0];
    let mut functions = String::new();
    let mut main = String::from("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n");
    let mut n = 1;
    for (name, body, _) in cases {
        let last = body.rsplit('\n').next().unwrap().split(':').next().unwrap();
        functions += &format!(
            "fn @{name}(i64, i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  {}\n  ret {last}\n}}\n",
            body.replace('\n', "\n  ")
        );
        for a in values {
            for b in values {
                main += &format!(
                    "  v{n}:i64 = iconst {a}\n  v{}:i64 = iconst {b}\n  v{}:i64 = call @{name}(v{n}, v{})\n  call @print(v{})\n",
                    n + 1,
                    n + 2,
                    n + 1,
                    n + 2
                );
                n += 3;
            }
        }
    }
    let text = with_print(&format!("{functions}\n{main}  ret v0\n}}\n"));
    let m = parse::module(&text).unwrap();
    for (name, _, want) in cases {
        let code = ryvex_a64::compile_function(m.function(name).unwrap()).unwrap().code;
        let words: Vec<u32> = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        // Not `mov x, x`, nor what makes and leaves the frame.
        let frame = [0xa9bf_7bfd, 0x9100_03fd, 0x9100_03bf, 0xa8c1_7bfd, 0xd65f_03c0];
        let count = words.iter().filter(|&&w| w & 0xffe0_ffe0 != 0xaa00_03e0 && !frame.contains(&w)).count();
        assert_eq!(count, *want, "@{name}: {words:08x?}");
    }
    check("fields", &text);
}

/// A constant of four instructions that finds no register in a loop is made
/// once and read from the frame at each turn.
#[test]
fn long_constants_are_kept_in_memory() {
    // 32 sums that each turn changes, and the product of each with the
    // constant.
    let n = 32;
    let mut t =
        String::from("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 0\n  v2:i64 = iconst 1\n");
    t += "  v3:i64 = iconst -7046029254386353131\n  jump b1\nb1:\n";
    t += "  v4:i64 = phi [b0: v1], [b1: v5]\n";
    for k in 0..n {
        t += &format!("  v{}:i64 = phi [b0: v0], [b1: v{}]\n", 100 + k, 200 + k);
    }
    t += "  v5:i64 = add v4, v2\n";
    for k in 0..n {
        t += &format!("  v{}:i64 = xor v{}, v{}\n", 200 + k, 100 + k, 100 + (k + 1) % n);
    }
    t += &format!("  v6:i64 = mul v{}, v3\n  v7:i64 = icmp ult v5, v6\n", 200).replace("v7:i64", "v7:i8");
    t += "  br v7, b1, b2\nb2:\n";
    for k in 0..n {
        let sum = if k == 0 { 5 } else { 299 + k };
        t += &format!("  v{}:i64 = mul v{sum}, v{}\n", 300 + k, 200 + k);
    }
    t += &format!("  ret v{}\n}}\n", 299 + n);
    let main = "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 77\n  v1:i64 = call @f(v0)\n  call @print(v1)\n  \
                v2:i64 = iconst 0\n  ret v2\n}\n";
    let text = with_print(&format!("{t}{main}"));
    let m = parse::module(&text).unwrap();
    let code = ryvex_a64::compile_function(m.function("f").unwrap()).unwrap().code;
    let words: Vec<u32> = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    // movk x, #0x9e37, lsl #48
    let made = words.iter().filter(|&&w| w & 0xffff_ffe0 == 0xf2e0_0000 | 0x9e37 << 5).count();
    assert_eq!(made, 1, "{words:08x?}");
    check("constants", &text);
}

/// A `switch` whose table has an entry for all that three bits may be is
/// not compared with the length of the table.
#[test]
fn a_table_of_all_the_values_needs_no_comparison() {
    let f = "fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 7
  v2:i64 = iconst 3
  v3:i64 = iconst 0
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b2: v7], [b3: v7], [b4: v7], [b5: v7]
  v5:i64 = phi [b0: v3], [b2: v8], [b3: v9], [b4: v10], [b5: v11]
  v6:i64 = and v4, v1
  v7:i64 = lshr v4, v2
  switch v6, [0: b7, 1: b2, 2: b3, 3: b4, 4: b5, 5: b2], b6
b2:
  v8:i64 = add v5, v4
  jump b1
b3:
  v9:i64 = xor v5, v7
  jump b1
b4:
  v10:i64 = mul v5, v4
  jump b1
b5:
  v11:i64 = sub v4, v5
  jump b1
b6:
  v12:i64 = neg v5
  ret v12
b7:
  ret v5
}
";
    let mut main = String::from("export fn @main() -> i64 {\nb0:\n");
    let programs = [0u64, 1, 0o1234, 0o4321, 0o54321, 0o6_1234, 0o7_4321, 0o1234_5123_4512, !0];
    for (k, x) in programs.iter().enumerate() {
        main += &format!("  v{}:i64 = iconst {}\n  v{}:i64 = call @f(v{0})\n", 2 * k, *x as i64, 2 * k + 1);
        main += &format!("  call @print(v{})\n", 2 * k + 1);
    }
    main += "  v99:i64 = iconst 0\n  ret v99\n}\n";
    let text = with_print(&format!("{f}{main}"));
    let m = parse::module(&text).unwrap();
    let code = ryvex_a64::compile_function(m.function("f").unwrap()).unwrap().code;
    let words: Vec<u32> = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    // cmp x or w, #imm
    assert!(!words.iter().any(|w| w & 0x7f80_001f == 0x7100_001f), "{words:08x?}");
    check("all_in_a_table", &text);
}
