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
