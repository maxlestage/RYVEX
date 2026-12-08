//! The round trip through RYVEX's own WebAssembly backend: programs of the IR
//! (the test programs of the repository and random ones) are compiled to
//! wasm with `ryvex_wasm::compile_module`, imported back, and run in the
//! interpreter and as native executables (x86-64, and AArch64 and RISC-V 64
//! under qemu when present). They must print and return what the original
//! module gives in the interpreter.

#[path = "../../ryvex-opt/tests/common/mod.rs"]
mod generator;

mod common;

use common::*;
use ryvex_codegen::Arch;
use ryvex_ir::{Module, parse, verify};
use ryvex_wasm_import::{Options, import};

/// The programs of the repository, by path from the crates directory.
const PROGRAMS: &[&str] = &[
    "ryvex-ir/tests/sample.ry-ir",
    "ryvex-x64/tests/arith.ry-ir",
    "ryvex-a64/tests/floats.ry-ir",
    "ryvex-a64/tests/frames.ry-ir",
    "ryvex-a64/tests/narrow.ry-ir",
    "ryvex-a64/tests/recursion.ry-ir",
    "ryvex-a64/tests/stackargs.ry-ir",
];

const FUEL: u64 = 500_000_000;

fn through_wasm(m: &Module, opts: &Options) -> Module {
    let wasm = ryvex_wasm::compile_module(m).unwrap_or_else(|e| panic!("to wasm: {e}\n{m}"));
    import(&wasm, opts).unwrap_or_else(|e| panic!("import: {e}"))
}

/// What a module does: stdout and the low 8 bits of its status.
fn want(m: &Module) -> (Vec<u8>, i32) {
    let o = interpret(m, FUEL).unwrap_or_else(|e| panic!("the original fails: {e}"));
    (o.stdout, (o.code & 0xff) as i32)
}

fn check_native(dir: &TempDir, name: &str, m: &Module, want: &(Vec<u8>, i32), archs: &[Arch]) -> Result<(), String> {
    for &arch in archs {
        let Some(ran) = run_native(dir, name, m, arch) else { continue };
        if (ran.stdout.as_slice(), ran.code) != (want.0.as_slice(), Some(want.1)) {
            return Err(format!(
                "{name} on {}: got {:?} (status {:?}, signal {:?}), want {:?} (status {})",
                arch.name(),
                String::from_utf8_lossy(&ran.stdout),
                ran.code,
                ran.signal,
                String::from_utf8_lossy(&want.0),
                want.1
            ));
        }
    }
    Ok(())
}

const ALL: [Arch; 3] = [Arch::X86_64, Arch::Aarch64, Arch::Riscv64];

#[test]
fn repository_programs() {
    let dir = TempDir::new("programs");
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for p in PROGRAMS {
        let mut text = std::fs::read_to_string(crates.join(p)).unwrap();
        if p.starts_with("ryvex-a64") {
            // As in the tests of the AArch64 backend: @print from arith.
            let arith = std::fs::read_to_string(crates.join("ryvex-x64/tests/arith.ry-ir")).unwrap();
            let (start, end) = (arith.find("data @nl").unwrap(), arith.find("fn @many").unwrap());
            text = format!("{}\n{text}", &arith[start..end]);
        }
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{p}: {e}"));
        verify::module(&m).unwrap();
        let expected = want(&m);
        eprintln!("{p}: {} bytes of output, status {}", expected.0.len(), expected.1);
        let imported = through_wasm(&m, &Options::default());
        let got = interpret(&imported, FUEL).unwrap_or_else(|e| panic!("{p}: the imported module fails: {e}"));
        assert_eq!((got.stdout.clone(), (got.code & 0xff) as i32), expected, "{p} in the interpreter");
        let name = p.replace('/', "_");
        check_native(&dir, &name, &imported, &expected, &ALL).unwrap();
        // Optimized, and without bounds checks.
        let mut optimized = imported.clone();
        ryvex_opt::optimize(&mut optimized, ryvex_opt::Level::O2);
        check_native(&dir, &format!("{name}-O2"), &optimized, &expected, &[Arch::X86_64]).unwrap();
        let unchecked = through_wasm(&m, &Options { bounds_checks: false, ..Options::default() });
        check_native(&dir, &format!("{name}-nocheck"), &unchecked, &expected, &[Arch::X86_64]).unwrap();
    }
}

fn seeds() -> u64 {
    std::env::var("RYVEX_WASM_IMPORT_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(400)
}

#[test]
fn random_programs() {
    let dir = TempDir::new("random");
    let all: Vec<(u64, Module)> = (0..seeds()).map(|s| (s, generator::module(s))).collect();
    let mut runs = 0;
    for (k, batch) in all.chunks(50).enumerate() {
        let combined = generator::combine(&batch.iter().map(|p| &p.1).collect::<Vec<_>>());
        let expected = want(&combined);
        let imported = through_wasm(&combined, &Options::default());
        let interp_ok =
            interpret(&imported, FUEL).map(|o| (o.stdout, (o.code & 0xff) as i32)).is_ok_and(|got| got == expected);
        // Every batch on x86-64, every other one under qemu as well.
        let archs: &[Arch] = if k % 2 == 0 { &ALL } else { &[Arch::X86_64] };
        let native = check_native(&dir, &format!("batch{k}"), &imported, &expected, archs);
        runs += 1;
        if interp_ok && native.is_ok() {
            continue;
        }
        // Find the program that differs.
        for (seed, m) in batch {
            let expected = want(m);
            let imported = through_wasm(m, &Options::default());
            let got = interpret(&imported, FUEL).map(|o| (o.stdout, (o.code & 0xff) as i32));
            assert_eq!(got, Ok(expected.clone()), "seed {seed} in the interpreter\n{m}");
            check_native(&dir, &format!("seed{seed}"), &imported, &expected, archs)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{m}"));
        }
        panic!("batch {k} differs, but no program alone: interpreter ok {interp_ok}, native {native:?}");
    }
    assert!(runs > 0);
}

/// The random programs, optimized after the import, still agree.
#[test]
fn random_programs_optimized() {
    let dir = TempDir::new("random-opt");
    let all: Vec<(u64, Module)> = (1000..1000 + seeds() / 2).map(|s| (s, generator::module(s))).collect();
    for batch in all.chunks(50) {
        let combined = generator::combine(&batch.iter().map(|p| &p.1).collect::<Vec<_>>());
        let expected = want(&combined);
        let mut imported = through_wasm(&combined, &Options::default());
        ryvex_opt::optimize(&mut imported, ryvex_opt::Level::O2);
        verify::module(&imported).unwrap();
        check_native(&dir, "batch", &imported, &expected, &[Arch::X86_64]).unwrap();
    }
}
