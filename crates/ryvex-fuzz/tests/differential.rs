//! Random programs run by the interpreter, after the optimizer, and compiled
//! by every Linux backend whose executables can run here (natively or under
//! qemu-user) and to WebAssembly (in Node.js): all must behave the same.
//!
//! A few seeds run by default; `RYVEX_FUZZ_SEEDS=5000` runs more, from
//! `RYVEX_FUZZ_START`, and `RYVEX_FUZZ_TARGETS`, `RYVEX_FUZZ_LEVELS`,
//! `RYVEX_FUZZ_JOBS`, `RYVEX_FUZZ_BATCH` and `RYVEX_FUZZ_REDUCE=0` change
//! what is checked (see `Options::from_env`). A program that differs is
//! printed with its seed, reduced.

use ryvex_fuzz::{FUEL, Options, generate, interpret, reduce};
use ryvex_ir::{ByteOrder, parse, verify};

#[test]
fn programs_behave_the_same_everywhere() {
    let opts = Options::from_env(150);
    let report = ryvex_fuzz::fuzz(&opts);
    // The failures were printed as they were found.
    eprint!("{report}");
    assert!(report.failures.is_empty(), "{} programs differ (above)", report.failures.len());
}

/// The generator gives the same program for the same seed, one the verifier
/// accepts, that the text format keeps, whose guards are whole, and that the
/// interpreter runs to its end in both byte orders.
#[test]
fn the_generated_programs_are_valid_and_finish() {
    let mut steps = 0;
    for seed in 0..300 {
        let m = generate(seed);
        let text = m.to_string();
        // As text: a NaN is not equal to itself.
        assert!(generate(seed).to_string() == text, "seed {seed}: not deterministic");
        verify::module(&m).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{m}"));
        let back = parse::module(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        assert!(back.to_string() == text, "seed {seed}: the text format changes the program\n{text}");
        assert!(reduce::guarded(&m), "seed {seed}: a guard is missing\n{m}");
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let out = interpret(&m, order, FUEL).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{m}"));
            assert!(out.stdout.ends_with(b"\n"), "seed {seed}: no checksum");
        }
        steps += ryvex_ir::interp::run(&m, "main", &[], FUEL).unwrap().steps;
    }
    eprintln!("{steps} steps");
}

/// Some functions give more results than the C convention has registers for
/// on most targets, up to seven: what every backend holds in registers (at
/// most four integers and four floats, the integers among the first six), so
/// that a caller reading only the first ones is checked everywhere.
#[test]
fn some_functions_have_many_results() {
    let mut most = 0;
    for seed in 0..300 {
        for f in &generate(seed).functions {
            let results: Vec<ryvex_ir::Type> = f.ret.iter().chain(&f.extra_rets).copied().collect();
            let floats = results.iter().filter(|t| t.is_float()).count();
            assert!(floats <= 4 && results.len() - floats <= 4, "seed {seed}: @{} {results:?}", f.name);
            assert!(results.iter().skip(6).all(|t| t.is_float()), "seed {seed}: @{} {results:?}", f.name);
            most = most.max(results.len());
        }
    }
    assert_eq!(most, 7);
}
