//! RYVEX against LLVM: random C programs built by clang (-O0 and -O2) and
//! by RYVEX (`ryvex cc`, and clang's LLVM IR imported by ryvex-llvm) on
//! x86-64 and, under qemu, AArch64, must print the same.
//!
//! A few seeds run by default; `RYVEX_FUZZ_SEEDS`, `RYVEX_FUZZ_START`,
//! `RYVEX_FUZZ_TARGETS`, `RYVEX_FUZZ_LEVELS`, `RYVEX_FUZZ_JOBS`,
//! `RYVEX_FUZZ_BATCH` and `RYVEX_FUZZ_REDUCE=0` change what is checked
//! (see `llvm::Options::from_env`). The comparison is skipped, with a
//! message, where clang, ld.lld or qemu are missing.

use ryvex_c::{Arch, Level, Options, Os, Target};
use ryvex_fuzz::cprog::generate;
use ryvex_fuzz::{FUEL, llvm};

/// The generator gives the same program for the same seed, one ryvex-c
/// compiles for a little-endian and a big-endian target, and that the
/// interpreter of RYVEX runs to its end: it writes a checksum after each
/// call of its `main`, then the last one.
#[test]
fn the_c_programs_are_valid_and_finish() {
    for seed in 0..120 {
        let p = generate(seed);
        let text = p.text();
        assert!(generate(seed).text() == text, "seed {seed}: not deterministic");
        for arch in [Arch::X86_64, Arch::S390x] {
            let options = Options::for_target(Target::new(arch, Os::Linux), Level::O0);
            let c = ryvex_c::compile_str_unit("fuzz.c", &text, &options)
                .unwrap_or_else(|e| panic!("seed {seed} for {}: {e}\n{text}", arch.name()));
            let out = ryvex_ir::interp::run_in(arch.data_layout(), &c.module, "main", &[], FUEL)
                .unwrap_or_else(|e| panic!("seed {seed} for {}: {}\n{text}", arch.name(), e.message));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.lines().count() >= 2 && stdout.ends_with('\n'), "seed {seed}: {stdout}");
            assert!(stdout.lines().last().unwrap().starts_with("aa 99 "), "seed {seed}: {stdout}");
        }
    }
}

#[test]
fn ryvex_builds_the_c_programs_as_clang_does() {
    let opts = llvm::Options::from_env(48);
    let report = llvm::fuzz(&opts);
    if report.clangs.is_empty() {
        eprintln!("no target has clang, ld.lld and its runner here: skipped");
        return;
    }
    // The differences were printed as they were found.
    eprint!("{report}");
    assert!(report.findings.is_empty(), "{} programs differ (above)", report.findings.len());
}
