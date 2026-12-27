//! Random functions of LLVM IR on vectors, compared and chosen lane by
//! lane, built by clang (-O0 and -O2) and by RYVEX, must compute the same:
//! on x86-64 with SSE2 alone, with SSE4.2 and with AVX2, and under qemu on
//! AArch64.
//!
//! A few seeds run by default; `RYVEX_FUZZ_SEEDS`, `RYVEX_FUZZ_START`,
//! `RYVEX_FUZZ_JOBS`, `RYVEX_FUZZ_BATCH`, `RYVEX_FUZZ_LEVELS` and
//! `RYVEX_FUZZ_TARGETS` change what is checked, as for `against_llvm`.
//! Skipped, with a message, where clang, ld.lld or qemu are missing.

use ryvex_fuzz::{lanes, llvm};

fn check(machine: &str, attributes: &str) {
    let given = llvm::Options::from_env(120);
    if std::env::var_os("RYVEX_FUZZ_TARGETS").is_some() && !given.machines.iter().any(|m| m.name == machine) {
        return;
    }
    let machine = llvm::Machine::by_name(machine).expect("a machine");
    let seeds = given.seeds.clone().count();
    let opts = lanes::Options {
        seeds: given.seeds,
        batch: given.batch.max(30),
        jobs: given.jobs.min(2),
        levels: given.levels,
        interpreted: machine.is_host(),
    };
    let report = match lanes::check(machine, attributes, &opts) {
        Ok(report) => report,
        Err(why) => return eprintln!("{}: skipped: {why}", machine.name),
    };
    eprintln!("{} [{attributes}]: {:?}, unclear {:?}", machine.name, report.functions, report.unclear);
    for (seed, why) in &report.refused {
        eprintln!("seed {seed}: refused: {why}");
    }
    for (way, seed, text) in report.wrong.iter().take(8) {
        eprintln!("{way}, seed {seed}:\n{text}");
    }
    assert!(report.wrong.is_empty(), "{} functions differ (above)", report.wrong.len());
    assert!(report.refused.len() <= 1 + seeds / 100, "{} functions refused (above)", report.refused.len());
    assert!(report.unclear.is_empty(), "clang -O0 and -O2 disagree on {:?}", report.unclear);
}

#[test]
fn sse2() {
    check("x86_64", "nounwind");
}

#[test]
fn sse42() {
    check("x86_64", "nounwind \"target-cpu\"=\"x86-64-v2\"");
}

#[test]
fn avx2() {
    if cfg!(target_arch = "x86_64") && !std::fs::read_to_string("/proc/cpuinfo").is_ok_and(|t| t.contains(" avx2 ")) {
        return eprintln!("no AVX2 here: skipped");
    }
    check("x86_64", "nounwind \"target-cpu\"=\"x86-64-v3\"");
}

#[test]
fn aarch64() {
    check("aarch64", "nounwind");
}
