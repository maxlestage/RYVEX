//! Random programs: each is run before and after optimization, and must do
//! the same. The passes are tried at both levels, one by one, and in random
//! orders. In debug builds, the optimizer itself checks the IR after every
//! pass; the tests check it again after each step they take.

mod common;

use common::{Rng, assert_all_same, run};
use ryvex_ir::*;
use ryvex_opt::{FUNCTION_PASSES, Level, optimize};

/// Seeds per test; `RYVEX_OPT_SEEDS` sets another number (for long runs).
fn seeds() -> u64 {
    std::env::var("RYVEX_OPT_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(400)
}
const BATCH: u64 = 50;

/// The generated programs of a range of seeds, in batches. Every generated
/// program must run to its end.
fn batches(seeds: std::ops::Range<u64>) -> Vec<Vec<(u64, Module)>> {
    let mut out = vec![];
    let mut start = seeds.start;
    while start < seeds.end {
        let end = (start + BATCH).min(seeds.end);
        let batch: Vec<(u64, Module)> = (start..end)
            .map(|seed| {
                let m = common::module(seed);
                if let Err(e) = verify::module(&m) {
                    panic!("seed {seed}: the generator made a broken module: {e}\n{m}");
                }
                (seed, m)
            })
            .collect();
        let all = common::combine(&batch.iter().map(|p| &p.1).collect::<Vec<_>>());
        if let Err(e) = run(&all) {
            for (seed, m) in &batch {
                if let Err(e) = run(m) {
                    panic!("seed {seed}: the generated program fails: {e}\n{m}");
                }
            }
            panic!("seeds {start}..{end} fail together: {e}");
        }
        out.push(batch);
        start = end;
    }
    out
}

/// Applies `opt` to a copy of each program of each batch, and checks that they
/// behave the same.
fn check(seeds: std::ops::Range<u64>, what: &str, mut opt: impl FnMut(u64, &mut Module)) {
    for batch in batches(seeds) {
        let optimized: Vec<Module> = batch
            .iter()
            .map(|(seed, m)| {
                let mut o = m.clone();
                opt(*seed, &mut o);
                if let Err(e) = verify::module(&o) {
                    panic!("seed {seed}: {what}: broken module: {e}\n{o}");
                }
                o
            })
            .collect();
        assert_all_same(&batch, &optimized, what);
    }
}

#[test]
fn o1_keeps_behavior() {
    check(0..seeds(), "O1", |_, m| optimize(m, Level::O1));
}

#[test]
fn o2_keeps_behavior() {
    check(0..seeds(), "O2", |_, m| optimize(m, Level::O2));
}

/// The optimizer told that the target is big-endian, on programs run with
/// a big-endian memory: bytes stored into wider values, values read from
/// the bytes of a data object.
#[test]
fn both_levels_keep_behavior_on_a_big_endian_target() {
    let run = |m: &Module| interp::run_in(ByteOrder::Big, m, "main", &[], 100_000_000);
    for seed in 0..seeds() / 2 {
        let m = common::module(seed);
        let before = run(&m).unwrap_or_else(|e| panic!("seed {seed}: the original fails: {e}"));
        for level in [Level::O1, Level::O2] {
            let mut o = m.clone();
            ryvex_opt::optimize_for(&mut o, level, ByteOrder::Big);
            if let Err(e) = verify::module(&o) {
                panic!("seed {seed}: {level:?}: broken module: {e}\n{o}");
            }
            common::assert_same(&before, &run(&o), &format!("seed {seed}: {level:?}, big-endian"), &o);
        }
    }
}

#[test]
fn o2_makes_programs_faster() {
    let (mut before, mut after) = (0, 0);
    for batch in batches(seeds()..seeds() + 100) {
        let programs: Vec<&Module> = batch.iter().map(|p| &p.1).collect();
        before += run(&common::combine(&programs)).unwrap().steps;
        let optimized: Vec<Module> = programs
            .iter()
            .map(|m| {
                let mut o = (*m).clone();
                optimize(&mut o, Level::O2);
                o
            })
            .collect();
        after += run(&common::combine(&optimized.iter().collect::<Vec<_>>())).unwrap().steps;
    }
    assert!(after * 10 < before * 7, "O2: {after} steps, before {before}");
}

#[test]
fn each_function_pass_alone_keeps_behavior() {
    for &(name, pass) in FUNCTION_PASSES {
        check(0..seeds() / 2, name, |seed, m| {
            for f in &mut m.functions {
                pass(f);
                if let Err(e) = verify::function(f) {
                    panic!("seed {seed}: {name} alone breaks: {e}\n{f}");
                }
            }
        });
    }
}

#[test]
fn module_passes_alone_keep_behavior() {
    check(0..seeds() / 2, "inline", |_, m| {
        ryvex_opt::inline::run(m);
    });
    check(0..seeds() / 2, "globaldce", |_, m| {
        ryvex_opt::globaldce::run(m);
    });
}

#[test]
fn random_pass_orders_keep_behavior() {
    check(1000..1000 + seeds() / 2, "random order", |seed, m| {
        let mut rng = Rng::new(seed);
        let mut trail = vec![];
        for _ in 0..16 {
            if rng.chance(10) {
                trail.push("inline");
                ryvex_opt::inline::run(m);
                verify::module(m).unwrap_or_else(|e| panic!("seed {seed}: after {trail:?}: {e}\n{m}"));
                continue;
            }
            let (name, pass) = rng.pick(FUNCTION_PASSES);
            trail.push(name);
            for f in &mut m.functions {
                pass(f);
                verify::function(f).unwrap_or_else(|e| panic!("seed {seed}: after {trail:?}: {e}\n{f}"));
            }
        }
    });
}

#[test]
fn optimizing_twice_keeps_behavior_and_size() {
    let size = |m: &Module| m.functions.iter().map(|f| f.size()).sum::<usize>();
    check(2000..2000 + seeds() / 4, "O2 twice", |seed, m| {
        optimize(m, Level::O2);
        let once = size(m);
        optimize(m, Level::O2);
        assert!(size(m) <= once, "seed {seed}: a second O2 grew the code\n{m}");
    });
}
