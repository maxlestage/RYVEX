//! Pipelines by name: what a level runs, written out as a pipeline, leaves
//! a module as the level does, on random programs and for each kind of
//! target; any other pipeline keeps the programs doing what they did.

mod common;

use common::{Rng, assert_all_same};
use ryvex_ir::{ByteOrder, DataLayout, Module, verify};
use ryvex_opt::{Level, Pipeline, optimize_for, optimize_pipeline, optimize_with, pipeline};

const SEEDS: u64 = 60;

fn layouts() -> [DataLayout; 3] {
    [DataLayout::LP64, DataLayout::LP64_BIG, DataLayout::ILP32]
}

#[test]
fn levels_as_pipelines_give_the_same_modules() {
    for seed in 0..SEEDS {
        let m = common::module(seed);
        for layout in layouts() {
            for level in [Level::O0, Level::O1, Level::O2] {
                let mut by_level = m.clone();
                optimize_for(&mut by_level, level, layout);
                let mut by_pipeline = m.clone();
                optimize_pipeline(&mut by_pipeline, &Pipeline::level(level), layout);
                if level == Level::O0 {
                    // O0 changes nothing; the pipeline compacts.
                    verify::module(&by_pipeline).unwrap();
                    continue;
                }
                assert_eq!(
                    by_level.to_string(),
                    by_pipeline.to_string(),
                    "seed {seed}, {level:?}, {layout:?}: the pipeline differs from the level"
                );
            }
        }
    }
}

/// A random pipeline: passes of every kind, repeated, in any order.
fn random_pipeline(rng: &mut Rng) -> Pipeline {
    let names = pipeline::pass_names();
    let len = rng.below(12) as usize;
    let passes = (0..len).map(|_| names[rng.below(names.len() as u64) as usize]).collect();
    Pipeline { passes, rounds: 1 + rng.below(4) as usize, module_rounds: 1 + rng.below(3) as usize }
}

#[test]
fn random_pipelines_keep_behaviour() {
    let mut rng = Rng::new(7);
    let originals: Vec<(u64, Module)> = (100..100 + SEEDS).map(|s| (s, common::module(s))).collect();
    for _ in 0..8 {
        let p = random_pipeline(&mut rng);
        let optimized: Vec<Module> = originals
            .iter()
            .map(|(_, m)| {
                let mut o = m.clone();
                optimize_pipeline(&mut o, &p, ByteOrder::Little);
                verify::module(&o).unwrap_or_else(|e| panic!("{}: broken module: {e}\n{o}", p.summary()));
                o
            })
            .collect();
        assert_all_same(&originals, &optimized, &p.summary());
    }
}

#[test]
fn optimize_with_checks_names() {
    let mut m = common::module(3);
    let before = m.clone();
    let e = optimize_with(&mut m, &["fold", "unknown"], ByteOrder::Little).unwrap_err();
    assert!(e.contains("unknown pass \"unknown\""), "{e}");
    assert_eq!(m.to_string(), before.to_string(), "nothing runs when a name is unknown");
    optimize_with(&mut m, &["constload", "mem2reg", "fold", "dce", "inline", "globaldce"], ByteOrder::Little).unwrap();
    verify::module(&m).unwrap();
    assert_all_same(&[(3, before)], &[m], "optimize_with");
}
