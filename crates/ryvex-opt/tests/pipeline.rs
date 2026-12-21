//! Pipelines by name: what a level runs, written out as a pipeline, leaves
//! a module as the level does, on random programs and for each kind of
//! target; any other pipeline keeps the programs doing what they did.

mod common;

use common::{Rng, assert_all_same};
use ryvex_ir::{ByteOrder, DataLayout, Module, verify};
use ryvex_opt::{Level, Pipeline, Plan, optimize_for, optimize_pipeline, optimize_plan, optimize_with, pipeline};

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

/// A random pipeline: passes of every kind, repeated, in any order, and up
/// to two function passes at the end.
fn random_pipeline(rng: &mut Rng) -> Pipeline {
    let names = pipeline::pass_names();
    let len = rng.below(12) as usize;
    let passes = (0..len).map(|_| names[rng.below(names.len() as u64) as usize]).collect();
    let functions: Vec<&str> = names.iter().copied().filter(|n| !pipeline::is_module_pass(n)).collect();
    let finally = (0..rng.below(3)).map(|_| functions[rng.below(functions.len() as u64) as usize]).collect();
    Pipeline { passes, rounds: 1 + rng.below(4) as usize, module_rounds: 1 + rng.below(3) as usize, finally }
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

/// A plan without functions is its pipeline; a function given the function
/// passes of the module's pipeline as its own comes out as without; a
/// function given no passes is left as it was (compacted), the others as
/// the pipeline leaves them.
#[test]
fn plans_give_each_function_its_pipeline() {
    for seed in 0..SEEDS {
        let m = common::module(seed);
        for layout in layouts() {
            for level in [Level::O1, Level::O2] {
                let p = Pipeline::level(level);
                let mut by_pipeline = m.clone();
                optimize_pipeline(&mut by_pipeline, &p, layout);
                let mut by_plan = m.clone();
                optimize_plan(&mut by_plan, &Plan::from(p.clone()), layout);
                assert_eq!(by_plan.to_string(), by_pipeline.to_string(), "seed {seed}, {level:?}, {layout:?}");
                let mut plan = Plan::from(p.clone());
                for f in &m.functions {
                    plan = plan.with(&f.name, Pipeline::function_level(level));
                }
                let mut same = m.clone();
                optimize_plan(&mut same, &plan, layout);
                assert_eq!(
                    same.to_string(),
                    by_pipeline.to_string(),
                    "seed {seed}, {level:?}, {layout:?}: own = module's"
                );
            }
        }
    }
    // @main without passes, at O1 (no inlining): as the module pass of O1
    // (constload) leaves it, compacted; the other functions as O1 does.
    let m = common::module(5);
    let none = Pipeline::parse("passes\n").unwrap();
    let mut by_plan = m.clone();
    optimize_plan(&mut by_plan, &Plan::from(Pipeline::level(Level::O1)).with("main", none.clone()), DataLayout::LP64);
    let mut o1 = m.clone();
    optimize_pipeline(&mut o1, &Pipeline::level(Level::O1), DataLayout::LP64);
    let mut o0 = m.clone();
    optimize_pipeline(&mut o0, &Pipeline::new(&["constload"]).unwrap(), DataLayout::LP64);
    for f in &by_plan.functions {
        let expected = if f.name == "main" { o0.function("main") } else { o1.function(&f.name) };
        assert_eq!(Some(f.to_string()), expected.map(|g| g.to_string()), "@{}", f.name);
    }
    assert_ne!(by_plan.to_string(), o1.to_string(), "@main was not left as written");
}

/// Random plans keep the programs doing what they did.
#[test]
fn random_plans_keep_behaviour() {
    let mut rng = Rng::new(11);
    let originals: Vec<(u64, Module)> = (200..200 + SEEDS).map(|s| (s, common::module(s))).collect();
    let function_names: Vec<&str> =
        pipeline::pass_names().into_iter().filter(|n| !pipeline::is_module_pass(n)).collect();
    for _ in 0..6 {
        let module = random_pipeline(&mut rng);
        let optimized: Vec<Module> = originals
            .iter()
            .map(|(_, m)| {
                let mut plan = Plan::from(module.clone());
                for f in &m.functions {
                    if rng.chance(50) {
                        let len = rng.below(10) as usize;
                        let passes = (0..len).map(|_| function_names[rng.below(function_names.len() as u64) as usize]);
                        let p = Pipeline::new(&passes.collect::<Vec<_>>()).unwrap();
                        plan = plan.with(&f.name, Pipeline { rounds: 1 + rng.below(4) as usize, ..p });
                    }
                }
                let mut o = m.clone();
                optimize_plan(&mut o, &Plan::parse(&plan.to_string()).unwrap(), ByteOrder::Little);
                verify::module(&o).unwrap_or_else(|e| panic!("{}: broken module: {e}\n{o}", plan.summary()));
                o
            })
            .collect();
        assert_all_same(&originals, &optimized, &module.summary());
    }
}
