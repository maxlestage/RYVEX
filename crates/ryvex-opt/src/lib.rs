//! The RYVEX optimizer: passes over the SSA form of [`ryvex_ir`].
//!
//! Each function pass lives in its own module and has a `run(&mut Function) ->
//! bool` (whether it changed something), so that it can be used and tested
//! alone; the module passes ([`constload`], [`inline`], [`globaldce`]) take a `&mut
//! Module`.
//! [`optimize`] chains them by [`Level`]:
//!
//! - `O0` changes nothing;
//! - `O1` reads loads from read-only data as constants ([`constload`]), then
//!   runs the cheap function passes: [`simplify_cfg`], [`memops`], [`sroa`], [`mem2reg`],
//!   [`fold`], [`dce`];
//! - `O2` adds [`sccp`], [`unroll`], [`gvn`], [`licm`], then [`constload`],
//!   [`inline`] and [`globaldce`] over the module, and repeats the whole until nothing
//!   changes (or a bound on the rounds is reached).
//!
//! Both end with [`compact`], which renumbers the values. In debug builds the
//! function is checked by [`ryvex_ir::verify`] after every pass, and a failure
//! panics with the name of the pass and the function as it was left.

pub mod compact;
pub mod constload;
pub mod dce;
pub mod fold;
pub mod globaldce;
pub mod gvn;
pub mod inline;
pub mod licm;
pub mod mem2reg;
pub mod memops;
pub mod sccp;
pub mod simplify_cfg;
pub mod sroa;
pub mod unroll;
mod util;

use ryvex_ir::{Function, Module, verify};
use std::collections::HashMap;

/// How hard to optimize.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Level {
    /// Nothing.
    #[default]
    O0,
    /// Cheap passes, function by function.
    O1,
    /// Everything, the module included, to a fixed point.
    O2,
}

/// A function pass: its name and its entry point.
pub type Pass = (&'static str, fn(&mut Function) -> bool);

/// Every function pass, by name.
pub const FUNCTION_PASSES: &[Pass] = &[
    ("simplify_cfg", simplify_cfg::run),
    ("fold", fold::run),
    ("sccp", sccp::run),
    ("dce", dce::run),
    ("mem2reg", mem2reg::run),
    ("sroa", sroa::run),
    ("memops", memops::run),
    ("gvn", gvn::run),
    ("licm", licm::run),
    ("unroll", unroll::run),
    ("compact", compact::run),
];

const O1_PASSES: &[Pass] = &[
    ("simplify_cfg", simplify_cfg::run),
    ("memops", memops::run),
    ("sroa", sroa::run),
    ("mem2reg", mem2reg::run),
    ("fold", fold::run),
    ("dce", dce::run),
    ("simplify_cfg", simplify_cfg::run),
];

const O2_PASSES: &[Pass] = &[
    ("simplify_cfg", simplify_cfg::run),
    ("memops", memops::run),
    ("sroa", sroa::run),
    ("mem2reg", mem2reg::run),
    ("sccp", sccp::run),
    ("simplify_cfg", simplify_cfg::run),
    ("unroll", unroll::run),
    ("fold", fold::run),
    ("gvn", gvn::run),
    ("licm", licm::run),
    ("fold", fold::run),
    ("dce", dce::run),
    ("simplify_cfg", simplify_cfg::run),
];

/// Rounds of the function pipeline, at most, for one function.
const FUNCTION_ROUNDS: usize = 4;
/// Rounds of the module pipeline, at most, at `O2`.
const MODULE_ROUNDS: usize = 6;

/// Runs one function pass; in debug builds, checks the function after it
/// (when it was well formed before).
fn run_pass(f: &mut Function, (name, pass): Pass, check: bool) -> bool {
    let changed = pass(f);
    if check && let Err(e) = verify::function(f) {
        panic!("ryvex-opt: the function is broken after {name}: {e}\n{f}");
    }
    changed
}

/// Whether to check functions after each pass: in debug builds, when the
/// function was well formed to begin with.
fn checking(f: &Function) -> bool {
    cfg!(debug_assertions) && verify::function(f).is_ok()
}

/// Runs a list of passes until nothing changes, at most `rounds` times.
fn run_passes(f: &mut Function, passes: &[Pass], rounds: usize) -> bool {
    run_passes_settling(f, passes, rounds).0
}

/// As [`run_passes`]; also tells whether the function settled: the last
/// round changed nothing, so that the passes would leave it as it is.
fn run_passes_settling(f: &mut Function, passes: &[Pass], rounds: usize) -> (bool, bool) {
    let check = checking(f);
    let mut changed = false;
    for _ in 0..rounds {
        let mut round = false;
        for &p in passes {
            round |= run_pass(f, p, check);
        }
        if !round {
            return (changed, true);
        }
        changed = true;
    }
    (changed, false)
}

/// Optimizes one function alone (no inlining).
pub fn optimize_function(f: &mut Function, level: Level) {
    let passes = match level {
        Level::O0 => return,
        Level::O1 => O1_PASSES,
        Level::O2 => O2_PASSES,
    };
    if f.blocks.is_empty() {
        return;
    }
    let check = checking(f);
    run_passes(f, passes, FUNCTION_ROUNDS);
    run_pass(f, ("compact", compact::run), check);
}

/// Runs a module pass; in debug builds, checks the module after it (when it was
/// well formed before).
fn run_module_pass(m: &mut Module, name: &str, pass: fn(&mut Module) -> bool, check: bool) -> bool {
    let changed = pass(m);
    if check && let Err(e) = verify::module(m) {
        panic!("ryvex-opt: the module is broken after {name}: {e}\n{m}");
    }
    changed
}

/// Optimizes a module.
pub fn optimize(m: &mut Module, level: Level) {
    match level {
        Level::O0 => {}
        Level::O1 => {
            constload::run(m);
            for f in &mut m.functions {
                optimize_function(f, Level::O1);
            }
        }
        Level::O2 => {
            let check = cfg!(debug_assertions) && verify::module(m).is_ok();
            // The functions the passes left settled, as they were then: a
            // round does not run the passes again on a function no module
            // pass has changed since (most of them, in a large module).
            let mut settled: HashMap<String, Function> = HashMap::new();
            for _ in 0..MODULE_ROUNDS {
                let mut changed = run_module_pass(m, "constload", constload::run, check);
                for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty()) {
                    if settled.get(&f.name) == Some(f) {
                        continue;
                    }
                    let (c, done) = run_passes_settling(f, O2_PASSES, FUNCTION_ROUNDS);
                    changed |= c;
                    if done {
                        settled.insert(f.name.clone(), f.clone());
                    } else {
                        settled.remove(&f.name);
                    }
                }
                changed |= run_module_pass(m, "inline", inline::run, check);
                changed |= run_module_pass(m, "globaldce", globaldce::run, check);
                if !changed {
                    break;
                }
            }
            for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty()) {
                let check = checking(f);
                run_pass(f, ("compact", compact::run), check);
            }
        }
    }
}
