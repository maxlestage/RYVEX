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
//! Two passes read bytes inside wider values, which depends on the byte order
//! of the target: [`constload`] (the bytes of a constant) and [`gvn`] (a
//! narrow load inside a wider store). [`optimize`] and [`optimize_function`]
//! are for little-endian targets; [`optimize_for`] and
//! [`optimize_function_for`] take a [`ByteOrder`] and must be used for a
//! big-endian one. The other passes never look inside a value: [`memops`]
//! copies and fills at the offsets and widths of the bytes themselves,
//! [`sroa`] and [`mem2reg`] only move accesses of one offset and one type, and
//! the folders work on values, not on memory.
//!
//! A function that calls `setjmp` is left as it is, at every level, and is
//! not inlined ([`calls_returns_twice`]): `longjmp` comes back to the middle
//! of it, where every variable must be in memory as the code last wrote it
//! (C asks that of the `volatile` ones, which the IR does not tell apart).
//!
//! Both end with [`compact`], which renumbers the values. In debug builds the
//! function is checked by [`ryvex_ir::verify`] after every pass, and a failure
//! panics with the name of the pass and the function as it was left.
//!
//! When a build installs a cache ([`ryvex_ir::reuse`]), the passes on a
//! function are looked up there first, under the function exactly as it
//! is, the level and the byte order: a function that an earlier build
//! optimized from the same state is not optimized again, and comes out the
//! same. The module passes always run.
//!
//! With `RYVEX_TIME_PASSES` set in the environment (to anything but `0`),
//! [`optimize_for`] writes on the standard error the time each pass took,
//! summed over the functions, and how many times it ran.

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
mod timing;
pub mod unroll;
mod util;

use ryvex_ir::{ByteOrder, Function, Module, verify};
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

/// [`FUNCTION_PASSES`] as they are run for a target of the byte order
/// given: the same names, with the entry for big-endian targets of the
/// passes that have one.
pub fn function_passes_for(order: ByteOrder) -> Vec<Pass> {
    FUNCTION_PASSES.iter().map(|&p| pass_for(p, order)).collect()
}

/// The pass as it is run for a target of `order`: the passes that read bytes
/// inside values have another entry for big-endian targets.
fn pass_for((name, pass): Pass, order: ByteOrder) -> Pass {
    match (order, name) {
        (ByteOrder::Big, "gvn") => (name, gvn::run_big),
        _ => (name, pass),
    }
}

/// Runs one function pass; in debug builds, checks the function after it
/// (when it was well formed before).
fn run_pass(f: &mut Function, (name, pass): Pass, check: bool) -> bool {
    let changed = timing::time(name, || pass(f));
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
fn run_passes(f: &mut Function, passes: &[Pass], rounds: usize, order: ByteOrder) -> bool {
    run_passes_settling(f, passes, rounds, order).0
}

/// As [`run_passes`]; also tells whether the function settled: the last
/// round changed nothing, so that the passes would leave it as it is.
fn run_passes_settling(f: &mut Function, passes: &[Pass], rounds: usize, order: ByteOrder) -> (bool, bool) {
    let check = checking(f);
    let mut changed = false;
    for _ in 0..rounds {
        let mut round = false;
        for &p in passes {
            round |= run_pass(f, pass_for(p, order), check);
        }
        if !round {
            return (changed, true);
        }
        changed = true;
    }
    (changed, false)
}

/// The functions that return a second time when `longjmp` (or the like) is
/// called: `setjmp` under the names the C libraries give it, `getcontext`
/// and `vfork`.
const RETURNS_TWICE: [&str; 7] = ["setjmp", "_setjmp", "_setjmpex", "sigsetjmp", "__sigsetjmp", "getcontext", "vfork"];

/// Whether a function calls, by name, a function that may return twice.
/// Such a function is not optimized: between the two returns its variables
/// change, and the second return must find what was last written, which is
/// only so while each variable stays in its slot.
pub fn calls_returns_twice(f: &Function) -> bool {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .any(|&v| matches!(f.inst(v), ryvex_ir::Inst::Call(name, ..) if RETURNS_TWICE.contains(&name.as_str())))
}

/// Optimizes one function alone (no inlining), for a little-endian target.
pub fn optimize_function(f: &mut Function, level: Level) {
    optimize_function_for(f, level, ByteOrder::Little)
}

/// [`optimize_function`], for a target of the byte order given.
pub fn optimize_function_for(f: &mut Function, level: Level, order: ByteOrder) {
    let passes = match level {
        Level::O0 => return,
        Level::O1 => O1_PASSES,
        Level::O2 => O2_PASSES,
    };
    if f.blocks.is_empty() || calls_returns_twice(f) {
        return;
    }
    let what = if level == Level::O1 { "function O1" } else { "function O2" };
    kept(f, what, order, |f| {
        let check = checking(f);
        run_passes(f, passes, FUNCTION_ROUNDS, order);
        run_pass(f, ("compact", compact::run), check);
        (true, true)
    });
}

/// Does `work` on a function, or takes what an earlier build kept of the
/// same work: the function as `work` left it, and the two flags it gave.
/// `what` names the work (the passes, how many rounds), and the key holds it
/// with the byte order and the function exactly as it is.
fn kept(
    f: &mut Function,
    what: &str,
    order: ByteOrder,
    work: impl FnOnce(&mut Function) -> (bool, bool),
) -> (bool, bool) {
    use ryvex_ir::{binary, reuse};
    let Some(cache) = reuse::active() else { return work(f) };
    let order_name: &[u8] = match order {
        ByteOrder::Little => b"little",
        ByteOrder::Big => b"big",
    };
    let rounds = FUNCTION_ROUNDS.to_string();
    let key = reuse::key(&[b"ryvex-opt", what.as_bytes(), rounds.as_bytes(), order_name, &binary::function(f)]);
    if let Some(bytes) = cache.get(reuse::Stage::Optimize, &f.name, &key)
        && let [changed @ 0..=1, done @ 0..=1, rest @ ..] = bytes.as_slice()
        && let Ok(g) = binary::read(rest)
    {
        *f = g;
        return (*changed == 1, *done == 1);
    }
    let (changed, done) = work(f);
    let mut value = vec![changed as u8, done as u8];
    value.extend(binary::function(f));
    cache.put(reuse::Stage::Optimize, &f.name, &key, &value);
    (changed, done)
}

/// Runs a module pass; in debug builds, checks the module after it (when it was
/// well formed before).
fn run_module_pass(m: &mut Module, name: &'static str, pass: impl Fn(&mut Module) -> bool, check: bool) -> bool {
    let changed = timing::time(name, || pass(m));
    if check && let Err(e) = verify::module(m) {
        panic!("ryvex-opt: the module is broken after {name}: {e}\n{m}");
    }
    changed
}

/// Optimizes a module, for a little-endian target.
pub fn optimize(m: &mut Module, level: Level) {
    optimize_for(m, level, ByteOrder::Little)
}

/// Optimizes a module for a target of the byte order given
/// (`Arch::byte_order` in `ryvex-codegen`).
pub fn optimize_for(m: &mut Module, level: Level, order: ByteOrder) {
    let report = timing::Report::start();
    optimize_module(m, level, order);
    report.finish();
}

fn optimize_module(m: &mut Module, level: Level, order: ByteOrder) {
    let constload = |m: &mut Module| constload::run_for(m, order);
    match level {
        Level::O0 => {}
        Level::O1 => {
            constload(m);
            for f in &mut m.functions {
                optimize_function_for(f, Level::O1, order);
            }
        }
        Level::O2 => {
            let check = cfg!(debug_assertions) && verify::module(m).is_ok();
            // The functions the passes left settled, as they were then: a
            // round does not run the passes again on a function no module
            // pass has changed since (most of them, in a large module).
            let mut settled: HashMap<String, Function> = HashMap::new();
            for _ in 0..MODULE_ROUNDS {
                let mut changed = run_module_pass(m, "constload", constload, check);
                for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty() && !calls_returns_twice(f)) {
                    if settled.get(&f.name) == Some(f) {
                        continue;
                    }
                    let (c, done) =
                        kept(f, "settle O2", order, |f| run_passes_settling(f, O2_PASSES, FUNCTION_ROUNDS, order));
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
