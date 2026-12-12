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
//! are for little-endian targets of 64-bit pointers; [`optimize_for`] and
//! [`optimize_function_for`] take a [`DataLayout`] (or a [`ByteOrder`]) and
//! must be used for a big-endian one, or one of 32-bit pointers: there, a
//! `ptr` takes 4 bytes of memory, and [`gvn`] reads no part of a stored
//! `ptr`, nor a `ptr` out of a wider store; and the folders compute a `ptr`
//! modulo 2^32, as the target does (every pass is run with the width of
//! the target's pointers, see [`function_passes_for`]). Elsewhere the width of a `ptr` in
//! memory does not matter: [`gvn`] and [`sroa`] count 8 bytes for it, which
//! only makes them take more bytes as touched than are, [`mem2reg`] moves a
//! slot read and written whole through one type, and [`constload`] reads no
//! `ptr` (nor the bytes of a relocation). The other passes never look inside a value: [`memops`]
//! copies and fills at the offsets and widths of the bytes themselves,
//! [`sroa`] and [`mem2reg`] only move accesses of one offset and one type, and
//! the folders work on values, not on memory.
//!
//! A function that calls `setjmp` is left as it is, at every level, and is
//! not inlined ([`calls_returns_twice`]): `longjmp` comes back to the middle
//! of it, where every variable must be in memory as the code last wrote it
//! (C asks that of the `volatile` ones, which the IR does not tell apart).
//!
//! [`Pipeline`] writes a level out as a sequence of passes by name, and
//! takes any other sequence of the same passes, which [`optimize_pipeline`]
//! runs ([`optimize_with`] runs a list of names once, in its order): what
//! `ryvex ir tune` searches, and `--passes FILE` reuses.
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
pub mod pipeline;
pub mod sccp;
pub mod simplify_cfg;
pub mod sroa;
mod timing;
pub mod unroll;
mod util;

pub use pipeline::Pipeline;
use ryvex_ir::{ByteOrder, DataLayout, Function, Module, verify};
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

/// [`FUNCTION_PASSES`] as they are run for a target of the byte order (or
/// the [`DataLayout`]) given: the same names, with the entry for big-endian
/// targets, or targets of 32-bit pointers, of the passes that have one.
pub fn function_passes_for(layout: impl Into<DataLayout>) -> Vec<Pass> {
    let layout = layout.into();
    FUNCTION_PASSES.iter().map(|&p| pass_for(p, layout)).collect()
}

/// The pass as it is run for a target of `layout`: the passes that read
/// bytes inside values have other entries for big-endian targets and for
/// targets of 32-bit pointers.
fn pass_for((name, pass): Pass, layout: DataLayout) -> Pass {
    if !layout.wide_pointers() {
        return narrow(name, layout.order).map_or((name, pass), |run| (name, run));
    }
    match (layout.order, name) {
        (ByteOrder::Big, "gvn") => (name, gvn::run_big),
        _ => (name, pass),
    }
}

/// The entry of a function pass for a target of 32-bit pointers: the pass
/// folds a `ptr` modulo 2^32, and [`gvn`] reads a stored `ptr` as 4 bytes.
fn narrow(name: &str, order: ByteOrder) -> Option<fn(&mut Function) -> bool> {
    macro_rules! narrow {
        ($run:path) => {{
            fn run(f: &mut Function) -> bool {
                util::with_pointer_bits(32, || $run(f))
            }
            run as fn(&mut Function) -> bool
        }};
    }
    Some(match name {
        "simplify_cfg" => narrow!(simplify_cfg::run),
        "fold" => narrow!(fold::run),
        "sccp" => narrow!(sccp::run),
        "dce" => narrow!(dce::run),
        "mem2reg" => narrow!(mem2reg::run),
        "sroa" => narrow!(sroa::run),
        "memops" => narrow!(memops::run),
        "gvn" if order == ByteOrder::Big => narrow!(gvn::run_ilp32_big),
        "gvn" => narrow!(gvn::run_ilp32),
        "licm" => narrow!(licm::run),
        "unroll" => narrow!(unroll::run),
        "compact" => narrow!(compact::run),
        _ => return None,
    })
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
fn run_passes(f: &mut Function, passes: &[Pass], rounds: usize, layout: DataLayout) -> bool {
    run_passes_settling(f, passes, rounds, layout).0
}

/// As [`run_passes`]; also tells whether the function settled: the last
/// round changed nothing, so that the passes would leave it as it is.
fn run_passes_settling(f: &mut Function, passes: &[Pass], rounds: usize, layout: DataLayout) -> (bool, bool) {
    let check = checking(f);
    let mut changed = false;
    for _ in 0..rounds {
        let mut round = false;
        for &p in passes {
            round |= run_pass(f, pass_for(p, layout), check);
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

/// [`optimize_function`], for a target of the byte order (or the
/// [`DataLayout`]) given.
pub fn optimize_function_for(f: &mut Function, level: Level, layout: impl Into<DataLayout>) {
    let layout = layout.into();
    let passes = match level {
        Level::O0 => return,
        Level::O1 => O1_PASSES,
        Level::O2 => O2_PASSES,
    };
    if f.blocks.is_empty() || calls_returns_twice(f) {
        return;
    }
    let what = if level == Level::O1 { "function O1" } else { "function O2" };
    kept(f, what, layout, |f| {
        let check = checking(f);
        util::with_pointer_bits(layout.pointer_bits(), || {
            run_passes(f, passes, FUNCTION_ROUNDS, layout);
            run_pass(f, ("compact", compact::run), check);
        });
        (true, true)
    });
}

/// Does `work` on a function, or takes what an earlier build kept of the
/// same work: the function as `work` left it, and the two flags it gave.
/// `what` names the work (the passes, how many rounds), and the key holds it
/// with the byte order, the pointer width and the function exactly as it is.
fn kept(
    f: &mut Function,
    what: &str,
    layout: DataLayout,
    work: impl FnOnce(&mut Function) -> (bool, bool),
) -> (bool, bool) {
    use ryvex_ir::{binary, reuse};
    let Some(cache) = reuse::active() else { return work(f) };
    let order_name: &[u8] = match layout.order {
        ByteOrder::Little => b"little",
        ByteOrder::Big => b"big",
    };
    let pointer_bits = layout.pointer_bits().to_string();
    let rounds = FUNCTION_ROUNDS.to_string();
    let key = reuse::key(&[
        b"ryvex-opt",
        what.as_bytes(),
        rounds.as_bytes(),
        order_name,
        pointer_bits.as_bytes(),
        &binary::function(f),
    ]);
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
/// (`Arch::byte_order` in `ryvex-codegen`), or of the [`DataLayout`] given
/// (`Arch::data_layout`), which a target of 32-bit pointers needs.
pub fn optimize_for(m: &mut Module, level: Level, layout: impl Into<DataLayout>) {
    let report = timing::Report::start();
    let layout = layout.into();
    util::with_pointer_bits(layout.pointer_bits(), || optimize_module(m, level, layout));
    report.finish();
}

fn optimize_module(m: &mut Module, level: Level, layout: DataLayout) {
    let constload = |m: &mut Module| constload::run_for(m, layout.order);
    match level {
        Level::O0 => {}
        Level::O1 => {
            constload(m);
            for f in &mut m.functions {
                optimize_function_for(f, Level::O1, layout);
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
                        kept(f, "settle O2", layout, |f| run_passes_settling(f, O2_PASSES, FUNCTION_ROUNDS, layout));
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

/// Runs the passes named on a module, in this order, once each (a
/// function pass on every function), for a target of the [`DataLayout`]
/// given; the functions are compacted at the end. An unknown name is an
/// error, and nothing runs then.
pub fn optimize_with<S: AsRef<str>>(m: &mut Module, passes: &[S], layout: impl Into<DataLayout>) -> Result<(), String> {
    let pipeline = Pipeline::new(passes)?;
    optimize_pipeline(m, &pipeline, layout);
    Ok(())
}

/// Runs a [`Pipeline`] on a module, for a target of the [`DataLayout`] (or
/// the byte order) given: each stretch of function passes on each function
/// until nothing changes, at most `rounds` times, each module pass where it
/// stands, the whole again until nothing changes, at most `module_rounds`
/// times; then every function is compacted. [`Pipeline::level`] gives what
/// [`optimize_for`] runs at a level, and the same module comes out.
pub fn optimize_pipeline(m: &mut Module, pipeline: &Pipeline, layout: impl Into<DataLayout>) {
    let report = timing::Report::start();
    let layout = layout.into();
    util::with_pointer_bits(layout.pointer_bits(), || run_pipeline(m, pipeline, layout));
    report.finish();
}

/// A step of a pipeline: a module pass, or a stretch of function passes.
enum Step {
    Module(&'static str),
    Functions(Vec<Pass>),
}

fn run_pipeline(m: &mut Module, pipeline: &Pipeline, layout: DataLayout) {
    let mut steps: Vec<Step> = vec![];
    for &name in &pipeline.passes {
        if pipeline::is_module_pass(name) {
            steps.push(Step::Module(name));
            continue;
        }
        let pass = *FUNCTION_PASSES.iter().find(|p| p.0 == name).expect("a pipeline names known passes");
        match steps.last_mut() {
            Some(Step::Functions(passes)) => passes.push(pass),
            _ => steps.push(Step::Functions(vec![pass])),
        }
    }
    let check = cfg!(debug_assertions) && verify::module(m).is_ok();
    // As at `O2`: the functions a stretch left settled, as they were then,
    // which it would leave as they are.
    let mut settled: HashMap<(usize, String), Function> = HashMap::new();
    for _ in 0..pipeline.module_rounds {
        let mut changed = false;
        for (i, step) in steps.iter().enumerate() {
            match step {
                Step::Module(name) => {
                    let pass = |m: &mut Module| match *name {
                        "constload" => constload::run_for(m, layout.order),
                        "inline" => inline::run(m),
                        _ => globaldce::run(m),
                    };
                    changed |= run_module_pass(m, name, pass, check);
                }
                Step::Functions(passes) => {
                    let names: Vec<&str> = passes.iter().map(|p| p.0).collect();
                    let what = format!("pipeline {} x{}", names.join(" "), pipeline.rounds);
                    for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty() && !calls_returns_twice(f)) {
                        let key = (i, f.name.clone());
                        if settled.get(&key) == Some(f) {
                            continue;
                        }
                        let (c, done) =
                            kept(f, &what, layout, |f| run_passes_settling(f, passes, pipeline.rounds, layout));
                        changed |= c;
                        if done {
                            settled.insert(key, f.clone());
                        } else {
                            settled.remove(&key);
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    for f in m.functions.iter_mut().filter(|f| !f.blocks.is_empty()) {
        let check = checking(f);
        run_pass(f, ("compact", compact::run), check);
    }
}
