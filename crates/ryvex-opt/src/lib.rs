//! The RYVEX optimizer: passes over the SSA form of [`ryvex_ir`].
//!
//! Each function pass lives in its own module and has a `run(&mut Function) ->
//! bool` (whether it changed something), so that it can be used and tested
//! alone; the module passes ([`constload`], [`inline`], [`merge`],
//! [`globaldce`]) take a `&mut
//! Module`.
//! [`optimize`] chains them by [`Level`]:
//!
//! - `O0` changes nothing;
//! - `O1` inlines the calls of the functions marked `alwaysinline`, as clang
//!   does ([`inline::run_always`], then [`globaldce`] when it did), reads
//!   loads from read-only data as constants ([`constload`]) and calls by
//!   name what is called by a known address ([`direct`]), then
//!   runs the cheap function passes: [`simplify_cfg`], [`memops`], [`sroa`], [`mem2reg`],
//!   [`fold`], [`narrow`] (the `i64` arithmetic of which only 32 bits are
//!   read, in 32 bits), [`dce`], [`landings`] (the blocks where exceptions
//!   arrive) and [`slots`] (the variables never in use together share their
//!   memory);
//! - `O2` adds, over the module, [`merge`] (functions that are the same are one);
//!   to the function passes [`sccp`], [`switches`] (the tests of one number put together),
//!   [`equals`] (what a test found equal to a constant is that constant), [`unroll`], [`gvn`], [`licm`], [`bounds`] (the comparisons, bounds
//!   checks among them, that the way into a block already decides), [`thread_jumps`] (the
//!   branches that one of the ways into a block decides, gone through on that way), [`speculate`] (the small
//!   branches that only choose values made `select`s, on the targets that choose without a
//!   jump: [`ryvex_ir::Selects`] of the [`DataLayout`]), [`rotate`] last, then [`constload`],
//!   [`inline`] and [`globaldce`] over the module, and repeats the whole until nothing
//!   changes (or a bound on the rounds is reached); then these passes run once on each
//!   function: [`slots`], [`tails`] (the ends that several blocks share written once),
//!   [`landings`], and, the loops settled, [`vectorize`] (the loops over consecutive elements of
//!   arrays computed on vectors of 16 bytes, on the targets that have them:
//!   [`ryvex_ir::Vectors`] of the [`DataLayout`]), [`lsr`] (the addresses of a loop computed from its counter
//!   become pointers that advance, weighed by what the accesses of the target
//!   compute: [`ryvex_ir::Addressing`] of its [`DataLayout`]), [`addresses`],
//!   the constants of the addresses in the offsets of the accesses, [`counts`],
//!   what the shifts read of their counts, and [`sink`]
//!   (what one way after a branch alone reads is computed on that way).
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
//! So is a function whose floats are computed as written
//! ([`ryvex_ir::Function::strict_float`], [`left_alone`]): its operations
//! read the rounding mode and raise the exceptions of the thread, which
//! the calls around them set and test and the IR does not say.
//!
//! [`Pipeline`] writes a level out as a sequence of passes by name, and
//! takes any other sequence of the same passes, which [`optimize_pipeline`]
//! runs ([`optimize_with`] runs a list of names once, in its order): what
//! `ryvex ir tune` searches, and `--passes FILE` reuses. A [`Plan`] adds
//! pipelines of their own for some functions, by name, which
//! [`optimize_plan`] runs: the module passes stay those of the module, and
//! a function's pipeline runs where the module's runs its function passes.
//!
//! Both end with the passes of the end of the pipeline ([`vectorize`],
//! [`lsr`], [`addresses`], [`counts`] and [`sink`] at `O2`), then
//! [`compact`], which renumbers the values. In debug builds the
//! function is checked by [`ryvex_ir::verify`] after every pass, and a failure
//! panics with the name of the pass and the function as it was left.
//!
//! When a build installs a cache ([`ryvex_ir::reuse`]), the passes on a
//! function are looked up there first, under the function exactly as it
//! is, the level and the byte order: a function that an earlier build
//! optimized from the same state is not optimized again, and comes out the
//! same. The module passes always run.
//!
//! The function passes run on the functions of a module in threads
//! ([`parallel`]), between the module passes, which see the whole module:
//! [`set_jobs`] says how many (the cores of the machine by default), and
//! the module that comes out is the same, byte for byte, whatever the
//! number. Each function is changed in its place by the same passes as
//! with one thread, and what concerns the whole module (the functions that
//! settled, what the cache keeps, the module passes) is decided on the
//! thread of the optimizer, in the order of the functions.
//!
//! With `RYVEX_TIME_PASSES` set in the environment (to anything but `0`),
//! [`optimize_for`] writes on the standard error the time each pass took,
//! summed over the functions (and over the threads), and how many times it
//! ran.

pub mod addresses;
pub mod alias;
pub mod aliases;
pub mod arguments;
pub mod bounds;
pub mod compact;
pub mod constload;
pub mod copies;
pub mod counts;
pub mod dce;
pub mod direct;
mod effects;
pub mod equals;
mod extended;
pub mod fold;
pub mod globaldce;
pub mod gvn;
pub mod inline;
mod labels;
pub mod landings;
pub mod licm;
pub mod lsr;
pub mod mem2reg;
pub mod memops;
pub mod merge;
pub mod narrow;
mod never;
pub mod parallel;
pub mod pipeline;
pub mod promote;
pub mod ranges;
pub mod rotate;
pub mod sccp;
mod siblings;
pub mod simplify_cfg;
pub mod sink;
pub mod slots;
pub mod speculate;
pub mod split;
pub mod sroa;
mod ssa;
pub mod switches;
pub mod tails;
pub mod thread_jumps;
mod timing;
pub mod unreachable;
pub mod unroll;
mod util;
pub mod vectorize;
pub mod widen;

pub use parallel::{jobs, set_jobs};
pub use pipeline::{Pipeline, Plan};
use ryvex_ir::{Addressing, ByteOrder, DataLayout, Function, Module, Selects, Vectors, binary, reuse, verify};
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
    ("narrow", narrow::run),
    ("sccp", sccp::run),
    ("dce", dce::run),
    ("mem2reg", mem2reg::run),
    ("sroa", sroa::run),
    ("copies", copies::run),
    ("memops", memops::run),
    ("gvn", gvn::run),
    ("licm", licm::run),
    ("promote", promote::run),
    ("bounds", bounds::run),
    ("unroll", unroll::run),
    ("rotate", rotate::run),
    ("vectorize", vectorize::run),
    ("lsr", lsr::run),
    ("speculate", speculate::run),
    ("thread_jumps", thread_jumps::run),
    ("addresses", addresses::run),
    ("counts", counts::run),
    ("sink", sink::run),
    ("ranges", ranges::run),
    ("landings", landings::run),
    ("switches", switches::run),
    ("equals", equals::run),
    ("slots", slots::run),
    ("tails", tails::run),
    ("unreachable", unreachable::run),
    ("compact", compact::run),
    ("wide", memops::run_wide),
];

const O1_PASSES: &[Pass] = &[
    ("simplify_cfg", simplify_cfg::run),
    ("memops", memops::run),
    ("sroa", sroa::run),
    ("mem2reg", mem2reg::run),
    ("fold", fold::run),
    ("narrow", narrow::run),
    ("dce", dce::run),
    ("landings", landings::run),
    ("simplify_cfg", simplify_cfg::run),
    ("slots", slots::run),
];

const O2_PASSES: &[Pass] = &[
    ("simplify_cfg", simplify_cfg::run),
    ("copies", copies::run),
    ("memops", memops::run),
    ("sroa", sroa::run),
    ("mem2reg", mem2reg::run),
    ("sccp", sccp::run),
    ("simplify_cfg", simplify_cfg::run),
    ("switches", switches::run),
    ("equals", equals::run),
    ("unroll", unroll::run),
    ("fold", fold::run),
    ("gvn", gvn::run),
    ("licm", licm::run),
    ("promote", promote::run),
    ("bounds", bounds::run),
    ("fold", fold::run),
    ("narrow", narrow::run),
    ("dce", dce::run),
    ("thread_jumps", thread_jumps::run),
    ("speculate", speculate::run),
    ("simplify_cfg", simplify_cfg::run),
    ("rotate", rotate::run),
];

/// What `O2` runs once on each function at the end, after the rounds:
/// [`vectorize`] and [`lsr`], which other passes would read the loops less
/// well after.
const O2_FINALLY: &[Pass] = &[
    ("unreachable", unreachable::run),
    ("slots", slots::run),
    ("tails", tails::run),
    ("landings", landings::run),
    ("ranges", ranges::run),
    ("vectorize", vectorize::run),
    ("wide", memops::run_wide),
    ("lsr", lsr::run),
    ("addresses", addresses::run),
    ("counts", counts::run),
    ("sink", sink::run),
];

/// Rounds of the function pipeline, at most, for one function.
const FUNCTION_ROUNDS: usize = 4;
/// Rounds of the module pipeline, at most, at `O2`.
const MODULE_ROUNDS: usize = 6;

/// [`FUNCTION_PASSES`] as they are run for a target of the byte order (or
/// the [`DataLayout`]) given: the same names, with the entry for big-endian
/// targets, targets of 32-bit pointers, or targets whose accesses take no
/// index ([`lsr::run_offset`]), of the passes that have one; [`speculate`]
/// as the target chooses between values ([`DataLayout::selects`]: nothing
/// where a `select` costs a branch), and [`vectorize`] for its vectors
/// ([`DataLayout::vectors`]: nothing where it has none).
pub fn function_passes_for(layout: impl Into<DataLayout>) -> Vec<Pass> {
    let layout = layout.into();
    FUNCTION_PASSES.iter().map(|&p| pass_for(p, layout)).collect()
}

/// The pass as it is run for a target of `layout`: the passes that read
/// bytes inside values have other entries for big-endian targets and for
/// targets of 32-bit pointers, [`lsr`] one for the targets whose accesses
/// take no index ([`Addressing::Offset`]), [`speculate`] one for each
/// way of choosing between values ([`Selects`]), and [`vectorize`] one for
/// each kind of vectors ([`Vectors`]).
fn pass_for((name, pass): Pass, layout: DataLayout) -> Pass {
    if name == "speculate" {
        let run = match layout.selects {
            Selects::Branches => speculate::run_branches,
            Selects::Moves => speculate::run_moves,
            Selects::Compares => speculate::run,
        };
        return (name, run);
    }
    if name == "vectorize" {
        let run = match layout.vectors {
            _ if !layout.wide_pointers() || layout.order == ByteOrder::Big => vectorize::run_none,
            Vectors::None => vectorize::run_none,
            Vectors::Sse2 => vectorize::run,
            Vectors::Neon => vectorize::run_neon,
        };
        return (name, run);
    }
    if name == "wide"
        && (layout.small || layout.vectors == Vectors::None || !layout.any_address || !layout.wide_pointers())
    {
        return (name, |_| false);
    }
    if layout.small && matches!(name, "unroll" | "rotate") {
        // They write blocks again.
        return (name, |_| false);
    }
    if name == "memops" {
        return (name, memops_for(layout));
    }
    if !layout.wide_pointers() {
        return narrow(name, layout).map_or((name, pass), |run| (name, run));
    }
    if layout.small && name == "thread_jumps" {
        return (name, thread_jumps::run_small);
    }
    match (layout.order, layout.addressing, name) {
        (ByteOrder::Big, _, "gvn") => (name, gvn::run_big),
        (ByteOrder::Big, _, "sroa") => (name, sroa::run_big),
        (_, Addressing::Offset, "lsr") => (name, lsr::run_offset),
        _ => (name, pass),
    }
}

/// The entry of a function pass for a target of 32-bit pointers: the pass
/// folds a `ptr` modulo 2^32, and [`gvn`] reads a stored `ptr` as 4 bytes.
fn narrow(name: &str, layout: DataLayout) -> Option<fn(&mut Function) -> bool> {
    let order = layout.order;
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
        "narrow" => narrow!(narrow::run),
        "sccp" => narrow!(sccp::run),
        "dce" => narrow!(dce::run),
        "mem2reg" => narrow!(mem2reg::run),
        "sroa" if order == ByteOrder::Big => narrow!(sroa::run_big),
        "sroa" => narrow!(sroa::run),
        "copies" => narrow!(copies::run),
        "gvn" if order == ByteOrder::Big => narrow!(gvn::run_ilp32_big),
        "gvn" => narrow!(gvn::run_ilp32),
        "licm" => narrow!(licm::run),
        "promote" => narrow!(promote::run),
        "bounds" => narrow!(bounds::run),
        "unroll" => narrow!(unroll::run),
        "rotate" => narrow!(rotate::run),
        "thread_jumps" if layout.small => narrow!(thread_jumps::run_small),
        "thread_jumps" => narrow!(thread_jumps::run),
        "lsr" if layout.addressing == Addressing::Offset => narrow!(lsr::run_offset),
        "lsr" => narrow!(lsr::run),
        "addresses" => |_| false,
        "counts" => narrow!(counts::run),
        "sink" => narrow!(sink::run),
        "landings" => narrow!(landings::run),
        "switches" => narrow!(switches::run),
        "tails" => narrow!(tails::run),
        "unreachable" => narrow!(unreachable::run),
        "equals" => narrow!(equals::run),
        "slots" => narrow!(slots::run),
        "compact" => narrow!(compact::run),
        _ => return None,
    })
}

/// The entry of [`memops`] for a target.
fn memops_for(layout: DataLayout) -> fn(&mut Function) -> bool {
    fn narrow<const ANY: bool, const SMALL: bool>(f: &mut Function) -> bool {
        util::with_pointer_bits(32, || memops::run_for::<ANY, SMALL>(f))
    }
    match (layout.wide_pointers(), layout.any_address, layout.small) {
        (true, false, false) => memops::run_for::<false, false>,
        (true, false, true) => memops::run_for::<false, true>,
        (true, true, false) => memops::run_for::<true, false>,
        (true, true, true) => memops::run_for::<true, true>,
        (false, false, false) => narrow::<false, false>,
        (false, false, true) => narrow::<false, true>,
        (false, true, false) => narrow::<true, false>,
        (false, true, true) => narrow::<true, true>,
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
fn run_passes(f: &mut Function, passes: &[Pass], rounds: usize, layout: DataLayout) -> bool {
    run_passes_settling(f, passes, rounds, layout).0
}

/// As [`run_passes`]; also tells whether the function settled: the last
/// round changed nothing, so that the passes would leave it as it is. A pass
/// that left the function as it is now does not run on it again: it would
/// once more.
fn run_passes_settling(f: &mut Function, passes: &[Pass], rounds: usize, layout: DataLayout) -> (bool, bool) {
    let check = checking(f);
    let mut changed = false;
    // How many times the function changed, and how many it had when each
    // pass last had nothing to do.
    let mut changes = 0;
    let mut idle: Vec<Option<usize>> = vec![None; passes.len()];
    for _ in 0..rounds {
        let mut round = false;
        for (i, &p) in passes.iter().enumerate() {
            if passes.iter().zip(&idle).any(|(q, &at)| q.0 == p.0 && at == Some(changes)) {
                continue;
            }
            if run_pass(f, pass_for(p, layout), check) {
                changes += 1;
                round = true;
            } else {
                idle[i] = Some(changes);
            }
        }
        if !round {
            return (changed, true);
        }
        changed = true;
    }
    (changed, false)
}

/// Whether a function calls, by name, a function that may return twice
/// ([`Function::calls_returns_twice`]).
/// Such a function is not optimized: between the two returns its variables
/// change, and the second return must find what was last written, which is
/// only so while each variable stays in its slot.
pub fn calls_returns_twice(f: &Function) -> bool {
    f.calls_returns_twice()
}

/// Whether the optimizer leaves a function as it is, at every level, and
/// neither inlines it nor inlines anything in it: it calls a function that
/// may return twice ([`calls_returns_twice`]), or its floats are computed
/// as written ([`Function::strict_float`]).
pub fn left_alone(f: &Function) -> bool {
    f.strict_float || calls_returns_twice(f)
}

/// Optimizes one function alone (no inlining), for a little-endian target.
pub fn optimize_function(f: &mut Function, level: Level) {
    optimize_function_for(f, level, ByteOrder::Little)
}

/// [`optimize_function`], for a target of the byte order (or the
/// [`DataLayout`]) given.
pub fn optimize_function_for(f: &mut Function, level: Level, layout: impl Into<DataLayout>) {
    let layout = layout.into();
    let (passes, finally) = match level {
        Level::O0 => return,
        Level::O1 => (O1_PASSES, &[][..]),
        Level::O2 => (O2_PASSES, O2_FINALLY),
    };
    if f.blocks.is_empty() || left_alone(f) {
        return;
    }
    let what = if level == Level::O1 { "function O1" } else { "function O2" };
    kept(f, what, layout, |f| function_work(f, passes, finally, layout));
}

/// The work of [`optimize_function_for`] on a function, once it is known to
/// be done: the passes to a fixed point, those of the end once, then
/// [`compact`].
fn function_work(f: &mut Function, passes: &[Pass], finally: &[Pass], layout: DataLayout) -> (bool, bool) {
    let check = checking(f);
    util::with_pointer_bits(layout.pointer_bits(), || {
        run_passes(f, passes, FUNCTION_ROUNDS, layout);
        finish(f, finally, layout, check);
    });
    (true, true)
}

/// The end of the work on a function: the passes `finally` once each, then
/// [`compact`].
fn finish(f: &mut Function, finally: &[Pass], layout: DataLayout, check: bool) {
    for &p in finally {
        run_pass(f, pass_for(p, layout), check);
    }
    run_pass(f, ("compact", compact::run), check);
    // A debug build checks the function after each pass; the others check
    // it once, as the optimizer leaves it.
    if !cfg!(debug_assertions) {
        timing::time("verify", || sound(f));
    }
}

/// Stops the compilation when the function the optimizer leaves does not
/// verify (a value read where it is not defined, a block that is not
/// there): a backend would make code of it that computes something else,
/// and no code is better than wrong code. The producers of the IR verify
/// what they give the optimizer, so that a function broken here was broken
/// by a pass.
fn sound(f: &Function) {
    if let Err(e) = verify::function(f) {
        panic!("ryvex-opt: the function is broken after the optimizer: {e}\n{f}");
    }
}

/// Does `work` on a function, or takes what an earlier build kept of the
/// same work: the function as `work` left it, and the two flags it gave.
/// `what` names the work (the passes, how many rounds), and the key holds it
/// with the byte order, the pointer width, the addressing of the accesses
/// when they take no index (which [`lsr`] weighs), the way the target
/// chooses between values when it does so without a jump (which
/// [`speculate`] reads), its vectors when it has some (for [`vectorize`]) and
/// the function exactly as it is.
fn kept(
    f: &mut Function,
    what: &str,
    layout: DataLayout,
    work: impl FnOnce(&mut Function) -> (bool, bool),
) -> (bool, bool) {
    let Some(cache) = optimize_cache() else { return work(f) };
    let key = kept_key(f, what, layout);
    if let Some((g, changed, done)) = cache.get(reuse::Stage::Optimize, &f.name, &key).and_then(|b| kept_value(&b)) {
        *f = g;
        return (changed, done);
    }
    let (changed, done) = work(f);
    cache.put(reuse::Stage::Optimize, &f.name, &key, &keep_value(f, changed, done));
    (changed, done)
}

/// The cache installed, if it keeps the work of the optimizer.
fn optimize_cache() -> Option<std::rc::Rc<dyn reuse::Cache>> {
    reuse::active().filter(|c| c.keeps(reuse::Stage::Optimize))
}

/// The key under which [`kept`] keeps the work `what` on `f`.
fn kept_key(f: &Function, what: &str, layout: DataLayout) -> String {
    let order_name: &[u8] = match layout.order {
        ByteOrder::Little => b"little",
        ByteOrder::Big => b"big",
    };
    let pointer_bits = layout.pointer_bits().to_string();
    let rounds = FUNCTION_ROUNDS.to_string();
    // What the module tells the alias analysis about the symbols `f` names.
    let context = alias::context_key(f);
    let function = binary::function(f);
    let mut parts: Vec<&[u8]> =
        vec![b"ryvex-opt", what.as_bytes(), rounds.as_bytes(), order_name, pointer_bits.as_bytes()];
    // What lsr weighs the addresses by, for the targets of accesses of a
    // constant offset alone (the keys of the others as they were).
    if layout.addressing == Addressing::Offset {
        parts.push(b"offset");
    }
    // What speculate makes of the branches, for the targets that choose
    // without a jump (the keys of the others as they were).
    match layout.selects {
        Selects::Branches => {}
        Selects::Moves => parts.push(b"moves"),
        Selects::Compares => parts.push(b"compares"),
    }
    // The loops vectorize writes, for the targets of vectors.
    match layout.vectors {
        Vectors::None => {}
        Vectors::Sse2 => parts.push(b"sse2"),
        Vectors::Neon => parts.push(b"neon"),
    }
    if layout.small {
        parts.push(b"small");
    }
    parts.extend([context.as_bytes(), &function[..]]);
    reuse::key(&parts)
}

/// What [`kept`] keeps: the two flags, then the function.
fn keep_value(f: &Function, changed: bool, done: bool) -> Vec<u8> {
    let mut value = vec![changed as u8, done as u8];
    value.extend(binary::function(f));
    value
}

/// The function and the flags of what [`keep_value`] made; `None` for
/// anything else.
fn kept_value(bytes: &[u8]) -> Option<(Function, bool, bool)> {
    match bytes {
        [changed @ 0..=1, done @ 0..=1, rest @ ..] => Some((binary::read(rest).ok()?, *changed == 1, *done == 1)),
        _ => None,
    }
}

/// [`kept`] on each function at `chosen` (in increasing order), in `jobs`
/// threads at most ([`parallel`]): the flags of each, in the order of
/// `chosen`. The cache is that of this thread: the keys are computed in the
/// threads, the cache is asked here, the work it does not hold is done in
/// the threads, and kept here, in the order of the functions.
fn kept_all(
    functions: &mut [Function],
    chosen: &[usize],
    what: &str,
    layout: DataLayout,
    jobs: usize,
    work: impl Fn(&mut Function) -> (bool, bool) + Sync,
) -> Vec<(bool, bool)> {
    if !parallel::worth(functions, chosen, jobs) {
        return chosen.iter().map(|&i| kept(&mut functions[i], what, layout, &work)).collect();
    }
    let Some(cache) = optimize_cache() else { return parallel::map(functions, chosen, jobs, work) };
    let keys = parallel::map(functions, chosen, jobs, |f| kept_key(f, what, layout));
    let mut out = vec![(false, false); chosen.len()];
    let mut missing = vec![];
    for (k, (&i, key)) in chosen.iter().zip(&keys).enumerate() {
        match cache.get(reuse::Stage::Optimize, &functions[i].name, key).and_then(|b| kept_value(&b)) {
            Some((g, changed, done)) => {
                functions[i] = g;
                out[k] = (changed, done);
            }
            None => missing.push(k),
        }
    }
    let at: Vec<usize> = missing.iter().map(|&k| chosen[k]).collect();
    let done = parallel::map(functions, &at, jobs, &work);
    for (&k, (changed, done)) in missing.iter().zip(done) {
        let f = &functions[chosen[k]];
        cache.put(reuse::Stage::Optimize, &f.name, &keys[k], &keep_value(f, changed, done));
        out[k] = (changed, done);
    }
    out
}

/// Runs `work` on each function at `chosen`, in `jobs` threads at most when
/// they are worth it.
fn each_function(functions: &mut [Function], chosen: &[usize], jobs: usize, work: impl Fn(&mut Function) + Sync) {
    if parallel::worth(functions, chosen, jobs) {
        parallel::map(functions, chosen, jobs, work);
    } else {
        for &i in chosen {
            work(&mut functions[i]);
        }
    }
}

/// Whether no two functions of the module have one name: the functions
/// that settled are known by their names.
fn names_unique(functions: &[Function]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(functions.len());
    functions.iter().all(|f| seen.insert(f.name.as_str()))
}

/// One round of `passes` on the functions that `select` takes, have a
/// body, are not [`left_alone`], and did not settle as they are, under the name
/// `settled` knows them by (`name_of`): whether a function changed. A
/// function the passes leave settled is noted in `settled`, as it is then.
#[allow(clippy::too_many_arguments)]
fn settle_round<K: std::hash::Hash + Eq>(
    functions: &mut [Function],
    select: impl Fn(&Function) -> bool,
    settled: &mut HashMap<K, Function>,
    name_of: impl Fn(&Function) -> K,
    what: &str,
    passes: &[Pass],
    rounds: usize,
    layout: DataLayout,
    jobs: usize,
) -> bool {
    // What the passes left out of the blocks goes at the end of each round:
    // it was five times what is in them, copied and gone through each time.
    let work = |f: &mut Function| {
        let done = run_passes_settling(f, passes, rounds, layout);
        run_pass(f, ("compact", compact::run), checking(f));
        done
    };
    let mut changed = false;
    if jobs <= 1 || !names_unique(functions) {
        // One after the other: a function sees what the one before it, of
        // the same name, left in `settled`.
        for f in functions.iter_mut().filter(|f| select(f) && !f.blocks.is_empty() && !left_alone(f)) {
            let name = name_of(f);
            if settled.get(&name) == Some(f) {
                continue;
            }
            let (c, done) = kept(f, what, layout, work);
            changed |= c;
            if done {
                settled.insert(name, f.clone());
            } else {
                settled.remove(&name);
            }
        }
        return changed;
    }
    let chosen: Vec<usize> = (0..functions.len())
        .filter(|&i| {
            let f = &functions[i];
            select(f) && !f.blocks.is_empty() && !left_alone(f) && settled.get(&name_of(f)) != Some(f)
        })
        .collect();
    let results = kept_all(functions, &chosen, what, layout, jobs, work);
    for (&i, (c, done)) in chosen.iter().zip(results) {
        changed |= c;
        let f = &functions[i];
        if done {
            settled.insert(name_of(f), f.clone());
        } else {
            settled.remove(&name_of(f));
        }
    }
    changed
}

/// The last step of the optimizer on every function that has a body: the
/// passes `finally` once each (not on a function that is [`left_alone`]),
/// then [`compact`].
fn finish_all(functions: &mut [Function], finally: &[Pass], layout: DataLayout, jobs: usize) {
    let chosen: Vec<usize> = (0..functions.len()).filter(|&i| !functions[i].blocks.is_empty()).collect();
    each_function(functions, &chosen, jobs, |f| {
        let check = checking(f);
        let finally = if left_alone(f) { &[][..] } else { finally };
        finish(f, finally, layout, check);
    });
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

/// What the module says of its constants: [`constload`], the arguments that
/// are some ([`arguments`]), the calls of the addresses that are known
/// ([`direct`]), the functions that never return ([`never`]), then those
/// no exception leaves ([`landings::settle`]).
fn known(m: &mut Module, layout: DataLayout) -> bool {
    constload::run_for(m, layout.order)
        | arguments::run(m)
        | direct::run(m, layout)
        | never::run(m)
        | landings::settle(m)
}

/// The context of the alias analysis for the function passes on a module
/// ([`alias::Context`]), timed as a pass of its own.
fn module_context(m: &Module) -> Option<std::sync::Arc<alias::Context>> {
    Some(std::sync::Arc::new(timing::time("alias", || alias::Context::new(m))))
}

/// Sets the context of the alias analysis on this thread until dropped.
struct ContextGuard(Option<std::sync::Arc<alias::Context>>);

impl ContextGuard {
    fn set(ctx: Option<std::sync::Arc<alias::Context>>) -> ContextGuard {
        ContextGuard(alias::replace_context(ctx))
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        alias::replace_context(self.0.take());
    }
}

/// Optimizes a module, for a little-endian target.
pub fn optimize(m: &mut Module, level: Level) {
    optimize_for(m, level, ByteOrder::Little)
}

/// Optimizes a module for a target of the byte order given
/// (`Arch::byte_order` in `ryvex-codegen`), or of the [`DataLayout`] given
/// (`Arch::data_layout`), which a target of 32-bit pointers needs.
pub fn optimize_for(m: &mut Module, level: Level, layout: impl Into<DataLayout>) {
    optimize_for_jobs(m, level, layout, parallel::jobs())
}

/// [`optimize_for`], the function passes in `jobs` threads at most (1: on
/// this thread alone): the same module comes out whatever `jobs` is.
pub fn optimize_for_jobs(m: &mut Module, level: Level, layout: impl Into<DataLayout>, jobs: usize) {
    let report = timing::Report::start();
    let layout = layout.into();
    util::with_pointer_bits(layout.pointer_bits(), || optimize_module(m, level, layout, jobs.max(1)));
    report.finish();
}

fn optimize_module(m: &mut Module, level: Level, layout: DataLayout, jobs: usize) {
    let constload = |m: &mut Module| known(m, layout);
    if level != Level::O0 {
        aliases::run(m);
    }
    match level {
        Level::O0 => {}
        Level::O1 => {
            // The functions marked `alwaysinline` inlined, as clang does
            // (the fortified functions of the C libraries).
            if inline::run_always(m) {
                globaldce::run(m);
            }
            constload(m);
            let fs = &mut m.functions;
            let chosen: Vec<usize> =
                (0..fs.len()).filter(|&i| !fs[i].blocks.is_empty() && !left_alone(&fs[i])).collect();
            kept_all(fs, &chosen, "function O1", layout, jobs, |f| function_work(f, O1_PASSES, &[], layout));
        }
        Level::O2 => {
            let check = cfg!(debug_assertions) && verify::module(m).is_ok();
            // The functions the passes left settled, as they were then: a
            // round does not run the passes again on a function no module
            // pass has changed since (most of them, in a large module).
            let mut settled: HashMap<String, Function> = HashMap::new();
            for round in 0..MODULE_ROUNDS {
                let mut changed = layout.merges && run_module_pass(m, "merge", merge::run, check);
                changed |= run_module_pass(m, "constload", constload, check);
                let name = |f: &Function| f.name.clone();
                let context = module_context(m);
                changed |= alias::with_context(context, || {
                    settle_round(
                        &mut m.functions,
                        |_| true,
                        &mut settled,
                        name,
                        "settle O2",
                        O2_PASSES,
                        FUNCTION_ROUNDS,
                        layout,
                        jobs,
                    )
                });
                // (Nothing would clean up what the last round put in.)
                if round + 1 < MODULE_ROUNDS {
                    changed |= run_module_pass(m, "inline", |m| inline::run_for(m, layout.small), check);
                }
                changed |= run_module_pass(m, "globaldce", globaldce::run, check);
                if !changed {
                    break;
                }
            }
            finish_all(&mut m.functions, O2_FINALLY, layout, jobs);
            if layout.merges {
                run_module_pass(m, "merge", merge::run, check);
            }
            siblings::run(m);
            util::with_pointer_bits(layout.pointer_bits(), || split::run(m, layout));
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
/// times (of several, the last one inlines nothing); then the passes of the end (`finally`) run once on each function,
/// and every function is compacted. [`Pipeline::level`] gives what
/// [`optimize_for`] runs at a level, and the same module comes out.
pub fn optimize_pipeline(m: &mut Module, pipeline: &Pipeline, layout: impl Into<DataLayout>) {
    optimize_pipeline_jobs(m, pipeline, layout, parallel::jobs())
}

/// [`optimize_pipeline`], the function passes in `jobs` threads at most:
/// the same module comes out whatever `jobs` is.
pub fn optimize_pipeline_jobs(m: &mut Module, pipeline: &Pipeline, layout: impl Into<DataLayout>, jobs: usize) {
    let report = timing::Report::start();
    let layout = layout.into();
    let alone = std::collections::BTreeMap::new();
    util::with_pointer_bits(layout.pointer_bits(), || run_plan(m, pipeline, &alone, layout, jobs.max(1)));
    report.finish();
}

/// Runs a [`Plan`] on a module, for a target of the [`DataLayout`] (or the
/// byte order) given: as [`optimize_pipeline`] runs the pipeline of the
/// module, but where it runs a stretch of function passes, a function the
/// plan names runs its own pipeline instead (at the end of each module
/// round when the module's has no function pass). The module passes and
/// the module rounds are those of the module's pipeline. A plan without
/// functions gives what [`optimize_pipeline`] gives with its pipeline.
pub fn optimize_plan(m: &mut Module, plan: &Plan, layout: impl Into<DataLayout>) {
    optimize_plan_jobs(m, plan, layout, parallel::jobs())
}

/// [`optimize_plan`], the function passes in `jobs` threads at most: the
/// same module comes out whatever `jobs` is.
pub fn optimize_plan_jobs(m: &mut Module, plan: &Plan, layout: impl Into<DataLayout>, jobs: usize) {
    let report = timing::Report::start();
    let layout = layout.into();
    util::with_pointer_bits(layout.pointer_bits(), || run_plan(m, &plan.module, &plan.functions, layout, jobs.max(1)));
    report.finish();
}

/// A step of a pipeline: a module pass, or a stretch of function passes.
enum Step {
    Module(&'static str),
    Functions(Vec<Pass>),
}

/// The function passes of a pipeline, as the optimizer runs them.
fn function_passes(names: &[&'static str]) -> Vec<Pass> {
    names
        .iter()
        .filter(|n| !pipeline::is_module_pass(n))
        .map(|&name| *FUNCTION_PASSES.iter().find(|p| p.0 == name).expect("a pipeline names known passes"))
        .collect()
}

/// What the cache knows a stretch of function passes by.
fn stretch_name(passes: &[Pass], rounds: usize) -> String {
    let names: Vec<&str> = passes.iter().map(|p| p.0).collect();
    format!("pipeline {} x{}", names.join(" "), rounds)
}

/// Runs the pipeline of a module, the functions named in `own` by their
/// own pipelines (function passes only) in place of its stretches of
/// function passes.
fn run_plan(
    m: &mut Module,
    pipeline: &Pipeline,
    own: &std::collections::BTreeMap<String, Pipeline>,
    layout: DataLayout,
    jobs: usize,
) {
    let mut steps: Vec<Step> = vec![];
    for &name in &pipeline.passes {
        if pipeline::is_module_pass(name) {
            steps.push(Step::Module(name));
            continue;
        }
        let pass = function_passes(&[name]);
        match steps.last_mut() {
            Some(Step::Functions(passes)) => passes.extend(pass),
            _ => steps.push(Step::Functions(pass)),
        }
    }
    if !own.is_empty() && !steps.iter().any(|s| matches!(s, Step::Functions(_))) {
        // The functions of their own pipelines run it at the end of each
        // module round; the others run nothing there.
        steps.push(Step::Functions(vec![]));
    }
    // The pipelines of the functions named, in the order of their names.
    let own: Vec<(&str, Vec<Pass>, usize, String)> = own
        .iter()
        .map(|(name, p)| {
            let passes = function_passes(&p.passes);
            let what = stretch_name(&passes, p.rounds);
            (name.as_str(), passes, p.rounds, what)
        })
        .collect();
    let check = cfg!(debug_assertions) && verify::module(m).is_ok();
    aliases::run(m);
    // As at `O2`: the functions a stretch left settled, as they were then,
    // which it would leave as they are.
    let mut settled: HashMap<(usize, String), Function> = HashMap::new();
    for round in 0..pipeline.module_rounds {
        let mut changed = false;
        for (i, step) in steps.iter().enumerate() {
            match step {
                // As at `O2`: nothing would clean up what it puts in.
                Step::Module("inline") if round > 0 && round + 1 == pipeline.module_rounds => {}
                Step::Module(name) => {
                    let pass = |m: &mut Module| match *name {
                        "constload" => known(m, layout),
                        "inline" => inline::run_for(m, layout.small),
                        "merge" => layout.merges && merge::run(m),
                        "inline-always" => {
                            inline::run_always(m) && {
                                globaldce::run(m);
                                true
                            }
                        }
                        _ => globaldce::run(m),
                    };
                    changed |= run_module_pass(m, name, pass, check);
                }
                Step::Functions(passes) => {
                    let what = stretch_name(passes, pipeline.rounds);
                    let name = |f: &Function| (i, f.name.clone());
                    let others = |f: &Function| own.iter().all(|o| o.0 != f.name);
                    let context = module_context(m);
                    let _context = ContextGuard::set(context);
                    changed |= settle_round(
                        &mut m.functions,
                        others,
                        &mut settled,
                        name,
                        &what,
                        passes,
                        pipeline.rounds,
                        layout,
                        jobs,
                    );
                    // Then the functions of their own pipelines, one name
                    // after the other.
                    for (own_name, passes, rounds, what) in &own {
                        changed |= settle_round(
                            &mut m.functions,
                            |f| f.name == *own_name,
                            &mut settled,
                            name,
                            what,
                            passes,
                            *rounds,
                            layout,
                            jobs,
                        );
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    let finally = function_passes(&pipeline.finally);
    finish_all(&mut m.functions, &finally, layout, jobs);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    /// A function whose block `b2` reads `v2`, defined on one way to it
    /// alone when `broken`.
    fn function(broken: bool) -> Function {
        let read = if broken { "v2" } else { "v0" };
        parse::function(&format!(
            "fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i8 = icmp eq v0, v0
  br v1, b1, b2
b1:
  v2:i64 = add v0, v0
  jump b2
b2:
  ret {read}
}}
"
        ))
        .expect("the function parses")
    }

    #[test]
    fn a_function_that_verifies_goes_on() {
        sound(&function(false));
    }

    #[test]
    #[should_panic(expected = "broken after the optimizer")]
    fn a_function_the_optimizer_broke_stops_the_compilation() {
        sound(&function(true));
    }
}
