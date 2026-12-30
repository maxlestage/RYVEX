//! RYVEX Build Predictor and RYVEX Cache Intelligence for the crates rustc
//! gives the backend: the machinery of `ryvex ir build` and `ryvex cc`
//! ([`ryvex_cache::incremental`]), on the module of each crate.
//!
//! Once the MIR of every item is lowered, the fingerprint of each function
//! of the module (its code in a canonical form, the callees that can be
//! inlined into it, the data it reads, the target, the level, the version)
//! says which functions are compiled again and why; the optimizer and the
//! backend of the target then look up the content-addressed store of
//! `ryvex-cache` before they work on a function, under a key that is
//! exactly what that work reads, and keep what they made. A function whose
//! key misses is optimized and compiled; the others are taken from the
//! store. The object is the same, byte for byte, as without the cache.
//!
//! Where the store lives, and how long: as for every cache of RYVEX, the
//! store of `RYVEX_HOME` (`~/.ryvex/store`) under the policy of
//! `RYVEX_CACHE`. Ephemeral by default: nothing outlives the rustc that
//! made it, nothing is reused, and the build is the one it always was.
//! `RYVEX_CACHE=session` keeps the work until the terminal session that ran
//! Cargo ends (12 hours at most after the last use), `RYVEX_CACHE=ttl=2h`
//! for two hours after the last use; nothing lives more than 7 days, within
//! the budget of `RYVEX_CACHE_MAX` (2 GiB). Every crate built in that
//! window shares what it has in common with the others: the functions of
//! the standard library a program instantiates, a dependency built again
//! for another project, a project built again after `cargo clean`. The
//! builds sweep the store at most once a minute; `ryvex clean` destroys it.
//!
//! rustc's own incremental compilation (`-C incremental`, the default of
//! Cargo's `dev` profile) keeps the work of its front-end; this backend
//! puts every codegen unit of a crate into one module, so the codegen units
//! rustc would reuse are lowered again. The store takes over from there: an
//! edit costs the lowering of the crate, its fingerprints, and the
//! optimization and code of the functions it changed.
//!
//! `RYVEX_EXPLAIN=1` prints, for each crate, what the predictor expects
//! (each function to compile again, and why), then what was reused;
//! `RYVEX_EXPLAIN=all` adds a line for each function after the build:
//! reused or compiled, and why. Functions are named as rustc shows their
//! instances (`<Vec<u8> as Drop>::drop`), not by their symbols.
//!
//! `RYVEX_WORKERS=HOST:PORT,...` has the module of each crate optimized and
//! compiled by a worker that is free, on this machine or on another
//! ([`by_a_worker`]): the object is the same. The store of `RYVEX_CACHE` is
//! then that of the crates that no worker took, and the workers have theirs.
//!
//! The keys include the version of RYVEX and the file of this library (its
//! path, size and time): a backend built again does not reuse the work of
//! the one before.

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;

use rustc_middle::ty::TyCtxt;
use ryvex_cache::Policy;
use ryvex_cache::incremental::{Build, Incremental, Opening};
use ryvex_codegen::{Os, Target};

use crate::context::target_arch;

/// Whether the build says what it reuses and why (`RYVEX_EXPLAIN`).
pub fn explains() -> bool {
    ryvex_cache::incremental::explain_of_environment()
}

/// What tells the crate being built from the others, for the record of its
/// last build: its root, its name, its kinds, and whether it is a test.
pub fn crate_label(tcx: TyCtxt<'_>) -> String {
    let root = tcx.sess.io.input.opt_path().map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    let kinds: Vec<String> = tcx.crate_types().iter().map(|k| k.to_string()).collect();
    format!(
        "{} (crate {}, {}{})",
        root.map(|p| p.display().to_string()).unwrap_or_else(|| "<input>".into()),
        tcx.crate_name(rustc_span::def_id::LOCAL_CRATE),
        kinds.join(", "),
        if tcx.sess.is_test_crate() { ", test" } else { "" }
    )
}

/// Opens the store for the build of a crate whose module (as the
/// optimizer gets it) is `module`, takes its fingerprints, and with
/// `RYVEX_EXPLAIN`, says what it expects to compile again (`names`: the
/// instance of each symbol, as rustc writes it, for what it says).
pub fn open<'a>(
    tcx: TyCtxt<'_>,
    label: &'a str,
    module: &ryvex_ir::Module,
    level: ryvex_opt::Level,
    names: HashMap<String, String>,
) -> Incremental<'a> {
    let mut policy = Policy::from_env().unwrap_or_else(|e| tcx.dcx().fatal(format!("RYVEX: {e}")));
    let program = this_library();
    if program.is_none() {
        // Keys that would not change with the backend: nothing is kept.
        policy.retention = ryvex_cache::Retention::Ephemeral;
    }
    let explain = std::env::var("RYVEX_EXPLAIN").unwrap_or_default();
    let opening = Opening {
        explain: explains(),
        // Cargo runs rustc for every crate: one line each with `explain`.
        summary: false,
        sweep: true,
        each: explain == "all",
        display: Some(Rc::new(move |symbol: &str| names.get(symbol).cloned().unwrap_or_else(|| symbol.to_string()))),
    };
    let target = Target::new(target_arch(tcx), Os::Linux).name();
    let build = Build { tool: "rustc", file: label, target, level: level as u8 };
    let mut incremental = Incremental::open_as(build, policy, opening, program.as_deref());
    incremental.predict(module);
    incremental
}

/// The module optimized and its code, by one of the workers that
/// `RYVEX_WORKERS` names (`ryvex worker`), as `ryvex cc` has its files
/// compiled; `None`: there is none, none is free, or it failed, and the
/// module is compiled here. The settings are those of this thread.
/// `mapped`: a debugger is told of the code.
/// `RYVEX_EXPLAIN` says which.
pub fn by_a_worker(
    tcx: TyCtxt<'_>,
    module: &ryvex_ir::Module,
    level: ryvex_opt::Level,
    vectors: bool,
    mapped: bool,
) -> Option<(ryvex_ir::Module, ryvex_remote::module::Code)> {
    let workers = ryvex_remote::units::Workers::of_environment(explains());
    let workers = workers.unwrap_or_else(|e| tcx.dcx().fatal(format!("RYVEX: {e}")))?;
    // There is nothing to gain for a crate without code.
    if module.functions.is_empty() {
        return None;
    }
    let target = Target::new(target_arch(tcx), Os::Linux);
    let name = tcx.crate_name(rustc_span::def_id::LOCAL_CRATE);
    ryvex_remote::module::compile(&workers, module, target, level as u8, vectors, mapped, name.as_str())
}

/// The file of this library, as the process mapped it (rustc loads it from
/// the path of `-Zcodegen-backend`).
fn this_library() -> Option<PathBuf> {
    let here = this_library as *const () as usize;
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let (start, end) = (usize::from_str_radix(start, 16).ok()?, usize::from_str_radix(end, 16).ok()?);
        let path = fields.nth(4)?;
        (start <= here && here < end && path.starts_with('/')).then(|| PathBuf::from(path))
    })
}
