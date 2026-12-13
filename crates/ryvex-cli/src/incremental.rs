//! Builds that reuse what earlier builds compiled: RYVEX Build Predictor and
//! RYVEX Cache Intelligence for `ryvex ir build`, `ryvex ir predict` and
//! `ryvex cc` (whose C front-end keeps, besides, the module it makes of each
//! translation unit: see [`crate::cc`]).
//!
//! The cache is the content-addressed store of `ryvex-cache`, under the
//! policy of the command (`RYVEX_CACHE`, or `--cache`). The default policy
//! is ephemeral: nothing outlives the command, so nothing is reused and the
//! build is the same as it always was. With a lifetime (`RYVEX_CACHE=ttl=2h`,
//! 7 days at most) or a session (`RYVEX_CACHE=session`: until the terminal
//! session that ran the command ends, 12 hours at most after the last use),
//! the store keeps, for that long and within its budget:
//!
//! - the work of the optimizer on each function (`opt` entries), and the
//!   machine code of each function for every target (`code` entries; for
//!   WebAssembly, the body of the function), keyed by the function exactly as
//!   it is given to that work (see [`ryvex_ir::reuse`]): a build reuses only
//!   what it would have computed, and the executable is the same, byte for
//!   byte, as a clean build;
//! - the fingerprints of the last build of each file, for each target and
//!   level (`prints` entries), against which the next build predicts what it
//!   will compile again (see [`ryvex_ir::fingerprint`]);
//! - the `opt` and `code` entries the last build of each file, for each
//!   target and level, used, together in one entry (`bundle` entries, see
//!   [`Bundle`]): the next build reads that one, not one entry for each
//!   function.
//!
//! The store is that of `RYVEX_HOME` (`~/.ryvex`): projects built in the same
//! window share what they have in common. A command sweeps it after it
//! builds, unless it was swept in the last minute (a sweep reads every entry,
//! and `make` runs `ryvex cc` once per file): what is past its time, its uses
//! or the budget is destroyed, and nothing lives more than 7 days after it was
//! made. An entry past its time is never served before the sweep comes.

use ryvex_cache::store::Store;
use ryvex_cache::{Home, Policy, Retention, format_size};
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::fingerprint::{self, Prints, Settings};
use ryvex_ir::reuse::{self, Cache, Stage};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::rc::Rc;
use std::time::Instant;

/// What one command did with the store.
#[derive(Default)]
struct Stats {
    opt_reused: usize,
    opt_done: usize,
    /// For each function whose machine code was asked for: its key in the
    /// store, and whether it was reused.
    code: BTreeMap<String, (String, bool)>,
}

/// The work of the optimizer and the machine code the last build of a file
/// (for a target and a level) used, kept together for the next build of it:
/// the entries of the store, by their keys there. A build of a module of
/// many functions reads this one entry instead of an entry for each
/// function (three files each: its meta, read and written again, and its
/// data), which made a build of a module that did not change slower than
/// one that reused the whole module. Keyed as in the store, with the salt of
/// this RYVEX, it holds only what the store would give.
#[derive(Default)]
struct Bundle(HashMap<String, Vec<u8>>);

impl Bundle {
    fn to_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = Writer::new();
        w.uint(entries.len() as u64);
        for (key, bytes) in entries {
            w.str(key);
            w.raw(bytes);
        }
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Bundle> {
        let r = &mut Reader::new(bytes);
        let n = r.count().ok()?;
        let mut entries = HashMap::with_capacity(n);
        for _ in 0..n {
            let key = r.str().ok()?;
            entries.insert(key, r.raw().ok()?.to_vec());
        }
        r.at_end().then_some(Bundle(entries))
    }
}

/// The key of the bundle of a build ([`Bundle`]).
fn bundle_key(build: &Build) -> String {
    record_key_of(build, "bundle")
}

/// The store, as the optimizer and the backends see it.
struct StoreCache {
    store: Store,
    policy: Policy,
    /// What makes the keys of this build of RYVEX its own.
    salt: String,
    now: u64,
    stats: RefCell<Stats>,
    /// What the last build of the file used.
    bundle: Bundle,
    /// The keys of the entries this build used, and the bytes of those the
    /// bundle does not hold.
    used: RefCell<HashMap<String, Option<Vec<u8>>>>,
}

impl StoreCache {
    fn full_key(&self, stage: Stage, key: &str) -> String {
        reuse::key(&[self.salt.as_bytes(), stage.name().as_bytes(), key.as_bytes()])
    }

    /// Whether the entry of `key` is kept, in the bundle or in the store,
    /// without using it.
    fn holds(&self, full: &str) -> bool {
        self.bundle.0.contains_key(full) || self.store.contains(full, self.now)
    }

    /// Keeps the entries this build used for the next build of the file,
    /// unless they are those the bundle holds already.
    fn keep_bundle(&self, key: &str, label: &str) {
        let used = self.used.borrow();
        if used.len() == self.bundle.0.len() && used.keys().all(|k| self.bundle.0.contains_key(k)) {
            return;
        }
        let mut entries: Vec<(&str, &[u8])> = used
            .iter()
            .filter_map(|(k, bytes)| Some((k.as_str(), bytes.as_deref().or(self.bundle.0.get(k).map(Vec::as_slice))?)))
            .collect();
        entries.sort_unstable_by_key(|e| e.0);
        // A store that cannot be written makes the build slower, not wrong.
        let _ = self.store.put_bytes(key, &Bundle::to_bytes(&entries), label, &self.policy, self.now);
    }
}

impl Cache for StoreCache {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>> {
        let full = self.full_key(stage, key);
        let found = match self.bundle.0.get(&full) {
            Some(bytes) => {
                self.used.borrow_mut().insert(full.clone(), None);
                Some(bytes.clone())
            }
            None => {
                let found = self.store.get_bytes(&full, &self.policy, self.now);
                if let Some(bytes) = &found {
                    self.used.borrow_mut().insert(full.clone(), Some(bytes.clone()));
                }
                found
            }
        };
        let mut stats = self.stats.borrow_mut();
        match stage {
            Stage::Optimize if found.is_some() => stats.opt_reused += 1,
            Stage::Optimize => {}
            Stage::Code => {
                stats.code.insert(name.to_string(), (full, found.is_some()));
            }
        }
        found
    }

    fn put(&self, stage: Stage, name: &str, key: &str, value: &[u8]) {
        if stage == Stage::Optimize {
            self.stats.borrow_mut().opt_done += 1;
        }
        let full = self.full_key(stage, key);
        let label = format!("{} @{name}", stage.name());
        // A store that cannot be written makes the build slower, not wrong.
        let _ = self.store.put_bytes(&full, value, &label, &self.policy, self.now);
        self.used.borrow_mut().insert(full, Some(value.to_vec()));
    }
}

/// The cache of a distributed build ([`crate::dist`]): the code the workers
/// return, over the store of an incremental build when there is one.
struct DistCache {
    store: Option<Rc<StoreCache>>,
    client: crate::dist::Client,
    /// The code the workers returned, by key.
    remote: RefCell<std::collections::HashMap<String, Vec<u8>>>,
}

impl Cache for DistCache {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>> {
        if stage == Stage::Code
            && let Some(bytes) = self.remote.borrow().get(key)
        {
            self.client.report.borrow_mut().used += 1;
            if let Some(store) = &self.store {
                // Compiled for this build (elsewhere), and kept for the next.
                let full = store.full_key(stage, key);
                store.stats.borrow_mut().code.insert(name.to_string(), (full, false));
                store.put(stage, name, key, bytes);
            }
            return Some(bytes.clone());
        }
        self.store.as_ref().and_then(|s| s.get(stage, name, key))
    }

    fn put(&self, stage: Stage, name: &str, key: &str, value: &[u8]) {
        if stage == Stage::Code {
            self.client.report.borrow_mut().here += 1;
        }
        if let Some(store) = &self.store {
            store.put(stage, name, key, value);
        }
    }

    fn keeps(&self, stage: Stage) -> bool {
        stage == Stage::Code || self.store.is_some()
    }

    fn wants_prefetch(&self) -> bool {
        true
    }

    fn prefetch(&self, module: &ryvex_ir::Module, backend: &str, wanted: &[(usize, String)]) {
        let mut send = vec![];
        let mut cached = 0;
        {
            let remote = self.remote.borrow();
            for (i, key) in wanted {
                let kept = remote.contains_key(key)
                    || self.store.as_ref().is_some_and(|s| s.holds(&s.full_key(Stage::Code, key)));
                if kept {
                    cached += 1;
                } else {
                    send.push((*i, key.clone()));
                }
            }
        }
        self.client.report.borrow_mut().cached += cached;
        let found = self.client.dispatch(module, backend, &send);
        self.remote.borrow_mut().extend(found);
    }
}

/// What a build of RYVEX is: its version, and its executable (a RYVEX built
/// again from other sources, under the same version, does not reuse the
/// work of the one before).
fn salt() -> String {
    static SALT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SALT.get_or_init(salt_uncached).clone()
}

/// The salt of the cache of a build, or that of this RYVEX without one.
fn salt_of(cache: &Option<Rc<StoreCache>>) -> &[u8] {
    match cache {
        Some(c) => c.salt.as_bytes(),
        None => b"",
    }
}

fn salt_uncached() -> String {
    let mut s = format!("ryvex {}", reuse::VERSION);
    if let Ok(exe) = std::env::current_exe()
        && let Ok(meta) = std::fs::metadata(exe)
    {
        let modified = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        s.push_str(&format!(" {} {}", meta.len(), modified.map(|d| d.as_nanos()).unwrap_or(0)));
    }
    s
}

/// Takes `--cache POLICY` out of the arguments: the policy of this command,
/// instead of the one of `RYVEX_CACHE`.
pub fn take_policy(args: &mut Vec<String>) -> Result<Policy, String> {
    let mut policy = Policy::from_env()?;
    if let Some(i) = args.iter().position(|a| a == "--cache") {
        if i + 1 >= args.len() {
            return Err("--cache needs a policy: ephemeral, off, or a lifetime such as ttl=2h".into());
        }
        policy.retention = ryvex_cache::parse_retention(&args.remove(i + 1))?;
        args.remove(i);
    }
    Ok(policy)
}

/// Takes `--explain` out of the arguments: whether the command says what
/// it compiles again and why, then what it reused. `RYVEX_EXPLAIN=1` asks
/// it of every command (of the builds a `make` runs, say).
pub fn take_explain(args: &mut Vec<String>) -> bool {
    let given = args.iter().any(|a| a == "--explain");
    args.retain(|a| a != "--explain");
    given || std::env::var("RYVEX_EXPLAIN").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// What a build is about: the command, the file, the target and the level.
pub struct Build<'a> {
    /// The command that builds: `ir` or `cc`.
    pub tool: &'static str,
    pub file: &'a str,
    pub target: ryvex_codegen::Target,
    pub level: ryvex_opt::Level,
}

impl Build<'_> {
    fn settings(&self) -> Settings {
        Settings::new(self.target.name(), self.level as u8)
    }

    /// The key of the fingerprints of the last build of the file, for this
    /// target and level.
    fn prints_key(&self) -> String {
        let path = std::fs::canonicalize(self.file).unwrap_or_else(|_| Path::new(self.file).to_path_buf());
        let s = self.settings();
        let tool = self.tool.as_bytes();
        reuse::key(&[b"prints", tool, path.to_string_lossy().as_bytes(), s.target.as_bytes(), &[s.level]])
    }
}

/// Whether the backend of a target keeps the machine code of each function
/// ([`ryvex_codegen::reuse`]): every target RYVEX generates code for, the
/// ELF targets of 64 bits and of 32 (i686, RISC-V 32, ARMv7), macOS and
/// Windows (x86-64, ARM64), and wasm32 (the body of each function, its
/// references to the module written when the module is put together).
pub fn per_function(target: ryvex_codegen::Target) -> bool {
    use ryvex_codegen::{Arch, Os};
    target.arch == Arch::Wasm32 || target.os == Os::Linux || matches!(target.arch, Arch::X86_64 | Arch::Aarch64)
}

/// What the last build kept: its fingerprints, and the key of the machine
/// code of each function.
struct Last {
    prints: Prints,
    code: BTreeMap<String, String>,
    /// The key of the unit the module was made of, when a front-end said it
    /// ([`Incremental::unit`]): the same unit has the same fingerprints.
    unit: String,
}

impl Last {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.prints.to_bytes());
        w.uint(self.code.len() as u64);
        for (name, key) in &self.code {
            w.str(name);
            w.str(key);
        }
        w.str(&self.unit);
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Last> {
        let r = &mut Reader::new(bytes);
        let prints = Prints::from_bytes(r.raw().ok()?).ok()?;
        let n = r.count().ok()?;
        let mut code = BTreeMap::new();
        for _ in 0..n {
            code.insert(r.str().ok()?, r.str().ok()?);
        }
        let unit = r.str().ok()?;
        r.at_end().then_some(Last { prints, code, unit })
    }
}

/// The key of what the last build of a file, for a target and level, said
/// of `what`.
fn record_key_of(build: &Build, what: &str) -> String {
    reuse::key(&[b"record", what.as_bytes(), build.prints_key().as_bytes()])
}

/// A function the predictor expects to compile again, and why.
struct Expected {
    name: String,
    reasons: Vec<String>,
}

/// What the predictor says of a build.
struct Forecast {
    /// The functions to compile again.
    again: Vec<Expected>,
    /// The functions whose code is expected to be reused.
    reused: Vec<String>,
    /// Why there is nothing to compare with, if so.
    no_history: Option<String>,
}

/// What the predictor says, against what the last build kept: `kept` tells
/// whether the entry of a key is still there.
fn forecast(last: Option<&Last>, now: &Prints, kept: &dyn Fn(&str) -> bool) -> Forecast {
    let Some(last) = last else {
        return Forecast {
            again: vec![],
            reused: vec![],
            no_history: Some("no earlier build of this file for this target and level is in the cache".into()),
        };
    };
    let mut again = vec![];
    let mut reused = vec![];
    for p in fingerprint::compare(&last.prints, now) {
        if p.changed {
            again.push(Expected { name: p.name, reasons: p.reasons });
            continue;
        }
        match last.code.get(&p.name) {
            Some(key) if kept(key) => reused.push(p.name),
            Some(_) => again.push(Expected {
                name: p.name,
                reasons: vec!["unchanged, but its machine code is no longer in the cache".into()],
            }),
            // Inlined everywhere and removed: no code of its own.
            None => reused.push(p.name),
        }
    }
    Forecast { again, reused, no_history: None }
}

/// `1 function`, `2 functions`.
fn functions(n: usize) -> String {
    format!("{n} function{}", if n == 1 { "" } else { "s" })
}

fn describe_policy(policy: &Policy) -> String {
    match policy.retention {
        Retention::Ephemeral => "ephemeral".into(),
        Retention::Off => "off".into(),
        Retention::Ttl(d) => format!("ttl {}s, budget {}", d.as_secs(), format_size(policy.max_bytes)),
        Retention::Session(d) => format!(
            "session (until this terminal session ends, {}s at most), budget {}",
            d.as_secs(),
            format_size(policy.max_bytes)
        ),
    }
}

fn print_forecast(f: &Forecast, build: &Build, total: usize, policy: &Policy) {
    let level = format!("{:?}", build.level).replace('O', "-O");
    eprintln!(
        "ryvex predicts for {} ({}, {level}), cache {}:",
        build.file,
        build.target.name(),
        describe_policy(policy)
    );
    if let Some(why) = &f.no_history {
        eprintln!("  {why}: all {total} functions are compiled");
    } else {
        eprintln!("  compile again: {} of {}", f.again.len(), functions(total));
        let width = f.again.iter().map(|e| e.name.len()).max().unwrap_or(0).min(32);
        for e in &f.again {
            eprintln!("    @{:<width$}  {}", e.name, e.reasons.join("; "));
        }
        eprintln!("  reuse: {}", functions(f.reused.len()));
    }
    if matches!(policy.retention, Retention::Ephemeral | Retention::Off) {
        eprintln!(
            "  the cache of this command is {}: the build keeps nothing, and compiles every function \
             (RYVEX_CACHE=session, ttl=2h or --cache session keeps the work for the next ones)",
            describe_policy(policy)
        );
    }
}

/// How a build uses the store, besides its policy.
pub struct Opening {
    /// Say which functions the build compiles again and why, then what it
    /// really reused.
    pub explain: bool,
    /// Write the line of what was reused at the end, without `explain` too.
    pub summary: bool,
    /// Sweep the store after the build, if it was not swept in the last
    /// minute ([`ryvex_cache::store::Store::sweep_if_due`]): a command that
    /// builds several files sweeps after the last only.
    pub sweep: bool,
}

/// An incremental build: the store, the cache, the fingerprints.
pub struct Incremental<'a> {
    build: Build<'a>,
    policy: Policy,
    cache: Option<Rc<StoreCache>>,
    /// The store, read by the predictor whatever the policy.
    store: Store,
    now: u64,
    prints: Option<Prints>,
    forecast: Option<Forecast>,
    opening: Opening,
    /// Whether the front-end of `ryvex cc` reused the module of the unit.
    front_end: Option<bool>,
    /// Whether the optimized module of the unit was reused whole.
    optimized_whole: bool,
    /// The key of the unit the module is made of ([`Incremental::unit`]).
    unit: Option<String>,
    started: Instant,
    dist: Option<Rc<DistCache>>,
}

impl<'a> Incremental<'a> {
    /// Starts a build of the module `m` (as read, before the optimizer):
    /// reads what the last build kept, and with `explain`, prints what the
    /// predictor expects. [`Incremental::finish`] sweeps the store.
    pub fn start(build: Build<'a>, m: &ryvex_ir::Module, policy: Policy, explain: bool) -> Incremental<'a> {
        let opening = Opening { explain, summary: true, sweep: true };
        let mut incremental = Incremental::open(build, policy, opening);
        incremental.predict(m);
        incremental
    }

    /// Opens the store for a build whose module is not made yet (by the C
    /// front-end, which may take it from the store): [`Incremental::predict`]
    /// follows once it is.
    pub fn open(build: Build<'a>, policy: Policy, opening: Opening) -> Incremental<'a> {
        let home = Home::locate();
        let store = Store::open(home.store_dir());
        let now = ryvex_cache::now();
        let cache = policy.retention.keeps().then(|| {
            let store = Store::open(home.store_dir());
            let bundle = store
                .get_bytes(&bundle_key(&build), &policy, now)
                .and_then(|b| Bundle::from_bytes(&b))
                .unwrap_or_default();
            let (stats, used) = (RefCell::new(Stats::default()), RefCell::new(HashMap::new()));
            Rc::new(StoreCache { store, policy, salt: salt(), now, stats, bundle, used })
        });
        Incremental {
            build,
            policy,
            cache,
            store,
            now,
            prints: None,
            forecast: None,
            opening,
            front_end: None,
            optimized_whole: false,
            unit: None,
            started: Instant::now(),
            dist: None,
        }
    }

    /// Takes the fingerprints of the module `m` (as read, before the
    /// optimizer) and, with `explain`, prints what the predictor expects of
    /// the build against what the last one kept.
    pub fn predict(&mut self, m: &ryvex_ir::Module) {
        let (build, policy, store, now) = (&self.build, &self.policy, &self.store, self.now);
        if !policy.retention.keeps() && !self.opening.explain {
            return;
        }
        let read_last = self.opening.explain || self.unit.is_some();
        let last = read_last
            .then(|| store.get_bytes(&build.prints_key(), policy, now).and_then(|bytes| Last::from_bytes(&bytes)))
            .flatten();
        // The module of the same unit as the last build: its fingerprints.
        let prints = match &last {
            Some(last) if self.unit.as_deref().is_some_and(|u| !u.is_empty() && u == last.unit) => last.prints.clone(),
            _ => fingerprint::module(m, &build.settings()),
        };
        if self.opening.explain {
            let kept = |key: &str| match &self.cache {
                Some(cache) => cache.holds(key),
                None => store.contains(key, now),
            };
            let f = forecast(last.as_ref(), &prints, &kept);
            print_forecast(&f, build, prints.functions.len(), policy);
            self.forecast = Some(f);
        }
        self.prints = Some(prints);
    }

    /// Says which unit the module of the build is made of (`parts`: its key,
    /// as a front-end gives it), before [`Incremental::predict`]: when the
    /// last build of the file was made of the same unit, its fingerprints
    /// are taken again, not computed.
    pub fn unit(&mut self, parts: &[&[u8]]) {
        self.unit = Some(self.other_key("unit", parts));
    }

    /// Whether the build says what it reuses and why (`--explain`).
    pub fn explains(&self) -> bool {
        self.opening.explain
    }

    /// Whether what the build makes outlives it.
    pub fn keeps(&self) -> bool {
        self.cache.is_some()
    }

    /// The key of other work than that of the optimizer and the backends
    /// (`what` names it), of this build of RYVEX.
    fn other_key(&self, what: &str, parts: &[&[u8]]) -> String {
        let mut all: Vec<&[u8]> = vec![salt_of(&self.cache), what.as_bytes()];
        all.extend_from_slice(parts);
        reuse::key(&all)
    }

    /// What an earlier build kept of the work `what` on the input `parts`.
    pub fn kept(&self, what: &str, parts: &[&[u8]]) -> Option<Vec<u8>> {
        let cache = self.cache.as_ref()?;
        cache.store.get_bytes(&self.other_key(what, parts), &self.policy, self.now)
    }

    /// Keeps the work `what` on the input `parts`, under the policy.
    pub fn keep(&self, what: &str, parts: &[&[u8]], value: &[u8], label: &str) {
        let Some(cache) = &self.cache else { return };
        let key = self.other_key(what, parts);
        // A store that cannot be written makes the build slower, not wrong.
        let _ = cache.store.put_bytes(&key, value, &format!("{what} {label}"), &self.policy, self.now);
    }

    /// The key of what the last build of this file, target and level said
    /// of `what`.
    fn record_key(&self, what: &str) -> String {
        record_key_of(&self.build, what)
    }

    /// What the last build of this file, target and level kept of `what`
    /// ([`Incremental::keep_record`]): read with `explain` whatever the
    /// policy (an ephemeral one finds nothing).
    pub fn record(&self, what: &str) -> Option<Vec<u8>> {
        self.store.get_bytes(&self.record_key(what), &self.policy, self.now)
    }

    /// Keeps `value` for the next build of this file, target and level.
    pub fn keep_record(&self, what: &str, value: &[u8]) {
        let Some(cache) = &self.cache else { return };
        let label = format!("{what} {}", self.build.file);
        let _ = cache.store.put_bytes(&self.record_key(what), value, &label, &self.policy, self.now);
    }

    /// Says whether the C front-end reused the module of the unit.
    pub fn front_end(&mut self, reused: bool) {
        self.front_end = Some(reused);
    }

    /// Says that the optimizer was not run: what it made of the same module
    /// was kept whole.
    pub fn optimized_whole(&mut self) {
        self.optimized_whole = true;
    }

    /// Compiles the functions on workers ([`crate::dist`]): what the cache
    /// does not hold is sent to them before the backend compiles it.
    pub fn distribute(&mut self, options: crate::dist::Options) {
        let client = crate::dist::Client::new(options, self.build.target, self.build.level);
        self.dist =
            Some(Rc::new(DistCache { store: self.cache.clone(), client, remote: RefCell::new(Default::default()) }));
    }

    /// Runs work of the build with the cache installed.
    pub fn run<R>(&self, work: impl FnOnce() -> R) -> R {
        if let Some(dist) = &self.dist {
            return reuse::with(dist.clone(), work);
        }
        match &self.cache {
            Some(cache) => reuse::with(cache.clone(), work),
            None => work(),
        }
    }

    /// Ends the build: keeps the fingerprints for the next one, says what
    /// was reused, sweeps the store (when it was not swept in the last
    /// minute, and [`Opening::sweep`] asks it).
    pub fn finish(self) {
        if let Some(dist) = &self.dist {
            dist.client.print_report();
        }
        let explain = self.opening.explain;
        let swept = self.opening.sweep.then(|| {
            let now = ryvex_cache::now();
            self.store.sweep_if_due(&self.policy, now, ryvex_cache::store::SWEEP_EVERY)
        });
        let Some(cache) = self.cache else {
            if explain {
                eprintln!("ryvex compiled every function (the cache of this command keeps nothing)");
            }
            return;
        };
        let now = cache.now;
        let stats = cache.stats.borrow();
        if let Some(prints) = self.prints {
            let code = stats.code.iter().map(|(name, (key, _))| (name.clone(), key.clone())).collect();
            let last = Last { prints, code, unit: self.unit.clone().unwrap_or_default() };
            let _ = cache.store.put_bytes(
                &self.build.prints_key(),
                &last.to_bytes(),
                &format!("prints {}", self.build.file),
                &self.policy,
                now,
            );
        }
        cache.keep_bundle(&bundle_key(&self.build), &format!("bundle {}", self.build.file));
        let (compiled, reused): (Vec<_>, Vec<_>) = stats.code.iter().partition(|(_, (_, r))| !r);
        let optimizer = if self.optimized_whole {
            "the module reused whole".to_string()
        } else {
            format!("{} reused, {} done", stats.opt_reused, stats.opt_done)
        };
        let mut line = format!(
            "machine code: {} reused, {} compiled · optimizer: {optimizer}",
            functions(reused.len()),
            compiled.len(),
        );
        if let Some(reused) = self.front_end {
            line = format!("front-end: {} · {line}", if reused { "reused" } else { "parsed and lowered" });
        }
        if self.build.tool != "ir" {
            line = format!("{} {}: {line}", self.build.tool, self.build.file);
        }
        let mut notes = vec![];
        if explain
            && let Some(f) = &self.forecast
            && f.no_history.is_none()
        {
            let expected: std::collections::HashSet<&str> = f.again.iter().map(|e| e.name.as_str()).collect();
            let surprise: Vec<String> = compiled
                .iter()
                .filter(|(name, _)| f.reused.iter().any(|r| r == *name) && !expected.contains(name.as_str()))
                .map(|(name, _)| format!("@{name}"))
                .collect();
            let spared: Vec<String> = f
                .again
                .iter()
                .filter(|e| reused.iter().any(|(name, _)| **name == e.name))
                .map(|e| format!("@{}", e.name))
                .collect();
            if !surprise.is_empty() {
                notes.push(format!(
                    "compiled although predicted unchanged (the optimizer inlined otherwise than the fingerprints \
                     foresee): {}",
                    surprise.join(", ")
                ));
            }
            if !spared.is_empty() {
                notes.push(format!(
                    "predicted to change, but optimized to the same code as before: {}",
                    spared.join(", ")
                ));
            }
            let codeless: Vec<String> =
                f.again.iter().filter(|e| !stats.code.contains_key(&e.name)).map(|e| format!("@{}", e.name)).collect();
            if !codeless.is_empty() {
                notes.push(format!(
                    "predicted to change, but with no code of their own (inlined, or removed as unused): {}",
                    codeless.join(", ")
                ));
            }
        }
        drop(stats);
        if let Some(Some((_, freed))) = swept
            && freed > 0
        {
            line.push_str(&format!(" · {} of expired cache destroyed", format_size(freed)));
        }
        if !self.opening.summary && !explain {
            return;
        }
        eprintln!("     ryvex {line} · {:.2}s", self.started.elapsed().as_secs_f64());
        for note in notes {
            eprintln!("     ryvex {note}");
        }
    }
}

/// `ryvex ir predict`: what a build would compile again, and why, without
/// building.
pub fn predict(build: Build, m: &ryvex_ir::Module, policy: &Policy) {
    let home = Home::locate();
    let store = Store::open(home.store_dir());
    let now = ryvex_cache::now();
    let prints = fingerprint::module(m, &build.settings());
    let last = store.get_bytes(&build.prints_key(), policy, now).and_then(|bytes| Last::from_bytes(&bytes));
    let bundle = match &last {
        Some(_) => store.get_bytes(&bundle_key(&build), policy, now).and_then(|b| Bundle::from_bytes(&b)),
        None => None,
    };
    let kept = |key: &str| bundle.as_ref().is_some_and(|b| b.0.contains_key(key)) || store.contains(key, now);
    let f = forecast(last.as_ref(), &prints, &kept);
    print_forecast(&f, &build, prints.functions.len(), policy);
}
