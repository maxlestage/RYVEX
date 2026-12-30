//! Builds that reuse what earlier builds compiled: RYVEX Build Predictor and
//! RYVEX Cache Intelligence, for every compiler of RYVEX that makes a module
//! of the RYVEX IR and gives it to the optimizer and a backend: `ryvex ir
//! build`, `ryvex ir predict`, `ryvex cc` (whose C front-end keeps, besides,
//! the module it makes of each translation unit) and the rustc backend
//! (`rustc_codegen_ryvex`, for each crate).
//!
//! The cache is the content-addressed [`Store`], under the policy of the
//! command (`RYVEX_CACHE`, or `--cache`). The default policy is ephemeral:
//! nothing outlives the command, so nothing is reused and the build is the
//! same as it always was. With a lifetime (`RYVEX_CACHE=ttl=2h`, 7 days at
//! most) or a session (`RYVEX_CACHE=session`: until the terminal session that
//! ran the command ends, 12 hours at most after the last use), the store
//! keeps, for that long and within its budget:
//!
//! - the work of the optimizer on each function (`opt` entries), and the
//!   machine code of each function for every target (`code` entries; for
//!   WebAssembly, the body of the function), keyed by the function exactly as
//!   it is given to that work (see [`ryvex_ir::reuse`]): a build reuses only
//!   what it would have computed, and the output is the same, byte for byte,
//!   as a clean build;
//! - the fingerprints of the last build of each file (or crate), for each
//!   target and level (`prints` entries), against which the next build
//!   predicts what it will compile again (see [`ryvex_ir::fingerprint`]);
//! - the `opt` and `code` entries the last build of each file, for each
//!   target and level, used, together in one entry (`bundle` entries, see
//!   [`Bundle`]): the next build reads that one, not one entry for each
//!   function.
//!
//! Each `opt` and `code` entry carries a checksum of its bytes: an entry
//! damaged on the disk (or in a bundle) is a miss, the work is done again
//! and kept again, never used.
//!
//! The store is that of `RYVEX_HOME` (`~/.ryvex`): projects built in the same
//! window share what they have in common. A command sweeps it after it
//! builds, unless it was swept in the last minute (a sweep reads every entry,
//! and `make` or Cargo runs a compiler once per file or crate): what is past
//! its time, its uses or the budget is destroyed, and nothing lives more than
//! 7 days after it was made. An entry past its time is never served before
//! the sweep comes.

use crate::store::Store;
use crate::{Home, Policy, Retention, format_size};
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
/// this RYVEX, it holds only what the store would give (sealed as there,
/// see [`seal`]).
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

/// The checksum of the bytes of an entry: not a defense against someone who
/// writes the store (whoever can write it can write the compiler), but
/// against a disk, a copy or a hand that damaged it. Each step is a
/// bijection of the state for a given word, so that a change of one word
/// always changes the sum; the last steps mix every bit into every other.
fn checksum(bytes: &[u8]) -> u64 {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h = K ^ bytes.len() as u64;
    let (words, rest) = bytes.as_chunks::<8>();
    for w in words {
        h = (h.rotate_left(23) ^ u64::from_le_bytes(*w)).wrapping_mul(K);
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    h = (h.rotate_left(23) ^ u64::from_le_bytes(last)).wrapping_mul(K);
    h ^= h >> 31;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^ (h >> 29)
}

/// The bytes of an entry: the checksum of the value, then the value.
fn seal(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    out.extend_from_slice(&checksum(value).to_le_bytes());
    out.extend_from_slice(value);
    out
}

/// The value of the bytes of an entry, when they are whole.
fn unseal(bytes: &[u8]) -> Option<&[u8]> {
    let (sum, value) = bytes.split_at_checked(8)?;
    (checksum(value).to_le_bytes() == sum).then_some(value)
}

/// The key of the bundle of a build ([`Bundle`]).
fn bundle_key(build: &Build) -> String {
    record_key_of(build, "bundle")
}

/// The store, as the optimizer and the backends see it.
pub struct StoreCache {
    store: Store,
    policy: Policy,
    /// What makes the keys of this build of RYVEX its own.
    salt: String,
    now: u64,
    stats: RefCell<Stats>,
    /// What the last build of the file used.
    bundle: Bundle,
    /// The keys of the entries this build used, and the bytes (sealed) of
    /// those the bundle does not hold.
    used: RefCell<HashMap<String, Option<Vec<u8>>>>,
}

impl StoreCache {
    /// The key in the store of the work of `stage` under `key`.
    pub fn full_key(&self, stage: Stage, key: &str) -> String {
        reuse::key(&[self.salt.as_bytes(), stage.name().as_bytes(), key.as_bytes()])
    }

    /// Whether the entry of `full` is kept, in the bundle or in the store,
    /// without using it.
    pub fn holds(&self, full: &str) -> bool {
        self.bundle.0.contains_key(full) || self.store.contains(full, self.now)
    }

    /// Keeps the machine code of `name` that was compiled for this build,
    /// elsewhere than by its backend here (by a worker of a distributed
    /// build): it counts as compiled, and is kept for the next builds.
    pub fn compiled_elsewhere(&self, name: &str, key: &str, value: &[u8]) {
        let full = self.full_key(Stage::Code, key);
        self.stats.borrow_mut().code.insert(name.to_string(), (full, false));
        self.put(Stage::Code, name, key, value);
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

    /// The value kept under `full`, from the bundle or the store, when it
    /// is whole; a damaged entry of the store is destroyed.
    fn lookup(&self, full: &str) -> Option<Vec<u8>> {
        if let Some(bytes) = self.bundle.0.get(full)
            && let Some(value) = unseal(bytes)
        {
            self.used.borrow_mut().insert(full.to_string(), None);
            return Some(value.to_vec());
        }
        let bytes = self.store.get_bytes(full, &self.policy, self.now)?;
        let Some(value) = unseal(&bytes) else {
            self.store.remove(full);
            return None;
        };
        let value = value.to_vec();
        self.used.borrow_mut().insert(full.to_string(), Some(bytes));
        Some(value)
    }
}

impl Cache for StoreCache {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>> {
        let full = self.full_key(stage, key);
        let found = self.lookup(&full);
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
        let sealed = seal(value);
        // A store that cannot be written makes the build slower, not wrong.
        let _ = self.store.put_bytes(&full, &sealed, &label, &self.policy, self.now);
        self.used.borrow_mut().insert(full, Some(sealed));
    }
}

/// What a build of RYVEX is: its version, and the file of the program that
/// holds it (a RYVEX built again from other sources, under the same version,
/// does not reuse the work of the one before): the executable of `ryvex`, or
/// the library of the rustc backend ([`Incremental::open_as`]).
pub fn salt_of(program: Option<&Path>) -> String {
    let mut s = format!("ryvex {}", reuse::VERSION);
    if let Some(program) = program
        && let Ok(meta) = std::fs::metadata(program)
    {
        let modified = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        s.push_str(&format!(" {} {} {}", program.display(), meta.len(), modified.map(|d| d.as_nanos()).unwrap_or(0)));
    }
    s
}

/// The salt of this executable ([`salt_of`]).
fn salt() -> String {
    static SALT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SALT.get_or_init(|| salt_of(std::env::current_exe().ok().as_deref())).clone()
}

/// Whether the environment asks every build to say what it compiles again
/// and why (`RYVEX_EXPLAIN=1`, of the builds a `make` or Cargo runs).
pub fn explain_of_environment() -> bool {
    std::env::var("RYVEX_EXPLAIN").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// What a build is about: the command, the file, the target and the level.
pub struct Build<'a> {
    /// The compiler that builds: `ir`, `cc` or `rustc`.
    pub tool: &'static str,
    /// The file built: its path, or what tells it from every other input of
    /// the same tool (for a crate, its root, its name and its kind).
    pub file: &'a str,
    /// The name of the target (`x86_64-linux`).
    pub target: String,
    /// The level of the optimizer: 0, 1 or 2.
    pub level: u8,
}

impl Build<'_> {
    fn settings(&self) -> Settings {
        Settings::new(self.target.clone(), self.level)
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

/// What the last build kept: its fingerprints, and the key of the machine
/// code of each function.
struct Last {
    prints: Prints,
    code: BTreeMap<String, String>,
    /// The key of the unit the module was made of, when a front-end said it
    /// ([`Incremental::unit`]): the same unit has the same fingerprints.
    unit: String,
    /// The salt of the RYVEX that made it ([`salt_of`]): the keys of its
    /// machine code are those of that RYVEX only.
    salt: String,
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
        w.str(&self.salt);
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
        let salt = r.str().ok()?;
        r.at_end().then_some(Last { prints, code, unit, salt })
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
/// whether the entry of a key is still there, `salt` is that of this RYVEX.
fn forecast(last: Option<&Last>, now: &Prints, kept: &dyn Fn(&str) -> bool, salt: &str) -> Forecast {
    let Some(last) = last else {
        return Forecast {
            again: vec![],
            reused: vec![],
            no_history: Some("no earlier build of this file for this target and level is in the cache".into()),
        };
    };
    if last.salt != salt {
        let why = "RYVEX is another build than the one of the last build (its program changed): nothing that one \
                   compiled is reused";
        let again = now.functions.iter().map(|p| Expected { name: p.name.clone(), reasons: vec![why.into()] });
        return Forecast { again: again.collect(), reused: vec![], no_history: None };
    }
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

/// How the names of functions are shown: as they are, or as the
/// [`Opening::display`] of the build writes them.
struct Names(Option<Display>);

impl Names {
    fn name(&self, name: &str) -> String {
        match &self.0 {
            Some(show) => show(name),
            None => name.to_string(),
        }
    }

    /// `@name` for a function, as shown.
    fn at(&self, name: &str) -> String {
        format!("@{}", self.name(name))
    }

    /// A reason of the predictor, its `@symbol`s shown.
    fn text(&self, text: &str) -> String {
        let Some(show) = &self.0 else { return text.to_string() };
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('@') {
            out.push_str(&rest[..=at]);
            rest = &rest[at + 1..];
            let end =
                rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))).unwrap_or(rest.len());
            if end > 0 {
                out.push_str(&show(&rest[..end]));
            }
            rest = &rest[end..];
        }
        out.push_str(rest);
        out
    }
}

fn print_forecast(f: &Forecast, build: &Build, total: usize, policy: &Policy, names: &Names) {
    eprintln!(
        "ryvex predicts for {} ({}, -O{}), cache {}:",
        build.file,
        build.target,
        build.level,
        describe_policy(policy)
    );
    if let Some(why) = &f.no_history {
        eprintln!("  {why}: all {total} functions are compiled");
    } else {
        eprintln!("  compile again: {} of {}", f.again.len(), functions(total));
        let shown: Vec<(String, String)> = f
            .again
            .iter()
            .map(|e| (names.at(&e.name), e.reasons.iter().map(|r| names.text(r)).collect::<Vec<_>>().join("; ")))
            .collect();
        let width = shown.iter().map(|e| e.0.len()).max().unwrap_or(0).min(33);
        for (name, reasons) in &shown {
            eprintln!("    {name:<width$}  {reasons}");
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

/// How the names of the functions are shown, from their symbols.
pub type Display = Rc<dyn Fn(&str) -> String>;

/// How a build uses the store, besides its policy.
#[derive(Clone, Default)]
pub struct Opening {
    /// Say which functions the build compiles again and why, then what it
    /// really reused.
    pub explain: bool,
    /// Write the line of what was reused at the end, without `explain` too.
    pub summary: bool,
    /// Sweep the store after the build, if it was not swept in the last
    /// minute ([`crate::store::Store::sweep_if_due`]): a command that
    /// builds several files sweeps after the last only.
    pub sweep: bool,
    /// With `explain`, also a line for each function after the build:
    /// whether its machine code was reused or compiled, and why.
    pub each: bool,
    /// How the names of the functions are shown (as the source names them,
    /// say), when not as their symbols.
    pub display: Option<Display>,
}

/// An incremental build: the store, the cache, the fingerprints.
pub struct Incremental<'a> {
    build: Build<'a>,
    policy: Policy,
    cache: Option<Rc<StoreCache>>,
    /// The store, read by the predictor whatever the policy.
    store: Store,
    now: u64,
    salt: String,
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
    /// A cache over the store ([`Incremental::layer`]), and what it says
    /// when the build ends.
    layer: Option<Rc<dyn Cache>>,
    at_finish: Option<Box<dyn FnOnce() + 'a>>,
}

impl<'a> Incremental<'a> {
    /// Starts a build of the module `m` (as read, before the optimizer):
    /// reads what the last build kept, and with `explain`, prints what the
    /// predictor expects. [`Incremental::finish`] sweeps the store.
    pub fn start(build: Build<'a>, m: &ryvex_ir::Module, policy: Policy, explain: bool) -> Incremental<'a> {
        let opening = Opening { explain, summary: true, sweep: true, ..Opening::default() };
        let mut incremental = Incremental::open(build, policy, opening);
        incremental.predict(m);
        incremental
    }

    /// Opens the store for a build whose module is not made yet (by the C
    /// front-end, which may take it from the store): [`Incremental::predict`]
    /// follows once it is.
    pub fn open(build: Build<'a>, policy: Policy, opening: Opening) -> Incremental<'a> {
        Incremental::open_salted(build, policy, opening, salt())
    }

    /// [`Incremental::open`] for a RYVEX that is not the executable running
    /// (the rustc backend, a library rustc loads): `program` is its file,
    /// whose size and time are part of every key.
    pub fn open_as(build: Build<'a>, policy: Policy, opening: Opening, program: Option<&Path>) -> Incremental<'a> {
        Incremental::open_salted(build, policy, opening, salt_of(program))
    }

    fn open_salted(build: Build<'a>, policy: Policy, opening: Opening, salt: String) -> Incremental<'a> {
        let home = Home::locate();
        let store = Store::open(home.store_dir());
        let now = crate::now();
        let cache = policy.retention.keeps().then(|| {
            let store = Store::open(home.store_dir());
            let bundle = store
                .get_bytes(&bundle_key(&build), &policy, now)
                .and_then(|b| Bundle::from_bytes(&b))
                .unwrap_or_default();
            let (stats, used) = (RefCell::new(Stats::default()), RefCell::new(HashMap::new()));
            Rc::new(StoreCache { store, policy, salt: salt.clone(), now, stats, bundle, used })
        });
        Incremental {
            build,
            policy,
            cache,
            store,
            now,
            salt,
            prints: None,
            forecast: None,
            opening,
            front_end: None,
            optimized_whole: false,
            unit: None,
            started: Instant::now(),
            layer: None,
            at_finish: None,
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
            let f = forecast(last.as_ref(), &prints, &kept, &self.salt);
            print_forecast(&f, build, prints.functions.len(), policy, &Names(self.opening.display.clone()));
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

    /// The cache of the store, when the policy keeps anything.
    pub fn store_cache(&self) -> Option<Rc<StoreCache>> {
        self.cache.clone()
    }

    /// The key of other work than that of the optimizer and the backends
    /// (`what` names it), of this build of RYVEX.
    fn other_key(&self, what: &str, parts: &[&[u8]]) -> String {
        let salt: &[u8] = if self.cache.is_some() { self.salt.as_bytes() } else { b"" };
        let mut all: Vec<&[u8]> = vec![salt, what.as_bytes()];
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

    /// Puts a cache over the store (made with [`Incremental::store_cache`]),
    /// which the work of the build asks instead: that of a distributed
    /// build, which gets the machine code from other machines. `at_finish`
    /// runs first in [`Incremental::finish`] (to say what it did).
    pub fn layer(&mut self, cache: Rc<dyn Cache>, at_finish: impl FnOnce() + 'a) {
        self.layer = Some(cache);
        self.at_finish = Some(Box::new(at_finish));
    }

    /// Runs work of the build with the cache installed.
    pub fn run<R>(&self, work: impl FnOnce() -> R) -> R {
        if let Some(layer) = &self.layer {
            return reuse::with(layer.clone(), work);
        }
        match &self.cache {
            Some(cache) => reuse::with(cache.clone(), work),
            None => work(),
        }
    }

    /// Ends a build that took its whole output from the store: what the last
    /// one said of its functions stays; the store is swept as at the end of
    /// the others.
    pub fn finish_whole(self) {
        if self.opening.sweep {
            self.store.sweep_if_due(&self.policy, crate::now(), crate::store::SWEEP_EVERY);
        }
    }

    /// Ends the build: keeps the fingerprints for the next one, says what
    /// was reused, sweeps the store (when it was not swept in the last
    /// minute, and [`Opening::sweep`] asks it).
    pub fn finish(mut self) {
        if let Some(at_finish) = self.at_finish.take() {
            at_finish();
        }
        let explain = self.opening.explain;
        let names = Names(self.opening.display.clone());
        let swept = self.opening.sweep.then(|| {
            let now = crate::now();
            self.store.sweep_if_due(&self.policy, now, crate::store::SWEEP_EVERY)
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
            let last = Last { prints, code, unit: self.unit.clone().unwrap_or_default(), salt: self.salt.clone() };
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
        let mut each = vec![];
        if explain && let Some(f) = &self.forecast {
            let expected: HashMap<&str, &Expected> = f.again.iter().map(|e| (e.name.as_str(), e)).collect();
            if f.no_history.is_none() {
                let surprise: Vec<String> = compiled
                    .iter()
                    .filter(|(name, _)| f.reused.iter().any(|r| r == *name) && !expected.contains_key(name.as_str()))
                    .map(|(name, _)| names.at(name))
                    .collect();
                let spared: Vec<String> = f
                    .again
                    .iter()
                    .filter(|e| reused.iter().any(|(name, _)| **name == e.name))
                    .map(|e| names.at(&e.name))
                    .collect();
                if !surprise.is_empty() {
                    notes.push(format!(
                        "compiled although predicted unchanged (the optimizer inlined otherwise than the \
                         fingerprints foresee): {}",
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
                    f.again.iter().filter(|e| !stats.code.contains_key(&e.name)).map(|e| names.at(&e.name)).collect();
                if !codeless.is_empty() {
                    notes.push(format!(
                        "predicted to change, but with no code of their own (inlined, or removed as unused): {}",
                        codeless.join(", ")
                    ));
                }
            }
            if self.opening.each {
                for (name, (_, was_reused)) in stats.code.iter() {
                    let why = match (was_reused, expected.get(name.as_str())) {
                        (true, None) => "reused: unchanged".to_string(),
                        (true, Some(_)) => "reused: predicted to change, but optimized to the same code".to_string(),
                        (false, _) if f.no_history.is_some() => "compiled: no earlier build to compare with".into(),
                        (false, Some(e)) => format!(
                            "compiled: {}",
                            e.reasons.iter().map(|r| names.text(r)).collect::<Vec<_>>().join("; ")
                        ),
                        (false, None) => "compiled: predicted unchanged, but the optimizer made other code of it \
                                          (inlined otherwise than the fingerprints foresee)"
                            .to_string(),
                    };
                    each.push(format!("{}  {why}", names.at(name)));
                }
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
        for line in each {
            eprintln!("  {line}");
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
    let now = crate::now();
    let prints = fingerprint::module(m, &build.settings());
    let last = store.get_bytes(&build.prints_key(), policy, now).and_then(|bytes| Last::from_bytes(&bytes));
    let bundle = match &last {
        Some(_) => store.get_bytes(&bundle_key(&build), policy, now).and_then(|b| Bundle::from_bytes(&b)),
        None => None,
    };
    let kept = |key: &str| bundle.as_ref().is_some_and(|b| b.0.contains_key(key)) || store.contains(key, now);
    let f = forecast(last.as_ref(), &prints, &kept, &salt());
    print_forecast(&f, &build, prints.functions.len(), policy, &Names(None));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_value_is_not_unsealed() {
        let value: Vec<u8> = (0..100u8).collect();
        let sealed = seal(&value);
        assert_eq!(unseal(&sealed), Some(&value[..]));
        for i in 0..sealed.len() {
            for bit in [0x01u8, 0x80] {
                let mut damaged = sealed.clone();
                damaged[i] ^= bit;
                assert_eq!(unseal(&damaged), None, "byte {i}, bit {bit:#x}");
            }
        }
        assert_eq!(unseal(&sealed[..sealed.len() - 1]), None, "truncated");
        assert_eq!(unseal(&sealed[..5]), None);
        assert_eq!(unseal(&seal(b"")), Some(&b""[..]));
    }

    #[test]
    fn names_are_shown_in_the_reasons() {
        let names = Names(Some(Rc::new(|s: &str| s.to_uppercase())));
        assert_eq!(
            names.text("@_ZN3foo can be inlined here, through @bar.1"),
            "@_ZN3FOO can be inlined here, through @BAR.1"
        );
        assert_eq!(Names(None).text("@a"), "@a");
        assert_eq!(names.at("x"), "@X");
    }
}
