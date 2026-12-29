//! The cache of a worker of RYVEX Distributed Compilation ([`crate::dist`]):
//! the code it compiled, so that a build that sends the same functions again
//! is answered without compiling them again.
//!
//! The code of a function is kept under the key the build computes for it
//! (the SHA-256 of the function as the backend gets it, of the backend and
//! of what it reads of the module, see [`ryvex_codegen::reuse`]), with the
//! fingerprint of the request (the version and the executable of RYVEX, the
//! target, the level): a worker finds again only what it would compile.
//!
//! Builds on several machines share it: a build asks its workers which of
//! its functions they hold before it sends any, and gives them what it
//! compiled itself. What is given comes from someone who has the key of the
//! worker, who is believed: the code is checked to be that of a function of
//! the name it is under, not to be the right one (`--own-code-only` keeps
//! nothing that is given). It never replaces what the worker holds.
//!
//! In memory, within a budget (`--cache-memory`, 256 MiB by default), the
//! least recently used going first. In a directory with `--cache DIR`,
//! under the rules of the caches of RYVEX: the content-addressed store of
//! `ryvex-cache` under a policy (`--cache-life`, else `RYVEX_CACHE`):
//!
//! - `ephemeral` (the default): the directory lives as long as the worker,
//!   and is destroyed when it stops; one a worker left behind when it was
//!   killed is emptied by the next worker that opens it;
//! - a lifetime (`ttl=2h`, `7d` at most) or `session`: what the worker kept
//!   outlives it for that long after its last use, and a later worker on
//!   the same directory takes it up;
//! - `off`: nothing is kept, not even in memory.
//!
//! The directory holds at most its budget (`--cache-max`, else
//! `RYVEX_CACHE_MAX`, 2 GiB by default): the worker sweeps it when it
//! starts, once a minute while it serves, and when it stops (what is past
//! its time, then the least recently used over the budget); nothing lives
//! more than 7 days after it was made, and a directory left empty is
//! removed. A directory that holds anything else than a cache of a worker
//! is refused, so that nothing of its own is swept; one that a worker still
//! alive uses is refused too.
//!
//! What the directory gives is checked before it is used: each entry carries
//! the SHA-256 of its code, and the code must decode as that of the function
//! asked for. An entry damaged in any way is a miss (and is removed): the
//! function is compiled again, never a panic.

use ryvex_cache::store::Store;
use ryvex_cache::{Policy, Retention};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The file that marks a directory as the cache of a worker, and says
/// which worker holds it.
const MARK: &str = ".ryvex-worker-cache";
/// Where the entries live, in the directory.
const ENTRIES: &str = "entries";
/// The magic of the bytes of an entry, before the SHA-256 of the code.
const MAGIC: &[u8; 8] = b"RYVXWKC1";
/// The budget in memory by default.
pub const MEMORY_DEFAULT: u64 = 256 << 20;
/// How long an entry of an ephemeral directory lives after its last use,
/// while its worker runs.
const EPHEMERAL_LIFE: Duration = ryvex_cache::SESSION_DEFAULT;

/// The code kept in memory: by key, with when it was last used.
#[derive(Default)]
struct Memory {
    entries: HashMap<String, (Vec<u8>, u64)>,
    /// The keys, by their last use.
    by_use: BTreeMap<u64, String>,
    bytes: u64,
    tick: u64,
}

impl Memory {
    fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        self.tick += 1;
        let tick = self.tick;
        let (code, used) = self.entries.get_mut(key)?;
        self.by_use.remove(used);
        *used = tick;
        self.by_use.insert(tick, key.to_string());
        Some(code.clone())
    }

    fn put(&mut self, key: &str, code: &[u8], budget: u64) {
        if code.len() as u64 > budget {
            return;
        }
        self.tick += 1;
        if let Some((old, used)) = self.entries.remove(key) {
            self.by_use.remove(&used);
            self.bytes -= old.len() as u64;
        }
        self.entries.insert(key.to_string(), (code.to_vec(), self.tick));
        self.by_use.insert(self.tick, key.to_string());
        self.bytes += code.len() as u64;
        while self.bytes > budget {
            let Some((_, oldest)) = self.by_use.pop_first() else { break };
            if let Some((old, _)) = self.entries.remove(&oldest) {
                self.bytes -= old.len() as u64;
            }
        }
    }
}

/// The directory of a worker's cache.
struct Disk {
    dir: PathBuf,
    store: Store,
    /// The policy of the entries (an ephemeral directory writes them with a
    /// lifetime, for as long as the worker lives).
    policy: Policy,
    /// The policy asked for.
    retention: Retention,
    /// One thread at a time in the directory: the store writes an entry
    /// through a file named after the process.
    lock: Mutex<Instant>,
}

/// What a worker keeps.
pub struct WorkerCache {
    memory: Mutex<Memory>,
    memory_budget: u64,
    disk: Option<Disk>,
}

/// What `--cache DIR`, `--cache-life POLICY`, `--cache-max SIZE` and
/// `--cache-memory SIZE` ask for.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub dir: Option<PathBuf>,
    pub retention: Option<Retention>,
    pub max_bytes: Option<u64>,
    pub memory: Option<u64>,
}

/// The key of an entry: the fingerprint of the request and the key of the
/// code.
pub fn entry_key(fingerprint: &str, key: &str) -> String {
    ryvex_ir::reuse::key(&[b"ryvex-worker", fingerprint.as_bytes(), key.as_bytes()])
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = ryvex_ir::sha256::Sha256::new();
    h.update(bytes);
    h.finish()
}

/// The bytes of an entry: the magic, the SHA-256 of the code, the code.
fn seal(code: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + code.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&digest(code));
    out.extend_from_slice(code);
    out
}

/// The code of the bytes of an entry, when they are whole.
fn unseal(bytes: &[u8]) -> Option<&[u8]> {
    let rest = bytes.strip_prefix(MAGIC)?;
    if rest.len() < 32 {
        return None;
    }
    let (sum, code) = rest.split_at(32);
    (digest(code)[..] == *sum).then_some(code)
}

/// The holder of a directory, as its mark says: the process and when it
/// started, and whether the directory was ephemeral.
fn read_mark(dir: &Path) -> Option<(u32, Option<u64>, bool)> {
    let text = std::fs::read_to_string(dir.join(MARK)).ok()?;
    let (mut pid, mut start, mut ephemeral) = (0, None, true);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("pid", v)) => pid = v.parse().ok()?,
            Some(("pid_start", v)) => start = v.parse().ok(),
            Some(("ephemeral", v)) => ephemeral = v == "1",
            _ => {}
        }
    }
    Some((pid, start, ephemeral))
}

fn write_mark(dir: &Path, pid: u32, ephemeral: bool) -> std::io::Result<()> {
    let start = if pid == 0 { None } else { ryvex_cache::process_start_time(pid) };
    let text = format!(
        "a cache of ryvex worker: what it compiled, swept by the workers that open it\npid={pid}\npid_start={}\n\
         ephemeral={}\n",
        start.map(|s| s.to_string()).unwrap_or_default(),
        ephemeral as u8
    );
    std::fs::write(dir.join(MARK), text)
}

impl Disk {
    /// Opens `dir` for this worker: refused when it holds anything else than
    /// a cache of a worker, or when a worker still alive holds it.
    fn open(dir: &Path, retention: Retention, base: Policy) -> Result<Disk, String> {
        let shown = dir.display();
        std::fs::create_dir_all(dir).map_err(|e| format!("--cache {shown}: {e}"))?;
        let mark = read_mark(dir);
        let empty = std::fs::read_dir(dir).map_err(|e| format!("--cache {shown}: {e}"))?.next().is_none();
        match mark {
            None if !empty => {
                return Err(format!(
                    "--cache {shown}: the directory holds files that are not a cache of ryvex worker: give an \
                     empty or a new directory (the worker sweeps it, and destroys it when it stops)"
                ));
            }
            Some((pid, start, _))
                if pid != 0 && pid != std::process::id() && ryvex_cache::process_alive(pid, start) =>
            {
                return Err(format!("--cache {shown}: another worker (process {pid}) uses it"));
            }
            // The directory of an ephemeral cache whose worker was killed:
            // what it held is gone with it.
            Some((_, _, true)) => {
                let _ = ryvex_cache::remove_all(&dir.join(ENTRIES));
            }
            _ => {}
        }
        let ephemeral = !retention.keeps();
        write_mark(dir, std::process::id(), ephemeral).map_err(|e| format!("--cache {shown}: {e}"))?;
        let retention_of_entries = if ephemeral { Retention::Ttl(EPHEMERAL_LIFE) } else { retention };
        let disk = Disk {
            dir: dir.to_path_buf(),
            store: Store::open(dir.join(ENTRIES)),
            policy: Policy { retention: retention_of_entries, ..base },
            retention,
            lock: Mutex::new(Instant::now()),
        };
        disk.store.sweep(&disk.policy, ryvex_cache::now());
        Ok(disk)
    }

    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let _held = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = self.store.get_bytes(key, &self.policy, ryvex_cache::now())?;
        match unseal(&bytes) {
            Some(code) => Some(code.to_vec()),
            None => {
                // Damaged: never used, and gone.
                self.store.remove(key);
                None
            }
        }
    }

    fn put(&self, key: &str, label: &str, code: &[u8]) {
        let _held = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        // A directory that cannot be written makes the worker slower, not
        // wrong.
        let _ = self.store.put_bytes(key, &seal(code), label, &self.policy, ryvex_cache::now());
    }

    /// Sweeps the directory when the last sweep is a minute old.
    fn sweep_if_due(&self) {
        let mut last = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if last.elapsed() >= Duration::from_secs(ryvex_cache::store::SWEEP_EVERY) {
            self.store.sweep(&self.policy, ryvex_cache::now());
            *last = Instant::now();
        }
    }

    /// The worker stops: an ephemeral directory is destroyed; another one is
    /// swept, and removed when nothing is left in it.
    fn close(&self) {
        let _held = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.retention.keeps() {
            self.store.sweep(&self.policy, ryvex_cache::now());
            if !self.store.is_empty() {
                let _ = write_mark(&self.dir, 0, false);
                return;
            }
        }
        let _ = ryvex_cache::remove_all(&self.dir.join(ENTRIES));
        let _ = std::fs::remove_file(self.dir.join(MARK));
        // Only when nothing else is in it.
        let _ = std::fs::remove_dir(&self.dir);
    }
}

impl WorkerCache {
    /// A cache that keeps nothing.
    pub fn none() -> WorkerCache {
        WorkerCache { memory: Mutex::default(), memory_budget: 0, disk: None }
    }

    /// The cache of `ryvex worker` with the options given and the policy of
    /// the environment (`RYVEX_CACHE`, `RYVEX_CACHE_MAX`, `RYVEX_CACHE_USES`).
    pub fn open(options: &Options, environment: Policy) -> Result<WorkerCache, String> {
        let retention = options.retention.unwrap_or(environment.retention);
        if retention == Retention::Off {
            return Ok(WorkerCache::none());
        }
        let base = Policy { max_bytes: options.max_bytes.unwrap_or(environment.max_bytes), ..environment };
        let disk = match &options.dir {
            Some(dir) => Some(Disk::open(dir, retention, base)?),
            None => None,
        };
        Ok(WorkerCache { memory: Mutex::default(), memory_budget: options.memory.unwrap_or(MEMORY_DEFAULT), disk })
    }

    /// Whether anything is kept at all.
    pub fn keeps(&self) -> bool {
        self.memory_budget > 0 || self.disk.is_some()
    }

    /// What the cache says of itself, for the worker to print.
    pub fn describe(&self) -> String {
        let memory = ryvex_cache::format_size(self.memory_budget);
        match &self.disk {
            None if self.memory_budget == 0 => "no cache".into(),
            None => format!("a cache of {memory} in memory"),
            Some(d) => {
                let life = match d.retention {
                    Retention::Ttl(t) | Retention::Session(t) => {
                        let s = t.as_secs();
                        let span = match s {
                            _ if s % 86400 == 0 => format!("{}d", s / 86400),
                            _ if s % 3600 == 0 => format!("{}h", s / 3600),
                            _ if s % 60 == 0 => format!("{}m", s / 60),
                            _ => format!("{s}s"),
                        };
                        let session =
                            if matches!(d.retention, Retention::Session(_)) { ", and the session" } else { "" };
                        format!("each entry kept {span} after its last use{session}")
                    }
                    _ => "destroyed when the worker stops".into(),
                };
                format!(
                    "a cache of {memory} in memory and of {} in {} ({life})",
                    ryvex_cache::format_size(d.policy.max_bytes),
                    d.dir.display()
                )
            }
        }
    }

    /// The code kept under `key` (of [`entry_key`]); not yet checked as
    /// code.
    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        if !self.keeps() {
            return None;
        }
        if let Some(code) = self.memory.lock().unwrap_or_else(|e| e.into_inner()).get(key) {
            return Some(code);
        }
        let code = self.disk.as_ref()?.get(key)?;
        self.memory.lock().unwrap_or_else(|e| e.into_inner()).put(key, &code, self.memory_budget);
        Some(code)
    }

    /// Keeps in memory the code compiled under `key`; [`WorkerCache::write`]
    /// writes it to the directory (after the answer is sent).
    pub fn put(&self, key: &str, code: &[u8]) {
        if self.memory_budget > 0 {
            self.memory.lock().unwrap_or_else(|e| e.into_inner()).put(key, code, self.memory_budget);
        }
    }

    /// Writes to the directory what was compiled for a request: (key, name
    /// of the function, code).
    pub fn write(&self, compiled: &[(String, String, Vec<u8>)]) {
        if let Some(disk) = &self.disk {
            for (key, name, code) in compiled {
                disk.put(key, &format!("worker code @{name}"), code);
            }
        }
    }

    /// Sweeps the directory once a minute at most.
    pub fn sweep_if_due(&self) {
        if let Some(disk) = &self.disk {
            disk.sweep_if_due();
        }
    }

    /// The worker stops.
    pub fn close(&self) {
        if let Some(disk) = &self.disk {
            disk.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ryvex-worker-cache-{name}-{}", std::process::id()));
        let _ = ryvex_cache::remove_all(&p);
        p
    }

    fn keep_an_hour() -> Options {
        Options { retention: Some(Retention::Ttl(Duration::from_secs(3600))), ..Options::default() }
    }

    #[test]
    fn memory_keeps_its_budget() {
        let mut m = Memory::default();
        for i in 0..10 {
            m.put(&format!("k{i}"), &[i; 100], 350);
        }
        assert!(m.bytes <= 350);
        assert!(m.get("k9").is_some() && m.get("k0").is_none());
        // A use keeps an entry: the least recently used goes.
        m.get("k7");
        m.put("k10", &[1; 100], 350);
        assert!(m.get("k7").is_some() && m.get("k8").is_none());
        m.put("big", &[0; 400], 350);
        assert!(m.get("big").is_none());
    }

    #[test]
    fn sealed_entries_are_checked() {
        let sealed = seal(b"some code");
        assert_eq!(unseal(&sealed), Some(&b"some code"[..]));
        for at in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[at] ^= 0x10;
            assert_eq!(unseal(&bad), None, "byte {at}");
        }
        for cut in 0..sealed.len() {
            assert_eq!(unseal(&sealed[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn a_directory_comes_back_and_a_damaged_entry_is_a_miss() {
        let dir = temp("back");
        let options = Options { dir: Some(dir.clone()), ..keep_an_hour() };
        let cache = WorkerCache::open(&options, Policy::default()).unwrap();
        let (a, b) = (entry_key("print", "a"), entry_key("print", "b"));
        cache.put(&a, b"code of a");
        cache.write(&[(a.clone(), "a".into(), b"code of a".to_vec()), (b.clone(), "b".into(), b"code of b".to_vec())]);
        cache.close();
        // Kept, with its mark: another worker takes it up.
        assert!(dir.join(MARK).is_file());
        let again = WorkerCache::open(&options, Policy::default()).unwrap();
        assert_eq!(again.get(&a).as_deref(), Some(&b"code of a"[..]));
        // The data of b damaged on the disk: a miss, and removed.
        let data = dir.join(ENTRIES).join(&b[..2]).join(&b).join("data");
        let mut bytes = std::fs::read(&data).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&data, bytes).unwrap();
        assert_eq!(again.get(&b), None);
        assert!(!data.exists());
        // A meta that is not one: a miss too.
        again.write(&[(b.clone(), "b".into(), b"code of b".to_vec())]);
        std::fs::write(dir.join(ENTRIES).join(&b[..2]).join(&b).join("meta"), "garbage").unwrap();
        assert_eq!(again.get(&b), None);
        // An entry cut short.
        again.write(&[(b.clone(), "b".into(), b"code of b".to_vec())]);
        std::fs::write(&data, &seal(b"code of b")[..20]).unwrap();
        assert_eq!(again.get(&b), None);
        again.close();
        let _ = ryvex_cache::remove_all(&dir);
    }

    #[test]
    fn an_ephemeral_directory_is_destroyed_when_the_worker_stops() {
        let dir = temp("ephemeral");
        let options = Options { dir: Some(dir.clone()), retention: Some(Retention::Ephemeral), ..Options::default() };
        let cache = WorkerCache::open(&options, Policy::default()).unwrap();
        let k = entry_key("print", "k");
        cache.write(&[(k.clone(), "k".into(), vec![7; 1000])]);
        assert_eq!(cache.get(&k), Some(vec![7; 1000]));
        cache.close();
        assert!(!dir.exists());
        // Left behind by a worker that was killed: emptied by the next one.
        let killed = WorkerCache::open(&options, Policy::default()).unwrap();
        killed.write(&[(k.clone(), "k".into(), vec![7; 1000])]);
        write_mark(&dir, 0, true).unwrap();
        let next = WorkerCache::open(&options, Policy::default()).unwrap();
        assert_eq!(next.get(&k), None);
        next.close();
        assert!(!dir.exists());
    }

    #[test]
    fn a_directory_keeps_its_budget() {
        let dir = temp("budget");
        let options = Options { dir: Some(dir.clone()), max_bytes: Some(10_000), memory: Some(0), ..keep_an_hour() };
        let cache = WorkerCache::open(&options, Policy::default()).unwrap();
        let all: Vec<_> =
            (0..20).map(|i| (entry_key("print", &i.to_string()), format!("f{i}"), vec![i as u8; 2000])).collect();
        cache.write(&all);
        cache.close();
        let store = Store::open(dir.join(ENTRIES));
        let kept: u64 = store.entries().iter().map(|e| e.meta.size).sum();
        assert!(kept <= 10_000 && !store.is_empty(), "{kept}");
        let _ = ryvex_cache::remove_all(&dir);
    }

    /// Entries used in the same second leave in the order of the
    /// directory, which follows their keys: a budget that holds the largest
    /// entry keeps at least one, whichever comes last (one of a third of
    /// the total kept nothing when the largest, more than that third, came
    /// last).
    #[test]
    fn a_budget_that_holds_the_largest_entry_keeps_one() {
        for round in 0..24 {
            let dir = temp(&format!("largest-{round}"));
            let mut sizes = vec![120, 150, 200, 1400, 1600, 1800, 2600, 3700];
            sizes.insert(round % (sizes.len() + 1), 41_000);
            let all: Vec<_> = sizes
                .iter()
                .enumerate()
                .map(|(i, &n)| (entry_key(&format!("print {round}"), &i.to_string()), format!("f{i}"), vec![7; n]))
                .collect();
            let largest = 41_000 + 40;
            let options =
                Options { dir: Some(dir.clone()), max_bytes: Some(largest), memory: Some(0), ..keep_an_hour() };
            let cache = WorkerCache::open(&options, Policy::default()).unwrap();
            cache.write(&all);
            cache.close();
            let store = Store::open(dir.join(ENTRIES));
            let kept: u64 = store.entries().iter().map(|e| e.meta.size).sum();
            assert!(kept <= largest && kept > 0, "round {round}: {kept} bytes kept");
            let _ = ryvex_cache::remove_all(&dir);
        }
    }

    #[test]
    fn foreign_and_busy_directories_are_refused() {
        let dir = temp("foreign");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes.txt"), "mine").unwrap();
        let options = Options { dir: Some(dir.clone()), ..keep_an_hour() };
        let e = WorkerCache::open(&options, Policy::default()).err().unwrap();
        assert!(e.contains("not a cache"), "{e}");
        assert!(dir.join("notes.txt").is_file());
        let _ = ryvex_cache::remove_all(&dir);
        // Held by a process that lives (this one's parent, say): refused.
        let busy = temp("busy");
        std::fs::create_dir_all(&busy).unwrap();
        let parent = std::os::unix::process::parent_id();
        write_mark(&busy, parent, false).unwrap();
        let options = Options { dir: Some(busy.clone()), ..keep_an_hour() };
        let e = WorkerCache::open(&options, Policy::default()).err().unwrap();
        assert!(e.contains("another worker"), "{e}");
        let _ = ryvex_cache::remove_all(&busy);
    }

    #[test]
    fn off_keeps_nothing() {
        let options = Options { retention: Some(Retention::Off), ..Options::default() };
        let cache = WorkerCache::open(&options, Policy::default()).unwrap();
        cache.put("k", b"x");
        assert!(!cache.keeps() && cache.get("k").is_none());
    }
}
