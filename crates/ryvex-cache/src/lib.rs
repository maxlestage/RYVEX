//! Self-destructing caches and target directories.
//!
//! Every build RYVEX runs gets its own **ephemeral** directories: the `target`
//! directory of Cargo, the session cache, the scratch files of the compiler. Each
//! one is held by a [`Ephemeral`] guard and is destroyed when the guard goes:
//! at the end of the command, on an error, on Ctrl-C ([`interrupt`]). A
//! directory whose owner was killed outright (`SIGKILL`, a power cut) is found
//! again by the next [`sweep`]: every ephemeral directory carries a lease (the
//! process that owns it, when that process started, when the lease expires), and
//! a lease whose process is gone, or whose time is up, is reclaimed.
//!
//! What may outlive a command lives in the content-addressed [`store::Store`],
//! under a [`Policy`]: kept for a time (`ttl`), for a number of uses, within a
//! size budget, or not at all (`ephemeral`, the default). Expired entries
//! destroy themselves at the next sweep, the oldest go first when the store is
//! over its budget.
//!
//! [`incremental`] is what the compilers of RYVEX keep in that store
//! function by function (RYVEX Build Predictor and RYVEX Cache
//! Intelligence): the work of the optimizer and the machine code of each
//! function, the fingerprints of the last build of each file or crate.
//!
//! [`rust`] knows where Rust keeps its own caches (Cargo's registry and git
//! checkouts): what a build downloads is removed after it, and `ryvex clean
//! --rust` empties them.

pub mod incremental;
pub mod interrupt;
pub mod rust;
pub mod sha256;
pub mod store;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The longest anything may outlive the command that made it: a lifetime
/// longer than this is refused, and an entry of the store is destroyed this
/// long after it was made, however often it is used.
pub const MAX_RETENTION: Duration = Duration::from_secs(7 * 86400);

/// How long what a command leaves behind may live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// Destroyed at the end of the command that made it (the default).
    Ephemeral,
    /// Kept for this long after its last use, then destroyed; never longer
    /// than [`MAX_RETENTION`] after it was made.
    Ttl(Duration),
    /// Kept while the session of the terminal that made it lives (until
    /// the process that leads it, the shell, exits), and as for `Ttl` at
    /// most this long after its last use: what the commands of one session
    /// share, whatever their project, and that ends with it.
    Session(Duration),
    /// Nothing is cached at all: every build starts from scratch.
    Off,
}

/// The lifetime of `session` without one: the length of a working day.
pub const SESSION_DEFAULT: Duration = Duration::from_secs(12 * 3600);

impl Retention {
    /// Whether what a command makes outlives it: a lifetime, or a session.
    pub fn keeps(self) -> bool {
        matches!(self, Retention::Ttl(_) | Retention::Session(_))
    }

    /// How long after its last use an entry lives, at most.
    pub fn lifetime(self) -> Option<Duration> {
        match self {
            Retention::Ttl(d) | Retention::Session(d) => Some(d),
            Retention::Ephemeral | Retention::Off => None,
        }
    }
}

/// The rules of the caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub retention: Retention,
    /// The largest the store may grow; past it, the least recently used entries
    /// are destroyed.
    pub max_bytes: u64,
    /// An entry destroys itself after this many uses.
    pub max_uses: Option<u32>,
    /// Remove, after each build, what it added to Cargo's own caches.
    pub purge_rust_downloads: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy { retention: Retention::Ephemeral, max_bytes: 2 << 30, max_uses: None, purge_rust_downloads: true }
    }
}

impl Policy {
    /// The policy of the environment:
    ///
    /// * `RYVEX_CACHE`: `ephemeral` (default), `off`, a lifetime (`ttl=2h`,
    ///   `30m`, `7d`), or `session` (`session=4h`): until the terminal
    ///   session ends;
    /// * `RYVEX_CACHE_MAX`: the budget of the store (`500M`, `2G`);
    /// * `RYVEX_CACHE_USES`: how many uses an entry survives;
    /// * `RYVEX_KEEP_RUST_DOWNLOADS=1`: keep what builds add to Cargo's caches.
    pub fn from_env() -> Result<Policy, String> {
        let mut p = Policy::default();
        if let Ok(v) = std::env::var("RYVEX_CACHE") {
            p.retention = parse_retention(&v)?;
        }
        if let Ok(v) = std::env::var("RYVEX_CACHE_MAX") {
            p.max_bytes = parse_size(&v)?;
        }
        if let Ok(v) = std::env::var("RYVEX_CACHE_USES") {
            p.max_uses = Some(v.trim().parse().map_err(|_| format!("RYVEX_CACHE_USES: \"{v}\" is not a number"))?);
        }
        if std::env::var("RYVEX_KEEP_RUST_DOWNLOADS").is_ok_and(|v| v == "1") {
            p.purge_rust_downloads = false;
        }
        Ok(p)
    }
}

/// `ephemeral`, `off`, `ttl=2h`, `2h`, `session`, `session=4h`. A lifetime is
/// at most [`MAX_RETENTION`] (7 days).
pub fn parse_retention(text: &str) -> Result<Retention, String> {
    let t = text.trim();
    match t {
        "" | "ephemeral" => Ok(Retention::Ephemeral),
        "off" | "none" | "0" => Ok(Retention::Off),
        "session" => Ok(Retention::Session(SESSION_DEFAULT)),
        _ => {
            let session = t.strip_prefix("session=");
            let d = parse_duration(session.or(t.strip_prefix("ttl=")).unwrap_or(t))?;
            if d > MAX_RETENTION {
                return Err(format!(
                    "\"{text}\": caches live 7d at most (7d, 24h, 30m...): what outlives a command must destroy itself"
                ));
            }
            Ok(if session.is_some() { Retention::Session(d) } else { Retention::Ttl(d) })
        }
    }
}

/// The process that leads the session of this one (the shell of its
/// terminal), and when it started: what a `session` entry of the store
/// lives as long as. `None` where there are no sessions.
pub fn session_leader() -> Option<(u32, Option<u64>)> {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn getsid(pid: i32) -> i32;
        }
        // SAFETY: getsid only reads the session of this process.
        let sid = unsafe { getsid(0) };
        (sid > 0).then(|| (sid as u32, process_start_time(sid as u32)))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// `90s`, `15m`, `2h`, `7d` (a bare number is seconds).
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let t = text.trim();
    let (digits, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let n: u64 = digits.parse().map_err(|_| format!("\"{text}\" is not a duration (like 30m, 2h, 7d)"))?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        _ => return Err(format!("\"{text}\" is not a duration (like 30m, 2h, 7d)")),
    };
    Ok(Duration::from_secs(secs))
}

/// `500M`, `2G`, `64K`, a number of bytes.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (digits, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let n: u64 = digits.parse().map_err(|_| format!("\"{text}\" is not a size (like 500M, 2G)"))?;
    let mul = match unit.to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" => 1 << 10,
        "M" | "MB" => 1 << 20,
        "G" | "GB" => 1 << 30,
        _ => return Err(format!("\"{text}\" is not a size (like 500M, 2G)")),
    };
    Ok(n * mul)
}

pub fn format_size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} KiB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

/// Where RYVEX keeps its directories: `RYVEX_HOME`, or `~/.ryvex`.
#[derive(Clone, Debug)]
pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn locate() -> Home {
        if let Some(dir) = std::env::var_os("RYVEX_HOME").filter(|d| !d.is_empty()) {
            return Home::at(dir);
        }
        let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
        Home::at(base.unwrap_or_else(std::env::temp_dir).join(".ryvex"))
    }

    pub fn at(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    /// The directory of the ephemeral directories.
    pub fn ephemeral_dir(&self) -> PathBuf {
        self.root.join("ephemeral")
    }

    /// The directory of the content-addressed store.
    pub fn store_dir(&self) -> PathBuf {
        self.root.join("store")
    }
}

/// The name of the lease file in each ephemeral directory.
pub const LEASE_FILE: &str = ".ryvex-lease";

/// A lease: who owns an ephemeral directory, and until when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub pid: u32,
    /// When the owning process started (on Linux), so that a new process that
    /// got the same number is not taken for the owner.
    pub pid_start: Option<u64>,
    pub created: u64,
    pub expires: u64,
    pub kind: String,
}

impl Lease {
    fn to_text(&self) -> String {
        format!(
            "pid={}\npid_start={}\ncreated={}\nexpires={}\nkind={}\n",
            self.pid,
            self.pid_start.map(|s| s.to_string()).unwrap_or_default(),
            self.created,
            self.expires,
            self.kind
        )
    }

    fn parse(text: &str) -> Option<Lease> {
        let mut lease = Lease { pid: 0, pid_start: None, created: 0, expires: 0, kind: String::new() };
        for line in text.lines() {
            let (k, v) = line.split_once('=')?;
            match k {
                "pid" => lease.pid = v.parse().ok()?,
                "pid_start" => lease.pid_start = v.parse().ok(),
                "created" => lease.created = v.parse().ok()?,
                "expires" => lease.expires = v.parse().ok()?,
                "kind" => lease.kind = v.to_string(),
                _ => {}
            }
        }
        (lease.pid != 0).then_some(lease)
    }

    pub fn read(dir: &Path) -> Option<Lease> {
        Lease::parse(&fs::read_to_string(dir.join(LEASE_FILE)).ok()?)
    }

    /// Whether the directory must be reclaimed: its time is up, or its owner is
    /// gone.
    pub fn is_stale(&self, now: u64) -> bool {
        now >= self.expires || !process_alive(self.pid, self.pid_start)
    }
}

/// An ephemeral directory: destroyed when this guard is dropped, reclaimed by
/// [`sweep`] if its process dies first.
#[derive(Debug)]
pub struct Ephemeral {
    path: PathBuf,
    armed: bool,
    _careful: interrupt::Careful,
}

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl Ephemeral {
    /// A new ephemeral directory of this kind (`target`, `cache`, `scratch`...),
    /// that no one may hold longer than `max_life`.
    pub fn create(home: &Home, kind: &str, max_life: Duration) -> io::Result<Ephemeral> {
        let parent = home.ephemeral_dir();
        fs::create_dir_all(&parent)?;
        let pid = std::process::id();
        let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let created = now();
        let path = parent.join(format!("{kind}-{pid}-{created}-{n}"));
        fs::create_dir(&path)?;
        let guard = Ephemeral { path, armed: true, _careful: interrupt::Careful::new() };
        let lease = Lease {
            pid,
            pid_start: process_start_time(pid),
            created,
            expires: created.saturating_add(max_life.as_secs()),
            kind: kind.to_string(),
        };
        fs::write(guard.path.join(LEASE_FILE), lease.to_text())?;
        Ok(guard)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keeps the directory: it is no longer destroyed by this guard (`--keep`).
    /// Its lease still expires, so a later sweep reclaims it.
    pub fn keep(mut self) -> PathBuf {
        self.armed = false;
        self.path.clone()
    }

    /// Destroys the directory now; gives the bytes freed.
    pub fn destroy(mut self) -> io::Result<u64> {
        self.armed = false;
        let size = dir_size(&self.path);
        remove_all(&self.path)?;
        Ok(size)
    }
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_all(&self.path);
        }
    }
}

/// What a sweep reclaimed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub directories: usize,
    pub store_entries: usize,
    pub bytes: u64,
}

impl SweepReport {
    pub fn is_empty(&self) -> bool {
        self.directories == 0 && self.store_entries == 0
    }
}

/// Reclaims what outlived its owner: the ephemeral directories whose process is
/// gone or whose lease expired, then the store entries past their time, their
/// uses, or the budget.
pub fn sweep(home: &Home, policy: &Policy) -> SweepReport {
    let mut report = SweepReport::default();
    let t = now();
    if let Ok(entries) = fs::read_dir(home.ephemeral_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let stale = match Lease::read(&path) {
                Some(lease) => lease.is_stale(t),
                // A directory without its lease was being made when its process
                // died, or was damaged: reclaimed once it is an hour old.
                None => modified_secs_ago(&path).is_none_or(|age| age > 3600),
            };
            if stale {
                let size = dir_size(&path);
                if remove_all(&path).is_ok() {
                    report.directories += 1;
                    report.bytes += size;
                }
            }
        }
    }
    let store = store::Store::open(home.store_dir());
    let (entries, bytes) = store.sweep(policy, t);
    report.store_entries += entries;
    report.bytes += bytes;
    report
}

/// Destroys every ephemeral directory not held by a live process, and the whole
/// store (`ryvex clean`).
pub fn clean_all(home: &Home) -> SweepReport {
    let mut report = SweepReport::default();
    if let Ok(entries) = fs::read_dir(home.ephemeral_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            let held = Lease::read(&path).is_some_and(|l| l.pid != std::process::id() && !l.is_stale(now()));
            if !held {
                let size = dir_size(&path);
                if remove_all(&path).is_ok() {
                    report.directories += 1;
                    report.bytes += size;
                }
            }
        }
    }
    let store = home.store_dir();
    if store.exists() {
        report.store_entries = store::Store::open(&store).len();
        report.bytes += dir_size(&store);
        let _ = remove_all(&store);
    }
    report
}

/// The size of a file or of everything under a directory (links not followed).
pub fn dir_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else { return 0 };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total += dir_size(&entry.path());
        }
    }
    total
}

/// Removes a file or a directory and everything under it; a missing path is
/// not an error. Read-only files (git objects) are made writable first.
pub fn remove_all(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let result = if meta.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) };
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            make_writable(path);
            if meta.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) }
        }
    }
}

fn make_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
        if meta.is_dir()
            && let Ok(entries) = fs::read_dir(path)
        {
            for entry in entries.flatten() {
                make_writable(&entry.path());
            }
        }
    }
}

fn modified_secs_ago(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(modified).ok().map(|d| d.as_secs())
}

/// Whether the session led by `leader` (its process and start time, as
/// [`session_leader`] gave them) is still open. A session this process
/// belongs to is open even when its leader has exited (a detached job, a
/// runner that started the command and returned): the leader alone would
/// say it ended while one of its processes still uses the cache.
pub fn session_lives(leader: (u32, Option<u64>)) -> bool {
    session_leader().is_some_and(|(sid, _)| sid == leader.0) || process_alive(leader.0, leader.1)
}

/// Whether the process `pid`, started at `start`, still runs.
pub fn process_alive(pid: u32, start: Option<u64>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let stat = Path::new("/proc").join(pid.to_string());
        if !stat.exists() {
            return false;
        }
        match (start, process_start_time(pid)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = start;
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // Signal 0 only asks whether the process exists.
        // SAFETY: kill with signal 0 sends nothing.
        unsafe { kill(pid as i32, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, start);
        true
    }
}

/// When a process started, in clock ticks since boot (Linux), to tell it from a
/// later process that got the same number.
pub fn process_start_time(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The name, field 2, is in parentheses and may hold spaces.
        let rest = &stat[stat.rfind(')')? + 2..];
        // `rest` starts at field 3; the start time is field 22.
        rest.split_whitespace().nth(19)?.parse().ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(name: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("ryvex-cache-test-{name}-{}", std::process::id()));
        let _ = remove_all(&dir);
        Home::at(dir)
    }

    #[test]
    fn an_ephemeral_directory_destroys_itself() {
        let home = temp_home("drop");
        let path;
        {
            let e = Ephemeral::create(&home, "target", Duration::from_secs(60)).unwrap();
            path = e.path().to_path_buf();
            fs::write(path.join("artifact"), b"bytes").unwrap();
            assert!(path.exists());
            assert_eq!(Lease::read(&path).unwrap().kind, "target");
        }
        assert!(!path.exists());
        let _ = remove_all(&home.root);
    }

    #[test]
    fn a_sweep_reclaims_what_a_dead_process_left() {
        let home = temp_home("sweep");
        let kept = Ephemeral::create(&home, "target", Duration::from_secs(600)).unwrap().keep();
        // A lease of a process that no longer exists.
        let orphan = home.ephemeral_dir().join("target-orphan");
        fs::create_dir_all(&orphan).unwrap();
        let dead =
            Lease { pid: 999_999_999, pid_start: None, created: now(), expires: now() + 600, kind: "target".into() };
        fs::write(orphan.join(LEASE_FILE), dead.to_text()).unwrap();
        fs::write(orphan.join("big"), vec![0u8; 4096]).unwrap();
        // An expired lease of this very process.
        let expired = home.ephemeral_dir().join("cache-expired");
        fs::create_dir_all(&expired).unwrap();
        let old = Lease {
            pid: std::process::id(),
            pid_start: process_start_time(std::process::id()),
            created: 1,
            expires: 2,
            kind: "cache".into(),
        };
        fs::write(expired.join(LEASE_FILE), old.to_text()).unwrap();

        let report = sweep(&home, &Policy::default());
        assert_eq!(report.directories, 2);
        assert!(report.bytes >= 4096);
        assert!(!orphan.exists() && !expired.exists());
        assert!(kept.exists(), "a live, unexpired lease is left alone");
        let _ = remove_all(&home.root);
    }

    #[test]
    fn policies_and_sizes() {
        assert_eq!(parse_retention("ephemeral"), Ok(Retention::Ephemeral));
        assert_eq!(parse_retention("ttl=2h"), Ok(Retention::Ttl(Duration::from_secs(7200))));
        assert_eq!(parse_retention("7d"), Ok(Retention::Ttl(Duration::from_secs(7 * 86400))));
        assert_eq!(parse_retention("off"), Ok(Retention::Off));
        assert!(parse_retention("8d").is_err(), "a week at most");
        assert_eq!(parse_retention("session"), Ok(Retention::Session(SESSION_DEFAULT)));
        assert_eq!(parse_retention("session=4h"), Ok(Retention::Session(Duration::from_secs(4 * 3600))));
        assert!(parse_retention("session=30d").is_err());
        assert!(Retention::Session(SESSION_DEFAULT).keeps() && !Retention::Ephemeral.keeps());
        assert!(parse_retention("ttl=365d").is_err());
        assert!(parse_retention("soon").is_err());
        assert_eq!(parse_size("500M"), Ok(500 << 20));
        assert_eq!(format_size(3 << 20), "3.0 MiB");
    }

    #[test]
    fn this_process_is_alive() {
        let pid = std::process::id();
        assert!(process_alive(pid, process_start_time(pid)));
        assert!(!process_alive(999_999_999, None));
    }
}
