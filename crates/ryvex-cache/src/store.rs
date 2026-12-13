//! The content-addressed store: what may outlive a command, under a policy.
//!
//! Each entry lives in `store/<2 hex>/<key>/` with a `meta` file and its `data`.
//! The key is the SHA-256 of everything that made the entry (the compiler, the
//! options, the sources): the same inputs find the same entry. Every entry has a
//! lifetime that restarts at each use, an optional number of uses, and a size;
//! [`Store::sweep`] destroys those past their time or uses, then the least
//! recently used ones while the store is over its budget. However often it is
//! used, an entry dies [`MAX_RETENTION`] after it was made.

use crate::sha256::{Sha256, to_hex};
use crate::{MAX_RETENTION, Policy, Retention, dir_size, remove_all};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct Store {
    root: PathBuf,
}

/// What the `meta` file of an entry says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub created: u64,
    pub last_used: u64,
    /// 0: never expires.
    pub expires: u64,
    pub uses: u32,
    pub max_uses: Option<u32>,
    pub size: u64,
    pub label: String,
    /// For a `session` entry: the process that leads the session (and when
    /// it started); the entry dies with it.
    pub owner: Option<(u32, Option<u64>)>,
}

impl Meta {
    fn to_text(&self) -> String {
        format!(
            "created={}\nlast_used={}\nexpires={}\nuses={}\nmax_uses={}\nsize={}\nowner={}\nlabel={}\n",
            self.created,
            self.last_used,
            self.expires,
            self.uses,
            self.max_uses.map(|u| u.to_string()).unwrap_or_default(),
            self.size,
            self.owner
                .map(|(pid, start)| format!("{pid}:{}", start.map(|s| s.to_string()).unwrap_or_default()))
                .unwrap_or_default(),
            self.label
        )
    }

    fn parse(text: &str) -> Option<Meta> {
        let mut m = Meta {
            created: 0,
            last_used: 0,
            expires: 0,
            uses: 0,
            max_uses: None,
            size: 0,
            label: String::new(),
            owner: None,
        };
        for line in text.lines() {
            let (k, v) = line.split_once('=')?;
            match k {
                "created" => m.created = v.parse().ok()?,
                "last_used" => m.last_used = v.parse().ok()?,
                "expires" => m.expires = v.parse().ok()?,
                "uses" => m.uses = v.parse().ok()?,
                "max_uses" => m.max_uses = v.parse().ok(),
                "size" => m.size = v.parse().ok()?,
                "label" => m.label = v.to_string(),
                "owner" if !v.is_empty() => {
                    let (pid, start) = v.split_once(':')?;
                    m.owner = Some((pid.parse().ok()?, start.parse().ok()));
                }
                _ => {}
            }
        }
        Some(m)
    }

    /// When the entry dies whatever happens: [`MAX_RETENTION`] after it was
    /// made.
    pub fn deadline(&self) -> u64 {
        self.created.saturating_add(MAX_RETENTION.as_secs())
    }

    /// Whether the entry must destroy itself: its time is up, or its uses,
    /// or it is older than [`MAX_RETENTION`]. An entry that never expires
    /// (`expires` 0, as earlier versions could write) is dead past the same
    /// bound.
    pub fn is_dead(&self, now: u64) -> bool {
        (self.expires != 0 && now >= self.expires)
            || now >= self.deadline()
            || self.max_uses.is_some_and(|max| self.uses >= max)
    }

    /// Whether the session the entry belongs to has ended.
    pub fn session_ended(&self) -> bool {
        self.owner.is_some_and(|owner| !crate::session_lives(owner))
    }
}

/// An entry, as listed by [`Store::entries`].
#[derive(Clone, Debug)]
pub struct Entry {
    pub key: String,
    pub path: PathBuf,
    pub meta: Meta,
}

/// The key of a set of inputs: each part is hashed with its length, so that
/// `["ab", "c"]` and `["a", "bc"]` differ.
pub fn key(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    to_hex(&h.finish())
}

fn expiry(policy: &Policy, now: u64) -> u64 {
    match policy.retention {
        Retention::Ttl(d) | Retention::Session(d) => now.saturating_add(d.min(MAX_RETENTION).as_secs().max(1)),
        // An ephemeral entry dies with the next sweep, that is at the end of the
        // command; `Off` stores nothing at all.
        Retention::Ephemeral | Retention::Off => now,
    }
}

/// The owner of what a policy puts in the store: the session, for `session`.
fn owner(policy: &Policy) -> Option<(u32, Option<u64>)> {
    match policy.retention {
        Retention::Session(_) => crate::session_leader(),
        _ => None,
    }
}

/// The file of the store that holds when it was last swept, in seconds
/// since 1970 ([`Store::sweep_if_due`]).
const SWEPT: &str = ".swept";

/// How often the commands that build sweep the store, at most, in seconds.
pub const SWEEP_EVERY: u64 = 60;

impl Store {
    pub fn open(root: impl AsRef<Path>) -> Store {
        Store { root: root.as_ref().to_path_buf() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_dir(&self, key: &str) -> PathBuf {
        self.root.join(&key[..2.min(key.len())]).join(key)
    }

    /// Puts a file or a directory in the store under `key` (copied). Nothing is
    /// stored when the policy is `Off`.
    pub fn put(&self, key: &str, source: &Path, label: &str, policy: &Policy, now: u64) -> io::Result<()> {
        if policy.retention == Retention::Off || key.len() < 3 {
            return Ok(());
        }
        let dir = self.entry_dir(key);
        let tmp = dir.with_extension(format!("tmp-{}", std::process::id()));
        remove_all(&tmp)?;
        fs::create_dir_all(&tmp)?;
        copy_tree(source, &tmp.join("data"))?;
        let meta = Meta {
            created: now,
            last_used: now,
            expires: expiry(policy, now),
            uses: 0,
            max_uses: policy.max_uses,
            size: dir_size(&tmp),
            label: label.replace('\n', " "),
            owner: owner(policy),
        };
        fs::write(tmp.join("meta"), meta.to_text())?;
        remove_all(&dir)?;
        fs::rename(&tmp, &dir)
    }

    /// The data of an entry, when it exists and is still alive. Each use counts,
    /// and restarts its lifetime.
    pub fn get(&self, key: &str, policy: &Policy, now: u64) -> Option<PathBuf> {
        if key.len() < 3 {
            return None;
        }
        let dir = self.entry_dir(key);
        let old = fs::read_to_string(dir.join("meta")).ok()?;
        let mut meta = Meta::parse(&old)?;
        if meta.is_dead(now) || meta.session_ended() {
            let _ = remove_all(&dir);
            return None;
        }
        meta.uses += 1;
        meta.last_used = now;
        meta.expires = expiry(policy, now).max(meta.expires).min(meta.deadline());
        rewrite(&dir.join("meta"), meta.to_text().as_bytes(), old.len()).ok()?;
        Some(dir.join("data"))
    }

    /// Puts bytes in the store under `key`, as [`Store::put`] puts a file.
    pub fn put_bytes(&self, key: &str, bytes: &[u8], label: &str, policy: &Policy, now: u64) -> io::Result<()> {
        if policy.retention == Retention::Off || key.len() < 3 {
            return Ok(());
        }
        let dir = self.entry_dir(key);
        let tmp = dir.with_extension(format!("tmp-{}", std::process::id()));
        remove_all(&tmp)?;
        fs::create_dir_all(&tmp)?;
        fs::write(tmp.join("data"), bytes)?;
        let meta = Meta {
            created: now,
            last_used: now,
            expires: expiry(policy, now),
            uses: 0,
            max_uses: policy.max_uses,
            size: bytes.len() as u64,
            label: label.replace('\n', " "),
            owner: owner(policy),
        };
        fs::write(tmp.join("meta"), meta.to_text())?;
        remove_all(&dir)?;
        fs::rename(&tmp, &dir)
    }

    /// The bytes of an entry [`Store::put_bytes`] made, when it is alive (a
    /// use, as for [`Store::get`]).
    pub fn get_bytes(&self, key: &str, policy: &Policy, now: u64) -> Option<Vec<u8>> {
        fs::read(self.get(key, policy, now)?).ok()
    }

    /// Destroys the entry of `key`, if there is one (an entry its user
    /// found damaged).
    pub fn remove(&self, key: &str) {
        if key.len() >= 3 {
            let _ = remove_all(&self.entry_dir(key));
        }
    }

    /// Whether an entry is there and alive, without using it.
    pub fn contains(&self, key: &str, now: u64) -> bool {
        key.len() >= 3
            && fs::read_to_string(self.entry_dir(key).join("meta"))
                .ok()
                .and_then(|t| Meta::parse(&t))
                .is_some_and(|m| !m.is_dead(now) && !m.session_ended())
    }

    pub fn entries(&self) -> Vec<Entry> {
        let mut out = vec![];
        let Ok(shards) = fs::read_dir(&self.root) else { return out };
        for shard in shards.flatten() {
            let Ok(items) = fs::read_dir(shard.path()) else { continue };
            for item in items.flatten() {
                let path = item.path();
                let key = item.file_name().to_string_lossy().to_string();
                if key.contains(".tmp-") {
                    continue;
                }
                let meta = fs::read_to_string(path.join("meta")).ok().and_then(|t| Meta::parse(&t));
                match meta {
                    Some(meta) => out.push(Entry { key, path, meta }),
                    // An entry without its meta is damaged: it is dead.
                    None => out.push(Entry {
                        key,
                        path,
                        meta: Meta {
                            created: 0,
                            last_used: 0,
                            expires: 1,
                            uses: 0,
                            max_uses: None,
                            size: 0,
                            label: "damaged".into(),
                            owner: None,
                        },
                    }),
                }
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.entries().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sweeps as [`Store::sweep`] does, unless the store was swept less than
    /// `every` seconds ago (a policy `off` sweeps at once): what the
    /// commands that build call, which may run by the hundred in a minute
    /// (one per file of a C project) and would each read every entry. An
    /// entry past its time is never served meanwhile ([`Store::get`] checks
    /// it); the budget may be passed by what that interval adds. `None`
    /// when it did not sweep.
    pub fn sweep_if_due(&self, policy: &Policy, now: u64, every: u64) -> Option<(usize, u64)> {
        let stamp = self.root.join(SWEPT);
        let last = fs::read_to_string(&stamp).ok().and_then(|t| t.trim().parse::<u64>().ok());
        let recent = last.is_some_and(|t| t <= now && now - t < every);
        if recent && policy.retention != Retention::Off {
            return None;
        }
        let swept = self.sweep(policy, now);
        if self.root.is_dir() {
            let _ = fs::write(&stamp, now.to_string());
        }
        Some(swept)
    }

    /// Destroys the dead entries, the unfinished ones, then the least recently
    /// used while the store is over its budget. Gives how many entries went, and
    /// the bytes freed.
    pub fn sweep(&self, policy: &Policy, now: u64) -> (usize, u64) {
        let mut removed = 0;
        let mut bytes = 0;
        // Copies a crash left unfinished.
        if let Ok(shards) = fs::read_dir(&self.root) {
            for shard in shards.flatten() {
                if let Ok(items) = fs::read_dir(shard.path()) {
                    for item in items.flatten() {
                        let name = item.file_name().to_string_lossy().to_string();
                        if let Some(pid) = name.split(".tmp-").nth(1)
                            && pid.parse::<u32>().is_ok_and(|p| !crate::process_alive(p, None))
                        {
                            bytes += dir_size(&item.path());
                            let _ = remove_all(&item.path());
                        }
                    }
                }
            }
        }
        let mut alive = vec![];
        // Whether each session is over, asked once per session.
        let mut ended: std::collections::HashMap<(u32, Option<u64>), bool> = std::collections::HashMap::new();
        for entry in self.entries() {
            let session_ended =
                entry.meta.owner.is_some_and(|o| *ended.entry(o).or_insert_with(|| !crate::session_lives(o)));
            if entry.meta.is_dead(now) || session_ended || policy.retention == Retention::Off {
                let size = dir_size(&entry.path);
                if remove_all(&entry.path).is_ok() {
                    removed += 1;
                    bytes += size;
                }
            } else {
                alive.push(entry);
            }
        }
        let mut total: u64 = alive.iter().map(|e| e.meta.size).sum();
        alive.sort_by_key(|e| e.meta.last_used);
        for entry in alive {
            if total <= policy.max_bytes {
                break;
            }
            if remove_all(&entry.path).is_ok() {
                removed += 1;
                bytes += entry.meta.size;
                total = total.saturating_sub(entry.meta.size);
            }
        }
        (removed, bytes)
    }
}

/// Writes over a small file without emptying it first: a file emptied and
/// written again is written to the disk at once by some file systems (ext4),
/// which a cache that updates an entry at each use cannot afford.
fn rewrite(path: &Path, text: &[u8], old_len: usize) -> io::Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(text)?;
    if text.len() < old_len {
        file.set_len(text.len() as u64)?;
    }
    Ok(())
}

/// Copies a file, or a directory and everything under it.
pub fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_dir() {
        fs::create_dir_all(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        }
        Ok(())
    } else if meta.file_type().is_symlink() {
        let target = fs::read_link(from)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, to)
        }
        #[cfg(not(unix))]
        {
            fs::copy(from.parent().unwrap_or(Path::new(".")).join(target), to).map(|_| ())
        }
    } else {
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(from, to).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ryvex-store-test-{name}-{}", std::process::id()));
        let _ = remove_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ttl(secs: u64) -> Policy {
        Policy { retention: Retention::Ttl(Duration::from_secs(secs)), ..Policy::default() }
    }

    #[test]
    fn an_entry_lives_its_time_then_destroys_itself() {
        let dir = temp("ttl");
        let src = dir.join("obj.o");
        fs::write(&src, b"machine code").unwrap();
        let store = Store::open(dir.join("store"));
        let k = key(&[b"ryvex 0.6", b"-O2", b"fn main() {}"]);
        store.put(&k, &src, "main.o", &ttl(100), 1000).unwrap();
        let data = store.get(&k, &ttl(100), 1050).unwrap();
        assert_eq!(fs::read(data).unwrap(), b"machine code");
        // The use at 1050 pushed the end to 1150.
        assert_eq!(store.sweep(&ttl(100), 1100).0, 0);
        assert_eq!(store.sweep(&ttl(100), 1200).0, 1);
        assert!(store.get(&k, &ttl(100), 1200).is_none());
        let _ = remove_all(&dir);
    }

    #[test]
    fn the_commands_that_build_sweep_once_a_minute_at_most() {
        let dir = temp("due");
        let store = Store::open(dir.join("store"));
        let k = key(&[b"short"]);
        store.put_bytes(&k, b"x", "short", &ttl(10), 1000).unwrap();
        assert_eq!(store.sweep_if_due(&ttl(10), 1000, 60), Some((0, 0)));
        // Past its time at 1030, but the last sweep was at 1000.
        assert!(store.sweep_if_due(&ttl(10), 1030, 60).is_none());
        assert_eq!(store.len(), 1, "the stamp is not an entry");
        assert!(!store.contains(&k, 1030), "an entry past its time is not served");
        assert_eq!(store.sweep_if_due(&ttl(10), 1060, 60).map(|r| r.0), Some(1));
        // `off` destroys everything at once.
        store.put_bytes(&k, b"x", "short", &ttl(10), 1061).unwrap();
        let off = Policy { retention: Retention::Off, ..Policy::default() };
        assert_eq!(store.sweep_if_due(&off, 1062, 60).map(|r| r.0), Some(1));
        let _ = remove_all(&dir);
    }

    #[test]
    fn an_entry_dies_after_its_uses_and_ephemeral_ones_at_the_sweep() {
        let dir = temp("uses");
        let src = dir.join("a");
        fs::write(&src, b"x").unwrap();
        let store = Store::open(dir.join("store"));
        let twice = Policy { max_uses: Some(2), ..ttl(1000) };
        let k = key(&[b"a"]);
        store.put(&k, &src, "a", &twice, 10).unwrap();
        assert!(store.get(&k, &twice, 11).is_some());
        assert!(store.get(&k, &twice, 12).is_some());
        assert!(store.get(&k, &twice, 13).is_none(), "the third use finds nothing");

        let k2 = key(&[b"b"]);
        store.put(&k2, &src, "b", &Policy::default(), 20).unwrap();
        assert_eq!(store.sweep(&Policy::default(), 20).0, 1, "ephemeral entries end with the command");
        let _ = remove_all(&dir);
    }

    #[test]
    fn the_budget_removes_the_least_recently_used() {
        let dir = temp("budget");
        let store = Store::open(dir.join("store"));
        let policy = Policy { max_bytes: 2500, ..ttl(10_000) };
        for (i, name) in ["old", "mid", "new"].iter().enumerate() {
            let src = dir.join(name);
            fs::write(&src, vec![0u8; 1000]).unwrap();
            store.put(&key(&[name.as_bytes()]), &src, name, &policy, 100 + i as u64).unwrap();
        }
        let (removed, _) = store.sweep(&policy, 200);
        assert_eq!(removed, 1);
        assert!(store.get(&key(&[b"old"]), &policy, 201).is_none());
        assert!(store.get(&key(&[b"new"]), &policy, 201).is_some());
        let _ = remove_all(&dir);
    }

    #[test]
    fn bytes_are_kept_and_no_entry_outlives_the_bound() {
        let dir = temp("bytes");
        let store = Store::open(dir.join("store"));
        let day = ttl(86400);
        let k = key(&[b"code of @f"]);
        store.put_bytes(&k, b"\x55\xc3", "@f", &day, 1000).unwrap();
        assert!(store.contains(&k, 1001));
        assert_eq!(store.get_bytes(&k, &day, 1001).as_deref(), Some(&b"\x55\xc3"[..]));
        // Used every day, it still dies a week after it was made.
        let week = MAX_RETENTION.as_secs();
        let mut t = 1000;
        while t + 86000 < 1000 + week {
            t += 86000;
            assert!(store.get_bytes(&k, &day, t).is_some(), "alive at {t}");
        }
        let meta = &store.entries()[0].meta;
        assert!(meta.expires <= 1000 + week, "{meta:?}");
        assert!(!store.contains(&k, 1000 + week));
        assert_eq!(store.sweep(&day, 1000 + week).0, 1);
        assert!(store.is_empty());
        // Off keeps nothing.
        store.put_bytes(&k, b"x", "@f", &Policy { retention: Retention::Off, ..day }, 1).unwrap();
        assert!(store.is_empty());
        let _ = remove_all(&dir);
    }

    #[test]
    fn a_session_entry_dies_with_its_session() {
        let dir = temp("session");
        let store = Store::open(dir.join("store"));
        let session = Policy { retention: Retention::Session(Duration::from_secs(3600)), ..Policy::default() };
        let k = key(&[b"session"]);
        store.put_bytes(&k, b"code", "code @f", &session, crate::now()).unwrap();
        let meta = store.entries()[0].meta.clone();
        assert_eq!(meta.owner, crate::session_leader());
        assert!(meta.owner.is_some(), "this process has a session");
        assert!(store.get_bytes(&k, &session, crate::now()).is_some(), "the session of this test lives");
        // Its leader may have exited (a detached job): while this process
        // belongs to the session, the session lives.
        let (sid, _) = meta.owner.unwrap();
        assert!(crate::session_lives((sid, Some(u64::MAX))), "a session this process belongs to");
        // The same entry, owned by a session whose leader is gone.
        let entry = &store.entries()[0];
        let dead = Meta { owner: Some((999_999_999, None)), ..entry.meta.clone() };
        fs::write(entry.path.join("meta"), dead.to_text()).unwrap();
        assert!(!store.contains(&k, crate::now()));
        assert_eq!(store.sweep(&session, crate::now()).0, 1, "an ended session leaves nothing");
        let _ = remove_all(&dir);
    }

    #[test]
    fn keys_separate_their_parts() {
        assert_ne!(key(&[b"ab", b"c"]), key(&[b"a", b"bc"]));
        assert_eq!(key(&[b"x"]).len(), 64);
    }
}
