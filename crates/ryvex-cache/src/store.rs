//! The content-addressed store: what may outlive a command, under a policy.
//!
//! Each entry lives in `store/<2 hex>/<key>/` with a `meta` file and its `data`.
//! The key is the SHA-256 of everything that made the entry (the compiler, the
//! options, the sources): the same inputs find the same entry. Every entry has a
//! lifetime that restarts at each use, an optional number of uses, and a size;
//! [`Store::sweep`] destroys those past their time or uses, then the least
//! recently used ones while the store is over its budget.

use crate::sha256::{Sha256, to_hex};
use crate::{Policy, Retention, dir_size, remove_all};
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
}

impl Meta {
    fn to_text(&self) -> String {
        format!(
            "created={}\nlast_used={}\nexpires={}\nuses={}\nmax_uses={}\nsize={}\nlabel={}\n",
            self.created,
            self.last_used,
            self.expires,
            self.uses,
            self.max_uses.map(|u| u.to_string()).unwrap_or_default(),
            self.size,
            self.label
        )
    }

    fn parse(text: &str) -> Option<Meta> {
        let mut m =
            Meta { created: 0, last_used: 0, expires: 0, uses: 0, max_uses: None, size: 0, label: String::new() };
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
                _ => {}
            }
        }
        Some(m)
    }

    /// Whether the entry must destroy itself.
    pub fn is_dead(&self, now: u64) -> bool {
        (self.expires != 0 && now >= self.expires) || self.max_uses.is_some_and(|max| self.uses >= max)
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
        Retention::Ttl(d) => now.saturating_add(d.as_secs().max(1)),
        // An ephemeral entry dies with the next sweep, that is at the end of the
        // command; `Off` stores nothing at all.
        Retention::Ephemeral | Retention::Off => now,
    }
}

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
        let mut meta = Meta::parse(&fs::read_to_string(dir.join("meta")).ok()?)?;
        if meta.is_dead(now) {
            let _ = remove_all(&dir);
            return None;
        }
        meta.uses += 1;
        meta.last_used = now;
        if meta.expires != 0 {
            meta.expires = expiry(policy, now).max(meta.expires);
        }
        fs::write(dir.join("meta"), meta.to_text()).ok()?;
        Some(dir.join("data"))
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
        for entry in self.entries() {
            if entry.meta.is_dead(now) || policy.retention == Retention::Off {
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
    fn keys_separate_their_parts() {
        assert_ne!(key(&[b"ab", b"c"]), key(&[b"a", b"bc"]));
        assert_eq!(key(&[b"x"]).len(), 64);
    }
}
