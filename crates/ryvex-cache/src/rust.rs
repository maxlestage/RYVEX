//! Rust's own caches: what Cargo downloads (`registry`, `git`) and the `target`
//! directories it fills.
//!
//! A RYVEX build takes a [`Snapshot`] of Cargo's caches before it starts, and
//! [`CargoHome::remove_added`] removes after it what it added: the crates it
//! downloaded, the git checkouts it made. `ryvex clean --rust` empties them all
//! ([`CargoHome::purge_all`]) and destroys the `target` directories of a tree
//! ([`find_targets`]).

use crate::{dir_size, remove_all};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Cargo's home: `CARGO_HOME`, or `~/.cargo`.
#[derive(Clone, Debug)]
pub struct CargoHome {
    pub root: PathBuf,
}

/// The cache directories of Cargo, and how deep an entry is in each: a crate
/// archive is `registry/cache/<registry>/<crate>.crate`, a checkout is
/// `git/checkouts/<repository>/<revision>`.
const CACHES: [(&str, usize); 5] =
    [("registry/cache", 2), ("registry/src", 2), ("registry/index", 1), ("git/db", 1), ("git/checkouts", 2)];

/// The entries of Cargo's caches at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub entries: BTreeSet<PathBuf>,
}

impl CargoHome {
    pub fn locate() -> CargoHome {
        if let Some(dir) = std::env::var_os("CARGO_HOME").filter(|d| !d.is_empty()) {
            return CargoHome { root: PathBuf::from(dir) };
        }
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
        CargoHome { root: home.unwrap_or_else(std::env::temp_dir).join(".cargo") }
    }

    pub fn at(root: impl Into<PathBuf>) -> CargoHome {
        CargoHome { root: root.into() }
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut entries = BTreeSet::new();
        for (dir, depth) in CACHES {
            collect(&self.root.join(dir), depth, &mut entries);
        }
        Snapshot { entries }
    }

    /// Removes what appeared in the caches since `before`. Gives how many
    /// entries went, and the bytes freed.
    pub fn remove_added(&self, before: &Snapshot) -> (usize, u64) {
        let after = self.snapshot();
        let mut count = 0;
        let mut bytes = 0;
        for path in after.entries.difference(&before.entries) {
            let size = dir_size(path);
            if remove_all(path).is_ok() {
                count += 1;
                bytes += size;
            }
        }
        (count, bytes)
    }

    /// Empties every cache of Cargo (its downloads, indexes and checkouts).
    pub fn purge_all(&self) -> (usize, u64) {
        let mut count = 0;
        let mut bytes = 0;
        for (dir, _) in CACHES {
            let path = self.root.join(dir);
            if path.exists() {
                let size = dir_size(&path);
                if remove_all(&path).is_ok() {
                    count += 1;
                    bytes += size;
                }
            }
        }
        (count, bytes)
    }

    /// The size of Cargo's caches.
    pub fn size(&self) -> u64 {
        CACHES.iter().map(|(dir, _)| dir_size(&self.root.join(dir))).sum()
    }
}

fn collect(dir: &Path, depth: usize, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if depth <= 1 || !path.is_dir() {
            out.insert(path);
        } else {
            collect(&path, depth - 1, out);
        }
    }
}

/// The `target` directories under `root`: those Cargo marked with its
/// `CACHEDIR.TAG`. Their contents are not searched.
pub fn find_targets(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    find(root, 0, &mut out);
    out
}

fn find(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let tag = dir.join("CACHEDIR.TAG");
    if fs::read_to_string(&tag).is_ok_and(|t| t.starts_with("Signature: 8a477f597d28d172789f06886806bc55")) {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let hidden = name.to_string_lossy().starts_with('.');
        if !hidden && fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            find(&path, depth + 1, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_removes_only_what_it_downloaded() {
        let root = std::env::temp_dir().join(format!("ryvex-cargo-home-{}", std::process::id()));
        let _ = remove_all(&root);
        let home = CargoHome::at(&root);
        let reg = root.join("registry/cache/index.crates.io-0");
        fs::create_dir_all(&reg).unwrap();
        fs::write(reg.join("serde-1.0.0.crate"), b"before").unwrap();
        let before = home.snapshot();
        fs::write(reg.join("syn-2.0.0.crate"), vec![1u8; 100]).unwrap();
        let checkout = root.join("git/checkouts/repo-1/abcdef");
        fs::create_dir_all(&checkout).unwrap();
        fs::write(checkout.join("lib.rs"), b"x").unwrap();

        let (count, bytes) = home.remove_added(&before);
        assert_eq!(count, 2);
        assert!(bytes >= 101);
        assert!(reg.join("serde-1.0.0.crate").exists(), "what was there before stays");
        assert!(!reg.join("syn-2.0.0.crate").exists());
        assert!(!checkout.exists());

        assert_eq!(home.purge_all().0, 2);
        assert!(!root.join("registry/cache").exists());
        let _ = remove_all(&root);
    }

    #[test]
    fn targets_are_found_by_their_tag() {
        let root = std::env::temp_dir().join(format!("ryvex-targets-{}", std::process::id()));
        let _ = remove_all(&root);
        let t = root.join("app/target");
        fs::create_dir_all(t.join("debug")).unwrap();
        fs::write(t.join("CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();
        fs::create_dir_all(root.join("app/src")).unwrap();
        assert_eq!(find_targets(&root), vec![t]);
        let _ = remove_all(&root);
    }
}
