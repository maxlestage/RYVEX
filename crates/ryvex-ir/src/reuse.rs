//! Work kept from one build to the next.
//!
//! The optimizer and the backends do their work function by function, and
//! the work on a function depends only on what they are given: the function
//! as it is (in the exact form of [`crate::binary`]) and what they read of
//! its module. A build that installs a [`Cache`] with [`with`] lets them
//! look up the result of that same work before doing it, and keep it after:
//! each asks under a key that is the SHA-256 of everything its work reads
//! ([`key`]). The cache adds what makes the keys of one build of RYVEX its
//! own (the version, the executable), and decides how long things live.
//!
//! Without a cache (the default), nothing is looked up, nothing is kept.

use crate::Module;
use crate::sha256::{Sha256, to_hex};
use std::cell::RefCell;
use std::rc::Rc;

/// The version of RYVEX, which every key of a cache includes.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The stages that keep their work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The passes of the optimizer on one function.
    Optimize,
    /// The machine code of one function.
    Code,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Optimize => "opt",
            Stage::Code => "code",
        }
    }
}

/// Where work is kept. `name` is what the work is about (a function), for
/// the reports of the cache; the key alone decides.
pub trait Cache {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>>;
    fn put(&self, stage: Stage, name: &str, key: &str, value: &[u8]);

    /// Whether the cache keeps the work of `stage` at all. The optimizer
    /// asks it: for a cache that does not keep its work (that of a
    /// distributed build without a store keeps the machine code only), it
    /// computes no key and asks nothing.
    fn keeps(&self, stage: Stage) -> bool {
        let _ = stage;
        true
    }

    /// Whether the cache wants to be told, before a backend compiles the
    /// functions of a module, what it is about to look up
    /// ([`Cache::prefetch`]): a cache that gets the machine code of
    /// functions from elsewhere (other machines) asks for it all at once.
    fn wants_prefetch(&self) -> bool {
        false
    }

    /// A backend is about to compile the functions of `module` and to look
    /// up the code of each in the cache ([`Stage::Code`]): `wanted` holds,
    /// for each, its index in `module.functions` and its key. `backend` is
    /// the name of the backend, as its keys include it. Called only when
    /// [`Cache::wants_prefetch`] says so.
    fn prefetch(&self, module: &Module, backend: &str, wanted: &[(usize, String)]) {
        let _ = (module, backend, wanted);
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<Rc<dyn Cache>>> = const { RefCell::new(None) };
}

/// Runs `body` with `cache` installed for the work done on this thread.
pub fn with<R>(cache: Rc<dyn Cache>, body: impl FnOnce() -> R) -> R {
    struct Restore(Option<Rc<dyn Cache>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let old = self.0.take();
            ACTIVE.with(|a| *a.borrow_mut() = old);
        }
    }
    let old = ACTIVE.with(|a| a.borrow_mut().replace(cache));
    let _restore = Restore(old);
    body()
}

/// The cache installed, if any.
pub fn active() -> Option<Rc<dyn Cache>> {
    ACTIVE.with(|a| a.borrow().clone())
}

/// The key of a piece of work: the SHA-256 of its parts, each with its
/// length so that `["ab", "c"]` and `["a", "bc"]` differ, in hexadecimal.
pub fn key(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    to_hex(&h.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Memory(RefCell<HashMap<String, Vec<u8>>>);

    impl Cache for Memory {
        fn get(&self, _: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(key).cloned()
        }
        fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
            self.0.borrow_mut().insert(key.into(), value.to_vec());
        }
    }

    #[test]
    fn a_cache_is_installed_for_its_body_only() {
        assert!(active().is_none());
        let cache = Rc::new(Memory::default());
        with(cache.clone(), || {
            let c = active().expect("installed");
            c.put(Stage::Code, "f", "k", b"v");
        });
        assert!(active().is_none());
        assert_eq!(cache.get(Stage::Code, "f", "k").as_deref(), Some(&b"v"[..]));
    }

    #[test]
    fn keys_separate_their_parts() {
        assert_ne!(key(&[b"ab", b"c"]), key(&[b"a", b"bc"]));
        assert_eq!(key(&[b"x"]).len(), 64);
    }
}
