//! Each page of a large frame touched before the next (`-fstack-clash-protection`
//! of clang and GCC, the attribute `"probe-stack"` of LLVM, all the code of
//! rustc): a stack that overflows always meets the guard page below it, which
//! a frame of more than a page could step over otherwise, onto the memory of
//! another.
//!
//! The backend of x86-64 reads it, for the systems but Windows, where the
//! pages are always touched. Off by default, as with clang.
//!
//! Whether it is asked is per thread ([`with`], [`scoped`]), as the red zone
//! ([`crate::red_zone`]) is; [`key`] is part of the key of the code kept by an
//! incremental build ([`crate::reuse`]): nothing when it is off.

use std::cell::Cell;

/// The bytes between two places touched: a page, the smallest guard.
pub const PAGE: u32 = 4096;

thread_local! {
    static CURRENT: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code compiled on this thread touches each page of its frames:
/// false unless [`with`] says otherwise.
pub fn current() -> bool {
    CURRENT.with(Cell::get)
}

/// Runs `body` with the pages touched (`on`) or not by the code compiled on
/// this thread.
pub fn with<R>(on: bool, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(on);
    body()
}

/// `on` for the code compiled on this thread until the value returned is
/// dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(on: bool) -> Scope {
    Scope(CURRENT.with(|c| c.replace(on)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(bool);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none when the pages are not touched.
pub fn key() -> Vec<u8> {
    if current() { b"stack-probes".to_vec() } else { vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_per_thread_and_off_by_default() {
        assert!(!current() && key().is_empty());
        with(true, || {
            assert!(current() && !key().is_empty());
            std::thread::spawn(|| assert!(!current())).join().unwrap();
        });
        assert!(!current());
    }
}
