//! The realignment of the stack in every function (`-mstackrealign` of
//! clang and GCC, the function attribute `"stackrealign"` of LLVM): code
//! that may be called with a stack aligned to 4 bytes only (by old i386
//! code, or by the callbacks of Android on i686) aligns it to 16 itself in
//! its prologue, so that the functions it calls, which may keep vectors of
//! SSE on the stack with `movaps`, find the alignment the convention
//! promises them.
//!
//! The backend of i686 reads it: a function then keeps ebp as its frame
//! pointer, reads its arguments from it, and aligns esp with `and esp,
//! -16` (see `ryvex_x86`). Off by default, as with clang; the other
//! backends do not read it (the drivers set it for i686 only).
//!
//! Whether it is asked is per thread ([`with`], [`scoped`]), as the
//! processor ([`crate::cpu`]) and the position of the code ([`crate::pic`])
//! are; [`key`] is part of the key of the code kept by an incremental build
//! ([`crate::reuse`]): nothing when it is off, whose keys stay those of
//! before.

use std::cell::Cell;

thread_local! {
    static CURRENT: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code compiled on this thread realigns the stack: false
/// unless [`with`] says otherwise.
pub fn current() -> bool {
    CURRENT.with(Cell::get)
}

/// Runs `body` with the stack realigned (`on`) or not for the code
/// compiled on this thread.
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

/// Bytes for the keys of the code kept: none when the stack is not
/// realigned, the code of every build before this option.
pub fn key() -> Vec<u8> {
    if current() { b"stackrealign".to_vec() } else { vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_per_thread_and_off_by_default() {
        assert!(!current());
        assert!(key().is_empty());
        with(true, || {
            assert!(current());
            assert!(!key().is_empty());
            std::thread::spawn(|| assert!(!current())).join().unwrap();
        });
        assert!(!current());
    }
}
