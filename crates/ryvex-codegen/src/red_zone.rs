//! The 128 bytes below rsp that the System V convention of x86-64 keeps for
//! a function that calls nothing, and that its code uses without moving rsp.
//!
//! An interruption taken on the same stack writes over them: a kernel is
//! built without (`-mno-red-zone` of clang and GCC, the attribute
//! `noredzone` of LLVM, `-C no-redzone` of rustc and its targets without a
//! system). The backend of x86-64 is the only one that uses such bytes, and
//! not for Windows, whose convention has none.
//!
//! Whether they may be used is per thread ([`with`], [`scoped`]), as the
//! frame pointer ([`crate::frame_pointer`]) is; [`key`] is part of the key
//! of the code kept by an incremental build ([`crate::reuse`]): nothing when
//! they may.

use std::cell::Cell;

thread_local! {
    static FORBIDDEN: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code compiled on this thread may use the bytes below rsp:
/// true unless [`with`] says otherwise.
pub fn allowed() -> bool {
    !FORBIDDEN.with(Cell::get)
}

/// Runs `body` with the red zone (`on`) or without for the code compiled on
/// this thread.
pub fn with<R>(on: bool, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(on);
    body()
}

/// `on` for the code compiled on this thread until the value returned is
/// dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(on: bool) -> Scope {
    Scope(FORBIDDEN.with(|c| c.replace(!on)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(bool);

impl Drop for Scope {
    fn drop(&mut self) {
        FORBIDDEN.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none when the red zone is used.
pub fn key() -> Vec<u8> {
    if allowed() { vec![] } else { b"no-red-zone".to_vec() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_per_thread_and_allowed_by_default() {
        assert!(allowed() && key().is_empty());
        with(false, || {
            assert!(!allowed() && !key().is_empty());
            std::thread::spawn(|| assert!(allowed())).join().unwrap();
        });
        assert!(allowed());
    }
}
