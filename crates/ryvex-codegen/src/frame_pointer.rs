//! The frame pointer kept in every function (`-fno-omit-frame-pointer` of
//! clang and GCC, the function attribute `"frame-pointer"="all"` of LLVM,
//! what clang does at `-O0`): rbp made the base of the frame by `push rbp;
//! mov rbp, rsp` at the entry of each function, which a profiler or a
//! debugger can walk without the tables of unwinding.
//!
//! The backends of x86-64 and of RISC-V read it (there, s0 is the address of
//! the top of the frame, below which ra and the s0 of the caller are); that of
//! AArch64, where x29 points to a frame in every function that calls, gives
//! one to those that call nothing too. Those of LoongArch, MIPS64, PowerPC64,
//! s390x and SPARC64 have one in every function that has a frame, and with
//! this in those that need none. Off by default: a function that does
//! not move its stack pointer reaches its frame from rsp, as clang does at
//! `-O2` on Linux, FreeBSD and Windows, and rbp (s0) is one more register to
//! keep values in. macOS keeps the frame pointer in every function
//! whatever this says, as clang does there; a function that moves its
//! stack pointer (`alloca`, an array of variable length) keeps it too.
//!
//! Whether it is asked is per thread ([`with`], [`scoped`]), as the
//! processor ([`crate::cpu`]) and the realignment of the stack
//! ([`crate::realign`]) are; [`key`] is part of the key of the code kept by
//! an incremental build ([`crate::reuse`]): nothing when it is off.

use std::cell::Cell;

thread_local! {
    static CURRENT: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code compiled on this thread keeps a frame pointer in every
/// function: false unless [`with`] says otherwise.
pub fn current() -> bool {
    CURRENT.with(Cell::get)
}

/// Runs `body` with the frame pointer kept (`on`) or not for the code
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

/// Bytes for the keys of the code kept: none when the frame pointer is
/// left out.
pub fn key() -> Vec<u8> {
    if current() { b"frame-pointer".to_vec() } else { vec![] }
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
