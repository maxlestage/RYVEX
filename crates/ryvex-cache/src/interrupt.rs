//! Ctrl-C does not leave a `target` behind.
//!
//! [`install`] makes RYVEX note `SIGINT`, `SIGTERM` and `SIGHUP` instead of dying
//! at once: the child processes (Cargo, rustc) get the signal from the terminal
//! and stop, the command sees [`interrupted`], drops its [`crate::Ephemeral`]
//! guards, which destroy their directories, and exits with code 130.
//!
//! A second signal ends the process there and then: a sweep takes what it
//! leaves. So does the first one in a command that compiles by itself
//! ([`end_at_once`]) while it has no file to destroy ([`Careful`]): it does
//! not look at [`interrupted`] in the middle of a file.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static AT_ONCE: AtomicBool = AtomicBool::new(false);
static CAREFUL: AtomicUsize = AtomicUsize::new(0);

/// From now on, a stop signal ends the process, but where there is a
/// [`Careful`].
pub fn end_at_once() {
    AT_ONCE.store(true, Ordering::SeqCst);
}

/// While there is one, the process has files it destroys itself: the first
/// stop signal is noted.
#[derive(Debug)]
pub struct Careful(());

impl Careful {
    pub fn new() -> Careful {
        CAREFUL.fetch_add(1, Ordering::SeqCst);
        Careful(())
    }
}

impl Default for Careful {
    fn default() -> Careful {
        Careful::new()
    }
}

impl Drop for Careful {
    fn drop(&mut self) {
        CAREFUL.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether a stop was asked for.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

#[cfg(unix)]
mod imp {
    use super::{AT_ONCE, CAREFUL, INTERRUPTED};
    use std::sync::atomic::Ordering;

    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
        fn _exit(code: i32) -> !;
    }

    extern "C" fn on_signal(_signum: i32) {
        // Only atomics and `_exit`: safe in a signal handler.
        let again = INTERRUPTED.swap(true, Ordering::SeqCst);
        if again || AT_ONCE.load(Ordering::SeqCst) && CAREFUL.load(Ordering::SeqCst) == 0 {
            // SAFETY: `_exit` takes a number and does not return.
            unsafe { _exit(130) }
        }
    }

    pub fn install() {
        for sig in [SIGHUP, SIGINT, SIGTERM] {
            // SAFETY: the handler does what a signal handler may.
            unsafe {
                signal(sig, on_signal as *const () as usize);
            }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    pub fn install() {}
}

/// Notes the stop signals instead of dying of them.
pub fn install() {
    imp::install();
}

/// For tests: as if a signal had come.
pub fn simulate() {
    INTERRUPTED.store(true, Ordering::SeqCst);
}
