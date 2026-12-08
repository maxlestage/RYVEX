//! Ctrl-C does not leave a `target` behind.
//!
//! [`install`] makes RYVEX note `SIGINT`, `SIGTERM` and `SIGHUP` instead of dying
//! at once: the child processes (Cargo, rustc) get the signal from the terminal
//! and stop, the command sees [`interrupted`], drops its [`crate::Ephemeral`]
//! guards, which destroy their directories, and exits with code 130.

use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Whether a stop was asked for.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

#[cfg(unix)]
mod imp {
    use super::INTERRUPTED;
    use std::sync::atomic::Ordering;

    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }

    extern "C" fn on_signal(_signum: i32) {
        // Only an atomic store: safe in a signal handler.
        INTERRUPTED.store(true, Ordering::SeqCst);
    }

    pub fn install() {
        for sig in [SIGHUP, SIGINT, SIGTERM] {
            // SAFETY: the handler only stores to an atomic.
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
