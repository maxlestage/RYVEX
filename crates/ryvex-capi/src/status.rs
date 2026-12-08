//! Status codes, the last error of each thread, the guard every entry point
//! runs in, and the checked access to the pointers C gives.

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::panic::{self, AssertUnwindSafe};

/// `ryvex_status_t`.
pub type Status = u32;

pub const RYVEX_OK: Status = 0;
pub const RYVEX_ERR_NULL: Status = 1;
pub const RYVEX_ERR_INVALID: Status = 2;
pub const RYVEX_ERR_NOT_FOUND: Status = 3;
pub const RYVEX_ERR_PARSE: Status = 4;
pub const RYVEX_ERR_VERIFY: Status = 5;
pub const RYVEX_ERR_INTERP: Status = 6;
pub const RYVEX_ERR_CODEGEN: Status = 7;
pub const RYVEX_ERR_JIT: Status = 8;
pub const RYVEX_ERR_UNSUPPORTED: Status = 9;
pub const RYVEX_ERR_PANIC: Status = 10;

/// The names of the statuses, by value.
pub(crate) const STATUS_NAMES: [&CStr; 11] = [
    c"RYVEX_OK",
    c"RYVEX_ERR_NULL",
    c"RYVEX_ERR_INVALID",
    c"RYVEX_ERR_NOT_FOUND",
    c"RYVEX_ERR_PARSE",
    c"RYVEX_ERR_VERIFY",
    c"RYVEX_ERR_INTERP",
    c"RYVEX_ERR_CODEGEN",
    c"RYVEX_ERR_JIT",
    c"RYVEX_ERR_UNSUPPORTED",
    c"RYVEX_ERR_PANIC",
];

/// A failed call: its status and its message.
#[derive(Debug)]
pub(crate) struct Fail {
    pub status: Status,
    pub message: String,
}

pub(crate) type Res<T = ()> = Result<T, Fail>;

pub(crate) fn fail<T>(status: Status, message: impl Into<String>) -> Res<T> {
    Err(Fail { status, message: message.into() })
}

pub(crate) fn invalid<T>(message: impl Into<String>) -> Res<T> {
    fail(RYVEX_ERR_INVALID, message)
}

/// Turns an error of RYVEX into a failure with `status`.
pub(crate) fn with<E: std::fmt::Display>(status: Status) -> impl FnOnce(E) -> Fail {
    move |e| Fail { status, message: e.to_string() }
}

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

pub(crate) fn set_last_error(message: &str) {
    let c = CString::new(message.replace('\0', "\\0")).unwrap_or_default();
    // The thread may be ending, its locals already gone: the message is lost.
    let _ = LAST_ERROR.try_with(|e| *e.borrow_mut() = Some(c));
}

/// The last error of this thread, or null.
pub(crate) fn last_error() -> *const c_char {
    LAST_ERROR.try_with(|e| e.borrow().as_ref().map_or(std::ptr::null(), |c| c.as_ptr())).unwrap_or(std::ptr::null())
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Runs the body of an entry point: no panic leaves it, and a failure is
/// recorded as the last error of the thread.
pub(crate) fn guard(body: impl FnOnce() -> Res) -> Status {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => RYVEX_OK,
        Ok(Err(e)) => {
            set_last_error(&e.message);
            e.status
        }
        Err(payload) => {
            set_last_error(&format!("internal error in RYVEX: {}", panic_message(payload.as_ref())));
            RYVEX_ERR_PANIC
        }
    }
}

/// Runs the body of an entry point that returns nothing (the `*_free` ones).
pub(crate) fn guard_void(body: impl FnOnce()) {
    guard(|| {
        body();
        Ok(())
    });
}

fn null<T>(what: &str) -> Res<T> {
    fail(RYVEX_ERR_NULL, format!("{what} is NULL"))
}

/// Fails when a pointer the call needs is null.
pub(crate) fn required<T>(p: *const T, what: &str) -> Res {
    if p.is_null() { null(what) } else { Ok(()) }
}

/// The object `p` points to.
///
/// # Safety
/// `p` is null or points to a live `T` that nothing else uses during the call.
pub(crate) unsafe fn object_mut<'a, T>(p: *mut T, what: &str) -> Res<&'a mut T> {
    // SAFETY: null is checked by as_mut; otherwise the caller guarantees `p` is valid.
    match unsafe { p.as_mut() } {
        Some(r) => Ok(r),
        None => null(what),
    }
}

/// The object `p` points to, read only.
///
/// # Safety
/// `p` is null or points to a live `T` that nothing changes during the call.
pub(crate) unsafe fn object<'a, T>(p: *const T, what: &str) -> Res<&'a T> {
    // SAFETY: null is checked by as_ref; otherwise the caller guarantees `p` is valid.
    match unsafe { p.as_ref() } {
        Some(r) => Ok(r),
        None => null(what),
    }
}

/// A NUL-terminated UTF-8 string.
///
/// # Safety
/// `p` is null or points to a NUL-terminated string that lives during the call.
pub(crate) unsafe fn text<'a>(p: *const c_char, what: &str) -> Res<&'a str> {
    required(p, what)?;
    // SAFETY: `p` is not null, and the caller guarantees it is NUL-terminated.
    let c = unsafe { CStr::from_ptr(p) };
    match c.to_str() {
        Ok(s) => Ok(s),
        Err(_) => invalid(format!("{what} is not UTF-8")),
    }
}

/// An array of `n` elements; null is allowed when `n` is 0.
///
/// # Safety
/// `p` is null or points to `n` initialized elements that live during the call.
pub(crate) unsafe fn array<'a, T>(p: *const T, n: usize, what: &str) -> Res<&'a [T]> {
    if n == 0 {
        return Ok(&[]);
    }
    required(p, what)?;
    // SAFETY: `p` is not null, and the caller guarantees `n` elements behind it.
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}

/// Writes an output parameter that the call needs.
///
/// # Safety
/// `p` is null or valid for writing a `T`.
pub(crate) unsafe fn put<T>(p: *mut T, value: T, what: &str) -> Res {
    required(p, what)?;
    // SAFETY: `p` is not null, and the caller guarantees it may be written.
    unsafe { p.write(value) };
    Ok(())
}

/// Writes an output parameter that may be null.
///
/// # Safety
/// `p` is null or valid for writing a `T`.
pub(crate) unsafe fn put_opt<T>(p: *mut T, value: T) {
    if !p.is_null() {
        // SAFETY: `p` is not null, and the caller guarantees it may be written.
        unsafe { p.write(value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_a_status() {
        let status = guard(|| panic!("broken on purpose"));
        assert_eq!(status, RYVEX_ERR_PANIC);
        // SAFETY: the last error is a NUL-terminated string kept by this thread.
        let message = unsafe { CStr::from_ptr(last_error()) }.to_str().unwrap();
        assert!(message.contains("broken on purpose"), "{message}");
    }

    #[test]
    fn a_failure_is_recorded() {
        assert_eq!(guard(|| invalid("no such thing")), RYVEX_ERR_INVALID);
        // SAFETY: as above.
        assert_eq!(unsafe { CStr::from_ptr(last_error()) }.to_str().unwrap(), "no such thing");
        assert_eq!(guard(|| Ok(())), RYVEX_OK);
    }

    #[test]
    fn errors_are_kept_per_thread() {
        guard(|| invalid("here"));
        std::thread::spawn(|| assert!(last_error().is_null())).join().unwrap();
    }
}
