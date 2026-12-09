//! A panic caught by `catch_unwind`: the destructors of the frames it goes
//! through run in order, innermost first, and the payload arrives whole.
use std::panic::{self, AssertUnwindSafe};

struct Noisy(&'static str, u32);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {} {}", self.0, self.1);
    }
}

#[derive(Debug)]
struct Custom {
    code: i32,
    text: String,
}

#[inline(never)]
fn deep(n: u32, fail: u32) -> u32 {
    let _guard = Noisy(if n % 2 == 0 { "even" } else { "odd" }, n);
    if n == fail {
        panic!("failed at {n}");
    }
    if n == 0 { 0 } else { deep(n - 1, fail) + n }
}

fn describe(r: std::thread::Result<u32>) -> String {
    match r {
        Ok(v) => format!("ok {v}"),
        Err(payload) => {
            if let Some(s) = payload.downcast_ref::<&str>() {
                format!("str {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("string {s}")
            } else if let Some(c) = payload.downcast_ref::<Custom>() {
                format!("custom {} {}", c.code, c.text)
            } else if let Some(n) = payload.downcast_ref::<u64>() {
                format!("u64 {n}")
            } else {
                "unknown".to_string()
            }
        }
    }
}

/// Values of several kinds alive when the panic passes: all are dropped,
/// the last declared first, and the fields of a structure in their order.
fn locals(fail: bool) -> u32 {
    struct Both {
        _a: Noisy,
        _b: Noisy,
    }
    let _first = Noisy("first", 1);
    let boxed = Box::new(Noisy("boxed", 2));
    let v = vec![Noisy("vec", 3), Noisy("vec", 4)];
    let _both = Both { _a: Noisy("field a", 5), _b: Noisy("field b", 6) };
    let moved = Noisy("moved", 7);
    let keep = Some(Noisy("option", 8));
    drop(moved);
    if fail {
        let _inner = Noisy("inner", 9);
        panic!("locals");
    }
    v.len() as u32 + boxed.1 + keep.map_or(0, |k| k.1)
}

/// The panics of the library itself: bounds, `unwrap`, `expect`, division,
/// overflow.
fn library(which: u32) -> u32 {
    let v = vec![1u32, 2, 3];
    let none: Option<u32> = None;
    let text = "12x";
    match which {
        0 => v[which as usize + 7],
        1 => none.unwrap(),
        2 => text.parse::<u32>().expect("a number"),
        3 => v.iter().map(|&x| 10 / (x - which + 2)).sum(),
        4 => {
            let mut total = 0u32;
            for i in 0..10u32 {
                total += u32::MAX / (10 - i);
            }
            total
        }
        _ => v.iter().sum(),
    }
}

fn main() {
    // The messages of the panics that are caught are not the subject here.
    panic::set_hook(Box::new(|_| {}));
    for fail in [9, 3, 0] {
        let r = panic::catch_unwind(|| deep(4, fail));
        println!("deep(4, {fail}): {}", describe(r));
    }
    println!("{}", describe(panic::catch_unwind(|| panic!("a literal"))));
    println!("{}", describe(panic::catch_unwind(|| panic::panic_any(Custom { code: 7, text: "payload".into() }))));
    println!("{}", describe(panic::catch_unwind(|| panic::panic_any(99u64))));
    for fail in [false, true] {
        println!("locals({fail}): {}", describe(panic::catch_unwind(|| locals(fail))));
    }
    for which in 0..6 {
        println!("library {which}: {}", describe(panic::catch_unwind(|| library(which))));
    }
    // What the closure changed before it panicked stays changed.
    let mut log = vec![];
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        for i in 0..10 {
            log.push(i);
            assert!(i < 4, "too far: {i}");
        }
    }));
    println!("log {log:?}, caught {}", r.is_err());
    // A hook sees the message and the place of the panic.
    panic::set_hook(Box::new(|info| {
        let place = info.location().map(|l| l.line() > 0);
        println!("hook: {:?} {place:?}", info.payload().downcast_ref::<&str>());
    }));
    println!("{}", describe(panic::catch_unwind(|| panic!("for the hook"))));
    let _ = panic::take_hook();
    println!("done");
}
