//! Panics that unwind: caught by `catch_unwind`, with destructors on the
//! way, payloads of several types, panics of the library itself. A library:
//! `unwind_main.rs` calls `ryvex_entry`.

use std::panic::{self, AssertUnwindSafe};

struct Noisy(&'static str);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

#[derive(Debug)]
struct Custom {
    code: i32,
    text: String,
}

#[inline(never)]
fn deep(n: u32, fail: u32) -> u32 {
    let _guard = Noisy(if n % 2 == 0 { "even" } else { "odd" });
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

fn library_panics(which: u32) -> u32 {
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
                total = total.checked_add(u32::MAX / (10 - i)).expect("overflow");
            }
            total
        }
        _ => v.iter().sum(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ryvex_entry() -> i32 {
    panic::set_hook(Box::new(|_| {}));
    for fail in [9, 3, 0] {
        let r = panic::catch_unwind(|| deep(4, fail));
        println!("deep(4, {fail}): {}", describe(r));
    }
    println!("{}", describe(panic::catch_unwind(|| panic!("a literal"))));
    println!("{}", describe(panic::catch_unwind(|| panic::panic_any(Custom { code: 7, text: "payload".into() }))));
    println!("{}", describe(panic::catch_unwind(|| panic::panic_any(99u64))));
    for which in 0..6 {
        println!("library {which}: {}", describe(panic::catch_unwind(|| library_panics(which))));
    }
    // A panic caught, its payload thrown again, caught again.
    let outer = panic::catch_unwind(|| {
        let _n = Noisy("outer");
        let inner = panic::catch_unwind(|| {
            let _n = Noisy("inner");
            deep(2, 1)
        });
        match inner {
            Ok(v) => v,
            Err(p) => {
                println!("inner caught, again");
                panic::resume_unwind(p)
            }
        }
    });
    println!("outer: {}", describe(outer));
    // A value that counts what the closures did before they panicked.
    let mut done = Vec::new();
    for i in 0..5u32 {
        let r = panic::catch_unwind(AssertUnwindSafe(|| {
            done.push(i);
            if i % 2 == 1 {
                panic!("odd {i}");
            }
            i * 10
        }));
        done.push(r.unwrap_or(1000));
    }
    println!("{done:?}");
    done.len() as i32
}
