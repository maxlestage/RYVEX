//! The Rust side of `panics.ry-ir`: `catch_unwind` around the code of
//! RYVEX, a function that panics for an odd number, and what the landing
//! block of RYVEX reports.

unsafe extern "C-unwind" {
    fn ryvex_outer(n: i64) -> i64;
}

#[unsafe(no_mangle)]
pub extern "C-unwind" fn rust_maybe_panic(n: i64) -> i64 {
    if n % 2 == 1 {
        panic!("odd: {n}");
    }
    3 * n
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_report(a: i64, b: i64, c: f64) {
    println!("cleanup: {a} {b} {c}");
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        println!("panic: {}", info.payload().downcast_ref::<String>().map_or("?", |s| s.as_str()));
    }));
    for n in 0..5 {
        match std::panic::catch_unwind(|| unsafe { ryvex_outer(n) }) {
            Ok(r) => println!("{n}: {r}"),
            Err(_) => println!("{n}: caught"),
        }
    }
}
