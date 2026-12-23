// Rust for the triples of Microsoft: its panics unwind with the exceptions
// of C++, each value dropped in a cleanup, stopped by `catch_unwind`.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind};

struct Trace(&'static str, u32);
impl Drop for Trace {
    fn drop(&mut self) {
        println!("drop {} {} {}", self.0, self.1, std::thread::panicking());
    }
}

#[inline(never)]
fn fails(k: u32) -> Result<u32, String> {
    let _t = Trace("fails", k);
    match k % 6 {
        1 => panic!("message {k}"),
        2 => Err(format!("error {k}")),
        3 => {
            let v: Vec<u32> = (0..k).collect();
            Ok(v[std::hint::black_box(k as usize)])
        }
        4 => panic_any(k * 100),
        5 => Ok(k / std::hint::black_box(0)),
        _ => Ok(k + 1),
    }
}

#[inline(never)]
fn middle(k: u32, names: &RefCell<Vec<String>>) -> Result<u32, String> {
    let _a = Trace("a", k);
    let text = format!("middle {k}");
    names.borrow_mut().push(text.clone());
    let boxed: Box<dyn Fn(u32) -> Result<u32, String>> = Box::new(move |x| {
        let _c = Trace("closure", x);
        Ok(fails(x)? + text.len() as u32)
    });
    let _b = Trace("b", k);
    let mut sum = 0;
    for i in 0..3 {
        let _turn = Trace("turn", i);
        sum += boxed(k + 6 * i)?;
    }
    Ok(sum)
}

fn what(e: Box<dyn std::any::Any + Send>) -> String {
    match e.downcast::<String>() {
        Ok(s) => *s,
        Err(e) => match e.downcast::<u32>() {
            Ok(n) => format!("number {n}"),
            Err(e) => e.downcast_ref::<&str>().map_or("other".to_string(), |s| s.to_string()),
        },
    }
}

/// The program: rustc makes a library of it, which the linker finds with its
/// start.
#[unsafe(no_mangle)]
pub extern "C" fn program() -> i32 {
    std::panic::set_hook(Box::new(|info| println!("hook at line {}", info.location().map_or(0, |l| l.line()))));
    let names = RefCell::new(vec![]);
    for k in 0..6 {
        match catch_unwind(AssertUnwindSafe(|| middle(k, &names))) {
            Ok(r) => println!("{k}: {r:?}"),
            Err(e) => println!("{k}: panic {}", what(e)),
        }
    }
    // A panic stopped, and sent on, in the drop of another.
    struct Nested;
    impl Drop for Nested {
        fn drop(&mut self) {
            let r = catch_unwind(|| fails(1));
            println!("nested {}", what(r.unwrap_err()));
        }
    }
    let r = catch_unwind(|| {
        let _n = Nested;
        let r = catch_unwind(|| fails(4));
        let mut map = BTreeMap::new();
        map.insert(1, Trace("in a map", 1));
        resume_unwind(r.err().unwrap())
    });
    println!("{}", what(r.err().unwrap() as _));
    let joined = std::thread::spawn(|| {
        let _t = Trace("thread", 0);
        fails(5).unwrap()
    })
    .join();
    println!("{}", what(joined.unwrap_err()));
    println!("{:?}", names.borrow());
    0
}
