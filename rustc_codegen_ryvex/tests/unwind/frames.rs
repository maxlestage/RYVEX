//! A panic that crosses frames of several kinds before it is caught:
//! functions and closures of this crate, generic code of the standard
//! library compiled here, and code the standard library ships compiled
//! (formatting, sorting, `Once`, trait objects called from it).
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Mutex, Once};

struct Trace(&'static str);

impl Drop for Trace {
    fn drop(&mut self) {
        println!("leave {}", self.0);
    }
}

struct Picky(u32);

impl fmt::Display for Picky {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _t = Trace("fmt");
        if self.0 == 3 {
            panic!("cannot show 3");
        }
        write!(f, "<{}>", self.0)
    }
}

trait Step {
    fn run(&self, depth: u32) -> u32;
}

struct Down;
struct Fail(String);

impl Step for Down {
    fn run(&self, depth: u32) -> u32 {
        let _t = Trace("down");
        let next: Box<dyn Step> = if depth == 0 { Box::new(Fail("the bottom".into())) } else { Box::new(Down) };
        next.run(depth.saturating_sub(1)) + 1
    }
}

impl Step for Fail {
    fn run(&self, _: u32) -> u32 {
        let _t = Trace("fail");
        panic!("{}", self.0)
    }
}

#[inline(never)]
fn extern_frame(f: extern "C-unwind" fn(u32) -> u32, x: u32) -> u32 {
    let _t = Trace("extern");
    f(x)
}

extern "C-unwind" fn may_unwind(x: u32) -> u32 {
    let _t = Trace("C-unwind");
    if x > 2 {
        panic!("through C-unwind");
    }
    x
}

fn message(r: std::thread::Result<String>) -> String {
    match r {
        Ok(s) => format!("ok {s}"),
        Err(p) => match (p.downcast_ref::<&str>(), p.downcast_ref::<String>()) {
            (Some(s), _) => format!("caught {s}"),
            (_, Some(s)) => format!("caught {s}"),
            _ => "caught ?".to_string(),
        },
    }
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    // Through the formatting machinery.
    for n in [1, 3] {
        println!("{}", message(panic::catch_unwind(|| format!("{} and {:>6}", Picky(n - 1), Picky(n)))));
    }
    // Through iterator adapters and closures.
    let r = panic::catch_unwind(|| {
        let _t = Trace("iter");
        (0..10u32)
            .filter(|x| x % 2 == 1)
            .map(|x| {
                let _t = Trace("map");
                if x == 5 { panic!("five") } else { x * 2 }
            })
            .fold(String::new(), |acc, x| acc + &x.to_string())
    });
    println!("{}", message(r));
    // Through a sort: the comparison panics in the middle.
    let mut v: Vec<u32> = (0..50).map(|i| (i * 37) % 50).collect();
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut calls = 0;
        v.sort_by(|a, b| {
            calls += 1;
            if calls == 40 {
                panic!("comparison {calls}");
            }
            a.cmp(b)
        });
        String::new()
    }));
    v.sort();
    println!("{} {}", message(r), v.iter().sum::<u32>());
    // Through trait objects.
    println!("{}", message(panic::catch_unwind(|| Down.run(3).to_string())));
    // Through `Once`: it is poisoned, not completed.
    static ONCE: Once = Once::new();
    let r = panic::catch_unwind(|| {
        ONCE.call_once(|| {
            let _t = Trace("once");
            panic!("in call_once")
        });
        String::new()
    });
    println!("{} completed {}", message(r), ONCE.is_completed());
    // A mutex held while the panic passes is poisoned, a `RefCell` borrow
    // is given back.
    let m = Mutex::new(1);
    let cell = RefCell::new(BTreeMap::new());
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut g = m.lock().unwrap();
        let mut map = cell.borrow_mut();
        *g += 1;
        map.insert("k", *g);
        let missing: Option<&u32> = map.get("absent");
        missing.expect("no such key").to_string()
    }));
    println!("{} poisoned {} map {:?}", message(r), m.is_poisoned(), cell.borrow());
    // Through a function of another convention that may unwind.
    for x in [1, 7] {
        println!("{}", message(panic::catch_unwind(|| extern_frame(may_unwind, x).to_string())));
    }
    // `Result` code next to all this goes its usual way.
    let parsed: Vec<Result<i32, String>> =
        ["1", "x", "30"].iter().map(|s| s.parse::<i32>().map_err(|e| e.to_string())).collect();
    println!("{parsed:?}");
    let total: Result<i32, std::num::ParseIntError> = ["4", "5", "six"].iter().map(|s| s.parse::<i32>()).sum();
    println!("{}", total.is_err());
}
