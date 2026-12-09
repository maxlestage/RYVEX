//! Catches inside catches, a panic thrown again with `resume_unwind`, and a
//! panic raised by a destructor that runs normally.
use std::any::Any;
use std::panic::{self, AssertUnwindSafe};

struct Guard(&'static str);

impl Drop for Guard {
    fn drop(&mut self) {
        println!("guard {}", self.0);
    }
}

fn text(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "?".to_string()
    }
}

fn level(n: u32) -> u32 {
    let _g = Guard("level");
    let r = panic::catch_unwind(|| {
        let _g = Guard("inner");
        if n == 0 {
            panic!("bottom");
        }
        level(n - 1) + 1
    });
    match r {
        Ok(v) => v,
        Err(payload) => {
            println!("level {n} caught {}", text(&*payload));
            if n < 2 {
                // Thrown again, as it was.
                panic::resume_unwind(payload);
            }
            100
        }
    }
}

/// A catch in a destructor that runs because of another panic.
struct Recovering;

impl Drop for Recovering {
    fn drop(&mut self) {
        let r = panic::catch_unwind(|| {
            let _g = Guard("in drop");
            panic!("second, in a destructor");
        });
        println!("destructor caught {}, panicking {}", text(&*r.unwrap_err()), std::thread::panicking());
    }
}

struct Bomb(bool);

impl Drop for Bomb {
    fn drop(&mut self) {
        if self.0 {
            panic!("bomb");
        }
        println!("bomb defused");
    }
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    println!("level: {}", level(3));
    let r = panic::catch_unwind(|| {
        let _r = Recovering;
        let _g = Guard("outer");
        panic!("first");
    });
    println!("outer caught {}", text(&*r.unwrap_err()));
    // A destructor that panics when nothing else is unwinding.
    for armed in [false, true] {
        let r = panic::catch_unwind(|| {
            let _g = Guard("before the bomb");
            let _b = Bomb(armed);
            let _h = Guard("after the bomb");
            1
        });
        println!("bomb {armed}: {:?}", r.map_err(|p| text(&*p)));
    }
    // A payload that is not a message, sent twice through the frames.
    let r = panic::catch_unwind(|| {
        let r = panic::catch_unwind(|| panic::resume_unwind(Box::new(vec![1u8, 2, 3])));
        let payload = r.unwrap_err();
        println!("inner has {:?}", payload.downcast_ref::<Vec<u8>>());
        let _g = Guard("between");
        panic::resume_unwind(payload)
    });
    println!("outer has {:?}", r.unwrap_err().downcast_ref::<Vec<u8>>());
    let mut count = 0;
    for i in 0..1000u32 {
        let r = panic::catch_unwind(AssertUnwindSafe(|| {
            if i % 3 == 0 {
                panic!("{i}");
            }
            count += 1;
        }));
        if let Err(p) = r {
            count += text(&*p).len();
        }
    }
    println!("count {count}");
}
