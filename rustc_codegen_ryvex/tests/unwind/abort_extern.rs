//! A panic that reaches the edge of an `extern "C"` function cannot go
//! further: the program aborts (SIGABRT), after the destructors inside.
struct Noisy(&'static str);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

#[inline(never)]
fn inner(x: u32) -> u32 {
    let _n = Noisy("inner");
    if x > 1 {
        panic!("x is {x}");
    }
    x
}

extern "C" fn callback(x: u32) -> u32 {
    let _n = Noisy("callback");
    inner(x) + 1
}

fn main() {
    println!("{}", callback(1));
    let r = std::panic::catch_unwind(|| callback(std::env::args().count() as u32 + 1));
    println!("not reached: {}", r.is_err());
}
