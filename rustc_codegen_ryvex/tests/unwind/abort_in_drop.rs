//! A destructor that panics while another panic unwinds: the program
//! aborts (SIGABRT), after the destructors that ran before it.
struct Noisy(&'static str);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

struct Bomb;

impl Drop for Bomb {
    fn drop(&mut self) {
        println!("the bomb goes off");
        panic!("second panic, in a destructor");
    }
}

fn main() {
    let r = std::panic::catch_unwind(|| {
        let _never = Noisy("not reached");
        let _bomb = Bomb;
        let _first = Noisy("first");
        panic!("first panic");
    });
    println!("not reached either: {}", r.is_err());
}
