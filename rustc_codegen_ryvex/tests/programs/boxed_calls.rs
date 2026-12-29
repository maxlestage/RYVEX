//! Closures in boxes, called: those that are consumed by the call too, whose
//! value has no size known where it is made.
use std::hint::black_box;

struct Loud(&'static str);

impl Drop for Loud {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

fn run(f: Box<dyn FnOnce(i32) -> String>) -> String {
    f(4)
}

fn main() {
    let kept = Loud("kept");
    let once: Box<dyn FnOnce(i32) -> String> = Box::new(move |n| format!("{} {n}", kept.0));
    println!("{}", run(black_box(once)));
    // Not called: dropped with what it holds.
    let other = Loud("never called");
    drop(black_box(Box::new(move || other.0.len()) as Box<dyn FnOnce() -> usize>));
    let big = black_box([7u64; 40]);
    let mut all: Vec<Box<dyn FnOnce(u64, (u8, &str)) -> [u64; 3] + Send>> = vec![];
    for i in 0..3u64 {
        all.push(Box::new(move |a, (b, s)| [big[i as usize] * i, a + b as u64, s.len() as u64 + big.len() as u64]));
    }
    all.push(Box::new(|a, _| [a; 3]));
    println!("{:?}", all.into_iter().map(|f| f(10, (2, "four"))).collect::<Vec<_>>());
    let mut count = 0;
    {
        let mut more: Box<dyn FnMut(i32) -> i32> = Box::new(|by| {
            count += by;
            count
        });
        println!("{} {}", more(2), more(3));
    }
    let share: std::rc::Rc<dyn Fn(&str) -> usize> = std::rc::Rc::new(move |s| s.len() + count as usize);
    println!("{} {}", share("ab"), share.clone()("abc"));
    let plain: Box<dyn FnOnce()> = Box::new(|| println!("nothing held"));
    plain();
}
