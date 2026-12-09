//! A panic nothing catches: the destructors run, the message goes to
//! standard error and the exit status is 101.
use std::fmt;

struct Noisy(&'static str);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

#[derive(Debug)]
enum Failure {
    Missing(&'static str),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Missing(what) => write!(f, "{what} is missing"),
        }
    }
}

fn find(key: &'static str) -> Result<u32, Failure> {
    if key == "answer" { Ok(42) } else { Err(Failure::Missing(key)) }
}

fn main() {
    let _outer = Noisy("outer");
    println!("{}", find("answer").unwrap());
    let _inner = Noisy("inner");
    println!("{}", find("question").unwrap());
    println!("not reached");
}
