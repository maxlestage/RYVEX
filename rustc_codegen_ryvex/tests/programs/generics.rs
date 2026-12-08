//! Generic functions, structs and traits.
use std::collections::BTreeMap;
use std::fmt::Display;
use std::ops::Add;

#[derive(Debug, Clone, Copy, PartialEq)]
struct V2<T> {
    x: T,
    y: T,
}

impl<T: Add<Output = T>> Add for V2<T> {
    type Output = V2<T>;
    fn add(self, o: Self) -> Self {
        V2 { x: self.x + o.x, y: self.y + o.y }
    }
}

fn largest<T: PartialOrd + Copy>(xs: &[T]) -> T {
    let mut m = xs[0];
    for &x in xs {
        if x > m {
            m = x;
        }
    }
    m
}

struct Stack<T> {
    items: Vec<T>,
}

impl<T: Display> Stack<T> {
    fn new() -> Self {
        Stack { items: Vec::new() }
    }
    fn push(&mut self, t: T) {
        self.items.push(t);
    }
    fn pop(&mut self) -> Option<T> {
        self.items.pop()
    }
    fn show(&self) -> String {
        self.items.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")
    }
}

trait Describe {
    fn describe(&self) -> String;
}

impl<T: std::fmt::Debug> Describe for Option<T> {
    fn describe(&self) -> String {
        match self {
            Some(v) => format!("just {:?}", v),
            None => "nothing".to_string(),
        }
    }
}

fn apply<F: Fn(u32) -> u32>(f: F, times: usize, start: u32) -> u32 {
    (0..times).fold(start, |acc, _| f(acc))
}

fn main() {
    let a = V2 { x: 1, y: 2 } + V2 { x: 10, y: 20 };
    let b = V2 { x: 1.5, y: 2.5 } + V2 { x: 0.25, y: 0.25 };
    println!("{:?} {:?} {}", a, b, a == V2 { x: 11, y: 22 });
    println!("{} {} {}", largest(&[3, 9, 2]), largest(&[1.5, -2.0]), largest(&['q', 'z', 'a']));
    let mut s = Stack::new();
    for i in 1..=4 {
        s.push(i * 11);
    }
    println!("{:?} [{}]", s.pop(), s.show());
    let mut st: Stack<String> = Stack::new();
    st.push("x".into());
    st.push("y".into());
    println!("[{}]", st.show());
    println!("{} {}", Some(3u8).describe(), None::<String>.describe());
    println!("{}", apply(|x| x * 3 + 1, 5, 1));
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for c in "hello world".chars().filter(|c| c.is_alphabetic()) {
        *counts.entry(c).or_insert(0) += 1;
    }
    println!("{:?}", counts);
}
