// Read by tests/debug.sh: what a debugger and a backtrace say of it. The
// lines that the script names are marked.
use std::collections::HashMap;
use std::fmt::Debug;

#[derive(Debug, Clone)]
pub struct Point {
    pub x: i32,
    y: f64,
}

#[derive(Debug)]
pub enum Shape {
    Circle(Point, f32),
    Square { corner: Point, side: u8 },
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Color {
    Red,
    Green = 7,
    Blue,
}

pub static COUNTER: u32 = 42;

impl Shape {
    pub fn area(&self, scale: f64) -> f64 {
        let area = match self {
            Shape::Circle(p, r) => {
                let q = *r as f64;
                q * q * 3.0 + p.y // in area
            }
            Shape::Square { side, .. } => *side as f64 * *side as f64,
            Shape::Nothing => 0.0,
        };
        area * scale
    }
}

#[inline(never)]
fn stop(n: usize) {
    std::hint::black_box(n);
}

fn generic<T: Debug>(value: T, words: &[&str]) -> usize {
    let mut total = 0usize;
    for (i, w) in words.iter().enumerate() {
        let text = format!("{w}-{i}-{value:?}");
        total += text.len(); // in generic
    }
    stop(total);
    total
}

#[inline(always)]
fn checked(of: &[u32], at: usize) -> u32 {
    of[at]
}

#[inline(never)]
fn outer(of: &[u32], at: usize) -> u32 {
    let first = checked(of, 0);
    first + checked(of, at)
}

fn main() {
    let shape = Shape::Circle(Point { x: 3, y: 2.5 }, 1.5);
    let square = Shape::Square { corner: Point { x: 1, y: 1.0 }, side: 9 };
    let none = Shape::Nothing;
    let color = Color::Green;
    let missing: Option<&Point> = None;
    let boxed: Option<Box<i32>> = Some(Box::new(77));
    let numbers = vec![1u16, 2, 3];
    let name = String::from("hello");
    let triple = (1u8, 'x', true);
    let long = [10i64, 20, 30];
    let mut map = HashMap::new();
    map.insert("a", 1);
    let captured = numbers.len();
    let add = |k: usize| {
        let sum = k + captured;
        stop(sum); // in the closure
        sum
    };
    let area = shape.area(2.0) + square.area(1.0) + none.area(1.0);
    let n = generic(color, &["one", "two"]) + add(5);
    let dynamic: &dyn Debug = &shape;
    println!("{area} {n} {dynamic:?} {missing:?} {boxed:?} {numbers:?} {name}"); // in main
    println!("{triple:?} {long:?} {map:?} {square:?} {:?} {:?} {COUNTER}", Color::Red, Color::Blue);
    let at = std::env::args().count() + 5;
    println!("{}", outer(&[1, 2, 3], at));
}
