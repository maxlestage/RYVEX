//! Structs, tuples, enums with data, niche layouts, matching, slices
//! patterns and `impl Trait for` standard traits.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct Person {
    name: String,
    age: u8,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Push(i64),
    Add,
    Mul,
    Neg,
    Dup,
    Jz(usize),
    Halt,
}

#[derive(Debug)]
enum Expr {
    Num(f64),
    Bin(Box<Expr>, char, Box<Expr>),
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Expr::Num(n) => write!(f, "{n}"),
            Expr::Bin(a, op, b) => write!(f, "({a} {op} {b})"),
        }
    }
}

fn eval(e: &Expr) -> f64 {
    match e {
        Expr::Num(n) => *n,
        Expr::Bin(a, '+', b) => eval(a) + eval(b),
        Expr::Bin(a, '*', b) => eval(a) * eval(b),
        Expr::Bin(a, _, b) => eval(a) - eval(b),
    }
}

fn run(prog: &[Op]) -> Vec<i64> {
    let mut stack = vec![];
    let mut pc = 0;
    loop {
        let op = prog[pc];
        pc += 1;
        match op {
            Op::Push(v) => stack.push(v),
            Op::Add => {
                let (a, b) = (stack.pop().unwrap(), stack.pop().unwrap());
                stack.push(a + b)
            }
            Op::Mul => {
                let (a, b) = (stack.pop().unwrap(), stack.pop().unwrap());
                stack.push(a * b)
            }
            Op::Neg => {
                let a = stack.pop().unwrap();
                stack.push(-a)
            }
            Op::Dup => stack.push(*stack.last().unwrap()),
            Op::Jz(t) => {
                if *stack.last().unwrap() == 0 {
                    pc = t;
                }
            }
            Op::Halt => return stack,
        }
    }
}

fn classify(xs: &[i32]) -> &'static str {
    match xs {
        [] => "empty",
        [_] => "one",
        [first, .., last] if first == last => "same ends",
        [_, rest @ ..] if rest.len() > 3 => "long",
        _ => "other",
    }
}

fn main() {
    let mut people = vec![
        Person { name: "Zoe".into(), age: 30 },
        Person { name: "Adam".into(), age: 41 },
        Person { name: "Adam".into(), age: 25 },
        Person::default(),
    ];
    people.sort();
    println!("{:?}", people);
    println!("{}", people.contains(&Person { name: "Zoe".into(), age: 30 }));
    let prog = [Op::Push(6), Op::Push(7), Op::Mul, Op::Dup, Op::Neg, Op::Add, Op::Jz(8), Op::Push(1), Op::Halt];
    println!("{:?}", run(&prog));
    println!("{:?} {}", prog[0], prog[1] == Op::Add);
    let e = Expr::Bin(Box::new(Expr::Num(2.0)), '*', Box::new(Expr::Bin(Box::new(Expr::Num(3.5)), '+', Box::new(Expr::Num(1.0)))));
    println!("{e} = {}", eval(&e));
    for xs in [&[][..], &[1], &[4, 5, 4], &[1, 2, 3, 4, 5], &[1, 2]] {
        print!("{} ", classify(xs));
    }
    println!();
    let t = (1u8, -2i16, 3.5f32, 'x', "s", (true, ()));
    println!("{:?}", t);
    let o: Option<Option<bool>> = Some(None);
    let n: Option<&u32> = None;
    let c: Option<char> = Some('q');
    println!("{:?} {:?} {:?} {}", o, n, c, std::mem::size_of::<Option<Option<bool>>>());
    let r: Result<(), Box<str>> = Err("bad".into());
    println!("{:?}", r);
    let ord = 3.cmp(&5);
    println!("{:?} {:?}", ord, "b".partial_cmp("a"));
    let x = 17;
    let kind = match x {
        0 => "zero",
        1..=9 => "digit",
        10 | 20 | 30 => "round",
        n if n % 2 == 1 => "odd",
        _ => "even",
    };
    println!("{kind}");
}
