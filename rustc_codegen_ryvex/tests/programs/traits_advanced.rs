//! Associated types and constants, const generics, iterator
//! implementations, operator overloading, default methods, `dyn Any`,
//! generic dispatch through trait objects with generics inside.
use std::any::Any;
use std::fmt::{self, Debug, Display};
use std::ops::{Index, Mul, Neg};

trait Animal {
    const LEGS: u32;
    fn name(&self) -> String;
    fn describe(&self) -> String {
        format!("{} with {} legs", self.name(), Self::LEGS)
    }
}

struct Dog;
struct Bird {
    species: &'static str,
}

impl Animal for Dog {
    const LEGS: u32 = 4;
    fn name(&self) -> String {
        "dog".into()
    }
}

impl Animal for Bird {
    const LEGS: u32 = 2;
    fn name(&self) -> String {
        format!("bird ({})", self.species)
    }
    fn describe(&self) -> String {
        format!("a flying {}", self.name())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Matrix<const N: usize> {
    m: [[i64; N]; N],
}

impl<const N: usize> Matrix<N> {
    fn identity() -> Self {
        let mut m = [[0; N]; N];
        for (i, row) in m.iter_mut().enumerate() {
            row[i] = 1;
        }
        Matrix { m }
    }
}

impl<const N: usize> Mul for Matrix<N> {
    type Output = Self;
    fn mul(self, o: Self) -> Self {
        let mut m = [[0; N]; N];
        for i in 0..N {
            for j in 0..N {
                for k in 0..N {
                    m[i][j] += self.m[i][k] * o.m[k][j];
                }
            }
        }
        Matrix { m }
    }
}

impl<const N: usize> Neg for Matrix<N> {
    type Output = Self;
    fn neg(self) -> Self {
        Matrix { m: self.m.map(|r| r.map(|x| -x)) }
    }
}

impl<const N: usize> Index<(usize, usize)> for Matrix<N> {
    type Output = i64;
    fn index(&self, (i, j): (usize, usize)) -> &i64 {
        &self.m[i][j]
    }
}

fn mat_pow<const N: usize>(mut b: Matrix<N>, mut e: u32) -> Matrix<N> {
    let mut r = Matrix::identity();
    while e > 0 {
        if e & 1 == 1 {
            r = r * b;
        }
        b = b * b;
        e >>= 1;
    }
    r
}

struct Fib {
    a: u64,
    b: u64,
}

impl Iterator for Fib {
    type Item = u64;
    fn next(&mut self) -> Option<u64> {
        let r = self.a;
        self.a = self.b;
        self.b += r;
        Some(r)
    }
}

struct Wrapper<T>(Vec<T>);

impl<T: Display> Display for Wrapper<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[")?;
        for (i, x) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, "; ")?;
            }
            write!(f, "{x}")?;
        }
        write!(f, "]")
    }
}

fn inspect(v: &dyn Any) -> String {
    if let Some(i) = v.downcast_ref::<i32>() {
        format!("i32 {i}")
    } else if let Some(s) = v.downcast_ref::<String>() {
        format!("string {s:?}")
    } else {
        "unknown".to_string()
    }
}

trait Visitor {
    fn visit(&mut self, n: &dyn Debug);
}

struct Collect(Vec<String>);

impl Visitor for Collect {
    fn visit(&mut self, n: &dyn Debug) {
        self.0.push(format!("{n:?}"));
    }
}

fn walk<T: Debug>(items: &[T], v: &mut dyn Visitor) {
    for i in items {
        v.visit(i);
    }
}

fn main() {
    println!("{} / {}", Dog.describe(), Bird { species: "owl" }.describe());
    let f = Matrix::<2> { m: [[1, 1], [1, 0]] };
    let p = mat_pow(f, 50);
    println!("fib50 via matrix = {} {}", p[(0, 1)], (-p)[(1, 1)]);
    println!("{:?}", Matrix::<3>::identity() == mat_pow(Matrix::<3>::identity(), 7));
    let fibs: Vec<u64> = Fib { a: 0, b: 1 }.skip(10).step_by(5).take(4).collect();
    println!("{:?}", fibs);
    let even_sum: u64 = Fib { a: 0, b: 1 }.take_while(|&x| x < 4_000_000).filter(|x| x % 2 == 0).sum();
    println!("{even_sum}");
    println!("{} {}", Wrapper(vec![1.5, 2.25]), Wrapper(vec!["a", "b", "c"]));
    let things: Vec<Box<dyn Any>> = vec![Box::new(5i32), Box::new(String::from("hi")), Box::new(1.0f32)];
    for t in &things {
        println!("{}", inspect(t.as_ref()));
    }
    let mut c = Collect(vec![]);
    walk(&[Some(1), None], &mut c);
    walk(&["x"], &mut c);
    println!("{:?}", c.0);
    println!("{:#?}", (1, [2, 3]));
}
