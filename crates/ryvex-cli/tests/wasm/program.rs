// A program of Rust with its standard library, whose crate alone RYVEX
// compiles.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
#[derive(Debug, Clone, PartialEq, PartialOrd)]
enum Shape {
    Circle(f64),
    Rect { w: f64, h: f64 },
    Named(String, Box<Shape>),
    None,
}
trait Area {
    fn area(&self) -> f64;
    fn name(&self) -> String {
        "shape".into()
    }
}
impl Area for Shape {
    fn area(&self) -> f64 {
        match self {
            Shape::Circle(r) => std::f64::consts::PI * r * r,
            Shape::Rect { w, h } => w * h,
            Shape::Named(_, s) => s.area(),
            Shape::None => 0.0,
        }
    }
}
struct Sq(u32);
impl Area for Sq {
    fn area(&self) -> f64 {
        (self.0 * self.0) as f64
    }
    fn name(&self) -> String {
        format!("sq{}", self.0)
    }
}
struct D(&'static str);
impl Drop for D {
    fn drop(&mut self) {
        println!("drop {}", self.0)
    }
}
fn words(s: &str) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for w in s.split_whitespace() {
        *m.entry(w.to_lowercase()).or_insert(0) += 1
    }
    m
}
fn u128s(a: u128, b: u128) -> (u128, u128, i128, u32) {
    (a.wrapping_mul(b), a / b, (a as i128).wrapping_neg() % 1000, a.leading_zeros())
}
fn sieve(n: usize) -> usize {
    let mut v = vec![true; n];
    let mut c = 0;
    for i in 2..n {
        if v[i] {
            c += 1;
            let mut j = i.saturating_mul(i);
            while j < n {
                v[j] = false;
                j += i
            }
        }
    }
    c
}
#[repr(align(64))]
struct Al([u8; 65]);
fn parse(s: &str) -> Result<i64, Box<dyn std::error::Error>> {
    let n: i64 = s.trim().parse()?;
    if n < 0 {
        return Err("negative".into());
    }
    Ok(n.checked_mul(3).ok_or("overflow")?)
}
static mut COUNT: u64 = 0;
thread_local!(static TL: std::cell::RefCell<Vec<i32>> = const { std::cell::RefCell::new(vec![]) });
fn main() {
    let _d = D("last");
    let shapes = vec![
        Shape::Circle(1.5),
        Shape::Rect { w: 2.0, h: 3.5 },
        Shape::Named("n".into(), Box::new(Shape::Circle(0.5))),
        Shape::None,
    ];
    println!("{shapes:?} {:.4}", shapes.iter().map(|s| s.area()).sum::<f64>());
    let dynamic: Vec<Box<dyn Area>> = vec![Box::new(Sq(7)), Box::new(shapes[1].clone())];
    for d in &dynamic {
        println!("{} {}", d.name(), d.area())
    }
    println!("{:?}", words("the quick The lazy the dog Quick"));
    println!("{:?}", u128s(0x1234_5678_9abc_def0_1122_3344, 0xffff_ffff_ffff));
    println!("{}", sieve(200000));
    let h: HashMap<i32, String> = (0..1000).map(|i| (i, format!("{i:03x}"))).collect();
    let mut k: Vec<_> = h.values().filter(|s| s.ends_with('f')).collect();
    k.sort();
    println!("{} {:?}", k.len(), &k[..5]);
    let s: HashSet<char> = "hello wörld".chars().collect();
    println!("{}", s.len());
    for x in ["12", " 7 ", "x", "-4", "9223372036854775807"] {
        match parse(x) {
            Ok(n) => println!("ok {n}"),
            Err(e) => println!("err {e}"),
        }
    }
    let mut out = String::new();
    for i in 0..5 {
        write!(out, "{:>5}|{:<4}|{:^6}|{:+.3e};", i * 1000, i, "ab", i as f32 / 3.0).unwrap()
    }
    println!("{out}");
    let al = Al([3; 65]);
    println!("{} {}", &al as *const _ as usize % 64, al.0.iter().map(|&x| x as u32).sum::<u32>());
    unsafe {
        COUNT += 5;
        println!("{}", *&raw const COUNT)
    }
    TL.with(|t| t.borrow_mut().extend([3, 1, 2]));
    TL.with(|t| {
        let mut v = t.borrow().clone();
        v.sort_by(|a, b| b.cmp(a));
        println!("{v:?}")
    });
    let mut data: Vec<(u32, f32)> =
        (0..500u32).map(|i| (i.wrapping_mul(2654435761u32) >> 20, (i as f32).sin())).collect();
    data.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());
    println!("{:?} {:?}", data[0], data[499]);
    println!("{} {} {}", 1e300f64 as i32, f32::NAN as u8, -5i8 as u32);
    println!("{:?}", std::env::args().skip(1).collect::<Vec<_>>());
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).unwrap();
    std::io::stdout().write_all(text.to_uppercase().as_bytes()).unwrap();
    let f = std::fs::read_to_string("program.rs").map(|s| s.lines().count());
    println!("{f:?} {:?}", std::fs::read("nothing").map_err(|e| e.kind()));
    println!("{:?}", "a,b,,c".split(',').map(str::len).collect::<Vec<_>>());
    let r: u32 = (1..=10).rev().step_by(3).fold(0, |a, b| a.wrapping_mul(7) + b);
    println!("{r}");
    std::process::exit(if r > 5 {
        drop(_d);
        3
    } else {
        0
    })
}
