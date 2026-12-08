//! String building and integer formatting.
use std::fmt::Write;

fn main() {
    let mut s = String::new();
    for i in -3i32..=3 {
        write!(s, "{} ", i).unwrap();
    }
    println!("[{}]", s.trim_end());
    println!("{:5}|{:<5}|{:^5}|{:>5}|", 42, 42, 42, 42);
    println!("{:05} {:+} {:x} {:X} {:o} {:b} {:#x}", 42, 42, 255, 255, 8, 5, 255);
    println!("{} {} {}", u64::MAX, i64::MIN, i8::MIN);
    println!("{} {}", u128::MAX, i128::MIN);
    let name = String::from("RYVEX");
    let greeting = format!("Hello, {name}! len={}", name.len());
    println!("{greeting}");
    let upper: String = "mixed Case".chars().map(|c| c.to_ascii_uppercase()).collect();
    println!("{upper}");
    let parts: Vec<&str> = "a,b,,c".split(',').collect();
    println!("{:?}", parts);
    let n: i32 = "-1234".parse().unwrap();
    println!("parsed {} doubled {}", n, n * 2);
    let joined = ["x", "y", "z"].join("-");
    println!("{joined} {}", joined.replace("-", "+"));
    let c = 'é';
    println!("{c} {} {:?}", c as u32, "tab\there");
    println!("{:.3} {:e} {}", 3.14159f64, 1234.5f64, 0.1f32 + 0.2f32);
}
