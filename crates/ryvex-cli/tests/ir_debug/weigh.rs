struct Pair { low: i32, high: u8 }
#[inline(never)]
fn weigh(p: &Pair, n: i64) -> i64 {
    let twice = n * 2;
    let shape = if n > 3 { Some(p.low) } else { None };
    twice + shape.unwrap_or(0) as i64 + p.high as i64
}
fn main() {
    let pair = Pair { low: 7, high: 200 };
    println!("{}", weigh(&pair, 5));
}
