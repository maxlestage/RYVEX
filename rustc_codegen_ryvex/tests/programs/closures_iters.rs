//! Closures capturing by reference, by move and by mutable reference;
//! iterator adapters.
fn make_adder(n: i32) -> impl Fn(i32) -> i32 {
    move |x| x + n
}

fn make_counter() -> impl FnMut() -> u32 {
    let mut c = 0;
    move || {
        c += 1;
        c
    }
}

fn compose<A, B, C>(f: impl Fn(A) -> B, g: impl Fn(B) -> C) -> impl Fn(A) -> C {
    move |x| g(f(x))
}

fn main() {
    let add5 = make_adder(5);
    let mut counter = make_counter();
    println!("{} {} {} {}", add5(1), counter(), counter(), counter());
    let f = compose(|x: i32| x * 2, |y: i32| format!("<{y}>"));
    println!("{}", f(21));
    let mut total = 0;
    (1..=5).for_each(|x| total += x);
    println!("total {total}");
    let v: Vec<(usize, char)> = "abc".chars().enumerate().collect();
    println!("{:?}", v);
    let zipped: Vec<_> = [1, 2, 3].iter().zip(["a", "b", "c"]).map(|(n, s)| format!("{s}{n}")).collect();
    println!("{:?}", zipped);
    let chunks: Vec<Vec<u8>> = (0u8..10).collect::<Vec<_>>().chunks(3).map(|c| c.to_vec()).collect();
    println!("{:?}", chunks);
    let windows: Vec<i32> = [1, 4, 9, 16, 25].windows(2).map(|w| w[1] - w[0]).collect();
    println!("{:?}", windows);
    let (small, large): (Vec<i32>, Vec<i32>) = (1..=10).partition(|x| *x <= 3);
    println!("{:?} {:?}", small, large);
    println!("{}", (1..=20).filter(|x| x % 3 == 0).map(|x| x * x).take_while(|x| *x < 200).count());
    println!("{:?}", (1..4).flat_map(|x| (0..x).map(move |y| x * 10 + y)).collect::<Vec<_>>());
    println!("{:?}", [3, 1, 2].iter().rev().skip(1).step_by(1).collect::<Vec<_>>());
    println!("{}", ["x", "y", "z"].iter().any(|s| *s == "y") && [1, 2].iter().all(|n| *n > 0));
    let mut sorted = vec!["pear", "fig", "banana", "kiwi"];
    sorted.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
    println!("{:?}", sorted);
    sorted.sort_by_key(|s| std::cmp::Reverse(s.chars().last()));
    println!("{:?}", sorted);
    let max = ["aa", "b", "cccc", "ddd"].iter().max_by_key(|s| s.len()).unwrap();
    println!("{max} {:?}", (1..=4).reduce(|a, b| a * b));
    let mut it = (0..3).peekable();
    while let Some(x) = it.next() {
        if let Some(&next) = it.peek() {
            print!("{x}->{next} ");
        }
    }
    println!();
}
