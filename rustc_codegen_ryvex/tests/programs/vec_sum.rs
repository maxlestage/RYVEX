//! Vectors: push, iterate, sum, sort, retain.
fn main() {
    let mut v = Vec::new();
    for i in 0..100u64 {
        v.push(i * i % 37);
    }
    let sum: u64 = v.iter().sum();
    println!("len={} sum={}", v.len(), sum);
    let evens: Vec<u64> = v.iter().copied().filter(|x| x % 2 == 0).collect();
    println!("evens={} first={:?}", evens.len(), &evens[..5]);
    v.sort();
    v.dedup();
    println!("sorted unique: {:?}", v);
    let mut w: Vec<i32> = (1..=10).rev().collect();
    w.retain(|x| x % 3 != 0);
    println!("{:?} max={:?} min={:?}", w, w.iter().max(), w.iter().min());
    let nested = vec![vec![1, 2], vec![3], vec![], vec![4, 5, 6]];
    let flat: Vec<i32> = nested.into_iter().flatten().collect();
    println!("flat={:?} total={}", flat, flat.iter().sum::<i32>());
    let words = vec!["alpha", "beta", "gamma"];
    let lens: Vec<usize> = words.iter().map(|w| w.len()).collect();
    println!("{:?} {:?}", words, lens);
}
