//! The program tests/cache.sh builds again and again: `leaf` is the
//! function it edits (the factor on the line marked EDIT), which `middle`
//! and `top` call, and may inline; the other functions do not depend on it.
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

fn leaf(x: u64) -> u64 {
    x.wrapping_mul(3) ^ (x >> 7) // EDIT
}

fn middle(x: u64) -> u64 {
    leaf(x).wrapping_add(leaf(x + 1))
}

fn top(n: u64) -> u64 {
    (0..n).map(middle).fold(0, |a, b| a.rotate_left(5) ^ b)
}

fn words(text: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for w in text.split_whitespace() {
        *counts.entry(w.to_lowercase()).or_insert(0) += 1;
    }
    counts
}

fn primes(limit: usize) -> Vec<usize> {
    let mut sieve = vec![true; limit + 1];
    let mut out = vec![];
    for i in 2..=limit {
        if sieve[i] {
            out.push(i);
            let mut j = i * i;
            while j <= limit {
                sieve[j] = false;
                j += i;
            }
        }
    }
    out
}

fn report(scores: &HashMap<&str, Vec<u32>>) -> String {
    let mut names: Vec<&&str> = scores.keys().collect();
    names.sort();
    let mut s = String::new();
    for name in names {
        let v = &scores[*name];
        let avg = v.iter().sum::<u32>() as f64 / v.len() as f64;
        writeln!(s, "{name:>6}: {v:?} avg {avg:.2}").unwrap();
    }
    s
}

fn main() {
    println!("top: {}", top(1000));
    for (w, n) in words("the quick brown fox jumps over the lazy dog The End") {
        println!("{w} {n}");
    }
    let p = primes(200);
    println!("{} primes, last {:?}", p.len(), p.last());
    let mut scores = HashMap::new();
    scores.insert("alice", vec![9, 4, 7]);
    scores.insert("bob", vec![3, 7]);
    scores.insert("carol", vec![1]);
    print!("{}", report(&scores));
}
