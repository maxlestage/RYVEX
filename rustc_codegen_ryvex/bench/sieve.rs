//! Primes below 20 million, ten times.
fn main() {
    let n = 20_000_000;
    let mut total = 0usize;
    for _ in 0..10 {
        let mut composite = vec![false; n];
        let mut count = 0;
        for i in 2..n {
            if !composite[i] {
                count += 1;
                let mut j = i * i;
                while j < n {
                    composite[j] = true;
                    j += i;
                }
            }
        }
        total += count;
    }
    println!("{total}");
}
