//! Sorts 5 million pseudo-random integers and strings.
fn main() {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut v: Vec<u64> = (0..5_000_000).map(|_| next()).collect();
    v.sort_unstable();
    let mut s: Vec<String> = (0..500_000).map(|_| format!("{:x}", next())).collect();
    s.sort();
    let check = v.iter().step_by(1000).fold(0u64, |a, &b| a.wrapping_mul(31).wrapping_add(b));
    println!("{check} {} {}", s[0], s[s.len() - 1]);
}
