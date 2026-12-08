//! Counts words in a generated text of 2 million words with a HashMap.
use std::collections::HashMap;

fn main() {
    let syllables = ["ry", "vex", "ko", "ma", "li", "tor", "en", "sa"];
    let mut x: u32 = 12345;
    let mut text = String::new();
    for _ in 0..2_000_000 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let n = 1 + (x >> 16) % 3;
        for k in 0..n {
            text.push_str(syllables[((x >> (4 * k)) & 7) as usize]);
        }
        text.push(' ');
    }
    let mut counts: HashMap<&str, u32> = HashMap::new();
    for w in text.split_whitespace() {
        *counts.entry(w).or_default() += 1;
    }
    let mut top: Vec<(&str, u32)> = counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    for (w, c) in &top[..5] {
        println!("{w} {c}");
    }
}
