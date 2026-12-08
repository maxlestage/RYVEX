//! `HashMap` and `HashSet` (thread-local random keys, SSE2 group probing).
use std::collections::{HashMap, HashSet};

fn main() {
    let mut m: HashMap<String, i32> = HashMap::new();
    for (i, w) in "one two three two one two".split(' ').enumerate() {
        *m.entry(w.to_string()).or_insert(0) += i as i32;
    }
    let mut v: Vec<_> = m.iter().collect();
    v.sort();
    println!("{:?}", v);
    let s: HashSet<u32> = (0..50).map(|x| x * 7 % 13).collect();
    let mut s: Vec<_> = s.into_iter().collect();
    s.sort();
    println!("{:?}", s);
    println!("{:?} {:?}", m.get("two"), m.get("four"));
}
