//! Recursion: plain, mutual, and on recursive data.
#[derive(Debug)]
enum Tree {
    Leaf(i64),
    Node(Box<Tree>, Box<Tree>),
}

fn build(depth: u32, start: &mut i64) -> Tree {
    if depth == 0 {
        *start += 1;
        Tree::Leaf(*start)
    } else {
        let l = build(depth - 1, start);
        let r = build(depth - 1, start);
        Tree::Node(Box::new(l), Box::new(r))
    }
}

fn sum(t: &Tree) -> i64 {
    match t {
        Tree::Leaf(v) => *v,
        Tree::Node(l, r) => sum(l) + sum(r),
    }
}

fn depth(t: &Tree) -> usize {
    match t {
        Tree::Leaf(_) => 0,
        Tree::Node(l, r) => 1 + depth(l).max(depth(r)),
    }
}

fn is_even(n: u32) -> bool {
    if n == 0 { true } else { is_odd(n - 1) }
}

fn is_odd(n: u32) -> bool {
    if n == 0 { false } else { is_even(n - 1) }
}

fn ackermann(m: u64, n: u64) -> u64 {
    match (m, n) {
        (0, n) => n + 1,
        (m, 0) => ackermann(m - 1, 1),
        (m, n) => ackermann(m - 1, ackermann(m, n - 1)),
    }
}

fn hanoi(n: u32, from: u8, to: u8, via: u8, moves: &mut Vec<(u8, u8)>) {
    if n > 0 {
        hanoi(n - 1, from, via, to, moves);
        moves.push((from, to));
        hanoi(n - 1, via, to, from, moves);
    }
}

fn permutations(items: &mut Vec<char>, k: usize, out: &mut Vec<String>) {
    if k == items.len() {
        out.push(items.iter().collect());
        return;
    }
    for i in k..items.len() {
        items.swap(k, i);
        permutations(items, k + 1, out);
        items.swap(k, i);
    }
}

fn main() {
    let mut n = 0;
    let t = build(4, &mut n);
    println!("sum={} depth={}", sum(&t), depth(&t));
    let small = build(1, &mut n);
    println!("{:?}", small);
    println!("{} {}", is_even(10), is_odd(7));
    println!("ack(2,3)={}", ackermann(2, 3));
    let mut moves = Vec::new();
    hanoi(5, b'A', b'C', b'B', &mut moves);
    println!("hanoi moves={} first={:?}", moves.len(), moves.first());
    let mut out = Vec::new();
    permutations(&mut vec!['a', 'b', 'c'], 0, &mut out);
    println!("{}", out.join(" "));
}
