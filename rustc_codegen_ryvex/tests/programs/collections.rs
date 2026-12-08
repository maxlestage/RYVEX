//! `BTreeMap`, `BTreeSet`, `VecDeque`, `BinaryHeap`, `HashSet` of structs,
//! memoization, linked lists.
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::cmp::Reverse;

#[derive(Debug, PartialEq, Eq, Hash, Clone, PartialOrd, Ord)]
struct Pos {
    x: i32,
    y: i32,
}

fn collatz_len(n: u64, memo: &mut HashMap<u64, u32>) -> u32 {
    if n == 1 {
        return 1;
    }
    if let Some(&l) = memo.get(&n) {
        return l;
    }
    let next = if n % 2 == 0 { n / 2 } else { 3 * n + 1 };
    let l = 1 + collatz_len(next, memo);
    memo.insert(n, l);
    l
}

struct List {
    head: Option<Box<ListNode>>,
}

struct ListNode {
    val: i32,
    next: Option<Box<ListNode>>,
}

impl List {
    fn push(&mut self, val: i32) {
        let old = self.head.take();
        self.head = Some(Box::new(ListNode { val, next: old }));
    }
    fn reverse(&mut self) {
        let mut prev = None;
        let mut cur = self.head.take();
        while let Some(mut node) = cur {
            cur = node.next.take();
            node.next = prev;
            prev = Some(node);
        }
        self.head = prev;
    }
    fn to_vec(&self) -> Vec<i32> {
        let mut out = vec![];
        let mut cur = &self.head;
        while let Some(node) = cur {
            out.push(node.val);
            cur = &node.next;
        }
        out
    }
}

fn bfs(grid: &[&str], start: Pos) -> usize {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start.clone());
    seen.insert(start);
    while let Some(p) = queue.pop_front() {
        for (dx, dy) in [(0, 1), (1, 0), (0, -1), (-1, 0)] {
            let q = Pos { x: p.x + dx, y: p.y + dy };
            if q.y < 0 || q.y as usize >= grid.len() || q.x < 0 || q.x as usize >= grid[0].len() {
                continue;
            }
            if grid[q.y as usize].as_bytes()[q.x as usize] == b'#' {
                continue;
            }
            if seen.insert(q.clone()) {
                queue.push_back(q);
            }
        }
    }
    seen.len()
}

fn main() {
    let mut scores: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (name, s) in [("bob", 3), ("alice", 9), ("bob", 7), ("carol", 1), ("alice", 4)] {
        scores.entry(name).or_default().push(s);
    }
    for (name, s) in &scores {
        println!("{name:>6}: {:?} avg {:.2}", s, s.iter().sum::<u32>() as f64 / s.len() as f64);
    }
    println!("{:?}", scores.range("b".."c").map(|(k, _)| *k).collect::<Vec<_>>());
    let set: BTreeSet<char> = "mississippi".chars().collect();
    println!("{:?} first={:?} last={:?}", set, set.first(), set.last());
    let mut heap = BinaryHeap::new();
    for x in [5, 1, 8, 3, 9, 2] {
        heap.push(Reverse(x));
    }
    let sorted: Vec<i32> = std::iter::from_fn(|| heap.pop().map(|Reverse(x)| x)).collect();
    println!("{:?}", sorted);
    let mut dq: VecDeque<i32> = (1..=5).collect();
    dq.rotate_left(2);
    dq.push_front(0);
    println!("{:?} {:?}", dq, dq.iter().rev().take(2).collect::<Vec<_>>());
    let mut memo = HashMap::new();
    let best = (1..1000u64).max_by_key(|&n| collatz_len(n, &mut memo)).unwrap();
    println!("collatz best={} len={} memo={}", best, collatz_len(best, &mut memo), memo.len() > 1000);
    let mut l = List { head: None };
    for i in 1..=5 {
        l.push(i);
    }
    println!("{:?}", l.to_vec());
    l.reverse();
    println!("{:?}", l.to_vec());
    let grid = ["..#....", ".##.##.", "....#..", "###.#.#", "......."];
    println!("reachable {}", bfs(&grid, Pos { x: 0, y: 0 }));
    let mut uniq: Vec<Pos> = [Pos { x: 2, y: 1 }, Pos { x: 1, y: 5 }, Pos { x: 2, y: 1 }].into_iter().collect::<HashSet<_>>().into_iter().collect();
    uniq.sort();
    println!("{:?}", uniq);
    let v = vec![10, 20, 30, 40, 50];
    println!("{:?} {:?}", v.binary_search(&30), v.binary_search(&35));
    let mut words: Vec<String> = "the quick brown fox jumps over the lazy dog".split_whitespace().map(String::from).collect();
    words.sort_unstable();
    words.dedup();
    println!("{}", words.join(" "));
}
