//! A library that uses the standard library, built with `panic=abort`:
//! rustc writes its LLVM IR, RYVEX compiles it, and rustc links the object
//! with `library_main.rs` and the standard library of the target. Collections,
//! strings and their formatting, traits and closures, integers of 128 bits,
//! floats: what it prints does not depend on the target.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Display, Write as _};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::rc::Rc;

trait Shape {
    fn area(&self) -> f64;
    fn name(&self) -> String;
}

struct Circle(f64);

struct Rect {
    w: f64,
    h: f64,
}

impl Shape for Circle {
    fn area(&self) -> f64 {
        3.25 * self.0 * self.0
    }

    fn name(&self) -> String {
        format!("circle({})", self.0)
    }
}

impl Shape for Rect {
    fn area(&self) -> f64 {
        self.w * self.h
    }

    fn name(&self) -> String {
        format!("rect({}x{})", self.w, self.h)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Number(f64),
    Op(char),
    Open,
    Close,
}

#[derive(Debug)]
enum ParseError {
    Unexpected(char, usize),
    Unbalanced,
    Empty,
}

impl Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ParseError::Unexpected(c, at) => write!(f, "unexpected {c:?} at {at}"),
            ParseError::Unbalanced => f.write_str("unbalanced parentheses"),
            ParseError::Empty => f.write_str("nothing to compute"),
        }
    }
}

fn tokens(text: &str) -> Result<Vec<Token>, ParseError> {
    let mut out = vec![];
    let mut chars = text.char_indices().peekable();
    while let Some(&(at, c)) = chars.peek() {
        match c {
            ' ' => {
                chars.next();
            }
            '0'..='9' | '.' => {
                let mut end = at;
                while let Some(&(i, d)) = chars.peek() {
                    if !(d.is_ascii_digit() || d == '.') {
                        break;
                    }
                    end = i + d.len_utf8();
                    chars.next();
                }
                out.push(Token::Number(text[at..end].parse().map_err(|_| ParseError::Unexpected(c, at))?));
            }
            '+' | '-' | '*' | '/' => {
                out.push(Token::Op(c));
                chars.next();
            }
            '(' => {
                out.push(Token::Open);
                chars.next();
            }
            ')' => {
                out.push(Token::Close);
                chars.next();
            }
            _ => return Err(ParseError::Unexpected(c, at)),
        }
    }
    Ok(out)
}

/// Computes an expression with two stacks.
fn compute(text: &str) -> Result<f64, ParseError> {
    fn apply(values: &mut Vec<f64>, op: char) -> Result<(), ParseError> {
        let (b, a) = (values.pop().ok_or(ParseError::Empty)?, values.pop().ok_or(ParseError::Empty)?);
        values.push(match op {
            '+' => a + b,
            '-' => a - b,
            '*' => a * b,
            _ => a / b,
        });
        Ok(())
    }
    let rank = |op: char| if op == '+' || op == '-' { 1 } else { 2 };
    let (mut values, mut ops): (Vec<f64>, Vec<Token>) = (vec![], vec![]);
    for token in tokens(text)? {
        match token {
            Token::Number(x) => values.push(x),
            Token::Open => ops.push(token),
            Token::Close => loop {
                match ops.pop() {
                    Some(Token::Op(op)) => apply(&mut values, op)?,
                    Some(Token::Open) => break,
                    _ => return Err(ParseError::Unbalanced),
                }
            },
            Token::Op(op) => {
                while let Some(&Token::Op(top)) = ops.last() {
                    if rank(top) < rank(op) {
                        break;
                    }
                    ops.pop();
                    apply(&mut values, top)?;
                }
                ops.push(Token::Op(op));
            }
        }
    }
    while let Some(token) = ops.pop() {
        match token {
            Token::Op(op) => apply(&mut values, op)?,
            _ => return Err(ParseError::Unbalanced),
        }
    }
    values.pop().ok_or(ParseError::Empty)
}

fn primes(limit: usize) -> Vec<u32> {
    let mut composite = vec![false; limit + 1];
    let mut found = vec![];
    for n in 2..=limit {
        if !composite[n] {
            found.push(n as u32);
            for m in (n * n..=limit).step_by(n) {
                composite[m] = true;
            }
        }
    }
    found
}

fn factorial(n: u32) -> u128 {
    (1..=n as u128).product()
}

/// The hash of a table: the same in every run, where the one of the
/// standard library takes its keys from a variable of the thread.
#[derive(Default)]
struct Fnv(u64);

impl Hasher for Fnv {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.0 ^ 0xcbf2_9ce4_8422_2325
    }
}

/// A table from a number to numbers. On x86-64 and LoongArch the hash table
/// of the standard library compares its bytes as vectors of the target (SSE2,
/// LSX), which RYVEX does not import: functions that return a vector on
/// x86-64, intrinsics of the target on LoongArch. The test takes the ordered
/// table there.
#[cfg(not(any(target_arch = "x86_64", target_arch = "loongarch64")))]
type Table = std::collections::HashMap<u64, Vec<u64>, BuildHasherDefault<Fnv>>;
#[cfg(any(target_arch = "x86_64", target_arch = "loongarch64"))]
type Table = BTreeMap<u64, Vec<u64>>;

/// A generator of numbers that is the same everywhere.
struct Random(u64);

impl Iterator for Random {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Some(self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Person {
    age: u8,
    name: String,
}

fn shared_counter() -> (Box<dyn FnMut() -> u32>, Rc<RefCell<Vec<u32>>>) {
    let log = Rc::new(RefCell::new(vec![]));
    let seen = Rc::clone(&log);
    let mut count = 0;
    let step = move || {
        count += 3;
        seen.borrow_mut().push(count);
        count
    };
    (Box::new(step), log)
}

/// Runs everything; the status is a sum over what was printed.
#[unsafe(no_mangle)]
pub extern "C" fn ryvex_entry() -> i32 {
    let mut sum = 0u64;
    let mut say = |line: String| {
        sum = line.bytes().fold(sum, |s, b| s.wrapping_mul(31).wrapping_add(b as u64));
        println!("{line}");
    };

    let shapes: Vec<Box<dyn Shape>> = vec![Box::new(Circle(2.0)), Box::new(Rect { w: 3.0, h: 4.5 }), Box::new(Circle(0.5))];
    let total: f64 = shapes.iter().map(|s| s.area()).sum();
    let names: Vec<String> = shapes.iter().map(|s| s.name()).collect();
    say(format!("shapes: {} total {total:.3} largest {:?}", names.join(", "), {
        shapes.iter().map(|s| s.area()).fold(f64::MIN, f64::max)
    }));

    for text in ["1 + 2 * 3", "(1.5 + 2.5) * (10 - 4) / 3", "2 * (3 + 4", "7 $ 2", ""] {
        match compute(text) {
            Ok(x) => say(format!("{text:?} = {x}")),
            Err(e) => say(format!("{text:?}: {e}")),
        }
    }

    let p = primes(2000);
    say(format!("primes: {} of them, last {:?}, sum {}", p.len(), &p[p.len() - 3..], p.iter().map(|&x| x as u64).sum::<u64>()));
    let twins = p.windows(2).filter(|w| w[1] - w[0] == 2).count();
    say(format!("twins: {twins}, gaps: {:?}", p.windows(2).map(|w| w[1] - w[0]).max()));

    let f = factorial(30);
    say(format!("30! = {f} = {f:#x}, digits {}", f.to_string().len()));
    say(format!("30! / 7^20 = {} rest {}", f / 7u128.pow(20), f % 7u128.pow(20)));
    say(format!(
        "bits of 30!: {} ones, {} and {} zeros, {:#x}, {:#x}",
        f.count_ones(),
        f.leading_zeros(),
        f.trailing_zeros(),
        f.swap_bytes(),
        f.reverse_bits()
    ));
    let wide = -(f as i128) * 1_003 + i128::from(u64::MAX);
    say(format!("wide {wide} >> 70 = {} {:?}", wide >> 70, wide.checked_mul(1 << 20)));

    let mut numbers: Vec<u64> = Random(0x9e37_79b9_7f4a_7c15).take(1000).collect();
    let mut by_digit = Table::default();
    let mut hasher = Fnv::default();
    hasher.write(b"hash");
    say(format!("hash: {:#x} {:#x}", hasher.finish(), BuildHasherDefault::<Fnv>::default().hash_one(7u16)));
    for &n in &numbers {
        by_digit.entry(n % 10).or_default().push(n);
    }
    let mut digits: Vec<(u64, usize)> = by_digit.iter().map(|(d, v)| (*d, v.len())).collect();
    digits.sort();
    say(format!("digits: {digits:?}"));
    numbers.sort_unstable();
    numbers.dedup_by_key(|n| *n >> 54);
    let middle = numbers[numbers.len() / 2];
    say(format!("sorted: {} kept, middle {middle:#018x}, found {:?}", numbers.len(), numbers.binary_search(&middle)));
    say(format!(
        "bits: {} {} {:#x} {:?} {:?}",
        middle.leading_zeros(),
        middle.count_ones(),
        middle.rotate_left(13).swap_bytes(),
        (middle as u32).checked_add(u32::MAX),
        (middle as i16).saturating_mul(77)
    ));
    say(format!("bytes: {:?} {:#x}", &middle.to_be_bytes()[..3], u32::from_le_bytes([1, 2, 3, 4])));

    let text = "the quick brown fox jumps over the lazy dog and the quick cat";
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for word in text.split_whitespace() {
        *counts.entry(word).or_insert(0) += 1;
    }
    let mut frequent: Vec<_> = counts.iter().filter(|(_, n)| **n > 1).collect();
    frequent.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    say(format!("words: {} distinct, frequent {frequent:?}", counts.len()));
    let shouted: String = text.split(' ').rev().take(4).map(|w| w.to_uppercase()).collect::<Vec<_>>().join("-");
    say(format!("shouted: {shouted} ({} chars, 'é' is {} bytes)", shouted.chars().count(), "é".len()));

    let mut people: Vec<Person> = ["Ada:36", "Linus:21", "Grace:85", "Alan:41", "Edsger:21"]
        .iter()
        .filter_map(|s| s.split_once(':'))
        .map(|(name, age)| Person { name: name.to_string(), age: age.parse().unwrap_or(0) })
        .collect();
    people.sort();
    let oldest = people.iter().max_by_key(|p| p.age).map(|p| p.name.as_str());
    say(format!("people: {:?} oldest {oldest:?}", people.iter().map(|p| format!("{}/{}", p.name, p.age)).collect::<Vec<_>>()));
    say(format!("first: {:?}", people.first()));

    let (mut step, log) = shared_counter();
    let mut queue: VecDeque<u32> = (0..5).map(|_| step()).collect();
    queue.rotate_left(2);
    queue.push_front(100);
    say(format!("queue: {queue:?} log {:?} owners {}", log.borrow(), Rc::strong_count(&log)));

    let mut table = String::new();
    for (i, x) in [0.1f64, 2.5, -1234.5678, 1e-7, 6.02e23].iter().enumerate() {
        write!(table, "{i}:{x:>12.3}|{x:e}|{:<8.2}|", (*x as f32).sqrt()).unwrap();
    }
    say(table);
    let parsed: Vec<Result<i32, _>> = ["42", "-7", "x1", "99999999999"].iter().map(|s| s.parse::<i32>()).collect();
    say(format!("parsed: {parsed:?} {:?}", "2.5e3".parse::<f64>().map(|x| x / 8.0)));

    (sum % 251) as i32
}
