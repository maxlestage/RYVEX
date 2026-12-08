//! Text processing: UTF-8, char classes, parsing, word counts, a tiny
//! tokenizer and evaluator, `std::fs` round trip, environment.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Op(char),
    LParen,
    RParen,
}

fn lex(s: &str) -> Vec<Tok> {
    let mut out = vec![];
    let cs: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c.is_ascii_digit() || c == '.' {
            let start = i;
            while i < cs.len() && (cs[i].is_ascii_digit() || cs[i] == '.') {
                i += 1;
            }
            let text: String = cs[start..i].iter().collect();
            out.push(Tok::Num(text.parse().unwrap()));
            continue;
        }
        match c {
            '(' => out.push(Tok::LParen),
            ')' => out.push(Tok::RParen),
            '+' | '-' | '*' | '/' => out.push(Tok::Op(c)),
            _ => {}
        }
        i += 1;
    }
    out
}

fn expr(t: &[Tok], i: &mut usize) -> f64 {
    let mut v = term(t, i);
    while let Some(Tok::Op(c @ ('+' | '-'))) = t.get(*i) {
        *i += 1;
        let r = term(t, i);
        if *c == '+' { v += r } else { v -= r }
    }
    v
}

fn term(t: &[Tok], i: &mut usize) -> f64 {
    let mut v = atom(t, i);
    while let Some(Tok::Op(c @ ('*' | '/'))) = t.get(*i) {
        *i += 1;
        let r = atom(t, i);
        if *c == '*' { v *= r } else { v /= r }
    }
    v
}

fn atom(t: &[Tok], i: &mut usize) -> f64 {
    match t.get(*i) {
        Some(Tok::Num(n)) => {
            *i += 1;
            *n
        }
        Some(Tok::LParen) => {
            *i += 1;
            let v = expr(t, i);
            *i += 1;
            v
        }
        Some(Tok::Op('-')) => {
            *i += 1;
            -atom(t, i)
        }
        _ => f64::NAN,
    }
}

fn main() {
    let s = "Grüße, 世界! Ünïcödé text — with ASCII too.";
    println!("bytes={} chars={} upper={}", s.len(), s.chars().count(), s.to_uppercase());
    println!("{:?}", s.char_indices().filter(|(_, c)| !c.is_ascii()).map(|(i, _)| i).collect::<Vec<_>>());
    println!("{}", s.chars().rev().collect::<String>());
    let text = "It was the best of times, it was the worst of times; it was the age of wisdom.";
    let mut counts = BTreeMap::new();
    for w in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        *counts.entry(w.to_lowercase()).or_insert(0) += 1;
    }
    let mut top: Vec<(String, i32)> = counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    println!("{:?}", &top[..4]);
    for e in ["1 + 2 * 3", "(1 + 2) * 3", "10 / 4 - -2", "2 * (3 + (4 - 1)) / 0.5"] {
        let toks = lex(e);
        let mut i = 0;
        println!("{e} = {}", expr(&toks, &mut i));
    }
    let mut report = String::new();
    for (i, line) in "alpha\nbeta\n\ngamma".lines().enumerate() {
        writeln!(report, "{:02}|{:<8}|{:>3}", i, line, line.len()).unwrap();
    }
    print!("{report}");
    let path = std::env::temp_dir().join(format!("ryvex-text-{}.txt", std::process::id()));
    {
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "line one").unwrap();
        writeln!(f, "line two: {}", 42).unwrap();
    }
    let back = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    println!("read back {} lines, last={:?}", back.lines().count(), back.lines().last());
    println!("args={}", std::env::args().count());
    println!("{:?}", "a=1;b=22;c=333".split(';').map(|kv| kv.split_once('=').unwrap()).collect::<Vec<_>>());
    println!("{}", "  padded  ".trim().repeat(2));
    println!("{:?} {:?}", "hello".find("ll"), "hello".strip_prefix("he"));
    println!("{}", 'Z'.to_digit(36).unwrap() + '7'.to_digit(10).unwrap());
    let bytes = "hex".bytes().map(|b| format!("{b:02x}")).collect::<Vec<_>>().concat();
    println!("{bytes}");
    std::io::stdout().flush().unwrap();
}
