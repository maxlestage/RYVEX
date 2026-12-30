//! Panics that leave calls made inside small functions, which the optimizer
//! puts in their callers: what is dropped, in which order, with what values,
//! is what the source says, whatever call the panic came from.
use std::hint::black_box;
use std::panic::{self, AssertUnwindSafe};

/// Tells its name and a number that changes between the calls.
struct Loud<'a>(&'static str, &'a std::cell::Cell<u32>);

impl Drop for Loud<'_> {
    fn drop(&mut self) {
        println!("  drop {} at {}", self.0, self.1.get());
    }
}

#[inline(never)]
fn may_panic(n: u32, at: u32) -> u32 {
    if n == at {
        panic::panic_any(n);
    }
    n + 1
}

/// Small enough to be inlined: two calls that may unwind, a drop between.
fn step(now: &std::cell::Cell<u32>, n: u32, at: u32) -> u32 {
    let _outer = Loud("outer", now);
    now.set(now.get() + 1);
    let a = may_panic(n, at);
    now.set(now.get() + 10);
    {
        let _inner = Loud("inner", now);
        now.set(now.get() + 100);
        may_panic(a, at) + n
    }
}

fn walk(at: u32) -> u32 {
    let now = std::cell::Cell::new(0);
    let mut sum = 0;
    let name = String::from("walk");
    for n in [2, 5, 9] {
        let _turn = Loud("turn", &now);
        sum += step(&now, n, at);
    }
    println!("  end of {name}");
    sum
}

/// Several large values, each in use for a while: they may share their
/// memory, and hold what they should.
#[derive(Clone, Debug, PartialEq)]
struct Big {
    a: [u64; 6],
    name: String,
    more: Option<Box<Big>>,
}

fn big(seed: u64) -> Result<Big, String> {
    if seed % 7 == 6 {
        return Err(format!("bad {seed}"));
    }
    let more = if seed % 3 == 0 { Some(Box::new(big(seed + 1)?)) } else { None };
    Ok(Big { a: std::array::from_fn(|i| seed * i as u64), name: format!("big{seed}"), more })
}

fn chain(seed: u64) -> Result<u64, String> {
    let first = big(seed)?;
    let one = first.a.iter().sum::<u64>() + first.name.len() as u64;
    let second = big(seed + one % 5).map_err(|e| e + " then")?;
    let two = match &second.more {
        Some(m) => m.a[5] + 1,
        None => second.a[3],
    };
    let third = Big { a: [two; 6], ..second.clone() };
    if third == second {
        return Err("same".into());
    }
    let fourth = big(two % 11)?;
    Ok(one * 1000 + two + fourth.name.len() as u64 + third.a[0])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    A,
    B,
    C,
    D,
    E,
    F,
    G(u8),
    H { x: u32 },
}

impl Kind {
    fn code(self) -> u32 {
        match self {
            Kind::A => 10,
            Kind::B => 11,
            Kind::C => 12,
            Kind::D => 13,
            Kind::E => 14,
            Kind::F => 15,
            Kind::G(n) => 16 + u32::from(n),
            Kind::H { x } => x,
        }
    }

    fn of(n: u32) -> Option<Kind> {
        Some(match n {
            0 => Kind::A,
            1 => Kind::B,
            2 => Kind::C,
            3 => Kind::D,
            4 => Kind::E,
            5 => Kind::F,
            6..=9 => Kind::G(n as u8 - 6),
            n if n % 2 == 0 => Kind::H { x: n * 3 },
            _ => return None,
        })
    }

    fn chosen(self) -> &'static str {
        if self == Kind::A {
            "first"
        } else if let Kind::B | Kind::D = self {
            "odd"
        } else if self == Kind::C {
            "third"
        } else if let Kind::G(2 | 3) = self {
            "late"
        } else {
            "other"
        }
    }
}

fn words(text: &str) -> u32 {
    text.split(' ')
        .map(|w| match w {
            "rust" => 1,
            "ryvex" => 2,
            "r" => 3,
            "" => 4,
            w if w.len() == 4 && w.starts_with("ru") => 5,
            _ => 6,
        })
        .fold(0, |n, k| n * 7 + k)
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    for at in [2, 3, 5, 6, 9, 10, 77] {
        println!("at {at}");
        match panic::catch_unwind(|| walk(black_box(at))) {
            Ok(sum) => println!("  sum {sum}"),
            Err(e) => println!("  caught {:?}", e.downcast_ref::<u32>()),
        }
    }
    // What a closure changed before the panic is seen after it.
    let mut seen = vec![];
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        for n in 0..10 {
            seen.push(n);
            seen.push(may_panic(n, black_box(4)));
        }
    }));
    println!("{} {seen:?}", r.is_err());
    for seed in 0..12 {
        println!("chain {seed}: {:?}", chain(black_box(seed)));
    }
    let mut kinds: Vec<Kind> = (0..16).filter_map(|n| Kind::of(black_box(n))).collect();
    kinds.sort_by(|a, b| b.cmp(a));
    for k in &kinds {
        print!("{:?}={}:{} ", k, k.code(), k.chosen());
    }
    println!();
    println!("{} {} {}", words("rust ryvex r"), words(" rusk ruby"), words("rusty llvm"));
}
