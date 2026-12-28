//! The slots that a copy makes one: what goes, what stays, and that programs
//! made at random do the same.

use ryvex_ir::{Function, Inst, Module, analysis, interp, parse, verify};
use ryvex_opt::alias::{self, Context};
use ryvex_opt::copies;
use std::sync::Arc;

const FUEL: u64 = 200_000;

/// Two functions given addresses: one that keeps nothing, that reads and
/// writes, and one that keeps the address in `@kept`.
const OTHERS: &str = "data mut @kept align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\"
fn @turn(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = load v0+8
  v2:i64 = load v0
  v3:i64 = add v1, v2
  store v3, v0+16
  ret v3
}
fn @keep(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:ptr = addr @kept
  store v0, v1
  v2:i64 = load v0+8
  ret v2
}
fn @seen() -> i64 {
b0:
  v0:ptr = addr @kept
  v1:ptr = load v0
  v2:i64 = bitcast v1
  br v2, b1, b2
b1:
  v3:i64 = load v1
  v4:i64 = iconst 77
  store v4, v1+8
  ret v3
b2:
  v5:i64 = iconst 5
  ret v5
}
";

/// The module `text` with the pass run on `@f`.
fn after(text: &str) -> Module {
    let mut m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let context = Arc::new(Context::new(&m));
    let f = m.functions.iter_mut().find(|f| f.name == "f").unwrap();
    alias::with_context(Some(context), || copies::run(f));
    verify::module(&m).unwrap_or_else(|e| panic!("broken: {e}\n{m}"));
    m
}

fn count(m: &Module, is: impl Fn(&Inst) -> bool) -> usize {
    let f: &Function = m.function("f").unwrap();
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| is(f.inst(v))).count()
}

/// The slots and the copies left in `@f`, whose body is given; it does what
/// it did.
fn left(body: &str) -> (usize, usize) {
    let text = format!("{OTHERS}export fn @f(i64) -> i64 {{\n{body}}}\n");
    let m = after(&text);
    let before = parse::module(&text).unwrap();
    for x in [0, 1, 2, 5, !0] {
        let [a, b] = [&before, &m].map(|m| interp::run(m, "f", &[x], FUEL).unwrap().code);
        assert_eq!(a, b, "of {x}:\n{text}\n{m}");
    }
    let copies = count(&m, |i| matches!(i, Inst::Call(n, ..) if n == "memcpy"));
    (count(&m, |i| matches!(i, Inst::Slot { .. })), copies)
}

/// Fills 40 bytes at `v1`, copies them where `to` says, then `rest`.
fn moved(rest: &str) -> (usize, usize) {
    left(&format!(
        "b0:
  v0:i64 = param 0
  v1:ptr = slot 40, 8
  v2:ptr = slot 40, 8
  v3:ptr = slot 64, 8
  v4:i64 = iconst 40
  v5:ptr = iconst 16
  v6:ptr = add v3, v5
  v7:i64 = iconst 3
  store v0, v1
  store v7, v1+8
  store v0, v1+16
  store v7, v1+24
  store v7, v1+32
{rest}"
    ))
}

#[test]
fn a_moved_value_has_one_place() {
    // Moved twice, then given to a function that keeps nothing.
    let given = "  v20:ptr = call @memcpy(v2, v1, v4)
  v21:ptr = call @memcpy(v6, v20, v4)
  v22:i64 = call @turn(v6)
  v23:i64 = load v3+32
  v24:i64 = add v22, v23
  ret v24
";
    assert_eq!(moved(given), (1, 0));
    // The same to one that keeps it: nothing else is given.
    assert_eq!(moved(&given.replace("@turn", "@keep")), (1, 0));
    // Out of a member of a larger one.
    let out = "  v20:ptr = call @memcpy(v6, v1, v4)
  v21:ptr = call @memcpy(v2, v6, v4)
  v22:i64 = load v2+16
  ret v22
";
    assert_eq!(moved(out), (1, 0));
    // Read after the copy, nothing written: still one.
    let read = "  v20:ptr = call @memcpy(v2, v1, v4)
  v21:i64 = load v2+8
  v22:i64 = load v1
  v23:i64 = add v21, v22
  ret v23
";
    assert_eq!(moved(read), (2, 0));
}

#[test]
fn two_values_have_two_places() {
    // The copy changes, and the first is read.
    let changed = "  v20:ptr = call @memcpy(v2, v1, v4)
  store v0, v2+8
  v21:i64 = load v2+8
  v22:i64 = load v1+8
  v23:i64 = shl v21, v7
  v24:i64 = add v23, v22
  ret v24
";
    assert_eq!(moved(changed), (3, 1));
    // The first changes, and the copy is read.
    assert_eq!(moved(&changed.replace("store v0, v2+8", "store v0, v1+8")), (3, 1));
    // Bytes that nothing reads again may change.
    let other = changed.replace("store v0, v2+8", "store v0, v2+16");
    assert_eq!(moved(&other), (2, 0));
    // Both given to functions that keep what they are given.
    let kept = "  v19:i64 = call @keep(v1)
  v20:ptr = call @memcpy(v2, v1, v4)
  v21:i64 = call @keep(v2)
  ret v21
";
    assert_eq!(moved(kept), (3, 1));
    // The copy was given away, and is written before the first is read.
    let given = "  v20:ptr = call @memcpy(v2, v1, v4)
  v21:i64 = call @keep(v2)
  v22:i64 = call @seen()
  v23:i64 = load v1+8
  ret v23
";
    assert_eq!(moved(given), (3, 1));
    // Given away before, and written by a call that is given nothing while
    // the other is of use.
    let written = "  v20:ptr = call @memcpy(v3, v1, v4)
  v21:i64 = call @keep(v3)
  store v7, v2
  store v7, v2+8
  store v7, v2+16
  store v7, v2+24
  store v7, v2+32
  v22:i64 = call @seen()
  v23:i64 = load v2+8
  v24:ptr = call @memcpy(v3, v2, v4)
  v25:i64 = add v22, v23
  ret v25
";
    assert_eq!(moved(written), (2, 1));
    // The addresses are compared.
    let compared = "  v20:ptr = call @memcpy(v2, v1, v4)
  v21:i8 = icmp eq v1, v2
  v22:i64 = zext v21
  ret v22
";
    assert_eq!(moved(compared), (3, 1));
}

/// Numbers drawn one after the other.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// A function of four slots, some written, that loops and copies.
fn program(d: &mut Draw) -> String {
    const SIZES: [u64; 4] = [40, 40, 72, 16];
    let mut text = String::new();
    let mut next = 100u32;
    let mut sums = vec![];
    text.push_str("b0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1\n");
    for (k, size) in SIZES.iter().enumerate() {
        text.push_str(&format!("  v{}:ptr = slot {size}, 8\n", 10 + k));
    }
    text.push_str("  v20:ptr = iconst 8\n  v21:ptr = iconst 32\n  v22:ptr = add v12, v20\n  v23:ptr = add v12, v21\n");
    text.push_str("  v24:ptr = add v10, v20\n  v30:i64 = iconst 40\n  v31:i64 = iconst 16\n  v32:i64 = iconst 8\n");
    text.push_str("  v33:i64 = iconst 0\n  v34:i64 = iconst 3\n  v35:i64 = iconst 72\n  FILL\n");
    // Most are written whole first, or as the first copy to them may do.
    for (k, size) in SIZES.iter().enumerate() {
        if d.below(5) != 0 {
            (0..size / 8).for_each(|i| text.push_str(&format!("  store v{}, v{}+{}\n", 30 + i % 6, 10 + k, 8 * i)));
        }
    }
    let mut body = |d: &mut Draw, n: u64, count: &str, sums: &mut Vec<u32>| {
        let mut out = String::new();
        for _ in 0..n {
            let slot = d.below(4);
            let at = d.below(SIZES[slot as usize] / 8) * 8;
            let v = next;
            next += 4;
            match d.below(12) {
                0..=3 => out.push_str(&format!(
                    "  v{v}:i64 = add {count}, v{}\n  store v{v}, v{}+{at}\n",
                    [1, 30, 34, 0][d.below(4) as usize],
                    10 + slot
                )),
                4 | 5 => {
                    out.push_str(&format!("  v{v}:i64 = load v{}+{at}\n", 10 + slot));
                    sums.push(v);
                }
                6 => {
                    // At an index that is not a constant.
                    out.push_str(&format!(
                        "  v{v}:i64 = and {count}, v1\n  v{}:i64 = mul v{v}, v32\n  v{}:ptr = bitcast v{}\n  \
                         v{}:ptr = add v{}, v{}\n",
                        v + 1,
                        v + 2,
                        v + 1,
                        v + 3,
                        10 + slot,
                        v + 2
                    ));
                    let w = next;
                    next += 1;
                    if d.below(2) == 0 {
                        out.push_str(&format!("  v{w}:i64 = load v{}\n", v + 3));
                        sums.push(w);
                    } else {
                        out.push_str(&format!("  store {count}, v{}\n", v + 3));
                    }
                }
                7 => {
                    let f = ["turn", "keep", "turn"][d.below(3) as usize];
                    out.push_str(&format!("  v{v}:i64 = call @{f}(v{})\n", 10 + d.below(3)));
                    sums.push(v);
                }
                8 => {
                    out.push_str(&format!("  v{v}:i64 = call @seen()\n"));
                    sums.push(v);
                }
                _ => {
                    let (a, b, n) = [
                        ("v10", "v11", "v30"),
                        ("v11", "v10", "v30"),
                        ("v22", "v10", "v30"),
                        ("v10", "v22", "v30"),
                        ("v23", "v11", "v30"),
                        ("v13", "v24", "v31"),
                        ("v24", "v13", "v31"),
                        ("v13", "v22", "v31"),
                    ][d.below(8) as usize];
                    out.push_str(&format!("  v{v}:ptr = call @memcpy({a}, {b}, {n})\n"));
                }
            }
        }
        out
    };
    let mut ends = vec![];
    let mut sum = |sums: &mut Vec<u32>, from: &str, tag: u32| {
        let mut out = String::new();
        let mut s = from.to_string();
        for (k, v) in sums.drain(..).enumerate() {
            let n = tag + 2 * k as u32;
            out.push_str(&format!("  v{n}:i64 = mul {s}, v34\n  v{}:i64 = add v{n}, v{v}\n", n + 1));
            s = format!("v{}", n + 1);
        }
        ends.push(s);
        out
    };
    let n = d.below(8);
    text.push_str(&body(d, n, "v0", &mut sums));
    text.push_str(&sum(&mut sums, "v0", 1000));
    text.push_str("  jump b1\nb1:\n  v2:i64 = phi [b0: v33], [b4: v3]\n  v4:i64 = phi [b0: S0], [b4: S4]\n");
    let n = d.below(6);
    text.push_str(&body(d, n, "v2", &mut sums));
    text.push_str(&sum(&mut sums, "v4", 2000));
    text.push_str("  v5:i64 = xor v0, v2\n  v6:i64 = and v5, v1\n  br v6, b2, b3\nb2:\n");
    let n = d.below(6);
    text.push_str(&body(d, n, "v2", &mut sums));
    text.push_str(&sum(&mut sums, "S1", 3000));
    text.push_str("  jump b4\nb3:\n");
    let n = d.below(4);
    text.push_str(&body(d, n, "v2", &mut sums));
    text.push_str(&sum(&mut sums, "S1", 4000));
    text.push_str("  jump b4\nb4:\n  v7:i64 = phi [b2: S2], [b3: S3]\n");
    let n = d.below(4);
    text.push_str(&body(d, n, "v2", &mut sums));
    text.push_str(&sum(&mut sums, "v7", 5000));
    text.push_str("  v3:i64 = add v2, v1\n  v8:i8 = icmp ult v3, v34\n  br v8, b1, b5\nb5:\n");
    let n = d.below(6);
    text.push_str(&body(d, n, "v0", &mut sums));
    text.push_str(&sum(&mut sums, "S4", 6000));
    text.push_str("  ret S5\n");
    // The last names first: S1 may be in the second.
    for (k, s) in ends.iter().enumerate().rev() {
        text = text.replace(&format!("S{k}"), s);
    }
    text
}

/// Programs made at random, those left out whose result depends on bytes that
/// they never wrote.
#[test]
fn random_programs_do_the_same() {
    let rounds: u64 = std::env::var("RYVEX_RANDOM_COPIES").ok().and_then(|n| n.parse().ok()).unwrap_or(1000);
    let (mut ran, mut shared) = (0, 0);
    for seed in 0..rounds {
        let mut d = Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let body = program(&mut d);
        let text = |fill: Option<u64>| {
            let fills = fill.map_or(String::new(), |byte| {
                let mut s = format!("v40:i32 = iconst {byte}\n");
                for (k, n) in ["v30", "v30", "v35", "v31"].iter().enumerate() {
                    s.push_str(&format!("  v{}:ptr = call @memset(v{}, v40, {n})\n", 41 + k, 10 + k));
                }
                s
            });
            format!("{OTHERS}export fn @f(i64) -> i64 {{\n{}}}\n", body.replace("FILL\n", &fills))
        };
        let run = |m: &Module, x: u64| interp::run(m, "f", &[x], FUEL).ok().map(|r| r.code);
        let [zeros, ones] = [0, 171].map(|b| parse::module(&text(Some(b))).unwrap_or_else(|e| panic!("{e}\n{body}")));
        let clear = |x: u64| run(&zeros, x).filter(|_| run(&zeros, x) == run(&ones, x));
        let plain = text(None);
        let m = after(&plain);
        let slots = count(&m, |i| matches!(i, Inst::Slot { .. }));
        for x in [0, 1, 6] {
            let Some(want) = clear(x) else { continue };
            ran += 1;
            shared += (slots < 4) as u64;
            assert_eq!(run(&m, x), Some(want), "seed {seed}, of {x}:\n{plain}\n{m}");
        }
        assert!(analysis::Cfg::new(m.function("f").unwrap()).rpo.len() <= 6);
    }
    println!("{ran} runs compared, {shared} with a slot less");
    assert!(ran > rounds && shared > rounds / 8, "{ran} runs, {shared} with a slot less");
}
