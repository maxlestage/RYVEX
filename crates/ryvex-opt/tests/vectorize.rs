//! The vectorizer: what it takes, what it refuses and why, and that the
//! loops compute the same, in the interpreter, for every number of turns
//! from 0 to 40 and distances of -20 to 20 elements between what is written
//! and what is read. (The loops of C programs, run on the
//! processors, are in `ryvex-cli/tests/vector_loops.rs`.)

use ryvex_ir::*;
use ryvex_opt::vectorize::run_why;
use std::fmt::Write;

const FUEL: u64 = 10_000_000;

fn parsed(text: &str) -> Module {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}\n{m}"));
    m
}

/// `main(n, off)`: fills 1024 bytes, calls `f(d, a, b, n)` with `a` at byte
/// 400, `d` `off` bytes after it and `b` at byte 800, and gives a number
/// made of what `f` gives and of every byte.
const MAIN: &str = "
export fn @main(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = slot 1024, 16
  v3:i64 = iconst 0
  v4:i64 = iconst 8
  v5:i64 = iconst 1024
  v6:i64 = iconst 6364136223846793005
  v7:i64 = iconst 31
  v8:i64 = bitcast v2
  jump b1
b1:
  v10:i64 = phi [b0: v3], [b1: v11]
  v11:i64 = add v10, v4
  v12:i64 = mul v11, v6
  v13:i64 = lshr v12, v7
  v14:i64 = xor v12, v13
  v15:i64 = add v8, v10
  v16:ptr = bitcast v15
  store v14, v16
  v18:i8 = icmp ne v11, v5
  br v18, b1, b2
b2:
  v20:i64 = iconst 400
  v21:i64 = add v8, v20
  v22:ptr = bitcast v21
  v23:i64 = add v21, v1
  v24:ptr = bitcast v23
  v25:i64 = add v21, v20
  v26:ptr = bitcast v25
  v27:i64 = call @f(v24, v22, v26, v0)
  jump b3
b3:
  v30:i64 = phi [b2: v3], [b3: v32]
  v31:i64 = phi [b2: v27], [b3: v39]
  v32:i64 = add v30, v4
  v33:i64 = add v8, v30
  v34:ptr = bitcast v33
  v35:i64 = load v34
  v36:i64 = xor v31, v35
  v37:i64 = lshr v36, v7
  v38:i64 = xor v36, v37
  v39:i64 = mul v38, v6
  v40:i8 = icmp ne v32, v5
  br v40, b3, b4
b4:
  ret v39
}
";

/// The loop `body`, one block `b1` that goes on to itself, of a function of
/// `d`, `a`, `b` and `n` (`v0` to `v3`): the counter `v10` goes from 0 to
/// `n`, `v11` is the next one, and the values of `phis` come from the entry
/// and the end of the body. `after` is the value given.
fn a_loop(entry: &str, phis: &str, body: &str, after: &str) -> String {
    format!(
        "export fn @f(ptr, ptr, ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = param 2
  v3:i64 = param 3
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = bitcast v0
  v7:i64 = bitcast v1
  v8:i64 = bitcast v2
{entry}
  v9:i8 = icmp sgt v3, v4
  br v9, b1, b2
b1:
  v10:i64 = phi [b0: v4], [b1: v11]
{phis}
{body}
  v11:i64 = add v10, v5
  v12:i8 = icmp slt v11, v3
  br v12, b1, b2
b2:
{after}
}}
"
    )
}

/// `d[i] = op(a[i], b[i])` of elements of a type.
fn elements(ty: &str, shift: u32, op: &str) -> String {
    let body = format!(
        "  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:{ty} = load v23
  v25:i64 = add v8, v21
  v26:ptr = bitcast v25
  v27:{ty} = load v26
  {op}
  v29:i64 = add v6, v21
  v30:ptr = bitcast v29
  store v28, v30"
    );
    a_loop(&format!("  v20:i64 = iconst {shift}"), "", &body, "  ret v4")
}

type Said = std::result::Result<u32, &'static str>;

/// What the pass says of the loops of `f`, and the function after it.
fn vectorized(text: &str, vectors: Vectors) -> (Vec<Said>, Function) {
    let mut f = parsed(text).functions.remove(0);
    let mut said = vec![];
    run_why(&mut f, vectors, &mut |_, r| said.push(r));
    (said, f)
}

const EACH: [Vectors; 2] = [Vectors::Sse2, Vectors::Neon];

/// Checks that the loop is computed on `lanes` lanes, and what it computes.
fn check(text: &str, lanes: u32) {
    let apart = [-20, -9, -8, -7, -1, 0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 20].map(|off| off * 8);
    check_at(&format!("{text}{MAIN}"), [lanes; 2], &apart);
}

/// The same for a program with its `main`, with the bytes between what is
/// written and what is read, for the lanes of each target.
fn check_at(whole: &str, lanes: [u32; 2], apart: &[i64]) {
    let before = parsed(whole);
    let run = |m: &Module| -> Vec<(u64, i64, i64)> {
        let mut out = vec![];
        for &off in apart {
            for n in 0..=40u64 {
                let r = interp::run(m, "main", &[n, off as u64], FUEL).unwrap_or_else(|e| panic!("{e}\n{m}"));
                out.push((n, off, r.code));
            }
        }
        out
    };
    let want = run(&before);
    for (vectors, lanes) in EACH.into_iter().zip(lanes) {
        let mut after = before.clone();
        let mut said = vec![];
        run_why(&mut after.functions[0], vectors, &mut |_, r| said.push(r));
        assert_eq!(said, [Ok(lanes)], "{vectors:?}\n{whole}");
        verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
        for (want, got) in want.iter().zip(run(&after)) {
            assert_eq!(*want, got, "{vectors:?} (turns, bytes apart, result)\n{after}");
        }
    }
}

fn refused(text: &str, why: &str) {
    for vectors in EACH {
        let (said, _) = vectorized(text, vectors);
        assert_eq!(said, [Err(why)], "{vectors:?}\n{text}");
    }
}

#[test]
fn element_by_element() {
    check(&elements("i8", 0, "v28:i8 = add v24, v27"), 16);
    check(&elements("i16", 1, "v28:i16 = mul v24, v27"), 16);
    check(&elements("i32", 2, "v28:i32 = xor v24, v27"), 8);
    check(&elements("i64", 3, "v28:i64 = sub v24, v27"), 4);
    check(&elements("ptr", 3, "v28:ptr = or v24, v27"), 4);
    check(&elements("f32", 2, "v28:f32 = fmul v24, v27"), 8);
    check(&elements("f64", 3, "v28:f64 = fmuladd v24, v27, v24"), 4);
}

#[test]
fn what_vectors_do_not_compute() {
    let why = "an operation that vectors do not compute";
    refused(&elements("i64", 3, "v28:i64 = mul v24, v27"), why);
    refused(&elements("f64", 3, "v28:f64 = call @sin(v24)"), "a call or another effect");
    refused(&elements("i32", 2, "v28:i32 = sdiv v24, v27"), "a division that may stop the program");
    // A shift by a count of each lane.
    refused(&elements("i32", 2, "v28:i32 = shl v24, v27"), why);
    let opaque = elements("i32", 2, "v28:i32 = call @__atomic_load_4(v23, v3)");
    refused(&opaque, "a call or another effect");
}

/// `d[i] = last; last = a[i];`: what a turn leaves to the next one is only
/// written, by an instruction without a value.
#[test]
fn the_value_of_the_turn_before() {
    let body = "  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:i16 = load v23
  v25:i64 = add v6, v21
  v26:ptr = bitcast v25
  store v13, v26";
    let phi = "  v13:i16 = phi [b0: v19], [b1: v24]";
    refused(
        &a_loop("  v20:i64 = iconst 1\n  v19:i16 = iconst 0", phi, body, "  ret v4"),
        "a value of the turn before that is no counter nor a reduction",
    );
}

/// `p[i + distance] = p[i] + 1` of `i32`s.
fn along(distance: i64) -> String {
    let body = format!(
        "  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:i32 = load v23
  v28:i32 = add v24, v19
  store v28, v23{:+}",
        4 * distance
    );
    a_loop("  v20:i64 = iconst 2\n  v19:i32 = iconst 1", "", &body, "  ret v4")
}

#[test]
fn a_store_close_after_a_load() {
    let why = "a turn reads or writes what a turn close to it writes";
    for distance in 1..8 {
        refused(&along(distance), why);
    }
    for distance in [-9, -8, -1, 0, 8, 9] {
        check(&along(distance), 8);
    }
}

/// The turn `i` at the elements `n - 1 - i` of `d` and `b`, or of the
/// arrays named: from the last to the first, or towards one another.
fn turned(ty: &str, shift: u32, down: &str, op: &str) -> String {
    let at = |name: char| if down.contains(name) { "v32" } else { "v21" };
    let body = format!(
        "  v21:i64 = shl v10, v20
  v31:i64 = sub v19, v10
  v32:i64 = shl v31, v20
  v22:i64 = add v7, {}
  v23:ptr = bitcast v22
  v24:{ty} = load v23
  v25:i64 = add v8, {}
  v26:ptr = bitcast v25
  v27:{ty} = load v26
  {op}
  v29:i64 = add v6, {}
  v30:ptr = bitcast v29
  store v28, v30",
        at('a'),
        at('b'),
        at('d')
    );
    a_loop(&format!("  v20:i64 = iconst {shift}\n  v19:i64 = sub v3, v5"), "", &body, "  ret v4")
}

/// Accesses that go down through the memory, all of them or some.
#[test]
fn from_the_last_element_to_the_first() {
    for (ty, shift, lanes, downs) in [
        ("i8", 0, 16, &["dab", "d"][..]),
        ("i16", 1, 16, &["ab"]),
        ("i32", 2, 8, &["dab", "a", "db"]),
        ("i64", 3, 4, &["d"]),
    ] {
        for down in downs {
            check(&turned(ty, shift, down, &format!("v28:{ty} = sub v24, v27")), lanes);
        }
    }
    check(&turned("f32", 2, "a", "v28:f32 = fsub v24, v27"), 8);
    check(&turned("f64", 3, "dab", "v28:f64 = fsub v24, v27"), 4);
    // The number of the turn, in the lanes of each order.
    for down in ["dab", "b"] {
        check(&turned("i32", 2, down, "v40:i32 = trunc v10\n  v41:i32 = xor v24, v27\n  v28:i32 = add v40, v41"), 8);
    }
}

/// `p[-i + distance] = p[-i] + 1` of `i32`s: a store above the load is now
/// one that a turn after it does not read.
#[test]
fn a_store_close_after_a_load_going_down() {
    let along = |distance: i64| {
        let body = format!(
            "  v21:i64 = shl v10, v20
  v22:i64 = sub v18, v21
  v23:ptr = bitcast v22
  v24:i32 = load v23
  v28:i32 = add v24, v19
  store v28, v23{:+}",
            4 * distance
        );
        a_loop(
            "  v20:i64 = iconst 2\n  v19:i32 = iconst 1\n  v18:i64 = add v7, v7\n  v17:i64 = sub v18, v7",
            "",
            &body,
            "  ret v4",
        )
        .replace("v22:i64 = sub v18", "v22:i64 = sub v17")
    };
    for distance in 1..8 {
        refused(&along(-distance), "a turn reads or writes what a turn close to it writes");
    }
    for distance in [-9, -8, 0, 1, 7, 8, 9] {
        check(&along(distance), 8);
    }
}

/// A loop whose turn makes `ops`: `x = load a k o` or `store x d k o`, at the
/// element `k * i + o` of an array, or any instruction, whose values are
/// named.
fn by_two(ty: &str, shift: u32, ops: &[&str]) -> String {
    let mut body = String::new();
    let mut names: Vec<(String, u32)> = vec![];
    for (i, op) in ops.iter().enumerate() {
        let mut next = 40 + 10 * i as u32;
        let words: Vec<&str> = op.split(' ').collect();
        let rename = |text: &str| {
            let of = |w: &str| match names.iter().rev().find(|n| n.0 == w.trim_end_matches(',')) {
                Some(n) => format!("v{}{}", n.1, if w.ends_with(',') { "," } else { "" }),
                None => w.into(),
            };
            text.split(' ').map(of).collect::<Vec<_>>().join(" ")
        };
        let mut address = |array: &str, k: &str, o: &str| {
            let base = match array {
                "d" => 6,
                "a" => 7,
                _ => 8,
            };
            let _ = write!(
                body,
                "  v{next}:i64 = iconst {k}
  v{}:i64 = mul v10, v{next}
  v{}:i64 = iconst {o}
  v{}:i64 = add v{}, v{}
  v{}:i64 = shl v{}, v20
  v{}:i64 = add v{base}, v{}
  v{}:ptr = bitcast v{}\n",
                next + 1,
                next + 2,
                next + 3,
                next + 1,
                next + 2,
                next + 4,
                next + 3,
                next + 5,
                next + 4,
                next + 6,
                next + 5
            );
            next += 7;
            next - 1
        };
        match words[..] {
            [name, "=", "load", array, k, o] => {
                let p = address(array, k, o);
                let _ = writeln!(body, "  v{next}:{ty} = load v{p}");
                names.push((name.into(), next));
            }
            ["store", x, array, k, o] => {
                let x = rename(x);
                let p = address(array, k, o);
                let _ = writeln!(body, "  store {x}, v{p}");
            }
            _ => {
                let (name, rest) = op.split_once(" = ").expect("a value");
                let (name, t) = name.split_once(':').unwrap_or((name, ty));
                let _ = writeln!(body, "  v{next}:{t} = {}", rename(rest));
                names.push((name.into(), next));
            }
        }
    }
    a_loop(&format!("  v20:i64 = iconst {shift}\n  v19:i32 = iconst 1"), "", &body, "  ret v4")
}

/// [`check_at`], in arrays where the turns pass over two elements, with what
/// is written from 24 elements before what is read to 24 after it.
fn check_two(ty: &str, ops: &[&str], lanes: [u32; 2]) {
    let shift = match ty {
        "i8" => 0,
        "i16" => 1,
        "i32" | "f32" => 2,
        _ => 3,
    };
    let main = MAIN.replace(" 1024", " 4096").replace("iconst 400", "iconst 1344");
    let apart: Vec<i64> =
        [-33, -32, -17, -16, -3, -2, -1, 0, 1, 2, 3, 15, 16, 31, 32, 64].iter().map(|k| k << shift).collect();
    check_at(&format!("{}{main}", by_two(ty, shift, ops)), lanes, &apart);
}

/// Every other element, or both in turn: the loads.
#[test]
fn one_element_of_two_read() {
    let types = [("i8", [16; 2]), ("i16", [16; 2]), ("i32", [8; 2]), ("f32", [8; 2])];
    for (ty, lanes) in types {
        for first in ["0", "1", "-1"] {
            check_two(ty, &[&format!("x = load a 2 {first}"), "store x d 1 0"], lanes);
        }
    }
    // Down, and towards one another.
    for (ty, lanes) in types {
        check_two(ty, &["x = load a -2 80", "store x d -1 40"], lanes);
        check_two(ty, &["x = load a -2 81", "store x d 1 0"], lanes);
    }
    let both = ["x = load a 2 0", "y = load a 2 1"];
    let of = |more: &[&'static str]| [&both[..], more].concat();
    for (ty, lanes) in [("i8", [16; 2]), ("i16", [8, 16]), ("i32", [8; 2])] {
        check_two(ty, &of(&["z = sub x, y", "store z d 1 0"]), lanes);
        // Written apart.
        check_two(ty, &["x = load a 2 0", "store x d 1 0", "y = load a 2 1", "store y b 1 0"], lanes);
    }
    check_two("i64", &of(&["z = xor x, y", "store z d 1 0"]), [4; 2]);
    check_two("f64", &of(&["z = fsub y, x", "store z d 1 0"]), [4; 2]);
    // Extended where they are.
    for (ty, ext) in [("i8", "zext"), ("i8", "sext"), ("i16", "zext"), ("i16", "sext")] {
        let ops =
            [&format!("p:i32 = {ext} x")[..], &format!("q:i32 = {ext} y"), "r:i32 = add p, q", "s:i32 = ashr r, v19"];
        let ops: Vec<&str> = both.iter().copied().chain(ops).chain(["z = trunc s", "store z d 1 0"]).collect();
        // The mean of two words is one operation of NEON.
        let lanes = match (ty, ext) {
            ("i8", _) => [16; 2],
            (_, "zext") => [8, 16],
            _ => [8; 2],
        };
        check_two(ty, &ops, lanes);
    }
    // Three elements: the middle one is one of two on each side.
    check_two("i8", &of(&["t = load a 2 2", "u = xor x, t", "z = sub u, y", "store z d 1 0"]), [16; 2]);
}

/// Both elements of two written together, the first waiting for the second.
#[test]
fn both_elements_of_two_written() {
    for (ty, lanes) in [("i8", 16), ("i16", 16), ("i32", 8), ("f32", 8)] {
        // What the second stores is read after the first.
        check_two(ty, &["x = load a 1 0", "store x d 2 0", "y = load a 1 40", "store y d 2 1"], [lanes; 2]);
        // The high one first, and exchanged.
        let sse2 = if ty == "i16" { 8 } else { lanes };
        check_two(ty, &["x = load a 2 0", "store x d 2 1", "y = load a 2 1", "store y d 2 0"], [sse2, lanes]);
        check_two(ty, &["x = load a 1 0", "store x d 2 2", "store x d 2 1"], [lanes; 2]);
        // Down.
        check_two(ty, &["x = load a -1 40", "store x d -2 80", "store x d -2 81"], [lanes; 2]);
    }
    check_two("i8", &["x = load a 2 0", "y = load a 2 1", "z = add x, y", "store z d 2 0", "store y d 2 1"], [16; 2]);
    check_two(
        "f64",
        &[
            "x = load a 2 0",
            "y = load a 2 1",
            "z = fadd x, y",
            "w = fsub x, y",
            "u = fmul z, w",
            "store z d 2 0",
            "store u d 2 1",
        ],
        [2; 2],
    );
    // In place, each written before the other is read.
    check_two(
        "i16",
        &["x = load d 2 0", "z = add x, x", "store z d 2 0", "y = load d 2 1", "w = sub y, x", "store w d 2 1"],
        [8; 2],
    );
}

#[test]
fn one_element_of_two_written() {
    let refuse = |ops: &[&str], why: &str| refused(&by_two("i32", 2, ops), why);
    refuse(&["x = load a 1 0", "store x d 2 0"], "a store of one element of two");
    refuse(&["x = load a 1 0", "store x d 2 0", "store x d 2 0", "store x d 2 1"], "a store of one element of two");
    refuse(&["x = load a 3 0", "store x d 1 0"], "an access that does not go from an element to the next");
    refuse(&["x = load a 2 0", "store x d -2 0", "store x d 2 1"], "a store of one element of two");
    // The second is read once the first is written, where it is.
    let close = "a turn reads or writes what a turn close to it writes";
    refuse(&["x = load a 1 0", "store x d 2 0", "y = load d 2 0", "store y d 2 1"], close);
    // What a turn writes, a turn after it reads.
    refuse(&["x = load d 2 0", "store x d 2 2", "store x d 2 3"], close);
    refuse(&["x = load d 2 1", "store x d 2 6", "store x d 2 7"], close);
}

/// `for (i = 0; i < n; i += 2)`, `n` odd or not: the counters of 8 bits go
/// past the end of their type.
#[test]
fn counters_that_grow_by_two() {
    let body = "  v20:i64 = add v7, v13
  v21:ptr = bitcast v20
  v22:i8 = load v21
  v23:i8 = load v21+1
  v24:i64 = add v6, v13
  v25:ptr = bitcast v24
  store v23, v25
  store v22, v25+1
  v40:i64 = add v13, v18";
    let text = a_loop("  v18:i64 = iconst 2", "  v13:i64 = phi [b0: v4], [b1: v40]", body, "  ret v4");
    let main = MAIN.replace(" 1024", " 4096").replace("iconst 400", "iconst 1344");
    let apart = [-64, -3, -2, 0, 1, 2, 3, 31, 32, 64];
    for (c, first) in [("slt", 0), ("sle", 0), ("ult", 0), ("ule", 1), ("sle", 3)] {
        let whole = text
            .replace("v12:i8 = icmp slt v11, v3", &format!("v12:i8 = icmp {c} v40, v3"))
            .replace("v9:i8 = icmp sgt v3, v4", &format!("v16:i64 = iconst {first}\n  v9:i8 = icmp {c} v16, v3"))
            .replace("v13:i64 = phi [b0: v4]", "v13:i64 = phi [b0: v16]");
        check_at(&format!("{whole}{main}"), [16; 2], &apart);
    }
}

/// `d[i] = a[i] > y ? a[i] - y : 0` in lanes as wide as the elements, `y`
/// an element of `b` or any number that does not change.
#[test]
fn subtractions_that_stop_at_0() {
    let of = |ty: &str, shift: u32, y: &str, choice: &str| {
        let op = format!(
            "v40:i32 = zext v24
  v41:i32 = {y}
  {choice}
  v28:{ty} = trunc v44"
        );
        let whole = elements(ty, shift, &op);
        whole.replace(
            "  v20:i64 = iconst",
            "  v18:i32 = trunc v3\n  v19:i32 = iconst 0\n  v17:i32 = sub v19, v18\n  v20:i64 = iconst",
        )
    };
    let greater = "v42:i8 = icmp uge v40, v41\n  v43:i32 = sub v40, v41\n  v44:i32 = select v42, v43, v19";
    let less = "v42:i8 = icmp ule v40, v41\n  v43:i32 = sub v40, v41\n  v44:i32 = select v42, v19, v43";
    // The number of the turns, and a number that no lane holds, which gives 0.
    for (ty, shift, y, choice) in [
        ("i8", 0, "zext v27", less),
        ("i8", 0, "copy v17", greater),
        ("i16", 1, "zext v27", greater),
        ("i16", 1, "copy v18", less),
        ("i16", 1, "copy v17", greater),
    ] {
        check(&of(ty, shift, y, choice), 16);
    }
}

#[test]
fn reductions() {
    let sum = |ty: &str, op: &str| {
        let body = format!(
            "  v22:i64 = add v7, v10
  v23:ptr = bitcast v22
  v24:i8 = load v23
  v25:i32 = zext v24
  {op}"
        );
        let after = format!("  v31:{ty} = phi [b0: v19], [b1: v30]\n  v32:i64 = zext v31\n  ret v32");
        a_loop(&format!("  v19:{ty} = iconst 7"), &format!("  v20:{ty} = phi [b0: v19], [b1: v30]"), &body, &after)
    };
    check(&sum("i32", "v30:i32 = add v20, v25"), 16);
    check(&sum("i32", "v30:i32 = sub v20, v25"), 16);
    check(&sum("i8", "v30:i8 = and v20, v24"), 16);
    check(&sum("i8", "v30:i8 = or v20, v24"), 16);
    check(&sum("i8", "v30:i8 = xor v24, v20"), 16);
    check(&sum("i8", "v29:i8 = icmp ugt v24, v20\n  v30:i8 = select v29, v24, v20"), 16);
    check(&sum("i8", "v29:i8 = icmp slt v20, v24\n  v30:i8 = select v29, v20, v24"), 16);
    check(
        &sum(
            "i8",
            "v26:i32 = zext v20\n  v27:i8 = icmp sge v26, v25\n  v28:i32 = select v27, v25, v26\n  v30:i8 = trunc v28",
        ),
        16,
    );
    // Bytes compared as integers of 32 bits, and what the loop starts with,
    // which may be no byte.
    for first in ["7", "300", "4294967000"] {
        for c in ["slt", "sge", "ult", "ugt"] {
            for bytes in ["zext v24", "sext v24"] {
                let op = format!("v29:i32 = {bytes}\n  v28:i8 = icmp {c} v29, v20\n  v30:i32 = select v28, v29, v20");
                check(&sum("i32", &op).replace("iconst 7", &format!("iconst {first}")), 16);
            }
        }
    }
    // Neither the order nor the operations of a reduction.
    let why = "a value of the turn before that is no counter nor a reduction";
    refused(&sum("i32", "v29:i32 = add v20, v25\n  v30:i32 = xor v29, v25"), why);
    refused(&sum("i32", "v30:i32 = sub v25, v20"), why);
    refused(&sum("i32", "v29:i32 = add v20, v20\n  v30:i32 = add v29, v25"), why);
    // The maximum of `x` and of what it was plus 1.
    refused(&sum("i32", "v28:i32 = add v20, v25\n  v29:i8 = icmp sgt v28, v20\n  v30:i32 = select v29, v28, v20"), why);
}

/// Several reductions of one loop are written in the same order each time:
/// the same program gives the same object.
#[test]
fn the_same_code_each_time() {
    let of = |f: &dyn Fn(u32) -> String| (0..6).map(f).collect::<Vec<_>>().join("\n");
    let phis = of(&|k| format!("  v{}:i32 = phi [b0: v19], [b1: v{}]", 20 + k, 40 + k));
    let ops = of(&|k| format!("  v{}:i32 = {} v{}, v33", 40 + k, ["add", "xor", "or"][k as usize % 3], 20 + k));
    let body =
        format!("  v30:i64 = add v7, v10\n  v31:ptr = bitcast v30\n  v32:i8 = load v31\n  v33:i32 = zext v32\n{ops}");
    let ends = of(&|k| format!("  v{}:i32 = phi [b0: v19], [b1: v{}]", 50 + k, 40 + k));
    let sums = of(&|k| format!("  v{}:i32 = add v{}, v{}", 61 + k, if k == 0 { 50 } else { 60 + k }, 50 + k));
    let after = format!("{ends}\n{sums}\n  v70:i64 = zext v66\n  ret v70");
    let text = a_loop("  v19:i32 = iconst 7", &phis, &body, &after);
    check(&text, 16);
    for vectors in EACH {
        let first = vectorized(&text, vectors).1.to_string();
        for _ in 0..20 {
            assert!(vectorized(&text, vectors).1.to_string() == first, "{vectors:?}");
        }
    }
}

/// Numbers computed in lanes narrower than their type: the counts of
/// shifts, the signs and the comparisons are those of the type.
#[test]
fn narrow_lanes() {
    let bytes = |op: &str| {
        let op = format!("v31:i32 = zext v24\n  v32:i32 = sext v27\n  {op}\n  v28:i8 = trunc v40");
        // The constants, in the entry of the function.
        let constants = "  v20:i64 = iconst 0
  v14:i32 = iconst 20
  v15:i32 = iconst 9
  v16:i32 = iconst 1
  v17:i32 = iconst 200";
        elements("i8", 0, &op).replacen("  v20:i64 = iconst 0", constants, 1)
    };
    check(&bytes("v40:i32 = lshr v31, v14"), 16);
    check(&bytes("v40:i32 = ashr v32, v15"), 16);
    check(&bytes("v33:i32 = add v31, v32\n  v40:i32 = ashr v33, v16"), 16);
    check(&bytes("v33:i32 = mul v31, v31\n  v40:i32 = lshr v33, v15"), 16);
    check(&bytes("v33:i8 = icmp slt v31, v32\n  v40:i32 = select v33, v31, v14"), 16);
    check(&bytes("v33:i8 = icmp ugt v31, v17\n  v40:i32 = zext v33"), 16);
    check(&bytes("v33:i32 = sub v31, v32\n  v34:i8 = icmp eq v33, v17\n  v40:i32 = select v34, v31, v32"), 16);
}

/// Sums of numbers narrower than they are, of their products and of their
/// differences, and the means, in lanes as narrow as the elements.
#[test]
fn operations_that_widen() {
    let sum = |ty: &str, shift: u32, to: &str, op: &str| {
        let body = format!(
            "  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:{ty} = load v23
  v25:i64 = add v8, v21
  v26:ptr = bitcast v25
  v27:{ty} = load v26
{op}"
        );
        let entry =
            format!("  v20:i64 = iconst {shift}\n  v19:{to} = iconst 5\n  v18:i32 = iconst 0\n  v17:i32 = iconst 1");
        let phi = format!("  v13:{to} = phi [b0: v19], [b1: v14]");
        let out = format!("  v15:{to} = phi [b0: v19], [b1: v14]");
        let last = match to {
            "i64" => "  ret v15",
            _ => "  v16:i64 = zext v15\n  ret v16",
        };
        a_loop(&entry, &phi, &body, &format!("{out}\n{last}"))
    };
    let both = |ext: &str| format!("  v50:i32 = {ext} v24\n  v51:i32 = {ext} v27\n");
    for (ty, shift, ext, lanes) in [("i8", 0, "zext", 16), ("i8", 0, "sext", 16), ("i16", 1, "sext", 16)] {
        let one = both(ext) + "  v14:i32 = add v13, v50";
        check(&sum(ty, shift, "i32", &one), lanes);
        let product = both(ext) + "  v52:i32 = mul v50, v51\n  v14:i32 = sub v13, v52";
        check(&sum(ty, shift, "i32", &product), lanes);
    }
    check(&sum("i8", 0, "i64", "  v50:i64 = zext v24\n  v14:i64 = add v13, v50"), 16);
    check(&sum("i8", 0, "i16", "  v50:i16 = zext v24\n  v14:i16 = sub v13, v50"), 16);
    let apart = "  v52:i32 = sub v50, v51\n  v53:i8 = icmp slt v52, v18\n  v54:i32 = neg v52
  v55:i32 = select v53, v54, v52\n";
    check(&sum("i8", 0, "i32", &(both("zext") + apart + "  v14:i32 = add v13, v55")), 16);
    let whole = |ty: &str, shift: u32, op: &str| {
        let text = elements(ty, shift, &format!("{}{op}\n  v28:{ty} = trunc v55", both("zext")));
        text.replace("  v20:i64 = iconst", "  v18:i32 = iconst 0\n  v17:i32 = iconst 1\n  v20:i64 = iconst")
    };
    for (ty, shift) in [("i8", 0), ("i16", 1)] {
        check(&whole(ty, shift, apart), 16);
        let up = "  v52:i32 = add v50, v17\n  v53:i32 = add v51, v52\n  v55:i32 = ashr v53, v17";
        check(&whole(ty, shift, up), 16);
    }
    check(&whole("i8", 0, "  v53:i32 = add v51, v50\n  v55:i32 = lshr v53, v17"), 16);
    // The 1 of a mean, made of two numbers of 64 bits.
    let mean = "  v50:i64 = zext v24\n  v51:i64 = zext v27\n  v52:i64 = add v50, v60\n  v53:i64 = add v52, v51
  v54:i64 = add v53, v61\n  v55:i64 = lshr v54, v62\n  v28:i8 = trunc v55";
    let text = elements("i8", 0, mean);
    let constants = "  v60:i64 = iconst -1\n  v61:i64 = iconst 2\n  v62:i64 = iconst 1\n  v20:i64 = iconst";
    check(&text.replace("  v20:i64 = iconst", constants), 16);
    // Products as wide as they are.
    let product = both("sext") + "  v28:i32 = mul v50, v51";
    let text =
        elements("i16", 1, &product).replace("v29:i64 = add v6, v21", "v36:i64 = shl v21, v5\n  v29:i64 = add v6, v36");
    check(&text, 8);
}

#[test]
fn a_sum_of_floats_keeps_its_order() {
    let body = "  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:f32 = load v23
  v30:f32 = fadd v18, v24";
    let after = "  v31:f32 = phi [b0: v19], [b1: v30]\n  v32:i32 = bitcast v31\n  v33:i64 = zext v32\n  ret v33";
    let entry = "  v20:i64 = iconst 2\n  v19:f32 = fconst 0.0";
    let text = a_loop(entry, "  v18:f32 = phi [b0: v19], [b1: v30]", body, after);
    refused(&text, "a reduction of floats, whose order counts");
}

/// `do { *d++ = *a++; } while (d < e);`, which copies some more bytes than
/// asked, a few most of the time: worth vectors for bytes, but not when a
/// vector holds two elements.
#[test]
fn copies_of_a_few_elements() {
    let copy = |ty: &str, bytes: u32| {
        format!(
            "export fn @f(ptr, ptr, ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v3:i64 = param 3
  v4:i64 = iconst {bytes}
  v5:i64 = bitcast v0
  v6:i64 = bitcast v1
  v7:i64 = add v5, v3
  jump b1
b1:
  v8:i64 = phi [b0: v5], [b1: v14]
  v9:i64 = phi [b0: v6], [b1: v15]
  v10:ptr = bitcast v9
  v11:{ty} = load v10
  v12:ptr = bitcast v8
  store v11, v12
  v14:i64 = add v8, v4
  v15:i64 = add v9, v4
  v16:i8 = icmp ult v14, v7
  br v16, b1, b2
b2:
  ret v3
}}
"
        )
    };
    check(&copy("i8", 1), 16);
    refused(&copy("i64", 8), "too much before the vectors for a few turns");
}

/// A decoder: `for (;;) { if (op < len) do *out++ = *from++; while (--op); }`.
/// The test says nothing of the turns, and the loop around makes the copy
/// again and again: bytes too are not worth vectors. They are when the test
/// is `op > 0`.
#[test]
fn copies_of_a_few_bytes_in_a_loop() {
    let decoder = |test: &str| {
        format!(
            "export fn @f(ptr, ptr, i64, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = param 3
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = bitcast v0
  v7:i64 = bitcast v1
  jump b1
b1:
  v8:i64 = phi [b0: v3], [b4: v9]
  v9:i64 = sub v8, v5
  v24:i64 = add v6, v8
  v10:ptr = bitcast v24
  v11:i64 = load v10
  v12:i8 = {test}
  br v12, b2, b4
b2:
  jump b3
b3:
  v13:i64 = phi [b2: v11], [b3: v20]
  v14:i64 = phi [b2: v6], [b3: v18]
  v15:i64 = phi [b2: v7], [b3: v19]
  v16:ptr = bitcast v15
  v17:i8 = load v16
  v21:ptr = bitcast v14
  store v17, v21
  v18:i64 = add v14, v5
  v19:i64 = add v15, v5
  v20:i64 = sub v13, v5
  v22:i8 = icmp ne v20, v4
  br v22, b3, b4
b4:
  v23:i8 = icmp ne v9, v4
  br v23, b1, b5
b5:
  ret v4
}}
"
        )
    };
    refused(&decoder("icmp ult v11, v2"), "too much before the vectors for a few turns");
    for vectors in EACH {
        assert_eq!(vectorized(&decoder("icmp ugt v11, v4"), vectors).0, [Ok(16)], "{vectors:?}");
    }
}

/// The branches inside a loop, whose arms only compute.
#[test]
fn branches_inside() {
    let text = "export fn @f(ptr, ptr, ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v3:i64 = param 3
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i32 = iconst 255
  v7:i32 = iconst 0
  v8:i64 = iconst 2
  v9:i64 = bitcast v0
  v10:i64 = bitcast v1
  v11:i8 = icmp sgt v3, v4
  br v11, b1, b6
b1:
  v12:i64 = phi [b0: v4], [b5: v13]
  v13:i64 = add v12, v5
  v14:i64 = shl v12, v8
  v15:i64 = add v10, v14
  v16:ptr = bitcast v15
  v17:i32 = load v16
  v18:i8 = icmp slt v17, v7
  br v18, b5, b2
b2:
  v19:i8 = icmp sgt v17, v6
  br v19, b3, b4
b3:
  jump b5
b4:
  v20:i32 = sub v6, v17
  jump b5
b5:
  v21:i32 = phi [b1: v7], [b3: v6], [b4: v20]
  v22:i64 = add v9, v14
  v23:ptr = bitcast v22
  store v21, v23
  v25:i8 = icmp slt v13, v3
  br v25, b1, b6
b6:
  ret v4
}
";
    check(text, 4);
    // What only some turns read is not read for all.
    let loads = text.replace("v20:i32 = sub v6, v17", "v20:i32 = load v1+4096");
    refused(&loads, "an access of memory on some turns only");
}

/// The marks for a debugger change nothing in the code made, and none
/// names, in the vector loop or after it, a value that is not the one of
/// the variable.
#[test]
fn marks_for_a_debugger() {
    let with = elements("i32", 2, "debug 0, v10\n  v28:i32 = xor v24, v27\n  debug 1, v28");
    let without = elements("i32", 2, "v28:i32 = xor v24, v27");
    for vectors in EACH {
        let (_, f) = vectorized(&with, vectors);
        let (_, g) = vectorized(&without, vectors);
        let code = |f: &Function| -> Vec<Vec<Inst>> {
            let of = |b: &BlockData| {
                b.insts.iter().map(|&v| f.inst(v).clone()).filter(|i| !i.is_debug()).collect::<Vec<Inst>>()
            };
            f.blocks.iter().map(of).collect()
        };
        assert_eq!(
            code(&f).iter().map(Vec::len).collect::<Vec<_>>(),
            code(&g).iter().map(Vec::len).collect::<Vec<_>>()
        );
        let vector = |b: &BlockData| b.insts.iter().any(|&v| matches!(f.ty(v), Some(Type::Vector(_))));
        let looping = |b: Block| vector(f.block(b)) && f.block(b).term.successors().contains(&b);
        let b = f.block_ids().find(|&b| looping(b)).expect("a vector loop");
        let marks: Vec<&Inst> = f.block(b).insts.iter().map(|&v| f.inst(v)).filter(|i| i.is_debug()).collect();
        assert_eq!(marks, [&Inst::Debug(0, DebugValue::Unknown), &Inst::Debug(1, DebugValue::Unknown)]);
    }
}

/// Nothing without vectors, for pointers of 32 bits, or twice.
#[test]
fn functions_left_as_they_are() {
    let text = elements("i32", 2, "v28:i32 = xor v24, v27");
    let (said, f) = vectorized(&text, Vectors::None);
    assert!(said.is_empty() && f == parsed(&text).functions[0]);
    let (_, mut f) = vectorized(&text, Vectors::Sse2);
    let once = f.clone();
    assert!(!run_why(&mut f, Vectors::Sse2, &mut |_, _| {}) && f == once);
    for layout in [DataLayout::ILP32.with_vectors(Vectors::Sse2), DataLayout::LP64, DataLayout::LP64_BIG] {
        let pass = ryvex_opt::function_passes_for(layout).into_iter().find(|p| p.0 == "vectorize").unwrap().1;
        assert!(!pass(&mut parsed(&text).functions[0]), "{layout:?}");
    }
    let strict = text.replace("-> i64 {", "-> i64 strictfp {");
    assert!(vectorized(&strict, Vectors::Sse2).0.is_empty());
}

/// `main(n, how)`: calls `f(a, b, n)`, `a` and `b` being filled with 7, a
/// number of bytes after a multiple of 16 that the first and the second bytes
/// of `how` say, and gives what it gives. The elements of `a` of the turns
/// that the third says and 3 after it are 9, those before the first one too.
fn main_of_searches(ty: &str, shift: u32) -> String {
    let of = if ty.starts_with('f') { "bitcast v41" } else { "trunc v40" };
    let of = if ty == "i64" { "copy v40" } else { of };
    let int = if ty.ends_with("32") { "  v41:i32 = trunc v40" } else { "  v41:i64 = copy v40" };
    format!(
        "
export fn @main(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = slot 1024, 16
  v3:i64 = iconst 0
  v4:i64 = iconst 8
  v5:i64 = iconst 1024
  v6:i64 = iconst 506381209866536711
  v8:i64 = bitcast v2
  jump b1
b1:
  v10:i64 = phi [b0: v3], [b1: v11]
  v11:i64 = add v10, v4
  v15:i64 = add v8, v10
  v16:ptr = bitcast v15
  store v6, v16
  v18:i8 = icmp ne v11, v5
  br v18, b1, b2
b2:
  v20:i64 = iconst 255
  v21:i64 = and v1, v20
  v22:i64 = lshr v1, v4
  v23:i64 = and v22, v20
  v24:i64 = lshr v22, v4
  v25:i64 = iconst 64
  v26:i64 = iconst 512
  v27:i64 = add v8, v25
  v28:i64 = add v27, v21
  v29:i64 = add v8, v26
  v30:i64 = add v29, v23
  v31:ptr = bitcast v28
  v32:ptr = bitcast v30
  v33:i64 = iconst {shift}
  v34:i64 = shl v24, v33
  v35:i64 = add v28, v34
  v36:ptr = bitcast v35
  v40:i64 = iconst 651061555542690057
{int}
  v42:{ty} = {of}
  store v42, v36
  store v42, v36+{}
  store v42, v31-{}
  v43:i64 = call @f(v31, v32, v0)
  ret v43
}}
",
        3 << shift,
        1 << shift
    )
}

/// A loop that goes from an element to the next of `a` and `b`, read in
/// `v24` and `v27`, and leaves when `v30` holds, computed by `op`: gives the
/// turn, or -1 after `n`. The turns are counted at the end of each, or at
/// the start of it.
fn search(ty: &str, shift: u32, op: &str, at_end: bool) -> String {
    let second = if op.contains("v27") { format!("  v27:{ty} = load v26\n") } else { String::new() };
    let body = format!(
        "  v21:i64 = shl v10, v20
  v22:i64 = add v6, v21
  v23:ptr = bitcast v22
  v24:{ty} = load v23
  v25:i64 = add v7, v21
  v26:ptr = bitcast v25
{second}  {op}"
    );
    let turn = if at_end {
        format!(
            "  v13:i8 = icmp sgt v2, v4
  br v13, b1, b4
b1:
  v10:i64 = phi [b0: v4], [b2: v11]
{body}
  br v30, b3, b2
b2:
  v11:i64 = add v10, v5
  v12:i8 = icmp slt v11, v2
  br v12, b1, b4"
        )
    } else {
        format!(
            "  jump b1
b1:
  v10:i64 = phi [b0: v4], [b2: v11]
  v12:i8 = icmp ult v10, v2
  br v12, b2, b4
b2:
{body}
  v11:i64 = add v10, v5
  br v30, b3, b1"
        )
    };
    format!(
        "export fn @f(ptr, ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = bitcast v0
  v7:i64 = bitcast v1
  v20:i64 = iconst {shift}
{turn}
b3:
  ret v10
b4:
  v14:i64 = iconst -1
  ret v14
}}
"
    )
}

fn check_search(ty: &str, shift: u32, op: &str, at_start: bool) {
    let mut how = vec![];
    for first in [0, 1, 7, 15].map(|k: i64| k << shift & 15) {
        how.extend([0, 1, 2, 7, 14, 15, 16, 17, 29, 33, 39, 41].map(|hit| hit << 16 | first << 8 | first));
        how.push(20 << 16 | ((first + (1 << shift)) & 15) << 8 | first);
    }
    // Arrays between two elements.
    if shift > 0 {
        how.extend([5 << 16 | 0x0101, 20 << 16 | 0x0001, 20 << 16 | 0x0100, 41 << 16 | 0x0101]);
    }
    for at_end in [true, false].into_iter().filter(|e| *e || at_start) {
        let whole = format!("{}{}", search(ty, shift, op, at_end), main_of_searches(ty, shift));
        check_at(&whole, [16 >> shift; 2], &how);
    }
}

/// Loops that leave on what they read, with a known greatest number of
/// turns: `memchr`, `memcmp` and others.
#[test]
fn searches() {
    check_search("i8", 0, "v29:i8 = iconst 9\n  v30:i8 = icmp eq v24, v29", true);
    check_search("i8", 0, "v30:i8 = icmp ne v24, v27", true);
    check_search("i16", 1, "v29:i16 = iconst 2100\n  v30:i8 = icmp ugt v24, v29", true);
    check_search("i16", 1, "v30:i8 = icmp ne v24, v27", true);
    check_search("i32", 2, "v29:i32 = iconst 151587081\n  v30:i8 = icmp eq v24, v29", false);
    check_search("f32", 2, "v30:i8 = fcmp olt v27, v24", false);
}

/// Searches that would read what the loop does not, and loops that do more
/// than search.
#[test]
fn searches_left_as_they_are() {
    let eq = "v30:i8 = icmp eq v24, v27";
    // `a[i] == 0 || a[i] == b[i]`: the element of `b` is not read when the
    // first test leaves.
    let two_tests = search("i8", 0, "v30:i8 = icmp eq v24, v4", true)
        .replace("icmp eq v24, v4", "icmp eq v24, v28")
        .replace("  v20:i64 = iconst 0\n", "  v20:i64 = iconst 0\n  v28:i8 = iconst 0\n")
        .replace(
            "  br v30, b3, b2\nb2:\n",
            "  br v30, b3, b5\nb5:\n  v27:i8 = load v26\n  v31:i8 = icmp eq v24, v27\n  br v31, b3, b2\nb2:\n",
        );
    refused(&two_tests, "a load that a turn may leave before");
    // The same element again is no other.
    let again = two_tests.replace("v27:i8 = load v26", "v27:i8 = load v23");
    for vectors in EACH {
        assert_eq!(vectorized(&again, vectors).0, [Ok(16)], "{again}");
    }
    let beside = search("i8", 0, eq, true).replace("load v26", "load v23+1");
    refused(&beside, "a search in elements beside one another");
    let two = search("i8", 0, eq, true).replace("add v7, v21", "sub v7, v21");
    refused(&two, "a search that does not go from an element to the next");
    let wide = search("i8", 0, eq, true).replace("v27:i8 = load v26", "v28:i16 = load v26\n  v27:i8 = trunc v28");
    refused(&wide, "an access that does not go from an element to the next");
    refused(&search("i64", 3, "v30:i8 = icmp eq v24, v27", true), "a search in elements of 8 bytes");
    let endless = search("i8", 0, eq, true).replace("icmp slt v11, v2", "icmp ne v24, v28");
    let endless = endless.replace("  v20:i64", "  v28:i8 = iconst 0\n  v20:i64");
    refused(&endless, "the number of turns is not known");
    let writes = search("i8", 0, &format!("store v24, v26\n  {eq}"), true);
    refused(&writes, "a search that writes");
    let counts = search("i8", 0, eq, true)
        .replace(
            "  v10:i64 = phi [b0: v4], [b2: v11]\n",
            "  v10:i64 = phi [b0: v4], [b2: v11]\n  v15:i64 = phi [b0: v4], [b2: v17]\n",
        )
        .replace("  v11:i64 = add", "  v16:i64 = zext v24\n  v17:i64 = add v15, v16\n  v11:i64 = add")
        .replace("ret v10", "ret v15");
    refused(&counts, "a search that computes too");
    // A way out by the number of the turn counts them too.
    let turn = search("i8", 0, "v30:i8 = icmp eq v10, v34\n  v31:i8 = icmp eq v24, v27", true)
        .replace("  br v30, b3, b2\nb2:\n", "  br v30, b3, b5\nb5:\n  br v31, b3, b2\nb2:\n");
    for k in [0, 5, 16, 17, 33, 50] {
        let turn = turn.replace("  v20:i64", &format!("  v34:i64 = iconst {k}\n  v20:i64"));
        let whole = format!("{turn}{}", main_of_searches("i8", 0));
        for vectors in EACH {
            assert_eq!(vectorized(&turn, vectors).0, [if k < 16 { Err("too few turns") } else { Ok(16) }], "{turn}");
        }
        if k >= 16 {
            check_at(&whole, [16; 2], &[5, 16, 20, 40].map(|hit| hit << 16 | 0x0303));
        }
    }
}

/// `d[i] = a[i] + b[i]; sum += a[i]` where `i` is compared with a length
/// before each access, as Rust does: `first` and `second` go on or leave to
/// `b3` and `b4`. The lengths `v31` and `v32` are made of the number of turns
/// by `lengths`; `ends` is what follows the ways out.
fn guarded(lengths: &str, first: &str, second: &str, ends: &str) -> String {
    format!(
        "export fn @f(ptr, ptr, ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = param 2
  v3:i64 = param 3
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = bitcast v0
  v7:i64 = bitcast v1
  v8:i64 = bitcast v2
  v20:i64 = iconst 2
  v33:i64 = iconst 7
  v34:i64 = mul v3, v33
  v35:i64 = iconst 37
{lengths}
  v9:i8 = icmp sgt v3, v4
  br v9, b1, b2
b1:
  v10:i64 = phi [b0: v4], [b6: v11]
  v15:i32 = phi [b0: v36], [b6: v16]
  {first}
  br v40, b5, b3
b5:
  v21:i64 = shl v10, v20
  v22:i64 = add v7, v21
  v23:ptr = bitcast v22
  v24:i32 = load v23
  v16:i32 = add v15, v24
  {second}
  br v41, b6, b4
b6:
  v25:i64 = add v8, v21
  v26:ptr = bitcast v25
  v27:i32 = load v26
  v28:i32 = add v24, v27
  v29:i64 = add v6, v21
  v30:ptr = bitcast v29
  store v28, v30
  v11:i64 = add v10, v5
  v12:i8 = icmp slt v11, v3
  br v12, b1, b2
{ends}
}}
"
    )
}

/// Loops with several ways out, all by the number of the turn: the vectors
/// make the turns that pass them all, and the loop as it was the others, that
/// leaves by the right one with the right values.
#[test]
fn ways_out_that_count_the_turns() {
    let lengths = "  v36:i32 = iconst 5
  v31:i64 = urem v34, v35
  v37:i64 = iconst 11
  v38:i64 = mul v3, v37
  v32:i64 = urem v38, v35";
    let below = "v40:i8 = icmp ult v10, v31";
    let second = "v41:i8 = icmp ult v10, v32";
    // What each way out reads is told apart.
    let apart = "b2:
  v50:i32 = phi [b0: v36], [b6: v16]
  v51:i64 = zext v50
  ret v51
b3:
  v52:i64 = shl v10, v5
  v53:i64 = zext v15
  v54:i64 = xor v52, v53
  ret v54
b4:
  v55:i64 = zext v16
  v56:i64 = add v10, v55
  ret v56";
    let joined = "b2:
  v50:i32 = phi [b0: v36], [b6: v16], [b3: v15], [b4: v16]
  v52:i64 = phi [b0: v4], [b6: v11], [b3: v10], [b4: v4]
  v51:i64 = zext v50
  v53:i64 = shl v52, v35
  v54:i64 = or v51, v53
  ret v54
b3:
  jump b2
b4:
  jump b2";
    let nothing = "b2:
  ret v4
b3:
  ret v5
b4:
  ret v10";
    for ends in [apart, joined, nothing] {
        check_guarded(&guarded(lengths, below, second, ends), true);
        // The same length twice, and one that is that of the turns.
        check_guarded(&guarded(&lengths.replace("urem v38, v35", "copy v3"), below, second, ends), true);
    }
    for (first, second) in [
        ("v40:i8 = icmp ne v10, v31", "v41:i8 = icmp slt v10, v32"),
        ("v40:i8 = icmp ule v10, v31", "v41:i8 = icmp sle v10, v32"),
        ("v40:i8 = icmp ugt v31, v10", "v41:i8 = icmp ne v32, v10"),
        // A counter that starts further, may go over the end or goes down.
        (
            "v44:i64 = add v10, v37\n  v40:i8 = icmp ult v44, v31",
            "v45:i64 = add v10, v10\n  v41:i8 = icmp ult v45, v32",
        ),
        ("v44:i64 = sub v10, v37\n  v40:i8 = icmp slt v44, v31", "v44:i64 = sub v32, v10\n  v41:i8 = icmp sgt v44, v4"),
    ] {
        let second = second.replace("v44", "v46");
        for ends in [apart, joined] {
            check_guarded(&guarded(lengths, first, &second, ends), true);
        }
    }
    // Lengths that are the greatest numbers, and none.
    for (k, l) in [(-1, -1), (-1, 0), (0, -1), (i64::MAX, i64::MIN), (i64::MIN, 9), (9, i64::MAX)] {
        let lengths = format!("  v36:i32 = iconst 5\n  v31:i64 = iconst {k}\n  v32:i64 = iconst {l}");
        for (p, q) in [("ult", "ult"), ("ule", "ule"), ("slt", "sle"), ("ne", "slt")] {
            let first = below.replace("ult", p);
            check_guarded(&guarded(&lengths, &first, &second.replace("ult", q), apart), false);
        }
    }
    // The test of the turns at the start of each, none at its end.
    let whole = guarded(lengths, "v40:i8 = icmp slt v10, v3", second, apart)
        .replace("  v12:i8 = icmp slt v11, v3\n  br v12, b1, b2\n", "  jump b1\n")
        .replace("  br v9, b1, b2\n", "  jump b1\n")
        .replace("  v9:i8 = icmp sgt v3, v4\n", "")
        .replace("b2:\n  v50:i32 = phi [b0: v36], [b6: v16]\n  v51:i64 = zext v50\n  ret v51\n", "b2:\n  trap\n");
    check_guarded(&whole, true);
}

/// Checks what such a loop computes, and that it is made of vectors, but
/// where it may be of too few turns.
fn check_guarded(text: &str, always: bool) {
    let before = parsed(&format!("{text}{MAIN}"));
    for vectors in EACH {
        let mut after = before.clone();
        let mut said = vec![];
        run_why(&mut after.functions[0], vectors, &mut |_, r| said.push(r));
        assert!(!always || matches!(said[..], [Ok(_)]), "{vectors:?}, {said:?}\n{text}");
        verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
        for (n, off) in (0..=40u64).flat_map(|n| [-160i64, -8, 0, 4, 12, 160].map(|off| (n, off))) {
            let [a, b] = [&before, &after].map(|m| interp::run(m, "main", &[n, off as u64], FUEL).unwrap().code);
            assert_eq!(a, b, "{n} turns, {off} bytes apart, {vectors:?}\n{after}");
        }
    }
}

/// The turns that something before the loop bounds: too few for vectors.
#[test]
fn turns_left_by_others() {
    let few = "too few turns";
    let bytes = |entry: &str| {
        let e = elements("i8", 0, "v28:i8 = add v24, v27");
        e.replace("  v3:i64 = param 3\n", &format!("  v33:i64 = param 3\n  v34:i64 = iconst {entry}\n"))
    };
    // `n & 15`, and `n & 31`.
    refused(&bytes("15\n  v3:i64 = and v33, v34"), few);
    let more = bytes("31\n  v3:i64 = and v33, v34");
    for vectors in EACH {
        assert_eq!(vectorized(&more, vectors).0, [Ok(16)]);
    }
    // `while (n > 3) n -= 4; while (n > 0) { d[n] = a[n]; n--; }`: 3 turns.
    let left = |most: i64| {
        format!(
            "export fn @f(ptr, ptr, ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v3:i64 = param 3
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = bitcast v0
  v7:i64 = bitcast v1
  v8:i64 = iconst {most}
  v9:i64 = iconst 4
  v10:i8 = icmp sgt v3, v8
  br v10, b1, b2
b1:
  v11:i64 = phi [b0: v3], [b1: v12]
  v12:i64 = sub v11, v9
  v13:i8 = icmp sgt v12, v8
  br v13, b1, b2
b2:
  v14:i64 = phi [b0: v3], [b1: v12]
  v15:i8 = icmp sgt v14, v4
  br v15, b3, b4
b3:
  v16:i64 = phi [b2: v14], [b3: v23]
  v17:i64 = add v7, v16
  v18:ptr = bitcast v17
  v19:i8 = load v18
  v20:i64 = add v6, v16
  v21:ptr = bitcast v20
  store v19, v21
  v23:i64 = sub v16, v5
  v24:i8 = icmp sgt v23, v4
  br v24, b3, b4
b4:
  ret v4
}}
"
        )
    };
    let said = |text: &str| vectorized(text, Vectors::Sse2).0;
    assert_eq!(said(&left(3)).first(), Some(&Err(few)));
    assert_eq!(said(&left(15)).first(), Some(&Err(few)));
    assert!(matches!(said(&left(300)).first(), Some(Ok(_))));
}

/// A copy of 64 bytes, written with vectors, does not keep the loops beside
/// it from being vectorized: the vectorizer leaves the functions that have
/// vectors, and comes first.
#[test]
fn a_wide_copy_beside_a_loop() {
    let text = elements("i32", 2, "v28:i32 = add v24, v27").replace(
        "  v9:i8 = icmp sgt",
        "  v40:i64 = iconst 64\n  v41:ptr = call @memcpy(v0, v1, v40)\n  v9:i8 = icmp sgt",
    );
    let mut m = parsed(&text);
    let layout = DataLayout::from(ByteOrder::Little).with_vectors(Vectors::Sse2).with_any_address(true);
    ryvex_opt::optimize_for(&mut m, ryvex_opt::Level::O2, layout);
    verify::module(&m).unwrap();
    let f = &m.functions[0];
    let text = f.to_string();
    assert!(!text.contains("call") && text.contains(":i8x16 = load v1+48") && text.contains("vadd"), "{text}");
}
