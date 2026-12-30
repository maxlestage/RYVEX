//! The passes that make the frame and the code of a function smaller:
//! `slots`, `tails`, `switches`, `equals`, and what `fold` finds of the
//! pieces of a number. The result must be well formed, have the expected
//! shape, and behave as the original.

use ryvex_ir::*;
use ryvex_opt::*;

const FUEL: u64 = 1_000_000;

/// Parses a module, applies `pass` to each function, and checks that `main`
/// does the same for each of the arguments.
fn apply(text: &str, pass: fn(&mut Function) -> bool, args: impl IntoIterator<Item = u64>) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let mut after = before.clone();
    for f in &mut after.functions {
        pass(f);
    }
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    for x in args {
        let a = interp::run(&before, "main", &[x], FUEL).expect("the original runs");
        let b = interp::run(&after, "main", &[x], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
        assert_eq!((a.code, a.stdout), (b.code, b.stdout), "different behavior for {x}\n{after}");
    }
    after
}

fn count(f: &Function, pred: impl Fn(&Inst) -> bool) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| pred(f.inst(v))).count()
}

fn main_of(m: &Module) -> &Function {
    m.function("main").unwrap()
}

/// The sizes of the slots of `main`, and the alignment.
fn slots_of(m: &Module) -> Vec<(u32, u32)> {
    let f = main_of(m);
    let of = |&v: &Value| if let Inst::Slot { size, align } = *f.inst(v) { Some((size, align)) } else { None };
    f.blocks.iter().flat_map(|b| &b.insts).filter_map(of).collect()
}

const FILL: &str = "
fn @fill(ptr, i64) -> i64 noinline {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = load v0
  store v1, v0
  ret v1
}";

/// Two slots given to calls one after the other, with the marks `a` to `d`:
/// the start and the end of the first, then of the second.
fn one_after_the_other([a, b, c, d]: [&str; 4]) -> String {
    format!(
        "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 24, 16
  v3:i64 = iconst 1
  {a}
  store v0, v1
  v4:i64 = call @fill(v1, v3)
  v5:i64 = load v1
  {b}
  {c}
  store v0, v2+16
  store v0, v2
  v6:i64 = call @fill(v2, v3)
  v7:i64 = load v2+16
  {d}
  v8:i64 = add v5, v7
  ret v8
}}{FILL}"
    )
}

const LIVE: [&str; 4] =
    ["debug 1048573, addr v1", "debug 1048572, addr v1", "debug 1048573, addr v2", "debug 1048572, addr v2"];

#[test]
fn slots_whose_marks_say_that_they_do_not_meet() {
    let m = apply(&one_after_the_other(LIVE), slots::run, [5, 77]);
    assert_eq!(slots_of(&m), [(24, 16)], "{m}");
    // The marks have no reader any more.
    assert_eq!(count(main_of(&m), Inst::is_debug), 0, "{m}");
    let none = "debug 1048573, declared";
    // Without its start, or its end, a slot whose address is given away may
    // be in use anywhere.
    for gone in 0..3 {
        let mut marks = LIVE;
        marks[gone] = none;
        let m = apply(&one_after_the_other(marks), slots::run, [5]);
        assert_eq!(slots_of(&m).len(), 2, "without the mark {gone}\n{m}");
        assert_eq!(count(main_of(&m), Inst::is_debug), 0, "{m}");
    }
    // An end that comes before the last use says something wrong.
    let text = one_after_the_other(LIVE)
        .replace("  v5:i64 = load v1\n  debug 1048572, addr v1\n", "  debug 1048572, addr v1\n  v5:i64 = load v1\n");
    let m = apply(&text, slots::run, [5]);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
    // The second starts while the first is in use.
    let text = one_after_the_other([LIVE[0], LIVE[2], LIVE[1], LIVE[3]]);
    let m = apply(&text, slots::run, [5]);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
}

/// A mark that says that a variable may have ended counts where nothing
/// names its slot after.
#[test]
fn slots_that_may_have_ended() {
    let may = ["debug 1048573, addr v1", "debug 1048572, v1", "debug 1048573, addr v2", "debug 1048572, v2"];
    let m = apply(&one_after_the_other(may), slots::run, [5]);
    assert_eq!(slots_of(&m), [(24, 16)], "{m}");
    let text = one_after_the_other(may)
        .replace("  v7:i64 = load v2+16\n", "  v7:i64 = load v2+16\n  v9:i64 = load v1\n  store v9, v2\n");
    let m = apply(&text, slots::run, [5]);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
}

/// Slots whose address goes nowhere: their accesses say when they hold
/// something, marks or not.
#[test]
fn slots_by_their_accesses() {
    let text = |second: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  v2:ptr = slot 16, 8
  v3:i64 = iconst 1
  v4:i64 = and v0, v3
  v5:i64 = shl v4, v3
  v6:i64 = shl v5, v3
  v7:i64 = shl v6, v3
  v17:ptr = bitcast v7
  store v3, v1
  store v0, v1+8
  v8:ptr = add v1, v17
  v9:i64 = load v8
  store v0, v2
  store v9, v2+8
  v10:ptr = add v2, v17
  v11:i64 = load v10
  {second}
  ret v12
}}"
        )
    };
    let m = apply(&text("v12:i64 = add v9, v11"), slots::run, 0..4);
    assert_eq!(slots_of(&m), [(16, 8)], "{m}");
    // The first is read again: it still holds something.
    let m = apply(&text("v12:i64 = load v8"), slots::run, 0..4);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
}

/// In a loop, what is written at a turn and read at the next one is held all
/// along.
#[test]
fn slots_held_from_turn_to_turn() {
    let text = "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  v2:ptr = slot 16, 8
  v3:i64 = iconst 1
  v4:i64 = iconst 8
  v5:i64 = iconst 0
  store v0, v1
  store v3, v1+8
  jump b1
b1:
  v6:i64 = phi [b0: v5], [b1: v14]
  v7:i64 = and v6, v3
  v8:i64 = mul v7, v4
  v17:ptr = bitcast v8
  v9:ptr = add v1, v17
  v10:i64 = load v9
  store v10, v2
  store v6, v2+8
  v11:ptr = add v2, v17
  v12:i64 = load v11
  v13:i64 = add v10, v12
  store v13, v9
  v14:i64 = add v6, v3
  v15:i8 = icmp ult v14, v4
  br v15, b1, b2
b2:
  v16:i64 = load v1
  ret v16
}";
    let m = apply(text, slots::run, [0, 3, 99]);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
}

/// The addresses of two variables differ, even where one holds nothing.
#[test]
fn slots_whose_addresses_are_compared() {
    let text = |other: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = iconst 0
  v4:ptr = select v0, v1, v2
  store v0, v4
  v5:i64 = load v4
  v6:i8 = icmp eq v4, {other}
  v7:i64 = zext v6
  v8:i64 = add v5, v7
  ret v8
}}"
        )
    };
    let m = apply(&text("v1"), slots::run, [0, 1, 6]);
    assert_eq!(slots_of(&m).len(), 2, "{m}");
    // (The addresses of the interpreter tell them apart in any case.)
    let of = text("v1").replace("select v0, v1, v2", "copy v1").replace("eq v4, v1", "eq v4, v3");
    let of = of
        .replace("  store v0, v4\n", "  store v5, v2\n  v9:i64 = load v2\n")
        .replace("  v5:i64 = load v4\n", "")
        .replace("  v4:ptr = copy v1\n", "  v4:ptr = copy v1\n  store v0, v1\n  v5:i64 = load v1\n");
    let m = apply(&of, slots::run, [0, 1, 6]);
    assert_eq!(slots_of(&m).len(), 1, "{m}");
}

/// Another way in: each of the two blocks holds its own.
#[test]
fn slots_of_the_two_sides_of_a_test() {
    let text = format!(
        "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  br v0, b1, b2
b1:
  debug 1048573, addr v1
  store v0, v1
  v3:i64 = call @fill(v1, v0)
  jump b3
b2:
  debug 1048573, addr v2
  store v0, v2
  v4:i64 = call @fill(v2, v0)
  jump b3
b3:
  v5:i64 = phi [b1: v3], [b2: v4]
  debug 1048572, v1
  debug 1048572, v2
  ret v5
}}{FILL}"
    );
    let m = apply(&text, slots::run, [0, 9]);
    assert_eq!(slots_of(&m), [(8, 8)], "{m}");
}

// --- tails ---

/// Two blocks that end with the same calls and stores, for what differs in
/// phis, then the same jump.
#[test]
fn tails_that_are_the_same_are_written_once() {
    let text = |last: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 32, 8
  v2:i64 = iconst 3
  store v0, v1
  br v0, b1, b2
b1:
  v3:i64 = add v0, v2
  store v3, v1+8
  store v2, v1+16
  v4:i64 = call @fill(v1, v3)
  jump b3
b2:
  v5:i64 = mul v2, v2
  store v5, v1+8
  store v2, v1+16
  v6:i64 = call @fill(v1, {last})
  jump b3
b3:
  v7:i64 = phi [b1: v4], [b2: v6]
  v8:i64 = load v1+8
  v9:i64 = add v7, v8
  ret v9
}}{FILL}"
        )
    };
    let m = apply(&text("v5"), tails::run, [0, 1, 50]);
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 1, "{m}");
    assert_eq!(count(f, |i| matches!(i, Inst::Store(..))), 3, "{m}");
    let m = apply(&text("v2"), tails::run, [0, 1, 50]);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 1, "{m}");
}

/// What is read by nothing but what is before the common part stays apart.
#[test]
fn tails_that_differ_stay() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 32, 8
  br v0, b1, b2
b1:
  store v0, v1
  v3:i64 = add v0, v0
  ret v3
b2:
  store v0, v1+8
  v5:i64 = mul v0, v0
  ret v5
}",
        tails::run,
        [0, 1, 50],
    );
    assert_eq!(main_of(&m).blocks.len(), 3, "{m}");
}

// --- switches ---

fn switches_in(f: &Function) -> Vec<usize> {
    f.blocks
        .iter()
        .filter_map(|b| if let Term::Switch(_, cases, _) = &b.term { Some(cases.len()) } else { None })
        .collect()
}

/// Tests of one number, one after the other, of which each looks at the next.
#[test]
fn switches_of_a_chain_of_tests() {
    let text = |k: &str, x: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 12
  v2:i64 = iconst 5
  v3:i64 = lshr v0, v2
  v9:ptr = slot 8, 8
  v4:i8 = icmp eq v0, v1
  br v4, b1, b2
b1:
  ret v0
b2:
  switch v0, [1: b1, 7: b3, 12: b3, 20: b4], b5
b3:
  v5:i64 = phi [b2: v1], [b5: v2]
  ret v5
b4:
  v6:i64 = add v0, v1
  ret v6
b5:
  {k}
  switch {x}, [2: b3, 9: b4], b6
b6:
  v7:i64 = mul v0, v2
  ret v7
}}"
        )
    };
    let m = apply(&text("debug 0, v0", "v0"), switches::run, 0..70);
    let f = main_of(&m);
    let mut n = switches_in(f);
    n.sort_unstable();
    assert_eq!(n, [6], "{m}");
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(..))), 1, "{m}");
    // Another number, or something computed on the way: two tests.
    for (k, x) in [("debug 0, v0", "v3"), ("v8:i64 = mul v0, v2\n  store v8, v9", "v0")] {
        let m = apply(&text(k, x), switches::run, 6..70);
        assert_eq!(switches_in(main_of(&m)).len(), 2, "{m}");
    }
}

/// Consecutive cases that give a number that goes with them.
#[test]
fn switches_that_compute() {
    let text = |results: [i64; 5]| {
        let mut text = String::from(
            "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 77
  switch v0, [3: b1, 4: b2, 5: b3, 6: b4, 7: b5], b6
",
        );
        for (i, r) in results.iter().enumerate() {
            text += &format!("b{}:\n  v{}:i64 = iconst {r}\n  jump b6\n", i + 1, i + 2);
        }
        text + "b6:\n  v7:i64 = phi [b0: v1], [b1: v2], [b2: v3], [b3: v4], [b4: v5], [b5: v6]\n  ret v7\n}"
    };
    for (results, computed) in [([10, 11, 12, 13, 14], true), ([4, 3, 2, 1, 0], true), ([10, 11, 12, 13, 15], false)] {
        let m = apply(&text(results), switches::run, 0..12);
        assert_eq!(switches_in(main_of(&m)).is_empty(), computed, "{m}");
        // The others go elsewhere.
        let apart = text(results).replace("], b6\n", "], b7\n").replace("[b0: v1], ", "") + "x";
        let m = apply(&apart.replace("}x", "b7:\n  ret v0\n}"), switches::run, 0..12);
        assert_eq!(switches_in(main_of(&m)).is_empty(), computed, "{m}");
    }
}

// --- equals ---

#[test]
fn equals_takes_the_number_that_a_test_found() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 4
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  v3:i64 = mul v0, v0
  v4:i64 = zext v2
  v5:i64 = add v3, v4
  ret v5
b2:
  switch v0, [7: b3, 9: b4, 11: b4], b5
b3:
  v6:i64 = add v0, v0
  ret v6
b4:
  v7:i64 = sub v0, v1
  ret v7
b5:
  v8:i64 = zext v2
  v9:i64 = add v8, v0
  ret v9
}",
        |f| equals::run(f) | sccp::run(f) | dce::run(f),
        0..13,
    );
    let f = main_of(&m);
    // 4 * 4 + 1 and 7 + 7 are known; what two cases go to is not; the test
    // did not hold in what follows its other side.
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Mul, ..) | Inst::Cast(..))), 0, "{m}");
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Sub, ..))), 1, "{m}");
    assert!(m.to_string().contains("iconst 17") && m.to_string().contains("iconst 14"), "{m}");
}

/// Both of what `&&` found; of `||` that held, nothing.
#[test]
fn equals_through_and_and_or() {
    let text = |op: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 255
  v2:i64 = and v0, v1
  v3:i64 = iconst 8
  v4:i64 = lshr v0, v3
  v5:i64 = iconst 5
  v6:i64 = iconst 6
  v7:i8 = icmp eq v2, v5
  v8:i8 = icmp eq v4, v6
  v9:i8 = {op} v7, v8
  br v9, b1, b2
b1:
  v10:i64 = mul v2, v4
  ret v10
b2:
  v11:i64 = add v2, v4
  ret v11
}}"
        )
    };
    let numbers = [0, 5, 6 << 8, 6 << 8 | 5, 7 << 8 | 5, 6 << 8 | 4];
    let known = |m: &Module| count(main_of(m), |i| matches!(i, Inst::Bin(BinOp::Mul, ..)));
    let m = apply(&text("and"), |f| equals::run(f) | sccp::run(f) | dce::run(f), numbers);
    assert_eq!(known(&m), 0, "{m}");
    let m = apply(&text("or"), |f| equals::run(f) | sccp::run(f) | dce::run(f), numbers);
    assert_eq!(known(&m), 1, "{m}");
}

/// Past the place where two ways meet, neither says anything.
#[test]
fn equals_stops_where_ways_meet() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  br v0, b1, b2
b1:
  jump b2
b2:
  v1:i64 = phi [b0: v0], [b1: v0]
  v2:i64 = add v0, v1
  ret v2
}",
        equals::run,
        [0, 1, 9],
    );
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Bin(BinOp::Add, a, ..) if a.0 == 0)), 1, "{m}");
}

// --- fold ---

/// Halves of a number cut and put together again are that number.
#[test]
fn fold_puts_the_pieces_of_a_number_together() {
    let text = |low: u64, up: u64| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i32 = trunc v0
  v2:i64 = iconst {up}
  v3:i64 = lshr v0, v2
  v4:i32 = trunc v3
  v5:i64 = zext v1
  v6:i64 = zext v4
  v7:i64 = shl v6, v2
  v8:i64 = iconst {low}
  v9:i64 = and v5, v8
  v10:i64 = or v9, v7
  ret v10
}}"
        )
    };
    let numbers = [0, 1, 0x1234_5678_9abc_def0, u64::MAX, 1 << 32, 1 << 31];
    let left = |m: &Module| count(main_of(m), |i| matches!(i, Inst::Bin(..) | Inst::Cast(..)));
    let m = apply(&text(0xffff_ffff, 32), |f| fold::run(f) | dce::run(f), numbers);
    assert_eq!(left(&m), 0, "{m}");
    // Some bits are missing: they are masked.
    let m = apply(&text(0xffff_fff0, 32), |f| fold::run(f) | dce::run(f), numbers);
    assert_eq!(left(&m), 1, "{m}");
    // The high half in another place is another number.
    let m = apply(
        &text(0xffff, 32).replace("shl v6, v2", "shl v6, v11").replace("  v3:i64", "  v11:i64 = iconst 16\n  v3:i64"),
        |f| fold::run(f) | dce::run(f),
        numbers,
    );
    assert!(left(&m) > 1, "{m}");
}

/// A number that two shifts put out whole is 0, not one shift by its width.
#[test]
fn fold_of_a_number_shifted_out() {
    let text = |up: &str, down: &str| {
        format!(
            "export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = iconst 63
  v3:i64 = {up} v0, v1
  v4:i64 = {down} v3, v2
  v5:i64 = or v4, v1
  ret v5
}}"
        )
    };
    for (up, down) in [("lshr", "lshr"), ("shl", "shl"), ("lshr", "shl"), ("shl", "lshr")] {
        apply(&text(up, down), fold::run, [0, 1, 2, 3, 1 << 62, 1 << 63, u64::MAX]);
    }
}

/// The cases that the bits of the number exclude go.
#[test]
fn fold_drops_the_cases_that_cannot_be() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 6
  v2:i64 = and v0, v1
  switch v2, [0: b1, 1: b2, 2: b3, 9: b2], b3
b1:
  ret v1
b2:
  ret v0
b3:
  v3:i64 = phi [b0: v2]
  ret v3
}",
        fold::run,
        0..16,
    );
    assert_eq!(switches_in(main_of(&m)), [2], "{m}");
}

/// The address of a function that is there is not null; one that may be
/// absent stays a question.
#[test]
fn a_branch_on_the_address_of_a_symbol() {
    let m = |of: &str| {
        let text = format!(
            "extern {of}@f
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @f
  v1:i64 = iconst 1
  v2:i64 = iconst 2
  br v0, b1, b2
b1:
  ret v1
b2:
  ret v2
}}"
        );
        let text = if of.is_empty() { text.replace("extern @f\n", "fn @f() {\nb0:\n  ret\n}\n") } else { text };
        let mut m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        optimize(&mut m, Level::O2);
        m.function("main").unwrap().blocks.len()
    };
    assert_eq!((m(""), m("weak ")), (1, 3));
}

/// Two numbers that go with the cases, one of them always the same.
#[test]
fn switches_that_compute_two_numbers() {
    let mut text = String::from(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 77
  v20:i8 = trunc v0
  switch v20, [0: b1, 1: b2, 2: b3, 3: b4], b5
",
    );
    for i in 0..4 {
        let (a, b) = (2 * i + 2, 2 * i + 3);
        text += &format!("b{}:\n  v{a}:i64 = iconst {}\n  v{b}:i32 = iconst 9\n  jump b6\n", i + 1, 5 - i);
    }
    text += "b5:
  ret v1
b6:
  v10:i64 = phi [b1: v2], [b2: v4], [b3: v6], [b4: v8]
  v11:i32 = phi [b1: v3], [b2: v5], [b3: v7], [b4: v9]
  v12:i64 = zext v11
  v13:i64 = mul v10, v12
  ret v13
}";
    let m = apply(&text, switches::run, [0, 1, 2, 3, 4, 5, 255, 256, 259]);
    assert!(switches_in(main_of(&m)).is_empty(), "{m}");
}

/// The default of a switch on every number there may be: no test for it nor
/// for the last case, and no block.
#[test]
fn the_default_nothing_reaches_goes() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  switch v0, [0: b1, 1: b2, 2: b3], b4
b1:
  v1:i64 = iconst 5
  ret v1
b2:
  v2:i64 = iconst 9
  ret v2
b3:
  ret v0
b4:
  unreachable
}",
        unreachable::run,
        0..3,
    );
    let f = main_of(&m);
    let Term::Switch(_, cases, _) = &f.block(f.entry()).term else { panic!("{f}") };
    assert_eq!(cases.len(), 2, "{f}");
    assert_eq!(f.blocks.len(), 4, "{f}");
}

/// A side that only stores and ends where nothing goes is never taken, and
/// what computed the condition goes; one that calls a function stays (the
/// function may end the program), and so does a trap.
#[test]
fn a_side_nothing_reaches_goes() {
    let text = |end: &str| {
        format!(
            "extern nounwind @stop
export fn @main(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  v2:i64 = iconst 100
  v3:i8 = icmp ult v0, v2
  br v3, b1, b2
b1:
  store v0, v1
  v4:i64 = load v1
  ret v4
b2:
  store v2, v1
  {end}
}}"
        )
    };
    let blocks = |end: &str| {
        let m = apply(&text(end), unreachable::run, 0..2);
        let f = main_of(&m);
        (f.blocks.len(), count(f, |i| matches!(i, Inst::Icmp(..))))
    };
    assert_eq!(blocks("unreachable"), (1, 0));
    assert_eq!(blocks("jump b3\nb3:\n  unreachable"), (1, 0));
    assert_eq!(blocks("call @stop()\n  unreachable"), (3, 1));
    assert_eq!(blocks("trap"), (3, 1));
}

/// More cases than a few keep their default: a table of jumps has no test
/// for it, but one that some numbers reach stays.
#[test]
fn many_cases_keep_their_default() {
    let m = apply(
        "export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  switch v0, [0: b1, 1: b2, 2: b1, 3: b2, 4: b3, 5: b1], b4
b1:
  v1:i64 = iconst 5
  ret v1
b2:
  v2:i64 = iconst 9
  ret v2
b3:
  unreachable
b4:
  unreachable
}",
        unreachable::run,
        0..4,
    );
    let f = main_of(&m);
    let Term::Switch(_, cases, default) = &f.block(f.entry()).term else { panic!("{f}") };
    assert_eq!((cases.len(), &f.block(*default).term), (5, &Term::Unreachable), "{f}");
}
