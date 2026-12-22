//! `speculate`: the small diamonds and triangles become selects, the
//! branches of `a && b` and `a || b` one branch on their `and` or `or`, as
//! the target chooses between values; what may stop the program, write
//! memory or cost too much stays behind its branch.

use ryvex_ir::*;
use ryvex_opt::*;

const FUEL: u64 = 1_000_000;

/// A `main` that calls `@f` on each pair of `pairs` and gives the sum of
/// the results, each times its position plus one.
fn main_calling(pairs: &[(i64, i64)]) -> String {
    let mut s = String::from("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n");
    let mut sum = 0;
    for (i, (a, b)) in pairs.iter().enumerate() {
        let n = 10 * i as u32 + 1;
        s.push_str(&format!(
            "  v{}:i64 = iconst {a}\n  v{}:i64 = iconst {b}\n  v{}:i64 = call @f(v{}, v{})\n  \
             v{}:i64 = iconst {}\n  v{}:i64 = mul v{}, v{}\n  v{}:i64 = add v{sum}, v{}\n",
            n,
            n + 1,
            n + 2,
            n,
            n + 1,
            n + 3,
            i + 1,
            n + 4,
            n + 2,
            n + 3,
            n + 5,
            n + 4,
        ));
        sum = n + 5;
    }
    s.push_str(&format!("  ret v{sum}\n}}\n"));
    s
}

const PAIRS: &[(i64, i64)] = &[(1, 2), (2, 1), (5, 5), (-3, 7), (7, -3), (0, 0), (100, 99)];

/// Runs `pass` then `simplify_cfg` on `@f` (calls of `main` on several
/// pairs added); checks the result and that it behaves as before. Gives
/// `@f` after.
fn speculated(f: &str, pass: fn(&mut Function) -> bool) -> (Function, bool) {
    let text = format!("{f}\n{}", main_calling(PAIRS));
    let before = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let mut after = before.clone();
    let g = after.functions.iter_mut().find(|g| g.name == "f").unwrap();
    let changed = pass(g);
    simplify_cfg::run(g);
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    let a = interp::run(&before, "main", &[], FUEL).expect("the original runs");
    let b = interp::run(&after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
    assert_eq!((a.code, a.stdout), (b.code, b.stdout), "different behavior\n{after}");
    (after.function("f").unwrap().clone(), changed)
}

fn count(f: &Function, pred: impl Fn(&Inst) -> bool) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| pred(f.inst(v))).count()
}

fn branches(f: &Function) -> usize {
    f.blocks.iter().filter(|b| matches!(b.term, Term::Br(..))).count()
}

fn selects(f: &Function) -> usize {
    count(f, |i| matches!(i, Inst::Select(..)))
}

/// `a < b ? a + 1 : b - 1`, and `b` chosen as it is: a diamond.
const DIAMOND: &str = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v3:i8 = icmp slt v0, v1
  br v3, b1, b2
b1:
  v4:i64 = add nsw v0, v2
  jump b3
b2:
  v5:i64 = sub nsw v1, v2
  jump b3
b3:
  v6:i64 = phi [b1: v4], [b2: v5]
  v7:i64 = phi [b1: v1], [b2: v1]
  v8:i64 = mul v6, v7
  ret v8
}";

#[test]
fn diamonds_become_selects() {
    let (f, changed) = speculated(DIAMOND, speculate::run);
    assert!(changed);
    assert_eq!((branches(&f), selects(&f), f.blocks.len()), (0, 1, 1), "{f}");
    // The promises not to wrap held on one way only.
    let flags = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
        Inst::Bin(BinOp::Add | BinOp::Sub, .., w) => Some(*w),
        _ => None,
    });
    assert!(flags.into_iter().all(|w| w == Wrap::NONE), "{f}");
    // The targets of a conditional move alone take them too.
    let (f, _) = speculated(DIAMOND, speculate::run_moves);
    assert_eq!((branches(&f), selects(&f)), (0, 1), "{f}");
    // Those of branches keep them.
    let (f, changed) = speculated(DIAMOND, speculate::run_branches);
    assert!(!changed);
    assert_eq!((branches(&f), selects(&f)), (1, 0), "{f}");
}

#[test]
fn triangles_become_selects() {
    // `max(a, b) + (a == b)`: the arm and the block of the branch each
    // give a value; floats too (`fcsel`).
    let f = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i8 = icmp sgt v1, v0
  v9:f64 = sitofp v0
  v10:f64 = sitofp v1
  br v2, b1, b2
b1:
  v3:i64 = copy v1
  v11:f64 = fneg v10
  jump b2
b2:
  v4:i64 = phi [b0: v0], [b1: v3]
  v12:f64 = phi [b0: v9], [b1: v11]
  v5:i8 = icmp eq v0, v1
  v6:i64 = zext v5
  v7:i64 = add v4, v6
  v13:i64 = fptosi v12
  v14:i64 = add v7, v13
  ret v14
}";
    let (f, changed) = speculated(f, speculate::run);
    assert!(changed);
    assert_eq!((branches(&f), selects(&f)), (0, 2), "{f}");
}

#[test]
fn what_may_stop_write_or_cost_stays() {
    let arms = [
        // A division that may stop the program.
        "v4:i64 = sdiv v0, v1",
        // A store.
        "store v0, v9\n  v4:i64 = copy v0",
        // A call.
        "v4:i64 = call @g(v0)",
        // A load of memory the block did not touch, as far as it knows.
        "v4:i64 = load v19",
        // Three instructions: more than an arm takes.
        "v20:i64 = add v0, v1\n  v21:i64 = xor v20, v1\n  v4:i64 = shl v21, v2",
        // A product.
        "v4:i64 = mul v0, v1",
    ];
    for arm in arms {
        let f = format!(
            "fn @g(i64) -> i64 {{
b0:
  v0:i64 = param 0
  ret v0
}}
fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v9:ptr = slot 16, 8
  v19:ptr = copy v9
  store v1, v9
  v3:i8 = icmp sgt v1, v2
  br v3, b1, b2
b1:
  {arm}
  jump b2
b2:
  v5:i64 = phi [b0: v1], [b1: v4]
  ret v5
}}"
        );
        let (g, changed) = speculated(&f, speculate::run);
        assert!(!changed, "{arm}\n{g}");
        assert_eq!(branches(&g), 1, "{g}");
    }
}

#[test]
fn loads_of_bytes_already_read() {
    // The block wrote the slot: reading it again on both ways is safe.
    let f = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v9:ptr = slot 8, 8
  store v1, v9
  v3:i8 = icmp sgt v0, v1
  br v3, b1, b2
b1:
  v4:i64 = load v9
  jump b2
b2:
  v5:i64 = phi [b0: v0], [b1: v4]
  ret v5
}";
    let (f, changed) = speculated(f, speculate::run);
    assert!(changed);
    assert_eq!((branches(&f), selects(&f)), (0, 1), "{f}");
}

#[test]
fn loads_after_a_call_that_may_free_stay() {
    // `x = *p; call; if (c) x = *p`, of plain accesses of C: the call may
    // have freed `p` (`free`, `munmap`), and `c` say that it did not.
    // Without the call between them, the load moves.
    for (between, moves) in [("", true), ("v8:i64 = call @g(v1)", false)] {
        let text = format!(
            "fn @g(i64) -> i64 {{
b0:
  v0:i64 = param 0
  ret v0
}}
export fn @f(ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = load v0
  {between}
  v3:i64 = iconst 0
  v4:i8 = icmp sgt v1, v3
  br v4, b1, b2
b1:
  v5:i64 = load v0
  v6:i64 = add v5, v1
  jump b2
b2:
  v7:i64 = phi [b0: v2], [b1: v6]
  ret v7
}}"
        );
        let mut m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let f = m.functions.iter_mut().find(|f| f.name == "f").unwrap();
        let loads: Vec<Value> = f.blocks.iter().flat_map(|b| b.insts.clone()).collect();
        for v in loads {
            if matches!(f.inst(v), Inst::Load(..)) {
                f.set_tag(v, TypeTag::scalar(Scalar::I64));
            }
        }
        assert_eq!(speculate::run(f), moves, "{f}");
        assert_eq!(branches(f), if moves { 0 } else { 1 }, "{f}");
        verify::module(&m).unwrap_or_else(|e| panic!("broken: {e}\n{m}"));
    }
}

#[test]
fn too_many_selects_stay_branches() {
    // Two instructions in each arm and three phis that differ: seven, over
    // the budget.
    let f = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  v3:i64 = add v0, v1
  v4:i64 = sub v0, v1
  jump b3
b2:
  v5:i64 = xor v0, v1
  v6:i64 = and v0, v1
  jump b3
b3:
  v7:i64 = phi [b1: v3], [b2: v5]
  v8:i64 = phi [b1: v4], [b2: v6]
  v9:i64 = phi [b1: v0], [b2: v1]
  v10:i64 = add v7, v8
  v11:i64 = add v10, v9
  ret v11
}";
    let (f, changed) = speculated(f, speculate::run);
    assert!(!changed);
    assert_eq!(branches(&f), 1, "{f}");
}

/// `(a < b && b < 10) ? 3 : 4`, `(a < b || b < 10) ? 3 : 4` and the
/// shapes where the second test goes the other way, each as C writes it:
/// two branches.
fn conditions(second_then: &str, second_else: &str, first_then: &str, first_else: &str) -> String {
    format!(
        "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 10
  v8:i64 = iconst 3
  v9:i64 = iconst 4
  v3:i8 = icmp slt v0, v1
  br v3, {first_then}, {first_else}
b1:
  v4:i8 = icmp slt v1, v2
  br v4, {second_then}, {second_else}
b2:
  jump b4
b3:
  jump b4
b4:
  v5:i64 = phi [b2: v8], [b3: v9]
  ret v5
}}"
    )
}

#[test]
fn and_or_conditions_become_one_branch() {
    for (shape, op) in [
        // a && b: both fail to b3.
        (conditions("b2", "b3", "b1", "b3"), BinOp::And),
        // a || b: both hold to b2.
        (conditions("b2", "b3", "b2", "b1"), BinOp::Or),
        // a && !b, the second comparison inverted.
        (conditions("b3", "b2", "b1", "b3"), BinOp::And),
        // a || !b.
        (conditions("b3", "b2", "b2", "b1"), BinOp::Or),
    ] {
        let (f, changed) = speculated(&shape, speculate::run);
        assert!(changed, "{shape}");
        assert_eq!(count(&f, |i| matches!(i, Inst::Bin(o, ..) if *o == op)), 1, "{f}");
        // The branch on the condition, then the choice of 3 or 4: a select
        // of its own.
        assert_eq!(branches(&f), 0, "{f}");
        // A conditional move alone merges nothing.
        let (f, _) = speculated(&shape, speculate::run_moves);
        assert_eq!(count(&f, |i| matches!(i, Inst::Bin(BinOp::And | BinOp::Or, ..))), 0, "{f}");
    }
}

#[test]
fn conditions_that_load_stay_apart() {
    // `p != 0 && *p > 0`: the load may stop the program where `p` is 0.
    let f = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v9:ptr = slot 8, 8
  v10:ptr = bitcast v2
  v3:i8 = icmp sgt v0, v2
  v11:ptr = select v3, v9, v10
  store v1, v9
  br v3, b1, b3
b1:
  v4:i64 = load v11
  v5:i8 = icmp sgt v4, v2
  br v5, b2, b3
b2:
  ret v0
b3:
  ret v1
}";
    let (f, changed) = speculated(f, speculate::run);
    assert!(!changed, "{f}");
    assert_eq!(branches(&f), 2, "{f}");
}

#[test]
fn the_layout_of_the_target_decides() {
    // Exported, so that it stays after it is inlined.
    let text = format!("export {DIAMOND}\n{}", main_calling(PAIRS));
    let m = parse::module(&text).unwrap();
    let want = interp::run(&m, "main", &[], FUEL).unwrap().code;
    for (layout, choose) in [
        (DataLayout::LP64, false),
        (DataLayout::LP64.with_selects(Selects::Moves), true),
        (DataLayout::LP64.with_selects(Selects::Compares), true),
        (DataLayout::LP64.with_addressing(Addressing::Offset), false),
        (DataLayout::ILP32, false),
    ] {
        let mut o = m.clone();
        optimize_for(&mut o, Level::O2, layout);
        verify::module(&o).unwrap();
        assert_eq!(interp::run(&o, "main", &[], FUEL).unwrap().code, want);
        let f = o.function("f").unwrap();
        assert_eq!(selects(f) > 0, choose, "{layout:?}\n{f}");
        assert_eq!(branches(f) == 0, choose, "{layout:?}\n{f}");
    }
}
