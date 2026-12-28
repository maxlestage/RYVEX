//! The alias analysis as value numbering and loop-invariant code motion use
//! it: loads that nothing in between may change are read once, and the
//! others, through casts, unions, copies, calls and escaped addresses, are
//! read again. Each function must behave as before; the programs are made
//! so that a load wrongly reused or moved changes what they return.

use ryvex_ir::*;
use ryvex_opt::alias::{Context, with_context};
use ryvex_opt::*;
use std::sync::Arc;

const FUEL: u64 = 1_000_000;

/// Parses a module, applies `pass` to each function in the context of the
/// module (or none), checks the result and that `main` does the same.
fn apply_with(text: &str, pass: fn(&mut Function) -> bool, context: bool) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let ctx = context.then(|| Arc::new(Context::new(&before)));
    let mut after = before.clone();
    with_context(ctx, || {
        for f in &mut after.functions {
            pass(f);
        }
    });
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    let a = interp::run(&before, "main", &[], FUEL).expect("the original runs");
    let b = interp::run(&after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
    assert_eq!((a.code, a.stdout), (b.code, b.stdout), "different behavior\n{after}");
    // The whole optimizer, too.
    for level in [Level::O1, Level::O2] {
        let mut o = before.clone();
        optimize(&mut o, level);
        let c = interp::run(&o, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{o}"));
        assert_eq!(a.code, c.code, "different behavior at {level:?}\n{o}");
    }
    after
}

fn apply(text: &str, pass: fn(&mut Function) -> bool) -> Module {
    apply_with(text, pass, true)
}

/// The loads left in the loops of `main`.
fn loads_in_loops(m: &Module) -> usize {
    let f = m.function("main").unwrap();
    let cfg = analysis::Cfg::new(f);
    let all = analysis::loops(&cfg, &analysis::DomTree::new(&cfg));
    let mut blocks: Vec<Block> = all.iter().flat_map(|l| l.blocks.iter().copied()).collect();
    blocks.sort();
    blocks.dedup();
    blocks.iter().flat_map(|&b| &f.block(b).insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count()
}

fn loads(m: &Module) -> usize {
    let f = m.function("main").unwrap();
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count()
}

/// A vector as rustc's backend leaves it: its data pointer and its length in
/// a slot, written by a function of the module that keeps nothing (the
/// `from_elem` of `vec![x; n]`), then a loop that writes the elements
/// through the data pointer, reading the slot at each turn.
const VEC_LOOP: &str = "fn @make(ptr, i64) -> ptr {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:ptr = call @malloc(v1)
  store v2, v0
  store v1, v0+8
  ret v0
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 64
  v2:ptr = call @make(v0, v1)
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v5:i8 = iconst 7
  jump b1
b1:
  v6:i64 = phi [b0: v3], [b2: v11]
  v7:i64 = load v0+8
  v8:i8 = icmp ult v6, v7
  br v8, b2, b3
b2:
  v9:ptr = load v0
  v10:ptr = bitcast v6
  v12:ptr = add v9, v10
  store v5, v12
  v11:i64 = add v6, v4
  jump b1
b3:
  v13:ptr = load v0
  v14:i8 = load v13+63
  v15:i64 = zext v14
  v16:i64 = load v0+8
  v17:i64 = add v15, v16
  ret v17
}";

#[test]
fn licm_moves_the_reads_of_a_private_slot_out_of_a_loop_that_stores_elsewhere() {
    let m = apply(VEC_LOOP, licm::run);
    assert_eq!(loads_in_loops(&m), 0, "{m}");
    // Without the context of the module, the call may keep the address of
    // the slot, and the store may then write it.
    let m = apply_with(VEC_LOOP, licm::run, false);
    assert_eq!(loads_in_loops(&m), 2, "{m}");
    // The whole optimizer reads the slot once.
    let mut o = parse::module(VEC_LOOP).unwrap();
    optimize(&mut o, Level::O2);
    assert_eq!(loads_in_loops(&o), 0, "{o}");
}

#[test]
fn licm_keeps_a_read_of_bytes_written_through_a_cast_pointer() {
    // The loop adds the field to a sum and writes the sum back through an
    // address computed as an integer: 5, 10, 20.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 5
  store v1, v0+8
  v2:i64 = bitcast v0
  v3:i64 = iconst 8
  v4:i64 = add v2, v3
  v5:ptr = bitcast v4
  v6:i64 = iconst 0
  v7:i64 = iconst 1
  v14:i64 = iconst 3
  jump b1
b1:
  v8:i64 = phi [b0: v6], [b1: v12]
  v9:i64 = phi [b0: v6], [b1: v11]
  v10:i64 = load v0+8
  v11:i64 = add v9, v10
  store v11, v5
  v12:i64 = add v8, v7
  v15:i8 = icmp ult v12, v14
  br v15, b1, b2
b2:
  ret v11
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 1, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 20);
}

#[test]
fn licm_keeps_a_read_of_a_union_written_through_another_type() {
    // The low half of the i64 is written as an i32 at each turn: 7, then
    // 7 + 7, then 14 + 14.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 7
  store v1, v0
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 3
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b1: v9]
  v6:i64 = load v0
  v7:i64 = add v6, v6
  v8:i32 = trunc v7
  store v8, v0
  v9:i64 = add v5, v3
  v10:i8 = icmp ult v9, v4
  br v10, b1, b2
b2:
  ret v6
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 1, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 28);
}

#[test]
fn licm_keeps_a_read_of_a_slot_that_a_copy_or_a_call_writes() {
    // memcpy, not of the module, may keep the address; @bump, of the
    // module, keeps nothing but writes the slot it is given.
    for (call, want) in [("call @memcpy(v0, v1, v13)", 3), ("call @bump(v0)", 1 + 2 + 3)] {
        let text = format!(
            "fn @bump(ptr) {{
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  v2:i64 = iconst 1
  v3:i64 = add v1, v2
  store v3, v0
  ret
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = slot 8, 8
  v1:ptr = slot 8, 8
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 3
  v13:i64 = iconst 8
  store v2, v0
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b1: v9]
  v6:i64 = phi [b0: v2], [b1: v8]
  store v5, v1
  {call}
  v7:i64 = load v0
  v8:i64 = add v6, v7
  v9:i64 = add v5, v3
  v10:i8 = icmp ult v9, v4
  br v10, b1, b2
b2:
  ret v8
}}"
        );
        let m = apply(&text, licm::run);
        assert_eq!(loads_in_loops(&m), 1, "{m}");
        assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, want, "{call}");
    }
}

#[test]
fn licm_keeps_a_read_of_a_slot_whose_address_a_callee_kept() {
    // @stash keeps the address of the slot in @keep; the loop writes
    // through what @keep holds.
    let m = apply(
        "data mut @keep align 8 = \"\" zeroes 8
fn @stash(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = addr @keep
  store v0, v1
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 1
  store v1, v0
  call @stash(v0)
  v2:ptr = addr @keep
  v3:i64 = iconst 0
  v4:i64 = iconst 3
  jump b1
b1:
  v5:i64 = phi [b0: v3], [b1: v9]
  v6:i64 = phi [b0: v3], [b1: v8]
  v7:i64 = load v0
  v8:i64 = add v6, v7
  v10:ptr = load v2
  store v8, v10
  v9:i64 = add v5, v1
  v11:i8 = icmp ult v9, v4
  br v11, b1, b2
b2:
  ret v8
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 2, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 4);
}

#[test]
fn licm_moves_the_reads_of_memory_that_escaped() {
    // Nothing in the loop writes @flag. A loop that waits for another
    // thread or a device reads it by a call, an atomic or a volatile load.
    let m = apply(
        "data mut @flag align 8 = \"\" zeroes 8
export fn @main() -> i64 {
b0:
  v0:ptr = addr @flag
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 3
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b1: v7]
  v5:i64 = phi [b0: v1], [b1: v6]
  v8:i64 = load v0
  v6:i64 = add v5, v8
  v7:i64 = add v4, v2
  v9:i8 = icmp ult v7, v3
  br v9, b1, b2
b2:
  ret v6
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 0, "{m}");
}

/// A loop that reads a slot at an offset known only when the program runs
/// (8, read from memory, which names no object: the slot stays private),
/// as `read` says, on the turns `when` says, in a loop of three turns.
fn guarded(read: &str, when: &str) -> String {
    format!(
        "export fn @main() -> i64 {{
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 7
  store v1, v0
  store v1, v0+8
  v19:i64 = iconst 0
  v20:i64 = iconst 8
  v21:ptr = call @malloc(v20)
  store v20, v21
  v22:i64 = load v21
  v23:i8 = icmp ne v22, v19
  v24:i64 = select v23, v20, v19
  v2:ptr = bitcast v24
  v3:ptr = add v0, v2
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = iconst 3
  jump b1
b1:
  v7:i64 = phi [b0: v4], [b3: v11]
  v8:i64 = phi [b0: v4], [b3: v10]
  v9:i8 = icmp {when}
  br v9, b2, b3
b2:
  {read}
  jump b3
b3:
  v10:i64 = phi [b1: v8], [b2: v12]
  v11:i64 = add v7, v5
  v13:i8 = icmp ult v11, v6
  br v13, b1, b4
b4:
  ret v10
}}"
    )
}

#[test]
fn licm_does_not_run_a_read_the_loop_would_not_run() {
    // Out of the slot, on a turn that never comes: run before the loop, it
    // would read outside the memory of the program.
    let text = guarded(
        "v14:ptr = iconst 100000000\n  v15:ptr = add v3, v14\n  v16:i64 = load v15\n  v12:i64 = add v8, v16",
        "eq v7, v6",
    );
    let m = apply(&text, licm::run);
    assert_eq!(loads_in_loops(&m), 1, "{m}");
    // In the slot, at an offset not known: on some turns only, it stays.
    let m = apply(&guarded("v16:i64 = load v3\n  v12:i64 = add v8, v16", "ne v7, v5"), licm::run);
    assert_eq!(loads_in_loops(&m), 1, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 14);
}

#[test]
fn licm_moves_a_read_that_runs_on_every_turn() {
    // The read is in the header, before anything that may stop the
    // program: it runs on the first turn of every entry into the loop.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 7
  store v1, v0
  store v1, v0+8
  v19:i64 = iconst 0
  v20:i64 = iconst 8
  v21:ptr = call @malloc(v20)
  store v20, v21
  v22:i64 = load v21
  v23:i8 = icmp ne v22, v19
  v24:i64 = select v23, v20, v19
  v2:ptr = bitcast v24
  v3:ptr = add v0, v2
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = iconst 3
  jump b1
b1:
  v7:i64 = phi [b0: v4], [b1: v11]
  v8:i64 = phi [b0: v4], [b1: v10]
  v12:i64 = load v3
  v10:i64 = add v8, v12
  v11:i64 = add v7, v5
  v13:i8 = icmp ult v11, v6
  br v13, b1, b2
b2:
  ret v10
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 0, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 21);
}

#[test]
fn licm_keeps_the_reads_of_a_loop_that_moves_the_stack() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 7
  store v1, v0
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 3
  v5:i64 = iconst 16
  jump b1
b1:
  v6:i64 = phi [b0: v2], [b1: v10]
  v7:i64 = phi [b0: v2], [b1: v9]
  v11:ptr = stacksave
  v12:ptr = alloca v5, 8
  store v6, v12
  v8:i64 = load v0
  v13:i64 = load v12
  v14:i64 = add v8, v13
  v9:i64 = add v7, v14
  stackrestore v11
  v10:i64 = add v6, v3
  v15:i8 = icmp ult v10, v4
  br v15, b1, b2
b2:
  ret v9
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 2, "{m}");
}

// --- value numbering ---

#[test]
fn gvn_reads_a_private_slot_again_only_after_what_may_write_it() {
    // A store through a pointer a call returned cannot reach a slot whose
    // address nothing holds, in the next block as in its own; a call to a
    // function of the module that is given the slot writes it.
    let m = apply(
        "export fn @id(ptr) -> ptr {
b0:
  v0:ptr = param 0
  ret v0
}
fn @bump(ptr) {
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  v2:i64 = iconst 1
  v3:i64 = add v1, v2
  store v3, v0
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:ptr = slot 8, 8
  v3:i64 = iconst 5
  store v3, v0
  v4:ptr = call @id(v1)
  v5:i64 = iconst 9
  store v5, v4
  v6:i8 = iconst 1
  br v6, b1, b2
b1:
  store v5, v4
  v7:i64 = load v0
  call @bump(v0)
  v8:i64 = load v0
  v9:i64 = add v7, v8
  v10:i64 = load v1
  v11:i64 = add v9, v10
  ret v11
b2:
  ret v3
}",
        gvn::run,
    );
    // v7 is v3; v8 is read after @bump; v10, of the slot given to @id (an
    // exported function, which another module may replace), is read again
    // after the store through what @id returned.
    assert_eq!(loads(&m), 2, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 5 + 6 + 9);
}

#[test]
fn gvn_reads_again_through_a_union_a_cast_or_a_phi() {
    // The same eight bytes, written in part through an address the pass
    // knows (an add), one it must not trust to differ (a select), and an
    // integer.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 1229782938247303441
  store v1, v0
  v2:ptr = iconst 4
  v3:ptr = add v0, v2
  v4:i32 = iconst 0
  store v4, v3
  v5:i64 = load v0
  v6:i8 = icmp eq v5, v1
  v7:ptr = select v6, v0, v3
  v8:i8 = iconst 2
  store v8, v7
  v9:i64 = load v0
  v10:i64 = bitcast v0
  v11:i64 = iconst 1
  v12:i64 = add v10, v11
  v13:ptr = bitcast v12
  v14:i8 = iconst 3
  store v14, v13
  v15:i64 = load v0
  v16:i64 = add v5, v9
  v17:i64 = add v16, v15
  ret v17
}",
        gvn::run,
    );
    assert_eq!(loads(&m), 3, "{m}");
}

#[test]
fn gvn_keeps_apart_two_objects_and_two_offsets() {
    let m = apply(
        "data mut @g align 8 = \"\" zeroes 16
data mut @h align 8 = \"\" zeroes 16
export fn @main() -> i64 {
b0:
  v0:ptr = addr @g
  v1:ptr = addr @h
  v2:i64 = iconst 3
  store v2, v0
  v3:i64 = iconst 4
  store v3, v1
  v4:ptr = iconst 8
  v5:ptr = add v0, v4
  store v3, v5
  v6:i64 = load v0
  v7:i64 = load v1
  v8:i64 = add v6, v7
  ret v8
}",
        gvn::run,
    );
    assert_eq!(loads(&m), 0, "{m}");
    // Without the module, @g and @h may be one object.
    let m = apply_with(
        "data mut @g align 8 = \"\" zeroes 16
data mut @h align 8 = \"\" zeroes 16
export fn @main() -> i64 {
b0:
  v0:ptr = addr @g
  v1:ptr = addr @h
  v2:i64 = iconst 3
  store v2, v0
  v3:i64 = iconst 4
  store v3, v1
  v6:i64 = load v0
  ret v6
}",
        gvn::run,
        false,
    );
    assert_eq!(loads(&m), 1, "{m}");
}

#[test]
fn licm_moves_the_reads_of_a_slot_that_escaped_when_the_loop_writes_nothing() {
    // The address of the slot is in @p, but nothing in the loop reads it.
    let m = apply(
        "data mut @p align 8 = \"\" zeroes 8
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:ptr = addr @p
  store v0, v1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 3
  store v3, v0
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b1: v8]
  v6:i64 = phi [b0: v2], [b1: v7]
  v9:i64 = load v0
  v7:i64 = add v6, v9
  v8:i64 = add v5, v3
  v10:i8 = icmp ult v8, v4
  br v10, b1, b2
b2:
  ret v7
}",
        licm::run,
    );
    assert_eq!(loads_in_loops(&m), 0, "{m}");
}

/// A parameter whose memory nothing else reaches (`noalias`): what is read
/// there stays known past the writes by other ways.
#[test]
fn what_a_noalias_parameter_points_to_is_an_object_of_its_own() {
    // The loads left in @work, which reads its first parameter, does
    // `between`, and reads it again.
    let left = |params: &str, between: &str, back: &str| {
        let m = apply(
            &format!(
                "data mut @p align 8 = \"\" zeroes 8
data mut @a align 8 = \"\" zeroes 8
data mut @b align 8 = \"\" zeroes 8
export fn @other() {{
b0:
  ret
}}
export fn @given(ptr) {{
b0:
  v0:ptr = param 0
  v1:i64 = iconst 5
  store v1, v0
  ret
}}
export fn @work({params}) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = addr @p
  v3:i64 = iconst 9
  v4:i64 = load v0
{between}
  v6:i64 = load v0
  v7:i64 = add v4, v6
  ret {back}
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @a
  v1:ptr = addr @b
  v2:i64 = iconst 3
  store v2, v0
  v3:i64 = call @work(v0, v1)
  v4:i64 = iconst 100
  v5:i64 = urem v3, v4
  ret v5
}}"
            ),
            gvn::run,
        );
        loads_of(&m, "work").1
    };
    let alone = "noalias ptr, ptr";
    // By another parameter, by a symbol, by a call that is not given it.
    for between in ["  store v3, v1", "  store v3, v2", "  call @other()"] {
        assert_eq!(left(alone, between, "v7"), 1, "{between}");
        assert_eq!(left("ptr, noalias ptr", between, "v7"), if between.ends_with("v1") { 1 } else { 2 }, "{between}");
        assert_eq!(left("ptr, ptr", between, "v7"), 2, "{between}");
    }
    // Given away, or kept where the call finds it.
    assert_eq!(left(alone, "  call @given(v0)", "v7"), 2);
    assert_eq!(left(alone, "  store v0, v2\n  call @other()", "v7"), 2);
    // By an address made from it.
    assert_eq!(
        left(alone, "  v11:ptr = iconst 8\n  v5:ptr = add v0, v11\n  v9:ptr = sub v5, v11\n  store v3, v9", "v7"),
        1,
        "one root"
    );
    assert_eq!(
        left(alone, "  v10:i8 = icmp eq v0, v1\n  v5:ptr = select v10, v1, v0\n  store v3, v5", "v7"),
        2,
        "one of the two"
    );
}

#[test]
fn gvn_forgets_escaped_memory_at_unknown_stores_and_calls() {
    // The slot is written directly, then through the pointer @id gives
    // back, then by @poke through @p: each load must see the last write.
    let m = apply(
        "data mut @p align 8 = \"\" zeroes 8
export fn @id(ptr) -> ptr {
b0:
  v0:ptr = param 0
  ret v0
}
export fn @poke() {
b0:
  v0:ptr = addr @p
  v1:ptr = load v0
  v2:i64 = iconst 100
  store v2, v1
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:ptr = addr @p
  store v0, v1
  v2:ptr = call @id(v0)
  v3:i64 = iconst 1
  store v3, v0
  v4:i64 = iconst 20
  store v4, v2
  v5:i64 = load v0
  store v3, v0
  call @poke()
  v6:i64 = load v0
  v7:i64 = add v5, v6
  ret v7
}",
        gvn::run,
    );
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 120);
}

/// The loads left in the loops of a function, and in the whole of it.
fn loads_of(m: &Module, name: &str) -> (usize, usize) {
    let f = m.function(name).unwrap();
    let cfg = analysis::Cfg::new(f);
    let all = analysis::loops(&cfg, &analysis::DomTree::new(&cfg));
    let mut blocks: Vec<Block> = all.iter().flat_map(|l| l.blocks.iter().copied()).collect();
    blocks.sort();
    blocks.dedup();
    let is_load = |v: &&Value| matches!(f.inst(**v), Inst::Load(..));
    (
        blocks.iter().flat_map(|&b| &f.block(b).insts).filter(is_load).count(),
        f.blocks.iter().flat_map(|b| &b.insts).filter(is_load).count(),
    )
}

/// @work gets the address of a structure twice, as two parameters that
/// may be the same pointer: a loop of three turns reads the `f64` at the
/// first as `read` says, on every turn or on none (`guarded`), and writes
/// the `i64` at the second + 8 as `write` says. The read moves out of the
/// loop only when the two tags keep the accesses apart.
fn tagged_loop(read: &str, write: &str, guarded: bool) -> String {
    let load = format!("v10:f64 = load {read}");
    let (head, body) = if guarded { ("", load.as_str()) } else { (load.as_str(), "") };
    let when = if guarded { "eq v6, v5" } else { "ult v6, v5" };
    format!(
        "data mut @s align 8 = \"\" zeroes 16
export fn @work(ptr, ptr) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v5:i64 = iconst 3
  v20:ptr = iconst 0
  v2:f64 = fconst 0.5
  jump b1
b1:
  v6:i64 = phi [b0: v3], [b3: v12]
  v7:f64 = phi [b0: v2], [b3: v11]
  store v6, v1+8 {write}
  {head}
  v9:i8 = icmp {when}
  br v9, b2, b3
b2:
  {body}
  v21:f64 = fadd v7, v10
  jump b3
b3:
  v11:f64 = phi [b1: v7], [b2: v21]
  v12:i64 = add v6, v4
  v13:i8 = icmp ult v12, v5
  br v13, b1, b4
b4:
  v14:i64 = fptosi v11
  v15:i64 = load v0+8
  v16:i64 = add v14, v15
  ret v16
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @s
  v1:f64 = fconst 2.5
  store v1, v0
  v2:i64 = call @work(v0, v0)
  ret v2
}}"
    )
}

#[test]
fn licm_moves_a_tagged_read_past_the_stores_its_tag_keeps_apart() {
    let moved = |read: &str, write: &str| {
        let m = apply(&tagged_loop(read, write, false), licm::run);
        // 0.5 and 2.5 three times, and the last index written.
        assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 10, "{m}");
        loads_of(&m, "work").0 == 0
    };
    // An `f64` and an `i64`; two members of one structure at other bytes.
    assert!(moved("v0 typed f64", "typed i64"), "scalars");
    assert!(moved("v0 typed f64 in 1 at 0 to 8", "typed i64 in 1 at 8 to 16"), "members");
    // Without a tag on either access, or with tags that may meet, it stays.
    assert!(!moved("v0", "typed i64"), "untagged read");
    assert!(!moved("v0 typed f64", ""), "untagged write");
    assert!(!moved("v0 typed f64", "typed f64"), "one scalar");
    assert!(!moved("v0 typed f64 in 1 at 0 to 16", "typed f64 in 1 at 8 to 16"), "members that meet");
    assert!(!moved("v0 typed f64 in 1 at 0 to 8", "typed f64 in 1 at 0 to end"), "an array to the end");
    assert!(!moved("v0 typed f64 in 1 at 0 to 8", "typed f64 in 2 at 8 to 16"), "two structures");
    // A read that a turn may not run stays in the loop, tagged or not: here
    // it would read address 0 before the loop.
    let m = apply(&tagged_loop("v20 typed f64", "typed i64", true), licm::run);
    assert_eq!(loads_of(&m, "work").0, 1, "{m}");
}

#[test]
fn gvn_keeps_a_tagged_read_past_the_stores_its_tag_keeps_apart() {
    // @work gets the address of @s twice. The second read of the `f64` at
    // the first reuses the first read unless the store through the second
    // may write it.
    let text = |write: &str, at: &str| {
        format!(
            "data mut @s align 8 = \"\" zeroes 16
export fn @work(ptr, ptr) -> i64 {{
b0:
  v0:ptr = param 0
  v4:ptr = param 1
  v5:f64 = load v0 typed f64
  v6:i64 = iconst 4611686018427387904
  store v6, {at} {write}
  v7:f64 = load v0 typed f64
  v8:f64 = fadd v5, v7
  v9:i64 = fptosi v8
  ret v9
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @s
  v1:f64 = fconst 2.5
  store v1, v0
  v2:i64 = call @work(v0, v0)
  ret v2
}}"
        )
    };
    let loads_left = |write: &str, at: &str| {
        let t = text(write, at);
        let m = apply(&t, gvn::run);
        let want = interp::run(&parse::module(&t).unwrap(), "main", &[], FUEL).unwrap().code;
        assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, want);
        loads_of(&m, "work").1
    };
    // The `i64` lands 8 bytes further: the `f64` is read once.
    assert_eq!(loads_left("typed i64", "v4+8"), 1);
    assert_eq!(loads_left("typed i64 in 1 at 8 to 16", "v4+8"), 1);
    // Untagged, or a store that may write an `f64`: read again.
    assert_eq!(loads_left("", "v4+8"), 2);
    assert_eq!(loads_left("typed f64", "v4+8"), 2);
    // The bytes of the `f64` themselves, written as an `i64` (2.0 then)
    // through the same address: the root and the offsets decide, whatever
    // the tags say, and the program reads 2.5 + 2.0.
    assert_eq!(loads_left("typed i64", "v0"), 2);
}

/// What is known past a store by the tag of an access serves the loads of
/// that tag, not those that may read what the store wrote: memory takes the
/// type of what is stored in it (C17 6.5p6).
#[test]
fn gvn_reads_again_what_a_store_of_another_type_may_have_written() {
    let text = |read: &str, at: u32| {
        format!(
            "data mut @s align 8 = \"\" zeroes 16
fn @work(ptr, ptr) -> i64 {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = iconst 1
  store v2, v0 typed i64
  v3:f64 = fconst 2.5
  store v3, v1 typed f64
  {read}
  ret v5
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @s
  v2:i64 = iconst {at}
  v3:ptr = bitcast v2
  v4:ptr = add v0, v3
  v1:i64 = call @work(v0, v4)
  ret v1
}}"
        )
    };
    let run = |read: &str, at: u32| {
        let t = text(read, at);
        let m = apply(&t, gvn::run);
        let left = loads_of(&m, "work").1;
        (left, interp::run(&m, "main", &[], FUEL).unwrap().code)
    };
    let bits = 2.5f64.to_bits() as i64;
    // Untagged: a copy of the bytes, one of them, one of the store's own
    // scalar.
    assert_eq!(run("v5:i64 = load v0", 0), (1, bits));
    assert_eq!(run("v4:i8 = load v0+7\n  v5:i64 = zext v4", 0), (1, bits >> 56));
    assert_eq!(run("v4:f64 = load v0 typed f64\n  v5:i64 = bitcast v4", 0), (1, bits));
    // The tag of the first store: what it wrote. (Such a program has no
    // meaning when the two addresses are one.)
    assert_eq!(run("v5:i64 = load v0 typed i64", 8), (0, 1));
}
