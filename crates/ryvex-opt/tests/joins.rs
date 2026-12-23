//! Value numbering of loads across the joins of the graph: a load reads the
//! value each way into its block gives, through a phi, when every way gives
//! one; one that is missing on one forward way is moved there. Each
//! function must behave as before; the programs are made so that a load
//! wrongly read from another value changes what they return.

use ryvex_ir::*;
use ryvex_opt::alias::{Context, with_context};
use ryvex_opt::*;
use std::sync::Arc;

const FUEL: u64 = 1_000_000;

/// Parses a module, applies `gvn` to each function in the context of the
/// module, checks the result and that `main` returns the same, alone and
/// through the whole optimizer.
fn apply(text: &str) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let ctx = Some(Arc::new(Context::new(&before)));
    let mut after = before.clone();
    with_context(ctx, || {
        for f in &mut after.functions {
            gvn::run(f);
        }
    });
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    let a = interp::run(&before, "main", &[], FUEL).expect("the original runs");
    let b = interp::run(&after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
    assert_eq!((a.code, &a.stdout), (b.code, &b.stdout), "different behavior\n{after}");
    for level in [Level::O1, Level::O2] {
        let mut o = before.clone();
        optimize(&mut o, level);
        let c = interp::run(&o, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{o}"));
        assert_eq!(a.code, c.code, "different behavior at {level:?}\n{o}");
    }
    after
}

/// The code `main` returns.
fn code(m: &Module) -> u64 {
    interp::run(m, "main", &[], FUEL).unwrap().code as u64
}

/// The loads of `main`, by block.
fn loads_by_block(m: &Module) -> Vec<usize> {
    let f = m.function("main").unwrap();
    f.blocks.iter().map(|b| b.insts.iter().filter(|&&v| matches!(f.inst(v), Inst::Load(..))).count()).collect()
}

fn loads(m: &Module) -> usize {
    loads_by_block(m).iter().sum()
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

fn phis(m: &Module) -> usize {
    let f = m.function("main").unwrap();
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Phi(..))).count()
}

/// A condition the passes do not know: the first byte of `@flag`, `1`.
const FLAG: &str = "data mut @flag align 8 = \"1\" zeroes 7\n";

#[test]
fn a_load_after_an_if_reads_what_each_side_stored() {
    // A slot and a global (escaped memory, which forward edges carry), both
    // stored on each side; the global is also read back through a `ptr`.
    let m = apply(&format!(
        "{FLAG}data mut @g align 8 = \"\" zeroes 8
export fn @main() -> i64 {{
b0:
  v0:ptr = slot 8, 8
  v1:ptr = addr @flag
  v2:i8 = load v1
  v3:ptr = addr @g
  br v2, b1, b2
b1:
  v4:i64 = iconst 5
  store v4, v0
  v5:i64 = iconst 100
  store v5, v3
  jump b3
b2:
  v6:i64 = iconst 7
  store v6, v0
  v7:ptr = iconst 200
  store v7, v3
  jump b3
b3:
  v8:i64 = load v0
  v9:i64 = load v3
  v10:i64 = add v8, v9
  ret v10
}}"
    ));
    assert_eq!(loads(&m), 1, "only the flag is read:\n{m}");
    assert_eq!(phis(&m), 2, "{m}");
    assert_eq!(code(&m), 105);
}

#[test]
fn a_value_that_comes_back_around_a_loop_is_a_phi() {
    // The slot is written by a function of the module before the loop (the
    // pass cannot see the value) and at each turn: its load moves before
    // the loop, and the loop reads the value it stored on the turn before.
    // The load after the loop reads the last value stored.
    let m = apply(
        "fn @init(ptr) {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 3
  store v1, v0
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  call @init(v0)
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 10
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b1: v8]
  v6:i64 = load v0
  v7:i64 = add v6, v5
  store v7, v0
  v8:i64 = add v5, v3
  v9:i8 = icmp ult v8, v4
  br v9, b1, b2
b2:
  v10:i64 = load v0
  ret v10
}",
    );
    assert_eq!(loads_in_loops(&m), 0, "{m}");
    assert_eq!(loads(&m), 1, "one load, before the loop:\n{m}");
    assert_eq!(loads_by_block(&m)[0], 1, "{m}");
    assert_eq!(code(&m), 48);
}

#[test]
fn escaped_memory_does_not_go_around_a_loop() {
    // A global read at each turn, written at each turn too, and another
    // written before the loop and only read in it: another thread may
    // change them while the loop runs (the IR does not tell an atomic load
    // from a plain one). Both loads stay in the loop.
    let m = apply(
        "data mut @g align 8 = \"\" zeroes 8
data mut @h align 8 = \"\" zeroes 8
export fn @main() -> i64 {
b0:
  v0:ptr = addr @g
  v1:ptr = addr @h
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 10
  store v4, v1
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b1: v9]
  v6:i64 = load v0
  v7:i64 = add v6, v5
  store v7, v0
  v8:i64 = load v1
  v9:i64 = add v5, v3
  v10:i8 = icmp ult v9, v4
  br v10, b1, b2
b2:
  v11:i64 = load v0
  v12:i64 = add v11, v8
  ret v12
}",
    );
    assert_eq!(loads_in_loops(&m), 2, "{m}");
    assert_eq!(loads(&m), 2, "the load after the loop reads the last store:\n{m}");
    assert_eq!(code(&m), 55);
}

#[test]
fn a_store_through_an_unknown_pointer_on_one_side() {
    // On one side a store through a pointer an exported function returned
    // (it may be the global): the global is read again on that side, at its
    // end, rather than after the join; the slot, whose address nothing
    // holds, is not read again.
    let m = apply(&format!(
        "{FLAG}data mut @g align 8 = \"\" zeroes 8
export fn @id(ptr) -> ptr {{
b0:
  v0:ptr = param 0
  ret v0
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = slot 8, 8
  v1:ptr = addr @g
  v3:ptr = call @id(v1)
  v2:i64 = iconst 4
  store v2, v0
  store v2, v1
  v4:ptr = addr @flag
  v5:i8 = load v4
  br v5, b1, b2
b1:
  v6:i64 = iconst 9
  store v6, v3
  jump b3
b2:
  jump b3
b3:
  v7:i64 = load v0
  v8:i64 = load v1
  v9:i64 = add v7, v8
  ret v9
}}"
    ));
    assert_eq!(loads_by_block(&m), [1, 1, 0, 0], "{m}");
    assert_eq!(code(&m), 13);
}

#[test]
fn a_call_on_one_side_that_may_write() {
    // On one side a call given the first slot, which it writes; the second
    // slot, given to no call, is known after the join, the first is read
    // again after the call.
    let m = apply(&format!(
        "{FLAG}fn @bump(ptr) {{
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
  v2:i64 = iconst 20
  store v2, v0
  v3:i64 = iconst 30
  store v3, v1
  v4:ptr = addr @flag
  v5:i8 = load v4
  br v5, b1, b2
b1:
  call @bump(v0)
  jump b3
b2:
  jump b3
b3:
  v7:i64 = load v0
  v8:i64 = load v1
  v9:i64 = add v7, v8
  ret v9
}}"
    ));
    assert_eq!(loads_by_block(&m), [1, 1, 0, 0], "{m}");
    assert_eq!(code(&m), 51);
}

#[test]
fn a_load_on_one_side_moves_to_the_other() {
    // The join reads what one side read: the load moves to the end of the
    // other side, which goes nowhere else, and the join reads a phi. No
    // path reads more than before.
    let m = apply(&format!(
        "{FLAG}data mut @g align 8 = \"\" zeroes 8
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @g
  v1:i64 = iconst 6
  store v1, v0
  v2:ptr = addr @flag
  v3:ptr = call @id(v0)
  v4:i8 = load v2
  br v4, b1, b2
b1:
  v5:i64 = load v0
  v6:i64 = add v5, v5
  jump b3
b2:
  v7:i64 = iconst 1
  jump b3
b3:
  v8:i64 = phi [b1: v6], [b2: v7]
  v9:i64 = load v0
  v10:i64 = add v8, v9
  ret v10
}}
export fn @id(ptr) -> ptr {{
b0:
  v0:ptr = param 0
  ret v0
}}"
    ));
    assert_eq!(loads_by_block(&m), [1, 1, 1, 0], "{m}");
    assert_eq!(code(&m), 18);
}

#[test]
fn no_load_moves_over_a_call_that_may_stop() {
    // The memory of an `alloca` that nothing else holds, read on one side
    // and after a call in the join: the call cannot write it, but it may
    // not return, and the load, outside any slot, could fault where the
    // program did not run it. It stays where it is.
    let m = apply(&format!(
        "{FLAG}fn @nothing() {{
b0:
  ret
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 8
  v1:ptr = alloca v0, 8
  v2:i64 = iconst 11
  store v2, v1
  v3:ptr = addr @flag
  v4:i8 = load v3
  br v4, b1, b2
b1:
  v5:i64 = load v1
  jump b3
b2:
  v6:i64 = iconst 1
  jump b3
b3:
  v7:i64 = phi [b1: v5], [b2: v6]
  call @nothing()
  v9:i64 = load v1
  v10:i64 = add v7, v9
  ret v10
}}"
    ));
    // The store before the branch gives both loads their value.
    assert_eq!(loads(&m), 1, "{m}");
    let m = apply(&format!(
        "{FLAG}fn @nothing() {{
b0:
  ret
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 8
  v1:ptr = alloca v0, 8
  v2:ptr = addr @flag
  call @fill(v1)
  v4:i8 = load v2
  br v4, b1, b2
b1:
  v5:i64 = load v1
  jump b3
b2:
  v6:i64 = iconst 1
  jump b3
b3:
  v7:i64 = phi [b1: v5], [b2: v6]
  call @nothing()
  v9:i64 = load v1
  v10:i64 = add v7, v9
  ret v10
}}
fn @fill(ptr) {{
b0:
  v0:ptr = param 0
  v1:i64 = iconst 11
  store v1, v0
  ret
}}"
    ));
    assert_eq!(loads_by_block(&m), [1, 1, 0, 1], "{m}");
    assert_eq!(code(&m), 22);
}

#[test]
fn a_root_computed_again_in_a_loop_is_another_address() {
    // A pointer that walks an array: what the loop stored through it on
    // one turn is not what it reads through it on the next.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 32, 8
  v1:i64 = iconst 1
  v2:i64 = iconst 2
  v3:i64 = iconst 3
  v4:i64 = iconst 4
  store v1, v0
  store v2, v0+8
  store v3, v0+16
  store v4, v0+24
  v5:i64 = iconst 0
  v6:ptr = iconst 8
  v7:i64 = iconst 10
  jump b1
b1:
  v8:ptr = phi [b0: v0], [b1: v13]
  v9:i64 = phi [b0: v5], [b1: v12]
  v10:i64 = load v8
  v11:i64 = mul v10, v7
  store v11, v8
  v12:i64 = add v9, v11
  v13:ptr = add v8, v6
  v14:i8 = icmp ult v12, v11
  v15:i64 = load v13
  v16:i8 = icmp ult v15, v4
  br v16, b1, b2
b2:
  v17:i64 = load v0+8
  v18:i64 = add v12, v17
  ret v18
}",
    );
    assert_eq!(code(&m), 10 + 20 + 30 + 20);
}

#[test]
fn a_pointer_stored_reads_as_an_integer_after_a_join() {
    // Each side stores a `ptr`, the join reads the same bytes as an `i64`
    // (a value of the same width, through a bitcast; the optimizer is also
    // run for 32-bit pointers, where it is not one).
    let m = apply(&format!(
        "{FLAG}export fn @main() -> i64 {{
b0:
  v0:ptr = slot 8, 8
  v1:ptr = addr @flag
  v2:i8 = load v1
  br v2, b1, b2
b1:
  v3:ptr = iconst 40
  store v3, v0
  jump b3
b2:
  v4:ptr = iconst 50
  store v4, v0
  jump b3
b3:
  v5:i64 = load v0
  v6:i64 = iconst 2
  v7:i64 = add v5, v6
  ret v7
}}"
    ));
    assert_eq!(loads(&m), 1, "{m}");
    assert_eq!(code(&m), 42);
}

#[test]
fn a_slot_read_before_it_is_written_on_one_way_reads_zero() {
    // A slot written on one side only: the other way gives the zeros the
    // slot starts with, as `mem2reg` takes them.
    let m = apply(&format!(
        "{FLAG}export fn @main() -> i64 {{
b0:
  v0:ptr = slot 16, 8
  v1:ptr = addr @flag
  v2:i8 = load v1
  br v2, b1, b2
b1:
  v3:i64 = iconst 40
  store v3, v0+8
  jump b3
b2:
  jump b3
b3:
  v4:i64 = load v0+8
  ret v4
}}"
    ));
    assert_eq!(loads(&m), 1, "{m}");
    assert_eq!(code(&m), 40);
}

#[test]
fn a_bitcast_made_on_one_side_is_not_used_on_the_other() {
    // The same `f64` goes into a slot on each side and is read back as an
    // `i64` there: each side has its own bitcast, after its own store.
    let m = apply(&format!(
        "{FLAG}export fn @main() -> i64 {{
b0:
  v0:f64 = fconst 2.0
  v1:ptr = slot 8, 8
  store v0, v1
  v2:ptr = addr @flag
  v3:i8 = load v2
  br v3, b1, b2
b1:
  v4:ptr = slot 8, 8
  store v0, v4
  v5:i64 = load v4
  v6:i64 = load v1
  jump b3
b2:
  v7:ptr = slot 8, 8
  store v0, v7
  v8:i64 = load v7
  v9:i64 = load v1
  jump b3
b3:
  v10:i64 = phi [b1: v5], [b2: v8]
  v11:i64 = phi [b1: v6], [b2: v9]
  v12:i64 = add v10, v11
  v13:i64 = iconst 60
  v14:i64 = lshr v12, v13
  ret v14
}}"
    ));
    assert_eq!(loads(&m), 1, "{m}");
    assert_eq!(code(&m), 8);
}

/// The address of the load to move is made in its block from an integer that
/// comes before: where the load goes, it is made a pointer again.
#[test]
fn a_load_moved_reads_at_an_integer_made_a_pointer() {
    let m = apply(&format!(
        "{FLAG}data mut @names align 8 = \"abcdefgh7\" zeroes 15
fn @touch() {{
b0:
  v0:ptr = addr @names
  v1:i64 = iconst 9
  store v1, v0+8
  ret
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = addr @flag
  v1:i8 = load v0
  v2:i64 = zext v1
  v3:i64 = iconst 41
  v4:i64 = sub v2, v3
  v5:ptr = addr @names
  v6:i64 = bitcast v5
  v7:i64 = add v6, v4
  v8:ptr = bitcast v7
  br v1, b1, b2
b1:
  v9:i64 = load v8
  v10:i64 = iconst 55
  v11:i8 = icmp eq v9, v10
  br v11, b3, b2
b2:
  call @touch()
  jump b3
b3:
  v12:ptr = bitcast v7
  v13:i64 = load v12
  ret v13
}}
"
    ));
    assert_eq!(code(&m), 55);
    assert_eq!(loads_by_block(&m)[3], 0, "{m}");
}
