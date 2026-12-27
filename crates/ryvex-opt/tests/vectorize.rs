//! The vectorizer: what it takes, what it refuses and why, and that the
//! loops compute the same, in the interpreter, for every number of turns
//! from 0 to 40 and distances of -20 to 20 elements between what is written
//! and what is read. (The loops of C programs, run on the
//! processors, are in `ryvex-cli/tests/vector_loops.rs`.)

use ryvex_ir::*;
use ryvex_opt::vectorize::run_why;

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
    let whole = format!("{text}{MAIN}");
    let before = parsed(&whole);
    let run = |m: &Module| -> Vec<(u64, i64, i64)> {
        let mut out = vec![];
        for off in [-20, -9, -8, -7, -1, 0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 20] {
            for n in 0..=40u64 {
                let args = [n, (off * 8) as u64];
                let r = interp::run(m, "main", &args, FUEL).unwrap_or_else(|e| panic!("{e}\n{m}"));
                out.push((n, off * 8, r.code));
            }
        }
        out
    };
    let want = run(&before);
    for vectors in EACH {
        let mut after = before.clone();
        let mut said = vec![];
        run_why(&mut after.functions[0], vectors, &mut |_, r| said.push(r));
        assert_eq!(said, [Ok(lanes)], "{vectors:?}\n{text}");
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
