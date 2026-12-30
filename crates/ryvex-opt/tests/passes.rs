//! Each pass on small hand-written functions: the result must be well formed,
//! have the expected shape, and behave as the original.

use ryvex_ir::*;
use ryvex_opt::*;

const FUEL: u64 = 1_000_000;

/// Parses a module, applies `pass` to each function, checks the result and
/// that `main` (if any) does the same. Gives the module after the pass.
fn apply(text: &str, pass: fn(&mut Function) -> bool) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let mut after = before.clone();
    for f in &mut after.functions {
        pass(f);
    }
    check_same(&before, &after);
    after
}

/// Checks that `after` is well formed and runs `main` as `before` does.
fn check_same(before: &Module, after: &Module) {
    verify::module(after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    if before.function("main").is_some() {
        let a = interp::run(before, "main", &[], FUEL).expect("the original runs");
        let b = interp::run(after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
        assert_eq!((a.code, a.stdout, a.stderr), (b.code, b.stdout, b.stderr), "different behavior\n{after}");
    }
}

/// The text of the function `name` of a module.
fn text_of(m: &Module, name: &str) -> String {
    m.function(name).unwrap().to_string()
}

/// The number of placed instructions for which `pred` holds.
fn count(f: &Function, pred: impl Fn(&Inst) -> bool) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| pred(f.inst(v))).count()
}

fn main_of(m: &Module) -> &Function {
    m.function("main").unwrap()
}

// --- simplify_cfg ---

#[test]
fn simplify_cfg_folds_constant_branches_and_removes_dead_blocks() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i8 = iconst 0
  v1:i64 = iconst 5
  br v0, b1, b2
b1:
  v2:i64 = iconst 9
  jump b3
b2:
  jump b3
b3:
  v3:i64 = phi [b1: v2], [b2: v1]
  ret v3
}",
        simplify_cfg::run,
    );
    let f = main_of(&m);
    assert_eq!(f.blocks.len(), 1, "{f}");
    assert_eq!(f.block(Block(0)).term, Term::Ret(Some(Value(1))));
}

#[test]
fn simplify_cfg_switch_and_same_targets() {
    let m = apply(
        "export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  switch v0, [0: b1, 7: b2], b3
b1:
  v1:i32 = iconst -1
  ret v1
b2:
  v4:i8 = iconst 1
  br v4, b4, b4
b3:
  ret v0
b4:
  v2:i32 = iconst 70
  ret v2
}",
        simplify_cfg::run,
    );
    let f = main_of(&m);
    assert_eq!(f.blocks.len(), 1, "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 70);
}

/// A `switch` on two bits with their four values has no default; with three
/// of them, or on three bits, it keeps it.
#[test]
fn simplify_cfg_leaves_out_a_default_no_value_reaches() {
    let switch = |mask: u32, cases: &str| {
        let text = format!(
            "export fn @f(i32) -> i32 {{
b0:
  v0:i32 = param 0
  v1:i32 = iconst {mask}
  v2:i32 = and v0, v1
  switch v2, [{cases}], b5
b1:
  v3:i32 = iconst 10
  ret v3
b2:
  v4:i32 = iconst 20
  ret v4
b3:
  v5:i32 = iconst 30
  ret v5
b4:
  v6:i32 = iconst 40
  ret v6
b5:
  v7:i32 = iconst 50
  ret v7
}}"
        );
        let m = apply(&text, simplify_cfg::run);
        let before = parse::module(&text).unwrap();
        for x in 0..16 {
            let [a, b] = [&before, &m].map(|m| interp::run(m, "f", &[x], FUEL).unwrap().code);
            assert_eq!(a, b, "of {x}:\n{m}");
        }
        // Whether no block gives 50 any more.
        let f = &m.functions[0];
        !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Iconst(50)))
    };
    assert!(switch(3, "0: b1, 1: b2, 2: b3, 3: b4"));
    // The bits need not follow each other, nor the cases be in order.
    assert!(switch(5, "4: b1, 1: b2, 0: b3, 5: b4"));
    assert!(!switch(3, "0: b1, 1: b2, 2: b3, 7: b4"));
    assert!(!switch(7, "0: b1, 1: b2, 2: b3, 3: b4"));
}

#[test]
fn simplify_cfg_skips_forwarding_blocks_and_keeps_phis_right() {
    let m = apply(
        "fn @pick(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = iconst 2
  v3:i8 = icmp slt v0, v1
  br v3, b1, b2
b1:
  jump b3
b2:
  jump b3
b3:
  v4:i64 = phi [b1: v1], [b2: v2]
  ret v4
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = call @pick(v0)
  v2:i64 = iconst 5
  v3:i64 = call @pick(v2)
  v4:i64 = mul v3, v2
  v5:i64 = add v1, v4
  ret v5
}",
        simplify_cfg::run,
    );
    let f = m.function("pick").unwrap();
    // One forwarder goes; skipping the other too would give the phi two
    // values from b0, so it stays.
    assert_eq!(f.blocks.len(), 3, "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 11);
}

#[test]
fn simplify_cfg_merges_chains_and_removes_trivial_phis() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 3
  jump b1
b1:
  v1:i64 = phi [b0: v0]
  v2:i64 = add v1, v1
  jump b2
b2:
  v3:i64 = phi [b1: v2]
  ret v3
}",
        simplify_cfg::run,
    );
    let f = main_of(&m);
    assert_eq!(f.blocks.len(), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Phi(_))), 0);
}

#[test]
fn simplify_cfg_keeps_the_entry_without_predecessors() {
    // b1 loops on itself: it must not be merged into the entry.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 10
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b1: v4]
  v4:i64 = add v3, v1
  v5:i8 = icmp slt v4, v2
  br v5, b1, b2
b2:
  ret v4
}",
        simplify_cfg::run,
    );
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 10);
}

// --- fold ---

fn folded(body: &str, ret: &str) -> Module {
    apply(&format!("export fn @main() -> {ret} {{\nb0:\n{body}\n}}"), fold::run)
}

#[test]
fn fold_computes_constants() {
    let m = folded(
        "  v0:i32 = iconst 7
  v1:i32 = iconst -3
  v2:i32 = mul v0, v1
  v3:i32 = sdiv v2, v1
  v4:i32 = shl v3, v0
  v5:i8 = icmp slt v1, v0
  v6:i32 = zext v5
  v7:i32 = add v4, v6
  ret v7",
        "i32",
    );
    let f = main_of(&m);
    let Term::Ret(Some(r)) = f.block(Block(0)).term else { panic!() };
    assert_eq!(f.inst(r), &Inst::Iconst(7 * 128 + 1), "{f}");
}

/// A vector of 8 bytes as the front-ends keep it: the low half of a vector
/// whose high half repeats it, made again by a splat of the `f64` of that
/// half. The splat of a half of a vector whose halves are known to be the
/// same goes, and the `f64` phi of a loop that only splats becomes a phi of
/// the vector; a vector whose halves may differ keeps its splat.
#[test]
fn fold_keeps_vectors_of_8_bytes_whole() {
    let m = apply(
        "export fn @main() -> i32 {
b0:
  v0:i32 = iconst 3
  v1:i32x4 = vsplat v0
  v2:f64x2 = bitcast v1
  v3:f64 = vextract v2, 0
  v20:i64 = iconst 0
  v21:i64 = iconst 5
  v22:i64 = iconst 1
  v30:i32x4 = vconst [1, 2, 3, 4]
  jump b1
b1:
  v4:f64 = phi [b0: v3], [b1: v9]
  v10:i64 = phi [b0: v20], [b1: v11]
  v5:f64x2 = vsplat v4
  v6:i32x4 = bitcast v5
  v7:i32x4 = vmul v6, v6
  v8:f64x2 = bitcast v7
  v9:f64 = vextract v8, 0
  v11:i64 = add v10, v22
  v12:i8 = icmp ult v11, v21
  br v12, b1, b2
b2:
  v13:f64x2 = vsplat v9
  v14:i32x4 = bitcast v13
  v15:i32 = vextract v14, 1
  v40:ptr = slot 16, 16
  store v30, v40
  v41:i32x4 = load v40
  v31:f64x2 = bitcast v41
  v32:f64 = vextract v31, 0
  v33:f64x2 = vsplat v32
  v34:i32x4 = bitcast v33
  v35:i32 = vextract v34, 2
  v36:i32 = add v15, v35
  ret v36
}
",
        fold::run,
    );
    let f = main_of(&m);
    // The splat of the vector whose halves may differ stays; the others
    // go (the first is a constant).
    assert_eq!(count(f, |i| matches!(i, Inst::VSplat(_))), 1, "{f}");
    assert!(f.insts.iter().any(|d| matches!(d.inst, Inst::Phi(_)) && d.ty == Some(Type::Vector(Lane::F64))), "{f}");
}

#[test]
fn fold_never_folds_a_trapping_division() {
    for (a, b, op) in [("5", "0", "udiv"), ("-128", "-1", "sdiv"), ("-128", "-1", "srem"), ("3", "0", "urem")] {
        let text = format!(
            "export fn @f() -> i8 {{\nb0:\n  v0:i8 = iconst {a}\n  v1:i8 = iconst {b}\n  v2:i8 = {op} v0, v1\n  ret v2\n}}"
        );
        let m = apply(&text, fold::run);
        let f = m.function("f").unwrap();
        assert_eq!(count(f, |i| matches!(i, Inst::Bin(..))), 1, "{f}");
        let mut m2 = m.clone();
        dce::run(&mut m2.functions[0]);
        assert_eq!(count(&m2.functions[0], |i| matches!(i, Inst::Bin(..))), 1, "dce removed a trap");
    }
}

#[test]
fn fold_identities() {
    let m = apply(
        "export fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = add v0, v2
  v5:i64 = mul v4, v3
  v6:i64 = xor v1, v1
  v7:i64 = or v5, v6
  v8:i64 = sub v7, v7
  v9:i64 = add v5, v8
  v10:i64 = iconst 64
  v11:i64 = shl v9, v10
  v12:i64 = neg v11
  v13:i64 = neg v12
  v14:i8 = icmp eq v13, v13
  v15:i64 = select v14, v13, v1
  v16:i64 = copy v15
  ret v16
}",
        fold::run,
    );
    let f = m.function("f").unwrap();
    assert_eq!(f.block(Block(0)).term, Term::Ret(Some(Value(0))), "{f}");
}

#[test]
fn fold_strength_reduction_and_canonical_form() {
    let m = apply(
        "export fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 8
  v2:i32 = mul v1, v0
  v3:i32 = udiv v2, v1
  v4:i32 = urem v3, v1
  v5:i32 = iconst 3
  v6:i32 = sub v4, v5
  v7:i32 = add v6, v5
  ret v7
}",
        fold::run,
    );
    let f = m.function("f").unwrap();
    let t = f.to_string();
    assert!(t.contains("shl v0, "), "{t}");
    // The bits that went up come down: a mask of the parameter.
    assert!(!t.contains("lshr"), "{t}");
    assert!(t.contains("and v0, "), "{t}");
    // (x - 3) + 3 is x.
    assert_eq!(f.block(Block(0)).term, Term::Ret(Some(Value(4))), "{t}");
    for x in [0u64, 1, 7, 8, 100, 0xffff_ffff, 0x8000_0001] {
        let before = parse::module(
            "export fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 8
  v2:i32 = mul v1, v0
  v3:i32 = udiv v2, v1
  v4:i32 = urem v3, v1
  ret v4
}",
        )
        .unwrap();
        let mut after = before.clone();
        fold::run(&mut after.functions[0]);
        assert_eq!(
            interp::run(&before, "f", &[x], FUEL).unwrap().code,
            interp::run(&after, "f", &[x], FUEL).unwrap().code
        );
    }
}

#[test]
fn fold_cast_chains() {
    let text = "export fn @f(i8) -> i32 {
b0:
  v0:i8 = param 0
  v1:i16 = zext v0
  v2:i64 = sext v1
  v3:i32 = trunc v2
  v4:i16 = trunc v2
  v5:i8 = trunc v4
  v6:i32 = zext v5
  v7:i32 = add v3, v6
  ret v7
}";
    let before = parse::module(text).unwrap();
    let after = apply(text, fold::run);
    let t = text_of(&after, "f");
    assert!(t.contains("v3:i32 = zext v0"), "{t}");
    assert!(t.contains("v6:i32 = zext v0"), "{t}");
    for x in [0u64, 1, 0x7f, 0x80, 0xff] {
        assert_eq!(
            interp::run(&before, "f", &[x], FUEL).unwrap().code,
            interp::run(&after, "f", &[x], FUEL).unwrap().code
        );
    }
}

#[test]
fn fold_floats_as_the_interpreter() {
    let m = folded(
        "  v0:f32 = fconst 0.25
  v1:f32 = fconst 3.0
  v2:f32 = fdiv v0, v1
  v3:f64 = fpext v2
  v4:f64 = fconst 0.0
  v5:f64 = fdiv v4, v4
  v6:i8 = fcmp olt v4, v3
  v12:i8 = fcmp une v5, v5
  v7:i64 = fptosi v3
  v8:i64 = bitcast v3
  v9:i64 = zext v6
  v10:i64 = add v8, v9
  v11:i64 = add v10, v7
  v13:i64 = zext v12
  v14:i64 = add v11, v13
  ret v14",
        "i64",
    );
    let f = main_of(&m);
    // 0/0 is a NaN: never made a constant, so what reads it stays.
    assert_eq!(count(f, |i| matches!(i, Inst::Fcmp(..))), 1, "{f}");
    assert!(f.to_string().contains("fcmp une v5, v5"), "{f}");
    assert!(f.to_string().contains("fdiv v4, v4"), "{f}");
}

#[test]
fn fold_simplifies_branch_conditions() {
    let m = apply(
        "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i8 = icmp slt v0, v1
  v4:i8 = iconst 0
  v3:i8 = icmp eq v2, v4
  br v3, b1, b2
b1:
  ret v0
b2:
  ret v1
}",
        fold::run,
    );
    let t = text_of(&m, "f");
    assert!(t.contains("icmp sge v0, v1"), "{t}");
}

/// The function `f` of one parameter, as it was and folded, gives the same
/// for each of `args`. Its text once folded.
fn folded_as_before(text: &str, args: &[u64]) -> String {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut after = before.clone();
    fold::run(&mut after.functions[0]);
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    for &x in args {
        let [a, b] = [&before, &after].map(|m| interp::run(m, "f", &[x], FUEL).unwrap().code);
        assert_eq!(a, b, "of {x:#x}:\n{before}\n{after}");
    }
    after.functions[0].to_string()
}

#[test]
fn fold_turns_the_negation_of_a_comparison_into_the_inverse_one() {
    // !(a == 69), as C has it in an int, then `!` again, a branch on it
    // and a choice.
    let t = folded_as_before(
        "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 69
  v2:i8 = icmp eq v0, v1
  v3:i8 = iconst 1
  v4:i8 = xor v2, v3
  v5:i64 = zext v4
  v6:i64 = iconst 0
  v7:i8 = icmp ne v5, v6
  v8:i8 = xor v7, v3
  v9:i64 = iconst 5
  v10:i64 = iconst 6
  v11:i64 = select v8, v9, v10
  br v8, b1, b2
b1:
  v12:i64 = add v11, v9
  ret v12
b2:
  ret v11
}",
        &[0, 69, 70],
    );
    assert!(!t.contains("xor"), "{t}");
    // Of floats, `a < b` has no inverse: a NaN is neither below nor not.
    let t = folded_as_before(
        "export fn @f(i64) -> i8 {
b0:
  v0:i64 = param 0
  v1:f64 = bitcast v0
  v2:f64 = fconst 1.0
  v3:i8 = fcmp olt v1, v2
  v4:i8 = iconst 1
  v5:i8 = xor v3, v4
  v6:i8 = fcmp oeq v1, v2
  v7:i8 = xor v6, v4
  v8:i8 = add v5, v7
  ret v8
}",
        &[0, 1f64.to_bits(), 2f64.to_bits(), f64::NAN.to_bits()],
    );
    assert!(t.contains("fcmp olt") && t.contains("fcmp une") && t.matches("xor").count() == 1, "{t}");
}

/// A function of another convention is inlined where it is called in its
/// own (another is refused by the verifier).
#[test]
fn inline_calls_of_other_conventions() {
    let text = "
        regparm3 fn @f(i32, i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = param 1 v2:i32 = sub v0, v1 ret v2 }
        fn @g(i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = regparm3call @f(v0, v0) v2:i32 = add v1, v0 ret v2 }
        export fn @main() -> i32 { b0: v0:i32 = iconst 9 v1:i32 = call @g(v0) ret v1 }";
    let m = apply_module(text, inline::run);
    let calls = |i: &Inst| matches!(i, Inst::Call(..) | Inst::CallAs(..));
    assert_eq!(count(m.function("main").unwrap(), calls), 0, "{m}");
}

/// A call that never returns stays one, though small, unless what it calls
/// is as short as the call; the constant address of a volatile access does
/// not become that of its function.
#[test]
fn inline_leaves_what_never_returns() {
    let text = "
        data @k align 4 = \"\\x05\\x00\\x00\\x00\"
        fn @volatile.load.i32(ptr) -> i32 noinline { b0: v0:ptr = param 0 v1:i32 = load v0 ret v1 }
        fn @stop(i32) {
        b0:
          v0:i32 = param 0 v1:i32 = mul v0, v0 v2:i32 = add v1, v0 v3:i32 = xor v2, v1 v4:i32 = mul v3, v0
          v5:i32 = sub v4, v1 v6:i32 = mul v5, v5 call @exit(v6) trap
        }
        fn @short(i32) { b0: v0:i32 = param 0 call @exit(v0) trap }
        export fn @main(i32) -> i32 {
        b0:
          v0:i32 = param 0
          v1:ptr = addr @k
          v2:i32 = call @volatile.load.i32(v1)
          br v0, b1, b2
        b1:
          call @stop(v2)
          trap
        b2:
          br v2, b3, b4
        b3:
          call @short(v2)
          trap
        b4:
          ret v2
        }";
    let mut m = parse::module(text).unwrap();
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    let of = |name: &str| m.function(name).unwrap().to_string();
    assert!(of("main").contains("call @stop") && of("main").contains("call @exit"), "{m}");
    assert!(!of("main").contains("@short") && of("volatile.load.i32").contains("load"), "{m}");
}

/// The bits that values which meet may have, those of a sum and of a
/// product: a mask that keeps them all goes.
#[test]
fn fold_masks_that_keep_all_the_bits() {
    let masks = |ty: &str, body: &str| {
        let text = format!(
            "fn @f(i8, i8) -> {ty} {{\nb0:\n  v0:i8 = param 0\n  v1:i8 = param 1\n  v2:i32 = zext v0\n  \
             v3:i32 = zext v1\n{body}\n}}\n"
        );
        count(apply(&text, fold::run).function("f").unwrap(), |i| matches!(i, Inst::Bin(BinOp::And, ..)))
    };
    let of = |op: &str, mask: u32| {
        masks("i32", &format!("  v4:i32 = {op} v2, v3\n  v5:i32 = iconst {mask}\n  v6:i32 = and v4, v5\n  ret v6"))
    };
    assert_eq!([of("add", 511), of("add", 255), of("mul", 65535), of("mul", 32767)], [0, 1, 0, 1]);
    let meets = |other: u32, mask: u32| {
        masks(
            "i32",
            &format!(
                "  v4:i32 = iconst 1\n  v5:i32 = iconst {other}\n  v6:i32 = iconst {mask}\n  br v2, b1, b2\nb1:\n  \
                 jump b2\nb2:\n  v7:i32 = phi [b0: v4], [b1: v5]\n  v8:i32 = and v7, v6\n  ret v8"
            ),
        )
    };
    assert_eq!([meets(256, 0xffff_0000), meets(256, 0x1ff), meets(0x10000, 0xffff_0000)], [0, 0, 1]);
}

/// A mask of a union whose bits are known in part: a constant, or the side
/// that has some of the mask alone; as before for each value.
#[test]
fn fold_masks_of_a_union() {
    let of = |set: u32, mask: u32| {
        let text = format!(
            "fn @f(i8, i8) -> i32 {{\nb0:\n  v0:i8 = param 0\n  v1:i8 = param 1\n  v2:i32 = zext v0\n  \
             v3:i32 = zext v1\n  v4:i32 = iconst 8\n  v5:i32 = shl v3, v4\n  v6:i32 = iconst {set}\n  \
             v7:i32 = select v1, v6, v2\n  v8:i32 = or v7, v6\n  v9:i32 = or v8, v5\n  v10:i32 = iconst {mask}\n  \
             v11:i32 = and v9, v10\n  ret v11\n}}\n"
        );
        let before = parse::module(&text).unwrap();
        let after = apply(&text, |f| fold::run(f) | dce::run(f));
        for (x, y) in [(0, 0), (255, 0), (7, 129), (170, 255)] {
            let code = |m: &Module| interp::run(m, "f", &[x, y], FUEL).unwrap().code;
            assert_eq!(code(&after), code(&before), "{set} {mask}");
        }
        let f = after.function("f").unwrap();
        (count(f, |i| matches!(i, Inst::Bin(BinOp::Or, ..))), count(f, |i| matches!(i, Inst::Bin(BinOp::And, ..))))
    };
    // Constants; the high byte alone; both.
    assert_eq!([of(0x30, 0x30), of(0x7_0000, 0x7_0000)], [(0, 0), (0, 0)]);
    assert_eq!([of(0x30, 0xff00), of(0x30, 0x0f0f)], [(0, 0), (2, 1)]);
}

/// `(x > y) - (x < y)` and its like, compared with a constant: one
/// comparison of `x` and `y`, or a constant, with and without signs.
#[test]
fn fold_compares_the_results_of_three_ways() {
    let (mut text, mut calls, mut n) = (String::new(), String::new(), 0);
    for (below, above) in [("icmp slt v0, v1", "icmp sgt v0, v1"), ("icmp ugt v1, v0", "icmp uge v0, v1")] {
        for way in [
            "v4:i32 = zext v2\n  v5:i32 = zext v3\n  v6:i32 = sub v5, v4",
            "v4:i32 = iconst -1\n  v5:i32 = zext v3\n  v6:i32 = select v2, v4, v5",
            "v4:i8 = sub v3, v2\n  v5:i32 = sext v4\n  v6:i32 = add v5, v5",
        ] {
            for (c, k) in ["eq", "ne", "slt", "sle", "sgt", "sge"].iter().flat_map(|c| (-2..=2).map(move |k| (c, k))) {
                text += &format!(
                    "fn @f{n}(i32, i32) -> i8 {{\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  v2:i8 = {below}\n  \
                     v3:i8 = {above}\n  {way}\n  v7:i32 = iconst {k}\n  v8:i8 = icmp {c} v6, v7\n  ret v8\n}}\n"
                );
                for (x, y) in [("v1", "v2"), ("v2", "v1"), ("v1", "v1")] {
                    let v = 10 + 3 * calls.lines().count();
                    calls += &format!("  v{v}:i8 = call @f{n}({x}, {y}) v{}:i32 = zext v{v}", v + 1);
                    let before = if v == 10 { 3 } else { v - 1 };
                    calls += &format!(" v{}:i32 = add v{}, v{}\n", v + 2, v + 1, before);
                }
                // Another sum for each function, that none hides another.
                let last = 10 + 3 * calls.lines().count();
                calls += &format!("  v{last}:i32 = iconst 5 v{}:i32 = mul v{}, v{last}", last + 1, last - 1);
                calls += &format!(" v{}:i32 = xor v{}, v{last}\n", last + 2, last + 1);
                n += 1;
            }
        }
    }
    let end = 9 + 3 * calls.lines().count();
    text += &format!(
        "export fn @main() -> i32 {{\nb0:\n  v1:i32 = iconst -3\n  v2:i32 = iconst 7\n  v3:i32 = iconst 0\n{calls}  \
         v5:i32 = iconst 251\n  v6:i32 = urem v{end}, v5\n  ret v6\n}}\n"
    );
    let m = apply(&text, fold::run);
    for f in m.functions.iter().filter(|f| f.name != "main") {
        let Term::Ret(Some(v)) = f.blocks[0].term else { panic!("{f}") };
        let of = |v: Value| matches!(f.inst(v), Inst::Param(_));
        let alone = match *f.inst(v) {
            Inst::Icmp(_, a, b) => of(a) && of(b),
            Inst::Iconst(_) => true,
            _ => false,
        };
        assert!(alone, "{f}");
    }
}

#[test]
fn fold_compares_what_is_extended() {
    let args = [0u64, 1, 2, 69, 0x7e, 0x7f, 0x80, 0x81, 0xfe, 0xff];
    for cond in ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"] {
        for ext in ["zext", "sext"] {
            for k in [0i64, 1, 2, 69, 127, 128, 254, 255, 256, 1000, -1, -2, -128, -129, -1000, i32::MIN as i64] {
                let text = format!(
                    "export fn @f(i8) -> i8 {{\nb0:\n  v0:i8 = param 0\n  v1:i32 = {ext} v0\n  \
                     v2:i32 = iconst {k}\n  v3:i8 = icmp {cond} v1, v2\n  ret v3\n}}"
                );
                let t = folded_as_before(&text, &args);
                if ext == "zext" || (-128..128).contains(&k) {
                    assert!(!t.contains(&format!("icmp {cond} v1")), "{ext} {k}: {t}");
                }
            }
            // Both extended.
            for other in ["zext", "sext"] {
                let text = format!(
                    "export fn @f(i8) -> i8 {{\nb0:\n  v0:i8 = param 0\n  v1:i8 = iconst 113\n  \
                     v2:i8 = mul v0, v1\n  v3:i32 = {ext} v0\n  v4:i32 = {other} v2\n  \
                     v5:i8 = icmp {cond} v3, v4\n  ret v5\n}}"
                );
                let t = folded_as_before(&text, &args);
                assert_eq!(ext == other, t.contains("v0, v2\n"), "{t}");
            }
        }
        // A value of 0 or 1.
        for k in [0, 1, 2] {
            for ty in ["i8", "i32"] {
                let text = format!(
                    "export fn @f(i32) -> i8 {{\nb0:\n  v0:i32 = param 0\n  v1:i32 = iconst 69\n  \
                     v2:i8 = icmp ult v0, v1\n  v3:i8 = iconst 1\n  v4:i8 = xor v2, v3\n  \
                     v5:{ty} = {}\n  v6:{ty} = iconst {k}\n  v7:i8 = icmp {cond} v5, v6\n  ret v7\n}}",
                    if ty == "i8" { "or v4, v2" } else { "zext v4" }
                );
                folded_as_before(&text, &[0, 68, 69, 70, 0xffff_ffff]);
            }
        }
    }
}

/// Two places of one object are in the order of their distances from its
/// start; those of two objects, or too far for that, are not known.
#[test]
fn fold_compares_the_places_of_an_object() {
    for (object, other) in [("addr @x", "addr @y"), ("slot 32, 8", "slot 16, 8")] {
        for (cond, holds) in [("eq", 0), ("ne", 1), ("ult", 1), ("ule", 1), ("ugt", 0), ("uge", 0)] {
            for (second, far) in [(object, 16), (other, 16), (object, 5000)] {
                let m = apply(
                    &format!(
                        "data mut @x align 8 = zeroes 32\ndata mut @y align 8 = zeroes 32\nexport fn @f() -> i8 {{\nb0:\n  \
                         v0:ptr = {object}\n  v1:ptr = {second}\n  v2:ptr = iconst 8\n  v3:ptr = iconst {far}\n  \
                         v4:ptr = add v0, v2\n  v5:ptr = add v1, v3\n  v6:i8 = icmp {cond} v4, v5\n  ret v6\n}}"
                    ),
                    fold::run,
                );
                let t = m.to_string();
                // A slot is an object of its own each time it is written.
                let known = second == "addr @x" && far == 16;
                assert_eq!(!t.contains("icmp"), known, "{t}");
                assert!(!known || t.contains(&format!(":i8 = iconst {holds}\n")), "{t}");
            }
        }
    }
}

/// The high half of a product by a power of two is a shift, and the one the
/// product of two extended integers of 128 bits computes is `smulh`.
#[test]
fn fold_makes_the_high_halves_of_products() {
    let args = [0u64, 1, 2, 3, 0xffff_ffff, 1 << 32, i64::MAX as u64, 1 << 63, u64::MAX, 0x9e37_79b9_7f4a_7c15];
    for op in ["umulh", "smulh"] {
        for k in [0u64, 1, 2, 3, 1 << 32, 1 << 62, 1 << 63, u64::MAX] {
            let text = format!(
                "export fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst {}\n  \
                 v2:i64 = {op} v1, v0\n  ret v2\n}}",
                k as i64
            );
            let t = folded_as_before(&text, &args);
            let shifts = k.is_power_of_two() && !(op == "smulh" && k == 1 << 63) || k == 0;
            assert_eq!(!t.contains(op), shifts, "{op} {k:#x}: {t}");
        }
    }
    for (first, second, third) in [("v5", "v6", "v7"), ("v7", "v5", "v6"), ("v6", "v7", "v5")] {
        let text = format!(
            "export fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1099511628211\n  \
             v10:i64 = xor v0, v1\n  v2:i64 = iconst 63\n  v3:i64 = ashr v0, v2\n  v4:i64 = ashr v10, v2\n  \
             v5:i64 = umulh v0, v10\n  v6:i64 = mul v3, v10\n  v7:i64 = mul v0, v4\n  \
             v8:i64 = add {first}, {second}\n  v9:i64 = add {third}, v8\n  ret v9\n}}"
        );
        let t = folded_as_before(&text, &args);
        assert!(t.contains("smulh"), "{t}");
    }
}

#[test]
fn fold_knows_a_choice_that_is_never_zero() {
    // Between two constants, by a selection and by a phi: compared with 0,
    // and read by a branch.
    let args = [0u64, 1, 5];
    let head = "export fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 2048\n  v2:i64 = iconst 4096\n";
    let choice = "  v3:i64 = select v0, v1, v2\n";
    let phi = "  br v0, b4, b5\nb4:\n  jump b6\nb5:\n  jump b6\nb6:\n  v3:i64 = phi [b4: v1], [b5: v2]\n";
    for value in [choice, phi] {
        let end = "b1:\n  ret v3\nb2:\n  ret v0\n}";
        for test in ["  br v3, b1, b2\n", "  v4:i64 = iconst 0\n  v5:i8 = icmp ugt v3, v4\n  br v5, b1, b2\n"] {
            // The blocks numbered in their order.
            let text = match value == choice {
                true => format!("{head}{value}{test}{end}"),
                false => format!(
                    "{head}{}{}{}",
                    phi.replace("b4", "b1").replace("b5", "b2").replace("b6", "b3"),
                    test.replace("b1", "b4").replace("b2", "b5"),
                    end.replace("b1", "b4").replace("b2", "b5")
                ),
            };
            let t = folded_as_before(&text, &args);
            assert!(!t.contains("br v3"), "{t}");
            assert!(!t.contains("icmp"), "{t}");
        }
    }
    // One of them zero: nothing is known.
    let t = folded_as_before(
        &format!("{}{choice}  br v3, b1, b2\nb1:\n  ret v3\nb2:\n  ret v0\n}}", head.replace("4096", "0")),
        &args,
    );
    assert!(t.contains("br v"), "{t}");
}

#[test]
fn fold_looks_through_the_extensions_of_a_test() {
    // __builtin_expect((a > b) != 0, 0), in C: the comparison goes through
    // an int and a long. Then an extension that keeps a sign, and a choice.
    let m = apply(
        "fn @f(i32, i32) -> i64 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i8 = icmp sgt v0, v1
  v3:i32 = zext v2
  v4:i32 = iconst 0
  v5:i8 = icmp ne v3, v4
  v6:i64 = zext v5
  br v6, b1, b2
b1:
  v7:i64 = sext v0
  v8:i64 = iconst 0
  v9:i8 = icmp eq v7, v8
  v10:i32 = zext v9
  v11:i64 = iconst 5
  v12:i64 = iconst 6
  v13:i64 = select v10, v11, v12
  ret v13
b2:
  v14:i64 = iconst 7
  ret v14
}
export fn @main() -> i64 {
b0:
  v0:i32 = iconst 0
  v1:i32 = iconst -1
  v2:i64 = call @f(v0, v1)
  v3:i64 = call @f(v1, v0)
  v4:i32 = iconst 9
  v5:i64 = call @f(v4, v0)
  v6:i64 = iconst 10
  v7:i64 = mul v2, v6
  v8:i64 = add v7, v3
  v9:i64 = mul v8, v6
  v10:i64 = add v9, v5
  ret v10
}",
        |f| {
            fold::run(f);
            fold::run(f);
            dce::run(f)
        },
    );
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Cast(..))), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(..))), 2, "{f}");
}

// --- sccp ---

#[test]
fn sccp_sees_through_loops_and_branches() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 1
  v1:i64 = iconst 0
  v2:i64 = iconst 10
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b4: v7]
  v4:i64 = phi [b0: v1], [b4: v8]
  v5:i8 = icmp slt v4, v2
  br v5, b2, b5
b2:
  v6:i8 = icmp eq v3, v0
  br v6, b3, b6
b3:
  v7:i64 = mul v3, v3
  jump b4
b4:
  v8:i64 = add v4, v0
  jump b1
b5:
  ret v3
b6:
  v9:i64 = iconst 99
  ret v9
}",
        sccp::run,
    );
    let f = main_of(&m);
    // v3 is always 1, so b6 is never reached and b2 jumps.
    assert_eq!(f.inst(Value(3)), &Inst::Iconst(1), "{f}");
    assert_eq!(f.block(Block(2)).term, Term::Jump(Block(3)), "{f}");
    let mut m2 = m.clone();
    simplify_cfg::run(&mut m2.functions[0]);
    check_same(&m, &m2);
    assert!(!m2.functions[0].to_string().contains("99"));
}

// --- dce ---

#[test]
fn dce_removes_dead_code_and_dead_phi_cycles() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 7
  v3:ptr = slot 8, 8
  v4:i64 = load v3
  v5:i64 = udiv v1, v2
  v12:i64 = or v4, v1
  v6:i64 = udiv v2, v12
  store v1, v3
  jump b1
b1:
  v7:i64 = phi [b0: v0], [b1: v8]
  v9:i64 = phi [b0: v0], [b1: v10]
  v8:i64 = add v7, v1
  v10:i64 = add v9, v1
  v11:i8 = icmp slt v10, v2
  br v11, b1, b2
b2:
  ret v10
}",
        |f| {
            // The phis must be first: the text has them in order already.
            dce::run(f)
        },
    );
    let f = main_of(&m);
    let t = f.to_string();
    assert!(!t.contains("v7:"), "dead phi cycle kept\n{t}");
    assert!(!t.contains("v5:"), "a safe division kept\n{t}");
    assert!(t.contains("v6:"), "a division by an unknown value removed\n{t}");
    assert!(t.contains("store"), "{t}");
}

#[test]
fn dce_keeps_the_results_before_one_that_is_read() {
    let m = apply(
        "fn @three(i64) -> (i64, f64, i64) {
b0:
  v0:i64 = param 0
  v1:f64 = fconst 2.5
  v2:i64 = iconst 40
  v3:i64 = add v0, v2
  retx 1, v1
  retx 2, v3
  ret v0
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 2
  v1:i64 = call @three(v0)
  v2:f64 = result v1, 1
  v3:i64 = result v1, 2
  v4:i64 = call @three(v3)
  v5:f64 = result v4, 1
  v6:i64 = result v4, 2
  ret v3
}",
        dce::run,
    );
    let t = main_of(&m).to_string();
    // The second result is found from the type of the first.
    assert!(t.contains("v2:f64 = result v1, 1"), "the result before a read one removed\n{t}");
    assert!(!t.contains("result v4"), "unread results kept\n{t}");
}

// --- mem2reg ---

#[test]
fn mem2reg_promotes_slots_with_phis() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 3
  v2:i64 = iconst 0
  v3:i64 = load v0
  v4:i8 = icmp eq v3, v2
  br v4, b1, b2
b1:
  store v1, v0
  jump b3
b2:
  jump b3
b3:
  v5:i64 = load v0
  v6:i64 = add v5, v3
  store v6, v0
  v7:i64 = load v0
  ret v7
}",
        mem2reg::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Load(..) | Inst::Store(..) | Inst::Slot { .. })), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Phi(..))), 1, "{f}");
}

#[test]
fn mem2reg_slot_in_a_loop_is_zero_at_each_iteration() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 5
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b1: v8]
  v4:i64 = phi [b0: v0], [b1: v7]
  v5:ptr = slot 8, 8
  v6:i64 = load v5
  store v2, v5
  v7:i64 = add v4, v6
  v8:i64 = add v3, v1
  v9:i8 = icmp slt v8, v2
  br v9, b1, b2
b2:
  ret v7
}",
        mem2reg::run,
    );
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Slot { .. })), 0);
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 0);
}

/// A slot read and written as vectors of several lanes, as the unions and the
/// casts of C do, is one value: also around a loop, and before it is written.
/// One of vectors of two sizes stays.
#[test]
fn mem2reg_takes_vectors_of_other_lanes() {
    let m = apply(
        "export fn @main() -> i32 {
b0:
  v0:i32x4 = vconst [1, 2, 3, 4]
  v1:ptr = slot 16, 16
  v2:ptr = slot 16, 16
  v3:i64 = iconst 0
  v4:i64 = iconst 5
  v5:i64 = iconst 1
  store v0, v1
  v6:f64x2 = load v2
  v7:i32x4 = bitcast v6
  v8:i32 = vextract v7, 3
  jump b1
b1:
  v10:i64 = phi [b0: v3], [b1: v11]
  v12:i16x8 = load v1 align 1
  v13:i16x8 = vadd v12, v12
  store v13, v1
  v11:i64 = add v10, v5
  v14:i8 = icmp ult v11, v4
  br v14, b1, b2
b2:
  v15:i32x4 = load v1
  v16:i32 = vextract v15, 1
  v17:i32 = vextract v15, 2
  v18:i32 = add v16, v17
  v19:i32 = add v18, v8
  ret v19
}
",
        mem2reg::run,
    );
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Slot { .. } | Inst::Load(..) | Inst::Store(..))), 0, "{m}");
}

#[test]
fn mem2reg_leaves_escaping_and_mixed_slots() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = slot 16, 8
  v4:i64 = iconst 65
  store v4, v0
  store v4, v1
  store v4, v2
  store v4, v3+8
  v5:i32 = iconst 1
  v6:i64 = iconst 1
  v7:i64 = sys write(v5, v0, v6)
  v8:i32 = load v1
  v9:ptr = load v2
  v10:ptr = slot 8, 8
  store v10, v2
  v11:i64 = load v3+8
  ret v11
}",
        mem2reg::run,
    );
    let f = main_of(&m);
    // v0 escapes, v1 and v2 are read with other types, v3 at an offset;
    // v10 is stored as a value.
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { .. })), 5, "{f}");
}

// --- gvn ---

#[test]
fn gvn_merges_redundant_computations_down_the_dominator_tree() {
    let m = apply(
        "export fn @f(i64, i64, ptr) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v20:ptr = param 2
  v2:i64 = add v0, v1
  v3:i8 = icmp slt v0, v1
  br v3, b1, b2
b1:
  v4:i64 = add v1, v0
  v5:i8 = icmp sgt v1, v0
  v6:i64 = zext v5
  v7:i64 = add v4, v6
  jump b3
b2:
  v8:i64 = mul v0, v1
  jump b3
b3:
  v9:i64 = phi [b1: v7], [b2: v8]
  v10:i64 = mul v0, v1
  v11:i64 = load v20
  v12:i64 = load v20
  v13:i64 = call @g()
  v14:i64 = load v20
  store v13, v20+8
  v15:i64 = load v20+8
  v16:i64 = add v9, v10
  v17:i64 = add v11, v12
  v18:i64 = add v14, v15
  v19:i64 = add v16, v17
  v21:i64 = add v18, v19
  ret v21
}
fn @g() -> i64 {
b0:
  v0:i64 = iconst 1
  ret v0
}",
        gvn::run,
    );
    let t = text_of(&m, "f");
    assert!(!t.contains("v4:"), "commuted add kept\n{t}");
    assert!(!t.contains("v5:"), "swapped compare kept\n{t}");
    assert!(t.contains("v10:"), "a computation of a sibling block was reused\n{t}");
    assert!(!t.contains("v12:"), "redundant load kept\n{t}");
    assert!(t.contains("v14:"), "a load after a call was merged\n{t}");
    assert!(!t.contains("v15:"), "a load after a store to the same place was kept\n{t}");
}

// --- licm ---

#[test]
fn licm_hoists_invariants_into_a_new_preheader() {
    let text = "export fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i8 = icmp slt v0, v2
  br v4, b1, b2
b1:
  jump b2
b2:
  v5:i64 = phi [b0: v2], [b1: v3], [b3: v8]
  v6:i64 = phi [b0: v2], [b1: v2], [b3: v9]
  v7:i8 = icmp slt v5, v1
  br v7, b3, b4
b3:
  v10:i64 = mul v0, v1
  v11:i64 = iconst 3
  v12:i64 = add v10, v11
  v13:i64 = sdiv v12, v1
  v14:i64 = udiv v12, v11
  v9:i64 = add v6, v14
  v15:i64 = add v9, v13
  v8:i64 = add v5, v3
  jump b2
b4:
  ret v6
}";
    let before = parse::module(text).unwrap();
    let m = apply(text, licm::run);
    let f = m.function("f").unwrap();
    assert_eq!(f.blocks.len(), 6, "a preheader was not made\n{f}");
    let pre = f.block(Block(5));
    let hoisted: Vec<String> = pre.insts.iter().map(|&v| print::inst_line(f, v)).collect();
    assert!(hoisted.iter().any(|l| l.contains("mul v0, v1")), "{f}");
    assert!(hoisted.iter().any(|l| l.contains("udiv v12, v11")), "{f}");
    assert!(!hoisted.iter().any(|l| l.contains("sdiv")), "a division that may trap was hoisted\n{f}");
    for (a, b) in [(5u64, 4u64), (0u64, 3u64), (u64::MAX, 2)] {
        assert_eq!(
            interp::run(&before, "f", &[a, b], FUEL).unwrap().code,
            interp::run(&m, "f", &[a, b], FUEL).unwrap().code
        );
    }
}

// --- unroll ---

#[test]
fn unroll_counted_loops_fully() {
    // The phis exchange values at each iteration, and the body writes.
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 5
  v3:ptr = slot 8, 8
  v4:i32 = iconst 1
  v5:i64 = iconst 48
  jump b1
b1:
  v6:i64 = phi [b0: v0], [b2: v12]
  v7:i64 = phi [b0: v1], [b2: v8]
  v8:i64 = phi [b0: v5], [b2: v7]
  v9:i8 = icmp slt v6, v2
  br v9, b2, b3
b2:
  v10:i64 = add v8, v6
  store v10, v3
  v11:i64 = sys write(v4, v3, v1)
  v12:i64 = add v6, v1
  jump b1
b3:
  v13:i64 = mul v7, v6
  ret v13
}",
        unroll::run,
    );
    let f = main_of(&m);
    let cfg = analysis::Cfg::new(f);
    assert!(analysis::loops(&cfg, &analysis::DomTree::new(&cfg)).is_empty(), "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Sys(..))), 5);
}

/// `s ^= table[k][x >> 8 * k & 0xff]` for each byte of some numbers: the
/// counter known, most of a turn is addresses. As many instructions that
/// all work are too many.
#[test]
fn unroll_counts_what_is_left_to_do() {
    let turn = |address: bool| {
        let mut text = String::new();
        let mut sum = "v9".to_string();
        for (k, x) in ["v2", "v3", "v4", "v2"].into_iter().enumerate() {
            let v = 20 + 10 * k;
            let at = |i: usize| format!("v{}", v + i);
            let op = if address { "shl" } else { "xor" };
            text += &format!(
                "  {}:i64 = lshr {x}, v10\n  {}:i64 = and {}, v5\n  {}:i64 = {op} {}, v6\n  {}:ptr = bitcast {}\n  \
                 {}:ptr = add v11, {}\n  {}:i64 = {}\n  {}:i64 = xor {sum}, {}\n",
                at(0),
                at(1),
                at(0),
                at(2),
                at(1),
                at(3),
                at(2),
                at(4),
                at(3),
                at(5),
                if address { format!("load {}", at(4)) } else { format!("bitcast {}", at(4)) },
                at(6),
                at(5)
            );
            sum = at(6);
        }
        format!(
            "data mut @table align 8 = zeroes 16384
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 0
  v1:ptr = addr @table
  v2:i64 = load v1
  v3:i64 = load v1+8
  v4:i64 = load v1+16
  v5:i64 = iconst 255
  v6:i64 = iconst 3
  v7:i64 = iconst 8
  v8:i64 = iconst 64
  v12:ptr = iconst 2048
  jump b1
b1:
  v9:i64 = phi [b0: v0], [b1: {sum}]
  v10:i64 = phi [b0: v0], [b1: v13]
  v11:ptr = phi [b0: v1], [b1: v14]
{text}  v13:i64 = add v10, v7
  v14:ptr = add v11, v12
  v15:i8 = icmp ult v13, v8
  br v15, b1, b2
b2:
  ret {sum}
}}"
        )
    };
    for (address, loops) in [(true, 0), (false, 1)] {
        let m = apply(&turn(address), unroll::run);
        let f = main_of(&m);
        let cfg = analysis::Cfg::new(f);
        assert_eq!(analysis::loops(&cfg, &analysis::DomTree::new(&cfg)).len(), loops, "{f}");
    }
}

#[test]
fn unroll_leaves_unknown_and_long_loops() {
    for n in ["v20:i64 = load v3", "v20:i64 = iconst 100"] {
        let text = format!(
            "export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v3:ptr = slot 8, 8
  {n}
  jump b1
b1:
  v6:i64 = phi [b0: v0], [b2: v12]
  v9:i8 = icmp slt v6, v20
  br v9, b2, b3
b2:
  v12:i64 = add v6, v1
  jump b1
b3:
  ret v6
}}"
        );
        let m = apply(&text, unroll::run);
        assert_eq!(main_of(&m).blocks.len(), 4);
    }
}

// --- inline ---

fn apply_module(text: &str, pass: fn(&mut Module) -> bool) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}"));
    verify::module(&before).unwrap();
    let mut after = before.clone();
    pass(&mut after);
    check_same(&before, &after);
    after
}

#[test]
fn inline_small_functions_with_several_returns() {
    let m = apply_module(
        "fn @max(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i8 = icmp sgt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  ret v1
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 4
  v1:i64 = iconst 9
  v2:i64 = call @max(v0, v1)
  v3:i64 = call @max(v2, v0)
  v4:i64 = add v2, v3
  ret v4
}",
        inline::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 0, "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 18);
    let mut m2 = m.clone();
    globaldce::run(&mut m2);
    assert!(m2.function("max").is_none());
}

/// The marks for the debugger of an inlined function stay, in a scope of
/// their own: the call it was is listed with the place of the call (from
/// the mark before it, which goes), its variables are numbered in that
/// scope, and the scope opens at the start of its code and closes, with
/// its variables, where it returned. The text and the binary form keep
/// them, and the code is that of the same program without marks.
#[test]
fn inline_keeps_the_marks_of_the_callee() {
    let text = |marks: bool| {
        let m = |s: &str| if marks { format!("  {s}\n") } else { String::new() };
        format!(
            "fn @twice(i64) -> i64 {{
b0:
  v0:i64 = param 0
{}{}  v1:i64 = add v0, v0
{}  ret v1
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 4
{}  v1:i64 = call @twice(v0)
  ret v1
}}",
            m("debug 0, declared"),
            m("debug 0, v0"),
            m("debug 1, v1"),
            m(&format!("debug {}, line 7:12", DEBUG_CALL_MARK)),
        )
    };
    let m = apply_module(&text(true), inline::run);
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 0, "{f}");
    assert_eq!(f.inlined, vec![InlinedCall { callee: "twice".into(), parent: 0, line: 7, column: 12 }], "{f}");
    let marks: Vec<(u32, u32, DebugValue)> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|&v| match f.inst(v) {
            Inst::Debug(var, what) => {
                let (scope, n) = debug_var_parts(*var);
                Some((scope, n, *what))
            }
            _ => None,
        })
        .collect();
    assert!(!marks.iter().any(|m| matches!(m.2, DebugValue::Line(..))), "{f}");
    assert_eq!(marks.first().copied(), Some((1, DEBUG_SCOPE_MARK, DebugValue::Declared)), "{f}");
    assert_eq!(marks.last().copied(), Some((1, DEBUG_SCOPE_MARK, DebugValue::Out)), "{f}");
    for n in [0, 1] {
        assert!(marks.iter().any(|m| (m.0, m.1) == (1, n) && matches!(m.2, DebugValue::Value(_))), "{f}");
        assert!(marks.contains(&(1, n, DebugValue::Out)), "{f}");
    }
    verify::module(&m).unwrap();
    let again = parse::module(&m.to_string()).unwrap();
    assert_eq!(again.function("main").unwrap().inlined, f.inlined);
    assert_eq!(again.to_string(), m.to_string());
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 8);
    // The pipeline: the same code as without marks.
    let mut with = parse::module(&text(true)).unwrap();
    let mut without = parse::module(&text(false)).unwrap();
    optimize(&mut with, Level::O2);
    optimize(&mut without, Level::O2);
    assert_eq!(with.functions.len(), without.functions.len());
    for (a, b) in with.functions.iter().zip(&without.functions) {
        assert_eq!(a.without_debug().0.to_string(), b.to_string(), "{with}");
    }
}

/// A callee too big to be inlined everywhere is, where the constants of the
/// call leave little of it; where they are not known, it stays a call.
#[test]
fn inline_looks_at_what_constants_leave() {
    let mut long = String::new();
    for i in 0..50 {
        let from = if i == 0 { 5 } else { 9 + i };
        long += &format!("  v{}:i64 = mul v{from}, v{from}\n", 10 + i);
    }
    let text = format!(
        "fn @word(ptr, i32) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 1
  v3:i8 = icmp eq v1, v2
  br v3, b1, b2
b1:
  v4:i64 = load v0
  ret v4
b2:
  v5:i64 = load v0
{long}  ret v59
}}
export fn @little(ptr) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i32 = iconst 1
  v2:i64 = call @word(v0, v1)
  ret v2
}}
export fn @big(ptr) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i32 = iconst 2
  v2:i64 = call @word(v0, v1)
  ret v2
}}
export fn @any(ptr, i32) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i64 = call @word(v0, v1)
  ret v2
}}
"
    );
    let mut m = parse::module(&text).unwrap();
    assert!(ryvex_opt::inline::run(&mut m));
    ryvex_ir::verify::module(&m).unwrap();
    let calls = |name: &str| {
        let f = m.functions.iter().find(|f| f.name == name).unwrap();
        f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), Inst::Call(..))).count()
    };
    assert_eq!((calls("little"), calls("big"), calls("any")), (0, 1, 1), "{m}");
}

/// A function says whether it may be inlined: `noinline` keeps every call
/// of a small function, at every round of `optimize`; `alwaysinline` has a
/// large one inlined where its size alone would keep the calls.
#[test]
fn inline_follows_what_a_function_says() {
    let small = |mark: &str| {
        format!(
            "fn @twice(i64) -> i64{mark} {{
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 4
  v1:i64 = call @twice(v0)
  v2:i64 = call @twice(v1)
  ret v2
}}"
        )
    };
    let m = apply_module(&small(""), inline::run);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 0);
    let m = apply_module(&small(" noinline"), inline::run);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 2);
    assert_eq!(m.function("twice").unwrap().inline, Inline::Never);
    // The whole pipeline keeps the calls too, and the text keeps the mark.
    let mut m = parse::module(&small(" noinline")).unwrap();
    optimize(&mut m, Level::O2);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 2, "{m}");
    assert!(m.to_string().contains("fn @twice(i64) -> i64 noinline {"), "{m}");
    assert_eq!(parse::module(&m.to_string()).unwrap(), m);
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 16);

    // Fifty additions, called twice: too large for the inliner alone.
    let large = |mark: &str| {
        let mut body = String::new();
        for i in 1..=50 {
            body += &format!("  v{i}:i64 = add v{}, v0\n", i - 1);
        }
        format!(
            "export fn @sum(i64) -> i64{mark} {{
b0:
  v0:i64 = param 0
{body}  ret v50
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 1
  v1:i64 = call @sum(v0)
  v2:i64 = call @sum(v1)
  ret v2
}}"
        )
    };
    let m = apply_module(&large(""), inline::run);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 2);
    let m = apply_module(&large(" alwaysinline"), inline::run);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 0);
    assert_eq!(m.function("sum").unwrap().inline, Inline::Always);
    assert!(m.to_string().contains("export fn @sum(i64) -> i64 alwaysinline {"));
    let m = parse::module(&large(" inlinehint")).unwrap();
    assert_eq!(m.function("sum").unwrap().inline, Inline::Hint);
    assert!(m.to_string().contains("export fn @sum(i64) -> i64 inlinehint {"));
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code & 0xff, (51 * 51) & 0xff);
}

/// What a callee takes is its code: with its constants and conversions it
/// is above the limit of size, and is inlined all the same; with a loop it
/// is not, the call is nothing next to it. A caller already large takes the
/// callees no bigger than their call, not the others.
#[test]
fn inline_counts_what_makes_code() {
    // `n` additions of constants, each of an `i32` extended.
    let callee = |n: usize, tail: &str| {
        let mut f = "export fn @g(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  jump b1\nb1:\n".to_string();
        let mut last = "v0".to_string();
        for i in 0..n {
            let v = 1 + 4 * i;
            f += &format!("  v{v}:i32 = trunc {last}\n  v{}:i64 = zext v{v}\n", v + 1);
            f += &format!("  v{}:i64 = iconst {}\n  v{}:i64 = add v{}, v{}\n", v + 2, i + 5, v + 3, v + 1, v + 2);
            last = format!("v{}", v + 3);
        }
        format!("{f}{}}}\n", tail.replace("LAST", &last))
    };
    // A caller of `more` instructions, which stay.
    let caller = |more: usize| {
        let mut f = "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 3\n".to_string();
        for i in 0..more {
            f += &format!("  v{}:i64 = mul v{i}, v0\n", i + 1);
        }
        let (a, b) = (more + 1, more + 2);
        format!("{f}  v{a}:i64 = call @g(v{more})\n  v{b}:i64 = call @g(v{a})\n  ret v{b}\n}}\n")
    };
    let calls = |more: usize, n: usize, tail: &str| {
        let m = apply_module(&(caller(more) + &callee(n, tail)), inline::run);
        m.function("main").unwrap().to_string().matches("call @g").count()
    };
    let ret = "  ret LAST\n";
    // A loop on the code, which adds two instructions.
    let turn = "  v900:i8 = icmp eq LAST, v0\n  br v900, b1, b2\nb2:\n  ret LAST\n";
    // 83 instructions, of which 21 make code; then 45 of 179.
    assert_eq!(calls(1, 20, ret), 0);
    assert_eq!(calls(1, 44, ret), 2);
    assert_eq!(calls(1, 20, turn), 2);
    // A large caller.
    assert_eq!(calls(6_000, 8, ret), 0);
    assert_eq!(calls(6_000, 24, ret), 2);
    assert_eq!(calls(41_000, 8, ret), 2);
}

/// The limits that keep a caller from growing are not those of `alwaysinline`:
/// such a function may hold an instruction whose constant is its parameter,
/// and is inlined in a loop with its slots, into a large caller, and more
/// times than the others are.
#[test]
fn inline_has_wide_limits_for_what_is_always_inlined() {
    let text = |mark: &str, calls: usize| {
        let mut out = format!(
            "fn @lanes(i64) -> i64{mark} {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 128, 8
  store v0, v1+64
  v2:i64 = load v1+64
  ret v2
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 1
  v1:i64 = iconst 3
  jump b1
b1:
  v2:i64 = phi [b0: v0], [b1: v{}]
",
            calls + 3
        );
        for k in 0..calls {
            out += &format!("  v{}:i64 = call @lanes(v{})\n", k + 3, k + 2);
        }
        let next = calls + 3;
        out += &format!(
            "  v{next}:i64 = add v{}, v0
  v{}:i8 = icmp slt v{next}, v1
  br v{}, b1, b2
b2:
  ret v{next}
}}
",
            next - 1,
            next + 1,
            next + 1
        );
        out
    };
    let calls = |m: &Module| count(main_of(m), |i| matches!(i, Inst::Call(..)));
    assert_eq!(calls(&apply_module(&text("", 3), inline::run)), 3);
    assert_eq!(calls(&apply_module(&text(" alwaysinline", 3), inline::run)), 0);
    let m = apply_module(&text(" alwaysinline", 2000), inline::run);
    assert_eq!(calls(&m), 0);
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code & 0xff, 3);
    // The others keep theirs, and do not take the place of what must be
    // inlined after them.
    let small =
        text("", 300).replace("  v1:ptr = slot 128, 8\n  store v0, v1+64\n  v2:i64 = load v1+64\n  ret v2", "  ret v0");
    let both = small.replace("add v302, v0", "call @last(v302)")
        + "fn @last(i64) -> i64 alwaysinline {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = add v0, v1
  ret v2
}
";
    let m = apply_module(&both, inline::run);
    let left: Vec<String> = main_of(&m)
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|&v| match main_of(&m).inst(v) {
            Inst::Call(name, ..) => Some(name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!((left.len(), left.contains(&"last".to_string())), (100, false));
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code & 0xff, 3);
}

/// What a function asks of the stack protector goes to the callers it is
/// inlined in, as LLVM's inliner merges `ssp`: the caller's frame holds
/// the buffer of the callee, and it gets the stronger level of the two; a
/// caller that asks for none keeps none. The whole pipeline keeps it.
#[test]
fn inline_gives_the_caller_what_the_callee_asks_of_the_stack_protector() {
    let text = |caller: &str, callee: &str| {
        format!(
            "fn @fill(i64) -> i64 ssp {callee} {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 8
  store v0, v1+8
  call @keep(v1)
  v2:i64 = load v1+8
  ret v2
}}
export fn @main() -> i64 ssp {caller} {{
b0:
  v0:i64 = iconst 4
  v1:i64 = call @fill(v0)
  ret v1
}}
fn @keep(ptr) noinline {{
b0:
  v0:ptr = param 0
  ret
}}"
        )
    };
    let protect = |caller: &str, callee: &str| {
        let m = apply_module(&text(caller, callee), inline::run);
        assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(name, ..) if name == "fill")), 0);
        main_of(&m).protect.words().join(" ")
    };
    assert_eq!(protect("basic nothing", "basic buffers"), "basic buffers");
    assert_eq!(protect("basic arrays", "strong nothing"), "strong arrays");
    assert_eq!(protect("all nothing", "basic buffers"), "all buffers");
    assert_eq!(protect("off nothing", "all buffers"), "off buffers");
    let mut m = parse::module(&text("strong nothing", "basic buffers")).unwrap();
    optimize(&mut m, Level::O2);
    assert!(m.to_string().contains("export fn @main() -> i64 ssp strong buffers {"), "{m}");
}

/// A function that takes the address of its arguments on the stack
/// (`stackargs`) is never inlined: in its caller, the address would be that
/// of the caller's arguments. The whole pipeline keeps the call too.
#[test]
fn inline_keeps_the_functions_that_read_their_arguments_on_the_stack() {
    let text = "fn @first(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = stackargs 8
  store v0, v1-8
  v2:i64 = load v1-8
  ret v2
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 21
  v1:i64 = call @first(v0)
  v2:i64 = add v1, v1
  ret v2
}";
    let m = apply_module(text, inline::run);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 1, "{m}");
    let mut m = parse::module(text).unwrap();
    optimize(&mut m, Level::O2);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 1, "{m}");
    assert_eq!(count(m.function("first").unwrap(), |i| matches!(i, Inst::StackArgs(8))), 1, "{m}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 42);
}

#[test]
fn inline_keeps_recursion() {
    let m = apply_module(
        "fn @fib(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 2
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @fib(v4)
  v6:i64 = sub v0, v1
  v7:i64 = call @fib(v6)
  v8:i64 = add v5, v7
  ret v8
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 10
  v1:i64 = call @fib(v0)
  ret v1
}",
        inline::run,
    );
    assert_eq!(count(m.function("fib").unwrap(), |i| matches!(i, Inst::Call(..))), 2);
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 55);
}

#[test]
fn inline_in_a_loop_keeps_slots_zeroed() {
    // @get reads its slot before writing it: 0 at each call.
    let m = apply_module(
        "fn @get(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 12, 4
  v2:i64 = load v1+4
  store v0, v1+4
  v3:i32 = load v1
  v4:i32 = iconst 1
  store v4, v1
  v5:i64 = sext v3
  v6:i64 = add v2, v5
  ret v6
}
fn @inner(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b1: v6]
  v4:i64 = phi [b0: v1], [b1: v8]
  v5:ptr = slot 8, 8
  v7:i64 = load v5
  store v0, v5
  v8:i64 = add v4, v7
  v6:i64 = add v3, v2
  v9:i8 = icmp slt v6, v0
  br v9, b1, b2
b2:
  ret v8
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 6
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b1: v6]
  v4:i64 = phi [b0: v0], [b1: v5]
  v8:i64 = call @get(v3)
  v5:i64 = add v4, v8
  v6:i64 = add v3, v1
  v7:i8 = icmp slt v6, v2
  br v7, b1, b2
b2:
  v9:i64 = call @inner(v2)
  v10:i64 = add v5, v9
  ret v10
}",
        inline::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 0, "{f}");
    // The slots now live in the entry block.
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { .. })), 2, "{f}");
    let entry_slots = f.block(Block(0)).insts.iter().filter(|&&v| matches!(f.inst(v), Inst::Slot { .. })).count();
    assert_eq!(entry_slots, 2, "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 0);
}

#[test]
fn inline_callees_with_several_results() {
    let m = apply_module(
        "fn @pair(i64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = add v0, v1
  retx 1, v2
  ret v0
}
fn @split(i64) -> (i64, i32) {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 10
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  v3:i32 = iconst 7
  retx 1, v3
  ret v0
b2:
  v4:i64 = mul v0, v1
  v5:i32 = trunc v0
  retx 1, v5
  ret v4
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 20
  v1:i64 = call @pair(v0)
  v2:i64 = result v1, 1
  v3:i64 = add v1, v2
  v4:i64 = call @split(v3)
  v5:i32 = result v4, 1
  v6:i64 = sext v5
  v7:i64 = add v4, v6
  v8:i64 = iconst 3
  v9:i64 = call @split(v8)
  v10:i32 = result v9, 1
  v11:i64 = sext v10
  v12:i64 = add v7, v11
  v13:i64 = add v12, v9
  ret v13
}",
        inline::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Result(..))), 0, "{f}");
    // pair(20) = (20, 21); split(41) = (410, 41); split(3) = (3, 7).
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 410 + 41 + 7 + 3);
    let mut o = m.clone();
    optimize(&mut o, Level::O2);
    check_same(&m, &o);
}

// --- gvn: memory ---

#[test]
fn gvn_reads_parts_of_stores_and_keeps_local_slots_across_writes() {
    let m = apply(
        "fn @ext(ptr) {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 5
  store v1, v0
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:i64 = iconst 1234605616436508552
  store v3, v0
  v4:i64 = iconst 72623859790382856
  store v4, v0+8
  store v3, v2
  call @ext(v2)
  store v4, v1
  v5:i8 = load v0+1
  v6:i16 = load v0+10
  v7:i32 = load v0+4
  v8:i64 = load v1
  v9:i64 = zext v5
  v10:i64 = zext v6
  v11:i64 = zext v7
  v12:i64 = add v9, v10
  v13:i64 = add v12, v11
  v14:i64 = add v13, v8
  v15:i64 = load v2
  v16:i64 = add v14, v15
  ret v16
}",
        gvn::run,
    );
    let f = main_of(&m);
    // Only the slot passed to @ext is read again.
    assert_eq!(count(f, |i| matches!(i, Inst::Load(..))), 1, "{f}");
}

/// A program that reads parts of what it stored, and what `main` returns
/// on a little-endian and on a big-endian machine.
const PARTS: (&str, i64, i64) = (
    "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 1234605616436508552
  store v1, v0
  v2:i32 = iconst 2864434397
  store v2, v0+8
  v3:i8 = load v0+1
  v4:i16 = load v0+6
  v5:i32 = load v0+4
  v6:i8 = load v0+8
  v7:i16 = load v0+10
  v8:i64 = zext v3
  v9:i64 = zext v4
  v10:i64 = zext v5
  v11:i64 = zext v6
  v12:i64 = zext v7
  v13:i64 = iconst 3
  v14:i64 = mul v8, v13
  v15:i64 = add v14, v9
  v16:i64 = mul v15, v13
  v17:i64 = add v16, v10
  v18:i64 = mul v17, v13
  v19:i64 = add v18, v11
  v20:i64 = mul v19, v13
  v21:i64 = add v20, v12
  ret v21
}",
    // 0x1122334455667788 and 0xaabbccdd: 0x77, 0x1122, 0x11223344, 0xdd,
    // 0xaabb; then 0x22, 0x7788, 0x55667788, 0xaa, 0xccdd.
    ((((0x77 * 3 + 0x1122) * 3 + 0x1122_3344) * 3 + 0xdd) * 3) + 0xaabb,
    ((((0x22 * 3 + 0x7788) * 3 + 0x5566_7788) * 3 + 0xaa) * 3) + 0xccdd,
);

/// The parts of a wider value just stored are found by shifts: which ones
/// depends on the byte order the pass is run for.
#[test]
fn gvn_reads_parts_in_the_byte_order_of_the_target() {
    let (text, little, big) = PARTS;
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, little);
    assert_eq!(interp::run_in(ByteOrder::Big, &m, "main", &[], FUEL).unwrap().code, big);
    type Pass = fn(&mut Function) -> bool;
    let passes: [(Pass, ByteOrder); 3] = [
        (gvn::run, ByteOrder::Little),
        (gvn::run_big, ByteOrder::Big),
        (|f| gvn::run_for(f, ByteOrder::Big), ByteOrder::Big),
    ];
    for (pass, order) in passes {
        let mut o = m.clone();
        assert!(pass(&mut o.functions[0]));
        verify::module(&o).unwrap();
        // No load is left, so the result no longer depends on the memory
        // of the interpreter: it is that of the order the pass was told.
        assert_eq!(count(main_of(&o), |i| matches!(i, Inst::Load(..))), 0, "{o}");
        let want = if order == ByteOrder::Big { big } else { little };
        for memory in [ByteOrder::Little, ByteOrder::Big] {
            assert_eq!(interp::run_in(memory, &o, "main", &[], FUEL).unwrap().code, want, "{order:?}\n{o}");
        }
    }
    // The whole optimizer, for each order.
    for (order, want) in [(ByteOrder::Little, little), (ByteOrder::Big, big)] {
        for level in [Level::O1, Level::O2] {
            let mut o = m.clone();
            optimize_for(&mut o, level, order);
            assert_eq!(interp::run_in(order, &o, "main", &[], FUEL).unwrap().code, want, "{order:?} {level:?}\n{o}");
            let mut f = m.functions[0].clone();
            optimize_function_for(&mut f, level, order);
            let o = Module { functions: vec![f], data: vec![], ..Default::default() };
            assert_eq!(interp::run_in(order, &o, "main", &[], FUEL).unwrap().code, want, "{order:?} {level:?}\n{o}");
        }
    }
    let mut o = m.clone();
    optimize(&mut o, Level::O2);
    assert_eq!(interp::run(&o, "main", &[], FUEL).unwrap().code, little);
}

// --- constload ---

/// Constants are read from data in the byte order of the target.
#[test]
fn constload_reads_in_the_byte_order_of_the_target() {
    let text =
        "data @table align 8 = \"\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x3f\\xf0\\x00\\x00\\x00\\x00\\x00\\x00\"
export fn @main() -> i64 {
b0:
  v0:ptr = addr @table
  v1:i16 = load v0+1
  v2:i32 = load v0+4
  v3:i64 = load v0
  v4:f64 = load v0+8
  v5:i64 = zext v1
  v6:i64 = zext v2
  v7:i64 = add v5, v6
  v8:i64 = add v7, v3
  v9:f64 = fconst 1.0
  v10:i8 = fcmp oeq v4, v9
  v11:i64 = zext v10
  v12:i64 = add v8, v11
  ret v12
}";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let little = 0x0302 + 0x0807_0605 + 0x0807_0605_0403_0201;
    // The eight bytes after the table are 1.0 for a big-endian machine.
    let big = 0x0203 + 0x0506_0708 + 0x0102_0304_0506_0708 + 1;
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, little);
    assert_eq!(interp::run_in(ByteOrder::Big, &m, "main", &[], FUEL).unwrap().code, big);
    for (order, want) in [(ByteOrder::Little, little), (ByteOrder::Big, big)] {
        let mut o = m.clone();
        assert!(constload::run_for(&mut o, order));
        verify::module(&o).unwrap();
        assert_eq!(count(main_of(&o), |i| matches!(i, Inst::Load(..))), 0, "{o}");
        for memory in [ByteOrder::Little, ByteOrder::Big] {
            assert_eq!(interp::run_in(memory, &o, "main", &[], FUEL).unwrap().code, want, "{order:?}\n{o}");
        }
        for level in [Level::O1, Level::O2] {
            let mut o = m.clone();
            optimize_for(&mut o, level, order);
            assert_eq!(interp::run_in(order, &o, "main", &[], FUEL).unwrap().code, want, "{order:?} {level:?}\n{o}");
        }
    }
}

/// Copies and fills inlined, slots split and promoted: none of them looks
/// inside a value, so one result serves both byte orders, and a program
/// that reads its copies by other widths still does what it did.
#[test]
fn copies_and_fills_keep_the_bytes_in_both_orders() {
    let text = "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:ptr = slot 16, 8
  v2:i64 = iconst 1234605616436508552
  store v2, v0
  v3:i32 = iconst 2864434397
  store v3, v0+8
  v4:i16 = iconst 4660
  store v4, v0+12
  v5:i8 = iconst 86
  store v5, v0+14
  v6:i64 = iconst 15
  v7:ptr = call @memcpy(v1, v0, v6)
  v8:i32 = load v1+2
  v9:i16 = load v1+9
  v10:i64 = bitcast v1
  v11:i64 = iconst 5
  v12:i64 = add v10, v11
  v13:ptr = bitcast v12
  v14:i32 = iconst 165
  v15:i64 = iconst 3
  v16:ptr = call @memset(v13, v14, v15)
  v17:i64 = load v1
  v18:i8 = load v1+14
  v19:i64 = zext v8
  v20:i64 = zext v9
  v21:i64 = zext v18
  v22:i64 = iconst 7
  v23:i64 = mul v19, v22
  v24:i64 = add v23, v20
  v25:i64 = mul v24, v22
  v26:i64 = add v25, v17
  v27:i64 = mul v26, v22
  v28:i64 = add v27, v21
  ret v28
}";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let little = interp::run(&m, "main", &[], FUEL).unwrap().code;
    let big = interp::run_in(ByteOrder::Big, &m, "main", &[], FUEL).unwrap().code;
    assert_ne!(little, big);
    let passes: [fn(&mut Function) -> bool; 3] = [memops::run, sroa::run, mem2reg::run];
    let mut o = m.clone();
    for pass in passes {
        pass(&mut o.functions[0]);
        verify::module(&o).unwrap();
        assert_eq!(interp::run(&o, "main", &[], FUEL).unwrap().code, little, "{o}");
        assert_eq!(interp::run_in(ByteOrder::Big, &o, "main", &[], FUEL).unwrap().code, big, "{o}");
    }
    assert_eq!(count(main_of(&o), |i| matches!(i, Inst::Call(..))), 0, "{o}");
    for (order, want) in [(ByteOrder::Little, little), (ByteOrder::Big, big)] {
        let mut o = m.clone();
        optimize_for(&mut o, Level::O2, order);
        assert_eq!(interp::run_in(order, &o, "main", &[], FUEL).unwrap().code, want, "{order:?}\n{o}");
    }
}

#[test]
fn constload_reads_read_only_data() {
    let m = apply_module(
        "data @table align 8 = \"\\x01\\x80\\x00\\x00\\x00\\x00\\xf0\\x3f\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 8: @main }
data mut @cells align 1 = \"\\x05\"
export fn @main() -> i64 {
b0:
  v0:ptr = addr @table
  v1:i8 = load v0
  v2:i16 = load v0
  v3:i64 = load v0+8
  v4:i8 = load v0+16
  v5:ptr = addr @cells
  v6:i8 = load v5
  v7:i64 = sext v1
  v8:i64 = zext v2
  v9:i64 = add v7, v8
  v10:i64 = zext v6
  v11:i64 = add v9, v10
  ret v11
}",
        constload::run,
    );
    let f = main_of(&m);
    // The two first loads only: the relocation, the end of the object and
    // the writable cell are left alone.
    assert_eq!(count(f, |i| matches!(i, Inst::Load(..))), 3, "{f}");
}

// --- fold: known bits ---

#[test]
fn fold_drops_masks_of_known_bits() {
    let f = apply(
        "export fn @main() -> i64 {
b0:
  v0:ptr = slot 2, 1
  v1:i8 = iconst -3
  store v1, v0
  v2:i8 = load v0
  v3:i8 = iconst 0
  v4:i8 = icmp slt v2, v3
  v5:i8 = neg v4
  v6:i64 = zext v5
  v7:i64 = iconst 7
  v8:i64 = lshr v6, v7
  v9:i64 = iconst 1
  v10:i64 = and v8, v9
  v11:i64 = iconst 3
  v12:i64 = shl v10, v11
  v13:i64 = iconst 2
  v14:i64 = and v12, v13
  v15:i64 = add v12, v14
  ret v15
}",
        fold::run,
    );
    let main = main_of(&f);
    assert_eq!(count(main, |i| matches!(i, Inst::Bin(BinOp::And | BinOp::LShr, ..))), 0, "{main}");
}

/// `(a < b) | 1` is 1, and a test of a value with a bit set, or whose bits
/// stay below a constant, is decided: a branch on it goes one way.
#[test]
fn fold_decides_what_the_bits_of_a_value_decide() {
    let f = |body: &str| {
        let text = format!("fn @f(i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n{body}\n}}");
        folded_as_before(&text, &[0, 1, 7, 8, 60, 61, 255, 1 << 31, u32::MAX as u64])
    };
    let t = f("  v1:i32 = iconst 9
  v2:i8 = icmp ult v0, v1
  v3:i32 = zext v2
  v4:i32 = iconst 1
  v5:i32 = or v3, v4
  ret v5");
    assert!(!t.contains("or v3") && t.contains("v5:i32 = iconst 1"), "{t}");
    let t = f("  v1:i32 = iconst 6
  v2:i32 = or v0, v1
  v3:i64 = zext v2
  v4:i64 = iconst 0
  v5:i8 = icmp eq v3, v4
  v6:i32 = select v2, v1, v0
  v7:i32 = zext v5
  v8:i32 = add v6, v7
  br v2, b1, b2
b1:
  ret v8
b2:
  ret v0");
    assert!(!t.contains("icmp") && !t.contains("select") && t.contains("v9:i8 = iconst 1\n  br v9, b1, b2"), "{t}");
    // Of `x & 60`: at most 60, never 2, not negative; whether it is below
    // 60 depends on `x`, as whether `x | y` is 0.
    for (cond, k, known) in [
        ("ult", 61, Some(1)),
        ("ugt", 60, Some(0)),
        ("ule", 60, Some(1)),
        ("uge", 61, Some(0)),
        ("eq", 2, Some(0)),
        ("ne", 61, Some(1)),
        ("sgt", -3, Some(1)),
        ("slt", -3, Some(0)),
        ("slt", 61, Some(1)),
        ("sge", 61, Some(0)),
        ("ult", 60, None),
        ("eq", 4, None),
        ("sgt", 59, None),
    ] {
        let t = f(&format!(
            "  v1:i32 = iconst 60\n  v2:i32 = and v0, v1\n  v3:i32 = iconst {k}\n  v4:i8 = icmp {cond} v2, v3\n  \
             v5:i32 = zext v4\n  ret v5"
        ));
        let want = known.map_or("v4:i8 = icmp".to_string(), |k| format!("v5:i32 = iconst {k}\n"));
        assert!(t.contains(&want), "{cond} {k}: {t}");
    }
}

// --- globaldce ---

#[test]
fn globaldce_removes_unreachable_local_symbols() {
    let m = apply_module(
        "data @used align 1 = \"x\"
data @unused align 1 = \"y\"
data @table align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @via_table }
fn @via_table() -> i64 {
b0:
  v0:i64 = iconst 1
  ret v0
}
fn @dead() -> i64 {
b0:
  v0:ptr = addr @unused
  v1:i64 = iconst 2
  ret v1
}
export fn @kept() {
b0:
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = addr @used
  v1:ptr = addr @table
  v2:ptr = load v1
  v3:i64 = call_ind v2()
  ret v3
}",
        globaldce::run,
    );
    let names: Vec<&str> =
        m.functions.iter().map(|f| f.name.as_str()).chain(m.data.iter().map(|d| d.name.as_str())).collect();
    assert_eq!(names, ["via_table", "kept", "main", "used", "table"]);
}

/// What only the tables of exceptions name: the type of a clause, and what
/// its data points to.
#[test]
fn globaldce_keeps_the_types_of_landing_pads() {
    // Not run: what it calls is elsewhere.
    let mut m = parse::module(
        "data @type align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @name }
data @name = \"3Foo\"
data @unread = \"x\"
export fn @main() -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = iconst 1
  v1:i64 = call @other(v0)
  invoke b1, b2
b1:
  ret v1
b2:
  v2:ptr = landingpad catch @type
  ret v0
}",
    )
    .unwrap();
    globaldce::run(&mut m);
    let names: Vec<&str> = m.data.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["type", "name"]);
}

// --- compact ---

#[test]
fn compact_renumbers_values_in_order() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v5:i64 = iconst 2
  v9:i64 = add v5, v5
  jump b2
b1:
  v1:i64 = iconst 7
  ret v1
b2:
  v3:i64 = mul v9, v5
  ret v3
}",
        compact::run,
    );
    let f = main_of(&m);
    assert_eq!(f.insts.len(), 3);
    assert_eq!(f.blocks.len(), 2);
    assert_eq!(
        f.to_string(),
        "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 2\n  v1:i64 = add v0, v0\n  jump b1\nb1:\n  v2:i64 = mul v1, v0\n  ret v2\n}\n"
    );
}

// --- the whole pipeline ---

const PROGRAM: &str = r#"
data @hello align 1 = "Hello, RYVEX\n"
data mut @table align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @square, 8: @hello+7 }

fn @square(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = mul v0, v0
  ret v1
}

fn @fact(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v0], [b2: v5]
  v3:i64 = phi [b0: v1], [b2: v4]
  v6:i8 = icmp sgt v2, v1
  br v6, b2, b3
b2:
  v4:i64 = mul v3, v2
  v5:i64 = sub v2, v1
  jump b1
b3:
  ret v3
}

fn @fib(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 2
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @fib(v4)
  v6:i64 = sub v0, v1
  v7:i64 = call @fib(v6)
  v8:i64 = add v5, v7
  ret v8
}

fn @classify(i32) -> i32 {
b0:
  v0:i32 = param 0
  switch v0, [0: b1, 7: b2], b3
b1:
  v1:i32 = iconst -1
  ret v1
b2:
  v2:i32 = iconst 70
  ret v2
b3:
  ret v0
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @hello
  v1:i32 = iconst 1
  v2:i64 = iconst 13
  v3:i64 = sys write(v1, v0, v2)
  v4:i64 = iconst 5
  v5:i64 = call @fact(v4)
  v6:ptr = slot 16, 8
  store v5, v6+8
  v7:i64 = load v6+8
  v8:ptr = addr @table
  v9:ptr = load v8
  v10:i64 = iconst 3
  v11:i64 = call_ind v9(v10)
  v12:i64 = add v7, v11
  v13:i64 = iconst 10
  v14:i64 = call @fib(v13)
  v15:i64 = add v12, v14
  v16:f64 = sitofp v15
  v17:f64 = fconst 0.5
  v18:f64 = fmul v16, v17
  v19:i32 = fptosi v18
  v20:i32 = iconst 7
  v21:i32 = call @classify(v20)
  v22:i32 = add v19, v21
  v23:ptr = load v8+8
  v24:i8 = load v23
  v25:i32 = zext v24
  v26:i32 = add v22, v25
  ret v26
}
"#;

#[test]
fn whole_pipeline_on_a_sample_program() {
    let before = parse::module(PROGRAM).unwrap();
    for level in [Level::O0, Level::O1, Level::O2] {
        let mut m = before.clone();
        optimize(&mut m, level);
        check_same(&before, &m);
        if level == Level::O0 {
            assert_eq!(m, before);
        }
    }
    let mut m = before.clone();
    optimize(&mut m, Level::O2);
    // @square is reached through @table, @fib is recursive: both stay. @fact
    // and @classify are inlined and gone.
    let names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["square", "fib", "main"], "{m}");
    let a = interp::run(&before, "main", &[], FUEL).unwrap();
    let b = interp::run(&m, "main", &[], FUEL).unwrap();
    assert!(b.steps < a.steps, "{} steps, before {}", b.steps, a.steps);
}

#[test]
fn optimize_function_alone() {
    let mut m = parse::module(PROGRAM).unwrap();
    let before = m.clone();
    for f in &mut m.functions {
        optimize_function(f, Level::O2);
    }
    check_same(&before, &m);
    // @fact grows by the test of its loop alone, which `rotate` copies
    // before the loop.
    let fact = m.function("fact").unwrap();
    assert!(fact.size() <= before.function("fact").unwrap().size() + 1, "{fact}");
}

// --- functions that call setjmp ---

/// A function that calls `setjmp` keeps its variables in memory at every
/// level, and stays a function of its own: `longjmp` comes back to the
/// middle of it. The same function with another callee is reduced.
#[test]
fn functions_that_call_setjmp_are_left_as_they_are() {
    let body = |callee: &str| {
        format!(
            "(ptr) -> i32 {{
b0:
  v0:ptr = param 0
  v1:ptr = slot 4, 4
  v2:i32 = iconst 1
  store v2, v1
  v3:i32 = call @{callee}(v0)
  v4:i32 = load v1
  v5:i32 = add v4, v3
  ret v5
}}"
        )
    };
    let text = format!(
        "fn @guarded{}
fn @plain{}
export fn @caller(ptr) -> i32 {{
b0:
  v0:ptr = param 0
  v1:i32 = call @guarded(v0)
  v2:i32 = call @plain(v0)
  v3:i32 = add v1, v2
  ret v3
}}",
        body("setjmp"),
        body("other")
    );
    let before = parse::module(&text).unwrap();
    verify::module(&before).unwrap();
    assert!(calls_returns_twice(before.function("guarded").unwrap()));
    assert!(!calls_returns_twice(before.function("plain").unwrap()));
    let memory = |f: &Function| count(f, |i| matches!(i, Inst::Load(..) | Inst::Store(..)));
    for level in [Level::O1, Level::O2] {
        let mut m = before.clone();
        optimize(&mut m, level);
        verify::module(&m).unwrap();
        let guarded = m.function("guarded").unwrap_or_else(|| panic!("{level:?}: inlined\n{m}"));
        assert_eq!(memory(guarded), 2, "{level:?}\n{m}");
        let caller = m.function("caller").unwrap();
        assert_eq!(count(caller, |i| matches!(i, Inst::Call(name, ..) if name == "guarded")), 1, "{level:?}\n{m}");
        // The other one has no variable left, wherever its code is.
        assert!(m.functions.iter().filter(|f| f.name != "guarded").all(|f| memory(f) == 0), "{level:?}\n{m}");
    }
    let mut alone = before.function("guarded").unwrap().clone();
    optimize_function(&mut alone, Level::O2);
    assert_eq!(&alone, before.function("guarded").unwrap());
}

// --- sroa ---

#[test]
fn sroa_splits_a_pair_and_mem2reg_promotes_it() {
    // A slice-like pair in a 16-byte slot, written in a loop, the second field
    // through a computed address.
    let text = "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 0
  v2:ptr = iconst 8
  v3:ptr = add v0, v2
  store v1, v0
  store v1, v3
  jump b1
b1:
  v4:i64 = load v0
  v5:i64 = load v0+8
  v6:i64 = iconst 1
  v7:i64 = add v4, v6
  v8:i64 = add v5, v4
  store v7, v0
  store v8, v3
  v9:i64 = iconst 10
  v10:i8 = icmp slt v7, v9
  br v10, b1, b2
b2:
  v11:i64 = load v3
  ret v11
}
";
    let m = apply(text, sroa::run);
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { size: 8, .. })), 2, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Load(_, o) | Inst::Store(_, _, o) if *o != 0)), 0, "{f}");
    let mut both = m.clone();
    for f in &mut both.functions {
        sroa::run(f);
        mem2reg::run(f);
    }
    check_same(&parse::module(text).unwrap(), &both);
    assert_eq!(count(main_of(&both), |i| matches!(i, Inst::Slot { .. } | Inst::Load(..) | Inst::Store(..))), 0);
}

#[test]
fn sroa_takes_a_narrow_field_and_keeps_unwritten_bytes_zero() {
    // An i32 counter in an 8-byte slot, and a field read before any write.
    let m = apply(
        "export fn @main() -> i32 {
b0:
  v0:ptr = slot 8, 4
  v1:i32 = load v0+4
  v2:i32 = iconst 3
  store v2, v0
  v3:i32 = load v0
  v4:i32 = add v3, v1
  ret v4
}
",
        sroa::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { size: 4, .. })), 2, "{f}");
}

#[test]
fn sroa_takes_vectors_of_other_lanes() {
    // A structure of two vectors, written as vectors of `i64` and read by
    // the lanes its members have.
    let text = "export fn @main() -> i32 {
b0:
  v0:ptr = slot 32, 16
  v1:i64 = iconst 4294967298
  v2:i64 = iconst 12884901892
  v3:i64x2 = vsplat v1
  v4:i64x2 = vsplat v2
  store v3, v0
  store v4, v0+16
  v5:i32x4 = load v0
  v6:i32x4 = load v0+16
  v7:i32x4 = vadd v5, v6
  store v7, v0
  v8:i64x2 = load v0
  v9:i64 = vextract v8, 1
  v10:i64 = iconst 34
  v11:i64 = lshr v9, v10
  v12:i32 = trunc v11
  ret v12
}
";
    let mut m = parse::module(text).unwrap();
    for f in &mut m.functions {
        sroa::run(f);
        mem2reg::run(f);
    }
    check_same(&parse::module(text).unwrap(), &m);
    assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Slot { .. } | Inst::Load(..) | Inst::Store(..))), 0);
}

#[test]
fn sroa_leaves_overlapping_and_escaping_slots() {
    let m = apply(
        "fn @use(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  ret v1
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 7
  store v1, v0+8
  v2:i32 = load v0+8
  v3:ptr = slot 16, 8
  store v1, v3+8
  v4:i64 = call @use(v3)
  v5:i64 = zext v2
  v6:i64 = add v4, v5
  ret v6
}
",
        sroa::run,
    );
    let f = main_of(&m);
    // The one cut where the load ends; the other has its address given.
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { size: 16, .. })), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { size: 4, .. })), 2, "{f}");
}

#[test]
fn sroa_folds_constant_address_additions() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 64
  v1:ptr = call @malloc(v0)
  v2:ptr = iconst 16
  v3:ptr = add v1, v2
  v4:i64 = iconst 5
  store v4, v3+8
  v5:i64 = load v1+24
  ret v5
}
",
        sroa::run,
    );
    let f = main_of(&m);
    assert!(text_of(&m, "main").contains("store v4, v1+24"), "{f}");
}

/// The address of an element of an array in a slot whose index is known,
/// computed as a number, is that of the slot and a constant; one of memory
/// is so where nothing else reads the sum.
#[test]
fn sroa_folds_additions_between_casts() {
    let text = |slot: &str, more: &str| {
        format!(
            "export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 64
  v1:ptr = {slot}
  v2:i64 = bitcast v1
  v3:i64 = iconst 16
  v4:i64 = add v2, v3
  v5:ptr = bitcast v4
  v6:i64 = iconst 5
  store v6, v5+8
  v7:i64 = load v1+24
{more}  ret v7
}}"
        )
    };
    let casts = |text: String| {
        let m = apply(&text, sroa::run);
        count(main_of(&m), |i| matches!(i, Inst::Cast(CastOp::Bitcast, _)))
    };
    assert_eq!(casts(text("slot 64, 8", "")), 0);
    assert_eq!(casts(text("call @malloc(v0)", "")), 0);
    assert_eq!(casts(text("call @malloc(v0)", "  call @free(v5)\n")), 2);
}

/// A structure of a slot that `memset` clears on a path is cleared field by
/// field, those that are read or written, so that its fields are values; not
/// where one is partly in what is cleared, or where the slot escapes.
#[test]
fn sroa_clears_the_fields_of_a_structure() {
    let text = |n: u32, more: &str| {
        format!(
            "fn @use(ptr) noinline {{
b0:
  v0:ptr = param 0
  ret
}}

export fn @main() -> i64 {{
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 7
  store v1, v0+8
  store v1, v0+56
  v2:i8 = icmp eq v1, v1
  br v2, b1, b2
b1:
  v3:i32 = iconst 0
  v4:i64 = iconst {n}
  v5:ptr = call @memset(v0, v3, v4)
  jump b2
b2:
{more}  v6:i64 = load v0+8
  v7:f64 = load v0+16
  v8:i64 = bitcast v7
  v9:i64 = load v0+56
  v10:i64 = add v6, v9
  v11:i64 = add v10, v8
  ret v11
}}"
        )
    };
    let memsets = |text: String| {
        let m = apply(&text, |f| {
            sroa::run(f);
            mem2reg::run(f)
        });
        let f = main_of(&m);
        (
            count(f, |i| matches!(i, Inst::Call(name, ..) if name == "memset")),
            count(f, |i| matches!(i, Inst::Slot { .. })),
        )
    };
    assert_eq!(memsets(text(64, "")), (0, 0));
    assert_eq!(memsets(text(56, "")), (0, 0));
    assert_eq!(memsets(text(60, "")), (1, 1));
    assert_eq!(memsets(text(64, "  call @use(v0)\n")), (1, 1));
}

/// A function of `n` pairs in 16-byte slots, each written and read field
/// by field, and of `n` calls of two results: the sum of the second fields
/// and of the second results.
fn many_pairs(n: usize) -> Module {
    let mut two = Function::new("two", vec![Type::I64], Some(Type::I64));
    two.extra_rets = vec![Type::I64];
    let mut b = Builder::new(&mut two);
    let x = b.params()[0];
    b.push(Inst::RetExtra(1, x), None);
    b.ret(Some(x));
    let mut main = Function::new("main", vec![], Some(Type::I64));
    let mut b = Builder::new(&mut main);
    let mut sum = b.iconst(Type::I64, 0);
    for k in 0..n as i64 {
        let s = b.slot(16, 8);
        let (x, y) = (b.iconst(Type::I64, k), b.iconst(Type::I64, k & 7));
        b.store(x, s, 0);
        b.store(y, s, 8);
        let l = b.load(Type::I64, s, 8);
        let c = b.call("two", vec![l], Some(Type::I64));
        let r = b.push(Inst::Result(c, 1), Some(Type::I64));
        let t = b.bin(BinOp::Add, l, r);
        sum = b.bin(BinOp::Add, sum, t);
    }
    b.ret(Some(sum));
    Module { functions: vec![two, main], ..Default::default() }
}

#[test]
fn sroa_gvn_and_the_verifier_take_time_linear_in_many_slots() {
    // Splitting walked the whole function once per slot, value numbering
    // walked all the memory known in the block at each store, and the
    // checker found the positions of all the instructions again for each
    // result of a call: with 40000 of each, from some twenty seconds to two
    // minutes per step in a debug build. Each is a walk or two now, well
    // under a second; the bound is far above that, and below those.
    const N: usize = 40_000;
    let mut m = many_pairs(N);
    verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}"));
    let f = m.functions.iter_mut().find(|f| f.name == "main").unwrap();
    let mut step = |what: &str, work: &mut dyn FnMut(&mut Function)| {
        let start = std::time::Instant::now();
        work(f);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?} for {what} with {N} slots");
    };
    step("sroa", &mut |f| assert!(sroa::run(f)));
    step("the checker", &mut |f| verify::function(f).unwrap_or_else(|e| panic!("broken after sroa: {e}")));
    step("gvn", &mut |f| assert!(gvn::run(f)));
    step("the checker", &mut |f| verify::function(f).unwrap_or_else(|e| panic!("broken after gvn: {e}")));
    let f = main_of(&m);
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { size: 8, .. })), 2 * N);
    assert_eq!(count(f, |i| matches!(i, Inst::Load(..))), 0);
    // And the same, small enough to run.
    let small = many_pairs(3);
    let mut after = small.clone();
    for f in &mut after.functions {
        sroa::run(f);
        gvn::run(f);
    }
    check_same(&small, &after);
}

#[test]
fn simplify_cfg_folds_branches_decided_by_a_dominating_branch() {
    // A loop whose body checks again the condition of the loop (a bounds check).
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 10
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b4: v7]
  v4:i64 = phi [b0: v0], [b4: v8]
  v5:i8 = icmp slt v3, v1
  br v5, b2, b5
b2:
  br v5, b4, b3
b3:
  trap
b4:
  v7:i64 = add v3, v2
  v8:i64 = add v4, v3
  jump b1
b5:
  br v5, b3, b6
b6:
  ret v4
}
",
        simplify_cfg::run,
    );
    let f = main_of(&m);
    assert_eq!(count(f, |_| false), 0);
    assert!(!f.blocks.iter().any(|b| b.term == Term::Trap), "{f}");
}

/// The address of its frame, which a function gives as a number, is that of
/// the caller it goes into; one that reads what its caller left there stays
/// a function.
#[test]
fn inline_takes_the_address_of_a_frame() {
    let text = |with: &str| {
        format!(
            "fn @sp() -> i64 {{
b0:
  v0:ptr = stackargs 0
  v1:i64 = bitcast v0
  v2:i64 = iconst -16
  v3:i64 = add v1, v2
{with}  ret v3
}}
export fn @main() -> i64 {{
b0:
  v0:i64 = call @sp()
  v1:i64 = iconst 1
  v2:i64 = lshr v0, v1
  v3:i64 = lshr v2, v2
  v4:i64 = iconst 0
  ret v4
}}"
        )
    };
    let calls = |with| {
        let mut m = parse::module(&text(with)).unwrap();
        verify::module(&m).unwrap();
        inline::run(&mut m);
        count(main_of(&m), |i| matches!(i, Inst::Call(..)))
    };
    assert_eq!(calls(""), 0);
    assert_eq!(calls("  v4:i64 = load v0\n"), 1);
    assert_eq!(calls("  store v3, v0\n"), 1);
    assert_eq!(calls("  v5:ptr = bitcast v3\n  v4:i64 = load v5\n"), 1);
}

/// A function of some size that only reads and writes at the address it is
/// given goes into the callers whose slot nothing else has: its parts are
/// then values. Not where the slot is given to another function, nor for
/// one that keeps the address.
#[test]
fn inline_what_reads_and_writes_a_local_structure() {
    let work = (0..32)
        .map(|k| format!("  v{}:i64 = xor v{}, v1\n  v{}:i64 = mul v{0}, v0\n", 10 + 2 * k, 9 + 2 * k, 11 + 2 * k))
        .collect::<String>();
    let calls = |keep: &str, given: &str| {
        let text = format!(
            "fn @other(ptr) noinline {{
b0:
  v0:ptr = param 0
  ret
}}
fn @step(i64, ptr) -> i64 {{
b0:
  v0:i64 = param 0
  v2:ptr = param 1
  v1:i64 = load v2
  v9:i64 = load v2+8
{work}{keep}  store v73, v2
  ret v73
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 11
  store v1, v0
  store v1, v0+8
{given}  v2:i64 = call @step(v1, v0)
  v3:i64 = call @step(v2, v0)
  v4:i64 = call @step(v3, v0)
  ret v4
}}"
        );
        let before = parse::module(&text).unwrap();
        verify::module(&before).unwrap();
        let mut m = before.clone();
        inline::run(&mut m);
        check_same(&before, &m);
        count(main_of(&m), |i| matches!(i, Inst::Call(name, ..) if name == "step"))
    };
    assert_eq!(calls("", ""), 0);
    assert_eq!(calls("", "  call @other(v0)\n"), 3);
    assert_eq!(calls("  call @other(v2)\n", ""), 3);
}

// --- memops ---

/// `memcmp` of a small constant size is made in place where its result is
/// only compared with zero, or for a byte; where the target reads words at an
/// aligned address alone, only what is aligned is.
#[test]
fn memops_inlines_small_comparisons() {
    let calls = |f: &Function| count(f, |i| matches!(i, Inst::Call(..)));
    let text = |size: u64, end: &str| {
        format!(
            "fn @main() -> i64 {{
b0:
  v0:ptr = slot 40, 8
  v1:ptr = slot 40, 8
  v2:i64 = iconst 72623859790382856
  store v2, v0
  store v2, v1
  store v2, v0+8
  store v2, v1+8
  store v2, v0+16
  store v2, v1+16
  store v2, v0+24
  store v2, v1+24
  v3:i64 = iconst {size}
  v4:i32 = call @memcmp(v0, v1, v3)
  v5:i32 = iconst 0
{end}}}"
        )
    };
    let tested = "  v6:i8 = icmp eq v4, v5\n  v7:i64 = zext v6\n  ret v7\n";
    let branch = "  br v4, b1, b2\nb1:\n  ret v2\nb2:\n  ret v3\n";
    let whole = "  v6:i64 = sext v4\n  ret v6\n";
    for size in 0..=33 {
        for (end, inlined) in [(tested, size <= 32), (branch, size <= 32), (whole, size <= 1)] {
            let m = apply(&text(size, end), memops::run_for::<true, false>);
            assert_eq!(calls(main_of(&m)), usize::from(!inlined), "{size}{end}");
        }
        // In slots aligned to 8: the last word of a size that is no
        // multiple of the words is not.
        let m = apply(&text(size, tested), memops::run);
        let aligned = matches!(size, 1 | 2 | 4) || size <= 32 && size % 8 == 0;
        assert_eq!(calls(main_of(&m)), usize::from(!aligned), "{size}");
        // One comparison at most where the code is to be small.
        let m = apply(&text(size, tested), memops::run_for::<true, true>);
        assert_eq!(calls(main_of(&m)), usize::from(![0, 1, 2, 4, 8].contains(&size)), "{size}");
    }
}

/// Copies and fills of 33 to 128 bytes are vectors, the last over the one
/// before it; `memmove` reads everything first, and the call of another size
/// stays.
#[test]
fn memops_writes_large_copies_with_vectors() {
    let text = |call: &str, n: u32| {
        format!(
            "export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 77
  v1:ptr = slot 160, 8
  v2:i64 = iconst 0x9e3779b97f4a7c15
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v13:i64 = iconst 20
  v8:i64 = iconst 8
  jump b1
b1:
  v5:i64 = phi [b0: v3], [b1: v12]
  v6:i64 = mul v5, v2
  v7:i64 = add v6, v0
  v9:i64 = mul v5, v8
  v10:ptr = bitcast v9
  v11:ptr = add v1, v10
  store v7, v11
  v12:i64 = add v5, v4
  v14:i8 = icmp ult v12, v13
  br v14, b1, b2
b2:
  v15:ptr = iconst 9
  v16:ptr = add v1, v15
  v17:i64 = iconst {n}
  {call}
  v19:i64 = iconst 0
  jump b3
b3:
  v20:i64 = phi [b2: v19], [b3: v28]
  v21:i64 = phi [b2: v19], [b3: v27]
  v22:i64 = mul v20, v8
  v23:ptr = bitcast v22
  v24:ptr = add v1, v23
  v25:i64 = load v24
  v26:i64 = mul v21, v2
  v27:i64 = add v26, v25
  v28:i64 = add v20, v4
  v29:i8 = icmp ult v28, v13
  br v29, b3, b4
b4:
  ret v27
}}"
        )
    };
    let moves = "v18:ptr = call @memmove(v16, v1, v17)";
    let back = "v18:ptr = call @memmove(v1, v16, v17)";
    let fills = "v30:i32 = iconst 0x1a5\n  v18:ptr = call @memset(v16, v30, v17)";
    for call in [moves, back, fills] {
        for (n, pieces) in [(33, 3), (47, 3), (48, 3), (58, 4), (100, 7), (127, 8), (128, 8)] {
            let m = apply(&text(call, n), memops::run_wide);
            let f = main_of(&m);
            let wide = |i: &Inst| matches!(i, Inst::Store(x, ..) if f.value_type(*x).is_vector());
            assert_eq!((count(f, wide), count(f, |i| matches!(i, Inst::Call(..)))), (pieces, 0), "{f}");
        }
        for n in [0, 32, 129] {
            let m = apply(&text(call, n), |f: &mut Function| !memops::run_wide(f));
            assert_eq!(count(main_of(&m), |i| matches!(i, Inst::Call(..))), 1);
        }
    }
}

#[test]
fn memops_inlines_small_copies_and_fills() {
    let m = apply(
        "data mut @buf align 8 = \"abcdefghijklmnopqrstuvwxyz0123456789ABCD\"

export fn @main() -> i64 {
b0:
  v0:ptr = addr @buf
  v1:i64 = iconst 13
  v2:ptr = iconst 3
  v3:ptr = add v0, v2
  v4:ptr = call @memmove(v3, v0, v1)
  v5:i64 = iconst 7
  v6:i32 = iconst 65
  v7:ptr = call @memset(v4, v6, v5)
  v8:ptr = call @memcpy(v7, v0, v5)
  v9:i64 = iconst 1
  v10:ptr = add v8, v2
  v11:i64 = iconst 40
  v12:i64 = call @write(v9, v0, v11)
  v13:i64 = iconst 33
  v14:ptr = call @memcpy(v0, v10, v13)
  ret v12
}
",
        memops::run,
    );
    let f = main_of(&m);
    let calls = count(f, |i| matches!(i, Inst::Call(n, ..) if n.starts_with("mem")));
    assert_eq!(calls, 1, "the 33-byte copy stays a call\n{f}");
}

// --- narrow ---

#[test]
fn narrow_computes_in_32_bits_what_is_only_truncated() {
    // (a + b) * 3 - 7, a << 4, ^ and | and &, of 64 bits, read as i32 and
    // i8 only; the sum wraps in 32 bits.
    let m = apply(
        "export fn @main() -> i32 {
b0:
  v0:i32 = iconst 2147483647
  v1:i32 = iconst 9
  v2:i64 = sext v0
  v3:i64 = zext v1
  v4:i64 = add v2, v3
  v5:i64 = iconst 3
  v6:i64 = mul v4, v5
  v7:i64 = iconst 7
  v8:i64 = sub v6, v7
  v9:i64 = iconst 4
  v10:i64 = shl v2, v9
  v11:i64 = xor v8, v10
  v12:i64 = or v11, v3
  v13:i64 = neg v12
  v14:i32 = trunc v13
  v15:i8 = trunc v12
  v16:i32 = zext v15
  v17:i32 = add v14, v16
  ret v17
}",
        narrow::run,
    );
    // The extensions stay for `dce`; no operation of 64 bits is left.
    let f = main_of(&m);
    let wide = |v: &Value| f.ty(*v) == Some(Type::I64) && matches!(f.inst(*v), Inst::Bin(..) | Inst::Unary(..));
    assert!(!f.blocks.iter().flat_map(|b| &b.insts).any(wide), "{f}");
}

/// The operations of a type among the placed instructions of `f`.
fn operations(f: &Function, op: BinOp, ty: Type) -> usize {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter(|&&v| f.ty(v) == Some(ty) && matches!(f.inst(v), Inst::Bin(o, ..) if *o == op))
        .count()
}

#[test]
fn narrow_leaves_what_is_read_whole() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:i32 = iconst -5
  v1:i64 = sext v0
  v2:i64 = iconst 40
  v3:i64 = add v1, v2
  v4:i64 = shl v3, v2
  v5:i32 = trunc v4
  v6:i64 = iconst 1
  v7:i64 = add v3, v6
  v8:i32 = trunc v7
  v9:i64 = sext v8
  v10:i64 = add v9, v3
  ret v10
}",
        narrow::run,
    );
    // v3 is returned (through v10), the shift by 40 is not narrowed: only
    // v7 is computed in 32 bits.
    let f = main_of(&m);
    assert_eq!(operations(f, BinOp::Add, Type::I64), 2, "{f}");
    assert_eq!(operations(f, BinOp::Add, Type::I32), 1, "{f}");
    assert_eq!(operations(f, BinOp::Shl, Type::I64), 1, "{f}");
}

#[test]
fn narrow_adds_no_code() {
    // v7 has no operand had without a `trunc`.
    let text = "export fn @main(i64, i64) -> i32 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v7:i64 = mul v0, v1
  v8:i32 = trunc v7
  ret v8
}";
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}"));
    let mut after = before.clone();
    assert!(!narrow::run(&mut after.functions[0]), "{after}");
    assert_eq!(before.to_string(), after.to_string());
}

#[test]
fn narrow_on_32_bit_pointers_takes_the_low_word_of_addresses() {
    // An address of 64-bit arithmetic: p + sext(i) * 4 + 8, its low word
    // only on a target of 32-bit pointers.
    let text = "export fn @main() -> i32 {
b0:
  v0:ptr = slot 64, 8
  v1:i32 = iconst 5
  v2:i64 = sext v1
  v3:i64 = iconst 4
  v4:i64 = mul v2, v3
  v5:i64 = bitcast v0
  v6:i64 = add v5, v4
  v7:i64 = iconst 8
  v8:i64 = add v6, v7
  v9:ptr = bitcast v8
  v10:i32 = iconst 77
  store v10, v9
  v11:i32 = iconst 2
  v12:i64 = sext v11
  v13:ptr = bitcast v12
  v14:ptr = add v0, v13
  v15:i32 = load v14+26
  ret v15
}";
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}"));
    verify::module(&before).unwrap();
    let want = interp::run_in(DataLayout::ILP32, &before, "main", &[], FUEL).unwrap();
    assert_eq!(want.code, 77);
    let (_, pass) = function_passes_for(DataLayout::ILP32).into_iter().find(|p| p.0 == "narrow").unwrap();
    let mut after = before.clone();
    assert!(pass(&mut after.functions[0]));
    verify::module(&after).unwrap_or_else(|e| panic!("{e}\n{after}"));
    let got = interp::run_in(DataLayout::ILP32, &after, "main", &[], FUEL).unwrap();
    assert_eq!(got.code, want.code, "{after}");
    // No operation of 64 bits is left, and the address of the load is a
    // `sext` to `ptr` (what is left of 64 bits is for `dce`).
    let f = main_of(&after);
    let wide = |v: &Value| f.ty(*v) == Some(Type::I64) && matches!(f.inst(*v), Inst::Bin(..));
    assert!(!f.blocks.iter().flat_map(|b| &b.insts).any(wide), "{f}");
    let to_ptr = |v: &Value| f.ty(*v) == Some(Type::Ptr) && matches!(f.inst(*v), Inst::Cast(CastOp::Sext, _));
    assert_eq!(f.blocks.iter().flat_map(|b| &b.insts).filter(|v| to_ptr(v)).count(), 2, "{f}");
    // With 64-bit pointers, a `bitcast` to `ptr` reads the whole value.
    let mut wide64 = before.clone();
    assert!(!narrow::run(&mut wide64.functions[0]), "{wide64}");
}

// --- targets of 32-bit pointers ---

/// For a target of 32-bit pointers, a `ptr` is computed modulo 2^32 and is
/// 4 bytes in memory: the optimized program does what the interpreter does
/// with that layout, and the folders give `ptr` constants of 32 bits.
#[test]
fn a_ptr_of_32_bits_is_folded_and_forwarded_as_the_target_has_it() {
    let text = "export fn @main() -> i64 {
b0:
  v0:ptr = iconst 4294967280
  v1:ptr = iconst 32
  v2:ptr = add v0, v1
  v3:ptr = sdiv v0, v1
  v4:i8 = icmp slt v0, v1
  v5:i64 = iconst -1
  v6:ptr = bitcast v5
  v23:ptr = iconst 4294967295
  v7:i8 = icmp eq v6, v23
  v8:ptr = slot 16, 8
  v9:i64 = iconst 72623859790382856
  store v9, v8
  store v0, v8
  v10:i64 = load v8
  v11:i64 = bitcast v2
  v12:i64 = bitcast v3
  v13:i64 = zext v4
  v14:i64 = zext v7
  v15:i64 = add v11, v12
  v16:i64 = iconst 10
  v17:i64 = mul v13, v16
  v18:i64 = add v15, v17
  v19:i64 = mul v14, v16
  v20:i64 = mul v19, v16
  v21:i64 = add v18, v20
  v22:i64 = xor v21, v10
  ret v22
}";
    let before = parse::module(text).unwrap();
    verify::module(&before).unwrap();
    let want = interp::run_in(DataLayout::ILP32, &before, "main", &[], FUEL).unwrap();
    // 16 + 0x07ffffff, 0 for the signed comparison (unsigned), 100 for the
    // -1 that is all ones of 32 bits, xor the 4 bytes of v0 over those of
    // v9.
    let low = 0x0102_0304_0506_0708u64 & !0xffff_ffff | 0xffff_fff0;
    assert_eq!(want.code as u64, (16 + 0x07ff_ffff + 100) ^ low);
    for level in [Level::O1, Level::O2] {
        let mut after = before.clone();
        optimize_for(&mut after, level, DataLayout::ILP32);
        verify::module(&after).unwrap();
        let got = interp::run_in(DataLayout::ILP32, &after, "main", &[], FUEL).unwrap();
        assert_eq!(got.code, want.code, "{level:?}\n{after}");
        let f = main_of(&after);
        assert!(
            f.blocks.iter().flat_map(|b| &b.insts).all(|&v| match f.inst(v) {
                Inst::Iconst(x) => f.ty(v) != Some(Type::Ptr) || *x <= u32::MAX as u64,
                _ => true,
            }),
            "{after}"
        );
    }
    // Each pass of the registry entries for the layout, alone.
    for (name, pass) in function_passes_for(DataLayout::ILP32) {
        let mut after = before.clone();
        for f in &mut after.functions {
            pass(f);
        }
        let got = interp::run_in(DataLayout::ILP32, &after, "main", &[], FUEL).unwrap();
        assert_eq!(got.code, want.code, "{name}\n{after}");
    }
}

/// One lane in every lane, a scalar put in it (`insertelement` then
/// `shufflevector` with a mask of zeros, as LLVM writes a splat): a splat
/// of the scalar, also from the second vector and through other `vinsert`.
#[test]
fn fold_makes_a_splat_of_a_shuffle() {
    let m = apply(
        "export fn @f(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32x4 = vconst [0, 0, 0, 0]
  v3:i32x4 = vinsert v2, v0, 0
  v4:i32x4 = vshuffle v3, v2, [0, 0, 0, 0]
  v5:i32x4 = vinsert v2, v1, 2
  v6:i32x4 = vinsert v5, v0, 1
  v7:i32x4 = vshuffle v2, v6, [6, 6, 6, 6]
  v8:i32x4 = vshuffle v3, v6, [0, 5, 0, 0]
  v9:i32x4 = vadd v4, v7
  v10:i32x4 = vadd v9, v8
  v11:i32 = vextract v10, 3
  v12:i32 = vextract v10, 1
  v13:i32 = add v11, v12
  ret v13
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:i32 = iconst 9
  v2:i32 = call @f(v0, v1)
  ret v2
}
",
        fold::run,
    );
    // 7 + 9 + 7 and 7 + 9 + 7.
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 46);
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::VShuffle(..))), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::VSplat(_))), 2, "{f}");
}

/// A shift by an amount masked by `and k, m`, whose mask keeps the bits
/// below the width: by `k`, as the amount is taken modulo the width.
#[test]
fn fold_drops_the_mask_of_a_shift_amount() {
    let m = apply(
        "export fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 63
  v3:i64 = and v1, v2
  v4:i64 = shl v0, v3
  v5:i64 = iconst 31
  v6:i64 = and v1, v5
  v7:i64 = ashr v4, v6
  v8:i64 = iconst 255
  v9:i64 = and v8, v1
  v10:i64 = lshr v7, v9
  ret v10
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 1
  v1:i64 = iconst 67
  v2:i64 = call @f(v0, v1)
  v3:i32 = trunc v2
  ret v3
}
",
        fold::run,
    );
    // (1 << 3) >> 3 >> 3.
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 0);
    let f = m.function("f").unwrap();
    let param = |k: &Value| matches!(f.inst(*k), Inst::Param(1));
    // The shifts of 64 bits by `and 63` and `and 255` read the amount; the
    // one masked by 31 keeps its `and`.
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Shl | BinOp::LShr, _, k, _) if param(k))), 2, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::AShr, _, k, _) if !param(k))), 1, "{f}");
}

/// The functions and a `main` that calls the first with each pair of these
/// numbers, and mixes the results.
fn with_pairs(f: &str, pairs: &[(i64, i64)]) -> String {
    let mut main = String::from("\nexport fn @main() -> i32 {\nb0:\n  v0:i64 = iconst 0\n  v1:i64 = iconst 31\n");
    let mut sum = 0;
    for (k, (a, b)) in pairs.iter().enumerate() {
        let v = 2 + 5 * k;
        main += &format!(
            "  v{v}:i64 = iconst {a}\n  v{}:i64 = iconst {b}\n  v{}:i64 = call @f(v{v}, v{})\n  \
             v{}:i64 = mul v{sum}, v1\n  v{}:i64 = add v{}, v{}\n",
            v + 1,
            v + 2,
            v + 1,
            v + 3,
            v + 4,
            v + 3,
            v + 2
        );
        sum = v + 4;
    }
    let end = 2 + 5 * pairs.len();
    f.to_string()
        + &main
        + &format!(
            "  v{end}:i64 = lshr v{sum}, v1\n  v{}:i64 = xor v{end}, v{sum}\n  v{}:i32 = trunc v{}\n  ret v{}\n}}\n",
            end + 1,
            end + 2,
            end + 1,
            end + 2
        )
}

/// [`fold`] and the instructions it leaves without a reader removed.
fn fold_and_clean(f: &mut Function) -> bool {
    fold::run(f);
    dce::run(f)
}

/// The amounts of shifts of 64 bits: `64 - a - b`, of 32 bits and extended,
/// is `-(a + b)`, a sum that the reader of bits has already; a constant
/// past the width is taken modulo it.
#[test]
fn fold_amounts_of_shifts() {
    let text = with_pairs(
        "fn @f(i64, i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i32 = trunc v1
  v3:i32 = iconst 5
  v4:i32 = iconst 64
  v5:i32 = sub v4, v2
  v6:i32 = sub v5, v3
  v7:i32 = iconst 63
  v8:i32 = and v6, v7
  v9:i64 = zext v8
  v10:i64 = lshr v0, v9
  v11:i32 = sub v4, v2
  v12:i64 = zext v11
  v13:i64 = shl v0, v12
  v14:i64 = iconst 128
  v15:i64 = sub v14, v1
  v16:i64 = ashr v0, v15
  v17:i64 = iconst -3
  v18:i64 = lshr v0, v17
  v19:i64 = add v10, v13
  v20:i64 = add v16, v18
  v21:i64 = xor v19, v20
  ret v21
}",
        &[(-0x1234_5678_9abc_def0, 0), (0x7eed_c0de_1357_9bdf, 1), (-1, 33), (12345678901, 64), (-99, 59), (7, 200)],
    );
    let m = apply(&text, fold_and_clean);
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Sub, ..))), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Unary(UnOp::Neg, _))), 3, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Iconst(61))), 1, "{f}");
    // What something else reads stays, beside which `neg` would be one more.
    let read = "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 64
  v3:i64 = sub v2, v1
  v4:i64 = lshr v0, v3
  v5:i64 = add v4, v3
  ret v5
}";
    let m = apply(&with_pairs(read, &[(-5, 60), (-5, 0), (77, 64)]), fold_and_clean);
    assert_eq!(count(m.function("f").unwrap(), |i| matches!(i, Inst::Unary(UnOp::Neg, _))), 0);
}

/// `(x << 24) * c` of a hash is one product by a constant, unless shifts and
/// additions make that of `c`.
#[test]
fn fold_a_product_of_what_is_shifted() {
    let muls = |c: u64| {
        let f = format!(
            "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 24
  v2:i64 = shl v0, v1
  v3:i64 = iconst {c}
  v4:i64 = mul v2, v3
  ret v4
}}"
        );
        let m = apply(&with_pairs(&f, &[(1, 0), (-7, 0), (0x1_0000_0001, 0), (i64::MAX, 0)]), fold_and_clean);
        let f = m.function("f").unwrap();
        assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Mul, ..))), 1, "{f}");
        count(f, |i| matches!(i, Inst::Bin(BinOp::Shl, ..)))
    };
    assert_eq!((muls(889523592379), muls(10)), (0, 1));
}

/// `0 <= x && x < n` of an `n` without a sign is one comparison, also with
/// `||` of the opposite; flags as the numbers they are in C are put
/// together before they are extended.
#[test]
fn fold_ranges_and_flags() {
    let pairs =
        [(0, 0), (-1, 5), (5, 5), (4, 5), (6, 5), (i64::MIN, 127), (i64::MAX, 127), (0, 127), (1, -1), (127, -1)];
    let compared = |sign: &str, end: &str, op: &str, mask: i64| {
        let f = format!(
            "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst {mask}
  v3:i64 = and v1, v2
  v4:i64 = iconst 0
  v5:i8 = icmp {sign} v0, v4
  v6:i8 = icmp {end} v0, v3
  v7:i64 = zext v5
  v8:i64 = zext v6
  v9:i64 = {op} v7, v8
  ret v9
}}"
        );
        let m = apply(&with_pairs(&f, &pairs), |f| {
            fold::run(f);
            fold_and_clean(f)
        });
        let f = m.function("f").unwrap();
        assert_eq!(count(f, |i| matches!(i, Inst::Cast(CastOp::Zext, _))), 1, "{f}");
        count(f, |i| matches!(i, Inst::Icmp(..)))
    };
    for (sign, end, op) in [("sge", "slt", "and"), ("sge", "sle", "and"), ("slt", "sge", "or"), ("slt", "sgt", "or")] {
        assert_eq!(compared(sign, end, op, 127), 1, "{sign} {end}");
        // `n` may be negative.
        assert_eq!(compared(sign, end, op, -1), 2, "{sign} {end}");
    }
    for (sign, end, op) in [("sge", "slt", "or"), ("slt", "sge", "and"), ("sge", "slt", "xor"), ("sge", "sgt", "and")] {
        assert_eq!(compared(sign, end, op, 127), 2, "{sign} {end}");
    }
}

/// The roundings of constants are computed (but of a NaN), those of
/// integers already (another rounding, a conversion from an integer) are
/// dropped, and a vector constant rounded is the constant of its lanes
/// rounded.
#[test]
fn fold_computes_and_drops_roundings() {
    let m = apply(
        "export fn @f(i64, f64) -> f64 {
b0:
  v0:i64 = param 0
  v1:f64 = param 1
  v2:f64 = sitofp v0
  v3:f64 = ffloor v2
  v4:f64 = fceil v1
  v5:f64 = ftrunc v4
  v6:f64 = fadd v3, v5
  v7:f64 = fconst -0.5
  v8:f64 = fceil v7
  v9:f64 = fround v7
  v10:f64 = fnearest v7
  v11:f64 = fsub v6, v8
  v12:f64 = fadd v11, v9
  v13:f64 = fadd v12, v10
  v14:f32x4 = vconst [-0.5, 1.5, 2.5, -2.5]
  v15:f32x4 = fnearest v14
  v16:f32x4 = fround v14
  v17:f32x4 = vfadd v15, v16
  v18:f32 = vextract v17, 3
  v19:f64 = fpext v18
  v20:f64 = fadd v13, v19
  ret v20
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 7
  v1:f64 = fconst 2.25
  v2:f64 = call @f(v0, v1)
  v3:i64 = fptosi v2
  ret v3
}
",
        fold::run,
    );
    // 7 + 3 - (-0) + (-1) + (-0) + (-2 + -3) = 4.
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 4);
    let f = m.function("f").unwrap();
    // `fceil v1` alone is left: `ftrunc` of it and `ffloor` of the
    // conversion go, the others are constants.
    assert_eq!(count(f, |i| matches!(i, Inst::Unary(op, _) if op.is_rounding())), 1, "{f}");
    let text = f.to_string();
    assert!(text.contains("vconst [-0.0, 2.0, 2.0, -2.0]") && text.contains("vconst [-1.0, 2.0, 3.0, -3.0]"), "{f}");
}

/// The multiplication-additions of vector constants are the constant of
/// their lanes: `fma` rounded once, `fmuladd` where each lane is the same
/// fused or not; one whose lanes differ so stays, as does one of a NaN. Two
/// of the same operands are one (GVN).
#[test]
fn fold_computes_multiplication_additions_of_vectors() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:f64x2 = vconst [0.1, 2.0]
  v1:f64x2 = vconst [10.0, 3.0]
  v2:f64x2 = vconst [-1.0, 1.0]
  v3:f64x2 = fma v0, v1, v2
  v4:f64x2 = fmuladd v0, v1, v2
  v5:f64x2 = vconst [2.0, 3.0]
  v6:f64x2 = fmuladd v5, v1, v2
  v7:i64 = iconst 2143289344
  v8:i32 = trunc v7
  v9:f32 = bitcast v8
  v10:f32x4 = vsplat v9
  v11:f32x4 = vconst [1.0, 2.0, 3.0, 4.0]
  v12:f32x4 = fmuladd v11, v11, v10
  v13:f64x2 = vfsub v3, v4
  v14:f64x2 = vfadd v13, v6
  v15:f64 = vextract v14, 0
  v16:f64 = vextract v14, 1
  v17:f64 = fadd v15, v16
  v18:i64 = fptosi v17
  v19:f32 = vextract v12, 1
  v20:i8 = fcmp une v19, v19
  v21:i64 = zext v20
  v22:i64 = add v18, v21
  ret v22
}
",
        fold::run,
    );
    // (5.55e-17 - 0 + 19) + (7 - 7 + 10), then 1 for the NaN: 30.
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 30);
    let f = main_of(&m);
    // `fmuladd` of 0.1 * 10 - 1 (0 in two operations) and that of the NaN
    // are left.
    assert_eq!(count(f, |i| matches!(i, Inst::Fma(FmaOp::Fused, ..))), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Fma(FmaOp::MulAdd, ..))), 2, "{f}");
    let text = f.to_string();
    assert!(text.contains("vconst [5.551115123125783e-17, 7.0]") && text.contains("vconst [19.0, 10.0]"), "{f}");
    let m = apply(
        "export fn @f(f64x2, f64x2) -> f64x2 {
b0:
  v0:f64x2 = param 0
  v1:f64x2 = param 1
  v2:f64x2 = fma v0, v1, v1
  v3:f64x2 = fma v0, v1, v1
  v4:f64x2 = fmuladd v0, v1, v1
  v5:f64x2 = vfadd v2, v3
  v6:f64x2 = vfadd v5, v4
  ret v6
}
",
        gvn::run,
    );
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Fma(..))), 2, "{f}");
}

/// `frint` rounds in the mode of the processor when the program runs: of a
/// constant with a fraction it stays, of an integer constant (or of
/// another rounding) it is the value.
#[test]
fn fold_keeps_frint_of_a_fraction() {
    let m = apply(
        "export fn @main() -> i64 {
b0:
  v0:f64 = fconst 2.5
  v1:f64 = frint v0
  v2:f64 = fconst -3.0
  v3:f64 = frint v2
  v4:f64 = ffloor v0
  v5:f64 = frint v4
  v6:f64 = fadd v1, v3
  v7:f64 = fadd v6, v5
  v8:f32x4 = vconst [1.0, -2.0, 0.0, 4.0]
  v9:f32x4 = frint v8
  v10:f32x4 = vconst [1.5, -2.0, 0.0, 4.0]
  v11:f32x4 = frint v10
  v12:f32x4 = vfadd v9, v11
  v13:f32 = vextract v12, 0
  v14:f64 = fpext v13
  v15:f64 = fadd v7, v14
  v16:i64 = fptosi v15
  ret v16
}
",
        fold::run,
    );
    // 2 - 3 + 2 + (1 + 2) = 4.
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 4);
    let f = m.function("main").unwrap();
    // `frint 2.5` and that of the vector with 1.5 are left.
    assert_eq!(count(f, |i| matches!(i, Inst::Unary(UnOp::FRint, _))), 2, "{f}");
}

/// The pieces of a copy inlined say the alignment of their addresses when
/// it may be below their size: 1 for an address of unknown origin, what
/// the call says of its addresses ([`Function::call_align`], the types of
/// C), that of a slot. The text keeps what the call says.
#[test]
fn copies_inlined_say_the_alignment_of_their_pieces() {
    let text = "fn @copy(ptr, ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = iconst 12
  v3:ptr = call @memcpy(v0, v1, v2)
  v4:ptr = call @memcpy(v0, v1, v2) align 4
  v5:ptr = slot 16, 8
  v6:ptr = call @memcpy(v5, v1, v2) align 2
  ret
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    let mut f = m.functions[0].clone();
    assert!(memops::run(&mut f));
    verify::function(&f).unwrap();
    let said: Vec<(bool, u32, Option<u32>)> = f.blocks[0]
        .insts
        .iter()
        .filter_map(|&v| match *f.inst(v) {
            Inst::Load(..) => Some((false, f.value_type(v).bytes(), f.align(v))),
            Inst::Store(x, ..) => Some((true, f.value_type(x).bytes(), f.align(v))),
            _ => None,
        })
        .collect();
    let want = [
        (false, 8, Some(1)),
        (false, 4, Some(1)),
        (true, 8, Some(1)),
        (true, 4, Some(1)),
        (false, 8, Some(4)),
        (false, 4, None),
        (true, 8, Some(4)),
        (true, 4, None),
        (false, 8, Some(2)),
        (false, 4, Some(2)),
        (true, 8, None),
        (true, 4, None),
    ];
    assert_eq!(said, want, "{f}");
}

// --- lsr ---

/// Runs `lsr` on each function of `text` as it runs for a target of
/// `layout`, checks the result and that `main` returns the same as before
/// (in the interpreter of that layout); gives the module after.
fn lsr_in(text: &str, layout: DataLayout) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let (_, pass) = function_passes_for(layout).into_iter().find(|p| p.0 == "lsr").unwrap();
    let mut after = before.clone();
    for f in &mut after.functions {
        pass(f);
    }
    verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    let a = interp::run_in(layout, &before, "main", &[], FUEL).expect("the original runs");
    let b = interp::run_in(layout, &after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
    assert_eq!((a.code, a.stdout), (b.code, b.stdout), "different behavior\n{after}");
    after
}

/// The phis of the block of a loop, and whether it multiplies or shifts.
fn loop_shape(f: &Function, b: u32) -> (usize, bool) {
    let insts = &f.block(Block(b)).insts;
    let phis = insts.iter().filter(|&&v| matches!(f.inst(v), Inst::Phi(_))).count();
    let scaled = insts.iter().any(|&v| matches!(f.inst(v), Inst::Bin(BinOp::Mul | BinOp::Shl, ..)));
    (phis, scaled)
}

/// `sum` adds the field at 8 of `n` records of 24 bytes, its counter an
/// `i32` extended to 64 bits (C's `a[i].x`, `int i`, the counter and the
/// address of the record shown to a debugger), behind the guard of a
/// rotated loop; `@main` calls it with 3, 0 and -5 records, and `sum5`
/// with 5.
const RECORDS: &str = "fn @sum(ptr, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i64 = iconst 0
  v5:i64 = iconst 24
  v6:i64 = bitcast v0
  v7:i8 = icmp slt v2, v1
  br v7, b1, b3
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v2], [b2: v15]
  v9:i64 = phi [b1: v4], [b2: v14]
  debug 0, v8
  v10:i64 = sext v8
  v11:i64 = mul v10, v5
  v12:i64 = add v6, v11
  v13:ptr = bitcast v12
  debug 1, v13
  v16:i64 = load v13+8
  v14:i64 = add v9, v16
  v15:i32 = add v8, v3
  v17:i8 = icmp slt v15, v1
  br v17, b2, b3
b3:
  v18:i64 = phi [b0: v4], [b2: v14]
  ret v18
}

fn @sum5(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = iconst 5
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i64 = iconst 0
  v5:i64 = iconst 24
  v6:i64 = bitcast v0
  jump b1
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v2], [b2: v15]
  v9:i64 = phi [b1: v4], [b2: v14]
  v10:i64 = sext v8
  v11:i64 = mul v10, v5
  v12:i64 = add v6, v11
  v13:ptr = bitcast v12
  v16:i64 = load v13+8
  v14:i64 = add v9, v16
  v15:i32 = add v8, v3
  v17:i8 = icmp slt v15, v1
  br v17, b2, b3
b3:
  ret v14
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 240, 8
  v1:i64 = iconst 3
  store v1, v0+8
  v2:i64 = iconst 50
  store v2, v0+32
  v3:i64 = iconst 700
  store v3, v0+56
  v12:i64 = iconst 9000
  store v12, v0+104
  v4:i32 = iconst 3
  v5:i64 = call @sum(v0, v4)
  v6:i32 = iconst 0
  v7:i64 = call @sum(v0, v6)
  v8:i32 = iconst 4294967291
  v9:i64 = call @sum(v0, v8)
  v13:i64 = call @sum5(v0)
  v10:i64 = add v5, v7
  v11:i64 = add v10, v9
  v14:i64 = add v11, v13
  ret v14
}
";

#[test]
fn lsr_walks_records_with_a_pointer_and_tests_it() {
    // 64-bit pointers: the counter of 32 bits, extended, cannot wrap (the
    // guard says 0 < n, the latch i + 1 < n); the address becomes a phi
    // that grows by 24, and the test compares it with its end, a + 24 * n.
    let m = lsr_in(RECORDS, DataLayout::LP64);
    for name in ["sum", "sum5"] {
        let f = m.function(name).unwrap();
        assert_eq!(loop_shape(f, 2), (2, false), "the sum and the pointer, nothing scaled\n{f}");
        let Term::Br(c, ..) = f.block(Block(2)).term else { panic!("{f}") };
        assert!(matches!(f.inst(c), Inst::Icmp(ICond::Ne, ..)), "{f}");
    }
    // The counter is gone: a debugger says so; the address is the new phi.
    let f = m.function("sum").unwrap();
    let marks: Vec<String> =
        f.block(Block(2)).insts.iter().map(|&v| print::inst_line(f, v)).filter(|l| l.contains("debug")).collect();
    let phi = f.block(Block(2)).insts.iter().copied().find(|&v| f.ty(v) == Some(Type::Ptr)).unwrap();
    assert_eq!(marks, ["debug 0, unknown".to_string(), format!("debug 1, {phi}")], "{f}");
}

#[test]
fn lsr_on_32_bit_pointers_keeps_the_test_unless_the_turns_are_bounded() {
    // A `ptr` of 32 bits: the pointer grows by 24 modulo 2^32, as the
    // address did. Two pointers 2^29 turns apart are equal (24 is 8 times
    // an odd number): with `n` unknown the test stays on the counter; with
    // 5 turns at most it moves to the pointer.
    let m = lsr_in(RECORDS, DataLayout::ILP32);
    let sum = m.function("sum").unwrap();
    assert_eq!(loop_shape(sum, 2), (3, false), "the counter stays for the test\n{sum}");
    let sum5 = m.function("sum5").unwrap();
    assert_eq!(loop_shape(sum5, 2), (2, false), "{sum5}");
}

#[test]
fn lsr_leaves_a_counter_that_may_wrap() {
    // Without a guard, the start may be the largest `i32`: `i + 1` then
    // wraps, and `sext i` is not a step of one more: nothing changes.
    let text = "fn @from(ptr, i32, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i32 = iconst 1
  v4:i64 = iconst 0
  v5:i64 = iconst 8
  v6:i64 = bitcast v0
  jump b1
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v1], [b2: v15]
  v9:i64 = phi [b1: v4], [b2: v14]
  v10:i64 = sext v8
  v11:i64 = mul v10, v5
  v12:i64 = add v6, v11
  v13:ptr = bitcast v12
  v16:i64 = load v13
  v14:i64 = add v9, v16
  v15:i32 = add v8, v3
  v17:i8 = icmp slt v15, v2
  br v17, b2, b3
b3:
  ret v14
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 21
  store v1, v0+8
  v2:i64 = iconst 300
  store v2, v0+16
  v3:i32 = iconst 1
  v4:i32 = iconst 3
  v5:i64 = call @from(v0, v3, v4)
  ret v5
}
";
    let m = lsr_in(text, DataLayout::LP64);
    assert_eq!(m.to_string(), parse::module(text).unwrap().to_string());
}

#[test]
fn lsr_folds_neighbors_into_offsets_and_keeps_a_counter_read_after() {
    // `for (i = n - 1; i > 0; i--) s += a[i] - a[i - 1]; return s + i;`:
    // one pointer for both addresses (the second at -8), going down; the
    // counter is read after the loop, so the test stays on it.
    let text = "fn @down(ptr, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 1
  v3:i32 = iconst 0
  v4:i64 = iconst 0
  v5:i64 = iconst 3
  v6:i32 = sub v1, v2
  v7:i8 = icmp sgt v6, v3
  br v7, b1, b3
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v6], [b2: v20]
  v9:i64 = phi [b1: v4], [b2: v19]
  v10:i64 = sext v8
  v11:i64 = shl v10, v5
  v12:ptr = bitcast v11
  v13:ptr = add v0, v12
  v14:i64 = load v13
  v15:i32 = sub v8, v2
  v16:i64 = sext v15
  v17:i64 = shl v16, v5
  v21:ptr = bitcast v17
  v22:ptr = add v0, v21
  v18:i64 = load v22
  v23:i64 = sub v14, v18
  v19:i64 = add v9, v23
  v20:i32 = sub v8, v2
  v24:i8 = icmp sgt v20, v3
  br v24, b2, b3
b3:
  v25:i32 = phi [b0: v6], [b2: v20]
  v26:i64 = phi [b0: v4], [b2: v19]
  v27:i64 = sext v25
  v28:i64 = add v26, v27
  ret v28
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 1
  store v1, v0
  v2:i64 = iconst 10
  store v2, v0+8
  v3:i64 = iconst 300
  store v3, v0+16
  v4:i64 = iconst 7000
  store v4, v0+24
  v5:i32 = iconst 4
  v6:i64 = call @down(v0, v5)
  v7:i32 = iconst 1
  v8:i64 = call @down(v0, v7)
  v9:i64 = add v6, v8
  ret v9
}
";
    let m = lsr_in(text, DataLayout::LP64);
    let f = m.function("down").unwrap();
    assert_eq!(loop_shape(f, 2), (3, false), "{f}");
    let offsets: Vec<i32> = f
        .block(Block(2))
        .insts
        .iter()
        .filter_map(|&v| match *f.inst(v) {
            Inst::Load(_, o) => Some(o),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, [0, -8], "{f}");
}

#[test]
fn lsr_moves_the_test_of_a_counter_of_the_width_of_pointers() {
    // Bytes `p[i]`, `i` an `i64`: the pointer goes up by 1, which tells
    // apart all 2^64 turns; the test becomes `p + i + 1 != p + n`. The
    // guard branches into the loop: a preheader is made on that edge.
    let text = "fn @bytes(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i8 = icmp ult v2, v1
  br v4, b2, b3
b1:
  trap
b2:
  v5:i64 = phi [b0: v2], [b2: v11]
  v6:i64 = phi [b0: v2], [b2: v10]
  v7:ptr = bitcast v5
  v8:ptr = add v0, v7
  v9:i8 = load v8
  v12:i64 = zext v9
  v10:i64 = add v6, v12
  v11:i64 = add v5, v3
  v13:i8 = icmp ult v11, v1
  br v13, b2, b3
b3:
  v14:i64 = phi [b0: v2], [b2: v10]
  ret v14
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 506097522914230528
  store v1, v0
  v2:i64 = iconst 7
  v3:i64 = call @bytes(v0, v2)
  v4:i64 = iconst 0
  v5:i64 = call @bytes(v0, v4)
  v6:i64 = add v3, v5
  ret v6
}
";
    let m = lsr_in(text, DataLayout::LP64);
    let f = m.function("bytes").unwrap();
    assert_eq!(loop_shape(f, 2), (2, false), "{f}");
    assert_eq!((f.blocks.len(), f.block(Block(0)).term.successors()), (5, vec![Block(4), Block(3)]), "{f}");
    assert!(!f.block(Block(2)).insts.iter().any(|&v| matches!(f.inst(v), Inst::Cast(CastOp::Bitcast, _))), "{f}");
}

#[test]
fn lsr_keeps_a_value_rewritten_in_place_that_another_reads() {
    // Rows of 32 bytes: `r = m + 32 * c + 32` (stored, so rewritten in
    // place as the phi of `m + 32 * c` plus 32) is read by `r + 8 * c`, of
    // another group: it stays.
    let text = "fn @rows(ptr, ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i32 = iconst 4
  v5:i64 = iconst 0
  v6:ptr = iconst 32
  v7:i32 = iconst 5
  v8:i32 = iconst 3
  jump b1
b1:
  jump b2
b2:
  v10:i32 = phi [b1: v2], [b2: v21]
  v11:i64 = phi [b1: v5], [b2: v20]
  v12:i32 = shl v10, v7
  v13:ptr = sext v12
  v14:ptr = add v0, v13
  v15:i64 = load v14
  v16:ptr = add v14, v6
  store v16, v1
  v17:i32 = shl v10, v8
  v18:ptr = sext v17
  v19:ptr = add v16, v18
  v22:i64 = load v19
  v23:i64 = add v15, v22
  v20:i64 = add v11, v23
  v21:i32 = add v10, v3
  v24:i8 = icmp slt v21, v4
  br v24, b2, b3
b3:
  ret v20
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 256, 8
  v1:ptr = slot 8, 8
  v2:i64 = iconst 1
  store v2, v0
  v3:i64 = iconst 20
  store v3, v0+72
  v4:i64 = iconst 300
  store v4, v0+32
  v5:i64 = call @rows(v0, v1)
  ret v5
}
";
    let m = lsr_in(text, DataLayout::ILP32);
    let f = m.function("rows").unwrap();
    // The value stored is the phi of its group plus 32, in the loop.
    let stored = f.block(Block(2)).insts.iter().find_map(|&v| match *f.inst(v) {
        Inst::Store(x, ..) => Some(x),
        _ => None,
    });
    let Some(Inst::Bin(BinOp::Add, p, _, _)) = stored.map(|x| f.inst(x)) else { panic!("{f}") };
    assert!(matches!(f.inst(*p), Inst::Phi(_)), "{f}");
}

// --- nsw and nuw ---

/// The function `f` of a module whose `main` calls it on `args`: `f` takes
/// `x` (an `i32`) and computes `body`, its result `r`.
fn wrapped(body: &str) -> Module {
    let text = format!(
        "fn @f(i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n{body}\n}}\n\nexport fn @main() -> i32 {{\nb0:\n  \
         v0:i32 = iconst 5\n  v1:i32 = call @f(v0)\n  ret v1\n}}\n"
    );
    apply(&text, fold::run)
}

#[test]
fn fold_decides_comparisons_of_sums_that_do_not_wrap() {
    // `x + 1 > x` of an `add nsw` is true; of an `add` that may wrap, it
    // is not known.
    let m = wrapped(
        "  v1:i32 = iconst 1\n  v2:i32 = add nsw v0, v1\n  v3:i8 = icmp sgt v2, v0\n  v4:i32 = zext v3\n  ret v4",
    );
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(..))), 0, "{f}");
    let m =
        wrapped("  v1:i32 = iconst 1\n  v2:i32 = add v0, v1\n  v3:i8 = icmp sgt v2, v0\n  v4:i32 = zext v3\n  ret v4");
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(..))), 1, "{f}");
    // `x + 3 < 10` is `x < 7` when nothing else reads the sum; an unsigned
    // comparison needs `nuw`.
    let m = wrapped(
        "  v1:i32 = iconst 3\n  v2:i32 = add nsw v0, v1\n  v5:i32 = iconst 10\n  v3:i8 = icmp slt v2, v5\n  v4:i32 = zext v3\n  ret v4",
    );
    let f = m.function("f").unwrap();
    assert!(f.to_string().contains("icmp slt v0, "), "{f}");
    let m = wrapped(
        "  v1:i32 = iconst 3\n  v2:i32 = add nsw v0, v1\n  v5:i32 = iconst 10\n  v3:i8 = icmp ult v2, v5\n  v4:i32 = zext v3\n  ret v4",
    );
    assert!(m.function("f").unwrap().to_string().contains("icmp ult v2, "), "{m}");
    // The test of a loop on its increment stays one: the sum is read again.
    let m = wrapped(
        "  v1:i32 = iconst 3\n  v2:i32 = add nsw v0, v1\n  v5:i32 = iconst 10\n  v3:i8 = icmp slt v2, v5\n  v4:i32 = zext v3\n  v6:i32 = add v4, v2\n  ret v6",
    );
    assert!(m.function("f").unwrap().to_string().contains("icmp slt v2, "), "{m}");
}

#[test]
fn fold_keeps_the_promises_its_rewrites_keep() {
    // Constants that meet: both `nsw`, 1 + 2 a number, the sum `nsw`.
    let m = wrapped(
        "  v1:i32 = iconst 1\n  v2:i32 = add nsw v0, v1\n  v3:i32 = iconst 2\n  v4:i32 = add nsw v2, v3\n  ret v4",
    );
    let f = m.function("f").unwrap();
    assert!(f.to_string().contains("add nsw v0, "), "{f}");
    // One of them may wrap: the sum may.
    let m =
        wrapped("  v1:i32 = iconst 1\n  v2:i32 = add v0, v1\n  v3:i32 = iconst 2\n  v4:i32 = add nsw v2, v3\n  ret v4");
    let f = m.function("f").unwrap();
    assert!(f.to_string().contains("= add v0, ") && !f.to_string().contains("nsw"), "{f}");
    // `x * 8` is `x << 3`, `nsw` and `nuw` kept; `x * 2^31` keeps `nuw` alone.
    let m = wrapped("  v1:i32 = iconst 8\n  v2:i32 = mul nuw nsw v0, v1\n  ret v2");
    assert!(m.function("f").unwrap().to_string().contains("shl nuw nsw v0, "), "{m}");
    let m = wrapped("  v1:i32 = iconst 2147483648\n  v2:i32 = mul nuw nsw v0, v1\n  ret v2");
    assert!(m.function("f").unwrap().to_string().contains("shl nuw v0, "), "{m}");
    // `x - 4` is `x + -4`, signed; constants to the right keep the flags.
    let m = wrapped("  v1:i32 = iconst 1\n  v2:i32 = add nsw v1, v0\n  ret v2");
    assert!(m.function("f").unwrap().to_string().contains("add nsw v0, v1"), "{m}");
}

#[test]
fn gvn_keeps_what_both_computations_promise() {
    let text = "fn @f(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = add nsw v0, v1
  v3:i32 = add v1, v0
  v4:i32 = mul v2, v3
  ret v4
}

export fn @main() -> i32 {
b0:
  v0:i32 = iconst 2147483647
  v1:i32 = iconst 3
  v2:i32 = call @f(v1, v1)
  ret v2
}
";
    let m = apply(text, gvn::run);
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Add, ..))), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Add, .., w) if w.nsw())), 0, "{f}");
}

/// `sum` of RECORDS with an increment that promises not to wrap (`add
/// nsw`, as C's `i++` of an `int`), its guard left out.
fn records_nsw() -> String {
    RECORDS.replace("  v15:i32 = add v8, v3\n", "  v15:i32 = add nsw v8, v3\n")
}

#[test]
fn widen_makes_a_counter_of_64_bits_of_an_increment_that_does_not_wrap() {
    let m = lsr_in(&records_nsw(), DataLayout::LP64);
    for name in ["sum", "sum5"] {
        let f = m.function(name).unwrap();
        // No extension at each turn, no counter of 32 bits.
        let insts = &f.block(Block(2)).insts;
        assert!(!insts.iter().any(|&v| matches!(f.inst(v), Inst::Cast(CastOp::Sext, _))), "{f}");
        assert!(!insts.iter().any(|&v| f.ty(v) == Some(Type::I32)), "{f}");
    }
    // Widened alone, the counter is an `i64` compared with the extension of
    // its bound, made before the loop.
    let mut f = parse::module(&records_nsw()).unwrap().function("sum").unwrap().clone();
    assert!(widen::run(&mut f));
    verify::function(&f).unwrap_or_else(|e| panic!("{e}\n{f}"));
    let text = f.to_string();
    assert!(text.contains(":i64 = add nsw ") && text.contains(":i64 = phi [b1: "), "{text}");
    // On 32-bit pointers, nothing is widened.
    let m = lsr_in(&records_nsw(), DataLayout::ILP32);
    let f = m.function("sum").unwrap();
    assert!(
        f.blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|&v| f.ty(v) == Some(Type::I32) && matches!(f.inst(v), Inst::Phi(_))),
        "{f}"
    );
}

#[test]
fn widen_keeps_the_variable_of_a_debugger_on_the_wide_counter() {
    let text = records_nsw();
    let widened = |text: &str| {
        let mut f = parse::module(text).unwrap().function("sum").unwrap().clone();
        assert!(widen::run(&mut f));
        verify::function(&f).unwrap_or_else(|e| panic!("{e}\n{f}"));
        f
    };
    let with = widened(&text);
    let marks: Vec<DebugValue> =
        with.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| debug_mark(&with, v)).collect();
    let [DebugValue::Value(counter), DebugValue::Value(_)] = marks[..] else { panic!("{marks:?}: {with}") };
    assert!(matches!(with.inst(counter), Inst::Phi(_)) && with.ty(counter) == Some(Type::I64), "{with}");
    // The code is the same without the marks.
    let without = widened(&text.replace("  debug 0, v8\n", "").replace("  debug 1, v13\n", ""));
    let code = |f: &ryvex_ir::Function| f.blocks.iter().map(|b| b.insts.len()).sum::<usize>();
    assert_eq!(code(&with), code(&without) + 2, "{with}\n{without}");
}

/// What a mark for a debugger says; none for another instruction.
fn debug_mark(f: &ryvex_ir::Function, v: ryvex_ir::Value) -> Option<DebugValue> {
    if let Inst::Debug(_, what) = f.inst(v) { Some(*what) } else { None }
}

#[test]
fn widen_leaves_a_counter_that_may_wrap() {
    let mut f = parse::module(RECORDS).unwrap().function("sum").unwrap().clone();
    assert!(!widen::run(&mut f), "{f}");
}

#[test]
fn widen_extends_by_zext_what_promises_nuw() {
    // An unsigned counter, `for (unsigned i = 0; i != n; i++) s += a[i]`,
    // its increment `nuw`, read through `zext`, and its value after the
    // loop read narrow.
    let text = "fn @sum(ptr, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i64 = iconst 0
  v5:i64 = iconst 3
  v6:i64 = bitcast v0
  v7:i8 = icmp ne v2, v1
  br v7, b1, b3
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v2], [b2: v15]
  v9:i64 = phi [b1: v4], [b2: v14]
  v10:i64 = zext v8
  v11:i64 = shl v10, v5
  v12:i64 = add v6, v11
  v13:ptr = bitcast v12
  v16:i64 = load v13
  v14:i64 = add v9, v16
  v15:i32 = add nuw v8, v3
  v17:i8 = icmp ne v15, v1
  br v17, b2, b3
b3:
  v18:i64 = phi [b0: v4], [b2: v14]
  v19:i32 = phi [b0: v2], [b2: v15]
  v20:i64 = zext v19
  v21:i64 = add v18, v20
  ret v21
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 21
  store v1, v0
  v2:i64 = iconst 300
  store v2, v0+8
  v3:i64 = iconst 4000
  store v3, v0+16
  v4:i32 = iconst 3
  v5:i64 = call @sum(v0, v4)
  ret v5
}
";
    let m = apply(text, widen::run);
    let f = m.function("sum").unwrap();
    let insts = &f.block(Block(2)).insts;
    assert!(!insts.iter().any(|&v| matches!(f.inst(v), Inst::Cast(CastOp::Zext, _))), "{f}");
    assert!(f.to_string().contains(":i64 = add nuw ") && f.to_string().contains("icmp ne v"), "{f}");
}

#[test]
fn widen_truncates_before_every_reader_of_a_block_after_the_loop() {
    // `int i = 0; if (n) { for (i = 0; i != n; i++) s += a[i]; s += a[i & 3];
    // } return s + i;` (a program `ryvex fuzz --against llvm` found, seed
    // 1360): b4 reads the counter, and gives it to a phi. The truncation at
    // its end, for the phi met first, came after what b4 itself reads.
    let text = "fn @sum(ptr, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i64 = iconst 0
  v5:i64 = iconst 3
  v6:i64 = bitcast v0
  v7:i8 = icmp ne v2, v1
  br v7, b1, b3
b1:
  jump b2
b2:
  v8:i32 = phi [b1: v2], [b2: v15]
  v9:i64 = phi [b1: v4], [b2: v14]
  v10:i64 = sext v8
  v11:i64 = shl v10, v5
  v12:i64 = add v6, v11
  v13:ptr = bitcast v12
  v16:i64 = load v13
  v14:i64 = add v9, v16
  v15:i32 = add nsw v8, v3
  v17:i8 = icmp ne v15, v1
  br v17, b2, b4
b3:
  v18:i64 = phi [b0: v4], [b4: v27]
  v19:i32 = phi [b0: v2], [b4: v15]
  v20:i64 = sext v19
  v21:i64 = add v18, v20
  ret v21
b4:
  v22:i32 = and v15, v3
  v23:i64 = zext v22
  v24:i64 = shl v23, v5
  v25:i64 = add v6, v24
  v26:ptr = bitcast v25
  v28:i64 = load v26
  v27:i64 = add v14, v28
  jump b3
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 21
  store v1, v0
  v2:i64 = iconst 300
  store v2, v0+8
  v3:i64 = iconst 4000
  store v3, v0+16
  v4:i32 = iconst 3
  v5:i64 = call @sum(v0, v4)
  ret v5
}
";
    let m = apply(text, widen::run);
    let f = m.function("sum").unwrap();
    assert!(f.to_string().contains(":i64 = add nsw "), "{f}");
    let m = lsr_in(text, DataLayout::LP64);
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 4321 + 300 + 3);
}

/// The instructions of `f` that extend, or truncate, an integer in a block
/// that a loop has.
fn casts_in_loops(f: &Function) -> Vec<Value> {
    let cfg = ryvex_ir::analysis::Cfg::new(f);
    let all = ryvex_ir::analysis::loops(&cfg, &ryvex_ir::analysis::DomTree::new(&cfg));
    let cast = |v: &Value| matches!(f.inst(*v), Inst::Cast(CastOp::Sext | CastOp::Zext | CastOp::Trunc, _));
    let inside = |b: Block| all.iter().any(|l| l.contains(b));
    f.block_ids().filter(|&b| inside(b)).flat_map(|b| &f.block(b).insts).copied().filter(cast).collect()
}

#[test]
fn widen_truncates_after_all_the_phis_of_the_header() {
    // `s += a[p] + a[q]; g += p; q = p; p = i;`: the counters of the turn
    // before and of the one before it are phis too, and the first is read
    // narrow.
    let text = "fn @f(ptr, i32) -> i64 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 1
  v3:i32 = iconst 2
  v4:i32 = iconst 3
  v5:i64 = iconst 0
  v6:i64 = iconst 3
  v7:i64 = bitcast v0
  v8:i32 = iconst 0
  jump b1
b1:
  v10:i32 = phi [b0: v4], [b1: v26]
  v11:i32 = phi [b0: v2], [b1: v10]
  v12:i32 = phi [b0: v3], [b1: v11]
  v13:i64 = phi [b0: v5], [b1: v23]
  v14:i32 = phi [b0: v8], [b1: v24]
  v15:i64 = sext v11
  v16:i64 = shl v15, v6
  v17:i64 = add v7, v16
  v18:ptr = bitcast v17
  v19:i64 = load v18
  v20:i64 = sext v12
  v21:i64 = mul v20, v19
  v23:i64 = add v13, v21
  v24:i32 = add v14, v11
  v25:i32 = xor v12, v24
  v26:i32 = add nsw v10, v2
  v27:i8 = icmp slt v26, v1
  br v27, b1, b2
b2:
  v28:i32 = add v24, v25
  v29:i64 = sext v28
  v30:i64 = add v23, v29
  ret v30
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 21
  store v1, v0+8
  store v1, v0+16
  v2:i64 = iconst 300
  store v2, v0+24
  store v1, v0+32
  v3:i32 = iconst 7
  v4:i64 = call @f(v0, v3)
  ret v4
}
";
    let m = apply(text, widen::run);
    let f = m.function("f").unwrap();
    assert!(f.to_string().contains(":i64 = add nsw "), "{f}");
    lsr_in(text, DataLayout::LP64);
}

#[test]
fn widen_splits_the_edge_between_two_loops_that_share_a_counter() {
    // `do s += i * 8; while (++i < n); do s += i * i; while (++i < m);`:
    // the way out of the first loop is the way into the second.
    let text = "fn @f(i32, i32) -> i64 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  v5:i64 = iconst 8
  jump b1
b1:
  v10:i32 = phi [b0: v2], [b1: v15]
  v11:i64 = phi [b0: v3], [b1: v14]
  v12:i64 = sext v10
  v13:i64 = mul v12, v5
  v14:i64 = add v11, v13
  v15:i32 = add nsw v10, v4
  v16:i8 = icmp slt v15, v0
  br v16, b1, b2
b2:
  v20:i32 = phi [b1: v15], [b2: v25]
  v21:i64 = phi [b1: v14], [b2: v24]
  v22:i64 = sext v20
  v23:i64 = mul v22, v22
  v24:i64 = add v21, v23
  v25:i32 = add nsw v20, v4
  v26:i8 = icmp slt v25, v1
  br v26, b2, b3
b3:
  v30:i64 = sext v25
  v31:i64 = add v24, v30
  ret v31
}

export fn @main() -> i64 {
b0:
  v0:i32 = iconst 3
  v1:i32 = iconst 9
  v2:i64 = call @f(v0, v1)
  ret v2
}
";
    let m = apply(text, widen::run);
    let f = m.function("f").unwrap();
    // Both, the second on what the first left: the loops extend nothing.
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Add, .., w) if w.nsw())), 2, "{f}");
    assert!(casts_in_loops(f).is_empty(), "{f}");
    lsr_in(text, DataLayout::LP64);
}

#[test]
fn widen_starts_a_loop_from_the_wide_counter_of_the_one_around() {
    // `for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) s += i * j;`: `j`
    // starts from a value that the first round makes wide, the second round
    // widens `j`.
    let text = "fn @f(i32) -> i64 {
b0:
  v0:i32 = param 0
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  jump b1
b1:
  v10:i32 = phi [b0: v2], [b3: v14]
  v11:i64 = phi [b0: v3], [b3: v30]
  v12:i64 = sext v10
  v14:i32 = add nsw v10, v4
  v15:i8 = icmp slt v14, v0
  br v15, b2, b3
b2:
  v20:i32 = phi [b1: v14], [b2: v25]
  v21:i64 = phi [b1: v11], [b2: v24]
  v22:i64 = sext v20
  v23:i64 = mul v22, v12
  v24:i64 = add v21, v23
  v25:i32 = add nsw v20, v4
  v26:i8 = icmp slt v25, v0
  br v26, b2, b3
b3:
  v30:i64 = phi [b1: v11], [b2: v24]
  v31:i8 = icmp slt v14, v0
  br v31, b1, b4
b4:
  ret v30
}

export fn @main() -> i64 {
b0:
  v0:i32 = iconst 6
  v1:i64 = call @f(v0)
  ret v1
}
";
    let m = apply(text, widen::run);
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Add, .., w) if w.nsw())), 2, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Cast(CastOp::Sext, _))), 1, "that of the bound\n{f}");
    lsr_in(text, DataLayout::LP64);
}

#[test]
fn widen_makes_nothing_before_a_landing_pad() {
    // `try { for (; i < n; i++) { call(i); s += a[i]; } } catch (...) { s +=
    // i ^ 1000; }`: the landing block reads the counter narrow.
    let text = "fn @may_throw(i32) noinline {
b0:
  v0:i32 = param 0
  ret
}

fn @f(ptr, i32) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  v5:i64 = iconst 3
  v6:i64 = bitcast v0
  jump b1
b1:
  v10:i32 = phi [b0: v2], [b2: v16]
  v11:i64 = phi [b0: v3], [b2: v15]
  call @may_throw(v10)
  invoke b2, b4
b2:
  v12:i64 = sext v10
  v13:i64 = shl v12, v5
  v18:i64 = add v6, v13
  v19:ptr = bitcast v18
  v14:i64 = load v19
  v15:i64 = add v11, v14
  v16:i32 = add nsw v10, v4
  v17:i8 = icmp slt v16, v1
  br v17, b1, b3
b3:
  ret v15
b4:
  v20:ptr = landingpad catch null
  v21:i32 = result v20, 1
  v22:i32 = xor v10, v21
  v23:i64 = sext v22
  v24:i64 = add v11, v23
  ret v24
}

export fn @main() -> i64 personality @__gxx_personality_v0 {
b0:
  v0:ptr = slot 64, 8
  v1:i64 = iconst 21
  store v1, v0
  v2:i64 = iconst 300
  store v2, v0+8
  v3:i32 = iconst 2
  v4:i64 = call @f(v0, v3)
  ret v4
}
";
    let m = apply(text, widen::run);
    let f = m.function("f").unwrap();
    assert!(f.is_landing(Block(4)) && matches!(f.inst(f.block(Block(4)).insts[1]), Inst::Result(_, 1)), "{f}");
    assert!(f.to_string().contains(":i64 = add nsw "), "{f}");
    lsr_in(text, DataLayout::LP64);
}

#[test]
fn widen_puts_nothing_after_the_call_of_an_invoke() {
    // A phi after the loop reads the counter from a block that ends with a
    // call that may unwind; and, the loop entered from two blocks, its bound
    // is the second result of such a call.
    let text = "fn @may_throw() -> i32 {
b0:
  v0:i32 = iconst 1
  ret v0
}

fn @after(i32, i32) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  v5:i32 = iconst 5
  jump b1
b1:
  v10:i32 = phi [b0: v2], [b1: v14]
  v11:i64 = phi [b0: v3], [b1: v13]
  v12:i64 = sext v10
  v13:i64 = add v11, v12
  v14:i32 = add nsw v10, v4
  v15:i8 = icmp slt v14, v0
  br v15, b1, b2
b2:
  br v1, b3, b4
b3:
  v16:i32 = call @may_throw()
  invoke b4, b5
b4:
  v17:i32 = phi [b2: v5], [b3: v14]
  v18:i64 = zext v17
  v19:i64 = add v13, v18
  ret v19
b5:
  v20:ptr = landingpad cleanup
  resume v20
}

fn @bound(i32) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i32 = param 0
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  v5:i32 = call @other(v0)
  v6:i32 = result v5, 1
  invoke b1, b5
b1:
  br v0, b2, b3
b2:
  jump b3
b3:
  v10:i32 = phi [b1: v2], [b2: v2], [b3: v14]
  v11:i64 = phi [b1: v3], [b2: v3], [b3: v13]
  v12:i64 = sext v10
  v13:i64 = add v11, v12
  v14:i32 = add nsw v10, v4
  v15:i8 = icmp slt v14, v6
  br v15, b3, b4
b4:
  ret v13
b5:
  v20:ptr = landingpad cleanup
  resume v20
}

fn @results(i32) -> i64 {
b0:
  v0:i32 = param 0
  v2:i32 = iconst 0
  v3:i64 = iconst 0
  v4:i32 = iconst 1
  v5:i32 = call @other(v0)
  v6:i32 = result v5, 1
  v7:i32 = result v5, 2
  br v0, b1, b2
b1:
  jump b2
b2:
  v10:i32 = phi [b0: v5], [b1: v5], [b2: v14]
  v11:i64 = phi [b0: v3], [b1: v3], [b2: v13]
  v12:i64 = sext v10
  v13:i64 = add v11, v12
  v14:i32 = add nsw v10, v4
  v15:i8 = icmp slt v14, v6
  br v15, b2, b3
b3:
  v16:i64 = zext v7
  v17:i64 = add v13, v16
  ret v17
}

export fn @main() -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i32 = iconst 7
  v1:i64 = call @after(v0, v0)
  ret v1
}
";
    let m = apply(text, widen::run);
    for name in ["after", "bound", "results"] {
        let f = m.function(name).unwrap();
        assert!(f.to_string().contains(":i64 = add nsw "), "{f}");
        assert!(casts_in_loops(f).is_empty(), "{f}");
    }
}

#[test]
fn widen_extends_a_counter_that_another_loop_widens_the_other_way() {
    // The loop inside, of an unsigned counter, starts from `i + 1` of the
    // signed one around it, and is entered from two blocks.
    let text = "fn @f(i32, i32, i32, ptr) -> i64 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v6:ptr = param 3
  v3:i32 = iconst 0
  v4:i64 = iconst 0
  v5:i32 = iconst 1
  jump b1
b1:
  v10:i32 = phi [b0: v3], [b4: v14]
  v11:i64 = phi [b0: v4], [b4: v24]
  v12:i64 = sext v10
  v13:i64 = add v11, v12
  v14:i32 = add nsw v10, v5
  v15:i8 = icmp ne v2, v3
  br v15, b3, b2
b2:
  store v13, v6
  jump b3
b3:
  v20:i32 = phi [b1: v14], [b2: v14], [b3: v25]
  v21:i64 = phi [b1: v13], [b2: v13], [b3: v24]
  v22:i64 = zext v20
  v23:i64 = mul v22, v22
  v24:i64 = add v21, v23
  v25:i32 = add nuw v20, v5
  v26:i8 = icmp ult v25, v1
  br v26, b3, b4
b4:
  v30:i8 = icmp slt v14, v0
  br v30, b1, b5
b5:
  ret v24
}

export fn @main() -> i64 {
b0:
  v0:i32 = iconst 4
  v1:i32 = iconst 7
  v2:i32 = iconst 0
  v3:ptr = slot 8, 8
  v4:i64 = call @f(v0, v1, v2, v3)
  ret v4
}
";
    let m = apply(text, widen::run);
    let f = m.function("f").unwrap();
    assert!(f.to_string().contains(":i64 = add nsw ") && f.to_string().contains(":i64 = add nuw "), "{f}");
    lsr_in(text, DataLayout::LP64);
}

#[test]
fn lsr_leaves_short_copies_beside_an_index_that_stays() {
    // The copy at the end of a merge, `while (i < h) tmp[k++] = a[i++];`,
    // outside any loop: a turn or two at each call. A pointer for `a + i`
    // saves an extension at each turn but costs its start and its end at
    // each entry, `k` stays beside it and `a` is read after the loop:
    // nothing changes.
    let text = "fn @copy(ptr, ptr, i32, i32, i32) -> i32 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i32 = param 2
  v3:i32 = param 3
  v4:i32 = param 4
  v5:i32 = iconst 1
  v6:i64 = iconst 2
  v7:i64 = bitcast v0
  v8:i64 = bitcast v1
  v9:i8 = icmp slt v2, v3
  br v9, b1, b3
b1:
  jump b2
b2:
  v10:i32 = phi [b1: v2], [b2: v20]
  v11:i32 = phi [b1: v4], [b2: v21]
  v12:i64 = sext v10
  v13:i64 = shl v12, v6
  v14:i64 = add v7, v13
  v15:ptr = bitcast v14
  v16:i32 = load v15
  v17:i64 = sext v11
  v18:i64 = shl v17, v6
  v19:i64 = add v8, v18
  v22:ptr = bitcast v19
  store v16, v22
  v20:i32 = add v10, v5
  v21:i32 = add v11, v5
  v23:i8 = icmp slt v20, v3
  br v23, b2, b3
b3:
  v24:i32 = phi [b0: v4], [b2: v21]
  v26:ptr = bitcast v7
  v27:i32 = load v26
  v28:i32 = add v24, v27
  ret v28
}

export fn @main() -> i32 {
b0:
  v0:ptr = slot 64, 8
  v1:ptr = slot 64, 8
  v2:i32 = iconst 7
  store v2, v0+4
  v3:i32 = iconst 9
  store v3, v0+8
  v4:i32 = iconst 1
  v5:i32 = iconst 3
  v6:i32 = iconst 2
  v7:i32 = call @copy(v0, v1, v4, v5, v6)
  v8:i32 = load v1+8
  v9:i32 = load v1+12
  v10:i32 = add v7, v8
  v11:i32 = add v10, v9
  ret v11
}
";
    let m = lsr_in(text, DataLayout::LP64);
    let f = m.function("copy").unwrap();
    assert!(
        !f.block(Block(2)).insts.iter().any(|&v| f.ty(v) == Some(Type::Ptr) && matches!(f.inst(v), Inst::Phi(_))),
        "{f}"
    );
}

/// `find` returns the index of the first 0 after the first element (C's
/// `while (a[++i] != 0);` of an `int i`), which the loop reads on its way
/// out; `skip` the first index from `i` whose element is not below `p`
/// (`while (a[i] < p) i++;`, rotated: the guard loads `a[i]` before the
/// first turn). `@main` runs both on [5, 4, 3, 0, 9].
const SCANS: &str = "fn @find(ptr) -> i32 {
b0:
  v0:ptr = param 0
  v2:i32 = iconst 0
  v3:i32 = iconst 1
  v4:i64 = iconst 4
  v5:i64 = bitcast v0
  v16:i32 = load v0 typed i32
  v17:i8 = icmp eq v16, v2
  br v17, b2, b1
b1:
  v7:i32 = phi [b0: v2], [b1: v8]
  v8:i32 = add nsw v7, v3
  v9:i64 = sext v8
  v10:i64 = mul v9, v4
  v11:i64 = add v5, v10
  v12:ptr = bitcast v11
  v13:i32 = load v12 typed i32
  v14:i8 = icmp ne v13, v2
  br v14, b1, b2
b2:
  v15:i32 = phi [b0: v2], [b1: v8]
  ret v15
}

fn @skip(ptr, i32, i32) -> i32 {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i64 = sext v1
  v4:i64 = iconst 2
  v5:i64 = shl v3, v4
  v6:i64 = bitcast v0
  v7:i64 = add v6, v5
  v8:ptr = bitcast v7
  v9:i32 = load v8 typed i32
  v10:i8 = icmp slt v9, v2
  v11:i32 = iconst 1
  br v10, b1, b2
b1:
  v12:i32 = phi [b0: v1], [b1: v13]
  v13:i32 = add nsw v12, v11
  v14:i64 = sext v13
  v15:i64 = shl v14, v4
  v16:i64 = add v6, v15
  v17:ptr = bitcast v16
  v18:i32 = load v17 typed i32
  v19:i8 = icmp slt v18, v2
  br v19, b1, b2
b2:
  v20:i32 = phi [b0: v1], [b1: v13]
  ret v20
}

export fn @main() -> i32 {
b0:
  v0:ptr = slot 20, 4
  v1:i32 = iconst 5
  store v1, v0 typed i32
  v2:i32 = iconst 4
  store v2, v0+4 typed i32
  v3:i32 = iconst 3
  store v3, v0+8 typed i32
  v4:i32 = iconst 0
  store v4, v0+12 typed i32
  v5:i32 = iconst 9
  store v5, v0+16 typed i32
  v6:i32 = call @find(v0)
  v7:i32 = iconst 1
  v8:i32 = call @skip(v0, v7, v1)
  v9:i32 = iconst 10
  v10:i32 = mul v6, v9
  v11:i32 = add v10, v8
  ret v11
}
";

/// What the layout of 64-bit little-endian pointers is on RISC-V 64, whose
/// accesses take a base and a constant alone.
const OFFSET64: DataLayout = DataLayout::LP64.with_addressing(Addressing::Offset);

#[test]
fn widen_truncates_on_the_way_out_what_a_phi_after_the_loop_reads() {
    // `i + 1` is read narrow after the loop: its truncation is on the edge
    // out (a block of its own, the latch branching), not at each turn.
    for layout in [DataLayout::LP64, OFFSET64] {
        let m = lsr_in(SCANS, layout);
        for name in ["find", "skip"] {
            let f = m.function(name).unwrap();
            let is_trunc = |v: &Value| matches!(f.inst(*v), Inst::Cast(CastOp::Trunc, _));
            assert!(!f.block(Block(1)).insts.iter().any(is_trunc), "{f}");
            let out = f.block_ids().find(|&b| f.block(b).insts.iter().any(is_trunc)).expect("a truncation");
            assert_eq!(f.block(out).term, Term::Jump(Block(2)), "{f}");
            assert_eq!(f.block(out).insts.len(), 1, "{f}");
        }
    }
}

#[test]
fn lsr_advances_pointers_where_the_accesses_take_no_index() {
    // The counter stays (read after the loop). With a scaled index in the
    // operands of the load (x86, AArch64), the address costs nothing and
    // stays; on RISC-V it costs a shift and an addition at each turn, which
    // a pointer that advances saves for a register more.
    let m = lsr_in(SCANS, DataLayout::LP64);
    let f = m.function("find").unwrap();
    assert_eq!(loop_shape(f, 1), (1, true), "the counter, the index scaled\n{f}");
    let m = lsr_in(SCANS, OFFSET64);
    for name in ["find", "skip"] {
        let f = m.function(name).unwrap();
        assert_eq!(loop_shape(f, 1), (2, false), "the counter and the pointer\n{f}");
        assert!(
            f.block(Block(1)).insts.iter().any(|&v| f.ty(v) == Some(Type::Ptr) && matches!(f.inst(v), Inst::Phi(_))),
            "{f}"
        );
    }
    // The pointer of `skip` starts at the address its guard loads, plus 4:
    // the address of `a[i + 1]` is not computed again.
    let f = m.function("skip").unwrap();
    let starts_from_guard =
        f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Bin(BinOp::Add, Value(8), _, _)));
    assert!(starts_from_guard, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::Shl, ..))), 1, "the guard's alone\n{f}");
}

// --- pointers of 32 bits ---

/// What a program gives does not change with the level where pointers have
/// 32 bits: an integer of 64 bits made a pointer and back loses its upper
/// half, and an address is never negative.
#[test]
fn pointers_of_32_bits_at_each_level() {
    let round_trip = "fn @through(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:ptr = bitcast v0
  v2:i64 = bitcast v1
  ret v2
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 21474836487
  v1:i64 = call @through(v0)
  ret v1
}";
    let high_address = "fn @below(i8) -> i64 noinline {
b0:
  v0:i8 = param 0
  v1:ptr = iconst 2415919104
  v2:ptr = iconst 2415919105
  v3:ptr = select v0, v1, v2
  v4:ptr = iconst 4096
  v5:i8 = icmp slt v3, v4
  v6:i64 = zext v5
  ret v6
}
export fn @main() -> i64 {
b0:
  v0:i8 = iconst 1
  v1:i64 = call @below(v0)
  ret v1
}";
    for (text, want) in [(round_trip, 7), (high_address, 0)] {
        for level in [Level::O0, Level::O1, Level::O2] {
            let mut m = parse::module(text).unwrap();
            ryvex_opt::optimize_for(&mut m, level, DataLayout::ILP32);
            let got = interp::run_in(DataLayout::ILP32, &m, "main", &[], FUEL).unwrap().code;
            assert_eq!(got, want, "{level:?}\n{m}");
        }
    }
}

/// A function whose floats are computed as written (`strictfp`) comes out
/// of the whole pipeline as it went in, at every level: a constant
/// division is not computed, two equal ones are not merged, one nothing
/// reads stays. It is inlined nowhere, even marked `alwaysinline`, and
/// nothing is inlined in it. The text and the binary form keep the mark.
#[test]
fn a_function_of_strict_floats_is_left_as_it_is() {
    let strict = "fn @strict(f64) -> f64 alwaysinline strictfp {
b0:
  v0:f64 = param 0
  v1:f64 = fconst 1.0
  v2:f64 = fconst 3.0
  v3:f64 = fdiv v1, v2
  v4:i32 = call @fegetround()
  v5:f64 = fdiv v1, v2
  v6:f64 = fdiv v0, v2
  v7:f64 = call @plain(v5)
  ret v7
}
";
    let text = format!(
        "{strict}
fn @plain(f64) -> f64 alwaysinline {{
b0:
  v0:f64 = param 0
  v1:f64 = fadd v0, v0
  ret v1
}}

export fn @main() -> f64 {{
b0:
  v0:f64 = fconst 2.0
  v1:f64 = call @strict(v0)
  v2:f64 = call @plain(v1)
  ret v2
}}
"
    );
    for level in [Level::O1, Level::O2] {
        let mut m = parse::module(&text).unwrap();
        optimize(&mut m, level);
        let kept = m.functions.iter().find(|f| f.name == "strict").expect("called").to_string();
        assert_eq!(kept.trim(), strict.trim(), "{level:?}");
        let main = m.functions.iter().find(|f| f.name == "main").unwrap();
        assert_eq!(count(main, |i| matches!(i, Inst::Call(name, ..) if name == "strict")), 1, "{m}");
        assert_eq!(count(main, |i| matches!(i, Inst::Call(name, ..) if name == "plain")), 0, "{m}");
        let f = parse::module(&m.to_string()).unwrap().functions.remove(0);
        assert!(f.strict_float);
        assert_eq!(ryvex_ir::binary::read(&ryvex_ir::binary::function(&f)).unwrap(), f);
    }
}

/// A block that only declares variables before a loop is skipped: their scope
/// is still open in the loop, whose way back is in it. Where the other way
/// comes from elsewhere, nothing says that it is in the scope.
#[test]
fn a_scope_opened_before_a_loop_is_open_in_it() {
    let text = |back: &str, other: &str, end: &str| {
        format!(
            "export fn @f(i32) -> i32 {{
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  br v0, b1, {other}
b1:
  debug 3, declared
  debug 3, v1
  jump b2
b2:
  v5:i32 = phi [b1: v1]{back}
  v6:i32 = call @g(v5)
  br v6, b2, b3
b3:
  ret v0
{end}}}
fn @g(i32) -> i32 noinline {{
b0:
  v0:i32 = param 0
  ret v0
}}
"
        )
    };
    let marks = |text: &str| -> Vec<DebugValue> {
        let m = apply_module(text, |m| {
            m.functions.iter_mut().filter(|f| !f.blocks.is_empty()).fold(false, |c, f| simplify_cfg::run(f) | c)
        });
        let f = m.function("f").unwrap();
        let marks = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
            Inst::Debug(_, what) => Some(*what),
            _ => None,
        });
        marks.collect()
    };
    assert_eq!(marks(&text(", [b2: v6]", "b3", "")), [DebugValue::Declared]);
    assert_eq!(
        marks(&text(", [b2: v6], [b4: v0]", "b4", "b4:\n  v10:i32 = call @g(v0)\n  jump b2\n")),
        [DebugValue::Unknown]
    );
}

// --- thread_jumps ---

/// Runs `passes` on `@f`, checks that it gives the same for `args`, and gives
/// it with the steps both took.
fn ran_as_before(text: &str, passes: &[fn(&mut Function) -> bool], args: &[u64]) -> (Module, u64, u64) {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut after = before.clone();
    for pass in passes {
        pass(&mut after.functions[0]);
        verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    }
    let (mut was, mut is) = (0, 0);
    for &x in args {
        let [a, b] = [&before, &after].map(|m| interp::run(m, "f", &[x], FUEL).unwrap());
        assert_eq!(a.code, b.code, "of {x:#x}:\n{before}\n{after}");
        (was, is) = (was + a.steps, is + b.steps);
    }
    (after, was, is)
}

/// The number of blocks that end by a branch on a condition.
fn branches(f: &Function) -> usize {
    f.blocks.iter().filter(|b| matches!(b.term, Term::Br(..))).count()
}

/// `n = c ? long(x) : 0; if (n > best) best = n + 1; return best + n;`: the
/// way of the 0 goes past the test, and the values read after it are those
/// of each way.
#[test]
fn a_jump_goes_through_a_test_its_way_decides() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = and v0, v1
  v3:i64 = iconst 0
  v4:i64 = iconst 40
  br v2, b1, b2
b1:
  v5:i64 = mul v0, v0
  jump b3
b2:
  jump b3
b3:
  v6:i64 = phi [b1: v5], [b2: v3]
  v7:i64 = add v6, v0
  v8:i8 = icmp ugt v6, v4
  br v8, b4, b5
b4:
  v9:i64 = add v6, v1
  jump b5
b5:
  v10:i64 = phi [b3: v4], [b4: v9]
  v11:i64 = add v10, v7
  ret v11
}
";
    let (m, was, is) = ran_as_before(
        text,
        &[ryvex_opt::thread_jumps::run, ryvex_opt::fold::run, ryvex_opt::dce::run, simplify_cfg::run],
        &[0, 1, 2, 3, 7, 8, 9, 1 << 40],
    );
    // The four even numbers run neither the comparison nor its branch, nor
    // the jump to them.
    assert!(is + 3 * 4 <= was, "{is} steps, {was} before\n{m}");
    // Nothing decides the way of the product: one comparison is left.
    assert_eq!(count(&m.functions[0], |i| matches!(i, Inst::Icmp(..))), 1, "{m}");
    assert!(!ryvex_opt::thread_jumps::run(&mut m.functions[0].clone()), "{m}");
}

/// `if (c) x += 3; y = x * 5; if (c) y ^= x;`: the second test goes as the
/// first one did, on both ways.
#[test]
fn a_jump_goes_through_the_test_it_went_through_before() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 6
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  v3:i64 = iconst 3
  v4:i64 = add v0, v3
  jump b2
b2:
  v5:i64 = phi [b0: v0], [b1: v4]
  v6:i64 = iconst 5
  v7:i64 = mul v5, v6
  br v2, b3, b4
b3:
  v8:i64 = xor v7, v5
  jump b4
b4:
  v9:i64 = phi [b2: v7], [b3: v8]
  v10:i64 = add v9, v5
  ret v10
}
";
    let (m, ..) = ran_as_before(text, &[ryvex_opt::thread_jumps::run, simplify_cfg::run], &[0, 5, 6, 7, !0]);
    assert_eq!(branches(&m.functions[0]), 1, "{m}");
}

/// The test at the head of a loop is not gone through: the loop keeps one
/// head. A block that calls is not written twice.
#[test]
fn heads_of_loops_and_calls_are_not_gone_through() {
    let head = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 5
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b2: v5]
  v4:i8 = icmp ult v3, v2
  br v4, b2, b3
b2:
  v6:i64 = iconst 1
  v5:i64 = add v3, v6
  jump b1
b3:
  ret v3
}
";
    let call = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  br v0, b1, b2
b1:
  jump b2
b2:
  v2:i64 = phi [b0: v1], [b1: v0]
  v3:i64 = call @f(v1)
  br v2, b3, b4
b3:
  ret v3
b4:
  ret v1
}
";
    for text in [head, call] {
        let mut m = parse::module(text).unwrap();
        assert!(!ryvex_opt::thread_jumps::run(&mut m.functions[0]), "{m}");
    }
}

/// `while (n != 0 && m != 0) {...}; return n + m`: the counters are read
/// where the two ways out meet, and the loop is rotated all the same: a turn
/// ends with a test, not with a jump to the first one.
#[test]
fn a_loop_of_two_tests_whose_counters_are_read_after_it_is_rotated() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 20
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b3: v8]
  v5:i64 = phi [b0: v2], [b3: v9]
  v6:i64 = phi [b0: v1], [b3: v10]
  br v4, b2, b4
b2:
  br v5, b3, b4
b3:
  v7:i64 = sub v4, v3
  v8:i64 = and v4, v7
  v9:i64 = sub v5, v3
  v10:i64 = add v6, v4
  jump b1
b4:
  v11:i64 = phi [b1: v6], [b2: v4]
  v12:i64 = mul v11, v4
  v13:i64 = add v12, v5
  v14:i64 = xor v13, v6
  ret v14
}
";
    let (m, ..) = ran_as_before(text, &[rotate::run, simplify_cfg::run], &[0, 1, 0xff, 0xffff_ffff, !0]);
    // The guard, the test in the loop and the one at its end.
    assert_eq!(branches(&m.functions[0]), 3, "{m}");
}

// --- constload, the tables of labels ---

/// An interpreter with labels as values: each of its instructions reads the
/// number of the next label in a table of 8 entries, by three bits of the
/// program, and goes to the `switch`.
fn interpreter(table: &str, index: &str) -> String {
    format!(
        "{table}
export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 7
  v2:i64 = iconst 3
  v3:ptr = addr @next
  v4:i64 = bitcast v3
  v5:i64 = iconst 0
  v6:i64 = {index} v0, v1
  v7:i64 = shl v6, v2
  v8:i64 = add v4, v7
  v9:ptr = bitcast v8
  v10:ptr = load v9
  jump b1
b1:
  v11:i64 = phi [b0: v0], [b2: v20], [b3: v20], [b4: v20], [b5: v20]
  v12:i64 = phi [b0: v5], [b2: v30], [b3: v31], [b4: v32], [b5: v33]
  v13:ptr = phi [b0: v10], [b2: v25], [b3: v25], [b4: v25], [b5: v25]
  v14:i64 = bitcast v13
  v20:i64 = lshr v11, v2
  v21:i64 = {index} v20, v1
  v22:i64 = shl v21, v2
  v23:i64 = add v22, v4
  v24:ptr = bitcast v23
  v25:ptr = load v24
  switch v14, [1: b2, 2: b3, 3: b4, 4: b5, 0: b6], b7
b2:
  v30:i64 = add v12, v11
  jump b1
b3:
  v31:i64 = xor v12, v20
  jump b1
b4:
  v32:i64 = mul v12, v11
  jump b1
b5:
  v33:i64 = sub v11, v12
  jump b1
b6:
  ret v12
b7:
  v34:i64 = phi [b1: v12]
  v35:i64 = add v34, v1
  ret v35
}}
"
    )
}

#[test]
fn a_switch_on_what_a_table_holds_reads_the_index() {
    let entries = |n: &[u8]| -> String { n.iter().map(|k| format!("\\x0{k}{}", "\\x00".repeat(7))).collect() };
    let table = |kind: &str, n: &[u8]| format!("{kind} @next align 8 = \"{}\"\n", entries(n));
    let full = table("data", &[0, 1, 2, 3, 4, 7, 1, 2]);
    let switched = |m: &Module| {
        let f = &m.functions[0];
        let (x, cases) = f.blocks.iter().find_map(|b| match &b.term {
            Term::Switch(x, cases, _) => Some((*x, cases.iter().map(|c| (c.0, c.1.0)).collect::<Vec<_>>())),
            _ => None,
        })?;
        let Inst::Phi(incoming) = f.inst(x) else { return None };
        incoming.iter().all(|e| matches!(f.inst(e.1), Inst::Bin(BinOp::And, ..))).then_some(cases)
    };
    let run_on = |text: &str| {
        let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let mut after = before.clone();
        constload::run(&mut after);
        verify::module(&after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
        (before, after)
    };
    let (before, after) = run_on(&interpreter(&full, "and"));
    assert_eq!(switched(&after), Some(vec![(0, 6), (1, 2), (2, 3), (3, 4), (4, 5), (6, 2), (7, 3)]), "{after}");
    // The programs end by a 0, or by the number of no label.
    for x in [0, 1, 0o1234, 0o4321, 0o6712, 0o54321, 0o1_2346_7123, 5, 0o51] {
        let [a, b] = [&before, &after].map(|m| interp::run(m, "f", &[x], FUEL).unwrap().code);
        assert_eq!(a, b, "of {x:#o}:\n{after}");
    }
    // A table that ends before the last index: what no program reads goes to
    // the block of no label.
    let (_, after) = run_on(&interpreter(&table("data", &[0, 1, 2, 3, 4]), "and"));
    assert_eq!(switched(&after), Some(vec![(0, 6), (1, 2), (2, 3), (3, 4), (4, 5)]), "{after}");
    // Zeros after the bytes are entries as well.
    let zeros = format!("{} zeroes 24\n", table("data", &[0, 1, 2, 3, 4]).trim_end());
    let (_, after) = run_on(&interpreter(&zeros, "and"));
    let ends = vec![(0, 6), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 6), (7, 6)];
    assert_eq!(switched(&after), Some(ends), "{after}");
    // Not when the program may write the table, when another module may give
    // it, when the index may be anything (`i << 3` is then the place of more
    // than one `i`), nor when an entry is an address.
    let address = format!("{} {{8: @f}}\n", full.trim_end());
    for (table, index) in
        [(table("data mut", &[0, 1, 2, 3, 4, 7, 1, 2]), "and"), (full.clone(), "or"), (address, "and")]
    {
        let (_, after) = run_on(&interpreter(&table, index));
        assert_eq!(switched(&after), None, "{after}");
        assert!(after.to_string().contains("switch v14"), "{after}");
    }
}

// --- inline, the functions of cycles of calls ---

/// The release of a reference is inlined where it is called, even if the
/// function that frees the object releases others: that one is large, and
/// stays. Two small functions that call each other stay too.
#[test]
fn inline_takes_the_small_functions_of_a_cycle_that_has_a_large_one() {
    let mut text = String::from(
        "data mut @freed align 8 = zeroes 8
fn @release(ptr) {
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  v2:i64 = iconst 1
  v3:i64 = sub v1, v2
  store v3, v0
  br v3, b2, b1
b1:
  call @free(v0)
  jump b2
b2:
  ret
}
fn @free(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = addr @freed
  v2:i64 = load v1
",
    );
    for k in 0..40 {
        let last = if k == 0 { 2 } else { 99 + k };
        text += &format!("  v{}:i64 = mul v{last}, v{last}\n", 100 + k);
    }
    text += "  v3:i64 = iconst 3
  v4:i64 = mul v2, v3
  v5:i64 = iconst 1
  v6:i64 = xor v139, v5
  v7:i64 = or v6, v4
  store v7, v1
  v8:ptr = load v0+8
  br v8, b1, b2
b1:
  call @release(v8)
  jump b2
b2:
  ret
}
fn @even(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  br v0, b1, b2
b1:
  v2:i64 = sub v0, v1
  v3:i64 = call @odd(v2)
  ret v3
b2:
  ret v1
}
fn @odd(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  br v0, b1, b2
b1:
  v2:i64 = sub v0, v1
  v3:i64 = call @even(v2)
  ret v3
b2:
  ret v0
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:ptr = slot 16, 8
  v2:ptr = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 2
  store v4, v0
  store v2, v0+8
  store v3, v1
  store v0, v1+8
  call @release(v0)
  call @release(v1)
  v5:ptr = addr @freed
  v6:i64 = load v5
  v7:i64 = iconst 7
  v8:i64 = call @even(v7)
  v9:i64 = add v6, v8
  ret v9
}
";
    let before = parse::module(&text).unwrap();
    let mut m = before.clone();
    assert!(inline::run(&mut m));
    check_same(&before, &m);
    let calls = |f: &Function, name: &str| count(f, |i| matches!(i, Inst::Call(n, ..) if n == name));
    for f in &m.functions {
        assert_eq!(calls(f, "release"), 0, "{f}");
    }
    assert_eq!(calls(main_of(&m), "free"), 2, "{m}");
    assert_eq!(calls(m.function("even").unwrap(), "odd"), 1, "{m}");
    assert_eq!(calls(m.function("odd").unwrap(), "even"), 1, "{m}");
    assert_eq!(calls(main_of(&m), "even"), 1, "{m}");
}

// --- addresses ---

/// `t[i + 1] = 77; t[i - 1] = i; return t[i + 1] ^ t[(i + 1) - 2] ...`: the
/// constants go to the offsets, and one address serves them all; not that of
/// a sum that is read elsewhere too, whose address is made of it, nor that of
/// an `int` that may wrap before it is extended.
#[test]
fn addresses_leave_their_constants_to_the_offsets() {
    let text = |wrap: &str, last: &str| {
        format!(
            "export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 256, 8
  v2:i64 = bitcast v1
  v3:i32 = trunc v0
  v4:i32 = iconst 1
  v5:i32 = add{wrap} v3, v4
  v6:i64 = sext v5
  v7:i64 = iconst 3
  v8:i64 = shl v6, v7
  v9:i64 = add v2, v8
  v10:ptr = bitcast v9
  store v0, v10+16
  v12:i32 = sub{wrap} v3, v4
  v13:i64 = sext v12
  v14:i64 = iconst 8
  v15:i64 = mul v13, v14
  v16:i64 = add v2, v15
  v17:ptr = bitcast v16
  store v7, v17+16
  v19:i64 = shl v0, v7
  v20:i64 = add v2, v19
  v21:ptr = bitcast v20
  v22:i64 = load v21+24
  v23:i64 = load v21+8
  v24:i64 = sub v22, v23
  v25:i64 = {last}
  v26:i64 = add v24, v25
  ret v26
}}
"
        )
    };
    let of = |wrap: &str, last: &str| {
        let (m, ..) = ran_as_before(&text(wrap, last), &[addresses::run], &[1, 2, 7, 28]);
        let f = &m.functions[0];
        let mut stored = vec![];
        for &v in &f.blocks[0].insts {
            if let Inst::Store(_, _, off) = *f.inst(v) {
                stored.push(off);
            }
        }
        (stored, count(f, |_| true))
    };
    // Two sums of `int` less, one extension, and the constant 1.
    let whole = parse::module(&text(" nsw", "copy v0")).unwrap();
    let all = count(&whole.functions[0], |_| true);
    assert_eq!(of(" nsw", "copy v0"), (vec![24, 8], all - 4));
    assert_eq!(of("", "copy v0"), (vec![16, 16], all));
    // `i + 1` is read by the program too: only `i - 1` moves.
    assert_eq!(of(" nsw", "zext v5"), (vec![16, 8], all - 1));
    // What the address makes of `i` is there for the other: both move.
    assert_eq!(of(" nsw", "zext v12").0, [24, 16]);
    // Pointers of 32 bits are left alone.
    let mut narrow = whole.clone();
    let passes = function_passes_for(DataLayout::ILP32);
    let (_, run) = passes.into_iter().find(|p| p.0 == "addresses").unwrap();
    assert!(!run(&mut narrow.functions[0]));
}

/// Of accesses in several blocks, each keeps its own sum, which it computes
/// itself where nothing else reads it; an extension serves them all.
#[test]
fn addresses_share_what_no_access_computes_itself() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 256, 8
  v2:i64 = bitcast v1
  v3:i32 = trunc v0
  v4:i32 = iconst 1
  v5:i64 = iconst 3
  v6:i32 = add nsw v3, v4
  v7:i64 = sext v6
  v8:i64 = shl v7, v5
  v9:i64 = add v2, v8
  v10:ptr = bitcast v9
  store v0, v10
  br v0, b1, b2
b1:
  v11:i32 = iconst 2
  v12:i32 = add nsw v3, v11
  v13:i64 = sext v12
  v14:i64 = shl v13, v5
  v15:i64 = add v2, v14
  v16:ptr = bitcast v15
  store v5, v16
  v17:i64 = load v16-8
  ret v17
b2:
  ret v5
}
";
    let (m, ..) = ran_as_before(text, &[addresses::run], &[0, 1, 5, 28]);
    let f = &m.functions[0];
    let count = |b: usize, pick: fn(&Inst) -> bool| f.blocks[b].insts.iter().filter(|&&v| pick(f.inst(v))).count();
    let sext = |i: &Inst| matches!(i, Inst::Cast(CastOp::Sext, _));
    let sums = |i: &Inst| matches!(i, Inst::Bin(BinOp::Add, ..));
    assert_eq!((count(0, sext), count(1, sext)), (1, 0), "{m}");
    assert_eq!((count(0, sums), count(1, sums)), (1, 1), "{m}");
}

// --- sink ---

/// The block that computes what `pred` takes, in `f`; none, or more than
/// one, as many.
fn blocks_of(f: &Function, pred: impl Fn(&Inst) -> bool) -> Vec<u32> {
    let has = |b: &Block| f.block(*b).insts.iter().filter(|&&v| pred(f.inst(v))).count();
    f.block_ids().flat_map(|b| vec![b.0; has(&b)]).collect()
}

/// What one side of a branch alone reads is computed there, with what it is
/// made of; a load, a division and what the branch reads stay.
#[test]
fn sink_computes_on_the_way_that_reads() {
    let text = |marks: &str| {
        format!(
            "export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  store v0, v1
  v2:i64 = iconst 5
  v3:i64 = mul v0, v2
  v4:i64 = xor v3, v0
  v5:i64 = load v1
  v6:i64 = udiv v0, v2
  v7:i64 = sub v0, v2
{marks}  br v7, b1, b2
b1:
  store v2, v1
  ret v0
b2:
  v8:i64 = add v4, v5
  v9:i64 = add v8, v6
  ret v9
}}
"
        )
    };
    let (m, ..) = ran_as_before(&text(""), &[sink::run], &[0, 4, 5, 6, !0]);
    let f = &m.functions[0];
    for (op, block) in [(BinOp::Mul, 2), (BinOp::Xor, 2), (BinOp::UDiv, 0), (BinOp::Sub, 0)] {
        assert_eq!(blocks_of(f, |i| matches!(i, Inst::Bin(o, ..) if *o == op)), [block], "{op:?}\n{m}");
    }
    assert_eq!(blocks_of(f, |i| matches!(i, Inst::Load(..))), [0], "{m}");
    assert!(!sink::run(&mut m.functions[0].clone()), "{m}");
    // The marks for a debugger change nothing of it: the variable is not
    // known where its value is not computed.
    let (marked, ..) = ran_as_before(&text("  debug 0, v4\n"), &[sink::run], &[0, 5]);
    let f = &marked.functions[0];
    assert_eq!(blocks_of(f, |i| matches!(i, Inst::Bin(BinOp::Xor, ..))), [2], "{marked}");
    assert_eq!(blocks_of(f, |i| matches!(i, Inst::Debug(_, DebugValue::Unknown))), [0], "{marked}");
}

/// What a loop reads for one case of a `switch` out of many is computed in
/// that case; what each turn reads stays before the loop.
#[test]
fn sink_leaves_what_a_loop_reads_at_each_turn() {
    let mut cases = String::new();
    let mut blocks = String::new();
    let mut ways = String::from("[b0: v0], [b2: v20], [b3: v21]");
    let mut turns = String::from("[b0: v5], [b2: v10], [b3: v10]");
    for k in 4..64 {
        cases += &format!(", {k}: b{k}");
        blocks += &format!("b{k}:\n  v{}:i64 = add v6, v1\n  jump b1\n", 100 + k);
        ways += &format!(", [b{k}: v{}]", 100 + k);
        turns += &format!(", [b{k}: v10]");
    }
    let text = format!(
        "export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 6
  v2:i64 = mul v0, v1
  v3:i64 = xor v0, v1
  v4:i64 = iconst 63
  v5:i64 = iconst 1
  jump b1
b1:
  v6:i64 = phi {ways}
  v9:i64 = phi {turns}
  v10:i64 = add v9, v5
  v7:i64 = or v6, v3
  v11:i64 = and v7, v4
  v12:i8 = icmp ult v9, v4
  v13:i64 = iconst 0
  v8:i64 = select v12, v11, v13
  switch v8, [2: b2, 3: b3{cases}], b64
b2:
  v20:i64 = add v6, v2
  jump b1
b3:
  v21:i64 = sub v6, v2
  jump b1
{blocks}b64:
  ret v7
}}
"
    );
    let (m, ..) = ran_as_before(&text, &[sink::run], &[0, 25, 63, 0x159]);
    let f = &m.functions[0];
    assert_eq!(blocks_of(f, |i| matches!(i, Inst::Bin(BinOp::Mul, ..))), [2, 3], "{m}");
    assert_eq!(blocks_of(f, |i| matches!(i, Inst::Bin(BinOp::Xor, ..))), [0], "{m}");
}

/// The discriminant of an `Option` that is made of whether a pointer is
/// null: the switch on one of two numbers is a branch.
#[test]
fn a_switch_on_one_of_two_numbers_is_a_branch() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 3
  v2:i8 = icmp ult v0, v1
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v5:i64 = select v2, v3, v4
  switch v5, [0: b1, 1: b2], b3
b1:
  v6:i64 = iconst 11
  ret v6
b2:
  ret v0
b3:
  v7:i64 = iconst 13
  ret v7
}
";
    let (m, ..) = ran_as_before(text, &[simplify_cfg::run], &[0, 2, 3, 4, !0]);
    let f = &m.functions[0];
    assert_eq!((branches(f), f.blocks.len()), (1, 3), "{m}");
    // One of the numbers goes to the others.
    let other = text.replace("iconst 1\n", "iconst 7\n");
    ran_as_before(&other, &[simplify_cfg::run], &[0, 2, 3, 4, !0]);
}

/// `x == 5 ? x : y` is `x == 5 ? 5 : y`, and `x != 5 ? y : x` too.
#[test]
fn what_is_equal_to_a_constant_is_the_constant() {
    for (cond, select) in [("eq", "v0, v2"), ("ne", "v2, v0")] {
        let text = format!(
            "export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 5
  v2:i64 = iconst 9
  v3:i8 = icmp {cond} v0, v1
  v4:i64 = select v3, {select}
  ret v4
}}
"
        );
        let (m, ..) = ran_as_before(&text, &[fold::run, dce::run], &[0, 5, 9]);
        let read = |i: &Inst| matches!(i, Inst::Select(_, a, b) if *a == Value(0) || *b == Value(0));
        assert_eq!(count(&m.functions[0], read), 0, "{m}");
    }
}

/// The addresses that are not null: a parameter that says so, a slot, and
/// what is further in the same object, at each turn of a loop.
#[test]
fn tests_of_null_that_cannot_be() {
    let text = "export fn @f(nonnull ptr, i64, ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:ptr = param 2
  v3:ptr = iconst 8
  v4:ptr = iconst 0
  v5:ptr = bitcast v1
  v6:ptr = add nuw v0, v5
  jump b1
b1:
  v7:ptr = phi [b0: v0], [b2: v8]
  v9:i8 = icmp eq v7, v4
  br v9, b3, b2
b2:
  v8:ptr = add nuw v7, v3
  v10:i8 = icmp eq v8, v6
  br v10, b3, b1
b3:
  v11:i64 = bitcast v7
  ret v11
}
";
    // The branches left, but that of the end of the loop.
    let nulls = |text: &str| {
        let m = apply(text, fold::run);
        branches(&apply(&m.to_string(), simplify_cfg::run).functions[0]) - 1
    };
    assert_eq!(nulls(text), 0);
    // Nothing says it.
    assert_eq!(nulls(&text.replace("nonnull ", "")), 1);
    assert_eq!(nulls(&text.replace("v8:ptr = add nuw", "v8:ptr = add")), 1);
    assert_eq!(nulls(&text.replace("[b0: v0]", "[b0: v2]")), 1);
    // A branch on the pointer itself.
    let direct = text.replace("br v9, b3, b2", "br v7, b2, b3");
    let m = apply(&direct, simplify_cfg::run);
    assert_eq!(branches(&m.functions[0]), 1, "{m}");
}

// --- promote ---

/// `*p += v[i]` for the numbers of `v`, with `extra` in the loop, and what
/// the loop reads after.
fn accumulate(params: &str, extra: &str) -> String {
    format!(
        "fn @g({params}) {{
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = param 2
  v3:ptr = iconst 8
  jump b1
b1:
  v4:ptr = phi [b0: v1], [b2: v5]
  v6:i64 = load v4
  v7:i64 = load v0
  v8:i64 = add v7, v6
{extra}
  store v8, v0
  jump b2
b2:
  v5:ptr = add v4, v3
  v9:i8 = icmp ne v5, v2
  br v9, b1, b3
b3:
  ret
}}
fn @h(ptr) {{
b0:
  ret
}}
export fn @main() -> i64 {{
b0:
  v0:ptr = slot 24, 8
  v1:i64 = iconst 5
  store v1, v0
  store v1, v0+8
  store v1, v0+16
  v2:ptr = iconst 8
  v3:ptr = add v0, v2
  v4:ptr = add v3, v2
  v5:ptr = add v4, v2
  call @g(v0, v3, v5)
  call @g(v0, v0, v5)
  v6:i64 = load v0
  ret v6
}}
"
    )
}

/// The loads and the stores of the loop of `@g`.
fn accesses_of_loop(m: &Module) -> (usize, usize) {
    let f = m.function("g").unwrap();
    let cfg = analysis::Cfg::new(f);
    let dom = analysis::DomTree::new(&cfg);
    let l = analysis::loops(&cfg, &dom);
    let of = |pred: fn(&Inst) -> bool| {
        l[0].blocks.iter().flat_map(|&b| &f.block(b).insts).filter(|&&v| pred(f.inst(v))).count()
    };
    (of(|i| matches!(i, Inst::Load(..))), of(|i| matches!(i, Inst::Store(..))))
}

#[test]
fn what_a_loop_writes_at_each_turn_stays_in_a_register() {
    let alone = "noalias ptr, ptr, ptr";
    // The second call gives the same address twice: only without `noalias`.
    let main = |text: String| text.replace("  call @g(v0, v0, v5)\n", "");
    let m = apply(&main(accumulate(alone, "")), promote::run);
    assert_eq!(accesses_of_loop(&m), (1, 0), "{m}");
    // The way out writes it.
    let stores = |f: &Function| count(f, |i| matches!(i, Inst::Store(..)));
    assert_eq!(stores(m.function("g").unwrap()), 1, "{m}");
    assert!(!promote::run(&mut m.function("g").unwrap().clone()), "{m}");
    // The numbers read may be those written.
    let m = apply(&accumulate("ptr, ptr, ptr", ""), promote::run);
    assert_eq!(accesses_of_loop(&m), (2, 1), "{m}");
    // Something reads the memory during the loop, or may stop the program
    // there.
    for extra in ["  call @h(v0)", "  call @h(v1)", "  v10:i64 = sdiv v8, v6"] {
        let m = apply(&main(accumulate(alone, extra)), promote::run);
        assert_eq!(accesses_of_loop(&m), (2, 1), "{extra}\n{m}");
    }
    // Two accesses that meet, of other bytes.
    let m = apply(&main(accumulate(alone, "  v10:i32 = load v0+4")), promote::run);
    assert_eq!(accesses_of_loop(&m), (3, 1), "{m}");
}

/// A loop that may leave without having written writes nothing after either,
/// and one that may not read at first is not made to.
#[test]
fn a_loop_that_may_not_write_keeps_its_stores() {
    let text = "fn @g(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v3:i64 = iconst 0
  jump b1
b1:
  v4:i64 = phi [b0: v3], [b2: v5]
  v5:i64 = add v4, v2
  v6:i8 = icmp slt v4, v1
  br v6, b2, b3
b2:
  store v4, v0
  jump b1
b3:
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 77
  store v1, v0
  v2:i64 = iconst 0
  call @g(v0, v2)
  v3:i64 = load v0
  v4:ptr = iconst 0
  call @g(v4, v2)
  ret v3
}
";
    let m = apply(text, promote::run);
    assert_eq!(accesses_of_loop(&m), (0, 1), "{m}");
    // Two ways out after the store: each has its own, and the block that the
    // first shares with another way is given one before it.
    let text = "fn @g(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v3:i64 = iconst 40
  br v1, b1, b4
b1:
  v4:i64 = phi [b0: v1], [b2: v5]
  store v4, v0
  v5:i64 = add v4, v2
  v6:i8 = icmp eq v5, v3
  br v6, b4, b2
b2:
  v7:i64 = iconst 7
  v8:i64 = urem v5, v7
  br v8, b1, b3
b3:
  ret
b4:
  v9:i64 = phi [b0: v2], [b1: v5]
  store v9, v0+8
  ret
}
export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 77
  store v1, v0
  store v1, v0+8
  call @g(v0, v1)
  v2:i64 = load v0
  v3:i64 = load v0+8
  v4:i64 = shl v2, v5
  v6:i64 = add v4, v3
  v7:i64 = iconst 0
  call @g(v0, v7)
  v8:i64 = load v0
  v9:i64 = load v0+8
  v10:i64 = iconst 36
  call @g(v0, v10)
  v11:i64 = load v0
  v12:i64 = load v0+8
  v13:i64 = add v6, v8
  v14:i64 = mul v13, v9
  v15:i64 = add v14, v11
  v16:i64 = add v15, v12
  ret v16
}
";
    let text = text.replace("  v4:i64 = shl v2, v5\n", "  v5:i64 = iconst 3\n  v4:i64 = shl v2, v5\n");
    let m = apply(&text, promote::run);
    assert_eq!(accesses_of_loop(&m), (0, 0), "{m}");
}

/// A switch on the number that each way has just given, as the variant of an
/// `Option` of Rust, and one on what a switch before it was on.
#[test]
fn a_jump_goes_through_a_switch_its_way_decides() {
    let text = "export fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 5
  switch v0, [0: b1, 1: b2, 2: b3], b4
b1:
  jump b5
b2:
  v4:i64 = mul v0, v3
  jump b5
b3:
  jump b5
b4:
  jump b5
b5:
  v5:i64 = phi [b1: v1], [b2: v2], [b3: v0], [b4: v0]
  v6:i64 = phi [b1: v3], [b2: v4], [b3: v3], [b4: v2]
  switch v5, [0: b6, 1: b7, 2: b8], b9
b6:
  v7:i64 = add v6, v3
  ret v7
b7:
  v8:i64 = xor v6, v3
  ret v8
b8:
  v9:i64 = shl v6, v3
  ret v9
b9:
  v10:i64 = sub v6, v5
  ret v10
}
";
    let (m, ..) = ran_as_before(text, &[ryvex_opt::thread_jumps::run, simplify_cfg::run], &[0, 1, 2, 3, 4, !0]);
    let f = &m.functions[0];
    // Only the others are still to be told apart.
    let last = f.blocks.iter().filter(|b| matches!(b.term, Term::Switch(..))).count();
    assert_eq!(last, 2, "{m}");
    let joined = f.block_ids().filter(|&b| matches!(f.block(b).term, Term::Switch(..))).nth(1).unwrap();
    assert_eq!(analysis::Cfg::new(f).live_preds(joined).len(), 1, "{m}");
}

/// The mask of the bytes below 0 of a vector copied through a slot: the copy
/// is one access and the slot goes, and the mask reads the vector itself. The
/// signs of the bytes of lanes of 16 bits are not those of the vector.
#[test]
fn the_mask_of_a_vector_reads_the_vector() {
    let text = |lanes: &str| {
        format!(
            "export fn @f(i64) -> i32 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 16, 16
  v2:ptr = slot 16, 16
  v3:i64 = iconst -8268899246231552238
  v4:i64 = mul v0, v3
  store v3, v1
  store v4, v1+8
  v5:i64 = iconst 16
  v6:ptr = call @memcpy(v2, v1, v5)
  v7:{lanes} = load v2
  v8:{lanes} = vconst [{}]
  v9:{lanes} = vicmp slt v7, v8
  v10:{lanes} = vicmp slt v9, v8
  v11:i32 = asm \"pmovmskb %1, %k0\" [out i32 r, in x v10]
  ret v11
}}
",
            vec!["0"; if lanes == "i8x16" { 16 } else { 8 }].join(", ")
        )
    };
    let passes: [fn(&mut Function) -> bool; 5] = [memops::run, sroa::run, mem2reg::run, fold::run, dce::run];
    for (lanes, compared) in [("i8x16", 0), ("i16x8", 1)] {
        let (m, ..) = ran_as_before(&text(lanes), &passes, &[0, 1, 3, 0x1234_5678_9abc_def1, !0]);
        let f = &m.functions[0];
        assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 0, "{m}");
        assert_eq!(count(f, |i| matches!(i, Inst::Slot { .. })), 1, "{m}");
        assert_eq!(count(f, |i| matches!(i, Inst::VIcmp(..))), compared, "{m}");
    }
}

/// Differences that share a term, equalities of sums, choices between
/// constants, at each width: what stays, and that the numbers are the same.
#[test]
fn fold_differences_and_choices() {
    // The lines after `v0`, the parameter, `v1`, another number, and the
    // constants v2 = 1, v3 = 0, v4 = 5; the instructions left, all made of
    // them, at most.
    let cases = [
        ("v9:T = add v0, v1\n  v10:T = sub v9, v0", 0),
        ("v9:T = add v1, v0\n  v10:T = sub v9, v0", 0),
        ("v9:T = sub v0, v1\n  v10:T = sub v9, v0", 1),
        ("v9:T = add v0, v1\n  v10:T = sub v0, v9", 1),
        ("v9:T = add v1, v0\n  v10:T = sub v0, v9", 1),
        ("v9:T = sub v0, v1\n  v10:T = sub v0, v9", 0),
        ("v9:T = sub v0, v1\n  v10:T = add v9, v1", 0),
        ("v9:T = sub v0, v1\n  v10:T = add v1, v9", 0),
        ("v9:T = add v0, v4\n  v10:T = sub v9, v0", 0),
        ("v8:T = add v0, v4\n  v9:T = sub v0, v2\n  v10:T = sub v9, v8", 0),
        ("v7:T = mul v0, v1\n  v8:T = sub v1, v7\n  v9:T = sub v1, v0\n  v10:T = sub v8, v9", 2),
        ("v7:T = mul v0, v1\n  v8:T = sub v7, v1\n  v9:T = sub v0, v1\n  v10:T = sub v8, v9", 2),
        ("v7:T = mul v0, v1\n  v8:T = add v7, v1\n  v9:T = add v0, v1\n  v10:T = sub v8, v9", 2),
        ("v7:T = mul v0, v1\n  v8:T = add v7, v1\n  v9:T = add v1, v0\n  v10:T = sub v8, v9", 2),
        ("v7:T = mul v0, v1\n  v8:T = add v1, v7\n  v9:T = add v1, v0\n  v10:T = sub v8, v9", 2),
        ("v7:T = mul v0, v1\n  v8:T = add v1, v7\n  v9:T = add v0, v1\n  v10:T = sub v8, v9", 2),
        ("v8:T = add v0, v4\n  v9:i8 = icmp eq v8, v3\n  v10:T = zext v9", 2),
        ("v8:T = sub v0, v4\n  v9:i8 = icmp ne v8, v2\n  v10:T = zext v9", 2),
        ("v8:T = sub v0, v1\n  v9:i8 = icmp eq v8, v3\n  v10:T = zext v9", 2),
        // The variant of an `Option` of Rust: whether it is 1.
        (
            "v5:T = add v0, v2\n  v6:i8 = icmp eq v5, v3\n  v7:T = select v6, v5, v2\n  v8:i8 = icmp eq v7, v2
  v10:T = zext v8",
            2,
        ),
        ("v5:i8 = icmp ult v0, v1\n  v7:T = select v5, v4, v2\n  v8:i8 = icmp ult v7, v4\n  v10:T = zext v8", 2),
        ("v5:i8 = icmp ult v0, v1\n  v7:T = select v5, v4, v2\n  v8:i8 = icmp ne v7, v3\n  v10:T = zext v8", 0),
        ("v5:i8 = icmp ult v0, v1\n  v7:T = select v5, v4, v2\n  v8:i8 = icmp ugt v7, v4\n  v10:T = zext v8", 0),
    ];
    let folds: Vec<fn(&mut Function) -> bool> = vec![fold::run, dce::run, fold::run, dce::run, fold::run, dce::run];
    for t in ["i16", "i32", "i64"] {
        for y in ["0", "1", "5", "-1", "-7", "123"] {
            for (body, left) in &cases {
                let text = format!(
                    "export fn @f({t}) -> {t} {{\nb0:\n  v0:{t} = param 0\n  v1:{t} = iconst {y}\n  v2:{t} = iconst 1
  v3:{t} = iconst 0\n  v4:{t} = iconst 5\n  {}\n  ret v10\n}}\n",
                    body.replace(":T", &format!(":{t}"))
                );
                let mask = parse::module(&text).unwrap().functions[0].ty(Value(0)).unwrap().mask();
                let numbers = [0, 1, 2, 4, 5, 6, 7, 122, 123, 124, !0, !1, !4, !5, !6, 1 << 15, 1 << 31, 1 << 63];
                let (m, ..) = ran_as_before(&text, &folds, &numbers.map(|x: u64| x & mask));
                let n = count(&m.functions[0], |i| !matches!(i, Inst::Iconst(_) | Inst::Param(_)));
                assert!(n <= *left, "{n} instructions, not {left}:\n{text}\n{m}");
            }
        }
    }
}

/// The distance of two addresses of one object.
#[test]
fn fold_a_distance_of_addresses() {
    let m = folded(
        "  v0:ptr = slot 16, 8
  v1:ptr = iconst 3
  v2:ptr = iconst 9
  v3:ptr = add v0, v1
  v4:ptr = add v3, v2
  v5:i64 = bitcast v4
  v6:i64 = bitcast v3
  v7:i64 = sub v5, v6
  ret v7",
        "i64",
    );
    let f = main_of(&m);
    let Term::Ret(Some(r)) = f.block(Block(0)).term else { panic!() };
    assert_eq!(f.inst(r), &Inst::Iconst(9), "{f}");
}

/// A function marked `alwaysinline` that calls one of its callers is inlined
/// in all of them: the cycle keeps the caller, which then calls itself. Two
/// so marked that call each other stay.
#[test]
fn inline_takes_the_marked_functions_of_a_cycle_that_has_others() {
    let text = "fn @work(i64, i64) -> i64 alwaysinline {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v3:i64 = mul v0, v0
  v4:i64 = add v3, v1
  br v1, b1, b2
b1:
  v5:i64 = lshr v0, v2
  br v5, b3, b2
b2:
  ret v4
b3:
  v6:i64 = call @other(v5)
  v7:i64 = add v6, v4
  ret v7
}
fn @other(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 7
  v2:i64 = call @work(v0, v1)
  ret v2
}
fn @ping(i64) -> i64 alwaysinline {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  br v0, b1, b2
b1:
  v2:i64 = sub v0, v1
  v3:i64 = call @pong(v2)
  ret v3
b2:
  ret v1
}
fn @pong(i64) -> i64 alwaysinline {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  br v0, b1, b2
b1:
  v2:i64 = sub v0, v1
  v3:i64 = call @ping(v2)
  ret v3
b2:
  ret v0
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 100
  v1:i64 = iconst 0
  v2:i64 = call @work(v0, v1)
  v3:i64 = call @other(v0)
  v4:i64 = call @ping(v0)
  v5:i64 = add v2, v3
  v6:i64 = add v5, v4
  ret v6
}
";
    for pass in [inline::run as fn(&mut Module) -> bool, inline::run_always] {
        let m = apply_module(text, pass);
        let calls = |name: &str| {
            let of = |f: &Function| count(f, |i| matches!(i, Inst::Call(n, ..) if n == name));
            m.functions.iter().map(of).sum::<usize>()
        };
        assert_eq!(calls("work"), 0, "{m}");
        assert!(calls("ping") > 0 && calls("pong") > 0, "{m}");
    }
}

/// `if (p[1] == p[1 - d]) return p + 1;`: the loads have the 1 as their
/// offset, and the sum is made where it is returned. Where the block reads
/// the sum otherwise (it stores it), or where the offset would be too far,
/// nothing changes.
#[test]
fn sink_leaves_the_offset_of_an_address_to_its_accesses() {
    let text = |by: u64, more: &str| {
        format!(
            "export fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:ptr = slot 8192, 8
  v2:ptr = slot 8, 8
  v3:i64 = iconst 77
  store v3, v1+40
  store v3, v1+24
  v4:i64 = bitcast v1
  v5:i64 = iconst 3
  v6:i64 = shl v0, v5
  v7:i64 = add v4, v6
  v8:i64 = iconst {by}
  v9:i64 = add v7, v8
  v10:ptr = bitcast v9
  v11:i64 = load v10
  v12:i64 = iconst -16
  v13:i64 = mul v12, v0
  v14:i64 = add v9, v13
  v15:ptr = bitcast v14
  v16:i64 = load v15
  store v11, v15+8
{more}  v17:i64 = xor v11, v16
  v18:i64 = load v2
  v19:i64 = add v17, v18
  br v19, b1, b2
b1:
  ret v19
b2:
  v20:i64 = sub v9, v4
  ret v20
}}
"
        )
    };
    let of = |by: u64, more: &str| {
        let (m, ..) = ran_as_before(&text(by, more), &[sink::run], &[1, 2, 3]);
        let mut offsets = vec![];
        for &v in &m.functions[0].blocks[0].insts {
            if let Inst::Load(_, off) = *m.functions[0].inst(v) {
                offsets.push(off);
            }
        }
        let adds = blocks_of(&m.functions[0], |i| matches!(i, Inst::Bin(BinOp::Add, ..)));
        (offsets, adds.iter().filter(|&&b| b == 2).count())
    };
    assert_eq!(of(32, ""), (vec![32, 32, 0], 1));
    assert_eq!(of(4096, ""), (vec![0, 0, 0], 0));
    assert_eq!(of(32, "  store v9, v2\n"), (vec![0, 0, 0], 0));
    // The marks for a debugger change nothing of it.
    assert_eq!(of(32, "  debug 0, v14\n"), (vec![32, 32, 0], 1));
}

#[test]
fn fold_shifts_of_fields_of_bits() {
    let text = with_pairs(
        "fn @f(i64, i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i32 = trunc v0
  v3:i32 = iconst 24
  v4:i32 = lshr v2, v3
  v5:i8 = trunc v4
  v6:i8 = iconst 7
  v7:i8 = lshr v5, v6
  v8:i32 = iconst 1
  v9:i32 = shl v2, v8
  v10:i32 = lshr v9, v8
  v11:i32 = iconst 0
  v12:i8 = icmp eq v10, v11
  v13:i64 = zext v12
  v14:i64 = iconst 40
  v15:i64 = ashr v1, v14
  v16:i64 = iconst 30
  v17:i64 = ashr v15, v16
  v18:i64 = add v13, v17
  br v7, b1, b2
b1:
  ret v18
b2:
  v19:i64 = xor v18, v0
  ret v19
}",
        &[(0, 0), (0x8000_0000, 1), (0x7fff_ffff, -1), (0xff00_0000, i64::MIN), (1, 1 << 62), (-1, 77)],
    );
    let m = apply(&text, fold_and_clean);
    let f = m.function("f").unwrap();
    // The sign of the 32 bits, and one shift for what they hold else.
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::LShr, ..))), 0, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(ICond::Slt, ..))), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Bin(BinOp::AShr, ..))), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Iconst(63))), 1, "{f}");
}

#[test]
fn fold_a_number_kept_in_two_widths() {
    // `op = *pc++` and its extension, kept beside it, for a `switch`.
    let text = "extern fixed @putchar
fn @f(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i32 = trunc v0
  v2:i64 = zext v1
  jump b1
b1:
  v3:i32 = phi [b0: v1], [b2: v10], [b3: v13]
  v4:i64 = phi [b0: v2], [b2: v11], [b3: v14]
  v5:i64 = phi [b0: v0], [b2: v9], [b3: v12]
  switch v4, [0: b2, 1: b3, 2: b2, 3: b3], b4
b2:
  v6:i64 = iconst 3
  v7:i64 = mul v5, v6
  v8:i64 = iconst 1
  v9:i64 = add v7, v8
  v10:i32 = trunc v9
  v11:i64 = zext v10
  jump b1
b3:
  v12:i64 = shl v5, v8
  v13:i32 = trunc v12
  v14:i64 = zext v13
  jump b1
b4:
  v15:i64 = zext v3
  v16:i64 = sub v15, v4
  v17:i64 = add v16, v5
  ret v17
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 0
  v1:i64 = call @f(v0)
  v2:i64 = iconst 4294967295
  v3:i64 = call @f(v2)
  v4:i64 = add v1, v3
  ret v4
}
"
    .replace("  v6:i64 = iconst 3\n", "")
    .replace("  v8:i64 = iconst 1\n", "")
    .replace("  v2:i64 = zext v1\n", "  v2:i64 = zext v1\n  v6:i64 = iconst 3\n  v8:i64 = iconst 1\n");
    let m = apply(&text, |f| fold_and_clean(f) | fold_and_clean(f));
    let f = m.function("f").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Phi(_))), 2, "{f}");
    // The switch reads the 32 bits themselves.
    let read = f.blocks.iter().find_map(|b| match b.term {
        Term::Switch(v, ..) => f.ty(v),
        _ => None,
    });
    assert_eq!(read, Some(Type::I32), "{f}");
}

/// The 64 bits of the 32 of a byte: the widest is made from what the other
/// is, after it.
#[test]
fn fold_a_number_kept_in_three_widths() {
    let text = "export fn @main() -> i64 {
b0:
  v0:i8 = iconst 200
  v1:i32 = zext v0
  v2:i64 = zext v1
  v20:i64 = iconst 0
  v21:i64 = iconst 1
  v22:i64 = iconst 5
  v23:i8 = iconst 7
  jump b1
b1:
  v3:i64 = phi [b0: v2], [b2: v12]
  v4:i32 = phi [b0: v1], [b2: v11]
  v5:i8 = phi [b0: v0], [b2: v10]
  v6:i64 = phi [b0: v20], [b2: v9]
  v7:i64 = phi [b0: v20], [b2: v15]
  v8:i8 = icmp ult v6, v22
  br v8, b2, b3
b2:
  v9:i64 = add v6, v21
  v10:i8 = mul v5, v23
  v11:i32 = zext v10
  v12:i64 = zext v11
  v13:i64 = zext v4
  v14:i64 = add v3, v13
  v15:i64 = add v7, v14
  jump b1
b3:
  v16:i64 = urem v7, v2
  ret v16
}
";
    let m = apply(text, |f| fold::run(f) | dce::run(f));
    let f = m.function("main").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Phi(_))), 3, "{f}");
}

#[test]
fn ranges_of_two_tests() {
    let both = |first: &str, second: &str| {
        let text = with_pairs(
            &format!(
                "fn @f(i64, i64) -> i64 noinline {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 21
  v3:i64 = iconst 32
  v4:i8 = icmp {first}
  br v4, b1, b3
b1:
  v5:i8 = icmp {second}
  br v5, b2, b3
b2:
  ret v3
b3:
  v6:i64 = phi [b0: v1], [b1: v1]
  v7:i64 = add v6, v2
  ret v7
}}"
            ),
            &[(20, 1), (21, 2), (32, 3), (33, 4), (-1, 5), (i64::MIN, 6), (25, 7)],
        );
        let m = apply(&text, ryvex_opt::ranges::run);
        count(m.function("f").unwrap(), |i| matches!(i, Inst::Icmp(..)))
    };
    assert_eq!(both("sge v0, v2", "sle v0, v3"), 1);
    assert_eq!(both("ugt v0, v2", "ne v0, v3"), 2);
    assert_eq!(both("ne v0, v2", "slt v0, v3"), 2);
    assert_eq!(both("uge v0, v2", "ult v0, v3"), 1);
    // Of two numbers.
    assert_eq!(both("sge v0, v2", "sle v1, v3"), 2);
}

/// What a debugger is told of a value keeps no pass from what it does.
#[test]
fn marks_for_a_debugger_change_nothing() {
    let text = "fn @f(i32, i64) -> i32 noinline {
b0:
  v0:i32 = param 0
  v1:i64 = param 1
  v2:i64 = sext v0
  v3:i64 = iconst 24
  v4:i64 = mul v2, v3
  debug 1, declared
  debug 1, v4
  v5:i32 = trunc v4
  v6:i64 = iconst 2
  v7:i8 = icmp eq v1, v6
  br v7, b3, b1
b1:
  debug 2, declared
  debug 2, v1
  debug 1, out
  v8:i64 = iconst 3
  v9:i8 = icmp eq v1, v8
  br v9, b3, b2
b2:
  ret v5
b3:
  ret v0
}
export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:i64 = iconst 3
  v2:i32 = call @f(v0, v1)
  v3:i64 = iconst 4
  v4:i32 = call @f(v0, v3)
  v5:i32 = add v2, v4
  ret v5
}
";
    let plain: String = text.lines().filter(|l| !l.trim().starts_with("debug")).map(|l| format!("{l}\n")).collect();
    let passes: fn(&mut Function) -> bool = |f| narrow::run(f) | ryvex_opt::ranges::run(f);
    let numbered = |f: &Function| {
        let mut f = f.clone();
        ryvex_opt::compact::run(&mut f);
        f.to_string()
    };
    let (marked, plain) = (apply(text, passes), apply(&plain, passes));
    let f = marked.function("f").unwrap();
    assert_eq!(numbered(&f.without_debug().0), numbered(plain.function("f").unwrap()));
    assert_eq!(count(f, |i| matches!(i, Inst::Icmp(..))), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Cast(..))), 0, "{f}");
    // The product is gone; what the second test said is left where it goes.
    let marks = |b: usize| f.blocks[b].insts.iter().map(|&v| f.inst(v)).filter(|i| i.is_debug()).count();
    assert!(marks(0) == 2 && f.blocks.len() == 3 && marks(1) + marks(2) >= 3, "{f}");
}
