//! Inline assembly in the IR: its text and binary forms, what the verifier
//! refuses, its place in the fingerprints, and the interpreter.

use ryvex_ir::*;

const ASM: &str = include_str!("asm.ry-ir");

#[test]
fn asm_comes_back_from_both_forms() {
    let m = parse::module(ASM).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    let first = "asm volatile memory \"xaddl %0, %1\\n\\t# %% \\\"%k2\\\"\" [out early i32 r, mem v0+4, in q v1, \
                 in \"rax\" v1, in constant v3, tied 0 v3] clobber [\"rcx\", \"xmm3\"]";
    assert!(text.contains(first), "{text}");
    let ranges = "[in constant (0 to 31) v3, in constant (-128 to -1, symbol, 5 to 12) v3, \
                  in constant (logical 32, move 64) v3, in constant (add, sub) v3]";
    assert!(text.contains(ranges), "{text}");
    assert_eq!(parse::module(&text).unwrap(), m);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    let f = &m.functions[0];
    let bytes = binary::function(f);
    assert_eq!(&binary::read(&bytes).unwrap(), f);
    for cut in 0..bytes.len() {
        assert!(binary::read(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn the_verifier_refuses_bad_statements() {
    let body = |asm: &str| {
        format!("fn @f(ptr, i64) -> i64 {{\nb0:\n  v0:ptr = param 0\n  v1:i64 = param 1\n{asm}\n  ret v1\n}}")
    };
    let check = |asm: &str| verify::function(&parse::function(&body(asm)).unwrap()).map_err(|e| e.message);
    check("  v2:i64 = asm \"\" [out i64 r, out i64 r]\n  v3:i64 = result v2, 1").unwrap();
    for (asm, why) in [
        ("  v2:i32 = asm \"\" [out i64 r]", "not its first output"),
        ("  v2:i64 = asm \"\" [in r v1]", "not its first output"),
        ("  asm \"\" [in r v1]", "not volatile"),
        ("  v2:i64 = asm \"\" [out i64 constant]", "output is a constant"),
        ("  asm volatile \"\" [in constant () v1]", "no constant can be"),
        ("  asm volatile \"\" [in constant (1 to 0) v1]", "no constant can be"),
        ("  asm volatile \"\" [in constant (0 to 1, logical 16) v1]", "no constant can be"),
        ("  v2:i64 = asm \"\" [out i64 r, tied 1 v1]", "no output"),
        ("  v2:i64 = asm \"\" [out i64 r, tied 0 v1, tied 0 v1]", "two operands tied"),
        ("  v2:f64 = asm \"\" [out f64 x, tied 0 v1]", "another kind of registers"),
        ("  asm volatile \"\" [mem v1]", "not a ptr"),
        ("  v2:i64 = asm \"\" [out i64 r, in r v3]\n  v3:i64 = iconst 1", "v3"),
        ("  v2:i64 = asm \"\" [out i64 r]\n  v3:i64 = result v2, 1", "not an output"),
        ("  v2:i64 = asm \"\" [out i64 r, out i64 r]\n  v3:i32 = result v2, 1", "not an output"),
        ("  v2:i64 = asm \"\" [out i64 r, out i64 r]\n  v4:i64 = iconst 1\n  v3:i64 = result v2, 1", "right after"),
        ("  v2:i64 = asm \"\" [out i64 r, out i64 r]\n  v3:i64 = result v2, 1\n  v4:i64 = result v2, 1", "read twice"),
    ] {
        let e = check(asm).expect_err(asm);
        assert!(e.contains(why), "{asm}: {e:?} should say {why:?}");
    }
}

/// Another text, constraint or clobber is another function for the caches.
#[test]
fn the_fingerprint_covers_the_statement() {
    let print = |text: &str| fingerprint::canonical(&parse::module(text).unwrap().functions[0]);
    let whole = print(ASM);
    for (from, to) in [
        ("xaddl", "xaddq"),
        ("clobber [\"rcx\"", "clobber [\"rdx\""),
        ("volatile memory \"x", "volatile \"x"),
        ("volatile memory \"x", "volatile memory anywhere \"x"),
        ("asm intel", "asm"),
        ("out early i32 r", "out i32 r"),
        ("in q v1", "in r v1"),
        ("0 to 31", "0 to 63"),
        ("(-128 to -1, symbol", "(-128 to -1"),
        ("logical 32", "logical 64"),
        ("(add, sub)", "(sub, add)"),
    ] {
        assert!(ASM.contains(from), "{from}");
        let other = ASM.replacen(from, to, 1);
        assert!(print(&other) != whole, "{from}");
        let m = parse::module(&other).unwrap();
        assert_eq!(parse::module(&m.to_string()).unwrap(), m, "{to}");
        assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m, "{to}");
    }
}

#[test]
fn the_interpreter_runs_only_empty_statements() {
    let m = parse::module(ASM).unwrap();
    // 7, the low half of 2^32 + 7, and 2 from 2.5.
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 9);
    let e = interp::run(
        &parse::module(&ASM.replace("volatile memory \"\"", "volatile \"nop\"")).unwrap(),
        "main",
        &[],
        1000,
    );
    let e = e.expect_err("nop").to_string();
    assert!(e.contains("not interpreted") && e.contains("nop"), "{e}");
}

/// The extensions of the processor a function may use, in both forms and in
/// the fingerprint.
#[test]
fn extensions_of_a_function() {
    let text =
        "fn @f(i64) -> i64 align 32 cpu \"sse3,ssse3\" section \".text.fast\" {\nb0:\n  v0:i64 = param 0\n  ret v0\n}";
    let f = parse::function(text).unwrap();
    assert_eq!(f.cpu.as_deref(), Some("sse3,ssse3"));
    assert_eq!(parse::function(&f.to_string()).unwrap(), f);
    assert_eq!(binary::read(&binary::function(&f)).unwrap(), f);
    let mut other = f.clone();
    other.cpu = None;
    assert!(!other.to_string().contains("cpu"));
    assert_eq!(binary::read(&binary::function(&other)).unwrap(), other);
    assert_ne!(fingerprint::canonical(&f), fingerprint::canonical(&other));
}

/// Which statements are operations on values, that the optimizer may move.
#[test]
fn computations() {
    let is = |asm: &str| {
        let body = format!(
            "fn @f(i32x4, i64) -> i64 {{\nb0:\n  v0:i32x4 = param 0\n  v1:i64 = param 1\n  v2:i64 = iconst 3\n  v3:{asm}\n  ret v1\n}}"
        );
        let f = parse::function(&body).unwrap();
        f.insts.iter().any(|i| matches!(&i.inst, Inst::Asm(a) if a.is_computation()))
    };
    assert!(is("i32x4 = asm \"op %1, %0\" [out i32x4 x, in x v0]"));
    assert!(is("i32x4 = asm \"op %1, %0\" [out i32x4 x, in constant v2, tied 0 v0]"));
    assert!(is("i32 = asm \"op %1, %0\" [out i32 r, in x v0]"));
    // Effects, an operand that may be an address, two results, a counter.
    assert!(!is("i32x4 = asm volatile \"op %1, %0\" [out i32x4 x, in x v0]"));
    assert!(!is("i32x4 = asm memory \"op %1, %0\" [out i32x4 x, in x v0]"));
    assert!(!is("i32x4 = asm \"op (%1), %0\" [out i32x4 x, in r v1]"));
    assert!(!is("i32x4 = asm \"op %2, %0, %1\" [out i32x4 x, out i32x4 x, in x v0]"));
    assert!(!is("i64 = asm \"op %0\" [out i64 r]"));
    assert!(!is("i32x4 = asm \"op %1, %0\" [out i32x4 x, in x v0] clobber [\"xmm3\"]"));
}
