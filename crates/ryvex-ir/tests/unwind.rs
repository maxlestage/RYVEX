//! Calls that may unwind: the text, the verifier, the interpreter.

use ryvex_ir::*;

const PROGRAM: &str = include_str!("unwind.ry-ir");

#[test]
fn text_round_trip() {
    let m = parse::module(PROGRAM).unwrap();
    let text = m.to_string();
    for line in [
        "fn @guarded(i64) -> i64 personality @__gxx_personality_v0 {",
        "  invoke b1, b2\n",
        "  v4:ptr = landingpad catch @_ZTIi, catch null\n",
        "  v8:ptr = landingpad cleanup, catch @_ZTId, filter [@_ZTIi, @_ZTId], filter []\n",
        "  v6:i32 = typeid @_ZTIi\n",
        "  resume v8\n",
    ] {
        assert!(text.contains(line), "{line:?} is not in\n{text}");
    }
    let again = parse::module(&text).unwrap();
    assert_eq!(m, again);
    assert_eq!(text, again.to_string());
}

#[test]
fn what_a_function_says_of_its_unwinding() {
    let m = parse::module(PROGRAM).unwrap();
    verify::module(&m).unwrap();
    let f = m.function("guarded").unwrap();
    assert!(f.uses_unwind());
    assert_eq!(f.personality.as_deref(), Some("__gxx_personality_v0"));
    // The types in the order of their first appearance: the number of a
    // type is its position plus one.
    assert_eq!(f.catch_types(), [Some("_ZTIi".to_string()), None, Some("_ZTId".to_string())]);
    assert_eq!(f.invoke_call(Block(0)), Some(Value(1)));
    assert_eq!(f.invoke_call(Block(1)), f.block(Block(1)).insts.last().copied());
    assert_eq!(f.invoke_call(Block(3)), None);
    // One in the convention of another system too.
    let text = "fn @f() personality @p {\nb0:\n  win64call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  \
                v1:ptr = landingpad cleanup\n  resume v1\n}";
    let other = parse::function(text).unwrap();
    assert_eq!(other.invoke_call(Block(0)), other.block(Block(0)).insts.last().copied());
    assert!(f.is_landing(Block(2)) && f.is_landing(Block(4)) && !f.is_landing(Block(1)));
    assert_eq!(f.block(Block(0)).term.successors(), [Block(1), Block(2)]);
    assert!(f.block(Block(4)).term.successors().is_empty());
    // A personality alone asks nothing of a backend.
    assert!(!m.function("write_all").unwrap().uses_unwind());
    assert!(!m.function("half").unwrap().uses_unwind());
}

/// The interpreter runs the calls that return; nothing throws in it.
#[test]
fn the_interpreter_runs_what_does_not_unwind() {
    let m = parse::module(PROGRAM).unwrap();
    verify::module(&m).unwrap();
    let out = interp::run(&m, "main", &[], 1_000_000).unwrap();
    assert_eq!(out.stdout, b"ok\n");
    assert_eq!(out.code, 42);
    // A landing block entered some other way is an error, not a guess.
    let f = "fn @main() -> i64 personality @p {\nb0:\n  v0:ptr = iconst 0\n  resume v0\n}";
    let m = Module { functions: vec![parse::function(f).unwrap()], ..Default::default() };
    verify::module(&m).unwrap();
    let err = interp::run(&m, "main", &[], 1000).unwrap_err();
    assert!(err.to_string().contains("unwinding is not interpreted"), "{err}");
}

#[test]
fn verifier_rejects() {
    let bad = [
        // A landing pad after another instruction.
        (
            "fn @f() personality @p {\nb0:\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v1:i64 = iconst 1\n  v2:ptr = landingpad cleanup\n  resume v2\n}",
            "not a landing block",
        ),
        (
            "fn @f() personality @p {\nb0:\n  v0:i64 = iconst 1\n  v1:ptr = landingpad cleanup\n  resume v1\n}",
            "not the first instruction",
        ),
        // A phi before it: an unwinding edge copies nothing.
        (
            "fn @f() personality @p {\nb0:\n  v0:i64 = iconst 1\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v2:i64 = phi [b0: v0]\n  v3:ptr = landingpad cleanup\n  resume v3\n}",
            "not a landing block",
        ),
        // No personality to read the clauses.
        (
            "fn @f() {\nb0:\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v1:ptr = landingpad cleanup\n  resume v1\n}",
            "without a personality",
        ),
        // A landing block reached by a jump.
        (
            "fn @f(i8) personality @p {\nb0:\n  v0:i8 = param 0\n  br v0, b1, b2\nb1:\n  call @g()\n  invoke b3, b2\nb2:\n  v2:ptr = landingpad cleanup\n  resume v2\nb3:\n  ret\n}",
            "without unwinding",
        ),
        // An invoke whose last instruction is not a call.
        (
            "fn @f() personality @p {\nb0:\n  call @g()\n  v1:i64 = iconst 1\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v2:ptr = landingpad cleanup\n  resume v2\n}",
            "is not a call",
        ),
        // An invoke that unwinds to a block without a landing pad.
        (
            "fn @f() personality @p {\nb0:\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  ret\n}",
            "not a landing block",
        ),
        // The result of the call, read where the call may not have returned.
        (
            "fn @f() -> i64 personality @p {\nb0:\n  v0:i64 = call @g()\n  invoke b1, b2\nb1:\n  ret v0\nb2:\n  v1:ptr = landingpad catch null\n  ret v0\n}",
            "may have unwound",
        ),
        // The same through a second result and a block after the landing block.
        (
            "fn @f() -> i64 personality @p {\nb0:\n  v0:i64 = call @g()\n  v1:i64 = result v0, 1\n  invoke b1, b2\nb1:\n  jump b3\nb2:\n  v2:ptr = landingpad catch null\n  jump b3\nb3:\n  ret v1\n}",
            "may have unwound",
        ),
        // A landing pad that stops nothing.
        (
            "fn @f() personality @p {\nb0:\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v1:ptr = landingpad\n  resume v1\n}",
            "stops nothing",
        ),
        // The selector is an i32.
        (
            "fn @f() personality @p {\nb0:\n  call @g()\n  invoke b1, b2\nb1:\n  ret\nb2:\n  v1:ptr = landingpad cleanup\n  v2:i64 = result v1, 1\n  resume v1\n}",
            "selector",
        ),
        // What resumes is the exception.
        ("fn @f() personality @p {\nb0:\n  v0:i64 = iconst 0\n  resume v0\n}", "not a ptr"),
        ("fn @f() -> i64 {\nb0:\n  v0:i64 = typeid @t\n  ret v0\n}", "typeid gives an i32"),
    ];
    for (text, why) in bad {
        let f = parse::function(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let err = verify::function(&f).map(|_| String::new()).unwrap_or_else(|e| e.message);
        assert!(err.contains(why), "{err:?} should say {why:?}\n{text}");
    }
    // The value of the call may be read after the call returned: by the
    // block that follows it, by a phi there, by what that block dominates.
    let good = "fn @f(i8) -> i64 personality @p {\nb0:\n  v0:i8 = param 0\n  v1:i64 = iconst 7\n  br v0, b1, b2\nb1:\n  v2:i64 = call @g()\n  invoke b2, b3\nb2:\n  v3:i64 = phi [b0: v1], [b1: v2]\n  ret v3\nb3:\n  v4:ptr = landingpad catch null\n  ret v1\n}";
    verify::function(&parse::function(good).unwrap()).unwrap();
}
