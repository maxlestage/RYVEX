//! The funclets of the exceptions of Microsoft: their text, their binary
//! form, what the verifier refuses, the fingerprints, the interpreter.

use ryvex_ir::funclets::{FRAME, To};
use ryvex_ir::{Module, binary, fingerprint, parse, verify};

/// A function with two tries, a cleanup, and a try in a handler.
const TEXT: &str = "\
fn @f(i32) -> i32 personality @__CxxFrameHandler3 funclets [state none, state 0 cleanup @f.cleanup, state none, state 2, state 2, try 0 to 1 until 4, catch 8 @type at 24 funclet @f.int, catch 64 null funclet @f.all, try 3 to 3 until 4, catch 64 null funclet @f.inner] {
b0:
  v0:i32 = param 0
  v1:ptr = slot 32, 16
  call @__ryvex_funclet_frame(v1)
  call @may_throw(v0)
  invoke b1, b2
b1:
  ret v0
b2:
  v5:ptr = landingpad state 1
  v6:i64 = load v1
  v7:i32 = trunc v6
  ret v7
}

fn @f.cleanup(ptr) personality @__CxxFrameHandler3 funclet cleanup of @f noinline {
b0:
  ret
}

fn @f.int(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f noinline {
b0:
  v0:ptr = param 0
  v1:i32 = load v0+24
  call @may_throw(v1)
  invoke b1, b2
b1:
  v4:i64 = iconst 1
  store v4, v0
  ret
b2:
  v7:ptr = landingpad state 3
  jump b1
}

fn @f.all(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f noinline {
b0:
  ret
}

fn @f.inner(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f.int noinline {
b0:
  ret
}
";

const SEH: &str = "\
fn @f() personality @__C_specific_handler funclets [state none, state 0 cleanup @f.finally, try 0 to 0 until 0, catch 0 @filter here 1] {
b0:
  v0:ptr = slot 16, 8
  call @__ryvex_funclet_frame(v0)
  call @may_throw()
  invoke b1, b2
b1:
  ret
b2:
  v5:ptr = landingpad state 1
  jump b1
}

fn @f.finally(ptr) personality @__C_specific_handler funclet cleanup of @f noinline {
b0:
  ret
}

fn @filter(ptr, ptr) -> i32 {
b0:
  v0:i32 = iconst 1
  ret v0
}
";

fn module(text: &str) -> Module {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{text}"));
    m
}

#[test]
fn text_and_binary_come_back() {
    for text in [TEXT, SEH] {
        let m = module(text);
        assert_eq!(parse::module(&m.to_string()).unwrap(), m, "{m}");
        assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
        for f in &m.functions {
            assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
        }
    }
    let m = module(TEXT);
    let f = m.function("f").unwrap();
    let all = f.funclets.as_deref().unwrap();
    assert_eq!(all.names(), ["f.cleanup", "f.int", "f.all", "f.inner"]);
    assert_eq!(all.try_of("f.inner").map(|(t, state)| (t.low, state)), Some((3, 4)));
    assert_eq!(f.landing_state(ryvex_ir::Block(2)), Some(1));
    assert_eq!(f.funclet_record(), Some(ryvex_ir::Value(1)));
    let seh = module(SEH);
    assert_eq!(seh.function("f").unwrap().funclets.as_ref().unwrap().tries[0].handlers[0].to, To::Here(1));
}

/// Each change of the text makes it one the verifier (or the parser)
/// refuses, with these words.
#[test]
fn what_does_not_go_together_is_refused() {
    let call = format!("  call @{FRAME}(v1)\n");
    let mut wrong = vec![];
    for (from, to, what) in [
        ("cleanup @f.cleanup", "cleanup @f.other", "no funclet @f.other"),
        ("cleanup @f.cleanup", "cleanup @f.all", "is not that funclet of it"),
        ("cleanup @f.cleanup", "", "does not name it"),
        ("cleanup @f.cleanup", "cleanup @f", "@f is not a funclet"),
        ("funclet cleanup of @f noinline", "funclet catch of @f in @f noinline", "is not that funclet of it"),
        ("in @f.int noinline", "in @f.cleanup noinline", "which is no catch of its parent"),
        ("funclet @f.all,", "funclet @f.all, catch 64 null funclet @f.all,", "named twice"),
        ("cleanup of @f noinline", "cleanup of @f", "a funclet is local"),
        ("fn @f.all(ptr)", "export fn @f.all(ptr)", "a funclet is local"),
        ("fn @f.all(ptr)", "fn @f.all(ptr, i32)", "a funclet is local"),
        (&call, "", "gives a slot to"),
        ("  call @may_throw(v0)\n", "  call @may_throw(v0)\n  call @__ryvex_funclet_frame(v1)\n", "once"),
        ("slot 32, 16", "slot 24, 16", "out of the record"),
        ("slot 32, 16", "slot 32, 32", "aligned to 8 or 16"),
        ("landingpad state 1", "landingpad state 5", "the state 5 is not one"),
        ("landingpad state 3", "landingpad state 5", "the state 5 is not one of its parent"),
        ("landingpad state 1", "landingpad cleanup", "a landing pad with a state"),
        ("state 0 cleanup", "state 1 cleanup", "not before it"),
        ("try 0 to 1 until 4", "try 0 to 1 until 9", "a try of the states"),
        ("try 0 to 1 until 4", "try 0 to 3 until 4", "does not come after"),
        ("funclet @f.all,", "funclet @f.all, catch 64 null here 1,", "in the function itself"),
        ("  ret v7\n", "  v8:i32 = typeid @type\n  ret v8\n", "typeid"),
        (
            "personality @__CxxFrameHandler3 funclets",
            "personality @__gxx_personality_seh0 funclets",
            "funclets are those of",
        ),
        ("  ret v0\n", "  v9:ptr = addr @f.all\n  ret v0\n", "names the funclet @f.all"),
        (" funclets [", " funclets [state none cleanup @f.x, state", ""),
    ] {
        assert!(TEXT.contains(from), "{from}");
        let text = TEXT.replacen(from, to, 1);
        let e = match parse::module(&text) {
            Err(e) => e.to_string(),
            Ok(m) => verify::module(&m).expect_err(&text).to_string(),
        };
        if !e.contains(what) {
            wrong.push(format!("{from:?} as {to:?}: {e}\ninstead of {what:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The address of the record is given before anything may read it.
    let late =
        TEXT.replacen(&call, "", 1).replacen("  invoke b1", &format!("{call}  call @may_throw(v0)\n  invoke b1"), 1);
    let e = verify::module(&parse::module(&late).unwrap()).unwrap_err().to_string();
    assert!(e.contains("the first thing"), "{e}");
}

/// A function is not the same when its tables, or the bodies of its
/// funclets, are not.
#[test]
fn fingerprints_have_the_funclets() {
    let of = |text: &str| {
        let m = module(text);
        let all = fingerprint::module(&m, &fingerprint::Settings::new("x86_64-windows", 2));
        all.get("f").expect("@f").digest.clone()
    };
    let first = of(TEXT);
    assert_eq!(first, of(TEXT));
    for (from, to) in [
        ("catch 8 @type", "catch 9 @type"),
        ("at 24 funclet", "at 16 funclet"),
        ("catch of @f in @f noinline {\nb0:\n  ret", "catch of @f in @f noinline {\nb0:\n  trap"),
    ] {
        assert!(TEXT.contains(from));
        assert_ne!(of(&TEXT.replacen(from, to, 1)), first, "{from}");
    }
}

/// The reference interpreter runs no exception: it says so at the first
/// thing such a function does.
#[test]
fn the_interpreter_stops() {
    let m = module(&format!("fn @may_throw(i32) {{\nb0:\n  ret\n}}\n{TEXT}"));
    let e = ryvex_ir::interp::run(&m, "f", &[1], 1000).unwrap_err();
    assert!(e.to_string().contains(FRAME), "{e}");
}
