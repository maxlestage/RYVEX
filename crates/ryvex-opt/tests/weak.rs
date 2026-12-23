//! What the optimizer may conclude from a definition another module may
//! replace (nothing), from one every module has the same copy of (its code
//! and its constants, not what others write), and of a symbol that may be
//! absent.

use ryvex_ir::*;
use ryvex_opt::{Level, optimize};

fn optimized(text: &str, level: Level) -> Module {
    let before = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&before).unwrap_or_else(|e| panic!("the test is broken: {e}\n{before}"));
    let mut m = before.clone();
    optimize(&mut m, level);
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{m}"));
    let run = |m: &Module| interp::run(m, "main", &[], 100_000).unwrap().code;
    assert_eq!(run(&before), run(&m), "{m}");
    m
}

/// `main` calls `@f`, reads the constant `@k` and the variable `@v`.
fn program(linkage: &str) -> String {
    format!(
        "{linkage} data @k align 4 = \"\\x05\\x00\\x00\\x00\"
{linkage} data mut @v align 4 = \"\\x06\\x00\\x00\\x00\"
{linkage} fn @f(i32) -> i32 {{
b0:
  v0:i32 = param 0
  v1:i32 = iconst 3
  v2:i32 = mul v0, v1
  ret v2
}}
{linkage} fn @nobody() {{
b0:
  ret
}}
export fn @main() -> i32 {{
b0:
  v0:i32 = iconst 2
  v1:i32 = call @f(v0)
  v2:ptr = addr @k
  v3:i32 = load v2
  v4:ptr = addr @v
  v5:i32 = load v4
  v6:i32 = add v1, v3
  v7:i32 = add v6, v5
  ret v7
}}
"
    )
}

#[test]
fn nothing_is_concluded_from_what_another_module_may_replace() {
    for level in [Level::O1, Level::O2] {
        let m = optimized(&program("weak"), level);
        let main = m.function("main").unwrap().to_string();
        for want in ["call @f(", "addr @k", "addr @v"] {
            assert!(main.contains(want), "{want}: {main}");
        }
        assert!(["f", "nobody", "k", "v"].iter().all(|s| m.defines(s)), "{m}");
    }
}

#[test]
fn every_copy_of_a_shared_definition_is_the_same() {
    let m = optimized(&program("once"), Level::O2);
    let main = m.function("main").unwrap().to_string();
    assert!(!main.contains("call") && !main.contains("@k"), "{main}");
    // Another module may write the variable.
    assert!(main.contains("addr @v"), "{main}");
    // What nothing of the module names is left to the modules that need it.
    assert!(!m.defines("f") && !m.defines("nobody") && !m.defines("k") && m.defines("v"), "{m}");
}

#[test]
fn a_name_keeps_its_target() {
    let text = "
        alias @unused = @g
        once alias @unused_too = @g
        export alias @seen = @f
        weak alias @inside = @d+4
        data mut @d align 4 = \"\\x01\\x00\\x00\\x00\\x02\\x00\\x00\\x00\"
        fn @f() -> i32 { b0: v0:i32 = iconst 7 ret v0 }
        fn @g() -> i32 { b0: v0:i32 = iconst 8 ret v0 }
        export fn @main() -> i32 { b0: v0:i32 = iconst 0 ret v0 }";
    let m = optimized(text, Level::O2);
    let names: Vec<&str> = m.definitions().map(|d| d.0).collect();
    assert_eq!(names, ["f", "main", "d", "seen", "inside"], "{m}");
}

#[test]
fn a_symbol_that_may_be_absent_is_compared() {
    let text = "
        extern weak @hook
        extern weak @unused
        export fn @main() -> i32 {
        b0:
          v0:ptr = addr @hook
          v1:ptr = iconst 0
          v2:i8 = icmp ne v0, v1
          br v2, b1, b2
        b1:
          v3:i32 = call @hook()
          ret v3
        b2:
          v4:i32 = iconst 9
          ret v4
        }";
    let m = optimized(text, Level::O2);
    let main = m.function("main").unwrap().to_string();
    assert!(main.contains("addr @hook") && main.contains("call @hook"), "{main}");
    assert!(main.contains("br v0, "), "the address itself is the condition: {main}");
    assert_eq!(m.weak_refs, ["hook"]);
}

/// Two names of one object: what is written through one is read through the
/// other, and a weak name may be any object of the module that defines it.
#[test]
fn a_write_through_another_name_is_seen() {
    let text = "
        export alias @same = @d
        weak alias @other = @d
        data mut @d align 4 = \"\\x01\\x00\\x00\\x00\"
        weak data mut @w align 4 = \"\\x01\\x00\\x00\\x00\"
        weak data mut @x align 4 = \"\\x01\\x00\\x00\\x00\"
        export fn @main() -> i32 {
        b0:
          v0:ptr = addr @d
          v1:ptr = addr @other
          v2:i32 = iconst 3
          store v2, v0
          v3:i32 = iconst 4
          store v3, v1
          v4:i32 = load v0
          v5:ptr = addr @w
          v6:ptr = addr @x
          store v2, v5
          store v3, v6
          v7:i32 = load v5
          v8:i32 = add v4, v7
          ret v8
        }";
    let m = optimized(text, Level::O2);
    let main = m.function("main").unwrap().to_string();
    assert_eq!(main.matches("load").count(), 2, "{main}");
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 7);
}

/// What something outside may use stays though nothing names it, with what
/// it names, and is neither taken as the only copy of its code nor as a
/// function whose callers are all here.
#[test]
fn what_something_outside_may_use_is_kept() {
    let text = "
        used @kept
        retain @table
        data mut @table align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @named }
        data mut @gone align 4 = \"\\x01\\x00\\x00\\x00\"
        fn @named() -> i32 { b0: v0:i32 = iconst 7 ret v0 }
        fn @nobody() -> i32 { b0: v0:i32 = iconst 8 ret v0 }
        fn @kept() -> i32 { b0: v0:i32 = iconst 9 ret v0 }
        export fn @main() -> i32 { b0: v0:i32 = call @kept() ret v0 }";
    let m = optimized(text, Level::O2);
    let names: Vec<&str> = m.definitions().map(|d| d.0).collect();
    assert_eq!(names, ["named", "kept", "main", "table"], "{m}");
    assert_eq!(m.used.len(), 2);
}
