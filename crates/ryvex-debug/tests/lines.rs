//! The lines found by the scan, checked against the parser on every sample
//! file of the workspace and on texts written to be hard to follow.

use ryvex_debug::lines::{LineMap, Place};
use ryvex_ir::{Block, Value, parse};
use std::path::Path;

/// Scans a text, checks the numbering against the parser, and checks that
/// each line holds what the map says.
fn check(name: &str, text: &str) -> LineMap {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let map = LineMap::scan(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    map.check(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let lines: Vec<&str> = text.lines().collect();
    let at = |l: u32| lines[l as usize - 1];
    for (fl, f) in map.functions.iter().zip(&m.functions) {
        assert!(at(fl.line).contains("fn"), "{name}: @{} at line {}", f.name, fl.line);
        assert!(at(fl.end).contains('}'), "{name}: end of @{}", f.name);
        for b in f.block_ids() {
            let l = fl.label_line(b).unwrap_or_else(|| panic!("{name}: no line for {b}"));
            assert!(at(l).contains(&format!("{b}:")), "{name}: @{} {b} at line {l}", f.name);
            let l = fl.term_line(b).unwrap_or_else(|| panic!("{name}: no terminator line for {b}"));
            let word = ryvex_ir::print::term_text(&f.block(b).term);
            let word = word.split_whitespace().next().unwrap();
            assert!(at(l).contains(word), "{name}: @{} terminator of {b} at line {l}", f.name);
            for &v in &f.block(b).insts {
                let l = fl.value_line(v).unwrap_or_else(|| panic!("{name}: no line for {v}"));
                let want = match f.ty(v) {
                    Some(_) => format!("{v}:"),
                    None => ryvex_ir::print::inst_text(f.inst(v), None).split_whitespace().next().unwrap().to_string(),
                };
                assert!(at(l).contains(&want), "{name}: @{} {v} at line {l}: {:?}", f.name, at(l));
            }
        }
    }
    map
}

#[test]
fn sample_files() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut seen = 0;
    for krate in std::fs::read_dir(crates).unwrap() {
        let tests = krate.unwrap().path().join("tests");
        let Ok(dir) = std::fs::read_dir(&tests) else { continue };
        for file in dir {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|e| e == "ry-ir") {
                let text = std::fs::read_to_string(&path).unwrap();
                if parse::module(&text).is_ok() {
                    check(&path.display().to_string(), &text);
                    seen += 1;
                }
            }
        }
    }
    assert!(seen >= 2, "the sample files were not found");
}

#[test]
fn printed_text() {
    // The printer's own output: the parser numbers it as it was.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let text = std::fs::read_to_string(crates.join("ryvex-x64/tests/arith.ry-ir")).unwrap();
    let m = parse::module(&text).unwrap();
    check("printed", &m.to_string());
}

const TRICKY: &str = r#"; v0:i64 = param 0 in a comment
data @"semi;colon}" align 1 = "a;b}{fn" { 0: @"f;n" }
data mut @t align 8 = zeroes 16

export fn @"f;n"(i64, ptr) -> i64 {
b0:
  v5:i64 = param 0
  v1:ptr = param 1 ; store v5, v1 in a comment
  store v5, v1+8  nop
  v2:i64 = load v1+8
  switch v2, [0: b2, 7: b1], b1
b2:
  v3:i64 = phi [b0: v2]
  call @"semi;colon}"(v3)   store v3, v1-8
  ret v3
b1: v9:i64 = iconst -3  ret v9
}

fn @g() {
b0:
  nop
  call @"f;n"()
  ret
}

fn @h(f64) -> f64 { b0: v0:f64 = param 0 v1:f64 = fconst -1.5e-3 v2:f64 = fadd v0, v1 ret v2 }
"#;

#[test]
fn tricky_text() {
    let map = check("tricky", TRICKY);
    let f = &map.functions[0];
    assert_eq!(f.name, "f;n");
    assert_eq!(f.line, 5);
    assert_eq!(f.value_line(Value(5)), Some(7));
    // The instructions without a value come after v9, in the order of the text.
    assert_eq!(f.value_line(Value(10)), Some(9));
    assert_eq!(f.value_line(Value(11)), Some(9));
    assert_eq!(f.value_line(Value(12)), Some(14));
    assert_eq!(f.value_line(Value(13)), Some(14));
    assert_eq!(f.insts[2], vec![Value(3), Value(12), Value(13)]);
    assert_eq!(f.label_line(Block(1)), Some(16));
    assert_eq!(f.term_line(Block(1)), Some(16));
    assert_eq!(map.at_line(16), Some((0, Place::Label(Block(1)))));
    assert_eq!(map.at_line(14), Some((0, Place::Inst(Block(2), Value(12)))));
    assert_eq!(map.at_line(11), Some((0, Place::Term(Block(0)))));
    assert_eq!(map.at_line(5), Some((0, Place::Header)));
    assert_eq!(map.at_line(3), None);
    let g = &map.functions[1];
    assert_eq!(g.insts[0], vec![Value(0), Value(1)]);
    let h = &map.functions[2];
    assert_eq!((h.line, h.end), (26, 26));
    assert_eq!(h.value_line(Value(2)), Some(26));
}

/// The instructions that may have no value, but for those of the text above.
const WITHOUT_VALUE: &str = r#"fn @f(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:ptr = stacksave
  debug 0, line 3:7
  debug 0, v1
  asm volatile memory "nop; ret" [in r v1] clobber ["rcx"]
  swiftcall @f(v0, v1)
  swiftcall_ind v0(v1)
  stackrestore v2
  v3:i64 = asm "" [out i64 r, tied 0 v1]
  ret
}
"#;

#[test]
fn instructions_without_a_value() {
    let map = check("without a value", WITHOUT_VALUE);
    let f = &map.functions[0];
    assert_eq!(f.insts[0].len(), 10);
    let lines: Vec<_> = (4..10).map(|v| f.value_line(Value(v))).collect();
    assert_eq!(lines, (6..12).map(Some).collect::<Vec<_>>());
}

#[test]
fn mismatch_is_found() {
    let text = "fn @f() -> i64 {\nb0:\n  v0:i64 = iconst 1\n  v1:i64 = add v0, v0\n  ret v1\n}\n";
    let map = LineMap::scan(text).unwrap();
    let mut m = parse::module(text).unwrap();
    map.check(&m).unwrap();
    m.functions[0].blocks[0].insts.swap(0, 1);
    assert!(map.check(&m).is_err());
}
