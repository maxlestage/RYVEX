//! Memory that goes away (`ryvex_fuzz::pages`): on every target, a page
//! `protect` took away stops the program that reads it, one it gave back
//! holds what it held.

use ryvex_fuzz::{FUEL, Stage, TARGETS, interpret, run_stage};
use ryvex_ir::{DataLayout, parse, verify};
use ryvex_opt::Level;
use std::time::Duration;

/// Writes a page, takes it away, gives it back or not, then reads it.
fn program(how: i32) -> String {
    format!(
        "data mut @page align 65536 = \"\" zeroes 65536\n\n\
         export fn @main() -> i64 {{\nb0:\n  v0:ptr = addr @page\n  v1:i32 = iconst 3\n  \
         v2:ptr = call @protect(v0, v1)\n  v3:i64 = iconst 42\n  store v3, v2 + 65528\n  v4:i32 = iconst 0\n  \
         v5:ptr = call @protect(v2, v4)\n  v6:i32 = iconst {how}\n  v7:ptr = call @protect(v5, v6)\n  \
         v8:i64 = load v7 + 65528\n  ret v8\n}}\n"
    )
}

#[test]
fn a_page_taken_away_is_not_read() {
    let limit = Duration::from_secs(60);
    let [kept, gone] = [3, 0].map(|how| {
        let m = parse::module(&program(how)).unwrap_or_else(|e| panic!("{e}\n{}", program(how)));
        verify::module(&m).unwrap();
        m
    });
    let want = interpret(&kept, DataLayout::LP64, FUEL).unwrap();
    assert_eq!(want.status, Ok(42));
    let e = interpret(&gone, DataLayout::LP64, FUEL).unwrap_err();
    assert!(e.contains("taken away"), "{e}");
    for t in TARGETS.iter().filter(|t| t.available()) {
        for level in [Level::O0, Level::O2] {
            assert_eq!(run_stage(&kept, Stage::Native(t, level), FUEL, limit), want, "{} {level:?}", t.name);
            // The memory of WebAssembly has no rights.
            if t.runner != "node" {
                let got = run_stage(&gone, Stage::Native(t, level), FUEL, limit);
                assert!(got.status.as_ref().is_err_and(|e| e.starts_with("run: ")), "{} {level:?}: {got}", t.name);
            }
        }
        eprintln!("{}: checked", t.name);
    }
}
