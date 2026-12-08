//! The engine follows whole runs of the interpreter: after every traced
//! instruction its innermost frame is where the interpreter is, its copy of
//! the memory agrees with every load, and the output it rebuilds is the
//! output of the program.

use ryvex_debug::engine::{Engine, Mode, Prog, Resume};
use ryvex_ir::interp::Interpreter;
use ryvex_ir::{parse, verify};
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

/// Follows a run on a thread with a stack as deep as the interpreter's calls need.
fn follow(name: &str, text: &str, entry: &str, args: &[u64]) {
    let (name, text, entry, args) = (name.to_string(), text.to_string(), entry.to_string(), args.to_vec());
    std::thread::Builder::new()
        .stack_size(512 << 20)
        .spawn(move || follow_here(&name, &text, &entry, &args))
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn follow_here(name: &str, text: &str, entry: &str, args: &[u64]) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let prog = Arc::new(Prog::new(&m));
    let fi = prog.names[entry];
    let resume = Resume { mode: Mode::Continue, count: 1, breaks: vec![], watches: vec![] };
    let engine = Rc::new(RefCell::new(Engine::new(prog.clone(), fi, resume)));
    let mut it = Interpreter::new(&prog.module).unwrap();
    it.fuel = 50_000_000;
    {
        let engine = engine.clone();
        let name = name.to_string();
        it.trace = Some(Box::new(move |f, b, v, bits, depth| {
            let mut e = engine.borrow_mut();
            e.event(f, b, v, bits, depth);
            assert_eq!(e.lost, None, "{name}: @{} {b} {v}", f.name);
            assert_eq!(e.memory_lost(), None, "{name}: @{} {v}", f.name);
            assert_eq!(e.frames.len(), depth, "{name}: depth at @{} {v}", f.name);
            let top = e.frames.last().unwrap();
            assert_eq!(e.prog.func(top.func).name, f.name, "{name}");
            assert_eq!((top.block, top.last, top.get(v)), (b, Some(v), Some(bits)), "{name}: @{}", f.name);
        }));
    }
    let outcome = it.run(entry, args).unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut e = engine.borrow_mut();
    let snap = e.snapshot(ryvex_debug::engine::Reason::Step);
    let (stdout, stderr) = (snap.stdout, snap.stderr);
    assert!(e.steps > 0 && e.steps <= outcome.steps, "{name}: steps");
    // These programs write nothing after their last traced instruction.
    assert_eq!(outcome.stdout, stdout, "{name}: stdout");
    assert_eq!(outcome.stderr, stderr, "{name}: stderr");
}

#[test]
fn sample_programs() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for file in ["ryvex-ir/tests/sample.ry-ir", "ryvex-x64/tests/arith.ry-ir"] {
        let text = std::fs::read_to_string(crates.join(file)).unwrap();
        follow(file, &text, "main", &[]);
    }
    // The programs of the AArch64 tests, with the function that prints from arith.
    let arith = std::fs::read_to_string(crates.join("ryvex-x64/tests/arith.ry-ir")).unwrap();
    let print = &arith[arith.find("data @nl").unwrap()..arith.find("fn @many").unwrap()];
    let Ok(dir) = std::fs::read_dir(crates.join("ryvex-a64/tests")) else { return };
    for f in dir {
        let path = f.unwrap().path();
        if path.extension().is_some_and(|e| e == "ry-ir") {
            let text = format!("{print}\n{}", std::fs::read_to_string(&path).unwrap());
            follow(&path.display().to_string(), &text, "main", &[]);
        }
    }
}

/// Code the trace says little about: functions without any value, calls of
/// functions that call before giving a value, sibling calls at one depth,
/// blocks of phis and stores only, branches on phis, indirect calls, the
/// memory functions.
pub const HIDDEN: &str = r#"
data @msg align 1 = "abcdefgh\n"
data mut @buf align 8 = zeroes 32
data mut @fns align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @leaf }

fn @silent() {
b0:
  call @silent2()
  ret
}

fn @silent2() {
b0:
  nop
  ret
}

fn @leaf(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  store v1, v0+8
  ret
}

fn @outer() -> i64 {
b0:
  call @silent()
  v0:i64 = call @inner()
  ret v0
}

fn @inner() -> i64 {
b0:
  v0:i64 = iconst 7
  ret v0
}

fn @twice(i64) {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i8 = icmp sgt v0, v1
  br v2, b1, b2
b1:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  call @twice(v4)
  call @twice(v4)
  jump b2
b2:
  v5:ptr = addr @buf
  store v0, v5+16
  ret
}

fn @swap() -> i64 {
b0:
  v0:i64 = iconst 1
  v1:i64 = iconst 0
  v7:ptr = addr @buf
  jump b1
b1:
  v2:i64 = phi [b0: v0], [b1: v3]
  v3:i64 = phi [b0: v1], [b1: v2]
  store v2, v7+24
  br v2, b1, b2
b2:
  v4:i64 = load v7+24
  ret v4
}

export fn @main() -> i32 {
b0:
  v0:i64 = call @outer()
  v1:i64 = iconst 3
  call @twice(v1)
  v2:i64 = call @swap()
  v3:ptr = addr @fns
  v4:ptr = load v3
  v5:ptr = addr @buf
  call_ind v4(v5, v0)
  v6:i64 = load v5+8
  v7:i64 = iconst 16
  v8:ptr = call @malloc(v7)
  v9:ptr = addr @msg
  v10:i64 = iconst 10
  v11:ptr = call @memcpy(v8, v9, v10)
  v12:i64 = iconst 32
  v13:ptr = call @realloc(v8, v12)
  v14:i32 = iconst 65
  v15:ptr = call @memset(v13, v14, v1)
  v16:i32 = iconst 1
  v17:i64 = sys write(v16, v13, v10)
  v18:i64 = load v13
  v19:i64 = load v5+16
  v20:i64 = add v6, v19
  v21:i64 = add v20, v2
  v22:i32 = trunc v21
  ret v22
}
"#;

#[test]
fn hidden_code() {
    follow("hidden", HIDDEN, "main", &[]);
    let m = parse::module(HIDDEN).unwrap();
    let out = ryvex_ir::interp::run(&m, "main", &[], 1_000_000).unwrap();
    assert_eq!(out.stdout, b"AAAdefgh\n\0");
}
