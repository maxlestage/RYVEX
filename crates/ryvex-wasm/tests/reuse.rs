//! The body of each function kept from one build to the next
//! (`ryvex_codegen::reuse`): with a cache, a module is the same, byte for
//! byte, as without one, though its functions come from the cache and the
//! module around them moved (a data object, an import, function types and
//! globals of further results added before theirs).

use ryvex_ir::reuse::{self, Cache, Stage};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

/// A cache in memory, which counts what it finds.
#[derive(Default)]
struct Memory {
    kept: RefCell<HashMap<String, Vec<u8>>>,
    found: Cell<usize>,
    missed: Cell<usize>,
}

impl Cache for Memory {
    fn get(&self, stage: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
        assert_eq!(stage, Stage::Code);
        let found = self.kept.borrow().get(key).cloned();
        let count = if found.is_some() { &self.found } else { &self.missed };
        count.set(count.get() + 1);
        found
    }

    fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
        self.kept.borrow_mut().insert(key.into(), value.to_vec());
    }
}

/// Every reference a body has to its module: the address of a data object
/// and of a function, calls of a function of the module and of an import,
/// `sys write` and `sys exit`, an indirect call (its function type) and its
/// further results (one that a function gives, one that none does), the
/// frame (the bottom of the stack).
const BASE: &str = r#"
data @msg align 1 = "kept\n"
data @fns align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @pair, 8: @twice }

fn @pair(i64) -> (i64, i32) {
b0:
  v0:i64 = param 0
  v1:i32 = iconst 7
  retx 1, v1
  ret v0
}

fn @twice(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}

fn @stop(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  ret
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 5
  v3:i64 = sys write(v1, v0, v2)
  v4:ptr = addr @fns
  v5:ptr = load v4
  v6:i64 = call_ind v5(v2)
  v7:i32 = result v6, 1
  v8:f64 = result v6, 2
  v9:i64 = call @ext(v6)
  v10:ptr = slot 8, 8
  store v9, v10
  v11:i64 = call @twice(v9)
  v12:ptr = addr @twice
  v13:i32 = iconst 0
  ret v13
}
"#;

/// What moves the module of [`BASE`] when it comes first.
const BEFORE: &str = r#"
data @first align 16 = "\x01\x02\x03"

fn @more(f32) -> (i32, f64, f64) {
b0:
  v0:f32 = param 0
  v1:i32 = call @other(v0)
  v2:f64 = sitofp v1
  retx 1, v2
  retx 2, v2
  ret v1
}
"#;

fn module(text: &str) -> ryvex_ir::Module {
    ryvex_ir::parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

#[test]
fn kept_bodies_make_the_module_of_a_clean_build() {
    let base = module(BASE);
    let moved = module(&format!("{BEFORE}\n{BASE}"));
    let cache = Rc::new(Memory::default());
    let clean = ryvex_wasm::compile_module(&base).unwrap();
    let first = reuse::with(cache.clone(), || ryvex_wasm::compile_module(&base)).unwrap();
    assert_eq!(first, clean, "the first build with a cache is the clean one");
    assert_eq!((cache.found.get(), cache.missed.get()), (0, base.functions.len()));

    let again = reuse::with(cache.clone(), || ryvex_wasm::compile_module(&base)).unwrap();
    assert_eq!(again, clean);
    assert_eq!(cache.found.get(), base.functions.len(), "every body is kept");

    // Every index, address and global of the functions of `BASE` moved;
    // their bodies are the ones kept.
    let clean_moved = ryvex_wasm::compile_module(&moved).unwrap();
    assert_ne!(clean_moved, clean);
    cache.found.set(0);
    cache.missed.set(0);
    let kept_moved = reuse::with(cache.clone(), || ryvex_wasm::compile_module(&moved)).unwrap();
    assert_eq!((cache.found.get(), cache.missed.get()), (base.functions.len(), 1), "only @more is compiled");
    assert!(kept_moved == clean_moved, "the module made of kept bodies is the clean one");
}

/// The bodies a worker of a distributed build compiles: with their
/// references to the module, not its indices.
#[test]
fn bodies_hold_references_to_the_module() {
    let bodies = ryvex_wasm::compile_functions(&module(BASE)).unwrap();
    let main = bodies.iter().find(|b| b.name == "main").unwrap();
    let kinds: Vec<String> = main.relocs.iter().map(|r| format!("{:?} {} {}", r.kind, r.symbol, r.addend)).collect();
    assert_eq!(
        kinds,
        [
            // The frame of the slot: the prologue checks the bottom of the stack.
            "WasmStackBottom  0",
            "WasmAddress msg 0",
            "WasmImport write 0",
            "WasmAddress fns 0",
            "WasmType i64:i64 0",
            "WasmResultGlobal i32 1",
            "WasmResultGlobal f64 2",
            "WasmFunction ext 0",
            "WasmFunction twice 0",
            "WasmAddress twice 0",
        ]
    );
    let stop = bodies.iter().find(|b| b.name == "stop").unwrap();
    assert_eq!(stop.relocs.len(), 1);
    assert_eq!(stop.relocs[0].symbol, "exit");
}
