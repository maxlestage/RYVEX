//! The optimizer with a cache ([`ryvex_ir::reuse`]): what it reuses is what
//! it would have computed, and a second build of the same module optimizes
//! no function again.

mod common;

use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::*;
use ryvex_opt::{Level, optimize_for};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

#[derive(Default)]
struct Memory {
    entries: RefCell<HashMap<String, Vec<u8>>>,
    hits: Cell<usize>,
    misses: Cell<usize>,
}

impl Cache for Memory {
    fn get(&self, stage: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
        assert_eq!(stage, Stage::Optimize);
        let found = self.entries.borrow().get(key).cloned();
        let counter = if found.is_some() { &self.hits } else { &self.misses };
        counter.set(counter.get() + 1);
        found
    }
    fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
        self.entries.borrow_mut().insert(key.into(), value.to_vec());
    }
}

fn optimized(m: &Module, level: Level, order: ByteOrder, cache: Option<Rc<Memory>>) -> Module {
    let mut m = m.clone();
    match cache {
        Some(c) => reuse::with(c, || optimize_for(&mut m, level, order)),
        None => optimize_for(&mut m, level, order),
    }
    m
}

#[test]
fn what_is_reused_is_what_would_be_computed() {
    for seed in 0..60 {
        let m = common::module(seed);
        for level in [Level::O1, Level::O2] {
            for order in [ByteOrder::Little, ByteOrder::Big] {
                let plain = optimized(&m, level, order, None);
                let cache = Rc::new(Memory::default());
                let cold = optimized(&m, level, order, Some(cache.clone()));
                assert_eq!(cold, plain, "seed {seed} {level:?} {order:?}: the first build");
                assert!(cache.misses.get() > 0);
                let misses = cache.misses.get();
                let warm = optimized(&m, level, order, Some(cache.clone()));
                assert_eq!(warm, plain, "seed {seed} {level:?} {order:?}: the second build");
                assert_eq!(cache.misses.get(), misses, "seed {seed} {level:?}: the second build optimized again");
            }
        }
    }
}

#[test]
fn an_edited_function_is_optimized_again_and_the_rest_reused() {
    let text = r#"
fn @twice(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}

fn @square(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = mul v0, v0
  ret v1
}

export fn @main(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = call @twice(v0)
  v2:i64 = call @square(v1)
  ret v2
}
"#;
    let m = parse::module(text).unwrap();
    let cache = Rc::new(Memory::default());
    optimized(&m, Level::O2, ByteOrder::Little, Some(cache.clone()));
    let edited =
        parse::module(&text.replace("v1:i64 = mul v0, v0", "v1:i64 = mul v0, v0\n  v2:i64 = add v1, v0")).unwrap();
    // `ret v1` still: the new instruction is dead, and the passes remove it.
    let (hits, misses) = (cache.hits.get(), cache.misses.get());
    let again = optimized(&edited, Level::O2, ByteOrder::Little, Some(cache.clone()));
    assert_eq!(again, optimized(&edited, Level::O2, ByteOrder::Little, None));
    assert!(cache.hits.get() > hits, "the other functions are reused");
    assert_eq!(cache.misses.get() - misses, 1, "only @square is optimized again");
}
