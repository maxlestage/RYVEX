//! The optimizer in threads ([`ryvex_opt::parallel`]): the module that
//! comes out is the same, byte for byte, whatever the number of threads,
//! at every level, for every byte order and width of pointers, by a
//! pipeline too, with a cache and without. The reading and the verification
//! of a module in threads give the same module, and the same errors.

mod common;

use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::*;
use ryvex_opt::{Level, Pipeline, Plan, optimize_for_jobs, optimize_pipeline_jobs, optimize_plan_jobs};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// Random programs, in one module large enough for threads.
fn large(seeds: std::ops::Range<u64>) -> Module {
    let programs: Vec<Module> = seeds.map(common::module).collect();
    let m = common::combine(&programs.iter().collect::<Vec<_>>());
    let size: usize = m.functions.iter().map(Function::size).sum();
    assert!(size >= 4 * ryvex_opt::parallel::MIN_WORK, "{size} instructions: not enough for threads");
    m
}

fn layouts() -> [DataLayout; 4] {
    [
        DataLayout::from(ByteOrder::Little),
        DataLayout::from(ByteOrder::Big),
        DataLayout { pointer_bytes: 4, ..DataLayout::from(ByteOrder::Little) },
        DataLayout { pointer_bytes: 4, ..DataLayout::from(ByteOrder::Big) },
    ]
}

#[test]
fn threads_change_nothing_at_any_level() {
    let m = large(0..60);
    for layout in layouts() {
        for level in [Level::O0, Level::O1, Level::O2] {
            let mut serial = m.clone();
            optimize_for_jobs(&mut serial, level, layout, 1);
            let expected = binary::module(&serial);
            for jobs in [2, 3, 8] {
                let mut parallel = m.clone();
                optimize_for_jobs(&mut parallel, level, layout, jobs);
                assert!(binary::module(&parallel) == expected, "{level:?} {layout:?}: {jobs} threads differ from one");
            }
        }
    }
}

#[test]
fn threads_change_nothing_in_a_pipeline() {
    let m = large(100..150);
    let pipeline = Pipeline::new(&["sroa", "mem2reg", "inline", "sccp", "gvn", "dce", "globaldce", "fold"]).unwrap();
    for layout in
        [DataLayout::from(ByteOrder::Little), DataLayout { pointer_bytes: 4, ..DataLayout::from(ByteOrder::Big) }]
    {
        let mut serial = m.clone();
        optimize_pipeline_jobs(&mut serial, &pipeline, layout, 1);
        let mut parallel = m.clone();
        optimize_pipeline_jobs(&mut parallel, &pipeline, layout, 4);
        assert!(binary::module(&parallel) == binary::module(&serial), "{layout:?}");
    }
}

/// A plan of pipelines per function: the same module, byte for byte,
/// whatever the threads, and the same as its text read again gives.
#[test]
fn threads_change_nothing_in_a_plan() {
    let m = large(500..560);
    // Functions of every size: the largest, one in the middle, a small one,
    // and a name the module does not have.
    let mut by_size: Vec<&Function> = m.functions.iter().filter(|f| !f.blocks.is_empty()).collect();
    by_size.sort_by_key(|f| (std::cmp::Reverse(f.size()), f.name.clone()));
    let pick = [by_size[0], by_size[by_size.len() / 2], by_size[by_size.len() - 1]];
    let mut plan = Plan::from(Pipeline::level(Level::O2));
    plan = plan.with(&pick[0].name, Pipeline::parse("rounds 2\npasses sroa mem2reg sccp unroll fold dce\n").unwrap());
    plan = plan.with(&pick[1].name, Pipeline::parse("rounds 1\npasses\n").unwrap());
    plan = plan.with(&pick[2].name, Pipeline::function_level(Level::O1));
    plan = plan.with("not_in_the_module", Pipeline::function_level(Level::O1));
    assert_eq!(plan.missing(&m), ["not_in_the_module"]);
    let text = plan.to_string();
    for layout in layouts() {
        let mut serial = m.clone();
        optimize_plan_jobs(&mut serial, &plan, layout, 1);
        let expected = binary::module(&serial);
        for jobs in [2, 3, 8] {
            let mut parallel = m.clone();
            optimize_plan_jobs(&mut parallel, &Plan::parse(&text).unwrap(), layout, jobs);
            assert!(binary::module(&parallel) == expected, "{layout:?}: {jobs} threads differ from one");
        }
    }
}

#[derive(Default)]
struct Memory {
    entries: RefCell<HashMap<String, Vec<u8>>>,
    gets: RefCell<usize>,
    puts: RefCell<usize>,
}

impl Cache for Memory {
    fn get(&self, _: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
        *self.gets.borrow_mut() += 1;
        self.entries.borrow().get(key).cloned()
    }
    fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
        *self.puts.borrow_mut() += 1;
        self.entries.borrow_mut().insert(key.into(), value.to_vec());
    }
}

/// With a cache: the threads compute, the thread of the optimizer asks the
/// cache and keeps; the same module comes out, cold and warm, and a warm
/// build keeps nothing new.
#[test]
fn threads_change_nothing_with_a_cache() {
    let m = large(200..250);
    let layout = DataLayout::from(ByteOrder::Little);
    for level in [Level::O1, Level::O2] {
        let mut plain = m.clone();
        optimize_for_jobs(&mut plain, level, layout, 1);
        let expected = binary::module(&plain);
        let serial_cache = Rc::new(Memory::default());
        let mut serial = m.clone();
        reuse::with(serial_cache.clone(), || optimize_for_jobs(&mut serial, level, layout, 1));
        let cache = Rc::new(Memory::default());
        for round in ["cold", "warm"] {
            let puts = *cache.puts.borrow();
            let mut parallel = m.clone();
            reuse::with(cache.clone(), || optimize_for_jobs(&mut parallel, level, layout, 4));
            assert!(binary::module(&parallel) == expected, "{level:?} {round}");
            if round == "warm" {
                assert_eq!(*cache.puts.borrow(), puts, "{level:?}: a warm build keeps nothing new");
            }
        }
        // What the threads kept is what one thread keeps.
        assert_eq!(*cache.entries.borrow(), *serial_cache.entries.borrow(), "{level:?}");
    }
}

#[test]
fn reading_in_pieces_gives_the_same_module() {
    let m = large(300..430);
    let text = m.to_string();
    assert!(text.len() > 1 << 20, "{} bytes: not enough for pieces", text.len());
    let serial = parse::module(&text).unwrap();
    for jobs in [2, 4, 7] {
        assert!(parse::module_jobs(&text, jobs).unwrap() == serial, "{jobs} threads");
    }
    // A broken text: the error of the whole text, its line included.
    let lines: Vec<&str> = text.lines().collect();
    for at in [lines.len() / 3, lines.len() / 2, lines.len() - 3] {
        let mut broken = lines.clone();
        broken[at] = "  v99999:i64 = frobnicate v1";
        let broken = broken.join("\n");
        let expected = parse::module(&broken).unwrap_err().to_string();
        let got = parse::module_jobs(&broken, 4).unwrap_err().to_string();
        assert_eq!(got, expected);
    }
    // A function cut where a line begins with `fn`, at column 0, inside
    // what an item would be: read as the whole text reads it.
    let tricky = text.replacen("\nexport fn ", "\nexport\nfn ", 5);
    assert!(parse::module_jobs(&tricky, 4).unwrap() == parse::module(&tricky).unwrap());
}

#[test]
fn verifying_in_threads_gives_the_first_error() {
    let m = large(400..440);
    assert!(verify::module_jobs(&m, 4).is_ok());
    let n = m.functions.len();
    // Several broken functions: the error of the first of them.
    let mut broken = m.clone();
    for i in [n / 2, n / 4, n - 1] {
        let f = &mut broken.functions[i];
        let b = f.add_block();
        f.block_mut(b).term = Term::Jump(Block(1 << 30));
    }
    let expected = verify::module(&broken).unwrap_err().to_string();
    for jobs in [2, 3, 8] {
        assert_eq!(verify::module_jobs(&broken, jobs).unwrap_err().to_string(), expected);
    }
}
