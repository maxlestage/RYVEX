//! Modules written byte by byte: control flow (multi-value blocks and loops,
//! `br_table`, dead code), functions with many results, globals, tables and
//! references, bulk memory, memory growth, the start function, WASI; and the
//! traps, which must stop the native program with a signal where Node.js
//! reports a trap. Node.js is the reference when it is present.

mod common;

use common::*;
use ryvex_codegen::Arch;
use ryvex_wasm_import::{Entry, ImportPolicy, Options, decode, import};

const ARCHS: [Arch; 4] = [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Mips64el];

/// A block type byte for a type index (small modules only).
fn bt(w: &mut Wasm, params: &[u8], results: &[u8]) -> u8 {
    let t = w.ty(params, results);
    assert!(t < 64);
    t as u8
}

/// Runs a module everywhere; returns its output and status, checked to be
/// the same in Node.js (if present), the interpreter and natively.
fn run_everywhere(name: &str, wasm: &[u8]) -> (Vec<u8>, i32) {
    let dir = TempDir::new(name);
    let m = import(wasm, &Options::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
    let got = interpret(&m, 100_000_000).unwrap_or_else(|e| panic!("{name}: interpreter: {e}"));
    let want = (got.stdout.clone(), (got.code & 0xff) as i32);
    if let Some(node) = node() {
        let (out, code) = run_node(&node, &dir, name, wasm);
        assert_eq!((out, code), (want.0.clone(), Some(want.1)), "{name}: Node.js differs from the interpreter");
    }
    for arch in ARCHS {
        let Some(ran) = run_native(&dir, name, &m, arch) else { continue };
        assert_eq!((ran.stdout, ran.code), (want.0.clone(), Some(want.1)), "{name} on {}", arch.name());
    }
    let mut optimized = m.clone();
    ryvex_opt::optimize(&mut optimized, ryvex_opt::Level::O2);
    let ran = run_native(&dir, &format!("{name}-O2"), &optimized, Arch::X86_64).unwrap();
    assert_eq!((ran.stdout, ran.code), (want.0.clone(), Some(want.1)), "{name}, optimized");
    check_big_endian(&dir, name, wasm, &Options::default(), 100_000_000, (&want.0, want.1));
    // The text of the IR reads back to the same program.
    let text = m.to_string();
    let back = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{name}: the text does not parse: {e}"));
    ryvex_ir::verify::module(&back).unwrap();
    let again = interpret(&back, 100_000_000).unwrap();
    assert_eq!((again.stdout, again.code), (got.stdout, got.code), "{name}: printed and parsed");
    want
}

/// A `main` that stores the `i64` each piece of code leaves at 8 * k, then
/// writes them all to stdout.
fn main_of_results(w: &mut Wasm, write: u32, pieces: &[Code]) -> u32 {
    let mut c = Code::new();
    for (k, p) in pieces.iter().enumerate() {
        c.i32(8 * k as i32);
        c.0.extend_from_slice(&p.0);
        c.mem(0x37, 1024);
    }
    c.i32(1).i32(1024).i64(8 * pieces.len() as i64).call(write).op(0x1a).i32(0);
    let main = w.func(&[], &[I32], &[], &c);
    w.export("main", main);
    main
}

fn results(out: &[u8]) -> Vec<i64> {
    out.chunks(8).map(|c| i64::from_le_bytes(c.try_into().unwrap())).collect()
}

#[test]
fn control_flow() {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    w.memory = Some((1, None));
    w.export_memory();

    // Fibonacci with a loop taking and giving (i64, i64, i32).
    let lt = bt(&mut w, &[I64, I64, I32], &[I64, I64, I32]);
    let mut c = Code::new();
    c.i64(0).i64(1).i32(50).begin(0x03, lt);
    c.set(2).set(1).set(0).get(1).get(0).get(1).op(0x7c).get(2).i32(1).op(0x6b).tee(2).get(2).op(0x0d).u(0);
    c.end().op(0x1a).op(0x1a);
    let fib = w.func(&[], &[I64], &[I64, I64, I32], &c);

    // br_table to blocks with values.
    let mut c = Code::new();
    c.begin(0x02, I64).begin(0x02, I64).begin(0x02, I64).i64(100).get(0);
    c.op(0x0e).u(3).u(0).u(1).u(2).u(1).end();
    c.i64(1).op(0x7c).op(0x0c).u(1).end();
    c.i64(2).op(0x7e).end();
    let table_branch = w.func(&[I32], &[I64], &[], &c);

    // if with parameters and two results, and an if without else.
    let it = bt(&mut w, &[I64, I64], &[I64, I64]);
    let it1 = bt(&mut w, &[I32], &[I32]);
    let mut c = Code::new();
    c.i64(5).i64(7).get(0).begin(0x04, it).op(0x7c).i64(3).op(0x05).op(0x7e).i64(4).end().op(0x7d);
    c.i32(9).get(0).begin(0x04, it1).i32(1).op(0x6a).end().op(0xad).op(0x7c);
    let branches = w.func(&[I32], &[I64], &[], &c);

    // Six results, more than registers hold.
    let mut c = Code::new();
    c.get(0).i64(-2).f64(3.5f64.to_bits()).i64(1 << 40).get(0).i32(5).op(0x6a).f32(6.25f32.to_bits());
    let many = w.func(&[I32], &[I32, I64, F64, I64, I32, F32], &[], &c);
    let mut c = Code::new();
    c.get(0).call(many);
    // Stack: i32 i64 f64 i64 i32 f32: fold into one i64.
    c.op(0xfc).u(4).set(1); // f32 -> i64 in local 1
    c.op(0xac).get(1).op(0x7e).set(1); // i32 * f
    c.get(1).op(0x7c).set(1); // + i64
    c.op(0xb0).get(1).op(0x7c).set(1); // f64 trunc +
    c.get(1).op(0x7d).set(1); // i64 - acc... (i64 below) - acc
    c.op(0xac).get(1).op(0x7e); // i32 * acc
    let use_many = w.func(&[I32], &[I64], &[I64], &c);

    // Dead code after a branch, with blocks in it.
    let mut c = Code::new();
    c.begin(0x02, I32).i32(7).op(0x0c).u(0).i64(1).op(0x1a);
    c.begin(0x02, 0x40).begin(0x03, 0x40).op(0x0c).u(1).end().end();
    c.op(0x00).i32(3).op(0x6a).end();
    c.op(0xac).set(0).begin(0x02, 0x40).get(0).op(0x0f).end().i64(-1);
    let dead = w.func(&[], &[I64], &[I64], &c);

    // A loop with locals merged by phis and an early exit with a value.
    let mut c = Code::new();
    c.begin(0x02, I64).begin(0x03, 0x40);
    c.get(2).get(0).op(0x4e).begin(0x04, 0x40).get(1).op(0x0c).u(2).end();
    c.get(1).get(2).op(0xac).get(2).op(0xac).op(0x7e).op(0x7c).set(1);
    c.get(2).i32(1).op(0x6a).set(2);
    c.get(1).get(1).i64(1_000_000).op(0x55).op(0x0d).u(1).op(0x1a);
    c.op(0x0c).u(0).end().op(0x00).end();
    let squares = w.func(&[I32], &[I64], &[I64, I32], &c);

    // Recursion.
    let rec_index = w.next_func();
    let mut c = Code::new();
    c.get(0).i64(2).op(0x53).begin(0x04, I64).get(0).op(0x05);
    c.get(0).i64(1).op(0x7d).call(rec_index).get(0).i64(2).op(0x7d).call(rec_index).op(0x7c).end();
    let rec = w.func(&[I64], &[I64], &[], &c);
    assert_eq!(rec, rec_index);

    let mut pieces = vec![];
    pieces.push(Code::new().call(fib).bytes());
    for i in 0..5 {
        pieces.push(Code::new().i32(i).call(table_branch).bytes());
    }
    for i in 0..2 {
        pieces.push(Code::new().i32(i).call(branches).bytes());
    }
    pieces.push(Code::new().i32(10).call(use_many).bytes());
    pieces.push(Code::new().call(dead).bytes());
    pieces.push(Code::new().i32(100).call(squares).bytes());
    pieces.push(Code::new().i32(100_000).call(squares).bytes());
    pieces.push(Code::new().i64(25).call(rec).bytes());
    let pieces: Vec<Code> = pieces.into_iter().map(Code).collect();
    main_of_results(&mut w, write, &pieces);
    let (out, code) = run_everywhere("control", &w.finish());
    assert_eq!(code, 0);
    let r = results(&out);
    assert_eq!(r[0], 12586269025);
    // br_table: 0 -> 100 + 1 (to the outer block), 1 -> 100 * 2, 2 -> 100, 3 -> 200, 4 (default) -> 200.
    assert_eq!(&r[1..6], &[101, 200, 100, 200, 200]);
    assert_eq!(&r[6..8], &[35 - 4 + 9, 12 - 3 + 10]);
    assert_eq!(r[9], 7);
    assert_eq!(r[10], (0..100i64).map(|i| i * i).sum::<i64>());
    assert_eq!(r[12], 75025);
}

#[test]
fn globals_tables_and_references() {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    w.memory = Some((1, None));
    w.export_memory();
    w.table = Some((FUNCREF, 4, Some(64)));
    let counter = w.global(I64, true, Code::new().i64(5));
    let scale = w.global(F64, true, Code::new().f64(1.5f64.to_bits()));
    let fixed = w.global(I32, false, Code::new().i32(10).i32(32).op(0x6a));
    let from_start = w.global(I32, true, Code::new().i32(0));

    // Two signatures equal in structure, declared apart.
    let t1 = w.ty_new(&[I64], &[I64]);
    let t2 = w.ty_new(&[I64], &[I64]);
    let double = w.func_typed(t1, &[], Code::new().get(0).i64(2).op(0x7e));
    let square = w.func_typed(t2, &[], Code::new().get(0).get(0).op(0x7e));
    let negate = w.func_typed(t1, &[], Code::new().i64(0).get(0).op(0x7d));
    let other = w.func(&[I32], &[I32], &[], Code::new().get(0));
    w.elem(1, &[double, square]);
    // A passive segment, for table.init.
    let mut seg = vec![1, 0];
    uleb(&mut seg, 2);
    uleb(&mut seg, negate as u64);
    uleb(&mut seg, double as u64);
    w.elem_raw(seg);
    // A declarative segment: ref.func of these is allowed.
    let mut seg = vec![3, 0];
    uleb(&mut seg, 2);
    uleb(&mut seg, negate as u64);
    uleb(&mut seg, other as u64);
    w.elem_raw(seg);

    let start = w.func(&[], &[], &[], Code::new().i32(42).op(0x24).u(from_start as u64));
    w.start = Some(start);

    // call_indirect through index i with argument x.
    let call_at = |i: i32, x: i64| Code::new().i64(x).i32(i).op(0x11).u(t2 as u64).u(0).bytes();
    let mut pieces: Vec<Vec<u8>> = vec![call_at(1, 21), call_at(2, 9)];
    // Globals: bump the counter three times; scale * 4; the constant; the start's mark.
    let mut c = Code::new();
    for _ in 0..3 {
        c.op(0x23).u(counter as u64).i64(7).op(0x7e).op(0x24).u(counter as u64);
    }
    c.op(0x23).u(counter as u64);
    pieces.push(c.bytes());
    pieces.push(Code::new().op(0x23).u(scale as u64).f64(4.0f64.to_bits()).op(0xa2).op(0xb0).bytes());
    pieces.push(Code::new().op(0x23).u(fixed as u64).op(0xac).bytes());
    pieces.push(Code::new().op(0x23).u(from_start as u64).op(0xac).bytes());
    // table.size, table.get 0 is null, ref.func is not.
    pieces.push(Code::new().op(0xfc).u(16).u(0).op(0xac).bytes());
    pieces.push(Code::new().i32(0).op(0x25).u(0).op(0xd1).op(0xac).bytes());
    pieces.push(Code::new().op(0xd2).u(negate as u64).op(0xd1).op(0xac).bytes());
    // table.set 3 = negate, call it; table.grow by 2 with square; call entry 5.
    pieces.push(
        Code::new().i32(3).op(0xd2).u(negate as u64).op(0x26).u(0).bytes().into_iter().chain(call_at(3, 8)).collect(),
    );
    pieces.push(Code::new().op(0xd2).u(square as u64).i32(2).op(0xfc).u(15).u(0).op(0xac).bytes());
    pieces.push(call_at(5, 12));
    // table.grow beyond the maximum fails.
    pieces.push(Code::new().op(0xd0).op(FUNCREF).i32(1000).op(0xfc).u(15).u(0).op(0xac).bytes());
    // table.fill 0..1 with double; table.copy 1..3 to 4..6; call 0 and 5.
    let mut c = Code::new();
    c.i32(0).op(0xd2).u(double as u64).i32(1).op(0xfc).u(17).u(0);
    c.i32(4).i32(1).i32(2).op(0xfc).u(14).u(0).u(0);
    pieces.push(c.bytes().into_iter().chain(call_at(0, 100)).collect());
    pieces.push(call_at(5, 100));
    // table.init from the passive segment at 2, then elem.drop; an empty
    // init of a dropped segment is fine.
    let mut c = Code::new();
    c.i32(2).i32(0).i32(2).op(0xfc).u(12).u(1).u(0).op(0xfc).u(13).u(1);
    c.i32(0).i32(0).i32(0).op(0xfc).u(12).u(1).u(0);
    pieces.push(c.bytes().into_iter().chain(call_at(2, 5)).collect());
    pieces.push(call_at(3, 5));
    // typed select of references, and select of numbers.
    let mut c = Code::new();
    c.op(0xd2).u(square as u64).op(0xd0).op(FUNCREF).i32(0).op(0x1c).u(1).op(FUNCREF).op(0xd1).op(0xac);
    c.i64(3).i64(4).i32(1).op(0x1b).op(0x7c);
    pieces.push(c.bytes());

    let pieces: Vec<Code> = pieces.into_iter().map(Code).collect();
    main_of_results(&mut w, write, &pieces);
    let (out, _) = run_everywhere("tables", &w.finish());
    let r = results(&out);
    assert_eq!(&r[..2], &[42, 81]);
    assert_eq!(r[2], 5 * 343);
    assert_eq!(&r[3..6], &[6, 42, 42]);
    assert_eq!(&r[6..9], &[4, 1, 0]);
    assert_eq!(&r[9..12], &[-8, 4, 144]);
    assert_eq!(r[12], -1);
    assert_eq!(&r[13..15], &[200, 10000]);
    assert_eq!(&r[15..17], &[-5, 10]);
    assert_eq!(r[17], 1 + 3);
}

#[test]
fn memory_operations() {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    w.memory = Some((1, Some(4)));
    w.export_memory();
    w.data_count = true;
    w.data(16, &[0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0xff, 0x7f]);
    w.passive_data(b"passive bytes!");
    let mut pieces: Vec<Vec<u8>> = vec![];
    // Loads of each width and sign.
    for op in [0x2c, 0x2d, 0x2e, 0x2f, 0x28] {
        pieces.push(Code::new().i32(16).mem(op, 1).op(0xac).bytes());
    }
    for op in [0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x29] {
        pieces.push(Code::new().i32(17).mem(op, 0).bytes());
    }
    // Unaligned store and load, f32 and f64 through memory.
    pieces.push(Code::new().i32(301).i64(0x0102_0304_0506_0708).mem(0x37, 0).i32(301).mem(0x29, 0).bytes());
    pieces.push(Code::new().i32(203).f64(2.75f64.to_bits()).mem(0x39, 0).i32(203).mem(0x2b, 0).op(0xbd).bytes());
    pieces.push(Code::new().i32(207).f32(0x7fa0_0001).mem(0x38, 0).i32(207).mem(0x28, 0).op(0xad).bytes());
    // Narrow stores.
    pieces.push(
        Code::new().i32(400).i64(-1).mem(0x37, 0).i32(400).i64(0x1234).mem(0x3d, 1).i32(400).mem(0x29, 0).bytes(),
    );
    // memory.size, grow by 1 (old size), the new page is usable, grow past
    // the maximum fails, the size is 2.
    pieces.push(Code::new().op(0x3f).u(0).op(0xac).bytes());
    pieces.push(Code::new().i32(1).op(0x40).u(0).op(0xac).bytes());
    pieces.push(Code::new().i32(70000).i64(77).mem(0x37, 0).i32(70000).mem(0x29, 0).bytes());
    pieces.push(Code::new().i32(10).op(0x40).u(0).op(0xac).bytes());
    pieces.push(Code::new().op(0x3f).u(0).op(0xac).bytes());
    // memory.fill, memory.copy (overlapping both ways), memory.init, data.drop.
    let mut c = Code::new();
    c.i32(500).i32(0x41).i32(20).op(0xfc).u(11).u(0);
    c.i32(510).i32(16).i32(10).op(0xfc).u(10).u(0).u(0);
    c.i32(503).i32(510).i32(6).op(0xfc).u(10).u(0).u(0);
    c.i32(512).i32(503).i32(6).op(0xfc).u(10).u(0).u(0);
    c.i32(530).i32(0).i32(14).op(0xfc).u(8).u(1).u(0).op(0xfc).u(9).u(1);
    c.i32(0).i32(0).i32(0).op(0xfc).u(8).u(1).u(0);
    c.i32(500).mem(0x29, 0);
    pieces.push(c.bytes());
    for at in [508, 516, 530, 538] {
        pieces.push(Code::new().i32(at).mem(0x29, 0).bytes());
    }
    let pieces: Vec<Code> = pieces.into_iter().map(Code).collect();
    main_of_results(&mut w, write, &pieces);
    let (out, _) = run_everywhere("memory", &w.finish());
    let r = results(&out);
    assert_eq!(&r[..5], &[-126, 130, -31870, 33666, 0x8584_8382u32 as i32 as i64]);
    assert_eq!(r[12], 0x0102_0304_0506_0708);
    assert_eq!(r[15], 0x12_3400 | !0xff_ff00i64);
    assert_eq!(&r[16..21], &[1, 1, 77, -1, 2]);
}

/// A module that writes "before\n" and then does what `body` adds to main.
fn trap_module(setup: impl FnOnce(&mut Wasm) -> Code) -> Vec<u8> {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    w.memory = Some((1, None));
    w.export_memory();
    w.data(0, b"before\n");
    let body = setup(&mut w);
    let mut c = Code::new();
    c.i32(1).i32(0).i64(7).call(write).op(0x1a);
    c.0.extend_from_slice(&body.0);
    c.i32(0);
    let main = w.func(&[], &[I32], &[I64], &c);
    w.export("main", main);
    w.finish()
}

#[test]
fn traps() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("div-zero", trap_module(|_| Code::new().i32(1).i32(0).op(0x6d).op(0x1a).bytes().into())),
        ("div-overflow", trap_module(|_| Code::new().i32(i32::MIN).i32(-1).op(0x6d).op(0x1a).bytes().into())),
        ("rem-zero", trap_module(|_| Code::new().i64(5).i64(0).op(0x82).op(0x1a).bytes().into())),
        ("load-out", trap_module(|_| Code::new().i32(65534).mem(0x28, 0).op(0x1a).bytes().into())),
        ("store-offset", trap_module(|_| Code::new().i32(0).i64(1).mem(0x37, 65529).bytes().into())),
        ("load-wraps", trap_module(|_| Code::new().i32(-4).mem(0x28, 8).op(0x1a).bytes().into())),
        ("unreachable", trap_module(|_| Code::new().op(0x00).bytes().into())),
        ("trunc-nan", trap_module(|_| Code::new().f64(f64::NAN.to_bits()).op(0xaa).op(0x1a).bytes().into())),
        ("trunc-range", trap_module(|_| Code::new().f32((-1.0f32).to_bits()).op(0xaf).op(0x1a).bytes().into())),
        ("copy-out", trap_module(|_| Code::new().i32(65000).i32(0).i32(1000).op(0xfc).u(10).u(0).u(0).bytes().into())),
        ("fill-out", trap_module(|_| Code::new().i32(65536).i32(0).i32(1).op(0xfc).u(11).u(0).bytes().into())),
        (
            "indirect-signature",
            trap_module(|w| {
                w.table = Some((FUNCREF, 2, None));
                let f = w.func(&[I32], &[I32], &[], Code::new().get(0));
                w.elem(0, &[f]);
                let t = w.ty(&[I64], &[I64]);
                Code::new().i64(1).i32(0).op(0x11).u(t as u64).u(0).op(0x1a).bytes().into()
            }),
        ),
        (
            "indirect-null",
            trap_module(|w| {
                w.table = Some((FUNCREF, 2, None));
                let t = w.ty(&[], &[]);
                Code::new().i32(1).op(0x11).u(t as u64).u(0).bytes().into()
            }),
        ),
        (
            "indirect-index",
            trap_module(|w| {
                w.table = Some((FUNCREF, 2, None));
                let t = w.ty(&[], &[]);
                Code::new().i32(2).op(0x11).u(t as u64).u(0).bytes().into()
            }),
        ),
        (
            "table-get",
            trap_module(|w| {
                w.table = Some((FUNCREF, 2, None));
                Code::new().i32(7).op(0x25).u(0).op(0x1a).bytes().into()
            }),
        ),
        (
            "stack-overflow",
            trap_module(|w| {
                // f(x) = f(x + 1) + 1, forever; its index is 1.
                let f = w.func(&[I64], &[I64], &[], Code::new().get(0).i64(1).op(0x7c).call(1).i64(1).op(0x7c));
                assert_eq!(f, 1);
                Code::new().i64(0).call(f).op(0x1a).bytes().into()
            }),
        ),
    ];
    let node = node();
    let dir = TempDir::new("traps");
    for (name, wasm) in &cases {
        if let Some(node) = &node {
            let (out, code) = run_node(node, &dir, name, wasm);
            assert_eq!((out.as_slice(), code), (&b"before\n"[..], None), "{name}: Node.js does not trap");
        }
        let m = import(wasm, &Options::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(interpret(&m, 100_000_000).is_err(), "{name}: the interpreter does not stop");
        for arch in ARCHS {
            let Some(ran) = run_native(&dir, name, &m, arch) else { continue };
            assert!(ran.trapped(), "{name} on {}: no trap: {ran:?}", arch.name());
            assert_eq!(ran.stdout, b"before\n", "{name} on {}", arch.name());
        }
    }
}

#[test]
fn segment_out_of_bounds_fails_instantiation() {
    let mut w = Wasm::new();
    w.memory = Some((1, None));
    w.data(65530, b"0123456789");
    let main = w.func(&[], &[I32], &[], Code::new().i32(0));
    w.export("main", main);
    let m = import(&w.finish(), &Options::default()).unwrap();
    assert!(interpret(&m, 1000).is_err());
    let dir = TempDir::new("segment");
    assert!(run_native(&dir, "segment", &m, Arch::X86_64).unwrap().trapped());
}

#[test]
fn memarg_alignment() {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    w.memory = Some((1, None));
    w.export_memory();
    w.data(32, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let pieces: Vec<Code> = [
        // Hints below the size of the access, at addresses that have them.
        Code::new().i32(32).mem_aligned(0x29, 0, 1).bytes(),
        Code::new().i32(33).mem_aligned(0x29, 1, 1).bytes(),
        Code::new().i32(36).mem_aligned(0x28, 0, 1).op(0xad).bytes(),
        Code::new().i32(32).mem_aligned(0x2f, 0, 3).op(0xad).bytes(),
        Code::new().i32(36).mem_aligned(0x2b, 2, 0).op(0xbd).bytes(),
        Code::new()
            .i32(301)
            .i64(0x0102_0304_0506_0708)
            .mem_aligned(0x37, 0, 0)
            .i32(301)
            .mem_aligned(0x29, 0, 0)
            .bytes(),
        Code::new().i32(306).i32(0x0a0b_0c0d).mem_aligned(0x36, 1, 0).i32(306).mem_aligned(0x35, 1, 0).bytes(),
        Code::new()
            .i32(402)
            .f32(0x4049_0fdb)
            .mem_aligned(0x38, 1, 0)
            .i32(402)
            .mem_aligned(0x2a, 1, 0)
            .op(0xbc)
            .op(0xad)
            .bytes(),
        // Natural hints at aligned addresses.
        Code::new().i32(32).mem_aligned(0x29, 3, 0).bytes(),
        Code::new().i32(36).mem_aligned(0x28, 2, 0).op(0xad).bytes(),
        // memory.copy and memory.fill at odd addresses, more than a word.
        {
            let mut c = Code::new();
            c.i32(501).i32(0x5a).i32(19).op(0xfc).u(11).u(0);
            c.i32(523).i32(33).i32(13).op(0xfc).u(10).u(0).u(0);
            c.i32(505).i32(503).i32(11).op(0xfc).u(10).u(0).u(0);
            c.i32(503).mem(0x29, 0).i32(525).mem(0x29, 0).op(0x85).i32(509).mem(0x29, 0).op(0x85);
            c.bytes()
        },
        // A hint is not a promise: 4 for an address that is odd.
        Code::new().i32(33).mem_aligned(0x29, 2, 0).bytes(),
        // Nor one of the size of the access.
        Code::new().i32(33).mem_aligned(0x29, 3, 0).bytes(),
    ]
    .into_iter()
    .map(Code)
    .collect();
    main_of_results(&mut w, write, &pieces);
    let wasm = w.finish();
    let m = import(&wasm, &Options::default()).unwrap();
    let text = m.to_string();
    // The loads and stores of main whose hints are below their sizes say
    // 1 (15 in the pieces, the 13 that keep their results); those whose
    // hints are their sizes hint them; the words of memory.copy and
    // memory.fill say 1.
    let main = text.split("\nfn @").find(|f| f.split('(').next().is_some_and(|n| n.ends_with("_main"))).expect("main");
    let said = |a: u32| main.matches(&format!(" align {a}\n")).count();
    let hinted = |h: u32| main.matches(&format!(" hint {h}\n")).count();
    assert_eq!((said(1), said(2), said(4)), (28, 0, 0), "{main}");
    assert_eq!((hinted(1), hinted(2), hinted(4), hinted(8)), (0, 0, 1, 2), "{main}");
    for helper in ["__wasm_memmove", "__wasm_memset"] {
        let f = text.split("\nfn @").find(|f| f.starts_with(helper)).expect(helper);
        assert!(f.contains(" align 1\n"), "{f}");
    }
    let (out, _) = run_everywhere("memarg", &wasm);
    let r: Vec<u64> = results(&out).into_iter().map(i64::cast_unsigned).collect();
    assert_eq!(&r[..2], &[0x9988_7766_5544_3322, 0xaa99_8877_6655_4433]);
    assert_eq!(&r[5..8], &[0x0102_0304_0506_0708, 0x0a0b_0c0d, 0x4049_0fdb]);
    assert_eq!(&r[8..10], &[0x8877_6655_4433_2211, 0x8877_6655]);
    assert_eq!(r[11..13], [0x9988_7766_5544_3322; 2]);
}

#[test]
fn bounds_checks_can_be_disabled() {
    let wasm = trap_module(|_| Code::new().i32(70000).mem(0x28, 0).op(0x1a).bytes().into());
    let checked = import(&wasm, &Options::default()).unwrap();
    let unchecked = import(&wasm, &Options { bounds_checks: false, ..Options::default() }).unwrap();
    let size = |m: &ryvex_ir::Module| m.functions.iter().map(|f| f.size()).sum::<usize>();
    assert!(size(&unchecked) < size(&checked));
}

#[test]
fn wasi_command() {
    // A `_start` that writes with fd_write (two buffers), checks the empty
    // arguments, reads the clock and random bytes, and exits with 7.
    let mut w = Wasm::new();
    let wasi = "wasi_snapshot_preview1";
    let fd_write = w.import(wasi, "fd_write", &[I32, I32, I32, I32], &[I32]);
    let args_sizes = w.import(wasi, "args_sizes_get", &[I32, I32], &[I32]);
    let clock = w.import(wasi, "clock_time_get", &[I32, I64, I32], &[I32]);
    let random = w.import(wasi, "random_get", &[I32, I32], &[I32]);
    let exit = w.import(wasi, "proc_exit", &[I32], &[]);
    w.memory = Some((1, None));
    w.export_memory();
    w.data(100, b"Hello, ");
    w.data(200, b"WASI!\n");
    // iovecs at 0: (100, 7), (200, 6).
    w.data(0, &[100, 0, 0, 0, 7, 0, 0, 0, 200, 0, 0, 0, 6, 0, 0, 0]);
    let mut c = Code::new();
    c.i32(1).i32(0).i32(2).i32(16).call(fd_write).op(0x1a);
    c.i32(20).i32(24).call(args_sizes).op(0x1a);
    c.i32(0).i64(1).i32(32).call(clock).op(0x1a);
    c.i32(40).i32(4).call(random).op(0x1a);
    // Status: written bytes (13) - 6 + argc (0) + time (0).
    c.i32(16).mem(0x28, 0).i32(6).op(0x6b).i32(20).mem(0x28, 0).op(0x6a).i32(32).mem(0x29, 0).op(0xa7).op(0x6a);
    c.call(exit);
    let start = w.func(&[], &[], &[], &c);
    w.export("_start", start);
    let wasm = w.finish();
    let m = import(&wasm, &Options::default()).unwrap();
    assert!(m.function("__wasm_export__start").is_some());
    let got = interpret(&m, 1_000_000).unwrap();
    assert_eq!((got.stdout.as_slice(), got.code), (&b"Hello, WASI!\n"[..], 7));
    let dir = TempDir::new("wasi");
    for arch in ARCHS {
        let Some(ran) = run_native(&dir, "wasi", &m, arch) else { continue };
        assert_eq!((ran.stdout.as_slice(), ran.code), (&b"Hello, WASI!\n"[..], Some(7)), "{}", arch.name());
    }
    check_big_endian(&dir, "wasi", &wasm, &Options::default(), 1_000_000, (b"Hello, WASI!\n", 7));
    if let Some(node) = node() {
        assert_eq!(run_node(&node, &dir, "wasi", &wasm), (b"Hello, WASI!\n".to_vec(), Some(7)));
    }
}

#[test]
fn imports_and_exports() {
    let mut w = Wasm::new();
    let foo = w.import("env", "foo", &[I32], &[I32]);
    let f = w.func(&[I32], &[I32], &[], Code::new().get(0).call(foo));
    w.export("bar", f);
    w.export("baz", f);
    w.export("foo_again", foo);
    let wasm = w.finish();
    // By default, an unknown import is an error that names it.
    let e = import(&wasm, &Options::default()).unwrap_err();
    assert!(e.message.contains("env.foo"), "{e}");
    // As an external symbol: calls to `foo`, exports keep their names.
    let opts = Options { imports: ImportPolicy::External, entry: Entry::None, ..Options::default() };
    let m = import(&wasm, &opts).unwrap();
    let bar = m.function("bar").unwrap();
    assert_eq!(bar.linkage, ryvex_ir::Linkage::Export);
    assert!(m.function("baz").is_some() && m.function("foo_again").is_some());
    assert!(m.function("main").is_none());
    // An object for a system linker.
    let obj = ryvex_x64::X64.compile(&m).map(|o| ryvex_codegen::elf::write_object(&o));
    use ryvex_codegen::Backend;
    assert!(obj.is_ok_and(|o| o.is_ok()));
}

#[test]
fn unsupported_features_are_named() {
    let simd = {
        let mut w = Wasm::new();
        let mut c = Code::new();
        c.op(0xfd).u(12).0.extend_from_slice(&[0; 16]);
        w.func(&[], &[], &[], c.op(0x1a));
        w.finish()
    };
    assert!(decode(&simd).unwrap_err().message.contains("SIMD"));
    let threads = {
        let mut w = Wasm::new();
        w.func(&[], &[], &[], Code::new().op(0xfe).u(3).op(0));
        w.finish()
    };
    assert!(decode(&threads).unwrap_err().message.contains("threads"));
    let v128 = {
        let mut w = Wasm::new();
        w.func(&[0x7b], &[], &[], &Code::new());
        w.finish()
    };
    assert!(decode(&v128).unwrap_err().message.contains("SIMD"));
    assert!(decode(b"\0asm\x0d\0\x01\0").unwrap_err().message.contains("component"));
    assert!(decode(b"not wasm").is_err());
    // Truncated modules are errors, not panics.
    let mut w = Wasm::new();
    w.memory = Some((1, None));
    let main = w.func(&[], &[I32], &[I64], Code::new().i64(1).i64(2).op(0x7c).op(0xa7));
    w.export("main", main);
    let good = w.finish();
    for n in 0..good.len() {
        let _ = decode(&good[..n]).and_then(|m| ryvex_wasm_import::translate(&m, &Options::default()));
    }
    // Type errors are found.
    let mut w = Wasm::new();
    w.func(&[], &[I32], &[], Code::new().i64(1));
    assert!(import(&w.finish(), &Options::default()).is_err());
}
