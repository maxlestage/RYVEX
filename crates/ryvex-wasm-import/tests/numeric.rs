//! Every numeric instruction on edge values (zeros, extremes, NaNs with
//! payloads, infinities, halves, limits of conversions), in modules written
//! byte by byte: the results must be those Node.js gives, bit for bit, in
//! the interpreter and natively on each architecture. Float results that are
//! NaN are compared as NaN (wasm leaves their payload open), except for
//! `abs`, `neg` and `copysign`, which are exact.

mod common;

use common::*;
use ryvex_codegen::Arch;
use ryvex_wasm_import::{Options, import};

const I32_VALUES: &[u32] = &[
    0,
    1,
    2,
    7,
    31,
    32,
    33,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    0xffff_ffff,
    0xffff_fff9,
    0x1234_5678,
    0xdead_beef,
    0x0000_ff00,
    0x8000_7f80,
];

const I64_VALUES: &[u64] = &[
    0,
    1,
    2,
    7,
    63,
    64,
    65,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_fff9,
    0x1234_5678_9abc_def0,
    0x0020_0000_0000_0001,
    0xfedc_ba98_7654_3210,
];

fn f32_values() -> Vec<u32> {
    let mut v: Vec<u32> = [
        0.0f32,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        1.5,
        -1.5,
        2.5,
        -2.5,
        0.49999997,
        3.7,
        -3.7,
        8388607.5,
        8388609.0,
        -8388609.0,
        16777217.0,
        2147483520.0,
        2147483648.0,
        -2147483648.0,
        -2147483904.0,
        4294967040.0,
        4294967296.0,
        9.223372e18,
        -9.223372e18,
        1.8446743e19,
        1e-45,
        1.1754942e-38,
        f32::MAX,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.99999994,
    ]
    .iter()
    .map(|x| x.to_bits())
    .collect();
    v.extend([0x7fc0_0000, 0xffc0_0000, 0x7fa0_0001, 0xff80_0123]);
    v
}

fn f64_values() -> Vec<u64> {
    let mut v: Vec<u64> = [
        0.0f64,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        1.5,
        -1.5,
        2.5,
        -2.5,
        0.49999999999999994,
        3.7,
        -3.7,
        4503599627370495.5,
        4503599627370497.0,
        -4503599627370497.0,
        2147483647.9,
        2147483648.0,
        -2147483648.9,
        -2147483649.0,
        4294967295.9,
        4294967296.0,
        9.223372036854775e18,
        9.223372036854776e18,
        -9.223372036854776e18,
        1.844_674_407_370_955e19,
        1.8446744073709552e19,
        5e-324,
        2.2250738585072014e-308,
        f64::MAX,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.9999999999999999,
        1e300,
    ]
    .iter()
    .map(|x| x.to_bits())
    .collect();
    v.extend([0x7ff8_0000_0000_0000, 0xfff8_0000_0000_0000, 0x7ff4_0000_0000_0001, 0xfff0_0000_0000_0123]);
    v
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    I32,
    I64,
    F32,
    F64,
}

struct Case {
    /// The instruction: an opcode, or 0xfc and a number.
    op: Vec<u8>,
    args: Vec<(T, u64)>,
    result: T,
    /// Whether a NaN result keeps its bits.
    exact: bool,
}

fn values(t: T) -> Vec<u64> {
    match t {
        T::I32 => I32_VALUES.iter().map(|&x| x as u64).collect(),
        T::I64 => I64_VALUES.to_vec(),
        T::F32 => f32_values().iter().map(|&x| x as u64).collect(),
        T::F64 => f64_values(),
    }
}

fn as_float(t: T, bits: u64) -> f64 {
    if t == T::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) }
}

/// Whether a float to integer conversion traps.
fn trunc_traps(from: T, bits: u64, to: T, signed: bool) -> bool {
    let x = as_float(from, bits);
    if x.is_nan() {
        return true;
    }
    let t = x.trunc();
    match (to, signed) {
        (T::I32, true) => !(-2147483648.0..=2147483647.0).contains(&t),
        (T::I32, false) => !(0.0..=4294967295.0).contains(&t),
        (_, true) => !(-9223372036854775808.0..9223372036854775808.0).contains(&t),
        _ => !(0.0..18446744073709551616.0).contains(&t),
    }
}

/// Whether an integer division traps.
fn div_traps(t: T, code: u8, a: u64, b: u64) -> bool {
    let base = if t == T::I32 { 0x6d } else { 0x7f };
    let k = code - base;
    let bits = if t == T::I32 { 32 } else { 64 };
    let min = 1u64 << (bits - 1);
    b == 0 || (k == 0 && a == min && b == (if bits == 32 { 0xffff_ffff } else { u64::MAX }))
}

fn cases() -> Vec<Case> {
    let mut v = vec![];
    let unary = |v: &mut Vec<Case>, ops: &[u8], from: T, to: T, exact: bool| {
        for &op in ops {
            for x in values(from) {
                let traps = match op {
                    0xa8 | 0xaa => trunc_traps(from, x, T::I32, true),
                    0xa9 | 0xab => trunc_traps(from, x, T::I32, false),
                    0xae | 0xb0 => trunc_traps(from, x, T::I64, true),
                    0xaf | 0xb1 => trunc_traps(from, x, T::I64, false),
                    _ => false,
                };
                if !traps {
                    v.push(Case { op: vec![op], args: vec![(from, x)], result: to, exact });
                }
            }
        }
    };
    unary(&mut v, &[0x45, 0x67, 0x68, 0x69, 0xc0, 0xc1], T::I32, T::I32, false);
    unary(&mut v, &[0x50, 0xa7], T::I64, T::I32, false);
    unary(&mut v, &[0x79, 0x7a, 0x7b, 0xc2, 0xc3, 0xc4], T::I64, T::I64, false);
    unary(&mut v, &[0x8b, 0x8c], T::F32, T::F32, true);
    unary(&mut v, &[0x8d, 0x8e, 0x8f, 0x90, 0x91], T::F32, T::F32, false);
    unary(&mut v, &[0x99, 0x9a], T::F64, T::F64, true);
    unary(&mut v, &[0x9b, 0x9c, 0x9d, 0x9e, 0x9f], T::F64, T::F64, false);
    unary(&mut v, &[0xa8, 0xa9, 0xbc], T::F32, T::I32, false);
    unary(&mut v, &[0xaa, 0xab], T::F64, T::I32, false);
    unary(&mut v, &[0xac, 0xad], T::I32, T::I64, false);
    unary(&mut v, &[0xae, 0xaf], T::F32, T::I64, false);
    unary(&mut v, &[0xb0, 0xb1, 0xbd], T::F64, T::I64, false);
    unary(&mut v, &[0xb2, 0xb3, 0xbe], T::I32, T::F32, false);
    unary(&mut v, &[0xb4, 0xb5], T::I64, T::F32, false);
    unary(&mut v, &[0xb6], T::F64, T::F32, false);
    unary(&mut v, &[0xb7, 0xb8], T::I32, T::F64, false);
    unary(&mut v, &[0xb9, 0xba, 0xbf], T::I64, T::F64, false);
    unary(&mut v, &[0xbb], T::F32, T::F64, false);
    // The saturating conversions.
    for n in 0u8..8 {
        let from = if n & 2 == 0 { T::F32 } else { T::F64 };
        let to = if n < 4 { T::I32 } else { T::I64 };
        for x in values(from) {
            v.push(Case { op: vec![0xfc, n], args: vec![(from, x)], result: to, exact: false });
        }
    }
    let binary = |v: &mut Vec<Case>, ops: std::ops::RangeInclusive<u8>, t: T, to: T, exact: bool| {
        for op in ops {
            for a in values(t) {
                for b in values(t) {
                    let traps = match (t, op) {
                        (T::I32, 0x6d..=0x70) | (T::I64, 0x7f..=0x82) => div_traps(t, op, a, b),
                        _ => false,
                    };
                    if !traps {
                        v.push(Case { op: vec![op], args: vec![(t, a), (t, b)], result: to, exact });
                    }
                }
            }
        }
    };
    binary(&mut v, 0x46..=0x4f, T::I32, T::I32, false);
    binary(&mut v, 0x6a..=0x78, T::I32, T::I32, false);
    binary(&mut v, 0x51..=0x5a, T::I64, T::I32, false);
    binary(&mut v, 0x7c..=0x8a, T::I64, T::I64, false);
    binary(&mut v, 0x5b..=0x60, T::F32, T::I32, false);
    binary(&mut v, 0x92..=0x97, T::F32, T::F32, false);
    binary(&mut v, 0x98..=0x98, T::F32, T::F32, true);
    binary(&mut v, 0x61..=0x66, T::F64, T::I32, false);
    binary(&mut v, 0xa0..=0xa5, T::F64, T::F64, false);
    binary(&mut v, 0xa6..=0xa6, T::F64, T::F64, true);
    v
}

fn push_const(c: &mut Code, t: T, x: u64) {
    match t {
        T::I32 => c.i32(x as u32 as i32),
        T::I64 => c.i64(x as i64),
        T::F32 => c.f32(x as u32),
        T::F64 => c.f64(x),
    };
}

/// A module whose `main` computes every case and writes the 8-byte results.
fn module(cases: &[Case]) -> Vec<u8> {
    let mut w = Wasm::new();
    let write = w.import("env", "write", &[I32, I32, I64], &[I64]);
    let bytes = cases.len() * 8;
    w.memory = Some(((bytes / 65536) as u32 + 1, None));
    w.export_memory();
    // Locals of the chunks: f32 then f64, for the NaN test.
    let mut chunks = vec![];
    for (k, chunk) in cases.chunks(150).enumerate() {
        let mut c = Code::new();
        for (i, case) in chunk.iter().enumerate() {
            c.i32(((k * 150 + i) * 8) as i32);
            for &(t, x) in &case.args {
                push_const(&mut c, t, x);
            }
            for &b in &case.op {
                c.op(b);
            }
            match (case.result, case.exact) {
                (T::I32, _) => {
                    c.op(0xad);
                }
                (T::I64, _) => {}
                (T::F32, true) => {
                    c.op(0xbc).op(0xad);
                }
                (T::F64, true) => {
                    c.op(0xbd);
                }
                (T::F32, false) => {
                    // select(bits, canonical NaN, r == r)
                    c.set(0).get(0).op(0xbc).op(0xad).i64(0x7fc0_0000).get(0).get(0).op(0x5b).op(0x1b);
                }
                (T::F64, false) => {
                    c.set(1).get(1).op(0xbd).i64(0x7ff8_0000_0000_0000).get(1).get(1).op(0x61).op(0x1b);
                }
            }
            c.mem(0x37, 0);
        }
        chunks.push(w.func(&[], &[], &[F32, F64], &c));
    }
    let mut main = Code::new();
    for f in chunks {
        main.call(f);
    }
    main.i32(1).i32(0).i64(bytes as i64).call(write).op(0x1a).i32(0);
    let m = w.func(&[], &[I32], &[], &main);
    w.export("main", m);
    w.finish()
}

#[test]
fn numeric_instructions_agree_with_node() {
    let Some(node) = node() else {
        eprintln!("node is not installed: skipped");
        return;
    };
    let cases = cases();
    let wasm = module(&cases);
    let dir = TempDir::new("numeric");
    let (want, code) = run_node(&node, &dir, "numeric", &wasm);
    assert_eq!(code, Some(0), "Node.js fails");
    assert_eq!(want.len(), cases.len() * 8);
    let m = import(&wasm, &Options::default()).unwrap();
    let explain = |got: &[u8]| -> String {
        let mut bad = vec![];
        for (i, case) in cases.iter().enumerate() {
            let (g, w) = (&got[i * 8..i * 8 + 8], &want[i * 8..i * 8 + 8]);
            if g != w && bad.len() < 20 {
                bad.push(format!(
                    "{:02x?} {:x?}: got {:#x}, want {:#x}",
                    case.op,
                    case.args.iter().map(|a| a.1).collect::<Vec<_>>(),
                    u64::from_le_bytes(g.try_into().unwrap()),
                    u64::from_le_bytes(w.try_into().unwrap())
                ));
            }
        }
        bad.join("\n")
    };
    let got = interpret(&m, 100_000_000).unwrap();
    assert!(got.stdout == want, "the interpreter differs:\n{}", explain(&got.stdout));
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::Mips64el] {
        let Some(ran) = run_native(&dir, "numeric", &m, arch) else { continue };
        assert_eq!(ran.code, Some(0), "{}", arch.name());
        assert!(ran.stdout == want, "{} differs:\n{}", arch.name(), explain(&ran.stdout));
    }
    let mut optimized = m.clone();
    ryvex_opt::optimize(&mut optimized, ryvex_opt::Level::O2);
    let ran = run_native(&dir, "numeric-O2", &optimized, Arch::X86_64).unwrap();
    assert!(ran.stdout == want, "optimized differs:\n{}", explain(&ran.stdout));
    // The results are written from the memory: little-endian everywhere.
    check_big_endian(&dir, "numeric", &wasm, &Options::default(), 100_000_000, (&want, 0));
    eprintln!("{} cases", cases.len());
}
