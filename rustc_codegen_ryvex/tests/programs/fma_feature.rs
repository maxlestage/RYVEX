//! `-C target-feature=+fma` on x86-64 (the line below, which tests/run.sh
//! reads there): `mul_add` is a `vfmadd231sd`, `mul_add_relaxed` fused as
//! LLVM fuses `llvm.fmuladd` with FMA, and `cfg!(target_feature)` says what
//! the processor has. Elsewhere, the program as it is.
//@ x86_64: -C target-feature=+fma
#![feature(float_mul_add_relaxed)]

#[inline(never)]
fn fma64(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}

#[inline(never)]
fn fma32(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

#[inline(never)]
fn relaxed(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add_relaxed(b, c)
}

#[inline(never)]
fn dot(a: &[f64], b: &[f64]) -> f64 {
    let mut s = 0.0;
    for (x, y) in a.iter().zip(b) {
        s = x.mul_add(*y, s);
    }
    s
}

fn main() {
    println!(
        "fma {} avx {} avx2 {} sse4.1 {}",
        cfg!(target_feature = "fma"),
        cfg!(target_feature = "avx"),
        cfg!(target_feature = "avx2"),
        cfg!(target_feature = "sse4.1")
    );
    let e = 2f64.powi(-30);
    let doubles = [
        (1.0 + e, 1.0 - e, -1.0),
        (0.1, 10.0, -1.0),
        (f64::MAX, 2.0, -f64::MAX),
        (2f64.powi(-1000), 2f64.powi(-60), 5e-324),
        (0.0, -1.0, -0.0),
        (f64::INFINITY, 0.0, 1.0),
        (f64::NAN, 2.0, 1.0),
    ];
    for (a, b, c) in doubles {
        let r = fma64(a, b, c);
        println!("{r:e} {:x} {:e}", r.to_bits(), relaxed(a, b, c));
    }
    let fe = 2f32.powi(-13);
    for (a, b, c) in [(1.0 + fe, 1.0 - fe, -1.0f32), (0.1, 10.0, -1.0), (3e38, 10.0, -3e38)] {
        let r = fma32(a, b, c);
        println!("{r:e} {:x}", r.to_bits());
    }
    let a: Vec<f64> = (1..=1000).map(|i| 1.0 / i as f64).collect();
    let b: Vec<f64> = (1..=1000).map(|i| 1.0 / (i + 1) as f64).collect();
    println!("{:x}", dot(&a, &b).to_bits());
}
