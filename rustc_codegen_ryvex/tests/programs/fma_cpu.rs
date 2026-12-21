//! `-C target-cpu=haswell` on x86-64 (the line below, which tests/run.sh
//! reads there): the code in the encodings of VEX, `mul_add` a
//! `vfmadd231sd`, and `cfg!(target_feature)` what Haswell has (of what
//! RYVEX uses). Elsewhere, the program as it is.
//@ x86_64: -C target-cpu=haswell
#![feature(float_mul_add_relaxed)]

#[inline(never)]
fn horner(x: f64, k: &[f64]) -> f64 {
    k.iter().fold(0.0, |r, &c| r.mul_add(x, c))
}

#[inline(never)]
fn axpy(a: f32, x: &[f32], y: &mut [f32]) {
    for (y, x) in y.iter_mut().zip(x) {
        *y = a.mul_add(*x, *y);
    }
}

fn main() {
    println!(
        "fma {} avx {} avx2 {} sse4.2 {} popcnt {}",
        cfg!(target_feature = "fma"),
        cfg!(target_feature = "avx"),
        cfg!(target_feature = "avx2"),
        cfg!(target_feature = "sse4.2"),
        cfg!(target_feature = "popcnt")
    );
    let k = [1.0, -0.5, 1.0 / 3.0, -0.25, 0.2, -1.0 / 6.0];
    for i in 0..8 {
        let x = i as f64 / 7.0;
        let r = horner(x, &k);
        println!("{r:e} {:x} {:e}", r.to_bits(), x.mul_add_relaxed(x, -1.0 / 49.0));
    }
    let x: Vec<f32> = (0..64).map(|i| (i as f32).sqrt()).collect();
    let mut y: Vec<f32> = (0..64).map(|i| 1.0 / (i + 1) as f32).collect();
    axpy(0.1, &x, &mut y);
    let sum: f32 = y.iter().sum();
    println!("{:x} {:x} {:x}", y[3].to_bits(), y[63].to_bits(), sum.to_bits());
    println!("{} ones in {:#x}", 0xdead_beef_u64.count_ones(), 0xdead_beef_u64);
}
