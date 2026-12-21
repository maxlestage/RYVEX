//! Multiplications-additions of floats: `mul_add`, rounded once (a product
//! rounded then added gives another result for each of these), and
//! `mul_add_relaxed`, fused where the target has the instruction.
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

fn main() {
    let e = 2f64.powi(-30);
    let doubles = [
        (1.0 + e, 1.0 - e, -1.0),
        (0.1, 10.0, -1.0),
        (1e308, 10.0, -1e308),
        (f64::MAX, 2.0, -f64::MAX),
        (f64::MIN_POSITIVE, 0.5, 0.0),
        (2f64.powi(-1000), 2f64.powi(-60), 5e-324),
        (3.0, 1.0 / 3.0, -1.0),
        (0.0, -1.0, -0.0),
        (f64::INFINITY, 0.0, 1.0),
        (-1e308, 10.0, f64::INFINITY),
    ];
    for (a, b, c) in doubles {
        let r = fma64(a, b, c);
        println!("{r:e} {:x} {:e}", r.to_bits(), a * b + c);
    }
    let fe = 2f32.powi(-13);
    let floats = [
        (1.0 + fe, 1.0 - fe, -1.0f32),
        (0.1, 10.0, -1.0),
        (3e38, 10.0, -3e38),
        (f32::MIN_POSITIVE, 0.5, 0.0),
        (1.0 + fe, 1.0 + fe, 2f32.powi(-27)),
        (f32::NAN, 1.0, 1.0),
    ];
    for (a, b, c) in floats {
        let r = fma32(a, b, c);
        println!("{r:e} {:x} {:e}", r.to_bits(), a * b + c);
    }
    // A sum of products, each rounded once.
    let (mut s, mut t) = (0f64, 0f32);
    for i in 1..=1000 {
        s = (1.0 / i as f64).mul_add(1.0 / (i + 1) as f64, s);
        t = (1.0 / i as f32).mul_add(1.0 / (i + 3) as f32, t);
    }
    println!("{:x} {:x}", s.to_bits(), t.to_bits());
    // Fused or not, the same for these: exact products. Then one rounded
    // once where the target fuses it (AArch64, RISC-V, LoongArch, POWER),
    // twice on x86-64 without FMA, as with LLVM.
    println!("{} {} {}", relaxed(2.0, 3.0, 1.0), relaxed(0.5, -4.0, 2.0), relaxed(1.5, 1.5, -2.25));
    println!("{:e}", relaxed(1.0 + e, 1.0 - e, -1.0));
}
