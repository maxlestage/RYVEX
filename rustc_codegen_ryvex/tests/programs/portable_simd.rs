//! Vectors of `std::simd` and the `simd_*` intrinsics that work one lane at
//! a time.
#![feature(portable_simd, core_intrinsics, repr_simd)]
#![allow(internal_features)]
use std::hint::black_box;
use std::intrinsics::simd::*;
use std::simd::StdFloat;
use std::simd::prelude::*;
use std::simd::ptr::SimdConstPtr;

fn floats() {
    let a = black_box(f32x4::from_array([1.5, -2.5, 3.49, -0.75]));
    let b = black_box(f32x4::from_array([-7.0, f32::NAN, 0.5, 9.25]));
    println!("{:?} {:?} {:?} {:?} {:?}", a.floor(), a.ceil(), a.round(), a.trunc(), a.round_ties_even());
    println!("{:?} {:?} {:?}", a.abs().sqrt(), a.mul_add(a, a), b.abs());
    println!("{:?} {:?} {:?} {:?}", a.simd_min(b), a.simd_max(b), b.simd_min(a), b.simd_max(a));
    println!("{:?} {:?} {:?}", a.reduce_sum(), a.reduce_product(), a.reduce_max());
    println!("{:?} {:?} {:?}", a.cast::<i32>(), b.cast::<u8>(), b.cast::<f64>());
    let d = black_box(f64x4::from_array([4.0, 1e40, -1e300, 0.25]));
    println!("{:?} {:?} {:?} {:?}", d.sqrt(), d.cast::<f32>(), d.cast::<i64>(), d.cast::<u16>());
    println!("{:?} {:?}", d.signum(), d.copysign(-d));
    let whole = black_box(i64x4::from_array([i64::MIN, -1, 5, i64::MAX]));
    println!("{:?} {:?} {:?}", whole.cast::<f64>(), whole.cast::<f32>(), whole.cast::<i8>());
    println!("{:?}", black_box(u64x2::from_array([u64::MAX, 3])).cast::<f64>());
}

fn integers() {
    let a = black_box(i8x16::from_array([1, -1, 127, -128, 5, 90, -90, 0, 2, 4, 8, 16, 32, 64, -3, 33]));
    let b = black_box(i8x16::from_array([1, -1, 1, -1, 7, 90, -90, 0, -2, -4, 100, 120, 100, 64, 3, -33]));
    println!("{:?} {:?}", a.saturating_add(b), a.saturating_sub(b));
    println!("{:?} {:?} {:?}", a.saturating_abs(), a.reduce_min(), a.reduce_max());
    println!("{:?} {:?}", a.swap_bytes(), a.reverse_bits());
    println!("{:?} {:?} {:?}", a.leading_zeros(), a.trailing_zeros(), a.count_ones());
    let u = black_box(u16x8::from_array([0, 1, 65535, 256, 4096, 1000, 32768, 77]));
    println!("{:?} {:?}", u.saturating_add(u), u.saturating_sub(Simd::splat(500)));
    println!("{:?} {:?} {:?} {:?}", u.leading_zeros(), u.trailing_zeros(), u.swap_bytes(), u.reverse_bits());
    println!("{:?} {:?}", u.reduce_min(), u.simd_clamp(Simd::splat(10), Simd::splat(2000)));
    let q = black_box(u64x4::from_array([0, 1 << 63, 0x0123_4567_89ab_cdef, u64::MAX]));
    println!("{:?} {:?} {:?}", q.leading_zeros(), q.trailing_zeros(), q.reverse_bits());
    println!("{:?} {:?}", q.saturating_add(Simd::splat(2)), q.reduce_sum());
    let by = black_box(u64x4::from_array([0, 63, 9, 32]));
    let other = black_box(u64x4::from_array([!0, 5, 0xfedc_ba98_7654_3210, 1]));
    unsafe {
        println!("{:x?} {:x?}", simd_funnel_shl(q, other, by), simd_funnel_shr(q, other, by));
        println!("{:x?}", simd_carryless_mul(q, other));
        println!("{:x?}", simd_carryless_mul(a.cast::<u8>(), b.cast::<u8>()));
        println!("{} {}", simd_reduce_add_ordered::<_, i32>(u.cast::<i32>(), 9), simd_reduce_mul_ordered::<_, f32>(f32x2::from_array([2.5, 4.0]), 3.0));
    }
}

fn memory() {
    let mut all: Vec<u32> = (0..40).map(|i| i * i).collect();
    let at = black_box(usizex4::from_array([3, 39, 40, 7]));
    println!("{:?}", u32x4::gather_or(&all, at, Simd::splat(5)));
    println!("{:?}", u32x4::gather_or_default(&all, at * Simd::splat(2)));
    black_box(u32x4::from_array([100, 200, 300, 400])).scatter(&mut all, at);
    black_box(u32x4::from_array([1, 2, 3, 4])).scatter(&mut all, Simd::splat(20));
    println!("{all:?}");
    println!("{:?} {:?}", u32x8::load_or_default(&all[36..]), u32x4::load_or(&all[..3], Simd::splat(8)));
    let kept = black_box(Mask::<i32, 4>::from_array([true, false, false, true]));
    black_box(u32x4::splat(77)).store_select(&mut all[..4], kept);
    black_box(u32x8::splat(55)).store_select_ptr_like(&mut all[4..9]);
    println!("{:?}", &all[..12]);
    let first = Simd::<*const u32, 4>::splat(all.as_ptr()).wrapping_add(at);
    println!("{:?}", first.addr() - Simd::splat(all.as_ptr() as usize));
    println!("{:?}", first.cast::<u8>().wrapping_sub(Simd::splat(4)).addr() - Simd::splat(all.as_ptr() as usize));
}

/// The masked store of a slice shorter than the vector.
trait Partly {
    fn store_select_ptr_like(self, to: &mut [u32]);
}

impl Partly for u32x8 {
    fn store_select_ptr_like(self, to: &mut [u32]) {
        let mask = Mask::<i32, 8>::from_array(std::array::from_fn(|i| i < to.len()));
        unsafe { self.store_select_ptr(to.as_mut_ptr(), mask) };
    }
}

fn main() {
    floats();
    integers();
    memory();
}
