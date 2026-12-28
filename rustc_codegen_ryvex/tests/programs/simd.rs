//! Vectors of 8, 16 and 32 bytes: the operations lane by lane, comparisons
//! and their masks, the copies of values that hold them, at any alignment.
//! The numbers are read through `black_box`: the same in every build.
#![feature(core_intrinsics, repr_simd, intrinsics)]
#![allow(internal_features, dead_code)]

use std::hint::black_box;
use std::intrinsics::simd::*;

macro_rules! vectors {
    ($($name:ident $lane:ty, $n:literal, $mask:ident;)*) => { $(
        #[repr(simd)]
        #[derive(Clone, Copy)]
        struct $name([$lane; $n]);
        impl $name {
            #[inline(never)]
            fn from(p: &[u8]) -> $name {
                assert!(p.len() >= size_of::<$name>());
                unsafe { p.as_ptr().cast::<$name>().read_unaligned() }
            }
            fn lane<const I: u32>(self) -> $lane {
                unsafe { simd_extract(self, I) }
            }
            fn lanes(self) -> [$lane; $n] {
                unsafe { std::mem::transmute(self) }
            }
        }
    )* };
}

vectors! {
    I8x8 i8, 8, I8x8; U8x16 u8, 16, I8x16; I8x16 i8, 16, I8x16; I8x32 i8, 32, I8x32;
    I16x4 i16, 4, I16x4; I16x8 i16, 8, I16x8; U16x16 u16, 16, I16x16; I16x16 i16, 16, I16x16;
    I32x2 i32, 2, I32x2; U32x4 u32, 4, I32x4; I32x4 i32, 4, I32x4; I32x8 i32, 8, I32x8;
    U64x2 u64, 2, I64x2; I64x2 i64, 2, I64x2; I64x4 i64, 4, I64x4;
    F32x4 f32, 4, I32x4; F32x8 f32, 8, I32x8; F64x2 f64, 2, I64x2;
}

/// Sums, differences and bits, the comparisons and their masks as bits.
macro_rules! integers {
    ($bytes:expr, $($t:ident $m:ident $bits:ty),*) => { $(unsafe {
        let (a, b) = ($t::from(&$bytes[3..]), $t::from(&$bytes[40..]));
        println!("{} + {:?}", stringify!($t), simd_add(a, b).lanes());
        println!("- {:?}", simd_sub(a, b).lanes());
        println!("* {:?}", simd_mul(a, b).lanes());
        println!("&|^ {:?}", simd_xor(simd_and(a, b), simd_or(b, a)).lanes());
        let splat: $t = simd_splat(b.lane::<1>());
        let lt: $m = simd_lt(a, b);
        let ge: $m = simd_ge(a, splat);
        let eq: $m = simd_eq(a, splat);
        let ne: $m = simd_ne(simd_insert(b, 0, a.lane::<0>()), a);
        println!("{:?} {:?}", lt.lanes(), eq.lanes());
        let [x, y, z, w]: [$bits; 4] = [lt, ge, eq, ne].map(|m| simd_bitmask(m));
        println!("{x:b} {y:b} {z:b} {w:b}");
        println!("? {:?}", simd_select(ge, a, b).lanes());
    })* };
}

macro_rules! floats {
    ($bytes:expr, $($t:ident $m:ident $bits:ty),*) => { $(unsafe {
        let (a, b) = ($t::from(&$bytes[5..]), $t::from(&$bytes[41..]));
        let r = simd_div(simd_sub(simd_mul(a, b), simd_add(a, a)), b);
        println!("{} {:?}", stringify!($t), r.lanes().map(|x| if x.is_nan() { 0 } else { x.to_bits() }));
        // A NaN is neither below nor equal to anything.
        let nan: $t = simd_insert(a, 1, a.lane::<1>() * 0.0 / 0.0);
        let [x, y, z]: [$bits; 3] = [simd_lt(nan, b), simd_ne::<$t, $m>(nan, nan), simd_ge(b, a)].map(|m| simd_bitmask(m));
        println!("{x:b} {y:b} {z:b}");
    })* };
}

/// A group of a hash table: the positions of a byte, and of those that are
/// not used.
#[inline(never)]
fn find(group: &[u8; 16], tag: u8) -> (u16, u16) {
    unsafe {
        let g = group.as_ptr().cast::<U8x16>().read_unaligned();
        let same: I8x16 = simd_eq(g, simd_splat(tag));
        let g: I8x16 = std::mem::transmute(g);
        let free: I8x16 = simd_lt(g, simd_splat(0i8));
        (simd_bitmask(same), simd_bitmask(free))
    }
}

#[repr(simd)]
#[derive(Clone, Copy)]
struct Odd<const N: usize>([i8; N]);

/// The masks of `N` lanes of a vector whose other bytes are all ones.
#[inline(never)]
fn odd<const N: usize, M: std::fmt::Binary>(bytes: &[u8]) {
    let mut place = std::mem::MaybeUninit::<Odd<N>>::uninit();
    unsafe {
        place.as_mut_ptr().write_bytes(0xff, 1);
        place.as_mut_ptr().cast::<u8>().copy_from_nonoverlapping(bytes.as_ptr(), N);
        let x = *black_box(place.as_ptr());
        let below: Odd<N> = simd_lt(x, simd_splat(0i8));
        println!("{} {:b}", size_of::<Odd<N>>(), simd_bitmask::<_, M>(below));
    }
}

/// Vectors in structures, passed, returned and copied.
#[derive(Clone, Copy)]
#[repr(C)]
struct Held {
    before: u8,
    v: I32x4,
    after: u16,
}

#[inline(never)]
fn turned(mut h: Held, by: I32x4) -> Held {
    h.v = unsafe { simd_add(h.v, by) };
    h.before += 1;
    h
}

fn main() {
    let mut bytes = [0u8; 96];
    let mut x = black_box(12345u32);
    for b in &mut bytes {
        x = x.wrapping_mul(1103515245).wrapping_add(12345);
        *b = (x >> 16) as u8;
    }
    // Some lanes are equal.
    bytes.copy_within(40..46, 3);
    let bytes = black_box(bytes);
    integers!(bytes, I8x8 I8x8 u8, U8x16 I8x16 u16, I8x16 I8x16 u16, I8x32 I8x32 u32);
    integers!(bytes, I16x4 I16x4 u8, I16x8 I16x8 u8, U16x16 I16x16 u16);
    integers!(bytes, I32x2 I32x2 u8, U32x4 I32x4 u8, I32x4 I32x4 u8, I32x8 I32x8 u8);
    integers!(bytes, U64x2 I64x2 u8, I64x2 I64x2 u8, I64x4 I64x4 u8);
    let mut numbers = [0u8; 96];
    for (i, w) in numbers[1..].chunks_exact_mut(4).enumerate() {
        w.copy_from_slice(&(i as f32 * 1.25 - 9.0).to_bits().to_le_bytes());
    }
    let numbers = black_box(numbers);
    floats!(numbers, F32x4 I32x4 u8, F32x8 I32x8 u8);
    let mut doubles = [0u8; 96];
    for (i, w) in doubles[1..].chunks_exact_mut(4).enumerate() {
        w.copy_from_slice(&(0x3ff0_0000 + i as u32 * 0x111).to_le_bytes());
    }
    let doubles = black_box(doubles);
    floats!(doubles, F64x2 I64x2 u8);

    let mut group = [0xffu8; 16];
    group[3] = 0x25;
    group[9] = 0x25;
    group[15] = 0x7f;
    println!("{:?} {:?}", find(&black_box(group), 0x25), find(&black_box(group), 0xff));

    // Masks of wider and of narrower lanes than what is compared.
    unsafe {
        let (x, y) = (I32x4::from(&bytes[2..]), I32x4::from(&bytes[39..]));
        let wide: I64x4 = simd_lt(x, y);
        let narrow: I16x4 = simd_ge(x, y);
        println!("{:?} {:?} {:?}", wide.lanes(), narrow.lanes(), simd_bitmask::<_, u8>(narrow));
        println!("{:?}", simd_select(wide, x, y).lanes());
    }
    // Vectors with bytes after their lanes, which are no part of them.
    odd::<11, u16>(&bytes);
    odd::<5, u8>(&bytes);
    odd::<3, u8>(&bytes);

    let h = Held { before: 7, v: I32x4([1, -2, 3, i32::MAX]), after: 9 };
    let all = [turned(black_box(h), I32x4([1; 4])), h];
    let all = black_box(all.map(|h| turned(h, h.v)));
    println!("{:?}", all.map(|h| (h.before, h.v.lanes(), h.after)));
}
