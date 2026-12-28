//! Functions with the C calling convention and with the Rust one, to be
//! called from a crate compiled by the other backend (see `tests/abi.sh`).
//!
//! The first ones are written by hand. The matrix at the end gives each
//! type of a list (structures of many sizes and alignments, of integers,
//! of floats and of both, 128-bit integers, tuples) the same functions in
//! both conventions: the value in every register position, after floats,
//! on the stack once every register is taken, mixed with other arguments,
//! returned; and a function that calls back functions of the program.

#![allow(improper_ctypes_definitions)]

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Small {
    pub a: u32,
    pub b: u16,
    pub c: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Twelve {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sixteen {
    pub a: u64,
    pub b: i32,
    pub c: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Big {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Doubles2 {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Floats3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Floats2 {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Doubles4 {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FloatInt {
    pub x: f64,
    pub n: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IntFloat {
    pub n: i32,
    pub x: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ByteDouble {
    pub n: u8,
    pub x: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OneFloat {
    pub x: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Wide {
    pub x: u128,
}

// --- The C convention --------------------------------------------------------

#[inline(never)]
pub extern "C" fn c_small(s: Small) -> u64 {
    s.a as u64 * 1000 + s.b as u64 * 10 + s.c as u64
}

#[inline(never)]
pub extern "C" fn c_make_small(a: u32, b: u16, c: u8) -> Small {
    Small { a, b, c }
}

#[inline(never)]
pub extern "C" fn c_twelve(s: Twelve, k: u32) -> Twelve {
    Twelve { a: s.a + k, b: s.b * k, c: s.c ^ k }
}

#[inline(never)]
pub extern "C" fn c_sixteen(s: Sixteen, t: Sixteen) -> Sixteen {
    Sixteen { a: s.a + t.a, b: s.b - t.b, c: s.c.wrapping_mul(t.c) }
}

#[inline(never)]
pub extern "C" fn c_big(s: Big, k: u64) -> Big {
    Big { a: s.a + k, b: s.b + 2 * k, c: s.c + 3 * k, d: s.d.wrapping_add(k as u8) }
}

#[inline(never)]
pub extern "C" fn c_big_sum(a: u8, s: Big, t: &Big) -> u64 {
    a as u64 + s.a + s.b + s.c + s.d as u64 + t.a + t.b + t.c + t.d as u64
}

#[inline(never)]
pub extern "C" fn c_doubles2(p: Doubles2, q: Doubles2) -> Doubles2 {
    Doubles2 { x: p.x * q.y, y: p.y - q.x }
}

#[inline(never)]
pub extern "C" fn c_floats3(p: Floats3, k: f32) -> Floats3 {
    Floats3 { x: p.x * k, y: p.y + k, z: p.z - k }
}

#[inline(never)]
pub extern "C" fn c_doubles4(p: Doubles4) -> Doubles4 {
    Doubles4 { a: p.d, b: p.c * 2.0, c: p.b + 0.5, d: -p.a }
}

#[inline(never)]
pub extern "C" fn c_float_int(p: FloatInt, q: IntFloat) -> FloatInt {
    FloatInt { x: p.x + q.x as f64, n: p.n * q.n }
}

#[inline(never)]
pub extern "C" fn c_int_float(q: IntFloat) -> IntFloat {
    IntFloat { n: q.n + 1, x: q.x * 0.5 }
}

#[inline(never)]
pub extern "C" fn c_byte_double(p: ByteDouble, one: OneFloat) -> ByteDouble {
    ByteDouble { n: p.n.wrapping_mul(3), x: p.x / one.x as f64 }
}

#[inline(never)]
pub extern "C" fn c_one_float(p: OneFloat, k: i32) -> OneFloat {
    OneFloat { x: p.x + k as f32 }
}

#[inline(never)]
pub extern "C" fn c_narrow(a: i8, b: u8, c: i16, d: u16, e: i32, f: u32, g: bool) -> i64 {
    a as i64 * 2 + b as i64 * 3 + c as i64 * 5 + d as i64 * 7 + e as i64 * 11 + f as i64 * 13 + g as i64
}

#[inline(never)]
pub extern "C" fn c_ret_i8(x: i32) -> i8 {
    (x - 200) as i8
}

#[inline(never)]
pub extern "C" fn c_ret_i16(x: i32) -> i16 {
    (x - 40000) as i16
}

#[inline(never)]
pub extern "C" fn c_ret_u32(x: u64) -> u32 {
    (x * 3) as u32
}

#[inline(never)]
pub extern "C" fn c_wide(a: u64, x: i128, y: u128) -> i128 {
    x * 3 - y as i128 + a as i128
}

#[inline(never)]
pub extern "C" fn c_wide_struct(a: u8, w: Wide, b: u8) -> Wide {
    Wide { x: w.x.rotate_left(a as u32) + b as u128 }
}

/// More integers than registers, then a structure of two words: whole on
/// the stack on AArch64, half in the last register on RISC-V.
#[inline(never)]
pub extern "C" fn c_many(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, s: Sixteen, h: u64, t: Small) -> u64 {
    a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * s.a + 9 * s.b as u64 + 10 * s.c as u64 + 11 * h + c_small(t)
}

/// More floats than registers, then structures of floats.
#[inline(never)]
pub extern "C" fn c_many_floats(
    a: f64,
    b: f32,
    c: f64,
    d: f32,
    e: f64,
    f: f32,
    g: f64,
    p: Doubles2,
    h: f64,
    q: FloatInt,
    i: f32,
    n: i32,
) -> f64 {
    a + 2.0 * b as f64 + 3.0 * c + 4.0 * d as f64 + 5.0 * e + 6.0 * f as f64 + 7.0 * g
        + 8.0 * p.x
        + 9.0 * p.y
        + 10.0 * h
        + 11.0 * q.x
        + 12.0 * q.n as f64
        + 13.0 * i as f64
        + 14.0 * n as f64
}

/// Structures of several `f32` between integers: on PowerPC two of the
/// floats share a doubleword of the parameter area, and each integer has
/// the register of its doubleword.
#[inline(never)]
pub extern "C" fn c_floats_ints(a: u8, p: Floats3, n: i64, q: Floats2, m: i16, d: f64, r: Floats2, k: u32) -> f64 {
    a as f64
        + 2.0 * p.x as f64
        + 3.0 * p.y as f64
        + 4.0 * p.z as f64
        + 5.0 * n as f64
        + 6.0 * q.x as f64
        + 7.0 * q.y as f64
        + 8.0 * m as f64
        + 9.0 * d
        + 10.0 * r.x as f64
        + 11.0 * r.y as f64
        + 12.0 * k as f64
}

/// More floats than any target has registers for them, then an integer.
#[inline(never)]
pub extern "C" fn c_floats_stack(
    a: f64,
    b: f32,
    c: f64,
    d: f32,
    e: f64,
    f: f32,
    g: f64,
    h: f32,
    i: f64,
    j: f32,
    k: f64,
    l: f32,
    m: f64,
    n: f32,
    o: f64,
    p: f32,
    z: i32,
) -> f64 {
    a + 2.0 * b as f64 + 3.0 * c + 4.0 * d as f64 + 5.0 * e + 6.0 * f as f64 + 7.0 * g + 8.0 * h as f64 + 9.0 * i
        + 10.0 * j as f64
        + 11.0 * k
        + 12.0 * l as f64
        + 13.0 * m
        + 14.0 * n as f64
        + 15.0 * o
        + 16.0 * p as f64
        + 17.0 * z as f64
}

/// Integers narrower than a register on the stack.
#[inline(never)]
pub extern "C" fn c_narrow_stack(
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
    f: u64,
    g: u64,
    h: u64,
    i: i8,
    j: i16,
    k: i32,
    l: u8,
    m: u16,
    n: u32,
    o: bool,
) -> i64 {
    (a + b + c + d + e + f + g + h) as i64
        + i as i64
        + 2 * j as i64
        + 3 * k as i64
        + 4 * l as i64
        + 5 * m as i64
        + 6 * n as i64
        + 7 * o as i64
}

#[inline(never)]
pub extern "C" fn c_wide_after(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, x: u128, h: u8, y: i128) -> u128 {
    x.wrapping_mul(3) + (a + b + c + d + e + f + g + h as u64) as u128 + (y as u128 >> 3)
}

#[inline(never)]
pub extern "C" fn c_callback(f: extern "C" fn(Sixteen, Doubles2, Big) -> Big, k: u64) -> u64 {
    let s = Sixteen { a: k, b: -7, c: 9 };
    let d = Doubles2 { x: 1.5, y: k as f64 };
    let b = Big { a: 1, b: 2, c: 3, d: 4 };
    let r = f(s, d, b);
    r.a + r.b * 3 + r.c * 5 + r.d as u64
}

#[inline(never)]
pub extern "C" fn c_callback_floats(f: extern "C" fn(Floats2, i32, Floats3, u8, f64, i16) -> f64) -> f64 {
    f(Floats2 { x: 1.5, y: 2.5 }, -7, Floats3 { x: 3.5, y: 4.5, z: 5.5 }, 200, 0.25, -300)
}

#[inline(never)]
pub extern "C" fn c_callback_narrow(f: extern "C" fn(i8, i16, u8) -> i16) -> i64 {
    f(-3, -300, 250) as i64
}

// --- The Rust convention -------------------------------------------------------

#[inline(never)]
pub fn r_wide(a: u8, x: u128, b: bool, y: i128) -> (u128, bool) {
    let (s, o) = x.overflowing_add(y as u128);
    (s + a as u128, o ^ b)
}

#[inline(never)]
pub fn r_narrow(a: i8, b: u8, c: i16, d: u16, e: i32, f: u32, g: bool, h: char) -> i64 {
    a as i64 * 2 + b as i64 * 3 + c as i64 * 5 + d as i64 * 7 + e as i64 * 11 + f as i64 * 13 + g as i64 + h as i64
}

#[inline(never)]
pub fn r_ret_i8(x: i32) -> i8 {
    (x - 200) as i8
}

#[inline(never)]
pub fn r_structs(s: Small, t: Sixteen, b: Big, d: Doubles2, f: Floats3) -> (Sixteen, f64) {
    (Sixteen { a: s.a as u64 + t.a + b.c, b: t.b + s.b as i32, c: t.c - b.d as i16 }, d.x * d.y + (f.x + f.y + f.z) as f64)
}

#[inline(never)]
pub fn r_options(a: Option<u32>, b: Option<&u64>, c: Option<i8>, d: Result<u16, bool>) -> Option<i64> {
    let d = match d {
        Ok(x) => x as i64,
        Err(e) => -(e as i64) - 1,
    };
    Some(a? as i64 + *b? as i64 + c.unwrap_or(-5) as i64 + d)
}

#[inline(never)]
pub fn r_slices(s: &str, v: &[i32], t: (f32, f64), u: [u8; 3], w: [u64; 5]) -> (usize, i64, f64) {
    let sum: i64 = v.iter().map(|&x| x as i64).sum();
    (s.len() + u.len() + u[2] as usize, sum + w.iter().sum::<u64>() as i64, t.0 as f64 * t.1)
}

#[inline(never)]
pub fn r_many(a: u64, b: f64, c: u32, d: f32, e: u8, f: f64, g: i16, h: f64, i: u64, j: f64, k: u64, l: f64, m: i64, n: f64, o: f32, p: f64, q: f32, r: u64) -> f64 {
    a as f64 + b * 2.0 + c as f64 * 3.0 + d as f64 * 4.0 + e as f64 * 5.0 + f * 6.0 + g as f64 * 7.0 + h * 8.0
        + i as f64 * 9.0
        + j * 10.0
        + k as f64 * 11.0
        + l * 12.0
        + m as f64 * 13.0
        + n * 14.0
        + o as f64 * 15.0
        + p * 16.0
        + q as f64 * 17.0
        + r as f64 * 18.0
}

#[inline(never)]
pub fn r_dyn(f: &dyn Fn(i128, u8) -> Big, k: u8) -> u64 {
    let b = f(-(k as i128) << 70, k);
    b.a ^ b.b ^ b.c ^ b.d as u64
}

pub trait Shape {
    fn area(&self, scale: f32) -> f64;
    fn corners(&self) -> Small;
}

#[inline(never)]
pub fn r_shape(s: &dyn Shape) -> f64 {
    let c = s.corners();
    s.area(2.0) + c.a as f64 + c.b as f64 + c.c as f64
}

pub struct Square(pub f64);

impl Shape for Square {
    fn area(&self, scale: f32) -> f64 {
        self.0 * self.0 * scale as f64
    }
    fn corners(&self) -> Small {
        Small { a: 4, b: 40, c: 44 }
    }
}

#[inline(never)]
pub fn r_boxed() -> Box<dyn Shape> {
    Box::new(Square(1.5))
}

/// Several structures of different sizes, alignments and classes in one
/// call, between scalars.
#[inline(never)]
pub extern "C" fn c_zoo(a: B3, b: Q1, n: u8, c: F3, d: D3, e: Ffi, f: L3, g: i128, h: A16, x: f32, i: Dl, j: D2, k: B17) -> L3 {
    L3 {
        a: fold(&[a.a[0] as u64, a.a[2] as u64, b.a as u64, (b.a >> 64) as u64, n as u64, c.c.to_bits() as u64]),
        b: fold(&[d.a.to_bits(), d.c.to_bits(), e.b.to_bits() as u64, e.c as u64, f.a, f.c, g as u64, (g >> 64) as u64]),
        c: fold(&[h.a, x.to_bits() as u64, i.a.to_bits(), i.b as u64, j.b.to_bits(), k.a[0] as u64, k.a[16] as u64]),
    }
}

#[inline(never)]
pub fn r_zoo(a: B3, b: Q1, n: u8, c: F3, d: D3, e: Ffi, f: L3, g: i128, h: A16, x: f32, i: Dl, j: D2, k: B17) -> L3 {
    c_zoo(a, b, n, c, d, e, f, g, h, x, i, j, k)
}

pub type Zoo = extern "C" fn(B3, Q1, u8, F3, D3, Ffi, L3, i128, A16, f32, Dl, D2, B17) -> L3;

#[inline(never)]
pub extern "C" fn c_zoo_call(f: Zoo, s: u64) -> L3 {
    let r = f(
        Val::mk(s),
        Val::mk(next(s)),
        200,
        Val::mk(s + 2),
        Val::mk(s + 3),
        Val::mk(s + 4),
        Val::mk(s + 5),
        Val::mk(s + 6),
        Val::mk(s + 7),
        -1.25,
        Val::mk(s + 8),
        Val::mk(s + 9),
        Val::mk(s + 10),
    );
    L3 { a: r.a ^ 1, b: r.b ^ 2, c: r.c ^ 3 }
}

/// Structures of `f32` past the float registers: on PowerPC, the last
/// float register takes the first float of `s`, the integer register of its
/// doubleword that float and the next; on AArch64, `r`, `s` and `t` are on
/// the stack.
#[inline(never)]
pub extern "C" fn c_halves(p: F4, q: F4, r: F4, s: F3, k: u32, t: F2) -> f64 {
    halves_sum(p, q, r, s, k, t)
}

pub fn halves_sum(p: F4, q: F4, r: F4, s: F3, k: u32, t: F2) -> f64 {
    let mut sum = 0.0;
    for (i, x) in p.a.iter().chain(&q.a).chain(&r.a).chain(&[s.a, s.b, s.c, t.a, t.b]).enumerate() {
        sum += (i + 1) as f64 * *x as f64;
    }
    sum + k as f64 / 4.0
}

pub type Halves = extern "C" fn(F4, F4, F4, F3, u32, F2) -> f64;

#[inline(never)]
pub extern "C" fn c_halves_call(f: Halves, seed: u64) -> f64 {
    f(Val::mk(seed), Val::mk(seed + 1), Val::mk(seed + 2), Val::mk(seed + 3), 77, Val::mk(seed + 4))
}

// --- The matrix ------------------------------------------------------------------

/// A value that can be made from a seed and mixed with another: every byte
/// that crosses a call ends up in what is printed.
pub trait Val: Copy + core::fmt::Debug {
    fn mk(seed: u64) -> Self;
    fn mix(self, other: Self, k: u64) -> Self;
}

/// The seed after `s`.
pub fn next(s: u64) -> u64 {
    s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407)
}

/// A word that depends on every word given and on its place.
#[inline(never)]
pub fn fold(words: &[u64]) -> u64 {
    words.iter().fold(0x9e37_79b9_7f4a_7c15, |h, &w| (h ^ w).wrapping_mul(0x100_0000_01b3).rotate_left(5))
}

macro_rules! int_val {
    ($($t:ty)*) => {$(
        impl Val for $t {
            fn mk(s: u64) -> Self {
                (((s as u128) << 64) | next(s) as u128) as $t
            }
            fn mix(self, o: Self, k: u64) -> Self {
                (self ^ o.rotate_left(3)).wrapping_add(k as $t)
            }
        }
    )*};
}

int_val!(u8 i8 u16 i16 u32 i32 u64 i64 u128 i128);

impl Val for bool {
    fn mk(s: u64) -> Self {
        s >> 13 & 1 == 1
    }
    fn mix(self, o: Self, k: u64) -> Self {
        self ^ o ^ (k & 1 == 1)
    }
}

impl Val for f32 {
    fn mk(s: u64) -> Self {
        (s >> 40) as f32 % 2048.0 / 8.0 - 128.0
    }
    fn mix(self, o: Self, k: u64) -> Self {
        self * 0.5 + o - (k % 64) as f32
    }
}

impl Val for f64 {
    fn mk(s: u64) -> Self {
        (s >> 30) as f64 % 1_000_000.0 / 64.0 - 7000.0
    }
    fn mix(self, o: Self, k: u64) -> Self {
        self * 0.5 + o - (k % 64) as f64
    }
}

impl<V: Val, const N: usize> Val for [V; N] {
    fn mk(s: u64) -> Self {
        let mut s = s;
        core::array::from_fn(|_| {
            s = next(s);
            V::mk(s)
        })
    }
    fn mix(self, o: Self, k: u64) -> Self {
        core::array::from_fn(|i| self[i].mix(o[i], k.wrapping_add(i as u64)))
    }
}

impl<A: Val, B: Val> Val for (A, B) {
    fn mk(s: u64) -> Self {
        (A::mk(next(s)), B::mk(next(next(s))))
    }
    fn mix(self, o: Self, k: u64) -> Self {
        (self.0.mix(o.0, k), self.1.mix(o.1, k + 1))
    }
}

macro_rules! structs {
    ($($(#[$m:meta])* $name:ident { $($f:ident: $t:ty),* $(,)? })*) => {$(
        #[repr(C)]
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq)]
        pub struct $name {
            $(pub $f: $t),*
        }

        impl Val for $name {
            fn mk(s: u64) -> Self {
                let mut s = s;
                $name { $($f: { s = next(s); <$t as Val>::mk(s) }),* }
            }
            fn mix(self, o: Self, k: u64) -> Self {
                $name { $($f: self.$f.mix(o.$f, k)),* }
            }
        }
    )*};
}

structs! {
    B1 { a: u8 }
    B2 { a: u8, b: i8 }
    H1 { a: i16 }
    B3 { a: [u8; 3] }
    B5 { a: [u8; 5] }
    W3 { a: u16, b: i16, c: u16 }
    B7 { a: [u8; 7] }
    I2 { a: u32, b: i32 }
    L1 { a: u64 }
    B9 { a: [u8; 9] }
    I3 { a: u32, b: u32, c: i32 }
    Lis { a: u64, b: i32, c: i16 }
    B15 { a: [u8; 15] }
    L2 { a: u64, b: i64 }
    B17 { a: [u8; 17] }
    L3 { a: u64, b: u64, c: u64 }
    L3b { a: u64, b: u64, c: u64, d: u8 }
    B33 { a: [u8; 33] }
    L6 { a: [i64; 6] }
    Q1 { a: u128 }
    Q2 { a: u8, b: i128 }
    Q3 { a: u64, b: u128, c: u32 }
    #[repr(align(16))]
    A16 { a: u64 }
    #[repr(align(16))]
    A16x { a: u32, b: u64 }
    #[repr(align(16))]
    A32 { a: [u8; 20] }
    F1 { a: f32 }
    F2 { a: f32, b: f32 }
    F3 { a: f32, b: f32, c: f32 }
    F4 { a: [f32; 4] }
    F5 { a: [f32; 5] }
    D1 { a: f64 }
    D2 { a: f64, b: f64 }
    D3 { a: f64, b: f64, c: f64 }
    D4 { a: [f64; 4] }
    D5 { a: [f64; 5] }
    Fi { a: f32, b: i32 }
    If { a: i32, b: f32 }
    Ffi { a: f32, b: f32, c: i32 }
    Iff { a: i32, b: f32, c: f32 }
    Dl { a: f64, b: i64 }
    Ld { a: i64, b: f64 }
    Df { a: f64, b: f32 }
    Fd { a: f32, b: f64 }
    Bd { a: u8, b: f64 }
    Dfi { a: f64, b: f32, c: i32 }
    Ffd { a: [f32; 2], b: f64 }
    Ddi { a: f64, b: f64, c: i32 }
    Hfd { a: i16, b: f32, c: f64 }
    Nest { a: F2, b: I2 }
    Fb { a: f32, b: bool, c: u16 }
}

/// Calls `$m!` with the list of the types of the matrix, each with the name
/// of its module.
#[macro_export]
macro_rules! for_each_type {
    ($m:ident) => {
        $m! {
            b1: $crate::B1, b2: $crate::B2, h1: $crate::H1, b3: $crate::B3, b5: $crate::B5,
            w3: $crate::W3, b7: $crate::B7, i2: $crate::I2, l1: $crate::L1, b9: $crate::B9,
            i3: $crate::I3, lis: $crate::Lis, b15: $crate::B15, l2: $crate::L2, b17: $crate::B17,
            l3: $crate::L3, l3b: $crate::L3b, b33: $crate::B33, l6: $crate::L6, q1: $crate::Q1,
            q2: $crate::Q2, q3: $crate::Q3, a16: $crate::A16, a16x: $crate::A16x, a32: $crate::A32,
            f1: $crate::F1, f2: $crate::F2, f3: $crate::F3, f4: $crate::F4, f5: $crate::F5,
            d1: $crate::D1, d2: $crate::D2, d3: $crate::D3, d4: $crate::D4, d5: $crate::D5,
            fi: $crate::Fi, i_f: $crate::If, ffi: $crate::Ffi, iff: $crate::Iff, dl: $crate::Dl,
            ld: $crate::Ld, df: $crate::Df, fd: $crate::Fd, bd: $crate::Bd, dfi: $crate::Dfi,
            ffd: $crate::Ffd, ddi: $crate::Ddi, hfd: $crate::Hfd, nest: $crate::Nest, fb: $crate::Fb,
            i128: i128, u128: u128, t_lq: (u64, u128), t_fi: (f32, i128), t_bq: (bool, u128),
        }
    };
}

/// Those whose convention on Windows is another one, or finds another place
/// (`i128` comes back in xmm0 there: refused by RYVEX).
#[macro_export]
macro_rules! for_each_windows_type {
    ($m:ident) => {
        $m! {
            b1: $crate::B1, b2: $crate::B2, h1: $crate::H1, b3: $crate::B3, b5: $crate::B5,
            b7: $crate::B7, i2: $crate::I2, l1: $crate::L1, b9: $crate::B9, i3: $crate::I3,
            l2: $crate::L2, l3: $crate::L3, q1: $crate::Q1, a16: $crate::A16, a32: $crate::A32,
            f1: $crate::F1, f2: $crate::F2, f3: $crate::F3, d1: $crate::D1, d2: $crate::D2,
            fi: $crate::Fi, dl: $crate::Dl, nest: $crate::Nest, fb: $crate::Fb, t_lq: (u64, u128),
        }
    };
}

/// The functions of the matrix for the type `T` in scope, with the calling
/// convention `$abi`.
#[macro_export]
macro_rules! matrix_fns {
    ($abi:literal) => {
        #[allow(unused_imports)]
        use $crate::{Val, fold, next};

        #[inline(never)]
        pub extern $abi fn one(x: T) -> T {
            x.mix(x, 1)
        }

        #[inline(never)]
        pub extern $abi fn at0(x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[k]))
        }

        #[inline(never)]
        pub extern $abi fn at1(a: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, k]))
        }

        #[inline(never)]
        pub extern $abi fn at2(a: u64, b: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, k]))
        }

        #[inline(never)]
        pub extern $abi fn at3(a: u64, b: u64, c: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, k]))
        }

        #[inline(never)]
        pub extern $abi fn at4(a: u64, b: u64, c: u64, d: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, d, k]))
        }

        #[inline(never)]
        pub extern $abi fn at5(a: u64, b: u64, c: u64, d: u64, e: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, d, e, k]))
        }

        #[inline(never)]
        pub extern $abi fn at6(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, d, e, f, k]))
        }

        #[inline(never)]
        pub extern $abi fn at7(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, d, e, f, g, k]))
        }

        #[inline(never)]
        pub extern $abi fn at8(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, x: T, k: u64, y: T) -> T {
            x.mix(y, fold(&[a, b, c, d, e, f, g, h, k]))
        }

        /// After seven floats.
        #[inline(never)]
        pub extern $abi fn floats(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64, g: f64, x: T, h: f64, y: T) -> T {
            let w = [a, b, c, d, e, f, g, h].map(f64::to_bits);
            x.mix(y, fold(&w))
        }

        /// After eight integers and eight floats: on the stack everywhere
        /// but on PowerPC, which has 13 float registers.
        #[inline(never)]
        pub extern $abi fn spill(
            a: u64,
            b: u64,
            c: u64,
            d: u64,
            e: u64,
            f: u64,
            g: u64,
            h: u64,
            p: f64,
            q: f64,
            r: f64,
            s: f64,
            t: f64,
            u: f64,
            v: f64,
            w: f64,
            x: T,
            n: u8,
            y: T,
            z: f32,
        ) -> T {
            let fl = [p, q, r, s, t, u, v, w].map(f64::to_bits);
            x.mix(y, fold(&[a, b, c, d, e, f, g, h, fold(&fl), n as u64, z.to_bits() as u64]))
        }

        /// Four values among scalars of both classes.
        #[inline(never)]
        pub extern $abi fn mixed(a: u64, x: T, d: f64, y: T, b: u32, z: T, c: f32, w: T, e: i8) -> T {
            x.mix(y, fold(&[a, d.to_bits(), b as u64, c.to_bits() as u64, e as u64])).mix(z.mix(w, 3), 5)
        }

        pub type At5 = extern $abi fn(u64, u64, u64, u64, u64, T, u64, T) -> T;
        pub type Spill = extern $abi fn(
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            f64,
            f64,
            f64,
            f64,
            f64,
            f64,
            f64,
            f64,
            T,
            u8,
            T,
            f32,
        ) -> T;
        pub type Mixed = extern $abi fn(u64, T, f64, T, u32, T, f32, T, i8) -> T;

        /// Calls functions of the other crate.
        #[inline(never)]
        pub extern $abi fn call(f: At5, g: Spill, h: Mixed, s: u64) -> T {
            let x = <T as Val>::mk(s);
            let y = <T as Val>::mk(next(s));
            let r = f(1, 2, 3, 4, 5, x, 6, y);
            let r = g(1, 2, 3, 4, 5, 6, 7, 8, 0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, r, 9, x, -2.25);
            h(10, r, -0.75, y, 11, x, 12.5, r, -13)
        }
    };
}

macro_rules! matrix_lib {
    ($($md:ident: $t:ty),* $(,)?) => {$(
        pub mod $md {
            pub type T = $t;

            pub mod c {
                use super::T;
                crate::matrix_fns!("C");
            }

            pub mod r {
                use super::T;
                crate::matrix_fns!("Rust");
            }
        }
    )*};
}

for_each_type!(matrix_lib);

#[cfg(target_arch = "x86_64")]
macro_rules! windows_lib {
    ($($md:ident: $t:ty),* $(,)?) => {
        pub mod w {$(
            pub mod $md {
                pub type T = $t;
                crate::matrix_fns!("win64");
            }
        )*}
    };
}

#[cfg(target_arch = "x86_64")]
for_each_windows_type!(windows_lib);
