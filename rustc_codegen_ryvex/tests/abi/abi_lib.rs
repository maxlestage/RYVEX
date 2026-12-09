//! Functions with the C calling convention and with the Rust one, to be
//! called from a crate compiled by the other backend (see `tests/abi.sh`).
//!
//! The functions left out on x86-64 take what the backend does not pass
//! there yet: a structure on the stack, or a 128-bit integer that does not
//! find two registers left.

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

#[cfg(not(target_arch = "x86_64"))]
#[inline(never)]
pub extern "C" fn c_big(s: Big, k: u64) -> Big {
    Big { a: s.a + k, b: s.b + 2 * k, c: s.c + 3 * k, d: s.d.wrapping_add(k as u8) }
}

#[cfg(not(target_arch = "x86_64"))]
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

#[cfg(not(target_arch = "x86_64"))]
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
#[cfg(not(target_arch = "x86_64"))]
#[inline(never)]
pub extern "C" fn c_many(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, s: Sixteen, h: u64, t: Small) -> u64 {
    a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * s.a + 9 * s.b as u64 + 10 * s.c as u64 + 11 * h + c_small(t)
}

/// More floats than registers, then structures of floats.
#[cfg(not(target_arch = "x86_64"))]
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

#[cfg(not(target_arch = "x86_64"))]
#[inline(never)]
pub extern "C" fn c_wide_after(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, x: u128, h: u8, y: i128) -> u128 {
    x.wrapping_mul(3) + (a + b + c + d + e + f + g + h as u64) as u128 + (y as u128 >> 3)
}

#[cfg(not(target_arch = "x86_64"))]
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

#[cfg(not(target_arch = "x86_64"))]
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
