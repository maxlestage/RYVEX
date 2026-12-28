//! Calls every function of `abi_lib` and prints what it returns: whichever
//! backend compiles each of the two crates, the output is the same.

#![allow(improper_ctypes_definitions)]

use abi_lib::*;

extern "C" fn mix(s: Sixteen, d: Doubles2, b: Big) -> Big {
    Big { a: s.a + b.a, b: (d.x * 4.0) as u64 + b.b, c: (s.b as i64 + s.c as i64 + d.y as i64) as u64 + b.c, d: b.d * 2 }
}

extern "C" fn floats(p: Floats2, n: i32, q: Floats3, m: u8, d: f64, s: i16) -> f64 {
    p.x as f64 + 2.0 * p.y as f64 + 3.0 * n as f64 + 4.0 * q.x as f64 + 5.0 * q.y as f64 + 6.0 * q.z as f64
        + 7.0 * m as f64
        + 8.0 * d
        + 9.0 * s as f64
}

extern "C" fn narrow(a: i8, b: i16, c: u8) -> i16 {
    a as i16 * 100 + b + c as i16
}

extern "C" fn zoo(a: B3, b: Q1, n: u8, c: F3, d: D3, e: Ffi, f: L3, g: i128, h: A16, x: f32, i: Dl, j: D2, k: B17) -> L3 {
    L3 {
        a: fold(&[a.a[1] as u64, b.a as u64, n as u64, c.a.to_bits() as u64, d.b.to_bits(), e.a.to_bits() as u64]),
        b: fold(&[f.b, (g >> 64) as u64, g as u64, h.a, x.to_bits() as u64]),
        c: fold(&[i.a.to_bits(), i.b as u64, j.a.to_bits(), j.b.to_bits(), k.a[8] as u64, k.a[16] as u64]),
    }
}

extern "C" fn halves(p: F4, q: F4, r: F4, s: F3, k: u32, t: F2) -> f64 {
    halves_sum(p, q, r, s, k, t) * 3.0
}

struct Circle(f64);

impl Shape for Circle {
    fn area(&self, scale: f32) -> f64 {
        3.0 * self.0 * self.0 * scale as f64
    }
    fn corners(&self) -> Small {
        Small { a: 0, b: 1, c: 2 }
    }
}

fn main() {
    let small = Small { a: 70000, b: 6000, c: 250 };
    let twelve = Twelve { a: 1, b: 0x8000_0001, c: 0xffff_fff0 };
    let s16 = Sixteen { a: u64::MAX - 5, b: -123456, c: -321 };
    let t16 = Sixteen { a: 77, b: 2_000_000_000, c: 300 };
    let big = Big { a: 1 << 40, b: 2, c: u64::MAX, d: 200 };
    println!("c_small {}", c_small(small));
    println!("c_make_small {:?}", c_make_small(4_000_000_000, 65535, 128));
    println!("c_twelve {:?}", c_twelve(twelve, 3));
    println!("c_sixteen {:?}", c_sixteen(s16, t16));
        println!("c_big {:?}", c_big(big, 9));
        println!("c_big_sum {}", c_big_sum(255, big, &Big { a: 5, b: 6, c: 7, d: 8 }));
    println!("c_doubles2 {:?}", c_doubles2(Doubles2 { x: 1.5, y: -2.25 }, Doubles2 { x: 8.0, y: 0.5 }));
    println!("c_floats3 {:?}", c_floats3(Floats3 { x: 1.5, y: 2.5, z: -3.5 }, 2.0));
        println!("c_doubles4 {:?}", c_doubles4(Doubles4 { a: 1.0, b: 2.0, c: 3.0, d: 4.0 }));
    println!("c_float_int {:?}", c_float_int(FloatInt { x: 0.25, n: -9 }, IntFloat { n: 11, x: 1.5 }));
    println!("c_int_float {:?}", c_int_float(IntFloat { n: -2, x: 9.0 }));
    println!("c_byte_double {:?}", c_byte_double(ByteDouble { n: 100, x: 9.0 }, OneFloat { x: 4.0 }));
    println!("c_one_float {:?}", c_one_float(OneFloat { x: 0.5 }, -3));
    println!("c_narrow {}", c_narrow(-100, 200, -30000, 60000, -2_000_000_000, 4_000_000_000, true));
    println!("c_ret {} {} {}", c_ret_i8(100), c_ret_i16(10000), c_ret_u32(1 << 31));
    println!("c_wide {}", c_wide(5, -(1 << 100), 1 << 90));
    println!("c_wide_struct {:?}", c_wide_struct(9, Wide { x: (1 << 127) + 12345 }, 7));
        println!("c_many {}", c_many(1, 2, 3, 4, 5, 6, 7, s16, 8, small));
        println!(
        "c_many_floats {}",
        c_many_floats(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, Doubles2 { x: 8.0, y: 9.0 }, 10.0, FloatInt { x: 11.0, n: 12 }, 13.0, 14)
    );
    println!(
        "c_floats_ints {}",
        c_floats_ints(
            200,
            Floats3 { x: 3.5, y: 4.75, z: -5.125 },
            -(1 << 40),
            Floats2 { x: 1.25, y: -2.5 },
            -1234,
            0.125,
            Floats2 { x: 9.5, y: 10.5 },
            4_000_000_000
        )
    );
    println!(
        "c_floats_stack {}",
        c_floats_stack(1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5, 10.5, 11.5, 12.5, 13.5, 14.5, 15.5, 16.5, -17)
    );
    println!(
        "c_narrow_stack {}",
        c_narrow_stack(1, 2, 3, 4, 5, 6, 7, 8, -100, -30000, -2_000_000_000, 255, 65535, 4_000_000_000, true)
    );
        println!("c_wide_after {}", c_wide_after(1, 2, 3, 4, 5, 6, 7, u128::MAX / 3, 8, -(1 << 99)));
        println!("c_callback {}", c_callback(mix, 1000));
    println!("c_callback_floats {}", c_callback_floats(floats));
    println!("c_callback_narrow {}", c_callback_narrow(narrow));

        println!("r_wide {:?}", r_wide(3, u128::MAX - 1, true, 5));
    println!("r_narrow {}", r_narrow(-100, 200, -30000, 60000, -2_000_000_000, 4_000_000_000, true, 'é'));
    println!("r_ret_i8 {}", r_ret_i8(100));
    println!(
        "r_structs {:?}",
        r_structs(small, s16, big, Doubles2 { x: 3.0, y: 0.5 }, Floats3 { x: 1.0, y: 2.0, z: 3.5 })
    );
    println!("r_options {:?} {:?}", r_options(Some(4_000_000_000), Some(&9), Some(-128), Err(true)), r_options(None, None, None, Ok(1)));
    println!("r_slices {:?}", r_slices("héllo", &[1, -2, 3_000_000], (1.5, -4.0), [1, 2, 3], [10, 20, 30, 40, 50]));
    println!("r_many {}", r_many(1, 2.0, 3, 4.0, 5, 6.0, -7, 8.0, 9, 10.0, 11, 12.0, -13, 14.0, 15.0, 16.0, 17.0, 18));
    println!("r_dyn {}", r_dyn(&|x, k| Big { a: (x >> 64) as u64, b: x as u64, c: k as u64 * 3, d: k }, 77));
    println!("r_shape {} {}", r_shape(&Circle(2.0)), r_shape(&*r_boxed()));

    let s = 77;
    println!(
        "c_zoo {:?}",
        c_zoo(Val::mk(s), Val::mk(s + 1), 9, Val::mk(s + 2), Val::mk(s + 3), Val::mk(s + 4), Val::mk(s + 5), Val::mk(s + 6), Val::mk(s + 7), 3.5, Val::mk(s + 8), Val::mk(s + 9), Val::mk(s + 10))
    );
    println!(
        "r_zoo {:?}",
        r_zoo(Val::mk(s), Val::mk(s + 1), 9, Val::mk(s + 2), Val::mk(s + 3), Val::mk(s + 4), Val::mk(s + 5), Val::mk(s + 6), Val::mk(s + 7), 3.5, Val::mk(s + 8), Val::mk(s + 9), Val::mk(s + 10))
    );
    println!("c_zoo_call {:?}", c_zoo_call(zoo, s));
    println!(
        "c_halves {}",
        c_halves(Val::mk(s), Val::mk(s + 1), Val::mk(s + 2), Val::mk(s + 3), 99, Val::mk(s + 4))
    );
    println!("c_halves_call {}", c_halves_call(halves, s));
    matrix();
    #[cfg(target_arch = "x86_64")]
    windows();
}

/// The functions of the matrix again, compiled with the program, for the
/// library to call back.
macro_rules! matrix_main {
    ($($md:ident: $t:ty),* $(,)?) => {
        #[allow(dead_code)]
        mod cb {$(
            pub mod $md {
                pub type T = $t;

                pub mod c {
                    use super::T;
                    abi_lib::matrix_fns!("C");
                }

                pub mod r {
                    use super::T;
                    abi_lib::matrix_fns!("Rust");
                }
            }
        )*}

        fn matrix() {$(
            run_abi!($md, c);
            run_abi!($md, r);
        )*}
    };
}

macro_rules! run_abi {
    ($md:ident, $abi:ident) => {{
        use abi_lib::$md::$abi as m;
        use cb::$md::$abi as cb;
        type T = abi_lib::$md::T;
        run_fns!(concat!(stringify!($md), " ", stringify!($abi)));
    }};
}

/// Calls the functions of the modules `m` and `cb` of the scope.
macro_rules! run_fns {
    ($n:expr) => {
        let n = $n;
        let s = fold(&n.bytes().map(u64::from).collect::<Vec<_>>());
        let (x, y) = (<T as Val>::mk(s), <T as Val>::mk(next(s)));
        println!("{n} one {:?}", m::one(x));
        println!("{n} at0 {:?}", m::at0(x, 1, y));
        println!("{n} at1 {:?}", m::at1(1, x, 2, y));
        println!("{n} at2 {:?}", m::at2(1, 2, x, 3, y));
        println!("{n} at3 {:?}", m::at3(1, 2, 3, x, 4, y));
        println!("{n} at4 {:?}", m::at4(1, 2, 3, 4, x, 5, y));
        println!("{n} at5 {:?}", m::at5(1, 2, 3, 4, 5, x, 6, y));
        println!("{n} at6 {:?}", m::at6(1, 2, 3, 4, 5, 6, x, 7, y));
        println!("{n} at7 {:?}", m::at7(1, 2, 3, 4, 5, 6, 7, x, 8, y));
        println!("{n} at8 {:?}", m::at8(1, 2, 3, 4, 5, 6, 7, 8, x, 9, y));
        println!("{n} floats {:?}", m::floats(0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, x, 7.5, y));
        println!(
            "{n} spill {:?}",
            m::spill(1, 2, 3, 4, 5, 6, 7, 8, 0.25, 1.25, 2.25, 3.25, 4.25, 5.25, 6.25, 7.25, x, 9, y, 8.5)
        );
        println!("{n} mixed {:?}", m::mixed(1, x, 2.5, y, 3, x, -4.5, y, -5));
        println!("{n} call {:?}", m::call(cb::at5, cb::spill, cb::mixed, s));
    };
}

abi_lib::for_each_type!(matrix_main);

macro_rules! windows_main {
    ($($md:ident: $t:ty),* $(,)?) => {
        #[cfg(target_arch = "x86_64")]
        pub mod windows {
            $(
                pub mod $md {
                    pub type T = $t;
                    abi_lib::matrix_fns!("win64");
                }
            )*
        }

        #[cfg(target_arch = "x86_64")]
        fn windows() {$({
            use abi_lib::w::$md as m;
            use windows::$md as cb;
            type T = abi_lib::w::$md::T;
            run_fns!(concat!(stringify!($md), " win64"));
        })*}
    };
}

abi_lib::for_each_windows_type!(windows_main);
