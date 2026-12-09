//! Calls every function of `abi_lib` and prints what it returns: whichever
//! backend compiles each of the two crates, the output is the same.

use abi_lib::*;

#[cfg(not(target_arch = "x86_64"))]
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
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_big {:?}", c_big(big, 9));
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_big_sum {}", c_big_sum(255, big, &Big { a: 5, b: 6, c: 7, d: 8 }));
    println!("c_doubles2 {:?}", c_doubles2(Doubles2 { x: 1.5, y: -2.25 }, Doubles2 { x: 8.0, y: 0.5 }));
    println!("c_floats3 {:?}", c_floats3(Floats3 { x: 1.5, y: 2.5, z: -3.5 }, 2.0));
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_doubles4 {:?}", c_doubles4(Doubles4 { a: 1.0, b: 2.0, c: 3.0, d: 4.0 }));
    println!("c_float_int {:?}", c_float_int(FloatInt { x: 0.25, n: -9 }, IntFloat { n: 11, x: 1.5 }));
    println!("c_int_float {:?}", c_int_float(IntFloat { n: -2, x: 9.0 }));
    println!("c_byte_double {:?}", c_byte_double(ByteDouble { n: 100, x: 9.0 }, OneFloat { x: 4.0 }));
    println!("c_one_float {:?}", c_one_float(OneFloat { x: 0.5 }, -3));
    println!("c_narrow {}", c_narrow(-100, 200, -30000, 60000, -2_000_000_000, 4_000_000_000, true));
    println!("c_ret {} {} {}", c_ret_i8(100), c_ret_i16(10000), c_ret_u32(1 << 31));
    println!("c_wide {}", c_wide(5, -(1 << 100), 1 << 90));
    println!("c_wide_struct {:?}", c_wide_struct(9, Wide { x: (1 << 127) + 12345 }, 7));
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_many {}", c_many(1, 2, 3, 4, 5, 6, 7, s16, 8, small));
    #[cfg(not(target_arch = "x86_64"))]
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
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_wide_after {}", c_wide_after(1, 2, 3, 4, 5, 6, 7, u128::MAX / 3, 8, -(1 << 99)));
    #[cfg(not(target_arch = "x86_64"))]
    println!("c_callback {}", c_callback(mix, 1000));
    println!("c_callback_floats {}", c_callback_floats(floats));
    println!("c_callback_narrow {}", c_callback_narrow(narrow));

    #[cfg(not(target_arch = "x86_64"))]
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
}
