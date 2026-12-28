//! Integer and float arithmetic of every width, wrapping and checked
//! operations, casts.
fn main() {
    let a: u8 = 200;
    let b: i8 = -100;
    println!("{} {} {} {}", a.wrapping_add(100), a.checked_add(100).is_none(), b.wrapping_sub(100), b.saturating_sub(100));
    let x: u16 = 0xBEEF;
    println!("{:x} {} {} {}", x.swap_bytes(), x.count_ones(), x.leading_zeros(), x.trailing_zeros());
    let y: i32 = -17;
    println!("{} {} {} {} {}", y / 5, y % 5, y.rem_euclid(5), y.div_euclid(5), y.abs());
    println!("{} {} {}", y >> 2, (y as u32) >> 2, y << 3);
    let z: u64 = 0xDEAD_BEEF_CAFE_BABE;
    println!("{} {:x} {}", z, z.rotate_right(12), z.reverse_bits() % 1000);
    let p: i64 = i64::MAX;
    println!("{:?} {:?} {}", p.checked_mul(2), p.overflowing_add(1), p.wrapping_mul(3));
    let big: u128 = 0x1234_5678_9abc_def0_1122_3344_5566_7788;
    println!("{} {:x}", big, big.wrapping_mul(0x1_0000_0001));
    println!("{} {}", big / 12345, big % 12345);
    let sb: i128 = -170141183460469231731687303715884105728 + 12345;
    println!("{} {} {}", sb, sb >> 100, sb / -7);
    println!("{} {}", (big << 7) >> 3, big.count_ones());
    println!("{:?} {:?}", 5u128.checked_sub(6), u128::MAX.checked_add(0));
    let f = 1.0f64 / 3.0;
    println!("{} {} {}", f, f.sqrt(), (f * 1e10).floor());
    let g = -2.75f32;
    println!("{} {} {} {} {}", g.abs(), g.round(), g.trunc(), g.ceil(), g as i32);
    println!("{} {} {}", 1e300f64 as f32, -1.5f64 as u8, 300.7f32 as u8);
    println!("{} {}", f64::NAN as i32, (0.1 + 0.2) == 0.3);
    println!("{} {}", 2f64.powi(10), 2f64.powf(0.5));
    println!("{} {} {}", u32::MAX as f32, i64::MIN as f64, 255u8 as i8);
    println!("{} {}", (-1i32) as u64, 3000000000u32 as i32);
    println!("{} {}", 'A' as u8 + 2, (b'a' + 1) as char);
    println!("{:?}", "3.25".parse::<f64>().map(|v| v * 4.0));
    println!("{}", i32::from_str_radix("-ff", 16).unwrap());
    println!("{} {}", 10u32.pow(9), 7u64.isqrt());
    println!("{:?}", (1u32..=12).map(|n| n.next_power_of_two()).collect::<Vec<_>>());
    println!("{} {}", f32::MAX, f64::MIN_POSITIVE);
    println!("{} {}", 1.5f64.max(f64::NAN), 0.0f64.min(-0.0));
    let w: i128 = -12345678901234567890123;
    println!("{} {} {}", w as f64, big as f32, (-1e30f64) as i128);
    println!("{} {} {}", 3.9e20f64 as u128, f64::NAN as u128, f32::INFINITY as u128);
    // The standard library checks the overflow of a sum when the program
    // asks for it, and only then.
    if !cfg!(debug_assertions) {
        let v = std::hint::black_box([200u8, 100, 7]);
        println!("{} {}", v.iter().sum::<u8>(), v.iter().product::<u8>());
        println!("{}", std::hint::black_box([i64::MAX, 3]).iter().sum::<i64>());
    }
}
