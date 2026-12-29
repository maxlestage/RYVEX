//! Integers of 128 bits: every operation, on values at the bounds of their
//! halves.
#![feature(exact_div, funnel_shifts)]
use std::hint::black_box as b;
fn main() {
    let xs = [0u128, 1, 5, u64::MAX as u128, 1 << 64, (1 << 64) + 7, u128::MAX, u128::MAX - 3, 1 << 127, 0x1234_5678_9abc_def0_0fed_cba9_8765_4321];
    for &x in &xs { let x = b(x); let i = x as i128;
        println!("{x} pop {} lz {} tz {} rev {:x} swap {:x} be {:x}", x.count_ones(), x.leading_zeros(), x.trailing_zeros(), x.reverse_bits(), x.swap_bytes(), x.to_be());
        println!("abs {} sign {} neg {:?} isq {}", i.wrapping_abs(), i.signum(), i.checked_neg(), x.isqrt());
        println!("f {} {} {} {}", x as f64, i as f64, x as f32, i as f32);
        for &y in &xs { let y = b(y); let j = y as i128; let s = b((y % 140) as u32);
            println!("{:?} {:?} {:?}", x.checked_add(y), x.checked_sub(y), x.checked_mul(y));
            println!("{:?} {:?} {:?}", i.checked_add(j), i.checked_sub(j), i.checked_mul(j));
            println!("{} {} {} {}", x.saturating_add(y), x.saturating_sub(y), i.saturating_add(j), i.saturating_sub(j));
            println!("{} {} {:?} {:?}", x.saturating_mul(y), i.saturating_mul(j), x.checked_div(y), x.checked_rem(y));
            println!("{:?} {:?} {:?}", i.checked_div(j), i.checked_rem_euclid(j), i.checked_div_euclid(j));
            println!("{:x} {:x} {:x} {:x}", x.rotate_left(s), x.rotate_right(s), x.wrapping_shl(s), i.wrapping_shr(s));
            println!("{:?} {:?} {} {}", x.cmp(&y), i.cmp(&j), x.min(y), i.max(j));
            println!("{:?} {:?} {}", x.overflowing_add(y), i.overflowing_sub(j), x.abs_diff(y));
            println!("{:?} {:?}", x.checked_pow(s % 5), i.checked_shl(s));
            println!("{:?}", x.carrying_add(y, s & 1 == 1)); println!("{:?}", x.carrying_mul(y, 9));
            if y != 0 && x % y == 0 { println!("{}", unsafe { b(x).unchecked_div_exact(y) }); }
        }
    }
    for f in [0.0f64, -1.5, 1e10, 3.5e30, -7.25e37, 1e39, f64::NAN, -1e300] { let f = b(f); println!("{} {} {} {}", f as u128, f as i128, f as f32 as u128, f as f32 as i128); 
      if f >= 0.0 && f < 1e38 { println!("{} {}", unsafe { f.to_int_unchecked::<u128>() }, unsafe { (f as f32).to_int_unchecked::<i128>() }); } }
    println!("{}", unsafe { b(xs.as_ptr()).add(3).read_volatile() });
    let v: u128 = b(&xs).iter().fold(0u128, |a, &c| a.wrapping_add(c)); println!("{v}");
    const C: u128 = u128::MAX / 3; println!("{} {}", b(C), b(C).funnel_shl(7, 9));
}
