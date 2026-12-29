// Products, sums and differences whose overflow is asked for, of values at
// the limits of every width: each result is the one of twice the width.
use std::hint::black_box;

macro_rules! checks {
    ($name:ident, $t:ty, $wide:ty) => {
        mod $name {
            use std::hint::black_box;
            #[inline(never)]
            fn product(x: $t, y: $t) -> Option<$t> {
                x.checked_mul(y)
            }
            #[inline(never)]
            fn sum(x: $t, y: $t) -> Option<$t> {
                x.checked_add(y)
            }
            #[inline(never)]
            fn difference(x: $t, y: $t) -> Option<$t> {
                x.checked_sub(y)
            }
            #[inline(never)]
            fn both(x: $t, y: $t) -> ($t, bool) {
                x.overflowing_mul(y)
            }
            #[inline(never)]
            fn nearest(x: $t, y: $t) -> $t {
                x.saturating_mul(y)
            }
            pub fn run() -> usize {
                let mut n = 0;
                for a in super::values() {
                    for b in super::values() {
                        let (x, y) = (black_box(a as $t), black_box(b as $t));
                        let (p, q) = (x as $wide, y as $wide);
                        assert_eq!(product(x, y), <$t>::try_from(p * q).ok(), "{x} * {y}");
                        assert_eq!(sum(x, y), <$t>::try_from(p + q).ok(), "{x} + {y}");
                        assert_eq!(both(x, y), ((p * q) as $t, <$t>::try_from(p * q).is_err()), "{x} * {y}");
                        let least = <$t>::MIN as $wide;
                        assert_eq!(nearest(x, y) as $wide, (p * q).clamp(least, <$t>::MAX as $wide), "{x} * {y}");
                        let left = (p as i128).checked_sub(q as i128).unwrap();
                        assert_eq!(difference(x, y), <$t>::try_from(left).ok(), "{x} - {y}");
                        n += difference(x, y).is_none() as usize;
                    }
                }
                n
            }
        }
    };
}

checks!(bytes, i8, i16);
checks!(unsigned_bytes, u8, u16);
checks!(halves, i16, i32);
checks!(unsigned_halves, u16, u32);
checks!(words, i32, i64);
checks!(unsigned_words, u32, u64);
checks!(longs, i64, i128);
checks!(unsigned_longs, u64, u128);

fn values() -> Vec<i64> {
    let mut all = vec![3037000499, 3037000500, -3037000500, 0x5555_5555_5555_5555, 46340, 46341, 65535, 65536, 65537];
    for at in [0, 7, 8, 15, 16, 31, 32, 63] {
        let power = 1i64 << at;
        all.extend([power, power.wrapping_neg(), power.wrapping_sub(1), power.wrapping_add(1), !power]);
    }
    all
}

/// What the assembly of `black_box` has the address of is written before,
/// and read again after.
#[inline(never)]
fn hidden(x: u64) -> u64 {
    let mut pair = [x, x + 1];
    let seen = black_box(&mut pair);
    seen[0] += 1;
    black_box(());
    pair[0] * 10 + pair[1]
}

fn main() {
    let signed = [bytes::run(), halves::run(), words::run(), longs::run()];
    let unsigned = [unsigned_bytes::run(), unsigned_halves::run(), unsigned_words::run(), unsigned_longs::run()];
    println!("differences that overflow: {signed:?} {unsigned:?}");
    println!("{} {:?}", hidden(4), black_box(("a", 3u8, [1.5f32; 3])));
}
