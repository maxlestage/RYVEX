//! Division by a constant: the magic numbers that turn an integer division
//! by a divisor known when compiling into a multiplication by its
//! reciprocal, of which the high half is kept, and shifts (Granlund and
//! Montgomery, "Division by invariant integers using multiplication", 1994;
//! Warren, "Hacker's Delight", chapter 10), as LLVM and GCC do. A division
//! takes 20 to 90 cycles on most processors, the multiplication 3 to 5.
//!
//! x86-64 and AArch64 choose the instructions ([`plan`] says which
//! sequence); the other backends give the operations of [`Emitter`] (a
//! multiplication that keeps the high half, shifts, additions) and
//! [`emit`] writes the sequence with them. The numbers are computed here
//! for divisions of `bits` bits, 8 to 64. A remainder is `x - q * d`.
//!
//! Neither 0 nor -1 is given a plan: a division by 0 stops the program,
//! and so does `MIN / -1`, which the division instructions do on x86.

use ryvex_ir::Type;

/// The numbers of an unsigned division by `d`, not a power of two:
///
/// - without `add`: `q = mulhi(x, magic) >> shift`;
/// - with `add`, where the real factor is `2^bits + magic`, one bit too
///   wide: `h = mulhi(x, magic)`, `q = (((x - h) >> 1) + h) >> shift`,
///   which is `(x + h) >> (shift + 1)` computed without overflow (on a
///   machine of 64 bits, a division of 32 bits computes `x + h` directly).
///
/// `mulhi` is the high `bits` bits of the product of two `bits`-bit
/// numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsigned {
    pub magic: u64,
    pub shift: u32,
    pub add: bool,
}

/// The numbers of a signed division by `d`, whose magnitude is not a power
/// of two: `h = mulhs(x, magic)`; `h += x` with `add` (`d > 0` and
/// `magic < 0`), `h -= x` with `sub` (`d < 0` and `magic > 0`); `h >>=
/// shift` (arithmetic); then `q = h + (h >>> (bits - 1))`, one more for a
/// negative quotient, so that it is rounded toward zero. `mulhs` is the
/// high `bits` bits of the signed product; `magic` is a `bits`-bit number,
/// sign-extended. The additions and subtractions are of `bits` bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    pub magic: i64,
    pub shift: u32,
    pub add: bool,
    pub sub: bool,
}

/// What a division by a constant becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// By 1: the dividend itself.
    One,
    /// Unsigned, by `2^k` (`k` from 1): a shift right, a mask for the
    /// remainder.
    UPow2(u32),
    /// Signed, by `2^k` or `-2^k` (`k` from 1, `neg` for the negative
    /// divisor): the dividend biased by `2^k - 1` when it is negative, then
    /// shifted right (and negated); see [`spow2_bias`].
    SPow2 {
        k: u32,
        neg: bool,
    },
    Unsigned(Unsigned),
    Signed(Signed),
}

/// The plan of a division of `bits` bits by the constant `d` (the bits of
/// the constant, above `bits` ignored), signed or not. `None`: 0, and -1
/// when signed, which stay divisions.
pub fn plan(d: u64, bits: u32, signed: bool) -> Option<Plan> {
    debug_assert!((8..=64).contains(&bits));
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let d = d & mask;
    if signed {
        let shift = 64 - bits;
        let ds = ((d << shift) as i64) >> shift;
        let a = ds.unsigned_abs();
        match ds {
            0 | -1 => None,
            1 => Some(Plan::One),
            _ if a.is_power_of_two() => Some(Plan::SPow2 { k: a.trailing_zeros(), neg: ds < 0 }),
            _ => Some(Plan::Signed(signed_magic(ds, bits))),
        }
    } else {
        match d {
            0 => None,
            1 => Some(Plan::One),
            _ if d.is_power_of_two() => Some(Plan::UPow2(d.trailing_zeros())),
            _ => Some(Plan::Unsigned(unsigned_magic(d, bits))),
        }
    }
}

/// The magic number of an unsigned division of `bits` bits by `d`, which
/// is above 2 and not a power of two (the round-up method of Granlund and
/// Montgomery, as in libdivide).
pub fn unsigned_magic(d: u64, bits: u32) -> Unsigned {
    debug_assert!(d > 2 && !d.is_power_of_two() && (bits == 64 || d >> bits == 0));
    let k = 63 - d.leading_zeros();
    let (d, n) = (d as u128, bits);
    // 2^k < d < 2^(k+1): 2^(n+k) / d is below 2^n.
    let p = 1u128 << (n + k);
    let (m, rem) = (p / d, p % d);
    let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    if d - rem < 1u128 << k {
        // ceil(2^(n+k) / d) is close enough: n bits, no correction.
        Unsigned { magic: (m + 1) as u64 & mask, shift: k, add: false }
    } else {
        // ceil(2^(n+k+1) / d), of n + 1 bits: its low n bits.
        let mut m2 = 2 * m;
        if 2 * rem >= d {
            m2 += 1;
        }
        Unsigned { magic: (m2 + 1) as u64 & mask, shift: k, add: true }
    }
}

/// The magic number of a signed division of `bits` bits by `d`, whose
/// magnitude is at least 3 and not a power of two ("Hacker's Delight",
/// figure 10-1).
pub fn signed_magic(d: i64, bits: u32) -> Signed {
    let ad = d.unsigned_abs() as u128;
    debug_assert!(ad > 2 && !ad.is_power_of_two());
    let n = bits;
    let two = 1u128 << (n - 1);
    let t = two + (d < 0) as u128;
    // The magnitude of the largest dividend whose remainder by d is d - 1.
    let anc = t - 1 - t % ad;
    let mut p = n - 1;
    let (mut q1, mut r1) = (two / anc, two % anc);
    let (mut q2, mut r2) = (two / ad, two % ad);
    loop {
        p += 1;
        q1 *= 2;
        r1 *= 2;
        if r1 >= anc {
            q1 += 1;
            r1 -= anc;
        }
        q2 *= 2;
        r2 *= 2;
        if r2 >= ad {
            q2 += 1;
            r2 -= ad;
        }
        let delta = ad - r2;
        if !(q1 < delta || (q1 == delta && r1 == 0)) {
            break;
        }
    }
    let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    let m = (q2 + 1) as u64 & mask;
    let m = if d < 0 { m.wrapping_neg() & mask } else { m };
    let magic = ((m << (64 - n)) as i64) >> (64 - n);
    Signed { magic, shift: p - n, add: d > 0 && magic < 0, sub: d < 0 && magic > 0 }
}

/// The bias of a signed division by `±2^k`: `2^k - 1` for a negative
/// dividend, 0 otherwise, computed as `(x >> (bits - 1)) >>> (bits - k)`
/// (both shifts of `bits` bits; for `k = 1`, `x >>> (bits - 1)` alone).
/// The quotient is `(x + bias) >> k`, negated for `-2^k`; the remainder
/// `x - ((x + bias) & -2^k)`.
pub fn spow2_bias(x: i64, k: u32, bits: u32) -> i64 {
    let sign = x >> (bits - 1);
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    (((sign as u64) & mask) >> (bits - k)) as i64
}

/// The quotient computed as the plan says, in arithmetic of `bits` bits
/// (`x` holds a value of that width; the bits above are ignored): what the
/// tests compare with a real division. `wide`: a division of 32 bits or
/// less done as the 64-bit machines do it, in 64-bit registers: the whole
/// product of the 32-bit dividend and magic number, from which the high half
/// and the shift are taken at once, and the sum of the dividend and of the
/// high half of an unsigned `add` that cannot overflow there.
pub fn eval(p: Plan, x: u64, bits: u32, wide: bool) -> u64 {
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let sext = |v: u64| (((v & mask) << (64 - bits)) as i64) >> (64 - bits);
    let r = match p {
        Plan::One => x,
        Plan::UPow2(k) => (x & mask) >> k,
        Plan::SPow2 { k, neg } => {
            let xs = sext(x);
            let biased = sext(xs.wrapping_add(spow2_bias(xs, k, bits)) as u64);
            let q = biased >> k;
            (if neg { q.wrapping_neg() } else { q }) as u64
        }
        Plan::Unsigned(u) if wide => {
            assert!(bits <= 32);
            let prod = (x & mask) * u.magic;
            if u.add { ((prod >> 32) + (x & mask)) >> (u.shift + 1) } else { prod >> (32 + u.shift) }
        }
        Plan::Unsigned(u) => {
            let x = x & mask;
            let h = ((x as u128 * u.magic as u128) >> bits) as u64;
            if u.add { (((x - h) >> 1) + h) >> u.shift } else { h >> u.shift }
        }
        Plan::Signed(s) => {
            let xs = sext(x);
            let prod = xs as i128 * s.magic as i128;
            let h = if wide && !s.add && !s.sub {
                assert!(bits <= 32);
                // The 64-bit product shifted at once.
                (prod as i64) >> (32 + s.shift)
            } else {
                let mut h = sext((prod >> bits) as u64);
                if s.add {
                    h = sext(h.wrapping_add(xs) as u64);
                }
                if s.sub {
                    h = sext(h.wrapping_sub(xs) as u64);
                }
                h >> s.shift
            };
            let h = h as u64 & mask;
            h.wrapping_add(h >> (bits - 1))
        }
    };
    r & mask
}

/// An operation of two registers for [`emit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    And,
}

/// What a backend gives [`emit`]: operations on integers of `bits` bits
/// (32, or 64 on a machine of 64 bits), each held in a register in the form
/// the backend chooses (zero- or sign-extended to the width of the register,
/// or anything above `bits` if its instructions of `bits` bits only read the
/// low ones); each operation reads its operands in that form and gives its
/// result in it.
pub trait Emitter {
    type Reg: Copy;
    /// The constant `c`, a number of `bits` bits.
    fn constant(&mut self, c: u64) -> Self::Reg;
    /// `a op b`, modulo `2^bits`.
    fn op(&mut self, op: Op, a: Self::Reg, b: Self::Reg) -> Self::Reg;
    /// `a` shifted right by `k` (from 1 to `bits - 1`): logically, or
    /// arithmetically with `arith`.
    fn shift_right(&mut self, arith: bool, a: Self::Reg, k: u32) -> Self::Reg;
    /// The high `bits` bits of the product of `a` and `b`, unsigned or
    /// signed, shifted right by `k` (0 to `bits - 1`; arithmetically when
    /// signed): a machine of 64 bits computes the whole product of two
    /// numbers of 32 bits and shifts it once.
    fn mul_high(&mut self, signed: bool, a: Self::Reg, b: Self::Reg, k: u32) -> Self::Reg;
}

/// The quotient, or the remainder with `rem`, of `x` divided by the
/// constant `d`, both of `bits` bits, as [`plan`] says, through the
/// operations of `e`; `None` before anything is emitted for 0, and -1 when
/// signed, which stay divisions. A backend divides `i8` and `i16` as
/// numbers of 32 bits: `x` zero-extended to 32 bits (sign-extended when
/// signed), `d` the same, and the result brought back to the form of the
/// narrow type.
pub fn emit<E: Emitter>(e: &mut E, x: E::Reg, d: u64, bits: u32, signed: bool, rem: bool) -> Option<E::Reg> {
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let d = d & mask;
    let shr = |e: &mut E, arith: bool, a: E::Reg, k: u32| if k == 0 { a } else { e.shift_right(arith, a, k) };
    let q = match plan(d, bits, signed)? {
        Plan::One if rem => return Some(e.constant(0)),
        Plan::One => return Some(x),
        Plan::UPow2(k) if rem => {
            let m = e.constant((1u64 << k) - 1);
            return Some(e.op(Op::And, x, m));
        }
        Plan::UPow2(k) => e.shift_right(false, x, k),
        Plan::SPow2 { k, neg } => {
            // x + (2^k - 1 if x is negative)
            let bias = if k == 1 {
                e.shift_right(false, x, bits - 1)
            } else {
                let sign = e.shift_right(true, x, bits - 1);
                e.shift_right(false, sign, bits - k)
            };
            let biased = e.op(Op::Add, x, bias);
            if rem {
                // x - (biased with its low k bits cleared)
                let m = e.constant(!((1u64 << k) - 1) & mask);
                let t = e.op(Op::And, biased, m);
                return Some(e.op(Op::Sub, x, t));
            }
            let q = e.shift_right(true, biased, k);
            if neg {
                let zero = e.constant(0);
                e.op(Op::Sub, zero, q)
            } else {
                q
            }
        }
        Plan::Unsigned(u) => {
            let m = e.constant(u.magic);
            if u.add {
                // ((x - h) >> 1) + h, then >> shift
                let h = e.mul_high(false, x, m, 0);
                let t = e.op(Op::Sub, x, h);
                let t = e.shift_right(false, t, 1);
                let t = e.op(Op::Add, t, h);
                shr(e, false, t, u.shift)
            } else {
                e.mul_high(false, x, m, u.shift)
            }
        }
        Plan::Signed(s) => {
            let m = e.constant(s.magic as u64 & mask);
            let h = if s.add || s.sub {
                let h = e.mul_high(true, x, m, 0);
                let h = e.op(if s.add { Op::Add } else { Op::Sub }, h, x);
                shr(e, true, h, s.shift)
            } else {
                e.mul_high(true, x, m, s.shift)
            };
            // One more for a negative quotient.
            let sign = e.shift_right(false, h, bits - 1);
            e.op(Op::Add, h, sign)
        }
    };
    if !rem {
        return Some(q);
    }
    // x - q * d
    let k = e.constant(d);
    let p = e.op(Op::Mul, q, k);
    Some(e.op(Op::Sub, x, p))
}

/// A program of the IR that divides dividends of every width by many
/// constants, signed and unsigned, and writes each quotient and remainder (8
/// bytes each) to the standard output: the tests of the backends compare
/// what it prints with the interpreter. The constants are the divisors of
/// every plan (1, powers of two, both corrections, the ends of the range,
/// negative ones), the dividends the ends of each range, their neighbours
/// and multiples of divisors.
pub fn sample_program() -> String {
    use std::fmt::Write;
    let mut divisors: Vec<i64> = (1..=40).chain((2..=40).map(|d| -d)).collect();
    divisors.extend([60, 64, 100, 127, 128, 255, 256, 641, 1000, 1024, 4097, 65535, 65536, 65537, 1_000_000]);
    divisors.extend([-100, -128, -641, -1024, -65536, -1_000_000, i64::MIN, i64::MIN + 1, i64::MAX, i64::MAX - 1]);
    for k in [31, 32, 33, 40, 62, 63] {
        let p = (1u64 << k) as i64;
        divisors.extend([p, p.wrapping_sub(1), p.wrapping_add(1)]);
    }
    divisors.extend([1_000_000_007, 1_000_000_000_039, -1_000_000_007, 0x5555_5555_5555_5555, -0x3333_3333_3333]);
    let mut dividends: Vec<i64> = vec![0, 1, 2, 3, 6, 7, 8, 9, 99, 100, 101, 641 * 1000, 65535, 65536, 999_999_999];
    for k in [7, 8, 15, 16, 31, 32, 63] {
        let p = (1u64 << k) as i64;
        dividends.extend([p.wrapping_sub(1), p, p.wrapping_add(1), p.wrapping_neg(), p.wrapping_sub(1).wrapping_neg()]);
    }
    dividends.extend([i64::MAX, i64::MAX - 1, i64::MIN, i64::MIN + 1, -1, -2, -3, -7, -100, -641 * 1000]);
    dividends.extend([0x1234_5678_9abc_def0, -0x0fed_cba9_8765_4321, 1_000_000_007 * 3 + 2, 0xdead_beef]);
    let mut bytes = String::new();
    for x in &dividends {
        for b in x.to_le_bytes() {
            write!(bytes, "\\x{b:02x}").unwrap();
        }
    }
    // Each result to its place: (type, operation, divisor).
    let mut ops = vec![];
    for t in [Type::I8, Type::I16, Type::I32, Type::I64] {
        let mask = t.mask();
        let mut seen = vec![];
        for &d in &divisors {
            let c = d as u64 & mask;
            if c == 0 || seen.contains(&c) {
                continue;
            }
            seen.push(c);
            for op in ["udiv", "urem", "sdiv", "srem"] {
                // MIN / -1 stops the program.
                if !(op.starts_with('s') && c == mask) {
                    ops.push((t, op, c));
                }
            }
        }
    }
    let mut text = String::new();
    writeln!(text, "data @xs align 8 = \"{bytes}\"").unwrap();
    writeln!(text, "data mut @out align 8 = zeroes {}", 8 * ops.len()).unwrap();
    writeln!(text, "export fn @main() -> i32 {{\nb0:").unwrap();
    writeln!(
        text,
        "  v0:ptr = addr @xs\n  v1:ptr = addr @out\n  v2:i64 = iconst 0\n  v3:i64 = iconst {}",
        dividends.len()
    )
    .unwrap();
    writeln!(text, "  v4:i64 = iconst 8\n  v5:i64 = bitcast v0\n  v6:i64 = iconst 1\n  v7:i32 = iconst 1").unwrap();
    writeln!(text, "  v8:i64 = iconst {}\n  jump b1\nb1:", 8 * ops.len()).unwrap();
    writeln!(text, "  v10:i64 = phi [b0: v2], [b2: v11]\n  v12:i8 = icmp slt v10, v3\n  br v12, b2, b3\nb2:").unwrap();
    writeln!(text, "  v13:i64 = mul v10, v4\n  v14:i64 = add v5, v13\n  v15:ptr = bitcast v14\n  v16:i64 = load v15")
        .unwrap();
    writeln!(text, "  v17:i8 = trunc v16\n  v18:i16 = trunc v16\n  v19:i32 = trunc v16").unwrap();
    let mut n = 20;
    for (i, &(t, op, c)) in ops.iter().enumerate() {
        let x = match t {
            Type::I8 => 17,
            Type::I16 => 18,
            Type::I32 => 19,
            _ => 16,
        };
        writeln!(text, "  v{n}:{t} = iconst {c}\n  v{}:{t} = {op} v{x}, v{n}", n + 1).unwrap();
        let r = if t == Type::I64 {
            n + 1
        } else {
            writeln!(text, "  v{}:i64 = zext v{}", n + 2, n + 1).unwrap();
            n + 2
        };
        writeln!(text, "  store v{r}, v1{:+}", 8 * i as i32).unwrap();
        n += 3;
    }
    writeln!(text, "  v{n}:i64 = sys write(v7, v1, v8)\n  v11:i64 = add v10, v6\n  jump b1\nb3:").unwrap();
    writeln!(text, "  v{}:i32 = iconst 0\n  ret v{}\n}}", n + 1, n + 1).unwrap();
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The quotient by a real division, or `None` for the divisors without a
    /// plan (and `MIN / -1`).
    fn reference(x: u64, d: u64, bits: u32, signed: bool) -> u64 {
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let sext = |v: u64| (((v & mask) << (64 - bits)) as i64) >> (64 - bits);
        if signed { sext(x).wrapping_div(sext(d)) as u64 & mask } else { (x & mask) / (d & mask) }
    }

    fn check(x: u64, d: u64, bits: u32, signed: bool) {
        let Some(p) = plan(d, bits, signed) else { return };
        let want = reference(x, d, bits, signed);
        assert_eq!(eval(p, x, bits, false), want, "{x:#x} / {d:#x}, {bits} bits, signed {signed}, {p:?}");
        // The backends divide the narrow integers as 32-bit ones, sign- or
        // zero-extended, in 64-bit registers.
        if bits <= 32 {
            let mask = (1u64 << bits) - 1;
            let ext =
                |v: u64| if signed { ((((v & mask) << (64 - bits)) as i64) >> (64 - bits)) as u64 } else { v & mask };
            let p = plan(ext(d), 32, signed).expect("a plan in 32 bits too");
            let got = eval(p, ext(x), 32, true) & mask;
            assert_eq!(got, want, "{x:#x} / {d:#x}, {bits} bits as 32 wide, signed {signed}, {p:?}");
        }
    }

    /// A small generator of numbers (xorshift), with the ends of the range
    /// and the neighbours of the divisor more often than by chance.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn dividend(&mut self, d: u64) -> u64 {
            let r = self.next();
            match r % 8 {
                0 => r >> (r % 64),
                1 => d.wrapping_mul(self.next() >> (r % 64)).wrapping_add(self.next() % 3).wrapping_sub(1),
                2 => (1u64 << (r % 64)).wrapping_add(self.next() % 5).wrapping_sub(2),
                _ => r,
            }
        }
    }

    /// Every dividend and every divisor of 8 bits; every dividend of 16 bits
    /// by every divisor up to 300 and by those near the top.
    #[test]
    fn exhaustive_8_and_16_bits() {
        for signed in [false, true] {
            for d in 0..256 {
                for x in 0..256 {
                    check(x, d, 8, signed);
                }
            }
            let divisors = (0..300).chain(0xff00..0x10000).chain([1000, 4097, 9999, 32767, 32769, 0x5555, 0xaaab]);
            for d in divisors {
                for x in 0..0x10000 {
                    check(x, d, 16, signed);
                }
            }
        }
    }

    /// Every divisor up to 1000 and near the ends of the range, and random
    /// ones, against many dividends: 32 and 64 bits.
    #[test]
    fn random_32_and_64_bits() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for bits in [32, 64] {
            let top = if bits == 64 { u64::MAX } else { u32::MAX as u64 };
            let mut divisors: Vec<u64> = (0..1000).chain((0..1000).map(|i| top - i)).collect();
            divisors.extend((0..64).flat_map(|k| [1u64 << k, (1u64 << k) + 1, (1u64 << k).wrapping_sub(1)]));
            divisors.extend([7, 641, 6700417, 274177, 0x5555_5555_5555_5555, 1_000_000_007, 10u64.pow(9)]);
            for _ in 0..3000 {
                divisors.push(rng.next() >> (rng.next() % 64));
            }
            for signed in [false, true] {
                for &d in &divisors {
                    let d = d & top;
                    let edges = [
                        0,
                        1,
                        2,
                        top,
                        top - 1,
                        top >> 1,
                        (top >> 1) + 1,
                        (top >> 1) + 2,
                        d,
                        d.wrapping_add(1),
                        d.wrapping_sub(1),
                    ];
                    for x in edges.into_iter().chain((0..300).map(|_| rng.dividend(d))) {
                        check(x & top, d, bits, signed);
                        if signed {
                            // The same magnitudes, negative.
                            check(x.wrapping_neg() & top, d.wrapping_neg() & top, bits, signed);
                        }
                    }
                }
            }
        }
    }

    /// [`emit`] run on numbers: each register a `u64` in the form a
    /// backend could keep (`sign`: sign-extended from `bits`, else
    /// zero-extended), checked at each operation.
    struct Sim {
        bits: u32,
        sign: bool,
    }

    impl Sim {
        fn mask(&self) -> u64 {
            if self.bits == 64 { u64::MAX } else { (1u64 << self.bits) - 1 }
        }

        fn form(&self, v: u64) -> u64 {
            let v = v & self.mask();
            if self.sign { (((v << (64 - self.bits)) as i64) >> (64 - self.bits)) as u64 } else { v }
        }

        fn read(&self, v: u64) -> u64 {
            assert_eq!(v, self.form(v), "a register out of its form");
            v & self.mask()
        }

        fn signed(&self, v: u64) -> i128 {
            let v = self.read(v);
            ((v << (64 - self.bits)) as i64 >> (64 - self.bits)) as i128
        }
    }

    impl Emitter for Sim {
        type Reg = u64;

        fn constant(&mut self, c: u64) -> u64 {
            assert_eq!(c, c & self.mask());
            self.form(c)
        }

        fn op(&mut self, op: Op, a: u64, b: u64) -> u64 {
            let (a, b) = (self.read(a), self.read(b));
            self.form(match op {
                Op::Add => a.wrapping_add(b),
                Op::Sub => a.wrapping_sub(b),
                Op::Mul => a.wrapping_mul(b),
                Op::And => a & b,
            })
        }

        fn shift_right(&mut self, arith: bool, a: u64, k: u32) -> u64 {
            assert!((1..self.bits).contains(&k));
            if arith { self.form((self.signed(a) >> k) as u64) } else { self.form(self.read(a) >> k) }
        }

        fn mul_high(&mut self, signed: bool, a: u64, b: u64, k: u32) -> u64 {
            assert!(k < self.bits);
            if signed {
                self.form(((self.signed(a) * self.signed(b)) >> (self.bits + k)) as u64)
            } else {
                self.form(((self.read(a) as u128 * self.read(b) as u128) >> (self.bits + k)) as u64)
            }
        }
    }

    /// The sequences of [`emit`], quotients and remainders, in both forms of
    /// registers, against a real division.
    #[test]
    fn emitted_sequences() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for bits in [32u32, 64] {
            let top = if bits == 64 { u64::MAX } else { u32::MAX as u64 };
            let mut divisors: Vec<u64> = (0..300).chain((0..300).map(|i| top - i)).collect();
            divisors.extend((1..bits).flat_map(|k| [1u64 << k, (1u64 << k) + 1, (1u64 << k) - 1]));
            divisors.extend((0..300).map(|_| rng.next() >> (rng.next() % 64)));
            for signed in [false, true] {
                for &d in &divisors {
                    let d = d & top;
                    let xs: Vec<u64> = [0, 1, top, top - 1, top >> 1, (top >> 1) + 1, d, d.wrapping_sub(1)]
                        .into_iter()
                        .chain((0..60).map(|_| rng.dividend(d)))
                        .map(|x| x & top)
                        .collect();
                    for &x in &xs {
                        for (sign, rem) in [(false, false), (false, true), (true, false), (true, true)] {
                            let mut sim = Sim { bits, sign };
                            let reg = sim.form(x);
                            let Some(got) = emit(&mut sim, reg, d, bits, signed, rem) else {
                                assert!(d == 0 || (signed && d == top));
                                continue;
                            };
                            let q = reference(x, d, bits, signed);
                            let want = if rem { x.wrapping_sub(q.wrapping_mul(d)) & top } else { q };
                            assert_eq!(sim.read(got), want, "{x:#x} / {d:#x}, {bits} bits, signed {signed}, rem {rem}");
                        }
                    }
                }
            }
        }
    }

    /// The program of the tests of the backends is valid, and runs.
    #[test]
    fn sample_program_runs() {
        let m = ryvex_ir::parse::module(&sample_program()).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        let out = ryvex_ir::interp::run(&m, "main", &[], 50_000_000).unwrap();
        assert_eq!(out.code, 0);
        assert!(out.stdout.len() > 100_000, "{} bytes", out.stdout.len());
    }

    /// The numbers LLVM uses for a few divisors.
    #[test]
    fn known_magic_numbers() {
        assert_eq!(unsigned_magic(7, 32), Unsigned { magic: 613_566_757, shift: 2, add: true });
        assert_eq!(unsigned_magic(10, 32), Unsigned { magic: 0xcccc_cccd, shift: 3, add: false });
        assert_eq!(unsigned_magic(10, 64), Unsigned { magic: 0xcccc_cccc_cccc_cccd, shift: 3, add: false });
        assert_eq!(signed_magic(7, 32), Signed { magic: -1_840_700_269, shift: 2, add: true, sub: false });
        assert_eq!(signed_magic(3, 32), Signed { magic: 0x5555_5556, shift: 0, add: false, sub: false });
        assert_eq!(signed_magic(-7, 32).magic, 1_840_700_269);
        assert_eq!(plan(8, 32, true), Some(Plan::SPow2 { k: 3, neg: false }));
        assert_eq!(plan(0xffff_fff8, 32, true), Some(Plan::SPow2 { k: 3, neg: true }));
        assert_eq!(plan(0x8000_0000, 32, true), Some(Plan::SPow2 { k: 31, neg: true }));
        assert_eq!(plan(0xffff_ffff, 32, true), None);
        assert_eq!(plan(0, 64, false), None);
    }
}
