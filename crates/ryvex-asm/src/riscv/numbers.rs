//! `li`: the instructions that give a number to a register.

/// What makes a number, one after the other, all with the same register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The 20 bits of `lui`.
    Upper(u32),
    /// `addi`, of the register or of zero when it is the first.
    Add(i32),
    /// `addiw`, whose result is one of 32 bits extended.
    AddWord(i32),
    Left(u32),
    Right(u32),
    /// `not`.
    Flip,
}

/// The low 12 bits, with their sign.
fn low(n: i64) -> i64 {
    n << 52 >> 52
}

/// The steps that make a number of 32 bits with its sign, or one of 64.
fn plain(n: i64, out: &mut Vec<Step>) {
    if i32::try_from(n).is_ok() {
        let low = low(n);
        let upper = ((n - low) >> 12) as u32 & 0xf_ffff;
        if upper != 0 {
            out.push(Step::Upper(upper));
        }
        // Past the largest number of 32 bits, `lui` gave one below zero.
        if upper == 0x8_0000 && low < 0 {
            out.push(Step::AddWord(low as i32));
        } else if low != 0 || upper == 0 {
            out.push(Step::Add(low as i32));
        }
        return;
    }
    let low = low(n);
    let mut rest = n.wrapping_sub(low);
    let mut by = 0;
    if i32::try_from(rest).is_err() {
        by = rest.trailing_zeros();
        rest >>= by;
        // `lui` may do a part of the shift.
        if by > 12 && !(-2048..2048).contains(&rest) && i32::try_from(rest << 12).is_ok() {
            by -= 12;
            rest <<= 12;
        }
    }
    plain(rest, out);
    if by != 0 {
        out.push(Step::Left(by));
    }
    if low != 0 {
        out.push(Step::Add(low as i32));
    }
}

/// The shortest way known to make a number.
pub fn steps(n: i64, rv32: bool) -> Vec<Step> {
    let mut best = vec![];
    if rv32 {
        // The numbers of 32 bits are what a register holds, whatever their
        // sign.
        let n = n as i32;
        let low = low(n.into()) as i32;
        let upper = (n.wrapping_sub(low) as u32) >> 12;
        if upper != 0 {
            best.push(Step::Upper(upper));
        }
        if low != 0 || upper == 0 {
            best.push(Step::Add(low));
        }
        let by = n.trailing_zeros();
        if best.len() == 2 && by > 0 && (-32..32).contains(&(n >> by)) {
            best = vec![Step::Add(n >> by), Step::Left(by)];
        }
        return best;
    }
    plain(n, &mut best);
    let mut offer = |n: i64, last: &[Step], as_long: bool| {
        let mut other = vec![];
        plain(n, &mut other);
        other.extend(last);
        if other.len() < best.len() || as_long && other.len() == best.len() {
            best = other;
        }
    };
    // An even number: a smaller one, shifted. Two short instructions are
    // better than two long ones.
    if n & 0xfff != 0 && n & 1 == 0 && !(-2048..2048).contains(&n) {
        let by = n.trailing_zeros();
        offer(n >> by, &[Step::Left(by)], (-32..32).contains(&(n >> by)));
    }
    // 13 bits below zero: two additions.
    if n & 0x1800 == 0x1000 {
        let low = (n & 0xfff) - 0x800;
        offer(n.wrapping_sub(low), &[Step::Add(low as i32)], false);
    }
    // A number with zeros first: one with ones after it, or with zeros,
    // shifted to the right; and what gives the opposite of each bit.
    let (first, flip): (i64, &[Step]) = if n < 0 { (!n, &[Step::Flip]) } else { (n, &[]) };
    if first > 0 {
        let zeros = first.leading_zeros();
        let last = [&[Step::Right(zeros)], flip].concat();
        offer(first << zeros | (u64::MAX >> (64 - zeros)) as i64, &last, false);
        offer(first << zeros, &last, false);
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the steps leave in the register.
    fn run(steps: &[Step], rv32: bool) -> i64 {
        let mut r = 0i64;
        for s in steps {
            r = match *s {
                Step::Upper(u) => i64::from((u << 12) as i32),
                Step::Add(n) => {
                    assert!((-2048..2048).contains(&n));
                    r.wrapping_add(n.into())
                }
                Step::AddWord(n) => i64::from((r as i32).wrapping_add(n)),
                Step::Left(n) => r << n,
                Step::Right(n) => (r as u64 >> n) as i64,
                Step::Flip => !r,
            };
            if rv32 {
                r = i64::from(r as i32);
            }
        }
        r
    }

    #[test]
    fn the_steps_make_the_number() {
        let mut n = 0x1234_5678_9abc_def1u64;
        for k in 0..200_000 {
            // Numbers of every length, with runs of zeros and of ones.
            n = n.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            let (a, b) = (n >> 58, n >> 52 & 63);
            let x = match k % 4 {
                0 => n >> a,
                1 => (n >> a) << b,
                2 => !((n >> a) << b),
                _ => 1u64.wrapping_shl(a as u32).wrapping_sub(1 << b),
            } as i64;
            assert_eq!(run(&steps(x, false), false), x, "{x:#x}");
            assert!(steps(x, false).len() <= 8, "{x:#x}");
            assert_eq!(run(&steps(x, true), true), i64::from(x as i32), "{x:#x}");
        }
        for x in [0, 1, -1, 2047, 2048, -2048, -2049, i64::MAX, i64::MIN, 0x7fff_ffff, 0x7fff_f800, 0xffff_ffff] {
            assert_eq!(run(&steps(x, false), false), x, "{x:#x}");
        }
    }
}
