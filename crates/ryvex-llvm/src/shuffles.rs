//! The shuffles the processor makes in an instruction or two, by the lanes
//! asked of them: some lanes may be anything, or a zero of the second
//! operand. A vector held in a register whose elements need another one is
//! made element by element (see [`crate::pieces`]).

use crate::translate::Fx;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::Lane;

/// What a lane of the result is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pick {
    /// Anything.
    Any,
    /// This lane of the two operands, one after the other.
    Lane(usize),
    /// Any lane of the second operand, which is all zeros.
    Zero,
}

/// A shuffle found: of lanes of this type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Shuffle {
    pub lane: Lane,
    pub picks: [u8; 32],
}

/// The lanes twice as wide, those of integers.
fn twice(lane: Lane) -> Option<Lane> {
    match lane {
        Lane::I8 => Some(Lane::I16),
        Lane::I16 => Some(Lane::I32),
        Lane::I32 | Lane::F32 => Some(Lane::I64),
        Lane::I64 | Lane::F64 => None,
    }
}

/// The picks in lanes twice as wide, when each pair is one.
fn paired(picks: &[Pick]) -> Option<Vec<Pick>> {
    let pair = |p: &[Pick]| match (p[0], p[1]) {
        (Pick::Any, Pick::Any) => Some(Pick::Any),
        (Pick::Any | Pick::Zero, Pick::Any | Pick::Zero) => Some(Pick::Zero),
        (Pick::Lane(x), Pick::Any) if x % 2 == 0 => Some(Pick::Lane(x / 2)),
        (Pick::Any, Pick::Lane(y)) if y % 2 == 1 => Some(Pick::Lane(y / 2)),
        (Pick::Lane(x), Pick::Lane(y)) if x % 2 == 0 && y == x + 1 => Some(Pick::Lane(x / 2)),
        _ => None,
    };
    picks.chunks(2).map(pair).collect()
}

impl Fx<'_, '_> {
    /// The shuffle of two vectors of 16 bytes, or of one (`alone`: the
    /// second operand is the first again) that gives these lanes, if the
    /// processor makes it in an instruction or two.
    pub(crate) fn arranged(&self, lane: Lane, picks: &[Pick], alone: bool) -> Option<Shuffle> {
        let x86 = self.cx.arch == Arch::X86_64;
        let bytes = x86 && cpu::current().has(Features::SSSE3);
        let (mut lane, mut picks) = (lane, picks.to_vec());
        let first = (lane, picks.clone());
        loop {
            if let Some(picks) = by_pattern(lane, &picks, alone, x86) {
                return Some(Shuffle { lane, picks });
            }
            match (twice(lane), paired(&picks)) {
                (Some(l), Some(p)) => (lane, picks) = (l, p),
                _ => break,
            }
        }
        // Any bytes: `pshufb`, or `tbl` by a table that costs less than
        // eight lanes one by one.
        let (lane, picks) = first;
        let n = picks.len();
        let one = alone || picks.iter().all(|&p| matches!(p, Pick::Lane(k) if k < n) || p == Pick::Any);
        (bytes || !x86 && (n == 16 || n == 8 && one)).then(|| {
            let at = |i: usize| match picks.get(i) {
                Some(Pick::Lane(k)) => *k as u8,
                Some(Pick::Zero) => (n + i) as u8,
                Some(Pick::Any) => i as u8,
                None => 0,
            };
            Shuffle { lane, picks: std::array::from_fn(at) }
        })
    }
}

/// The first of the shuffles both backends know that gives these lanes.
fn by_pattern(lane: Lane, picks: &[Pick], alone: bool, x86: bool) -> Option<[u8; 32]> {
    let n = picks.len();
    let fits = |of: &dyn Fn(usize) -> usize| {
        let same = |i: usize| match picks[i] {
            Pick::Any => true,
            Pick::Zero => of(i) >= n,
            Pick::Lane(k) => of(i) == k || alone && of(i) % n == k % n,
        };
        (0..n).all(same).then(|| std::array::from_fn(|i| if i < n { of(i) as u8 } else { 0 }))
    };
    // The operands as they are; on AArch64 one lane, which is not taken for
    // the first ones of two operands; then the lanes of the low halves in
    // turn, and those of the high halves.
    for x in [0, n] {
        if let Some(p) = fits(&|i| x + i) {
            return Some(p);
        }
    }
    if !x86 {
        for k in 0..2 * n {
            if let Some(p) = fits(&|_| k) {
                return Some(p);
            }
        }
    }
    for from in [0, n / 2] {
        for (x, y) in [(0, n), (n, 0)] {
            if let Some(p) = fits(&|i| from + i / 2 + if i % 2 == 0 { x } else { y }) {
                return Some(p);
            }
        }
    }
    if !x86 {
        // Every other lane; the lanes from one on.
        for odd in [0, 1] {
            for (x, y) in [(0, n), (n, 0)] {
                if let Some(p) = fits(&|i| 2 * i % n + odd + if i < n / 2 { x } else { y }) {
                    return Some(p);
                }
            }
        }
        for k in 1..2 * n {
            if let Some(p) = fits(&|i| (k + i) % (2 * n)) {
                return Some(p);
            }
        }
        return None;
    }
    // The operand that some lanes are all of, those asked for where they
    // are not.
    let operand = |of: std::ops::Range<usize>| {
        let mut from = picks[of].iter().filter_map(|&p| match p {
            Pick::Any => None,
            Pick::Lane(k) => Some(if alone { 0 } else { k / n }),
            Pick::Zero => Some(1),
        });
        let x = from.next().unwrap_or(0);
        from.all(|y| y == x).then_some(x * n)
    };
    let at = |i: usize, x: usize| match picks[i] {
        Pick::Lane(k) => x + k % n,
        _ => x + i,
    };
    match lane.bytes() {
        // `pshufd`, or `shufps`: two of one operand, then two of the other.
        4 | 8 => {
            let (x, y) = (operand(0..n / 2)?, operand(n / 2..n)?);
            fits(&|i| at(i, if i < n / 2 { x } else { y }))
        }
        // `pshuflw` and `pshufhw`.
        2 => {
            let x = operand(0..n)?;
            let near = (0..n).all(|i| (at(i, 0) < n / 2) == (i < n / 2));
            if near { fits(&|i| at(i, x)) } else { None }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(lane: Lane, picks: &[i32], alone: bool, x86: bool) -> Option<Vec<u8>> {
        let picks: Vec<Pick> = picks
            .iter()
            .map(|&p| match p {
                -1 => Pick::Any,
                -2 => Pick::Zero,
                p => Pick::Lane(p as usize),
            })
            .collect();
        by_pattern(lane, &picks, alone, x86).map(|p| p[..picks.len()].to_vec())
    }

    #[test]
    fn lanes_that_may_be_anything_are_given_one() {
        assert_eq!(found(Lane::I32, &[0, 4, -1, -1], false, true), Some(vec![0, 4, 1, 5]));
        assert_eq!(found(Lane::I32, &[1, -2, -1, -2], false, true), None);
        assert_eq!(found(Lane::I32, &[2, -2, 3, -2], false, true), Some(vec![2, 6, 3, 7]));
        assert_eq!(found(Lane::I32, &[1, 0, -1, -1], true, true), Some(vec![1, 0, 2, 3]));
        assert_eq!(found(Lane::I16, &[1, 0, 3, 2, -1, -1, -1, -1], true, true), Some(vec![1, 0, 3, 2, 4, 5, 6, 7]));
        assert_eq!(found(Lane::I16, &[4, 0, 3, 2, -1, -1, -1, -1], true, true), None);
        assert_eq!(found(Lane::I16, &[1, 2, 3, 4, -1, -1, -1, -1], true, false), Some(vec![1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(found(Lane::I32, &[1, 3, -1, 7], false, false), Some(vec![1, 3, 5, 7]));
        assert_eq!(found(Lane::I32, &[3, 2, 1, 0], true, false), None);
    }

    #[test]
    fn pairs_are_lanes_twice_as_wide() {
        use Pick::{Any, Lane, Zero};
        assert_eq!(paired(&[Lane(2), Any, Any, Lane(1)]), Some(vec![Lane(1), Lane(0)]));
        assert_eq!(paired(&[Lane(2), Zero, Any, Any]), None);
        assert_eq!(paired(&[Zero, Any, Any, Any]), Some(vec![Zero, Any]));
        assert_eq!(paired(&[Lane(1), Lane(2), Any, Any]), None);
    }
}
