//! Where the code of a function is placed when it is optimized: the first
//! block of each loop at a multiple of 16 bytes, the cold blocks last.
//!
//! A processor fetches and decodes its code in aligned blocks (16 bytes on
//! x86-64, 32 or 64 in its cache of decoded instructions): a loop that
//! starts near the end of one takes one more fetch on each turn. LLVM
//! aligns the head of each loop to 16 bytes on x86-64 when it optimizes
//! (`-O1` and above), and not at `-O0`; RYVEX does the same, with NOPs of
//! several bytes that are run once, where the code before falls into the
//! loop. A head is a block that a jump of a block at or after it reaches
//! (a backward jump in the order of the code; the blocks of a loop are
//! after its head in that order, which is the reverse postorder). The NOPs
//! are therefore before the loop, never in it: the code before the head
//! jumps over them or runs them once on its way in.
//!
//! The processors of Intel from Skylake to Comet Lake do not keep in their
//! cache of decoded instructions a jump, or a comparison fused with the
//! conditional jump after it, that crosses a boundary of 32 bytes or ends
//! on one (the erratum SKX102, "JCC erratum", fixed by microcode at that
//! cost). [`Layout::branches`] pads such jumps away from the boundary, as
//! LLVM's `-x86-align-branch-boundary=32 -x86-align-branch=fused+jcc+jmp`
//! does, and aligns the function to 32 bytes so that the boundaries it
//! counts from its start are those of the memory. LLVM leaves that off by
//! default, and so does RYVEX: those NOPs are in the blocks themselves, so
//! one before the jump at the end of a loop runs on every turn. The sieve
//! of `rustc_codegen_ryvex/bench` on 2 million rather than 20, run once
//! rather than ten times, executed 39.1 million instructions with them and
//! 34.6 without (a NOP in its inner loop); the sieve itself ran 5 % faster
//! without them on a Xeon of the Emerald Rapids family, which has no such
//! erratum. They are asked for with `RYVEX_ALIGN`
//! (`loops,branches,cold`). A function is otherwise aligned to 16 bytes:
//! counted from its start, the boundaries would be half the time 16 bytes
//! away from those of the memory.
//!
//! The blocks that lead only to a trap, to the unwinding of an exception
//! or to a call that does not return (a failed bounds check, a panic, an
//! `abort`) are cold: [`cold_blocks`] finds them and [`hot_first`] places
//! them after the rest of the function, as LLVM does with the blocks its
//! branch probabilities give almost nothing. The loops are then made of
//! their hot blocks alone, without the jumps over the cold ones, and the
//! branch to a cold block is a forward one that is not taken, which the
//! processor predicts when it has not seen it yet.
//!
//! With the cold blocks, a block that does nothing but jump (an edge split
//! for the copies of phis that came to nothing once allocated) is passed
//! over: the branches to it go where it goes ([`skip_jumps`]), and it is
//! placed at the end, where nothing reaches it. A loop that the optimizer
//! rotated (`ryvex_opt::rotate`) then ends with one conditional branch back
//! to its head.
//!
//! The same layout is that of AArch64 (`ryvex-a64`): the cold blocks last,
//! the hot path falling through; its conditional branches reach ±1 MiB only,
//! and one that the new order puts out of reach is written as the inverse
//! branch over a `b`. Its loops are not aligned unless `RYVEX_ALIGN` names
//! `loops` ([`Layout::aarch64_loops`]): LLVM's generic tuning for AArch64,
//! that of clang without `-mcpu`, does not align them, and the `nop`s
//! before a loop run each time the code enters it (under QEMU, vla.c ran
//! 2.4 % fewer instructions without them, the n-body simulation 0.4 %,
//! sorting.c 0.6 %). The boundaries of 32 bytes are those of x86-64 only.
//!
//! The choice is per thread ([`with`]), as the level of the optimizer is
//! per build: the builds at `-O0` compile with [`Layout::PLAIN`]. It is
//! part of the key of the code kept by an incremental build
//! ([`crate::reuse`]).

use std::cell::Cell;

/// How the code of the functions compiled on a thread is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The first block of each loop at a multiple of 16 bytes (x86-64).
    pub loops: bool,
    /// The same on AArch64: only when `RYVEX_ALIGN` asks for `loops`.
    pub aarch64_loops: bool,
    /// No jump, and no comparison and the conditional jump fused with it,
    /// crosses a boundary of 32 bytes or ends on one, and the functions
    /// start at a multiple of 32 bytes (x86-64). Off unless asked for.
    pub branches: bool,
    /// The cold blocks after the others, and the blocks that only jump
    /// passed over (x86-64, AArch64).
    pub cold: bool,
}

impl Layout {
    /// What the optimized builds have: the loops aligned, the cold blocks
    /// at the end; the jumps where they fall, as LLVM leaves them.
    pub const OPTIMIZED: Layout = Layout { loops: true, aarch64_loops: false, branches: false, cold: true };
    /// The code as it comes, for `-O0`.
    pub const PLAIN: Layout = Layout { loops: false, aarch64_loops: false, branches: false, cold: false };

    /// The layout of a build at the level `level` of the optimizer (0, 1,
    /// 2), changed by `option` if there is one: `none`, or a list of
    /// `loops`, `branches` and `cold` separated by commas (the environment
    /// variable `RYVEX_ALIGN` of the command line and of the backend of
    /// rustc).
    pub fn for_level(level: u8, option: Option<&str>) -> Result<Layout, String> {
        let Some(option) = option else {
            return Ok(if level == 0 { Layout::PLAIN } else { Layout::OPTIMIZED });
        };
        let mut layout = Layout::PLAIN;
        for part in option.split(',').map(str::trim) {
            match part {
                "none" | "" => {}
                "loops" => (layout.loops, layout.aarch64_loops) = (true, true),
                "branches" => layout.branches = true,
                "cold" => layout.cold = true,
                _ => return Err(format!("RYVEX_ALIGN: {part}: none, loops, branches or cold")),
            }
        }
        Ok(layout)
    }

    /// One byte for the keys of the code kept.
    pub fn key(self) -> u8 {
        self.loops as u8 | (self.branches as u8) << 1 | (self.cold as u8) << 2 | (self.aarch64_loops as u8) << 3
    }
}

impl Layout {
    /// The layout of a byte that [`Layout::key`] gives.
    pub fn of_key(key: u8) -> Option<Layout> {
        let on = |bit: u8| key >> bit & 1 != 0;
        (key < 16).then(|| Layout { loops: on(0), branches: on(1), cold: on(2), aarch64_loops: on(3) })
    }
}

impl Default for Layout {
    fn default() -> Layout {
        Layout::OPTIMIZED
    }
}

thread_local! {
    static CURRENT: Cell<Layout> = const { Cell::new(Layout::OPTIMIZED) };
}

/// The layout of the code compiled on this thread: [`Layout::OPTIMIZED`]
/// unless [`with`] says otherwise.
pub fn current() -> Layout {
    CURRENT.with(Cell::get)
}

/// Runs `body` with `layout` for the code compiled on this thread.
pub fn with<R>(layout: Layout, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(layout);
    body()
}

/// `layout` for the code compiled on this thread until the value returned
/// is dropped, when the layout of before comes back.
#[must_use]
pub fn scoped(layout: Layout) -> Scope {
    Scope(CURRENT.with(|c| c.replace(layout)))
}

/// What [`scoped`] gives: the layout to restore.
pub struct Scope(Layout);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// The layout of a build at `level`, with what the environment variable
/// `RYVEX_ALIGN` asks, if it is set (see [`Layout::for_level`]).
pub fn for_build(level: u8) -> Result<Layout, String> {
    Layout::for_level(level, std::env::var("RYVEX_ALIGN").ok().as_deref())
}

/// The heads of the loops of a function of `blocks` blocks, in the order
/// of its code: `jumps(b)` gives the blocks that block `b` jumps to.
pub fn loop_heads(blocks: usize, mut jumps: impl FnMut(usize) -> Vec<usize>) -> Vec<bool> {
    let mut heads = vec![false; blocks];
    for b in 0..blocks {
        for t in jumps(b) {
            if t <= b {
                heads[t] = true;
            }
        }
    }
    heads
}

/// The cold blocks of a function of `blocks` blocks: those that end it
/// without returning (`stops(b)`: a trap, a call that does not return, the
/// unwinding of an exception), those where an exception lands
/// (`landing(b)`), those whose every successor is cold (`jumps(b)`, the
/// blocks `b` may go to), and those that cold ones alone lead to. The first
/// block is never cold: it is the entry.
pub fn cold_blocks(
    blocks: usize,
    jumps: impl Fn(usize) -> Vec<usize>,
    stops: impl Fn(usize) -> bool,
    landing: impl Fn(usize) -> bool,
) -> Vec<bool> {
    let succs: Vec<Vec<usize>> = (0..blocks).map(&jumps).collect();
    let mut cold: Vec<bool> = (0..blocks).map(|b| stops(b) && succs[b].is_empty() || landing(b)).collect();
    // Until nothing changes: a block becomes cold, never hot again.
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..blocks).rev() {
            if !cold[b] && !succs[b].is_empty() && succs[b].iter().all(|&s| cold[s]) {
                cold[b] = true;
                changed = true;
            }
        }
    }
    let mut hot = vec![false; blocks];
    let mut next = vec![0];
    while let Some(b) = next.pop() {
        if b < blocks && !std::mem::replace(&mut hot[b], true) {
            next.extend(succs[b].iter().filter(|&&s| !cold[s]));
        }
    }
    hot.iter().map(|h| !h).collect()
}

/// The blocks that nothing leads to but the label of a statement of assembly
/// that has one ([`goto`](https://gcc.gnu.org/onlinedocs/gcc/Extended-Asm.html)):
/// `jumps(b)` gives the blocks `b` may go to, and `label(b)` that label, if
/// `b` ends so. They are what a program does seldom: what a kernel turns on
/// by writing a jump there, or where it goes when an access failed.
pub fn seldom(blocks: usize, jumps: impl Fn(usize) -> Vec<usize>, label: impl Fn(usize) -> Option<usize>) -> Vec<bool> {
    let mut seldom = vec![false; blocks];
    let labels: Vec<Option<usize>> = (0..blocks).map(label).collect();
    labels.iter().flatten().for_each(|&l| seldom[l] = true);
    if labels.iter().any(|l| l.is_some()) {
        for (b, label) in labels.iter().enumerate() {
            let to = jumps(b);
            for s in to.iter().filter(|&s| Some(s) != label.as_ref()) {
                seldom[*s] = false;
            }
        }
    }
    seldom
}

/// Where a branch to each block of a function of `blocks` blocks goes once
/// the blocks that do nothing but jump are passed over: `jump(b)` gives the
/// block that `b` jumps to, if it does nothing else (or only moves a
/// register to itself, which writes no code: the copies of a phi on an
/// edge of its own, once they have the registers of the phi). Such blocks
/// come of the edges split for the copies of phis, when the copies come to
/// nothing; a loop then branches back to its head itself. The first block,
/// which the code before it falls into, is never passed over, nor the
/// blocks of a cycle of jumps alone (a loop that does nothing forever).
pub fn skip_jumps(blocks: usize, jump: impl Fn(usize) -> Option<usize>) -> Vec<usize> {
    let direct: Vec<Option<usize>> = (0..blocks).map(|b| jump(b).filter(|&t| b != 0 && t != b)).collect();
    (0..blocks)
        .map(|b| {
            let mut to = b;
            for _ in 0..=blocks {
                match direct[to] {
                    Some(t) => to = t,
                    None => return to,
                }
            }
            b
        })
        .collect()
}

/// The order of the code of the blocks: the blocks that are not `cold` in
/// their order, then the cold ones in theirs.
pub fn hot_first(cold: &[bool]) -> Vec<usize> {
    let hot = (0..cold.len()).filter(|&b| !cold[b]);
    hot.chain((0..cold.len()).filter(|&b| cold[b])).collect()
}

/// The bytes from `at` to the next multiple of `align` (a power of two).
pub fn padding(at: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    at.wrapping_neg() & (align - 1)
}

/// Whether `len` bytes of code from `at` cross a boundary of `boundary`
/// bytes, or end on one.
pub fn crosses(at: usize, len: usize, boundary: usize) -> bool {
    len > 0 && (at / boundary != (at + len - 1) / boundary || (at + len).is_multiple_of(boundary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_padding_and_boundaries() {
        // b0 -> b1; b1 -> b2, b3; b2 -> b1 (the loop); b3 -> b3 (a loop of one block).
        let succ = [vec![1], vec![2, 3], vec![1], vec![3]];
        assert_eq!(loop_heads(4, |b| succ[b].clone()), [false, true, false, true]);
        assert_eq!((padding(0, 16), padding(1, 16), padding(15, 16), padding(32, 16)), (0, 15, 1, 0));
        assert!(!crosses(0, 6, 32) && !crosses(26, 5, 32));
        assert!(crosses(26, 6, 32), "ends on the boundary");
        assert!(crosses(30, 6, 32), "crosses it");
        assert!(!crosses(32, 6, 32));
    }

    #[test]
    fn per_thread_and_levels() {
        assert_eq!(current(), Layout::OPTIMIZED);
        let inner = with(Layout::PLAIN, current);
        assert_eq!(inner, Layout::PLAIN);
        assert_eq!(current(), Layout::OPTIMIZED);
        assert_eq!(Layout::for_level(0, None), Ok(Layout::PLAIN));
        assert_eq!(Layout::for_level(2, None), Ok(Layout::OPTIMIZED));
        assert_eq!(
            Layout::for_level(0, Some("loops,branches")),
            Ok(Layout { loops: true, aarch64_loops: true, branches: true, cold: false })
        );
        assert_eq!(Layout::for_level(0, Some("cold,loops")), Ok(Layout { aarch64_loops: true, ..Layout::OPTIMIZED }));
        assert_eq!(Layout::for_level(1, Some("loops,branches,cold")).map(|l| l.branches), Ok(true));
        assert_eq!(Layout::for_level(2, Some("none")), Ok(Layout::PLAIN));
        assert!(Layout::for_level(2, Some("all")).is_err());
        assert_eq!((Layout::PLAIN.key(), Layout::OPTIMIZED.key()), (0, 5));
    }

    #[test]
    fn jumps_are_skipped() {
        // b1 and b2 only jump, b2 to b1, b1 to b3; b4 and b5 jump to each
        // other; b0 only jumps, but is the entry.
        let jump = |b: usize| [Some(3), Some(3), Some(1), None, Some(5), Some(4)][b];
        assert_eq!(skip_jumps(6, jump), [0, 3, 3, 3, 4, 5]);
    }

    #[test]
    fn cold_blocks_go_last() {
        // b0 -> b1, b5; b1 -> b2, b3 (a check in the loop); b2 -> b1, b4;
        // b3 traps; b4 returns; b5 calls a function that does not return,
        // unwinds to b6, else goes to b7, which traps; b6 resumes.
        let succ = [vec![1, 5], vec![2, 3], vec![1, 4], vec![], vec![], vec![7, 6], vec![], vec![]];
        let stops = |b: usize| matches!(b, 3 | 6 | 7);
        let cold = cold_blocks(8, |b| succ[b].clone(), stops, |b| b == 6);
        assert_eq!(cold, [false, false, false, true, false, true, true, true]);
        assert_eq!(hot_first(&cold), [0, 1, 2, 4, 3, 5, 6, 7]);
        // A function that only traps keeps its order, its entry first.
        let cold = cold_blocks(2, |b| if b == 0 { vec![1] } else { vec![] }, |b| b == 1, |_| false);
        assert_eq!(hot_first(&cold), [0, 1]);
        // A loop with no way out is not cold.
        assert_eq!(cold_blocks(2, |_| vec![1], |_| false, |_| false), [false, false]);
    }
}
