//! Where the code of a function is placed when it is optimized: the first
//! block of each loop at a multiple of 16 bytes, and no jump across a
//! boundary of 32 bytes.
//!
//! A processor fetches and decodes its code in aligned blocks (16 bytes on
//! x86-64, 32 or 64 in its cache of decoded instructions): a loop that
//! starts near the end of one takes one more fetch on each turn. LLVM
//! aligns the head of each loop to 16 bytes on x86-64 when it optimizes
//! (`-O1` and above), and not at `-O0`; RYVEX does the same, with NOPs of
//! several bytes that are run once, where the code before falls into the
//! loop. A head is a block that a jump of a block at or after it reaches
//! (a backward jump in the order of the code; the blocks of a loop are
//! after its head in that order, which is the reverse postorder).
//!
//! The processors of Intel from Skylake to Comet Lake do not keep in their
//! cache of decoded instructions a jump, or a comparison fused with the
//! conditional jump after it, that crosses a boundary of 32 bytes or ends
//! on one (the erratum SKX102, "JCC erratum", fixed by microcode at that
//! cost). [`Layout::branches`] pads such jumps away from the boundary, as
//! LLVM's `-x86-align-branch-boundary=32 -x86-align-branch=fused+jcc+jmp`
//! does. LLVM leaves that off by default; RYVEX pads them when it
//! optimizes, as it was measured faster even on a processor without the
//! erratum (a Xeon of the Emerald Rapids family): the sieve of
//! `rustc_codegen_ryvex/bench` ran 3 % faster than with the loops aligned
//! alone (8 to 9 % faster than with neither), the three other programs
//! the same, for 0.2 to 1.4 KB more in executables of 4.5 MB.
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
    /// No jump, and no comparison and the conditional jump fused with it,
    /// crosses a boundary of 32 bytes or ends on one (x86-64).
    pub branches: bool,
}

impl Layout {
    /// What the optimized builds have: the loops aligned, the jumps off
    /// the boundaries of 32 bytes.
    pub const OPTIMIZED: Layout = Layout { loops: true, branches: true };
    /// The code as it comes, for `-O0`.
    pub const PLAIN: Layout = Layout { loops: false, branches: false };

    /// The layout of a build at the level `level` of the optimizer (0, 1,
    /// 2), changed by `option` if there is one: `none`, `loops`,
    /// `branches` or `loops,branches` (the environment variable
    /// `RYVEX_ALIGN` of the command line and of the backend of rustc).
    pub fn for_level(level: u8, option: Option<&str>) -> Result<Layout, String> {
        let Some(option) = option else {
            return Ok(if level == 0 { Layout::PLAIN } else { Layout::OPTIMIZED });
        };
        let mut layout = Layout::PLAIN;
        for part in option.split(',').map(str::trim) {
            match part {
                "none" | "" => {}
                "loops" => layout.loops = true,
                "branches" => layout.branches = true,
                _ => return Err(format!("RYVEX_ALIGN: {part}: none, loops or branches")),
            }
        }
        Ok(layout)
    }

    /// One byte for the keys of the code kept.
    pub fn key(self) -> u8 {
        self.loops as u8 | (self.branches as u8) << 1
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
        assert_eq!(Layout::for_level(0, Some("loops,branches")), Ok(Layout { loops: true, branches: true }));
        assert_eq!(Layout::for_level(2, Some("none")), Ok(Layout::PLAIN));
        assert!(Layout::for_level(2, Some("all")).is_err());
    }
}
