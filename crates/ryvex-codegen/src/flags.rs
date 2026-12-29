//! Comparisons made again, where the flags of the first are still there.
//!
//! `if (a < b) ..; else if (a > b) ..`, or the `a > b` of `if (a != b) return
//! a > b;`, compares the same values twice: the first comparison left all the
//! processor knows of them in its flags, which the jump between the two only
//! reads. The backends whose processor has flags say what their instructions
//! do with them ([`Flagged`]).

use crate::regalloc::{Access, MachInst, Reg, VBlock};

/// What an instruction does with the flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flags {
    /// Writes all of them from registers and constants, and does nothing
    /// else: the same instruction on the same values writes the same.
    Compared,
    /// Leaves them as they were, whether it reads them or not.
    Kept,
    /// Writes them, and [`Flagged::keeping`] does the same and keeps them.
    Avoidable,
    /// Writes them, or is not known to leave them.
    Lost,
}

/// An instruction of a processor with flags.
pub trait Flagged: MachInst + PartialEq {
    fn flags(&self) -> Flags;

    /// The block a jump goes to, on a condition or not.
    fn goes_to(&self) -> Option<usize>;

    /// An instruction that is no code.
    fn nothing() -> Self;

    /// For [`Flags::Avoidable`]: what does the same and keeps the flags.
    fn keeping(&self) -> Option<Self> {
        None
    }
}

/// After allocation: leaves out each comparison whose flags are there
/// already, in the block of the first or in one that the block of the first
/// alone goes to, by a jump. An instruction is replaced by one that is no
/// code: the others keep their places.
///
/// The flags may cross from a block to the next after this, which was not
/// before.
pub fn repeated_comparisons<I: Flagged>(blocks: &mut [VBlock<I>]) {
    // The comparison whose flags are there, and what was written since that
    // has to keep them if they are read again.
    struct Known<I> {
        inst: I,
        avoidable: Vec<(usize, usize)>,
    }
    let mut preds = vec![vec![]; blocks.len()];
    for (b, block) in blocks.iter().enumerate() {
        for &s in &block.succs {
            if preds[s].last() != Some(&b) {
                preds[s].push(b);
            }
        }
    }
    let mut at_end: Vec<Option<Known<I>>> = blocks.iter().map(|_| None).collect();
    for b in 0..blocks.len() {
        let mut known = match preds[b][..] {
            // By a jump, not from the middle of the block (a call that
            // throws, a statement of assembly that jumps).
            [u] if b != 0 && u < b && blocks[u].insts.iter().any(|i| i.goes_to() == Some(b)) => {
                at_end[u].as_ref().map(|k| Known { inst: k.inst.clone(), avoidable: k.avoidable.clone() })
            }
            _ => None,
        };
        let mut jumped = false;
        for i in 0..blocks[b].insts.len() {
            let inst = &mut blocks[b].insts[i];
            jumped |= inst.goes_to().is_some();
            let does = inst.flags();
            if does == Flags::Compared {
                match &known {
                    Some(k) if k.inst == *inst => {
                        *inst = I::nothing();
                        for &(b, i) in &k.avoidable {
                            if let Some(keeping) = blocks[b].insts[i].keeping() {
                                blocks[b].insts[i] = keeping;
                            }
                        }
                    }
                    // The jump before it goes on with others.
                    _ if jumped => known = None,
                    _ => known = Some(Known { inst: inst.clone(), avoidable: vec![] }),
                }
                continue;
            }
            let Some(k) = &mut known else { continue };
            if does == Flags::Avoidable {
                k.avoidable.push((b, i));
            }
            let mut lost = does == Flags::Lost;
            let clobbered = inst.clobbers();
            let mut written = vec![];
            inst.regs(&mut |r, access| {
                if access != Access::Use {
                    written.push(*r);
                }
            });
            k.inst.regs(&mut |r: &mut Reg, _| lost |= written.contains(r) || clobbered & 1 << r.num() != 0);
            if lost {
                known = None;
            }
        }
        at_end[b] = known;
    }
}
