//! Comparisons made again, where the flags of the first are still there.
//!
//! `if (a < b) ..; else if (a > b) ..`, or the `a > b` of `if (a != b) return
//! a > b;`, compares the same values twice: the first comparison left all the
//! processor knows of them in its flags, which the jump between the two only
//! reads. The backends whose processor has flags say what their instructions
//! do with them ([`Flagged`]).

use crate::prepare::Prepared;
use crate::regalloc::{Access, MachInst, Reg, VBlock};
use ryvex_ir::{Block, ICond, Inst, Term, Type, Value};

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

/// Before allocation: the comparisons of integers that read the flags of the
/// one the block before ends by, each with that one. They are the first of
/// their blocks, where one jump alone goes, and compare the same values; what
/// reads their result is the jump of a block that has nothing else, or
/// themselves. The backend makes no comparison for them: the values are
/// not read there, and a load that the first comparison alone reads then is
/// its operand in memory.
///
/// `at_jump` says whether a comparison is made at the jump that reads it, by
/// an instruction that compares its operands: not one that tests bits.
pub fn left_by_the_jump(p: &Prepared, at_jump: &dyn Fn(Value) -> bool) -> Vec<(Value, Value)> {
    let f = &p.func;
    let mut out = vec![];
    for &b in &p.order {
        let Term::Br(c, then, other) = f.block(b).term else { continue };
        let Inst::Icmp(first, x, y) = *f.inst(c) else { continue };
        if then == other || p.latch[b.index()].is_some() || !at_jump(c) {
            continue;
        }
        // A statement of assembly may jump, and make a comparison itself.
        let statement = |b: Block| f.block(b).insts.iter().any(|&v| matches!(f.inst(v), Inst::Asm(_)));
        if statement(b) {
            continue;
        }
        for s in [then, other] {
            if s == b || statement(s) || p.cfg.preds[s.index()].len() != 1 || p.latch[s.index()].is_some() {
                continue;
            }
            let block = f.block(s);
            let mut insts = block.insts.iter().filter(|&&v| !matches!(f.inst(v), Inst::Nop | Inst::Debug(..)));
            let Some(&again) = insts.next() else { continue };
            let Inst::Icmp(second, a, b) = *f.inst(again) else { continue };
            // A narrow integer compares by its sign at its own size alone.
            let signed = |c: ICond| matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
            let narrow = matches!(f.ty(x), Some(Type::I8 | Type::I16));
            if (a, b) != (x, y) || a == b || narrow && signed(second) && !signed(first) {
                continue;
            }
            let read_there = matches!(block.term, Term::Br(d, ..) if d == again) && insts.next().is_none();
            if !at_jump(again) || read_there && p.uses[again.index()] == 1 {
                out.push((again, c));
            }
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The comparisons that read the flags of another, in a function of two
    /// `ty` that compares them (`v2`) and goes to `b1`, where `again` is.
    fn left(ty: &str, first: &str, again: &str, at_jump: &dyn Fn(Value) -> bool) -> Vec<(u32, u32)> {
        let text = format!(
            "export fn @f({ty}, {ty}) -> i32 {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = param 1\n  v2:i8 = icmp {first} v0, v1\n  br v2, b1, b2\nb1:\n{again}b2:\n  v8:i32 = iconst 8\n  ret v8\nb3:\n  v9:i32 = iconst 9\n  ret v9\n}}\n"
        );
        let m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        ryvex_ir::verify::module(&m).unwrap();
        let p = Prepared::for_arch(&m.functions[0], crate::Arch::X86_64);
        left_by_the_jump(&p, at_jump).into_iter().map(|(a, b)| (a.0, b.0)).collect()
    }

    #[test]
    fn a_comparison_after_a_jump_reads_the_flags_of_the_first() {
        let jump = "  v3:i8 = icmp sgt v0, v1\n  br v3, b3, b2\n";
        assert_eq!(left("i32", "slt", jump, &|_| true), [(3, 2)]);
        // Its result as a value.
        let value = "  v3:i8 = icmp ult v0, v1\n  v4:i32 = zext v3\n  ret v4\n";
        assert_eq!(left("i64", "ne", value, &|v| v.0 == 2), [(3, 2)]);
        // One compared apart from its jump leaves nothing.
        assert_eq!(left("i32", "slt", jump, &|_| false), []);
    }

    #[test]
    fn others_are_compared_again() {
        for again in [
            "  v3:i8 = icmp sgt v1, v0\n  br v3, b3, b2\n",
            "  v3:i32 = iconst 5\n  v4:i8 = icmp sgt v0, v3\n  br v4, b3, b2\n",
            // Not the first of its block: what is before may lose the flags.
            "  v3:i32 = add v0, v1\n  v4:i8 = icmp sgt v0, v1\n  br v4, b3, b2\n",
        ] {
            assert_eq!(left("i32", "slt", again, &|_| true), [], "{again}");
        }
        // A byte that was compared without its sign.
        let signed = "  v3:i8 = icmp slt v0, v1\n  br v3, b3, b2\n";
        assert_eq!(left("i8", "eq", signed, &|_| true), []);
        assert_eq!(left("i8", "sgt", signed, &|_| true), [(3, 2)]);
    }
}
