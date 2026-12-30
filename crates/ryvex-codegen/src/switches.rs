//! The code of a `switch` of many cases, before instruction selection.
//!
//! A backend compiles a [`Term::Switch`] as one comparison after the other,
//! which is right for a few cases only. [`split`] leaves it no more than
//! [`LINEAR`]: it cuts a larger switch in halves, by comparisons of its
//! value, down to such small switches (a search in as many steps as the
//! number of cases has bits). A backend of machine code is also left (but for
//! Windows on ARM64) the switches whose cases are enough for its processor
//! ([`fewest`]) and close enough to each other ([`table`]), for which it
//! subtracts the lowest case (if not near 0), checks the range, and jumps
//! through a table after the code of the function, in the same section.
//!
//! The cases that all go to one block (`matches!` of Rust, the letters that
//! are vowels) are one test ([`together`]): a comparison for values in a row,
//! and for others below 64 bits, the bit of the value in a constant.
//!
//! The table has no relocation and is never written: it is the same in code
//! of a fixed address and in position-independent code, for an executable or
//! for a shared library. Each of its entries is 4 bytes, the distance
//! of a block from the table or from an instruction whose address the
//! function has ([`Tables`]); on ARMv7, a `b` to the block, as data among
//! Thumb-2 code would have to be told from it.
//!
//! In a loop whose head ends in such a table, as an interpreter written with
//! a `switch` or with labels as values (`goto *next`, which the front-end of
//! C makes a switch too), [`copied_heads`] says which heads to write again
//! at the end of each block that goes back to them: each instruction of the
//! interpreter then has a jump of its own to the next one, which the
//! processor predicts from the instruction before it, as clang and GCC do
//! for `goto *next`. It is done on the machine code, once the registers are
//! allocated: in the IR, the edges would be as many as the instructions
//! times their successors.

use crate::Arch;
use crate::regalloc::VBlock;
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, ByteOrder, CastOp, Function, ICond, Inst, Term, Type, Value, Wrap};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

thread_local! {
    static FORBIDDEN: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code compiled on this thread may have tables: true unless
/// [`scoped`] says otherwise (`-fno-jump-tables`, for a kernel whose
/// processor checks every jump by a register).
pub fn allowed() -> bool {
    !FORBIDDEN.with(Cell::get)
}

/// Tables or not (`on`) for the code compiled on this thread until the value
/// returned is dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(on: bool) -> Scope {
    Scope(FORBIDDEN.with(|c| c.replace(!on)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(bool);

impl Drop for Scope {
    fn drop(&mut self) {
        FORBIDDEN.with(|c| c.set(self.0));
    }
}

/// The most cases compared one after the other.
const LINEAR: usize = 4;

/// The fewest cases a table is made for, in the code of an architecture;
/// none for one that has no table.
///
/// Measured on a `switch` of n cases whose value is any of them, called by a
/// loop, then in the loop itself. Of instructions run (counted by QEMU), the
/// table and its bound check take, over the comparisons of the search:
///
/// |                | 5 cases     | 8 cases      | 16 cases     |
/// |----------------|-------------|--------------|--------------|
/// | RISC-V 64, 32  | +2.3, +1.3  | +1.4, -0.5   | -0.8, -2.2   |
/// | LoongArch64    | +1.3, +0.3  | +0.4, -1.5   | -1.8, -3.2   |
/// | PowerPC64      | +3.6, +0.6  | +2.9, -1.0   | +1.0, -2.5   |
/// | s390x          | +1.8, +0.8  | +1.4, 0      | +0.5, -0.8   |
/// | MIPS64         | +1.2, -2.8  | 0, -6.1      | -4.3, -9.2   |
/// | SPARC64        | -0.6, -3.6  | -1.5, -6.0   | -4.5, -8.3   |
/// | ARMv7          | -2.5, -1.5  | -3.0, -3.1   | -5.0, -4.5   |
///
/// One jump is to be predicted in place of two or three: a table is made
/// from the number of cases on where it takes at most one instruction more,
/// on average of the two. On i686, the time was measured, on an x86-64
/// processor of Intel: for 5 cases the table is slower (14.3 ns for 11.0,
/// 8.0 for 7.3 in the loop), for 8 faster (12.0 for 18.7, 10.5 for 15.7).
pub fn fewest(arch: Arch) -> Option<usize> {
    match arch {
        _ if !allowed() => None,
        Arch::Wasm32 => None,
        Arch::Riscv64 | Arch::Riscv32 | Arch::Ppc64 | Arch::Ppc64le | Arch::S390x | Arch::I686 => Some(8),
        _ => Some(5),
    }
}

/// The most entries of a table for each case: the others go to the default
/// block.
const SPARSE: u64 = 5;

/// The most instructions of a head that is copied, and of all its copies.
const MAX_HEAD: usize = 14;
const MAX_COPIES: usize = 8192;

/// The table of a switch: the block of each value from `low` on (the lowest
/// case or 0); the values after the last go to the default block, as those
/// with no case.
pub struct Table {
    pub low: u64,
    pub blocks: Vec<Block>,
}

/// The table of the cases of a switch, if they are enough and close enough
/// to each other. They are in the order of their values, each once, as
/// [`split`] leaves them. `least`: the fewest there must be ([`fewest`]).
pub fn table(cases: &[(u64, Block)], default: Block, least: usize) -> Option<Table> {
    if !cases.is_sorted_by(|a, b| a.0 < b.0) || !dense(cases, least) {
        return None;
    }
    let (low, high) = (cases[0].0, cases[cases.len() - 1].0);
    // From 0 where that adds a few entries only: nothing to subtract.
    let low = if low <= cases.len() as u64 / 4 { 0 } else { low };
    let mut blocks = vec![default; (high - low) as usize + 1];
    for &(k, b) in cases {
        blocks[(k - low) as usize] = b;
    }
    Some(Table { low, blocks })
}

/// Whether the table has an entry for each value `x`, that of the switch, may
/// have, by the bits of the values it comes from. Entries for the default
/// block are added after the last one, at most twice as many as there are.
pub fn whole(f: &Function, x: Value, table: &mut Table, default: Block) -> bool {
    // No other value than those of the cases.
    if f.block(default).term == Term::Unreachable && f.block(default).insts.is_empty() {
        return true;
    }
    if table.low != 0 {
        return false;
    }
    let most = 3 * table.blocks.len() as u64;
    let (mut last, mut seen, mut todo) = (0, std::collections::HashSet::new(), vec![x]);
    while let Some(v) = todo.pop() {
        if !seen.insert(v) {
            continue;
        }
        match f.inst(v) {
            Inst::Phi(incoming) => todo.extend(incoming.iter().map(|e| e.1)),
            _ => last |= ryvex_ir::analysis::possible_bits(f, v, 6),
        }
        if last >= most {
            return false;
        }
    }
    if last >= table.blocks.len() as u64 {
        table.blocks.resize(last as usize + 1, default);
    }
    true
}

fn dense(cases: &[(u64, Block)], least: usize) -> bool {
    cases.len() >= least && cases[cases.len() - 1].0 - cases[0].0 < SPARSE * cases.len() as u64
}

/// Cuts the switches of many cases (see the module), `tables` the fewest
/// cases of a table for a backend that has tables of jumps, `address` the
/// greatest value of a `ptr` of its processor. The values of the function
/// keep their numbers. Gives the blocks added, each with the block whose
/// switch it searches.
pub fn split(f: &mut Function, tables: Option<usize>, address: u64) -> Vec<(Block, Block)> {
    let mut all = vec![];
    for b in 0..f.blocks.len() {
        let Term::Switch(x, cases, default) = &f.blocks[b].term else { continue };
        let (x, default) = (*x, *default);
        let Some(ty) = f.ty(x).filter(|t| t.is_int() && t.bytes() <= 8) else { continue };
        if cases.len() < 2 {
            continue;
        }
        // The first of the cases of one value is the one taken, and a case
        // with bits above the type is never: nor is that of a `ptr` beyond
        // 32 bits where an address has no more, with which the search could
        // not compare either.
        let mask = if ty == Type::Ptr { address } else { ty.mask() };
        let mut cases: Vec<(u64, Block)> = cases.iter().copied().filter(|c| c.0 & !mask == 0).collect();
        cases.sort_by_key(|c| c.0);
        cases.dedup_by_key(|c| c.0);
        let b = Block(b as u32);
        let before = f.block(b).term.successors();
        let mut added = vec![b];
        if let Some(to) = one_way(f, &cases, default) {
            let own: Vec<u64> = cases.iter().filter(|c| c.1 == to).map(|c| c.0).collect();
            if !together(f, b, (x, ty), &own, [to, default], address, &mut added) {
                if cases.len() <= LINEAR {
                    continue;
                }
                search(f, b, (x, ty), &groups(&cases, tables), default, &mut added);
            }
        } else if cases.len() <= LINEAR {
            continue;
        } else {
            search(f, b, (x, ty), &groups(&cases, tables), default, &mut added);
        }
        all.extend(added[1..].iter().map(|&a| (a, b)));
        // The phis of the successors take from the blocks added what they
        // took from the first.
        let mut done = vec![];
        for to in before {
            if done.contains(&to) {
                continue;
            }
            done.push(to);
            let from: Vec<Block> =
                added.iter().copied().filter(|&a| f.block(a).term.successors().contains(&to)).collect();
            for v in f.block(to).insts.clone() {
                let Inst::Phi(incoming) = f.inst_mut(v) else { break };
                if let Some(i) = incoming.iter().position(|p| p.0 == b) {
                    let (_, value) = incoming[i];
                    incoming.splice(i..=i, from.iter().map(|&a| (a, value)));
                }
            }
        }
    }
    all
}

/// The one block that all the cases go to but those that go where the others
/// do, which the program may come to.
fn one_way(f: &Function, cases: &[(u64, Block)], default: Block) -> Option<Block> {
    let mut ways = cases.iter().map(|c| c.1).filter(|&to| to != default);
    let to = ways.next()?;
    let nothing = f.block(default).term == Term::Unreachable && f.block(default).insts.is_empty();
    (ways.all(|other| other == to) && !nothing).then_some(to)
}

/// Writes at the end of the block `b` one test for all of `cases`, in order,
/// which go to the first of `to` and the others to the second: the values
/// from the first to the last, or bits of a number, one for each value, if
/// that is no longer than to compare them. Gives whether it did; the block
/// it adds goes to `added`.
fn together(
    f: &mut Function,
    b: Block,
    (x, ty): (Value, Type),
    cases: &[u64],
    [to, default]: [Block; 2],
    address: u64,
    added: &mut Vec<Block>,
) -> bool {
    if cases.len() < 2 {
        return false;
    }
    let word = if address >> 32 == 0 { Type::I32 } else { Type::I64 };
    let bits = u64::from(word.bits());
    let mask = if ty == Type::Ptr { address } else { ty.mask() };
    // The first is the one after the widest hole, going round the type: -1
    // is next to 0.
    let before = |i: usize| cases[i].wrapping_sub(cases[(i + cases.len() - 1) % cases.len()]) & mask;
    let first = cases[(0..cases.len()).max_by_key(|&i| before(i)).expect("two at least")];
    let width = cases.iter().map(|k| k.wrapping_sub(first) & mask).max().expect("two at least");
    let row = width == cases.len() as u64 - 1;
    // From 0 where that is as good: nothing to subtract.
    let highest = *cases.last().expect("two at least");
    let (low, last) = if !row && highest < bits { (0, highest) } else { (first, width) };
    let least = if low == 0 { 3 } else { 4 };
    if !row && (last >= bits || cases.len() < least || ty.bytes() > word.bytes() || ty == Type::Ptr) {
        return false;
    }
    let mut new = vec![];
    let mut push = |f: &mut Function, inst, ty| {
        let v = f.add_inst(inst, Some(ty));
        new.push(v);
        v
    };
    let at = if low == 0 {
        x
    } else {
        let low = push(f, Inst::Iconst(low), ty);
        push(f, Inst::Bin(BinOp::Sub, x, low, Wrap::default()), ty)
    };
    let most = push(f, Inst::Iconst(last), ty);
    let within = push(f, Inst::Icmp(ICond::Ule, at, most), Type::I8);
    f.blocks[b.index()].insts.append(&mut new);
    if row {
        f.blocks[b.index()].term = Term::Br(within, to, default);
        return true;
    }
    let next = f.add_block();
    added.push(next);
    f.blocks[b.index()].term = Term::Br(within, next, default);
    let mut push = |f: &mut Function, inst, ty| {
        let v = f.add_inst(inst, Some(ty));
        new.push(v);
        v
    };
    // 32 bits hold them where they are enough.
    let word = if last < 32 { Type::I32 } else { word };
    let set = push(f, Inst::Iconst(cases.iter().fold(0, |all, k| all | 1 << (k.wrapping_sub(low) & mask))), word);
    let at = match ty.bytes().cmp(&word.bytes()) {
        std::cmp::Ordering::Less => push(f, Inst::Cast(CastOp::Zext, at), word),
        std::cmp::Ordering::Greater => push(f, Inst::Cast(CastOp::Trunc, at), word),
        std::cmp::Ordering::Equal => at,
    };
    let shifted = push(f, Inst::Bin(BinOp::LShr, set, at, Wrap::default()), word);
    let one = push(f, Inst::Iconst(1), word);
    let bit = push(f, Inst::Bin(BinOp::And, shifted, one, Wrap::default()), word);
    let zero = push(f, Inst::Iconst(0), word);
    let set = push(f, Inst::Icmp(ICond::Ne, bit, zero), Type::I8);
    f.blocks[next.index()].insts = new;
    f.blocks[next.index()].term = Term::Br(set, to, default);
    true
}

/// The cases as groups in the order of their values: those a table is made
/// for, and up to [`LINEAR`] others compared one after the other.
fn groups(cases: &[(u64, Block)], tables: Option<usize>) -> Vec<&[(u64, Block)]> {
    let mut groups: Vec<&[(u64, Block)]> = vec![];
    // Where the cases of no table yet start.
    let mut others = 0;
    let mut i = 0;
    let flush = |groups: &mut Vec<_>, from: usize, to: usize| {
        groups.extend(cases[from..to].chunks(LINEAR));
    };
    while let Some(least) = tables
        && i < cases.len()
    {
        // The longest run from `i` a table is made for.
        let left = (cases.len() - i) as u64;
        let near = cases[i..].partition_point(|c| c.0 - cases[i].0 < SPARSE * left);
        match (i + least..=i + near).rev().find(|&end| dense(&cases[i..end], least)) {
            Some(end) => {
                flush(&mut groups, others, i);
                groups.push(&cases[i..end]);
                (i, others) = (end, end);
            }
            None => i += 1,
        }
    }
    flush(&mut groups, others, cases.len());
    groups
}

/// Writes the search of the value `x` among `groups` at the end of the block
/// `b`; the blocks it adds go to `added`.
fn search(
    f: &mut Function,
    b: Block,
    x: (Value, Type),
    groups: &[&[(u64, Block)]],
    default: Block,
    added: &mut Vec<Block>,
) {
    if groups.len() <= 1 {
        let mut cases = groups.first().map(|g| g.to_vec()).unwrap_or_default();
        // Nothing to compare for those that go where the others do; a table
        // has an entry for them.
        if cases.len() <= LINEAR {
            cases.retain(|c| c.1 != default);
        }
        f.blocks[b.index()].term =
            if cases.is_empty() { Term::Jump(default) } else { Term::Switch(x.0, cases, default) };
        return;
    }
    let (low, high) = groups.split_at(groups.len() / 2);
    let middle = f.add_inst(Inst::Iconst(high[0][0].0), Some(x.1));
    let below = f.add_inst(Inst::Icmp(ICond::Ult, x.0, middle), Some(Type::I8));
    let (left, right) = (f.add_block(), f.add_block());
    added.extend([left, right]);
    let data = &mut f.blocks[b.index()];
    data.insts.extend([middle, below]);
    data.term = Term::Br(below, left, right);
    search(f, left, x, low, default, added);
    search(f, right, x, high, default, added);
}

/// Whether the block `b` is in a loop: the function comes back to it.
pub fn in_loop(cfg: &Cfg, b: Block) -> bool {
    let mut seen = vec![false; cfg.order.len()];
    let mut left = cfg.succs[b.index()].to_vec();
    while let Some(to) = left.pop() {
        if to == b {
            return true;
        }
        if !std::mem::replace(&mut seen[to.index()], true) {
            left.extend_from_slice(&cfg.succs[to.index()]);
        }
    }
    false
}

/// The tables of the jumps of a function, for its assembler: they are
/// written after its code, at a multiple of 4, one after the other, 4 bytes
/// for each value.
#[derive(Default)]
pub struct Tables(BTreeMap<usize, Entries>);

struct Entries {
    /// The block of each value.
    blocks: Arc<[usize]>,
    /// The offset in the code the entries are the distances from; none for
    /// the table itself.
    from: Option<usize>,
}

impl Tables {
    /// The jump through the table `number`, just written, to one of
    /// `blocks`. Written again in the copy of a head ([`copied_heads`]), it
    /// is through the same table.
    pub fn jump(&mut self, number: usize, blocks: &Arc<[usize]>, from: Option<usize>) {
        let entries = self.0.entry(number).or_insert_with(|| Entries { blocks: blocks.clone(), from });
        assert!(entries.from == from && entries.blocks == *blocks, "two tables of the number {number}");
    }

    /// The offset of each table, by its number, when the code before them
    /// has `end` bytes.
    pub fn places(&self, end: usize) -> BTreeMap<usize, usize> {
        let mut at = end.next_multiple_of(4);
        self.0
            .iter()
            .map(|(&number, entries)| {
                let start = at;
                at += 4 * entries.blocks.len();
                (number, start)
            })
            .collect()
    }

    /// The offset in the code the entries of the table `number` are the
    /// distances from, when it is not the table itself.
    pub fn from(&self, number: usize) -> usize {
        self.0[&number].from.expect("distances from an instruction")
    }

    /// Writes the tables after `code`, whose blocks are at `block_at`:
    /// distances of 32 bits with a sign, which the caller has checked the
    /// code is not too long for.
    pub fn write(&mut self, code: &mut Vec<u8>, block_at: &[usize], order: ByteOrder) {
        let places = self.places(code.len());
        for (number, entries) in std::mem::take(&mut self.0) {
            code.resize(places[&number], 0);
            let from = entries.from.unwrap_or(places[&number]) as i64;
            for &b in entries.blocks.iter() {
                let mut word = [0; 4];
                let distance = i32::try_from(block_at[b] as i64 - from).expect("a distance of 32 bits");
                order.write(distance as u32 as u64, &mut word);
                code.extend_from_slice(&word);
            }
        }
    }
}

/// How a block ends, for [`repeat_heads`].
pub enum End {
    /// By a jump through a table.
    Table,
    /// By a jump to this block, whatever comes before.
    Jump(usize),
    Other,
}

/// Writes again the heads of loops that end in a table of jumps at the end
/// of each block that jumps to them (see the module), for a backend that
/// places its blocks in their order: `end` of the last instruction of a
/// block; `once`: whether an instruction may not be there twice (a call,
/// whose place the unwinding tables name); `branches(i, b)` as in
/// [`copy_heads`]. Gives the heads that nothing reaches any more, whose
/// code is not to be written. Nothing is copied in the builds that keep
/// their code as it comes ([`crate::layout::Layout::cold`]).
pub fn repeat_heads<I: Clone>(
    blocks: &mut [VBlock<I>],
    end: impl Fn(&I) -> End,
    once: impl Fn(&I) -> bool,
    branches: impl Fn(&I, usize) -> bool,
) -> Vec<bool> {
    let mut skipped = vec![false; blocks.len()];
    let table = |b: usize| matches!(blocks[b].insts.last().map(&end), Some(End::Table));
    if !crate::layout::current().cold || !(0..blocks.len()).any(table) {
        return skipped;
    }
    let heads = crate::layout::loop_heads(blocks.len(), |b| blocks[b].succs.clone());
    let copies = copied_heads(
        &heads,
        |b| table(b) && !blocks[b].insts.iter().any(&once),
        |b| blocks[b].insts.len(),
        |b| match blocks[b].insts.last().map(&end) {
            Some(End::Jump(to)) => Some(to),
            _ => None,
        },
    );
    copy_heads(blocks, &copies, &mut skipped, branches);
    skipped
}

/// The heads of loops to write again at the end of each block that goes to
/// them by a jump alone (see the module). `heads`: the heads of the loops,
/// by block; `table(b)`: whether the block ends by a table of jumps and is
/// made of instructions that may be there twice; `len(b)`: how many it has;
/// `jump(b)`: the block that `b` ends by jumping to, whatever comes before.
/// Gives, for each block that has a copy at its end, the head.
pub fn copied_heads(
    heads: &[bool],
    table: impl Fn(usize) -> bool,
    len: impl Fn(usize) -> usize,
    jump: impl Fn(usize) -> Option<usize>,
) -> Vec<Option<usize>> {
    let copied: Vec<bool> = (0..heads.len()).map(|b| heads[b] && len(b) <= MAX_HEAD && table(b)).collect();
    let mut left = MAX_COPIES;
    (0..heads.len())
        .map(|b| {
            let head = jump(b).filter(|&h| h != b && copied[h])?;
            left = left.checked_sub(len(head))?;
            Some(head)
        })
        .collect()
}

/// Writes the copies of [`copied_heads`]: the instructions of a head in
/// place of the jump to it. A head that nothing reaches any more is
/// `skipped`. `branches(i, b)`: whether the instruction `i`, before the last
/// of its block, may go to the block `b`: one that ends by a jump to a head
/// may also have conditional jumps to it (a `switch` with several cases that
/// `continue`), which stay as they are and need the head.
pub fn copy_heads<I: Clone>(
    blocks: &mut [VBlock<I>],
    copies: &[Option<usize>],
    skipped: &mut [bool],
    branches: impl Fn(&I, usize) -> bool,
) {
    for (b, head) in copies.iter().enumerate() {
        let Some(head) = *head else { continue };
        let VBlock { insts, succs, marks } = blocks[head].clone();
        let block = &mut blocks[b];
        block.insts.pop();
        let still = block.insts.iter().any(|i| branches(i, head));
        let at = block.insts.len() as u32;
        block.marks.extend(marks.into_iter().map(|(k, origin)| (at + k, origin)));
        block.insts.extend(insts);
        block.succs.retain(|&s| still || s != head);
        block.succs.extend(succs);
    }
    for &head in copies.iter().flatten() {
        // The first block is where the function starts.
        if head != 0 && !skipped[head] && !blocks.iter().any(|b| b.succs.contains(&head)) {
            skipped[head] = true;
            blocks[head].succs.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::interp::Interpreter;

    #[test]
    fn tables_after_the_code() {
        let mut t = Tables::default();
        let (one, two): (Arc<[usize]>, Arc<[usize]>) = (vec![0, 2, 1].into(), vec![2].into());
        t.jump(0, &one, None);
        t.jump(1, &two, Some(8));
        // The copy of a head reads the same table.
        t.jump(0, &one, None);
        let mut code = vec![0xaa; 14];
        assert_eq!(t.places(14), [(0, 16), (1, 28)].into());
        assert_eq!(t.from(1), 8);
        t.write(&mut code, &[0, 4, 12], ByteOrder::Big);
        assert_eq!(code[12..16], [0xaa, 0xaa, 0, 0]);
        let words: Vec<i32> = code[16..].chunks(4).map(|w| i32::from_be_bytes(w.try_into().unwrap())).collect();
        assert_eq!(words, [-16, -4, -12, 4]);
    }

    /// The cases of a `ptr` beyond 32 bits are left out where an address
    /// has 32 bits, and those of an `i64` stay.
    #[test]
    fn cases_beyond_an_address_of_32_bits() {
        let cases: Vec<u64> = (0..40).map(|k| 0xffff_ff00 + 13 * k).collect();
        for (ty, address, last) in
            [("ptr", u32::MAX as u64, 0xffff_fff7), ("ptr", u64::MAX, cases[39]), ("i64", u32::MAX as u64, cases[39])]
        {
            for tables in [None, Some(5)] {
                let mut f = module(ty, &cases).functions.remove(0);
                split(&mut f, tables, address);
                let left = f.blocks.iter().filter_map(|b| match &b.term {
                    Term::Switch(_, cases, _) => cases.last().map(|c| c.0),
                    _ => None,
                });
                assert_eq!(left.max(), Some(last), "{ty}, {address:#x}");
                let compared = f.insts.iter().filter_map(|i| if let Inst::Iconst(k) = i.inst { Some(k) } else { None });
                assert!(ty != "ptr" || compared.max() <= Some(address), "{address:#x}");
            }
        }
    }

    /// A switch of the cases given: each returns its place in the list from
    /// 1 on, through a phi, and the default block 0.
    fn module(ty: &str, cases: &[u64]) -> ryvex_ir::Module {
        let mut text = format!("fn @f({ty}) -> i64 {{\nb0:\n  v0:{ty} = param 0\n");
        for n in 0..=cases.len() {
            text += &format!("  v{}:i64 = iconst {n}\n", n + 1);
        }
        // Every other case goes straight to the phi.
        let to = |n: usize| if n.is_multiple_of(2) { 2 } else { 3 + n };
        let list: Vec<String> = cases.iter().enumerate().map(|(n, k)| format!("{k}: b{}", to(n))).collect();
        text += &format!("  switch v0, [{}], b1\nb1:\n  ret v1\nb2:\n", list.join(", "));
        text += "  v900:i64 = phi [b0: v2]\n  ret v900\n";
        for n in 0..cases.len() {
            text += &format!("b{}:\n  ret v{}\n", 3 + n, n + 2);
        }
        text += "}\n";
        ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
    }

    fn check(ty: &str, cases: &[u64], tables: Option<usize>) -> Function {
        let before = module(ty, cases);
        let mut after = before.clone();
        split(&mut after.functions[0], tables, u64::MAX);
        ryvex_ir::verify::module(&after).unwrap();
        let mask = if ty == "i32" { u32::MAX as u64 } else { u64::MAX };
        let near = cases.iter().flat_map(|&k| [k, k.wrapping_sub(1), k.wrapping_add(1)]);
        for x in near.chain([0, 1, mask, mask >> 1, (mask >> 1) + 1]) {
            let x = x & mask;
            let run = |m| Interpreter::new(m).unwrap().run("f", &[x]).unwrap().code;
            assert_eq!(run(&before), run(&after), "{x} of {cases:?}");
        }
        for b in &after.functions[0].blocks {
            if let Term::Switch(_, cases, default) = &b.term {
                assert!(cases.len() <= LINEAR || tables.is_some_and(|least| table(cases, *default, least).is_some()));
            }
        }
        after.functions.remove(0)
    }

    #[test]
    fn switches_are_cut_in_halves() {
        let all: Vec<u64> = (0..100).collect();
        // Out of order, scattered, at the ends of the type, and dense runs
        // among others.
        let scattered: Vec<u64> = (0..40u64).map(|k| (k * 7919 + 13) % 100_003).collect();
        let mixed: Vec<u64> = (97..=122).chain([1000, 5000, 9]).chain(65..=90).chain([u32::MAX as u64, 0]).collect();
        for tables in [None, Some(5), Some(9)] {
            for ty in ["i32", "i64"] {
                for cases in [&all[..], &scattered, &mixed, &[3, 1, 2], &all[..5], &[]] {
                    check(ty, cases, tables);
                }
            }
            check("i64", &(0..20).map(|k| u64::MAX - k * k).collect::<Vec<_>>(), tables);
        }
        // One table, without a comparison before it.
        let f = check("i32", &all, Some(5));
        assert!(matches!(&f.blocks[0].term, Term::Switch(_, c, _) if c.len() == 100));
        // The letters of both cases are close enough for one table.
        let f = check("i32", &mixed, Some(5));
        let tables = f.blocks.iter().filter(|b| matches!(&b.term, Term::Switch(_, c, _) if c.len() > LINEAR));
        assert_eq!(tables.count(), 1);
    }

    /// The cases of one block are one test: values in a row compared once,
    /// bits of a number for those of a few, 0 between them or not.
    #[test]
    fn cases_of_one_block_are_one_test() {
        let m = |u: i64| u as u64;
        for (cases, compared) in [
            (&[97u64, 101, 105, 111, 117][..], 2),
            (&[48, 49, 50, 51, 52, 53, 54, 55, 56, 57], 1),
            (&[41, 42], 1),
            (&[m(-1), 0], 1),
            (&[m(-5), m(-1), 4, 9, 50], 2),
            (&[m(-2), m(-1), 0, 1, 2], 1),
            (&[0, 3, 9], 2),
            (&[0, 31, 32], 2),
            (&[1, 40, 63], 2),
            (&[0, 40, 64], 0),
            (&[100, 102], 0),
            (&[100, 102, 105], 0),
        ] {
            for ty in ["i64", "i32", "i16", "i8", "ptr"] {
                let mask = match ty {
                    "i8" => 0xff,
                    "i16" => 0xffff,
                    "i32" => 0xffff_ffff,
                    _ => u64::MAX,
                };
                let of: Vec<String> = cases.iter().map(|k| format!("{}: b1", k & mask)).collect();
                let text = format!(
                    "fn @f({ty}) -> i32 {{\nb0:\n  v0:{ty} = param 0\n  switch v0, [{}], b2\nb1:\n  v1:i32 = iconst 1\n  \
                     ret v1\nb2:\n  v2:i32 = iconst 2\n  ret v2\n}}",
                    of.join(", ")
                );
                let mut f = ryvex_ir::parse::function(&text).unwrap();
                for address in [u64::MAX, 0xffff_ffff] {
                    if address != u64::MAX && matches!(ty, "ptr" | "i64") {
                        continue;
                    }
                    let mut g = f.clone();
                    split(&mut g, Some(5), address);
                    ryvex_ir::verify::function(&g).unwrap();
                    let m = ryvex_ir::Module { functions: vec![g.clone()], ..Default::default() };
                    let near = cases.iter().flat_map(|k| {
                        [*k, k.wrapping_sub(1), k.wrapping_add(1), k.wrapping_add(32), k.wrapping_add(64)]
                    });
                    for x in near.chain([mask, mask >> 1]).map(|x| x & mask) {
                        let want = if cases.iter().any(|k| k & mask == x) { 1 } else { 2 };
                        let got = Interpreter::new(&m).unwrap().run("f", &[x]).unwrap().code;
                        assert_eq!(got, want, "{x} of {cases:?}\n{g}");
                    }
                }
                split(&mut f, Some(5), u64::MAX);
                let tests = f.blocks.iter().filter(|b| matches!(b.term, Term::Br(..))).count();
                // An address is a number for a comparison alone.
                assert!(tests == compared || ty == "ptr" && compared == 2, "{f}");
            }
        }
    }

    /// The half of a search whose cases go where the others do jumps there.
    #[test]
    fn cases_of_the_default_are_not_compared() {
        let mut f = ryvex_ir::parse::function(
            "fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  switch v0, [10: b2, 200: b2, 3000: b2, 40000: b1, 500000: b2, 6000000: b1], b2
b1:
  v1:i32 = iconst 1
  ret v1
b2:
  v2:i32 = iconst 2
  ret v2
}",
        )
        .unwrap();
        split(&mut f, None, u64::MAX);
        ryvex_ir::verify::function(&f).unwrap();
        let compared: usize =
            f.blocks.iter().map(|b| if let Term::Switch(_, c, _) = &b.term { c.len() } else { 0 }).sum();
        assert_eq!(compared, 2, "{f}");
        for (x, y) in [(10, 2), (40000, 1), (500000, 2), (6000000, 1), (7, 2)] {
            let m = ryvex_ir::Module { functions: vec![f.clone()], ..Default::default() };
            assert_eq!(ryvex_ir::interp::run(&m, "f", &[x], 1000).unwrap().code, y);
        }
    }

    #[test]
    fn a_table_has_the_default_block_in_its_holes() {
        let b = Block;
        let cases = [(5, b(1)), (6, b(2)), (9, b(1)), (10, b(3)), (11, b(4))];
        let t = table(&cases, b(7), 5).unwrap();
        assert_eq!((t.low, t.blocks), (5, vec![b(1), b(2), b(7), b(7), b(1), b(3), b(4)]));
        let t = table(&[(1, b(1)), (2, b(2)), (3, b(1)), (4, b(3)), (5, b(4))], b(7), 5).unwrap();
        assert_eq!((t.low, t.blocks), (0, vec![b(7), b(1), b(2), b(1), b(3), b(4)]));
        assert!(table(&cases[..4], b(7), 5).is_none(), "too few");
        assert!(table(&cases, b(7), 6).is_none(), "too few");
        assert!(table(&[(0, b(1)), (1, b(1)), (2, b(1)), (3, b(1)), (100, b(1))], b(7), 5).is_none(), "too far");
        assert!(table(&[(1, b(1)), (0, b(1)), (2, b(1)), (3, b(1)), (4, b(1))], b(7), 5).is_none(), "out of order");
    }

    /// Three bits have an entry each: nothing is to be compared. Entries for
    /// the default block are added while they are few.
    #[test]
    fn a_table_of_all_the_values_there_may_be() {
        let text = |mask: u64| {
            format!(
                "fn @f(i64, i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst {mask}
  v2:i64 = and v0, v1
  v3:i64 = param 1
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b2: v5]
  switch v4, [0: b2, 1: b3, 2: b2, 3: b3, 4: b2], b3
b2:
  v6:i64 = and v3, v1
  v5:i64 = xor v6, v2
  jump b1
b3:
  ret v3
}}
"
            )
        };
        for (mask, entries) in [(7, Some(8)), (4, Some(5)), (15, None), (!0, None)] {
            let f = ryvex_ir::parse::module(&text(mask)).unwrap().functions.remove(0);
            let Term::Switch(x, cases, default) = f.block(Block(1)).term.clone() else { panic!("a switch") };
            let mut t = table(&cases, default, 5).unwrap();
            let all = whole(&f, x, &mut t, default);
            assert_eq!(all.then_some(t.blocks.len()), entries, "{mask}");
            assert_eq!(t.blocks.len(), entries.unwrap_or(5), "{mask}");
            assert!(t.blocks[5..].iter().all(|&b| b == default), "{mask}");
            // Not where the table does not start at 0.
            t.low = 1;
            assert!(!whole(&f, x, &mut t, default));
        }
    }

    #[test]
    fn heads_with_a_table_are_copied() {
        // b0 -> b1 (the head, 5 instructions); b2, b3 -> b1; b4 -> b5.
        let jumps = [Some(1), None, Some(1), Some(1), Some(5), None];
        let heads = [false, true, false, false, false, false];
        let copies = |len: usize, table: bool| copied_heads(&heads, |_| table, |_| len, |b| jumps[b]);
        assert_eq!(copies(5, true), [Some(1), None, Some(1), Some(1), None, None]);
        assert_eq!(copies(5, false), [None; 6]);
        assert_eq!(copies(MAX_HEAD + 1, true), [None; 6]);

        let block = |insts: &[char], succs: &[usize]| VBlock {
            insts: insts.to_vec(),
            succs: succs.to_vec(),
            marks: vec![(0, crate::srcmap::Origin::Block(Block(insts.len() as u32)))],
        };
        let mut blocks = [
            block(&['a', 'j'], &[1]),
            block(&['h', 't'], &[2, 3, 4]),
            block(&['j'], &[1]),
            block(&['c', 'd', 'j'], &[1]),
            block(&['j'], &[5]),
            block(&['r'], &[]),
        ];
        let mut skipped = [false; 6];
        let mut others = blocks.clone();
        copy_heads(&mut blocks, &copies(5, true), &mut skipped, |_, _| false);
        assert_eq!(skipped, [false, true, false, false, false, false]);
        assert_eq!((&blocks[3].insts, &blocks[3].succs), (&vec!['c', 'd', 'h', 't'], &vec![2, 3, 4]));
        assert_eq!(blocks[3].marks.iter().map(|m| m.0).collect::<Vec<_>>(), [0, 2]);
        assert_eq!(blocks[2].insts, ['h', 't']);
        // `d` of b3 goes to the head too, on a condition: the head stays.
        let mut skipped = [false; 6];
        copy_heads(&mut others, &copies(5, true), &mut skipped, |&i, b| i == 'd' && b == 1);
        assert_eq!(skipped, [false; 6]);
        assert_eq!((&others[3].insts, &others[3].succs), (&vec!['c', 'd', 'h', 't'], &vec![1, 2, 3, 4]));
        assert_eq!(others[2].succs, [2, 3, 4]);
    }
}
