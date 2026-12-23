//! The code of a `switch` of many cases, before instruction selection.
//!
//! A backend compiles a [`Term::Switch`] as one comparison after the other,
//! which is right for a few cases only. [`split`] leaves it no more than
//! [`LINEAR`]: it cuts a larger switch in halves, by comparisons of its
//! value, down to such small switches (a search in as many steps as the
//! number of cases has bits). A backend that has tables of jumps
//! ([`crate::prepare::Prepared::with_tables`]: x86-64 and AArch64) is also
//! left the switches whose cases are close enough to each other ([`table`]),
//! for which it subtracts the lowest case (if not near 0), checks the range,
//! reads the distance of the block in a table after the code of the function
//! (no relocation, no other section) and jumps.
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

use crate::regalloc::VBlock;
use ryvex_ir::{Block, Function, ICond, Inst, Term, Type, Value};

/// The most cases compared one after the other.
const LINEAR: usize = 4;

/// The fewest cases a table is made for.
const MIN_TABLE: usize = 5;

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
/// [`split`] leaves them.
pub fn table(cases: &[(u64, Block)], default: Block) -> Option<Table> {
    if !cases.is_sorted_by(|a, b| a.0 < b.0) || !dense(cases) {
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

fn dense(cases: &[(u64, Block)]) -> bool {
    cases.len() >= MIN_TABLE && cases[cases.len() - 1].0 - cases[0].0 < SPARSE * cases.len() as u64
}

/// Cuts the switches of many cases (see the module), `tables` for a backend
/// that has tables of jumps. The values of the function keep their numbers.
/// Gives the blocks added, each with the block whose switch it searches.
pub fn split(f: &mut Function, tables: bool) -> Vec<(Block, Block)> {
    let mut all = vec![];
    for b in 0..f.blocks.len() {
        let Term::Switch(x, cases, default) = &f.blocks[b].term else { continue };
        let (x, default) = (*x, *default);
        let Some(ty) = f.ty(x).filter(|t| t.is_int() && t.bytes() <= 8) else { continue };
        if cases.len() <= LINEAR {
            continue;
        }
        // The first of the cases of one value is the one taken, and a case
        // with bits above the type is never.
        let mut cases: Vec<(u64, Block)> = cases.iter().copied().filter(|c| c.0 & !ty.mask() == 0).collect();
        cases.sort_by_key(|c| c.0);
        cases.dedup_by_key(|c| c.0);
        let groups = groups(&cases, tables);
        let b = Block(b as u32);
        let before = f.block(b).term.successors();
        let mut added = vec![b];
        search(f, b, (x, ty), &groups, default, &mut added);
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

/// The cases as groups in the order of their values: those a table is made
/// for, and up to [`LINEAR`] others compared one after the other.
fn groups(cases: &[(u64, Block)], tables: bool) -> Vec<&[(u64, Block)]> {
    let mut groups: Vec<&[(u64, Block)]> = vec![];
    // Where the cases of no table yet start.
    let mut others = 0;
    let mut i = 0;
    let flush = |groups: &mut Vec<_>, from: usize, to: usize| {
        groups.extend(cases[from..to].chunks(LINEAR));
    };
    while tables && i < cases.len() {
        // The longest run from `i` a table is made for.
        let left = (cases.len() - i) as u64;
        let near = cases[i..].partition_point(|c| c.0 - cases[i].0 < SPARSE * left);
        match (i + MIN_TABLE..=i + near).rev().find(|&end| dense(&cases[i..end])) {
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
        let cases = groups.first().map(|g| g.to_vec()).unwrap_or_default();
        f.blocks[b.index()].term = Term::Switch(x.0, cases, default);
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

    fn check(ty: &str, cases: &[u64], tables: bool) -> Function {
        let before = module(ty, cases);
        let mut after = before.clone();
        split(&mut after.functions[0], tables);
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
                assert!(cases.len() <= LINEAR || tables && table(cases, *default).is_some());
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
        for tables in [false, true] {
            for ty in ["i32", "i64"] {
                for cases in [&all[..], &scattered, &mixed, &[3, 1, 2], &all[..5], &[]] {
                    check(ty, cases, tables);
                }
            }
            check("i64", &(0..20).map(|k| u64::MAX - k * k).collect::<Vec<_>>(), tables);
        }
        // One table, without a comparison before it.
        let f = check("i32", &all, true);
        assert!(matches!(&f.blocks[0].term, Term::Switch(_, c, _) if c.len() == 100));
        // The letters of both cases are close enough for one table.
        let f = check("i32", &mixed, true);
        let tables = f.blocks.iter().filter(|b| matches!(&b.term, Term::Switch(_, c, _) if c.len() > LINEAR));
        assert_eq!(tables.count(), 1);
    }

    #[test]
    fn a_table_has_the_default_block_in_its_holes() {
        let b = Block;
        let cases = [(5, b(1)), (6, b(2)), (9, b(1)), (10, b(3)), (11, b(4))];
        let t = table(&cases, b(7)).unwrap();
        assert_eq!((t.low, t.blocks), (5, vec![b(1), b(2), b(7), b(7), b(1), b(3), b(4)]));
        let t = table(&[(1, b(1)), (2, b(2)), (3, b(1)), (4, b(3)), (5, b(4))], b(7)).unwrap();
        assert_eq!((t.low, t.blocks), (0, vec![b(7), b(1), b(2), b(1), b(3), b(4)]));
        assert!(table(&cases[..4], b(7)).is_none(), "too few");
        assert!(table(&[(0, b(1)), (1, b(1)), (2, b(1)), (3, b(1)), (100, b(1))], b(7)).is_none(), "too far");
        assert!(table(&[(1, b(1)), (0, b(1)), (2, b(1)), (3, b(1)), (4, b(1))], b(7)).is_none(), "out of order");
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
