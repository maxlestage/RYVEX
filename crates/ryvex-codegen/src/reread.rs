//! Loads read again by the operations that read their value.
//!
//! An operation of two addresses (`subsd d, s` of SSE) writes its first
//! operand: a value still read after it is copied first (`movaps d, x`,
//! then `subsd d, y`). When that value is a load of another block, such as
//! one that loop-invariant code motion took out of a loop, and nothing on
//! the way from the load to the operation may write its bytes, the
//! operation may read them again instead: `movsd d, [mem]` in place of the
//! copy, or `subsd d, [mem]` for its second operand. Where the value is
//! read, the code is as long; where the load was, there is nothing (the
//! inner loop of an n-body simulation reads `b->x`, `b->y`, `b->z` and
//! `b->mass`, loaded by the outer one: four loads fewer at each turn of
//! the outer loop, and four registers free in the inner one).
//!
//! The backend says which reads cost nothing more from memory ([`loads`]);
//! this module finds the loads all of whose reads are such and see the
//! bytes the load saw:
//!
//! - the load carries a [`ryvex_ir::TypeTag`]: a plain access of C, which
//!   another thread may not change while the function runs (that would be
//!   a data race), and not a volatile one, which is made exactly as
//!   often as the program says;
//! - on every path from the load to a read of it that does not run the
//!   load again, no store may touch its bytes (one at the same address, at
//!   bytes that do not meet, or to another member of the same structure,
//!   may; one of another type may not: it may give the memory that the load
//!   read a new type, [`ryvex_ir::TypeTag::other_member`]), and there is no
//!   call, system call or instruction of the stack;
//! - its address is read in the block of each of its reads, by another
//!   instruction than a phi: its register is live there, no register more
//!   is taken; or the backend reads it without a register (the address of
//!   a symbol or of a slot, in the memory operand of i686: `[sym + off]`).
//!
//! Each read is in another block than the load (the backend folds a load
//! of its own block already), and none is a mark for a debugger, which
//! wants the value in a register.

use ryvex_ir::analysis::{BlockLists, Cfg};
use ryvex_ir::{Block, Function, Inst, Value};
use std::collections::HashMap;

/// The loads of `f` that the instructions reading them read again from
/// memory, by index. `free(u, x)`: whether the instruction `u` reads the
/// load `x` from memory with no more code than from a register;
/// `known(a)`: whether a memory operand reads the address `a` without a
/// register, wherever it is.
///
/// The ways from each load to its reads are walked, in the order of the
/// blocks, until the blocks and instructions looked at reach 64 times the
/// size of the function (`BUDGET`): the loads after stay where they are.
pub fn loads(f: &Function, cfg: &Cfg, free: &dyn Fn(Value, Value) -> bool, known: &dyn Fn(Value) -> bool) -> Vec<bool> {
    let mut out = vec![false; f.insts.len()];
    let reachable = |b: Block| cfg.order[b.index()] != usize::MAX;
    let blocks = || (0..f.blocks.len() as u32).map(Block).filter(|&b| reachable(b));
    // The loads that may be read again, in the order of the blocks, each
    // with its block, its place there, and the instructions that read it.
    let mut found: Vec<(Value, Block, usize, Vec<Value>)> = vec![];
    let mut number: HashMap<Value, usize> = HashMap::new();
    for b in blocks() {
        for (k, &v) in f.block(b).insts.iter().enumerate() {
            if matches!(f.inst(v), Inst::Load(..)) && !f.tag(v).is_none() {
                number.insert(v, found.len());
                found.push((v, b, k, vec![]));
            }
        }
    }
    if found.is_empty() {
        return out;
    }
    // The block of each instruction, and its place there.
    let mut place: Vec<Option<(Block, usize)>> = vec![None; f.insts.len()];
    // Whether a terminator reads the value: it stays in a register.
    let mut kept = vec![false; found.len()];
    for b in blocks() {
        let data = f.block(b);
        for (k, &v) in data.insts.iter().enumerate() {
            place[v.index()] = Some((b, k));
            f.inst(v).for_each_arg(|x| {
                if let Some(&i) = number.get(&x) {
                    found[i].3.push(v);
                }
            });
        }
        if let Some(i) = data.term.arg().and_then(|x| number.get(&x)) {
            kept[*i] = true;
        }
    }
    let mut work = 0usize;
    let budget = BUDGET * (f.insts.len() + f.blocks.len());
    for ((x, d, k, readers), kept) in found.into_iter().zip(kept) {
        if kept || readers.is_empty() {
            continue;
        }
        let Inst::Load(at, _) = *f.inst(x) else { unreachable!("a load") };
        // Whether the address is read in a block, by an instruction or by
        // its terminator (a phi reads it at the end of a predecessor).
        let address_read = |b: Block| {
            let data = f.block(b);
            data.term.arg() == Some(at)
                || data.insts.iter().any(|&y| {
                    let mut hit = false;
                    if !matches!(f.inst(y), Inst::Debug(..) | Inst::Phi(_)) {
                        f.inst(y).for_each_arg(|z| hit |= z == at);
                    }
                    hit
                })
        };
        // The blocks of the reads, each with the place of the last read
        // there.
        let mut reads: Vec<(Block, usize)> = vec![];
        let cheap = readers.iter().all(|&u| {
            let Some((b, j)) = place[u.index()] else { return false };
            if b == d || f.inst(u).is_debug() || !free(u, x) {
                return false;
            }
            match reads.iter_mut().find(|r| r.0 == b) {
                Some(r) => r.1 = r.1.max(j),
                None => reads.push((b, j)),
            }
            true
        });
        if !cheap || !(known(at) || reads.iter().all(|&(b, _)| address_read(b))) {
            continue;
        }
        if work > budget {
            break;
        }
        // The blocks reached from the load without running it again.
        let after = reach(&cfg.succs, &cfg.succs[d.index()], d, &mut work);
        out[x.index()] = reads.into_iter().all(|read| unchanged(f, cfg, x, (d, k), read, &after, &mut work));
    }
    out
}

/// How many times the size of a function [`loads`] may look at blocks and
/// instructions.
const BUDGET: usize = 64;

/// Whether nothing may write the bytes of the load `x`, at `load` (its
/// block and its place there), on a path to the instruction at `read`, in
/// another block, that does not run the load again. `after`: the blocks
/// reached from the load that way. `work` counts the blocks and the
/// instructions looked at.
fn unchanged(
    f: &Function,
    cfg: &Cfg,
    x: Value,
    load: (Block, usize),
    read: (Block, usize),
    after: &[bool],
    work: &mut usize,
) -> bool {
    let (d, k) = load;
    let (b, j) = read;
    // The blocks that reach the read without going through the load.
    let before = reach(&cfg.preds, &[b], d, work);
    // The block of the read runs whole before it when a path from it comes
    // back to it.
    let around = reach(&cfg.succs, &cfg.succs[b.index()], d, work)[b.index()];
    let mut writes = |insts: &[Value]| {
        *work += insts.len();
        insts.iter().any(|&y| may_write(f, y, x))
    };
    if writes(&f.block(d).insts[k + 1..]) {
        return false;
    }
    let read_block = &f.block(b).insts;
    if writes(if around { read_block } else { &read_block[..j] }) {
        return false;
    }
    (0..f.blocks.len()).filter(|&i| i != b.index() && after[i] && before[i]).all(|i| !writes(&f.blocks[i].insts))
}

/// The blocks reached from `from` along `edges` (the successors, or the
/// predecessors), `from` included, without going through `avoid`. `work`
/// counts the blocks.
fn reach(edges: &BlockLists, from: &[Block], avoid: Block, work: &mut usize) -> Vec<bool> {
    *work += edges.len();
    let mut seen = vec![false; edges.len()];
    let mut todo: Vec<Block> = from.iter().copied().filter(|&b| b != avoid).collect();
    while let Some(b) = todo.pop() {
        if std::mem::replace(&mut seen[b.index()], true) {
            continue;
        }
        todo.extend(edges[b.index()].iter().copied().filter(|&s| s != avoid && !seen[s.index()]));
    }
    seen
}

/// Whether the instruction `y` may write a byte that the load `x` reads: a
/// store that may touch them, or a call, a system call or an instruction
/// of the stack.
fn may_write(f: &Function, y: Value, x: Value) -> bool {
    let Inst::Load(at, off) = *f.inst(x) else { unreachable!("a load") };
    let size = f.ty(x).map_or(0, |t| t.bytes()) as i64;
    match *f.inst(y) {
        Inst::Store(z, a, o) => {
            let Some(bytes) = f.ty(z).map(|t| t.bytes() as i64) else { return true };
            let apart = a == at && (o as i64 + bytes <= off as i64 || off as i64 + size <= o as i64);
            !apart && !f.tag(y).other_member(f.tag(x))
        }
        Inst::Asm(ref asm) if asm.is_hint() => false,
        ref inst => inst.has_side_effects() && !matches!(inst, Inst::Debug(..) | Inst::RetExtra(..)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{BinOp, parse, verify};

    /// The loads that operations of floats read again, all of whose reads
    /// are such operations.
    fn again(text: &str) -> Vec<u32> {
        again_known(text, &|_| false)
    }

    /// The same, where the backend reads the addresses `known` says
    /// without a register.
    fn again_known(text: &str, known: &dyn Fn(Value) -> bool) -> Vec<u32> {
        let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{m}"));
        let f = &m.functions[0];
        let cfg = Cfg::new(f);
        let free = |u: Value, _: Value| {
            matches!(f.inst(u), Inst::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, ..))
        };
        let out = loads(f, &cfg, &free, known);
        (0..out.len() as u32).filter(|&i| out[i as usize]).collect()
    }

    /// The shape of an n-body simulation: `b->x` and `b->m`, out of the
    /// inner loop, which writes `b->v` and `c->v`; the loop after it writes
    /// `b->x`, but runs the load again before the next inner loop. `x`,
    /// `v` and `m` are at 0, 8 and 16.
    const NBODY: &str = "export fn @f(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 24
  jump b1
b1:
  v5:i64 = phi [b0: v2], [b3: v15]
  v6:i64 = mul v5, v4
  v7:ptr = bitcast v6
  v8:ptr = add v0, v7
  v9:f64 = load v8 typed f64 in 1 at 0 to 8
  v20:f64 = load v8+16 typed f64 in 1 at 16 to 24
  jump b2
b2:
  v11:i64 = phi [b1: v5], [b2: v19]
  v12:i64 = mul v11, v4
  v13:ptr = bitcast v12
  v14:ptr = add v0, v13
  v16:f64 = load v14 typed f64 in 1 at 0 to 8
  v17:f64 = fsub v9, v16
  v21:f64 = fmul v17, v20
  v10:f64 = load v8+8 typed f64 in 1 at 8 to 16
  v22:f64 = fadd v10, v21
  store v22, v8+8 typed f64 in 1 at 8 to 16
  store v22, v14+8 typed f64 in 1 at 8 to 16
  v19:i64 = add v11, v3
  v18:i8 = icmp slt v19, v1
  br v18, b2, b3
b3:
  v23:f64 = load v8+8 typed f64 in 1 at 8 to 16
  store v23, v8 typed f64 in 1 at 0 to 8
  v15:i64 = add v5, v3
  v24:i8 = icmp slt v15, v1
  br v24, b1, b4
b4:
  ret
}
";

    #[test]
    fn loads_out_of_a_loop_are_read_again_in_it() {
        assert_eq!(again(NBODY), vec![9, 20]);
    }

    /// A store in the inner loop to bytes the load reads (a tag that may
    /// alias it, at another address): that load stays.
    #[test]
    fn a_store_that_may_touch_the_bytes_keeps_the_load() {
        let text =
            NBODY.replace("store v22, v14+8 typed f64 in 1 at 8 to 16", "store v22, v14 typed f64 in 1 at 0 to 8");
        assert_eq!(again(&text), vec![20]);
    }

    /// A store in the inner loop of another type at another address: it may
    /// give the memory the load read a new type, after the load. One to
    /// another member of the structure is apart whatever its type.
    #[test]
    fn a_store_of_another_type_keeps_the_load() {
        let store = |tag: &str| {
            again(&NBODY.replace("store v22, v14+8 typed f64 in 1 at 8 to 16", &format!("store v11, v14 typed {tag}")))
        };
        assert_eq!(store("i64"), Vec::<u32>::new());
        assert_eq!(store("i64 in 2 at 0 to 8"), Vec::<u32>::new());
        assert_eq!(store("i64 in 1 at 8 to 16"), vec![9, 20]);
    }

    /// A call in the loop, a load without a tag, an address the loop does
    /// not read: the load stays.
    #[test]
    fn calls_untyped_loads_and_dead_addresses_keep_the_load() {
        let call = NBODY.replace("  v19:i64 = add v11, v3\n", "  call @g()\n  v19:i64 = add v11, v3\n")
            + "fn @g() {\nb0:\n  ret\n}\n";
        assert_eq!(again(&call), Vec::<u32>::new());
        let untyped = NBODY.replace("v20:f64 = load v8+16 typed f64 in 1 at 16 to 24", "v20:f64 = load v8+16");
        assert_eq!(again(&untyped), vec![9]);
        let dead = NBODY
            .replace("v10:f64 = load v8+8 typed f64 in 1 at 8 to 16", "v10:f64 = load v14+8 typed f64 in 1 at 8 to 16")
            .replace("store v22, v8+8 typed f64 in 1 at 8 to 16", "store v22, v14+8 typed f64 in 1 at 8 to 16");
        assert_eq!(again(&dead), Vec::<u32>::new());
    }

    /// An address the loop does not read, which the backend reads without a
    /// register (that of a symbol on i686, `[sym + off]`): the loads are
    /// read again.
    #[test]
    fn addresses_read_without_a_register_need_not_be_live() {
        let dead = NBODY
            .replace("v10:f64 = load v8+8 typed f64 in 1 at 8 to 16", "v10:f64 = load v14+8 typed f64 in 1 at 8 to 16")
            .replace("store v22, v8+8 typed f64 in 1 at 8 to 16", "store v22, v14+8 typed f64 in 1 at 8 to 16");
        assert_eq!(again_known(&dead, &|a| a == Value(8)), vec![9, 20]);
        assert_eq!(again_known(&dead, &|a| a == Value(14)), Vec::<u32>::new());
    }

    /// A store to the same bytes at the same address in the inner loop.
    #[test]
    fn a_store_to_the_same_bytes_keeps_the_load() {
        let text =
            NBODY.replace("store v22, v8+8 typed f64 in 1 at 8 to 16", "store v22, v8+16 typed f64 in 1 at 16 to 24");
        assert_eq!(again(&text), vec![9]);
    }
}
