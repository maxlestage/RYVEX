//! Preparing a function of the IR for instruction selection.
//!
//! Phis become copies at the end of predecessors. For that, an edge from a
//! block with several successors to a block with phis is split by a new block
//! that holds the copies, but for the edge back to the head of a loop when
//! its copies may be made before the branch of the block it leaves (see
//! [`latch_copies`]): the loop then branches back to its head itself, with no
//! block that only jumps. Blocks are laid out in reverse postorder, without
//! the unreachable ones.

use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, Function, Inst, Term, Value};

/// Whether the copies of an edge back to the head of a loop are made
/// before the branch that takes it ([`latch_copies`]). They are not: the
/// backends compute some values where they are read (a truncation that
/// shares the register of its operand, an address folded into the access
/// of another block, a comparison made again at each branch), and such a
/// value read after the loop read the phi of the head once the copies had
/// given it the value of the next turn. The rule stays for its tests,
/// until it knows what each backend reads after the loop.
pub const LATCH_COPIES: bool = false;

pub struct Prepared {
    pub func: Function,
    pub cfg: Cfg,
    /// The blocks in the order of the code.
    pub order: Vec<Block>,
    /// How many times each value is read.
    pub uses: Vec<u32>,
    /// For each block that ends in a branch, the successor whose phis it
    /// copies before that branch, if one does (see [`latch_copies`]): the
    /// copies of [`Prepared::phi_moves`], made as those of a jump are.
    pub latch: Vec<Option<Block>>,
    /// The phis whose copies are made, until the end of the block being
    /// lowered: none may be read any more ([`Prepared::read`]).
    written: std::cell::RefCell<Vec<Value>>,
}

impl Prepared {
    pub fn new(f: &Function) -> Prepared {
        let mut func = f.clone();
        let latch = if LATCH_COPIES { latch_copies(&func) } else { vec![None; func.blocks.len()] };
        split_phi_edges(&mut func, &latch);
        let mut latch = latch;
        latch.resize(func.blocks.len(), None);
        let cfg = Cfg::new(&func);
        let order = cfg.rpo.clone();
        let uses = func.use_counts();
        Prepared { func, cfg, order, uses, latch, written: Default::default() }
    }

    /// Says that the copies of the phis of `to` on the edge from `b` are
    /// made: what ends `b` reads none of these phis.
    pub fn copied(&self, b: Block, to: Block) {
        self.written.replace(self.phi_moves(b, to).into_iter().map(|(phi, _)| phi).collect());
    }

    /// Says that a block is lowered: the phis may be read again.
    pub fn block_done(&self) {
        self.written.borrow_mut().clear();
    }

    /// Checks that `v`, which a backend reads or writes, is not a phi
    /// already copied over: the code would read the value of the next turn
    /// of a loop. No code is better than wrong code.
    pub fn read(&self, v: Value) {
        let written = self.written.borrow().contains(&v);
        assert!(!written, "{}: v{} is read after the copies of its loop", self.func.name, v.0);
    }

    /// The copies an edge implies: for each phi of `to`, (phi, value from `from`).
    pub fn phi_moves(&self, from: Block, to: Block) -> Vec<(Value, Value)> {
        let f = &self.func;
        f.block(to)
            .insts
            .iter()
            .map_while(|&v| match f.inst(v) {
                Inst::Phi(incoming) => Some((v, incoming.iter().find(|x| x.0 == from).map(|x| x.1))),
                _ => None,
            })
            .filter_map(|(v, x)| x.map(|x| (v, x)))
            .collect()
    }

    /// The block laid out after `b`, if any.
    pub fn next_block(&self, b: Block) -> Option<Block> {
        let i = self.cfg.order[b.index()];
        self.order.get(i + 1).copied()
    }
}

/// The function without vectors, for a backend that has no vector
/// registers: each vector value becomes its lanes and each operation on
/// vectors one operation per lane ([`ryvex_ir::vector::scalarize`]). A
/// function without vectors is given back as it is; one that takes, gives
/// or passes a vector to a call is refused.
pub fn without_vectors(f: &Function) -> crate::Result<std::borrow::Cow<'_, Function>> {
    if !ryvex_ir::vector::has_vectors(f) {
        return Ok(std::borrow::Cow::Borrowed(f));
    }
    ryvex_ir::vector::scalarize(f).map(std::borrow::Cow::Owned).map_err(|e| crate::Error(e.message))
}

/// The function without vectors of 32 bytes, for a backend whose vector
/// registers have 16 (or a build without AVX on x86-64): each becomes its
/// two halves ([`ryvex_ir::vector::split`]). A function without them is
/// given back as it is; one that takes, gives or passes one to a call is
/// refused.
pub fn split_wide<'a>(f: &'a Function, target: &str) -> crate::Result<std::borrow::Cow<'a, Function>> {
    if !ryvex_ir::vector::has_wide(f) {
        return Ok(std::borrow::Cow::Borrowed(f));
    }
    ryvex_ir::vector::split(f, target).map(std::borrow::Cow::Owned).map_err(|e| crate::Error(e.message))
}

/// For a backend with vector registers: the operations on vectors for
/// which `native` is false made lane by lane ([`ryvex_ir::vector::expand`]).
/// The values of the function keep their numbers.
pub fn expand_vectors<'a>(
    f: &'a Function,
    native: &dyn Fn(&Function, &Inst, ryvex_ir::Type) -> bool,
) -> std::borrow::Cow<'a, Function> {
    if !ryvex_ir::vector::has_vectors(f) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    if ryvex_ir::vector::expand(&mut g, native) { std::borrow::Cow::Owned(g) } else { std::borrow::Cow::Borrowed(f) }
}

/// The function with the vectors of the IR it receives and passes as the
/// Microsoft convention of x86-64 passes an `__m128` (its default one, not
/// `__vectorcall`): by the address of a copy aligned to 16 bytes, which
/// the caller makes, in the position of the vector, named or variable. A
/// vector parameter becomes that address, which the vector is read from;
/// each vector argument of a call is written to a slot of the frame (the
/// n-th vector of every call to the n-th slot, which the call alone reads),
/// and the call is given its address. A vector result is left to the
/// backend, which returns it whole in xmm0. A function that passes no
/// vector is given back as it is; the values of the others keep their
/// numbers.
pub fn vectors_by_reference(f: &Function) -> std::borrow::Cow<'_, Function> {
    let vector = |v: &Value| f.value_type(*v).is_vector();
    let passes = |i: &Inst| match i {
        Inst::Call(_, args, _) | Inst::CallInd(_, args, _) | Inst::SwiftCall(_, args, _) => args.iter().any(vector),
        _ => false,
    };
    let calls = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| passes(f.inst(v)));
    if !calls && !f.params.iter().any(|t| t.is_vector()) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    let entry = g.entry().index();
    // The parameters: an address, then the vector read from it.
    let mut insts = vec![];
    for v in std::mem::take(&mut g.blocks[entry].insts) {
        if let Inst::Param(i) = *g.inst(v)
            && g.value_type(v).is_vector()
        {
            let p = g.add_inst(Inst::Param(i), Some(ryvex_ir::Type::Ptr));
            *g.inst_mut(v) = Inst::Load(p, 0);
            insts.push(p);
        }
        insts.push(v);
    }
    g.blocks[entry].insts = insts;
    for t in &mut g.params {
        if t.is_vector() {
            *t = ryvex_ir::Type::Ptr;
        }
    }
    // The arguments: each vector written to its slot before the call.
    let mut slots: Vec<Value> = vec![];
    for b in 0..g.blocks.len() {
        let mut insts = vec![];
        for v in std::mem::take(&mut g.blocks[b].insts) {
            let mut args = match g.inst(v) {
                Inst::Call(_, args, _) | Inst::CallInd(_, args, _) | Inst::SwiftCall(_, args, _) => args.clone(),
                _ => vec![],
            };
            let mut n = 0;
            for a in &mut args {
                if !g.value_type(*a).is_vector() {
                    continue;
                }
                if n == slots.len() {
                    slots.push(g.add_inst(Inst::Slot { size: 16, align: 16 }, Some(ryvex_ir::Type::Ptr)));
                }
                insts.push(g.add_inst(Inst::Store(*a, slots[n], 0), None));
                *a = slots[n];
                n += 1;
            }
            if n > 0 {
                match g.inst_mut(v) {
                    Inst::Call(_, list, _) | Inst::CallInd(_, list, _) | Inst::SwiftCall(_, list, _) => *list = args,
                    _ => unreachable!("a call"),
                }
            }
            insts.push(v);
        }
        g.blocks[b].insts = insts;
    }
    // The slots after the parameters.
    let at = g.blocks[entry].insts.iter().take_while(|&&v| matches!(g.inst(v), Inst::Param(_))).count();
    g.blocks[entry].insts.splice(at..at, slots);
    std::borrow::Cow::Owned(g)
}

/// Refuses a function that moves its stack pointer while it runs
/// ([`Function::uses_dynamic_stack`]: `alloca`, `stacksave`,
/// `stackrestore`), for a backend that does not compile those.
pub fn refuse_dynamic_stack(f: &Function, target: &str) -> crate::Result<()> {
    if f.uses_dynamic_stack() {
        return Err(crate::Error(format!(
            "@{}: memory of the stack of a size known when the program runs (alloca, variable length arrays) \
             is not compiled for {target}",
            f.name
        )));
    }
    Ok(())
}

/// Refuses a function that writes more bytes below its arguments on the
/// stack ([`Function::stack_args`]) than the target has there: `room`
/// bytes, none for a target whose return address or register save area
/// is right below them.
pub fn refuse_stack_args(f: &Function, target: &str, room: u32) -> crate::Result<()> {
    match f.stack_args() {
        Some(n) if n > room => Err(crate::Error(format!(
            "@{}: stackargs {n}: {target} has {room} bytes below the arguments on the stack",
            f.name
        ))),
        _ => Ok(()),
    }
}

/// The edges back to the head of a loop whose copies are made before the
/// branch that ends the block they leave, rather than on a block of their
/// own: by block, the head it goes back to. Such an edge `b -> s` leaves a
/// branch on a value (`br c, s, t`), and
///
/// - `s` dominates `b`: the copies are made at each turn anyway, and once
///   more on the way out;
/// - no phi of `s` is live where `t` starts: the copies write them before
///   the branch, on both of its ways;
/// - no phi of `s` is read by the branch, nor by what the backends compute
///   at the branch ([`read_at_branch`]): those would read the values of the
///   next turn;
/// - each phi of `s` receives a value computed in the loop, not a constant,
///   a value from before the loop, another phi of `s` or a phi that takes
///   the value of another phi of `s` and never its own, nor one computed
///   before the last read of its phi in its block: one whose register the
///   phi may take, so that the copy, made on the way out too, is likely to
///   come to nothing.
///
/// The copies of the loop then come to nothing once the allocator gives the
/// values it carries the registers of its phis (see the webs of
/// [`crate::regalloc`]), and no block that only jumps is left on its way.
pub fn latch_copies(f: &Function) -> Vec<Option<Block>> {
    let n = f.blocks.len();
    let mut latch = vec![None; n];
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut live: Option<Vec<Vec<Value>>> = None;
    let mut pos: Option<Vec<Option<(Block, usize)>>> = None;
    let phis = |s: Block| -> Vec<Value> {
        f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect()
    };
    for b in 0..n {
        let b = Block(b as u32);
        let Term::Br(c, x, y) = f.block(b).term else { continue };
        if x == y || !cfg.reachable(b) {
            continue;
        }
        for (s, t) in [(x, y), (y, x)] {
            let ps = phis(s);
            if ps.is_empty() || !dom.dominates(s, b) {
                continue;
            }
            let read = read_at_branch(f, c);
            // Nor by the copies of the phis of `t` on the edge from `b`,
            // made after the branch.
            let after = phis(t).into_iter().any(|p| match f.inst(p) {
                Inst::Phi(incoming) => incoming.iter().any(|&(from, v)| from == b && ps.contains(&v)),
                _ => false,
            });
            if after || read.iter().any(|v| ps.contains(v)) {
                continue;
            }
            // Each phi receives a value computed in the loop, which may take
            // its register: not a constant, nor one from before the loop, nor
            // another phi of the head (a rotation, whose copies stay).
            let pos = pos.get_or_insert_with(|| ryvex_ir::analysis::positions(f));
            let made_in_loop = |x: Value| {
                !ps.contains(&x)
                    && !matches!(f.inst(x), Inst::Iconst(_) | Inst::Fconst(_))
                    && pos.get(x.index()).copied().flatten().is_some_and(|(at, _)| dom.dominates(s, at))
            };
            // Nor a phi of the loop that takes, on some way, the value of
            // another phi of the head and never that of its own (two values
            // of the loop that trade places, whose copies stay, also on the
            // way out).
            let traded = |p: Value, x: Value| match f.inst(x) {
                Inst::Phi(incoming) => {
                    incoming.iter().any(|&(_, y)| y != p && ps.contains(&y)) && incoming.iter().all(|&(_, y)| y != p)
                }
                _ => false,
            };
            let received: Vec<(Value, Value)> = ps
                .iter()
                .filter_map(|&p| match f.inst(p) {
                    Inst::Phi(incoming) => incoming.iter().find(|x| x.0 == b).map(|x| (p, x.1)),
                    _ => None,
                })
                .collect();
            // Nor a value computed while its phi is still to be read in
            // that block (`i + 1` before the load of `a[i]`): both live at
            // once, the copy stays.
            let overlaps = |p: Value, x: Value| {
                let Some((at, k)) = pos.get(x.index()).copied().flatten() else { return false };
                let insts = &f.block(at).insts;
                insts[k + 1..].iter().any(|&y| {
                    let mut reads = false;
                    f.inst(y).for_each_arg(|a| reads |= a == p);
                    reads
                })
            };
            if !received.into_iter().all(|(p, x)| made_in_loop(x) && !traded(p, x) && !overlaps(p, x)) {
                continue;
            }
            let live = live.get_or_insert_with(|| ryvex_ir::analysis::live_in(f, &cfg));
            if live[t.index()].iter().any(|v| ps.contains(v)) {
                continue;
            }
            latch[b.index()] = Some(s);
            break;
        }
    }
    latch
}

/// The values a branch on `c` may read where it is written, `c` among them:
/// the comparison the backends compute there, or the `and` and the `or` of
/// comparisons (`ccmp`), with the bits, shifts, masks and extensions under
/// them; and a load such a comparison reads from memory itself (`cmp dword
/// [mem], imm`), with all its address is made of, which may be folded into
/// it. More than what one backend reads: a value too many only leaves the
/// copies on a block of their own.
fn read_at_branch(f: &Function, c: Value) -> Vec<Value> {
    let mut read = vec![];
    // Each value with whether it is part of an address.
    let mut work = vec![(c, false)];
    while let Some((v, address)) = work.pop() {
        if read.contains(&(v, address)) {
            continue;
        }
        read.push((v, address));
        let (under, address) = match f.inst(v) {
            Inst::Load(..) => (true, true),
            Inst::Phi(_) => (false, address),
            Inst::Icmp(..) | Inst::Fcmp(..) | Inst::Cast(..) | Inst::Copy(_) | Inst::Unary(..) => (true, address),
            Inst::Bin(op, ..) => {
                let bits = matches!(op, BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::LShr | BinOp::AShr);
                (bits || address, address)
            }
            _ => (false, address),
        };
        if under {
            f.inst(v).for_each_arg(|a| work.push((a, address)));
        }
    }
    read.into_iter().map(|(v, _)| v).collect()
}

/// Splits every edge from a block with several successors to a block with
/// phis, but those of `latch` (see [`latch_copies`]).
pub fn split_phi_edges(f: &mut Function, latch: &[Option<Block>]) {
    let n = f.blocks.len();
    for b in 0..n {
        let b = Block(b as u32);
        let succs = f.block(b).term.successors();
        if succs.len() < 2 {
            continue;
        }
        let mut targets = succs.clone();
        targets.sort();
        targets.dedup();
        for s in targets {
            let has_phi = f.block(s).insts.first().is_some_and(|&v| matches!(f.inst(v), Inst::Phi(_)));
            if !has_phi || latch.get(b.index()).copied().flatten() == Some(s) {
                continue;
            }
            let mid = f.add_block();
            f.block_mut(mid).term = Term::Jump(s);
            f.block_mut(b).term.map_successors(|t| {
                if *t == s {
                    *t = mid
                }
            });
            let phis: Vec<Value> =
                f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect();
            for p in phis {
                if let Inst::Phi(incoming) = f.inst_mut(p) {
                    for x in incoming.iter_mut() {
                        if x.0 == b {
                            x.0 = mid;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    /// A loop of one block whose exit reads `exit`: the value of the next
    /// turn (`v6`), or the phi of the turn that ends (`v5`).
    fn rotated(exit: &str) -> Function {
        parse::function(&format!(
            "fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b1: v4]
  v5:i64 = phi [b0: v1], [b1: v6]
  v4:i64 = add v3, v2
  v6:i64 = add v5, v4
  v7:i8 = icmp slt v4, v0
  br v7, b1, b2
b2:
  ret {exit}
}}
"
        ))
        .expect("the function parses")
    }

    #[test]
    fn the_copies_of_a_loop_go_before_its_branch_back() {
        let f = rotated("v6");
        assert_eq!(latch_copies(&f)[1], Some(Block(1)));
        // The backends do not make them yet (`LATCH_COPIES`): the edge
        // back is split as every other.
        let p = Prepared::new(&f);
        assert_eq!(p.latch[1], None);
        assert_eq!(p.func.blocks.len(), f.blocks.len() + 1, "the edge back is split");
    }

    #[test]
    fn a_load_the_branch_compares_reads_its_address_there() {
        // `do { x = *p; p++; } while (x != 7)`: `cmp dword [p], 7` at the
        // branch, as x86-64 and i686 write it, would read `p + 1`.
        let f = |address: &str| {
            parse::function(&format!(
                "fn @f(ptr) -> ptr {{
b0:
  v0:ptr = param 0
  v1:i64 = iconst 4
  v2:i32 = iconst 7
  jump b1
b1:
  v3:ptr = phi [b0: v0], [b1: v6]
  v4:ptr = add v3, v1
  v5:i32 = load {address}
  v6:ptr = add v3, v1
  v7:i8 = icmp ne v5, v2
  br v7, b1, b2
b2:
  ret v6
}}
"
            ))
            .expect("the function parses")
        };
        assert_eq!(latch_copies(&f("v0"))[1], Some(Block(1)));
        for address in ["v3", "v4"] {
            assert_eq!(latch_copies(&f(address))[1], None, "{address}");
        }
    }

    #[test]
    fn a_row_of_comparisons_reads_all_its_operands() {
        // Four comparisons (`cmp` then three `ccmp`), the first of a sum
        // extended: the phi is six operations under the branch.
        let f = parse::function(
            "fn @f(i64, i8) -> i64 {
b0:
  v0:i64 = param 0
  v1:i8 = param 1
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b1: v4]
  v5:i8 = trunc v3
  v6:i32 = sext v5
  v7:i32 = sext v1
  v8:i8 = icmp ne v6, v7
  v4:i64 = add v3, v2
  v9:i8 = icmp ne v4, v0
  v10:i8 = and v8, v9
  v11:i8 = icmp slt v4, v2
  v12:i8 = and v10, v11
  v13:i8 = icmp sgt v4, v2
  v14:i8 = and v12, v13
  br v14, b1, b2
b2:
  ret v4
}
",
        )
        .expect("the function parses");
        assert_eq!(latch_copies(&f)[1], None);
    }

    #[test]
    #[should_panic(expected = "read after the copies")]
    fn a_phi_already_copied_is_not_read() {
        let p = Prepared::new(&rotated("v6"));
        // The block the edge back leaves: the loop itself, or the block
        // the edge is split by.
        let from = (1..p.func.blocks.len()).map(|b| Block(b as _)).find(|&b| !p.phi_moves(b, Block(1)).is_empty());
        p.copied(from.expect("an edge back"), Block(1));
        p.read(Value(4));
        p.read(Value(3));
    }

    #[test]
    fn a_phi_read_on_the_way_out_keeps_its_edge() {
        // The exit reads the phi: the copies before the branch would give
        // it the value of the next turn.
        let f = rotated("v5");
        assert_eq!(latch_copies(&f)[1], None);
        // A branch that reads a phi of the head through its comparison.
        let g = parse::function(
            "fn @g(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b1: v4]
  v4:i64 = add v3, v2
  v7:i8 = icmp slt v3, v0
  br v7, b1, b2
b2:
  ret v4
}
",
        )
        .expect("the function parses");
        assert_eq!(latch_copies(&g)[1], None);
    }
}
