//! Preparing a function of the IR for instruction selection.
//!
//! Phis become copies at the end of predecessors. For that, an edge from a
//! block with several successors to a block with phis is split by a new block
//! that holds the copies. Blocks are laid out in reverse postorder, without the
//! unreachable ones.

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, Function, Inst, Term, Value};

pub struct Prepared {
    pub func: Function,
    pub cfg: Cfg,
    /// The blocks in the order of the code.
    pub order: Vec<Block>,
    /// How many times each value is read.
    pub uses: Vec<u32>,
}

impl Prepared {
    pub fn new(f: &Function) -> Prepared {
        let mut func = f.clone();
        split_phi_edges(&mut func);
        let cfg = Cfg::new(&func);
        let order = cfg.rpo.clone();
        let uses = func.use_counts();
        Prepared { func, cfg, order, uses }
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

/// Splits every edge from a block with several successors to a block with phis.
pub fn split_phi_edges(f: &mut Function) {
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
            if !has_phi {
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
