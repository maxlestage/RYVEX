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

/// Refuses a function whose parameters, results or calls carry vectors of
/// the IR, for a convention that passes them by address (Windows).
pub fn refuse_vector_arguments(f: &Function, target: &str) -> crate::Result<()> {
    let call = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| match f.inst(v) {
        Inst::Call(_, args, _) | Inst::CallInd(_, args, _) | Inst::SwiftCall(_, args, _) => {
            f.ty(v).is_some_and(ryvex_ir::Type::is_vector) || args.iter().any(|&a| f.value_type(a).is_vector())
        }
        Inst::Result(..) => f.ty(v).is_some_and(ryvex_ir::Type::is_vector),
        _ => false,
    });
    if call || f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_vector()) {
        return Err(crate::Error(format!(
            "@{}: a vector of the IR as a parameter, a result or an argument is not compiled for {target}",
            f.name
        )));
    }
    Ok(())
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
