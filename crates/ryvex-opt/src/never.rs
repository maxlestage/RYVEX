//! Functions that never return.
//!
//! A function of the module none of whose blocks that are reached returns
//! or goes on unwinding ends the program, or runs for ever: the code after
//! a call of it is never reached. The call becomes the last instruction of
//! its block, which then ends in [`Term::Trap`], and what it alone led to
//! goes. GCC and clang find these functions too: the kernel of Linux has
//! its objects checked for it.

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Callee, Function, Inst, Module, Term, Value};
use std::collections::HashSet;

/// The symbol a call names, and no other instruction.
fn callee(inst: &Inst) -> Option<&str> {
    match inst {
        Inst::Call(s, ..) | Inst::CallAs(_, Callee::Symbol(s), ..) => Some(s),
        _ => None,
    }
}

/// Where a block has a call of one of the functions `known`, which is not
/// the call that the block ends with ([`Term::Invoke`]).
fn stop(f: &Function, insts: &[Value], term: &Term, known: &HashSet<String>) -> Option<usize> {
    let at = insts.iter().position(|&v| callee(f.inst(v)).is_some_and(|c| known.contains(c)))?;
    let last = insts[at + 1..].iter().all(|&v| matches!(f.inst(v), Inst::Result(..)));
    (!last || !matches!(term, Term::Invoke(..))).then_some(at)
}

/// Whether a function never returns nor unwinds. (What the optimizer left
/// has no block that nothing reaches; before it, only a block that ends in
/// a trap is worth looking for one.)
fn never(f: &Function) -> bool {
    if f.blocks.is_empty() || !f.linkage.is_final() || f.funclet.is_some() || f.funclets.is_some() {
        return false;
    }
    let leaves = |t: &Term| matches!(t, Term::Ret(_) | Term::Resume(_));
    if !f.blocks.iter().any(|b| leaves(&b.term)) {
        return true;
    }
    if !f.blocks.iter().any(|b| b.term == Term::Trap) {
        return false;
    }
    let cfg = Cfg::new(f);
    !cfg.rpo.iter().any(|&b| leaves(&f.block(b).term))
}

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let mut known: HashSet<String> = HashSet::new();
    let mut changed = false;
    loop {
        // Those a call of which ended a block may not return either now.
        let more: Vec<String> =
            m.functions.iter().filter(|f| !known.contains(&f.name) && never(f)).map(|f| f.name.clone()).collect();
        if more.is_empty() {
            return changed;
        }
        known.extend(more);
        let mut cut = false;
        for f in m.functions.iter_mut().filter(|f| !crate::left_alone(f)) {
            let stops: Vec<(usize, usize)> = (0..f.blocks.len())
                .filter_map(|b| Some((b, stop(f, &f.blocks[b].insts, &f.blocks[b].term, &known)?)))
                .filter(|&(b, at)| f.blocks[b].term != Term::Trap || f.blocks[b].insts.len() > at + 1)
                .collect();
            for &(b, at) in &stops {
                f.blocks[b].insts.truncate(at + 1);
                f.blocks[b].term = Term::Trap;
            }
            if !stops.is_empty() {
                crate::simplify_cfg::remove_unreachable(f);
                cut = true;
            }
        }
        changed |= cut;
        if !cut {
            return changed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    /// What follows the calls of a function that ends the program, of one
    /// that calls it on every path and of one that turns for ever goes;
    /// not after one that may return, or that another module may replace.
    #[test]
    fn what_follows_the_calls() {
        let text = "
            fn @stop(i32) { b0: v0:i32 = param 0 call @exit(v0) trap }
            fn @through(i32) -> i32 {
            b0:
              v0:i32 = param 0
              br v0, b1, b2
            b1:
              call @stop(v0)
              jump b2
            b2:
              call @turns()
              ret v0
            }
            fn @turns() { b0: jump b1 b1: call @work() jump b1 }
            fn @may(i32) -> i32 { b0: v0:i32 = param 0 br v0, b1, b2 b1: call @stop(v0) ret v0 b2: ret v0 }
            weak fn @weak() { b0: trap }
            export fn @main(i32) -> i32 {
            b0:
              v0:i32 = param 0
              v1:i32 = call @may(v0)
              call @weak()
              br v1, b1, b2
            b1:
              v4:i32 = call @through(v1)
              v5:i32 = add v4, v1
              jump b2
            b2:
              v6:i32 = phi [b0: v0], [b1: v5]
              ret v6
            }";
        let mut m = parse::module(text).unwrap();
        assert!(run(&mut m) && !run(&mut m));
        verify::module(&m).unwrap();
        let after = m.to_string();
        let ends = |name: &str| m.function(name).unwrap().blocks.iter().filter(|b| b.term == Term::Trap).count();
        assert_eq!(["stop", "through", "turns", "may", "main"].map(ends), [1, 2, 0, 1, 1], "{after}");
        let main = m.function("main").unwrap();
        assert!(main.blocks.iter().any(|b| matches!(b.term, Term::Ret(_))), "{after}");
        assert!(!main.to_string().contains("add"), "{after}");
        assert!(!m.function("through").unwrap().blocks.iter().any(|b| matches!(b.term, Term::Ret(_))), "{after}");
    }
}
