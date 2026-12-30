//! Removal of the calls that do nothing.
//!
//! A function of the module that reads and writes no memory (an access of a
//! volatile object is a call of one that does, `volatile.load.i32`), calls nothing but such
//! functions, cannot stop the program and has no loop only computes what it
//! returns. A call of it whose results nothing reads is removed: the
//! inliner leaves some of them, those of functions marked `noinline` first
//! (`void noinline patch(int *from, int *to) { }`, whose arguments may be
//! symbols that no file defines, as the Linux kernel has it). GCC and clang
//! remove them too.

use crate::util::{division_may_trap, remove_marked};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Callee, Function, Inst, Module, Term};
use std::collections::{HashMap, HashSet};

/// The symbol a call names, and no other instruction.
fn callee(inst: &Inst) -> Option<&str> {
    match inst {
        Inst::Call(s, ..) | Inst::CallAs(_, Callee::Symbol(s), ..) => Some(s),
        _ => None,
    }
}

/// The functions a function calls when nothing else in it has an effect;
/// `None` when something has one, or when it may not end.
fn quiet(f: &Function) -> Option<Vec<&str>> {
    if f.blocks.is_empty() || !f.linkage.is_final() || f.name.starts_with("volatile.") {
        return None;
    }
    let cfg = Cfg::new(f);
    let mut place = vec![usize::MAX; f.blocks.len()];
    for (i, b) in cfg.rpo.iter().enumerate() {
        place[b.index()] = i;
    }
    let mut calls = vec![];
    for (i, &b) in cfg.rpo.iter().enumerate() {
        let block = f.block(b);
        if matches!(block.term, Term::Trap | Term::Unreachable | Term::Resume(_) | Term::Invoke(..)) {
            return None;
        }
        if block.term.successors().iter().any(|s| place[s.index()] <= i) {
            return None;
        }
        for &v in &block.insts {
            let inst = f.inst(v);
            match callee(inst) {
                Some(name) => calls.push(name),
                None if inst.is_debug() || matches!(inst, Inst::RetExtra(..)) => {}
                None if matches!(inst, Inst::Load(..)) => return None,
                None if inst.has_side_effects() || division_may_trap(f, inst) => return None,
                None => {}
            }
        }
    }
    Some(calls)
}

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let mut quiets: HashMap<&str, Vec<&str>> = HashMap::new();
    for f in &m.functions {
        if let Some(calls) = quiet(f) {
            quiets.insert(&f.name, calls);
        }
    }
    // Those that call one that is not are not either. Two that call each
    // other may do so for ever: a function is of the set once all it calls
    // are.
    let mut known: HashSet<&str> = HashSet::new();
    loop {
        let more: Vec<&str> = quiets
            .iter()
            .filter(|(name, calls)| !known.contains(*name) && calls.iter().all(|c| known.contains(c)))
            .map(|(name, _)| *name)
            .collect();
        if more.is_empty() {
            break;
        }
        known.extend(more);
    }
    if known.is_empty() {
        return false;
    }
    let known: HashSet<String> = known.into_iter().map(String::from).collect();
    let mut changed = false;
    for f in &mut m.functions {
        changed |= remove(f, &known);
    }
    changed
}

/// Removes the calls of the functions `known` whose results are not read.
fn remove(f: &mut Function, known: &HashSet<String>) -> bool {
    let mut dead = vec![false; f.insts.len()];
    let mut any = false;
    for b in &f.blocks {
        for (i, &v) in b.insts.iter().enumerate() {
            let last = i + 1 == b.insts.len();
            if callee(f.inst(v)).is_some_and(|c| known.contains(c)) && !(last && matches!(b.term, Term::Invoke(..))) {
                dead[v.index()] = true;
                any = true;
            }
        }
    }
    if !any {
        return false;
    }
    for b in &f.blocks {
        for &v in &b.insts {
            f.inst(v).for_each_arg(|a| dead[a.index()] = false);
        }
        if let Some(a) = b.term.arg() {
            dead[a.index()] = false;
        }
    }
    remove_marked(f, &dead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    /// The calls left in `@main`: of what writes, loops, traps, calls
    /// something unknown or itself, and of one whose result is read.
    #[test]
    fn calls_of_functions_that_do_nothing() {
        let text = "
            data mut @d align 4 = \"\\x00\\x00\\x00\\x00\"
            fn @sum(i32) -> i32 noinline { b0: v0:i32 = param 0 v1:i32 = add v0, v0 ret v1 }
            fn @calls(i32) -> i32 noinline { b0: v0:i32 = param 0 v1:i32 = call @sum(v0) ret v1 }
            fn @write(i32) -> i32 { b0: v0:i32 = param 0 v1:ptr = addr @d store v0, v1 ret v0 }
            fn @load(i32) -> i32 { b0: v0:i32 = param 0 v1:ptr = addr @d v2:i32 = load v1 ret v2 }
            fn @turns(i32) -> i32 { b0: v0:i32 = param 0 jump b1 b1: br v0, b1, b2 b2: ret v0 }
            fn @divides(i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = udiv v0, v0 ret v1 }
            fn @itself(i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = call @itself(v0) ret v1 }
            fn @outside(i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = call @unknown(v0) ret v1 }
            weak fn @weak(i32) -> i32 { b0: v0:i32 = param 0 ret v0 }
            export fn @main(i32) -> i32 {
            b0:
              v0:i32 = param 0
              v1:i32 = call @sum(v0)
              v2:i32 = call @calls(v0)
              v3:i32 = call @write(v0)
              v4:i32 = call @load(v0)
              v5:i32 = call @turns(v0)
              v6:i32 = call @divides(v0)
              v7:i32 = call @itself(v0)
              v8:i32 = call @outside(v0)
              v9:i32 = call @weak(v0)
              v10:i32 = call @sum(v0)
              ret v10
            }";
        let mut m = parse::module(text).unwrap();
        assert!(run(&mut m) && !run(&mut m));
        verify::module(&m).unwrap();
        let f = m.function("main").unwrap();
        let left: Vec<&str> = f.blocks[0].insts.iter().filter_map(|&v| callee(f.inst(v))).collect();
        assert_eq!(left, ["write", "load", "turns", "divides", "itself", "outside", "weak", "sum"]);
    }
}
