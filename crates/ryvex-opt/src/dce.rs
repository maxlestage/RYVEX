//! Dead code elimination.
//!
//! A mark-and-sweep over the reachable blocks: the roots are instructions
//! that do more than compute a value (stores, calls, system requests), the
//! divisions that may stop the program, parameters, and the operands of
//! terminators; everything a live instruction reads is live. Whatever else is
//! placed in a reachable block is removed, unused loads and slots included,
//! and so are cycles of phis that only feed each other, and the marks of where
//! a slot that is gone was in use ([`ryvex_ir::Life`]). The unread results of
//! a call stay when a later result of it is read.

use crate::util::{division_may_trap, remove_marked};
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Function, Inst, Value};
use std::collections::HashMap;

/// Whether an instruction must stay even when its result is unused.
pub(crate) fn is_root(f: &Function, inst: &Inst) -> bool {
    inst.has_side_effects() || matches!(inst, Inst::Param(_)) || division_may_trap(f, inst)
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let mut live = vec![false; f.insts.len()];
    let mut work: Vec<Value> = vec![];
    let mark = |v: Value, live: &mut Vec<bool>, work: &mut Vec<Value>| {
        if !live[v.index()] {
            live[v.index()] = true;
            work.push(v);
        }
    };
    // Unreachable blocks are left alone; what they read stays.
    for b in f.block_ids() {
        let reachable = cfg.reachable(b);
        for &v in &f.block(b).insts {
            if !reachable || is_root(f, f.inst(v)) {
                mark(v, &mut live, &mut work);
            }
        }
        if let Some(a) = f.block(b).term.arg() {
            mark(a, &mut live, &mut work);
        }
    }
    while let Some(v) = work.pop() {
        f.inst(v).for_each_arg(|a| mark(a, &mut live, &mut work));
    }
    // The results of a call are read without gaps: a backend finds the
    // register of each from the types of those before it. An unread result
    // stays when one after it is read.
    let mut highest: HashMap<Value, u32> = HashMap::new();
    for v in (0..f.insts.len() as u32).map(Value) {
        if let (true, Inst::Result(c, n)) = (live[v.index()], f.inst(v)) {
            let h = highest.entry(*c).or_default();
            *h = (*h).max(*n);
        }
    }
    for v in (0..f.insts.len() as u32).map(Value) {
        if let Inst::Result(c, n) = f.inst(v) {
            live[v.index()] |= highest.get(c).is_some_and(|h| n < h);
        }
    }
    let mut dead = vec![false; f.insts.len()];
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            // The marks of where a slot is in use go with it.
            let inst = f.inst(v);
            let of_none = ryvex_ir::is_life_mark(inst)
                && ryvex_ir::life_mark(inst)
                    .is_none_or(|(s, _)| !live[s.index()] || !matches!(f.inst(s), Inst::Slot { .. }));
            dead[v.index()] = !live[v.index()] || of_none;
        }
    }
    remove_marked(f, &dead)
}
