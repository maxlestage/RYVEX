//! `freeze`: the values it reads, and the promises it takes back.
//!
//! An operation of LLVM that breaks its `nsw` or `nuw` gives poison, and
//! `freeze` of poison is one number of the type, any one, but the same for
//! every reader. The IR has no such instruction: `freeze` is imported as its
//! operand. That is right of an operation that wraps, whose result is one
//! number, and not of one that promises not to ([`Wrap`]): the optimizer may
//! read it as the exact sum in one place (a comparison made on 64 bits, a
//! sum taken out of a `sext`) and as the bits it wraps to in another, two
//! numbers for one `freeze`, one of which may be none of its type.
//!
//! So the operations whose results reach a `freeze` lose their promises,
//! which is always right: the operand of the `freeze`, what it is computed
//! from, through phis, selections, conversions and vectors, and what the
//! optimizer may put in its place once it has inlined the calls and removed
//! the slots:
//!
//! - of a parameter, the arguments of the calls of its function, and those
//!   of the calls through an address;
//! - of the result of a call, the results of the function called, of every
//!   function for a call through an address;
//! - of a load, the values the module stores, anywhere: the optimizer has a
//!   load read what a store wrote, and what wrote it is not known here.
//!
//! The addresses of the loads and the conditions of the branches are not
//! followed: poison there has no defined behaviour. Neither are the
//! arguments of the functions of other modules: a module of LLVM IR is
//! optimized alone. Most loops keep their promises: a counter is seldom
//! stored or frozen itself, and what is computed from it goes its own way.

use ryvex_ir::{Callee, Function, Inst, Module, Term, Value, Wrap};
use std::collections::HashMap;

/// A value of a function, by the number of the function in its module.
pub type At = (usize, Value);

/// What a module holds that a value can come through.
#[derive(Default)]
struct Ways {
    /// The functions by name.
    functions: HashMap<String, usize>,
    /// The calls by name of each function of the module.
    callers: HashMap<usize, Vec<At>>,
    /// The calls through an address.
    indirect: Vec<At>,
    /// The values stored.
    stored: Vec<At>,
    /// The results of each function.
    results: Vec<Vec<Value>>,
}

impl Ways {
    fn of(m: &Module) -> Ways {
        let functions = m.functions.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
        let mut w = Ways { functions, ..Ways::default() };
        for (i, f) in m.functions.iter().enumerate() {
            let mut results = vec![];
            for b in &f.blocks {
                for &v in &b.insts {
                    match f.inst(v) {
                        Inst::Call(name, ..) | Inst::SwiftCall(Callee::Symbol(name), ..) => {
                            if let Some(&g) = w.functions.get(name) {
                                w.callers.entry(g).or_default().push((i, v));
                            }
                        }
                        Inst::CallInd(..) | Inst::SwiftCall(Callee::Value(_), ..) => w.indirect.push((i, v)),
                        Inst::Store(x, ..) => w.stored.push((i, *x)),
                        Inst::RetExtra(_, x) => results.push(*x),
                        _ => {}
                    }
                }
                if let Term::Ret(Some(x)) = b.term {
                    results.push(x);
                }
            }
            w.results.push(results);
        }
        w
    }
}

/// The argument number `n` of a call.
fn argument(f: &Function, call: Value, n: u32) -> Option<Value> {
    match f.inst(call) {
        Inst::Call(_, args, _) | Inst::CallInd(_, args, _) | Inst::SwiftCall(_, args, _) => {
            args.get(n as usize).copied()
        }
        _ => None,
    }
}

/// Takes the promises not to wrap off the operations whose results reach
/// one of the values `frozen`, the operands of the `freeze`s of the module.
pub fn drop_promises(m: &mut Module, frozen: Vec<At>) {
    if frozen.is_empty() {
        return;
    }
    let ways = Ways::of(m);
    let mut seen: Vec<Vec<bool>> = m.functions.iter().map(|f| vec![false; f.insts.len()]).collect();
    let mut memory = false;
    let mut work = frozen;
    while let Some((i, v)) = work.pop() {
        if std::mem::replace(&mut seen[i][v.index()], true) {
            continue;
        }
        if let Inst::Bin(_, _, _, wrap) = m.functions[i].inst_mut(v) {
            *wrap = Wrap::NONE;
        }
        let f = &m.functions[i];
        // The call a value is a result of.
        let call = if let Inst::Result(call, _) = *f.inst(v) { call } else { v };
        match f.inst(call) {
            Inst::Param(n) => {
                let callers = ways.callers.get(&i).into_iter().flatten().chain(&ways.indirect);
                work.extend(callers.filter_map(|&(j, c)| Some((j, argument(&m.functions[j], c, *n)?))));
            }
            Inst::Call(name, ..) | Inst::SwiftCall(Callee::Symbol(name), ..) => {
                if let Some(&g) = ways.functions.get(name) {
                    work.extend(ways.results[g].iter().map(|&x| (g, x)));
                }
            }
            Inst::CallInd(..) | Inst::SwiftCall(Callee::Value(_), ..) => {
                work.extend(ways.results.iter().enumerate().flat_map(|(g, r)| r.iter().map(move |&x| (g, x))));
            }
            Inst::Load(..) => {
                if !std::mem::replace(&mut memory, true) {
                    work.extend(&ways.stored);
                }
            }
            // What it says of itself, not what it is given.
            Inst::LandingPad { .. } | Inst::Alloca(..) | Inst::StackRestore(..) | Inst::Sys(..) => {}
            inst => inst.for_each_arg(|x| work.push((i, x))),
        }
    }
}
