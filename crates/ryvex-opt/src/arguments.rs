//! Arguments that every call gives alike become constants of the function.
//!
//! A local function whose address nothing takes is called only by the calls
//! of its module. A parameter that all of them give one constant, a number
//! or the address of a symbol, is that constant in the function: the
//! comparison of a sort that a program calls from several places, which
//! [`crate::direct`] then calls by its name and [`crate::inline`] puts in
//! its loops, a flag, a size. A call the function makes to itself with its
//! own parameter says nothing. The calls still pass the argument.
//!
//! The function keeps what it is told where something else may call it: its
//! name in [`ryvex_ir::Module::used`], in an alias, in data, in the tables
//! of exceptions.

use ryvex_ir::{Callee, Function, Inst, Module, Value};
use std::collections::HashMap;

/// What the calls seen so far give a parameter.
#[derive(Clone)]
enum Given {
    Nothing,
    One(Inst),
    Several,
}

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let mut changed = false;
    // A constant goes on to what the function calls in turn.
    for _ in 0..4 {
        if !round(m) {
            break;
        }
        changed = true;
    }
    changed
}

/// The calls a function makes by name, with their arguments.
fn call(inst: &Inst) -> Option<(&str, &[Value])> {
    match inst {
        Inst::Call(name, args, _) | Inst::CallAs(_, Callee::Symbol(name), args, _) => Some((name, args)),
        _ => None,
    }
}

fn constant(f: &Function, v: Value) -> Option<Inst> {
    match f.inst(v) {
        i @ (Inst::Iconst(_) | Inst::Fconst(_) | Inst::VConst(_) | Inst::Addr(_)) => Some(i.clone()),
        _ => None,
    }
}

/// The same constant, to the bit: -0.0 is not 0.0.
fn same(a: &Inst, b: &Inst) -> bool {
    match (a, b) {
        (Inst::Fconst(x), Inst::Fconst(y)) => x.to_bits() == y.to_bits(),
        _ => a == b,
    }
}

fn round(m: &mut Module) -> bool {
    let mut given: HashMap<String, Vec<Given>> = HashMap::new();
    for f in &m.functions {
        let alone = f.funclets.is_some() || f.funclet.is_some() || f.blocks.is_empty() || crate::left_alone(f);
        // (An access of a volatile object keeps its address.)
        let alone = alone || f.name.starts_with("volatile.");
        if f.linkage.is_local() && !alone && !f.params.is_empty() && f.stack_args().is_none() {
            given.insert(f.name.clone(), vec![Given::Nothing; f.params.len()]);
        }
    }
    if given.is_empty() {
        return false;
    }
    let aliased = m.aliases.iter().map(|a| a.target.as_str());
    let kept = m.used.iter().map(|u| u.symbol.as_str());
    let pointed = m.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str());
    let named: Vec<String> = aliased.chain(kept).chain(pointed).map(String::from).collect();
    named.iter().for_each(|name| drop(given.remove(name)));
    for f in &m.functions {
        f.personality.iter().for_each(|name| drop(given.remove(name)));
        f.funclet_symbols().into_iter().for_each(|name| drop(given.remove(name)));
        f.catch_types().iter().flatten().for_each(|name| drop(given.remove(name)));
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Addr(name) = f.inst(v) {
                given.remove(name.as_str());
            }
            let Some((name, args)) = call(f.inst(v)) else { continue };
            let Some(params) = given.get_mut(name) else { continue };
            if args.len() != params.len() {
                given.remove(name);
                continue;
            }
            for (n, (p, &a)) in params.iter_mut().zip(args).enumerate() {
                if f.name == name && matches!(f.inst(a), Inst::Param(k) if *k as usize == n) {
                    continue;
                }
                *p = match (&*p, constant(f, a)) {
                    (Given::Nothing, Some(c)) => Given::One(c),
                    (Given::One(before), Some(c)) if same(before, &c) => continue,
                    _ => Given::Several,
                };
            }
        }
    }
    let mut changed = false;
    for f in &mut m.functions {
        let Some(params) = given.get(&f.name) else { continue };
        for v in f.blocks.iter().flat_map(|b| b.insts.clone()).collect::<Vec<_>>() {
            if let Inst::Param(n) = f.inst(v)
                && let Given::One(c) = &params[*n as usize]
            {
                *f.inst_mut(v) = c.clone();
                changed = true;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    /// Through two functions; not where the calls differ, nor of a function
    /// that others may call.
    #[test]
    fn what_every_call_gives() {
        let text = "
            data @table align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @pointed }
            fn @inner(i32, i32) -> i32 { b0: v0:i32 = param 0 v1:i32 = param 1 v2:i32 = add v0, v1 ret v2 }
            fn @again(i32, i32) -> i32 {
            b0:
              v0:i32 = param 0
              v1:i32 = param 1
              v2:i32 = call @inner(v0, v1)
              v3:i32 = call @again(v0, v2)
              ret v3
            }
            fn @pointed(i32) -> i32 { b0: v0:i32 = param 0 ret v0 }
            fn @taken(i32) -> i32 { b0: v0:i32 = param 0 ret v0 }
            export fn @seen(i32) -> i32 { b0: v0:i32 = param 0 ret v0 }
            export fn @main(i32) -> ptr {
            b0:
              v0:i32 = param 0
              v1:i32 = iconst 7
              v2:i32 = call @again(v1, v0)
              v3:i32 = call @again(v1, v1)
              v4:i32 = call @pointed(v1)
              v5:i32 = call @taken(v1)
              v6:i32 = call @seen(v1)
              v7:ptr = addr @taken
              ret v7
            }";
        let mut m = parse::module(text).unwrap();
        assert!(run(&mut m) && !run(&mut m));
        verify::module(&m).unwrap();
        let params = |name: &str| -> Vec<u32> {
            let f = m.function(name).unwrap();
            let of = |&v: &Value| if let Inst::Param(n) = f.inst(v) { Some(*n) } else { None };
            f.blocks[0].insts.iter().filter_map(of).collect()
        };
        assert_eq!((params("inner"), params("again")), (vec![1], vec![1]));
        assert_eq!((params("pointed"), params("taken"), params("seen")), (vec![0], vec![0], vec![0]));
    }
}
