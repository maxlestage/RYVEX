//! Removal of the local functions and data objects that nothing exported
//! reaches.
//!
//! Exported symbols are the roots, those another module may replace among
//! them ([`ryvex_ir::Linkage::Weak`]), and the data objects that name
//! their section (a runtime finds them there); the section of a function
//! says where the code goes and no more. So are the
//! definitions something outside may use ([`ryvex_ir::Module::used`]). A function
//! reaches the symbols it calls or
//! takes the address of, a data object the symbols whose addresses it holds.
//! A function reaches its funclets, and what else its tables name
//! ([`ryvex_ir::funclets`]).
//! An alias reaches its target, and a name reached that is an alias keeps it.
//! The calls that do nothing are removed first ([`crate::effects`]).
//! What is not reached is removed: the local symbols, those of which every
//! module that needs them has a copy ([`ryvex_ir::Linkage::Once`]), and the names of
//! symbols that may be absent when nothing names them any more.

use ryvex_ir::{Inst, Module};
use std::collections::{HashMap, HashSet};

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let quieter = crate::effects::run(m);
    sweep(m, &HashMap::new()) || quieter
}

/// [`run`], where the data objects of `inner` go with a function when it is
/// removed, though [`ryvex_ir::Module::used`] names them or they name their
/// section: the static variables of its blocks, each with the function. One
/// that is called has them, though the call does nothing.
pub fn run_with(m: &mut Module, inner: &HashMap<String, String>) -> bool {
    let swept = !inner.is_empty() && sweep(m, inner);
    run(m) || swept
}

fn sweep(m: &mut Module, inner: &HashMap<String, String>) -> bool {
    let mut live: HashSet<String> = HashSet::new();
    let mut work: Vec<String> = vec![];
    let mut within: HashMap<&str, Vec<&str>> = HashMap::new();
    for (d, f) in inner {
        if m.function(f).is_some() {
            within.entry(f).or_default().push(d);
        }
    }
    let goes = |name: &str| inner.get(name).is_some_and(|f| within.contains_key(f.as_str()));
    for name in m
        .functions
        .iter()
        .filter(|f| f.linkage.is_kept())
        .map(|f| &f.name)
        .chain(
            m.data.iter().filter(|d| d.linkage.is_kept() || d.section.is_some()).map(|d| &d.name).filter(|d| !goes(d)),
        )
        .chain(m.aliases.iter().filter(|a| a.linkage.is_kept()).map(|a| &a.name))
        .chain(m.used.iter().map(|u| &u.symbol).filter(|u| !goes(u)))
    {
        if live.insert(name.clone()) {
            work.push(name.clone());
        }
    }
    // The symbols by name: a search of the lists for each symbol reached
    // would be quadratic in a large module.
    let mut functions: HashMap<&str, &ryvex_ir::Function> = HashMap::new();
    for f in &m.functions {
        functions.entry(f.name.as_str()).or_insert(f);
    }
    let mut data: HashMap<&str, &ryvex_ir::Data> = HashMap::new();
    for d in &m.data {
        data.entry(d.name.as_str()).or_insert(d);
    }
    let aliases: HashMap<&str, &str> = m.aliases.iter().map(|a| (a.name.as_str(), a.target.as_str())).collect();
    while let Some(name) = work.pop() {
        let types: Vec<Option<String>>;
        let mut refs: Vec<&str> = vec![];
        if let Some(f) = functions.get(name.as_str()) {
            for &v in f.blocks.iter().flat_map(|b| &b.insts) {
                if let Inst::Call(s, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) | Inst::Addr(s) = f.inst(v)
                {
                    refs.push(s);
                }
            }
            // What the tables of exceptions name: the personality and the
            // types the landing pads tell apart.
            types = f.catch_types();
            refs.extend(types.iter().flatten().map(|t| t.as_str()));
            refs.extend(f.personality.as_deref());
            refs.extend(f.funclet_symbols());
            refs.extend(within.get(name.as_str()).into_iter().flatten());
        }
        if let Some(d) = data.get(name.as_str()) {
            refs.extend(d.relocs.iter().map(|r| r.symbol.as_str()));
        }
        refs.extend(aliases.get(name.as_str()));
        for r in refs {
            if !live.contains(r) {
                live.insert(r.to_string());
                work.push(r.to_string());
            }
        }
    }
    let count = |m: &Module| {
        let lists = m.weak_refs.len() + m.fixed.len() + m.nounwind.len() + m.unnamed.len();
        (m.functions.len(), m.data.len(), m.aliases.len(), lists)
    };
    let before = count(m);
    m.functions.retain(|f| live.contains(&f.name));
    m.data.retain(|d| live.contains(&d.name));
    m.aliases.retain(|a| live.contains(&a.name));
    m.weak_refs.retain(|w| live.contains(w));
    m.fixed.retain(|w| live.contains(w));
    m.nounwind.retain(|w| live.contains(w));
    m.unnamed.retain(|w| live.contains(w));
    m.used.retain(|u| live.contains(&u.symbol));
    before != count(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The static variable of a block that names its section goes with its
    /// function, and stays with it, though something outside may use it.
    #[test]
    fn what_a_function_holds_goes_with_it() {
        let text = "
            data @in_gone section \"list\" align 1 = \"a\"
            data @in_kept section \"list\" align 1 = \"b\"
            data @alone section \"list\" align 1 = \"c\"
            fn @gone() { b0: ret }
            export fn @kept() { b0: ret }";
        let names = |inner: &[(&str, &str)]| -> Vec<String> {
            let mut m = ryvex_ir::parse::module(text).unwrap();
            let inner = inner.iter().map(|(d, f)| (d.to_string(), f.to_string())).collect();
            assert!(run_with(&mut m, &inner));
            m.data.iter().map(|d| d.name.clone()).chain(m.functions.iter().map(|f| f.name.clone())).collect()
        };
        assert_eq!(names(&[]), ["in_gone", "in_kept", "alone", "kept"]);
        assert_eq!(names(&[("in_gone", "gone"), ("in_kept", "kept")]), ["in_kept", "alone", "kept"]);
    }
}
