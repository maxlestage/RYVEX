//! Removal of the local functions and data objects that nothing exported
//! reaches.
//!
//! Exported symbols are the roots, those another module may replace among
//! them ([`ryvex_ir::Linkage::Weak`]), and the data objects and the functions that name
//! their section (a runtime finds them there), but for the functions of a
//! section of `.text`, which says where the code goes and no more. So are the
//! definitions something outside may use ([`ryvex_ir::Module::used`]). A function
//! reaches the symbols it calls or
//! takes the address of, a data object the symbols whose addresses it holds.
//! A function reaches its funclets, and what else its tables name
//! ([`ryvex_ir::funclets`]).
//! An alias reaches its target, and a name reached that is an alias keeps it.
//! What is not reached is removed: the local symbols, those of which every
//! module that needs them has a copy ([`ryvex_ir::Linkage::Once`]), and the names of
//! symbols that may be absent when nothing names them any more.

use ryvex_ir::{Inst, Module};
use std::collections::{HashMap, HashSet};

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let found_by_section =
        |f: &ryvex_ir::Function| f.section.as_deref().is_some_and(|s| s != ".text" && !s.starts_with(".text."));
    let mut live: HashSet<String> = HashSet::new();
    let mut work: Vec<String> = vec![];
    for name in m
        .functions
        .iter()
        .filter(|f| f.linkage.is_kept() || found_by_section(f))
        .map(|f| &f.name)
        .chain(m.data.iter().filter(|d| d.linkage.is_kept() || d.section.is_some()).map(|d| &d.name))
        .chain(m.aliases.iter().filter(|a| a.linkage.is_kept()).map(|a| &a.name))
        .chain(m.used.iter().map(|u| &u.symbol))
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
                if let Inst::Call(s, ..) | Inst::SwiftCall(ryvex_ir::Callee::Symbol(s), ..) | Inst::Addr(s) = f.inst(v)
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
    let count = |m: &Module| (m.functions.len(), m.data.len(), m.aliases.len(), m.weak_refs.len());
    let before = count(m);
    m.functions.retain(|f| live.contains(&f.name));
    m.data.retain(|d| live.contains(&d.name));
    m.aliases.retain(|a| live.contains(&a.name));
    m.weak_refs.retain(|w| live.contains(w));
    before != count(m)
}
