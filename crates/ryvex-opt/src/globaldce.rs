//! Removal of the local functions and data objects that nothing exported
//! reaches.
//!
//! Exported symbols are the roots, and the data objects that name their
//! section (a runtime finds them there); a function reaches the symbols it calls or
//! takes the address of, a data object the symbols whose addresses it holds.
//! Local symbols that are not reached are removed.

use ryvex_ir::{Inst, Linkage, Module};
use std::collections::{HashMap, HashSet};

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let mut live: HashSet<String> = HashSet::new();
    let mut work: Vec<String> = vec![];
    for name in m
        .functions
        .iter()
        .filter(|f| f.linkage == Linkage::Export)
        .map(|f| &f.name)
        .chain(m.data.iter().filter(|d| d.linkage == Linkage::Export || d.section.is_some()).map(|d| &d.name))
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
        }
        if let Some(d) = data.get(name.as_str()) {
            refs.extend(d.relocs.iter().map(|r| r.symbol.as_str()));
        }
        for r in refs {
            if !live.contains(r) {
                live.insert(r.to_string());
                work.push(r.to_string());
            }
        }
    }
    let (nf, nd) = (m.functions.len(), m.data.len());
    m.functions.retain(|f| f.linkage == Linkage::Export || live.contains(&f.name));
    m.data.retain(|d| d.linkage == Linkage::Export || live.contains(&d.name));
    nf != m.functions.len() || nd != m.data.len()
}
