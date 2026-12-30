//! Functions that are the same are one.
//!
//! A generic function made for two types of one representation (`Vec<u32>`
//! and `Vec<Block>`, where `Block` is a `u32`), a template of C++ or two
//! small functions that happen to do the same give functions with the same
//! instructions. The first of them in the module stays, and the calls of the
//! others go to it. Functions that call such functions may be the same in
//! their turn.
//!
//! Only the functions the module may do without go (local ones, and those
//! of which every module that needs them has a copy), and none whose address
//! something takes: two functions have two addresses, but for those of
//! [`Module::unnamed`]. An exported one of these stays as another name of
//! the first ([`Alias`]). LLVM does it for Rust and Swift (`mergefunc`),
//! GCC for C and C++ (`-fipa-icf`).
//!
//! What is for a debugger is not compared: the one that stays keeps its own
//! lines.

use ryvex_ir::{Alias, Callee, Function, Inst, Linkage, Module, fingerprint};
use std::collections::{HashMap, HashSet};

/// The function an instruction names.
fn named(inst: &mut Inst) -> Option<&mut String> {
    match inst {
        Inst::Addr(name) | Inst::Call(name, ..) | Inst::CallAs(_, Callee::Symbol(name), ..) => Some(name),
        _ => None,
    }
}

/// The functions something takes the address of, or knows by their names.
fn known_by_address(m: &Module) -> HashSet<&str> {
    let unnamed: HashSet<&str> = m.unnamed.iter().map(String::as_str).collect();
    let mut known: HashSet<&str> = HashSet::new();
    for f in &m.functions {
        known.extend(f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
            Inst::Addr(name) => Some(name.as_str()),
            _ => None,
        }));
    }
    known.extend(m.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str()));
    known.retain(|name| !unnamed.contains(name));
    for f in &m.functions {
        known.extend(f.personality.as_deref());
        known.extend(f.funclet_symbols());
    }
    known.extend(m.aliases.iter().flat_map(|a| [a.name.as_str(), a.target.as_str()]));
    known.extend(m.used.iter().map(|u| u.symbol.as_str()));
    known
}

/// Whether the pass looks at a function at all.
fn looked_at(f: &Function) -> bool {
    !f.blocks.is_empty()
        && f.linkage.is_final()
        && !crate::left_alone(f)
        && f.funclets.is_none()
        && f.funclet.is_none()
        && f.part.is_none()
        // The backends know these by their names.
        && !f.name.starts_with("volatile.")
}

/// What functions that are the same have in common, and few others: what
/// they do, but for the values and the names.
fn shape(f: &Function) -> u64 {
    let mut all = f.params.len() as u64;
    let mut add = |x: u64| all = (all.rotate_left(5) ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in &f.blocks {
        for &v in &b.insts {
            let inst = f.inst(v);
            match inst {
                Inst::Debug(..) => continue,
                Inst::Iconst(k) => add(*k),
                Inst::Load(_, off) | Inst::Store(_, _, off) => add(*off as u64),
                Inst::Bin(op, ..) => add(*op as u64),
                Inst::Call(_, args, _) => add(args.len() as u64),
                _ => {}
            }
            add(f.ty(v).map_or(0, |t| u64::from(t.bytes()) + 1));
        }
        add(1000 + b.term.successors().len() as u64);
    }
    all
}

/// What a function does, whatever its name, that of a caller of itself
/// included.
fn code(f: &Function) -> Vec<u8> {
    let debug = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| f.inst(v).is_debug());
    let mut g = if debug { f.without_debug().0 } else { f.clone() };
    let own = std::mem::take(&mut g.name);
    // A local function may be one that is not.
    g.linkage = Linkage::Local;
    for data in &mut g.insts {
        if let Some(name) = named(&mut data.inst).filter(|n| **n == own) {
            name.clear();
        }
    }
    fingerprint::code(&g)
}

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let known = known_by_address(m);
    let unnamed: HashSet<&str> = m.unnamed.iter().map(String::as_str).collect();
    let may_go = |f: &Function| {
        let name = f.name.as_str();
        !known.contains(name)
            && match f.linkage {
                Linkage::Local | Linkage::Once => true,
                Linkage::Export => unnamed.contains(name),
                Linkage::Weak => false,
            }
    };
    let goes: Vec<bool> = m.functions.iter().map(|f| looked_at(f) && may_go(f)).collect();
    if !goes.contains(&true) {
        return false;
    }
    // Few functions are like another: the others need no closer look.
    let mut alike: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, f) in m.functions.iter().enumerate().filter(|(_, f)| looked_at(f)) {
        alike.entry(shape(f)).or_default().push(i);
    }
    alike.retain(|_, all| all.len() > 1 && all.iter().any(|&i| goes[i]));
    if alike.is_empty() {
        return false;
    }
    let mut asked: Vec<usize> = alike.into_values().flatten().collect();
    let among: HashSet<usize> = asked.iter().copied().collect();
    // Who names whom, among what may go: only those are looked at again
    // when it goes.
    let mut namers: HashMap<String, Vec<usize>> =
        asked.iter().filter(|&&i| goes[i]).map(|&i| (m.functions[i].name.clone(), vec![])).collect();
    for (i, f) in m.functions.iter().enumerate() {
        for data in &f.insts {
            if let Inst::Addr(name) | Inst::Call(name, ..) | Inst::CallAs(_, Callee::Symbol(name), ..) = &data.inst
                && let Some(all) = namers.get_mut(name)
                && all.last() != Some(&i)
            {
                all.push(i);
            }
        }
    }
    // The one that stays for each code: the first, one that must before the
    // others.
    let mut stays: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut codes: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut to: HashMap<String, String> = HashMap::new();
    let mut gone = vec![false; m.functions.len()];
    let mut names: Vec<Alias> = vec![];
    while !asked.is_empty() {
        asked.sort_unstable_by_key(|&i| (goes[i], i));
        for &i in &asked {
            if let Some(old) = codes.remove(&i)
                && stays.get(&old) == Some(&i)
            {
                stays.remove(&old);
            }
        }
        // (In the order of the module: the same module gives the same.)
        let mut new: Vec<(usize, usize)> = vec![];
        for &i in &asked {
            let code = code(&m.functions[i]);
            match stays.get(&code) {
                Some(&first) if goes[i] => new.push((i, first)),
                Some(&first) if goes[first] => {
                    new.push((first, i));
                    stays.insert(code.clone(), i);
                }
                Some(_) => {}
                None => {
                    stays.insert(code.clone(), i);
                }
            }
            codes.insert(i, code);
        }
        let mut again: HashSet<usize> = HashSet::new();
        for (i, first) in new {
            gone[i] = true;
            let (name, target) = (m.functions[i].name.clone(), m.functions[first].name.clone());
            let all = namers.remove(&name).unwrap_or_default();
            for &k in &all {
                for data in &mut m.functions[k].insts {
                    if let Some(called) = named(&mut data.inst).filter(|n| **n == name) {
                        called.clone_from(&target);
                    }
                }
            }
            again.extend(all.iter().copied());
            if let Some(others) = namers.get_mut(&target) {
                others.extend(all);
            }
            if m.functions[i].linkage == Linkage::Export {
                names.push(Alias { name: name.clone(), linkage: Linkage::Export, target: target.clone(), offset: 0 });
            }
            to.insert(name, target);
        }
        asked = again.into_iter().filter(|i| among.contains(i) && !gone[*i]).collect();
    }
    if to.is_empty() {
        return false;
    }
    // What a function went to may have gone later.
    let last = |name: &str| {
        let mut at = to.get(name)?;
        while let Some(next) = to.get(at) {
            at = next;
        }
        Some(at.clone())
    };
    let relocs = m.data.iter_mut().flat_map(|d| &mut d.relocs).map(|r| &mut r.symbol);
    for name in relocs.chain(names.iter_mut().map(|a| &mut a.target)) {
        if let Some(to) = last(name) {
            *name = to;
        }
    }
    m.functions.retain(|f| !to.contains_key(&f.name));
    m.aliases.append(&mut names);
    true
}
