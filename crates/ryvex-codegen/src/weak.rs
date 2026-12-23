//! Weak symbols: what the backends share to compile the symbols that
//! another module may define too, or that none may define.
//!
//! - A definition that another module may replace
//!   ([`ryvex_ir::Linkage::Weak`]) counts as one of another module where a
//!   backend decides how to reach a symbol ([`defined`]): the one that runs
//!   may be anywhere, even in a shared library. The linker takes one of the
//!   definitions, so the symbol of the object file is weak (`STB_WEAK` in
//!   ELF, `N_WEAK_DEF` in Mach-O).
//! - One that every module that needs it has ([`ryvex_ir::Linkage::Once`])
//!   is a weak symbol too, of a group of the object file where the format
//!   has them, so that the linker leaves the copies out ([`crate::elf`],
//!   [`crate::coff`]).
//! - A symbol that no module may define ([`ryvex_ir::Module::weak_refs`]) has
//!   then the address 0, which no code of a fixed place reaches by its
//!   distance: a linker that finds nothing at 0 from there refuses it, or
//!   writes something else. [`addresses_in_memory`] keeps the address in a
//!   word of memory, which holds 0 on every target and in every kind of
//!   file, and the code loads it from there. A call stays a call: the program
//!   makes it only when it found the symbol, and the linkers accept it, but
//!   on PowerPC64 ([`uses_in_memory`]).

use ryvex_ir::{BinOp, Callee, Data, Function, Inst, Linkage, Module, Reloc, RelocForm, Type, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

/// What the name of the word that holds the address of a symbol that may be
/// absent starts with; the symbol follows.
const WORD: &str = ".weak.";

/// The symbols a module defines, functions, data and other names, but for
/// those that another module may replace.
pub fn defined(module: &Module) -> HashSet<&str> {
    module.definitions().filter(|&(_, l)| l.is_final()).map(|(name, _)| name).collect()
}

/// The symbols of a module that are not seen from outside.
pub fn local(module: &Module) -> HashSet<&str> {
    module.definitions().filter(|&(_, l)| l == Linkage::Local).map(|(name, _)| name).collect()
}

/// The definitions of a module of which the linker takes one among those of
/// several modules: their address is not known to be the one here.
pub fn shared(module: &Module) -> HashSet<&str> {
    module.definitions().filter(|&(_, l)| l.is_weak()).map(|(name, _)| name).collect()
}

/// The module with the address of each symbol that may be absent
/// ([`Module::weak_refs`]) loaded from a word of memory that holds it,
/// where a function takes it.
pub fn addresses_in_memory(module: &Module) -> Cow<'_, Module> {
    in_memory(module, false)
}

/// [`addresses_in_memory`], and the calls of these symbols made through the
/// address loaded: where `ld.lld` refuses a direct call of a symbol that
/// nothing defines, whose distance it is told to reach
/// (`R_PPC64_REL24_NOTOC`).
pub fn uses_in_memory(module: &Module) -> Cow<'_, Module> {
    in_memory(module, true)
}

fn in_memory(module: &Module, calls: bool) -> Cow<'_, Module> {
    let absent: HashSet<&str> = {
        let defined: HashSet<&str> = module.definitions().map(|(name, _)| name).collect();
        module.weak_refs.iter().map(String::as_str).filter(|w| !defined.contains(w)).collect()
    };
    // The symbol an instruction needs the address of.
    let needs = |i: &Inst| match i {
        Inst::Addr(s) if absent.contains(s.as_str()) => Some(s.clone()),
        Inst::Call(s, ..) | Inst::SwiftCall(Callee::Symbol(s), ..) if calls && absent.contains(s.as_str()) => {
            Some(s.clone())
        }
        _ => None,
    };
    let takes = |f: &Function| f.insts.iter().any(|d| needs(&d.inst).is_some());
    if absent.is_empty() || !module.functions.iter().any(takes) {
        return Cow::Borrowed(module);
    }
    let mut out = module.clone();
    let mut taken: Vec<String> = vec![];
    for f in out.functions.iter_mut().filter(|f| takes(f)) {
        for b in 0..f.blocks.len() {
            let mut at = 0;
            while at < f.blocks[b].insts.len() {
                let v = f.blocks[b].insts[at];
                if let Some(symbol) = needs(f.inst(v)) {
                    let word = f.add_inst(Inst::Addr(format!("{WORD}{symbol}")), Some(Type::Ptr));
                    f.blocks[b].insts.insert(at, word);
                    // The value keeps its number: what reads it stays.
                    if let Inst::Addr(_) = f.inst(v) {
                        *f.inst_mut(v) = Inst::Load(word, 0);
                    } else {
                        let address = f.add_inst(Inst::Load(word, 0), Some(Type::Ptr));
                        at += 1;
                        f.blocks[b].insts.insert(at, address);
                        match f.inst_mut(v) {
                            Inst::SwiftCall(callee, ..) => *callee = Callee::Value(address),
                            i => {
                                if let Inst::Call(_, args, variadic) = i {
                                    *i = Inst::CallInd(address, std::mem::take(args), *variadic);
                                }
                            }
                        }
                    }
                    if !taken.contains(&symbol) {
                        taken.push(symbol);
                    }
                    at += 1;
                }
                at += 1;
            }
        }
    }
    taken.retain(|s| out.data_object(&format!("{WORD}{s}")).is_none());
    // An address of 8 bytes is one of 4 and 4 zeros where they are of 32
    // bits.
    out.data.extend(taken.into_iter().map(|symbol| Data {
        name: format!("{WORD}{symbol}"),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes: vec![0; 8],
        zeros: 0,
        section: None,
        relocs: vec![Reloc { offset: 0, symbol, addend: 0, form: RelocForm::Abs64 }],
    }));
    Cow::Owned(out)
}

/// The module as the whole program, for what runs it without a linker (the
/// JIT, WebAssembly): each use of another name becomes one of its target,
/// and a symbol that may be absent is, unless `has` tells that something
/// outside gives it: its address is 0, and a call of it one of the address
/// 0, which the program does not make.
pub fn alone<'a>(module: &'a Module, has: &dyn Fn(&str) -> bool) -> Cow<'a, Module> {
    if module.aliases.is_empty() && module.weak_refs.is_empty() {
        return Cow::Borrowed(module);
    }
    let aliases: HashMap<&str, (&str, i64)> =
        module.aliases.iter().map(|a| (a.name.as_str(), (a.target.as_str(), a.offset as i64))).collect();
    let absent = |name: &str| module.may_be_absent(name) && !has(name);
    let mut out = module.clone();
    // An instruction of its own, before the one at `at`.
    let before = |f: &mut Function, b: usize, at: &mut usize, inst: Inst, ty: Type| -> Value {
        let v = f.add_inst(inst, Some(ty));
        f.blocks[b].insts.insert(*at, v);
        *at += 1;
        v
    };
    for f in &mut out.functions {
        for b in 0..f.blocks.len() {
            let mut at = 0;
            while at < f.blocks[b].insts.len() {
                let v = f.blocks[b].insts[at];
                let mut inst = f.inst(v).clone();
                match &mut inst {
                    Inst::Addr(name) => {
                        if let Some(&(target, offset)) = aliases.get(name.as_str()) {
                            inst = Inst::Addr(target.to_string());
                            if offset != 0 {
                                let base = before(f, b, &mut at, inst, Type::Ptr);
                                let by = before(f, b, &mut at, Inst::Iconst(offset as u64), Type::Ptr);
                                inst = Inst::Bin(BinOp::Add, base, by, Default::default());
                            }
                        } else if absent(name) {
                            inst = Inst::Iconst(0);
                        }
                    }
                    Inst::Call(name, args, variadic) => {
                        if let Some(&(target, _)) = aliases.get(name.as_str()) {
                            *name = target.to_string();
                        } else if absent(name) {
                            let (args, variadic) = (std::mem::take(args), *variadic);
                            let null = before(f, b, &mut at, Inst::Iconst(0), Type::Ptr);
                            inst = Inst::CallInd(null, args, variadic);
                        }
                    }
                    Inst::SwiftCall(callee @ Callee::Symbol(_), ..) => {
                        let Callee::Symbol(name) = &mut *callee else { unreachable!("matched") };
                        if let Some(&(target, _)) = aliases.get(name.as_str()) {
                            *name = target.to_string();
                        } else if absent(name) {
                            *callee = Callee::Value(before(f, b, &mut at, Inst::Iconst(0), Type::Ptr));
                        }
                    }
                    _ => {}
                }
                *f.inst_mut(v) = inst;
                at += 1;
            }
        }
    }
    for d in &mut out.data {
        for r in &mut d.relocs {
            if let Some(&(target, offset)) = aliases.get(r.symbol.as_str()) {
                r.symbol = target.to_string();
                r.addend += offset;
            }
        }
        // The word of an absent symbol holds what is added to its address.
        let Data { relocs, bytes, .. } = d;
        relocs.retain(|r| {
            let gone = absent(&r.symbol) && matches!(r.form, RelocForm::Abs64 | RelocForm::Abs32);
            if gone {
                let (at, size) = (r.offset as usize, r.form.bytes() as usize);
                bytes[at..at + size].copy_from_slice(&r.addend.to_le_bytes()[..size]);
            }
            !gone
        });
    }
    // Those that something outside gives are symbols as any other.
    out.weak_refs.clear();
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_alone_has_no_other_name() {
        let text = "
            extern weak @absent
            extern weak @given
            data @d = \"abcd\"
            alias @inside = @d+2
            alias @g = @f
            data @t align 8 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: @absent, 8: @inside+1 }
            fn @f() -> i32 { b0: v0:i32 = iconst 40 ret v0 }
            export fn @main() -> i32 {
            b0:
              v0:ptr = addr @absent
              v1:ptr = addr @inside
              v2:i8 = load v1
              v3:i32 = zext v2
              v4:i32 = call @g()
              v5:i32 = add v3, v4
              v6:ptr = addr @given
              v7:ptr = iconst 0
              v8:i8 = icmp ne v0, v7
              br v8, b1, b2
            b1:
              call @absent()
              jump b2
            b2:
              ret v5
            }";
        let m = ryvex_ir::parse::module(text).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        let mut out = alone(&m, &|name| name == "given").into_owned();
        assert_eq!(out.data[1].relocs.len(), 1);
        assert_eq!((out.data[1].relocs[0].symbol.as_str(), out.data[1].relocs[0].addend), ("d", 3));
        let main = out.function("main").unwrap().to_string();
        assert!(!main.contains("@absent") && !main.contains("@inside") && main.contains("@given"), "{main}");
        ryvex_ir::verify::module(&out).unwrap();
        out.aliases.clear();
        out.weak_refs.push("given".into());
        assert_eq!(ryvex_ir::interp::run(&out, "main", &[], 1000).unwrap().code, 40 + i64::from(b'c'));
    }

    #[test]
    fn the_address_of_a_symbol_that_may_be_absent_is_loaded() {
        let text = "
            extern weak @absent
            extern weak @here
            export fn @here() { b0: ret }
            export fn @main() -> i32 {
            b0:
              v0:ptr = addr @absent
              v1:ptr = iconst 0
              v2:i8 = icmp eq v0, v1
              v3:ptr = addr @here
              v4:i8 = icmp eq v3, v1
              v5:i8 = add v2, v4
              v6:i32 = zext v5
              br v2, b2, b1
            b1:
              call @absent()
              jump b2
            b2:
              ret v6
            }";
        let m = ryvex_ir::parse::module(text).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        assert_eq!(ryvex_ir::interp::run(&m, "main", &[], 1000).unwrap().code, 1);
        let out = addresses_in_memory(&m);
        ryvex_ir::verify::module(&out).unwrap();
        assert_eq!(ryvex_ir::interp::run(&out, "main", &[], 1000).unwrap().code, 1);
        let main = out.function("main").unwrap().to_string();
        assert!(main.contains("addr @.weak.absent") && main.contains("addr @here") && !main.contains("addr @absent"));
        assert!(main.contains("call @absent()"));
        let calls = uses_in_memory(&m);
        ryvex_ir::verify::module(&calls).unwrap();
        assert_eq!(ryvex_ir::interp::run(&calls, "main", &[], 1000).unwrap().code, 1);
        assert!(!calls.function("main").unwrap().to_string().contains("call @absent()"));
        // Nothing is left to do.
        assert!(matches!(addresses_in_memory(&out), Cow::Borrowed(_)));
    }

    #[test]
    fn the_definitions_that_others_replace_are_apart() {
        let text = "
            weak data @w = \"a\"
            once data @o = \"a\"
            data @l = \"a\"
            weak alias @wa = @l
            alias @la = @o
            export fn @main() { b0: ret }";
        let m = ryvex_ir::parse::module(text).unwrap();
        let sorted = |s: HashSet<&'static str>| {
            let mut v: Vec<&str> = s.into_iter().collect();
            v.sort_unstable();
            v
        };
        let m: &'static Module = Box::leak(Box::new(m));
        assert_eq!(sorted(defined(m)), ["l", "la", "main", "o"]);
        assert_eq!(sorted(local(m)), ["l", "la"]);
        assert_eq!(sorted(shared(m)), ["o", "w", "wa"]);
    }
}
