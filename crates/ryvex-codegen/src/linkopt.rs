//! The optimizations of the static linker, over the whole program: what the
//! optimizer of the IR cannot see, because it sees one module at a time and
//! the code of none.
//!
//! The linker of RYVEX ([`crate::elf::link_executable`]) gets the objects
//! with their machine code and every relocation, so it knows, for each byte
//! that holds an address, which function or which data object it names. From
//! that, before it lays out the executable:
//!
//! - **Dead functions and data** ([`Options::gc`]): what the entry does not
//!   reach, through the relocations of the code and of the data, is left out,
//!   as `ld --gc-sections` does with one section per function and per object.
//!   The roots are the entry and the data that names its section (a table a
//!   runtime would look for by that name).
//! - **Identical code folding** ([`Options::icf`]): functions whose bytes,
//!   alignment and relocations are the same, and whose relocations name the
//!   same data or functions that fold together (found by refining classes
//!   until they no longer split, so that two identical recursive functions
//!   fold), are kept once. It is the safe kind: a function whose address is
//!   taken (named by data, or by code other than a call) keeps an address of
//!   its own, since a program may compare it; only functions that are only
//!   called fold into another. A folded function stays in the symbol table,
//!   at the address of the one it folded into.
//! - **The order of the functions** ([`Options::order`]): in the order of the
//!   static call graph (each function after its first caller, from the entry,
//!   depth first), so that a function and what it calls share pages and lines
//!   of cache; or from a profile, the functions that ran first, in the order
//!   of the call graph among them, those that never ran at the end; or in the
//!   order of a list of names (as `lld --symbol-ordering-file`).
//!
//! Nothing changes in the code of a function: every relocation is applied as
//! without the options, to the address the function or object got. The
//! executables of RYVEX have no tables of unwinding and no debugging
//! information when they are linked (`-g` writes its lines from the symbol
//! table of the executable, after the link), so nothing else names an
//! address that moved.
//!
//! The options are installed for the work of a thread ([`with`]), as the
//! cache of machine code is: every backend links its executables through
//! [`crate::elf::link_executable`], which reads them and records what it did
//! ([`Report`]).

use crate::{CompiledFunction, Error, Object, RelocKind, Result};
use ryvex_ir::Data;
use ryvex_ir::binary::{self, Reader, Writer};
use std::cell::RefCell;
use std::collections::HashMap;

/// The order of the functions in the executable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Order {
    /// The order of the objects and of their functions.
    #[default]
    Input,
    /// The order of the static call graph: each function after its first
    /// caller, depth first from the entry.
    CallGraph,
    /// From a profile: how much each function ran (instructions executed,
    /// calls, samples...). The functions that ran come first, in the order of
    /// the call graph among them; those that never ran (or are not named)
    /// come last.
    Profile(HashMap<String, u64>),
    /// The functions named, in this order, then the others in the order of
    /// the call graph.
    Listed(Vec<String>),
}

impl Order {
    /// An order from the text of a file: lines of `COUNT NAME` are a
    /// profile, lines of `NAME` alone a list. Empty lines and lines that
    /// start with `#` are skipped.
    pub fn parse(text: &str) -> std::result::Result<Order, String> {
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        let counted = |l: &str| l.split_once(char::is_whitespace).is_some_and(|(n, _)| n.parse::<u64>().is_ok());
        if !lines.is_empty() && lines.iter().all(|l| counted(l)) {
            let mut counts = HashMap::new();
            for l in lines {
                let (n, name) = l.split_once(char::is_whitespace).expect("checked");
                *counts.entry(name.trim().to_string()).or_insert(0u64) += n.parse::<u64>().expect("checked");
            }
            return Ok(Order::Profile(counts));
        }
        if let Some(bad) = lines.iter().find(|l| l.contains(char::is_whitespace)) {
            return Err(format!("\"{bad}\": a name, or a count and a name, expected on each line"));
        }
        Ok(Order::Listed(lines.into_iter().map(str::to_string).collect()))
    }

    fn name(&self) -> &'static str {
        match self {
            Order::Input => "input",
            Order::CallGraph => "call graph",
            Order::Profile(_) => "profile",
            Order::Listed(_) => "list",
        }
    }
}

/// What the linker does to the whole program before it lays it out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Leave out the functions and data the entry does not reach.
    pub gc: bool,
    /// Fold the functions that are identical, but those whose address is
    /// taken.
    pub icf: bool,
    pub order: Order,
    /// Keep in the executable what the linker got (the objects, their code
    /// and relocations, and the entry), in a section that is not loaded
    /// ([`LINK_SECTION`]), so that [`relink`] can optimize it again later,
    /// as a post-link optimizer reads the relocations that
    /// `ld --emit-relocs` keeps.
    pub emit_relocs: bool,
}

impl Options {
    /// Everything: dead code and data out, identical functions folded, the
    /// order of the call graph.
    pub fn all() -> Options {
        Options { gc: true, icf: true, order: Order::CallGraph, emit_relocs: false }
    }
}

/// What the optimizations did to one executable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The functions of the objects, and their bytes of code.
    pub functions: usize,
    pub code: u64,
    /// The functions left out, and their bytes.
    pub removed_functions: usize,
    pub removed_code: u64,
    /// The functions folded into another, and their bytes.
    pub folded_functions: usize,
    pub folded_code: u64,
    /// The data objects, and those left out with their bytes (in the file or
    /// in memory).
    pub data: usize,
    pub removed_data: usize,
    pub removed_data_bytes: u64,
    /// The bytes of `.text`, alignment included, without and with the
    /// optimizations.
    pub text_before: u64,
    pub text_after: u64,
    /// The order the functions were laid out in.
    pub order: &'static str,
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{} functions: {} removed ({} bytes), {} folded ({} bytes); {} data objects: {} removed ({} bytes); \
             .text {} -> {} bytes; order: {}",
            self.functions,
            self.removed_functions,
            self.removed_code,
            self.folded_functions,
            self.folded_code,
            self.data,
            self.removed_data,
            self.removed_data_bytes,
            self.text_before,
            self.text_after,
            self.order
        )
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<Options>> = const { RefCell::new(None) };
    static REPORTS: RefCell<Vec<Report>> = const { RefCell::new(Vec::new()) };
}

/// Runs `body` with `options` installed for the executables linked on this
/// thread; returns what it returned and what the linker did, one report per
/// executable.
pub fn with<R>(options: Options, body: impl FnOnce() -> R) -> (R, Vec<Report>) {
    struct Restore(Option<Options>, Vec<Report>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let (old, reports) = (self.0.take(), std::mem::take(&mut self.1));
            ACTIVE.with(|a| *a.borrow_mut() = old);
            REPORTS.with(|r| *r.borrow_mut() = reports);
        }
    }
    let old = ACTIVE.with(|a| a.borrow_mut().replace(options));
    let reports = REPORTS.with(|r| std::mem::take(&mut *r.borrow_mut()));
    let restore = Restore(old, reports);
    let result = body();
    let made = REPORTS.with(|r| std::mem::take(&mut *r.borrow_mut()));
    drop(restore);
    (result, made)
}

/// The options installed on this thread, if any.
pub fn active() -> Option<Options> {
    ACTIVE.with(|a| a.borrow().clone())
}

pub(crate) fn record(report: Report) {
    REPORTS.with(|r| r.borrow_mut().push(report));
}

/// The section of an executable that keeps what its linker got
/// ([`Options::emit_relocs`]).
pub const LINK_SECTION: &str = ".ryvex.link";

const MAGIC: &[u8] = b"RYVEX-LINK-5";

/// The bytes of [`LINK_SECTION`]: the entry, then each object, its target,
/// its functions, its data, the symbols that may be absent, its aliases, the
/// functions the loader chooses and the definitions something outside may
/// use.
pub(crate) fn encode_inputs(objs: &[Object], entry: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(MAGIC);
    w.str(entry);
    w.uint(objs.len() as u64);
    for o in objs {
        w.str(&crate::Target::new(o.arch, o.os).name());
        w.uint(o.functions.len() as u64);
        for f in &o.functions {
            w.raw(&crate::reuse::encode(f, None));
        }
        w.uint(o.data.len() as u64);
        for d in &o.data {
            binary::write_data(&mut w, d);
        }
        w.uint(o.symbols.weak_refs.len() as u64);
        o.symbols.weak_refs.iter().for_each(|s| w.str(s));
        w.uint(o.symbols.aliases.len() as u64);
        o.symbols.aliases.iter().for_each(|a| binary::write_alias(&mut w, a));
        w.uint(o.symbols.ifuncs.len() as u64);
        o.symbols.ifuncs.iter().for_each(|i| binary::write_ifunc(&mut w, i));
        w.uint(o.symbols.sections.len() as u64);
        for (function, section) in &o.symbols.sections {
            w.str(function);
            w.str(section);
        }
        w.uint(o.symbols.used.len() as u64);
        for u in &o.symbols.used {
            w.str(&u.symbol);
            w.bool(u.retain);
        }
    }
    w.bytes
}

/// The objects and the entry [`encode_inputs`] kept.
pub fn decode_inputs(bytes: &[u8]) -> Result<(Vec<Object>, String)> {
    let bad = |e: ryvex_ir::Error| Error(format!("{LINK_SECTION} is damaged: {}", e.message));
    let r = &mut Reader::new(bytes);
    if r.raw().map_err(bad)? != MAGIC {
        return Err(Error(format!("{LINK_SECTION} was written by another version of RYVEX")));
    }
    let entry = r.str().map_err(bad)?;
    let mut objs = vec![];
    for _ in 0..r.count().map_err(bad)? {
        let name = r.str().map_err(bad)?;
        let target = crate::Target::parse(&name).ok_or_else(|| Error(format!("unknown target {name}")))?;
        let mut o =
            Object { arch: target.arch, os: target.os, functions: vec![], data: vec![], symbols: Default::default() };
        for _ in 0..r.count().map_err(bad)? {
            o.functions.push(crate::reuse::decode(r.raw().map_err(bad)?)?.0);
        }
        for _ in 0..r.count().map_err(bad)? {
            o.data.push(binary::read_data(r).map_err(bad)?);
        }
        for _ in 0..r.count().map_err(bad)? {
            o.symbols.weak_refs.push(r.str().map_err(bad)?);
        }
        for _ in 0..r.count().map_err(bad)? {
            o.symbols.aliases.push(binary::read_alias(r).map_err(bad)?);
        }
        for _ in 0..r.count().map_err(bad)? {
            o.symbols.ifuncs.push(binary::read_ifunc(r).map_err(bad)?);
        }
        for _ in 0..r.count().map_err(bad)? {
            o.symbols.sections.push((r.str().map_err(bad)?, r.str().map_err(bad)?));
        }
        for _ in 0..r.count().map_err(bad)? {
            let symbol = r.str().map_err(bad)?;
            o.symbols.used.push(ryvex_ir::Used { symbol, retain: r.bool().map_err(bad)? });
        }
        objs.push(o);
    }
    if !r.at_end() {
        return Err(Error(format!("{LINK_SECTION} is damaged")));
    }
    Ok((objs, entry))
}

/// Links again, with `options`, the executable that RYVEX linked with
/// [`Options::emit_relocs`]: from the objects it kept, so that the result is
/// what linking them with these options at first would have made (and
/// keeps them too, for another time).
pub fn relink(exe: &[u8], options: &Options) -> Result<(Vec<u8>, Report)> {
    let kept = crate::elf::section(exe, LINK_SECTION)?.ok_or_else(|| {
        Error(format!(
            "no {LINK_SECTION} section: the executable was not linked by RYVEX with --emit-relocs (its code \
             and relocations kept)"
        ))
    })?;
    let (objs, entry) = decode_inputs(kept)?;
    let options = Options { emit_relocs: true, ..options.clone() };
    let (bytes, report) = crate::elf::link_executable_with(&objs, &entry, Some(&options))?;
    Ok((bytes, report.expect("options were given")))
}

/// A definition: a function or a data object, by its index among all those
/// of the objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Def {
    Func(usize),
    Data(usize),
}

/// A function of the program as the linker sees it: its code, and what each
/// of its relocations names (`None`: nothing defines the symbol).
pub(crate) struct Func<'a> {
    pub f: &'a CompiledFunction,
    pub targets: Vec<Option<Def>>,
    /// Kept though nothing reaches it ([`Object::retains`]).
    pub retain: bool,
}

/// A data object, and what each of its relocations names.
pub(crate) struct Obj<'a> {
    pub d: &'a Data,
    pub targets: Vec<Option<Def>>,
    /// Kept though nothing reaches it, as what names a section is.
    pub retain: bool,
}

/// Where each function goes.
pub(crate) struct Plan {
    /// The functions laid out, in order.
    pub order: Vec<usize>,
    /// For each function, the one whose address it has: itself when laid
    /// out, the one it folded into, or `None` when left out.
    pub home: Vec<Option<usize>>,
    /// The data kept.
    pub data: Vec<bool>,
}

impl Plan {
    /// Everything kept, in the order of the objects.
    pub fn keep_all(functions: usize, data: usize) -> Plan {
        Plan { order: (0..functions).collect(), home: (0..functions).map(Some).collect(), data: vec![true; data] }
    }
}

/// Whether a relocation is that of a call (or a jump) to a function: the
/// function is reached, its address is not kept anywhere.
pub fn is_call(kind: RelocKind) -> bool {
    matches!(
        kind,
        RelocKind::Call32
            | RelocKind::A64Call26
            | RelocKind::RvCall
            | RelocKind::LaB26
            | RelocKind::PpcRel24
            | RelocKind::MipsCall26
            | RelocKind::S390Plt32Dbl
            | RelocKind::SparcCall30
            | RelocKind::I386Plt32
    )
}

/// Whether a relocation keeps the address of a function, which must then
/// differ from those of the others: neither a call does, nor a function
/// that reaches its own table of jumps.
fn keeps_address(kind: RelocKind) -> bool {
    !is_call(kind) && kind != RelocKind::I386Own32
}

/// What the entry reaches: functions and data. `home` maps a function to
/// the one that stands for it (after folding).
fn reach(funcs: &[Func], data: &[Obj], entry: Def, home: &[usize]) -> (Vec<bool>, Vec<bool>) {
    let mut live_f = vec![false; funcs.len()];
    let mut live_d = vec![false; data.len()];
    let mut stack = vec![entry];
    stack.extend(funcs.iter().enumerate().filter(|(_, f)| f.retain).map(|(i, _)| Def::Func(i)));
    stack.extend(data.iter().enumerate().filter(|(_, o)| o.retain).map(|(i, _)| Def::Data(i)));
    while let Some(d) = stack.pop() {
        let targets = match d {
            Def::Func(i) => {
                let i = home[i];
                if std::mem::replace(&mut live_f[i], true) {
                    continue;
                }
                &funcs[i].targets
            }
            Def::Data(i) => {
                if std::mem::replace(&mut live_d[i], true) {
                    continue;
                }
                &data[i].targets
            }
        };
        stack.extend(targets.iter().flatten().copied());
    }
    (live_f, live_d)
}

/// The classes of identical functions among the live ones: the class of
/// each (dead functions get one of their own).
fn classes(funcs: &[Func], live: &[bool]) -> Vec<usize> {
    #[derive(PartialEq, Eq, Hash)]
    enum Target<'a> {
        Data(usize),
        Func,
        /// The function itself, for its table of jumps.
        Itself,
        /// A function whose address is kept: itself, not one like it.
        Address(usize),
        Missing(&'a str),
    }
    let mut class = vec![0usize; funcs.len()];
    // What two identical functions share: code, alignment, relocations
    // (offset, kind, addend, what they name).
    type Shape<'a> = (&'a [u8], u32, Vec<(u32, u8, i64, Target<'a>)>);
    let mut first: HashMap<Shape, usize> = HashMap::new();
    let mut count = 0;
    for (i, fu) in funcs.iter().enumerate() {
        if !live[i] {
            class[i] = usize::MAX - i;
            continue;
        }
        let relocs =
            fu.f.relocs
                .iter()
                .zip(&fu.targets)
                .map(|(r, t)| {
                    let t = match t {
                        Some(Def::Data(d)) => Target::Data(*d),
                        Some(Def::Func(f)) if *f == i && r.kind == RelocKind::I386Own32 => Target::Itself,
                        Some(Def::Func(f)) if !is_call(r.kind) => Target::Address(*f),
                        Some(Def::Func(_)) => Target::Func,
                        None => Target::Missing(&r.symbol),
                    };
                    (r.offset, r.kind.index(), r.addend, t)
                })
                .collect();
        let n = first.len();
        class[i] = *first.entry((&fu.f.code, fu.f.align, relocs)).or_insert(n);
        count = first.len();
    }
    // Refine: two functions stay together while the functions their
    // relocations name are in the same classes.
    loop {
        let mut next: HashMap<(usize, Vec<usize>), usize> = HashMap::new();
        let mut new = class.clone();
        for (i, fu) in funcs.iter().enumerate() {
            if !live[i] {
                continue;
            }
            let callees: Vec<usize> = fu
                .targets
                .iter()
                .filter_map(|t| match t {
                    Some(Def::Func(f)) => Some(class[*f]),
                    _ => None,
                })
                .collect();
            let n = next.len();
            new[i] = *next.entry((class[i], callees)).or_insert(n);
        }
        let split = next.len();
        class = new;
        if split == count {
            return class;
        }
        count = split;
    }
}

/// Decides what the linker keeps of the program, where the functions go,
/// and what it did.
pub(crate) fn plan(funcs: &[Func], data: &[Obj], entry: Def, options: &Options) -> (Plan, Report) {
    let n = funcs.len();
    let identity: Vec<usize> = (0..n).collect();
    let (live, live_data) =
        if options.gc { reach(funcs, data, entry, &identity) } else { (vec![true; n], vec![true; data.len()]) };
    let mut home: Vec<usize> = identity.clone();
    let mut folded = vec![false; n];
    if options.icf {
        // The functions whose address is kept somewhere.
        let mut taken = vec![false; n];
        if let Def::Func(e) = entry {
            taken[e] = true;
        }
        for fu in funcs.iter().enumerate().filter(|(i, _)| live[*i]).map(|(_, fu)| fu) {
            for (r, t) in fu.f.relocs.iter().zip(&fu.targets) {
                if let Some(Def::Func(g)) = t
                    && keeps_address(r.kind)
                {
                    taken[*g] = true;
                }
            }
        }
        for o in data.iter().enumerate().filter(|(i, _)| live_data[*i]).map(|(_, o)| o) {
            for t in o.targets.iter().flatten() {
                if let Def::Func(g) = t {
                    taken[*g] = true;
                }
            }
        }
        let class = classes(funcs, &live);
        let mut members: HashMap<usize, Vec<usize>> = HashMap::new();
        for i in (0..n).filter(|&i| live[i]) {
            members.entry(class[i]).or_default().push(i);
        }
        for list in members.values().filter(|l| l.len() > 1) {
            // The function the others fold into: the first whose address is
            // taken, if one is; the others whose address is taken stay apart.
            let keeper = list.iter().copied().find(|&i| taken[i]).unwrap_or(list[0]);
            for &i in list {
                if i != keeper && !taken[i] {
                    home[i] = keeper;
                    folded[i] = true;
                }
            }
        }
    }
    // What is still reached once the folded functions are gone.
    let (placed, kept_data) = if options.gc || options.icf {
        let (f, d) = reach(funcs, data, entry, &home);
        if options.gc { (f, d) } else { ((0..n).map(|i| !folded[i]).collect(), vec![true; data.len()]) }
    } else {
        (vec![true; n], vec![true; data.len()])
    };
    let order = layout(funcs, entry, &placed, &options.order);
    let mut report = Report { functions: n, data: data.len(), order: options.order.name(), ..Report::default() };
    report.code = funcs.iter().map(|f| f.f.code.len() as u64).sum();
    for i in 0..n {
        let bytes = funcs[i].f.code.len() as u64;
        if folded[i] && live[i] {
            report.folded_functions += 1;
            report.folded_code += bytes;
        } else if !placed[i] {
            report.removed_functions += 1;
            report.removed_code += bytes;
        }
    }
    for (i, o) in data.iter().enumerate() {
        if !kept_data[i] {
            report.removed_data += 1;
            report.removed_data_bytes += o.d.size();
        }
    }
    let home = (0..n)
        .map(|i| {
            if placed[i] {
                Some(i)
            } else if folded[i] && live[i] {
                Some(home[i])
            } else {
                None
            }
        })
        .collect();
    (Plan { order, home, data: kept_data }, report)
}

/// The functions that a function calls, in the order of its calls.
fn callees<'a>(fu: &'a Func) -> impl Iterator<Item = usize> + 'a {
    fu.f.relocs.iter().zip(&fu.targets).filter_map(|(r, t)| match t {
        Some(Def::Func(g)) if is_call(r.kind) => Some(*g),
        _ => None,
    })
}

/// The order of the functions laid out.
fn layout(funcs: &[Func], entry: Def, placed: &[bool], order: &Order) -> Vec<usize> {
    let n = funcs.len();
    let input = || (0..n).filter(|&i| placed[i]).collect::<Vec<_>>();
    let mut out = vec![];
    let mut done: Vec<bool> = placed.iter().map(|p| !p).collect();
    // Depth first from `start` over the calls, among the functions `allowed`
    // lets in: each function after its first caller.
    let walk = |start: usize, done: &mut Vec<bool>, out: &mut Vec<usize>, allowed: &dyn Fn(usize) -> bool| {
        if done[start] || !allowed(start) {
            return;
        }
        done[start] = true;
        out.push(start);
        let mut stack: Vec<Box<dyn Iterator<Item = usize>>> = vec![Box::new(callees(&funcs[start]))];
        while let Some(top) = stack.last_mut() {
            match top.next() {
                Some(g) if !done[g] && allowed(g) => {
                    done[g] = true;
                    out.push(g);
                    stack.push(Box::new(callees(&funcs[g])));
                }
                Some(_) => {}
                None => {
                    stack.pop();
                }
            }
        }
    };
    let entry = match entry {
        Def::Func(e) if placed[e] => Some(e),
        _ => None,
    };
    match order {
        Order::Input => return input(),
        Order::CallGraph => {
            for i in entry.into_iter().chain(0..n) {
                walk(i, &mut done, &mut out, &|_| true);
            }
        }
        Order::Profile(counts) => {
            let count = |i: usize| counts.get(&funcs[i].f.name).copied().unwrap_or(0);
            // The entry first, where the loader starts.
            if let Some(e) = entry {
                done[e] = true;
                out.push(e);
                for g in callees(&funcs[e]).collect::<Vec<_>>() {
                    walk(g, &mut done, &mut out, &|i| count(i) > 0);
                }
            }
            let mut hot: Vec<usize> = (0..n).filter(|&i| placed[i] && count(i) > 0).collect();
            hot.sort_by_key(|&i| std::cmp::Reverse(count(i)));
            for i in hot {
                walk(i, &mut done, &mut out, &|i| count(i) > 0);
            }
            for i in 0..n {
                walk(i, &mut done, &mut out, &|_| true);
            }
        }
        Order::Listed(names) => {
            if let Some(e) = entry {
                done[e] = true;
                out.push(e);
            }
            let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
            for i in (0..n).filter(|&i| placed[i]) {
                by_name.entry(funcs[i].f.name.as_str()).or_default().push(i);
            }
            for name in names {
                for &i in by_name.get(name.as_str()).into_iter().flatten() {
                    if !done[i] {
                        done[i] = true;
                        out.push(i);
                    }
                }
            }
            for i in entry.into_iter().chain(0..n) {
                walk(i, &mut done, &mut out, &|_| true);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CodeReloc;
    use ryvex_ir::Linkage;

    fn function(name: &str, code: &[u8], relocs: &[(RelocKind, &str)]) -> CompiledFunction {
        CompiledFunction {
            name: name.into(),
            linkage: Linkage::Local,
            code: code.to_vec(),
            relocs: relocs
                .iter()
                .enumerate()
                .map(|(i, (kind, s))| CodeReloc { offset: 4 * i as u32, kind: *kind, symbol: s.to_string(), addend: 0 })
                .collect(),
            align: 4,
            thumb: false,
        }
    }

    /// The program of the tests: `start` calls `main`, which calls `a`, `b`
    /// and `c` and takes the address of `d`; `a` and `b` are identical (each
    /// calls itself), `c` and `d` are identical to them but for whom they
    /// call, `e` is identical to `a` and only named by dead code, `dead`
    /// reaches `table`.
    fn program() -> Vec<CompiledFunction> {
        use RelocKind::Call32;
        vec![
            function("start", &[1; 4], &[(Call32, "main")]),
            function("main", &[2; 16], &[(Call32, "a"), (Call32, "b"), (Call32, "c"), (RelocKind::PcRel32, "d")]),
            function("a", &[3; 8], &[(Call32, "a")]),
            function("b", &[3; 8], &[(Call32, "b")]),
            function("c", &[3; 8], &[(Call32, "d")]),
            function("d", &[3; 8], &[(Call32, "d")]),
            function("e", &[3; 8], &[(Call32, "e")]),
            function("dead", &[4; 4], &[(RelocKind::PcRel32, "table")]),
        ]
    }

    fn view(fs: &[CompiledFunction], data: &[Data]) -> (Vec<Func<'static>>, Vec<Obj<'static>>) {
        let fs: &'static [CompiledFunction] = Box::leak(fs.to_vec().into_boxed_slice());
        let data: &'static [Data] = Box::leak(data.to_vec().into_boxed_slice());
        let find = |s: &str| {
            fs.iter()
                .position(|f| f.name == s)
                .map(Def::Func)
                .or_else(|| data.iter().position(|d| d.name == s).map(Def::Data))
        };
        let funcs = fs
            .iter()
            .map(|f| Func { f, targets: f.relocs.iter().map(|r| find(&r.symbol)).collect(), retain: false })
            .collect();
        let objs = data
            .iter()
            .map(|d| Obj {
                d,
                targets: d.relocs.iter().map(|r| find(&r.symbol)).collect(),
                retain: d.section.is_some(),
            })
            .collect();
        (funcs, objs)
    }

    fn table() -> Data {
        Data {
            name: "table".into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: vec![0; 8],
            zeros: 0,
            section: None,
            relocs: vec![],
        }
    }

    #[test]
    fn dead_code_and_data_are_left_out() {
        let (funcs, data) = view(&program(), &[table()]);
        let options = Options { gc: true, ..Options::default() };
        let (plan, report) = super::plan(&funcs, &data, Def::Func(0), &options);
        assert_eq!(plan.order, [0, 1, 2, 3, 4, 5]);
        assert_eq!(plan.home[6..], [None, None]);
        assert_eq!(plan.data, [false]);
        assert_eq!((report.removed_functions, report.removed_code, report.removed_data), (2, 12, 1));
    }

    /// `a`, `b`, `c` and `d` are identical: two functions that call
    /// themselves are, and so are two that call identical functions. They
    /// fold into `d`, whose address is taken; `e` is dead.
    #[test]
    fn identical_functions_fold_but_those_whose_address_is_taken() {
        let (funcs, data) = view(&program(), &[table()]);
        let options = Options { gc: true, icf: true, ..Options::default() };
        let (plan, report) = super::plan(&funcs, &data, Def::Func(0), &options);
        assert_eq!(plan.order, [0, 1, 5]);
        assert_eq!(plan.home[..6], [Some(0), Some(1), Some(5), Some(5), Some(5), Some(5)]);
        assert_eq!(plan.home[6..], [None, None]);
        assert_eq!((report.folded_functions, report.folded_code, report.removed_functions), (3, 24, 2));
        // Two functions whose addresses are taken stay apart: the others
        // fold into the first.
        let mut fs = program();
        fs[1].relocs[1].kind = RelocKind::PcRel32;
        let (funcs, data) = view(&fs, &[table()]);
        let (plan, _) = super::plan(&funcs, &data, Def::Func(0), &options);
        assert_eq!(plan.order, [0, 1, 3, 5]);
        assert_eq!(plan.home[..6], [Some(0), Some(1), Some(3), Some(3), Some(3), Some(5)]);
        // Without dead code left out, the dead functions fold too.
        let (funcs, data) = view(&program(), &[table()]);
        let (plan, _) = super::plan(&funcs, &data, Def::Func(0), &Options { icf: true, ..Options::default() });
        assert_eq!(plan.order, [0, 1, 5, 7]);
        assert_eq!(plan.data, [true]);
    }

    /// Two functions that give the addresses of two others are not one, the
    /// two others alike: each of them has an address of its own.
    #[test]
    fn functions_that_take_different_addresses_stay_apart() {
        let kinds = [RelocKind::PcRel32, RelocKind::GotPcRel32, RelocKind::Call32];
        for (kind, folded) in kinds.into_iter().zip([0, 0, 2]) {
            let fs = [
                function("start", &[1; 8], &[(RelocKind::Call32, "f1"), (RelocKind::Call32, "f2")]),
                function("f1", &[2; 4], &[(kind, "g1")]),
                function("f2", &[2; 4], &[(kind, "g2")]),
                function("g1", &[3; 4], &[]),
                function("g2", &[3; 4], &[]),
            ];
            let (funcs, data) = view(&fs, &[]);
            let options = Options { icf: true, ..Options::default() };
            let (_, report) = super::plan(&funcs, &data, Def::Func(0), &options);
            assert_eq!(report.folded_functions, folded, "{kind:?}");
        }
    }

    /// Two functions of i386 that name themselves for their tables of jumps
    /// are one; two that take their own addresses are not.
    #[test]
    fn functions_with_tables_of_jumps_fold() {
        for (kind, folded) in [(RelocKind::I386Own32, 1), (RelocKind::Abs32, 0)] {
            let fs = [
                function("start", &[1; 8], &[(RelocKind::Call32, "f"), (RelocKind::Call32, "g")]),
                function("f", &[2; 8], &[(kind, "f"), (kind, "f")]),
                function("g", &[2; 8], &[(kind, "g"), (kind, "g")]),
            ];
            let (funcs, data) = view(&fs, &[]);
            let options = Options { icf: true, ..Options::default() };
            let (_, report) = super::plan(&funcs, &data, Def::Func(0), &options);
            assert_eq!(report.folded_functions, folded, "{kind:?}");
        }
    }

    /// An executable linked with its inputs kept is linked again from them
    /// as if the options had been given at first, on files of each class and
    /// byte order; one without them is refused.
    #[test]
    fn an_executable_is_linked_again_from_what_it_kept() {
        let obj = Object {
            arch: crate::Arch::X86_64,
            os: crate::Os::Linux,
            functions: program(),
            data: vec![table()],
            symbols: Default::default(),
        };
        let keep = Options { emit_relocs: true, ..Options::default() };
        let (exe, _) = crate::elf::link_executable_with(std::slice::from_ref(&obj), "start", Some(&keep)).unwrap();
        let (again, report) = relink(&exe, &Options::all()).unwrap();
        let all = Options { emit_relocs: true, ..Options::all() };
        let (direct, _) = crate::elf::link_executable_with(std::slice::from_ref(&obj), "start", Some(&all)).unwrap();
        assert_eq!(again, direct);
        assert_eq!((report.folded_functions, report.removed_functions), (3, 2));
        assert!(again.len() < exe.len());
        let plain = crate::elf::link_executable(&[obj], "start").unwrap();
        assert!(relink(&plain, &Options::all()).unwrap_err().0.contains("--emit-relocs"));
        for arch in [
            crate::Arch::I686,
            crate::Arch::Riscv32,
            crate::Arch::Armv7,
            crate::Arch::S390x,
            crate::Arch::Mips64,
            crate::Arch::Aarch64,
        ] {
            let functions = vec![function("start", &[0; 8], &[]), function("unused", &[0; 8], &[])];
            let obj =
                Object { arch, os: crate::Os::Linux, functions, data: vec![table()], symbols: Default::default() };
            let (exe, _) = crate::elf::link_executable_with(&[obj], "start", Some(&keep)).unwrap();
            let (_, report) = relink(&exe, &Options::all()).unwrap();
            assert_eq!((report.removed_functions, report.removed_data), (1, 1), "{}", arch.name());
        }
    }

    #[test]
    fn orders() {
        let (funcs, data) = view(&program(), &[table()]);
        let order = |o: Order| {
            plan(&funcs, &data, Def::Func(0), &Options { gc: true, icf: false, order: o, emit_relocs: false }).0.order
        };
        assert_eq!(order(Order::CallGraph), [0, 1, 2, 3, 4, 5]);
        let mut fs = program();
        fs.swap(2, 5);
        let (funcs2, data2) = view(&fs, &[table()]);
        let graph = plan(
            &funcs2,
            &data2,
            Def::Func(0),
            &Options { gc: true, icf: false, order: Order::CallGraph, emit_relocs: false },
        );
        // main, then a, b, c (and d, which c calls), in the order of the calls.
        assert_eq!(graph.0.order, [0, 1, 5, 3, 4, 2]);
        let profile = Order::parse("# counts\n10 b\n500 d\n0 a\n").unwrap();
        // The entry, then what ran, from the hottest, then the rest.
        assert_eq!(order(profile), [0, 5, 3, 1, 2, 4]);
        let listed = Order::parse("c\nnowhere\na\n").unwrap();
        assert_eq!(order(listed), [0, 4, 2, 1, 3, 5]);
        assert!(Order::parse("a b c").is_err());
    }
}
