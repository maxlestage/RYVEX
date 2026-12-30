//! The Build Predictor: a fingerprint per function, to know before a build
//! which functions it must compile again, and why.
//!
//! The fingerprint of a function is the SHA-256 of what can change its
//! machine code:
//!
//! - its own code, in a canonical form: the values numbered in the order of
//!   the blocks, the instructions that no block holds left out. Spaces,
//!   comments, the order of the functions in the file and the numbers given
//!   to values in the text change nothing; the type tags of its loads and
//!   stores ([`crate::TypeTag`]) and the alignments known of their
//!   addresses and of those of the calls of `memcpy`...
//!   ([`crate::Function::align`], [`crate::Function::call_align`]) are
//!   part of it;
//! - the build: the target, the level of the optimizer, the version of
//!   RYVEX;
//! - each function it calls or takes the address of: at `-O2`, when the
//!   callee can be inlined (it has a body, is not `noinline`, is on no cycle
//!   of calls), the fingerprint of the callee, so that a change of a function
//!   reaches every function it can be inlined into, through any number of
//!   calls; for a local callee, also how many calls name it and whether its
//!   address is taken or it is one of [`Module::used`] (the inliner takes a
//!   local function called once whatever its size). Otherwise only the signature and attributes of the
//!   callee, whether the module defines it, and whether it is on a cycle.
//!   The funclets of a function ([`crate::funclets`]), whose code is made
//!   with its own, count as callees inlined at every level;
//! - each data object it names: its size, alignment, section and whether it
//!   is writable; from `-O1`, the bytes of a read-only one, which the
//!   optimizer reads as constants. A function and data that another module
//!   may replace ([`crate::Linkage::Weak`]) are neither inlined nor read;
//! - for a name that is an alias, its linkage and its target, which counts
//!   as named itself; for a symbol that no module may define
//!   ([`Module::weak_refs`]) and for a function of another module without
//!   variable arguments ([`Module::fixed`]), that it is one.
//!
//! A change of a function changes its fingerprint and those of the
//! functions it can be inlined into, and nothing else.
//!
//! The fingerprint predicts; it does not decide what a build reuses. The
//! optimizer and the backends key the work they keep on the function exactly
//! as they are given it (see [`crate::reuse`]), so that what a build reuses
//! is always what it would have computed. The prediction can be wider than
//! what a build does (a change that the optimizer removes) and, rarely,
//! narrower: at `-O2` the inliner decides on the module as the passes leave
//! it, and a call that another function stops making once optimized can
//! change what is inlined where. [`compare`] says why each function is
//! predicted to change; a build with `--explain` says what it really did.

use crate::binary::{self, Reader, Writer};
use crate::sha256::{Sha256, to_hex};
use crate::{Alias, Clause, Data, Function, Inline, Inst, Linkage, Module, Result};
use std::collections::{HashMap, HashSet};

/// The version of the fingerprints: a change in what they hash changes it.
const FORMAT: &str = "ryvex-fingerprint 28";

/// What a build is: the same module gives other machine code for another
/// target, level or version of RYVEX.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The name of the target (`x86_64-linux`).
    pub target: String,
    /// The level of the optimizer: 0, 1 or 2.
    pub level: u8,
    /// The version of RYVEX.
    pub version: String,
}

impl Settings {
    pub fn new(target: impl Into<String>, level: u8) -> Settings {
        Settings { target: target.into(), level, version: crate::reuse::VERSION.into() }
    }

    fn inlines(&self) -> bool {
        self.level >= 2
    }

    fn reads_constants(&self) -> bool {
        self.level >= 1
    }
}

/// How a function depends on a symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DepKind {
    /// A function of the module that can be inlined: its whole fingerprint.
    Inlined,
    /// A function (called, or whose address is taken) that cannot be
    /// inlined, or a symbol the module does not define: its signature.
    Called,
    /// A data object of the module.
    Data,
}

impl DepKind {
    fn code(self) -> u8 {
        match self {
            DepKind::Inlined => 0,
            DepKind::Called => 1,
            DepKind::Data => 2,
        }
    }

    fn from_code(c: u8) -> Option<DepKind> {
        [DepKind::Inlined, DepKind::Called, DepKind::Data].get(c as usize).copied()
    }
}

/// A symbol a function depends on, and the digest of what of it matters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dep {
    pub kind: DepKind,
    pub name: String,
    pub digest: String,
}

/// The fingerprint of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Print {
    pub name: String,
    /// The fingerprint: everything below, and the settings.
    pub digest: String,
    /// The digest of the function alone, in its canonical form.
    pub own: String,
    /// What it depends on, sorted by name.
    pub deps: Vec<Dep>,
}

/// The fingerprints of a module, for a build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prints {
    pub settings: Settings,
    /// One per function with a body, in the order of the module.
    pub functions: Vec<Print>,
}

fn digest(w: &Writer) -> String {
    let mut h = Sha256::new();
    h.update(&w.bytes);
    to_hex(&h.finish())
}

/// The canonical form of a function: the same bytes for the same code,
/// whatever its values are numbered.
pub fn code(f: &Function) -> Vec<u8> {
    let mut w = Writer::new();
    write_canonical(&mut w, f);
    w.bytes
}

/// The digest of a function alone, in its canonical form: the same for the
/// same code whatever the text it was read from.
pub fn canonical(f: &Function) -> String {
    let mut w = Writer::new();
    write_canonical(&mut w, f);
    digest(&w)
}

fn write_canonical(w: &mut Writer, f: &Function) {
    const NONE: u32 = u32::MAX;
    let mut number = vec![NONE; f.insts.len()];
    let mut next = 0u32;
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if number[v.index()] == NONE {
            number[v.index()] = next;
            next += 1;
        }
    }
    // A value read but in no block (the verifier refuses it) still gets a
    // number of its own, after the others.
    let mut renumber = |v: &mut crate::Value| {
        let n = &mut number[v.index()];
        if *n == NONE {
            *n = next;
            next += 1;
        }
        *v = crate::Value(*n);
    };
    binary::write_signature(w, f);
    binary::write_funclets(w, f);
    w.uint(f.blocks.len() as u64);
    for b in &f.blocks {
        w.uint(b.insts.len() as u64);
        for &v in &b.insts {
            let mut inst = f.inst(v).clone();
            inst.map_args(&mut renumber);
            w.opt_ty(f.ty(v));
            binary::write_inst(w, &inst);
            if matches!(inst, Inst::Load(..) | Inst::Store(..)) {
                w.uint(f.tag(v).bits());
                w.uint(f.align(v).unwrap_or(0) as u64);
                w.uint(f.hint(v).unwrap_or(0) as u64);
            }
            if let Some(a) = f.call_align(v) {
                w.uint(a as u64);
            }
        }
        let mut term = b.term.clone();
        term.map_arg(&mut renumber);
        binary::write_term(w, &term);
    }
}

/// The symbols a function names: called directly, and every other one
/// (addresses, the personality, the types of its landing pads).
fn references(f: &Function) -> (Vec<&str>, Vec<&str>) {
    let mut calls = vec![];
    let mut others = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        match f.inst(v) {
            Inst::Call(s, ..) => calls.push(s.as_str()),
            Inst::CallAs(_, crate::Callee::Symbol(s), ..) | Inst::Addr(s) | Inst::TypeId(s) => others.push(s.as_str()),
            Inst::LandingPad { clauses, .. } => {
                for c in clauses {
                    match c {
                        Clause::Catch(Some(t)) => others.push(t.as_str()),
                        Clause::Catch(None) => {}
                        Clause::Filter(list) => others.extend(list.iter().map(String::as_str)),
                        Clause::State(_) => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(p) = &f.personality {
        others.push(p.as_str());
    }
    others.extend(f.funclet_symbols());
    // The code of a function with funclets is made with theirs.
    calls.extend(f.funclets.iter().flat_map(|all| all.names()));
    (calls, others)
}

/// The functions on a cycle of direct calls (Tarjan's algorithm, without
/// recursion): they are never inlined.
fn on_cycles(callees: &[Vec<usize>]) -> Vec<bool> {
    const NONE: usize = usize::MAX;
    let n = callees.len();
    let (mut index, mut low) = (vec![NONE; n], vec![0; n]);
    let mut on_stack = vec![false; n];
    let mut stack = vec![];
    let mut cyclic = vec![false; n];
    let mut next = 0;
    for root in 0..n {
        if index[root] != NONE {
            continue;
        }
        let mut walk = vec![(root, 0usize)];
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (x, ref mut i)) = walk.last_mut() {
            if let Some(&y) = callees[x].get(*i) {
                *i += 1;
                if y == x {
                    cyclic[x] = true;
                } else if index[y] == NONE {
                    index[y] = next;
                    low[y] = next;
                    next += 1;
                    stack.push(y);
                    on_stack[y] = true;
                    walk.push((y, 0));
                } else if on_stack[y] {
                    low[x] = low[x].min(index[y]);
                }
                continue;
            }
            walk.pop();
            if let Some(&(parent, _)) = walk.last() {
                low[parent] = low[parent].min(low[x]);
            }
            if low[x] == index[x] {
                let at = stack.iter().rposition(|&y| y == x).expect("x is on the stack");
                let component = stack.split_off(at);
                let several = component.len() > 1;
                for y in component {
                    on_stack[y] = false;
                    cyclic[y] |= several;
                }
            }
        }
    }
    cyclic
}

/// What a data object is to the code that names it.
fn data_digest(d: &Data, contents: bool) -> String {
    let mut w = Writer::new();
    if contents && !d.writable && d.linkage.is_final() {
        binary::write_data(&mut w, d);
    } else {
        w.str(&d.name);
        binary::write_linkage(&mut w, d.linkage);
        w.bool(d.writable);
        w.uint(d.align as u64);
        w.uint(d.size());
        w.opt_str(d.section.as_deref());
    }
    digest(&w)
}

/// The fingerprints of the functions of a module that have a body.
pub fn module(m: &Module, settings: &Settings) -> Prints {
    let mut index: HashMap<&str, usize> = HashMap::new();
    for (i, f) in m.functions.iter().enumerate() {
        index.entry(f.name.as_str()).or_insert(i);
    }
    let mut data: HashMap<&str, &Data> = HashMap::new();
    for d in &m.data {
        data.entry(d.name.as_str()).or_insert(d);
    }
    let n = m.functions.len();
    let aliases: HashMap<&str, &Alias> = m.aliases.iter().map(|a| (a.name.as_str(), a)).collect();
    let weak_refs: HashSet<&str> = m.weak_refs.iter().map(String::as_str).collect();
    let fixed: HashSet<&str> = m.fixed.iter().map(String::as_str).collect();
    // What an alias names is named too.
    let refs: Vec<(Vec<&str>, Vec<&str>)> = m
        .functions
        .iter()
        .map(|f| {
            let (mut calls, mut others) = references(f);
            for list in [&mut calls, &mut others] {
                let targets: Vec<&str> =
                    list.iter().filter_map(|s| aliases.get(s)).map(|a| a.target.as_str()).collect();
                list.extend(targets);
            }
            (calls, others)
        })
        .collect();
    let mut callees: Vec<Vec<usize>> = vec![vec![]; n];
    let mut calls = vec![0usize; n];
    let mut address_taken = vec![false; n];
    for (i, (direct, others)) in refs.iter().enumerate() {
        for s in direct {
            if let Some(&j) = index.get(s) {
                calls[j] += 1;
                if !callees[i].contains(&j) {
                    callees[i].push(j);
                }
            }
        }
        for s in others {
            if let Some(&j) = index.get(s) {
                address_taken[j] = true;
            }
        }
    }
    for d in &m.data {
        for r in &d.relocs {
            if let Some(&j) = index.get(r.symbol.as_str()) {
                address_taken[j] = true;
            }
        }
    }
    // Another name is one more way to it, as what something outside may use
    // is ([`Module::used`]).
    for name in m.aliases.iter().map(|a| &a.target).chain(m.used.iter().map(|u| &u.symbol)) {
        if let Some(&j) = index.get(name.as_str()) {
            address_taken[j] = true;
        }
    }
    let cyclic = on_cycles(&callees);
    let has_body = |j: usize| !m.functions[j].blocks.is_empty();
    let inlinable = |j: usize| {
        let f = &m.functions[j];
        let inlined = settings.inlines() && f.inline != Inline::Never && f.linkage.is_final();
        has_body(j) && !cyclic[j] && (inlined || f.funclet.is_some())
    };

    // The fingerprints, callees first: an inlinable callee is on no cycle,
    // so the functions a fingerprint reads form no cycle either.
    let mut prints: Vec<Option<Print>> = vec![None; n];
    let mut order = vec![];
    let mut seen = vec![false; n];
    for root in (0..n).filter(|&j| has_body(j)) {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut stack = vec![(root, 0usize)];
        while let Some((x, i)) = stack.pop() {
            if let Some(&y) = callees[x].get(i) {
                stack.push((x, i + 1));
                if !seen[y] && inlinable(y) {
                    seen[y] = true;
                    stack.push((y, 0));
                }
            } else {
                order.push(x);
            }
        }
    }
    for i in order {
        let f = &m.functions[i];
        let (direct, others) = &refs[i];
        let mut deps: Vec<Dep> = vec![];
        let mut named: HashSet<&str> = HashSet::new();
        for &s in direct.iter().chain(others) {
            if !named.insert(s) {
                continue;
            }
            let called = direct.contains(&s);
            let dep = match (index.get(s), data.get(s)) {
                (Some(&j), _) if called && j != i && inlinable(j) => {
                    let g = &m.functions[j];
                    let callee = prints[j].as_ref().expect("callees first").digest.clone();
                    let mut w = Writer::new();
                    w.str(&callee);
                    if g.linkage == Linkage::Local {
                        w.uint(calls[j] as u64);
                        w.bool(address_taken[j]);
                    }
                    Dep { kind: DepKind::Inlined, name: s.into(), digest: digest(&w) }
                }
                (Some(&j), _) => {
                    let g = &m.functions[j];
                    let mut w = Writer::new();
                    binary::write_signature(&mut w, g);
                    w.bool(has_body(j));
                    w.bool(cyclic[j]);
                    Dep { kind: DepKind::Called, name: s.into(), digest: digest(&w) }
                }
                (None, Some(d)) => {
                    Dep { kind: DepKind::Data, name: s.into(), digest: data_digest(d, settings.reads_constants()) }
                }
                (None, None) => {
                    let mut w = Writer::new();
                    if fixed.contains(s) {
                        w.str("fixed");
                    }
                    match aliases.get(s) {
                        Some(a) => {
                            w.str("alias");
                            binary::write_alias(&mut w, a);
                        }
                        None if weak_refs.contains(s) => {
                            w.str("weak");
                            w.str(s);
                        }
                        None => {
                            w.str("undefined");
                            w.str(s);
                        }
                    }
                    Dep { kind: DepKind::Called, name: s.into(), digest: digest(&w) }
                }
            };
            deps.push(dep);
        }
        deps.sort_by(|a, b| (&a.name, a.kind).cmp(&(&b.name, b.kind)));
        let own = canonical(f);
        let mut w = Writer::new();
        w.str(FORMAT);
        w.str(&settings.version);
        w.str(&settings.target);
        w.u8(settings.level);
        w.str(&own);
        for d in &deps {
            w.u8(d.kind.code());
            w.str(&d.name);
            w.str(&d.digest);
        }
        prints[i] = Some(Print { name: f.name.clone(), digest: digest(&w), own, deps });
    }
    Prints { settings: settings.clone(), functions: prints.into_iter().flatten().collect() }
}

impl Prints {
    pub fn get(&self, name: &str) -> Option<&Print> {
        self.functions.iter().find(|p| p.name == name)
    }

    /// The bytes of the fingerprints, to keep them until the next build.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(FORMAT);
        w.str(&self.settings.target);
        w.u8(self.settings.level);
        w.str(&self.settings.version);
        w.uint(self.functions.len() as u64);
        for p in &self.functions {
            w.str(&p.name);
            w.str(&p.digest);
            w.str(&p.own);
            w.uint(p.deps.len() as u64);
            for d in &p.deps {
                w.u8(d.kind.code());
                w.str(&d.name);
                w.str(&d.digest);
            }
        }
        w.bytes
    }

    /// The fingerprints [`Prints::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Prints> {
        let r = &mut Reader::new(bytes);
        let bad = || crate::Error::new("not the fingerprints of this version of RYVEX");
        if r.str()? != FORMAT {
            return Err(bad());
        }
        let settings = Settings { target: r.str()?, level: r.u8()?, version: r.str()? };
        let n = r.count()?;
        let mut functions = Vec::with_capacity(n);
        for _ in 0..n {
            let (name, digest, own) = (r.str()?, r.str()?, r.str()?);
            let count = r.count()?;
            let mut deps = Vec::with_capacity(count);
            for _ in 0..count {
                let kind = DepKind::from_code(r.u8()?).ok_or_else(bad)?;
                deps.push(Dep { kind, name: r.str()?, digest: r.str()? });
            }
            functions.push(Print { name, digest, own, deps });
        }
        if !r.at_end() {
            return Err(bad());
        }
        Ok(Prints { settings, functions })
    }
}

/// What the predictor says of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prediction {
    pub name: String,
    /// Whether its fingerprint changed (or it is new).
    pub changed: bool,
    /// Why, in words; empty when it did not change.
    pub reasons: Vec<String>,
}

/// The functions whose own code changed, or that are new, that a change of
/// the fingerprint of `name` comes from, through the inlinable callees.
fn origins(name: &str, old: &Prints, new: &Prints, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    if !seen.insert(name.to_string()) {
        return;
    }
    let Some(p) = new.get(name) else { return };
    match old.get(name) {
        None => out.push(format!("@{name} (new)")),
        Some(o) if o.own != p.own => out.push(format!("@{name}")),
        Some(o) => {
            for d in &p.deps {
                let before = o.deps.iter().find(|x| x.name == d.name && x.kind == d.kind);
                if before.is_some_and(|b| b.digest == d.digest) {
                    continue;
                }
                match d.kind {
                    DepKind::Inlined => origins(&d.name, old, new, out, seen),
                    _ => out.push(format!("@{}", d.name)),
                }
            }
        }
    }
}

/// Compares the fingerprints of a build with those of the build before:
/// which functions the predictor expects to compile again, and why.
pub fn compare(old: &Prints, new: &Prints) -> Vec<Prediction> {
    let mut out = vec![];
    let mut settings = vec![];
    if old.settings.target != new.settings.target {
        settings.push(format!("the target changed ({} before)", old.settings.target));
    }
    if old.settings.level != new.settings.level {
        settings.push(format!("the level changed (-O{} before)", old.settings.level));
    }
    if old.settings.version != new.settings.version {
        settings.push(format!("the version of RYVEX changed ({} before)", old.settings.version));
    }
    for p in &new.functions {
        let Some(o) = old.get(&p.name) else {
            out.push(Prediction { name: p.name.clone(), changed: true, reasons: vec!["new function".into()] });
            continue;
        };
        if o.digest == p.digest {
            out.push(Prediction { name: p.name.clone(), changed: false, reasons: vec![] });
            continue;
        }
        let mut reasons = settings.clone();
        if o.own != p.own {
            reasons.push("its own code changed".into());
        }
        for d in &p.deps {
            let before = o.deps.iter().find(|x| x.name == d.name && x.kind == d.kind);
            if before.is_some_and(|b| b.digest == d.digest) {
                continue;
            }
            let what = match (d.kind, before) {
                (DepKind::Inlined, _) => {
                    let mut roots = vec![];
                    origins(&d.name, old, new, &mut roots, &mut HashSet::new());
                    let first = format!("@{}", d.name);
                    let through: Vec<&String> = roots.iter().filter(|r| **r != first).collect();
                    let now_inlinable = o.deps.iter().any(|x| x.name == d.name && x.kind != DepKind::Inlined);
                    if now_inlinable {
                        format!("@{} can now be inlined here", d.name)
                    } else if through.is_empty() {
                        format!("@{} changed, and it can be inlined here", d.name)
                    } else {
                        let list: Vec<&str> = through.iter().map(|s| s.as_str()).collect();
                        format!("@{} can be inlined here and changed, through {}", d.name, list.join(", "))
                    }
                }
                (DepKind::Called, None) => format!("now names @{}", d.name),
                (DepKind::Called, Some(_)) => format!("the signature or attributes of @{} changed", d.name),
                (DepKind::Data, None) => format!("now reads @{}", d.name),
                (DepKind::Data, Some(_)) => format!("@{} changed, and it reads it", d.name),
            };
            reasons.push(what);
        }
        for d in &o.deps {
            if !p.deps.iter().any(|x| x.name == d.name) {
                reasons.push(format!("no longer names @{}", d.name));
            }
        }
        if reasons.is_empty() {
            reasons.push("what it depends on changed".into());
        }
        out.push(Prediction { name: p.name.clone(), changed: true, reasons });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    const MODULE: &str = r#"
data @table align 8 = "\x01\x00\x00\x00\x00\x00\x00\x00"
data mut @counter align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00"

fn @leaf(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 3
  v2:i64 = mul v0, v1
  ret v2
}

fn @middle(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = call @leaf(v0)
  v2:i64 = iconst 1
  v3:i64 = add v1, v2
  ret v3
}

fn @top(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = call @middle(v0)
  ret v1
}

fn @apart(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @counter
  store v0, v1
  ret v0
}

fn @reader() -> i64 {
b0:
  v0:ptr = addr @table
  v1:i64 = load v0
  ret v1
}

fn @shy(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  ret v0
}

fn @uses_shy(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = call @shy(v0)
  ret v1
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 5
  v1:i64 = call @top(v0)
  v2:i64 = call @apart(v1)
  v3:i64 = call @reader()
  v4:i64 = call @uses_shy(v3)
  v5:i64 = add v2, v4
  ret v5
}
"#;

    fn prints(text: &str, level: u8) -> Prints {
        module(&parse::module(text).unwrap(), &Settings::new("x86_64-linux", level))
    }

    /// The functions whose fingerprint differs between two texts.
    fn changed(a: &str, b: &str, level: u8) -> Vec<String> {
        let (a, b) = (prints(a, level), prints(b, level));
        compare(&a, &b).into_iter().filter(|p| p.changed).map(|p| p.name).collect()
    }

    #[test]
    fn spaces_comments_and_order_change_nothing() {
        let mut other = MODULE.replace("  v1:i64 = iconst 3", "\t v1:i64   =   iconst 3 ; three");
        other.push_str("\n; the end\n");
        // The functions in another order.
        let at = other.find("fn @apart").unwrap();
        let end = other[at..].find("}\n").unwrap() + at + 2;
        let apart = other[at..end].to_string();
        other.replace_range(at..end, "");
        other.push_str(&apart);
        for level in 0..=2 {
            assert_eq!(changed(MODULE, &other, level), Vec::<String>::new(), "-O{level}");
        }
    }

    #[test]
    fn the_numbers_of_values_change_nothing() {
        let renamed = MODULE.replace(
            "  v0:i64 = param 0\n  v1:i64 = iconst 3\n  v2:i64 = mul v0, v1\n  ret v2",
            "  v7:i64 = param 0\n  v3:i64 = iconst 3\n  v9:i64 = mul v7, v3\n  ret v9",
        );
        assert_ne!(renamed, MODULE);
        assert_eq!(changed(MODULE, &renamed, 2), Vec::<String>::new());
    }

    #[test]
    fn a_change_reaches_the_functions_it_can_be_inlined_into_and_no_other() {
        let edited = MODULE.replace("v1:i64 = iconst 3", "v1:i64 = iconst 4");
        // At -O2, @leaf can be inlined into @middle, @middle into @top,
        // @top into @main.
        assert_eq!(changed(MODULE, &edited, 2), ["leaf", "middle", "top", "main"]);
        // Without inlining, the callers read only the signature of @leaf.
        assert_eq!(changed(MODULE, &edited, 1), ["leaf"]);
        assert_eq!(changed(MODULE, &edited, 0), ["leaf"]);
        let p = compare(&prints(MODULE, 2), &prints(&edited, 2));
        let top = p.iter().find(|p| p.name == "top").unwrap();
        assert_eq!(top.reasons, ["@middle can be inlined here and changed, through @leaf"]);
        let leaf = p.iter().find(|p| p.name == "leaf").unwrap();
        assert_eq!(leaf.reasons, ["its own code changed"]);
    }

    #[test]
    fn a_noinline_callee_is_read_by_its_signature() {
        let edited = MODULE.replace(
            "fn @shy(i64) -> i64 noinline {\nb0:\n  v0:i64 = param 0\n  ret v0",
            "fn @shy(i64) -> i64 noinline {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 2\n  v2:i64 = add v0, v1\n  ret v2",
        );
        assert_ne!(edited, MODULE);
        assert_eq!(changed(MODULE, &edited, 2), ["shy"]);
        // Its attribute is part of what its callers read.
        let inlinable = MODULE.replace("-> i64 noinline {", "-> i64 {");
        assert_eq!(changed(MODULE, &inlinable, 2), ["shy", "uses_shy", "main"]);
    }

    #[test]
    fn the_alignment_of_the_code_counts() {
        let edited = MODULE.replace("-> i64 noinline {", "-> i64 noinline align 64 {");
        assert_ne!(edited, MODULE);
        assert_eq!(changed(MODULE, &edited, 0)[0], "shy");
    }

    #[test]
    fn read_only_data_is_read_from_o1() {
        let edited = MODULE.replace(r#"@table align 8 = "\x01"#, r#"@table align 8 = "\x02"#);
        assert_ne!(edited, MODULE);
        assert_eq!(changed(MODULE, &edited, 0), Vec::<String>::new());
        assert_eq!(changed(MODULE, &edited, 1), ["reader"]);
        assert_eq!(changed(MODULE, &edited, 2), ["reader", "main"]);
        // Writable data is read at run time: its bytes are no part of the code.
        let counter = MODULE.replace(r#"@counter align 8 = "\x00"#, r#"@counter align 8 = "\x05"#);
        assert_eq!(changed(MODULE, &counter, 2), Vec::<String>::new());
    }

    #[test]
    fn recursive_functions_are_not_inlined() {
        let text = r#"
fn @down(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @down(v4)
  ret v5
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 9
  v1:i64 = call @down(v0)
  ret v1
}
"#;
        let edited = text.replace("v3:i64 = iconst 1", "v3:i64 = iconst 2");
        assert_eq!(changed(text, &edited, 2), ["down"]);
    }

    #[test]
    fn the_settings_change_every_fingerprint() {
        let m = parse::module(MODULE).unwrap();
        let a = module(&m, &Settings::new("x86_64-linux", 2));
        let b = module(&m, &Settings::new("aarch64-linux", 2));
        let mut c_settings = Settings::new("x86_64-linux", 2);
        c_settings.version = "0.0.1".into();
        let c = module(&m, &c_settings);
        for other in [&b, &c] {
            let p = compare(&a, other);
            assert!(p.iter().all(|p| p.changed), "{p:?}");
        }
        let p = compare(&a, &b);
        assert!(p[0].reasons.iter().any(|r| r.contains("target")), "{:?}", p[0].reasons);
    }

    #[test]
    fn fingerprints_are_kept_and_read_back() {
        let a = prints(MODULE, 2);
        assert_eq!(Prints::from_bytes(&a.to_bytes()).unwrap(), a);
        assert!(Prints::from_bytes(&a.to_bytes()[1..]).is_err());
        // New functions are said to be new.
        let mut b = MODULE.to_string();
        b.push_str("\nfn @extra() -> i64 {\nb0:\n  v0:i64 = iconst 1\n  ret v0\n}\n");
        let p = compare(&a, &prints(&b, 2));
        let extra = p.iter().find(|p| p.name == "extra").unwrap();
        assert_eq!(extra.reasons, ["new function"]);
    }
}
