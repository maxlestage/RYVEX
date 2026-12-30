//! The exceptions of the Microsoft convention: `catchswitch`, `catchpad`,
//! `catchret`, `cleanuppad` and `cleanupret`.
//!
//! LLVM keeps the catches and the cleanups of a function, its funclets, in
//! the function, though the run-time library of Microsoft calls each of
//! them on its own while the function waits. This pass takes them out before
//! the translation: each `catchpad` and each `cleanuppad` becomes a function
//! of the module, as [`ryvex_ir::funclets`] says, and what is left of the
//! function has the calls and the landing blocks that every pass knows.
//!
//! - A block belongs to the funclet whose pad every path to it entered last.
//!   A block that several of them reach is copied in each.
//! - What a funclet and the function (or two funclets) have in common is in
//!   the record, one object of the function: the variables (`alloca`) that a
//!   funclet names, the object a catch receives, and each value computed on
//!   one side and read on the other, stored where it is computed and loaded
//!   where it is read.
//! - A phi of the block of a pad has two fields of the record: what comes
//!   (written before the call that may throw, or before the cleanup that
//!   ends), and what the phi is, written by the first funclet that runs.
//! - After a catch (`catchret`), the function goes on where the call that
//!   threw unwound: the catch leaves the number of its `catchret` in the
//!   record, and the landing block jumps to where that goes.
//! - The states and the `try` blocks are numbered as LLVM numbers them, so
//!   that the tables are those of clang.
//!
//! `__try` (`__C_specific_handler`) differs: the body of a `__except` is not
//! a funclet, but a part of the function; its filter is a function already,
//! which reaches the variables of the function through
//! `llvm.localrecover`: they are in the record too, whose address the filter
//! and the `__finally` receive as the frame of the function.
//!
//! - A cleanup in a cleanup is left out, as LLVM leaves it out: the library
//!   ends the program (`terminate`) when an exception leaves a cleanup,
//!   before it runs any other. The calls that unwind to it are plain ones.
//!
//! Refused: a `catchswitch` in a cleanup, an object caught that is aligned
//! beyond 16 bytes, and what reads the frame of the function from a funclet
//! (`va_start`, `llvm.frameaddress`...).

use crate::Error;
use crate::layout::Layout;
use crate::llvm::*;
use ryvex_codegen::Target;
use ryvex_ir::funclets::{CXX, FRAME, HEADER, Handler, SEH, State, To, Try};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The largest alignment of the record, that of the stack.
const ALIGN: u64 = 16;

/// The start of the names this pass gives, which no name of LLVM has.
const MARK: &str = "\u{1}";

fn is_pad(k: &InstKind) -> bool {
    matches!(k, InstKind::CatchPad { .. } | InstKind::CleanupPad { .. })
}

fn callee(k: &InstKind) -> Option<&str> {
    match k {
        InstKind::Call { callee: Operand::Const(Const::Global(n)), .. } => Some(n),
        _ => None,
    }
}

/// The functions of `__try` that reach the frame of another.
fn reaches_frame(name: &str) -> bool {
    ["llvm.localescape", "llvm.localrecover", "llvm.eh.recoverfp"].contains(&name)
}

pub fn has_pads(f: &Function) -> bool {
    f.blocks.iter().any(|b| matches!(b.term, Term::CatchSwitch { .. }) || b.insts.iter().any(|i| is_pad(&i.kind)))
}

/// Whether a module has something for this pass to do.
pub fn needed(m: &Module) -> bool {
    m.functions.iter().any(|f| {
        has_pads(f) || f.blocks.iter().flat_map(|b| &b.insts).any(|i| callee(&i.kind).is_some_and(reaches_frame))
    })
}

/// The module with its funclets as functions.
pub fn outlined(m: &Module, target: Target) -> Result<Module, Error> {
    let lay = Layout::new(&m.types, target, m.datalayout.as_deref())?;
    let mut out = m.clone();
    let mut functions = vec![];
    let mut names: HashSet<String> = m.functions.iter().map(|f| f.name.clone()).collect();
    names.extend(m.globals.iter().map(|g| g.name.clone()).chain(m.aliases.iter().map(|a| a.name.clone())));
    // Where the variables a function lets others reach are in its record.
    let mut escapes: HashMap<String, Vec<u64>> = HashMap::new();
    for f in out.functions {
        let escapes_here = f.blocks.iter().flat_map(|b| &b.insts).any(|i| callee(&i.kind) == Some("llvm.localescape"));
        if !has_pads(&f) && !escapes_here {
            functions.push(f);
            continue;
        }
        let mut work = Outliner::new(&lay, &f, &mut names)?;
        let (made, escaped) = work.run()?;
        escapes.insert(f.name.clone(), escaped);
        functions.extend(made);
    }
    for f in &mut functions {
        recover(f, &escapes)?;
    }
    if functions.iter().any(|f| f.funclets.is_some()) {
        let mut frame = functions[0].clone();
        frame.blocks.clear();
        functions.push(Function {
            name: FRAME.into(),
            linkage: Linkage::External,
            ret: Ty::Void,
            ret_attrs: ParamAttrs::default(),
            params: vec![Param { ty: Ty::Ptr, attrs: ParamAttrs::default(), name: None }],
            varargs: false,
            personality: None,
            attr_groups: vec![],
            string_attrs: vec![],
            section: None,
            code_align: 0,
            attr_words: vec![],
            funclets: None,
            funclet: None,
            ..frame
        });
    }
    out.functions = functions;
    Ok(out)
}

/// A filter or a `__finally` reaches the variables of its parent: the frame
/// it receives is the record.
fn recover(f: &mut Function, escapes: &HashMap<String, Vec<u64>>) -> Result<(), Error> {
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        let refused = |what: &str| Err(Error::new(i.line, format!("@{}: {what} is not supported", f.name)));
        let InstKind::Call { callee: Operand::Const(Const::Global(name)), args, .. } = &i.kind else { continue };
        let offset = match name.as_str() {
            "llvm.eh.recoverfp" => 0,
            "llvm.localrecover" => {
                let of = match args.first().map(|a| &a.value) {
                    Some(Operand::Const(Const::Global(of))) => escapes.get(of),
                    _ => None,
                };
                let k = match args.get(2).map(|a| &a.value) {
                    Some(Operand::Const(Const::Int(k))) => usize::try_from(*k).ok(),
                    Some(Operand::Const(Const::Zero)) => Some(0),
                    _ => None,
                };
                match of.zip(k).and_then(|(of, k)| of.get(k)) {
                    Some(&at) => at,
                    None => return refused("`llvm.localrecover` of what no `llvm.localescape` names"),
                }
            }
            _ => continue,
        };
        let Some(frame) = args.get(1) else { return refused("a frame that is not given") };
        i.kind = gep(frame.value.clone(), offset);
    }
    Ok(())
}

/// `base + offset`, in bytes.
fn gep(base: Operand, offset: u64) -> InstKind {
    InstKind::Gep {
        source: Ty::Int(8),
        base: Typed { ty: Ty::Ptr, value: base },
        indices: vec![Typed { ty: Ty::Int(64), value: Operand::Const(Const::Int(offset as i128)) }],
        nusw: true,
        nuw: true,
    }
}

fn local(name: &str) -> Operand {
    Operand::Local(name.to_string())
}

/// Calls `f` on each operand of an instruction, to change it.
fn operands_mut(k: &mut InstKind, f: &mut dyn FnMut(&mut Operand)) {
    let mut each = |list: &mut [&mut Typed]| list.iter_mut().for_each(|t| f(&mut t.value));
    match k {
        InstKind::Bin { a, b, .. } | InstKind::Icmp { a, b, .. } | InstKind::Fcmp { a, b, .. } => {
            f(a);
            f(b);
        }
        InstKind::FNeg { a, .. } => f(a),
        InstKind::Cast { value, .. } | InstKind::Freeze(value) => each(&mut [value]),
        InstKind::Select { cond, a, b } => each(&mut [cond, a, b]),
        InstKind::Alloca { count, .. } => count.iter_mut().for_each(|t| f(&mut t.value)),
        InstKind::Load { ptr, .. } => each(&mut [ptr]),
        InstKind::Store { value, ptr, .. } | InstKind::AtomicRmw { value, ptr, .. } => each(&mut [value, ptr]),
        InstKind::Gep { base, indices, .. } => {
            f(&mut base.value);
            indices.iter_mut().for_each(|t| f(&mut t.value));
        }
        InstKind::Phi { incoming, .. } => incoming.iter_mut().for_each(|(o, _)| f(o)),
        InstKind::Call { callee, args, .. } => {
            f(callee);
            args.iter_mut().for_each(|a| f(&mut a.value));
        }
        InstKind::ExtractValue { agg, .. } => each(&mut [agg]),
        InstKind::InsertValue { agg, value, .. } => each(&mut [agg, value]),
        InstKind::ExtractElement { vector, index } => each(&mut [vector, index]),
        InstKind::InsertElement { vector, value, index } => each(&mut [vector, value, index]),
        InstKind::ShuffleVector { a, b, mask } => each(&mut [a, b, mask]),
        InstKind::CmpXchg { ptr, cmp, new, .. } => each(&mut [ptr, cmp, new]),
        InstKind::VaArg { list, .. } => each(&mut [list]),
        InstKind::CatchPad { args, .. } => args.iter_mut().for_each(|t| f(&mut t.value)),
        InstKind::Fence { .. }
        | InstKind::LandingPad { .. }
        | InstKind::CleanupPad { .. }
        | InstKind::Unsupported(_) => {}
    }
}

fn term_operand(t: &mut Term) -> Option<&mut Operand> {
    match t {
        Term::Ret(Some(v)) | Term::CondBr(v, ..) | Term::Resume(v) => Some(&mut v.value),
        Term::Switch { value, .. } => Some(&mut value.value),
        Term::IndirectBr(p, _) => Some(&mut p.value),
        _ => None,
    }
}

/// The values an instruction or a terminator reads.
fn reads(k: &InstKind) -> Vec<String> {
    let mut out = vec![];
    operands_mut(&mut k.clone(), &mut |o| {
        if let Operand::Local(n) = o {
            out.push(n.clone());
        }
    });
    out
}

/// A pad: a `cleanuppad`, a `catchpad`, or a `catchswitch`.
struct Pad {
    /// Its block.
    block: usize,
    /// The pad it is in.
    within: Option<usize>,
    kind: PadKind,
    /// The state of the calls that unwind to it.
    state: Option<u32>,
}

enum PadKind {
    Switch {
        handlers: Vec<usize>,
        unwind: Option<usize>,
    },
    /// The `catchswitch` it is of.
    Catch,
    Cleanup,
}

/// Where a value comes from.
struct Def {
    ty: Ty,
    /// Its block; none for a parameter.
    block: Option<usize>,
    place: Place,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// A phi of the block of a `catchswitch`, which no code computes.
    Passed,
    /// The call of an `invoke`: only the block after it has the value.
    Invoke,
    Inst,
    /// A variable in the record, at this offset.
    Record(u64),
}

struct Outliner<'a, 'm> {
    lay: &'a Layout<'m>,
    f: &'a Function,
    seh: bool,
    /// The blocks by name, and those that some path from the entry reaches.
    index: HashMap<&'a str, usize>,
    reached: Vec<bool>,
    /// The blocks of the cleanups in a cleanup, which nothing runs.
    never: HashSet<usize>,
    pads: Vec<Pad>,
    pad_names: HashMap<&'a str, usize>,
    /// The pad a block starts with (or is, for a `catchswitch`).
    pad_of: Vec<Option<usize>>,
    /// The functions made: the pad of each, none for the first, which is
    /// what is left of the function; and their names.
    made: Vec<Option<usize>>,
    names: Vec<String>,
    /// The functions each block is in.
    owners: Vec<BTreeSet<usize>>,
    defs: HashMap<String, Def>,
    states: Vec<State>,
    tries: Vec<Try>,
    /// The `catchswitch` of each `try`, and the function that goes on after
    /// its catches.
    try_pads: Vec<(usize, usize)>,
    /// The bytes of the record, the field of each value that is there, and
    /// of what comes to each phi of a pad.
    size: u64,
    fields: HashMap<String, u64>,
    inbox: HashMap<String, u64>,
    /// The number of each way to go on: the `catchret`s by block, the
    /// `__except`s by pad.
    ways: BTreeMap<usize, u32>,
    /// By function and block, the new names of the values the block loads
    /// (that of a `catchret`: those the function that goes on loads for
    /// it), and the block that ends it when it was cut in two.
    renamed: HashMap<(usize, usize), HashMap<String, String>>,
    moved: HashMap<(usize, usize), String>,
    /// The blocks of a `catchswitch` that every path to each block goes
    /// through.
    dominators: Vec<Option<BTreeSet<usize>>>,
    /// The number of the next name.
    fresh: u32,
}

impl<'a, 'm> Outliner<'a, 'm> {
    fn new(lay: &'a Layout<'m>, f: &'a Function, names: &mut HashSet<String>) -> Result<Outliner<'a, 'm>, Error> {
        let personality = match &f.personality {
            Some(Const::Global(n)) => n.as_str(),
            _ => "",
        };
        let pads = has_pads(f);
        if pads && !matches!(personality, CXX | SEH) {
            return Err(Error::new(
                f.line,
                format!(
                    "@{}: funclets of the personality @{personality} are not supported: those of @{CXX} (C++ and \
                     Rust) and of @{SEH} (`__try`) are",
                    f.name
                ),
            ));
        }
        let mut work = Outliner {
            lay,
            f,
            seh: personality == SEH,
            index: f.blocks.iter().enumerate().map(|(i, b)| (b.name.as_str(), i)).collect(),
            reached: vec![false; f.blocks.len()],
            never: HashSet::new(),
            pads: vec![],
            pad_names: HashMap::new(),
            pad_of: vec![None; f.blocks.len()],
            made: vec![None],
            names: vec![f.name.clone()],
            owners: vec![BTreeSet::new(); f.blocks.len()],
            defs: HashMap::new(),
            states: vec![],
            tries: vec![],
            try_pads: vec![],
            size: HEADER as u64,
            fields: HashMap::new(),
            inbox: HashMap::new(),
            ways: BTreeMap::new(),
            renamed: HashMap::new(),
            moved: HashMap::new(),
            dominators: vec![],
            fresh: 0,
        };
        work.reach()?;
        work.find_pads()?;
        let inner = |p: &&Pad| {
            matches!(p.kind, PadKind::Cleanup)
                && p.within.is_some_and(|of| matches!(work.pads[of].kind, PadKind::Cleanup))
        };
        work.never = work.pads.iter().filter(inner).map(|p| p.block).collect();
        if !work.never.is_empty() {
            (work.pads, work.pad_names) = (vec![], HashMap::new());
            (work.pad_of, work.reached) = (vec![None; f.blocks.len()], vec![false; f.blocks.len()]);
            work.reach()?;
            work.find_pads()?;
        }
        if let Some(p) = work.pads.iter().find(|p| {
            matches!(p.kind, PadKind::Switch { .. })
                && p.within.is_some_and(|of| matches!(work.pads[of].kind, PadKind::Cleanup))
        }) {
            return work.err(
                f.blocks[p.block].line,
                "a `catchswitch` in a cleanup (`cleanuppad`) is not supported: the tables of Microsoft have no \
                 place for it, and the code of LLVM never catches there",
            );
        }
        for p in 0..work.pads.len() {
            if work.is_function(p) {
                let what = if matches!(work.pads[p].kind, PadKind::Catch) { "catch" } else { "cleanup" };
                let mut n = work.made.len();
                let name = loop {
                    let name = format!("{}.{what}.{n}", f.name);
                    if names.insert(name.clone()) {
                        break name;
                    }
                    n += 1000;
                };
                work.made.push(Some(p));
                work.names.push(name);
            }
        }
        Ok(work)
    }

    fn err<T>(&self, line: u32, what: impl std::fmt::Display) -> Result<T, Error> {
        Err(Error::new(line, format!("@{}: {what}", self.f.name)))
    }

    fn block(&self, name: &str) -> Result<usize, Error> {
        match self.index.get(name) {
            Some(&b) => Ok(b),
            None => self.err(self.f.line, format!("no block %{name}")),
        }
    }

    /// The blocks a terminator goes to: those the code goes to, then those
    /// an exception goes to.
    fn next(&self, b: usize) -> Result<(Vec<usize>, Vec<usize>), Error> {
        let (mut next, mut thrown): (Vec<&str>, Vec<&str>) = (vec![], vec![]);
        match &self.f.blocks[b].term {
            Term::Ret(_) | Term::Unreachable | Term::Resume(_) | Term::Unsupported(_) => {}
            Term::Br(t) => next.push(t),
            Term::CondBr(_, t, e) => next.extend([t.as_str(), e]),
            Term::Switch { default, cases, .. } => {
                next.push(default);
                next.extend(cases.iter().map(|c| c.1.as_str()));
            }
            Term::Invoke(t, landing) => {
                next.push(t);
                if !self.never.contains(&self.block(landing)?) {
                    thrown.push(landing);
                }
            }
            Term::CallBr(t, labels) => {
                next.push(t);
                next.extend(labels.iter().map(String::as_str));
            }
            Term::IndirectBr(_, labels) => next.extend(labels.iter().map(String::as_str)),
            Term::CatchSwitch { handlers, unwind, .. } => {
                thrown.extend(handlers.iter().map(String::as_str));
                thrown.extend(unwind.as_deref());
            }
            Term::CatchRet { to, .. } => next.push(to),
            Term::CleanupRet { unwind, .. } => thrown.extend(unwind.as_deref()),
        }
        let find = |list: Vec<&str>| list.into_iter().map(|n| self.block(n)).collect::<Result<Vec<_>, _>>();
        Ok((find(next)?, find(thrown)?))
    }

    fn reach(&mut self) -> Result<(), Error> {
        let mut work = vec![0];
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut self.reached[b], true) {
                let (next, thrown) = self.next(b)?;
                work.extend(next);
                work.extend(thrown);
            }
        }
        Ok(())
    }

    fn blocks(&self) -> impl Iterator<Item = (usize, &'a BasicBlock)> + use<'a> {
        let reached = self.reached.clone();
        self.f.blocks.iter().enumerate().filter(move |(b, _)| reached[*b])
    }

    /// The pads and the pad each is in.
    fn find_pads(&mut self) -> Result<(), Error> {
        let mut within: Vec<Option<&'a str>> = vec![];
        for (b, block) in self.blocks() {
            let mut add = |work: &mut Self, name: &'a str, of: Option<&'a str>, kind| {
                work.pad_names.insert(name, work.pads.len());
                work.pad_of[b] = Some(work.pads.len());
                work.pads.push(Pad { block: b, within: None, kind, state: None });
                within.push(of);
            };
            let first = block.insts.iter().position(|i| !matches!(i.kind, InstKind::Phi { .. }));
            for (k, i) in block.insts.iter().enumerate() {
                let name = i.name.as_deref().unwrap_or("");
                match &i.kind {
                    InstKind::CatchPad { .. } | InstKind::CleanupPad { .. } if first != Some(k) => {
                        return self.err(i.line, "a pad that does not start its block");
                    }
                    InstKind::CatchPad { within, .. } => add(self, name, Some(within), PadKind::Catch),
                    InstKind::CleanupPad { within } => add(self, name, within.as_deref(), PadKind::Cleanup),
                    InstKind::LandingPad { .. } => {
                        return self.err(i.line, "a `landingpad` in a function with funclets");
                    }
                    _ => {}
                }
            }
            if let Term::CatchSwitch { name, within, .. } = &block.term {
                if first.is_some() {
                    return self.err(block.line, "a `catchswitch` that does not start its block");
                }
                add(self, name, within.as_deref(), PadKind::Switch { handlers: vec![], unwind: None });
            }
        }
        for (p, of) in within.into_iter().enumerate() {
            let line = self.f.blocks[self.pads[p].block].line;
            let of = match of.map(|n| self.pad_names.get(n)) {
                None => None,
                Some(Some(&of)) => Some(of),
                Some(None) => return self.err(line, "a pad within one that the function does not have"),
            };
            let switch = of.is_some_and(|of| matches!(self.pads[of].kind, PadKind::Switch { .. }));
            if switch != matches!(self.pads[p].kind, PadKind::Catch) {
                return self.err(line, "a pad that is not within one of the kind it wants");
            }
            self.pads[p].within = of;
            if let Term::CatchSwitch { handlers, unwind, .. } = &self.f.blocks[self.pads[p].block].term {
                let pad_at = |name: &str| -> Result<usize, Error> {
                    match self.pad_of[self.block(name)?] {
                        Some(pad) => Ok(pad),
                        None => self.err(line, format!("%{name} is the block of no pad")),
                    }
                };
                let handlers = handlers.iter().map(|h| pad_at(h)).collect::<Result<_, _>>()?;
                let unwind = unwind.as_deref().map(pad_at).transpose()?;
                self.pads[p].kind = PadKind::Switch { handlers, unwind };
            }
        }
        Ok(())
    }

    /// Whether a pad is a function of its own.
    fn is_function(&self, p: usize) -> bool {
        match self.pads[p].kind {
            PadKind::Switch { .. } => false,
            PadKind::Catch => !self.seh,
            PadKind::Cleanup => true,
        }
    }

    /// The function made for a pad, or the one it is in.
    fn function_of(&self, p: Option<usize>) -> usize {
        let mut p = p;
        while let Some(pad) = p {
            if self.is_function(pad) {
                return self.made.iter().position(|&m| m == Some(pad)).expect("made with the pads");
            }
            p = self.pads[pad].within;
        }
        0
    }

    /// Gives each block to the functions that run it.
    fn assign(&mut self) -> Result<(), Error> {
        let mut work = vec![(0usize, 0usize)];
        while let Some((b, from)) = work.pop() {
            let owner = match self.pad_of[b] {
                Some(p) => self.function_of(Some(p)),
                None => from,
            };
            if !self.owners[b].insert(owner) {
                continue;
            }
            let (next, thrown) = self.next(b)?;
            let block = &self.f.blocks[b];
            let of = |work: &Self, name: &str, cleanup: bool| -> Result<usize, Error> {
                match work.pad_names.get(name) {
                    Some(&p) if matches!(work.pads[p].kind, PadKind::Cleanup) == cleanup => Ok(p),
                    _ => work.err(block.line, format!("%{name} is not the pad to come back from")),
                }
            };
            let to = match &block.term {
                Term::CatchRet { from, .. } => {
                    let p = of(self, from, false)?;
                    if self.function_of(Some(p)) != owner {
                        return self.err(block.line, "a `catchret` out of its catch");
                    }
                    self.function_of(self.pads[p].within)
                }
                Term::CleanupRet { from, .. } => {
                    if self.function_of(Some(of(self, from, true)?)) != owner {
                        return self.err(block.line, "a `cleanupret` out of its cleanup");
                    }
                    owner
                }
                Term::Ret(_) | Term::Resume(_) if owner != 0 => {
                    return self.err(block.line, "a funclet that returns from its function");
                }
                Term::CallBr(..) => {
                    return self.err(block.line, "`callbr` in a function with funclets is not supported");
                }
                _ => owner,
            };
            work.extend(next.into_iter().map(|n| (n, to)));
            work.extend(thrown.into_iter().map(|n| (n, to)));
        }
        Ok(())
    }

    /// The pad an exception that leaves another goes to, `None` out of the
    /// function: for a cleanup, what one of its `cleanupret` says.
    fn leaves_to(&self, p: usize) -> Option<usize> {
        match &self.pads[p].kind {
            PadKind::Switch { unwind, .. } => *unwind,
            PadKind::Catch => self.leaves_to(self.pads[p].within.expect("of a switch")),
            PadKind::Cleanup => self.blocks().find_map(|(_, b)| match &b.term {
                Term::CleanupRet { from, unwind: Some(to) } if self.pad_names.get(from.as_str()) == Some(&p) => {
                    self.pad_of[self.index[to.as_str()]]
                }
                _ => None,
            }),
        }
    }

    /// Numbers the states of a pad and of those that unwind to it, `out`
    /// that of an exception that leaves it.
    fn number(&mut self, p: usize, out: Option<u32>) {
        if self.pads[p].state.is_some() {
            return;
        }
        let state = self.states.len() as u32;
        let cleanup = match self.pads[p].kind {
            PadKind::Cleanup => Some(self.names[self.function_of(Some(p))].clone()),
            _ => None,
        };
        self.states.push(State { to: out, cleanup });
        self.pads[p].state = Some(state);
        // Those of the same pad that an exception leaves for this one.
        let inner: Vec<usize> = (0..self.pads.len())
            .filter(|&q| {
                q != p
                    && !matches!(self.pads[q].kind, PadKind::Catch)
                    && self.pads[q].within == self.pads[p].within
                    && self.leaves_to(q) == Some(p)
            })
            .collect();
        for q in inner {
            self.number(q, Some(state));
        }
        let PadKind::Switch { handlers, unwind } = &self.pads[p].kind else { return };
        let (handlers, unwind) = (handlers.clone(), *unwind);
        let high = self.states.len() as u32 - 1;
        // The states of the handlers: those of a `__except` are the ones
        // around the `__try`.
        let caught = if self.seh {
            out
        } else {
            self.states.push(State { to: out, cleanup: None });
            Some(high + 1)
        };
        // The library looks for the handlers of an exception thrown in a
        // catch after the `try` of that catch: a `try` comes after those in
        // it, and before those in its handlers.
        let t = self.tries.len();
        self.tries.push(Try { low: state, high, catch_high: high, handlers: vec![] });
        self.try_pads.push((p, self.function_of(self.pads[p].within)));
        for &h in &handlers {
            self.pads[h].state = caught;
            let inner: Vec<usize> = (0..self.pads.len())
                .filter(|&q| self.pads[q].within == Some(h) && self.leaves_to(q).is_none_or(|to| Some(to) == unwind))
                .collect();
            for q in inner {
                self.number(q, caught);
            }
        }
        // The states of a `__try` are those that lead to its own.
        let (high, catch_high) = if self.seh { (state, state) } else { (high, self.states.len() as u32 - 1) };
        (self.tries[t].high, self.tries[t].catch_high) = (high, catch_high);
    }

    /// The name of a value of this pass.
    fn name(&mut self, what: &str) -> String {
        self.fresh += 1;
        format!("{MARK}{what}{}", self.fresh)
    }

    /// Room in the record; gives where.
    fn room(&mut self, bytes: u64, align: u64) -> u64 {
        let at = self.size.next_multiple_of(align.clamp(1, ALIGN));
        self.size = at + bytes;
        at
    }

    fn field(&mut self, ty: &Ty) -> Result<u64, Error> {
        Ok(self.room(self.lay.size(ty)?, self.lay.align(ty)?))
    }

    /// The type of what an instruction gives.
    fn type_of(&self, k: &InstKind) -> Result<Ty, Error> {
        let of_vector = |ty: &Ty, e: Ty| match self.lay.resolve(ty) {
            Ok(Ty::Vector(n, _)) => Ty::Vector(*n, Box::new(e)),
            _ => e,
        };
        Ok(match k {
            InstKind::Bin { ty, .. }
            | InstKind::FNeg { ty, .. }
            | InstKind::Load { ty, .. }
            | InstKind::Phi { ty, .. }
            | InstKind::VaArg { ty, .. } => ty.clone(),
            InstKind::Icmp { ty, .. } | InstKind::Fcmp { ty, .. } => of_vector(ty, Ty::Int(1)),
            InstKind::Cast { to, .. } => to.clone(),
            InstKind::Select { a, .. } | InstKind::Freeze(a) => a.ty.clone(),
            InstKind::Alloca { .. } => Ty::Ptr,
            InstKind::Gep { base, indices, .. } => {
                let wide = std::iter::once(base).chain(indices).find(|t| matches!(t.ty, Ty::Vector(..)));
                wide.map_or(Ty::Ptr, |t| of_vector(&t.ty, Ty::Ptr))
            }
            InstKind::Call { ret, .. } => ret.clone(),
            InstKind::ExtractValue { agg, indices } => {
                let mut ty = agg.ty.clone();
                for &i in indices {
                    ty = self.lay.element(&ty, i as u64)?.1;
                }
                ty
            }
            InstKind::InsertValue { agg, .. } => agg.ty.clone(),
            InstKind::ExtractElement { vector, .. } => self.lay.element(&vector.ty, 0)?.1,
            InstKind::InsertElement { vector, .. } => vector.ty.clone(),
            InstKind::ShuffleVector { a, mask, .. } => of_vector(&mask.ty, self.lay.element(&a.ty, 0)?.1),
            InstKind::AtomicRmw { value, .. } => value.ty.clone(),
            InstKind::CmpXchg { cmp, .. } => Ty::Struct(vec![cmp.ty.clone(), Ty::Int(1)], false),
            InstKind::CatchPad { .. } | InstKind::CleanupPad { .. } => Ty::Token,
            InstKind::Store { .. }
            | InstKind::Fence { .. }
            | InstKind::LandingPad { .. }
            | InstKind::Unsupported(_) => Ty::Void,
        })
    }

    fn find_defs(&mut self) -> Result<(), Error> {
        for p in &self.f.params {
            if let Some(name) = &p.name {
                // The bytes of an argument by value are where its address is.
                self.defs.insert(name.clone(), Def { ty: p.ty.clone(), block: None, place: Place::Inst });
            }
        }
        for (b, block) in self.blocks() {
            for (k, i) in block.insts.iter().enumerate() {
                let Some(name) = &i.name else { continue };
                let ty = self.type_of(&i.kind).map_err(|e| Error::new(i.line, e.message))?;
                let place = match &block.term {
                    Term::Invoke(..) if k + 1 == block.insts.len() => Place::Invoke,
                    Term::CatchSwitch { .. } => Place::Passed,
                    _ => Place::Inst,
                };
                self.defs.insert(name.clone(), Def { ty, block: Some(b), place });
            }
        }
        Ok(())
    }

    /// Puts in the record the variables that a funclet names, that a catch
    /// receives, or that `llvm.localescape` names. Gives where those are.
    fn variables(&mut self) -> Result<Vec<u64>, Error> {
        let mut wanted: HashSet<String> = HashSet::new();
        let mut escaped: Vec<String> = vec![];
        for (b, block) in self.blocks() {
            let outside = self.owners[b].iter().any(|&o| o != 0);
            for i in &block.insts {
                let escapes = callee(&i.kind) == Some("llvm.localescape");
                if outside || escapes || is_pad(&i.kind) {
                    wanted.extend(reads(&i.kind));
                }
                if escapes {
                    escaped = reads(&i.kind);
                }
            }
        }
        for i in &self.f.blocks[0].insts {
            let (Some(name), InstKind::Alloca { ty, count, align }) = (&i.name, &i.kind) else { continue };
            let count = match count.as_ref().map(|c| &c.value) {
                None => 1,
                Some(Operand::Const(Const::Int(n))) => *n as u64,
                Some(_) => continue,
            };
            let align = (*align).max(self.lay.align(ty)?);
            if !wanted.contains(name) || align > ALIGN {
                continue;
            }
            let bytes = self.lay.size(ty)?.checked_mul(count).filter(|&n| n < 1 << 30);
            let Some(bytes) = bytes else { return self.err(i.line, "a variable of more than 1 GiB") };
            let at = self.room(bytes, align);
            self.defs.get_mut(name).expect("defined").place = Place::Record(at);
        }
        escaped
            .iter()
            .map(|n| match self.defs.get(n).map(|d| d.place) {
                Some(Place::Record(at)) => Ok(at),
                _ => self.err(self.f.line, format!("%{n}: `llvm.localescape` of what is not a variable of the entry")),
            })
            .collect()
    }

    /// The pads an exception that unwinds to a block comes to without
    /// running any code: that of the block, and after a `catchswitch` those
    /// it goes on to.
    fn chain(&self, to: usize) -> Vec<usize> {
        let mut out = vec![];
        let mut p = self.pad_of[to];
        while let Some(pad) = p.filter(|pad| !out.contains(pad)) {
            out.push(pad);
            p = match self.pads[pad].kind {
                PadKind::Switch { unwind, .. } => unwind,
                _ => None,
            };
        }
        out
    }

    fn phis(&self, b: usize) -> impl Iterator<Item = (&'a str, &'a Ty, &'a [(Operand, String)])> + use<'a> {
        self.f.blocks[b].insts.iter().filter_map(|i| match (&i.name, &i.kind) {
            (Some(name), InstKind::Phi { ty, incoming }) => Some((name.as_str(), ty, &incoming[..])),
            _ => None,
        })
    }

    /// The phis of the `catchswitch`es whose value the first code that runs
    /// at a pad has to keep: that of a handler, the phis of its own; that a
    /// `catchswitch` before it unwinds to, those of that one, when every
    /// path here goes through it.
    fn passed(&self, p: usize) -> Vec<&'a str> {
        let mut out = vec![];
        if let PadKind::Catch = self.pads[p].kind {
            out.extend(self.phis(self.pads[self.pads[p].within.expect("of a switch")].block).map(|x| x.0));
        }
        for q in 0..self.pads.len() {
            let block = self.pads[q].block;
            let here = match self.pads[p].kind {
                PadKind::Catch => self.pads[p].within.expect("of a switch"),
                _ => p,
            };
            let before = q != here && matches!(self.pads[q].kind, PadKind::Switch { .. });
            if before
                && self.chain(block).contains(&here)
                && self.dominators[self.pads[p].block].as_ref().is_some_and(|d| d.contains(&block))
            {
                out.extend(self.phis(block).map(|x| x.0));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// See [`Outliner::dominators`].
    fn find_dominators(&self) -> Result<Vec<Option<BTreeSet<usize>>>, Error> {
        let n = self.f.blocks.len();
        let mut preds = vec![vec![]; n];
        for (b, _) in self.blocks() {
            let (next, thrown) = self.next(b)?;
            next.into_iter().chain(thrown).for_each(|s| preds[s].push(b));
        }
        // Only the blocks of a `catchswitch` matter.
        let switches: BTreeSet<usize> =
            self.pads.iter().filter(|p| matches!(p.kind, PadKind::Switch { .. })).map(|p| p.block).collect();
        let mut doms: Vec<Option<BTreeSet<usize>>> = vec![None; n];
        doms[0] = Some(BTreeSet::new());
        loop {
            let mut changed = false;
            for (b, _) in self.blocks().filter(|&(b, _)| b != 0) {
                let mut new: Option<BTreeSet<usize>> = None;
                for d in preds[b].iter().filter_map(|&p| doms[p].as_ref()) {
                    new = Some(new.map_or_else(|| d.clone(), |n| n.intersection(d).copied().collect()));
                }
                if let Some(new) = &mut new
                    && switches.contains(&b)
                {
                    new.insert(b);
                }
                if new != doms[b] {
                    doms[b] = new;
                    changed = true;
                }
            }
            if !changed {
                return Ok(doms);
            }
        }
    }

    /// Whether the function `g` reads `name` in block `b` from its record,
    /// and not as a value of its own. After a catch, the function that goes
    /// on does not have the block `b`.
    fn is_far(&self, name: &str, b: usize, g: usize) -> bool {
        let Some(def) = self.defs.get(name) else { return false };
        match (def.place, def.block) {
            (Place::Record(_), Some(at)) => g != 0 || at != b,
            (Place::Passed, _) => true,
            (_, None) => g != 0,
            (Place::Invoke, Some(at)) => self.owners[at] != BTreeSet::from([g]),
            (Place::Inst, Some(at)) => {
                let own = at == b && self.owners[at].contains(&g);
                !own && self.owners[at] != BTreeSet::from([g])
            }
        }
    }

    /// The values a block reads, each with the function that reads it: a
    /// phi reads in the block a path comes from, or, after a catch, in the
    /// function that goes on.
    fn reads_of(&self, b: usize) -> Result<Vec<(String, usize)>, Error> {
        let block = &self.f.blocks[b];
        let mut out = vec![];
        let mut here = vec![];
        if !matches!(block.term, Term::CatchSwitch { .. }) {
            for i in block.insts.iter().filter(|i| !matches!(i.kind, InstKind::Phi { .. }) && !is_pad(&i.kind)) {
                here.extend(reads(&i.kind));
            }
        }
        if let Some(Operand::Local(n)) = term_operand(&mut block.term.clone()) {
            here.push(n.clone());
        }
        let (next, thrown) = self.next(b)?;
        let mut from = |to: usize| {
            self.phis(to).for_each(|(_, _, incoming)| {
                here.extend(incoming.iter().filter(|i| i.1 == block.name).filter_map(|i| match &i.0 {
                    Operand::Local(n) => Some(n.clone()),
                    _ => None,
                }))
            })
        };
        match &block.term {
            Term::CatchRet { from: pad, .. } => {
                let to = self.function_of(self.pads[self.pad_names[pad.as_str()]].within);
                for (_, _, incoming) in self.phis(next[0]) {
                    for i in incoming.iter().filter(|i| i.1 == block.name) {
                        if let Operand::Local(n) = &i.0 {
                            out.push((n.clone(), to));
                        }
                    }
                }
            }
            Term::CatchSwitch { .. } => {}
            _ => next.iter().chain(&thrown).for_each(|&n| from(n)),
        }
        if matches!(block.term, Term::Invoke(..) | Term::CleanupRet { .. }) {
            here.extend(self.sent(b, thrown.first().copied())?.into_iter().filter_map(|s| match s.2 {
                Operand::Local(n) => Some(n),
                _ => None,
            }));
        }
        for &g in &self.owners[b] {
            out.extend(here.iter().map(|n| (n.clone(), g)));
        }
        Ok(out)
    }

    /// Adds to `out` what the phis of the block of a pad get from the block
    /// `from`: a phi of the `catchswitch` before, what comes to it.
    fn incoming(&self, block: usize, from: &str, out: &mut Vec<(String, Ty, Operand)>) -> Result<(), Error> {
        let before = out.clone();
        for (name, ty, incoming) in self.phis(block) {
            let Some((v, _)) = incoming.iter().find(|i| i.1 == from) else {
                return self.err(self.f.blocks[block].line, format!("a phi of a pad has no value from %{from}"));
            };
            let v = match v {
                Operand::Local(n) => before.iter().find(|x| x.0 == *n).map_or_else(|| v.clone(), |x| x.2.clone()),
                v => v.clone(),
            };
            out.push((name.to_string(), ty.clone(), v));
        }
        Ok(())
    }

    /// What a block writes in the record before an exception leaves it for
    /// the pad of `to`: where, the type, the value.
    fn sent(&self, b: usize, to: Option<usize>) -> Result<Vec<(String, Ty, Operand)>, Error> {
        let Some(to) = to else { return Ok(vec![]) };
        let mut out: Vec<(String, Ty, Operand)> = vec![];
        let mut from = self.f.blocks[b].name.as_str();
        let chain = self.chain(to);
        for &p in &chain {
            let block = self.pads[p].block;
            self.incoming(block, from, &mut out)?;
            from = &self.f.blocks[block].name;
            if let PadKind::Switch { handlers, .. } = &self.pads[p].kind {
                for &h in handlers {
                    self.incoming(self.pads[h].block, from, &mut out)?;
                }
            }
        }
        // The phis that a pad on the way keeps though this path does not
        // go through their `catchswitch`: they stay what they are.
        for &p in &chain {
            let handlers = match &self.pads[p].kind {
                PadKind::Switch { handlers, .. } => handlers.clone(),
                _ => vec![p],
            };
            for h in handlers {
                for name in self.passed(h) {
                    if self.fields.contains_key(name) && !out.iter().any(|x| x.0 == name) {
                        out.push((name.to_string(), self.defs[name].ty.clone(), local(name)));
                    }
                }
            }
        }
        Ok(out)
    }

    fn run(&mut self) -> Result<(Vec<Function>, Vec<u64>), Error> {
        self.assign()?;
        for p in 0..self.pads.len() {
            let top = !matches!(self.pads[p].kind, PadKind::Catch) && self.pads[p].within.is_none();
            if top && self.leaves_to(p).is_none() {
                self.number(p, None);
            }
        }
        let numbered = |p: &&Pad| p.state.is_some() || matches!(p.kind, PadKind::Catch);
        if let Some(p) = self.pads.iter().find(|p| !numbered(p)) {
            return self.err(self.f.blocks[p.block].line, "a pad that no exception leaves the function by");
        }
        self.dominators = self.find_dominators()?;
        self.find_defs()?;
        let escaped = self.variables()?;
        // The phis of the pads, and the values read far from where they are.
        for p in 0..self.pads.len() {
            for (name, ty, _) in self.phis(self.pads[p].block) {
                let at = self.field(ty)?;
                self.inbox.insert(name.to_string(), at);
            }
        }
        // A phi of a `catchswitch` read somewhere has to be sent through
        // more blocks, which then read it: until nothing is new.
        loop {
            let before = self.fields.len();
            for (b, _) in self.blocks() {
                for (name, g) in self.reads_of(b)? {
                    let place = self.defs.get(&name).map(|d| d.place);
                    let field = self.is_far(&name, b, g) && !matches!(place, Some(Place::Record(_)) | None);
                    if field && !self.fields.contains_key(&name) {
                        let ty = self.defs[&name].ty.clone();
                        let at = self.field(&ty)?;
                        self.fields.insert(name, at);
                    }
                }
            }
            if self.fields.len() == before {
                break;
            }
        }
        for (b, block) in self.blocks() {
            if let Term::CatchRet { .. } = block.term
                && !self.seh
            {
                self.ways.insert(b, self.ways.len() as u32 + 1);
            }
        }
        if self.seh {
            for p in 0..self.pads.len() {
                if matches!(self.pads[p].kind, PadKind::Catch) {
                    self.ways.insert(p, self.ways.len() as u32 + 1);
                }
            }
        }
        self.handlers()?;
        let mut out = vec![];
        for g in 0..self.made.len() {
            out.push(self.function(g)?);
        }
        Ok((out, escaped))
    }

    /// The handlers of the `try` blocks.
    fn handlers(&mut self) -> Result<(), Error> {
        for t in 0..self.tries.len() {
            let PadKind::Switch { handlers, .. } = &self.pads[self.try_pads[t].0].kind else { unreachable!() };
            for &h in handlers {
                let block = &self.f.blocks[self.pads[h].block];
                let pad = block.insts.iter().find(|i| is_pad(&i.kind)).expect("the block of a pad");
                let InstKind::CatchPad { args, .. } = &pad.kind else {
                    return self.err(block.line, "a handler that is not a `catchpad`");
                };
                let symbol = |o: &Operand| match o {
                    Operand::Const(Const::Null | Const::Zero) => Ok(None),
                    Operand::Const(Const::Global(n)) => Ok(Some(crate::consts::symbol(n))),
                    _ => self.err(pad.line, "a `catchpad` of what is not a global"),
                };
                let args: Vec<&Operand> = args.iter().map(|a| &a.value).collect();
                let handler = match (&args[..], self.seh) {
                    ([filter], true) => {
                        let ty = match filter {
                            Operand::Const(Const::Int(1)) => None,
                            filter => symbol(filter)?,
                        };
                        Handler { flags: 0, ty, object: None, to: To::Here(self.ways[&h]) }
                    }
                    ([ty, flags, object], false) => {
                        let flags = match flags {
                            Operand::Const(Const::Int(k)) => u32::try_from(*k).ok(),
                            Operand::Const(Const::Zero) => Some(0),
                            _ => None,
                        };
                        let Some(flags) = flags else { return self.err(pad.line, "the flags of a `catchpad`") };
                        let object = match object {
                            Operand::Const(Const::Null | Const::Zero) => None,
                            Operand::Local(n) => match self.defs.get(n).map(|d| d.place) {
                                Some(Place::Record(at)) => Some(at as u32),
                                _ => {
                                    return self.err(
                                        pad.line,
                                        "a catch of an object that is not a variable of the entry, or that is \
                                         aligned beyond 16 bytes, is not supported",
                                    );
                                }
                            },
                            _ => return self.err(pad.line, "the object of a `catchpad`"),
                        };
                        let name = crate::consts::symbol(&self.names[self.function_of(Some(h))]);
                        Handler { flags, ty: symbol(ty)?, object, to: To::Funclet(name) }
                    }
                    _ => return self.err(pad.line, "a `catchpad` of another personality"),
                };
                self.tries[t].handlers.push(handler);
            }
        }
        Ok(())
    }

    /// The code of a function: what is left of the function (0), or a
    /// funclet.
    fn function(&mut self, g: usize) -> Result<Function, Error> {
        let record = format!("{MARK}record");
        let mut blocks = vec![];
        let mut landings: Vec<usize> = vec![];
        let mut ways: BTreeSet<usize> = BTreeSet::new();
        for (b, block) in self.blocks() {
            if self.owners[b].contains(&g) && !matches!(block.term, Term::CatchSwitch { .. }) {
                self.copy(g, b, &record, &mut blocks, &mut landings)?;
            }
        }
        // The landing blocks: which way the catch, or the `__except`, went.
        for to in landings {
            let state = self.pads[to].state.expect("numbered");
            let line = self.f.blocks[self.pads[to].block].line;
            let mut cases = vec![];
            let mut around = Some(state);
            while let (true, Some(s)) = (self.seh, around) {
                let of = self.tries.iter().position(|t| t.low == s);
                for h in of.map(|t| &self.tries[t].handlers[..]).unwrap_or(&[]) {
                    let To::Here(n) = h.to else { unreachable!("a `__except`") };
                    let pad = *self.ways.iter().find(|w| *w.1 == n).expect("numbered").0;
                    cases.push((Const::Int(n as i128), self.f.blocks[self.pads[pad].block].name.clone()));
                }
                around = self.states[s as usize].to;
            }
            for (&b, &n) in self.ways.iter().filter(|_| !self.seh) {
                let Term::CatchRet { from, .. } = &self.f.blocks[b].term else { unreachable!() };
                let switch = self.pads[self.pad_names[from.as_str()]].within.expect("of a switch");
                let t = self.try_pads.iter().position(|t| t.0 == switch).expect("numbered");
                let (within, t) = (self.try_pads[t].1, &self.tries[t]);
                if within == g && (t.low..=t.high).contains(&state) {
                    cases.push((Const::Int(n as i128), format!("{MARK}way{b}")));
                    ways.insert(b);
                }
            }
            let mut insts = vec![Inst {
                name: None,
                kind: InstKind::LandingPad { cleanup: false, clauses: vec![LandingClause::State(state)] },
                line,
            }];
            let trap = format!("{MARK}lost{to}");
            let term = if cases.is_empty() {
                Term::Unreachable
            } else {
                let way = self.name("way.");
                insts.push(load(&way, Ty::Int(64), local(&record), 8, line));
                blocks.push(BasicBlock { name: trap.clone(), insts: vec![], term: Term::Unreachable, line });
                Term::Switch { value: Typed { ty: Ty::Int(64), value: local(&way) }, default: trap, cases }
            };
            blocks.push(BasicBlock { name: format!("{MARK}land{to}"), insts, term, line });
        }
        // After each catch: what the phis read, then where it goes.
        for b in ways {
            let line = self.f.blocks[b].line;
            let to = self.next(b)?.0[0];
            let mut insts = vec![];
            let mut far = HashMap::new();
            for (name, of) in self.reads_of(b)? {
                if of == g && self.is_far(&name, usize::MAX, g) && !far.contains_key(&name) {
                    let new = self.fetch(&name, &record, &mut insts, line);
                    far.insert(name, new);
                }
            }
            self.renamed.insert((g, b), far);
            self.moved.insert((g, b), format!("{MARK}way{b}"));
            let term = Term::Br(self.f.blocks[to].name.clone());
            blocks.push(BasicBlock { name: format!("{MARK}way{b}"), insts, term, line });
        }
        self.finish(g, record, blocks)
    }

    /// The value of a name that is in the record: loads it, or computes its
    /// address. Gives its new name.
    fn fetch(&mut self, name: &str, record: &str, insts: &mut Vec<Inst>, line: u32) -> String {
        let new = self.name("read.");
        let def = &self.defs[name];
        if let Place::Record(at) = def.place {
            insts.push(Inst { name: Some(new.clone()), kind: gep(local(record), at), line });
            return new;
        }
        let ty = def.ty.clone();
        self.load(&new, ty, record, self.fields[name], insts, line);
        new
    }

    fn load(&mut self, name: &str, ty: Ty, record: &str, at: u64, insts: &mut Vec<Inst>, line: u32) {
        let place = self.name("at.");
        insts.push(Inst { name: Some(place.clone()), kind: gep(local(record), at), line });
        insts.push(load(name, ty, local(&place), 1 << at.trailing_zeros().min(4), line));
    }

    fn store(&mut self, v: Operand, ty: Ty, record: &str, at: u64, insts: &mut Vec<Inst>, line: u32) {
        let place = self.name("at.");
        insts.push(Inst { name: Some(place.clone()), kind: gep(local(record), at), line });
        let ptr = Typed { ty: Ty::Ptr, value: local(&place) };
        let kind = InstKind::Store {
            value: Typed { ty, value: v },
            ptr,
            atomic: false,
            weak: false,
            volatile: false,
            align: 1 << at.trailing_zeros().min(4),
        };
        insts.push(Inst { name: None, kind, line });
    }

    /// Copies a block in the function `g`.
    fn copy(
        &mut self,
        g: usize,
        b: usize,
        record: &str,
        blocks: &mut Vec<BasicBlock>,
        landings: &mut Vec<usize>,
    ) -> Result<(), Error> {
        let block = &self.f.blocks[b];
        let line = block.line;
        let pad = self.pad_of[b];
        let thrown = self.next(b)?.1;
        let mut insts: Vec<Inst> = vec![];
        let mut phis: Vec<Inst> = vec![];
        // The values of a pad that come from the record.
        if let Some(p) = pad {
            for (name, ty, _) in self.phis(b) {
                self.load(name, ty.clone(), record, self.inbox[name], &mut insts, line);
            }
            for name in self.passed(p) {
                if let Some(&at) = self.fields.get(name) {
                    let (new, ty) = (self.name("passed."), self.defs[name].ty.clone());
                    self.load(&new, ty.clone(), record, self.inbox[name], &mut insts, line);
                    self.store(local(&new), ty, record, at, &mut insts, line);
                }
            }
        }
        // Those that others read.
        let keep = |work: &mut Self, name: &str, insts: &mut Vec<Inst>| {
            if let (Some(&at), Some(def)) = (work.fields.get(name), work.defs.get(name)) {
                let ty = def.ty.clone();
                work.store(local(name), ty, record, at, insts, line);
            }
        };
        if b == 0 && g == 0 {
            for p in self.f.params.iter().filter_map(|p| p.name.as_deref()) {
                keep(self, p, &mut insts);
            }
        }
        if pad.is_some() {
            for (name, _, _) in self.phis(b) {
                keep(self, name, &mut insts);
            }
        } else {
            for i in block.insts.iter().filter(|i| matches!(i.kind, InstKind::Phi { .. })) {
                phis.push(i.clone());
                keep(self, i.name.as_deref().unwrap_or(""), &mut insts);
            }
        }
        // Those this block reads from elsewhere.
        let mut far: HashMap<String, String> = HashMap::new();
        let mut wanted: Vec<String> = self.reads_of(b)?.into_iter().filter(|r| r.1 == g).map(|r| r.0).collect();
        // A `catchret` of a `__except` goes on in the function itself, and
        // what the others give to a phi is read where the function goes on.
        if let (Term::CatchRet { .. }, false) = (&block.term, self.seh) {
            let here: HashSet<String> = block.insts.iter().flat_map(|i| reads(&i.kind)).collect();
            wanted.retain(|n| here.contains(n));
        }
        for name in wanted {
            // The result of an `invoke` is read in the block after it.
            let own = self.defs.get(&name).is_some_and(|d| d.place == Place::Invoke && d.block == Some(b));
            if self.is_far(&name, b, g) && !own && !far.contains_key(&name) {
                let new = self.fetch(&name, record, &mut insts, line);
                far.insert(name, new);
            }
        }
        let rename = |o: &mut Operand| {
            if let Operand::Local(n) = o
                && let Some(new) = far.get(n)
            {
                *n = new.clone();
            }
        };
        let mut term = block.term.clone();
        if let Some(o) = term_operand(&mut term) {
            rename(o);
        }
        let last = match block.term {
            Term::Invoke(..) => block.insts.len().checked_sub(1),
            _ => None,
        };
        // What the pad an exception goes to reads.
        let sent = self.sent(b, thrown.first().copied())?;
        let send = |work: &mut Self, insts: &mut Vec<Inst>| {
            for (name, ty, mut v) in sent.clone() {
                // Itself: what the pad keeps is what the record has.
                rename(&mut v);
                work.store(v, ty, record, work.inbox[&name], insts, line);
            }
        };
        for (k, i) in block.insts.iter().enumerate() {
            if matches!(i.kind, InstKind::Phi { .. }) || is_pad(&i.kind) {
                continue;
            }
            if last == Some(k) {
                send(self, &mut insts);
            }
            let mut new = i.clone();
            operands_mut(&mut new.kind, &mut |o| rename(o));
            if let Some(name) = callee(&i.kind) {
                match name {
                    "llvm.localescape" => continue,
                    "llvm.localaddress" => new.kind = gep(local(record), 0),
                    "llvm.eh.exceptioncode" => {
                        self.load(i.name.as_deref().unwrap_or(""), Ty::Int(32), record, 8, &mut insts, i.line);
                        continue;
                    }
                    _ if g != 0
                        && [
                            "llvm.va_start",
                            "llvm.frameaddress",
                            "llvm.returnaddress",
                            "llvm.addressofreturnaddress",
                        ]
                        .iter()
                        .any(|n| name.starts_with(n)) =>
                    {
                        return self.err(i.line, format!("`{name}` in a catch or a cleanup is not supported"));
                    }
                    _ => {}
                }
            }
            if let Some(name) = i.name.as_deref()
                && let Some(Def { place: Place::Record(at), .. }) = self.defs.get(name)
            {
                new.kind = gep(local(record), *at);
            }
            insts.push(new);
            if last != Some(k)
                && let Some(name) = &i.name
            {
                keep(self, name, &mut insts);
            }
        }
        let mut after = None;
        term = match term {
            Term::Invoke(to, _) => {
                let pad = match thrown.first() {
                    // To a cleanup in the cleanup it is in.
                    None => None,
                    Some(&t) => match self.pad_of[t].filter(|&p| !matches!(self.pads[p].kind, PadKind::Catch)) {
                        None => return self.err(line, "an `invoke` that unwinds to no pad"),
                        pad => pad,
                    },
                };
                // The result, kept once the call came back.
                let result = block.insts.last().and_then(|i| i.name.clone()).filter(|n| self.fields.contains_key(n));
                let to = match result {
                    None => to,
                    Some(result) => {
                        let mut kept = vec![];
                        keep(self, &result, &mut kept);
                        let next = format!("{MARK}after{b}");
                        after = Some(BasicBlock { name: next.clone(), insts: kept, term: Term::Br(to), line });
                        next
                    }
                };
                // An exception that leaves a funclet: the state of the
                // calls of the funclet, which unwinds as this one does.
                let leaves = |p: usize| {
                    let within = self.pads[p].within;
                    self.function_of(within) != g || (g != 0 && within.is_none())
                };
                match pad {
                    None => Term::Br(to),
                    Some(pad) if leaves(pad) => {
                        let out = self.made[g].and_then(|p| self.leaves_to(p));
                        let cleanup = self.made[g].is_some_and(|p| matches!(self.pads[p].kind, PadKind::Cleanup));
                        if g == 0 || (!cleanup && out != Some(pad)) {
                            return self.err(line, "an `invoke` that does not unwind as the funclet it is in");
                        }
                        Term::Br(to)
                    }
                    Some(pad) => {
                        if !landings.contains(&pad) {
                            landings.push(pad);
                        }
                        Term::Invoke(to, format!("{MARK}land{pad}"))
                    }
                }
            }
            Term::CatchRet { to, .. } if self.seh => Term::Br(to),
            Term::CatchRet { .. } => {
                let way = Operand::Const(Const::Int(self.ways[&b] as i128));
                self.store(way, Ty::Int(64), record, 0, &mut insts, line);
                Term::Ret(None)
            }
            Term::CleanupRet { .. } => {
                send(self, &mut insts);
                Term::Ret(None)
            }
            term => term,
        };
        phis.append(&mut insts);
        self.renamed.insert((g, b), far);
        blocks.push(BasicBlock { name: block.name.clone(), insts: phis, term, line });
        if let Some(after) = after {
            self.moved.insert((g, b), after.name.clone());
            blocks.push(after);
        }
        Ok(())
    }

    /// The function `g`, its blocks copied: its phis name the blocks and the
    /// values it has.
    fn finish(&self, g: usize, record: String, mut blocks: Vec<BasicBlock>) -> Result<Function, Error> {
        for i in blocks.iter_mut().flat_map(|b| &mut b.insts) {
            let InstKind::Phi { incoming, .. } = &mut i.kind else { continue };
            let mut new = vec![];
            for (mut v, from) in std::mem::take(incoming) {
                let Some(&b) = self.index.get(from.as_str()) else { continue };
                let Some(far) = self.renamed.get(&(g, b)) else { continue };
                if let Operand::Local(n) = &mut v
                    && let Some(to) = far.get(n)
                {
                    *n = to.clone();
                }
                new.push((v, self.moved.get(&(g, b)).cloned().unwrap_or(from)));
            }
            *incoming = new;
        }
        let mut f = Function { blocks: vec![], ..self.f.clone() };
        let line = f.line;
        let entry = format!("{MARK}entry");
        let mut insts = vec![];
        let start = match self.made[g] {
            None => 0,
            Some(p) => self.pads[p].block,
        };
        if g == 0 {
            // The record, whose address the function gives away when it has
            // funclets.
            let ty = Ty::Array(self.size.next_multiple_of(8), Box::new(Ty::Int(8)));
            insts.push(Inst {
                name: Some(record.clone()),
                kind: InstKind::Alloca { ty, count: None, align: ALIGN },
                line,
            });
            if !self.pads.is_empty() {
                let arg = Arg { ty: Ty::Ptr, attrs: ParamAttrs::default(), value: local(&record) };
                insts.push(Inst {
                    name: None,
                    kind: InstKind::Call {
                        ret: Ty::Void,
                        ret_attrs: ParamAttrs::default(),
                        sig: None,
                        callee: Operand::Const(Const::Global(FRAME.into())),
                        args: vec![arg],
                    },
                    line,
                });
                f.funclets =
                    Some(Box::new(ryvex_ir::Funclets { states: self.states.clone(), tries: self.tries.clone() }));
                for s in f.funclets.iter_mut().flat_map(|all| &mut all.states) {
                    s.cleanup = s.cleanup.as_deref().map(crate::consts::symbol);
                }
            }
            // The variables of the entry stay in its first block.
            let first = blocks.iter_mut().find(|b| b.name == self.f.blocks[0].name).expect("the entry");
            insts.append(&mut first.insts);
            first.insts = insts;
            let at = blocks.iter().position(|b| b.name == self.f.blocks[0].name).expect("the entry");
            blocks.swap(0, at);
        } else {
            f.name = self.names[g].clone();
            f.linkage = Linkage::Internal;
            f.ret = Ty::Void;
            f.ret_attrs = ParamAttrs::default();
            f.params = vec![Param { ty: Ty::Ptr, attrs: ParamAttrs::default(), name: Some(record) }];
            f.varargs = false;
            let parent = crate::consts::symbol(&self.f.name);
            let within = self.tries.iter().zip(&self.try_pads).find_map(|(_, &(switch, within))| {
                let pad = self.made[g].expect("a funclet");
                (self.pads[pad].within == Some(switch) && matches!(self.pads[pad].kind, PadKind::Catch))
                    .then(|| crate::consts::symbol(&self.names[within]))
            });
            f.funclet = Some(Box::new(ryvex_ir::Funclet { parent, within }));
            blocks.insert(
                0,
                BasicBlock { name: entry, insts: vec![], term: Term::Br(self.f.blocks[start].name.clone()), line },
            );
        }
        f.blocks = blocks;
        Ok(f)
    }
}

/// `load ty, ptr %from`.
fn load(name: &str, ty: Ty, from: Operand, align: u64, line: u32) -> Inst {
    let ptr = Typed { ty: Ty::Ptr, value: from };
    Inst { name: Some(name.to_string()), kind: InstKind::Load { ty, ptr, atomic: false, volatile: false, align }, line }
}
