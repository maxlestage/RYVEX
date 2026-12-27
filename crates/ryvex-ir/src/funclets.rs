//! Funclets: the cleanups and the catches of the exceptions of Microsoft, as
//! functions of their own.
//!
//! The run-time library of Microsoft (`__CxxFrameHandler3` of C++ and of
//! Rust, `__C_specific_handler` of `__try`) does not come back in a function
//! to run its cleanups and its handlers: it calls each of them, a funclet,
//! while the function that throws is still on the stack, and gives it the
//! frame of the function it belongs to, its parent. A catch says where its
//! parent goes on. The library knows what to call from tables: the states
//! of the function (each the cleanup to run when an exception leaves it,
//! and the state it leaves it for), its `try` blocks (the states they
//! cover, their handlers), and the state of each call.
//!
//! In the IR, the parent and its funclets are functions of the module, which
//! every pass sees as it sees any other: no value goes from one to the other
//! but through memory. That memory is one slot of the parent, its record,
//! whose address the parent gives away as it starts (a call of [`FRAME`],
//! which no pass knows, and which makes no code): a store to it before a
//! call may be read by the call, a load after a call may read what the call
//! wrote, so no pass keeps in a register what a funclet reads or writes. A
//! funclet is a function that takes the address of the record and gives
//! nothing back.
//!
//! - The parent says its states and its `try` blocks ([`Function::funclets`]),
//!   which name the funclets.
//! - A funclet says whose it is ([`Function::funclet`]).
//! - A call that is in a state ends its block with `invoke`, as every call
//!   that may unwind, and its landing block starts with `landingpad state
//!   N`. That is where the function goes on after a catch stopped the
//!   exception: the catch wrote in the first 8 bytes of the record which way
//!   to go, and the landing block reads them. When no catch may bring the
//!   function there, the block is a `trap`.
//! - A call in no state of its own is a plain one.
//!
//! ```text
//! fn @f() personality @__CxxFrameHandler3 funclets [state none, state none, try 0 to 0 until 1, catch 64 null funclet @f.catch] {
//! b0:
//!   v0:ptr = slot 16, 8
//!   call @__ryvex_funclet_frame(v0)
//!   call @may_throw()
//!   invoke b1, b2
//! b1:
//!   ret
//! b2:
//!   v3:ptr = landingpad state 0
//!   jump b1
//! }
//! fn @f.catch(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f noinline {
//! b0:
//!   ret
//! }
//! ```
//!
//! The parent is never inlined, nor a funclet, and nothing calls a funclet
//! or takes its address. A module that says something else is refused by
//! [`crate::verify`]; a backend that does not write those tables refuses the
//! functions that need them (all but that of Windows on x86-64).

use crate::{Clause, Error, Function, Inst, Linkage, Module, Result, Term, Type, Value};
use std::collections::{HashMap, HashSet};

/// The function a parent gives the address of its record to as it starts:
/// no function, and no code.
pub const FRAME: &str = "__ryvex_funclet_frame";

/// The bytes at the start of a record: which way the parent goes on (8
/// bytes), then the code of the exception a `__except` stopped (8 bytes).
pub const HEADER: u32 = 16;

/// The personality of the exceptions of C++ (and of Rust).
pub const CXX: &str = "__CxxFrameHandler3";
/// The personality of `__try`.
pub const SEH: &str = "__C_specific_handler";

/// A state of a function: where a call may be when it throws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The state an exception that leaves this one goes to, a lower one;
    /// none when it leaves the function.
    pub to: Option<u32>,
    /// The cleanup to run then.
    pub cleanup: Option<String>,
}

/// A `try` block: the states `low` to `high` are in it, those from
/// `high + 1` to `catch_high` in its handlers. A `__try` has one, `low`,
/// which the states in it lead to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Try {
    pub low: u32,
    pub high: u32,
    pub catch_high: u32,
    pub handlers: Vec<Handler>,
}

/// A handler of a `try` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    /// What the library of C++ is told of the type: 1 `const`, 2 `volatile`,
    /// 8 by reference, 64 `catch (...)`.
    pub flags: u32,
    /// The type descriptor of what it catches, or the filter of a
    /// `__except`; none for everything.
    pub ty: Option<String>,
    /// Where the object caught goes in the record.
    pub object: Option<u32>,
    pub to: To,
}

/// Where a handler is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// A funclet.
    Funclet(String),
    /// The parent itself goes on, with this number at the start of its
    /// record, as if a catch had written it, and the code of the exception
    /// after it: `__except`.
    Here(u32),
}

/// The states and the `try` blocks of a parent. The library takes the first
/// one that has the state of the call: a `try` comes after those in it. And
/// for an exception thrown in a catch it looks after the `try` of that
/// catch: a `try` in a handler comes after the one of the handler.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Funclets {
    pub states: Vec<State>,
    pub tries: Vec<Try>,
}

/// What a funclet is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Funclet {
    /// The parent, whose record it is given.
    pub parent: String,
    /// For a catch, the function that goes on after it: the parent, or the
    /// catch the `try` block is in. None for a cleanup.
    pub within: Option<String>,
}

impl Funclets {
    /// The funclets, cleanups first.
    pub fn names(&self) -> Vec<&str> {
        let cleanups = self.states.iter().filter_map(|s| s.cleanup.as_deref());
        let handlers = self.tries.iter().flat_map(|t| &t.handlers).filter_map(|h| match &h.to {
            To::Funclet(name) => Some(name.as_str()),
            To::Here(_) => None,
        });
        cleanups.chain(handlers).collect()
    }

    /// Every symbol the tables name: the funclets, the types, the filters.
    pub fn symbols(&self) -> Vec<&str> {
        let types = self.tries.iter().flat_map(|t| &t.handlers).filter_map(|h| h.ty.as_deref());
        self.names().into_iter().chain(types).collect()
    }

    /// The `try` block a catch is of, and the state of the calls of the
    /// catch that say none.
    pub fn try_of(&self, funclet: &str) -> Option<(&Try, u32)> {
        let of = |h: &Handler| matches!(&h.to, To::Funclet(name) if name == funclet);
        self.tries.iter().find(|t| t.handlers.iter().any(of)).map(|t| (t, t.high + 1))
    }
}

impl Function {
    /// The symbols the tables of the function name ([`Funclets::symbols`]).
    pub fn funclet_symbols(&self) -> Vec<&str> {
        self.funclets.as_deref().map(Funclets::symbols).unwrap_or_default()
    }

    /// The state of the calls that unwind to a landing block, `None` for
    /// one of the Itanium ABI.
    pub fn landing_state(&self, b: crate::Block) -> Option<u32> {
        match self.inst(*self.block(b).insts.first()?) {
            Inst::LandingPad { clauses, .. } => match clauses[..] {
                [Clause::State(s)] => Some(s),
                _ => None,
            },
            _ => None,
        }
    }

    /// The record of a parent: the slot it gives to [`FRAME`].
    pub fn funclet_record(&self) -> Option<Value> {
        self.funclets.as_ref()?;
        self.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| match self.inst(v) {
            Inst::Call(name, args, _) if name == FRAME => args.first().copied(),
            _ => None,
        })
    }
}

/// Checks what a function alone says of its funclets.
pub(crate) fn check(f: &Function) -> Result<()> {
    let err = |msg: String| Err(Error::new(format!("@{}: {msg}", f.name)));
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let given = insts().filter(|&&v| matches!(f.inst(v), Inst::Call(name, ..) if name == FRAME)).count();
    let some = f.funclets.is_some() || f.funclet.is_some();
    for &v in insts() {
        let Inst::LandingPad { cleanup, clauses } = f.inst(v) else { continue };
        let state = matches!(clauses[..], [Clause::State(_)]) && !cleanup;
        if clauses.iter().any(|c| matches!(c, Clause::State(_))) && !state {
            return err(format!("{v}: the state of a landing pad stands alone"));
        }
        if state != some {
            return err(format!(
                "{v}: a landing pad with a state is that of a function with funclets, and no other is"
            ));
        }
        if let (Some(all), Clause::State(s)) = (&f.funclets, &clauses.first().cloned().unwrap_or(Clause::Catch(None)))
            && *s as usize >= all.states.len()
        {
            return err(format!("{v}: the state {s} is not one of the function"));
        }
    }
    if !some {
        return if given > 0 { err(format!("@{FRAME} is for a function with funclets")) } else { Ok(()) };
    }
    if !matches!(f.personality.as_deref(), Some(CXX | SEH)) {
        return err(format!("funclets are those of @{CXX} and of @{SEH}"));
    }
    if f.blocks.iter().any(|b| matches!(b.term, Term::Resume(_)))
        || insts().any(|&v| matches!(f.inst(v), Inst::TypeId(_)))
    {
        return err("no funclet goes on unwinding with `resume`, nor reads a `typeid`".into());
    }
    if let Some(funclet) = &f.funclet {
        if f.funclets.is_some() || given > 0 {
            return err("a funclet has no funclets: they are those of its parent".into());
        }
        let shape = f.params == [Type::Ptr] && f.ret.is_none() && f.extra_rets.is_empty() && !f.sret;
        if !shape || f.linkage != Linkage::Local || f.inline != crate::Inline::Never {
            return err("a funclet is local, `noinline`, takes a ptr and gives nothing".into());
        }
        if funclet.parent == f.name || funclet.within.as_deref() == Some(&f.name) {
            return err("a funclet of itself".into());
        }
        return Ok(());
    }
    let all = f.funclets.as_deref().expect("one of the two");
    let record = f.funclet_record().filter(|_| given == 1);
    let Some(&Inst::Slot { size, align }) = record.map(|v| f.inst(v)) else {
        return err(format!("a function with funclets gives a slot to @{FRAME}, once"));
    };
    // Before anything that may read what the funclets do.
    let (mut b, mut steps) = (f.entry(), 0);
    let first = loop {
        let block = f.block(b);
        match (block.insts.iter().find(|&&v| f.inst(v).is_opaque()), &block.term) {
            (None, Term::Jump(to)) if steps < f.blocks.len() => b = *to,
            (first, _) => break first.copied(),
        }
        steps += 1;
    };
    if !first.is_some_and(|v| matches!(f.inst(v), Inst::Call(name, ..) if name == FRAME)) {
        return err(format!("@{FRAME} is the first thing a function with funclets calls"));
    }
    if size < HEADER || !(8..=16).contains(&align) {
        return err(format!("the record of the funclets has {HEADER} bytes at least, aligned to 8 or 16"));
    }
    for (i, s) in all.states.iter().enumerate() {
        if s.to.is_some_and(|to| to as usize >= i) {
            return err(format!("the state {i} goes to one that is not before it"));
        }
    }
    for (i, t) in all.tries.iter().enumerate() {
        let follows = |u: &Try| {
            let apart = t.catch_high < u.low || u.catch_high < t.low;
            apart || (t.low < u.low && u.catch_high <= t.high) || (u.high < t.low && t.catch_high <= u.catch_high)
        };
        if let Some(u) = all.tries[..i].iter().find(|u| !follows(u)) {
            return err(format!("the try of the state {} does not come after that of the state {}", t.low, u.low));
        }
        let seh = f.personality.as_deref() == Some(SEH);
        // The body of a `__except` is in no state of the `__try`.
        let after = if seh { t.high == t.catch_high && t.low == t.high } else { t.high < t.catch_high };
        if t.low > t.high || !after || t.catch_high as usize >= all.states.len() || t.handlers.is_empty() {
            return err(format!("a try of the states {} to {} until {}", t.low, t.high, t.catch_high));
        }
        for h in &t.handlers {
            if h.object.is_some_and(|at| at < HEADER || at >= size) {
                return err("an object caught out of the record".into());
            }
            if matches!(h.to, To::Here(_)) != seh {
                return err(format!("the handlers of @{SEH}, and no other, are in the function itself"));
            }
        }
    }
    let names = all.names();
    let mut seen = HashSet::new();
    match names.iter().find(|n| !seen.insert(**n)) {
        Some(twice) => err(format!("the funclet @{twice} is named twice")),
        None => Ok(()),
    }
}

/// Checks the funclets of a module: each is named by its parent, which has
/// them all, and by nothing else.
pub(crate) fn check_module(m: &Module) -> Result<()> {
    if m.functions.iter().all(|f| f.funclets.is_none() && f.funclet.is_none()) {
        return Ok(());
    }
    let err = |f: &Function, msg: String| Err(Error::new(format!("@{}: {msg}", f.name)));
    let functions: HashMap<&str, &Function> = m.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    for f in &m.functions {
        if let Some(all) = &f.funclets {
            let cleanups: HashSet<&str> = all.states.iter().filter_map(|s| s.cleanup.as_deref()).collect();
            for name in all.names() {
                let Some(g) = functions.get(name) else { return err(f, format!("no funclet @{name}")) };
                let Some(funclet) = &g.funclet else { return err(f, format!("@{name} is not a funclet")) };
                if funclet.parent != f.name || funclet.within.is_none() != cleanups.contains(name) {
                    return err(f, format!("@{name} is not that funclet of it"));
                }
            }
        }
        if let Some(funclet) = &f.funclet {
            let parent = functions.get(funclet.parent.as_str()).and_then(|p| p.funclets.as_deref());
            let Some(all) = parent.filter(|all| all.names().contains(&f.name.as_str())) else {
                return err(f, format!("its parent @{} does not name it", funclet.parent));
            };
            if let Some(within) = &funclet.within
                && *within != funclet.parent
                && !all
                    .tries
                    .iter()
                    .any(|t| t.handlers.iter().any(|h| matches!(&h.to, To::Funclet(name) if name == within)))
            {
                return err(f, format!("it is in @{within}, which is no catch of its parent"));
            }
            let states = all.states.len();
            if let Some(s) = f.block_ids().filter_map(|b| f.landing_state(b)).find(|&s| s as usize >= states) {
                return err(f, format!("the state {s} is not one of its parent"));
            }
        }
        for v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Call(name, ..) | Inst::Addr(name) | Inst::CallAs(_, crate::Callee::Symbol(name), ..) =
                f.inst(*v)
                && functions.get(name.as_str()).is_some_and(|g| g.funclet.is_some())
            {
                return err(f, format!("{v} names the funclet @{name}"));
            }
        }
    }
    let named = m.data.iter().flat_map(|d| &d.relocs).map(|r| &r.symbol).chain(m.aliases.iter().map(|a| &a.target));
    for name in named {
        if functions.get(name.as_str()).is_some_and(|g| g.funclet.is_some()) {
            return Err(Error::new(format!("a data object or an alias names the funclet @{name}")));
        }
    }
    Ok(())
}
