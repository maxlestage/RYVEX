//! Alias analysis: whether two accesses of memory may touch the same bytes,
//! and whether a store or a call may change what a load reads.
//!
//! Each address is a root and a constant offset: the adds and subtracts of
//! constants, the copies and the bitcasts between a `ptr` and an integer of
//! its width are walked back ([`Analysis::root`]). Two accesses of one root
//! overlap only if their bytes do.
//!
//! Otherwise the objects an address may point into decide. An object is a
//! slot or an `alloca` of the function, or a symbol of the module
//! ([`Context`]): a function, or a data object of its own section (a data
//! object placed in a named section may be walked from a symbol the linker
//! gives that section, one of no bytes may share its address with the
//! next, one with an alias has two names, and one that another module may
//! replace may be any object of that module). Each value gets the objects it may point into, and whether it may
//! point anywhere else: memory the function does not know, which may be
//! any object whose address escaped, and any memory outside the objects
//! ([`Pts`]). Every operation on values gives the objects of its operands
//! (an address plus an integer, but also the integer that a `ptr` was cast
//! to, or a select, or a phi), except the comparisons, which give a bit.
//! A load, a parameter or the result of a call may hold any address that
//! escaped; a constant names no object, and an address made of constants
//! alone is taken as unknown memory.
//!
//! A slot or an `alloca` escapes when a value that may point into it is
//! stored in memory, passed to a call (but for a parameter that the callee
//! is known not to keep, see below), to a system call or as the stack level
//! of `stackrestore`, or returned. A symbol always has. Two different
//! objects never overlap, unknown memory never reaches an object that did
//! not escape, and a call reaches such an object only through its
//! arguments. Comparing an address with another does not make it escape.
//!
//! The types of the IR are not used: C code that reads an object through
//! another type (a union, a cast pointer, what `-fno-strict-aliasing`
//! allows) must stay right, and Rust has no rule on types. What the C
//! front-end knows of the types of the source is the [`TypeTag`] of an
//! access: two accesses that both carry one and that it keeps apart (scalars
//! of two types, or two members of one structure at other bytes) touch no
//! byte in common, wherever their addresses point, unless both are of one
//! root at known offsets, which then decide.
//!
//! Two parameters may point to the same bytes, but where the function says
//! that nothing else reaches those of one of them
//! ([`Function::noalias`]: `restrict` in C, `&mut T` in Rust): such a
//! parameter is an object of its own while the function runs, which escapes
//! as a slot does, but by being returned (what the caller does with it
//! comes after). It says nothing of the memory once the function has ended,
//! nor whether there is any at the address, nor that the address is not that
//! of another object: only that no byte is written by one way and accessed by another. A
//! value made from the parameter is not to be replaced by another that is
//! only known to be equal to it.
//!
//! A [`Context`] is what the module tells about the symbols a function
//! names: which are objects of their own, and, for the local functions of
//! the module (no other module can call them nor replace them), which
//! parameters the function never keeps: a parameter neither stored in
//! memory, nor passed to a call that may keep it, nor returned in a second
//! result; one returned as the result of the call makes the result point
//! where the argument did. `memcpy`, `memmove` and `memset` keep nothing
//! either, and return the first. This is computed from the bodies, starting from
//! all parameters kept and repeated while it changes, so that it holds at
//! every step. A function that reads its arguments from the stack
//! (`stackargs`), or of the Swift convention, keeps them all. The
//! optimizer sets the context of the module for its function passes
//! ([`with_context`]); without one (a function optimized alone), every
//! symbol is unknown memory and every call keeps its arguments.

use crate::util;
use ryvex_ir::{BinOp, CastOp, Conv, Function, Inst, Linkage, Module, Term, Type, TypeTag, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// The objects an address may point into, as numbers given by
/// [`Analysis`], and whether it may point elsewhere.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pts {
    /// The objects, in increasing order.
    objs: Vec<u32>,
    /// It may point into memory the function does not know: any object
    /// that escaped, or memory outside the objects.
    unknown: bool,
    /// It may point anywhere, every object included (too many objects to
    /// list).
    any: bool,
}

/// The objects listed for one value, at most: past them, a value may point
/// anywhere.
const MAX_OBJECTS: usize = 16;

impl Pts {
    fn unknown() -> Pts {
        Pts { objs: vec![], unknown: true, any: false }
    }

    fn object(o: u32) -> Pts {
        Pts { objs: vec![o], unknown: false, any: false }
    }

    fn join(&mut self, other: &Pts) {
        self.unknown |= other.unknown;
        self.any |= other.any;
        if self.any {
            self.objs.clear();
            return;
        }
        for &o in &other.objs {
            if let Err(at) = self.objs.binary_search(&o) {
                self.objs.insert(at, o);
            }
        }
        if self.objs.len() > MAX_OBJECTS {
            self.objs.clear();
            self.any = true;
        }
    }

    /// As an address: one that names no object (made of constants) is
    /// unknown memory.
    fn as_address(&self) -> Pts {
        if self.objs.is_empty() && !self.any { Pts { unknown: true, ..self.clone() } } else { self.clone() }
    }

    pub fn is_unknown(&self) -> bool {
        self.unknown
    }

    pub fn is_any(&self) -> bool {
        self.any
    }

    pub fn objects(&self) -> &[u32] {
        &self.objs
    }
}

/// What an object is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    /// A slot or an `alloca` of the function.
    Local(Value),
    /// A symbol of the module.
    Symbol(String),
    /// A parameter: one that is `noalias`, or each of them for the facts of
    /// a [`Context`].
    Param(u32),
}

/// The root of an address: a value, or a symbol (two `addr` of one symbol
/// are one address).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Root {
    Value(Value),
    Symbol(String),
}

/// A parameter is kept by its function: stored, passed to a call that may
/// keep it, returned in a second result, or anything not known.
const KEPT: u8 = 1;
/// A parameter is returned as the result of its function.
const RETURNED: u8 = 2;
/// An object is returned, outside the facts of a [`Context`].
const LEFT: u8 = 4;

/// What a module tells the passes about the symbols a function names (see
/// the module's documentation).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Context {
    /// The symbols that are objects of their own.
    objects: HashSet<String>,
    /// For the local functions that keep some parameter of theirs, for
    /// each parameter: [`KEPT`], [`RETURNED`].
    params: HashMap<String, Vec<u8>>,
}

/// Rounds of the computation of the parameters kept, at most: each takes a
/// call deeper.
const FACT_ROUNDS: usize = 8;

impl Context {
    /// The context of a module.
    pub fn new(m: &Module) -> Context {
        let mut ctx = Context::default();
        let mut names: HashMap<&str, usize> = HashMap::new();
        for f in &m.functions {
            *names.entry(f.name.as_str()).or_default() += 1;
        }
        for d in &m.data {
            *names.entry(d.name.as_str()).or_default() += 1;
        }
        // Neither a target of an alias, which has two names, nor what another
        // module may replace, by another name of the same object perhaps.
        for a in &m.aliases {
            *names.entry(a.target.as_str()).or_default() += 1;
        }
        let unique = |n: &str| names.get(n) == Some(&1);
        for f in m.functions.iter().filter(|f| unique(&f.name) && f.linkage.is_final()) {
            ctx.objects.insert(f.name.clone());
        }
        let own = |d: &&ryvex_ir::Data| d.linkage.is_final() && d.section.is_none() && d.size() > 0;
        for d in m.data.iter().filter(own).filter(|d| unique(&d.name)) {
            ctx.objects.insert(d.name.clone());
        }
        // The callers of one that something outside may call are not all known.
        let used: HashSet<&str> = m.used.iter().map(|u| u.symbol.as_str()).collect();
        let candidates: Vec<&Function> = m
            .functions
            .iter()
            .filter(|f| {
                f.linkage == Linkage::Local
                    && !used.contains(f.name.as_str())
                    && !f.blocks.is_empty()
                    && unique(&f.name)
                    && f.conv == Conv::C
                    && f.stack_args().is_none()
                    && !f.uses_swift()
            })
            .collect();
        for _ in 0..FACT_ROUNDS {
            let mut changed = false;
            for f in &candidates {
                let facts = Analysis::with_params(f, &ctx).param_facts();
                let old = ctx.params.get(&f.name);
                let now = facts.iter().any(|&x| x & KEPT == 0).then_some(facts);
                if old != now.as_ref() {
                    changed = true;
                    match now {
                        Some(facts) => ctx.params.insert(f.name.clone(), facts),
                        None => ctx.params.remove(&f.name),
                    };
                }
            }
            if !changed {
                break;
            }
        }
        ctx
    }

    /// Whether a symbol is an object of its own.
    pub fn is_object(&self, name: &str) -> bool {
        self.objects.contains(name)
    }

    /// For each parameter of a local function of the module, whether it
    /// may be kept and whether it is returned; `None` when every one may
    /// be kept.
    pub fn param_facts(&self, name: &str) -> Option<Vec<(bool, bool)>> {
        self.params.get(name).map(|v| v.iter().map(|&x| (x & KEPT != 0, x & RETURNED != 0)).collect())
    }

    /// What the optimization of `f` depends on in this context: the facts
    /// of the functions it calls, the symbols it names that are objects.
    /// The key of the work kept for a function holds it.
    pub fn key_of(&self, f: &Function) -> String {
        let mut parts: Vec<String> = vec![];
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            match f.inst(v) {
                Inst::Call(name, ..) => {
                    if let Some(facts) = self.params.get(name) {
                        let digits: String = facts.iter().map(|x| char::from(b'0' + x)).collect();
                        parts.push(format!("call {name} {digits}"));
                    }
                }
                Inst::Addr(name) if self.objects.contains(name) => parts.push(format!("object {name}")),
                _ => {}
            }
        }
        parts.sort();
        parts.dedup();
        parts.join("\n")
    }
}

thread_local! {
    /// The context of the module being optimized, for the function passes.
    static CONTEXT: RefCell<Option<Arc<Context>>> = const { RefCell::new(None) };
}

/// Runs `f` with `ctx` as the context of the function passes, on this
/// thread.
pub fn with_context<R>(ctx: Option<Arc<Context>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Arc<Context>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            replace_context(self.0.take());
        }
    }
    let _restore = Restore(replace_context(ctx));
    f()
}

/// Sets the context of this thread, and gives the one it had.
pub(crate) fn replace_context(ctx: Option<Arc<Context>>) -> Option<Arc<Context>> {
    CONTEXT.with(|c| c.replace(ctx))
}

/// The context set on this thread, if any.
pub fn context() -> Option<Arc<Context>> {
    CONTEXT.with(|c| c.borrow().clone())
}

/// The key of the context for `f` ([`Context::key_of`]): empty without a
/// context.
pub(crate) fn context_key(f: &Function) -> String {
    context().map(|c| c.key_of(f)).unwrap_or_default()
}

/// An access of memory: its address, the offset of the instruction, the
/// bytes it touches, and what the source says of their type.
#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub addr: Value,
    pub offset: i64,
    pub bytes: u32,
    pub tag: TypeTag,
}

impl Access {
    /// The access a load or a store makes, if `v` is one.
    pub fn of(f: &Function, v: Value) -> Option<Access> {
        let tag = f.tag(v);
        match *f.inst(v) {
            Inst::Load(a, o) => Some(Access { addr: a, offset: o as i64, bytes: f.ty(v)?.bytes(), tag }),
            Inst::Store(x, a, o) => Some(Access { addr: a, offset: o as i64, bytes: f.ty(x)?.bytes(), tag }),
            _ => None,
        }
    }
}

/// The largest constant offset from a root, either way: past it, the add
/// is the root, and an access is not placed against the others of its root.
/// Two offsets within it are never the same address modulo the width of
/// the target's pointers (2^29 for 32-bit pointers, so that the offset of
/// a load or a store, of 32 bits, added to it does not wrap around).
fn max_offset() -> i64 {
    if util::pointer_mask() == u64::MAX { 1 << 40 } else { 1 << 29 }
}

/// The alias analysis of a function.
pub struct Analysis {
    /// The objects of each value, by index.
    pts: Vec<Pts>,
    /// The objects, by number.
    objects: Vec<Object>,
    /// Whether each object escaped.
    escaped: Vec<bool>,
    /// The objects of the symbols of the context the function names.
    symbols: HashMap<String, u32>,
    /// For the facts of a context: what happens to each parameter.
    param_facts: Vec<u8>,
}

/// Whether the callee keeps argument `k` of a call, and whether it returns
/// it.
fn arg_fact(ctx: Option<&Context>, call: &Inst, k: usize) -> (bool, bool) {
    let Inst::Call(name, args, _) = call else { return (true, false) };
    match ctx.and_then(|c| c.params.get(name)) {
        Some(facts) if facts.len() == args.len() => (facts[k] & KEPT != 0, facts[k] & RETURNED != 0),
        // Those of the C library keep nothing, and give back what they wrote.
        None if args.len() == 3 && matches!(name.as_str(), "memcpy" | "memmove" | "memset") => (false, k == 0),
        _ => (true, false),
    }
}

impl Analysis {
    /// The analysis of `f`, in the context set on this thread.
    pub fn new(f: &Function) -> Analysis {
        let ctx = context();
        Analysis::build(f, ctx.as_deref(), false)
    }

    /// The analysis of `f` in a given context.
    pub fn in_context(f: &Function, ctx: Option<&Context>) -> Analysis {
        Analysis::build(f, ctx, false)
    }

    /// The analysis that tells what `f` does with its parameters, each an
    /// object of its own.
    fn with_params(f: &Function, ctx: &Context) -> Analysis {
        Analysis::build(f, Some(ctx), true)
    }

    fn build(f: &Function, ctx: Option<&Context>, params: bool) -> Analysis {
        let n = f.insts.len();
        let mut objects: Vec<Object> = vec![];
        let mut symbols: HashMap<String, u32> = HashMap::new();
        let mut pts: Vec<Pts> = vec![Pts::default(); n];
        // Those whose objects are not computed from the operands.
        let mut fixed = vec![false; n];
        let placed: Vec<Value> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
        // The values that name an object, or none, whatever their operands.
        for &v in &placed {
            let own = match f.inst(v) {
                Inst::Slot { .. } | Inst::Alloca(..) => {
                    objects.push(Object::Local(v));
                    Pts::object(objects.len() as u32 - 1)
                }
                Inst::Addr(name) if ctx.is_some_and(|c| c.is_object(name)) => {
                    let o = *symbols.entry(name.clone()).or_insert_with(|| {
                        objects.push(Object::Symbol(name.clone()));
                        objects.len() as u32 - 1
                    });
                    Pts::object(o)
                }
                Inst::Param(k) if !params && f.noalias.contains(k) => {
                    objects.push(Object::Param(*k));
                    Pts::object(objects.len() as u32 - 1)
                }
                Inst::Param(k) if params => {
                    objects.push(Object::Param(*k));
                    let mut p = Pts::object(objects.len() as u32 - 1);
                    p.unknown = true;
                    p
                }
                Inst::Addr(_)
                | Inst::Param(_)
                | Inst::Load(..)
                | Inst::StackSave
                | Inst::StackArgs(_)
                | Inst::LandingPad { .. }
                | Inst::Result(..)
                | Inst::CallInd(..)
                | Inst::CallAs(..)
                | Inst::Asm(_)
                | Inst::Sys(..) => Pts::unknown(),
                Inst::Iconst(_)
                | Inst::Fconst(_)
                | Inst::Icmp(..)
                | Inst::Fcmp(..)
                | Inst::TypeId(_)
                | Inst::Nop
                | Inst::Debug(..)
                | Inst::Store(..)
                | Inst::StackRestore(_)
                | Inst::RetExtra(..)
                | Inst::VConst(_)
                | Inst::VIcmp(..)
                | Inst::VFcmp(..) => Pts::default(),
                // Computed from the operands: a vector may carry the bits of
                // an address in a lane.
                Inst::Call(..)
                | Inst::VBin(..)
                | Inst::VSplat(_)
                | Inst::VExtract(..)
                | Inst::VInsert(..)
                | Inst::VShuffle(..)
                | Inst::VHalf(..)
                | Inst::VConcat(..)
                | Inst::Bin(..)
                | Inst::Fma(..)
                | Inst::Unary(..)
                | Inst::Cast(..)
                | Inst::Select(..)
                | Inst::Copy(_)
                | Inst::Phi(_) => continue,
            };
            pts[v.index()] = own;
            fixed[v.index()] = true;
        }
        // The others, from their operands, until nothing changes.
        // Their readers, those of the value `i` from `start[i]` to
        // `start[i + 1]`.
        let mut start = vec![0u32; n + 1];
        for &v in placed.iter().filter(|v| !fixed[v.index()]) {
            f.inst(v).for_each_arg(|a| start[a.index() + 1] += 1);
        }
        for i in 0..n {
            start[i + 1] += start[i];
        }
        let mut next = start.clone();
        let mut users = vec![Value(0); start[n] as usize];
        for &v in placed.iter().filter(|v| !fixed[v.index()]) {
            f.inst(v).for_each_arg(|a| {
                users[next[a.index()] as usize] = v;
                next[a.index()] += 1;
            });
        }
        let mut work: Vec<Value> = placed.iter().rev().copied().filter(|v| !fixed[v.index()]).collect();
        let mut queued = vec![false; n];
        for &v in &work {
            queued[v.index()] = true;
        }
        while let Some(v) = work.pop() {
            queued[v.index()] = false;
            let mut p = Pts::default();
            match f.inst(v) {
                Inst::Call(_, args, _) => {
                    p.unknown = true;
                    for (k, &a) in args.iter().enumerate() {
                        if arg_fact(ctx, f.inst(v), k).1 {
                            p.join(&pts[a.index()]);
                        }
                    }
                }
                inst => inst.for_each_arg(|a| p.join(&pts[a.index()])),
            }
            if p != pts[v.index()] {
                pts[v.index()] = p;
                for &u in &users[start[v.index()] as usize..start[v.index() + 1] as usize] {
                    if !queued[u.index()] {
                        queued[u.index()] = true;
                        work.push(u);
                    }
                }
            }
        }
        // What escapes.
        let mut escaped: Vec<bool> = objects.iter().map(|o| matches!(o, Object::Symbol(_))).collect();
        let mut param_facts = vec![0u8; f.params.len()];
        let mut keep = |p: &Pts, escaped: &mut Vec<bool>, how: u8| {
            if p.any {
                escaped.iter_mut().for_each(|e| *e = true);
            }
            for &o in &p.objs {
                escaped[o as usize] |= how == KEPT || how == LEFT && matches!(objects[o as usize], Object::Local(_));
                if let Object::Param(k) = objects[o as usize]
                    && let Some(fact) = param_facts.get_mut(k as usize)
                {
                    *fact |= how;
                }
            }
            if p.any {
                param_facts.iter_mut().for_each(|x| *x |= KEPT);
            }
        };
        for b in &f.blocks {
            for &v in &b.insts {
                let inst = f.inst(v);
                match inst {
                    Inst::Asm(asm) if asm.is_hint() => {}
                    Inst::Store(x, _, _) => keep(&pts[x.index()], &mut escaped, KEPT),
                    Inst::Call(_, args, _) => {
                        for (k, &a) in args.iter().enumerate() {
                            let (kept, _) = arg_fact(ctx, inst, k);
                            if kept {
                                keep(&pts[a.index()], &mut escaped, KEPT);
                            }
                        }
                    }
                    Inst::CallInd(..)
                    | Inst::CallAs(..)
                    | Inst::Sys(..)
                    | Inst::Asm(_)
                    | Inst::RetExtra(..)
                    | Inst::StackRestore(_)
                    | Inst::Alloca(..) => inst.for_each_arg(|a| keep(&pts[a.index()], &mut escaped, KEPT)),
                    _ => {}
                }
            }
            match b.term {
                Term::Ret(Some(x)) => keep(&pts[x.index()], &mut escaped, if params { RETURNED } else { LEFT }),
                Term::Resume(x) => keep(&pts[x.index()], &mut escaped, KEPT),
                _ => {}
            }
        }
        Analysis { pts, objects, escaped, symbols, param_facts }
    }

    fn param_facts(&self) -> Vec<u8> {
        self.param_facts.clone()
    }

    /// The objects `v` may point into; a value the analysis does not know
    /// (made after it) may point anywhere.
    pub fn pts(&self, v: Value) -> Pts {
        self.pts.get(v.index()).cloned().unwrap_or(Pts { objs: vec![], unknown: true, any: true })
    }

    /// The objects an access at `addr` may touch.
    pub fn address(&self, addr: Value) -> Pts {
        self.pts(addr).as_address()
    }

    /// The objects an access from a root may touch.
    pub fn root_pts(&self, root: &Root) -> Pts {
        match root {
            Root::Value(v) => self.address(*v),
            Root::Symbol(name) => self.symbols.get(name).map_or_else(Pts::unknown, |&o| Pts::object(o)),
        }
    }

    pub fn object(&self, o: u32) -> &Object {
        &self.objects[o as usize]
    }

    /// Whether an object escaped: memory the function does not know may be
    /// it, and any call may read or write it.
    pub fn escaped(&self, o: u32) -> bool {
        self.escaped[o as usize]
    }

    /// Whether memory at `p` may be memory the function does not know (an
    /// address of no object is).
    pub fn address_unknown(&self, p: &Pts) -> bool {
        let p = p.as_address();
        p.unknown || p.any
    }

    /// Whether some object of `p` escaped.
    pub fn has_escaped(&self, p: &Pts) -> bool {
        p.objs.iter().any(|&o| self.escaped(o))
    }

    /// Whether two sets of objects, of two addresses, may meet.
    pub fn may_meet(&self, a: &Pts, b: &Pts) -> bool {
        let (a, b) = (a.as_address(), b.as_address());
        if a.any || b.any {
            return true;
        }
        let (mut i, mut j) = (0, 0);
        while i < a.objs.len() && j < b.objs.len() {
            match a.objs[i].cmp(&b.objs[j]) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
            }
        }
        (a.unknown && (b.unknown || self.has_escaped(&b))) || (b.unknown && self.has_escaped(&a))
    }

    /// Whether memory at `p` is only in objects that did not escape: no
    /// call it is not given to can write what the function reads there, nor
    /// read what it writes.
    pub fn private(&self, p: &Pts) -> bool {
        let p = p.as_address();
        !p.any && !p.unknown && p.objs.iter().all(|&o| !self.escaped(o))
    }

    /// The root of an address and the constant offset from it.
    pub fn root(f: &Function, addr: Value) -> (Root, i64) {
        let mut v = addr;
        let mut offset: i64 = 0;
        for _ in 0..64 {
            let step = match f.inst(v) {
                Inst::Addr(name) => return (Root::Symbol(name.clone()), offset),
                Inst::Copy(a) => Some((*a, 0)),
                &Inst::Cast(CastOp::Bitcast, a) if address_cast(f, a, v) => Some((a, 0)),
                &Inst::Bin(BinOp::Add, a, b, _) => match (offset_const(f, b), offset_const(f, a)) {
                    (Some(k), _) => Some((a, k)),
                    (None, Some(k)) => Some((b, k)),
                    _ => None,
                },
                &Inst::Bin(BinOp::Sub, a, b, _) => offset_const(f, b).map(|k| (a, -k)),
                _ => None,
            };
            let Some((next, k)) = step else { break };
            let total = offset + k;
            if total.abs() > max_offset() {
                break;
            }
            offset = total;
            v = next;
        }
        (Root::Value(v), offset)
    }

    /// The root of an access at `addr + offset`, and its offset from the
    /// root when it is small enough to be placed against the other accesses
    /// of the root ([`max_offset`]).
    pub fn location(f: &Function, addr: Value, offset: i64) -> (Root, Option<i64>) {
        let (r, k) = Analysis::root(f, addr);
        let total = k + offset;
        (r, (total.abs() <= max_offset()).then_some(total))
    }

    /// Whether two accesses may touch a byte in common.
    pub fn may_alias(&self, f: &Function, a: Access, b: Access) -> bool {
        let (ra, oa) = Analysis::location(f, a.addr, a.offset);
        let (rb, ob) = Analysis::location(f, b.addr, b.offset);
        if ra == rb
            && let (Some(sa), Some(sb)) = (oa, ob)
        {
            return sa < sb + b.bytes as i64 && sb < sa + a.bytes as i64;
        }
        a.tag.may_alias(b.tag) && (ra == rb || self.may_meet(&self.address(a.addr), &self.address(b.addr)))
    }

    /// Whether an instruction may write the bytes of an access: a store
    /// that may touch them, or a call, a system call or an inline assembly
    /// that may reach them. The instructions of the stack are left to the passes.
    pub fn may_write(&self, f: &Function, v: Value, access: Access) -> bool {
        match f.inst(v) {
            Inst::Store(..) => Access::of(f, v).is_none_or(|s| self.may_alias(f, s, access)),
            inst if inst.is_opaque() => {
                let at = self.address(access.addr);
                if !self.private(&at) {
                    return true;
                }
                let mut reached = false;
                inst.for_each_arg(|x| reached |= self.may_meet(&self.pts(x), &at));
                reached
            }
            _ => false,
        }
    }
}

/// Whether a bitcast from `a` to `v` keeps an address: from a `ptr` to an
/// integer as wide, or back.
fn address_cast(f: &Function, a: Value, v: Value) -> bool {
    let wide = if util::pointer_mask() == u64::MAX { Type::I64 } else { Type::I32 };
    matches!((f.ty(a), f.ty(v)), (Some(x), Some(y)) if (x == Type::Ptr || x == wide) && (y == Type::Ptr || y == wide))
}

/// A constant added to an address, signed, of the width of the type of the
/// add (that of the target's pointers for a `ptr`), if it is small.
fn offset_const(f: &Function, v: Value) -> Option<i64> {
    let Inst::Iconst(k) = *f.inst(v) else { return None };
    let ty = f.ty(v)?;
    let bits = match ty {
        Type::Ptr => 64 - util::pointer_mask().leading_zeros(),
        Type::I64 if util::pointer_mask() == u64::MAX => 64,
        Type::I32 if util::pointer_mask() != u64::MAX => 32,
        _ => return None,
    };
    let shift = 64 - bits;
    let k = ((k << shift) as i64) >> shift;
    (k.unsigned_abs() <= max_offset() as u64).then_some(k)
}

/// Whether a call by name in `f` gives the callee an argument of the
/// symbol named, with the callee keeping nothing (for tests).
#[cfg(test)]
fn callee_keeps(ctx: &Context, name: &str, k: usize) -> bool {
    ctx.param_facts(name).is_none_or(|v| v.get(k).is_none_or(|x| x.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    fn module(text: &str) -> Module {
        let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{m}"));
        m
    }

    fn access(f: &Function, v: u32) -> Access {
        Access::of(f, Value(v)).expect("a load or a store")
    }

    /// Two loads or stores, by value number, of `main`.
    fn alias(m: &Module, a: u32, b: u32) -> bool {
        let ctx = Context::new(m);
        let f = m.function("main").unwrap();
        let an = Analysis::in_context(f, Some(&ctx));
        let r = an.may_alias(f, access(f, a), access(f, b));
        assert_eq!(r, an.may_alias(f, access(f, b), access(f, a)), "the answer is the same both ways");
        r
    }

    #[test]
    fn offsets_from_one_root() {
        let m = module(
            "export fn @main(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = iconst 8
  v2:ptr = add v0, v1
  v3:i64 = load v0
  v4:i64 = load v2
  v5:i32 = load v0+4
  v6:i64 = load v2-8
  v7:i8 = load v0+15
  ret
}",
        );
        assert!(!alias(&m, 3, 4), "[0, 8) and [8, 16)");
        assert!(alias(&m, 3, 5), "[0, 8) and [4, 8)");
        assert!(alias(&m, 3, 6), "the same bytes through two adds");
        assert!(alias(&m, 4, 7), "[8, 16) and [15, 16)");
        assert!(!alias(&m, 5, 7));
    }

    #[test]
    fn distinct_objects() {
        let m = module(
            "data mut @g align 8 = \"12345678\"
data mut @h align 8 = \"12345678\"
export fn @main(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = addr @g
  v4:ptr = addr @h
  v5:ptr = addr @ext
  v6:i64 = load v1
  v7:i64 = load v2
  v8:i64 = load v3
  v9:i64 = load v4
  v10:i64 = load v0
  v11:i64 = load v5
  v12:ptr = addr @g
  v13:i64 = load v12
  ret
}",
        );
        assert!(!alias(&m, 6, 7), "two slots");
        assert!(!alias(&m, 6, 8), "a slot and a symbol");
        assert!(!alias(&m, 8, 9), "two data objects");
        assert!(alias(&m, 8, 13), "one symbol through two addr");
        assert!(alias(&m, 8, 10), "a parameter may point into a symbol");
        assert!(!alias(&m, 6, 10), "a slot whose address is not known elsewhere");
        assert!(alias(&m, 10, 11), "a symbol not of the module is unknown memory");
        assert!(alias(&m, 8, 11), "and may be any object");
    }

    #[test]
    fn escape() {
        let m = module(
            "export fn @main(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = slot 8, 8
  v4:ptr = slot 16, 8
  v5:ptr = iconst 8
  v6:ptr = add v4, v5
  call @ext(v1)
  store v2, v0
  v9:i64 = load v0
  v10:i64 = load v1
  v11:i64 = load v2
  v12:i64 = load v3
  v13:i64 = load v6
  v14:i8 = icmp eq v3, v0
  ret
}",
        );
        assert!(alias(&m, 9, 10), "passed to a call");
        assert!(alias(&m, 9, 11), "stored");
        assert!(!alias(&m, 9, 12), "only compared");
        assert!(!alias(&m, 9, 13), "an address inside a slot");
    }

    #[test]
    fn casts_selects_and_phis_keep_the_objects() {
        let m = module(
            "export fn @main(ptr, i8) {
b0:
  v0:ptr = param 0
  v1:i8 = param 1
  v2:ptr = slot 8, 8
  v3:ptr = slot 8, 8
  v4:i64 = bitcast v2
  v5:i64 = iconst 3
  v6:i64 = xor v4, v5
  v7:ptr = bitcast v6
  v8:ptr = select v1, v7, v0
  br v1, b1, b2
b1:
  jump b2
b2:
  v9:ptr = phi [b0: v0], [b1: v3]
  v10:i64 = load v8
  v11:i64 = load v2
  v12:i64 = load v9
  v13:i64 = load v3
  v14:i64 = load v0
  ret
}",
        );
        assert!(alias(&m, 10, 11), "a slot through an integer and a select");
        assert!(alias(&m, 12, 13), "a slot through a phi");
        assert!(!alias(&m, 11, 13));
        assert!(!alias(&m, 11, 14), "the slots stay private: nothing stores them");
        assert!(alias(&m, 10, 14), "the select may be the parameter");
    }

    #[test]
    fn constant_addresses_are_unknown_memory() {
        let m = module(
            "data mut @g align 8 = \"12345678\"
export fn @main() {
b0:
  v0:ptr = iconst 4096
  v1:ptr = addr @g
  v2:ptr = slot 8, 8
  v3:i64 = load v0
  v4:i64 = load v1
  v5:i64 = load v2
  ret
}",
        );
        assert!(alias(&m, 3, 4), "a constant address may be a symbol");
        assert!(!alias(&m, 3, 5), "but not a private slot");
    }

    #[test]
    fn parameters_that_local_functions_keep() {
        let m = module(
            "fn @keeps(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = addr @g
  store v0, v1
  ret
}
fn @writes(ptr) -> ptr {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 1
  store v1, v0
  ret v0
}
fn @passes(ptr, ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:ptr = call @writes(v0)
  call @keeps(v1)
  ret
}
export fn @exported(ptr) {
b0:
  v0:ptr = param 0
  ret
}
data mut @g align 8 = \"12345678\"
export fn @main() {
b0:
  v0:ptr = slot 8, 8
  ret
}",
        );
        let ctx = Context::new(&m);
        assert!(callee_keeps(&ctx, "keeps", 0), "stored");
        assert_eq!(ctx.param_facts("writes"), Some(vec![(false, true)]), "written through and returned");
        assert_eq!(ctx.param_facts("passes"), Some(vec![(false, false), (true, false)]), "through two calls");
        assert!(callee_keeps(&ctx, "exported", 0), "an exported function may be replaced");
    }

    #[test]
    fn a_returned_argument_points_where_it_did() {
        let m = module(
            "fn @writes(ptr) -> ptr {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 1
  store v1, v0
  ret v0
}
export fn @main(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = call @writes(v1)
  v4:ptr = call @writes(v2)
  call @ext(v4)
  v6:i64 = load v0
  v7:i64 = load v1
  v8:i64 = load v2
  ret
}",
        );
        assert!(!alias(&m, 6, 7), "given to a function that keeps nothing");
        assert!(alias(&m, 6, 8), "the result, the same address, was passed on");
    }
}
