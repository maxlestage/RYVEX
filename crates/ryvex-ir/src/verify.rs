//! Checks that a function is well formed: types agree, every value is defined
//! before it is used on every path, phis match the predecessors of their block.

use crate::analysis::{Cfg, DomTree, positions};
use crate::*;

/// Checks every function of a module, and that the names it defines are unique.
pub fn module(m: &Module) -> Result<()> {
    module_jobs(m, 1)
}

/// The instructions, at least, of the functions of a module for
/// [`module_jobs`] to check them in threads.
const MIN_PARALLEL: usize = 4096;

/// [`module`], the functions checked in `jobs` threads at most (the calling
/// one included): the same answer, and for a module of several broken
/// functions, the error of the first of them, as [`module`] gives it.
pub fn module_jobs(m: &Module, jobs: usize) -> Result<()> {
    let mut names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    names.extend(m.data.iter().map(|d| d.name.as_str()));
    names.extend(m.aliases.iter().map(|a| a.name.as_str()));
    names.extend(m.ifuncs.iter().map(|i| i.name.as_str()));
    names.sort_unstable();
    if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
        return Err(Error::new(format!("@{} is defined twice", w[0])));
    }
    for d in &m.data {
        if !d.align.is_power_of_two() {
            return Err(Error::new(format!("@{}: the alignment {} is not a power of two", d.name, d.align)));
        }
        for r in &d.relocs {
            if r.offset as usize + r.form.bytes() as usize > d.bytes.len() {
                return Err(Error::new(format!("@{}: an address at {} runs past its end", d.name, r.offset)));
            }
        }
    }
    for a in &m.aliases {
        let size = match (m.function(&a.target), m.data_object(&a.target)) {
            (Some(_), _) => 0,
            (None, Some(d)) => d.size(),
            (None, None) => {
                return Err(Error::new(format!(
                    "@{}: an alias of @{}, which is no function and no data of the module",
                    a.name, a.target
                )));
            }
        };
        if a.offset > size {
            return Err(Error::new(format!("@{}: an alias past the end of @{}", a.name, a.target)));
        }
    }
    for i in &m.ifuncs {
        let bad = |what: &str| Err(Error::new(format!("@{}: its resolver @{} {what}", i.name, i.resolver)));
        match m.function(&i.resolver) {
            Some(f) if f.blocks.is_empty() => return bad("has no body"),
            Some(f) if f.ret != Some(Type::Ptr) => return bad("does not return an address"),
            Some(_) if !m.used.iter().any(|u| u.symbol == i.resolver) => return bad("is not `used`"),
            Some(_) => {}
            None => return bad("is no function of the module"),
        }
    }
    // The functions by name (the first of a name, as `Module::function`
    // finds it), so that a large module is not searched at every call.
    let mut by_name: std::collections::HashMap<&str, &Function> = std::collections::HashMap::new();
    for f in &m.functions {
        by_name.entry(f.name.as_str()).or_insert(f);
    }
    for a in &m.aliases {
        if let Some(f) = by_name.get(a.target.as_str()).copied() {
            by_name.entry(a.name.as_str()).or_insert(f);
        }
    }
    crate::funclets::check_module(m)?;
    let fs = &m.functions;
    if jobs <= 1 || fs.len() < 2 || fs.iter().map(Function::size).sum::<usize>() < MIN_PARALLEL {
        return fs.iter().try_for_each(|f| in_module(f, &by_name));
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    // The functions are taken in their order; past a function found broken,
    // the next ones are not checked. Those before it were all taken, and
    // are checked to the end: the error is that of the first broken one.
    let (next, first_bad) = (AtomicUsize::new(0), AtomicUsize::new(usize::MAX));
    let by_name = &by_name;
    let run = || {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= fs.len() || i > first_bad.load(Ordering::Relaxed) {
                return None;
            }
            if let Err(e) = in_module(&fs[i], by_name) {
                first_bad.fetch_min(i, Ordering::Relaxed);
                return Some((i, e));
            }
        }
    };
    let found = std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..jobs.min(fs.len()))
            .filter_map(|_| std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(scope, run).ok())
            .collect();
        let mut found: Vec<(usize, Error)> = run().into_iter().collect();
        for h in helpers {
            match h.join() {
                Ok(f) => found.extend(f),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        found
    });
    match found.into_iter().min_by_key(|e| e.0) {
        Some((_, e)) => Err(e),
        None => Ok(()),
    }
}

/// Checks a function of a module, and its calls to the functions of the
/// module (`by_name`, the first function of each name).
fn in_module(f: &Function, by_name: &std::collections::HashMap<&str, &Function>) -> Result<()> {
    function(f)?;
    // A call to a function of the module passes what it takes.
    for (v, after) in f.blocks.iter().flat_map(|b| b.insts.iter().enumerate().map(|(i, &v)| (v, &b.insts[i + 1..]))) {
        let (callee, args, sret, conv) = match f.inst(v) {
            Inst::Call(callee, args, sret) => (callee, args, sret, Conv::C),
            Inst::CallAs(conv, Callee::Symbol(callee), args, sret) => (callee, args, sret, *conv),
            _ => continue,
        };
        if let Some(&g) = by_name.get(callee.as_str()) {
            if conv != g.conv {
                let word = |c: Conv| c.word().unwrap_or("");
                let own = match (g.conv.word(), conv.word()) {
                    (Some(own), _) => format!("a {own} fn"),
                    (None, called) => format!("which is not a {} fn", called.unwrap_or("")),
                };
                return Err(Error::new(format!("@{}: {v} calls @{callee}, {own}, with {}call", f.name, word(conv))));
            }
            if *sret != g.sret {
                return Err(Error::new(format!(
                    "@{}: {v} calls @{callee} {} the sret flag of its definition",
                    f.name,
                    if *sret { "with" } else { "without" }
                )));
            }
            let types: Vec<Type> = args.iter().map(|&a| f.value_type(a)).collect();
            for &r in after {
                match f.inst(r) {
                    Inst::Result(c, n) if *c == v => {
                        if g.extra_rets.get(*n as usize - 1).copied() != f.ty(r) {
                            return Err(Error::new(format!("@{}: {r} is not a result of @{callee}", f.name)));
                        }
                    }
                    _ => break,
                }
            }
            if types != g.params || f.ty(v) != g.ret {
                return Err(Error::new(format!(
                    "@{}: {v} calls @{callee} with ({}) -> {:?}, which takes ({}) -> {:?}",
                    f.name,
                    names_of(&types),
                    f.ty(v),
                    names_of(&g.params),
                    g.ret
                )));
            }
        }
    }
    Ok(())
}

const SRET_ARG: &str = "a call with sret whose first argument is not a ptr";
/// The last parameters of a function of the Swift convention.
const SWIFT_LAST: [Type; 2] = [Type::Ptr, Type::Ptr];
const SWIFT_SHAPE: &str =
    "the Swift convention: the last two parameters are ptrs (context, error) and the first result a ptr (error)";

fn names_of(types: &[Type]) -> String {
    types.iter().map(|t| t.name()).collect::<Vec<_>>().join(", ")
}

pub fn function(f: &Function) -> Result<()> {
    // The graph of the blocks is built on the blocks the terminators name:
    // a function read from bytes ([`crate::binary`]), not from the text,
    // may name blocks that do not exist.
    for (i, b) in f.blocks.iter().enumerate() {
        let mut missing = None;
        crate::analysis::for_each_successor(&b.term, |s| {
            if s.index() >= f.blocks.len() {
                missing = Some(s);
            }
        });
        if let Some(s) = missing {
            return Err(Error::new(format!("@{}: b{i} goes to {s}, which does not exist", f.name)));
        }
    }
    Checker { f, cfg: Cfg::new(f) }.run()?;
    crate::funclets::check(f)
}

struct Checker<'a> {
    f: &'a Function,
    cfg: Cfg,
}

impl Checker<'_> {
    fn err<T>(&self, msg: impl std::fmt::Display) -> Result<T> {
        Err(Error::new(format!("@{}: {msg}", self.f.name)))
    }

    fn run(&self) -> Result<()> {
        let f = self.f;
        if f.blocks.is_empty() {
            return self.err("no block");
        }
        if f.sret && f.params.first() != Some(&Type::Ptr) {
            return self.err("sret without a first parameter of type ptr");
        }
        for &q in &f.quads {
            let pair = f.params.get(q as usize..q as usize + 2);
            if pair != Some(&[Type::F64, Type::F64][..]) || f.sret && q == 0 {
                return self.err(format!("quad on parameter {q}, which is not the first of two f64"));
            }
        }
        if f.quads.windows(2).any(|w| w[1] < w[0] + 2) {
            return self.err("quad parameters that overlap or are not in order");
        }
        if let Some(k) = f.noalias.iter().find(|&&k| f.params.get(k as usize) != Some(&Type::Ptr)) {
            return self.err(format!("noalias on parameter {k}, which is not a ptr"));
        }
        if f.noalias.windows(2).any(|w| w[1] <= w[0]) {
            return self.err("noalias parameters that are not in order");
        }
        if let Some(k) = f.nonnull.iter().find(|&&k| f.params.get(k as usize) != Some(&Type::Ptr)) {
            return self.err(format!("nonnull on parameter {k}, which is not a ptr"));
        }
        if f.nonnull.windows(2).any(|w| w[1] <= w[0]) {
            return self.err("nonnull parameters that are not in order");
        }
        if let Some(part) = &f.part
            && part.params.len() != f.params.len()
        {
            return self.err("a part of a function says what each of its parameters is");
        }
        if f.code_align != 0 && !f.code_align.is_power_of_two() {
            return self.err(format!("the alignment of a function is a power of two, not {}", f.code_align));
        }
        // An inlined call is in the function or in an inlined call before it.
        if f.inlined.len() >= DEBUG_SCOPES as usize || f.inlined.iter().enumerate().any(|(k, c)| c.parent as usize > k)
        {
            return self.err("an inlined call in a scope that is not before it");
        }
        if f.quad_ret {
            let results: Vec<Type> = f.ret.into_iter().chain(f.extra_rets.iter().copied()).collect();
            if results.is_empty() || results.len() % 2 == 1 || results.iter().any(|&t| t != Type::F64) {
                return self.err("quad results that are not pairs of f64");
            }
        }
        if f.conv == Conv::Swift
            && !(f.params.len() >= 2 + f.sret as usize && f.params.ends_with(&SWIFT_LAST) && f.ret == Some(Type::Ptr))
        {
            return self.err(SWIFT_SHAPE);
        }
        if !self.cfg.preds[0].is_empty() {
            return self.err("the entry block b0 has predecessors");
        }
        let pos = positions(f);
        let mut placed = vec![false; f.insts.len()];
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                if v.index() >= f.insts.len() {
                    return self.err(format!("{v} does not exist"));
                }
                if std::mem::replace(&mut placed[v.index()], true) {
                    return self.err(format!("{v} is placed twice"));
                }
            }
            for s in f.block(b).term.successors() {
                if s.index() >= f.blocks.len() {
                    return self.err(format!("{b} goes to {s}, which does not exist"));
                }
            }
        }
        let dom = DomTree::new(&self.cfg);
        self.unwinding(&pos)?;
        for b in f.block_ids() {
            if !self.cfg.reachable(b) {
                continue;
            }
            let data = f.block(b);
            let mut in_phis = true;
            for (i, &v) in data.insts.iter().enumerate() {
                let inst = f.inst(v);
                match inst {
                    Inst::Phi(_) if !in_phis => return self.err(format!("{v}: a phi after other instructions in {b}")),
                    Inst::Phi(_) => {}
                    Inst::Param(_) if b != f.entry() => return self.err(format!("{v}: a param outside the entry")),
                    _ => in_phis = false,
                }
                // Every operand is defined before, on every path.
                let mut bad = None;
                if let Inst::Phi(incoming) = inst {
                    let mut from: Vec<Block> = incoming.iter().map(|x| x.0).collect();
                    if let Some(p) = from.iter().find(|p| p.index() >= f.blocks.len()) {
                        return self.err(format!("{v}: the phi names {p}, which does not exist"));
                    }
                    from.sort();
                    if from.windows(2).any(|w| w[0] == w[1]) {
                        return self.err(format!("{v}: a predecessor appears twice in the phi"));
                    }
                    if from != self.cfg.live_preds(b) {
                        let all: Vec<Block> = self.cfg.preds[b.index()].to_vec();
                        // Phis may list unreachable predecessors too.
                        let reachable: Vec<Block> = from.iter().copied().filter(|&p| self.cfg.reachable(p)).collect();
                        if reachable != self.cfg.live_preds(b) || from.iter().any(|p| !all.contains(p)) {
                            return self.err(format!("{v}: the phi does not list the predecessors of {b}"));
                        }
                    }
                    for &(p, x) in incoming {
                        if self.cfg.reachable(p) && !self.available_at_end(&pos, &dom, x, p) {
                            bad = Some(x);
                        }
                    }
                } else {
                    inst.for_each_arg(|x| {
                        if !self.available_before(&pos, &dom, x, b, i) {
                            bad = Some(x);
                        }
                    });
                }
                if let Some(x) = bad {
                    return self.err(format!("{v} uses {x} where it is not defined on every path"));
                }
                self.types(&pos, v)?;
            }
            if let Some(x) = data.term.arg()
                && !self.available_before(&pos, &dom, x, b, data.insts.len())
            {
                return self.err(format!("the terminator of {b} uses {x} where it is not defined on every path"));
            }
            self.term_types(b)?;
        }
        Ok(())
    }

    /// The rules of unwinding: an `invoke` ends a block whose last
    /// instruction is a call and names a landing block; a landing block
    /// starts with its landing pad (so it has no phi) and is entered by
    /// unwinding only; the value of a call that may unwind is read only
    /// where the call has returned.
    fn unwinding(&self, pos: &[Option<(Block, usize)>]) -> Result<()> {
        let f = self.f;
        // The block of the `invoke` each value of such a call belongs to.
        let mut owner: Vec<Option<Block>> = vec![None; f.insts.len()];
        let mut any = false;
        for &b in &self.cfg.rpo {
            let data = f.block(b);
            for (i, &v) in data.insts.iter().enumerate() {
                if !matches!(f.inst(v), Inst::LandingPad { .. }) {
                    continue;
                }
                if i != 0 || b == f.entry() {
                    return self
                        .err(format!("{v}: a landing pad that is not the first instruction of a landing block"));
                }
                if f.personality.is_none() {
                    return self.err(format!("{v}: a landing pad in a function without a personality"));
                }
                for &p in &self.cfg.preds[b.index()] {
                    if self.cfg.reachable(p) && !matches!(f.block(p).term, Term::Invoke(_, l) if l == b) {
                        return self.err(format!("{p} goes to the landing block {b} without unwinding"));
                    }
                }
            }
            let Term::Invoke(next, landing) = data.term else { continue };
            let Some(call) = f.invoke_call(b) else {
                return self.err(format!("{b} ends with invoke, but its last instruction is not a call"));
            };
            if next == landing || !f.is_landing(landing) {
                return self.err(format!("{b} unwinds to {landing}, which is not a landing block"));
            }
            let at = pos[call.index()].expect("placed").1;
            for &v in &data.insts[at..] {
                owner[v.index()] = Some(b);
                any = true;
            }
        }
        if !any {
            return Ok(());
        }
        // Who reads those values: (the block of the invoke, the block where
        // the value is read, the reader).
        let mut readers: Vec<(Block, Block, Value)> = vec![];
        for &u in &self.cfg.rpo {
            for &x in &f.block(u).insts {
                match f.inst(x) {
                    // A phi reads at the end of the predecessor; from the
                    // block of the invoke, on the edge of the return only.
                    Inst::Phi(incoming) => {
                        for &(p, y) in incoming {
                            if let Some(b) = owner[y.index()]
                                && self.cfg.reachable(p)
                            {
                                let Term::Invoke(next, landing) = f.block(b).term else { unreachable!() };
                                if p != b {
                                    readers.push((b, p, x));
                                } else if u != next {
                                    readers.push((b, landing, x));
                                }
                            }
                        }
                    }
                    Inst::Result(c, _) if owner[c.index()] == Some(u) => {}
                    inst => inst.for_each_arg(|y| {
                        if let Some(b) = owner[y.index()] {
                            readers.push((b, u, x))
                        }
                    }),
                }
            }
            if let Some(y) = f.block(u).term.arg()
                && let Some(b) = owner[y.index()]
            {
                readers.push((b, u, y));
            }
        }
        readers.sort();
        // Where the entry reaches without the edge of the return, the call
        // has not returned.
        let mut i = 0;
        while i < readers.len() {
            let b = readers[i].0;
            let Term::Invoke(next, _) = f.block(b).term else { unreachable!() };
            let mut seen = vec![false; f.blocks.len()];
            let mut work = vec![f.entry()];
            seen[f.entry().index()] = true;
            while let Some(x) = work.pop() {
                for &s in &self.cfg.succs[x.index()] {
                    if (x, s) != (b, next) && !std::mem::replace(&mut seen[s.index()], true) {
                        work.push(s);
                    }
                }
            }
            while i < readers.len() && readers[i].0 == b {
                let (_, u, x) = readers[i];
                if seen[u.index()] {
                    return self.err(format!("{x} reads a value of the call of {b} where the call may have unwound"));
                }
                i += 1;
            }
        }
        Ok(())
    }

    fn available_before(&self, pos: &[Option<(Block, usize)>], dom: &DomTree, x: Value, b: Block, i: usize) -> bool {
        match pos.get(x.index()).copied().flatten() {
            Some((db, di)) if db == b => di < i,
            Some((db, _)) => dom.dominates(db, b) && self.f.ty(x).is_some(),
            None => false,
        }
    }

    fn available_at_end(&self, pos: &[Option<(Block, usize)>], dom: &DomTree, x: Value, b: Block) -> bool {
        self.available_before(pos, dom, x, b, usize::MAX)
    }

    fn ty(&self, v: Value) -> Result<Type> {
        match self.f.ty(v) {
            Some(t) => Ok(t),
            None => self.err(format!("{v} has no value")),
        }
    }

    /// `pos` is where each value stands ([`positions`]), computed once for
    /// the whole function.
    fn types(&self, pos: &[Option<(Block, usize)>], v: Value) -> Result<()> {
        let f = self.f;
        let ty = f.ty(v);
        let want = |cond: bool, what: &str| if cond { Ok(()) } else { self.err(format!("{v}: {what}")) };
        // What a pass left of an access it replaced is not read.
        if let Some(align) = f.align(v).or(f.call_align(v)) {
            want(align.is_power_of_two(), "bad alignment of an access: a power of two")?;
        }
        if let Some(hint) = f.hint(v) {
            want(hint.is_power_of_two(), "bad hint of alignment of an access: a power of two")?;
            want(f.align(v).is_none(), "an access says an alignment or a hint, not both")?;
        }
        match f.inst(v) {
            Inst::Param(i) => want(f.params.get(*i as usize).copied() == ty, "the param does not match the signature"),
            Inst::Iconst(x) => {
                let t = self.ty(v)?;
                want(t.is_int() && x & !t.mask() == 0, "bad integer constant")
            }
            Inst::Fconst(x) => {
                let t = self.ty(v)?;
                want(t.is_float() && (t == Type::F64 || (*x as f32 as f64 == *x || x.is_nan())), "bad float constant")
            }
            Inst::Bin(op, a, b, wrap) => {
                let (ta, tb, t) = (self.ty(*a)?, self.ty(*b)?, self.ty(v)?);
                want(ta == tb && ta == t, "operands and result of different types")?;
                want(!t.is_vector(), "an operation of scalars on vectors")?;
                want(op.is_float() == t.is_float(), "integer operation on floats, or the reverse")?;
                want(!op.is_high() || t == Type::I64, &format!("{op} is of two i64"))?;
                want(
                    wrap.is_none()
                        || (Wrap::allowed(*op) && t.is_int() && t != Type::Ptr)
                        || (*op == BinOp::Add && t == Type::Ptr && !wrap.nsw()),
                    &format!("{op}{wrap}: nuw and nsw are of add, sub, mul and shl of integers, add nuw of pointers"),
                )
            }
            Inst::Unary(op, a) => {
                let (ta, t) = (self.ty(*a)?, self.ty(v)?);
                // The roundings also of vectors of floats, lane by lane.
                if op.is_bits() {
                    return want(
                        ta == t && matches!(t, Type::I32 | Type::I64),
                        &format!("{op} is of an i32 or an i64"),
                    );
                }
                let float = t.is_float() || (op.is_rounding() && t.lane().is_some_and(Lane::is_float));
                want(ta == t && (!t.is_vector() || op.is_rounding()) && op.is_float() == float, "bad unary operation")
            }
            Inst::VConst(bytes) => want(
                ty.is_some_and(Type::is_vector) && bytes[ty.map_or(0, Type::bytes) as usize..].iter().all(|&b| b == 0),
                "vconst gives a vector, its bytes past those of its type 0",
            ),
            Inst::VHalf(a, n) => {
                let ta = self.ty(*a)?;
                want(ta.is_wide() && *n < 2 && ty == Some(ta.half()), "bad vhalf: a half of a vector of 32 bytes")
            }
            Inst::VConcat(a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                want(
                    matches!(ta, Type::Vector(_)) && ta == tb && ty == Some(ta.wide()),
                    "bad vconcat: two vectors of 16 bytes of one type",
                )
            }
            Inst::VBin(op, a, b) => {
                let (ta, tb, t) = (self.ty(*a)?, self.ty(*b)?, self.ty(v)?);
                let Some(lane) = t.lane() else { return self.err(format!("{v}: v{op} gives a vector")) };
                let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
                want(ta == t && (if shift { tb == Type::I32 } else { tb == t }), "bad operands of a vector operation")?;
                let ok = match op {
                    BinOp::UMulH | BinOp::SMulH => false,
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor => !lane.is_float(),
                    BinOp::Shl | BinOp::LShr | BinOp::AShr => !lane.is_float(),
                    BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => lane.is_float(),
                    BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => false,
                };
                want(ok, &format!("v{op} on lanes of {lane:?}"))
            }
            Inst::VIcmp(_, a, b) | Inst::VFcmp(_, a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                let float = matches!(f.inst(v), Inst::VFcmp(..));
                let lane = ta.lane().filter(|l| l.is_float() == float && ta == tb);
                want(
                    lane.is_some_and(|l| ty == Some(ta.with_lane(l.int()))),
                    "bad comparison of vectors: two vectors, a vector of integer lanes of their width",
                )
            }
            Inst::VSplat(a) => {
                let ta = self.ty(*a)?;
                want(ty.and_then(Type::lane).is_some_and(|l| l.ty() == ta), "vsplat of a scalar of another type")
            }
            Inst::VExtract(a, n) => {
                let ta = self.ty(*a)?;
                want(
                    ta.lane().is_some_and(|l| (*n as u32) < ta.lanes() && ty == Some(l.ty())),
                    "bad vextract: a lane of a vector",
                )
            }
            Inst::VInsert(a, x, n) => {
                let (ta, tx) = (self.ty(*a)?, self.ty(*x)?);
                want(
                    ta.lane().is_some_and(|l| (*n as u32) < ta.lanes() && tx == l.ty() && ty == Some(ta)),
                    "bad vinsert: a scalar into a lane of a vector",
                )
            }
            Inst::VShuffle(a, b, picks) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                let lanes = ta.lanes() as usize;
                want(
                    ta.is_vector()
                        && ta == tb
                        && ty == Some(ta)
                        && picks[..lanes].iter().all(|&k| (k as usize) < 2 * lanes)
                        && picks[lanes..].iter().all(|&k| k == 0),
                    "bad vshuffle: two vectors of one type, lanes of either",
                )
            }
            Inst::Icmp(_, a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                want(ta == tb && ta.is_int() && ty == Some(Type::I8), "bad integer comparison")
            }
            Inst::Fcmp(_, a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                want(ta == tb && ta.is_float() && ty == Some(Type::I8), "bad float comparison")
            }
            Inst::Cast(op, a) => {
                let (from, to) = (self.ty(*a)?, self.ty(v)?);
                let ok = match op {
                    CastOp::Zext | CastOp::Sext => from.is_int() && to.is_int() && to.bits() > from.bits(),
                    CastOp::Trunc => from.is_int() && to.is_int() && to.bits() < from.bits(),
                    CastOp::Bitcast => from.bits() == to.bits() && from != to && from.is_vector() == to.is_vector(),
                    CastOp::FToSI | CastOp::FToUI => match (from.lane(), to.lane()) {
                        (Some(x), Some(y)) => x.is_float() && y == x.int() && from.bytes() == to.bytes(),
                        _ => from.is_float() && to.is_int(),
                    },
                    CastOp::SIToF | CastOp::UIToF => match (from.lane(), to.lane()) {
                        (Some(x), Some(y)) => y.is_float() && x == y.int() && from.bytes() == to.bytes(),
                        _ => from.is_int() && to.is_float(),
                    },
                    CastOp::FExt => from == Type::F32 && to == Type::F64,
                    CastOp::FTrunc => from == Type::F64 && to == Type::F32,
                };
                want(ok, &format!("cannot {op} {from} to {to}"))
            }
            Inst::Select(c, a, b) => {
                let (tc, ta, tb, t) = (self.ty(*c)?, self.ty(*a)?, self.ty(*b)?, self.ty(v)?);
                want(tc.is_int() && tc != Type::Ptr && ta == tb && ta == t, "bad select")
            }
            Inst::Fma(op, a, b, c) => {
                let (ta, tb, tc, t) = (self.ty(*a)?, self.ty(*b)?, self.ty(*c)?, self.ty(v)?);
                let float = t.is_float() || t.lane().is_some_and(Lane::is_float);
                want(
                    ta == t && tb == t && tc == t && float,
                    &format!("bad {op}: three floats of its type, or vectors of floats"),
                )
            }
            Inst::Load(a, _) => {
                self.ty(v)?;
                want(self.ty(*a)? == Type::Ptr, "load from a value that is not a ptr")
            }
            Inst::Store(x, a, _) => {
                self.ty(*x)?;
                want(self.ty(*a)? == Type::Ptr && ty.is_none(), "store to a value that is not a ptr")
            }
            Inst::Slot { size, align } => {
                want(ty == Some(Type::Ptr) && align.is_power_of_two() && *size > 0, "bad slot")
            }
            Inst::Addr(_) => want(ty == Some(Type::Ptr), "addr gives a ptr"),
            Inst::Call(_, args, sret) => {
                want(!sret || args.first().map(|&a| self.ty(a)).transpose()? == Some(Type::Ptr), SRET_ARG)?;
                args.iter().try_for_each(|&a| self.ty(a).map(|_| ()))
            }
            Inst::CallInd(p, args, sret) => {
                want(self.ty(*p)? == Type::Ptr, "call_ind through a value that is not a ptr")?;
                want(!sret || args.first().map(|&a| self.ty(a)).transpose()? == Some(Type::Ptr), SRET_ARG)?;
                args.iter().try_for_each(|&a| self.ty(a).map(|_| ()))
            }
            Inst::CallAs(conv, callee, args, sret) => {
                let Some(word) = conv.word() else {
                    return self.err(format!("{v}: a call in the C convention as one of another"));
                };
                if let Callee::Value(p) = callee
                    && self.ty(*p)? != Type::Ptr
                {
                    return self.err(format!("{v}: {word}call_ind through a value that is not a ptr"));
                }
                let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect::<Result<_>>()?;
                want(!sret || types.first() == Some(&Type::Ptr), SRET_ARG)?;
                want(
                    *conv != Conv::Swift
                        || types.len() >= 2 + *sret as usize && types.ends_with(&SWIFT_LAST) && ty == Some(Type::Ptr),
                    SWIFT_SHAPE,
                )
            }
            Inst::Phi(incoming) => {
                let t = self.ty(v)?;
                for &(_, x) in incoming {
                    want(self.ty(x)? == t, "phi of values of different types")?;
                }
                Ok(())
            }
            Inst::Sys(op, args) => {
                let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect::<Result<_>>()?;
                let (params, ret) = op.signature();
                want(
                    types == params && ty == ret,
                    match op {
                        SysOp::Write => "sys write takes (i32 fd, ptr, i64 len) and gives an i64",
                        SysOp::Exit => "sys exit takes an i32",
                        SysOp::Read => "sys read takes (i32 fd, ptr, i64 len) and gives an i64",
                        SysOp::Clock => "sys clock takes (i32 clock, ptr) and gives an i64",
                        SysOp::Sleep => "sys sleep takes a ptr and gives an i64",
                        SysOp::Random => "sys random takes (ptr, i64 len) and gives an i64",
                    },
                )
            }
            Inst::Copy(a) => want(Some(self.ty(*a)?) == ty, "copy of another type"),
            Inst::Asm(asm) => {
                asm.args().try_for_each(|a| self.ty(a).map(|_| ()))?;
                asm.check(ty, &|a| f.ty(a)).or_else(|e| self.err(format!("{v}: {e}")))
            }
            // Each output says its own type and register: any may be left
            // out, and they are read in any order.
            Inst::Result(c, n) if let Inst::Asm(asm) = f.inst(*c) => {
                want(*n >= 1 && asm.outputs().nth(*n as usize) == ty && ty.is_some(), "not an output of the asm")?;
                let (Some((bc, ic)), Some((bv, iv))) = (pos[c.index()], pos[v.index()]) else {
                    return self.err(format!("{v}: result of an asm in no block"));
                };
                let between = &f.block(bv).insts[ic + 1..iv.max(ic + 1)];
                want(
                    bc == bv && iv > ic && between.iter().all(|&x| matches!(f.inst(x), Inst::Result(cc, _) if cc == c)),
                    "a result is not right after its asm",
                )?;
                want(!between.iter().any(|&x| matches!(f.inst(x), Inst::Result(_, m) if m == n)), "a result read twice")
            }
            Inst::Result(c, 1) if matches!(f.inst(*c), Inst::LandingPad { .. }) => want(
                ty == Some(Type::I32) && pos[c.index()].is_some_and(|(b, i)| pos[v.index()] == Some((b, i + 1))),
                "the selector of a landing pad is an i32, read right after it",
            ),
            Inst::Result(c, n) => {
                self.ty(v)?;
                want(*n >= 1 && f.inst(*c).is_call(), "result of what is not a call")?;
                // Right after the call, or after other results of it.
                let (Some((bc, ic)), Some((bv, iv))) = (pos[c.index()], pos[v.index()]) else {
                    return self.err(format!("{v}: result of a call in no block"));
                };
                let between = &f.block(bv).insts[ic + 1..iv.max(ic + 1)];
                want(
                    bc == bv && iv > ic && between.iter().all(|&x| matches!(f.inst(x), Inst::Result(cc, _) if cc == c)),
                    "a result is not right after its call",
                )?;
                // Its register follows from those before it: a backend
                // counts the results, and one is not read alone.
                let numbers = |list: &[Value]| list.iter().any(|&x| matches!(f.inst(x), Inst::Result(_, m) if m == n));
                want(!numbers(between), "a result read twice")?;
                let run = f.block(bc).insts[ic + 1..].iter();
                let run = run.take_while(|&&x| matches!(f.inst(x), Inst::Result(cc, _) if cc == c)).count();
                want(*n as usize <= run, "a result read without those before it")
            }
            Inst::RetExtra(n, x) => {
                let t = self.ty(*x)?;
                want(
                    *n >= 1 && f.extra_rets.get(*n as usize - 1) == Some(&t) && ty.is_none(),
                    "retx does not match the extra results of the function",
                )
            }
            Inst::LandingPad { cleanup, clauses } => {
                want(ty == Some(Type::Ptr), "a landing pad gives a ptr, the exception")?;
                want(*cleanup || !clauses.is_empty(), "a landing pad that stops nothing")
            }
            Inst::TypeId(_) => want(ty == Some(Type::I32), "typeid gives an i32"),
            Inst::Nop => want(ty.is_none(), "nop has no value"),
            Inst::Alloca(size, align) => want(
                ty == Some(Type::Ptr) && self.ty(*size)? == Type::I64 && align.is_power_of_two() && *align <= 4096,
                "bad alloca: an i64 of bytes, an alignment of a power of two up to 4096, a ptr",
            ),
            Inst::StackSave => want(ty == Some(Type::Ptr), "stacksave gives a ptr"),
            Inst::StackArgs(n) => want(
                ty == Some(Type::Ptr) && n % 4 == 0 && *n <= 256,
                "bad stackargs: a number of bytes, a multiple of 4 up to 256, and a ptr",
            ),
            Inst::StackRestore(level) => {
                want(ty.is_none() && self.ty(*level)? == Type::Ptr, "stackrestore takes a ptr and has no value")
            }
            // Its operand is no use: a value the passes removed, or one
            // that does not dominate it, is not checked; it must exist.
            Inst::Debug(var, what) => {
                want(ty.is_none(), "debug has no value")?;
                let (scope, _) = debug_var_parts(*var);
                want(scope as usize <= f.inlined.len(), "debug names a scope the function does not have")?;
                match *what {
                    DebugValue::Addr(x) | DebugValue::Value(x) => {
                        want(x.index() < f.insts.len(), "debug names a value the function does not have")
                    }
                    DebugValue::Const(t, bits) => {
                        let fits = if t == Type::F32 { bits >> 32 == 0 } else { t.is_float() || bits & !t.mask() == 0 };
                        want(fits, "bad constant of debug")
                    }
                    DebugValue::Declared | DebugValue::Unknown | DebugValue::Out => Ok(()),
                    DebugValue::Line(..) => {
                        let (_, n) = debug_var_parts(*var);
                        want(n == DEBUG_CALL_MARK, "debug line is for the mark of a call only")
                    }
                }
            }
        }
    }

    fn term_types(&self, b: Block) -> Result<()> {
        match &self.f.block(b).term {
            Term::Ret(v) => {
                let mut set: Vec<u32> = self
                    .f
                    .block(b)
                    .insts
                    .iter()
                    .filter_map(|&x| match self.f.inst(x) {
                        Inst::RetExtra(n, _) => Some(*n),
                        _ => None,
                    })
                    .collect();
                set.sort();
                if set != (1..=self.f.extra_rets.len() as u32).collect::<Vec<_>>() {
                    return self.err(format!("{b} returns without setting each extra result once"));
                }
                let t = v.map(|v| self.ty(v)).transpose()?;
                if t != self.f.ret {
                    let show = |t: Option<Type>| t.map_or("nothing".to_string(), |t| t.to_string());
                    return self.err(format!("{b} returns {}, the function returns {}", show(t), show(self.f.ret)));
                }
            }
            Term::Br(c, ..) | Term::Switch(c, ..) => {
                let t = self.ty(*c)?;
                if !t.is_int() {
                    return self.err(format!("{b} branches on a {t}"));
                }
            }
            Term::Resume(x) => {
                if self.ty(*x)? != Type::Ptr {
                    return self.err(format!("{b} resumes with a value that is not a ptr"));
                }
            }
            Term::Jump(_) | Term::Trap | Term::Unreachable | Term::Invoke(..) => {}
        }
        Ok(())
    }
}
