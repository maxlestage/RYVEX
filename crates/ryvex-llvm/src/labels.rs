//! Labels as values (`&&label` and `goto *p` of GNU C): `blockaddress` and
//! `indirectbr`.
//!
//! The IR of RYVEX has no address of a block. The address of a label becomes
//! a number: no two labels of the module have the same, and none is that of
//! an object, since no system maps the first pages of memory where they
//! would be ([`FIRST`]). An `indirectbr` is a `switch` on these numbers, over
//! the blocks it names, and stops the program for any other value.
//!
//! A program cannot tell such a number from an address as long as it only
//! keeps it, copies it, compares it with another label or with null, takes
//! the difference of two labels, adds it to a label again and goes there.
//! Anything else is refused, since it would give a wrong result in silence:
//! memory read or written at a label (the copy of the code between two
//! labels), its distance from a function, an order between labels, and a
//! label that leaves what this pass can follow (given to a function, returned,
//! stored where a pointer that is not of the module points), of which another
//! module would have no use but one of these.
//!
//! To know it, the pass follows the labels through the module: for each
//! value, whether it may hold a label and which objects it may point to (the
//! variables local to the module and the `alloca`s, each as a whole); for
//! each object, what it may hold. It goes on until nothing is new, each step
//! only adding to these sets, then looks at every use of a label. Where a
//! value may point to more than [`MANY`] objects, they are followed as one:
//! the time this takes grows as the module does, and not as its square, when
//! a table names thousands of objects.

use crate::Error;
use crate::llvm::{BasicBlock, Const, ConstExpr, Function, Inst, InstKind, Linkage, Module, Operand, Term, Ty, Typed};
use std::collections::{BTreeSet, HashMap};

/// The number of the first label. Programs mark things with smaller
/// addresses (1, 2...), which no label may be equal to.
const FIRST: i128 = 0x1000;

/// What a value or an object may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    /// The address of a label, or the difference of two.
    Label,
    /// The address of something this pass does not follow.
    Other,
    /// The address of the object of this index.
    Object(usize),
}

type Set = BTreeSet<Atom>;

/// How many objects a set may name before they are followed as one.
const MANY: usize = 64;

fn has_label(s: &Set) -> bool {
    s.contains(&Atom::Label)
}

/// Whether a constant has the address of a label in it.
fn names_label(c: &Const) -> bool {
    match c {
        Const::BlockAddress(..) => true,
        Const::Aggregate(items) => items.iter().any(|(_, c)| names_label(c)),
        Const::Splat(item) => names_label(&item.1),
        Const::Expr(e) => match &**e {
            ConstExpr::Gep { base, indices, .. } => names_label(&base.1) || indices.iter().any(|(_, c)| names_label(c)),
            ConstExpr::Cast { value, .. } => names_label(&value.1),
            ConstExpr::Bin { a, b, .. } | ConstExpr::Icmp { a, b, .. } => names_label(&a.1) || names_label(&b.1),
        },
        _ => false,
    }
}

/// Calls `f` on each operand of an instruction.
fn operands<'a>(k: &'a InstKind, f: &mut dyn FnMut(&'a Operand)) {
    match k {
        InstKind::Bin { a, b, .. } | InstKind::Icmp { a, b, .. } | InstKind::Fcmp { a, b, .. } => {
            f(a);
            f(b);
        }
        InstKind::FNeg { a, .. } => f(a),
        InstKind::Cast { value, .. } | InstKind::Freeze(value) => f(&value.value),
        InstKind::Select { cond, a, b } => [cond, a, b].into_iter().for_each(|x| f(&x.value)),
        InstKind::Alloca { count, .. } => count.iter().for_each(|x| f(&x.value)),
        InstKind::Load { ptr, .. } => f(&ptr.value),
        InstKind::Store { value, ptr, .. } | InstKind::AtomicRmw { value, ptr, .. } => {
            f(&value.value);
            f(&ptr.value);
        }
        InstKind::Gep { base, indices, .. } => {
            f(&base.value);
            indices.iter().for_each(|x| f(&x.value));
        }
        InstKind::Phi { incoming, .. } => incoming.iter().for_each(|(x, _)| f(x)),
        InstKind::Call { callee, args, .. } => {
            f(callee);
            args.iter().for_each(|x| f(&x.value));
        }
        InstKind::ExtractValue { agg, .. } => f(&agg.value),
        InstKind::InsertValue { agg, value, .. } => [agg, value].into_iter().for_each(|x| f(&x.value)),
        InstKind::ExtractElement { vector, index } => [vector, index].into_iter().for_each(|x| f(&x.value)),
        InstKind::InsertElement { vector, value, index } => {
            [vector, value, index].into_iter().for_each(|x| f(&x.value));
        }
        InstKind::ShuffleVector { a, b, mask } => [a, b, mask].into_iter().for_each(|x| f(&x.value)),
        InstKind::CmpXchg { ptr, cmp, new, .. } => [ptr, cmp, new].into_iter().for_each(|x| f(&x.value)),
        InstKind::VaArg { list, .. } => f(&list.value),
        InstKind::CatchPad { args, .. } => args.iter().for_each(|x| f(&x.value)),
        InstKind::Fence { .. }
        | InstKind::LandingPad { .. }
        | InstKind::CleanupPad { .. }
        | InstKind::Unsupported(_) => {}
    }
}

fn operand_of(t: &Term) -> Option<&Operand> {
    match t {
        Term::Ret(Some(v)) | Term::CondBr(v, ..) | Term::Resume(v) => Some(&v.value),
        Term::Switch { value, .. } => Some(&value.value),
        Term::IndirectBr(p, _) => Some(&p.value),
        _ => None,
    }
}

/// Whether a module has something for this pass to do.
pub fn needed(m: &Module) -> bool {
    let of_operand = |o: &Operand| matches!(o, Operand::Const(c) if names_label(c));
    m.globals.iter().filter_map(|g| g.init.as_ref()).any(names_label)
        || m.aliases.iter().any(|a| names_label(&a.aliasee.1))
        || m.functions.iter().flat_map(|f| &f.blocks).any(|b| {
            let mut found = matches!(b.term, Term::IndirectBr(..)) || operand_of(&b.term).is_some_and(of_operand);
            b.insts.iter().for_each(|i| operands(&i.kind, &mut |o| found |= of_operand(o)));
            found
        })
}

/// The functions whose result is their first argument, which they do
/// nothing else with.
fn gives_back(callee: &str) -> bool {
    ["expect.", "launder.", "strip.", "ssa.copy", "threadlocal.address"]
        .iter()
        .any(|n| callee.strip_prefix("llvm.").is_some_and(|c| c.starts_with(n)))
}

/// The intrinsics that keep nothing of their arguments.
fn keeps_nothing(callee: &str) -> bool {
    ["lifetime.", "dbg.", "invariant.", "assume", "prefetch"]
        .iter()
        .any(|n| callee.strip_prefix("llvm.").is_some_and(|c| c.starts_with(n)))
}

fn is_copy(callee: &str) -> bool {
    callee.starts_with("llvm.memcpy.") || callee.starts_with("llvm.memmove.")
}

/// What a use of a label that is not one of those allowed is.
type Refusal = Result<(), String>;

const LEAVES: &str = "the address of a label that leaves the module (given to a function, returned, or stored where \
                      a pointer from elsewhere points)";
const READS: &str = "memory read or written at the address of a label";
const COMPUTES: &str = "arithmetic on the address of a label, but the difference of two labels and its sum with one";
const COMPARES: &str = "a comparison of the address of a label, but for equality with another or with null";

struct Labels<'m> {
    m: &'m Module,
    /// The variables local to the module that this pass follows.
    globals: HashMap<&'m str, usize>,
    /// The `alloca`s, by the function and the name.
    allocas: HashMap<(usize, &'m str), usize>,
    names: Vec<&'m str>,
    /// The object each one is followed as: itself, or another it was merged
    /// with ([`Labels::merge`]), which has what both hold.
    merged: Vec<usize>,
    /// What each object may hold.
    holds: Vec<Set>,
    /// The objects whose address another module may have.
    escaped: Vec<bool>,
    /// What each named value of each function may be.
    values: Vec<HashMap<&'m str, Set>>,
    /// Whether the last pass over the module added something.
    grown: bool,
    /// Whether an empty set is that of a value that points to nothing, and
    /// not one the passes have yet to fill.
    settled: bool,
}

impl<'m> Labels<'m> {
    fn new(m: &'m Module) -> Labels<'m> {
        let mut l = Labels {
            m,
            globals: HashMap::new(),
            allocas: HashMap::new(),
            names: vec![],
            merged: vec![],
            holds: vec![],
            escaped: vec![],
            values: vec![HashMap::new(); m.functions.len()],
            grown: true,
            settled: false,
        };
        for g in &m.globals {
            // Those of a named section may be read through its bounds.
            let local = matches!(g.linkage, Linkage::Internal | Linkage::Private) && g.section.is_none();
            if local && g.init.is_some() {
                let object = l.object(&g.name);
                l.globals.insert(&g.name, object);
            }
        }
        for (i, f) in m.functions.iter().enumerate() {
            for inst in f.blocks.iter().flat_map(|b| &b.insts) {
                if let (InstKind::Alloca { .. }, Some(name)) = (&inst.kind, &inst.name) {
                    let object = l.object(name);
                    l.allocas.insert((i, name), object);
                }
            }
        }
        l
    }

    fn object(&mut self, name: &'m str) -> usize {
        self.names.push(name);
        self.merged.push(self.merged.len());
        self.holds.push(Set::new());
        self.escaped.push(false);
        self.names.len() - 1
    }

    /// The object that `o` is followed as.
    fn root(&self, mut o: usize) -> usize {
        while self.merged[o] != o {
            o = self.merged[o];
        }
        o
    }

    /// The set with each object by the one it is followed as.
    fn rooted(&self, s: &Set) -> Set {
        let rooted = |a: &Atom| if let Atom::Object(o) = *a { Atom::Object(self.root(o)) } else { *a };
        s.iter().map(rooted).collect()
    }

    /// The set, whose objects are followed as one from now on if there are
    /// more than [`MANY`]: this one holds what each did, and is one another
    /// module may have if one of them was. What it holds may then be too much
    /// in its turn.
    fn merge(&mut self, s: Set) -> Set {
        let mut s = self.rooted(&s);
        let mut large = s.clone();
        while large.len() > MANY {
            let objects: Vec<usize> =
                large.iter().filter_map(|a| if let Atom::Object(o) = *a { Some(o) } else { None }).collect();
            let Some((&first, others)) = objects.split_first() else { break };
            let mut held = std::mem::take(&mut self.holds[first]);
            for &o in others {
                self.merged[o] = first;
                held.extend(std::mem::take(&mut self.holds[o]));
            }
            let escaped = objects.iter().any(|&o| self.escaped[o]);
            self.escaped[first] = false;
            self.holds[first] = self.rooted(&held);
            if escaped {
                self.escape(&Set::from([Atom::Object(first)]));
            }
            self.grown = true;
            large = self.holds[first].clone();
            s = self.rooted(&s);
        }
        s
    }

    /// Another module may have the values of `s`: it may read, and write,
    /// the objects they point to.
    fn escape(&mut self, s: &Set) {
        for a in s {
            if let Atom::Object(o) = *a
                && let o = self.root(o)
                && !self.escaped[o]
            {
                self.escaped[o] = true;
                self.grown = true;
                self.holds[o].insert(Atom::Other);
                let held = self.holds[o].clone();
                self.escape(&held);
            }
        }
    }

    /// The memory at the values of `at` holds those of `s`.
    fn hold(&mut self, at: &Set, s: &Set) {
        for a in at {
            match *a {
                Atom::Object(o) => {
                    let o = self.root(o);
                    let known = self.rooted(&self.holds[o]);
                    let n = known.len();
                    let all = self.merge(&known | &self.rooted(s));
                    // Merging may have changed which one it is, and has
                    // noted that something is new.
                    let o = self.root(o);
                    self.grown |= all.len() > n;
                    self.holds[o] = self.rooted(&(&self.holds[o] | &all));
                    if self.escaped[o] {
                        self.escape(s);
                    }
                }
                _ => self.escape(s),
            }
        }
    }

    /// What the memory at the values of `at` may hold.
    fn held(&self, at: &Set) -> Set {
        let mut out = Set::new();
        for a in at {
            match *a {
                Atom::Object(o) => out.extend(&self.holds[self.root(o)]),
                _ => {
                    out.insert(Atom::Other);
                }
            }
        }
        self.rooted(&out)
    }

    fn constant(&self, c: &Const) -> Set {
        let both = |a: &Const, b: &Const| -> Set { &self.constant(a) | &self.constant(b) };
        match c {
            Const::BlockAddress(..) => Set::from([Atom::Label]),
            Const::Global(n) => {
                Set::from([self.globals.get(n.as_str()).map_or(Atom::Other, |&o| Atom::Object(self.root(o)))])
            }
            Const::Aggregate(items) => items.iter().flat_map(|(_, c)| self.constant(c)).collect(),
            Const::Splat(item) => self.constant(&item.1),
            Const::Expr(e) => match &**e {
                ConstExpr::Gep { base, indices, .. } => {
                    let by = indices.iter().flat_map(|(_, c)| self.constant(c)).collect();
                    self.place(self.constant(&base.1), by)
                }
                ConstExpr::Cast { op, value, .. } => Self::cast(op, self.constant(&value.1)),
                ConstExpr::Bin { a, b, .. } => both(&a.1, &b.1),
                ConstExpr::Icmp { .. } => Set::new(),
            },
            _ => Set::new(),
        }
    }

    /// Where a base moved by indices points: into the object of the base,
    /// and into those whose addresses are among the indices. From null, it is
    /// where the indices say.
    fn place(&self, mut base: Set, by: Set) -> Set {
        if !base.is_empty() {
            base.extend(by.into_iter().filter(|a| matches!(a, Atom::Object(_))));
            return base;
        }
        if self.settled { Self::cast("inttoptr", by) } else { by }
    }

    /// A pointer made from a number that comes from no pointer known is one
    /// from elsewhere.
    fn cast(op: &str, s: Set) -> Set {
        if op == "inttoptr" && s.is_empty() { Set::from([Atom::Other]) } else { s }
    }

    fn operand(&self, f: usize, o: &Operand) -> Set {
        match o {
            Operand::Local(n) => self.values[f].get(n.as_str()).map(|s| self.rooted(s)).unwrap_or_default(),
            Operand::Const(c) => self.constant(c),
            Operand::Metadata | Operand::Asm(..) => Set::new(),
        }
    }

    /// What an instruction may give, its effect on the objects noted.
    fn step(&mut self, f: usize, inst: &'m Inst) -> Set {
        let other = || Set::from([Atom::Other]);
        match &inst.kind {
            InstKind::Alloca { .. } => match inst.name.as_deref().and_then(|n| self.allocas.get(&(f, n))) {
                Some(&o) => Set::from([Atom::Object(self.root(o))]),
                None => Set::new(),
            },
            InstKind::Icmp { .. } | InstKind::Fcmp { .. } | InstKind::Fence { .. } => Set::new(),
            InstKind::Load { ptr, .. } => {
                let at = self.operand(f, &ptr.value);
                self.held(&at)
            }
            InstKind::Store { value, ptr, .. } => {
                let (s, at) = (self.operand(f, &value.value), self.operand(f, &ptr.value));
                self.hold(&at, &s);
                Set::new()
            }
            InstKind::AtomicRmw { ptr, value, .. } | InstKind::CmpXchg { ptr, new: value, .. } => {
                let (s, at) = (self.operand(f, &value.value), self.operand(f, &ptr.value));
                self.hold(&at, &s);
                &self.held(&at) | &s
            }
            InstKind::Call { callee, args, .. } => {
                let name = match callee {
                    Operand::Const(Const::Global(n)) => n.as_str(),
                    _ => "",
                };
                let sets: Vec<Set> = args.iter().map(|a| self.operand(f, &a.value)).collect();
                if keeps_nothing(name) {
                    return Set::new();
                }
                if gives_back(name) {
                    return sets.first().cloned().unwrap_or_default();
                }
                if is_copy(name) && sets.len() >= 2 {
                    let s = self.held(&sets[1]);
                    self.hold(&sets[0], &s);
                    return Set::new();
                }
                if name.starts_with("llvm.memset.") {
                    return Set::new();
                }
                for s in &sets {
                    self.escape(s);
                }
                other()
            }
            InstKind::Gep { base, indices, .. } => {
                let by = indices.iter().flat_map(|i| self.operand(f, &i.value)).collect();
                self.place(self.operand(f, &base.value), by)
            }
            // The distance of two places of one object leads to no other.
            InstKind::Bin { op, a, b, .. } if op == "sub" => {
                let (a, b) = (self.operand(f, a), self.operand(f, b));
                let all = &a | &b;
                let one = all.len() == 1 && matches!(all.first(), Some(Atom::Object(_)));
                let unknown = !self.settled && (a.is_empty() || b.is_empty());
                if one && (a == b || unknown) { Set::new() } else { all }
            }
            InstKind::Cast { op, value, .. } => {
                let s = self.operand(f, &value.value);
                if self.settled { Self::cast(op, s) } else { s }
            }
            InstKind::VaArg { .. }
            | InstKind::LandingPad { .. }
            | InstKind::CatchPad { .. }
            | InstKind::CleanupPad { .. }
            | InstKind::Unsupported(_) => other(),
            k => {
                let mut s = Set::new();
                operands(k, &mut |o| s.extend(self.operand(f, o)));
                s
            }
        }
    }

    /// Adds to the sets until nothing is new, then again with what an empty
    /// one means: each instruction then gives nothing its sets lack.
    fn follow(&mut self) {
        let m = self.m;
        for g in &m.globals {
            // `llvm.used` and `llvm.compiler.used` only keep what they name.
            if let Some(c) = g.init.as_ref().filter(|_| !g.name.starts_with("llvm.")) {
                let s = self.constant(c);
                let at = self.constant(&Const::Global(g.name.clone()));
                self.hold(&at, &s);
            }
        }
        for a in &m.aliases {
            let s = self.constant(&a.aliasee.1);
            self.escape(&s);
        }
        for (i, f) in m.functions.iter().enumerate() {
            for name in f.params.iter().filter_map(|p| p.name.as_deref()) {
                self.values[i].insert(name, Set::from([Atom::Other]));
            }
        }
        while std::mem::take(&mut self.grown) || !std::mem::replace(&mut self.settled, true) {
            for (i, f) in m.functions.iter().enumerate() {
                for b in &f.blocks {
                    for inst in &b.insts {
                        let s = self.step(i, inst);
                        if let Some(name) = &inst.name {
                            let known = self.values[i].remove(name.as_str()).unwrap_or_default();
                            let known = self.rooted(&known);
                            let all = self.merge(&known | &s);
                            self.grown |= all.len() > known.len();
                            self.values[i].insert(name, all);
                        }
                    }
                    if let Term::Ret(Some(v)) | Term::Resume(v) = &b.term {
                        let s = self.operand(i, &v.value);
                        self.escape(&s);
                    }
                }
            }
        }
    }

    /// `op` between values that may hold a label: the difference of two
    /// labels, or a label and such a difference.
    fn arithmetic(op: &str, a: &Set, b: &Set) -> Refusal {
        let ok = !has_label(a) && !has_label(b)
            || matches!(op, "add" | "sub") && [a, b].into_iter().all(|s| s.iter().eq([&Atom::Label]));
        if ok { Ok(()) } else { Err(COMPUTES.into()) }
    }

    /// The null pointer and the number 0, which no label is.
    fn is_null(o: &Operand) -> bool {
        matches!(o, Operand::Const(Const::Null | Const::Zero | Const::Int(0)))
    }

    fn check_constant(&self, c: &Const) -> Refusal {
        if !names_label(c) {
            return Ok(());
        }
        match c {
            Const::Aggregate(items) => items.iter().try_for_each(|(_, c)| self.check_constant(c)),
            Const::Splat(item) => self.check_constant(&item.1),
            Const::Expr(e) => match &**e {
                // The place of a label itself, as clang writes it at times.
                ConstExpr::Gep { base, indices, .. } => {
                    self.check_constant(&base.1)?;
                    if indices.iter().all(|(_, c)| matches!(c, Const::Int(0) | Const::Zero)) {
                        return Ok(());
                    }
                    Err(COMPUTES.into())
                }
                ConstExpr::Cast { op, value, to } => {
                    self.check_constant(&value.1)?;
                    Self::check_cast(op, to)
                }
                ConstExpr::Bin { op, a, b } => {
                    self.check_constant(&a.1)?;
                    self.check_constant(&b.1)?;
                    Self::arithmetic(op, &self.constant(&a.1), &self.constant(&b.1))
                }
                ConstExpr::Icmp { cond, a, b } => {
                    self.check_constant(&a.1)?;
                    self.check_constant(&b.1)?;
                    self.compared(cond, &a.0, &Operand::Const(a.1.clone()), &Operand::Const(b.1.clone()), 0)
                }
            },
            _ => Ok(()),
        }
    }

    /// A cast of a value that may hold a label: one that keeps the number
    /// whole.
    fn check_cast(op: &str, to: &Ty) -> Refusal {
        let whole = match to {
            Ty::Int(bits) => *bits >= 32,
            Ty::Ptr => true,
            _ => false,
        };
        let ok = whole
            && matches!(
                op,
                "ptrtoint" | "ptrtoaddr" | "inttoptr" | "bitcast" | "addrspacecast" | "trunc" | "zext" | "sext"
            );
        if ok { Ok(()) } else { Err(COMPUTES.into()) }
    }

    fn compared(&self, cond: &str, ty: &Ty, a: &Operand, b: &Operand, f: usize) -> Refusal {
        let (x, y) = (self.operand(f, a), self.operand(f, b));
        if !has_label(&x) && !has_label(&y) {
            return Ok(());
        }
        let known = |o: &Operand, s: &Set| has_label(s) || Self::is_null(o);
        // A part of a label may be 0.
        let whole = matches!(ty, Ty::Ptr) || matches!(ty, Ty::Int(bits) if *bits >= 32);
        if whole && matches!(cond, "eq" | "ne") && known(a, &x) && known(b, &y) { Ok(()) } else { Err(COMPARES.into()) }
    }

    /// Whether an instruction does with the labels only what their numbers
    /// allow.
    fn check(&self, f: usize, k: &InstKind) -> Refusal {
        let mut constants = Ok(());
        operands(k, &mut |o| {
            if let (Operand::Const(c), Ok(())) = (o, &constants) {
                constants = self.check_constant(c);
            }
        });
        constants?;
        let label = |o: &Operand| has_label(&self.operand(f, o));
        let not = |found: bool, why: &str| if found { Err(why.to_string()) } else { Ok(()) };
        match k {
            InstKind::Bin { op, a, b, .. } => Self::arithmetic(op, &self.operand(f, a), &self.operand(f, b)),
            InstKind::Icmp { cond, ty, a, b } => self.compared(cond, ty, a, b, f),
            InstKind::Cast { op, value, to, .. } if label(&value.value) => Self::check_cast(op, to),
            InstKind::Load { ptr, .. } => not(label(&ptr.value), READS),
            // What is stored elsewhere than in an object of the module.
            InstKind::Store { value, ptr, .. } => {
                not(label(&ptr.value), READS)?;
                not(label(&value.value) && self.operand(f, &ptr.value).contains(&Atom::Other), LEAVES)
            }
            InstKind::Gep { source, base, indices, .. } => {
                let zero = |t: &Typed| matches!(t.value, Operand::Const(Const::Int(0) | Const::Zero));
                match (label(&base.value), indices.iter().any(|i| label(&i.value))) {
                    (false, false) => Ok(()),
                    (true, false) if indices.iter().all(zero) => Ok(()),
                    // `(char *)&&a + difference`.
                    (true, true) if *source == Ty::Int(8) && indices.len() == 1 => {
                        Self::arithmetic("add", &self.operand(f, &base.value), &self.operand(f, &indices[0].value))
                    }
                    _ => Err(COMPUTES.into()),
                }
            }
            InstKind::Call { callee, args, .. } => {
                let name = match callee {
                    Operand::Const(Const::Global(n)) => n.as_str(),
                    _ => "",
                };
                not(label(callee), READS)?;
                if keeps_nothing(name) || gives_back(name) {
                    return Ok(());
                }
                if is_copy(name) || name.starts_with("llvm.memset.") {
                    not(args.iter().any(|a| label(&a.value)), READS)?;
                    let at = |i: usize| args.get(i).map(|a| self.operand(f, &a.value)).unwrap_or_default();
                    return not(is_copy(name) && has_label(&self.held(&at(1))) && at(0).contains(&Atom::Other), LEAVES);
                }
                not(args.iter().any(|a| label(&a.value)), LEAVES)
            }
            // The values that only pass by.
            InstKind::Phi { .. }
            | InstKind::Freeze(_)
            | InstKind::InsertValue { .. }
            | InstKind::ExtractValue { .. }
            | InstKind::ShuffleVector { .. }
            | InstKind::Fence { .. } => Ok(()),
            InstKind::Select { cond, .. } => not(label(&cond.value), COMPUTES),
            InstKind::ExtractElement { index, .. } | InstKind::InsertElement { index, .. } => {
                not(label(&index.value), COMPUTES)
            }
            InstKind::AtomicRmw { ptr, .. } | InstKind::CmpXchg { ptr, .. } => {
                let mut found = has_label(&self.held(&self.operand(f, &ptr.value)));
                operands(k, &mut |o| found |= label(o));
                not(found, "an atomic operation on the address of a label")
            }
            _ => {
                let mut found = false;
                operands(k, &mut |o| found |= label(o));
                not(found, COMPUTES)
            }
        }
    }

    fn check_all(&self) -> Result<(), Error> {
        let refused = |line: u32, at: &str, why: String| Error::new(line, format!("{at}: {why} is not supported"));
        for g in &self.m.globals {
            let Some(c) = g.init.as_ref().filter(|c| names_label(c)) else { continue };
            let at = format!("@{}", g.name);
            self.check_constant(c).map_err(|why| refused(g.line, &at, why))?;
            if !self.globals.contains_key(g.name.as_str()) {
                return Err(refused(g.line, &at, LEAVES.into()));
            }
        }
        for (i, f) in self.m.functions.iter().enumerate() {
            let at = format!("in @{}", f.name);
            for b in &f.blocks {
                for inst in &b.insts {
                    self.check(i, &inst.kind).map_err(|why| refused(inst.line, &at, why))?;
                }
                let Some(o) = operand_of(&b.term) else { continue };
                if let Operand::Const(c) = o {
                    self.check_constant(c).map_err(|why| refused(b.line, &at, why))?;
                }
                if has_label(&self.operand(i, o)) && !matches!(b.term, Term::IndirectBr(..)) {
                    let why = if matches!(b.term, Term::Ret(_) | Term::Resume(_)) { LEAVES } else { COMPUTES };
                    return Err(refused(b.line, &at, why.into()));
                }
            }
        }
        match (0..self.names.len()).find(|&o| self.merged[o] == o && self.escaped[o] && has_label(&self.holds[o])) {
            Some(o) => Err(refused(0, &format!("the variable `{}`", self.names[o]), LEAVES.into())),
            None => Ok(()),
        }
    }
}

/// The numbers of the labels, by the function and the block.
type Numbers = HashMap<(String, String), i128>;

/// Puts the numbers of the labels in a constant.
fn number(c: &mut Const, numbers: &mut Numbers, blocks: &HashMap<(&str, &str), ()>) -> Result<(), Error> {
    match c {
        Const::BlockAddress(f, b) => {
            if !blocks.contains_key(&(f.as_str(), b.as_str())) {
                return Err(Error::new(0, format!("blockaddress of %{b} in @{f}, which the module does not have")));
            }
            let next = FIRST + numbers.len() as i128;
            *c = Const::Int(*numbers.entry((f.clone(), b.clone())).or_insert(next));
        }
        Const::Aggregate(items) => {
            for (_, c) in items {
                number(c, numbers, blocks)?;
            }
        }
        Const::Splat(item) => number(&mut item.1, numbers, blocks)?,
        Const::Expr(e) => match &mut **e {
            ConstExpr::Gep { base, indices, .. } => {
                number(&mut base.1, numbers, blocks)?;
                for (_, c) in indices {
                    number(c, numbers, blocks)?;
                }
            }
            ConstExpr::Cast { value, .. } => number(&mut value.1, numbers, blocks)?,
            ConstExpr::Bin { a, b, .. } | ConstExpr::Icmp { a, b, .. } => {
                number(&mut a.1, numbers, blocks)?;
                number(&mut b.1, numbers, blocks)?;
            }
        },
        _ => {}
    }
    Ok(())
}

/// Calls `f` on each constant operand of a function.
fn constants(func: &mut Function, f: &mut dyn FnMut(&mut Const) -> Result<(), Error>) -> Result<(), Error> {
    let mut of = |o: &mut Operand| match o {
        Operand::Const(c) => f(c),
        _ => Ok(()),
    };
    for b in &mut func.blocks {
        for i in &mut b.insts {
            match &mut i.kind {
                InstKind::Bin { a, b, .. } | InstKind::Icmp { a, b, .. } | InstKind::Fcmp { a, b, .. } => {
                    of(a)?;
                    of(b)?;
                }
                InstKind::Cast { value, .. } | InstKind::Freeze(value) => of(&mut value.value)?,
                InstKind::Select { cond: x, a, b } | InstKind::ShuffleVector { a, b, mask: x } => {
                    of(&mut x.value)?;
                    of(&mut a.value)?;
                    of(&mut b.value)?;
                }
                InstKind::Store { value, .. } => of(&mut value.value)?,
                InstKind::Gep { base, indices, .. } => {
                    of(&mut base.value)?;
                    for i in indices {
                        of(&mut i.value)?;
                    }
                }
                InstKind::Phi { incoming, .. } => {
                    for (v, _) in incoming {
                        of(v)?;
                    }
                }
                InstKind::Call { args, .. } => {
                    for a in args {
                        of(&mut a.value)?;
                    }
                }
                InstKind::ExtractValue { agg, .. } => of(&mut agg.value)?,
                InstKind::InsertValue { agg, value, .. } => {
                    of(&mut agg.value)?;
                    of(&mut value.value)?;
                }
                InstKind::ExtractElement { vector, .. } => of(&mut vector.value)?,
                InstKind::InsertElement { vector, value, .. } => {
                    of(&mut vector.value)?;
                    of(&mut value.value)?;
                }
                // The others have no label (see `Labels::check`).
                _ => {}
            }
        }
        match &mut b.term {
            Term::IndirectBr(v, _) | Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Resume(v) => of(&mut v.value)?,
            Term::Switch { value, .. } => of(&mut value.value)?,
            _ => {}
        }
    }
    Ok(())
}

/// The module with numbers for the labels and a `switch` for each
/// `indirectbr`, or why it cannot be.
pub fn numbered(m: &Module) -> Result<Module, Error> {
    let mut labels = Labels::new(m);
    labels.follow();
    labels.check_all()?;
    let blocks: HashMap<(&str, &str), ()> =
        m.functions.iter().flat_map(|f| f.blocks.iter().map(|b| ((f.name.as_str(), b.name.as_str()), ()))).collect();
    let mut numbers = Numbers::new();
    let mut out = m.clone();
    for g in &mut out.globals {
        if let Some(c) = &mut g.init {
            number(c, &mut numbers, &blocks).map_err(|e| Error::new(g.line, e.message))?;
        }
    }
    for f in &mut out.functions {
        let line = f.line;
        constants(f, &mut |c| number(c, &mut numbers, &blocks)).map_err(|e| Error::new(line, e.message))?;
    }
    for f in &mut out.functions {
        // Where a value that is no label of the list goes.
        let mut wrong = "indirectbr.wrong".to_string();
        while f.blocks.iter().any(|b| b.name == wrong) {
            wrong.push('.');
        }
        let mut used = false;
        for b in &mut f.blocks {
            if let Term::IndirectBr(p, to) = &b.term {
                let mut cases: Vec<(Const, String)> = vec![];
                for l in to {
                    if !cases.iter().any(|(_, known)| known == l) {
                        let next = FIRST + numbers.len() as i128;
                        let n = *numbers.entry((f.name.clone(), l.clone())).or_insert(next);
                        cases.push((Const::Int(n), l.clone()));
                    }
                }
                b.term = Term::Switch { value: p.clone(), default: wrong.clone(), cases };
                used = true;
            }
        }
        if used {
            f.blocks.push(BasicBlock { name: wrong, insts: vec![], term: Term::Unreachable, line: f.line });
        }
    }
    // A label in a place this pass does not know of.
    if needed(&out) {
        return Err(Error::new(0, "the address of a label is not supported where the module has it"));
    }
    Ok(out)
}
