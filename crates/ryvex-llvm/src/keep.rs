//! Which operations of a function on vectors wider or narrower than a
//! register are made whole (see [`crate::pieces`]).
//!
//! A vector kept whole that is then read lane by lane, or put together from
//! lanes that were computed one by one, costs more than its elements alone:
//! so an operation is made whole when the processor has it, when what it
//! reads is made whole, and when something reads its result whole. As a
//! result depends on what it is computed from and on its readers, in loops
//! too, all operations are first taken for whole, and those that lack one
//! of these are taken out until none is.
//!
//! Vectors that fill a register are always held whole: they are not looked
//! at, nor are vectors of `i1` but as what others read or give.

use crate::llvm::{Const, InstKind, Operand, Term, Ty};
use crate::pieces::Shape;
use crate::translate::Fx;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::Lane;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// The operations taken apart, by the address of their instruction.
pub(crate) type Apart = HashSet<*const InstKind>;

/// What a type is here.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Other,
    /// A vector held in pieces, or in a part of a register.
    Held,
    /// A vector of `i1`.
    Flags,
}

struct Node<'m> {
    kind: &'m InstKind,
    result: Class,
    whole: bool,
    /// What it reads that must be whole, by number.
    reads: Vec<usize>,
    /// What reads it.
    readers: Vec<usize>,
    /// Whether a reader that is no node here takes it whole.
    taken: bool,
}

impl<'m> Fx<'_, 'm> {
    /// Whether an instruction is among those taken apart.
    pub(crate) fn is_apart(&mut self, k: &'m InstKind) -> bool {
        if self.pieces.kept.is_none() {
            let apart = if self.has_masks() { self.taken_apart() } else { Apart::new() };
            self.pieces.kept = Some(Rc::new(apart));
        }
        self.pieces.kept.as_ref().is_some_and(|a| a.contains(&std::ptr::from_ref(k)))
    }

    fn class(&self, ty: &Ty) -> Class {
        if !matches!(self.lay().resolve(ty), Ok(Ty::Vector(..))) {
            Class::Other
        } else if self.vector_of_flags(ty) {
            Class::Flags
        } else if self.shape(ty).is_some_and(|s| !s.plain) {
            Class::Held
        } else {
            Class::Other
        }
    }

    fn taken_apart(&mut self) -> Apart {
        self.pieces.apart = false;
        let lf = self.lf;
        // Most functions have none.
        let mut nodes: Vec<Node<'m>> = vec![];
        let mut held = false;
        for i in lf.blocks.iter().flat_map(|b| &b.insts) {
            let mut class = Class::Other;
            each_vector(&i.kind, &mut |ty, _| match self.class(ty) {
                Class::Held => class = Class::Held,
                Class::Flags if class == Class::Other => class = Class::Flags,
                _ => {}
            });
            let result = result_type(&i.kind).map_or(Class::Other, |ty| self.class(&ty));
            held |= class == Class::Held || result == Class::Held;
            if class != Class::Other || result != Class::Other {
                nodes.push(Node { kind: &i.kind, result, whole: true, reads: vec![], readers: vec![], taken: false });
            }
        }
        if !held {
            return Apart::new();
        }
        let at: HashMap<*const InstKind, usize> =
            nodes.iter().enumerate().map(|(n, node)| (std::ptr::from_ref(node.kind), n)).collect();
        let defs = self.definitions();
        let node_of = |name: &str| defs.get(name).and_then(|&k| at.get(&std::ptr::from_ref(k))).copied();
        for n in 0..nodes.len() {
            let kind = nodes[n].kind;
            nodes[n].whole = self.possible(kind, &defs);
            let mut reads = vec![];
            let element = matches!(kind, InstKind::ExtractElement { .. });
            each_vector(kind, &mut |ty, o| {
                let class = self.class(ty);
                let Operand::Local(name) = o else { return };
                if class == Class::Other {
                    return;
                }
                // None for an argument, or the result of an `invoke`.
                reads.extend(node_of(name));
            });
            for &r in &reads {
                nodes[r].readers.push(n);
                // An element of a vector of `i1` is read from the mask.
                nodes[r].taken |= element && nodes[r].result == Class::Flags;
            }
            // What starts a loop may be put together once before it.
            if matches!(kind, InstKind::Phi { .. }) {
                reads.retain(|&r| !matches!(nodes[r].kind, InstKind::InsertElement { .. }));
            }
            nodes[n].reads = reads;
        }
        for b in &lf.blocks {
            if let Term::Ret(Some(v)) = &b.term
                && let Operand::Local(name) = &v.value
                && let Some(r) = node_of(name)
            {
                nodes[r].taken = true;
            }
        }
        let mut work: Vec<usize> = (0..nodes.len()).collect();
        while let Some(n) = work.pop() {
            let node = &nodes[n];
            if !node.whole {
                continue;
            }
            let read = node.result == Class::Other || node.taken || node.readers.iter().any(|&r| nodes[r].whole);
            if read && node.reads.iter().all(|&r| nodes[r].whole) {
                continue;
            }
            nodes[n].whole = false;
            work.extend(&nodes[n].reads);
            work.extend(&nodes[n].readers);
        }
        let out = |n: &&Node| !n.whole;
        nodes.iter().filter(out).map(|n| std::ptr::from_ref(n.kind)).collect()
    }

    /// Whether the instruction can be made whole, when what it reads is:
    /// whether the processor does it in a few instructions.
    fn possible(&self, k: &InstKind, defs: &HashMap<&str, &'m InstKind>) -> bool {
        let shape = |ty: &Ty| self.shape(ty);
        let lane = |ty: &Ty| shape(ty).and_then(|s| s.vt.lane());
        let def = |o: &Operand| match o {
            Operand::Local(name) => defs.get(name.as_str()).copied(),
            _ => None,
        };
        // The same element in every lane.
        let same = |o: &Operand| match o {
            Operand::Const(Const::Splat(_) | Const::Zero) => true,
            Operand::Const(Const::Aggregate(items)) => items.iter().all(|i| *i == items[0]),
            _ => matches!(def(o), Some(InstKind::ShuffleVector { mask, .. }) if first_alone(&mask.value)),
        };
        match k {
            InstKind::Bin { ty, .. } if self.vector_of_flags(ty) => true,
            InstKind::Bin { op, ty, b, .. } => {
                lane(ty).is_some_and(|l| self.cheap(op, l))
                    && (!matches!(op.as_str(), "shl" | "lshr" | "ashr") || same(b))
            }
            InstKind::Icmp { ty, .. } | InstKind::Fcmp { ty, .. } | InstKind::FNeg { ty, .. } => shape(ty).is_some(),
            InstKind::Cast { op, value, to, .. } => self.possible_cast(op, &value.ty, to),
            InstKind::Load { volatile, atomic, .. } | InstKind::Store { volatile, atomic, .. } => !volatile && !atomic,
            InstKind::Phi { .. } | InstKind::Select { .. } | InstKind::Freeze(_) => true,
            InstKind::ShuffleVector { a, b, mask } => {
                self.vector_of_flags(&a.ty)
                    || first_alone(&mask.value) && matches!(def(&a.value), Some(InstKind::InsertElement { .. }))
                    || shape(&a.ty).is_some_and(|s| self.possible_shuffle(s, a.value == b.value, &mask.ty, &mask.value))
            }
            // Through memory by an index that is not known.
            InstKind::ExtractElement { vector, index } => {
                !self.vector_of_flags(&vector.ty) && matches!(index.value, Operand::Local(_))
            }
            InstKind::InsertElement { vector, index, .. } => {
                !self.vector_of_flags(&vector.ty)
                    && (matches!(index.value, Operand::Local(_))
                        || !matches!(def(&vector.value), Some(InstKind::InsertElement { .. })))
            }
            InstKind::Call { callee: Operand::Const(Const::Global(name)), args, .. } => {
                match name.strip_prefix("llvm.") {
                    Some(name) => args
                        .iter()
                        .find_map(|a| lane_or_flags(self, &a.ty))
                        .is_some_and(|l| self.possible_call(name, l)),
                    // Its arguments, in registers.
                    None => true,
                }
            }
            _ => false,
        }
    }

    fn possible_cast(&self, op: &str, from: &Ty, to: &Ty) -> bool {
        match (self.vector_of_flags(from), self.vector_of_flags(to)) {
            (true, true) => return true,
            (true, false) => {
                let number = matches!(op, "zext" | "sext" | "uitofp" | "sitofp") && self.shape(to).is_some();
                return number || op == "bitcast";
            }
            (false, true) => return op == "trunc" && self.shape(from).is_some(),
            _ => {}
        }
        let (Some(s), Some(t)) = (self.shape(from), self.shape(to)) else {
            // A scalar of the same bits.
            let one = [from, to].into_iter().find_map(|ty| self.shape(ty));
            return op == "bitcast" && one.is_some_and(|s| s.count == 1 && s.bytes() <= 16);
        };
        match op {
            "trunc" | "zext" | "sext" => true,
            _ => self.converts(op, s, t),
        }
    }

    /// Whether [`Fx::vector_convert`] has an instruction for a conversion,
    /// or a few.
    pub(crate) fn converts(&self, op: &str, s: Shape, t: Shape) -> bool {
        let (Some(f), Some(l)) = (s.vt.lane(), t.vt.lane()) else { return false };
        let small = |l: Lane| matches!(l, Lane::I8 | Lane::I16);
        let x86 = self.cx.arch == ryvex_codegen::Arch::X86_64;
        match op {
            "bitcast" => s.count == t.count && s.bytes() == t.bytes(),
            "sitofp" if f == Lane::I32 => l == Lane::F32,
            "fptosi" if l == Lane::I32 => f == Lane::F32,
            "sitofp" | "uitofp" if small(f) => l == Lane::F32,
            "fptosi" | "fptoui" if small(l) => f == Lane::F32,
            "sitofp" | "uitofp" | "fptosi" | "fptoui" => !x86 && f.bytes() == l.bytes(),
            _ => false,
        }
    }

    /// Whether each piece of the result of a shuffle is made of at most two
    /// vectors in an instruction or two.
    fn possible_shuffle(&self, s: Shape, alone: bool, ty: &Ty, mask: &Operand) -> bool {
        let Ok(Ty::Vector(m, _)) = self.lay().resolve(ty) else { return false };
        let Some(picks) = picks_of(mask, *m as usize) else { return false };
        let n = s.n * s.count;
        let picks: Vec<Option<usize>> =
            picks.into_iter().map(|p| p.filter(|&p| p < 2 * n).map(|p| if alone { p % n } else { p })).collect();
        self.easy(s, &picks)
    }

    fn possible_call(&self, name: &str, of: Option<Lane>) -> bool {
        let x86 = self.cx.arch == ryvex_codegen::Arch::X86_64;
        let has = |f: Features| !x86 || cpu::current().has(f);
        let parts: Vec<&str> = name.split('.').collect();
        let float = of.is_some_and(Lane::is_float);
        match (parts[0], parts.get(1).copied().unwrap_or("")) {
            ("vector", "reduce") => match (parts.get(2).copied().unwrap_or(""), of) {
                ("or" | "and", None) => true,
                (_, None) => false,
                ("smin" | "smax" | "umin" | "umax", Some(Lane::I64)) => has(Features::SSE4_2),
                ("add" | "and" | "or" | "xor" | "smin" | "smax" | "umin" | "umax", _) => !float,
                _ => false,
            },
            ("masked", "load" | "store") => {
                x86 && cpu::current().has(Features::AVX) && of.is_none_or(|l| l.bytes() >= 4)
            }
            ("experimental", "cttz") => of.is_none(),
            ("sadd" | "uadd" | "ssub" | "usub", "sat") => true,
            ("smin" | "smax" | "umin" | "umax" | "abs", _) => true,
            ("fabs" | "minnum" | "maxnum" | "fmuladd", _) => float,
            ("fma", _) => float && has(Features::FMA),
            ("floor" | "ceil" | "trunc" | "roundeven" | "rint" | "nearbyint", _) => float && has(Features::SSE4_1),
            ("round", _) => float && !x86,
            _ => false,
        }
    }
}

/// The lane of a vector (`Some(None)`: of `i1`).
fn lane_or_flags(fx: &Fx, ty: &Ty) -> Option<Option<Lane>> {
    if fx.vector_of_flags(ty) { Some(None) } else { fx.shape(ty).map(|s| s.vt.lane()) }
}

/// The mask of a shuffle that puts the first element in every lane.
fn first_alone(mask: &Operand) -> bool {
    matches!(mask, Operand::Const(Const::Zero))
}

/// The elements a shuffle picks, `m` of them: `None` where the result is
/// undefined.
pub(crate) fn picks_of(mask: &Operand, m: usize) -> Option<Vec<Option<usize>>> {
    let one = |c: &Const| match c {
        Const::Int(i) => Some(*i as usize),
        _ => None,
    };
    match mask {
        Operand::Const(Const::Aggregate(items)) => Some(items.iter().map(|(_, c)| one(c)).collect()),
        Operand::Const(Const::Zero) => Some(vec![Some(0); m]),
        Operand::Const(Const::Undef | Const::Poison) => Some(vec![None; m]),
        Operand::Const(Const::Splat(item)) => Some(vec![one(&item.1); m]),
        _ => None,
    }
}

/// Calls `f` on the operands of an instruction that may be vectors, with
/// their types.
fn each_vector<'a>(k: &'a InstKind, f: &mut dyn FnMut(&'a Ty, &'a Operand)) {
    match k {
        InstKind::Bin { ty, a, b, .. } | InstKind::Icmp { ty, a, b, .. } | InstKind::Fcmp { ty, a, b, .. } => {
            f(ty, a);
            f(ty, b);
        }
        InstKind::FNeg { ty, a } => f(ty, a),
        InstKind::Cast { value, .. } | InstKind::Store { value, .. } | InstKind::Freeze(value) => {
            f(&value.ty, &value.value);
        }
        InstKind::Select { cond, a, b } => [cond, a, b].into_iter().for_each(|x| f(&x.ty, &x.value)),
        InstKind::Phi { ty, incoming } => incoming.iter().for_each(|(x, _)| f(ty, x)),
        InstKind::Call { args, .. } => args.iter().for_each(|x| f(&x.ty, &x.value)),
        InstKind::ExtractElement { vector, .. } | InstKind::InsertElement { vector, .. } => {
            f(&vector.ty, &vector.value);
        }
        InstKind::ShuffleVector { a, b, .. } => [a, b].into_iter().for_each(|x| f(&x.ty, &x.value)),
        InstKind::InsertValue { value, .. } => f(&value.ty, &value.value),
        _ => {}
    }
}

/// The type of the result of an instruction that gives a vector.
fn result_type(k: &InstKind) -> Option<Ty> {
    let of = |ty: &Ty, e: Option<Ty>| match ty {
        Ty::Vector(n, x) => Some(Ty::Vector(*n, e.map_or_else(|| x.clone(), Box::new))),
        _ => None,
    };
    match k {
        InstKind::Bin { ty, .. } | InstKind::FNeg { ty, .. } | InstKind::Load { ty, .. } | InstKind::Phi { ty, .. } => {
            of(ty, None)
        }
        InstKind::Icmp { ty, .. } | InstKind::Fcmp { ty, .. } => of(ty, Some(Ty::Int(1))),
        InstKind::Cast { to: ty, .. } | InstKind::Call { ret: ty, .. } => of(ty, None),
        InstKind::Select { a: v, .. } | InstKind::Freeze(v) | InstKind::InsertElement { vector: v, .. } => {
            of(&v.ty, None)
        }
        InstKind::ShuffleVector { a, mask, .. } => match &a.ty {
            Ty::Vector(_, e) => of(&mask.ty, Some((**e).clone())),
            _ => None,
        },
        _ => None,
    }
}
