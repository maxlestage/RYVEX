//! Global value numbering, scoped by the dominator tree.
//!
//! Walking the dominator tree from the entry, each pure instruction is looked
//! up in a table of the computations available (those of the blocks that
//! dominate the current one): if the same computation on the same operands is
//! there, the instruction is replaced by it. Commutative operations and
//! comparisons are put in a canonical order first, so `a + b` meets `b + a`.
//! Phis of a block with the same incoming values are merged too.
//!
//! Loads are handled within a block, and in the blocks entered from that
//! block alone (they start with what it knew at its end): a load from the
//! same root, offset and type ([`crate::alias`]) as an earlier load or store,
//! with nothing in between that may write those bytes, reads what that one
//! read or wrote; a store that carries a [`ryvex_ir::TypeTag`] keeps what is
//! known of the accesses its tag keeps apart from it, wherever they are, for
//! the loads its tag keeps apart from it too. A
//! narrower integer load inside the bytes of an earlier
//! integer access reads a part of its value (`trunc (lshr x, 8 * k)`, where
//! `k` counts the bytes of the value below the part: the bytes before it in
//! memory on a little-endian target, those after it on a big-endian one, so
//! the pass has an entry for each: [`run`] and [`run_for`]); a lane of an
//! earlier vector, at the offset of the lane, is that lane
//! ([`Inst::VExtract`]), in either order. What a store or
//! a call may write is what the alias analysis cannot keep apart from it: a
//! store through an address of another object, or of the same root at other
//! bytes, keeps what is known; a call keeps what is known of the objects
//! that did not escape and that it is not given.
//!
//! Before that walk, the loads that read what every way into their block
//! gives (an `if` whose two sides store, a loop that reads at each turn
//! what it stored on the turn before) read it through phis, from a
//! dataflow over the whole graph with the same alias analysis; a load
//! known on every way in but one forward edge moves to that edge (the
//! module `joins`). Only the memory of objects that did not escape goes around
//! a loop: the rest is read again at each turn, as [`crate::licm`] leaves
//! it.

mod joins;

use crate::alias::{Analysis, Pts, Root};
use crate::util::{Replacements, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{
    Asm, BinOp, Block, ByteOrder, CastOp, DataLayout, FCond, FmaOp, Function, ICond, Inst, Type, TypeTag, UnOp, Value,
    Wrap,
};
use std::collections::{BTreeMap, HashMap, HashSet};

/// A computation, as compared by value numbering.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Int(Type, u64),
    /// A float constant, by the bits of its `f64`.
    Float(Type, u64),
    Bin(BinOp, Value, Value, Type),
    Unary(UnOp, Value),
    Icmp(ICond, Value, Value),
    Fcmp(FCond, Value, Value),
    Cast(CastOp, Value, Type),
    Select(Value, Value, Value),
    Fma(FmaOp, Value, Value, Value),
    Addr(String),
    Phi(Block, Vec<(Block, Value)>),
    VConst(Type, [u8; 32]),
    VBin(BinOp, Value, Value, Type),
    VIcmp(ICond, Value, Value),
    VFcmp(FCond, Value, Value),
    VSplat(Value, Type),
    VExtract(Value, u8),
    VInsert(Value, Value, u8),
    VShuffle(Value, Value, [u8; 32]),
    VHalf(Value, u8),
    VConcat(Value, Value),
    /// Inline assembly that is a computation.
    Asm(Box<Asm>),
}

/// The key of a pure instruction, or of a phi; `None` for other instructions.
/// The flags of an `add`, a `sub`, a `mul` and a `shl` are not in it: the
/// one kept takes the promises of both (see [`Wrap::meet`]).
fn key(f: &Function, b: Block, v: Value) -> Option<Key> {
    let ty = f.ty(v)?;
    let inst = f.inst(v);
    if !inst.is_pure() && !matches!(inst, Inst::Phi(_)) {
        return None;
    }
    Some(match inst {
        Inst::Iconst(x) => Key::Int(ty, *x),
        Inst::Fconst(x) => Key::Float(ty, x.to_bits()),
        Inst::Bin(op, a, c, _) => {
            let (a, c) = if op.is_commutative() && !op.is_float() && c < a { (*c, *a) } else { (*a, *c) };
            Key::Bin(*op, a, c, ty)
        }
        Inst::Unary(op, a) => Key::Unary(*op, *a),
        Inst::Icmp(cond, a, c) => {
            if c < a {
                Key::Icmp(cond.swap(), *c, *a)
            } else {
                Key::Icmp(*cond, *a, *c)
            }
        }
        Inst::Fcmp(cond, a, c) => Key::Fcmp(*cond, *a, *c),
        Inst::Cast(op, a) => Key::Cast(*op, *a, ty),
        Inst::Select(c, a, x) => Key::Select(*c, *a, *x),
        Inst::Fma(op, a, x, c) => Key::Fma(*op, *a, *x, *c),
        Inst::Addr(s) => Key::Addr(s.clone()),
        Inst::VConst(bytes) => Key::VConst(ty, *bytes),
        Inst::VBin(op, a, c) => {
            let (a, c) = if op.is_commutative() && !op.is_float() && c < a { (*c, *a) } else { (*a, *c) };
            Key::VBin(*op, a, c, ty)
        }
        Inst::VIcmp(cond, a, c) => {
            if c < a {
                Key::VIcmp(cond.swap(), *c, *a)
            } else {
                Key::VIcmp(*cond, *a, *c)
            }
        }
        Inst::VFcmp(cond, a, c) => Key::VFcmp(*cond, *a, *c),
        Inst::VSplat(a) => Key::VSplat(*a, ty),
        Inst::VExtract(a, n) => Key::VExtract(*a, *n),
        Inst::VInsert(a, x, n) => Key::VInsert(*a, *x, *n),
        Inst::VShuffle(a, c, picks) => Key::VShuffle(*a, *c, *picks),
        Inst::VHalf(a, n) => Key::VHalf(*a, *n),
        Inst::VConcat(a, c) => Key::VConcat(*a, *c),
        Inst::Asm(asm) => Key::Asm(asm.clone()),
        Inst::Phi(incoming) => {
            let mut incoming = incoming.clone();
            incoming.sort();
            Key::Phi(b, incoming)
        }
        _ => return None,
    })
}

/// The widest access of memory, in bytes: an access at most this far below
/// another may still reach it.
const WIDEST: i64 = 32;

/// What an access of memory read or wrote: its type, the value, the tag of
/// the access, and the stores since that its tag alone keeps apart from it.
type Known = (Type, Value, TypeTag, Passed);

/// The tags of the stores that what is known of an access stayed known
/// after because of its tag alone. A load with that tag may read what is
/// known; one with another tag (or none: a `memcpy`, a character) may read
/// the bytes those stores wrote.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Passed {
    None,
    One(TypeTag),
    Many,
}

impl Passed {
    fn add(self, tag: TypeTag) -> Passed {
        match self {
            Passed::None => Passed::One(tag),
            Passed::One(t) if t == tag => self,
            _ => Passed::Many,
        }
    }

    /// Whether a load with the tag `load` may read what is known of an
    /// access with the tag `known`.
    fn serves(self, known: TypeTag, load: TypeTag) -> bool {
        match self {
            Passed::None => true,
            _ if load == known => true,
            Passed::One(t) => !t.may_alias(load),
            Passed::Many => false,
        }
    }
}

/// The memory known at a point of a block: for each root of an address
/// ([`Analysis::root`]), by offset, the types read or written there, the
/// value they hold and the tag of the access that read or wrote it. A store
/// forgets what it may overwrite: the accesses of its root whose bytes it
/// touches, and what is known of the other roots the alias analysis cannot
/// keep apart from it, but the accesses its tag keeps apart from it (which
/// only serve the loads it is apart from too, [`Passed`]). A call (or a system call)
/// forgets what it may reach: the memory of objects that escaped, of
/// unknown memory, and of the objects its arguments point into. The roots
/// known are listed by the objects they may point into, so that neither
/// walks what it cannot touch: a block with many slots is not walked at
/// each access.
#[derive(Clone, Default)]
struct Memory {
    known: HashMap<Root, BTreeMap<i64, Vec<Known>>>,
    /// The roots known, by the objects they may point into.
    by_object: HashMap<u32, HashSet<Root>>,
    /// The roots known that may point into memory the function does not
    /// know.
    unknown: HashSet<Root>,
    /// The roots known that may point into an object that escaped.
    escaped: HashSet<Root>,
    /// The roots known that may point anywhere.
    any: HashSet<Root>,
}

impl Memory {
    /// What a load of `ty` at `r + o`, with `tag`, reads, when it is known.
    fn get(&self, r: &Root, o: i64, ty: Type, tag: TypeTag) -> Option<Value> {
        let at = self.known.get(r)?.get(&o)?;
        at.iter().find(|&&(t, _, k, over)| t == ty && over.serves(k, tag)).map(|&(_, x, ..)| x)
    }

    /// The accesses known at `r` from offsets `lo` to `hi` (included) that a
    /// load with `tag` may read, as (offset, type, value).
    fn around(&self, r: &Root, lo: i64, hi: i64, tag: TypeTag) -> impl Iterator<Item = (i64, Type, Value)> + '_ {
        self.known.get(r).into_iter().flat_map(move |m| m.range(lo..=hi)).flat_map(move |(&o, at)| {
            at.iter().filter(move |(_, _, k, over)| over.serves(*k, tag)).map(move |&(t, x, ..)| (o, t, x))
        })
    }

    /// Records that `r + o` holds `x`, of `ty`, which is not known there yet
    /// for `tag`, as an access with that tag read or wrote it.
    fn insert(&mut self, an: &Analysis, r: &Root, o: i64, ty: Type, x: Value, tag: TypeTag) {
        if !self.known.contains_key(r) {
            let p = an.root_pts(r);
            for &obj in p.objects() {
                self.by_object.entry(obj).or_default().insert(r.clone());
            }
            if p.is_any() {
                self.any.insert(r.clone());
            }
            if an.address_unknown(&p) {
                self.unknown.insert(r.clone());
            }
            if an.has_escaped(&p) {
                self.escaped.insert(r.clone());
            }
        }
        self.known.entry(r.clone()).or_default().entry(o).or_default().push((ty, x, tag, Passed::None));
    }

    /// Forgets everything known of a root.
    fn forget(&mut self, an: &Analysis, r: &Root) {
        if self.known.remove(r).is_none() {
            return;
        }
        let p = an.root_pts(r);
        for obj in p.objects() {
            if let Some(set) = self.by_object.get_mut(obj) {
                set.remove(r);
            }
        }
        self.any.remove(r);
        self.unknown.remove(r);
        self.escaped.remove(r);
    }

    /// Forgets what is known of a root that a store with `tag` may have
    /// written: all of it without a tag.
    fn forget_written(&mut self, an: &Analysis, r: &Root, tag: TypeTag) {
        if tag.is_none() {
            return self.forget(an, r);
        }
        let Some(m) = self.known.get_mut(r) else { return };
        m.retain(|_, at| {
            at.retain_mut(|(_, _, t, over)| {
                *over = over.add(tag);
                !t.may_alias(tag)
            });
            !at.is_empty()
        });
        if m.is_empty() {
            self.forget(an, r);
        }
    }

    /// Forgets what an access with `tag` may have written of every root of
    /// a list but `keep`.
    fn forget_all<'a>(
        &mut self,
        an: &Analysis,
        roots: impl IntoIterator<Item = &'a Root>,
        keep: Option<&Root>,
        tag: TypeTag,
    ) {
        let roots: Vec<Root> = roots.into_iter().filter(|&r| Some(r) != keep).cloned().collect();
        for r in &roots {
            self.forget_written(an, r, tag);
        }
    }

    /// Forgets what an access with `tag` may have written of the roots that
    /// memory at `p` may be: those of its objects, those of unknown memory,
    /// and those of escaped objects when `p` may be unknown memory, but
    /// `keep`.
    fn forget_reached(&mut self, an: &Analysis, p: &Pts, keep: Option<&Root>, tag: TypeTag) {
        if p.is_any() {
            let all: Vec<Root> = self.known.keys().cloned().collect();
            self.forget_all(an, &all, keep, tag);
            return;
        }
        let mut gone: Vec<Root> = self.any.iter().cloned().collect();
        for obj in p.objects() {
            gone.extend(self.by_object.get(obj).into_iter().flatten().cloned());
        }
        if an.address_unknown(p) {
            gone.extend(self.unknown.iter().cloned());
            gone.extend(self.escaped.iter().cloned());
        } else if an.has_escaped(p) {
            gone.extend(self.unknown.iter().cloned());
        }
        self.forget_all(an, &gone, keep, tag);
    }

    /// Forgets what a store of `ty` at `r + o`, with `tag`, may overwrite.
    fn store(&mut self, an: &Analysis, r: &Root, o: i64, ty: Type, tag: TypeTag) {
        let end = o + ty.bytes() as i64;
        if let Some(m) = self.known.get_mut(r) {
            let offsets: Vec<i64> = m.range(o - WIDEST + 1..end).map(|(&xo, _)| xo).collect();
            for xo in offsets {
                let at = m.get_mut(&xo).expect("an offset known");
                at.retain(|&(xt, ..)| !(o < xo + xt.bytes() as i64 && xo < end));
                if at.is_empty() {
                    m.remove(&xo);
                }
            }
        }
        self.forget_reached(an, &an.root_pts(r), Some(r), tag);
    }

    /// Forgets what a call of these arguments may write.
    fn call(&mut self, an: &Analysis, args: &[Value]) {
        let gone: Vec<Root> = self.any.iter().chain(&self.unknown).chain(&self.escaped).cloned().collect();
        self.forget_all(an, &gone, None, TypeTag::NONE);
        for &a in args {
            let p = an.pts(a);
            // An argument that names no object reaches none.
            if !p.objects().is_empty() || p.is_any() {
                self.forget_reached(an, &p, None, TypeTag::NONE);
            }
        }
    }
}

/// The part of `x` (an integer of `xt`) that a load of `ty` at `delta` bytes
/// from its start reads, as new instructions placed in `b` at `at`; `None`
/// when it is not a plain part.
#[allow(clippy::too_many_arguments)]
fn part_of(
    f: &mut Function,
    b: Block,
    at: usize,
    x: Value,
    xt: Type,
    delta: i32,
    ty: Type,
    layout: DataLayout,
) -> Option<Value> {
    if delta < 0 || delta as u32 + ty.bytes() > xt.bytes() {
        return None;
    }
    // A half of a vector of 32 bytes.
    if xt.is_wide() && ty == xt.half() && delta % 16 == 0 {
        let half = f.add_inst(Inst::VHalf(x, (delta / 16) as u8), Some(ty));
        f.block_mut(b).insts.insert(at, half);
        return Some(half);
    }
    // A lane of a vector: its lanes lie in memory in their order, whatever
    // the byte order.
    if let Some(l) = xt.lane() {
        if l.ty() != ty || !(delta as u32).is_multiple_of(l.bytes()) {
            return None;
        }
        let lane = f.add_inst(Inst::VExtract(x, (delta as u32 / l.bytes()) as u8), Some(ty));
        f.block_mut(b).insts.insert(at, lane);
        return Some(lane);
    }
    if !xt.is_int() || !ty.is_int() {
        return None;
    }
    // A `ptr` of 4 bytes is not the low half of an 8-byte value, nor are the
    // bytes after it its upper half.
    if !layout.wide_pointers() && (xt == Type::Ptr || ty == Type::Ptr) {
        return None;
    }
    // The bytes of `x` below the part read.
    let below = match layout.order {
        ByteOrder::Little => delta as u32,
        ByteOrder::Big => xt.bytes() - ty.bytes() - delta as u32,
    };
    let mut at = at;
    let mut v = x;
    if below > 0 {
        let k = f.add_inst(Inst::Iconst(8 * below as u64), Some(xt));
        let shifted = f.add_inst(Inst::Bin(BinOp::LShr, x, k, Wrap::NONE), Some(xt));
        f.block_mut(b).insts.splice(at..at, [k, shifted]);
        at += 2;
        v = shifted;
    }
    if ty != xt {
        let t = f.add_inst(Inst::Cast(CastOp::Trunc, v), Some(ty));
        f.block_mut(b).insts.insert(at, t);
        v = t;
    }
    Some(v)
}

/// Runs the pass, for a little-endian target. Returns whether the function
/// changed.
pub fn run(f: &mut Function) -> bool {
    run_for(f, ByteOrder::Little)
}

/// [`run`], for a big-endian target: the entry the pass lists use.
pub fn run_big(f: &mut Function) -> bool {
    run_for(f, ByteOrder::Big)
}

/// [`run`], for a little-endian target of 32-bit pointers (i686, RISC-V 32, ARMv7): the entry
/// the pass lists use.
pub fn run_ilp32(f: &mut Function) -> bool {
    run_for(f, DataLayout::ILP32)
}

/// [`run`], for a big-endian target of 32-bit pointers.
pub fn run_ilp32_big(f: &mut Function) -> bool {
    run_for(f, DataLayout::new(ByteOrder::Big, 4))
}

/// [`run`], for a target of the byte order (or the [`DataLayout`]) given.
pub fn run_for(f: &mut Function, layout: impl Into<DataLayout>) -> bool {
    let layout = layout.into();
    debug_assert!(Type::ALL.iter().chain(&Type::VECTORS).chain(&Type::WIDE).all(|t| t.bytes() as i64 <= WIDEST));
    // Across the joins first; the walk then starts from what that left, with
    // an analysis of the function as it is (the graph stays: only
    // instructions are added and removed).
    let cfg = Cfg::new(f);
    let mut an = Analysis::new(f);
    let joined = joins::run(f, &cfg, &an, layout);
    if joined {
        an = Analysis::new(f);
    }
    let dom = DomTree::new(&cfg);
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut table: HashMap<Key, Value> = HashMap::new();
    // The keys added, to take them out when leaving the block that added them.
    let mut added: Vec<Key> = vec![];
    // The memory known at the start of the blocks entered from one block
    // alone, the one before them: what it knew at its end.
    let mut inherited: HashMap<Block, Memory> = HashMap::new();
    enum Step {
        Enter(Block),
        Leave(usize),
    }
    let mut stack = vec![Step::Enter(f.entry())];
    while let Some(step) = stack.pop() {
        let b = match step {
            Step::Leave(n) => {
                for k in added.drain(n..) {
                    table.remove(&k);
                }
                continue;
            }
            Step::Enter(b) => b,
        };
        stack.push(Step::Leave(added.len()));
        // Memory known in this block: (root, offset, type) -> value.
        let mut memory = inherited.remove(&b).unwrap_or_default();
        let mut i = 0;
        while i < f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            i += 1;
            repl.rewrite_inst(f, v);
            match *f.inst(v) {
                Inst::Copy(a) => {
                    repl.set(v, a);
                    dead[v.index()] = true;
                    continue;
                }
                Inst::Load(a, o) => {
                    let ty = f.value_type(v);
                    // Too far from its root to be placed: neither read nor
                    // remembered.
                    let (r, Some(o)) = Analysis::location(f, a, o as i64) else { continue };
                    let tag = f.tag(v);
                    if let Some(x) = memory.get(&r, o, ty, tag) {
                        repl.set(v, x);
                        dead[v.index()] = true;
                        continue;
                    }
                    // A part of a wider value known at the same address.
                    let wider = memory
                        .around(&r, o - WIDEST + 1, o, tag)
                        .filter(|&(xo, xt, _)| {
                            xo <= o && xt.bytes() > ty.bytes() && o + ty.bytes() as i64 <= xo + xt.bytes() as i64
                        })
                        .min_by_key(|&(xo, xt, x)| (xt.bytes(), xo, x));
                    if let Some((xo, xt, x)) = wider {
                        let before = f.block(b).insts.len();
                        let delta = i32::try_from(o - xo).expect("a part is within 32 bytes");
                        if let Some(part) = part_of(f, b, i - 1, x, xt, delta, ty, layout) {
                            // The new instructions are before the load.
                            i += f.block(b).insts.len() - before;
                            repl.set(v, part);
                            dead[v.index()] = true;
                            continue;
                        }
                    }
                    memory.insert(&an, &r, o, ty, v, tag);
                    continue;
                }
                Inst::Store(x, a, o) => {
                    let ty = f.value_type(x);
                    let tag = f.tag(v);
                    match Analysis::location(f, a, o as i64) {
                        (r, Some(o)) => {
                            memory.store(&an, &r, o, ty, tag);
                            memory.insert(&an, &r, o, ty, x, tag);
                        }
                        // Anywhere in its root.
                        (r, None) => {
                            memory.forget_written(&an, &r, tag);
                            memory.forget_reached(&an, &an.root_pts(&r), None, tag);
                        }
                    }
                    continue;
                }
                ref inst if inst.is_opaque() => {
                    let args = inst.args();
                    memory.call(&an, &args);
                    continue;
                }
                // The stack is given back: the memory of the `alloca`s
                // after the level may be given again.
                Inst::StackRestore(_) => {
                    memory = Memory::default();
                    continue;
                }
                _ => {}
            }
            let Some(k) = key(f, b, v) else { continue };
            match table.get(&k) {
                Some(&x) => {
                    // The key leaves out the promises of `nsw` and `nuw`:
                    // what stands for both promises what both did.
                    if let Inst::Bin(.., w) = *f.inst(v)
                        && let Inst::Bin(.., kept) = f.inst_mut(x)
                    {
                        *kept = kept.meet(w);
                    }
                    repl.set(v, x);
                    dead[v.index()] = true;
                }
                None => {
                    table.insert(k.clone(), v);
                    added.push(k);
                }
            }
        }
        // A block entered from this one alone starts with what this one
        // knows at its end (a landing block, entered by unwinding, with
        // nothing).
        let alone: Vec<Block> = dom.children[b.index()]
            .iter()
            .copied()
            .filter(|&c| cfg.preds[c.index()] == [b] && !f.is_landing(c))
            .collect();
        if let Some((&last, rest)) = alone.split_last() {
            for &c in rest {
                inherited.insert(c, memory.clone());
            }
            inherited.insert(last, memory);
        }
        for &c in dom.children[b.index()].iter().rev() {
            stack.push(Step::Enter(c));
        }
    }
    let changed = repl.apply(f);
    remove_marked(f, &dead);
    changed || joined
}
