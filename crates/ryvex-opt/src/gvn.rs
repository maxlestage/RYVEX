//! Global value numbering, scoped by the dominator tree.
//!
//! Walking the dominator tree from the entry, each pure instruction is looked
//! up in a table of the computations available (those of the blocks that
//! dominate the current one): if the same computation on the same operands is
//! there, the instruction is replaced by it. Commutative operations and
//! comparisons are put in a canonical order first, so `a + b` meets `b + a`.
//! Phis of a block with the same incoming values are merged too.
//!
//! Loads are handled within a block only: a load from the same address,
//! offset and type as an earlier load or store of the block, with nothing in
//! between that may write those bytes, reads what that one read or wrote. A
//! narrower integer load inside the bytes of an earlier integer access reads
//! a part of its value (`trunc (lshr x, 8 * k)`, where `k` counts the bytes
//! of the value below the part: the bytes before it in memory on a
//! little-endian target, those after it on a big-endian one, so the pass has
//! an entry for each: [`run`] and [`run_for`]). A store or a call writes
//! nothing in a local slot it does not name: a slot whose address is only
//! ever the address of loads and stores cannot be reached another way, and
//! two different slots never overlap.

use crate::util::{Replacements, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, ByteOrder, CastOp, DataLayout, FCond, Function, ICond, Inst, Type, UnOp, Value};
use std::collections::HashMap;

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
    Addr(String),
    Phi(Block, Vec<(Block, Value)>),
}

/// The key of a pure instruction, or of a phi; `None` for other instructions.
fn key(f: &Function, b: Block, v: Value) -> Option<Key> {
    let ty = f.ty(v)?;
    let inst = f.inst(v);
    if !inst.is_pure() && !matches!(inst, Inst::Phi(_)) {
        return None;
    }
    Some(match inst {
        Inst::Iconst(x) => Key::Int(ty, *x),
        Inst::Fconst(x) => Key::Float(ty, x.to_bits()),
        Inst::Bin(op, a, c) => {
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
        Inst::Addr(s) => Key::Addr(s.clone()),
        Inst::Phi(incoming) => {
            let mut incoming = incoming.clone();
            incoming.sort();
            Key::Phi(b, incoming)
        }
        _ => return None,
    })
}

/// Slots whose address is only used as the address of loads and stores:
/// nothing else in the function, and no callee, can reach their bytes.
fn local_slots(f: &Function) -> Vec<bool> {
    let mut local = vec![false; f.insts.len()];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        local[v.index()] = matches!(f.inst(v), Inst::Slot { .. });
    }
    for b in &f.blocks {
        for &v in &b.insts {
            match *f.inst(v) {
                Inst::Load(_, _) => {}
                // The value stored escapes; the address does not.
                Inst::Store(x, _, _) => local[x.index()] = false,
                ref inst => inst.for_each_arg(|a| local[a.index()] = false),
            }
        }
        let mut term = b.term.clone();
        term.map_arg(|a| local[a.index()] = false);
    }
    local
}

/// An access of memory known in a block: its address, offset and type.
type Access = (Value, i32, Type);

/// Whether two accesses may touch the same bytes.
fn may_overlap(f: &Function, local: &[bool], x: Access, y: Access) -> bool {
    let (a, ao, at) = x;
    let (b, bo, bt) = y;
    if a == b {
        let (ae, be) = (ao as i64 + at.bytes() as i64, bo as i64 + bt.bytes() as i64);
        return (ao as i64) < be && (bo as i64) < ae;
    }
    let is_slot = |v: Value| matches!(f.inst(v), Inst::Slot { .. });
    let is_local = |v: Value| local.get(v.index()).copied().unwrap_or(false);
    !(is_local(a) || is_local(b) || is_slot(a) && is_slot(b))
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
    if !xt.is_int() || !ty.is_int() || delta < 0 || delta as u32 + ty.bytes() > xt.bytes() {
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
        let shifted = f.add_inst(Inst::Bin(BinOp::LShr, x, k), Some(xt));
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

/// [`run`], for a little-endian target of 32-bit pointers (i686): the entry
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
    let local = local_slots(f);
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut repl = Replacements::new(f);
    let mut dead = vec![false; f.insts.len()];
    let mut table: HashMap<Key, Value> = HashMap::new();
    // The keys added, to take them out when leaving the block that added them.
    let mut added: Vec<Key> = vec![];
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
        // Memory known in this block: (address, offset, type) -> value.
        let mut memory: HashMap<Access, Value> = HashMap::new();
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
                    if let Some(&x) = memory.get(&(a, o, ty)) {
                        repl.set(v, x);
                        dead[v.index()] = true;
                        continue;
                    }
                    // A part of a wider value known at the same address.
                    let wider = memory
                        .iter()
                        .filter(|((xa, xo, xt), _)| {
                            *xa == a
                                && *xo <= o
                                && xt.bytes() > ty.bytes()
                                && o as i64 + ty.bytes() as i64 <= *xo as i64 + xt.bytes() as i64
                        })
                        .map(|(&(_, xo, xt), &x)| (xo, xt, x))
                        .min_by_key(|&(xo, xt, x)| (xt.bytes(), xo, x));
                    if let Some((xo, xt, x)) = wider
                        && let Some(part) = part_of(f, b, i - 1, x, xt, o - xo, ty, layout)
                    {
                        // The new instructions are before the load.
                        let pos = f.block(b).insts.iter().position(|&y| y == v).expect("the load is placed");
                        i = pos + 1;
                        repl.set(v, part);
                        dead[v.index()] = true;
                        continue;
                    }
                    memory.insert((a, o, ty), v);
                    continue;
                }
                Inst::Store(x, a, o) => {
                    let access = (a, o, f.value_type(x));
                    memory.retain(|&k, _| !may_overlap(f, &local, k, access));
                    memory.insert(access, x);
                    continue;
                }
                Inst::Call(..) | Inst::CallInd(..) | Inst::SwiftCall(..) | Inst::Sys(..) => {
                    memory.retain(|&(a, _, _), _| local.get(a.index()).copied().unwrap_or(false));
                    continue;
                }
                _ => {}
            }
            let Some(k) = key(f, b, v) else { continue };
            match table.get(&k) {
                Some(&x) => {
                    repl.set(v, x);
                    dead[v.index()] = true;
                }
                None => {
                    table.insert(k.clone(), v);
                    added.push(k);
                }
            }
        }
        for &c in dom.children[b.index()].iter().rev() {
            stack.push(Step::Enter(c));
        }
    }
    let changed = repl.apply(f);
    remove_marked(f, &dead);
    changed
}
