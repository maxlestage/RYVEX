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
//! offset and type as an earlier load or store of the block, with no store,
//! call or system request in between, reads what that one read or wrote.

use crate::util::{Replacements, remove_marked};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, CastOp, FCond, Function, ICond, Inst, Type, UnOp, Value};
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

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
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
        let mut memory: HashMap<(Value, i32, Type), Value> = HashMap::new();
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            repl.rewrite_inst(f, v);
            match *f.inst(v) {
                Inst::Copy(a) => {
                    repl.set(v, a);
                    dead[v.index()] = true;
                    continue;
                }
                Inst::Load(a, o) => {
                    let ty = f.value_type(v);
                    match memory.get(&(a, o, ty)) {
                        Some(&x) => {
                            repl.set(v, x);
                            dead[v.index()] = true;
                        }
                        None => {
                            memory.insert((a, o, ty), v);
                        }
                    }
                    continue;
                }
                Inst::Store(x, a, o) => {
                    memory.clear();
                    memory.insert((a, o, f.value_type(x)), x);
                    continue;
                }
                Inst::Call(..) | Inst::CallInd(..) | Inst::Sys(..) => {
                    memory.clear();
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
