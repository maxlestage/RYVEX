//! Loop-invariant code motion.
//!
//! In each natural loop, innermost first, the instructions that compute the
//! same thing on every iteration (pure, unable to stop the program, and whose
//! operands are defined outside the loop or are themselves invariant) move to
//! the preheader: the single block outside the loop that jumps to its header.
//! When the header has no such block, one is made, and the phis of the header
//! take the values from outside through it.
//!
//! A load moves too when its address is invariant, nothing in the loop may
//! write its bytes ([`crate::alias`]: no store that may touch them, no call
//! given an address of their object), and running it before the loop cannot
//! stop the program where the loop would not have run it: its bytes are
//! inside a slot, at an offset aligned for its type, or the load runs on the
//! first turn of every entry into the loop (its block dominates every way
//! back and every way out, and no call, system call or division that may
//! stop the program, nor an inner loop, comes before it on that turn). The
//! stores of the loop that may reach the bytes are told apart by what they
//! point into, and by their [`ryvex_ir::TypeTag`]s (`b->x` leaves the loop
//! that writes `b->vx` and `c->vx`). A load of the IR is a plain one, of
//! memory that nothing else changes while the function reads it: an atomic
//! or a volatile access, of memory that another thread or a device changes,
//! is a call ([`ryvex_ir::Inst::Load`]). A loop that moves the stack
//! (`alloca`, `stacksave`, `stackrestore`) keeps its loads.
//!
//! A statement of inline assembly that only computes
//! ([`ryvex_ir::Asm::is_computation`]) moves as a pure instruction when it
//! may run anywhere ([`ryvex_ir::Asm::anywhere`]: those of the headers of
//! vectors). One the program wrote may be behind a test of the processor
//! (`if (has_avx2) asm(...)`): it moves when it runs on the first turn of
//! every entry, as a load does.

use crate::alias::{Access, Analysis, Root};
use crate::util::{division_may_trap, phis};
use ryvex_ir::analysis::{Cfg, DomTree, Loop, loops};
use ryvex_ir::{Block, Function, Inst, Term, Value};

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    // Moving instructions and adding preheaders change no address: the
    // analysis holds for the whole run.
    let an = Analysis::new(f);
    let mut changed = false;
    let mut done: Vec<Block> = vec![];
    // The graph and its loops, made again only when a preheader is added
    // (moving instructions changes neither).
    let mut graph: Option<(Cfg, DomTree, Vec<Loop>)> = None;
    loop {
        let (cfg, dom, all) = graph.get_or_insert_with(|| {
            let cfg = Cfg::new(f);
            let dom = DomTree::new(&cfg);
            let all = loops(&cfg, &dom);
            (cfg, dom, all)
        });
        let Some(l) = all.iter().filter(|l| !done.contains(&l.header)).max_by_key(|l| l.depth) else {
            return changed;
        };
        done.push(l.header);
        // A landing block is entered by unwinding only: it cannot be given
        // a preheader.
        if f.is_landing(l.header) {
            continue;
        }
        let blocks = f.blocks.len();
        let l = l.clone();
        let inner: Vec<bool> = inner_blocks(f, all, &l);
        changed |= hoist(f, cfg, dom, &l, &inner, &an);
        if f.blocks.len() != blocks {
            graph = None;
        }
    }
}

/// Whether an instruction can run where it was not going to, as often as wanted.
fn movable(f: &Function, inst: &Inst) -> bool {
    match inst {
        Inst::Bin(..) if !inst.is_pure() => !division_may_trap(f, inst),
        Inst::Asm(asm) => asm.anywhere && asm.is_computation(),
        _ => inst.is_pure(),
    }
}

/// Whether an instruction gives the same at each turn, but may only run
/// where the program runs it: a computation the program wrote in assembly.
fn where_it_runs(inst: &Inst) -> bool {
    matches!(inst, Inst::Asm(asm) if !asm.anywhere && asm.is_computation())
}

/// The blocks of the loops inside `l`, by index.
pub(crate) fn inner_blocks(f: &Function, all: &[Loop], l: &Loop) -> Vec<bool> {
    let mut inner = vec![false; f.blocks.len()];
    for m in all.iter().filter(|m| m.header != l.header && l.contains(m.header)) {
        for &b in &m.blocks {
            inner[b.index()] = true;
        }
    }
    inner
}

/// Whether an instruction may stop the program, or not come back: a call,
/// a system call, inline assembly, a division that may trap, an `alloca`
/// (the stack may run out).
pub(crate) fn may_stop(f: &Function, inst: &Inst) -> bool {
    inst.is_opaque()
        || matches!(inst, Inst::Alloca(..))
        || matches!(inst, Inst::Asm(asm) if !asm.is_computation() && !asm.is_hint())
        || division_may_trap(f, inst)
}

/// Whether a load of `l` at position `at` of block `b` runs on the first
/// turn of every entry into the loop, before anything that may stop the
/// program: its block dominates every block that goes back to the header or
/// out of the loop, and the blocks that may run before it on that turn hold
/// no inner loop and nothing that may stop the program.
pub(crate) fn runs_first(
    f: &Function,
    cfg: &Cfg,
    dom: &DomTree,
    l: &Loop,
    inner: &[bool],
    b: Block,
    at: usize,
) -> bool {
    for &x in &l.blocks {
        let leaves = cfg.succs[x.index()].iter().any(|&s| s == l.header || !l.contains(s));
        if leaves && !dom.dominates(b, x) {
            return false;
        }
        if x != b
            && !dom.dominates(b, x)
            && (inner[x.index()] || f.block(x).insts.iter().any(|&v| may_stop(f, f.inst(v))))
        {
            return false;
        }
    }
    !inner[b.index()] && !f.block(b).insts[..at].iter().any(|&v| may_stop(f, f.inst(v)))
}

/// Whether a load of `ty` at `a + o` can run where it was not going to: its
/// bytes are inside a slot, at an offset aligned for its type.
pub(crate) fn in_slot(f: &Function, a: Value, o: i32, bytes: u32) -> bool {
    let (Root::Value(r), Some(at)) = Analysis::location(f, a, o as i64) else { return false };
    let Inst::Slot { size, align } = *f.inst(r) else { return false };
    let bytes = bytes as i64;
    at >= 0 && at + bytes <= size as i64 && align as i64 >= bytes && at % bytes == 0
}

/// The loads of a loop that may move out of it, as said in the module's
/// documentation; `in_loop` holds the values the loop defines and that do
/// not move.
#[allow(clippy::too_many_arguments)]
fn movable_load(
    f: &Function,
    cfg: &Cfg,
    dom: &DomTree,
    l: &Loop,
    inner: &[bool],
    an: &Analysis,
    writers: &[Value],
    (b, at, v): (Block, usize, Value),
) -> bool {
    let Inst::Load(a, o) = *f.inst(v) else { return false };
    let Some(access) = Access::of(f, v) else { return false };
    !writers.iter().any(|&w| an.may_write(f, w, access))
        && (in_slot(f, a, o, access.bytes) || runs_first(f, cfg, dom, l, inner, b, at))
}

fn hoist(f: &mut Function, cfg: &Cfg, dom: &DomTree, l: &Loop, inner: &[bool], an: &Analysis) -> bool {
    // The values defined in the loop, and its blocks in reverse postorder:
    // read from the loop alone, not from the whole function.
    let mut in_loop = vec![false; f.insts.len()];
    for &b in &l.blocks {
        for &v in &f.block(b).insts {
            in_loop[v.index()] = true;
        }
    }
    let mut blocks: Vec<Block> = l.blocks.iter().copied().filter(|&b| cfg.reachable(b)).collect();
    blocks.sort_by_key(|b| cfg.order[b.index()]);
    // What may write memory in the loop; a loop that moves the stack keeps
    // its loads.
    let mut writers: Vec<Value> = vec![];
    let mut loads = true;
    for &b in &blocks {
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Store(..) => writers.push(v),
                Inst::Alloca(..) | Inst::StackSave | Inst::StackRestore(_) => loads = false,
                inst if inst.is_opaque() => writers.push(v),
                _ => {}
            }
        }
    }
    let mut moved: Vec<Value> = vec![];
    for &b in &blocks {
        for (at, &v) in f.block(b).insts.iter().enumerate() {
            let inst = f.inst(v);
            let load = matches!(inst, Inst::Load(..));
            let there = where_it_runs(inst);
            if matches!(inst, Inst::Phi(_)) || !(movable(f, inst) || there || load && loads) {
                continue;
            }
            let mut invariant = true;
            inst.for_each_arg(|a| invariant &= !in_loop[a.index()]);
            if invariant && load {
                invariant = movable_load(f, cfg, dom, l, inner, an, &writers, (b, at, v));
            }
            if invariant && there {
                invariant = runs_first(f, cfg, dom, l, inner, b, at);
            }
            if invariant {
                in_loop[v.index()] = false;
                moved.push(v);
            }
        }
    }
    if moved.is_empty() {
        return false;
    }
    let pre = preheader(f, cfg, l);
    let mut is_moved = vec![false; f.insts.len()];
    for &v in &moved {
        is_moved[v.index()] = true;
        // Not a step into the loop before it.
        f.insts[v.index()].site = ryvex_ir::Site::NONE;
    }
    for &b in &l.blocks {
        f.block_mut(b).insts.retain(|v| !is_moved[v.index()]);
    }
    f.block_mut(pre).insts.extend(moved);
    true
}

/// The preheader of a loop, made if needed: the single block outside the
/// loop that jumps to its header.
pub(crate) fn preheader(f: &mut Function, cfg: &Cfg, l: &Loop) -> Block {
    let h = l.header;
    let outside: Vec<Block> = cfg.live_preds(h).into_iter().filter(|&p| !l.contains(p)).collect();
    if let [p] = outside[..]
        && f.block(p).term == Term::Jump(h)
    {
        return p;
    }
    split(f, h, &outside)
}

/// A new block that only jumps to `h`, by which the blocks `outside` go to
/// it, with the phis that join what they bring.
pub(crate) fn split(f: &mut Function, h: Block, outside: &[Block]) -> Block {
    let pre = f.add_block();
    f.block_mut(pre).term = Term::Jump(h);
    for &p in outside {
        f.block_mut(p).term.map_successors(|s| {
            if *s == h {
                *s = pre
            }
        });
    }
    for phi in phis(f, h) {
        let Inst::Phi(incoming) = f.inst(phi).clone() else { unreachable!() };
        let (from_outside, inside): (Vec<_>, Vec<_>) = incoming.into_iter().partition(|(p, _)| outside.contains(p));
        let first = from_outside.first().map(|e| e.1);
        let value = if from_outside.iter().all(|e| Some(e.1) == first) {
            first.expect("a block that goes there")
        } else {
            let ty = f.value_type(phi);
            let v = f.add_inst(Inst::Phi(from_outside), Some(ty));
            f.block_mut(pre).insts.push(v);
            v
        };
        let mut incoming = inside;
        incoming.push((pre, value));
        *f.inst_mut(phi) = Inst::Phi(incoming);
    }
    pre
}
