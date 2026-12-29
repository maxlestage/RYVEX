//! Small tools shared by the passes: constants, batched replacement of
//! values, removal of instructions, edits of phis.

use ryvex_ir::{Block, DebugValue, Function, Inst, Type, Value};
use std::cell::Cell;
use std::collections::HashMap;

thread_local! {
    /// The bits of a `ptr` on the target being optimized for.
    static POINTER_MASK: Cell<u64> = const { Cell::new(u64::MAX) };
}

/// The bits a value of type `ty` holds, the others cleared: those of
/// [`Type::mask`], but for a `ptr` those of the target's pointers, so that
/// the folders compute addresses as the target does (modulo 2^32 for 32-bit
/// pointers).
pub(crate) fn mask(ty: Type) -> u64 {
    if ty == Type::Ptr { POINTER_MASK.get() } else { ty.mask() }
}

/// The bits of an address of the target.
pub(crate) fn pointer_bits() -> u32 {
    POINTER_MASK.get().count_ones()
}

/// Runs `f` for a target whose pointers have `bits` bits.
pub(crate) fn with_pointer_bits<R>(bits: u32, f: impl FnOnce() -> R) -> R {
    with_pointer_mask(if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }, f)
}

/// The bits of a `ptr` this thread optimizes for: what a thread that works
/// for it is given ([`with_pointer_mask`]).
pub(crate) fn pointer_mask() -> u64 {
    POINTER_MASK.get()
}

/// Runs `f` for a target whose pointers hold the bits of `mask`.
pub(crate) fn with_pointer_mask<R>(mask: u64, f: impl FnOnce() -> R) -> R {
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            POINTER_MASK.set(self.0);
        }
    }
    let _restore = Restore(POINTER_MASK.replace(mask));
    f()
}

/// Reads the canonical bits of `bits` as a float of type `ty`, as the
/// interpreter does.
pub(crate) fn float_of(ty: Type, bits: u64) -> f64 {
    if ty == Type::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) }
}

/// The canonical bits of the float `x` stored in a value of type `ty`, as the
/// interpreter computes them.
pub(crate) fn bits_of_float(ty: Type, x: f64) -> u64 {
    if ty == Type::F32 { (x as f32).to_bits() as u64 } else { x.to_bits() }
}

/// The bits of a constant instruction (`iconst` or `fconst`), as the
/// interpreter would compute them. NaN floats are not treated as constants, so
/// that no pass has to reason about their payloads.
pub(crate) fn const_bits(f: &Function, v: Value) -> Option<u64> {
    match f.inst(v) {
        Inst::Iconst(x) => Some(*x & mask(f.ty(v)?)),
        Inst::Fconst(x) if !x.is_nan() => {
            let ty = f.ty(v)?;
            ty.is_float().then(|| bits_of_float(ty, *x))
        }
        _ => None,
    }
}

/// The bits of an integer constant.
pub(crate) fn int_const(f: &Function, v: Value) -> Option<u64> {
    match f.inst(v) {
        Inst::Iconst(x) if f.ty(v).is_some_and(Type::is_int) => Some(*x),
        _ => None,
    }
}

/// The constant instruction of type `ty` holding `bits`; `None` for a NaN
/// float, which is never materialized.
pub(crate) fn const_inst(ty: Type, bits: u64) -> Option<Inst> {
    // A vector of zeros: what a slot holds before it is written.
    if ty.is_vector() {
        return (bits == 0).then_some(Inst::VConst([0; 32]));
    }
    if ty.is_float() {
        let x = float_of(ty, bits);
        (!x.is_nan()).then_some(Inst::Fconst(x))
    } else {
        Some(Inst::Iconst(bits & mask(ty)))
    }
}

/// The number of phis at the start of a block.
pub(crate) fn phi_count(f: &Function, b: Block) -> usize {
    f.block(b).insts.iter().take_while(|&&v| matches!(f.inst(v), Inst::Phi(_))).count()
}

/// The phis at the start of a block.
pub(crate) fn phis(f: &Function, b: Block) -> Vec<Value> {
    let n = phi_count(f, b);
    f.block(b).insts[..n].to_vec()
}

/// Constants created by a pass. They are made outside any block, then placed
/// by [`ConstPool::finish`]: at the start of the entry block (after the
/// parameters), from where they dominate every use, or, when an anchor was set
/// while making them, right before that anchor instruction (so that a constant
/// needed on a cold path is not computed on every path).
#[derive(Default)]
pub(crate) struct ConstPool {
    /// Where the next constants go: before this instruction of this block.
    pub(crate) anchor: Option<(Block, Value)>,
    made: HashMap<(Option<Block>, Type, u64), Value>,
    /// The constants made, with their anchor if any.
    order: Vec<(Value, Option<Value>)>,
}

impl ConstPool {
    /// A constant of type `ty` with the given bits; `None` for a NaN float.
    pub(crate) fn get(&mut self, f: &mut Function, ty: Type, bits: u64) -> Option<Value> {
        let bits = bits & mask(ty);
        let key = (self.anchor.map(|a| a.0), ty, bits);
        if let Some(&v) = self.made.get(&key) {
            return Some(v);
        }
        let v = f.add_inst(const_inst(ty, bits)?, Some(ty));
        self.made.insert(key, v);
        self.order.push((v, self.anchor.map(|a| a.1)));
        Some(v)
    }

    /// An integer constant.
    pub(crate) fn int(&mut self, f: &mut Function, ty: Type, bits: u64) -> Value {
        debug_assert!(ty.is_int());
        self.get(f, ty, bits).expect("integer constants always exist")
    }

    /// An instruction placed where the constants are, before the one of the
    /// anchor, there being one.
    pub(crate) fn before(&mut self, f: &mut Function, ty: Type, inst: Inst) -> Value {
        let v = f.add_inst(inst, Some(ty));
        self.order.push((v, Some(self.anchor.expect("a place").1)));
        v
    }

    /// Places the constants made. Their anchors must still be placed. Returns
    /// whether there was any constant.
    pub(crate) fn finish(self, f: &mut Function) -> bool {
        if self.order.is_empty() {
            return false;
        }
        let in_entry: Vec<Value> = self.order.iter().filter(|c| c.1.is_none()).map(|c| c.0).collect();
        let anchored: Vec<(Value, Value)> = self.order.iter().filter_map(|c| c.1.map(|a| (c.0, a))).collect();
        if !anchored.is_empty() {
            let pos = ryvex_ir::analysis::positions(f);
            // Insert from the end of each block, so that earlier positions hold.
            let mut by_block: Vec<(Block, usize, Value)> = anchored
                .iter()
                .map(|&(c, a)| {
                    let (b, i) = pos[a.index()].expect("the anchor of a constant is placed");
                    (b, i, c)
                })
                .collect();
            by_block.sort_by_key(|&(b, i, c)| (b, std::cmp::Reverse(i), std::cmp::Reverse(c)));
            for (b, i, c) in by_block {
                f.block_mut(b).insts.insert(i, c);
            }
        }
        if !in_entry.is_empty() {
            insert_in_entry(f, &in_entry);
        }
        true
    }
}

/// Inserts instructions in the entry block, after its parameters.
pub(crate) fn insert_in_entry(f: &mut Function, values: &[Value]) {
    let entry = f.entry();
    let at = f.block(entry).insts.iter().rposition(|&v| matches!(f.inst(v), Inst::Param(_))).map_or(0, |i| i + 1);
    let insts = &mut f.block_mut(entry).insts;
    insts.splice(at..at, values.iter().copied());
}

/// A batch of replacements `from -> to`, applied to the whole function at
/// once. Chains (`a -> b`, `b -> c`) are followed.
pub(crate) struct Replacements {
    map: Vec<Option<Value>>,
    any: bool,
}

impl Replacements {
    pub(crate) fn new(f: &Function) -> Replacements {
        Replacements { map: vec![None; f.insts.len()], any: false }
    }

    /// Records that every use of `from` must read `to`.
    pub(crate) fn set(&mut self, from: Value, to: Value) {
        let to = self.resolve(to);
        if from == to {
            return;
        }
        if from.index() >= self.map.len() {
            self.map.resize(from.index() + 1, None);
        }
        self.map[from.index()] = Some(to);
        self.any = true;
    }

    /// The value that stands for `v` after the replacements.
    pub(crate) fn resolve(&self, mut v: Value) -> Value {
        let mut steps = 0;
        while let Some(Some(to)) = self.map.get(v.index()) {
            v = *to;
            steps += 1;
            debug_assert!(steps < 1_000_000, "cycle in replacements");
        }
        v
    }

    /// Rewrites the operands of one instruction.
    pub(crate) fn rewrite_inst(&self, f: &mut Function, v: Value) {
        if !self.any {
            return;
        }
        let mut inst = std::mem::replace(f.inst_mut(v), Inst::Nop);
        inst.map_args(|a| *a = self.resolve(*a));
        *f.inst_mut(v) = inst;
    }

    /// Rewrites every placed instruction and terminator. Returns whether there
    /// was anything to replace.
    pub(crate) fn apply(&self, f: &mut Function) -> bool {
        if !self.any {
            return false;
        }
        for b in 0..f.blocks.len() {
            for i in 0..f.blocks[b].insts.len() {
                let v = f.blocks[b].insts[i];
                f.insts[v.index()].inst.map_args(|a| *a = self.resolve(*a));
            }
            f.blocks[b].term.map_arg(|a| *a = self.resolve(*a));
        }
        true
    }
}

/// Takes the instructions marked in `dead` out of their blocks and turns
/// them into `nop` (their type is kept, so that a phi entry from an
/// unreachable block that still names one keeps its type).
pub(crate) fn remove_marked(f: &mut Function, dead: &[bool]) -> bool {
    forget_removed(f, |v| dead.get(v.index()).copied().unwrap_or(false));
    let mut any = false;
    for b in 0..f.blocks.len() {
        let before = f.blocks[b].insts.len();
        f.blocks[b].insts.retain(|v| !dead.get(v.index()).copied().unwrap_or(false));
        any |= f.blocks[b].insts.len() != before;
    }
    for (i, &d) in dead.iter().enumerate() {
        if d {
            f.insts[i].inst = Inst::Nop;
        }
    }
    any
}

/// Removes, from the phis of `b`, the entries for `pred`, unless `pred` still
/// has an edge to `b`.
pub(crate) fn drop_phi_entries_if_no_edge(f: &mut Function, b: Block, pred: Block) {
    if f.block(pred).term.successors().contains(&b) {
        return;
    }
    for v in phis(f, b) {
        if let Inst::Phi(incoming) = f.inst_mut(v) {
            incoming.retain(|(p, _)| *p != pred);
        }
    }
}

/// In the phis of `b`, renames the predecessor `old` to `new`.
pub(crate) fn rename_phi_pred(f: &mut Function, b: Block, old: Block, new: Block) {
    for v in phis(f, b) {
        if let Inst::Phi(incoming) = f.inst_mut(v) {
            for (p, _) in incoming.iter_mut() {
                if *p == old {
                    *p = new;
                }
            }
        }
    }
}

/// The successors of a block, without repeats, in order.
pub(crate) fn unique_succs(f: &Function, b: Block) -> Vec<Block> {
    let mut out: Vec<Block> = vec![];
    for s in f.block(b).term.successors() {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// Whether an integer division or remainder may stop the program: its
/// divisor is not a constant known to be safe.
pub(crate) fn division_may_trap(f: &Function, inst: &Inst) -> bool {
    use ryvex_ir::BinOp::*;
    match inst {
        Inst::Bin(op @ (SDiv | UDiv | SRem | URem), _, d, _) => {
            let Some(ty) = f.ty(*d) else { return true };
            match int_const(f, *d) {
                None | Some(0) => true,
                Some(c) => matches!(op, SDiv | SRem) && c == ty.mask(),
            }
        }
        _ => false,
    }
}

/// The marks for a debugger ([`Inst::Debug`]) that name a value `gone`
/// says is about to be removed: a constant stays as such, any other value
/// is no longer known (the debugger says the variable was optimized out);
/// a variable whose memory is gone is declared there all the same.
pub(crate) fn forget_removed(f: &mut Function, gone: impl Fn(Value) -> bool) {
    for b in 0..f.blocks.len() {
        for i in 0..f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[i];
            let Inst::Debug(var, what) = *f.inst(v) else { continue };
            let Some(x) = what.operand().filter(|&x| gone(x)) else { continue };
            let now = match what {
                DebugValue::Addr(_) => DebugValue::Declared,
                _ => f.debug_constant(x).unwrap_or(DebugValue::Unknown),
            };
            *f.inst_mut(v) = Inst::Debug(var, now);
        }
    }
}

/// Whether a block holds nothing but marks for a debugger.
pub(crate) fn only_debug(f: &Function, b: Block) -> bool {
    f.block(b).insts.iter().all(|&v| f.inst(v).is_debug())
}
