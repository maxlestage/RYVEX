//! Loads and stores of neighbouring bytes as pairs (`ldp`, `stp`), and the
//! additions to a base that a load or a store writes back.
//!
//! Before the registers are allocated, [`cluster`] brings together in each
//! block the loads (and the stores) of one base at offsets one size apart,
//! as clang's scheduler does: a load goes up to the load it pairs with, a
//! store down to the store it pairs with, past instructions that do not
//! touch their registers, and past the accesses of the same base whose
//! bytes they do not meet; any other access of memory that may meet them,
//! a call, a branch, stops them. Once the registers are allocated,
//! [`merge`] makes `ldp` and `stp` of two such accesses that follow each
//! other, and gives a load or a store the addition of a constant to its
//! base that comes after it, when nothing reads the base between:
//! `ldr x1, [x0], #8` (`[x0, #8]!` when it reads where the base goes).
//! The second instruction of a pair and the addition taken in leave an
//! [`Inst::Merged`] in their place, without code: the positions of the
//! instructions, which the map of the code follows, stay.

use crate::inst::*;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, VBlock};

/// How far apart a load and the load it pairs with may be.
const WINDOW: usize = 32;

/// Bytes of memory from a base register.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    base: Reg,
    from: i64,
    to: i64,
}

impl Place {
    /// Whether an access of `other` may touch bytes of this one.
    fn may_meet(&self, other: &Place) -> bool {
        self.base != other.base || (self.from < other.to && other.from < self.to)
    }
}

/// What an instruction does with memory, for the loads and stores that
/// would move past it.
enum Effect {
    None,
    /// It reads memory: of a place, or anywhere.
    Read(Option<Place>),
    /// It writes memory, of a place or anywhere.
    Write(Option<Place>),
    /// Nothing moves past it: a call, a branch, a change of sp.
    Barrier,
}

fn effect(i: &Inst) -> Effect {
    match i {
        Inst::Load { m, base, index: None, off, .. } => Effect::Read(Some(place(*m, *base, *off))),
        Inst::Store { m, base, index: None, off, .. } => Effect::Write(Some(place(*m, *base, *off))),
        Inst::Load { .. }
        | Inst::LoadPair { .. }
        | Inst::LoadFrame { .. }
        | Inst::LoadArg { .. }
        | Inst::LoadFrameV { .. } => Effect::Read(None),
        Inst::Store { .. }
        | Inst::StorePair { .. }
        | Inst::StoreFrame { .. }
        | Inst::StoreArg { .. }
        | Inst::StoreFrameV { .. } => Effect::Write(None),
        Inst::Asm(a) if a.computation => Effect::None,
        Inst::LoadWb { .. }
        | Inst::StoreWb { .. }
        | Inst::Volatile { .. }
        | Inst::CallSym { .. }
        | Inst::CallReg { .. }
        | Inst::Svc { .. }
        | Inst::Asm(_)
        | Inst::B { .. }
        | Inst::BCond { .. }
        | Inst::TableBr { .. }
        | Inst::Cb { .. }
        | Inst::Ret { .. }
        | Inst::Brk
        | Inst::End
        | Inst::FastFail { .. }
        | Inst::SetJmp
        | Inst::LongJmp
        | Inst::TrapIfZero { .. }
        | Inst::Landing
        | Inst::UnwindTo { .. }
        | Inst::StackAlloc { .. }
        | Inst::ReadSp { .. }
        | Inst::WriteSp { .. } => Effect::Barrier,
        _ => Effect::None,
    }
}

fn place(m: Mem, base: Reg, off: i32) -> Place {
    Place { base, from: off as i64, to: off as i64 + (1 << m.scale()) }
}

/// The registers an instruction reads and those it writes.
fn operands(i: &Inst) -> (Vec<Reg>, Vec<Reg>) {
    let (mut uses, mut defs) = (vec![], vec![]);
    i.clone().regs(&mut |r, a| match a {
        Access::Use => uses.push(*r),
        Access::Def => defs.push(*r),
        Access::UseDef => {
            uses.push(*r);
            defs.push(*r)
        }
    });
    (uses, defs)
}

/// A load or a store that may be one of a pair: of a size `ldp` and
/// `stp` know, at an offset from a register.
#[derive(Clone, Copy)]
struct Access1 {
    load: bool,
    m: Mem,
    reg: Reg,
    base: Reg,
    off: i32,
}

fn single(i: &Inst) -> Option<Access1> {
    let (load, m, reg, base, off) = match *i {
        Inst::Load { m, dst, base, index: None, off } => (true, m, dst, base, off),
        Inst::Store { m, src, base, index: None, off } => (false, m, src, base, off),
        _ => return None,
    };
    (!matches!(m, Mem::B | Mem::H)).then_some(Access1 { load, m, reg, base, off })
}

/// Whether two accesses are of the same kind, at offsets one size apart.
fn partners(a: &Access1, b: &Access1) -> bool {
    a.load == b.load
        && a.m == b.m
        && a.base == b.base
        && (a.off as i64 - b.off as i64).abs() == 1 << a.m.scale()
        && pair_reaches(a.m, a.off.min(b.off))
}

/// Whether the load `a` may go up past `x`.
fn load_passes(a: &Access1, x: &Inst) -> bool {
    let (uses, defs) = operands(x);
    if defs.contains(&a.base) || defs.contains(&a.reg) || uses.contains(&a.reg) || x.clobbers() != 0 {
        return false;
    }
    match effect(x) {
        Effect::None | Effect::Read(_) => true,
        Effect::Write(Some(p)) => !p.may_meet(&place(a.m, a.base, a.off)),
        Effect::Write(None) | Effect::Barrier => false,
    }
}

/// Whether the store `a` may go down past `x`.
fn store_passes(a: &Access1, x: &Inst) -> bool {
    let (_, defs) = operands(x);
    if defs.contains(&a.base) || defs.contains(&a.reg) || x.clobbers() != 0 {
        return false;
    }
    match effect(x) {
        Effect::None => true,
        Effect::Read(Some(p)) | Effect::Write(Some(p)) => !p.may_meet(&place(a.m, a.base, a.off)),
        Effect::Read(None) | Effect::Write(None) | Effect::Barrier => false,
    }
}

/// Brings together, in each block, the loads and the stores that may
/// become pairs, on virtual registers. The marks of the map of the code
/// follow: an instruction that moves leaves the marks it started to the
/// one after it; a load joins the code of the load before it, a store
/// starts the code the store after it started.
pub fn cluster(blocks: &mut [VBlock<Inst>]) {
    for block in blocks {
        cluster_block(block);
    }
}

fn cluster_block(block: &mut VBlock<Inst>) {
    let n = block.insts.len();
    if !block.insts.iter().any(|i| single(i).is_some()) {
        return;
    }
    // The marks that start at each instruction, and those at the end.
    let mut starts: Vec<Vec<ryvex_codegen::srcmap::Origin>> = vec![vec![]; n + 1];
    for &(at, origin) in &block.marks {
        starts[(at as usize).min(n)].push(origin);
    }
    let mut end = starts.pop().unwrap_or_default();
    let mut insts: Vec<(Inst, Vec<_>, bool)> =
        std::mem::take(&mut block.insts).into_iter().zip(starts).map(|(i, s)| (i, s, false)).collect();
    // Loads, up to the load they pair with.
    let mut k = 0;
    while k < insts.len() {
        let Some(a) = single(&insts[k].0).filter(|a| a.load && !insts[k].2) else {
            k += 1;
            continue;
        };
        let mut j = k;
        let mut found = None;
        while j > 0 && k - j < WINDOW {
            j -= 1;
            if let Some(b) = single(&insts[j].0)
                && !insts[j].2
                && partners(&a, &b)
            {
                found = Some(j);
                break;
            }
            if !load_passes(&a, &insts[j].0) {
                break;
            }
        }
        if let Some(j) = found {
            let (inst, marks, _) = insts.remove(k);
            let to = match insts.get_mut(k) {
                Some(next) => &mut next.1,
                None => &mut end,
            };
            to.splice(0..0, marks);
            insts.insert(j + 1, (inst, vec![], true));
            insts[j].2 = true;
        }
        k += 1;
    }
    // Stores, down to the store they pair with.
    let mut k = 0;
    while k < insts.len() {
        let Some(a) = single(&insts[k].0).filter(|a| !a.load && !insts[k].2) else {
            k += 1;
            continue;
        };
        let mut found = None;
        for (j, (x, _, paired)) in insts.iter().enumerate().take(k + WINDOW).skip(k + 1) {
            if let Some(b) = single(x)
                && !paired
                && partners(&a, &b)
            {
                found = Some(j);
                break;
            }
            if !store_passes(&a, x) {
                break;
            }
        }
        match found {
            Some(j) => {
                let (inst, marks, _) = insts.remove(k);
                insts[k].1.splice(0..0, marks);
                // Before its partner, now at j - 1, with the marks it had.
                let partner = std::mem::take(&mut insts[j - 1].1);
                insts[j - 1].2 = true;
                insts.insert(j - 1, (inst, partner, true));
                // The instruction now at k has not been looked at.
            }
            None => k += 1,
        }
    }
    let mut marks = vec![];
    for (at, (_, s, _)) in insts.iter().enumerate() {
        marks.extend(s.iter().map(|&o| (at as u32, o)));
    }
    marks.extend(end.into_iter().map(|o| (insts.len() as u32, o)));
    block.marks = marks;
    block.insts = insts.into_iter().map(|x| x.0).collect();
}

/// Whether an instruction writes no code once registers are allocated.
fn empty(i: &Inst) -> bool {
    matches!(i, Inst::Merged) || i.as_move().is_some_and(|(d, s)| d == s)
}

/// Makes pairs of the loads and stores that follow each other, and gives
/// them the additions to their base after them, once registers are
/// allocated (see the module).
pub fn merge(blocks: &mut [VBlock<Inst>]) {
    for block in blocks {
        let insts = &mut block.insts;
        for i in 0..insts.len() {
            let Some(a) = single(&insts[i]) else { continue };
            let Some(j) = (i + 1..insts.len()).find(|&j| !empty(&insts[j])) else { continue };
            let Some(b) = single(&insts[j]) else { continue };
            if !partners(&a, &b) || a.load && (a.reg == b.reg || a.reg == a.base) {
                continue;
            }
            let (lo, hi) = if a.off < b.off { (a, b) } else { (b, a) };
            let (m, base, off) = (a.m, a.base, lo.off);
            insts[i] = if a.load {
                Inst::LoadPair { m, a: lo.reg, b: hi.reg, base, off }
            } else {
                Inst::StorePair { m, a: lo.reg, b: hi.reg, base, off }
            };
            insts[j] = Inst::Merged;
        }
        for i in 0..insts.len() {
            let Some(a) = single(&insts[i]) else { continue };
            // A load into its base, or a store of its base: writing the
            // base back is unpredictable (`str x0, [x0], #8`).
            if a.reg == a.base {
                continue;
            }
            // The next instruction that reads or writes the base.
            let Some(j) = (i + 1..insts.len()).filter(|&j| !empty(&insts[j])).find(|&j| {
                let (uses, defs) = operands(&insts[j]);
                uses.contains(&a.base) || defs.contains(&a.base)
            }) else {
                continue;
            };
            let Inst::AddImm { sub, wide: true, dst, a: src, imm } = insts[j] else { continue };
            if dst != a.base || src != a.base {
                continue;
            }
            let delta = if sub { -(imm as i32) } else { imm as i32 };
            if !(-256..256).contains(&delta) || a.off != 0 && a.off != delta {
                continue;
            }
            let pre = a.off != 0;
            let (m, base) = (a.m, a.base);
            insts[i] = if a.load {
                Inst::LoadWb { m, dst: a.reg, base, off: delta, pre }
            } else {
                Inst::StoreWb { m, src: a.reg, base, off: delta, pre }
            };
            insts[j] = Inst::Merged;
        }
    }
}
