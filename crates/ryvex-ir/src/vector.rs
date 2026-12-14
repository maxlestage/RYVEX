//! Vectors of 16 bytes ([`Type::Vector`]): their lanes, what their
//! instructions compute, and the legalization that computes them lane by
//! lane for a backend without vector registers.
//!
//! A vector value is held as a `u128` whose lane `i` is bits `i * w * 8`
//! to `(i + 1) * w * 8`: the bytes of [`Inst::VConst`] read least
//! significant first. That is the same on every target; only memory and
//! `bitcast`, which reads the bytes of a vector as lanes of another type,
//! depend on the byte order.
//!
//! [`scalarize`] rewrites a function so that it has no vector left: each
//! vector value becomes one value per lane (a `load` of a vector, one
//! `load` per lane at its offset; a `phi`, one `phi` per lane...), and
//! each operation on vectors the operation on scalars of each lane. A
//! `bitcast` between vectors goes through 16 bytes of the frame, written
//! lane by lane in the old type and read in the new one, so that the byte
//! order of the target decides, as it does for the vector in memory. A
//! function that takes or gives vectors, or calls with them, is refused:
//! the front-ends pass vectors in memory or as their halves for the
//! targets that have no vector registers.
//!
//! [`expand`] is for the backends that have vector registers: each
//! operation on vectors that the backend does not compute itself becomes
//! the lanes of its operands extracted ([`Inst::VExtract`]), the operation
//! on each, and the result built back lane by lane ([`Inst::VInsert`]).

use crate::*;
use std::collections::HashMap;

/// The bits of lane `i` of a vector.
pub fn lane(x: u128, lane: Lane, i: u32) -> u64 {
    let bits = lane.bits();
    (x >> (i * bits)) as u64 & lane.ty().mask()
}

/// The vector with lane `i` replaced by the low bits of `v`.
pub fn with_lane(x: u128, lane: Lane, i: u32, v: u64) -> u128 {
    let bits = lane.bits();
    let mask = (lane.ty().mask() as u128) << (i * bits);
    (x & !mask) | (((v & lane.ty().mask()) as u128) << (i * bits))
}

/// The bits of lane `i` of the bytes of a vector constant.
pub fn lane_bits(bytes: &[u8; 16], l: Lane, i: u32) -> u64 {
    lane(u128::from_le_bytes(*bytes), l, i)
}

/// Sets lane `i` of the bytes of a vector constant.
pub fn set_lane_bits(bytes: &mut [u8; 16], l: Lane, i: u32, v: u64) {
    *bytes = with_lane(u128::from_le_bytes(*bytes), l, i, v).to_le_bytes();
}

/// A vector of lanes given by their bits.
pub fn from_lanes(l: Lane, lanes: impl IntoIterator<Item = u64>) -> u128 {
    lanes.into_iter().enumerate().fold(0, |x, (i, v)| with_lane(x, l, i as u32, v))
}

/// The bytes of a vector in memory, in a byte order.
pub fn to_memory(x: u128, l: Lane, order: ByteOrder) -> [u8; 16] {
    let mut out = [0u8; 16];
    let w = l.bytes() as usize;
    for i in 0..l.count() as usize {
        order.write(lane(x, l, i as u32), &mut out[i * w..(i + 1) * w]);
    }
    out
}

/// The vector the bytes of memory hold, in a byte order.
pub fn from_memory(bytes: &[u8], l: Lane, order: ByteOrder) -> u128 {
    let w = l.bytes() as usize;
    from_lanes(l, (0..l.count() as usize).map(|i| order.read(&bytes[i * w..(i + 1) * w])))
}

fn float_of(l: Lane, bits: u64) -> f64 {
    if l == Lane::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) }
}

fn bits_of(l: Lane, x: f64) -> u64 {
    if l == Lane::F32 { (x as f32).to_bits() as u64 } else { x.to_bits() }
}

/// What [`Inst::VBin`] gives: `op` on each lane, the shifts by `b` (the
/// bits of an `i32`, read modulo the bits of a lane).
pub fn bin(op: BinOp, l: Lane, a: u128, b: u128) -> u128 {
    let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
    from_lanes(
        l,
        (0..l.count()).map(|i| {
            let x = lane(a, l, i);
            let y = if shift { (b as u64 & u32::MAX as u64) % l.bits() as u64 } else { lane(b, l, i) };
            if op.is_float() {
                bits_of(l, op.eval_float(float_of(l, x), float_of(l, y)))
            } else {
                op.eval_int(l.ty(), x, y).unwrap_or(0)
            }
        }),
    )
}

/// What [`Inst::VIcmp`] gives.
pub fn icmp(c: ICond, l: Lane, a: u128, b: u128) -> u128 {
    from_lanes(l, (0..l.count()).map(|i| if c.eval(l.ty(), lane(a, l, i), lane(b, l, i)) { u64::MAX } else { 0 }))
}

/// What [`Inst::VFcmp`] gives, the lanes of the operands being `l`.
pub fn fcmp(c: FCond, l: Lane, a: u128, b: u128) -> u128 {
    let holds = |i| c.eval(float_of(l, lane(a, l, i)), float_of(l, lane(b, l, i)));
    from_lanes(l.int(), (0..l.count()).map(|i| if holds(i) { u64::MAX } else { 0 }))
}

/// What [`Inst::VShuffle`] gives.
pub fn shuffle(l: Lane, a: u128, b: u128, picks: &[u8; 16]) -> u128 {
    let n = l.count();
    from_lanes(
        l,
        (0..n).map(|i| {
            let k = picks[i as usize] as u32;
            if k < n { lane(a, l, k) } else { lane(b, l, k - n) }
        }),
    )
}

/// What a conversion of a vector gives (see [`CastOp`]): `bitcast` reads
/// the bytes of the vector in memory, in the byte order of the target, as
/// lanes of the other type; the others convert lane by lane.
pub fn cast(op: CastOp, from: Lane, to: Lane, x: u128, order: ByteOrder) -> u128 {
    if op == CastOp::Bitcast {
        return from_memory(&to_memory(x, from, order), to, order);
    }
    from_lanes(to, (0..to.count()).map(|i| crate::interp::cast(op, from.ty(), to.ty(), lane(x, from, i))))
}

/// The vector constant whose lanes are these bits.
pub fn constant(l: Lane, lanes: impl IntoIterator<Item = u64>) -> Inst {
    Inst::VConst(from_lanes(l, lanes).to_le_bytes())
}

/// The scalar constant of a lane of the type `l`: an `iconst`, or an
/// `fconst` when it holds the bits exactly (not a NaN).
fn scalar_constant(f: &mut Function, l: Lane, bits: u64) -> Value {
    let t = l.ty();
    if l.is_float() {
        let x = float_of(l, bits);
        if !x.is_nan() {
            return f.add_inst(Inst::Fconst(x), Some(t));
        }
        // A NaN by its bits, which an `fconst` does not keep.
        let int = if l == Lane::F32 { Type::I32 } else { Type::I64 };
        let k = f.add_inst(Inst::Iconst(bits), Some(int));
        return f.add_inst(Inst::Cast(CastOp::Bitcast, k), Some(t));
    }
    f.add_inst(Inst::Iconst(bits & t.mask()), Some(t))
}

/// Whether the function has a value or a signature of a vector type.
pub fn has_vectors(f: &Function) -> bool {
    f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_vector())
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| f.ty(v).is_some_and(Type::is_vector))
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| {
            let mut any = false;
            f.inst(v).for_each_arg(|a| any |= f.ty(a).is_some_and(Type::is_vector));
            any
        })
}

/// The instructions of one lane of an operation on vectors, appended to
/// `out`: the scalar operation, of lanes `x` and `y` of type `l`.
fn lane_op(f: &mut Function, out: &mut Vec<Value>, op: &Inst, l: Lane, x: Value, y: Value) -> Value {
    let t = l.ty();
    let mut push = |f: &mut Function, inst: Inst, ty: Type| {
        let v = f.add_inst(inst, Some(ty));
        out.push(v);
        v
    };
    match *op {
        Inst::VBin(op @ (BinOp::Shl | BinOp::LShr | BinOp::AShr), ..) => {
            // The count, an `i32`, modulo the bits of the lane: as the
            // shift of the lane's own type reads it.
            let count = match t.bits().cmp(&32) {
                std::cmp::Ordering::Less => push(f, Inst::Cast(CastOp::Trunc, y), t),
                std::cmp::Ordering::Equal => y,
                std::cmp::Ordering::Greater => push(f, Inst::Cast(CastOp::Zext, y), t),
            };
            push(f, Inst::Bin(op, x, count), t)
        }
        Inst::VBin(op, ..) => push(f, Inst::Bin(op, x, y), t),
        Inst::VIcmp(..) | Inst::VFcmp(..) => {
            let c = match *op {
                Inst::VIcmp(c, ..) => push(f, Inst::Icmp(c, x, y), Type::I8),
                Inst::VFcmp(c, ..) => push(f, Inst::Fcmp(c, x, y), Type::I8),
                _ => unreachable!(),
            };
            // 0 or 1, then 0 or all ones in the integer lane.
            let it = l.int().ty();
            let wide = if it == Type::I8 { c } else { push(f, Inst::Cast(CastOp::Zext, c), it) };
            push(f, Inst::Unary(UnOp::Neg, wide), it)
        }
        _ => unreachable!("not an operation of lanes"),
    }
}

/// Rewrites a function without vectors: each vector value becomes its
/// lanes, each operation on vectors the operation on each lane (see the
/// module). Refused, with the reason, for a function that takes, gives or
/// passes vectors to a call.
pub fn scalarize(f: &Function) -> Result<Function> {
    if !has_vectors(f) {
        return Ok(f.clone());
    }
    if f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_vector()) {
        return Err(Error::new(format!(
            "@{}: a vector parameter or result is only compiled for targets with vector registers \
             (x86-64 and AArch64)",
            f.name
        )));
    }
    let mut g = f.clone();
    let cfg = crate::analysis::Cfg::new(f);
    let n = f.insts.len();
    // The lanes of each vector value.
    let mut lanes: Vec<Vec<Value>> = vec![vec![]; n];
    // Phis of vectors: their lanes are made first, the incoming values set
    // once every block is done.
    let mut phis: Vec<(Value, Lane)> = vec![];
    let mut placed: Vec<Vec<Value>> = vec![vec![]; f.blocks.len()];
    // The lanes of a value not yet computed where it is read (only a phi
    // reads such values, from a block not yet visited, or an unreachable
    // block): zeros, made on first need.
    let mut zero: HashMap<Lane, Vec<Value>> = HashMap::new();
    let mut entry_consts: Vec<Value> = vec![];
    let mut get_lanes = |g: &mut Function, lanes: &[Vec<Value>], x: Value, entry: &mut Vec<Value>| -> Vec<Value> {
        if !lanes[x.index()].is_empty() {
            return lanes[x.index()].clone();
        }
        let l = g.ty(x).and_then(Type::lane).expect("a vector");
        zero.entry(l)
            .or_insert_with(|| {
                (0..l.count())
                    .map(|_| {
                        let z = scalar_constant(g, l, 0);
                        entry.push(z);
                        z
                    })
                    .collect()
            })
            .clone()
    };
    let order: Vec<Block> = cfg.rpo.iter().copied().chain(f.block_ids().filter(|&b| !cfg.reachable(b))).collect();
    for b in order {
        let mut out: Vec<Value> = vec![];
        for &v in &f.block(b).insts {
            let ty = f.ty(v);
            let inst = f.inst(v).clone();
            let vt = ty.and_then(Type::lane);
            let mut operand_vector = false;
            inst.for_each_arg(|a| operand_vector |= f.ty(a).is_some_and(Type::is_vector));
            if vt.is_none() && !operand_vector {
                // Not about vectors; a mark of a vector value forgets it.
                if let Inst::Debug(var, DebugValue::Value(x)) = inst
                    && f.ty(x).is_some_and(Type::is_vector)
                {
                    *g.inst_mut(v) = Inst::Debug(var, DebugValue::Unknown);
                }
                out.push(v);
                continue;
            }
            let add = |g: &mut Function, out: &mut Vec<Value>, inst: Inst, ty: Option<Type>| {
                let x = g.add_inst(inst, ty);
                out.push(x);
                x
            };
            let new: Vec<Value> = match inst {
                Inst::VConst(bytes) => {
                    let l = vt.expect("a vector");
                    (0..l.count())
                        .map(|i| {
                            let k = scalar_constant(&mut g, l, lane_bits(&bytes, l, i));
                            // A NaN is a constant and its bitcast.
                            if let Inst::Cast(_, c) = *g.inst(k) {
                                out.push(c);
                            }
                            out.push(k);
                            k
                        })
                        .collect()
                }
                Inst::Load(a, off) => {
                    let l = vt.expect("a vector");
                    (0..l.count())
                        .map(|i| add(&mut g, &mut out, Inst::Load(a, off + (i * l.bytes()) as i32), Some(l.ty())))
                        .collect()
                }
                Inst::Store(x, a, off) => {
                    let l = f.ty(x).and_then(Type::lane).expect("a vector");
                    let xs = get_lanes(&mut g, &lanes, x, &mut entry_consts);
                    for (i, &y) in xs.iter().enumerate() {
                        add(&mut g, &mut out, Inst::Store(y, a, off + (i as u32 * l.bytes()) as i32), None);
                    }
                    *g.inst_mut(v) = Inst::Nop;
                    continue;
                }
                Inst::Phi(ref incoming) => {
                    let l = vt.expect("a vector");
                    phis.push((v, l));
                    (0..l.count()).map(|_| add(&mut g, &mut out, Inst::Phi(incoming.clone()), Some(l.ty()))).collect()
                }
                Inst::Copy(a) => get_lanes(&mut g, &lanes, a, &mut entry_consts),
                Inst::Select(c, a, x) => {
                    let l = vt.expect("a vector");
                    let (xa, xx) = (
                        get_lanes(&mut g, &lanes, a, &mut entry_consts),
                        get_lanes(&mut g, &lanes, x, &mut entry_consts),
                    );
                    (0..l.count() as usize)
                        .map(|i| add(&mut g, &mut out, Inst::Select(c, xa[i], xx[i]), Some(l.ty())))
                        .collect()
                }
                Inst::VBin(..) | Inst::VIcmp(..) | Inst::VFcmp(..) => {
                    let (a, c) = match inst {
                        Inst::VBin(_, a, c) | Inst::VIcmp(_, a, c) | Inst::VFcmp(_, a, c) => (a, c),
                        _ => unreachable!(),
                    };
                    let l = f.ty(a).and_then(Type::lane).expect("a vector");
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    let shift = matches!(inst, Inst::VBin(BinOp::Shl | BinOp::LShr | BinOp::AShr, ..));
                    let xc = if shift {
                        vec![c; l.count() as usize]
                    } else {
                        get_lanes(&mut g, &lanes, c, &mut entry_consts)
                    };
                    (0..l.count() as usize).map(|i| lane_op(&mut g, &mut out, &inst, l, xa[i], xc[i])).collect()
                }
                Inst::VSplat(x) => vec![x; vt.expect("a vector").count() as usize],
                Inst::VExtract(a, k) => {
                    let x = get_lanes(&mut g, &lanes, a, &mut entry_consts)[k as usize];
                    *g.inst_mut(v) = Inst::Copy(x);
                    out.push(v);
                    continue;
                }
                Inst::VInsert(a, x, k) => {
                    let mut xs = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    xs[k as usize] = x;
                    xs
                }
                Inst::VShuffle(a, c, picks) => {
                    let l = vt.expect("a vector");
                    let (xa, xc) = (
                        get_lanes(&mut g, &lanes, a, &mut entry_consts),
                        get_lanes(&mut g, &lanes, c, &mut entry_consts),
                    );
                    let n = l.count() as usize;
                    (0..n)
                        .map(
                            |i| if (picks[i] as usize) < n { xa[picks[i] as usize] } else { xc[picks[i] as usize - n] },
                        )
                        .collect()
                }
                Inst::Cast(CastOp::Bitcast, a) => {
                    let (from, to) = (f.ty(a).and_then(Type::lane).expect("a vector"), vt.expect("a vector"));
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    // The slot is made once, in the entry block.
                    let slot = g.add_inst(Inst::Slot { size: 16, align: 16 }, Some(Type::Ptr));
                    entry_consts.push(slot);
                    for (i, &y) in xa.iter().enumerate() {
                        add(&mut g, &mut out, Inst::Store(y, slot, (i as u32 * from.bytes()) as i32), None);
                    }
                    (0..to.count())
                        .map(|i| add(&mut g, &mut out, Inst::Load(slot, (i * to.bytes()) as i32), Some(to.ty())))
                        .collect()
                }
                Inst::Cast(op, a) => {
                    let to = vt.expect("a vector");
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    xa.iter().map(|&y| add(&mut g, &mut out, Inst::Cast(op, y), Some(to.ty()))).collect()
                }
                _ => {
                    return Err(Error::new(format!(
                        "@{}: {v}: a vector passed to a call is only compiled for targets with vector registers \
                         (x86-64 and AArch64)",
                        f.name
                    )));
                }
            };
            lanes[v.index()] = new;
            *g.inst_mut(v) = Inst::Nop;
            g.insts[v.index()].ty = None;
        }
        placed[b.index()] = out;
    }
    // The incoming lanes of the phis of vectors.
    for &(v, l) in &phis {
        let Inst::Phi(incoming) = f.inst(v).clone() else { unreachable!() };
        let per_lane: Vec<Vec<(Block, Value)>> = (0..l.count() as usize)
            .map(|i| incoming.iter().map(|&(p, x)| (p, get_lanes(&mut g, &lanes, x, &mut entry_consts)[i])).collect())
            .collect();
        for (i, inc) in per_lane.into_iter().enumerate() {
            *g.inst_mut(lanes[v.index()][i]) = Inst::Phi(inc);
        }
    }
    for (b, insts) in placed.into_iter().enumerate() {
        g.blocks[b].insts = insts;
    }
    // The zeros a phi reads and the slots of the bitcasts, at the start of
    // the entry block, after its parameters.
    if !entry_consts.is_empty() {
        let at = g.blocks[0].insts.iter().take_while(|&&v| matches!(g.inst(v), Inst::Param(_))).count();
        g.blocks[0].insts.splice(at..at, entry_consts);
    }
    for b in &mut g.blocks {
        let insts = std::mem::take(&mut b.insts);
        b.insts = insts.into_iter().filter(|&v| !matches!(g.insts[v.index()].inst, Inst::Nop)).collect();
    }
    Ok(g)
}

/// Rewrites, in a function for a backend with vector registers, each
/// operation on vectors for which `native` is false: its operands' lanes
/// extracted, the operation of scalars on each lane, the result built back
/// lane by lane from zeros. `native` is asked of the operations
/// ([`Inst::VBin`], [`Inst::VIcmp`], [`Inst::VFcmp`], [`Inst::VShuffle`],
/// the conversions of vectors but `bitcast`), with the type of their
/// result.
pub fn expand(f: &mut Function, native: &dyn Fn(&Function, &Inst, Type) -> bool) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let mut out = vec![];
        let insts = std::mem::take(&mut f.blocks[b].insts);
        for v in insts {
            let inst = f.inst(v).clone();
            let Some(ty) = f.ty(v) else {
                out.push(v);
                continue;
            };
            let candidate = match inst {
                Inst::VBin(..) | Inst::VIcmp(..) | Inst::VFcmp(..) | Inst::VShuffle(..) => true,
                Inst::Cast(op, a) => op != CastOp::Bitcast && ty.is_vector() && f.ty(a).is_some_and(Type::is_vector),
                _ => false,
            };
            if !candidate || native(f, &inst, ty) {
                out.push(v);
                continue;
            }
            changed = true;
            let l = ty.lane().expect("a vector");
            let extract = |f: &mut Function, out: &mut Vec<Value>, x: Value| -> Vec<Value> {
                let xl = f.ty(x).and_then(Type::lane).expect("a vector");
                (0..xl.count())
                    .map(|i| {
                        let e = f.add_inst(Inst::VExtract(x, i as u8), Some(xl.ty()));
                        out.push(e);
                        e
                    })
                    .collect()
            };
            let results: Vec<Value> = match inst {
                Inst::VBin(op, a, c) => {
                    let al = f.ty(a).and_then(Type::lane).expect("a vector");
                    let xa = extract(f, &mut out, a);
                    let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
                    let xc = if shift { vec![c; xa.len()] } else { extract(f, &mut out, c) };
                    (0..xa.len()).map(|i| lane_op(f, &mut out, &inst, al, xa[i], xc[i])).collect()
                }
                Inst::VIcmp(_, a, c) | Inst::VFcmp(_, a, c) => {
                    let al = f.ty(a).and_then(Type::lane).expect("a vector");
                    let (xa, xc) = (extract(f, &mut out, a), extract(f, &mut out, c));
                    (0..xa.len()).map(|i| lane_op(f, &mut out, &inst, al, xa[i], xc[i])).collect()
                }
                Inst::VShuffle(a, c, picks) => {
                    let n = l.count() as usize;
                    (0..n)
                        .map(|i| {
                            let k = picks[i] as usize;
                            let (src, k) = if k < n { (a, k) } else { (c, k - n) };
                            let e = f.add_inst(Inst::VExtract(src, k as u8), Some(l.ty()));
                            out.push(e);
                            e
                        })
                        .collect()
                }
                Inst::Cast(op, a) => {
                    let xa = extract(f, &mut out, a);
                    xa.iter()
                        .map(|&y| {
                            let c = f.add_inst(Inst::Cast(op, y), Some(l.ty()));
                            out.push(c);
                            c
                        })
                        .collect()
                }
                _ => unreachable!(),
            };
            let mut acc = f.add_inst(Inst::VConst([0; 16]), Some(ty));
            out.push(acc);
            for (i, &r) in results.iter().enumerate() {
                let last = i + 1 == results.len();
                let x = if last { v } else { f.add_inst(Inst::VInsert(acc, r, i as u8), Some(ty)) };
                if last {
                    *f.inst_mut(v) = Inst::VInsert(acc, r, i as u8);
                }
                out.push(x);
                acc = x;
            }
        }
        f.blocks[b].insts = out;
    }
    changed
}
