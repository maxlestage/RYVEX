//! Vectors of 16 bytes ([`Type::Vector`]) and of 32 ([`Type::Wide`]):
//! their lanes, what their instructions compute, and the legalizations
//! that compute them lane by lane for a backend without vector registers,
//! or by halves of 16 bytes for one without registers of 32.
//!
//! A vector value is held as [`Bits`], two `u128` whose lane `i` is bits
//! `i * w * 8` to `(i + 1) * w * 8` of the 256 they make, the second high
//! (it is 0 for a vector of 16 bytes): the bytes of [`Inst::VConst`] read
//! least significant first. That is the same on every target; only memory
//! and `bitcast`, which reads the bytes of a vector as lanes of another
//! type, depend on the byte order.
//!
//! [`scalarize`] rewrites a function so that it has no vector left: each
//! vector value becomes one value per lane (a `load` of a vector, one
//! `load` per lane at its offset; a `phi`, one `phi` per lane...), and
//! each operation on vectors the operation on scalars of each lane. A
//! `bitcast` between vectors goes through the bytes of the frame, written
//! lane by lane in the old type and read in the new one, so that the byte
//! order of the target decides, as it does for the vector in memory. A
//! function that takes or gives vectors, or calls with them, is refused:
//! the front-ends pass vectors in memory or as their halves for the
//! targets that have no vector registers.
//!
//! [`split`] is for the backends whose vector registers have 16 bytes: each
//! vector of 32 bytes becomes its two halves, and each operation on it the
//! operation on each half (a shuffle, the lanes of up to four halves).
//!
//! [`expand`] is for the backends that have vector registers: each
//! operation on vectors that the backend does not compute itself becomes
//! the lanes of its operands extracted ([`Inst::VExtract`]), the operation
//! on each, and the result built back lane by lane ([`Inst::VInsert`]);
//! on vectors of 32 bytes, the operation on each half ([`Inst::VHalf`],
//! [`Inst::VConcat`]), itself expanded if need be.

use crate::*;
use std::collections::HashMap;

/// The bits of a vector, the low 128 first (see the module).
pub type Bits = [u128; 2];

/// The bits of lane `i` of a vector.
pub fn lane(x: Bits, lane: Lane, i: u32) -> u64 {
    let at = i * lane.bits();
    (x[(at / 128) as usize] >> (at % 128)) as u64 & lane.ty().mask()
}

/// The vector with lane `i` replaced by the low bits of `v`.
pub fn with_lane(mut x: Bits, lane: Lane, i: u32, v: u64) -> Bits {
    let at = i * lane.bits();
    let (w, at) = ((at / 128) as usize, at % 128);
    let mask = (lane.ty().mask() as u128) << at;
    x[w] = (x[w] & !mask) | (((v & lane.ty().mask()) as u128) << at);
    x
}

/// The bits of a vector constant.
pub fn from_bytes(bytes: &[u8; 32]) -> Bits {
    let (lo, hi) = bytes.split_at(16);
    [u128::from_le_bytes(lo.try_into().expect("16 bytes")), u128::from_le_bytes(hi.try_into().expect("16 bytes"))]
}

/// The bytes of a vector constant.
pub fn to_bytes(x: Bits) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&x[0].to_le_bytes());
    out[16..].copy_from_slice(&x[1].to_le_bytes());
    out
}

/// The bits of lane `i` of the bytes of a vector constant.
pub fn lane_bits(bytes: &[u8; 32], l: Lane, i: u32) -> u64 {
    lane(from_bytes(bytes), l, i)
}

/// Sets lane `i` of the bytes of a vector constant.
pub fn set_lane_bits(bytes: &mut [u8; 32], l: Lane, i: u32, v: u64) {
    *bytes = to_bytes(with_lane(from_bytes(bytes), l, i, v));
}

/// A vector of lanes given by their bits.
pub fn from_lanes(l: Lane, lanes: impl IntoIterator<Item = u64>) -> Bits {
    lanes.into_iter().enumerate().fold([0; 2], |x, (i, v)| with_lane(x, l, i as u32, v))
}

/// The bytes of a vector of type `t` in memory, in a byte order.
pub fn to_memory(x: Bits, t: Type, order: ByteOrder) -> Vec<u8> {
    let l = t.lane().expect("a vector");
    let mut out = vec![0u8; t.bytes() as usize];
    let w = l.bytes() as usize;
    for i in 0..t.lanes() as usize {
        order.write(lane(x, l, i as u32), &mut out[i * w..(i + 1) * w]);
    }
    out
}

/// The vector of type `t` the bytes of memory hold, in a byte order.
pub fn from_memory(bytes: &[u8], t: Type, order: ByteOrder) -> Bits {
    let l = t.lane().expect("a vector");
    let w = l.bytes() as usize;
    from_lanes(l, (0..t.lanes() as usize).map(|i| order.read(&bytes[i * w..(i + 1) * w])))
}

/// Half `n` of a vector of 32 bytes, as a vector of 16.
pub fn half(x: Bits, n: u8) -> Bits {
    [x[n as usize & 1], 0]
}

/// The vector of 32 bytes of two halves.
pub fn concat(lo: Bits, hi: Bits) -> Bits {
    [lo[0], hi[0]]
}

fn float_of(l: Lane, bits: u64) -> f64 {
    if l == Lane::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) }
}

fn bits_of(l: Lane, x: f64) -> u64 {
    if l == Lane::F32 { (x as f32).to_bits() as u64 } else { x.to_bits() }
}

/// What [`Inst::VBin`] gives on vectors of type `t`: `op` on each lane,
/// the shifts by `b` (the bits of an `i32`, read modulo the bits of a
/// lane).
pub fn bin(op: BinOp, t: Type, a: Bits, b: Bits) -> Bits {
    let l = t.lane().expect("a vector");
    let shift = matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr);
    from_lanes(
        l,
        (0..t.lanes()).map(|i| {
            let x = lane(a, l, i);
            let y = if shift { (b[0] as u64 & u32::MAX as u64) % l.bits() as u64 } else { lane(b, l, i) };
            if op.is_float() {
                bits_of(l, op.eval_float(float_of(l, x), float_of(l, y)))
            } else {
                op.eval_int(l.ty(), x, y).unwrap_or(0)
            }
        }),
    )
}

/// What a rounding ([`UnOp::FFloor`] and the others) gives on vectors of
/// type `t`, lane by lane.
pub fn unary(op: UnOp, t: Type, a: Bits) -> Bits {
    let l = t.lane().expect("a vector");
    from_lanes(l, (0..t.lanes()).map(|i| bits_of(l, op.round(l.ty(), float_of(l, lane(a, l, i))))))
}

/// What a multiplication-addition ([`Inst::Fma`]) gives on vectors of
/// floats of type `t`: `op` on each lane, `fma` rounded once.
pub fn fma(op: FmaOp, t: Type, a: Bits, b: Bits, c: Bits) -> Bits {
    let l = t.lane().expect("a vector");
    let at = |x: Bits, i| float_of(l, lane(x, l, i));
    from_lanes(l, (0..t.lanes()).map(|i| bits_of(l, op.eval(l.ty(), at(a, i), at(b, i), at(c, i)))))
}

/// What [`Inst::VIcmp`] gives on vectors of type `t`.
pub fn icmp(c: ICond, t: Type, a: Bits, b: Bits) -> Bits {
    let l = t.lane().expect("a vector");
    from_lanes(l, (0..t.lanes()).map(|i| if c.eval(l.ty(), lane(a, l, i), lane(b, l, i)) { u64::MAX } else { 0 }))
}

/// What [`Inst::VFcmp`] gives, the operands being of type `t`.
pub fn fcmp(c: FCond, t: Type, a: Bits, b: Bits) -> Bits {
    let l = t.lane().expect("a vector");
    let holds = |i| c.eval(float_of(l, lane(a, l, i)), float_of(l, lane(b, l, i)));
    from_lanes(l.int(), (0..t.lanes()).map(|i| if holds(i) { u64::MAX } else { 0 }))
}

/// What [`Inst::VShuffle`] gives on vectors of type `t`.
pub fn shuffle(t: Type, a: Bits, b: Bits, picks: &[u8; 32]) -> Bits {
    let (l, n) = (t.lane().expect("a vector"), t.lanes());
    from_lanes(
        l,
        (0..n).map(|i| {
            let k = picks[i as usize] as u32;
            if k < n { lane(a, l, k) } else { lane(b, l, k - n) }
        }),
    )
}

/// What a conversion of a vector of type `from` to one of type `to` gives
/// (see [`CastOp`]): `bitcast` reads the bytes of the vector in memory, in
/// the byte order of the target, as lanes of the other type; the others
/// convert lane by lane.
pub fn cast(op: CastOp, from: Type, to: Type, x: Bits, order: ByteOrder) -> Bits {
    if op == CastOp::Bitcast {
        return from_memory(&to_memory(x, from, order), to, order);
    }
    let (fl, tl) = (from.lane().expect("a vector"), to.lane().expect("a vector"));
    from_lanes(tl, (0..to.lanes()).map(|i| crate::interp::cast(op, fl.ty(), tl.ty(), lane(x, fl, i))))
}

/// The vector constant whose lanes are these bits.
pub fn constant(l: Lane, lanes: impl IntoIterator<Item = u64>) -> Inst {
    Inst::VConst(to_bytes(from_lanes(l, lanes)))
}

/// The picks of a shuffle of 16 bytes, those past them 0.
pub fn picks16(p: [u8; 16]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(&p);
    k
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
            push(f, Inst::Bin(op, x, count, Wrap::NONE), t)
        }
        Inst::VBin(op, ..) => push(f, Inst::Bin(op, x, y, Wrap::NONE), t),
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

/// The alignment of the parts of `bytes` bytes of a load or a store of a
/// vector, each at a multiple of `bytes` from its address: that of the
/// vector when it is below `bytes` (see [`Function::align`]), else none.
fn part_align(f: &Function, v: Value, bytes: u32) -> u32 {
    f.align(v).filter(|&a| a < bytes).unwrap_or(0)
}

/// The hint of the parts of `bytes` bytes of a load or a store of a vector
/// that hints its alignment ([`Function::hint`]): no more than `bytes`.
fn part_hint(f: &Function, v: Value, bytes: u32) -> u32 {
    f.hint(v).map_or(0, |h| h.min(bytes))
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
    let mut phis: Vec<(Value, Type)> = vec![];
    let mut placed: Vec<Vec<Value>> = vec![vec![]; f.blocks.len()];
    // The lanes of a value not yet computed where it is read (only a phi
    // reads such values, from a block not yet visited, or an unreachable
    // block): zeros, made on first need.
    let mut zero: HashMap<Type, Vec<Value>> = HashMap::new();
    let mut entry_consts: Vec<Value> = vec![];
    let mut get_lanes = |g: &mut Function, lanes: &[Vec<Value>], x: Value, entry: &mut Vec<Value>| -> Vec<Value> {
        if !lanes[x.index()].is_empty() {
            return lanes[x.index()].clone();
        }
        let t = g.ty(x).filter(|t| t.is_vector()).expect("a vector");
        let l = t.lane().expect("a vector");
        zero.entry(t)
            .or_insert_with(|| {
                (0..t.lanes())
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
            let vt = ty.filter(|t| t.is_vector());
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
            let vector_of = |x: Value| f.ty(x).filter(|t| t.is_vector()).expect("a vector");
            let new: Vec<Value> = match inst {
                Inst::VConst(bytes) => {
                    let t = vt.expect("a vector");
                    let l = t.lane().expect("a vector");
                    (0..t.lanes())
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
                    let t = vt.expect("a vector");
                    let l = t.lane().expect("a vector");
                    let (align, hint) = (part_align(f, v, l.bytes()), part_hint(f, v, l.bytes()));
                    (0..t.lanes())
                        .map(|i| {
                            let x = add(&mut g, &mut out, Inst::Load(a, off + (i * l.bytes()) as i32), Some(l.ty()));
                            g.set_align(x, align);
                            g.set_hint(x, hint);
                            x
                        })
                        .collect()
                }
                Inst::Store(x, a, off) => {
                    let l = vector_of(x).lane().expect("a vector");
                    let xs = get_lanes(&mut g, &lanes, x, &mut entry_consts);
                    let (align, hint) = (part_align(f, v, l.bytes()), part_hint(f, v, l.bytes()));
                    for (i, &y) in xs.iter().enumerate() {
                        let s = add(&mut g, &mut out, Inst::Store(y, a, off + (i as u32 * l.bytes()) as i32), None);
                        g.set_align(s, align);
                        g.set_hint(s, hint);
                    }
                    *g.inst_mut(v) = Inst::Nop;
                    continue;
                }
                Inst::Phi(ref incoming) => {
                    let t = vt.expect("a vector");
                    let l = t.lane().expect("a vector");
                    phis.push((v, t));
                    (0..t.lanes()).map(|_| add(&mut g, &mut out, Inst::Phi(incoming.clone()), Some(l.ty()))).collect()
                }
                Inst::Copy(a) => get_lanes(&mut g, &lanes, a, &mut entry_consts),
                Inst::Select(c, a, x) => {
                    let t = vt.expect("a vector");
                    let l = t.lane().expect("a vector");
                    let (xa, xx) = (
                        get_lanes(&mut g, &lanes, a, &mut entry_consts),
                        get_lanes(&mut g, &lanes, x, &mut entry_consts),
                    );
                    (0..t.lanes() as usize)
                        .map(|i| add(&mut g, &mut out, Inst::Select(c, xa[i], xx[i]), Some(l.ty())))
                        .collect()
                }
                Inst::VBin(..) | Inst::VIcmp(..) | Inst::VFcmp(..) => {
                    let (a, c) = match inst {
                        Inst::VBin(_, a, c) | Inst::VIcmp(_, a, c) | Inst::VFcmp(_, a, c) => (a, c),
                        _ => unreachable!(),
                    };
                    let at = vector_of(a);
                    let l = at.lane().expect("a vector");
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    let shift = matches!(inst, Inst::VBin(BinOp::Shl | BinOp::LShr | BinOp::AShr, ..));
                    let xc = if shift {
                        vec![c; at.lanes() as usize]
                    } else {
                        get_lanes(&mut g, &lanes, c, &mut entry_consts)
                    };
                    (0..at.lanes() as usize).map(|i| lane_op(&mut g, &mut out, &inst, l, xa[i], xc[i])).collect()
                }
                Inst::Unary(op, a) => {
                    let l = vt.expect("a vector").lane().expect("a vector");
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    xa.iter().map(|&y| add(&mut g, &mut out, Inst::Unary(op, y), Some(l.ty()))).collect()
                }
                Inst::Fma(op, a, x, c) => {
                    let l = vt.expect("a vector").lane().expect("a vector");
                    let [xa, xx, xc] = [a, x, c].map(|y| get_lanes(&mut g, &lanes, y, &mut entry_consts));
                    (0..xa.len())
                        .map(|i| add(&mut g, &mut out, Inst::Fma(op, xa[i], xx[i], xc[i]), Some(l.ty())))
                        .collect()
                }
                Inst::VSplat(x) => vec![x; vt.expect("a vector").lanes() as usize],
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
                Inst::VHalf(a, k) => {
                    let xs = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    let h = xs.len() / 2;
                    xs[k as usize * h..(k as usize + 1) * h].to_vec()
                }
                Inst::VConcat(a, c) => {
                    let mut xs = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    xs.extend(get_lanes(&mut g, &lanes, c, &mut entry_consts));
                    xs
                }
                Inst::VShuffle(a, c, picks) => {
                    let t = vt.expect("a vector");
                    let (xa, xc) = (
                        get_lanes(&mut g, &lanes, a, &mut entry_consts),
                        get_lanes(&mut g, &lanes, c, &mut entry_consts),
                    );
                    let n = t.lanes() as usize;
                    (0..n)
                        .map(
                            |i| if (picks[i] as usize) < n { xa[picks[i] as usize] } else { xc[picks[i] as usize - n] },
                        )
                        .collect()
                }
                Inst::Cast(CastOp::Bitcast, a) => {
                    let (from, to) = (vector_of(a), vt.expect("a vector"));
                    let (fl, tl) = (from.lane().expect("a vector"), to.lane().expect("a vector"));
                    let xa = get_lanes(&mut g, &lanes, a, &mut entry_consts);
                    // The slot is made once, in the entry block.
                    let slot = g.add_inst(Inst::Slot { size: to.bytes(), align: 16 }, Some(Type::Ptr));
                    entry_consts.push(slot);
                    for (i, &y) in xa.iter().enumerate() {
                        add(&mut g, &mut out, Inst::Store(y, slot, (i as u32 * fl.bytes()) as i32), None);
                    }
                    (0..to.lanes())
                        .map(|i| add(&mut g, &mut out, Inst::Load(slot, (i * tl.bytes()) as i32), Some(tl.ty())))
                        .collect()
                }
                Inst::Cast(op, a) => {
                    let to = vt.expect("a vector").lane().expect("a vector");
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
    for &(v, t) in &phis {
        let Inst::Phi(incoming) = f.inst(v).clone() else { unreachable!() };
        let per_lane: Vec<Vec<(Block, Value)>> = (0..t.lanes() as usize)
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
/// lane by lane from zeros; on vectors of 32 bytes, the operation on each
/// half, which is asked of `native` in its turn ([`halves_of`]). `native`
/// is asked of the operations ([`Inst::VBin`], [`Inst::VIcmp`],
/// [`Inst::VFcmp`], [`Inst::VShuffle`], the roundings of vectors
/// ([`Inst::Unary`]), their multiplication-additions ([`Inst::Fma`]), the
/// conversions of vectors but `bitcast`, and [`Inst::VSplat`] of a vector
/// of 32 bytes), with the type of their result.
pub fn expand(f: &mut Function, native: &dyn Fn(&Function, &Inst, Type) -> bool) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let mut out = vec![];
        let mut work: std::collections::VecDeque<Value> = std::mem::take(&mut f.blocks[b].insts).into();
        while let Some(v) = work.pop_front() {
            let inst = f.inst(v).clone();
            let Some(ty) = f.ty(v) else {
                out.push(v);
                continue;
            };
            let candidate = match inst {
                Inst::VBin(..) | Inst::VIcmp(..) | Inst::VFcmp(..) | Inst::VShuffle(..) => true,
                Inst::Unary(..) | Inst::Fma(..) => ty.is_vector(),
                Inst::Cast(op, a) => op != CastOp::Bitcast && ty.is_vector() && f.ty(a).is_some_and(Type::is_vector),
                Inst::VSplat(_) => ty.is_wide(),
                _ => false,
            };
            if !candidate || native(f, &inst, ty) {
                out.push(v);
                continue;
            }
            changed = true;
            if ty.is_wide() || f.ty(inst_operand(&inst)).is_some_and(Type::is_wide) {
                // By halves, each asked of `native` again.
                let new = halves_of(f, v);
                for x in new.into_iter().rev() {
                    work.push_front(x);
                }
                continue;
            }
            let l = ty.lane().expect("a vector");
            let extract = |f: &mut Function, out: &mut Vec<Value>, x: Value| -> Vec<Value> {
                let xt = f.ty(x).filter(|t| t.is_vector()).expect("a vector");
                let xl = xt.lane().expect("a vector");
                (0..xt.lanes())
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
                Inst::Unary(op, a) => {
                    let xa = extract(f, &mut out, a);
                    xa.iter()
                        .map(|&y| {
                            let r = f.add_inst(Inst::Unary(op, y), Some(l.ty()));
                            out.push(r);
                            r
                        })
                        .collect()
                }
                Inst::Fma(op, a, x, c) => {
                    let [xa, xx, xc] = [a, x, c].map(|y| extract(f, &mut out, y));
                    (0..xa.len())
                        .map(|i| {
                            let r = f.add_inst(Inst::Fma(op, xa[i], xx[i], xc[i]), Some(l.ty()));
                            out.push(r);
                            r
                        })
                        .collect()
                }
                Inst::VShuffle(a, c, picks) => {
                    let n = ty.lanes() as usize;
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
            let mut acc = f.add_inst(Inst::VConst([0; 32]), Some(ty));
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

/// The first operand of an instruction (the value itself for one without).
fn inst_operand(inst: &Inst) -> Value {
    let mut first = None;
    inst.for_each_arg(|a| {
        first.get_or_insert(a);
    });
    first.unwrap_or(Value(0))
}

/// Rewrites the operation `v` on vectors of 32 bytes as the operation on
/// each half, joined by [`Inst::VConcat`] into `v` itself: the
/// instructions that compute it, in order, `v` last (a shuffle takes the
/// lanes of each half of its result from those of up to four halves: two
/// of them by a shuffle of 16 bytes, more lane by lane). Not for a `load`,
/// a `store` or the other instructions that only move a vector.
pub fn halves_of(f: &mut Function, v: Value) -> Vec<Value> {
    let inst = f.inst(v).clone();
    let mut out = vec![];
    let halves_of_value = |f: &mut Function, out: &mut Vec<Value>, x: Value| {
        let t = f.ty(x).expect("a vector").half();
        let lo = f.add_inst(Inst::VHalf(x, 0), Some(t));
        let hi = f.add_inst(Inst::VHalf(x, 1), Some(t));
        out.extend([lo, hi]);
        [lo, hi]
    };
    let mut operands = vec![];
    inst.for_each_arg(|a| operands.push(a));
    let halves: Vec<Option<[Value; 2]>> =
        operands.iter().map(|&a| f.ty(a).is_some_and(Type::is_wide).then(|| halves_of_value(f, &mut out, a))).collect();
    let [lo, hi] = by_halves(f, &mut out, v, &|a| halves[operands.iter().position(|&x| x == a).expect("an operand")]);
    *f.inst_mut(v) = Inst::VConcat(lo, hi);
    out.push(v);
    out
}

/// The two halves of the operation on vectors of 32 bytes `v`, computed
/// from the halves of its operands of 32 bytes (`halves`): the
/// instructions are appended to `out`.
fn by_halves(
    f: &mut Function,
    out: &mut Vec<Value>,
    v: Value,
    halves: &dyn Fn(Value) -> Option<[Value; 2]>,
) -> [Value; 2] {
    let h = f.ty(v).expect("a vector").half();
    let both = |x: Value| halves(x).expect("a vector of 32 bytes");
    let mut add = |f: &mut Function, inst: Inst, t: Type| {
        let x = f.add_inst(inst, Some(t));
        out.push(x);
        x
    };
    let parts: [Inst; 2] = match f.inst(v).clone() {
        Inst::VBin(op, a, c) if matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr) => {
            let xa = both(a);
            [Inst::VBin(op, xa[0], c), Inst::VBin(op, xa[1], c)]
        }
        Inst::VBin(op, a, c) => {
            let (xa, xc) = (both(a), both(c));
            [Inst::VBin(op, xa[0], xc[0]), Inst::VBin(op, xa[1], xc[1])]
        }
        Inst::VIcmp(cc, a, c) => {
            let (xa, xc) = (both(a), both(c));
            [Inst::VIcmp(cc, xa[0], xc[0]), Inst::VIcmp(cc, xa[1], xc[1])]
        }
        Inst::VFcmp(cc, a, c) => {
            let (xa, xc) = (both(a), both(c));
            [Inst::VFcmp(cc, xa[0], xc[0]), Inst::VFcmp(cc, xa[1], xc[1])]
        }
        Inst::Cast(op, a) => {
            let xa = both(a);
            [Inst::Cast(op, xa[0]), Inst::Cast(op, xa[1])]
        }
        Inst::Unary(op, a) => {
            let xa = both(a);
            [Inst::Unary(op, xa[0]), Inst::Unary(op, xa[1])]
        }
        Inst::Fma(op, a, x, c) => {
            let [xa, xx, xc] = [both(a), both(x), both(c)];
            [Inst::Fma(op, xa[0], xx[0], xc[0]), Inst::Fma(op, xa[1], xx[1], xc[1])]
        }
        Inst::VSplat(x) => [Inst::VSplat(x), Inst::VSplat(x)],
        Inst::VShuffle(a, c, picks) => {
            let (xa, xc) = (both(a), both(c));
            let srcs = [xa[0], xa[1], xc[0], xc[1]];
            let n = h.lanes() as usize;
            let mut parts = vec![];
            for half in 0..2 {
                let picks = &picks[half * n..(half + 1) * n];
                // The halves of the operands it reads, in order.
                let mut used: Vec<usize> = vec![];
                for &k in picks {
                    let s = k as usize / n;
                    if !used.contains(&s) {
                        used.push(s);
                    }
                }
                if used.len() <= 2 {
                    let first = used[0];
                    let second = used.get(1).copied().unwrap_or(first);
                    let mut k = [0u8; 32];
                    for (i, &p) in picks.iter().enumerate() {
                        let s = p as usize / n;
                        k[i] = (p as usize % n + if s == first { 0 } else { n }) as u8;
                    }
                    parts.push(Inst::VShuffle(srcs[first], srcs[second], k));
                } else {
                    let l = h.lane().expect("a vector");
                    let mut acc = add(f, Inst::VConst([0; 32]), h);
                    for (i, &p) in picks.iter().enumerate() {
                        let e = add(f, Inst::VExtract(srcs[p as usize / n], (p as usize % n) as u8), l.ty());
                        if i + 1 == n {
                            parts.push(Inst::VInsert(acc, e, i as u8));
                        } else {
                            acc = add(f, Inst::VInsert(acc, e, i as u8), h);
                        }
                    }
                }
            }
            let hi = parts.pop().expect("two halves");
            [parts.pop().expect("two halves"), hi]
        }
        i => unreachable!("not an operation by halves: {i:?}"),
    };
    let [p0, p1] = parts;
    [add(f, p0, h), add(f, p1, h)]
}

/// Whether the function has a value or a signature of a vector of 32
/// bytes.
pub fn has_wide(f: &Function) -> bool {
    f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_wide())
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| f.ty(v).is_some_and(Type::is_wide))
}

/// Rewrites a function without vectors of 32 bytes, for a backend whose
/// vector registers have 16: each such value becomes its two halves, each
/// operation on it the operation on each half (see the module). Refused,
/// with the reason, for a function that takes, gives or passes one to a
/// call.
pub fn split(f: &Function, target: &str) -> Result<Function> {
    if !has_wide(f) {
        return Ok(f.clone());
    }
    let refused = || {
        Error::new(format!(
            "@{}: a vector of 32 bytes as a parameter, a result or an argument is not compiled for {target}",
            f.name
        ))
    };
    if f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(|t| t.is_wide()) {
        return Err(refused());
    }
    let mut g = f.clone();
    let cfg = crate::analysis::Cfg::new(f);
    // The halves of each value of 32 bytes.
    let mut parts: Vec<Option<[Value; 2]>> = vec![None; f.insts.len()];
    let mut phis: Vec<Value> = vec![];
    let mut zero: HashMap<Type, [Value; 2]> = HashMap::new();
    let mut entry_consts: Vec<Value> = vec![];
    let mut get = |g: &mut Function, parts: &[Option<[Value; 2]>], x: Value, entry: &mut Vec<Value>| -> [Value; 2] {
        if let Some(p) = parts[x.index()] {
            return p;
        }
        // Read before it is computed (by a phi, from an unreachable block).
        let t = g.ty(x).expect("a vector").half();
        *zero.entry(t).or_insert_with(|| {
            let z = g.add_inst(Inst::VConst([0; 32]), Some(t));
            entry.push(z);
            [z, z]
        })
    };
    let order: Vec<Block> = cfg.rpo.iter().copied().chain(f.block_ids().filter(|&b| !cfg.reachable(b))).collect();
    let mut placed: Vec<Vec<Value>> = vec![vec![]; f.blocks.len()];
    for b in order {
        let mut out: Vec<Value> = vec![];
        for &v in &f.block(b).insts {
            let ty = f.ty(v);
            let inst = f.inst(v).clone();
            let wide = ty.is_some_and(Type::is_wide);
            let mut operand_wide = false;
            inst.for_each_arg(|a| operand_wide |= f.ty(a).is_some_and(Type::is_wide));
            if !wide && !operand_wide {
                out.push(v);
                continue;
            }
            let h = ty.map(Type::half);
            let add = |g: &mut Function, out: &mut Vec<Value>, inst: Inst, t: Option<Type>| {
                let x = g.add_inst(inst, t);
                out.push(x);
                x
            };
            let two = |g: &mut Function, out: &mut Vec<Value>, a: Inst, b: Inst, t: Option<Type>| {
                let x = g.add_inst(a, t);
                out.push(x);
                let y = g.add_inst(b, t);
                out.push(y);
                [x, y]
            };
            let new: [Value; 2] = match inst {
                Inst::VConst(bytes) => {
                    let (mut lo, mut hi) = ([0u8; 32], [0u8; 32]);
                    lo[..16].copy_from_slice(&bytes[..16]);
                    hi[..16].copy_from_slice(&bytes[16..]);
                    two(&mut g, &mut out, Inst::VConst(lo), Inst::VConst(hi), h)
                }
                Inst::Load(a, off) => {
                    let halves = two(&mut g, &mut out, Inst::Load(a, off), Inst::Load(a, off + 16), h);
                    for &x in &halves {
                        g.set_align(x, part_align(f, v, 16));
                        g.set_hint(x, part_hint(f, v, 16));
                    }
                    halves
                }
                Inst::Store(x, a, off) => {
                    let xs = get(&mut g, &parts, x, &mut entry_consts);
                    for (k, x) in xs.into_iter().enumerate() {
                        let s = add(&mut g, &mut out, Inst::Store(x, a, off + 16 * k as i32), None);
                        g.set_align(s, part_align(f, v, 16));
                        g.set_hint(s, part_hint(f, v, 16));
                    }
                    *g.inst_mut(v) = Inst::Nop;
                    continue;
                }
                Inst::Phi(ref incoming) => {
                    phis.push(v);
                    two(&mut g, &mut out, Inst::Phi(incoming.clone()), Inst::Phi(incoming.clone()), h)
                }
                Inst::Copy(a) => get(&mut g, &parts, a, &mut entry_consts),
                Inst::Select(c, a, x) => {
                    let (xa, xx) =
                        (get(&mut g, &parts, a, &mut entry_consts), get(&mut g, &parts, x, &mut entry_consts));
                    two(&mut g, &mut out, Inst::Select(c, xa[0], xx[0]), Inst::Select(c, xa[1], xx[1]), h)
                }
                Inst::VBin(..)
                | Inst::VIcmp(..)
                | Inst::VFcmp(..)
                | Inst::VSplat(_)
                | Inst::VShuffle(..)
                | Inst::Unary(..)
                | Inst::Fma(..)
                | Inst::Cast(..) => {
                    let mut operands = vec![];
                    inst.for_each_arg(|a| operands.push(a));
                    let known: Vec<Option<[Value; 2]>> = operands
                        .iter()
                        .map(|&a| f.ty(a).is_some_and(Type::is_wide).then(|| get(&mut g, &parts, a, &mut entry_consts)))
                        .collect();
                    let of = |x: Value| known[operands.iter().position(|&a| a == x).expect("an operand")];
                    by_halves(&mut g, &mut out, v, &of)
                }
                Inst::VExtract(a, k) => {
                    let n = f.value_type(a).lanes() as u8 / 2;
                    let xa = get(&mut g, &parts, a, &mut entry_consts);
                    *g.inst_mut(v) = Inst::VExtract(xa[(k / n) as usize], k % n);
                    out.push(v);
                    continue;
                }
                Inst::VInsert(a, x, k) => {
                    let n = f.value_type(a).lanes() as u8 / 2;
                    let mut xa = get(&mut g, &parts, a, &mut entry_consts);
                    xa[(k / n) as usize] = add(&mut g, &mut out, Inst::VInsert(xa[(k / n) as usize], x, k % n), h);
                    xa
                }
                Inst::VHalf(a, k) => {
                    let xa = get(&mut g, &parts, a, &mut entry_consts);
                    *g.inst_mut(v) = Inst::Copy(xa[k as usize & 1]);
                    out.push(v);
                    continue;
                }
                Inst::VConcat(a, c) => [a, c],
                Inst::Debug(var, DebugValue::Value(_)) => {
                    *g.inst_mut(v) = Inst::Debug(var, DebugValue::Unknown);
                    out.push(v);
                    continue;
                }
                _ => return Err(refused()),
            };
            parts[v.index()] = Some(new);
            *g.inst_mut(v) = Inst::Nop;
            g.insts[v.index()].ty = None;
        }
        placed[b.index()] = out;
    }
    for &v in &phis {
        let Inst::Phi(incoming) = f.inst(v).clone() else { unreachable!() };
        let halves: Vec<(Block, [Value; 2])> =
            incoming.iter().map(|&(p, x)| (p, get(&mut g, &parts, x, &mut entry_consts))).collect();
        let [lo, hi] = parts[v.index()].expect("both halves");
        *g.inst_mut(lo) = Inst::Phi(halves.iter().map(|&(p, x)| (p, x[0])).collect());
        *g.inst_mut(hi) = Inst::Phi(halves.iter().map(|&(p, x)| (p, x[1])).collect());
    }
    for (b, insts) in placed.into_iter().enumerate() {
        g.blocks[b].insts = insts;
    }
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
