//! The multiplication-additions of floats ([`Inst::Fma`]) for a backend
//! whose target has no fused instruction for them: `fma` becomes a call to
//! `fma` (`fmaf`) of the C library, which rounds once as the instruction
//! would, one per lane of a vector, and `fmuladd` a multiplication then an
//! addition, of vectors too, as clang computes `llvm.fmuladd` there (see
//! [`expand`]).

use ryvex_ir::{BinOp, CastOp, FCond, FmaOp, Function, ICond, Inst, Type, UnOp, Value, Wrap};

/// The function with each multiplication-addition whose type `native` says
/// the target does not fuse replaced by what computes it: `fma` by a call
/// to `fma` (`fmaf` for an `f32`), `fmuladd` by an `fmul` then an `fadd`
/// (the values keep their numbers; the product where the last of its
/// factors is computed), or an `fsub` where a factor or the
/// addend is a negation read only there, which is then left out: `c - a *
/// b` and `a * b - c`, as clang computes `llvm.fmuladd` of such operands
/// without the instruction. Those `native` keeps stay, for the backend's
/// instruction (`vfmadd231sd`, `fmadd`, `madbr`...), whatever their
/// operation. On vectors (of a backend with vector registers, which
/// computes them whole), `fmuladd` is `vfmul` then `vfadd`, and `fma` a
/// call per lane, its operands' lanes extracted and the result built back
/// ([`Inst::VExtract`], [`Inst::VInsert`]), as clang does; the backends
/// rather have them made lane by lane before, by halves of 16 bytes for
/// those of 32 ([`ryvex_ir::vector::expand`]). A function without such an
/// instruction is given back as it is.
pub fn expand<'a>(f: &'a Function, native: &dyn Fn(Type) -> bool) -> std::borrow::Cow<'a, Function> {
    let todo = |f: &Function, v| matches!(f.inst(v), Inst::Fma(..)) && !native(f.value_type(v));
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| todo(f, v)) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    // The way each `fmuladd` is computed, and the negations it takes in.
    let uses = g.use_counts();
    let negation = |x: Value| match *g.inst(x) {
        Inst::Unary(UnOp::FNeg, y) if uses[x.index()] == 1 => Some(y),
        _ => None,
    };
    let mut plans = std::collections::HashMap::new();
    let mut dropped = std::collections::HashSet::new();
    for &v in g.blocks.iter().flat_map(|b| &b.insts) {
        let Inst::Fma(FmaOp::MulAdd, a, b, c) = *g.inst(v) else { continue };
        if !todo(&g, v) {
            continue;
        }
        let plan = match (negation(a), negation(b), negation(c)) {
            (Some(y), None, _) if a != b => {
                dropped.insert(a);
                Plan::Minus(y, b, c)
            }
            (None, Some(y), _) if a != b => {
                dropped.insert(b);
                Plan::Minus(a, y, c)
            }
            (None, None, Some(z)) if c != a && c != b => {
                dropped.insert(c);
                Plan::Less(a, b, z)
            }
            _ => Plan::Plus,
        };
        plans.insert(v, plan);
    }
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if dropped.contains(&v) {
                continue;
            }
            if todo(&g, v) {
                let Inst::Fma(op, a, x, c) = *g.inst(v) else { unreachable!() };
                let t = g.value_type(v);
                // The product right after the last of its factors computed in
                // the block (after the phis and the parameters, which come
                // first), as a multiplication of the source would be: a load
                // between them may still be its operand in memory (`mulsd`).
                // Not before a call, across which it would have to be kept,
                // nor between a call and its results, which are taken with
                // it.
                let bin = |op, a, x| if t.is_vector() { Inst::VBin(op, a, x) } else { Inst::Bin(op, a, x, Wrap::NONE) };
                let mut product = |g: &mut Function, a: Value, x: Value| {
                    let m = g.add_inst(bin(BinOp::FMul, a, x), Some(t));
                    let phis = out.iter().take_while(|&&y| matches!(g.inst(y), Inst::Phi(_) | Inst::Param(_))).count();
                    let after = |k: Option<usize>| k.map_or(0, |k| k + 1);
                    let factor = out.iter().rposition(|&y| y == a || y == x);
                    let call = out.iter().rposition(|&y| g.inst(y).is_call());
                    let mut at = if factor.is_some() { after(factor).max(after(call)).max(phis) } else { out.len() };
                    while out.get(at).is_some_and(|&y| matches!(g.inst(y), Inst::Result(..))) {
                        at += 1;
                    }
                    out.insert(at, m);
                    m
                };
                *g.inst_mut(v) = match (op, plans.get(&v)) {
                    (FmaOp::Fused, _) if t.is_vector() => by_lanes(&mut g, &mut out, t, [a, x, c]),
                    (FmaOp::Fused, _) => {
                        Inst::Call(if t == Type::F32 { "fmaf" } else { "fma" }.into(), vec![a, x, c], false)
                    }
                    (_, Some(&Plan::Minus(a, x, c))) => bin(BinOp::FSub, c, product(&mut g, a, x)),
                    (_, Some(&Plan::Less(a, x, z))) => bin(BinOp::FSub, product(&mut g, a, x), z),
                    _ => bin(BinOp::FAdd, product(&mut g, a, x), c),
                };
            }
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    std::borrow::Cow::Owned(g)
}

/// `fma` of the vectors `operands` of type `t` without the instruction:
/// `fma` (`fmaf`) of the C library on each lane, the instructions appended
/// to `out`; the last insertion of a lane, which gives the vector, is
/// returned to take the place of the multiplication-addition.
fn by_lanes(g: &mut Function, out: &mut Vec<Value>, t: Type, operands: [Value; 3]) -> Inst {
    let lane = t.lane().expect("a vector").ty();
    let name = if lane == Type::F32 { "fmaf" } else { "fma" };
    let mut add = |g: &mut Function, inst: Inst, ty: Type| {
        let x = g.add_inst(inst, Some(ty));
        out.push(x);
        x
    };
    let mut acc = add(g, Inst::VConst([0; 32]), t);
    let n = t.lanes() as u8;
    for k in 0..n {
        let args = operands.map(|x| add(g, Inst::VExtract(x, k), lane)).to_vec();
        let r = add(g, Inst::Call(name.into(), args, false), lane);
        if k + 1 == n {
            return Inst::VInsert(acc, r, k);
        }
        acc = add(g, Inst::VInsert(acc, r, k), t);
    }
    unreachable!("a vector has lanes")
}

/// How an `fmuladd` is computed without the instruction.
enum Plan {
    /// `a * b + c`.
    Plus,
    /// `c - a * b`: (a, b, c).
    Minus(Value, Value, Value),
    /// `a * b - z`: (a, b, z).
    Less(Value, Value, Value),
}

/// The negations of floats among the operands of the multiplication-
/// additions of a block (`insts`) that the fused instruction can make
/// itself (`fmsub`, and with `product` `fnmadd`...): each read once, there,
/// and computed in the block. `uses` counts the reads of each value.
/// `product` is for the targets whose instructions negate the product
/// (x86-64, AArch64, RISC-V); those of POWER and LoongArch that do negate
/// the result, whose zero has the other sign (`-(x - x)` is `-0`, `-x + x`
/// is `+0`): there only the addend is taken.
pub fn negations(f: &Function, insts: &[Value], uses: &[u32], product: bool) -> Vec<Value> {
    let mut out = vec![];
    if !insts.iter().any(|&v| matches!(f.inst(v), Inst::Fma(..))) {
        return out;
    }
    let here: std::collections::HashSet<Value> = insts.iter().copied().collect();
    for &v in insts {
        if let Inst::Fma(_, a, b, c) = *f.inst(v) {
            let operands = if product { &[a, b, c][..] } else { &[c][..] };
            for &x in operands {
                if matches!(f.inst(x), Inst::Unary(UnOp::FNeg, _)) && uses[x.index()] == 1 && here.contains(&x) {
                    out.push(x);
                }
            }
        }
    }
    out
}

/// The negations of vectors of floats among the operands of the
/// multiplication-additions of vectors of a block (`insts`) that the fused
/// instruction can make itself (`vfnmadd231pd`, `fmls`; with `addend`,
/// `vfmsub231pd` too): each read once, there, and computed in the block
/// ([`vector_negation`]), with the instructions that compute it and that
/// nothing else reads (the operations on its bits, the constant of the
/// sign bits). `uses` counts the reads of each value.
pub fn vector_negations(f: &Function, insts: &[Value], uses: &[u32], addend: bool) -> Vec<Value> {
    let mut out = vec![];
    if !insts.iter().any(|&v| matches!(f.inst(v), Inst::Fma(..)) && f.value_type(v).is_vector()) {
        return out;
    }
    let here: std::collections::HashSet<Value> = insts.iter().copied().collect();
    // The reads of each constant of sign bits by the negations taken.
    let mut masks: std::collections::HashMap<Value, u32> = std::collections::HashMap::new();
    for &v in insts {
        let Inst::Fma(_, a, b, c) = *f.inst(v) else { continue };
        if !f.value_type(v).is_vector() {
            continue;
        }
        let operands = if addend { &[a, b, c][..] } else { &[a, b][..] };
        for &x in operands {
            let Some((_, [w, z, k])) = vector_negation(f, x) else { continue };
            if uses[x.index()] != 1 || uses[w.index()] != 1 || ![x, w].iter().all(|y| here.contains(y)) {
                continue;
            }
            out.extend([x, w]);
            if uses[z.index()] == 1 && here.contains(&z) {
                out.push(z);
            }
            *masks.entry(k).or_default() += 1;
        }
    }
    out.extend(masks.into_iter().filter(|&(k, n)| n == uses[k.index()] && here.contains(&k)).map(|(k, _)| k));
    out
}

/// The vector of floats that `x` negates, as the importers write the
/// negation of a vector (the IR has none, but of scalars): its sign bits
/// flipped, `bitcast (vxor (bitcast y), k)`, `k` a constant of the sign
/// bit of every lane. With it, the instructions between: the `vxor`, the
/// inner `bitcast` and the constant.
pub fn vector_negation(f: &Function, x: Value) -> Option<(Value, [Value; 3])> {
    let t = f.ty(x)?;
    let lane = t.lane().filter(|l| l.is_float())?;
    let Inst::Cast(CastOp::Bitcast, w) = *f.inst(x) else { return None };
    let Inst::VBin(BinOp::Xor, p, q) = *f.inst(w) else { return None };
    let signs = |k: Value| match f.inst(k) {
        Inst::VConst(bytes) => {
            let bits = ryvex_ir::vector::from_bytes(bytes);
            let sign = 1u64 << (lane.bits() - 1);
            f.value_type(k).bytes() == t.bytes()
                && (0..t.lanes()).all(|i| ryvex_ir::vector::lane(bits, lane.int(), i) == sign)
        }
        _ => false,
    };
    let (z, k) = if signs(q) {
        (p, q)
    } else if signs(p) {
        (q, p)
    } else {
        return None;
    };
    let Inst::Cast(CastOp::Bitcast, y) = *f.inst(z) else { return None };
    (f.ty(y) == Some(t)).then_some((y, [w, z, k]))
}

/// The operands `(a, b, c)` of the multiplication-addition `a * b + c`
/// that `v` is, with the negations the instruction makes (`taken`, see
/// [`negations`] and [`vector_negations`]) taken off, and whether the
/// product, then the addend, is negated.
pub fn operands(f: &Function, v: Value, taken: &[bool]) -> ([Value; 3], bool, bool) {
    let Inst::Fma(_, a, b, c) = *f.inst(v) else { panic!("{v} is not a multiplication-addition") };
    let negated = |x: Value| match *f.inst(x) {
        Inst::Unary(UnOp::FNeg, y) if taken[x.index()] => (y, true),
        Inst::Cast(CastOp::Bitcast, _) if taken[x.index()] => match vector_negation(f, x) {
            Some((y, _)) => (y, true),
            None => (x, false),
        },
        _ => (x, false),
    };
    let ((a, na), (b, nb), (c, nc)) = (negated(a), negated(b), negated(c));
    ([a, b, c], na != nb, nc)
}

/// `fma` and `fmaf` of the C library, written in the IR, for the
/// executables RYVEX links alone ([`crate::runtime`]) on a target without
/// the instruction: `a * b + c` rounded once to nearest, as the
/// instruction and C's `fma` give it, with no branch.
///
/// `fma` works on the integers of the significands: the product of 106
/// bits, and the addend, each with its most significant bit at bit 126 of
/// 128, the one of the smaller exponent shifted right to the other (the
/// bits shifted out kept in its lowest bit, which is far below the
/// rounding), added or subtracted, then normalized and rounded to the 53
/// bits of a double, or to fewer for a subnormal result. A NaN, an
/// infinity or a zero among the operands is a product then a sum, exact
/// there.
///
/// `fmaf` computes in doubles: the product of two floats is exact, and the
/// sum rounded to odd (the sum rounded to nearest and its error, the last
/// bit set where it is not exact) then rounded to a float is rounded once.
pub fn runtime() -> [Function; 2] {
    [soft_fma(), soft_fmaf()]
}

/// The operations of [`soft_fma`] on `i64`s, by name.
struct Ops<'f>(ryvex_ir::Builder<'f>);

impl Ops<'_> {
    fn k(&mut self, x: i64) -> Value {
        self.0.iconst(Type::I64, x)
    }
    fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.0.bin(op, a, b)
    }
    fn add(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Add, a, b)
    }
    fn sub(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Sub, a, b)
    }
    fn and(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::And, a, b)
    }
    fn or(&mut self, a: Value, b: Value) -> Value {
        self.bin(BinOp::Or, a, b)
    }
    fn shl(&mut self, a: Value, n: Value) -> Value {
        self.bin(BinOp::Shl, a, n)
    }
    fn shr(&mut self, a: Value, n: Value) -> Value {
        self.bin(BinOp::LShr, a, n)
    }
    fn shl_k(&mut self, a: Value, n: i64) -> Value {
        let n = self.k(n);
        self.shl(a, n)
    }
    fn shr_k(&mut self, a: Value, n: i64) -> Value {
        let n = self.k(n);
        self.shr(a, n)
    }
    fn and_k(&mut self, a: Value, m: i64) -> Value {
        let m = self.k(m);
        self.and(a, m)
    }
    fn cmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.0.icmp(c, a, b)
    }
    fn cmp_k(&mut self, c: ICond, a: Value, x: i64) -> Value {
        let x = self.k(x);
        self.cmp(c, a, x)
    }
    fn sel(&mut self, c: Value, a: Value, b: Value) -> Value {
        self.0.select(c, a, b)
    }
    fn sel_k(&mut self, c: Value, a: i64, b: Value) -> Value {
        let a = self.k(a);
        self.sel(c, a, b)
    }
    fn not(&mut self, a: Value) -> Value {
        let ones = self.k(-1);
        self.bin(BinOp::Xor, a, ones)
    }
    /// 1 where `x` is not zero, else 0, of its bits alone (no comparison,
    /// whose flags some backends would read in place of the value).
    fn nonzero(&mut self, x: Value) -> Value {
        let zero = self.k(0);
        let neg = self.sub(zero, x);
        let any = self.or(x, neg);
        self.shr_k(any, 63)
    }
    /// The carry out of the sum `s` of `a` and `b`: 1 or 0.
    fn carry(&mut self, a: Value, b: Value, s: Value) -> Value {
        let both = self.and(a, b);
        let either = self.or(a, b);
        let not_s = self.not(s);
        let lost = self.and(either, not_s);
        let c = self.or(both, lost);
        self.shr_k(c, 63)
    }
    /// The borrow of the difference `d` of `a` and `b`: 1 or 0.
    fn borrow(&mut self, a: Value, b: Value, d: Value) -> Value {
        let not_a = self.not(a);
        let below = self.and(not_a, b);
        let differ = self.bin(BinOp::Xor, a, b);
        let same = self.not(differ);
        let through = self.and(same, d);
        let c = self.or(below, through);
        self.shr_k(c, 63)
    }

    /// `(hi, lo)` shifted left until bit 127 is set, and by how much (for
    /// a number that is not zero).
    fn normalize(&mut self, mut hi: Value, mut lo: Value) -> (Value, Value, Value) {
        let zero = self.k(0);
        let c = self.cmp(ICond::Eq, hi, zero);
        hi = self.sel(c, lo, hi);
        lo = self.sel(c, zero, lo);
        let mut z = self.sel_k(c, 64, zero);
        for s in [32, 16, 8, 4, 2, 1] {
            let top = self.shr_k(hi, 64 - s);
            let c = self.cmp(ICond::Eq, top, zero);
            let up = self.shl_k(hi, s);
            let from_lo = self.shr_k(lo, 64 - s);
            let moved = self.or(up, from_lo);
            hi = self.sel(c, moved, hi);
            let lo_up = self.shl_k(lo, s);
            lo = self.sel(c, lo_up, lo);
            let by = self.sel_k(c, s, zero);
            z = self.add(z, by);
        }
        (hi, lo, z)
    }

    /// `(hi, lo)` shifted right by `d` (0 or more), the lowest bit set
    /// when a bit set is shifted out.
    fn shr_sticky(&mut self, hi: Value, lo: Value, d: Value) -> (Value, Value) {
        let zero = self.k(0);
        let far = self.cmp_k(ICond::Ugt, d, 128);
        let d = self.sel_k(far, 128, d);
        let d1 = self.and_k(d, 63);
        let some = self.cmp(ICond::Ne, d1, zero);
        let sixty_four = self.k(64);
        let inv = self.sub(sixty_four, d1);
        let hi_out = self.shl(hi, inv);
        let hi_spill = self.sel(some, hi_out, zero);
        let lo_out = self.shl(lo, inv);
        let lo_spill = self.sel(some, lo_out, zero);
        // Below 64.
        let near_hi = self.shr(hi, d1);
        let lo_down = self.shr(lo, d1);
        let near_lo = self.or(lo_down, hi_spill);
        // From 64 to 127, then 128.
        let mid_lo = self.shr(hi, d1);
        let mid_lost = self.or(lo, hi_spill);
        let all = self.or(lo, hi);
        let wide = self.cmp_k(ICond::Ugt, d, 63);
        let whole = self.cmp_k(ICond::Eq, d, 128);
        let out_hi = self.sel(wide, zero, near_hi);
        let wide_lo = self.sel(whole, zero, mid_lo);
        let out_lo = self.sel(wide, wide_lo, near_lo);
        let wide_lost = self.sel(whole, all, mid_lost);
        let lost = self.sel(wide, wide_lost, lo_spill);
        let sticky = self.nonzero(lost);
        let out_lo = self.or(out_lo, sticky);
        (out_hi, out_lo)
    }

    /// The significand of a double of bits `x`, the hidden bit included,
    /// and its exponent field (1 for a subnormal): `m * 2^(e - 1075)`.
    fn unpack(&mut self, x: Value) -> (Value, Value) {
        let zero = self.k(0);
        let exp = self.shr_k(x, 52);
        let exp = self.and_k(exp, 0x7ff);
        let frac = self.and_k(x, (1 << 52) - 1);
        let normal = self.cmp(ICond::Ne, exp, zero);
        let hidden = self.k(1 << 52);
        let hidden = self.sel(normal, hidden, zero);
        let m = self.or(frac, hidden);
        let one = self.k(1);
        let e = self.sel(normal, exp, one);
        (m, e)
    }
}

/// `fma`: see [`runtime`].
fn soft_fma() -> Function {
    use ryvex_ir::CastOp::Bitcast;
    let mut f = Function::new("fma", vec![Type::F64; 3], Some(Type::F64));
    let mut o = Ops(ryvex_ir::Builder::new(&mut f));
    let p = o.0.params();
    let (a, b, c) = (p[0], p[1], p[2]);
    let bits = |o: &mut Ops, x| o.0.cast(Bitcast, x, Type::I64);
    let (xa, xb, xc) = (bits(&mut o, a), bits(&mut o, b), bits(&mut o, c));
    let zero = o.k(0);
    let (ma, ea) = o.unpack(xa);
    let (mb, eb) = o.unpack(xb);
    let (mc, ec) = o.unpack(xc);
    let ab = o.bin(BinOp::Xor, xa, xb);
    let sp = o.shr_k(ab, 63);
    let sc = o.shr_k(xc, 63);
    // The product of the significands, in four products of 32 bits.
    let (a1, a0) = (o.shr_k(ma, 32), o.and_k(ma, 0xffff_ffff));
    let (b1, b0) = (o.shr_k(mb, 32), o.and_k(mb, 0xffff_ffff));
    let t00 = o.bin(BinOp::Mul, a0, b0);
    let t01 = o.bin(BinOp::Mul, a0, b1);
    let t10 = o.bin(BinOp::Mul, a1, b0);
    let t11 = o.bin(BinOp::Mul, a1, b1);
    let mid = o.add(t01, t10);
    let mid_lo = o.shl_k(mid, 32);
    let pl = o.add(t00, mid_lo);
    let carry = o.carry(t00, mid_lo, pl);
    let mid_hi = o.shr_k(mid, 32);
    let ph = o.add(t11, mid_hi);
    let ph = o.add(ph, carry);
    // Both with their highest bit at bit 126, and the exponent of their
    // bit 0.
    let half = |o: &mut Ops, hi: Value, lo: Value| {
        let h = o.shr_k(hi, 1);
        let l = o.shr_k(lo, 1);
        let from_hi = o.shl_k(hi, 63);
        (h, o.or(l, from_hi))
    };
    let (nh, nl, zp) = o.normalize(ph, pl);
    let (product_hi, product_lo) = half(&mut o, nh, nl);
    let e_ab = o.add(ea, eb);
    let e_p = o.sub(e_ab, zp);
    let k = o.k(2150 - 1);
    let e_p = o.sub(e_p, k);
    let (nh, nl, zc) = o.normalize(mc, zero);
    let (addend_hi, addend_lo) = half(&mut o, nh, nl);
    let e_c = o.sub(ec, zc);
    let k = o.k(1075 + 64 - 1);
    let e_c = o.sub(e_c, k);
    // The one of the larger exponent, and the other shifted to it.
    let d = o.sub(e_p, e_c);
    let x_is_p = o.cmp(ICond::Sge, d, zero);
    let neg_d = o.sub(zero, d);
    let d = o.sel(x_is_p, d, neg_d);
    let xh = o.sel(x_is_p, product_hi, addend_hi);
    let xl = o.sel(x_is_p, product_lo, addend_lo);
    let yh = o.sel(x_is_p, addend_hi, product_hi);
    let yl = o.sel(x_is_p, addend_lo, product_lo);
    let e = o.sel(x_is_p, e_p, e_c);
    let (yh, yl) = o.shr_sticky(yh, yl, d);
    // The larger first.
    let below_hi = o.cmp(ICond::Ult, xh, yh);
    let same_hi = o.cmp(ICond::Eq, xh, yh);
    let below_lo = o.cmp(ICond::Ult, xl, yl);
    let below_lo = o.0.bin(BinOp::And, same_hi, below_lo);
    let swap = o.0.bin(BinOp::Or, below_hi, below_lo);
    let (big_hi, big_lo) = (o.sel(swap, yh, xh), o.sel(swap, yl, xl));
    let (small_hi, small_lo) = (o.sel(swap, xh, yh), o.sel(swap, xl, yl));
    let big_is_p = o.0.bin(BinOp::Xor, x_is_p, swap);
    let subtract = o.cmp(ICond::Ne, sp, sc);
    // The sum or the difference.
    let sum_lo = o.add(big_lo, small_lo);
    let carry = o.carry(big_lo, small_lo, sum_lo);
    let sum_hi = o.add(big_hi, small_hi);
    let sum_hi = o.add(sum_hi, carry);
    let diff_lo = o.sub(big_lo, small_lo);
    let borrow = o.borrow(big_lo, small_lo, diff_lo);
    let diff_hi = o.sub(big_hi, small_hi);
    let diff_hi = o.sub(diff_hi, borrow);
    let rh = o.sel(subtract, diff_hi, sum_hi);
    let rl = o.sel(subtract, diff_lo, sum_lo);
    let sign_of_big = o.sel(big_is_p, sp, sc);
    let sign = o.sel(subtract, sign_of_big, sp);
    let r_any = o.or(rh, rl);
    let exact_zero = o.cmp(ICond::Eq, r_any, zero);
    // Rounded to 53 bits, or to those of a subnormal.
    let (nh, nl, z) = o.normalize(rh, rl);
    let be = o.sub(e, z);
    let k = o.k(127 + 1023);
    let be = o.add(be, k);
    let one = o.k(1);
    let t = o.sub(one, be);
    let below = o.cmp(ICond::Sgt, t, zero);
    let t = o.sel(below, t, zero);
    let k = o.k(75);
    let shift = o.add(t, k);
    let far = o.cmp_k(ICond::Ugt, shift, 129);
    let shift = o.sel_k(far, 129, shift);
    let k = o.k(64);
    let s_mant = o.sub(shift, k);
    let none = o.cmp_k(ICond::Ugt, s_mant, 63);
    let mant = o.shr(nh, s_mant);
    let mant = o.sel(none, zero, mant);
    let k = o.k(65);
    let s_round = o.sub(shift, k);
    let none = o.cmp_k(ICond::Ugt, s_round, 63);
    let round = o.shr(nh, s_round);
    let round = o.and_k(round, 1);
    let round = o.sel(none, zero, round);
    let bit = o.shl(one, s_round);
    let mask = o.sub(bit, one);
    let mask = o.sel_k(none, -1, mask);
    let low = o.and(nh, mask);
    let low = o.or(low, nl);
    let sticky = o.nonzero(low);
    let odd = o.and(mant, one);
    let up = o.or(sticky, odd);
    let up = o.and(round, up);
    let mant = o.add(mant, up);
    // The exponent field: 0 for a subnormal; the hidden bit of a normal
    // one, or the carry of the rounding, adds one.
    let normal = o.cmp(ICond::Sgt, be, zero);
    let field = o.sub(be, one);
    let field = o.shl_k(field, 52);
    let field = o.sel(normal, field, zero);
    let r = o.add(field, mant);
    let over = o.cmp_k(ICond::Sgt, be, 2046);
    let r = o.sel_k(over, 0x7ff0_0000_0000_0000, r);
    let sign = o.shl_k(sign, 63);
    let r = o.or(r, sign);
    let r = o.sel(exact_zero, zero, r);
    let general = o.0.cast(Bitcast, r, Type::F64);
    // A NaN, an infinity or a zero.
    let inf = 0x7ff0_0000_0000_0000;
    let non_finite = |o: &mut Ops, x| {
        let e = o.and_k(x, inf);
        o.cmp_k(ICond::Eq, e, inf)
    };
    let is_zero = |o: &mut Ops, x| {
        let m = o.shl_k(x, 1);
        o.cmp_k(ICond::Eq, m, 0)
    };
    let (na, nb, nc) = (non_finite(&mut o, xa), non_finite(&mut o, xb), non_finite(&mut o, xc));
    let (za, zb, zc) = (is_zero(&mut o, xa), is_zero(&mut o, xb), is_zero(&mut o, xc));
    let special = o.0.bin(BinOp::Or, na, nb);
    let special = o.0.bin(BinOp::Or, special, za);
    let special = o.0.bin(BinOp::Or, special, zb);
    let product = o.bin(BinOp::FMul, a, b);
    let plain = o.bin(BinOp::FAdd, product, c);
    let c_itself = o.bin(BinOp::FAdd, c, c);
    let r = o.sel(zc, product, general);
    let r = o.sel(nc, c_itself, r);
    let r = o.sel(special, plain, r);
    o.0.ret(Some(r));
    f
}

/// `fmaf`: see [`runtime`].
fn soft_fmaf() -> Function {
    use ryvex_ir::CastOp::{Bitcast, FExt, FTrunc};
    let mut f = Function::new("fmaf", vec![Type::F32; 3], Some(Type::F32));
    let mut b = ryvex_ir::Builder::new(&mut f);
    let p = b.params();
    let (x, y, z) = (b.cast(FExt, p[0], Type::F64), b.cast(FExt, p[1], Type::F64), b.cast(FExt, p[2], Type::F64));
    let product = b.bin(BinOp::FMul, x, y);
    let s = b.bin(BinOp::FAdd, product, z);
    // The error of the sum (Knuth's two-sum).
    let back = b.bin(BinOp::FSub, s, product);
    let rest = b.bin(BinOp::FSub, s, back);
    let p_err = b.bin(BinOp::FSub, product, rest);
    let z_err = b.bin(BinOp::FSub, z, back);
    let err = b.bin(BinOp::FAdd, p_err, z_err);
    // Rounded to odd: toward zero, the last bit set, where inexact.
    let sb = b.cast(Bitcast, s, Type::I64);
    let eb = b.cast(Bitcast, err, Type::I64);
    let signs = b.bin(BinOp::Xor, sb, eb);
    let k63 = b.iconst(Type::I64, 63);
    let toward = b.bin(BinOp::LShr, signs, k63);
    let truncated = b.bin(BinOp::Sub, sb, toward);
    let one = b.iconst(Type::I64, 1);
    let odd = b.bin(BinOp::Or, truncated, one);
    let zero = b.fconst(Type::F64, 0.0);
    let inexact = b.fcmp(FCond::Ne, err, zero);
    let inf = b.iconst(Type::I64, 0x7ff0_0000_0000_0000);
    let exp = b.bin(BinOp::And, sb, inf);
    let finite = b.icmp(ICond::Ne, exp, inf);
    let adjust = b.bin(BinOp::And, inexact, finite);
    let rb = b.select(adjust, odd, sb);
    let r = b.cast(Bitcast, rb, Type::F64);
    let r = b.cast(FTrunc, r, Type::F32);
    b.ret(Some(r));
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{interp, parse, verify};

    /// Without the instruction: `fma` calls the C library, `fmuladd` is a
    /// product then a sum, or a difference where a factor or the addend is
    /// a negation read only there, which is left out; with it, all stay.
    #[test]
    fn expanded_without_the_instruction() {
        let text = "export fn @f(f64, f64, f64, f32) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f32 = param 3
  v4:f64 = fma v0, v1, v2
  v5:f32 = fma v3, v3, v3
  v6:f64 = fneg v0
  v7:f64 = fmuladd v6, v1, v2
  v8:f64 = fneg v2
  v9:f64 = fmuladd v0, v1, v8
  v10:f64 = fneg v1
  v11:f64 = fmuladd v10, v10, v2
  v12:f64 = fmuladd v0, v1, v2
  v13:f64 = fadd v7, v9
  v14:f64 = fadd v13, v11
  v15:f64 = fadd v14, v12
  v16:f64 = fadd v15, v4
  v17:f64 = fpext v5
  v18:f64 = fadd v16, v17
  ret v18
}
";
        let m = parse::module(text).unwrap();
        let f = &m.functions[0];
        assert!(matches!(expand(f, &|_| true), std::borrow::Cow::Borrowed(_)));
        let g = expand(f, &|_| false).into_owned();
        verify::function(&g).unwrap();
        let printed = g.to_string();
        assert!(printed.contains("call @fma(v0, v1, v2)") && printed.contains("call @fmaf(v3, v3, v3)"), "{printed}");
        assert!(printed.contains("v7:f64 = fsub v2, v") && printed.contains("v9:f64 = fsub v"), "{printed}");
        assert!(!printed.contains("= fneg v0") && !printed.contains("= fneg v2"), "{printed}");
        // (-x) * (-x): both factors the one negation, kept.
        assert!(printed.contains("v10:f64 = fneg v1") && printed.contains("v11:f64 = fadd v"), "{printed}");
        assert!(!printed.contains("fmuladd") && !printed.contains("= fma "), "{printed}");
        // `fmuladd` in two operations, as the interpreter computes it, but
        // `fma` called: the same value, the calls aside.
        let args = [2.5f64.to_bits(), 3.25f64.to_bits(), (-1.0f64).to_bits(), 1.5f32.to_bits() as u64];
        let mut both = m.clone();
        both.functions[0] = g;
        for name in ["fma", "fmaf"] {
            let t = if name == "fma" { "f64" } else { "f32" };
            both.functions.push(
                parse::function(&format!(
                    "fn @{name}({t}, {t}, {t}) -> {t} {{\nb0:\n  v0:{t} = param 0\n  v1:{t} = param 1\n  v2:{t} = param 2\n  v3:{t} = fma v0, v1, v2\n  ret v3\n}}"
                ))
                .unwrap(),
            );
        }
        let run = |m: &ryvex_ir::Module| interp::run(m, "f", &args, 1000).unwrap().code;
        assert_eq!(run(&both), run(&m));
    }

    /// Of vectors without the instruction: `fmuladd` is `vfmul` then
    /// `vfadd`, the product never between a call and its results, which
    /// are taken with it; `fma` a call per lane, the result built back
    /// lane by lane. The same values as the interpreter computes.
    #[test]
    fn vectors_expanded_without_the_instruction() {
        let text = "fn @two() -> (f64x2, f64x2) {
b0:
  v0:f64x2 = vconst [1.5, -2.0]
  v1:f64x2 = vconst [3.0, 0.25]
  retx 1, v1
  ret v0
}

fn @fma(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fma v0, v1, v2
  ret v3
}

export fn @f() -> i64 {
b0:
  v0:f64x2 = call @two()
  v1:f64x2 = result v0, 1
  v2:f64x2 = fmuladd v0, v0, v1
  v3:f64x2 = fma v2, v0, v1
  v4:f64 = vextract v3, 0
  v5:f64 = vextract v3, 1
  v6:f64 = fmul v4, v5
  v7:i64 = fptosi v6
  ret v7
}
";
        let m = parse::module(text).unwrap();
        verify::module(&m).unwrap();
        let mut g = m.clone();
        let f = g.functions.iter_mut().find(|f| f.name == "f").unwrap();
        *f = expand(f, &|_| false).into_owned();
        verify::module(&g).unwrap();
        let f = g.function("f").unwrap();
        let insts: Vec<&Inst> = f.blocks[0].insts.iter().map(|&v| f.inst(v)).collect();
        // The call, its result, then the product.
        assert!(matches!(insts[1], Inst::Result(..)) && matches!(insts[2], Inst::VBin(BinOp::FMul, ..)), "{f}");
        assert!(insts.iter().any(|i| matches!(i, Inst::VBin(BinOp::FAdd, ..))), "{f}");
        let calls = insts.iter().filter(|i| matches!(i, Inst::Call(name, ..) if name == "fma")).count();
        assert_eq!(calls, 2, "{f}");
        assert!(!insts.iter().any(|i| matches!(i, Inst::Fma(..))), "{f}");
        let run = |m: &ryvex_ir::Module| interp::run(m, "f", &[], 1000).unwrap().code;
        assert_eq!(run(&g), run(&m));
    }

    /// The `fma` and `fmaf` of the runtime, run in the interpreter, give
    /// what the processor gives (Rust's `mul_add`): on edge values (zeros,
    /// subnormals, the largest numbers, halfway cases, cancellations,
    /// infinities and NaNs) and on numbers of random bits and of random
    /// exponents close together.
    #[test]
    fn runtime_rounds_once() {
        let [fma, fmaf] = runtime();
        verify::function(&fma).unwrap();
        verify::function(&fmaf).unwrap();
        let mut m = ryvex_ir::Module::default();
        m.functions.push(fma);
        m.functions.push(fmaf);
        m.functions.push(
            parse::function(
                "export fn @d(i64, i64, i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  v2:i64 = param 2\n  \
                 v3:f64 = bitcast v0\n  v4:f64 = bitcast v1\n  v5:f64 = bitcast v2\n  v6:f64 = call @fma(v3, v4, v5)\n  \
                 v7:i64 = bitcast v6\n  ret v7\n}",
            )
            .unwrap(),
        );
        m.functions.push(
            parse::function(
                "export fn @s(i32, i32, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  v2:i32 = param 2\n  \
                 v3:f32 = bitcast v0\n  v4:f32 = bitcast v1\n  v5:f32 = bitcast v2\n  v6:f32 = call @fmaf(v3, v4, v5)\n  \
                 v7:i32 = bitcast v6\n  ret v7\n}",
            )
            .unwrap(),
        );
        let double = |a: f64, b: f64, c: f64| {
            let got = interp::run(&m, "d", &[a.to_bits(), b.to_bits(), c.to_bits()], 10_000).unwrap().code as u64;
            let want = a.mul_add(b, c);
            let same = got == want.to_bits() || (want.is_nan() && f64::from_bits(got).is_nan());
            assert!(same, "fma({a:e}, {b:e}, {c:e}) = {want:e}, not {:e}", f64::from_bits(got));
        };
        let float = |a: f32, b: f32, c: f32| {
            let args = [a.to_bits() as u64, b.to_bits() as u64, c.to_bits() as u64];
            let got = interp::run(&m, "s", &args, 10_000).unwrap().code as u32;
            let want = a.mul_add(b, c);
            let same = got == want.to_bits() || (want.is_nan() && f32::from_bits(got).is_nan());
            assert!(same, "fmaf({a:e}, {b:e}, {c:e}) = {want:e}, not {:e}", f32::from_bits(got));
        };
        let edges = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            1.0 + f64::EPSILON,
            1.0 - f64::EPSILON / 2.0,
            0.1,
            -0.3,
            3.0,
            1e308,
            -1e308,
            f64::MAX,
            f64::MIN_POSITIVE,
            f64::MIN_POSITIVE / 3.0,
            5e-324,
            -5e-324,
            1e-160,
            1e-170,
            2f64.powi(-537),
            1.5 * 2f64.powi(-1022),
            1.0 + 2f64.powi(-28),
            4.0 - 2f64.powi(-51),
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];
        for &a in &edges {
            for &b in &edges {
                for &c in &edges {
                    double(a, b, c);
                    float(a as f32, b as f32, c as f32);
                }
            }
        }
        // Halfway cases and cancellations: (1 + 2^-k)(1 - 2^-k) - 1...
        for k in [26, 27, 30, 52, 53] {
            let e = 2f64.powi(-k);
            double(1.0 + e, 1.0 - e, -1.0);
            double(1.0 + e, 1.0 + e, -(1.0 + 2.0 * e));
            double(1.0 + e, 1.0 + e, 2f64.powi(-105));
            double(1.0 + e, 1.0 + e, -2f64.powi(-105));
        }
        // Random bits, and exponents close together.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..3_000 {
            let (x, y, z) = (next(), next(), next());
            if i % 2 == 0 {
                double(f64::from_bits(x), f64::from_bits(y), f64::from_bits(z));
                float(f32::from_bits(x as u32), f32::from_bits(y as u32), f32::from_bits(z as u32));
            } else {
                // Exponents within 64 of 1023 and of each other: the
                // addend meets the product.
                let near = |r: u64, e: u64| f64::from_bits((r & 0x800f_ffff_ffff_ffff) | ((e + (r >> 52) % 64) << 52));
                let (a, b) = (near(x, 990), near(y, 990));
                let c = near(z, 990 + 990 - 1023 + 32);
                double(a, b, c);
                double(a, b, -c);
                float(a as f32 * 1e-30, b as f32 * 1e-30, -(c as f32) * 1e-30);
            }
        }
    }
}
