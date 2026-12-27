//! The roundings of floats to integers ([`UnOp::FFloor`], [`UnOp::FCeil`],
//! [`UnOp::FTrunc`], [`UnOp::FNearest`], [`UnOp::FRound`], [`UnOp::FRint`])
//! that a backend has no instruction for, written with the arithmetic,
//! comparisons and choices of floats that every backend has, exactly (see
//! [`expand`]).

use ryvex_ir::{BinOp, CastOp, FCond, Function, Inst, Type, UnOp, Value, Wrap};

/// The largest float below 0.5, of type `t`.
fn below_half(t: Type) -> f64 {
    if t == Type::F32 { f32::from_bits(0.5f32.to_bits() - 1) as f64 } else { f64::from_bits(0.5f64.to_bits() - 1) }
}

/// The function with each scalar rounding for which `native` is false
/// replaced by what computes it (the values keep their numbers). Vectors
/// must have been made scalars before, those of the roundings the backend
/// does not compute whole. A function without such a rounding is given
/// back as it is.
///
/// `fround` with a native `ftrunc` is `ftrunc (x + copysign(p, x))`, `p`
/// the largest float below 0.5: the sum rounds up to the next integer
/// exactly when the fraction of `|x|` is a half or more (a sum of exactly
/// half an ulp below it rounds to the even one, the integer), and a number
/// of at least `2^52` (`2^23`) stays itself. The sign of `p` is put by its
/// bits, an `and` and an `or` of integers that the backend may compute in
/// the float registers.
///
/// The others are computed on `a = |x|` (a choice of `x` and `-x`):
///
/// - `n`, `a` to an integer next to it: the native `fnearest` if any,
///   otherwise `(a + 2^52) - 2^52` (`2^23` for `f32`), whose sum, between
///   `2^52` and `2^53`, where the floats are the integers, rounds `a` in the
///   rounding mode of the processor, and whose difference is exact. Right
///   for `a < 2^52` only, the others kept;
/// - `t = n > a ? n - 1 : n`, `a` toward zero, whatever that mode is;
/// - for `fround`, `t + 1` when `a - t` (exact) is a half or more; for
///   `fnearest`, when it is more than a half, or a half with an odd `t`,
///   whose half is no integer;
/// - a zero made positive (that of a difference is negative where the
///   processor rounds down);
///
/// then the sign of `x` given back (`-m` for a negative `x`), and for
/// `ffloor` (`fceil`) one taken off (added) when that is above (below)
/// `x`, which only a negative (positive) `x` can be. The result is `x`
/// itself when `a` is not below `2^52` (an integer, an infinity or a NaN)
/// or `x` is a zero, whose sign is kept.
///
/// `frint` is `(x + s) - s`, `s` being `2^52` (`2^23`) of the sign of `x`:
/// the sum, between `2^52` and `2^53` in magnitude, rounds `x` in the mode
/// the processor has when it runs, and the difference is exact; then the
/// sign of `x` put on it by its bits (a result of zero keeps it), and `x`
/// itself when it is not between `-2^52` and `2^52`.
pub fn expand<'a>(f: &'a Function, native: &dyn Fn(UnOp, Type) -> bool) -> std::borrow::Cow<'a, Function> {
    let todo = |f: &Function, v: Value| match f.inst(v) {
        Inst::Unary(op, _) if op.is_rounding() => f.ty(v).is_some_and(|t| t.is_float() && !native(*op, t)),
        _ => false,
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| todo(f, v)) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        for v in insts {
            if todo(&g, v) {
                let Inst::Unary(op, x) = *g.inst(v) else { unreachable!() };
                let t = g.value_type(v);
                let mut e = Emit { f: &mut g, out: &mut out, t };
                let r = e.rounding(op, x, native);
                *g.inst_mut(v) = r;
            }
            out.push(v);
        }
        g.blocks[b].insts = out;
    }
    std::borrow::Cow::Owned(g)
}

struct Emit<'f> {
    f: &'f mut Function,
    out: &'f mut Vec<Value>,
    t: Type,
}

impl Emit<'_> {
    fn add(&mut self, inst: Inst, ty: Type) -> Value {
        let v = self.f.add_inst(inst, Some(ty));
        self.out.push(v);
        v
    }

    fn k(&mut self, x: f64) -> Value {
        self.add(Inst::Fconst(x), self.t)
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.add(Inst::Bin(op, a, b, Wrap::NONE), self.t)
    }

    fn cmp(&mut self, c: FCond, a: Value, b: Value) -> Value {
        self.add(Inst::Fcmp(c, a, b), Type::I8)
    }

    fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        self.add(Inst::Select(c, a, b), self.t)
    }

    /// What computes rounding `op` of `x`: the instructions before the
    /// last appended to `out`, the last given back.
    fn rounding(&mut self, op: UnOp, x: Value, native: &dyn Fn(UnOp, Type) -> bool) -> Inst {
        let t = self.t;
        let it = if t == Type::F32 { Type::I32 } else { Type::I64 };
        let sign = 1u64 << (it.bits() - 1);
        if op == UnOp::FRint {
            let big = if t == Type::F32 { (1u64 << 23) as f64 } else { (1u64 << 52) as f64 };
            let zero = self.k(0.0);
            let neg = self.cmp(FCond::Lt, x, zero);
            let (big, minus) = (self.k(big), self.k(-big));
            let s = self.select(neg, minus, big);
            let sum = self.bin(BinOp::FAdd, x, s);
            let r = self.bin(BinOp::FSub, sum, s);
            let rb = self.add(Inst::Cast(CastOp::Bitcast, r), it);
            let magnitude_mask = self.add(Inst::Iconst(!sign & it.mask()), it);
            let magnitude = self.add(Inst::Bin(BinOp::And, rb, magnitude_mask, Wrap::NONE), it);
            let xb = self.add(Inst::Cast(CastOp::Bitcast, x), it);
            let sign_mask = self.add(Inst::Iconst(sign), it);
            let xs = self.add(Inst::Bin(BinOp::And, xb, sign_mask, Wrap::NONE), it);
            let both = self.add(Inst::Bin(BinOp::Or, magnitude, xs, Wrap::NONE), it);
            let signed = self.add(Inst::Cast(CastOp::Bitcast, both), t);
            let below = self.cmp(FCond::Lt, x, big);
            let above = self.cmp(FCond::Gt, x, minus);
            let ok = self.add(Inst::Bin(BinOp::And, below, above, Wrap::NONE), Type::I8);
            return Inst::Select(ok, signed, x);
        }
        if op == UnOp::FRound && native(UnOp::FTrunc, t) {
            let p = below_half(t);
            let p = if t == Type::F32 { (p as f32).to_bits() as u64 } else { p.to_bits() };
            let bits = self.add(Inst::Cast(CastOp::Bitcast, x), it);
            let mask = self.add(Inst::Iconst(sign), it);
            let s = self.add(Inst::Bin(BinOp::And, bits, mask, Wrap::NONE), it);
            let pk = self.add(Inst::Iconst(p), it);
            let sp = self.add(Inst::Bin(BinOp::Or, s, pk, Wrap::NONE), it);
            let sp = self.add(Inst::Cast(CastOp::Bitcast, sp), t);
            let y = self.bin(BinOp::FAdd, x, sp);
            return Inst::Unary(UnOp::FTrunc, y);
        }
        let big = if t == Type::F32 { (1u64 << 23) as f64 } else { (1u64 << 52) as f64 };
        let zero = self.k(0.0);
        let neg = self.cmp(FCond::Lt, x, zero);
        let minus = self.add(Inst::Unary(UnOp::FNeg, x), t);
        let a = self.select(neg, minus, x);
        let big = self.k(big);
        let n = if native(UnOp::FNearest, t) {
            self.add(Inst::Unary(UnOp::FNearest, a), t)
        } else {
            let s = self.bin(BinOp::FAdd, a, big);
            self.bin(BinOp::FSub, s, big)
        };
        let one = self.k(1.0);
        let m = if op == UnOp::FNearest && native(UnOp::FNearest, t) {
            n
        } else {
            let above = self.cmp(FCond::Gt, n, a);
            let less = self.bin(BinOp::FSub, n, one);
            let tr = self.select(above, less, n);
            if op == UnOp::FRound {
                let frac = self.bin(BinOp::FSub, a, tr);
                let half = self.k(0.5);
                let up = self.cmp(FCond::Ge, frac, half);
                let more = self.bin(BinOp::FAdd, tr, one);
                self.select(up, more, tr)
            } else if op == UnOp::FNearest {
                let frac = self.bin(BinOp::FSub, a, tr);
                let half = self.k(0.5);
                let above = self.cmp(FCond::Gt, frac, half);
                let tie = self.cmp(FCond::Eq, frac, half);
                let h = self.bin(BinOp::FMul, tr, half);
                let s = self.bin(BinOp::FAdd, h, big);
                let near = self.bin(BinOp::FSub, s, big);
                let odd = self.cmp(FCond::Ne, near, h);
                let odd_tie = self.add(Inst::Bin(BinOp::And, tie, odd, Wrap::NONE), Type::I8);
                let up = self.add(Inst::Bin(BinOp::Or, above, odd_tie, Wrap::NONE), Type::I8);
                let more = self.bin(BinOp::FAdd, tr, one);
                self.select(up, more, tr)
            } else {
                tr
            }
        };
        let some = self.cmp(FCond::Ne, m, zero);
        let m = self.select(some, m, zero);
        let minus_m = self.add(Inst::Unary(UnOp::FNeg, m), t);
        let mut s = self.select(neg, minus_m, m);
        if matches!(op, UnOp::FFloor | UnOp::FCeil) {
            let (c, step) = if op == UnOp::FFloor { (FCond::Gt, BinOp::FSub) } else { (FCond::Lt, BinOp::FAdd) };
            let off = self.cmp(c, s, x);
            let moved = self.bin(step, s, one);
            s = self.select(off, moved, s);
        }
        let small = self.cmp(FCond::Lt, a, big);
        let nonzero = self.cmp(FCond::Ne, x, zero);
        let ok = self.add(Inst::Bin(BinOp::And, small, nonzero, Wrap::NONE), Type::I8);
        Inst::Select(ok, s, x)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Module, Term};

    /// A function `(x bits) -> rounding op of x, bits`, of floats of type
    /// `t`.
    fn module(op: UnOp, t: Type) -> Module {
        let it = if t == Type::F32 { Type::I32 } else { Type::I64 };
        let mut f = Function::new("r", vec![it], Some(it));
        let b = f.add_block();
        let p = f.add_inst(Inst::Param(0), Some(it));
        let x = f.add_inst(Inst::Cast(CastOp::Bitcast, p), Some(t));
        let r = f.add_inst(Inst::Unary(op, x), Some(t));
        let rb = f.add_inst(Inst::Cast(CastOp::Bitcast, r), Some(it));
        f.block_mut(b).insts.extend([p, x, r, rb]);
        f.block_mut(b).term = Term::Ret(Some(rb));
        let mut m = Module::default();
        m.functions.push(f);
        m
    }

    fn run(m: &Module, x: u64) -> u64 {
        ryvex_ir::interp::run(m, "r", &[x], 1000).expect("runs").code as u64
    }

    /// Edge values of each type: zeros, halves, the ends of the range
    /// where the floats have fractions, the largest, infinities, NaN.
    fn values(t: Type) -> Vec<u64> {
        let mut out = vec![];
        if t == Type::F32 {
            let mut xs: Vec<f32> = vec![
                0.0,
                0.3,
                0.5,
                0.7,
                1.0,
                1.5,
                2.5,
                3.5,
                0.49999997,
                0.50000006,
                1.4999999,
                2.4999998,
                8388607.5,
                8388608.0,
                8388609.0,
                4194303.5,
                4194304.5,
                16777216.0,
                1e-40,
                1e-45,
                123456.7,
                f32::MAX,
                f32::INFINITY,
                f32::MIN_POSITIVE,
            ];
            xs.extend(xs.clone().into_iter().map(|x| -x));
            out.extend(xs.iter().map(|x| x.to_bits() as u64));
            out.push(f32::NAN.to_bits() as u64);
        } else {
            let mut xs: Vec<f64> = vec![
                0.0,
                0.3,
                0.5,
                0.7,
                1.0,
                1.5,
                2.5,
                3.5,
                0.49999999999999994,
                0.5000000000000001,
                1.4999999999999998,
                2.4999999999999996,
                4503599627370495.5,
                4503599627370496.0,
                4503599627370497.0,
                2251799813685247.5,
                2251799813685248.5,
                9007199254740992.0,
                1e-310,
                5e-324,
                123456789.25,
                f64::MAX,
                f64::INFINITY,
                f64::MIN_POSITIVE,
            ];
            xs.extend(xs.clone().into_iter().map(|x| -x));
            out.extend(xs.iter().map(|x| x.to_bits()));
            out.push(f64::NAN.to_bits());
        }
        out
    }

    fn is_nan(t: Type, bits: u64) -> bool {
        if t == Type::F32 { f32::from_bits(bits as u32).is_nan() } else { f64::from_bits(bits).is_nan() }
    }

    /// Every way of expanding gives, on every edge value, what the
    /// operation itself gives in the interpreter, bit for bit (any NaN for
    /// a NaN).
    #[test]
    fn expansions_are_exact() {
        let natives: [&dyn Fn(UnOp, Type) -> bool; 3] =
            [&|_, _| false, &|op, _| op == UnOp::FNearest, &|op, _| op == UnOp::FTrunc];
        for t in [Type::F32, Type::F64] {
            for op in UnOp::ROUNDINGS {
                let m = module(op, t);
                for (k, native) in natives.iter().enumerate() {
                    let mut e = m.clone();
                    e.functions[0] = expand(&m.functions[0], native).into_owned();
                    ryvex_ir::verify::module(&e).expect("verifies");
                    let expanded = e.functions[0].blocks.iter().flat_map(|b| &b.insts).count();
                    assert!(expanded > 4 || native(op, t), "{op} {t} with natives {k} was not expanded");
                    for x in values(t) {
                        let (want, got) = (run(&m, x), run(&e, x));
                        assert!(
                            want == got || (is_nan(t, want) && is_nan(t, got)),
                            "{op} {t} with natives {k} of {x:#x}: {got:#x}, want {want:#x}"
                        );
                    }
                }
            }
        }
    }
}
