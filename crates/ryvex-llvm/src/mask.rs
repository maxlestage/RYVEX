//! Vectors of `i1` held whole: the result of a comparison of vectors kept
//! whole (see [`crate::vectors`]) is a vector of the IR, a mask, whose lanes
//! are as wide as those compared, all ones where the comparison holds and
//! zeros elsewhere (`vicmp`, `vfcmp`). A choice between two vectors is then
//! `b ^ (mask & (a ^ b))`, a `sext` the mask itself, a `zext` its lowest
//! bits, the logic on masks that on vectors, and "is one set", "are all set"
//! or the integer of the bits a few instructions, where the elements taken
//! apart cost several each.
//!
//! A value of LLVM is still the list of its elements (see
//! [`crate::translate`]): here `i8`s of 0 or 1, computed one by one as those
//! of any vector, and beside each the mask and the lane it is ([`Lane`]).
//! What can use the mask asks whether the elements it is given are those of
//! one, in order ([`Fx::held`]), and leaves the elements unread; what cannot
//! reads them. Both are in the function until its end: then what nothing
//! reads is dropped, the mask or the elements, and the elements still read
//! of a mask that is used are taken from it ([`Fx::settle_masks`]).
//!
//! A mask may hold the opposite of its elements ([`Mask::not`]): what
//! chooses by it takes its operands in the other order, and `not` costs
//! nothing. So `une`, `ult` and the others that hold for a NaN are the
//! opposites of ordered comparisons, exactly.
//!
//! On x86-64 and AArch64 alone: the backends of the others compute vectors
//! lane by lane, where a mask would cost more than the elements. On x86-64
//! without SSE4.2, which has no order of `i64`s, that order is made here of
//! comparisons of their halves.

use crate::Error;
use crate::llvm::{Const, InstKind, Operand, Ty};
use crate::pieces::{Form, Shape, int_of};
use crate::shuffles::Pick;
use crate::translate::Fx;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{Asm, BinOp, CastOp, FCond, ICond, Inst, Lane, Type, UnOp, Value, vector};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// A vector of `i1` held whole.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mask {
    /// A vector of integers: each lane all ones or zeros.
    v: Value,
    /// The elements, one a lane from the first (fewer than the lanes for a
    /// vector of 8 bytes on AArch64).
    n: usize,
    /// Whether an element is 1 where its lane is zeros.
    not: bool,
}

/// The masks of a function.
#[derive(Default)]
pub struct Masks {
    /// The mask and the lane of the elements that have one.
    lanes: HashMap<Value, (Mask, usize)>,
    /// The elements read from their mask when they were made.
    read: HashSet<Value>,
    /// The instructions that are there in case something reads them, by
    /// their numbers: they only compute.
    optional: Vec<Range<usize>>,
    /// The integers of the bits of a vector of `i1`, with its elements.
    words: HashMap<Value, Vec<Value>>,
    /// The vectors that are 1 where a mask is ones, and that mask.
    ones: HashMap<Value, Value>,
    /// The masks of two lanes that take more instructions than the two
    /// comparisons of scalars.
    dear: HashSet<Value>,
}

/// What is put above each lane made twice as wide ([`Fx::spread`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fill {
    /// The lane again.
    Same,
    Zeros,
    /// Its sign in every bit.
    Sign,
}

impl<'m> Fx<'_, 'm> {
    /// Whether vectors of `i1` are held whole for this target.
    pub(crate) fn has_masks(&self) -> bool {
        matches!(self.cx.arch, Arch::X86_64 | Arch::Aarch64)
    }

    /// Runs `make`, whose instructions only compute, for a result that may
    /// have no reader.
    pub(crate) fn in_case<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> T {
        let from = self.f.insts.len();
        let r = make(self);
        let to = self.f.insts.len();
        self.masks.optional.push(from..to);
        r
    }

    /// The mask whose elements these are, all and in order.
    fn held(&self, elems: &[Value]) -> Option<Mask> {
        let &(m, 0) = self.masks.lanes.get(elems.first()?)? else { return None };
        let all = m.n == elems.len() && elems.iter().enumerate().all(|(i, e)| self.masks.lanes.get(e) == Some(&(m, i)));
        all.then_some(m)
    }

    /// The masks whose elements these are, one after the other, each whole.
    fn held_in_turn(&self, elems: &[Value]) -> Option<Vec<Mask>> {
        let mut out = vec![];
        let mut at = 0;
        while at < elems.len() {
            let n = self.masks.lanes.get(&elems[at])?.0.n;
            out.push(self.held(elems.get(at..at + n)?)?);
            at += n;
        }
        Some(out)
    }

    /// Says that the elements are those of masks made before them, one
    /// after the other.
    fn hold(&mut self, masks: &[Mask], elems: Vec<Value>) -> Vec<Value> {
        let lanes = masks.iter().flat_map(|&m| (0..m.n).map(move |i| (m, i)));
        for (&e, lane) in elems.iter().zip(lanes) {
            self.masks.lanes.insert(e, lane);
        }
        elems
    }

    /// The elements of a mask, read from it.
    fn mask_elements(&mut self, m: Mask) -> Vec<Value> {
        let elems: Vec<Value> = self.in_case(|fx| (0..m.n).map(|i| fx.mask_element(m, i)).collect());
        self.masks.read.extend(&elems);
        self.hold(&[m], elems)
    }

    /// The element of a lane: ones and zeros as 1 and 0, or as 0 and 1.
    fn mask_element(&mut self, m: Mask, i: usize) -> Value {
        let lane = self.ty(m.v).lane().expect("a vector").ty();
        let x = self.push(Inst::VExtract(m.v, i as u8), Some(lane));
        let x = self.resize(x, Type::I8);
        self.bin_k(if m.not { BinOp::Add } else { BinOp::And }, x, 1)
    }

    /// The bits of the element all are, when they are one constant.
    pub(crate) fn splatted(&self, elems: &[Value]) -> Option<u64> {
        let first = self.constant_bits(*elems.first()?)?;
        elems.iter().all(|&e| self.constant_bits(e) == Some(first)).then_some(first)
    }

    /// The type of the mask of a vector of this type: integers as wide.
    pub(crate) fn mask_type(vt: Type) -> Type {
        vt.with_lane(vt.lane().expect("a vector").int())
    }

    pub(crate) fn vbin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::VBin(op, a, b), Some(t))
    }

    pub(crate) fn vicmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::VIcmp(c, a, b), Some(t))
    }

    /// A vector of integers with the same bits in every lane.
    pub(crate) fn vsplat(&mut self, vt: Type, bits: u64) -> Value {
        let lane = vt.lane().expect("a vector");
        self.push(vector::constant(lane, (0..vt.lanes()).map(|_| bits)), Some(vt))
    }

    pub(crate) fn vbitcast(&mut self, v: Value, to: Type) -> Value {
        if self.ty(v) == to { v } else { self.push(Inst::Cast(CastOp::Bitcast, v), Some(to)) }
    }

    pub(crate) fn vshuffle(&mut self, a: Value, b: Value, pick: impl Fn(usize) -> usize) -> Value {
        let t = self.ty(a);
        let mut picks = [0u8; 32];
        for (i, p) in picks.iter_mut().enumerate().take(t.lanes() as usize) {
            *p = pick(i) as u8;
        }
        self.push(Inst::VShuffle(a, b, picks), Some(t))
    }

    /// `!v`.
    pub(crate) fn vnot(&mut self, v: Value) -> Value {
        let ones = self.vsplat(self.ty(v), u64::MAX);
        self.vbin(BinOp::Xor, v, ones)
    }

    /// The lanes of `a` where `mask` is ones and those of `b` where it is
    /// zeros, all of one type of integers.
    pub(crate) fn choose(&mut self, mask: Value, a: Value, b: Value) -> Value {
        let is = |fx: &Self, v: Value, bits: u64| {
            let lane = fx.ty(v).lane().expect("a vector");
            matches!(fx.f.inst(v), Inst::VConst(k)
                if (0..fx.ty(v).lanes()).all(|i| vector::lane_bits(k, lane, i) == bits & lane.ty().mask()))
        };
        if is(self, b, 0) {
            return self.vbin(BinOp::And, mask, a);
        }
        if is(self, a, u64::MAX) {
            return self.vbin(BinOp::Or, mask, b);
        }
        if is(self, a, 0) {
            // `b & !mask`.
            let set = self.vbin(BinOp::And, mask, b);
            return self.vbin(BinOp::Xor, b, set);
        }
        let apart = self.vbin(BinOp::Xor, a, b);
        let set = self.vbin(BinOp::And, mask, apart);
        self.vbin(BinOp::Xor, b, set)
    }

    // --- The lanes a mask has ----------------------------------------------------------

    /// The mask of type `vt` of these elements, in its first lanes, and
    /// whether it holds their opposites: of those they are lanes of, made as
    /// wide as those of `vt`, or a constant; `None` when it would have to be
    /// made of scalars.
    fn mask_in(&mut self, vt: Type, elems: &[Value]) -> Option<(Value, bool)> {
        if let Some(m) = self.held(elems).filter(|m| self.ty(m.v) == vt) {
            return Some((m.v, m.not));
        }
        let lane = vt.lane()?;
        if self.constants(elems) {
            let bits: Vec<u64> =
                elems.iter().map(|&e| if self.constant_bits(e) == Some(0) { 0 } else { u64::MAX }).collect();
            return Some((self.push(vector::constant(lane, bits), Some(vt)), false));
        }
        if vt.is_wide() {
            if elems.len() != vt.lanes() as usize {
                return None;
            }
            let (lo, hi) = elems.split_at(elems.len() / 2);
            let (lo, hi) = (self.mask_in(vt.half(), lo)?, self.mask_in(vt.half(), hi)?);
            let ((lo, not), hi) = (lo, self.alike(hi, lo.1));
            return Some((self.push(Inst::VConcat(lo, hi), Some(vt)), not));
        }
        let places: Option<Vec<(Mask, usize)>> = elems.iter().map(|e| self.masks.lanes.get(e).copied()).collect();
        let places = places?;
        let bytes = |fx: &Self, m: Mask| fx.ty(m.v).lane().map_or(0, Lane::bytes);
        let w = bytes(self, places[0].0);
        if places.iter().any(|&(m, _)| bytes(self, m) > lane.bytes()) {
            // Those of lanes twice as wide, packed.
            let wide = Type::Vector([Lane::I16, Lane::I32, Lane::I64][lane.bytes().trailing_zeros() as usize]);
            let mut parts = elems.chunks(wide.lanes() as usize);
            let (lo, not) = self.mask_in(wide, parts.next()?)?;
            let hi = match parts.next() {
                Some(hi) => {
                    let hi = self.mask_in(wide, hi)?;
                    self.alike(hi, not)
                }
                None => lo,
            };
            return Some((self.narrowed(lo, hi, vt), not));
        }
        if places.iter().any(|&(m, _)| bytes(self, m) != w) {
            return None;
        }
        let (mut v, mut at, not) = self.mask_lanes(&places)?;
        while self.ty(v) != vt {
            (v, at) = self.spread(v, at, Fill::Same);
        }
        Some((self.lanes_from(v, at, elems.len()), not))
    }

    /// The lanes of masks as those of one vector of 16 bytes, from one of
    /// its lanes on: of one mask, or picked from two.
    fn mask_lanes(&mut self, places: &[(Mask, usize)]) -> Option<(Value, usize, bool)> {
        let n = self.ty(places[0].0.v).lane()?.count() as usize;
        // The halves of masks of 32 bytes apart.
        let of = |(m, k): (Mask, usize)| ((m, k / n), k % n);
        let (first, at) = of(places[0]);
        let half = |fx: &mut Self, (m, k): (Mask, usize)| {
            let t = fx.ty(m.v);
            if t.is_wide() { fx.push(Inst::VHalf(m.v, k as u8), Some(t.half())) } else { m.v }
        };
        let aligned = at.is_multiple_of(places.len());
        if aligned && places.iter().enumerate().all(|(i, &p)| of(p) == (first, at + i)) {
            return Some((half(self, first), at, first.0.not));
        }
        let second = places.iter().map(|&p| of(p).0).find(|&s| s != first).unwrap_or(first);
        let picks: Option<Vec<Pick>> = places
            .iter()
            .map(|&p| match of(p) {
                (s, k) if s == first => Some(Pick::Lane(k)),
                (s, k) if s == second => Some(Pick::Lane(n + k)),
                _ => None,
            })
            .collect();
        let mut picks = picks?;
        picks.resize(n, Pick::Any);
        let s = self.arranged(self.ty(places[0].0.v).lane()?, &picks, first == second)?;
        let (a, b) = (half(self, first), half(self, second));
        let b = if first == second { a } else { self.alike((b, second.0.not), first.0.not) };
        Some((self.shuffled(a, b, s), 0, first.0.not))
    }

    /// A mask as one that holds opposites or does not.
    fn alike(&mut self, (v, not): (Value, bool), wanted: bool) -> Value {
        if not == wanted { v } else { self.vnot(v) }
    }

    /// Half the lanes of `v`, a vector of 16 bytes, those with the lane
    /// `at`, each in a lane twice as wide, and where that lane is then.
    pub(crate) fn spread(&mut self, v: Value, at: usize, fill: Fill) -> (Value, usize) {
        let t = self.ty(v);
        let n = t.lanes() as usize;
        let from = if at >= n / 2 { n / 2 } else { 0 };
        let above = match fill {
            Fill::Same => v,
            Fill::Zeros => self.vsplat(t, 0),
            Fill::Sign => {
                let zeros = self.vsplat(t, 0);
                self.vicmp(ICond::Slt, v, zeros)
            }
        };
        let r = self.vshuffle(v, above, |i| from + i / 2 + if i % 2 == 0 { 0 } else { n });
        let lane = match t.lane() {
            Some(Lane::I8) => Lane::I16,
            Some(Lane::I16) => Lane::I32,
            _ => Lane::I64,
        };
        (self.vbitcast(r, Type::Vector(lane)), at - from)
    }

    /// The type of a mask and the number of its elements to compute by, on
    /// vectors of `i1` that are lanes of masks or constants: that of the
    /// one with the most elements.
    fn grain(&self, lists: &[&[Value]]) -> Option<(Type, usize)> {
        let len = lists[0].len();
        let mut found: Option<Mask> = None;
        for l in lists {
            if l.len() != len || self.constants(l) {
                if l.len() != len {
                    return None;
                }
                continue;
            }
            let (m, _) = *self.masks.lanes.get(&l[0])?;
            if found.is_none_or(|f| m.n > f.n) {
                found = Some(m);
            }
        }
        let m = found?;
        if len.is_multiple_of(m.n) { Some((self.ty(m.v), m.n)) } else { Self::sixteenth(len).map(|vt| (vt, len)) }
    }

    /// The type of the masks of 16 bytes of `n` elements.
    fn sixteenth(n: usize) -> Option<Type> {
        let lane = [Lane::I8, Lane::I16, Lane::I32, Lane::I64].into_iter().find(|l| l.count() as usize == n)?;
        Some(Type::Vector(lane))
    }

    /// The lanes of two masks one after the other in lanes half as wide.
    fn narrowed(&mut self, lo: Value, hi: Value, vt: Type) -> Value {
        if self.cx.arch == Arch::X86_64 && vt.lane().is_some_and(|l| l.bytes() < 4) {
            let asm = Asm::packed(self.ty(lo), lo, hi, false, self.has_avx());
            return self.push(Inst::Asm(Box::new(asm)), Some(vt));
        }
        let (lo, hi) = (self.vbitcast(lo, vt), self.vbitcast(hi, vt));
        self.vshuffle(lo, hi, |i| 2 * i)
    }

    /// Whether the function is for processors with the encodings of VEX.
    fn has_avx(&self) -> bool {
        cpu::current().has(Features::AVX)
    }

    // --- Comparisons -------------------------------------------------------------------

    /// The comparison of two vectors of integers as a mask, when they are
    /// held whole, one a piece: `None` for the others.
    pub(crate) fn vector_icmp(&mut self, c: ICond, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Mask>> {
        let s = self.shape(ty).filter(|&s| self.fits(s, &[a, b]))?;
        s.pieces().map(|r| self.piece_icmp(c, s, &a[r.clone()], &b[r])).collect()
    }

    fn piece_icmp(&mut self, c: ICond, s: Shape, a: &[Value], b: &[Value]) -> Option<Mask> {
        let (x, y, n) = self.compared(s, a, b)?;
        let vt = self.ty(x);
        let lane = vt.lane()?;
        let x86 = self.cx.arch == Arch::X86_64;
        // Which are written as the opposite of another: those the
        // processor has not, and `x > -1`, which asks for the sign.
        let (c, not, y) = match c {
            ICond::Ne => (ICond::Eq, true, y),
            ICond::Sgt if self.splatted(b) == Some(lane.ty().mask()) => (ICond::Slt, true, self.vsplat(vt, 0)),
            ICond::Sge if x86 => (ICond::Slt, true, y),
            ICond::Sle if x86 => (ICond::Sgt, true, y),
            ICond::Uge if x86 && lane == Lane::I64 => (ICond::Ult, true, y),
            ICond::Ule if x86 && lane == Lane::I64 => (ICond::Ugt, true, y),
            c => (c, false, y),
        };
        let v = if c == ICond::Eq { self.vicmp(c, x, y) } else { self.ordered(c, x, y) };
        let sign = matches!(self.splatted(b), Some(0 | u64::MAX));
        let plain = c == ICond::Slt || c == ICond::Sgt;
        if x86 && n == 2 && c != ICond::Eq && !(plain && (sign || cpu::current().has(Features::SSE4_2))) {
            self.masks.dear.insert(v);
        }
        Some(Mask { v, n, not })
    }

    /// `x < y` or another order of integers, as a mask.
    pub(crate) fn ordered(&mut self, c: ICond, x: Value, y: Value) -> Value {
        if self.ty(x).lane().is_some_and(|l| self.orders(l)) {
            self.vicmp(c, x, y)
        } else {
            self.order_by_halves(c, x, y)
        }
    }

    /// Whether the processor has an instruction for the order of integers.
    pub(crate) fn orders(&self, lane: Lane) -> bool {
        lane != Lane::I64 || self.cx.arch != Arch::X86_64 || cpu::current().has(Features::SSE4_2)
    }

    /// Two operands of a comparison, or a piece of each, as vectors, when
    /// one of them is held whole, and the number of their elements.
    fn compared(&mut self, s: Shape, a: &[Value], b: &[Value]) -> Option<(Value, Value, usize)> {
        if !self.has_masks() {
            return None;
        }
        let found = |e: &[Value]| matches!(self.form(s.vt, e), Form::Whole | Form::Shuffled);
        if a.len() != s.n || b.len() != s.n || s.plain && !found(a) && !found(b) {
            return None;
        }
        Some((self.pack_clean(s.vt, a), self.pack_clean(s.vt, b), s.n))
    }

    /// `x < y` or `x > y` of vectors of `i64`, without an instruction for
    /// it: by the high halves, or by the low ones, without sign, where the
    /// high ones are equal.
    fn order_by_halves(&mut self, c: ICond, x: Value, y: Value) -> Value {
        let t = self.ty(x);
        let halves = t.with_lane(Lane::I32);
        let (signed, x, y) = match c {
            ICond::Slt => (true, y, x),
            ICond::Ult => (false, y, x),
            c => (c == ICond::Sgt, x, y),
        };
        let zeros = |fx: &Self, v: Value| matches!(fx.f.inst(v), Inst::VConst(k) if k.iter().all(|&b| b == 0));
        let (low, high) = (|i: usize| i & !1, |i: usize| i | 1);
        // `0 > y`: its sign.
        if signed && zeros(self, x) {
            let y = self.vbitcast(y, halves);
            let k = self.iconst(Type::I32, 31);
            let signs = self.vbin(BinOp::AShr, y, k);
            let r = self.vshuffle(signs, signs, high);
            return self.vbitcast(r, t);
        }
        // The halves compared with their sign: that of those without one
        // flipped.
        let flip = (1u64 << 31) | if signed { 0 } else { 1 << 63 };
        let flips = self.vsplat(t, flip);
        let flips = self.vbitcast(flips, halves);
        let [x, y] = [x, y].map(|v| {
            let v = self.vbitcast(v, halves);
            self.vbin(BinOp::Xor, v, flips)
        });
        let above = self.vicmp(ICond::Sgt, x, y);
        let equal = self.vicmp(ICond::Eq, x, y);
        let by_low = self.vshuffle(above, above, low);
        let by_high = self.vshuffle(above, above, high);
        let equal = self.vshuffle(equal, equal, high);
        let by_low = self.vbin(BinOp::And, equal, by_low);
        let r = self.vbin(BinOp::Or, by_high, by_low);
        self.vbitcast(r, t)
    }

    /// The comparison of two vectors of floats as a mask, when they are held
    /// whole.
    pub(crate) fn vector_fcmp(&mut self, cond: &str, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Mask>> {
        if matches!(cond, "true" | "false") {
            return None;
        }
        let s = self.shape(ty).filter(|&s| self.fits(s, &[a, b]))?;
        s.pieces().map(|r| self.piece_fcmp(cond, s, &a[r.clone()], &b[r])).collect()
    }

    fn piece_fcmp(&mut self, cond: &str, s: Shape, a: &[Value], b: &[Value]) -> Option<Mask> {
        let (x, y, n) = self.compared(s, a, b)?;
        let vt = self.ty(x);
        if !vt.lane()?.is_float() {
            return None;
        }
        let compare = |fx: &mut Self, c, x: Value, y: Value| fx.push(Inst::VFcmp(c, x, y), Some(Self::mask_type(vt)));
        let (v, not) = match cond {
            "oeq" => (compare(self, FCond::Eq, x, y), false),
            "une" => (compare(self, FCond::Eq, x, y), true),
            "ogt" => (compare(self, FCond::Gt, x, y), false),
            "oge" => (compare(self, FCond::Ge, x, y), false),
            "olt" => (compare(self, FCond::Lt, x, y), false),
            "ole" => (compare(self, FCond::Le, x, y), false),
            // Those that hold when an operand is a NaN.
            "ugt" => (compare(self, FCond::Le, x, y), true),
            "uge" => (compare(self, FCond::Lt, x, y), true),
            "ult" => (compare(self, FCond::Ge, x, y), true),
            "ule" => (compare(self, FCond::Gt, x, y), true),
            "one" | "ueq" => {
                let (l, g) = (compare(self, FCond::Lt, x, y), compare(self, FCond::Gt, x, y));
                (self.vbin(BinOp::Or, l, g), cond == "ueq")
            }
            "ord" | "uno" => {
                // A constant without a NaN asks nothing.
                let number =
                    |fx: &Self, e: &[Value]| e.iter().all(|&e| matches!(*fx.f.inst(e), Inst::Fconst(x) if !x.is_nan()));
                let mut asked: Vec<Value> = vec![];
                for (v, e) in [(x, a), (y, b)] {
                    if !number(self, e) && !asked.contains(&v) {
                        asked.push(v);
                    }
                }
                let mut each =
                    asked.into_iter().map(|v| compare(self, FCond::Eq, v, v)).collect::<Vec<_>>().into_iter();
                let first = each.next()?;
                (each.fold(first, |m, v| self.vbin(BinOp::And, m, v)), cond == "uno")
            }
            _ => return None,
        };
        Some(Mask { v, n, not })
    }

    /// The elements of a comparison, computed one by one by `elements` in
    /// case something reads them, and its masks.
    pub(crate) fn with_mask(
        &mut self,
        masks: Option<Vec<Mask>>,
        elements: impl FnOnce(&mut Self) -> Result<Vec<Value>, Error>,
    ) -> Result<Vec<Value>, Error> {
        let Some(masks) = masks else { return elements(self) };
        let elems = self.in_case(elements)?;
        Ok(if elems.len() == masks.iter().map(|m| m.n).sum() { self.hold(&masks, elems) } else { elems })
    }

    // --- What uses a mask --------------------------------------------------------------

    /// `and`, `or` and `xor` of vectors of `i1` held whole (one of them may
    /// be a constant).
    pub(crate) fn mask_bin(&mut self, op: &str, a: &[Value], b: &[Value]) -> Option<Vec<Mask>> {
        // `not`.
        for (x, y) in [(a, b), (b, a)] {
            if op == "xor"
                && let (Some(1), Some(masks)) = (self.splatted(y), self.held_in_turn(x))
            {
                return Some(Self::opposites(masks));
            }
        }
        self.mask_logic(op, a, b, false)
    }

    fn opposites(masks: Vec<Mask>) -> Vec<Mask> {
        masks.into_iter().map(|m| Mask { not: !m.not, ..m }).collect()
    }

    /// [`Fx::mask_bin`], of `a` and of the opposite of `b` for `flip`.
    fn mask_logic(&mut self, op: &str, a: &[Value], b: &[Value], flip: bool) -> Option<Vec<Mask>> {
        if !matches!(op, "and" | "or" | "xor") || self.masks.lanes.is_empty() {
            return None;
        }
        let (vt, n) = self.grain(&[a, b])?;
        a.chunks(n).zip(b.chunks(n)).map(|(a, b)| self.piece_logic(op, vt, a, b, flip)).collect()
    }

    fn piece_logic(&mut self, op: &str, vt: Type, a: &[Value], b: &[Value], flip: bool) -> Option<Mask> {
        let ((x, nx), (y, ny)) = (self.mask_in(vt, a)?, self.mask_in(vt, b)?);
        let ny = ny != flip;
        // `x & !y`.
        let but = |fx: &mut Self, x: Value, y: Value| {
            let both = fx.vbin(BinOp::And, x, y);
            fx.vbin(BinOp::Xor, x, both)
        };
        let (v, not) = match (op, nx, ny) {
            ("xor", ..) => (self.vbin(BinOp::Xor, x, y), nx != ny),
            ("and", false, false) | ("or", true, true) => (self.vbin(BinOp::And, x, y), nx),
            ("or", false, false) | ("and", true, true) => (self.vbin(BinOp::Or, x, y), nx),
            ("and", false, true) => (but(self, x, y), false),
            ("and", ..) => (but(self, y, x), false),
            // `x | !y` is `!(y & !x)`.
            (_, false, _) => (but(self, y, x), true),
            _ => (but(self, x, y), true),
        };
        if self.masks.dear.contains(&x) || self.masks.dear.contains(&y) {
            self.masks.dear.insert(v);
        }
        Some(Mask { v, n: a.len(), not })
    }

    /// A choice, lane by lane, between two vectors held whole.
    pub(crate) fn vector_select(&mut self, c: &[Value], ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        if a.len() != c.len() || b.len() != c.len() || !self.has_masks() || self.constants(c) {
            return None;
        }
        let s = self.shape(ty)?;
        if s.n * s.count != c.len() || self.masks.lanes.is_empty() {
            return None;
        }
        let forms: Vec<Form> = s.pieces().flat_map(|r| [&a[r.clone()], &b[r]]).map(|e| self.form(s.vt, e)).collect();
        let any = forms.iter().any(|f| matches!(f, Form::Whole | Form::Shuffled));
        let none = forms.contains(&Form::Scalars);
        if !any && forms.iter().any(|&f| f != Form::Constant) || !s.plain && none {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            out.extend(self.piece_select(s, &c[r.clone()], &a[r.clone()], &b[r])?);
        }
        Some(out)
    }

    fn piece_select(&mut self, s: Shape, c: &[Value], a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let (vt, n) = (s.vt, s.n);
        let it = Self::mask_type(vt);
        let (m, not) = self.mask_in(it, c)?;
        let (a, b) = if not { (b, a) } else { (a, b) };
        let (x, y) = (self.pack_clean(vt, a), self.pack_clean(vt, b));
        if x == y {
            return Some(self.unpack_n(x, n));
        }
        // The bits of floats: a constant of them as one of integers.
        let [x, y] = [x, y].map(|v| match *self.f.inst(v) {
            Inst::VConst(k) => self.push(Inst::VConst(k), Some(it)),
            _ => self.vbitcast(v, it),
        });
        let r = self.choose(m, x, y);
        let r = self.vbitcast(r, vt);
        self.stays_clean(r, n);
        Some(self.unpack_n(r, n))
    }

    /// A choice, element by element, between two vectors of `i1`.
    pub(crate) fn mask_select(&mut self, c: &[Value], ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Mask>> {
        if a.len() != c.len() || b.len() != c.len() || !self.vector_of_flags(ty) {
            return None;
        }
        // `c && b`, `c || b` and their opposites, as LLVM writes them for a
        // `b` that may be poison.
        match (self.splatted(a), self.splatted(b)) {
            (_, Some(0)) => return self.mask_bin("and", c, a),
            (Some(1), _) => return self.mask_bin("or", c, b),
            // `!c && b` is `!(c || !b)`, `!c || a` is `!(c && !a)`.
            (Some(0), _) => return self.mask_logic("or", c, b, true).map(Self::opposites),
            (_, Some(1)) => return self.mask_logic("and", c, a, true).map(Self::opposites),
            _ => {}
        }
        let (vt, n) = self.grain(&[c, a, b])?;
        let mut out = vec![];
        for i in (0..c.len()).step_by(n) {
            let [(m, not), (x, nx), y] =
                [c, a, b].map(|e| self.mask_in(vt, &e[i..i + n])).into_iter().collect::<Option<Vec<_>>>()?[..]
            else {
                return None;
            };
            let y = self.alike(y, nx);
            let v = if not { self.choose(m, y, x) } else { self.choose(m, x, y) };
            out.push(Mask { v, n, not: nx });
        }
        Some(out)
    }

    /// A choice between two vectors held whole by one condition, or between
    /// two masks.
    pub(crate) fn whole_select(&mut self, c: Value, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        if !self.has_masks() || a.len() != b.len() || a == b || a.len() < 2 {
            return None;
        }
        if self.vector_of_flags(ty) {
            let (vt, n) = self.grain(&[a, b])?;
            let mut masks = vec![];
            for (x, y) in a.chunks(n).zip(b.chunks(n)) {
                let ((x, not), y) = (self.mask_in(vt, x)?, self.mask_in(vt, y)?);
                let y = self.alike(y, not);
                masks.push(Mask { v: self.push(Inst::Select(c, x, y), Some(vt)), n, not });
            }
            let elems = self.in_case(|fx| a.iter().zip(b).map(|(&p, &q)| fx.select(c, p, q)).collect());
            return Some(self.hold(&masks, elems));
        }
        let s = self.shape(ty).filter(|&s| a.len() == s.n * s.count && self.found(s, &[a, b]))?;
        let mut out = vec![];
        for r in s.pieces() {
            let (x, y) = (self.pack_clean(s.vt, &a[r.clone()]), self.pack_clean(s.vt, &b[r]));
            let r = self.push(Inst::Select(c, x, y), Some(s.vt));
            self.stays_clean(r, s.n);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// A conversion from or to a vector of `i1` held whole.
    pub(crate) fn mask_convert(&mut self, op: &str, from: &Ty, v: &[Value], to: &Ty) -> Option<Vec<Value>> {
        if !self.has_masks() {
            return None;
        }
        if op == "trunc" {
            // The lowest bit of each lane.
            let s = self.shape(from)?;
            if !self.vector_of_flags(to) || v.len() != s.n * s.count || !self.found(s, &[v]) {
                return None;
            }
            let mut masks = vec![];
            for r in s.pieces() {
                let x = self.pack(s.vt, &v[r]);
                let one = self.vsplat(s.vt, 1);
                let x = self.vbin(BinOp::And, x, one);
                let zero = self.vsplat(s.vt, 0);
                masks.push(Mask { v: self.vicmp(ICond::Eq, x, zero), n: s.n, not: true });
            }
            let elems = self.in_case(|fx| {
                v.iter()
                    .map(|&e| {
                        let e = fx.resize(e, Type::I8);
                        fx.bin_k(BinOp::And, e, 1)
                    })
                    .collect()
            });
            return Some(self.hold(&masks, elems));
        }
        if !self.vector_of_flags(from) {
            return None;
        }
        if op == "bitcast" {
            let Ok(&Ty::Int(bits)) = self.lay().resolve(to) else { return None };
            if bits as usize != v.len() || bits > 64 || bits > 32 && !self.masks.lanes.contains_key(&v[0]) {
                return None;
            }
            let t = self.leaves(to).ok()?[0].ty;
            let r = self.in_case(|fx| {
                let r = fx.word_of(v)?;
                Some(fx.resize(r, t))
            })?;
            self.masks.words.insert(r, v.to_vec());
            return Some(vec![r]);
        }
        let s = self.shape(to)?;
        if s.n * s.count != v.len() || self.constants(v) || self.masks.lanes.is_empty() {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            out.extend(self.piece_convert(op, s, &v[r])?);
        }
        Some(out)
    }

    /// The elements of a mask as numbers.
    fn piece_convert(&mut self, op: &str, s: Shape, v: &[Value]) -> Option<Vec<Value>> {
        let (vt, n) = (s.vt, s.n);
        let lane = vt.lane()?;
        let it = Self::mask_type(vt);
        let set = match (op, lane) {
            ("sext", _) => u64::MAX,
            ("zext", _) => 1,
            ("uitofp", Lane::F32) => u64::from(1f32.to_bits()),
            ("uitofp", _) => 1f64.to_bits(),
            ("sitofp", Lane::F32) => u64::from((-1f32).to_bits()),
            ("sitofp", _) => (-1f64).to_bits(),
            _ => return None,
        };
        let (m, not) = self.mask_in(it, v)?;
        let r = match (op, not) {
            ("sext", false) => m,
            ("sext", true) => self.vnot(m),
            // -1 and 0 made 0 and 1.
            ("zext", true) => {
                let one = self.vsplat(it, 1);
                self.vbin(BinOp::Add, m, one)
            }
            _ => {
                let from = self.f.insts.len();
                let k = self.vsplat(it, set);
                let r = self.vbin(BinOp::And, m, k);
                let r = if not { self.vbin(BinOp::Xor, r, k) } else { r };
                let to = self.f.insts.len();
                self.masks.optional.push(from..to);
                if op == "zext" {
                    self.masks.ones.insert(r, m);
                }
                r
            }
        };
        let r = self.vbitcast(r, vt);
        Some(self.unpack_n(r, n))
    }

    /// The mask that a vector of 0 and 1 is a `zext` of: what adds the one
    /// may take the other away, without the instruction between.
    pub(crate) fn extended_mask(&self, v: Value) -> Option<Value> {
        self.masks.ones.get(&v).copied()
    }

    pub(crate) fn vector_of_flags(&self, ty: &Ty) -> bool {
        matches!(self.lay().resolve(ty), Ok(Ty::Vector(_, e)) if matches!(self.lay().resolve(e), Ok(Ty::Int(1))))
    }

    // --- Operations made of a comparison and a choice ----------------------------------

    /// An operation of LLVM on two vectors of integers held whole that is a
    /// comparison and a choice: the least and the greatest, the sums and
    /// differences that saturate.
    pub(crate) fn vector_compared(&mut self, op: &str, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty).filter(|&s| self.fits(s, &[a, b]))?;
        let mut out = vec![];
        for r in s.pieces() {
            out.extend(self.piece_compared(op, s, &a[r.clone()], &b[r])?);
        }
        Some(out)
    }

    fn piece_compared(&mut self, op: &str, s: Shape, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let (x, y, n) = self.compared(s, a, b)?;
        let vt = self.ty(x);
        let lane = vt.lane()?;
        if lane.is_float() {
            return None;
        }
        let r = match op {
            "smax" | "smin" | "umax" | "umin" => self.extreme(op, x, y),
            // The greatest of both, less `y`.
            "usub" => {
                let m = self.extreme("umax", x, y);
                self.vbin(BinOp::Sub, m, y)
            }
            // At most what is left above `x`, added to it.
            "uadd" if self.cx.arch == Arch::X86_64 => {
                let left = self.vnot(x);
                let y = self.extreme("umin", y, left);
                self.vbin(BinOp::Add, x, y)
            }
            "uadd" => {
                let sum = self.vbin(BinOp::Add, x, y);
                let over = self.ordered(ICond::Ult, sum, x);
                self.vbin(BinOp::Or, sum, over)
            }
            "sadd" | "ssub" => {
                let r = self.vbin(if op == "sadd" { BinOp::Add } else { BinOp::Sub }, x, y);
                // The sign of what overflowed is not that of `x`, where both
                // operands have one sign (they differ, for a difference).
                let other = if op == "sadd" { r } else { x };
                let (p, q) = (self.vbin(BinOp::Xor, x, r), self.vbin(BinOp::Xor, y, other));
                let both = self.vbin(BinOp::And, p, q);
                let zero = self.vsplat(vt, 0);
                let over = self.ordered(ICond::Slt, both, zero);
                // The greatest number for an `x` of its side, or the least.
                let negative = self.ordered(ICond::Slt, x, zero);
                let most = self.vsplat(vt, lane.ty().mask() >> 1);
                let bound = self.vbin(BinOp::Xor, negative, most);
                self.choose(over, bound, r)
            }
            _ => return None,
        };
        Some(self.unpack_n(r, n))
    }

    /// The magnitude of the integers of a vector held whole: `(x ^ s) - s`,
    /// for `s` the sign in every bit.
    pub(crate) fn vector_abs(&mut self, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty).filter(|_| self.has_masks())?;
        if s.vt.lane()?.is_float() || a.len() != s.n * s.count || !self.found(s, &[a]) {
            return None;
        }
        let mut out = vec![];
        for r in s.pieces() {
            let x = self.pack(s.vt, &a[r]);
            let zero = self.vsplat(s.vt, 0);
            let sign = self.ordered(ICond::Slt, x, zero);
            let r = self.vbin(BinOp::Xor, x, sign);
            let r = self.vbin(BinOp::Sub, r, sign);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// The magnitude of the floats of a vector held whole: their signs
    /// cleared.
    pub(crate) fn vector_fabs(&mut self, ty: &Ty, a: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty).filter(|_| self.has_masks())?;
        if a.len() != s.n * s.count || !self.found(s, &[a]) {
            return None;
        }
        let it = Self::mask_type(s.vt);
        let mut out = vec![];
        for r in s.pieces() {
            let x = self.pack_clean(s.vt, &a[r]);
            let x = self.vbitcast(x, it);
            let rest = self.vsplat(it, it.lane()?.ty().mask() >> 1);
            let r = self.vbin(BinOp::And, x, rest);
            let r = self.vbitcast(r, s.vt);
            self.stays_clean(r, s.n);
            out.extend(self.unpack_n(r, s.n));
        }
        Some(out)
    }

    /// `llvm.maxnum` (`max`) or `llvm.minnum` of vectors held whole, as
    /// [`Fx::minmax`] computes them: `y` where it is the one, or where `x` is
    /// a NaN.
    pub(crate) fn vector_minmax(&mut self, max: bool, ty: &Ty, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let s = self.shape(ty).filter(|&s| self.fits(s, &[a, b]))?;
        let mut out = vec![];
        for r in s.pieces() {
            out.extend(self.piece_minmax(max, s, &a[r.clone()], &b[r])?);
        }
        Some(out)
    }

    fn piece_minmax(&mut self, max: bool, s: Shape, a: &[Value], b: &[Value]) -> Option<Vec<Value>> {
        let (x, y, n) = self.compared(s, a, b)?;
        let vt = self.ty(x);
        if !vt.lane()?.is_float() {
            return None;
        }
        let it = Self::mask_type(vt);
        let beyond = self.push(Inst::VFcmp(if max { FCond::Gt } else { FCond::Lt }, y, x), Some(it));
        let nan = self.push(Inst::VFcmp(FCond::Ne, x, x), Some(it));
        let m = self.vbin(BinOp::Or, beyond, nan);
        let (x, y) = (self.vbitcast(x, it), self.vbitcast(y, it));
        let r = self.choose(m, y, x);
        let r = self.vbitcast(r, vt);
        self.stays_clean(r, n);
        Some(self.unpack_n(r, n))
    }

    // --- A mask as an integer ----------------------------------------------------------

    /// The bits of a mask in an integer of 32 or 64 bits, the first element
    /// in the lowest, zeros above.
    fn mask_word(&mut self, m: Mask) -> Value {
        let word = if self.cx.arch == Arch::X86_64 { self.x86_word(m.v) } else { self.arm_word(m) };
        let all = (1u64 << m.n) - 1;
        // The lanes above those of a narrow vector hold anything.
        let word = if m.n < self.ty(m.v).lanes() as usize { self.bin_k(BinOp::And, word, all) } else { word };
        if m.not { self.bin_k(BinOp::Xor, word, all) } else { word }
    }

    /// The bits of a vector of `i1` in an integer, when its elements are
    /// lanes of masks: of 32 bits, or 64 past 32 elements.
    fn word_of(&mut self, elems: &[Value]) -> Option<Value> {
        let n = elems.len();
        if let Some(m) = self.held(elems) {
            return (!self.masks.dear.contains(&m.v)).then(|| self.mask_word(m));
        }
        if self.constants(elems)
            || elems.iter().any(|e| self.masks.lanes.get(e).is_none_or(|l| self.masks.dear.contains(&l.0.v)))
        {
            return None;
        }
        if n > 16 {
            if !n.is_power_of_two() {
                return None;
            }
            let (lo, hi) = elems.split_at(n / 2);
            let (lo, hi) = (self.word_of(lo)?, self.word_of(hi)?);
            let t = if n > 32 { Type::I64 } else { Type::I32 };
            let (lo, hi) = (self.resize(lo, t), self.resize(hi, t));
            let hi = self.bin_k(BinOp::Shl, hi, n as u64 / 2);
            return Some(self.bin(BinOp::Or, lo, hi));
        }
        let vt = Self::sixteenth(n)?;
        let (v, not) = self.mask_in(vt, elems)?;
        Some(self.mask_word(Mask { v, n, not }))
    }

    /// The signs of the lanes ([`Asm::signs`]) of a vector.
    fn signs_of(&mut self, v: Value) -> Value {
        // `x < 0`: the signs are those of `x`.
        let v = match *self.f.inst(v) {
            Inst::VIcmp(ICond::Slt, x, zero)
                if self.ty(v).lane() != Some(Lane::I16)
                    && matches!(self.f.inst(zero), Inst::VConst(k) if k.iter().all(|&b| b == 0)) =>
            {
                x
            }
            _ => v,
        };
        let asm = Asm::signs(self.ty(v), v, self.has_avx());
        self.push(Inst::Asm(Box::new(asm)), Some(Type::I32))
    }

    /// Whether the processor takes the signs of a vector of this type in
    /// one instruction.
    fn has_signs(&self, t: Type) -> bool {
        let bytes = t.lane().is_some_and(|l| l.bytes() < 4);
        !t.is_wide() || cpu::current().has(if bytes { Features::AVX2 } else { Features::AVX })
    }

    pub(crate) fn mask_halves(&mut self, v: Value) -> [Value; 2] {
        let t = self.ty(v).half();
        [0, 1].map(|k| self.push(Inst::VHalf(v, k), Some(t)))
    }

    fn x86_word(&mut self, v: Value) -> Value {
        let t = self.ty(v);
        let lane = t.lane().expect("a vector");
        if lane == Lane::I16 {
            let to = Type::Vector(Lane::I8);
            if t.is_wide() {
                let [lo, hi] = self.mask_halves(v);
                let v = self.narrowed(lo, hi, to);
                return self.signs_of(v);
            }
            let v = self.narrowed(v, v, to);
            let r = self.signs_of(v);
            return self.bin_k(BinOp::And, r, 0xff);
        }
        if self.has_signs(t) {
            return self.signs_of(v);
        }
        let halves = self.mask_halves(v);
        let [lo, hi] = halves.map(|v| self.signs_of(v));
        let hi = self.bin_k(BinOp::Shl, hi, t.lanes() as u64 / 2);
        self.bin(BinOp::Or, lo, hi)
    }

    /// The two doublewords of a vector of 16 bytes.
    fn doublewords(&mut self, v: Value) -> [Value; 2] {
        let v = self.vbitcast(v, Type::Vector(Lane::I64));
        [0, 1].map(|k| self.push(Inst::VExtract(v, k), Some(Type::I64)))
    }

    /// AArch64, which has no instruction for it: a bit of its own kept in
    /// each lane, then those of a doubleword put together by a product.
    fn arm_word(&mut self, m: Mask) -> Value {
        let t = self.ty(m.v);
        let lane = t.lane().expect("a vector");
        let short = m.n < t.lanes() as usize;
        let per = lane.count() / 2;
        if lane == Lane::I64 {
            let [lo, hi] = self.doublewords(m.v);
            let (lo, hi) = (self.bin_k(BinOp::And, lo, 1), self.bin_k(BinOp::And, hi, 2));
            return self.bin(BinOp::Or, lo, hi);
        }
        // Those of the two doublewords apart from each other where a lane
        // has the bits for it.
        let apart = lane != Lane::I8;
        let bit = |i: u32| 1u64 << if apart { i } else { i % 8 };
        let bits = self.push(vector::constant(lane, (0..t.lanes()).map(bit)), Some(t));
        let kept = self.vbin(BinOp::And, m.v, bits);
        let [lo, hi] = self.doublewords(kept);
        let gather = |fx: &mut Self, x: Value| match lane {
            Lane::I32 => {
                let up = fx.bin_k(BinOp::LShr, x, 32);
                let x = fx.bin(BinOp::Or, x, up);
                fx.bin_k(BinOp::And, x, (1 << (2 * per)) - 1)
            }
            _ => {
                let ones = (0..64 / lane.bits()).fold(0u64, |k, i| k | 1 << (i * lane.bits()));
                let x = fx.bin_k(BinOp::Mul, x, ones);
                fx.bin_k(BinOp::LShr, x, u64::from(64 - lane.bits()))
            }
        };
        if short {
            return gather(self, lo);
        }
        if apart {
            let both = self.bin(BinOp::Or, lo, hi);
            return gather(self, both);
        }
        let (lo, hi) = (gather(self, lo), gather(self, hi));
        let hi = self.bin_k(BinOp::Shl, hi, 8);
        self.bin(BinOp::Or, lo, hi)
    }

    /// Whether one of the elements of a vector of `i1` held whole is set, or
    /// (`all`) whether each is: an `i8` of 0 or 1.
    pub(crate) fn mask_test(&mut self, elems: &[Value], all: bool) -> Option<Value> {
        let m = match self.held(elems) {
            Some(m) if self.masks.dear.contains(&m.v) => return None,
            Some(m) => m,
            None => self.gathered_test(elems, all)?,
        };
        // Of the opposites, whether one is clear and whether each is.
        let every = all != m.not;
        let v = self.merged(m.v, every);
        let short = m.n < self.ty(m.v).lanes() as usize;
        let r = if self.cx.arch == Arch::X86_64 {
            // Of lanes of 2 bytes, the signs of both bytes, the same.
            let twice = if self.ty(v).lane()? == Lane::I16 { 2 } else { 1 };
            let signs = twice * if short { m.n as u32 } else { self.ty(v).lanes() };
            let word = self.signs_of(v);
            let word = if short { self.bin_k(BinOp::And, word, (1u64 << signs) - 1) } else { word };
            let k = self.iconst(Type::I32, if every { (1u64 << signs) - 1 } else { 0 });
            self.icmp(if every { ICond::Eq } else { ICond::Ne }, word, k)
        } else {
            let [lo, hi] = self.doublewords(v);
            let x = if short { lo } else { self.bin(if every { BinOp::And } else { BinOp::Or }, lo, hi) };
            let bytes = m.n * self.ty(m.v).lane()?.bytes() as usize;
            let x = if short { self.resize(x, int_of(bytes)) } else { x };
            let k = self.iconst(self.ty(x), if every { self.ty(x).mask() } else { 0 });
            self.icmp(if every { ICond::Eq } else { ICond::Ne }, x, k)
        };
        Some(if m.not { self.not1(r) } else { r })
    }

    /// The masks of a vector of `i1` as one, set in some lane where one of
    /// them is, or (`all`) in each where they all are.
    fn gathered_test(&mut self, elems: &[Value], all: bool) -> Option<Mask> {
        let (vt, n) = self.grain(&[elems])?;
        if elems.iter().any(|e| self.masks.lanes.get(e).is_some_and(|l| self.masks.dear.contains(&l.0.v))) {
            return None;
        }
        let mut found: Option<(Value, bool)> = None;
        for e in elems.chunks(n) {
            let next = self.mask_in(vt, e)?;
            found = Some(match found {
                None => next,
                Some((v, not)) => {
                    let next = self.alike(next, not);
                    (self.vbin(if all != not { BinOp::And } else { BinOp::Or }, v, next), not)
                }
            });
        }
        let (v, not) = found?;
        Some(Mask { v, n, not })
    }

    /// A mask of 32 bytes whose signs the processor does not take at once,
    /// as one of 16: the lanes set in one half, or in both.
    fn merged(&mut self, v: Value, both: bool) -> Value {
        if !self.ty(v).is_wide() || self.has_signs(self.ty(v)) {
            return v;
        }
        let [lo, hi] = self.mask_halves(v);
        self.vbin(if both { BinOp::And } else { BinOp::Or }, lo, hi)
    }

    /// A comparison of the integer of the bits of a mask with 0 or with all
    /// its bits set.
    pub(crate) fn word_test(&mut self, cond: &str, ty: &Ty, x: &[Value], y: &[Value]) -> Option<Value> {
        let ([x], [y], Ok(&Ty::Int(bits))) = (x, y, self.lay().resolve(ty)) else { return None };
        let elems = self.masks.words.get(x)?.clone();
        let k = self.constant_bits(*y)?;
        let all = match k {
            0 => false,
            k if bits <= 64 && k == u64::MAX >> (64 - bits) => true,
            _ => return None,
        };
        let equal = match cond {
            "eq" => true,
            "ne" => false,
            _ => return None,
        };
        let r = self.mask_test(&elems, all)?;
        // Equal to 0: none is set.
        Some(if equal == all { r } else { self.not1(r) })
    }

    /// The number of the first element set of a mask, as an `i64`: that of
    /// its elements when none is.
    pub(crate) fn first_set(&mut self, elems: &[Value]) -> Option<Value> {
        if elems.len() > 32 {
            return None;
        }
        let word = match self.held(elems) {
            Some(m) => self.mask_word(m),
            None => self.word_of(elems)?,
        };
        let word = self.resize(word, Type::I64);
        let word = self.bin_k(BinOp::Or, word, 1 << elems.len());
        Some(self.push(Inst::Unary(UnOp::Ctz, word), Some(Type::I64)))
    }

    // --- Phis --------------------------------------------------------------------------

    /// How a phi of vectors of `i1` is held, by the comparisons its values
    /// come from: `None` when one of them is not a comparison of vectors
    /// held whole, or when they have not all the same lanes.
    pub(crate) fn mask_of_phi(&mut self, ty: &Ty, incoming: &'m [(Operand, String)]) -> Option<Shape> {
        if !self.has_masks() || !self.vector_of_flags(ty) {
            return None;
        }
        let made = self.definitions();
        let mut found: Option<Shape> = None;
        let mut seen: HashSet<&str> = HashSet::new();
        let mut work: Vec<&Operand> = incoming.iter().map(|(o, _)| o).collect();
        while let Some(o) = work.pop() {
            let name = match o {
                Operand::Local(name) => name.as_str(),
                Operand::Const(Const::Zero | Const::Undef | Const::Poison | Const::Splat(_) | Const::Aggregate(_)) => {
                    continue;
                }
                _ => return None,
            };
            if !seen.insert(name) {
                continue;
            }
            let kind = *made.get(name)?;
            if self.is_apart(kind) {
                return None;
            }
            match kind {
                InstKind::Icmp { ty, .. } | InstKind::Fcmp { ty, .. } => {
                    let s = self.shape(ty)?;
                    let s = Shape { vt: Self::mask_type(s.vt), ..s };
                    if found.get_or_insert(s).vt != s.vt {
                        return None;
                    }
                }
                InstKind::Bin { op, a, b, .. } if matches!(op.as_str(), "and" | "or" | "xor") => work.extend([a, b]),
                // By a scalar or by a vector: a choice between masks.
                InstKind::Select { a, b, .. } => work.extend([&a.value, &b.value]),
                InstKind::Freeze(v) => work.push(&v.value),
                InstKind::Phi { incoming, .. } => work.extend(incoming.iter().map(|(o, _)| o)),
                _ => return None,
            }
        }
        found
    }

    /// The elements of a phi held as the mask `v`, whose values are given
    /// at the end ([`Fx::mask_whole`]).
    pub(crate) fn phi_elements(&mut self, v: Value, n: usize) -> Vec<Value> {
        self.mask_elements(Mask { v, n, not: false })
    }

    /// The elements of a vector of `i1` as a mask of type `vt`, made of them
    /// if there is none.
    pub(crate) fn mask_whole(&mut self, vt: Type, elems: &[Value]) -> Value {
        if let Some(m) = self.mask_in(vt, elems) {
            return self.alike(m, false);
        }
        let lane = vt.lane().expect("a vector").ty();
        let lanes: Vec<Value> = elems
            .iter()
            .map(|&e| {
                let e = self.resize(e, lane);
                self.push(Inst::Unary(UnOp::Neg, e), Some(lane))
            })
            .collect();
        self.pack(vt, &lanes)
    }

    // --- The end of a function ---------------------------------------------------------

    /// The mask an element is a lane of.
    pub(crate) fn mask_vector(&self, e: Value) -> Option<Value> {
        self.masks.lanes.get(&e).map(|l| l.0.v)
    }

    /// Whether each instruction is there only in case something reads it.
    pub(crate) fn optional(&self) -> Vec<bool> {
        let mut all = vec![false; self.f.insts.len()];
        for r in &self.masks.optional {
            all[r.clone()].fill(true);
        }
        all
    }

    /// Keeps of the masks and of their elements what is read (see the
    /// module), and drops the lanes of vectors nothing reads.
    pub(crate) fn settle_masks(&mut self) {
        self.drop_unread_lanes();
        if !self.masks.lanes.is_empty() {
            self.settle_elements();
            self.drop_unread_lanes();
        }
        self.settle_loads();
        self.drop_unread_lanes();
        if self.has_masks() {
            self.settle_places();
        }
    }

    /// Takes from their mask the elements that are still read of one there
    /// is.
    fn settle_elements(&mut self) {
        let mut there = vec![false; self.f.insts.len()];
        self.f.blocks.iter().flat_map(|b| &b.insts).for_each(|v| there[v.index()] = true);
        // Those of a mask read more than twice, from the bits of all. (The
        // mask is used whole too: for its elements alone, as many
        // comparisons of scalars cost less.)
        let mut read: HashMap<Value, usize> = HashMap::new();
        if self.cx.arch == Arch::X86_64 {
            for (_, (m, _)) in self.masks.lanes.iter().filter(|(e, _)| there[e.index()]) {
                *read.entry(m.v).or_default() += usize::from(there[m.v.index()]);
            }
        }
        let mut words: HashMap<Value, Value> = HashMap::new();
        for b in self.f.block_ids().collect::<Vec<_>>() {
            let insts = std::mem::take(&mut self.f.blocks[b.index()].insts);
            self.cur = b;
            for v in insts {
                match self.masks.lanes.get(&v) {
                    Some(&(m, i))
                        if there[m.v.index()] && (words.contains_key(&m.v) || !self.masks.read.contains(&v)) =>
                    {
                        // The last instruction of the element is its value.
                        let e = self.in_case(|fx| match words.get(&m.v) {
                            Some(&w) => fx.bit(w, i, m.not),
                            None => fx.mask_element(m, i),
                        });
                        *self.f.inst_mut(v) = self.f.inst(e).clone();
                        *self.f.blocks[b.index()].insts.last_mut().expect("the element") = v;
                    }
                    _ => {
                        self.f.blocks[b.index()].insts.push(v);
                        if read.get(&v).is_some_and(|&n| n > 2) && !matches!(self.f.inst(v), Inst::Phi(_)) {
                            let w = self.x86_word(v);
                            words.insert(v, w);
                        }
                    }
                }
            }
        }
    }

    /// The bit `i` of an integer, or its opposite, as 0 or 1.
    fn bit(&mut self, word: Value, i: usize, not: bool) -> Value {
        let x = self.bin_k(BinOp::And, word, 1 << i);
        let zero = self.zero(self.ty(x));
        self.icmp(if not { ICond::Eq } else { ICond::Ne }, x, zero)
    }

    // --- Loads and stores under a mask -------------------------------------------------

    /// `llvm.masked.load` and `llvm.masked.store` (of `value`) of a vector
    /// held whole under a mask held whole, by the instructions of AVX, which
    /// read and write nothing of the lanes left out.
    pub(crate) fn whole_masked(
        &mut self,
        ty: &Ty,
        p: Value,
        mask: &[Value],
        value: &[Value],
        store: bool,
    ) -> Option<Vec<Value>> {
        if self.cx.arch != Arch::X86_64 || !self.has_avx() || self.constants(mask) {
            return None;
        }
        let s = self.shape(ty)?;
        let bytes = s.vt.lane()?.bytes();
        let narrow = s.n < s.vt.lanes() as usize;
        if s.n * s.count != mask.len() || narrow || bytes < 4 || mask.len() != value.len() {
            return None;
        }
        if s.pieces().any(|r| self.form(s.vt, &value[r]) == Form::Scalars) {
            return None;
        }
        let its = s.pieces().map(|r| self.mask_in(Self::mask_type(s.vt), &mask[r])).collect::<Option<Vec<_>>>()?;
        let mut out = vec![];
        for (i, (r, m)) in s.pieces().zip(its).enumerate() {
            let p = self.ptr_add_k(p, (i * s.bytes()) as i64);
            out.extend(self.piece_masked(s, p, m, &value[r], store));
        }
        Some(out)
    }

    fn piece_masked(
        &mut self,
        s: Shape,
        p: Value,
        (m, not): (Value, bool),
        value: &[Value],
        store: bool,
    ) -> Vec<Value> {
        let (vt, n) = (s.vt, s.n);
        let lane = vt.lane().expect("a vector");
        let it = Self::mask_type(vt);
        let m = self.alike((m, not), false);
        let integers = !lane.is_float() && cpu::current().has(Features::AVX2);
        let stored = store.then(|| self.pack(vt, value));
        let asm = Asm::masked(vt, m, p, stored, integers);
        let r = self.push(Inst::Asm(Box::new(asm)), (!store).then_some(vt));
        if store {
            return vec![];
        }
        // The lanes left out are zeros.
        if self.splatted(value) == Some(0) {
            return self.unpack_n(r, n);
        }
        let other = self.pack(vt, value);
        let (x, y) = (self.vbitcast(r, it), self.vbitcast(other, it));
        let r = self.choose(m, x, y);
        let r = self.vbitcast(r, vt);
        self.unpack_n(r, n)
    }
}
