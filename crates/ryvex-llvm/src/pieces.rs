//! Vectors of LLVM wider or narrower than a register, held whole all the
//! same on x86-64 and AArch64 (see [`crate::vectors`] for those that fill
//! one): a wide one (`<16 x i32>`) as several vectors of the IR, a narrow
//! one (`<4 x i8>`, `<2 x float>`) in the low lanes of one.
//!
//! A value of LLVM is still the list of its elements: an operation takes a
//! wide vector by the elements of each piece, and does on each what it does
//! on a vector of a register. Nothing else knows of the pieces, so that a
//! shuffle which takes one apart or puts two together costs nothing, and
//! what cannot be computed whole takes the elements as always. An operation
//! on such vectors is made whole only where its operands are vectors
//! already ([`Fx::fits`]): elements computed one by one stay so.
//!
//! The lanes above a narrow vector are no part of it. No load or store
//! touches their bytes. Those of integers hold anything. Those of floats
//! are zeros on x86-64, a rule every operation keeps
//! ([`Pieces::clean`]), so that none computes there on what is not a number
//! of the program, which could be slow or raise an exception: a division
//! finds ones in those of its divisor.
//!
//! A vector that nothing reads but element by element is read so from
//! memory in the first place ([`Fx::settle_loads`]).

use crate::Error;
use crate::keep::Apart;
use crate::llvm::{InstKind, Ty};
use crate::mask::Fill;
use crate::shuffles::{Pick, Shuffle};
use crate::translate::Fx;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{Asm, BinOp, ICond, Inst, Lane, Type, Value, vector};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// How a vector type of LLVM is held.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shape {
    /// The vector of the IR of each piece.
    pub vt: Type,
    /// The elements in each, from its first lane.
    pub n: usize,
    /// The pieces.
    pub count: usize,
    /// One that fills a register of its own ([`Fx::vector_lanes`]): always
    /// held whole.
    pub plain: bool,
}

impl Shape {
    /// The elements of each piece among those of the vector.
    pub fn pieces(self) -> impl Iterator<Item = std::ops::Range<usize>> {
        (0..self.count).map(move |i| i * self.n..(i + 1) * self.n)
    }

    /// The bytes of a piece.
    pub fn bytes(self) -> usize {
        self.n * self.vt.lane().map_or(1, Lane::bytes) as usize
    }
}

/// The integer of 2, 4 or 8 bytes.
pub(crate) fn int_of(bytes: usize) -> Type {
    match bytes {
        2 => Type::I16,
        4 => Type::I32,
        _ => Type::I64,
    }
}

/// How the elements of a value are found as one vector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Form {
    /// The lanes of a vector there is.
    Whole,
    /// Lanes of one or two of them, in another order the processor puts
    /// them in ([`crate::shuffles`]).
    Shuffled,
    Constant,
    /// One scalar in every lane.
    Same,
    /// Scalars, that must be put in lane by lane.
    Scalars,
}

/// A vector of 16 bytes: one of the function, or a half of one of 32.
type Source = (Value, Option<u8>);

/// How a vector of 16 bytes is made of its elements.
enum Plan {
    Constant,
    Same,
    /// The lanes of one or two vectors (or of one and of zeros), then
    /// scalars put in some lanes.
    Lanes {
        from: Vec<Source>,
        /// `None`: the lanes as they are.
        shuffle: Option<Shuffle>,
        others: Vec<usize>,
        zeros: bool,
    },
    /// The last elements of a narrow vector from one on, then the first of
    /// another.
    Joined(Source, Source, usize),
    Scalars,
}

/// A load of a vector whose elements may be read one by one.
struct Loaded {
    v: Value,
    elems: Vec<Value>,
    p: Value,
    off: i64,
    align: u64,
}

/// What is known of the vectors held in pieces of a function.
#[derive(Default)]
pub struct Pieces<'m> {
    loads: Vec<Loaded>,
    /// The narrow vectors of floats whose lanes above are zeros.
    clean: HashSet<Value>,
    /// Zeros that stand for elements LLVM leaves undefined.
    loose: HashSet<Value>,
    /// The instructions of the function by the name of their value.
    defs: Option<Rc<HashMap<&'m str, &'m InstKind>>>,
    /// The operations not made whole ([`crate::keep`]), once known, and
    /// whether the instruction being translated is one.
    pub(crate) kept: Option<Rc<Apart>>,
    pub(crate) apart: bool,
}

impl<'m> Fx<'_, 'm> {
    /// How a vector type of LLVM is held; `None` for one taken apart.
    pub(crate) fn shape(&self, ty: &Ty) -> Option<Shape> {
        if let Some((vt, n)) = self.vector_lanes(ty) {
            return Some(Shape { vt, n, count: 1, plain: true });
        }
        if !self.has_masks() || self.pieces.apart {
            return None;
        }
        let (vt, n) = crate::abi::vector_type(self.lay(), ty)?;
        let bytes = n * vt.lane()?.bytes() as usize;
        if n >= 2 && matches!(bytes, 2 | 4 | 8) {
            return Some(Shape { vt, n, count: 1, plain: false });
        }
        // By registers of 32 bytes where vectors of 32 are held so.
        let vt = if crate::abi::has_vector32(self.lay()) { vt.wide() } else { vt };
        let piece = vt.bytes() as usize;
        (bytes > piece && bytes.is_power_of_two() && bytes <= 16 * piece).then(|| Shape {
            vt,
            n: vt.lanes() as usize,
            count: bytes / piece,
            plain: false,
        })
    }

    /// Whether the operation on lanes of this type is one of the processor,
    /// not made lane by lane by the backend.
    pub(crate) fn cheap(&self, op: &str, lane: Lane) -> bool {
        let x86 = self.cx.arch == Arch::X86_64;
        match (op, lane) {
            ("add" | "sub" | "and" | "or" | "xor", l) => !l.is_float(),
            ("fadd" | "fsub" | "fmul" | "fdiv", l) => l.is_float(),
            ("mul", Lane::I16 | Lane::I32) => true,
            ("mul", Lane::I8) => !x86,
            ("shl" | "lshr" | "ashr", Lane::I16 | Lane::I32) => true,
            ("shl" | "lshr", Lane::I64) => true,
            ("shl" | "lshr", Lane::I8) | ("ashr", Lane::I8 | Lane::I64) => !x86,
            _ => false,
        }
    }

    /// Whether an operation on values of this shape is made whole: always
    /// for one that fills a register; else when each piece of each is a
    /// vector, a constant or one scalar in every lane, not all constants.
    pub(crate) fn fits(&self, s: Shape, lists: &[&[Value]]) -> bool {
        if lists.iter().any(|l| l.len() != s.n * s.count) {
            return false;
        }
        let forms = || s.pieces().flat_map(|r| lists.iter().map(move |l| self.form(s.vt, &l[r.clone()])));
        s.plain || forms().all(|f| f != Form::Scalars) && forms().any(|f| f != Form::Constant)
    }

    /// Whether each piece is a vector or a constant, and one at least is a
    /// vector, whatever the shape.
    pub(crate) fn found(&self, s: Shape, lists: &[&[Value]]) -> bool {
        let mut any = false;
        for piece in s.pieces() {
            for l in lists {
                match self.form(s.vt, &l[piece.clone()]) {
                    Form::Whole | Form::Shuffled => any = true,
                    Form::Constant | Form::Same => {}
                    Form::Scalars => return false,
                }
            }
        }
        any
    }

    // --- The elements as vectors -------------------------------------------------------

    /// Whether every element is a constant.
    pub(crate) fn constants(&self, elems: &[Value]) -> bool {
        elems.iter().all(|&e| self.constant_bits(e).is_some())
    }

    pub(crate) fn form(&self, vt: Type, elems: &[Value]) -> Form {
        if self.constants(elems) {
            return Form::Constant;
        }
        if self.is_packed(vt, elems) {
            return Form::Whole;
        }
        if vt.is_wide() {
            let forms = [0, 1].map(|k| match elems.chunks(vt.lanes() as usize / 2).nth(k) {
                Some(half) => self.form(vt.half(), half),
                None => Form::Constant,
            });
            return match forms {
                f if f.contains(&Form::Scalars) => Form::Scalars,
                [Form::Same, Form::Same] if elems.iter().all(|&e| e == elems[0]) => Form::Same,
                _ => Form::Shuffled,
            };
        }
        match self.plan(vt, elems) {
            Plan::Constant => Form::Constant,
            Plan::Same => Form::Same,
            Plan::Lanes { .. } | Plan::Joined(..) => Form::Shuffled,
            Plan::Scalars => Form::Scalars,
        }
    }

    /// The vector of 16 bytes and the lane an element is taken from.
    fn origin(&self, lane: Lane, e: Value) -> Option<(Source, usize)> {
        let Inst::VExtract(v, k) = *self.f.inst(e) else { return None };
        let t = self.ty(v);
        if t.lane() != Some(lane) {
            return None;
        }
        let (k, n) = (k as usize, lane.count() as usize);
        Some(if t.is_wide() { ((v, Some((k / n) as u8)), k % n) } else { ((v, None), k) })
    }

    /// How the vector of 16 bytes of the elements is made.
    fn plan(&self, vt: Type, elems: &[Value]) -> Plan {
        let lane = vt.lane().expect("a vector");
        let lanes = lane.count() as usize;
        if self.constants(elems) {
            return Plan::Constant;
        }
        if elems.len() > 1 && elems.iter().all(|&e| e == elems[0]) && self.origin(lane, elems[0]).is_none() {
            return Plan::Same;
        }
        let mut from: Vec<Source> = vec![];
        let mut picks = vec![Pick::Any; lanes];
        let (mut others, mut cleared) = (vec![], vec![]);
        for (i, &e) in elems.iter().enumerate() {
            if self.pieces.loose.contains(&e) {
                continue;
            }
            if self.constant_bits(e) == Some(0) {
                cleared.push(i);
                continue;
            }
            let found = self.origin(lane, e).and_then(|(s, k)| {
                let at = from.iter().position(|&x| x == s).or_else(|| {
                    (from.len() < 2).then(|| {
                        from.push(s);
                        from.len() - 1
                    })
                })?;
                Some(Pick::Lane(at * lanes + k))
            });
            match found {
                Some(p) => picks[i] = p,
                None => others.push(i),
            }
        }
        // Zeros are lanes of a second operand, or scalars.
        let zeros = !cleared.is_empty() && from.len() == 1;
        for i in cleared {
            if zeros { picks[i] = Pick::Zero } else { others.push(i) }
        }
        let few = |others: &[usize]| others.len() <= 1 || 4 * others.len() <= elems.len();
        if from.is_empty() || !few(&others) || others.len() == elems.len() {
            return Plan::Scalars;
        }
        let as_is =
            |picks: &[Pick]| picks.iter().enumerate().all(|(i, p)| matches!(p, Pick::Any) || *p == Pick::Lane(i));
        if as_is(&picks) {
            return Plan::Lanes { from, shuffle: None, others, zeros: false };
        }
        let alone = from.len() == 1 && !zeros;
        // The lanes above a narrow vector of floats as they are, zeros, when
        // that can be.
        let mut clean = picks.clone();
        if self.keeps_clean(vt, elems.len()) {
            (elems.len()..lanes).for_each(|i| clean[i] = Pick::Lane(i));
        }
        let shuffle = self.arranged(lane, &clean, alone).or_else(|| self.arranged(lane, &picks, alone));
        if shuffle.is_some() {
            return Plan::Lanes { from, shuffle, others, zeros };
        }
        // The end of one and the start of the other, moved by shifts.
        let n = elems.len();
        if n < lanes && !lane.is_float() && others.is_empty() && !zeros {
            let (a, b) = (from[0], *from.last().expect("one"));
            let follows = |k: usize, first: usize, second: usize| {
                let of = |i: usize| if i < n - k { first * lanes + k + i } else { second * lanes + i + k - n };
                (0..n).all(|i| picks[i] == Pick::Any || picks[i] == Pick::Lane(of(i)))
            };
            let second = from.len() - 1;
            if let Some(k) = (1..n).find(|&k| follows(k, 0, second)) {
                return Plan::Joined(a, b, k);
            }
        }
        // Most lanes as they are in one, the others put in.
        for (x, &s) in from.iter().enumerate() {
            let moved: Vec<usize> = (0..n)
                .filter(|&i| others.contains(&i) || picks[i] != Pick::Any && picks[i] != Pick::Lane(x * lanes + i))
                .collect();
            if few(&moved) && moved.len() < n {
                return Plan::Lanes { from: vec![s], shuffle: None, others: moved, zeros: false };
            }
        }
        Plan::Scalars
    }

    /// Whether the pieces of a shuffle of vectors of this shape are each
    /// made of at most two vectors in an instruction or two.
    pub(crate) fn easy(&self, s: Shape, picks: &[Option<usize>]) -> bool {
        let Some(lane) = s.vt.lane() else { return false };
        let lanes = lane.count() as usize;
        picks.chunks(lanes).all(|picks| {
            let mut from = vec![];
            let mut out = vec![Pick::Any; lanes];
            for (i, p) in picks.iter().enumerate() {
                let Some(p) = *p else { continue };
                // The vector of 16 bytes, and the lane.
                let per = s.n.min(lanes);
                let source = p / per;
                let at = from.iter().position(|&x| x == source).unwrap_or_else(|| {
                    from.push(source);
                    from.len() - 1
                });
                out[i] = Pick::Lane(at * lanes + p % per);
            }
            let n = picks.len();
            let turned = n < lanes
                && !lane.is_float()
                && from.len() <= 2
                && (1..n).any(|k| {
                    let of = |i: usize| if i < n - k { k + i } else { (from.len() - 1) * lanes + i + k - n };
                    (0..n).all(|i| out[i] == Pick::Any || out[i] == Pick::Lane(of(i)))
                });
            from.is_empty() || from.len() <= 2 && (turned || self.arranged(lane, &out, from.len() == 1).is_some())
        })
    }

    /// The shuffle of two vectors found by [`Fx::arranged`].
    pub(crate) fn shuffled(&mut self, a: Value, b: Value, s: Shuffle) -> Value {
        let (vt, t) = (self.ty(a), Type::Vector(s.lane));
        let (x, y) = (self.vbitcast(a, t), if a == b { None } else { Some(self.vbitcast(b, t)) });
        let r = self.push(Inst::VShuffle(x, y.unwrap_or(x), s.picks), Some(t));
        self.vbitcast(r, vt)
    }

    fn source(&mut self, (v, half): Source) -> Value {
        match half {
            Some(k) => {
                let t = self.ty(v).half();
                self.push(Inst::VHalf(v, k), Some(t))
            }
            None => v,
        }
    }

    /// The elements as a vector of 16 bytes that is not there as it is.
    pub(crate) fn gathered(&mut self, vt: Type, elems: &[Value]) -> Value {
        let lane = vt.lane().expect("a vector");
        let lanes = lane.count() as usize;
        match self.plan(vt, elems) {
            Plan::Constant => {
                let bits: Vec<u64> = elems.iter().map(|&e| self.constant_bits(e).expect("a constant")).collect();
                self.push(vector::constant(lane, bits), Some(vt))
            }
            Plan::Same if elems.len() == lanes || !lane.is_float() => self.push(Inst::VSplat(elems[0]), Some(vt)),
            Plan::Lanes { from, shuffle, others, zeros } => {
                let ops: Vec<Value> = from.into_iter().map(|s| self.source(s)).collect();
                let a = ops[0];
                let mut v = a;
                if let Some(s) = shuffle {
                    let b = match ops.get(1) {
                        Some(&b) => b,
                        None if zeros => self.push(Inst::VConst([0; 32]), Some(vt)),
                        None => a,
                    };
                    v = self.shuffled(a, b, s);
                }
                for i in others {
                    v = self.push(Inst::VInsert(v, elems[i], i as u8), Some(vt));
                }
                // The lanes above are those of `a`.
                let above = |s: Shuffle| s.lane == lane && (elems.len()..lanes).all(|i| s.picks[i] as usize == i);
                if self.pieces.clean.contains(&a) && shuffle.is_none_or(above) {
                    self.stays_clean(v, elems.len());
                }
                v
            }
            Plan::Joined(a, b, k) => {
                let (a, b) = (self.source(a), self.source(b));
                let both = Type::Vector(match elems.len() * lane.bytes() as usize {
                    2 => Lane::I16,
                    4 => Lane::I32,
                    _ => Lane::I64,
                });
                let bits = lane.bits() as usize;
                let (x, y) = (self.vbitcast(a, both), self.vbitcast(b, both));
                let (down, up) = [k * bits, (elems.len() - k) * bits].map(|c| self.iconst(Type::I32, c as u64)).into();
                let (x, y) = (self.vbin(BinOp::LShr, x, down), self.vbin(BinOp::Shl, y, up));
                let v = self.vbin(BinOp::Or, x, y);
                self.vbitcast(v, vt)
            }
            Plan::Same | Plan::Scalars => {
                let mut v = self.push(Inst::VConst([0; 32]), Some(vt));
                for (i, &e) in elems.iter().enumerate() {
                    if self.constant_bits(e) != Some(0) {
                        v = self.push(Inst::VInsert(v, e, i as u8), Some(vt));
                    }
                }
                if elems.len() < lanes {
                    self.pieces.clean.insert(v);
                }
                v
            }
        }
    }

    /// Whether the lanes above a narrow vector of this type are kept zeros.
    fn keeps_clean(&self, vt: Type, n: usize) -> bool {
        self.cx.arch == Arch::X86_64 && vt.lane().is_some_and(Lane::is_float) && n < vt.lanes() as usize
    }

    /// The vector of the first `n` lanes of `v`, of floats: zeros above
    /// (see the module).
    pub(crate) fn cleaned(&mut self, v: Value, n: usize) -> Value {
        if self.keeps_clean(self.ty(v), n) { self.zeros_above(v, n) } else { v }
    }

    /// The vector of the first `n` lanes of `v` and of zeros, on x86-64.
    pub(crate) fn zeros_above(&mut self, v: Value, n: usize) -> Value {
        let vt = self.ty(v);
        let full = self.cx.arch != Arch::X86_64 || n >= vt.lanes() as usize;
        if full || self.pieces.clean.contains(&v) {
            return v;
        }
        let r = match *self.f.inst(v) {
            Inst::VConst(k) => {
                let lane = vt.lane().expect("a vector");
                self.push(vector::constant(lane, (0..n as u32).map(|i| vector::lane_bits(&k, lane, i))), Some(vt))
            }
            _ => {
                let zeros = self.push(Inst::VConst([0; 32]), Some(vt));
                self.vshuffle(v, zeros, |i| if i < n { i } else { vt.lanes() as usize + i })
            }
        };
        self.pieces.clean.insert(r);
        r
    }

    /// Says that the lanes above the `n` first of the result of an
    /// operation on narrow vectors are zeros, as those of its operands.
    pub(crate) fn stays_clean(&mut self, v: Value, n: usize) {
        if self.keeps_clean(self.ty(v), n) {
            self.pieces.clean.insert(v);
        }
    }

    /// The divisor of a division of narrow vectors: ones above it.
    pub(crate) fn divisor(&mut self, v: Value, n: usize) -> Value {
        let vt = self.ty(v);
        if !self.keeps_clean(vt, n) {
            return v;
        }
        let lane = vt.lane().expect("a vector");
        let one = if lane == Lane::F32 { u64::from(1f32.to_bits()) } else { 1f64.to_bits() };
        let ones = self.vsplat(vt, one);
        self.vshuffle(v, ones, |i| if i < n { i } else { vt.lanes() as usize + i })
    }

    /// Elements that LLVM leaves undefined: zeros, that a vector made of
    /// them need not have.
    pub(crate) fn undefined(&mut self, t: Type) -> Value {
        let v = self.zero(t);
        if self.has_masks() {
            self.pieces.loose.insert(v);
        }
        v
    }

    /// The value of a `freeze` of an element: one that is undefined is the
    /// same zero for all its readers from there on.
    pub(crate) fn settled(&mut self, e: Value) -> Value {
        if self.pieces.loose.contains(&e) { self.zero(self.ty(e)) } else { e }
    }

    // --- Loads and stores --------------------------------------------------------------

    /// A load of a vector, whole, by its pieces.
    pub fn vector_load(&mut self, ty: &Ty, p: Value) -> Option<Vec<Value>> {
        let s = self.shape(ty)?;
        let mut out = vec![];
        for i in 0..s.count {
            let off = (i * s.vt.bytes() as usize) as i64;
            let v =
                if self.has_masks() { self.in_case(|fx| fx.piece_load(s, p, off)) } else { self.piece_load(s, p, off) };
            let elems = self.unpack_n(v, s.n);
            if !self.volatile && self.has_masks() {
                self.pieces.loads.push(Loaded { v, elems: elems.clone(), p, off, align: self.access_align });
            }
            out.extend(elems);
        }
        Some(out)
    }

    /// The load of one piece, of its bytes alone.
    fn piece_load(&mut self, s: Shape, p: Value, off: i64) -> Value {
        let (t, wide) = match s.bytes() {
            2 => {
                let x = self.load(Type::I16, p, off);
                let x = self.resize(x, Type::I32);
                return self.low_lanes(x, Type::Vector(Lane::I32), s);
            }
            4 => (Type::F32, Type::Vector(Lane::F32)),
            8 => (Type::F64, Type::Vector(Lane::F64)),
            _ => return self.load(s.vt, p, off),
        };
        let x = self.load(t, p, off);
        self.low_lanes(x, wide, s)
    }

    /// The narrow vector whose bits are those of a scalar, the low lane of
    /// a vector of type `wide`.
    pub(crate) fn low_lanes(&mut self, x: Value, wide: Type, s: Shape) -> Value {
        let v = if self.cx.arch == Arch::X86_64 {
            // `movss`, `movsd`, `movd` and `movq` clear the lanes above.
            let zeros = self.push(Inst::VConst([0; 32]), Some(wide));
            self.push(Inst::VInsert(zeros, x, 0), Some(wide))
        } else {
            self.push(Inst::VSplat(x), Some(wide))
        };
        let v = self.vbitcast(v, s.vt);
        self.stays_clean(v, s.n);
        v
    }

    /// The bits of a narrow vector as a scalar of type `t`.
    pub(crate) fn low_scalar(&mut self, v: Value, t: Type) -> Value {
        let lane = match t {
            Type::F32 => Lane::F32,
            Type::I32 => Lane::I32,
            Type::I64 => Lane::I64,
            _ => Lane::F64,
        };
        let v = self.vbitcast(v, Type::Vector(lane));
        self.push(Inst::VExtract(v, 0), Some(t))
    }

    /// A store of a vector, whole: by its pieces, each of its bytes alone,
    /// and by its elements a piece that is no vector.
    pub fn vector_store(&mut self, ty: &Ty, v: &[Value], p: Value) -> Result<bool, Error> {
        let Some(s) = self.shape(ty) else { return Ok(false) };
        if v.len() != s.n * s.count {
            return Err(Error::new(0, "a store of a value of another type"));
        }
        let size = s.vt.lane().map_or(1, Lane::bytes) as usize;
        if !s.plain && s.pieces().all(|r| self.form(s.vt, &v[r]) == Form::Scalars) {
            return Ok(false);
        }
        for (i, piece) in s.pieces().enumerate() {
            let (elems, off) = (&v[piece], (i * s.vt.bytes() as usize) as i64);
            if !s.plain && self.form(s.vt, elems) == Form::Scalars {
                for (k, &e) in elems.iter().enumerate() {
                    self.store(e, p, off + (k * size) as i64);
                }
                continue;
            }
            if s.bytes() <= 8 && self.constants(elems) {
                // The bits of a constant in one integer.
                let bits = elems.iter().rev().fold(0u64, |w, &e| {
                    let e = self.constant_bits(e).expect("a constant");
                    if size == 8 { e } else { w << (8 * size) | e & ((1 << (8 * size)) - 1) }
                });
                let k = self.iconst(int_of(s.bytes()), bits);
                self.store(k, p, off);
                continue;
            }
            let x = self.pack(s.vt, elems);
            let x = match s.bytes() {
                2 => {
                    let x = self.low_scalar(x, Type::I32);
                    self.resize(x, Type::I16)
                }
                4 => self.low_scalar(x, Type::F32),
                8 => self.low_scalar(x, Type::F64),
                _ => x,
            };
            self.store(x, p, off);
        }
        Ok(true)
    }

    /// Reads one by one from memory the elements of a vector that nothing
    /// reads whole.
    pub(crate) fn settle_loads(&mut self) {
        let loads = std::mem::take(&mut self.pieces.loads);
        if loads.is_empty() {
            return;
        }
        let uses = self.f.use_counts();
        let mut there = vec![false; self.f.insts.len()];
        self.f.blocks.iter().flat_map(|b| &b.insts).for_each(|v| there[v.index()] = true);
        for l in loads {
            let read: Vec<usize> = (0..l.elems.len()).filter(|&i| there[l.elems[i].index()]).collect();
            if read.is_empty() || uses[l.v.index()] as usize != read.len() {
                continue;
            }
            let size = i64::from(self.ty(l.elems[0]).bytes());
            let (base, o) = self.ptr_parts(l.p);
            let at = |i: usize| i32::try_from(o.wrapping_add(l.off).wrapping_add(i as i64 * size)).ok();
            if read.iter().any(|&i| at(i).is_none()) {
                continue;
            }
            self.access_align = l.align;
            for i in read {
                let e = l.elems[i];
                *self.f.inst_mut(e) = Inst::Load(base, at(i).expect("a small offset"));
                self.misaligned(e, self.ty(e), l.off + i as i64 * size);
            }
            self.access_align = 0;
        }
    }

    // --- Conversions -------------------------------------------------------------------

    /// `trunc`, `zext` and `sext` between vectors of integers; `small` when
    /// a truncation loses nothing of numbers without sign (`nuw`), or
    /// (`Some(true)`) with one (`nsw`).
    pub(crate) fn vector_resize(
        &mut self,
        op: &str,
        from: &Ty,
        v: &[Value],
        to: &Ty,
        small: Option<bool>,
    ) -> Option<Vec<Value>> {
        let (s, t) = (self.shape(from)?, self.shape(to)?);
        let (w, l) = (s.vt.lane()?, t.vt.lane()?);
        if w.is_float() || l.is_float() || v.len() != t.n * t.count || !self.found_all(s, v) {
            return None;
        }
        let grows = match op {
            "zext" | "sext" => l.bytes() > w.bytes(),
            "trunc" => l.bytes() < w.bytes(),
            _ => return None,
        };
        if !grows && op != "trunc" {
            return None;
        }
        let mut out = vec![];
        for piece in t.pieces() {
            let elems = &v[piece];
            let half = Type::Vector(l);
            let per = if t.vt.is_wide() { t.n / 2 } else { t.n };
            let mut parts = vec![];
            for e in elems.chunks(per) {
                parts.push(match op {
                    "trunc" => self.narrowed_lanes(w, l, e, small),
                    _ => self.widened_lanes(w, l, e, op == "sext"),
                });
            }
            let r = match parts[..] {
                [lo, hi] => self.push(Inst::VConcat(lo, hi), Some(half.wide())),
                _ => parts[0],
            };
            out.extend(self.unpack_n(r, t.n));
        }
        Some(out)
    }

    /// Whether the elements are lanes of vectors in every piece.
    fn found_all(&self, s: Shape, v: &[Value]) -> bool {
        v.len() == s.n * s.count && self.found(s, &[v])
    }

    /// The elements in a vector of 16 bytes of lanes `w`, from one of its
    /// lanes on.
    fn region(&mut self, w: Lane, elems: &[Value]) -> (Value, usize) {
        let n = elems.len();
        if let Some((s, at)) = self.origin(w, elems[0])
            && at.is_multiple_of(n)
            && (1..n).all(|i| self.origin(w, elems[i]) == Some((s, at + i)))
        {
            return (self.source(s), at);
        }
        (self.pack(Type::Vector(w), elems), 0)
    }

    /// The elements, integers in lanes `w`, in the first lanes `to`, wider,
    /// of a vector of 16 bytes.
    fn widened_lanes(&mut self, w: Lane, to: Lane, elems: &[Value], signed: bool) -> Value {
        let (mut v, mut at) = self.region(w, elems);
        let mut w = w;
        if signed && to != Lane::I64 {
            // The number in the high bits of the lane, then down with its
            // sign.
            let shift = to.bits() - w.bits();
            while w != to {
                (v, at) = self.spread(v, at, Fill::Same);
                w = self.ty(v).lane().expect("a vector");
            }
            let k = self.iconst(Type::I32, u64::from(shift));
            let v = self.vbin(BinOp::AShr, v, k);
            return self.lanes_from(v, at, elems.len());
        }
        while w != to {
            let last = w.bytes() * 2 == to.bytes();
            if signed && !last {
                v = self.widened_lanes_from(v, at, w, Lane::I32, elems.len());
                (w, at) = (Lane::I32, 0);
                continue;
            }
            (v, at) = self.spread(v, at, if signed { Fill::Sign } else { Fill::Zeros });
            w = self.ty(v).lane().expect("a vector");
        }
        self.lanes_from(v, at, elems.len())
    }

    /// The `n` lanes of `v` from `at` on, first: `at` is a multiple of `n`.
    pub(crate) fn lanes_from(&mut self, v: Value, at: usize, n: usize) -> Value {
        if at == 0 {
            return v;
        }
        let t = self.ty(v);
        let lane = t.lane().expect("a vector");
        let lanes = t.lanes() as usize;
        let picks: Vec<Pick> = (0..lanes).map(|i| if i < n { Pick::Lane(at + i) } else { Pick::Any }).collect();
        if let Some(s) = self.arranged(lane, &picks, true) {
            return self.shuffled(v, v, s);
        }
        // Down by a shift in its half.
        let half = lanes / 2;
        let v = if at >= half { self.lanes_from(v, half, half) } else { v };
        let v = self.vbitcast(v, Type::Vector(Lane::I64));
        let k = self.iconst(Type::I32, ((at % half) * lane.bits() as usize) as u64);
        let v = if at.is_multiple_of(half) { v } else { self.vbin(BinOp::LShr, v, k) };
        self.vbitcast(v, t)
    }

    /// The `n` lanes `w` of `v` from `at` on, numbers with sign, in lanes
    /// `to` of at most 4 bytes.
    fn widened_lanes_from(&mut self, v: Value, at: usize, w: Lane, to: Lane, n: usize) -> Value {
        let elems: Vec<Value> = (at..at + n).map(|k| self.push(Inst::VExtract(v, k as u8), Some(w.ty()))).collect();
        self.widened_lanes(w, to, &elems, true)
    }

    /// The low bits of the elements, integers in lanes `w`, in the first
    /// lanes `to`, narrower, of a vector of 16 bytes.
    fn narrowed_lanes(&mut self, w: Lane, to: Lane, elems: &[Value], small: Option<bool>) -> Value {
        let mut parts: Vec<Value> = vec![];
        for e in elems.chunks(w.count() as usize) {
            parts.push(self.pack(Type::Vector(w), e));
        }
        let mut w = w;
        let halve = |w: Lane| match w {
            Lane::I64 => Lane::I32,
            Lane::I32 => Lane::I16,
            _ => Lane::I8,
        };
        let pairs = |parts: &[Value]| -> Vec<(Value, Value)> {
            parts.chunks(2).map(|p| (p[0], *p.last().expect("one"))).collect()
        };
        let x86 = self.cx.arch == Arch::X86_64;
        // The even lanes, of the lanes to have.
        while w != to && (!x86 || w == Lane::I64) {
            w = halve(w);
            let t = Type::Vector(w);
            parts = pairs(&parts)
                .into_iter()
                .map(|(lo, hi)| {
                    let (lo, hi) = (self.vbitcast(lo, t), self.vbitcast(hi, t));
                    let n = w.count() as usize;
                    self.vshuffle(lo, hi, |i| if hi == lo { 2 * i % n } else { 2 * i })
                })
                .collect();
        }
        if w == to {
            return parts[0];
        }
        // The packs of x86-64 bring a number to the nearest one the lane
        // has: none is far once its high bits are gone.
        let t = Type::Vector(w);
        let unsigned = to == Lane::I8 && small != Some(true);
        if small.is_none() || small == Some(false) && to == Lane::I16 {
            for p in &mut parts {
                *p = if to == Lane::I8 {
                    let low = self.vsplat(t, 0xff);
                    self.vbin(BinOp::And, *p, low)
                } else {
                    let k = self.iconst(Type::I32, 16);
                    let up = self.vbin(BinOp::Shl, *p, k);
                    self.vbin(BinOp::AShr, up, k)
                };
            }
        }
        while w != to {
            let from = Type::Vector(w);
            w = halve(w);
            let vex = cpu::current().has(Features::AVX);
            parts = pairs(&parts)
                .into_iter()
                .map(|(lo, hi)| {
                    let asm = Asm::packed(from, lo, hi, unsigned && w == Lane::I8, vex);
                    self.push(Inst::Asm(Box::new(asm)), Some(Type::Vector(w)))
                })
                .collect();
        }
        parts[0]
    }

    /// The bits of a vector as a scalar of 4 to 16 bytes, or of one as a
    /// vector.
    pub(crate) fn scalar_bits(&mut self, from: &Ty, v: &[Value], to: &Ty) -> Option<Vec<Value>> {
        if !self.has_masks() {
            return None;
        }
        // One word of a register, or the two of an `i128`.
        let words = |fx: &Self, ty: &Ty| -> Option<Vec<Type>> {
            match fx.lay().resolve(ty).ok()? {
                Ty::Int(32) => Some(vec![Type::I32]),
                Ty::Int(64) => Some(vec![Type::I64]),
                Ty::Int(128) => Some(vec![Type::I64; 2]),
                Ty::Float => Some(vec![Type::F32]),
                Ty::Double => Some(vec![Type::F64]),
                _ => None,
            }
        };
        let size = |w: &[Type]| w.iter().map(|t| t.bytes() as usize).sum::<usize>();
        if let (Some(s), Some(w)) = (self.shape(from), words(self, to)) {
            if s.count != 1 || s.bytes() != size(&w) || !self.found_all(s, v) {
                return None;
            }
            let x = self.pack(s.vt, v);
            if let [t] = w[..] {
                return Some(vec![self.low_scalar(x, t)]);
            }
            let x = self.vbitcast(x, Type::Vector(Lane::I64));
            return Some(self.unpack(x));
        }
        let (s, w) = (self.shape(to)?, words(self, from)?);
        if s.count != 1 || s.bytes() != size(&w) || self.constants(v) || v.len() != w.len() {
            return None;
        }
        let x = match w[..] {
            [t] => {
                let lane = [Lane::I32, Lane::I64, Lane::F32, Lane::F64].into_iter().find(|l| l.ty() == t)?;
                self.low_lanes(v[0], Type::Vector(lane), s)
            }
            _ => {
                let x = self.pack(Type::Vector(Lane::I64), v);
                self.vbitcast(x, s.vt)
            }
        };
        Some(self.unpack_n(x, s.n))
    }

    // --- Reductions --------------------------------------------------------------------

    /// `llvm.vector.reduce.*` of integers held whole: half the lanes with
    /// the others until one is left.
    pub(crate) fn vector_reduce(&mut self, op: &str, ty: &Ty, v: &[Value]) -> Option<Value> {
        if !self.has_masks() {
            return None;
        }
        let s = self.shape(ty)?;
        let lane = s.vt.lane()?;
        let extreme = matches!(op, "smin" | "smax" | "umin" | "umax");
        if lane.is_float() || !(extreme || matches!(op, "add" | "and" | "or" | "xor")) || !self.found_all(s, v) {
            return None;
        }
        // Two numbers are as well compared as scalars.
        if extreme && lane == Lane::I64 && (s.count == 1 && !s.vt.is_wide() || !self.orders(lane)) {
            return None;
        }
        let mut parts: Vec<Value> = s.pieces().map(|r| self.pack(s.vt, &v[r])).collect();
        while parts.len() > 1 {
            let last = parts.split_off(parts.len() / 2);
            parts = parts.into_iter().zip(last).map(|(x, y)| self.combined(op, x, y)).collect();
        }
        let mut x = parts[0];
        if s.vt.is_wide() {
            let [lo, hi] = self.mask_halves(x);
            x = self.combined(op, lo, hi);
        }
        let vt = self.ty(x);
        let mut n = s.n.min(vt.lanes() as usize);
        while n > 1 {
            n /= 2;
            let bytes = n as u32 * lane.bytes();
            let y = match bytes {
                1 | 2 => {
                    let t = Type::Vector(if bytes == 1 { Lane::I16 } else { Lane::I32 });
                    let y = self.vbitcast(x, t);
                    let k = self.iconst(Type::I32, u64::from(8 * bytes));
                    self.vbin(BinOp::LShr, y, k)
                }
                _ => {
                    let y = self.vbitcast(x, Type::Vector(Lane::I32));
                    self.vshuffle(y, y, |i| (i + bytes as usize / 4) % 4)
                }
            };
            let y = self.vbitcast(y, vt);
            x = self.combined(op, x, y);
        }
        Some(self.push(Inst::VExtract(x, 0), Some(lane.ty())))
    }

    fn combined(&mut self, op: &str, x: Value, y: Value) -> Value {
        match op {
            "add" => self.vbin(BinOp::Add, x, y),
            "and" => self.vbin(BinOp::And, x, y),
            "or" => self.vbin(BinOp::Or, x, y),
            "xor" => self.vbin(BinOp::Xor, x, y),
            _ => self.extreme(op, x, y),
        }
    }

    /// The lesser or the greater of each lane, by the end of the name.
    pub(crate) fn extreme(&mut self, op: &str, x: Value, y: Value) -> Value {
        let c = match op {
            "smax" => ICond::Sgt,
            "smin" => ICond::Slt,
            "umax" => ICond::Ugt,
            _ => ICond::Ult,
        };
        let m = self.ordered(c, x, y);
        self.choose(m, x, y)
    }

    // --- Phis --------------------------------------------------------------------------

    /// The instructions of the function by name.
    pub(crate) fn definitions(&mut self) -> Rc<HashMap<&'m str, &'m InstKind>> {
        if self.pieces.defs.is_none() {
            let insts = self.lf.blocks.iter().flat_map(|b| &b.insts);
            self.pieces.defs = Some(Rc::new(insts.filter_map(|i| Some((i.name.as_deref()?, &i.kind))).collect()));
        }
        self.pieces.defs.clone().expect("just made")
    }
}
