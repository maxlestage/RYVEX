//! The generator of random programs: from a seed, always the same module, valid
//! (the verifier accepts it), that runs to its end in little time, and whose
//! behavior the interpreter, the optimizer and every backend must agree on.
//!
//! A program is a few functions and `main`. Each function may call those
//! generated after it (so calls make no cycle), and itself, through a depth
//! counter bounded at each entry. A function computes with integers of every
//! width, floats, memory and control flow, then folds every value it can see
//! into a checksum that it returns. `main` writes the checksum it ends with
//! as 16 hexadecimal digits with `sys write`, and returns it: its low byte is
//! the exit status.
//!
//! What the IR defines and machines do not all do by themselves is
//! generated: shifts by the width or more (the amount is taken modulo the
//! width), conversions of floats out of range or NaN to integers (they
//! saturate, NaN gives 0), next to shifts by masked amounts and conversions
//! of floats clamped between bounds that convert exactly.
//!
//! Between the statements come the shapes of code that miscompilations were
//! found in: loops that test what they just loaded, conditions of several
//! comparisons, small branches that only choose values, memory that goes
//! away (see [`shapes`]).
//!
//! What the programs avoid, because the IR leaves it open or because the
//! interpreter and the machines may disagree on it:
//!
//! - Division by zero, and `MIN / -1`: every divisor is a constant other than
//!   0 (and -1 for the signed operations), or a value with a bit forced to 1
//!   (unsigned), forced positive and non-zero, or forced negative and even
//!   (signed). The interpreter stops on both, the machines trap or not.
//! - The bits of a NaN: machines differ on its sign and payload (RISC-V and
//!   LoongArch give the canonical NaN, x86-64 a negative one, others keep the
//!   payload of an operand). A float becomes integer bits (`bitcast`, the
//!   checksum, a store that an integer load may read back) only after NaN is
//!   replaced by a constant (`select (fcmp une x, x), k, x`).
//! - Memory nothing wrote: the interpreter gives zeros, compiled code what
//!   was there. Every slot is allocated in the entry block and written before
//!   anything else: whole, or for the large ones (frames of up to 70000
//!   bytes, accessed at offsets beyond what an instruction holds) at each
//!   offset that is accessed; data objects have their bytes.
//! - Unaligned accesses (some machines trap): every access is aligned to its
//!   size; every pointer is the start of a region of 64 bytes aligned to 8,
//!   or that plus a multiple of 8 below 32 (then accessed below 32).
//! - Writes to read-only data: only writable regions are written.
//! - Addresses as numbers: pointers are compared for equality only, never
//!   folded into the checksum nor written; a slot holding a pointer is only
//!   ever read as a pointer.
//! - Slots allocated in a loop (the interpreter takes new memory at each
//!   iteration, compiled code reuses the same): there are none.
//! - Input: the programs read their input to learn values the optimizer
//!   cannot know; there is none (the interpreter has none, the executables
//!   run with stdin on /dev/null), so the reads give 0 and change nothing.
//! - Runs too long: loops have at most 34 iterations (7 when nested), a
//!   count that steps over its bound only with a comparison that stops it,
//!   recursion at most 7 levels, and calls are placed only while an estimate of the steps of the
//!   whole run stays below a bound.

pub(crate) mod shapes;

use crate::pages::{self, PAGE};
use ryvex_ir::*;

/// splitmix64: small, fast, and deterministic.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x5851_f42d_4c95_7f2d)
    }

    pub fn bits(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.bits() % n.max(1)
    }

    /// True `percent` times out of a hundred.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// The bytes of every region a pointer of a program points to.
const REGION: u32 = 64;
/// The most iterations of a nested loop, plus one.
const TRIPS: u64 = 8;
/// The most levels of recursion, plus one.
const DEPTH: u64 = 8;
/// The bound on the estimated steps of a run.
const MAX_COST: u64 = 150_000;
/// The offsets of the words of the large regions that are accessed: beyond
/// the immediate offsets of the machines (12 bits on RISC-V and LoongArch, 13
/// on SPARC, 16 on PowerPC and MIPS, 20 on s390x).
const FAR: [u32; 12] = [0, 2040, 2048, 4088, 4096, 8184, 8192, 32760, 32768, 65528, 65536, 131064];
/// The size of the large data object.
const BIG: u32 = 131_136;
/// The value a NaN is replaced by before its bits are looked at.
const NAN_STANDIN: f64 = -1.25;

const INTS: [Type; 6] = [Type::I8, Type::I16, Type::I32, Type::I32, Type::I64, Type::I64];
const FLOATS: [Type; 2] = [Type::F32, Type::F64];

/// The further results of a function whose first result is `first`: one to
/// three, or now and then four to six, which go beyond the registers of the
/// C convention on most targets. At most four integers and four floats, the
/// integers among the first six results: what every backend holds in
/// registers (s390x has four of each, SPARC64 gives each result the register
/// of its position, i686 has three general registers then six XMM ones).
fn extra_results(rng: &mut Rng, first: Type) -> Vec<Type> {
    let n = if rng.chance(25) { 4 + rng.below(3) } else { 1 + rng.below(3) };
    let (mut ints, mut floats) = if first.is_float() { (0, 1) } else { (1, 0) };
    let mut extra = vec![];
    for _ in 0..n {
        let int = ints < 4 && extra.len() + 1 < 6;
        let float = match (int, floats < 4) {
            (false, false) => break,
            (int, true) => !int || rng.chance(30),
            (true, false) => false,
        };
        if float {
            floats += 1;
            extra.push(rng.pick(&FLOATS));
        } else {
            ints += 1;
            extra.push(rng.pick(&INTS));
        }
    }
    extra
}

/// The signature of a generated function, and what a call of it costs.
#[derive(Clone, Debug)]
struct Sig {
    name: String,
    params: Vec<Type>,
    ret: Option<Type>,
    extra: Vec<Type>,
    /// Whether it calls itself; its first parameter, an `i32`, is then the
    /// depth left.
    recursive: bool,
    /// The estimated steps of a call, callees included.
    cost: u64,
}

/// Memory a pointer value points to.
#[derive(Clone, Copy, Debug)]
struct Region {
    ptr: Value,
    writable: bool,
    /// The bytes that may be accessed from the pointer.
    size: u32,
}

/// What a program is made of more: the weights of the kinds of statements
/// (see `Gen::stmt`), and how often a value is a float, drawn for each
/// program so that some are mostly floats, or calls, or memory.
#[derive(Clone, Debug)]
struct Profile {
    weights: [u32; 24],
    float_percent: u64,
}

/// The weights of an even mix.
const WEIGHTS: [u32; 24] = [6, 1, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 2, 1, 2, 1, 2, 1, 1, 1];

impl Profile {
    fn new(rng: &mut Rng) -> Profile {
        if rng.chance(40) {
            return Profile { weights: WEIGHTS, float_percent: 25 };
        }
        let mut weights = WEIGHTS.map(|w| w * rng.pick(&[0, 1, 1, 2, 4]));
        weights[0] = weights[0].max(1);
        Profile { weights, float_percent: rng.pick(&[5, 25, 50, 80]) }
    }
}

struct Gen<'r, 'f> {
    rng: &'r mut Rng,
    /// The random numbers of the shapes ([`shapes`]).
    apart: Rng,
    profile: &'r Profile,
    b: Builder<'f>,
    /// The values usable at the current point (pointers aside).
    vals: Vec<(Value, Type)>,
    /// The pointers usable at the current point.
    regions: Vec<Region>,
    /// The slots of the function holding data, folded into the checksum.
    own: Vec<Value>,
    /// The addresses of the data objects of 64 bytes.
    ro: Value,
    rw: Value,
    /// Large regions, all writable, accessed only at [`FAR`] offsets.
    far: Vec<(Value, u32)>,
    /// A slot of 8 bytes that only ever holds a pointer to a writable region.
    pcell: Value,
    /// A slot of 32 bytes for what is written with `sys write`.
    obuf: Value,
    callees: Vec<Sig>,
    me: Sig,
    /// The depth left, masked, for a recursive function.
    depth: Option<Value>,
    self_calls: u32,
    /// Statements left.
    budget: u32,
    loops: u32,
    /// The most times the current point runs per call of the function.
    mult: u64,
    /// The estimated steps of one call.
    cost: u64,
}

impl Gen<'_, '_> {
    fn spend(&mut self, steps: u64) {
        self.cost += steps * self.mult;
    }

    fn int_ty(&mut self) -> Type {
        self.rng.pick(&INTS)
    }

    fn float_ty(&mut self) -> Type {
        self.rng.pick(&FLOATS)
    }

    fn any_ty(&mut self) -> Type {
        if self.rng.chance(self.profile.float_percent) { self.float_ty() } else { self.int_ty() }
    }

    fn push(&mut self, v: Value) {
        let ty = self.b.ty(v);
        debug_assert!(ty != Type::Ptr);
        self.vals.push((v, ty));
    }

    fn value(&mut self, ty: Type) -> Value {
        let n = self.vals.iter().filter(|v| v.1 == ty).count() as u64;
        if n == 0 || self.rng.chance(8) {
            let c = self.constant(ty);
            self.vals.push((c, ty));
            return c;
        }
        // Recent values more often.
        let i = if self.rng.chance(50) { n - 1 - self.rng.below(n.min(4)) } else { self.rng.below(n) };
        self.vals.iter().filter(|v| v.1 == ty).nth(i as usize).unwrap().0
    }

    fn int_bits(&mut self, ty: Type) -> u64 {
        let bits = ty.bits() as u64;
        let min = 1u64 << (bits - 1);
        let x = match self.rng.below(11) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => 1 << self.rng.below(bits),
            4 => min,
            5 => min - 1,
            6 => (self.rng.below(256) as i64 - 128) as u64,
            7 => (1u64 << self.rng.below(bits)).wrapping_sub(1),
            8 => min.wrapping_add(self.rng.below(4)),
            _ => self.rng.bits(),
        };
        x & ty.mask()
    }

    fn float_value(&mut self, ty: Type) -> f64 {
        let f32 = ty == Type::F32;
        match self.rng.below(16) {
            0 => 0.0,
            1 => -0.0,
            2 => 1.0,
            3 => -1.5,
            4 => 0.1,
            5 => 1e10,
            6 => f64::INFINITY,
            7 => f64::NEG_INFINITY,
            8 => f64::NAN,
            9 if f32 => f32::from_bits(1) as f64,
            9 => f64::from_bits(1),
            10 if f32 => f32::MAX as f64,
            10 => f64::MAX,
            11 => 9_223_372_036_854_775_808.0,
            12 => 4_294_967_295.5,
            13 => -(self.rng.below(1 << 20) as f64) * 0.25,
            _ => (self.rng.below(2001) as f64 - 1000.0) / 8.0,
        }
    }

    fn constant(&mut self, ty: Type) -> Value {
        if ty.is_float() {
            let x = self.float_value(ty);
            self.b.fconst(ty, x)
        } else {
            let x = self.int_bits(ty);
            self.b.iconst(ty, x as i64)
        }
    }

    fn iconst(&mut self, ty: Type, x: i64) -> Value {
        self.b.iconst(ty, x)
    }

    /// A float of type `ty` without NaN: NaN replaced by a constant.
    fn canonical(&mut self, x: Value) -> Value {
        let ty = self.b.ty(x);
        let nan = self.b.fcmp(FCond::Ne, x, x);
        let k = self.b.fconst(ty, NAN_STANDIN);
        self.b.select(nan, k, x)
    }

    /// The bits of a float, NaN replaced first.
    fn float_bits(&mut self, x: Value) -> Value {
        let ty = self.b.ty(x);
        let x = self.canonical(x);
        let to = if ty == Type::F32 { Type::I32 } else { Type::I64 };
        self.b.cast(CastOp::Bitcast, x, to)
    }

    /// Any value as an `i64`, for the checksum.
    fn word(&mut self, x: Value) -> Value {
        let ty = self.b.ty(x);
        let x = if ty.is_float() { self.float_bits(x) } else { x };
        let ty = self.b.ty(x);
        if ty == Type::I64 {
            x
        } else {
            let op = if self.rng.chance(50) { CastOp::Zext } else { CastOp::Sext };
            self.b.cast(op, x, Type::I64)
        }
    }

    /// A shift amount: below the width, or any (taken modulo the width).
    fn shift_amount(&mut self, ty: Type) -> Value {
        let bits = ty.bits() as u64;
        if self.rng.chance(35) {
            let most = if self.rng.chance(80) { bits } else { 4 * bits };
            let k = self.rng.below(most) as i64;
            self.iconst(ty, k)
        } else if self.rng.chance(20) {
            self.value(ty)
        } else {
            let x = self.value(ty);
            let m = self.iconst(ty, bits as i64 - 1);
            self.b.bin(BinOp::And, x, m)
        }
    }

    /// A divisor that is not zero.
    fn unsigned_divisor(&mut self, ty: Type) -> Value {
        let bits = ty.bits() as u64;
        if self.rng.chance(35) {
            let c = self.rng.pick(&[1i64, 2, 3, 7, 10, 16, 255, -1, -7, i64::MIN]);
            let c = if c as u64 & ty.mask() == 0 { 1 << (bits - 1) } else { c };
            self.iconst(ty, c)
        } else {
            let x = self.value(ty);
            let bit = self.rng.below(bits);
            let k = self.iconst(ty, 1 << bit);
            self.b.bin(BinOp::Or, x, k)
        }
    }

    /// A divisor that is neither zero nor -1.
    fn signed_divisor(&mut self, ty: Type) -> Value {
        let bits = ty.bits() as u64;
        let min = 1i64 << (bits - 1);
        if self.rng.chance(35) {
            let c = self.rng.pick(&[1i64, 2, 3, 5, 7, -2, -3, -7, 16, -16, min.wrapping_sub(1), min]);
            self.iconst(ty, c)
        } else if self.rng.chance(50) {
            // Positive: the sign cleared, a bit set.
            let x = self.value(ty);
            let m = self.iconst(ty, min.wrapping_sub(1));
            let x = self.b.bin(BinOp::And, x, m);
            let bit = self.rng.below(bits - 1);
            let k = self.iconst(ty, 1 << bit);
            self.b.bin(BinOp::Or, x, k)
        } else {
            // Negative and even.
            let x = self.value(ty);
            let s = self.iconst(ty, min);
            let x = self.b.bin(BinOp::Or, x, s);
            let m = self.iconst(ty, !1);
            self.b.bin(BinOp::And, x, m)
        }
    }

    fn int_binary(&mut self) {
        use BinOp::*;
        let ty = self.int_ty();
        let op = self.rng.pick(&[Add, Sub, Mul, And, Or, Xor, Shl, LShr, AShr, SDiv, UDiv, SRem, URem, Add, Mul, Sub]);
        // The high half of a product, of two `i64` only.
        let op = match self.rng.below(8) {
            0 if ty == Type::I64 => self.rng.pick(&[UMulH, SMulH]),
            _ => op,
        };
        let a = self.value(ty);
        let b = match op {
            Shl | LShr | AShr => self.shift_amount(ty),
            SDiv | SRem => self.signed_divisor(ty),
            UDiv | URem => self.unsigned_divisor(ty),
            _ if self.rng.chance(25) => self.constant(ty),
            _ => self.value(ty),
        };
        let v = self.b.bin(op, a, b);
        self.push(v);
        self.spend(3);
    }

    fn int_unary(&mut self) {
        let ty = self.int_ty();
        let a = self.value(ty);
        let words = matches!(ty, Type::I32 | Type::I64);
        let op = if words && self.rng.chance(40) {
            self.rng.pick(&[UnOp::Ctz, UnOp::Clz, UnOp::Bswap])
        } else {
            self.rng.pick(&[UnOp::Neg, UnOp::Not])
        };
        let v = self.b.unary(op, a);
        self.push(v);
        self.spend(1);
    }

    /// A condition: a comparison, or any integer (true when not zero).
    fn condition(&mut self) -> Value {
        self.spend(2);
        match self.rng.below(10) {
            0..=5 => {
                let ty = self.int_ty();
                let c = self.rng.pick(ICond::ALL);
                let a = self.value(ty);
                let b = if self.rng.chance(30) { self.constant(ty) } else { self.value(ty) };
                self.b.icmp(c, a, b)
            }
            6 | 7 => {
                let ty = self.float_ty();
                let c = self.rng.pick(FCond::ALL);
                let a = self.value(ty);
                let b = self.value(ty);
                self.b.fcmp(c, a, b)
            }
            8 if self.regions.len() > 1 => {
                // Pointers, for equality only: the regions are distinct.
                let a = self.rng.pick(&self.regions).ptr;
                let b = self.rng.pick(&self.regions).ptr;
                let c = self.rng.pick(&[ICond::Eq, ICond::Ne]);
                self.b.icmp(c, a, b)
            }
            _ => {
                let ty = self.int_ty();
                self.value(ty)
            }
        }
    }

    fn compare(&mut self) {
        let c = self.condition();
        let c = if self.b.ty(c) == Type::I8 {
            c
        } else {
            let ty = self.b.ty(c);
            let z = self.iconst(ty, 0);
            self.b.icmp(ICond::Ne, c, z)
        };
        self.push(c);
        if self.rng.chance(40) {
            let to = self.rng.pick(&[Type::I16, Type::I32, Type::I64]);
            let op = if self.rng.chance(50) { CastOp::Zext } else { CastOp::Sext };
            let w = self.b.cast(op, c, to);
            self.push(w);
        }
    }

    fn select(&mut self) {
        let c = self.condition();
        if self.rng.chance(15) && self.regions.len() > 1 {
            let a = self.rng.pick(&self.regions);
            let b = self.rng.pick(&self.regions);
            let p = self.b.select(c, a.ptr, b.ptr);
            let writable = a.writable && b.writable;
            self.regions.push(Region { ptr: p, writable, size: a.size.min(b.size) });
            return;
        }
        let ty = self.any_ty();
        let (x, y) = (self.value(ty), self.value(ty));
        let c = self.wider(c);
        let v = self.b.select(c, x, y);
        self.push(v);
        self.spend(1);
    }

    fn int_cast(&mut self) {
        let from = self.int_ty();
        let mut to = self.int_ty();
        if to == from {
            to = if from == Type::I64 { Type::I8 } else { Type::I64 };
        }
        let x = self.value(from);
        let op = if to.bits() < from.bits() {
            CastOp::Trunc
        } else if self.rng.chance(50) {
            CastOp::Zext
        } else {
            CastOp::Sext
        };
        let v = self.b.cast(op, x, to);
        self.push(v);
        if self.rng.chance(10) {
            let c = self.b.push(Inst::Copy(v), Some(to));
            self.push(c);
        }
        self.spend(1);
    }

    fn float_binary(&mut self) {
        let ty = self.float_ty();
        let op = self.rng.pick(&[BinOp::FAdd, BinOp::FSub, BinOp::FMul, BinOp::FDiv]);
        let a = self.value(ty);
        let b = self.value(ty);
        let v = self.b.bin(op, a, b);
        self.push(v);
        self.spend(1);
    }

    fn float_unary(&mut self) {
        let ty = self.float_ty();
        let a = self.value(ty);
        let op = self.rng.pick(&[
            UnOp::FNeg,
            UnOp::FSqrt,
            UnOp::FSqrt,
            UnOp::FFloor,
            UnOp::FCeil,
            UnOp::FTrunc,
            UnOp::FNearest,
            UnOp::FRound,
            UnOp::FRint,
        ]);
        let v = self.b.unary(op, a);
        self.push(v);
        self.spend(1);
    }

    fn int_to_float(&mut self) {
        let from = self.int_ty();
        let to = self.float_ty();
        let x = self.value(from);
        let op = if self.rng.chance(50) { CastOp::SIToF } else { CastOp::UIToF };
        let v = self.b.cast(op, x, to);
        self.push(v);
        self.spend(1);
    }

    /// A conversion to an integer, often of a float clamped to what
    /// converts, else saturating.
    fn float_to_int(&mut self) {
        let from = self.float_ty();
        let to = self.int_ty();
        let signed = self.rng.chance(50);
        let x = self.value(from);
        let op = if signed { CastOp::FToSI } else { CastOp::FToUI };
        if self.rng.chance(30) {
            let v = self.b.cast(op, x, to);
            self.push(v);
            return self.spend(1);
        }
        let (lo, hi) = int_range(from, to, signed, self.rng.chance(20));
        let hi = self.b.fconst(from, hi);
        let lo = self.b.fconst(from, lo);
        let below = self.b.fcmp(FCond::Lt, x, hi);
        let x = self.b.select(below, x, hi);
        let above = self.b.fcmp(FCond::Gt, x, lo);
        let x = self.b.select(above, x, lo);
        let v = self.b.cast(op, x, to);
        self.push(v);
        self.spend(6);
    }

    fn float_resize(&mut self) {
        let v = if self.rng.chance(50) {
            let x = self.value(Type::F32);
            self.b.cast(CastOp::FExt, x, Type::F64)
        } else {
            let x = self.value(Type::F64);
            self.b.cast(CastOp::FTrunc, x, Type::F32)
        };
        self.push(v);
        self.spend(1);
    }

    fn float_compare(&mut self) {
        let ty = self.float_ty();
        let (a, b) = (self.value(ty), self.value(ty));
        let c = self.b.fcmp(self.rng.pick(FCond::ALL), a, b);
        self.push(c);
        self.spend(1);
    }

    fn bitcast(&mut self) {
        let v = if self.rng.chance(50) {
            let (from, to) = if self.rng.chance(50) { (Type::I32, Type::F32) } else { (Type::I64, Type::F64) };
            let x = self.value(from);
            self.b.cast(CastOp::Bitcast, x, to)
        } else {
            let ty = self.float_ty();
            let x = self.value(ty);
            self.float_bits(x)
        };
        self.push(v);
        self.spend(3);
    }

    /// A region to read (any) or to write (a writable one).
    fn region(&mut self, write: bool) -> Option<Region> {
        let candidates: Vec<Region> = self.regions.iter().copied().filter(|r| r.writable || !write).collect();
        if candidates.is_empty() { None } else { Some(self.rng.pick(&candidates)) }
    }

    /// A whole writable region, which a callee or the pointer cell may be
    /// given: they take it for one.
    fn whole_region(&mut self) -> Value {
        let candidates: Vec<Value> =
            self.regions.iter().filter(|r| r.writable && r.size == REGION).map(|r| r.ptr).collect();
        self.rng.pick(&candidates)
    }

    fn memory(&mut self) {
        let write = self.rng.chance(50);
        let Some(r) = self.region(write) else { return self.int_binary() };
        let ty = if self.rng.chance(20) { self.float_ty() } else { self.int_ty() };
        let n = ty.bytes();
        // Often the first bytes, so that accesses of several widths overlap.
        let room = if self.rng.chance(50) { 16 } else { r.size };
        let off = (self.rng.below((room / n) as u64) as u32 * n) as i32;
        if write {
            let mut x = self.value(ty);
            if ty.is_float() {
                x = self.canonical(x);
            }
            self.b.store(x, r.ptr, off);
        } else {
            let v = self.b.load(ty, r.ptr, off);
            self.push(v);
            // A narrow load widened at once, as loads that extend.
            if ty.is_int() && ty != Type::I64 && self.rng.chance(40) {
                let to = if ty == Type::I32 { Type::I64 } else { self.rng.pick(&[Type::I32, Type::I64]) };
                let op = if self.rng.chance(50) { CastOp::Zext } else { CastOp::Sext };
                let w = self.b.cast(op, v, to);
                self.push(w);
            }
        }
        self.spend(1);
    }

    /// A check that cannot fail, its other way a `trap`: what the
    /// optimizer may prove, and code that must never run.
    fn check(&mut self) {
        let ty = self.int_ty();
        let x = self.value(ty);
        let ok = match self.rng.below(4) {
            0 => {
                let k = self.int_bits(ty);
                let m = self.iconst(ty, k as i64);
                let y = self.b.bin(BinOp::And, x, m);
                self.b.icmp(ICond::Ule, y, m)
            }
            1 => {
                let k = self.int_bits(ty) | 1;
                let m = self.iconst(ty, k as i64);
                let y = self.b.bin(BinOp::Or, x, m);
                let z = self.iconst(ty, 0);
                self.b.icmp(ICond::Ne, y, z)
            }
            2 => {
                let d = self.unsigned_divisor(ty);
                let y = self.b.bin(BinOp::URem, x, d);
                self.b.icmp(ICond::Ult, y, d)
            }
            _ => {
                let y = self.b.bin(BinOp::Xor, x, x);
                let z = self.iconst(ty, 0);
                self.b.icmp(ICond::Eq, y, z)
            }
        };
        let fine = self.b.new_block();
        let trap = self.b.new_block();
        if self.rng.chance(50) {
            self.b.br(ok, fine, trap);
        } else {
            let not = self.iconst(Type::I8, 1);
            let bad = self.b.bin(BinOp::Xor, ok, not);
            self.b.br(bad, trap, fine);
        }
        self.b.switch_to(trap);
        self.b.term(Term::Trap);
        self.b.switch_to(fine);
        self.spend(4);
    }

    /// A call of `memcpy` (between regions that cannot overlap: two slots
    /// of the function, or one and a data object), `memmove`, `memset` or
    /// `memcmp`, provided by the interpreter and by the runtime of the
    /// executables.
    fn memory_call(&mut self) {
        let len = if self.rng.chance(50) {
            let k = self.rng.below(REGION as u64 / 2 + 1) as i64;
            self.iconst(Type::I64, k)
        } else {
            let x = self.value(Type::I64);
            let m = self.iconst(Type::I64, REGION as i64 / 2 - 1);
            self.b.bin(BinOp::And, x, m)
        };
        let len64 = |g: &mut Self| {
            if g.rng.chance(50) { g.iconst(Type::I64, REGION as i64) } else { len }
        };
        match self.rng.below(4) {
            0 => {
                let mut places = self.own.clone();
                places.push(self.rw);
                let dst = self.rng.pick(&places);
                places.retain(|&p| p != dst);
                places.push(self.ro);
                let src = self.rng.pick(&places);
                let n = len64(self);
                self.b.call("memcpy", vec![dst, src, n], Some(Type::Ptr));
            }
            1 => {
                let dst = self.whole_region();
                let src = self.region(false).expect("a region");
                let n = if src.size == REGION { len64(self) } else { len };
                self.b.call("memmove", vec![dst, src.ptr, n], Some(Type::Ptr));
            }
            2 => {
                let dst = self.region(true).expect("a writable region");
                let byte = self.value(Type::I32);
                let n = if dst.size == REGION { len64(self) } else { len };
                self.b.call("memset", vec![dst.ptr, byte, n], Some(Type::Ptr));
            }
            _ => {
                let a = self.region(false).expect("a region");
                let b = self.region(false).expect("a region");
                let r = self.b.call("memcmp", vec![a.ptr, b.ptr, len], Some(Type::I32));
                self.push(r);
            }
        }
        self.spend(4 * REGION as u64);
    }

    /// An access to a large region, far from its start.
    fn far_memory(&mut self) {
        if self.far.is_empty() {
            return self.memory();
        }
        let (p, size) = self.rng.pick(&self.far);
        let offs: Vec<u32> = FAR.iter().copied().filter(|&o| o + 8 <= size).collect();
        let ty = if self.rng.chance(20) { self.float_ty() } else { self.int_ty() };
        let n = ty.bytes();
        let off = (self.rng.pick(&offs) + self.rng.below((8 / n) as u64) as u32 * n) as i32;
        if self.rng.chance(50) {
            let mut x = self.value(ty);
            if ty.is_float() {
                x = self.canonical(x);
            }
            self.b.store(x, p, off);
        } else {
            let v = self.b.load(ty, p, off);
            self.push(v);
        }
        self.spend(1);
    }

    /// The pointer cell: a pointer stored, or read back.
    fn pointer(&mut self) {
        match self.rng.below(4) {
            3 => {
                // An address written in a data object by the linker: the
                // start of `rw` or `ro`, or inside `rw` or `big`.
                let k = self.rng.below(4) as i32;
                let t = self.b.addr("ptrs");
                let p = self.b.load(Type::Ptr, t, 8 * k);
                let (writable, size) =
                    [(true, REGION), (false, REGION), (true, REGION / 2), (true, REGION / 2)][k as usize];
                self.regions.push(Region { ptr: p, writable, size });
            }
            0 => {
                let p = self.whole_region();
                self.b.store(p, self.pcell, 0);
            }
            1 => {
                let p = self.b.load(Type::Ptr, self.pcell, 0);
                self.regions.push(Region { ptr: p, writable: true, size: REGION });
            }
            _ => {
                // A pointer inside a region: plus (x & 3) * 8.
                let Some(r) = self.region(false) else { return };
                if r.size < REGION {
                    return;
                }
                let x = self.value(Type::I64);
                let m = self.iconst(Type::I64, 3);
                let x = self.b.bin(BinOp::And, x, m);
                let k = self.iconst(Type::I64, 3);
                let x = self.b.bin(BinOp::Shl, x, k);
                let a = self.b.cast(CastOp::Bitcast, r.ptr, Type::I64);
                let a = self.b.bin(BinOp::Add, a, x);
                let p = self.b.cast(CastOp::Bitcast, a, Type::Ptr);
                self.regions.push(Region { ptr: p, writable: r.writable, size: REGION / 2 });
            }
        }
        self.spend(5);
    }

    /// Writes 1 to 8 bytes of a value.
    fn output(&mut self) {
        let x = self.value(Type::I64);
        let x = if self.rng.chance(50) {
            // A printable byte.
            let m = self.iconst(Type::I64, 63);
            let base = self.iconst(Type::I64, 48);
            let x = self.b.bin(BinOp::And, x, m);
            self.b.bin(BinOp::Add, x, base)
        } else {
            x
        };
        self.b.store(x, self.obuf, 0);
        let fd = self.iconst(Type::I32, 1);
        let n = 1 + self.rng.below(8) as i64;
        let len = self.iconst(Type::I64, n);
        let r = self.b.sys(SysOp::Write, vec![fd, self.obuf, len]);
        self.push(r);
        self.spend(10);
    }

    fn call(&mut self) {
        let budget = MAX_COST.saturating_sub(self.cost);
        let mult = self.mult;
        let choices: Vec<usize> =
            (0..self.callees.len()).filter(|&i| self.callees[i].cost.saturating_mul(mult) <= budget / 2).collect();
        if choices.is_empty() {
            return self.int_binary();
        }
        let sig = self.callees[self.rng.pick(&choices)].clone();
        let args = self.arguments(&sig.params);
        let v = if self.rng.chance(20) {
            let p = self.b.addr(sig.name.clone());
            self.b.call_ind(p, args, sig.ret)
        } else if self.rng.chance(15) {
            // Through the table of the functions, which the linker fills.
            let t = self.b.addr("fns");
            let i: i32 = sig.name[1..].parse().expect("a function f<n>");
            let p = self.b.load(Type::Ptr, t, 8 * i);
            self.b.call_ind(p, args, sig.ret)
        } else {
            self.b.call(sig.name.clone(), args, sig.ret)
        };
        if sig.ret.is_some() {
            self.push(v);
        }
        for (n, &ty) in sig.extra.iter().enumerate() {
            let r = self.b.push(Inst::Result(v, n as u32 + 1), Some(ty));
            self.push(r);
        }
        self.spend(sig.cost + sig.params.len() as u64);
    }

    fn arguments(&mut self, params: &[Type]) -> Vec<Value> {
        params.iter().map(|&t| if t == Type::Ptr { self.whole_region() } else { self.value(t) }).collect()
    }

    /// The call of the function by itself, with one level less: at most one
    /// per run of the function.
    fn recurse(&mut self) {
        let Some(depth) = self.depth else { return self.int_binary() };
        self.self_calls -= 1;
        let zero = self.iconst(Type::I32, 0);
        let more = self.b.icmp(ICond::Ne, depth, zero);
        let me = self.me.clone();
        // What the join gets when the call is not made, chosen here.
        let pre_ret = me.ret.map(|t| self.value(t));
        let pre_extra: Vec<Value> = me.extra.iter().map(|&t| self.value(t)).collect();
        let pre = self.b.block;
        let call = self.b.new_block();
        let join = self.b.new_block();
        self.b.br(more, call, join);
        self.b.switch_to(call);
        let scope = (self.vals.len(), self.regions.len());
        let one = self.iconst(Type::I32, 1);
        let d = self.b.bin(BinOp::Sub, depth, one);
        let mut args = vec![d];
        args.extend(self.arguments(&me.params[1..]));
        let v = self.b.call(me.name, args, me.ret);
        let mut extras = vec![];
        for (n, &ty) in me.extra.iter().enumerate() {
            extras.push(self.b.push(Inst::Result(v, n as u32 + 1), Some(ty)));
        }
        let from_call = self.b.block;
        self.b.jump(join);
        self.vals.truncate(scope.0);
        self.regions.truncate(scope.1);
        self.b.switch_to(join);
        if let (Some(ty), Some(x)) = (me.ret, pre_ret) {
            let phi = self.b.phi(ty, vec![(pre, x), (from_call, v)]);
            self.push(phi);
        }
        for ((r, &ty), x) in extras.into_iter().zip(&me.extra).zip(pre_extra) {
            let phi = self.b.phi(ty, vec![(pre, x), (from_call, r)]);
            self.push(phi);
        }
        self.spend(5);
    }

    fn stmts(&mut self, n: u32) {
        for _ in 0..n {
            if self.budget == 0 {
                break;
            }
            self.stmt();
            self.more();
        }
    }

    fn stmt(&mut self) {
        self.budget = self.budget.saturating_sub(1);
        let room = self.budget > 3;
        let total: u64 = self.profile.weights.iter().map(|&w| w as u64).sum();
        let mut pick = self.rng.below(total);
        let kind = self
            .profile
            .weights
            .iter()
            .position(|&w| {
                let hit = pick < w as u64;
                pick = pick.saturating_sub(w as u64);
                hit
            })
            .unwrap_or(0);
        match kind {
            1 => self.int_unary(),
            2 => self.compare(),
            3 => self.select(),
            4 => self.int_cast(),
            5 => self.float_binary(),
            6 => self.float_unary(),
            7 => self.int_to_float(),
            8 => self.float_to_int(),
            9 => self.float_resize(),
            10 => self.float_compare(),
            11 => self.bitcast(),
            12 => self.memory(),
            13 => self.far_memory(),
            14 => self.pointer(),
            15 => self.output(),
            16 if !self.callees.is_empty() => self.call(),
            17 if self.self_calls > 0 && self.loops == 0 => self.recurse(),
            18 if room => self.diamond(),
            19 if room => self.switch(),
            20 if room && self.mult <= 4 * TRIPS => self.counted_loop(),
            // Not from main, which ends with the checksum.
            21 if self.budget > 2 && self.me.name != "main" => self.early_return(),
            22 => self.memory_call(),
            23 => self.check(),
            _ => self.int_binary(),
        }
    }

    /// The values a block ending in a jump to a join gives to its phis.
    fn phi_values(&mut self, types: &[Option<Type>]) -> Vec<Value> {
        types
            .iter()
            .map(|t| match t {
                Some(t) => self.value(*t),
                None => self.region(false).expect("a region").ptr,
            })
            .collect()
    }

    /// The types of phis at a join: `None` is a pointer to a readable region.
    fn phi_types(&mut self) -> Vec<Option<Type>> {
        (0..1 + self.rng.below(3)).map(|_| if self.rng.chance(10) { None } else { Some(self.any_ty()) }).collect()
    }

    fn join_phis(&mut self, types: &[Option<Type>], ends: Vec<(Block, Vec<Value>)>) {
        for (i, t) in types.iter().enumerate() {
            let incoming: Vec<(Block, Value)> = ends.iter().map(|(b, vs)| (*b, vs[i])).collect();
            match t {
                Some(t) => {
                    let phi = self.b.phi(*t, incoming);
                    self.push(phi);
                }
                None => {
                    let phi = self.b.phi(Type::Ptr, incoming);
                    // Readable only, and below 32 bytes: a pointer to
                    // read-only data, or inside a region, may come in.
                    self.regions.push(Region { ptr: phi, writable: false, size: REGION / 2 });
                }
            }
        }
    }

    fn diamond(&mut self) {
        let c = self.condition();
        let then = self.b.new_block();
        let other = self.b.new_block();
        let join = self.b.new_block();
        self.branch(c, then, other);
        let types = self.phi_types();
        let scope = (self.vals.len(), self.regions.len());
        let mut ends = vec![];
        for side in [then, other] {
            self.b.switch_to(side);
            if !(side == other && self.rng.chance(30)) {
                let n = 1 + self.rng.below(4) as u32;
                self.stmts(n);
            }
            self.sink(scope.0);
            let vs = self.phi_values(&types);
            ends.push((self.b.block, vs));
            self.b.jump(join);
            self.vals.truncate(scope.0);
            self.regions.truncate(scope.1);
        }
        self.b.switch_to(join);
        self.join_phis(&types, ends);
    }

    /// A switch: a few scattered cases, or many dense ones (a jump table)
    /// sharing their blocks.
    fn switch(&mut self) {
        let ty = self.int_ty();
        let x = self.value(ty);
        let dense = self.rng.chance(40);
        let x = if self.rng.chance(50) {
            let m = self.iconst(ty, if dense { 15 } else { 3 });
            self.b.bin(BinOp::And, x, m)
        } else {
            x
        };
        let mut cases: Vec<u64> = vec![];
        if dense {
            let base = if self.rng.chance(60) { 0 } else { self.int_bits(ty) };
            for i in 0..4 + self.rng.below(13) {
                let k = base.wrapping_add(i) & ty.mask();
                if !cases.contains(&k) {
                    cases.push(k);
                }
            }
        } else {
            for _ in 0..1 + self.rng.below(5) {
                let k = if self.rng.chance(60) { self.rng.below(5) } else { self.int_bits(ty) };
                if !cases.contains(&k) {
                    cases.push(k);
                }
            }
        }
        let join = self.b.new_block();
        // The default may go straight to the join.
        let direct = self.rng.chance(25);
        let blocks = if dense { 1 + self.rng.below(cases.len().min(6) as u64) as usize } else { cases.len() };
        let targets: Vec<Block> = (0..blocks + !direct as usize).map(|_| self.b.new_block()).collect();
        let types = self.phi_types();
        let mut ends = vec![];
        let default = if direct {
            let vs = self.phi_values(&types);
            ends.push((self.b.block, vs));
            join
        } else {
            *targets.last().unwrap()
        };
        let table: Vec<(u64, Block)> = cases
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, targets[if i < blocks { i } else { self.rng.below(blocks as u64) as usize }]))
            .collect();
        self.b.term(Term::Switch(x, table, default));
        self.spend(3);
        let scope = (self.vals.len(), self.regions.len());
        for &t in &targets {
            self.b.switch_to(t);
            let n = self.rng.below(3) as u32;
            self.stmts(n);
            self.sink(scope.0);
            let vs = self.phi_values(&types);
            ends.push((self.b.block, vs));
            self.b.jump(join);
            self.vals.truncate(scope.0);
            self.regions.truncate(scope.1);
        }
        self.b.switch_to(join);
        self.join_phis(&types, ends);
    }

    /// A loop of a bounded count, up or down, by steps of 1 to 3, with
    /// values carried around it, and maybe a way out in the middle.
    fn counted_loop(&mut self) {
        let cty = self.rng.pick(&[Type::I8, Type::I32, Type::I32, Type::I64]);
        // Up to 7 iterations, or up to 32 in a loop not nested (for the
        // unrolling of loops whose count is not known).
        let trips = if self.mult == 1 && self.rng.chance(25) { 4 * TRIPS } else { TRIPS };
        let n = if self.rng.chance(40) {
            let k = self.rng.below(trips) as i64;
            self.iconst(cty, k)
        } else {
            let x = self.value(cty);
            let m = self.iconst(cty, trips as i64 - 1);
            self.b.bin(BinOp::And, x, m)
        };
        let down = self.rng.chance(40);
        let zero = self.iconst(cty, 0);
        // Counting up: from 0 by 1, or from elsewhere by more.
        let (from, by) = if down || self.rng.chance(60) {
            (0, 1)
        } else {
            (self.rng.pick(&[-2, 0, 1, 3]), self.rng.pick(&[1, 2, 3]))
        };
        let one = self.iconst(cty, by);
        let start = if down { n } else { self.iconst(cty, from) };
        let most = if self.rng.chance(20) { 8 } else { 3 };
        let types: Vec<Type> = (0..1 + self.rng.below(most)).map(|_| self.any_ty()).collect();
        let inits: Vec<Value> = types.iter().map(|&t| self.value(t)).collect();
        let pre = self.b.block;
        let head = self.b.new_block();
        let body = self.b.new_block();
        let exit = self.b.new_block();
        self.b.jump(head);
        self.b.switch_to(head);
        let i = self.b.phi(cty, vec![(pre, start)]);
        let accs: Vec<Value> = types.iter().zip(&inits).map(|(&t, &x)| self.b.phi(t, vec![(pre, x)])).collect();
        let more = if down {
            let c = self.rng.pick(&[ICond::Ne, ICond::Ugt, ICond::Sgt]);
            self.b.icmp(c, i, zero)
        } else {
            // `ne` only when the count reaches the bound exactly, `ult` only
            // from a positive start.
            let c = if (from, by) == (0, 1) {
                self.rng.pick(&[ICond::Ne, ICond::Ult, ICond::Slt, ICond::Sle])
            } else if from >= 0 {
                self.rng.pick(&[ICond::Ult, ICond::Slt, ICond::Sle])
            } else {
                self.rng.pick(&[ICond::Slt, ICond::Sle])
            };
            self.b.icmp(c, i, n)
        };
        self.b.br(more, body, exit);
        self.b.switch_to(body);
        let scope = (self.vals.len(), self.regions.len());
        self.vals.push((i, cty));
        for (&a, &t) in accs.iter().zip(&types) {
            self.vals.push((a, t));
        }
        self.loops += 1;
        self.mult *= trips + 3;
        self.spend(4);
        let count = 1 + self.rng.below(5) as u32;
        self.stmts(count);
        let mut brk = None;
        if self.rng.chance(30) {
            let c = self.condition();
            let c = self.wider(c);
            let vs: Vec<Value> = types.iter().map(|&t| self.value(t)).collect();
            let cont = self.b.new_block();
            brk = Some((self.b.block, vs));
            self.b.br(c, exit, cont);
            self.b.switch_to(cont);
            let count = self.rng.below(3) as u32;
            self.stmts(count);
        }
        let mut next = vec![];
        for (&a, &t) in accs.iter().zip(&types) {
            // Sometimes another phi of the loop as it is: the phis then
            // exchange their values, as a cycle of copies.
            let others: Vec<Value> = accs.iter().zip(&types).filter(|p| *p.1 == t && *p.0 != a).map(|p| *p.0).collect();
            if !others.is_empty() && self.rng.chance(40) {
                next.push(self.rng.pick(&others));
                continue;
            }
            let x = self.value(t);
            let v = if t.is_float() {
                let op = self.rng.pick(&[BinOp::FAdd, BinOp::FMul, BinOp::FSub]);
                self.b.bin(op, a, x)
            } else {
                let op = self.rng.pick(&[BinOp::Add, BinOp::Xor, BinOp::Sub, BinOp::Mul]);
                self.b.bin(op, a, x)
            };
            next.push(v);
        }
        self.sink(scope.0);
        let step = if down { BinOp::Sub } else { BinOp::Add };
        let i2 = self.b.bin(step, i, one);
        let latch = self.b.block;
        self.b.jump(head);
        for (phi, v) in std::iter::once((i, i2)).chain(accs.iter().copied().zip(next)) {
            if let Inst::Phi(incoming) = self.b.func.inst_mut(phi) {
                incoming.push((latch, v));
            }
        }
        self.mult /= trips + 3;
        self.loops -= 1;
        self.vals.truncate(scope.0);
        self.regions.truncate(scope.1);
        self.b.switch_to(exit);
        match brk {
            Some((from, vs)) => {
                for ((&a, &t), x) in accs.iter().zip(&types).zip(vs) {
                    let phi = self.b.phi(t, vec![(head, a), (from, x)]);
                    self.push(phi);
                }
            }
            None => {
                for (&a, &t) in accs.iter().zip(&types) {
                    self.vals.push((a, t));
                }
            }
        }
    }

    /// The value the function returns, of its type, and its further results.
    fn ret_values(&mut self) -> Option<Value> {
        for (n, ty) in self.me.extra.clone().into_iter().enumerate() {
            let x = self.value(ty);
            self.b.push(Inst::RetExtra(n as u32 + 1, x), None);
        }
        self.me.ret.map(|t| self.value(t))
    }

    fn early_return(&mut self) {
        let c = self.condition();
        let out = self.b.new_block();
        let rest = self.b.new_block();
        if self.rng.chance(50) {
            self.branch(c, out, rest);
        } else {
            self.branch(c, rest, out);
        }
        self.b.switch_to(out);
        let scope = (self.vals.len(), self.regions.len());
        let r = self.ret_values();
        self.b.ret(r);
        self.vals.truncate(scope.0);
        self.regions.truncate(scope.1);
        self.b.switch_to(rest);
    }

    /// Folds the values made since `from` into the first word of the first
    /// slot, which the checksum reads: what a branch or a loop computes
    /// matters even when no phi takes it.
    fn sink(&mut self, from: usize) {
        if self.vals.len() <= from || self.rng.chance(15) {
            return;
        }
        let slot = self.own[0];
        let k = self.iconst(Type::I64, 0x9e37_79b9);
        let mut r = self.b.load(Type::I64, slot, 0);
        let vals: Vec<Value> = self.vals[from..].iter().map(|v| v.0).collect();
        for x in vals {
            let x = self.word(x);
            let m = self.b.bin(BinOp::Mul, r, k);
            r = self.b.bin(BinOp::Xor, m, x);
        }
        self.b.store(r, slot, 0);
        self.spend(3 * (self.vals.len() - from) as u64);
    }

    /// Folds every value in scope, and the data of the slots, into an `i64`.
    fn checksum(&mut self) -> Value {
        let mut r = self.iconst(Type::I64, 0x1234_5678_9abc_def1);
        let k = self.iconst(Type::I64, 0x100_0000_01b3);
        for (x, _) in self.vals.clone() {
            let x = self.word(x);
            let m = self.b.bin(BinOp::Mul, r, k);
            r = self.b.bin(BinOp::Xor, m, x);
        }
        for s in self.own.clone() {
            for off in (0..REGION as i32).step_by(8) {
                let x = self.b.load(Type::I64, s, off);
                let m = self.b.bin(BinOp::Mul, r, k);
                r = self.b.bin(BinOp::Add, m, x);
            }
        }
        r
    }
}

/// The bounds a float is clamped to before its conversion to `to`: both
/// convert exactly, the upper one is the greatest float below the first
/// integer out of range. `fraction`: a lower bound in (-1, 0) for unsigned
/// conversions, which truncate it to 0.
fn int_range(from: Type, to: Type, signed: bool, fraction: bool) -> (f64, f64) {
    let p = if from == Type::F32 { 24 } else { 53 };
    let k = if signed { to.bits() as i32 - 1 } else { to.bits() as i32 };
    let hi = 2f64.powi(k) - 2f64.powi(k - p);
    let lo = if signed {
        -(2f64.powi(k))
    } else if fraction {
        -0.75
    } else {
        0.0
    };
    (lo, hi)
}

/// Generates the body of a function; gives its estimated cost.
fn function(
    rng: &mut Rng,
    profile: &Profile,
    sig: &Sig,
    callees: Vec<Sig>,
    budget: u32,
    main: bool,
) -> (Function, u64) {
    let mut f = Function::new(sig.name.clone(), sig.params.clone(), sig.ret);
    f.extra_rets = sig.extra.clone();
    if !main {
        f.linkage = if rng.chance(20) { Linkage::Export } else { Linkage::Local };
        f.inline = match rng.below(10) {
            0 => Inline::Never,
            1 if !sig.recursive => Inline::Always,
            2 | 3 => Inline::Hint,
            _ => Inline::Auto,
        };
    }
    let mut b = Builder::new(&mut f);
    if main {
        shapes::raise_fence(&mut b);
    }
    let params = b.params();
    let mut vals = vec![];
    let mut regions = vec![];
    let mut depth = None;
    for (i, &p) in params.iter().enumerate() {
        let ty = b.ty(p);
        if sig.recursive && i == 0 {
            let m = b.iconst(Type::I32, DEPTH as i64 - 1);
            depth = Some(b.bin(BinOp::And, p, m));
        } else if ty == Type::Ptr {
            regions.push(Region { ptr: p, writable: true, size: REGION });
        } else {
            vals.push((p, ty));
        }
    }
    // The slots, written whole before anything reads them.
    let mut own = vec![];
    for _ in 0..1 + rng.below(3) {
        let s = b.slot(REGION, 8);
        for off in (0..REGION as i32).step_by(8) {
            let x = rng.bits();
            let x = b.iconst(Type::I64, x as i64);
            b.store(x, s, off);
        }
        own.push(s);
        regions.push(Region { ptr: s, writable: true, size: REGION });
    }
    // What the optimizer cannot know: reading the input, at its end (the
    // interpreter has none, the executables run with /dev/null) gives 0
    // and leaves the slots as they are.
    for &s in &own {
        if rng.chance(70) {
            let fd = b.iconst(Type::I32, 0);
            let len = b.iconst(Type::I64, REGION as i64);
            let r = b.sys(SysOp::Read, vec![fd, s, len]);
            vals.push((r, Type::I64));
            for _ in 0..rng.below(4) {
                let ty = rng.pick(&INTS);
                let off = rng.below((REGION / ty.bytes()) as u64) as i32 * ty.bytes() as i32;
                let x = b.load(ty, s, off);
                vals.push((x, ty));
            }
        }
    }
    let obuf = b.slot(32, 8);
    let zero = b.iconst(Type::I64, 0);
    for off in (0..32).step_by(8) {
        b.store(zero, obuf, off);
    }
    let pcell = b.slot(8, 8);
    b.store(own[0], pcell, 0);
    let ro = b.addr("ro");
    regions.push(Region { ptr: ro, writable: false, size: REGION });
    let rw = b.addr("rw");
    regions.push(Region { ptr: rw, writable: true, size: REGION });
    // Large regions: the data object, and a slot making a large frame,
    // written at the offsets read.
    let mut far = vec![];
    if main || rng.chance(30) {
        let big = b.addr("big");
        far.push((big, BIG));
    }
    if rng.chance(20) {
        let size = rng.pick(&[3000, 9000, 40_000, 70_000]);
        let s = b.slot(size, 8);
        for off in FAR.into_iter().filter(|&o| o + 8 <= size) {
            let x = rng.bits();
            let x = b.iconst(Type::I64, x as i64);
            b.store(x, s, off as i32);
        }
        far.push((s, size));
    }
    let apart = Rng::new(rng.clone().bits() ^ 0x5ba9_e5ba);
    let mut g = Gen {
        rng,
        apart,
        profile,
        b,
        vals,
        regions,
        own,
        ro,
        rw,
        far,
        pcell,
        obuf,
        callees,
        me: sig.clone(),
        depth,
        self_calls: if sig.recursive { 1 } else { 0 },
        budget,
        loops: 0,
        mult: 1,
        cost: 20,
    };
    while g.budget > 0 {
        g.stmt();
        g.more();
    }
    let sum = g.checksum();
    let cost = g.cost + 3 * g.vals.len() as u64 + 30;
    if main {
        // The checksum, the writable data object folded in, in hexadecimal.
        let mut r = sum;
        let k = g.iconst(Type::I64, 31);
        for off in (0..REGION as i32).step_by(8) {
            let x = g.b.load(Type::I64, rw, off);
            let m = g.b.bin(BinOp::Mul, r, k);
            r = g.b.bin(BinOp::Add, m, x);
        }
        let big = g.far[0].0;
        for off in FAR {
            let x = g.b.load(Type::I64, big, off as i32);
            let m = g.b.bin(BinOp::Mul, r, k);
            r = g.b.bin(BinOp::Add, m, x);
        }
        let mask = g.iconst(Type::I64, 15);
        let nine = g.iconst(Type::I64, 9);
        let digit = g.iconst(Type::I64, b'0' as i64);
        let letter = g.iconst(Type::I64, b'a' as i64 - 10);
        for i in 0..16 {
            let s = g.iconst(Type::I64, 60 - 4 * i);
            let d = g.b.bin(BinOp::LShr, r, s);
            let d = g.b.bin(BinOp::And, d, mask);
            let big = g.b.icmp(ICond::Ugt, d, nine);
            let base = g.b.select(big, letter, digit);
            let c = g.b.bin(BinOp::Add, d, base);
            let c = g.b.cast(CastOp::Trunc, c, Type::I8);
            g.b.store(c, obuf, i as i32);
        }
        let nl = g.iconst(Type::I8, b'\n' as i64);
        g.b.store(nl, obuf, 16);
        let fd = g.iconst(Type::I32, 1);
        let len = g.iconst(Type::I64, 17);
        g.b.sys(SysOp::Write, vec![fd, obuf, len]);
        g.b.ret(Some(r));
        return (f, cost);
    }
    for (n, ty) in g.me.extra.clone().into_iter().enumerate() {
        let x = g.value(ty);
        g.b.push(Inst::RetExtra(n as u32 + 1, x), None);
    }
    let r = match g.me.ret {
        None => None,
        Some(Type::I64) => Some(sum),
        Some(t) if t.is_int() => Some(g.b.cast(CastOp::Trunc, sum, t)),
        Some(t) => {
            if g.rng.chance(50) {
                Some(g.value(t))
            } else {
                let bits = if t == Type::F32 { g.b.cast(CastOp::Trunc, sum, Type::I32) } else { sum };
                Some(g.b.cast(CastOp::Bitcast, bits, t))
            }
        }
    };
    g.b.ret(r);
    let cost = if sig.recursive { cost * DEPTH } else { cost };
    (f, cost)
}

fn param_types(rng: &mut Rng, profile: &Profile) -> Vec<Type> {
    let n = match rng.below(10) {
        0..=3 => rng.below(5),
        4..=6 => 4 + rng.below(6),
        _ => 9 + rng.below(12),
    };
    (0..n)
        .map(|_| {
            if rng.chance(15) {
                Type::Ptr
            } else if rng.chance(profile.float_percent + 10) {
                rng.pick(&FLOATS)
            } else {
                rng.pick(&INTS)
            }
        })
        .collect()
}

/// The program of a seed.
pub fn generate(seed: u64) -> Module {
    let mut rng = Rng::new(seed);
    let mut m = Module::default();
    for (name, writable, size) in [("ro", false, REGION), ("rw", true, REGION), ("big", true, BIG)] {
        let bytes: Vec<u8> = (0..REGION).map(|_| rng.bits() as u8).collect();
        m.data.push(Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable,
            align: 8,
            bytes,
            zeros: (size - REGION) as u64,
            section: None,
            relocs: vec![],
        });
    }
    m.data.extend(shapes::data());
    let profile = Profile::new(&mut rng);
    let count = 1 + rng.below(6) as usize;
    // Addresses the linker writes: of the functions, and into data objects.
    let reloc = |offset: u32, symbol: &str, addend: i64| Reloc {
        offset,
        symbol: symbol.into(),
        addend,
        form: RelocForm::Abs64,
    };
    let fns = (0..count).map(|i| reloc(8 * i as u32, &format!("f{i}"), 0)).collect();
    let ptrs = vec![
        reloc(0, "rw", 0),
        reloc(8, "ro", 0),
        reloc(16, "rw", 16),
        reloc(24, "big", 65_536),
        // What the loops walk, and the page after it.
        reloc(shapes::WALK as u32, "walk", (PAGE - REGION) as i64),
        reloc(shapes::FENCE as u32, "walk", PAGE as i64),
    ];
    for (name, relocs) in [("fns", fns), ("ptrs", ptrs)] {
        let relocs: Vec<Reloc> = relocs;
        m.data.push(Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: vec![0; 8 * relocs.len()],
            zeros: 0,
            section: None,
            relocs,
        });
    }
    let mut sigs: Vec<Sig> = (0..count)
        .map(|i| {
            let recursive = rng.chance(20);
            let mut params = param_types(&mut rng, &profile);
            if recursive {
                params.insert(0, Type::I32);
            }
            let ret = match rng.below(10) {
                0 => None,
                1..=5 => Some(rng.pick(&INTS)),
                _ => Some(rng.pick(&FLOATS)),
            };
            let extra = match ret {
                Some(first) if rng.chance(20) => extra_results(&mut rng, first),
                _ => vec![],
            };
            Sig { name: format!("f{i}"), params, ret, extra, recursive, cost: 0 }
        })
        .collect();
    // The callees first, to know what calling them costs.
    let mut bodies = vec![];
    for i in (0..count).rev() {
        let most = if rng.chance(20) { 120 } else { 40 };
        let budget = 6 + rng.below(most) as u32;
        let (f, cost) = function(&mut rng, &profile, &sigs[i], sigs[i + 1..].to_vec(), budget, false);
        sigs[i].cost = cost;
        bodies.push(f);
    }
    let main =
        Sig { name: "main".into(), params: vec![], ret: Some(Type::I64), extra: vec![], recursive: false, cost: 0 };
    let most = if rng.chance(20) { 150 } else { 50 };
    let budget = 10 + rng.below(most) as u32;
    let (f, _) = function(&mut rng, &profile, &main, sigs, budget, true);
    m.functions.push(f);
    m.functions.extend(bodies.into_iter().rev());
    m.functions.push(pages::stand_in());
    m
}
