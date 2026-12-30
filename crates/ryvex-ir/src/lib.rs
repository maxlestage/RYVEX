//! The RYVEX intermediate representation.
//!
//! A module holds functions and data objects. A function is a graph of basic
//! blocks in SSA form: every value is defined once, by one instruction, and
//! values flowing from several predecessors meet in `phi` instructions placed at
//! the start of a block. Every instruction lives in one arena per function, and
//! a [`Value`] is the index of the instruction that defines it.
//!
//! Integers have no sign: operations say how they read their operands (`sdiv`,
//! `udiv`, `slt`, `ult`...). Pointers are 64-bit addresses, or 32-bit ones on
//! a target that has them, the IR being the same (see [`DataLayout`]). Memory
//! is reached through `load` and `store`, at an address plus a constant offset; `slot`
//! reserves memory in the frame of the function. That memory holds nothing a
//! program may count on until the function writes it: compiled code finds what
//! earlier calls left there, the interpreter finds zeros.
//!
//! The IR does not say in which order the bytes of a value lie in memory: the
//! machine the module is compiled for does (see [`ByteOrder`]). A module is
//! the same for both orders until its memory is looked at through two types:
//! a `load` narrower than the `store` it reads, the bytes of a data object
//! read as a wider value. What reasons about such bytes (the interpreter, the
//! optimizer) is told the order; without it, it takes the little-endian one,
//! that of most machines.
//!
//! The text format (see [`print`] and [`parse`]) reads:
//!
//! ```text
//! export fn @max(i64, i64) -> i64 {
//! b0:
//!   v0:i64 = param 0
//!   v1:i64 = param 1
//!   v2:i8 = icmp sgt v0, v1
//!   br v2, b1, b2
//! b1:
//!   ret v0
//! b2:
//!   ret v1
//! }
//! ```
//!
//! Exceptions are those of the system: a call may unwind when its block ends
//! with `invoke bN, bL`, which names the block that follows the call and a
//! landing block. A landing block starts with `landingpad`, whose clauses say
//! what it stops, and may end with `resume`; the function names the
//! personality routine that reads those clauses:
//!
//! ```text
//! fn @guard(ptr) personality @__gxx_personality_v0 {
//! b0:
//!   v0:ptr = param 0
//!   call_ind v0()
//!   invoke b1, b2
//! b1:
//!   ret
//! b2:
//!   v1:ptr = landingpad cleanup
//!   call @release()
//!   resume v1
//! }
//! ```

macro_rules! named_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$v:meta])* $variant:ident = $text:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$v])* $variant),* }

        impl $name {
            pub const ALL: &[$name] = &[$($name::$variant),*];

            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text),* }
            }

            pub fn from_name(s: &str) -> Option<$name> {
                Self::ALL.iter().copied().find(|x| x.name() == s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

pub mod analysis;
pub mod asm;
pub mod binary;
pub mod builder;
pub mod fingerprint;
pub mod funclets;
pub mod interp;
pub mod parse;
pub mod print;
pub mod reuse;
pub mod sha256;
pub mod siblings;
pub mod vector;
pub mod verify;

pub use asm::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace};
pub use builder::Builder;
pub use funclets::{Funclet, Funclets};

use std::fmt;

/// The order of the bytes of a value in memory: the least significant
/// first (x86-64, AArch64, RISC-V, LoongArch, PowerPC64 LE, MIPS64 EL,
/// WebAssembly) or the most significant first (s390x, MIPS64, PowerPC64,
/// SPARC64).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ByteOrder {
    #[default]
    Little,
    Big,
}

impl ByteOrder {
    /// The value of up to 8 bytes of memory, the bits above them clear.
    pub fn read(self, bytes: &[u8]) -> u64 {
        let mut buf = [0u8; 8];
        match self {
            ByteOrder::Little => {
                buf[..bytes.len()].copy_from_slice(bytes);
                u64::from_le_bytes(buf)
            }
            ByteOrder::Big => {
                buf[8 - bytes.len()..].copy_from_slice(bytes);
                u64::from_be_bytes(buf)
            }
        }
    }

    /// Writes the low `out.len()` bytes of `x` (at most 8) as they lie in
    /// memory.
    pub fn write(self, x: u64, out: &mut [u8]) {
        let n = out.len();
        match self {
            ByteOrder::Little => out.copy_from_slice(&x.to_le_bytes()[..n]),
            ByteOrder::Big => out.copy_from_slice(&x.to_be_bytes()[8 - n..]),
        }
    }

    /// Where the byte `i` of a value of `size` bytes lies in memory, the
    /// byte 0 being the least significant: its offset from the address of
    /// the value.
    pub fn byte_offset(self, i: u32, size: u32) -> u32 {
        match self {
            ByteOrder::Little => i,
            ByteOrder::Big => size - 1 - i,
        }
    }
}

/// What the machine a module is compiled for does with its memory, as far
/// as the IR can tell: the order of the bytes of a value ([`ByteOrder`]),
/// and the width of a `ptr`.
///
/// The IR text does not change with the layout: a `ptr` is the same type on
/// every target, an address that verification treats as 64 bits wide (it is
/// `bitcast` to and from `i64`, `zext`ed from and `trunc`ated to narrower
/// integers). On a target whose addresses are 32 bits (i686, RISC-V 32, ARMv7), a `ptr` holds
/// 32 bits:
///
/// - it takes 4 bytes in memory: a `load` or a `store` of a `ptr` reads or
///   writes 4 bytes ([`DataLayout::size`]);
/// - its value is taken modulo 2^32: arithmetic on `ptr` wraps at 32 bits,
///   a `bitcast` to `i64` gives the address with the upper half clear, and a
///   `bitcast` of an `i64` keeps its lower half;
/// - an address written in a data object by a relocation of 8 bytes
///   ([`RelocForm::Abs64`]) fills the first 4 bytes of the field in the
///   byte order of the target, the 4 others staying zero: a module laid out
///   for 64-bit pointers runs unchanged, a `load` of the `ptr` reading its
///   address.
///
/// A module compiled for such a target is meant to keep its addresses below
/// 2^32: the optimizer folds `ptr` arithmetic on constants as on 64 bits,
/// which gives the same address modulo 2^32, and only differs where a
/// program reads bits of an address above 32 (a `ptr` computed past 2^32
/// then shifted right, divided or `bitcast` to `i64`).
///
/// What reads memory through more than one type (the interpreter, the
/// optimizer) is given the layout of the target; a [`ByteOrder`] converts
/// into the layout of 64-bit pointers in that order, so that code written
/// for the byte order alone keeps working.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DataLayout {
    pub order: ByteOrder,
    /// The bytes of a `ptr` in memory: 8, or 4 on a 32-bit target.
    pub pointer_bytes: u32,
    /// What the address of a load or a store may hold: the optimizer
    /// weighs the computations of addresses by it.
    pub addressing: Addressing,
    /// What a choice between two values costs against a branch: the
    /// optimizer turns the small branches into `select`s where the target
    /// chooses without a jump.
    pub selects: Selects,
    /// The registers of vectors the optimizer may write loops for.
    pub vectors: Vectors,
    /// The code is to be small rather than fast (`-Os`, `-Oz`): nothing is
    /// written twice to save a jump or a call.
    pub small: bool,
    /// All the calls of a function of another module have one type
    /// (WebAssembly): none is made from one through a pointer.
    pub typed_calls: bool,
    /// An access of any alignment costs about what an aligned one does: what
    /// is written for bytes at any address may read them by words.
    pub any_address: bool,
    /// The registers that hold the first integers a function is given,
    /// where a call that ends a function may be a jump and a function that
    /// calls nothing has no frame: the optimizer puts what a function does
    /// after an early return in a function of its own. 0: it does not.
    pub given: u8,
    /// Whether functions that are the same may be one
    /// (`-fno-ipa-icf`: they stay as many as they are written).
    pub merges: bool,
}

/// The vectors of 16 bytes a target computes in registers, for the
/// optimizer to compute several turns of a loop at once
/// (`ryvex_opt::vectorize`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Vectors {
    /// None, or not from the optimizer: the loops are written as they are.
    #[default]
    None,
    /// Those of SSE2, which every x86-64 has.
    Sse2,
    /// Those of Advanced SIMD, which every AArch64 has.
    Neon,
}

/// How a target chooses between two values, as its backend writes a
/// `select`, against a conditional branch that the processor may
/// mispredict. `ryvex_opt::speculate` turns the small diamonds and
/// triangles of the code into `select`s for [`Selects::Moves`], and also
/// merges the branches of `a && b` and `a || b` for [`Selects::Compares`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Selects {
    /// With branches, or with a sequence of several instructions:
    /// RISC-V, MIPS64, LoongArch64, PowerPC64, s390x, SPARC64, the
    /// targets of 32 bits and WebAssembly as RYVEX writes them. Small
    /// branches stay branches.
    #[default]
    Branches,
    /// With a conditional move of integers (x86-64 `cmov`): the small
    /// branches that only choose values become `select`s.
    Moves,
    /// With a conditional select that also adds one, inverts or negates
    /// (AArch64 `csel`, `csinc`, `csinv`, `csneg`, `fcsel`), and a
    /// comparison made under the flags of another (`ccmp`, `fccmp`): the
    /// small branches become `select`s, and the branch of `a && b` or
    /// `a || b` on two comparisons one branch on their `and` or `or`.
    Compares,
}

/// The addresses that the loads and stores of a target compute in their
/// operands, as its backend writes them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Addressing {
    /// A base plus an index scaled by 1, 2, 4 or 8, plus a constant: x86-64
    /// and i686 (`[base + index * 8 + 16]`), AArch64 and ARM (`[x0, x1, lsl
    /// #3]`). An index and its scaling cost nothing there.
    #[default]
    Indexed,
    /// A base plus a constant alone: RISC-V, MIPS64, LoongArch64, PowerPC64,
    /// s390x, SPARC64 and WebAssembly as RYVEX writes them. The scaling of
    /// an index and its addition to the base are instructions of their own.
    Offset,
}

impl DataLayout {
    /// Little-endian, 64-bit pointers: x86-64, AArch64, RISC-V 64...
    pub const LP64: DataLayout = DataLayout::new(ByteOrder::Little, 8);
    /// Big-endian, 64-bit pointers: s390x, SPARC64, MIPS64, PowerPC64.
    pub const LP64_BIG: DataLayout = DataLayout::new(ByteOrder::Big, 8);
    /// Little-endian, 32-bit pointers: i686, RISC-V 32, ARMv7.
    pub const ILP32: DataLayout = DataLayout::new(ByteOrder::Little, 4);

    /// The layout of the byte order and pointers given, whose accesses take
    /// an index ([`Addressing::Indexed`]), and which chooses between values
    /// with branches ([`Selects::Branches`]), without vectors.
    pub const fn new(order: ByteOrder, pointer_bytes: u32) -> DataLayout {
        DataLayout {
            order,
            pointer_bytes,
            addressing: Addressing::Indexed,
            selects: Selects::Branches,
            vectors: Vectors::None,
            small: false,
            typed_calls: false,
            any_address: false,
            given: 0,
            merges: true,
        }
    }

    /// The same layout, for a target whose accesses compute `addressing`.
    pub const fn with_addressing(self, addressing: Addressing) -> DataLayout {
        DataLayout { addressing, ..self }
    }

    /// The same layout, for a target that chooses between values as
    /// `selects` says.
    pub const fn with_selects(self, selects: Selects) -> DataLayout {
        DataLayout { selects, ..self }
    }

    /// The same layout, for a target whose loops may be written with
    /// `vectors`.
    pub const fn with_vectors(self, vectors: Vectors) -> DataLayout {
        DataLayout { vectors, ..self }
    }

    /// The same layout, for code that is to be `small` or not.
    pub const fn with_small(self, small: bool) -> DataLayout {
        DataLayout { small, ..self }
    }

    /// The same layout, for a target whose calls say the type of what they
    /// call, or not.
    pub const fn with_typed_calls(self, typed_calls: bool) -> DataLayout {
        DataLayout { typed_calls, ..self }
    }

    /// The same layout, for a target that reads words at any address, or
    /// not.
    pub const fn with_any_address(self, any_address: bool) -> DataLayout {
        DataLayout { any_address, ..self }
    }

    /// The same layout, for a target that gives a function `given` integers
    /// in registers ([`DataLayout::given`]).
    pub const fn with_given(self, given: u8) -> DataLayout {
        DataLayout { given, ..self }
    }

    /// The same layout, for code whose functions that are the same may be
    /// one, or not.
    pub const fn with_merges(self, merges: bool) -> DataLayout {
        DataLayout { merges, ..self }
    }

    /// The bits of a `ptr`: 64 or 32.
    pub fn pointer_bits(self) -> u32 {
        self.pointer_bytes * 8
    }

    /// The bytes a value of the type takes in memory.
    pub fn size(self, t: Type) -> u32 {
        if t == Type::Ptr { self.pointer_bytes } else { t.bytes() }
    }

    /// The bits a value of the type holds, the others cleared: those of
    /// [`Type::mask`], but for a `ptr` on a 32-bit target.
    pub fn mask(self, t: Type) -> u64 {
        if t == Type::Ptr && self.pointer_bytes < 8 { (1u64 << self.pointer_bits()) - 1 } else { t.mask() }
    }

    /// Whether a `ptr` is as wide in memory as an `i64`, as the IR alone
    /// takes it to be.
    pub fn wide_pointers(self) -> bool {
        self.pointer_bytes == 8
    }
}

impl Default for DataLayout {
    fn default() -> DataLayout {
        DataLayout::LP64
    }
}

impl From<ByteOrder> for DataLayout {
    /// The layout of 64-bit pointers in this byte order.
    fn from(order: ByteOrder) -> DataLayout {
        DataLayout::new(order, 8)
    }
}

/// The type of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    /// An address: 64 bits wide, or 32 on a target of 32-bit addresses
    /// (see [`DataLayout`]).
    Ptr,
    /// A vector of 16 bytes: as many lanes of the type of a [`Lane`] as
    /// fill them (`i8x16`, `i16x8`, `i32x4`, `i64x2`, `f32x4`, `f64x2`).
    /// Lane `i` lies at byte `i * w` of memory (`w` the bytes of a lane),
    /// each lane in the byte order of the target. Vectors are read and
    /// written by `load` and `store`, passed by `phi`, `select`, `copy`,
    /// and computed by the instructions of vectors ([`Inst::VBin`] and the
    /// others); `bitcast` gives the same bytes read as lanes of another
    /// type. A backend without vector registers computes them lane by lane
    /// ([`vector::scalarize`]).
    Vector(Lane),
    /// A vector of 32 bytes (`i8x32`, `i16x16`, `i32x8`, `i64x4`, `f32x8`,
    /// `f64x4`): the same as a vector of 16 bytes, with twice the lanes. Its
    /// low and high halves ([`Inst::VHalf`], [`Inst::VConcat`]) are vectors
    /// of 16 bytes. x86-64 computes it in a ymm register with AVX; a backend
    /// without registers of 32 bytes computes its halves
    /// ([`vector::split`]), or its lanes.
    Wide(Lane),
}

/// The type of the lanes of a vector ([`Type::Vector`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lane {
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl Lane {
    pub const ALL: [Lane; 6] = [Lane::I8, Lane::I16, Lane::I32, Lane::I64, Lane::F32, Lane::F64];

    /// The type of one lane.
    pub fn ty(self) -> Type {
        match self {
            Lane::I8 => Type::I8,
            Lane::I16 => Type::I16,
            Lane::I32 => Type::I32,
            Lane::I64 => Type::I64,
            Lane::F32 => Type::F32,
            Lane::F64 => Type::F64,
        }
    }

    /// The lane of a type of integer or float; none for a `ptr` or a vector.
    pub fn of(t: Type) -> Option<Lane> {
        Lane::ALL.into_iter().find(|l| l.ty() == t)
    }

    pub fn bytes(self) -> u32 {
        self.ty().bytes()
    }

    pub fn bits(self) -> u32 {
        self.ty().bits()
    }

    /// The lanes of a vector of 16 bytes of this lane: 16, 8, 4 or 2 (see
    /// [`Type::lanes`] for any vector).
    pub fn count(self) -> u32 {
        16 / self.bytes()
    }

    pub fn is_float(self) -> bool {
        matches!(self, Lane::F32 | Lane::F64)
    }

    /// The integer lane of the same width: what a comparison of vectors
    /// gives.
    pub fn int(self) -> Lane {
        match self {
            Lane::F32 => Lane::I32,
            Lane::F64 => Lane::I64,
            l => l,
        }
    }
}

impl Type {
    /// The types of scalars: integers, floats and `ptr`.
    pub const ALL: [Type; 7] = [Type::I8, Type::I16, Type::I32, Type::I64, Type::F32, Type::F64, Type::Ptr];
    /// The types of vectors.
    pub const VECTORS: [Type; 6] = [
        Type::Vector(Lane::I8),
        Type::Vector(Lane::I16),
        Type::Vector(Lane::I32),
        Type::Vector(Lane::I64),
        Type::Vector(Lane::F32),
        Type::Vector(Lane::F64),
    ];
    /// The types of vectors of 32 bytes.
    pub const WIDE: [Type; 6] = [
        Type::Wide(Lane::I8),
        Type::Wide(Lane::I16),
        Type::Wide(Lane::I32),
        Type::Wide(Lane::I64),
        Type::Wide(Lane::F32),
        Type::Wide(Lane::F64),
    ];

    /// The bytes of a value in memory, a `ptr` taking 8: on a target of
    /// 32-bit addresses, [`DataLayout::size`] gives 4 for it.
    pub fn bytes(self) -> u32 {
        match self {
            Type::I8 => 1,
            Type::I16 => 2,
            Type::I32 | Type::F32 => 4,
            Type::I64 | Type::F64 | Type::Ptr => 8,
            Type::Vector(_) => 16,
            Type::Wide(_) => 32,
        }
    }

    pub fn bits(self) -> u32 {
        self.bytes() * 8
    }

    /// Integers and pointers: what lives in a general-purpose register.
    pub fn is_int(self) -> bool {
        !self.is_float() && !self.is_vector()
    }

    pub fn is_float(self) -> bool {
        matches!(self, Type::F32 | Type::F64)
    }

    /// A vector, of 16 bytes or of 32.
    pub fn is_vector(self) -> bool {
        matches!(self, Type::Vector(_) | Type::Wide(_))
    }

    /// A vector of 32 bytes.
    pub fn is_wide(self) -> bool {
        matches!(self, Type::Wide(_))
    }

    /// The lane of a vector; none for a scalar.
    pub fn lane(self) -> Option<Lane> {
        match self {
            Type::Vector(l) | Type::Wide(l) => Some(l),
            _ => None,
        }
    }

    /// The number of lanes of a vector, 0 for a scalar.
    pub fn lanes(self) -> u32 {
        self.lane().map_or(0, |l| self.bytes() / l.bytes())
    }

    /// The vector of 16 bytes of the lanes of a vector: its half, for one
    /// of 32 bytes.
    pub fn half(self) -> Type {
        match self {
            Type::Wide(l) => Type::Vector(l),
            t => t,
        }
    }

    /// The vector of 32 bytes of the lanes of a vector.
    pub fn wide(self) -> Type {
        match self {
            Type::Vector(l) => Type::Wide(l),
            t => t,
        }
    }

    /// The vector of the same size with lanes of `l`.
    pub fn with_lane(self, l: Lane) -> Type {
        if self.is_wide() { Type::Wide(l) } else { Type::Vector(l) }
    }

    /// The vector of lanes of this type, an integer or a float.
    pub fn vector(self) -> Option<Type> {
        Lane::of(self).map(Type::Vector)
    }

    /// The position of the type in [`Type::ALL`], [`Type::VECTORS`] then
    /// [`Type::WIDE`]: how the binary form of the IR writes it.
    pub fn index(self) -> u8 {
        Type::ALL
            .iter()
            .chain(&Type::VECTORS)
            .chain(&Type::WIDE)
            .position(|&x| x == self)
            .expect("every type is listed") as u8
    }

    pub fn from_index(i: u8) -> Option<Type> {
        Type::ALL.iter().chain(&Type::VECTORS).chain(&Type::WIDE).nth(i as usize).copied()
    }

    /// The bits of an integer of this type, the others cleared (all of
    /// them for a vector, whose bits do not fit).
    pub fn mask(self) -> u64 {
        if self.bits() >= 64 { u64::MAX } else { (1u64 << self.bits()) - 1 }
    }

    /// Reads the low bits of `x` as a signed integer of this type.
    pub fn sext(self, x: u64) -> i64 {
        let shift = 64 - self.bits().min(64);
        ((x << shift) as i64) >> shift
    }

    pub fn name(self) -> &'static str {
        match self {
            Type::I8 => "i8",
            Type::I16 => "i16",
            Type::I32 => "i32",
            Type::I64 => "i64",
            Type::F32 => "f32",
            Type::F64 => "f64",
            Type::Ptr => "ptr",
            Type::Vector(Lane::I8) => "i8x16",
            Type::Vector(Lane::I16) => "i16x8",
            Type::Vector(Lane::I32) => "i32x4",
            Type::Vector(Lane::I64) => "i64x2",
            Type::Vector(Lane::F32) => "f32x4",
            Type::Vector(Lane::F64) => "f64x2",
            Type::Wide(Lane::I8) => "i8x32",
            Type::Wide(Lane::I16) => "i16x16",
            Type::Wide(Lane::I32) => "i32x8",
            Type::Wide(Lane::I64) => "i64x4",
            Type::Wide(Lane::F32) => "f32x8",
            Type::Wide(Lane::F64) => "f64x4",
        }
    }

    pub fn from_name(s: &str) -> Option<Type> {
        Type::ALL.into_iter().chain(Type::VECTORS).chain(Type::WIDE).find(|t| t.name() == s)
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A value: the index of the instruction that defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Value(pub u32);

/// A basic block of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Block(pub u32);

impl Value {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl Block {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "b{}", self.0)
    }
}

named_enum! {
    /// Operations on two values of the same type, giving that type. `umulh`
    /// and `smulh` are of two `i64`: the high half of their product of 128
    /// bits, without or with a sign.
    BinOp {
        Add = "add", Sub = "sub", Mul = "mul",
        SDiv = "sdiv", UDiv = "udiv", SRem = "srem", URem = "urem",
        And = "and", Or = "or", Xor = "xor",
        Shl = "shl", LShr = "lshr", AShr = "ashr",
        FAdd = "fadd", FSub = "fsub", FMul = "fmul", FDiv = "fdiv",
        UMulH = "umulh", SMulH = "smulh",
    }
}

named_enum! {
    /// Operations on one value, giving its type. `fsqrt` is the square root
    /// of a float, correctly rounded (NaN for a negative number).
    ///
    /// The roundings of a float to an integer, of a float type or of a
    /// vector of float lanes (lane by lane), whose result is a float of
    /// the same type: `ffloor` toward minus infinity, `fceil` toward plus
    /// infinity, `ftrunc` toward zero, `fnearest` to the nearest integer,
    /// to the even one between two (C's `roundeven`, and `rint` and
    /// `nearbyint` in the default rounding mode), `fround` to the nearest,
    /// away from zero between two (C's `round`). Exact: the result is the
    /// integer the operation names, a float of the type, which holds it
    /// exactly. Its sign is always that of the
    /// operand, a zero included: `fceil -0.5` is `-0.0`, `ftrunc -0.7`
    /// `-0.0`, `fround 0.3` `+0.0`; a zero and an infinity give themselves,
    /// as does a number already an integer (any of at least `2^52` in
    /// magnitude for an `f64`, `2^23` for an `f32`), and a NaN gives a NaN.
    /// They never set `errno`, and the status flags (inexact) are not part
    /// of what they give; where a backend has no instruction for them, the
    /// sequences that compute them assume the default rounding mode.
    ///
    /// `frint` rounds to an integer in the rounding mode the processor has
    /// when it runs (C's `rint` and `nearbyint`, which `fesetround`
    /// changes), with the same rules of sign, zeros, infinities, large
    /// numbers and NaNs: in the default mode, to the nearest with ties to
    /// even, as `fnearest`, which is what the interpreter and the folding of
    /// constants (of integers only) know.
    ///
    /// Of an `i32` or an `i64`: `ctz` counts the zeros below the lowest bit
    /// set, `clz` those above the highest one, and both give the number of
    /// bits of the type for 0; `bswap` gives the bytes in the other order. A
    /// backend whose target has no instruction for one computes it with
    /// shifts and masks.
    UnOp {
        Neg = "neg", Not = "not", FNeg = "fneg", FSqrt = "fsqrt",
        FFloor = "ffloor", FCeil = "fceil", FTrunc = "ftrunc", FNearest = "fnearest", FRound = "fround",
        FRint = "frint",
        Ctz = "ctz", Clz = "clz", Bswap = "bswap",
    }
}

impl UnOp {
    /// The roundings to an integer ([`UnOp::FFloor`] and the others).
    pub const ROUNDINGS: [UnOp; 6] =
        [UnOp::FFloor, UnOp::FCeil, UnOp::FTrunc, UnOp::FNearest, UnOp::FRound, UnOp::FRint];

    /// Whether the operation is of floats.
    pub fn is_float(self) -> bool {
        !matches!(self, UnOp::Neg | UnOp::Not) && !self.is_bits()
    }

    /// Whether the operation counts or moves the bits of an `i32` or an
    /// `i64` ([`UnOp::Ctz`], [`UnOp::Clz`], [`UnOp::Bswap`]).
    pub fn is_bits(self) -> bool {
        matches!(self, UnOp::Ctz | UnOp::Clz | UnOp::Bswap)
    }

    /// What an operation on integers gives of `x`, of type `ty`, the bits
    /// above its width clear in both. `None` for an operation of floats.
    pub fn eval_int(self, ty: Type, x: u64) -> Option<u64> {
        let bits = ty.bits();
        Some(match self {
            UnOp::Neg => x.wrapping_neg() & ty.mask(),
            UnOp::Not => !x & ty.mask(),
            UnOp::Ctz => u64::from(x.trailing_zeros().min(bits)),
            UnOp::Clz => u64::from(x.leading_zeros() + bits - 64),
            UnOp::Bswap => x.swap_bytes() >> (64 - bits),
            _ => return None,
        })
    }

    /// Whether the operation is a rounding to an integer, which floats
    /// and vectors of floats have.
    pub fn is_rounding(self) -> bool {
        Self::ROUNDINGS.contains(&self)
    }

    /// What a rounding gives of a float of type `ty` (`f32` or `f64`, its
    /// value given as an `f64`): see [`UnOp`] (`frint` in the default
    /// rounding mode). Any other operation gives back `x`.
    pub fn round(self, ty: Type, x: f64) -> f64 {
        if ty == Type::F32 {
            let x = x as f32;
            return match self {
                UnOp::FFloor => x.floor(),
                UnOp::FCeil => x.ceil(),
                UnOp::FTrunc => x.trunc(),
                UnOp::FNearest | UnOp::FRint => x.round_ties_even(),
                UnOp::FRound => x.round(),
                _ => x,
            } as f64;
        }
        match self {
            UnOp::FFloor => x.floor(),
            UnOp::FCeil => x.ceil(),
            UnOp::FTrunc => x.trunc(),
            UnOp::FNearest | UnOp::FRint => x.round_ties_even(),
            UnOp::FRound => x.round(),
            _ => x,
        }
    }
}

named_enum! {
    /// Integer comparisons; the result is an `i8`, 0 or 1.
    ICond {
        Eq = "eq", Ne = "ne",
        Slt = "slt", Sle = "sle", Sgt = "sgt", Sge = "sge",
        Ult = "ult", Ule = "ule", Ugt = "ugt", Uge = "uge",
    }
}

named_enum! {
    /// The multiplication-additions of floats: `a * b + c` of three values
    /// of one float type (`f32` or `f64`), or of one type of vectors of
    /// floats (`f64x2`, `f32x8`...), lane by lane, giving that type
    /// ([`Inst::Fma`]). `fma` is fused: the exact `a * b + c` rounded once,
    /// as C's `fma` computes it, with no `errno`; a backend whose target has
    /// no such instruction calls `fma` (`fmaf`) of the C library
    /// (`ryvex_codegen::fma`), once per lane. `fmuladd` is either that or
    /// the product rounded, then the sum rounded, whichever the target
    /// computes faster (LLVM's `llvm.fmuladd`, what C contracts,
    /// `-ffp-contract=on`): fused where the target has the instruction, two
    /// operations elsewhere (`vfmul` and `vfadd` on vectors). The
    /// interpreter computes it in two operations, and the folding of
    /// constants folds it where both give the same.
    ///
    /// Of NaN operands, the result is the first, quieted, in the order `a`,
    /// `b`, `c`: what x86's `vfmadd` gives where the first factor is `a`
    /// (`vfmadd231sd`, `vfmadd132sd` with `a` in the destination), the
    /// backend of x86-64 chooses it so, and what clang folds.
    FmaOp { Fused = "fma", MulAdd = "fmuladd" }
}

impl FmaOp {
    /// What the operation gives of floats of type `ty` (`f32` or `f64`,
    /// their values given as `f64`s): `fmuladd` in two operations. A NaN
    /// among the operands gives the first of them, quieted (not what
    /// the `fma` of the C library of this machine gives, which differs
    /// from one to the other: glibc's of x86-64 gives `b` before `a`).
    pub fn eval(self, ty: Type, a: f64, b: f64, c: f64) -> f64 {
        if let Some(&x) = [a, b, c].iter().find(|x| x.is_nan()) {
            // Quiet: the highest bit of the significand set (in an `f64`
            // that holds an `f32`, the bit the conversion keeps).
            return f64::from_bits(x.to_bits() | 1 << 51);
        }
        match (self, ty == Type::F32) {
            (FmaOp::Fused, true) => (a as f32).mul_add(b as f32, c as f32) as f64,
            (FmaOp::Fused, false) => a.mul_add(b, c),
            (FmaOp::MulAdd, true) => ((a as f32 * b as f32) + c as f32) as f64,
            (FmaOp::MulAdd, false) => a * b + c,
        }
    }
}

named_enum! {
    /// Float comparisons, ordered (false when one side is NaN) except `une`.
    FCond { Eq = "oeq", Ne = "une", Lt = "olt", Le = "ole", Gt = "ogt", Ge = "oge" }
}

named_enum! {
    /// Conversions; the target type is the type of the instruction. On
    /// vectors, `bitcast` reads the same 16 bytes as lanes of another type
    /// (as a `store` of one then a `load` of the other would), and
    /// `sitofp`, `uitofp`, `fptosi` and `fptoui` convert lane by lane,
    /// between vectors of lanes of one width (`i32x4` and `f32x4`, `i64x2`
    /// and `f64x2`); a float lane out of the range of the integer gives an
    /// unspecified value, as each machine has its own.
    CastOp {
        Zext = "zext", Sext = "sext", Trunc = "trunc",
        Bitcast = "bitcast",
        FToSI = "fptosi", FToUI = "fptoui", SIToF = "sitofp", UIToF = "uitofp",
        FExt = "fpext", FTrunc = "fptrunc",
    }
}

named_enum! {
    /// Requests to the operating system, mapped by each backend to its own
    /// system calls (or host functions, for WebAssembly). The ones that give
    /// an `i64` give a negative number (the system's error) when they fail.
    ///
    /// - `write(i32 fd, ptr, i64 len) -> i64`: the bytes written.
    /// - `exit(i32 code)`: does not return.
    /// - `read(i32 fd, ptr, i64 len) -> i64`: the bytes read, 0 at the end.
    /// - `clock(i32 clock, ptr) -> i64`: writes the time of a clock as two
    ///   `i64`, seconds and nanoseconds. Clock 0 is the real time since
    ///   1970, 1 a monotonic clock, 2 the processor time of the process, 3
    ///   that of the thread.
    /// - `sleep(ptr) -> i64`: waits for the duration read as two `i64`,
    ///   seconds and nanoseconds.
    /// - `random(ptr, i64 len) -> i64`: fills with random bytes; gives the
    ///   number written (it may be less than asked).
    SysOp {
        Write = "write", Exit = "exit", Read = "read", Clock = "clock", Sleep = "sleep", Random = "random",
    }
}

impl SysOp {
    /// The types of the arguments and of the result.
    pub fn signature(self) -> (&'static [Type], Option<Type>) {
        match self {
            SysOp::Write | SysOp::Read => (&[Type::I32, Type::Ptr, Type::I64], Some(Type::I64)),
            SysOp::Exit => (&[Type::I32], None),
            SysOp::Clock => (&[Type::I32, Type::Ptr], Some(Type::I64)),
            SysOp::Sleep => (&[Type::Ptr], Some(Type::I64)),
            SysOp::Random => (&[Type::Ptr, Type::I64], Some(Type::I64)),
        }
    }
}

/// What an integer `add`, `sub`, `mul` or `shl` promises of its result
/// ([`Inst::Bin`]): `nsw`, that it does not leave the signed numbers of
/// its type, the operands read as signed (for `shl`, that the bits
/// shifted out and the sign bit of the result are all copies of the sign
/// bit of the operand); `nuw`, the same of the unsigned numbers (for
/// `shl`, that no bit set is shifted out). The C of `int` arithmetic is
/// `nsw`, as clang writes it.
///
/// An instruction whose operands break its promise has no defined result
/// (the poison of LLVM): the passes may assume that it never happens,
/// and that the result is the exact sum, difference, product or shift.
/// The interpreter and the backends compute it modulo the width of the
/// type, as without the flags. A pass that rewrites such an instruction
/// keeps a flag only where the new computation keeps the promise for every
/// operand that kept the old one; it drops the flags otherwise
/// ([`Wrap::NONE`]), which is always right.
///
/// Two readers of a result without a definition may see two values: the IR
/// has nothing that makes one of it, as `freeze` does in LLVM. A front-end
/// that needs one value of an operation that may wrap writes it without
/// flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Wrap(u8);

impl Wrap {
    /// No promise: the result wraps.
    pub const NONE: Wrap = Wrap(0);
    pub const NSW: Wrap = Wrap(1);
    pub const NUW: Wrap = Wrap(2);
    pub const BOTH: Wrap = Wrap(3);

    /// The flags as bits: 1 for `nsw`, 2 for `nuw` (the encodings of the IR).
    pub fn bits(self) -> u8 {
        self.0
    }

    /// The flags of bits (see [`Wrap::bits`]); `None` for another bit.
    pub fn from_bits(b: u8) -> Option<Wrap> {
        (b <= 3).then_some(Wrap(b))
    }

    pub fn nsw(self) -> bool {
        self.0 & 1 != 0
    }

    pub fn nuw(self) -> bool {
        self.0 & 2 != 0
    }

    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    /// The promises of both: what an instruction that stands for two
    /// others (one value numbering kept) may still promise.
    pub fn meet(self, o: Wrap) -> Wrap {
        Wrap(self.0 & o.0)
    }

    /// The promises of either.
    pub fn join(self, o: Wrap) -> Wrap {
        Wrap(self.0 | o.0)
    }

    /// Whether the operation may carry flags: `add`, `sub`, `mul` and `shl`
    /// of integers (`i8` to `i64`; of a `ptr`, whose width is the target's,
    /// `add nuw` alone: an address further in the same object).
    pub fn allowed(op: BinOp) -> bool {
        matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl)
    }

    /// The flags `op` of type `ty` may carry on these operands, known
    /// constants (as [`BinOp::eval_int`] reads them): those whose promise
    /// the exact result keeps.
    pub fn of_consts(op: BinOp, ty: Type, a: u64, b: u64) -> Wrap {
        let bits = ty.bits();
        if !Wrap::allowed(op) || !ty.is_int() || ty == Type::Ptr || bits > 64 {
            return Wrap::NONE;
        }
        let (sa, sb) = (ty.sext(a) as i128, ty.sext(b) as i128);
        let (ua, ub) = (a as i128, b as i128);
        let smin = -(1i128 << (bits - 1));
        let smax = (1i128 << (bits - 1)) - 1;
        let umax = (1i128 << bits) - 1;
        let (s, u) = match op {
            BinOp::Add => (sa.checked_add(sb), ua.checked_add(ub)),
            BinOp::Sub => (sa.checked_sub(sb), ua.checked_sub(ub)),
            BinOp::Mul => (sa.checked_mul(sb), ua.checked_mul(ub)),
            BinOp::Shl if ub < bits as i128 => (Some(sa << ub), Some(ua << ub)),
            _ => (None, None),
        };
        let mut w = Wrap::NONE;
        if s.is_some_and(|s| (smin..=smax).contains(&s)) {
            w = w.join(Wrap::NSW);
        }
        if u.is_some_and(|u| (0..=umax).contains(&u)) {
            w = w.join(Wrap::NUW);
        }
        w
    }
}

impl fmt::Display for Wrap {
    /// The flags as the text format writes them after the operation, each
    /// with a space before: ` nuw nsw`.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.nuw() {
            f.write_str(" nuw")?;
        }
        if self.nsw() {
            f.write_str(" nsw")?;
        }
        Ok(())
    }
}

impl BinOp {
    pub fn is_float(self) -> bool {
        matches!(self, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
    }

    /// The high half of a product.
    pub fn is_high(self) -> bool {
        matches!(self, BinOp::UMulH | BinOp::SMulH)
    }

    pub fn is_commutative(self) -> bool {
        use BinOp::*;
        matches!(self, Add | Mul | And | Or | Xor | FAdd | FMul | UMulH | SMulH)
    }

    /// Computes an integer operation of type `ty` on two canonical values (the
    /// bits above the width cleared). `None`: division by zero, or `MIN / -1`.
    pub fn eval_int(self, ty: Type, a: u64, b: u64) -> Option<u64> {
        let (sa, sb) = (ty.sext(a), ty.sext(b));
        let shift = (b % ty.bits() as u64) as u32;
        let r = match self {
            BinOp::Add => a.wrapping_add(b),
            BinOp::Sub => a.wrapping_sub(b),
            BinOp::Mul => a.wrapping_mul(b),
            BinOp::UMulH => ((u128::from(a) * u128::from(b)) >> ty.bits()) as u64,
            BinOp::SMulH => ((i128::from(sa) * i128::from(sb)) >> ty.bits()) as u64,
            BinOp::UDiv => a.checked_div(b)?,
            BinOp::URem => a.checked_rem(b)?,
            BinOp::SDiv | BinOp::SRem => {
                if sb == 0 || (sb == -1 && sa == ty.sext(1 << (ty.bits() - 1))) {
                    return None;
                }
                (if self == BinOp::SDiv { sa / sb } else { sa % sb }) as u64
            }
            BinOp::And => a & b,
            BinOp::Or => a | b,
            BinOp::Xor => a ^ b,
            BinOp::Shl => a << shift,
            BinOp::LShr => a >> shift,
            BinOp::AShr => (sa >> shift) as u64,
            BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => return None,
        };
        Some(r & ty.mask())
    }

    pub fn eval_float(self, a: f64, b: f64) -> f64 {
        match self {
            BinOp::FAdd => a + b,
            BinOp::FSub => a - b,
            BinOp::FMul => a * b,
            BinOp::FDiv => a / b,
            _ => f64::NAN,
        }
    }
}

impl ICond {
    pub fn eval(self, ty: Type, a: u64, b: u64) -> bool {
        let (sa, sb) = (ty.sext(a), ty.sext(b));
        match self {
            ICond::Eq => a == b,
            ICond::Ne => a != b,
            ICond::Slt => sa < sb,
            ICond::Sle => sa <= sb,
            ICond::Sgt => sa > sb,
            ICond::Sge => sa >= sb,
            ICond::Ult => a < b,
            ICond::Ule => a <= b,
            ICond::Ugt => a > b,
            ICond::Uge => a >= b,
        }
    }

    /// The condition with its operands exchanged: `a < b` is `b > a`.
    pub fn swap(self) -> ICond {
        match self {
            ICond::Slt => ICond::Sgt,
            ICond::Sle => ICond::Sge,
            ICond::Sgt => ICond::Slt,
            ICond::Sge => ICond::Sle,
            ICond::Ult => ICond::Ugt,
            ICond::Ule => ICond::Uge,
            ICond::Ugt => ICond::Ult,
            ICond::Uge => ICond::Ule,
            c => c,
        }
    }

    /// The opposite condition: `!(a < b)` is `a >= b`.
    pub fn invert(self) -> ICond {
        match self {
            ICond::Eq => ICond::Ne,
            ICond::Ne => ICond::Eq,
            ICond::Slt => ICond::Sge,
            ICond::Sle => ICond::Sgt,
            ICond::Sgt => ICond::Sle,
            ICond::Sge => ICond::Slt,
            ICond::Ult => ICond::Uge,
            ICond::Ule => ICond::Ugt,
            ICond::Ugt => ICond::Ule,
            ICond::Uge => ICond::Ult,
        }
    }
}

impl FCond {
    pub fn eval(self, a: f64, b: f64) -> bool {
        match self {
            FCond::Eq => a == b,
            FCond::Ne => a != b,
            FCond::Lt => a < b,
            FCond::Le => a <= b,
            FCond::Gt => a > b,
            FCond::Ge => a >= b,
        }
    }
}

/// How a function takes its parameters and gives its results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Conv {
    /// The C convention of the target.
    #[default]
    C,
    /// The convention of Swift (`swiftcc`), on x86-64 only. It is the C
    /// convention with two more parameters and one more result, which every
    /// function has:
    ///
    /// - the last two parameters are `ptr`s: the context (`swiftself`,
    ///   passed in r13), then the error (`swifterror`, in r12);
    /// - the first result is a `ptr`, the error, given back in r12. A
    ///   function that has nothing to say about errors returns its last
    ///   parameter;
    /// - the other results come back in rax, rdx, rcx and r8 for integers,
    ///   xmm0 to xmm3 for floats;
    /// - with `sret`, the address of the result goes in rax.
    ///
    /// Such a function is called with [`Inst::CallAs`].
    Swift,
    /// The convention of 64-bit Windows on x86-64, whatever the system of
    /// the module (`ms_abi` of C, `win64cc` of LLVM): the first four
    /// arguments in rcx, rdx, r8 and r9 or xmm0 to xmm3, by position, 32
    /// bytes left to the callee above the return address, and rsi, rdi and
    /// xmm6 to xmm15 kept by the function too. On Windows it is [`Conv::C`]
    /// under another name.
    Win64,
    /// The System V convention of x86-64, whatever the system of the module
    /// (`sysv_abi` of C, `x86_64_sysvcc` of LLVM). On the Unix systems it
    /// is [`Conv::C`] under another name.
    SysV,
    /// The C convention of i686, but that the first words of the arguments
    /// that are no floats, as many as said (1 to 3), are in eax, edx and
    /// ecx (`regparm` of GCC). An `i64` is two words, both in registers or
    /// both on the stack. The address of the result (`sret`) is the first
    /// word, which the caller takes back.
    Regparm(u8),
}

impl Conv {
    /// The word before `fn` that names the convention in the text format,
    /// and the start of the names of its calls; none for [`Conv::C`].
    pub fn word(self) -> Option<&'static str> {
        match self {
            Conv::C => None,
            Conv::Swift => Some("swift"),
            Conv::Win64 => Some("win64"),
            Conv::SysV => Some("sysv"),
            Conv::Regparm(1) => Some("regparm1"),
            Conv::Regparm(2) => Some("regparm2"),
            Conv::Regparm(_) => Some("regparm3"),
        }
    }

    /// The convention of a word of the text format.
    pub fn from_word(word: &str) -> Option<Conv> {
        let registers = (1..=3).map(Conv::Regparm);
        [Conv::Swift, Conv::Win64, Conv::SysV].into_iter().chain(registers).find(|c| c.word() == Some(word))
    }
}

/// What the inliner is told of a function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Inline {
    /// Nothing: the optimizer decides.
    #[default]
    Auto,
    /// Never inlined: every call of the function stays a call.
    Never,
    /// Inlined wherever a call of it can be, whatever its size.
    Always,
    /// The program asks for it (`inline` of C and C++, `#[inline]` of Rust,
    /// `inlinehint` of LLVM IR): the optimizer decides, for a bigger one too.
    Hint,
}

/// The levels of the stack protector of GCC and clang, which a function
/// asks for (the attributes `ssp`, `sspstrong` and `sspreq` of LLVM): what
/// it protects of the frames ([`StackProtector::protects`]). Ordered from
/// the weakest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackProtector {
    /// `-fno-stack-protector`: nothing.
    #[default]
    Off,
    /// `-fstack-protector` (`ssp`).
    Basic,
    /// `-fstack-protector-strong` (`sspstrong`).
    Strong,
    /// `-fstack-protector-all` (`sspreq`).
    All,
}

impl StackProtector {
    /// The option of the command line.
    pub fn option(self) -> &'static str {
        match self {
            StackProtector::Off => "-fno-stack-protector",
            StackProtector::Basic => "-fstack-protector",
            StackProtector::Strong => "-fstack-protector-strong",
            StackProtector::All => "-fstack-protector-all",
        }
    }

    /// Whether a function whose frame holds `what` is protected at this
    /// level.
    pub fn protects(self, what: Holds) -> bool {
        match self {
            StackProtector::Off => false,
            StackProtector::Basic => what == Holds::Buffers,
            StackProtector::Strong => what != Holds::Nothing,
            StackProtector::All => true,
        }
    }

    fn word(self) -> &'static str {
        match self {
            StackProtector::Off => "off",
            StackProtector::Basic => "basic",
            StackProtector::Strong => "strong",
            StackProtector::All => "all",
        }
    }
}

/// What the frame of a function keeps that the levels of the stack
/// protector protect, as LLVM sees it in the types of its locals. Ordered
/// from what fewest levels protect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holds {
    /// Nothing: only [`StackProtector::All`] protects it.
    #[default]
    Nothing,
    /// An array (of any type and size, or in a structure), or a local
    /// whose address is taken: [`StackProtector::Strong`].
    Arrays,
    /// An array of `char` of 8 bytes or more (the size `ssp-buffer-size`
    /// says, in a structure too), or memory taken from the stack when it
    /// runs: every level.
    Buffers,
}

impl Holds {
    fn word(self) -> &'static str {
        match self {
            Holds::Nothing => "nothing",
            Holds::Arrays => "arrays",
            Holds::Buffers => "buffers",
        }
    }
}

/// What the stack protector is asked for a function: the level it asks
/// for and what its frame holds. The stack protector
/// (`ryvex_codegen::stack_protector`) decides from it once the optimizer
/// is done; the inliner gives a caller what it takes of each callee it
/// inlines ([`StackProtect::inlined`]). `ssp LEVEL HOLDS` after the
/// signature in the text format; nothing for most functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StackProtect {
    pub level: StackProtector,
    pub holds: Holds,
}

impl StackProtect {
    /// Whether the function is protected, by what it asks for and holds
    /// (and that keeps memory in its frame, but at
    /// [`StackProtector::All`]: see `ryvex_codegen::stack_protector`).
    pub fn wanted(self) -> bool {
        self.level.protects(self.holds)
    }

    /// What a caller asks for once `callee` is inlined in it, as the
    /// inliner of LLVM merges the attributes: the frame of the caller
    /// holds what that of the callee held, and a caller that asks for a
    /// level gets the strongest of its own and the callee's. A caller that
    /// asks for none keeps none (`-fno-stack-protector` there is not
    /// changed).
    pub fn inlined(self, callee: StackProtect) -> StackProtect {
        let level = if self.level == StackProtector::Off { self.level } else { self.level.max(callee.level) };
        StackProtect { level, holds: self.holds.max(callee.holds) }
    }

    /// The code of the binary form, a byte.
    pub fn code(self) -> u8 {
        self.level as u8 * 3 + self.holds as u8
    }

    /// What [`StackProtect::code`] gave.
    pub fn from_code(code: u8) -> Option<StackProtect> {
        let level = [StackProtector::Off, StackProtector::Basic, StackProtector::Strong, StackProtector::All]
            .get(code as usize / 3)
            .copied()?;
        let holds = [Holds::Nothing, Holds::Arrays, Holds::Buffers][code as usize % 3];
        Some(StackProtect { level, holds })
    }

    /// The words of the text format: the level, then what the frame holds.
    pub fn words(self) -> [&'static str; 2] {
        [self.level.word(), self.holds.word()]
    }

    /// What the words of [`StackProtect::words`] say.
    pub fn from_words(level: &str, holds: &str) -> Option<StackProtect> {
        let all = [StackProtector::Off, StackProtector::Basic, StackProtector::Strong, StackProtector::All];
        let level = all.into_iter().find(|l| l.word() == level)?;
        let holds = [Holds::Nothing, Holds::Arrays, Holds::Buffers].into_iter().find(|h| h.word() == holds)?;
        Some(StackProtect { level, holds })
    }
}

/// What a call in the Swift convention calls.
#[derive(Clone, Debug, PartialEq)]
pub enum Callee {
    Symbol(String),
    Value(Value),
}

/// What a landing pad stops an exception for: see [`Inst::LandingPad`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Clause {
    /// An exception of the type this symbol describes (the `type_info` of
    /// C++); `None` is every exception.
    Catch(Option<String>),
    /// An exception of none of these types: an exception specification.
    Filter(Vec<String>),
    /// No clause of a type: the call is in this state of a function with
    /// funclets, whose tables say what stops an exception there
    /// ([`funclets`]).
    State(u32),
}

/// An instruction. The type of its result, if it has one, is kept beside it in
/// [`InstData`].
#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    /// The n-th parameter of the function; only in the entry block.
    Param(u32),
    /// An integer constant, kept with the bits above its width cleared.
    Iconst(u64),
    /// A float constant; for `f32`, a value an `f32` holds exactly.
    Fconst(f64),
    /// An operation on two integers or two floats of the instruction's
    /// type; an integer `add`, `sub`, `mul` and `shl` may promise not to
    /// wrap ([`Wrap`]), the others carry [`Wrap::NONE`].
    Bin(BinOp, Value, Value, Wrap),
    Unary(UnOp, Value),
    Icmp(ICond, Value, Value),
    Fcmp(FCond, Value, Value),
    Cast(CastOp, Value),
    /// `cond != 0 ? a : b`.
    Select(Value, Value, Value),
    /// `a * b + c` of floats of the instruction's type, a float or a
    /// vector of floats (lane by lane), fused or not as the operation says
    /// ([`FmaOp`]): (op, a, b, c).
    Fma(FmaOp, Value, Value, Value),
    /// A vector constant ([`Type::Vector`], [`Type::Wide`]): its 16 or 32
    /// bytes, lane `i` in bytes `i * w` to `(i + 1) * w` (`w` the bytes of
    /// a lane), each lane least significant byte first whatever the byte
    /// order of the target: the bits of an integer lane, those of a float
    /// lane as `bitcast` gives them. The bytes past those of the type are
    /// 0.
    VConst([u8; 32]),
    /// An operation lane by lane on two vectors of the instruction's type:
    /// `add`, `sub`, `mul`, `and`, `or` and `xor` on integer lanes (which
    /// wrap), `fadd`, `fsub`, `fmul` and `fdiv` on float lanes. `shl`,
    /// `lshr` and `ashr` shift every integer lane of the first operand by
    /// the second, an `i32`, taken modulo the bits of a lane.
    VBin(BinOp, Value, Value),
    /// Comparisons of two vectors lane by lane, of integer lanes and of
    /// float lanes: the result is the vector of integer lanes of the same
    /// width, each lane all ones where the condition holds, zero elsewhere.
    VIcmp(ICond, Value, Value),
    VFcmp(FCond, Value, Value),
    /// The vector of the instruction's type whose lanes are all the scalar,
    /// of the type of a lane.
    VSplat(Value),
    /// Lane `n` of a vector: a scalar of the type of its lanes.
    VExtract(Value, u8),
    /// The vector with its lane `n` replaced by the scalar: (vector,
    /// scalar, n).
    VInsert(Value, Value, u8),
    /// Lanes taken from two vectors of the instruction's type: lane `i` of
    /// the result is lane `k[i]` of the first when `k[i]` is below the
    /// number of lanes, lane `k[i] - lanes` of the second otherwise. The
    /// indices past the number of lanes are 0.
    VShuffle(Value, Value, [u8; 32]),
    /// Half `n` of a vector of 32 bytes, 0 the low one (lanes 0 to `lanes
    /// / 2 - 1`), 1 the high one: the vector of 16 bytes of its lanes.
    VHalf(Value, u8),
    /// The vector of 32 bytes whose low half is the first vector of 16
    /// bytes and the high half the second.
    VConcat(Value, Value),
    /// Reads a value of the instruction's type at `addr + offset`. A load
    /// may carry a [`TypeTag`], and say the alignment of its address
    /// ([`Function::align`]). It is a plain access, as a store is: the
    /// optimizer may read once what a loop reads at each turn, for no other
    /// thread nor device writes the bytes meanwhile. The accesses that are
    /// atomic or volatile are calls (`volatile.load.i32`, those of
    /// `ryvex_codegen::threads`).
    Load(Value, i32),
    /// Writes `value` at `addr + offset`: (value, addr, offset). A store
    /// may carry a [`TypeTag`] and an alignment, as a load.
    Store(Value, Value, i32),
    /// The address of `size` bytes of the frame, aligned to `align`. Their
    /// contents are unspecified until they are written.
    Slot {
        size: u32,
        align: u32,
    },
    /// The address of `size` bytes of the stack (an `i64` known when the
    /// program runs), aligned to `align` (a power of two): reserved each
    /// time the instruction runs, they live until the function returns or a
    /// `stackrestore` gives back a level saved before them. Their contents
    /// are unspecified until they are written. The C of variable length
    /// arrays and of `alloca` (see [`Inst::StackSave`]).
    Alloca(Value, u32),
    /// The level of the stack, a `ptr`: what [`Inst::StackRestore`] gives
    /// back.
    StackSave,
    /// Frees the memory of the `alloca`s run since the `stacksave` that gave
    /// this level (the end of the scope of a variable length array).
    StackRestore(Value),
    /// The address, a `ptr`, of the arguments the function received on the
    /// stack: where the first of its parameters that the convention of the
    /// target places on the stack is, or would be, read from by its
    /// `param` (the first word past the argument registers; on the targets
    /// that number every argument by position, Windows x86-64, PowerPC64,
    /// MIPS64 and SPARC64, the first position past the registers). The
    /// arguments a caller gives past the parameters of the function follow,
    /// as the convention lays out its arguments, so that a function with
    /// variable arguments reads as many of them as it was given.
    ///
    /// The `n` bytes right below that address are the function's to write
    /// while it runs: where the convention has the caller leave room for
    /// the argument registers there (the 32 bytes of Windows x86-64, the 64
    /// of the parameter save area of PowerPC64, the 48 of SPARC64), that
    /// room; elsewhere bytes the backend keeps at the top of the frame. A
    /// function with variable arguments saves its argument registers there,
    /// right before the arguments on the stack, as a `va_list` that is a
    /// pointer walks them. A backend refuses more bytes than the target
    /// has there: none on x86-64 (System V), i686, s390x and AArch64
    /// (Linux and macOS), whose return address, register save area or
    /// frame record is below the arguments.
    ///
    /// The interpreter passes the parameters as values: it gives `n` bytes
    /// of its stack, and at their end, the address returned, the arguments
    /// a `callind` gave past the parameters, each at the next multiple of
    /// its size (the words of the stack a caller of a function with
    /// variable arguments passes as such arguments). The inliner leaves a
    /// function that reads memory from one a function of its own.
    StackArgs(u32),
    /// The address of a function or a data object.
    Addr(String),
    /// A call by name; the result type is the instruction's. When the flag
    /// (`sret`) is set, the first argument is the address the callee writes
    /// its result to, which AArch64 passes in x8 rather than with the other
    /// arguments (see [`Function::sret`]).
    Call(String, Vec<Value>, bool),
    /// A call through a function address; the flag as for `Call`.
    CallInd(Value, Vec<Value>, bool),
    /// A call of a function of another convention than [`Conv::C`], by name
    /// or through an address (`swiftcall`, `win64call_ind`... in the text
    /// format). The flag is `sret`, as for `Call`. The value of a call in
    /// the Swift convention is the first result of the callee, the error.
    CallAs(Conv, Callee, Vec<Value>, bool),
    /// The value coming from each predecessor; only at the start of a block.
    Phi(Vec<(Block, Value)>),
    Sys(SysOp, Vec<Value>),
    /// Inline assembly ([`Asm`]): opaque to every pass. One that has
    /// effects ([`Asm::has_effects`]) is to them the call of a function
    /// nothing is known of; another may go when nobody reads its outputs.
    /// None is moved, merged with another or run a second time. Its value is
    /// its first output, [`Inst::Result`] reads the others.
    Asm(Box<Asm>),
    Copy(Value),
    /// The result number `n` (from 1) of the call that defines `call`, for
    /// functions with several results; placed right after the call, in the
    /// same block. The first result is the value of the call itself. Or the
    /// output `n` (from 0) of an [`Inst::Asm`], whose others may be left out.
    Result(Value, u32),
    /// Sets the result number `n` (from 1) of the function; each block that
    /// ends with `ret` sets every extra result before it.
    RetExtra(u32, Value),
    /// The first instruction of a landing block, where an exception thrown
    /// through a call of the function arrives (see [`Term::Invoke`]). Its
    /// value, a `ptr`, is the exception; `result v, 1` after it reads the
    /// selector, an `i32`: which clause stopped the exception. The
    /// personality of the function ([`Function::personality`]) compares the
    /// exception with the clauses in order: a `catch` gives the
    /// [`Inst::TypeId`] of its type, a `filter` a negative number; with
    /// `cleanup`, the block is entered even when no clause matches, with a
    /// selector of 0 (and leaves with [`Term::Resume`]). Without clauses the
    /// block is a cleanup.
    LandingPad {
        cleanup: bool,
        clauses: Vec<Clause>,
    },
    /// The selector, an `i32`, that the landing pads of the function give
    /// for a `catch` of the type this symbol describes: a number above 0,
    /// one per type (see [`Function::catch_types`]).
    TypeId(String),
    /// Left by passes in place of a removed instruction.
    Nop,
    /// What variable `var` of the source holds from here on, for a
    /// debugger (`cc -g`). It makes no code and has no value; its operand
    /// is not a use: [`Inst::for_each_arg`] leaves it out, so that no pass
    /// keeps a value, or a slot in memory, for it, and the code is the
    /// same with or without these marks. Passes rename it as any operand
    /// ([`Inst::map_args`]), and one that removes the value turns the mark
    /// into [`DebugValue::Unknown`] (or [`DebugValue::Const`] for a
    /// constant; [`DebugValue::Declared`] for the address of the variable):
    /// a debugger then says the variable was optimized out rather than show
    /// a wrong value.
    ///
    /// `var` numbers the variable in its scope, and the scope: the function
    /// itself, or a call the inliner replaced by the body of the function it
    /// called ([`Function::inlined`], [`debug_var`]). Two numbers of each
    /// scope are not variables: [`DEBUG_SCOPE_MARK`], whose marks say where
    /// the code of an inlined call starts ([`DebugValue::Declared`]) and
    /// ends ([`DebugValue::Out`]), and [`DEBUG_CALL_MARK`], whose marks give
    /// the place in the source of the next call of their block
    /// ([`DebugValue::Line`]).
    Debug(u32, DebugValue),
}

/// The bits of the number of a mark for a debugger ([`Inst::Debug`]) that
/// number the variable in its scope; those above number the scope (0: the
/// function; `k`: the inlined call `k - 1` of [`Function::inlined`]).
pub const DEBUG_SCOPE_SHIFT: u32 = 20;
/// The scopes a function can have: itself and its inlined calls.
pub const DEBUG_SCOPES: u32 = 1 << (32 - DEBUG_SCOPE_SHIFT);
/// The number, in a scope, of the marks of the scope itself: an inlined
/// call starts with [`DebugValue::Declared`] and ends with
/// [`DebugValue::Out`].
pub const DEBUG_SCOPE_MARK: u32 = (1 << DEBUG_SCOPE_SHIFT) - 1;
/// The number, in a scope, of the marks of the place of a call
/// ([`DebugValue::Line`]).
pub const DEBUG_CALL_MARK: u32 = (1 << DEBUG_SCOPE_SHIFT) - 2;
/// Numbers of the scope 0 that are no variables either, and nothing for a
/// debugger: what is in the slot of a mark of the first
/// ([`DebugValue::Addr`]) starts there, and ends at a mark of the second. One
/// of the second with [`DebugValue::Value`] is where it ended on some of the
/// ways there: it has ended on all of them if nothing after it, before the
/// next start, names the slot.
/// Between an end and the next start, nothing reads or writes the slot, which
/// can hold something else. A mark can always be left out; one is never
/// moved, nor an access through any address moved after an end.
pub const DEBUG_LIVE_MARK: u32 = (1 << DEBUG_SCOPE_SHIFT) - 3;
/// See [`DEBUG_LIVE_MARK`].
pub const DEBUG_DEAD_MARK: u32 = (1 << DEBUG_SCOPE_SHIFT) - 4;
/// The variables a scope can have: the numbers from here on are marks of
/// another kind.
pub const DEBUG_VARS: u32 = DEBUG_DEAD_MARK;

/// Whether an instruction is a mark of where what is in a slot starts or ends
/// ([`DEBUG_LIVE_MARK`]), whatever became of the slot.
pub fn is_life_mark(inst: &Inst) -> bool {
    matches!(inst, Inst::Debug(DEBUG_LIVE_MARK | DEBUG_DEAD_MARK, _))
}

/// What a mark of [`is_life_mark`] says of what is in a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Starts,
    Ends,
    /// On some of the ways there.
    MayEnd,
}

impl Life {
    /// The mark for the slot `s`.
    pub fn mark(self, s: Value) -> Inst {
        match self {
            Life::Starts => Inst::Debug(DEBUG_LIVE_MARK, DebugValue::Addr(s)),
            Life::Ends => Inst::Debug(DEBUG_DEAD_MARK, DebugValue::Addr(s)),
            Life::MayEnd => Inst::Debug(DEBUG_DEAD_MARK, DebugValue::Value(s)),
        }
    }
}

/// The slot a mark of [`is_life_mark`] names, and what it says of it.
pub fn life_mark(inst: &Inst) -> Option<(Value, Life)> {
    match *inst {
        Inst::Debug(DEBUG_LIVE_MARK, DebugValue::Addr(a)) => Some((a, Life::Starts)),
        Inst::Debug(DEBUG_DEAD_MARK, DebugValue::Addr(a)) => Some((a, Life::Ends)),
        Inst::Debug(DEBUG_DEAD_MARK, DebugValue::Value(a)) => Some((a, Life::MayEnd)),
        _ => None,
    }
}

/// The number of the marks of variable (or mark) `n` of scope `scope`
/// ([`DEBUG_SCOPE_SHIFT`]); none when either does not fit.
pub fn debug_var(scope: u32, n: u32) -> Option<u32> {
    (scope < DEBUG_SCOPES && n < 1 << DEBUG_SCOPE_SHIFT).then_some(scope << DEBUG_SCOPE_SHIFT | n)
}

/// The scope and the number in it of the variable of a mark ([`debug_var`]).
pub fn debug_var_parts(var: u32) -> (u32, u32) {
    (var >> DEBUG_SCOPE_SHIFT, var & ((1 << DEBUG_SCOPE_SHIFT) - 1))
}

/// A call the inliner replaced by the body of the function it called, for
/// a debugger (`cc -g`): the marks of that body name its variables in a
/// scope of their own ([`Inst::Debug`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InlinedCall {
    /// The function called.
    pub callee: String,
    /// The scope the call was in: 0 for the function, `k` for the inlined
    /// call `k - 1`.
    pub parent: u32,
    /// The line and the column of the call in the source of that scope (0:
    /// not known).
    pub line: u32,
    pub column: u32,
}

/// What a variable holds from an [`Inst::Debug`] on. A variable comes into
/// scope with [`DebugValue::Addr`] or [`DebugValue::Declared`] (where it is
/// declared), and leaves it with [`DebugValue::Out`]; the others change
/// what it holds, not its scope.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DebugValue {
    /// It comes into scope, its bytes in memory at this address (a slot of
    /// the frame) as long as it is in scope.
    Addr(Value),
    /// It comes into scope, its value not known.
    Declared,
    /// It is this value; of an integer wider than the variable (a counter
    /// that the optimizer made wide), its low bits.
    Value(Value),
    /// It is this constant: its type and its bits (those of an `f32` for
    /// an `f32`).
    Const(Type, u64),
    /// Its value is not known.
    Unknown,
    /// It is out of scope (the end of its block).
    Out,
    /// For [`DEBUG_CALL_MARK`] only, and no variable: the next call of the
    /// block, with no other call before it, is on this line and at this
    /// column (0: not known) of the source of the scope.
    Line(u32, u32),
}

impl DebugValue {
    /// The value it names, if any.
    pub fn operand(self) -> Option<Value> {
        match self {
            DebugValue::Addr(v) | DebugValue::Value(v) => Some(v),
            _ => None,
        }
    }
}

impl Inst {
    /// Calls `f` on every value the instruction reads.
    pub fn for_each_arg(&self, mut f: impl FnMut(Value)) {
        match self {
            Inst::Param(_)
            | Inst::Iconst(_)
            | Inst::Fconst(_)
            | Inst::VConst(_)
            | Inst::Slot { .. }
            | Inst::StackSave
            | Inst::StackArgs(_)
            | Inst::Addr(_)
            | Inst::LandingPad { .. }
            | Inst::TypeId(_)
            | Inst::Nop
            | Inst::Debug(..) => {}
            Inst::Bin(_, a, b, _)
            | Inst::Icmp(_, a, b)
            | Inst::Fcmp(_, a, b)
            | Inst::Store(a, b, _)
            | Inst::VBin(_, a, b)
            | Inst::VIcmp(_, a, b)
            | Inst::VFcmp(_, a, b)
            | Inst::VInsert(a, b, _)
            | Inst::VShuffle(a, b, _)
            | Inst::VConcat(a, b) => {
                f(*a);
                f(*b)
            }
            Inst::Unary(_, a)
            | Inst::Cast(_, a)
            | Inst::Load(a, _)
            | Inst::Copy(a)
            | Inst::Result(a, _)
            | Inst::Alloca(a, _)
            | Inst::StackRestore(a)
            | Inst::RetExtra(_, a)
            | Inst::VSplat(a)
            | Inst::VExtract(a, _)
            | Inst::VHalf(a, _) => f(*a),
            Inst::Select(a, b, c) | Inst::Fma(_, a, b, c) => {
                f(*a);
                f(*b);
                f(*c)
            }
            Inst::Call(_, args, _) | Inst::Sys(_, args) => args.iter().copied().for_each(f),
            Inst::CallInd(p, args, _) | Inst::CallAs(_, Callee::Value(p), args, _) => {
                f(*p);
                args.iter().copied().for_each(f)
            }
            Inst::CallAs(_, Callee::Symbol(_), args, _) => args.iter().copied().for_each(f),
            Inst::Phi(incoming) => incoming.iter().for_each(|&(_, v)| f(v)),
            Inst::Asm(asm) => asm.args().for_each(f),
        }
    }

    /// Calls `f` on a mutable reference to every value the instruction reads.
    pub fn map_args(&mut self, mut f: impl FnMut(&mut Value)) {
        match self {
            Inst::Param(_)
            | Inst::Iconst(_)
            | Inst::Fconst(_)
            | Inst::VConst(_)
            | Inst::Slot { .. }
            | Inst::StackSave
            | Inst::StackArgs(_)
            | Inst::Addr(_)
            | Inst::LandingPad { .. }
            | Inst::TypeId(_)
            | Inst::Nop
            | Inst::Debug(
                _,
                DebugValue::Const(..)
                | DebugValue::Declared
                | DebugValue::Unknown
                | DebugValue::Out
                | DebugValue::Line(..),
            ) => {}
            Inst::Debug(_, DebugValue::Addr(a) | DebugValue::Value(a)) => f(a),
            Inst::Bin(_, a, b, _)
            | Inst::Icmp(_, a, b)
            | Inst::Fcmp(_, a, b)
            | Inst::Store(a, b, _)
            | Inst::VBin(_, a, b)
            | Inst::VIcmp(_, a, b)
            | Inst::VFcmp(_, a, b)
            | Inst::VInsert(a, b, _)
            | Inst::VShuffle(a, b, _)
            | Inst::VConcat(a, b) => {
                f(a);
                f(b)
            }
            Inst::Unary(_, a)
            | Inst::Cast(_, a)
            | Inst::Load(a, _)
            | Inst::Copy(a)
            | Inst::Result(a, _)
            | Inst::Alloca(a, _)
            | Inst::StackRestore(a)
            | Inst::RetExtra(_, a)
            | Inst::VSplat(a)
            | Inst::VExtract(a, _)
            | Inst::VHalf(a, _) => f(a),
            Inst::Select(a, b, c) | Inst::Fma(_, a, b, c) => {
                f(a);
                f(b);
                f(c)
            }
            Inst::Call(_, args, _) | Inst::Sys(_, args) => args.iter_mut().for_each(f),
            Inst::CallInd(p, args, _) | Inst::CallAs(_, Callee::Value(p), args, _) => {
                f(p);
                args.iter_mut().for_each(f)
            }
            Inst::CallAs(_, Callee::Symbol(_), args, _) => args.iter_mut().for_each(f),
            Inst::Phi(incoming) => incoming.iter_mut().for_each(|(_, v)| f(v)),
            Inst::Asm(asm) => asm.args_mut().for_each(f),
        }
    }

    pub fn args(&self) -> Vec<Value> {
        let mut v = vec![];
        self.for_each_arg(|a| v.push(a));
        v
    }

    /// Whether the instruction does more than compute its result: removing it
    /// or moving it could change what the program does. The instructions of
    /// the stack (`alloca`, `stacksave`, `stackrestore`) move the stack
    /// pointer: none is moved across another, nor taken out of a loop.
    pub fn has_side_effects(&self) -> bool {
        if let Inst::Asm(asm) = self {
            return asm.has_effects();
        }
        matches!(
            self,
            Inst::Debug(..)
                | Inst::Store(..)
                | Inst::Call(..)
                | Inst::CallInd(..)
                | Inst::CallAs(..)
                | Inst::Sys(..)
                | Inst::RetExtra(..)
                | Inst::LandingPad { .. }
                | Inst::Alloca(..)
                | Inst::StackSave
                | Inst::StackRestore(_)
        )
    }

    /// Whether the instruction is a mark for a debugger ([`Inst::Debug`]).
    pub fn is_debug(&self) -> bool {
        matches!(self, Inst::Debug(..))
    }

    /// Whether the instruction calls a function, of any convention.
    pub fn is_call(&self) -> bool {
        matches!(self, Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..))
    }

    /// Whether the instruction may read and write memory the module does not
    /// show, as a function of another module may: a call, a request to the
    /// system, inline assembly that has effects (but a hint,
    /// [`Asm::is_hint`]).
    /// So is the start of a landing block with a state: funclets ran before
    /// it ([`funclets`]).
    pub fn is_opaque(&self) -> bool {
        self.is_call()
            || matches!(self, Inst::Sys(..))
            || matches!(self, Inst::Asm(asm) if asm.has_effects() && !asm.is_hint())
            || matches!(self, Inst::LandingPad { clauses, .. } if matches!(clauses[..], [Clause::State(_)]))
    }

    /// Whether the instruction may stop the program (division by zero), read
    /// memory, or give a new address each time: it is not moved freely, and
    /// two of them are not merged.
    pub fn is_pure(&self) -> bool {
        match self {
            Inst::Bin(op, ..) => !matches!(op, BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem),
            Inst::Iconst(_)
            | Inst::Fconst(_)
            | Inst::Unary(..)
            | Inst::Icmp(..)
            | Inst::Fcmp(..)
            | Inst::Cast(..)
            | Inst::Select(..)
            | Inst::Fma(..)
            | Inst::Addr(_)
            | Inst::Copy(_)
            | Inst::VConst(_)
            | Inst::VBin(..)
            | Inst::VIcmp(..)
            | Inst::VFcmp(..)
            | Inst::VSplat(_)
            | Inst::VExtract(..)
            | Inst::VInsert(..)
            | Inst::VShuffle(..)
            | Inst::VHalf(..)
            | Inst::VConcat(..) => true,
            Inst::Asm(asm) => asm.is_computation(),
            _ => false,
        }
    }
}

/// The scalar types of C that a [`TypeTag`] names, each read and written as
/// one type of the IR: `_Bool` (`i8`), the integers of 2, 4 and 8 bytes,
/// signed or not, an `enum` among them (`i16`, `i32`, `i64`), `float`
/// (`f32`), `double` and a `long double` of 8 bytes (`f64`), and every
/// pointer (`ptr`). The character types alias everything: they have none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scalar {
    Bool = 1,
    I16 = 2,
    I32 = 3,
    I64 = 4,
    F32 = 5,
    F64 = 6,
    Ptr = 7,
}

impl Scalar {
    pub const ALL: [Scalar; 7] =
        [Scalar::Bool, Scalar::I16, Scalar::I32, Scalar::I64, Scalar::F32, Scalar::F64, Scalar::Ptr];

    /// The type of the IR the accesses of the scalar have.
    pub fn ty(self) -> Type {
        match self {
            Scalar::Bool => Type::I8,
            Scalar::I16 => Type::I16,
            Scalar::I32 => Type::I32,
            Scalar::I64 => Type::I64,
            Scalar::F32 => Type::F32,
            Scalar::F64 => Type::F64,
            Scalar::Ptr => Type::Ptr,
        }
    }

    /// Its name in the text of the IR.
    pub fn name(self) -> &'static str {
        match self {
            Scalar::Bool => "bool",
            Scalar::I16 => "i16",
            Scalar::I32 => "i32",
            Scalar::I64 => "i64",
            Scalar::F32 => "f32",
            Scalar::F64 => "f64",
            Scalar::Ptr => "ptr",
        }
    }

    pub fn from_name(name: &str) -> Option<Scalar> {
        Scalar::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// What the rules of C on types (strict aliasing) say of the memory a load
/// or a store reaches, as the C front-end knows it: the scalar type of the
/// object (an access through an lvalue of another type, but a character
/// type, does not reach it), and, for a member of a structure reached
/// through the structure (`p->x`, `a[i].v[k]`), the structure, by a
/// number of its module, with the bytes of the member in it (an array
/// indexed by a variable gives all of the array, to the end of memory for
/// one at the end of the structure, as a flexible member is used).
///
/// Two accesses that both carry a tag do not touch the same bytes when
/// their scalars differ, or when they are members of the same structure at
/// bytes that do not meet ([`TypeTag::may_alias`]). An access without one
/// (`TypeTag::NONE`: of a character type, a union, a bit-field, a copy of a
/// structure, a volatile or atomic object, any access made by a pass, or
/// any access of a module built with `-fno-strict-aliasing`) may touch
/// anything. The tag of an instruction counts only for a load or a store
/// of the type of its scalar ([`Function::tag`]): a pass that changes the
/// type of an access drops it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TypeTag(u64);

impl TypeTag {
    /// No tag: the access may touch any memory.
    pub const NONE: TypeTag = TypeTag(0);
    /// The structures of a module that a tag can number, from 1.
    pub const MAX_AGGREGATE: u32 = (1 << 24) - 1;
    /// The bytes of a structure a member of a tag can be in.
    pub const MAX_OFFSET: u32 = (1 << 18) - 2;
    /// The end of the bytes of a member that may reach past the structure.
    const UNBOUNDED: u64 = (1 << 18) - 1;

    /// An access of a scalar of C.
    pub fn scalar(s: Scalar) -> TypeTag {
        TypeTag(s as u64)
    }

    /// An access of a scalar member of the structure `aggregate`, at the
    /// bytes `from..to` of it (`to` `None`: to the end of memory). A number
    /// or an offset too large to be kept gives the tag of the scalar alone
    /// (an end too large, to the end of memory).
    pub fn member(s: Scalar, aggregate: u32, from: u32, to: Option<u32>) -> TypeTag {
        if aggregate == 0 || aggregate > TypeTag::MAX_AGGREGATE || from > TypeTag::MAX_OFFSET {
            return TypeTag::scalar(s);
        }
        let to = match to {
            Some(t) if t >= from && t <= TypeTag::MAX_OFFSET => t as u64,
            Some(t) if t < from => from as u64,
            _ => TypeTag::UNBOUNDED,
        };
        TypeTag(s as u64 | (aggregate as u64) << 4 | (from as u64) << 28 | to << 46)
    }

    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    /// The scalar of the access.
    pub fn scalar_type(self) -> Option<Scalar> {
        Scalar::ALL.into_iter().find(|&s| s as u64 == self.0 & 15)
    }

    /// The structure of a member, with the bytes of the member in it (`None`
    /// for the end: to the end of memory).
    pub fn aggregate(self) -> Option<(u32, u32, Option<u32>)> {
        let aggregate = (self.0 >> 4 & 0xff_ffff) as u32;
        if aggregate == 0 {
            return None;
        }
        let from = (self.0 >> 28 & TypeTag::UNBOUNDED) as u32;
        let to = self.0 >> 46;
        Some((aggregate, from, (to != TypeTag::UNBOUNDED).then_some(to as u32)))
    }

    /// The bits of the tag, as the binary form keeps it.
    pub fn bits(self) -> u64 {
        self.0
    }

    /// The tag of these bits, if they are one.
    pub fn from_bits(bits: u64) -> Option<TypeTag> {
        let t = TypeTag(bits);
        if bits == 0 {
            return Some(t);
        }
        let s = t.scalar_type()?;
        match t.aggregate() {
            None if bits >> 4 == 0 => Some(t),
            Some((a, from, to)) if t == TypeTag::member(s, a, from, to) => Some(t),
            _ => None,
        }
    }

    /// Whether an access of the type `ty` may carry the tag.
    pub fn fits(self, ty: Type) -> bool {
        self.scalar_type().is_some_and(|s| s.ty() == ty)
    }

    /// Whether two accesses with these tags may touch the same bytes: yes
    /// when either has none.
    pub fn may_alias(self, other: TypeTag) -> bool {
        let (Some(a), Some(b)) = (self.scalar_type(), other.scalar_type()) else { return true };
        if a != b {
            return false;
        }
        !self.other_member(other)
    }

    /// Whether two accesses with these tags are to members of one structure
    /// at bytes that do not meet: apart in whichever order they are made.
    /// Accesses of two scalars are not: a store gives the memory it writes
    /// its own type (C17 6.5p6, for memory of `malloc`), so that a store of a
    /// `long` may follow a load of a `double` at the same bytes, and the
    /// load may not move after it. Only a load after a store is apart from
    /// it by their scalars alone.
    pub fn other_member(self, other: TypeTag) -> bool {
        match (self.aggregate(), other.aggregate()) {
            (Some((x, xf, xt)), Some((y, yf, yt))) if x == y => {
                xt.is_some_and(|xt| yf >= xt) || yt.is_some_and(|yt| xf >= yt)
            }
            _ => false,
        }
    }
}

/// The functions of the C library whose calls may say the alignment of
/// the addresses they are given ([`Function::call_align`]).
pub const MEMORY_FUNCTIONS: [&str; 5] = ["memcpy", "memmove", "memset", "memcmp", "bcmp"];

/// The line of the source some code is the code of, for a debugger: 0 for
/// none; in the function of a scope of the marks ([`debug_var`]: 0 is the
/// function itself, `k` its inlined call `k - 1`).
///
/// It says nothing of what the code does: any is equal to any other, and a
/// pass that compares functions sees none. Neither the text nor the bytes of
/// a module hold it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Site {
    pub line: u32,
    pub scope: u32,
}

impl PartialEq for Site {
    fn eq(&self, _: &Site) -> bool {
        true
    }
}

impl Site {
    pub const NONE: Site = Site { line: 0, scope: 0 };

    /// That of the code of a callee once inlined, its scopes from `base` on;
    /// none without a scope for it.
    pub fn inlined(self, base: Option<u32>) -> Site {
        match base {
            Some(base) if self.line > 0 => Site { scope: base + self.scope, ..self },
            _ => Site::NONE,
        }
    }
}

/// An instruction and the type of its result, with the [`TypeTag`] of a
/// load or a store (`TypeTag::NONE` for the others) and the alignment of
/// its address (0: none said; see [`Function::align`], and
/// [`Function::call_align`] for the calls of `memcpy`...), or the one
/// expected of it without a promise (0: none; see [`Function::hint`]). The
/// tag, the alignment and the hint of another instruction are not read: a
/// pass that makes a load something else leaves them.
#[derive(Clone, Debug, PartialEq)]
pub struct InstData {
    pub inst: Inst,
    pub ty: Option<Type>,
    pub tag: TypeTag,
    pub align: u32,
    pub hint: u32,
    pub site: Site,
}

/// How a block ends.
#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    Ret(Option<Value>),
    Jump(Block),
    /// `cond != 0` goes to the first block, else to the second.
    Br(Value, Block, Block),
    Switch(Value, Vec<(u64, Block)>, Block),
    /// Stops the program: a failed check.
    Trap,
    /// Never reached, as the language promises: the default of a `match` on
    /// every variant, the end of a call that never returns. The optimizer
    /// may leave out the ways that lead here and do nothing before; the
    /// interpreter and most backends stop, as for [`Term::Trap`].
    Unreachable,
    /// The call of the block (its last instruction, before the `result`s
    /// that read it) may unwind: when it returns, the first block is next;
    /// when an exception goes through it, the second, a landing block
    /// (one that starts with [`Inst::LandingPad`]), if the exception is one
    /// its landing pad stops. The value of the call exists on the first edge
    /// only.
    Invoke(Block, Block),
    /// Goes on unwinding with this exception, the value of a landing pad,
    /// out of the function.
    Resume(Value),
}

impl Term {
    /// Whether nothing goes on after the block.
    pub fn stops(&self) -> bool {
        matches!(self, Term::Trap | Term::Unreachable)
    }

    pub fn successors(&self) -> Vec<Block> {
        match self {
            Term::Ret(_) | Term::Trap | Term::Unreachable | Term::Resume(_) => vec![],
            Term::Jump(b) => vec![*b],
            Term::Br(_, t, e) | Term::Invoke(t, e) => vec![*t, *e],
            Term::Switch(_, cases, default) => {
                let mut v: Vec<Block> = cases.iter().map(|c| c.1).collect();
                v.push(*default);
                v
            }
        }
    }

    pub fn map_successors(&mut self, mut f: impl FnMut(&mut Block)) {
        match self {
            Term::Ret(_) | Term::Trap | Term::Unreachable | Term::Resume(_) => {}
            Term::Jump(b) => f(b),
            Term::Br(_, t, e) | Term::Invoke(t, e) => {
                f(t);
                f(e)
            }
            Term::Switch(_, cases, default) => {
                cases.iter_mut().for_each(|c| f(&mut c.1));
                f(default)
            }
        }
    }

    pub fn arg(&self) -> Option<Value> {
        match self {
            Term::Ret(v) => *v,
            Term::Br(v, ..) | Term::Switch(v, ..) | Term::Resume(v) => Some(*v),
            Term::Jump(_) | Term::Trap | Term::Unreachable | Term::Invoke(..) => None,
        }
    }

    pub fn map_arg(&mut self, f: impl FnOnce(&mut Value)) {
        match self {
            Term::Ret(Some(v)) | Term::Br(v, ..) | Term::Switch(v, ..) | Term::Resume(v) => f(v),
            _ => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockData {
    /// The instructions, in order: phis first.
    pub insts: Vec<Value>,
    pub term: Term,
    /// The line of the terminator.
    pub site: Site,
}

/// Whether a symbol is seen from other modules, and what the definitions of
/// other modules may do to this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Linkage {
    /// Seen from other modules, and defined by this one alone.
    Export,
    /// Not seen from other modules, and removed when nothing names it.
    Local,
    /// A definition that another module may replace (`weak` and `weak_odr`
    /// of LLVM, `__attribute__((weak))` of C): it is kept, and nothing is
    /// concluded from it, neither its body, nor its bytes, nor what it does
    /// with its parameters, for those that run may be another's. The code
    /// reaches it as it does a symbol of another module.
    Weak,
    /// A definition that every module that needs it has, all of them the
    /// same (`linkonce_odr` of LLVM: the inline functions, the inline
    /// variables and the templates of C++). One of them stays in the
    /// program, so its address is the same everywhere, and its writable
    /// data is that of every module. Its body and its constant data may be
    /// read, since the one that stays is the same, and it is removed when
    /// nothing of the module names it: a module that needs it has its own.
    Once,
}

impl Linkage {
    /// Whether the symbol is of this module only.
    pub fn is_local(self) -> bool {
        self == Linkage::Local
    }

    /// Whether what the module holds of the symbol is what the program has:
    /// its code may be inlined and its constant bytes read. Not that of a
    /// [`Linkage::Weak`] definition.
    pub fn is_final(self) -> bool {
        self != Linkage::Weak
    }

    /// Whether the symbol is kept when nothing of the module names it.
    pub fn is_kept(self) -> bool {
        matches!(self, Linkage::Export | Linkage::Weak)
    }

    /// Whether the linker takes one of the definitions of several modules,
    /// instead of refusing the second: a weak symbol of an object file.
    pub fn is_weak(self) -> bool {
        matches!(self, Linkage::Weak | Linkage::Once)
    }
}

/// Whether the calls that end a function may be jumps ([`siblings`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Siblings {
    /// The optimizer has not looked, or found that they may not: they are
    /// calls.
    #[default]
    Unknown,
    /// They stay calls, as the program asks
    /// (`-fno-optimize-sibling-calls`).
    Never,
    /// They may be jumps, said by the optimizer: no function that this one
    /// calls reaches its frame once it is called last.
    May,
}

/// What the start of the code of a function has for a tracer (`patchable 2,
/// 2` and `fentry` after the signature in the text format).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Entry {
    /// The instructions that do nothing before the first of the function,
    /// where no call goes.
    pub before: u16,
    /// Those the function starts with, after the mark of a place that may be
    /// called by a register. An object names the first of all these, of each
    /// function that has some, in the section `__patchable_function_entries`.
    pub after: u16,
    /// The function calls `__fentry__` first, before it takes any stack
    /// (`-pg -mfentry` of C on x86).
    pub fentry: bool,
}

impl Entry {
    /// Whether there are instructions that do nothing.
    pub fn patchable(self) -> bool {
        self.before != 0 || self.after != 0
    }
}

/// What a function is a part of, for a debugger: the optimizer made it of
/// the end of another (`part of @f [0, _]` after the signature in the text
/// format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartOf {
    /// The function of the source.
    pub whole: String,
    /// For each parameter, the one of `whole` it is, if it is one.
    pub params: Vec<Option<u32>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Function {
    pub name: String,
    pub linkage: Linkage,
    pub params: Vec<Type>,
    /// The type of the result, if there is one.
    pub ret: Option<Type>,
    /// The types of further results (returned in further registers, never in
    /// memory: a backend refuses a function whose results its registers do
    /// not hold), set by `RetExtra` and read with `Result`; empty for most
    /// functions.
    pub extra_rets: Vec<Type>,
    /// The first parameter, a `ptr`, is the address the caller wants the
    /// result written to (a structure returned by value in C): AArch64
    /// passes it in x8, the other targets as the first argument. Calls to
    /// the function set the flag of `Call` and `CallInd`.
    pub sret: bool,
    /// The parameters that are the low halves of values of 128 bits (the
    /// binary128 `long double` of C on AArch64 Linux, the registers of SSE
    /// a function with variable arguments receives on x86-64), each an
    /// `f64` whose high half is the next parameter, an `f64` too. The
    /// AArch64 and x86-64 backends receive such a pair whole in one vector
    /// register (the low half in the low 64 bits), or in 16 bytes of the
    /// stack at a multiple of 16 when the eight are taken. Empty for most
    /// functions; the other backends give these parameters no other place
    /// than that of two `f64`.
    pub quads: Vec<u32>,
    /// The parameters, of type `ptr` and in order, whose memory the function
    /// reaches by no other way while it runs (`noalias` in the text format;
    /// `restrict` in C, `&mut T` in Rust): what is written there or read
    /// there is, if any of it is written, only accessed by addresses made
    /// from the parameter. Two of them may still be the same address.
    pub noalias: Vec<u32>,
    /// The parameters, of type `ptr` and in order, that are never null
    /// (`nonnull` in the text format; `&T` in Rust, a reference in C++).
    pub nonnull: Vec<u32>,
    /// The results are such pairs, low half first: the AArch64 backend
    /// returns pair `k` whole in v`k`, the x86-64 backend the first in
    /// xmm0.
    pub quad_ret: bool,
    /// The convention the function is called with.
    pub conv: Conv,
    /// The routine the unwinder of the system calls for each frame of the
    /// function an exception goes through, to find what its landing pads
    /// stop (`__gxx_personality_v0` for C++); a function with landing pads
    /// has one.
    pub personality: Option<String>,
    /// The states and the `try` blocks of a function with funclets, which
    /// name them: see [`funclets`].
    pub funclets: Option<Box<Funclets>>,
    /// What the function is a funclet of.
    pub funclet: Option<Box<Funclet>>,
    /// What the inliner is told: `noinline`, `alwaysinline` or `inlinehint` after the
    /// signature in the text format, nothing for most functions.
    pub inline: Inline,
    /// What the stack protector is asked for the function: nothing for
    /// most functions.
    pub protect: StackProtect,
    /// The floats of the function are computed as its code says, where it
    /// says it, in the rounding mode in force there and raising the
    /// exceptions they raise (`#pragma STDC FENV_ACCESS ON` in C): the
    /// optimizer leaves the function as it is, inlines it nowhere and
    /// inlines nothing in it, and no pass computes, removes, merges or
    /// moves one of its operations. `strictfp` after the signature in the
    /// text format; false for most functions.
    pub strict_float: bool,
    /// Whether the calls that end the function may be jumps. `siblings`
    /// after the signature in the text format, or `nosiblings`; nothing for
    /// most functions.
    pub siblings: Siblings,
    /// The least alignment of the code in memory, in bytes, a power of two
    /// (`align 64` after the signature in the text format); 0 for most
    /// functions: that of the backend. WebAssembly, whose code has no
    /// address, has no use for it.
    pub code_align: u32,
    /// The room left at the start of the code, or the call made there, for
    /// what watches or changes a program while it runs; nothing for most
    /// functions.
    pub entry: Entry,
    /// The extensions of the processor the code of the function may use,
    /// where they are not those of the build (the attribute `target` of C):
    /// the names that `Features::names` of `ryvex-codegen` gives, separated
    /// by commas (`cpu "sse3,ssse3"` after the signature in the text
    /// format). Such a function is inlined in one that has them all. `None`
    /// for most functions.
    pub cpu: Option<String>,
    /// The section of an object file the code goes to, when it must be a
    /// particular one (`section ".init.text"` after the signature in the
    /// text format). `None` for most functions: `.text`. An executable
    /// linked by RYVEX places it as any other.
    pub section: Option<String>,
    /// What the function is a part of; `None` for most functions.
    pub part: Option<Box<PartOf>>,
    /// Every instruction, reachable from a block or not; `Value(i)` is `insts[i]`.
    pub insts: Vec<InstData>,
    /// The blocks; the first is the entry.
    pub blocks: Vec<BlockData>,
    /// The calls the inliner replaced by the body of their callee, for the
    /// marks for a debugger ([`Inst::Debug`]); empty without them.
    pub inlined: Vec<InlinedCall>,
}

/// The functions that return a second time when `longjmp` (or the like) is
/// called: `setjmp` under the names the C libraries give it, `getcontext`
/// and `vfork`, and [`SETJMP`].
pub const RETURNS_TWICE: [&str; 8] =
    ["setjmp", "_setjmp", "_setjmpex", "sigsetjmp", "__sigsetjmp", "getcontext", "vfork", SETJMP];

/// `__builtin_setjmp` of GCC: `call @__ryvex_setjmp(buffer) -> i32`, which
/// the backends of x86-64 and AArch64 write in the place of the call. It
/// writes in the buffer, of five words, the frame register, the address
/// where the second return goes on and the stack pointer, as clang does on
/// x86-64 (GCC has another frame address in the first: a jump of one does
/// not come back to a function of the other), and gives 0; then 1, when
/// [`LONGJMP`] comes back. No other register has then what it had.
pub const SETJMP: &str = "__ryvex_setjmp";

/// `__builtin_longjmp(buffer, 1)`: `call @__ryvex_longjmp(buffer)`, which
/// does not return.
pub const LONGJMP: &str = "__ryvex_longjmp";

impl Function {
    /// Whether the function calls, by name, one that may return twice
    /// ([`RETURNS_TWICE`]). The second return comes from a later call that
    /// no edge of the graph says: what it reads must be where it was at
    /// the first one, whatever ran since.
    pub fn calls_returns_twice(&self) -> bool {
        self.blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|&v| matches!(self.inst(v), Inst::Call(name, ..) if RETURNS_TWICE.contains(&name.as_str())))
    }

    /// Whether the function moves its stack pointer while it runs: it
    /// has an `alloca` (memory of the stack of a size known when the program
    /// runs) or a `stackrestore`. A backend gives such a function a frame
    /// that does not depend on the stack pointer, and the inliner leaves it
    /// a function of its own.
    pub fn uses_dynamic_stack(&self) -> bool {
        self.blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|&v| matches!(self.inst(v), Inst::Alloca(..) | Inst::StackSave | Inst::StackRestore(_)))
    }

    /// The bytes below its arguments on the stack the function writes: the
    /// largest `n` of its [`Inst::StackArgs`], `None` without one. Such a
    /// function reads the arguments of its own caller: the inliner leaves
    /// it a function of its own, unless it computes numbers alone from the
    /// address.
    pub fn stack_args(&self) -> Option<u32> {
        self.blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter_map(|&v| match self.inst(v) {
                Inst::StackArgs(n) => Some(*n),
                _ => None,
            })
            .max()
    }

    pub fn new(name: impl Into<String>, params: Vec<Type>, ret: Option<Type>) -> Function {
        Function {
            name: name.into(),
            linkage: Linkage::Export,
            params,
            ret,
            extra_rets: vec![],
            sret: false,
            quads: vec![],
            noalias: vec![],
            nonnull: vec![],
            quad_ret: false,
            conv: Conv::C,
            personality: None,
            funclets: None,
            funclet: None,
            inline: Inline::Auto,
            protect: StackProtect::default(),
            strict_float: false,
            siblings: Siblings::default(),
            code_align: 0,
            entry: Entry::default(),
            cpu: None,
            section: None,
            part: None,
            insts: vec![],
            blocks: vec![],
            inlined: vec![],
        }
    }

    pub fn inst(&self, v: Value) -> &Inst {
        &self.insts[v.index()].inst
    }

    pub fn inst_mut(&mut self, v: Value) -> &mut Inst {
        &mut self.insts[v.index()].inst
    }

    pub fn ty(&self, v: Value) -> Option<Type> {
        self.insts[v.index()].ty
    }

    /// The [`TypeTag`] of a load or a store of the type of its scalar;
    /// `TypeTag::NONE` for any other instruction.
    pub fn tag(&self, v: Value) -> TypeTag {
        let data = &self.insts[v.index()];
        let ty = match data.inst {
            Inst::Load(..) => data.ty,
            Inst::Store(x, ..) => self.ty(x),
            _ => None,
        };
        match ty {
            Some(ty) if data.tag.fits(ty) => data.tag,
            _ => TypeTag::NONE,
        }
    }

    /// Gives `v` a tag (see [`Function::tag`]).
    pub fn set_tag(&mut self, v: Value, tag: TypeTag) {
        self.insts[v.index()].tag = tag;
    }

    /// The alignment of the address of a load or a store, when the
    /// producer of the IR says it: a power of two, the address `addr +
    /// offset` a multiple of it. The front-ends say it of the accesses
    /// they know to be less aligned than their size (a `ptr` counting 8
    /// bytes): the members of packed structures, the `align 1` of LLVM,
    /// the accesses of the memory of WebAssembly whose `memarg` hints less
    /// than their size (one that hints its size says a hint instead,
    /// [`Function::hint`]). An access that says nothing is taken to be
    /// aligned on its size, as clang takes an access of LLVM with the
    /// alignment of its type: the backends of the processors that refuse a misaligned
    /// access read and write it with one instruction, and split one that
    /// says less into accesses they take, as clang does
    /// (`ryvex_codegen::unaligned`; MIPS64 with `lwl`/`lwr`). `None` for an
    /// access that says nothing, and for any other instruction.
    pub fn align(&self, v: Value) -> Option<u32> {
        let data = &self.insts[v.index()];
        let access = matches!(data.inst, Inst::Load(..) | Inst::Store(..));
        (access && data.align != 0).then_some(data.align)
    }

    /// For a call of one of the [`MEMORY_FUNCTIONS`], the alignment the
    /// producer of the IR says of every address it gives (the `align` of
    /// the pointers of `llvm.memcpy`, the types of the pointers of C): a
    /// power of two, which the copies and fills inlined for the call heed.
    /// `None` when it says nothing (the C library takes any address), and
    /// for any other instruction.
    pub fn call_align(&self, v: Value) -> Option<u32> {
        let data = &self.insts[v.index()];
        let memory = matches!(&data.inst, Inst::Call(name, ..) if MEMORY_FUNCTIONS.contains(&name.as_str()));
        (memory && data.align != 0).then_some(data.align)
    }

    /// Says the alignment of the address of a load or a store (see
    /// [`Function::align`]), or of those of a call of a memory function
    /// ([`Function::call_align`]); 0 says nothing. Kept as given: the
    /// passes that change the type of the access keep what is known of its
    /// address.
    pub fn set_align(&mut self, v: Value, align: u32) {
        self.insts[v.index()].align = align;
    }

    /// The alignment the producer of the IR expects of the address of a
    /// load or a store without promising it (`load v0 hint 8`): the hint of
    /// the `memarg` of WebAssembly, which an access at any address may give.
    /// A power of two; an access says either an alignment
    /// ([`Function::align`]) or a hint, not both. Nothing stops at an
    /// address that is not a multiple of it (the interpreter neither): the
    /// backends of the processors that take a misaligned access read it as
    /// any other, SPARC64 tests the address when the program runs (one
    /// instruction when it is aligned, bytes otherwise), MIPS64 reads it
    /// with `lwl`/`lwr`, RISC-V in one instruction (Linux takes a
    /// misaligned one, slowly, as Cranelift has it), ARM before ARMv7 in
    /// bytes. `None` for an access that says none, and for any other
    /// instruction.
    pub fn hint(&self, v: Value) -> Option<u32> {
        let data = &self.insts[v.index()];
        let access = matches!(data.inst, Inst::Load(..) | Inst::Store(..));
        (access && data.hint != 0).then_some(data.hint)
    }

    /// Says the alignment expected of the address of a load or a store
    /// (see [`Function::hint`]); 0 says nothing.
    pub fn set_hint(&mut self, v: Value, hint: u32) {
        self.insts[v.index()].hint = hint;
    }

    /// Whether the address of the load or the store `v` of `bytes` bytes is
    /// promised to be a multiple of `bytes`: it says nothing (taken to be
    /// aligned on its size), or an alignment of `bytes` at least. An access
    /// that only hints its alignment is not.
    pub fn trusted_aligned(&self, v: Value, bytes: u32) -> bool {
        match (self.align(v), self.hint(v)) {
            (Some(a), _) => a >= bytes,
            (None, Some(_)) => false,
            (None, None) => true,
        }
    }

    /// Gives `v` the tag, the alignment and the hint of the instruction
    /// `src` (of this function or another), and its line: a copy of an
    /// instruction, as the inliner, the unrolling of loops and their rotation
    /// make.
    pub fn copy_marks(&mut self, v: Value, src: &InstData) {
        let data = &mut self.insts[v.index()];
        (data.tag, data.align, data.hint, data.site) = (src.tag, src.align, src.hint, src.site);
    }

    /// The type of a value that has one.
    pub fn value_type(&self, v: Value) -> Type {
        self.ty(v).unwrap_or_else(|| panic!("{v} has no value in {}", self.name))
    }

    pub fn block(&self, b: Block) -> &BlockData {
        &self.blocks[b.index()]
    }

    pub fn block_mut(&mut self, b: Block) -> &mut BlockData {
        &mut self.blocks[b.index()]
    }

    pub fn block_ids(&self) -> impl DoubleEndedIterator<Item = Block> + use<> {
        (0..self.blocks.len() as u32).map(Block)
    }

    pub fn entry(&self) -> Block {
        Block(0)
    }

    /// Adds an instruction to the arena, in no block.
    pub fn add_inst(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        self.insts.push(InstData { inst, ty, tag: TypeTag::NONE, align: 0, hint: 0, site: Site::NONE });
        Value(self.insts.len() as u32 - 1)
    }

    pub fn add_block(&mut self) -> Block {
        self.blocks.push(BlockData { insts: vec![], term: Term::Trap, site: Site::NONE });
        Block(self.blocks.len() as u32 - 1)
    }

    /// Replaces every use of `from` by `to`, in instructions and terminators.
    pub fn replace_uses(&mut self, from: Value, to: Value) {
        let swap = |v: &mut Value| {
            if *v == from {
                *v = to
            }
        };
        for b in 0..self.blocks.len() {
            for i in 0..self.blocks[b].insts.len() {
                let v = self.blocks[b].insts[i];
                self.insts[v.index()].inst.map_args(swap);
            }
            self.blocks[b].term.map_arg(swap);
        }
    }

    /// Number of uses of each value, in the blocks.
    pub fn use_counts(&self) -> Vec<u32> {
        let mut counts = vec![0; self.insts.len()];
        for b in &self.blocks {
            for &v in &b.insts {
                self.inst(v).for_each_arg(|a| counts[a.index()] += 1);
            }
            if let Some(a) = b.term.arg() {
                counts[a.index()] += 1;
            }
        }
        counts
    }

    /// The conventions other than [`Conv::C`] the function has or calls
    /// functions with, each once or more: only some targets compile them.
    pub fn other_convs(&self) -> impl Iterator<Item = Conv> {
        let calls = self.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match self.inst(v) {
            Inst::CallAs(conv, ..) => Some(*conv),
            _ => None,
        });
        Some(self.conv).filter(|&c| c != Conv::C).into_iter().chain(calls)
    }

    /// Whether the function is of the Swift convention or calls one that is.
    pub fn uses_swift(&self) -> bool {
        self.other_convs().any(|c| c == Conv::Swift)
    }

    /// Whether the function has landing pads or goes on unwinding itself:
    /// only some targets compile it.
    pub fn uses_unwind(&self) -> bool {
        self.blocks.iter().any(|b| {
            matches!(b.term, Term::Invoke(..) | Term::Resume(_))
                || b.insts.iter().any(|&v| matches!(self.inst(v), Inst::LandingPad { .. } | Inst::TypeId(_)))
        })
    }

    /// The call a block that ends with [`Term::Invoke`] is about: its last
    /// instruction that is not a `result`, when that is a call.
    pub fn invoke_call(&self, b: Block) -> Option<Value> {
        let data = self.block(b);
        if !matches!(data.term, Term::Invoke(..)) {
            return None;
        }
        let v = *data.insts.iter().rev().find(|&&v| !matches!(self.inst(v), Inst::Result(..) | Inst::Debug(..)))?;
        self.inst(v).is_call().then_some(v)
    }

    /// Whether a block is a landing block: it starts with a landing pad.
    pub fn is_landing(&self, b: Block) -> bool {
        self.block(b).insts.first().is_some_and(|&v| matches!(self.inst(v), Inst::LandingPad { .. }))
    }

    /// The types the landing pads of the function tell apart, in the order
    /// they first appear in its blocks, in a clause or in a `typeid` (`None`
    /// is the `catch` of every exception). The selector of a type, which
    /// [`Inst::TypeId`] gives, is its position here plus one.
    pub fn catch_types(&self) -> Vec<Option<String>> {
        let mut types: Vec<Option<String>> = vec![];
        let mut add = |t: Option<&String>| {
            if !types.iter().any(|x| x.as_ref() == t) {
                types.push(t.cloned());
            }
        };
        for &v in self.blocks.iter().flat_map(|b| &b.insts) {
            match self.inst(v) {
                Inst::LandingPad { clauses, .. } => {
                    for c in clauses {
                        match c {
                            Clause::Catch(t) => add(t.as_ref()),
                            Clause::Filter(list) => list.iter().for_each(|t| add(Some(t))),
                            Clause::State(_) => {}
                        }
                    }
                }
                Inst::TypeId(t) => add(Some(t)),
                _ => {}
            }
        }
        types
    }

    /// Number of instructions placed in blocks (and terminators), the marks
    /// for a debugger left out ([`Inst::Debug`]).
    pub fn size(&self) -> usize {
        self.blocks.iter().map(|b| b.insts.iter().filter(|&&v| !self.inst(v).is_debug()).count() + 1).sum()
    }

    /// A value as the constant of a mark for a debugger
    /// ([`DebugValue::Const`]), when it is a constant.
    pub fn debug_constant(&self, x: Value) -> Option<DebugValue> {
        let ty = self.ty(x)?;
        match self.inst(x) {
            Inst::Iconst(k) if ty.is_int() => Some(DebugValue::Const(ty, *k & ty.mask())),
            Inst::Fconst(k) if ty == Type::F32 => Some(DebugValue::Const(ty, (*k as f32).to_bits() as u64)),
            Inst::Fconst(k) if ty == Type::F64 => Some(DebugValue::Const(ty, k.to_bits())),
            _ => None,
        }
    }

    /// Whether the function holds marks for a debugger ([`Inst::Debug`]),
    /// or the inlined calls they name. Those of where the slots are in use
    /// ([`Life`]) are for the optimizer.
    pub fn has_debug(&self) -> bool {
        let mark = |inst: &Inst| inst.is_debug() && !is_life_mark(inst);
        !self.inlined.is_empty() || self.blocks.iter().flat_map(|b| &b.insts).any(|&v| mark(self.inst(v)))
    }

    /// Whether an instruction or a terminator has a line of the source
    /// ([`Site`]).
    pub fn has_lines(&self) -> bool {
        self.insts.iter().any(|d| d.site.line > 0) || self.blocks.iter().any(|b| b.site.line > 0)
    }

    /// The function without the lines of its source.
    pub fn forget_lines(&mut self) {
        self.insts.iter_mut().for_each(|d| d.site = Site::NONE);
        self.blocks.iter_mut().for_each(|b| b.site = Site::NONE);
    }

    /// The function without its marks for a debugger ([`Inst::Debug`]),
    /// placed or not, and without the inlined calls they name, the values after each numbered one less for each mark
    /// before it, and the value each of its values was (by index): what a
    /// backend compiles, the same function the passes give without the
    /// marks.
    pub fn without_debug(&self) -> (Function, Vec<Value>) {
        let mut new_index: Vec<Option<Value>> = vec![None; self.insts.len()];
        let mut old = vec![];
        for (i, d) in self.insts.iter().enumerate() {
            if !d.inst.is_debug() {
                new_index[i] = Some(Value(old.len() as u32));
                old.push(Value(i as u32));
            }
        }
        let mut g = self.clone();
        g.inlined.clear();
        if old.len() == self.insts.len() {
            return (g, old);
        }
        let map = |v: &mut Value| *v = new_index[v.index()].expect("a mark is no operand");
        g.insts = old
            .iter()
            .map(|&v| {
                let mut d = self.insts[v.index()].clone();
                d.inst.map_args(map);
                d
            })
            .collect();
        for b in &mut g.blocks {
            b.insts.retain(|v| new_index[v.index()].is_some());
            for v in &mut b.insts {
                map(v);
            }
            b.term.map_arg(map);
        }
        (g, old)
    }
}

/// A data object: bytes, and the addresses of other symbols written in them.
#[derive(Clone, Debug, PartialEq)]
pub struct Data {
    pub name: String,
    pub linkage: Linkage,
    pub writable: bool,
    pub align: u32,
    pub bytes: Vec<u8>,
    /// Bytes of zero that follow `bytes` and are part of the object. They
    /// take no room in a module, nor in an object file or an executable
    /// when the object is writable (`.bss`): a large reservation costs
    /// nothing until the program writes in it.
    pub zeros: u64,
    /// The section of an object file the object goes to, when it must be a
    /// particular one: a table that a runtime finds by the name of its
    /// section (`swift5_protocols`...). An executable linked by RYVEX has
    /// no sections of that kind: the object is placed as any other.
    pub section: Option<String>,
    pub relocs: Vec<Reloc>,
}

impl Data {
    /// The size of the object in memory: its bytes and the zeros after them.
    pub fn size(&self) -> u64 {
        self.bytes.len() as u64 + self.zeros
    }
}

/// How the address of a symbol is written in a data object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RelocForm {
    /// 8 bytes: the address of the symbol plus the addend.
    #[default]
    Abs64,
    /// 4 bytes: the address of the symbol plus the addend, minus the address
    /// of the field itself (a relative pointer; the distance must fit a
    /// signed 32-bit integer).
    Rel32,
    /// 4 bytes: the address of the symbol plus the addend, for a field of
    /// the size of a `ptr` on a target of 32-bit addresses (i686, RISC-V
    /// 32): what a C structure laid out for that target holds.
    Abs32,
    /// 4 bytes: the address of the symbol plus the addend, minus the address
    /// of the field, in its 31 low bits (the distance must fit a signed
    /// 31-bit integer); the high bit of the field is kept. The index of the
    /// unwinding tables of ARM (`R_ARM_PREL31`).
    Prel31,
    /// No bytes: the object only needs the symbol to be linked in, without
    /// its address anywhere (`R_ARM_NONE`: the unwinding routines of ARM
    /// that the index of its tables names by a number).
    Needs,
    /// 4 bytes: the address of the symbol plus the addend, minus the address
    /// the image is loaded at: an address relative to the image (RVA) of
    /// PE/COFF, as the unwinding information of Windows holds them
    /// (`IMAGE_REL_AMD64_ADDR32NB`). Where nothing is loaded at an image
    /// base (the interpreter), the address itself.
    ImageRel32,
    /// 4 bytes: the address of the entry of the global offset table that
    /// holds the address of the symbol, plus the addend, minus the address
    /// of the field: what the unwinding tables of Mach-O hold to reach a
    /// personality or a type of another image (`X86_64_RELOC_GOT`,
    /// `ARM64_RELOC_POINTER_TO_GOT`). Where there is no such table (the
    /// interpreter), the address of the symbol, relative, as `Rel32`.
    GotRel32,
}

impl RelocForm {
    /// The bytes written.
    pub fn bytes(self) -> u32 {
        match self {
            RelocForm::Abs64 => 8,
            RelocForm::Rel32 | RelocForm::Abs32 | RelocForm::Prel31 | RelocForm::ImageRel32 | RelocForm::GotRel32 => 4,
            RelocForm::Needs => 0,
        }
    }
}

/// At `offset` in a data object, the address of `symbol` plus `addend`,
/// written as `form` says.
#[derive(Clone, Debug, PartialEq)]
pub struct Reloc {
    pub offset: u32,
    pub symbol: String,
    pub addend: i64,
    pub form: RelocForm,
}

/// Another name of a function or of a data object of the module: a symbol
/// at the same address, or at some bytes into the object. It keeps its
/// target, and what is written through one name is read through the other.
///
/// The target is the definition of this module, whatever another module
/// defines: the alias of a [`Linkage::Weak`] function is still this one when
/// a strong definition of another module takes the name of the function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alias {
    pub name: String,
    pub linkage: Linkage,
    /// The function or the data object, never another alias.
    pub target: String,
    /// The bytes from the start of the target; 0 for a function.
    pub offset: u64,
}

/// A function whose code is chosen when the program is loaded: the loader
/// calls `resolver`, a function of the module, before `main`, and takes the
/// address it returns for that of `name` (`__attribute__((ifunc(...)))` of
/// C, `ifunc` of LLVM). ELF alone has them (`STT_GNU_IFUNC`): the other
/// writers of objects, the interpreter and the JIT refuse them.
///
/// The code of the module reaches it as a function of another module.
/// Nothing of the module calls the resolver, so it is one of
/// [`Module::used`], which the verifier checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ifunc {
    pub name: String,
    pub linkage: Linkage,
    /// The function that returns the address, never an alias.
    pub resolver: String,
}

/// A symbol of the module that something the module does not show may use
/// (`__attribute__((used))` of C, `llvm.used` and `llvm.compiler.used` of
/// LLVM): it is kept when nothing of the module names it. One the module
/// does not define is asked of the linker, though nothing names it (the
/// `.globl` of an assembly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    pub symbol: String,
    /// The linker keeps it too, when it leaves out what nothing reaches
    /// (`__attribute__((retain))` of C, `llvm.used`).
    pub retain: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Module {
    pub functions: Vec<Function>,
    pub data: Vec<Data>,
    /// The symbols the module names without defining them, that no other
    /// module may define either (`extern_weak` of LLVM, a declaration of C
    /// with `__attribute__((weak))`): the address of such a symbol is then
    /// 0, which the program compares before it uses it.
    pub weak_refs: Vec<String>,
    /// The functions of other modules that every call of the source calls
    /// with the parameters of their declaration, none of which are variable
    /// (`printf` is not one): on x86-64, a call then says no number of
    /// vector registers. Nothing is known of the others, and a symbol that
    /// the module defines may be here too, where it says nothing.
    pub fixed: Vec<String>,
    /// The functions no exception leaves, as the source says (`nothrow` of
    /// C++, `nounwind` of LLVM, `extern "C"` of Rust): a call of one needs
    /// no landing block. Nothing is known of the others but what their code
    /// shows, for those the module defines.
    pub nounwind: Vec<String>,
    /// The functions whose address says nothing but where their code is
    /// (`unnamed_addr` of LLVM, every function of Rust): two that do the
    /// same may have one address. In C and C++, two functions have two.
    pub unnamed: Vec<String>,
    pub aliases: Vec<Alias>,
    pub ifuncs: Vec<Ifunc>,
    /// The symbols that are kept, or asked of the linker, though nothing
    /// names them.
    pub used: Vec<Used>,
}

impl Module {
    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn data_object(&self, name: &str) -> Option<&Data> {
        self.data.iter().find(|d| d.name == name)
    }

    pub fn alias(&self, name: &str) -> Option<&Alias> {
        self.aliases.iter().find(|a| a.name == name)
    }

    /// The definition of the module a use of `name` reaches: the target of
    /// an alias that no other module may replace, `name` itself otherwise.
    /// The bytes from the start of the target come with it.
    pub fn resolve<'a>(&'a self, name: &'a str) -> (&'a str, u64) {
        match self.alias(name) {
            Some(a) if a.linkage.is_final() => (&a.target, a.offset),
            _ => (name, 0),
        }
    }

    /// Whether `name` is defined in the module, as a function, as data, as
    /// another name of one or as a function the loader chooses.
    pub fn defines(&self, name: &str) -> bool {
        self.function(name).is_some()
            || self.data_object(name).is_some()
            || self.alias(name).is_some()
            || self.ifuncs.iter().any(|i| i.name == name)
    }

    /// Whether `name` may be a symbol that no module defines, whose address
    /// is then 0 ([`Module::weak_refs`]).
    pub fn may_be_absent(&self, name: &str) -> bool {
        self.weak_refs.iter().any(|w| w == name) && !self.defines(name)
    }

    /// The names the module defines, each with its linkage: its functions,
    /// its data, its aliases. Not its [`Ifunc`]s, whose place no code of the
    /// module knows.
    pub fn definitions(&self) -> impl Iterator<Item = (&str, Linkage)> {
        let functions = self.functions.iter().map(|f| (f.name.as_str(), f.linkage));
        let data = self.data.iter().map(|d| (d.name.as_str(), d.linkage));
        let aliases = self.aliases.iter().map(|a| (a.name.as_str(), a.linkage));
        functions.chain(data).chain(aliases)
    }
}

/// An error with what it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Error {
        Error { message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
